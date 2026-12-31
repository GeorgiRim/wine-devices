"""Diagnostic launches using harmless short processes in disposable prefixes."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from test_devices import w, write_pe


class Diagnostics(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ,XDG_STATE_HOME=str(self.root/"state"))
        env.start()
        self.addCleanup(env.stop)
        self.p = self.root/"Тестовый префикс"
        (self.p/"dosdevices").mkdir(parents=True)
        self.exe = write_pe(self.p/"drive_c/App & Co/Tool.exe")
        (self.p/"system.reg").write_text("#arch=win64\n")
        self.loader = self.root/"wine"
        self.loader.write_text("#!/usr/bin/python3\n")
        self.loader.chmod(0o700)
        self.pr = w.profile_for(self.p)
        self.m = w.Manager(self.p,str(self.loader),self.pr)
        self.program = w.SavedProgram("Test",str(self.p),"wine","",str(self.loader),str(self.exe),{})

    def launch(self,source,trace=True,save=False):
        self.loader.write_text("#!/usr/bin/python3\nimport os,sys,time\n"+source)
        run=w.start_program(self.pr,str(self.loader),str(self.exe),trace=trace,save=save)
        self.assertTrue(run.done.wait(7))
        self.assertFalse(run.save_error)
        return run.record

    def test_bad_image_stops_before_wine(self):
        with patch.object(w.sp,"Popen") as process:
            for data in (b'',b'not a PE file',b'MZ'+b'\xff'*99):
                self.exe.write_bytes(data)
                with self.assertRaisesRegex(w.Problem,'Windows PE'):
                    w.check_program(self.m,self.program,True,trace=True)
            write_pe(self.exe,dll=True)
            with self.assertRaisesRegex(w.Problem,'DLL'):
                w.start_program(self.pr,str(self.loader),str(self.exe))
            process.assert_not_called()

    def test_bitness(self):
        write_pe(self.exe,x64=True)
        (self.p/"system.reg").write_text("#arch=win32\n")
        with self.assertRaisesRegex(w.Problem,"win32"):
            w.inspect_exe(self.pr,self.exe)
        for flag,what in [(1,"AnyCPU"),(3,"требуются 32 бита"),(0x20003,"предпочтение 32 бит")]:
            write_pe(self.exe,cor=flag)
            self.assertIn(what,w.inspect_exe(self.pr,self.exe).image)

    def test_evac_configuration(self):
        exe=write_pe(self.exe.with_name("ITC.EVAC.exe"),cor=1)
        cfg=exe.with_suffix(".exe.config")
        cfg.write_text('<configuration><startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.5"/></startup></configuration>')
        (self.p/"system.reg").write_text("#arch=win64\n"+''.join(
          '[Software\\\\'+k+'Microsoft\\\\NET Framework Setup\\\\NDP\\\\v4\\\\Full] 0\n"Install"=dword:00000001\n"Release"=dword:0005c615\n'
          for k in ('','Wow6432Node\\\\')))
        (self.p/"user.reg").write_text('[Software\\\\Wine\\\\AppDefaults\\\\ITC.EVAC.exe] 0\n"Version"="win2k3"\n'
          '[Software\\\\Wine\\\\AppDefaults\\\\ITC.EVAC.exe\\\\DllOverrides] 0\n"msvcr100_clr0400"="native"\n'
          '[Software\\\\Wine\\\\DllOverrides] 0\n"mscoree"="native"\n')
        for d,fr,arch in [('syswow64','Framework',False),('system32','Framework64',True)]:
            for f in [d+'/mscoree.dll',d+'/msvcr100_clr0400.dll','Microsoft.NET/'+fr+'/v4.0.30319/clr.dll']:
                write_pe(self.p/'drive_c/windows'/f,arch,True)
        with patch.object(w.sp,"Popen") as process,patch.dict(os.environ,WINEDLLOVERRIDES='mscoree=b'):
            inspection=w.inspect_exe(self.pr,exe)
            process.assert_not_called()
        summary=inspection.text()
        self.assertEqual(summary.count("378389"),2)
        for expected in ("win2k3","CLR v4.0","4.5","mscoree · native","Ethernet","WINEDLLOVERRIDES"):
            self.assertIn(expected,summary)
        self.assertEqual(len(inspection.warnings),1)
        cfg.write_text('<!DOCTYPE configuration><configuration/>')
        self.assertIn("не удалось прочитать",w.inspect_exe(self.pr,exe).text().lower())

    def test_late_exit_and_safe_report(self):
        r=self.launch("""assert os.environ['WINEDEBUG']=='-all,err+all,trace+loaddll'
assert os.getcwd()==os.path.dirname(sys.argv[1])
time.sleep(2)
print('trace:loaddll: Loaded L"mscoree.dll" at 0: native',file=sys.stderr)
print('err:module:import_dll Library Private123.dll (which is needed by /home/name/SECRET.exe) not found',file=sys.stderr)
sys.exit(51)""",save=True)
        self.assertEqual(r.code,51)
        self.assertGreaterEqual(r.duration,1900)
        self.assertIn("import",r.causes)
        self.assertEqual(w.missing_dll(r.log),"Private123.dll")
        self.assertIn("mscoree.dll · native",r.summary())
        for s in ("SECRET","/home","Private123",self.exe.name):
            self.assertNotIn(s,r.summary())
        self.assertEqual(w.load_traces(w.trace_dir()),[r])
        self.assertEqual(w.trace_dir().stat().st_mode & 0o777,0o700)
        self.assertEqual(w.trace_files(w.trace_dir())[0].stat().st_mode & 0o777,0o600)

    def test_normal_does_not_save_text(self):
        r=self.launch("""print('err:mscoree: failure /private',file=sys.stderr)
sys.exit(3)""",trace=False)
        self.assertEqual(r.code,3)
        self.assertEqual(r.log,"")
        self.assertIn("clr",r.causes)
        self.assertFalse(w.trace_dir().exists())

    def test_program_stdout_and_specific_hints(self):
        r=self.launch("""print('err:module:import_dll Library MSVCP100.dll not found')
sys.exit(53)""")
        self.assertIn("2010",w.library_advice(w.missing_dll(r.log)))
        self.assertIn("2008",w.library_advice("MSVCR90.DLL"))
        self.assertIn(".NET",w.library_advice("msvcr100_clr0400.dll"))
        self.assertIn("SDL2",w.library_advice("SDL2.DLL"))
        self.assertIn("import",r.causes)

    def test_bound_and_partial_marker(self):
        cap=w.Capture()
        cap.feed(b"HEAD"+b"x"*w.LOG_LIMIT+b"c0000")
        cap.feed(b"07b"+b"y"*w.LOG_LIMIT+b"TAIL")
        self.assertIn("format",cap.found)
        out=cap.text()
        self.assertTrue(out.startswith("HEAD") and out.endswith("TAIL"))
        self.assertLess(len(out),w.LOG_LIMIT+100)

    def test_pipe_does_not_deadlock(self):
        r=self.launch("""os.write(2,b'X'*1000000)
os.write(2,b'XamlParseException')
""")
        self.assertIn("xaml",r.causes)
        self.assertEqual(r.code,0)
        self.assertFalse(w.trace_dir().exists())

    def test_inherited_pipe(self):
        before=time.monotonic()
        r=self.launch("""import subprocess
subprocess.Popen([sys.executable,'-c','import time;time.sleep(2)'])
sys.exit(9)""")
        self.assertEqual(r.code,9)
        self.assertTrue(r.limited)
        self.assertLess(time.monotonic()-before,1.8)

    def test_child_error_after_loader_success(self):
        r=self.launch("""import subprocess
child="import time; time.sleep(.8); print('err:module:import_dll Library MSVCR100.dll not found'); exit(53)"
subprocess.Popen([sys.executable,'-c',child])
""",save=True)
        self.assertEqual(r.code,0)
        self.assertTrue(r.late_output)
        self.assertFalse(r.limited)
        self.assertIn("дочерней",r.summary())
        self.assertEqual(r.dll,"MSVCR100.dll")
        self.assertIn("import",r.causes)
        self.assertEqual(w.load_traces(w.trace_dir()),[r])

    def test_service_pipe_is_bounded_even_on_zero(self):
        with patch.object(w,"FOLLOW_SECONDS",.25):
            r=self.launch("""import subprocess
subprocess.Popen([sys.executable,'-c','import time;time.sleep(3)'])""")
        self.assertTrue(r.limited)
        self.assertEqual(r.code,0)
        self.assertIn("поздние",r.summary())
        self.assertNotIn("без ошибки",r.heading)

    def test_middle_dll_is_retained_and_private(self):
        r=self.launch("""print('X'*180000)
print('err:module:import_dll Library InternalApp.dll not found')
print('Y'*180000)
sys.exit(53)""",save=True)
        self.assertNotIn("InternalApp",r.log)
        self.assertEqual(r.dll,"InternalApp.dll")
        self.assertNotIn("InternalApp",r.summary())
        self.assertEqual(w.load_traces(w.trace_dir()),[r])
        cap=w.Capture()
        cap.feed(b"err:module:import_dll Library MSV")
        cap.feed(b"CP90.dll not found")
        self.assertEqual(cap.dll,"MSVCP90.dll")

    def test_service_noise_is_not_primary(self):
        r=self.launch("""print('permission denied')
print('unhandled page fault')
sys.exit(1)""")
        self.assertEqual(r.causes,("crash","access"))
        r=self.launch("print('access is denied')")
        self.assertEqual(r.code,0)
        self.assertNotIn("Отказано",r.heading)
        r=self.launch("print('Bad exe format, then fatal status c0000135');sys.exit(1)")
        self.assertEqual(r.causes[0],"import")

    def test_beta2_and_invalid_saved_dll(self):
        r=self.launch("pass",save=True)
        f=w.trace_files(w.trace_dir())[0]
        data=json.loads(f.read_text())
        for key in ("late_output","limited","dll"):
            del data[key]
        f.write_text(json.dumps(data))
        self.assertEqual(w.load_traces(w.trace_dir()),[r])
        f.write_text(json.dumps(dict(data,dll="C:/untrusted.dll")))
        self.assertFalse(w.load_traces(w.trace_dir()))

    def test_read_only_storage_with_distinct_programs(self):
        root=self.root/"volume"
        root.mkdir(mode=0o500)
        drive=w.folder_device(root)
        self.m.apply(drive,"P:",self.m.plan(drive,"P:",drive.path))
        rule=self.m.history()["P:"]["rule"]
        read=w.replace(self.program,bindings={"P:":rule})
        write=w.replace(read,bindings={"P:":dict(rule,access="rw")})
        with patch.object(w,"start_program") as proc:
            w.check_program(self.m,read)
            with self.assertRaisesRegex(w.Problem,"запис"):
                w.check_program(self.m,write,True,trace=True)
            proc.assert_not_called()
        self.assertFalse(list(root.iterdir()))

    def test_flatpak_read_only(self):
        pr=w.replace(self.pr,kind="flatpak")
        drive=w.folder_device(self.p/"drive_c")
        with patch.object(w.Profile,"check"),patch.object(w,"sandbox_status",return_value=["read"]):
            w.check_destination(pr,drive,drive.path)
            with self.assertRaisesRegex(w.Problem,"Flatpak"):
                w.check_destination(pr,drive,drive.path,True)

    def test_import_never_executes(self):
        log=self.root/"Example.log"
        log.write_text("System.NotImplementedException at PRIVATE\n",encoding="utf-16")
        with patch.object(w.sp,"Popen") as process:
            result=w.import_record(log)
            process.assert_not_called()
        self.assertIn("method",result.causes)
        self.assertNotIn("PRIVATE",result.summary())
        self.assertFalse(w.trace_dir().exists())

    def test_invalid_store_and_limit(self):
        r=self.launch("pass")
        folder=w.trace_dir()
        for i in range(w.HISTORY_LIMIT+3):
            w.save_trace(folder,w.replace(r,key=f"{i:024x}"))
        self.assertEqual(len(w.trace_files(folder)),w.HISTORY_LIMIT)
        keep=folder/"other.json"
        keep.write_text("do not remove")
        f=w.trace_files(folder)[0]
        fake=dict(json.loads(f.read_text()),causes=["injected"])
        f.write_text(json.dumps(fake))
        self.assertEqual(len(w.load_traces(folder)),w.HISTORY_LIMIT-1)
        self.assertEqual(keep.read_text(),"do not remove")
        link=self.root/"link"
        link.symlink_to(folder)
        with self.assertRaises(w.Problem):
            w.save_trace(link,r)

    def test_flatpak_debug_channel_only_on_request(self):
        env=w.replace(self.pr,kind="flatpak",runner="test")
        with patch.object(w.Profile,"check"),patch.object(w,"runner_path",return_value="/b/wine"), \
             patch.object(w,"sandbox_status",return_value=["read","read"]),patch.object(w.shutil,"which",return_value="/usr/bin/flatpak"):
            cmd=w.invocation(env,"",str(self.exe),cwd=self.exe.parent,debug=w.TRACE)
            self.assertIn("--env=WINEDEBUG="+w.TRACE,cmd)
            self.assertIn("--env=WINEDEBUG=-all",w.invocation(env,"","reg.exe"))
            self.assertEqual(cmd[-1],str(self.exe))
            self.assertNotIn("--device=all",cmd)
