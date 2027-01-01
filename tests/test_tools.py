"""Wine tools run in temporary directories without real devices or Wine."""
import io
import json
import os
from pathlib import Path
import pty
import shutil
import subprocess as sp
import tarfile
import unittest
from unittest.mock import patch

from test_devices import ROOT, STUB, w, write_pe
import test_components as fixtures


class Tools(unittest.TestCase):
    def setUp(self):
        fixture=fixtures.Components("test_static_and_delayed_imports")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.m=fixture.manager
        self.p=fixture.p
        self.wine=fixture.loader
        self.home=fixture.p.parent
        self.program=w.SavedProgram("Испытания %u",str(self.p),"wine","",str(self.wine),str(fixture.exe),{})

    def test_create_prefix_and_no_overwrite(self):
        self.wine.write_text(r'''#!/usr/bin/python3
import os,sys
from pathlib import Path
assert sys.argv[1:]==["wineboot.exe","--init"]
dest=Path(os.environ["WINEPREFIX"])
(dest/"drive_c").mkdir()
(dest/"dosdevices").mkdir()
(dest/"system.reg").write_text("#arch="+os.environ["WINEARCH"]+"\n")
''')
        for arch in ("win32","win64"):
            dest=self.home/arch
            self.assertEqual(w.create_prefix(dest,arch,str(self.wine)).path,dest)
            with self.assertRaises(w.Problem):
                w.create_prefix(dest,arch,str(self.wine))
        with self.assertRaises(w.Problem):
            w.create_prefix(self.p/"child","win32",str(self.wine))

    def archive(self,bad=None):
        path=self.home/"Wine.tar.xz"
        with tarfile.open(path,"w:xz") as tar:
            f=tarfile.TarInfo("test/bin/wine64")
            f.mode=0o6755
            f.size=4
            tar.addfile(f,io.BytesIO(b"data"))
            s=tarfile.TarInfo("test/bin/wine")
            s.type=tarfile.SYMTYPE
            s.linkname="wine64"
            tar.addfile(s)
            if bad:
                tar.addfile(bad)
        return path,w.file_stamp(path)

    def test_archive_loader_is_not_executed(self):
        path,stamp=self.archive()
        with patch.object(w.sp,"Popen",side_effect=AssertionError):
            binary=w.import_runner(path,stamp)
        self.assertEqual(binary.read_bytes(),b"data")
        self.assertEqual(binary.stat().st_mode & 0o7777,0o700)
        self.assertEqual(w.installed_runners(),[str(binary)])
        with self.assertRaises(FileExistsError):
            w.import_runner(path,stamp)

    def test_invalid_tar_entries(self):
        for name,kind,link in [("../bad",tarfile.REGTYPE,""),("/tmp/bad",tarfile.REGTYPE,""),
                               ("pipe",tarfile.FIFOTYPE,""),("hard",tarfile.LNKTYPE,"test/bin/wine64"),
                               ("escape",tarfile.SYMTYPE,".."),("absolute",tarfile.SYMTYPE,"/usr/bin"),
                               ("loop",tarfile.SYMTYPE,"loop"),("test/bin/wine",tarfile.REGTYPE,"")]:
            item=tarfile.TarInfo(name)
            item.type=kind
            item.linkname=link
            with self.subTest(name=name),self.assertRaises(w.Problem):
                w.import_runner(*self.archive(item))
            self.assertFalse(w.installed_runners())

    def test_desktop_id_and_changed_profile(self):
        p=self.program
        w.save_programs({},{p.name:p})
        desktop=w.profile_shortcut(p)
        if shutil.which("desktop-file-validate"):
            sp.run(["desktop-file-validate",desktop],check=True)
        cmd=next(s for s in desktop.read_text().splitlines() if s.startswith("Exec="))
        self.assertIn("--run-profile "+w.profile_key(p),cmd)
        self.assertNotIn(p.name,cmd)
        self.assertNotIn(p.exe,cmd)
        self.assertEqual(w.profile_by_key(w.profile_key(p)),p)
        altered=w.replace(p,locale="ru_RU.UTF-8")
        w.save_programs({p.name:p},{p.name:altered})
        with self.assertRaises(w.Problem):
            w.profile_by_key(w.profile_key(p))

    def test_real_environment_in_standin(self):
        self.wine.write_text(r'''#!/usr/bin/python3
import json,os,sys
from pathlib import Path
p=Path(os.environ["WINEPREFIX"])
(p/"argv").write_text(json.dumps([sys.argv[1],os.environ["LC_ALL"],os.environ["WINEDLLOVERRIDES"]]))
''')
        p=w.replace(self.program,graphics="builtin",locale="ru_RU.UTF-8")
        session,_=w.check_program(self.m,p,True)
        self.assertTrue(session.done.wait(5))
        self.assertEqual(session.record.code,0)
        self.assertEqual(json.loads((self.p/"argv").read_text()),[p.exe,p.locale,"d3d8,d3d9,d3d10core,d3d11,dxgi=b"])
        for bad in [w.replace(p,kind="flatpak"),w.replace(p,graphics="evil"),w.replace(p,locale="bad")]:
            with self.assertRaises(ValueError):
                bad.validate()

    def test_one_ip_only(self):
        with patch.object(w.shutil,"which",side_effect=lambda name:"/bin/"+name),patch.object(w.sp,"run") as run:
            run.return_value=sp.CompletedProcess([],0,b"ok")
            for bad in ("--help","host","127.0.0.1;echo bad","224.0.0.1","0.0.0.0","::/0"):
                with self.assertRaises(w.Problem):
                    w.route_check(bad,True)
            run.assert_not_called()
            w.route_check("192.0.2.1")
            self.assertEqual(run.call_args.args[0],["/bin/ip","route","get","192.0.2.1"])
            self.assertEqual(run.call_count,1)
            w.route_check("2001:db8::1",True)
            self.assertEqual(run.call_args.args[0],["/bin/ping","-n","-c","1","-W","2","2001:db8::1"])

    def test_device_holder(self):
        a,b=pty.openpty()
        self.addCleanup(os.close,a)
        self.addCleanup(os.close,b)
        device=w.Device("com","Port",os.ttyname(b)).checked()
        with sp.Popen(["/usr/bin/sleep","10"],pass_fds=(b,)) as child:
            try:
                self.assertTrue(any(f"PID {child.pid}" in r for r in w.process_holders(device)))
            finally:
                child.terminate()
        with self.assertRaises(w.Problem):
            w.process_holders(w.replace(device,identity=()))

    def test_dpi_and_fonts_backup(self):
        self.wine.write_text(STUB)
        msg=w.tool_setup(self.m,120,w.BackupProgress())
        self.assertIn("120 DPI",msg)
        self.assertIn("LogPixels",(self.p/"mock-reg").read_text())
        w.tool_setup(self.m,"corefonts",w.BackupProgress())
        self.assertEqual(len(w.list_backups()[0]),2)
        self.assertEqual(json.loads((self.p/"install-args").read_text()),["-q","corefonts"])
        with self.assertRaises(w.Problem):
            w.tool_setup(self.m,"-q",w.BackupProgress())

    def test_driver_assistance(self):
        path=Path(self.program.exe).with_suffix(".sys")
        path.touch()
        self.assertIn(path.name," ".join(w.dependencies(self.m,self.program.exe).notes))
        self.assertIn("driver",w.find_causes("err:winedevice: Failed to load driver"))

    def test_evac_script_existing_install_and_copy(self):
        path=write_pe(self.p/w.EVAC_EXE,cor=3)
        path.with_suffix(".exe.config").write_text(
            '<configuration><startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.5"/></startup></configuration>')
        env=dict(os.environ,WINEPREFIX=str(self.p))
        script=ROOT/"tools/evac-fix.sh"
        data=json.loads(sp.check_output([script],env=env))
        self.assertTrue(data["components"][0]["offer"])
        self.assertFalse(w.list_backups()[0])
        with self.assertRaises(w.Problem):
            w.evac_copy(self.m,w.BackupProgress())
        win=self.p/"drive_c/windows"
        for name in ("msvcr100_clr0400.dll","mscoree.dll"):
            write_pe(win/"syswow64"/name,dll=True)
        write_pe(win/"Microsoft.NET/Framework/v4.0.30319/clr.dll",dll=True)
        (self.p/"system.reg").write_text(r'''#arch=win64
[Software\\Wow6432Node\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full]
"Install"=dword:00000001
"Release"=dword:0005c615
''')
        self.wine.write_text(STUB)
        result=json.loads(sp.check_output([script,"--apply-copy"],env=env))
        dest=Path(result["prefix"])
        self.assertNotEqual(dest,self.p)
        self.assertFalse((self.p/"mock-reg").exists())
        db=json.loads((dest/"mock-reg").read_text())
        self.assertEqual(db[w.EVAC_DEFAULTS]["Version"],["REG_SZ","win2k3"])
        self.assertEqual(db[w.EVAC_DEFAULTS+r"\DllOverrides"]["msvcr100_clr0400"][1],"native")
        self.assertEqual(db[w.EVAC_OVERRIDES]["mscoree"][1],"native")
        self.assertEqual(db[w.EVAC_OVERRIDES]["*msvcr100"][1],"native,builtin")
        self.assertEqual(len(w.list_backups()[0]),1)
