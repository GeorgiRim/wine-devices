"""Installation monitor tests. No Windows binaries or remote traffic."""
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from test_devices import w

SETUP = r'''#!/usr/bin/python3
import json,os,socket,sys,time
from pathlib import Path
p=Path(os.environ["WINEPREFIX"])
assert list((Path(os.environ["XDG_DATA_HOME"])/"wine-devices-gnome/backups").glob("*/prefix.tar.gz"))
(p/"drive_c/Installed").mkdir()
(p/"drive_c/Installed/App.exe").write_text(json.dumps(sys.argv[1:]))
(p/"user.reg").write_text('[Software\\\\Test] 171717\n"Secret"="not in the report"\n')
sock=socket.socket()
sock.bind(("127.0.0.1",0))
sock.listen()
(p/"started").write_text(str(sock.getsockname()[1]))
time.sleep(.35)
(p/"finished").touch()
'''


class Monitor(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home=Path(tmp.name)
        env=patch.dict(os.environ,HOME=tmp.name,XDG_DATA_HOME=str(home/"data"),XDG_CONFIG_HOME=str(home/"config"))
        env.start()
        self.addCleanup(env.stop)
        self.p=home/"Тестовый префикс"
        (self.p/"drive_c").mkdir(parents=True)
        (self.p/"dosdevices").mkdir()
        (self.p/"dosdevices/c:").symlink_to("../drive_c")
        (self.p/"system.reg").write_text("#arch=win64\n")
        self.loader=home/"wine"
        self.loader.write_text(SETUP)
        self.loader.chmod(0o700)
        self.m=w.Manager(self.p,str(self.loader))
        self.exe=home/"App setup.exe"
        self.exe.touch()
        self.progress=w.MonitorProgress()

    def install(self,copy=False):
        return w.monitor_install(self.m,w.installer_selection(self.m,self.exe),copy,self.progress,.04)

    def test_setup_in_copy_observes_loopback_and_hides_values(self):
        report=self.install(True)
        self.assertNotEqual(report.prefix,self.p)
        self.assertFalse((self.p/"started").exists())
        self.assertIn("Код загрузчика 0",report.status)
        self.assertIn(r"C:\Installed\App.exe",str(" ".join(report.files)))
        self.assertIn(r"HKCU\Software\Test"," ".join(report.registry))
        self.assertIn("Secret · REG_SZ"," ".join(report.registry))
        self.assertNotIn("not in the report",repr(report))
        port=(report.prefix/"started").read_text()
        self.assertTrue(any("LISTEN" in r and "127.0.0.1:"+port in r for r in report.network))
        self.assertFalse(report.warnings)
        self.assertEqual(w.load_backup(report.backup).source,str(self.p))

    def test_msi_argv_and_no_shell(self):
        self.exe=self.exe.with_name("test ; $HOME.msi")
        self.exe.touch()
        report=self.install()
        self.assertEqual(report.prefix,self.p)
        self.assertEqual(json.loads((self.p/"drive_c/Installed/App.exe").read_text()),
                         ["msiexec.exe","/i",str(self.exe)])

    def test_hives_and_links(self):
        reg=self.p/"userdef.reg"
        reg.write_text('[Test] 10\n@="hidden"\n"A"=hex:01,\\\n  02\n"B"=dword:00000001\n')
        directory=self.p/"drive_c/removed"
        directory.mkdir()
        (self.p/"drive_c/external").symlink_to(self.p.parent)
        old=w.installation_snapshot(self.m)
        (self.p.parent/"outside").touch()
        reg.write_text('[Test] 20\n"A"=hex:01,02\n"B"=dword:00000002\n[New] 20\n')
        directory.rmdir()
        files,registry,warnings=w.snapshot_changes(old,w.installation_snapshot(self.m))
        self.assertFalse(warnings)
        self.assertEqual(len(files),1)
        self.assertIn("Удалено",files[0])
        self.assertEqual(len(registry),3)
        self.assertIn("B · REG_DWORD"," ".join(registry))
        self.assertIn("по умолчанию"," ".join(registry))
        self.assertNotIn("hidden",repr(registry))

    def test_partial_snapshot_does_not_report_spurious_registry_deletions(self):
        reg=self.p/"user.reg"
        reg.write_text('[Test] 10\n@="hidden"\n')
        old=w.installation_snapshot(self.m)
        reg.unlink()
        reg.symlink_to(self.exe)
        _,registry,warnings=w.snapshot_changes(old,w.installation_snapshot(self.m))
        self.assertFalse(registry)
        self.assertTrue(warnings)

    def test_cancel_before_start_and_detect_changed_file(self):
        self.progress.request_cancel()
        with patch.object(w.sp,"Popen") as run:
            with self.assertRaises(w.Problem):
                self.install()
            selection=w.installer_selection(self.m,self.exe)
            self.exe.write_bytes(b"change")
            with self.assertRaises(w.Problem):
                w.monitor_install(self.m,selection,True,w.MonitorProgress())
            run.assert_not_called()

    def test_manual_end_does_not_kill_installer(self):
        def stop():
            for _ in range(150):
                if (self.p/"started").exists():
                    self.progress.request_cancel()
                    return
                time.sleep(.02)
        t=threading.Thread(target=stop)
        t.start()
        report=self.install()
        t.join(4)
        self.assertTrue(report.warnings)
        self.assertIn("работает",report.status)
        for _ in range(100):
            if (self.p/"finished").exists():
                break
            time.sleep(.02)
        self.assertTrue((self.p/"finished").is_file())

    def test_real_udp_filtered_by_prefix(self):
        with sp.Popen(["/usr/bin/python3","-c",
                 'import socket,time;s=socket.socket(type=socket.SOCK_DGRAM);s.bind(("127.0.0.1",0));'
                 'print(s.getsockname()[1],flush=True);time.sleep(6)'],
                env=dict(os.environ,WINEPREFIX=str(self.p)),stdout=sp.PIPE,text=True) as child:
            try:
                port=child.stdout.readline().strip()
                self.assertTrue(any("UDP" in s and "127.0.0.1:"+port in s for s in w.prefix_connections(self.p)))
                self.assertFalse(w.prefix_connections(self.p.parent))
            finally:
                child.terminate()

    def test_ipv6_and_ipv4(self):
        import sys
        for ip in ("127.0.0.1","::1","2001:db8::1"):
            raw=socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET,ip)
            source="".join("%08x"%int.from_bytes(raw[i:i+4],sys.byteorder) for i in range(0,len(raw),4))
            self.assertEqual(w.proc_endpoint(source+":01BB"),("["+ip+"]" if ":" in ip else ip)+":443")

    def test_refuse_non_setup_bottles_wrong_drive(self):
        invalid=self.exe.with_suffix(".sh")
        invalid.touch()
        with self.assertRaises(w.Problem):
            w.installer_selection(self.m,invalid)
        for kind in ("flatpak","native"):
            with self.assertRaises(w.Problem):
                w.installer_selection(w.Manager(self.p,profile=w.profile_for(self.p,kind)),self.exe)
        (self.p/"dosdevices/c:").unlink()
        with self.assertRaises(w.Problem):
            self.install()

    def test_installer_hints(self):
        self.assertEqual(w.installer_kind("Test-setup_5.exe"),"setup")
        self.assertEqual(w.installer_kind("package.MSI"),"msi")
        self.assertFalse(w.installer_kind("uninstall.exe"))
        self.assertFalse(w.installer_kind("ITC.EVAC.exe"))

    def test_command_line_monitor_always_copies(self):
        from test_devices import ROOT
        import sys
        cmd=[sys.executable,str(ROOT/"wine-devices-gnome.py"),"--prefix",str(self.p),"--wine",str(self.loader)]
        rows=json.loads(sp.check_output([*cmd,"--connections"]))
        self.assertEqual(rows,[])
        result=sp.run([*cmd,"--monitor-install",str(self.exe)],capture_output=True,timeout=12,check=True)
        report=json.loads(result.stdout)
        self.assertNotEqual(report["prefix"],str(self.p))
        self.assertEqual(report["code"],0)
        self.assertTrue(report["files"])
        self.assertTrue(report["registry"])
        self.assertFalse((self.p/"started").exists())
