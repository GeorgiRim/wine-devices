"""Use fixture runners. The actual Windows API smoke test is in wine_smoke.py."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_devices import ROOT, w, write_pe


RUNNER = r'''#!/usr/bin/python3
import hashlib,os,sys
from pathlib import Path
exe=Path(sys.argv[1])
assert exe.name=="wine-probe.exe" and not exe.is_symlink()
assert hashlib.sha256(exe.read_bytes()).hexdigest()==os.environ['TEST_HASH']
assert os.environ['WINEDEBUG']=="-all"
assert os.environ['WINEPREFIX']==os.environ['TEST_PREFIX']
assert not os.environ.get("WINEARCH")
assert all(name in ("COM3","LPT1","P:","HID:1234:ABCD") for name in sys.argv[2:])
for name in sys.argv[2:]:
    print("WD1",name,"OK",{"COM3":1,"LPT1":0,"P:":2,"HID:1234:ABCD":3}[name])
'''


class WindowsProbe(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.p=self.root/"Префикс 1"
        (self.p/"drive_c").mkdir(parents=True)
        (self.p/"dosdevices").mkdir()
        (self.p/"system.reg").write_text("WINE REGISTRY Version 2\n#arch=win64\n")
        self.loader=self.root/"wine"
        self.loader.write_text(RUNNER)
        self.loader.chmod(0o700)
        self.m=w.Manager(self.p,str(self.loader))
        env=patch.dict(os.environ,TEST_HASH=w.PROBE_FILES["win64"][1],
                       TEST_PREFIX=str(self.p),WINEARCH="win32")
        env.start()
        self.addCleanup(env.stop)

    def test_helpers_and_install(self):
        with patch.dict(os.environ,XDG_DATA_HOME=str(self.root/"install")):
            w.install()
        for arch,machine in (("win32","I386"),("win64","AMD64")):
            path=self.root/"install"/w.APP/"probe"/w.PROBE_FILES[arch][0]
            self.assertEqual(path.read_bytes(),w.probe_bytes(arch))
            pe,is_dll=w.pe_header(path)
            self.assertIn(machine,pe)
            self.assertFalse(is_dll)

    def test_cli_and_architectures(self):
        for arch in ("win32","win64"):
            (self.p/"system.reg").write_text("#arch="+arch+"\n")
            env=dict(os.environ,TEST_HASH=w.PROBE_FILES[arch][1])
            r=sp.run([sys.executable,str(ROOT/"wine-devices-gnome.py"),"--prefix",str(self.p),
                      "--wine",str(self.loader),"--probe","com3","P:","HID:1234:abcd","LPT1","COM3"],
                     capture_output=True,env=env,check=True)
            data=json.loads(r.stdout)
            self.assertEqual(data["arch"],arch)
            self.assertEqual([x["value"] for x in data["results"]],[1,2,3,0])
            self.assertNotIn(str(self.p),r.stdout.decode())
            self.assertEqual(list((self.p/"drive_c").iterdir()),[])
            self.assertFalse(self.m.state.exists())

    def test_invalid_queries_never_execute(self):
        with patch.object(w.sp,"run") as proc:
            for names in [[],["COM0"],["COM256"],["LPT03"],["COM3\n"],["P:\\"],["C:/private"],
                          ["HID 1234:ABCG"],["HID:1234:ABCD/1"],["COM٣"],["--help"],
                          ["COM"+str(i) for i in range(1,34)]]:
                with self.assertRaises(w.Problem,msg=repr(names)):
                    w.run_probe(self.m,names)
            proc.assert_not_called()

    def test_untrusted_or_missing_binary(self):
        with patch.object(w.sp,"run") as proc,patch.object(w,"probe_folder",return_value=self.root):
            with self.assertRaises(w.Problem):
                w.run_probe(self.m,["COM3"])
            (self.root/"wine-probe.exe").write_bytes(b"fake")
            with self.assertRaisesRegex(w.Problem,"сумма"):
                w.run_probe(self.m,["COM3"])
            (self.p/"system.reg").write_text("missing architecture")
            with self.assertRaisesRegex(w.Problem,"архитектур"):
                w.run_probe(self.m,["COM3"])
            proc.assert_not_called()

    def test_protocol_rejects_bad_or_surplus_data(self):
        for raw in [b"WD1 COM4 OK 1",b"WD1 COM3 OK -1",b"WD1 COM3 OK 2",b"WD1 COM3 ERR 0",
                    b"WD1 COM3 ERR 4294967296",b"WD1 COM3 OK 0\nsecret", b"secret"*900,
                    b"WD1 COM3 OK 1\nWD1 COM3 OK 1",b"WD1 COM3 OK 1\x00"]:
            with self.assertRaises(w.Problem) as ex:
                w.parse_probe(raw,("COM3",))
            self.assertNotIn("secret",str(ex.exception))
        row,=w.parse_probe(b"WD1 COM3 ERR 5\r\n",("COM3",))
        self.assertTrue(row.error)
        self.assertIn("не определена",row.description())
        self.assertNotIn("не найдено",row.description())

    def test_results_distinguish_fixed_disk_hid_and_port(self):
        fixed,removable,interfaces,port=w.parse_probe(
            b"WD1 P: OK 3\nWD1 E: OK 2\nWD1 HID:1234:ABCD OK 2\nWD1 COM3 OK 0\n",
            ("P:","E:","HID:1234:ABCD","COM3"))
        self.assertIn("winecfg",fixed.advice())
        self.assertIn("несъёмный",fixed.description())
        self.assertEqual(removable.description(),"съёмный диск")
        self.assertIn("экземпляр",interfaces.advice())
        self.assertIn("не найдено",port.description())

    def test_flatpak_checks_visible_copy_and_cleans_up_on_error(self):
        pr=w.replace(self.m.profile,kind="flatpak",runner="soda")
        self.m.profile=self.m.reg.profile=pr
        def run(cmd,**kwargs):
            self.assertNotIn("--device=all",cmd)
            self.assertIn("--command=/runner/bin/wine",cmd)
            target=Path(cmd[-2])
            self.assertTrue(target.is_relative_to(self.p/"drive_c"))
            self.assertEqual(target.read_bytes(),w.probe_bytes("win64"))
            raise sp.TimeoutExpired(cmd,45)
        with patch.object(w.Profile,"check"),patch.object(w,"runner_path",return_value="/runner/bin/wine"), \
             patch.object(w.shutil,"which",return_value="/usr/bin/flatpak"),patch.object(w.sp,"run",side_effect=run), \
             patch.object(w,"sandbox_status",return_value=["read","read"]) as sandbox:
            with self.assertRaisesRegex(w.Problem,"45 секунд"):
                w.run_probe(self.m,["P:"])
            sandbox.assert_called_once()
            self.assertFalse(list((self.p/"drive_c").iterdir()))

    def test_drive_unplug_before_or_during_probe(self):
        volume=self.root/"vol"
        volume.mkdir()
        d=w.folder_device(volume)
        self.m.apply(d,"P:",self.m.plan(d,"P:",d.path))
        states=w.resolve_assignments([d],self.m.history(),w.existing_links(self.p))
        queries=w.device_queries(d,states)
        self.assertEqual(queries,{"P:":d.path})
        arch,rows,flat=w.probe_device(self.m,d,queries)
        self.assertEqual((arch,rows[0].value,flat),("win64",2,None))
        self.assertFalse(list(volume.iterdir()))
        def unlink(*args):
            (self.p/"dosdevices/p:").unlink()
            return "win64",rows
        with patch.object(w,"run_probe",side_effect=unlink) as proc:
            for i in range(2):
                with self.assertRaisesRegex(w.Problem,"изменилось"):
                    w.probe_device(self.m,d,queries)
            proc.assert_called_once()
        self.assertFalse(w.device_queries(d,w.resolve_assignments([d],self.m.history(),{})))

    def test_unchanged_number_reused_by_another_device(self):
        path=self.root/"hidraw0"
        path.touch()
        d=w.Device("hid","Fake HID",str(path),"1234:ABCD").checked()
        with patch.object(w,"run_probe") as proc:
            path.rename(self.root/"old")
            path.touch()
            with self.assertRaisesRegex(w.Problem,"отключено"):
                w.probe_device(self.m,d,w.device_queries(d,{}))
            proc.assert_not_called()

    def test_profile_requires_removable_and_checks_again_after_probe(self):
        volume=self.root/"data"
        volume.mkdir()
        d=w.folder_device(volume)
        self.m.apply(d,"P:",self.m.plan(d,"P:",d.path))
        rule=self.m.history()["P:"]["rule"]
        exe=write_pe(self.p/"drive_c/Tool.exe")
        profile=w.SavedProgram("Tool",str(self.p),"wine","",str(self.loader),str(exe),{"P:":rule})
        with patch.object(w,"run_probe") as api,patch.object(w,"start_program") as start:
            w.check_program(self.m,profile)
            api.assert_not_called()
            profile=w.replace(profile,bindings={"P:":dict(rule,api="removable")})
            api.return_value=("win64",(w.ProbeResult("P:",3),))
            with self.assertRaisesRegex(w.Problem,"несъёмный"):
                w.check_program(self.m,profile,True)
            api.return_value=("win64",(w.ProbeResult("P:",5,True),))
            with self.assertRaisesRegex(w.Problem,"не определена"):
                w.check_program(self.m,profile,True)
            api.return_value=("win64",(w.ProbeResult("P:",2),))
            info,_=w.check_program(self.m,profile)
            self.assertIn("P: · съёмный",info.text())
            def unplug(*_):
                (self.p/"dosdevices/p:").unlink()
                return "win64",(w.ProbeResult("P:",2),)
            api.side_effect=unplug
            with self.assertRaises(w.Problem):
                w.check_program(self.m,profile,True)
            start.assert_not_called()
        self.assertFalse(list(volume.iterdir()))

    def test_probe_requirements(self):
        for name,value,expected in [("COM5",1,True),("COM5",0,False),("HID:1234:ABCD",0,False),
                                     ("HID:1234:ABCD",2,True),("E:",3,False),("E:",2,True)]:
            self.assertEqual(w.ProbeResult(name,value).meets_requirement(),expected)
            self.assertFalse(w.ProbeResult(name,5,True).meets_requirement())
