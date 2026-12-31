import os
import unittest
from unittest.mock import patch

import test_devices
from test_devices import w


class Programs(unittest.TestCase):
    def setUp(self):
        self.fx = test_devices.Prefix("test_roundtrip")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        env = patch.dict(os.environ,XDG_CONFIG_HOME=str(self.fx.root/"config"))
        env.start()
        self.addCleanup(env.stop)
        self.m = self.fx.manager
        self.d = w.replace(self.fx.dev,vidpid="1234:5678",serial="1111",interface="01",discovered=True)
        self.nodes = [self.d]
        scan = patch.object(w,"scan",side_effect=lambda:self.nodes.copy())
        scan.start()
        self.addCleanup(scan.stop)
        self.h = self.fx.bind(d=self.d)
        exe = self.fx.prefix/"drive_c/ITC.EVAC.exe"
        test_devices.write_pe(exe,cor=1)
        self.program = w.SavedProgram("Рабочий",str(self.fx.prefix),"wine","",str(self.fx.wine),
                                      str(exe),{"COM3":self.h["rule"]})

    def test_readonly_and_launch(self):
        m=self.m
        before=m.state.read_bytes()
        with patch.object(w,"start_program",return_value="started") as launch, \
             patch.object(m.reg,"write") as write, patch.object(w,"permissions") as grant:
            result,checked=w.check_program(m,self.program)
            self.assertEqual(checked["COM3"],self.d.path)
            launch.assert_not_called()
            self.assertEqual(w.check_program(m,self.program,True)[0],"started")
            launch.assert_called_once_with(m.profile,str(self.fx.wine),self.program.exe,
                                           trace=False,save=False,inspected=result)
            write.assert_not_called()
            grant.assert_not_called()
        self.assertEqual(m.state.read_bytes(),before)

    def test_store_stale_and_delete(self):
        data={self.program.name:self.program}
        w.save_programs({},data)
        self.assertEqual(w.load_programs(),data)
        self.assertEqual(w.programs_file().stat().st_mode & 0o777,0o600)
        with self.assertRaises(w.Problem):
            w.save_programs({},{})
        w.save_programs(data,{})
        self.assertEqual(w.load_programs(),{})
        self.assertEqual(self.m.history()["COM3"],self.h)

    def test_conflict_blocks_launch(self):
        with patch.object(w,"start_program") as launch:
            for d in (w.replace(self.d,serial="other"),w.replace(self.d,rights="none"),None):
                self.nodes[:]=[d] if d else []
                with self.assertRaises(w.Problem):
                    w.check_program(self.m,self.program,True)
            self.nodes[:]=[self.d]
            self.m.reg.write("COM3","/dev/ttyS1")
            with self.assertRaisesRegex(w.Problem,"расходятся"):
                w.check_program(self.m,self.program,True)
            launch.assert_not_called()

    def test_other_program_same_slot(self):
        other = w.replace(self.program,name="Другой",bindings={"COM3":dict(self.h["rule"],serial="other")})
        with patch.object(w,"start_program") as launch:
            with self.assertRaisesRegex(w.Problem,"другой прибор"):
                w.check_program(self.m,other,True)
            launch.assert_not_called()

    def test_unplug_while_verifying(self):
        def remove(*_):
            self.nodes.clear()
            return {"COM3":self.d.path}
        with patch.object(self.m.reg,"snapshot",side_effect=remove),patch.object(w,"start_program") as launch:
            with self.assertRaises(w.Problem):
                w.check_program(self.m,self.program,True)
            launch.assert_not_called()

    def test_flatpak_stops_before_wine(self):
        pr = w.profile_for(self.fx.prefix,"flatpak")
        manager = w.Manager(self.fx.prefix,profile=pr)
        p = w.replace(self.program,kind="flatpak",loader="")
        with patch.object(w,"sandbox_status",return_value=["missing"]), \
             patch.object(w,"start_program") as launch,patch.object(manager.reg,"run") as query:
            with self.assertRaisesRegex(w.Problem,"Flatpak"):
                w.check_program(manager,p,True)
            query.assert_not_called()
            launch.assert_not_called()

    def test_flatpak_alias_help_checks_direct_path(self):
        pr = w.profile_for(self.fx.prefix,"flatpak")
        alias="/dev/serial/by-id/adapter"
        with patch.object(w,"sandbox_status",return_value=["missing","rw"]) as visibility:
            with self.assertRaisesRegex(w.Problem,"Напрямую"):
                w.check_destination(pr,self.d,alias)
            visibility.assert_called_once_with(pr,[alias,self.d.path])

    def test_exe_only(self):
        p = w.replace(self.program,bindings={})
        with patch.object(self.m.reg,"run") as query:
            w.check_program(self.m,p)
            query.assert_not_called()
        with self.assertRaises(w.Problem):
            w.check_program(self.m,w.replace(p,exe=p.exe+".exe"))
