import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_components as fixtures
from test_devices import w, write_pe


class Trial(unittest.TestCase):
    def setUp(self):
        fixture=fixtures.Components("test_static_and_delayed_imports")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.m=fixture.manager
        self.root=fixture.p
        self.exe=fixture.exe
        self.wine=fixture.loader
        self.fx=fixture

    def trial(self,program=None):
        return w.trial_dependencies(self.m,self.fx.plan(),("vcrun2010",),w.BackupProgress(),program)

    def test_depth_cycle_and_delayed(self):
        fixtures.imports(self.exe,"Vendor.dll")
        fixtures.imports(self.exe.parent/"Vendor.dll","Brand.dll",dll=True)
        fixtures.imports(self.exe.parent/"Brand.dll","Vendor.dll","VCOMP90.dll",dll=True,delay=True)
        plan=self.fx.plan()
        self.assertEqual(len(plan.needs),1)
        self.assertIn("vendor.dll → brand.dll → отложенный vcomp90.dll",plan.needs[0].evidence)
        self.assertEqual(plan.needs[0].verb,"vcrun2008")
        (self.exe.parent/"Vendor.dll").touch()
        with self.assertRaises(w.Problem):
            w.install_dependencies(self.m,plan,["vcrun2008"],w.BackupProgress())

    def test_local_wrong_bitness_blocks_offer(self):
        write_pe(self.exe.parent/"msvcr100.dll",x64=True,dll=True)
        need=next(x for x in self.fx.plan().needs if x.verb=="vcrun2010")
        self.assertTrue(need.unresolved)
        self.assertFalse(need.offer)
        self.assertIn("I386",need.state)

    def test_winetricks_record_is_not_proof(self):
        _,msg,error=w.install_dependencies(self.m,self.fx.plan(),["vcrun2010"],w.BackupProgress())
        self.assertFalse(error)
        self.assertIn("msvcr100.dll",msg)
        self.assertIn("msvcp100.dll",msg)

    def test_evac_both_branches_and_physical_files(self):
        path=write_pe(self.exe.with_name("ITC.EVAC.exe"),cor=1)
        path.with_suffix(".exe.config").write_text(
            '<configuration><startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.5"/></startup></configuration>')
        win=self.root/"drive_c/windows"
        for x64 in (False,True):
            folder=win/("system32" if x64 else "syswow64")
            for name in ("msvcr100_clr0400.dll","mscoree.dll"):
                write_pe(folder/name,dll=True,x64=x64)
            write_pe(win/"Microsoft.NET"/("Framework64" if x64 else "Framework")/"v4.0.30319/clr.dll",
                     dll=True,x64=x64)
        reg=self.root/"system.reg"
        block=r'''[Software\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full]
"Install"=dword:00000001
"Release"=dword:0005c615
'''
        reg.write_text("#arch=win64\n"+block)
        need=w.dependencies(self.m,path).needs[0]
        self.assertFalse(need.offer)
        self.assertTrue(need.unresolved)
        self.assertIn("Wow6432Node",need.state)
        reg.write_text(reg.read_text()+block.replace("Microsoft",r"Wow6432Node\\Microsoft"))
        self.assertFalse(w.dependencies(self.m,path).needs[0].unresolved)
        (win/"syswow64/msvcr100_clr0400.dll").unlink()
        self.assertIn("msvcr100_clr0400.dll",w.dependencies(self.m,path).needs[0].state)

    def test_trial_leaves_original_and_profiles_untouched(self):
        before=w.walk_prefix(self.root,w.BackupProgress())
        trial=self.trial()
        self.assertNotEqual(trial.prefix,self.root)
        self.assertEqual(before,w.walk_prefix(self.root,w.BackupProgress()))
        self.assertTrue((trial.prefix/"install-args").exists())
        self.assertEqual(w.load_programs(),{})
        with patch.object(w,"start_program",return_value="test") as launch:
            self.assertEqual(w.launch_trial(trial),"test")
            self.assertEqual(launch.call_args.args[0].path,trial.prefix)
        name=w.save_trial(trial)
        self.assertEqual(w.load_programs()[name].prefix,str(trial.prefix))
        self.assertNotEqual(w.save_trial(trial),name)

    def test_trial_rejects_modified_copy(self):
        trial=self.trial()
        Path(trial.program.exe).write_bytes(b"replaced")
        with patch.object(w,"start_program") as launch:
            with self.assertRaises(w.Problem):
                w.launch_trial(trial)
            with self.assertRaises(w.Problem):
                w.save_trial(trial)
            launch.assert_not_called()

    def test_failure_does_not_offer_launch(self):
        with patch.dict(os.environ,TEST_FAIL="1"):
            trial=self.trial()
        self.assertIn("sample failed",trial.error)
        with self.assertRaises(w.Problem):
            w.launch_trial(trial)
        self.assertFalse((self.root/"install-args").exists())

    def test_external_exe_rejected(self):
        external=fixtures.imports(self.root.parent/"external.exe","msvcr100.dll")
        with self.assertRaises(w.Problem):
            w.trial_dependencies(self.m,w.dependencies(self.m,external),["vcrun2010"],w.BackupProgress())
        self.assertFalse(w.list_backups()[0])

    def test_trial_keeps_device_requirements(self):
        rule=w.match_rule(w.folder_device(str(self.exe.parent)),str(self.exe.parent))
        p=w.SavedProgram("Custom",str(self.root),"wine","",str(self.wine),str(self.exe),{"P:":rule})
        w.save_programs({},{p.name:p})
        trial=self.trial(p)
        self.assertEqual(trial.program.bindings["P:"]["path"],str(Path(trial.program.exe).parent))
        with patch.object(w,"start_program") as launch:
            with self.assertRaisesRegex(w.Problem,"P:"):
                w.launch_trial(trial)
            launch.assert_not_called()

    def test_plan_replaced_on_restore(self):
        restore=w.restore_backup
        def changed(*args):
            target=restore(*args)
            self.wine.touch()
            return target
        with patch.object(w,"restore_backup",side_effect=changed),patch.object(w,"run_winetricks") as run:
            with self.assertRaisesRegex(w.Problem,"изменились"):
                self.trial()
            run.assert_not_called()
