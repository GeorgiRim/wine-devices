"""Static dependency analysis and a fully local stand-in for Winetricks."""
import json
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_devices import ROOT, w, write_pe


def imports(path,*names,x64=False,delay=False,dll=False):
    """Populate an import directory and name RVAs in the test PE section."""
    data = bytearray(write_pe(path,x64=x64,dll=dll).read_bytes())
    directory = 152+(112 if x64 else 96)
    width = 32 if delay else 20
    struct.pack_into("<II",data,directory+8*(13 if delay else 1),0x2000,width*(1+len(names)))
    cursor = 768
    for i,name in enumerate(names):
        start = 512+width*i
        if delay:
            struct.pack_into("<I",data,start,1)
        struct.pack_into("<I",data,start+(4 if delay else 12),0x2000+cursor-512)
        text = name.encode("ascii")+b"\0"
        data[cursor:cursor+len(text)] = text
        cursor += len(text)
    path.write_bytes(data)
    return path


TRICKS = r'''#!/usr/bin/python3
import sys,os,json
from pathlib import Path
p=Path(os.environ["WINEPREFIX"])
assert "WINEARCH" not in os.environ
assert os.environ["WINE"]==str(p.parent/"wine")
assert sys.argv[1]=="-q"
assert list((Path(os.environ["XDG_DATA_HOME"])/"wine-devices-gnome/backups").glob("*/prefix.tar.gz"))
(p/"install-args").write_text(json.dumps(sys.argv[1:]))
(p/"winetricks.log").write_text("\n".join(sys.argv[2:])+"\n")
if os.environ.get("TEST_FAIL"):
    print("sample failed")
    sys.exit(7)
'''


class Components(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home=Path(tmp.name)
        self.p=home/"Тестовый префикс"
        self.exe=self.p/"drive_c/App/Config.exe"
        imports(self.exe,"MSVCR100.dll","MSVCP100.dll","D3DCompiler_47.dll")
        (self.p/"dosdevices").mkdir()
        (self.p/"dosdevices/c:").symlink_to("../drive_c")
        (self.p/"system.reg").write_text("#arch=win64\n")
        self.loader=home/"wine"
        self.loader.write_text("#!/bin/sh\nexit 1\n")
        self.loader.chmod(0o700)
        self.tool=home/"winetricks"
        self.tool.write_text(TRICKS)
        self.tool.chmod(0o700)
        self.manager=w.Manager(self.p,str(self.loader))
        env=patch.dict(os.environ,HOME=tmp.name,PATH=tmp.name+":/usr/bin:/bin",WINEPREFIX="/not/here",
                       WINEARCH="win32",XDG_DATA_HOME=str(home/"data"),XDG_CONFIG_HOME=str(home/"config"))
        env.start()
        self.addCleanup(env.stop)

    def plan(self,missing=()):
        return w.dependencies(self.manager,self.exe,missing)

    def test_static_and_delayed_imports(self):
        with patch.object(w.sp,"run",side_effect=AssertionError("not offline")):
            plan=self.plan()
            self.assertEqual([x.verb for x in plan.needs],["d3dcompiler_47","vcrun2010"])
            self.assertIn("msvcr100.dll",plan.needs[1].evidence)
            self.assertIn("msvcp100.dll",plan.needs[1].evidence)
            imports(self.exe,"VCRUNTIME140_1.dll","mfc90u.dll",x64=True,delay=True)
            self.assertEqual([x.verb for x in self.plan().needs],["vcrun2008","vcrun2022"])
            self.assertFalse((self.p/"install-args").exists())

    def test_real_pe_files_and_invalid_rva(self):
        for name in ("wine-probe.exe","wine-probe32.exe"):
            dlls=set()
            w.pe_header(ROOT/"probe"/name,dlls)
            self.assertEqual(dlls,{"setupapi.dll","hid.dll","msvcrt.dll","kernel32.dll"})
        raw=bytearray(self.exe.read_bytes())
        struct.pack_into("<I",raw,524,0xffffff00)
        self.exe.write_bytes(raw)
        with self.assertRaises(w.Problem):
            self.plan()

    def test_nearby_files_and_architecture(self):
        imports(self.exe,"App.dll","MSVCR100.dll","d3dcompiler_47.dll")
        imports(self.exe.parent/"App.dll","msvcr120.dll",dll=True)
        write_pe(self.exe.parent/"MSVCR100.DLL",dll=True)
        system=self.p/"drive_c/windows"
        write_pe(system/"system32/d3dcompiler_47.dll",dll=True,x64=True)
        self.assertEqual([x.verb for x in self.plan().needs if x.offer],["d3dcompiler_47","vcrun2013"])
        write_pe(system/"syswow64/d3dcompiler_47.dll",dll=True)
        self.assertEqual([x.verb for x in self.plan().needs if x.offer],["vcrun2013"])

    def test_dotnet_evac_no_replacement(self):
        self.exe=write_pe(self.exe.with_name("ITC.EVAC.exe"),cor=1)
        self.exe.with_suffix(".exe.config").write_text(
            '<configuration><startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.5"/></startup></configuration>')
        clean=self.plan().needs[0]
        self.assertEqual(clean.verb,"dotnet45")
        self.assertTrue(clean.offer)
        self.assertFalse(clean.checked)
        reg=self.p/"system.reg"
        reg.write_text(reg.read_text()+r'''[Software\\Wow6432Node\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full]
"Install"=dword:00000001
"Release"=dword:0005c615
''')
        installed=self.plan().needs[0]
        self.assertIn("378389",installed.state)
        self.assertFalse(installed.offer)
        self.assertIsNone(w.dll_verb("msvcr100_clr0400.dll"))
        reg.write_text("#arch=win64\n")
        write_pe(self.p/"drive_c/windows/Microsoft.NET/Framework/v4.0.30319/clr.dll",dll=True)
        self.assertFalse(self.plan().needs[0].offer)

    def test_runtime_evidence_and_unmapped_vendor_dll(self):
        imports(self.exe,"kernel32.dll")
        record=w.LaunchRecord("one","x","wine","trace",0,2000,53,"",
            "err:module:import_dll Library MissingVendor.dll not found",("import",),dll="msvcp90.dll")
        plan=self.plan(w.diagnostic_dlls(record))
        self.assertEqual([n.verb for n in plan.needs],["vcrun2008"])
        self.assertTrue(any("missingvendor.dll" in note for note in plan.notes))
        self.assertFalse(w.diagnostic_dlls(w.replace(record,mode="import")))
        self.assertFalse(self.plan(("untrusted;touch.exe",)).needs)

    def test_installer_is_pinned_to_prefix_and_backup_precedes_changes(self):
        saved,status,tail=w.install_dependencies(self.manager,self.plan(),["vcrun2010"],w.BackupProgress())
        self.assertFalse(tail)
        self.assertEqual(json.loads((self.p/"install-args").read_text()),["-q","vcrun2010"])
        self.assertEqual(saved.source,str(self.p))
        self.assertFalse(any(n.offer and n.verb=="vcrun2010" for n in self.plan().needs))
        recovered=w.restore_backup(saved,self.p.parent/"restore")
        self.assertFalse((recovered/"install-args").exists())
        self.assertFalse((recovered/"winetricks.log").exists())

    def test_failures_do_not_claim_success(self):
        with patch.dict(os.environ,TEST_FAIL="1"):
            saved,message,log=w.install_dependencies(self.manager,self.plan(),["vcrun2010"],w.BackupProgress())
            self.assertIn("кодом 7",message)
            self.assertIn("sample failed",log)
            self.assertEqual(w.load_backup(saved.key),saved)

    def test_cancel_between_backup_and_installer(self):
        progress = w.BackupProgress()
        create = w.create_backup
        def finish(*args,**kwargs):
            saved = create(*args,**kwargs)
            progress.request_cancel()
            return saved
        with patch.object(w,"create_backup",side_effect=finish):
            with self.assertRaisesRegex(w.Problem,"отменена"):
                w.install_dependencies(self.manager,self.plan(),["vcrun2010"],progress)
        self.assertFalse(progress.installing)
        self.assertFalse((self.p/"install-args").exists())
        self.assertEqual(len(w.list_backups()[0]),1)
        running = w.BackupProgress()
        running.start_installer(["vcrun2010"])
        running.request_cancel()
        self.assertFalse(running.cancel.is_set())

    def test_no_arbitrary_verbs_no_stale_plans_no_bypassing_backup(self):
        plan=self.plan()
        with patch.object(w.sp,"run") as run:
            for selection in ([],["corefonts"],["--force"],["dotnet48"],["vcrun2010;id"]):
                with self.assertRaises(w.Problem):
                    w.install_dependencies(self.manager,plan,selection,w.BackupProgress())
            with patch.object(w,"create_backup",side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    w.install_dependencies(self.manager,plan,["vcrun2010"],w.BackupProgress())
            self.exe.touch()
            with self.assertRaisesRegex(w.Problem,"изменились"):
                w.install_dependencies(self.manager,plan,["vcrun2010"],w.BackupProgress())
            run.assert_not_called()

    def test_wrong_c_drive_and_bottles_never_use_host_installer(self):
        c=self.p/"dosdevices/c:"
        c.unlink()
        c.symlink_to("/")
        with self.assertRaisesRegex(w.Problem,"Диск C"):
            w.install_dependencies(self.manager,self.plan(),["vcrun2010"],w.BackupProgress())
        for kind in ("flatpak","native"):
            pr=w.profile_for(self.p,kind)
            m=w.Manager(self.p,profile=pr)
            plan=w.dependencies(m,self.exe)
            self.assertFalse(plan.installer)
            with self.assertRaises(w.Problem):
                w.install_dependencies(m,plan,["vcrun2010"],w.BackupProgress())
        self.assertFalse((self.p/"install-args").exists())

    def test_cli_inspects_without_modifying(self):
        result=sp.check_output([sys.executable,str(ROOT/"wine-devices-gnome.py"),
                               "--prefix",str(self.p),"--dependencies",str(self.exe)])
        self.assertIn("vcrun2010",[item["verb"] for item in json.loads(result)["components"]])
        self.assertFalse((self.p/"install-args").exists())
        self.assertEqual(w.list_backups(),([],0))
