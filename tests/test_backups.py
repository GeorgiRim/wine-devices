"""Offline recovery tests. Everything lives under a fresh temporary HOME."""
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess as sp
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from test_devices import ROOT, w, write_pe


class Backups(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, HOME=tmp.name, XDG_DATA_HOME=tmp.name+"/data",
                         XDG_CONFIG_HOME=tmp.name+"/cfg", WINEPREFIX="")
        env.start()
        self.addCleanup(env.stop)
        self.p = self.root/".wine-presta-native"
        self.disk = self.root/"Внешний диск"
        self.disk.mkdir()
        (self.disk/"outside.txt").write_text("outside")
        self.mounts = self.root/"mountinfo"
        self.mounts.touch()
        table = patch.object(w,"MOUNTS",self.mounts)
        table.start()
        self.addCleanup(table.stop)
        self.dest = self.root/"Восстановлено"
        self.exe = write_pe(self.p/"drive_c/Program Files (x86)/LPA/ITC.EVAC.exe",cor=1)
        self.exe.chmod(0o755)
        self.dos = self.p/"dosdevices"
        self.dos.mkdir()
        (self.dos/"c:").symlink_to("../drive_c")
        (self.dos/"z:").symlink_to("/")
        (self.dos/"com3").symlink_to("/dev/tty-missing")
        (self.dos/"p:").symlink_to(self.disk)
        (self.p/"drive_c/internal").symlink_to(self.exe)
        (self.p/"system.reg").write_text(r"""WINE REGISTRY Version 2
#arch=win64
[Software\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full] 0
"Release"=dword:0005c615
"Install"=dword:00000001
[Software\\Wine\\Ports]
"COM3"="/dev/tty-missing"
[System\\CurrentControlSet\\Services\\WineBus\\Devices\\1234/ABCD]
"HidRaw"=dword:00000001
""")
        (self.p/"user.reg").write_text(r"""[Software\\Wine\\AppDefaults\\ITC.EVAC.exe] 1796805653
"Version"="win2k3"
[Software\\Wine\\AppDefaults\\ITC.EVAC.exe\\DllOverrides] 1796805653
"msvcr100_clr0400"="native"
[Software\\Wine\\DllOverrides]
"mscoree"="native"
[Software\\Example]
"Password"="Not in the index"
""")
        (self.p/"winetricks.log").write_text("vcrun2010\nvcrun2008\n")
        self.manager = w.Manager(self.p,str(self.root/"missing-wine"))

    def backup(self):
        return w.create_backup(self.manager,"EVAC работает")

    def test_roundtrip_offline_and_links(self):
        with patch.object(w.sp,"run",side_effect=AssertionError("cannot execute the loader")):
            b = self.backup()
            self.assertEqual(w.compare_backup(b,self.manager),[])
            self.assertEqual(w.list_backups(),([b],0))
            self.assertEqual(b.settings[".NET v4 Full · Release"],"378389")
            self.assertEqual(b.settings["WineBus · 1234/abcd · hidraw"],"1")
            self.assertEqual(b.settings["Порты Wine · COM3"],"/dev/tty-missing")
            self.assertEqual(b.settings["Winetricks"],"vcrun2008, vcrun2010")
            self.assertNotIn("Not in the index",(b.folder/"info.json").read_text())
            self.assertEqual(b.folder.stat().st_mode & 0o777,0o700)
            for path in b.folder.iterdir():
                self.assertEqual(path.stat().st_mode & 0o777,0o600)
            with tarfile.open(b.folder/"prefix.tar.gz") as arc:
                self.assertTrue(arc.getmember("dosdevices/z:").issym())
                self.assertFalse(any("outside.txt" in path for path in arc.getnames()))
            (self.p/"user.reg").write_text("")
            dest = w.restore_backup(b,self.dest)
        self.assertTrue(w.prefix_ok(dest))
        self.assertEqual((self.p/"user.reg").read_text(),"")
        self.assertIn("win2k3",(dest/"user.reg").read_text())
        self.assertEqual((dest/"dosdevices/z:").readlink(),Path("/"))
        self.assertEqual((dest/"dosdevices/c:").resolve(),dest/"drive_c")
        self.assertEqual((dest/"dosdevices/p:").resolve(),self.disk)
        self.assertEqual((dest/"dosdevices/com3").readlink(),Path("/dev/tty-missing"))
        exe = dest/self.exe.relative_to(self.p)
        self.assertEqual((dest/"drive_c/internal").resolve(),exe)
        self.assertEqual(exe.read_bytes(),self.exe.read_bytes())
        self.assertNotEqual(exe.stat().st_ino,self.exe.stat().st_ino)
        self.assertEqual(stat.S_IMODE(exe.stat().st_mode),0o755)
        self.assertEqual((self.disk/"outside.txt").read_text(),"outside")

    def test_diff_evac_and_changed_loader(self):
        loader = self.root/"wine"
        loader.write_text("#!/bin/sh\nexit 1\n")
        loader.chmod(0o700)
        self.manager.reg.loader = str(loader)
        b = self.backup()
        reg = self.p/"user.reg"
        reg.write_text(reg.read_text().replace("win2k3","win10").replace("native","builtin"))
        loader.write_text("#!/bin/sh\nexit 2\n")
        (self.dos/"com3").unlink()
        (self.dos/"d:").symlink_to(self.disk)
        diff = {k:(a,c) for k,a,c in w.compare_backup(b,self.manager)}
        self.assertEqual(diff["itc.evac.exe · Windows"],("win2k3","win10"))
        self.assertEqual(diff["itc.evac.exe · DLL · msvcr100_clr0400"],("native","builtin"))
        self.assertEqual(diff["Ссылка · COM3"],("/dev/tty-missing",None))
        self.assertEqual(diff["Ссылка · D:"],(None,str(self.disk)))
        self.assertIn("Загрузчик · SHA-256",diff)

    def test_restore_with_original_missing_and_program_copies(self):
        folder = self.p/"drive_c/Data"
        folder.mkdir()
        d = w.folder_device(folder)
        self.manager.apply(d,"D:",self.manager.plan(d,"D:",d.path))
        p = w.SavedProgram("EVAC",str(self.p),"wine","","",str(self.exe),
                           {"D:":dict(self.manager.history()["D:"]["rule"],access="rw")})
        other = w.replace(p,name="Другая",prefix=str(self.root/"other"))
        external = w.replace(p,name="Вне папки",exe=str(self.root/"Other.exe"))
        w.save_programs({},{v.name:v for v in (p,other,external)})
        b = self.backup()
        self.assertEqual(len(b.profiles),2)
        shutil.rmtree(self.p)
        self.assertFalse(self.p.exists())
        dest = w.restore_backup(b,self.dest)
        self.assertEqual(w.load_programs()["EVAC"],p)
        self.assertEqual(w.copy_backup_programs(b,dest),1)
        copy = w.load_programs()["EVAC · копия"]
        self.assertEqual(copy.exe,str(dest/self.exe.relative_to(self.p)))
        self.assertEqual(copy.bindings["D:"]["path"],str(dest/"drive_c/Data"))
        self.assertEqual((dest/"dosdevices/d:").resolve(),dest/"drive_c/Data")
        self.assertEqual(w.Manager(dest).history()["D:"]["target"],str(dest/"drive_c/Data"))
        self.assertEqual(w.load_programs()["EVAC"],p)
        self.assertEqual(w.load_programs()["Другая"],other)
        self.assertFalse(self.p.exists())

    def test_never_replace_an_existing_directory_or_link(self):
        b = self.backup()
        self.dest.mkdir()
        link = self.root/"broken"
        link.symlink_to(self.root/"another")
        for path in (self.dest,self.p,self.p/"snapshot",link,b.folder/"restore"):
            with self.assertRaises(w.Problem):
                w.restore_backup(b,path)
        self.assertTrue(link.is_symlink())
        self.assertEqual(list(self.dest.iterdir()),[])
        with self.assertRaises(FileExistsError):
            w.publish_new(self.p,self.dest)
        self.assertTrue(self.exe.is_file())

    def test_detect_same_size_corruption_before_restore(self):
        b = self.backup()
        f = b.folder/"prefix.tar.gz"
        with f.open("r+b") as out:
            out.write(b"BAD")
        with self.assertRaisesRegex(w.Problem,"SHA-256"):
            w.restore_backup(b,self.dest)
        self.assertFalse(self.dest.exists())
        (b.folder/"info.json").write_text("{}")
        self.assertEqual(w.list_backups(),([],1))

    def test_partial_restore_and_cancellation(self):
        b = self.backup()
        for action in (lambda p:w.create_backup(self.manager,"Вторая",p),
                       lambda p:w.restore_backup(b,self.dest,p)):
            progress = w.BackupProgress()
            progress.cancel.set()
            with self.assertRaisesRegex(w.Problem,"отменена"):
                action(progress)
        with patch.object(w,"publish_new",side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                w.restore_backup(b,self.dest)
        self.assertFalse(list(self.root.glob(".restoring-*")))
        self.assertFalse(self.dest.exists())
        self.assertEqual(w.list_backups(),([b],0))

    def test_reject_unsafe_members(self):
        b = self.backup()
        for i,bad in enumerate(("../outside","/tmp/wine-devices-outside","a/../../outside",
                                "link/outside","link","a/./file")):
            stage = self.root/f"stage{i}"
            stage.mkdir()
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf,mode="w:gz") as archive:
                link = tarfile.TarInfo("link")
                link.type,link.linkname = tarfile.SYMTYPE,str(self.disk)
                archive.addfile(link)
                archive.addfile(tarfile.TarInfo(bad))
            buf.seek(0)
            with self.assertRaises(w.Problem):
                w.unpack_prefix(buf,b,stage,self.dest,w.BackupProgress())
            self.assertFalse((self.disk/"outside").exists())
            self.assertFalse((self.root/"outside").exists())

    def test_symlinked_archive_or_store_refused(self):
        b = self.backup()
        archive = b.folder/"prefix.tar.gz"
        archive.rename(self.root/"stolen")
        archive.symlink_to(self.root/"stolen")
        with self.assertRaises((OSError,w.Problem)):
            w.restore_backup(b,self.dest)
        self.assertEqual(w.list_backups(),([],1))
        w.backup_home().rename(self.root/"vault")
        w.backup_home().symlink_to(self.root/"vault")
        with self.assertRaises(w.Problem):
            self.backup()
        with self.assertRaises(w.Problem):
            w.load_backup("../not-an-id")

    def test_busy_prefix_nested_mount_and_fifo(self):
        with patch.object(w,"wine_running",return_value=True):
            with self.assertRaisesRegex(w.Problem,"используется"):
                self.backup()
        self.mounts.write_text(f"21 20 8:1 / {self.p}/drive_c 0 - ext4 /dev/example rw\n")
        with self.assertRaisesRegex(w.Problem,"монтирования"):
            self.backup()
        self.mounts.write_bytes(b"")
        os.mkfifo(self.p/"fifo")
        with self.assertRaisesRegex(w.Problem,"Специальный"):
            self.backup()
        self.assertEqual(w.list_backups(),([],0))

    def test_mutation_detected_no_partial_snapshot(self):
        original = w.stream_hash
        def change(*args):
            (self.p/"user.reg").write_text("changed")
            return original(*args)
        with patch.object(w,"stream_hash",side_effect=change):
            with self.assertRaisesRegex(w.Problem,"изменился"):
                self.backup()
        self.assertFalse(list(w.backup_home().iterdir()))

    def test_delete_is_explicit_and_scoped(self):
        a,b = self.backup(),self.backup()
        w.remove_backup(a)
        self.assertEqual(w.list_backups(),([b],0))
        self.assertTrue(self.exe.exists())
        (b.folder/"unrelated").touch()
        with self.assertRaises(w.Problem):
            w.remove_backup(b)
        self.assertTrue((b.folder/"unrelated").exists())

    def test_flatpak_bottle_runner_and_distinct_destination(self):
        base = next(base for tag,base in w.bottle_roots() if tag=="flatpak")
        path = base/"bottles"/"Test"
        path.parent.mkdir(parents=True)
        self.p.rename(path)
        (path/"bottle.yml").write_text("Name: Config\nRunner: soda-11.0\n")
        b = w.create_backup(w.Manager(path),"Bottles")
        self.assertEqual(b.settings["Раннер"],"soda-11.0")
        with self.assertRaises(w.Problem):
            w.restore_backup(b,path.parent/"duplicate")
        dest = w.restore_backup(b,w.restore_default(b))
        self.assertFalse(dest.is_relative_to(path.parent))
        self.assertEqual(w.profile_for(dest,"flatpak").runner,"soda-11.0")

    def test_cli_roundtrip(self):
        def run(*args):
            data = sp.check_output([sys.executable,str(ROOT/"wine-devices-gnome.py"),*args])
            return json.loads(data)
        key = run("--prefix",str(self.p),"--backup","Копия")["id"]
        self.assertEqual(run("--backups")["backups"][0]["id"],key)
        self.assertEqual(run("--prefix",str(self.p),"--compare",key)["changes"],[])
        self.assertEqual(run("--restore",key,"--to",str(self.dest))["restored"],str(self.dest))
