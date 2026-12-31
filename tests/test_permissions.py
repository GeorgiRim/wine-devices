"""Проверки доступа без root. Все пути, команды udev и системные узлы изолированы."""
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from test_devices import w

class Permissions(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.backend=dict(__name__="test_permissions")
        exec(w.PERMISSION_HELPER,self.backend)
        self.backend.update(RULES=self.root, RUN=self.root/"run")
        self.rule=self.backend["rule_for"]
        self.device=w.Device("hid","Тест","/dev/hidraw0","FFFF:00FA","DEMO","Test","hid-generic",
                             (),"1-2.1","none",(10,20,30))

    def test_selective_rule(self):
        path,r=self.rule("hid","ffff:00fa","DEMO_42")
        self.assertIn('SUBSYSTEM=="hidraw"',r)
        self.assertIn('ATTRS{idVendor}=="ffff"',r)
        self.assertIn('ATTRS{idProduct}=="00fa"',r)
        self.assertIn('ATTRS{serial}=="DEMO_42"',r)
        self.assertIn('TAG+="uaccess"',r)
        self.assertNotIn("MODE",r)
        self.assertNotIn("RUN",r)
        self.assertEqual(path.parent,self.root)
        self.assertNotIn("serial",self.rule("com","ffff:00fa","")[1])
        self.assertIn('ATTR{idVendor}',self.rule("usb","ffff:00fa","")[1])

    def test_unsafe_inputs(self):
        for bad in ("..\\abc","'","1*","../usb",'\nRUN+="a"','?','x"*'):
            with self.assertRaises(ValueError):self.rule("hid","ffff:00fa",bad)
        for k,v in (("../../","ffcc:1234"),("hid","invalid"),("hid","*"),("hid","../a:dead")):
            with self.assertRaises(ValueError):self.rule(k,v,"")
        for p in ("/dev/input/event0","/dev/mem","/dev/hidraw1x","/dev/sda","/dev/hidraw2/../../etc/passwd"):
            self.assertFalse(w.may_grant(w.replace(self.device,path=p)))

    def test_check_parent(self):
        usb=self.root/"1-2"
        node=usb/"1-2:0"/"hidraw0"
        node.mkdir(parents=True)
        for k,v in (("idVendor","ffff"),("idProduct","00fa"),("serial","DEMO")):
            (usb/k).write_text(v+"\n")
        self.backend["check_usb"](node,"ffff:00fa","DEMO")
        with self.assertRaises(ValueError):self.backend["check_usb"](node,"ffff:00fa","DIFFERENT")
        with self.assertRaises(ValueError):self.backend["check_usb"](node,"ffff:00fc","DEMO")

    def test_udev_roundtrip(self):
        path,text=self.rule("hid","ffff:00fa","X")
        change=self.backend["install_rule"]
        real=Path.stat
        def stat_in_test(p,*a,**kw):
            st=real(p,*a,**kw)
            return SimpleNamespace(st_uid=0,st_mode=st.st_mode)
        calls=[]
        self.backend["run"]=lambda a:calls.append(a)
        with patch.object(Path,"stat",stat_in_test):
            change(path,text,False)
            self.assertEqual(path.read_text(),text)
            self.assertEqual(calls[0],["/usr/bin/udevadm","control","--reload-rules"])
            change(path,text,False)
            self.assertEqual(len(calls),1)
            change(path,text,True)
            self.assertFalse(path.exists())
            path.write_text("existing custom rule")
            for remove in (True,False):
                with self.assertRaises(ValueError):change(path,text,remove)
                self.assertEqual(path.read_text(),"existing custom rule")
            path.unlink()
            self.backend["run"]=lambda a:(_ for _ in ()).throw(ValueError("udevadm failed"))
            with self.assertRaises(ValueError):change(path,text,False)
            self.assertFalse(path.exists())

    def test_acl_rollback(self):
        acl=["user::rw-\ngroup::---\nother::---\n"]
        before=acl[0]
        real=Path.lstat
        def local_stat(p):
            st=real(p)
            return SimpleNamespace(st_uid=0,st_mode=st.st_mode)
        def run(args,data=None,fd=None):
            self.assertEqual(args[-1],"/proc/self/fd/8")
            self.assertEqual(fd,8)
            if args[0].endswith("getfacl"):
                return acl[0]
            if "--set-file=-" in args:
                acl[0]=data
            else:
                self.assertIn("u:1000:rw-",args)
                acl[0]+="user:1000:rw-\nmask::rw-\n"
        self.backend["run"]=run
        change=self.backend["change_acl"]
        with patch.object(Path,"lstat",local_stat):
            change(8,1000,(10,20,30),False)
            self.assertIn("user:1000:rw-",acl[0])
            acl[0]+="external\n"
            with self.assertRaises(ValueError):change(8,1000,(10,20,30),True)
            acl[0]=acl[0].replace("external\n","")
            change(8,1000,(10,20,30),True)
            self.assertEqual(acl[0],before)

    def test_pkexec_request(self):
        with patch.object(w,"device_numbers",return_value=self.device.identity),patch.object(Path,"is_file",return_value=True), \
             patch.object(w.sp,"run",return_value=SimpleNamespace(returncode=0)) as run,patch.object(w,"access",return_value="rw"):
            w.permissions(self.device,"remember")
            argv=run.call_args.args[0]
            self.assertEqual(argv[:6],["/usr/bin/pkexec","--disable-internal-agent","/usr/bin/python3","-I","-S","-c"])
            self.assertEqual(argv[7:],["remember","hid","/dev/hidraw0","10","20","30","ffff:00fa","DEMO","1"])
            self.assertNotIn("shell",run.call_args.kwargs)

    def test_duplicate_serial_does_not_prompt(self):
        first=w.replace(self.device,discovered=True)
        second=w.replace(first,path="/dev/hidraw1")
        with patch.object(w,"device_numbers",return_value=first.identity), \
             patch.object(w,"scan",return_value=[first,second]),patch.object(w.sp,"run") as proc:
            for action in ("once","remember"):
                with self.assertRaisesRegex(w.Problem,"Несколько совпадений"):
                    w.permissions(first,action)
            proc.assert_not_called()

    def test_cancel_polkit(self):
        with patch.object(w,"device_numbers",return_value=self.device.identity), \
             patch.object(Path,"is_file",return_value=True), \
             patch.object(w.sp,"run",return_value=SimpleNamespace(returncode=126)) as run:
            with self.assertRaisesRegex(w.Problem,"отменён"):
                w.permissions(self.device,"once")
            run.assert_called_once()

    def test_swapped_device(self):
        with patch.object(w,"device_numbers",return_value=(10,21,30)),patch.object(w.sp,"run") as proc:
            with self.assertRaises(w.Problem):w.permissions(self.device,"once")
            proc.assert_not_called()

    def test_hid_discovery(self):
        dev=self.root/"dev";dev.mkdir()
        (dev/"hidraw0").symlink_to("/dev/null")
        node=self.root/"sys/class/hidraw/hidraw0/device";node.mkdir(parents=True)
        (node/"uevent").write_text("HID_NAME=HID test\nHID_ID=0005:0000ABCD:00001234\n")
        with patch.object(w,"DEV",dev),patch.object(w,"SYS",self.root/"sys"),patch.object(w,"mount_paths",return_value=[]):
            d=w.scan()[0]
        self.assertEqual((d.title,d.kind,d.vidpid,d.location),("HID test","hid","ABCD:1234","Bluetooth"))

    def test_reject_unprivileged_helper(self):
        with patch.object(os,"geteuid",return_value=1000):
            with self.assertRaises(ValueError):self.backend["main"]([])
