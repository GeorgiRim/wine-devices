import importlib.util
import struct
import os, pty, sys, tempfile, unittest, json, stat, tty
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).absolute().parent.parent
spec=importlib.util.spec_from_file_location('devices',ROOT/'wine-devices-gnome.py')
w=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=w
spec.loader.exec_module(w)


def write_pe(path,x64=False,dll=False,cor=None):
    """Synthetic PE headers. Tests never execute the fixture."""
    data=bytearray(1024)
    data[:2]=b'MZ'
    struct.pack_into('<I',data,60,128)
    data[128:132]=b'PE\0\0'
    opt=152
    size=240 if x64 else 224
    struct.pack_into('<HH12xHH',data,132,0x8664 if x64 else 0x14c,1,size,0x2002 if dll else 2)
    struct.pack_into('<H',data,opt,0x20b if x64 else 0x10b)
    directory=112 if x64 else 96
    struct.pack_into('<I',data,opt+directory-4,16)
    struct.pack_into('<III',data,opt+size+12,0x2000,512,512)
    if cor is not None:
        struct.pack_into('<II',data,opt+directory+14*8,0x2000,72)
        struct.pack_into('<I12xI',data,512,72,cor)
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(data)
    return path

# Executable test double. No Wine is installed on the CI machine.
STUB=r'''#!/usr/bin/python3
import sys,os,json
from pathlib import Path
prefix=Path(os.environ["WINEPREFIX"])
assert sys.argv[1]=="reg.exe"
db=prefix/"mock-reg"
reg=json.loads(db.read_text()) if db.exists() else {}
cmd,key,*args=sys.argv[2:]
key=key.replace("HKLM\\","HKEY_LOCAL_MACHINE\\",1)
if cmd=="query":
    if (prefix/"fail-read").exists(): sys.exit(5)
    keys=set(["HKEY_LOCAL_MACHINE\\Software\\Wine","HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\WineBus",
              "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Enum","HKEY_LOCAL_MACHINE\\HARDWARE\\DEVICEMAP"])
    for k in reg:
        while "\\" in k:
            keys.add(k)
            k=k.rsplit("\\",1)[0]
    if key not in keys:
        print("reg: Unable to find the specified registry key")
        sys.exit(1)
    print(key)
    for n,(t,v) in reg.get(key,{}).items():
        print("    "+n+"    "+t+"    "+("0x%x"%int(v) if t=="REG_DWORD" else v))
    for k in keys:
        if k.rsplit("\\",1)[0]==key: print(k)
else:
    assert args[0]=="/v" and args[-1]=="/f"
    if (prefix/"no-write").exists(): sys.exit(3)
    if cmd=="add":
        assert args[2]=="/t" and args[4]=="/d"
        reg.setdefault(key,{})[args[1]]=[args[3],args[5]]
    elif cmd=="delete":
        del reg[key][args[1]]
    else: raise ValueError()
    db.write_text(json.dumps(reg))
'''

class Prefix(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.prefix=self.root/"Префикс с пробелами"
        self.dos=self.prefix/"dosdevices"
        self.dos.mkdir(parents=True)
        (self.prefix/"drive_c").mkdir()
        (self.prefix/"system.reg").touch()
        self.wine=self.root/"wine"
        self.wine.write_text(STUB)
        self.wine.chmod(0o700)
        self.manager=w.Manager(self.prefix,str(self.wine))
        self.peer,self.fd=pty.openpty()
        self.addCleanup(os.close,self.peer)
        self.addCleanup(os.close,self.fd)
        self.path=os.ttyname(self.fd)
        self.dev=w.Device("com","Тестовый порт",self.path).checked()

    def bind(self,s="COM3",d=None):
        d=d or self.dev
        plan=self.manager.plan(d,s,d.path)
        self.manager.apply(d,s,plan)
        return self.manager.history()[s]

    def test_roundtrip(self):
        tty.setraw(self.fd)
        saved=self.bind()
        f=self.dos/"com3"
        self.assertEqual(self.manager.reg.read("COM3"),self.path)
        # Real bidirectional traffic only between disposable pseudo-terminals.
        fd=os.open(f,os.O_NOCTTY|os.O_RDWR|os.O_NONBLOCK)
        try:
            os.write(self.peer,b"hello")
            self.assertEqual(os.read(fd,5),b"hello")
            os.write(fd,b"test")
            self.assertEqual(os.read(self.peer,4),b"test")
        finally: os.close(fd)
        w.Manager(self.prefix,str(self.wine)).undo("COM3",saved)
        self.assertFalse(os.path.lexists(f))
        self.assertEqual(self.manager.reg.read("COM3"),None)

    def test_old(self):
        self.manager.reg.write("COM3","/dev/ttyS2")
        (self.dos/"com3").symlink_to("/dev/ttyS2")
        saved=self.bind()
        self.manager.undo("COM3",saved)
        self.assertEqual(os.readlink(self.dos/"com3"),"/dev/ttyS2")
        self.assertEqual(self.manager.reg.read("COM3"),"/dev/ttyS2")

    def test_external_change(self):
        saved=self.bind()
        self.manager.reg.write("COM3","/dev/ttyACM5")
        with self.assertRaises(w.Problem): self.manager.undo("COM3",saved)
        self.assertEqual(self.manager.reg.read("COM3"),"/dev/ttyACM5")

    def test_file(self):
        (self.dos/"com3").write_text("keepme")
        with self.assertRaises(w.Problem): self.bind()
        self.assertEqual((self.dos/"com3").read_text(),"keepme")

    def test_plan_changed(self):
        plan=self.manager.plan(self.dev,"COM3",self.path)
        (self.dos/"com3").symlink_to("/dev/ttyS3")
        with self.assertRaises(w.Problem):self.manager.apply(self.dev,"COM3",plan)
        self.assertEqual(os.readlink(self.dos/"com3"),"/dev/ttyS3")

    def test_write_fail(self):
        (self.prefix/"no-write").touch()
        with self.assertRaises(w.Problem):self.bind()
        self.assertEqual(self.manager.history(),{})
        self.assertFalse(os.path.lexists(self.dos/"com3"))

    def test_restore_after_partial(self):
        with patch.object(self.manager,"set_link",side_effect=[OSError("IO"),None]):
            with self.assertRaises(OSError): self.bind()
        self.assertEqual(self.manager.reg.read("COM3"),None)
        self.assertEqual(self.manager.history(),{})

    def test_read_fail(self):
        (self.prefix/"fail-read").touch()
        with self.assertRaises(w.Problem):self.bind()
        self.assertFalse((self.prefix/"mock-reg").is_file())

    def test_hid(self):
        d=w.Device("hid","Интерфейс",self.path,"0ABC:1234").checked()
        key="HID "+d.vidpid
        self.manager.reg.write(key,"0")
        saved=self.bind(key,d)
        self.assertEqual(self.manager.reg.read(key),"1")
        self.assertIn("0ABC/1234",w.reg_key(key)[0])
        self.assertFalse(list(self.dos.iterdir()))
        self.manager.undo(key,saved)
        self.assertEqual(self.manager.reg.read(key),"0")

    def test_drive(self):
        p=self.root/"Проект 5%"; p.mkdir()
        d=w.folder_device(p)
        saved=self.bind("E:",d)
        self.assertEqual(os.readlink(self.dos/"e:"),str(p))
        p.rmdir()
        self.manager.undo("E:",saved)
        self.assertFalse(os.path.lexists(self.dos/"e:"))
        for s in ("Z:","C:","..","../../com3","com1","COM0","COM999","COM1:","HID 00AC:11\\X"):
            with self.assertRaises(w.Problem): w.port_type(s)
        (self.dos/"d::").symlink_to("/dev/sdb")
        with self.assertRaises(w.Problem):self.bind("D:",w.folder_device(self.root))

    def test_sysfs(self):
        dev=self.root/"dev"; dev.mkdir()
        fs=self.root/"sys"
        usb=fs/"bus/usb/devices/1-3"; usb.mkdir(parents=True)
        for k,v in {"busnum":"1","devnum":"2","idVendor":"1a86","idProduct":"7523","serial":"RU730",
                    "product":"USB Serial","manufacturer":"Test"}.items():
            (usb/k).write_text(v)
        with patch.object(w,"DEV",dev),patch.object(w,"SYS",fs),patch.object(w,"mount_paths",return_value=[]):
            found=w.scan()
            self.assertEqual((found[0].kind,found[0].path),("usb",str(dev/"bus/usb/001/002")))
            node=dev/"ttyUSB0";node.symlink_to(self.path)
            byid=dev/"serial/by-id/usb-RU730";byid.parent.mkdir(parents=True);byid.symlink_to(node)
            entry=fs/"class/tty/ttyUSB0";entry.mkdir(parents=True)
            (entry/"device").symlink_to(usb)
            x=w.scan()
            self.assertEqual(len(x),1)
            self.assertEqual((x[0].kind,x[0].vidpid,x[0].serial,x[0].paths[0]),("com","1A86:7523","RU730",str(byid)))

    def test_lpt(self):
        saved=self.bind("LPT2",w.replace(self.dev,kind="lpt"))
        self.assertEqual(os.readlink(self.dos/"lpt2"),self.path)
        self.manager.undo("LPT2",saved)
        self.assertFalse(os.path.lexists(self.dos/"lpt2"))

if __name__=="__main__":unittest.main()
