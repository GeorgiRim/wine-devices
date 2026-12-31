"""Conflicts, identity rules and non-destructive recovery in disposable prefixes."""
import os
import unittest
from unittest.mock import patch
import test_devices
from test_devices import w


def item(d, path=None):
    target = path or d.path
    return dict(label=d.title, path=d.path, target=target, before=None, link=None, pending=False,
                after=None if d.kind=="drive" else "1" if d.kind=="hid" else target,
                rule=w.match_rule(d,target))


class Resolution(unittest.TestCase):
    def setUp(self):
        self.a = w.Device("com","A","/dev/ttyUSB0","1234:ABCD","ABC",interface="00",
                          rights="rw",identity=(12,1,1))
        self.b = w.replace(self.a,path="/dev/ttyUSB1",serial="DEF",identity=(12,2,2))
        self.h = {"COM3":item(self.a)}
        self.links = {"COM3":self.a.path}

    def state(self,*devices,reg=None):
        return w.resolve_assignments(devices,self.h,self.links,reg)["COM3"]

    def test_move_link(self):
        self.links["COM3"] = self.b.path
        a=self.state(self.a,self.b)
        self.assertEqual(a.state,"conflict")
        self.assertEqual(a.related,(self.a,self.b))
        for d in (self.a,self.b):
            self.assertEqual(w.slots_for(d,self.h,self.links),[])

    def test_missing_pending_external(self):
        self.assertEqual(self.state().state,"missing")
        self.h["COM3"]["pending"]=True
        self.assertEqual(self.state(self.a).state,"pending")
        self.h.clear()
        a=self.state(self.a)
        self.assertEqual(a.state,"external")
        self.assertIsNone(a.item)
        self.links.clear()
        self.assertEqual(self.state(self.a,reg={"COM3":self.a.path}).state,"external")

    def test_registry(self):
        self.assertFalse(self.state(self.a).checked)
        for value in (None,self.b.path):
            a=self.state(self.a,self.b,reg={"COM3":value})
            self.assertEqual(a.state,"registry")
            self.assertFalse(a.active)

    def test_serial_and_interface(self):
        for d in (w.replace(self.a,serial="DEF"),w.replace(self.a,interface="02"),
                  w.replace(self.a,vidpid="1234:5555")):
            self.assertEqual(self.state(d).state,"changed")
        elsewhere=w.replace(self.b,serial=self.a.serial)
        self.assertEqual(self.state(elsewhere).state,"moved")
        self.assertEqual(self.state(self.a,elsewhere).state,"ambiguous")
        self.assertEqual(self.state(self.a,w.replace(elsewhere,interface="02")).state,"active")

    def test_by_id_and_socket(self):
        for prefix in ("by-id","by-path"):
            alias="/dev/serial/"+prefix+"/test"
            d=w.replace(self.a,aliases=(alias,),serial="ABC" if prefix=="by-id" else "")
            self.h["COM3"]=item(d,alias)
            self.links["COM3"]=alias
            self.assertTrue(self.state(w.replace(d,path=self.b.path,identity=self.b.identity)).active)
            self.assertFalse(self.state(w.replace(d,aliases=())).active)
            self.assertFalse(self.state(w.replace(d,vidpid="FFFF:FFFF")).active)

    def test_direct_path_session(self):
        d=w.replace(self.a,serial="")
        self.h["COM3"]=item(d)
        self.assertTrue(self.state(d).active)
        self.assertFalse(self.state(w.replace(d,identity=(12,1,3))).active)
        with patch.object(w,"SESSION","new"):
            self.assertEqual(self.state(d).state,"unverified")

    def test_mounted_not_directory(self):
        disk=w.Device("drive","USB","/media/DISK",mounted=True,volume_uuid="1234",
                      rights="rw",identity=(9,1,0),serial="DRIVE")
        folder=w.replace(disk,mounted=False,volume_uuid="",serial="")
        def resolve(*nodes):
            return w.resolve_assignments(nodes,{"E:":item(disk)},{"E:":disk.path})["E:"]
        self.assertEqual(resolve(folder).state,"unmounted")
        self.assertEqual(resolve(w.replace(disk,volume_uuid="changed")).state,"changed")
        self.assertEqual(resolve(w.replace(disk,serial="other")).state,"changed")
        self.assertEqual(resolve(disk,w.replace(disk,path="/media/clone",serial="different")).state,"ambiguous")
        self.assertTrue(resolve(disk).active)
        a=w.resolve_assignments([folder],{"E:":item(folder)},{"E:":folder.path})["E:"]
        self.assertTrue(a.active)

    def test_private_summary(self):
        d=w.replace(self.a,title="Personal name",serial="SECRET",path="/home/user/SECRET")
        state=w.resolve_assignments([d],{"COM2":item(d)},{"COM2":d.path})
        text=w.safe_report(w.profile_for("/home/user/PRIVATE"),d,state)
        self.assertIn("COM2",text)
        for sensitive in ["SECRET","/home","Personal name","PRIVATE"]:
            self.assertNotIn(sensitive,text)


class Recovery(unittest.TestCase):
    def setUp(self):
        self.fixture=test_devices.Prefix("test_roundtrip")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.manager=self.fixture.manager
        self.d=w.replace(self.fixture.dev,vidpid="0403:6001",serial="A100",discovered=True)

    def test_old_journal_no_automatic_adoption(self):
        m=self.manager
        with patch.object(w,"scan",return_value=[self.d]):
            saved=self.fixture.bind(d=self.d)
            saved.pop("rule")
            m.save({"COM3":saved})
            links=w.existing_links(m.prefix)
            state=w.resolve_assignments([self.d],m.history(),links)["COM3"]
            self.assertEqual(state.state,"legacy")
            self.assertEqual(m.history()["COM3"],saved)
            m.identify("COM3",saved,self.d)
            updated=m.history()["COM3"]
            self.assertEqual(updated["rule"]["serial"],"A100")
            self.assertEqual(updated["before"],saved["before"])
            m.undo("COM3",updated)
            self.assertFalse(os.path.lexists(m.dos/"com3"))

    def test_swap_while_confirming(self):
        m=self.manager
        with patch.object(w,"scan",return_value=[self.d]):
            plan=m.plan(self.d,"COM3",self.d.path)
        with patch.object(w,"scan",return_value=[w.replace(self.d,serial="B200")]):
            with self.assertRaises(w.Problem):
                m.apply(self.d,"COM3",plan)
        self.assertEqual(m.history(),{})
        self.assertIsNone(m.reg.read("COM3"))

    def test_duplicates_refused_before_writing(self):
        duplicate=w.replace(self.d,path="/dev/other")
        with patch.object(w,"scan",return_value=[self.d,duplicate]):
            with self.assertRaises(w.Problem):
                self.manager.plan(self.d,"COM3",self.d.path)
        self.assertEqual(self.manager.history(),{})

    def test_prefix_replaced_while_confirming(self):
        m=self.manager
        with patch.object(w,"scan",return_value=[self.d]):
            plan=m.plan(self.d,"COM3",self.d.path)
            m.dos.rename(m.dos.with_name("old"))
            m.dos.mkdir()
            with self.assertRaisesRegex(w.Problem,"dosdevices"):
                m.apply(self.d,"COM3",plan)
        self.assertEqual(m.history(),{})
        self.assertEqual(list(m.dos.iterdir()),[])

    def test_registry_only(self):
        self.manager.reg.write("LPT7","/dev/lp0")
        self.assertEqual(self.manager.reg.snapshot(["COM1"]),{"COM1":None,"LPT7":"/dev/lp0"})

    def test_move_then_restore_original(self):
        import pty
        x,y=pty.openpty()
        self.addCleanup(os.close,x)
        self.addCleanup(os.close,y)
        fresh=w.replace(self.d,path=os.ttyname(y)).checked()
        m=self.manager
        with patch.object(w,"scan",return_value=[self.d]):
            old=self.fixture.bind(d=self.d)
        with patch.object(w,"scan",return_value=[fresh]):
            m.move("COM3",old,fresh,fresh.path)
        self.assertEqual(m.reg.read("COM3"),fresh.path)
        self.assertEqual(m.link("COM3"),fresh.path)
        m.undo("COM3",m.history()["COM3"])
        self.assertIsNone(m.link("COM3"))
        self.assertIsNone(m.reg.read("COM3"))

    def test_interrupted_move(self):
        m=self.manager
        old=self.fixture.bind()
        moving=dict(old,moving_to="/dev/ttyUSB10",pending=True)
        m.save({"COM3":moving})
        m.reg.write("COM3",moving["moving_to"])
        m.undo("COM3",moving)
        self.assertEqual(m.history()["COM3"],old)
        self.assertEqual(m.reg.read("COM3"),old["target"])
