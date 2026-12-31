"""Interaction tests. Run from a GNOME session or under Xvfb as an ordinary user."""
import os
import pty
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_devices import STUB, w


def widgets(parent):
    child = parent.get_first_child()
    while child:
        yield child
        yield from widgets(child)
        child = child.get_next_sibling()


@unittest.skipUnless(os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY"), "No display")
class Window(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import gi
        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import Adw, Gio, GLib, Gtk, Pango
        for module in (Adw, Gio, GLib, Gtk, Pango):
            setattr(w, module.__name__.rsplit(".", 1)[-1], module)
        Adw.init()
        cls.app = Adw.Application(application_id=w.APP_ID+".Tests", flags=Gio.ApplicationFlags.NON_UNIQUE)
        cls.app.register(None)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        self.prefix = home/".wine"
        self.bottle = home/".var/app"/w.FLAT_ID/"data/bottles/bottles/Test"
        for p in (self.prefix, self.bottle):
            (p/"drive_c").mkdir(parents=True)
            (p/"dosdevices").mkdir()
            (p/"system.reg").touch()
        (self.bottle/"bottle.yml").write_text("Name: Приборы\nRunner: soda-test\n")
        wine = home/"wine"
        wine.write_text(STUB)
        wine.chmod(0o700)
        env = patch.dict(os.environ, HOME=str(home), WINEPREFIX=str(self.prefix),
                         XDG_CONFIG_HOME=str(home/".config"), XDG_DATA_HOME=str(home/".local/share"))
        env.start()
        self.addCleanup(env.stop)
        a, b = pty.openpty()
        self.addCleanup(os.close, a)
        self.addCleanup(os.close, b)
        self.port = os.ttyname(b)
        self.devices = [w.Device("com", "Порт", self.port).checked(),
                        w.Device("hid", "HID", self.port, "1234:ABCD").checked(),
                        w.Device("hid", "Закрыт", "/dev/hidraw0", "4444:CCCC", rights="none")]
        devices = patch.object(w, "scan", side_effect=lambda: self.devices.copy())
        devices.start()
        self.addCleanup(devices.stop)
        opts = SimpleNamespace(prefix=str(self.prefix), wine=str(wine), smoke_test=True, bottles=None)
        ui = self.ui = w.Controller(self.app, opts)
        self.errors = []
        ui.error = self.errors.append
        self.addCleanup(ui.win.close)
        ui.win.present()
        self.until(lambda: ui.win.get_mapped() and ui.ready and not ui.busy)

    def until(self, condition):
        ctx = w.GLib.MainContext.default()
        deadline = time.monotonic() + 8
        while not condition():
            ctx.iteration(False)
            if self.errors:
                raise self.errors.pop()
            if time.monotonic() > deadline:
                self.fail(f"Timeout (busy={self.ui.busy}, modal={self.ui.modal}, warning={self.ui.warning})")
            time.sleep(.005)

    def find(self, name):
        parent = self.ui.win.get_visible_dialog() or self.ui.details_scroll
        buttons = {b.get_label(): b for b in widgets(parent) if isinstance(b, w.Gtk.Button)}
        self.assertIn(name, buttons)
        return buttons[name]

    def click(self, name):
        button = self.find(name)
        self.assertTrue(button.is_sensitive())
        button.emit("clicked")

    def confirm(self, name):
        ui = self.ui
        self.until(lambda: not ui.busy and ui.win.get_visible_dialog() is not None)
        self.click(name)
        self.until(lambda: not ui.busy and not ui.modal and ui.win.get_visible_dialog() is None)

    def test_port_unplug_and_restore(self):
        ui = self.ui
        self.click("Назначить порт")
        self.confirm("Применить")
        self.assertEqual(os.readlink(self.prefix/"dosdevices/com1"), self.port)
        self.devices.clear()
        ui.refresh()
        self.until(lambda: not ui.busy)
        ui.category.set_selected(5)
        self.click("Снять назначение")
        self.confirm("Снять")
        self.assertFalse(os.path.lexists(self.prefix/"dosdevices/com1"))
        self.assertEqual(ui.history, {})

    def test_hid_search_and_cancel(self):
        ui = self.ui
        ui.search.set_text("4444:cccc")
        self.until(lambda: ui.nshown == 1)
        self.assertFalse(self.find("Включить HidRaw").is_sensitive())
        ui.search.set_text("abcd")
        self.until(lambda: ui.rows.get_selected_row().obj == self.devices[1])
        self.click("Включить HidRaw")
        self.confirm("Отмена")
        self.assertFalse(ui.manager.state.exists())
        self.click("Включить HidRaw")
        self.confirm("Применить")
        self.assertEqual(ui.manager.reg.read("HID 1234:ABCD"), "1")
        self.click("Снять HID 1234:ABCD")
        self.confirm("Снять")
        self.assertIsNone(ui.manager.reg.read("HID 1234:ABCD"))

    def test_profile_search_and_select(self):
        ui = self.ui
        ui.switcher.emit("clicked")
        dialog = ui.win.get_visible_dialog()
        find = next(c for c in widgets(dialog) if isinstance(c, w.Gtk.SearchEntry))
        confirm = self.find("Выбрать")
        find.set_text("none")
        self.until(lambda: not confirm.get_sensitive())
        find.set_text("прибор")
        self.until(confirm.get_sensitive)
        self.click("Выбрать")
        self.until(lambda: not ui.modal and ui.ready and not ui.busy)
        self.assertEqual(ui.profile.kind, "flatpak")
        self.assertEqual(ui.profile.path, self.bottle)
        self.assertEqual(ui.profile.runner, "soda-test")

    def test_create_default_requires_confirmation(self):
        ui = self.ui
        self.prefix.rename(self.prefix.with_name("backup"))
        ui.switcher.emit("clicked")
        self.click("Выбрать")
        self.until(lambda: isinstance(ui.win.get_visible_dialog(), w.Adw.AlertDialog))
        self.assertIn("Создать", ui.win.get_visible_dialog().get_heading())
        self.confirm("Отмена")
        self.assertFalse(self.prefix.exists())

    def test_folder_and_compact_layout(self):
        ui = self.ui
        ui.win.set_default_size(520, 600)
        self.until(ui.split.get_collapsed)
        directory = self.prefix.parent/"Данные с пробелами"
        directory.mkdir()
        with patch.object(ui, "choose", side_effect=lambda *args: args[-1](str(directory))):
            ui.pick_folder()
        self.until(lambda: not ui.busy and ui.split.get_show_content())
        self.click("Назначить диск")
        self.confirm("Применить")
        self.assertEqual(os.readlink(self.prefix/"dosdevices/d:"), str(directory))
        ui.focus_search()
        self.assertFalse(ui.split.get_show_content())
