"""Interaction tests. Run from a GNOME session or under Xvfb as an ordinary user."""
import os
import pty
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from test_devices import STUB, w, write_pe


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
        env = patch.dict(os.environ, HOME=str(home), WINEPREFIX=str(self.prefix), XDG_STATE_HOME=str(home/".local/state"),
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
        buttons = {b.get_label() or b.get_tooltip_text(): b for b in widgets(parent) if isinstance(b, w.Gtk.Button)}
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

    def test_monitor_prompt_cancel_and_search(self):
        ui = self.ui
        (self.prefix/"dosdevices/c:").symlink_to("../drive_c")
        exe = write_pe(self.prefix.parent/"setup.exe")
        ui.install_prompt(exe)
        dialog = ui.win.get_visible_dialog()
        switch = next(c for c in widgets(dialog) if isinstance(c,w.Adw.SwitchRow))
        self.assertTrue(switch.get_active())
        self.confirm("Отмена")
        self.assertFalse(w.list_backups()[0])
        ui.last_install = w.InstallReport("setup.exe",self.prefix,"test","Код загрузчика 0",
                                        ("C:\\Example.exe","C:\\Vendor.dll"),("HKCU · Test",),("PID 55 · UDP",))
        ui.win.lookup_action("cmd22").activate(None)
        dialog = ui.win.get_visible_dialog()
        query = next(c for c in widgets(dialog) if isinstance(c,w.Gtk.SearchEntry))
        view = next(c for c in widgets(dialog) if isinstance(c,w.Gtk.TextView))
        picker = next(c for c in widgets(dialog) if isinstance(c,w.Gtk.DropDown))
        def body():
            buf = view.get_buffer()
            return buf.get_text(*buf.get_bounds(),False)
        self.assertIn("Vendor.dll",body())
        query.set_text("example")
        self.until(lambda: "Vendor.dll" not in body())
        self.assertIn("Example.exe",body())
        picker.set_selected(2)
        query.set_text("")
        self.until(lambda: "PID 55" in body())
        self.confirm("Отмена")

    def test_components_confirm_and_restore_point(self):
        from test_components import imports, TRICKS
        ui = self.ui
        (self.prefix/"dosdevices/c:").symlink_to("../drive_c")
        (self.prefix/"system.reg").write_text("#arch=win64\n")
        tool = self.prefix.parent/"winetricks"
        tool.write_text(TRICKS)
        tool.chmod(0o700)
        exe = imports(self.prefix/"drive_c/App/Tool.exe","MSVCP100.dll")
        with patch.dict(os.environ,PATH=str(tool.parent)+":"+os.environ["PATH"]):
            ui.program_form(exe)
            self.confirm("Сохранить")
            self.click("Проверить и запустить")
            self.until(lambda: not ui.busy and ui.modal and ui.win.get_visible_dialog() is not None)
            self.assertFalse(ui.sessions)
            self.confirm("Отмена")
            self.assertFalse(w.list_backups()[0])
            self.assertFalse((self.prefix/"install-args").exists())
            self.click("Найти библиотеки…")
            self.until(lambda: not ui.busy and ui.modal and ui.win.get_visible_dialog() is not None)
            self.click("Скачать и установить")
            self.until(lambda: not ui.busy and ui.modal and ui.win.get_visible_dialog() is not None
                       and ui.win.get_visible_dialog().get_heading()=="Установка компонентов")
            self.assertIn("vcrun2010",(self.prefix/"install-args").read_text())
            self.assertEqual(len(w.list_backups()[0]),1)
            self.confirm("Закрыть")

    def test_direct_launch_can_skip_installation(self):
        from test_components import imports
        ui = self.ui
        (self.prefix/"system.reg").write_text("#arch=win64\n")
        exe = imports(self.prefix/"drive_c/App/Tool.exe","MSVCR120.dll")
        with patch.object(w,"start_program",return_value="test") as start:
            ui.launch(str(exe))
            self.until(lambda: not ui.busy and ui.modal and ui.win.get_visible_dialog() is not None)
            start.assert_not_called()
            self.confirm("Запустить без установки")
            start.assert_called_once_with(ui.profile,ui.loader,str(exe))
        self.assertFalse((self.prefix/"install-args").exists())
        self.assertFalse(w.list_backups()[0])

    def test_dotnet_requires_an_explicit_choice(self):
        from test_components import TRICKS
        ui = self.ui
        (self.prefix/"system.reg").write_text("#arch=win64\n")
        tool = self.prefix.parent/"winetricks"
        tool.write_text(TRICKS)
        tool.chmod(0o700)
        exe = write_pe(self.prefix/"drive_c/App/ITC.EVAC.exe",cor=1)
        exe.with_suffix(".exe.config").write_text(
            '<configuration><startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.5"/></startup></configuration>')
        with patch.dict(os.environ,PATH=str(tool.parent)+":"+os.environ["PATH"]):
            ui.program_form(exe)
            self.confirm("Сохранить")
            self.click("Проверить и запустить")
            self.until(lambda: not ui.busy and ui.modal and ui.win.get_visible_dialog() is not None)
            dlg = ui.win.get_visible_dialog()
            switch = next(c for c in widgets(dlg) if isinstance(c,w.Adw.SwitchRow))
            self.assertFalse(switch.get_active())
            self.assertFalse(self.find("Скачать и установить").is_sensitive())
            switch.set_active(True)
            self.assertTrue(self.find("Скачать и установить").is_sensitive())
            self.confirm("Отмена")
            self.assertFalse((self.prefix/"install-args").exists())
            self.assertFalse(ui.sessions)

    def test_backup_creation_comparison_and_restore(self):
        ui = self.ui
        reg = self.prefix/"user.reg"
        reg.write_text('[Software\\\\Wine\\\\AppDefaults\\\\ITC.EVAC.exe]\n"Version"="win2k3"\n')
        ui.win.lookup_action("cmd19").activate(None)
        self.until(lambda: ui.mode=="backups" and not ui.busy)
        self.click("Создать резервную копию…")
        self.confirm("Отмена")
        self.assertEqual(w.list_backups(),([],0))
        self.click("Создать резервную копию…")
        self.confirm("Создать")
        self.until(lambda: len(ui.backups)==1 and not ui.busy)
        reg.write_text(reg.read_text().replace("win2k3","win10"))
        self.click("Сравнить настройки")
        self.until(lambda: not ui.busy and ui.comparison)
        self.assertIn(("itc.evac.exe · Windows","win2k3","win10"),ui.comparison[2])
        self.click("Восстановить в новую папку…")
        self.confirm("Отмена")
        dest=self.prefix.parent/"new copy"
        self.click("Восстановить в новую папку…")
        entry=next(c for c in widgets(ui.win.get_visible_dialog()) if isinstance(c,w.Gtk.Entry))
        entry.set_text(str(dest))
        self.click("Восстановить")
        self.until(lambda: not ui.busy and ui.modal and ui.win.get_visible_dialog() is not None
                   and ui.win.get_visible_dialog().get_heading()=="Префикс восстановлен")
        self.assertIn("win2k3",(dest/"user.reg").read_text())
        self.assertIn("win10",reg.read_text())
        self.confirm("Открыть копию")
        self.assertEqual(ui.profile.path,dest)
        self.assertFalse(ui.sessions)
        ui.show_backups()
        self.until(lambda: not ui.busy)
        self.click("Удалить копию…")
        self.confirm("Отмена")
        self.assertEqual(len(w.list_backups()[0]),1)
        self.click("Удалить копию…")
        self.confirm("Удалить копию")
        self.assertFalse(w.list_backups()[0])
        self.assertTrue(dest.exists() and self.prefix.exists())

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

    def test_external_move_does_not_duplicate_badge(self):
        ui = self.ui
        a, b = pty.openpty()
        self.addCleanup(os.close, a)
        self.addCleanup(os.close, b)
        first = w.replace(self.devices[0], serial="A100", vidpid="0403:6001")
        other = w.Device("com", "Другой", os.ttyname(b), "0403:6001", "B200").checked()
        self.devices[:] = [first, other]
        ui.refresh()
        self.until(lambda: not ui.busy)
        self.click("Назначить порт")
        self.confirm("Применить")
        link = self.prefix/"dosdevices/com1"
        link.unlink()
        link.symlink_to(other.path)
        with patch.object(ui.manager.reg, "run", side_effect=AssertionError("background Wine")) as run:
            ui.refresh(True)
            self.until(lambda: not ui.polling)
            run.assert_not_called()
        badges = [b.get_text() for b in widgets(ui.rows) if isinstance(b, w.Gtk.Label)]
        self.assertNotIn("COM1", badges)
        ui.category.set_selected(5)
        self.assertEqual(ui.nshown, 1)
        self.assertEqual(ui.assignments["COM1"].state, "conflict")
        details = [c.get_subtitle() for c in widgets(ui.details_scroll) if isinstance(c, w.Adw.ActionRow)]
        self.assertIn(first.path, details)
        self.assertIn(other.path, details)
        self.assertEqual(os.readlink(link), other.path)
        ui.search.set_text(other.path)
        self.until(lambda: ui.nshown == 1)
        self.assertEqual(ui.manager.reg.read("COM1"), first.path)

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

    def test_hid_probe_confirm_and_preview(self):
        ui = self.ui
        ui.search.set_text("abcd")
        self.until(lambda: ui.rows.get_selected_row().obj == self.devices[1])
        first = self.devices[1]
        with patch.object(w,"run_probe",return_value=(
                "win64",(w.ProbeResult("HID:1234:ABCD",2),))) as run:
            self.click("Что видит Windows…")
            self.confirm("Отмена")
            run.assert_not_called()
            self.click("Что видит Windows…")
            self.click("Проверить")
            self.until(lambda: not ui.busy and ui.modal and ui.win.get_visible_dialog() is not None
                       and ui.win.get_visible_dialog().get_heading()=="Что видит Windows")
            run.assert_called_once_with(ui.manager,{"HID:1234:ABCD":first.path})
            with patch.object(ui,"copy") as copy:
                self.confirm("Копировать")
                report=copy.call_args[0][0]
                self.assertIn("HID:1234:ABCD",report)
                self.assertIn("интерфейсов HID · 2",report)
                for private in (self.port,str(self.prefix)):
                    self.assertNotIn(private,report)
        self.assertFalse(ui.manager.state.exists())

    def test_composite_interfaces_and_search(self):
        ui = self.ui
        self.devices[:] = [w.replace(d,parent="2-1",vidpid="1234:ABCD",interface=str(i))
                           for i,d in enumerate(self.devices)]
        self.devices.append(w.replace(self.devices[1],parent="2-2",path="/dev/hidraw7"))
        ui.refresh()
        self.until(lambda: not ui.busy)
        self.assertEqual(ui.nshown,2)
        self.assertEqual(len(ui.rows.get_selected_row().obj),3)
        self.find("Назначить порт")
        selector = next(c for c in widgets(ui.details_scroll) if isinstance(c,w.Adw.ComboRow))
        selector.set_selected(2)
        self.assertFalse(self.find("Включить HidRaw").is_sensitive())
        ui.search.set_text("hidraw0")
        self.until(lambda: ui.nshown==1)
        self.assertFalse(self.find("Включить HidRaw").is_sensitive())
        ui.category.set_selected(2)
        self.assertEqual(len(ui.rows.get_selected_row().obj),2)

    def test_recent_events_notify_without_launch_or_wine(self):
        ui = self.ui
        self.assertFalse(ui.recent)
        d = w.replace(self.devices[0],serial="S100",vidpid="4321:ABCD",parent="3-1")
        name = "Приборы"
        p = w.SavedProgram(name,str(self.prefix),"wine","",ui.loader,
                           str(self.prefix/"drive_c/Tool.exe"),{"COM3":w.match_rule(d,d.path)})
        w.save_programs({},{name:p})
        self.devices.append(d)
        ui.category.set_selected(7)
        self.assertEqual(ui.nshown,0)
        with patch.object(w,"start_program") as start, patch.object(w.Registry,"query") as query, \
                patch.object(ui,"notify_program",wraps=ui.notify_program) as notify, \
                patch.object(w,"permissions") as permissions:
            for _ in range(5):
                ui.queue_refresh()
            self.until(lambda: ui.nshown==1 and not ui.polling)
            self.assertEqual(ui.rows.get_selected_row().obj,d)
            notify.assert_called_once_with(name)
            self.click("Открыть профиль")
            self.assertEqual(ui.rows.get_selected_row().obj,p)
            ui.category.set_selected(7)
            ui.recent[d.connection] -= 310
            ui.poll()
            self.until(lambda: ui.nshown==0 and not ui.polling)
            self.devices.pop()
            ui.refresh()
            self.until(lambda: not ui.busy)
            self.devices.extend([d,w.replace(d,path="/dev/ttyUSB8",parent="3-3")])
            ui.refresh()
            self.until(lambda: not ui.busy)
            self.assertEqual(ui.nshown,2)
            notify.assert_called_once_with(name)
            start.assert_not_called()
            query.assert_not_called()
            permissions.assert_not_called()

    def test_udev_watch_uses_glib_and_falls_back_on_disconnect(self):
        opts = self.ui.opts
        read,write = os.pipe()
        self.addCleanup(os.close,read)
        sender = os.fdopen(write,"wb",buffering=0)
        self.addCleanup(sender.close)
        module = Mock()
        monitor = module.Monitor.from_netlink.return_value
        monitor.fileno.return_value=read
        monitor.poll.side_effect=lambda timeout:os.read(read,1)
        with patch.dict(sys.modules,{"pyudev":module}):
            ui = w.Controller(self.app,opts)
        self.addCleanup(ui.win.close)
        ui.win.present()
        self.until(lambda: not ui.busy)
        monitor.start.assert_called_once()
        self.assertTrue(ui.udev_watch)
        self.devices.pop()
        sender.write(b"1")
        self.until(lambda: ui.nshown==2 and not ui.polling)
        monitor.poll.assert_called_once_with(timeout=0)
        sender.close()
        self.until(lambda: not ui.udev_watch)

    def test_registry_cache_expires_without_wine(self):
        ui = self.ui
        self.click("Назначить порт")
        self.confirm("Применить")
        ui.verify_slot("COM1")
        self.until(lambda: not ui.busy and ui.assignments["COM1"].checked)
        ui.checked_at -= 61
        with patch.object(w.Registry,"query") as query:
            ui.poll()
            self.until(lambda: not ui.polling)
            self.assertFalse(ui.assignments["COM1"].checked)
            query.assert_not_called()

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

    def test_program_form_and_verified_launch(self):
        ui = self.ui
        self.click("Назначить порт")
        self.confirm("Применить")
        exe = self.prefix/"drive_c/ITC.EVAC.exe"
        write_pe(exe,cor=1)
        ui.program_form(exe)
        dialog = ui.win.get_visible_dialog()
        row = next(c for c in widgets(dialog) if isinstance(c,w.Adw.SwitchRow))
        row.set_active(True)
        self.confirm("Сохранить")
        profile = w.load_programs()["ITC.EVAC"]
        self.assertEqual(list(profile.bindings),["COM1"])
        self.assertEqual(ui.mode,"programs")
        with patch.object(w,"start_program",return_value="test") as start:
            self.click("Только проверить")
            self.until(lambda: not ui.busy and ui.modal)
            self.confirm("Закрыть")
            start.assert_not_called()
            self.click("Проверить и запустить")
            self.until(lambda: not ui.busy)
            start.assert_called_once()
        self.click("Удалить профиль…")
        self.confirm("Удалить")
        self.assertEqual(ui.programs,{})
        self.assertTrue(exe.exists())
        self.assertIn("COM1",ui.history)

    def test_diagnostics_delayed_failure_and_history(self):
        ui = self.ui
        exe = write_pe(self.prefix/"drive_c/Тест.exe",cor=1)
        Path(ui.loader).write_text(
            "#!/usr/bin/python3\nimport os,sys,time\n"
            "assert 'trace+loaddll' in os.environ['WINEDEBUG']\n"
            "time.sleep(2)\n"
            "print('err:module:import_dll Library Missing.dll from /home/private/SECRET not found',file=sys.stderr)\n"
            "sys.exit(51)\n")
        ui.program_form(exe)
        self.confirm("Сохранить")
        self.click("Запустить с диагностикой…")
        self.until(lambda: ui.modal and not ui.busy)
        save = next(c for c in widgets(ui.win.get_visible_dialog()) if isinstance(c,w.Adw.SwitchRow))
        self.assertFalse(save.get_active())
        save.set_active(True)
        self.confirm("Запустить")
        self.until(lambda: ui.mode=="runs" and bool(ui.sessions))
        self.assertFalse(ui.busy)
        self.until(lambda: not ui.sessions)
        record=ui.rows.get_selected_row().obj
        self.assertEqual(record.code,51)
        self.assertIn("import",record.causes)
        self.assertEqual(w.load_traces(ui.traces),[record])
        self.click("Сводка для отправки…")
        dia=ui.win.get_visible_dialog()
        summary=" ".join(x.get_text() for x in widgets(dia) if isinstance(x,w.Gtk.Label))
        self.assertIn("Код выхода 51",summary)
        self.assertNotIn("SECRET",summary)
        self.confirm("Отмена")
        self.click("Показать журнал…")
        self.confirm("Закрыть")
        self.click("Удалить запись…")
        self.confirm("Удалить")
        self.assertFalse(ui.records)
        self.assertFalse(w.load_traces(ui.traces))
        self.assertTrue(exe.exists())

    def test_cancel_trace_and_open_existing(self):
        ui = self.ui
        exe=write_pe(self.prefix/"drive_c/Demo.exe")
        with patch.object(w,"start_program") as launch:
            ui.trace_prompt(exe)
            self.confirm("Отмена")
            self.assertFalse(ui.records)
            log=self.prefix/"sample.log"
            log.write_text("System.Windows.Markup.XamlParseException")
            with patch.object(ui,"choose",side_effect=lambda *args:args[-1](str(log))):
                ui.open_log()
            self.until(lambda: not ui.busy and ui.mode=="runs")
            self.assertIn("xaml",ui.rows.get_selected_row().obj.causes)
            launch.assert_not_called()
            self.assertFalse(ui.traces.exists())

    def test_drive_write_mode_in_profile(self):
        ui = self.ui
        exe=write_pe(self.prefix/"drive_c/Tool.exe")
        folder=self.prefix.parent/"volume"
        folder.mkdir()
        with patch.object(ui,"choose",side_effect=lambda *args:args[-1](str(folder))):
            ui.pick_folder()
        self.until(lambda: not ui.busy)
        self.click("Назначить диск")
        self.confirm("Применить")
        ui.program_form(exe)
        switches=[c for c in widgets(ui.win.get_visible_dialog()) if isinstance(c,w.Adw.SwitchRow)]
        self.assertEqual(len(switches),3)
        self.assertFalse(switches[1].get_sensitive())
        self.assertFalse(switches[2].get_sensitive())
        switches[0].set_active(True)
        self.assertTrue(switches[1].get_sensitive())
        self.assertTrue(switches[2].get_sensitive())
        self.assertFalse(switches[2].get_active())
        switches[1].set_active(True)
        switches[2].set_active(True)
        self.confirm("Сохранить")
        self.assertEqual(w.load_programs()["Tool"].bindings["D:"]["access"],"rw")
        self.assertEqual(w.load_programs()["Tool"].bindings["D:"]["api"],"removable")
        self.assertNotIn("api",ui.history["D:"]["rule"])
        self.assertNotIn("access",ui.history["D:"]["rule"])
        self.click("Изменить профиль…")
        self.assertTrue(all(c.get_active() for c in widgets(ui.win.get_visible_dialog())
                            if isinstance(c,w.Adw.SwitchRow)))
        self.confirm("Сохранить")
        self.assertFalse(list(folder.iterdir()))

    def test_edit_offline_program_keeps_required_device(self):
        ui = self.ui
        exe = self.prefix/"drive_c/Tool.exe"
        write_pe(exe)
        d = w.replace(self.devices[0],serial="S100",vidpid="4321:ABCD")
        p = w.SavedProgram("Профиль",str(self.prefix),"wine","",ui.loader,
                           str(exe),{"COM3":w.match_rule(d,d.path)})
        w.save_programs({},{p.name:p})
        ui.refresh()
        self.until(lambda: not ui.busy)
        ui.open_program(p.name)
        self.click("Изменить профиль…")
        self.confirm("Сохранить")
        self.assertEqual(w.load_programs()[p.name],p)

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

    def test_wine_tools_open_catalog_and_cancel(self):
        ui = self.ui
        ui.win.lookup_action("cmd24").activate(None)
        dialog = ui.win.get_visible_dialog()
        self.assertEqual(dialog.get_heading(),"Инструменты Wine")
        self.click("Открыть")
        self.until(lambda: ui.win.get_visible_dialog() and
                   ui.win.get_visible_dialog().get_heading()=="Справочник программ")
        self.confirm("Отмена")
        for action in (ui.evac_dialog,ui.route_dialog,ui.new_prefix,ui.runner_dialog,ui.setup_dialog):
            action()
            self.confirm("Отмена")
        self.assertFalse(w.list_backups()[0])

    def test_launch_detects_setup_and_cancel_is_non_destructive(self):
        ui = self.ui
        path = write_pe(self.prefix.parent/"Vendor-setup.exe")
        with patch.object(ui,"choose",side_effect=lambda *args:args[-1](str(path))),patch.object(w.sp,"Popen") as run:
            ui.exe()
            self.assertEqual(ui.win.get_visible_dialog().get_heading(),"Похоже на установщик")
            self.confirm("Отмена")
            run.assert_not_called()

    def test_profile_launch_options_persist(self):
        ui = self.ui
        exe = write_pe(self.prefix/"drive_c/Test.exe")
        ui.program_form(exe)
        self.confirm("Сохранить")
        self.click("Параметры запуска…")
        dialog = ui.win.get_visible_dialog()
        choices = [c for c in widgets(dialog) if isinstance(c,w.Adw.ComboRow)]
        self.assertEqual(len(choices),3)
        choices[1].set_selected(1)
        choices[2].set_selected(1)
        self.confirm("Сохранить")
        self.assertEqual(w.load_programs()["Test"].locale,"ru_RU.UTF-8")
        self.assertEqual(w.load_programs()["Test"].graphics,"builtin")
