#!/usr/bin/python3
"""Отдельная проверка с настоящим Wine и временным префиксом. Не требует root."""
import os
import pty
from pathlib import Path
import tempfile
import subprocess as sp
from test_devices import w

def main():
    if os.getuid()==0:
        raise SystemExit("Нужен обычный пользователь.")
    loader=w.get_loader("")
    if not (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY")):
        raise SystemExit("Запусти проверку в графическом сеансе.")
    with tempfile.TemporaryDirectory(prefix="wine-devices-check-") as home:
        prefix=Path(home)/"pfx"
        env=w.Registry(prefix,loader).env()
        a,b=pty.openpty()
        try:
            sp.run([loader,"wineboot.exe","--init"],env=env,cwd="/",timeout=240,check=True)
            manager=w.Manager(prefix,loader)
            print("Wine создал временный префикс.")
            arch,results=w.run_probe(manager,["C:","COM73","HID:FFFF:0001"])
            if results[0].error or results[0].value not in (2,3,4,5,6):
                raise RuntimeError("GetDriveTypeW не подтвердил диск C.")
            for result in results:
                print(arch,result.target,result.description())
                if result.error:
                    raise RuntimeError("Ошибка Windows API в тестовом префиксе.")
            paths=[("COM73",w.Device("com","PTY",os.ttyname(b)).checked()),
                   ("HID FFFF:0001",w.Device("hid","Тестовый VID/PID",os.ttyname(b),"FFFF:0001").checked())]
            for key,d in paths:
                before=manager.reg.read(key)
                plan=manager.plan(d,key,d.path)
                manager.apply(d,key,plan)
                if manager.reg.read(key)!=plan["after"]:
                    raise RuntimeError("Реестр не подтвердил запись.")
                if key=="COM73" and not os.path.samefile(prefix/"dosdevices/com73",d.path):
                    raise RuntimeError("Не удалось проверить ссылку.")
                manager.undo(key,manager.history()[key])
                if manager.reg.read(key)!=before:
                    raise RuntimeError("Не удалось проверить восстановление.")
                print(key,"— запись и восстановление прошли проверку.")
        finally:
            os.close(a)
            os.close(b)
            if w.prefix_ok(prefix):
                server=Path(loader).with_name("wineserver")
                if server.is_file():
                    sp.run([str(server),"-w"],env=env,cwd="/",timeout=120,check=True)

if __name__=="__main__":
    main()
