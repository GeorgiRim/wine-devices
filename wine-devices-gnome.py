#!/usr/bin/python3
"""Диспетчер устройств Wine для Linux. GNOME, Python 3.10+, GTK 4.10+, libadwaita 1.5+.
Запуск   /usr/bin/python3 wine-devices-gnome.py [--prefix ~/.wine] [--wine /путь/к/wine]
Пункт меню   /usr/bin/python3 wine-devices-gnome.py --install
Диспетчер не опрашивает приборы по протоколу и не останавливает wineserver.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, asdict, replace
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import stat
import struct
import subprocess as sp
import sys
import tarfile
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

TITLE = "Диспетчер устройств Wine"
VERSION = "3.1.0-beta.1"
SESSION = os.urandom(12).hex()
APP = "wine-devices-gnome"
APP_ID = "io.github.GeorgiRim.WineDevices"
DEV, SYS = Path("/dev"), Path("/sys")
MOUNTS = Path("/proc/self/mountinfo")
PORTS = r"HKLM\Software\Wine\Ports"
BUS = r"HKLM\System\CurrentControlSet\Services\WineBus"
ENUM = r"HKLM\System\CurrentControlSet\Enum"
MAP = r"HKLM\HARDWARE\DEVICEMAP"
VIDPID = r"[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}"
TTY = r"(?:tty(?:USB|ACM|S|AMA|THS|XRUSB|AP|GS|HS|MXC|SC|RPMSG|O)|rfcomm|tnt|ircomm)\d+"
LP = r"lp\d+"
DRIVES = "DEFGHIJKLMNOPQRSTUVWXY"
TYPES = {"com":"Последовательный порт", "lpt":"Параллельный порт", "hid":"Интерфейс HID",
         "usb":"Устройство USB", "drive":"Диск или папка"}
class Problem(Exception):
    """Ошибка с сообщением для пользователя."""


def read_text(file):
    try:
        # USB product strings are untrusted. Never treat them as HTML or commands.
        with open(file, "r", encoding="utf-8", errors="replace") as stream:
            return " ".join(stream.read(1024).split())
    except (OSError, ValueError):
        return ""


def entries(folder):
    try:
        return sorted(folder.iterdir(), key=lambda p: natural(p.name))
    except OSError:
        return []


def natural(s):
    return [int(x) if x.isascii() and x.isdigit() else x.lower() for x in re.split(r"([0-9]+)", s)]


def resolved(path):
    try:
        return Path(path).resolve()
    except (OSError, RuntimeError):
        return Path(path)


def same(a, b):
    return bool(a and b and (a == b or resolved(a) == resolved(b)))


def device_numbers(path):
    try:
        st = os.stat(path)
        return st.st_dev, st.st_ino, st.st_rdev
    except OSError:
        return ()


def access(path, kind):
    if not path or not os.path.exists(path):
        return "missing"
    need = os.R_OK | (os.X_OK if kind == "drive" else 0)
    if not os.access(path, need):
        return "none"
    if not os.access(path, os.W_OK):
        return "read"
    return "rw"


@dataclass(frozen=True)
class Device:
    kind: str
    title: str
    path: str
    vidpid: str = ""
    serial: str = ""
    vendor: str = ""
    driver: str = ""
    aliases: tuple = ()
    location: str = ""
    rights: str = ""
    identity: tuple = ()
    hidden: bool = False
    interface: str = ""
    volume_uuid: str = ""
    mounted: bool = False
    parent: str = ""
    discovered: bool = False
    @property
    def key(self):
        return "|".join((self.kind,self.path,self.vidpid,self.serial,self.interface,self.volume_uuid))

    @property
    def connection(self):
        return (self.key,self.identity,self.parent)

    @property
    def paths(self):
        return self.aliases + (self.path,)

    @property
    def can_bind(self):
        return self.kind in ("com", "lpt", "drive") or (self.kind == "hid" and bool(self.vidpid))

    def checked(self):
        return replace(self, rights=access(self.path,self.kind), identity=device_numbers(self.path))


def usb_parent(start):
    for p in (start, *start.parents):
        if (p / "idVendor").is_file() and (p / "idProduct").is_file():
            return p
    return None


def driver_name(start, stop=None):
    for p in (start, *start.parents):
        if p == stop or p == SYS:
            break
        if (p / "driver").is_symlink():
            return resolved(p / "driver").name
    return ""


def usb_info(parent):
    if not parent:
        return {}
    code = (read_text(parent/"idVendor") + ":" + read_text(parent/"idProduct")).upper()
    return dict(vidpid=code if re.fullmatch(VIDPID, code) else "",
                serial=read_text(parent/"serial"), vendor=read_text(parent/"manufacturer"),
                location=parent.name)


def hid_info(parent):
    try:
        rows=(parent/"uevent").read_text(encoding="utf-8",errors="replace").splitlines()
    except OSError:
        return "","",""
    fields=dict(s.split("=",1) for s in rows if "=" in s)
    name=" ".join(fields.get("HID_NAME","").split())[:160]
    ids=re.fullmatch(r"([0-9a-f]{4}):0{0,4}([0-9a-f]{4}):0{0,4}([0-9a-f]{4})",fields.get("HID_ID",""),re.I)
    if not ids:
        return name,"","HID"
    bus,vid,pid=ids.groups()
    typ={"0003":"USB","0005":"Bluetooth","0018":"I²C"}.get(bus,"HID")
    return name,(vid+":"+pid).upper(),typ


def mount_paths():
    def unescape(s):
        return re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),s)
    try:
        data = MOUNTS.read_text(encoding="utf-8",errors="replace").splitlines()
    except OSError:
        return
    seen = set()
    for line in data:
        fields = line.split()
        if len(fields) < 10 or "-" not in fields:
            continue
        i = fields.index("-")
        if len(fields) <= i+2:
            continue
        dest, src = unescape(fields[4]), unescape(fields[i+2])
        if dest in seen or not dest.startswith(("/run/media/", "/media/", "/mnt/")):
            continue
        if fields[i+1] in ("autofs","nfs","nfs4","cifs","smb3","fuse.sshfs"):
            continue
        if not Path(dest).is_dir():
            continue
        seen.add(dest)
        yield dest, src, fields[i+1]


def folder_device(path):
    path = Path(path).expanduser().resolve(strict=True)
    if not path.is_dir() or path in (Path("/"), Path("/dev"), Path("/sys"), Path("/proc")):
        raise Problem("Выбери обычную папку или точку монтирования диска.")
    return Device("drive", path.name, str(path)).checked()


def volume_device(path, src, fs):
    """Look up metadata without opening the block device or issuing probes."""
    block = resolved(src) if src.startswith("/dev/") else None
    meta = {}
    parent = None
    if block:
        node = resolved(SYS/"class/block"/block.name)
        parent = usb_parent(node)
        number = read_text(node/"dev")
        if re.fullmatch(r"\d+:\d+", number):
            try:
                data = (Path("/run/udev/data")/("b"+number)).read_text(errors="replace")
                meta = dict(row[2:].split("=",1) for row in data.splitlines()
                            if row.startswith("E:") and "=" in row)
            except OSError:
                pass
        if not meta.get("ID_FS_UUID"):
            for entry in entries(DEV/"disk/by-uuid"):
                if resolved(entry) == block:
                    meta["ID_FS_UUID"] = entry.name
                    break
    props = usb_info(parent)
    if not props.get("serial"):
        props["serial"] = meta.get("ID_SERIAL_SHORT", "")
    return Device("drive", Path(path).name, path, driver=fs, mounted=True,
                  location=props.pop("location",src), parent=parent.name if parent else "",
                  volume_uuid=meta.get("ID_FS_UUID",""), discovered=True, **props).checked()


def scan():
    devices, used, alias = [], set(), {}
    for typ in ("by-id","by-path"):
        for p in entries(DEV/"serial"/typ):
            if p.is_symlink() and p.exists():
                alias.setdefault(resolved(p), []).append(str(p))
    for node in entries(DEV) + entries(DEV/"usb"):
        name = node.name
        if re.fullmatch(TTY, name) and node.parent == DEV:
            kind, sysclass = "com","tty"
        elif re.fullmatch(LP, name):
            kind, sysclass = "lpt",("usbmisc" if node.parent == DEV/"usb" else "printer")
        elif re.fullmatch(r"hidraw\d+", name) and node.parent == DEV:
            kind, sysclass = "hid","hidraw"
        else:
            continue
        if not node.is_char_device():
            continue
        parent = resolved(SYS/"class"/sysclass/name/"device")
        usb = usb_parent(parent)
        if usb:
            used.add(usb)
        props = usb_info(usb)
        product = read_text(usb/"product") if usb else ""
        driver = driver_name(parent,usb)
        if kind == "hid":
            name_hid,vidpid,transport=hid_info(parent)
            product=product or name_hid
            if vidpid:
                props["vidpid"]=vidpid
            if not usb:
                props["location"]=transport
        aliases = list(alias.get(resolved(node),[]))
        # A by-id name without a serial number may collide across identical adapters.
        if not props.get("serial"):
            aliases.sort(key=lambda s: "/by-id/" in s)
        title = product or (name if not driver else f"{driver} · {name}")
        interface = next((read_text(p/"bInterfaceNumber") for p in (parent,*parent.parents)
                          if (p/"bInterfaceNumber").is_file()), "") if usb else ""
        devices.append(Device(kind, title, str(node), driver=driver, aliases=tuple(aliases),
                              interface=interface, parent=usb.name if usb else "", discovered=True,
                              hidden=name.startswith("ttyS") and not usb, **props).checked())
    for name in entries(SYS/"bus"/"usb"/"devices"):
        if ":" in name.name or name.name.startswith("usb"):
            continue
        usb = resolved(name)
        if usb in used or not (usb/"idVendor").is_file():
            continue
        bus, number = read_text(usb/"busnum"),read_text(usb/"devnum")
        if not bus.isdecimal() or not number.isdecimal():
            continue
        node = DEV/f"bus/usb/{int(bus):03d}/{int(number):03d}"
        props = usb_info(usb)
        drivers = {resolved(p/"driver").name for p in entries(usb)
                   if ":" in p.name and (p/"driver").is_symlink()}
        title = read_text(usb/"product") or props["vendor"] or "USB " + props["vidpid"]
        devices.append(Device("usb",title,str(node),driver=", ".join(sorted(drivers)),parent=usb.name,
                              hidden=read_text(usb/"bDeviceClass")=="09", **props).checked())
    for path, src, fs in mount_paths():
        devices.append(volume_device(path,src,fs))
    return sorted(devices, key=lambda d: (d.hidden, list(TYPES).index(d.kind), natural(d.path)))


def prefix_ok(path):
    return bool(path and path.is_dir() and (path/"drive_c").is_dir() and
                (path/"system.reg").is_file() and (path/"dosdevices").is_dir()
                and not (path/"dosdevices").is_symlink())


def get_prefixes(user_path="", last=""):
    home = Path.home()
    result = []
    def add(p, always=False):
        if p:
            p = resolved(Path(p).expanduser())
            if (always or prefix_ok(p)) and p not in result:
                result.append(p)
    add(user_path or os.environ.get("WINEPREFIX"),True)
    add(last)
    add(home/".wine")
    for p in sorted(home.glob(".wine*")):
        add(p)
    for base in (home/".local/share/wineprefixes",home/".wineprefixes",home/"wineprefixes",
                 home/".local/share/bottles/bottles",home/".var/app/com.usebottles.bottles/data/bottles/bottles"):
        for p in entries(base):
            add(p)
    return result or [home/".wine"]


def port_type(slot):
    if re.fullmatch(r"(COM|LPT)[1-9]\d{0,2}", slot) and int(slot[3:]) <= 255:
        return slot[:3].lower()
    if re.fullmatch("["+DRIVES+"]:", slot):
        return "drive"
    if re.fullmatch("HID "+VIDPID,slot):
        return "hid"
    raise Problem("Недопустимое имя назначения.")


def reg_key(slot):
    kind = port_type(slot)
    if kind == "hid":
        return BUS + "\\Devices\\" + slot[4:].replace(":","/"), "HidRaw", "REG_DWORD"
    if kind in ("com","lpt"):
        return PORTS, slot, "REG_SZ"
    return None


def link_value(file):
    if file.is_symlink():
        return os.readlink(file)
    if os.path.lexists(file):
        raise Problem(f"{file} не является символьной ссылкой. Файл оставлен без изменений.")
    return None


def existing_links(prefix):
    links = {}
    if prefix_ok(prefix):
        for p in entries(prefix/"dosdevices"):
            if not re.fullmatch(r"(?i)(?:com|lpt)[1-9][0-9]{0,2}|[d-y]:",p.name):
                continue
            try:
                if p.is_symlink():
                    link=os.readlink(p)
                    links[p.name.upper()]=os.path.normpath(os.path.join(str(p.parent),link))
            except OSError:
                continue
    return links


def new_file(path, data, mode=0o600):
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as tmp:
        name = tmp.name
        try:
            os.fchmod(tmp.fileno(),mode)
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(name,path)
        finally:
            Path(name).unlink(missing_ok=True)


def decode_output(data):
    if data.startswith((b"\xff\xfe",b"\xfe\xff")):
        return data.decode("utf-16","replace")
    if data[1:64:2].count(b"\0") >= 5:
        return data.decode("utf-16le","replace")
    # Fixed registry names and standard Unix device names are ASCII.
    for enc in ("utf-8","cp866"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            pass
    return data.decode("utf-8","replace")


def get_loader(loader):
    program = shutil.which(os.path.expanduser(loader)) if loader else (shutil.which("wine") or shutil.which("wine64"))
    if not program:
        raise Problem("Не найден Wine. Установи его или выбери файл wine через меню вверху.")
    return os.path.abspath(program)


FLAT_ID = "com.usebottles.bottles"
KINDS = {"wine": "Wine", "native": "Bottles", "flatpak": "Bottles · Flatpak",
         "unknown": "Bottles · уточни тип"}
RIGHTS = {"rw": "Чтение и запись", "read": "Только чтение",
          "none": "Нет доступа", "missing": "Недоступно"}


@dataclass(frozen=True)
class Profile:
    path: Path
    kind: str
    name: str
    runner: str = ""
    base: Path | None = None

    @property
    def title(self):
        return f"{self.name}  ·  {KINDS[self.kind]}"

    def check(self):
        if self.kind == "unknown":
            raise Problem("Бутылка вне стандартного каталога. Укажи тип Bottles при выборе папки.")
        if self != profile_for(self.path, self.kind):
            raise Problem("Профиль изменился. Открой выбор префикса заново.")


def bottle_roots():
    home = Path.home()
    xdg = Path(os.environ.get("XDG_DATA_HOME") or home/".local/share")
    flat = home/".var/app"/FLAT_ID/"data/bottles"
    yield "flatpak", resolved(flat)
    for base in dict.fromkeys((resolved(xdg/"bottles"), resolved(home/".local/share/bottles"))):
        if base != resolved(flat):
            yield "native", base


def bottle_metadata(path):
    # Read only top-level scalar fields. No YAML objects, aliases, commands or imports.
    for name in ("bottle.yml", "bottle.yaml"):
        f = path/name
        if not os.path.lexists(f):
            continue
        result = {}
        try:
            if f.is_symlink() or not f.is_file() or f.stat().st_size > 2**20:
                return result
            with f.open(encoding="utf-8-sig", errors="replace") as stream:
                for line in stream:
                    m = re.fullmatch(r"""(Name|Runner):[ \t]*(?:"([^"\\]*)"|'([^']*)'|([^#'"]*?))[ \t]*(?:#.*)?""",
                                     line.rstrip("\r\n"))
                    if m:
                        if m[1] in result:
                            return {}
                        result[m[1]] = next(v for v in m.groups()[1:] if v is not None).strip()[:160]
        except OSError:
            return {}
        return result
    return None


def profile_for(path, kind="auto"):
    p = resolved(Path(path).expanduser())
    meta = bottle_metadata(p)
    roots = list(bottle_roots())
    for tag, base in roots:
        root = base/"bottles"
        if p.is_relative_to(root) or (root.is_symlink() and p.is_relative_to(resolved(root))):
            if kind not in ("auto", tag):
                raise Problem("Тип префикса не совпадает с каталогом Bottles.")
            return Profile(p, tag, (meta or {}).get("Name") or p.name, (meta or {}).get("Runner",""), base)
    if kind == "auto":
        kind = "unknown" if meta is not None else "wine"
    if kind == "wine" and meta is not None:
        raise Problem("Для префикса с bottle.yml выбери режим Bottles.")
    base = next((base for tag, base in roots if tag == kind), None)
    return Profile(p, kind, (meta or {}).get("Name") or p.name, (meta or {}).get("Runner",""), base)


def profiles(user_path="", last=""):
    data = {}
    for p in get_prefixes(user_path, last):
        pr = profile_for(p)
        data[pr.path] = pr
    for kind, base in bottle_roots():
        for path in entries(base/"bottles"):
            if prefix_ok(path):
                try:
                    pr = profile_for(path, kind)
                except Problem:
                    continue
                if pr.path not in data or data[pr.path].kind != "flatpak":
                    data[pr.path] = pr
    values = list(data.values())
    if not (user_path or os.environ.get("WINEPREFIX")):
        values = [pr for pr in values if prefix_ok(pr.path)] or values
    return values


def runner_path(pr):
    if not pr.base or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+ -]{0,119}", pr.runner):
        raise Problem("Нет подходящего Runner в bottle.yml. Выбери установленный раннер в Bottles.")
    root = resolved(pr.base/"runners")
    base = root/pr.runner
    if base.is_symlink():
        raise Problem("Проверь каталог раннера в Bottles. Он является ссылкой.")
    for folder in ("bin", "files/bin", "dist/bin"):
        for binary in ("wine", "wine64"):
            exe = base/folder/binary
            if (exe.is_file() and os.access(exe, os.X_OK)
                    and resolved(exe).is_relative_to(base)):
                return str(exe)
    raise Problem(f"Не найден раннер {pr.runner} в {root}. Системный Wine для бутылки не подставляется.")


def flatpak_cmd(*args):
    exe = shutil.which("flatpak")
    if not exe:
        raise Problem("Не найден Flatpak. Проверь установку Bottles.")
    return [exe, "run", *args, FLAT_ID]


# An isolated, fixed probe in a fresh instance of the same Flatpak. Never open a device.
SANDBOX_CHECK = """
import os, sys, json
results = []
for path in sys.argv[1:]:
    try:
        s = os.stat(path)
        mask = os.R_OK | (os.X_OK if os.path.isdir(path) else 0)
        state = "none" if not os.access(path, mask) else "rw" if os.access(path, os.W_OK) else "read"
        results.append([s.st_dev, s.st_ino, s.st_rdev, state])
    except OSError:
        results.append(None)
print(json.dumps(results))
"""


def sandbox_status(pr, paths):
    pr.check()
    if pr.kind != "flatpak":
        raise Problem("Это не бутылка Flatpak.")
    targets = [str(pr.path), str(pr.path/"dosdevices"), *map(str, paths)]
    ids = [device_numbers(p) for p in targets]
    cmd = flatpak_cmd("--command=python3", "--cwd=/")
    try:
        r = sp.run([*cmd, "-I", "-S", "-c", SANDBOX_CHECK, *targets],
                   cwd="/", stdin=sp.DEVNULL, capture_output=True, timeout=15)
        if r.returncode:
            raise Problem("Flatpak не выполнил проверку. " + decode_output(r.stderr)[-450:])
        rows = json.loads(r.stdout)
        if not isinstance(rows, list) or len(rows) != len(targets):
            raise ValueError()
        status = []
        for saved, path, row in zip(ids, targets, rows):
            if (not saved or saved != device_numbers(path) or not isinstance(row,list)
                    or len(row) != 4 or tuple(row[:3]) != saved or row[3] not in RIGHTS):
                status.append("missing")
            else:
                status.append(row[3])
    except (ValueError,TypeError,sp.TimeoutExpired) as exc:
        raise Problem("Не удалось проверить доступ внутри Bottles. Назначение отменено.") from exc
    if status[:2] != ["rw", "rw"]:
        raise Problem("В Flatpak не виден этот префикс или нет записи в dosdevices. Проверь путь и разрешения.")
    return status[2:]


def folder_hint(path):
    import shlex
    p = Path(path).resolve(strict=True)
    home = Path.home().resolve()
    blocked = ("/dev", "/sys", "/proc", "/app", "/usr", "/etc", "/var", "/bin",
               "/lib", "/lib64", "/run/host", "/run/flatpak", "/root")
    if (not p.is_dir() or home.is_relative_to(p) or p in (Path("/home"), Path("/run"),
            Path("/media"), Path("/mnt"), Path("/run/media"), home/".var", home/".local",
            home/".config", home/".ssh", home/".gnupg")
            or any(p.is_relative_to(b) for b in blocked)
            or ":" in str(p) or not str(p).isprintable()):
        raise Problem("Выбери отдельную папку данных или каталог конкретного диска.")
    return shlex.join(["flatpak","override","--user", "--filesystem="+str(p)+":ro", FLAT_ID])


def check_destination(pr, device, target,require_write=False):
    pr.check()
    if pr.kind == "flatpak":
        if device.kind == "drive" and Path.home().resolve().is_relative_to(resolved(target)):
            raise Problem("Выбери конкретную папку внутри домашнего каталога.")
        alias = device.kind in ("com","lpt") and device.path!=target
        states = sandbox_status(pr, [target,device.path] if alias else [target])
        state = states[0]
        if require_write and state=="read":
            raise Problem("В Bottles Flatpak том доступен только для чтения. Профилю нужна запись. Проверь разрешения на эту папку в Flatpak.")
        if state != "rw" and not (state == "read" and device.kind == "drive"):
            if device.kind=="drive":
                ending = "Открой подсказку о доступе к папке."
            elif alias and states[-1]=="rw":
                ending = f"Linux видит адаптер. В Bottles доступен прямой путь {device.path}. Проверь его и выбери «Напрямую»."
            else:
                ending = "Проверь видимость устройства в настройках Bottles Flatpak."
            raise Problem(f"Flatpak · {RIGHTS[state]}\n{target}\n{ending}")


def invocation(pr, loader, program, *args, cwd="/", debug="-all"):
    pr.check()
    if pr.kind == "wine":
        return [get_loader(loader), program, *args]
    exe = runner_path(pr)
    if pr.kind == "native":
        return [exe, program, *args]
    if pr.kind != "flatpak":
        raise Problem("Выбери тип Bottles.")
    files = [exe]
    if os.path.isabs(program):
        files.append(program)
    if any(x not in ("read","rw") for x in sandbox_status(pr, files)):
        raise Problem("Раннер или EXE не виден из Bottles. Выбери программу внутри drive_c.")
    return [*flatpak_cmd("--command="+exe, "--env=WINEPREFIX="+str(pr.path),
                         "--env=WINEDEBUG="+debug, "--cwd="+str(cwd)), program, *args]


def available_slots(d, manager, history, links):
    if d.kind == "drive":
        return [c+":" for c in DRIVES if c+":" not in history and c+":" not in links
                and all(not os.path.lexists(manager.dos/(c.lower()+suffix)) for suffix in (":","::"))]
    if d.kind in ("com", "lpt"):
        return [d.kind.upper()+str(i) for i in range(1,256) if d.kind.upper()+str(i) not in history]
    if d.kind == "hid" and d.vidpid and ("HID "+d.vidpid) not in history:
        return ["HID "+d.vidpid]
    return []


def match_rule(d, target):
    # A connection token is evidence only for the lifetime of this process.
    if d.kind == "drive":
        mode = "volume" if d.mounted else "folder"
    elif "/by-path/" in target and d.vidpid:
        mode = "socket"
    elif d.serial and d.vidpid:
        mode = "unit"
    else:
        mode = "session"
    rule = dict(mode=mode, vidpid=d.vidpid, serial=d.serial, interface=d.interface,
                uuid=d.volume_uuid, path=target)
    if mode == "session" or (mode == "volume" and not d.volume_uuid):
        rule["session"] = SESSION + "/" + str(d.identity)
    return rule


def valid_rule(rule):
    return (isinstance(rule,dict) and
            rule.get("mode") in ("volume","folder","socket","unit","session") and
            all(isinstance(rule.get(k),str) for k in ("vidpid","serial","interface","uuid","path"))
            and all(isinstance(v,str) for v in rule.values())
            and (rule["mode"] != "unit" or bool(rule["vidpid"] and rule["serial"]))
            and (rule["mode"] != "socket" or "/by-path/" in rule["path"]))


def matches(rule, d):
    mode = rule["mode"]
    if not d.identity or d.rights == "missing":
        return False
    if mode == "folder":
        return d.kind == "drive" and not d.mounted and d.path == rule["path"]
    if mode == "volume":
        if not d.mounted or (rule["serial"] and rule["serial"] != d.serial):
            return False
        if rule["uuid"]:
            return d.volume_uuid == rule["uuid"]
    else:
        if (d.vidpid,d.interface) != (rule["vidpid"],rule["interface"]):
            return False
        if mode == "socket":
            return rule["path"] in d.paths
        if mode == "unit":
            return d.serial == rule["serial"]
        if d.serial != rule["serial"] or rule["path"] not in d.paths:
            return False
    return rule.get("session") == SESSION + "/" + str(d.identity)


def candidates(rule, kind, devices):
    return [d for d in devices if d.kind == kind and matches(rule,d)]


def ambiguous(rule, kind, devices):
    if rule["mode"] == "volume" and rule["uuid"]:
        # A duplicated UUID makes the by-uuid link ambiguous even with different serials.
        return sum(d.mounted and d.volume_uuid == rule["uuid"] for d in devices) > 1
    return len(candidates(rule,kind,devices)) > 1


def check_live(d, target):
    if not d.identity or device_numbers(d.path) != d.identity or device_numbers(target) != d.identity:
        raise Problem("Устройство отключено или изменилось. Обнови список.")
    if d.discovered:
        devices = scan()
        rule = match_rule(d,target)
        if ambiguous(rule,d.kind,devices):
            raise Problem("Несколько совпадений. Проверь серийный номер, интерфейс или разъём.")
        if not any(item.key == d.key and item.identity == d.identity and target in item.paths
                   and item.mounted == d.mounted and item.parent == d.parent for item in devices):
            raise Problem("Состав устройств изменился. Обнови список.")


STATES = {
    "active":"Назначено", "external":"Настроено в Wine",
    "conflict":"Конфликт ссылки", "registry":"Настройки Wine расходятся",
    "missing":"Устройство отключено", "moved":"Прибор найден по другому пути",
    "changed":"По этому пути другой прибор", "ambiguous":"Несколько совпадений",
    "legacy":"Нужно подтвердить прибор", "pending":"Требуется восстановление",
    "unverified":"Не удалось опознать прибор", "unmounted":"Том не смонтирован",
}


@dataclass(frozen=True)
class Assignment:
    slot: str
    state: str
    item: dict | None
    link: str | None
    checked: bool
    registry: str | None
    related: tuple
    matched: Device | None

    @property
    def active(self):
        return self.state in ("active","external") and self.matched is not None

    @property
    def title(self):
        return self.item["label"] if self.item else "Назначение Wine"

    @property
    def wine_status(self):
        if self.slot.endswith(":"):
            return "Проверяется по ссылке"
        if not self.checked:
            return "Не проверено"
        return self.registry if self.registry is not None else "Нет записи"

    @property
    def terms(self):
        return " ".join((self.slot, self.title, STATES[self.state], self.link or "",
                         self.registry or "", self.item["target"] if self.item else "",
                         (self.item or {}).get("rule",{}).get("serial",""),
                         *(d.key for d in self.related)))


def resolve_assignments(devices, history, links, registry=None):
    """Pure snapshot. Never query Wine, change a link, or promote a journal entry to a live mapping."""
    values = registry or {}
    result = {}
    for slot in sorted(set(history) | set(links) | set(values),key=natural):
        try:
            kind = port_type(slot)
        except Problem:
            continue
        item = history.get(slot)
        link = links.get(slot)
        checked, reg = slot in values, values.get(slot)
        if not item and link is None and (not reg or (kind=="hid" and reg!="1")):
            continue
        rule = item.get("rule") if item else None
        target = item["target"] if item else link or reg
        paths = {link,reg,target}
        relevant = [d for d in devices if d.kind == kind and (
            (kind=="hid" and d.vidpid==slot[4:]) or
            (kind!="hid" and any(p in paths for p in d.paths)))]
        here = [d for d in relevant if d.identity and d.rights!="missing" and
                (kind=="hid" or target in d.paths)]
        found = candidates(rule,kind,devices) if rule else []
        related = tuple(dict.fromkeys([*relevant,*found]))
        matched = found[0] if len(found)==1 else None
        if item and item.get("pending"):
            state = "pending"
        elif item and kind!="hid" and link!=target:
            state = "conflict"
        elif checked and ((item and item["after"] != reg) or
                          (not item and link and reg and reg!=link)):
            state = "registry"
        elif not item:
            state = "external"
            matched = here[0] if len(here)==1 else None
        elif not rule:
            state = "legacy" if here else "missing"
        elif ambiguous(rule,kind,devices):
            state, matched = "ambiguous", None
        elif matched and matched in here:
            state = "active"
        elif rule["mode"]=="volume" and not any(d.mounted for d in here) and not matched:
            state = "unmounted"
        elif matched:
            state = "moved"
        elif not here:
            state = "missing"
        elif rule.get("session") and any(d.vidpid==rule["vidpid"] and
                d.serial==rule["serial"] and d.interface==rule["interface"] for d in here):
            state = "unverified"
        else:
            state = "changed"
        result[slot] = Assignment(slot,state,item,link,checked,reg,related,matched)
    return result


def slots_for(d, history, links, devices=None, registry=None):
    states = resolve_assignments(devices if devices is not None else [d], history, links, registry)
    return [s for s,a in states.items() if a.active and a.matched==d]


def restore_note(slot, item):
    if slot.startswith("HID "):
        return ("Wine снова выберет режим HidRaw автоматически." if item["before"] is None
                else "Будет восстановлен HidRaw = "+item["before"]+".")
    lines = []
    if item["link"]:
        lines.append("Прежняя ссылка   "+item["link"])
    if item["before"] is not None:
        lines.append("Реестр   "+item["before"])
    return "\n".join(lines) or "Будет удалено только назначение диспетчера."


def safe_report(profile,device,assignments,flat=None):
    # Build from an allow-list. Device names, paths, aliases and logs may all contain secrets.
    lines = ["Wine Devices "+VERSION, KINDS[profile.kind], TYPES[device.kind],
             "Linux · "+RIGHTS[device.rights]]
    if re.fullmatch(VIDPID,device.vidpid):
        lines.append("VID:PID · "+device.vidpid)
    if flat:
        for i,state in enumerate(flat):
            lines.append(("Прямой путь" if i==len(flat)-1 else "Ссылка "+str(i+1))+" · "+RIGHTS[state])
    for a in assignments.values():
        if device in a.related:
            lines.append(a.slot+" · "+STATES[a.state])
            if not a.slot.endswith(":"):
                lines.append("Реестр · "+("проверен" if a.checked else "не проверен"))
    lines.append("Проверка настроек не подтверждает связь с прибором.")
    return "\n".join(lines)


class Registry:
    """Only call Wine's own reg.exe. Never patch a running prefix's .reg files."""
    def __init__(self, prefix, loader="", profile=None):
        self.prefix = resolved(prefix)
        self.profile = profile or profile_for(self.prefix)
        if self.prefix != self.profile.path:
            raise Problem("Выбран другой префикс.")
        self.loader = loader

    def env(self):
        env = dict(os.environ, WINEPREFIX=str(self.prefix), WINEDEBUG="-all")
        env.pop("WINEARCH",None)
        if self.profile.kind != "wine":
            for k in ("WINELOADER", "WINESERVER", "WINEDLLPATH", "WINEDLLOVERRIDES"):
                env.pop(k, None)
        return env

    def run(self,*args,missing_ok=False):
        if not prefix_ok(self.prefix):
            raise Problem("Выбери папку существующего префикса Wine с drive_c, dosdevices и system.reg.")
        command = invocation(self.profile, self.loader, "reg.exe", *args)
        # Temporary files avoid inherited pipe handles in long-lived Wine services.
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            try:
                status = sp.run(command, cwd="/", env=self.env(),stdin=sp.DEVNULL,
                                stdout=out,stderr=err,timeout=45).returncode
            except sp.TimeoutExpired:
                raise Problem("Wine не ответил за 45 секунд. Проверь окна Wine и состояние префикса.")
            out.seek(0)
            err.seek(0)
            data = decode_output(out.read(4*1024*1024))
            error = decode_output(err.read(4096))
            if status == 0:
                return data
            if status == 1 and missing_ok and (data.strip() or error.strip()):
                return None
            reason = (error or data).strip()[-600:]
            raise Problem(f"Ошибка Wine reg.exe ({status}). {reason or 'Проверь выбранный Wine и префикс.'}")

    def query(self,key):
        data = self.run("query",key,missing_ok=True)
        if data is not None:
            heading = key.replace("HKLM\\", "HKEY_LOCAL_MACHINE\\", 1).casefold()
            if heading not in {s.strip().casefold() for s in data.splitlines()}:
                raise Problem("Wine вернул неожиданный ответ при чтении реестра.")
            return data
        # A failed query must not silently overwrite an existing value.
        child = key
        for _ in range(4):
            parent = child.rsplit("\\",1)[0]
            text = self.run("query",parent,missing_ok=True)
            if text is not None:
                expected = child.replace("HKLM\\","HKEY_LOCAL_MACHINE\\",1).lower()
                keys = [s.strip().lower() for s in text.splitlines() if s.strip().upper().startswith("HKEY_")]
                if expected not in keys and parent.replace("HKLM\\","HKEY_LOCAL_MACHINE\\",1).lower() in keys:
                    return ""
                break
            child = parent
        raise Problem(f"Нет надёжного ответа от Wine при чтении {key}. Проверь права и версию Wine.")

    def read(self,slot,data=None):
        if not reg_key(slot):
            return None
        key,name,typ = reg_key(slot)
        if data is None:
            data = self.query(key)
        for s in data.splitlines():
            if not re.match(r"^\s*"+re.escape(name)+r"(\s|$)",s,re.I):
                continue
            match = re.match(r"^\s*"+re.escape(name)+r"\s+"+typ+r"\s+(.*?)\s*$",s,re.I)
            if not match:
                raise Problem(f"Существующий параметр {name} имеет нестандартный тип. Изменения отменены.")
            value = match.group(1)
            if typ == "REG_DWORD":
                try:
                    return str(int(value,0))
                except ValueError:
                    raise Problem("Не удалось прочитать значение HidRaw.")
            if not value.isascii() or not value.startswith("/") or "?" in value:
                raise Problem(f"Нельзя надёжно сохранить прежний путь {name}. Проверь его в regedit.")
            return value
        return None

    def snapshot(self, slots, hid=(), ports=True):
        result = {}
        if ports:
            table = self.query(PORTS)
            known = {s for s in slots if s.startswith(("COM","LPT"))}
            for name in re.findall(r"^\s*((?:COM|LPT)[1-9]\d{0,2})\s+", table, re.M | re.I):
                if int(name[3:]) <= 255:
                    known.add(name.upper())
            for name in known:
                try:
                    result[name] = self.read(name,table)
                except Problem:
                    result[name] = "Нестандартное значение"
        for name in hid:
            result[name] = self.read(name)
        return result

    def write(self,slot,value):
        key,name,typ = reg_key(slot)
        if value is None:
            self.run("delete",key,"/v",name,"/f")
        else:
            self.run("add",key,"/v",name,"/t",typ,"/d",value,"/f")
        if self.read(slot) != value:
            raise Problem("Wine не подтвердил запись параметра "+name+".")

    def diagnose(self,d,slots,values=None):
        rows = [d.title, f"Linux   {d.path}", "Префикс   "+str(self.prefix), ""]
        if d.kind in ("com","lpt"):
            winmap = self.query(MAP+("\\"+("SERIALCOMM" if d.kind=="com" else "PARALLEL PORTS")))
            values = self.snapshot(slots) if values is None else values
            ports = sorted(set(re.findall(r"\b(?:COM|LPT)\d+\b",winmap.upper())),key=natural)
            for s in slots:
                rows.append(s+(" есть в списке портов Wine." if s in ports else " отсутствует в списке портов Wine."))
                if values.get(s):
                    rows.append("Привязка в реестре   "+values[s])
            rows += ["Порты Wine   "+(", ".join(ports) or "нет записей"),
                     "При расхождении закрой приложения этого префикса, дождись выхода Wine и запусти их снова."]
        elif d.kind == "drive":
            rows += ["Буквы диска   "+(", ".join(slots) or "нет"),
                     "Ссылки проверены в dosdevices. Доступ приложений ограничен правами пользователя Linux."]
        elif d.vidpid:
            vid,pid = d.vidpid.split(":")
            needle = f"VID_{vid}&PID_{pid}"
            found = []
            for part in ("USB","HID","WINEBUS"):
                text = self.query(ENUM+"\\"+part)
                for ln in text.splitlines():
                    if needle in ln.upper():
                        found.append(part+"  ·  "+ln.strip().split("\\")[-1])
            rows += ["Идентификатор   "+needle,*(found or ["Совпадений в реестре устройств Wine нет."])]
            if d.kind=="hid":
                pref = self.read("HID "+d.vidpid) if values is None else values.get("HID "+d.vidpid)
                rows.append("Параметр HidRaw   "+({"1":"включён","0":"отключён"}.get(pref,"по умолчанию")))
                if re.search(r"(?im)^\s*DisableHidraw\s+REG_DWORD\s+0x0*1\s*$",self.query(BUS)):
                    rows.append("В этом префиксе отключён Hidraw для всех устройств (DisableHidraw).")
            rows += ["Запись VID/PID может сохраниться после отключения. Она не подтверждает связь с конкретным экземпляром или поддержку его драйвера."]
        else:
            rows.append("Linux не передал идентификатор USB. Сравнить с реестром Wine нельзя.")
        rows += ["", "Проверка не открывает порт и не отправляет прибору команды."]
        return "\n".join(rows)


class Manager:
    """Journal only assignments made here. Keep prior Wine values even across crashes."""
    def __init__(self, prefix, loader="", profile=None):
        self.prefix = resolved(prefix)
        self.dos = self.prefix/"dosdevices"
        self.reg = Registry(self.prefix, loader, profile)
        self.profile = self.reg.profile
        self.state = self.prefix/".wine-devices-v1.json"
        self.directories = (device_numbers(self.prefix),device_numbers(self.dos))

    def check(self):
        if not prefix_ok(self.prefix):
            raise Problem("Укажи существующий префикс Wine. Выбери папку, внутри которой находится drive_c.")
        if self.directories != (device_numbers(self.prefix),device_numbers(self.dos)):
            raise Problem("Префикс или dosdevices заменён. Выбери префикс заново.")
        self.profile.check()
        if self.prefix.stat().st_uid != os.getuid() or not os.access(self.dos,os.W_OK):
            raise Problem("Префикс должен принадлежать текущему пользователю и разрешать запись в dosdevices.")

    @contextmanager
    def lock(self):
        self.check()
        fd=os.open(self.dos,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                raise Problem("Этот префикс сейчас изменяется. Повтори попытку через несколько секунд.")
            yield
        finally:
            os.close(fd)

    def history(self):
        if not os.path.lexists(self.state):
            return {}
        try:
            if self.state.is_symlink() or not self.state.is_file() or self.state.stat().st_size>2**20:
                raise ValueError()
            data=json.loads(self.state.read_text(encoding="utf-8"))
            if not isinstance(data,dict):
                raise ValueError()
            for s,item in data.items():
                kind=port_type(s)
                if not isinstance(item,dict) or not all(isinstance(item.get(k),str) for k in ("path","label","target")):
                    raise ValueError()
                if "rule" in item and (not valid_rule(item["rule"]) or item["rule"]["path"] != item["target"]):
                    raise ValueError()
                if "moving_to" in item and (not item.get("pending") or kind=="hid" or
                        not isinstance(item["moving_to"],str) or not os.path.isabs(item["moving_to"])):
                    raise ValueError()
                if not all(k in item and (item[k] is None or isinstance(item[k],str)) for k in ("link","before","after")):
                    raise ValueError()
                if kind=="drive" and (any(item[k] is not None for k in ("before","after","link")) or not os.path.isabs(item["target"])):
                    raise ValueError()
                if (kind=="hid" and (item["after"]!="1" or (item["before"] is not None and not item["before"].isdigit()))) or (
                        kind in ("com","lpt") and (item["after"]!=item["target"] or not item["target"].startswith("/dev/"))):
                    raise ValueError()
            return data
        except (ValueError,TypeError,KeyError,OSError) as exc:
            raise Problem(f"Не удалось прочитать историю. Проверь файл {self.state}.") from exc

    def save(self,data):
        new_file(self.state,json.dumps(data,ensure_ascii=True,indent=2).encode())

    def link(self,slot):
        kind=port_type(slot)
        if kind=="hid":
            return None
        if kind=="drive" and any(os.path.lexists(self.dos/(n+":")) for n in (slot,slot.lower())):
            raise Problem("Буква уже связана с физическим диском. Выбери другую.")
        f=self.dos/slot.lower()
        for other in self.dos.iterdir():
            if other.name.upper()==slot and other!=f:
                raise Problem(f"Уже существует {other.name}. Выбери другое имя.")
        return link_value(f)

    def set_link(self,slot,expected,target):
        actual=self.link(slot)
        if actual==target:
            return
        if actual!=expected:
            raise Problem("Ссылка изменилась вне диспетчера. Она оставлена без изменений.")
        f=self.dos/slot.lower()
        if actual is not None:
            f.unlink()
        if target is not None:
            try:
                f.symlink_to(target)
            except OSError:
                if actual is not None and not os.path.lexists(f):
                    f.symlink_to(actual)
                raise

    def plan(self,d,slot,target):
        self.check()
        kind=port_type(slot)
        if kind!=d.kind or target not in d.paths or (kind=="hid" and slot!="HID "+d.vidpid):
            raise Problem("Тип устройства и назначение не совпадают.")
        check_live(d,target)
        if access(target,kind) not in (("read","rw") if kind=="drive" else ("rw",)):
            raise Problem("Недостаточно прав на устройство в Linux. Проверь раздел «Доступ».")
        if kind in ("com","lpt") and (not target.isascii() or not target.startswith("/dev/") or
                                       not Path(target).is_char_device()):
            raise Problem("Выбери символьное устройство с обычным путём /dev/.")
        check_destination(self.profile, d, target)
        if slot in self.history():
            raise Problem(f"{slot} уже есть в разделе «Назначения». Сначала сними прежнее назначение.")
        # Wine can detect ports on startup. Read the symlink AFTER querying Wine.
        if kind=="hid" and re.search(r"(?im)^\s*DisableHidraw\s+REG_DWORD\s+0x0*1\s*$",self.reg.query(BUS)):
            raise Problem("В этом префиксе глобально отключён Hidraw. В regedit проверь параметр DisableHidraw в "+BUS+". Изменение затронет все HID-устройства.")
        before=self.reg.read(slot)
        link=self.link(slot)
        if kind=="drive" and link is not None:
            raise Problem("Эта буква занята. Выбери другую.")
        after={"drive":None,"hid":"1"}.get(kind,target)
        if before==after and (kind=="hid" or link==target):
            raise Problem("Это назначение уже настроено в Wine.")
        return dict(label=d.title, path=d.path, target=target, rule=match_rule(d,target), before=before,after=after,
                    link=link, pending=True)

    def apply(self,d,slot,plan):
        with self.lock():
            if self.plan(d,slot,plan["target"])!=plan:
                raise Problem("Параметры изменились после выбора. Проверь их перед повторным назначением.")
            check_live(d,plan["target"])
            history=self.history()
            history[slot]=dict(plan)
            self.save(history)
            try:
                if plan["before"]!=plan["after"]:
                    self.reg.write(slot,plan["after"])
                check_live(d,plan["target"])
                if port_type(slot)!="hid":
                    self.set_link(slot,plan["link"],plan["target"])
                history[slot]["pending"]=False
                self.save(history)
            except Exception as exc:
                try:
                    self.restore(slot,history)
                except Exception as undo:
                    raise Problem(f"{exc}\nНе удалось завершить восстановление. Открой «Назначения».\n{undo}") from exc
                raise

    def identify(self,slot,expected,d):
        """Only after explicit confirmation. No changes to Wine or to rollback data."""
        with self.lock():
            history = self.history()
            item = history.get(slot)
            if not item or item!=expected or item.get("pending"):
                raise Problem("Назначение изменилось. Обнови список.")
            target = item["target"]
            if port_type(slot)!=d.kind or (d.kind=="hid" and slot!="HID "+d.vidpid):
                raise Problem("Интерфейс не совпадает с назначением.")
            if d.kind=="hid":
                target = d.path
            elif target not in d.paths:
                raise Problem("Проверь текущий путь назначения.")
            check_live(d,target)
            if self.reg.read(slot)!=item["after"] or (d.kind!="hid" and self.link(slot)!=target):
                raise Problem("Настройки изменились вне диспетчера. Подтверждение отменено.")
            check_live(d,target)
            item.update(label=d.title,path=d.path,target=target,rule=match_rule(d,target))
            self.save(history)

    def move(self,slot,expected,d,target):
        """Adjust a known device's path while retaining the original undo point."""
        with self.lock():
            history = self.history()
            old = history.get(slot)
            if not old or old!=expected or old.get("pending") or d.kind!=port_type(slot):
                raise Problem("Назначение изменилось. Обнови список.")
            if (d.kind=="hid" or target not in d.paths or target==old["target"] or
                    not old.get("rule") or not matches(old["rule"],d)):
                raise Problem("Прибор или путь не совпадает с назначением.")
            if d.kind!="drive" and (not target.isascii() or not target.startswith("/dev/") or
                                      not Path(target).is_char_device()):
                raise Problem("Недопустимый путь порта.")
            if access(target,d.kind) not in (("read","rw") if d.kind=="drive" else ("rw",)):
                raise Problem("Недостаточно прав в Linux.")
            check_live(d,target)
            check_destination(self.profile,d,target)
            if self.reg.read(slot)!=old["after"] or self.link(slot)!=old["target"]:
                raise Problem("Ссылка или реестр изменены извне. Операция отменена.")
            check_live(d,target)
            history[slot] = dict(old,pending=True,moving_to=target)
            self.save(history)
            try:
                if d.kind!="drive":
                    self.reg.write(slot,target)
                check_live(d,target)
                self.set_link(slot,old["target"],target)
                updated = dict(old,path=d.path,target=target,rule=match_rule(d,target),
                               after=None if d.kind=="drive" else target)
                self.save({**history,slot:updated})
            except Exception:
                self.restore(slot,history)
                raise

    def restore(self,slot,history):
        item=history[slot]
        current=self.reg.read(slot)
        old, new=item["before"],item["after"]
        current_link=self.link(slot)
        if "moving_to" in item:
            dest = item["moving_to"]
            allowed = (None,) if port_type(slot)=="drive" else (new,dest)
            if current not in allowed or current_link not in (item["target"],dest,None):
                raise Problem("Внешние изменения. Восстановление переноса остановлено.")
            if current!=new:
                self.reg.write(slot,new)
            self.set_link(slot,current_link,item["target"])
            item.pop("moving_to")
            item["pending"]=False
            self.save(history)
            return
        allowed=(item["link"],item["target"])
        if item.get("pending"):
            allowed += (None,)
        if current not in (old,new) or (port_type(slot)!="hid" and current_link not in allowed):
            raise Problem("Значение было изменено другой программой. Чтобы не потерять изменения, автоматическое восстановление остановлено.")
        if current!=old:
            self.reg.write(slot,old)
        if port_type(slot)!="hid":
            self.set_link(slot,current_link,item["link"])
        del history[slot]
        self.save(history)

    def undo(self,slot,expected):
        with self.lock():
            history=self.history()
            if history.get(slot)!=expected:
                raise Problem("Назначение изменилось. Обнови список.")
            self.restore(slot,history)


# This fixed, isolated helper is the ONLY code run through pkexec. No GUI, Wine,
# user modules, shell, command templates or serialized objects are passed to it.
# Recheck the device inode and the USB parent after the authentication dialog.
PERMISSION_HELPER = r'''
import os,sys,re,stat,subprocess as sp,json,tempfile
from pathlib import Path
RULES=Path("/etc/udev/rules.d")
RUN=Path("/run/wine-devices")
ALLOWED={
 "hid":r"/dev/hidraw[0-9]+",
 "com":r"/dev/(?:ttyUSB|ttyACM|ttyS|ttyAMA|ttyXRUSB|rfcomm)[0-9]+",
 "lpt":r"/dev/(?:usb/)?lp[0-9]+",
 "usb":r"/dev/bus/usb/[0-9]{3}/[0-9]{3}"}

def need(ok,message):
    if not ok: raise ValueError(message)

def rule_for(kind,vidpid,serial):
    need(kind in ALLOWED and re.fullmatch(r"[a-f0-9]{4}:[a-f0-9]{4}",vidpid),"Неверные VID и PID.")
    need(not serial or re.fullmatch(r"[A-Za-z0-9._:+-]{1,80}",serial),"Нестандартный USB-серийник. Выбери временный доступ.")
    vid,pid=vidpid.split(":")
    stem={"hid":'SUBSYSTEM=="hidraw", KERNEL=="hidraw*"',
          "com":'SUBSYSTEM=="tty", KERNEL=="ttyUSB*|ttyACM*|ttyXRUSB*"',
          "usb":'SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device"',
          "lpt":'SUBSYSTEM=="usbmisc", KERNEL=="lp*"'}[kind]
    attr="ATTR" if kind=="usb" else "ATTRS"
    line=stem+', '+attr+'{idVendor}=="'+vid+'", '+attr+'{idProduct}=="'+pid+'"'
    if serial:
        line+=', '+attr+'{serial}=="'+serial+'"'
    name="70-wine-devices-"+kind+"-"+vid+"-"+pid+("-"+serial if serial else "")+".rules"
    return RULES/name, '# wine-devices v1\n'+line+', TAG+="uaccess"\n'

def session(uid,dev,ino,rdev):
    return RUN/f"{uid}-{dev}-{ino}-{rdev}.json"

def run(args,data=None,fd=None):
    cmd=sp.run(args,input=data,stdout=sp.PIPE,stderr=sp.PIPE,text=True,
               timeout=18,pass_fds=() if fd is None else (fd,),cwd="/")
    need(cmd.returncode==0,cmd.stderr.strip()[:400] or args[0]+" завершилась с ошибкой.")
    return cmd.stdout

def install_rule(path,line,remove):
    need(path.parent.is_dir() and path.parent.stat().st_uid==0,"Нет системной папки udev.")
    exists=os.path.lexists(path)
    if exists:
        need(not path.is_symlink() and path.is_file() and path.stat().st_uid==0 and
             path.read_text()==line,"Файл правила отличается от ожидаемого. Он оставлен без изменений.")
    if remove!=exists: return
    if remove:
        path.unlink()
    else:
        write(path,line)
    try:
        run(["/usr/bin/udevadm","control","--reload-rules"])
    except Exception:
        if remove: write(path,line)
        else: path.unlink()
        raise

def write(path,text):
    with tempfile.NamedTemporaryFile(mode="w",dir=path.parent,delete=False) as tmp:
        name=Path(tmp.name)
        try:
            os.fchmod(tmp.fileno(),0o644)
            tmp.write(text)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.link(name,path)
        finally:
            name.unlink(missing_ok=True)

def validate(fd,kind,node,identity):
    st=os.fstat(fd)
    need(stat.S_ISCHR(st.st_mode) and st.st_uid==0 and
         (st.st_dev,st.st_ino,st.st_rdev)==identity and os.path.samestat(st,os.lstat(node)),
         "Устройство изменилось. Обнови список.")
    sysnode=(Path("/sys/dev/char")/f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}").resolve(strict=True)
    need(("DEVNAME="+node[5:]) in (sysnode/"uevent").read_text().splitlines(),"Устройство не совпадает с sysfs.")
    return sysnode

def check_usb(sysnode,vidpid,serial):
    def read(p):
        return p.read_text(errors="replace").strip() if p.is_file() else ""
    for p in (sysnode,*sysnode.parents):
        if (p/"idVendor").is_file() and (p/"idProduct").is_file():
            need((read(p/"idVendor")+":"+read(p/"idProduct")).lower()==vidpid and
                 read(p/"serial")==serial, "Параметры USB изменились. Обнови список.")
            return
    raise ValueError("Для постоянного доступа нужен USB-родитель. Выбери временный доступ.")

def change_acl(fd,uid,identity,remove):
    # O_PATH and /proc/self/fd pin the selected node without opening its data stream.
    ref=f"/proc/self/fd/{fd}"
    def get():
        return run(["/usr/bin/getfacl","-cpnE","--",ref],fd=fd)
    def restore(text):
        run(["/usr/bin/setfacl","--set-file=-","--",ref],text,fd)
    RUN.mkdir(mode=0o755,exist_ok=True)
    st=RUN.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode & 0o022,"Небезопасный каталог состояния.")
    record=session(uid,*identity)
    before=get()
    if record.exists():
        data=json.loads(record.read_text())
        need(before==data["after"],"Права уже изменены вне программы. Отключи и подключи устройство заново.")
        if remove:
            restore(data["before"])
            record.unlink()
        return
    if remove: return
    # A wider ACL mask must not activate dormant rights for other accounts.
    rows=[row.split(":") for row in before.splitlines() if row]
    masks=[set(row[2]) for row in rows if len(row)==3 and row[0]=="mask"]
    if masks:
        for row in rows:
            if len(row)==3 and (row[0]=="group" or (row[0]=="user" and row[1] not in ("",str(uid)))):
                need(not (set(row[2])-masks[0]-{"-"}),"На узле есть ограниченная маска ACL. Настрой права вручную.")
    run(["/usr/bin/setfacl","-m",f"u:{uid}:rw-","--",ref],fd=fd)
    try:
        after=get()
        need(f"user:{uid}:rw-" in after.splitlines(),"Не удалось подтвердить запись ACL.")
        write(record,json.dumps(dict(before=before,after=after)))
    except Exception:
        restore(before)
        raise

def main(args):
    need(os.geteuid()==0 and os.environ.get("PKEXEC_UID","").isdigit(),"Требуется подтверждение через polkit.")
    uid=int(os.environ["PKEXEC_UID"])
    need(uid>0 and len(args)==9,"Неверный запрос.")
    action,kind,node,dev,ino,rdev,vidpid,serial,acl=args
    need(action in ("once","remember","forget","undo") and acl in ("0","1"),"Неизвестная операция.")
    need(kind in ALLOWED and re.fullmatch(ALLOWED[kind],node),"Этот путь не поддерживается.")
    identity=(int(dev),int(ino),int(rdev))
    fd=os.open(node,os.O_PATH|os.O_NOFOLLOW)
    try:
        sysnode=validate(fd,kind,node,identity)
        if action in ("remember","forget"):
            path,line=rule_for(kind,vidpid,serial)
            check_usb(sysnode,vidpid,serial)
            new=not os.path.lexists(path)
            install_rule(path,line,action=="forget")
        if action in ("once","undo") or (action=="remember" and acl=="1"):
            try:
                change_acl(fd,uid,identity,action=="undo")
            except Exception:
                if action=="remember" and new: install_rule(path,line,True)
                raise
    finally:
        os.close(fd)

if __name__=="__main__":
    try: main(sys.argv[1:])
    except Exception as exc:
        print(str(exc),file=sys.stderr)
        sys.exit(1)
'''
# Share only validation and naming functions with the normal, unprivileged process.
perm = {"__name__":"wine_devices_permissions"}
exec(compile(PERMISSION_HELPER,"permissions.py","exec"),perm)


def may_grant(d):
    return bool(d and d.identity and d.kind in perm["ALLOWED"] and re.fullmatch(perm["ALLOWED"][d.kind],d.path))


def permission_status(d):
    if not may_grant(d):
        return None,False
    saved=perm["session"](os.getuid(),*d.identity).is_file()
    rule=None
    if d.vidpid and re.fullmatch(r"\d+-[\d.]+",d.location) and (d.kind!="lpt" or "/usb/lp" in d.path):
        try:
            rule=perm["rule_for"](d.kind,d.vidpid.lower(),d.serial)[0]
        except ValueError:
            pass
    return rule,saved


def permissions(d,action):
    if not may_grant(d) or action not in ("once","remember","forget","undo"):
        raise Problem("Нет устройства для изменения доступа.")
    if device_numbers(d.path)!=d.identity:
        raise Problem("Устройство переподключено. Обнови список.")
    if d.discovered and action in ("once","remember"):
        check_live(d,d.path)
    if not all(Path(p).is_file() for p in ("/usr/bin/pkexec","/usr/bin/setfacl","/usr/bin/getfacl")):
        raise Problem("Установи пакеты Fedora командой sudo dnf install polkit acl.")
    persistent=action in ("remember","forget")
    if persistent and not permission_status(d)[0]:
        raise Problem("Для этого устройства нельзя создать правило udev.")
    args=[action,d.kind,d.path,*map(str,d.identity),d.vidpid.lower() if persistent else "",
          d.serial if persistent else "","0" if d.rights=="rw" else "1"]
    # Fixed trusted Python with -I -S. Only positional data comes from the device.
    ret=sp.run(["/usr/bin/pkexec","--disable-internal-agent","/usr/bin/python3","-I","-S","-c",
                PERMISSION_HELPER,*args],stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.PIPE,
               cwd="/",text=True,errors="replace")
    if ret.returncode==126:
        raise Problem("Запрос прав отменён.")
    if ret.returncode==127:
        raise Problem("Polkit не разрешил действие. Проверь системное окно подтверждения в сеансе GNOME или KDE.")
    if ret.returncode:
        raise Problem(ret.stderr.strip()[-600:] or "Не удалось изменить права на устройство.")
    if action in ("once","remember") and access(d.path,d.kind)!="rw":
        raise Problem("Нет доступа к узлу. Проверь права, ограничения сеанса и сообщения SELinux.")
    return dict(once="Права выданы до отключения устройства.",remember="Правило udev сохранено. Доступ проверен.",
                forget="Правило удалено. Для обновления прав переподключи устройство.",
                undo="Временная запись ACL отменена. Системные права сохранены.")[action]


MARK = """<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
<rect x="1" y="1" width="62" height="62" rx="17" fill="#7254dc"/>
<g fill="none" stroke="#fff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round">
<path d="M25 14v10m14-10v10M17 24h30M20 24v7a12 12 0 0 0 24 0v-7M32 43v6q0 5 5 5h4"/>
</g><circle cx="32" cy="33" r="3.5" fill="#7af0cd"/></svg>"""
FEDORA = "sudo dnf install python3-gobject python3-pyudev gtk4 libadwaita polkit acl wine"


def fedora_dependencies(opts):
    """Only for an explicit interactive --install. DNF displays the transaction first."""
    import platform
    try:
        fedora=platform.freedesktop_os_release().get("ID")=="fedora"
    except OSError:
        return
    if not fedora or not sys.stdin.isatty() or Path("/run/ostree-booted").exists():
        return
    packages=["python3-gobject","python3-pyudev","gtk4","libadwaita","polkit","acl","winetricks"]
    if not (opts.wine or shutil.which("wine") or shutil.which("wine64") or
            any(p.kind in ("native","flatpak") for p in profiles())):
        packages.append("wine")
    if not all(Path(p).is_file() for p in ("/usr/bin/rpm","/usr/bin/dnf","/usr/bin/sudo")):
        return
    missing=[p for p in packages if sp.run(["/usr/bin/rpm","-q","--quiet",p]).returncode]
    if missing:
        print("Пакеты Fedora для диспетчера и его функций — "+", ".join(missing)+".")
        print("Проверь список пакетов в DNF перед подтверждением.",flush=True)
        if sp.run(["/usr/bin/sudo","/usr/bin/dnf","install",*missing],cwd="/").returncode:
            sys.exit("Установка зависимостей не завершена. Ярлык не создан.")


def desktop_quote(path):
    return '"'+re.sub(r'(["\x60$\\])',lambda m:"\\"+m[0],str(path)).replace("\\","\\\\").replace("%","%%")+'"'

def install():
    data=Path(os.environ.get("XDG_DATA_HOME") or Path.home()/".local/share").absolute()
    exe=data/APP/(APP+".py")
    icon=data/"icons/hicolor/scalable/apps"/(APP_ID+".svg")
    desktop=data/"applications"/(APP_ID+".desktop")
    src=Path(__file__).read_bytes()
    if any(x in str(data) for x in "\n\r"):
        raise Problem("Нестандартный путь XDG_DATA_HOME.")
    helpers = []
    if any((probe_folder()/name).exists() for name,_ in PROBE_FILES.values()):
        for arch,(name,_) in PROBE_FILES.items():
            helpers.append((exe.parent/"probe"/name,probe_bytes(arch),0o644))
    entry=(f"[Desktop Entry]\nType=Application\nName={TITLE} (GNOME)\n"
           f"Comment=USB, HID, порты и диски для Wine и Bottles\nExec=/usr/bin/python3 {desktop_quote(exe)}\n"
           f"Icon={APP_ID}\nStartupWMClass={APP_ID}\nTerminal=false\nCategories=Settings;HardwareSettings;\n"
           "Keywords=Wine;Bottles;COM;USB;HID;LPT;Порты;\n")
    for p,body,mode in (*helpers,(exe,src,0o755),(icon,MARK.encode(),0o644),(desktop,entry.encode(),0o644)):
        if p.is_symlink() or (p.exists() and not p.is_file()):
            raise Problem(f"Не удалось сохранить {p}. Проверь путь.")
        new_file(p,body,mode)
    return desktop


def cli():
    parser=argparse.ArgumentParser(description=TITLE)
    parser.add_argument("--prefix",default="",help="путь к префиксу Wine")
    parser.add_argument("--wine",default="",help="путь к файлу wine")
    parser.add_argument("--list",action="store_true",help="вывести локальные устройства в JSON и выйти")
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument("--connections",action="store_true",help="показать видимые TCP/UDP сокеты --prefix в JSON")
    operation.add_argument("--monitor-install",metavar="EXE_ИЛИ_MSI",help="запустить установщик в копии --prefix, вывести отчёт JSON")
    operation.add_argument("--evac-copy",action="store_true",help="применить параметры ITC.EVAC.exe в новой копии --prefix")
    operation.add_argument("--run-profile",metavar="ID",help="запуск профиля по идентификатору ярлыка GNOME")
    operation.add_argument("--dependencies",metavar="EXE",help="проверить библиотеки EXE без установки в --prefix")
    operation.add_argument("--backups",action="store_true",help="список локальных резервных копий")
    operation.add_argument("--backup",metavar="ИМЯ",help="сохранить названную копию --prefix после закрытия Wine")
    operation.add_argument("--compare",metavar="ID",help="сравнить настройки копии с --prefix")
    operation.add_argument("--restore",metavar="ID",help="восстановить в новую папку --to")
    parser.add_argument("--to",metavar="ПУТЬ",help="полный путь новой папки для восстановления")
    parser.add_argument("--copy-profiles",action="store_true",help="добавить отдельные профили для восстановленных EXE")
    operation.add_argument("--probe",nargs="+",metavar="ИМЯ",
                        help="проверить через Windows API в --prefix, например COM3 P: HID:1234:ABCD")
    parser.add_argument("--install",action="store_true",help="проверить зависимости Fedora через DNF, создать ярлык и запустить программу")
    parser.add_argument("--version",action="version",version=VERSION)
    parser.add_argument("--install-only", action="store_true", help="только создать ярлык, без DNF и запуска окна")
    parser.add_argument("--prefixes", action="store_true", help="показать префиксы и бутылки в JSON")
    parser.add_argument("--bottles", choices=("native","flatpak"), help="тип Bottles для нестандартного пути --prefix")
    parser.add_argument("--self-test", action="store_true", help="проверить логику во временной папке")
    parser.add_argument("--smoke-test", action="store_true", help="открыть настоящее окно на несколько секунд")
    args=parser.parse_args()
    if (args.to is not None or args.copy_profiles) and not args.restore:
        parser.error("--to и --copy-profiles используются с --restore")
    if args.self_test:
        sys.exit(run_tests(args.smoke_test))
    if args.prefixes:
        print(json.dumps([asdict(p) for p in profiles(args.prefix)], default=str, ensure_ascii=False, indent=2))
        sys.exit(0)
    if args.list:
        print(json.dumps([asdict(d) for d in scan()],ensure_ascii=False,indent=2))
        sys.exit(0)
    if os.geteuid()==0:
        sys.exit("Запусти диспетчер от обычного пользователя. Для выдачи прав откроется окно polkit.")
    return args

FILTERS = (("all","Все устройства"), ("com","COM и LPT"), ("hid","HID"),
           ("usb","Другие USB"), ("drive","Диски и папки"), ("links","Назначения"),
           ("programs","Профили программ"), ("recent","Недавно подключённые"),
           ("runs","Журнал запусков"),("backups","Резервные копии"))
SYMBOLS = {"com":"network-wired-symbolic", "lpt":"printer-symbolic",
           "drive":"drive-removable-media-symbolic", "hid":"input-gaming-symbolic",
           "usb":"drive-harddisk-usb-symbolic", "links":"insert-link-symbolic",
           "programs":"application-x-executable-symbolic","runs":"document-open-recent-symbolic",
           "backups":"drive-harddisk-symbolic"}


def config_file():
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home()/".config")/APP/"gnome.json"


def settings():
    try:
        f = config_file()
        if f.is_file() and not f.is_symlink() and f.stat().st_size < 32768:
            data = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {k:v for k,v in data.items() if isinstance(v,str) and "\0" not in v}
    except (OSError,ValueError):
        pass
    return {}


def prepare_standard(loader):
    path = Path.home()/".wine"
    if path.is_symlink() or (path.exists() and (not path.is_dir() or any(path.iterdir()))):
        raise Problem("Папка ~/.wine уже занята. Существующие файлы оставлены на месте.")
    env = Registry(path,loader).env()
    code = sp.run([get_loader(loader),"wineboot.exe","--init"], env=env, cwd="/", timeout=240,
                  stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode
    if code or not prefix_ok(path):
        raise Problem("Не получилось создать префикс. Проверь Wine.")
    return profile_for(path)


def read_small(path, limit):
    if not path.is_file() or path.stat().st_size > limit:
        raise ValueError()
    with path.open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError()
    return data


def pe_header(path,imports=None,delayed=None):
    """Только заголовки и флаги CLI. Не загружаем код и не исполняем импорты."""
    if not path.is_file():
        raise ValueError()
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size

        def read(off, count):
            if off < 0 or off + count > size:
                raise ValueError()
            f.seek(off)
            data = f.read(count)
            if len(data) != count:
                raise ValueError()
            return data

        def u32(off):
            return struct.unpack("<I", read(off, 4))[0]

        if read(0, 2) != b"MZ":
            raise ValueError()
        offset = u32(60)
        if offset < 64 or read(offset, 4) != b"PE\x00\x00":
            raise ValueError()
        machine, count, hsize, flags = struct.unpack("<HH12xHH", read(offset+4, 20))
        if not (flags & 2) or not 1 <= count <= 96:
            raise ValueError()
        opt = offset + 24
        magic = struct.unpack("<H", read(opt, 2))[0]
        if magic not in (0x10b, 0x20b):
            raise ValueError()
        directory = 96 if magic == 0x10b else 112
        if hsize < directory:
            raise ValueError()
        sections = read(opt + hsize, count * 40)
        if imports is not None:
            def at(rva,n):
                for off in range(0,len(sections),40):
                    base,length,start = struct.unpack_from("<III",sections,off+12)
                    if base<=rva and rva-base+n<=length:
                        return start+rva-base,length-(rva-base)
                raise ValueError("Недопустимый RVA таблицы импорта.")

            # Standard and delay-load descriptors. Read names without mapping
            # executable code. Every read is bounded by the section and file.
            for index,width in ((1,20),(13,32)):
                if u32(opt+directory-4)<=index or hsize<directory+(index+1)*8:
                    continue
                addr,length = struct.unpack("<II",read(opt+directory+8*index,8))
                if not addr:
                    continue
                start,available = at(addr,width)
                for i in range(min(512,min(length,available)//width)):
                    record = read(start+i*width,width)
                    if not any(record):
                        break
                    name = struct.unpack_from("<I",record,12 if index==1 else 4)[0]
                    if index==13 and not record[0]&1:
                        base = u32(opt+28) if magic==0x10b else struct.unpack("<Q",read(opt+24,8))[0]
                        name -= base
                    pos,maximum = at(name,1)
                    raw = read(pos,min(256,maximum,size-pos))
                    dll,zero,_ = raw.partition(b"\0")
                    if zero and re.fullmatch(rb"[A-Za-z0-9._+-]{1,120}\.dll",dll,re.I):
                        name = dll.decode("ascii").lower()
                        if delayed is not None and index==13 and name not in imports:
                            delayed.add(name)
                        imports.add(name)
        machine_name = {0x14c:"I386", 0x8664:"AMD64", 0xaa64:"ARM64"}.get(machine,hex(machine))
        result = ("PE32" if directory == 96 else "PE32+") + " / " + machine_name
        if u32(opt+directory-4) > 14:
            if hsize < directory + 15*8:
                raise ValueError()
            rva = u32(opt+directory+14*8)
            if rva:
                cli = None
                for off in range(0,len(sections),40):
                    base, length, start = struct.unpack_from("<III",sections,off+12)
                    if base <= rva and rva-base+20 <= length:
                        cli = start + rva-base
                        break
                if cli is None or u32(cli) < 20:
                    raise ValueError()
                bits = u32(cli + 16)
                result += " / CLR"
                if machine == 0x14c:
                    if bits & 0x20000:
                        result += " / предпочтение 32 бит"
                    elif bits & 2:
                        result += " / требуются 32 бита"
                    elif bits & 1:
                        result += " / возможен AnyCPU"
        return result, bool(flags & 0x2000)


def registry_snapshot(path, wanted):
    sections = {k:{} for k in wanted}
    arch, section = "", None
    if not path.is_file() or path.stat().st_size > 128*1024*1024:
        raise ValueError()
    with path.open(encoding="utf-8",errors="replace") as f:
        for line in f:
            if line.startswith("#arch="):
                arch = line[6:].strip()
            elif line.startswith("["):
                section = sections.get(line[1:].partition("]")[0].replace("\\\\","\\").lower())
            elif section is not None and line.startswith('"'):
                pair = re.fullmatch(r'"([^"]+)"=(?:"([^"]*)"|dword:([0-9a-f]{8}))',line.strip(),re.I)
                if pair:
                    section[pair[1].lower()] = pair[2] if pair[3] is None else int(pair[3],16)
    return arch, sections


PROBE_FILES = {
    "win64": ("wine-probe.exe","96210f3f8bdd5246423a2bca2973f87074b1970a75301a1673fce43abfa48267"),
    "win32": ("wine-probe32.exe","cffa03f6e50391c8b3e0ce5b2a761be9c695e039af8731e020d7f971471b2aa6"),
}
DRIVE_TYPES = ("тип неизвестен","нет доступного корня","съёмный диск","локальный несъёмный диск",
               "сетевой диск","CD/DVD","диск в памяти")


def probe_folder():
    here = Path(__file__).resolve()
    if here.name==APP and here.parent.name=="bin":
        return here.parent.parent/"share"/APP/"probe"
    return here.parent/"probe"


def probe_bytes(arch):
    if arch not in PROBE_FILES:
        raise Problem("Не определена архитектура префикса. Проверь #arch в system.reg.")
    name,digest = PROBE_FILES[arch]
    try:
        data = read_small(probe_folder()/name,512*1024)
    except (OSError,ValueError) as exc:
        raise Problem(f"Нет доступного {name}. Установи RPM или скопируй каталог probe из той же версии проекта.") from exc
    if hashlib.sha256(data).hexdigest()!=digest:
        raise Problem(f"Контрольная сумма {name} не совпадает. Восстанови файлы этой версии диспетчера.")
    return data


def probe_targets(targets):
    names = []
    for arg in targets:
        if not isinstance(arg,str) or not arg.isascii():
            raise Problem("Недопустимый запрос Windows API.")
        name = arg.upper().replace("HID ","HID:",1)
        if not re.fullmatch(r"(?:COM|LPT)[1-9][0-9]{0,2}|[A-Z]:|HID:"+VIDPID,name):
            raise Problem("Укажи COM1–255, LPT1–255, букву с двоеточием или HID:VID:PID.")
        if name.startswith(("COM","LPT")) and int(name[3:])>255:
            raise Problem("Номер порта должен быть от 1 до 255.")
        if name not in names:
            names.append(name)
    if not 1<=len(names)<=32:
        raise Problem("Для проверки нужно от 1 до 32 назначений.")
    return tuple(names)


@dataclass(frozen=True)
class ProbeResult:
    target: str
    value: int
    error: bool = False

    def meets_requirement(self):
        return not self.error and (self.value==2 if self.target.endswith(":") else self.value>0)

    def description(self):
        if self.error:
            return f"Ошибка Windows API {self.value}. Видимость не определена."
        if self.target.endswith(":"):
            return DRIVE_TYPES[self.value]
        if self.target.startswith("HID:"):
            return f"Совпадений по VID/PID среди интерфейсов HID · {self.value}"
        return "Имя порта найдено" if self.value else "Имя порта не найдено"

    def advice(self):
        if self.error:
            return "Проверь версию Wine и повтори проверку после переподключения."
        if self.target.endswith(":"):
            if self.value in (0,1):
                return "Проверь монтирование и назначение буквы в этом префиксе."
            if self.value!=2:
                return "Если конфигуратору нужен съёмный диск, проверь тип этой буквы в winecfg → Диски."
            return "Тип подходит программам, которые ищут съёмный диск. Запись не проверялась."
        if self.target.startswith("HID:"):
            if self.value:
                return "У одного прибора может быть несколько интерфейсов. Совпадение модели не определяет экземпляр."
            return "Проверь доступ к hidraw, настройки WineBus и версию раннера."
        if self.value:
            return "Занятость порта и обмен данными не проверялись."
        return "Сверь назначение с реестром и перезапусти программы префикса."


def parse_probe(raw,targets):
    # Accept only the requested keys in order and constrained numeric values.
    # Never present or copy arbitrary helper/runner output.
    rows = []
    lines = raw.splitlines()
    if len(raw)<=4096 and len(lines)==len(targets):
        for line,target in zip(lines,targets):
            match = re.fullmatch(rb"WD1 ([A-Z0-9:]+) (OK|ERR) ([0-9]{1,10})",line)
            if not match or match[1]!=target.encode("ascii"):
                break
            value,error = int(match[3]),match[2]==b"ERR"
            maximum = 4096 if target.startswith("HID:") else 6 if target.endswith(":") else 1
            if (error and not 1<=value<=0xffffffff) or (not error and value>maximum):
                break
            rows.append(ProbeResult(target,value,error))
        if rows and len(rows)==len(targets):
            return tuple(rows)
    raise Problem("Получен неполный или неожиданный ответ wine-probe. Видимость устройств неизвестна.")


def run_probe(manager,targets):
    names = probe_targets(targets)
    manager.check()
    pr = manager.profile
    try:
        with (pr.path/"system.reg").open("rb") as f:
            match = re.search(rb"(?m)^#arch=(win32|win64)\r?$", f.read(8192))
    except OSError as exc:
        raise Problem("Не удалось прочитать system.reg.") from exc
    arch = match[1].decode("ascii") if match else ""
    data = probe_bytes(arch)
    # Use an isolated copy of the exact verified bytes. For Flatpak stage it
    # inside the bottle, never widen its sandbox or copy to the selected drive.
    parent = pr.path/"drive_c" if pr.kind=="flatpak" else None
    if parent and (parent.is_symlink() or resolved(parent)!=parent):
        raise Problem("Для проверки в Flatpak нужен обычный каталог drive_c внутри бутылки.")
    with tempfile.TemporaryDirectory(prefix="wine-devices-",dir=parent) as tmp:
        helper = Path(tmp)/"wine-probe.exe"
        new_file(helper,data)
        cmd = invocation(pr,manager.reg.loader,str(helper),*names,cwd=tmp)
        manager.check()
        with tempfile.TemporaryFile() as output:
            try:
                status = sp.run(cmd,env=manager.reg.env(),cwd="/" if parent else tmp,
                                stdin=sp.DEVNULL,stdout=output,stderr=sp.DEVNULL,timeout=45).returncode
            except sp.TimeoutExpired as exc:
                raise Problem("Проверка Windows API не завершилась за 45 секунд. Проверь окна Wine.") from exc
            if status:
                why = f"сигнал {-status}" if status<0 else f"код {status}"
                raise Problem(f"Не удалось выполнить wine-probe ({why}). Проверь запуск Wine в этом префиксе.")
            output.seek(0)
            rows = parse_probe(output.read(4097),names)
    manager.check()
    return arch,rows


def device_queries(d,assignments):
    if d.kind=="hid" and re.fullmatch(VIDPID,d.vidpid):
        return {"HID:"+d.vidpid.upper():d.path}
    return {s:a.link for s,a in assignments.items()
            if a.active and a.matched==d and a.link and port_type(s)==d.kind}


def probe_device(manager,d,queries):
    def verify():
        manager.check()
        links = existing_links(manager.prefix)
        if access(d.path,d.kind)!=d.rights:
            raise Problem("Доступ к устройству изменился. Обнови список.")
        for target,path in queries.items():
            if not target.startswith("HID:") and links.get(target)!=path:
                raise Problem("Назначение изменилось. Обнови список и повтори проверку.")
            check_live(d,path)

    with manager.lock():
        verify()
        flat = None
        if manager.profile.kind=="flatpak":
            flat = sandbox_status(manager.profile,list(queries.values()))
        arch,rows = run_probe(manager,queries)
        verify()
        return arch,rows,flat


@dataclass(frozen=True)
class Inspection:
    image: str
    details: tuple
    warnings: tuple

    def text(self):
        return "\n".join((self.image,*self.details,*("• "+msg for msg in self.warnings)))


def runtime_target(path):
    data = read_small(path,2_000_000)
    if b"<!doctype" in data.replace(b"\0",b"").lower():
        raise ValueError()
    for element in ET.fromstring(data).iter():
        if element.tag.split("}")[-1].lower()!="supportedruntime":
            continue
        version = element.get("version","").lower()
        match = re.fullmatch(r"\.NETFramework,Version=v([0-9.]{1,14})(?:,Profile=\w+)?",
                             element.get("sku","").replace(" ",""),re.I)
        return (version if re.fullmatch(r"v[.0-9]{1,14}",version) else "?",match[1] if match else "?")
    return None


def inspect_exe(pr,exe):
    """Read only local metadata. No Windows process, registry writes or installation."""
    exe = Path(exe)
    if not exe.is_file() or not os.access(exe,os.R_OK):
        raise Problem("EXE недоступен. Выбери установленную программу заново.")
    try:
        image,is_dll = pe_header(exe)
    except (OSError,ValueError) as exc:
        raise Problem("Не удалось прочитать заголовок Windows PE. Проверь EXE и целостность установки.") from exc
    if is_dll:
        raise Problem("Файл помечен как DLL. Выбери исполняемый файл программы.")
    details,warnings = [],[]
    evac = exe.name.lower()=="itc.evac.exe"
    if evac and "windows/installer/" in exe.as_posix().lower():
        warnings.append("Это копия из Windows Installer. Для EVAC выбери ITC.EVAC.exe из Program Files.")
    cfg = exe.with_name(exe.name+".config")
    target = None
    if cfg.is_file():
        try:
            target = runtime_target(cfg)
        except (OSError,ValueError,LookupError,ET.ParseError):
            warnings.append("Не удалось прочитать файл .exe.config.")
    if target:
        details.append("Запрошено · CLR "+target[0]+(" · .NET Framework "+target[1] if target[1]!="?" else ""))
    if evac and target!=("v4.0","4.5"):
        warnings.append("Не подтверждён целевой .NET Framework 4.5 в ITC.EVAC.exe.config. Уточни версию EVAC.")
    full = r"microsoft\net framework setup\ndp\v4\full"
    keys = ["software\\"+full,"software\\wow6432node\\"+full]
    try:
        arch,system = registry_snapshot(pr.path/"system.reg",keys)
    except (OSError,ValueError):
        arch,system = "",{}
    if arch in ("win32","win64"):
        details.append("Префикс · "+arch)
    else:
        warnings.append("Архитектура префикса не указана в system.reg.")
    if arch=="win32" and image.startswith("PE32+"):
        raise Problem("64-битный EXE не запустится в префиксе win32. Выбери префикс win64.")
    if evac or target or "CLR" in image:
        for i,key in enumerate(keys):
            if i and arch=="win32":
                break
            data = system.get(key,{})
            release = data.get("release")
            branch = "Wow6432Node" if i else "основная ветка"
            if isinstance(release,int) and data.get("install")==1:
                details.append(f".NET Full · {branch} · Release {release}"+(" (4.5)" if release==378389 else ""))
            else:
                release = 0
            if (evac or (target and target[1]=="4.5")) and release<378389:
                warnings.append("В реестре не подтверждён Microsoft .NET 4.5+ · "+branch+". Возможен Wine Mono.")
        details.append("Запись в реестре не подтверждает загрузку CLR. Её можно проверить по журналу.")
    if evac:
        app = r"software\wine\appdefaults\itc.evac.exe"
        lib = r"\dlloverrides"
        global_lib = r"software\wine\dlloverrides"
        try:
            _, user = registry_snapshot(pr.path/"user.reg",[app,app+lib,global_lib])
            win = user[app].get("version","")
            if isinstance(win,str) and re.fullmatch(r"win[a-z0-9]{1,12}",win):
                details.append("Windows для EVAC · "+win)
            for section,dll in ((app+lib,"msvcr100_clr0400"),(global_lib,"mscoree")):
                if user[section].get(dll)=="native":
                    details.append(dll+" · native"+(" для всего префикса" if section==global_lib else " для EVAC"))
                else:
                    warnings.append("В образце EVAC задано "+dll+" = native. Сравни загрузку DLL перед изменениями.")
        except (OSError,ValueError):
            warnings.append("Не удалось проверить параметры EVAC в user.reg.")
        for folder,clr,arch_name in (("syswow64","Framework","I386"),("system32","Framework64","AMD64")):
            if arch!="win64":
                continue
            win = pr.path/"drive_c/windows"
            for file in (win/folder/"mscoree.dll",win/folder/"msvcr100_clr0400.dll",
                         win/"Microsoft.NET"/clr/"v4.0.30319/clr.dll"):
                try:
                    dll,flag = pe_header(file)
                    if arch_name not in dll or not flag:
                        raise ValueError()
                except (OSError,ValueError):
                    warnings.append(f"Проверь {file.name} · {arch_name}. Не подтверждён формат DLL.")
        details.append("После появления окна входа проверь IP контроллера и маршрут Ethernet.")
    if pr.kind=="wine" and os.environ.get("WINEDLLOVERRIDES"):
        warnings.append("WINEDLLOVERRIDES задана в окружении диспетчера. Она может менять порядок загрузки DLL.")
    return Inspection(image,tuple(details),tuple(warnings))


TRACE = "-all,err+all,trace+loaddll"
LOG_LIMIT = 256*1024
HISTORY_LIMIT = 10
# A launcher may exit successfully before its child writes its first error.
# Do not wait indefinitely for unrelated Wine services holding the same pipe.
FOLLOW_SECONDS = 35
FAILURE_DRAIN_SECONDS = 1
# Cause, suggestion and search terms. The clipboard summary uses only fixed strings.
CAUSES = {
    "format": ("Неверный формат EXE или DLL",
               "Сверь архитектуру EXE, зависимостей и префикса. Проверь исходный установщик.",
               ("c000007b","badimageformatexception","bad exe format","invalid image format")),
    "import": ("Не удалось загрузить DLL",
               "Найди первую строку import_dll. Проверь компоненты программы и разрядность DLL. Используй установщик производителя.",
               ("err:module:import_dll","c0000135","status_dll_not_found","dllnotfoundexception")),
    "clr": ("Не удалось запустить среду .NET",
            "Сопоставь .exe.config и загруженные mscoree.dll и clr.dll. Проверь, какая реализация .NET выбрана в префиксе.",
            ("wine mono is not installed","could not load wine-mono","failed to load the runtime",
             "err:mscoree:","0x80131700","could not load clr")),
    "assembly": ("Не загрузилась сборка .NET",
                 "Уточни имя и версию сборки во вложенном исключении. Проверь DLL рядом с EXE и рабочий каталог.",
                 ("could not load file or assembly","system.io.fileloadexception")),
    "method": ("Вызван нереализованный метод",
               "Найди имя метода в стеке. Сравни реализацию .NET и версию Wine в тестовом префиксе.",
               ("system.notimplementedexception","unimplemented function ")),
    "xaml": ("Ошибка при загрузке интерфейса XAML",
             "Проверь вложенное исключение, зависимости WPF и версию среды .NET.",
             ("xamlparseexception","system.windows.markup.xamlreader.")),
    "display": ("Не удалось создать графическое окно",
                "Запусти диспетчер из своего графического сеанса GNOME. Проверь доступ к дисплею в Flatpak.",
                ("nodrv_createwindow","cannot open display","could not open display","no driver could be loaded")),
    "access": ("Отказано в доступе",
               "Уточни объект ошибки в журнале. Проверь права на папку, узел устройства и его видимость в Flatpak.",
               ("permission denied","system.unauthorizedaccessexception","access is denied")),
    "driver": ("Не удалось загрузить драйвер",
               "Проверь, нужен ли программе драйвер ядра Windows. Для оборудования ищи штатный интерфейс COM, HID или USB в Linux.",
               ("err:ntoskrnl:","failed to load driver","err:winedevice:","status_driver_unable_to_load")),
    "memory": ("Сбой выделения или освобождения памяти",
               "Сравни с запуском wineboot в отдельном пустом префиксе той же версии Wine.",
               ("free(): invalid pointer","double free or corruption","malloc(): corrupted")),
    "crash": ("Необработанное исключение",
              "Проверь первую ошибку над стеком вызовов. Повтори запуск в копии префикса с тем же загрузчиком.",
              ("unhandled exception","unhandled page fault","c0000005","необработанное исключение")),
}


def find_causes(text):
    lower = text.lower()
    return [k for k,(_,_,terms) in CAUSES.items() if any(t in lower for t in terms)]


def loaded_libraries(text):
    pairs = re.findall(r"\b(mscoree|msvcr100_clr0400|clr|presentationframework|presentationcore|wpfgfx_cor3)"
                       r"\.dll\b[^\r\n]{0,180}\b(native|builtin)\b",text,re.I)
    return sorted(set(name.lower()+".dll · "+kind.lower() for name,kind in pairs))


def missing_dll(text):
    # For local display only. Do not copy user-supplied DLL names to the summary.
    match = re.search(r"import_dll\s+Library\s+[\"']?([\w.+-]{1,120}\.dll)\b",text,re.I)
    return match[1] if match else ""


def library_advice(dll):
    name = dll.lower()
    if name in ("mscoree.dll","msvcr100_clr0400.dll","clr.dll"):
        return "Проверь среду .NET и переопределения DLL в выбранном префиксе. Сравни журнал с настройками EXE."
    match = re.fullmatch(r"(?:msvcp|msvcr|msvcm|atl|vcomp)(90|100)\.dll",name)
    if match:
        version = "2008" if match[1]=="90" else "2010"
        return f"Проверь компоненты Microsoft Visual C++ {version} для разрядности программы в этом префиксе. Используй установщик производителя."
    if name=="sdl2.dll":
        return "Проверь комплектность установки и разрядность SDL2.dll рядом с EXE. Восстанови файлы штатным установщиком."
    return CAUSES["import"][1]


def log_text(data):
    if data.startswith((b"\xff\xfe",b"\xfe\xff")):
        return data.decode("utf-16","replace")
    return data.replace(b"\0",b"").decode("utf-8","replace")


class Capture:
    """Bound RAM and disk use. Retain the start and end, plus error categories from the middle."""
    def __init__(self):
        self.head = bytearray()
        self.tail = bytearray()
        self.total = 0
        self.found = set()
        self.carry = b""
        self.dll = ""
        self.specific = ""

    def feed(self,data):
        self.total += len(data)
        chunk = self.carry+data
        text = log_text(chunk)
        self.found.update(find_causes(text))
        # A status explaining termination is stronger evidence than an unrelated
        # service warning. Keep a single bounded filename even if the line rolls out.
        for match in re.finditer(r"\b(?:0x)?(c000007b|c0000135)\b",text,re.I):
            self.specific = "format" if match[1].lower()=="c000007b" else "import"
        if not self.dll:
            self.dll = missing_dll(text)
        self.carry = chunk[-512:]
        take = min(len(data),LOG_LIMIT//2-len(self.head))
        self.head.extend(data[:take])
        self.tail.extend(data[take:])
        if len(self.tail)>LOG_LIMIT//2:
            del self.tail[:-LOG_LIMIT//2]

    def causes(self):
        order = [k for k in CAUSES if k in self.found]
        # Generic access errors are common even in otherwise successful runs.
        return tuple(sorted(order,key=lambda k:(k!=self.specific,k=="access")))

    def text(self):
        if self.total<=LOG_LIMIT:
            return log_text(self.head+self.tail)
        return log_text(self.head)+"\n\n[Середина журнала пропущена]\n\n"+log_text(self.tail)


@dataclass(frozen=True)
class LaunchRecord:
    key: str
    name: str
    kind: str
    mode: str
    when: int
    duration: int
    code: int | None
    facts: str
    log: str
    causes: tuple
    dll: str = ""
    late_output: bool = False
    limited: bool = False

    @property
    def status(self):
        if self.mode=="import":
            return "Журнал из файла"
        if self.code is None:
            return "Выполняется"
        if self.code < 0:
            return f"Загрузчик остановлен · сигнал {-self.code}"
        return f"Код выхода {self.code}"

    @property
    def outcome(self):
        if self.mode=="import":
            return "Загружен журнал"
        return self.status if self.code is None else self.status+f" · {self.duration/1000:.1f} с"

    @property
    def heading(self):
        if self.code==0 and self.causes:
            return "После выхода загрузчика есть сообщения" if self.late_output else "Есть сообщения в журнале"
        if self.causes:
            return CAUSES[self.causes[0]][0]
        if self.code:
            return "Загрузчик завершился с ошибкой"
        if self.mode=="import":
            return "Знакомых признаков сбоя нет"
        if self.code is None:
            return "Загрузчик работает"
        if self.limited:
            return "Наблюдение завершено по таймеру"
        return "Загрузчик завершился без ошибки"

    def observation(self):
        if self.mode=="import":
            return "Проверены только начало и конец большого файла." if self.limited else ""
        notes = []
        if self.late_output:
            notes.append("После выхода загрузчика поступил дополнительный вывод. Его источник не установлен.")
        if self.limited:
            notes.append("Канал остался открыт. Более поздние сообщения могли не попасть в журнал.")
        if self.late_output or self.limited:
            notes.append("Код и время относятся к загрузчику. Код дочерней программы неизвестен.")
        return " ".join(notes)

    def summary(self):
        # Never include paths, raw environment/output, program names, file names or persisted facts.
        rows = ["Wine Devices "+VERSION,KINDS[self.kind] if self.mode!="import" else "Импорт журнала",
                self.outcome]
        if self.observation():
            rows.append(self.observation())
        rows.extend("Признак · "+CAUSES[key][0] for key in self.causes)
        rows.extend(loaded_libraries(self.log))
        if not self.causes:
            rows.append("Признаки известных ошибок не обнаружены.")
        rows.append("Открытие окна и связь с прибором не проверялись.")
        return "\n".join(rows)


def import_record(path):
    path = Path(path)
    if not path.is_file():
        raise Problem("Выбери обычный текстовый журнал Wine.")
    capture = Capture()
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size>16*1024*1024:
            capture.feed(f.read(LOG_LIMIT//2))
            capture.carry = b""
            f.seek(-LOG_LIMIT//2,os.SEEK_END)
            capture.total = size-LOG_LIMIT//2
        while data:=f.read(65536):
            capture.feed(data)
            if capture.total>max(size,16*1024*1024)+65536:
                raise Problem("Файл продолжает изменяться. Сохрани копию и попробуй снова.")
    trace = capture.text()
    if not trace.strip():
        raise Problem("Журнал пуст. Выбери файл с выводом Wine.")
    return LaunchRecord(os.urandom(12).hex(),path.name,"wine","import",int(time.time()),0,None,
                        "",trace,capture.causes(),capture.dll,limited=size>16*1024*1024)


def trace_dir():
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home()/".local/state")/APP/"diagnostics"


def trace_files(folder):
    if folder.is_symlink() or not folder.is_dir() or folder.stat().st_uid!=os.getuid():
        return []
    return sorted((p for p in folder.iterdir() if re.fullmatch(r"[a-f0-9]{24}\.json",p.name)
                   and not p.is_symlink() and p.is_file() and p.stat().st_uid==os.getuid()),
                  key=lambda p:p.stat().st_mtime_ns,reverse=True)


def save_trace(folder,record):
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    if (folder.is_symlink() or folder.stat().st_uid!=os.getuid() or folder.stat().st_mode & 0o077):
        raise Problem("Проверь права на каталог диагностики. Нужен личный каталог с режимом 0700.")
    if record.mode!="trace" or record.code is None or not re.fullmatch("[a-f0-9]{24}",record.key):
        raise Problem("Нельзя сохранить незавершённый запуск.")
    new_file(folder/(record.key+".json"),json.dumps(asdict(record),ensure_ascii=False).encode("utf-8","replace"))
    for path in trace_files(folder)[HISTORY_LIMIT:]:
        path.unlink(missing_ok=True)


def load_traces(folder):
    records = []
    try:
        files = trace_files(folder)
    except OSError:
        return []
    for path in files[:HISTORY_LIMIT]:
        try:
            r = LaunchRecord(**json.loads(read_small(path,2*1024*1024)))
            if (r.mode!="trace" or r.kind not in KINDS or r.key!=path.stem or
                    type(r.late_output) is not bool or type(r.limited) is not bool or
                    not isinstance(r.dll,str) or (r.dll and not re.fullmatch(r"[\w.+-]{1,120}\.dll",r.dll,re.I)) or
                    not all(isinstance(s,str) for s in (r.name,r.facts,r.log)) or
                    not all(type(v) is int and abs(v)<10**14 for v in (r.duration,r.code,r.when)) or
                    not 0<=r.when<32503680000 or not isinstance(r.causes,list) or
                    len(r.causes)>len(CAUSES) or any(k not in CAUSES for k in r.causes)):
                continue
            records.append(replace(r,causes=tuple(r.causes)))
        except (OSError,ValueError,TypeError,RecursionError):
            continue
    return records


class Launch:
    """One user-initiated run. The watcher owns the process and never touches GTK."""
    def __init__(self,proc,program,kind,inspection,trace,save):
        self.done = threading.Event()
        self.save_error = False
        self.folder = trace_dir() if trace and save else None
        self.proc = proc
        self.start = time.monotonic()
        self.record = LaunchRecord(os.urandom(12).hex(),Path(program).name,kind,
                        "trace" if trace else "normal",int(time.time()),0,None,
                        inspection.text() if inspection else "","",())
        # Keep draining while a diagnostics window is closed. No Wine process is killed on close.
        threading.Thread(target=self.watch,daemon=False,name="Wine launch monitor").start()

    def watch(self):
        capture = Capture()
        stop = exited = None
        late = limited = False
        preview = self.start
        def snapshot():
            return replace(self.record,code=self.proc.returncode,
                duration=round(1000*((exited or time.monotonic())-self.start)),
                log=capture.text() if self.record.mode=="trace" else "",
                dll=capture.dll if self.record.mode=="trace" else "",
                causes=capture.causes(),late_output=late,limited=limited)
        try:
            with (self.proc.stdout or self.proc.stderr) as stream, selectors.DefaultSelector() as selector:
                selector.register(stream,selectors.EVENT_READ)
                while True:
                    if stop is None and self.proc.poll() is not None:
                        exited = time.monotonic()
                        stop = exited + (FOLLOW_SECONDS if self.proc.returncode==0 else FAILURE_DRAIN_SECONDS)
                        self.record = snapshot()
                    if stop is not None and time.monotonic()>=stop:
                        limited = True
                        break
                    if selector.select(.1):
                        data = os.read(stream.fileno(),65536)
                        if not data:
                            break
                        if exited is not None:
                            late = True
                        capture.feed(data)
                    if time.monotonic()-preview>1:
                        preview = time.monotonic()
                        self.record = snapshot()
        except OSError:
            self.save_error = True
        self.proc.wait()
        self.record = snapshot()
        if self.folder:
            try:
                save_trace(self.folder,self.record)
            except (OSError,ValueError,Problem):
                self.save_error = True
        self.done.set()


def start_program(pr, loader, program, *, trace=False, save=False, inspected=None,options=None):
    if not prefix_ok(pr.path):
        raise Problem("Укажи существующий префикс.")
    local = os.path.isabs(program)
    cwd = str(Path(program).parent) if local else "/"
    if local and inspected is None:
        inspected = inspect_exe(pr,program)
    debug = TRACE if trace else "-all,err+all"
    cmd = invocation(pr,loader,program,cwd=cwd,debug=debug)
    env = Registry(pr.path,loader,pr).env()
    env["WINEDEBUG"] = debug
    if options:
        program_environment(env,*options)
    origin = (pr,loader,str(program),file_stamp(program)) if local else None
    proc = sp.Popen(cmd,cwd="/" if pr.kind=="flatpak" else cwd,env=env,stdin=sp.DEVNULL,
                    stdout=sp.PIPE if trace else sp.DEVNULL,stderr=sp.STDOUT if trace else sp.PIPE,
                    start_new_session=True)
    session = Launch(proc,program,pr.kind,inspected,trace,save)
    session.prefix = pr.path
    session.origin = origin
    return session


@dataclass(frozen=True)
class SavedProgram:
    name: str
    prefix: str
    kind: str
    runner: str
    loader: str
    exe: str
    bindings: dict
    locale: str = ""
    graphics: str = ""

    def validate(self):
        if self.locale not in LOCALES or self.graphics not in GRAPHICS or (self.kind!="wine" and (self.locale or self.graphics)):
            raise ValueError()
        for value in (self.name,self.prefix,self.kind,self.runner,self.loader,self.exe):
            if not isinstance(value,str) or "\0" in value or "\n" in value:
                raise ValueError()
        if (not self.name.strip() or len(self.name)>100 or self.kind not in ("wine","native","flatpak")
                or not Path(self.prefix).is_absolute() or not Path(self.exe).is_absolute()
                or Path(self.exe).suffix.lower()!=".exe" or not isinstance(self.bindings,dict)):
            raise ValueError()
        for slot,rule in self.bindings.items():
            port_type(slot)
            if not valid_rule(rule):
                raise ValueError()
            if "access" in rule and (not slot.endswith(":") or rule["access"]!="rw"):
                raise ValueError()
            if "api" in rule and rule["api"]!=("removable" if slot.endswith(":") else "present"):
                raise ValueError()


def programs_file():
    return config_file().with_name("programs.json")


def load_programs():
    path = programs_file()
    if not os.path.lexists(path):
        return {}
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size>2**20:
            raise ValueError()
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data,list):
            raise ValueError()
        result = {}
        for record in data:
            program = SavedProgram(**record)
            program.validate()
            if program.name in result:
                raise ValueError()
            result[program.name] = program
        return result
    except (ValueError,TypeError,Problem) as exc:
        raise Problem(f"Не удалось прочитать профили. Файл сохранён без изменений.\n{path}") from exc


def save_programs(expected, programs):
    path = programs_file()
    path.parent.mkdir(parents=True,exist_ok=True)
    fd = os.open(path.parent,os.O_DIRECTORY|os.O_RDONLY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if load_programs()!=expected:
            raise Problem("Список профилей изменился. Открой раздел заново.")
        for p in programs.values():
            p.validate()
        data = json.dumps([asdict(p) for p in programs.values()],indent=2).encode()
        if len(data)>2**20:
            raise Problem("Слишком много профилей.")
        new_file(path,data)
    finally:
        os.close(fd)


# Local backups never launch Wine. A completed directory contains just a manifest
# and a compressed tar. Device links are inert archive entries, never directories.
BACKUP_ID = r"[0-9a-f]{24}"
MANIFEST_LIMIT = 4*1024*1024
BLOCK = 1024*1024


def backup_home():
    data = Path(os.environ.get("XDG_DATA_HOME") or Path.home()/".local/share")
    return data.expanduser().absolute()/APP/"backups"


def private_dir(path):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode & 0o077:
        raise Problem(f"Нужен личный каталог с правами 0700 без символической ссылки · {path}")


def backup_file(path):
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode & 0o077:
        os.close(fd)
        raise Problem("Проверь владельца и права файлов резервной копии.")
    return os.fdopen(fd,"rb")


def publish_new(source,destination):
    # Linux RENAME_NOREPLACE prevents even an empty directory created between
    # confirmation and publication from being overwritten.
    import ctypes
    rename = getattr(ctypes.CDLL(None,use_errno=True),"renameat2",None)
    if not rename:
        raise Problem("Система не поддерживает безопасное переименование без перезаписи.")
    if rename(-100,os.fsencode(source),-100,os.fsencode(destination),1):
        err = ctypes.get_errno()
        raise OSError(err,os.strerror(err),str(destination))


def byte_size(size):
    for unit in ("Б","КиБ","МиБ","ГиБ","ТиБ"):
        if size<1024 or unit=="ТиБ":
            return f"{size:.1f} {unit}" if unit!="Б" else f"{size} Б"
        size /= 1024


class BackupProgress:
    def __init__(self):
        self.cancel = threading.Event()
        self.transition = threading.Lock()
        self.installing = False
        self.status = ("Подготовка…",0,0)

    def request_cancel(self):
        with self.transition:
            if not self.installing:
                self.cancel.set()

    def start_installer(self,selected):
        # A click during the final verification must either cancel the job or
        # arrive after the handoff. Never interrupt a running Windows installer.
        with self.transition:
            self.update("Winetricks · "+", ".join(selected))
            self.installing = True

    def update(self,stage,done=0,total=0):
        if self.cancel.is_set():
            raise Problem("Операция отменена. Исходный префикс сохранён.")
        self.status = stage,done,total


def stream_hash(stream,progress=None,total=0):
    sha = hashlib.sha256()
    size = 0
    while part:=stream.read(BLOCK):
        sha.update(part)
        size += len(part)
        if progress:
            progress.update("Проверяю SHA-256",size,total)
    return sha.hexdigest()


def wine_running(prefix):
    """Best effort, including Wine started outside this application."""
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal() or int(process.name)==os.getpid():
            continue
        try:
            if process.stat().st_uid!=os.getuid():
                continue
            comm = (process/"comm").read_text(errors="replace").strip().lower()
            exe = Path(os.readlink(process/"exe")).name.lower()
            if not (exe.startswith(("wine","wineserver")) or comm.endswith(".exe")
                    or comm.startswith("wineserver")):
                continue
            with (process/"environ").open("rb") as f:
                names = f.read(2*1024*1024).split(b"\0")
            var = next((v[11:] for v in names if v.startswith(b"WINEPREFIX=")),b"")
            if resolved(os.fsdecode(var) if var else Path.home()/".wine")==prefix:
                return True
        except (OSError,ValueError):
            continue
    return False


def check_backup_source(m):
    m.check()
    p = m.prefix
    if not (p/"system.reg").is_file() or any((p/f).is_symlink() for f in ("drive_c","system.reg","user.reg","userdef.reg")):
        raise Problem("Для копирования нужны собственные drive_c и файлы реестра без внешних ссылок.")
    if wine_running(p):
        raise Problem("Этот префикс используется. Закрой программы и дождись выхода Wine.")
    for line in MOUNTS.read_bytes().splitlines():
        fields = line.split()
        if len(fields)>4:
            mount = re.sub(rb"\\([0-7]{3})",lambda v:bytes([int(v[1],8)]),fields[4])
            if p in Path(os.fsdecode(mount)).parents:
                raise Problem("Внутри префикса есть точка монтирования. Отключи её перед копированием.")


def backup_settings(manager):
    """Read only a short list of compatibility settings. No reg.exe, no loader."""
    p,pr = manager.prefix,manager.profile
    out = {"Среда":KINDS[pr.kind],"Раннер":pr.runner or "Wine"}
    try:
        loader = get_loader(manager.reg.loader) if pr.kind=="wine" else runner_path(pr)
        out["Загрузчик"] = loader
        exe = resolved(loader)
        if exe.is_file() and exe.stat().st_size<=128*1024*1024:
            with exe.open("rb") as file:
                out["Загрузчик · SHA-256"] = stream_hash(file)
        if pr.kind=="wine" and Path("/usr/bin/rpm").is_file():
            rpm = sp.run(["/usr/bin/rpm","-qf","--qf","%{NAME} %{VERSION}-%{RELEASE}",str(exe)],
                         stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=5)
            if rpm.returncode==0:
                out["Пакет Wine"] = rpm.stdout.decode("utf-8","replace")[:200]
    except (OSError,Problem,sp.TimeoutExpired):
        out.setdefault("Загрузчик",manager.reg.loader or "Недоступен")
    net = r"microsoft\net framework setup\ndp\v4\full"
    branches = {"software\\"+net:".NET v4 Full","software\\wow6432node\\"+net:".NET v4 Full · Wow6432Node"}
    for leaf in ("system.reg","user.reg"):
        reg = p/leaf
        if not os.path.lexists(reg):
            continue
        if reg.is_symlink() or not reg.is_file() or reg.stat().st_size>128*1024*1024:
            raise Problem("Не удалось безопасно прочитать "+leaf)
        section = ""
        with reg.open(encoding="utf-8",errors="replace") as stream:
            for line in stream:
                if line.startswith("#arch=") and leaf=="system.reg":
                    out["Архитектура"] = line[6:].strip()
                if line.startswith("["):
                    section = line[1:].partition("]")[0].replace("\\\\","\\").lower()
                    continue
                if not line.startswith('"'):
                    continue
                pair = re.fullmatch(r'"([^"]{1,256})"=(?:"(.*)"|dword:([0-9a-fA-F]{8}))',line.strip())
                if not pair:
                    continue
                key = pair[1].lower()
                value = pair[2] if pair[3] is None else str(int(pair[3],16))
                label = ""
                if leaf=="system.reg":
                    if section in branches and key in ("install","version","release"):
                        label = branches[section]+" · "+key.capitalize()
                    elif section==r"software\wine\ports" and re.fullmatch(r"(com|lpt)\d+",key):
                        label = "Порты Wine · "+key.upper()
                    elif re.fullmatch(r"system\\(?:currentcontrolset|controlset001)\\services\\winebus(?:\\devices\\[0-9a-f]{4}/[0-9a-f]{4})?",section) and key in ("hidraw","disablehidraw"):
                        label = "WineBus · "+section.rsplit("\\",1)[-1]+" · "+key
                else:
                    app = re.fullmatch(r"software\\wine(?:\\appdefaults\\([^\\]+\.exe))?(\\dlloverrides)?",section)
                    if app and (app[2] or key=="version"):
                        label = (app[1] or "Весь префикс")+" · "+(("DLL · "+key) if app[2] else "Windows")
                if label:
                    out[label] = value[:2048]
    for slot in (p/"dosdevices").iterdir():
        if slot.is_symlink() and re.fullmatch(r"(?:[a-z]::?|(?:com|lpt)[1-9]\d{0,2})",slot.name,re.I):
            out["Ссылка · "+slot.name.upper()] = os.readlink(slot)
    log = p/"winetricks.log"
    if not log.is_symlink() and log.is_file() and log.stat().st_size<=1024*1024:
        verbs = set(log.read_text(errors="replace").splitlines())
        out["Winetricks"] = ", ".join(sorted(v for v in verbs if re.fullmatch(r"[\w.-]+",v)))[:4096]
    return out


@dataclass(frozen=True)
class Backup:
    key: str
    name: str
    created: int
    source: str
    kind: str
    settings: dict
    profiles: list
    size: int
    count: int
    packed: int
    digest: str
    format: int = 1
    nonce: str = ""

    @property
    def date(self):
        return time.strftime("%d.%m.%Y · %H:%M",time.localtime(self.created))

    @property
    def folder(self):
        return backup_home()/self.key

    def summary(self):
        return dict(id=self.key,name=self.name,source=self.source,kind=self.kind,
                    created=self.created,bytes=self.packed,profiles=len(self.profiles))


def load_backup(key):
    if not isinstance(key,str) or not re.fullmatch(BACKUP_ID,key):
        raise Problem("Недопустимый номер резервной копии.")
    folder = backup_home()/key
    private_dir(folder.parent)
    private_dir(folder)
    with backup_file(folder/"info.json") as f:
        raw = f.read(MANIFEST_LIMIT+1)
    try:
        if len(raw)>MANIFEST_LIMIT or hashlib.sha256(raw).hexdigest()[:24]!=key:
            raise ValueError()
        item = Backup(key=key,**json.loads(raw))
        if (item.format!=1 or item.kind not in ("wine","native","flatpak") or
                not isinstance(item.name,str) or not item.name.strip() or len(item.name)>90 or
                not isinstance(item.source,str) or not Path(item.source).is_absolute() or
                not isinstance(item.settings,dict) or not isinstance(item.profiles,list) or
                not all(isinstance(k,str) and isinstance(v,str) for k,v in item.settings.items()) or
                not all(type(v) is int and 0<=v<2**60 for v in (item.size,item.count,item.packed,item.created)) or
                item.created>=32503680000 or not re.fullmatch("[0-9a-f]{64}",item.digest)):
            raise ValueError()
        for row in item.profiles:
            program = SavedProgram(**row)
            program.validate()
            if program.prefix!=item.source or program.kind!=item.kind:
                raise ValueError()
        with backup_file(folder/"prefix.tar.gz") as f:
            if os.fstat(f.fileno()).st_size!=item.packed:
                raise ValueError()
        return item
    except (TypeError,ValueError,RecursionError) as exc:
        raise Problem("Метаданные или размер резервной копии не совпадают. Восстановление отменено.") from exc


def list_backups():
    root = backup_home()
    if not os.path.lexists(root):
        return [],0
    private_dir(root)
    rows,broken = [],0
    for folder in root.iterdir():
        if re.fullmatch(BACKUP_ID,folder.name):
            try:
                rows.append(load_backup(folder.name))
            except (OSError,Problem):
                broken += 1
    return sorted(rows,key=lambda b:(b.created,b.key),reverse=True),broken


def remove_backup(backup):
    if backup!=load_backup(backup.key):
        raise Problem("Список копий изменился. Обнови окно.")
    if set(p.name for p in backup.folder.iterdir())!={"prefix.tar.gz","info.json"}:
        raise Problem("В папке копии есть другие файлы. Удаление отменено.")
    # Only the two explicitly owned files, never a recursive removal.
    for name in ("prefix.tar.gz","info.json"):
        (backup.folder/name).unlink()
    backup.folder.rmdir()


def compare_backup(backup,manager):
    manager.check()
    current = backup_settings(manager)
    return [(key,backup.settings.get(key),current.get(key))
            for key in sorted(backup.settings.keys()|current.keys(),key=natural)
            if backup.settings.get(key)!=current.get(key)]


def walk_prefix(prefix,progress,visit=None):
    """All traversal is relative to open directory handles, including regular files."""
    result = {}
    root_dev = prefix.stat().st_dev
    def walk(fd,parent):
        for name in sorted(os.listdir(fd)):
            if progress.cancel.is_set():
                raise Problem("Операция отменена.")
            st = os.stat(name,dir_fd=fd,follow_symlinks=False)
            path = parent+name
            if st.st_dev!=root_dev:
                raise Problem("Внутри префикса есть другой том. Копирование остановлено.")
            if not (stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode) or stat.S_ISREG(st.st_mode)):
                raise Problem("Специальный файл в префиксе · "+path+". Закрой Wine и проверь папку.")
            result[path] = (st.st_mode,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
            if visit:
                visit(fd,name,path,st)
            if stat.S_ISDIR(st.st_mode):
                sub = os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                try:
                    if not os.path.samestat(os.fstat(sub),st):
                        raise Problem("Папка префикса изменилась во время копирования.")
                    walk(sub,path+"/")
                finally:
                    os.close(sub)
    root = os.open(prefix,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        walk(root,"")
    finally:
        os.close(root)
    return result


def create_backup(manager,name,progress=None,*,locked=False):
    progress = progress or BackupProgress()
    name = name.strip()
    if not name or len(name)>90 or not name.isprintable():
        raise Problem("Задай название резервной копии длиной до 90 символов.")
    p,root = manager.prefix,backup_home()
    if resolved(root).is_relative_to(p) or p.is_relative_to(resolved(root)):
        raise Problem("Хранилище и исходный префикс должны находиться в разных папках.")
    with nullcontext() if locked else manager.lock():
        check_backup_source(manager)
        progress.update("Считаю объём…")
        before = walk_prefix(p,progress)
        size = sum(v[2] for v in before.values() if stat.S_ISREG(v[0]))
        config = backup_settings(manager)
        programs = [asdict(v) for v in load_programs().values()
                    if v.prefix==str(p) and v.kind==manager.profile.kind]
        root.mkdir(mode=0o700,parents=True,exist_ok=True)
        private_dir(root)
        done = 0

        class Reader:
            def read(self,length):
                nonlocal done
                chunk = self.file.read(length)
                done += len(chunk)
                progress.update("Сжимаю префикс",done,size)
                return chunk

        def write(fd,leaf,path,st):
            entry = tarfile.TarInfo(path)
            entry.mode = stat.S_IMODE(st.st_mode)&0o777
            entry.mtime = st.st_mtime
            if stat.S_ISDIR(st.st_mode):
                entry.type = tarfile.DIRTYPE
            elif stat.S_ISLNK(st.st_mode):
                entry.type = tarfile.SYMTYPE
                entry.linkname = os.readlink(leaf,dir_fd=fd)
            else:
                number = os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
                with os.fdopen(number,"rb") as f:
                    if not os.path.samestat(st,os.fstat(number)):
                        raise Problem("Файл префикса изменился. Повтори копирование.")
                    entry.size = st.st_size
                    reader = Reader()
                    reader.file = f
                    tar.addfile(entry,reader)
                    return
            tar.addfile(entry)

        with tempfile.TemporaryDirectory(prefix=".saving-",dir=root) as tmp:
            stage = Path(tmp)/"snapshot"
            stage.mkdir(mode=0o700)
            with (stage/"prefix.tar.gz").open("x+b") as output:
                os.fchmod(output.fileno(),0o600)
                with tarfile.open(fileobj=output,mode="w:gz",compresslevel=1,
                                  format=tarfile.PAX_FORMAT,copybufsize=BLOCK) as tar:
                    copied = walk_prefix(p,progress,write)
                output.flush()
                os.fsync(output.fileno())
                packed = output.tell()
                output.seek(0)
                digest = stream_hash(output,progress,packed)
            check_backup_source(manager)
            if before!=copied or before!=walk_prefix(p,progress) or done!=size:
                raise Problem("Префикс изменился. Закрой программы и создай копию заново.")
            info = Backup("",name,int(time.time()),str(p),manager.profile.kind,config,programs,
                          size,len(before),packed,digest,nonce=os.urandom(8).hex())
            data = asdict(info)
            del data["key"]
            raw = json.dumps(data,sort_keys=True).encode()
            if len(raw)>MANIFEST_LIMIT:
                raise Problem("Слишком большой список настроек префикса.")
            new_file(stage/"info.json",raw)
            key = hashlib.sha256(raw).hexdigest()[:24]
            progress.update("Сохраняю копию…")
            publish_new(stage,root/key)
        return load_backup(key)


def restore_default(backup):
    old = Path(backup.source)
    parent = old.parent if old.parent.is_dir() else Path.home()
    base = old.name
    if backup.kind in ("native","flatpak"):
        # Don't register a second bottle with the same name or internal ID.
        parent = next((base for kind,base in bottle_roots() if kind==backup.kind and base.is_dir()),Path.home())
        base = "wine-"+base
    return parent/(base+"-restored-"+time.strftime("%Y%m%d-%H%M%S"))


def rebase_path(value,old,new):
    if not value or not isinstance(value,str) or not os.path.isabs(value):
        return value
    path = Path(os.path.normpath(value))
    return str(new/path.relative_to(old)) if path.is_relative_to(old) else value


def rebase_link(target,relative,old,new):
    if os.path.isabs(target):
        return rebase_path(target,old,new)
    absolute = Path(os.path.normpath(old/relative.parent/target))
    if absolute.is_relative_to(old):
        return target
    # Relative external links must continue to refer to the same external target.
    return str(absolute)


def rebase_journal(root,old,new):
    journal = root/".wine-devices-v1.json"
    if not os.path.lexists(journal):
        return
    if journal.is_symlink() or not journal.is_file():
        raise Problem("Журнал назначений в архиве не является обычным файлом.")
    history = Manager(root).history()
    changed = False
    for item in history.values():
        for data,keys in ((item,("path","target","before","after","link","moving_to")),
                          (item.get("rule",{}),("path",))):
            for key in keys:
                if key in data:
                    updated = rebase_path(data[key],old,new)
                    if updated!=data[key]:
                        data[key] = updated
                        changed = True
    if changed:
        new_file(journal,json.dumps(history,ensure_ascii=True,indent=2).encode())


def unpack_prefix(stream,backup,stage,dest,progress):
    # No extractall. Only directories that we created can become parents.
    # Links, including dosdevices/z: -> /, are installed last.
    dirs = {Path(".")}
    seen,links,attributes = set(),[],[]
    done = 0
    source = Path(backup.source)
    with tarfile.open(fileobj=stream,mode="r|gz") as archive:
        for entry in archive:
            progress.update("Восстанавливаю файлы",done,backup.size)
            rel = Path(entry.name)
            if (not rel.parts or rel.is_absolute() or ".." in rel.parts or rel in seen
                    or rel.parent not in dirs or len(seen)>=backup.count or entry.size<0
                    or done+entry.size>backup.size or "\0" in entry.name):
                raise Problem("Небезопасный путь или размер файла в резервной копии.")
            seen.add(rel)
            path = stage/rel
            if entry.isdir():
                path.mkdir(mode=0o700)
                dirs.add(rel)
                attributes.append((path,entry))
            elif entry.issym():
                links.append((path,rebase_link(entry.linkname,rel,source,dest)))
            elif entry.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and not entry.issparse():
                with archive.extractfile(entry) as src, path.open("xb") as dst:
                    while chunk:=src.read(BLOCK):
                        dst.write(chunk)
                        done += len(chunk)
                        progress.update("Восстанавливаю файлы",done,backup.size)
                    dst.flush()
                    os.fchmod(dst.fileno(),entry.mode&0o777)
                os.utime(path,(entry.mtime,entry.mtime))
            else:
                raise Problem("В архиве есть недопустимый тип файла.")
    if (done!=backup.size or len(seen)!=backup.count or not {Path("drive_c"),Path("dosdevices")}<=dirs
            or not (stage/"system.reg").is_file() or (stage/"dosdevices/c:").is_file()):
        raise Problem("Архив не содержит целый префикс Wine.")
    for path,target in links:
        if path.parent==stage and path.name in ("user.reg","system.reg","userdef.reg","bottle.yml","bottle.yaml",
                                                ".wine-devices-v1.json"):
            raise Problem("Служебный файл префикса оказался ссылкой.")
        path.symlink_to(target)
    rebase_journal(stage,source,dest)
    for path,entry in reversed(attributes):
        os.chmod(path,entry.mode&0o777|0o700)
        os.utime(path,(entry.mtime,entry.mtime))


def restore_backup(backup,destination,progress=None):
    progress = progress or BackupProgress()
    if backup!=load_backup(backup.key):
        raise Problem("Список копий изменился. Обнови окно.")
    dest = Path(destination).expanduser()
    if not dest.is_absolute() or not dest.name or ".." in dest.parts or not dest.parent.is_dir():
        raise Problem("Задай полное имя новой папки в существующем каталоге.")
    dest = dest.parent.resolve(strict=True)/dest.name
    old = Path(backup.source)
    if os.path.lexists(dest) or dest.is_relative_to(old) or old.is_relative_to(dest):
        raise Problem("Выбери другую, ещё не существующую папку вне исходного префикса.")
    if dest.is_relative_to(resolved(backup_home())) or any(prefix_ok(p) for p in dest.parents):
        raise Problem("Выбери папку вне хранилища и других префиксов.")
    if any(dest.is_relative_to(resolved(base/"bottles")) for _,base in bottle_roots()):
        raise Problem("Выбери папку вне каталога Bottles, чтобы не создать дубликат бутылки.")
    if shutil.disk_usage(dest.parent).free<backup.size:
        raise Problem("Для восстановления нужно как минимум "+byte_size(backup.size)+" свободного места.")
    with backup_file(backup.folder/"prefix.tar.gz") as stream:
        if stream_hash(stream,progress,backup.packed)!=backup.digest:
            raise Problem("Контрольная сумма SHA-256 не совпадает. Копия повреждена.")
        stream.seek(0)
        with tempfile.TemporaryDirectory(prefix=".restoring-",dir=dest.parent) as tmp:
            stage = Path(tmp)/"prefix"
            stage.mkdir(mode=0o700)
            try:
                unpack_prefix(stream,backup,stage,dest,progress)
            except (tarfile.TarError,EOFError,OverflowError,ValueError) as exc:
                raise Problem("Не удалось прочитать архив префикса.") from exc
            progress.update("Сохраняю восстановленный префикс…")
            publish_new(stage,dest)
    return dest


def copy_backup_programs(backup,dest):
    """An explicit separate action after restore. Never replace a saved program."""
    profiles = load_programs()
    updated = dict(profiles)
    old = Path(backup.source)
    restored = profile_for(dest,backup.kind)
    if not prefix_ok(dest) or dest==old:
        raise Problem("Не найден восстановленный префикс.")
    for saved in backup.profiles:
        program = SavedProgram(**saved)
        exe = Path(program.exe)
        if not exe.is_relative_to(old) or ".." in exe.parts:
            continue
        target = dest/exe.relative_to(old)
        if not target.is_file() or resolved(target)!=target:
            continue
        bindings = {s:dict(rule,path=rebase_path(rule["path"],old,dest)) for s,rule in program.bindings.items()}
        base = program.name[:70]+" · копия"
        name = base
        index = 1
        while name in updated:
            index += 1
            name = base+" "+str(index)
        updated[name] = replace(program,name=name,prefix=str(dest),exe=str(target),
                                runner=restored.runner,bindings=bindings)
    if updated!=profiles:
        save_programs(profiles,updated)
    return len(updated)-len(profiles)


def backup_cli(opts):
    if opts.backups:
        items,damaged = list_backups()
        data = {"backups":[b.summary() for b in items],"damaged":damaged}
    elif opts.restore:
        if not opts.to:
            raise Problem("Укажи новый каталог через --to.")
        saved = load_backup(opts.restore)
        dest = restore_backup(saved,opts.to)
        data = {"restored":str(dest),"profiles_available":len(saved.profiles)}
        if opts.copy_profiles:
            data["profiles_added"] = copy_backup_programs(saved,dest)
    else:
        if not opts.prefix:
            raise Problem("Укажи префикс через --prefix.")
        pr = profile_for(opts.prefix,opts.bottles or "auto")
        manager = Manager(pr.path,opts.wine,pr)
        if opts.backup is not None:
            data = create_backup(manager,opts.backup).summary()
        else:
            saved = load_backup(opts.compare)
            data = {"changes":[{"setting":k,"saved":old,"current":new}
                               for k,old,new in compare_backup(saved,manager)]}
    print(json.dumps(data,ensure_ascii=False,indent=2))
    return 0


# Only curated Winetricks verbs can ever reach the installer. No DLL name,
# app-supplied URL, .config value or diagnostic line becomes a command.
VC_YEARS = {"80":"2005","90":"2008","100":"2010","110":"2012","120":"2013","140":"2022"}
COMPONENTS = {"vcrun"+year:"Visual C++ "+("2015–2022" if year=="2022" else year)
              for year in VC_YEARS.values()}
COMPONENTS.update({"d3dx9":"DirectX 9 · D3DX","d3dcompiler_43":"Direct3D Compiler 43",
                   "d3dcompiler_47":"Direct3D Compiler 47","msxml6":"Microsoft XML 6",
                   "dotnet45":"Microsoft .NET Framework 4.5","dotnet48":"Microsoft .NET Framework 4.8"})
NET_RELEASE = {"4.5":378389,"4.5.1":378675,"4.5.2":379893,"4.6":393295,"4.6.1":394254,
               "4.6.2":394802,"4.7":460798,"4.7.1":461308,"4.7.2":461808,"4.8":528040}


def dll_verb(name):
    name = name.lower()
    match = re.fullmatch(r"(?:msvcp|msvcr|msvcm|atl|vcomp|mfc|mfcm)(80|90|100|110|120|140)u?\.dll",name)
    if match:
        return "vcrun"+VC_YEARS[match[1]]
    if re.fullmatch(r"(?:vcruntime140(?:_1)?|concrt140|msvcp140_(?:1|2|atomic_wait|codecvt_ids))\.dll",name):
        return "vcrun2022"
    if re.fullmatch(r"d3dx9_(?:2[4-9]|3[0-9]|4[0-3])\.dll",name):
        return "d3dx9"
    if name in ("d3dcompiler_43.dll","d3dcompiler_47.dll","msxml6.dll"):
        return name[:-4]
    return None


@dataclass(frozen=True)
class Need:
    verb: str
    evidence: str
    state: str
    offer: bool = False
    checked: bool = False
    unresolved: bool = False

    @property
    def title(self):
        if self.verb.startswith("dotnet") and not self.offer:
            return "Microsoft .NET Framework"
        return COMPONENTS[self.verb]


@dataclass(frozen=True)
class DependencyPlan:
    path: Path
    stamp: tuple
    image: str
    prefix: Path
    kind: str
    needs: tuple
    notes: tuple
    missing: tuple
    loader: str
    installer: str
    tools: tuple
    inputs: tuple = ()


def diagnostic_dlls(record):
    if not record or record.mode=="import":
        return ()
    names = {m.lower() for m in re.findall(
        r"""import_dll\s+Library\s+["']?([a-z0-9.+_-]{1,120}\.dll)\b""",record.log,re.I)}
    if record.dll:
        names.add(record.dll.lower())
    return tuple(sorted(names)[:64])


def local_dlls(folder):
    try:
        return {p.name.lower():p for p in folder.iterdir()
                if p.suffix.lower()==".dll" and p.is_file()}
    except OSError:
        return {}


def dll_problem(path,cpu):
    try:
        header,dll = pe_header(path)
        if not dll:
            return "не является DLL"
        if cpu not in header and "AnyCPU" not in header:
            return "не подходит для "+cpu
    except (OSError,ValueError):
        return "повреждена или недоступна"
    return ""


def import_chains(path,imports,delayed,local,cpu,notes):
    """Shortest evidence chain, including delayed imports. Only local regular DLLs."""
    chains = {name:(path.name,("отложенный " if name in delayed else "")+name)
              for name in sorted(imports)}
    queue = list(chains)
    stamps = []
    for name in queue:
        file = local.get(name)
        if not file or file.is_symlink() or dll_verb(name):
            continue
        if len(chains[name])>8 or len(stamps)>=64 or len(chains)>=1024:
            notes.append("Проверена только часть цепочек DLL. Достигнут предел анализа.")
            break
        try:
            stamps.append((file.name,file_stamp(file)))
            child,late = set(),set()
            header,is_dll = pe_header(file,child,late)
            if not is_dll or (cpu not in header and "AnyCPU" not in header):
                notes.append(file.name+" · проверь тип DLL и разрядность "+cpu)
                continue
        except (ValueError,OSError):
            notes.append(file.name+" · не удалось прочитать импорты.")
            continue
        for other in sorted(child):
            if len(chains)>=1024:
                notes.append("Проверена только часть зависимостей.")
                break
            if other not in chains:
                chains[other] = (*chains[name],("отложенный " if other in late else "")+other)
                queue.append(other)
    return chains,stamps


def dotnet_integrity(win,arch,image,records,version,evac):
    problems = []
    branches = [("system32","Framework","I386",0)] if arch=="win32" else [
        ("syswow64","Framework","I386",1),("system32","Framework64","AMD64",0)]
    for folder,clr,cpu,index in branches:
        if cpu not in image and "AnyCPU" not in image:
            continue
        branch = records[index]
        release = branch.get("release")
        if branch.get("install")!=1 or not isinstance(release,int) or release<NET_RELEASE[version]:
            problems.append(cpu+" · проверь Install и Release в "+("Wow6432Node" if index else "основной ветке"))
        files = [win/folder/"mscoree.dll",win/"Microsoft.NET"/clr/"v4.0.30319/clr.dll"]
        if evac:
            files.append(win/folder/"msvcr100_clr0400.dll")
        for file in files:
            if dll_problem(file,cpu):
                problems.append(cpu+" · проверь "+file.name)
    return problems


def dependencies(manager,exe,missing=()):
    manager.check()
    pr = manager.profile
    path = Path(exe).resolve(strict=True)
    if path.suffix.lower()!=".exe" or not path.is_file():
        raise Problem("Выбери установленный EXE.")
    before = file_stamp(path)
    imports,delayed = set(),set()
    try:
        image,is_dll = pe_header(path,imports,delayed)
    except (ValueError,OSError) as exc:
        raise Problem("Не удалось прочитать таблицу импорта Windows PE.") from exc
    if is_dll or not any(cpu in image for cpu in ("I386","AMD64")):
        raise Problem("Поддерживаются программы Windows x86 и x86-64.")
    full = r"microsoft\net framework setup\ndp\v4\full"
    keys = ["software\\"+full,"software\\wow6432node\\"+full]
    arch,system = registry_snapshot(pr.path/"system.reg",keys)
    if arch not in ("win32","win64") or (arch=="win32" and "AMD64" in image):
        raise Problem("Проверь архитектуру префикса и программы перед подбором библиотек.")
    win = pr.path/"drive_c/windows"
    local = local_dlls(path.parent)
    notes = []
    cpu = "AMD64" if "AMD64" in image else "I386"
    chains,inputs = import_chains(path,imports,delayed,local,cpu,notes)
    imports = set(chains)
    driver_files = sorted(p.name for p in path.parent.iterdir() if p.suffix.lower() in (".inf",".sys"))
    if driver_files:
        notes.append("Рядом есть файлы драйвера · "+", ".join(driver_files[:4])+
                     ". Проверь, есть ли подходящий интерфейс Linux. Winetricks не устанавливает драйвер ядра Windows.")
    folders = [win/("syswow64" if arch=="win64" and "I386" in image else "system32")]
    if "AnyCPU" in image and arch=="win64":
        folders.append(win/"system32")
    available = [(folder,local_dlls(folder)) for folder in folders]
    log = pr.path/"winetricks.log"
    installed = set()
    if not log.is_symlink() and log.is_file():
        installed = set(read_small(log,2**20).decode("utf-8","replace").splitlines())
    failed = set(missing)
    by_verb = {}
    for name in sorted(imports|failed):
        verb = dll_verb(name)
        if verb:
            by_verb.setdefault(verb,[]).append(name)
        elif name in failed:
            notes.append(name+" · нет однозначного пакета. Проверь комплект поставки программы.")
    needs = []
    for verb,names in sorted(by_verb.items()):
        problems = set(names)&failed
        absent = set()
        conflicts = []
        for name in names:
            if name in local:
                issue = dll_problem(local[name],cpu)
                if issue or name in problems:
                    conflicts.append(name+" рядом с EXE · "+(issue or "не загрузилась"))
                continue
            for folder,known in available:
                expected = "AMD64" if arch=="win64" and folder.name=="system32" else "I386"
                if name not in known:
                    absent.add(name)
                    continue
                issue = dll_problem(known[name],expected)
                if issue:
                    absent.add(name)
                    notes.append(folder.name+"/"+name+" · "+issue)
        evidence = "\n".join(" → ".join(chains.get(name,(name,)))+
                    (" · ошибка Wine" if name in failed else " · импорт PE") for name in names)
        if conflicts:
            needs.append(Need(verb,evidence,"\n".join(conflicts)+". Проверь комплект поставки.",unresolved=True))
        elif verb in installed or (verb=="vcrun2022" and installed.intersection({"vcrun2015","vcrun2017","vcrun2019"})):
            suspect = bool(problems or absent)
            state = "Есть запись в Winetricks"
            if suspect:
                state += ", но загрузка не подтверждена. Проверь "+", ".join(sorted(absent|problems))+"."
            needs.append(Need(verb,evidence,state,unresolved=suspect))
        elif absent or problems:
            needs.append(Need(verb,evidence,"Кандидат на установку",True,True,True))
        else:
            needs.append(Need(verb,evidence,"DLL найдены. Загрузка ещё не проверена."))
    cfg = path.with_name(path.name+".config")
    runtime = None
    if cfg.is_file():
        try:
            inputs.append((cfg.name,file_stamp(cfg)))
            runtime = runtime_target(cfg)
        except (ValueError,OSError,ET.ParseError,LookupError):
            notes.append("Не удалось прочитать .exe.config. Проверь требуемую версию .NET.")
    if runtime and runtime[0]=="v4.0" and runtime[1] in NET_RELEASE:
        version = runtime[1]
        verb = "dotnet45" if version=="4.5" else "dotnet48"
        requested = ".exe.config · .NET Framework "+version
        records = [system[k] for k in keys]
        release = max([v["release"] for v in records if v.get("install")==1 and
                       isinstance(v.get("release"),int)]+[0])
        present = (any(records) or any(t.startswith("dotnet4") for t in installed)
                   or any((win/"Microsoft.NET"/folder/"v4.0.30319/clr.dll").is_file()
                          for folder in ("Framework","Framework64")))
        if present:
            issues = dotnet_integrity(win,arch,image,records,version,path.name.lower()=="itc.evac.exe")
            state = f"Максимальный Release {release}. " if release else "Есть признаки .NET 4.x. "
            if issues:
                state += "Автоматическая замена отключена. "+" / ".join(issues)
            else:
                state += "Проверены ветки реестра и формат DLL. Проверь загрузку CLR в журнале."
            needs.append(Need(verb,requested,state,unresolved=bool(issues)))
        else:
            needs.append(Need(verb,requested,"По выбору. Установка может удалить Wine Mono и изменить настройки Windows.",
                              True,False,True))
    elif "CLR" in image or runtime:
        notes.append("Уточни версию .NET по установщику. По одному имени mscoree.dll версия не определяется.")
    if cfg.is_file() and cfg.is_symlink():
        notes.append("Конфигурация EXE доступна по ссылке. Проверь источник перед установкой.")
    if len(notes)>8:
        notes = notes[:8]+["Есть и другие зависимости без подходящего пакета."]
    loader = installer = ""
    if pr.kind=="wine":
        try:
            loader = get_loader(manager.reg.loader)
        except Problem:
            pass
        binary = shutil.which("winetricks")
        if binary:
            installer = os.path.abspath(binary)
    if file_stamp(path)!=before:
        raise Problem("EXE изменился во время проверки.")
    tools = tuple(file_stamp(f) for f in (loader,installer) if f)
    return DependencyPlan(path,before,image,pr.path,pr.kind,tuple(needs),tuple(notes),tuple(missing),
                          loader,installer,tools,tuple(inputs))


def optional_dependencies(manager,exe):
    """Keep normal launch checks available for unsupported import tables."""
    try:
        return dependencies(manager,exe)
    except (Problem,OSError,ValueError):
        return None


def run_winetricks(manager,loader,installer,selected,progress):
    validate_drive(manager)
    check_backup_source(manager)
    if not selected or not set(selected)<=(set(COMPONENTS)|{"corefonts","dxvk"}):
        raise Problem("Недопустимый набор компонентов.")
    env = {k:v for k,v in os.environ.items() if not k.startswith(("WINE","W_"))}
    env.update(WINEPREFIX=str(manager.prefix),WINE=loader,WINETRICKS_LATEST_VERSION_CHECK="disabled")
    for variable,filename in (("WINESERVER","wineserver"),("WINE64","wine64")):
        sibling = Path(loader).with_name(filename)
        if sibling.is_file() and os.access(sibling,os.X_OK):
            env[variable] = str(sibling)
    progress.start_installer(selected)
    with tempfile.TemporaryFile() as output:
        status = sp.run([installer,"-q",*selected],cwd="/",env=env,stdin=sp.DEVNULL,
                        stdout=output,stderr=sp.STDOUT).returncode
        output.seek(max(0,output.tell()-4096))
        tail = decode_output(output.read(4096))
    if status:
        return (f"Winetricks завершился с кодом {status}. Часть настроек могла измениться.",
                tail or "Установщик не оставил сообщений.")
    return "Winetricks завершился без ошибки.",""


def verify_component_plan(manager,plan,selected):
    if (manager.profile.kind!="wine" or not plan.installer or not plan.loader or
            not selected or len(set(selected))!=len(selected) or
            not set(selected)<={n.verb for n in plan.needs if n.offer and n.verb in COMPONENTS}):
        raise Problem("Нет подтверждённого набора компонентов для обычного Wine.")
    if dependencies(manager,plan.path,plan.missing)!=plan:
        raise Problem("Программа, Wine или зависимости изменились. Повтори проверку.")
    validate_drive(manager)


def apply_components(m,plan,selected,progress):
    try:
        message,log = run_winetricks(m,plan.loader,plan.installer,selected,progress)
        if log:
            return message,log
        # A stale winetricks.log or exit code alone is insufficient. Re-check
        # physical files including DLLs that only appeared in the runtime log.
        updated = dependencies(m,plan.path,plan.missing)
        for_check = {n.verb:n for n in updated.needs}
        pending = []
        for verb in selected:
            need = for_check.get(verb)
            if need is None or need.offer or need.unresolved:
                pending.append(verb+(" · "+need.state if need else " · повтори проверку"))
        if pending:
            message += "\nНужно проверить вручную\n"+"\n".join(pending)
        return message+"\nПроверь запуск программы.",""
    except (OSError,Problem,ValueError) as exc:
        if not progress.installing:
            raise
        return "Не удалось завершить установку или повторную проверку.",str(exc) or type(exc).__name__


def install_dependencies(manager,plan,selected,progress):
    with manager.lock():
        verify_component_plan(manager,plan,selected)
        backup = create_backup(manager,"Перед установкой · "+", ".join(selected)[:65],progress,locked=True)
        verify_component_plan(manager,plan,selected)
        return backup,*apply_components(manager,plan,selected,progress)


@dataclass(frozen=True)
class Trial:
    prefix: Path
    program: SavedProgram
    backup: str
    stamp: tuple
    digest: str
    loader_stamp: tuple
    message: str
    error: str


def file_digest(file):
    with file.open("rb") as stream:
        return stream_hash(stream)


def trial_dependencies(m,plan,selected,progress,program=None):
    if not plan.path.is_relative_to(m.prefix/"drive_c"):
        raise Problem("Для пробного запуска выбери установленный EXE внутри drive_c.")
    with m.lock():
        verify_component_plan(m,plan,selected)
        if program and (load_programs().get(program.name)!=program or
                (program.prefix,program.exe,program.kind,program.loader)!=
                (str(m.prefix),str(plan.path),"wine",m.reg.loader)):
            raise Problem("Профиль изменился. Повтори проверку.")
        digest = file_digest(plan.path)
        backup = create_backup(m,"Перед испытанием компонентов",progress,locked=True)
        dest = restore_backup(backup,restore_default(backup),progress)
        verify_component_plan(m,plan,selected)
        exe = dest/plan.path.relative_to(m.prefix)
        if resolved(exe)!=exe or file_digest(exe)!=digest:
            raise Problem("Восстановленный EXE отличается от исходного.")
        target = Manager(dest,plan.loader)
        base = program or SavedProgram(plan.path.stem[:70],str(m.prefix),"","",plan.loader,str(plan.path),{})
        rules = {s:dict(rule,path=rebase_path(rule["path"],m.prefix,dest)) for s,rule in base.bindings.items()}
        candidate = replace(base,name=base.name[:70]+" · копия",prefix=str(dest),kind="wine",exe=str(exe),
                            loader=plan.loader,bindings=rules)
        candidate.validate()
        with target.lock():
            new = dependencies(target,exe,plan.missing)
            if (new.needs,new.tools,new.loader,new.installer)!=(plan.needs,plan.tools,plan.loader,plan.installer):
                raise Problem("План в копии отличается. Открой копию и проверь зависимости ещё раз.")
            verify_component_plan(target,new,selected)
            message,error = apply_components(target,new,selected,progress)
            if resolved(exe)!=exe or file_digest(exe)!=digest:
                raise Problem("После установки изменился EXE. Проверь копию вручную · "+str(dest))
            return Trial(dest,candidate,backup.key,file_stamp(exe),digest,plan.tools[0],message,error)


def verify_trial(trial):
    p = trial.program
    exe = Path(p.exe)
    if (trial.error or resolved(trial.prefix)!=trial.prefix or resolved(exe)!=exe or
            file_stamp(exe)!=trial.stamp or file_digest(exe)!=trial.digest or
            file_stamp(p.loader)!=trial.loader_stamp):
        raise Problem("Установка не завершена или файлы изменились. Проверь копию вручную.")
    m = Manager(trial.prefix,p.loader)
    m.check()
    validate_drive(m)
    return m


def launch_trial(trial):
    m = verify_trial(trial)
    with m.lock():
        return check_program(m,trial.program,True,trace=True)[0]


def save_trial(trial):
    verify_trial(trial)
    old = load_programs()
    p = trial.program
    name = p.name
    n = 1
    while name in old:
        n += 1
        name = p.name+" "+str(n)
    save_programs(old,{**old,name:replace(p,name=name)})
    return name


# Installation reports stay in memory. Do not retain registry values, command
# lines, packet data or a copy of the environment of another process.
HIVES = {"system.reg":"HKLM", "user.reg":"HKCU", "userdef.reg":r"HKU\.Default"}
MAX_CHANGES = 20000
MAX_CONNECTIONS = 4096
TCP_STATES = "UNKNOWN ESTABLISHED SYN_SENT SYN_RECV FIN_WAIT1 FIN_WAIT2 TIME_WAIT CLOSE CLOSE_WAIT LAST_ACK LISTEN CLOSING NEW_SYN_RECV".split()


def registry_entries(file,root):
    """Wine text registry. Ignore key timestamps, join continued hex values."""
    try:
        fd = os.open(file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd,"rb") as stream:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size>128*BLOCK:
            raise Problem("Не удалось проверить "+file.name+".")
        content = stream.read(128*BLOCK+1)
        if len(content)>128*BLOCK or os.fstat(fd).st_mtime_ns!=st.st_mtime_ns:
            raise Problem(file.name+" изменился во время чтения.")
    records = {}
    key = None
    data = content.decode("utf-8","replace")
    if data.strip() and not data.startswith(("WINE REGISTRY Version","#arch=","[")):
        raise Problem("Неизвестный формат "+file.name)
    lines = iter(data.splitlines())
    for line in lines:
        if len(records)>400000:
            raise Problem("Слишком много записей в "+file.name)
        if line.startswith("[") and "]" in line:
            key = root+"\\"+line[1:line.rfind("]")].replace("\\\\","\\")
            records[(key,None)] = ("раздел",b"")
        elif key and line.startswith(('"','@')):
            match = re.match(r'^(@|"(?:[^"\\]|\\.)*")=(.*)$',line)
            if not match:
                raise Problem("Не распознано имя параметра в "+file.name)
            name,raw = match.groups()
            title = "(по умолчанию)" if name=="@" else name[1:-1]
            kind = "REG_SZ" if raw.startswith('"') else {
                "dword":"REG_DWORD","hex":"REG_BINARY","hex(2)":"REG_EXPAND_SZ",
                "hex(7)":"REG_MULTI_SZ","hex(b)":"REG_QWORD","str(2)":"REG_EXPAND_SZ",
                "str(7)":"REG_MULTI_SZ"}.get(raw.partition(":")[0].lower(),"данные")
            digest = hashlib.sha256()
            while raw.endswith("\\"):
                digest.update(raw[:-1].encode())
                raw = next(lines,"").lstrip()
            digest.update(raw.encode())
            records[(key,title)] = (kind,digest.digest())
    return records


def installation_snapshot(m):
    m.check()
    files = walk_prefix(m.prefix,BackupProgress())
    # Directory size/mtime changes with every child. Report only creation,
    # removal and type/mode changes for directories.
    for path in HIVES:
        files.pop(path,None)
    for path,value in files.items():
        if stat.S_ISDIR(value[0]):
            files[path] = value[:1]
    registry = {}
    warnings = []
    for name,root in HIVES.items():
        try:
            registry[root] = registry_entries(m.prefix/name,root)
        except (Problem,OSError) as exc:
            warnings.append(name+" · сравнение пропущено · "+str(exc))
    return files,registry,warnings


def snapshot_changes(before,after):
    old,a,w1 = before
    new,b,w2 = after
    warnings = list(dict.fromkeys(w1+w2))
    def diff(left,right,describe,limit):
        rows = []
        for key in sorted(left.keys()|right.keys(),key=str):
            if key not in left:
                action = "Создано"
            elif key not in right:
                action = "Удалено"
            elif left[key]!=right[key]:
                action = "Изменено"
            else:
                continue
            if len(rows)>=limit:
                warnings.append("Список изменений сокращён.")
                break
            rows.append(action+" · "+describe(key,right.get(key) or left[key]))
        return rows
    def location(path,item):
        if path.startswith("drive_c/"):
            path = "C:\\"+path[8:].replace("/","\\")
        kind = "Папка" if stat.S_ISDIR(item[0]) else "Ссылка" if stat.S_ISLNK(item[0]) else "Файл"
        return kind+" · "+path
    def entry(key,item):
        path,name = key
        return path+" · "+(name+" · " if name is not None else "")+item[0]
    files = diff(old,new,location,MAX_CHANGES)
    reg = []
    for root in sorted(a.keys()&b.keys()):
        reg.extend(diff(a[root],b[root],entry,MAX_CHANGES-len(reg)))
    return tuple(files),tuple(reg),tuple(warnings)


def proc_endpoint(value):
    address,port = value.split(":")
    packed = b"".join(int(address[i:i+8],16).to_bytes(4,sys.byteorder) for i in range(0,len(address),8))
    ip = ipaddress.ip_address(packed)
    host = "["+str(ip)+"]" if ip.version==6 else str(ip)
    return host+":"+str(int(port,16))


def own_processes(prefix=None,proc=Path("/proc")):
    required = b"WINEPREFIX="+os.fsencode(prefix) if prefix is not None else None
    for p in proc.iterdir():
        if not p.name.isdecimal() or int(p.name)==os.getpid():
            continue
        try:
            if p.stat().st_uid!=os.getuid():
                continue
            if required is not None:
                with (p/"environ").open("rb") as stream:
                    if required not in stream.read(2*BLOCK).split(b"\0"):
                        continue
            yield p,read_text(p/"comm") or "?"
        except OSError:
            continue


def prefix_connections(prefix,proc=Path("/proc")):
    """Only socket inodes referenced by this user's matching prefix processes."""
    owners = {}
    for p,comm in own_processes(prefix,proc):
        try:
            for fd in (p/"fd").iterdir():
                try:
                    match = re.fullmatch(r"socket:\[(\d+)\]",os.readlink(fd))
                except OSError:
                    continue
                if match:
                    owners.setdefault(match[1],set()).add((int(p.name),comm))
        except OSError:
            continue
    rows = set()
    if not owners:
        return rows
    for proto in ("tcp","tcp6","udp","udp6"):
        try:
            with (proc/"net"/proto).open() as stream:
                for line in stream:
                    fields = line.split()
                    if len(fields)<10 or fields[9] not in owners or fields[9]=="0":
                        continue
                    try:
                        local,remote = map(proc_endpoint,fields[1:3])
                        state = int(fields[3],16)
                    except (ValueError,OverflowError):
                        continue
                    if proto.startswith("udp"):
                        status = "CONNECTED" if state==1 else "UNCONN"
                    else:
                        status = TCP_STATES[state] if state<len(TCP_STATES) else "UNKNOWN"
                    for pid,comm in owners[fields[9]]:
                        rows.add(f"{comm} · PID {pid} · {proto.upper()} · {local} → {remote} · {status}")
        except FileNotFoundError:
            continue
    return rows


@dataclass(frozen=True)
class InstallReport:
    installer: str
    prefix: Path
    backup: str
    status: str
    files: tuple = ()
    registry: tuple = ()
    network: tuple = ()
    warnings: tuple = ()
    code: int | None = None


class MonitorProgress(BackupProgress):
    def __init__(self):
        super().__init__()
        self.stop = threading.Event()
        self.current = ()

    def request_cancel(self):
        with self.transition:
            if self.installing:
                self.stop.set()
            else:
                self.cancel.set()


def validate_drive(m):
    drive = m.prefix/"drive_c"
    if m.profile.kind!="wine":
        raise Problem("Выбери обычный префикс Wine. Для Bottles используй её менеджер.")
    if resolved(m.dos/"c:")!=drive or drive.is_symlink():
        raise Problem("Диск C: должен указывать на drive_c выбранного префикса.")
    for path in (drive/"windows",drive/"windows/system32",drive/"windows/syswow64"):
        if resolved(path)!=path:
            raise Problem("Системная папка Windows ведёт за пределы ожидаемого пути.")


def installer_kind(file):
    path = Path(file)
    if path.suffix.casefold()==".msi":
        return "msi"
    if path.suffix.casefold()==".exe" and re.search(
            r"(?:^|[-_. ])(?:setup|installer|install|установка)(?=$|[-_. 0-9])",path.stem,re.I):
        return "setup"
    return ""


def installer_selection(m,path):
    m.check()
    validate_drive(m)
    setup = Path(path).resolve(strict=True)
    if setup.suffix.lower() not in (".exe",".msi") or not setup.is_file():
        raise Problem("Выбери локальный установщик EXE или MSI.")
    loader = get_loader(m.reg.loader)
    return setup,file_stamp(setup),loader,file_stamp(loader)


def monitor_install(m,selection,copy,progress,interval=.6):
    setup,_,loader,_ = selection
    with m.lock():
        if installer_selection(m,setup)!=selection:
            raise Problem("Изменился установщик или загрузчик Wine.")
        backup = create_backup(m,"Перед установкой приложения",progress,locked=True)
        if copy:
            internal = setup.is_relative_to(m.prefix)
            digest = file_digest(setup) if internal else None
            dest = restore_backup(backup,restore_default(backup),progress)
            target = Manager(dest,loader)
            setup = Path(rebase_path(str(setup),m.prefix,dest))
        else:
            target = m
        with target.lock() if copy else nullcontext():
            check_backup_source(target)
            progress.update("Сравниваю состояние перед запуском…")
            before = installation_snapshot(target)
            actual = installer_selection(target,setup)
            progress.update("Проверяю установщик…")
            if (actual[0]!=setup or actual[2:]!=selection[2:] or
                    (copy and internal and file_digest(setup)!=digest) or
                    installer_selection(m,selection[0])!=selection):
                raise Problem("Установщик или загрузчик изменился. Повтори проверку.")
            args = ["msiexec.exe","/i",str(setup)] if setup.suffix.lower()==".msi" else [str(setup)]
            progress.start_installer(["установщик"])
            progress.update("Запуск установщика…")
            child = sp.Popen([loader,*args],cwd=setup.parent,env=target.reg.env(),start_new_session=True,
                             stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            seen = set()
            warnings = set()
            idle = None
            started = time.monotonic()
            while True:
                try:
                    current = prefix_connections(target.prefix)
                except OSError:
                    current = set()
                    warnings.add("Часть сетевых данных недоступна через /proc.")
                progress.current = tuple(sorted(current)[:100])
                if len(seen|current)>MAX_CONNECTIONS:
                    warnings.add("Список сетевых наблюдений сокращён.")
                seen.update(sorted(current-seen)[:MAX_CONNECTIONS-len(seen)])
                now = time.monotonic()
                progress.update(f"Наблюдение · {int(now-started)} с · сокетов сейчас {len(current)} · записей {len(seen)}")
                code = child.poll()
                if progress.stop.is_set():
                    warnings.add("Наблюдение остановлено вручную. Установка может продолжаться.")
                    if code is None:
                        threading.Thread(target=child.wait,daemon=True).start()
                    break
                if code is None or wine_running(target.prefix):
                    idle = None
                elif idle is None:
                    idle = now
                elif now-idle>=max(1.0,interval*3):
                    break
                progress.stop.wait(interval)
            status = "Загрузчик ещё работает" if code is None else f"Код загрузчика {code}"
            progress.update("Сравниваю файлы и реестр…")
            try:
                after = installation_snapshot(target)
                files,reg,notes = snapshot_changes(before,after)
            except (OSError,Problem,RecursionError) as exc:
                files,reg,notes = (),(),("Сравнение не завершено · "+str(exc),)
            return InstallReport(setup.name,target.prefix,backup.key,status,files,reg,
                                 tuple(sorted(seen)),notes+tuple(sorted(warnings)),code)


CATALOG = {
    "LPA Presta / ITC.EVAC": (
        "Выбери ITC.EVAC.exe из Program Files (x86), а не из Windows Installer. Проверь .NET Framework 4.5, "
        "VC++ 2008/2010, mscoree и msvcr100_clr0400. Параметры образца можно испытать на копии. "
        "После запуска проверь маршрут к IP контроллера."),
    "Стрелец-Интеграл": (
        "Проверь разрядность клиента и поставляемой библиотеки Firebird. Сначала проверь запуск на копии базы. "
        "Уточни у производителя, требуется ли локальная служба или отдельный драйвер."),
    "Рубеж / FireSec": (
        "Уточни тип подключения прибора. Для USB–RS-485 проверь, видит ли Linux последовательный порт, "
        "и назначь COM в префиксе программы. Для собственного USB-протокола это назначение не подходит."),
    "Элеста": (
        "Если устройство определяется как накопитель, дождись монтирования, назначь отдельную букву "
        "и проверь тип тома через Windows API. Не записывай данные для проверки."),
    "Foresee NT": (
        "Проверь способ подключения и серийный номер в карточке USB. Серийные номера USB и тома различаются. "
        "Для фирменного драйвера проверь наличие штатного варианта подключения под Linux.")
}
LOCALES = ("","ru_RU.UTF-8","en_US.UTF-8")
GRAPHICS = ("","builtin","native")


def process_holders(device):
    path = device.path
    current = device_numbers(path)
    if not current or current!=device.identity or not stat.S_ISCHR(os.stat(path).st_mode):
        raise Problem("Устройство изменилось. Обнови список.")
    rows = []
    for process,comm in own_processes():
        try:
            if any(device_numbers(fd)==current for fd in (process/"fd").iterdir()):
                rows.append(f"{comm} · PID {process.name}")
        except OSError:
            continue
    if device_numbers(path)!=current:
        raise Problem("Во время проверки устройство изменилось.")
    return sorted(rows)


def route_check(host,ping=False):
    try:
        addr = ipaddress.ip_address(host.strip())
    except ValueError:
        raise Problem("Укажи один IP-адрес контроллера.")
    if addr.is_unspecified or addr.is_multicast or "%" in str(addr) or str(addr)=="255.255.255.255":
        raise Problem("Выбери адрес одного узла.")
    def call(command,*args):
        tool = shutil.which(command)
        if not tool:
            return command+" · команда не найдена"
        try:
            r = sp.run([tool,*args],stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.STDOUT,
                       timeout=5,cwd="/",env=dict(os.environ,LC_ALL="C"))
        except sp.TimeoutExpired:
            return command+" · нет ответа за 5 секунд"
        return f"{command} · код {r.returncode}\n"+decode_output(r.stdout[:4096])
    result = call("ip","route","get",str(addr))
    if ping:
        result += "\n\n"+call("ping","-n","-c","1","-W","2",str(addr))
    return result


def create_prefix(path,arch,loader):
    if arch not in ("win32","win64"):
        raise Problem("Выбери win32 или win64.")
    raw = Path(path).expanduser()
    if not raw.is_absolute() or not raw.name or ".." in raw.parts:
        raise Problem("Укажи полный путь новой папки.")
    dest = raw.parent.resolve(strict=True)/raw.name
    if (os.path.lexists(dest) or any(prefix_ok(p) for p in dest.parents)
            or dest.is_relative_to(resolved(backup_home())) or profile_for(dest).kind!="wine"):
        raise Problem("Нужна новая папка вне других префиксов, Bottles и резервных копий.")
    binary = get_loader(loader)
    dest.mkdir(mode=0o700)
    env = {k:v for k,v in os.environ.items() if not k.startswith("WINE")}
    env.update(WINEPREFIX=str(dest),WINEARCH=arch)
    try:
        result = sp.run([binary,"wineboot.exe","--init"],env=env,cwd="/",stdin=sp.DEVNULL,
                        stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=240)
    except sp.TimeoutExpired:
        raise Problem("Не дождался завершения wineboot. Проверь окна Wine и каталог "+str(dest))
    if result.returncode or not prefix_ok(dest) or registry_snapshot(dest/"system.reg",[])[0]!=arch:
        raise Problem("Префикс не подтверждён. Проверь поддержку "+arch+" этой сборкой Wine. Папка сохранена · "+str(dest))
    return profile_for(dest)


def runners_home():
    return backup_home().parent/"runners"


def runner_loader(root):
    loaders = []
    for base in [root]+[p for p in root.iterdir() if p.is_dir() and not p.is_symlink()]:
        for name in ("wine","wine64"):
            loader = base/"bin"/name
            if (loader.is_file() and os.access(loader,os.X_OK) and
                    loader.resolve().is_relative_to(root.resolve())):
                loaders.append(loader)
                break
    if len(loaders)!=1:
        raise Problem("Нужна одна сборка с исполняемым bin/wine или bin/wine64.")
    return loaders[0]


def import_runner(archive,expected):
    """Stage regular files before internal symlinks. No devices, hardlinks or external paths."""
    archive = Path(archive)
    if file_stamp(archive)!=expected or not archive.is_file():
        raise Problem("Архив изменился. Выбери его заново.")
    root = runners_home()
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    private_dir(root)
    with tempfile.TemporaryDirectory(dir=root,prefix=".import-") as work:
        stage = Path(work)
        symlinks = {}
        names = set()
        size = 0
        limit = min(6*1024*BLOCK,shutil.disk_usage(root).free//2)
        with archive.open("rb") as source:
            ident = stream_hash(source)
            source.seek(0)
            try:
                with tarfile.open(fileobj=source,mode="r|*") as tar:
                    for member in tar:
                        rel = Path(member.name)
                        target = stage/rel
                        if rel==Path(".") and member.isdir():
                            continue
                        if (not rel.parts or rel.is_absolute() or ".." in rel.parts or rel in names
                                or len(names)>=130000 or len(rel.parts)>64 or member.size<0):
                            raise Problem("Недопустимый путь или повтор имени в архиве.")
                        names.add(rel)
                        size += member.size
                        if size>limit:
                            raise Problem("Архив слишком большой или на диске мало места.")
                        target.parent.mkdir(parents=True,exist_ok=True)
                        if member.isdir():
                            target.mkdir(exist_ok=True)
                        elif member.isfile():
                            with tar.extractfile(member) as f, target.open("xb") as out:
                                shutil.copyfileobj(f,out,BLOCK)
                            target.chmod(0o700 if member.mode&0o111 else 0o600)
                        elif member.issym() and member.linkname and not Path(member.linkname).is_absolute():
                            symlinks[target] = member.linkname
                        else:
                            raise Problem("Разрешены только обычные файлы, папки и относительные ссылки.")
            except (tarfile.TarError,EOFError,OverflowError) as exc:
                raise Problem("Не удалось прочитать архив tar.") from exc
        for path,link in symlinks.items():
            path.symlink_to(link)
        for path in symlinks:
            try:
                real = path.resolve(strict=True)
            except (RuntimeError,OSError) as exc:
                raise Problem("Битая или циклическая ссылка в архиве.") from exc
            if not real.is_relative_to(stage):
                raise Problem("Ссылка ведёт за пределы сборки Wine.")
        binary = runner_loader(stage).relative_to(stage)
        if file_stamp(archive)!=expected:
            raise Problem("Архив изменился во время распаковки.")
        dest = root/("wine-"+ident[:16])
        publish_new(stage,dest)
        return dest/binary


def installed_runners():
    rows = []
    for p in entries(runners_home()):
        if not re.fullmatch(r"wine-[a-f0-9]{16}",p.name):
            continue
        try:
            private_dir(p)
            rows.append(str(runner_loader(p)))
        except (Problem,OSError):
            continue
    return rows


def profile_key(p):
    data = json.dumps(asdict(p),sort_keys=True,separators=(",",":")).encode()
    return hashlib.sha256(data).hexdigest()


def profile_by_key(key):
    for p in load_programs().values():
        if profile_key(p)==key:
            return p
    raise Problem("Профиль изменён или удалён. Создай ярлык заново.")


def profile_shortcut(p):
    if profile_by_key(profile_key(p))!=p:
        raise Problem("Профиль изменился.")
    directory = backup_home().parent.parent/"applications"
    name = hashlib.sha256(p.name.encode()).hexdigest()[:20]
    path = directory/(APP_ID+"."+name+".desktop")
    script = Path(__file__).resolve()
    if not str(script).isprintable() or not p.name.isprintable():
        raise Problem("Проверь путь к диспетчеру и название профиля.")
    safe = p.name.replace("\\","\\\\")
    text = (f"[Desktop Entry]\nType=Application\nName={safe} (Wine)\nIcon={APP_ID}\n"
            f"Exec=/usr/bin/python3 {desktop_quote(script)} --run-profile {profile_key(p)}\n"
            "Terminal=false\nCategories=Utility;\n")
    if os.path.lexists(path) and (path.is_symlink() or not path.is_file() or path.stat().st_uid!=os.getuid()):
        raise Problem("Ярлык уже занят. Проверь каталог приложений.")
    new_file(path,text.encode(),0o644)
    return path


def program_environment(env,locale,graphics):
    if locale not in LOCALES or graphics not in GRAPHICS:
        raise Problem("Неподдерживаемые параметры запуска.")
    if locale:
        env.update(LANG=locale,LC_ALL=locale)
        env.pop("LANGUAGE",None)
    if graphics:
        value = "d3d8,d3d9,d3d10core,d3d11,dxgi="+("b" if graphics=="builtin" else "n,b")
        env["WINEDLLOVERRIDES"] = value
    return env


EVAC_EXE = "drive_c/Program Files (x86)/LPA/LPA-Presta-ST/LPA-Presta-ST/ITC.EVAC.exe"
EVAC_DEFAULTS = r"HKEY_CURRENT_USER\Software\Wine\AppDefaults\ITC.EVAC.exe"
EVAC_OVERRIDES = r"HKEY_CURRENT_USER\Software\Wine\DllOverrides"
EVAC_CRT = ("atl100","atl90","msvcm90","msvcp100","msvcp90","msvcr100","msvcr90","vcomp100","vcomp90")


def evac_plan(m):
    validate_drive(m)
    path = m.prefix/EVAC_EXE
    if not path.is_file() or resolved(path)!=path:
        raise Problem("Не найден установленный ITC.EVAC.exe из Program Files (x86).")
    plan = dependencies(m,path)
    net = next((n for n in plan.needs if n.verb=="dotnet45"),None)
    if not net or net.offer or net.unresolved:
        raise Problem("Сначала проверь Microsoft .NET Framework 4.5, CLR и конфигурацию EVAC."+
                      ("\n"+net.state if net else ""))
    if not plan.loader:
        raise Problem("Выбери Wine.")
    return plan


def evac_copy(m,progress):
    with m.lock():
        plan = evac_plan(m)
        digest = file_digest(plan.path)
        saved = create_backup(m,"Перед испытанием настроек EVAC",progress,locked=True)
        dest = restore_backup(saved,restore_default(saved),progress)
        target = Manager(dest,plan.loader)
        with target.lock():
            new = evac_plan(target)
            if (plan!=evac_plan(m) or new.loader!=plan.loader or new.tools!=plan.tools or
                    new.needs!=plan.needs or file_digest(new.path)!=digest):
                raise Problem("Программа или окружение изменились. Проверь копию "+str(dest))
            check_backup_source(target)
            progress.start_installer(["EVAC"])
            progress.update("Применяю настройки EVAC в копии…")
            changes = [(EVAC_DEFAULTS,"Version","win2k3"),
                       (EVAC_DEFAULTS+r"\DllOverrides","msvcr100_clr0400","native"),
                       (EVAC_OVERRIDES,"mscoree","native")]
            changes.extend((EVAC_OVERRIDES,"*"+name,"native,builtin") for name in EVAC_CRT)
            try:
                for key,name,value in changes:
                    target.reg.run("add",key,"/v",name,"/t","REG_SZ","/d",value,"/f")
                queries = {k:target.reg.query(k) for k in dict.fromkeys(k for k,_,_ in changes)}
                for key,name,value in changes:
                    pattern = r"(?im)^\s*"+re.escape(name)+r"\s+REG_SZ\s+"+re.escape(value)+r"\s*$"
                    if not re.search(pattern,queries[key]):
                        raise Problem("Wine не подтвердил параметр "+name+".")
            except (OSError,Problem) as exc:
                raise Problem("Настройка копии не завершена · "+str(dest)+"\n"+str(exc)) from exc
    return dest


def tool_setup(m,task,progress):
    if task not in ("corefonts","dxvk",96,120,144,168,192):
        raise Problem("Проверь выбранный компонент или DPI.")
    with m.lock():
        validate_drive(m)
        loader = get_loader(m.reg.loader)
        binary = shutil.which("winetricks") if isinstance(task,str) else None
        if isinstance(task,str) and not binary:
            raise Problem("Установи Winetricks.")
        stamps = tuple(file_stamp(f) for f in (loader,binary) if f)
        b = create_backup(m,"Перед настройкой · "+str(task),progress,locked=True)
        validate_drive(m)
        check_backup_source(m)
        if get_loader(m.reg.loader)!=loader or stamps!=tuple(file_stamp(f) for f in (loader,binary) if f):
            raise Problem("Изменился загрузчик или Winetricks.")
        if binary:
            msg,tail = run_winetricks(m,loader,os.path.abspath(binary),[task],progress)
            return msg+"\nРезервная копия · "+b.name+("\n"+tail if tail else "")
        progress.start_installer(["DPI"])
        progress.update("Настраиваю размер интерфейса…")
        key = r"HKEY_CURRENT_USER\Control Panel\Desktop"
        m.reg.run("add",key,"/v","LogPixels","/t","REG_DWORD","/d",str(task),"/f")
        value = m.reg.query(key)
        if not re.search(r"(?im)^\s*LogPixels\s+REG_DWORD\s+0x0*"+format(task,"x")+r"\s*$",value):
            raise Problem("Wine не подтвердил DPI. Проверь запись LogPixels и резервную копию.")
        return f"Wine подтвердил {task} DPI. Перезапусти программы префикса.\nКопия · "+b.name


def rule_name(rule):
    name = " · ".join(filter(None,(rule["vidpid"],rule["serial"],rule["uuid"],
                                   "инт. "+rule["interface"] if rule["interface"] else "")))
    if rule["mode"] in ("socket","folder") or not name:
        name = rule["path"]
    if rule.get("access")=="rw":
        name += " · нужна запись"
    if rule.get("api"):
        name += " · нужен съёмный диск" if rule["api"]=="removable" else " · проверка Windows API"
    return name


def program_difference(slot,rule,a,devices):
    if not a:
        return "Нет назначения"
    if not a.item:
        return "Назначение создано вне диспетчера"
    if a.state!="active":
        return STATES[a.state]
    if ambiguous(rule,port_type(slot),devices):
        return STATES["ambiguous"]
    if not matches(rule,a.matched):
        return "Нужен другой прибор или разъём"
    if rule.get("access")=="rw" and a.matched.rights=="read":
        return "Том доступен только для чтения. Профилю нужна запись. Проверь монтирование и ошибки диска."
    if a.matched.rights!="rw" and not (a.matched.kind=="drive" and a.matched.rights=="read"):
        return "Нет доступа в Linux. Открой «Права…» в карточке прибора."
    return ""


def matching_programs(programs,devices,connections):
    """Only unambiguous requirements may suggest a profile. No runner or Wine I/O."""
    for program in programs.values():
        for slot,rule in program.bindings.items():
            kind = port_type(slot)
            found = candidates(rule,kind,devices)
            if (len(found)==1 and found[0].connection in connections and
                    not ambiguous(rule,kind,devices)):
                yield program
                break


def program_inventory(manager):
    devices = scan()
    history = manager.history()
    paths = {d.path for d in devices}
    for item in history.values():
        target = item["target"]
        if item.get("rule",{}).get("mode")=="folder" and target not in paths and Path(target).is_dir():
            devices.append(folder_device(target))
            paths.add(target)
    return devices, history, existing_links(manager.prefix)


def check_program(manager, program, launch=False, *, trace=False, save=False):
    """Run only for a user action. A successful check never writes a mapping or grants access."""
    program.validate()
    pr = manager.profile
    manager.check()
    if (str(pr.path),pr.kind,pr.runner) != (program.prefix,program.kind,program.runner):
        raise Problem("Выбери сохранённый префикс и его раннер. При смене раннера обнови профиль.")
    if pr.kind=="wine" and manager.reg.loader!=program.loader:
        raise Problem("Выбран другой Wine. Проверь загрузчик в меню или обнови профиль.")
    exe = Path(program.exe)
    if not exe.is_file() or not os.access(exe,os.R_OK) or resolved(exe)!=exe:
        raise Problem("Выбери заново доступный EXE в установленной программе.")
    executable = file_stamp(exe)
    inspected = inspect_exe(pr,exe)
    devices,history,links = program_inventory(manager)
    current = resolve_assignments(devices,history,links)
    for slot,rule in program.bindings.items():
        problem = program_difference(slot,rule,current.get(slot),devices)
        if problem:
            raise Problem(slot+" · "+problem)
        a = current[slot]
        target = a.matched.path if slot.startswith("HID ") else a.link
        check_live(a.matched,target)
        try:
            check_destination(pr,a.matched,target,rule.get("access")=="rw")
        except Problem as exc:
            raise Problem(f"{slot} · {exc}") from exc
    # Validate that the selected runner and the saved EXE are visible before invoking reg.exe.
    invocation(pr,manager.reg.loader,str(exe),cwd=exe.parent)
    needed = [s for s,rule in program.bindings.items() if rule.get("api")]
    if needed:
        _,observations = run_probe(manager,needed)
        for result in observations:
            if not result.meets_requirement():
                raise Problem(result.target+" · "+result.description()+"\n"+result.advice())
        details = tuple("Windows API · "+r.target+" · "+r.description() for r in observations)
        inspected = replace(inspected,details=inspected.details+details)
    hid = [s for s in program.bindings if s.startswith("HID ")]
    ports = any(s.startswith(("COM","LPT")) for s in program.bindings)
    values = manager.reg.snapshot(program.bindings,hid,ports)
    if hid and re.search(r"(?im)^\s*DisableHidraw\s+REG_DWORD\s+0x0*1\s*$",manager.reg.query(BUS)):
        raise Problem("В этом префиксе отключён HidRaw. Проверь DisableHidraw в WineBus.")
    # Registry reads may start Wine and change dosdevices. Re-scan before the actual launch.
    manager.check()
    now, saved, actual = program_inventory(manager)
    verified = resolve_assignments(now,saved,actual,values)
    for slot,rule in program.bindings.items():
        a = verified.get(slot)
        problem = program_difference(slot,rule,a,now)
        if problem:
            raise Problem(slot+" · "+problem)
        if a.item!=current[slot].item or a.matched!=current[slot].matched:
            raise Problem(slot+" · Прибор или назначение изменилось. Повтори проверку.")
        target = a.matched.path if slot.startswith("HID ") else a.link
        check_live(a.matched,target)
        if rule.get("access")=="rw":
            if not os.access(target,os.W_OK) or os.statvfs(target).f_flag & os.ST_RDONLY:
                raise Problem(slot+" · Диск недоступен для записи. Операция остановлена.")
            if pr.kind=="flatpak":
                check_destination(pr,a.matched,target,True)
    if file_stamp(exe)!=executable:
        raise Problem("EXE изменился. Проверь путь перед запуском.")
    options = dict(options=(program.locale,program.graphics)) if program.locale or program.graphics else {}
    result = start_program(pr,manager.reg.loader,str(exe),trace=trace,save=save,inspected=inspected,**options) if launch else inspected
    return result,values


def file_stamp(path):
    st = os.stat(path)
    return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns


def clean(s):
    return "".join(ch if ch.isprintable() or ch=="\n" else "�" for ch in str(s))


def display_path(p):
    p = Path(p)
    if p.is_relative_to(Path.home()):
        return str(Path("~")/p.relative_to(Path.home()))
    return str(p)


def box(*items, gap=8, horizontal=False, pad=0):
    b = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL if horizontal else Gtk.Orientation.VERTICAL,
                spacing=gap)
    b.set_margin_top(pad)
    b.set_margin_bottom(pad)
    b.set_margin_start(pad)
    b.set_margin_end(pad)
    for it in items:
        b.append(it)
    return b


def label(s, style="", wrap=False):
    obj = Gtk.Label(label=clean(s), xalign=0, hexpand=True, wrap=wrap)
    if not wrap:
        obj.set_ellipsize(Pango.EllipsizeMode.END)
    else:
        obj.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    if style:
        obj.add_css_class(style)
    return obj


def button(name, handler, icon="", style=""):
    b = Gtk.Button()
    if icon:
        b.set_icon_name(icon)
        b.set_tooltip_text(name)
    else:
        b.set_label(name)
    if style:
        b.add_css_class(style)
    b.set_valign(Gtk.Align.CENTER)
    b.connect("clicked", lambda *_: handler())
    return b


def scroll(child):
    obj = Gtk.ScrolledWindow(vexpand=True, hexpand=True, child=child)
    obj.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    return obj


def pref(title, subtitle=""):
    obj = Adw.ActionRow()
    obj.set_use_markup(False)
    obj.set_title(clean(title))
    obj.set_subtitle(clean(subtitle))
    obj.set_title_lines(2)
    obj.set_subtitle_lines(3)
    obj.set_subtitle_selectable(True)
    return obj


def combo(title, choices, idx=0):
    w = Adw.ComboRow(title=title, model=Gtk.StringList.new([clean(s) for s in choices]))
    w.set_selected(idx)
    if len(choices)>10:
        try:
            expr = Gtk.PropertyExpression.new(Gtk.StringObject, None, "string")
            w.set_expression(expr)
            w.set_enable_search(True)
        except (AttributeError,TypeError,RuntimeError):
            pass  # Some PyGObject builds cannot wrap GtkExpression.
    return w


class Controller:
    def __init__(self, app, opts):
        self.opts = opts
        self.app = app
        self.busy = False
        self.polling = False
        self.generation = 0
        self.modal = 0
        self.dead = False
        self.hide_system = True
        self.folders = {}
        self.devices = []
        self.links = {}
        self.history = {}
        self.assignments = {}
        self.registry = {}
        self.checked_at = 0
        self.programs = {}
        self.program_error = ""
        self.traces = trace_dir()
        self.records = {r.key:r for r in reversed(load_traces(self.traces))}
        self.trials = {}
        self.last_install = None
        self.sessions = {}
        self.origins = {}
        self.backups = []
        self.backup_warning = ""
        self.comparison = None
        self.run_timer = 0
        self.recent = {}
        self.interfaces = {}
        self.event_timer = 0
        self.udev_watch = 0
        self.volume_signals = []
        self.probes = {}
        self.chosen = {}
        self.mode = "all"
        self.last = None
        self.nshown = 0
        self.ready = False
        self.warning = ""
        conf = {} if opts.smoke_test else settings()
        self.loader = opts.wine or conf.get("loader","")
        saved = conf.get("prefix","")
        wanted = opts.prefix or os.environ.get("WINEPREFIX","")
        self.profile = profiles(wanted,saved)[0]
        if opts.bottles:
            self.profile = profile_for(opts.prefix,opts.bottles)
        elif not wanted and str(self.profile.path)==saved and conf.get("kind") in ("native","flatpak"):
            try:
                self.profile = profile_for(saved,conf["kind"])
            except Problem:
                pass
        self.manager = Manager(self.profile.path,self.loader,self.profile)
        self.win = Adw.ApplicationWindow(application=app,title=TITLE)
        self.win.set_default_size(1020,745)
        self.win.set_size_request(345,445)
        self.win.connect("close-request",self.close)
        self.overlay = Adw.ToastOverlay()
        self.win.set_content(self.overlay)
        self.split = Adw.NavigationSplitView()
        self.split.set_min_sidebar_width(300)
        self.split.set_max_sidebar_width(430)
        self.split.set_sidebar_width_fraction(.38)
        self.split.set_vexpand(True)
        self.main_box = box(self.split,gap=0)
        self.overlay.set_child(self.main_box)
        small = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 760sp"))
        small.add_setter(self.split,"collapsed",True)
        self.win.add_breakpoint(small)

        left = Adw.ToolbarView()
        top = Adw.HeaderBar()
        top.set_title_widget(Adw.WindowTitle(title="Устройства Wine"))
        top.pack_start(button("Обновить",self.refresh,"view-refresh-symbolic"))
        top.pack_start(button("Профили программ",self.show_programs,"view-grid-symbolic"))
        top.pack_start(button("Журнал запусков",self.show_runs,SYMBOLS["runs"]))
        top.pack_end(self.menu())
        left.add_top_bar(top)
        self.switcher = Gtk.Button()
        self.switcher.add_css_class("flat")
        self.switcher.connect("clicked",lambda *_: self.pick_prefix())
        self.prefix_label = label("","heading")
        self.prefix_mode = label("","dim-label")
        self.prefix_mode.add_css_class("caption")
        self.switcher.set_child(box(Gtk.Image.new_from_icon_name("folder-symbolic"),
                                    box(self.prefix_label,self.prefix_mode,gap=0),
                                    Gtk.Image.new_from_icon_name("pan-down-symbolic"),horizontal=True))
        self.search = Gtk.SearchEntry()
        self.search.set_property("placeholder-text","Путь, VID:PID или серийный номер")
        self.search.connect("search-changed",lambda *_: self.populate())
        self.category = Gtk.DropDown.new_from_strings([s for _,s in FILTERS])
        self.category.set_hexpand(True)
        self.category.connect("notify::selected",self.filter_change)
        self.add_button = button("Добавить папку",self.add_item,"folder-new-symbolic")
        self.rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.rows.add_css_class("navigation-sidebar")
        self.rows.connect("row-selected",self.selected)
        self.rows.connect("row-activated",lambda *_: self.split.set_show_content(True))
        self.list_scroll = scroll(self.rows)
        self.count = label("Поиск устройств…","dim-label")
        self.count.add_css_class("caption")
        self.spinner = Gtk.Spinner()
        left.set_content(box(box(self.switcher,self.search,box(self.category,self.add_button,horizontal=True),pad=12),
                             self.list_scroll,box(self.spinner,self.count,horizontal=True,pad=12),gap=0))
        self.split.set_sidebar(Adw.NavigationPage.new(left,"Устройства"))

        right = Adw.ToolbarView()
        head = Adw.HeaderBar()
        self.heading = Adw.WindowTitle(title="Свойства")
        head.set_title_widget(self.heading)
        start = button("Запустить EXE",self.exe,"media-playback-start-symbolic")
        start.set_child(Adw.ButtonContent(icon_name="media-playback-start-symbolic",label="EXE"))
        head.pack_end(start)
        head.pack_end(button("Отследить установку",self.install_prompt,"document-save-as-symbolic"))
        right.add_top_bar(head)
        self.details_scroll = scroll(Gtk.Box())
        right.set_content(self.details_scroll)
        self.split.set_content(Adw.NavigationPage.new(right,"Свойства"))
        self.update_caption()
        self.refresh(after=self.shortcut_start if getattr(opts,"run_profile",None) else None)
        self.timer = GLib.timeout_add_seconds(4,self.poll)
        self.watch_events()

    def close(self,*_):
        if self.busy:
            self.note("Дождись завершения операции")
            return True
        self.dead = True
        GLib.source_remove(self.timer)
        if self.run_timer:
            GLib.source_remove(self.run_timer)
        if self.event_timer:
            GLib.source_remove(self.event_timer)
        if self.udev_watch:
            GLib.source_remove(self.udev_watch)
        for monitor,signal in self.volume_signals:
            monitor.disconnect(signal)
        return False

    def note(self,text):
        self.overlay.add_toast(Adw.Toast.new(GLib.markup_escape_text(clean(text))))

    def copy(self, value):
        self.win.get_clipboard().set(clean(value))
        self.note("Скопировано")

    def dialog(self, title, body="", actions=(), child=None, *, wide=False):
        dia = Adw.AlertDialog.new(clean(title),clean(body))
        if wide and hasattr(dia,"set_prefer_wide_layout"):
            dia.set_prefer_wide_layout(True)
        dia.set_heading_use_markup(False)
        dia.set_body_use_markup(False)
        if child is not None:
            dia.set_extra_child(child)
        dia.add_response("close","Отмена" if actions else "Закрыть")
        dia.set_close_response("close")
        dia.set_default_response("close")
        for i, (name, callback, danger) in enumerate(actions):
            dia.add_response(str(i),name)
            appearance = Adw.ResponseAppearance
            if danger is not None:
                dia.set_response_appearance(str(i),appearance.DESTRUCTIVE if danger else appearance.SUGGESTED)
        def done(_, response):
            self.modal -= 1
            if response.isdecimal() and not self.dead:
                try:
                    actions[int(response)][1]()
                except Exception as exc:
                    self.error(exc)
        self.modal += 1
        dia.connect("response", done)
        dia.present(self.win)
        return dia

    def error(self, exc):
        self.dialog("Не удалось выполнить действие",str(exc) or type(exc).__name__)

    def report(self, title, body):
        content = label(body,wrap=True)
        content.set_selectable(True)
        area = scroll(content)
        area.set_min_content_width(270)
        area.set_min_content_height(260)
        self.dialog(title,actions=[("Копировать",lambda:self.copy(body),None)],child=area)

    def work(self, msg, job, success, silent=False, progress=None):
        if self.dead or self.busy:
            if self.busy and not silent:
                self.note("Идёт обновление. Повтори действие через секунду.")
            return
        if silent:
            if self.polling:
                return
            self.polling = True
        else:
            self.busy = True
            self.generation += 1
        generation = self.generation
        if progress:
            caption = label(msg)
            bar = Gtk.ProgressBar(hexpand=True)
            cancel = button("Отменить",progress.request_cancel)
            panel = box(box(caption,bar,gap=4),cancel,pad=12,horizontal=True)
            if isinstance(progress,MonitorProgress):
                live = Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
                area = scroll(live)
                area.set_size_request(-1,115)
                area.set_vexpand(False)
                sockets = Gtk.Expander(label="Соединения сейчас · до 100 строк")
                sockets.set_child(area)
                sockets.set_visible(False)
                panel = box(panel,sockets,gap=2)
                previous = [None]
            self.main_box.append(panel)
            def tick():
                stage,amount,total = progress.status
                if isinstance(progress,MonitorProgress) and progress.installing:
                    sockets.set_visible(True)
                    if progress.current!=previous[0]:
                        previous[0] = progress.current
                        live.get_buffer().set_text(clean("\n".join(previous[0]) or "Сокетов не обнаружено"))
                    cancel.set_label("Завершить наблюдение")
                    cancel.set_sensitive(not progress.stop.is_set())
                else:
                    cancel.set_sensitive(not progress.installing)
                if total:
                    bar.set_fraction(min(1,amount/total))
                    stage += f"  ·  {byte_size(amount)} из {byte_size(total)}"
                else:
                    bar.pulse()
                caption.set_text(stage)
                return True
            timer = GLib.timeout_add(120,tick)
        if not silent:
            self.split.set_sensitive(False)
            self.spinner.start()
            self.count.set_text(msg)
        def done(result, error):
            if progress:
                GLib.source_remove(timer)
                self.main_box.remove(panel)
            if silent:
                self.polling = False
                if self.modal or generation != self.generation:
                    return False
            else:
                self.busy = False
            if self.dead:
                return False
            if not silent:
                self.split.set_sensitive(True)
                self.spinner.stop()
                self.counter()
            try:
                if progress and not progress.installing and progress.cancel.is_set() and isinstance(error,Problem):
                    self.note("Операция отменена")
                elif error is not None:
                    if silent:
                        self.count.set_text("Ошибка обновления · повтори вручную")
                    else:
                        self.error(error)
                else:
                    success(result)
            except Exception as exc:
                self.error(exc)
            return False
        def go():
            try:
                result = job()
            except Exception as exc:
                GLib.idle_add(done,None,exc)
            else:
                GLib.idle_add(done,result,None)
        threading.Thread(target=go,daemon=True).start()

    def menu(self):
        menu = Gio.Menu()
        items = [("Префиксы и бутылки",self.pick_prefix),
                 ("Добавить папку для диска",self.pick_folder),
                 ("Показать или скрыть системные",self.toggle_system),
                 ("Запустить EXE",self.exe),
                 ("Открыть winecfg",lambda:self.launch("winecfg.exe")),
                 ("Редактор реестра",lambda:self.launch("regedit.exe")),
                 ("Стандартный префикс ~/.wine",self.standard),
                 ("Выбрать Wine для обычных префиксов",self.loader_dialog),
                 ("Вернуть системный Wine",lambda:self.set_loader("")),
                 ("Обновить список", self.refresh),
                 ("Справка",self.help), ("Найти устройство",self.focus_search),
                 ("Профили программ",self.show_programs), ("Создать профиль программы",self.add_program),
                 ("Недавно подключённые",lambda:self.category.set_selected(7)),
                 ("Сверить порты с реестром Wine",lambda:self.verify_slot("COM")),
                 ("Диагностика EXE…",self.trace_exe),("Журнал запусков",self.show_runs),
                 ("Разобрать журнал Wine…",self.open_log),("Резервные копии",self.show_backups),
                 ("Найти библиотеки EXE…",self.find_components),
                 ("Отследить установку…",self.install_prompt),
                 ("Последняя установка",self.install_results),("Соединения сейчас",self.connections),
                 ("Инструменты Wine",self.wine_tools)]
        if Path(__file__).parent != Path("/usr/bin"):
            items.append(("Установить ярлык",lambda:self.report("Ярлык установлен",str(install()))))
        shortcuts = {0:"<Control>b",1:"<Control>n",3:"<Control>o",9:"F5",10:"F1",11:"<Control>f",
                     12:"<Control>p",13:"<Control><Shift>p",16:"<Control>d",17:"<Control>j",
                     19:"<Control>r",20:"<Control>l",21:"<Control>i",
                     22:"<Control><Shift>i",23:"<Control>k",24:"<Control>t"}
        for i,(name,fn) in enumerate(items):
            action = Gio.SimpleAction.new("cmd"+str(i),None)
            def activate(*_, cb=fn):
                if not self.busy and not self.modal:
                    try:
                        cb()
                    except Exception as exc:
                        self.error(exc)
            action.connect("activate",activate)
            self.win.add_action(action)
            if i in shortcuts:
                self.app.set_accels_for_action("win."+action.get_name(), [shortcuts[i]])
        def section(label,indices):
            part = Gio.Menu()
            for i in indices:
                if i<len(items):
                    part.append(items[i][0],"win.cmd"+str(i))
            if label:
                menu.append_submenu(label,part)
            else:
                menu.append_section(None,part)
        section("",(0,12,3,21,22,23))
        section("Программы и диагностика",(13,20,16,17,18))
        section("Устройства и папки",(11,14,1,2,15))
        section("Параметры Wine",(4,5,6,7,8))
        section("",(24,19,9,25,10))
        return Gtk.MenuButton(icon_name="open-menu-symbolic",menu_model=menu,tooltip_text="Меню")

    def focus_search(self):
        self.split.set_show_content(False)
        self.search.grab_focus()

    def choose(self,title,start,folder,callback):
        if self.busy:
            return
        dlg = Gtk.FileDialog(title=title,accept_label="Выбрать",modal=True)
        if Path(start).is_dir():
            dlg.set_initial_folder(Gio.File.new_for_path(str(start)))
        self.modal += 1
        def chosen(dialog,result):
            self.modal -= 1
            self.chooser = None
            if self.dead:
                return
            try:
                f = dialog.select_folder_finish(result) if folder else dialog.open_finish(result)
                if not f or not f.get_path():
                    raise Problem("Выбери локальный путь.")
                callback(f.get_path())
            except GLib.Error as exc:
                if not any(exc.matches(Gtk.dialog_error_quark(),code)
                           for code in (Gtk.DialogError.DISMISSED, Gtk.DialogError.CANCELLED)):
                    self.error(exc)
            except Exception as exc:
                self.error(exc)
        self.chooser = dlg
        (dlg.select_folder if folder else dlg.open)(self.win,None,chosen)

    def pick_prefix(self):
        options = profiles(str(self.profile.path))
        if self.profile.kind in ("native","flatpak"):
            try:
                options[0] = profile_for(self.profile.path, self.profile.kind)
            except Problem:
                pass
        dia = Adw.Dialog(title="Префиксы и бутылки",content_width=540,content_height=460)
        view = Adw.ToolbarView()
        view.add_top_bar(Adw.HeaderBar())
        dia.set_child(view)
        listing = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        listing.add_css_class("boxed-list")
        listing.set_activate_on_single_click(False)
        for p in options:
            title = p.title + ("  ·  "+p.runner if p.runner else "")
            if p.kind=="wine" and p.path==Path.home()/".wine" and not p.path.exists():
                title = "Создать стандартный префикс Wine…"
            row = pref(title, display_path(p.path))
            row.set_tooltip_text(clean(p.path))
            row.set_activatable(True)
            row.set_subtitle_selectable(False)
            row.add_prefix(Gtk.Image.new_from_icon_name("folder-symbolic" if p.kind=="wine" else "package-x-generic-symbolic"))
            row.search_terms = (title+" "+str(p.path)).casefold()
            listing.append(row)
        find = Gtk.SearchEntry()
        find.set_property("placeholder-text","Имя, путь или раннер")
        def update(*_):
            term = find.get_text().strip().casefold()
            first = None
            for i in range(len(options)):
                row = listing.get_row_at_index(i)
                row.set_visible(term in row.search_terms)
                if row.get_visible() and first is None:
                    first = row
            listing.select_row(first)
            confirm.set_sensitive(first is not None)
            empty.set_visible(first is None)
        # Enter and the confirm button must always refer to the current text.
        # Gtk.SearchEntry's search-changed signal is debounced.
        find.connect("changed",update)
        empty = label("Ничего не найдено","dim-label")
        empty.set_xalign(.5)
        after = []
        def finish(callback):
            after[:] = [callback]
            dia.close()
        def closed(*_):
            self.modal -= 1
            if after and not self.dead:
                try:
                    after.pop()()
                except Exception as exc:
                    self.error(exc)
        def select(*_):
            row = listing.get_selected_row()
            if row and row.get_visible():
                selected = options[row.get_index()]
                finish(lambda:self.pick_kind(selected))
        def browse():
            finish(lambda:self.choose("Каталог префикса",Path.home(),True,
                                      lambda path:self.pick_kind(profile_for(path),True)))
        confirm = button("Выбрать",select,style="suggested-action")
        actions = box(button("Обзор…",browse),Gtk.Box(hexpand=True),confirm,horizontal=True)
        view.set_content(box(find,scroll(box(listing,empty,pad=3)),actions,pad=16,gap=12))
        update()
        listing.connect("row-activated",select)
        find.connect("activate",select)
        dia.connect("closed",closed)
        self.modal += 1
        dia.present(self.win)
        find.grab_focus()

    def pick_kind(self, pr, manual=False):
        if not prefix_ok(pr.path):
            if pr.kind=="wine" and pr.path==Path.home()/".wine" and not pr.path.exists():
                return self.standard()
            raise Problem("В выбранной папке нужны drive_c, dosdevices и system.reg.")
        if pr.kind == "unknown" or (manual and pr.kind=="wine"):
            choices = [("Flatpak",lambda:self.select_profile(profile_for(pr.path,"flatpak")),None),
                       ("Обычный Bottles",lambda:self.select_profile(profile_for(pr.path,"native")),None)]
            if pr.kind=="wine":
                choices.append(("Wine",lambda:self.select_profile(pr),False))
            self.dialog("Чем создан префикс?",str(pr.path),choices)
            return
        self.select_profile(pr)

    def select_profile(self, pr):
        pr.check()
        self.comparison = None
        self.manager = Manager(pr.path,self.loader,pr)
        self.profile = pr
        self.update_caption()
        self.probes.clear()
        self.chosen.clear()
        self.history, self.links, self.devices = {},{},[]
        self.registry.clear()
        self.folders.clear()
        self.last = None
        self.ready = False
        self.populate()
        self.search.set_text("")
        self.refresh()
        self.persist()

    def update_caption(self):
        p = self.profile
        self.prefix_label.set_text(clean(p.name))
        self.prefix_mode.set_text(clean(KINDS[p.kind]+(" · "+p.runner if p.runner else "")))
        self.switcher.set_tooltip_text(str(p.path))

    def persist(self):
        if not self.opts.smoke_test:
            try:
                new_file(config_file(),json.dumps(dict(prefix=str(self.profile.path),
                    kind=self.profile.kind, loader=self.loader)).encode())
            except OSError as exc:
                self.note("Не удалось записать настройки. "+str(exc))

    def watch_events(self):
        volumes = Gio.VolumeMonitor.get()
        for signal in ("mount-added","mount-removed","mount-changed","volume-added","volume-removed"):
            self.volume_signals.append((volumes,volumes.connect(signal,self.queue_refresh)))
        try:
            import pyudev
            monitor = pyudev.Monitor.from_netlink(pyudev.Context())
            for system in ("tty","usb","hidraw","block","usbmisc","printer"):
                monitor.filter_by(subsystem=system)
            monitor.start()
            conditions = GLib.IOCondition.IN | GLib.IOCondition.HUP | GLib.IOCondition.ERR
            self.udev_watch = GLib.io_add_watch(monitor.fileno(),GLib.PRIORITY_DEFAULT,
                                                 conditions,self.udev_event,monitor)
        except (ImportError,OSError,RuntimeError,ValueError,AttributeError,TypeError):
            # A restricted session may lack access to netlink. Keep polling.
            self.udev_watch = 0

    def udev_event(self,fd,condition,monitor):
        if not self.dead and condition==GLib.IOCondition.IN:
            try:
                if monitor.poll(timeout=0) is not None:
                    self.queue_refresh()
                return True
            except (OSError,ValueError):
                pass
        self.udev_watch = 0
        return False

    def queue_refresh(self,*_):
        if self.dead:
            return
        if self.event_timer:
            GLib.source_remove(self.event_timer)
        self.event_timer = GLib.timeout_add(350,self.flush_events)

    def flush_events(self):
        if self.busy or self.modal or self.polling:
            return True
        self.event_timer = 0
        self.refresh(True)
        return False

    def poll(self):
        if self.dead:
            return False
        if not self.busy and not self.modal:
            now = time.monotonic()
            expired = {key for key,at in self.recent.items() if now - at >= 300}
            for key in expired:
                self.recent.pop(key)
            stale = self.registry and now - self.checked_at > 60
            if stale:
                self.registry.clear()
            if stale or (expired and self.mode=="recent"):
                self.populate()
            if not self.event_timer and (self.win.is_active() or not self.udev_watch):
                self.refresh(True)
        return True

    def arrivals(self,old):
        seen = {d.connection for d in self.devices}
        self.recent = {key:at for key,at in self.recent.items() if key in seen}
        if old is None:
            return
        added = {d.connection for d in self.devices if d.kind!="drive" or d.mounted} - old
        if not added:
            return
        self.recent.update(dict.fromkeys(added,time.monotonic()))
        for program in matching_programs(self.programs,self.devices,added):
            self.notify_program(program.name)

    def notify_program(self,name):
        toast = Adw.Toast.new(GLib.markup_escape_text(clean("Прибор для «"+name+"» подключён")))
        toast.set_button_label("Открыть профиль")
        toast.set_timeout(10)
        toast.connect("button-clicked",lambda *_:self.open_program(name))
        self.overlay.add_toast(toast)

    def open_program(self,name):
        if name in self.programs and not self.busy and not self.modal:
            self.chosen["programs"] = name
            self.show_programs()
            self.populate()
            self.split.set_show_content(True)

    def refresh(self,silent=False,values=None,after=None):
        m, folders = self.manager, tuple(self.folders)
        def read():
            nodes = scan()
            history, warning = {}, ""
            try:
                m.check()
                history = m.history()
            except (OSError,Problem) as exc:
                warning = str(exc)
            paths = {d.path for d in nodes}
            remembered = [v["target"] for v in history.values() if v.get("rule",{}).get("mode")=="folder"]
            for p in dict.fromkeys((*folders,*remembered)):
                if p not in paths and Path(p).is_dir():
                    nodes.append(Device("drive",Path(p).name,p).checked())
            try:
                programs, error = load_programs(), ""
            except (OSError,Problem) as exc:
                programs,error = {},str(exc)
            return nodes, existing_links(m.prefix), history, warning, programs, error
        def loaded(data):
            if m is not self.manager:
                return
            if silent and data==self.last:
                return
            old = {d.connection for d in self.devices} if self.last is not None else None
            self.devices,self.links,self.history,self.warning,self.programs,self.program_error = self.last = data
            self.arrivals(old)
            self.registry = values or {}
            self.checked_at = time.monotonic() if values else 0
            self.ready = not self.warning
            self.probes.clear()
            self.populate()
            if after:
                after()
            elif not silent and self.mode=="backups":
                self.read_backups()
        self.work("Обновление…",read,loaded,silent)

    def counter(self):
        if self.mode=="backups":
            self.count.set_text(f"Копий  {self.nshown}   ·   Всего  "+byte_size(sum(b.packed for b in self.backups)))
            return
        if self.mode=="runs":
            self.count.set_text(f"В журнале  {self.nshown}   ·   Выполняется  {len(self.sessions)}")
            return
        self.count.set_text(f"В списке  {self.nshown}   ·   Назначений  {len(self.assignments)}")

    def filter_change(self,*_):
        self.mode = FILTERS[self.category.get_selected()][0]
        self.search.set_property("placeholder-text",{"runs":"Программа, ошибка или код выхода",
                "programs":"Имя программы, EXE или порт","backups":"Название копии, дата или префикс"}.get(
                    self.mode,"Путь, VID:PID или серийный номер"))
        self.add_button.set_icon_name("list-add-symbolic" if self.mode=="programs" else "folder-new-symbolic")
        self.add_button.set_tooltip_text("Создать профиль" if self.mode=="programs" else "Добавить папку")
        if self.mode=="runs":
            self.add_button.set_icon_name("document-open-symbolic")
            self.add_button.set_tooltip_text("Разобрать журнал Wine")
        if self.mode=="backups":
            self.add_button.set_icon_name("list-add-symbolic")
            self.add_button.set_tooltip_text("Создать копию")
            self.read_backups()
            return
        self.populate()

    def toggle_system(self):
        self.hide_system = not self.hide_system
        self.populate()

    def populate(self):
        self.assignments = resolve_assignments(self.devices,self.history,self.links,self.registry)
        pick = self.chosen.get(self.mode)
        self.filling = True
        while self.rows.get_row_at_index(0):
            self.rows.remove(self.rows.get_row_at_index(0))
        self.nshown = 0
        wanted = self.search.get_text().casefold().strip().split()
        def add(key, title, sub, info, icon, data, warning=False, slots=()):
            row = Gtk.ListBoxRow()
            row.obj = data
            row.key = key
            meta = label(info,"warning" if warning else "success")
            meta.add_css_class("caption")
            cell = box(label(title,"heading"),label(sub,"dim-label"),meta,gap=2)
            cell.set_hexpand(True)
            mark = Gtk.Image.new_from_icon_name(SYMBOLS[icon])
            mark.set_pixel_size(20)
            content = box(mark,cell,horizontal=True,pad=8,gap=12)
            if slots:
                short = "HidRaw" if slots[0].startswith("HID ") else slots[0]
                badge = Gtk.Label(label=short+(f" +{len(slots)-1}" if len(slots)>1 else ""))
                badge.add_css_class("accent")
                badge.add_css_class("caption-heading")
                content.append(badge)
            row.set_child(content)
            row.set_tooltip_text(clean("\n".join((title,sub,info,*slots))))
            self.rows.append(row)
            self.nshown += 1
            if key == pick:
                self.rows.select_row(row)
        if self.mode=="backups":
            for b in self.backups:
                if all(t in (b.name+" "+b.source+" "+b.date).casefold() for t in wanted):
                    add(b.key,b.name,b.date+"  ·  "+byte_size(b.packed),display_path(b.source),
                        "backups",b,b.source!=str(self.profile.path))
        elif self.mode=="runs":
            for record in reversed(self.records.values()):
                terms = " ".join((record.name,record.outcome,record.heading,record.summary())).casefold()
                if all(t in terms for t in wanted):
                    stamp = time.strftime("%d.%m  %H:%M",time.localtime(record.when))
                    add(record.key,record.name,stamp+"  ·  "+record.status,record.heading,
                        "runs",record,bool(record.causes or record.code))
        elif self.mode == "programs":
            for name,p in sorted(self.programs.items(),key=lambda kv:natural(kv[0])):
                terms = " ".join((name,p.prefix,p.exe,*p.bindings)).casefold()
                if all(t in terms for t in wanted):
                    same_prefix = p.prefix==str(self.profile.path) and p.kind==self.profile.kind
                    add(name,name,display_path(p.prefix),", ".join(p.bindings) or "Только запуск",
                        "programs",p,not same_prefix)
        elif self.mode == "links":
            for slot,a in self.assignments.items():
                if all(t in a.terms.casefold() for t in wanted):
                    add(slot,slot+" · "+a.title,a.link or (a.item or {}).get("target") or a.registry or "—",
                        STATES[a.state],"links",a,not a.active)
        else:
            groups = {}
            for d in self.devices:
                if self.hide_system and d.hidden and not wanted:
                    continue
                if self.mode not in ("all","recent",d.kind) and not (self.mode=="com" and d.kind=="lpt"):
                    continue
                # A sysfs USB parent identifies one physical connection, unlike VID:PID.
                key = "usb:"+d.parent if d.parent else d.key
                groups.setdefault(key,[]).append(d)
            for key,group in groups.items():
                if self.mode=="recent" and not any(d.connection in self.recent for d in group):
                    continue
                related = [a for a in self.assignments.values() if any(d in a.related for d in group)]
                slots = [a.slot for a in related if a.active and a.matched in group]
                def searchable(d):
                    return " ".join((d.title,d.kind,d.path,d.vendor,d.serial,d.location,d.driver,
                        d.vidpid,d.volume_uuid,*d.aliases,*(a.slot+" "+STATES[a.state]
                        for a in related if d in a.related))).casefold()
                matches_search = [d for d in group if all(t in searchable(d) for t in wanted)]
                if not matches_search:
                    continue
                d = matches_search[0]
                alerts = [a for a in related if not a.active]
                status = (alerts[0].slot+" · "+STATES[alerts[0].state]) if alerts else RIGHTS[d.rights]
                if len(group)==1:
                    add(d.key,d.title,d.path,status,d.kind,d,bool(alerts) or d.rights!="rw",slots)
                else:
                    if wanted:
                        self.interfaces[key] = d.key
                    kinds = {"drive":"Диск","com":"COM","lpt":"LPT","usb":"USB","hid":"HID"}
                    overview = " · ".join(dict.fromkeys(kinds[node.kind] for node in group))
                    missing = sum(node.rights!="rw" for node in group)
                    if not alerts:
                        status = f"Интерфейсов  {len(group)}" + (f"  ·  С ограничениями  {missing}" if missing else "")
                    add(key,group[0].title,overview,status,group[0].kind,tuple(group),bool(alerts or missing),slots)
        empty = label("Нет совпадений" if wanted else
             {"links":"Назначений пока нет","programs":"Нет профилей","recent":"Нет новых подключений",
              "runs":"Нет запусков","backups":"Нет резервных копий"}.get(
                 self.mode,"Нет устройств"),"dim-label",True)
        empty.set_xalign(.5)
        self.rows.set_placeholder(empty)
        if not self.rows.get_selected_row() and self.nshown:
            self.rows.select_row(self.rows.get_row_at_index(0))
        self.filling = False
        self.counter()
        self.selected(self.rows,self.rows.get_selected_row())

    def selected(self, listing, row):
        if getattr(self,"filling",False):
            return
        value = row.obj if row else None
        if row:
            self.chosen[self.mode] = row.key
        self.heading.set_title({"links":"Назначение","programs":"Профиль программы","runs":"Диагностика запуска",
                                "backups":"Резервные копии"}.get(self.mode,"Свойства"))
        self.heading.set_subtitle("Все префиксы" if self.mode=="runs" else clean(self.profile.title))
        page = box(gap=18,pad=20)
        if self.mode=="backups" and self.backup_warning:
            page.append(label(self.backup_warning,"warning",True))
        if self.mode!="runs" and self.warning and (value is not None or prefix_ok(self.profile.path)):
            page.append(label(self.warning,"warning",True))
            page.append(button("Выбрать префикс",self.pick_prefix))
        if value is None:
            if self.mode=="backups":
                searching = self.search.get_text().strip()
                status = Adw.StatusPage(title="Нет совпадений" if searching else "Сохрани рабочий префикс",
                    description="Проверь запрос." if searching else
                        "После обновления Wine можно сравнить настройки и восстановить копию в отдельную папку.",
                    icon_name=SYMBOLS["backups"])
                buttons = button("Сбросить поиск",lambda:self.search.set_text("")) if searching else (
                    button("Создать резервную копию…",self.backup_prompt,style="suggested-action") if self.ready
                    else button("Выбрать префикс",self.pick_prefix))
            elif self.mode=="runs":
                searching = self.search.get_text().strip()
                status = Adw.StatusPage(title="Нет совпадений" if searching else "Журнал запусков",
                    description="Проверь запрос." if searching else
                        "Запусти программу с диагностикой или открой существующий журнал Wine.",
                    icon_name=SYMBOLS["runs"])
                buttons = button("Сбросить поиск",lambda:self.search.set_text("")) if searching else box(
                    button("Диагностика EXE…",self.trace_exe,style="suggested-action"),
                    button("Разобрать журнал Wine…",self.open_log))
            elif self.mode=="programs" and not self.search.get_text().strip():
                status = Adw.StatusPage(title="Профили программ",
                    description=self.program_error or "Сохрани EXE и нужные назначения для выбранного префикса.",
                    icon_name=SYMBOLS["programs"])
                buttons = button("Создать профиль",self.add_program,style="suggested-action")
            elif self.mode=="recent" and not self.search.get_text().strip():
                status = Adw.StatusPage(title="Новых подключений нет",
                    description="Здесь появятся устройства, подключённые за последние 5 минут работы диспетчера.",
                    icon_name="document-open-recent-symbolic")
                buttons = button("Все устройства",lambda:self.category.set_selected(0))
            elif not prefix_ok(self.profile.path):
                status = Adw.StatusPage(title="Выбери префикс Wine",
                    description="Открой папку с drive_c или выбери бутылку Bottles. Для первого запуска можно создать ~/.wine.",
                    icon_name="folder-symbolic")
                buttons = box(button("Выбрать префикс",self.pick_prefix,style="suggested-action"),
                              button("Открыть или создать ~/.wine",self.standard))
            elif self.mode=="links":
                status = Adw.StatusPage(title="Нет назначений",
                    description="Здесь можно отменить назначения, сделанные диспетчером.",
                    icon_name="insert-link-symbolic")
                buttons = button("К устройствам",lambda:self.category.set_selected(0))
            elif self.search.get_text().strip():
                status = Adw.StatusPage(title="Нет совпадений",
                    description="Проверь фильтр и запрос. Поиск работает по пути, VID:PID и серийному номеру.",
                    icon_name="system-search-symbolic")
                buttons = button("Сбросить поиск",lambda:self.search.set_text(""))
            else:
                status = Adw.StatusPage(title="Подключи устройство",
                    description="Список обновится автоматически. Накопитель сначала открой через «Файлы».",
                    icon_name="drive-removable-media-symbolic")
                buttons = button("Добавить папку",self.pick_folder,style="suggested-action")
            buttons.set_halign(Gtk.Align.CENTER)
            status.set_child(buttons)
            page.append(status)
        elif isinstance(value,Device):
            self.device_details(page,value)
        elif isinstance(value,tuple):
            index = next((i for i,d in enumerate(value) if d.key==self.interfaces.get(row.key)),0)
            flags = {"rw":"rw","read":"r","none":"—","missing":"?"}
            choices = [f"{d.path}  ·  {flags[d.rights]}" for d in value]
            selector = combo("Интерфейс",choices,index)
            selector.set_subtitle(RIGHTS[value[index].rights])
            def switch(choice,*_):
                current = choice.get_selected()
                if current < len(value) and listing.get_selected_row()==row:
                    self.interfaces[row.key] = value[current].key
                    self.selected(listing,row)
            selector.connect("notify::selected",switch)
            self.group(page,"Интерфейсы USB · "+value[0].parent).add(selector)
            self.device_details(page,value[index])
        elif isinstance(value,Backup):
            self.backup_details(page,value)
        elif isinstance(value,LaunchRecord):
            self.run_details(page,value)
        elif isinstance(value,SavedProgram):
            self.program_details(page,value)
        else:
            self.link_details(page,value)
        container = Adw.Clamp(maximum_size=640,tightening_threshold=500,child=page)
        self.details_scroll.set_child(container)
        self.details_scroll.get_vadjustment().set_value(0)

    def group(self, page, title):
        group = Adw.PreferencesGroup(title=title)
        page.append(group)
        return group

    def info(self,group,title,value,copy=False):
        if not value:
            return
        row = pref(title,value)
        if copy:
            row.add_suffix(button("Копировать",lambda:self.copy(value),"edit-copy-symbolic","flat"))
        group.add(row)

    def device_details(self, page, d):
        related = [a for a in self.assignments.values() if d in a.related]
        slots = [a.slot for a in related if a.active and a.matched==d]
        mark = Gtk.Image.new_from_icon_name(SYMBOLS[d.kind])
        mark.set_pixel_size(30)
        mark.add_css_class("accent")
        heading = box(label(d.title,"title-2",True),label(TYPES[d.kind],"dim-label"),gap=2)
        page.append(box(mark,heading,horizontal=True,gap=14))
        access_group = self.group(page,"Доступ")
        rights = pref("В Linux · "+RIGHTS[d.rights],d.path)
        if may_grant(d):
            rights.add_suffix(button("Права…",lambda:self.rights_dialog(d)))
        access_group.add(rights)
        if self.profile.kind=="flatpak":
            result = self.probes.get(d.key,"Доступ ещё не проверен")
            probe = pref("В Bottles Flatpak",result)
            probe.add_suffix(button("Проверить",lambda:self.probe(d)))
            access_group.add(probe)
            if d.kind=="drive":
                hint = pref("Доступ к этой папке…","Показать команду для чтения из Flatpak")
                hint.set_activatable(True)
                hint.add_suffix(Gtk.Image.new_from_icon_name("go-next-symbolic"))
                hint.connect("activated",lambda *_:self.folder_access(d))
                access_group.add(hint)
        for a in related:
            if a.active and a.matched!=d and d.kind!="hid":
                continue
            title = STATES[a.state]
            if d.kind=="hid" and a.active and a.matched!=d:
                title = "Режим общей модели"
            row = pref(a.slot+" · "+title,"Реестр Wine · "+a.wine_status if not a.slot.endswith(":") else a.link)
            row.add_suffix(button("Открыть назначение",lambda s=a.slot:self.show_slot(s),"go-next-symbolic"))
            access_group.add(row)
        for program in matching_programs(self.programs,self.devices,{d.connection}):
            row = pref(program.name,"Профиль программы · "+display_path(program.prefix))
            row.add_suffix(button("Открыть профиль",lambda n=program.name:self.open_program(n),
                                  "go-next-symbolic"))
            access_group.add(row)
        if self.ready and d.can_bind:
            queries = device_queries(d,self.assignments)
            if queries:
                row = pref("Windows API",", ".join(queries))
                row.add_suffix(button("Что видит Windows…",lambda:self.windows_probe(d,queries)))
                access_group.add(row)
            elif d.kind in ("drive","com","lpt"):
                access_group.add(pref("Windows API","Для проверки назначь букву диска." if d.kind=="drive"
                                      else "Для проверки назначь номер порта."))
            self.controls(page,d)
        if d.kind in ("com","usb","hid","lpt"):
            page.append(button("Кто использует устройство?",lambda:self.holders(d)))
        if d.kind=="usb":
            page.append(label("Для USB показаны сведения и права. Обычный USB-узел нельзя назначить как COM или HID.","dim-label",True))
        if d.kind=="hid" and not d.vidpid:
            page.append(label("Linux не сообщил VID:PID для настройки WineBus.","warning",True))
        for slot in slots:
            if slot in self.history:
                item = self.history[slot]
                page.append(button("Снять "+slot,lambda s=slot,h=item:self.unbind(s,h)))
        if self.ready:
            page.append(button("Проверить настройки Wine",lambda:self.diagnose(d)))
        group = self.group(page,"Сведения")
        self.info(group,"Интерфейс USB",d.interface)
        self.info(group,"UUID файловой системы",d.volume_uuid,True)
        for title, val, copy in (("Идентификатор USB / HID",d.vidpid,True),
                                 ("Серийный номер USB",d.serial,True),("Производитель",d.vendor,False),
                                 ("Драйвер или формат",d.driver,False),("Подключение",d.location,False),
                                 ("Путь в Linux",d.path,True),("Префикс",str(self.profile.path),True)):
            self.info(group,title,val,copy)
        for alias in d.aliases:
            self.info(group,"Постоянный путь",alias,True)

    def controls(self,page,d):
        slots = available_slots(d,self.manager,self.history,self.links)
        if not slots:
            if d.kind != "hid":
                page.append(label("Нет свободного назначения. Проверь раздел «Назначения».","dim-label",True))
            return
        if d.kind=="hid":
            page.append(label("Назначение","heading"))
        else:
            group = self.group(page,"Назначение")
        names = [s+(" · занято" if s in self.assignments else "") for s in slots]
        free = next((i for i,s in enumerate(slots) if s not in self.assignments),0)
        which = combo("Буква диска" if d.kind=="drive" else "Порт",names,free)
        if d.kind != "hid":
            group.add(which)
        variants = [("По ID" if "/by-id/" in p else "По разъёму" if "/by-path/" in p else "Напрямую")
                    for p in d.paths]
        via = combo("Привязка",variants)
        if len(variants)>1:
            group.add(via)
        why = label("","dim-label",True)
        page.append(why)
        def describe(*_):
            path = d.paths[via.get_selected()]
            old = self.links.get(slots[which.get_selected()])
            if d.kind=="hid":
                msg = "WineBus применит HidRaw ко всем интерфейсам с VID:PID "+d.vidpid+"."
            elif d.kind=="drive":
                msg = "Программы смогут обращаться к содержимому выбранной папки."
            else:
                msg = path + ("\nТекущее назначение   "+old if old else "")
            why.set_text(clean(msg))
        via.connect("notify::selected",describe)
        which.connect("notify::selected",describe)
        describe()
        text = {"hid":"Включить HidRaw","drive":"Назначить диск"}.get(d.kind,"Назначить порт")
        do = button(text,lambda:self.bind(d,slots[which.get_selected()],d.paths[via.get_selected()]),
                    style="suggested-action")
        do.set_sensitive(d.rights=="rw" or (d.kind=="drive" and d.rights=="read"))
        page.append(do)

    def add_item(self):
        if self.mode=="backups":
            self.backup_prompt()
        elif self.mode=="programs":
            self.add_program()
        elif self.mode=="runs":
            self.open_log()
        else:
            self.pick_folder()

    def wine_tools(self):
        items = [
            ("Справочник программ","Настройка EVAC, Стрелец-Интеграл, FireSec, Элеста и Foresee NT.",self.catalog),
            ("Отследить установку","Запуск EXE или MSI со сравнением файлов, реестра и сокетов.",self.install_prompt),
            ("Новый префикс","Создать отдельный каталог win64 или win32 через wineboot.",self.new_prefix),
            ("Сборки Wine","Выбрать установленный загрузчик или импортировать доверенный архив.",self.runner_dialog),
            ("Шрифты, DXVK и DPI","Изменить текущий префикс после создания резервной копии.",self.setup_dialog),
            ("Маршрут к прибору","Проверить путь до одного IP. Один ping только по выбору.",self.route_dialog),
            ("Соединения сейчас","Снимок TCP и UDP по выбранному префиксу.",self.connections),
            ("Испытать настройки EVAC","Проверить .NET и применить параметры образца на отдельной копии.",self.evac_dialog)]
        choice = combo("Действие",[x[0] for x in items])
        hint = label(items[0][1],"dim-label",True)
        choice.connect("notify::selected",lambda *_:hint.set_text(items[choice.get_selected()][1]))
        self.dialog("Инструменты Wine",display_path(self.profile.path),
            [("Открыть",lambda:items[choice.get_selected()][2](),False)],box(choice,hint),wide=True)

    def catalog(self):
        page = box(gap=10)
        group = self.group(page,"")
        for name,desc in CATALOG.items():
            row = pref(name,desc)
            row.set_subtitle_lines(0)
            group.add(row)
        area = scroll(page)
        area.set_min_content_width(300)
        area.set_min_content_height(310)
        self.dialog("Справочник программ","Это подсказки для проверки. Совместимость зависит от версии ПО и устройства.",
                    [("Найти библиотеки…",self.find_components,None)],area,wide=True)

    def evac_dialog(self):
        m = self.manager
        def start():
            progress = BackupProgress()
            def done(dest):
                self.dialog("Настройки подтверждены в копии",display_path(dest)+"\n"
                            "Запусти диагностику ITC.EVAC.exe через Ctrl+D из этой папки.",
                            [("Выбрать копию",lambda:self.select_profile(profile_for(dest)),False)])
            self.work("Проверяю EVAC…",lambda:evac_copy(m,progress),done,progress=progress)
        self.dialog("Настройки LPA Presta",display_path(m.prefix)+"\nПосле проверки .NET 4.5 создам архив и "
                    "отдельный префикс. В копии установлю для EVAC win2k3 и msvcr100_clr0400 native, "
                    "для префикса mscoree native и приоритет DLL VC++ 2008/2010. "
                    "Программа и приборы автоматически не запускаются.",
                    [("Проверить библиотеки",lambda:self.find_components(m.prefix/EVAC_EXE),None),
                     ("Настроить копию",start,False)],wide=True)

    def new_prefix(self):
        path = Gtk.Entry(text=str(Path.home()/(".wine-test-"+time.strftime("%Y%m%d-%H%M%S"))))
        arch = combo("Архитектура",["win64","win32"])
        loader = self.loader
        def start():
            dest = path.get_text()
            mode = ("win64","win32")[arch.get_selected()]
            self.work("Создаю префикс…",lambda:create_prefix(dest,mode,loader),self.select_profile)
        self.dialog("Создать префикс?",(loader or "Системный Wine")+"\nПоддержка win32 зависит от сборки Wine.",
                    [("Создать",start,False)],box(label("Новая папка"),path,arch))

    def runner_dialog(self):
        paths = list(dict.fromkeys(["",self.loader,*installed_runners()]))
        picker = combo("Загрузчик",[display_path(p) if p else "Системный Wine" for p in paths],paths.index(self.loader))
        def unpack(path):
            archive = Path(path)
            stamp = file_stamp(archive)
            def done(loader):
                self.dialog("Сборка добавлена",display_path(loader),
                            [("Выбрать Wine",lambda:self.set_loader(str(loader)),False)])
            self.dialog("Импортировать архив?",display_path(archive)+"\nУбедись, что доверяешь источнику. "
                        "Диспетчер распакует архив локально. При выборе Wine этот код сможет запускаться от твоего имени.",
                        [("Распаковать",lambda:self.work("Импортирую сборку…",lambda:import_runner(archive,stamp),done),False)])
        self.dialog("Сборки Wine","Для обычных префиксов. В профиле программы можно выбрать другой Wine.",
            [("Импорт tar…",lambda:self.choose("Архив сборки Wine",Path.home(),False,unpack),None),
             ("Выбрать файл…",self.loader_dialog,None),("Применить",lambda:self.set_loader(paths[picker.get_selected()]),False)],
             picker,wide=True)

    def route_dialog(self):
        host = Gtk.Entry(placeholder_text="IP контроллера")
        ping = Adw.SwitchRow(title="Отправить один ping")
        ping.set_subtitle("Без этой опции выполняется только локальная проверка маршрута.")
        def run():
            ip,send = host.get_text(),ping.get_active()
            self.work("Проверяю маршрут…",lambda:route_check(ip,send),lambda result:self.report("Маршрут",result))
        self.dialog("Маршрут к прибору","Проверка из Linux. Ответ на ping не подтверждает работу приложения.",
                    [("Проверить",run,False)],box(host,ping))

    def setup_dialog(self):
        m = self.manager
        if m.profile.kind!="wine":
            raise Problem("Для этой бутылки используй настройки Bottles.")
        tasks = ("corefonts","dxvk",96,120,144,168,192)
        labels = ["Шрифты Microsoft · corefonts","DXVK · нужен Vulkan"]+[str(d)+" DPI" for d in tasks[2:]]
        choice = combo("Настройка",labels)
        def confirm():
            task = tasks[choice.get_selected()]
            progress = BackupProgress()
            self.work("Создаю резервную копию…",lambda:tool_setup(m,task,progress),
                      lambda msg:self.report("Настройка Wine",msg),progress=progress)
        self.dialog("Настроить префикс?",display_path(m.prefix)+"\nЗакрой программы префикса. Изменения затронут "
                    "все его программы. Шрифты и DXVK устанавливаются через Winetricks с загрузкой из сети.",
                    [("Создать копию и применить",confirm,False)],choice,wide=True)

    def holders(self,d):
        def show(rows):
            self.report("Устройство открыто",d.path+"\n\n"+("\n".join(rows) or "Открытых дескрипторов не найдено.")+
                        "\n\nВидны только доступные процессы этого пользователя. Проверка не открывает сам прибор.")
        self.work("Проверяю дескрипторы…",lambda:process_holders(d),show)

    def profile_options(self,p):
        paths = list(dict.fromkeys([p.loader,"",self.loader,*installed_runners()]))
        runner = combo("Wine",[display_path(f) if f else "Системный Wine" for f in paths])
        locale = combo("Язык и формат",["Как в системе","Русский","Английский"],LOCALES.index(p.locale))
        graphics = combo("Direct3D",["Как в префиксе","Встроенный Wine","DXVK, если установлен"],GRAPHICS.index(p.graphics))
        def save():
            loader = paths[runner.get_selected()]
            if loader:
                loader = get_loader(loader)
            updated = replace(p,loader=loader,locale=LOCALES[locale.get_selected()],
                              graphics=GRAPHICS[graphics.get_selected()])
            if self.programs.get(p.name)!=p:
                raise Problem("Профиль изменился.")
            save_programs(self.programs,{**self.programs,p.name:updated})
            self.refresh()
        def add(path):
            actual = get_loader(path)
            if actual not in paths:
                paths.append(actual)
                runner.get_model().append(display_path(actual))
            runner.set_selected(paths.index(actual))
        self.dialog("Параметры запуска",p.name+"\nНастройки действуют при запуске этого профиля. "
                    "При смене Wine сначала проверь копию префикса. DXVK нужно установить отдельно.",
                    [("Сохранить",save,False)],
                    box(runner,button("Другой загрузчик…",lambda:self.choose("Файл wine","/usr/bin",False,add)),
                        locale,graphics),wide=True)

    def shortcut_start(self):
        p = profile_by_key(self.opts.run_profile)
        if self.programs.get(p.name)!=p or str(self.profile.path)!=p.prefix or self.profile.kind!=p.kind:
            raise Problem("Профиль ярлыка изменился или недоступен.")
        self.chosen["programs"] = p.name
        self.show_programs()
        self.run_program(p,True)

    def program_manager(self,p):
        if p and p.kind=="wine" and self.profile.kind=="wine" and p.prefix==str(self.profile.path):
            return Manager(self.profile.path,p.loader,self.profile)
        return self.manager

    def install_prompt(self,path=None):
        m = self.manager
        if not path:
            if m.profile.kind!="wine":
                raise Problem("Монитор установки доступен для обычного Wine.")
            return self.choose("Выбери установщик EXE или MSI",Path.home(),False,self.install_prompt)
        selection = installer_selection(m,path)
        switch = Adw.SwitchRow(title="Установить в копию")
        switch.set_subtitle("Будет создан отдельный префикс рядом с исходным.")
        switch.set_active(True)
        def run():
            if self.manager is not m:
                raise Problem("Префикс изменился. Выбери установщик заново.")
            progress = MonitorProgress()
            copy = switch.get_active()
            def done(report):
                self.last_install = report
                self.registry.clear()
                self.install_results()
            self.work("Подготовка установки…",lambda:monitor_install(m,selection,copy,progress),done,progress=progress)
        return self.dialog("Отследить установку?",display_path(selection[0])+"\n"+display_path(m.prefix),
            [("Создать копию и запустить",run,False)],box(switch,
            label("Закрой программы префикса. Сначала сохранится резервная копия. Если отключить переключатель, "
                  "установщик изменит текущий префикс. Запускай только доверенные файлы. У Wine есть доступ к внешним "
                  "папкам, сети и устройствам. Отчёт показывает изменения в префиксе и замеченные сокеты.",
                  "dim-label",True)),wide=True)

    def install_results(self,report=None):
        report = report or self.last_install
        if not report:
            return self.note("В этом сеансе ещё нет отчёта об установке")
        sources = (report.files,report.registry,report.network)
        picker = Gtk.DropDown.new_from_strings([f"{name} · {len(rows)}" for name,rows in
                  zip(("Файлы","Реестр","Сеть"),sources)])
        query = Gtk.SearchEntry()
        query.set_property("placeholder-text","Путь, параметр, PID или адрес")
        view = Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
        area = scroll(view)
        area.set_min_content_width(300)
        area.set_min_content_height(220)
        count = label("","dim-label",True)
        def render(*_):
            index = picker.get_selected()
            needle = query.get_text().casefold()
            matched = [s for s in sources[index] if needle in s.casefold()]
            view.get_buffer().set_text(clean("\n\n".join(matched[:500]) or "Нет записей по запросу"))
            count.set_text(f"Показано {min(len(matched),500)} из {len(matched)}. "+
                ("Короткие соединения могут отсутствовать. Показаны замеченные состояния, включая закрытые позже."
                 if index==2 else "Сравнение до и после. Промежуточные изменения могут отсутствовать."))
        picker.connect("notify::selected",render)
        query.connect("search-changed",render)
        render()
        header = report.installer+" · "+report.status+"\n"+display_path(report.prefix)
        if report.warnings:
            header += "\n"+"\n".join(report.warnings)
        def select():
            if not prefix_ok(report.prefix):
                raise Problem("Префикс недоступен.")
            self.select_profile(profile_for(report.prefix))
        def backup():
            self.show_backups()
            self.chosen["backups"] = report.backup
        return self.dialog("Отчёт об установке",header,[("К резервной копии",backup,None),
            ("Выбрать префикс",select,False)],box(picker,query,area,count),wide=True)

    def connections(self):
        m = self.manager
        m.check()
        def show(rows):
            view = Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
            view.get_buffer().set_text(clean("\n\n".join(sorted(rows)[:500]) or "Сокетов не обнаружено"))
            area = scroll(view)
            area.set_min_content_height(230)
            area.set_min_content_width(300)
            self.dialog("Соединения сейчас",display_path(m.prefix)+f" · {len(rows)}\n"
                        "Видимые процессы пользователя с этим WINEPREFIX. Показаны первые 500 записей.",
                        [("Обновить",self.connections,False)],area,wide=True)
        self.work("Проверяю сокеты…",lambda:prefix_connections(m.prefix),show)

    def show_backups(self):
        self.search.set_text("")
        if self.mode=="backups":
            self.read_backups()
        else:
            self.category.set_selected(9)
        self.split.set_show_content(False)

    def read_backups(self,select=None):
        def read():
            try:
                items,damaged = list_backups()
                note = f"Пропущено недоступных или повреждённых копий · {damaged}" if damaged else ""
                return items,note
            except (OSError,Problem) as exc:
                return [],str(exc)
        def loaded(result):
            self.backups,self.backup_warning = result
            self.comparison = None
            if select:
                self.chosen["backups"] = select.key
                self.search.set_text("")
                self.split.set_show_content(True)
            self.populate()
        self.work("Читаю список копий…",read,loaded)

    def program_matches(self,m,p):
        return ((p.prefix,p.kind,p.runner)==(str(m.prefix),m.profile.kind,m.profile.runner)
                and (p.kind!="wine" or p.loader==m.reg.loader) and resolved(p.exe)==Path(p.exe))

    def find_components(self,exe=None,record=None,program=None):
        if not exe:
            return self.choose("Выбери EXE для проверки",self.profile.path/"drive_c",False,self.find_components)
        m = self.program_manager(program)
        origin = self.origins.get(record.key) if record else None
        def scan():
            if program and (not self.program_matches(m,program) or load_programs().get(program.name)!=program):
                raise Problem("Изменился профиль, путь или загрузчик. Выбери профиль заново.")
            if record and origin!=(m.profile,m.reg.loader,str(exe),file_stamp(exe)):
                raise Problem("EXE или префикс изменился после запуска. Начни новую диагностику.")
            return dependencies(m,exe,diagnostic_dlls(record))
        self.work("Проверяю библиотеки…",scan,lambda plan:self.component_dialog(m,plan,program))

    def component_dialog(self,m,plan,program=None,proceed=None):
        page = box(gap=10)
        switches = {}
        enabled = plan.kind=="wine" and plan.loader and plan.installer
        if plan.needs:
            group = self.group(page,"")
            for n in plan.needs:
                title = n.title
                description = n.evidence+"\n"+n.state
                if n.offer and enabled:
                    row = Adw.SwitchRow(title=title)
                    row.set_use_markup(False)
                    row.set_subtitle(clean(description))
                    row.set_active(n.checked)
                    switches[n.verb] = row
                else:
                    row = pref(title,description)
                    row.set_subtitle_lines(0)
                group.add(row)
        if not plan.needs and not plan.notes:
            page.append(label("Среди проверенных импортов нет известных пакетов для установки.",wrap=True))
        for note in plan.notes:
            page.append(label(note,"dim-label",True))
        if plan.kind!="wine":
            note = "Для этой бутылки открой «Зависимости» в Bottles. Системный Winetricks использоваться не будет."
        elif not plan.loader:
            note = "Выбери загрузчик Wine в меню."
        elif not plan.installer and any(n.offer for n in plan.needs):
            note = "Установи Winetricks на Fedora командой sudo dnf install winetricks и повтори проверку."
        elif switches:
            note = ("Закрой программы префикса. После резервного копирования Winetricks (-q) "
                    "установит компоненты для всего префикса. Отмена доступна до начала установки.")
        else:
            note = "Автоматическая установка не требуется. Для динамических зависимостей проверь журнал запуска."
        area = scroll(page)
        area.set_min_content_width(260)
        area.set_propagate_natural_height(True)
        area.set_max_content_height(280)
        actions = []
        if proceed:
            actions.append(("Запустить без установки",proceed,None))
        if switches:
            def install_selected():
                if (self.manager.profile!=m.profile or self.manager.directories!=m.directories) or any(getattr(task,"prefix",None)==m.prefix and
                        not task.done.is_set() for task in self.sessions.values()):
                    raise Problem("Проверь префикс и дождись завершения его программ.")
                if program and load_programs().get(program.name)!=program:
                    raise Problem("Профиль изменился. Повтори проверку.")
                selected = tuple(k for k,v in switches.items() if v.get_active())
                progress = BackupProgress()
                def finished(result):
                    b,message,log = result
                    def review():
                        self.show_backups()
                        self.chosen["backups"] = b.key
                        self.split.set_show_content(True)
                    options = [("К резервной копии",review,None)]
                    if log:
                        options.append(("Подробности",lambda:self.trace_view(log),None))
                    elif proceed:
                        options.append(("Запустить программу",proceed,False))
                    self.dialog("Установка компонентов",message+"\n\nКопия · "+b.name,options).set_response_label("close","Закрыть")
                self.work("Создание резервной копии…",
                          lambda:install_dependencies(m,plan,selected,progress),finished,progress=progress)
            first_install = len(actions)
            if plan.path.is_relative_to(m.prefix/"drive_c"):
                def trial():
                    selected = tuple(k for k,v in switches.items() if v.get_active())
                    self.try_components(m,plan,selected,program)
                actions.append(("Испытать на копии",trial,None))
            actions.append(("Скачать и установить",install_selected,False))
        summary = plan.path.name+"  ·  "+plan.image+"\n"+display_path(plan.prefix)
        dlg = self.dialog("Библиотеки программы",summary,actions,
                          box(area,label(note,wrap=True),gap=12),wide=True)
        if switches:
            def changed(*_):
                for i in range(first_install,len(actions)):
                    dlg.set_response_enabled(str(i),any(v.get_active() for v in switches.values()))
            for switch in switches.values():
                switch.connect("notify::active",changed)
            changed()

    def try_components(self,m,plan,selected,program):
        if self.manager.profile!=m.profile or self.manager.directories!=m.directories:
            raise Problem("Префикс изменился. Повтори проверку.")
        def begin():
            progress = BackupProgress()
            def finished(trial):
                def launch():
                    def launched(result):
                        self.trials[result.record.key] = trial
                        self.show_launch_result(result)
                    self.work("Проверяю профиль копии…",lambda:launch_trial(trial),launched)
                actions = [("Открыть копию",lambda:self.select_profile(profile_for(trial.prefix)),None)]
                if trial.error:
                    actions.append(("Подробности",lambda:self.trace_view(trial.error),None))
                else:
                    actions.append(("Запустить копию",launch,False))
                self.dialog("Испытание компонентов",display_path(trial.prefix)+"\n"+trial.message,actions)
            self.work("Создаю пробный префикс…",
                      lambda:trial_dependencies(m,plan,selected,progress,program),finished,progress=progress)
        self.dialog("Испытать на копии?","Будет создан архив и отдельный префикс. В него установятся "+
                    ", ".join(selected)+". Внешние папки, сеть и приборы остаются общими. "
                    "Запуск программы подтверждается отдельно.",[("Подготовить копию",begin,False)])

    def backup_prompt(self):
        if not self.ready:
            return self.error("Выбери рабочий префикс перед копированием.")
        m = self.manager
        name = Gtk.Entry(text=m.profile.name[:64]+" · "+time.strftime("%d.%m.%Y %H:%M"),
                         max_length=90,placeholder_text="Например, EVAC работает")
        fields = box(label("Название","heading"),name,
                     label("Хранилище · "+display_path(backup_home()),"dim-label",True))
        def create():
            if m is not self.manager or any(getattr(task,"prefix",None)==m.prefix and
                    not task.done.is_set() for task in self.sessions.values()):
                raise Problem("Проверь выбранный префикс и дождись завершения его программ.")
            title = name.get_text()
            progress = BackupProgress()
            self.work("Копирование…",lambda:create_backup(m,title,progress),self.read_backups,
                      progress=progress)
        self.dialog("Создать резервную копию?",display_path(m.prefix)+
            "\n\nЗакрой все программы этого префикса. В копию войдут файлы, реестр, назначения и профили программ. "
            "Ссылки на внешние диски сохранятся без содержимого дисков. Архив локальный, без шифрования.",
            [("Создать",create,False)],fields)

    def backup_details(self,page,b):
        icon = Gtk.Image.new_from_icon_name(SYMBOLS["backups"])
        icon.set_pixel_size(32)
        icon.add_css_class("accent")
        page.append(box(icon,box(label(b.name,"title-2",True),
            label(b.date+"  ·  "+byte_size(b.packed)+" в архиве","dim-label",True),gap=3),horizontal=True,gap=14))
        group = self.group(page,"Сохранено")
        self.info(group,"Префикс",display_path(b.source))
        runner = b.settings.get("Пакет Wine") or b.settings.get("Раннер") or KINDS[b.kind]
        self.info(group,"Среда",runner+"  ·  "+b.settings.get("Архитектура","архитектура неизвестна"))
        self.info(group,"Объём файлов",f"{byte_size(b.size)}  ·  Профилей программ  {len(b.profiles)}")
        if self.ready:
            if b.source!=str(self.manager.prefix):
                page.append(label("Для сравнения выбран другой префикс · "+display_path(self.manager.prefix),"warning",True))
            def compare():
                m = self.manager
                def display(changes):
                    self.comparison = (b.key,m,changes)
                    self.populate()
                self.work("Сравниваю настройки…",lambda:compare_backup(b,m),display)
            active = self.comparison and self.comparison[:2]==(b.key,self.manager)
            page.append(button("Сравнить заново" if active else "Сравнить настройки",compare))
            if active:
                changes = self.comparison[2]
                if not changes:
                    page.append(label("Проверенные настройки совпадают.","success",True))
                else:
                    diff = self.group(page,f"Изменения  ·  {len(changes)}")
                    def value(v):
                        return "не задано" if v is None else v or "пустое значение"
                    for key,old,new in changes[:5]:
                        row = pref(key,"В копии    "+value(old)+"\nСейчас    "+value(new))
                        row.set_subtitle_lines(0)
                        diff.add(row)
                    if len(changes)>5:
                        def details():
                            body = "\n\n".join(k+"\nВ копии    "+value(a)+"\nСейчас    "+value(c)
                                               for k,a,c in changes)
                            self.report("Изменения с локальными путями",body)
                        page.append(button("Все изменения…",details))
        page.append(button("Восстановить в новую папку…",lambda:self.restore_prompt(b),style="suggested-action"))
        page.append(label("Исходный префикс останется на месте. Версия Wine и системные права не изменятся.",
                          "dim-label",True))
        if self.ready:
            page.append(button("Создать резервную копию…",self.backup_prompt))
        def remove():
            self.work("Удаляю выбранную копию…",lambda:remove_backup(b),lambda _:self.read_backups())
        page.append(button("Удалить копию…",lambda:self.dialog("Удалить резервную копию?",
            b.name+"\n"+b.date+" · "+display_path(b.source)+"\n\nАрхив будет удалён безвозвратно. "
            "Исходный и восстановленные префиксы сохранятся.",[("Удалить копию",remove,True)])))

    def restore_prompt(self,b):
        path = Gtk.Entry(text=str(restore_default(b)))
        fields = box(label("Новая папка","heading"),path)
        duplicate = Adw.SwitchRow(title="Добавить копии профилей")
        if b.profiles:
            duplicate.set_subtitle("Только программы внутри этого префикса")
            group = self.group(fields,"")
            group.add(duplicate)
        def restore():
            destination,copy = path.get_text(),duplicate.get_active()
            progress = BackupProgress()
            def completed(dest):
                note = "Восстановлено в "+str(dest)
                if copy:
                    try:
                        count = copy_backup_programs(b,dest)
                        note += f"\nДобавлено профилей · {count} из {len(b.profiles)}"
                    except (OSError,Problem,ValueError) as exc:
                        note += "\nНе удалось скопировать профили · "+str(exc)
                def switch():
                    self.category.set_selected(0)
                    self.select_profile(profile_for(dest,b.kind))
                self.dialog("Префикс восстановлен",note+"\n\nПеред запуском проверь путь к Wine, ссылки и назначения. "
                            "Программы не запускались.",[("Открыть копию",switch,False)]).set_response_label("close","Закрыть")
            self.work("Восстановление…",lambda:restore_backup(b,destination,progress),completed,progress=progress)
        self.dialog("Восстановить копию?",b.name+"  ·  "+byte_size(b.size)+
                    "\n\nНужна новая папка. Сначала проверю SHA-256. Ссылки на внешние файлы и устройства останутся "
                    "общими с исходным префиксом. Запускай только доверенные копии.",
                    [("Восстановить",restore,False)],fields)

    def show_runs(self,key=None):
        if key and key in self.records:
            self.chosen["runs"] = key
        self.search.set_text("")
        self.category.set_selected(8)
        self.populate()
        self.split.set_show_content(bool(key))

    def remember_record(self,record):
        self.records[record.key] = record
        finished = [key for key in self.records if key not in self.sessions]
        for key in finished[:-HISTORY_LIMIT]:
            del self.records[key]
            self.origins.pop(key,None)
            self.trials.pop(key,None)

    def show_launch_result(self,result):
        if isinstance(result,Inspection):
            return self.show_inspection(result)
        if not isinstance(result,Launch):
            return self.note(str(result))
        record = result.record
        self.sessions[record.key] = result
        if getattr(result,"origin",None):
            self.origins[record.key] = result.origin
        self.remember_record(record)
        if not self.run_timer:
            self.run_timer = GLib.timeout_add(450,self.collect_runs)
        if record.mode=="trace":
            self.show_runs(record.key)
        else:
            self.note("Команда передана Wine. Результат появится в журнале запусков.")

    def collect_runs(self):
        if self.dead:
            return False
        if self.modal or self.busy:
            return True
        changed = False
        for key,session in list(self.sessions.items()):
            if not session.done.is_set() and session.record.code is not None:
                # Show the loader result and late errors without waiting for pipe EOF.
                current = self.records.get(key)
                now = session.record
                if not current or (current.code,current.causes,current.late_output,current.dll)!=(
                        now.code,now.causes,now.late_output,now.dll):
                    self.remember_record(now)
                    changed = True
            if session.done.is_set():
                del self.sessions[key]
                record = session.record
                self.remember_record(record)
                changed = True
                if session.save_error:
                    self.note("Не удалось полностью записать журнал. Проверь доступ к личному каталогу.")
                viewing = self.mode=="runs" and self.chosen.get("runs")==key
                if not viewing and (record.mode=="trace" or record.code or record.causes):
                    title = record.name+" · "+record.heading
                    toast = Adw.Toast.new(GLib.markup_escape_text(clean(title)))
                    toast.set_button_label("Открыть")
                    toast.connect("button-clicked",lambda *_,k=key:self.show_runs(k))
                    self.overlay.add_toast(toast)
        if changed and self.mode=="runs":
            self.populate()
        if not self.sessions:
            self.run_timer = 0
            return False
        return True

    def trace_exe(self):
        self.choose("Выбери EXE для диагностики",self.profile.path/"drive_c",False,self.trace_prompt)

    def trace_prompt(self,path,program=None):
        m = self.manager
        exe = resolved(path)
        if not exe.is_file() or exe.suffix.casefold()!=".exe":
            return self.error("Выбери доступный файл с расширением .exe.")
        def read():
            m.check()
            stamp = file_stamp(exe)
            return inspect_exe(m.profile,exe),stamp
        def ready(pair):
            info,stamp = pair
            self.show_inspection(info,exe,program,m,stamp)
        self.work("Проверка EXE…",read,ready)

    def show_inspection(self,info,exe=None,program=None,manager=None,stamp=None):
        text = label(info.text(),wrap=True)
        text.set_selectable(True)
        area = scroll(text)
        area.set_propagate_natural_height(True)
        area.set_min_content_width(270)
        area.set_max_content_height(215 if exe else 300)
        if not exe:
            return self.dialog("Проверка завершена","Проверены настройки профиля. EXE не запускался.",child=area)
        save = Adw.SwitchRow(title="Сохранить журнал")
        save.set_subtitle("До 10 записей на компьютере. Подробный вывод может содержать личные данные.")
        group = Adw.PreferencesGroup()
        group.add(save)
        def run():
            if self.manager is not manager:
                return self.error("Префикс изменился. Повтори проверку.")
            keep = save.get_active()
            if program:
                return self.run_program(program,True,True,keep,stamp)
            def launch():
                manager.check()
                if file_stamp(exe)!=stamp:
                    raise Problem("EXE изменился со времени проверки. Выбери его заново.")
                return start_program(manager.profile,manager.reg.loader,str(exe),trace=True,save=keep)
            self.work("Запуск с диагностикой…",launch,self.show_launch_result)
        caption = "Перед запуском будут проверены назначения профиля." if program else "Запуск без проверок приборов из профиля."
        body = display_path(exe)+"\n"+display_path(manager.prefix)
        actions = [("Библиотеки…",lambda:self.find_components(exe,program=program),None),
                   ("Запустить",run,False)]
        self.dialog("Диагностика запуска",body,actions,box(area,group,label(caption,"dim-label",True),gap=12))

    def open_log(self):
        def read(path):
            def loaded(record):
                self.remember_record(record)
                self.show_runs(record.key)
            self.work("Разбор журнала…",lambda:import_record(Path(path)),loaded)
        self.choose("Открыть текстовый журнал Wine",Path.home(),False,read)

    def run_details(self,page,r):
        in_progress = r.key in self.sessions
        issue = bool(r.causes or r.code)
        icon = "dialog-warning-symbolic" if issue else "system-run-symbolic" if in_progress else "dialog-information-symbolic"
        mark = Gtk.Image.new_from_icon_name(icon)
        mark.set_pixel_size(32)
        mark.add_css_class("warning" if issue else "accent")
        time_text = time.strftime("%d.%m.%Y  ·  %H:%M:%S",time.localtime(r.when))
        origin = "Из файла" if r.mode=="import" else KINDS[r.kind]
        page.append(box(mark,box(label(r.name,"title-2",True),
            label(origin+"  ·  "+time_text,"dim-label",True),gap=2),horizontal=True,gap=14))
        group = self.group(page,"Результат")
        self.info(group,r.heading,r.outcome)
        if in_progress and r.code is not None:
            limit = FOLLOW_SECONDS if r.code==0 else FAILURE_DRAIN_SECONDS
            self.info(group,"Ожидание дополнительного вывода",
                      f"Канал открыт ещё одним процессом. Жду до {limit} с после выхода загрузчика.")
        if r.observation():
            self.info(group,"Границы проверки",r.observation())
        if r.causes:
            missing = r.dll or missing_dll(r.log)
            for key in r.causes[:3]:
                name,advice,_ = CAUSES[key]
                title = ("Сообщение · " if r.code==0 else "Возможная причина · ")+name
                if key=="import" and missing:
                    title = "Библиотека · "+missing
                    advice = library_advice(missing)
                elif name==r.heading:
                    title = "Что проверить"
                self.info(group,title,advice)
        elif in_progress and r.code is None:
            self.info(group,"Ожидание завершения","Можно продолжать работу. Код выхода появится автоматически.")
        elif r.code:
            self.info(group,"Причина не определена","Проверь подробный вывод." if r.log else
                      "Повтори запуск с диагностикой для получения подробного вывода.")
        else:
            self.info(group,"Что проверено","В доступном выводе нет знакомых признаков сбоя. Проверь окно программы и подключение к прибору.")
        libs = loaded_libraries(r.log)
        if libs:
            self.info(group,"Загрузка библиотек","\n".join(libs))
        if r.facts:
            details = Adw.ExpanderRow(title="Проверка EXE и .NET")
            details.add_row(pref("Сведения перед запуском",r.facts))
            group.add(details)
        if in_progress:
            def snapshot():
                if r.key in self.sessions:
                    self.remember_record(self.sessions[r.key].record)
                    self.populate()
            page.append(button("Обновить результат",snapshot))
        if r.log:
            page.append(button("Показать журнал…",lambda:self.trace_view(r.log)))
        if not in_progress:
            if r.key in self.trials:
                trial = self.trials[r.key]
                page.append(label("Пробная копия · "+display_path(trial.prefix),"dim-label",True))
                def keep():
                    def saved(name):
                        self.trials.pop(r.key,None)
                        self.select_profile(profile_for(trial.prefix))
                        self.chosen["programs"] = name
                        self.show_programs()
                        self.note("Сохранён профиль · "+name)
                    self.work("Проверяю копию…",lambda:save_trial(trial),saved)
                page.append(button("Сохранить профиль копии",keep))
            origin = self.origins.get(r.key)
            if origin and origin[:2]==(self.profile,self.loader):
                page.append(button("Найти библиотеки…",lambda:self.find_components(origin[2],r)))
            page.append(button("Сводка для отправки…",lambda:self.report("Сводка запуска",r.summary()),
                               style="suggested-action"))
            saved = (self.traces/(r.key+".json")).is_file()
            if saved:
                page.append(label("Подробный журнал сохранён только на этом компьютере.","dim-label",True))
            elif r.mode!="normal":
                page.append(label("В памяти хранятся 10 последних результатов до закрытия диспетчера.","dim-label",True))
            def forget():
                file = self.traces/(r.key+".json")
                if file in trace_files(self.traces):
                    file.unlink(missing_ok=True)
                self.records.pop(r.key,None)
                self.origins.pop(r.key,None)
                self.trials.pop(r.key,None)
                self.populate()
            note = "Локальная копия журнала будет удалена." if saved else "Исходные файлы останутся на месте."
            page.append(button("Удалить запись…",lambda:self.dialog("Удалить запись?",note,[("Удалить",forget,True)])))

    def trace_view(self,raw):
        text = Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
        text.get_buffer().set_text(clean(raw))
        area = scroll(text)
        area.set_min_content_width(280)
        area.set_min_content_height(290)
        self.dialog("Подробный журнал","Проверь личные данные перед копированием. У длинного вывода оставлены начало и конец.",
                    child=area)


    def show_programs(self):
        self.search.set_text("")
        self.category.set_selected(6)
        self.split.set_show_content(False)

    def add_program(self):
        if not self.ready or self.program_error:
            return self.error(self.program_error or self.warning or "Выбери рабочий префикс.")
        self.choose("Выбери установленную программу",self.profile.path/"drive_c",False,self.program_form)

    def program_form(self,path,old=None):
        exe = resolved(path)
        if not exe.is_file() or exe.suffix.lower()!=".exe":
            return self.error("Выбери установленный файл с расширением .exe.")
        if any(exe.is_relative_to(root) for root in ("/media","/run/media","/mnt")):
            return self.error("Для профиля выбери установленный EXE на компьютере. Подключи съёмный том как диск.")
        name = Gtk.Entry(text=old.name if old else exe.stem,placeholder_text="Имя профиля",max_length=100)
        fields = box(label("Название","heading"),name,label(display_path(exe),"dim-label",True))
        fields.append(label("Проверять перед запуском","heading"))
        group = Adw.PreferencesGroup()
        rows = {}
        write_checks = {}
        api_checks = {}
        previous_rules = old.bindings if old else {}
        for slot in sorted(set(previous_rules) | set(self.assignments),key=natural):
            a = self.assignments.get(slot)
            saved = previous_rules.get(slot)
            if saved:
                saved = {k:v for k,v in saved.items() if k not in ("access","api")}
            live = a.item["rule"] if a and a.item and a.active else None
            if live:
                live = {k:v for k,v in live.items() if k not in ("access","api")}
            if not saved and not live:
                continue
            if saved and live and saved!=live:
                row = combo(slot,["Сохранить","Заменить","Не проверять"])
                row.set_use_markup(False)
                row.set_subtitle(clean("Сохранено · "+rule_name(saved)+"\nСейчас · "+rule_name(live)))
                rows[slot] = lambda r=row,s=saved,v=live:(s,v,None)[r.get_selected()]
            else:
                row = Adw.SwitchRow(title=slot)
                row.set_use_markup(False)
                desc = a.title if live else "Сохранённое требование"
                row.set_subtitle(clean(desc+" · "+rule_name(saved or live)))
                row.set_active(bool(saved))
                rows[slot] = lambda r=row,v=saved or live:v if r.get_active() else None
            group.add(row)
            def option(title,note,on,choice=rows[slot]):
                switch = Adw.SwitchRow(title=title)
                switch.set_subtitle(note)
                switch.set_active(on)
                def enable(*_):
                    switch.set_sensitive(bool(choice()))
                row.connect("notify::active" if isinstance(row,Adw.SwitchRow) else "notify::selected",enable)
                enable()
                group.add(switch)
                return switch
            if slot.endswith(":"):
                write_checks[slot] = option("Нужна запись на "+slot,"Проверить права без создания файлов",
                                            previous_rules.get(slot,{}).get("access")=="rw")
                title = slot+" должен быть съёмным"
            elif slot.startswith("HID "):
                title = "Windows должна видеть модель "+slot
            else:
                title = "Windows должна видеть "+slot
            api_checks[slot] = option(title,"Запускать wine-probe при проверке профиля",
                                      bool(previous_rules.get(slot,{}).get("api")))
        if rows:
            area = scroll(group)
            area.set_min_content_height(min(245,(2*len(rows)+len(write_checks))*78))
            fields.append(area)
        else:
            fields.append(label("Подтверждённых назначений пока нет.","dim-label",True))
        fields.append(label("Без выбранных назначений проверяется только запуск программы. Устройства и права не меняются.","dim-label",True))
        def save():
            title = name.get_text().strip()
            previous = old.name if old else None
            if not title or (title!=previous and title in self.programs):
                raise Problem("Задай уникальное имя профиля.")
            pr = self.profile
            rules = {s:rule for s,choice in rows.items() if (rule:=choice())}
            for slot,switch in write_checks.items():
                if switch.get_active() and slot in rules:
                    rules[slot] = dict(rules[slot],access="rw")
            for slot,switch in api_checks.items():
                if switch.get_active() and slot in rules:
                    rules[slot] = dict(rules[slot],api="removable" if slot.endswith(":") else "present")
            program = SavedProgram(title,str(pr.path),pr.kind,pr.runner,
                                   (old.loader if old else self.loader) if pr.kind=="wine" else "",str(exe),rules,
                                   old.locale if old and pr.kind=="wine" else "",old.graphics if old and pr.kind=="wine" else "")
            def persist():
                data = dict(self.programs)
                if old:
                    data.pop(old.name)
                data[title] = program
                save_programs(self.programs,data)
                self.chosen["programs"] = title
                self.show_programs()
                self.refresh(after=lambda:self.split.set_show_content(True))
            if old and old.bindings!=rules:
                before = "\n".join(s+" · "+rule_name(r) for s,r in old.bindings.items()) or "нет"
                after = "\n".join(s+" · "+rule_name(r) for s,r in rules.items()) or "нет"
                self.dialog("Изменить проверки профиля?",f"Было · {before}\nСтанет · {after}\nПроверь выбранные приборы.",
                            [("Сохранить",persist,False)])
            else:
                persist()
        self.dialog("Профиль программы",display_path(self.profile.path),
                    [("Сохранить",save,False)],fields)

    def program_details(self,page,p):
        page.append(label(p.name,"title-2",True))
        group = self.group(page,"Запуск")
        self.info(group,KINDS[p.kind],display_path(p.prefix))
        self.info(group,"Программа",display_path(p.exe),True)
        self.info(group,"Раннер",p.runner or p.loader or "Системный Wine")
        if p.locale or p.graphics:
            mode = {"":"Как в префиксе","builtin":"Встроенный Wine","native":"DXVK при наличии"}
            self.info(group,"Язык и Direct3D",(p.locale or "Как в системе")+" · "+mode[p.graphics])
        current = p.prefix==str(self.profile.path) and p.kind==self.profile.kind
        if not current:
            def switch():
                pr = profile_for(p.prefix,p.kind)
                if not prefix_ok(pr.path):
                    return self.error("Префикс профиля недоступен.")
                self.select_profile(pr)
                self.chosen["programs"] = p.name
            page.append(button("Перейти к префиксу",switch,style="suggested-action"))
        else:
            if p.bindings:
                checks = self.group(page,"Ожидаемые назначения")
                for slot,rule in p.bindings.items():
                    a = self.assignments.get(slot)
                    issue = program_difference(slot,rule,a,self.devices)
                    desc = rule_name(rule)
                    if issue and a and a.item and a.item.get("rule"):
                        desc += "\nСейчас · "+rule_name(a.item["rule"])
                    if issue:
                        desc += "\n"+issue
                    row = pref(slot+" · "+("Проверь" if issue else "Прибор найден"),desc)
                    if a:
                        row.add_suffix(button("Открыть назначение",lambda s=slot:self.show_slot(s),
                                              "go-next-symbolic"))
                    checks.add(row)
            else:
                page.append(label("В профиле нет обязательных приборов.","dim-label",True))
            page.append(label("Проверка не меняет назначения и права. Любая смена порта в этом префиксе касается всех его программ.","dim-label",True))
            page.append(button("Проверить и запустить",lambda:self.run_program(p,True),style="suggested-action"))
            page.append(button("Запустить с диагностикой…",lambda:self.trace_prompt(p.exe,p)))
            page.append(button("Только проверить",lambda:self.run_program(p,False)))
            page.append(button("Найти библиотеки…",lambda:self.find_components(p.exe,program=p)))
            if p.kind=="wine":
                page.append(button("Параметры запуска…",lambda:self.profile_options(p)))
            page.append(button("Создать ярлык GNOME…",lambda:self.dialog("Создать ярлык?",p.name+
                "\nЯрлык запускает профиль с проверкой назначений. После изменения профиля создай ярлык заново.",
                [("Создать",lambda:self.report("Ярлык сохранён",str(profile_shortcut(p))),False)])))
            page.append(button("Изменить профиль…",lambda:self.program_form(p.exe,p)))
            page.append(button("Выбрать другой EXE…",lambda:self.choose("Выбери EXE",self.profile.path/"drive_c",
                                        False,lambda path:self.program_form(path,p))))
        def remove():
            programs = dict(self.programs)
            programs.pop(p.name)
            save_programs(self.programs,programs)
            self.refresh()
        page.append(button("Удалить профиль…",lambda:self.dialog("Удалить профиль «"+p.name+"»?",
                          "Назначения, EXE и префикс сохранятся.",[("Удалить",remove,True)])))

    def run_program(self,program,launch,trace=False,save=False,expected=None,skip_offer=False):
        m = self.program_manager(program)
        self.registry.clear()
        self.populate()
        def verify():
            if load_programs().get(program.name)!=program:
                raise Problem("Профиль уже изменился. Обнови список.")
            with m.lock():
                if expected and file_stamp(program.exe)!=expected:
                    raise Problem("EXE изменился со времени проверки. Обнови профиль.")
                plan = None
                if not skip_offer and not trace and self.program_matches(m,program):
                    plan = optional_dependencies(m,program.exe)
                if launch and plan and any(n.offer for n in plan.needs):
                    return plan,None
                result,values = check_program(m,program,launch,trace=trace,save=save)
                if not launch and plan and plan.needs:
                    details = tuple(n.title+" · "+n.state for n in plan.needs)
                    result = replace(result,details=result.details+details)
                return result,values
        def done(pair):
            result,values = pair
            if isinstance(result,DependencyPlan):
                return self.component_dialog(m,result,program,
                    lambda:self.run_program(program,True,expected=result.stamp,skip_offer=True))
            self.refresh(values=values,after=lambda:self.show_launch_result(result))
        self.work("Проверка профиля…",verify,done)

    def show_slot(self,slot):
        self.search.set_text("")
        self.chosen["links"] = slot
        self.category.set_selected(5)
        self.populate()
        self.split.set_show_content(True)

    def link_details(self,page,a):
        slot,h = a.slot,a.item
        page.append(label(slot,"title-2",True))
        group = self.group(page,"Назначение Wine")
        self.info(group,"Состояние",STATES[a.state])
        if h:
            self.info(group,"Сохранено · "+h["label"],h["target"],True)
        if not slot.startswith("HID "):
            self.info(group,"Ссылка dosdevices",a.link or "Отсутствует",True)
        else:
            page.append(label("Параметр HidRaw общий для всех интерфейсов с этим VID:PID в префиксе.","dim-label",True))
        if not slot.endswith(":"):
            self.info(group,"Реестр Wine",a.wine_status)
        self.info(group,"Префикс",str(self.profile.path))
        if h and h.get("rule"):
            rule=h["rule"]
            self.info(group,"Ожидался прибор"," · ".join(filter(None,(
                rule["vidpid"],rule["serial"],rule["uuid"],
                "интерфейс "+rule["interface"] if rule["interface"] else ""))))
        for d in a.related:
            self.info(group,"Обнаружено · "+d.title," · ".join(filter(None,(
                d.path,d.vidpid,d.serial,d.volume_uuid,
                "интерфейс "+d.interface if d.interface else ""))))
        if h and h.get("moving_to"):
            self.info(group,"Незавершённый перенос",h["moving_to"])
        elif h:
            self.info(group,"При снятии",restore_note(slot,h))
        if a.state in ("conflict","registry"):
            page.append(label("Сравни журнал, ссылку и реестр. Закрой приложения и проверь настройки в winecfg или regedit. Внешние изменения защищены от перезаписи.","warning",True))
        if a.state in ("changed","unverified","moved","ambiguous","legacy","unmounted"):
            page.append(label("Перед запуском проверь путь. Открытая отдельно программа может использовать старое назначение.","warning",True))
        if self.ready and not slot.endswith(":"):
            page.append(button("Сверить с реестром Wine",lambda:self.verify_slot(slot)))
        if not h:
            page.append(label("Создано вне диспетчера. Данных для отката нет.","dim-label",True))
            return
        if a.state in ("legacy","unverified") and len(a.related)==1:
            d = a.related[0]
            if not (slot.endswith(":") and not d.mounted) or (a.state=="legacy" and d.path in self.folders):
                page.append(button("Подтвердить прибор…",lambda:self.confirm_device(a,d)))
        if a.state in ("active","moved") and a.matched and not slot.startswith("HID "):
            d = a.matched
            if any(path!=h["target"] for path in d.paths):
                page.append(button("Изменить путь…",lambda:self.change_target(a,d)))
        action = "Отменить перенос" if h.get("moving_to") else "Снять назначение"
        page.append(button(action,lambda:self.unbind(slot,h),style="destructive-action"))

    def confirm_device(self,a,d):
        m = self.manager
        def confirm():
            self.work("Подтверждение…",lambda:m.identify(a.slot,a.item,d),
                      lambda _:self.complete("Прибор сохранён. Параметры Wine не изменялись."))
        self.dialog("Запомнить прибор для "+a.slot+"?",
                    "\n".join(filter(None,(d.title,d.path,d.vidpid,d.serial,d.volume_uuid,
                    "Сверь подключённый экземпляр. У старой записи нет подтверждения личности прибора."))),
                    [("Запомнить",confirm,False)])

    def change_target(self,a,d):
        m = self.manager
        paths = [p for p in d.paths if p!=a.item["target"]]
        def move(target):
            self.work("Изменение пути…",lambda:m.move(a.slot,a.item,d,target),
                      lambda _:self.complete("Путь изменён. Перезапусти приложение Wine."))
        def preview(target):
            details = [a.slot+" · "+d.title,"Было   "+a.item["target"],"Станет   "+target,
                       "Префикс   "+str(m.prefix),"Закрой приложения этого префикса."]
            if "/by-path/" in target:
                details.append("Привязка будет следовать за разъёмом и моделью.")
            self.dialog("Подтвердить изменение?", "\n".join(details),
                        [("Изменить",lambda:move(target),False)])
        if len(paths)==1:
            return preview(paths[0])
        options = combo("Новый путь",paths)
        self.dialog("Выбери путь для "+a.slot,actions=[
            ("Далее",lambda:preview(paths[options.get_selected()]),False)],child=options)

    def verify_slot(self,slot):
        m = self.manager
        hid = slot.startswith("HID ")
        known = tuple(self.assignments)
        self.registry.clear()
        self.populate()
        self.work("Проверка реестра…",lambda:m.reg.snapshot(known,[slot] if hid else [],not hid),
                  lambda values:self.refresh(values=values,after=lambda:self.note("Данные Wine обновлены")))

    def rights_dialog(self,d):
        try:
            st = os.stat(d.path)
            try:
                owner = grp.getgrgid(st.st_gid).gr_name
            except KeyError:
                owner = str(st.st_gid)
            rule,saved = permission_status(d)
        except OSError as exc:
            self.error(exc)
            return
        msg = (f"{d.path}   ·   {owner}   ·   {stat.filemode(st.st_mode)}\n"
               "Права Linux действуют на другие программы пользователя. Для Flatpak есть отдельная проверка.")
        if d.kind in ("hid","usb"):
            msg += "\nРазрешай доступ только к известным приборам. HID может передавать нажатия клавиш."
        choices = []
        def change(action):
            self.work("Подтверждение polkit…",lambda:permissions(d,action),self.complete)
        if saved:
            choices.append(("Отменить временный доступ",lambda:change("undo"),True))
        elif d.rights!="rw":
            choices.append(("Разрешить до отключения",lambda:change("once"),False))
        if rule is not None:
            scope = "номер "+d.serial if d.serial else "все экземпляры данной модели"
            msg += f"\n\nПравило udev для {d.kind.upper()} {d.vidpid}, {scope}. Доступ получает активный локальный пользователь."
            if rule.is_file():
                choices.append(("Удалить правило udev",lambda:change("forget"),True))
            else:
                choices.append(("Разрешать при подключении",lambda:change("remember"),None))
        elif not choices:
            msg += "\nПостоянное правило для этого интерфейса недоступно."
        self.dialog("Права Linux",msg,choices)

    def probe(self,d):
        pr = self.profile
        def display(result):
            info = "\n".join(f"{p}   ·   {RIGHTS[v]}" for p,v in zip(d.paths,result))
            self.probes[d.key] = RIGHTS[result[-1]]
            self.populate()
            self.report("Проверка внутри Flatpak",info+"\n\nДля назначения проверяется выбранный путь. "
                        "Разрешения на весь домашний каталог и все устройства не запрашиваются.")
        self.work("Проверка Flatpak…",lambda:sandbox_status(pr,d.paths),display)

    def folder_access(self,d):
        try:
            hint = folder_hint(d.path)
        except (Problem,OSError) as exc:
            return self.error(exc)
        self.dialog("Команда для терминала",hint+"\n\nКоманда даёт всем бутылкам этого Flatpak "
                    "постоянный доступ на чтение к выбранной папке и её вложенным каталогам. "
                    "Выполняй только после проверки пути. Перезапусти Bottles. Удалить разрешение можно в Flatseal.",
                    [("Копировать команду",lambda:self.copy(hint),None)])

    def bind(self,d,slot,path):
        m = self.manager
        def approve(plan):
            msg = f"{slot}  →  {path}\nПрефикс   {m.prefix}"
            if d.kind=="hid":
                msg += "\nУ всех экземпляров и интерфейсов с этим VID:PID будет одна настройка WineBus."
            if plan["rule"].get("session"):
                msg += "\nНет устойчивого идентификатора. После переподключения или перезапуска потребуется подтверждение."
            if plan["rule"]["mode"]=="socket":
                msg += "\nПривязка следует за разъёмом и моделью. Другой такой же адаптер тоже подойдёт."
            if plan["link"] or plan["before"] is not None:
                msg += "\n\nПри отмене\n"+restore_note(slot,plan)
            msg += "\n\nЗакрой приложения выбранного префикса перед изменением."
            def apply():
                self.work("Сохранение…",lambda:m.apply(d,slot,plan),
                          lambda _:self.complete(slot+" сохранён. Перезапусти приложения."))
            self.dialog("Применить назначение?",msg,[("Применить",apply,False)])
        self.work("Проверяю назначение…",lambda:m.plan(d,slot,path),approve)

    def unbind(self,slot,item):
        m = self.manager
        def undo():
            self.work("Откат…",lambda:m.undo(slot,item),
                      lambda _:self.complete("Прежние настройки восстановлены"))
        moving = item.get("moving_to")
        title = "Отменить перенос "+slot+"?" if moving else "Снять "+slot+"?"
        body = "Вернётся прежний путь "+item["target"] if moving else restore_note(slot,item)
        self.dialog(title,body+"\n\nПрефикс   "+str(m.prefix),[("Восстановить" if moving else "Снять",undo,True)])

    def windows_probe(self,d,queries):
        m = self.manager
        def display(result):
            def preview():
                if m is not self.manager or d not in self.devices or device_queries(d,self.assignments)!=queries:
                    return self.note("Устройство или назначение изменилось. Повтори проверку.")
                self.probe_report(m.profile,d,*result)
            self.refresh(after=preview)
        def run():
            if m is not self.manager:
                return self.error("Выбран другой префикс. Повтори проверку.")
            self.work("Проверка Windows API…",lambda:probe_device(m,d,queries),display)
        self.dialog("Что видит Windows?",m.profile.title+"\n"+", ".join(queries)+
                    "\n\nЗапустить комплектный wine-probe.exe в этом префиксе? "
                    "Он проверит имена и типы устройств без открытия порта, чтения HID и записи на прибор.",
                    [("Проверить",run,False)])

    def probe_report(self,profile,d,arch,rows,flat):
        title = KINDS[profile.kind]+" · "+arch
        page = box(gap=12)
        group = self.group(page,"Доступ")
        lines = ["Wine Devices "+VERSION,title,TYPES[d.kind]]
        def show(group,name,text):
            self.info(group,name,text)
            lines.append(name+" · "+text)
        show(group,"Linux",RIGHTS[d.rights])
        if flat is not None:
            for row,state in zip(rows,flat):
                show(group,"В Flatpak · "+row.target,RIGHTS[state])
        group = self.group(page,"Windows API")
        for row in rows:
            heading = row.target+" · "+row.description()
            show(group,heading,row.advice())
        note = "Проверка показывает видимость устройства. Связь с прибором не проверялась."
        page.append(label(note,"dim-label",True))
        lines.append(note)
        area = scroll(page)
        area.set_min_content_width(300)
        area.set_propagate_natural_height(True)
        area.set_max_content_height(380)
        dialog = self.dialog("Что видит Windows",title,
                             [("Копировать",lambda:self.copy("\n".join(lines)),None)],child=area)
        dialog.set_response_label("close","Закрыть")

    def diagnose(self,d):
        m = self.manager
        devices,history,links = self.devices,self.history,self.links
        self.registry.clear()
        self.populate()
        def read():
            hid = ["HID "+d.vidpid] if d.kind=="hid" and d.vidpid else []
            values = m.reg.snapshot(set(history)|set(links),hid,d.kind in ("com","lpt"))
            states = resolve_assignments(devices,history,links,values)
            names = [s for s,a in states.items() if d in a.related]
            report = m.reg.diagnose(d,names,values)
            flat = None
            if m.profile.kind=="flatpak":
                flat = sandbox_status(m.profile,d.paths)
                report += "\n\nFlatpak\n"+"\n".join(p+"   ·   "+RIGHTS[r] for p,r in zip(d.paths,flat))
            return values,report,flat
        def done(data):
            values,report,flat = data
            def preview():
                if d not in self.devices:
                    return self.note("Устройство изменилось. Повтори проверку.")
                summary = safe_report(m.profile,d,self.assignments,flat)
                self.dialog("Отчёт без личных данных",summary,
                    [("Копировать",lambda:self.copy(summary),False),
                     ("Подробно…",lambda:self.report("Данные с путями и идентификаторами",report),None)])
            self.refresh(values=values,after=preview)
        self.work("Проверяю Wine…",read,done)

    def complete(self,text):
        self.refresh()
        self.note(text)

    def pick_folder(self):
        def picked(path):
            d = folder_device(path)
            if self.profile.kind=="flatpak" and Path.home().resolve().is_relative_to(Path(d.path)):
                raise Problem("Выбери папку конкретного проекта или диска.")
            self.folders[d.path] = d
            self.chosen["drive"] = d.key
            self.search.set_text("")
            self.category.set_selected(4)
            self.refresh()
            self.split.set_show_content(True)
        self.choose("Папка для диска",Path.home(),True,picked)

    def exe(self):
        def picked(path):
            kind = installer_kind(path)
            if kind=="msi":
                return self.install_prompt(path)
            if kind=="setup" and self.profile.kind=="wine":
                return self.dialog("Похоже на установщик",display_path(path)+
                    "\nМожно сохранить копию и посмотреть изменения префикса.",
                    [("Обычный запуск",lambda:self.launch(path),None),
                     ("Отследить установку",lambda:self.install_prompt(path),False)])
            self.launch(path)
        self.choose("Выбери EXE или MSI",self.profile.path/"drive_c",False,picked)

    def launch(self,program):
        m,loader = self.manager,self.loader
        if not os.path.isabs(program):
            # Built-in Wine tools such as regedit.exe have no local EXE to scan.
            return self.work("Запуск…",lambda:start_program(m.profile,loader,program),self.show_launch_result)
        def start(expected=None):
            with m.lock():
                if expected is not None:
                    if resolved(program)!=expected.path or file_stamp(program)!=expected.stamp:
                        raise Problem("EXE изменился со времени проверки. Выбери его заново.")
                else:
                    plan = optional_dependencies(m,program)
                    if plan and any(n.offer for n in plan.needs):
                        return plan
                return start_program(m.profile,loader,program)
        def ready(result):
            if not isinstance(result,DependencyPlan):
                return self.show_launch_result(result)
            def proceed():
                if self.manager is not m or self.loader!=loader:
                    raise Problem("Префикс или загрузчик изменился. Выбери EXE заново.")
                self.work("Запуск…",lambda:start(result),self.show_launch_result)
            self.component_dialog(m,result,proceed=proceed)
        self.work("Проверка EXE…",start,ready)

    def standard(self):
        path = Path.home()/".wine"
        if prefix_ok(path):
            return self.select_profile(profile_for(path))
        def create():
            self.work("Инициализация Wine…",lambda:prepare_standard(self.loader),self.select_profile)
        self.dialog("Создать обычный префикс?",f"Wine создаст файлы в {path}.",
                    [("Создать",create,False)])

    def loader_dialog(self):
        self.choose("Исполняемый файл Wine","/usr/bin",False,self.set_loader)

    def set_loader(self,loader):
        actual = get_loader(loader)
        self.loader = loader
        self.manager.reg.loader = loader
        self.registry.clear()
        self.populate()
        self.persist()
        self.note("Для обычных префиксов выбран "+actual)

    def help(self):
        self.report("Справка · "+VERSION,
            "Ctrl+T — инструменты Wine, справочник, маршрут, размеры интерфейса и сборки.\n\n"
            "Ctrl+I — отследить установку. Ctrl+Shift+I — последний отчёт. Ctrl+K — сокеты префикса.\n\n"
            "Ctrl+R — резервные копии. Закрой программы Wine перед созданием копии. Восстановление создаёт отдельную папку.\n\n"
            "Ctrl+L — поиск библиотек EXE. Для обычного Wine после подтверждения создаётся копия и запускается Winetricks.\n\n"
            "В карточке «Что видит Windows…» проверяет порт, тип диска или модель HID через Windows API. "
            "Ctrl+D — диагностика EXE. Ctrl+J — журнал запусков. В профиле кнопка «Запустить с диагностикой…» также проверит приборы. "
            "Полный журнал может содержать пути, имена и адреса. Перед отправкой используй сводку.\n\n"
            "Выбери префикс или бутылку над строкой поиска. Для нестандартного каталога используй «Обзор». "
            "Проверь имя и полный путь. Используй только доверенные префиксы и раннеры.\n\n"
            "Права Linux и разрешения Flatpak проверяются отдельно. Не давай доступ ко всему домашнему каталогу. "
            "Подключи диск через «Файлы». Внутри Flatpak может быть виден прямой путь порта, но не имя by-id.\n\n"
            "Для снятия привязок открой «Назначения». Храни .wine-devices-v1.json внутри префикса. "
            "Перезапускай программы Wine после изменения параметров. На USB могут потребоваться драйверы производителя.\n\n"
            "Для бутылок используется их раннер без внешних скриптов и параметров запуска Bottles. "
            "Проверяй итоговый запуск также из самой Bottles.\n\nWine   "+(self.loader or "системный"))


def run_tests(smoke=False):
    import unittest
    from unittest.mock import patch
    from types import SimpleNamespace
    module = sys.modules[__name__]

    class Checks(unittest.TestCase):
        def setUp(self):
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            self.root = Path(tmp.name)
            env = patch.dict(os.environ, HOME=tmp.name, XDG_DATA_HOME=str(self.root/"Данные"),
                             XDG_CONFIG_HOME=str(self.root/"cfg"), WINEPREFIX="")
            env.start()
            self.addCleanup(env.stop)
            self.prefix = self.make(self.root/".wine")
            self.manager = Manager(self.prefix)
            disk = self.root/"Флешка 1"
            disk.mkdir()
            self.disk = folder_device(disk)
            self.flat = next(b for k,b in bottle_roots() if k=="flatpak")

        def make(self,p):
            (p/"drive_c").mkdir(parents=True)
            (p/"dosdevices").mkdir()
            (p/"system.reg").touch()
            return p

        def bottle(self,base=None):
            base = base or self.flat
            p = self.make(base/"bottles"/"Test 1")
            (p/"bottle.yml").write_text("Name: 'Связь'\nRunner: soda-11\n")
            return profile_for(p)

        def test_paths(self):
            fp = self.bottle()
            another = self.bottle(self.root/"Данные/bottles")
            items = profiles()
            self.assertEqual(len(items),3)
            self.assertEqual({x.kind for x in items},{"native","wine","flatpak"})
            self.assertEqual(fp.name,another.name)
            self.assertEqual(fp.runner,"soda-11")
            self.assertIn(fp,items)
            self.assertEqual(profiles(str(fp.path))[0],fp)
            with self.assertRaises(Problem):
                profile_for(fp.path,"native")

        def test_custom(self):
            pr = self.bottle(self.root/"Внешний")
            self.assertEqual(pr.kind,"unknown")
            with self.assertRaises(Problem):
                Manager(pr.path).check()
            profile_for(pr.path,"flatpak").check()

        def test_runner(self):
            fp = self.bottle()
            with self.assertRaises(Problem):
                invocation(fp,"/bin/true","reg.exe")
            exe = self.flat/"runners/soda-11/bin/wine"
            exe.parent.mkdir(parents=True)
            exe.touch(mode=0o700)
            with patch.object(module,"sandbox_status",return_value=["read"]),patch.object(shutil,"which",return_value="/bin/flatpak"):
                cmd = invocation(fp,"/bin/false","reg.exe","query",PORTS)
            self.assertIn("--command="+str(exe),cmd)
            self.assertIn("--env=WINEPREFIX="+str(fp.path),cmd)
            self.assertEqual(cmd[-4:],[FLAT_ID,"reg.exe","query",PORTS])
            self.assertNotIn("/bin/false",cmd)
            for bad in ("..", "../outside", "/bin/sh", "soda/../bin"):
                with self.assertRaises(Problem):
                    runner_path(replace(fp,runner=bad))

        def test_wine(self):
            p = profile_for(self.prefix)
            self.assertEqual(invocation(p,"/bin/true","winecfg.exe"),["/bin/true","winecfg.exe"])
            self.assertEqual(self.manager.reg.env()["WINEPREFIX"],str(self.prefix))

        def test_probe(self):
            fp = self.bottle()
            run = sp.run
            def invoke(cmd, **kwargs):
                prefix = cmd.index(FLAT_ID)
                self.assertIn("--command=python3",cmd)
                self.assertFalse(any(x.startswith(("--device","--filesystem")) for x in cmd))
                return run([sys.executable,*cmd[prefix+1:]],**kwargs)
            with patch.object(module,"flatpak_cmd",return_value=["flatpak","run","--command=python3",FLAT_ID]), \
                 patch.object(module,"sp",SimpleNamespace(run=invoke,DEVNULL=sp.DEVNULL,TimeoutExpired=sp.TimeoutExpired)):
                result = sandbox_status(fp,[self.disk.path,"/missing-wine-devices-test-444"])
            self.assertEqual(result,["rw","missing"])

        def test_sandbox_blocks(self):
            fp = self.bottle()
            m = Manager(fp.path)
            with patch.object(module,"sandbox_status",return_value=["missing"]):
                with self.assertRaises(Problem):
                    m.plan(self.disk,"D:",self.disk.path)
            self.assertFalse(m.state.exists())
            with patch.object(module,"sandbox_status",return_value=["read"]):
                plan = m.plan(self.disk,"D:",self.disk.path)
            with patch.object(module,"sandbox_status",return_value=["none"]):
                with self.assertRaises(Problem):
                    m.apply(self.disk,"D:",plan)
            self.assertFalse(m.state.exists())

        def test_folder_scope(self):
            import shlex
            command = shlex.split(folder_hint(self.disk.path))
            self.assertEqual(command,["flatpak","override","--user","--filesystem="+self.disk.path+":ro",FLAT_ID])
            for path in (self.root,self.root.parent,"/","/dev"):
                with self.assertRaises(Problem):
                    folder_hint(path)

        def test_restore_disk(self):
            m = self.manager
            m.apply(self.disk,"D:",m.plan(self.disk,"D:",self.disk.path))
            self.assertEqual(existing_links(m.prefix)["D:"],self.disk.path)
            self.assertNotIn("D:",available_slots(self.disk,m,m.history(),existing_links(m.prefix)))
            m.undo("D:",m.history()["D:"])
            self.assertEqual(m.history(),{})
            self.assertFalse(os.path.lexists(m.dos/"d:"))

        def test_protected(self):
            for slot in ("A:","C:","Z:","COM0","LPT256","HID ../x"):
                with self.assertRaises(Problem):
                    port_type(slot)
            m = self.manager
            (m.dos/"d::").symlink_to("/dev/null")
            (m.dos/"e:").write_text("untouched")
            for slot in ("D:","E:"):
                with self.assertRaises(Problem):
                    m.plan(self.disk,slot,self.disk.path)
            self.assertEqual((m.dos/"e:").read_text(),"untouched")

        def test_external_change(self):
            m = self.manager
            plan = m.plan(self.disk,"D:",self.disk.path)
            m.apply(self.disk,"D:",plan)
            f = m.dos/"d:"
            f.unlink()
            f.symlink_to(self.root)
            with self.assertRaises(Problem):
                m.undo("D:",m.history()["D:"])
            self.assertEqual(os.readlink(f),str(self.root))
            self.assertIn("D:",m.history())

        def test_ports_and_hid(self):
            m = self.manager
            for kind,slot in (("com","COM7"),("lpt","LPT2"),("hid","HID 1234:ABCD")):
                d = Device(kind,"Тест","/dev/null","1234:ABCD").checked()
                old = "0" if kind=="hid" else "/dev/old"
                reg = {slot:old}
                with patch.object(m.reg,"read",side_effect=reg.get), \
                     patch.object(m.reg,"write",side_effect=reg.__setitem__), \
                     patch.object(m.reg,"query",return_value=""):
                    m.apply(d,slot,m.plan(d,slot,d.path))
                    self.assertEqual(reg[slot],"1" if kind=="hid" else d.path)
                    m.undo(slot,m.history()[slot])
                    self.assertEqual(reg[slot],old)

        def test_partial(self):
            m = self.manager
            d = Device("com","Тест","/dev/null").checked()
            reg = {"COM2":"/dev/old"}
            with patch.object(m.reg,"read",side_effect=reg.get), \
                 patch.object(m.reg,"write",side_effect=reg.__setitem__):
                plan = m.plan(d,"COM2",d.path)
                original = m.set_link
                def fail(slot,before,after):
                    if after==d.path:
                        raise OSError("test")
                    original(slot,before,after)
                with patch.object(m,"set_link",side_effect=fail):
                    with self.assertRaises(OSError):
                        m.apply(d,"COM2",plan)
            self.assertEqual(reg["COM2"],"/dev/old")
            self.assertEqual(m.history(),{})

        def test_permission_helpers(self):
            self.assertFalse(may_grant(Device("hid","id","/dev/null").checked()))
            with self.assertRaises(ValueError):
                perm["rule_for"]("hid","1234:abcd",'bad"serial')
            self.assertIn('TAG+="uaccess"',perm["rule_for"]("hid","1234:abcd","A1")[1])

        def test_install_and_entry(self):
            import shlex
            desktop = install()
            lines = desktop.read_text().splitlines()
            command = shlex.split(next(s[5:] for s in lines if s.startswith("Exec=")))
            self.assertEqual(command[0],"/usr/bin/python3")
            self.assertTrue(Path(command[1]).is_relative_to(self.root))
            if Path(__file__).name==APP or probe_folder().is_dir():
                for arch,(name,_) in PROBE_FILES.items():
                    self.assertEqual((Path(command[1]).parent/"probe"/name).read_bytes(),probe_bytes(arch))
            metadata = sp.check_output([*command,"--prefixes"],timeout=20)
            self.assertEqual(json.loads(metadata)[0]["path"],str(self.prefix))
            self.assertIsInstance(json.loads(sp.check_output([*command,"--list"],timeout=20)),list)
            if smoke:
                if not os.getuid():
                    self.fail("Графическую проверку запускай без sudo.")
                env = dict(os.environ, WINEPREFIX=str(self.prefix))
                r = sp.run([*command, "--smoke-test"],env=env,stdout=sp.PIPE,
                           stderr=sp.STDOUT,text=True,timeout=40)
                self.assertEqual(r.returncode,0,r.stdout)
                self.assertIn("GTK OK",r.stdout)
                print(r.stdout.strip())
            if shutil.which("desktop-file-validate"):
                sp.run(["desktop-file-validate",str(desktop)],check=True)

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Checks)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


def run_ui(opts):
    global Adw, Gio, GLib, Gtk, Pango
    try:
        import gi
        gi.require_version("Gtk","4.0")
        gi.require_version("Adw","1")
        from gi.repository import Adw, Gio, GLib, Gtk, Pango
    except (ImportError,ValueError) as exc:
        raise Problem(f"Не удалось загрузить GTK 4 и libadwaita. {exc}\n{FEDORA}") from exc
    if not hasattr(Adw,"AlertDialog") or not hasattr(Gtk,"FileDialog"):
        raise Problem("Нужны GTK 4.10 и libadwaita 1.5 или новее.")
    if not Gtk.init_check():
        raise Problem("Не удалось открыть дисплей. Запускай из графического сеанса пользователя.")
    GLib.set_application_name(TITLE)
    GLib.set_prgname(APP_ID)
    app = Adw.Application(application_id=APP_ID,flags=Gio.ApplicationFlags.NON_UNIQUE)
    errors = []
    windows = []
    validated = []
    def fail(typ, e, tb):
        sys.__excepthook__(typ,e,tb)
        errors.append(str(e))
        if opts.smoke_test:
            app.quit()
    def activate(application):
        try:
            if windows:
                windows[0].win.present()
                return
            main = Controller(application,opts)
            windows.append(main)
            main.win.present()
            if opts.smoke_test:
                import time
                deadline = time.monotonic()+25
                def check():
                    if time.monotonic()>deadline or main.dead or main.modal:
                        raise Problem("Окно не завершило первую загрузку.")
                    if main.busy or main.last is None or not main.win.get_mapped():
                        return True
                    for i in range(len(FILTERS)):
                        main.category.set_selected(i)
                    main.category.set_selected(0)
                    if main.rows.get_row_at_index(0):
                        main.rows.select_row(main.rows.get_row_at_index(0))
                    # Exercise the actual property widgets even with no USB hardware.
                    for kind in ("com","lpt","drive","usb","hid"):
                        test = Device(kind,"Тест","/dev/null","1000:0001",rights="rw")
                        main.device_details(box(),test)
                    validated.append(True)
                    print("GTK OK",main.win.get_width(),main.win.get_height(),flush=True)
                    main.win.close()
                    application.quit()
                    return False
                GLib.timeout_add(450,check)
        except Exception as exc:
            fail(type(exc),exc,exc.__traceback__)
            application.quit()
    app.connect("activate",activate)
    hook = sys.excepthook
    sys.excepthook = fail
    try:
        code = app.run([sys.argv[0]])
    finally:
        sys.excepthook = hook
    return 1 if errors or not windows or (opts.smoke_test and not validated) else code


def main():
    opts = cli()
    if opts.bottles and not opts.prefix:
        raise Problem("Для --bottles укажи --prefix.")
    if opts.connections or opts.monitor_install is not None:
        if not opts.prefix:
            raise Problem("Укажи существующий префикс через --prefix.")
        pr = profile_for(opts.prefix,opts.bottles or "auto")
        m = Manager(pr.path,opts.wine,pr)
        m.check()
        if opts.connections:
            print(json.dumps(sorted(prefix_connections(m.prefix)),ensure_ascii=False,indent=2))
            return 0
        import signal
        selection = installer_selection(m,opts.monitor_install)
        progress = MonitorProgress()
        print("Установка в копию. Ctrl+C завершит наблюдение без остановки запущенного установщика.",file=sys.stderr)
        def interrupt(*_):
            if progress.installing:
                progress.stop.set()
            else:
                progress.cancel.set()
        previous = signal.signal(signal.SIGINT,interrupt)
        try:
            report = monitor_install(m,selection,True,progress)
        finally:
            signal.signal(signal.SIGINT,previous)
        print(json.dumps(asdict(report),default=str,ensure_ascii=True,indent=2))
        return 0 if report.code==0 else 1
    if opts.evac_copy:
        if not opts.prefix or opts.bottles:
            raise Problem("Для EVAC укажи обычный префикс через --prefix.")
        dest = evac_copy(Manager(opts.prefix,opts.wine),BackupProgress())
        print(json.dumps({"prefix":str(dest),"exe":str(dest/EVAC_EXE)},ensure_ascii=False,indent=2))
        return 0
    if opts.run_profile is not None:
        p = profile_by_key(opts.run_profile)
        opts.prefix = p.prefix
        opts.bottles = p.kind if p.kind!="wine" else None
        opts.wine = p.loader
    if opts.dependencies is not None:
        if not opts.prefix:
            raise Problem("Укажи существующий префикс через --prefix.")
        pr = profile_for(opts.prefix,opts.bottles or "auto")
        plan = dependencies(Manager(pr.path,opts.wine,pr),opts.dependencies)
        print(json.dumps(dict(image=plan.image,components=[asdict(n) for n in plan.needs],
                              notes=plan.notes),ensure_ascii=False,indent=2))
        return 0
    if opts.backups or any(value is not None for value in (opts.backup,opts.compare,opts.restore)):
        return backup_cli(opts)
    if opts.probe:
        if not opts.prefix:
            raise Problem("Для --probe укажи существующий префикс через --prefix.")
        pr = profile_for(resolved(os.path.expanduser(opts.prefix)),opts.bottles or "auto")
        manager = Manager(pr.path,opts.wine,pr)
        with manager.lock():
            arch,rows = run_probe(manager,opts.probe)
        print(json.dumps({"arch":arch,"results":[dict(asdict(row),description=row.description())
                                                 for row in rows]},ensure_ascii=False,indent=2))
        return int(any(row.error for row in rows))
    if opts.install_only:
        print(install())
        return 0
    if opts.install:
        fedora_dependencies(opts)
        print(install())
    return run_ui(opts)


if __name__=="__main__":
    try:
        sys.exit(main())
    except (Problem,OSError,ValueError) as exc:
        print(str(exc),file=sys.stderr)
        sys.exit(2)
