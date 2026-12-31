#!/usr/bin/python3
"""Диспетчер устройств Wine для Linux. GNOME, Python 3.10+, GTK 4.10+, libadwaita 1.5+.
Запуск   /usr/bin/python3 wine-devices-gnome.py [--prefix ~/.wine] [--wine /путь/к/wine]
Пункт меню   /usr/bin/python3 wine-devices-gnome.py --install
Диспетчер не опрашивает приборы по протоколу и не останавливает wineserver.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass, asdict, replace
import fcntl
import grp
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess as sp
import sys
import tempfile
import threading

TITLE = "Диспетчер устройств Wine"
VERSION = "2.0.1"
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
    @property
    def key(self):
        return self.kind + "|" + self.path + "|" + self.vidpid + "|" + self.serial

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
        devices.append(Device(kind, title, str(node), driver=driver, aliases=tuple(aliases),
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
        devices.append(Device("usb",title,str(node),driver=", ".join(sorted(drivers)),
                              hidden=read_text(usb/"bDeviceClass")=="09", **props).checked())
    for path, src, fs in mount_paths():
        devices.append(Device("drive", Path(path).name, path, driver=fs, location=src).checked())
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


def check_destination(pr, device, target):
    pr.check()
    if pr.kind == "flatpak":
        if device.kind == "drive" and Path.home().resolve().is_relative_to(resolved(target)):
            raise Problem("Выбери конкретную папку внутри домашнего каталога.")
        state = sandbox_status(pr, [target])[0]
        if state != "rw" and not (state == "read" and device.kind == "drive"):
            ending = ("Открой подсказку о доступе к папке." if device.kind == "drive"
                      else "Проверь видимость узла в Bottles. Для порта попробуй прямой путь вместо by-id.")
            raise Problem(f"Flatpak · {RIGHTS[state]}\n{target}\n{ending}")


def invocation(pr, loader, program, *args, cwd="/"):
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
                         "--env=WINEDEBUG=-all", "--cwd="+str(cwd)), program, *args]


def available_slots(d, manager, history, links):
    if d.kind == "drive":
        return [c+":" for c in DRIVES if c+":" not in history and c+":" not in links
                and all(not os.path.lexists(manager.dos/(c.lower()+suffix)) for suffix in (":","::"))]
    if d.kind in ("com", "lpt"):
        return [d.kind.upper()+str(i) for i in range(1,256) if d.kind.upper()+str(i) not in history]
    if d.kind == "hid" and d.vidpid and ("HID "+d.vidpid) not in history:
        return ["HID "+d.vidpid]
    return []


def slots_for(d, history, links):
    names = [s for s, h in history.items() if (d.kind == "hid" and s == "HID "+d.vidpid)
             or (d.kind != "hid" and h["target"] in d.paths)]
    if d.kind in ("com","lpt","drive"):
        names.extend(s for s, p in links.items() if s not in names and p in d.paths)
    return sorted(names, key=natural)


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

    def read(self,slot):
        if not reg_key(slot):
            return None
        key,name,typ = reg_key(slot)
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

    def write(self,slot,value):
        key,name,typ = reg_key(slot)
        if value is None:
            self.run("delete",key,"/v",name,"/f")
        else:
            self.run("add",key,"/v",name,"/t",typ,"/d",value,"/f")
        if self.read(slot) != value:
            raise Problem("Wine не подтвердил запись параметра "+name+".")

    def diagnose(self,d,slots):
        rows = [d.title, f"Linux   {d.path}", "Префикс   "+str(self.prefix), ""]
        if d.kind in ("com","lpt"):
            winmap = self.query(MAP+("\\"+("SERIALCOMM" if d.kind=="com" else "PARALLEL PORTS")))
            usermap = self.query(PORTS)
            ports = sorted(set(re.findall(r"\b(?:COM|LPT)\d+\b",winmap.upper())),key=natural)
            for s in slots:
                rows.append(s+(" есть в списке портов Wine." if s in ports else " отсутствует в списке портов Wine."))
                for line in usermap.splitlines():
                    if re.match(r"^\s*"+re.escape(s)+r"\s+",line,re.I):
                        rows.append("Привязка в реестре   "+"  ".join(line.split()[2:]))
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
                pref = self.read("HID "+d.vidpid)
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

    def check(self):
        if not prefix_ok(self.prefix):
            raise Problem("Укажи существующий префикс Wine. Выбери папку, внутри которой находится drive_c.")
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
        if not d.identity or device_numbers(target)!=d.identity or device_numbers(d.path)!=d.identity:
            raise Problem("Устройство отключено или изменилось. Обнови список.")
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
        return dict(label=d.title, path=d.path, target=target, before=before,after=after,
                    link=link, pending=True)

    def apply(self,d,slot,plan):
        with self.lock():
            if self.plan(d,slot,plan["target"])!=plan:
                raise Problem("Параметры изменились после выбора. Проверь их перед повторным назначением.")
            history=self.history()
            history[slot]=dict(plan)
            self.save(history)
            try:
                if plan["before"]!=plan["after"]:
                    self.reg.write(slot,plan["after"])
                if device_numbers(plan["target"])!=d.identity:
                    raise Problem("Устройство отключено во время назначения.")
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

    def restore(self,slot,history):
        item=history[slot]
        current=self.reg.read(slot)
        old, new=item["before"],item["after"]
        current_link=self.link(slot)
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
FEDORA = "sudo dnf install python3-gobject gtk4 libadwaita polkit acl wine"


def fedora_dependencies(opts):
    """Only for an explicit interactive --install. DNF displays the transaction first."""
    import platform
    try:
        fedora=platform.freedesktop_os_release().get("ID")=="fedora"
    except OSError:
        return
    if not fedora or not sys.stdin.isatty() or Path("/run/ostree-booted").exists():
        return
    packages=["python3-gobject","gtk4","libadwaita","polkit","acl"]
    if not (opts.wine or shutil.which("wine") or shutil.which("wine64") or
            any(p.kind in ("native","flatpak") for p in profiles())):
        packages.append("wine")
    if not all(Path(p).is_file() for p in ("/usr/bin/rpm","/usr/bin/dnf","/usr/bin/sudo")):
        return
    missing=[p for p in packages if sp.run(["/usr/bin/rpm","-q","--quiet",p]).returncode]
    if missing:
        print("Для запуска нужны пакеты Fedora — "+", ".join(missing)+".")
        print("Проверь список пакетов в DNF перед подтверждением.",flush=True)
        if sp.run(["/usr/bin/sudo","/usr/bin/dnf","install",*missing],cwd="/").returncode:
            sys.exit("Установка зависимостей не завершена. Ярлык не создан.")


def install():
    data=Path(os.environ.get("XDG_DATA_HOME") or Path.home()/".local/share").absolute()
    exe=data/APP/(APP+".py")
    icon=data/"icons/hicolor/scalable/apps"/(APP_ID+".svg")
    desktop=data/"applications"/(APP_ID+".desktop")
    src=Path(__file__).read_bytes()
    if any(x in str(data) for x in "\n\r"):
        raise Problem("Нестандартный путь XDG_DATA_HOME.")
    def quote(path):
        return '"'+re.sub(r'(["\x60$\\])',lambda m:"\\"+m[0],str(path)).replace("\\","\\\\").replace("%","%%")+'"'
    entry=(f"[Desktop Entry]\nType=Application\nName={TITLE} (GNOME)\n"
           f"Comment=USB, HID, порты и диски для Wine и Bottles\nExec=/usr/bin/python3 {quote(exe)}\n"
           f"Icon={APP_ID}\nStartupWMClass={APP_ID}\nTerminal=false\nCategories=Settings;HardwareSettings;\n"
           "Keywords=Wine;Bottles;COM;USB;HID;LPT;Порты;\n")
    for p,body,mode in ((exe,src,0o755),(icon,MARK.encode(),0o644),(desktop,entry.encode(),0o644)):
        if p.is_symlink() or (p.exists() and not p.is_file()):
            raise Problem(f"Не удалось сохранить {p}. Проверь путь.")
        new_file(p,body,mode)
    return desktop


def cli():
    parser=argparse.ArgumentParser(description=TITLE)
    parser.add_argument("--prefix",default="",help="путь к префиксу Wine")
    parser.add_argument("--wine",default="",help="путь к файлу wine")
    parser.add_argument("--list",action="store_true",help="вывести локальные устройства в JSON и выйти")
    parser.add_argument("--install",action="store_true",help="проверить зависимости Fedora через DNF, создать ярлык и запустить программу")
    parser.add_argument("--version",action="version",version=VERSION)
    parser.add_argument("--install-only", action="store_true", help="только создать ярлык, без DNF и запуска окна")
    parser.add_argument("--prefixes", action="store_true", help="показать префиксы и бутылки в JSON")
    parser.add_argument("--bottles", choices=("native","flatpak"), help="тип Bottles для нестандартного пути --prefix")
    parser.add_argument("--self-test", action="store_true", help="проверить логику во временной папке")
    parser.add_argument("--smoke-test", action="store_true", help="открыть настоящее окно на несколько секунд")
    args=parser.parse_args()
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
           ("usb","Другие USB"), ("drive","Диски и папки"), ("links","Назначения"))
SYMBOLS = {"com":"network-wired-symbolic", "lpt":"printer-symbolic",
           "drive":"drive-removable-media-symbolic", "hid":"input-gaming-symbolic",
           "usb":"drive-harddisk-usb-symbolic", "links":"insert-link-symbolic"}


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


def start_program(pr, loader, program):
    if not prefix_ok(pr.path):
        raise Problem("Укажи существующий префикс.")
    cwd = str(Path(program).parent) if os.path.isabs(program) else "/"
    cmd = invocation(pr,loader,program,cwd=cwd)
    env = Registry(pr.path,loader,pr).env()
    with tempfile.TemporaryFile() as log:
        proc = sp.Popen(cmd, cwd="/" if pr.kind=="flatpak" else cwd, env=env, stdin=sp.DEVNULL,
                        stdout=sp.DEVNULL, stderr=log, start_new_session=True)
        try:
            rc = proc.wait(timeout=1.5)
        except sp.TimeoutExpired:
            threading.Thread(target=proc.wait,daemon=True).start()
            return "Команда передана Wine"
        if rc:
            log.seek(0)
            raise Problem(f"Ошибка запуска ({rc}). "+decode_output(log.read(900)))
    return "Команда выполнена"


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
        self.overlay.set_child(self.split)
        small = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 760sp"))
        small.add_setter(self.split,"collapsed",True)
        self.win.add_breakpoint(small)

        left = Adw.ToolbarView()
        top = Adw.HeaderBar()
        top.set_title_widget(Adw.WindowTitle(title="Устройства Wine"))
        top.pack_start(button("Обновить",self.refresh,"view-refresh-symbolic"))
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
        folder = button("Добавить папку",self.pick_folder,"folder-new-symbolic")
        self.rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.rows.add_css_class("navigation-sidebar")
        self.rows.connect("row-selected",self.selected)
        self.rows.connect("row-activated",lambda *_: self.split.set_show_content(True))
        self.list_scroll = scroll(self.rows)
        self.count = label("Поиск устройств…","dim-label")
        self.count.add_css_class("caption")
        self.spinner = Gtk.Spinner()
        left.set_content(box(box(self.switcher,self.search,box(self.category,folder,horizontal=True),pad=12),
                             self.list_scroll,box(self.spinner,self.count,horizontal=True,pad=12),gap=0))
        self.split.set_sidebar(Adw.NavigationPage.new(left,"Устройства"))

        right = Adw.ToolbarView()
        head = Adw.HeaderBar()
        self.heading = Adw.WindowTitle(title="Свойства")
        head.set_title_widget(self.heading)
        start = button("Запустить EXE",self.exe,"media-playback-start-symbolic")
        start.set_child(Adw.ButtonContent(icon_name="media-playback-start-symbolic",label="EXE"))
        head.pack_end(start)
        right.add_top_bar(head)
        self.details_scroll = scroll(Gtk.Box())
        right.set_content(self.details_scroll)
        self.split.set_content(Adw.NavigationPage.new(right,"Свойства"))
        self.update_caption()
        self.refresh()
        self.timer = GLib.timeout_add_seconds(4,self.poll)

    def close(self,*_):
        if self.busy:
            self.note("Дождись завершения операции")
            return True
        self.dead = True
        GLib.source_remove(self.timer)
        return False

    def note(self,text):
        self.overlay.add_toast(Adw.Toast.new(GLib.markup_escape_text(clean(text))))

    def copy(self, value):
        self.win.get_clipboard().set(clean(value))
        self.note("Скопировано")

    def dialog(self, title, body="", actions=(), child=None):
        dia = Adw.AlertDialog.new(clean(title),clean(body))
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

    def work(self, msg, job, success, silent=False):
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
        if not silent:
            self.split.set_sensitive(False)
            self.spinner.start()
            self.count.set_text(msg)
        def done(result, error):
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
                if error is not None:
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
                 ("Справка",self.help), ("Найти устройство",self.focus_search)]
        if Path(__file__).parent != Path("/usr/bin"):
            items.append(("Установить ярлык",lambda:self.report("Ярлык установлен",str(install()))))
        shortcuts = {0:"<Control>b",1:"<Control>n",3:"<Control>o",9:"F5",10:"F1",11:"<Control>f"}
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
            menu.append(name,"win."+action.get_name())
            if i in shortcuts:
                self.app.set_accels_for_action("win."+action.get_name(), [shortcuts[i]])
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
        self.manager = Manager(pr.path,self.loader,pr)
        self.profile = pr
        self.update_caption()
        self.probes.clear()
        self.chosen.clear()
        self.history, self.links, self.devices = {},{},[]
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

    def poll(self):
        if not self.dead and not self.busy and not self.modal and self.win.is_active():
            self.refresh(True)
        return not self.dead

    def refresh(self,silent=False):
        m, folders = self.manager, tuple(self.folders)
        def read():
            nodes = scan()
            paths = {d.path for d in nodes}
            for p in folders:
                if p not in paths:
                    nodes.append(Device("drive",Path(p).name,p).checked())
            history, warning = {}, ""
            try:
                m.check()
                history = m.history()
            except (OSError,Problem) as exc:
                warning = str(exc)
            return nodes, existing_links(m.prefix), history, warning
        def loaded(data):
            if m is not self.manager:
                return
            if silent and data==self.last:
                return
            self.devices,self.links,self.history,self.warning = self.last = data
            self.ready = not self.warning
            self.probes.clear()
            self.populate()
        self.work("Обновление…",read,loaded,silent)

    def counter(self):
        self.count.set_text(f"В списке  {self.nshown}   ·   Назначений  {len(self.history)}")

    def filter_change(self,*_):
        self.mode = FILTERS[self.category.get_selected()][0]
        self.populate()

    def toggle_system(self):
        self.hide_system = not self.hide_system
        self.populate()

    def populate(self):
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
                short = "HidRaw" if icon=="hid" else slots[0]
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
        if self.mode == "links":
            for slot,h in sorted(self.history.items(),key=lambda x:natural(x[0])):
                terms = (slot+" "+h["label"]+" "+h["target"]).casefold()
                if all(t in terms for t in wanted):
                    add(slot,slot+" · "+h["label"],h["target"],
                        "Операция прервана" if h.get("pending") else "Можно отменить",
                        "links",(slot,h),h.get("pending",False))
        else:
            for d in self.devices:
                if self.hide_system and d.hidden and not wanted:
                    continue
                if self.mode != "all" and d.kind != self.mode and not (self.mode=="com" and d.kind=="lpt"):
                    continue
                slots = slots_for(d,self.history,self.links)
                terms = " ".join((d.title,d.kind,d.path,d.vendor,d.serial,d.location,d.driver,
                                  d.vidpid,*d.aliases,*slots)).casefold()
                if not all(t in terms for t in wanted):
                    continue
                add(d.key,d.title,d.path,RIGHTS[d.rights],d.kind,d,d.rights!="rw",slots)
        empty = label("Нет совпадений" if wanted else
             ("Назначений пока нет" if self.mode=="links" else "Нет устройств"),"dim-label",True)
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
        self.heading.set_title("Назначение" if self.mode=="links" else "Свойства")
        self.heading.set_subtitle(clean(self.profile.title))
        page = box(gap=18,pad=20)
        if self.warning and (value is not None or prefix_ok(self.profile.path)):
            page.append(label(self.warning,"warning",True))
            page.append(button("Выбрать префикс",self.pick_prefix))
        if value is None:
            if not prefix_ok(self.profile.path):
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
        else:
            self.link_details(page,*value)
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
        slots = slots_for(d,self.history,self.links)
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
        if slots:
            self.info(access_group,"В Wine",", ".join(slots))
        if self.ready and d.can_bind:
            self.controls(page,d)
        if d.kind=="usb":
            page.append(label("Для USB показаны сведения и права. Обычный USB-узел нельзя назначить как COM или HID.","dim-label",True))
        if d.kind=="hid" and not d.vidpid:
            page.append(label("Linux не сообщил VID:PID для настройки WineBus.","warning",True))
        for slot in slots:
            if slot in self.history:
                item = self.history[slot]
                page.append(button("Снять "+slot,lambda s=slot,h=item:self.unbind(s,h)))
        if self.ready:
            page.append(button("Проверить в Wine",lambda:self.diagnose(d)))
        group = self.group(page,"Сведения")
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
        names = [s+(" · занято" if s in self.links else "") for s in slots]
        free = next((i for i,s in enumerate(slots) if s not in self.links),0)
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

    def link_details(self,page,slot,h):
        page.append(label(slot,"title-2",True))
        group = self.group(page,"Назначение Wine")
        self.info(group,h["label"],h["target"],True)
        self.info(group,"Префикс",str(self.profile.path),True)
        if h.get("pending"):
            status = "Прошлая операция прервалась. Можно восстановить предыдущие значения."
        elif slot.startswith("HID "):
            nodes = [d.path for d in self.devices if d.kind=="hid" and "HID "+d.vidpid==slot]
            status = "HidRaw для "+slot[4:]+" · "+(", ".join(nodes) or "нет устройства")
        elif self.links.get(slot)!=h["target"]:
            status = "Ссылка изменилась вне диспетчера"
        else:
            status = "Ссылка активна" if os.path.exists(h["target"]) else "Устройство отключено"
        self.info(group,"Состояние",status)
        self.info(group,"При снятии",restore_note(slot,h))
        page.append(button("Снять назначение",lambda:self.unbind(slot,h),style="destructive-action"))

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
        self.dialog("Снять "+slot+"?",restore_note(slot,item)+"\n\nПрефикс   "+str(m.prefix),
                    [("Снять",undo,True)])

    def diagnose(self,d):
        m = self.manager
        names = slots_for(d,self.history,self.links)
        def read():
            report = m.reg.diagnose(d,names)
            if self.profile.kind=="flatpak":
                result = sandbox_status(self.profile,d.paths)
                report += "\n\nFlatpak\n"+"\n".join(p+"   ·   "+RIGHTS[r] for p,r in zip(d.paths,result))
            return report
        self.work("Проверяю Wine…",read,lambda result:self.report("Проверка в Wine",result))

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
        self.choose("Выбери EXE",self.profile.path/"drive_c",False,self.launch)

    def launch(self,program):
        pr, loader = self.profile, self.loader
        self.work("Запуск…",lambda:start_program(pr,loader,program),self.note)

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
        self.persist()
        self.note("Для обычных префиксов выбран "+actual)

    def help(self):
        self.report(TITLE+"  "+VERSION,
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
