import base64
import json
import os
import stat
import platform
import re
import socket
import time
from collections import Counter
from pathlib import Path

from ..external import call
from ..tool import ToolError, choice, directory, file, folder, line, number, path, required, size, table, text, tool

SECRETS = [
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"), "private key"),
    (re.compile(r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,}"), "GitHub token"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS key"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), "Anthropic API key"),
    (re.compile(r"sk-(?:proj-)?[A-Za-z0-9]{32,}"), "OpenAI API key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{35}"), "Google API key"),
    (re.compile(r"tskey-[a-z]+-[A-Za-z0-9-]{20,}"), "Tailscale key"),
    (re.compile(r"[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27,}"), "Discord bot token"),
    (re.compile(r"(?i)(?:password|passwd|secret|api_?key|token)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]"), "hardcoded password/secret"),
]
SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", "build", "dist", ".cache"}

@tool("listening", "ears", "My listening ports", "machine", "What listens on your machine, which program, and whether the network can reach it")
def listening():
    import psutil

    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        raise ToolError("The system refused to list connections, run ego as administrator") from None
    names: dict[int, str] = {}
    rows = set()
    for c in conns:
        if not c.laddr or (c.type == socket.SOCK_STREAM and c.status != psutil.CONN_LISTEN) or (c.type == socket.SOCK_DGRAM and c.raddr):
            continue
        if c.pid and c.pid not in names:
            try:
                names[c.pid] = psutil.Process(c.pid).name()
            except psutil.Error:
                names[c.pid] = str(c.pid)
        host = c.laddr.ip
        local = host == "::1" or host.startswith("127.") or host.startswith("::ffff:127.")
        prog = names.get(c.pid, "(admin needed for name)") if c.pid else "(admin needed for name)"
        rows.add(("tcp" if c.type == socket.SOCK_STREAM else "udp", c.laddr.port, host, prog, "local only" if local else "NETWORK"))
    rows = sorted(rows, key=lambda x: (x[4] != "NETWORK", x[1], x[0]))
    exposed = sum(1 for x in rows if x[4] == "NETWORK")
    return f"{len(rows)} listening ports, {exposed} reachable from the network\n\n" + table(rows, ("proto", "port", "address", "program", "reach"))

@tool("system", "self", "System overview", "machine", "Host, OS, uptime, load, memory, disks")
def system():
    import psutil

    rows = [("host", socket.gethostname()), ("system", f"{platform.system()} {platform.release()}")]
    try:
        rows.append(("distribution", platform.freedesktop_os_release().get("PRETTY_NAME", "")))
    except (OSError, AttributeError):
        if platform.system() == "Windows":
            rows.append(("edition", platform.win32_edition() or platform.version()))
    rows.append(("cpu", f"{psutil.cpu_count()} threads, {platform.machine()}, {psutil.cpu_percent(interval=0.3):.0f}% busy"))
    up = time.time() - psutil.boot_time()
    rows.append(("uptime", f"{int(up // 86400)} d {int(up % 86400 // 3600)} h {int(up % 3600 // 60)} min"))
    try:
        rows.append(("load", " ".join(f"{x:.2f}" for x in psutil.getloadavg())))
    except (AttributeError, OSError):
        pass
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    rows.append(("memory", f"{size(vm.total - vm.available)} / {size(vm.total)} ({vm.percent:.0f}%)"))
    if sw.total:
        rows.append(("swap", f"{size(sw.used)} / {size(sw.total)}"))
    seen = set()
    for part in psutil.disk_partitions(all=False):
        if part.device in seen or part.fstype in ("squashfs", "tmpfs", "overlay") or "loop" in part.device:
            continue
        seen.add(part.device)
        try:
            u = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        rows.append((f"disk {part.mountpoint}", f"{size(u.used)} / {size(u.total)} ({u.percent:.0f}%)"))
        if len(seen) >= 6:
            break
    rows.append(("python", platform.python_version()))
    return table(rows)

@tool("secret-audit", "hideout", "Leaked secrets", "machine", "Keys, tokens and hardcoded passwords in your own code",
      folder("folder", "Folder", "~"))
def secret_audit(folder):
    root = directory(folder)
    hits, count, t0 = [], 0, time.time()
    header = ("file", "line", "kind", "match")
    for base, dirs, names in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP]
        for name in names:
            p = Path(base) / name
            try:
                if p.is_symlink() or p.stat().st_size > 2_000_000:
                    continue
                content = p.read_text(errors="ignore")
            except OSError:
                continue
            count += 1
            if p.name in (".env", ".env.local") or p.name.endswith(".pem"):
                hits.append((str(p.relative_to(root)), "–", "secret file", "check that it is gitignored"))
            for i, ln in enumerate(content.splitlines(), 1):
                for pattern, kind in SECRETS:
                    m = pattern.search(ln)
                    if m:
                        v = m.group()
                        hits.append((str(p.relative_to(root)), i, kind, v[:6] + "…" + v[-3:] if len(v) > 12 else "…"))
                        break
            if time.time() - t0 > 60:
                return f"Time limit: stopped after {count} files, pick a narrower folder\n\n" + table(hits, header)
    if not hits:
        return f"{count} files checked, no suspicious secrets"
    return f"{count} files, {len(hits)} hits (values masked)\n\n" + table(hits[:300], header)

@tool("processes", "crowd", "Top processes", "machine", "What uses your CPU and memory right now", choice("sort", "Sort by", "cpu", "memory"))
def processes(sort):
    import psutil

    procs = list(psutil.process_iter(["pid", "name", "username", "memory_info"]))
    for p in procs:
        try:
            p.cpu_percent(None)
        except psutil.Error:
            pass
    time.sleep(0.6)
    rows = []
    for p in procs:
        try:
            rows.append((p.cpu_percent(None), p.info["memory_info"].rss if p.info["memory_info"] else 0, p.info["pid"], p.info["name"] or "?",
                         (p.info["username"] or "").split("\\")[-1]))
        except psutil.Error:
            continue
    rows.sort(key=lambda r: r[0 if sort == "cpu" else 1], reverse=True)
    vm = psutil.virtual_memory()
    out = f"{len(procs)} processes, CPU {psutil.cpu_percent(None):.0f}%, memory {vm.percent:.0f}%\n\n"
    return out + table([(f"{c:.1f}%", size(m), pid, n[:30], u[:16]) for c, m, pid, n, u in rows[:25]], ("cpu", "memory", "pid", "name", "user"))

def _autostart() -> list[tuple[str, str, str]]:
    import platform
    import subprocess

    found = []
    if platform.system() == "Windows":
        import winreg

        for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            for key in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
                try:
                    with winreg.OpenKey(hive, key) as k:
                        i = 0
                        while True:
                            try:
                                name, value, _ = winreg.EnumValue(k, i)
                            except OSError:
                                break
                            found.append((f"{hname} {key.rsplit(chr(92), 1)[-1]}", name, str(value)[:90]))
                            i += 1
                except OSError:
                    pass
        startup = Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"
        found += [("startup folder", p.name, str(p)) for p in startup.glob("*")] if startup.is_dir() else []
        try:
            out = subprocess.run(["schtasks", "/query", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=20).stdout
            tasks = {ln.split('","')[0].strip('"') for ln in out.splitlines() if ln.startswith('"\\') and "\\Microsoft\\" not in ln}
            found += [("scheduled task", t, "") for t in sorted(tasks)]
        except (OSError, subprocess.TimeoutExpired):
            pass
        return found
    for d in (Path.home() / ".config/autostart", Path("/etc/xdg/autostart")):
        for f in sorted(d.glob("*.desktop")) if d.is_dir() else []:
            text_ = f.read_text(errors="ignore")
            if "Hidden=true" in text_:
                continue
            ex = next((ln.split("=", 1)[1] for ln in text_.splitlines() if ln.startswith("Exec=")), "")
            found.append((f"autostart {'user' if d.is_relative_to(Path.home()) else 'system'}", f.stem, ex[:90]))
    for scope, args in (("systemd user", ["systemctl", "--user"]), ("systemd system", ["systemctl"])):
        try:
            out = subprocess.run(args + ["list-unit-files", "--state=enabled", "--type=service,timer", "--no-legend", "--no-pager"],
                                 capture_output=True, text=True, timeout=10).stdout
            found += [(scope, ln.split()[0], "") for ln in out.splitlines() if ln.split()]
        except (OSError, subprocess.TimeoutExpired):
            pass
    try:
        out = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5).stdout
        found += [("crontab", ln.split(None, 5)[-1][:60], ln[:90]) for ln in out.splitlines() if ln.strip() and not ln.startswith("#")]
    except (OSError, subprocess.TimeoutExpired):
        pass
    for rc in (".bashrc", ".zshrc", ".profile", ".config/fish/config.fish"):
        p = Path.home() / rc
        if p.is_file():
            for ln in p.read_text(errors="ignore").splitlines():
                if re.search(r"(curl|wget)\s.*\|\s*(ba|z)?sh|nohup|base64\s+-d", ln):
                    found.append((f"shell rc {rc}", "suspicious line", ln.strip()[:90]))
    return found

@tool("autostart", "habits", "Autostart audit", "machine", "Everything that starts by itself: autostart, services, timers, cron, Run keys")
def autostart():
    rows = _autostart()
    return f"{len(rows)} entries. Anything you do not recognise is worth a look\n\n" + table(rows, ("where", "name", "command")) if rows else "Nothing starts automatically"

@tool("battery", "charge", "Battery", "machine", "Charge, whether it is plugged in, and time left")
def battery():
    import psutil

    b = psutil.sensors_battery()
    if b is None:
        return "No battery found"
    left = "charging" if b.power_plugged else ("unknown" if b.secsleft in (psutil.POWER_TIME_UNKNOWN, psutil.POWER_TIME_UNLIMITED)
                                                else f"{b.secsleft // 3600} h {b.secsleft % 3600 // 60} min")
    rows = [("charge", f"{b.percent:.0f}%"), ("plugged in", "yes" if b.power_plugged else "no"), ("time left", left)]
    for name in ("energy_full", "energy_full_design", "cycle_count"):
        f = next(iter(Path("/sys/class/power_supply").glob(f"BAT*/{name}")), None) if Path("/sys/class/power_supply").is_dir() else None
        if f:
            rows.append((name.replace("_", " "), f.read_text().strip()))
    full = dict(rows).get("energy full")
    design = dict(rows).get("energy full design")
    if full and design and design.isdigit() and int(design):
        rows.append(("health", f"{100 * int(full) / int(design):.0f}% of design capacity"))
    return table(rows)

@tool("temperatures", "fever", "Temperatures", "machine", "CPU, GPU, disk and other sensor temperatures and fans")
def temperatures():
    import psutil

    temps = getattr(psutil, "sensors_temperatures", dict)()
    rows = [(chip, s.label or chip, f"{s.current:.0f} °C", f"{s.high:.0f} °C" if s.high else "–") for chip, items in temps.items() for s in items]
    fans = getattr(psutil, "sensors_fans", dict)()
    rows += [(chip, f.label or "fan", f"{f.current} rpm", "–") for chip, items in fans.items() for f in items]
    if not rows:
        return "No sensors readable on this system (Windows hides them from normal programs)"
    hot = [r for r in rows if r[2].endswith("°C") and float(r[2].split()[0]) >= 85]
    return table(rows, ("chip", "sensor", "now", "high")) + ("\n\nRunning hot: " + ", ".join(f"{r[1]} {r[2]}" for r in hot) if hot else "")

@tool("traffic", "flow", "Network traffic", "machine", "Live upload and download per network interface over two seconds")
def traffic():
    import psutil

    a = psutil.net_io_counters(pernic=True)
    time.sleep(2)
    b = psutil.net_io_counters(pernic=True)
    rows = []
    for nic, x in b.items():
        if nic in a:
            down, up = (x.bytes_recv - a[nic].bytes_recv) / 2, (x.bytes_sent - a[nic].bytes_sent) / 2
            rows.append((nic, f"{size(down)}/s", f"{size(up)}/s", size(x.bytes_recv), size(x.bytes_sent)))
    rows.sort(key=lambda r: r[3], reverse=True)
    return table(rows, ("interface", "down now", "up now", "down total", "up total"))

@tool("path-audit", "climate", "PATH audit", "machine", "Missing, duplicate and writable folders in PATH, a common way to hijack commands")
def path_audit():
    import stat as st

    entries = os.environ.get("PATH", "").split(os.pathsep)
    rows, seen = [], set()
    for i, e in enumerate(entries, 1):
        p = Path(e).expanduser()
        issues = []
        if not e:
            issues.append("empty entry (current folder)")
        elif not p.is_dir():
            issues.append("missing")
        else:
            if str(p.resolve()) in seen:
                issues.append("duplicate")
            seen.add(str(p.resolve()))
            mode = p.stat().st_mode
            if os.name != "nt" and mode & st.S_IWOTH and not mode & st.S_ISVTX:
                issues.append("WRITABLE BY EVERYONE")
            if e in (".", "./") or not p.is_absolute():
                issues.append("relative path")
        rows.append((i, e, ", ".join(issues) or "ok"))
    bad = sum(1 for r in rows if r[2] != "ok")
    return f"{len(rows)} entries, {bad} with issues\n\n" + table(rows, ("#", "folder", "status"))

@tool("ssh-keys", "keyring", "SSH key audit", "machine", "Your SSH keys: type, strength, passphrase, file permissions and authorized_keys",
      folder("folder", "SSH folder", "~/.ssh"))
def ssh_keys(folder):
    d = directory(folder)
    rows, warn = [], []
    for p in sorted(d.iterdir()):
        if not p.is_file():
            continue
        try:
            head = p.read_text(errors="ignore")[:4000]
        except OSError:
            continue
        mode = p.stat().st_mode & 0o777
        if "PRIVATE KEY" in head:
            kind = re.search(r"BEGIN (\w+ )?PRIVATE KEY", head)[0].removeprefix("BEGIN ").removesuffix(" PRIVATE KEY") or "PKCS8"
            if "OPENSSH" in kind:
                blob = base64.b64decode("".join(head.split("-----")[2].split()))[:200] if head.count("-----") >= 4 else b""
                enc = b"none" not in blob[15:40]
                algo = next((a for a in ("ed25519", "rsa", "ecdsa", "dss") if a.encode() in blob), "?")
            else:
                enc, algo = "ENCRYPTED" in head, kind.lower()
            rows.append((p.name, "private", algo, "yes" if enc else "NO", f"{mode:03o}"))
            if mode & 0o077 and os.name != "nt":
                warn.append(f"{p.name}: readable by others ({mode:03o}), run chmod 600")
            if algo in ("dss", "dsa"):
                warn.append(f"{p.name}: DSA keys are obsolete")
        elif p.suffix == ".pub" or p.name == "authorized_keys":
            for ln in head.splitlines():
                parts = ln.split()
                if len(parts) >= 2 and parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
                    algo = parts[0].removeprefix("ssh-")
                    bits = ""
                    if parts[0] == "ssh-rsa":
                        try:
                            blob = base64.b64decode(parts[1])
                            i = 4 + int.from_bytes(blob[:4])
                            i += 4 + int.from_bytes(blob[i:i + 4])
                            bits = (int.from_bytes(blob[i:i + 4]) - 1) * 8
                            if bits < 3000:
                                warn.append(f"{p.name}: RSA {bits} bits is weak, prefer ed25519")
                        except (ValueError, IndexError):
                            pass
                    rows.append((p.name, "authorized" if p.name == "authorized_keys" else "public", f"{algo} {bits}".strip(),
                                 "", parts[2][:30] if len(parts) > 2 else ""))
    if not rows:
        return f"No SSH keys in {d}"
    if os.name != "nt" and d.stat().st_mode & 0o077:
        warn.append(f"{d}: folder is open to others, run chmod 700")
    return table(rows, ("file", "kind", "algorithm", "passphrase", "mode / comment")) + ("\n\n" + "\n".join(warn) if warn else "\n\nNo problems found")

@tool("disks", "terrain", "Disks", "machine", "Every mounted disk: size, used, free and a warning when one is nearly full")
def disks():
    import psutil

    rows, warn = [], []
    seen = set()
    for part in psutil.disk_partitions(all=False):
        if part.fstype in ("squashfs", "overlay", "tmpfs", "devtmpfs") or "/snap/" in part.mountpoint or part.device in seen:
            continue
        try:
            u = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue
        seen.add(part.device)
        bar = "█" * round(u.percent / 10) + "░" * (10 - round(u.percent / 10))
        rows.append((part.mountpoint, part.device, part.fstype, size(u.total), size(u.used), size(u.free), f"{bar} {u.percent:.0f}%"))
        if u.percent >= 90:
            warn.append(f"{part.mountpoint} is {u.percent:.0f}% full ({size(u.free)} left)")
    if not rows:
        raise ToolError("No readable disks found")
    out = table(rows, ("mount", "device", "type", "size", "used", "free", "use"))
    return out + ("\n\n" + "\n".join("! " + w for w in warn) if warn else "")

def _programs():
    from ..external import PROGRAMS

    return PROGRAMS

@tool("armory", "armory", "Outside programs", "machine",
      "Which outside programs the security and media tools use (nmap, trivy, exiftool...), and installs the missing ones",
      choice("program", "Program", "all missing", *_programs()), choice("action", "Action", "show", "install"))
def armory(program, action):
    from .. import external

    rows = external.status()
    mgr = external.manager() or "none found"
    if action == "show":
        out = table([(("installed" if w != "missing" else "missing"), n, what, w if w != "missing" else " ".join(external.install_command([n]) or ["-"]))
                     for n, w, what in rows], ("state", "program", "used for", "path or install command"))
        missing = sum(1 for r in rows if r[1] == "missing")
        return f"{len(rows) - missing} of {len(rows)} installed · package manager: {mgr}\n\n{out}"
    names = [n for n, w, _ in rows if w == "missing"] if program == "all missing" else [program]
    if not names:
        return "Everything is already installed"
    _, log = external.install(names, interactive=False)
    still = [n for n in names if not external.find(n)]
    result = "Installed: " + ", ".join(n for n in names if n not in still) if len(still) < len(names) else "Nothing was installed"
    if still:
        result += f"\nStill missing: {', '.join(still)} (a password prompt needs a polkit agent; otherwise run `ego install {' '.join(still)}` in a terminal)"
    return f"{result}\n\n{log}"

@tool("wifi", "airwaves", "Wi-Fi around you", "machine", "Nearby Wi-Fi networks with signal, channel and security; open and outdated ones flagged")
def wifi_scan():
    import shutil
    import subprocess

    if platform.system() == "Windows":
        r = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"], capture_output=True, text=True, errors="replace", check=False)
        rows, cur = [], {}
        for ln in r.stdout.splitlines():
            k, _, v = (x.strip() for x in ln.partition(":"))
            if k.startswith("SSID") and "BSSID" not in k:
                cur = {"ssid": v or "(hidden)"}
            elif k == "Authentication":
                cur["sec"] = v
            elif k == "Signal":
                cur["signal"] = v
            elif k == "Channel":
                rows.append((cur.get("ssid", "?"), cur.get("signal", "?"), v, cur.get("sec", "?")))
        if not rows:
            raise ToolError("No networks found (is Wi-Fi on and location access allowed for apps?)")
    else:
        if not shutil.which("nmcli"):
            raise ToolError("This needs NetworkManager (nmcli)")
        radio = subprocess.run(["nmcli", "radio", "wifi"], capture_output=True, text=True, check=False).stdout.strip()
        if radio != "enabled":
            raise ToolError("The Wi-Fi radio is off: nmcli radio wifi on")
        r = subprocess.run(["nmcli", "-t", "-f", "SSID,SIGNAL,CHAN,SECURITY,IN-USE", "dev", "wifi", "list", "--rescan", "auto"],
                           capture_output=True, text=True, errors="replace", timeout=30, check=False)
        rows = []
        for ln in r.stdout.splitlines():
            parts = re.split(r"(?<!\\):", ln)
            if len(parts) >= 4:
                ssid = parts[0].replace("\\:", ":") or "(hidden)"
                rows.append((("● " if parts[4:5] == ["*"] else "") + ssid, parts[1] + "%", parts[2], parts[3] or "OPEN"))
        if not rows:
            raise ToolError("No networks found")
    flagged = []
    for ssid, _, _, sec in rows:
        s = sec.upper()
        if s in ("", "--", "OPEN", "NONE") or "OPEN" in s and "WPA" not in s:
            flagged.append(f"{ssid}: open, anyone can read the traffic")
        elif "WEP" in s or ("WPA1" in s or s.strip() == "WPA") and "WPA2" not in s:
            flagged.append(f"{ssid}: {sec} is broken")
    rows.sort(key=lambda r: -int(re.sub(r"\D", "", r[1]) or 0))
    out = f"{len(rows)} networks\n\n" + table(rows, ("network", "signal", "channel", "security"))
    chans = Counter(r[2] for r in rows)
    if chans:
        busy = ", ".join(f"{c} ({n})" for c, n in chans.most_common(3))
        out += f"\n\nBusiest channels: {busy}"
    if flagged:
        out += "\n\n" + "\n".join("! " + f for f in flagged[:10])
    return out

@tool("usb", "tether", "USB devices", "machine", "Everything plugged in over USB: maker, product, speed and the driver it uses")
def usb_devices():
    base = Path("/sys/bus/usb/devices")
    if not base.is_dir():
        import subprocess

        r = subprocess.run(["powershell", "-NoProfile", "-Command",
                            "Get-PnpDevice -PresentOnly | Where-Object InstanceId -like 'USB*' | Select-Object Status,Class,FriendlyName | ConvertTo-Json"],
                           capture_output=True, text=True, errors="replace", timeout=30, check=False)
        try:
            items = json.loads(r.stdout or "[]")
        except json.JSONDecodeError:
            raise ToolError("Could not list USB devices") from None
        items = items if isinstance(items, list) else [items]
        return table([(i.get("FriendlyName"), i.get("Class"), i.get("Status")) for i in items], ("device", "class", "status"))
    speeds = {"1.5": "USB 1 low", "12": "USB 1 full", "480": "USB 2", "5000": "USB 3", "10000": "USB 3.1", "20000": "USB 3.2"}
    rows = []
    for d in sorted(base.iterdir()):
        if ":" in d.name or not (d / "idVendor").is_file() or d.name.startswith("usb"):
            continue

        def rd(n, d=d):
            try:
                return (d / n).read_text().strip()
            except OSError:
                return ""

        drivers = sorted({p.resolve().name for p in d.glob("*:*/driver")})
        rows.append((d.name, f"{rd('idVendor')}:{rd('idProduct')}", rd("manufacturer")[:24], rd("product")[:34] or "(no name)",
                     speeds.get(rd("speed"), rd("speed") + " Mb/s"), ", ".join(drivers)[:30]))
    if not rows:
        return "No USB devices plugged in"
    out = table(rows, ("port", "id", "maker", "product", "speed", "driver"))
    hid = [r[3] for r in rows if "usbhid" in r[5]]
    if len(hid) > 3:
        out += f"\n\n{len(hid)} keyboards/mice/HID devices: an unexpected one can be a BadUSB stick"
    return out

def _unit(name: str) -> str:
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), name)

@tool("failed-services", "casualties", "Failed services", "machine", "systemd services that crashed or failed to start, and this boot's error messages")
def failed_services():
    import shutil
    import subprocess

    if not shutil.which("systemctl"):
        raise ToolError("This needs systemd (Linux)")
    rows = []
    for scope in ([], ["--user"]):
        r = subprocess.run(["systemctl", *scope, "--failed", "--no-legend", "--plain", "--no-pager"], capture_output=True, text=True,
                           errors="replace", timeout=20, check=False)
        for ln in r.stdout.splitlines():
            parts = ln.split(None, 4)
            if len(parts) >= 4:
                rows.append(("user" if scope else "system", _unit(parts[0]), parts[2], parts[4][:60] if len(parts) > 4 else ""))
    errs = []
    if shutil.which("journalctl"):
        r = subprocess.run(["journalctl", "-b", "-p", "err", "--no-pager", "-o", "short", "-n", "200", "-q"], capture_output=True, text=True,
                           errors="replace", timeout=30, check=False)
        seen = Counter()
        for ln in r.stdout.splitlines():
            m = re.match(r"^\S+ \d+ [\d:]+ \S+ ([^:\[]+)(?:\[\d+\])?: (.*)$", ln)
            if m:
                seen[(m.group(1)[:24], re.sub(r"\d+", "#", m.group(2))[:80])] += 1
        errs = [(src, n, msg) for (src, msg), n in seen.most_common(15)]
    out = (f"{len(rows)} failed units\n\n" + table(rows, ("scope", "unit", "state", "description"))) if rows else "No failed services"
    if errs:
        out += "\n\nErrors logged since boot\n" + table(errs, ("from", "times", "message"))
    return out

@tool("boot-time", "dawn", "Boot time", "machine", "How long the last boot took (firmware, loader, kernel, userspace) and the slowest services, with systemd-analyze")
def boot_time():
    import shutil
    import subprocess

    if not shutil.which("systemd-analyze"):
        raise ToolError("This needs systemd (Linux)")
    total = subprocess.run(["systemd-analyze", "time"], capture_output=True, text=True, errors="replace", timeout=30, check=False).stdout
    if "Startup finished" not in total:
        raise ToolError("Boot has not finished yet, or systemd did not record it")
    parts = re.findall(r"([\d.]+(?:min|ms|s)(?: [\d.]+(?:ms|s))?) \((\w+)\)", total)
    rows = [(stage, t) for t, stage in parts]
    whole = re.search(r"= ([^\n]+)", total)
    rows.append(("total", whole.group(1).strip() if whole else "?"))
    blame = subprocess.run(["systemd-analyze", "blame", "--no-pager"], capture_output=True, text=True, errors="replace", timeout=30, check=False).stdout
    slow = [(t, _unit(u)) for t, _, u in (ln.strip().partition(" ") for ln in blame.splitlines()[:15]) if u]
    chain = subprocess.run(["systemd-analyze", "critical-chain", "--no-pager"], capture_output=True, text=True, errors="replace", timeout=30,
                           check=False).stdout
    crit = [re.sub(r"[└─├│ ]+", " ", ln).strip() for ln in chain.splitlines()[2:12] if "@" in ln or "+" in ln]
    out = table(rows, ("stage", "time"))
    if slow:
        out += "\n\nSlowest services (they may start in parallel)\n" + table(slow, ("time", "unit"))
    if crit:
        out += "\n\nCritical chain (what the desktop waited for)\n" + "\n".join(crit)
    return out

RISKY_JOB = [
    (re.compile(r"(curl|wget)[^|;]*\|\s*(ba|z|da)?sh\b"), "downloads and runs code"),
    (re.compile(r"(^|\s)/(tmp|var/tmp|dev/shm)/"), "runs from a temp folder"),
    (re.compile(r"base64\s+(-d|--decode)"), "decodes hidden content"),
    (re.compile(r"\b(nc|ncat|socat)\b.*\s-e\s|/dev/tcp/"), "opens a shell over the network"),
    (re.compile(r"chmod\s+[0-7]*[2367]{1}[0-7]{0,2}\s+/|chmod\s+\+s"), "loosens permissions"),
]
CRON_TIME = re.compile(r"^(@\w+|(\S+\s+){4}\S+)\s+")

def _cron_jobs(raw: str, source: str, system: bool) -> list[tuple[str, str, str, str, str]]:
    rows = []
    for ln in raw.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#") or re.match(r"^[A-Za-z_]+\s*=", ln):
            continue
        m = CRON_TIME.match(ln)
        if not m:
            continue
        rest = ln[m.end():].strip()
        user = "-"
        if system:
            user, _, rest = rest.partition(" ")
        notes = ", ".join(why for rx, why in RISKY_JOB if rx.search(rest))
        rows.append((m.group(1).strip(), user, rest.strip()[:70], source, notes))
    return rows

@tool("scheduled-jobs", "almanac", "Scheduled jobs", "machine",
      "Everything that runs on a timer: cron tables and systemd timers, with jobs that download, hide or run from temp folders flagged")
def scheduled_jobs():
    import shutil
    import subprocess

    if os.name == "nt":
        raise ToolError("Windows keeps its jobs in Task Scheduler: run schtasks /query /fo list /v")
    rows = []
    for p in [Path("/etc/crontab"), *sorted(Path("/etc/cron.d").glob("*"))] if Path("/etc/cron.d").is_dir() else [Path("/etc/crontab")]:
        try:
            rows += _cron_jobs(p.read_text(errors="replace"), p.name, True)
        except OSError:
            continue
    if shutil.which("crontab"):
        mine = subprocess.run(["crontab", "-l"], capture_output=True, text=True, errors="replace", timeout=10, check=False).stdout
        rows += _cron_jobs(mine, "your crontab", False)
    periodic = []
    for period in ("hourly", "daily", "weekly", "monthly"):
        d = Path(f"/etc/cron.{period}")
        if d.is_dir():
            periodic += [(period, f.name) for f in sorted(d.iterdir()) if f.is_file() and not f.name.startswith(".")]
    timers = []
    if shutil.which("systemctl"):
        for scope in ([], ["--user"]):
            raw = subprocess.run(["systemctl", *scope, "list-timers", "--all", "--no-pager", "--no-legend"],
                                 capture_output=True, text=True, errors="replace", timeout=20, check=False).stdout
            for ln in raw.splitlines():
                units = re.findall(r"(\S+\.timer)\s+(\S+\.service)?", ln)
                if units:
                    nxt = re.match(r"\w{3} \d{4}-\d\d-\d\d \d\d:\d\d(:\d\d)?", ln.strip())
                    timers.append(("user" if scope else "system", units[0][0], units[0][1] or "-", nxt.group(0) if nxt else "inactive"))
    risky = sum(1 for r in rows if r[4])
    out = [f"{len(rows)} cron jobs, {len(periodic)} periodic scripts, {len(timers)} systemd timers · {risky} worth a look"]
    if rows:
        rows.sort(key=lambda r: not r[4])
        out.append("Cron\n" + table(rows, ("when", "user", "command", "from", "note")))
    if periodic:
        out.append("Periodic scripts\n" + table(periodic, ("every", "script")))
    if timers:
        out.append("systemd timers\n" + table(timers, ("scope", "timer", "runs", "next")))
    return "\n\n".join(out)

VIRTUAL_FS = {"proc", "sysfs", "devtmpfs", "devpts", "securityfs", "cgroup", "cgroup2", "pstore", "bpf", "debugfs", "tracefs", "configfs", "fusectl",
              "mqueue", "hugetlbfs", "autofs", "efivarfs", "binfmt_misc", "nsfs", "ramfs", "rpc_pipefs", "selinuxfs", "fuse.portal", "fuse.gvfsd-fuse", "squashfs", "overlay", "nsfs", "fuse.snapfuse"}

NETWORK_FS = {"cifs", "smb3", "nfs", "nfs4", "sshfs", "fuse.sshfs", "fuse.rclone", "davfs"}

@tool("mounts", "anchor", "Mounted file systems", "machine", "Every mounted disk, network share and tmpfs with read-only, noexec and nosuid flags, how full it is, and failed mounts")
def mounts(root="/"):
    if os.name == "nt":
        raise ToolError("This reads Linux /proc/mounts: on Windows use the terrain tool or Get-Volume")
    src = Path(root) / "proc/mounts"
    if not src.is_file():
        raise ToolError("No /proc/mounts here")
    rows, notes = [], []
    for ln in src.read_text(errors="replace").splitlines():
        parts = ln.split()
        if len(parts) < 4 or parts[2] in VIRTUAL_FS:
            continue
        dev, mnt, fs, opts = parts[0], parts[1].replace("\\040", " "), parts[2], set(parts[3].split(","))
        if fs == "tmpfs" and not mnt.startswith(("/tmp", "/dev/shm")):
            continue
        flags = [f for f in ("ro", "noexec", "nosuid", "nodev") if f in opts]
        full = ""
        if root == "/":
            try:
                st = os.statvfs(mnt)
                if st.f_blocks:
                    used = 1 - st.f_bavail / st.f_blocks
                    full = f"{used:.0%} of {size(st.f_blocks * st.f_frsize)}"
                    if used > 0.9 and "ro" not in opts:
                        notes.append(f"{mnt} is {used:.0%} full")
            except OSError:
                full = "not reachable"
                notes.append(f"{mnt} ({fs}) does not answer" + (": the share dropped?" if fs in NETWORK_FS else ""))
        rows.append((mnt[:40], fs, dev[-30:], " ".join(flags) or "rw", full))
        if "ro" in opts and fs in ("ext4", "btrfs", "xfs", "f2fs") and mnt in ("/", "/home", "/var"):
            notes.append(f"{mnt} is read-only: the kernel may have remounted it after disk errors (check dmesg)")
        if mnt in ("/tmp", "/dev/shm") and "noexec" not in opts:
            notes.append(f"{mnt} allows running programs (no noexec)")
        if fs in NETWORK_FS and "nosuid" not in opts:
            notes.append(f"{mnt} is a network share without nosuid")
    if root == "/":
        import shutil
        import subprocess

        if shutil.which("systemctl"):
            r = subprocess.run(["systemctl", "--failed", "--type=mount,automount", "--no-legend", "--plain", "--no-pager"], capture_output=True,
                               text=True, errors="replace", timeout=20, check=False)
            notes += [f"failed mount unit: {ln.split()[0]}" for ln in r.stdout.splitlines() if ln.strip()]
    out = f"{len(rows)} mounted file systems\n\n" + table(rows, ("mount point", "type", "device", "flags", "used"))
    return out + ("\n\n" + "\n".join(f"! {n}" for n in notes) if notes else "\n\nNothing unusual")

def _journal_summary(lines) -> str:
    units, prio, total = {}, Counter(), 0
    for ln in lines:
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        total += 1
        who = e.get("_SYSTEMD_UNIT") or e.get("_SYSTEMD_USER_UNIT") or e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or "kernel"
        msg = e.get("MESSAGE")
        msg = bytes(msg).decode("utf-8", "replace") if isinstance(msg, list) else str(msg or "")
        p = int(e.get("PRIORITY", 3))
        prio[p] += 1
        u = units.setdefault(who, [0, 3, ""])
        u[0] += 1
        u[1] = min(u[1], p)
        u[2] = msg.replace("\n", " ")[:90]
    if not total:
        return "No errors in this period"
    names = {0: "emergency", 1: "alert", 2: "critical", 3: "error"}
    rows = sorted(((w, c, names.get(p, "error"), m) for w, (c, p, m) in units.items()), key=lambda r: -r[1])
    head = f"{total} error messages from {len(units)} sources (" + ", ".join(f"{prio[k]} {names[k]}" for k in sorted(prio) if k in names) + ")\n\n"
    return head + table(rows[:40], ("source", "count", "worst", "last message"))

@tool("journal-errors", "grievances", "Error log summary", "machine", "Errors in the systemd journal grouped by service: how many, how bad, and the last message (this boot, the previous one or 24 hours)",
      choice("period", "Period", "this boot", "previous boot", "last 24 hours"))
def journal_errors(period):
    import shutil
    import subprocess

    if not shutil.which("journalctl"):
        raise ToolError("No journalctl here (systemd Linux only)")
    span = {"this boot": ["-b", "0"], "previous boot": ["-b", "-1"], "last 24 hours": ["--since", "-24h"]}[period]
    try:
        r = subprocess.run(["journalctl", *span, "-p", "3", "-o", "json", "--no-pager", "-n", "20000"],
                           capture_output=True, text=True, errors="replace", timeout=60)
    except subprocess.TimeoutExpired:
        raise ToolError("journalctl did not finish within 60 s") from None
    if r.returncode and not r.stdout:
        raise ToolError(r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "journalctl failed")
    out = _journal_summary(r.stdout.splitlines())
    if "-b" in span and os.geteuid() != 0 and "Hint" in r.stderr:
        out += "\n\n! Only your own and world-readable messages: add yourself to the systemd-journal group for all of them"
    return out

GPU_VENDORS = {"0x10de": "NVIDIA", "0x1002": "AMD", "0x8086": "Intel", "0x14e4": "Broadcom", "0x1af4": "virtio", "0x15ad": "VMware"}

def _nvidia_rows(gpus: str, apps: str) -> str:
    def val(x, unit=""):
        x = x.strip()
        return "-" if not x or x.startswith("[") else f"{float(x):.0f}{unit}" if re.fullmatch(r"[\d.]+", x) else x

    out = []
    for ln in gpus.strip().splitlines():
        f = [x.strip() for x in ln.split(",")]
        if len(f) < 10:
            continue
        name, drv, temp, util, used, total, draw, limit, fan, pstate = f[:10]
        mem = f"{val(used)} / {val(total)} MiB" + (f" ({float(used) / float(total) * 100:.0f}%)" if re.fullmatch(r"[\d.]+", used) and re.fullmatch(r"[\d.]+", total) and float(total) else "")
        out.append(table([("driver", drv), ("temperature", val(temp, " °C")), ("load", val(util, "%")), ("memory", mem),
                          ("power", val(draw, " W") + (f" of {val(limit, ' W')}" if val(limit) != "-" else "")), ("fan", val(fan, "%")),
                          ("state", pstate + (" (idle)" if pstate in ("P8", "P12") else " (full speed)" if pstate == "P0" else ""))], (name, "")))
    procs = [[x.strip() for x in ln.split(",")] for ln in apps.strip().splitlines() if ln.count(",") >= 2]
    if procs:
        out.append(table([(p[0], Path(p[1]).name or p[1], f"{val(p[2])} MiB") for p in sorted(procs, key=lambda p: -float(p[2]) if re.fullmatch(r"[\d.]+", p[2]) else 0)],
                         ("pid", "program", "GPU memory")))
    return "\n\n".join(out)

def _drm_cards() -> list[tuple[str, ...]]:
    rows = []
    for card in sorted(Path("/sys/class/drm").glob("card[0-9]*")):
        dev = card / "device"
        if "-" in card.name or not (dev / "vendor").exists():
            continue
        vendor = (dev / "vendor").read_text().strip()
        drv = (dev / "driver").resolve().name if (dev / "driver").exists() else "-"
        busy = (dev / "gpu_busy_percent").read_text().strip() + "%" if (dev / "gpu_busy_percent").exists() else "-"
        mem = "-"
        if (dev / "mem_info_vram_used").exists():
            u, t = (int((dev / f"mem_info_vram_{k}").read_text()) for k in ("used", "total"))
            mem = f"{u >> 20} / {t >> 20} MiB"
        temp = "-"
        for h in (dev / "hwmon").glob("hwmon*/temp1_input") if (dev / "hwmon").exists() else []:
            temp = f"{int(h.read_text()) / 1000:.0f} °C"
        screens = [c.name.split("-", 1)[1] for c in Path("/sys/class/drm").glob(card.name + "-*") if (c / "status").exists() and (c / "status").read_text().strip() == "connected"]
        rows.append((card.name, GPU_VENDORS.get(vendor, vendor), (dev / "device").read_text().strip(), drv, busy, mem, temp, ", ".join(screens) or "-"))
    return rows

@tool("gpu", "furnace", "Graphics cards", "machine", "Every GPU with its driver, load, memory, temperature, power and connected screens, plus which programs use NVIDIA memory")
def gpu():
    import shutil
    import subprocess

    parts = []
    if shutil.which("nvidia-smi"):
        try:
            q = ["nvidia-smi", "--format=csv,noheader,nounits"]
            g = subprocess.run(q + ["--query-gpu=name,driver_version,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,power.limit,fan.speed,pstate"],
                               capture_output=True, text=True, timeout=20)
            a = subprocess.run(q + ["--query-compute-apps=pid,process_name,used_memory"], capture_output=True, text=True, timeout=20)
            if g.returncode == 0 and g.stdout.strip():
                parts.append(_nvidia_rows(g.stdout, a.stdout))
            else:
                parts.append("! nvidia-smi failed: " + (g.stderr or g.stdout).strip().splitlines()[-1] if (g.stderr or g.stdout).strip() else "! nvidia-smi failed")
        except subprocess.TimeoutExpired:
            parts.append("! nvidia-smi did not answer within 20 s (the GPU may be asleep or the driver stuck)")
    if Path("/sys/class/drm").is_dir():
        cards = _drm_cards()
        if cards:
            parts.append(table(cards, ("card", "vendor", "id", "driver", "load", "memory", "temp", "screens")))
    if not parts:
        raise ToolError("No GPU information here (no nvidia-smi and no /sys/class/drm)")
    return "\n\n".join(parts)

@tool("swap", "ballast", "Swap and zram", "machine", "Swap devices and files, zram compression, swappiness, and which programs have memory pushed out to swap")
def swap():
    import psutil

    sm = psutil.swap_memory()
    rows = [("swap used", f"{size(sm.used)} of {size(sm.total)}" + (f" ({sm.percent:.0f}%)" if sm.total else "")), ("RAM free", size(psutil.virtual_memory().available))]
    sw = Path("/proc/sys/vm/swappiness")
    if sw.exists():
        rows.append(("swappiness", sw.read_text().strip() + "  (0-200; higher swaps sooner)"))
    parts = []
    swaps = Path("/proc/swaps")
    if swaps.exists():
        devs = [ln.split() for ln in swaps.read_text().splitlines()[1:] if ln.strip()]
        if devs:
            parts.append(table([(d[0], d[1], size(int(d[2]) * 1024), size(int(d[3]) * 1024), d[4]) for d in devs], ("device", "type", "size", "used", "priority")))
        elif not sm.total:
            parts.append("No swap at all: when RAM fills, the kernel kills programs.")
    zr = []
    for z in sorted(Path("/sys/block").glob("zram*")):
        try:
            st = (z / "mm_stat").read_text().split()
            algo = re.search(r"\[(\w+)\]", (z / "comp_algorithm").read_text())
            disk = int((z / "disksize").read_text())
        except OSError:
            continue
        orig, comp = int(st[0]), int(st[1])
        zr.append((z.name, algo.group(1) if algo else "?", size(disk), size(orig), size(comp), f"{orig / comp:.1f}x" if comp else "-"))
    if zr:
        parts.append(table(zr, ("zram", "algorithm", "size", "stored", "in RAM", "ratio")))
    procs = []
    for st in Path("/proc").glob("[0-9]*/status"):
        try:
            txt = st.read_text()
        except OSError:
            continue
        m = re.search(r"^VmSwap:\s+(\d+) kB", txt, re.M)
        if m and int(m.group(1)) > 0:
            name = re.search(r"^Name:\s+(.*)$", txt, re.M)
            procs.append((int(m.group(1)) * 1024, st.parent.name, name.group(1) if name else "?"))
    if procs:
        procs.sort(reverse=True)
        parts.append("Most swapped out\n" + table([(n, p, size(b)) for b, p, n in procs[:10]], ("program", "pid", "in swap")))
    return "\n\n".join([table(rows)] + parts)

@tool("deleted-open", "phantoms", "Deleted but open files", "machine", "Files that were deleted but a running program still holds open: their disk space only comes back when that program closes them")
def deleted_open(root="/"):
    if os.name == "nt":
        raise ToolError("This reads Linux /proc: Windows does not let you delete files that are open")
    proc = Path(root) / "proc"
    rows, total, denied, seen = [], 0, 0, set()
    for fd_dir in proc.glob("[0-9]*/fd"):
        try:
            fds = list(fd_dir.iterdir())
        except OSError:
            denied += 1
            continue
        pid = fd_dir.parent.name
        try:
            name = (fd_dir.parent / "comm").read_text().strip()
        except OSError:
            name = "?"
        for fd in fds:
            try:
                target = os.readlink(fd)
                if not target.endswith(" (deleted)") or target.startswith(("/memfd:", "/dev/", "/SYSV")):
                    continue
                st = fd.stat()
            except OSError:
                continue
            if not st.st_size or (st.st_dev, st.st_ino) in seen:
                continue
            seen.add((st.st_dev, st.st_ino))
            total += st.st_size
            rows.append((st.st_size, pid, name, target[:-10][:70]))
    rows.sort(reverse=True)
    if not rows:
        out = "No deleted files are being held open."
    else:
        out = f"{len(rows)} deleted files still take {size(total)}\n\n" + table([(size(s), p, n, t) for s, p, n, t in rows[:40]], ("size", "pid", "program", "file"))
        out += "\n\nRestart the program to free the space. Big logs: truncate with  : > /proc/PID/fd/N  instead."
    if denied:
        out += f"\n\n{denied} processes were not readable: run as root to see every program."
    return out

@tool("logins", "visitors", "Login history", "machine", "Who logged in to this machine, from where and when, reboots and crashes, from the login records (Linux)",
      choice("count", "Entries", "200", "50", "1000"))
def logins(count):
    import shutil
    import subprocess
    from collections import Counter

    if not shutil.which("last"):
        raise ToolError("This needs the last command (Linux, util-linux)")
    r = subprocess.run(["last", "-i", "-w", "--time-format", "iso", "-n", count], capture_output=True, text=True, errors="replace", timeout=30)
    if r.returncode:
        raise ToolError(r.stderr.strip().splitlines()[0] if r.stderr.strip() else "last failed")
    sessions, users, remote, reboots, crashes = [], Counter(), Counter(), 0, 0
    for ln in r.stdout.splitlines():
        parts = ln.split()
        if len(parts) < 4 or ln.startswith("wtmp"):
            continue
        user, rest = parts[0], parts[1:]
        if user == "reboot":
            reboots += 1
            continue
        tty, ip, start = rest[0], rest[1], rest[2]
        end = " ".join(rest[3:])
        if "crash" in end:
            crashes += 1
        users[user] += 1
        if ip not in ("0.0.0.0", "::"):
            remote[ip] += 1
        sessions.append((start[:16].replace("T", " "), user, tty, "local" if ip in ("0.0.0.0", "::") else ip,
                         "still here" if "still" in end else "crash" if "crash" in end else end.split("(")[-1].rstrip(")") if "(" in end else end))
    if not sessions:
        return "No logins recorded"
    out = table([("sessions", len(sessions)), ("users", ", ".join(f"{u} ({n})" for u, n in users.most_common())),
                 ("from the network", sum(remote.values())), ("reboots", reboots), ("sessions ended by a crash", crashes)])
    if remote:
        out += "\n\nRemote addresses\n" + table(remote.most_common(20), ("address", "logins"))
    return out + "\n\nRecent\n" + table(sessions[:40], ("start", "user", "terminal", "from", "length"))

@tool("package-history", "newcomers", "Package history", "machine", "What was installed, upgraded and removed lately, from the pacman or dpkg log (Linux)",
      choice("days", "Days back", "7", "1", "30", "365"), choice("show", "Show", "installed and removed", "everything"))
def package_history(days, show):
    import time
    from pathlib import Path

    since = time.strftime("%Y-%m-%d", time.localtime(time.time() - int(days) * 86400))
    rows = []
    pac, dpkg = Path("/var/log/pacman.log"), Path("/var/log/dpkg.log")
    if pac.is_file():
        rx = re.compile(r"^\[(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d)[^\]]*\] \[ALPM\] (installed|upgraded|removed|downgraded) (\S+) \((.*)\)$")
        for ln in pac.read_text(errors="replace").splitlines():
            if (m := rx.match(ln)) and m.group(1) >= since:
                rows.append((f"{m.group(1)} {m.group(2)}", m.group(3), m.group(4), m.group(5)))
    elif dpkg.is_file():
        for ln in dpkg.read_text(errors="replace").splitlines():
            p = ln.split()
            if len(p) >= 6 and p[2] in ("install", "upgrade", "remove", "purge") and p[0] >= since:
                rows.append((f"{p[0]} {p[1][:5]}", {"install": "installed", "upgrade": "upgraded", "remove": "removed", "purge": "removed"}[p[2]],
                             p[3].split(":")[0], f"{p[4]} -> {p[5]}"))
    else:
        raise ToolError("No pacman or dpkg log found (this works on Arch- and Debian-based Linux)")
    counts = {k: sum(1 for r in rows if r[1] == k) for k in ("installed", "upgraded", "downgraded", "removed")}
    if show != "everything":
        rows = [r for r in rows if r[1] in ("installed", "removed")]
    head = ", ".join(f"{n} {k}" for k, n in counts.items() if n) or "no changes"
    if not rows:
        return f"Since {since}: {head}"
    return f"Since {since}: {head}\n\n" + table(rows[::-1][:400], ("when", "what", "package", "version"))

@tool("kernel-modules", "cogs", "Kernel modules", "machine", "Loaded Linux kernel modules: memory, who uses them, out-of-tree and unsigned ones, unused ones",
      choice("sort", "Sort by", "size", "name", "users"))
def kernel_modules(sort):
    src = Path("/proc/modules")
    if not src.exists():
        raise ToolError("Kernel modules are only listed on Linux (/proc/modules)")
    mods = []
    for ln in src.read_text().splitlines():
        p = ln.split()
        if len(p) < 4:
            continue
        users = [u for u in p[3].split(",") if u and u != "-"]
        taint = Path("/sys/module", p[0], "taint")
        flags = taint.read_text().strip() if taint.exists() else ""
        mods.append((p[0], int(p[1]), int(p[2]), users, flags))
    if not mods:
        return "No loadable modules (everything is built into the kernel)"
    key = {"size": lambda m: -m[1], "name": lambda m: m[0], "users": lambda m: -m[2]}[sort]
    mods.sort(key=key)
    odd = [m for m in mods if set(m[4]) & set("OE")]
    idle = [m[0] for m in mods if m[2] == 0 and not m[3]]
    out = table([("loaded", len(mods)), ("memory", size(sum(m[1] for m in mods))), ("out-of-tree or unsigned", len(odd)), ("not in use", len(idle))])
    out += "\n\n" + table([(m[0], size(m[1]), m[2], ", ".join(m[3][:4]) + (" …" if len(m[3]) > 4 else "") or "–", m[4] or "–") for m in mods[:150]],
                          ("module", "memory", "refs", "used by", "taint"))
    if odd:
        out += "\n\nOut-of-tree (O) or unsigned (E): " + ", ".join(m[0] for m in odd)
    return out + "\n\nTaint letters: O = built outside the kernel tree, E = unsigned, P = proprietary licence."

@tool("open-files", "keyholes", "Open files", "machine", "Which processes hold the most open files and sockets, against their own limit and the system-wide one",
      choice("show", "Show", "top 30", "near the limit"))
def open_files(show):
    proc = Path("/proc")
    if not (proc / "self" / "fd").exists():
        raise ToolError("Open files are only counted on Linux (/proc)")
    rows, hidden = [], 0
    for p in proc.iterdir():
        if not p.name.isdigit():
            continue
        try:
            fds = list((p / "fd").iterdir())
            limit = next((ln.split()[3] for ln in (p / "limits").read_text().splitlines() if ln.startswith("Max open files")), "?")
            name = (p / "comm").read_text().strip()
        except (PermissionError, FileNotFoundError, ProcessLookupError):
            hidden += 1
            continue
        socks = 0
        for fd in fds:
            try:
                socks += os.readlink(fd).startswith("socket:")
            except OSError:
                pass
        pct = len(fds) * 100 // int(limit) if limit.isdigit() and int(limit) else 0
        rows.append((len(fds), name, int(p.name), socks, limit, pct))
    used, _, maximum = (Path("/proc/sys/fs/file-nr").read_text().split() + ["?", "?", "?"])[:3]
    rows.sort(reverse=True)
    if show == "near the limit":
        rows = [r for r in rows if r[5] >= 50]
    out = table([("open handles on the system", used), ("system limit", maximum), ("processes you can see", len(rows) if show == "top 30" else "–"),
                 ("processes of other users (hidden)", hidden)])
    if not rows:
        return out + "\n\nNo process is at half of its limit."
    return out + "\n\n" + table([(name, pid, n, s, lim, f"{pct}%") for n, name, pid, s, lim, pct in rows[:30]],
                                ("process", "pid", "open", "sockets", "limit", "used"))

@tool("stuck-processes", "limbo", "Stuck processes", "machine", "Zombie processes nobody collected and processes stuck waiting on disk or network (state D), with their parents",
      choice("show", "Show", "zombies and stuck", "zombies only"))
def stuck_processes(show):
    proc = Path("/proc")
    if not (proc / "self" / "stat").exists():
        raise ToolError("Process states are only read on Linux (/proc)")
    names, found = {}, []
    for p in proc.iterdir():
        if not p.name.isdigit():
            continue
        try:
            raw = (p / "stat").read_text()
        except OSError:
            continue
        name = raw[raw.find("(") + 1:raw.rfind(")")]
        state, ppid = raw[raw.rfind(")") + 2:].split()[:2]
        names[int(p.name)] = name
        if state == "Z" or (state == "D" and show == "zombies and stuck"):
            try:
                wchan = (p / "wchan").read_text().strip() or "–"
            except OSError:
                wchan = "–"
            found.append((state, int(p.name), name, int(ppid), wchan))
    if not found:
        return "No zombies" + ("" if show == "zombies only" else " and nothing stuck in state D") + "."
    rows = [("zombie" if s == "Z" else "stuck (D)", pid, n, f"{ppid} {names.get(ppid, '?')}", "–" if s == "Z" else w) for s, pid, n, ppid, w in sorted(found)]
    out = table(rows, ("state", "pid", "process", "parent", "waiting in"))
    if any(s == "Z" for s, *_ in found):
        out += "\n\nZombies cost almost nothing; restarting their parent clears them. Many from one parent means it never waits for its children."
    if any(s == "D" for s, *_ in found):
        out += "\n\nState D for long usually means a slow or lost disk or network mount (CIFS, NFS, USB)."
    return out

NETFS = {"cifs", "smb3", "nfs", "nfs4", "sshfs", "fuse.sshfs", "glusterfs", "davfs", "ceph", "9p"}

def _fstab_dev(dev: str) -> str:
    for pre in ("UUID=", "PARTUUID=", "LABEL=", "PARTLABEL="):
        if dev.startswith(pre):
            return pre[:-1]
    return "network" if dev.startswith("//") or re.match(r"[\w.-]+:/", dev) else dev

@tool("fstab", "bedrock", "fstab audit", "machine", "Checks /etc/fstab before the next boot: device names that can change, network shares that can hang the boot, passwords in the file, duplicate mount points",
      path("path", "fstab file", "/etc/fstab"))
def fstab(path):
    p = file(path, 1_000_000)
    rows, issues, seen = [], [], {}
    for no, raw in enumerate(p.read_text(errors="replace").splitlines(), 1):
        f = raw.split()
        if not f or f[0].startswith("#"):
            continue
        if len(f) < 4:
            issues.append(f"✗ line {no}: {len(f)} fields, a mount needs device, mount point, type and options")
            continue
        dev, mnt, typ, opts = f[0], f[1].replace("\\040", " "), f[2], f[3].split(",")
        o, kv = set(opts), dict(x.split("=", 1) for x in opts if "=" in x)
        shown = ",".join(f"{x.split('=')[0]}=***" if x.split("=")[0] in ("password", "pass") else x for x in opts)
        rows.append((mnt, typ, _fstab_dev(dev), shown if len(shown) <= 48 else shown[:47] + "…"))
        where = f"line {no} ({mnt})"
        if re.fullmatch(r"/dev/(sd[a-z]+|hd[a-z]+|vd[a-z]+|nvme\d+n\d+|mmcblk\d+)(p?\d+)?", dev):
            issues.append(f"! {where}: {dev} can change name when a disk or USB stick is added: use UUID= (blkid shows it)")
        if typ != "swap" and mnt in seen:
            issues.append(f"✗ {where}: this mount point is already on line {seen[mnt]}")
        seen.setdefault(mnt, no)
        if typ in NETFS:
            if not o & {"nofail", "noauto"}:
                issues.append(f"✗ {where}: network share without nofail: if the server is down, the boot waits or ends in emergency mode")
            if "_netdev" not in o and typ not in ("cifs", "smb3", "nfs", "nfs4"):
                issues.append(f"! {where}: add _netdev so it waits for the network")
            if kv.keys() & {"password", "pass"}:
                issues.append(f"✗ {where}: password written into fstab, which every user can read: move it to a credentials= file with mode 600")
            if cred := kv.get("credentials") or kv.get("cred"):
                try:
                    mode = Path(cred).stat().st_mode
                except OSError:
                    issues.append(f"! {where}: credentials file {cred} is missing")
                else:
                    if mode & 0o077:
                        issues.append(f"✗ {where}: credentials file {cred} is open to others ({oct(mode & 0o777)}): chmod 600")
        if mnt in ("/tmp", "/var/tmp", "/dev/shm") and not {"nosuid", "nodev"} <= o:
            issues.append(f"! {where}: add nosuid,nodev so files dropped there cannot gain rights")
    if not rows:
        raise ToolError("No mount lines in this file")
    return table(rows, header=("mount point", "type", "device", "options")) + "\n\n" + ("\n".join(issues) or "✓ Nothing to fix")


@tool("env-audit", "undercover", "Environment secrets", "machine",
      "Scan this process's environment variables for API keys, tokens and passwords, and for risky loader variables like LD_PRELOAD")
def env_audit():
    rows, issues = [], []
    for k, v in sorted(os.environ.items()):
        for rx, label in SECRETS:
            if rx.search(v) or (re.search(r"(?i)secret|token|passwd|password|credential|api[_-]?key|access[_-]?key", k) and "PUBLIC" not in k.upper() and len(v) >= 12):
                issues.append((k, label if rx.search(v) else "name looks sensitive", v[:6] + "…"))
                break
    for danger in ("LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "PERL5LIB", "NODE_OPTIONS"):
        if os.environ.get(danger):
            issues.append((danger, "code-loading variable: check it is not hijacked", os.environ[danger][:40]))
    rows = [(k, kind, val) for k, kind, val in issues]
    if not rows:
        return f"Scanned {len(os.environ)} variables: nothing secret-looking or risky."
    return f"Scanned {len(os.environ)} variables\n\n" + table(rows, ("variable", "why", "value"))


HISTORY_DANGER = [
    (re.compile(r"curl[^\n|]*\|\s*(ba)?sh"), "pipes a download straight into a shell"),
    (re.compile(r"wget[^\n|]*\|\s*(ba)?sh"), "pipes a download straight into a shell"),
    (re.compile(r"chmod\s+777"), "chmod 777 (world-writable)"),
    (re.compile(r"rm\s+-rf\s+/(?:\s|$)"), "rm -rf /"),
    (re.compile(r"base64\s+-d|base64\s+--decode"), "decodes base64 (often obfuscation)"),
    (re.compile(r"nc\s+-[a-z]*e|ncat.*-e|/dev/tcp/"), "reverse shell"),
    (re.compile(r"-----BEGIN"), "a private key was pasted"),
]


@tool("history-scan", "footprints", "Shell history scan", "machine",
      "Read your shell history files for passwords and tokens typed on the command line, and for risky commands (curl | sh, chmod 777, reverse shells)",
      choice("user", "Whose history", "me", "all users (needs sudo)"))
def history_scan(user):
    files = []
    homes = [Path.home()] if user == "me" else [Path(p) for p in ("/root", *Path("/home").glob("*"))]
    for h in homes:
        files += [h / n for n in (".bash_history", ".zsh_history", ".sh_history", ".histfile", ".python_history")]
    secrets, dangers, read = [], [], 0
    for f in files:
        if not f.is_file():
            continue
        try:
            lines = f.read_text(errors="replace").splitlines()
        except PermissionError:
            dangers.append((f.name, "no permission (try sudo)"))
            continue
        read += 1
        for no, ln in enumerate(lines, 1):
            for rx, label in SECRETS:
                if rx.search(ln):
                    secrets.append((f.name, label, ln.strip()[:50]))
            for rx, label in HISTORY_DANGER:
                if rx.search(ln):
                    dangers.append((f.name, f"{label}: {ln.strip()[:46]}"))
    if not read and not dangers:
        return "No shell history files found."
    out = [f"Read {read} history files"]
    if secrets:
        out.append("✗ Secrets typed on the command line (they sit in plaintext in your history)\n" + table(secrets[:40], ("file", "kind", "line")))
    if dangers:
        out.append("Risky commands\n" + table(dangers[:40], ("file", "what")))
    if len(out) == 1:
        out.append("Nothing secret or risky found.")
    return "\n\n".join(out)


RISKY_GROUPS = {"docker": "can mount the host root and become root (docker run -v /:/mnt)",
                "lxd": "can mount the host root through a container and become root",
                "disk": "raw access to every disk: can read /etc/shadow and any file",
                "sudo": "can run commands as root (with the user's password)", "wheel": "usually the sudo group",
                "adm": "can read most system logs", "shadow": "can read the password hashes",
                "video": "access to the framebuffer and camera", "kvm": "can run virtual machines",
                "wireshark": "can capture all network traffic", "root": "root group membership"}


@tool("user-groups", "cohort", "My groups", "machine",
      "The groups your account belongs to and which of them hand out dangerous power (docker, disk, sudo, shadow)")
def user_groups():
    if os.name == "nt":
        raise ToolError("Unix groups do not exist on Windows: run whoami /groups")
    import grp
    import pwd
    me = pwd.getpwuid(os.getuid()).pw_name
    gids = os.getgroups()
    names = []
    for g in gids:
        try:
            names.append(grp.getgrgid(g).gr_name)
        except KeyError:
            names.append(str(g))
    rows = [(n, RISKY_GROUPS.get(n, "")) for n in sorted(names)]
    risky = [n for n in names if n in RISKY_GROUPS]
    out = f"{me} is in {len(names)} groups\n\n" + table(rows, ("group", "what it grants"))
    if risky:
        out += "\n\n! Powerful groups: " + ", ".join(risky) + "\nMembership in any of these is close to root."
    return out


@tool("ld-preload", "understudy", "Library injection check", "machine",
      "Check the three ways a shared library can be force-loaded into programs: the LD_PRELOAD and LD_LIBRARY_PATH variables and the /etc/ld.so.preload file")
def ld_preload():
    rows, issues = [], []
    for var in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"):
        val = os.environ.get(var, "")
        rows.append((var, val or "(unset)"))
        if val:
            issues.append(f"! {var} is set to {val}: every program you run loads code from there")
    f = Path("/etc/ld.so.preload")
    if f.is_file():
        try:
            content = f.read_text(errors="replace").strip()
            rows.append(("/etc/ld.so.preload", content or "(empty)"))
            if content:
                issues.append(f"✗ /etc/ld.so.preload lists {content}: this loads into every process system-wide — a classic rootkit trick")
        except PermissionError:
            rows.append(("/etc/ld.so.preload", "exists, no permission"))
    else:
        rows.append(("/etc/ld.so.preload", "absent (good)"))
    return table(rows, ("mechanism", "value")) + "\n\n" + ("\n".join(issues) if issues else "✓ Nothing is force-loaded into your programs")


@tool("nfs-exports", "almshouse", "NFS exports audit", "machine",
      "Read /etc/exports and flag network shares that are open to everyone or let remote root stay root (no_root_squash)",
      path("path", "exports file", "/etc/exports"))
def nfs_exports(path):
    p = file(path, 1_000_000)
    rows, issues = [], []
    for no, raw in enumerate(p.read_text(errors="replace").splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split()
        share = parts[0]
        for client in parts[1:]:
            m = re.match(r"([^(]+)\(([^)]*)\)", client)
            host, opts = (m[1], m[2]) if m else (client, "")
            rows.append((share, host, opts[:40]))
            if host in ("*", ""):
                issues.append(f"✗ line {no}: {share} is exported to everyone (*)")
            if "no_root_squash" in opts:
                issues.append(f"✗ line {no}: {share} has no_root_squash — a remote root stays root on your files")
            if "insecure" in opts:
                issues.append(f"! line {no}: {share} allows connections from high ports (insecure)")
            if "rw" in opts.split(",") and host in ("*", ""):
                issues.append(f"✗ line {no}: {share} is world-writable over the network")
    if not rows:
        return "No exports defined."
    return table(rows, ("share", "client", "options")) + "\n\n" + ("\n".join(dict.fromkeys(issues)) if issues else "✓ No obviously open or root-trusting exports")


@tool("capabilities", "endowment", "File capabilities", "machine",
      "List programs that carry Linux file capabilities (getcap): a quieter route to extra power than SUID, and a privilege-escalation path worth checking", network=True)
def capabilities():
    out = call("getcap", ["-r", "/usr/bin", "/usr/sbin", "/bin", "/sbin"], timeout=60, ok_codes=(0, 1))
    rows, issues = [], []
    for ln in out.splitlines():
        m = re.match(r"(\S+)\s+(?:=|cap)(.*)", ln)
        if not m:
            continue
        pathname, caps = m[1], ln.split(None, 1)[1] if " " in ln else ""
        rows.append((pathname, caps[:50]))
        if "cap_setuid" in caps or "cap_sys_admin" in caps or "cap_dac_override" in caps or "+ep" in caps and "cap_net" not in caps:
            issues.append(f"! {pathname}: {caps.strip()} — can be abused to raise privileges (check GTFOBins)")
    if not rows:
        return "No files with capabilities found in the usual program directories."
    return table(rows, ("program", "capabilities")) + "\n\n" + ("\n".join(issues) if issues else "Only ordinary network capabilities seen.")


@tool("login-defs", "ordinance", "Login & password policy", "machine",
      "The machine's password-ageing and login rules from /etc/login.defs: maximum age, minimum length, hashing rounds, and whether they meet common baselines")
def login_defs():
    p = Path("/etc/login.defs")
    if not p.is_file():
        return "/etc/login.defs not found (not a typical Linux system)."
    vals = {}
    for ln in p.read_text(errors="replace").splitlines():
        ln = ln.strip()
        if ln and not ln.startswith("#"):
            parts = ln.split(None, 1)
            if len(parts) == 2:
                vals[parts[0]] = parts[1].strip()
    checks = [("PASS_MAX_DAYS", vals.get("PASS_MAX_DAYS", "?"), lambda v: v.isdigit() and int(v) <= 365, "should be 365 or less"),
              ("PASS_MIN_DAYS", vals.get("PASS_MIN_DAYS", "?"), lambda v: v.isdigit() and int(v) >= 1, "should be at least 1"),
              ("UID_MIN", vals.get("UID_MIN", "?"), lambda v: True, ""),
              ("ENCRYPT_METHOD", vals.get("ENCRYPT_METHOD", "?"), lambda v: v in ("SHA512", "YESCRYPT"), "should be SHA512 or YESCRYPT")]
    rows, issues = [], []
    for name, val, ok, why in checks:
        good = ok(val)
        rows.append((name, val, "ok" if good else "weak"))
        if not good and why:
            issues.append(f"! {name}={val}: {why}")
    return table(rows, ("setting", "value", "verdict")) + "\n\n" + ("\n".join(issues) if issues else "✓ Meets the common baselines")


@tool("docker-socket", "hatch", "Docker socket exposure", "machine",
      "Check whether the Docker socket is present and whether your account can use it — access to it is effectively root on the host")
def docker_socket():
    sock = Path("/var/run/docker.sock")
    if not sock.exists():
        return "No /var/run/docker.sock — the Docker daemon socket is not present here."
    st = sock.stat()
    writable = os.access(sock, os.W_OK)
    rows = [("socket", str(sock)), ("your access", "read+write" if writable else "no write access"),
            ("mode", oct(st.st_mode & 0o777))]
    out = table(rows)
    if writable:
        out += ("\n\n✗ Your account can talk to the Docker daemon. That is root-equivalent:\n"
                "  docker run -v /:/host --rm -it alpine chroot /host sh\n"
                "Remove yourself from the docker group if you do not need it.")
    else:
        out += "\n\nYou cannot write to the socket directly (good). Anyone who can is root-equivalent."
    return out


@tool("tmp-sticky", "flypaper", "World-writable directories", "machine",
      "Check that shared writable directories (/tmp, /var/tmp, /dev/shm) have the sticky bit so users cannot delete each other's files, and flag any that do not")
def tmp_sticky():
    if os.name == "nt":
        raise ToolError("The sticky bit is a Unix feature; Windows uses ACLs instead")
    rows, issues = [], []
    for d in ("/tmp", "/var/tmp", "/dev/shm", "/run/lock"):
        p = Path(d)
        if not p.exists():
            continue
        mode = p.stat().st_mode
        ww = bool(mode & stat.S_IWOTH)
        sticky = bool(mode & stat.S_ISVTX)
        rows.append((d, oct(mode & 0o7777), "sticky" if sticky else "NO sticky bit"))
        if ww and not sticky:
            issues.append(f"✗ {d} is world-writable without the sticky bit — any user can delete others' files")
    return table(rows, ("directory", "mode", "sticky bit")) + ("\n\n" + "\n".join(issues) if issues else "\n\n✓ All have the sticky bit")


@tool("sshd-audit", "doorman", "SSH server config audit", "machine",
      "Read the SSH daemon's config and flag the weak settings — root login, password login, empty passwords, agent and X11 forwarding",
      path("path", "sshd_config", "/etc/ssh/sshd_config"))
def sshd_audit(path):
    p = Path(path)
    if not p.is_file():
        raise ToolError(f"{path} not found")
    cfg = {}
    try:
        text_data = p.read_text(errors="replace")
    except PermissionError:
        raise ToolError(f"No permission to read {path} (try sudo)") from None
    for ln in text_data.splitlines():
        ln = ln.strip()
        if ln and not ln.startswith("#"):
            parts = ln.split(None, 1)
            if len(parts) == 2:
                cfg[parts[0].lower()] = parts[1].strip()
    checks = [("permitrootlogin", "no", "root should not log in over SSH directly"),
              ("passwordauthentication", "no", "prefer keys; passwords invite brute force"),
              ("permitemptypasswords", "no", "empty passwords must never be allowed"),
              ("x11forwarding", "no", "X11 forwarding widens the attack surface"),
              ("allowtcpforwarding", "no", "disable unless you need tunnels")]
    rows, issues = [], []
    for key, want, why in checks:
        val = cfg.get(key, "(default)")
        ok = val.lower() == want or (val == "(default)" and key in ("permitemptypasswords", "passwordauthentication"))
        rows.append((key, val, "ok" if ok else "review"))
        if not ok and val != "(default)":
            issues.append(f"! {key} = {val}: {why}")
    return table(rows, ("setting", "value", "verdict")) + ("\n\n" + "\n".join(issues) if issues else "\n\n✓ No weak settings found")


RC_DANGER = [
    (re.compile(r"curl[^\n|]*\|\s*(ba)?sh"), "runs a downloaded script"),
    (re.compile(r"\bPATH=\s*\.(:|\s|$)"), "puts the current directory first in PATH (hijackable)"),
    (re.compile(r"\bPATH=[^\n]*:\.(:|\s|$)"), "puts the current directory in PATH"),
    (re.compile(r"alias\s+(sudo|ls|cd|ssh)="), "aliases a common command (could be a trap)"),
    (re.compile(r"\beval\b.*\$\("), "evaluates command output"),
    (re.compile(r"LD_PRELOAD="), "forces a library into every program"),
]


@tool("shell-rc-audit", "incantation", "Shell startup file audit", "machine",
      "Scan your shell startup files (.bashrc, .zshrc, .profile) for the tricks malware and pranksters leave behind — PATH hijacks, command aliases, piped downloads",
      choice("who", "Whose files", "me", "all users (needs sudo)"))
def shell_rc_audit(who):
    homes = [Path.home()] if who == "me" else [Path("/root")] + sorted(Path("/home").glob("*"))
    names = (".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".profile", ".bash_aliases", ".zshenv")
    findings, read = [], 0
    for h in homes:
        for n in names:
            f = h / n
            if not f.is_file():
                continue
            try:
                lines = f.read_text(errors="replace").splitlines()
            except PermissionError:
                continue
            read += 1
            for ln in lines:
                for rx, label in RC_DANGER:
                    if rx.search(ln):
                        findings.append((f"{h.name}/{n}", f"{label}: {ln.strip()[:46]}"))
    if not read:
        return "No shell startup files found."
    if not findings:
        return f"Read {read} startup files: nothing suspicious."
    return f"Read {read} startup files\n\n" + table(findings[:40], ("file", "finding"))

@tool("env-get", "lookup", "Environment variable", "machine",
      "Show the value of an environment variable; list entries separately when it is a PATH-style list",
      line("name", "Variable", "PATH"))
def env_get(name):
    var = required(name, "variable").strip()
    val = os.environ.get(var)
    if val is None:
        return f"{var} is not set"
    if os.pathsep in val:
        parts = val.split(os.pathsep)
        return f"{var} ({len(parts)} entries):\n" + "\n".join(parts)
    return f"{var} = {val}"


@tool("unit-parse", "blueprint", "Parse a systemd unit", "machine",
      "Parse a systemd unit file's text into its sections and keys",
      text("data", "Unit file text", "[Unit]\nDescription=Demo\n\n[Service]\nExecStart=/bin/true\nRestart=always"))
def unit_parse(data):
    section, out = None, []
    rows = 0
    for raw in required(data, "unit text").splitlines():
        ln = raw.strip()
        if not ln or ln.startswith(("#", ";")):
            continue
        if ln.startswith("[") and ln.endswith("]"):
            section = ln[1:-1]
            out.append(f"[{section}]")
        elif "=" in ln and section:
            k, v = ln.split("=", 1)
            out.append(f"  {k.strip()} = {v.strip()}")
            rows += 1
    if not out:
        raise ToolError("No unit sections found")
    return "\n".join(out)


@tool("hosts-parse", "tenancy", "Parse a hosts file", "machine",
      "Parse the text of a hosts file into IP/hostname entries and flag duplicate hostnames",
      text("data", "hosts file text", "127.0.0.1 localhost\n192.168.1.5 nas nas.local\n192.168.1.5 printer"))
def hosts_parse(data):
    from collections import Counter
    rows, names = [], Counter()
    for raw in required(data, "hosts text").splitlines():
        ln = raw.split("#", 1)[0].strip()
        if not ln:
            continue
        parts = ln.split()
        if len(parts) < 2:
            continue
        ip, hostnames = parts[0], parts[1:]
        for h in hostnames:
            names[h] += 1
        rows.append((ip, " ".join(hostnames)))
    if not rows:
        raise ToolError("No host entries found")
    dupes = [h for h, c in names.items() if c > 1]
    out = table(rows, ("address", "hostnames"))
    if dupes:
        out += "\n\n⚠ duplicate hostnames: " + ", ".join(sorted(dupes))
    return out


@tool("whoami", "selfie", "Who and where am I", "machine",
      "Show the current user, process, working directory and Python runtime",
      network=False)
def whoami():
    import getpass
    import sys
    rows = [("user", getpass.getuser()), ("host", socket.gethostname()),
            ("pid", os.getpid()), ("cwd", os.getcwd()),
            ("platform", f"{platform.system()} {platform.release()}"),
            ("python", sys.version.split()[0])]
    if hasattr(os, "getuid"):
        rows.insert(1, ("uid/gid", f"{os.getuid()}/{os.getgid()}"))
    return table(rows)


@tool("signal-list", "flare", "POSIX signals", "machine",
      "List the signals this platform knows, with their numbers",
      line("filter", "Name contains (optional)", ""))
def signal_list(filter):
    import signal
    needle = filter.strip().upper()
    rows = []
    for s in sorted(signal.Signals, key=lambda x: x.value):
        if needle and needle not in s.name:
            continue
        rows.append((s.value, s.name))
    if not rows:
        raise ToolError(f"No signals matching '{filter}'")
    return table(rows, ("number", "name"))


@tool("exit-code", "tombstone", "Explain an exit code", "machine",
      "Explain what a process exit code means — application error, signal termination or shell convention",
      line("code", "Exit code", "137"))
def exit_code(code):
    n = number(code, "exit code", 0, 255)
    if n == 0:
        meaning = "success"
    elif n == 126:
        meaning = "command found but not executable (permission or not a binary)"
    elif n == 127:
        meaning = "command not found"
    elif n == 130:
        meaning = "terminated by Ctrl-C (SIGINT, 128+2)"
    elif n == 143:
        meaning = "terminated by SIGTERM (128+15)"
    elif 129 <= n <= 165:
        sig = n - 128
        common = {1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 6: "SIGABRT", 8: "SIGFPE",
                  9: "SIGKILL", 11: "SIGSEGV", 13: "SIGPIPE", 15: "SIGTERM"}
        name = common.get(sig)
        if not name:
            try:
                import signal
                name = signal.Signals(sig).name
            except (ValueError, ImportError):
                name = f"signal {sig}"
        meaning = f"killed by {name} (128+{sig})"
    else:
        meaning = "application-defined error"
    return f"exit code {n}\n{meaning}"


def _sysread(p: Path) -> str:
    try:
        return p.read_text().strip()
    except OSError:
        return ""


@tool("cpu-freq", "governor", "CPU frequency", "machine",
      "Current, minimum and maximum clock of every core, the frequency governor, energy preference and turbo state")
def cpu_freq():
    base = Path("/sys/devices/system/cpu")
    cores = sorted(base.glob("cpu[0-9]*/cpufreq"), key=lambda p: int(p.parent.name[3:]))
    if not cores:
        import psutil
        f = psutil.cpu_freq()
        if not f:
            raise ToolError("The system does not report CPU frequencies")
        return f"current {f.current:.0f} MHz · min {f.min:.0f} MHz · max {f.max:.0f} MHz"
    mhz = lambda s: f"{int(s) // 1000}" if s.isdigit() else "?"
    rows = [(c.parent.name, mhz(_sysread(c / "scaling_cur_freq")), mhz(_sysread(c / "scaling_min_freq")),
             mhz(_sysread(c / "scaling_max_freq")), mhz(_sysread(c / "cpuinfo_max_freq")), _sysread(c / "scaling_governor") or "?",
             _sysread(c / "energy_performance_preference") or "–") for c in cores]
    boost = _sysread(base / "cpufreq/boost")
    no_turbo = _sysread(base / "intel_pstate/no_turbo")
    turbo = "on" if boost == "1" or no_turbo == "0" else "off" if boost == "0" or no_turbo == "1" else "unknown"
    driver = _sysread(cores[0] / "scaling_driver") or "?"
    return (f"driver: {driver} · turbo/boost: {turbo}\n\n" +
            table(rows, ("cpu", "now MHz", "min", "max", "hw max", "governor", "energy pref")))


@tool("locale-info", "dialect", "Language and region", "machine",
      "Locale variables, character encoding, time zone and keyboard layout this session runs with")
def locale_info():
    import locale
    import time as _t
    rows = [(k, os.environ[k]) for k in ("LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_TIME", "LC_NUMERIC", "LC_MONETARY", "TZ")
            if os.environ.get(k)]
    rows.append(("python locale", ".".join(filter(None, locale.getlocale())) or "C"))
    rows.append(("encoding", locale.getpreferredencoding(False)))
    zone = ""
    lt = Path("/etc/localtime")
    if lt.is_symlink():
        zone = str(lt.resolve()).split("zoneinfo/")[-1]
    rows.append(("time zone", f"{zone or _t.tzname[0]} (UTC{_t.strftime('%z')})"))
    for k in ("XKB_DEFAULT_LAYOUT", "XKB_DEFAULT_VARIANT"):
        if os.environ.get(k):
            rows.append((k.lower(), os.environ[k]))
    for ln in _sysread(Path("/etc/vconsole.conf")).splitlines() + _sysread(Path("/etc/locale.conf")).splitlines():
        if "=" in ln and not ln.startswith("#"):
            k, v = ln.split("=", 1)
            rows.append((f"system {k.strip()}", v.strip().strip('"')))
    if os.environ.get("LC_ALL"):
        rows.append(("note", "LC_ALL overrides every other LC_* and LANG"))
    return table(rows, ("setting", "value"))
