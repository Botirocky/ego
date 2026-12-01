import re
import time
from pathlib import Path, PurePosixPath

from ..flipper import Flipper, local_md5
from ..state import OUTPUT
from ..tool import ToolError, choice, file, folder, line, path, required, size, table, tool

ROOTS = ("/ext", "/int", "/any")
LIMIT = 500_000_000


def _remote(value: str, what: str = "Flipper path") -> str:
    p = required(value, what).replace("\\", "/")
    if not p.startswith("/"):
        p = "/ext/" + p
    p = str(PurePosixPath(p))
    if ".." in PurePosixPath(p).parts or not p.startswith(ROOTS) or '"' in p:
        raise ToolError(f"{what} must be under /ext or /int, without .. or quotes")
    return p


def _connect(port: str) -> Flipper:
    return Flipper(port)


@tool("flipper-info", "dolphin", "Flipper status", "flipper", "Firmware, hardware, battery and SD card of a Flipper Zero on USB",
      line("port", "Port (empty: find it)"))
def flipper_info(port):
    with _connect(port) as f:
        d = f.pairs("device_info")
        p = f.pairs("info power")
        if not any(k.startswith(("charge", "gauge", "battery")) for k in p):
            p = f.pairs("power info")
        sd = f.command("storage info /ext")
        up = f.command("uptime")
        clock = f.command("date")

    def g(src, *keys):
        return next((src[k] for k in keys if src.get(k)), "–")

    fw = " ".join(x for x in (g(d, "firmware_origin_fork"), g(d, "firmware_version"), f"({g(d, 'firmware_branch')})") if x != "–")
    rows = [("port", f.port), ("name", g(d, "hardware_name")), ("firmware", fw or "–"),
            ("built", g(d, "firmware_build_date")), ("commit", g(d, "firmware_commit")),
            ("hardware", f"{g(d, 'hardware_model')} v{g(d, 'hardware_ver')} · region {g(d, 'hardware_region_provisioned', 'hardware_region')}"),
            ("radio stack", f"{g(d, 'radio_stack_major')}.{g(d, 'radio_stack_minor')} ({g(d, 'radio_stack_type')})"),
            ("battery", f"{g(p, 'charge.level', 'charge_level')} %"),
            ("voltage", f"{g(p, 'battery.voltage', 'gauge.voltage', 'battery_voltage')} mV"), ("temperature", f"{g(p, 'battery.temp', 'battery_temp')} °C"),
            ("battery health", f"{g(p, 'battery.health', 'battery_health')} %"), ("charging", g(p, "charge.state", "charge_state"))]
    m = re.search(r"(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)", clock)
    if m:
        from datetime import datetime

        drift = (datetime(*map(int, m.groups())) - datetime.now()).total_seconds()
        rows.append(("clock", f"{m.group(0)} ({'in sync' if abs(drift) < 5 else f'{drift:+.0f} s from this computer'})"))
    rows.append(("uptime", "– (an app is open on the Flipper)" if "cannot be run" in up else up.removeprefix("Uptime:").strip() or "–"))
    total = re.search(r"(\d+)KiB total", sd)
    free = re.search(r"(\d+)KiB free", sd)
    if total and free:
        t, fr = int(total.group(1)) * 1024, int(free.group(1)) * 1024
        rows.append(("SD card", f"{size(t - fr)} used of {size(t)}, {size(fr)} free"))
    else:
        rows.append(("SD card", sd.splitlines()[0] if sd else "–"))
    return table(rows)


@tool("flipper-files", "burrow", "Flipper files", "flipper", "Browse the Flipper's SD card: folders and files with sizes",
      line("path", "Flipper folder", "/ext"), line("port", "Port (empty: find it)"))
def flipper_files(path, port):
    p = _remote(path, "folder")
    with _connect(port) as f:
        entries = f.listdir(p)
    if not entries:
        return f"{p} is empty"
    dirs = sorted(e for e in entries if e[0] == "dir")
    files = sorted((e for e in entries if e[0] == "file"), key=lambda e: e[1].lower())
    rows = [(f"{n}/", "") for _, n, _ in dirs] + [(n, size(s)) for _, n, s in files]
    return f"{p} · {len(dirs)} folders, {len(files)} files, {size(sum(s for *_, s in files))}\n\n" + table(rows, ("name", "size"))


def _walk(f: Flipper, root: str, limit: int = 5000):
    stack, found = [root], []
    while stack:
        d = stack.pop()
        for kind, name, n in f.listdir(d):
            full = f"{d.rstrip('/')}/{name}"
            if kind == "dir":
                stack.append(full)
            else:
                found.append((full, n))
                if len(found) > limit:
                    raise ToolError(f"More than {limit} files, pick a narrower folder")
    return found


@tool("flipper-backup", "stash", "Flipper backup", "flipper", "Copies a Flipper folder to this computer and checks every file with MD5",
      line("path", "Flipper folder", "/ext"), folder("target", "Save into", str(OUTPUT.parent / "flipper-backup")),
      choice("mode", "Mode", "new and changed only", "fresh dated copy"), line("port", "Port (empty: find it)"))
def flipper_backup(path, target, mode, port):
    p = _remote(path, "folder")
    root = Path(required(target, "target")).expanduser()
    mirror = mode == "new and changed only"
    dest = root / "mirror" / p.strip("/") if mirror else root / time.strftime("%Y%m%d-%H%M%S")
    t0, copied, bad, total, same = time.monotonic(), 0, [], 0, 0
    with _connect(port) as f:
        files = _walk(f, p)
        if mirror:
            todo = []
            for remote, n in files:
                local = dest.joinpath(*PurePosixPath(remote).relative_to(p).parts)
                if local.is_file() and local.stat().st_size == n and local_md5(local.read_bytes()) == f.md5(remote):
                    same += 1
                else:
                    todo.append((remote, n))
            files = todo
        need = sum(n for _, n in files)
        if need > LIMIT:
            hours = need / 130_000 / 3600
            raise ToolError(f"{len(files)} files, {size(need)}: over USB that takes about {hours:.1f} hours. "
                            f"Back up a narrower folder (e.g. /ext/subghz), or copy the SD card in a card reader")
        for remote, _ in files:
            data = f.read(remote)
            rel = PurePosixPath(remote).relative_to(p)
            local = dest.joinpath(*rel.parts)
            local.parent.mkdir(parents=True, exist_ok=True)
            local.write_bytes(data)
            total += len(data)
            if local_md5(data) != f.md5(remote):
                bad.append(remote)
            copied += 1
    secs = time.monotonic() - t0
    out = (f"{copied} files, {size(total)} copied to {dest} in {secs:.0f} s ({size(total / max(secs, 0.001))}/s)"
           + (f", {same} unchanged skipped" if mirror else "") + "\n"
           f"MD5 check: {'all match' if not bad else f'{len(bad)} differ'}")
    if bad:
        out += "\n" + "\n".join(f"! {b}" for b in bad[:50])
    return out


@tool("flipper-apps", "hatchery", "Flipper apps", "flipper", "Installed apps (.fap) by category, with sizes",
      line("port", "Port (empty: find it)"))
def flipper_apps(port):
    with _connect(port) as f:
        cats = [(n, [(a, s) for k, a, s in f.listdir(f"/ext/apps/{n}") if k == "file" and a.endswith(".fap")])
                for k, n, _ in f.listdir("/ext/apps") if k == "dir"]
    cats = sorted((c for c in cats if c[1]), key=lambda c: c[0].lower())
    if not cats:
        return "No apps in /ext/apps"
    count = sum(len(a) for _, a in cats)
    out = [f"{count} apps in {len(cats)} categories, {size(sum(s for _, a in cats for _, s in a))}"]
    for name, apps in cats:
        out.append(f"\n{name} ({len(apps)})")
        out += [f"  {a.removesuffix('.fap'):<34} {size(s):>9}" for a, s in sorted(apps, key=lambda x: x[0].lower())]
    return "\n".join(out)


@tool("flipper-log", "whisper", "Flipper log", "flipper", "Records what the Flipper logs for a few seconds, for chasing app or radio problems",
      line("seconds", "Seconds", "10"), choice("level", "Level", "info", "debug", "warn", "error", "trace"), line("port", "Port (empty: find it)"))
def flipper_log(seconds, level, port):
    from ..tool import number

    secs = number(seconds, "Seconds", 1, 120)
    with _connect(port) as f:
        f.timeout = secs + 8
        raw = f.log(secs, level)
    lines = [x for x in raw.replace("\r", "").split("\n") if x.strip() and x.strip() != f"log {level}" and not x.startswith(("Current log level", "Use <log", "Press CTRL+C"))]
    return f"{len(lines)} lines in {secs} s at {level}\n\n" + ("\n".join(lines[-2000:]) if lines else "(nothing was logged)")


@tool("flipper-upload", "parcel", "Flipper upload", "flipper", "Sends a file from this computer to the Flipper and verifies it with MD5",
      path("source", "File"), line("folder", "Flipper folder", "/ext"),
      choice("existing", "If it exists", "keep it", "replace it"), line("port", "Port (empty: find it)"))
def flipper_upload(source, folder, existing, port):
    src = file(source, 50_000_000)
    target = _remote(f"{_remote(folder, 'folder')}/{src.name}")
    data = src.read_bytes()
    t0 = time.monotonic()
    with _connect(port) as f:
        if f.exists(target):
            if existing == "keep it":
                raise ToolError(f"{target} already exists on the Flipper (choose 'replace it' to overwrite)")
            f.check(f.command(f'storage remove "{target}"'), target)
        f.command(f'storage mkdir "{PurePosixPath(target).parent}"')
        f.write(target, data)
        same = f.md5(target) == local_md5(data)
    secs = time.monotonic() - t0
    return f"{src.name} → {target}\n{size(len(data))} in {secs:.1f} s · MD5 {'matches' if same else 'DIFFERS, upload again'}"


SKIP = {"RAW_Data", "data"}


def _parse(text: str) -> list[dict[str, str]]:
    blocks, cur = [], {}
    for raw in text.splitlines():
        k, sep, v = raw.strip().partition(":")
        if raw.strip().startswith("#") or not sep:
            continue
        k, v = k.strip(), v.strip()
        if k == "RAW_Data" and k in cur:
            cur[k] += " " + v
        elif k == "name" and ("name" in cur or "Filetype" in cur):
            blocks.append(cur)
            cur = {k: v}
        else:
            cur[k] = v
    if cur:
        blocks.append(cur)
    return blocks


def describe(text: str, name: str = "") -> str:
    blocks = _parse(text)
    if not blocks or "Filetype" not in blocks[0]:
        raise ToolError("Not a Flipper Format file (no Filetype line)")
    head = blocks[0]
    kind = head["Filetype"]
    rows = [("file", name or "–"), ("type", f"{kind} · version {head.get('Version', '?')}")]
    if "SubGhz" in kind:
        if head.get("Frequency", "").isdigit():
            rows.append(("frequency", f"{int(head['Frequency']) / 1e6:.2f} MHz"))
        rows += [(k.lower(), head[k]) for k in ("Preset", "Protocol", "Bit", "Key", "TE", "Repeat") if head.get(k)]
        raw = [int(x) for x in re.findall(r"-?\d+", head.get("RAW_Data", ""))]
        if raw:
            rows += [("samples", f"{len(raw):,}"), ("length", f"{sum(map(abs, raw)) / 1e6:.2f} s"),
                     ("shortest pulse", f"{min(map(abs, raw))} µs")]
        return table(rows)
    if "IR" in kind:
        signals = [b for b in blocks if b.get("name")]
        rows.append(("signals", len(signals)))
        out = table(rows)
        if signals:
            sig = [(b["name"], b.get("type", "?"), b.get("protocol", f"{b.get('frequency', '?')} Hz raw" if b.get("type") == "raw" else "–"),
                    b.get("address", ""), b.get("command", "")) for b in signals[:200]]
            out += "\n\n" + table(sig, ("button", "type", "protocol", "address", "command"))
        return out
    pages = [k for k in head if re.fullmatch(r"(Page|Block) \d+", k)]
    rows += [(k.lower(), v) for k, v in head.items() if k not in ("Filetype", "Version", *pages, *SKIP) and len(v) < 200]
    if pages:
        unread = sum(1 for k in pages if "??" in head[k])
        rows.append((f"{pages[0].split()[0].lower()}s", f"{len(pages)} ({unread} not read)"))
    return table(rows[:60])


@tool("flipper-file", "scroll", "Flipper file reader", "flipper", "Explains .sub, .ir, .nfc, .rfid and .ibtn files, local or on the Flipper",
      line("path", "Local file, or a Flipper path like /ext/subghz/x.sub"), line("port", "Port (only for Flipper paths)"))
def flipper_file(path, port):
    p = required(path, "file")
    local = Path(p).expanduser()
    if local.is_file():
        return describe(file(str(local), 20_000_000).read_text(errors="replace"), local.name)
    if p.startswith(ROOTS):
        remote = _remote(p)
        with _connect(port) as f:
            data = f.read(remote)
        return describe(data.decode(errors="replace"), remote)
    raise ToolError(f"No such file: {p}")


PRESETS = {"Ook270Async": "AM, 270 kHz", "Ook650Async": "AM, 650 kHz", "2FSKDev238Async": "FM, 2.38 kHz", "2FSKDev476Async": "FM, 47.6 kHz",
           "Custom": "custom register set"}


def _ff_blocks(text_: str) -> tuple[dict, list[dict]]:
    head, blocks, cur = {}, [], None
    for ln in text_.splitlines():
        if ln.strip() == "#":
            cur = {}
            blocks.append(cur)
            continue
        k, sep, v = ln.partition(":")
        if not sep:
            continue
        k, v = k.strip().lower(), v.strip()
        target = cur if cur is not None else head
        target[k] = target[k] + " " + v if k in target and k in ("raw_data", "data") else v
    return head, blocks


@tool("flipper-signal", "relay", "Flipper signal file", "flipper", "Read a saved .sub, .ir, .rfid, .nfc or .ibtn file on this computer: frequency, protocol, buttons, card type, no Flipper needed",
      path("path", "Flipper file"))
def flipper_signal(path):
    p = file(path, 20_000_000)
    head, blocks = _ff_blocks(p.read_text(errors="replace"))
    kind = head.get("filetype", "")
    if not kind.startswith("Flipper") and kind != "IR signals file" and "IR" not in kind:
        raise ToolError("Not a Flipper file (no 'Filetype: Flipper ...' line)")
    rows = [("file type", kind), ("format version", head.get("version", "?"))]
    if "SubGhz" in kind:
        f = int(head.get("frequency", "0") or 0)
        preset = head.get("preset", "").replace("FuriHalSubGhzPreset", "")
        rows += [("frequency", f"{f / 1e6:.3f} MHz"), ("modulation", PRESETS.get(preset, preset or "?")), ("protocol", head.get("protocol", "?"))]
        if head.get("protocol") == "RAW":
            pulses = [int(x) for x in head.get("raw_data", "").split() if re.fullmatch(r"-?\d+", x)]
            rows += [("pulses", len(pulses)), ("length", f"{sum(abs(x) for x in pulses) / 1e6:.2f} s"),
                     ("shortest pulse", f"{min((abs(x) for x in pulses), default=0)} µs")]
        else:
            rows += [("bits", head.get("bit", "?")), ("key", head.get("key", "?")), ("pulse length (TE)", f"{head['te']} µs" if "te" in head else "?")]
        band = ("433 MHz ISM, licence-free in the EU" if 433.05e6 <= f <= 434.79e6 else "868 MHz SRD, licence-free in the EU" if 863e6 <= f <= 870e6
                else "315 MHz: US band, not allowed to transmit in the EU" if 314e6 <= f <= 316e6 else "check local rules before transmitting")
        rows.append(("band", band))
        return table(rows)
    if "IR" in kind:
        sig = [(b.get("name", "?"), b.get("type", "?"), b.get("protocol", f"{int(b.get('frequency', 0) or 0) // 1000} kHz raw"),
                b.get("address", ""), b.get("command", "")) for b in blocks if "name" in b]
        protos = sorted({s[2] for s in sig})
        return (table(rows + [("buttons", len(sig)), ("protocols", ", ".join(protos)[:60] or "none")]) + "\n\n"
                + (table(sig[:60], ("button", "type", "protocol", "address", "command")) if sig else "No signals"))
    for k, label in (("key type", "card type"), ("device type", "device"), ("protocol", "protocol"), ("uid", "UID"), ("data", "data"),
                     ("key", "key"), ("atqa", "ATQA"), ("sak", "SAK"), ("mifare classic type", "MIFARE Classic")):
        if k in head:
            rows.append((label, head[k][:70]))
    return table(rows)
