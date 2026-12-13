import csv
import io
import math
import re
from pathlib import Path

from ..external import call
from ..tool import ToolError, choice, file, line, required, table, text, tool

OPEN_SEC = ("", "open", "none", "--", "opn")


def _chan_freq(ch: int, band: str) -> int | None:
    if band == "2.4":
        return 2484 if ch == 14 else 2407 + ch * 5 if 1 <= ch <= 13 else None
    if band == "5":
        return 5000 + ch * 5 if 1 <= ch <= 196 else None
    if band == "6":
        return 5950 + ch * 5 if 1 <= ch <= 233 else None
    return None


DFS_5 = set(range(52, 65, 4)) | set(range(100, 145, 4))
PSC_6 = set(range(5, 234, 16))


@tool("wifi-channels", "airband", "Wi-Fi channel planner", "wifi",
      "Channel to frequency across 2.4, 5 and 6 GHz, which channels overlap, and which need DFS or are 6 GHz preferred-scanning",
      line("channel", "Channel number", "6"), choice("band", "Band", "2.4", "5", "6"))
def wifi_channels(channel, band):
    try:
        ch = int(required(channel, "channel"))
    except ValueError:
        raise ToolError("Channel must be a whole number") from None
    freq = _chan_freq(ch, band)
    if freq is None:
        raise ToolError(f"Channel {ch} does not exist in the {band} GHz band")
    rows = [("centre frequency", f"{freq} MHz"), ("band", f"{band} GHz")]
    notes = []
    if band == "2.4":
        lo, hi = freq - 11, freq + 11
        clash = [c for c in range(1, 14) if c != ch and (f := _chan_freq(c, "2.4")) and abs(f - freq) < 22]
        rows.append(("20 MHz span", f"{lo}–{hi} MHz"))
        rows.append(("overlaps with", ", ".join(map(str, clash)) if clash else "none"))
        if ch in (1, 6, 11):
            notes.append("Channel 1, 6 or 11: the only three that do not overlap on 2.4 GHz")
        else:
            notes.append("! Use 1, 6 or 11 on 2.4 GHz: every other channel overlaps two of them")
    if band == "5" and ch in DFS_5:
        notes.append("! DFS channel: the AP must watch for radar and move away, which can drop clients")
    if band == "6":
        notes.append("6 GHz preferred-scanning channel: clients find it fast" if ch in PSC_6 else
                     "Not a 6 GHz PSC channel: clients may be slow to discover this AP")
    return table(rows) + ("\n\n" + "\n".join(notes) if notes else "")


@tool("wps-pin", "keypad", "WPS PIN checksum", "wifi",
      "The last digit of a WPS PIN is a checksum of the first seven: check a full 8-digit PIN or complete a 7-digit one",
      line("pin", "WPS PIN (7 or 8 digits)", "1234567"))
def wps_pin(pin):
    s = re.sub(r"[\s-]", "", required(pin, "PIN"))
    if not s.isdigit() or len(s) not in (7, 8):
        raise ToolError("A WPS PIN is 7 or 8 digits")
    body = s[:7]
    d = [int(c) for c in body]
    acc = 3 * (d[0] + d[2] + d[4] + d[6]) + (d[1] + d[3] + d[5])
    check = (10 - acc % 10) % 10
    if len(s) == 7:
        return f"{body} → full PIN {body}{check}"
    ok = int(s[7]) == check
    return f"{s}: {'✓ valid checksum' if ok else f'✗ wrong checksum, the last digit should be {check} → {body}{check}'}"


@tool("rf-link", "falloff", "RF link budget", "wifi",
      "Convert dBm and mW, work out EIRP from transmit power and antenna gain, and estimate free-space range at a frequency",
      line("dbm", "Transmit power (dBm)", "20"), line("gain", "Antenna gain (dBi)", "3"),
      line("freq", "Frequency (MHz)", "2437"), line("sensitivity", "Receiver sensitivity (dBm)", "-80"))
def rf_link(dbm, gain, freq, sensitivity):
    def num(v, what):
        try:
            return float(required(v, what).replace(",", "."))
        except ValueError:
            raise ToolError(f"{what}: expected a number") from None
    p, g, f, sens = num(dbm, "power"), num(gain, "gain"), num(freq, "frequency"), num(sensitivity, "sensitivity")
    if f <= 0:
        raise ToolError("Frequency must be above zero")
    eirp = p + g
    mw = 10 ** (p / 10)
    budget = eirp - sens
    rows = [("transmit power", f"{p:g} dBm = {mw:.3g} mW"), ("EIRP", f"{eirp:g} dBm = {10 ** (eirp / 10):.3g} mW"),
            ("path-loss budget to receiver", f"{budget:.0f} dB")]
    if budget > 0:
        d_km = 10 ** ((budget - 32.44 - 20 * math.log10(f)) / 20)
        rng = f"{d_km * 1000:.0f} m" if d_km < 1 else f"{d_km:.1f} km"
        rows.append(("free-space range (line of sight, ideal)", rng))
    else:
        rows.append(("range", "the receiver is below its sensitivity: no link"))
    note = ("Free space is the best case: walls, trees and interference cut it a lot. "
            "Many regions cap EIRP at 20 dBm (100 mW) on 2.4 GHz.")
    return table(rows) + "\n\n" + note


@tool("mac-type", "tellsign", "MAC address type", "wifi",
      "Read a MAC address: unicast or multicast, globally unique or a randomised/locally-administered address, and the vendor prefix",
      text("data", "MAC addresses, one per line", "aa:bb:cc:dd:ee:ff"))
def mac_type(data):
    rows = []
    for raw in required(data, "MAC addresses").splitlines():
        s = raw.strip()
        if not s:
            continue
        hexs = re.sub(r"[^0-9a-fA-F]", "", s)
        if len(hexs) != 12:
            rows.append((raw.strip(), "✗ not a 12-hex-digit MAC"))
            continue
        first = int(hexs[:2], 16)
        local = bool(first & 0b10)
        multicast = bool(first & 0b01)
        kind = ("multicast/broadcast" if multicast else "randomised or locally set" if local else "real device (globally unique)")
        oui = ":".join(hexs[i:i + 2] for i in range(0, 6, 2)).upper()
        extra = "" if (local or multicast) else f" · OUI {oui} (look up with mac-vendor)"
        rows.append((":".join(hexs[i:i + 2] for i in range(0, 12, 2)).lower(), kind + extra))
    if not rows:
        raise ToolError("No MAC addresses given")
    return table(rows, ("address", "type"))


@tool("airodump", "roundup", "airodump-ng CSV", "wifi",
      "Read an airodump-ng CSV: access points with channel, encryption and signal, the clients seen, and the networks each client has probed for",
      line("path", "airodump CSV file"))
def airodump(path):
    p = file(path, 20_000_000)
    text_data = p.read_text(errors="replace")
    parts = re.split(r"\r?\n\s*\r?\n", text_data, maxsplit=1)
    aps, clients = [], []
    ap_rows = list(csv.reader(io.StringIO(parts[0])))
    for r in ap_rows[1:]:
        if len(r) < 14:
            continue
        aps.append((r[0].strip(), r[3].strip(), r[5].strip(), r[8].strip(), r[13].strip() or "<hidden>"))
    probes = []
    if len(parts) > 1:
        for r in list(csv.reader(io.StringIO(parts[1])))[1:]:
            if len(r) < 6:
                continue
            seen = [x.strip() for x in r[6:] if x.strip()]
            clients.append((r[0].strip(), r[5].strip(), r[3].strip()))
            if seen:
                probes.append((r[0].strip(), ", ".join(seen)))
    if not aps and not clients:
        raise ToolError("This does not look like an airodump-ng CSV")
    out = [f"{len(aps)} access points, {len(clients)} clients"]
    if aps:
        out.append(table(aps, ("BSSID", "ch", "enc", "pwr", "ESSID")))
    open_aps = [e for b, ch, enc, pw, e in aps if enc.lower() in ("opn", "open", "")]
    if open_aps:
        out.append("! open networks: " + ", ".join(open_aps))
    twins = {}
    for b, ch, enc, pw, e in aps:
        twins.setdefault(e, []).append(b)
    dup = [e for e, bs in twins.items() if e != "<hidden>" and len(bs) > 1]
    if dup:
        out.append("! same name on several BSSIDs (possible evil twin): " + ", ".join(dup))
    if probes:
        out.append("Clients probing for named networks (a privacy leak)\n" + table(probes[:40], ("client", "probed networks")))
    return "\n\n".join(out)


@tool("saved-wifi", "satchel", "Saved Wi-Fi networks", "wifi",
      "Wi-Fi networks saved on this machine (NetworkManager and wpa_supplicant), flagging open and weak ones and passwords stored in clear")
def saved_wifi():
    rows, issues = [], []
    nm = Path("/etc/NetworkManager/system-connections")
    files = list(nm.glob("*.nmconnection")) if nm.is_dir() else []
    for f in files:
        try:
            txt = f.read_text(errors="replace")
        except PermissionError:
            issues.append(f"(run with sudo to read {f.name})")
            continue
        m = re.search(r"^ssid=(.+)$", txt, re.M)
        ssid = m[1] if m else f.stem
        m = re.search(r"key-mgmt=(.+)", txt)
        keymgmt = m[1] if m else "open"
        has_psk = "psk=" in txt
        sec = {"wpa-psk": "WPA/WPA2", "sae": "WPA3", "wpa-eap": "Enterprise", "none": "WEP/open", "open": "open"}.get(keymgmt, keymgmt)
        rows.append((ssid, sec, "yes" if has_psk else "—"))
        if keymgmt in ("none", "open"):
            issues.append(f"! {ssid}: open or WEP, offers no real protection")
    for conf in (Path("/etc/wpa_supplicant/wpa_supplicant.conf"),):
        if conf.is_file():
            try:
                for m in re.finditer(r"network=\{(.+?)\}", conf.read_text(errors="replace"), re.S):
                    blk = m[1]
                    ms = re.search(r'ssid="?([^"\n]+)', blk)
                    rows.append(((ms[1].strip() if ms else "?"), "wpa_supplicant", "yes" if "psk=" in blk else "—"))
            except PermissionError:
                issues.append("(run with sudo to read wpa_supplicant.conf)")
    if not rows and not issues:
        return "No saved Wi-Fi networks found (NetworkManager or wpa_supplicant)"
    head = table(rows, ("network", "security", "stored key")) if rows else ""
    return (head + "\n\n" + "\n".join(dict.fromkeys(issues))).strip() + (
        "\n\nAnyone who can read these files gets the saved passwords." if any(r[2] == "yes" for r in rows) else "")


@tool("wifi-scan", "perch", "Nearby Wi-Fi", "wifi",
      "Scan the networks in range with nmcli: name, channel, signal and security, flagging open networks and ones with WPS", network=True)
def wifi_scan():
    raw = call("nmcli", ["-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS", "device", "wifi", "list", "--rescan", "yes"], timeout=60)
    rows, names, issues = [], {}, []
    for ln in raw.splitlines():
        f = [c.replace("\\:", ":") for c in re.split(r"(?<!\\):", ln)]
        if len(f) < 5:
            continue
        ssid, bssid, chan, signal, sec = f[0] or "<hidden>", f[1], f[2], f[3], f[4] or "open"
        rows.append((ssid, bssid, chan, signal, sec))
        names.setdefault(ssid, set()).add(bssid)
        if sec.strip() in ("", "--") or sec.lower() == "open":
            issues.append(f"! open: {ssid}")
    if not rows:
        return "No networks found (is Wi-Fi on?)"
    rows.sort(key=lambda r: -int(r[3]) if r[3].isdigit() else 0)
    twins = [n for n, b in names.items() if n != "<hidden>" and len(b) > 1]
    out = [f"{len(rows)} networks", table(rows, ("SSID", "BSSID", "ch", "signal", "security"))]
    if issues:
        out.append("\n".join(dict.fromkeys(issues)))
    if twins:
        out.append("! same name on several BSSIDs (mesh, or an evil twin): " + ", ".join(twins))
    return "\n\n".join(out)


@tool("reg-domain", "regency", "Wireless regulatory domain", "wifi",
      "The wireless regulatory domain this machine uses and what it allows: channels, power limits and which bands need DFS", network=True)
def reg_domain():
    raw = call("iw", ["reg", "get"], timeout=15)
    country = re.search(r"country (\w+)", raw)
    rows = []
    for m in re.finditer(r"\((\d+) - (\d+) @ (\d+)\), \((?:N/A|([\d.]+))\), \(([\d.]+) dBm\)(?:, (\w+))?", raw):
        lo, hi, bw, _, pwr, flag = m.groups()
        rows.append((f"{lo}–{hi} MHz", f"{bw} MHz", f"{pwr} dBm", flag or ""))
    head = f"Regulatory domain: {country[1] if country else 'unknown'}"
    if not rows:
        return head + "\n\n" + raw.strip()[:800]
    note = "A domain of 00 is the world-wide safe default and is the most restrictive. Set yours with: iw reg set <country>"
    return head + "\n\n" + table(rows, ("band", "max width", "max power", "flags")) + "\n\n" + note


@tool("captive", "turnpike", "Captive portal check", "wifi",
      "Whether the current network hijacks your connection with a captive portal, by asking the standard connectivity-check URLs", network=True)
def captive():
    import urllib.error
    import urllib.request

    checks = [("http://connectivitycheck.gstatic.com/generate_204", 204, b""),
              ("http://captive.apple.com/hotspot-detect.html", 200, b"Success")]
    rows, portal = [], None
    for url, want_code, want_body in checks:
        req = urllib.request.Request(url, headers={"User-Agent": "CaptiveNetworkSupport/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                body, code, final = r.read(2000), r.status, r.geturl()
        except urllib.error.HTTPError as e:
            body, code, final = b"", e.code, url
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            rows.append((url.split("/")[2], f"no answer ({getattr(e, 'reason', e)})"))
            continue
        ok = code == want_code and (want_body in body)
        if not ok:
            portal = final if final != url else "yes (content was rewritten)"
        rows.append((url.split("/")[2], "clear" if ok else f"intercepted → {final}" if final != url else f"intercepted (code {code})"))
    verdict = (f"! Captive portal in the way: log in at {portal}" if portal else "✓ No captive portal: the connection is open")
    return table(rows, ("probe", "result")) + "\n\n" + verdict


def _hex_ssid(h: str) -> str:
    try:
        return bytes.fromhex(h).decode(errors="replace")
    except ValueError:
        return h


@tool("wpa-hash", "clasp", "WPA hash line", "wifi",
      "Read a captured WPA hash in hashcat 22000 format: whether it is a PMKID or a 4-way handshake, the network name and the two MAC addresses",
      text("data", "A $WPA$ / WPA* hash line"))
def wpa_hash(data):
    s = required(data, "hash line").strip()
    f = s.split("*")
    if len(f) < 6 or f[0].upper() not in ("WPA", "$WPA$"):
        raise ToolError("Expected a hashcat 22000 line: WPA*01*... or WPA*02*...")
    mode, mac_ap, mac_cl, essid = f[1], f[3], f[4], f[5]

    def mac(x):
        x = re.sub(r"[^0-9a-fA-F]", "", x)
        return ":".join(x[i:i + 2] for i in range(0, 12, 2)).lower() if len(x) == 12 else x
    rows = [("type", "PMKID (mode 01): one frame from the AP, no client needed" if mode == "01" else
             "4-way handshake (mode 02): captured between AP and client"),
            ("network", _hex_ssid(essid)), ("access point", mac(mac_ap)), ("client", mac(mac_cl))]
    if mode == "02" and len(f) > 8:
        pair = f[8][-1] if f[8] else "?"
        rows.append(("message pair", {"0": "M1+M2", "1": "M1+M4", "2": "M2+M3", "3": "M3+M4"}.get(pair, pair)))
    note = "A PMKID or handshake can be taken offline against a wordlist: a long, unguessable passphrase is the defence."
    return table(rows) + "\n\n" + note


@tool("pmkid", "grip", "Parse a PMKID / hash line", "wifi",
      "Break a captured WPA PMKID or hash line (hashcat 22000 / old 16800 format) into its parts — AP MAC, client MAC and network name — for your own captures",
      text("data", "The hash line"))
def pmkid(data):
    s = required(data, "hash line").strip()
    if s.upper().startswith("WPA*"):
        f = s.split("*")
        if len(f) < 6:
            raise ToolError("A 22000 line has at least 6 star-separated fields")
        kind = {"01": "PMKID (from a single frame, no client needed)", "02": "EAPOL 4-way handshake"}.get(f[1], f[1])
        essid = bytes.fromhex(f[5]).decode(errors="replace") if re.fullmatch(r"[0-9a-fA-F]*", f[5]) else f[5]
        rows = [("format", "hashcat 22000"), ("type", kind), ("PMKID/MIC", f[2]),
                ("AP MAC", _mac(f[3])), ("client MAC", _mac(f[4])), ("network (ESSID)", essid)]
        return table(rows)
    parts = s.split("*")
    if len(parts) == 4 and re.fullmatch(r"[0-9a-fA-F]{32}", parts[0]):
        essid = bytes.fromhex(parts[3]).decode(errors="replace")
        return table([("format", "hashcat 16800 (old PMKID)"), ("PMKID", parts[0]),
                      ("AP MAC", _mac(parts[1])), ("client MAC", _mac(parts[2])), ("network (ESSID)", essid)])
    raise ToolError("Unrecognised format. Expect a WPA*… (22000) or PMKID*… (16800) line.")


def _mac(h):
    h = re.sub(r"[^0-9a-fA-F]", "", h)
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2)) if len(h) == 12 else h


DEAUTH_REASONS = {1: "Unspecified", 2: "Previous authentication no longer valid", 3: "Station is leaving",
                  4: "Inactivity", 5: "AP out of resources", 6: "Class-2 frame from non-authenticated station",
                  7: "Class-3 frame from non-associated station", 8: "Station is leaving the BSS",
                  9: "Association requires authentication first", 15: "4-way handshake timeout",
                  16: "Group-key handshake timeout", 23: "802.1X authentication failed"}


@tool("deauth-info", "eviction", "802.11 deauth reasons", "wifi",
      "Explain a Wi-Fi deauthentication or disassociation reason code, and what a deauth flood is — so you can recognise one in your own capture",
      line("code", "Reason code number (optional)", ""))
def deauth_info(code):
    c = code.strip()
    if c:
        if not c.isdigit():
            raise ToolError("Give the reason code as a number")
        meaning = DEAUTH_REASONS.get(int(c), "Reserved or vendor-specific")
        return f"Reason {c}: {meaning}\n\nA burst of code 7 or 1 at a target is the signature of a deauth flood (forcing a client to reconnect so its handshake can be captured). Protect against it with 802.11w (management-frame protection)."
    rows = [(str(k), v) for k, v in sorted(DEAUTH_REASONS.items())]
    return table(rows, ("code", "meaning")) + "\n\nDeauth/disassoc frames are unauthenticated unless 802.11w is on, which is why they are easy to forge."


@tool("freq-channel", "tuner", "Wi-Fi channel ↔ frequency", "wifi",
      "Convert between a Wi-Fi channel number and its centre frequency across the 2.4, 5 and 6 GHz bands",
      line("data", "A channel number or a frequency in MHz", "2437"))
def freq_channel(data):
    s = required(data, "value").strip()
    if not s.isdigit():
        raise ToolError("Give a whole number (a channel or a frequency in MHz)")
    n = int(s)
    if n >= 2400:
        if n == 2484:
            return "2484 MHz = channel 14 (2.4 GHz, Japan only)"
        if 2412 <= n <= 2472 and (n - 2412) % 5 == 0:
            return f"{n} MHz = channel {(n - 2412) // 5 + 1} (2.4 GHz)"
        if 5000 <= n < 5900 and n % 5 == 0:
            return f"{n} MHz = channel {(n - 5000) // 5} (5 GHz)"
        if 5950 <= n <= 7115 and (n - 5950) % 5 == 0:
            return f"{n} MHz = channel {(n - 5950) // 5} (6 GHz, Wi-Fi 6E)"
        raise ToolError("That frequency is not a standard Wi-Fi channel centre")
    if 1 <= n <= 14:
        f = 2484 if n == 14 else 2412 + (n - 1) * 5
        return f"Channel {n} (2.4 GHz) = {f} MHz"
    if 32 <= n <= 177:
        return f"Channel {n} (5 GHz) = {5000 + n * 5} MHz"
    raise ToolError("Channel out of range. For 6 GHz give the frequency in MHz instead.")


@tool("channel-plan", "allotment", "Channel plan", "wifi",
      "Suggest non-overlapping Wi-Fi channels for several access points so they do not jam each other — 1/6/11 on 2.4 GHz, spaced channels on 5 GHz",
      line("aps", "How many access points", "3"), choice("band", "Band", "2.4 GHz", "5 GHz"))
def channel_plan(aps, band):
    try:
        n = int(aps)
    except ValueError:
        raise ToolError("Number of access points must be a whole number") from None
    if not 1 <= n <= 50:
        raise ToolError("Give between 1 and 50 access points")
    if band == "2.4 GHz":
        base = [1, 6, 11]
        note = "Only 1, 6 and 11 do not overlap on 2.4 GHz. Repeat them and keep same-channel APs physically far apart."
    else:
        base = [36, 40, 44, 48, 149, 153, 157, 161, 165]
        note = "These are non-DFS 5 GHz channels (UNII-1 and UNII-3). DFS channels (52-144) add capacity but must vacate for radar."
    plan = [(f"AP {i + 1}", str(base[i % len(base)])) for i in range(n)]
    return table(plan, ("access point", "channel")) + "\n\n" + note
