import base64
import ipaddress
import json
import os
import re
import socket
import statistics
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from itertools import combinations
from pathlib import Path

from ..tool import (
    ToolError,
    choice,
    file,
    line,
    number,
    path,
    required,
    size,
    table,
    text,
    tool,
)
from .domain import fetch

COMMON = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpc", 135: "msrpc",
          139: "netbios", 143: "imap", 443: "https", 445: "smb", 548: "afp", 554: "rtsp", 631: "ipp", 993: "imaps",
          995: "pop3s", 1883: "mqtt", 1900: "upnp", 2049: "nfs", 3000: "dev", 3306: "mysql", 3389: "rdp", 5000: "upnp/dev",
          5353: "mdns", 5432: "postgres", 5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-alt", 8443: "https-alt",
          8888: "http-alt", 9000: "http-alt", 9090: "prometheus", 11434: "ollama", 20002: "tplink", 27017: "mongodb"}
RISKY = {21, 23, 445, 1900, 3389, 5900, 6379, 27017}

def _network(s: str):
    try:
        return ipaddress.ip_network(required(s, "network").strip(), strict=False)
    except ValueError:
        raise ToolError(f"Invalid network: {s} (for example 192.168.1.0/24)") from None

@tool("subnet", "district", "Subnet calculator", "network", "Network, broadcast, mask, address range, host count",
      line("network", "CIDR", "192.168.1.0/24"))
def subnet(network):
    n = _network(network)
    hosts_n = n.num_addresses - (2 if n.version == 4 and n.prefixlen < 31 else 0)
    rows = [("network", n.network_address), ("mask", f"{n.netmask} (/{n.prefixlen})"), ("wildcard", n.hostmask),
            ("broadcast", n.broadcast_address if n.version == 4 else "–"), ("addresses", f"{n.num_addresses:,}"),
            ("usable hosts", f"{hosts_n:,}")]
    if n.num_addresses <= 2**16:
        hosts = list(n.hosts())
        if hosts:
            rows.append(("first – last", f"{hosts[0]} – {hosts[-1]}"))
    rows.append(("scope", "private" if n.is_private else "public" if n.is_global else "special"))
    if n.version == 4:
        rows.append(("mask in bits", ".".join(f"{int(x):08b}" for x in str(n.netmask).split("."))))
    return table(rows)

@tool("cidr-overlap", "overlap", "CIDR overlap", "network", "Which networks overlap (one per line)",
      text("networks", "Networks", "192.168.0.0/16\n192.168.1.0/24\n10.0.0.0/8"))
def cidr_overlap(networks):
    nets = [_network(x) for x in required(networks, "networks").splitlines() if x.strip()]
    if len(nets) < 2:
        raise ToolError("At least two networks are needed")
    rows = [(str(a), str(b), "B inside A" if b.subnet_of(a) else "A inside B" if a.subnet_of(b) else "partial")
            for a, b in combinations(nets, 2) if a.version == b.version and a.overlaps(b)]
    return table(rows, ("A", "B", "relation")) if rows else "No overlap"

@tool("reverse-dns", "echo", "Reverse DNS", "network", "Host name from an IP address (PTR)", line("ip", "IP address"), network=True)
def reverse_dns(ip):
    try:
        ipaddress.ip_address(required(ip, "IP").strip())
    except ValueError:
        raise ToolError(f"Invalid IP address: {ip}") from None
    try:
        name, aliases, _ = socket.gethostbyaddr(ip.strip())
    except (socket.herror, socket.gaierror):
        return "No PTR record"
    return table([("name", name)] + [("alias", a) for a in aliases])

def _connect(host: str, port: int, timeout: float = 1.0) -> float | None:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return (time.perf_counter() - t0) * 1000
    except OSError:
        return None

def _resolve(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        raise ToolError(f"Cannot resolve: {host}") from None

@tool("pulse", "pulse", "TCP ping", "network", "Latency over a TCP connection, no root needed",
      line("host", "Host"), line("port", "Port", "443"), line("count", "Tries", "5"), network=True)
def pulse(host, port, count):
    h = required(host, "host")
    p, n = number(port, "Port", 1, 65535), number(count, "Tries", 1, 50)
    addr = _resolve(h)
    times = [_connect(addr, p, 2.0) for _ in range(n)]
    ok = [x for x in times if x is not None]
    out = f"{h} ({addr}) :{p}\n\n" + table([(i + 1, f"{x:.1f} ms" if x is not None else "no answer") for i, x in enumerate(times)])
    if ok:
        out += f"\n\nmin {min(ok):.1f}  avg {statistics.fmean(ok):.1f}  max {max(ok):.1f} ms, loss {100 * (n - len(ok)) // n}%"
    return out

def _ports(s: str) -> list[int]:
    s = s.strip().lower()
    if s in ("", "common"):
        return sorted(COMMON)
    out = set()
    try:
        for part in s.replace(" ", "").split(","):
            if "-" in part:
                a, b = part.split("-", 1)
                out.update(range(int(a), int(b) + 1))
            elif part:
                out.add(int(part))
    except ValueError:
        raise ToolError("Ports: common, 22,80,443 or 1-1024") from None
    if not out or min(out) < 1 or max(out) > 65535:
        raise ToolError("Ports must be between 1 and 65535")
    if len(out) > 4096:
        raise ToolError("At most 4096 ports at once")
    return sorted(out)

@tool("gates", "gates", "Port check", "network", "Open TCP ports on your own devices (use only on devices you own)",
      line("host", "Host", "192.168.1.1"), line("ports", "Ports", "common"), network=True)
def gates(host, ports):
    h = required(host, "host")
    addr = _resolve(h)
    plist = _ports(ports)
    t0 = time.perf_counter()
    with ThreadPoolExecutor(128) as ex:
        results = list(ex.map(lambda p: (p, _connect(addr, p, 0.6)), plist))
    open_ = [(p, COMMON.get(p, "?"), f"{ms:.0f} ms") for p, ms in results if ms is not None]
    out = f"{h} ({addr}): {len(plist)} ports in {time.perf_counter() - t0:.1f} s\n\n"
    if not open_:
        return out + "No open ports (or a firewall filters them)"
    out += table(open_, ("port", "service", "answer"))
    review = [p for p, *_ in open_ if p in RISKY]
    if review:
        out += "\n\nWorth reviewing: " + ", ".join(f"{p} ({COMMON[p]})" for p in review)
    return out

@tool("my-ip", "face", "My addresses", "network", "Local addresses and the IP the internet sees, with a VPN check", network=True)
def my_ip():
    import psutil

    rows = []
    for name, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if a.family in (socket.AF_INET, socket.AF_INET6) and not a.address.startswith(("127.", "::1", "fe80")):
                rows.append((name, a.address.split("%")[0] + (f" / {a.netmask}" if a.netmask and a.family == socket.AF_INET else "")))
    out = "Local\n" + table(rows or [("–", "no address")])
    try:
        j = json.loads(fetch("https://am.i.mullvad.net/json")[3])
        out += "\n\nPublic\n" + table([("IP", j.get("ip")), ("location", f"{j.get('city') or ''} {j.get('country') or ''}".strip()),
                                       ("provider", j.get("organization") or "–"),
                                       ("Mullvad VPN", f"yes, {j.get('mullvad_exit_ip_hostname')}" if j.get("mullvad_exit_ip") else "no")])
    except (ToolError, json.JSONDecodeError) as e:
        out += f"\n\nPublic: lookup failed ({e})"
    return out

def _neighbor_table() -> list[tuple[str, str, str]]:
    try:
        data = json.loads(subprocess.run(["ip", "-j", "neigh"], capture_output=True, text=True, timeout=5).stdout)
        return [(x["dst"], x["lladdr"], ",".join(x.get("state", [])).lower()) for x in data if x.get("lladdr") and ":" not in x["dst"]]
    except (OSError, json.JSONDecodeError, subprocess.TimeoutExpired):
        pass
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        raise ToolError("Neither ip nor arp is available") from None
    rows = []
    for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\D+?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\s*(\w*)", out):
        ip, mac, state = m.groups()
        if not mac.lower().startswith(("ff-ff", "ff:ff", "01-00-5e", "01:00:5e")) and not ip.endswith(".255"):
            rows.append((ip, mac.replace("-", ":").lower(), state.lower()))
    return rows

@tool("neighbors", "neighbors", "Local devices", "network", "Devices your machine sees on the LAN: IP, MAC, name, state", network=True)
def neighbors():
    items = _neighbor_table()

    def name(ip):
        try:
            return socket.gethostbyaddr(ip)[0]
        except OSError:
            return ""

    with ThreadPoolExecutor(32) as ex:
        names = list(ex.map(name, [x[0] for x in items]))
    rows = sorted(((ip, mac, n, st) for (ip, mac, st), n in zip(items, names)), key=lambda r: tuple(int(p) for p in r[0].split(".")))
    return f"{len(rows)} devices\n\n" + table(rows, ("IP", "MAC", "name", "state"))

@tool("wake", "wake", "Wake-on-LAN", "network", "Wake a sleeping machine on your network with a magic packet",
      line("mac", "MAC address"), line("broadcast", "Broadcast address", "255.255.255.255"), network=True)
def wake(mac, broadcast):
    m = re.sub(r"[^0-9a-fA-F]", "", required(mac, "MAC address"))
    if len(m) != 12:
        raise ToolError("A MAC address has 12 hex digits, for example 54:af:97:1d:26:92")
    packet = b"\xff" * 6 + bytes.fromhex(m) * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for port in (9, 7):
            s.sendto(packet, (broadcast.strip() or "255.255.255.255", port))
    pretty = ":".join(m[i:i + 2] for i in range(0, 12, 2)).lower()
    return f"Magic packet sent to {pretty} via {broadcast} (ports 9 and 7)\n\nWake-on-LAN must be enabled in the target's BIOS and network driver"

@tool("traceroute", "path", "Traceroute", "network", "The routers between you and a host, hop by hop", line("host", "Host"), network=True)
def traceroute(host):
    import platform
    import shutil

    h = required(host, "host")
    if not re.fullmatch(r"[\w.:-]+", h):
        raise ToolError("Host names contain only letters, digits, dots, dashes and colons")
    if platform.system() == "Windows":
        cmd = ["tracert", "-d", "-w", "1500", "-h", "25", h]
    elif shutil.which("traceroute"):
        cmd = ["traceroute", "-n", "-w", "2", "-q", "1", "-m", "25", h]
    elif shutil.which("tracepath"):
        cmd = ["tracepath", "-n", "-m", "25", h]
    else:
        raise ToolError("Install traceroute (Linux) to use this tool")
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=90).stdout.strip() or "No output"
    except subprocess.TimeoutExpired as e:
        return (e.stdout or b"").decode(errors="replace") + "\n\nStopped after 90 s"

@tool("speed", "current", "Download speed", "network", "How fast your connection downloads, measured against Cloudflare",
      choice("size", "Test size", "25 MB", "10 MB", "100 MB"), network=True)
def speed(size):
    import urllib.request

    n = int(size.split()[0]) * 1_000_000
    req = urllib.request.Request(f"https://speed.cloudflare.com/__down?bytes={n}", headers={"User-Agent": "ego"})
    t0 = time.perf_counter()
    got, first = 0, None
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            while chunk := r.read(1 << 16):
                first = first or time.perf_counter()
                got += len(chunk)
    except OSError as e:
        raise ToolError(f"The test download failed: {e}") from None
    secs = time.perf_counter() - (first or t0)
    return table([("downloaded", f"{got / 1e6:.1f} MB"), ("time", f"{secs:.2f} s"), ("speed", f"{got * 8 / secs / 1e6:.1f} Mbit/s"),
                  ("first byte", f"{((first or t0) - t0) * 1000:.0f} ms")])

@tool("ip-owner", "origin", "IP address owner", "network", "Which network, organisation and country an IP address is registered to (RDAP)",
      line("ip", "IP address"), network=True)
def ip_owner(ip):
    try:
        addr = ipaddress.ip_address(required(ip, "IP").strip())
    except ValueError:
        raise ToolError(f"Invalid IP address: {ip}") from None
    if not addr.is_global:
        return f"{addr} is a private or special address: it belongs to a local network, not to a registry"
    code, _, _, data = fetch(f"https://rdap.org/ip/{addr}")
    try:
        j = json.loads(data)
    except json.JSONDecodeError:
        raise ToolError(f"No RDAP data ({code})") from None
    org = ""
    for ent in j.get("entities", []):
        for v in ent.get("vcardArray", [None, []])[1]:
            if v[0] == "fn" and not org:
                org = v[3]
    rows = [("range", f"{j.get('startAddress', '')} – {j.get('endAddress', '')}"), ("name", j.get("name", "")),
            ("organisation", org or "–"), ("country", j.get("country", "–")), ("type", j.get("type", "–"))]
    rows += [(e.get("eventAction", ""), e.get("eventDate", "")[:10]) for e in j.get("events", [])]
    return table(rows)

@tool("mac-vendor", "maker", "MAC vendor", "network", "Which company made a network card, from its MAC address", line("mac", "MAC address"), network=True)
def mac_vendor(mac):
    m = re.sub(r"[^0-9a-fA-F]", "", required(mac, "MAC address"))
    if len(m) < 6:
        raise ToolError("At least the first 6 hex digits are needed")
    first = int(m[:2], 16)
    note = ""
    if first & 2:
        note = "\n\nThis is a locally administered (random) address: phones and laptops use these for privacy, so no vendor is registered"
    code, _, _, data = fetch(f"https://api.macvendors.com/{m[:6]}")
    vendor = data.decode(errors="replace").strip() if code == 200 else "unknown"
    return table([("prefix", ":".join(m[i:i + 2] for i in range(0, 6, 2)).lower()), ("vendor", vendor),
                  ("multicast", "yes" if first & 1 else "no")]) + note

@tool("ip-geo", "atlas", "IP location", "network", "Approximate country, city, time zone and network of an IP address (empty: your own)",
      line("ip", "IP address (empty: mine)"), network=True)
def ip_geo(ip):
    s = ip.strip()
    if s:
        try:
            addr = ipaddress.ip_address(s)
        except ValueError:
            raise ToolError(f"Invalid IP address: {s}") from None
        if not addr.is_global:
            return f"{addr} is a private or special address: it has no location outside your network"
    rows = None
    try:
        j = json.loads(fetch(f"https://ipwho.is/{s}", max_bytes=200_000)[3])
        if j.get("success"):
            c, tz = j.get("connection") or {}, j.get("timezone") or {}
            rows = [("ip", j.get("ip")), ("country", f"{j.get('country', '–')} ({j.get('country_code', '?')})"),
                    ("region", j.get("region") or "–"), ("city", j.get("city") or "–"),
                    ("coordinates", f"{j.get('latitude')}, {j.get('longitude')}"), ("time zone", f"{tz.get('id', '–')} (UTC{tz.get('utc', '')})"),
                    ("network", f"AS{c.get('asn', '?')} {c.get('org') or ''}".strip()), ("provider", c.get("isp") or "–"), ("source", "ipwho.is")]
        elif s:
            raise ToolError(j.get("message") or "Lookup failed")
    except (ToolError, json.JSONDecodeError) as e:
        if isinstance(e, ToolError) and not str(e).startswith("Unreachable"):
            raise
    if rows is None:
        try:
            j = json.loads(fetch(f"https://ipinfo.io/{s + '/' if s else ''}json", max_bytes=200_000)[3])
        except json.JSONDecodeError:
            raise ToolError("Both location services failed, try again later") from None
        if "ip" not in j:
            raise ToolError("Both location services failed, try again later")
        rows = [("ip", j.get("ip")), ("country", j.get("country") or "–"), ("region", j.get("region") or "–"),
                ("city", j.get("city") or "–"), ("coordinates", (j.get("loc") or "–").replace(",", ", ")),
                ("time zone", j.get("timezone") or "–"), ("network", j.get("org") or "–"), ("hostname", j.get("hostname") or "–"),
                ("source", "ipinfo.io")]
    return table(rows) + "\n\nIP locations are estimates at city level at best; for mobile and VPN addresses often only the country is right"

@tool("http-timing", "stopwatch", "HTTP timing", "network", "Where the time goes: DNS, connect, TLS, first byte and download",
      line("url", "URL"), network=True)
def http_timing(url):
    import ssl
    from urllib.parse import urlsplit

    u = required(url, "URL")
    r = urlsplit(u if "://" in u else "https://" + u)
    if r.scheme not in ("http", "https") or not r.hostname:
        raise ToolError("Expected an http(s) URL")
    host, port = r.hostname, r.port or (443 if r.scheme == "https" else 80)
    marks = [("start", time.perf_counter())]
    try:
        info = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        marks.append(("DNS", time.perf_counter()))
        sock = socket.create_connection(info[0][4][:2], timeout=10)
        marks.append(("connect", time.perf_counter()))
        if r.scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            marks.append(("TLS", time.perf_counter()))
        path = (r.path or "/") + (f"?{r.query}" if r.query else "")
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ego\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode())
        first = sock.recv(65536)
        marks.append(("first byte", time.perf_counter()))
        total = len(first)
        while total < 20_000_000:
            chunk = sock.recv(65536)
            if not chunk:
                break
            total += len(chunk)
        marks.append(("download", time.perf_counter()))
        sock.close()
    except socket.gaierror:
        raise ToolError(f"Name not found: {host}") from None
    except ssl.SSLError as e:
        raise ToolError(f"TLS failed: {e.reason or e}") from None
    except OSError as e:
        raise ToolError(f"Connection failed: {e}") from None
    status = first.split(b"\r\n", 1)[0].decode(errors="replace")
    whole = marks[-1][1] - marks[0][1]
    rows = []
    for (_, a), (name, b) in zip(marks, marks[1:]):
        ms = (b - a) * 1000
        rows.append((name, f"{ms:8.1f} ms", "█" * max(1, round(ms / whole / 1000 * 40)) if whole else ""))
    return (f"{status} · {info[0][4][0]} · {total / 1024:.1f} KB\n\n" + table(rows) +
            f"\n\ntotal {whole * 1000:.1f} ms (one request, no redirects followed)")

@tool("pcap", "sediment", "Packet capture summary", "network", "Protocols, top conversations, DNS lookups, web hosts and TLS names in a .pcap file, with tshark",
      path("path", "Capture (.pcap, .pcapng)"))
def pcap_summary(path):
    from collections import Counter

    from ..external import call

    p = file(path)
    phs = call("tshark", ["-r", str(p), "-q", "-z", "io,phs"], timeout=300)
    proto = []
    for ln in phs.splitlines():
        m = re.match(r"^(\s*)(\S+)\s+frames:(\d+)\s+bytes:(\d+)", ln)
        if m and len(m.group(1)) <= 8:
            proto.append(("  " * (len(m.group(1)) // 2) + m.group(2), m.group(3), size(int(m.group(4)))))
    conv = call("tshark", ["-r", str(p), "-q", "-z", "conv,ip"], timeout=300)
    talks = []
    for ln in conv.splitlines():
        m = re.match(r"^(\S+)\s+<->\s+(\S+)\s+(\d+)\s+(\S+ \S+|\d+)\s+(\d+)\s+(\S+ \S+|\d+)\s+(\d+)\s+(\S+ \S+|\d+)", ln)
        if m:
            talks.append((m.group(1), m.group(2), m.group(7), m.group(8)))
    fields = call("tshark", ["-r", str(p), "-T", "fields", "-E", "separator=\t", "-e", "dns.qry.name", "-e", "http.host",
                             "-e", "tls.handshake.extensions_server_name", "-Y", "dns.flags.response==0 or http.request or tls.handshake.type==1"],
                  timeout=300)
    dns, http, sni = Counter(), Counter(), Counter()
    for ln in fields.splitlines():
        cols = (ln.split("\t") + ["", "", ""])[:3]
        for counter, v in zip((dns, http, sni), cols, strict=True):
            for x in filter(None, v.split(",")):
                counter[x] += 1
    out = "Protocols\n" + table(proto[:30], ("protocol", "frames", "bytes"))
    if talks:
        out += "\n\nTop conversations\n" + table(sorted(talks, key=lambda t: -int(t[2]))[:15], ("a", "b", "frames", "bytes"))
    for title, c in (("DNS lookups", dns), ("Web hosts (plain HTTP)", http), ("TLS server names", sni)):
        if c:
            out += f"\n\n{title}\n" + table(c.most_common(20), ("name", "count"))
    clear = sorted({r[0].strip() for r in proto} & {"telnet", "ftp", "pop", "imap", "smtp", "snmp", "rlogin", "tftp", "ldap", "irc", "vnc"})
    if http or clear:
        out += "\n\n! readable by anyone on the path: " + ", ".join((["plain HTTP"] if http else []) + clear)
    return out

DNSBLS = [("zen.spamhaus.org", "Spamhaus ZEN"), ("bl.spamcop.net", "SpamCop"), ("b.barracudacentral.org", "Barracuda"),
          ("psbl.surriel.com", "PSBL"), ("dnsbl-1.uceprotect.net", "UCEPROTECT 1"), ("ix.dnsbl.manitu.net", "NiX Spam"),
          ("dnsbl.dronebl.org", "DroneBL"), ("all.s5h.net", "s5h"), ("bl.mailspike.net", "Mailspike")]

@tool("blocklists", "pillory", "IP blocklists", "network",
      "Whether an IP (your mail server, your home IP) is on spam blocklists (DNSBL), is a Tor exit or in Spamhaus DROP",
      line("target", "IP address or host name"), network=True)
def blocklists(target):
    from concurrent.futures import ThreadPoolExecutor

    import dns.exception
    import dns.resolver

    t = required(target, "IP or host")
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(t))
        except OSError:
            raise ToolError(f"Cannot resolve {t}") from None
    if ip.version != 4:
        raise ToolError("Blocklists are checked for IPv4 addresses")
    if not ip.is_global:
        raise ToolError(f"{ip} is a private address: blocklists only list public ones")
    rev = ".".join(reversed(str(ip).split(".")))
    r = dns.resolver.Resolver()
    r.lifetime = 5

    def query(entry):
        zone, label = entry
        try:
            ans = [a.to_text() for a in r.resolve(f"{rev}.{zone}", "A")]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return label, "clean"
        except dns.exception.DNSException:
            return label, "no answer"
        if any(a.startswith("127.255.255.") for a in ans) or "127.0.0.1" in ans:
            return label, "refused (lists block public DNS resolvers)"
        return label, "LISTED " + ", ".join(ans)

    with ThreadPoolExecutor(len(DNSBLS)) as pool:
        rows = list(pool.map(query, DNSBLS))
    status, _, _, body = fetch("https://check.torproject.org/torbulkexitlist", max_bytes=5_000_000, timeout=15)
    tor = str(ip) in body.decode(errors="ignore").split() if status == 200 else None
    rows.append(("Tor exit node", "unknown" if tor is None else "YES" if tor else "no"))
    status, _, _, body = fetch("https://www.spamhaus.org/drop/drop_v4.json", max_bytes=5_000_000, timeout=15)
    drop = None
    if status == 200:
        drop = False
        for ln in body.decode(errors="ignore").splitlines():
            try:
                cidr = json.loads(ln).get("cidr")
            except json.JSONDecodeError:
                continue
            if cidr and ip in ipaddress.ip_network(cidr, strict=False):
                drop = cidr
                break
    rows.append(("Spamhaus DROP", "unknown" if drop is None else f"LISTED in {drop}" if drop else "no"))
    listed = [r for r in rows if r[1].startswith(("LISTED", "YES"))]
    return f"{ip}: " + (f"on {len(listed)} list{'s' if len(listed) > 1 else ''}" if listed else "clean") + "\n\n" + table(rows, ("list", "result"))

@tool("ipv6", "hexad", "IPv6 inspector", "network", "Full and short form, type and scope, reverse DNS name, and the MAC or IPv4 address hidden inside",
      line("address", "IPv6 address"))
def ipv6_inspect(address):
    v = required(address, "address").strip().strip("[]").split("/")[0].split("%")[0]
    try:
        ip = ipaddress.IPv6Address(v)
    except ValueError:
        raise ToolError("Not an IPv6 address (like 2001:db8::1)") from None
    kind = ("loopback" if ip.is_loopback else "link-local (this network segment only)" if ip.is_link_local else
            "unique local (private, like 192.168.x.x)" if ip in ipaddress.ip_network("fc00::/7") else "multicast" if ip.is_multicast else
            "documentation example" if ip in ipaddress.ip_network("2001:db8::/32") else "6to4 (old IPv4 transition)" if ip.sixtofour else
            "Teredo tunnel" if ip.teredo else "global unicast (public)" if ip.is_global else "special")
    rows = [("full", ip.exploded), ("short", ip.compressed), ("type", kind), ("reverse DNS", ip.reverse_pointer)]
    if ip.is_multicast:
        scopes = {1: "interface", 2: "link", 4: "admin", 5: "site", 8: "organisation", 14: "global"}
        rows.append(("multicast scope", scopes.get(ip.packed[1] & 0x0F, "?")))
    if ip.ipv4_mapped:
        rows.append(("IPv4 inside", f"{ip.ipv4_mapped} (IPv4-mapped)"))
    if ip.sixtofour:
        rows.append(("IPv4 inside", f"{ip.sixtofour} (6to4)"))
    if ip.teredo:
        rows.append(("Teredo", f"server {ip.teredo[0]}, client {ip.teredo[1]}"))
    iid = ip.packed[8:]
    if iid[3:5] == b"\xff\xfe":
        mac = bytes([iid[0] ^ 0x02]) + iid[1:3] + iid[5:8]
        rows.append(("MAC inside (EUI-64)", ":".join(f"{b:02x}" for b in mac)))
        rows.append(("privacy", "the address reveals this device's hardware address: turn on IPv6 privacy extensions"))
    elif not ip.is_multicast and not ip.is_loopback:
        rows.append(("interface ID", "random or manual (no MAC inside)"))
    rows.append(("network /64", str(ipaddress.IPv6Network(f"{ip}/64", strict=False))))
    return table(rows)

ARP_LINE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\D.*?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})")

def _gateway() -> str:
    try:
        for ln in Path("/proc/net/route").read_text().splitlines()[1:]:
            f = ln.split()
            if len(f) > 2 and f[1] == "00000000":
                return socket.inet_ntoa(bytes.fromhex(f[2])[::-1])
    except (OSError, ValueError):
        pass
    return ""

@tool("arp-check", "doublet", "ARP conflict check", "network",
      "One hardware address answering for several IPs, above all the router's: the sign of ARP spoofing (a man in the middle) or an IP conflict",
      text("data", "ip neigh / arp -a output (empty = this machine)"))
def arp_check(data):
    raw, gw = data, ""
    if not raw.strip():
        if os.name == "nt":
            raw = subprocess.run(["arp", "-a"], capture_output=True, text=True, errors="replace", timeout=15, check=False).stdout
        else:
            try:
                raw = Path("/proc/net/arp").read_text()
            except OSError:
                raise ToolError("Cannot read the ARP table here: paste the output of ip neigh or arp -a") from None
            gw = _gateway()
    by_mac = {}
    for m in ARP_LINE.finditer(raw):
        mac = m.group(2).lower().replace("-", ":")
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or mac.startswith("01:00:5e"):
            continue
        by_mac.setdefault(mac, set()).add(m.group(1))
    if not by_mac:
        return "The ARP table is empty: no devices talked to this one lately"
    rows, alarm = [], 0
    for mac, ips in sorted(by_mac.items(), key=lambda kv: -len(kv[1])):
        if len(ips) == 1:
            continue
        note = "IPs share one device (IP conflict, or a router with several addresses)"
        if gw and gw in ips:
            note = "THE ROUTER'S ADDRESS IS SHARED: possible ARP spoofing"
            alarm += 1
        rows.append((mac, ", ".join(sorted(ips, key=lambda i: tuple(map(int, i.split("."))))), note))
    head = f"{sum(len(v) for v in by_mac.values())} addresses, {len(by_mac)} devices" + (f", router {gw}" if gw else "")
    if not rows:
        return head + "\n\nEvery IP has its own hardware address: no sign of ARP spoofing"
    out = head + "\n\n" + table(rows, ("hardware address", "IPs", "note"))
    if alarm:
        out += "\n\nSomeone may be reading your traffic. Unplug unknown devices, compare with the router's own MAC on its label, use a VPN meanwhile."
    return out

DNS_NAMES = {"1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google", "9.9.9.9": "Quad9",
             "149.112.112.112": "Quad9", "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS", "100.100.100.100": "Tailscale MagicDNS",
             "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard", "127.0.0.53": "systemd-resolved (local stub)"}

def _dns_owner(ip: str) -> str:
    if ip in DNS_NAMES:
        return DNS_NAMES[ip]
    if ip.startswith(("194.242.2.", "10.64.0.1", "2a07:e340:")):
        return "Mullvad"
    for prefix, owner in (("2606:4700:4700::", "Cloudflare"), ("2001:4860:4860::", "Google"), ("2620:fe::", "Quad9"),
                          ("2620:119:35::", "OpenDNS"), ("2a10:50c0::", "AdGuard"), ("fd7a:115c:a1e0:", "Tailscale")):
        if ip.lower().startswith(prefix):
            return owner
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return ""
    if a.is_loopback:
        return "local resolver on this machine"
    if a.version == 4 and a in ipaddress.ip_network("100.64.0.0/10"):
        return "Tailscale device (or carrier-grade NAT)"
    return "your network (router, Pi-hole...)" if a.is_private else "internet provider or other"

def _dot_on(resolvectl: str) -> bool:
    return "+DNSOverTLS" in resolvectl or bool(re.search(r"DNSOverTLS setting:\s*(yes|opportunistic)", resolvectl))

def _resolver_rows(resolv: str, resolvectl: str) -> tuple[list, list]:
    servers = re.findall(r"^\s*nameserver\s+(\S+)", resolv, re.MULTILINE)
    rows = []
    if resolvectl:
        current = re.findall(r"Current DNS Server:\s*(\S+)", resolvectl)
        listed = [s for block in re.findall(r"DNS Servers:\s*(.+(?:\n\s{14,}.+)*)", resolvectl) for s in block.split()]
        dnssec = re.findall(r"DNSSEC setting:\s*(\S+)", resolvectl)
        servers = list(dict.fromkeys([*current, *listed])) or servers
        rows = [("encrypted (DNS over TLS)", "yes" if _dot_on(resolvectl) else "no"), ("DNSSEC", dnssec[0] if dnssec else "unknown")]
    if not servers:
        raise ToolError("No DNS servers found")
    srv = [(s.split("#")[0], _dns_owner(s.split("#")[0]), s.split("#")[1] if "#" in s else "") for s in servers]
    return srv, rows

@tool("dns-setup", "switchboard", "DNS setup", "network", "Which DNS servers this machine really asks, who runs them, and whether the lookups are encrypted")
def dns_setup():
    import shutil

    if os.name == "nt":
        raw = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, errors="replace", timeout=15, check=False).stdout
        resolv = "\n".join(f"nameserver {ip}" for ip in re.findall(r"DNS Servers[ .:]+([\d.:a-fA-F]+)", raw))
        ctl = ""
    else:
        try:
            resolv = Path("/etc/resolv.conf").read_text()
        except OSError:
            resolv = ""
        ctl = ""
        if shutil.which("resolvectl") and "127.0.0.53" in resolv:
            ctl = subprocess.run(["resolvectl", "status", "--no-pager"], capture_output=True, text=True, errors="replace", timeout=15,
                                 check=False).stdout
    srv, rows = _resolver_rows(resolv, ctl)
    out = table(srv, ("server", "run by", "TLS name"))
    if rows:
        out += "\n\n" + table(rows)
    if ctl and not _dot_on(ctl):
        out += "\n\nLookups travel in plain text. To encrypt: set DNSOverTLS=yes and a DNS=1.1.1.1#cloudflare-dns.com in /etc/systemd/resolved.conf"
    return out

PORTS = {20: ("ftp-data", "FTP data"), 21: ("ftp", "FTP, plain text logins"), 22: ("ssh", "SSH remote shell"), 23: ("telnet", "Telnet, plain text, never expose"),
         25: ("smtp", "mail between servers"), 53: ("dns", "DNS"), 67: ("dhcp", "DHCP server"), 68: ("dhcp", "DHCP client"), 69: ("tftp", "TFTP, no auth"),
         80: ("http", "web"), 110: ("pop3", "mail download, plain"), 123: ("ntp", "time sync"), 135: ("msrpc", "Windows RPC, keep internal"),
         137: ("netbios-ns", "Windows names"), 139: ("netbios-ssn", "old Windows sharing"), 143: ("imap", "mail, plain"), 161: ("snmp", "device monitoring, often default community"),
         389: ("ldap", "directory"), 443: ("https", "web over TLS"), 445: ("smb", "Windows/Samba file sharing, never expose to the internet"),
         465: ("smtps", "mail submission over TLS"), 500: ("isakmp", "IPsec VPN"), 514: ("syslog", "logs"), 548: ("afp", "Apple file sharing"),
         587: ("submission", "mail submission"), 631: ("ipp", "printing (CUPS)"), 853: ("dns-over-tls", "encrypted DNS"), 873: ("rsync", "rsync daemon"),
         993: ("imaps", "mail over TLS"), 995: ("pop3s", "mail over TLS"), 1080: ("socks", "SOCKS proxy"), 1194: ("openvpn", "OpenVPN"),
         1433: ("mssql", "SQL Server, keep internal"), 1883: ("mqtt", "IoT messages, plain"), 1900: ("ssdp", "UPnP discovery"), 2049: ("nfs", "NFS file sharing"),
         2375: ("docker", "Docker API WITHOUT TLS: full root, never expose"), 2376: ("docker-tls", "Docker API over TLS"), 3000: ("dev", "Grafana, Node dev servers"),
         3306: ("mysql", "MySQL/MariaDB, keep internal"), 3389: ("rdp", "Windows Remote Desktop, brute-forced constantly"), 3478: ("stun", "STUN/TURN (calls)"),
         4443: ("https-alt", "web over TLS, alternative"), 5000: ("dev", "Flask, Docker registry, UPnP"), 5060: ("sip", "VoIP"), 5353: ("mdns", "local name discovery (.local)"),
         5432: ("postgresql", "PostgreSQL, keep internal"), 5900: ("vnc", "VNC remote desktop, weak auth"), 6379: ("redis", "Redis, no auth by default"),
         6443: ("kubernetes", "Kubernetes API"), 8006: ("proxmox", "Proxmox web UI"), 8080: ("http-alt", "web, proxies, admin panels"),
         8123: ("home-assistant", "Home Assistant"), 8443: ("https-alt", "web over TLS, admin panels"), 8883: ("mqtts", "MQTT over TLS"),
         9000: ("dev", "Portainer, PHP-FPM, MinIO"), 9090: ("prometheus", "Prometheus, Cockpit"), 9100: ("jetdirect", "printer raw / node exporter"),
         9200: ("elasticsearch", "Elasticsearch, often left open"), 11211: ("memcached", "Memcached, abused for DDoS"), 25565: ("minecraft", "Minecraft server"),
         27017: ("mongodb", "MongoDB, often left open"), 41641: ("tailscale", "Tailscale WireGuard"), 51820: ("wireguard", "WireGuard VPN")}

@tool("port-lookup", "berth", "Port lookup", "network", "What runs on a port number, or which port a service uses, and whether it is risky to expose, offline",
      line("data", "Port, range or service (445, 8000-8100, redis)"))
def port_lookup(data):
    q = required(data, "port or service").lower()
    m = re.fullmatch(r"(\d+)\s*(?:-\s*(\d+))?", q)
    if m:
        a, b = int(m.group(1)), int(m.group(2) or m.group(1))
        if not 0 < a <= b <= 65535 or b - a > 5000:
            raise ToolError("Ports go from 1 to 65535, ranges up to 5000 wide")
        hits = [p for p in range(a, b + 1) if p in PORTS]
        if a == b and not hits:
            try:
                name = socket.getservbyport(a)
            except OSError:
                name = ""
            kind = "well-known (system)" if a < 1024 else "registered" if a < 49152 else "dynamic (temporary client ports)"
            return table([("port", a), ("service", name or "nothing common"), ("range", kind)])
    else:
        hits = [p for p, (n, d) in PORTS.items() if q in n or q in d.lower()]
        if not hits:
            try:
                hits = [socket.getservbyname(q)]
                PORTS.setdefault(hits[0], (q, "from the system list"))
            except OSError:
                raise ToolError(f"No port known for {q}") from None
    risky = ("never expose", "keep internal", "no auth", "plain", "weak", "left open", "abused", "brute")
    rows = [(p, PORTS[p][0], PORTS[p][1], "!" if any(r in PORTS[p][1] for r in risky) else "") for p in hits]
    return table(rows, ("port", "service", "what", "risk")) if rows else "No common service in that range"

@tool("wireguard", "conduit", "WireGuard config check", "network", "Peers, allowed IPs, full or split tunnel, overlapping routes, keepalive and DNS of a wg0.conf, keys never shown",
      path("path", "WireGuard .conf file"))
def wireguard(path):
    p = file(path, 1_000_000)
    sections, cur = [], None
    for ln in p.read_text(errors="replace").splitlines():
        ln = ln.split("#", 1)[0].strip()
        if re.fullmatch(r"\[(Interface|Peer)\]", ln, re.I):
            cur = {"_": ln[1:-1].lower()}
            sections.append(cur)
        elif "=" in ln and cur is not None:
            k, v = (x.strip() for x in ln.split("=", 1))
            cur[k.lower()] = v
    iface = next((s for s in sections if s["_"] == "interface"), None)
    peers = [s for s in sections if s["_"] == "peer"]
    if not iface:
        raise ToolError("No [Interface] section: not a WireGuard config")
    notes = []
    if "privatekey" not in iface and "postup" not in iface:
        notes.append("no PrivateKey in [Interface]")
    elif re.fullmatch(r"[A-Za-z0-9+/]{43}=", iface.get("privatekey", "")) is None and "privatekey" in iface:
        notes.append("PrivateKey is not a 44-character WireGuard key")
    if os.name != "nt" and p.stat().st_mode & 0o077:
        notes.append(f"file is readable by others (mode {p.stat().st_mode & 0o777:o}): chmod 600")
    rows, nets = [], []
    for i, peer in enumerate(peers, 1):
        allowed = [a.strip() for a in peer.get("allowedips", "").split(",") if a.strip()]
        full = any(a in ("0.0.0.0/0", "::/0") for a in allowed)
        for a in allowed:
            try:
                nets.append((i, ipaddress.ip_network(a, strict=False)))
            except ValueError:
                notes.append(f"peer {i}: bad AllowedIPs entry {a}")
        rows.append((i, peer.get("endpoint", "(none: they connect to you)"), ", ".join(allowed)[:50] or "NONE",
                     "full tunnel" if full else "split", peer.get("persistentkeepalive", "off"), "yes" if "presharedkey" in peer else "no"))
        if "publickey" not in peer:
            notes.append(f"peer {i}: no PublicKey")
        if not allowed:
            notes.append(f"peer {i}: no AllowedIPs, no traffic will reach it")
        if "endpoint" in peer and "persistentkeepalive" not in peer:
            notes.append(f"peer {i}: no PersistentKeepalive, the tunnel may go quiet behind NAT (25 is usual)")
    for (i, a), (j, b) in combinations(nets, 2):
        if i != j and a.version == b.version and a.overlaps(b) and a.prefixlen and b.prefixlen:
            notes.append(f"peers {i} and {j} both claim {a if a.prefixlen >= b.prefixlen else b}: only one gets that traffic")
    if any(r[3] == "full tunnel" for r in rows) and "dns" not in iface:
        notes.append("full tunnel but no DNS line: DNS questions may leak outside the tunnel")
    head = table([("address", iface.get("address", "not set")), ("listen port", iface.get("listenport", "random")), ("DNS", iface.get("dns", "not set")),
                  ("MTU", iface.get("mtu", "auto")), ("peers", len(peers))])
    out = head + "\n\n" + (table(rows, ("peer", "endpoint", "allowed IPs", "tunnel", "keepalive", "preshared")) if rows else "No peers")
    return out + "\n\n" + ("\n".join(f"! {n}" for n in notes) if notes else "Looks fine")

@tool("compose-audit", "quarry", "Docker Compose audit", "network", "Risky settings in a docker-compose.yml: privileged, docker.sock, ports open on every interface, host network, :latest, passwords in plain text",
      path("path", "docker-compose.yml"))
def compose_audit(path):
    lines = file(path, 5_000_000).read_text(errors="replace").splitlines()
    rows, service, services, in_services, key, svc_ind = [], "", 0, False, "", 0
    for n, raw in enumerate(lines, 1):
        ln = raw.split(" #", 1)[0].rstrip()
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip())
        if ind == 0:
            in_services = ln.startswith("services:")
            continue
        m = re.match(r"^ +([\w.-]+):\s*$", ln)
        if in_services and m and ind == (svc_ind or ind):
            svc_ind = ind
            service, services, key = m.group(1), services + 1, ""
            continue
        s = ln.strip()
        m = re.match(r"([\w_]+):", s)
        if m and not s.startswith("-"):
            key = m.group(1)

        def add(level, what):
            rows.append((f"{n}", service or "-", level, what))

        if re.match(r"privileged:\s*true", s):
            add("high", "privileged: full access to the host")
        if "docker.sock" in s:
            add("high", "docker.sock mounted: whoever controls this container controls the host" + (" (read-only does not help)" if ":ro" in s else ""))
        if re.match(r"network_mode:\s*['\"]?host", s):
            add("medium", "host network: every port it opens is open on the host")
        if re.match(r"pid:\s*['\"]?host", s):
            add("medium", "shares the host's process list")
        if key == "cap_add" and s.lstrip("- ").strip("'\"") in ("SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "ALL"):
            add("medium", f"extra capability {s.lstrip('- ')}")
        if re.match(r"-?\s*['\"]?/:/", s.lstrip("- ")) or re.match(r"-\s*['\"]?/(etc|root|var/run|proc|sys)?:", s):
            add("high", f"host folder mounted: {s.lstrip('- ')[:40]}")
        if key == "ports" and s.startswith("-"):
            port = s.lstrip("- ").strip("'\"")
            if re.fullmatch(r"\d+(-\d+)?:\d+(-\d+)?(/\w+)?|0\.0\.0\.0:.*", port):
                add("low", f"port {port} open on every interface (bind to 127.0.0.1: or a LAN IP if only local)")
        m = re.match(r"image:\s*['\"]?([^'\"\s]+)", s)
        if m and (m.group(1).endswith(":latest") or ":" not in m.group(1).rsplit("/", 1)[-1]) and "@sha256" not in m.group(1):
            add("low", f"{m.group(1)} has no fixed version: an update can change it under you")
        m = re.match(r"-?\s*['\"]?([A-Z0-9_]*(PASSWORD|SECRET|TOKEN|API_KEY|PASS)[A-Z0-9_]*)['\"]?\s*[:=]\s*['\"]?([^'\"\s]+)", s.lstrip("- "))
        if m and not m.group(3).startswith("${") and m.group(3) not in ("''", '""'):
            add("medium", f"{m.group(1)} written in the file: use an .env file or secrets")
    if not services:
        raise ToolError("No services: found: not a Compose file")
    order = {"high": 0, "medium": 1, "low": 2}
    rows.sort(key=lambda r: (order[r[2]], int(r[0])))
    head = f"{services} services, {len(rows)} findings\n\n"
    return head + (table(rows, ("line", "service", "risk", "what")) if rows else "Nothing risky found")

@tool("dockerfile-audit", "hull", "Dockerfile audit", "network", "Risky lines in a Dockerfile: root user, unpinned base images, curl | sh, secrets in ENV/ARG, ADD from a URL, COPY . without .dockerignore",
      path("path", "Dockerfile"))
def dockerfile_audit(path):
    p = file(path, 2_000_000)
    lines, buf, start = [], "", 0
    for n, raw in enumerate(p.read_text(errors="replace").splitlines(), 1):
        s = raw.strip()
        if not buf and (not s or s.startswith("#")):
            continue
        start = start or n
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        lines.append((start, buf + s))
        buf, start = "", 0
    if buf:
        lines.append((start, buf))
    rows, stages, user, health = [], set(), "", False

    def add(n, level, what):
        rows.append((str(n), level, what))

    for n, ln in lines:
        op, _, arg = ln.partition(" ")
        op, arg = op.upper(), arg.strip()
        if op == "FROM":
            parts = [a for a in arg.split() if not a.startswith("--")]
            image = parts[0] if parts else ""
            if len(parts) >= 3 and parts[1].lower() == "as":
                stages.add(parts[2].lower())
            user = ""
            if image.lower() not in stages and image != "scratch" and "@sha256:" not in image and not image.startswith("$"):
                tag = image.rsplit("/", 1)[-1].partition(":")[2]
                if not tag or tag == "latest":
                    add(n, "low", f"{image} has no fixed version: rebuilds can pull a different image")
        elif op == "USER":
            user = arg.split(":")[0]
        elif op == "HEALTHCHECK":
            health = True
        elif op in ("ENV", "ARG"):
            m = re.search(r"([A-Za-z0-9_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)[A-Za-z0-9_]*)\s*[= ]\s*['\"]?([^'\"\s]+)", arg, re.I)
            if m and not m.group(3).startswith("$"):
                add(n, "high", f"{op} {m.group(1)} has a value: it stays readable in the image layers (use a build secret)")
        elif op == "ADD":
            if re.search(r"\bhttps?://", arg):
                add(n, "medium", "ADD from a URL: no checksum (use --checksum= or curl + sha256sum)" if "--checksum" not in arg else "")
            elif not re.search(r"\.(tar|tgz|gz|bz2|xz|zst)\b", arg):
                add(n, "low", "ADD of local files: COPY is plainer and does not unpack or download")
        elif op == "EXPOSE" and re.search(r"\b22\b", arg):
            add(n, "medium", "exposes SSH: use docker exec instead of an SSH server in the container")
        if op in ("RUN", "CMD", "ENTRYPOINT"):
            if re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b", arg):
                add(n, "high", "pipes a download straight into a shell: nothing checks what runs")
            if re.search(r"chmod\s+(-R\s+)?(0?777|a\+rwx)", arg):
                add(n, "medium", "chmod 777: every user and process can change these files")
            if re.search(r"\bsudo\b", arg):
                add(n, "low", "sudo in a build step: build steps already run as the current USER")
            if "apt-get update" in arg and "install" not in arg:
                add(n, "low", "apt-get update in its own RUN: the cached layer goes stale, put it in the same RUN as install")
            if re.search(r"apt-get\s+(-\S+\s+)*install", arg) and "--no-install-recommends" not in arg:
                add(n, "low", "apt-get install without --no-install-recommends: a larger image with more to patch")
        if op in ("COPY", "ADD") and re.search(r"(^|\s)\.\s+\S", arg + " ") and not (p.parent / ".dockerignore").exists():
            add(n, "medium", "copies the whole folder and there is no .dockerignore: .git and .env can end up in the image")
    rows = [r for r in rows if r[2]]
    if user in ("", "root", "0"):
        add(lines[-1][0] if lines else 0, "medium", "the final image runs as root (add a USER line)")
    if not health and lines:
        add(lines[-1][0], "low", "no HEALTHCHECK: Docker cannot tell a hung container from a working one")
    if not rows:
        return f"{len(lines)} instructions, nothing risky found"
    order = {"high": 0, "medium": 1, "low": 2}
    rows.sort(key=lambda r: (order[r[1]], int(r[0])))
    return f"{len(lines)} instructions, {len(rows)} finding{'s' * (len(rows) != 1)}\n\n" + table(rows, ("line", "level", "finding"))

def _ip(s):
    try:
        return ipaddress.ip_address(s.strip())
    except ValueError:
        raise ToolError(f"Invalid IP address: {s.strip()}") from None

@tool("ip-range", "tiler", "IP range to CIDR", "network", "Turn ranges like 10.0.0.5-10.0.0.20 into the fewest CIDR blocks, and merge a list of networks",
      text("data", "Ranges, networks or addresses, one per line", "10.0.0.5-10.0.0.20\n192.168.1.0/25\n192.168.1.128/25"))
def ip_range(data):
    nets = []
    for ln in required(data, "ranges").splitlines():
        ln = ln.split("#", 1)[0].strip()
        if not ln:
            continue
        a, dash, b = ln.partition("-")
        if dash and "/" not in ln:
            lo, hi = _ip(a), _ip(b)
            if lo.version != hi.version:
                raise ToolError(f"Mixed IPv4 and IPv6: {ln}")
            if lo > hi:
                lo, hi = hi, lo
            nets += ipaddress.summarize_address_range(lo, hi)
        else:
            nets.append(_network(ln))
    if not nets:
        raise ToolError("Missing: ranges")
    out = []
    for v in (4, 6):
        merged = list(ipaddress.collapse_addresses(n for n in nets if n.version == v))
        if merged:
            total = sum(n.num_addresses for n in merged)
            out.append(f"IPv{v}: {len(merged)} block{'s' * (len(merged) != 1)}, {total:,} addresses\n" + table(
                [(str(n), str(n[0]), str(n[-1]), f"{n.num_addresses:,}") for n in merged], ("CIDR", "first", "last", "addresses")))
    return "\n\n".join(out)

NGINX_WEAK = re.compile(r"\b(RC4|DES|3DES|MD5|NULL|EXPORT|aNULL|eNULL)\b")

@tool("nginx-audit", "rampart", "nginx audit", "network", "Risky settings in an nginx config: old TLS, directory listing, the alias off-by-slash, missing security headers, version banner",
      text("data", "nginx config text (empty = read /etc/nginx)"))
def nginx_audit(data):
    if data.strip():
        files = [("pasted", data)]
    else:
        root = Path("/etc/nginx")
        if not root.is_dir():
            raise ToolError("No /etc/nginx here: paste the config text")
        files = [(str(f), f.read_text(errors="replace")) for f in [root / "nginx.conf", *sorted(root.glob("conf.d/*.conf")), *sorted(root.glob("sites-enabled/*"))]
                 if f.is_file() and os.access(f, os.R_OK)]
    rows, all_text = [], ""
    for name, src in files:
        loc = ""
        for n, s in ((n, part.strip()) for n, raw in enumerate(src.splitlines(), 1) for part in re.findall(r"[^{};]*[{};]?", raw.split("#", 1)[0])):
            if not s:
                continue
            all_text += s + "\n"
            where = f"{Path(name).name}:{n}"
            m = re.match(r"location\s+(?:=\s*|\^~\s*)?(/\S*)\s*\{", s)
            if m:
                loc = m.group(1)
            m = re.match(r"alias\s+(\S+?);", s)
            if m and loc and not loc.endswith("/") and m.group(1).endswith("/"):
                rows.append((where, "high", f"location {loc} without / but alias ends in /: {loc}../ reads the parent folder"))
            if re.match(r"autoindex\s+on", s):
                rows.append((where, "medium", "autoindex on: anyone can list the folder"))
            m = re.match(r"ssl_protocols\s+(.+);", s)
            if m and re.search(r"SSLv[23]|TLSv1(\.1)?\b(?!\.[23])", m.group(1)):
                rows.append((where, "high", f"old TLS allowed: {m.group(1)} (keep TLSv1.2 TLSv1.3)"))
            m = re.match(r"ssl_ciphers\s+(.+);", s)
            if m and NGINX_WEAK.search(m.group(1).replace("!", " !")) and not all(f"!{w}" in m.group(1) for w in NGINX_WEAK.findall(m.group(1))):
                rows.append((where, "high", f"weak ciphers allowed: {', '.join(sorted(set(NGINX_WEAK.findall(m.group(1)))))}"))
            if re.match(r"server_tokens\s+on", s):
                rows.append((where, "low", "server_tokens on: every error page shows the nginx version"))
            if re.match(r"proxy_pass\s+https?://\$(host|http_|arg_|request)", s):
                rows.append((where, "high", "proxy_pass target taken from the request: the server can be made to fetch any address"))
            if re.match(r"client_max_body_size\s+0;", s):
                rows.append((where, "low", "client_max_body_size 0: uploads of any size"))
    low = all_text.lower()
    if "server_tokens off" not in low and not any("server_tokens" in r[2] for r in rows):
        rows.append(("-", "low", "server_tokens not set: nginx shows its version by default"))
    if re.search(r"listen\s+[^;]*443|ssl_certificate\s", low) and "strict-transport-security" not in low:
        rows.append(("-", "medium", "TLS on but no Strict-Transport-Security header"))
    for h, why in (("x-content-type-options", "browsers may guess file types"), ("content-security-policy", "no CSP against injected scripts"),
                   ("x-frame-options", "pages can be framed (clickjacking)")):
        if h not in low and not (h == "x-frame-options" and "frame-ancestors" in low):
            rows.append(("-", "low", f"no {h} header: {why}"))
    if not re.search(r"location\s+~\*?\s+/\\\.", all_text):
        rows.append(("-", "low", "no rule blocking dot files: a stray .git or .env in the web root is downloadable"))
    order = {"high": 0, "medium": 1, "low": 2}
    rows.sort(key=lambda r: order[r[1]])
    return f"{len(files)} file{'s' * (len(files) != 1)} read\n\n" + table(rows, ("where", "level", "finding"))

def _curl_parse(cmd):
    import shlex

    try:
        args = shlex.split(cmd.replace("\\\n", " ").replace("^\n", " "))
    except ValueError as e:
        raise ToolError(f"Cannot read the command: {e}") from None
    if not args or args[0].rsplit("/", 1)[-1] not in ("curl", "curl.exe"):
        raise ToolError("Paste a command that starts with curl")
    r = {"method": None, "headers": [], "data": [], "form": [], "url": None, "user": None, "insecure": False, "follow": False, "get": False, "json": None}
    it = iter(args[1:])
    for a in it:
        if a.startswith("--") and "=" in a:
            a, v = a.split("=", 1)
            it = iter([v, *it])
        if a in ("-X", "--request"):
            r["method"] = next(it, "GET").upper()
        elif a in ("-H", "--header"):
            k, _, v = next(it, "").partition(":")
            r["headers"].append((k.strip(), v.strip()))
        elif a in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode"):
            r["data"].append(next(it, ""))
        elif a == "--json":
            r["json"] = next(it, "")
        elif a in ("-F", "--form"):
            r["form"].append(next(it, ""))
        elif a in ("-u", "--user"):
            r["user"] = next(it, "")
        elif a in ("-b", "--cookie"):
            r["headers"].append(("Cookie", next(it, "")))
        elif a in ("-A", "--user-agent"):
            r["headers"].append(("User-Agent", next(it, "")))
        elif a in ("-e", "--referer"):
            r["headers"].append(("Referer", next(it, "")))
        elif a in ("-k", "--insecure"):
            r["insecure"] = True
        elif a in ("-L", "--location"):
            r["follow"] = True
        elif a in ("-G", "--get"):
            r["get"] = True
        elif a in ("-I", "--head"):
            r["method"] = "HEAD"
        elif a == "--url":
            r["url"] = next(it, "")
        elif a in ("-o", "--output", "-w", "--write-out", "-m", "--max-time", "--connect-timeout", "--retry", "-x", "--proxy"):
            next(it, None)
        elif not a.startswith("-") and not r["url"]:
            r["url"] = a
    if not r["url"]:
        raise ToolError("No URL in the command")
    if not r["method"]:
        r["method"] = "POST" if (r["data"] or r["form"] or r["json"] is not None) and not r["get"] else "GET"
    return r

@tool("curl-convert", "interpreter", "curl to code", "network", "Turn a curl command (copied from the browser's network tab) into Python requests and JavaScript fetch code",
      text("data", "curl command"))
def curl_convert(data):
    r = _curl_parse(required(data, "curl command"))
    body = "&".join(r["data"])
    url = r["url"]
    if r["get"] and body:
        url += ("&" if "?" in url else "?") + body
        body = ""
    hdr = dict(r["headers"])
    if r["json"] is not None:
        hdr.setdefault("Content-Type", "application/json")
        body = r["json"]
    py = ["import requests", "", f"response = requests.request(", f"    {r['method']!r},", f"    {url!r},"]
    if hdr:
        py.append("    headers={" + ", ".join(f"{k!r}: {v!r}" for k, v in hdr.items()) + "},")
    if r["form"]:
        py.append("    files={" + ", ".join(f"{k!r}: {('open(' + repr(v[1:]) + ', \"rb\")') if v.startswith('@') else repr(v)}" for k, _, v in (f.partition("=") for f in r["form"])) + "},")
    if body:
        try:
            py.append(f"    json={json.loads(body)!r},")
        except ValueError:
            py.append(f"    data={body!r},")
    if r["user"]:
        u, _, pw = r["user"].partition(":")
        py.append(f"    auth=({u!r}, {pw!r}),")
    if r["insecure"]:
        py.append("    verify=False,")
    py.append(f"    allow_redirects={r['follow'] or r['method'] == 'GET'},")
    py += ["    timeout=30,", ")", "print(response.status_code)", "print(response.text)"]
    js_opts = [f"  method: {json.dumps(r['method'])},"]
    if r["user"]:
        hdr = {**hdr, "Authorization": "Basic " + base64.b64encode(r["user"].encode()).decode()}
    if hdr:
        js_opts.append("  headers: " + json.dumps(hdr, ensure_ascii=False) + ",")
    if body:
        js_opts.append(f"  body: {json.dumps(body, ensure_ascii=False)},")
    if not r["follow"] and r["method"] != "GET":
        js_opts.append('  redirect: "manual",')
    js = [f"const response = await fetch({json.dumps(url)}, {{", *js_opts, "});", "console.log(response.status, await response.text());"]
    out = "Python (requests)\n\n" + "\n".join(py) + "\n\nJavaScript (fetch)\n\n" + "\n".join(js)
    notes = []
    if any(k.lower() in ("authorization", "cookie", "x-api-key", "x-csrf-token") for k in hdr) or r["user"]:
        notes.append("contains login data: do not paste this code anywhere public")
    if r["insecure"]:
        notes.append("-k turned off certificate checks (verify=False); fetch cannot do that")
    return out + ("\n\n" + "\n".join(f"! {n}" for n in notes) if notes else "")

ACCESS_LINE = re.compile(r'(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?')
PROBES = re.compile(r"wp-login|wp-admin|xmlrpc|/\.env|/\.git|phpmyadmin|/cgi-bin|\.php\b|/admin|/actuator|/server-status|/\.aws|/boaform|/HNAP1|/shell|/vendor/phpunit|\.\./", re.I)
BOTS = re.compile(r"bot|crawl|spider|curl|wget|python|go-http|zgrab|masscan|nmap|scan|httpx|nuclei", re.I)

@tool("access-log", "footfall", "Web server access log", "network", "An nginx, Apache or Caddy access log in combined format: top visitors, pages, status codes, busiest hours, bots and scanners probing for weak spots",
      path("path", "Access log file"))
def access_log(path):
    from collections import Counter

    ips, pages, codes, hours, agents, probers, errors = Counter(), Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
    n = bad = sent = 0
    with file(path, 2_000_000_000).open(errors="replace") as f:
        for ln in f:
            m = ACCESS_LINE.match(ln)
            if not m:
                bad += 1
                continue
            ip, when, _method, url, code, nbytes, _ref, ua = m.groups()
            n += 1
            ips[ip] += 1
            page = url.split("?")[0][:80]
            pages[page] += 1
            codes[code] += 1
            hours[when[12:14]] += 1
            sent += int(nbytes) if nbytes != "-" else 0
            if ua and BOTS.search(ua):
                agents[ua[:70]] += 1
            if PROBES.search(url):
                probers[ip] += 1
            if code[0] in "45":
                errors[(code, page)] += 1
    if not n:
        raise ToolError("No lines in combined log format (IP - - [time] \"GET /path HTTP/1.1\" 200 1234 …)")
    out = f"{n} requests from {len(ips)} addresses, {size(sent)} sent" + (f", {bad} lines skipped" if bad else "") + "\n\n"
    out += table(sorted(codes.items()), ("status", "requests")) + "\n\n"
    out += table(ips.most_common(10), ("top visitor", "requests")) + "\n\n"
    out += table(pages.most_common(10), ("top page", "requests")) + "\n\n"
    if errors:
        out += table([(c, p, k) for (c, p), k in errors.most_common(10)], ("error", "page", "times")) + "\n\n"
    busy = sorted(hours.items())
    peak = max(hours.values())
    out += "Requests by hour (log time zone):\n" + "\n".join(f"  {h}  {'█' * max(1, round(k / peak * 30))} {k}" for h, k in busy) + "\n\n"
    if agents:
        out += table(agents.most_common(8), ("bot or script", "requests")) + "\n\n"
    if probers:
        out += f"{len(probers)} addresses asked for typical attack paths (.env, .git, wp-login, phpMyAdmin, ../):\n" + table(probers.most_common(10), ("address", "probes"))
    else:
        out += "No requests for typical attack paths."
    return out.rstrip()

@tool("ntp", "drift", "Clock drift", "network", "How far this machine's clock is from a time server (NTP), with delay and stratum",
      line("server", "Time server", "pool.ntp.org"), network=True)
def ntp(server):
    host = required(server, "server")
    if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", host):
        raise ToolError("Invalid server name")
    epoch = 2208988800
    results = []
    for _ in range(3):
        packet = bytearray(48)
        packet[0] = 0x23
        t1 = time.time()
        packet[40:48] = struct.pack("!II", int(t1) + epoch, int((t1 % 1) * 2**32))
        try:
            with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(4)
                s.sendto(packet, (host, 123))
                data, addr = s.recvfrom(512)
        except (OSError, TimeoutError) as e:
            raise ToolError(f"No answer from {host} ({e})") from None
        t4 = time.time()
        if len(data) < 48:
            raise ToolError("Short answer from the server")

        def ts(off):
            sec, frac = struct.unpack("!II", data[off:off + 8])
            return sec - epoch + frac / 2**32

        t2, t3 = ts(32), ts(40)
        results.append(((t2 - t1 + t3 - t4) / 2, (t4 - t1) - (t3 - t2), data, addr[0]))
    offset, delay, data, ip = min(results, key=lambda r: r[1])
    stratum = data[1]
    ref = data[12:16]
    ref_id = ref.decode("ascii", "replace").strip("\x00") if stratum <= 1 else ".".join(map(str, ref))
    verdict = "fine" if abs(offset) < 0.1 else "noticeable: TLS and 2FA codes still work" if abs(offset) < 30 else "far off: 2FA codes and TLS may fail"
    sign = "ahead" if offset < 0 else "behind"
    return table([("server", f"{host} ({ip})"), ("offset", f"{abs(offset) * 1000:.1f} ms {sign}"), ("verdict", verdict),
                  ("round trip", f"{delay * 1000:.1f} ms"), ("stratum", stratum), ("reference", ref_id or "?")])

@tool("dns-race", "racetrack", "DNS resolver race", "network", "Which DNS resolver answers fastest from here: your own, Cloudflare, Google, Quad9 and others",
      line("domain", "Name to look up", "example.com"), line("extra", "Another resolver IP to include (optional)"), network=True)
def dns_race(domain, extra):
    import dns.exception
    import dns.resolver

    name = required(domain, "domain").strip().rstrip(".")
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", name):
        raise ToolError("Invalid domain")
    servers = {"Cloudflare": "1.1.1.1", "Google": "8.8.8.8", "Quad9": "9.9.9.9", "AdGuard": "94.140.14.14", "OpenDNS": "208.67.222.222"}
    try:
        own = dns.resolver.Resolver().nameservers
    except dns.resolver.NoResolverConfiguration:
        own = []
    for i, ip in enumerate(own[:2]):
        servers[f"system {i + 1}"] = str(ip)
    if extra.strip():
        try:
            servers["yours"] = str(ipaddress.ip_address(extra.strip()))
        except ValueError:
            raise ToolError("The extra resolver must be an IP address") from None

    def race(item):
        label, ip = item
        r = dns.resolver.Resolver(configure=False)
        r.nameservers, r.lifetime = [ip], 3
        times, answer = [], "–"
        for q in (name, name, f"ego-{os.getpid()}-{time.time_ns() % 100000}.{name}"):
            t = time.perf_counter()
            try:
                res = r.resolve(q, "A")
                answer = res[0].to_text() if q == name else answer
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                pass
            except (dns.exception.DNSException, OSError):
                return label, ip, None, None, "no answer"
            times.append((time.perf_counter() - t) * 1000)
        return label, ip, min(times[:2]), times[2], answer

    with ThreadPoolExecutor(8) as ex:
        res = list(ex.map(race, servers.items()))
    ok = sorted((r for r in res if r[2] is not None), key=lambda r: r[2])
    rows = [(lab, ip, f"{c:.0f} ms", f"{u:.0f} ms", a) for lab, ip, c, u, a in ok] + [(lab, ip, "–", "–", a) for lab, ip, c, _, a in res if c is None]
    head = f"Fastest: {ok[0][0]} ({ok[0][1]})\n\n" if ok else ""
    return head + table(rows, ("resolver", "address", "cached", "uncached", "answer")) + "\n\ncached = best of two lookups of the name, uncached = a random name the resolver cannot have stored"

LAYERS = {"pppoe": (8, "PPPoE (DSL, many fibre lines)"), "6in4": (20, "IPv6-in-IPv4 tunnel"), "gre": (24, "GRE over IPv4"),
          "vxlan": (50, "VXLAN over IPv4"), "wireguard": (60, "WireGuard over IPv4"), "wireguard6": (80, "WireGuard over IPv6"),
          "ipsec": (73, "IPsec ESP tunnel, AES-GCM (about)"), "openvpn": (69, "OpenVPN UDP, AES-GCM (about)"), "ipip": (20, "IP-in-IP")}

@tool("mtu", "girth", "MTU calculator", "network", "What fits through stacked tunnels and links: inner MTU and TCP MSS after PPPoE, WireGuard, IPsec, VXLAN and others",
      line("mtu", "Outer MTU", "1500"), line("layers", "Layers from outside in, comma separated (pppoe, wireguard, wireguard6, ipsec, openvpn, vxlan, gre, 6in4, ipip)", "pppoe, wireguard"))
def mtu(mtu, layers):
    cur = number(mtu, "MTU", 576, 65535)
    rows = [("link", "", cur)]
    for name in [x.strip().lower() for x in layers.split(",") if x.strip()]:
        if name not in LAYERS:
            raise ToolError(f"Unknown layer {name}; known: {', '.join(LAYERS)}")
        over, what = LAYERS[name]
        cur -= over
        rows.append((what, f"-{over}", cur))
    if cur < 576:
        raise ToolError(f"Only {cur} bytes left: below the IPv4 minimum of 576")
    out = table(rows, ("layer", "bytes", "MTU left"))
    out += "\n\n" + table([("inner MTU", cur), ("TCP MSS over IPv4", cur - 40), ("TCP MSS over IPv6", cur - 60),
                           ("largest ping (IPv4, don't fragment)", f"ping -M do -s {cur - 28}")])
    if cur < 1280:
        out += "\n\nBelow 1280: IPv6 will not work inside this tunnel."
    return out

@tool("bdp", "reservoir", "Bandwidth-delay", "network", "How big a TCP window a link needs, what one connection can reach at this latency, and what packet loss costs",
      line("bandwidth", "Bandwidth (Mbit/s)", "1000"), line("rtt", "Round trip (ms)", "30"), line("loss", "Packet loss (%)", "0"))
def bdp(bandwidth, rtt, loss):
    try:
        mbit, ms, lost = float(required(bandwidth, "bandwidth").replace(",", ".")), float(required(rtt, "RTT").replace(",", ".")), float((loss or "0").replace(",", "."))
    except ValueError:
        raise ToolError("Bandwidth, round trip and loss must be numbers") from None
    if mbit <= 0 or ms <= 0 or not 0 <= lost < 100:
        raise ToolError("Bandwidth and round trip must be positive, loss below 100 %")
    need = mbit * 1e6 / 8 * ms / 1000
    rows = [("bandwidth-delay product", size(need)), ("window 64 KiB (no scaling) reaches", f"{65536 * 8 / (ms / 1000) / 1e6:.1f} Mbit/s")]
    rmem = Path("/proc/sys/net/ipv4/tcp_rmem")
    if rmem.exists():
        mx = int(rmem.read_text().split()[2])
        rows.append((f"this machine's max receive buffer {size(mx)} reaches", f"{min(mbit, mx / 2 * 8 / (ms / 1000) / 1e6):.1f} Mbit/s (about half is the window)"))
        if mx / 2 < need:
            rows.append(("tip", f"sudo sysctl -w net.ipv4.tcp_rmem='4096 131072 {int(need * 2)}'"))
    if lost:
        mathis = 1460 * 8 / (ms / 1000) * 1.22 / (lost / 100) ** 0.5 / 1e6
        rows.append(("one connection with this loss (Mathis)", f"{min(mbit, mathis):.1f} Mbit/s"))
    return table(rows)


NET_PERMISSION = ("allowed", "I own this target or have written permission to test it", "no", "yes")


def _net_ok(v: str):
    if v != "yes":
        raise ToolError("Only probe systems you own or have written permission to test. Set the permission field to yes.")


FLAG_BITS = [("URG", 0x20, "urgent"), ("ACK", 0x10, "acknowledges data"), ("PSH", 0x08, "push to the app"),
             ("RST", 0x04, "reset: connection refused or torn down"), ("SYN", 0x02, "start a connection"), ("FIN", 0x01, "no more data")]
FLAG_ALIAS = {"U": "URG", "A": "ACK", "P": "PSH", "R": "RST", "S": "SYN", "F": "FIN"}


@tool("tcp-flags", "semaphore", "TCP flags", "network",
      "Read a set of TCP flags (SYN ACK …, a letters string like SA, or a number) and say what the packet means and which nmap scan sends it",
      line("flags", "Flags, e.g. SYN ACK, SA, or 0x12", "SYN ACK"))
def tcp_flags(flags):
    s = required(flags, "flags").strip()
    val = 0
    if re.fullmatch(r"(0x)?[0-9a-fA-F]+", s) and not re.fullmatch(r"[sSaApPrRfFuU]+", s):
        val = int(s, 16) if s.lower().startswith("0x") else int(s, 16 if re.search(r"[a-fA-F]", s) else 10)
    else:
        words = re.split(r"[\s,|+]+", s.upper())
        for w in words:
            w = FLAG_ALIAS.get(w, w)
            bit = next((b for n, b, _ in FLAG_BITS if n == w), None)
            if bit is None and len(w) > 1 and all(c in FLAG_ALIAS for c in w):
                for c in w:
                    val |= next(b for n, b, _ in FLAG_BITS if n == FLAG_ALIAS[c])
            elif bit is None:
                raise ToolError(f"Unknown flag: {w}. Use SYN ACK FIN RST PSH URG, letters like SA, or a number")
            else:
                val |= bit
    on = [(n, d) for n, b, d in FLAG_BITS if val & b]
    rows = [(n, "set", d) for n, d in on] or [("—", "none", "no flags set")]
    setnames = {n for n, _ in on}
    verdict = ("NULL scan: no flags, slips past simple filters" if not setnames else
               "XMAS scan: FIN+PSH+URG" if setnames == {"FIN", "PSH", "URG"} else
               "FIN scan" if setnames == {"FIN"} else
               "SYN: a connection request, or an nmap SYN (-sS) scan" if setnames == {"SYN"} else
               "SYN-ACK: the server accepts (port open)" if setnames == {"SYN", "ACK"} else
               "RST-ACK: the port is closed" if setnames == {"RST", "ACK"} else
               "connection teardown (FIN-ACK)" if setnames == {"FIN", "ACK"} else
               "normal data/ACK packet" if setnames == {"ACK"} or setnames == {"PSH", "ACK"} else
               "unusual combination")
    return f"0x{val:02x} = {'+'.join(setnames) or 'none'}\n\n" + table(rows, ("flag", "state", "meaning")) + "\n\n" + verdict


SEC_HEADERS = {
    "strict-transport-security": ("HSTS", "forces https; include a long max-age"),
    "content-security-policy": ("CSP", "limits where scripts and content may load from"),
    "x-content-type-options": ("nosniff", "stops the browser guessing a file's type"),
    "x-frame-options": ("clickjacking", "or use CSP frame-ancestors"),
    "referrer-policy": ("referrer leak", "controls what URL is sent to other sites"),
    "permissions-policy": ("feature policy", "turns off camera, mic, geolocation and so on"),
    "cross-origin-opener-policy": ("COOP", "isolates the page from other windows"),
}


@tool("header-audit", "frisk", "HTTP header audit", "network",
      "Grade a set of HTTP response headers you paste in (for example from curl -I): missing security headers, version leaks and loose CORS, all offline",
      text("data", "Pasted response headers"))
def header_audit(data):
    headers = {}
    for ln in required(data, "headers").splitlines():
        if ":" in ln and not ln.startswith(("HTTP/", "GET ", "HEAD ")):
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    if not headers:
        raise ToolError("No 'Key: value' headers found. Paste the response headers, e.g. from curl -I")
    good, issues = [], []
    for h, (label, why) in SEC_HEADERS.items():
        if h in headers:
            good.append(label)
        else:
            issues.append(f"missing {h}: {why}")
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        m = re.search(r"max-age=(\d+)", hsts)
        if not m or int(m[1]) < 15552000:
            issues.append("HSTS max-age is short: use at least 15552000 (6 months)")
    for leak in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        if leak in headers and re.search(r"\d", headers[leak]):
            issues.append(f"{leak} leaks a version: {headers[leak]}")
    if headers.get("access-control-allow-origin") == "*" and headers.get("access-control-allow-credentials", "").lower() == "true":
        issues.append("CORS allows any origin with credentials: any site could read logged-in data")
    for sc in [v for k, v in headers.items() if k == "set-cookie"]:
        low = sc.lower()
        miss = [f for f in ("secure", "httponly") if f not in low] + (["samesite"] if "samesite" not in low else [])
        if miss:
            issues.append(f"cookie missing {', '.join(miss)}: {sc.split(';')[0]}")
    score = max(0, len(good) - len([i for i in issues if i.startswith('missing')]))
    out = [f"Protected: {', '.join(good) if good else 'none of the usual headers'}"]
    out.append(("Fix:\n" + "\n".join(f"  ✗ {i}" for i in issues)) if issues else "✓ Nothing obvious to fix")
    return "\n\n".join(out)


@tool("subnet-split", "partition", "Split a network", "network",
      "Divide a network into equal subnets: give a smaller prefix (e.g. /26) or how many pieces you need",
      line("network", "Network, e.g. 10.0.0.0/24"), line("into", "New prefix (/26) or a count (4)", "/26"))
def subnet_split(network, into):
    try:
        net = ipaddress.ip_network(required(network, "network").strip(), strict=False)
    except ValueError as e:
        raise ToolError(f"Not a network: {e}") from None
    t = required(into, "target").strip().lstrip("/")
    if t.isdigit() and "/" not in into and int(t) <= net.max_prefixlen and not (1 <= int(t) <= 24 and int(t) < net.prefixlen):
        newpre = int(t)
    elif into.strip().startswith("/") or (t.isdigit() and int(t) >= net.prefixlen):
        newpre = int(t)
    else:
        count = int(t) if t.isdigit() else 0
        if count < 1:
            raise ToolError("Give a new prefix like /26 or a piece count like 4")
        bits = (count - 1).bit_length()
        newpre = net.prefixlen + max(bits, 1 if count > 1 else 0)
    if newpre < net.prefixlen:
        raise ToolError("The new prefix must be longer (smaller network) than the original")
    if newpre - net.prefixlen > 16:
        raise ToolError("That would make more than 65536 subnets: choose a larger prefix")
    subs = list(net.subnets(new_prefix=newpre))
    rows = [(str(s), str(s.network_address), str(s.broadcast_address), f"{s.num_addresses}") for s in subs[:256]]
    tail = f"\n… and {len(subs) - 256} more" if len(subs) > 256 else ""
    return f"{net} → {len(subs)} subnets of /{newpre}\n\n" + table(rows, ("subnet", "first", "last", "addresses")) + tail


@tool("cidr-merge", "coalesce", "Merge CIDRs", "network",
      "Collapse a messy list of IP addresses and ranges into the fewest CIDR blocks that cover them",
      text("data", "IPs and CIDRs, one per line"))
def cidr_merge(data):
    nets = []
    bad = []
    for raw in required(data, "addresses").splitlines():
        s = raw.strip()
        if not s:
            continue
        try:
            if "-" in s and "/" not in s:
                a, b = (x.strip() for x in s.split("-", 1))
                nets += list(ipaddress.summarize_address_range(ipaddress.ip_address(a), ipaddress.ip_address(b)))
            else:
                nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            bad.append(s)
    if not nets:
        raise ToolError("No valid addresses found")
    v4 = ipaddress.collapse_addresses([n for n in nets if n.version == 4])
    v6 = ipaddress.collapse_addresses([n for n in nets if n.version == 6])
    merged = list(v4) + list(v6)
    total = sum(n.num_addresses for n in merged)
    out = [f"{len(nets)} inputs → {len(merged)} blocks covering {total} addresses", "\n".join(str(n) for n in merged)]
    if bad:
        out.append("Skipped: " + ", ".join(bad[:10]))
    return "\n\n".join(out)


def _nmap_open(xml_text: str) -> dict:
    from xml.etree import ElementTree
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError:
        raise ToolError("Not readable nmap XML (run nmap with -oX)") from None
    hosts = {}
    for h in root.iter("host"):
        a = h.find("address")
        addr = a.get("addr") if a is not None else "?"
        ports = {}
        for p in h.iter("port"):
            st = p.find("state")
            if st is not None and st.get("state") == "open":
                svc = p.find("service")
                name = svc.get("name", "") if svc is not None else ""
                ver = " ".join(x for x in (svc.get("product"), svc.get("version")) if x) if svc is not None else ""
                ports[f"{p.get('portid')}/{p.get('protocol')}"] = (name, ver)
        hosts[addr] = ports
    return hosts


@tool("nmap-grep", "dragnet", "Read an nmap scan", "network",
      "Turn an nmap XML file (nmap -oX) into a clean table of hosts, open ports, services and versions",
      line("path", "nmap XML file"))
def nmap_grep(path):
    p = file(path, 50_000_000)
    hosts = _nmap_open(p.read_text(errors="replace"))
    rows = []
    for addr, ports in sorted(hosts.items()):
        for n, (port, (svc, ver)) in enumerate(sorted(ports.items(), key=lambda x: int(x[0].split("/")[0]))):
            rows.append((addr if n == 0 else "", port, svc, ver[:50]))
    if not rows:
        return "No open ports in that scan"
    return f"{len(rows)} open ports on {sum(1 for p in hosts.values() if p)} hosts\n\n" + table(rows, ("host", "port", "service", "version"))


@tool("nmap-diff", "stakeout", "Compare two nmap scans", "network",
      "Compare an old and a new nmap XML scan: which ports and hosts opened, which closed — for watching a target over time",
      line("old", "Older nmap XML file"), line("new", "Newer nmap XML file"))
def nmap_diff(old, new):
    a = _nmap_open(file(old, 50_000_000).read_text(errors="replace"))
    b = _nmap_open(file(new, 50_000_000).read_text(errors="replace"))
    lines = []
    for host in sorted(set(a) | set(b)):
        ap, bp = set(a.get(host, {})), set(b.get(host, {}))
        opened, closed = bp - ap, ap - bp
        if host not in a and bp:
            lines.append(f"+ new host {host}: {', '.join(sorted(bp))}")
        elif host not in b and ap:
            lines.append(f"- host gone {host}")
        else:
            for p in sorted(opened):
                svc = b[host][p][0]
                lines.append(f"+ {host} {p} opened ({svc})" if p else f"+ {host} {p} opened")
            for p in sorted(closed):
                lines.append(f"- {host} {p} closed")
    if not lines:
        return "No change: the same hosts and open ports in both scans"
    return f"{sum(l[0] == '+' for l in lines)} opened, {sum(l[0] == '-' for l in lines)} closed\n\n" + "\n".join(lines)


@tool("banner-grab", "eavesdrop", "Grab a service banner", "network",
      "Connect to a host and port and read the banner the service sends, optionally after a line you send (e.g. HEAD / HTTP/1.0)",
      line("target", "host:port", "example.com:22"), line("send", "Line to send first (optional)"),
      choice(*NET_PERMISSION), network=True)
def banner_grab(target, send, allowed):
    _net_ok(allowed)
    s = required(target, "target").strip()
    m = re.fullmatch(r"\[?([^\]]+?)\]?:(\d{1,5})", s)
    if not m:
        raise ToolError("Give host:port, e.g. example.com:22")
    host, port = m[1], int(m[2])
    if not 1 <= port <= 65535:
        raise ToolError("Port must be between 1 and 65535")
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            sock.settimeout(6)
            if send.strip():
                sock.sendall((send + "\r\n\r\n").encode(errors="ignore"))
            elif port in (80, 8080, 8000):
                sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            data = sock.recv(4096)
    except OSError as e:
        raise ToolError(f"Could not read a banner from {host}:{port} ({e})") from None
    if not data:
        return f"{host}:{port} connected but sent no banner"
    text_ban = data.decode(errors="replace")
    pretty = "\n".join(text_ban.splitlines()[:20])
    return f"{host}:{port} — {len(data)} bytes\n\n{pretty}"


@tool("zone-transfer", "scrivener", "DNS zone transfer", "network",
      "Try a DNS zone transfer (AXFR) against a domain's name servers: a misconfigured server hands over every record at once",
      line("domain", "Domain"), choice(*NET_PERMISSION), network=True)
def zone_transfer(domain, allowed):
    _net_ok(allowed)
    import dns.query
    import dns.resolver
    import dns.zone
    from .domain import _domain
    d = _domain(domain)
    try:
        ns = [str(r.target).rstrip(".") for r in dns.resolver.resolve(d, "NS")]
    except Exception as e:
        raise ToolError(f"Could not find the name servers for {d} ({e})") from None
    out = []
    for server in ns:
        try:
            ip = str(dns.resolver.resolve(server, "A")[0])
            z = dns.zone.from_xfr(dns.query.xfr(ip, d, timeout=8))
            names = [z[n].to_text(n) for n in z.nodes.keys()]
            out.append(f"✗ {server} ({ip}) ALLOWED the transfer — {len(names)} records exposed:\n" + "\n".join(names[:200]))
        except Exception as e:
            out.append(f"✓ {server}: refused ({type(e).__name__})")
    return f"AXFR against {d}\n\n" + "\n\n".join(out)


@tool("reverse-sweep", "rollcall", "Reverse DNS sweep", "network",
      "Ask for the PTR name of every address in a small range (up to /24): a quick map of what lives on a subnet",
      line("range", "CIDR up to /24, e.g. 192.168.1.0/24"), choice(*NET_PERMISSION), network=True)
def reverse_sweep(range, allowed):
    _net_ok(allowed)
    import dns.resolver
    import dns.reversename
    try:
        net = ipaddress.ip_network(required(range, "range").strip(), strict=False)
    except ValueError as e:
        raise ToolError(f"Not a network: {e}") from None
    if net.num_addresses > 256:
        raise ToolError("At most 256 addresses (/24 or smaller)")
    res = dns.resolver.Resolver()
    res.lifetime = res.timeout = 3

    def ptr(ip):
        try:
            return str(ip), str(res.resolve(dns.reversename.from_address(str(ip)), "PTR")[0]).rstrip(".")
        except Exception:
            return str(ip), None
    rows = []
    with ThreadPoolExecutor(max_workers=32) as ex:
        for ip, name in ex.map(ptr, net.hosts()):
            if name:
                rows.append((ip, name))
    if not rows:
        return f"No PTR names answered in {net}"
    return f"{len(rows)} names in {net}\n\n" + table(rows, ("address", "name"))


@tool("raw-http", "dispatch", "Build a raw HTTP request", "network",
      "Assemble a raw HTTP/1.1 request you can paste into netcat, Burp or openssl s_client — handy for testing odd methods, headers and smuggling",
      choice("method", "Method", "GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD", "PATCH"),
      line("url", "URL", "https://example.com/path"), text("headers", "Extra headers, one per line (optional)"),
      text("body", "Body (optional)"))
def raw_http(method, url, headers, body):
    import urllib.parse
    u = urllib.parse.urlsplit(required(url, "url"))
    if not u.hostname:
        raise ToolError("Give a full URL including the host")
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    lines = [f"{method} {path} HTTP/1.1", f"Host: {u.hostname}", "User-Agent: ego", "Accept: */*", "Connection: close"]
    for h in headers.splitlines():
        if h.strip():
            lines.append(h.strip())
    if body.strip():
        lines.append(f"Content-Length: {len(body.encode())}")
    req = "\r\n".join(lines) + "\r\n\r\n" + (body if body.strip() else "")
    port = u.port or (443 if u.scheme == "https" else 80)
    send = (f"openssl s_client -quiet -connect {u.hostname}:{port}" if u.scheme == "https"
            else f"nc {u.hostname} {port}")
    return req + f"\n\n---\nSend with:\n  printf '{chr(37)}s' \"$REQ\" | {send}"


@tool("ip-facts", "ordnance", "Classify an IPv4 address", "network",
      "Say what an IPv4 address is — public, private, loopback, link-local, carrier-grade NAT, multicast or reserved — plus its reverse-DNS name and its /24",
      line("ip", "IPv4 address", "100.64.0.1"))
def ip_facts(ip):
    try:
        a = ipaddress.ip_address(required(ip, "IP").strip())
    except ValueError:
        raise ToolError("Not a valid IP address") from None
    if a.version != 4:
        raise ToolError("This tool is for IPv4; use ipv6-inspect for IPv6")
    kinds = []
    if a.is_loopback:
        kinds.append("loopback (this machine)")
    if a.is_private and not a.is_loopback and not a.is_link_local:
        kinds.append("private (RFC 1918, not routable on the internet)")
    if a.is_link_local:
        kinds.append("link-local (169.254/16)")
    if ipaddress.ip_network("100.64.0.0/10").supernet_of(ipaddress.ip_network(f"{a}/32")):
        kinds.append("carrier-grade NAT (RFC 6598)")
    if a.is_multicast:
        kinds.append("multicast")
    if a.is_reserved:
        kinds.append("reserved")
    if a.is_global:
        kinds.append("public (globally routable)")
    rows = [("address", str(a)), ("type", ", ".join(kinds) or "unknown"),
            ("reverse DNS name", ".".join(reversed(str(a).split("."))) + ".in-addr.arpa"),
            ("/24 network", str(ipaddress.ip_network(f"{a}/24", strict=False))),
            ("integer", str(int(a)))]
    return table(rows)


@tool("ip-int", "mantle", "IP address number forms", "network",
      "Convert an IPv4 address to its decimal, hexadecimal, octal and dotless forms — the alternate notations used to slip past weak SSRF and allow-list filters",
      line("data", "An IPv4 address or an integer", "127.0.0.1"))
def ip_int(data):
    s = required(data, "value").strip()
    try:
        a = ipaddress.ip_address(int(s)) if s.isdigit() else ipaddress.ip_address(s)
    except (ValueError, ipaddress.AddressValueError):
        raise ToolError("Give an IPv4 address or an integer") from None
    if a.version != 4:
        raise ToolError("IPv4 only")
    n = int(a)
    rows = [("dotted", str(a)), ("integer", str(n)), ("hex", hex(n)), ("hex (dotted)", ".".join(hex(b) for b in a.packed)),
            ("octal (dotted)", ".".join(f"0{b:o}" if b else "0" for b in a.packed)), ("dotless octal", "0" + oct(n)[2:])]
    return table(rows) + "\n\nFirewalls and SSRF filters often match only the dotted form. Try the others against targets you are authorized to test."


@tool("subnet-hosts", "muster", "List hosts in a subnet", "network",
      "Enumerate every usable host address in a CIDR block — a ready target list for a sweep you are authorized to run",
      line("cidr", "Network in CIDR, e.g. 192.168.1.0/28", "192.168.1.0/28"))
def subnet_hosts(cidr):
    try:
        net = ipaddress.ip_network(required(cidr, "CIDR").strip(), strict=False)
    except ValueError as e:
        raise ToolError(f"Not a valid network: {e}") from None
    if net.num_addresses > 4096:
        raise ToolError(f"{net.num_addresses} addresses is too many to list; use a /20 or smaller")
    hosts = list(net.hosts())
    body = "\n".join(str(h) for h in hosts)
    return f"{net} — {len(hosts)} usable hosts (network {net.network_address}, broadcast {net.broadcast_address})\n\n{body}"


@tool("bpf-filter", "sentry2", "Build a capture filter", "network",
      "Turn plain criteria into a tcpdump/Wireshark capture filter (BPF) — pick host, port and protocol instead of remembering the syntax",
      line("host", "Host or network (optional)", ""), line("port", "Port or range (optional)", ""),
      choice("proto", "Protocol", "any", "tcp", "udp", "icmp"), choice("dir", "Direction", "both", "to host", "from host"))
def bpf_filter(host, port, proto, dir):
    parts = []
    if proto != "any":
        parts.append(proto)
    h = host.strip()
    if h:
        kw = "net" if "/" in h else "host"
        if dir == "to host":
            parts.append(f"dst {kw} {h}")
        elif dir == "from host":
            parts.append(f"src {kw} {h}")
        else:
            parts.append(f"{kw} {h}")
    p = port.strip()
    if p:
        if "-" in p:
            lo, hi = p.split("-", 1)
            parts.append(f"portrange {lo.strip()}-{hi.strip()}")
        else:
            if not p.isdigit():
                raise ToolError("Port must be a number or lo-hi range")
            parts.append(f"port {p}")
    if not parts:
        raise ToolError("Give at least a host, a port or a protocol")
    expr = " and ".join(parts)
    return f"{expr}\n\ntcpdump:   tcpdump -ni any '{expr}'\nWireshark: use the display-filter syntax (e.g. tcp.port == {p or 'N'})"


@tool("url-parse", "dissect", "Break down a URL", "network",
      "Split a URL into scheme, host, port, path, query and fragment, and flag the parts that matter for security — embedded credentials, odd ports, an IP host",
      line("url", "URL", "https://user:pass@example.com:8443/a/b?x=1#frag"))
def url_parse(url):
    import urllib.parse
    u = urllib.parse.urlsplit(required(url, "url").strip())
    if not u.scheme and not u.netloc:
        raise ToolError("That does not look like a URL")
    rows = [("scheme", u.scheme or "(none)"), ("username", u.username or ""), ("password", "***" if u.password else ""),
            ("host", u.hostname or ""), ("port", str(u.port) if u.port else f"(default for {u.scheme})"),
            ("path", u.path or "/"), ("query", u.query or ""), ("fragment", u.fragment or "")]
    issues = []
    if u.username or u.password:
        issues.append("! credentials are embedded in the URL — they leak through logs and Referer headers")
    if u.hostname:
        try:
            ipaddress.ip_address(u.hostname)
            issues.append("! the host is a raw IP address")
        except ValueError:
            pass
    if u.port and u.port not in (80, 443):
        issues.append(f"! non-standard port {u.port}")
    if u.scheme and u.scheme not in ("http", "https"):
        issues.append(f"! non-web scheme '{u.scheme}'")
    return table(rows) + ("\n\n" + "\n".join(issues) if issues else "")


@tool("mac-format", "colon", "Reformat a MAC address", "network",
      "Rewrite a MAC address in every common notation — colons, dashes, Cisco dots and bare — and show its vendor prefix (OUI) and whether it is locally administered",
      line("mac", "MAC address", "aa:bb:cc:dd:ee:ff"))
def mac_format(mac):
    h = re.sub(r"[^0-9a-fA-F]", "", required(mac, "MAC")).lower()
    if len(h) != 12:
        raise ToolError("A MAC address has 12 hex digits")
    b = [h[i:i + 2] for i in range(0, 12, 2)]
    first = int(b[0], 16)
    rows = [("colon", ":".join(b)), ("dash", "-".join(b)), ("cisco", f"{h[0:4]}.{h[4:8]}.{h[8:12]}"),
            ("bare", h), ("OUI", ":".join(b[:3]).upper()),
            ("type", "multicast" if first & 1 else "unicast"),
            ("admin", "locally administered (often randomised)" if first & 2 else "globally unique (real vendor)")]
    return table(rows)


@tool("cidr-contains", "fence", "Is an IP in a subnet?", "network",
      "Check whether an IP address falls inside a CIDR block — works for IPv4 and IPv6",
      line("ip", "IP address", "10.1.2.3"), line("cidr", "CIDR block", "10.0.0.0/8"))
def cidr_contains(ip, cidr):
    try:
        a = ipaddress.ip_address(required(ip, "IP").strip())
    except ValueError:
        raise ToolError("Not a valid IP address") from None
    try:
        net = ipaddress.ip_network(required(cidr, "CIDR").strip(), strict=False)
    except ValueError:
        raise ToolError("Not a valid CIDR block") from None
    if a.version != net.version:
        return f"{a} is IPv{a.version} but {net} is IPv{net.version} — different families, not contained."
    inside = a in net
    return (f"{'✓ YES' if inside else '✗ NO'} — {a} is {'inside' if inside else 'not inside'} {net}\n\n"
            f"range: {net.network_address} – {net.broadcast_address}, {net.num_addresses} addresses")


@tool("ip-range-to-cidr", "stitch", "IP range to CIDR", "network",
      "Turn a start–end IP range into the smallest set of CIDR blocks that covers it exactly — for firewall and allow-list rules",
      line("start", "First IP", "192.168.1.10"), line("end", "Last IP", "192.168.1.40"))
def ip_range_to_cidr(start, end):
    try:
        a = ipaddress.ip_address(required(start, "start").strip())
        b = ipaddress.ip_address(required(end, "end").strip())
    except ValueError:
        raise ToolError("Give two valid IP addresses") from None
    if a.version != b.version:
        raise ToolError("Both addresses must be the same family")
    if int(a) > int(b):
        raise ToolError("The start address must not be after the end address")
    blocks = list(ipaddress.summarize_address_range(a, b))
    total = sum(n.num_addresses for n in blocks)
    return f"{a} – {b}  ({total} addresses)\n\n" + "\n".join(str(n) for n in blocks)


@tool("hostname-check", "lexicon4", "Validate a hostname", "network",
      "Check that a hostname follows the rules — label length, allowed characters, total length — and show its Punycode if it uses non-ASCII",
      line("host", "Hostname", "my-host.example.com"))
def hostname_check(host):
    h = required(host, "hostname").strip().rstrip(".")
    issues = []
    if len(h) > 253:
        issues.append("✗ over 253 characters total")
    labels = h.split(".")
    for lb in labels:
        if not lb:
            issues.append("✗ empty label (two dots in a row, or a leading dot)")
        elif len(lb) > 63:
            issues.append(f"✗ label '{lb[:20]}…' is over 63 characters")
        elif not re.fullmatch(r"[A-Za-z0-9-]+", lb) and lb.isascii():
            issues.append(f"✗ label '{lb}' has characters other than letters, digits and hyphen")
        elif lb.startswith("-") or lb.endswith("-"):
            issues.append(f"✗ label '{lb}' starts or ends with a hyphen")
    try:
        puny = h.encode("idna").decode()
    except (UnicodeError, ValueError):
        puny = None
    out = f"hostname: {h}"
    if puny and puny != h:
        out += f"\npunycode: {puny}"
    return out + "\n\n" + ("\n".join(issues) if issues else "✓ Valid hostname")


TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080]


@tool("port-expand", "gamut", "Expand a port list", "network",
      "Turn a port specification — ranges, commas, or 'top20' — into a plain list of port numbers, with the well-known service names",
      line("spec", "Ports: e.g. 22,80,8000-8010 or top20", "22,80,443,8000-8010"))
def port_expand(spec):
    s = required(spec, "ports").strip().lower()
    ports = []
    if s in ("top20", "top"):
        ports = list(TOP_PORTS)
    else:
        for part in s.split(","):
            part = part.strip()
            if "-" in part:
                lo, hi = part.split("-", 1)
                if not lo.strip().isdigit() or not hi.strip().isdigit():
                    raise ToolError(f"Bad range: {part}")
                ports += list(range(int(lo), int(hi) + 1))
            elif part.isdigit():
                ports.append(int(part))
            elif part:
                raise ToolError(f"Not a port or range: {part}")
    ports = sorted(set(p for p in ports if 0 < p <= 65535))
    if not ports:
        raise ToolError("No valid ports")
    if len(ports) > 500:
        return f"{len(ports)} ports\n\n" + ",".join(str(p) for p in ports)
    rows = [(str(p), PORTS[p][1] if p in PORTS else "") for p in ports]
    return f"{len(ports)} ports\n\n" + table(rows, ("port", "service"))


@tool("ttl-os", "sounding", "Guess OS from TTL", "network",
      "Guess a host's operating system and the number of network hops from the TTL of a received packet — Linux starts at 64, Windows at 128",
      line("ttl", "Observed TTL", "54"))
def ttl_os(ttl):
    t = required(ttl, "TTL").strip()
    if not t.isdigit() or not 1 <= int(t) <= 255:
        raise ToolError("TTL is a number from 1 to 255")
    n = int(t)
    initial = next((i for i in (64, 128, 255) if n <= i), 255)
    guess = {64: "Linux, macOS, Android or other Unix", 128: "Windows", 255: "a network device (Cisco, Solaris, *BSD)"}[initial]
    return f"TTL {n}\n\nLikely initial TTL: {initial}\nProbable OS: {guess}\nApproximate hops away: {initial - n}"


def _mac_hex(value: str) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", required(value, "MAC"))
    if len(h) != 12:
        raise ToolError("MAC must have 12 hex digits")
    return h.lower()


@tool("wildcard-mask", "inverse", "Netmask and wildcard", "network",
      "Convert between a prefix length, a dotted netmask and a Cisco wildcard mask",
      line("value", "Prefix, netmask or wildcard", "/24"))
def wildcard_mask(value):
    s = required(value, "value").strip().lstrip("/")
    try:
        if "." in s:
            try:
                net = ipaddress.ip_network(f"0.0.0.0/{s}", strict=False)
                prefix = net.prefixlen
            except ValueError:
                inv = ipaddress.ip_address(s)
                prefix = 32 - bin(int(inv)).count("1")
        else:
            prefix = int(s)
            if not 0 <= prefix <= 32:
                raise ValueError
    except ValueError:
        raise ToolError("Give a prefix (0-32), a netmask or a wildcard") from None
    net = ipaddress.ip_network(f"0.0.0.0/{prefix}")
    wildcard = ipaddress.ip_address(int(net.hostmask))
    rows = [("prefix", f"/{prefix}"), ("netmask", str(net.netmask)),
            ("wildcard", str(wildcard)), ("addresses", f"{net.num_addresses:,}")]
    return table(rows)


@tool("mac-eui64", "stretch", "MAC to EUI-64", "network",
      "Derive the EUI-64 interface identifier and IPv6 link-local address from a MAC address",
      line("mac", "MAC", "00:1a:2b:3c:4d:5e"))
def mac_eui64(mac):
    h = _mac_hex(mac)
    first = int(h[:2], 16) ^ 0x02
    eui = f"{first:02x}{h[2:6]}fffe{h[6:]}"
    groups = [eui[i:i + 4] for i in range(0, 16, 4)]
    iid = ":".join(groups)
    rows = [("EUI-64", iid), ("link-local", f"fe80::{iid}"),
            ("U/L bit flipped", "yes (local ↔ universal)")]
    return table(rows)


@tool("port-tier", "tier", "Classify a port", "network",
      "Say which IANA range a TCP/UDP port falls in (well-known, registered, dynamic)",
      line("port", "Port", "8080"))
def port_tier(port):
    p = number(port, "port", 0, 65535)
    if p <= 1023:
        tier = "well-known (0–1023, needs privilege to bind)"
    elif p <= 49151:
        tier = "registered (1024–49151)"
    else:
        tier = "dynamic / ephemeral (49152–65535)"
    return f"port {p}\n{tier}"


@tool("ipv4-in-ipv6", "ferry", "IPv4 inside IPv6", "network",
      "Show the IPv4-mapped, IPv4-compatible and 6to4 IPv6 forms of an IPv4 address",
      line("ip", "IPv4", "192.0.2.1"))
def ipv4_in_ipv6(ip):
    try:
        v4 = ipaddress.IPv4Address(required(ip, "ip"))
    except ValueError:
        raise ToolError("Not a valid IPv4 address") from None
    n = int(v4)
    sixto4 = ipaddress.IPv6Address((0x2002 << 112) | (n << 80))
    rows = [("IPv4-mapped", f"::ffff:{v4}"), ("IPv4-compatible", f"::{v4}"),
            ("6to4 prefix", str(sixto4) + "/48")]
    return table(rows)


@tool("ip-distance", "span", "Distance between IPs", "network",
      "Count how many addresses lie between two IP addresses, inclusive",
      line("a", "First IP", "10.0.0.1"), line("b", "Second IP", "10.0.1.0"))
def ip_distance(a, b):
    try:
        ia, ib = ipaddress.ip_address(required(a, "a")), ipaddress.ip_address(required(b, "b"))
    except ValueError:
        raise ToolError("Both must be valid IP addresses") from None
    if ia.version != ib.version:
        raise ToolError("Both IPs must be the same version")
    lo, hi = sorted((int(ia), int(ib)))
    return f"{hi - lo + 1:,} addresses (inclusive)\ngap: {hi - lo:,}"


@tool("netmask-table", "mesh", "Prefix reference", "network",
      "For a given IPv4 prefix length, show the netmask, wildcard, total and usable host counts",
      line("prefix", "Prefix (0-32)", "24"))
def netmask_table(prefix):
    p = number(prefix, "prefix", 0, 32)
    net = ipaddress.ip_network(f"0.0.0.0/{p}")
    total = net.num_addresses
    usable = max(total - 2, 0) if p <= 30 else total
    rows = [("prefix", f"/{p}"), ("netmask", str(net.netmask)),
            ("wildcard", str(net.hostmask)), ("total addresses", f"{total:,}"),
            ("usable hosts", f"{usable:,}")]
    return table(rows)


@tool("url-build", "weave", "Build a URL", "network",
      "Assemble a URL from its parts — scheme, host, port, path and query key=value lines",
      line("scheme", "Scheme", "https"), line("host", "Host", "example.com"),
      line("port", "Port (blank for default)", ""), line("path", "Path", "/search"),
      text("query", "Query (key=value per line)", "q=cats\npage=2"))
def url_build(scheme, host, port, path, query):
    sc = required(scheme, "scheme").strip().lower()
    ho = required(host, "host").strip()
    from urllib.parse import quote, urlencode
    netloc = ho + (f":{port.strip()}" if port.strip() else "")
    pa = path.strip()
    if pa and not pa.startswith("/"):
        pa = "/" + pa
    pairs = []
    for ln in query.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            pairs.append((k.strip(), v.strip()))
    qs = urlencode(pairs)
    url = f"{sc}://{netloc}{quote(pa, safe='/')}"
    if qs:
        url += "?" + qs
    return url


@tool("http-date", "postdate", "HTTP date", "network",
      "Convert between an HTTP date header (RFC 7231) and a Unix timestamp",
      line("value", "HTTP date or epoch", "Sun, 06 Nov 1994 08:49:37 GMT"), choice("mode", "Mode", "to-epoch", "from-epoch"))
def http_date(value, mode):
    from email.utils import formatdate, parsedate_to_datetime
    s = required(value, "value").strip()
    if mode == "to-epoch":
        try:
            dt = parsedate_to_datetime(s)
        except (TypeError, ValueError):
            raise ToolError("Not a valid HTTP date") from None
        return str(int(dt.timestamp()))
    try:
        ts = int(s)
    except ValueError:
        raise ToolError("Epoch must be a whole number") from None
    return formatdate(ts, usegmt=True)


@tool("user-agent-parse", "sniffer", "Parse a User-Agent", "network",
      "Guess the browser, engine and operating system from a User-Agent string (offline heuristics)",
      text("data", "User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"))
def user_agent_parse(data):
    ua = required(data, "User-Agent")
    browser = "unknown"
    for name, pat in [("Edge", r"Edg/"), ("Chrome", r"Chrome/"), ("Firefox", r"Firefox/"),
                      ("Safari", r"Version/.*Safari"), ("curl", r"curl/"), ("Googlebot", r"Googlebot")]:
        if re.search(pat, ua):
            browser = name
            break
    os_name = "unknown"
    for name, pat in [("Windows", r"Windows NT"), ("Android", r"Android"), ("iOS", r"iPhone|iPad"),
                      ("macOS", r"Mac OS X"), ("Linux", r"Linux")]:
        if re.search(pat, ua):
            os_name = name
            break
    engine = next((e for e, p in [("Blink/WebKit", r"AppleWebKit"), ("Gecko", r"Gecko/")]
                   if re.search(p, ua)), "unknown")
    ver = re.search(r"(?:Chrome|Firefox|Version|Edg|curl)/(\d+[\d.]*)", ua)
    rows = [("browser", browser), ("version", ver.group(1) if ver else "?"),
            ("engine", engine), ("OS", os_name),
            ("bot", "yes" if re.search(r"bot|spider|crawl", ua, re.I) else "no")]
    return table(rows)


@tool("ip-in-cidrs", "checkpoint", "IP against a list", "network",
      "Check whether an IP address falls inside any CIDR in a list (one per line) — an ACL check",
      line("ip", "IP", "10.0.5.7"), text("cidrs", "CIDRs (one per line)", "10.0.0.0/8\n192.168.0.0/16"))
def ip_in_cidrs(ip, cidrs):
    try:
        addr = ipaddress.ip_address(required(ip, "ip"))
    except ValueError:
        raise ToolError("Not a valid IP address") from None
    matches = []
    for ln in required(cidrs, "cidrs").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            net = ipaddress.ip_network(ln, strict=False)
        except ValueError:
            raise ToolError(f"Not a valid CIDR: {ln}") from None
        if addr.version == net.version and addr in net:
            matches.append(str(net))
    if not matches:
        return f"{addr} is in none of the listed ranges"
    return f"{addr} is inside {len(matches)}:\n" + "\n".join(matches)


@tool("reverse-dns-name", "arpa", "Reverse DNS name", "network",
      "Build the in-addr.arpa (IPv4) or ip6.arpa (IPv6) name used for a PTR lookup — no network",
      line("ip", "IP", "192.0.2.5"))
def reverse_dns_name(ip):
    try:
        addr = ipaddress.ip_address(required(ip, "ip"))
    except ValueError:
        raise ToolError("Not a valid IP address") from None
    return addr.reverse_pointer


CACHE_DIRECTIVES = {
    "no-store": "never store a copy anywhere",
    "no-cache": "may store, but must revalidate before every use",
    "private": "only the browser may cache, not CDNs or proxies",
    "public": "shared caches (CDN, proxy) may store it, even with auth",
    "must-revalidate": "once stale, must not be served without checking",
    "proxy-revalidate": "like must-revalidate, for shared caches only",
    "immutable": "will never change while fresh: no revalidation on reload",
    "no-transform": "proxies must not recompress or alter it",
    "max-age": "fresh for this many seconds",
    "s-maxage": "freshness for shared caches, overrides max-age there",
    "stale-while-revalidate": "may serve stale while fetching in the background (s)",
    "stale-if-error": "may serve stale if the origin errors (s)",
}


@tool("cache-control", "larder", "Cache-Control explain", "network",
      "Explain a Cache-Control header (or a pasted response header block): who may cache it, for how long, and pitfalls",
      text("data", "Cache-Control value or response headers"))
def cache_control(data):
    s = required(data, "header")
    headers = {}
    for ln in s.splitlines():
        if ":" in ln and re.match(r"^[A-Za-z-]+:", ln):
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    cc = headers.get("cache-control", s if not headers else "")
    rows, d = [], {}
    for part in filter(None, (p.strip() for p in cc.split(","))):
        k, _, v = part.partition("=")
        k = k.strip().lower()
        d[k] = v.strip().strip('"')
        rows.append((part, CACHE_DIRECTIVES.get(k, "unknown directive")))
    out = [table(rows, ("directive", "meaning"))] if rows else ["No Cache-Control header"]
    notes = []
    if "no-store" in d:
        verdict = "not cached at all"
    elif "no-cache" in d:
        verdict = "cached, revalidated on every use"
    else:
        age = d.get("max-age") or d.get("s-maxage")
        verdict = f"fresh for {age} s" if age and age.isdigit() else "heuristic caching (no max-age): browsers guess"
        if "expires" in headers and not age:
            verdict = f"fresh until {headers['expires']} (Expires)"
    notes.append(f"verdict: {verdict}; {'browser only' if 'private' in d else 'shared caches allowed' if 'public' in d or 's-maxage' in d else 'browser and (without auth) shared caches'}")
    if "public" in d and "set-cookie" in headers:
        notes.append("warning: public + Set-Cookie — a CDN may serve one user's cookie to others")
    if "immutable" in d and not d.get("max-age"):
        notes.append("warning: immutable without max-age has no effect")
    if "no-cache" in d and "no-store" in d:
        notes.append("note: no-store already implies no-cache")
    if "max-age" in d and "expires" in headers:
        notes.append("note: max-age overrides Expires")
    if "vary" in headers and headers["vary"].strip() == "*":
        notes.append("warning: Vary: * makes the response practically uncacheable")
    if not ("etag" in headers or "last-modified" in headers) and headers:
        notes.append("no ETag/Last-Modified: revalidation must re-download everything")
    return "\n".join(out) + "\n\n" + "\n".join(notes)


@tool("port-range", "transient", "Ephemeral ports", "network",
      "The local port range used for outgoing connections, reserved ports, and how much of the range is in use now")
def port_range():
    import psutil
    rng = Path("/proc/sys/net/ipv4/ip_local_port_range")
    if rng.exists():
        lo, hi = map(int, rng.read_text().split())
        src = rng.as_posix()
        reserved = Path("/proc/sys/net/ipv4/ip_local_reserved_ports").read_text().strip() or "none"
    else:
        lo, hi, src, reserved = 49152, 65535, "IANA default (Windows/macOS)", "–"
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        conns = []
    used = {c.laddr.port for c in conns if c.laddr and lo <= c.laddr.port <= hi}
    size_ = hi - lo + 1
    out = [f"range:    {lo}–{hi} ({size_:,} ports) from {src}", f"reserved: {reserved}",
           f"in use:   {len(used):,} ({len(used) / size_:.1%})" if conns else "in use:   unknown (no permission to list sockets)"]
    if size_ < 20000:
        out.append("note: a small range can run out under many short outgoing connections (proxies, scanners)")
    if lo < 32768 and rng.exists():
        out.append("note: the range starts low and may collide with services listening on those ports")
    return "\n".join(out)


@tool("ip-sort", "sorter", "IP list sort", "network",
      "Pull every IPv4/IPv6 address out of text, sort them numerically, drop duplicates and count each one",
      text("data", "Text with IP addresses"), choice("show", "Show", "unique", "with counts"))
def ip_sort(data, show):
    found = []
    for tok in re.findall(r"[0-9A-Fa-f:.]{2,45}", required(data, "text")):
        try:
            found.append(ipaddress.ip_address(tok.strip(".:") if tok.count(":") < 2 else tok.rstrip(".")))
        except ValueError:
            continue
    if not found:
        raise ToolError("No IP addresses found")
    counts = {}
    for ip in found:
        counts[ip] = counts.get(ip, 0) + 1
    ordered = sorted(counts, key=lambda ip: (ip.version, int(ip)))
    head = f"{len(found)} found · {len(ordered)} unique · {sum(ip.version == 4 for ip in ordered)} IPv4 · {sum(ip.version == 6 for ip in ordered)} IPv6"
    if show == "unique":
        return head + "\n\n" + "\n".join(map(str, ordered))
    return head + "\n\n" + table([(str(ip), counts[ip], "public" if ip.is_global else "local/reserved") for ip in ordered], ("address", "count", "scope"))
