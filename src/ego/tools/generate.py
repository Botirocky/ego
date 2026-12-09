import base64
import math
import os
import re
import secrets
import string
import time
import uuid as uuid_lib
from datetime import UTC, datetime

from ..external import call
from ..state import OUTPUT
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

COMMON_PASSWORDS = {"123456", "password", "123456789", "12345678", "qwerty", "abc123", "111111", "123123", "admin", "letmein",
                    "welcome", "iloveyou", "monkey", "dragon", "football", "1234567890", "qwertz", "password1", "000000", "sunshine"}


@tool("password", "key", "Password generator", "generate", "Cryptographically strong passwords", line("length", "Length", "24"),
      choice("charset", "Characters", "letters+digits+symbols", "letters+digits", "digits", "hex"), line("count", "Count", "5"))
def password(length, charset, count):
    n, c = number(length, "Length", 4, 256), number(count, "Count", 1, 50)
    chars = {"letters+digits+symbols": string.ascii_letters + string.digits + "!#$%&*+-=?@^_~",
             "letters+digits": string.ascii_letters + string.digits, "digits": string.digits, "hex": "0123456789abcdef"}[charset]
    out = ["".join(secrets.choice(chars) for _ in range(n)) for _ in range(c)]
    return "\n".join(out) + f"\n\n{n * math.log2(len(chars)):.0f} bits of entropy each"


@tool("password-strength", "strength", "Password strength", "generate", "Estimated entropy and crack time (the password never leaves your machine)",
      line("password", "Password"))
def password_strength(password):
    p = required(password, "password")
    pool = sum(n for pattern, n in ((r"[a-z]", 26), (r"[A-Z]", 26), (r"\d", 10), (r"[^\w]", 33), (r"[^\x00-\x7f]", 100)) if re.search(pattern, p))
    bits = len(p) * math.log2(max(pool, 2))
    issues = []
    if p.lower() in COMMON_PASSWORDS:
        bits, issues = 5, ["one of the most common passwords"]
    if re.search(r"(.)\1{2,}", p):
        bits *= 0.8
        issues.append("repeated characters")
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf|zxcv)", p.lower()):
        bits *= 0.75
        issues.append("sequence or keyboard pattern")
    if re.search(r"(19|20)\d\d", p):
        bits *= 0.9
        issues.append("a year")
    secs = 2 ** bits / 1e10
    crack = next((f"{secs / s:.0f} {u}" for s, u in ((31_536_000 * 1e6, "million years"), (31_536_000, "years"), (86_400, "days"),
                                                     (3600, "hours"), (60, "minutes")) if secs >= s), f"{secs:.1f} seconds")
    level = "weak" if bits < 40 else "fair" if bits < 60 else "strong" if bits < 80 else "very strong"
    out = table([("length", len(p)), ("estimated entropy", f"{bits:.0f} bits"), ("rating", level), ("crack time at 10 billion/s", crack)])
    return out + ("\n\nWeakened by: " + ", ".join(issues) if issues else "")


def uuid7() -> uuid_lib.UUID:
    ms = int(time.time() * 1000)
    r = int.from_bytes(os.urandom(10), "big")
    return uuid_lib.UUID(int=(ms << 80) | (0x7 << 76) | (((r >> 64) & 0xFFF) << 64) | (0b10 << 62) | (r & ((1 << 62) - 1)))


@tool("uuid", "id", "UUID generator", "generate", "v4 (random), v7 (time-ordered), v5 (from a name)",
      choice("version", "Version", "v4", "v7", "v5"), line("count", "Count", "5"), line("name", "Name (for v5)"))
def uuid(version, count, name):
    n = number(count, "Count", 1, 100)
    if version == "v5":
        return str(uuid_lib.uuid5(uuid_lib.NAMESPACE_DNS, required(name, "name")))
    return "\n".join(str(uuid7() if version == "v7" else uuid_lib.uuid4()) for _ in range(n))


@tool("token", "token", "Random token", "generate", "For API keys, secrets, salts", line("bytes", "Bytes", "32"),
      choice("format", "Format", "hex", "url-safe", "base32"))
def token(bytes, format):
    b = secrets.token_bytes(number(bytes, "Bytes", 4, 512))
    return {"hex": b.hex(), "url-safe": base64.urlsafe_b64encode(b).rstrip(b"=").decode(), "base32": base64.b32encode(b).rstrip(b"=").decode()}[format]


def qr_matrix(payload: str):
    import qrcode
    import qrcode.constants

    q = qrcode.QRCode(border=2, error_correction=qrcode.constants.ERROR_CORRECT_M)
    q.add_data(payload)
    q.make(fit=True)
    m = q.get_matrix()
    half = {(True, True): "█", (True, False): "▀", (False, True): "▄", (False, False): " "}
    rows = ["".join(half[(m[y][x], m[y + 1][x] if y + 1 < len(m) else False)] for x in range(len(m[0]))) for y in range(0, len(m), 2)]
    return q, "\n".join(rows)


@tool("qr", "code", "QR code", "generate", "A QR code in the terminal, also saved as PNG", text("data", "Text or URL"))
def qr(data):
    q, art = qr_matrix(required(data, "text"))
    target = OUTPUT / "qr" / time.strftime("qr-%Y%m%d-%H%M%S.png")
    target.parent.mkdir(parents=True, exist_ok=True)
    q.make_image().save(str(target))
    return art + f"\n\nPNG: {target}"


@tool("favicon", "crest", "Favicon set", "generate", "favicon.ico (16, 32, 48), apple-touch-icon and 192/512 px PNGs from one image, with the HTML to paste",
      path("path", "Source image"))
def favicon(path):
    from PIL import Image, ImageOps, UnidentifiedImageError

    p = file(path, 50_000_000)
    try:
        im = ImageOps.exif_transpose(Image.open(p)).convert("RGBA")
    except (UnidentifiedImageError, OSError):
        raise ToolError("This file cannot be opened as an image") from None
    side = max(im.size)
    square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    square.paste(im, ((side - im.width) // 2, (side - im.height) // 2))
    folder = OUTPUT / "favicon" / time.strftime("%Y%m%d-%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    square.save(folder / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)])
    for name, px in (("apple-touch-icon.png", 180), ("icon-192.png", 192), ("icon-512.png", 512)):
        square.resize((px, px), Image.Resampling.LANCZOS).save(folder / name, optimize=True)
    notes = []
    if abs(im.width - im.height) > max(im.size) // 10:
        notes.append(f"! The image is {im.width}×{im.height}, not square: it was centred on a transparent square")
    if side < 512:
        notes.append(f"! The image is only {side} px, the 512 px icon is upscaled and may look soft")
    html_ = ('<link rel="icon" href="/favicon.ico" sizes="48x48">\n'
             '<link rel="icon" href="/icon-192.png" type="image/png" sizes="192x192">\n'
             '<link rel="apple-touch-icon" href="/apple-touch-icon.png">\n\n'
             'Web app manifest "icons": [{"src": "/icon-192.png", "sizes": "192x192"}, {"src": "/icon-512.png", "sizes": "512x512"}]')
    files = table([(f.name, size(f.stat().st_size)) for f in sorted(folder.iterdir())])
    return "\n\n".join([f"Saved in {folder}", files, html_, *notes])


def wifi_escape(v: str) -> str:
    return re.sub(r'([\\;,:"])', r"\\\1", v)


@tool("wifi-qr", "beacon", "Wi-Fi QR code", "generate", "Guests join your network by scanning, no typing (nothing is saved to disk)",
      line("ssid", "Network name"), line("password", "Password"), choice("security", "Security", "WPA/WPA2/WPA3", "WEP", "none"),
      choice("hidden", "Hidden network", "no", "yes"))
def wifi_qr(ssid, password, security, hidden):
    name = required(ssid, "network name")
    kind = {"WPA/WPA2/WPA3": "WPA", "WEP": "WEP", "none": "nopass"}[security]
    if kind != "nopass" and not password:
        raise ToolError("Missing: password (or pick security: none)")
    if kind == "WPA" and not 8 <= len(password) <= 63:
        raise ToolError("A WPA password is 8 to 63 characters")
    payload = f"WIFI:T:{kind};S:{wifi_escape(name)};" + (f"P:{wifi_escape(password)};" if kind != "nopass" else "") + ("H:true;" if hidden == "yes" else "") + ";"
    _, art = qr_matrix(payload)
    return art + f"\n\nnetwork: {name} · {security}" + (" · hidden" if hidden == "yes" else "")


@tool("timestamp", "time", "Timestamp", "generate", "Unix time and dates both ways, empty for now", line("value", "Unix time or date"))
def timestamp(value):
    s = value.strip()
    if not s:
        t = time.time()
    elif re.fullmatch(r"-?\d+(\.\d+)?", s):
        t = float(s) / (1000 if float(s) > 1e11 else 1)
    else:
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            raise ToolError("Unknown format: Unix time (1700000000) or a date (2026-11-28 12:00)") from None
        t = (dt if dt.tzinfo else dt.astimezone()).timestamp()
    try:
        utc, local = datetime.fromtimestamp(t, UTC), datetime.fromtimestamp(t).astimezone()
    except (OverflowError, OSError, ValueError):
        raise ToolError("Out of range: dates must fall between year 1 and 9999") from None
    d = time.time() - t
    rel = f"{abs(d) / 86400:.1f} days" if abs(d) > 86400 else f"{abs(d) / 3600:.1f} hours" if abs(d) > 3600 else f"{abs(d):.0f} s"
    return table([("unix", int(t)), ("unix ms", int(t * 1000)), ("UTC", utc.isoformat(timespec="seconds")),
                  ("local", local.isoformat(timespec="seconds")), ("relative", f"{rel} {'ago' if d >= 0 else 'from now'}")])


@tool("totp", "pin", "TOTP code", "generate", "The current 2FA code for a secret you own, to test an authenticator setup",
      line("secret", "Base32 secret"), choice("digits", "Digits", "6", "8"), line("period", "Period (s)", "30"))
def totp(secret, digits, period):
    import hashlib
    import hmac
    import struct

    s = re.sub(r"\s", "", required(secret, "secret")).upper()
    try:
        key = base64.b32decode(s + "=" * (-len(s) % 8))
    except ValueError:
        raise ToolError("The secret is not valid Base32 (letters A–Z and digits 2–7)") from None
    p, d = number(period, "Period", 10, 300), int(digits)
    now = time.time()
    rows = []
    for shift in (-1, 0, 1):
        counter = int(now // p) + shift
        h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
        o = h[-1] & 15
        code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** d
        rows.append(({-1: "previous", 0: "current", 1: "next"}[shift], str(code).zfill(d)))
    return table(rows) + f"\n\n{int(p - now % p)} s left for the current code"


WORDS = ("acid amber anchor apple arrow aspen atlas attic autumn badge bamboo banjo barrel basil beacon bench birch biscuit blanket "
         "blossom bonfire border bottle branch breeze brick bridge bronze bucket cabin cactus camera candle canvas canyon carbon carpet "
         "castle cedar cellar chalk cherry chimney cider circle cliff clover cobalt comet compass copper coral cotton crater crayon "
         "crystal cypress dagger desert diesel dinner dolphin domino dragon drift eagle echo ember engine falcon feather fennel ferry "
         "fiddle flint forest fossil fountain garden garlic geyser ginger glacier granite gravel harbor harvest hazel helmet hermit "
         "honey horizon icicle island ivory jacket jasmine jungle kettle kiwi ladder lagoon lantern lemon lilac linen lizard locket "
         "lumber magnet mango maple marble meadow meteor mirror mosaic motor mountain muffin nectar needle nickel noodle oasis ocean "
         "olive onyx orbit orchid otter oyster paddle pebble pepper piano pillow pilot planet plaster pocket pollen poppy prairie "
         "pumpkin quartz quiver rabbit radar raven ribbon river rocket saddle salmon satchel scarf sequoia shadow shovel signal silver "
         "sketch socket spiral spruce statue stone summit sunset swallow tablet thunder timber tinsel tomato torch tulip tunnel "
         "turtle umbrella valley velvet violin walnut wander whisker willow window winter wizard yarrow zephyr").split()


@tool("passphrase", "phrase", "Passphrase generator", "generate", "Several random words: easy to type, hard to guess",
      line("words", "Words", "6"), line("count", "Count", "5"), choice("separator", "Separator", "-", "space", ".", "none"))
def passphrase(words, count, separator):
    n, c = number(words, "Words", 3, 12), number(count, "Count", 1, 30)
    sep = {"space": " ", "none": ""}.get(separator, separator)
    out = [sep.join(secrets.choice(WORDS) for _ in range(n)) for _ in range(c)]
    return "\n".join(out) + f"\n\n{n * math.log2(len(WORDS)):.0f} bits of entropy each ({len(WORDS)} word list)"


@tool("dice", "dice", "Dice and random numbers", "generate", "Roll dice like 3d6+2, or pick numbers in a range",
      line("roll", "Dice (NdS+M) or range (a-b)", "2d6"), line("times", "Times", "1"))
def dice(roll, times):
    r = required(roll, "roll").lower().replace(" ", "")
    t = number(times, "Times", 1, 100)
    if m := re.fullmatch(r"(\d*)d(\d+)([+-]\d+)?", r):
        n, sides, mod = int(m.group(1) or 1), int(m.group(2)), int(m.group(3) or 0)
        if not (1 <= n <= 100 and 2 <= sides <= 1000):
            raise ToolError("1–100 dice with 2–1000 sides")
        out = []
        for _ in range(t):
            rolls = [secrets.randbelow(sides) + 1 for _ in range(n)]
            out.append(f"{sum(rolls) + mod:>5}   {rolls}{f' {mod:+d}' if mod else ''}")
        return "\n".join(out)
    if m := re.fullmatch(r"(-?\d+)-(-?\d+)", r):
        a, b = sorted((int(m.group(1)), int(m.group(2))))
        return "\n".join(str(a + secrets.randbelow(b - a + 1)) for _ in range(t))
    raise ToolError("Use dice notation like 3d6+2 or a range like 1-100")


@tool("check-digit", "audit", "IBAN and card number check", "generate", "Validate an IBAN or a Luhn number (cards, IMEI) and show the check digit",
      line("value", "IBAN, card number or IMEI"))
def check_digit(value):
    v = re.sub(r"[\s-]", "", required(value, "number")).upper()
    if re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", v):
        n = int("".join(str(int(c, 36)) for c in v[4:] + v[:4]))
        ok = n % 97 == 1
        grouped = " ".join(v[i:i + 4] for i in range(0, len(v), 4))
        return table([("type", "IBAN"), ("country", v[:2]), ("check digits", v[2:4]), ("length", len(v)),
                      ("formatted", grouped), ("result", "VALID" if ok else "INVALID checksum")])
    if not v.isdigit():
        raise ToolError("Expected digits (card, IMEI) or an IBAN starting with a country code")

    def luhn_sum(digits):
        return sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(map(int, reversed(digits))))

    ok = luhn_sum(v) % 10 == 0
    expected = (10 - luhn_sum(v[:-1] + "0") % 10) % 10
    brand = next((b for p, b in (("4", "Visa"), ("5", "Mastercard"), ("2", "Mastercard"), ("34", "Amex"), ("37", "Amex"), ("6", "Discover/other"))
                  if v.startswith(p)), "unknown") if len(v) in (13, 15, 16, 19) else ("IMEI" if len(v) == 15 else "unknown")
    return table([("type", "Luhn number"), ("length", len(v)), ("looks like", brand), ("check digit", f"{v[-1]} (expected {expected})"),
                  ("result", "VALID" if ok else "INVALID checksum")])


FIRST = ["Anna", "Bence", "Chloe", "Dávid", "Emma", "Felix", "Gréta", "Hugo", "Ida", "Jonas", "Kata", "Liam", "Mira", "Noah", "Olivia",
         "Péter", "Réka", "Sofia", "Tamás", "Una", "Viktor", "Zoé", "Aisha", "Kenji", "Lucía", "Mateo", "Priya", "Yusuf"]
LAST = ["Kovács", "Nagy", "Smith", "Müller", "García", "Rossi", "Novák", "Szabó", "Tanaka", "Kim", "Dubois", "Silva", "Horváth",
        "Johnson", "Fischer", "Varga", "Kowalski", "Ivanova", "Nguyen", "Brown"]
CITIES = ["Budapest", "Debrecen", "Szeged", "Vienna", "Berlin", "Lisbon", "Tokyo", "Toronto", "Oslo", "Madrid", "Prague", "Dublin"]


@tool("test-data", "extras", "Test data", "generate", "Made-up people and orders as JSON, CSV or SQL for testing; e-mails use example.com, phones are fictional",
      line("count", "Rows", "10"), choice("format", "Format", "JSON", "CSV", "SQL insert"), line("seed", "Seed (same seed, same data)", ""))
def test_data(count, format, seed):
    import csv
    import io
    import json
    import random
    import unicodedata as ud

    n = number(count, "Rows", 1, 5000)
    rnd = random.Random(seed or None)
    rows = []
    for i in range(1, n + 1):
        first, last = rnd.choice(FIRST), rnd.choice(LAST)
        plain = ud.normalize("NFKD", f"{first}.{last}").encode("ascii", "ignore").decode().lower()
        rows.append({"id": i, "name": f"{first} {last}", "email": f"{plain}{rnd.randint(1, 99)}@example.com",
                     "phone": f"+1-555-01{rnd.randint(0, 99):02d}", "city": rnd.choice(CITIES),
                     "signup": f"20{rnd.randint(20, 26)}-{rnd.randint(1, 12):02d}-{rnd.randint(1, 28):02d}",
                     "orders": rnd.randint(0, 40), "total": round(rnd.uniform(0, 2500), 2), "active": rnd.random() > 0.2})
    if format == "JSON":
        return json.dumps(rows, ensure_ascii=False, indent=2)
    if format == "CSV":
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
        return buf.getvalue().rstrip()

    def lit(v):
        if isinstance(v, bool):
            return "TRUE" if v else "FALSE"
        if isinstance(v, int | float):
            return str(v)
        return "'" + str(v).replace("'", "''") + "'"

    cols = ", ".join(rows[0])
    return "\n".join(f"INSERT INTO customers ({cols}) VALUES ({', '.join(lit(v) for v in r.values())});" for r in rows)


@tool("mac-address", "mimic", "MAC address maker", "generate", "Random locally administered MAC addresses in every notation, optionally keeping a vendor prefix",
      line("count", "How many", "5"), line("prefix", "Keep vendor prefix (optional)"), choice("kind", "Kind", "unicast", "multicast"))
def mac_address(count, prefix, kind):
    n = number(count, "how many", 1, 100)
    p = re.sub(r"[^0-9a-fA-F]", "", prefix or "").lower()
    if p and (len(p) % 2 or len(p) > 10):
        raise ToolError("Prefix: 1 to 5 whole bytes, like 00:1a:2b")
    rows = []
    for _ in range(n):
        raw = bytearray(bytes.fromhex(p) + secrets.token_bytes(6 - len(p) // 2))
        if not p:
            raw[0] = (raw[0] | 0x02) & 0xFE | (kind == "multicast")
        h = raw.hex()
        rows.append((":".join(h[i:i + 2] for i in range(0, 12, 2)), "-".join(h[i:i + 2] for i in range(0, 12, 2)).upper(),
                     ".".join(h[i:i + 4] for i in range(0, 12, 4)), h))
    note = "vendor prefix kept" if p else "locally administered bit set, so it never clashes with a real vendor's address"
    return f"{note}\n\n" + table(rows, ("Linux / macOS", "Windows", "Cisco", "plain"))


CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
NANO = "_-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _ulid(ms: int) -> str:
    n = (ms << 80) | int.from_bytes(secrets.token_bytes(10), "big")
    return "".join(CROCKFORD[(n >> (5 * i)) & 31] for i in range(25, -1, -1))


@tool("sortable-id", "sigil", "ULID and NanoID", "generate", "Time-sortable ULIDs and short URL-safe NanoIDs, or read the time out of an existing ULID",
      line("count", "How many", "5"), line("ulid", "Decode a ULID (optional)"))
def sortable_id(count, ulid):
    if ulid and ulid.strip():
        u = ulid.strip().upper().translate(str.maketrans("ILO", "110"))
        if len(u) != 26 or any(c not in CROCKFORD for c in u) or u[0] > "7":
            raise ToolError("A ULID is 26 Crockford Base32 characters starting with 0-7")
        n = 0
        for c in u:
            n = n * 32 + CROCKFORD.index(c)
        ms = n >> 80
        when = datetime.fromtimestamp(ms / 1000, UTC)
        return table([("time", when.strftime("%Y-%m-%d %H:%M:%S.") + f"{ms % 1000:03d} UTC"), ("unix ms", ms),
                      ("random part", f"{n & ((1 << 80) - 1):020X}"), ("as UUID", str(uuid_lib.UUID(int=n)))])
    k = number(count, "how many", 1, 100)
    now = int(time.time() * 1000)
    rows = [(_ulid(now), "".join(NANO[b & 63] for b in secrets.token_bytes(21))) for _ in range(k)]
    return table(sorted(rows), ("ULID (sorts by time)", "NanoID (21 chars)"))


@tool("self-signed", "kiln", "Self-signed certificate", "generate", "A certificate and key for a home server or test site (names and IPs in SAN), with openssl; the key is saved with owner-only access",
      line("names", "Names and IPs, comma separated (first = common name)", "server.lan, 192.168.1.10"), line("days", "Valid for days", "825"),
      choice("key", "Key", "ec-p256", "rsa-3072", "ed25519"))
def self_signed(names, days, key):
    import ipaddress

    items = [n.strip() for n in required(names, "names").split(",") if n.strip()]
    san = []
    for n in items:
        try:
            san.append(f"IP:{ipaddress.ip_address(n)}")
        except ValueError:
            if not re.fullmatch(r"(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*", n):
                raise ToolError(f"Not a host name or IP: {n}") from None
            san.append(f"DNS:{n}")
    d = number(days, "days", 1, 3650)
    folder = OUTPUT / "self-signed" / time.strftime("%Y%m%d-%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    crt, kf = folder / "cert.pem", folder / "key.pem"
    algo = {"ec-p256": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"], "rsa-3072": ["-newkey", "rsa:3072"], "ed25519": ["-newkey", "ed25519"]}[key]
    call("openssl", ["req", "-x509", *algo, "-nodes", "-sha256", "-days", str(d), "-keyout", str(kf), "-out", str(crt),
                     "-subj", "/CN=" + items[0], "-addext", "subjectAltName=" + ",".join(san), "-addext", "basicConstraints=critical,CA:FALSE",
                     "-addext", "extendedKeyUsage=serverAuth"], timeout=60)
    os.chmod(kf, 0o600)
    fp = call("openssl", ["x509", "-in", str(crt), "-noout", "-fingerprint", "-sha256"], timeout=30).strip().partition("=")[2]
    rows = [("certificate", str(crt)), ("key", f"{kf} (only you can read it)"), ("names", ", ".join(san)), ("valid", f"{d} days"),
            ("key type", key), ("SHA-256", fp)]
    note = "\n\nBrowsers warn until you trust it; compare the SHA-256 above when they ask."
    if d > 825:
        note += "\nOver 825 days: some browsers and Apple devices refuse such long certificates."
    return table(rows) + note


@tool("systemd-unit", "foundry", "systemd service", "generate", "A .service file for a command, with restart rules and optional sandboxing, plus the commands to enable it",
      line("name", "Service name", "myapp"), line("command", "Command (full path)", "/usr/local/bin/myapp --serve"),
      line("user", "Run as user (empty: root, or your user for --user)", ""), line("folder", "Working folder", ""),
      choice("restart", "Restart", "on-failure", "always", "no"), choice("hardening", "Sandboxing", "strict", "basic", "none"),
      choice("scope", "Scope", "system", "user"))
def systemd_unit(name, command, user, folder, restart, hardening, scope):
    n = required(name, "service name")
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", n):
        raise ToolError("Service name: letters, digits, - _ . @ only")
    cmd = required(command, "command")
    if not cmd.startswith("/") and not cmd.startswith("%h/"):
        raise ToolError("Command must start with a full path, like /usr/bin/python3 (systemd does not search PATH reliably)")
    if any(c in cmd + user + folder for c in "\n\r"):
        raise ToolError("No line breaks")
    lines = ["[Unit]", f"Description={n}", "After=network-online.target", "Wants=network-online.target", "", "[Service]",
             "Type=simple", f"ExecStart={cmd}"]
    if folder.strip():
        lines.append(f"WorkingDirectory={folder.strip()}")
    if user.strip() and scope == "system":
        lines.append(f"User={user.strip()}")
    if restart != "no":
        lines += [f"Restart={restart}", "RestartSec=5"]
    if hardening != "none":
        lines += ["NoNewPrivileges=true", "PrivateTmp=true", "ProtectSystem=strict" if hardening == "strict" else "ProtectSystem=full",
                  "ProtectHome=read-only"]
        if hardening == "strict" and scope == "system":
            lines += ["ProtectKernelTunables=true", "ProtectKernelModules=true", "ProtectControlGroups=true", "RestrictSUIDSGID=true",
                      "LockPersonality=true", "RestrictRealtime=true", "SystemCallArchitectures=native", "CapabilityBoundingSet=",
                      "# Writable paths, if it needs any:", "# ReadWritePaths=/var/lib/" + n]
    lines += ["", "[Install]", "WantedBy=" + ("default.target" if scope == "user" else "multi-user.target")]
    if scope == "user":
        where, ctl = f"~/.config/systemd/user/{n}.service", "systemctl --user"
    else:
        where, ctl = f"/etc/systemd/system/{n}.service", "sudo systemctl"
    steps = [f"# Save as {where}, then:", f"{ctl} daemon-reload", f"{ctl} enable --now {n}", f"{ctl} status {n}",
             f"journalctl {'--user ' if scope == 'user' else ''}-u {n} -f"]
    if hardening != "none" and scope == "system":
        steps.append(f"systemd-analyze security {n}")
    return "\n".join(lines) + "\n\n" + "\n".join(steps)


@tool("reverse-proxy", "porter", "Reverse proxy config", "generate", "A Caddy or nginx block that puts a local service behind your domain, with HTTPS, WebSockets and sane headers",
      line("domain", "Domain", "app.example.com"), line("upstream", "Service address", "127.0.0.1:8080"),
      choice("server", "Server", "caddy", "nginx"), choice("websockets", "WebSockets", "yes", "no"), line("max_body", "Largest upload (MB)", "50"))
def reverse_proxy(domain, upstream, server, websockets, max_body):
    d = required(domain, "domain").strip().lower()
    if not re.fullmatch(r"(?:\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", d):
        raise ToolError("Invalid domain")
    up = required(upstream, "service address").strip().removeprefix("http://")
    if not re.fullmatch(r"[A-Za-z0-9.\-\[\]:]+:\d{1,5}", up):
        raise ToolError("Service address must be host:port, like 127.0.0.1:8080")
    mb = number(max_body, "Largest upload", 1, 100_000)
    if server == "caddy":
        return "\n".join([f"{d} {{", "\tencode zstd gzip", f"\trequest_body {{\n\t\tmax_size {mb}MB\n\t}}",
                          f"\treverse_proxy {up}", "\theader {", "\t\tStrict-Transport-Security \"max-age=31536000\"",
                          "\t\tX-Content-Type-Options nosniff", "\t\tReferrer-Policy strict-origin-when-cross-origin", "\t\t-Server", "\t}", "}", "",
                          "# Caddy gets and renews the certificate itself; WebSockets work without extra settings.",
                          "# Add to /etc/caddy/Caddyfile, then: sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy"])
    ws = ["        proxy_http_version 1.1;", "        proxy_set_header Upgrade $http_upgrade;", "        proxy_set_header Connection $connection_upgrade;"] if websockets == "yes" else []
    head = ["map $http_upgrade $connection_upgrade {", "    default upgrade;", "    ''      close;", "}", ""] if websockets == "yes" else []
    return "\n".join(head + [
        "server {", "    listen 80;", "    listen [::]:80;", f"    server_name {d};", "    return 301 https://$host$request_uri;", "}", "",
        "server {", "    listen 443 ssl;", "    listen [::]:443 ssl;", "    http2 on;", f"    server_name {d};", "",
        f"    ssl_certificate     /etc/letsencrypt/live/{d.lstrip('*.')}/fullchain.pem;", f"    ssl_certificate_key /etc/letsencrypt/live/{d.lstrip('*.')}/privkey.pem;",
        "    ssl_protocols TLSv1.2 TLSv1.3;", "", f"    client_max_body_size {mb}m;", "    server_tokens off;",
        "    add_header Strict-Transport-Security \"max-age=31536000\" always;", "    add_header X-Content-Type-Options nosniff always;",
        "    add_header Referrer-Policy strict-origin-when-cross-origin always;", "",
        "    location / {", f"        proxy_pass http://{up};", "        proxy_set_header Host $host;", "        proxy_set_header X-Real-IP $remote_addr;",
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;", "        proxy_set_header X-Forwarded-Proto $scheme;", *ws,
        "        proxy_read_timeout 300s;", "    }", "}", "",
        f"# Certificate first: sudo certbot certonly --nginx -d {d}", "# Then: sudo nginx -t && sudo systemctl reload nginx"])


EDITOR_PRESETS = {
    "python": [("*.py", "space", 4), ("*.{toml,cfg,ini}", "space", 4), ("*.{yml,yaml,json}", "space", 2)],
    "web": [("*.{js,jsx,ts,tsx,mjs,cjs,css,scss,html,vue,svelte}", "space", 2), ("*.{json,yml,yaml}", "space", 2)],
    "go": [("*.go", "tab", 0), ("*.{yml,yaml,json}", "space", 2)],
    "rust": [("*.rs", "space", 4), ("*.toml", "space", 4), ("*.{yml,yaml,json}", "space", 2)],
    "shell": [("*.{sh,bash,zsh}", "space", 4), ("*.{yml,yaml,json}", "space", 2)],
}


@tool("editorconfig", "plumb", "EditorConfig", "generate", "An .editorconfig so every editor uses the same indentation, line endings and final newline in a project",
      choice("preset", "Project", *EDITOR_PRESETS, "everything"), choice("indent", "Default indentation", "4 spaces", "2 spaces", "tabs"),
      choice("eol", "Line endings", "lf", "crlf"))
def editorconfig(preset, indent, eol):
    style, size = ("tab", 0) if indent == "tabs" else ("space", int(indent[0]))

    def block(glob, st, sz):
        return f"[{glob}]\nindent_style = {st}\n" + (f"indent_size = {sz}\n" if st == "space" else "indent_size = tab\n")

    out = ["root = true", "", "[*]", "charset = utf-8", f"end_of_line = {eol}", "insert_final_newline = true", "trim_trailing_whitespace = true",
           f"indent_style = {style}", f"indent_size = {size if style == 'space' else 'tab'}", ""]
    groups = [g for p, gs in EDITOR_PRESETS.items() if preset in (p, "everything") for g in gs]
    for glob, st, sz in dict.fromkeys(groups):
        out.append(block(glob, st, sz))
    out += ["[*.md]\ntrim_trailing_whitespace = false\n", "[Makefile]\nindent_style = tab\n"]
    if eol == "lf":
        out.append("[*.{bat,cmd,ps1}]\nend_of_line = crlf\n")
    return "\n".join(out).rstrip() + "\n\nSave it as .editorconfig in the project root."
