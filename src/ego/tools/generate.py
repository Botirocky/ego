import base64
import math
import os
import re
import secrets
import string
import time
import uuid as uuid_lib
from datetime import datetime, timezone

from ..state import OUTPUT
from ..tool import ToolError, choice, line, number, required, table, text, tool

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


@tool("qr", "code", "QR code", "generate", "A QR code in the terminal, also saved as PNG", text("data", "Text or URL"))
def qr(data):
    import qrcode
    import qrcode.constants

    q = qrcode.QRCode(border=2, error_correction=qrcode.constants.ERROR_CORRECT_M)
    q.add_data(required(data, "text"))
    q.make(fit=True)
    m = q.get_matrix()
    half = {(True, True): "█", (True, False): "▀", (False, True): "▄", (False, False): " "}
    rows = ["".join(half[(m[y][x], m[y + 1][x] if y + 1 < len(m) else False)] for x in range(len(m[0]))) for y in range(0, len(m), 2)]
    target = OUTPUT / "qr" / time.strftime("qr-%Y%m%d-%H%M%S.png")
    target.parent.mkdir(parents=True, exist_ok=True)
    q.make_image().save(str(target))
    return "\n".join(rows) + f"\n\nPNG: {target}"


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
    utc, local = datetime.fromtimestamp(t, timezone.utc), datetime.fromtimestamp(t).astimezone()
    d = time.time() - t
    rel = f"{abs(d) / 86400:.1f} days" if abs(d) > 86400 else f"{abs(d) / 3600:.1f} hours" if abs(d) > 3600 else f"{abs(d):.0f} s"
    return table([("unix", int(t)), ("unix ms", int(t * 1000)), ("UTC", utc.isoformat(timespec="seconds")),
                  ("local", local.isoformat(timespec="seconds")), ("relative", f"{rel} {'ago' if d >= 0 else 'from now'}")])
