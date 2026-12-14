import base64
import binascii
import hashlib
import html
import json
import math
import re
import struct
import time
import unicodedata
from urllib.parse import quote, unquote

from ..state import OUTPUT
from ..tool import ToolError, choice, line, required, table, text, tool

@tool("base64", "mask", "Base64", "encoding", "Encode and decode, URL-safe variant too",
      text("data", "Text"), choice("mode", "Mode", "encode", "decode"), choice("variant", "Variant", "standard", "url-safe"))
def base64_(data, mode, variant):
    url = variant == "url-safe"
    if mode == "encode":
        return (base64.urlsafe_b64encode if url else base64.b64encode)(data.encode()).decode()
    s = "".join(required(data, "Base64").split())
    s += "=" * (-len(s) % 4)
    try:
        b = (base64.urlsafe_b64decode if url or "-" in s or "_" in s else base64.b64decode)(s)
    except (binascii.Error, ValueError):
        raise ToolError("Not valid Base64") from None
    try:
        return b.decode()
    except UnicodeDecodeError:
        return f"Binary data, {len(b)} bytes:\n{b.hex(' ', 1)[:3000]}"

@tool("url-encode", "percent", "URL encoding", "encoding", "Percent-encode and decode", text("data", "Text"), choice("mode", "Mode", "encode", "decode"))
def url_encode(data, mode):
    return quote(data, safe="") if mode == "encode" else unquote(data)

@tool("hex", "hex", "Hex", "encoding", "Text to hex and back", text("data", "Text"), choice("mode", "Mode", "encode", "decode"))
def hex_(data, mode):
    if mode == "encode":
        return data.encode().hex(" ")
    try:
        return bytes.fromhex("".join(required(data, "hex").replace("0x", "").split())).decode(errors="replace")
    except ValueError:
        raise ToolError("Not valid hex") from None

@tool("text-hash", "fingerprint", "Text hash", "encoding", "MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 at once", text("data", "Text"))
def text_hash(data):
    b = data.encode()
    return table([(a, hashlib.new(a, b).hexdigest()) for a in ("md5", "sha1", "sha256", "sha512", "sha3_256", "blake2b")])

def _b64json(s: str):
    return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))

@tool("jwt", "stamp", "JWT decoder", "encoding", "Header and claims without verifying the signature, with expiry", text("token", "JWT"))
def jwt(token):
    parts = required(token, "JWT").split(".")
    if len(parts) != 3:
        raise ToolError("A JWT has three dot-separated parts")
    try:
        head, claims = _b64json(parts[0]), _b64json(parts[1])
    except (ValueError, binascii.Error):
        raise ToolError("The JWT header or claims cannot be read") from None
    out = "Header\n" + json.dumps(head, indent=2, ensure_ascii=False) + "\n\nClaims\n" + json.dumps(claims, indent=2, ensure_ascii=False)
    times = [(k, time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(claims[k]))) for k in ("iat", "nbf", "exp") if isinstance(claims.get(k), (int, float))]
    if times:
        out += "\n\nTimes\n" + table(times)
    if isinstance(claims.get("exp"), (int, float)):
        out += "\n\n" + ("EXPIRED" if claims["exp"] < time.time() else f"Still valid for {int((claims['exp'] - time.time()) // 60)} minutes")
    if str(head.get("alg", "")).lower() == "none":
        out += "\n\nWarning: alg=none, this token is not signed"
    return out + "\n\nThe signature was not checked: the claims can be forged if the receiver does not check it either"

HIDDEN = {0x200B: "zero width space", 0x200C: "ZWNJ", 0x200D: "ZWJ", 0x2060: "word joiner", 0xFEFF: "BOM",
          0x202E: "right-to-left override (RLO)", 0x202D: "LRO", 0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x202A: "LRE", 0x202B: "RLE"}

@tool("unicode", "glyphs", "Unicode inspector", "encoding", "Hidden and deceptive characters: invisible, direction overrides, look-alikes",
      text("data", "Text"))
def unicode_(data):
    s = required(data, "text")
    rows, hidden, scripts = [], [], set()
    for c in s[:400]:
        k = ord(c)
        name = unicodedata.name(c, HIDDEN.get(k, "unknown"))
        if c.isalpha():
            scripts.add(name.split()[0])
        flag = ""
        if k in HIDDEN or unicodedata.category(c) in ("Cf", "Co", "Cn"):
            flag = "HIDDEN"
            hidden.append(f"U+{k:04X} {HIDDEN.get(k, name)}")
        elif k > 127 and c.isalpha() and name.split()[0] in ("CYRILLIC", "GREEK"):
            flag = "look-alike?"
        rows.append((repr(c) if not c.isprintable() else c, f"U+{k:04X}", unicodedata.category(c), name[:50], flag))
    out = table(rows, ("char", "code", "cat", "name", ""))
    if hidden:
        out += "\n\nHidden characters: " + ", ".join(hidden)
    if len(scripts & {"LATIN", "CYRILLIC", "GREEK"}) > 1:
        out += "\n\nWarning: Latin mixed with Cyrillic or Greek letters, a common phishing trick (like аpple.com)"
    return out

@tool("html-entities", "entities", "HTML entities", "encoding", "< > & \" and back", text("data", "Text"), choice("mode", "Mode", "encode", "decode"))
def html_entities(data, mode):
    return html.escape(data) if mode == "encode" else html.unescape(data)

HASH_SHAPES = [(32, "MD5, or NTLM / MD4"), (40, "SHA-1 or RIPEMD-160"), (56, "SHA-224 or SHA3-224"), (64, "SHA-256, SHA3-256 or BLAKE2s"),
               (96, "SHA-384 or SHA3-384"), (128, "SHA-512, SHA3-512 or BLAKE2b"), (8, "CRC32 or Adler-32")]

@tool("hash-id", "lineup", "Hash identifier", "encoding", "Guess which algorithm made a hash from its length and format", line("value", "Hash"))
def hash_id(value):
    import re

    h = required(value, "hash").strip()
    prefixes = [("$2a$", "bcrypt"), ("$2b$", "bcrypt"), ("$2y$", "bcrypt"), ("$argon2", "Argon2"), ("$6$", "SHA-512 crypt (Linux shadow)"),
                ("$5$", "SHA-256 crypt"), ("$1$", "MD5 crypt"), ("$y$", "yescrypt (Linux shadow)"), ("pbkdf2_sha256$", "Django PBKDF2"),
                ("scrypt:", "Werkzeug scrypt"), ("{SSHA}", "LDAP salted SHA-1")]
    for p, name in prefixes:
        if h.startswith(p):
            return f"{name}\n\nA salted, slow password hash: built to make guessing expensive"
    if re.fullmatch(r"[0-9a-fA-F]+", h):
        match = [n for length, n in HASH_SHAPES if length == len(h)]
        return f"{len(h)} hex digits ({len(h) * 4} bits): " + (match[0] if match else "no common algorithm has this length")
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", h):
        return f"Looks like Base64 ({len(h)} characters, about {len(h) * 3 // 4} bytes). Decode it with mask first"
    return "Unknown format"

@tool("hmac", "signet", "HMAC", "encoding", "Sign a message with a secret key, as webhooks and APIs do",
      text("message", "Message"), line("key", "Secret key"), choice("algo", "Algorithm", "sha256", "sha1", "sha512", "md5"))
def hmac_(message, key, algo):
    import hmac

    mac = hmac.new(required(key, "key").encode(), message.encode(), algo)
    return table([("hex", mac.hexdigest()), ("base64", base64.b64encode(mac.digest()).decode())])

@tool("base32", "spectrum", "Base32, Base85, Ascii85", "encoding", "Encode or decode the other base encodings",
      text("data", "Text"), choice("mode", "Mode", "encode", "decode"), choice("variant", "Variant", "base32", "base85", "ascii85", "base16"))
def base32(data, mode, variant):
    enc = {"base32": (base64.b32encode, base64.b32decode), "base85": (base64.b85encode, base64.b85decode),
           "ascii85": (base64.a85encode, base64.a85decode), "base16": (base64.b16encode, lambda s: base64.b16decode(s, casefold=True))}[variant]
    if mode == "encode":
        return enc[0](data.encode()).decode()
    try:
        raw = enc[1](required(data, "data").strip().encode())
    except (binascii.Error, ValueError) as e:
        raise ToolError(f"Not valid {variant}: {e}") from None
    try:
        return raw.decode()
    except UnicodeDecodeError:
        return f"Binary result ({len(raw)} bytes), hex:\n{raw.hex(' ')}"

@tool("quoted-printable", "quoted", "Quoted-printable", "encoding", "Quoted-printable and MIME encoded words (=?UTF-8?B?…?=) from e-mails, both ways",
      text("data", "Text"), choice("mode", "Mode", "decode", "encode"))
def quoted_printable(data, mode):
    import quopri
    from email.header import decode_header, make_header

    s = required(data, "text")
    if mode == "encode":
        qp = quopri.encodestring(s.encode()).decode()
        word = "=?UTF-8?B?" + base64.b64encode(s.encode()).decode() + "?=" if len(s) < 200 else "(too long for one header word)"
        return f"Quoted-printable\n{qp}\n\nMIME encoded word\n{word}"
    if "=?" in s and "?=" in s:
        try:
            return str(make_header(decode_header(s)))
        except (UnicodeDecodeError, LookupError, binascii.Error, ValueError) as e:
            raise ToolError(f"Broken MIME encoded word: {e}") from None
    raw = quopri.decodestring(s.encode())
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc) + ("" if enc == "utf-8" else f"\n\n(decoded as {enc})")
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1")

def _vigenere(s: str, key: str, sign: int) -> str:
    k = [ord(c) - 97 for c in key.lower() if c.isalpha()]
    if not k:
        raise ToolError("The Vigenère key needs letters")
    out, i = [], 0
    for ch in s:
        if ch.isalpha() and ch.isascii():
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base + sign * k[i % len(k)]) % 26 + base))
            i += 1
        else:
            out.append(ch)
    return "".join(out)

def _xor_input(s: str) -> bytes:
    t = s.strip()
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}\s*)+", t):
        return bytes.fromhex(re.sub(r"\s", "", t))
    try:
        if re.fullmatch(r"[A-Za-z0-9+/=\s]+", t) and len(t) % 4 == 0:
            return base64.b64decode(t, validate=False)
    except binascii.Error:
        pass
    return s.encode()

@tool("classic-cipher", "codex", "Classic ciphers", "encoding", "Atbash, ROT47, Vigenère and XOR both ways, plus single-byte XOR solving for puzzles and CTFs",
      text("data", "Text (XOR also takes hex or Base64)"),
      choice("cipher", "Cipher", "atbash", "rot47", "vigenere encode", "vigenere decode", "xor with key", "xor: try every single byte"),
      line("key", "Key (Vigenère word, XOR text or hex)", ""))
def classic_cipher(data, cipher, key):
    s = data if cipher.startswith("xor") else required(data, "text")
    if cipher == "atbash":
        return "".join(chr(25 - (ord(c) - (65 if c.isupper() else 97)) + (65 if c.isupper() else 97)) if c.isascii() and c.isalpha() else c for c in s)
    if cipher == "rot47":
        return "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in s)
    if cipher.startswith("vigenere"):
        return _vigenere(s, required(key, "key"), 1 if cipher.endswith("encode") else -1)
    raw = _xor_input(required(data, "data"))
    if cipher == "xor with key":
        k = required(key, "key")
        kb = bytes.fromhex(k[2:]) if k.lower().startswith("0x") else k.encode()
        out = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(raw))
        shown = out.decode("utf-8") if all(32 <= b < 127 or b in (9, 10, 13) for b in out) else None
        return (f"text: {shown}\n" if shown else "") + f"hex:  {out.hex()}\nb64:  {base64.b64encode(out).decode()}"
    scored = []
    for k in range(256):
        out = bytes(b ^ k for b in raw)
        printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in out) / max(1, len(out))
        letters = sum(chr(b).lower() in "etaoin shrdlu" for b in out) / max(1, len(out))
        scored.append((printable * 2 + letters, k, out))
    scored.sort(reverse=True)
    rows = [(f"0x{k:02x}", f"{sc:.2f}", "".join(c if 32 <= ord(c) < 127 or ord(c) > 160 else "·" for c in out.decode("latin-1")[:70]))
            for sc, k, out in scored[:8]]
    return "Best guesses, most readable first\n\n" + table(rows, ("key", "score", "result"))

def _printable(b: bytes) -> str | None:
    for enc in ("utf-8", "utf-16-le"):
        try:
            t = b.decode(enc)
        except UnicodeDecodeError:
            continue
        if t and sum(c.isprintable() or c in "\r\n\t" for c in t) / len(t) > 0.9:
            return t
    return None

def _layers(s: str) -> list[tuple[str, str]]:
    import gzip
    import zlib
    from urllib.parse import unquote as _unq

    found = []
    for m in re.finditer(r"(?i)-e(?:nc(?:odedcommand)?|c)?\s+([A-Za-z0-9+/=]{16,})", s):
        try:
            found.append(("PowerShell -EncodedCommand", base64.b64decode(m.group(1)).decode("utf-16-le")))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    for m in re.finditer(r"[A-Za-z0-9+/]{40,}={0,2}", s):
        try:
            raw = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4))
        except (binascii.Error, ValueError):
            continue
        if raw[:2] == b"\x1f\x8b":
            try:
                raw = gzip.decompress(raw)
                label = "Base64 + gzip"
            except (OSError, EOFError, zlib.error):
                continue
        else:
            try:
                raw, label = zlib.decompress(raw, -15), "Base64 + deflate"
            except zlib.error:
                label = "Base64"
        t = _printable(raw)
        if t and not any(t == f[1] for f in found):
            found.append((label, t))
    for m in re.finditer(r"(?:\\x[0-9a-fA-F]{2}){8,}|(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){20,}(?![0-9a-fA-F])", s):
        raw = bytes.fromhex(m.group(0).replace("\\x", ""))
        if t := _printable(raw):
            found.append(("hex", t))
    for m in re.finditer(r"(?:fromCharCode\(|\[char\]\s*|chr\(|Chr\()\s*([\d\s,+x\[\]char()Chr]+)", s):
        nums = [int(n, 16) if n.lower().startswith("0x") else int(n) for n in re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(1))]
        if len(nums) >= 4 and all(0 < n < 0x110000 for n in nums):
            found.append(("character codes", "".join(map(chr, nums))))
    if re.search(r"(?:%[0-9a-fA-F]{2}){6,}", s):
        found.append(("URL encoding", _unq(s)))
    return found

@tool("deobfuscate", "unravel", "Script unraveller", "encoding",
      "Peels Base64, gzip, hex, char codes and PowerShell -EncodedCommand off a suspicious script, layer by layer, and lists the URLs and IPs inside",
      text("data", "Script or command line"))
def deobfuscate(data):
    s = required(data, "script")
    seen, out, queue = {s}, [], [(0, s)]
    while queue and len(out) < 30:
        depth, cur = queue.pop(0)
        for label, decoded in _layers(cur):
            if decoded in seen or depth >= 6:
                continue
            seen.add(decoded)
            out.append((depth + 1, label, decoded))
            queue.append((depth + 1, decoded))
    everything = "\n".join(seen)
    urls = sorted(set(re.findall(r"https?://[^\s'\"<>)]+", everything)))
    ips = sorted({ip for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", everything) if all(int(x) < 256 for x in ip.split("."))})
    risky = [w for w in ("Invoke-Expression", "IEX", "DownloadString", "DownloadFile", "Invoke-WebRequest", "FromBase64String", "Start-Process",
                         "WScript.Shell", "eval(", "exec(", "curl ", "wget ", "/dev/tcp/", "bash -i", "nc -e", "certutil", "bitsadmin", "regsvr32",
                         "mshta", "rundll32") if w.lower() in everything.lower()]
    if not out and not urls and not risky:
        return "Nothing encoded found"
    parts = []
    for depth, label, decoded in out:
        parts.append(f"layer {depth} · {label}\n{decoded[:1500]}")
    if urls or ips:
        defang = [u.replace("http", "hxxp", 1).replace(".", "[.]") for u in urls]
        parts.append("Indicators (defanged)\n" + "\n".join(defang + [ip.replace(".", "[.]") for ip in ips]))
    if risky:
        parts.append("Risky calls: " + ", ".join(risky))
    return "\n\n".join(parts)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out

def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        if ch not in B58:
            raise ToolError(f"“{ch}” is not a Base58 character (0, O, I and l are left out on purpose)")
        n = n * 58 + B58.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(s) - len(s.lstrip("1"))) + body

@tool("base58", "cairn", "Base58", "encoding", "Base58 and Base58Check as used by Bitcoin addresses, IPFS hashes and Solana keys, with the checksum verified",
      text("data", "Text or Base58"), choice("mode", "Mode", "decode", "encode", "encode with checksum"))
def base58(data, mode):
    if mode != "decode":
        raw = required(data, "text").encode()
        if mode == "encode with checksum":
            raw += hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]
        return b58encode(raw)
    raw = b58decode(required(data, "Base58").strip())
    rows = [("bytes", len(raw)), ("hex", raw.hex()[:160])]
    if len(raw) > 4:
        body, check = raw[:-4], raw[-4:]
        ok = hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] == check
        rows.append(("Base58Check", "valid checksum" if ok else "no checksum (plain Base58)"))
        if ok:
            kind = {0: "Bitcoin address (P2PKH)", 5: "Bitcoin script address (P2SH)", 111: "Bitcoin testnet address", 128: "Bitcoin private key (WIF)"}
            rows.append(("version byte", f"{body[0]} {kind.get(body[0], '')}".strip()))
            raw = body[1:] if body[0] in kind else body
    if raw[:2] == b"\x12\x20" and len(raw) == 34:
        rows.append(("looks like", "IPFS CIDv0 (sha2-256 multihash)"))
    elif len(raw) == 32:
        rows.append(("looks like", "32-byte key or hash (Solana address?)"))
    try:
        txt = raw.decode()
        if txt.isprintable():
            rows.append(("as text", txt[:200]))
    except UnicodeDecodeError:
        pass
    return table(rows)

def _varint(buf: bytes, i: int) -> tuple[int, int]:
    n = shift = 0
    while True:
        if i >= len(buf) or shift > 63:
            raise ValueError("truncated varint")
        b = buf[i]
        n |= (b & 0x7F) << shift
        i += 1
        shift += 7
        if not b & 0x80:
            return n, i

def _protobuf(buf: bytes, depth: int = 0) -> list[str]:
    out, i, pad = [], 0, "  " * depth
    while i < len(buf):
        key, i = _varint(buf, i)
        field, wire = key >> 3, key & 7
        if field == 0:
            raise ValueError("field number 0")
        if wire == 0:
            v, i = _varint(buf, i)
            out.append(f"{pad}{field}: {v - (1 << 64) if v >= 1 << 63 else v}")
        elif wire == 1:
            if i + 8 > len(buf):
                raise ValueError("truncated fixed64")
            raw = buf[i:i + 8]
            i += 8
            out.append(f"{pad}{field}: fixed64 {int.from_bytes(raw, 'little')}  (double {struct.unpack('<d', raw)[0]:g})")
        elif wire == 2:
            n, i = _varint(buf, i)
            if i + n > len(buf):
                raise ValueError("length runs past the end")
            chunk = buf[i:i + n]
            i += n
            nested = None
            if chunk and depth < 8:
                try:
                    nested = _protobuf(chunk, depth + 1)
                except (ValueError, IndexError):
                    nested = None
            try:
                txt = chunk.decode()
                printable = txt.isprintable()
            except UnicodeDecodeError:
                txt, printable = "", False
            if printable and (nested is None or len(txt) < 3 or txt.isalnum() or " " in txt):
                out.append(f'{pad}{field}: "{txt[:200]}"')
            elif nested:
                out.append(f"{pad}{field} {{")
                out += nested
                out.append(f"{pad}}}")
            else:
                out.append(f"{pad}{field}: bytes {chunk.hex()[:120]}")
        elif wire == 5:
            if i + 4 > len(buf):
                raise ValueError("truncated fixed32")
            raw = buf[i:i + 4]
            i += 4
            out.append(f"{pad}{field}: fixed32 {int.from_bytes(raw, 'little')}  (float {struct.unpack('<f', raw)[0]:g})")
        else:
            raise ValueError(f"unknown wire type {wire}")
    return out

@tool("protobuf", "loom", "Protobuf decoder", "encoding", "Read a Protocol Buffers message without its .proto schema: field numbers, numbers, text and nested messages",
      text("data", "Message as hex or Base64"))
def protobuf(data):
    s = re.sub(r"\s+", "", required(data, "message"))
    try:
        buf = bytes.fromhex(s.removeprefix("0x")) if re.fullmatch(r"(0x)?([0-9a-fA-F]{2})+", s) else base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_" if "-" in s or "_" in s else None, validate=True)
    except (binascii.Error, ValueError):
        raise ToolError("Give the message as hex (08 96 01) or Base64 (CJYB)") from None
    try:
        lines = _protobuf(buf)
    except (ValueError, IndexError) as e:
        raise ToolError(f"Not a valid protobuf message ({e})") from None
    return f"{len(buf)} bytes\n\n" + "\n".join(lines)

def _crc(buf: bytes, width: int, poly: int, init: int, refin: bool, xorout: int) -> int:
    top, mask = 1 << (width - 1), (1 << width) - 1
    if refin:
        rpoly = int(f"{poly:0{width}b}"[::-1], 2)
        c = int(f"{init:0{width}b}"[::-1], 2)
        for b in buf:
            c ^= b
            for _ in range(8):
                c = (c >> 1) ^ rpoly if c & 1 else c >> 1
    else:
        c = init
        for b in buf:
            c ^= b << (width - 8)
            for _ in range(8):
                c = ((c << 1) ^ poly) & mask if c & top else (c << 1) & mask
    return c ^ xorout

CRCS = [("CRC-8", 8, 0x07, 0, False, 0), ("CRC-8/MAXIM (1-Wire)", 8, 0x31, 0, True, 0),
        ("CRC-16/CCITT-FALSE", 16, 0x1021, 0xFFFF, False, 0), ("CRC-16/XMODEM", 16, 0x1021, 0, False, 0),
        ("CRC-16/MODBUS", 16, 0x8005, 0xFFFF, True, 0), ("CRC-16/ARC", 16, 0x8005, 0, True, 0),
        ("CRC-32C (Castagnoli)", 32, 0x1EDC6F41, 0xFFFFFFFF, True, 0xFFFFFFFF)]

@tool("checksum", "ripple", "Checksums", "encoding", "CRC-8, CRC-16 (Modbus, XMODEM, CCITT), CRC-32, CRC-32C, Adler-32, Fletcher and XOR of text or hex bytes, for firmware and serial protocols",
      text("data", "Data"), choice("mode", "Read as", "text", "hex"))
def checksum(data, mode):
    if mode == "hex":
        s = re.sub(r"0x|[\s,:]", "", required(data, "hex"))
        try:
            buf = bytes.fromhex(s)
        except ValueError:
            raise ToolError("Not valid hex: use pairs like 01 a3 ff") from None
    else:
        buf = data.encode()
    if not buf:
        raise ToolError("Missing: data")
    a, b = 1, 0
    f1 = f2 = 0
    for x in buf:
        a, b = (a + x) % 65521, (b + a + x) % 65521
        f1 = (f1 + x) % 255
        f2 = (f2 + f1) % 255
    rows = [(n, f"0x{_crc(buf, w, p, i, r, x):0{w // 4}X}") for n, w, p, i, r, x in CRCS]
    rows.insert(2, ("CRC-32 (zip, Ethernet)", f"0x{binascii.crc32(buf):08X}"))
    xor = 0
    for x in buf:
        xor ^= x
    rows += [("Adler-32", f"0x{(b << 16) | a:08X}"), ("Fletcher-16", f"0x{(f2 << 8) | f1:04X}"),
             ("XOR (LRC)", f"0x{xor:02X}"), ("sum mod 256", f"0x{sum(buf) & 0xFF:02X}"), ("two's complement", f"0x{-sum(buf) & 0xFF:02X}")]
    return f"{len(buf)} bytes\n\n" + table(rows, ("algorithm", "value"))

def _cbor(buf: bytes, i: int, depth: int = 0) -> tuple[object, int]:
    if depth > 64:
        raise ToolError("Nested too deep")
    if i >= len(buf):
        raise ToolError("Data ends in the middle of an item")
    ib = buf[i]
    major, info = ib >> 5, ib & 31
    i += 1
    if info < 24:
        val = info
    elif info <= 27:
        n = 1 << (info - 24)
        if i + n > len(buf):
            raise ToolError("Data ends in the middle of an item")
        if major == 7 and info >= 25:
            fmt = {25: ">e", 26: ">f", 27: ">d"}[info]
            return struct.unpack(fmt, buf[i:i + n])[0], i + n
        val = int.from_bytes(buf[i:i + n], "big")
        i += n
    elif info == 31 and major in (2, 3, 4, 5):
        items, out = [], {} if major == 5 else None
        while True:
            if i >= len(buf):
                raise ToolError("Indefinite item never closed")
            if buf[i] == 0xFF:
                i += 1
                break
            k, i = _cbor(buf, i, depth + 1)
            if major == 5:
                v, i = _cbor(buf, i, depth + 1)
                out[repr(k) if isinstance(k, (dict, list)) else k] = v
            else:
                items.append(k)
        if major == 5:
            return out, i
        if major == 4:
            return items, i
        return (b"".join(items) if major == 2 else "".join(items)), i
    else:
        raise ToolError(f"Reserved byte 0x{ib:02x} at {i - 1}")
    if major == 0:
        return val, i
    if major == 1:
        return -1 - val, i
    if major in (2, 3):
        if i + val > len(buf):
            raise ToolError("Data ends in the middle of a string")
        raw = buf[i:i + val]
        return (raw if major == 2 else raw.decode("utf-8", errors="replace")), i + val
    if major == 4:
        out = []
        for _ in range(val):
            v, i = _cbor(buf, i, depth + 1)
            out.append(v)
        return out, i
    if major == 5:
        out = {}
        for _ in range(val):
            k, i = _cbor(buf, i, depth + 1)
            v, i = _cbor(buf, i, depth + 1)
            out[repr(k) if isinstance(k, (dict, list)) else k] = v
        return out, i
    if major == 6:
        v, i = _cbor(buf, i, depth + 1)
        names = {0: "date", 1: "epoch", 2: "bignum", 3: "-bignum", 32: "uri", 55799: "self-described"}
        if val in (2, 3) and isinstance(v, bytes):
            n = int.from_bytes(v, "big")
            return (n if val == 2 else -1 - n), i
        if val == 55799:
            return v, i
        return {f"tag {val}" + (f" ({names[val]})" if val in names else ""): v}, i
    return {20: False, 21: True, 22: None}.get(val, f"simple({val})"), i

def _cbor_json(v):
    if isinstance(v, bytes):
        return "h'" + v.hex() + "'"
    if isinstance(v, dict):
        return {str(k) if not isinstance(k, str) else k: _cbor_json(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_cbor_json(x) for x in v]
    return v

@tool("cbor", "rune", "CBOR decoder", "encoding", "Read a CBOR item (IoT, WebAuthn, COSE) from hex or Base64 as JSON, with tags and byte strings shown",
      text("data", "CBOR (hex or Base64)"))
def cbor(data):
    s = re.sub(r"\s", "", required(data, "CBOR"))
    try:
        buf = bytes.fromhex(s.removeprefix("0x")) if re.fullmatch(r"(0x)?([0-9a-fA-F]{2})+", s) else base64.b64decode(
            s + "=" * (-len(s) % 4), altchars=b"-_" if "-" in s or "_" in s else None, validate=True)
    except (ValueError, binascii.Error):
        raise ToolError("Not hex or Base64") from None
    val, end = _cbor(buf, 0)
    out = json.dumps(_cbor_json(val), indent=2, ensure_ascii=False, default=str)
    return out + (f"\n\n! {len(buf) - end} extra bytes after the first item" if end < len(buf) else f"\n\n{len(buf)} bytes, one item")

SGR = {0: "reset", 1: "bold", 2: "dim", 3: "italic", 4: "underline", 5: "blink", 7: "reverse", 8: "hidden", 9: "strike", 22: "normal weight",
       23: "no italic", 24: "no underline", 27: "no reverse", 39: "default color", 49: "default background"}
COLORS = ["black", "red", "green", "yellow", "blue", "magenta", "cyan", "white"]

def _sgr(params: str) -> str:
    p = [int(x) if x.isdigit() else 0 for x in (params or "0").split(";")]
    out, i = [], 0
    while i < len(p):
        c = p[i]
        if c in (38, 48) and i + 1 < len(p):
            where = "color" if c == 38 else "background"
            if p[i + 1] == 5 and i + 2 < len(p):
                out.append(f"{where} {p[i + 2]} (256)")
                i += 3
                continue
            if p[i + 1] == 2 and i + 4 < len(p):
                out.append(f"{where} #{p[i + 2]:02x}{p[i + 3]:02x}{p[i + 4]:02x}")
                i += 5
                continue
        if 30 <= c <= 37 or 90 <= c <= 97:
            out.append(("bright " if c >= 90 else "") + COLORS[c % 10])
        elif 40 <= c <= 47 or 100 <= c <= 107:
            out.append(("bright " if c >= 100 else "") + COLORS[c % 10] + " background")
        else:
            out.append(SGR.get(c, f"code {c}"))
        i += 1
    return ", ".join(out)

@tool("ansi", "prism", "ANSI escape codes", "encoding", "Explain or strip the color and cursor codes in terminal output, logs and prompts (\\x1b[31m, \\e[0m, ^[[1m)",
      text("data", "Text with escape codes"), choice("mode", "Mode", "explain", "strip"))
def ansi(data, mode):
    s = required(data, "text")
    s = re.sub(r"\\x1[bB]|\\e|\\033|\\u001[bB]|\^\[", "\x1b", s)
    s = re.sub(r"\\x07|\\a|\^G", "\x07", s)
    rx = re.compile(r"\x1b(?:\[([0-9;?]*)([A-Za-z])|\]([^\x07\x1b]*)(?:\x07|\x1b\\)|([()][A-Z0-9])|([=>78c]))")
    if mode == "strip":
        return rx.sub("", s).replace("\x1b", "")
    rows = []
    for m in rx.finditer(s):
        params, final, osc, charset, single = m.groups()
        if final == "m":
            what = _sgr(params)
        elif final:
            what = {"A": "cursor up", "B": "cursor down", "C": "cursor right", "D": "cursor left", "H": "move cursor", "f": "move cursor",
                    "J": "clear screen", "K": "clear line", "s": "save cursor", "u": "restore cursor", "h": "mode on", "l": "mode off",
                    "G": "cursor to column"}.get(final, f"CSI {final}")
            if params and final in "hl" and params.startswith("?"):
                what += {"?25": " (cursor visible)", "?1049": " (alternate screen)", "?2004": " (bracketed paste)"}.get(params, "")
        elif osc is not None:
            k, _, v = osc.partition(";")
            what = {"0": "window title", "2": "window title", "8": "hyperlink", "7": "working directory"}.get(k, f"OSC {k}") + (f": {v[:50]}" if v else "")
        else:
            what = "character set" if charset else "terminal control"
        rows.append((m.start(), repr(m.group())[1:-1].replace("\\x1b", "ESC"), what))
        if len(rows) >= 300:
            break
    if not rows:
        return "No escape codes found"
    return f"{len(rows)} escape codes\n\n" + table(rows, ("at", "code", "meaning")) + "\n\nPlain text:\n" + rx.sub("", s)

@tool("data-uri", "capsule", "Data URI", "encoding", "Decode a data: URI (type, size, what is inside) or turn a small file into one for HTML or CSS",
      text("data", "data: URI, or a file path to turn into one"))
def data_uri(data):
    import mimetypes
    from pathlib import Path

    from .files import kind

    s = required(data, "data URI or file")
    if s.lower().startswith("data:"):
        head, comma, body = s[5:].partition(",")
        if not comma:
            raise ToolError("A data URI needs a comma before the content")
        params = head.split(";")
        mime = params[0] or "text/plain"
        try:
            raw = base64.b64decode(re.sub(r"\s+", "", body), validate=True) if "base64" in params[1:] else unquote(body).encode("latin-1", "replace")
        except (binascii.Error, ValueError):
            raise ToolError("The base64 part is not valid") from None
        found = kind(raw[:32])
        rows = [("declared type", mime), ("encoding", "base64" if "base64" in params[1:] else "percent-encoded"), ("size", f"{len(raw):,} bytes"),
                ("content looks like", found), ("sha256", hashlib.sha256(raw).hexdigest())]
        if found.startswith("text") or mime.startswith("text") or mime in ("image/svg+xml", "application/json"):
            rows.append(("starts with", raw[:120].decode("utf-8", "replace").replace("\n", " ")))
        out = table(rows)
        if "svg" in mime and re.search(rb"<script|on\w+\s*=|javascript:", raw, re.I):
            out += "\n\n! This SVG carries scripts or event handlers"
        if mime.startswith("text/html") or found.startswith("PE") or found.startswith("ELF"):
            out += "\n\n! Data URIs with HTML or programs are a common phishing trick"
        target = OUTPUT / "data-uri" / time.strftime(f"data-%Y%m%d-%H%M%S{mimetypes.guess_extension(mime.lower()) or '.bin'}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        return out + f"\n\nSaved: {target}"
    p = Path(s).expanduser()
    if not p.is_file():
        raise ToolError("Not a data: URI and no such file")
    raw = p.read_bytes()
    if len(raw) > 2_000_000:
        raise ToolError("File too large for a data URI (limit 2 MB)")
    mime = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
    uri = f"data:{mime};base64," + base64.b64encode(raw).decode()
    note = f"{len(raw):,} bytes become {len(uri):,} characters (+{len(uri) * 100 // max(len(raw), 1) - 100}%)"
    return f"{note}\n\n{uri}"

@tool("decompress", "bellows", "Decompress blob", "encoding", "Unpack a gzip, zlib, raw deflate, bzip2 or xz blob pasted as base64 or hex (SAML requests, logs, cookies)",
      text("data", "base64 or hex text"))
def decompress(data):
    import bz2
    import lzma
    import zlib

    s = re.sub(r"\s+", "", unquote(required(data, "data")) if "%" in data else required(data, "data"))
    raw = None
    if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", s):
        raw = bytes.fromhex(s)
    else:
        try:
            raw = base64.b64decode(s.replace("-", "+").replace("_", "/") + "=" * (-len(s) % 4), validate=True)
        except (binascii.Error, ValueError):
            raise ToolError("Not base64 or hex") from None
    tries = [("gzip", lambda b: zlib.decompress(b, 47) if b[:2] == b"\x1f\x8b" else None), ("zlib", lambda b: zlib.decompress(b)),
             ("bzip2", lambda b: bz2.decompress(b) if b[:3] == b"BZh" else None), ("xz", lambda b: lzma.decompress(b) if b[:6] == b"\xfd7zXZ\x00" else None),
             ("raw deflate", lambda b: zlib.decompress(b, -15))]
    for name, fn in tries:
        try:
            out = fn(raw)
        except (zlib.error, OSError, lzma.LZMAError, ValueError, EOFError):
            continue
        if out is None:
            continue
        if len(out) > 20_000_000:
            raise ToolError("Unpacks to more than 20 MB: refusing (zip bomb?)")
        head = f"{name}: {len(raw):,} bytes become {len(out):,} bytes"
        try:
            body = out.decode("utf-8")
            if body.lstrip().startswith(("{", "[")):
                try:
                    body = json.dumps(json.loads(body), indent=2, ensure_ascii=False)
                except ValueError:
                    pass
        except UnicodeDecodeError:
            body = "binary content, first bytes: " + out[:64].hex(" ")
        return f"{head}\n\n{body[:50_000]}" + ("\n… (cut at 50 000 characters)" if len(body) > 50_000 else "")
    raise ToolError("Not gzip, zlib, deflate, bzip2 or xz data")

def _msgpack(buf: bytes, i: int, depth: int = 0):
    if depth > 64:
        raise ToolError("Nested too deep")
    if i >= len(buf):
        raise ToolError("Cut short: the data ends inside an item")
    b = buf[i]
    i += 1

    def take(n):
        if i + n > len(buf):
            raise ToolError("Cut short: the data ends inside an item")
        return buf[i:i + n]

    def seq(n, i, pairs=False):
        out = {} if pairs else []
        for _ in range(n):
            k, i = _msgpack(buf, i, depth + 1)
            if pairs:
                v, i = _msgpack(buf, i, depth + 1)
                out[k if isinstance(k, (str, int, float, bool)) or k is None else repr(k)] = v
            else:
                out.append(k)
        return out, i

    if b <= 0x7F:
        return b, i
    if b >= 0xE0:
        return b - 256, i
    if 0x80 <= b <= 0x8F:
        return seq(b & 0x0F, i, True)
    if 0x90 <= b <= 0x9F:
        return seq(b & 0x0F, i)
    if 0xA0 <= b <= 0xBF:
        n = b & 0x1F
        return take(n).decode("utf-8", "replace"), i + n
    if b in (0xC0, 0xC2, 0xC3):
        return {0xC0: None, 0xC2: False, 0xC3: True}[b], i
    fixed = {0xCC: ">B", 0xCD: ">H", 0xCE: ">I", 0xCF: ">Q", 0xD0: ">b", 0xD1: ">h", 0xD2: ">i", 0xD3: ">q", 0xCA: ">f", 0xCB: ">d"}
    if b in fixed:
        n = struct.calcsize(fixed[b])
        return struct.unpack(fixed[b], take(n))[0], i + n
    lens = {0xC4: 1, 0xC5: 2, 0xC6: 4, 0xD9: 1, 0xDA: 2, 0xDB: 4, 0xDC: 2, 0xDD: 4, 0xDE: 2, 0xDF: 4, 0xC7: 1, 0xC8: 2, 0xC9: 4}
    if b in lens:
        w = lens[b]
        n = int.from_bytes(take(w), "big")
        i += w
        if b in (0xDC, 0xDD):
            return seq(n, i)
        if b in (0xDE, 0xDF):
            return seq(n, i, True)
        if b in (0xC7, 0xC8, 0xC9):
            return _msgpack_ext(struct.unpack(">b", take(1))[0], buf[i + 1:i + 1 + n], n), i + 1 + n
        raw = take(n)
        return (raw if b <= 0xC6 else raw.decode("utf-8", "replace")), i + n
    if 0xD4 <= b <= 0xD8:
        n = 1 << (b - 0xD4)
        t = struct.unpack(">b", take(1))[0]
        return _msgpack_ext(t, buf[i + 1:i + 1 + n], n), i + 1 + n
    raise ToolError(f"Byte 0x{b:02x} at offset {i - 1} is not used by MessagePack")

def _msgpack_ext(t, data, n):
    if len(data) < n:
        raise ToolError("Cut short: the data ends inside an item")
    if t == -1:
        if n == 4:
            sec, ns = struct.unpack(">I", data)[0], 0
        elif n == 8:
            v = struct.unpack(">Q", data)[0]
            sec, ns = v & 0x3FFFFFFFF, v >> 34
        elif n == 12:
            ns, sec = struct.unpack(">Iq", data)
        else:
            return {"ext -1": data}
        return {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(sec)) + (f".{ns:09d}" if ns else "") + "Z"}
    return {f"ext {t}": data}

@tool("msgpack", "pellet", "MessagePack decoder", "encoding", "Read MessagePack (Redis, Fluentd, game saves, RPC) from hex or Base64 as JSON, with binary, ext types and timestamps shown",
      text("data", "MessagePack (hex or Base64)"))
def msgpack(data):
    s = re.sub(r"\s", "", required(data, "MessagePack"))
    try:
        buf = bytes.fromhex(s.removeprefix("0x")) if re.fullmatch(r"(0x)?([0-9a-fA-F]{2})+", s) else base64.b64decode(
            s + "=" * (-len(s) % 4), altchars=b"-_" if "-" in s or "_" in s else None, validate=True)
    except (ValueError, binascii.Error):
        raise ToolError("Not hex or Base64") from None
    val, end = _msgpack(buf, 0)
    if end == len(buf):
        return json.dumps(_cbor_json(val), indent=2, ensure_ascii=False, default=str) + f"\n\n{len(buf)} bytes, one item"
    items = [val]
    while end < len(buf) and len(items) < 1000:
        v, end = _msgpack(buf, end)
        items.append(v)
    out = json.dumps(_cbor_json(items), indent=2, ensure_ascii=False, default=str) + f"\n\n{len(buf)} bytes, a stream of {len(items)} items"
    return out + (f"\n! stopped after 1000 items, {len(buf) - end} bytes left" if end < len(buf) else "")

@tool("float", "mantissa", "Floating point bits", "encoding", "How a number is stored as a 32- and 64-bit float: sign, exponent, mantissa, hex, and the rounding error",
      line("number", "Number (1.1, -0.5, 1e-7, inf, nan) or 0x hex bits"))
def float_bits(number):
    s = required(number, "number").strip().lower()
    if s.startswith("0x"):
        h = s[2:]
        if not re.fullmatch(r"[0-9a-f]{8}|[0-9a-f]{16}", h):
            raise ToolError("Hex bits must be 8 digits (float32) or 16 digits (float64)")
        v = struct.unpack(">f" if len(h) == 8 else ">d", bytes.fromhex(h))[0]
    else:
        try:
            v = float(s)
        except ValueError:
            raise ToolError("Not a number") from None
    from decimal import Decimal, InvalidOperation
    try:
        target = Decimal(s) if not s.startswith("0x") and v == v and abs(v) != float("inf") else None
    except InvalidOperation:
        target = None
    rows = []
    for name, fmt, ebits, mbits in (("float32", ">f", 8, 23), ("float64", ">d", 11, 52)):
        try:
            raw = struct.pack(fmt, v)
        except OverflowError:
            rows.append((name, "too large: overflows to inf", "", "", ""))
            continue
        n = int.from_bytes(raw, "big")
        bits = bin(n)[2:].zfill(ebits + mbits + 1)
        exp = int(bits[1:1 + ebits], 2)
        stored = struct.unpack(fmt, raw)[0]
        diff = Decimal(stored) - target if target is not None and stored == stored and abs(stored) != float("inf") else 0
        err = "exact" if diff == 0 else f"{float(diff):+.3g}"
        e = "special (inf/nan)" if exp == 2 ** ebits - 1 else "subnormal" if exp == 0 and n & ((1 << mbits) - 1) else f"2^{exp - (2 ** (ebits - 1) - 1)}"
        rows.append((name, f"{bits[0]} {bits[1:1 + ebits]} {bits[1 + ebits:]}", raw.hex(), e, f"{stored!r} ({err})"))
    return table(rows, ("type", "sign exponent mantissa", "hex", "scale", "stored value"))

@tool("uuencode", "relic", "uuencode", "encoding", "The old Unix-to-Unix encoding of mail and Usenet attachments, with its begin/end lines",
      text("data", "Text, or a uuencoded block"), choice("mode", "Mode", "encode", "decode"), line("name", "File name in the begin line", "file.txt"))
def uuencode(data, mode, name):
    if mode == "encode":
        raw = required(data, "text").encode()
        body = "".join(binascii.b2a_uu(raw[i:i + 45], backtick=True).decode() for i in range(0, len(raw), 45))
        return f"begin 644 {name.strip() or 'file.txt'}\n{body}`\nend"
    lines = required(data, "uuencoded block").splitlines()
    start = next((i for i, ln in enumerate(lines) if ln.startswith("begin ")), -1)
    out, header = bytearray(), lines[start] if start >= 0 else ""
    for ln in lines[start + 1:]:
        if ln.strip() == "end":
            break
        if not ln or ln[0] in "` ":
            continue
        try:
            out += binascii.a2b_uu(ln)
        except binascii.Error as e:
            raise ToolError(f"Broken line: {ln[:40]} ({e})") from None
    if not out:
        raise ToolError("No uuencoded data")
    try:
        body = out.decode()
    except UnicodeDecodeError:
        body = out.hex(" ")
    return (f"{header}\n\n" if header else "") + body

B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

@tool("base45", "quill", "Base45", "encoding", "RFC 9285 Base45, the encoding inside EU health certificate and other QR payloads",
      text("data", "Text"), choice("mode", "Mode", "encode", "decode"))
def base45(data, mode):
    if mode == "encode":
        raw, out = required(data, "text").encode(), []
        for i in range(0, len(raw), 2):
            n = int.from_bytes(raw[i:i + 2])
            digits = 3 if i + 1 < len(raw) else 2
            out += [B45[n // 45 ** k % 45] for k in range(digits)]
        return "".join(out)
    src = required(data, "Base45").strip().removeprefix("HC1:")
    try:
        vals = [B45.index(c) for c in src]
    except ValueError:
        raise ToolError("Not Base45: only 0-9, A-Z, space and $%*+-./: are allowed") from None
    if len(vals) % 3 == 1:
        raise ToolError("Not Base45: wrong length")
    out = bytearray()
    for i in range(0, len(vals), 3):
        chunk = vals[i:i + 3]
        n = sum(c * 45 ** k for k, c in enumerate(chunk))
        if n >= (65536 if len(chunk) == 3 else 256):
            raise ToolError("Not Base45: value out of range")
        out += n.to_bytes(2 if len(chunk) == 3 else 1)
    try:
        return out.decode()
    except UnicodeDecodeError:
        return f"{len(out)} bytes, not text" + (" (zlib, an EU health certificate starts like this)" if out[:1] == b"\x78" else "") + "\n\n" + out.hex(" ")

def _bdecode(b, i=0):
    c = b[i:i + 1]
    if c == b"i":
        end = b.index(b"e", i)
        return int(b[i + 1:end]), end + 1
    if c in (b"l", b"d"):
        i += 1
        items = []
        while b[i:i + 1] != b"e":
            if i >= len(b):
                raise ValueError("unterminated list")
            v, i = _bdecode(b, i)
            items.append(v)
        if c == b"l":
            return items, i + 1
        if len(items) % 2:
            raise ValueError("dictionary with an odd number of items")
        return {(k.decode(errors="replace") if isinstance(k, bytes) else str(k)): v for k, v in zip(items[::2], items[1::2])}, i + 1
    if c.isdigit():
        colon = b.index(b":", i)
        n = int(b[i:colon])
        if colon + 1 + n > len(b):
            raise ValueError("string runs past the end")
        return b[colon + 1:colon + 1 + n], colon + 1 + n
    raise ValueError(f"unexpected byte {c!r} at {i}")

def _bshow(v):
    if isinstance(v, bytes):
        try:
            s = v.decode()
            return s if s.isprintable() else f"<{len(v)} bytes: {v[:16].hex()}…>"
        except UnicodeDecodeError:
            return f"<{len(v)} bytes: {v[:16].hex()}{'…' if len(v) > 16 else ''}>"
    if isinstance(v, list):
        return [_bshow(x) for x in v]
    if isinstance(v, dict):
        return {k: _bshow(x) for k, x in v.items()}
    return v

@tool("bencode", "seedbed", "Bencode", "encoding", "BitTorrent's bencoding (also in DHT and tracker replies) decoded into readable JSON, binary strings shown by length",
      text("data", "Bencoded text or hex"), choice("input", "Input is", "text", "hex"))
def bencode(data, input):
    src = required(data, "bencoded data").strip()
    try:
        raw = bytes.fromhex(re.sub(r"\s", "", src)) if input == "hex" else src.encode()
        val, end = _bdecode(raw)
    except ValueError as e:
        raise ToolError(f"Not valid bencode: {e}") from None
    note = f"\n\n{len(raw) - end} bytes after the end were ignored" if end < len(raw) else ""
    return json.dumps(_bshow(val), indent=2, ensure_ascii=False) + note

BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH_CONST = {"bech32": 1, "bech32m": 0x2BC830A3}

def _polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            chk ^= g if (top >> i) & 1 else 0
    return chk

def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]

def _regroup(data: list[int], frm: int, to: int, pad: bool) -> list[int] | None:
    acc = bits = 0
    out = []
    for v in data:
        acc = (acc << frm) | v
        bits += frm
        while bits >= to:
            bits -= to
            out.append((acc >> bits) & ((1 << to) - 1))
    if pad and bits:
        out.append((acc << (to - bits)) & ((1 << to) - 1))
    elif not pad and (bits >= frm or (acc << (to - bits)) & ((1 << to) - 1)):
        return None
    return out

@tool("bech32", "helix", "Bech32", "encoding", "Decodes and encodes Bech32 and Bech32m strings: Bitcoin SegWit and Taproot addresses, Nostr npub/note keys, Cosmos and Lightning prefixes",
      text("data", "Bech32 string, or hex to encode"), choice("mode", "Mode", "decode", "encode bech32", "encode bech32m"), line("hrp", "Prefix to encode with (e.g. npub, bc)"))
def bech32(data, mode, hrp):
    s = required(data, "input").strip()
    if mode != "decode":
        prefix = required(hrp, "prefix").strip().lower()
        try:
            raw = bytes.fromhex(re.sub(r"\s+", "", s))
        except ValueError:
            raise ToolError("Encoding needs hex input") from None
        five = _regroup(list(raw), 8, 5, True) or []
        variant = mode.split()[1]
        poly = _polymod(_hrp_expand(prefix) + five + [0] * 6) ^ BECH_CONST[variant]
        return prefix + "1" + "".join(BECH32[d] for d in five + [(poly >> 5 * (5 - i)) & 31 for i in range(6)])
    if s.lower() != s and s.upper() != s:
        raise ToolError("Mixed upper and lower case: not valid Bech32")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s) or any(c not in BECH32 for c in s[pos + 1:]):
        raise ToolError("Not a Bech32 string (prefix, the separator '1', then at least 6 checksum characters)")
    prefix, values = s[:pos], [BECH32.index(c) for c in s[pos + 1:]]
    variant = next((n for n, c in BECH_CONST.items() if _polymod(_hrp_expand(prefix) + values) == c), None)
    if variant is None:
        raise ToolError("Checksum is wrong: a character was mistyped")
    payload = values[:-6]
    rows = [("prefix", prefix), ("variant", variant), ("length", f"{len(s)} characters")]
    if prefix in ("bc", "tb", "bcrt") and payload:
        prog = _regroup(payload[1:], 5, 8, False)
        kind = {(0, 20): "P2WPKH (SegWit v0 key hash)", (0, 32): "P2WSH (SegWit v0 script hash)", (1, 32): "P2TR (Taproot)"}
        if prog is None:
            raise ToolError("Bad padding in the witness program")
        rows += [("network", {"bc": "Bitcoin mainnet", "tb": "Bitcoin testnet/signet", "bcrt": "Bitcoin regtest"}[prefix]),
                 ("witness version", payload[0]), ("type", kind.get((payload[0], len(prog)), "unknown witness program")),
                 ("program", bytes(prog).hex())]
        if (payload[0] == 0) != (variant == "bech32"):
            rows.append(("!", "wrong variant for this witness version: wallets will reject it"))
        return table(rows)
    raw = _regroup(payload, 5, 8, False)
    if raw is None:
        raise ToolError("Bad padding in the data part")
    meaning = {"npub": "Nostr public key", "nsec": "Nostr SECRET key: never share it", "note": "Nostr event id",
               "nprofile": "Nostr profile (TLV)", "nevent": "Nostr event (TLV)", "lnbc": "Lightning invoice (mainnet)"}
    rows += [("meaning", meaning.get(prefix, "unknown prefix")), ("bytes", len(raw)), ("hex", bytes(raw).hex())]
    return table(rows)

def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        if not n:
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)

def _sleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        if (n == 0 and not b & 0x40) or (n == -1 and b & 0x40):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)

@tool("leb128", "spool", "LEB128 varints", "encoding", "Encodes and decodes LEB128 and protobuf varints: unsigned, signed (WebAssembly, DWARF) and zigzag",
      text("data", "Hex bytes or numbers"), choice("mode", "Direction", "decode hex", "encode numbers"))
def leb128(data, mode):
    s = required(data, "input")
    if mode == "encode numbers":
        rows = []
        for tok in s.replace(",", " ").split():
            try:
                n = int(tok, 0)
            except ValueError:
                raise ToolError(f"Not a whole number: {tok}") from None
            if not -(1 << 63) <= n < 1 << 64:
                raise ToolError(f"{tok}: outside the 64-bit range")
            zig = n << 1 if n >= 0 else (-n << 1) - 1
            rows.append((tok, _uleb(n).hex(" ") if n >= 0 else "—", _sleb(n).hex(" ") if n < 1 << 63 else "—", _uleb(zig).hex(" ") if n < 1 << 63 else "—"))
        return table(rows, header=("number", "unsigned", "signed", "zigzag"))
    try:
        buf = bytes.fromhex(re.sub(r"\s|,", "", s.replace("0x", "")))
    except ValueError:
        raise ToolError("Give the bytes as hex, e.g. e5 8e 26") from None
    rows, i = [], 0
    while i < len(buf):
        start, n, shift = i, 0, 0
        while True:
            if i >= len(buf):
                raise ToolError(f"Truncated: the value starting at byte {start} never ends (its last byte has the high bit set)")
            if shift > 63:
                raise ToolError(f"The value starting at byte {start} is longer than 10 bytes")
            b = buf[i]
            n |= (b & 0x7F) << shift
            i, shift = i + 1, shift + 7
            if not b & 0x80:
                break
        rows.append((buf[start:i].hex(" "), n, n - (1 << shift) if b & 0x40 else n, (n >> 1) ^ -(n & 1)))
    return f"{len(rows)} value{'s' * (len(rows) != 1)}\n\n" + table(rows, header=("bytes", "unsigned", "signed", "zigzag"))


@tool("rot", "pivot", "ROT / Caesar", "encoding",
      "Rotate letters by every amount at once (all 25 Caesar shifts), plus ROT13 and ROT47 — for quick puzzle and CTF solving",
      text("data", "Text"), line("shift", "Only this shift (0-25, optional)"))
def rot(data, shift):
    s = required(data, "text")
    def caesar(t, n):
        return "".join(chr((ord(c) - b + n) % 26 + b) if (b := 65 if c.isupper() else 97 if c.islower() else 0) else c for c in t)
    if shift.strip():
        try:
            n = int(shift) % 26
        except ValueError:
            raise ToolError("Shift must be a whole number") from None
        return f"ROT{n}: {caesar(s, n)}"
    rot47 = "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in s)
    rows = [(f"ROT{n:>2}", caesar(s, n)[:80]) for n in range(1, 26)]
    return (f"ROT13: {caesar(s, 13)}\nROT47: {rot47}\n\n" + table(rows, ("shift", "result")))


@tool("entropy-string", "chaos", "String entropy", "encoding",
      "Shannon entropy of a string and what it suggests: plain text, Base64/hex encoding, or random/encrypted data",
      text("data", "String"))
def entropy_string(data):
    s = required(data, "string").strip()
    if not s:
        raise ToolError("Empty string")
    from collections import Counter
    counts = Counter(s)
    n = len(s)
    ent = -sum(c / n * math.log2(c / n) for c in counts.values())
    maxbits = math.log2(len(counts)) if len(counts) > 1 else 0
    verdict = ("looks like random or encrypted data (very high entropy)" if ent > 4.5 else
               "looks Base64/hex encoded or compressed" if ent > 3.5 else
               "looks like ordinary text or a word" if ent > 1 else "very repetitive")
    rows = [("length", n), ("distinct characters", len(counts)), ("Shannon entropy", f"{ent:.2f} bits/char"),
            ("of a possible", f"{maxbits:.2f} bits/char"), ("total", f"{ent * n:.0f} bits")]
    return table(rows) + "\n\n" + verdict


@tool("base-detect", "diviner", "Detect encoding", "encoding",
      "Work out which encoding a blob is — Base64, Base64url, Base32, Base58, Base85, hex or URL — and show what it decodes to",
      text("data", "Encoded blob"))
def base_detect(data):
    s = re.sub(r"\s", "", required(data, "blob"))
    out = []

    def preview(b: bytes) -> str:
        txt = b.decode("utf-8", errors="replace")
        printable = sum(c.isprintable() or c in "\n\t" for c in txt) / max(len(txt), 1)
        shown = txt if printable > 0.8 else b[:32].hex(" ")
        return f"{shown[:80]} ({len(b)} bytes)"
    tries = [
        ("hex", lambda: bytes.fromhex(s) if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", s) else None),
        ("Base64", lambda: base64.b64decode(s + "=" * (-len(s) % 4), validate=True) if re.fullmatch(r"[A-Za-z0-9+/]+=*", s) else None),
        ("Base64url", lambda: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)) if re.fullmatch(r"[A-Za-z0-9_-]+=*", s) and ("-" in s or "_" in s) else None),
        ("Base32", lambda: base64.b32decode(s + "=" * (-len(s) % 8), casefold=True) if re.fullmatch(r"[A-Za-z2-7]+=*", s) else None),
        ("Base85", lambda: base64.b85decode(s) if re.fullmatch(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+", s) else None),
        ("URL-encoded", lambda: urllib.parse.unquote_to_bytes(s) if "%" in s else None),
    ]
    for name, fn in tries:
        try:
            b = fn()
        except (binascii.Error, ValueError):
            b = None
        if b:
            out.append((name, preview(b)))
    if re.fullmatch(r"[A-HJ-NP-Za-km-z1-9]+", s) and 20 <= len(s) <= 90:
        out.append(("Base58 (likely)", "a Bitcoin/IPFS-style string — decode with the base58 tool"))
    if not out:
        return "Could not match a common encoding. It may be raw text or a custom format."
    return table(out, ("encoding", "decodes to"))


@tool("timestamp-decode", "sundial", "Decode a timestamp", "encoding",
      "Read a mystery number as a date in every common clock: Unix seconds/millis/micros/nanos, Windows FILETIME, and Apple/Cocoa time",
      line("value", "The number", "1700000000"))
def timestamp_decode(value):
    import datetime as dt
    s = required(value, "number").strip()
    try:
        n = int(float(s))
    except ValueError:
        raise ToolError("Give a number") from None

    def show(epoch, divisor, base):
        try:
            d = dt.datetime(1970, 1, 1, tzinfo=dt.UTC) + dt.timedelta(seconds=base + epoch / divisor)
            return d.strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OverflowError, ValueError):
            return "out of range"
    rows = [("Unix seconds", show(n, 1, 0)), ("Unix milliseconds", show(n, 1000, 0)),
            ("Unix microseconds", show(n, 1_000_000, 0)), ("Unix nanoseconds", show(n, 1_000_000_000, 0)),
            ("Windows FILETIME (100ns since 1601)", show(n, 1e7, -11644473600)),
            ("Apple/Cocoa (since 2001)", show(n, 1, 978307200))]
    plausible = [name for name, v in rows if v != "out of range" and "2000" <= v[:4] <= "2035"]
    note = "Most likely: " + ", ".join(plausible) if plausible else "None land in a recent year — maybe it is not a timestamp."
    return table(rows) + "\n\n" + note


@tool("uuid-decode", "chronomancer", "Decode a UUID", "encoding",
      "Read a UUID: its version and variant, and for time-based v1 and v7 the timestamp hidden inside",
      line("value", "UUID"))
def uuid_decode(value):
    import datetime as dt
    import uuid as uuidlib
    s = required(value, "UUID").strip().strip("{}")
    try:
        u = uuidlib.UUID(s)
    except ValueError:
        raise ToolError("Not a valid UUID") from None
    rows = [("version", u.version), ("variant", u.variant), ("hex", u.hex)]
    if u.version == 1:
        ts = (u.time - 0x01b21dd213814000) / 1e7
        rows.append(("timestamp", dt.datetime.fromtimestamp(ts, dt.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")))
        rows.append(("node (MAC)", ":".join(f"{u.node >> s & 0xff:02x}" for s in (40, 32, 24, 16, 8, 0))))
    elif u.version == 7:
        ms = u.int >> 80
        rows.append(("timestamp", dt.datetime.fromtimestamp(ms / 1000, dt.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")))
    elif u.version == 4:
        rows.append(("note", "random: no information encoded"))
    return table(rows)


MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "PNG image"), (b"\xff\xd8\xff", "JPEG image"), (b"GIF87a", "GIF image"),
    (b"GIF89a", "GIF image"), (b"%PDF-", "PDF document"), (b"PK\x03\x04", "ZIP / Office / JAR / APK"),
    (b"Rar!\x1a\x07", "RAR archive"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip"), (b"\x7fELF", "ELF executable (Linux)"), (b"MZ", "PE executable (Windows)"),
    (b"\xca\xfe\xba\xbe", "Java class / Mach-O fat"), (b"\xfe\xed\xfa", "Mach-O (macOS)"),
    (b"OggS", "Ogg media"), (b"ID3", "MP3 (ID3)"), (b"RIFF", "RIFF (WAV/AVI)"), (b"\x00\x00\x01\x00", "ICO icon"),
    (b"SQLite format 3\x00", "SQLite database"), (b"-----BEGIN", "PEM text block"), (b"\xed\xab\xee\xdb", "RPM package"),
    (b"\xd0\xcf\x11\xe0", "old Office (doc/xls/ppt)"), (b"\x25\x21PS", "PostScript"), (b"\x42\x4d", "BMP image"),
    (b"\x49\x49\x2a\x00", "TIFF image"), (b"\x4d\x4d\x00\x2a", "TIFF image"), (b"wOF2", "WOFF2 font"),
    (b"\x1a\x45\xdf\xa3", "Matroska/WebM"), (b"ftyp", "MP4/MOV (at offset 4)"),
]


@tool("magic-bytes", "talisman", "Identify by magic bytes", "encoding",
      "Name a file type from the first bytes of its header, pasted as hex or Base64 — handy when an extension is wrong or missing",
      text("data", "File header as hex or Base64"))
def magic_bytes(data):
    s = re.sub(r"\s", "", required(data, "header"))
    try:
        if re.fullmatch(r"(?:0x)?(?:[0-9a-fA-F]{2})+", s):
            b = bytes.fromhex(s.removeprefix("0x"))
        else:
            b = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise ToolError("Give the header as hex (89 50 4e 47) or Base64") from None
    if not b:
        raise ToolError("No bytes given")
    hits = [name for sig, name in MAGIC if b.startswith(sig) or (sig == b"ftyp" and b[4:8] == b"ftyp")]
    head = b[:16].hex(" ")
    if not hits:
        return f"First bytes: {head}\n\nNo known signature matched. It may be plain text or a format without magic bytes."
    return f"First bytes: {head}\n\n" + "\n".join(f"→ {h}" for h in dict.fromkeys(hits))


@tool("pem-info", "husk", "PEM blocks", "encoding",
      "List the PEM blocks in pasted text (certificates, keys, CSRs): the type of each and how many bytes it holds, without needing openssl",
      text("data", "PEM text"))
def pem_info(data):
    t = required(data, "PEM text")
    blocks = re.findall(r"-----BEGIN ([^-]+)-----\s*(.*?)\s*-----END \1-----", t, re.S)
    if not blocks:
        raise ToolError("No -----BEGIN ...----- blocks found")
    rows = []
    for label, body in blocks:
        try:
            raw = base64.b64decode(re.sub(r"\s", "", body), validate=True)
            n = f"{len(raw)} bytes"
        except binascii.Error:
            n = "unreadable Base64"
        warn = " ⚠ private key" if "PRIVATE KEY" in label.upper() else ""
        rows.append((label.strip(), n, warn.strip()))
    return table(rows, ("type", "size", "note"))


@tool("charset-convert", "transcode", "Character encoding", "encoding",
      "Show a string's bytes in UTF-8, UTF-16 and Latin-1, and try to repair mojibake (text wrongly decoded as Latin-1)",
      text("data", "Text"))
def charset_convert(data):
    s = required(data, "text")
    rows = []
    for name, enc in (("UTF-8", "utf-8"), ("UTF-16-LE", "utf-16-le"), ("Latin-1", "latin-1"), ("CP1252", "cp1252")):
        try:
            rows.append((name, s.encode(enc).hex(" ")[:70]))
        except UnicodeEncodeError:
            rows.append((name, "cannot be represented in this encoding"))
    out = table(rows, ("encoding", "bytes"))
    try:
        fixed = s.encode("latin-1").decode("utf-8")
        if fixed != s and any(c in s for c in "ÃÂâ€™Ã©Ã¶"):
            out += f"\n\nLooks like mojibake. Repaired (Latin-1 → UTF-8): {fixed}"
    except (UnicodeEncodeError, UnicodeDecodeError):
        pass
    return out


@tool("rail-fence", "zigzag", "Rail fence cipher", "encoding",
      "The rail fence (zig-zag) transposition cipher used in puzzles and CTFs: encode or decode with a chosen number of rails",
      text("data", "Text"), line("rails", "Number of rails", "3"), choice("mode", "Mode", "encode", "decode"))
def rail_fence(data, rails, mode):
    s = required(data, "text")
    try:
        r = int(required(rails, "rails"))
    except ValueError:
        raise ToolError("Rails must be a whole number") from None
    if not 2 <= r <= 100 or r > len(s):
        raise ToolError("Rails must be between 2 and the length of the text")
    pattern = list(range(r)) + list(range(r - 2, 0, -1))
    idx = [pattern[i % len(pattern)] for i in range(len(s))]
    if mode == "encode":
        return "".join(s[i] for rail in range(r) for i in range(len(s)) if idx[i] == rail)
    order = sorted(range(len(s)), key=lambda i: idx[i])
    out = [""] * len(s)
    for pos, ch in zip(order, s):
        out[pos] = ch
    return "".join(out)


@tool("percent-variants", "overencode", "URL-encoding variants", "encoding",
      "Several percent-encodings of a string — full, double and mixed-case — the forms used to slip payloads past web filters and WAFs during authorized testing",
      text("data", "String, e.g. ../../etc/passwd"))
def percent_variants(data):
    import urllib.parse
    s = required(data, "string")
    full = "".join(f"%{b:02X}" for b in s.encode())
    minimal = urllib.parse.quote(s, safe="")
    double = "".join(f"%25{b:02X}" for b in s.encode())
    mixedcase = "".join(f"%{b:02x}" if i % 2 else f"%{b:02X}" for i, b in enumerate(s.encode()))
    rows = [("minimal (standard)", minimal), ("full (every byte)", full), ("double-encoded", double), ("mixed-case hex", mixedcase)]
    return table(rows) + "\n\nFor testing filters on systems you are authorized to assess."


ESCAPE_RX = [
    (re.compile(r"\\x([0-9a-fA-F]{2})"), lambda m: chr(int(m[1], 16))),
    (re.compile(r"\\u\{([0-9a-fA-F]+)\}"), lambda m: chr(int(m[1], 16))),
    (re.compile(r"\\u([0-9a-fA-F]{4})"), lambda m: chr(int(m[1], 16))),
    (re.compile(r"%u([0-9a-fA-F]{4})"), lambda m: chr(int(m[1], 16))),
    (re.compile(r"%([0-9a-fA-F]{2})"), lambda m: chr(int(m[1], 16))),
    (re.compile(r"&#x([0-9a-fA-F]+);"), lambda m: chr(int(m[1], 16))),
    (re.compile(r"&#(\d+);"), lambda m: chr(int(m[1]))),
    (re.compile(r"\\0?([0-7]{1,3})"), lambda m: chr(int(m[1], 8))),
]


@tool("unescape", "menagerie", "Decode escape sequences", "encoding",
      "Decode the mixed numeric escapes used to hide payloads — backslash-xHH, backslash-uHHHH, %HH, %uHHHH, HTML entities and octal — back into plain text, all at once",
      text("data", "Obfuscated string"))
def unescape(data):
    s = required(data, "string")
    before = s
    for rx, fn in ESCAPE_RX:
        s = rx.sub(fn, s)
    if s == before:
        return "No recognised escape sequences found."
    return s


@tool("rsa-tool", "modulus", "RSA helper (small keys)", "encoding",
      "Work with small RSA keys the way CTF challenges give them — factor the modulus n, derive the private exponent d, and decrypt a ciphertext if you paste one",
      line("n", "Modulus n"), line("e", "Public exponent e", "65537"), line("c", "Ciphertext c (optional)", ""))
def rsa_tool(n, e, c):
    try:
        nv = int(required(n, "n"))
        ev = int(required(e, "e"))
    except ValueError:
        raise ToolError("n and e must be whole numbers") from None
    if nv < 4:
        raise ToolError("n is too small to be a modulus")
    p = None
    i = 2
    limit = min(nv, 1 << 24)
    while i * i <= nv and i <= limit:
        if nv % i == 0:
            p = i
            break
        i += 1 if i == 2 else 2
    if not p:
        raise ToolError("Could not factor n by trial division (it is a real-size key — use a dedicated tool)")
    q = nv // p
    phi = (p - 1) * (q - 1)
    try:
        d = pow(ev, -1, phi)
    except ValueError:
        raise ToolError(f"e={ev} is not invertible mod phi; wrong e for this n") from None
    rows = [("p", str(p)), ("q", str(q)), ("phi(n)", str(phi)), ("private exponent d", str(d))]
    if c.strip():
        try:
            cv = int(c)
        except ValueError:
            raise ToolError("Ciphertext c must be a whole number") from None
        m = pow(cv, d, nv)
        rows.append(("decrypted m", str(m)))
        try:
            bs = m.to_bytes((m.bit_length() + 7) // 8, "big")
            txt = bs.decode()
            if txt and all(c in "\n\t" or c.isprintable() for c in txt):
                rows.append(("m as text", txt))
        except (ValueError, UnicodeDecodeError):
            pass
    return table(rows)


@tool("crc", "checkmark", "CRC checksums", "encoding",
      "Compute CRC-32 and CRC-16/CCITT checksums of text or hex — the error-check values used in file formats and protocols",
      text("data", "Data"), choice("data_format", "Data is", "text", "hex"))
def crc(data, data_format):
    import zlib
    s = required(data, "data")
    if data_format == "hex":
        b = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", s))
    else:
        b = s.encode()
    crc32 = zlib.crc32(b) & 0xFFFFFFFF
    reg = 0xFFFF
    for byte in b:
        reg ^= byte << 8
        for _ in range(8):
            reg = ((reg << 1) ^ 0x1021) & 0xFFFF if reg & 0x8000 else (reg << 1) & 0xFFFF
    rows = [("CRC-32", f"{crc32:08x}"), ("CRC-32 (decimal)", str(crc32)), ("CRC-16/CCITT-FALSE", f"{reg:04x}")]
    return table(rows)


@tool("pbkdf2", "millstone", "PBKDF2 key derivation", "encoding",
      "Stretch a password into a key with PBKDF2-HMAC — the slow hash behind many login systems. Shows the derived key as hex",
      text("password", "Password"), line("salt", "Salt"), line("iterations", "Iterations", "100000"),
      choice("hash", "Hash", "sha256", "sha1", "sha512"), line("dklen", "Key length in bytes", "32"))
def pbkdf2(password, salt, iterations, hash, dklen):
    try:
        it = int(iterations)
        dk = int(dklen)
    except ValueError:
        raise ToolError("Iterations and key length must be whole numbers") from None
    if not 1 <= it <= 10_000_000:
        raise ToolError("Iterations out of range (1 to 10 million)")
    if not 1 <= dk <= 1024:
        raise ToolError("Key length must be 1 to 1024 bytes")
    key = hashlib.pbkdf2_hmac(hash, required(password, "password").encode(), required(salt, "salt").encode(), it, dk)
    return f"derived key ({dk} bytes, {hash}, {it} iterations):\n\n{key.hex()}"


@tool("caesar-brute", "ransacker", "Caesar brute force", "encoding",
      "Show all 26 shifts of a Caesar-ciphered text at once, so you can eyeball the one that reads as English — the fastest way to crack it",
      text("data", "Ciphertext"))
def caesar_brute(data):
    s = required(data, "text")
    rows = []
    for shift in range(26):
        out = "".join(
            chr((ord(c) - (65 if c.isupper() else 97) + shift) % 26 + (65 if c.isupper() else 97)) if c.isalpha() else c
            for c in s)
        rows.append((str(shift), out[:60]))
    return table(rows, ("shift", "plaintext"))


@tool("rc4", "stream", "RC4 cipher", "encoding",
      "Encrypt or decrypt with RC4 — a broken stream cipher still seen in old protocols and CTF challenges. Data and output are hex; decryption is the same operation",
      text("data", "Data (text to encrypt, hex to decrypt)"), line("rc4key", "Key"),
      choice("mode", "Mode", "encrypt", "decrypt"))
def rc4(data, rc4key, mode):
    key = required(rc4key, "key").encode()
    if not key:
        raise ToolError("The key cannot be empty")
    if mode == "decrypt":
        src = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", required(data, "data")))
    else:
        src = required(data, "data").encode()
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) % 256
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for byte in src:
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) % 256])
    if mode == "decrypt":
        try:
            return out.decode()
        except UnicodeDecodeError:
            return f"(binary)\nhex: {out.hex()}"
    return out.hex()


@tool("hash-all", "quintet", "All the hashes", "encoding",
      "Compute MD5, SHA-1, SHA-256, SHA-512 and CRC-32 of text or hex in one go — handy for identifying or matching a value",
      text("data", "Data"), choice("data_format", "Data is", "text", "hex"))
def hash_all(data, data_format):
    import zlib
    s = required(data, "data")
    b = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", s)) if data_format == "hex" else s.encode()
    rows = [("MD5", hashlib.md5(b).hexdigest()), ("SHA-1", hashlib.sha1(b).hexdigest()),
            ("SHA-256", hashlib.sha256(b).hexdigest()), ("SHA-512", hashlib.sha512(b).hexdigest()),
            ("CRC-32", f"{zlib.crc32(b) & 0xFFFFFFFF:08x}")]
    return table(rows)


_MORSE = {"a": ".-", "b": "-...", "c": "-.-.", "d": "-..", "e": ".", "f": "..-.", "g": "--.",
          "h": "....", "i": "..", "j": ".---", "k": "-.-", "l": ".-..", "m": "--", "n": "-.",
          "o": "---", "p": ".--.", "q": "--.-", "r": ".-.", "s": "...", "t": "-", "u": "..-",
          "v": "...-", "w": ".--", "x": "-..-", "y": "-.--", "z": "--..", "0": "-----",
          "1": ".----", "2": "..---", "3": "...--", "4": "....-", "5": ".....", "6": "-....",
          "7": "--...", "8": "---..", "9": "----.", ".": ".-.-.-", ",": "--..--", "?": "..--..",
          "/": "-..-.", "-": "-....-", "(": "-.--.", ")": "-.--.-"}
_MORSE_REV = {v: k for k, v in _MORSE.items()}


@tool("morse", "dash", "Morse code", "encoding",
      "Translate text to and from Morse code — words split by '/', letters by spaces",
      text("data", "Text or Morse"), choice("mode", "Mode", "encode", "decode"))
def morse(data, mode):
    s = required(data, "input")
    if mode == "encode":
        out = []
        for word in s.lower().split():
            codes = [_MORSE[c] for c in word if c in _MORSE]
            if codes:
                out.append(" ".join(codes))
        if not out:
            raise ToolError("Nothing encodable in Morse")
        return " / ".join(out)
    words = []
    for word in s.strip().split("/"):
        letters = [_MORSE_REV[c] for c in word.split() if c in _MORSE_REV]
        words.append("".join(letters))
    return " ".join(w for w in words if w)


@tool("base36", "soroban", "Base36", "encoding",
      "Convert a whole number to and from base-36 (digits and letters)",
      line("value", "Number or base36"), choice("mode", "Mode", "encode", "decode"))
def base36(value, mode):
    s = required(value, "value").strip()
    if mode == "encode":
        try:
            n = int(s)
        except ValueError:
            raise ToolError("Encode needs a whole number") from None
        if n < 0:
            raise ToolError("Number must be ≥ 0")
        if n == 0:
            return "0"
        digits = "0123456789abcdefghijklmnopqrstuvwxyz"
        out = ""
        while n:
            n, r = divmod(n, 36)
            out = digits[r] + out
        return out
    try:
        return str(int(s, 36))
    except ValueError:
        raise ToolError("Not a base-36 string") from None


@tool("base62", "condense", "Base62", "encoding",
      "Convert a whole number to and from base-62 (0-9 A-Z a-z) — short ids and URL shorteners",
      line("value", "Number or base62"), choice("mode", "Mode", "encode", "decode"))
def base62(value, mode):
    alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    s = required(value, "value").strip()
    if mode == "encode":
        try:
            n = int(s)
        except ValueError:
            raise ToolError("Encode needs a whole number") from None
        if n < 0:
            raise ToolError("Number must be ≥ 0")
        if n == 0:
            return "0"
        out = ""
        while n:
            n, r = divmod(n, 62)
            out = alpha[r] + out
        return out
    n = 0
    for c in s:
        if c not in alpha:
            raise ToolError(f"Not a base-62 character: {c}")
        n = n * 62 + alpha.index(c)
    return str(n)


@tool("gray-code", "reflect", "Gray code", "encoding",
      "Convert a whole number to and from reflected binary (Gray code)",
      line("value", "Number", "5"), choice("mode", "Mode", "to-gray", "from-gray"))
def gray_code(value, mode):
    try:
        n = int(required(value, "value"))
    except ValueError:
        raise ToolError("Value must be a whole number") from None
    if n < 0:
        raise ToolError("Value must be ≥ 0")
    if mode == "to-gray":
        g = n ^ (n >> 1)
        return f"{g} (binary {g:b})"
    num = n
    mask = n >> 1
    while mask:
        num ^= mask
        mask >>= 1
    return f"{num} (binary {num:b})"


@tool("zigzag-varint", "serpent", "Zig-zag encode", "encoding",
      "Protobuf zig-zag encode a signed 64-bit integer to an unsigned one, or decode it back",
      line("value", "Number", "-5"), choice("mode", "Mode", "encode", "decode"))
def zigzag_varint(value, mode):
    try:
        n = int(required(value, "value"))
    except ValueError:
        raise ToolError("Value must be a whole number") from None
    if mode == "encode":
        if not -(2**63) <= n < 2**63:
            raise ToolError("Value out of signed 64-bit range")
        return str((n << 1) ^ (n >> 63))
    if n < 0:
        raise ToolError("Encoded value must be ≥ 0")
    return str((n >> 1) ^ -(n & 1))


@tool("a1z26", "tablet", "A1Z26 cipher", "encoding",
      "Replace letters with their position in the alphabet (a=1 … z=26), or turn the numbers back",
      text("data", "Text or numbers"), choice("mode", "Mode", "encode", "decode"))
def a1z26(data, mode):
    s = required(data, "input")
    if mode == "encode":
        out = []
        for word in s.lower().split():
            nums = [str(ord(c) - 96) for c in word if "a" <= c <= "z"]
            if nums:
                out.append("-".join(nums))
        if not out:
            raise ToolError("No letters to encode")
        return " ".join(out)
    words = []
    for word in s.split():
        letters = []
        for tok in re.split(r"[-,\s]+", word):
            if tok.isdigit() and 1 <= int(tok) <= 26:
                letters.append(chr(int(tok) + 96))
        if letters:
            words.append("".join(letters))
    if not words:
        raise ToolError("No numbers 1-26 to decode")
    return " ".join(words)


@tool("baconian", "verulam", "Baconian cipher", "encoding",
      "Francis Bacon's A/B cipher — each letter becomes five A/B symbols (i=j, u=v)",
      text("data", "Text or A/B groups"), choice("mode", "Mode", "encode", "decode"))
def baconian(data, mode):
    s = required(data, "input")
    letters = "abcdefghiklmnopqrstuwxyz"
    codemap = {}
    i = 0
    for ch in "abcdefghijklmnopqrstuvwxyz":
        key = "i" if ch == "j" else "u" if ch == "v" else ch
        codemap[ch] = format(letters.index(key), "05b").replace("0", "A").replace("1", "B")
    if mode == "encode":
        groups = [codemap[c] for c in s.lower() if c.isalpha()]
        if not groups:
            raise ToolError("No letters to encode")
        return " ".join(groups)
    rev = {}
    for idx, ch in enumerate(letters):
        rev[format(idx, "05b").replace("0", "A").replace("1", "B")] = ch
    bits = re.sub(r"[^ABab]", "", s).upper()
    if len(bits) % 5:
        raise ToolError("A/B groups must be a multiple of 5")
    out = "".join(rev.get(bits[i:i + 5], "?") for i in range(0, len(bits), 5))
    return out


@tool("polybius", "checkerboard", "Polybius square", "encoding",
      "Encode letters as row/column digit pairs on a 5×5 Polybius square (i=j)",
      text("data", "Text or digit pairs"), choice("mode", "Mode", "encode", "decode"))
def polybius(data, mode):
    sq = "abcdefghiklmnopqrstuvwxyz"
    s = required(data, "input")
    if mode == "encode":
        out = []
        for c in s.lower():
            ch = "i" if c == "j" else c
            if ch in sq:
                i = sq.index(ch)
                out.append(f"{i // 5 + 1}{i % 5 + 1}")
        if not out:
            raise ToolError("No letters to encode")
        return " ".join(out)
    digits = re.sub(r"\D", "", s)
    if len(digits) % 2:
        raise ToolError("Need an even number of digits")
    out = []
    for i in range(0, len(digits), 2):
        r, c = int(digits[i]), int(digits[i + 1])
        if not (1 <= r <= 5 and 1 <= c <= 5):
            raise ToolError("Digits must be 1-5")
        out.append(sq[(r - 1) * 5 + (c - 1)])
    return "".join(out)


@tool("affine", "linear", "Affine cipher", "encoding",
      "Affine cipher E(x) = (a·x + b) mod 26 — a must be coprime with 26",
      text("data", "Text"), line("a", "a", "5"), line("b", "b", "8"), choice("mode", "Mode", "encode", "decode"))
def affine(data, a, b, mode):
    try:
        ai, bi = int(required(a, "a")), int(required(b, "b"))
    except ValueError:
        raise ToolError("a and b must be whole numbers") from None
    if math.gcd(ai, 26) != 1:
        raise ToolError("a must be coprime with 26 (1,3,5,7,9,11,15,17,19,21,23,25)")
    inv = pow(ai, -1, 26)
    out = []
    for c in required(data, "text"):
        if c.isalpha():
            base = 65 if c.isupper() else 97
            x = ord(c) - base
            y = (ai * x + bi) % 26 if mode == "encode" else (inv * (x - bi)) % 26
            out.append(chr(y + base))
        else:
            out.append(c)
    return "".join(out)


@tool("scytale", "spartan", "Scytale cipher", "encoding",
      "Spartan scytale transposition — wrap the text around a rod of N columns",
      text("data", "Text"), line("cols", "Columns", "4"), choice("mode", "Mode", "encode", "decode"))
def scytale(data, cols, mode):
    n = int(required(cols, "cols")) if required(cols, "cols").isdigit() else 0
    if n < 1:
        raise ToolError("Columns must be a positive whole number")
    s = required(data, "text").replace("\n", "")
    if mode == "encode":
        rows = math.ceil(len(s) / n)
        padded = s.ljust(rows * n, "x")
        return "".join(padded[c::n] for c in range(n))
    rows = math.ceil(len(s) / n)
    grid = [""] * len(s)
    k = 0
    for c in range(n):
        for r in range(rows):
            idx = r * n + c
            if idx < len(s) and k < len(s):
                grid[idx] = s[k]
                k += 1
    return "".join(grid).rstrip("x")


@tool("unix-time", "chronos", "Unix time convert", "encoding",
      "Convert an ISO date-time to a Unix timestamp and back (UTC)",
      line("value", "ISO date-time or epoch", "2026-12-14T00:00:00"), choice("mode", "Mode", "to-epoch", "from-epoch"))
def unix_time(value, mode):
    import datetime as dt
    s = required(value, "value").strip()
    if mode == "to-epoch":
        try:
            d = dt.datetime.fromisoformat(s)
        except ValueError:
            raise ToolError("Use ISO format, e.g. 2026-12-14T00:00:00") from None
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.UTC)
        return str(int(d.timestamp()))
    try:
        ts = int(s)
    except ValueError:
        raise ToolError("Epoch must be a whole number of seconds") from None
    return dt.datetime.fromtimestamp(ts, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@tool("damm", "wheel", "Damm check digit", "encoding",
      "Compute the Damm check digit for a number, or validate a number that already carries one",
      line("value", "Digits", "572"), choice("mode", "Mode", "generate", "validate"))
def damm(value, mode):
    t = [[0, 3, 1, 7, 5, 9, 8, 6, 4, 2], [7, 0, 9, 2, 1, 5, 4, 8, 6, 3],
         [4, 2, 0, 6, 8, 7, 1, 3, 5, 9], [1, 7, 5, 0, 9, 8, 3, 4, 2, 6],
         [6, 1, 2, 3, 0, 4, 5, 9, 7, 8], [3, 6, 7, 4, 2, 0, 9, 5, 8, 1],
         [5, 8, 6, 9, 7, 2, 0, 1, 3, 4], [8, 9, 4, 5, 3, 6, 2, 0, 1, 7],
         [9, 4, 3, 8, 6, 1, 7, 2, 0, 5], [2, 5, 8, 1, 4, 3, 6, 7, 9, 0]]
    s = required(value, "value").strip()
    if not s.isdigit():
        raise ToolError("Digits only")
    interim = 0
    for ch in s:
        interim = t[interim][int(ch)]
    if mode == "generate":
        return f"{s}{interim}  (check digit {interim})"
    return "valid" if interim == 0 else f"INVALID (interim {interim}, not 0)"


@tool("verhoeff", "dihedral", "Verhoeff check digit", "encoding",
      "Compute the Verhoeff check digit for a number, or validate one that carries it",
      line("value", "Digits", "236"), choice("mode", "Mode", "generate", "validate"))
def verhoeff(value, mode):
    d = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
         [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
         [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
         [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
         [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
    p = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
         [5, 8, 0, 9, 1, 6, 7, 2, 3, 4], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
         [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
         [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]
    inv = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]
    s = required(value, "value").strip()
    if not s.isdigit():
        raise ToolError("Digits only")

    def checksum(num):
        c = 0
        for i, ch in enumerate(reversed(num)):
            c = d[c][p[i % 8][int(ch)]]
        return c
    if mode == "generate":
        cd = inv[checksum(s + "0")]
        return f"{s}{cd}  (check digit {cd})"
    return "valid" if checksum(s) == 0 else "INVALID"


@tool("hamming74", "parity", "Hamming(7,4)", "encoding",
      "Encode 4 data bits into a 7-bit Hamming code, or decode 7 bits and correct a single-bit error",
      line("value", "Bits", "1011"), choice("mode", "Mode", "encode", "decode"))
def hamming74(value, mode):
    s = required(value, "value").strip()
    if any(c not in "01" for c in s):
        raise ToolError("Bits must be 0 and 1 only")
    if mode == "encode":
        if len(s) != 4:
            raise ToolError("Encode needs exactly 4 bits")
        d = [int(c) for c in s]
        p1 = d[0] ^ d[1] ^ d[3]
        p2 = d[0] ^ d[2] ^ d[3]
        p3 = d[1] ^ d[2] ^ d[3]
        return f"{p1}{p2}{d[0]}{p3}{d[1]}{d[2]}{d[3]}"
    if len(s) != 7:
        raise ToolError("Decode needs exactly 7 bits")
    b = [int(c) for c in s]
    s1 = b[0] ^ b[2] ^ b[4] ^ b[6]
    s2 = b[1] ^ b[2] ^ b[5] ^ b[6]
    s3 = b[3] ^ b[4] ^ b[5] ^ b[6]
    syn = s3 * 4 + s2 * 2 + s1
    note = ""
    if syn:
        b[syn - 1] ^= 1
        note = f" (corrected bit {syn})"
    return f"{b[2]}{b[4]}{b[5]}{b[6]}{note}"


@tool("manchester", "cadence", "Manchester encoding", "encoding",
      "Manchester line coding (IEEE 802.3): 0 → 01, 1 → 10 — encode a bit string or decode one",
      line("value", "Bits", "1011"), choice("mode", "Mode", "encode", "decode"))
def manchester(value, mode):
    s = required(value, "value").strip()
    if any(c not in "01" for c in s):
        raise ToolError("Bits must be 0 and 1 only")
    if mode == "encode":
        return "".join("10" if c == "1" else "01" for c in s)
    if len(s) % 2:
        raise ToolError("Encoded stream must have an even number of bits")
    out = []
    for i in range(0, len(s), 2):
        pair = s[i:i + 2]
        if pair == "10":
            out.append("1")
        elif pair == "01":
            out.append("0")
        else:
            raise ToolError(f"Invalid Manchester pair '{pair}' at bit {i}")
    return "".join(out)


@tool("utf-bytes", "surrogate", "Text as bytes", "encoding",
      "The exact bytes of text in UTF-8, UTF-16, UTF-32, Latin-1 and Windows-1250, plus each character's code point",
      line("data", "Text"))
def utf_bytes(data):
    s = required(data, "text")
    rows = []
    for enc in ("utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "latin-1", "cp1250"):
        try:
            b = s.encode(enc)
            rows.append((enc, len(b), b[:48].hex(" ") + (" …" if len(b) > 48 else "")))
        except UnicodeEncodeError as e:
            rows.append((enc, "–", f"cannot encode {s[e.start]!r}"))
    cps = "  ".join(f"{c}=U+{ord(c):04X}" for c in s[:24])
    return table(rows, ("encoding", "bytes", "hex")) + f"\n\n{cps}" + (" …" if len(s) > 24 else "")


@tool("bcd", "tabulator", "BCD", "encoding",
      "Packed binary-coded decimal both ways — digits to hex nibbles and back, as used in SIM cards, RTC chips and smart meters",
      line("data", "Digits or hex"), choice("mode", "Direction", "digits → BCD", "BCD → digits"))
def bcd(data, mode):
    s = re.sub(r"[\s:]", "", required(data, "input"))
    if mode == "digits → BCD":
        if not s.isdigit():
            raise ToolError("Only digits 0–9")
        s = s if len(s) % 2 == 0 else "0" + s
        return f"hex:   {' '.join(s[i:i + 2] for i in range(0, len(s), 2))}\nbytes: {len(s) // 2}\nswapped nibbles (SIM style): {' '.join(s[i + 1] + s[i] for i in range(0, len(s), 2))}"
    s = s.lower().removeprefix("0x")
    if not re.fullmatch(r"[0-9a-f]+", s):
        raise ToolError("Not hex")
    bad = [c for c in s if c > "9"]
    swapped = "".join(s[i + 1:i + 2] + s[i] for i in range(0, len(s), 2))
    if bad:
        return f"Not valid BCD: nibble(s) {', '.join(sorted(set(bad)))} are above 9\nswapped-nibble reading: {swapped}"
    return f"digits: {s.lstrip('0') or '0'}\nswapped-nibble reading (SIM style): {swapped}"


@tool("endian", "seesaw", "Endianness", "encoding",
      "Read hex bytes as 16, 32 and 64-bit integers and floats, little- and big-endian side by side",
      line("data", "Hex bytes, e.g. 01 00 00 00"))
def endian(data):
    s = re.sub(r"[\s:,]|0x", "", required(data, "hex").lower())
    try:
        b = bytes.fromhex(s)
    except ValueError:
        raise ToolError("Not hex bytes") from None
    rows = []
    for n, fl in ((1, None), (2, "e"), (4, "f"), (8, "d")):
        if len(b) < n:
            break
        chunk = b[:n]
        for order, name in (("little", "LE"), ("big", "BE")):
            u = int.from_bytes(chunk, order)
            i = int.from_bytes(chunk, order, signed=True)
            f = f"{struct.unpack(('<' if order == 'little' else '>') + fl, chunk)[0]:.7g}" if fl else "–"
            rows.append((f"{n * 8}-bit {name}", u, i, f"0x{u:0{n * 2}x}", f))
    return f"first {min(len(b), 8)} of {len(b)} bytes\n\n" + table(rows, ("width", "unsigned", "signed", "hex", "float"))
