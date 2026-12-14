import base64
import hashlib
import json
import math
import mimetypes
import os
import re
import shutil
import stat
import tarfile
import struct
import subprocess
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote_plus, unquote, urlsplit

from ..tool import (
    ToolError,
    choice,
    directory,
    file,
    folder,
    line,
    number,
    path,
    required,
    size,
    table,
    text,
    tool,
)

MAGIC = [
    (b"\x7fELF", "ELF executable/library"), (b"MZ", "Windows PE (exe/dll)"), (b"%PDF", "PDF"),
    (b"PK\x03\x04", "ZIP (also docx/xlsx/jar/apk)"), (b"\x89PNG", "PNG image"), (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"), (b"RIFF", "RIFF (WAV/AVI/WebP)"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"),
    (b"\xfd7zXZ", "xz"), (b"7z\xbc\xaf", "7z"), (b"Rar!", "RAR"), (b"SQLite format 3", "SQLite database"),
    (b"\x00asm", "WebAssembly"), (b"#!", "script (shebang)"), (b"OggS", "Ogg"), (b"ID3", "MP3"),
    (b"fLaC", "FLAC"), (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class"), (b"\xcf\xfa\xed\xfe", "Mach-O 64"),
    (b"\x28\xb5\x2f\xfd", "zstd"), (b"-----BEGIN", "PEM (key/certificate)"),
]
EXPECTED = {".jpg": "JPEG", ".jpeg": "JPEG", ".png": "PNG", ".gif": "GIF", ".pdf": "PDF", ".zip": "ZIP",
            ".docx": "ZIP", ".xlsx": "ZIP", ".exe": "PE", ".dll": "PE", ".mp3": "MP3"}

def kind(head: bytes) -> str:
    for m, name in MAGIC:
        if head.startswith(m):
            return name
    if head[4:8] == b"ftyp":
        return "MP4/MOV (ISO media)"
    try:
        head.decode("utf-8")
        return "text (UTF-8)"
    except UnicodeDecodeError:
        return "unknown binary"

def _hash_file(p: Path, algos=("md5", "sha1", "sha256", "sha512", "blake2b")) -> dict[str, str]:
    h = {a: hashlib.new(a) for a in algos}
    with p.open("rb") as f:
        while chunk := f.read(1 << 20):
            for x in h.values():
                x.update(chunk)
    return {a: x.hexdigest() for a, x in h.items()}

@tool("file-details", "autopsy", "File details", "file", "Size, permissions, times, and the real type from its bytes", path("path", "File"))
def file_details(path):
    p = file(path)
    s = p.stat()
    real = kind(p.open("rb").read(64))
    rows = [
        ("name", p.name), ("location", p.parent), ("size", f"{size(s.st_size)} ({s.st_size:,} bytes)"),
        ("permissions", f"{stat.filemode(s.st_mode)} ({oct(s.st_mode & 0o7777)})"),
        ("modified", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.st_mtime))),
        ("accessed", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.st_atime))),
        ("real type", real), ("type by extension", mimetypes.guess_type(p.name)[0] or "unknown"),
    ]
    out = table(rows)
    expected = EXPECTED.get(p.suffix.lower())
    if expected and expected not in real:
        out += f"\n\nWarning: the extension says {p.suffix}, but the bytes say {real}"
    if s.st_mode & stat.S_ISUID:
        out += "\n\nWarning: the setuid bit is set"
    return out

@tool("file-hash", "imprint", "File hash", "file", "MD5, SHA-1, SHA-256, SHA-512 and BLAKE2b at once", path("path", "File"))
def file_hash(path):
    return table(list(_hash_file(file(path)).items())) + "\n\nA matching hash proves identical bytes, not that the file is safe"

def _gps(value, ref) -> float:
    deg = float(value[0]) + float(value[1]) / 60 + float(value[2]) / 3600
    return -deg if ref in ("S", "W") else deg

@tool("exif", "develop", "EXIF reader", "file", "Image metadata: camera, time, settings, GPS location", path("path", "Image"))
def exif(path):
    from PIL import ExifTags, Image, UnidentifiedImageError

    p = file(path, 200_000_000)
    try:
        im = Image.open(p)
    except UnidentifiedImageError:
        raise ToolError("This file cannot be opened as an image") from None
    e = im.getexif()
    rows = [("format", f"{im.format} {im.width}×{im.height} {im.mode}")]
    for k, v in list(e.items()) + list(e.get_ifd(0x8769).items()):
        rows.append((ExifTags.TAGS.get(k, hex(k)), str(v)[:80]))
    gps = e.get_ifd(0x8825)
    out = table(rows)
    if 2 in gps and 4 in gps:
        lat, lon = _gps(gps[2], gps.get(1, "N")), _gps(gps[4], gps.get(3, "E"))
        out += f"\n\nGPS location: {lat:.6f}, {lon:.6f}\nhttps://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map=17/{lat:.6f}/{lon:.6f}"
        out += "\nThis image reveals where it was taken. Before sharing it, run veil (EXIF strip)"
    elif len(rows) == 1:
        out += "\n\nNo EXIF data in this image"
    return out

@tool("exif-strip", "veil", "EXIF strip", "file", "A copy without metadata next to the image (-clean)", path("path", "Image"))
def exif_strip(path):
    from PIL import Image, UnidentifiedImageError

    p = file(path, 200_000_000)
    try:
        im = Image.open(p)
        im.load()
    except UnidentifiedImageError:
        raise ToolError("This file cannot be opened as an image") from None
    target = _free_name(p.with_name(f"{p.stem}-clean{p.suffix}"))
    clean = Image.new(im.mode, im.size)
    clean.paste(im)
    if im.mode == "P":
        clean.putpalette(im.getpalette() or [])
    clean.save(target, format=im.format, **({"quality": 95} if im.format == "JPEG" else {}))
    left = len(Image.open(target).getexif())
    return f"Saved: {target}\nEXIF fields: {len(im.getexif())} → {left}"

PDF_SIGNS = [(rb"/JavaScript|/JS\b", "JavaScript"), (rb"/OpenAction", "action on open"), (rb"/Launch", "program launch"),
             (rb"/EmbeddedFile", "embedded file"), (rb"/AcroForm", "fillable form"), (rb"/URI", "external link"),
             (rb"/RichMedia", "embedded media"), (rb"/XFA", "XFA form")]

@tool("pdf", "pages", "PDF inspector", "file", "Metadata, pages, encryption, active content (JavaScript, launch)", path("path", "PDF"))
def pdf(path):
    from pypdf import PdfReader
    from pypdf.errors import PdfReadError

    p = file(path, 300_000_000)
    raw = p.read_bytes()
    if not raw.startswith(b"%PDF"):
        raise ToolError("Not a PDF (does not start with %PDF)")
    rows = [("version", raw[:8].decode(errors="replace").strip())]
    try:
        r = PdfReader(p)
        rows.append(("encrypted", "yes" if r.is_encrypted else "no"))
        if not r.is_encrypted:
            rows.append(("pages", len(r.pages)))
            if r.pages:
                mb = r.pages[0].mediabox
                rows.append(("first page", f"{float(mb.width) * 0.3528:.0f}×{float(mb.height) * 0.3528:.0f} mm"))
        for k, v in (r.metadata or {}).items():
            rows.append((k.lstrip("/"), str(v)[:80]))
    except PdfReadError as e:
        rows.append(("error", str(e)))
    signs = [(name, len(re.findall(pattern, raw))) for pattern, name in PDF_SIGNS]
    out = table(rows) + "\n\nActive and external content\n" + table([(n, c) for n, c in signs if c] or [("none", "")])
    if any(c for n, c in signs if n in ("JavaScript", "action on open", "program launch")):
        out += "\n\nWarning: this PDF can run code when opened. If you do not trust the source, do not open it in a full reader"
    return out

@tool("zip", "crate", "ZIP inspector", "file", "Contents without extracting: ratio, encryption, dangerous paths", path("path", "ZIP"))
def zip_(path):
    p = file(path)
    try:
        z = zipfile.ZipFile(p)
    except zipfile.BadZipFile:
        raise ToolError("Not a valid ZIP") from None
    items = z.infolist()
    total = sum(e.file_size for e in items)
    packed = sum(e.compress_size for e in items) or 1
    escaping = [e.filename for e in items if e.filename.startswith("/") or ".." in Path(e.filename).parts]
    locked = [e.filename for e in items if e.flag_bits & 1]
    runnable = [e.filename for e in items if Path(e.filename).suffix.lower() in
                (".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".sh", ".lnk")]
    rows = [(e.filename[:60], size(e.file_size), f"{e.file_size / max(e.compress_size, 1):.1f}×", "encrypted" if e.flag_bits & 1 else "")
            for e in items[:200]]
    out = f"{len(items)} entries, {size(total)} unpacked, {size(packed)} packed, ratio {total / packed:.1f}×\n\n"
    out += table(rows, ("name", "size", "ratio", ""))
    if len(items) > 200:
        out += f"\n… and {len(items) - 200} more"
    for title, found in (("Path escapes the archive (zip slip)", escaping), ("Password protected", locked), ("Executable content", runnable)):
        if found:
            out += f"\n\n{title}: " + ", ".join(found[:10])
    if total / packed > 100:
        out += "\n\nWarning: extreme compression ratio, this may be a ZIP bomb"
    return out

def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())

@tool("entropy", "noise", "Entropy", "file", "How random the content is: encryption, compression, hidden data", path("path", "File"))
def entropy(path):
    p = file(path, 500_000_000)
    data = p.read_bytes()
    e = _entropy(data)
    block = max(1, len(data) // 64)
    parts = [_entropy(data[i:i + block]) for i in range(0, len(data), block)][:64]
    bars = "▁▂▃▄▅▆▇█"
    curve = "".join(bars[min(7, int(x))] for x in parts)
    if e > 7.5:
        meaning = "very high: encrypted or compressed data"
    elif e > 6:
        meaning = "high: binary, image or mixed content"
    elif e > 4:
        meaning = "medium: text or program code"
    else:
        meaning = "low: lots of repetition"
    end = size(len(data))
    return f"{e:.3f} bits per byte (max 8), {meaning}\n\n{curve}\n0{end.rjust(max(len(curve) - 1, len(end)))}"

@tool("hexdump", "raw", "Hexdump", "file", "Bytes as hex and text", path("path", "File"), line("offset", "Start (byte)", "0"),
      line("length", "Length (bytes)", "512"))
def hexdump(path, offset, length):
    p = file(path)
    start = number(offset, "Start", 0, p.stat().st_size)
    n = number(length, "Length", 1, 65536)
    with p.open("rb") as f:
        f.seek(start)
        data = f.read(n)
    rows = []
    for i in range(0, len(data), 16):
        d = data[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in d[:8]) + "  " + " ".join(f"{b:02x}" for b in d[8:])
        rows.append(f"{start + i:08x}  {hx:<49}  {''.join(chr(b) if 32 <= b < 127 else '·' for b in d)}")
    return "\n".join(rows)

@tool("duplicates", "twins", "Duplicate files", "file", "Byte-identical files in a folder and its subfolders", folder("folder", "Folder"))
def duplicates(folder):
    root = directory(folder)
    by_size: dict[int, list[Path]] = defaultdict(list)
    count = 0
    for base, dirs, names in os.walk(root):
        dirs[:] = [x for x in dirs if not x.startswith(".") and x not in ("node_modules", "__pycache__")]
        for name in names:
            p = Path(base) / name
            try:
                if p.is_file() and not p.is_symlink() and p.stat().st_size > 0:
                    by_size[p.stat().st_size].append(p)
                    count += 1
            except OSError:
                pass
            if count > 100_000:
                raise ToolError("More than 100,000 files, pick a narrower folder")
    groups: dict[str, list[Path]] = defaultdict(list)
    for same in by_size.values():
        if len(same) > 1:
            for p in same:
                try:
                    groups[_hash_file(p, ("sha256",))["sha256"]].append(p)
                except OSError:
                    pass
    twins = sorted((v for v in groups.values() if len(v) > 1), key=lambda v: -v[0].stat().st_size * (len(v) - 1))
    if not twins:
        return f"{count} files checked, no duplicates"
    freed = sum(v[0].stat().st_size * (len(v) - 1) for v in twins)
    out = [f"{count} files, {len(twins)} duplicate groups, {size(freed)} could be freed\n"]
    for v in twins[:50]:
        out.append(f"{size(v[0].stat().st_size)} × {len(v)}")
        out += [f"  {p.relative_to(root)}" for p in v]
    return "\n".join(out)

@tool("strings", "threads", "Strings", "file", "Readable text, URLs, IPs and emails pulled out of a binary",
      path("path", "File"), line("min", "Minimum length", "6"))
def strings(path, min):
    p = file(path, 200_000_000)
    n = number(min, "Minimum length", 3, 64)
    found = [m.group().decode() for m in re.finditer(rb"[\x20-\x7e]{%d,}" % n, p.read_bytes())]
    joined = "\n".join(found)
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>]+", joined)))
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", joined)))
    emails = sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", joined)))
    out = f"{len(found)} strings, {len(urls)} URLs, {len(ips)} IPs, {len(emails)} emails"
    for title, items in (("URLs", urls), ("IPs", ips), ("Emails", emails)):
        if items:
            out += f"\n\n{title}\n" + "\n".join(items[:40])
    return out + "\n\nFirst 300 strings\n" + "\n".join(found[:300])

ELF_MACHINE = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 243: "RISC-V", 8: "MIPS", 20: "PowerPC"}
PE_MACHINE = {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0xAA64: "ARM64"}

def _elf(b: bytes) -> str:
    is64, little = b[4] == 2, b[5] == 1
    e = "<" if little else ">"
    etype = struct.unpack_from(e + "H", b, 16)[0]
    machine = struct.unpack_from(e + "H", b, 18)[0]
    if is64:
        entry, phoff, shoff = struct.unpack_from(e + "QQQ", b, 24)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(e + "HHHHH", b, 54)
    else:
        entry, phoff, shoff = struct.unpack_from(e + "III", b, 24)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(e + "HHHHH", b, 42)
    sections = []
    if shoff and shnum and shstrndx < shnum:
        def sh(i):
            o = shoff + i * shentsize
            if is64:
                name, t, _, _, off, sz = struct.unpack_from(e + "IIQQQQ", b, o)
            else:
                name, t, _, _, off, sz = struct.unpack_from(e + "IIIIII", b, o)
            return name, t, off, sz

        _, _, stroff, _ = sh(shstrndx)
        for i in range(shnum):
            name, t, off, sz = sh(i)
            n = b[stroff + name:b.index(b"\0", stroff + name)].decode(errors="replace")
            if n:
                sections.append((n, size(sz), f"{_entropy(b[off:off + sz]):.2f}" if t != 8 else "–"))
    interp, nx = None, None
    for i in range(phnum):
        o = phoff + i * phentsize
        pt = struct.unpack_from(e + "I", b, o)[0]
        if pt == 3:
            if is64:
                off, filesz = struct.unpack_from(e + "Q", b, o + 8)[0], struct.unpack_from(e + "Q", b, o + 32)[0]
            else:
                off, filesz = struct.unpack_from(e + "I", b, o + 4)[0], struct.unpack_from(e + "I", b, o + 16)[0]
            interp = b[off:off + filesz].rstrip(b"\0").decode(errors="replace")
        if pt == 0x6474E551:
            flags = struct.unpack_from(e + "I", b, o + (4 if is64 else 24))[0]
            nx = not (flags & 1)
    names = {s[0] for s in sections}
    lang = "Go" if ".gopclntab" in names or ".go.buildinfo" in names else "Rust" if b"rust_panic" in b or b"/rustc/" in b else "–"
    rows = [("format", f"ELF {'64' if is64 else '32'}-bit, {'little' if little else 'big'} endian"),
            ("type", {1: "relocatable object", 2: "executable (fixed address)", 3: "shared object / PIE", 4: "core dump"}.get(etype, etype)),
            ("machine", ELF_MACHINE.get(machine, machine)), ("entry point", hex(entry)), ("loader", interp or "none (static)"),
            ("PIE", "yes" if etype == 3 and interp else "no"), ("non-executable stack (NX)", {True: "yes", False: "NO", None: "unknown"}[nx]),
            ("symbols", "present" if ".symtab" in names else "stripped"), ("debug info", "present" if ".debug_info" in names else "none"),
            ("Go / Rust", lang)]
    return table(rows) + "\n\nSections\n" + table(sections, ("name", "size", "entropy"))

def _pe(b: bytes) -> str:
    off = struct.unpack_from("<I", b, 0x3C)[0]
    if b[off:off + 4] != b"PE\0\0":
        raise ToolError("MZ header present, but no PE signature")
    machine, nsec, stamp, _, _, optsize, chars = struct.unpack_from("<HHIIIHH", b, off + 4)
    opt = off + 24
    magic = struct.unpack_from("<H", b, opt)[0]
    subsystem = struct.unpack_from("<H", b, opt + 68)[0]
    dllchars = struct.unpack_from("<H", b, opt + 70)[0]
    sections = []
    for i in range(nsec):
        o = opt + optsize + i * 40
        name = b[o:o + 8].rstrip(b"\0").decode(errors="replace")
        rsize, roff = struct.unpack_from("<II", b, o + 16)
        sections.append((name, size(rsize), f"{_entropy(b[roff:roff + rsize]):.2f}"))
    rows = [("format", "PE32+" if magic == 0x20B else "PE32"), ("machine", PE_MACHINE.get(machine, hex(machine))),
            ("compiled", time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(stamp)) + " UTC"),
            ("type", "DLL" if chars & 0x2000 else "EXE"), ("subsystem", {2: "GUI", 3: "console"}.get(subsystem, subsystem)),
            ("ASLR", "yes" if dllchars & 0x40 else "NO"), ("DEP/NX", "yes" if dllchars & 0x100 else "NO"),
            ("CFG", "yes" if dllchars & 0x4000 else "no")]
    out = table(rows) + "\n\nSections\n" + table(sections, ("name", "size", "entropy"))
    if any(float(s[2]) > 7.2 for s in sections):
        out += "\n\nHigh-entropy section: compressed or packed code is likely"
    if any(s[0].upper().startswith("UPX") for s in sections):
        out += "\nPacked with UPX"
    return out

@tool("binary", "skeleton", "Binary anatomy", "file", "ELF and PE headers: architecture, hardening (PIE, NX, ASLR), sections with entropy",
      path("path", "Executable"))
def binary(path):
    b = file(path, 300_000_000).read_bytes()
    if b.startswith(b"\x7fELF"):
        return _elf(b)
    if b.startswith(b"MZ") and len(b) > 0x40:
        return _pe(b)
    raise ToolError(f"Neither ELF nor PE, this is: {kind(b[:64])}")

@tool("file-compare", "match", "Compare two files", "file", "Are they identical, and if not, where they first differ",
      path("a", "First file"), path("b", "Second file"))
def file_compare(a, b):
    pa, pb = file(a), file(b)
    ha, hb = _hash_file(pa, ("sha256",))["sha256"], _hash_file(pb, ("sha256",))["sha256"]
    out = table([("first", size(pa.stat().st_size), ha), ("second", size(pb.stat().st_size), hb)])
    if ha == hb:
        return out + "\n\nByte-identical"
    with pa.open("rb") as fa, pb.open("rb") as fb:
        pos = 0
        while True:
            x, y = fa.read(1 << 16), fb.read(1 << 16)
            if x != y:
                i = next((j for j in range(min(len(x), len(y))) if x[j] != y[j]), min(len(x), len(y)))
                return out + f"\n\nFirst difference at byte {pos + i} (0x{pos + i:x})"
            if not x:
                break
            pos += len(x)
    return out

@tool("folder-size", "weight", "Folder size", "file", "The biggest files and subfolders, to see where the space goes", folder("folder", "Folder"))
def folder_size(folder):
    root = directory(folder)
    files, subs, count, t0 = [], defaultdict(int), 0, time.time()
    for base, dirs, names in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d))]
        top = Path(base).relative_to(root).parts[:1]
        for name in names:
            fp = os.path.join(base, name)
            try:
                sz = os.lstat(fp).st_size
            except OSError:
                continue
            count += 1
            subs[top[0] if top else "(files here)"] += sz
            files.append((sz, fp))
        if time.time() - t0 > 45:
            break
    total = sum(subs.values())
    files.sort(reverse=True)
    out = f"{count} files, {size(total)}" + (" (stopped after 45 s)" if time.time() - t0 > 45 else "") + "\n\nSubfolders\n"
    out += table([(k, size(v), f"{100 * v / max(total, 1):.0f}%") for k, v in sorted(subs.items(), key=lambda x: -x[1])[:20]])
    return out + "\n\nLargest files\n" + table([(size(s), str(Path(f).relative_to(root))) for s, f in files[:20]])

@tool("recent-files", "trail", "Recently changed files", "file", "What changed in a folder in the last hours",
      folder("folder", "Folder"), line("hours", "Hours", "24"))
def recent_files(folder, hours):
    root = directory(folder)
    limit = time.time() - number(hours, "Hours", 1, 24 * 365) * 3600
    found = []
    for base, dirs, names in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv", "__pycache__", ".cache")]
        for name in names:
            fp = os.path.join(base, name)
            try:
                m = os.lstat(fp).st_mtime
            except OSError:
                continue
            if m >= limit:
                found.append((m, fp))
    found.sort(reverse=True)
    rows = [(time.strftime("%Y-%m-%d %H:%M", time.localtime(m)), str(Path(f).relative_to(root))) for m, f in found[:300]]
    return f"{len(found)} files changed\n\n" + table(rows) if rows else "Nothing changed in that time"

@tool("file-census", "census", "File census", "file", "File types in a folder, and files whose extension lies about their content",
      folder("folder", "Folder"))
def file_census(folder):
    root = directory(folder)
    exts, liars, count = Counter(), [], 0
    for base, dirs, names in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("node_modules", "__pycache__")]
        for name in names:
            p = Path(base) / name
            count += 1
            exts[p.suffix.lower() or "(none)"] += 1
            expected = EXPECTED.get(p.suffix.lower())
            if expected and len(liars) < 100:
                try:
                    real = kind(p.open("rb").read(64))
                except OSError:
                    continue
                if expected not in real:
                    liars.append((str(p.relative_to(root)), p.suffix, real))
            if count > 200_000:
                break
    out = f"{count} files\n\n" + table(exts.most_common(25), ("extension", "count"))
    return out + ("\n\nExtension does not match the content\n" + table(liars, ("file", "says", "is")) if liars else "\n\nEvery checked extension matches its content")

@tool("hash-verify", "verify", "Verify a download", "file", "Does the file match the checksum the publisher gave you",
      path("path", "File"), line("expected", "Expected hash"))
def hash_verify(path, expected):
    want = required(expected, "expected hash").lower().split()[0]
    algo = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(want))
    if not algo or not all(c in "0123456789abcdef" for c in want):
        raise ToolError("Paste an MD5, SHA-1, SHA-256 or SHA-512 hash")
    got = _hash_file(file(path), (algo,))[algo]
    verdict = "MATCH: the file is exactly what the publisher released" if got == want else "NO MATCH: the file is different, do not trust it"
    return table([("algorithm", algo), ("expected", want), ("actual", got)]) + f"\n\n{verdict}"

@tool("text-encoding", "tongue", "Text file encoding", "file", "Encoding, BOM, line endings, tabs or spaces, trailing whitespace",
      path("path", "Text file"))
def text_encoding(path):
    raw = file(path, 50_000_000).read_bytes()
    boms = [(b"\xef\xbb\xbf", "UTF-8 with BOM"), (b"\xff\xfe", "UTF-16 LE"), (b"\xfe\xff", "UTF-16 BE")]
    enc = next((n for b, n in boms if raw.startswith(b)), None)
    if not enc:
        try:
            raw.decode("utf-8")
            enc = "ASCII" if raw.isascii() else "UTF-8"
        except UnicodeDecodeError:
            enc = "not UTF-8 (likely Latin-1 / Windows-1250/1252)"
    t = raw.decode("utf-8", errors="replace")
    crlf, lf, cr = t.count("\r\n"), t.count("\n") - t.count("\r\n"), t.count("\r") - t.count("\r\n")
    endings = ", ".join(f"{n} {k}" for k, n in (("CRLF", crlf), ("LF", lf), ("CR", cr)) if n) or "single line"
    lines = t.splitlines()
    tabs = sum(1 for x in lines if x.startswith("\t"))
    spaces = sum(1 for x in lines if x.startswith("  "))
    trailing = sum(1 for x in lines if x != x.rstrip())
    return table([("encoding", enc), ("line endings", endings + (" (mixed)" if sum(1 for n in (crlf, lf, cr) if n) > 1 else "")),
                  ("lines", len(lines)), ("indent", f"{tabs} with tabs, {spaces} with spaces" + (" (mixed)" if tabs and spaces else "")),
                  ("trailing whitespace", f"{trailing} lines"), ("ends with newline", "yes" if t.endswith("\n") else "no"),
                  ("null bytes", raw.count(b"\0"))])

@tool("git-repo", "chronicle", "Git repository summary", "file", "Branch, remotes, commit count, top authors, recent commits and uncommitted work",
      folder("folder", "Repository folder"))
def git_repo(folder):
    d = directory(folder)
    if not shutil.which("git"):
        raise ToolError("git is not installed")

    def g(*args):
        r = subprocess.run(["git", "-C", str(d), *args], capture_output=True, text=True, timeout=20)
        if r.returncode:
            raise ToolError(r.stderr.strip().splitlines()[0] if r.stderr.strip() else "git failed")
        return r.stdout.strip()

    g("rev-parse", "--git-dir")
    branch = g("rev-parse", "--abbrev-ref", "HEAD")
    try:
        count = g("rev-list", "--count", "HEAD")
    except ToolError:
        return f"branch {branch}: no commits yet"
    status = g("status", "--porcelain").splitlines()
    rows = [("branch", branch), ("commits", count), ("first commit", g("log", "--reverse", "--format=%ad", "--date=short").splitlines()[0]),
            ("last commit", g("log", "-1", "--format=%ad (%ar)", "--date=short")), ("tags", len(g("tag").splitlines())),
            ("uncommitted", f"{len(status)} files" if status else "clean")]
    remotes = sorted({ln.split()[0] + "  " + re.sub(r"//[^/@]+@", "//***@", ln.split()[1]) for ln in g("remote", "-v").splitlines()})
    authors = [ln.strip().split("\t", 1)[::-1] for ln in g("shortlog", "-sn", "HEAD").splitlines()[:8]]
    out = table(rows)
    if remotes:
        out += "\n\nRemotes\n" + "\n".join(remotes)
    out += "\n\nAuthors\n" + table(authors) + "\n\nRecent\n" + g("log", "-10", "--format=%h  %ad  %s", "--date=short")
    return out

@tool("qr-read", "decipher", "QR and barcode reader", "file", "Reads every QR code and barcode in an image (EAN, Code 128, Data Matrix, PDF417…)",
      path("path", "Image"))
def qr_read(path):
    import zxingcpp
    from PIL import Image, UnidentifiedImageError

    p = file(path, 60_000_000)
    try:
        im = Image.open(p)
        im.load()
    except (UnidentifiedImageError, OSError):
        raise ToolError("Not a readable image") from None
    found = zxingcpp.read_barcodes(im.convert("RGB"))
    if not found:
        return "No QR code or barcode found (try a sharper or tighter crop)"
    out = []
    for i, b in enumerate(found, 1):
        t = b.text
        note = "  ← link: check it with route/rinse before opening" if re.match(r"(?i)https?://", t) else ""
        out.append(f"{i}. {b.format.name}{note}\n{t}")
    return "\n\n".join(out)

IMAGE_EXT = {".jpg", ".jpeg", ".png", ".webp", ".bmp", ".gif", ".tif", ".tiff", ".heic"}

def _dhash(p: Path) -> int:
    from PIL import Image

    with Image.open(p) as im:
        im.draft("L", (64, 64))
        px = im.convert("L").resize((9, 8)).tobytes()
    return sum(1 << i for i, (a, b) in enumerate((px[r * 9 + c], px[r * 9 + c + 1]) for r in range(8) for c in range(8)) if a > b)

def _free_name(p: Path) -> Path:
    n, target = 1, p
    while target.exists():
        target, n = p.with_name(f"{p.stem}-{n}{p.suffix}"), n + 1
    return target

def _page_spec(spec: str, count: int) -> list[int]:
    pages = []
    for part in required(spec, "pages").replace(" ", "").split(","):
        m = re.fullmatch(r"(\d*)(-?)(\d*)", part)
        if not part or not m or (not m.group(2) and not m.group(1)):
            raise ToolError(f"Pages: cannot read '{part}' (use e.g. 1-3,5,8-)")
        a = int(m.group(1) or 1)
        b = int(m.group(3) or count) if m.group(2) else a
        if not 1 <= a <= b <= count:
            raise ToolError(f"Pages: {part} is outside 1–{count}")
        pages += range(a - 1, b)
    return pages

@tool("sqlite", "vault", "SQLite inspector", "file", "Tables, row counts, columns and settings of a SQLite database, opened read-only",
      path("path", "Database (.db, .sqlite)"))
def sqlite_inspect(path):
    import sqlite3

    p = file(path)
    with p.open("rb") as f:
        head = f.read(100)
    if not head.startswith(b"SQLite format 3\x00"):
        raise ToolError("Not a SQLite database (or it is encrypted, e.g. with SQLCipher)")
    try:
        con = sqlite3.connect(p.resolve().as_uri() + "?mode=ro", uri=True)
    except sqlite3.Error as e:
        raise ToolError(f"Cannot open: {e}") from None
    try:
        objects = con.execute("SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").fetchall()
        rows = []
        for kind, name in objects:
            if kind not in ("table", "view"):
                continue
            q = '"' + name.replace('"', '""') + '"'
            try:
                count = con.execute(f"SELECT count(*) FROM {q}").fetchone()[0]
            except sqlite3.Error:
                count = "?"
            cols = [c[1] for c in con.execute(f"PRAGMA table_info({q})")]
            rows.append((name, kind, count, ", ".join(cols[:8]) + (f" +{len(cols) - 8}" if len(cols) > 8 else "")))
        pragma = {k: con.execute(f"PRAGMA {k}").fetchone()[0] for k in ("page_size", "page_count", "journal_mode", "user_version", "encoding")}
    except sqlite3.DatabaseError as e:
        raise ToolError(f"Damaged or unreadable database: {e}") from None
    finally:
        con.close()
    kinds = Counter(k for k, _ in objects)
    info = table([("file size", size(p.stat().st_size)), ("SQLite page size", pragma["page_size"]), ("pages", pragma["page_count"]),
                  ("journal mode", pragma["journal_mode"]), ("text encoding", pragma["encoding"]), ("user_version", pragma["user_version"]),
                  ("objects", ", ".join(f"{n} {k}{'s' if n != 1 else ''}" for k, n in sorted(kinds.items())) or "none")])
    return info + ("\n\n" + table(rows, ("name", "type", "rows", "columns")) if rows else "\n\nNo tables")

def _tree(root: Path, limit: int = 100_000) -> dict[str, Path]:
    out = {}
    for base, dirs, names in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d))]
        for n in names:
            full = Path(base, n)
            if full.is_file() and not full.is_symlink():
                out[full.relative_to(root).as_posix()] = full
                if len(out) > limit:
                    raise ToolError(f"More than {limit:,} files in {root}: pick a smaller folder")
    return out

@tool("folder-compare", "parallax", "Compare two folders", "file", "Files only on one side and files that differ, e.g. a backup against the original",
      folder("a", "First folder"), folder("b", "Second folder"))
def folder_compare(a, b):
    ra, rb = directory(a), directory(b)
    if ra.resolve() == rb.resolve():
        raise ToolError("Both fields point to the same folder")
    ta, tb = _tree(ra), _tree(rb)
    only_a, only_b = sorted(ta.keys() - tb.keys()), sorted(tb.keys() - ta.keys())
    differ, same = [], 0
    for k in sorted(ta.keys() & tb.keys()):
        fa, fb = ta[k], tb[k]
        sa, sb = fa.stat().st_size, fb.stat().st_size
        if sa != sb or _hash_file(fa, ("sha256",)) != _hash_file(fb, ("sha256",)):
            differ.append((k, size(sa), size(sb)))
        else:
            same += 1

    def listing(title, items, cap=40):
        if not items:
            return ""
        body = "\n".join(items[:cap]) + (f"\n… and {len(items) - cap} more" if len(items) > cap else "")
        return f"\n\n{title} ({len(items)})\n{body}"

    summary = table([("identical", same), ("different", len(differ)), (f"only in {ra.name or ra}", len(only_a)), (f"only in {rb.name or rb}", len(only_b))])
    diff_rows = "\n\ndifferent (" + str(len(differ)) + ")\n" + table(differ[:40], ("file", "first", "second")) if differ else ""
    verdict = "\n\nThe folders hold the same files" if not (only_a or only_b or differ) else ""
    return summary + diff_rows + listing(f"only in {ra}", only_a) + listing(f"only in {rb}", only_b) + verdict

def _req_line(spec: str) -> tuple[str, str]:
    m = re.match(r"\s*([A-Za-z0-9_.\-\[\],]+)\s*(.*)", spec)
    return (m.group(1), m.group(2).split(";")[0].strip() or "any") if m else (spec, "")

def _manifests(root: Path) -> list[tuple[str, str, str, str]]:
    import json
    import tomllib

    rows = []
    for name in ("package.json", "composer.json"):
        p = root / name
        if p.is_file():
            try:
                doc = json.loads(p.read_text(errors="replace"))
            except json.JSONDecodeError as e:
                raise ToolError(f"{name} is not valid JSON: {e}") from None
            for sect in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "require", "require-dev"):
                for k, v in (doc.get(sect) or {}).items():
                    rows.append((name, sect, k, str(v)))
    p = root / "pyproject.toml"
    if p.is_file():
        try:
            doc = tomllib.loads(p.read_text(errors="replace"))
        except tomllib.TOMLDecodeError as e:
            raise ToolError(f"pyproject.toml: {e}") from None
        proj = doc.get("project", {})
        for spec in proj.get("dependencies", []):
            rows.append(("pyproject.toml", "dependencies", *_req_line(spec)))
        for group, specs in {**proj.get("optional-dependencies", {}), **doc.get("dependency-groups", {})}.items():
            for spec in specs:
                if isinstance(spec, str):
                    rows.append(("pyproject.toml", group, *_req_line(spec)))
        poetry = doc.get("tool", {}).get("poetry", {})
        for k, v in poetry.get("dependencies", {}).items():
            rows.append(("pyproject.toml", "poetry", k, v if isinstance(v, str) else v.get("version", "?")))
    for p in sorted(root.glob("requirements*.txt")):
        for ln in p.read_text(errors="replace").splitlines():
            ln = ln.strip()
            if ln and not ln.startswith(("#", "-")):
                rows.append((p.name, "requirements", *_req_line(ln)))
    p = root / "Cargo.toml"
    if p.is_file():
        try:
            doc = tomllib.loads(p.read_text(errors="replace"))
        except tomllib.TOMLDecodeError as e:
            raise ToolError(f"Cargo.toml: {e}") from None
        for sect in ("dependencies", "dev-dependencies", "build-dependencies"):
            for k, v in (doc.get(sect) or doc.get("workspace", {}).get(sect) or {}).items():
                rows.append(("Cargo.toml", sect, k, v if isinstance(v, str) else v.get("version", "path/git" if "path" in v or "git" in v else "?")))
    p = root / "go.mod"
    if p.is_file():
        block = False
        for ln in p.read_text(errors="replace").splitlines():
            ln = ln.split("//")[0].strip()
            if ln.startswith("require ("):
                block = True
            elif block and ln == ")":
                block = False
            elif (block or ln.startswith("require ")) and ln:
                parts = ln.removeprefix("require ").split()
                if len(parts) >= 2:
                    rows.append(("go.mod", "require", parts[0], parts[1]))
    p = root / "Gemfile"
    if p.is_file():
        for m in re.finditer(r"""^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""", p.read_text(errors="replace"), re.MULTILINE):
            rows.append(("Gemfile", "gem", m.group(1), m.group(2) or "any"))
    return rows

@tool("dependencies", "manifest", "Project dependencies", "file",
      "Every dependency a project declares: package.json, pyproject, requirements, Cargo, go.mod, composer, Gemfile",
      folder("folder", "Project folder", "."))
def dependencies(folder):
    root = directory(folder)
    rows = _manifests(root)
    if not rows:
        raise ToolError(f"No package.json, pyproject.toml, requirements.txt, Cargo.toml, go.mod, composer.json or Gemfile in {root}")
    unpinned = [r for r in rows if r[3] in ("any", "*", "latest", "")]
    counts = Counter(r[0] for r in rows)
    head = ", ".join(f"{n} in {f}" for f, n in counts.items())
    out = f"{len(rows)} dependencies ({head})\n\n" + table(rows, ("file", "section", "name", "version"))
    if unpinned:
        out += f"\n\n{len(unpinned)} without a version constraint: " + ", ".join(r[2] for r in unpinned[:20])
    return out

LICENSES = [
    ("AGPL-3.0", ("GNU AFFERO GENERAL PUBLIC LICENSE", "Version 3"), "copyleft, also over a network", "yes", "yes", "yes"),
    ("LGPL-3.0", ("GNU LESSER GENERAL PUBLIC LICENSE", "Version 3"), "weak copyleft", "yes (the library)", "yes (the library)", "yes"),
    ("LGPL-2.1", ("GNU LESSER GENERAL PUBLIC LICENSE", "Version 2.1"), "weak copyleft", "yes (the library)", "yes (the library)", "no"),
    ("GPL-3.0", ("GNU GENERAL PUBLIC LICENSE", "Version 3"), "strong copyleft", "yes", "yes", "yes"),
    ("GPL-2.0", ("GNU GENERAL PUBLIC LICENSE", "Version 2"), "strong copyleft", "yes", "yes", "no"),
    ("MPL-2.0", ("Mozilla Public License", "2.0"), "file-level copyleft", "yes (changed files)", "yes (changed files)", "yes"),
    ("EUPL-1.2", ("EUROPEAN UNION PUBLIC LICENCE",), "copyleft", "yes", "yes", "no"),
    ("Apache-2.0", ("Apache License", "Version 2.0"), "permissive", "no", "no", "yes"),
    ("BSL-1.0", ("Boost Software License",), "permissive", "no", "no", "no"),
    ("Unlicense", ("This is free and unencumbered software released into the public domain",), "public domain", "no", "no", "no"),
    ("CC0-1.0", ("CC0 1.0 Universal",), "public domain", "no", "no", "no"),
    ("WTFPL", ("DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE",), "public domain-like", "no", "no", "no"),
    ("0BSD", ("Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee", "THE SOFTWARE IS PROVIDED \"AS IS\" AND THE AUTHOR DISCLAIMS"), "permissive, no attribution", "no", "no", "no"),
    ("ISC", ("Permission to use, copy, modify, and/or distribute this software for any purpose",), "permissive", "no", "no", "no"),
    ("MIT", ("Permission is hereby granted, free of charge",), "permissive", "no", "no", "no"),
    ("BSD-3-Clause", ("Redistribution and use in source and binary forms", "Neither the name"), "permissive", "no", "no", "no"),
    ("BSD-2-Clause", ("Redistribution and use in source and binary forms",), "permissive", "no", "no", "no"),
    ("Zlib", ("This software is provided 'as-is', without any express or implied", "altered source versions must be plainly marked"), "permissive", "no", "no", "no"),
]

def _license_of(text_: str) -> tuple | None:
    flat = " ".join(text_.split())
    low = flat.lower()
    for lic in LICENSES:
        if all(" ".join(k.split()).lower() in low for k in lic[1]):
            if lic[0] == "0BSD" and "copyright notice and this permission notice appear in all copies" in low:
                continue
            return lic
    return None

@tool("office", "memo", "Office document inspector", "file",
      "Macros, remote templates, DDE fields, embedded objects, hidden sheets, tracked changes and author details of Word, Excel and PowerPoint files",
      path("path", "Document (.docx, .xlsm, .doc...)"))
def office_inspect(path):
    p = file(path, 300_000_000)
    head = p.read_bytes()[:8]
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        data = p.read_bytes()
        macros = any(m in data for m in (b"_VBA_PROJECT", b"V\x00B\x00A\x00", b"Macros"))
        auto = [k.decode() for k in (b"AutoOpen", b"Document_Open", b"Workbook_Open", b"Auto_Open", b"AutoExec") if k in data]
        rows = [("format", "legacy Office (OLE, .doc/.xls/.ppt)"), ("macros", "YES" if macros else "no")]
        if auto:
            rows.append(("runs on open", ", ".join(auto)))
        if b"DDEAUTO" in data or b"DDE " in data:
            rows.append(("DDE", "field that can launch programs"))
        return table(rows) + ("\n\n! macros in a legacy file: do not enable content unless you trust the sender" if macros else "")
    if not zipfile.is_zipfile(p):
        raise ToolError("Not an Office document (expected .docx/.xlsx/.pptx or a legacy .doc/.xls)")
    with zipfile.ZipFile(p) as z:
        names = z.namelist()

        def read(n):
            try:
                return z.read(n).decode("utf-8", errors="replace")
            except KeyError:
                return ""

        core, app = read("docProps/core.xml"), read("docProps/app.xml")
        kind = "Word" if any(n.startswith("word/") for n in names) else "Excel" if any(n.startswith("xl/") for n in names) else \
            "PowerPoint" if any(n.startswith("ppt/") for n in names) else "?"
        rows = [("type", kind)]
        for tag, label in (("dc:creator", "author"), ("cp:lastModifiedBy", "last saved by"), ("dcterms:created", "created"),
                           ("dcterms:modified", "modified"), ("dc:title", "title")):
            m = re.search(rf"<{tag}[^>]*>([^<]*)</{tag}>", core)
            if m and m.group(1):
                rows.append((label, m.group(1)[:60]))
        for tag, label in (("Application", "made with"), ("Company", "company"), ("TotalTime", "editing minutes")):
            m = re.search(rf"<{tag}>([^<]*)</{tag}>", app)
            if m and m.group(1):
                rows.append((label, m.group(1)[:60]))
        warn = []
        vba = [n for n in names if n.lower().endswith("vbaproject.bin")]
        if vba:
            blob = z.read(vba[0])
            auto = [k.decode() for k in (b"AutoOpen", b"Document_Open", b"Workbook_Open", b"Auto_Open", b"AutoExec") if k in blob]
            warn.append("contains VBA macros" + (f" that run on open ({', '.join(auto)})" if auto else ""))
        external = []
        for n in names:
            if n.endswith(".rels"):
                for m in re.finditer(r'<Relationship [^>]*Target="([^"]+)"[^>]*TargetMode="External"|<Relationship [^>]*TargetMode="External"[^>]*Target="([^"]+)"',
                                     read(n)):
                    target = m.group(1) or m.group(2)
                    typ = re.search(r'Type="[^"]*/([^"/]+)"', m.group(0))
                    external.append((typ.group(1) if typ else "link", target[:90]))
        templ = [e for e in external if e[0] in ("attachedTemplate", "oleObject", "frame", "subDocument")]
        if templ:
            warn.append("loads a remote template or object when opened (template injection)")
        embedded = [n for n in names if "/embeddings/" in n or n.endswith((".bin",)) and "vbaProject" not in n and "printerSettings" not in n]
        if embedded:
            rows.append(("embedded objects", ", ".join(Path(n).name for n in embedded[:6])))
        body = read("word/document.xml") + read("xl/workbook.xml")
        if re.search(r"DDEAUTO|\bDDE\b", body):
            warn.append("DDE field that can launch programs")
        hidden = re.findall(r'<sheet [^>]*name="([^"]+)"[^>]*state="(hidden|veryHidden)"', read("xl/workbook.xml"))
        if hidden:
            rows.append(("hidden sheets", ", ".join(f"{n} ({s})" for n, s in hidden)))
            if any(s == "veryHidden" for _, s in hidden):
                warn.append("very hidden sheet (only visible through code)")
        ins, dels = len(re.findall(r"<w:ins ", body)), len(re.findall(r"<w:del ", body))
        if ins or dels:
            rows.append(("tracked changes", f"{ins} insertions, {dels} deletions still in the file"))
        comments = [n for n in names if re.search(r"comments\d*\.xml$", n)]
        if comments:
            rows.append(("comments", f"{sum(read(n).count('<w:comment ') + read(n).count('<comment ') for n in comments)}"))
    out = table(rows)
    if external:
        out += "\n\nExternal links\n" + table(external[:20], ("kind", "target"))
    if warn:
        out += "\n\n" + "\n".join("! " + w for w in warn)
    return out

RISKY_UNIGNORED = re.compile(r"(^|/)(\.env(\..+)?|.*\.(pem|key|p12|pfx|kdbx|sqlite3?|db)|id_(rsa|ed25519|ecdsa)|credentials(\.json)?|\.npmrc|\.pypirc|secrets?\.(ya?ml|json|toml))$")

def _ics_text(s: str) -> str:
    return s.replace("\\n", " ").replace("\\N", " ").replace("\\,", ",").replace("\\;", ";").replace("\\\\", "\\")

def _ics_time(value: str) -> tuple[str, str]:
    v = value.rsplit(":", 1)[-1].strip()
    m = re.fullmatch(r"(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)?(Z)?)?", v)
    if not m:
        return v, v
    y, mo, d, h, mi, _, z = m.groups()
    shown = f"{y}-{mo}-{d}" + (f" {h}:{mi}" + (" UTC" if z else "") if h else "")
    return f"{y}{mo}{d}{h or '00'}{mi or '00'}", shown

def _anchor(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")

def _bdecode(b: bytes, i: int = 0, spans: dict | None = None, depth: int = 0):
    if depth > 50 or i >= len(b):
        raise ToolError("Not a valid torrent file")
    c = b[i:i + 1]
    if c == b"i":
        e = b.index(b"e", i)
        return int(b[i + 1:e]), e + 1
    if c in (b"l", b"d"):
        i += 1
        out = [] if c == b"l" else {}
        while b[i:i + 1] != b"e":
            if i >= len(b):
                raise ToolError("Not a valid torrent file")
            if c == b"l":
                v, i = _bdecode(b, i, spans, depth + 1)
                out.append(v)
            else:
                k, i = _bdecode(b, i, spans, depth + 1)
                start = i
                v, i = _bdecode(b, i, spans, depth + 1)
                out[k] = v
                if spans is not None and k == b"info" and depth == 0:
                    spans["info"] = (start, i)
        return out, i + 1
    if c.isdigit():
        colon = b.index(b":", i)
        n = int(b[i:colon])
        return b[colon + 1:colon + 1 + n], colon + 1 + n
    raise ToolError("Not a valid torrent file")

@tool("torrent", "cargo", "Torrent file", "file", "Name, files, total size, trackers, piece size and info hash (magnet link) of a .torrent, without downloading anything",
      path("path", ".torrent file"))
def torrent(path):
    raw = file(path, 50_000_000).read_bytes()
    spans: dict = {}
    try:
        meta, _ = _bdecode(raw, 0, spans)
    except (ValueError, IndexError):
        raise ToolError("Not a valid torrent file") from None
    if not isinstance(meta, dict) or not isinstance(meta.get(b"info"), dict):
        raise ToolError("No info section: not a torrent file")
    info = meta[b"info"]

    def s(v):
        return v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)

    name = s(info.get(b"name", b"?"))
    if b"files" in info:
        files_ = [("/".join(s(x) for x in f.get(b"path", [])), f.get(b"length", 0)) for f in info[b"files"]]
    else:
        files_ = [(name, info.get(b"length", 0))]
    total = sum(n for _, n in files_)
    a, z = spans["info"]
    v1 = hashlib.sha1(raw[a:z]).hexdigest()
    trackers = [s(meta[b"announce"])] if b"announce" in meta else []
    for tier in meta.get(b"announce-list", []):
        trackers += [s(t) for t in tier if s(t) not in trackers]
    plen = info.get(b"piece length", 0)
    rows = [("name", name), ("files", len(files_)), ("total size", size(total)), ("piece size", f"{size(plen)}, {len(info.get(b'pieces', b'')) // 20} pieces"),
            ("info hash", v1), ("private", "yes (no DHT, tracker only)" if info.get(b"private") == 1 else "no"),
            ("created", time.strftime("%Y-%m-%d %H:%M", time.gmtime(meta[b"creation date"])) if isinstance(meta.get(b"creation date"), int) else "unknown"),
            ("created by", s(meta.get(b"created by", b"unknown"))), ("comment", s(meta.get(b"comment", b""))[:80] or "none"),
            ("v2 (BitTorrent 2)", "yes" if b"file tree" in info else "no")]
    risky = [f for f, _ in files_ if re.search(r"\.(exe|scr|bat|cmd|msi|vbs|js|lnk|ps1|com)$", f, re.I)]
    magnet = f"magnet:?xt=urn:btih:{v1}&dn={quote_plus(name)}" + "".join(f"&tr={quote_plus(t)}" for t in trackers[:3])
    out = table(rows) + f"\n\nmagnet: {magnet}\n\n" + table([(f[:70], size(n)) for f, n in sorted(files_, key=lambda x: -x[1])[:25]], ("file", "size"))
    if trackers:
        out += "\n\nTrackers:\n" + "\n".join(trackers[:15])
    if risky:
        out += f"\n\n! {len(risky)} runnable files inside (e.g. {risky[0]}): a video or music torrent should not need these"
    return out

def _env(p: Path) -> dict[str, str]:
    out = {}
    for ln in p.read_text(errors="replace").splitlines():
        m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$", ln)
        if m:
            out[m.group(1)] = _env_value(m.group(2))
    return out

@tool("env-compare", "rivals", "Env file compare", "file", "Which keys a .env is missing or has extra compared to .env.example, empty and placeholder values, values never shown",
      path("path", ".env file"), path("example", ".env.example (empty = next to it)"))
def env_compare(path, example):
    env = file(path, 5_000_000)
    ex = file(example, 5_000_000) if example and example.strip() else next(
        (env.parent / n for n in (".env.example", ".env.sample", ".env.dist", ".env.template") if (env.parent / n).is_file()), None)
    if ex is None:
        raise ToolError("No .env.example next to it: give the example file")
    a, b = _env(env), _env(ex)
    if not a and env.read_text(errors="replace").strip():
        raise ToolError(f"{env.name} has no KEY=value lines: not an env file")
    rows = [(k, "missing from .env") for k in b if k not in a]
    rows += [(k, "only in .env (add it to the example?)") for k in a if k not in b]
    rows += [(k, "empty") for k in a if k in b and not a[k] and b[k]]
    placeholder = re.compile(r"^(changeme|change_me|xxx+|todo|your[_-].*|<.*>|example|secret|password|\*+)$", re.I)
    rows += [(k, "still the placeholder value") for k in a if a[k] and (placeholder.match(a[k]) or (k in b and a[k] == b[k] and re.search(r"KEY|SECRET|TOKEN|PASS", k)))]
    dup = [k for k, n in Counter(re.findall(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=", env.read_text(errors="replace"), re.M)).items() if n > 1]
    rows += [(k, "set twice, the last one wins") for k in dup]
    head = f"{env.name}: {len(a)} keys, {ex.name}: {len(b)} keys\n\n"
    out = head + (table(rows, ("key", "problem")) if rows else "Same keys, nothing empty")
    if os.name != "nt" and env.stat().st_mode & 0o004:
        out += f"\n\n! {env.name} is readable by every user on this machine (chmod 600)"
    return out

SECRET_HEADERS = ("authorization", "cookie", "x-api-key", "proxy-authorization", "x-auth-token", "x-csrf-token")

@tool("har", "spoor", "HAR file", "file", "A browser network log (.har): requests per site, slowest and largest, errors, and cookies or tokens it carries",
      path("path", ".har file"))
def har(path):
    try:
        entries = json.loads(file(path, 300_000_000).read_text(errors="replace"))["log"]["entries"]
    except (ValueError, KeyError, TypeError):
        raise ToolError("Not a HAR file (expected log.entries)") from None
    if not isinstance(entries, list) or not entries:
        raise ToolError("The HAR file has no requests")
    hosts, reqs, errors, secrets, total = Counter(), [], [], set(), 0
    for e in entries:
        req, res = e.get("request") or {}, e.get("response") or {}
        url = str(req.get("url", ""))
        host = urlsplit(url).hostname or "?"
        body = max(res.get("bodySize") or 0, (res.get("content") or {}).get("size") or 0, 0)
        status = res.get("status") or 0
        hosts[host] += 1
        total += body
        reqs.append((float(e.get("time") or 0), body, status, req.get("method", "?"), url[:90]))
        if status >= 400 or status == 0:
            errors.append((status or "failed", req.get("method", "?"), url[:90]))
        for h in req.get("headers") or []:
            if str(h.get("name", "")).lower() in SECRET_HEADERS:
                secrets.add(f"{str(h['name']).lower()} header sent to {host}")
        for h in res.get("headers") or []:
            if str(h.get("name", "")).lower() == "set-cookie":
                secrets.add(f"cookie set by {host}")
        if re.search(r"[?&](access_token|id_token|token|api_?key|key|password|passwd|session|sid|code)=", url, re.I):
            secrets.add(f"secret-looking URL parameter to {host}")
    out = f"{len(entries)} requests to {len(hosts)} hosts, {size(total)} received\n\n"
    out += table(hosts.most_common(10), ("host", "requests"))
    out += "\n\nslowest\n" + table([(f"{t:.0f} ms", m, u) for t, _, _, m, u in sorted(reqs, reverse=True)[:5]])
    out += "\n\nlargest\n" + table([(size(b), m, u) for _, b, _, m, u in sorted(reqs, key=lambda r: -r[1])[:5]])
    if errors:
        out += f"\n\n{len(errors)} failed or error responses\n" + table(errors[:10])
    if secrets:
        out += "\n\n! This file carries login data. Do not share it as is:\n" + "\n".join(f"  {s}" for s in sorted(secrets)[:15])
    return out

@tool("sri", "warrant", "Subresource Integrity", "file", "The integrity hash for a .js or .css file, ready to paste into a <script> or <link> tag",
      path("path", "File"), choice("algorithm", "Hash", "sha384", "sha256", "sha512"))
def sri(path, algorithm):
    p = file(path, 100_000_000)
    digest = f"{algorithm}-" + base64.b64encode(hashlib.new(algorithm, p.read_bytes()).digest()).decode()
    name = p.name
    tag = (f'<link rel="stylesheet" href="{name}" integrity="{digest}" crossorigin="anonymous">' if p.suffix.lower() == ".css"
           else f'<script src="{name}" integrity="{digest}" crossorigin="anonymous"></script>')
    return f"{digest}\n\n{tag}\n\nThe browser refuses the file if a single byte changes. Recompute after every update."

def _sfnt_tables(b: bytes, off: int) -> dict[str, tuple[int, int]]:
    n = struct.unpack(">H", b[off + 4:off + 6])[0]
    out = {}
    for i in range(min(n, 200)):
        t, _, o, ln = struct.unpack(">4sIII", b[off + 12 + 16 * i:off + 28 + 16 * i])
        if o + ln <= len(b):
            out[t.decode("latin-1")] = (o, ln)
    return out

def _font_names(b: bytes, o: int) -> dict[int, str]:
    _, count, strings = struct.unpack(">HHH", b[o:o + 6])
    best: dict[int, tuple[int, str]] = {}
    for i in range(min(count, 500)):
        pid, eid, lang, nid, ln, so = struct.unpack(">HHHHHH", b[o + 6 + 12 * i:o + 18 + 12 * i])
        raw = b[o + strings + so:o + strings + so + ln]
        if pid == 3 or pid == 0:
            rank, val = (0 if lang == 0x409 else 1), raw.decode("utf-16-be", "replace")
        elif pid == 1 and eid == 0:
            rank, val = 2, raw.decode("latin-1")
        else:
            continue
        if nid not in best or rank < best[nid][0]:
            best[nid] = (rank, val.strip())
    return {k: v for k, (_, v) in best.items()}

@tool("iso-image", "platter", "ISO image", "file", "Label, size, creation date, publisher and boot support (BIOS, UEFI, hybrid USB) of an .iso disc image, without mounting it",
      path("path", ".iso file"))
def iso_image(path):
    p = file(path)
    with p.open("rb") as fh:
        mbr = fh.read(512)
        fh.seek(32768)
        descs = []
        for _ in range(32):
            d = fh.read(2048)
            if len(d) < 2048 or d[1:6] != b"CD001":
                break
            descs.append(d)
            if d[0] == 255:
                break
        pvd = next((d for d in descs if d[0] == 1), None)
        if not pvd:
            raise ToolError("Not an ISO 9660 image (no CD001 volume descriptor)")
        boot = next((d for d in descs if d[0] == 0 and d[7:30].startswith(b"EL TORITO")), None)
        plats = []
        if boot:
            cat = struct.unpack("<I", boot[71:75])[0]
            fh.seek(cat * 2048)
            c = fh.read(2048)
            plat_names = {0: "BIOS", 1: "PowerPC", 2: "Mac", 0xEF: "UEFI"}
            plats.append(plat_names.get(c[1], f"platform {c[1]}"))
            for i in range(64, 2048, 32):
                e = c[i:i + 32]
                if e[0] in (0x90, 0x91):
                    plats.append(plat_names.get(e[1], f"platform {e[1]}"))
                elif e[0] not in (0x88, 0x00, 0x44):
                    break

    def s(b):
        return b.decode("ascii", "replace").strip(" \0") or "-"

    def when(b):
        t = b[:14].decode("ascii", "replace")
        return f"{t[:4]}-{t[4:6]}-{t[6:8]} {t[8:10]}:{t[10:12]}" if t.strip("0 ") and t[:4].isdigit() else "-"

    blocks, bsize = struct.unpack("<I", pvd[80:84])[0], struct.unpack("<H", pvd[128:130])[0]
    rows = [("label", s(pvd[40:72])), ("system", s(pvd[8:40])), ("volume size", size(blocks * bsize)), ("file size", size(p.stat().st_size)),
            ("created", when(pvd[813:830])), ("publisher", s(pvd[318:446])), ("made with", s(pvd[446:574])),
            ("boot", " + ".join(dict.fromkeys(plats)) if plats else "not bootable"),
            ("USB hybrid", "yes (can be written to a USB stick with dd)" if mbr[510:512] == b"\x55\xaa" else "no (disc only, unless the tool converts it)")]
    extras = [{2: "Joliet (long Windows names)"}.get(d[0], "") for d in descs if d[0] == 2]
    if extras:
        rows.append(("extensions", ", ".join(x for x in extras if x)))
    if blocks * bsize > p.stat().st_size:
        rows.append(("! warning", "the file is smaller than the volume: the download is incomplete"))
    return table(rows)

def _hav(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * 6371008.8 * math.asin(math.sqrt(h))

@tool("debris", "debris", "Broken links and empty folders", "file", "Symlinks that point nowhere and folders with nothing in them",
      folder("folder", "Folder"))
def debris(folder):
    root = directory(folder)
    broken, empty, seen = [], [], 0
    for base, dirs, names in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv", "__pycache__")]
        for name in names + dirs:
            p = Path(base, name)
            seen += 1
            if p.is_symlink() and not p.exists():
                broken.append((str(p.relative_to(root)), os.readlink(p)))
        if not names and not dirs and Path(base) != root and not os.listdir(base):
            empty.append(str(Path(base).relative_to(root)))
    out = f"{seen} entries checked\n\n"
    out += f"Broken links ({len(broken)})\n" + (table(broken[:200], ("link", "points to")) if broken else "none")
    out += f"\n\nEmpty folders ({len(empty)})\n" + ("\n".join(sorted(empty)[:200]) if empty else "none")
    return out

@tool("git-heavy", "boulders", "Heaviest files in git history", "file", "The biggest files ever committed, even deleted ones that still bloat the clone",
      folder("folder", "Repository folder"), line("top", "How many", "20"))
def git_heavy(folder, top):
    d = directory(folder)
    n = number(top, "How many", 1, 500)
    if not shutil.which("git"):
        raise ToolError("git is not installed")
    objs = subprocess.run(["git", "-C", str(d), "rev-list", "--objects", "--all"], capture_output=True, text=True, timeout=120)
    if objs.returncode:
        raise ToolError(objs.stderr.strip().splitlines()[0] if objs.stderr.strip() else "Not a git repository")
    sizes = subprocess.run(["git", "-C", str(d), "cat-file", "--batch-check=%(objecttype) %(objectname) %(objectsize) %(rest)"],
                           input=objs.stdout, capture_output=True, text=True, timeout=300)
    blobs = []
    for ln in sizes.stdout.splitlines():
        kind, sha, nbytes, *rest = ln.split(" ", 3)
        if kind == "blob":
            blobs.append((int(nbytes), sha[:10], rest[0] if rest else "?"))
    if not blobs:
        return "No files in the history"
    tracked = set(subprocess.run(["git", "-C", str(d), "ls-files"], capture_output=True, text=True, timeout=60).stdout.splitlines())
    blobs.sort(reverse=True)
    rows = [(size(b), sha, name, "" if name in tracked else "gone from HEAD") for b, sha, name in blobs[:n]]
    total = sum(b for b, _, _ in blobs)
    return f"{len(blobs)} file versions, {size(total)} before compression\n\n" + table(rows, ("size", "blob", "path", ""))

@tool("scripts", "lectern", "Script check", "file", "Shell, Python and other scripts in a folder: shebang, missing interpreter, executable bit, Windows line endings, no set -e",
      folder("folder", "Folder"))
def scripts(folder):
    root = directory(folder)
    exts = {".sh", ".bash", ".zsh", ".py", ".rb", ".pl", ".fish", ".lua", ".js"}
    posix = os.name != "nt"
    rows, checked = [], 0
    for base, dirs, names in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv", "venv", "__pycache__", "target")]
        for n in names:
            fp = Path(base, n)
            try:
                if fp.is_symlink() or fp.stat().st_size > 2_000_000:
                    continue
                with fp.open("rb") as fh:
                    head = fh.read(4096)
            except OSError:
                continue
            bang = head.startswith(b"#!")
            if not bang and fp.suffix.lower() not in exts:
                continue
            checked += 1
            problems = []
            first = head.split(b"\n", 1)[0].decode(errors="replace").rstrip("\r")
            execable = posix and os.access(fp, os.X_OK)
            if bang:
                parts = first[2:].split()
                prog = parts[1] if parts and parts[0].endswith("/env") and len(parts) > 1 else (parts[0] if parts else "")
                if posix and prog and not (Path(prog).exists() if prog.startswith("/") else shutil.which(prog)):
                    problems.append(f"interpreter {prog} not found")
                if posix and not execable:
                    problems.append("not executable")
            elif execable:
                problems.append("executable but no #! line")
            if b"\r\n" in head:
                problems.append("CRLF line endings")
            if re.search(r"\b(ba|z)?sh\b", first) and not re.search(rb"^\s*set\s+-[a-zA-Z]*e", head, re.M):
                problems.append("no set -e")
            if problems:
                rows.append((str(fp.relative_to(root)), first[:40] or "–", "; ".join(problems)))
            if checked >= 20_000:
                break
    if not checked:
        return "No scripts in this folder"
    out = table([("scripts", checked), ("with findings", len(rows))])
    if rows:
        out += "\n\n" + table(sorted(rows)[:300], ("script", "first line", "findings"))
    return out

WIN_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}

def _bad_name(name: str) -> str:
    n = name.replace("\\", "/")
    if n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        return "absolute path: extracts outside the target folder"
    if ".." in n.split("/"):
        return "'..' in the path: extracts outside the target folder (zip slip)"
    return ""

@tool("archive-audit", "tripwire", "Archive audit", "file", "Checks a zip or tar before extracting: path traversal (zip slip), links pointing out, zip bombs, encrypted and setuid entries",
      path("path", "Zip or tar file"))
def archive_audit(path):
    p = file(path)
    entries = []
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            for i in z.infolist():
                mode = i.external_attr >> 16
                link = z.read(i).decode(errors="replace") if stat.S_ISLNK(mode) and i.file_size < 4096 else ""
                entries.append((i.filename, i.file_size, i.compress_size, link, bool(i.flag_bits & 1), bool(mode & 0o6000), ""))
        kind = "zip"
    elif tarfile.is_tarfile(p):
        with tarfile.open(p) as t:
            for m in t.getmembers():
                other = "device or fifo" if m.isdev() else ""
                entries.append((m.name, m.size, m.size, m.linkname if m.issym() or m.islnk() else "", False, bool(m.mode & 0o6000), other))
        kind = "tar"
    else:
        raise ToolError("Not a zip or tar archive")
    issues = []
    for name, _size, _packed, link, encrypted, setid, other in entries:
        if why := _bad_name(name):
            issues.append((name, why))
        if link.startswith("/") or re.match(r"^[A-Za-z]:", link):
            issues.append((name, f"link to {link}: absolute link, points outside the target folder"))
        elif link and ".." in link.replace("\\", "/").split("/"):
            issues.append((name, f"link to {link}: points outside the target folder"))
        if encrypted:
            issues.append((name, "encrypted entry"))
        if setid:
            issues.append((name, "setuid/setgid bit"))
        if other:
            issues.append((name, other))
    total = sum(e[1] for e in entries)
    ratio = total / max(1, p.stat().st_size)
    dups = [n for n, c in Counter(e[0] for e in entries).items() if c > 1]
    issues += [(n, "appears more than once: the last copy overwrites the first") for n in dups[:20]]
    if ratio > 100 or total > 10 * 1024 ** 3:
        issues.append(("(whole archive)", f"unpacks to {size(total)}, {ratio:.0f}× its size: possible zip bomb"))
    if len(entries) > 100_000:
        issues.append(("(whole archive)", f"{len(entries)} entries: may exhaust inodes"))
    head = table([("type", kind), ("entries", len(entries)), ("packed", size(p.stat().st_size)), ("unpacked", size(total)), ("ratio", f"{ratio:.1f}×")])
    return head + "\n\n" + (table(issues[:200], ("entry", "problem")) if issues else "Nothing dangerous found: safe to extract")

@tool("env-example", "silhouette", "Env example", "generate", "Turns a .env into a .env.example: same keys, comments and order, secret values removed",
      path("path", ".env file"))
def env_example(path):
    p = file(path, 5_000_000)
    secret = re.compile(r"KEY|SECRET|TOKEN|PASS|PWD|PIN|AUTH|CRED|PRIVATE|SALT|DSN|URL|URI", re.I)
    out, kept, cleared = [], 0, 0
    for ln in p.read_text(errors="replace").splitlines():
        m = re.match(r"(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.]*)(\s*=\s*)(.*)$", ln)
        if not m:
            out.append(ln)
            continue
        value = _env_value(m.group(4))
        safe = not secret.search(m.group(2)) and re.fullmatch(r"true|false|yes|no|on|off|\d{1,5}|debug|info|warn|warning|error|development|production|test", value, re.I)
        out.append(f"{m.group(1)}{m.group(2)}{m.group(3)}{value if safe else ''}")
        kept += bool(safe and value)
        cleared += bool(value) and not safe
    if not kept + cleared and not any(re.match(r"\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=", x) for x in out):
        raise ToolError(f"{p.name} has no KEY=value lines: not an env file")
    return "\n".join(out) + f"\n\n# {cleared} values removed, {kept} harmless defaults kept (flags, ports, log levels). Save as .env.example"

def _env_value(raw: str) -> str:
    v = raw.strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else re.sub(r"\s+#.*$", "", v)


CARVE_SIGS = [
    (b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF8", "GIF"), (b"%PDF-", "PDF"),
    (b"PK\x03\x04", "ZIP/Office"), (b"Rar!\x1a\x07", "RAR"), (b"\x1f\x8b\x08", "gzip"), (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"), (b"7z\xbc\xaf\x27\x1c", "7-Zip"), (b"\x7fELF", "ELF"), (b"OggS", "Ogg"),
    (b"ID3", "MP3"), (b"RIFF", "RIFF/WAV/AVI"), (b"SQLite format 3\x00", "SQLite"), (b"\x1a\x45\xdf\xa3", "Matroska"),
    (b"BM", "BMP"), (b"\x25\x21PS", "PostScript"), (b"-----BEGIN", "PEM"),
]


@tool("carve", "dredge", "Carve embedded files", "file",
      "Scan a file for other files hidden or appended inside it by their magic headers — a pure-Python binwalk for when a download looks too big or odd",
      path("path", "File"))
def carve(path):
    p = file(path, 200_000_000)
    data = p.read_bytes()
    hits = []
    for sig, name in CARVE_SIGS:
        start = 0
        while True:
            i = data.find(sig, start)
            if i < 0:
                break
            hits.append((i, name, len(sig)))
            start = i + 1
            if len(hits) > 5000:
                break
    hits.sort()
    inside = [(o, n) for o, n, _ in hits if o > 0]
    rows = [(f"0x{o:x}", f"{o}", n) for o, n, _ in hits[:200]]
    note = (f"\n\n! {len(inside)} signatures past the start: this file may have other files appended or embedded. "
            "Pull them out with binwalk -e, or dd skip=<offset>." if inside else
            "\n\nOnly the header at offset 0 matched: nothing obvious is embedded.")
    return f"{len(hits)} known signatures in {p.name} ({size(len(data))})\n\n" + table(rows, ("offset", "decimal", "type")) + note


@tool("lsb-stego", "undertone", "LSB steganography", "file",
      "Pull the least-significant bits out of an image's pixels and show any hidden text — the most common way data is smuggled in pictures (CTFs, exfiltration)",
      path("path", "Image (PNG/BMP)"), choice("bits", "Bits per channel", "1", "2"))
def lsb_stego(path, bits):
    from PIL import Image
    p = file(path, 80_000_000)
    try:
        img = Image.open(p).convert("RGB")
    except Exception:
        raise ToolError("Could not open the image (use a PNG or BMP; lossy JPEG destroys LSB data)") from None
    n = int(bits)
    mask = (1 << n) - 1
    out = bytearray()
    acc = count = 0
    for px in img.getdata():
        for ch in px:
            acc = (acc << n) | (ch & mask)
            count += n
            if count >= 8:
                count -= 8
                out.append((acc >> count) & 0xff)
        if len(out) > 20000:
            break
    text = out.split(b"\x00", 1)[0] if b"\x00" in out[:2000] else bytes(out[:2000])
    try:
        decoded = text.decode("utf-8")
        printable = sum(c.isprintable() or c in "\n\t " for c in decoded) / max(len(decoded), 1)
    except UnicodeDecodeError:
        decoded, printable = "", 0
    if printable > 0.85 and len(decoded.strip()) > 3:
        return f"Hidden text found in the {n}-bit LSB plane:\n\n{decoded[:1000]}"
    return (f"No clear text in the {n}-bit LSB plane (tried RGB order). First bytes as hex:\n\n{bytes(out[:48]).hex(' ')}\n\n"
            "Hidden data may use another channel order, a password, or a tool like steghide. Check the alpha channel too.")


@tool("file-type", "augur", "True file type", "file",
      "Identify what a file really is from its magic bytes on disk, and warn when that disagrees with its extension — the trick behind disguised uploads",
      path("path", "File"))
def file_type(path):
    from .encoding import MAGIC
    p = file(path)
    head = p.read_bytes()[:32] if p.stat().st_size else b""
    hits = [name for sig, name in MAGIC if head.startswith(sig) or (sig == b"ftyp" and head[4:8] == b"ftyp")]
    if not hits:
        try:
            head.decode("utf-8")
            hits = ["UTF-8 text"]
        except UnicodeDecodeError:
            hits = ["unknown binary"]
    by_ext = mimetypes.guess_type(p.name)[0] or "none"
    rows = [("name", p.name), ("by content", hits[0]), ("by extension", f"{p.suffix or '(none)'} → {by_ext}"),
            ("first bytes", head[:12].hex(" "))]
    ext_fam = {"PNG image": "png", "JPEG image": "jpg jpeg", "PDF document": "pdf", "GIF image": "gif",
               "ZIP / Office / JAR / APK": "zip docx xlsx pptx jar apk", "ELF executable (Linux)": "", "SQLite database": "db sqlite"}
    fam = ext_fam.get(hits[0])
    warn = ""
    if fam and p.suffix and p.suffix.lower().lstrip(".") not in fam.split():
        warn = f"\n\n! The content is {hits[0]} but the extension is {p.suffix}: this file is disguised."
    return table(rows) + warn


@tool("eml", "postmortem", "Email (.eml) analysis", "file",
      "Open a saved .eml message: the headers, the Received hop chain, SPF/DKIM/DMARC results, and every attachment with its SHA-256 and the links in the body",
      path("path", "Email .eml file"))
def eml(path):
    import email
    from email import policy
    p = file(path, 50_000_000)
    msg = email.message_from_bytes(p.read_bytes(), policy=policy.default)
    rows = [(h, str(msg[h])[:90]) for h in ("From", "To", "Subject", "Date", "Return-Path", "Reply-To") if msg[h]]
    received = msg.get_all("Received", [])
    auth = msg.get_all("Authentication-Results", [])
    atts, body_text = [], ""
    for part in msg.walk():
        fn = part.get_filename()
        if fn:
            payload = part.get_payload(decode=True) or b""
            atts.append((fn[:40], size(len(payload)), hashlib.sha256(payload).hexdigest()[:16]))
        elif part.get_content_type() == "text/plain" and not fn:
            try:
                body_text += part.get_content()
            except Exception:
                pass
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>)]+", body_text)))[:30]
    out = [table(rows, ("header", "value"))]
    out.append(f"Received hops: {len(received)}" + (f" (first relay: {received[-1].split(';')[0][:70]})" if received else ""))
    if auth:
        flags = re.findall(r"(spf|dkim|dmarc)=(\w+)", " ".join(auth), re.I)
        out.append("Authentication: " + ", ".join(f"{k.lower()}={v}" for k, v in flags) if flags else "Authentication header present")
        if any(v.lower() in ("fail", "softfail", "none") for _, v in flags):
            out.append("! one of SPF/DKIM/DMARC did not pass: treat the sender with suspicion")
    if atts:
        out.append("Attachments\n" + table(atts, ("name", "size", "sha256")))
    if urls:
        out.append("Links in the body\n" + "\n".join(urls))
    return "\n\n".join(out)


@tool("dir-hashes", "quorum", "Hash a folder", "file",
      "SHA-256 every file in a folder to make a manifest you can keep and compare later — a baseline for spotting tampering",
      folder("path", "Folder"), choice("algo", "Hash", "sha256", "sha1", "md5", "blake2b"))
def dir_hashes(path, algo):
    root = directory(path)
    files = sorted(f for f in root.rglob("*") if f.is_file() and not f.is_symlink())
    if not files:
        return f"No files under {root}"
    rows, total = [], 0
    for f in files[:20000]:
        try:
            h = hashlib.new(algo)
            with f.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            rows.append((h.hexdigest(), str(f.relative_to(root))))
            total += f.stat().st_size
        except OSError:
            rows.append(("(unreadable)", str(f.relative_to(root))))
    head = f"{len(rows)} files, {size(total)}, {algo}"
    body = "\n".join(f"{h}  {name}" for h, name in rows)
    tail = f"\n… and {len(files) - 20000} more" if len(files) > 20000 else ""
    return f"{head}\n\n{body}{tail}"


SENSITIVE_PATHS = ("/etc", "/root", "/home", "/.ssh", "/proc", "/sys", "/boot", "/var")


@tool("symlinks", "tendril", "Symlink audit", "file",
      "List the symbolic links in a folder and flag the ones that escape it or point at sensitive system paths — a common trick for breaking out of a directory",
      folder("path", "Folder"))
def symlinks(path):
    root = directory(path).resolve()
    rows, issues = [], []
    for f in root.rglob("*"):
        if not f.is_symlink():
            continue
        target = os.readlink(f)
        try:
            resolved = f.resolve(strict=False)
        except OSError:
            resolved = Path(target)
        broken = not resolved.exists()
        escapes = root not in resolved.parents and resolved != root
        rows.append((str(f.relative_to(root)), target[:50], "broken" if broken else "escapes" if escapes else "ok"))
        if escapes and any(str(resolved).startswith(s) for s in SENSITIVE_PATHS):
            issues.append(f"✗ {f.relative_to(root)} → {resolved} (points into a sensitive path)")
        elif escapes:
            issues.append(f"! {f.relative_to(root)} → {resolved} (leaves the folder)")
    if not rows:
        return f"No symbolic links under {root}"
    return table(rows, ("link", "target", "state")) + "\n\n" + ("\n".join(issues[:40]) if issues else "✓ No links escape the folder")


@tool("sqlite-tables", "archivist", "SQLite overview", "file",
      "List the tables in a SQLite database with their row counts and columns — a quick map of an app database, a browser profile or a messaging store",
      path("path", "SQLite file"))
def sqlite_tables(path):
    import sqlite3
    p = file(path, 500_000_000)
    with open(p, "rb") as fh:
        if fh.read(16) != b"SQLite format 3\x00":
            raise ToolError("This is not a SQLite 3 database")
    con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    try:
        names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        rows = []
        for t in names:
            try:
                n = con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            except sqlite3.DatabaseError:
                n = "?"
            cols = [c[1] for c in con.execute(f'PRAGMA table_info("{t}")')]
            rows.append((t, str(n), ", ".join(cols)[:60]))
    finally:
        con.close()
    if not rows:
        return "No tables in this database."
    return f"{len(rows)} tables\n\n" + table(rows, ("table", "rows", "columns"))


@tool("file-times", "horology", "File timestamps", "file",
      "The modified, accessed and changed times of a file, and a flag for timestamps in the future or out of order — a sign of tampering (timestomping)",
      path("path", "File"))
def file_times(path):
    from datetime import datetime
    p = file(path, 10_000_000_000)
    st = os.stat(p)
    now = datetime.now().timestamp()
    rows = [("modified (mtime)", datetime.fromtimestamp(st.st_mtime).isoformat(sep=" ", timespec="seconds")),
            ("accessed (atime)", datetime.fromtimestamp(st.st_atime).isoformat(sep=" ", timespec="seconds")),
            ("changed (ctime)", datetime.fromtimestamp(st.st_ctime).isoformat(sep=" ", timespec="seconds"))]
    issues = []
    if st.st_mtime > now + 86400:
        issues.append("! modified time is in the future")
    if st.st_ctime > now + 86400:
        issues.append("! changed time is in the future")
    if st.st_mtime < st.st_ctime - 86400 * 365 * 20:
        issues.append("! modified time is long before the inode-change time")
    return table(rows) + ("\n\n" + "\n".join(issues) if issues else "\n\nNothing obviously tampered.")


@tool("file-base64", "strongbox", "File to Base64", "file",
      "Base64-encode a whole file, and build a data: URI for it — for embedding an image in HTML/CSS or moving a small file as text",
      path("path", "File"))
def file_base64(path):
    p = file(path, 5_000_000)
    raw = p.read_bytes()
    b64 = base64.b64encode(raw).decode()
    mime = mimetypes.guess_type(str(p))[0] or "application/octet-stream"
    out = f"{len(raw)} bytes, {mime}\n\n{b64}"
    if len(b64) < 4000:
        out += f"\n\ndata URI:\ndata:{mime};base64,{b64}"
    return out


@tool("office-meta", "colophon", "Office document metadata", "file",
      "Pull the hidden metadata out of a Word, Excel or PowerPoint file — author, last editor, company, and the create and edit times stored inside the .docx/.xlsx/.pptx",
      path("path", "Office file"))
def office_meta(path):
    import zipfile
    p = file(path, 200_000_000)
    if not zipfile.is_zipfile(p):
        raise ToolError("Not a modern Office file (.docx/.xlsx/.pptx are ZIP containers)")
    fields = {"dc:creator": "author", "cp:lastModifiedBy": "last edited by", "dcterms:created": "created",
              "dcterms:modified": "modified", "cp:revision": "revision", "dc:title": "title"}
    app_fields = {"Company": "company", "Application": "application", "AppVersion": "app version", "TotalTime": "editing minutes"}
    rows = []
    with zipfile.ZipFile(p) as z:
        names = z.namelist()
        for part, mapping in (("docProps/core.xml", fields), ("docProps/app.xml", app_fields)):
            if part in names:
                xml = z.read(part).decode(errors="replace")
                for tag, label in mapping.items():
                    m = re.search(rf"<{tag}[^>]*>([^<]*)</{tag}>", xml)
                    if m and m[1].strip():
                        rows.append((label, m[1].strip()))
    if not rows:
        return "No metadata found in this document."
    return table(rows, ("field", "value"))


def _read_text(p: Path, limit: int = 50_000_000) -> str:
    fp = file(str(p), limit)
    return fp.read_text(encoding="utf-8", errors="replace")


@tool("line-count", "ruler", "Line and word count", "file",
      "Count the lines, words, characters and bytes in a text file, and the longest line",
      path("path", "File"))
def line_count(path):
    p = file(path, 50_000_000)
    raw = p.read_bytes()
    text_s = raw.decode("utf-8", errors="replace")
    lines = text_s.splitlines()
    longest = max((len(ln) for ln in lines), default=0)
    rows = [("lines", len(lines)), ("words", len(text_s.split())),
            ("characters", len(text_s)), ("bytes", len(raw)), ("longest line", longest)]
    return table(rows)


@tool("head-tail", "peek", "First or last lines", "file",
      "Show the first or last N lines of a text file",
      path("path", "File"), choice("end", "End", "head", "tail"), line("n", "Lines", "10"))
def head_tail(path, end, n):
    count = number(n, "lines", 1, 100000)
    lines = _read_text(Path(path)).splitlines()
    chosen = lines[:count] if end == "head" else lines[-count:]
    return "\n".join(chosen)


@tool("find-text", "ferret", "Search in a file", "file",
      "Find a regular expression in a text file and show the matching lines with their numbers",
      path("path", "File"), line("pattern", "Regex"), choice("case", "Case", "sensitive", "ignore"))
def find_text(path, pattern, case):
    pat = required(pattern, "pattern")
    try:
        rx = re.compile(pat, 0 if case == "sensitive" else re.IGNORECASE)
    except re.error as e:
        raise ToolError(f"Bad regex: {e}") from None
    hits = []
    for i, ln in enumerate(_read_text(Path(path)).splitlines(), 1):
        if rx.search(ln):
            hits.append(f"{i}: {ln}")
        if len(hits) >= 1000:
            hits.append("… (stopped at 1000 matches)")
            break
    if not hits:
        return "No matches"
    return f"{len(hits)} matching lines\n\n" + "\n".join(hits)


@tool("largest-files", "titan", "Largest files", "file",
      "List the biggest files under a folder, recursively",
      folder("path", "Folder"), line("n", "How many", "15"))
def largest_files(path, n):
    root = directory(path)
    count = number(n, "how many", 1, 1000)
    files = []
    for f in root.rglob("*"):
        try:
            if f.is_file() and not f.is_symlink():
                files.append((f.stat().st_size, f))
        except OSError:
            continue
    files.sort(reverse=True)
    rows = [(size(sz), str(f.relative_to(root))) for sz, f in files[:count]]
    if not rows:
        return f"No files under {root}"
    return table(rows, ("size", "file"))


@tool("empty-files", "void", "Empty files and folders", "file",
      "Find zero-byte files and empty directories under a folder",
      folder("path", "Folder"))
def empty_files(path):
    root = directory(path)
    empty_f, empty_d = [], []
    for f in root.rglob("*"):
        try:
            if f.is_symlink():
                continue
            if f.is_file() and f.stat().st_size == 0:
                empty_f.append(str(f.relative_to(root)))
            elif f.is_dir() and not any(f.iterdir()):
                empty_d.append(str(f.relative_to(root)) + "/")
        except OSError:
            continue
    out = []
    if empty_f:
        out.append(f"{len(empty_f)} empty files:\n" + "\n".join(empty_f[:200]))
    if empty_d:
        out.append(f"{len(empty_d)} empty folders:\n" + "\n".join(empty_d[:200]))
    return "\n\n".join(out) if out else "No empty files or folders"


@tool("duplicate-names", "doppel", "Same name, different folders", "file",
      "Find files that share a name across different folders — a common source of confusion",
      folder("path", "Folder"))
def duplicate_names(path):
    root = directory(path)
    by_name = defaultdict(list)
    for f in root.rglob("*"):
        if f.is_file() and not f.is_symlink():
            by_name[f.name].append(str(f.relative_to(root)))
    dupes = {k: v for k, v in by_name.items() if len(v) > 1}
    if not dupes:
        return "No duplicate file names"
    out = []
    for name in sorted(dupes)[:100]:
        out.append(f"{name} ({len(dupes[name])}):\n  " + "\n  ".join(sorted(dupes[name])))
    return f"{len(dupes)} names appear in more than one place\n\n" + "\n\n".join(out)


@tool("path-split", "breadcrumb", "Break down a path", "file",
      "Split a file path into its folder, name, stem, extensions and components — no disk access",
      line("path", "Path", "/home/user/archive.tar.gz"))
def path_split(path):
    p = Path(required(path, "path"))
    rows = [("directory", str(p.parent)), ("name", p.name), ("stem", p.stem),
            ("suffix", p.suffix or "(none)"), ("all suffixes", "".join(p.suffixes) or "(none)"),
            ("parts", " / ".join(p.parts)), ("absolute", str(p.is_absolute()))]
    return table(rows)


@tool("glob-match", "stencil", "Test a glob pattern", "file",
      "Check whether a path matches a shell glob pattern (e.g. **/*.py) — no disk access",
      line("path", "Path", "src/ego/app.py"), line("pattern", "Glob", "src/**/*.py"))
def glob_match(path, pattern):
    p = required(path, "path")
    pat = required(pattern, "pattern")
    i, out = 0, ["^"]
    while i < len(pat):
        c = pat[i]
        if pat[i:i + 2] == "**":
            out.append(".*")
            i += 3 if pat[i:i + 3] == "**/" else 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    out.append("$")
    matched = bool(re.match("".join(out), p))
    return f"{'MATCH' if matched else 'no match'}\npath:    {p}\npattern: {pat}"


@tool("dir-tree", "branches", "Folder tree", "file",
      "Draw an ASCII tree of a folder down to a given depth",
      folder("path", "Folder"), line("depth", "Max depth", "3"))
def dir_tree(path, depth):
    root = directory(path)
    maxd = number(depth, "depth", 1, 20)
    lines = [root.name + "/"]
    count = [0]

    def walk(d, prefix, level):
        if level > maxd or count[0] > 2000:
            return
        try:
            entries = sorted(d.iterdir(), key=lambda x: (x.is_file(), x.name.lower()))
        except OSError:
            return
        for i, e in enumerate(entries):
            last = i == len(entries) - 1
            count[0] += 1
            if count[0] > 2000:
                lines.append(prefix + "… (truncated)")
                return
            branch = "└── " if last else "├── "
            lines.append(prefix + branch + e.name + ("/" if e.is_dir() and not e.is_symlink() else ""))
            if e.is_dir() and not e.is_symlink():
                walk(e, prefix + ("    " if last else "│   "), level + 1)

    walk(root, "", 1)
    return "\n".join(lines)


@tool("frontmatter", "preface", "Read frontmatter", "file",
      "Extract the YAML (---) or TOML (+++) frontmatter block from the top of a Markdown file",
      path("path", "Markdown file"))
def frontmatter(path):
    text_s = _read_text(Path(path), 20_000_000)
    for fence in ("---", "+++"):
        if text_s.startswith(fence + "\n") or text_s.startswith(fence + "\r\n"):
            rest = text_s[len(fence):].lstrip("\r\n")
            end = rest.find("\n" + fence)
            if end != -1:
                block = rest[:end].strip("\r\n")
                kind = "YAML" if fence == "---" else "TOML"
                keys = re.findall(r"^([A-Za-z0-9_.-]+)\s*[:=]", block, re.M)
                return f"{kind} frontmatter, {len(keys)} top-level keys\n\n{block}"
    return "No frontmatter block at the top of the file"


@tool("long-lines", "overflow", "Overly long lines", "file",
      "List the lines in a file longer than a width limit — a quick lint for style rules",
      path("path", "File"), line("width", "Max width", "100"))
def long_lines(path, width):
    w = number(width, "width", 1, 10000)
    hits = [(i, len(ln)) for i, ln in enumerate(_read_text(Path(path)).splitlines(), 1) if len(ln) > w]
    if not hits:
        return f"No lines longer than {w} characters"
    rows = [(str(i), str(length)) for i, length in hits[:500]]
    return f"{len(hits)} lines over {w} characters\n\n" + table(rows, ("line", "length"))


@tool("indent-detect", "plumbline", "Detect indentation", "file",
      "Work out whether a source file uses tabs or spaces, and the common indent width",
      path("path", "File"))
def indent_detect(path):
    lines = _read_text(Path(path)).splitlines()
    tabs, space_widths = 0, Counter()
    for ln in lines:
        if ln[:1] == "\t":
            tabs += 1
        elif ln[:1] == " ":
            lead = len(ln) - len(ln.lstrip(" "))
            if lead:
                space_widths[lead] += 1
    if not tabs and not space_widths:
        return "No indentation found"
    style = "tabs" if tabs > sum(space_widths.values()) else "spaces"
    from math import gcd
    unit = 0
    for w in space_widths:
        unit = gcd(unit, w)
    rows = [("style", style), ("tab-indented lines", tabs),
            ("space-indented lines", sum(space_widths.values())),
            ("likely indent width", unit or "n/a (tabs)")]
    return table(rows)


@tool("sums-verify", "notarize", "Verify checksum list", "file",
      "Check every file listed in a SHA256SUMS / MD5SUMS / BSD-style checksum file next to it — OK, FAILED or missing",
      path("sums", "Checksum file"))
def sums_verify(sums):
    p = file(sums, 10_000_000)
    algos = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
    rows, bad = [], 0
    for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        m = re.match(r"^(MD5|SHA1|SHA256|SHA512) \((.+)\) = ([0-9a-fA-F]+)$", ln)
        if m:
            algo, name, want = m.group(1).lower(), m.group(2), m.group(3).lower()
        elif m := re.match(r"^([0-9a-fA-F]{32,128}) [ *](.+)$", ln):
            want, name = m.group(1).lower(), m.group(2)
            algo = algos.get(len(want))
        else:
            continue
        if not algo:
            rows.append((name, "?", "unknown hash length"))
            continue
        target = (p.parent / name).resolve()
        if not target.is_file():
            rows.append((name, algo, "MISSING"))
            bad += 1
            continue
        h = hashlib.new(algo)
        with target.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        ok = h.hexdigest() == want
        bad += not ok
        rows.append((name, algo, "OK" if ok else "FAILED"))
    if not rows:
        raise ToolError("No checksum lines found")
    return f"{len(rows) - bad} OK, {bad} failed or missing\n\n" + table(rows, ("file", "hash", "result"))


@tool("requirements-audit", "quartermaster", "requirements.txt audit", "file",
      "Find unpinned, duplicated, URL/git and editable packages and risky extra index URLs in a pip requirements file",
      path("req", "requirements.txt"))
def requirements_audit(req):
    raw = file(req, 5_000_000).read_text(encoding="utf-8", errors="replace").replace("\\\n", " ")
    rows, seen, pinned, total, hashed = [], {}, 0, 0, 0
    for ln in raw.splitlines():
        ln = ln.split(" #")[0].strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith(("--extra-index-url", "--index-url", "-i ")):
            risk = "extra index: a public package with the same name can win (dependency confusion)" if "extra" in ln else "custom index"
            rows.append((ln.split()[0], risk))
            continue
        if ln.startswith(("-r", "-c", "--requirement", "--constraint")):
            rows.append((ln, "includes another file — audit it too"))
            continue
        total += 1
        hashed += "--hash=" in ln
        if ln.startswith(("-e", "--editable")):
            rows.append((ln[:60], "editable install"))
            continue
        if re.search(r"(git\+|https?://|file:)", ln):
            rows.append((ln[:60], "installs from a URL, not the index"))
            continue
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)", ln)
        if not m:
            continue
        name = re.sub(r"[-_.]+", "-", m.group(1)).lower()
        spec = m.group(3).split(";")[0].split("--hash")[0].strip()
        if name in seen:
            rows.append((m.group(1), f"listed twice (also as {seen[name]})"))
        seen[name] = m.group(1)
        if re.match(r"===?\s*[\w.]+$", spec):
            pinned += 1
        elif not spec:
            rows.append((m.group(1), "no version: any release installs"))
        else:
            rows.append((m.group(1), f"range only ({spec}): builds are not reproducible"))
    if hashed and hashed < total:
        rows.append(("--hash", f"only {hashed} of {total} lines have hashes: pip --require-hashes will fail"))
    head = f"{total} packages, {pinned} pinned with ==\n\n"
    return head + (table(rows, ("line", "finding")) if rows else "No findings")


@tool("package-json-audit", "steward", "package.json audit", "file",
      "Install-time scripts, curl-pipe-shell scripts and loose, URL or git dependencies in a Node package.json",
      path("pkg", "package.json"))
def package_json_audit(pkg):
    try:
        data = json.loads(file(pkg, 5_000_000).read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ToolError(f"Not valid JSON: {e}") from None
    if not isinstance(data, dict):
        raise ToolError("package.json must be an object")
    rows = []
    for k, v in (data.get("scripts") or {}).items():
        if k in ("preinstall", "install", "postinstall", "prepare"):
            rows.append((f"scripts.{k}", f"runs on npm install: {str(v)[:50]}"))
        if re.search(r"(curl|wget)[^|]*\|\s*(ba|z)?sh", str(v)):
            rows.append((f"scripts.{k}", "downloads and pipes into a shell"))
    count = 0
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, ver in (data.get(section) or {}).items():
            count += 1
            v = str(ver).strip()
            if v in ("", "*", "latest", "x"):
                rows.append((name, f"{section}: any version ({v or 'empty'})"))
            elif re.match(r"(git\+|git:|github:|https?:|file:|link:)", v) or re.match(r"^[\w-]+/[\w.-]+(#.*)?$", v):
                rows.append((name, f"{section}: from URL/git, skips the registry ({v[:40]})"))
            elif v.startswith(">") and "<" not in v:
                rows.append((name, f"{section}: open-ended range {v}"))
            elif re.match(r"\^0\.", v):
                rows.append((name, f"{section}: ^0.x allows breaking minor updates"))
    head = f"{data.get('name', '?')} {data.get('version', '')} · {count} dependencies\n\n"
    return head + (table(rows, ("where", "finding")) if rows else "No findings")
