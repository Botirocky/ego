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


@tool("palette", "palette", "Image palette", "file", "Size, mode and the dominant colors of an image with their share", path("path", "Image"),
      line("colors", "Colors", "8"))
def palette(path, colors):
    from PIL import Image, UnidentifiedImageError

    p = file(path, 200_000_000)
    n = number(colors, "Colors", 2, 24)
    try:
        im = Image.open(p)
        im.load()
    except UnidentifiedImageError:
        raise ToolError("This file cannot be opened as an image") from None
    small = im.convert("RGB")
    small.thumbnail((200, 200))
    q = small.quantize(colors=n, method=Image.Quantize.MEDIANCUT)
    pal = q.getpalette()
    counts = sorted(q.getcolors(), reverse=True)
    total = sum(c for c, _ in counts)
    rows = [(f"#{pal[i * 3]:02x}{pal[i * 3 + 1]:02x}{pal[i * 3 + 2]:02x}", f"{100 * c / total:.1f}%", "█" * max(1, round(40 * c / total)))
            for c, i in counts]
    return f"{im.format} {im.width}×{im.height} {im.mode}, {size(p.stat().st_size)}\n\n" + table(rows, ("color", "share", ""))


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


@tool("code-lines", "volume", "Lines of code", "file", "Files, lines, blank and comment lines per language in a folder",
      folder("folder", "Folder"))
def code_lines(folder):
    langs = {".py": ("Python", "#"), ".rs": ("Rust", "//"), ".js": ("JavaScript", "//"), ".ts": ("TypeScript", "//"),
             ".tsx": ("TypeScript", "//"), ".jsx": ("JavaScript", "//"), ".c": ("C", "//"), ".h": ("C", "//"), ".cpp": ("C++", "//"),
             ".go": ("Go", "//"), ".rb": ("Ruby", "#"), ".php": ("PHP", "//"), ".java": ("Java", "//"), ".kt": ("Kotlin", "//"),
             ".sh": ("Shell", "#"), ".lua": ("Lua", "--"), ".html": ("HTML", "<!--"), ".css": ("CSS", "/*"), ".scss": ("CSS", "//"),
             ".sql": ("SQL", "--"), ".md": ("Markdown", ""), ".toml": ("TOML", "#"), ".yml": ("YAML", "#"), ".yaml": ("YAML", "#"),
             ".json": ("JSON", ""), ".swift": ("Swift", "//"), ".cs": ("C#", "//"), ".zig": ("Zig", "//"), ".asm": ("Assembly", ";")}
    skip = {".git", "node_modules", ".venv", "venv", "target", "dist", "build", "__pycache__", ".next", ".cache"}
    stats = defaultdict(lambda: [0, 0, 0, 0])
    for root, dirs, files in os.walk(directory(folder)):
        dirs[:] = [x for x in dirs if x not in skip]
        for name in files:
            lang = langs.get(Path(name).suffix.lower())
            if not lang:
                continue
            try:
                lines = Path(root, name).read_text(errors="ignore").splitlines()
            except OSError:
                continue
            s = stats[lang[0]]
            s[0] += 1
            s[1] += len(lines)
            s[2] += sum(1 for ln in lines if not ln.strip())
            s[3] += sum(1 for ln in lines if lang[1] and ln.lstrip().startswith(lang[1]))
    if not stats:
        return "No source files found"
    rows = sorted(((k, *v, v[1] - v[2] - v[3]) for k, v in stats.items()), key=lambda r: -r[5])
    total = [sum(r[i] for r in rows) for i in range(1, 6)]
    return table(rows + [("total", *total)], ("language", "files", "lines", "blank", "comment", "code"))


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


@tool("similar-images", "kin", "Similar images", "file", "Groups pictures that look alike even when resized, recompressed or slightly edited",
      folder("folder", "Folder"), choice("strictness", "Strictness", "normal", "strict", "loose"))
def similar_images(folder, strictness):
    from PIL import Image

    root = directory(folder)
    limit = {"strict": 4, "normal": 8, "loose": 12}[strictness]
    hashes: list[tuple[Path, int]] = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [x for x in dirs if not x.startswith(".")]
        for name in names:
            p = Path(base) / name
            if p.suffix.lower() in IMAGE_EXT:
                try:
                    hashes.append((p, _dhash(p)))
                except (OSError, ValueError, Image.DecompressionBombError):
                    pass
            if len(hashes) > 5000:
                raise ToolError("More than 5,000 images, pick a narrower folder")
    parent = list(range(len(hashes)))

    def top(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(hashes)):
        for j in range(i + 1, len(hashes)):
            if (hashes[i][1] ^ hashes[j][1]).bit_count() <= limit:
                parent[top(j)] = top(i)
    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(len(hashes)):
        groups[top(i)].append(i)
    alike = sorted((g for g in groups.values() if len(g) > 1), key=len, reverse=True)
    if not alike:
        return f"{len(hashes)} images checked, none look alike"
    out = [f"{len(hashes)} images, {len(alike)} group{"s" if len(alike) > 1 else ""} that look alike\n"]
    for g in alike[:60]:
        first = hashes[g[0]][1]
        out.append(f"{len(g)} images")
        out += [f"  {(hashes[i][1] ^ first).bit_count():>2}  {hashes[i][0].relative_to(root)}" for i in g]
    return "\n".join(out) + "\n\nNumber = difference from the first image (0 = same picture)"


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


@tool("pdf-merge", "folio", "PDF merge", "file", "Joins several PDFs into one, in the order given",
      text("files", "PDF files, one per line"))
def pdf_merge(files):
    from pypdf import PdfWriter
    from pypdf.errors import PdfReadError

    paths = [file(x.strip().strip('"'), 300_000_000) for x in required(files, "files").splitlines() if x.strip()]
    if len(paths) < 2:
        raise ToolError("Give at least two PDF files, one per line")
    w, total = PdfWriter(), 0
    for p in paths:
        try:
            before = len(w.pages)
            w.append(str(p))
            total += len(w.pages) - before
        except (PdfReadError, ValueError) as e:
            raise ToolError(f"{p.name}: cannot read it ({e})") from None
    target = _free_name(paths[0].with_name("merged.pdf"))
    with open(target, "wb") as fh:
        w.write(fh)
    return f"{len(paths)} files, {total} pages → {target}"


@tool("pdf-pages", "sever", "PDF pages", "file", "Copies chosen pages (1-3,5,8-) into a new PDF; the original stays",
      path("path", "PDF"), line("pages", "Pages", "1"))
def pdf_pages(path, pages):
    from pypdf import PdfReader, PdfWriter
    from pypdf.errors import PdfReadError

    p = file(path, 300_000_000)
    try:
        r = PdfReader(p)
        if r.is_encrypted:
            raise ToolError("The PDF is encrypted")
        picked = _page_spec(pages, len(r.pages))
        w = PdfWriter()
        for i in picked:
            w.add_page(r.pages[i])
    except PdfReadError as e:
        raise ToolError(f"Cannot read the PDF ({e})") from None
    tag = re.sub(r"[^\w-]", "_", pages.replace(" ", ""))[:40]
    target = _free_name(p.with_name(f"{p.stem}-p{tag}.pdf"))
    with open(target, "wb") as fh:
        w.write(fh)
    return f"{len(picked)} of {len(r.pages)} pages → {target}"


@tool("image-convert", "recast", "Image convert", "file", "New format and size in a copy, metadata removed; the original stays",
      path("path", "Image"), choice("format", "Format", "same", "jpeg", "png", "webp"),
      line("max", "Longest side in pixels (empty: keep)"), line("quality", "Quality for JPEG/WebP", "85"))
def image_convert(path, format, max, quality):
    from PIL import Image, ImageOps, UnidentifiedImageError

    p = file(path, 200_000_000)
    q = number(quality, "Quality", 1, 100)
    try:
        im = ImageOps.exif_transpose(Image.open(p))
    except (UnidentifiedImageError, OSError):
        raise ToolError("This file cannot be opened as an image") from None
    fmt = (im.format or Image.open(p).format or "PNG") if format == "same" else format.upper()
    if max.strip():
        side = number(max, "Longest side", 16, 20000)
        im.thumbnail((side, side), Image.Resampling.LANCZOS)
    if fmt == "JPEG" and im.mode not in ("RGB", "L"):
        im = im.convert("RGB")
    ext = {"JPEG": ".jpg", "PNG": ".png", "WEBP": ".webp"}.get(fmt, p.suffix)
    target = _free_name(p.with_name(f"{p.stem}-{im.width}x{im.height}{ext}"))
    im.save(target, format=fmt, **({"quality": q, "optimize": True} if fmt in ("JPEG", "WEBP") else {"optimize": True}))
    return f"{im.width}×{im.height} {fmt} → {target}\n{size(p.stat().st_size)} → {size(target.stat().st_size)}, metadata removed"


@tool("image-ascii", "etch", "Image to ASCII art", "file", "A picture drawn with characters, for a README, a chat or a terminal banner",
      path("path", "Image"), line("width", "Width in characters", "80"), choice("background", "Shown on", "dark background", "light background"))
def image_ascii(path, width, background):
    from PIL import Image, ImageOps, UnidentifiedImageError

    p = file(path, 200_000_000)
    w = number(width, "Width", 10, 300)
    try:
        im = Image.open(p)
        im.load()
    except UnidentifiedImageError:
        raise ToolError("This file cannot be opened as an image") from None
    if im.mode.startswith("I"):
        im = im.convert("I")
        lo, hi = im.getextrema()
        im = im.point(lambda v: (v - lo) * (255 / ((hi - lo) or 1))).convert("L")
    if im.mode in ("RGBA", "LA", "PA") or (im.mode == "P" and "transparency" in im.info):
        im = im.convert("RGBA")
        bg = Image.new("RGBA", im.size, (0, 0, 0, 255) if background == "dark background" else (255, 255, 255, 255))
        im = Image.alpha_composite(bg, im)
    g = ImageOps.autocontrast(im.convert("L"))
    h = max(1, round(g.height / g.width * w * 0.5))
    g = g.resize((w, h), Image.Resampling.LANCZOS)
    ramp = " .:-=+*#%@" if background == "dark background" else "@%#*+=-:. "
    px = g.load()
    return "\n".join("".join(ramp[px[x, y] * (len(ramp) - 1) // 255] for x in range(w)).rstrip() for y in range(h))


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


@tool("license", "charter", "License detector", "file", "Which open source license a project uses, who holds the copyright, and what it asks of you",
      folder("folder", "Project folder or LICENSE file", "."))
def license_detect(folder):
    import json
    import tomllib

    target = Path(required(folder, "folder")).expanduser()
    if target.is_file():
        files, root = [target], target.parent
    else:
        root = directory(folder)
        files = sorted(p for p in root.iterdir() if p.is_file() and re.match(r"(?i)^(licen[cs]e|copying|unlicense)", p.name))
    declared = []
    try:
        if (root / "package.json").is_file():
            v = json.loads((root / "package.json").read_text(errors="replace")).get("license")
            if v:
                declared.append(("package.json", str(v)))
        for name, path_ in (("pyproject.toml", ("project", "license")), ("Cargo.toml", ("package", "license"))):
            if (root / name).is_file():
                v = tomllib.loads((root / name).read_text(errors="replace"))
                for k in path_:
                    v = v.get(k, {}) if isinstance(v, dict) else {}
                if v:
                    declared.append((name, v if isinstance(v, str) else v.get("text", v.get("file", str(v)))[:60]))
    except (json.JSONDecodeError, tomllib.TOMLDecodeError):
        pass
    if not files and not declared:
        raise ToolError(f"No LICENSE, COPYING or license field found in {root}: without one, nobody else may legally reuse the code")
    rows = []
    for p in files:
        body = p.read_text(errors="replace")[:200_000]
        lic = _license_of(body)
        holders = [" ".join(m.split())[:80] for m in re.findall(r"(?im)^\s*copyright\s+(?:\(c\)|©)?\s*(\d{4}.*)$", body)][:3]
        if lic:
            spdx, _, kind, src, same, patent = lic
            rows += [("file", p.name), ("license", spdx), ("kind", kind), ("share your source", src), ("same license for changes", same),
                     ("patent grant", patent)]
        else:
            rows += [("file", p.name), ("license", "not recognised (custom or modified text)")]
        if holders:
            rows.append(("copyright", "; ".join(holders)))
    for f, v in declared:
        rows.append((f"declared in {f}", v))
    spdx_found = {r[1] for r in rows if r[0] == "license"}
    decl = {v for _, v in declared}
    if spdx_found and decl and not any(d in spdx_found or any(s in d for s in spdx_found) for d in decl):
        rows.append(("warning", "the LICENSE file and the declared license disagree"))
    return table(rows)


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


@tool("gitignore", "blindfold", "gitignore check", "file",
      "Which rule ignores a path, files that are committed although ignored, and secret-looking files git would still pick up",
      folder("folder", "Repository"), line("path", "Path to explain (optional)"))
def gitignore(folder, path):
    d = directory(folder)
    if not shutil.which("git"):
        raise ToolError("git is not installed")

    def g(*args, ok=(0,)):
        r = subprocess.run(["git", "-C", str(d), *args], capture_output=True, text=True, errors="replace", timeout=60, check=False)
        if r.returncode not in ok:
            raise ToolError(r.stderr.strip().splitlines()[0] if r.stderr.strip() else "git failed")
        return r.stdout

    g("rev-parse", "--git-dir")
    out = []
    if path.strip():
        why = g("check-ignore", "-v", "--no-index", "--", path.strip(), ok=(0, 1)).strip()
        if why:
            src, _, target = why.partition("\t")
            out.append(f"{target} is IGNORED by {src.rsplit(':', 1)[-1]} ({src.rsplit(':', 1)[0]})")
        else:
            out.append(f"{path.strip()} is not ignored")
    tracked = [p for p in g("ls-files", "-ci", "--exclude-standard").splitlines() if p]
    untracked = [p for p in g("ls-files", "-o", "--exclude-standard").splitlines() if p]
    ignored = g("ls-files", "-oi", "--exclude-standard", "--directory").splitlines()
    exposed = [p for p in untracked if RISKY_UNIGNORED.search(p)]
    committed = [p for p in g("ls-files").splitlines() if RISKY_UNIGNORED.search(p)]
    out.append(table([("ignored paths", len(ignored)), ("untracked, not ignored", len(untracked)),
                      ("committed but matching .gitignore", len(tracked)), ("secret-looking, NOT ignored", len(exposed)),
                      ("secret-looking, already committed", len(committed))]))
    if exposed:
        out.append("Add these to .gitignore before the next git add .\n" + "\n".join("  " + p for p in exposed[:30]))
    if committed:
        out.append("Already in history (remove with git rm --cached, and rotate the secret)\n" + "\n".join("  " + p for p in committed[:30]))
    if tracked:
        out.append("Committed although .gitignore matches (the rule came later)\n" + "\n".join("  " + p for p in tracked[:30]))
    return "\n\n".join(out)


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


@tool("calendar", "agenda", "Calendar file", "file", "Events in an .ics calendar file: when, where, repeats and reminders, oldest to newest",
      path("path", "File (.ics)"))
def calendar(path):
    p = file(path, 20_000_000)
    raw = p.read_text(errors="replace").replace("\r\n", "\n")
    raw = re.sub(r"\n[ \t]", "", raw)
    if "BEGIN:VCALENDAR" not in raw:
        raise ToolError("Not an iCalendar file (no BEGIN:VCALENDAR)")
    events = []
    for block in re.findall(r"BEGIN:VEVENT\n(.*?)END:VEVENT", raw, re.DOTALL):
        props = {}
        for ln in block.split("\n"):
            k, _, v = ln.partition(":")
            name = k.split(";")[0].upper()
            if name and name not in props:
                props[name] = (k + ":" + v) if name in ("DTSTART", "DTEND") else v
        key, when = _ics_time(props.get("DTSTART", ""))
        extra = []
        if props.get("RRULE"):
            freq = re.search(r"FREQ=(\w+)", props["RRULE"])
            extra.append("repeats " + (freq.group(1).lower() if freq else ""))
        if "BEGIN:VALARM" in block:
            extra.append("reminder")
        if props.get("STATUS", "").upper() == "CANCELLED":
            extra.append("CANCELLED")
        events.append((key, when, _ics_text(props.get("SUMMARY", "(no title)"))[:50], _ics_text(props.get("LOCATION", ""))[:30], ", ".join(extra)))
    if not events:
        return "The calendar has no events"
    events.sort()
    name = re.search(r"^X-WR-CALNAME:(.+)$", raw, re.MULTILINE)
    now = time.strftime("%Y%m%d%H%M")
    upcoming = sum(1 for e in events if e[0] >= now)
    head = f"{name.group(1).strip() + ': ' if name else ''}{len(events)} events, {upcoming} still ahead"
    return head + "\n\n" + table([e[1:] for e in events[:200]], ("when", "what", "where", ""))


@tool("line-endings", "tide", "Line endings and whitespace", "file", "CRLF, LF or mixed line endings, BOM, tabs against spaces, trailing spaces and the last newline of a text file",
      path("path", "File"))
def line_endings(path):
    raw = file(path, 200_000_000).read_bytes()
    if b"\0" in raw[:8000] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ToolError("Looks like a binary file")
    bom = next((n for b, n in ((b"\xef\xbb\xbf", "UTF-8"), (b"\xff\xfe", "UTF-16 LE"), (b"\xfe\xff", "UTF-16 BE")) if raw.startswith(b)), "")
    crlf = raw.count(b"\r\n")
    lf, cr = raw.count(b"\n") - crlf, raw.count(b"\r") - crlf
    kinds = [n for n, c in (("CRLF (Windows)", crlf), ("LF (Unix)", lf), ("CR (old Mac)", cr)) if c]
    lines = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n")
    tab = sum(1 for x in lines if x.startswith(b"\t"))
    space = sum(1 for x in lines if x.startswith(b"  "))
    trailing = [i + 1 for i, x in enumerate(lines) if x.rstrip(b" \t") != x]
    mixed = sum(1 for x in lines if re.match(rb"^(\t+ +| +\t)", x))
    rows = [("line endings", " + ".join(kinds) or "none (single line)"), ("lines", len(lines) - (lines[-1] == b"")),
            ("byte order mark", f"yes, {bom}" if bom else "no"), ("ends with newline", "yes" if raw.endswith((b"\n", b"\r")) else "no"),
            ("indented with tabs", tab), ("indented with spaces", space), ("tab and space on one line", mixed),
            ("trailing spaces", f"{len(trailing)} lines" + (f" (first: {', '.join(map(str, trailing[:8]))})" if trailing else ""))]
    issues = []
    if len(kinds) > 1:
        issues.append("mixed line endings: git diffs and shell scripts will misbehave")
    if crlf and not lf and raw.startswith(b"#!"):
        issues.append("a script with CRLF endings fails on Linux (bad interpreter: ^M)")
    if tab and space:
        issues.append("both tabs and spaces used for indentation")
    if bom == "UTF-8":
        issues.append("UTF-8 BOM: some tools (shell, PHP, JSON parsers) choke on it")
    if not raw.endswith((b"\n", b"\r")) and raw:
        issues.append("no newline at the end")
    return table(rows) + "\n\n" + ("\n".join(f"! {i}" for i in issues) if issues else "Clean and consistent")


def _anchor(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


@tool("markdown-links", "compass", "Markdown link check", "file", "Broken relative links, missing images and dead #anchors in a Markdown file or every .md file in a folder, offline",
      folder("target", "File or folder", "."))
def markdown_links(target):
    root = Path(required(target, "file or folder")).expanduser()
    if not root.exists():
        raise ToolError(f"No such file or folder: {root}")
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
    files = [root] if root.is_file() else [p for p in sorted(root.rglob("*.md")) if not skip & set(p.relative_to(root).parts)][:2000]
    anchors: dict[Path, set[str]] = {}

    def heads(p: Path) -> set[str]:
        if p not in anchors:
            txt = re.sub(r"```.*?```", "", p.read_text(errors="replace"), flags=re.S)
            seen: Counter = Counter()
            out = set()
            for h in re.findall(r"^#{1,6}\s+(.+?)\s*#*\s*$", txt, re.M):
                a = _anchor(re.sub(r"[`*_]|\[([^\]]*)\]\([^)]*\)", r"\1", h))
                out.add(a if not seen[a] else f"{a}-{seen[a]}")
                seen[a] += 1
            out |= set(re.findall(r'<a\s+(?:name|id)="([^"]+)"', txt))
            anchors[p] = out
        return anchors[p]

    rows, total = [], 0
    for f in files:
        text_ = re.sub(r"```.*?```", lambda m: "\n" * m.group().count("\n"), f.read_text(errors="replace"), flags=re.S)
        for n, ln in enumerate(text_.splitlines(), 1):
            for img, link in re.findall(r"(!?)\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)", ln):
                total += 1
                if re.match(r"[a-z][a-z0-9+.-]*:|//", link, re.I):
                    continue
                pth, _, frag = link.partition("#")
                dest = f if not pth else (f.parent / unquote(pth)).resolve()
                where = f"{f.relative_to(root) if root.is_dir() else f.name}:{n}"
                if pth and not dest.exists():
                    rows.append((where, link, "missing image" if img else "missing file"))
                elif frag and dest.suffix.lower() in (".md", ".markdown") and dest.is_file() and frag.lower() not in heads(dest):
                    rows.append((where, link, "no such heading"))
    head = f"{len(files)} Markdown files, {total} links checked, web links skipped\n\n"
    return head + (table(rows, ("where", "link", "problem")) if rows else "No broken links")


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


@tool("project-tasks", "rota", "Project tasks", "file", "Every runnable task in a project folder: Makefile targets, npm scripts, just recipes, Taskfile, pyproject and Cargo commands, CI workflows",
      folder("folder", "Project folder", "."))
def project_tasks(folder):
    import tomllib

    root = directory(folder)
    rows = []
    for name in ("Makefile", "makefile", "GNUmakefile"):
        f = root / name
        if f.is_file():
            for ln in f.read_text(errors="replace").splitlines():
                m = re.match(r"^([A-Za-z0-9][\w./-]*)\s*:(?!=)\s*([^#]*)", ln)
                if m and m.group(1) not in (".PHONY", ".DEFAULT"):
                    rows.append((name, m.group(1), f"make {m.group(1)}" + (f"  (needs {m.group(2).strip()[:40]})" if m.group(2).strip() else "")))
            break
    f = root / "package.json"
    if f.is_file():
        try:
            scripts = json.loads(f.read_text(errors="replace")).get("scripts") or {}
        except ValueError:
            scripts = {}
        tool_ = "pnpm" if (root / "pnpm-lock.yaml").exists() else "yarn" if (root / "yarn.lock").exists() else "bun" if (root / "bun.lockb").exists() else "npm run"
        rows += [("package.json", k, f"{tool_} {k}  → {str(v)[:60]}") for k, v in scripts.items()]
    for name in ("justfile", "Justfile", ".justfile"):
        f = root / name
        if f.is_file():
            rows += [("justfile", m.group(1), f"just {m.group(1)}") for m in re.finditer(r"^@?([A-Za-z_][\w-]*)(?:\s+[^:=\n]*)?:(?!=)", f.read_text(errors="replace"), re.M)]
            break
    for name in ("Taskfile.yml", "Taskfile.yaml"):
        f = root / name
        if f.is_file():
            ind, inside = None, False
            for ln in f.read_text(errors="replace").splitlines():
                if re.match(r"^tasks:\s*$", ln):
                    inside = True
                    continue
                if inside and ln and not ln[0].isspace():
                    break
                m = re.match(r"^(\s+)([\w:.-]+):\s*$", ln)
                if inside and m and (ind is None or len(m.group(1)) == ind):
                    ind = len(m.group(1))
                    rows.append(("Taskfile", m.group(2), f"task {m.group(2)}"))
    for name, getter in (("pyproject.toml", lambda d: {**(d.get("project", {}).get("scripts") or {}), **(d.get("tool", {}).get("poe", {}).get("tasks") or {})}),
                         ("Cargo.toml", lambda d: {b.get("name", "?"): "cargo run --bin " + b.get("name", "?") for b in d.get("bin", [])})):
        f = root / name
        if f.is_file():
            try:
                for k, v in getter(tomllib.loads(f.read_text(errors="replace"))).items():
                    rows.append((name, k, str(v)[:70] if name == "Cargo.toml" else f"{k}  → {str(v)[:60]}"))
            except tomllib.TOMLDecodeError:
                rows.append((name, "-", "could not be read (invalid TOML)"))
    if (root / "Cargo.toml").is_file():
        rows += [("Cargo.toml", c, f"cargo {c}") for c in ("build", "test", "run")]
    rows += [("script", f.name, f"./{f.name}") for f in sorted(root.glob("*.sh")) + sorted(root.glob("scripts/*.sh")) if f.is_file()]
    wf = root / ".github/workflows"
    for f in sorted(wf.glob("*.y*ml")) if wf.is_dir() else []:
        m = re.search(r"^name:\s*['\"]?(.+?)['\"]?\s*$", f.read_text(errors="replace"), re.M)
        rows.append(("CI", m.group(1) if m else f.stem, f".github/workflows/{f.name}"))
    if not rows:
        return "No task files found (Makefile, package.json, justfile, Taskfile, pyproject.toml, Cargo.toml, *.sh, CI workflows)"
    return f"{len(rows)} tasks\n\n" + table(rows, ("from", "task", "run"))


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


@tool("font", "typeface", "Font file", "file", "Name, style, version, glyph count, variable axes and the embedding licence bits of a TTF, OTF or TTC font",
      path("path", "Font (.ttf, .otf, .ttc)"))
def font(path):
    b = file(path, 100_000_000).read_bytes()
    sig = b[:4]
    if sig in (b"wOFF", b"wOF2"):
        raise ToolError("WOFF web fonts are compressed: convert to TTF first (for example with fonttools)")
    offsets = [struct.unpack(">I", b[12 + 4 * i:16 + 4 * i])[0] for i in range(min(struct.unpack(">I", b[8:12])[0], 64))] if sig == b"ttcf" else [0]
    if sig != b"ttcf" and sig not in (b"\x00\x01\x00\x00", b"OTTO", b"true"):
        raise ToolError("Not a TrueType or OpenType font")
    parts = []
    for i, off in enumerate(offsets[:8]):
        try:
            t = _sfnt_tables(b, off)
            names = _font_names(b, t["name"][0]) if "name" in t else {}
        except struct.error:
            raise ToolError("The font file is damaged") from None
        rows = [("family", names.get(16) or names.get(1, "?")), ("style", names.get(17) or names.get(2, "?")), ("full name", names.get(4, "?")),
                ("version", names.get(5, "?")), ("outlines", "CFF (PostScript)" if "CFF " in t or "CFF2" in t else "TrueType")]
        if "maxp" in t:
            rows.append(("glyphs", f"{struct.unpack('>H', b[t['maxp'][0] + 4:t['maxp'][0] + 6])[0]:,}"))
        if "head" in t:
            rows.append(("units per em", struct.unpack(">H", b[t["head"][0] + 18:t["head"][0] + 20])[0]))
        if "fvar" in t:
            fo = t["fvar"][0]
            ax_off, n_ax, ax_size = struct.unpack(">HxxHH", b[fo + 4:fo + 12])
            axes = []
            for k in range(min(n_ax, 16)):
                tag, lo, df, hi = struct.unpack(">4siii", b[fo + ax_off + k * ax_size:fo + ax_off + k * ax_size + 16])
                axes.append(f"{tag.decode('latin-1')} {lo / 65536:g}–{hi / 65536:g}")
            rows.append(("variable axes", ", ".join(axes)))
        if "OS/2" in t:
            oo = t["OS/2"][0]
            weight, fs = struct.unpack(">H", b[oo + 4:oo + 6])[0], struct.unpack(">H", b[oo + 8:oo + 10])[0]
            emb = ("installable: may be embedded freely" if not fs & 0xE else "restricted: may NOT be embedded" if fs & 2 and not fs & 0xC
                   else "preview & print only" if fs & 4 else "editable embedding allowed")
            rows += [("weight", weight), ("embedding", emb + (", no subsetting" if fs & 0x100 else "") + (", bitmap only" if fs & 0x200 else ""))]
        for nid, label in ((0, "copyright"), (8, "maker"), (13, "licence"), (14, "licence URL")):
            if names.get(nid):
                rows.append((label, names[nid][:110]))
        rows.append(("tables", " ".join(sorted(t))[:110]))
        parts.append((f"font {i + 1} of {len(offsets)}\n" if len(offsets) > 1 else "") + table(rows))
    return "\n\n".join(parts)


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


@tool("gpx", "trek", "GPX track", "file", "A GPS track (.gpx): distance, climb and descent, duration, moving time, pace and highest point",
      path("path", ".gpx file"))
def gpx(path):
    import xml.etree.ElementTree as ET
    from datetime import datetime

    try:
        root = ET.parse(file(path, 200_000_000)).getroot()
    except ET.ParseError as e:
        raise ToolError(f"Not valid XML: {e}") from None
    pts = []
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] not in ("trkpt", "rtept"):
            continue
        try:
            lat, lon = float(el.get("lat")), float(el.get("lon"))
        except (TypeError, ValueError):
            continue
        ele = when = None
        for c in el:
            tag = c.tag.rsplit("}", 1)[-1]
            try:
                if tag == "ele":
                    ele = float(c.text)
                elif tag == "time":
                    when = datetime.fromisoformat(c.text.strip().replace("Z", "+00:00"))
            except (TypeError, ValueError, AttributeError):
                pass
        pts.append((lat, lon, ele, when))
    if len(pts) < 2:
        raise ToolError("No track points found (trkpt or rtept)")
    dist = moving = mdist = climb = drop = 0.0
    ref = next((p[2] for p in pts if p[2] is not None), None)
    for a, b in zip(pts, pts[1:]):
        d = _hav(a, b)
        dist += d
        if a[3] and b[3]:
            dt = (b[3] - a[3]).total_seconds()
            if 0 < dt <= 120 and d / dt >= 0.3:
                moving, mdist = moving + dt, mdist + d
        if b[2] is not None and ref is not None and abs(b[2] - ref) >= 3:
            climb, drop = climb + max(b[2] - ref, 0), drop + max(ref - b[2], 0)
            ref = b[2]
    eles = [p[2] for p in pts if p[2] is not None]
    times = [p[3] for p in pts if p[3]]
    rows = [("points", len(pts)), ("distance", f"{dist / 1000:.2f} km"),
            ("start", f"{pts[0][0]:.5f}, {pts[0][1]:.5f}"), ("end", f"{pts[-1][0]:.5f}, {pts[-1][1]:.5f}"),
            ("start to end", f"{_hav(pts[0], pts[-1]) / 1000:.2f} km apart")]
    if eles:
        rows += [("climb", f"{climb:.0f} m"), ("descent", f"{drop:.0f} m"), ("highest", f"{max(eles):.0f} m"), ("lowest", f"{min(eles):.0f} m")]
    if len(times) >= 2:
        total = (times[-1] - times[0]).total_seconds()

        def hms(s):
            return f"{int(s // 3600)}:{int(s % 3600 // 60):02}:{int(s % 60):02}"

        rows += [("started", times[0].isoformat(" ", "minutes")), ("duration", hms(total)), ("moving time", hms(moving))]
        if moving and mdist:
            pace = moving / (mdist / 1000)
            rows += [("moving pace", f"{int(pace // 60)}:{int(pace % 60):02} /km"), ("moving speed", f"{mdist / moving * 3.6:.1f} km/h")]
    return table(rows) + "\n\nClimb ignores wobbles under 3 m. Moving time counts gaps under 2 minutes at walking speed or faster."


@tool("vcard", "rolodex", "Contacts file", "file", "A contacts export (.vcf): how many people, which fields they have, entries with no name, and duplicate phones or e-mails",
      path("path", ".vcf file"))
def vcard(path):
    raw = file(path, 100_000_000).read_text(errors="replace")
    raw = re.sub(r"\r?\n[ \t]", "", raw)
    cards, cur = [], None
    for ln in raw.splitlines():
        u = ln.strip().upper()
        if u == "BEGIN:VCARD":
            cur = []
        elif u == "END:VCARD" and cur is not None:
            cards.append(cur)
            cur = None
        elif cur is not None and ":" in ln:
            k, v = ln.split(":", 1)
            cur.append((k.split(";")[0].split(".")[-1].upper(), k.upper(), v.strip()))
    if not cards:
        raise ToolError("No contacts found (BEGIN:VCARD … END:VCARD)")
    fields, versions, phones, mails = Counter(), Counter(), defaultdict(set), defaultdict(set)
    nameless, photos, names = 0, 0, Counter()
    for i, c in enumerate(cards):
        keys = {k for k, _, _ in c}
        fields.update(keys)
        versions.update(v for k, _, v in c if k == "VERSION")
        name = next((v for k, _, v in c if k == "FN" and v), "") or " ".join(p for p in next((v for k, _, v in c if k == "N"), "").split(";")[1::-1] if p)
        if not name:
            nameless += 1
        if "PHOTO" in keys:
            photos += 1
        label = name or f"(no name #{i + 1})"
        names[name.lower()] += bool(name)
        for k, _, v in c:
            if k == "TEL" and (digits := re.sub(r"\D", "", v)[-9:]) and len(digits) >= 6:
                phones[digits].add(label)
            elif k == "EMAIL" and v:
                mails[v.lower()].add(label)
    dup = [("same name", f"{k} ×{n}") for k, n in names.items() if n > 1]
    dup += [(f"phone …{k[-4:]}", ", ".join(sorted(v))[:80]) for k, v in phones.items() if len(v) > 1 or (len(v) == 1 and names[next(iter(v)).lower()] > 1)]
    dup += [(f"e-mail {k}", ", ".join(sorted(v))[:80]) for k, v in mails.items() if len(v) > 1]
    rows = [("contacts", len(cards)), ("vCard versions", ", ".join(f"{k} ×{n}" for k, n in versions.most_common()) or "-"),
            ("with phone", sum(1 for c in cards if any(k == "TEL" for k, _, _ in c))),
            ("with e-mail", sum(1 for c in cards if any(k == "EMAIL" for k, _, _ in c))),
            ("with photo", photos), ("no name", nameless)]
    out = table(rows) + "\n\n" + table(fields.most_common(15), ("field", "contacts"))
    out += "\n\n" + (f"Shared by more than one contact ({len(dup)}):\n" + table(dup[:40]) if dup else "No duplicate phones or e-mails.")
    return out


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



@tool("epub", "shelf", "E-book details", "file", "Title, author, language, chapters, word count, cover and DRM of an EPUB file",
      path("book", "EPUB file"))
def epub(book):
    from xml.etree import ElementTree as ET
    p = file(book, 500_000_000)
    try:
        z = zipfile.ZipFile(p)
    except zipfile.BadZipFile:
        raise ToolError("Not an EPUB (an EPUB is a ZIP file)") from None
    with z:
        names = set(z.namelist())
        if "META-INF/container.xml" not in names:
            raise ToolError("Not an EPUB: META-INF/container.xml is missing")
        try:
            root = ET.fromstring(z.read("META-INF/container.xml"))
            opf_name = next(e.get("full-path") for e in root.iter() if e.tag.endswith("rootfile"))
            opf = ET.fromstring(z.read(opf_name))
        except (ET.ParseError, StopIteration, KeyError):
            raise ToolError("The EPUB package file is missing or broken") from None
        base = opf_name.rsplit("/", 1)[0] + "/" if "/" in opf_name else ""

        def meta(tag):
            return [e.text.strip() for e in opf.iter() if e.tag.endswith("}" + tag) and e.text and e.text.strip()]

        items = {e.get("id"): e for e in opf.iter() if e.tag.endswith("}item")}
        spine = [items[r.get("idref")] for r in opf.iter() if r.tag.endswith("}itemref") and r.get("idref") in items]
        words = 0
        for it in spine:
            name = base + unquote(it.get("href", ""))
            if name in names:
                body = re.sub(r"<[^>]+>", " ", z.read(name).decode("utf-8", "replace"))
                words += len(re.findall(r"\w+", body))
        cover = any("cover-image" in (e.get("properties") or "") for e in items.values()) or \
            any(e.tag.endswith("}meta") and e.get("name") == "cover" for e in opf.iter())
        drm = "META-INF/encryption.xml" in names or "META-INF/rights.xml" in names
        rows = [("title", ", ".join(meta("title")) or "–"), ("author", ", ".join(meta("creator")) or "–"),
                ("language", ", ".join(meta("language")) or "–"), ("publisher", ", ".join(meta("publisher")) or "–"),
                ("date", ", ".join(meta("date")) or "–"), ("identifier", ", ".join(meta("identifier")[:2]) or "–"),
                ("EPUB version", opf.get("version", "?")), ("chapters (spine)", len(spine)), ("words", f"{words:,}"),
                ("reading time", f"about {max(1, round(words / 250 / 60))} h" if words >= 15000 else f"about {max(1, round(words / 250))} min"),
                ("cover", "yes" if cover else "no"), ("images", sum(1 for e in items.values() if (e.get("media-type") or "").startswith("image/"))),
                ("DRM / encryption", "yes: the text cannot be read without the key" if drm else "no"), ("file size", size(p.stat().st_size))]
        return table(rows)


@tool("git-branches", "orchards", "Git branches", "file", "Every local and remote branch: last commit, author, merged or not, and which are stale",
      folder("folder", "Repository folder"), line("days", "Stale after days", "90"))
def git_branches(folder, days):
    d = directory(folder)
    limit = number(days, "Days", 1, 10_000)
    if not shutil.which("git"):
        raise ToolError("git is not installed")

    def g(*args):
        r = subprocess.run(["git", "-C", str(d), *args], capture_output=True, text=True, timeout=60)
        if r.returncode:
            raise ToolError(r.stderr.strip().splitlines()[0] if r.stderr.strip() else "git failed")
        return r.stdout

    g("rev-parse", "--git-dir")
    merged = {ln.strip().lstrip("* ").removeprefix("remotes/") for ln in g("branch", "-a", "--merged", "HEAD").splitlines()}
    now = time.time()
    rows, stale = [], 0
    for ln in g("for-each-ref", "--sort=-committerdate", "--format=%(refname:short)\t%(committerdate:unix)\t%(committerdate:short)\t%(authorname)\t%(upstream:track)",
                "refs/heads", "refs/remotes").splitlines():
        name, ts, day, who, track = (ln.split("\t") + [""] * 5)[:5]
        if name.endswith("/HEAD") or name in ("origin", ""):
            continue
        age = int((now - int(ts or now)) // 86400)
        old = age > limit
        stale += old
        rows.append((name, day, f"{age} d", who[:20], "merged" if name in merged else "", track.strip("[]"), "stale" if old else ""))
    if not rows:
        return "No branches yet"
    return f"{len(rows)} branches, {sum(1 for r in rows if r[4])} merged into HEAD, {stale} stale\n\n" + \
        table(rows[:300], ("branch", "last commit", "age", "author", "", "upstream", ""))



@tool("image-folder", "gallery", "Image folder", "file", "Every image in a folder: size, dimensions, format, the heaviest ones and those far bigger than a screen needs",
      folder("folder", "Folder"), line("max_px", "Larger than needed above (px, long side)", "2560"))
def image_folder(folder, max_px):
    from PIL import Image, UnidentifiedImageError

    root = directory(folder)
    limit = number(max_px, "Pixel limit", 64, 100_000)
    exts = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff", ".avif", ".heic"}
    found, broken = [], []
    for base, dirs, names in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv", "__pycache__")]
        for n in names:
            if Path(n).suffix.lower() not in exts:
                continue
            fp = Path(base, n)
            try:
                with Image.open(fp) as im:
                    found.append((fp.stat().st_size, str(fp.relative_to(root)), im.width, im.height, im.format or "?"))
            except (UnidentifiedImageError, OSError):
                broken.append(str(fp.relative_to(root)))
            if len(found) + len(broken) >= 20_000:
                break
    if not found and not broken:
        return "No images in this folder"
    total = sum(f[0] for f in found)
    formats = Counter(f[4] for f in found)
    big = [f for f in found if max(f[2], f[3]) > limit]
    out = table([("images", len(found)), ("total size", size(total)), ("formats", ", ".join(f"{k} {v}" for k, v in formats.most_common())),
                 (f"longer than {limit} px", len(big)), ("unreadable", len(broken))])
    heavy = sorted(found, reverse=True)[:25]
    out += "\n\nHeaviest\n" + table([(size(b), f"{w}×{h}", fmt, n) for b, n, w, h, fmt in heavy], ("size", "pixels", "format", "file"))
    if big:
        out += f"\n\nBigger than needed (resize to {limit} px to save space)\n" + \
            table([(f"{w}×{h}", size(b), n) for b, n, w, h, _ in sorted(big, reverse=True)[:40]], ("pixels", "size", "file"))
    if broken:
        out += "\n\nUnreadable\n" + "\n".join(broken[:30])
    return out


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


@tool("portability", "customs", "Name portability", "file", "File names that break on Windows, Samba shares, USB sticks or macOS: forbidden characters, reserved names, case clashes, long paths",
      folder("folder", "Folder"))
def portability(folder):
    import unicodedata

    root = directory(folder)
    rows, seen = [], 0
    for base, dirs, names in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv", "__pycache__")]
        lower = defaultdict(list)
        for n in dirs + names:
            seen += 1
            lower[n.casefold()].append(n)
            rel = str(Path(base, n).relative_to(root))
            probs = []
            if bad := sorted(set(re.findall(r'[<>:"\\|?*\x00-\x1f]', n))):
                probs.append("forbidden on Windows: " + " ".join(repr(c)[1:-1] for c in bad))
            if n.split(".")[0].upper() in WIN_RESERVED:
                probs.append("reserved name on Windows")
            if n.endswith((" ", ".")):
                probs.append("ends with a space or dot")
            if len(n.encode()) > 255:
                probs.append("name over 255 bytes")
            if len(str(Path(base, n))) > 260:
                probs.append("path over 260 characters")
            if unicodedata.normalize("NFC", n) != n:
                probs.append("not NFC (accents typed apart, macOS style)")
            if probs:
                rows.append((rel, "; ".join(probs)))
        for group in lower.values():
            if len(group) > 1:
                rows.append((str(Path(base, group[0]).relative_to(root)), "differs only in case from " + ", ".join(group[1:])))
        if seen >= 100_000:
            break
    if not seen:
        return "The folder is empty"
    out = table([("names checked", seen), ("problems", len(rows))])
    if rows:
        out += "\n\n" + table(sorted(rows)[:400], ("name", "problem"))
    return out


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
