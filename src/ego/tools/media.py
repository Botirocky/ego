import json
import re
import subprocess
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from ..external import call, need
from ..tool import ToolError, choice, file, path, size, table, tool
from .files import _free_name

PRIVATE_TAGS = re.compile(r"GPS|Author|Creator|Artist|Owner|Serial|Software|Make$|Model$|Date|Producer|Company|LastModifiedBy|Comment|"
                          r"Keywords|Location|City|Country|Copyright|Rights|Host|User|Device|Lens|Title|Subject|Description|HistorySoftware")


@tool("exiftool", "testimony", "Full metadata", "file",
      "Every metadata field of almost any file (photos, PDF, Office, video, audio) with exiftool, or a copy with all of it removed",
      path("path", "File"), choice("mode", "Show", "privacy-relevant fields (GPS, author, device, dates)", "everything", "remove all metadata (writes a copy)"))
def exiftool_meta(path, mode):
    p = file(path)
    if mode.startswith("remove"):
        target = _free_name(p.with_name(f"{p.stem}-clean{p.suffix}"))
        call("exiftool", ["-q", "-all=", "-o", str(target), str(p)], timeout=120)
        left = json.loads(call("exiftool", ["-json", "-G1", "-a", str(target)], timeout=60) or "[{}]")[0]
        kept = [k for k in left if not k.startswith(("System:", "File:", "ExifTool:", "SourceFile", "Composite:")) and k != "SourceFile"]
        return f"Saved: {target}\nFields left: {len(kept)}" + (f" ({', '.join(kept[:10])})" if kept else "")
    raw = call("exiftool", ["-json", "-G1", "-a", "-api", "largefilesupport=1", str(p)], timeout=120)
    try:
        doc = json.loads(raw)[0]
    except (json.JSONDecodeError, IndexError):
        raise ToolError("exiftool could not read this file") from None
    rows = []
    for k, v in doc.items():
        if k == "SourceFile" or k.startswith(("ExifTool:", "System:")):
            continue
        group, _, tag = k.partition(":")
        if mode.startswith("privacy") and not PRIVATE_TAGS.search(tag):
            continue
        val = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        rows.append((group, tag, val[:90] + ("…" if len(val) > 90 else "")))
    if not rows:
        return "No privacy-relevant metadata" if mode.startswith("privacy") else "No metadata"
    gps = [r for r in rows if r[1] in ("GPSLatitude", "GPSLongitude", "GPSPosition")]
    out = f"{len(rows)} fields\n\n" + table(rows, ("group", "tag", "value"))
    if gps:
        out += "\n\n! this file reveals where it was made: remove the metadata before sharing it"
    return out


@tool("ffprobe", "reel", "Media details", "file", "Duration, codecs, resolution, frame rate, audio channels, languages and chapters of a video or audio file",
      path("path", "Video or audio file"))
def media_info(path):
    p = file(path)
    raw = call("ffprobe", ["-v", "error", "-print_format", "json", "-show_format", "-show_streams", "-show_chapters", str(p)], timeout=120)
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        raise ToolError("ffprobe could not read this file") from None
    fmt = doc.get("format", {})
    if not doc.get("streams"):
        raise ToolError("No audio or video streams in this file")
    dur = float(fmt.get("duration") or 0)
    h, rem = divmod(int(dur), 3600)
    head = [("container", fmt.get("format_long_name", fmt.get("format_name", "?"))), ("duration", f"{h:02d}:{rem // 60:02d}:{rem % 60:02d}"),
            ("size", size(int(fmt.get("size") or p.stat().st_size))), ("bitrate", f"{int(fmt.get('bit_rate') or 0) // 1000} kb/s")]
    for k in ("title", "artist", "album", "encoder", "creation_time"):
        if v := (fmt.get("tags") or {}).get(k):
            head.append((k, str(v)[:70]))
    rows = []
    for s in doc["streams"]:
        kind = s.get("codec_type", "?")
        lang = (s.get("tags") or {}).get("language", "")
        if kind == "video":
            num, _, den = (s.get("avg_frame_rate") or "0/1").partition("/")
            fps = float(num) / float(den) if den and float(den) else 0
            detail = f"{s.get('width')}x{s.get('height')} · {fps:.3g} fps · {s.get('pix_fmt', '')}"
        elif kind == "audio":
            detail = f"{s.get('channels', '?')} ch {s.get('channel_layout', '')} · {int(s.get('sample_rate') or 0) / 1000:g} kHz"
        else:
            detail = (s.get("tags") or {}).get("title", "")
        br = f"{int(s['bit_rate']) // 1000} kb/s" if s.get("bit_rate") else ""
        rows.append((s.get("index"), kind, s.get("codec_name", "?"), detail, br, lang))
    out = table(head) + "\n\n" + table(rows, ("#", "type", "codec", "details", "bitrate", "lang"))
    if chapters := doc.get("chapters"):
        out += f"\n\n{len(chapters)} chapters: " + ", ".join((c.get("tags") or {}).get("title", "?") for c in chapters[:12])
    return out


@tool("ocr", "scribe", "Text from an image", "file", "Reads the text in a screenshot, photo or scan with tesseract OCR",
      path("path", "Image"), choice("language", "Language", "eng", "hun", "eng+hun", "deu", "fra", "spa"))
def ocr(path, language):
    p = file(path, 100_000_000)
    listing = call("tesseract", ["--list-langs"], timeout=30)
    langs = {ln.strip() for ln in listing.splitlines()[1:] if ln.strip()}
    wanted = language.split("+")
    missing = [x for x in wanted if x not in langs]
    if missing:
        pkg = {"eng": "eng", "hun": "hun", "deu": "deu", "fra": "fra", "spa": "spa"}
        raise ToolError(f"tesseract has no {', '.join(missing)} language data: install tesseract-data-{pkg[missing[0]]} (Arch) "
                        f"or tesseract-ocr-{pkg[missing[0]]} (Debian/Ubuntu); installed: {', '.join(sorted(langs)) or 'none'}")
    text_out = call("tesseract", [str(p), "stdout", "-l", language, "--psm", "3"], timeout=300)
    text_out = re.sub(r"\n{3,}", "\n\n", text_out).strip()
    if not text_out:
        raise ToolError("No text found (try a sharper or larger image)")
    words = len(text_out.split())
    return f"{words} words\n\n{text_out}"


@tool("binwalk", "strata", "Embedded files", "file", "Files and signatures hidden inside firmware, images or blobs, by offset, with binwalk",
      path("path", "File"))
def binwalk_scan(path):
    p = file(path)
    with tempfile.TemporaryDirectory() as d:
        log = Path(d) / "b.json"
        call("binwalk", ["-q", "-l", str(log), str(p)], timeout=600)
        try:
            doc = json.loads(log.read_text() or "[]")
        except (OSError, json.JSONDecodeError):
            raise ToolError("binwalk wrote no result") from None
    rows = []
    for entry in doc if isinstance(doc, list) else [doc]:
        for r in (entry.get("Analysis") or {}).get("file_map", []):
            rows.append((f"0x{r.get('offset', 0):X}", size(r.get("size", 0)), r.get("name", ""), (r.get("description") or "")[:90]))
    if not rows:
        return "No known signatures inside"
    kinds = Counter(r[2] for r in rows)
    return (f"{len(rows)} signatures: " + ", ".join(f"{n} {k}" for k, n in kinds.most_common(8)) + "\n\n"
            + table(rows[:300], ("offset", "size", "type", "description")))


def _cert_rows(pem: str) -> list[tuple]:
    out = call("openssl", ["x509", "-noout", "-subject", "-issuer", "-serial", "-startdate", "-enddate", "-fingerprint", "-sha256",
                           "-ext", "subjectAltName,basicConstraints,keyUsage,extendedKeyUsage", "-nameopt", "oneline"],
               timeout=30, input_text=pem, env={"LC_ALL": "C"})
    rows, ext = [], None
    for ln in out.splitlines():
        if ln[:1].isspace():
            if ext:
                rows.append((ext, ln.strip()[:100]))
            continue
        if ln.startswith("X509v3 "):
            ext = ln.removeprefix("X509v3 ").split(":")[0].lower()
            continue
        ext = None
        k, _, v = ln.partition("=")
        k, v = k.strip(), v.strip()
        if k == "notBefore":
            rows.append(("valid from", v))
        elif k == "notAfter":
            try:
                end = datetime.strptime(" ".join(v.split()), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
                days = (end - datetime.now(UTC)).days
                v += f" ({'EXPIRED' if days < 0 else f'{days} days left'})"
            except ValueError:
                pass
            rows.append(("valid until", v))
        elif k.lower().startswith("sha256 fingerprint"):
            rows.append(("SHA-256", v))
        elif k in ("subject", "issuer", "serial"):
            rows.append((k, v))
    return rows


@tool("certificate", "sentinel", "Certificate file", "file", "Subject, issuer, names, expiry and fingerprint of a PEM or DER certificate or a whole chain, with openssl",
      path("path", "Certificate (.pem, .crt, .cer, .der)"))
def certificate_file(path):
    p = file(path, 5_000_000)
    data = p.read_bytes()
    if b"PRIVATE KEY" in data:
        raise ToolError("This file holds a private key: ego does not read keys, only certificates")
    text_ = data.decode("ascii", errors="ignore")
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text_, re.DOTALL)
    if not blocks:
        pem = call("openssl", ["x509", "-inform", "DER", "-in", str(p), "-outform", "PEM"], timeout=30)
        blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.DOTALL)
    if not blocks:
        raise ToolError("No certificate found (expected PEM text or a DER file)")
    parts = []
    for i, b in enumerate(blocks[:20], 1):
        rows = _cert_rows(b + "\n")
        title = f"certificate {i} of {len(blocks)}" if len(blocks) > 1 else "certificate"
        parts.append(title + "\n" + table(rows))
    return "\n\n".join(parts)


@tool("gpg-verify", "oath", "Signature check", "file", "Whether a download matches its .sig or .asc signature, and who signed it, with gpg",
      path("path", "Signed file (or clearsigned text)"), path("signature", "Signature (.sig/.asc), empty to look next to the file", ""))
def gpg_verify(path, signature):
    p = file(path)
    if signature.strip():
        sig = file(signature)
    else:
        sig = next((p.with_name(p.name + ext) for ext in (".sig", ".asc", ".sign") if p.with_name(p.name + ext).is_file()), None)
    args = ["--batch", "--no-tty", "--status-fd", "1", "--verify"] + ([str(sig), str(p)] if sig else [str(p)])
    out = call("gpg", args, timeout=60, ok_codes=(0, 1, 2), env={"LANG": "C", "LC_ALL": "C"})
    status = [ln.split(" ", 2)[1:] for ln in out.splitlines() if ln.startswith("[GNUPG:] ")]
    st = {s[0]: (s[1] if len(s) > 1 else "") for s in status}
    rows = [("file", p.name), ("signature", sig.name if sig else "inside the file")]
    if "GOODSIG" in st:
        keyid, _, who = st["GOODSIG"].partition(" ")
        trust = next((k.removeprefix("TRUST_").lower() for k in st if k.startswith("TRUST_")), "unknown")
        rows += [("result", "GOOD signature"), ("signed by", who), ("key", keyid), ("key trust", trust)]
        if "VALIDSIG" in st:
            rows.append(("fingerprint", st["VALIDSIG"].split()[0]))
        if trust in ("undefined", "unknown", "never"):
            rows.append(("note", "the key is not certified as trusted: compare the fingerprint with the one the author publishes"))
        if "EXPKEYSIG" in st or "REVKEYSIG" in st:
            rows.append(("warning", "the signing key is expired or revoked"))
    elif "BADSIG" in st:
        rows += [("result", "BAD signature: the file was changed or the signature belongs to another file"), ("key", st["BADSIG"].split()[0])]
    elif "NO_PUBKEY" in st:
        k = st["NO_PUBKEY"]
        rows += [("result", "cannot check: the signer's public key is missing"), ("key id", k),
                 ("next step", f"import it from the project's site or: gpg --recv-keys {k}")]
    elif "NODATA" in st or not sig and "NEWSIG" not in st:
        raise ToolError("No signature found: pick the .sig or .asc file")
    else:
        rows.append(("result", "could not verify: " + ", ".join(st) or "no status"))
    return table(rows)


@tool("archive", "hoard", "Archive inspector", "file", "Contents of 7z, RAR, TAR, ISO, CAB and other archives without unpacking, with 7-Zip, path tricks flagged",
      path("path", "Archive"))
def archive_list(path):
    p = file(path)
    raw = call("7z", ["l", "-slt", "-ba", "-pego-no-password", "-sccUTF-8", str(p)], timeout=300, ok_codes=(0, 1, 2))
    if "Wrong password" in raw or "Can not open encrypted archive" in raw:
        raise ToolError("The file list itself is encrypted: it needs the password")
    entries, cur = [], {}
    for ln in raw.splitlines() + [""]:
        if not ln.strip():
            if cur.get("Path"):
                entries.append(cur)
            cur = {}
            continue
        k, _, v = ln.partition(" = ")
        cur[k.strip()] = v
    if not entries:
        raise ToolError("7-Zip could not open this as an archive")
    files = [e for e in entries if e.get("Folder") != "+" and "D" not in e.get("Attributes", "")[:1]]
    total = sum(int(e.get("Size") or 0) for e in files)
    packed = sum(int(e.get("Packed Size") or 0) for e in files)
    enc = sum(1 for e in files if e.get("Encrypted") == "+")
    risky = [e["Path"] for e in entries if e["Path"].startswith(("/", "\\")) or ".." in Path(e["Path"].replace("\\", "/")).parts
             or re.match(r"^[A-Za-z]:", e["Path"])]
    exe = [e["Path"] for e in files if re.search(r"\.(exe|dll|scr|bat|cmd|ps1|vbs|js|jar|msi|lnk|sh|elf|apk)$", e["Path"], re.IGNORECASE)]
    head = [("type", p.suffix.lstrip(".") or "?"), ("files", len(files)), ("folders", len(entries) - len(files)), ("unpacked size", size(total)),
            ("packed", size(packed) if packed else "?"), ("encrypted entries", enc)]
    if total and packed and total / packed > 100:
        head.append(("warning", f"compression ratio {total // packed}:1, possibly an archive bomb"))
    rows = [(e["Path"][:80], size(int(e.get("Size") or 0)), (e.get("Modified") or "")[:16], "yes" if e.get("Encrypted") == "+" else "")
            for e in files[:300]]
    out = table(head) + "\n\n" + table(rows, ("path", "size", "modified", "encrypted"))
    if risky:
        out += "\n\n! paths that escape the target folder: " + ", ".join(risky[:10])
    if exe:
        out += "\n\nprograms and scripts inside: " + ", ".join(exe[:15])
    return out


@tool("loudness", "decibel", "Audio loudness", "file",
      "Integrated loudness (LUFS), range and true peak by EBU R128, how far from streaming targets, and the silent parts, with ffmpeg",
      path("path", "Audio or video file"), choice("silence", "Silence threshold", "-50 dB", "-40 dB", "-60 dB"))
def loudness(path, silence):
    p = file(path)
    thr = silence.split()[0]
    exe = need("ffmpeg")
    try:
        r = subprocess.run([exe, "-hide_banner", "-nostats", "-i", str(p), "-af", f"ebur128=peak=true,silencedetect=noise={thr}dB:d=1",
                            "-f", "null", "-"], capture_output=True, text=True, errors="replace", timeout=1800, stdin=subprocess.DEVNULL, check=False)
    except subprocess.TimeoutExpired:
        raise ToolError("ffmpeg took longer than 30 minutes") from None
    log = r.stderr
    if "Summary:" not in log:
        raise ToolError("ffmpeg could not measure this file (no audio stream?)")
    summary = log[log.rindex("Summary:"):]

    def grab(label):
        m = re.search(label + r":\s+(-?[\d.]+|-inf)", summary)
        return float(m.group(1)) if m and m.group(1) != "-inf" else None

    i, lra, tp = grab(r"\bI"), grab(r"\bLRA"), grab(r"Peak")
    rows = [("integrated loudness", f"{i} LUFS" if i is not None else "silent"), ("loudness range", f"{lra} LU" if lra is not None else "?"),
            ("true peak", f"{tp} dBTP" if tp is not None else "?")]
    if i is not None:
        for name, target in (("Spotify / YouTube", -14), ("Apple Music", -16), ("broadcast EBU R128", -23)):
            rows.append((f"vs {name} ({target})", f"{i - target:+.1f} dB"))
    if tp is not None and tp > -1:
        rows.append(("warning", "true peak above -1 dBTP: may clip after MP3/AAC encoding"))
    starts = [float(x) for x in re.findall(r"silence_start: (-?[\d.]+)", log)]
    ends = re.findall(r"silence_end: ([\d.]+) \| silence_duration: ([\d.]+)", log)
    gaps = [(f"{s // 60:.0f}:{s % 60:04.1f}", f"{float(d):.1f} s") for s, (_, d) in zip(starts, ends, strict=False)]
    out = table(rows)
    if gaps:
        out += f"\n\n{len(gaps)} silent parts below {thr} dB\n" + table(gaps[:40], ("starts", "length"))
    return out


@tool("pgp-key", "emblem", "PGP key inspector", "file", "Who a PGP public key belongs to, its algorithm, size, expiry and fingerprint, without importing it",
      path("path", "Public key (.asc, .gpg, .pub)"))
def pgp_key(path):
    p = file(path, 5_000_000)
    if b"PRIVATE KEY BLOCK" in p.read_bytes()[:4096]:
        raise ToolError("This is a private key: ego only reads public keys")
    raw = call("gpg", ["--batch", "--no-tty", "--with-colons", "--with-fingerprint", "--import-options", "show-only", "--import", str(p)],
               timeout=30, env={"LANG": "C", "LC_ALL": "C"})
    algos = {"1": "RSA", "16": "ElGamal", "17": "DSA", "18": "ECDH", "19": "ECDSA", "22": "EdDSA"}
    caps = {"e": "encrypt", "s": "sign", "c": "certify", "a": "auth"}
    keys, rows = 0, []
    for ln in raw.splitlines():
        f = ln.split(":")
        if f[0] in ("pub", "sub"):
            keys += f[0] == "pub"
            created = datetime.fromtimestamp(int(f[5]), UTC).strftime("%Y-%m-%d") if f[5].isdigit() else f[5]
            exp = datetime.fromtimestamp(int(f[6]), UTC) if f[6].isdigit() else None
            state = {"r": "REVOKED", "e": "EXPIRED"}.get(f[1], "")
            size_ = f"{algos.get(f[3], f[3])} {f[2]}" + (f" {f[16]}" if len(f) > 16 and f[16] else "")
            weak = " (weak)" if f[3] in ("1", "17") and f[2].isdigit() and int(f[2]) < 2048 else ""
            rows.append(("primary key" if f[0] == "pub" else "subkey", size_ + weak, ", ".join(caps[c] for c in f[11] if c in caps),
                         created, (exp.strftime("%Y-%m-%d") if exp else "never") + (f" {state}" if state else "")))
        elif f[0] == "fpr" and rows and len(rows[-1]) == 5:
            rows[-1] = (*rows[-1], f[9])
        elif f[0] == "uid":
            rows.append(("user id", f[9][:70], "", "", "REVOKED" if f[1] == "r" else ""))
    if not keys:
        raise ToolError("No public key found in this file")
    out = []
    for r in rows:
        if r[0] == "user id":
            out.append(("user id", r[1], "", "", r[4], ""))
        else:
            out.append(tuple(r) + (("",) if len(r) == 5 else ()))
    return f"{keys} key{'s' if keys > 1 else ''}\n\n" + table(out, ("part", "algorithm / name", "can", "created", "expires", "fingerprint"))
