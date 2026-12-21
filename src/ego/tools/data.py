import configparser
import csv
import difflib
import io
import json
import math
import re
import statistics
import tomllib
from datetime import UTC, date
from xml.dom import minidom
from xml.parsers.expat import ExpatError

from ..tool import ToolError, choice, line, number, required, table, text, tool

def _json(s: str):
    try:
        return json.loads(required(s, "JSON"))
    except json.JSONDecodeError as e:
        raise ToolError(f"Invalid JSON at line {e.lineno}, column {e.colno}: {e.msg}") from None

@tool("json-format", "align", "JSON format", "data", "Indented, readable JSON",
      text("data", "JSON"), choice("indent", "Indent", "2", "4", "tab"))
def json_format(data, indent):
    return json.dumps(_json(data), indent="\t" if indent == "tab" else int(indent), ensure_ascii=False)

@tool("json-minify", "compress", "JSON minify", "data", "One line, no whitespace", text("data", "JSON"))
def json_minify(data):
    out = json.dumps(_json(data), separators=(",", ":"), ensure_ascii=False)
    return f"{out}\n\n{len(data.encode())} → {len(out.encode())} bytes"

def _pointer(doc, pointer: str):
    if pointer in ("", "/"):
        return doc
    if not pointer.startswith("/"):
        raise ToolError("A JSON Pointer starts with /, for example /users/0/name")
    for part in pointer[1:].split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        if isinstance(doc, list):
            if not key.isdigit() or int(key) >= len(doc):
                raise ToolError(f"No such index: {key}")
            doc = doc[int(key)]
        elif isinstance(doc, dict):
            if key not in doc:
                raise ToolError(f"No such key: {key}")
            doc = doc[key]
        else:
            raise ToolError(f"Cannot step into a value at: {key}")
    return doc

@tool("json-pointer", "pointer", "JSON Pointer", "data", "Pick one value by path (RFC 6901)",
      text("data", "JSON"), line("pointer", "Path", "/"))
def json_pointer(data, pointer):
    return json.dumps(_pointer(_json(data), pointer.strip()), indent=2, ensure_ascii=False)

def _diff(a, b, at=""):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b), key=str):
            p = f"{at}/{k}"
            if k not in b:
                yield f"- {p}: {json.dumps(a[k], ensure_ascii=False)}"
            elif k not in a:
                yield f"+ {p}: {json.dumps(b[k], ensure_ascii=False)}"
            else:
                yield from _diff(a[k], b[k], p)
    elif isinstance(a, list) and isinstance(b, list):
        for i in range(max(len(a), len(b))):
            p = f"{at}/{i}"
            if i >= len(b):
                yield f"- {p}: {json.dumps(a[i], ensure_ascii=False)}"
            elif i >= len(a):
                yield f"+ {p}: {json.dumps(b[i], ensure_ascii=False)}"
            else:
                yield from _diff(a[i], b[i], p)
    elif a != b:
        yield f"~ {at or '/'}: {json.dumps(a, ensure_ascii=False)} → {json.dumps(b, ensure_ascii=False)}"

@tool("json-diff", "twin", "JSON diff", "data", "What changed between two JSON documents, by path",
      text("a", "Old JSON"), text("b", "New JSON"))
def json_diff(a, b):
    rows = list(_diff(_json(a), _json(b)))
    return "\n".join(rows) + f"\n\n{len(rows)} differences" if rows else "Both documents have the same content"

@tool("json-csv", "ledger", "JSON → CSV", "data", "A list of objects as a table", text("data", "JSON list"))
def json_csv(data):
    d = _json(data)
    if isinstance(d, dict):
        d = [d]
    if not isinstance(d, list) or not all(isinstance(x, dict) for x in d):
        raise ToolError('Expected a list of objects, for example [{"name": "a"}, {"name": "b"}]')
    columns = list(dict.fromkeys(k for x in d for k in x))
    out = io.StringIO()
    w = csv.DictWriter(out, columns, lineterminator="\n")
    w.writeheader()
    for x in d:
        w.writerow({k: json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v for k, v in x.items()})
    return out.getvalue().rstrip()

def _csv(s: str):
    s = required(s, "CSV")
    try:
        dialect = csv.Sniffer().sniff(s[:4096], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    return list(csv.DictReader(io.StringIO(s), dialect=dialect))

@tool("csv-json", "frame", "CSV → JSON", "data", "A table as a list of objects, delimiter detected", text("data", "CSV"))
def csv_json(data):
    return json.dumps(_csv(data), indent=2, ensure_ascii=False)

@tool("csv-stats", "tally", "CSV statistics", "data", "Per column: count, empty, unique, and min/max/mean/median for numbers",
      text("data", "CSV"))
def csv_stats(data):
    rows = _csv(data)
    if not rows:
        raise ToolError("No rows below the header")
    out = []
    for col in rows[0].keys():
        values = [(r.get(col) or "").strip() for r in rows]
        filled = [v for v in values if v]
        nums = []
        for v in filled:
            try:
                nums.append(float(v.replace(",", ".").replace(" ", "")))
            except ValueError:
                break
        stats = ""
        if nums and len(nums) == len(filled):
            stats = f"min {min(nums):g}  max {max(nums):g}  mean {statistics.fmean(nums):.4g}  median {statistics.median(nums):g}"
        out.append((col, len(values), len(values) - len(filled), len(set(filled)), stats))
    return f"{len(rows)} rows\n\n" + table(out, ("column", "count", "empty", "unique", "numbers"))

@tool("toml-json", "transcribe", "TOML → JSON", "data", "A TOML config as JSON", text("data", "TOML"))
def toml_json(data):
    try:
        return json.dumps(tomllib.loads(required(data, "TOML")), indent=2, ensure_ascii=False, default=str)
    except tomllib.TOMLDecodeError as e:
        raise ToolError(f"Invalid TOML: {e}") from None

@tool("xml-format", "branch", "XML format", "data", "Indented, readable XML", text("data", "XML"))
def xml_format(data):
    s = required(data, "XML")
    if len(s) > 2_000_000:
        raise ToolError("XML larger than 2 MB is not formatted")
    if "<!ENTITY" in s:
        raise ToolError("XML with entity declarations is refused (XML bomb protection)")
    try:
        out = minidom.parseString(s).toprettyxml(indent="  ")
    except ExpatError as e:
        raise ToolError(f"Invalid XML: {e}") from None
    return "\n".join(x for x in out.splitlines() if x.strip())

@tool("text-diff", "contrast", "Text diff", "data", "Line by line, as a unified diff", text("a", "Old text"), text("b", "New text"))
def text_diff(a, b):
    d = list(difflib.unified_diff(a.splitlines(), b.splitlines(), "old", "new", lineterm=""))
    return "\n".join(d) if d else "Both texts are identical"

@tool("dedupe-lines", "once", "Duplicate lines", "data", "Every line once, in the original order",
      text("data", "Text"), choice("sort", "Sort", "no", "alphabetical"))
def dedupe_lines(data, sort):
    rows = data.splitlines()
    unique = list(dict.fromkeys(rows))
    if sort == "alphabetical":
        unique.sort(key=str.casefold)
    return "\n".join(unique) + f"\n\n{len(rows)} lines, {len(unique)} kept, {len(rows) - len(unique)} duplicates removed"

@tool("radix", "radix", "Number bases", "data", "Decimal, hex, binary, octal and back, prefixes understood", line("value", "Number", "255"))
def radix(value):
    s = required(value, "number").lower().replace("_", "").replace(" ", "")
    try:
        n = int(s, 0) if s.startswith(("0x", "0b", "0o", "-0x", "-0b", "-0o")) else int(s)
    except ValueError:
        raise ToolError("Not a number: use 255, 0xff, 0b1111 or 0o377") from None
    return table([("decimal", n), ("hex", hex(n)), ("binary", bin(n)), ("octal", oct(n)), ("bits", n.bit_length()),
                  ("bytes", (n.bit_length() + 7) // 8 or 1)])

def _rgb(s: str) -> tuple[int, int, int]:
    s = required(s, "color").strip().lower()
    import re

    if m := re.fullmatch(r"#?([0-9a-f]{3}|[0-9a-f]{6})", s):
        h = m.group(1)
        h = "".join(c * 2 for c in h) if len(h) == 3 else h
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    if m := re.fullmatch(r"rgb\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)", s):
        return tuple(min(255, int(x)) for x in m.groups())
    raise ToolError("Use #e0573e, e0573e, #f80 or rgb(224, 87, 62)")

def _lum(rgb) -> float:
    def ch(c):
        c /= 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = map(ch, rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b

CRON_NAMES = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
              "sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

def _cron_field(f: str, lo: int, hi: int) -> set[int]:
    out = set()
    for part in f.lower().split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            step = int(s)
        if part in ("*", ""):
            a, b = lo, hi
        elif "-" in part:
            a, b = (int(CRON_NAMES.get(x, x)) for x in part.split("-", 1))
        else:
            a = b = int(CRON_NAMES.get(part, part))
        if not lo <= a <= hi or not lo <= b <= hi + (1 if hi == 6 else 0):
            raise ToolError(f"Out of range: {part} ({lo}–{hi})")
        out.update(x % 7 if hi == 6 else x for x in range(a, b + 1, step))
    return out

@tool("cron", "clockwork", "Cron explainer", "data", "The next run times of a cron expression", line("expr", "Expression", "*/15 9-17 * * mon-fri"),
      line("count", "Runs to show", "8"))
def cron(expr, count):
    from datetime import datetime, timedelta

    parts = required(expr, "expression").split()
    aliases = {"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *"}
    if len(parts) == 1 and parts[0] in aliases:
        parts = aliases[parts[0]].split()
    if len(parts) != 5:
        raise ToolError("Five fields: minute hour day month weekday")
    try:
        mi, ho, dom, mo, dow = (_cron_field(p, lo, hi) for p, (lo, hi) in zip(parts, ((0, 59), (0, 23), (1, 31), (1, 12), (0, 6))))
    except ValueError:
        raise ToolError("A field is not a number, range, list or step") from None
    n = number(count, "Runs", 1, 50)
    t = datetime.now().replace(second=0, microsecond=0) + timedelta(minutes=1)
    runs, end = [], t + timedelta(days=366 * 2)
    day_any, dow_any = parts[2] == "*", parts[4] == "*"
    while len(runs) < n and t < end:
        day_ok = (t.day in dom) if dow_any else (t.isoweekday() % 7 in dow) if day_any else (t.day in dom or t.isoweekday() % 7 in dow)
        if t.month in mo and day_ok and t.hour in ho and t.minute in mi:
            runs.append(t.strftime("%Y-%m-%d %a %H:%M"))
            t += timedelta(minutes=1)
        elif t.month not in mo or not day_ok:
            t = (t + timedelta(days=1)).replace(hour=0, minute=0)
        elif t.hour not in ho:
            t = (t + timedelta(hours=1)).replace(minute=0)
        else:
            t += timedelta(minutes=1)
    return " ".join(parts) + "\n\n" + ("\n".join(runs) if runs else "Never runs in the next two years")

def _shape(v, depth=0):
    pad = "  " * depth
    if isinstance(v, dict):
        return "{\n" + "\n".join(f"{pad}  {k}: {_shape(x, depth + 1)}" for k, x in v.items()) + f"\n{pad}}}"
    if isinstance(v, list):
        if not v:
            return "[]"
        kinds = {type(x).__name__ for x in v}
        return f"[{len(v)} × " + (_shape(v[0], depth) if len(kinds) == 1 else " | ".join(sorted(kinds))) + "]"
    return {"str": "string", "int": "integer", "float": "number", "bool": "boolean", "NoneType": "null"}[type(v).__name__]

@tool("json-shape", "outline", "JSON structure", "data", "The shape and types of a JSON document at a glance", text("data", "JSON"))
def json_shape(data):
    return _shape(_json(data))

@tool("csv-markdown", "markdown", "CSV → Markdown table", "data", "Paste-ready table for a README or a note", text("data", "CSV"))
def csv_markdown(data):
    rows = _csv(data)
    if not rows:
        raise ToolError("No rows below the header")
    cols = list(rows[0].keys())

    def cell(v):
        return str(v or "").replace("|", "\\|").replace("\n", " ")

    out = ["| " + " | ".join(cols) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    out += ["| " + " | ".join(cell(r.get(c)) for c in cols) + " |" for r in rows]
    return "\n".join(out)

@tool("chmod", "permit", "Permission calculator", "data", "Octal and rwx permissions both ways, with what each class may do",
      line("value", "Mode (755, 0644 or rwxr-xr-x)"))
def chmod(value):
    v = required(value, "mode")
    if re.fullmatch(r"0?[0-7]{3,4}", v):
        n = int(v, 8)
    elif re.fullmatch(r"[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-]", v):
        n = 0
        for i, c in enumerate(v):
            if c != "-":
                n |= 1 << (8 - i)
        n |= (0o4000 if v[2] in "sS" else 0) | (0o2000 if v[5] in "sS" else 0) | (0o1000 if v[8] in "tT" else 0)
        for i, c in ((2, "S"), (5, "S"), (8, "T")):
            if v[i] == c:
                n &= ~(1 << (8 - i))
    else:
        raise ToolError("Expected octal like 755 or symbolic like rwxr-xr-x")
    sym = "".join(c if n & (1 << (8 - i)) else "-" for i, c in enumerate("rwxrwxrwx"))
    for bit, i, on, off in ((0o4000, 2, "s", "S"), (0o2000, 5, "s", "S"), (0o1000, 8, "t", "T")):
        if n & bit:
            sym = sym[:i] + (on if sym[i] == "x" else off) + sym[i + 1:]
    rows = [(who, ", ".join(w for w, b in (("read", 4), ("write", 2), ("execute", 1)) if (n >> shift) & b) or "nothing")
            for who, shift in (("owner", 6), ("group", 3), ("others", 0))]
    notes = [t for bit, t in ((0o4000, "setuid: runs as the file owner"), (0o2000, "setgid: runs as the group / inherits group"),
                              (0o1000, "sticky: only owners may delete in this folder"), (0o002, "WARNING: anyone can write"))
             if n & bit]
    return table([("octal", f"{n:04o}"), ("symbolic", sym), ("command", f"chmod {n:04o} FILE")]) + "\n\n" + table(rows) + \
        ("\n\n" + "\n".join(notes) if notes else "")

def _num(x: float) -> str:
    return f"{x:,.6f}".rstrip("0").rstrip(".") or "0"

@tool("bytes", "scale", "Size converter", "data", "A size in every unit, decimal (kB) and binary (KiB)", line("value", "Size (1.5 GB, 4096, 2 TiB)"))
def bytes_(value):
    m = re.fullmatch(r"\s*([\d.]+)\s*([kmgtp]?)(i?)(b?)\s*", required(value, "size"), re.IGNORECASE)
    if not m:
        raise ToolError("Expected a number with an optional unit, like 1.5 GB or 512 MiB")
    n = float(m[1]) if m[1].count(".") <= 1 and m[1] != "." else None
    if n is None:
        raise ToolError("Not a number")
    if m[2]:
        n *= (1024 if m[3] else 1000) ** ("kmgtp".index(m[2].lower()) + 1)
    rows = [("bytes", f"{n:,.0f}"), ("bits", f"{n * 8:,.0f}")]
    for i, u in enumerate("KMGTP", 1):
        rows.append((f"{u}B / {u}iB", f"{_num(n / 1000 ** i)}  /  {_num(n / 1024 ** i)}"))
    return table(rows)

@tool("ini", "dossier", "INI and .env viewer", "data", "Sections and keys of an INI or .env file, values masked when they look secret",
      text("data", "INI or .env content"))
def ini(data):
    secret = re.compile(r"pass|secret|token|key|auth|cred|private", re.IGNORECASE)

    def show(k, v):
        return (v[:2] + "…" + f" ({len(v)} chars, masked)") if secret.search(k) and v else v

    body = required(data, "content")
    if not re.search(r"^\s*\[", body, re.MULTILINE):
        rows = []
        for n, ln in enumerate(body.splitlines(), 1):
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            k, eq, v = ln.removeprefix("export ").partition("=")
            if not eq:
                rows.append((n, "?", f"line has no '=': {ln[:40]}"))
                continue
            rows.append((n, k.strip(), show(k, v.strip().strip("'\""))))
        return f"{len(rows)} entries\n\n" + table(rows, ("line", "key", "value"))
    cp = configparser.ConfigParser(interpolation=None)
    try:
        cp.read_string(body)
    except configparser.Error as e:
        raise ToolError(f"Invalid INI: {e.message.splitlines()[0]}") from None
    out = []
    for s in cp.sections():
        out.append(f"[{s}]\n" + table([(k, show(k, v)) for k, v in cp.items(s, raw=True)]))
    return "\n\n".join(out) or "No sections"

SNOWFLAKE = {"discord": (1420070400000, ("worker", "process")), "x / twitter": (1288834974657, ("datacenter", "worker")),
             "instagram": (1314220021721, ())}

@tool("snowflake", "flake", "Snowflake decoder", "data", "When a Discord, X or Instagram ID was created, and what else is packed into it",
      line("id", "Snowflake ID"), choice("platform", "Platform", "discord", "x / twitter", "instagram"))
def snowflake(id, platform):
    from datetime import datetime

    s = required(id, "ID")
    m = re.search(r"\d{15,20}", s)
    if not m:
        raise ToolError("Expected a 15–20 digit ID")
    n = int(m.group())
    epoch, parts = SNOWFLAKE[platform]
    if platform == "instagram":
        ms = (n >> 23) + epoch
        extra = [("shard", (n >> 10) & 0x1FFF), ("sequence", n & 0x3FF)]
    else:
        ms = (n >> 22) + epoch
        extra = [(parts[0], (n >> 17) & 0x1F), (parts[1], (n >> 12) & 0x1F), ("increment", n & 0xFFF)]
    when = datetime.fromtimestamp(ms / 1000, UTC)
    age = datetime.now(UTC) - when
    rows = [("id", n), ("created (UTC)", when.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]),
            ("created (local)", when.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")), ("unix ms", ms),
            ("age", f"{age.days // 365} years {age.days % 365} days" if age.days >= 0 else "in the future: wrong platform?")] + extra
    return table(rows)

HTTP_STATUS = {
    100: ("Continue", "keep sending the request body"), 101: ("Switching Protocols", "the server agreed to switch, e.g. to WebSocket"),
    103: ("Early Hints", "preload these while the answer is prepared"),
    200: ("OK", "it worked"), 201: ("Created", "a new resource was made"), 202: ("Accepted", "queued, not finished yet"),
    204: ("No Content", "it worked, nothing to send back"), 206: ("Partial Content", "a range of the file, as asked"),
    301: ("Moved Permanently", "use the new address from now on"), 302: ("Found", "temporarily somewhere else"),
    303: ("See Other", "fetch the result from another address with GET"), 304: ("Not Modified", "your cached copy is still good"),
    307: ("Temporary Redirect", "somewhere else for now, same method"), 308: ("Permanent Redirect", "moved for good, same method"),
    400: ("Bad Request", "the request is malformed"), 401: ("Unauthorized", "log in first: no or wrong credentials"),
    402: ("Payment Required", "pay or upgrade the plan"), 403: ("Forbidden", "logged in or not, you may not have this"),
    404: ("Not Found", "nothing at this address"), 405: ("Method Not Allowed", "this address does not take that method"),
    406: ("Not Acceptable", "no version in the format you asked for"), 408: ("Request Timeout", "the request came in too slowly"),
    409: ("Conflict", "clashes with the current state, e.g. an edit conflict"), 410: ("Gone", "deleted on purpose, will not come back"),
    411: ("Length Required", "send a Content-Length header"), 412: ("Precondition Failed", "an If-Match style condition failed"),
    413: ("Content Too Large", "the upload is bigger than the server takes"), 414: ("URI Too Long", "the address is too long"),
    415: ("Unsupported Media Type", "wrong Content-Type for this endpoint"), 416: ("Range Not Satisfiable", "the range is outside the file"),
    418: ("I'm a teapot", "an April fools' code, sometimes used to refuse bots"), 421: ("Misdirected Request", "this server does not serve that host"),
    422: ("Unprocessable Content", "well formed, but the values do not validate"), 423: ("Locked", "the resource is locked"),
    425: ("Too Early", "replayed too early in a TLS handshake"), 426: ("Upgrade Required", "switch protocol, e.g. to a newer TLS"),
    428: ("Precondition Required", "send a conditional request"), 429: ("Too Many Requests", "rate limited: slow down and retry later"),
    431: ("Request Header Fields Too Large", "too many or too big headers, often cookies"),
    451: ("Unavailable For Legal Reasons", "blocked for legal reasons"),
    500: ("Internal Server Error", "the server crashed on this request"), 501: ("Not Implemented", "the server does not support this"),
    502: ("Bad Gateway", "a proxy got a bad answer from the server behind it"), 503: ("Service Unavailable", "overloaded or in maintenance"),
    504: ("Gateway Timeout", "a proxy waited too long for the server behind it"), 505: ("HTTP Version Not Supported", "wrong HTTP version"),
    507: ("Insufficient Storage", "the server ran out of space"), 508: ("Loop Detected", "the server found an infinite loop"),
    511: ("Network Authentication Required", "log in to the network first, e.g. a hotel Wi-Fi portal"),
    520: ("Cloudflare: Unknown Error", "the origin sent something Cloudflare did not understand"),
    521: ("Cloudflare: Web Server Is Down", "the origin refused the connection"), 522: ("Cloudflare: Connection Timed Out", "the origin did not answer"),
    523: ("Cloudflare: Origin Is Unreachable", "no route to the origin"), 524: ("Cloudflare: A Timeout Occurred", "the origin took over 100 s"),
    525: ("Cloudflare: SSL Handshake Failed", "TLS between Cloudflare and the origin failed"),
    526: ("Cloudflare: Invalid SSL Certificate", "the origin's certificate is not valid"),
}
HTTP_CLASS = {1: ("informational", "nobody, keep going"), 2: ("success", "nobody"), 3: ("redirect", "nobody, follow it"),
              4: ("client error", "the client: fix the request"), 5: ("server error", "the server: retry later or tell its owner")}

@tool("http-status", "verdict", "HTTP status codes", "data", "What a status code means and whose fault it is, or search them by name",
      line("code", "Status code or part of its name"))
def http_status(code):
    q = required(code, "status code").lower()
    if q.isdigit():
        n = int(q)
        if not 100 <= n <= 599:
            raise ToolError("Status codes run from 100 to 599")
        kind, blame = HTTP_CLASS[n // 100]
        name, meaning = HTTP_STATUS.get(n, (f"unassigned {n // 100}xx code", f"treat it as a generic {kind}"))
        return table([("code", n), ("name", name), ("means", meaning), ("class", kind), ("whose fault", blame)])
    hits = [(n, name, meaning) for n, (name, meaning) in HTTP_STATUS.items() if q in name.lower() or q in meaning.lower()]
    if not hits:
        raise ToolError(f"No status code mentions “{q}”")
    return table(hits, ("code", "name", "means"))

def coordinates(value: str) -> tuple[float, float]:
    s = value.strip().upper().replace("°", " ").replace("′", " ").replace("″", " ").replace("'", " ").replace('"', " ")
    tokens = re.findall(r"-?\d+(?:\.\d+)?|[NSEW]", s)
    groups = []
    if tokens and tokens[0] in "NSEW":
        for t in tokens:
            if t in "NSEW":
                groups.append(([], t))
            else:
                groups[-1][0].append(float(t))
    else:
        current = []
        for t in tokens:
            if t in "NSEW":
                groups.append((current, t))
                current = []
            else:
                current.append(float(t))
        if current:
            groups.append((current, None))
    if not any(h for _, h in groups) and len(groups) == 1:
        nums = groups[0][0]
        if len(nums) not in (2, 4, 6):
            raise ToolError("Expected two numbers like 47.4979, 19.0402 or degrees, minutes and seconds with N/S/E/W")
        k = len(nums) // 2
        groups = [(nums[:k], None), (nums[k:], None)]
    if len(groups) != 2 or any(not 1 <= len(g) <= 3 for g, _ in groups):
        raise ToolError("Expected one point: latitude and longitude, e.g. 47.4979, 19.0402 or 47°29'52\"N 19°02'25\"E")
    values = []
    for parts, hemi in groups:
        sign = -1 if parts[0] < 0 or hemi in ("S", "W") else 1
        v = abs(parts[0]) + sum(p / 60 ** i for i, p in enumerate(parts[1:], 1))
        values.append((sign * v, hemi))
    (a, ha), (b, hb) = values
    if ha in ("E", "W") or hb in ("N", "S"):
        a, b = b, a
    if not -90 <= a <= 90 or not -180 <= b <= 180:
        raise ToolError("Latitude must be within ±90 and longitude within ±180")
    return a, b

def dms(v: float, pos: str, neg: str) -> str:
    d = abs(v)
    deg, minutes = int(d), (d - int(d)) * 60
    return f"{deg}°{int(minutes):02d}'{(minutes - int(minutes)) * 60:04.1f}\"{pos if v >= 0 else neg}"

BOTS = ("googlebot", "bingbot", "duckduckbot", "baiduspider", "yandexbot", "applebot", "facebookexternalhit", "twitterbot", "discordbot",
        "slackbot", "telegrambot", "whatsapp", "gptbot", "chatgpt-user", "claudebot", "perplexitybot", "ahrefsbot", "semrushbot", "petalbot")
WINDOWS = {"10.0": "10 or 11", "6.3": "8.1", "6.2": "8", "6.1": "7", "6.0": "Vista", "5.1": "XP"}

@tool("user-agent", "disguise", "User-Agent parser", "data", "Browser, version, system and device behind a User-Agent string, bots included",
      text("ua", "User-Agent"))
def user_agent(ua):
    s = required(ua, "User-Agent").splitlines()[0].strip()
    low = s.lower()
    bot = next((b for b in BOTS if b in low), None)
    tools = re.search(r"^(curl|wget|python-requests|python-urllib|go-http-client|okhttp|axios|node-fetch|postmanruntime|httpie)[/ ]?([\d.]*)", low)
    browser = next(((name, m.group(1)) for name, pat in (("Edge", r"edg(?:e|a|ios)?/([\d.]+)"), ("Opera", r"(?:opr|opera)/([\d.]+)"),
                    ("Samsung Internet", r"samsungbrowser/([\d.]+)"), ("Vivaldi", r"vivaldi/([\d.]+)"), ("Firefox", r"(?:firefox|fxios)/([\d.]+)"),
                    ("Chrome", r"(?:chrome|crios)/([\d.]+)"), ("Safari", r"version/([\d.]+).*safari/"))
                    if (m := re.search(pat, low))), None)
    if (m := re.search(r"windows nt ([\d.]+)", low)):
        system = "Windows " + WINDOWS.get(m.group(1), m.group(1))
    elif (m := re.search(r"android ([\d.]+)", low)):
        system = f"Android {m.group(1)}"
    elif (m := re.search(r"(?:iphone|cpu) os ([\d_]+)", low)):
        system = "iOS " + m.group(1).replace("_", ".")
    elif (m := re.search(r"mac os x ([\d_.]+)", low)):
        system = "macOS " + m.group(1).replace("_", ".")
    elif "cros" in low:
        system = "ChromeOS"
    elif "linux" in low:
        system = "Linux"
    else:
        system = "unknown"
    device = ("bot" if bot else "script or tool" if tools else "tablet" if re.search(r"ipad|tablet", low) or ("android" in low and "mobile" not in low)
              else "phone" if re.search(r"mobile|iphone", low) else "desktop" if system != "unknown" else "unknown")
    rows = [("browser", f"{browser[0]} {browser[1]}" if browser else (f"{tools.group(1)} {tools.group(2)}".strip() if tools else "unknown")),
            ("system", system), ("device", device)]
    if bot:
        rows.append(("crawler", f"{bot}: claims to be a bot; real ones can be checked with reverse DNS (echo)"))
    if "headless" in low:
        rows.append(("note", "headless browser: automation, not a person"))
    return table(rows)

ROMAN = [(1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"), (50, "L"), (40, "XL"), (10, "X"), (9, "IX"),
         (5, "V"), (4, "IV"), (1, "I")]

def _to_roman(n: int) -> tuple[str, list[str]]:
    out, steps = "", []
    for v, s in ROMAN:
        k, n = divmod(n, v)
        if k:
            out += s * k
            steps.append(f"{s * k} = {v * k}")
    return out, steps

def _zone(name: str):
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

    n = name.strip()
    if n.lower() in ("", "local"):
        return None, "local"
    if n.upper() in ("UTC", "Z", "GMT"):
        return ZoneInfo("UTC"), "UTC"
    try:
        return ZoneInfo(n), n
    except (ZoneInfoNotFoundError, ValueError):
        pass
    try:
        zones = available_timezones()
    except (OSError, ValueError):
        zones = set()
    if not zones:
        raise ToolError("No time zone data on this system")
    key = n.lower().replace(" ", "_")
    hits = sorted(z for z in zones if key in z.lower())
    exact = [z for z in hits if z.lower().rsplit("/", 1)[-1] == key]
    if len(exact) == 1 or len(hits) == 1:
        z = (exact or hits)[0]
        return ZoneInfo(z), z
    if hits:
        raise ToolError(f"“{n}” matches several zones: {', '.join(hits[:8])}")
    raise ToolError(f"Unknown time zone “{n}”: use names like Europe/Budapest, America/New_York or a city like Tokyo")

DURATION_UNITS = {"w": 604800, "week": 604800, "weeks": 604800, "d": 86400, "day": 86400, "days": 86400, "h": 3600, "hr": 3600,
                  "hrs": 3600, "hour": 3600, "hours": 3600, "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60, "s": 1,
                  "sec": 1, "secs": 1, "second": 1, "seconds": 1, "ms": 0.001}

def _duration(s: str) -> float:
    v = s.strip().lower()
    if re.fullmatch(r"-?\d+(\.\d+)?", v):
        return float(v)
    if m := re.fullmatch(r"(?:(\d+):)?(\d{1,2}):(\d{1,2}(?:\.\d+)?)", v):
        return int(m.group(1) or 0) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
    m = re.fullmatch(r"p(?:(\d+(?:\.\d+)?)w)?(?:(\d+(?:\.\d+)?)d)?(?:t(?:(\d+(?:\.\d+)?)h)?(?:(\d+(?:\.\d+)?)m)?(?:(\d+(?:\.\d+)?)s)?)?", v)
    if m and v not in ("p", "pt"):
        w, d, h, mi, se = (float(x or 0) for x in m.groups())
        return w * 604800 + d * 86400 + h * 3600 + mi * 60 + se
    parts = re.findall(r"(\d+(?:\.\d+)?)\s*([a-z]+)", v)
    if parts and re.fullmatch(r"(?:\s*\d+(?:\.\d+)?\s*[a-z]+\s*,?)+", v):
        total = 0.0
        for num, unit in parts:
            if unit not in DURATION_UNITS:
                raise ToolError(f"Unknown unit “{unit}”: use w, d, h, m, s or ms")
            total += float(num) * DURATION_UNITS[unit]
        return total
    raise ToolError("Use seconds, 1h30m, 2 days 4 hours, 01:30:00 or ISO 8601 like PT1H30M")

_ALIGNMENT = re.compile(r":?-+:?")

def _table_row(line, number):
    """The cells of one Markdown table row: split on unescaped |, with \\| read back as |."""
    s = line.strip()
    if "|" not in s:
        raise ToolError(f"Line {number} is not a table row: it has no | between cells")
    cells, cell, i = [], "", 0
    while i < len(s):
        if s[i] == "\\" and s[i + 1:i + 2] == "|":
            cell += "|"
            i += 2
            continue
        if s[i] == "|":
            cells.append(cell)
            cell = ""
        else:
            cell += s[i]
        i += 1
    cells.append(cell)
    if s.startswith("|"):
        cells.pop(0)
    if s.endswith("|") and not s.endswith("\\|"):
        cells.pop()
    return [c.strip() for c in cells]

@tool("markdown-csv", "sheet", "Markdown table → CSV", "data", "A table from a README or a note as CSV, | escapes handled",
      text("data", "Markdown table"))
def markdown_csv(data):
    lines = [(n, s) for n, s in enumerate(required(data, "Markdown table").splitlines(), 1) if s.strip()]
    rows = [(n, _table_row(s, n)) for n, s in lines]
    if len(rows) > 1 and all(_ALIGNMENT.fullmatch(c) for c in rows[1][1]):
        del rows[1]
    width = len(rows[0][1])
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    for n, cells in rows:
        if len(cells) > width:
            raise ToolError(f"Line {n} has {len(cells)} cells but the header has {width}")
        w.writerow(cells + [""] * (width - len(cells)))
    return out.getvalue().rstrip("\n")

SEMVER = re.compile(r"^v?(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?(?:\.(0|[1-9]\d*))?(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$")

def _semver(v: str) -> tuple:
    m = SEMVER.match(v.strip())
    if not m:
        raise ToolError(f"Not a version: {v} (expected like 1.4.2, v2.0.0-rc.1)")
    pre = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in m.group(4).split(".")) if m.group(4) else None
    return int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0), pre

def _semver_key(v: tuple):
    return v[:3], (1,) if v[3] is None else (0, v[3])

def _satisfies(v: tuple, rule: str) -> bool:
    for part in rule.replace(",", " ").split():
        m = re.match(r"^(\^|~|>=|<=|>|<|=)?(.+)$", part)
        op, want = m.group(1) or "=", _semver(m.group(2))
        a, b = _semver_key(v), _semver_key(want)
        if op == "^":
            top = (want[0] + 1, 0, 0) if want[0] else (0, want[1] + 1, 0) if want[1] else (0, 0, want[2] + 1)
            ok = b <= a < ((top), (0,))
        elif op == "~":
            ok = b <= a < ((want[0], want[1] + 1, 0), (0,))
        else:
            ok = {"=": a[0] == b[0] and a[1] == b[1], ">=": a >= b, "<=": a <= b, ">": a > b, "<": a < b}[op]
        if not ok:
            return False
    return True

@tool("semver", "ladder", "Version compare", "data", "Sort versions the semantic-versioning way, check them against a range like ^1.2 or >=2 <3, and see the next bumps",
      text("versions", "Versions (one per line or space-separated)"), line("range", "Range (optional): ^1.2.0, ~1.4, >=2.0.0 <3"))
def semver(versions, range):
    raw = required(versions, "versions").split()
    parsed = sorted(((_semver(v), v) for v in raw), key=lambda p: _semver_key(p[0]))
    rows = [(v, "pre-release" if p[3] else "", ("yes" if _satisfies(p, range) else "no") if range.strip() else "") for p, v in parsed]
    out = "Oldest to newest\n" + table(rows, ("version", "", "in range" if range.strip() else ""))
    top, name = parsed[-1]
    if range.strip():
        fit = [v for p, v in parsed if _satisfies(p, range)]
        out += f"\n\nNewest in {range.strip()}: {fit[-1] if fit else 'none'}"
    major, minor, patch, pre = top
    bumps = [("patch", f"{major}.{minor}.{patch if pre else patch + 1}"), ("minor", f"{major}.{minor + 1}.0"), ("major", f"{major + 1}.0.0")]
    return out + f"\n\nNext after {name}\n" + table(bumps)

UNITS = {
    "length": {"mm": 0.001, "cm": 0.01, "m": 1, "km": 1000, "in": 0.0254, "ft": 0.3048, "yd": 0.9144, "mi": 1609.344, "nmi": 1852},
    "mass": {"mg": 1e-6, "g": 0.001, "kg": 1, "t": 1000, "oz": 0.028349523125, "lb": 0.45359237, "st": 6.35029318},
    "volume": {"ml": 0.001, "cl": 0.01, "dl": 0.1, "l": 1, "m3": 1000, "tsp": 0.00492892, "tbsp": 0.0147868, "floz": 0.0295735, "cup": 0.236588, "gal": 3.78541},
    "area": {"mm2": 1e-6, "cm2": 1e-4, "m2": 1, "ha": 1e4, "km2": 1e6, "ft2": 0.09290304, "acre": 4046.8564224},
    "speed": {"m/s": 1, "km/h": 1 / 3.6, "mph": 0.44704, "kn": 1852 / 3600, "ft/s": 0.3048},
    "pressure": {"pa": 1, "hpa": 100, "kpa": 1000, "bar": 1e5, "mbar": 100, "psi": 6894.757, "atm": 101325, "mmhg": 133.322},
    "energy": {"j": 1, "kj": 1000, "cal": 4.184, "kcal": 4184, "wh": 3600, "kwh": 3.6e6, "ev": 1.602176634e-19},
    "power": {"w": 1, "kw": 1000, "mw": 1e6, "hp": 745.69987},
    "angle": {"deg": 1, "rad": 180 / math.pi, "grad": 0.9, "arcmin": 1 / 60, "arcsec": 1 / 3600, "turn": 360},
}
UNIT_ALIASES = {"meter": "m", "metre": "m", "meters": "m", "inch": "in", "inches": "in", '"': "in", "feet": "ft", "foot": "ft", "'": "ft",
                "mile": "mi", "miles": "mi", "kilo": "kg", "pound": "lb", "lbs": "lb", "ounce": "oz", "liter": "l", "litre": "l",
                "kmh": "km/h", "kph": "km/h", "knot": "kn", "knots": "kn", "°": "deg", "degree": "deg", "degrees": "deg",
                "°c": "c", "°f": "f", "celsius": "c", "fahrenheit": "f", "kelvin": "k", "m²": "m2", "km²": "km2", "m³": "m3"}
TEMPS = {"c": (lambda v: v, lambda v: v), "f": (lambda v: (v - 32) * 5 / 9, lambda v: v * 9 / 5 + 32),
         "k": (lambda v: v - 273.15, lambda v: v + 273.15)}

def _fmt(v: float) -> str:
    return f"{v:.6g}" if v and (abs(v) >= 1e9 or abs(v) < 1e-4) else f"{v:,.6f}".rstrip("0").rstrip(".").replace(",", " ")

def _int(s: str, what: str) -> int:
    try:
        return int(required(s, what).replace("_", "").replace(" ", ""), 0)
    except ValueError:
        raise ToolError(f"{what}: use 42, 0x2a, 0b101010 or 0o52") from None

@tool("bitwise", "lattice", "Bit calculator", "data", "AND, OR, XOR, NOT and shifts of two numbers with every bit shown, which bits are set, for registers and flags",
      line("a", "A (42, 0x2a, 0b1010)"), line("b", "B (optional)"), choice("width", "Width", "8", "16", "32", "64"))
def bitwise(a, b, width):
    w = int(width)
    mask = (1 << w) - 1
    x = _int(a, "A")
    if not -(1 << (w - 1)) <= x <= mask:
        raise ToolError(f"A does not fit in {w} bits")
    x &= mask
    y = _int(b, "B") & mask if b and b.strip() else None
    sh = y if y is not None and y < w else 1

    def show(v):
        bits = f"{v & mask:0{w}b}"
        return (" ".join(bits[i:i + 4] for i in range(0, w, 4)), f"0x{v & mask:0{w // 4}X}", v & mask)

    rows = [("A", *show(x))]
    if y is not None:
        rows += [("B", *show(y)), ("A AND B", *show(x & y)), ("A OR B", *show(x | y)), ("A XOR B", *show(x ^ y)), ("A AND NOT B", *show(x & ~y))]
    rows += [("NOT A", *show(~x)), (f"A << {sh}", *show(x << sh)), (f"A >> {sh}", *show(x >> sh))]
    setbits = [str(i) for i in range(w) if x >> i & 1]
    signed = x - (1 << w) if x >> (w - 1) else x
    return (table(rows, ("", "binary", "hex", "decimal")) + f"\n\nA as signed {w}-bit: {signed}\nbits set in A: {len(setbits)}"
            + (f" (bit {', '.join(setbits)})" if setbits else ""))

RATIOS = {(16, 9): "widescreen (HD, 4K, YouTube)", (4, 3): "classic TV, iPad, many sensors", (3, 2): "35 mm photo, DSLR", (1, 1): "square (Instagram)",
          (9, 16): "vertical video (TikTok, Reels, Shorts)", (21, 9): "ultrawide", (16, 10): "laptop screen", (4, 5): "Instagram portrait",
          (2, 3): "portrait photo", (5, 4): "old monitor, large format", (32, 9): "super ultrawide", (64, 27): "ultrawide (2560x1080)"}

BANDS = ["black", "brown", "red", "orange", "yellow", "green", "blue", "violet", "grey", "white"]
MULT = {**{c: 10 ** i for i, c in enumerate(BANDS)}, "gold": 0.1, "silver": 0.01}
TOL = {"brown": "±1%", "red": "±2%", "green": "±0.5%", "blue": "±0.25%", "violet": "±0.1%", "grey": "±0.05%", "gold": "±5%", "silver": "±10%"}
E12 = [1.0, 1.2, 1.5, 1.8, 2.2, 2.7, 3.3, 3.9, 4.7, 5.6, 6.8, 8.2]
E24 = [1.0, 1.1, 1.2, 1.3, 1.5, 1.6, 1.8, 2.0, 2.2, 2.4, 2.7, 3.0, 3.3, 3.6, 3.9, 4.3, 4.7, 5.1, 5.6, 6.2, 6.8, 7.5, 8.2, 9.1]

def _ohms(v: float) -> str:
    for lim, suf in ((1e6, "M"), (1e3, "k")):
        if v >= lim:
            return f"{v / lim:g}{suf}Ω"
    return f"{v:g}Ω"

def _parse_ohms(s: str, what: str = "value") -> float:
    m = re.fullmatch(r"\s*(\d+(?:[.,]\d+)?)\s*([kKmMrR]?)(\d*)\s*(?:ohms?|Ω)?\s*", s)
    if not m:
        raise ToolError(f"{what}: write it like 220, 4.7k, 4k7 or 1M")
    v = float(m.group(1).replace(",", ".") + ("." + m.group(3) if m.group(3) else ""))
    return v * {"k": 1e3, "m": 1e6, "r": 1, "": 1}[m.group(2).lower()]

def _nearest(v: float, series: list[float]) -> float:
    if v <= 0:
        raise ToolError("Value must be above zero")
    d = 10 ** math.floor(math.log10(v))
    return min((x * d for x in series + [10.0]), key=lambda x: abs(x - v))

def _amount(value, what, speed=False):
    m = re.fullmatch(r"\s*(\d+(?:[.,]\d+)?)\s*([KMGTkmgt]?)(i?)(bits?|b|B|bytes?)?\s*(/s|ps)?\s*", required(value, what))
    if not m:
        raise ToolError(f"{what}: write it like {'100 Mbit/s or 12 MB/s' if speed else '4.7 GB or 700 MB'}")
    n = float(m.group(1).replace(",", "."))
    unit = m.group(4) or ("bit" if speed else "B")
    n *= (1024 if m.group(3) else 1000) ** " KMGT".index(m.group(2).upper() or ("M" if speed and not m.group(4) else " "))
    bits = unit.startswith("bit") or (speed and unit == "b")
    if not n:
        raise ToolError(f"{what}: must be more than 0")
    return n / 8 if bits else n

def _clock(sec):
    sec = round(sec)
    if sec < 60:
        return f"{max(sec, 1)} s"
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m, s = divmod(r, 60)
    return " ".join(f"{v} {u}" for v, u in ((d, "d"), (h, "h"), (m, "min"), (s, "s")) if v)

def _pnum(v, what):
    try:
        return float(required(v, what).replace(",", ".").replace(" ", "").rstrip("%"))
    except ValueError:
        raise ToolError(f"{what}: expected a number") from None

def _g(x):
    return f"{x:,.6g}" if abs(x) < 1e15 else f"{x:.6e}"

def _easter(y: int):
    from datetime import date as d

    a, b, c = y % 19, y // 100, y % 100
    h = (19 * a + b - b // 4 - (b - (b + 8) // 25 + 1) // 3 + 15) % 30
    l_ = (32 + 2 * (b % 4) + 2 * (c // 4) - h - c % 4) % 7
    m = (h + l_ - 7 * ((a + 11 * h + 22 * l_) // 451) + 114)
    return d(y, m // 31, m % 31 + 1)

def _hu_holidays(y: int) -> set:
    from datetime import date as d, timedelta as td

    e = _easter(y)
    fixed = {d(y, 1, 1), d(y, 3, 15), d(y, 5, 1), d(y, 8, 20), d(y, 10, 23), d(y, 11, 1), d(y, 12, 24), d(y, 12, 25), d(y, 12, 26)}
    return fixed | {e - td(days=2), e + td(days=1), e + td(days=50)}

def _jd_time(j, zone):
    from datetime import datetime, timedelta

    t = datetime(2000, 1, 1, 12, tzinfo=UTC) + timedelta(days=j - 2451545)
    return t.astimezone(zone) if zone else t.astimezone()

def _sun_events(day, lat, lon):
    n = day.toordinal() - date(2000, 1, 1).toordinal()
    js = n - lon / 360
    m = math.radians((357.5291 + 0.98560028 * js) % 360)
    c = 1.9148 * math.sin(m) + 0.02 * math.sin(2 * m) + 0.0003 * math.sin(3 * m)
    lam = math.radians((math.degrees(m) + c + 180 + 102.9372) % 360)
    transit = 2451545 + js + 0.0053 * math.sin(m) - 0.0069 * math.sin(2 * lam)
    dec = math.asin(math.sin(lam) * math.sin(math.radians(23.4397)))
    phi = math.radians(lat)
    out = {}
    for name, h0 in (("sunrise", -0.833), ("civil", -6), ("nautical", -12), ("astronomical", -18)):
        cw = (math.sin(math.radians(h0)) - math.sin(phi) * math.sin(dec)) / (math.cos(phi) * math.cos(dec))
        if cw > 1:
            out[name] = "below"
        elif cw < -1:
            out[name] = "above"
        else:
            w = math.degrees(math.acos(cw)) / 360
            out[name] = (transit - w, transit + w)
    return transit, out

def _moon(j):
    t = (j - 2451545) / 36525
    d = (297.8501921 + 445267.1114034 * t) % 360
    m = math.radians(357.5291092 + 35999.0502909 * t)
    mp = math.radians(134.9633964 + 477198.8675055 * t)
    dr = math.radians(d)
    i = 180 - d - 6.289 * math.sin(mp) + 2.1 * math.sin(m) - 1.274 * math.sin(2 * dr - mp) - 0.658 * math.sin(2 * dr) - 0.214 * math.sin(2 * mp) - 0.11 * math.sin(dr)
    lit = (1 + math.cos(math.radians(i))) / 2
    names = ["new moon", "waxing crescent", "first quarter", "waxing gibbous", "full moon", "waning gibbous", "last quarter", "waning crescent"]
    return lit, d / 360 * 29.530589, names[int((d + 22.5) % 360 // 45)]

RACES = {"5k": 5, "10k": 10, "half": 21.0975, "half marathon": 21.0975, "marathon": 42.195}

def _runclock(v, what):
    p = v.strip().split(":")
    try:
        nums = [float(x) for x in p]
    except ValueError:
        raise ToolError(f"{what}: use h:mm:ss or mm:ss") from None
    if not 1 <= len(nums) <= 3 or any(x < 0 for x in nums):
        raise ToolError(f"{what}: use h:mm:ss or mm:ss")
    s = 0.0
    for x in nums:
        s = s * 60 + x
    return s * (60 if len(nums) == 1 else 1)

def _hms(s):
    s = round(s)
    return f"{s // 3600}:{s % 3600 // 60:02d}:{s % 60:02d}" if s >= 3600 else f"{s // 60}:{s % 60:02d}"

CSS_COLOR = re.compile(r"#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})\b|rgba?\(\s*\d+\s*,?\s*\d+\s*,?\s*\d+[^)]*\)")

@tool("json-lines", "beads", "JSON Lines", "data", "A .jsonl / NDJSON log or export: records, broken lines, every key with how often it appears and its types",
      text("data", "JSON Lines (one JSON object per line)"))
def json_lines(data):
    src = required(data, "JSON Lines")
    keys, types, bad, total, kinds = {}, {}, [], 0, {}
    for i, ln in enumerate(src.splitlines(), 1):
        if not ln.strip():
            continue
        total += 1
        try:
            v = json.loads(ln)
        except json.JSONDecodeError as e:
            bad.append((i, e.msg, ln[:60]))
            continue
        kinds[type(v).__name__] = kinds.get(type(v).__name__, 0) + 1
        if isinstance(v, dict):
            for k, x in v.items():
                keys[k] = keys.get(k, 0) + 1
                types.setdefault(k, set()).add("null" if x is None else type(x).__name__)
    if not total:
        raise ToolError("No lines")
    ok = total - len(bad)
    rows = [(k, n, f"{n * 100 // max(1, kinds.get('dict', 0))}%", "/".join(sorted(types[k]))) for k, n in sorted(keys.items(), key=lambda kv: -kv[1])]
    out = table([("lines", total), ("valid", ok), ("broken", len(bad)), ("kinds", ", ".join(f"{k} {n}" for k, n in kinds.items()) or "–")])
    if rows:
        out += "\n\n" + table(rows[:200], ("key", "records", "share", "types"))
        mixed = [k for k, t in types.items() if len(t - {"null"}) > 1]
        if mixed:
            out += "\n\nKeys with mixed types: " + ", ".join(mixed[:30])
    if bad:
        out += "\n\nBroken lines\n" + table(bad[:30], ("line", "problem", "start"))
    return out

FPS = {"25": (25, 1, False), "24": (24, 1, False), "30": (30, 1, False), "23.976": (24, 1.001, False), "29.97": (30, 1.001, False),
       "29.97 DF": (30, 1.001, True), "50": (50, 1, False), "59.94": (60, 1.001, False), "60": (60, 1, False)}

UNIT_SIZE = {"g": ("kg", 0.001), "dkg": ("kg", 0.01), "kg": ("kg", 1), "ml": ("l", 0.001), "cl": ("l", 0.01), "dl": ("l", 0.1), "l": ("l", 1),
             "pcs": ("piece", 1), "db": ("piece", 1), "pc": ("piece", 1), "x": ("piece", 1)}

def _dewpoint(t: float, rh: float) -> float:
    a, b = (22.46, 272.62) if t < 0 else (17.62, 243.12)
    g = math.log(rh / 100) + a * t / (b + t)
    return b * g / (a - g)

def _pos(value: str, what: str) -> float | None:
    s = (value or "").strip().replace(",", ".")
    if not s:
        return None
    try:
        v = float(s)
    except ValueError:
        raise ToolError(f"{what}: expected a number") from None
    if v <= 0:
        raise ToolError(f"{what}: must be above zero")
    return v

BREWS = {
    "pour-over": (16, "medium-fine", "93–96 °C", "3–4 min"),
    "french press": (15, "coarse", "93–96 °C", "4 min, then press"),
    "aeropress": (13, "fine-medium", "85–92 °C", "1–2 min"),
    "moka pot": (7, "fine", "start with hot water", "until it gurgles"),
    "espresso": (2, "very fine", "90–94 °C", "25–30 s"),
    "cold brew": (5, "coarse", "cold water", "12–18 h in the fridge"),
}

def _gs1(body: str) -> str:
    s = sum(int(c) * (3 if i % 2 == 0 else 1) for i, c in enumerate(reversed(body)))
    return str((10 - s % 10) % 10)

def _isbn10(body: str) -> str:
    c = (11 - sum((10 - i) * int(ch) for i, ch in enumerate(body)) % 11) % 11
    return "X" if c == 10 else str(c)

def _barcode(s: str) -> str:
    if re.fullmatch(r"\d{9}[\dX]", s):
        c = _isbn10(s[:9])
        if s[9] != c:
            return f"✗ ISBN-10 with a wrong check digit: should end in {c} → {s[:9] + c}"
        return f"✓ ISBN-10 · ISBN-13: 978{s[:9]}{_gs1('978' + s[:9])}"
    if not s.isdigit():
        return "✗ only digits, and X as the last character of an ISBN-10"
    if len(s) == 9:
        return f"+ ISBN-10 body · with check digit: {s + _isbn10(s)}"
    if len(s) in (7, 11):
        return f"+ {'EAN-8' if len(s) == 7 else 'UPC-A'} body · with check digit: {s + _gs1(s)}"
    if len(s) not in (8, 12, 13):
        return f"✗ {len(s)} digits: ISBN is 10 or 13, EAN 8 or 13, UPC-A 12"
    kind = "ISBN-13" if len(s) == 13 and s[:3] in ("978", "979") else {8: "EAN-8", 12: "UPC-A", 13: "EAN-13"}[len(s)]
    c = _gs1(s[:-1])
    if s[-1] != c:
        extra = f" (or, as an EAN-13 body: {s + _gs1(s)})" if len(s) == 12 else ""
        return f"✗ {kind} with a wrong check digit: should end in {c} → {s[:-1] + c}{extra}"
    extra = (f" · ISBN-10: {s[3:12] + _isbn10(s[3:12])}" if kind == "ISBN-13" and s.startswith("978") else
             " · no ISBN-10 form (979 prefix)" if kind == "ISBN-13" else f" · as EAN-13: 0{s}" if len(s) == 12 else "")
    return f"✓ {kind}{extra}"



def _flatten(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(_flatten(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.update(_flatten(v, f"{prefix}.{i}" if prefix else str(i)))
    else:
        out[prefix] = obj
    return out


@tool("json-flatten", "sift", "Flatten JSON", "data",
      "Turn nested JSON into flat dotted keys (a.b.0.c = value) so you can grep it, diff it or load it into a spreadsheet",
      text("data", "JSON"))
def json_flatten(data):
    flat = _flatten(_json(required(data, "JSON")))
    if not flat:
        return "(empty)"
    rows = [(k, json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v) for k, v in flat.items()]
    return table(rows, ("key", "value"))


@tool("query-string", "ampersand", "URL query string", "data",
      "Break a URL or query string into its parameters, decoded, and flag repeated keys and array-style names — for picking apart web requests",
      text("data", "URL or query string"))
def query_string(data):
    import urllib.parse
    s = required(data, "query").strip()
    q = urllib.parse.urlsplit(s).query if "://" in s or s.startswith("?") else s
    q = q.lstrip("?")
    if not q:
        raise ToolError("No query parameters found")
    pairs = urllib.parse.parse_qsl(q, keep_blank_values=True)
    from collections import Counter
    counts = Counter(k for k, _ in pairs)
    rows = [(k, v[:60]) for k, v in pairs]
    out = table(rows, ("parameter", "value"))
    dups = [k for k, n in counts.items() if n > 1]
    if dups:
        out += "\n\n! repeated parameters (servers disagree which one wins — HTTP parameter pollution): " + ", ".join(dups)
    arrays = [k for k in counts if "[" in k or k.endswith("[]")]
    if arrays:
        out += "\n\narray-style parameters: " + ", ".join(arrays)
    return out


def _deep_merge(a, b):
    if isinstance(a, dict) and isinstance(b, dict):
        out = dict(a)
        for k, v in b.items():
            out[k] = _deep_merge(a[k], v) if k in a else v
        return out
    return b


@tool("json-merge", "braid", "Merge JSON", "data",
      "Deep-merge two JSON objects: the second overrides the first, nested objects are combined key by key",
      text("data", "First JSON"), text("other", "Second JSON (wins on conflicts)"))
def json_merge(data, other):
    a, b = _json(required(data, "first JSON")), _json(required(other, "second JSON"))
    return json.dumps(_deep_merge(a, b), indent=2, ensure_ascii=False)


@tool("csv-select", "cull", "Pick CSV columns", "data",
      "Keep only the columns you name from a CSV, in the order you give, by header name or by number — trim a wide export down fast",
      text("data", "CSV"), line("columns", "Columns: names or 1-based numbers, comma-separated", "1,2"))
def csv_select(data, columns):
    import csv as _c
    import io
    rows = list(_c.reader(io.StringIO(required(data, "CSV"))))
    if not rows:
        raise ToolError("Empty CSV")
    header = rows[0]
    wanted = [c.strip() for c in required(columns, "columns").split(",") if c.strip()]
    idx = []
    for w in wanted:
        if w.isdigit():
            i = int(w) - 1
            if not 0 <= i < len(header):
                raise ToolError(f"Column {w} is out of range (1-{len(header)})")
            idx.append(i)
        elif w in header:
            idx.append(header.index(w))
        else:
            raise ToolError(f"No column named '{w}'. Columns: {', '.join(header)}")
    import csv as _c
    import io
    buf = io.StringIO()
    writer = _c.writer(buf)
    for r in rows:
        writer.writerow([r[i] if i < len(r) else "" for i in idx])
    return buf.getvalue().rstrip("\n")


@tool("json-escape", "quotemark", "JSON string escape", "data",
      "Escape a chunk of text so it can sit inside a JSON string (quotes, newlines, control characters), or unescape one back to plain text",
      text("data", "Text"), choice("mode", "Direction", "escape", "unescape"))
def json_escape(data, mode):
    s = required(data, "text")
    if mode == "escape":
        return json.dumps(s, ensure_ascii=False)
    try:
        v = json.loads(s if s.lstrip().startswith('"') else f'"{s}"')
    except json.JSONDecodeError as e:
        raise ToolError(f"Not a valid JSON string: {e}") from None
    return str(v)


@tool("number-format", "comma", "Format a number", "data",
      "Show a number several ways at once — with thousands separators, in scientific notation, as hex, and as a human-readable byte size",
      line("data", "A number", "1048576"))
def number_format(data):
    s = required(data, "number").strip().replace(",", "").replace("_", "")
    try:
        val = int(s)
        is_int = True
    except ValueError:
        try:
            val = float(s)
            is_int = False
        except ValueError:
            raise ToolError("That is not a number") from None
    rows = [("grouped", f"{val:,}"), ("scientific", f"{val:.4e}")]
    if is_int:
        rows.append(("hex", hex(val)))
        rows.append(("binary", bin(val)))
        n, unit = float(val), "B"
        for u in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
            unit = u
            if abs(n) < 1024:
                break
            n /= 1024
        rows.append(("as bytes", f"{n:.2f} {unit}"))
    return table(rows)


@tool("set-ops", "venn", "Compare two lists", "data",
      "Set operations on two lists of lines — what they share, what only one has — handy for diffing wordlists, IPs or IDs",
      text("data", "First list, one item per line"), text("other", "Second list, one item per line"),
      choice("op", "Operation", "common (intersection)", "only in first", "only in second", "combined (union)", "in one but not both"))
def set_ops(data, other, op):
    a = [ln.strip() for ln in required(data, "first list").splitlines() if ln.strip()]
    b = [ln.strip() for ln in other.splitlines() if ln.strip()]
    sa, sb = set(a), set(b)
    result = {"common (intersection)": sa & sb, "only in first": sa - sb, "only in second": sb - sa,
              "combined (union)": sa | sb, "in one but not both": sa ^ sb}[op]
    ordered = sorted(result)
    return f"{op}: {len(ordered)} items (first has {len(sa)}, second has {len(sb)})\n\n" + ("\n".join(ordered) or "(empty)")


@tool("table-format", "grid", "Align into a table", "data",
      "Turn CSV or tab-separated rows into a clean, column-aligned text table",
      text("data", "CSV or TSV rows"), choice("delim", "Delimiter", "auto", "comma", "tab", "pipe"))
def table_format(data, delim):
    s = required(data, "rows")
    delims = {"comma": ",", "tab": "\t", "pipe": "|"}
    first = s.splitlines()[0] if s.splitlines() else ""
    sep = delims.get(delim)
    if sep is None:
        sep = "\t" if "\t" in first else ("|" if "|" in first else ",")
    rows = [tuple(c.strip() for c in ln.split(sep)) for ln in s.splitlines() if ln.strip()]
    if not rows:
        raise ToolError("No rows")
    width = max(len(r) for r in rows)
    rows = [r + ("",) * (width - len(r)) for r in rows]
    return table(rows[1:], rows[0]) if len(rows) > 1 else table(rows)


@tool("json-sort", "tidyjson", "Sort JSON keys", "data",
      "Rewrite a JSON document with every object's keys in alphabetical order — so two versions line up and diff cleanly",
      text("data", "JSON"))
def json_sort(data):
    return json.dumps(_json(required(data, "JSON")), indent=2, ensure_ascii=False, sort_keys=True)


@tool("ascii-table", "runes", "ASCII reference", "data",
      "The printable ASCII characters with their decimal, hex and octal codes — a quick lookup table")
def ascii_table():
    rows = [(str(c), hex(c), oct(c)[2:], repr(chr(c)).strip("'")) for c in range(32, 127)]
    return table(rows, ("dec", "hex", "oct", "char"))


@tool("mime-type", "herald", "MIME type lookup", "data",
      "Look up the MIME type for a file extension, or the extensions for a MIME type — the content types servers send and browsers read",
      line("data", "An extension (.pdf) or a MIME type (image/png)"))
def mime_type(data):
    import mimetypes
    s = required(data, "value").strip()
    if "/" in s:
        exts = mimetypes.guess_all_extensions(s)
        if not exts:
            return f"No known extensions for {s}."
        return f"{s} →\n" + "\n".join(exts)
    ext = s if s.startswith(".") else "." + s
    mt = mimetypes.types_map.get(ext.lower()) or mimetypes.guess_type("x" + ext)[0]
    if not mt:
        return f"No known MIME type for {ext}."
    return f"{ext} → {mt}"


@tool("stats", "summation", "Number statistics", "data",
      "Summary statistics for a list of numbers — count, sum, min, max, mean, median and standard deviation",
      text("data", "Numbers, separated by spaces, commas or newlines"))
def stats(data):
    import statistics
    nums = [float(x) for x in re.findall(r"-?\d+\.?\d*(?:e-?\d+)?", required(data, "numbers"))]
    if not nums:
        raise ToolError("No numbers found")
    rows = [("count", str(len(nums))), ("sum", f"{sum(nums):g}"), ("min", f"{min(nums):g}"), ("max", f"{max(nums):g}"),
            ("mean", f"{statistics.fmean(nums):g}"), ("median", f"{statistics.median(nums):g}")]
    if len(nums) > 1:
        rows.append(("std dev", f"{statistics.stdev(nums):g}"))
    return table(rows)


@tool("histogram", "tally6", "Value histogram", "data",
      "Count how often each line appears and draw a bar chart of the counts — see the distribution of a log column or a word list at a glance",
      text("data", "Lines"))
def histogram(data):
    from collections import Counter
    items = [ln.strip() for ln in required(data, "lines").splitlines() if ln.strip()]
    if not items:
        raise ToolError("No lines")
    counts = Counter(items)
    top = counts.most_common(30)
    most = top[0][1]
    rows = [(k[:30], str(n), "█" * max(1, round(n / most * 30))) for k, n in top]
    return f"{len(counts)} distinct values in {len(items)} lines\n\n" + table(rows, ("value", "count", ""))


@tool("transpose", "pivot2", "Transpose a table", "data",
      "Swap the rows and columns of a CSV — turn a wide table tall or a tall one wide",
      text("data", "CSV"))
def transpose(data):
    import csv as _c
    import io
    rows = list(_c.reader(io.StringIO(required(data, "CSV"))))
    if not rows:
        raise ToolError("No rows")
    width = max(len(r) for r in rows)
    rows = [r + [""] * (width - len(r)) for r in rows]
    out = io.StringIO()
    w = _c.writer(out, lineterminator="\n")
    for col in zip(*rows):
        w.writerow(col)
    return out.getvalue().rstrip("\n")


@tool("sample", "lottery", "Random sample of lines", "data",
      "Pick a random handful of lines from a big list — a quick representative peek without reading the whole thing",
      text("data", "Lines"), line("count", "How many to pick", "10"))
def sample(data, count):
    import random
    lines = [ln for ln in required(data, "lines").splitlines() if ln.strip()]
    if not lines:
        raise ToolError("No lines")
    try:
        n = int(count)
    except ValueError:
        raise ToolError("Count must be a whole number") from None
    n = max(1, min(n, len(lines)))
    return "\n".join(random.sample(lines, n))


@tool("temp-convert", "mercury", "Temperature convert", "data",
      "Convert a temperature between Celsius, Fahrenheit, Kelvin and Rankine",
      line("value", "Value", "100"), choice("unit", "From", "C", "F", "K", "R"))
def temp_convert(value, unit):
    try:
        v = float(required(value, "value"))
    except ValueError:
        raise ToolError("Value must be a number") from None
    c = {"C": v, "F": (v - 32) * 5 / 9, "K": v - 273.15, "R": (v - 491.67) * 5 / 9}[unit]
    if c < -273.15:
        raise ToolError("Below absolute zero")
    rows = [("Celsius", f"{c:.2f} °C"), ("Fahrenheit", f"{c * 9 / 5 + 32:.2f} °F"),
            ("Kelvin", f"{c + 273.15:.2f} K"), ("Rankine", f"{(c + 273.15) * 9 / 5:.2f} °R")]
    return table(rows)


@tool("data-size", "heap", "Data size convert", "data",
      "Convert a data size between bytes, KB/MB/GB (decimal) and KiB/MiB/GiB (binary)",
      line("value", "Value", "1"), choice("unit", "Unit", "GB", "GiB", "MB", "MiB", "KB", "KiB", "B"))
def data_size(value, unit):
    try:
        v = float(required(value, "value"))
    except ValueError:
        raise ToolError("Value must be a number") from None
    if v < 0:
        raise ToolError("Size cannot be negative")
    mult = {"B": 1, "KB": 1e3, "MB": 1e6, "GB": 1e9, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3}
    b = v * mult[unit]
    rows = [("bytes", f"{b:,.0f}"),
            ("KB / KiB", f"{b / 1e3:,.3f} / {b / 1024:,.3f}"),
            ("MB / MiB", f"{b / 1e6:,.3f} / {b / 1024**2:,.3f}"),
            ("GB / GiB", f"{b / 1e9:,.3f} / {b / 1024**3:,.3f}")]
    return table(rows)


@tool("angle-convert", "protractor", "Angle convert", "data",
      "Convert an angle between degrees, radians and gradians",
      line("value", "Value", "180"), choice("unit", "From", "deg", "rad", "grad"))
def angle_convert(value, unit):
    try:
        v = float(required(value, "value"))
    except ValueError:
        raise ToolError("Value must be a number") from None
    deg = {"deg": v, "rad": math.degrees(v), "grad": v * 0.9}[unit]
    rows = [("degrees", f"{deg:.6g}°"), ("radians", f"{math.radians(deg):.6g}"),
            ("gradians", f"{deg / 0.9:.6g}")]
    return table(rows)


@tool("roman", "colosseum", "Roman numerals", "data",
      "Convert between an integer (1 to 3999) and Roman numerals",
      line("value", "Number or numeral", "2026"))
def roman(value):
    s = required(value, "value").strip().upper()
    vals = [(1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"),
            (50, "L"), (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")]
    if s.isdigit():
        n = int(s)
        if not 1 <= n <= 3999:
            raise ToolError("Integer must be 1 to 3999")
        out = ""
        for v, sym in vals:
            while n >= v:
                out += sym
                n -= v
        return out
    m = {"I": 1, "V": 5, "X": 10, "L": 50, "C": 100, "D": 500, "M": 1000}
    if any(c not in m for c in s):
        raise ToolError("Not a Roman numeral or integer")
    total, prev = 0, 0
    for c in reversed(s):
        cur = m[c]
        total += -cur if cur < prev else cur
        prev = cur
    out = ""
    n = total
    for v, sym in vals:
        while n >= v:
            out += sym
            n -= v
    if out != s:
        raise ToolError("Malformed Roman numeral")
    return str(total)


@tool("gcd-lcm", "divisor", "GCD and LCM", "data",
      "Greatest common divisor and least common multiple of a list of whole numbers",
      text("data", "Numbers (space or comma separated)", "12 18 24"))
def gcd_lcm(data):
    toks = re.split(r"[\s,]+", required(data, "numbers").strip())
    try:
        nums = [int(t) for t in toks if t]
    except ValueError:
        raise ToolError("All values must be whole numbers") from None
    if len(nums) < 2:
        raise ToolError("Give at least two numbers")
    g = nums[0]
    for n in nums[1:]:
        g = math.gcd(g, n)
    lcm = nums[0]
    for n in nums[1:]:
        lcm = lcm // math.gcd(lcm, n) * n if lcm and n else 0
    return f"GCD = {g}\nLCM = {lcm}"


@tool("prime-factor", "factory", "Prime factors", "data",
      "Factorize a whole number into its prime factors",
      line("value", "Number", "360"))
def prime_factor(value):
    n = number(value, "number", 2, 10**15)
    orig, factors, d = n, [], 2
    while d * d <= n:
        while n % d == 0:
            factors.append(d)
            n //= d
        d += 1 if d == 2 else 2
    if n > 1:
        factors.append(n)
    from collections import Counter
    c = Counter(factors)
    pretty = " × ".join(f"{p}^{e}" if e > 1 else str(p) for p, e in sorted(c.items()))
    return f"{orig} = {pretty}\n{len(factors)} prime factors, {len(c)} distinct"


@tool("percent-change", "swing", "Percent change", "data",
      "Percentage change from an old value to a new value",
      line("old", "Old value", "80"), line("new", "New value", "100"))
def percent_change(old, new):
    try:
        a, b = float(required(old, "old")), float(required(new, "new"))
    except ValueError:
        raise ToolError("Both values must be numbers") from None
    if a == 0:
        raise ToolError("Old value cannot be zero")
    pct = (b - a) / abs(a) * 100
    word = "increase" if pct > 0 else "decrease" if pct < 0 else "no change"
    return f"{pct:+.2f}% ({word})\nabsolute: {b - a:+g}"


@tool("ratio-simplify", "fraction", "Simplify a ratio", "data",
      "Reduce a ratio or fraction to lowest terms",
      line("a", "First", "1920"), line("b", "Second", "1080"))
def ratio_simplify(a, b):
    try:
        x, y = int(required(a, "a")), int(required(b, "b"))
    except ValueError:
        raise ToolError("Both parts must be whole numbers") from None
    if y == 0:
        raise ToolError("Second part cannot be zero")
    g = math.gcd(x, y)
    return f"{x}:{y} = {x // g}:{y // g}\ndecimal: {x / y:.6g}"


@tool("compound-interest", "snowball", "Compound interest", "data",
      "Grow a principal at a yearly rate compounded N times a year for some years",
      line("principal", "Principal", "1000"), line("rate", "Yearly rate %", "5"),
      line("years", "Years", "10"), line("periods", "Times compounded / year", "12"))
def compound_interest(principal, rate, years, periods):
    try:
        p, r, t = float(required(principal, "principal")), float(required(rate, "rate")), float(required(years, "years"))
        n = int(required(periods, "periods"))
    except ValueError:
        raise ToolError("Principal, rate and years are numbers; periods a whole number") from None
    if p < 0 or n < 1 or t < 0:
        raise ToolError("Principal and years must be ≥ 0, periods ≥ 1")
    amount = p * (1 + r / 100 / n) ** (n * t)
    return f"final: {amount:,.2f}\ninterest: {amount - p:,.2f}\neffective yearly: {((1 + r / 100 / n) ** n - 1) * 100:.3f}%"


@tool("si-prefix", "metric", "SI prefix convert", "data",
      "Convert a quantity between SI prefixes (nano, micro, milli, kilo, mega, giga...)",
      line("value", "Value", "1"), choice("unit", "From", "", "k", "M", "G", "T", "m", "u", "n", "p"))
def si_prefix(value, unit):
    try:
        v = float(required(value, "value"))
    except ValueError:
        raise ToolError("Value must be a number") from None
    exp = {"": 0, "k": 3, "M": 6, "G": 9, "T": 12, "m": -3, "u": -6, "n": -9, "p": -12}
    base = v * 10 ** exp[unit]
    rows = [(name, f"{base / 10**e:g}") for name, e in
            [("giga (G)", 9), ("mega (M)", 6), ("kilo (k)", 3), ("base", 0),
             ("milli (m)", -3), ("micro (u)", -6), ("nano (n)", -9)]]
    return table(rows)


@tool("fuel-economy", "mileage", "Fuel economy", "data",
      "Convert fuel economy between L/100km, miles per US gallon and km/L",
      line("value", "Value", "8"), choice("unit", "From", "L/100km", "mpg", "km/L"))
def fuel_economy(value, unit):
    try:
        v = float(required(value, "value"))
    except ValueError:
        raise ToolError("Value must be a number") from None
    if v <= 0:
        raise ToolError("Value must be positive")
    l100 = {"L/100km": v, "mpg": 235.215 / v, "km/L": 100 / v}[unit]
    rows = [("L/100km", f"{l100:.2f}"), ("mpg (US)", f"{235.215 / l100:.2f}"),
            ("km/L", f"{100 / l100:.2f}")]
    return table(rows)


@tool("bmi", "physique", "Body mass index", "data",
      "Body mass index from height and weight, with the WHO category",
      line("weight", "Weight (kg)", "70"), line("height", "Height (cm)", "175"))
def bmi(weight, height):
    try:
        w, h = float(required(weight, "weight")), float(required(height, "height"))
    except ValueError:
        raise ToolError("Weight and height must be numbers") from None
    if w <= 0 or h <= 0:
        raise ToolError("Weight and height must be positive")
    val = w / (h / 100) ** 2
    cat = ("underweight" if val < 18.5 else "normal" if val < 25
           else "overweight" if val < 30 else "obese")
    return f"BMI = {val:.1f}\ncategory: {cat}"


@tool("tip-split", "gratuity", "Tip and split", "data",
      "Add a tip to a bill and split it between people",
      line("bill", "Bill", "60"), line("tip", "Tip %", "15"), line("people", "People", "3"))
def tip_split(bill, tip, people):
    try:
        b, t = float(required(bill, "bill")), float(required(tip, "tip"))
        n = int(required(people, "people"))
    except ValueError:
        raise ToolError("Bill and tip are numbers; people a whole number") from None
    if b < 0 or t < 0 or n < 1:
        raise ToolError("Bill and tip ≥ 0, people ≥ 1")
    total = b * (1 + t / 100)
    return f"tip: {total - b:.2f}\ntotal: {total:.2f}\nper person: {total / n:.2f}"


@tool("date-diff", "interval", "Days between dates", "data",
      "Whole days between two ISO dates (YYYY-MM-DD), and the span in weeks",
      line("start", "Start", "2026-01-01"), line("end", "End", "2026-12-31"))
def date_diff(start, end):
    try:
        a = date.fromisoformat(required(start, "start"))
        b = date.fromisoformat(required(end, "end"))
    except ValueError:
        raise ToolError("Dates must be ISO format YYYY-MM-DD") from None
    days = (b - a).days
    return f"{days} days\n{days / 7:.1f} weeks\n{abs(days) // 365} years (approx)"


@tool("weekday", "daybook", "Day of the week", "data",
      "The weekday of an ISO date (YYYY-MM-DD), plus the ISO week number",
      line("value", "Date", "2026-12-14"))
def weekday(value):
    try:
        d = date.fromisoformat(required(value, "date"))
    except ValueError:
        raise ToolError("Date must be ISO format YYYY-MM-DD") from None
    names = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
    iso = d.isocalendar()
    return f"{names[d.weekday()]}\nISO week {iso.week} of {iso.year}\nday {d.timetuple().tm_yday} of the year"


@tool("quadratic", "parabola", "Solve a quadratic", "data",
      "Solve a·x² + b·x + c = 0 for real or complex roots",
      line("a", "a", "1"), line("b", "b", "-3"), line("c", "c", "2"))
def quadratic(a, b, c):
    try:
        fa, fb, fc = float(required(a, "a")), float(required(b, "b")), float(required(c, "c"))
    except ValueError:
        raise ToolError("a, b and c must be numbers") from None
    if fa == 0:
        if fb == 0:
            raise ToolError("Not an equation (a and b are both zero)")
        return f"linear root: x = {-fc / fb:g}"
    disc = fb * fb - 4 * fa * fc
    if disc >= 0:
        s = math.sqrt(disc)
        r1, r2 = (-fb + s) / (2 * fa), (-fb - s) / (2 * fa)
        return f"discriminant {disc:g}\nx1 = {r1:g}\nx2 = {r2:g}"
    s = math.sqrt(-disc)
    re_p, im_p = -fb / (2 * fa), s / (2 * fa)
    return f"discriminant {disc:g} (complex)\nx1 = {re_p:g} + {im_p:g}i\nx2 = {re_p:g} − {im_p:g}i"


@tool("sci-notation", "exponent", "Scientific notation", "data",
      "Show a number in scientific and engineering notation",
      line("value", "Value", "0.00012345"))
def sci_notation(value):
    try:
        v = float(required(value, "value"))
    except ValueError:
        raise ToolError("Value must be a number") from None
    if v == 0:
        return "0\n0e0"
    exp = math.floor(math.log10(abs(v)))
    mant = v / 10 ** exp
    eng_exp = exp - (exp % 3)
    eng_mant = v / 10 ** eng_exp
    return f"scientific: {mant:.6g}e{exp}\nengineering: {eng_mant:.6g}e{eng_exp}"


@tool("color-blend", "palette", "Blend two colors", "data",
      "Mix two hex colors at a given percentage and show the result",
      line("a", "Color A (#rrggbb)", "#ff0000"), line("b", "Color B (#rrggbb)", "#0000ff"),
      line("ratio", "Percent of B", "50"))
def color_blend(a, b, ratio):
    def hexrgb(s):
        s = required(s, "color").lstrip("#")
        if len(s) == 3:
            s = "".join(ch * 2 for ch in s)
        if len(s) != 6 or any(ch not in "0123456789abcdefABCDEF" for ch in s):
            raise ToolError(f"Not a hex color: #{s}")
        return tuple(int(s[i:i + 2], 16) for i in (0, 2, 4))
    ca, cb = hexrgb(a), hexrgb(b)
    try:
        t = float(required(ratio, "ratio")) / 100
    except ValueError:
        raise ToolError("Percent must be a number") from None
    if not 0 <= t <= 1:
        raise ToolError("Percent must be 0 to 100")
    mix = tuple(round(ca[i] * (1 - t) + cb[i] * t) for i in range(3))
    return f"#{mix[0]:02x}{mix[1]:02x}{mix[2]:02x}\nrgb({mix[0]}, {mix[1]}, {mix[2]})"


def _numlist(s: str) -> list[float]:
    nums = [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?", required(s, "numbers"))]
    if not nums:
        raise ToolError("No numbers found")
    return nums


@tool("percentile", "quartile", "Percentiles", "data",
      "Percentiles of a list of numbers (linear interpolation, like Excel PERCENTILE.INC), plus the interquartile range and outliers",
      text("data", "Numbers"), line("points", "Percentiles", "25, 50, 75, 90, 95, 99"))
def percentile(data, points):
    nums = sorted(_numlist(data))

    def at(p):
        k = p / 100 * (len(nums) - 1)
        lo = math.floor(k)
        hi = min(lo + 1, len(nums) - 1)
        return nums[lo] + (nums[hi] - nums[lo]) * (k - lo)

    try:
        ps = [float(x) for x in re.split(r"[,\s]+", required(points, "percentiles").strip())]
    except ValueError:
        raise ToolError("Percentiles: numbers between 0 and 100") from None
    if any(not 0 <= p <= 100 for p in ps):
        raise ToolError("Percentiles: numbers between 0 and 100")
    q1, q3 = at(25), at(75)
    iqr = q3 - q1
    out = [x for x in nums if x < q1 - 1.5 * iqr or x > q3 + 1.5 * iqr]
    rows = [(f"p{p:g}", f"{at(p):g}") for p in ps]
    return (f"{len(nums)} values\n\n" + table(rows, ("percentile", "value")) +
            f"\n\nIQR: {iqr:g}  (Q1 {q1:g}, Q3 {q3:g})\noutliers (1.5×IQR): {', '.join(f'{x:g}' for x in out) or 'none'}")


@tool("moving-average", "glide", "Moving average", "data",
      "Simple and exponential moving average of a number series, to smooth noisy measurements",
      text("data", "Numbers, in order"), line("window", "Window", "3"))
def moving_average(data, window):
    nums = _numlist(data)
    w = number(window, "window", 1, 10000)
    alpha, ema, rows = 2 / (w + 1), None, []
    for i, x in enumerate(nums):
        ema = x if ema is None else alpha * x + (1 - alpha) * ema
        sma = f"{sum(nums[i - w + 1:i + 1]) / w:.4g}" if i >= w - 1 else "–"
        rows.append((i + 1, f"{x:g}", sma, f"{ema:.4g}"))
    return table(rows[:2000], ("#", "value", f"SMA({w})", f"EMA({w})"))


def _ymd(s: str, what: str) -> date:
    try:
        return date.fromisoformat(required(s, what))
    except ValueError:
        raise ToolError(f"{what}: use YYYY-MM-DD") from None


@tool("age", "candles", "Exact age", "data",
      "Exact age in years, months and days, days lived, the weekday of birth and days until the next birthday",
      line("born", "Date of birth (YYYY-MM-DD)"), line("on", "On date (empty = today)"))
def age(born, on):
    b = _ymd(born, "date of birth")
    t = _ymd(on, "on date") if on.strip() else date.today()
    if t < b:
        raise ToolError("The date is before the birth date")
    y, m, d = t.year - b.year, t.month - b.month, t.day - b.day
    if d < 0:
        m -= 1
        pm = t.month - 1 or 12
        d += [31, 29 if t.year % 4 == 0 and (t.year % 100 or t.year % 400 == 0) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][pm - 1]
    if m < 0:
        y, m = y - 1, m + 12

    def bday(year):
        try:
            return b.replace(year=year)
        except ValueError:
            return date(year, 2, 28)

    nxt = bday(t.year) if bday(t.year) >= t else bday(t.year + 1)
    return (f"age:           {y} years, {m} months, {d} days\ndays lived:    {(t - b).days:,}\n"
            f"born on a:     {b.strftime('%A')}\nnext birthday: {nxt} ({(nxt - t).days} days, turns {nxt.year - b.year})")


@tool("time-add", "hourhand", "Add time", "data",
      "Add or subtract a duration like '3d 4h 30m' or '-90m' to a date and time",
      line("start", "Start (YYYY-MM-DD HH:MM or now)", "now"), line("duration", "Duration", "1d 2h 30m"))
def time_add(start, duration):
    from datetime import datetime, timedelta
    s = required(start, "start")
    if s.lower() == "now":
        t0 = datetime.now().replace(microsecond=0)
    else:
        try:
            t0 = datetime.fromisoformat(s)
        except ValueError:
            raise ToolError("Start: use YYYY-MM-DD or YYYY-MM-DD HH:MM") from None
    d = required(duration, "duration").replace(" ", "").lower()
    sign = -1 if d.startswith("-") else 1
    parts = re.findall(r"(\d+(?:\.\d+)?)(w|d|h|m|s)", d.lstrip("+-"))
    if not parts or "".join(a + b for a, b in parts) != d.lstrip("+-"):
        raise ToolError("Duration: e.g. 2w 3d 4h 5m 6s, or -90m")
    unit = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    delta = timedelta(seconds=sign * sum(float(a) * unit[b] for a, b in parts))
    t1 = t0 + delta
    secs = int(abs(delta).total_seconds())
    span = " ".join(f"{v}{u}" for v, u in ((secs // 86400, "d"), (secs % 86400 // 3600, "h"), (secs % 3600 // 60, "m"), (secs % 60, "s")) if v) or "0s"
    return f"start:  {t0:%Y-%m-%d %H:%M:%S %a}\nchange: {'-' if sign < 0 else '+'}{span}\nresult: {t1:%Y-%m-%d %H:%M:%S %A}\nISO:    {t1.isoformat()}"


def _matrix(s: str):
    from fractions import Fraction
    rows = []
    for ln in required(s, "matrix").splitlines():
        if ln.strip():
            try:
                rows.append([Fraction(x) for x in re.split(r"[,;\s]+", ln.strip()) if x])
            except (ValueError, ZeroDivisionError):
                raise ToolError(f"Not a number in row: {ln.strip()}") from None
    if len({len(r) for r in rows}) != 1:
        raise ToolError("Every row needs the same number of values")
    return rows


def _fmt(x) -> str:
    return str(x) if x.denominator == 1 else f"{x} (≈{float(x):.4g})"


@tool("matrix", "lodestone", "Matrix math", "data",
      "Determinant, inverse and rank of a matrix with exact fractions — one row per line",
      text("data", "Matrix, e.g. 2 1\\n1 3"), choice("op", "Operation", "determinant", "inverse", "rank"))
def matrix(data, op):
    a = _matrix(data)
    n, cols = len(a), len(a[0])
    if op != "rank" and n != cols:
        raise ToolError(f"{op} needs a square matrix (got {n}×{cols})")
    if n > 12 or cols > 12:
        raise ToolError("At most 12×12")
    from fractions import Fraction
    m = [r[:] + ([Fraction(int(i == j)) for j in range(n)] if op == "inverse" else []) for i, r in enumerate(a)]
    det, rank, row = Fraction(1), 0, 0
    for c in range(cols):
        p = next((r for r in range(row, n) if m[r][c] != 0), None)
        if p is None:
            det = Fraction(0)
            continue
        if p != row:
            m[row], m[p] = m[p], m[row]
            det = -det
        det *= m[row][c]
        pv = m[row][c]
        m[row] = [x / pv for x in m[row]]
        for r in range(n):
            if r != row and m[r][c] != 0:
                f = m[r][c]
                m[r] = [x - f * y for x, y in zip(m[r], m[row])]
        row += 1
        rank += 1
        if row == n:
            break
    if op == "rank":
        return f"rank: {rank} (of {n}×{cols})"
    if op == "determinant":
        return f"determinant: {_fmt(det if rank == n else Fraction(0))}"
    if rank < n:
        raise ToolError("Not invertible (determinant is 0)")
    return table([tuple(_fmt(x) for x in r[n:]) for r in m])


@tool("csv-diff", "reconcile", "CSV diff", "data",
      "Compare two versions of a table by a key column: added, removed and changed rows, cell by cell",
      text("a", "Old CSV"), text("b", "New CSV"), line("key", "Key column (empty = first column)"))
def csv_diff(a, b, key):
    old, new = _csv(a), _csv(b)
    if not old and not new:
        raise ToolError("Both tables are empty")
    cols = list((old or new)[0].keys())
    k = key.strip() or cols[0]
    for name, rows in (("old", old), ("new", new)):
        if rows and k not in rows[0]:
            raise ToolError(f"No column '{k}' in the {name} CSV (columns: {', '.join(rows[0].keys())})")
    o = {r[k]: r for r in old}
    n = {r[k]: r for r in new}
    if len(o) < len(old) or len(n) < len(new):
        raise ToolError(f"Column '{k}' is not unique, pick a key column with one value per row")
    rows = [("+", kv, "", "", "") for kv in n if kv not in o]
    rows += [("-", kv, "", "", "") for kv in o if kv not in n]
    changed = 0
    for kv in o.keys() & n.keys():
        diffs = [(c, o[kv].get(c, ""), n[kv].get(c, "")) for c in dict.fromkeys([*o[kv], *n[kv]]) if o[kv].get(c, "") != n[kv].get(c, "")]
        changed += bool(diffs)
        rows += [("~", kv, c, x or "", y or "") for c, x, y in diffs]
    added, removed = sum(r[0] == "+" for r in rows), sum(r[0] == "-" for r in rows)
    head = f"key: {k} · added {added} · removed {removed} · changed {changed} · unchanged {len(o.keys() & n.keys()) - changed}"
    if not rows:
        return head + "\n\nThe tables have the same rows."
    rows.sort(key=lambda r: ("+-~".index(r[0]), r[1], r[2]))
    return head + "\n\n" + table(rows, ("", k, "column", "old", "new"))


@tool("xml-json", "unfurl", "XML → JSON", "data",
      "An XML document as JSON: attributes as @name, text as #text, repeated tags as lists",
      text("data", "XML"))
def xml_json(data):
    import xml.etree.ElementTree as ET

    if re.search(r"<!(DOCTYPE|ENTITY)", data, re.I):
        raise ToolError("DOCTYPE and ENTITY declarations are refused (entity expansion attacks)")
    try:
        root = ET.fromstring(required(data, "XML"))
    except ET.ParseError as e:
        raise ToolError(f"Not valid XML: {e}") from None

    def conv(el):
        out = {f"@{k}": v for k, v in el.attrib.items()}
        for ch in el:
            tag = ch.tag.split("}", 1)[-1]
            val = conv(ch)
            if tag in out:
                out[tag] = out[tag] if isinstance(out[tag], list) else [out[tag]]
                out[tag].append(val)
            else:
                out[tag] = val
        t = (el.text or "").strip()
        if t and not out:
            return t
        if t:
            out["#text"] = t
        return out or None

    return json.dumps({root.tag.split("}", 1)[-1]: conv(root)}, indent=2, ensure_ascii=False)


_VIN_VAL = {**{str(d): d for d in range(10)}, **dict(zip("ABCDEFGH", range(1, 9))), **dict(zip("JKLMN", range(1, 6))),
            "P": 7, "R": 9, **dict(zip("STUVWXYZ", range(2, 10)))}
_VIN_W = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)
_VIN_YEAR = "ABCDEFGHJKLMNPRSTVWXY123456789"
_VIN_REGION = (("A", "H", "Africa"), ("J", "R", "Asia"), ("S", "Z", "Europe"), ("1", "5", "North America"),
               ("6", "7", "Oceania"), ("8", "9", "South America"))


@tool("vin", "chassis", "VIN decoder", "data",
      "A 17-character vehicle identification number: check digit, region, manufacturer code, model year, serial",
      line("vin", "VIN"))
def vin(vin):
    v = re.sub(r"[\s-]", "", required(vin, "VIN")).upper()
    if len(v) != 17:
        raise ToolError(f"A VIN has 17 characters, this has {len(v)}")
    if bad := sorted(set(v) - _VIN_VAL.keys()):
        raise ToolError(f"Not allowed in a VIN: {', '.join(bad)} (I, O and Q are never used)")
    c = sum(_VIN_VAL[ch] * w for ch, w in zip(v, _VIN_W)) % 11
    check = "X" if c == 10 else str(c)
    region = next((r for lo, hi, r in _VIN_REGION if lo <= v[0] <= hi), "unassigned")
    i = _VIN_YEAR.find(v[9])
    years = " or ".join(str(1980 + i + k * 30) for k in (0, 1)) if i >= 0 else "not a year code"
    ok = "✓ matches" if v[8] == check else f"✗ is {v[8]}, should be {check} (North American VINs must match; many European ones skip it)"
    rows = [("WMI (maker)", v[:3]), ("region", region), ("VDS (model)", v[3:8]), ("check digit", ok),
            ("model year", f"{v[9]} → {years}"), ("plant", v[10]), ("serial", v[11:])]
    return table(rows)


@tool("imei", "handset", "IMEI check", "data",
      "A phone's IMEI or IMEISV: Luhn check digit, TAC (model code), serial; a 14-digit body gets its check digit",
      line("imei", "IMEI"))
def imei(imei):
    s = re.sub(r"[\s/.-]", "", required(imei, "IMEI"))
    if not s.isdigit():
        raise ToolError("An IMEI is digits only")

    def check(body):
        t = 0
        for i, d in enumerate(map(int, body)):
            d = d * 2 if i % 2 else d
            t += d - 9 if d > 9 else d
        return str((10 - t % 10) % 10)

    if len(s) == 14:
        return f"+ IMEI body · with check digit: {s + check(s)}\nTAC {s[:8]} · serial {s[8:]}"
    if len(s) == 16:
        return f"IMEISV (no check digit) · TAC {s[:8]} · serial {s[8:14]} · software version {s[14:]}\nIMEI: {s[:14] + check(s[:14])}"
    if len(s) != 15:
        raise ToolError(f"{len(s)} digits: an IMEI has 15 (14 without the check digit), an IMEISV 16")
    c = check(s[:14])
    head = "✓ valid IMEI" if s[14] == c else f"✗ wrong check digit: should end in {c} → {s[:14] + c}"
    return f"{head}\nTAC {s[:8]} (reporting body {s[:2]}) · serial {s[8:14]} · check {s[14]}"


_BIC_COUNTRIES = set("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW "
                     "BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ "
                     "FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ "
                     "IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH "
                     "MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL "
                     "PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD "
                     "TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW".split())


@tool("bic", "clearing", "BIC / SWIFT code", "data",
      "Split a BIC (SWIFT code) into bank, country, location and branch, and check its shape",
      line("bic", "BIC", "OTPVHUHB"))
def bic(bic):
    b = re.sub(r"\s", "", required(bic, "BIC")).upper()
    if not re.fullmatch(r"[A-Z0-9]{8}([A-Z0-9]{3})?", b):
        raise ToolError("A BIC is 8 or 11 letters/digits: BANK CC LL (BBB)")
    problems = []
    if not b[:4].isalpha():
        problems.append("the bank code (first 4) should be letters")
    if b[4:6] not in _BIC_COUNTRIES:
        problems.append(f"{b[4:6]} is not an ISO 3166 country code")
    branch = b[8:] or "XXX"
    loc = {"0": "test BIC", "1": "passive participant", "2": "reverse billing"}.get(b[7], "")
    rows = [("bank", b[:4]), ("country", b[4:6]), ("location", b[6:8] + (f" ({loc})" if loc else "")),
            ("branch", branch + (" (head office)" if branch == "XXX" else ""))]
    head = "✓ well-formed" if not problems else "✗ " + "; ".join(problems)
    return f"{head}\n\n" + table(rows) + "\n\nShape only: whether the bank exists needs the SWIFT directory."


@tool("iso-week", "fortnight", "ISO week", "data",
      "ISO 8601 week of a date, or the dates of a week (2026-W52); also day of year and weeks in that year",
      line("value", "Date or week", "today"))
def iso_week(value):
    v = (value or "").strip().lower()
    if m := re.fullmatch(r"(\d{4})-?w(\d{1,2})", v):
        y, w = int(m[1]), int(m[2])
        weeks = date(y, 12, 28).isocalendar().week
        if not 1 <= w <= weeks:
            raise ToolError(f"{y} has weeks 1–{weeks}")
        days = [date.fromisocalendar(y, w, d) for d in range(1, 8)]
        return f"{y}-W{w:02d} ({weeks} weeks in {y})\n\n" + table([(d.strftime("%a"), d.isoformat()) for d in days])
    try:
        d = date.today() if v in ("", "today") else date.fromisoformat(v)
    except ValueError:
        raise ToolError("Give a date as YYYY-MM-DD, or a week as YYYY-Www")
    y, w, wd = d.isocalendar()
    return table([("date", f"{d.isoformat()} ({d.strftime('%A')})"), ("ISO week", f"{y}-W{w:02d}-{wd}"),
                  ("week runs", f"{date.fromisocalendar(y, w, 1)} → {date.fromisocalendar(y, w, 7)}"),
                  ("day of year", f"{d.timetuple().tm_yday} / {366 if date(d.year, 12, 31).timetuple().tm_yday == 366 else 365}"),
                  ("weeks in ISO year", date(y, 12, 28).isocalendar().week)])


@tool("json-path", "pathfinder", "JSONPath query", "data",
      "Pick values out of JSON with a path: $.a.b, [0], [-1], [*], .*, ..key (recursive), ['quoted key']",
      text("data", "JSON"), line("path", "Path", "$..name"))
def json_path(data, path):
    try:
        doc = json.loads(required(data, "JSON"))
    except json.JSONDecodeError as e:
        raise ToolError(f"Not valid JSON: {e}")
    p = required(path, "path")
    p = p[1:] if p.startswith("$") else p
    steps = re.findall(r"""\.\.(\w+|\*)|\.(\w+|\*)|\[\s*(-?\d+|\*)\s*\]|\[\s*['"]([^'"]+)['"]\s*\]""", p)
    if re.sub(r"""\.\.(\w+|\*)|\.(\w+|\*)|\[\s*(-?\d+|\*)\s*\]|\[\s*['"]([^'"]+)['"]\s*\]""", "", p):
        raise ToolError("Unsupported path syntax; use $.a.b, [0], [*], .*, ..key or ['key']")

    def kids(x):
        return list(x.values()) if isinstance(x, dict) else list(x) if isinstance(x, list) else []

    def walk(x):
        yield x
        for k in kids(x):
            yield from walk(k)

    cur = [doc]
    for deep, key, idx, quoted in steps:
        nxt = []
        for x in cur:
            if deep:
                for y in walk(x):
                    if deep == "*":
                        nxt += kids(y)
                    elif isinstance(y, dict) and deep in y:
                        nxt.append(y[deep])
            elif key == "*" or idx == "*":
                nxt += kids(x)
            elif idx:
                if isinstance(x, list) and -len(x) <= int(idx) < len(x):
                    nxt.append(x[int(idx)])
            elif isinstance(x, dict) and (key or quoted) in x:
                nxt.append(x[key or quoted])
        cur = nxt
    if not cur:
        return "No match."
    return f"{len(cur)} match{'es' if len(cur) > 1 else ''}\n\n" + json.dumps(cur, indent=2, ensure_ascii=False)
