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


@tool("color", "pigment", "Color converter", "data", "HEX, RGB, HSL and WCAG contrast against white and black", line("color", "Color", "#e0573e"))
def color(color):
    import colorsys

    rgb = _rgb(color)
    h, l, s = colorsys.rgb_to_hls(*(c / 255 for c in rgb))
    lum = _lum(rgb)
    white, black = 1.05 / (lum + 0.05), (lum + 0.05) / 0.05

    def grade(x):
        return "AAA" if x >= 7 else "AA" if x >= 4.5 else "AA large" if x >= 3 else "fails"

    return table([("hex", "#%02x%02x%02x" % rgb), ("rgb", f"rgb({rgb[0]}, {rgb[1]}, {rgb[2]})"),
                  ("hsl", f"hsl({h * 360:.0f}, {s * 100:.0f}%, {l * 100:.0f}%)"), ("luminance", f"{lum:.3f}"),
                  ("contrast on white", f"{white:.2f}:1 {grade(white)}"), ("contrast on black", f"{black:.2f}:1 {grade(black)}")])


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


@tool("date-span", "span", "Date difference", "data", "Days, weeks and weekdays between two dates",
      line("a", "From (YYYY-MM-DD, empty = today)"), line("b", "To (YYYY-MM-DD, empty = today)"))
def date_span(a, b):
    def parse(s):
        try:
            return date.fromisoformat(s.strip()) if s.strip() else date.today()
        except ValueError:
            raise ToolError(f"Not a date: {s} (use YYYY-MM-DD)") from None

    x, y = parse(a), parse(b)
    days = (y - x).days
    lo, hi = sorted((x, y))
    full, rest = divmod((hi - lo).days, 7)
    workdays = full * 5 + sum(1 for i in range(rest) if (lo.weekday() + i) % 7 < 5)
    months = (hi.year - lo.year) * 12 + hi.month - lo.month - (hi.day < lo.day)
    return table([("from", f"{x} ({x.strftime('%A')})"), ("to", f"{y} ({y.strftime('%A')})"), ("days", days),
                  ("weeks", f"{abs(days) / 7:.1f}"), ("whole months", months), ("workdays (Mon–Fri)", workdays),
                  ("ISO week of 'to'", f"{y.isocalendar().year}-W{y.isocalendar().week:02d}")])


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


@tool("coordinates", "bearing", "GPS coordinates", "data", "Decimal and degrees-minutes-seconds both ways, plus distance and direction to a second point",
      line("a", "Point: 47.4979, 19.0402 or 47°29'52\"N 19°02'25\"E"), line("b", "Second point, for distance (optional)"))
def gps(a, b):
    lat, lon = coordinates(required(a, "point"))
    rows = [("decimal", f"{lat:.6f}, {lon:.6f}"), ("DMS", f"{dms(lat, 'N', 'S')} {dms(lon, 'E', 'W')}"),
            ("map", f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map=15/{lat:.5f}/{lon:.5f}")]
    if b.strip():
        lat2, lon2 = coordinates(b)
        p1, p2, dl = math.radians(lat), math.radians(lat2), math.radians(lon2 - lon)
        h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
        km = 2 * 6371.0088 * math.asin(math.sqrt(h))
        deg = (math.degrees(math.atan2(math.sin(dl) * math.cos(p2), math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl))) + 360) % 360
        compass = ["N", "NE", "E", "SE", "S", "SW", "W", "NW"][round(deg / 45) % 8]
        rows += [("second point", f"{lat2:.6f}, {lon2:.6f}"), ("distance", f"{km:,.2f} km ({km / 1.609344:,.2f} mi)"),
                 ("direction", f"{deg:.0f}° {compass}")]
    return table(rows)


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


@tool("roman", "legion", "Roman numerals", "data", "Numbers to Roman numerals and back, with the breakdown and a check for bad forms",
      line("value", "Number (1–3999) or Roman numeral"))
def roman(value):
    v = required(value, "number or numeral").upper().replace(" ", "")
    if v.isdigit():
        n = int(v)
        if not 1 <= n <= 3999:
            raise ToolError("Roman numerals run from 1 to 3999")
        r, steps = _to_roman(n)
        return table([("number", n), ("roman", r), ("lower case", r.lower()), ("breakdown", " + ".join(steps))])
    if not re.fullmatch(r"[IVXLCDM]+", v):
        raise ToolError("Type a whole number or a numeral made of I, V, X, L, C, D, M")
    vals = {s: n for n, s in ROMAN if len(s) == 1}
    total = sum(-vals[c] if i + 1 < len(v) and vals[c] < vals[v[i + 1]] else vals[c] for i, c in enumerate(v))
    if not 1 <= total <= 3999:
        raise ToolError(f"{v} is not a valid numeral")
    canon, steps = _to_roman(total)
    rows = [("roman", v), ("number", total), ("breakdown", " + ".join(steps))]
    if canon != v:
        rows.append(("note", f"not the standard form: write {canon}"))
    return table(rows)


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


@tool("timezone", "meridian", "Time zones", "data", "One moment in several time zones, with offsets and daylight saving",
      line("when", "Date and time, empty for now", ""), line("source", "Its time zone", "local"),
      line("targets", "Show in (comma separated)", "UTC, Europe/London, America/New_York, Asia/Tokyo"))
def timezone(when, source, targets):
    from datetime import datetime

    src, src_name = _zone(source)
    w = when.strip()
    if not w:
        moment = datetime.now(UTC)
    else:
        try:
            moment = datetime.fromisoformat(w.replace("/", "-"))
        except ValueError:
            raise ToolError("Use a date and time like 2026-11-29 18:30") from None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=src) if src else moment.astimezone()
    rows = []
    for name in [src_name] + [t for t in targets.split(",") if t.strip()]:
        z, label = _zone(name)
        local = moment.astimezone(z) if z else moment.astimezone()
        off = local.utcoffset()
        mins = int(off.total_seconds() // 60) if off is not None else 0
        dst = local.dst()
        rows.append((label, local.strftime("%Y-%m-%d %H:%M"), local.strftime("%a"),
                     f"UTC{'+' if mins >= 0 else '-'}{abs(mins) // 60:02d}:{abs(mins) % 60:02d}",
                     "summer time" if dst and dst.total_seconds() else ""))
    return table(rows, ("zone", "time", "day", "offset", "dst")) + f"\n\nUnix time {int(moment.timestamp())}"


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


@tool("duration", "tempo", "Duration converter", "data", "1h30m, 5400, 01:30:00 or PT1H30M in every form, and when it ends from now",
      line("value", "Duration"))
def duration(value):
    from datetime import datetime, timedelta

    sec = _duration(required(value, "duration"))
    if not 0 <= sec <= 100 * 365 * 86400:
        raise ToolError("Duration must be between 0 and 100 years")
    whole = int(sec)
    d, rem = divmod(whole, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    frac = sec - whole
    human = " ".join(f"{n} {u}{'s' if n != 1 else ''}" for n, u in ((d, "day"), (h, "hour"), (m, "minute"), (s, "second")) if n) or "0 seconds"
    iso = "P" + (f"{d}D" if d else "") + ("T" + (f"{h}H" if h else "") + (f"{m}M" if m else "") + (f"{s + frac:g}S" if s or frac else "")
                                       if h or m or s or frac else "")
    end = datetime.now() + timedelta(seconds=sec)

    def num(x: float) -> str:
        return f"{x:,.0f}" if x == int(x) else f"{x:,.4f}".rstrip("0")

    return table([("seconds", num(sec)), ("milliseconds", num(sec * 1000)), ("minutes", num(sec / 60)), ("hours", num(sec / 3600)),
                  ("days", num(sec / 86400)), ("clock", f"{d * 24 + h:02d}:{m:02d}:{s:02d}" + (f"{frac:.3f}"[1:] if frac else "")),
                  ("human", human), ("ISO 8601", iso if iso != "P" else "PT0S"), ("ends at", end.strftime("%Y-%m-%d %H:%M:%S"))])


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


@tool("units", "gauge", "Unit converter", "data", "A value in every unit of its kind: length, mass, volume, area, speed, pressure, energy, power, angle and temperature",
      line("data", "Value with unit (5 km, 72 F, 1013 hPa)"))
def units(data):
    m = re.fullmatch(r"\s*(-?[\d\s]*[.,]?\d+(?:e-?\d+)?)\s*(.+?)\s*", required(data, "value"), re.I)
    if not m:
        raise ToolError("Write a number then a unit, like 5 km")
    value = float(m.group(1).replace(" ", "").replace(",", "."))
    unit = m.group(2).lower().replace("^2", "2").replace("^3", "3")
    unit = UNIT_ALIASES.get(unit, unit.rstrip("s") if unit.rstrip("s") in {u for g in UNITS.values() for u in g} else unit)
    if unit in TEMPS:
        c = TEMPS[unit][0](value)
        if c < -273.15:
            raise ToolError("Below absolute zero")
        return table([(u.upper() if u != "c" else "C", _fmt(TEMPS[u][1](c))) for u in TEMPS], ("unit", "value"))
    kind = next((k for k, g in UNITS.items() if unit in g), None)
    if not kind:
        raise ToolError(f"Unknown unit: {m.group(2)}")
    base = value * UNITS[kind][unit]
    return f"{kind}\n\n" + table([(u, _fmt(base / f)) for u, f in UNITS[kind].items()], ("unit", "value"))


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


@tool("aspect-ratio", "lens", "Aspect ratio", "data", "Simplify a size like 1920x1080 to its ratio and name, and get the other side for a new width or height",
      line("size", "Size (1920x1080)"), line("target", "New width or height (w=1280 or h=720, optional)"))
def aspect_ratio(size, target):
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*[x×:*/ ]\s*(\d+(?:\.\d+)?)\s*", required(size, "size"))
    if not m or not float(m.group(1)) or not float(m.group(2)):
        raise ToolError("Write a size like 1920x1080 or 16:9")
    w, h = float(m.group(1)), float(m.group(2))
    if w == int(w) and h == int(h):
        g = math.gcd(int(w), int(h))
        rw, rh = int(w) // g, int(h) // g
    else:
        rw, rh = w, h
    near = min(RATIOS, key=lambda r: abs(r[0] / r[1] - w / h))
    close = abs(near[0] / near[1] - w / h) / (w / h) < 0.01
    rows = [("ratio", f"{rw}:{rh}" if (rw, rh) != near else f"{rw}:{rh}, {RATIOS[near]}"), ("as a number", f"{w / h:.4f}"),
            ("orientation", "landscape" if w > h else "portrait" if h > w else "square"), ("pixels", f"{w * h / 1e6:.2f} MP")]
    if close and (rw, rh) != near:
        rows.append(("closest common", f"{near[0]}:{near[1]}, {RATIOS[near]}"))
    if target and target.strip():
        t = re.fullmatch(r"\s*([wh])\s*=?\s*(\d+)\s*", target.lower())
        if not t:
            raise ToolError("New size: w=1280 or h=720")
        n = int(t.group(2))
        nw, nh = (n, n * h / w) if t.group(1) == "w" else (n * w / h, n)
        rows.append(("resized", f"{nw:.0f}x{nh:.0f}" + (" (rounded)" if nw != round(nw) or nh != round(nh) else "")))
        rows.append(("even, for video", f"{round(nw / 2) * 2}x{round(nh / 2) * 2}"))
    return table(rows)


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


@tool("resistor", "stripe", "Resistor color code", "data", "Color bands to ohms, or ohms to the bands to look for, with the nearest E12 and E24 values",
      line("data", "Bands (brown black red gold) or value (4.7k)"))
def resistor(data):
    words = re.findall(r"[a-z]+", required(data, "bands or value").lower().replace("gray", "grey").replace("purple", "violet"))
    if len(words) >= 3 and all(w in MULT or w in TOL for w in words):
        digits = words[:-2] if len(words) >= 4 else words[:-1]
        mult = words[-2] if len(words) >= 4 else words[-1]
        if len(words) >= 4 and len(digits) not in (2, 3) or any(w not in BANDS for w in digits) or mult not in MULT:
            raise ToolError("Bands: 2 or 3 digit colors, a multiplier, then the tolerance")
        v = int("".join(str(BANDS.index(w)) for w in digits)) * MULT[mult]
        tol = TOL.get(words[-1], "?") if len(words) >= 4 else "±20%"
        return table([("value", _ohms(round(v, 4))), ("tolerance", tol), ("in E12", "yes" if abs(_nearest(v, E12) - v) < v * 1e-6 else "no")])
    v = _parse_ohms(data)
    if v < 0.1 or v > 1e9:
        raise ToolError("Value: between 0.1 Ω and 1 GΩ")

    def bands(x, n):
        e = math.floor(math.log10(x)) - (n - 1)
        sig = round(x / 10 ** e)
        if sig >= 10 ** n:
            sig, e = sig // 10, e + 1
        if e < -2:
            return "—"
        return " ".join([BANDS[int(c)] for c in str(sig).zfill(n)] + [next(k for k, m in MULT.items() if math.isclose(m, 10 ** e))])

    rows = [("value", _ohms(v)), ("4 bands (±5%)", bands(v, 2) + " gold"), ("5 bands (±1%)", bands(v, 3) + " brown"),
            ("nearest E12", _ohms(round(_nearest(v, E12), 3))), ("nearest E24", _ohms(round(_nearest(v, E24), 3)))]
    return table(rows)


@tool("circuit", "volta", "Circuit helper", "data", "LED series resistor, voltage divider and Ohm's law, with the nearest real resistor and the power it burns",
      choice("mode", "Calculate", "LED resistor", "voltage divider", "Ohm's law"), line("a", "LED: supply V / divider: Vin / Ohm: V"),
      line("b", "LED: LED V (2) / divider: R1 / Ohm: R"), line("c", "LED: current mA (10) / divider: R2"))
def circuit(mode, a, b, c):
    def num(s, what):
        try:
            return float(required(s, what).replace(",", ".").rstrip("VvAa "))
        except ValueError:
            raise ToolError(f"{what}: expected a number") from None

    if mode == "LED resistor":
        vs, vf, ma = num(a, "supply voltage"), num(b or "2", "LED voltage"), num(c or "10", "current")
        if vf >= vs or ma <= 0:
            raise ToolError("The supply must be higher than the LED voltage, and the current above 0")
        r = (vs - vf) / (ma / 1000)
        d = 10 ** math.floor(math.log10(r))
        real = next(x * d for x in E24 + [10.0] if x * d >= r * 0.999)
        i = (vs - vf) / real
        p = i * i * real
        return table([("exact", _ohms(round(r, 1))), ("use", _ohms(round(real, 2)) + f" (≥, gives {i * 1000:.1f} mA)"),
                      ("power in resistor", f"{p * 1000:.0f} mW, " + ("1/4 W is fine" if p < 0.125 else "1/2 W" if p < 0.25 else "1 W or more"))])
    if mode == "voltage divider":
        vin, r1, r2 = num(a, "Vin"), _parse_ohms(b, "R1"), _parse_ohms(c, "R2")
        if r1 + r2 == 0:
            raise ToolError("R1 + R2 cannot be 0")
        vout = vin * r2 / (r1 + r2)
        i = vin / (r1 + r2)
        rows = [("Vout", f"{vout:.3f} V"), ("ratio", f"{r2 / (r1 + r2):.4f}"), ("current", f"{i * 1000:.3f} mA"), ("power", f"{vin * i * 1000:.1f} mW")]
        if vout > 3.3 and vin > 3.3:
            rows.append(("note", "above 3.3 V: too much for an ESP32 or Pico ADC pin"))
        return table(rows)
    v, r = num(a, "V"), _parse_ohms(b, "R")
    if r == 0:
        raise ToolError("R cannot be 0")
    return table([("current", f"{v / r * 1000:.3f} mA"), ("power", f"{v * v / r * 1000:.1f} mW")])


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


@tool("transfer-time", "courier", "Transfer time", "data", "How long a download or copy takes at a given speed, and the same size on common links and drives",
      line("size", "Size (4.7 GB, 700 MB, 2 TiB)"), line("speed", "Speed (100 Mbit/s, 12 MB/s; a bare number = Mbit/s)", "100 Mbit/s"))
def transfer_time(size, speed):
    b, bps = _amount(size, "size"), _amount(speed, "speed", True)
    rows = [("size", f"{b / 1e9:.3g} GB = {b / 2**30:.3g} GiB"), ("speed", f"{bps * 8 / 1e6:.4g} Mbit/s = {bps / 1e6:.4g} MB/s"),
            ("time at full speed", _clock(b / bps)), ("in practice (~90%)", _clock(b / bps / 0.9))]
    common = [("20 Mbit/s mobile", 2.5e6), ("100 Mbit/s", 12.5e6), ("1 Gbit/s", 125e6), ("Wi-Fi 5, real", 40e6),
              ("USB 2 drive", 35e6), ("hard disk", 150e6), ("SATA SSD", 500e6), ("NVMe SSD", 3e9)]
    return table(rows) + "\n\n" + table([(n, _clock(b / v)) for n, v in common], ("over", "takes"))


def _pnum(v, what):
    try:
        return float(required(v, what).replace(",", ".").replace(" ", "").rstrip("%"))
    except ValueError:
        raise ToolError(f"{what}: expected a number") from None


def _g(x):
    return f"{x:,.6g}" if abs(x) < 1e15 else f"{x:.6e}"


@tool("percent", "tithe", "Percent calculator", "data", "X% of Y, what percent X is of Y, the change from X to Y, and Y raised or cut by X%",
      line("x", "X", "15"), line("y", "Y", "80"))
def percent(x, y):
    a, b = _pnum(x, "X"), _pnum(y, "Y")
    rows = [(f"{_g(a)}% of {_g(b)}", _g(a * b / 100)), (f"{_g(b)} + {_g(a)}%", _g(b * (1 + a / 100))), (f"{_g(b)} - {_g(a)}%", _g(b * (1 - a / 100)))]
    if b:
        rows.insert(1, (f"{_g(a)} is what % of {_g(b)}", f"{_g(a / b * 100)}%"))
    if a:
        rows.append((f"change from {_g(a)} to {_g(b)}", f"{'+' if b >= a else ''}{_g((b - a) / abs(a) * 100)}%"))
    if b * (1 + a / 100):
        rows.append((f"before a {_g(a)}% rise to {_g(b)}", _g(b / (1 + a / 100))))
    return table(rows)


@tool("interest", "yield", "Loan and savings", "data", "Monthly payment, total cost and a yearly schedule for a loan, or how savings grow with interest and monthly deposits",
      choice("mode", "Mode", "loan", "savings"), line("amount", "Amount (loan, or starting savings)", "10000000"),
      line("rate", "Interest, % per year", "6.5"), line("years", "Years", "20"), line("monthly", "Monthly deposit (savings only)", "0"))
def interest(mode, amount, rate, years, monthly):
    p, r, y = _pnum(amount, "amount"), _pnum(rate, "rate") / 1200, _pnum(years, "years")
    dep = _pnum(monthly or "0", "monthly deposit")
    if p < 0 or r < 0 or dep < 0 or not 0 < y <= 100:
        raise ToolError("Amount, rate and deposit cannot be negative; years must be 1 to 100")
    n = round(y * 12)
    if n < 1:
        raise ToolError("Years: at least one month")
    rows, sched = [], []
    if mode == "loan":
        if not p:
            raise ToolError("Missing: amount")
        pay = p / n if not r else p * r / (1 - (1 + r) ** -n)
        bal, paid_int = p, 0.0
        for m in range(1, n + 1):
            i = bal * r
            bal -= pay - i
            paid_int += i
            if m % 12 == 0 or m == n:
                sched.append((f"year {math.ceil(m / 12)}", f"{paid_int:,.0f}", f"{max(bal, 0):,.0f}"))
        rows = [("monthly payment", f"{pay:,.2f}"), ("total paid", f"{pay * n:,.0f}"), ("of which interest", f"{pay * n - p:,.0f}"),
                ("interest share", f"{(pay * n - p) / (pay * n) * 100:.1f}%")]
        head = ("", "interest paid so far", "still owed")
    else:
        bal, put = p, p
        for m in range(1, n + 1):
            bal = bal * (1 + r) + dep
            put += dep
            if m % 12 == 0 or m == n:
                sched.append((f"year {math.ceil(m / 12)}", f"{put:,.0f}", f"{bal:,.0f}"))
        rows = [("final balance", f"{bal:,.0f}"), ("paid in", f"{put:,.0f}"), ("interest earned", f"{bal - put:,.0f}")]
        head = ("", "paid in", "balance")
    if len(sched) > 12:
        sched = sched[:5] + [("…", "", "")] + sched[-5:]
    return table(rows) + "\n\n" + table(sched, head) + "\n\nMonthly compounding, fixed rate, no fees or tax."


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


@tool("workdays", "furlough", "Workday calculator", "data", "Add or subtract working days from a date, or count working days between two dates, skipping weekends and holidays (Hungarian built in)",
      line("start", "Start date (YYYY-MM-DD, empty = today)"), line("end", "End date, or a number of working days like +10 or -5", "+10"),
      choice("holidays", "Holidays", "Hungary", "none"), text("extra", "Extra days off, one date per line"))
def workdays(start, end, holidays, extra):
    from datetime import date as d, timedelta as td

    def parse(v, what):
        try:
            return d.fromisoformat(v.strip()) if v.strip() else d.today()
        except ValueError:
            raise ToolError(f"{what}: write the date as YYYY-MM-DD") from None

    a = parse(start, "start")
    off = {parse(x, "extra day") for x in extra.splitlines() if x.strip()}
    cache: dict[int, set] = {}

    def free(x):
        if x.weekday() >= 5 or x in off:
            return True
        return holidays == "Hungary" and x in cache.setdefault(x.year, _hu_holidays(x.year))

    e = required(end, "end")
    if re.fullmatch(r"[+-]?\d+", e):
        n = int(e)
        if abs(n) > 5000:
            raise ToolError("At most 5000 working days")
        step, x, skipped = (1 if n >= 0 else -1), a, []
        for _ in range(abs(n)):
            x += td(days=step)
            while free(x):
                if x.weekday() < 5:
                    skipped.append(x.isoformat())
                x += td(days=step)
        rows = [("start", f"{a.isoformat()} ({a.strftime('%A')})"), (f"{n:+d} working days", f"{x.isoformat()} ({x.strftime('%A')})"),
                ("calendar days", abs((x - a).days))]
        if skipped:
            rows.append(("holidays skipped", ", ".join(skipped[:12]) + (" …" if len(skipped) > 12 else "")))
        return table(rows)
    b = parse(e, "end")
    lo, hi = sorted((a, b))
    if (hi - lo).days > 36600:
        raise ToolError("At most 100 years apart")
    days = [lo + td(days=i) for i in range((hi - lo).days + 1)]
    work = sum(1 for x in days if not free(x))
    hol = [x for x in days if x.weekday() < 5 and free(x)]
    rows = [("from", lo.isoformat()), ("to", hi.isoformat()), ("calendar days (both ends)", len(days)), ("working days", work),
            ("weekend days", sum(1 for x in days if x.weekday() >= 5)), ("holidays on weekdays", len(hol))]
    if hol:
        rows.append(("which", ", ".join(x.isoformat() for x in hol[:12]) + (" …" if len(hol) > 12 else "")))
    return table(rows) + "\n\nSwapped working Saturdays are not included: add them by hand if your workplace has them."


@tool("power-cost", "meter", "Electricity cost", "data", "What devices cost to run per day, month and year from their watts and hours, with the total and the biggest eater",
      text("devices", "One device per line: name, watts, hours a day (Pi 5W / server 45 W 24h / TV 90W 3h)"),
      line("price", "Price per kWh", "70"), line("hours", "Hours a day when a line has none", "24"))
def power_cost(devices, price, hours):
    p, default_h = _pnum(price, "price"), _pnum(hours, "hours")
    if p < 0 or not 0 < default_h <= 24:
        raise ToolError("price must not be negative, hours must be between 0 and 24")
    rows, total = [], 0.0
    for n, ln in enumerate(required(devices, "devices").splitlines(), 1):
        if not ln.strip():
            continue
        w = re.search(r"(\d+(?:[.,]\d+)?)\s*(k?)w\b", ln, re.I) or re.search(r"(\d+(?:[.,]\d+)?)()\s*$", ln)
        if not w:
            raise ToolError(f"line {n}: no watts found (write 5 W)")
        watts = float(w.group(1).replace(",", ".")) * (1000 if w.group(2) else 1)
        h = re.search(r"(\d+(?:[.,]\d+)?)\s*h\b", ln, re.I)
        hrs = float(h.group(1).replace(",", ".")) if h else default_h
        if not 0 < hrs <= 24:
            raise ToolError(f"line {n}: hours must be between 0 and 24")
        name = re.sub(r"\s+", " ", ln[:min(w.start(), h.start() if h else len(ln))]).strip(" -:,") or f"device {n}"
        kwh = watts * hrs / 1000
        total += kwh
        rows.append([name, f"{watts:g} W", f"{hrs:g} h", kwh])
    if not rows:
        raise ToolError("No devices")

    def money(x):
        return f"{x:,.0f}" if x >= 100 else f"{x:,.2f}"

    out = [(r[0], r[1], r[2], f"{r[3] * 365:.0f} kWh", money(r[3] * p), money(r[3] * p * 365 / 12), money(r[3] * p * 365)) for r in rows]
    if len(rows) > 1:
        out.append(("total", "", "", f"{total * 365:.0f} kWh", money(total * p), money(total * p * 365 / 12), money(total * p * 365)))
    body = table(out, ("device", "power", "on", "per year", "day", "month", "year"))
    top = max(rows, key=lambda r: r[3])
    return body + (f"\n\n{top[0]} is {top[3] / total * 100:.0f}% of the bill" if len(rows) > 1 and total else "") + f"\nprice {p:g} per kWh"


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


@tool("sky", "nightfall", "Sun and moon", "data", "Sunrise, sunset, civil, nautical and astronomical twilight, the dark hours for stargazing, and the moon phase for a place and day, offline",
      line("place", "Latitude, longitude", "47.50, 19.04"), line("day", "Date, empty for today", ""), line("zone", "Time zone", "local"))
def sky(place, day, zone):
    from datetime import datetime, timedelta

    m = re.fullmatch(r"\s*(-?\d+(?:\.\d+)?)\s*[,; ]\s*(-?\d+(?:\.\d+)?)\s*", required(place, "place"))
    if not m:
        raise ToolError("Write the place as latitude, longitude (47.50, 19.04)")
    lat, lon = float(m.group(1)), float(m.group(2))
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ToolError("Latitude must be -90..90 and longitude -180..180")
    try:
        d = date.fromisoformat(day.strip().replace("/", "-")) if day.strip() else date.today()
    except ValueError:
        raise ToolError("Use a date like 2026-12-21") from None
    z, zname = _zone(zone)
    transit, ev = _sun_events(d, lat, lon)

    def hm(j):
        return _jd_time(j, z).strftime("%H:%M")

    labels = {"astronomical": "astronomical", "nautical": "nautical", "civil": "civil", "sunrise": "sun"}
    rows = []
    for k in ("astronomical", "nautical", "civil", "sunrise"):
        v = ev[k]
        rows.append((labels[k] + (" dawn" if k != "sunrise" else "rise"), hm(v[0]) if isinstance(v, tuple) else "-"))
    rows.append(("solar noon", hm(transit)))
    for k in ("sunrise", "civil", "nautical", "astronomical"):
        v = ev[k]
        rows.append((labels[k] + (" dusk" if k != "sunrise" else "set"), hm(v[1]) if isinstance(v, tuple) else "-"))
    sr = ev["sunrise"]
    if isinstance(sr, tuple):
        mins = round((sr[1] - sr[0]) * 1440)
        rows.append(("day length", f"{mins // 60} h {mins % 60:02d} min"))
    else:
        rows.append(("day length", "24 h (midnight sun)" if sr == "above" else "0 h (polar night)"))
    ast = ev["astronomical"]
    _, nxt = _sun_events(d + timedelta(days=1), lat, lon)
    if isinstance(ast, tuple) and isinstance(nxt["astronomical"], tuple):
        dark = round((nxt["astronomical"][0] - ast[1]) * 1440)
        rows.append(("full darkness", f"{hm(ast[1])} - {hm(nxt['astronomical'][0])} ({dark // 60} h {dark % 60:02d} min)"))
    else:
        rows.append(("full darkness", "none: the sky never gets fully dark" if ast == "above" else "all night"))
    lit, age, phase = _moon(transit + 0.5)
    rows += [("moon", f"{phase}, {lit * 100:.0f}% lit, {age:.1f} days old")]
    note = "\n\nTimes are within about a minute; mountains and refraction can shift them. Moon is at local midnight."
    if lit > 0.6:
        note += "\nBright moon: faint galaxies and nebulae will be washed out."
    return f"{lat:g}, {lon:g} on {d.isoformat()} ({zname})\n\n" + table(rows) + note


@tool("contrast", "glare", "Color contrast", "data", "WCAG 2 contrast between a text color and its background, which levels pass, and the nearest text color that would pass",
      line("fg", "Text color", "#777777"), line("bg", "Background", "#ffffff"))
def contrast(fg, bg):
    import colorsys

    a, b = _rgb(fg), _rgb(bg)
    lb = _lum(b)

    def ratio(x):
        hi, lo = sorted((_lum(x), lb), reverse=True)
        return (hi + 0.05) / (lo + 0.05)

    r = ratio(a)
    checks = [("AA body text", 4.5), ("AA large text (24 px, or 19 px bold)", 3), ("AAA body text", 7), ("AAA large text", 4.5), ("icons, borders, inputs", 3)]
    rows = [(name, f"needs {need:g}:1", "pass" if r >= need else "FAIL") for name, need in checks]
    out = f"{r:.2f}:1\n\n" + table(rows, ("use", "", ""))
    if r < 4.5:
        h, l, s = colorsys.rgb_to_hls(*(c / 255 for c in a))
        best = None
        for step in range(1, 101):
            for nl in (l - step / 100, l + step / 100):
                if 0 <= nl <= 1:
                    c = tuple(round(v * 255) for v in colorsys.hls_to_rgb(h, nl, s))
                    if ratio(c) >= 4.5:
                        best = c
                        break
            if best:
                break
        if best:
            out += f"\n\nNearest text color for AA: #{best[0]:02x}{best[1]:02x}{best[2]:02x} ({ratio(best):.2f}:1, same hue)"
    return out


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


@tool("pace", "stride", "Running pace", "data", "Pace, speed or finish time from the other two, per km and per mile, plus predicted 5k, 10k, half and marathon times",
      line("distance", "Distance (10 km, 5 mi, half, marathon)", "10 km"), line("time", "Finish time (h:mm:ss)", "50:00"), line("pace", "Pace per km (m:ss), when time is empty", ""))
def pace(distance, time, pace):
    dv = required(distance, "distance").lower().strip()
    if dv in RACES:
        km = RACES[dv]
    else:
        m = re.fullmatch(r"(\d+(?:[.,]\d+)?)\s*(km|k|mi|miles?|m)?", dv)
        if not m:
            raise ToolError("distance: write 10 km, 5 mi, 800 m, half or marathon")
        x = float(m.group(1).replace(",", "."))
        km = x * 1.609344 if (m.group(2) or "").startswith("mi") else x / 1000 if m.group(2) == "m" else x
    if km <= 0:
        raise ToolError("distance must be more than 0")
    if time.strip():
        total = _runclock(time, "time")
    elif pace.strip():
        total = _runclock(pace, "pace") * km
    else:
        raise ToolError("Give the finish time or the pace")
    if total <= 0:
        raise ToolError("time must be more than 0")
    per_km = total / km
    rows = [("distance", f"{km:g} km ({km / 1.609344:.2f} mi)"), ("time", _hms(total)), ("pace", f"{_hms(per_km)} /km   {_hms(per_km * 1.609344)} /mi"),
            ("speed", f"{km / total * 3600:.2f} km/h   {km / 1.609344 / total * 3600:.2f} mph")]
    preds = [(name, _hms(total * (d / km) ** 1.06)) for name, d in (("5k", 5), ("10k", 10), ("half marathon", 21.0975), ("marathon", 42.195))]
    return table(rows) + "\n\nPredicted (Riegel formula, assumes you trained for the distance)\n" + table(preds)


CSS_COLOR = re.compile(r"#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})\b|rgba?\(\s*\d+\s*,?\s*\d+\s*,?\s*\d+[^)]*\)")


@tool("css-colors", "swatches", "Colors in CSS", "data", "Every color a stylesheet uses, how often, and pairs so close they are probably the same color",
      text("css", "CSS, SCSS or any text with colors"), line("distance", "Close when nearer than (0–100)", "4"))
def css_colors(css, distance):
    src = required(css, "CSS")
    near = number(distance, "Distance", 0, 100)
    counts = {}
    for m in CSS_COLOR.finditer(src):
        raw = m.group(0)
        if raw.startswith("#"):
            h = raw[1:]
            h = "".join(c * 2 for c in h) if len(h) in (3, 4) else h
            rgb = tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))
        else:
            rgb = tuple(min(255, int(x)) for x in re.findall(r"\d+", raw)[:3])
        key = "#%02x%02x%02x" % rgb
        counts[key] = counts.get(key, 0) + 1
    if not counts:
        raise ToolError("No hex or rgb() colors found")
    order = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    out = f"{len(order)} distinct colors, {sum(counts.values())} uses\n\n" + table(order, ("color", "uses"))
    rgb = {k: tuple(int(k[i:i + 2], 16) for i in (1, 3, 5)) for k in counts}
    pairs = []
    keys = list(rgb)
    for i, a in enumerate(keys):
        for b in keys[i + 1:]:
            d = math.dist(rgb[a], rgb[b]) / math.dist((0, 0, 0), (255, 255, 255)) * 100
            if d < near:
                pairs.append((a, b, f"{d:.1f}"))
    pairs.sort(key=lambda p: float(p[2]))
    out += "\n\n" + (f"Nearly the same ({len(pairs)}):\n" + table(pairs[:60], ("color", "color", "distance")) if pairs else "No near-duplicates.")
    return out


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


@tool("split-bill", "tab", "Split the bill", "data", "A bill shared between people with a tip, rounded to coins or notes so the shares add up exactly",
      line("total", "Total"), line("people", "People (a number, or names separated by commas)", "2"), line("tip", "Tip (%)", "0"),
      choice("unit", "Round shares to", "0.01", "1", "5", "10", "100"))
def split_bill(total, people, tip, unit):
    try:
        amount, pct = float(required(total, "total").replace(",", ".")), float((tip or "0").replace(",", ".").rstrip("%"))
    except ValueError:
        raise ToolError("Total and tip must be numbers") from None
    if amount <= 0 or not 0 <= pct <= 100:
        raise ToolError("Total must be positive, tip between 0 and 100 %")
    p = required(people, "people").strip()
    names = [f"person {i}" for i in range(1, number(p, "People", 1, 1000) + 1)] if p.isdigit() else [n.strip() for n in p.split(",") if n.strip()]
    if not names:
        raise ToolError("No people")
    step = round(float(unit) * 100)
    grand = round(amount * (100 + pct) / step) * step
    base, extra = divmod(grand // step, len(names))
    shares = [(base + (i < extra)) * step for i in range(len(names))]
    fmt = (lambda c: f"{c / 100:.2f}") if step < 100 else (lambda c: f"{c // 100}")
    out = table([("bill", f"{amount:.2f}"), ("tip", f"{pct:g} % = {amount * pct / 100:.2f}"), ("to pay", fmt(grand)),
                 ("rounding", f"{(grand - amount * (100 + pct)) / 100:+.2f}"), ("people", len(names))])
    out += "\n\n" + table([(n, fmt(s)) for n, s in zip(names, shares)], ("who", "pays"))
    if extra:
        out += f"\n\n{extra} of them pay one {unit} more so the shares add up to {fmt(grand)}."
    return out


FPS = {"25": (25, 1, False), "24": (24, 1, False), "30": (30, 1, False), "23.976": (24, 1.001, False), "29.97": (30, 1.001, False),
       "29.97 DF": (30, 1.001, True), "50": (50, 1, False), "59.94": (60, 1.001, False), "60": (60, 1, False)}


@tool("timecode", "slate", "Timecode", "data", "SMPTE timecode, frame count and seconds into each other, drop-frame 29.97 included",
      line("value", "Timecode (01:02:03:04), frames or seconds"), choice("source", "The value is", "timecode", "frames", "seconds"),
      choice("fps", "Frame rate", *FPS))
def timecode(value, source, fps):
    base, slow, drop = FPS[fps]
    v = required(value, "value").strip()
    try:
        if source == "timecode":
            parts = [int(p) for p in re.split(r"[:;.]", v)]
            if len(parts) != 4 or parts[3] >= base or parts[1] > 59 or parts[2] > 59:
                raise ValueError
            mins = parts[0] * 60 + parts[1]
            frames = (mins * 60 + parts[2]) * base + parts[3]
            if drop:
                if parts[2] == 0 and parts[3] < 2 and parts[1] % 10:
                    raise ToolError(f"{v} does not exist in drop-frame timecode (frames 00 and 01 are skipped)")
                frames -= 2 * (mins - mins // 10)
        elif source == "frames":
            frames = int(v)
        else:
            frames = round(float(v.replace(",", ".")) * base / slow)
    except ValueError:
        raise ToolError("Could not read the value (timecode as HH:MM:SS:FF)") from None
    if frames < 0:
        raise ToolError("Negative time")
    f = frames
    if drop:
        d, m = divmod(f, 17982)
        f += 18 * d + (2 * ((m - 2) // 1798) if m >= 2 else 0)
    ff, s = f % base, f // base
    tc = f"{s // 3600:02}:{s // 60 % 60:02}:{s % 60:02}{';' if drop else ':'}{ff:02}"
    secs = frames * slow / base
    return table([("timecode", tc), ("frames", frames), ("seconds", f"{secs:.3f}"),
                  ("clock time", f"{int(secs // 3600):02}:{int(secs // 60 % 60):02}:{secs % 60:06.3f}"), ("frame rate", f"{base / slow:.3f} fps" + (" drop-frame" if drop else ""))])


@tool("trip-cost", "toll", "Trip cost", "data", "Fuel or electricity for a drive: how much it uses, what it costs, per person and per kilometre",
      line("distance", "Distance (km)"), line("consumption", "Consumption (l or kWh per 100 km)", "6.5"), line("price", "Price per litre or kWh"),
      line("people", "People sharing", "1"), choice("trip", "Trip", "one way", "return"), line("extra", "Tolls, parking (total)", "0"))
def trip_cost(distance, consumption, price, people, trip, extra):
    try:
        km, use, unit, more = (float(required(v, w).replace(",", ".")) for v, w in
                               ((distance, "distance"), (consumption, "consumption"), (price, "price"), (extra or "0", "extra")))
    except ValueError:
        raise ToolError("Distance, consumption, price and extras must be numbers") from None
    if km <= 0 or use <= 0 or unit < 0 or more < 0:
        raise ToolError("Distance and consumption must be positive")
    n = number(people, "People", 1, 100)
    km *= 2 if trip == "return" else 1
    amount = km * use / 100
    cost = amount * unit + more
    return table([("distance", f"{km:g} km"), ("uses", f"{amount:.2f} l or kWh"), ("energy", f"{amount * unit:.2f}"), ("tolls, parking", f"{more:.2f}"),
                  ("total", f"{cost:.2f}"), ("per person", f"{cost / n:.2f}"), ("per km", f"{cost / km:.2f}")])


UNIT_SIZE = {"g": ("kg", 0.001), "dkg": ("kg", 0.01), "kg": ("kg", 1), "ml": ("l", 0.001), "cl": ("l", 0.01), "dl": ("l", 0.1), "l": ("l", 1),
             "pcs": ("piece", 1), "db": ("piece", 1), "pc": ("piece", 1), "x": ("piece", 1)}


@tool("unit-price", "steelyard", "Unit price", "data", "Which pack is really cheaper: price per kg, litre or piece, and how much more each one costs",
      text("data", "One product per line: name; price; size (500 g, 1.5 l, 10 pcs)"))
def unit_price(data):
    groups, bad = {}, []
    for ln in required(data, "products").splitlines():
        if not ln.strip():
            continue
        parts = [p.strip() for p in re.split(r"[;\t|]", ln)]
        m = re.fullmatch(r"([\d.,]+)\s*(?:x\s*([\d.,]+)\s*)?([a-zA-Z]+)", parts[-1].lower()) if len(parts) >= 3 else None
        try:
            price = float(re.sub(r"[^\d.,]", "", parts[1]).replace(",", "."))
            if not m or m.group(3) not in UNIT_SIZE:
                raise ValueError
            amount = float(m.group(1).replace(",", ".")) * (float(m.group(2).replace(",", ".")) if m.group(2) else 1)
            unit, factor = UNIT_SIZE[m.group(3)]
            per = price / (amount * factor)
        except (ValueError, IndexError, ZeroDivisionError):
            bad.append(ln.strip()[:60])
            continue
        groups.setdefault(unit, []).append((per, parts[0], f"{price:g}", parts[-1]))
    if not groups:
        raise ToolError("No line could be read; write name; price; size like Milk; 389; 1 l")
    out = []
    for unit, items in groups.items():
        items.sort()
        best = items[0][0]
        out.append(f"Per {unit}\n" + table([(n, p, s, f"{per:.2f}", "cheapest" if per == best else f"+{(per / best - 1) * 100:.0f}%") for per, n, p, s in items],
                                          ("product", "price", "size", f"per {unit}", "")))
    if bad:
        out.append("Could not read: " + " · ".join(bad[:10]))
    return "\n\n".join(out)


def _dewpoint(t: float, rh: float) -> float:
    a, b = (22.46, 272.62) if t < 0 else (17.62, 243.12)
    g = math.log(rh / 100) + a * t / (b + t)
    return b * g / (a - g)


@tool("dewpoint", "mist", "Dew point", "data", "Dew or frost point, absolute humidity and heat index from temperature and humidity, with a dew warning for optics",
      line("temp", "Air temperature (°C)"), line("humidity", "Relative humidity (%)"))
def dewpoint(temp, humidity):
    try:
        t, rh = float(required(temp, "temperature").replace(",", ".")), float(required(humidity, "humidity").replace(",", ".").rstrip("%"))
    except ValueError:
        raise ToolError("Temperature and humidity must be numbers") from None
    if not -60 <= t <= 60 or not 0 < rh <= 100:
        raise ToolError("Temperature must be between -60 and 60 °C, humidity between 0 and 100 %")
    td = _dewpoint(t, rh)
    absolute = 6.112 * math.exp(17.67 * t / (t + 243.5)) * rh * 2.1674 / (273.15 + t)
    rows = [("frost point" if t < 0 else "dew point", f"{td:.1f} °C"), ("spread", f"{t - td:.1f} °C"), ("absolute humidity", f"{absolute:.1f} g/m³")]
    if t >= 27 and rh >= 40:
        f = t * 9 / 5 + 32
        hi = (-42.379 + 2.04901523 * f + 10.14333127 * rh - 0.22475541 * f * rh - 6.83783e-3 * f * f - 5.481717e-2 * rh * rh
              + 1.22874e-3 * f * f * rh + 8.5282e-4 * f * rh * rh - 1.99e-6 * f * f * rh * rh)
        rows.append(("heat index (feels like)", f"{(hi - 32) * 5 / 9:.1f} °C"))
    spread = t - td
    note = ("! Dew is forming now: lenses, mirrors and windows will fog up" if spread < 1 else
            "! Dew is likely soon: use a dew heater or a dew shield on optics" if spread < 3 else
            "Dew is unlikely while the temperature stays above the dew point by 3 °C or more")
    return table(rows) + "\n\n" + note
