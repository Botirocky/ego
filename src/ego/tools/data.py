import csv
import difflib
import io
import json
import statistics
import tomllib
from xml.dom import minidom
from xml.parsers.expat import ExpatError

from ..tool import ToolError, choice, line, required, table, text, tool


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
