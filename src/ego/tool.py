import importlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path


class ToolError(Exception):
    pass


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    kind: str = "line"
    default: str = ""
    choices: tuple[str, ...] = ()


@dataclass
class Tool:
    id: str
    codename: str
    name: str
    category: str
    summary: str
    fn: Callable[..., str]
    fields: tuple[Field, ...]
    network: bool
    number: int


CATEGORIES = [
    ("data", "data"),
    ("text", "text"),
    ("file", "file"),
    ("domain", "domain"),
    ("network", "network"),
    ("encoding", "encoding"),
    ("generate", "generate"),
    ("machine", "machine"),
    ("flipper", "flipper"),
    ("security", "security"),
]
TOOLS: dict[str, Tool] = {}


def tool(id: str, codename: str, name: str, category: str, summary: str, *fields: Field, network: bool = False):
    def wrap(fn):
        TOOLS[id] = Tool(id, codename, name, category, summary, fn, fields, network, len(TOOLS) + 1)
        return fn

    return wrap


def line(name, label, default=""):
    return Field(name, label, "line", default)


def text(name, label, default=""):
    return Field(name, label, "text", default)


def path(name, label, default=""):
    return Field(name, label, "path", default)


def folder(name, label, default="~"):
    return Field(name, label, "folder", default)


def choice(name, label, *choices):
    return Field(name, label, "choice", choices[0], tuple(choices))


def required(value: str, what: str = "input") -> str:
    if not value or not value.strip():
        raise ToolError(f"Missing: {what}")
    return value.strip()


def number(value: str, what: str, low: int, high: int) -> int:
    try:
        n = int(required(value, what))
    except ValueError:
        raise ToolError(f"{what}: expected a whole number") from None
    if not low <= n <= high:
        raise ToolError(f"{what}: must be between {low} and {high}")
    return n


def file(value: str, max_size: int | None = None) -> Path:
    p = Path(required(value, "file")).expanduser()
    if not p.exists():
        raise ToolError(f"No such file: {p}")
    if not p.is_file():
        raise ToolError(f"Not a file: {p}")
    if max_size and p.stat().st_size > max_size:
        raise ToolError(f"File too large ({p.stat().st_size // 1_000_000} MB, limit {max_size // 1_000_000} MB)")
    return p


def directory(value: str) -> Path:
    p = Path(required(value, "folder")).expanduser()
    if not p.is_dir():
        raise ToolError(f"No such folder: {p}")
    return p


def size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"


def table(rows: list[tuple], header: tuple | None = None) -> str:
    data = ([tuple(map(str, header))] if header else []) + [tuple(map(str, r)) for r in rows]
    if not data:
        return ""
    widths = [max(len(r[i]) for r in data) for i in range(len(data[0]))]
    out = ["  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip() for r in data]
    if header:
        out.insert(1, "  ".join("─" * w for w in widths))
    return "\n".join(out)


def load() -> dict[str, Tool]:
    if not TOOLS:
        for m in ("data", "text", "files", "media", "domain", "network", "encoding", "generate", "machine", "flipper", "security"):
            importlib.import_module(f"ego.tools.{m}")
    return TOOLS


def run(t: Tool, values: dict[str, str]) -> str:
    return t.fn(**{f.name: values.get(f.name, f.default) for f in t.fields})


def find(key: str) -> Tool | None:
    tools = load()
    key = key.strip().lower()
    for t in tools.values():
        if key in (t.id, t.codename) or (key.isdigit() and int(key) == t.number):
            return t
    return None


def usage(t: Tool) -> str:
    rows = [(f.name, f.kind, f.label + (f" ({' | '.join(f.choices)})" if f.choices else ""),
             f.default or "") for f in t.fields]
    head = f"{t.number:02d} {t.codename} · {t.name}\n{t.summary}\n\n"
    return head + (table(rows, ("field", "kind", "meaning", "default")) if rows else "no fields")


def cli(args: list[str], stdin=None) -> tuple[int, str]:
    if not args:
        return 2, "usage: ego run <tool> [field=value ...]   (tool = codename, id or number)"
    t = find(args[0])
    if not t:
        return 2, f"No such tool: {args[0]} (see ego --list)"
    rest = args[1:]
    as_json = "--json" in rest
    rest = [a for a in rest if a != "--json"]
    if "--help" in rest or "-h" in rest:
        return 0, usage(t)
    names = {f.name for f in t.fields}
    values = {}
    for a in rest:
        k, eq, v = a.partition("=")
        if not eq or k not in names:
            return 2, f"Unknown argument: {a}\n\n{usage(t)}"
        values[k] = v
    if stdin is not None and not stdin.isatty():
        free = [f for f in t.fields if f.kind == "text" and f.name not in values]
        if free:
            values[free[0].name] = stdin.read()
    try:
        out = run(t, values)
    except ToolError as e:
        return 1, json.dumps({"tool": t.id, "ok": False, "error": str(e)}, ensure_ascii=False) if as_json else f"error: {e}"
    return 0, json.dumps({"tool": t.id, "ok": True, "result": out}, ensure_ascii=False) if as_json else out
