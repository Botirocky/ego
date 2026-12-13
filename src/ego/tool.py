import importlib
import json
import os
import subprocess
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
    plugin: str = ""


CATEGORIES = [
    ("data", "data"),
    ("text", "text"),
    ("file", "file"),
    ("domain", "domain"),
    ("network", "network"),
    ("wifi", "wifi"),
    ("encoding", "encoding"),
    ("generate", "generate"),
    ("machine", "machine"),
    ("flipper", "flipper"),
    ("security", "security"),
]
TOOLS: dict[str, Tool] = {}
PLUGINS = Path(os.environ.get("EGO_PLUGINS", Path.home() / "ego" / "plugins"))
PLUGIN_ERRORS: list[str] = []
SENSITIVE_PLUGINS: set[str] = set()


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
        for m in ("data", "text", "files", "media", "domain", "network", "wifi", "encoding", "generate", "machine", "flipper", "security"):
            importlib.import_module(f"ego.tools.{m}")
        load_plugins()
    return TOOLS


def _plugin(folder: Path, spec: dict) -> Tool:
    cmd = spec["run"]
    cmd = [cmd] if isinstance(cmd, str) else list(cmd)
    if (folder / cmd[0]).exists():
        cmd[0] = str(folder / cmd[0])
    fields = tuple(Field(f["name"], f.get("label", f["name"]), f.get("kind", "line"),
                         f.get("default", (f.get("choices") or [""])[0]), tuple(f.get("choices", ())))
                   for f in spec.get("fields", []))
    bad = [f.kind for f in fields if f.kind not in ("line", "text", "path", "folder", "choice")]
    if bad:
        raise ValueError(f"unknown field kind {bad[0]}")
    timeout = int(spec.get("timeout", 120))

    def fn(**values):
        env = os.environ | {f"EGO_{k.upper().replace('-', '_')}": v for k, v in values.items()}
        try:
            r = subprocess.run(cmd, input=json.dumps(values, ensure_ascii=False), capture_output=True, text=True,
                               encoding="utf-8", errors="replace", cwd=folder, env=env, timeout=timeout)
        except FileNotFoundError:
            raise ToolError(f"Plugin {folder.name}: cannot start {cmd[0]}") from None
        except subprocess.TimeoutExpired:
            raise ToolError(f"Plugin {folder.name}: no answer in {timeout} s") from None
        if r.returncode:
            raise ToolError((r.stderr.strip() or r.stdout.strip() or f"exit code {r.returncode}").splitlines()[-1])
        return r.stdout.rstrip("\n")

    return Tool(spec["id"], spec["codename"], spec["name"], spec["category"], spec.get("summary", ""), fn, fields,
                bool(spec.get("network")), len(TOOLS) + 1, folder.name)


def load_plugins(root: Path | None = None):
    root = root or PLUGINS
    if not root.is_dir():
        return
    codenames = {t.codename for t in TOOLS.values()}
    for manifest in sorted(root.glob("*/ego-plugin.json")):
        try:
            spec = json.loads(manifest.read_text(encoding="utf-8"))
            if spec["category"] not in dict(CATEGORIES):
                raise ValueError(f"unknown category {spec['category']}")
            if spec["id"] in TOOLS or spec["codename"] in codenames:
                raise ValueError(f"id or codename already taken: {spec['id']} / {spec['codename']}")
            t = _plugin(manifest.parent, spec)
        except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
            PLUGIN_ERRORS.append(f"{manifest.parent.name}: {e}")
            continue
        TOOLS[t.id] = t
        codenames.add(t.codename)
        if spec.get("sensitive"):
            SENSITIVE_PLUGINS.add(t.id)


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
