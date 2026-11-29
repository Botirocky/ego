import json
import os
import re
import time
from pathlib import Path

OUTPUT = Path(os.environ.get("EGO_OUTPUT", Path.home() / "ego" / "output"))
CONFIG = Path(os.environ.get("APPDATA") or os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
STATE = CONFIG / "ego" / "state.json"
LEVELS = [(0, "intern"), (100, "observer"), (300, "analyst"), (700, "dissector"), (1500, "darkroom"), (3000, "mirror")]


class State:
    def __init__(self, path: Path = STATE):
        self.path = path
        try:
            self.data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            self.data = {}
        for k, v in (("xp", 0), ("runs", 0), ("theme", "ego-darkroom"), ("intro", True), ("recent", []), ("discovered", []),
                     ("favorites", []), ("inputs", {})):
            self.data.setdefault(k, v)

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=1))
        tmp.replace(self.path)

    def ran(self, tool_id: str) -> int:
        new = tool_id not in self.data["discovered"]
        gained = 25 if new else 10
        if new:
            self.data["discovered"].append(tool_id)
        self.data["xp"] += gained
        self.data["runs"] += 1
        self.data["recent"] = ([tool_id] + [x for x in self.data["recent"] if x != tool_id])[:6]
        self.save()
        return gained

    def remember(self, tool_id: str, values: dict[str, str]):
        self.data["inputs"][tool_id] = {k: v for k, v in values.items() if len(v) <= 20_000}
        self.save()

    def toggle_favorite(self, tool_id: str) -> bool:
        favs = self.data["favorites"]
        if tool_id in favs:
            favs.remove(tool_id)
        else:
            favs.append(tool_id)
        self.save()
        return tool_id in favs

    def level(self) -> tuple[str, float, int]:
        xp = self.data["xp"]
        i = max(j for j, (k, _) in enumerate(LEVELS) if xp >= k)
        if i + 1 < len(LEVELS):
            low, high = LEVELS[i][0], LEVELS[i + 1][0]
            return LEVELS[i][1], (xp - low) / (high - low), high - xp
        return LEVELS[i][1], 1.0, 0


def save_output(tool_id: str, text: str) -> Path:
    folder = OUTPUT / re.sub(r"[^\w-]", "_", tool_id)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path, n = folder / f"{stamp}.txt", 1
    while path.exists():
        path, n = folder / f"{stamp}-{n}.txt", n + 1
    path.write_text(text + "\n")
    return path


def output_count() -> int:
    return sum(1 for _ in OUTPUT.rglob("*.txt")) if OUTPUT.exists() else 0


def history(limit: int = 200) -> list[Path]:
    if not OUTPUT.exists():
        return []
    return sorted(OUTPUT.rglob("*.txt"), key=lambda p: p.stat().st_mtime, reverse=True)[:limit]


def export(path: Path, tool_id: str, name: str, out: str, values: dict[str, str] | None) -> Path:
    path = Path(path).expanduser()
    if path.exists():
        raise FileExistsError(f"{path} already exists")
    suffix = path.suffix.lower()
    if suffix == ".json":
        body = json.dumps({"tool": tool_id, "name": name, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                           "input": values, "result": out}, ensure_ascii=False, indent=2)
    elif suffix == ".md":
        rows = "".join(f"- **{k}**: `{v[:200]}`\n" for k, v in (values or {}).items() if v and "\n" not in v)
        body = f"# {name}\n\n{time.strftime('%Y-%m-%d %H:%M')}\n\n{rows}\n```\n{out}\n```"
    else:
        body = out
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body + "\n", encoding="utf-8")
    return path
