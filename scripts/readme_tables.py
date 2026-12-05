import os
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
os.environ["EGO_PLUGINS"] = str(root / "no-plugins")
sys.path.insert(0, str(root / "src"))
from ego.tool import CATEGORIES, load  # noqa: E402

tools = load()
readme = root / "README.md"
s = readme.read_text()
for cat, _ in CATEGORIES:
    rows = [t for t in tools.values() if t.category == cat]
    body = "| # | codename | tool | what it does |\n|---|---|---|---|\n" + "".join(
        f"| {t.number:02d} | `{t.codename}` | {t.name} | {t.summary} |\n" for t in rows)
    pat = re.compile(rf"(### {re.escape(cat)}\n\n)\| # \| codename.*?\n(?=\n)", re.S)
    s, n = pat.subn(lambda m: m.group(1) + body, s, count=1)
    if n != 1:
        sys.exit(f"section not found: {cat}")
s = re.sub(r"\d+ tools in one searchable place", f"{len(tools)} tools in one searchable place", s)
readme.write_text(s)
print(len(tools), "tools")
