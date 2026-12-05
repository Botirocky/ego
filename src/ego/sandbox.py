import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .tool import PLUGINS


def command(args: list[str], work: Path, plugins: Path = PLUGINS, bwrap: str = "bwrap") -> list[str]:
    home = Path.home()
    base = Path(sys.base_prefix).resolve()
    keep = {Path(sys.prefix).resolve(), base.parent, Path(__file__).resolve().parent.parent}
    cmd = [bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", str(home)]
    for p in sorted(keep):
        if p.is_relative_to(home) or p.is_relative_to("/tmp"):
            cmd += ["--ro-bind", str(p), str(p)]
    cmd += ["--bind", str(work), str(work)]
    env = {"EGO_OUTPUT": work / "output", "XDG_CONFIG_HOME": work / "config", "EGO_PLUGINS": work / "plugins", "HOME": home}
    if plugins.is_dir():
        cmd += ["--ro-bind", str(plugins), str(work / "plugins")]
    for k, v in env.items():
        cmd += ["--setenv", k, str(v)]
    cmd += ["--unsetenv", "APPDATA", "--unshare-all", "--die-with-parent", "--new-session",
            sys.executable, "-m", "ego", *args]
    return cmd


def run(args: list[str]) -> int:
    if not sys.platform.startswith("linux"):
        print("ego --sandbox needs Linux (bubblewrap). On Windows, run ego inside Windows Sandbox.", file=sys.stderr)
        return 2
    bwrap = shutil.which("bwrap")
    if not bwrap:
        print("ego --sandbox needs bubblewrap: ego install bwrap", file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix="ego-sandbox-"))
    try:
        for d in ("output", "config", "plugins"):
            (work / d).mkdir()
        return subprocess.call(command(args, work, bwrap=bwrap))
    finally:
        shutil.rmtree(work, ignore_errors=True)

