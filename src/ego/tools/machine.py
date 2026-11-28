import os
import platform
import re
import socket
import time
from pathlib import Path

from ..tool import ToolError, directory, folder, size, table, tool

SECRETS = [
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"), "private key"),
    (re.compile(r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,}"), "GitHub token"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS key"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), "Anthropic API key"),
    (re.compile(r"sk-(?:proj-)?[A-Za-z0-9]{32,}"), "OpenAI API key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{35}"), "Google API key"),
    (re.compile(r"tskey-[a-z]+-[A-Za-z0-9-]{20,}"), "Tailscale key"),
    (re.compile(r"[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27,}"), "Discord bot token"),
    (re.compile(r"(?i)(?:password|passwd|secret|api_?key|token)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]"), "hardcoded password/secret"),
]
SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", "build", "dist", ".cache"}


@tool("listening", "ears", "My listening ports", "machine", "What listens on your machine, which program, and whether the network can reach it")
def listening():
    import psutil

    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        raise ToolError("The system refused to list connections, run ego as administrator") from None
    names: dict[int, str] = {}
    rows = set()
    for c in conns:
        if not c.laddr or (c.type == socket.SOCK_STREAM and c.status != psutil.CONN_LISTEN) or (c.type == socket.SOCK_DGRAM and c.raddr):
            continue
        if c.pid and c.pid not in names:
            try:
                names[c.pid] = psutil.Process(c.pid).name()
            except psutil.Error:
                names[c.pid] = str(c.pid)
        host = c.laddr.ip
        local = host == "::1" or host.startswith("127.") or host.startswith("::ffff:127.")
        prog = names.get(c.pid, "(admin needed for name)") if c.pid else "(admin needed for name)"
        rows.add(("tcp" if c.type == socket.SOCK_STREAM else "udp", c.laddr.port, host, prog, "local only" if local else "NETWORK"))
    rows = sorted(rows, key=lambda x: (x[4] != "NETWORK", x[1], x[0]))
    exposed = sum(1 for x in rows if x[4] == "NETWORK")
    return f"{len(rows)} listening ports, {exposed} reachable from the network\n\n" + table(rows, ("proto", "port", "address", "program", "reach"))


@tool("system", "self", "System overview", "machine", "Host, OS, uptime, load, memory, disks")
def system():
    import psutil

    rows = [("host", socket.gethostname()), ("system", f"{platform.system()} {platform.release()}")]
    try:
        rows.append(("distribution", platform.freedesktop_os_release().get("PRETTY_NAME", "")))
    except (OSError, AttributeError):
        if platform.system() == "Windows":
            rows.append(("edition", platform.win32_edition() or platform.version()))
    rows.append(("cpu", f"{psutil.cpu_count()} threads, {platform.machine()}, {psutil.cpu_percent(interval=0.3):.0f}% busy"))
    up = time.time() - psutil.boot_time()
    rows.append(("uptime", f"{int(up // 86400)} d {int(up % 86400 // 3600)} h {int(up % 3600 // 60)} min"))
    try:
        rows.append(("load", " ".join(f"{x:.2f}" for x in psutil.getloadavg())))
    except (AttributeError, OSError):
        pass
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    rows.append(("memory", f"{size(vm.total - vm.available)} / {size(vm.total)} ({vm.percent:.0f}%)"))
    if sw.total:
        rows.append(("swap", f"{size(sw.used)} / {size(sw.total)}"))
    seen = set()
    for part in psutil.disk_partitions(all=False):
        if part.device in seen or part.fstype in ("squashfs", "tmpfs", "overlay") or "loop" in part.device:
            continue
        seen.add(part.device)
        try:
            u = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        rows.append((f"disk {part.mountpoint}", f"{size(u.used)} / {size(u.total)} ({u.percent:.0f}%)"))
        if len(seen) >= 6:
            break
    rows.append(("python", platform.python_version()))
    return table(rows)


@tool("secret-audit", "hideout", "Leaked secrets", "machine", "Keys, tokens and hardcoded passwords in your own code",
      folder("folder", "Folder", "~"))
def secret_audit(folder):
    root = directory(folder)
    hits, count, t0 = [], 0, time.time()
    header = ("file", "line", "kind", "match")
    for base, dirs, names in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP]
        for name in names:
            p = Path(base) / name
            try:
                if p.is_symlink() or p.stat().st_size > 2_000_000:
                    continue
                content = p.read_text(errors="ignore")
            except OSError:
                continue
            count += 1
            if p.name in (".env", ".env.local") or p.name.endswith(".pem"):
                hits.append((str(p.relative_to(root)), "–", "secret file", "check that it is gitignored"))
            for i, ln in enumerate(content.splitlines(), 1):
                for pattern, kind in SECRETS:
                    m = pattern.search(ln)
                    if m:
                        v = m.group()
                        hits.append((str(p.relative_to(root)), i, kind, v[:6] + "…" + v[-3:] if len(v) > 12 else "…"))
                        break
            if time.time() - t0 > 60:
                return f"Time limit: stopped after {count} files, pick a narrower folder\n\n" + table(hits, header)
    if not hits:
        return f"{count} files checked, no suspicious secrets"
    return f"{count} files, {len(hits)} hits (values masked)\n\n" + table(hits[:300], header)
