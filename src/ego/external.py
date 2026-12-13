import os
import platform
import shutil
import subprocess
from dataclasses import dataclass

from .tool import ToolError


@dataclass(frozen=True)
class Program:
    name: str
    what: str
    binaries: tuple[str, ...]
    pacman: str = ""
    apt: str = ""
    dnf: str = ""
    brew: str = ""
    winget: str = ""


PROGRAMS = {p.name: p for p in [
    Program("bwrap", "sandbox for ego --sandbox", ("bwrap",), "bubblewrap", "bubblewrap", "bubblewrap"),
    Program("nmap", "port and service scanner", ("nmap",), "nmap", "nmap", "nmap", "nmap", "Insecure.Nmap"),
    Program("testssl", "TLS configuration audit", ("testssl", "testssl.sh"), "testssl.sh", "testssl.sh", "testssl", "testssl"),
    Program("sslscan", "TLS cipher and protocol scanner", ("sslscan",), "sslscan", "sslscan", "sslscan", "sslscan"),
    Program("ssh-keyscan", "fetches SSH host keys", ("ssh-keyscan",), "openssh", "openssh-client", "openssh-clients", "openssh", "Microsoft.OpenSSH.Beta"),
    Program("ssh-audit", "SSH server configuration audit", ("ssh-audit",), "ssh-audit", "ssh-audit", "ssh-audit", "ssh-audit"),
    Program("nuclei", "template-based vulnerability scanner", ("nuclei",), "nuclei", "", "", "nuclei", "ProjectDiscovery.Nuclei"),
    Program("nikto", "web server misconfiguration scanner", ("nikto", "nikto.pl"), "nikto", "nikto", "nikto", "nikto"),
    Program("rustscan", "fast port scanner", ("rustscan",), "rustscan", "", "", "rustscan"),
    Program("ffuf", "web content discovery", ("ffuf",), "ffuf", "ffuf", "", "ffuf"),
    Program("whatweb", "web technology fingerprinting", ("whatweb",), "whatweb", "whatweb", "", "whatweb"),
    Program("wafw00f", "web application firewall detection", ("wafw00f",), "wafw00f", "wafw00f", "", ""),
    Program("trivy", "vulnerable dependencies, secrets and misconfiguration", ("trivy",), "trivy", "", "", "trivy", "AquaSecurity.Trivy"),
    Program("gitleaks", "secrets in git history", ("gitleaks",), "gitleaks", "gitleaks", "", "gitleaks", "Gitleaks.Gitleaks"),
    Program("lynis", "system hardening audit", ("lynis",), "lynis", "lynis", "lynis", "lynis"),
    Program("yara", "pattern matching for malware rules", ("yara",), "yara", "yara", "yara", "yara", "VirusTotal.YARA"),
    Program("checksec", "binary hardening flags", ("checksec",), "checksec", "checksec", "checksec", "checksec"),
    Program("exiftool", "metadata of almost any file", ("exiftool",), "perl-image-exiftool", "libimage-exiftool-perl", "perl-Image-ExifTool",
            "exiftool", "OliverBetz.ExifTool"),
    Program("ffprobe", "audio and video details", ("ffprobe",), "ffmpeg", "ffmpeg", "ffmpeg-free", "ffmpeg", "Gyan.FFmpeg"),
    Program("tesseract", "text recognition (OCR)", ("tesseract",), "tesseract tesseract-data-eng", "tesseract-ocr", "tesseract", "tesseract",
            "UB-Mannheim.TesseractOCR"),
    Program("binwalk", "firmware and embedded file signatures", ("binwalk",), "binwalk", "binwalk", "binwalk", "binwalk"),
    Program("openssl", "certificates and keys", ("openssl",), "openssl", "openssl", "openssl", "openssl", "ShiningLight.OpenSSL.Light"),
    Program("gpg", "signature checks", ("gpg",), "gnupg", "gnupg", "gnupg2", "gnupg", "GnuPG.GnuPG"),
    Program("7z", "7z, RAR and other archives", ("7z", "7zz", "7za"), "7zip", "7zip", "7zip", "sevenzip", "7zip.7zip"),
    Program("smbclient", "Windows and Samba share listing", ("smbclient",), "smbclient", "smbclient", "samba-client", "samba"),
    Program("snmpwalk", "SNMP queries", ("snmpwalk",), "net-snmp", "snmp", "net-snmp-utils", "net-snmp"),
    Program("aapt", "Android package manifest reader", ("aapt", "aapt2"), "android-sdk-build-tools", "aapt", "", ""),
    Program("apkid", "Android packer and obfuscator detection", ("apkid",), "apkid", "", "", ""),
    Program("apkleaks", "secrets and URLs inside Android apps", ("apkleaks",), "apkleaks", "", "", ""),
    Program("clamscan", "virus scanner (ClamAV)", ("clamscan",), "clamav", "clamav", "clamav", "clamav"),
    Program("ffmpeg", "audio and video processing", ("ffmpeg",), "ffmpeg", "ffmpeg", "ffmpeg-free", "ffmpeg", "Gyan.FFmpeg"),
    Program("wpscan", "WordPress scanner", ("wpscan",), "wpscan", "", "", "wpscan"),
    Program("docker", "containers", ("docker", "podman"), "docker", "docker.io", "moby-engine", "docker", "Docker.DockerDesktop"),
    Program("arch-audit", "known vulnerabilities in installed Arch packages", ("arch-audit",), "arch-audit"),
    Program("debsecan", "known vulnerabilities in installed Debian packages", ("debsecan",), "", "debsecan"),
    Program("getcap", "lists Linux file capabilities", ("getcap",), "libcap", "libcap2-bin", "libcap", "", ""),
    Program("tshark", "packet capture analysis", ("tshark",), "wireshark-cli", "tshark", "wireshark-cli", "wireshark", "WiresharkFoundation.Wireshark"),
]}


def find(name: str) -> str | None:
    p = PROGRAMS[name]
    for b in p.binaries:
        hit = shutil.which(b)
        if hit:
            return hit
    if platform.system() == "Windows":
        for base in (os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
            for sub in (p.name, "Nmap", "7-Zip", "Wireshark", "Tesseract-OCR", "GnuPG\\bin", "OpenSSL-Win64\\bin"):
                for b in p.binaries:
                    cand = os.path.join(base, sub, b + ".exe")
                    if os.path.isfile(cand):
                        return cand
    return None


def need(name: str) -> str:
    hit = find(name)
    if not hit:
        hint = install_command([name])
        how = " ".join(hint) if hint else "your package manager"
        raise ToolError(f"{name} is not installed ({PROGRAMS[name].what}). Install it with the armory tool, `ego install {name}` or: {how}")
    return hit


def call(name: str, args: list[str], timeout: int = 120, ok_codes: tuple[int, ...] = (0,), env: dict | None = None,
         input_text: str | None = None) -> str:
    exe = need(name)
    try:
        r = subprocess.run([exe, *args], capture_output=True, text=True, errors="replace", timeout=timeout,
                           input=input_text, stdin=None if input_text is not None else subprocess.DEVNULL,
                           env={**os.environ, **(env or {})}, check=False)
    except subprocess.TimeoutExpired:
        raise ToolError(f"{name} did not finish within {timeout} s") from None
    except OSError as e:
        raise ToolError(f"Could not start {name}: {e}") from None
    if r.returncode not in ok_codes:
        msg = (r.stderr or r.stdout).strip().splitlines()
        raise ToolError(f"{name} failed (exit {r.returncode}): " + (" ".join(msg[-3:]) if msg else "no output"))
    return r.stdout


def manager() -> str | None:
    if platform.system() == "Windows":
        return "winget" if shutil.which("winget") else None
    for m in ("pacman", "apt-get", "dnf", "brew"):
        if shutil.which(m):
            return m
    return None


def packages(names: list[str], mgr: str) -> list[str]:
    field = {"pacman": "pacman", "apt-get": "apt", "dnf": "dnf", "brew": "brew", "winget": "winget"}[mgr]
    out = []
    for n in names:
        out += [x for x in getattr(PROGRAMS[n], field).split() if x not in out]
    return out


def install_command(names: list[str], elevate: str = "sudo") -> list[str] | None:
    mgr = manager()
    if not mgr:
        return None
    pkgs = packages(names, mgr)
    if not pkgs:
        return None
    if mgr == "winget":
        return ["winget", "install", "-e", "--accept-source-agreements", "--accept-package-agreements", "--id", pkgs[0]]
    if mgr == "brew":
        return ["brew", "install", *pkgs]
    base = {"pacman": ["pacman", "-S", "--needed", "--noconfirm"], "apt-get": ["apt-get", "install", "-y"], "dnf": ["dnf", "install", "-y"]}[mgr]
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    return base + pkgs if root else [elevate, *base, *pkgs]


def install(names: list[str], interactive: bool) -> tuple[bool, str]:
    mgr = manager()
    if not mgr:
        return False, "No supported package manager found (pacman, apt, dnf, brew, winget)"
    missing = [n for n in names if not packages([n], mgr)]
    wanted = [n for n in names if n not in missing]
    notes = [f"{n}: no {mgr} package, install it by hand" for n in missing]
    if not wanted:
        return False, "\n".join(notes)
    elevate = "sudo" if interactive or not shutil.which("pkexec") else "pkexec"
    built = [install_command([n], elevate) for n in wanted] if mgr == "winget" else [install_command(wanted, elevate)]
    cmds = [c for c in built if c]
    logs, ok = [], True
    for cmd in cmds:
        try:
            if interactive:
                r = subprocess.run(cmd, check=False)
                logs.append(f"$ {' '.join(cmd)}  → exit {r.returncode}")
            else:
                r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=1800, check=False)
                tail = (r.stdout + r.stderr).strip().splitlines()[-6:]
                logs.append(f"$ {' '.join(cmd)}  → exit {r.returncode}\n" + "\n".join(tail))
            ok = ok and r.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as e:
            ok = False
            logs.append(f"$ {' '.join(cmd)}  → {e}")
    return ok, "\n\n".join(logs + notes)


def status() -> list[tuple[str, str, str]]:
    return [(n, find(n) or "missing", p.what) for n, p in PROGRAMS.items()]
