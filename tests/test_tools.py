import json
import re

import pytest

from ego import art
from ego.state import State
from ego.tool import ToolError, load, run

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
    assert "HIDDEN" in go("unicode", data="a​b")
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

    assert {"password", "totp", "hmac", "jwt"} <= SENSITIVE
