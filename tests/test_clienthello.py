"""`clienthello` parsing and canonicalization, checked on captured ClientHellos and on a Chrome shape built to spec."""

from __future__ import annotations

import json
import pathlib

import pytest

from parrot_check.clienthello import GREASE, features, parse

CAPTURED = pathlib.Path(__file__).parent / "data" / "library-hellos.json"


def _vec(data: bytes, width: int = 2) -> bytes:
    return len(data).to_bytes(width, "big") + data


def _u16(*values: int) -> bytes:
    return b"".join(value.to_bytes(2, "big") for value in values)


def _ext(kind: int, data: bytes = b"") -> bytes:
    return _u16(kind) + _vec(data)


def chrome_like(*, grease=(0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A), payload=144, order=None,
                records=None) -> bytes:
    """Build a ClientHello in Chrome's shape; `grease` is (cipher, first extension, group, version, last extension)."""
    cipher, first, group, version, last = grease
    body = {
        0x0000: _vec(b"\x00" + _vec(b"lab.example")),
        0x000A: _vec(_u16(group, 0x11EC, 0x001D, 0x0017)),
        0x0010: _vec(_vec(b"h2", 1) + _vec(b"http/1.1", 1)),
        0x002B: _vec(_u16(version, 0x0304, 0x0303), 1),
        0x0033: _vec(_u16(group) + _vec(b"\x00") + _u16(0x11EC) + _vec(bytes(1216))
                     + _u16(0x001D) + _vec(bytes(32))),
        0xFE0D: b"\x00" + _u16(0x0001, 0x0001) + b"\x7f" + _vec(bytes(32)) + _vec(bytes(payload)),
        0xFF01: b"\x00",
    }
    extensions = _ext(first) + b"".join(_ext(kind, body[kind]) for kind in (order or sorted(body)))
    extensions += _ext(last, b"\x00")
    hello = (b"\x03\x03" + bytes(32) + _vec(bytes(32), 1) + _vec(_u16(cipher, 0x1301, 0x1302, 0x1303))
             + _vec(b"\x00", 1) + _vec(extensions))
    message = b"\x01" + len(hello).to_bytes(3, "big") + hello
    cuts = records or [len(message)]
    wire, at = b"", 0
    for size in cuts:
        wire += b"\x16\x03\x01" + _vec(message[at:at + size])
        at += size
    assert at == len(message)
    return wire


def test_real_captures_parse_and_keep_wire_order():
    rows = json.loads(CAPTURED.read_text(encoding="utf-8"))
    assert len(rows) >= 8
    for row in rows:
        hello = parse(bytes.fromhex(row["payload_hex"]))
        found = features(hello)
        assert found["ext.order"].split(",") == [
            "GREASE" if kind in GREASE else f"{kind:04x}" for kind, _ in hello.extensions]
        assert sorted(found["ext.order"].split(",")) == found["ext.set"].split(",")
        # These are all library clients without GREASE; a GREASE token here means tokenizing swallowed a real value.
        assert "GREASE" not in found["ciphers"] and found["grease.count"].startswith("cipher=0 ext=0")
        assert found["hello.version"] == "0303" and len(hello.random) == 32


def test_go_capture_names_its_groups_and_versions():
    row = next(r for r in json.loads(CAPTURED.read_text(encoding="utf-8"))
               if r["stack"] == "go" and r["tls"] == "1.3")
    found = features(parse(bytes.fromhex(row["payload_hex"])))
    assert found["ext.0010"] == "h2,http/1.1"
    assert found["ext.0000"] == "0:lab.example"
    assert found["ext.002b"].split(",")[0] == "0304"
    assert all(share.split(":")[1].isdigit() for share in found["ext.0033"].split(","))


def test_chrome_shape_is_canonical_across_random_parts():
    one = features(parse(chrome_like()))
    other = features(parse(chrome_like(grease=(0xFAFA, 0x8A8A, 0x6A6A, 0x5A5A, 0x9A9A))))
    assert one == other
    assert one["ciphers"] == "GREASE,1301,1302,1303"
    assert one["ext.000a"] == "GREASE,11ec,001d,0017"
    assert one["ext.0033"] == "GREASE:1,11ec:1216,001d:32"
    assert one["ext.002b"] == "GREASE,0304,0303"
    assert one["ext.fe0d"] == "outer kdf=0001 aead=0001 enc=32" and one["ext.fe0d.payload"] == "144"
    assert one["ext.GREASE.0"] == "empty" and one["ext.GREASE.1"] == "00"
    assert one["ext.order"].split(",")[0] == one["ext.order"].split(",")[-1] == "GREASE"
    assert one["grease.count"] == "cipher=1 ext=2 group=1 keyshare=1 version=1"
    assert one["grease.eq.group~keyshare"] == "1" and one["grease.eq.ext0~ext1"] == "0"
    assert one["grease.eq.cipher~group"] == "0"


def test_grease_collisions_and_payload_length_stay_visible():
    collided = features(parse(chrome_like(grease=(0x0A0A, 0x0A0A, 0x2A2A, 0x3A3A, 0x4A4A), payload=208)))
    assert collided["grease.eq.cipher~ext0"] == "1"
    assert collided["ext.fe0d.payload"] == "208"
    assert collided["record.lengths"] != features(parse(chrome_like()))["record.lengths"]


def test_extension_order_is_kept_not_sorted():
    order = [0xFF01, 0x0033, 0x0000, 0xFE0D, 0x002B, 0x0010, 0x000A]
    found = features(parse(chrome_like(order=order)))
    assert found["ext.order"] == "GREASE,ff01,0033,0000,fe0d,002b,0010,000a,GREASE"
    assert found["ext.set"] == features(parse(chrome_like()))["ext.set"]


def test_hello_split_across_records_is_one_hello():
    whole = chrome_like()
    size = len(whole) - 5
    split = chrome_like(records=[700, size - 700])
    one, two = features(parse(whole)), features(parse(split))
    assert two["record.lengths"] == f"700,{size - 700}"
    assert {k: v for k, v in one.items() if k != "record.lengths"} == \
           {k: v for k, v in two.items() if k != "record.lengths"}


@pytest.mark.parametrize("damage", [
    lambda raw: raw[:-1],                                    # record incomplete
    lambda raw: raw + b"\x17\x03\x03\x00\x01\x00",           # application data record appended
    lambda raw: raw[:5] + b"\x02" + raw[6:],                 # first handshake message is not a ClientHello
    lambda raw: raw[:6] + b"\x00\x00\x10" + raw[9:],         # handshake length field does not match
    lambda raw: b"\x16\x03\x01\x00\x00",                     # empty record
])
def test_incomplete_or_foreign_bytes_are_rejected(damage):
    with pytest.raises(ValueError):
        parse(damage(chrome_like()))


def test_duplicate_extension_is_rejected():
    raw = chrome_like(order=[0x0000, 0x0010, 0x0010])
    with pytest.raises(ValueError):
        parse(raw)


def test_malformed_extension_body_is_rejected_at_feature_time():
    raw = bytearray(chrome_like(order=[0x0010]))
    at = raw.index(_vec(b"h2", 1) + _vec(b"http/1.1", 1)) - 2
    raw[at:at + 2] = b"\x00\x05"                              # inner ALPN length too short
    with pytest.raises(ValueError):
        features(parse(bytes(raw)))
