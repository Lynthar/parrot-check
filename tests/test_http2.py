"""`http2` on two client shapes hand-built from the RFC 9113 frame format: features, record split, rejection."""

from __future__ import annotations

import pytest

from parrot_check.http2 import PREFACE, features, first_request, frames, record_split


def _frame(kind: int, flags: int, stream: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


def _settings(*pairs: tuple[int, int]) -> bytes:
    return _frame(4, 0, 0, b"".join(key.to_bytes(2, "big") + value.to_bytes(4, "big") for key, value in pairs))


# Header block from RFC 7541 C.3.1: GET http://www.example.com/, pseudo-headers method, scheme, path, authority.
BLOCK = bytes.fromhex("828684410f7777772e6578616d706c652e636f6d")
BROWSER = (PREFACE + _settings((1, 65536), (2, 0), (4, 6291456), (6, 262144))
           + _frame(8, 0, 0, (15663105).to_bytes(4, "big"))
           + _frame(1, 0x25, 1, (0x80000000).to_bytes(4, "big") + b"\xff" + BLOCK))
LIBRARY = (PREFACE + _settings((2, 0), (4, 4194304), (6, 10485760))
           + _frame(8, 0, 0, (1073741824).to_bytes(4, "big")) + _frame(1, 0x4, 1, BLOCK))


def test_connection_level_frames_become_features():
    found = features(BROWSER)
    assert found["h2.lead.frames"] == "SETTINGS,WINDOW_UPDATE"
    assert found["h2.lead.settings"] == "1:65536,2:0,4:6291456,6:262144"
    assert found["h2.lead.window_update"] == "0:15663105" and found["h2.lead.priority"] == "none"
    assert found["h2.request.flags"] == "END_STREAM|END_HEADERS|PRIORITY"
    assert found["h2.request.priority"] == "exclusive=1 dep=0 weight=256" and found["h2.request.stream"] == "1"
    assert found["h2.request.pseudo"] == ":method,:scheme,:path,:authority"
    assert found["h2.request.coding"].split(",")[3] == ":authority=incremental/index/raw"


def test_two_stacks_differ_exactly_where_they_should():
    browser, library = features(BROWSER), features(LIBRARY)
    differing = {name for name in browser if browser[name] != library[name]}
    assert differing == {"h2.lead.settings", "h2.lead.window_update", "h2.request.flags", "h2.request.priority"}


def test_priority_frames_padding_and_continuation():
    padded = _frame(1, 0x8, 3, bytes([4]) + BLOCK[:6] + bytes(4)) + _frame(9, 0x4, 3, BLOCK[6:])
    data = PREFACE + _settings() + _frame(2, 0, 3, (0).to_bytes(4, "big") + b"\xc8") + padded
    found = features(data)
    assert found["h2.lead.frames"] == "SETTINGS,PRIORITY" and found["h2.lead.settings"] == "empty"
    assert found["h2.lead.priority"] == "3:exclusive=0 dep=0 weight=201"
    assert found["h2.request.flags"] == "PADDED" and found["h2.request.names"].startswith(":method,")


def test_settings_ack_is_not_reported_as_the_clients_settings():
    data = PREFACE + _settings((3, 100)) + _frame(4, 0x1, 0, b"") + _frame(1, 0x5, 1, BLOCK)
    found = features(data)
    assert found["h2.lead.frames"] == "SETTINGS,SETTINGS" and found["h2.lead.settings"] == "3:100"


def test_record_split_names_frames_per_record_and_marks_straddlers():
    lead = len(BROWSER) - len(_frame(1, 0x25, 1, (0x80000000).to_bytes(4, "big") + b"\xff" + BLOCK))
    assert record_split(BROWSER, [len(BROWSER)]) == "PREFACE+SETTINGS+WINDOW_UPDATE+HEADERS"
    assert record_split(BROWSER, [lead, len(BROWSER) - lead, 50]) == "PREFACE+SETTINGS+WINDOW_UPDATE | HEADERS"
    assert record_split(BROWSER, [24, 10, len(BROWSER) - 34]) == \
        "PREFACE | SETTINGS~ | SETTINGS~+WINDOW_UPDATE+HEADERS"
    with pytest.raises(ValueError):
        record_split(BROWSER, [lead])


@pytest.mark.parametrize("data", [
    b"GET / HTTP/1.1\r\n\r\n",                                   # not HTTP/2
    PREFACE + _settings(),                                       # no request yet
    PREFACE + _frame(1, 0x0, 1, BLOCK),                          # header block never ends
    PREFACE + _frame(1, 0x0, 1, BLOCK[:6]) + _frame(0, 0, 1, b"x"),   # DATA inside the header block
    PREFACE + _frame(1, 0x24, 1, b"\x00\x00"),                   # truncated priority field
    PREFACE + _frame(1, 0x4, 1, b"\xff"),                        # the header block itself does not decode
])
def test_incomplete_or_malformed_openings_are_rejected(data):
    with pytest.raises(ValueError):
        features(data)


def test_trailing_partial_frame_is_ignored_but_located_request_is_kept():
    found = frames(BROWSER + b"\x00\x00\x10\x00")
    assert [frame.name for frame in found] == ["SETTINGS", "WINDOW_UPDATE", "HEADERS"]
    assert first_request(found)[1].stream == 1
