"""`minecraft`: encoding and canonicalization against spec examples; the runner's three criteria on a fake server."""

from __future__ import annotations

import socket
import struct
import threading
import time

import pytest

from parrot_check.minecraft import (McProbe, describe, handshake, login_start, packet, probes, read_varint, run_probe,
                                      string, varint)

STATUS = '{"description":"A Minecraft Server","players":{"max":20,"online":0},"version":{"name":"26.3","protocol":777}}'


# VarInt examples from the protocol documentation.
@pytest.mark.parametrize("value,encoded", [
    (0, "00"), (1, "01"), (127, "7f"), (128, "8001"), (255, "ff01"), (25565, "ddc701"),
    (2097151, "ffff7f"), (2147483647, "ffffffff07"), (-1, "ffffffff0f"), (-2147483648, "8080808008"),
])
def test_varint_matches_the_documented_examples(value, encoded):
    assert varint(value).hex() == encoded
    assert read_varint(bytes.fromhex(encoded), 0) == (value & 0xFFFFFFFF, len(encoded) // 2)


def test_varint_reader_rejects_truncated_and_overlong_input():
    for bad in ("", "80", "ffffffffff01"):
        with pytest.raises(ValueError):
            read_varint(bytes.fromhex(bad), 0)


def test_handshake_and_login_start_layout():
    raw = handshake(2)
    size, at = read_varint(raw, 0)
    assert size == len(raw) - at and raw[at] == 0
    assert raw[at + 1:at + 3] == varint(777) and raw[at + 3:at + 15] == string("lab.example")
    assert raw[-3:] == struct.pack(">H", 25565) + b"\x02"
    start = login_start()
    assert start[2:11] == string("TestUser") and len(start) == 1 + 1 + 9 + 16


def test_describe_keeps_json_verbatim_and_hides_random_bytes():
    assert describe(packet(0, string(STATUS)) + packet(1, struct.pack(">q", 12345))) == \
        f"0x00 {STATUS} || 0x01 pong 0000000000003039"
    request = string("") + varint(162) + bytes.fromhex("30819f30") + bytes(158) + varint(4) + b"\x01\x02\x03\x04" \
        + b"\x01"
    other = string("") + varint(162) + bytes.fromhex("30819f30") + b"\x07" * 158 + varint(4) + b"\x09\x09\x09\x09" \
        + b"\x01"
    assert describe(packet(1, request)) == describe(packet(1, other)) == \
        "0x01 encryption-request server_id='' key=162B:30819f30 token=4B authenticate=1"
    assert describe(packet(1, request[:-1] + b"\x00")).endswith("authenticate=0")
    assert describe(b"") == ""


def test_describe_legacy_kick_partial_frames_and_unknown_packets():
    text = "\xa71\x00127\x0026.3\x00A Minecraft Server\x000\x0020"
    legacy = b"\xff" + len(text).to_bytes(2, "big") + text.encode("utf-16-be")
    assert describe(legacy) == "legacy-kick \xa71|127|26.3|A Minecraft Server|0|20"
    assert describe(packet(0, string("{}")) + b"\x10\x00\x01") == "0x00 {} || raw 3B 100001"
    assert describe(packet(5, b"\x01\x02\x03")).startswith("0x05 3B sha256:")
    assert describe(b"\xff\xff\xff\xff\xff\xff").startswith("raw 6B ")


def test_catalogue_names_are_unique_and_cover_every_category():
    catalogue = probes()
    assert len({probe.name for probe in catalogue}) == len(catalogue) == 25
    assert {probe.category for probe in catalogue} == {"status", "login", "silence", "malformed", "legacy"}
    assert next(probe for probe in catalogue if probe.name == "half-open").stages == ()


class _Fake:
    """Scripted fake server: after receiving segment n it sends replies[n], then ends as `ending` says."""

    def __init__(self, replies=(), ending="fin", delay=0.0):
        self.replies, self.ending, self.delay = replies, ending, delay
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.seen = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        conn, _ = self.listener.accept()
        with conn:
            conn.settimeout(3)
            try:
                for reply in self.replies:
                    self.seen.append(conn.recv(4096))
                    conn.sendall(reply)
                time.sleep(self.delay)
                if self.ending == "rst":
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                elif self.ending == "open":
                    time.sleep(3)
            except OSError:
                pass
        self.listener.close()


def test_runner_reports_reply_close_kind_and_whole_seconds():
    reply = packet(0, string(STATUS))
    fake = _Fake(replies=(b"", reply), ending="fin", delay=1.2)
    seen = run_probe("127.0.0.1", fake.port, McProbe("status", "status", (handshake(1), packet(0))), observe=5, gap=0.2)
    assert seen.signature == ("fin", 1, f"0x00 {STATUS}") and seen.response_bytes == len(reply)
    # Segments 0.2 s apart, server closes 1.2 s after both: from connecting and from the last send, both round to 1 s.
    assert seen.total_s == 1
    assert fake.seen == [handshake(1), packet(0)] and seen.stage == "observe" and seen.error is None


def test_runner_distinguishes_reset_open_and_early_close():
    fake = _Fake(replies=(b"",), ending="rst")
    assert run_probe("127.0.0.1", fake.port, McProbe("x", "malformed", (b"\x00",)),
                     observe=3).signature == ("rst", 0, "")
    fake = _Fake(ending="open")
    idle = run_probe("127.0.0.1", fake.port, McProbe("half-open", "silence", ()), observe=0.5)
    assert idle.signature == ("open", None, "") and idle.total_s is None
    # The server closes right after the first segment: the other two are not sent and the close counts on the first.
    fake = _Fake(replies=(b"",), ending="fin")
    seen = run_probe("127.0.0.1", fake.port, McProbe("x", "login", (b"\x01", b"\x02", b"\x03")), observe=3, gap=0.5)
    assert seen.signature == ("fin", 0, "") and fake.seen == [b"\x01"]


def test_runner_marks_connect_failure_as_not_observed():
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    seen = run_probe("127.0.0.1", port, probes()[0], observe=1)
    assert seen.stage == "connect" and seen.error and seen.close_kind == "error"


def test_whole_seconds_do_not_flip_around_half_and_full_marks():
    from parrot_check.minecraft import _whole
    assert [_whole(value) for value in (29.5, 29.52, 29.74, 30.0, 30.01, 30.2, 59.5, 59.51, 60.0, 0.0, 0.3)] == [
        29, 29, 29, 30, 30, 30, 59, 59, 60, 0, 0]
