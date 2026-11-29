"""Minecraft Java Edition pre-login protocol: probe catalogue, staged probe runner and response canonicalization.

Active differential probing of targets that pose as a Minecraft server: each probe goes to the vanilla server and to the
target, and three things are compared: the canonicalized response, the close kind, and the whole seconds from the last
send to the close. Timeout length is a criterion here, which is why it is rounded to whole seconds.
"""

from __future__ import annotations

import hashlib
import socket
import struct
import time
import uuid
from dataclasses import dataclass

from .closing import CONNECT_TIMEOUT, STAGE_CONNECT, STAGE_OBSERVE, STAGE_SEND, observe_close

__all__ = ["PROTOCOL", "McProbe", "Observation", "varint", "string", "packet", "handshake", "login_start",
           "read_varint", "describe", "probes", "run_probe"]

# Protocol number of Minecraft 26.3.
PROTOCOL = 777
_HOST, _PORT = "lab.example", 25565
_PLAYER = uuid.UUID("00112233-4455-6677-8899-aabbccddeeff")


def varint(value: int) -> bytes:
    """Encode a 32-bit integer as a protocol VarInt (negative values in two's complement)."""
    value &= 0xFFFFFFFF
    out = bytearray()
    while True:
        low, value = value & 0x7F, value >> 7
        out.append(low | (0x80 if value else 0))
        if not value:
            return bytes(out)


def read_varint(data: bytes, at: int) -> tuple[int, int]:
    """Read one VarInt from `data[at:]` and return (value, next position).

    Raises:
        ValueError: the bytes run out, or the VarInt has not ended after five bytes.
    """
    value = shift = 0
    while True:
        if at >= len(data) or shift > 28:
            raise ValueError("VarInt truncated or too long")
        octet = data[at]
        value, shift, at = value | (octet & 0x7F) << shift, shift + 7, at + 1
        if not octet & 0x80:
            return value, at


def string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return varint(len(raw)) + raw


def packet(identifier: int, body: bytes = b"") -> bytes:
    """One uncompressed frame: length, packet ID, body."""
    framed = varint(identifier) + body
    return varint(len(framed)) + framed


def handshake(intent: int, protocol: int = PROTOCOL) -> bytes:
    """Handshake packet; intent is 1 (status), 2 (login) or 3 (transfer)."""
    return packet(0, varint(protocol) + string(_HOST) + struct.pack(">H", _PORT) + varint(intent))


def login_start(name: str = "TestUser") -> bytes:
    return packet(0, string(name) + _PLAYER.bytes)


@dataclass(frozen=True)
class McProbe:
    """One probe: byte segments sent in order, with a pause to read the response between segments.

    An empty `stages` tuple means nothing is sent after connecting.
    """

    name: str
    category: str
    stages: tuple[bytes, ...]
    note: str = ""


@dataclass(frozen=True)
class Observation:
    """The behavior observed for one probe.

    When stage is not `observe`, the probe never reached the observation step; the other fields are not behavior and
    must not be compared. wait_s is the whole seconds from the last send (from connecting, for `half-open`) to the
    peer's close, total_s the whole seconds from connecting; both are None if the peer did not close within the
    window. Both are kept because a timeout may count from idle time or from connection setup.
    """

    probe: str
    stage: str
    close_kind: str
    wait_s: int | None
    response: str
    response_bytes: int
    error: str | None = None
    total_s: int | None = None

    @property
    def signature(self) -> tuple[str, int | None, str]:
        """The three fields that are compared."""
        return self.close_kind, self.wait_s, self.response


def _one_string(body: bytes) -> str | None:
    try:
        size, at = read_varint(body, 0)
        return body[at:].decode("utf-8") if at + size == len(body) and size else None
    except (ValueError, UnicodeDecodeError):
        return None


def _encryption_request(body: bytes) -> str | None:
    try:
        size, at = read_varint(body, 0)
        server_id, at = body[at:at + size].decode("utf-8"), at + size
        key_size, at = read_varint(body, at)
        key, at = body[at:at + key_size], at + key_size
        token_size, at = read_varint(body, at)
        rest = body[at + token_size:]
        if len(key) != key_size or len(body) < at + token_size or len(rest) != 1:
            return None
    except (ValueError, UnicodeDecodeError):
        return None
    # The public key and verify token differ every time; keep only their lengths and the first four DER bytes.
    return (f"encryption-request server_id={server_id!r} key={key_size}B:{key[:4].hex()} "
            f"token={token_size}B authenticate={rest[0]}")


def describe(data: bytes) -> str:
    """Canonicalize server bytes into one comparable line: packet ID and body per frame, random bytes as length only.

    JSON in status and kick messages is kept verbatim, because key order and whitespace also tell servers apart.
    """
    if not data:
        return ""
    if data[0] == 0xFF and len(data) >= 3 and (len(data) - 3) % 2 == 0:
        text = data[3:].decode("utf-16-be", errors="replace")
        if int.from_bytes(data[1:3], "big") == len(text):
            return "legacy-kick " + "|".join(text.split("\x00"))
    parts, at = [], 0
    while at < len(data):
        try:
            size, begin = read_varint(data, at)
            if begin + size > len(data) or not size:
                raise ValueError("incomplete frame")
            identifier, inner = read_varint(data, begin)
        except ValueError:
            parts.append(f"raw {len(data) - at}B {data[at:at + 16].hex()}")
            break
        body, at = data[inner:begin + size], begin + size
        text = _one_string(body)
        if text is not None:
            parts.append(f"0x{identifier:02x} {text}")
        elif identifier == 1 and len(body) == 8:
            parts.append(f"0x01 pong {body.hex()}")
        elif identifier == 1 and _encryption_request(body):
            parts.append(f"0x01 {_encryption_request(body)}")
        else:
            parts.append(f"0x{identifier:02x} {len(body)}B sha256:{hashlib.sha256(body).hexdigest()[:12]}")
    return " || ".join(parts)


def _whole(seconds: float) -> int:
    # Segments are 0.5 s apart, so closes land near whole or half seconds; adding 0.25 s keeps both off the boundary.
    return int(seconds + 0.25)


def probes() -> list[McProbe]:
    """Probe catalogue. Names go into the result tables; renaming a probe makes it a different probe."""
    status, login, transfer = handshake(1), handshake(2), handshake(3)
    ping = packet(1, struct.pack(">q", 12345))
    return [
        McProbe("status", "status", (status, packet(0), ping),
                "normal server list query: handshake, status request, ping"),
        McProbe("status-ping-first", "status", (status, ping), "ping without a status request"),
        McProbe("status-twice", "status", (status, packet(0), packet(0)), "status request sent twice in a row"),
        McProbe("status-old-protocol", "status", (handshake(1, 47), packet(0)),
                "status request with the 1.8 protocol number, no ping"),
        McProbe("status-silent", "silence", (status,), "nothing sent after the handshake"),
        McProbe("login", "login", (login, login_start()), "valid login start, encryption request unanswered"),
        McProbe("login-silent", "silence", (login,), "nothing sent after the login handshake"),
        McProbe("login-future-protocol", "login", (handshake(2, 999), login_start()),
                "protocol number newer than the server"),
        McProbe("login-previous-protocol", "login", (handshake(2, 767), login_start()), "protocol number of 1.21.1"),
        McProbe("login-ancient-protocol", "login", (handshake(2, 4), login_start()), "protocol number of 1.7"),
        McProbe("login-bad-name", "login", (login, login_start("bad name!")), "player name with illegal characters"),
        McProbe("login-long-name", "login", (login, login_start("a" * 17)), "player name longer than 16 characters"),
        McProbe("login-twice", "login", (login, login_start(), login_start()), "login start sent twice in a row"),
        McProbe("login-bad-key", "login",
                (login, login_start(), packet(1, varint(128) + bytes(128) + varint(128) + bytes(128))),
                "all-zero key and token in reply to the encryption request"),
        McProbe("transfer", "login", (transfer, login_start()), "login with the transfer intent"),
        McProbe("intent-unknown", "malformed", (handshake(9),), "undefined intent value in the handshake"),
        McProbe("packet-unknown", "malformed", (packet(0x7F, bytes(8)),), "undefined packet ID in the handshake state"),
        McProbe("length-too-big", "malformed", (b"\xff\xff\xff\x7f" + bytes(16),), "frame length over 21 bits"),
        McProbe("length-zero", "malformed", (b"\x00",), "zero frame length"),
        McProbe("bytes-high", "malformed", (bytes(range(200, 216)),), "sixteen bytes with the high bit set"),
        McProbe("bytes-tls", "malformed", (b"\x16\x03\x01\x00\x20" + bytes(32),), "bytes led by a TLS record header"),
        McProbe("bytes-http", "malformed", (b"GET / HTTP/1.1\r\nHost: lab.example\r\n\r\n",), "an HTTP request"),
        McProbe("legacy-ping", "legacy", (b"\xfe\x01",), "server list ping from before 1.6"),
        McProbe("legacy-ping-bare", "legacy", (b"\xfe",), "server list ping from before 1.4"),
        McProbe("half-open", "silence", (), "nothing sent after connecting"),
    ]


def run_probe(host: str, port: int, probe: McProbe, *, observe: float, gap: float = 0.5) -> Observation:
    """Run one probe.

    Args:
        observe: observation window in seconds after the last segment. A connection still open at the end is recorded
            as `open`, which only means no close was observed within the window.
        gap: seconds spent reading the response between two segments. If the peer closes the connection meanwhile,
            the remaining segments are not sent.
    """
    try:
        sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    except OSError as error:
        return Observation(probe.name, STAGE_CONNECT, "error", None, "", 0, str(error))
    connected = time.monotonic()
    received, kind, wait, stage, failure = bytearray(), "open", None, STAGE_OBSERVE, None
    try:
        for index, payload in enumerate(probe.stages or (b"",)):
            last = index == len(probe.stages or (b"",)) - 1
            if payload:
                sock.sendall(payload)
            data, kind, wait = observe_close(sock, observe if last else gap)
            received += data
            if kind != "open":
                break
    except ConnectionResetError:
        kind, wait = "rst", 0.0
    except OSError as error:
        stage, failure = STAGE_SEND, str(error)
    finally:
        closed = time.monotonic()
        sock.close()
    return Observation(probe.name, stage, kind, None if wait is None else _whole(wait), describe(bytes(received)),
                       len(received), failure, None if wait is None else _whole(closed - connected))
