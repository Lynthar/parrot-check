"""Minimal TLS record-layer parsing: cut a byte stream into records and tell when a handshake message is whole.

Nothing is decrypted or verified. Only the five-byte record header and the four-byte handshake header are read.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass

__all__ = ["Record", "RecordStream", "RECORD_NAMES", "RECORD_HEADER", "HANDSHAKE_HEADER", "handshake_complete",
           "recv_handshake", "vector"]

# Record header: type (1 byte), version (2), length (2).
RECORD_HEADER = 5
RECORD_NAMES = {20: "ccs", 21: "alert", 22: "handshake", 23: "appdata", 24: "heartbeat"}
# Handshake header: type (1 byte), length (3).
HANDSHAKE_HEADER = 4
_HANDSHAKE = 22


@dataclass(frozen=True)
class Record:
    """The three header fields of one TLS record."""

    content_type: int
    version: int
    length: int


class RecordStream:
    """Cuts a byte stream at TLS record boundaries, buffering across TCP segments.

    An unknown record type sets `desynced` and stops parsing: guessing on from a wrong five-byte header only
    yields plausible-looking garbage lengths.
    """

    def __init__(self) -> None:
        self.records: list[Record] = []
        self.desynced = False
        self._buf = bytearray()

    @property
    def pending(self) -> int:
        """Bytes that do not yet form a whole record; non-zero means the capture is incomplete."""
        return len(self._buf)

    def feed(self, data: bytes) -> list[bytes]:
        """Buffer `data` and return the wire bytes of every record it completed."""
        complete: list[bytes] = []
        if self.desynced:
            return complete
        self._buf += data
        while len(self._buf) >= RECORD_HEADER:
            if self._buf[0] not in RECORD_NAMES:
                self.desynced = True
                return complete
            length = int.from_bytes(self._buf[3:5], "big")
            if len(self._buf) < RECORD_HEADER + length:
                return complete
            self.records.append(Record(self._buf[0], int.from_bytes(self._buf[1:3], "big"), length))
            complete.append(bytes(self._buf[:RECORD_HEADER + length]))
            del self._buf[:RECORD_HEADER + length]
        return complete


def vector(data: bytes, width: int = 2) -> tuple[bytes, bytes]:
    """Split a length-prefixed TLS vector off the front of `data`: (body, rest).

    Raises:
        ValueError: the length prefix promises more bytes than there are.
    """
    size = int.from_bytes(data[:width], "big")
    if len(data) < width + size:
        raise ValueError("truncated TLS vector")
    return data[width:width + size], data[width + size:]


def handshake_complete(buf: bytes) -> bool:
    """Whether the handshake message at the start of `buf` has fully arrived (RFC 8446 section 5.1).

    A handshake message may be fragmented over several records and a record over several TCP segments, so both
    length fields are read. `buf` is everything received since the connection opened.

    Raises:
        ValueError: a non-handshake record was met. The caller must stop reading: the peer is not sending a
            handshake message, and waiting on only ends in a timeout.
    """
    body = bytearray()
    pos = 0
    while len(buf) - pos >= RECORD_HEADER:
        if buf[pos] != _HANDSHAKE:
            raise ValueError(f"not a handshake record: content type {buf[pos]}")
        length = int.from_bytes(buf[pos + 3:pos + 5], "big")
        body += buf[pos + RECORD_HEADER:pos + RECORD_HEADER + length]
        if len(body) >= HANDSHAKE_HEADER:
            need = HANDSHAKE_HEADER + int.from_bytes(body[1:4], "big")
            if len(body) >= need:
                return True
        pos += RECORD_HEADER + length
    return False


def recv_handshake(sock: socket.socket, cap: int) -> bytes:
    """Read from `sock` until its first handshake message is whole, and return every byte received so far.

    The result is a whole message only if `handshake_complete` says so: when the peer closes early or `cap`
    bytes arrive first, a prefix comes back. The caller sets the socket timeout.

    Raises:
        ValueError: the peer sent something other than a handshake record.
        OSError: the read timed out or the connection failed.
    """
    buf = bytearray()
    while len(buf) < cap:
        chunk = sock.recv(cap - len(buf))
        if not chunk:
            break
        buf += chunk
        if handshake_complete(buf):
            break
    return bytes(buf)
