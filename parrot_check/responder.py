"""Scripted TLS/HTTP2 server: terminate TLS on one connection, log the client's records, reply from a fixed script.

The standard library's OpenSSL runs the handshake while this module moves the bytes itself. Each client TLS record is
fed in on its own, so the plaintext each record yields and the record that completes the handshake line up with the
bytes on the wire. Only for connections this machine owns.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass, field

from .http2 import PREFACE, Frame, first_request, frames
from .tlsrecord import RecordStream, handshake_complete

__all__ = ["Capture", "H2Responder", "context", "serve_once"]

_HEADERS, _DATA, _SETTINGS, _GOAWAY = 1, 0, 4, 7
_END_STREAM, _END_HEADERS, _ACK = 0x1, 0x4, 0x1


@dataclass
class Capture:
    """Every observation of the client side of one connection.

    records lists the client's TLS records as (content type, record body length, plaintext bytes the record yielded),
    in wire order starting with the ClientHello. ended says how the connection ended: `script-done`, `idle`,
    `peer-closed`, `timeout`, `desynced`, `tls-error:<reason>` or `socket-error:<errno>`.
    """

    hello: bytes = b""
    records: list[tuple[int, int, int]] = field(default_factory=list)
    plaintext: bytes = b""
    alpn: str | None = None
    version: str | None = None
    cipher: str | None = None
    ended: str = ""


def context(certificate: str, key: str) -> ssl.SSLContext:
    """Server TLS context offering h2 and http/1.1, without session tickets so every connection is a full handshake."""
    made = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    made.load_cert_chain(certificate, key)
    made.set_alpn_protocols(["h2", "http/1.1"])
    made.num_tickets = 0
    return made


def _frame(kind: int, flags: int, stream: int, payload: bytes = b"") -> bytes:
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


class H2Responder:
    """Send server SETTINGS once the first request's header block is in, then answer each complete request with 200.

    Every answer carries the same fixed body. Delaying SETTINGS keeps the client's SETTINGS ACK out of its opening
    frames: those frames are compared across clients, and where the ACK lands depends on which side writes first,
    which is not a property of the protocol stack.
    """

    def __init__(self, body: bytes, content_type: str = "text/html", limit: int = 8) -> None:
        self.body, self.limit = body, limit
        value = content_type.encode("ascii")
        # :status 200 is static table entry 8; content-type is entry 31, encoded as a literal without indexing.
        self._head = b"\x88\x0f\x10" + bytes([len(value)]) + value
        self.greeted = False
        self.answered: set[int] = set()

    def _complete(self, found: list[Frame]) -> list[int]:
        opened = {frame.stream for frame in found if frame.kind == _HEADERS and frame.flags & _END_HEADERS}
        ended = {frame.stream for frame in found
                 if frame.kind in (_HEADERS, _DATA) and frame.flags & _END_STREAM}
        return sorted(opened & ended - self.answered)

    def __call__(self, plaintext: bytes) -> tuple[bytes, bool]:
        """Given all client plaintext so far, return (bytes to send, whether the script is done)."""
        if len(plaintext) < len(PREFACE):
            return b"", False
        try:
            found = frames(plaintext)
            if not self.greeted and first_request(found) is None:
                return b"", False
        except ValueError:
            return b"", True
        out = bytearray()
        if not self.greeted:
            self.greeted = True
            out += _frame(_SETTINGS, 0, 0) + _frame(_SETTINGS, _ACK, 0)
        for stream in self._complete(found):
            self.answered.add(stream)
            out += _frame(_HEADERS, _END_HEADERS, stream, self._head)
            out += _frame(_DATA, _END_STREAM, stream, self.body)
        done = len(self.answered) >= self.limit
        if done:
            out += _frame(_GOAWAY, 0, 0, max(self.answered).to_bytes(4, "big") + bytes(4))
        return bytes(out), done


def serve_once(conn: socket.socket, tls_context: ssl.SSLContext, script, *, timeout: float = 15.0,
               idle: float = 1.5) -> Capture:
    """Run the TLS handshake and the script on one accepted TCP connection; return the client-side observation.

    Args:
        script: callable that takes all client plaintext so far and returns (plaintext to send, whether to stop).
        timeout: maximum seconds to wait for client data before the handshake and the first reply.
        idle: once the script has sent data, client silence this long ends the connection normally.

    Connection errors are not raised; they are written to `ended` on the result, and the caller decides from
    `ended` whether to keep the observation.
    """
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = tls_context.wrap_bio(incoming, outgoing, server_side=True)
    capture, stream, plaintext, raw = Capture(), RecordStream(), bytearray(), bytearray()
    handshaken = replied = False

    def flush() -> None:
        pending = outgoing.read()
        if pending:
            conn.sendall(pending)

    conn.settimeout(timeout)
    try:
        while not capture.ended:
            chunk = conn.recv(65536)
            if not chunk:
                capture.ended = "peer-closed"
                break
            for wire in stream.feed(chunk):
                incoming.write(wire)
                got = b""
                if not handshaken:
                    raw += wire
                    try:
                        tls.do_handshake()
                        handshaken = True
                    except ssl.SSLWantReadError:
                        pass
                if handshaken:
                    while True:
                        try:
                            piece = tls.read(65536)
                        except ssl.SSLWantReadError:
                            break
                        except ssl.SSLZeroReturnError:
                            capture.ended = "peer-closed"
                            break
                        if not piece:
                            break
                        got += piece
                capture.records.append((wire[0], len(wire) - 5, len(got)))
                plaintext += got
                flush()
            if stream.desynced:
                capture.ended = "desynced"
            elif handshaken and not capture.ended:
                reply, done = script(bytes(plaintext))
                if reply:
                    tls.write(reply)
                    flush()
                    replied = True
                    conn.settimeout(idle)
                if done:
                    capture.ended = "script-done"
    except socket.timeout:
        capture.ended = "idle" if replied else "timeout"
    except ssl.SSLError as error:
        capture.ended = f"tls-error:{error.reason}"
        try:
            flush()
        except OSError:
            pass
    except OSError as error:
        capture.ended = f"socket-error:{error.errno}"
    capture.plaintext = bytes(plaintext)
    if handshaken:
        capture.alpn, capture.version = tls.selected_alpn_protocol(), tls.version()
        capture.cipher = tls.cipher()[0]
    # The first handshake message in the records the client sent during the handshake is the ClientHello.
    cut, at = 0, 0
    while at < len(raw) and not cut:
        at += 5 + int.from_bytes(raw[at + 3:at + 5], "big")
        try:
            cut = at if handshake_complete(bytes(raw[:at])) else 0
        except ValueError:
            break
    capture.hello = bytes(raw[:cut])
    return capture
