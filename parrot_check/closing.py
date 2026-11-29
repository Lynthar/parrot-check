"""Watch how a peer ends a TCP connection: FIN, RST, or still open when the observation window runs out."""

from __future__ import annotations

import socket
import time

__all__ = ["CONNECT_TIMEOUT", "STAGE_CONNECT", "STAGE_SEND", "STAGE_OBSERVE", "observe_close"]

# How far a probe got before it stopped. Only `observe` describes the target's behaviour.
STAGE_CONNECT = "connect"
STAGE_SEND = "send"
STAGE_OBSERVE = "observe"

CONNECT_TIMEOUT = 5.0
_RECV_CHUNK = 65536


def observe_close(sock: socket.socket, observe: float) -> tuple[bytes, str, float | None]:
    """Read until the peer closes or `observe` seconds pass: (bytes received, close kind, seconds waited).

    The close kind is `fin` (clean EOF), `rst` (reset) or `open` (nothing happened inside the window, which does
    not mean the peer never closes). Seconds waited is None for `open`. The window is an absolute deadline, not
    an idle timeout: a peer that trickles one byte at a time cannot stretch it. The socket's own timeout is
    restored before returning.
    """
    previous = sock.gettimeout()
    received = bytearray()
    started = time.monotonic()
    deadline = started + observe
    try:
        while True:
            remaining = deadline - time.monotonic()
            # settimeout(0) switches to non-blocking and a negative value raises; neither means "window over".
            if remaining <= 0:
                return bytes(received), "open", None
            sock.settimeout(remaining)
            try:
                chunk = sock.recv(_RECV_CHUNK)
            except ConnectionResetError:
                return bytes(received), "rst", time.monotonic() - started
            except socket.timeout:
                return bytes(received), "open", None
            if not chunk:
                return bytes(received), "fin", time.monotonic() - started
            received += chunk
    finally:
        sock.settimeout(previous)
