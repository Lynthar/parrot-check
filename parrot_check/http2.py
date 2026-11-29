"""Parse the opening of a client's HTTP/2 connection (preface, connection-level frames, first request) into features.

The connection-level part (SETTINGS, WINDOW_UPDATE, PRIORITY, frame order and how frames are split into TLS records)
is set by the protocol stack and independent of request content, so two clients compare directly. The request-level
part (pseudo-header order, header name order, HPACK encoding) is comparable only when both sides send the same kind
of request; pairing the requests is the caller's job.
"""

from __future__ import annotations

from dataclasses import dataclass

from .hpack import Decoder, Field

__all__ = ["PREFACE", "Frame", "frames", "first_request", "features", "record_split"]

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_NAMES = {0: "DATA", 1: "HEADERS", 2: "PRIORITY", 3: "RST_STREAM", 4: "SETTINGS", 5: "PUSH_PROMISE",
          6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE", 9: "CONTINUATION"}
_HEADERS, _PRIORITY, _SETTINGS, _WINDOW_UPDATE, _CONTINUATION = 1, 2, 4, 8, 9
_END_STREAM, _ACK, _END_HEADERS, _PADDED, _HAS_PRIORITY = 0x1, 0x1, 0x4, 0x8, 0x20
_HEADER = 9


@dataclass(frozen=True)
class Frame:
    """One HTTP/2 frame; start and end are its byte range in the client plaintext, counted from the preface."""

    kind: int
    flags: int
    stream: int
    payload: bytes
    start: int
    end: int

    @property
    def name(self) -> str:
        return _NAMES.get(self.kind, f"0x{self.kind:02x}")


def frames(plaintext: bytes) -> list[Frame]:
    """Split the client's plaintext into frames, silently dropping trailing bytes shorter than a whole frame.

    Raises:
        ValueError: the plaintext does not start with the HTTP/2 connection preface.
    """
    if not plaintext.startswith(PREFACE):
        raise ValueError("plaintext does not start with the HTTP/2 connection preface")
    found, at = [], len(PREFACE)
    while len(plaintext) - at >= _HEADER:
        size = int.from_bytes(plaintext[at:at + 3], "big")
        if len(plaintext) - at - _HEADER < size:
            break
        found.append(Frame(plaintext[at + 3], plaintext[at + 4],
                           int.from_bytes(plaintext[at + 5:at + 9], "big") & 0x7FFFFFFF,
                           plaintext[at + _HEADER:at + _HEADER + size], at, at + _HEADER + size))
        at += _HEADER + size
    return found


def _priority(data: bytes) -> str:
    dependency = int.from_bytes(data[:4], "big")
    return f"exclusive={dependency >> 31} dep={dependency & 0x7FFFFFFF} weight={data[4] + 1}"


def first_request(found: list[Frame]) -> tuple[list[Frame], Frame, list[Field]] | None:
    """Locate the first request: return the frames before it, its HEADERS frame and its decoded header list.

    Returns None while the header block is still incomplete.

    Raises:
        ValueError: another frame is interleaved in the header block, or the HEADERS padding or priority field
            does not fit the frame.
    """
    for index, frame in enumerate(found):
        if frame.kind != _HEADERS:
            continue
        block, body = bytearray(), frame.payload
        if frame.flags & _PADDED:
            if not body or body[0] >= len(body):
                raise ValueError("HEADERS pad length does not fit the frame")
            body = body[1:len(body) - body[0]]
        if frame.flags & _HAS_PRIORITY:
            if len(body) < 5:
                raise ValueError("truncated HEADERS priority field")
            body = body[5:]
        block += body
        done, tail = bool(frame.flags & _END_HEADERS), found[index + 1:]
        while not done:
            if not tail:
                return None
            if tail[0].kind != _CONTINUATION or tail[0].stream != frame.stream:
                raise ValueError("header block interrupted by another frame")
            block += tail[0].payload
            done, tail = bool(tail[0].flags & _END_HEADERS), tail[1:]
        return found[:index], frame, Decoder().decode(bytes(block))
    return None


def features(plaintext: bytes) -> dict[str, str]:
    """Flatten the opening plaintext the client sent on one connection into a feature table.

    `h2.lead.*` covers the connection-level frames before the first request, `h2.request.*` the request itself.

    Raises:
        ValueError: the plaintext is not HTTP/2, the first request is incomplete, or the header block is malformed.
            Features from a partial request would be recorded as a real fingerprint, so all of these are rejected.
    """
    located = first_request(frames(plaintext))
    if located is None:
        raise ValueError("header block of the first request is incomplete")
    lead, request, fields = located
    result = {"h2.lead.frames": ",".join(frame.name for frame in lead) or "none"}
    settings = [frame for frame in lead if frame.kind == _SETTINGS and not frame.flags & _ACK]
    result["h2.lead.settings"] = " | ".join(
        ",".join(f"{int.from_bytes(frame.payload[at:at + 2], 'big')}:"
                 f"{int.from_bytes(frame.payload[at + 2:at + 6], 'big')}"
                 for at in range(0, len(frame.payload), 6)) or "empty" for frame in settings) or "none"
    result["h2.lead.window_update"] = ",".join(
        f"{frame.stream}:{int.from_bytes(frame.payload, 'big') & 0x7FFFFFFF}"
        for frame in lead if frame.kind == _WINDOW_UPDATE) or "none"
    result["h2.lead.priority"] = ",".join(
        f"{frame.stream}:{_priority(frame.payload)}" for frame in lead if frame.kind == _PRIORITY) or "none"
    flags = [name for bit, name in ((_END_STREAM, "END_STREAM"), (_END_HEADERS, "END_HEADERS"),
                                    (_PADDED, "PADDED"), (_HAS_PRIORITY, "PRIORITY")) if request.flags & bit]
    result["h2.request.stream"] = str(request.stream)
    result["h2.request.flags"] = "|".join(flags) or "none"
    body = request.payload[1:] if request.flags & _PADDED else request.payload
    result["h2.request.priority"] = _priority(body) if request.flags & _HAS_PRIORITY else "none"
    headers = [field for field in fields if field.form != "size-update"]
    result["h2.request.size_update"] = ",".join(f.value for f in fields if f.form == "size-update") or "none"
    result["h2.request.pseudo"] = ",".join(field.name for field in headers if field.name.startswith(":"))
    result["h2.request.names"] = ",".join(field.name for field in headers)
    result["h2.request.coding"] = ",".join(
        f"{field.name}={field.form}/{field.name_coding}/{field.value_coding}" for field in headers)
    return result


def record_split(plaintext: bytes, record_sizes: list[int]) -> str:
    """Describe how the first request and the frames before it are split into TLS records.

    Each record is written as the names of the frames it carries joined by `+`, and records are separated by `|`.
    A frame that spans several records appears in each of them with a `~` suffix. `record_sizes` holds the
    plaintext length of each application data record, in wire order.

    Raises:
        ValueError: the records' total plaintext does not cover the first request.
    """
    located = first_request(frames(plaintext))
    if located is None:
        raise ValueError("header block of the first request is incomplete")
    lead, request, _ = located
    spans = [("PREFACE", 0, len(PREFACE))] + [(frame.name, frame.start, frame.end) for frame in lead]
    spans.append((request.name, request.start, request.end))
    parts, at = [], 0
    for size in record_sizes:
        if at >= request.end:
            break
        inside = [name if at <= start and end <= at + size else name + "~"
                  for name, start, end in spans if start < at + size and end > at]
        parts.append("+".join(inside))
        at += size
    if at < request.end:
        raise ValueError("TLS record plaintext does not cover the first request")
    return " | ".join(parts)
