"""Features of one session sample: the client's first TLS records after the handshake and the HTTP/2 opening in them.

The number and sizes of the records, and how frames are split across them, are visible to an on-path observer
without decryption; frame contents are visible only to whoever terminates TLS (server, CDN or man-in-the-middle).
The two kinds of features are prefixed `tls.` and `h2.` respectively.
"""

from __future__ import annotations

from .http2 import PREFACE, features as h2_features, first_request, frames, record_split

__all__ = ["REQUEST_SCOPED", "features"]

# These vary with request type (navigation, script-initiated, proxy up/downlink); compare only like requests.
REQUEST_SCOPED = frozenset({"h2.request.names", "h2.request.coding", "h2.request.flags"})
_LABELS = {20: "ccs", 21: "alert", 22: "handshake"}


def _label(kind: int, plain: int) -> str:
    return _LABELS.get(kind, "app" if plain else "enc")


def features(sample: dict) -> dict[str, str]:
    """Flatten one session sample written by the collector into a feature table.

    If the handshake did not complete, only `tls.handshake` and how the session ended are reported. If the
    plaintext is not HTTP/2, `h2.preface` is `absent` and the length of the first application record is reported.
    If the first HTTP/2 request was not received in full, `h2.request` is `incomplete`.
    """
    records = [tuple(record) for record in sample["records"]]
    plaintext = bytes.fromhex(sample["plaintext"])
    result = {"session.ended": sample["ended"].split(":")[0],
              "tls.handshake": "done" if sample["version"] else "failed"}
    if not sample["version"]:
        return result
    result.update({"tls.version": sample["version"], "tls.cipher": sample["cipher"],
                   "tls.alpn": sample["alpn"] or "none"})
    after = records[sample["hello_records"]:]
    first = next((index for index, record in enumerate(after) if record[2]), len(after))
    result["tls.flight.pre"] = ",".join(f"{_label(kind, plain)}:{size}"
                                        for kind, size, plain in after[:first]) or "none"
    application = [(size, plain) for _, size, plain in after if plain]
    if not plaintext.startswith(PREFACE):
        result["h2.preface"] = "absent"
        result["tls.flight.first_app"] = str(application[0][0]) if application else "none"
        return result
    result["h2.preface"] = "present"
    try:
        located = first_request(frames(plaintext))
        if located is None:
            raise ValueError("first request incomplete")
        result.update(h2_features(plaintext))
        result["tls.flight.split"] = record_split(plaintext, [plain for _, plain in application])
    except ValueError:
        result["h2.request"] = "incomplete"
        return result
    lead, at = [], 0
    for size, plain in application:
        if at + plain > located[1].start:
            break
        lead.append(str(size))
        at += plain
    result["tls.flight.lead_sizes"] = ",".join(lead) or "none"
    return result
