"""Parse and canonicalize a ClientHello: keep wire order, reduce per-connection random bytes to lengths or tokens.

A real browser picks new GREASE values, shuffles its extensions and draws fresh keys on every connection, so two
ClientHellos cannot be compared byte for byte. This module flattens one ClientHello into a feature name -> value
table: random bytes keep only their length, GREASE keeps only its position and which values are equal. Counting
which features are constant and which vary across samples is left to `compare`.
"""

from __future__ import annotations

from dataclasses import dataclass

from .tlsrecord import HANDSHAKE_HEADER, RECORD_HEADER, RecordStream, vector

__all__ = ["GREASE", "EXTENSION_NAMES", "Hello", "parse", "features"]

# RFC 8701: the sixteen reserved values, both bytes equal with a low nibble of 0xa.
GREASE = frozenset(0x0A0A + 0x1010 * index for index in range(16))

# Readable names for reports only; extensions missing from this table are still compared byte by byte.
EXTENSION_NAMES = {
    0x0000: "server_name", 0x0005: "status_request", 0x000A: "supported_groups",
    0x000B: "ec_point_formats", 0x000D: "signature_algorithms", 0x0010: "alpn",
    0x0012: "signed_certificate_timestamp", 0x0015: "padding", 0x0017: "extended_master_secret",
    0x001B: "compress_certificate", 0x001C: "record_size_limit", 0x0022: "delegated_credential",
    0x0023: "session_ticket", 0x0029: "pre_shared_key", 0x002B: "supported_versions",
    0x002D: "psk_key_exchange_modes", 0x0033: "key_share", 0x4469: "application_settings_old",
    0x44CD: "application_settings", 0xCA34: "trust_anchors", 0xFE0D: "encrypted_client_hello",
    0xFF01: "renegotiation_info",
}

_CLIENT_HELLO = 1
_HANDSHAKE = 22


@dataclass(frozen=True)
class Hello:
    """The fields of one ClientHello, with extensions kept in wire order."""

    record_version: int
    record_lengths: tuple[int, ...]
    version: int
    random: bytes
    session_id: bytes
    ciphers: tuple[int, ...]
    compression: bytes
    extensions: tuple[tuple[int, bytes], ...]


def _exact(data: bytes, width: int, what: str) -> bytes:
    body, rest = vector(data, width)
    if rest:
        raise ValueError(f"{what} has trailing bytes")
    return body


def _u16s(data: bytes, what: str) -> tuple[int, ...]:
    if len(data) % 2:
        raise ValueError(f"{what} has an odd number of bytes")
    return tuple(int.from_bytes(data[at:at + 2], "big") for at in range(0, len(data), 2))


def _code(value: int) -> str:
    return "GREASE" if value in GREASE else f"{value:04x}"


def _codes(values) -> str:
    return ",".join(_code(value) for value in values)


def parse(raw: bytes) -> Hello:
    """Parse the bytes received at the start of a connection into one ClientHello.

    Args:
        raw: every byte from the first byte of the connection up to the end of the ClientHello (may span several
            records).

    Raises:
        ValueError: the bytes are not exactly one complete ClientHello: a record is incomplete, another record or
            message is mixed in, a length field does not match, or an extension repeats. Features parsed from part
            of a message would be written to the table as a real fingerprint, so all of these are rejected.
    """
    stream = RecordStream()
    wire = stream.feed(raw)
    if stream.desynced or stream.pending or not wire:
        raise ValueError("incomplete or unrecognized TLS records in ClientHello")
    if any(record.content_type != _HANDSHAKE for record in stream.records):
        raise ValueError("non-handshake record mixed in with ClientHello")
    if len({record.version for record in stream.records}) != 1:
        raise ValueError("ClientHello records disagree on version")
    message = b"".join(record[RECORD_HEADER:] for record in wire)
    if len(message) < HANDSHAKE_HEADER or message[0] != _CLIENT_HELLO:
        raise ValueError("first handshake message is not a ClientHello")
    body = message[HANDSHAKE_HEADER:]
    if int.from_bytes(message[1:4], "big") != len(body):
        raise ValueError("ClientHello length field does not match the bytes received")
    if len(body) < 35:
        raise ValueError("truncated ClientHello")
    session_id, rest = vector(body[34:], 1)
    ciphers, rest = vector(rest)
    compression, rest = vector(rest, 1)
    block = _exact(rest, 2, "ClientHello")
    extensions = []
    while block:
        if len(block) < 4:
            raise ValueError("truncated extension header")
        kind = int.from_bytes(block[:2], "big")
        data, block = vector(block[2:])
        extensions.append((kind, data))
    kinds = [kind for kind, _ in extensions if kind not in GREASE]
    if len(kinds) != len(set(kinds)):
        raise ValueError("duplicate extension in ClientHello")
    return Hello(record_version=stream.records[0].version,
                 record_lengths=tuple(record.length for record in stream.records),
                 version=int.from_bytes(body[:2], "big"), random=body[2:34], session_id=session_id,
                 ciphers=_u16s(ciphers, "cipher_suites"), compression=compression,
                 extensions=tuple(extensions))


def _names(data: bytes, what: str) -> str:
    listed, names = _exact(data, 2, what), []
    while listed:
        name, listed = vector(listed, 1)
        names.append(name.decode("ascii"))
    return ",".join(names)


def _server_name(data: bytes) -> dict[str, str]:
    listed, names = _exact(data, 2, "server_name"), []
    while listed:
        name, rest = vector(listed[1:])
        names.append(f"{listed[0]}:{name.decode('ascii')}")
        listed = rest
    return {"": ",".join(names)}


def _key_share(data: bytes) -> dict[str, str]:
    listed, shares = _exact(data, 2, "key_share"), []
    while listed:
        key, rest = vector(listed[2:])
        shares.append(f"{_code(int.from_bytes(listed[:2], 'big'))}:{len(key)}")
        listed = rest
    return {"": ",".join(shares)}


def _pre_shared_key(data: bytes) -> dict[str, str]:
    identities, rest = vector(data)
    binders, sizes = _exact(rest, 2, "pre_shared_key"), {"id": [], "binder": []}
    while identities:
        identity, identities = vector(identities)
        if len(identities) < 4:
            raise ValueError("truncated PSK identity")
        sizes["id"].append(len(identity))
        identities = identities[4:]
    while binders:
        binder, binders = vector(binders, 1)
        sizes["binder"].append(len(binder))
    return {"": " ".join(f"{name}={','.join(map(str, value))}" for name, value in sizes.items())}


def _ech(data: bytes) -> dict[str, str]:
    if data[:1] == b"\x01" and len(data) == 1:
        return {"": "inner"}
    if data[:1] != b"\x00" or len(data) < 6:
        raise ValueError("unrecognized encrypted_client_hello")
    enc, rest = vector(data[6:])
    payload = _exact(rest, 2, "encrypted_client_hello")
    # config_id is one random byte per connection and is left out of the features.
    return {"": f"outer kdf={data[1:3].hex()} aead={data[3:5].hex()} enc={len(enc)}",
            "payload": str(len(payload))}


def _padding(data: bytes) -> dict[str, str]:
    return {"": "zeros" if not any(data) else "nonzero", "len": str(len(data))}


_CANONICAL = {
    0x0000: _server_name,
    0x000A: lambda data: {"": _codes(_u16s(_exact(data, 2, "supported_groups"), "supported_groups"))},
    0x000D: lambda data: {"": _codes(_u16s(_exact(data, 2, "signature_algorithms"), "signature_algorithms"))},
    0x0010: lambda data: {"": _names(data, "alpn")},
    0x0015: _padding,
    0x001B: lambda data: {"": _codes(_u16s(_exact(data, 1, "compress_certificate"), "compress_certificate"))},
    0x0023: lambda data: {"": "empty" if not data else "ticket", "len": str(len(data))},
    0x0029: _pre_shared_key,
    0x002B: lambda data: {"": _codes(_u16s(_exact(data, 1, "supported_versions"), "supported_versions"))},
    0x0033: _key_share,
    0x4469: lambda data: {"": _names(data, "application_settings")},
    0x44CD: lambda data: {"": _names(data, "application_settings")},
    0xFE0D: _ech,
}


def _raw(data: bytes) -> dict[str, str]:
    return {"": data.hex() or "empty"}


def _grease(hello: Hello, extensions: dict[int, bytes]) -> dict[str, list[int]]:
    slots = {"cipher": [value for value in hello.ciphers if value in GREASE],
             "ext": [kind for kind, _ in hello.extensions if kind in GREASE]}
    if 0x000A in extensions:
        slots["group"] = [v for v in _u16s(_exact(extensions[0x000A], 2, "supported_groups"), "supported_groups")
                          if v in GREASE]
    if 0x002B in extensions:
        slots["version"] = [v for v in _u16s(_exact(extensions[0x002B], 1, "supported_versions"),
                                             "supported_versions") if v in GREASE]
    if 0x0033 in extensions:
        listed, found = _exact(extensions[0x0033], 2, "key_share"), []
        while listed:
            group = int.from_bytes(listed[:2], "big")
            _, listed = vector(listed[2:])
            if group in GREASE:
                found.append(group)
        slots["keyshare"] = found
    return slots


def features(hello: Hello) -> dict[str, str]:
    """Flatten one ClientHello into a feature table that can be compared item by item.

    Random bytes (random, session_id, keys, ECH ciphertext and config_id) keep only their length. Concrete GREASE
    values are replaced by a token, and `grease.eq.*` records whether GREASE slots took the same value.

    Raises:
        ValueError: the internal structure of an extension does not match its specification.
    """
    order = [_code(kind) for kind, _ in hello.extensions]
    plain = {kind: data for kind, data in hello.extensions if kind not in GREASE}
    result = {
        "record.version": f"{hello.record_version:04x}",
        "record.lengths": ",".join(map(str, hello.record_lengths)),
        "hello.version": f"{hello.version:04x}",
        "session_id.len": str(len(hello.session_id)),
        "ciphers": _codes(hello.ciphers),
        "compression": hello.compression.hex(),
        "ext.set": ",".join(sorted(order)),
        "ext.order": ",".join(order),
    }
    seen = 0
    for kind, data in hello.extensions:
        if kind in GREASE:
            name, parts, seen = f"ext.GREASE.{seen}", _raw(data), seen + 1
        else:
            name, parts = f"ext.{kind:04x}", _CANONICAL.get(kind, _raw)(data)
        for suffix, value in parts.items():
            result[f"{name}.{suffix}" if suffix else name] = value
    slots = _grease(hello, plain)
    result["grease.count"] = " ".join(f"{name}={len(slots[name])}" for name in sorted(slots))
    single = {name: values[0] for name, values in slots.items() if len(values) == 1}
    if len(slots["ext"]) == 2:
        single["ext0"], single["ext1"] = slots["ext"]
    names = sorted(single)
    for index, left in enumerate(names):
        for right in names[index + 1:]:
            result[f"grease.eq.{left}~{right}"] = str(int(single[left] == single[right]))
    return result
