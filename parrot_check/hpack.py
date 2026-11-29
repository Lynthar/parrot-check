"""HPACK (RFC 7541) decoding: recover the header list and keep the representation each header was encoded with.

The fingerprint covers the encoder's choices as well as header order (full index, literal with or without dynamic
table insertion, Huffman or raw name and value), so every header is returned with its representation. The code
table and the static table are in `hpack_tables.tsv` next to this module.
"""

from __future__ import annotations

import pathlib
from dataclasses import dataclass

__all__ = ["Field", "Decoder", "huffman_decode"]

_ROWS = [line.split("\t") for line in (pathlib.Path(__file__).with_name("hpack_tables.tsv"))
         .read_text(encoding="utf-8").splitlines() if line.startswith(("static\t", "huffman\t"))]
_STATIC = [(name, value) for kind, _, name, value in _ROWS if kind == "static"]
_HUFFMAN = {(int(bits), int(code, 16)): int(symbol) for kind, symbol, code, bits in _ROWS if kind == "huffman"}
_EOS = 256
# Fixed overhead each dynamic table entry adds to the table size (RFC 7541 section 4.1).
_ENTRY_OVERHEAD = 32


@dataclass(frozen=True)
class Field:
    """One header field and how it was encoded.

    form is `indexed` (reference to a whole table entry), `incremental` (literal added to the dynamic table),
    `plain` (literal not added to the table), `never` (literal that intermediaries must never add to a table) or
    `size-update` (dynamic table size update; value then holds the new size). name_coding and value_coding are
    `index`, `raw` or `huffman`.
    """

    name: str
    value: str
    form: str
    name_coding: str
    value_coding: str


def huffman_decode(data: bytes) -> bytes:
    """Decode one string literal with the code table from RFC 7541 Appendix B.

    Raises:
        ValueError: the data contains a code outside the table or the EOS symbol, or the trailing padding is
            not a run of 1 bits shorter than one octet (RFC 7541 section 5.2 makes each a decoding error).
    """
    out, code, bits = bytearray(), 0, 0
    for octet in data:
        for shift in range(7, -1, -1):
            code, bits = (code << 1) | ((octet >> shift) & 1), bits + 1
            symbol = _HUFFMAN.get((bits, code))
            if symbol is None:
                if bits > 30:
                    raise ValueError("Huffman data contains a code outside the code table")
                continue
            if symbol == _EOS:
                raise ValueError("Huffman data contains EOS")
            out.append(symbol)
            code = bits = 0
    if bits > 7 or code != (1 << bits) - 1:
        raise ValueError("invalid Huffman padding")
    return bytes(out)


class Decoder:
    """HPACK state for one direction; a connection's header blocks must all go to one instance, in wire order."""

    def __init__(self, max_size: int = 4096) -> None:
        self.limit = self.max_size = max_size
        self.dynamic: list[tuple[str, str]] = []

    def _integer(self, block: bytes, at: int, prefix: int) -> tuple[int, int]:
        if at >= len(block):
            raise ValueError("truncated HPACK header block")
        mask = (1 << prefix) - 1
        value, at = block[at] & mask, at + 1
        if value < mask:
            return value, at
        shift = 0
        while True:
            if at >= len(block) or shift > 28:
                raise ValueError("truncated or oversized HPACK integer")
            value += (block[at] & 0x7F) << shift
            shift, at = shift + 7, at + 1
            if not block[at - 1] & 0x80:
                return value, at

    def _string(self, block: bytes, at: int) -> tuple[str, str, int]:
        if at >= len(block):
            raise ValueError("truncated HPACK header block")
        coded = bool(block[at] & 0x80)
        size, at = self._integer(block, at, 7)
        data = block[at:at + size]
        if len(data) != size:
            raise ValueError("truncated HPACK string")
        text = (huffman_decode(data) if coded else data).decode("latin-1")
        return text, "huffman" if coded else "raw", at + size

    def _entry(self, index: int) -> tuple[str, str]:
        if 1 <= index <= len(_STATIC):
            return _STATIC[index - 1]
        if len(_STATIC) < index <= len(_STATIC) + len(self.dynamic):
            return self.dynamic[index - len(_STATIC) - 1]
        raise ValueError(f"HPACK index {index} is not in the table")

    def _evict(self) -> None:
        while sum(len(name) + len(value) + _ENTRY_OVERHEAD for name, value in self.dynamic) > self.max_size:
            self.dynamic.pop()

    def decode(self, block: bytes) -> list[Field]:
        """Decode one complete header block (the HEADERS fragment joined with its CONTINUATION fragments).

        Raises:
            ValueError: the block is truncated, an index is out of range, a size update exceeds the limit, or the
                Huffman data is invalid. The dynamic table may be left half-updated, so the instance is unusable
                after an error.
        """
        fields, at = [], 0
        while at < len(block):
            first = block[at]
            if first & 0x80:
                index, at = self._integer(block, at, 7)
                fields.append(Field(*self._entry(index), "indexed", "index", "index"))
                continue
            if first & 0xE0 == 0x20:
                size, at = self._integer(block, at, 5)
                if size > self.limit:
                    raise ValueError("dynamic table size update exceeds the limit")
                self.max_size = size
                self._evict()
                fields.append(Field("", str(size), "size-update", "index", "index"))
                continue
            form, prefix = (("incremental", 6) if first & 0x40 else
                            ("never", 4) if first & 0x10 else ("plain", 4))
            index, at = self._integer(block, at, prefix)
            if index:
                name, name_coding = self._entry(index)[0], "index"
            else:
                name, name_coding, at = self._string(block, at)
            value, value_coding, at = self._string(block, at)
            fields.append(Field(name, value, form, name_coding, value_coding))
            if form == "incremental":
                self.dynamic.insert(0, (name, value))
                self._evict()
        return fields
