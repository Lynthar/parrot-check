"""`hpack` against RFC 7541 Appendix C; expected values are copied from the RFC text, not computed by the decoder."""

from __future__ import annotations

import pytest

from parrot_check.hpack import Decoder, Field, huffman_decode

EXAMPLE = [(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "www.example.com")]
SECURE = [(":method", "GET"), (":scheme", "https"), (":path", "/index.html"),
          (":authority", "www.example.com"), ("custom-key", "custom-value")]
DATE = ("date", "Mon, 21 Oct 2013 20:13:21 GMT")
MOVED = [(":status", "302"), ("cache-control", "private"), DATE, ("location", "https://www.example.com")]
COOKIE = ("set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1")
FINAL = [(":status", "200"), ("cache-control", "private"), ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
         ("location", "https://www.example.com"), ("content-encoding", "gzip"), COOKIE]

# Appendix C.3 (requests, no Huffman), C.4 (requests, Huffman), C.5 and C.6 (responses, table size 256, evictions).
REQUESTS = {
    "C.3": ["828684410f7777772e6578616d706c652e636f6d", "828684be58086e6f2d6361636865",
            "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565"],
    "C.4": ["828684418cf1e3c2e5f23a6ba0ab90f4ff", "828684be5886a8eb10649cbf",
            "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"],
}
RESPONSES = {
    "C.5": ["4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d54"
            "6e1768747470733a2f2f7777772e6578616d706c652e636f6d", "4803333037c1c0bf",
            "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f"
            "3d4153444a4b48514b425a584f5157454f50495541585157454f49553b206d61782d6167653d333630303b2076"
            "657273696f6e3d31"],
    "C.6": ["488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b"
            "97c8e9ae82ae43d3", "4883640effc1c0bf",
            "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdf"
            "cd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007"],
}


def _pairs(fields):
    return [(field.name, field.value) for field in fields]


@pytest.mark.parametrize("section", sorted(REQUESTS))
def test_request_examples_share_one_dynamic_table(section):
    decoder = Decoder()
    first, second, third = (decoder.decode(bytes.fromhex(block)) for block in REQUESTS[section])
    assert _pairs(first) == EXAMPLE
    assert _pairs(second) == EXAMPLE + [("cache-control", "no-cache")]
    assert _pairs(third) == SECURE
    assert decoder.dynamic == [("custom-key", "custom-value"), ("cache-control", "no-cache"),
                               (":authority", "www.example.com")]
    coding = "huffman" if section == "C.4" else "raw"
    assert first[0] == Field(":method", "GET", "indexed", "index", "index")
    assert first[3] == Field(":authority", "www.example.com", "incremental", "index", coding)
    assert second[3].form == "indexed" and third[4] == Field("custom-key", "custom-value", "incremental",
                                                             coding, coding)


@pytest.mark.parametrize("section", sorted(RESPONSES))
def test_response_examples_evict_at_256_octets(section):
    decoder = Decoder(max_size=256)
    first, second, third = (decoder.decode(bytes.fromhex(block)) for block in RESPONSES[section])
    assert _pairs(first) == MOVED
    assert _pairs(second) == [(":status", "307")] + MOVED[1:]
    assert _pairs(third) == FINAL
    assert decoder.dynamic == [COOKIE, ("content-encoding", "gzip"), ("date", "Mon, 21 Oct 2013 20:13:22 GMT")]


def test_literal_forms_and_integer_examples_from_appendix_c():
    # C.2.2 literal without indexing, C.2.3 literal never indexed, C.1.2 the integer 1337 with a 5-bit prefix.
    assert Decoder().decode(bytes.fromhex("040c2f73616d706c652f70617468")) == [
        Field(":path", "/sample/path", "plain", "index", "raw")]
    decoder = Decoder()
    assert decoder.decode(bytes.fromhex("100870617373776f726406736563726574")) == [
        Field("password", "secret", "never", "raw", "raw")]
    assert decoder.dynamic == []
    assert Decoder()._integer(bytes.fromhex("1f9a0a"), 0, 5) == (1337, 3)


def test_size_update_is_reported_and_bounded():
    decoder = Decoder()
    assert decoder.decode(bytes.fromhex("3f e1 1f".replace(" ", ""))) == [
        Field("", "4096", "size-update", "index", "index")]
    assert Decoder().decode(b"\x20")[0].value == "0"
    with pytest.raises(ValueError):
        Decoder(max_size=100).decode(bytes.fromhex("3fe11f"))


@pytest.mark.parametrize("block", ["80", "ff", "be", "41", "418c", "4105", "0085f2b24a84"])
def test_malformed_blocks_are_rejected(block):
    with pytest.raises(ValueError):
        Decoder().decode(bytes.fromhex(block))


def test_huffman_padding_rules():
    assert huffman_decode(bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff")) == b"www.example.com"
    for bad in ("f1e3c2e5f23a6ba0ab90f4fe",      # padding bits are not all 1
                "f1e3c2e5f23a6ba0ab90f4ffff",    # padding of one octet or more
                "3fffffff"):                     # the 30-bit EOS plus two padding bits
        with pytest.raises(ValueError):
            huffman_decode(bytes.fromhex(bad))
