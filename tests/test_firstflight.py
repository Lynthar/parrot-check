"""`firstflight` features from the collector's session sample shape; every incomplete case has an explicit value."""

from __future__ import annotations

from parrot_check.firstflight import REQUEST_SCOPED, features
from test_http2 import BROWSER, LIBRARY


def _sample(plaintext: bytes, sizes: list[int], **changes):
    records = [[22, 1700, 0], [20, 1, 0], [23, 53, 0]] + [[23, size + 17, size] for size in sizes]
    sample = {"records": records, "hello_records": 1, "plaintext": plaintext.hex(), "alpn": "h2",
              "version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "ended": "idle"}
    sample.update(changes)
    return sample


def test_h2_opening_in_one_record_versus_three():
    head = len(BROWSER) - 34
    whole = features(_sample(BROWSER, [len(BROWSER)]))
    parted = features(_sample(BROWSER, [24, head - 24, 34]))
    assert whole["tls.flight.pre"] == parted["tls.flight.pre"] == "ccs:1,enc:53"
    assert whole["tls.flight.split"] == "PREFACE+SETTINGS+WINDOW_UPDATE+HEADERS"
    assert whole["tls.flight.lead_sizes"] == "none"
    assert parted["tls.flight.split"] == "PREFACE | SETTINGS+WINDOW_UPDATE | HEADERS"
    assert parted["tls.flight.lead_sizes"] == f"41,{head - 24 + 17}"
    assert whole["h2.lead.settings"] == parted["h2.lead.settings"] and whole["h2.preface"] == "present"
    assert REQUEST_SCOPED <= set(whole)


def test_stack_level_differences_show_up_between_two_stacks():
    browser, library = features(_sample(BROWSER, [len(BROWSER)])), features(_sample(LIBRARY, [len(LIBRARY)]))
    assert {name for name in browser if browser[name] != library[name]} == {
        "h2.lead.settings", "h2.lead.window_update", "h2.request.flags", "h2.request.priority"}


def test_non_h2_plaintext_reports_the_first_application_record():
    found = features(_sample(b"\x00" * 40, [40]))
    assert found["h2.preface"] == "absent" and found["tls.flight.first_app"] == "57"
    assert "h2.lead.settings" not in found and found["tls.alpn"] == "h2"
    assert features(_sample(b"", []))["tls.flight.first_app"] == "none"


def test_incomplete_request_and_failed_handshake_are_explicit():
    partial = features(_sample(BROWSER[:60], [60]))
    assert partial["h2.preface"] == "present" and partial["h2.request"] == "incomplete"
    failed = features(_sample(b"", [], version=None, cipher=None, alpn=None, ended="tls-error:BAD_CERTIFICATE"))
    assert failed == {"session.ended": "tls-error", "tls.handshake": "failed"}


def test_hello_spanning_two_records_shifts_where_the_flight_starts():
    sample = _sample(BROWSER, [len(BROWSER)], hello_records=2)
    sample["records"].insert(1, [22, 300, 0])
    assert features(sample)["tls.flight.pre"] == "ccs:1,enc:53"
