"""`report`: controls fail closed and verdicts reach the tables; checked-in tables recompute exactly from samples."""

from __future__ import annotations

import random

import pytest

from parrot_check import report
from parrot_check.collect import SCHEMA, SNI
from test_http2 import BROWSER, LIBRARY
from test_clienthello import chrome_like
from parrot_check.report import base_arm, build, comparison, plan, render

BASE = base_arm("158")

ORDER = [0x0000, 0x000A, 0x0010, 0x002B, 0x0033, 0xFE0D, 0xFF01]


def _chrome(rng, **options):
    order = list(ORDER)
    rng.shuffle(order)
    grease = tuple(rng.choice([0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A]) for _ in range(5))
    if grease[1] == grease[4]:
        grease = grease[:4] + (grease[4] ^ 0x1010,)
    return chrome_like(order=order, grease=grease, payload=rng.choice([144, 176, 208, 240]), **options).hex()


def _arm(name, role, payloads):
    return {"arm": name, "role": role, "version": f"{name} 1", "binary_sha256": "0" * 64, "launch": {},
            "samples": payloads}


def _document(mimic=None, control=None, count=30, seed=3):
    rng = random.Random(seed)
    base = [_chrome(rng) for _ in range(count)]
    fixed = chrome_like(order=ORDER, payload=144).hex()
    arms = [_arm(BASE, "reference", base),
            _arm(base_arm("133"), "reference", [_chrome(rng) for _ in range(count)]),
            _arm("xray-vX/tls-tcp/chrome", "mimic", mimic or [fixed] * count),
            _arm("curl", "control", control or [chrome_like(order=[0x0000, 0x0010]).hex()] * count)]
    return {"schema": SCHEMA, "sni": SNI, "kind": "hello", "samples_per_arm": count, "started": "s",
            "finished": "f", "arms": arms, "failures": []}


def test_plan_puts_both_controls_first_and_compares_everything_to_the_base():
    pairs = plan(_document(), "158", {"vX": "133"})
    assert [(kind, reference.split("[")[0]) for kind, _, _, reference, _ in pairs] == [
        ("negative-control", BASE), ("negative-control", base_arm("133")), ("positive-control", BASE),
        ("reference", BASE), ("mimic", BASE), ("mimic-same-version", base_arm("133"))]
    assert len(pairs[0][2]) == len(pairs[0][4]) == 15
    # Without a same-version mapping everything is compared with the current base, and only the base is split.
    assert [kind for kind, *_ in plan(_document(), "158", {})] == [
        "negative-control", "positive-control", "reference", "mimic"]
    with pytest.raises(ValueError):
        plan(_document(), "999", {})
    with pytest.raises(ValueError):
        plan(_document(), "158", {"vX": "120"})


def test_mimic_that_freezes_what_chrome_varies_is_reported_per_field():
    detail, digest = build(_document(), "158", {"vX": "133"})
    rows = {row["field"]: row for row in detail if row["kind"] == "mimic"}
    assert rows["ext.order"]["verdict"] == "mimic-fixed" and float(rows["ext.order"]["p"]) < 1e-10
    assert rows["ext.fe0d.payload"]["verdict"] == "mimic-fixed"
    assert rows["ext.order.fixed"]["verdict"] == "differs"
    assert rows["ciphers"]["verdict"] == "same" and rows["ciphers"]["p"] == ""
    assert rows["ext.0033"]["extension"] == "key_share" and rows["ext.GREASE.0"]["extension"] == ""
    summary = {row["kind"]: row for row in digest if row["reference"] in (BASE, f"{BASE}[odd runs]")}
    assert summary["mimic"]["fields"] == len(rows) == sum(summary["mimic"][v] for v in report.VERDICTS)
    again = next(row for row in digest if row["kind"] == "mimic-same-version")
    assert again["reference"] == base_arm("133") and again["mimic-fixed"] >= 2
    assert not any(summary["negative-control"][v] for v in ("differs", "ref-fixed", "mimic-fixed", "dist-differs"))
    assert summary["positive-control"]["differs"] >= 1


def test_faithful_mimic_reports_no_difference():
    rng = random.Random(99)
    detail, _ = build(_document(mimic=[_chrome(rng) for _ in range(30)]), "158", {"vX": "133"})
    assert {row["verdict"] for row in detail if row["kind"].startswith("mimic")} <= {"same", "undetected"}


def test_controls_fail_closed():
    rng = random.Random(5)
    with pytest.raises(ValueError, match="positive control"):
        build(_document(control=[_chrome(rng) for _ in range(30)]), "158", {})
    document = _document()
    # The base arm's odd and even halves differ by one extension: each half is constant, and the halves differ.
    document["arms"][0]["samples"] = [chrome_like(order=ORDER).hex(), chrome_like(order=ORDER[:-1]).hex()] * 15
    with pytest.raises(ValueError, match="negative control"):
        build(document, "158", {})
    document = _document()
    # A same-version base arm that fails its own split also blocks the tables.
    document["arms"][1]["samples"] = [chrome_like(order=ORDER).hex(), chrome_like(order=ORDER[:-1]).hex()] * 15
    build(document, "158", {})
    with pytest.raises(ValueError, match="chromium-133/headful split in half"):
        build(document, "158", {"vX": "133"})
    document = _document()
    document["arms"][3]["role"] = "mimic"
    with pytest.raises(ValueError, match="control arm"):
        build(document, "158", {})


def test_render_puts_provenance_in_both_headers():
    detail, digest = render(_document(), "ab" * 32, "158", {"vX": "133", "vY": "155"})
    for table in (detail, digest):
        head = table.splitlines()[:4]
        assert "hello sha256 " + "ab" * 32 in head[0] and "30 per arm" in head[0] and "0 relaunches" in head[0]
        assert head[1].startswith("# clients ") and " sha256 " in head[1]
        assert head[2] == "# compare base=158 same=vX:133,vY:155"
        assert comparison(head[2]) == ("158", {"vX": "133", "vY": "155"})
    assert comparison("# compare base=158 same=") == ("158", {})
    assert detail.splitlines()[4].split("\t")[:4] == ["kind", "subject", "reference", "field"]


def _session(plaintext, sizes):
    records = [[22, 1700, 0], [20, 1, 0], [23, 53, 0]] + [[23, size + 17, size] for size in sizes]
    return {"records": records, "hello_records": 1, "plaintext": plaintext.hex(), "alpn": "h2",
            "version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "ended": "idle"}


def test_session_samples_keep_request_scoped_fields_out_of_the_summary():
    head = len(BROWSER) - 34
    arms = [_arm(BASE, "reference", [_session(BROWSER, [len(BROWSER)])] * 6),
            _arm("xray-vX/tls-xhttp/chrome", "mimic", [_session(LIBRARY, [24, len(LIBRARY) - 24])] * 6),
            _arm("curl", "control", [_session(BROWSER, [24, head - 24, 34])] * 6)]
    document = {"schema": SCHEMA, "sni": SNI, "kind": "session", "samples_per_arm": 6, "started": "s",
                "finished": "f", "arms": arms, "failures": []}
    detail, digest = build(document, "158", {})
    rows = {row["field"]: row for row in detail if row["kind"] == "mimic"}
    assert rows["h2.request.flags"]["scope"] == "request" and rows["h2.request.flags"]["verdict"] == "differs"
    assert rows["h2.lead.settings"]["scope"] == "stack" and rows["h2.lead.settings"]["verdict"] == "differs"
    assert rows["tls.flight.split"]["verdict"] == "differs" and rows["h2.request.pseudo"]["verdict"] == "same"
    mimic = next(row for row in digest if row["kind"] == "mimic")
    assert mimic["fields"] == len(rows) - 3
    assert mimic["differs"] == sum(row["verdict"] == "differs" and row["scope"] == "stack" for row in rows.values())

