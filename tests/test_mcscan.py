"""`mcscan` without a real server: config shape, allowed hosts, signatures and verdicts, headers, documented config."""

from __future__ import annotations

import json
import pathlib

import pytest

from parrot_check.minecraft import probes
from parrot_check.mcscan import BASE, differences, outbound_hosts, render, signatures, xmc_config

NAMES = [probe.name for probe in probes()]


def _round(**overrides):
    rows = []
    for name in NAMES:
        row = {"probe": name, "stage": "observe", "close_kind": "fin", "wait_s": 0, "response": "", "response_bytes": 0,
               "error": None, "total_s": 0}
        row.update(overrides.get(name.replace("-", "_"), {}))
        rows.append(row)
    return rows


def _document(target, rounds, **extra):
    entry = {"target": target, "identity": f"{target} 1", "network": "n", "rounds": rounds, **extra}
    return {"schema": 1, "started": "s", "observe": 75.0, "targets": [entry]}


VANILLA = _document(BASE, [_round(half_open={"wait_s": 30}, status={"response": "0x00 {}", "response_bytes": 4})] * 3,
                    outbound_hosts=["api.minecraftservices.com"], properties={})


def test_xmc_config_is_password_mode_on_raw_with_one_profile():
    config = xmc_config(25566, "p" * 16)
    stream = config["inbounds"][0]["streamSettings"]
    mask, = stream["finalmask"]["tcp"]
    assert (stream["network"], mask["type"], mask["settings"]["password"]) == ("raw", "xmc", "p" * 16)
    assert config["inbounds"][0]["listen"] == "127.0.0.1" and len(mask["settings"]["profiles"]) == 1
    assert "yggdrasil" not in mask["settings"]


def test_outbound_hosts_are_listed_and_strangers_refused():
    line = '"server_name (0)": {\n type=host_name (0), value={}\n'
    log = "".join(line.replace("{}", name) for name in ("api.minecraftservices.com", "sessionserver.mojang.com",
                                                         "api.minecraftservices.com)"))
    assert outbound_hosts(log) == ["api.minecraftservices.com", "sessionserver.mojang.com"]
    assert outbound_hosts("no handshakes here") == []
    for stranger in ("example.com", "notmojang.com", "minecraftservices.com.evil.example"):
        with pytest.raises(ValueError):
            outbound_hosts(log + line.replace("{}", stranger))


def test_differences_name_what_differs_per_probe():
    subject = _document("xmc-pr", [_round(half_open={"wait_s": 60},
                                          status={"response": "0x00 {x}", "response_bytes": 5},
                                          legacy_ping={"close_kind": "open", "wait_s": None})] * 3,
                        binary_sha256="0" * 64)
    rows = {row["probe"]: row for row in differences(signatures([VANILLA, subject]))}
    assert (rows["half-open"]["verdict"], rows["half-open"]["differs_in"]) == ("differs", "wait")
    assert (rows["status"]["verdict"], rows["status"]["differs_in"]) == ("differs", "response")
    assert (rows["legacy-ping"]["verdict"], rows["legacy-ping"]["differs_in"]) == ("differs", "close,wait")
    assert rows["legacy-ping"]["reference"] == "fin@0s " and rows["legacy-ping"]["observed"] == "open@-s "
    assert rows["transfer"]["verdict"] == "same" and len(rows) == len(NAMES)
    assert all(row["subject"] == "xmc-pr" for row in rows.values())


def test_unstable_or_unobserved_cells_get_no_verdict():
    flaky = [_round(), _round(status={"close_kind": "rst"}), _round()]
    failed = [_round(login={"stage": "connect", "close_kind": "error"})] * 3
    table = signatures([VANILLA, _document("a", flaky, binary_sha256="0" * 64),
                        _document("b", failed, binary_sha256="0" * 64)])
    assert table["a"]["status"]["stable"] == "no" and table["b"]["login"]["stable"] == "n/a"
    assert table["a"]["login"]["stable"] == "yes" and table["a"]["status"]["runs"] == 3
    verdicts = {(row["subject"], row["probe"]): row["verdict"] for row in differences(table)}
    assert verdicts[("a", "status")] == "unstable" and verdicts[("b", "login")] == "unstable"
    assert verdicts[("a", "login")] == "same"


def test_render_headers_name_the_observations_and_the_targets():
    subject = _document("xmc-main", [_round()] * 3, binary_sha256="ab" * 32)
    signature, difference = render([VANILLA, subject], ["d1", "d2"])
    head = signature.splitlines()[:3]
    assert head[0] == "# observations sha256 d1 d2"
    assert head[1].startswith("# targets vanilla: ") and "xmc-main: " in head[1] and "sha256 " + "ab" * 6 in head[1]
    assert "api.minecraftservices.com" in head[2] and "75s" in head[2]
    assert signature.splitlines()[3].split("\t")[:2] == ["target", "probe"]
    assert len(signature.splitlines()) == 4 + 2 * len(NAMES) and len(difference.splitlines()) == 4 + len(NAMES)
    with pytest.raises(ValueError):
        render([subject], ["d"])
    with pytest.raises(ValueError, match="share a label"):
        render([VANILLA, subject, subject], ["d1", "d2", "d3"])


def test_documented_server_config_is_the_generator_output():
    stand_in = pathlib.Path(__file__).parent / "data" / "xmc-server.json"
    assert json.loads(stand_in.read_text(encoding="utf-8")) == xmc_config(25565, "<random per run>")
