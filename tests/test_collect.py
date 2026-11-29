"""The parts of `collect` testable without real clients: config shapes, first-connection capture, sample file checks."""

from __future__ import annotations

import contextlib
import json
import socket
import threading

import pytest

from parrot_check.collect import SCHEMA, SNI, Arm, arms, collect, first_hello, validate, xray_config
from test_clienthello import chrome_like

KEY, ID = "k" * 43, "00000000-0000-4000-8000-000000000000"


def _config(security, network, fingerprint):
    return xray_config(4433, 1080, security=security, network=network, fingerprint=fingerprint,
                       public_key=KEY, client_id=ID)


def test_reality_vision_arm_is_a_plain_vision_client_behind_a_trigger_port():
    config = _config("reality", "tcp", "chrome")
    assert config["inbounds"] == [{"listen": "127.0.0.1", "port": 1080, "protocol": "dokodemo-door",
                                   "settings": {"address": "127.0.0.1", "port": 4433, "network": "tcp"}}]
    assert config["outbounds"] == [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 4433, "users": [
            {"id": ID, "flow": "xtls-rprx-vision", "encryption": "none"}]}]},
        "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
            "serverName": SNI, "publicKey": KEY, "shortId": "", "fingerprint": "chrome"}}}]


def test_other_arms_change_only_security_transport_and_fingerprint():
    base = _config("reality", "tcp", "chrome")
    for security, network, fingerprint in (("reality", "xhttp", "chrome"), ("tls", "tcp", "chrome"),
                                           ("tls", "xhttp", "chrome"), ("tls", "tcp", None)):
        config = _config(security, network, fingerprint)
        assert config["inbounds"] == base["inbounds"]
        stream = config["outbounds"][0]["streamSettings"]
        settings = stream["realitySettings" if security == "reality" else "tlsSettings"]
        assert (stream["network"], stream["security"], settings["serverName"]) == (network, security, SNI)
        assert settings.get("fingerprint") == fingerprint
        assert ("publicKey" in settings) == (security == "reality")
        assert "certificates" not in settings
        user = config["outbounds"][0]["settings"]["vnext"][0]["users"][0]
        assert ("xhttpSettings" in stream, "flow" in user) == (network == "xhttp", network != "xhttp")


def _client(payload: bytes, *, connect=True):
    @contextlib.contextmanager
    def start(port):
        def send():
            if connect:
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    sock.sendall(payload)
                    sock.settimeout(5)
                    with contextlib.suppress(OSError):
                        sock.recv(1)
        thread = threading.Thread(target=send)
        thread.start()
        try:
            yield
        finally:
            thread.join()
    return start


def test_first_hello_returns_the_complete_hello_even_when_split_across_writes():
    hello = chrome_like()

    @contextlib.contextmanager
    def start(port):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(hello[:700])
            sock.sendall(hello[700:])
            yield
    assert first_hello(start) == hello
    assert first_hello(_client(hello)) == hello


def test_first_hello_refuses_a_prefix_or_a_foreign_first_record(monkeypatch):
    monkeypatch.setattr("parrot_check.collect._TIMEOUT", 0.5)
    hello = chrome_like()
    for payload in (hello[:300], b"GET / HTTP/1.1\r\n\r\n"):
        with pytest.raises(RuntimeError):
            first_hello(_client(payload))
    with pytest.raises(RuntimeError):
        first_hello(_client(b"", connect=False))


def _document(**changes):
    arm = {"arm": "chromium/headful", "role": "reference", "version": "x 1", "binary_sha256": "0" * 64,
           "launch": {}, "samples": [chrome_like().hex(), chrome_like(payload=208).hex()]}
    document = {"schema": SCHEMA, "sni": SNI, "kind": "hello", "samples_per_arm": 2, "arms": [arm], "failures": []}
    document.update(changes)
    return document


def test_validate_accepts_complete_samples_only():
    validate(json.dumps(_document()))
    bad_arm = dict(_document()["arms"][0])
    for damage in ({"schema": SCHEMA + 1}, {"samples_per_arm": 3}, {"arms": []},
                   {"arms": [bad_arm | {"samples": [chrome_like().hex(), chrome_like().hex()[:-2]]}]},
                   {"kind": "other"}, {"failures": None},
                   {"arms": [bad_arm | {"role": "other"}]}, {"arms": [bad_arm | {"binary_sha256": "0" * 8}]},
                   {"arms": [bad_arm, bad_arm]}):
        with pytest.raises(ValueError):
            validate(json.dumps(_document(**damage)))


def test_session_documents_need_their_fields():
    session = {"records": [[22, 512, 0]], "hello_records": 1, "plaintext": "", "alpn": None, "version": None,
               "cipher": None,
               "ended": "tls-error:X"}
    arm = dict(_document()["arms"][0]) | {"samples": [session, session]}
    validate(json.dumps(_document(kind="session", arms=[arm])))
    with pytest.raises(ValueError):
        validate(json.dumps(_document(kind="session", arms=[arm | {"samples": [session, {"records": []}]}])))


def test_tls_arms_verify_against_the_given_ca_and_reality_config_is_untouched(tmp_path):
    trusted = xray_config(4433, 1080, security="tls", network="xhttp", fingerprint="chrome", public_key=KEY,
                          client_id=ID, trust=tmp_path / "ca.pem")
    assert trusted["outbounds"][0]["streamSettings"]["tlsSettings"]["certificates"] == [
        {"usage": "verify", "certificateFile": str(tmp_path / "ca.pem")}]
    assert xray_config(4433, 1080, security="reality", network="tcp", fingerprint="chrome", public_key=KEY,
                       client_id=ID, trust=tmp_path / "ca.pem") == _config("reality", "tcp", "chrome")


def test_arms_cover_every_chromium_version_and_only_the_named_one_gets_variants(tmp_path, monkeypatch):
    monkeypatch.setattr("parrot_check.collect.certificate_pins", lambda leaves: ["pin"])
    paths = dict(chromium={"133": tmp_path / "c133", "153": tmp_path / "c153"}, xray={"vX": tmp_path / "xray"},
                 curl=tmp_path / "curl", trust=tmp_path / "ca.pem", leaf=tmp_path / "leaf.pem")
    plain = [arm.name for arm in arms(**paths)]
    assert plain[:2] == ["chromium-133/headful", "chromium-153/headful"] and plain[-1] == "curl"
    assert [name for name in plain if name.startswith("xray-vX/")] == [
        "xray-vX/reality-tcp/chrome", "xray-vX/reality-xhttp/chrome", "xray-vX/tls-tcp/chrome",
        "xray-vX/tls-xhttp/chrome", "xray-vX/tls-tcp/unset"]
    full = arms(**paths, variants="153", headless_shell=tmp_path / "shell", playwright=True)
    assert [arm.name for arm in full][2:5] == ["chromium-153/headless-new", "chromium-153/headless-shell",
                                              "chromium-153/playwright"]
    assert {arm.role for arm in full} == {"reference", "mimic", "control"}
    assert next(arm for arm in full if arm.name.endswith("headless-shell")).binary == tmp_path / "shell"
    for bad in (dict(variants="999"), dict(playwright=True), dict(headless_shell=tmp_path / "shell")):
        with pytest.raises(ValueError):
            arms(**paths, **bad)


def test_collect_retries_a_missed_launch_and_records_it(monkeypatch, tmp_path):
    monkeypatch.setattr("parrot_check.collect._identity",
                        lambda binary: {"version": "x 1", "binary_sha256": "0" * 64})
    monkeypatch.setattr("parrot_check.collect._TIMEOUT", 0.3)
    hello, calls = chrome_like(), {"flaky": 0}

    def flaky(port):
        calls["flaky"] += 1
        return _client(hello, connect=calls["flaky"] != 1)(port)

    class _Session:
        records, hello, plaintext, alpn, version, cipher, ended = [(22, 5, 0)], b"", b"", None, None, None, "x"
    monkeypatch.setattr("parrot_check.collect.first_session", lambda start, context: _Session())
    arm = Arm("chromium-1/headful", "reference", tmp_path / "bin", {}, flaky)
    hellos, sessions = collect([arm], 2, {}, None)
    assert hellos["arms"][0]["samples"] == [hello.hex(), hello.hex()] and calls["flaky"] == 3
    assert hellos["failures"] == sessions["failures"] == [
        {"arm": "chromium-1/headful", "sample": 0, "kind": "hello",
         "error": "the client sent no complete ClientHello on its first connection"}]
    validate(json.dumps(hellos))
    dead = Arm("chromium-1/headful", "reference", tmp_path / "bin", {}, _client(b"", connect=False))
    with pytest.raises(RuntimeError, match="in 3 launches"):
        collect([dead], 1, {}, None)


def test_flat_outbound_carries_the_same_server_and_user():
    from parrot_check.collect import _flat
    nested = _config("tls", "xhttp", "chrome")
    server = nested["outbounds"][0]["settings"]["vnext"][0]
    flat = _flat(_config("tls", "xhttp", "chrome"))
    assert flat["outbounds"][0]["settings"] == {"address": server["address"], "port": server["port"],
                                                **server["users"][0]}
    assert flat["outbounds"][0]["streamSettings"] == nested["outbounds"][0]["streamSettings"]
    assert flat["inbounds"] == nested["inbounds"]
