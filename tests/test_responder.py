"""`responder` against the standard library TLS client over loopback: per-record observations, response script."""

from __future__ import annotations

import socket
import ssl
import threading

import pytest

from parrot_check.http2 import PREFACE, frames
from test_http2 import BLOCK, _frame, _settings
from parrot_check.clienthello import features as hello_features, parse
from parrot_check.responder import H2Responder, context, serve_once
from parrot_check.pki import certificate


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    work = tmp_path_factory.mktemp("pki")
    certificate(work, "ca", None)
    certificate(work, "leaf", "ca", hostname="lab.example")
    client = ssl.create_default_context(cafile=str(work / "ca.pem"))
    return context(str(work / "leaf.pem"), str(work / "leaf.key")), client


def _exchange(tls, writes, *, alpn=("h2",), script=None, idle=0.3):
    server_context, client_context = tls
    client_context.set_alpn_protocols(list(alpn))
    listener = socket.create_server(("127.0.0.1", 0))
    box = {}

    def serve():
        conn, _ = listener.accept()
        with conn:
            box["capture"] = serve_once(conn, server_context, script or H2Responder(b"<p>ok</p>", limit=1),
                                        timeout=5, idle=idle)
    thread = threading.Thread(target=serve)
    thread.start()
    received = bytearray()
    with socket.create_connection(listener.getsockname(), timeout=5) as sock:
        with client_context.wrap_socket(sock, server_hostname="lab.example") as secure:
            for data in writes:
                secure.sendall(data)
            secure.settimeout(2)
            try:
                while chunk := secure.recv(65536):
                    received += chunk
            except (socket.timeout, ssl.SSLError, OSError):
                pass
    thread.join()
    listener.close()
    return box["capture"], bytes(received)


REQUEST = _frame(1, 0x5, 1, BLOCK)


def test_capture_maps_each_record_to_its_plaintext(tls):
    opening = PREFACE + _settings((3, 100))
    capture, received = _exchange(tls, [opening, REQUEST])
    assert capture.ended == "script-done" and capture.alpn == "h2" and capture.version == "TLSv1.3"
    assert capture.plaintext == opening + REQUEST
    application = [(kind, plain) for kind, _, plain in capture.records if plain]
    assert application == [(23, len(opening)), (23, len(REQUEST))]
    # A TLS 1.3 application record is 17 bytes longer than its plaintext: 1-byte inner type plus 16-byte AEAD tag.
    assert [size - plain for _, size, plain in capture.records if plain] == [17, 17]
    assert hello_features(parse(capture.hello))["ext.0010"] == "h2"
    assert capture.records[0] == (22, len(capture.hello) - 5, 0)
    replied = frames(PREFACE + received)
    assert [(f.name, f.flags, f.stream) for f in replied] == [
        ("SETTINGS", 0, 0), ("SETTINGS", 1, 0), ("HEADERS", 4, 1), ("DATA", 1, 1), ("GOAWAY", 0, 0)]
    assert replied[3].payload == b"<p>ok</p>"


def test_server_stays_silent_until_the_first_request_is_complete(tls):
    capture, received = _exchange(tls, [PREFACE + _settings()])
    # The client got no bytes within two seconds and closed the connection itself.
    assert capture.ended == "peer-closed" and received == b"" and len(capture.plaintext) == len(PREFACE) + 9


def test_every_complete_request_is_answered_once_and_post_waits_for_its_body(tls):
    post = _frame(1, 0x4, 3, BLOCK) + _frame(0, 0x1, 3, b"body")
    capture, received = _exchange(tls, [PREFACE + _settings() + REQUEST, post[:len(post) - 13], post[-13:]],
                                  script=H2Responder(b"x", limit=8))
    assert capture.ended == "idle"
    answered = [f.stream for f in frames(PREFACE + received) if f.name == "DATA"]
    assert answered == [1, 3]


def test_non_h2_client_ends_the_script_without_a_reply(tls):
    capture, received = _exchange(tls, [b"GET / HTTP/1.1\r\nHost: lab.example\r\n\r\n"], alpn=("http/1.1",))
    assert capture.ended == "script-done" and capture.alpn == "http/1.1" and received == b""


def test_failed_handshake_is_reported_not_raised(tls):
    server_context, _ = tls
    listener = socket.create_server(("127.0.0.1", 0))
    box = {}

    def serve():
        conn, _ = listener.accept()
        with conn:
            box["capture"] = serve_once(conn, server_context, H2Responder(b""), timeout=2)
    thread = threading.Thread(target=serve)
    thread.start()
    with socket.create_connection(listener.getsockname(), timeout=5) as sock:
        sock.sendall(b"\x16\x03\x01\x00\x05hello")
        sock.settimeout(2)
        try:
            sock.recv(100)
        except OSError:
            pass
    thread.join()
    listener.close()
    assert box["capture"].ended.startswith("tls-error:") and box["capture"].plaintext == b""
