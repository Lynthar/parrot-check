"""Record the first connection of real browsers and proxy clients, one fresh process per sample, as sample files.

Each fresh process yields one sample of one kind: `hello` is the ClientHello sent to a bare listener (closed as
soon as the hello is complete, so the handshake never finishes); `session` is the first records and plaintext
sent to a scripted TLS/HTTP2 server after a full handshake.

Usage (run from the repository root; the script itself uses `unshare` to enter a network namespace with no
route out before it starts):

    python3 -m parrot_check.collect \\
        --out DIR --samples 30 --chromium 133=<chrome> --chromium 153=<chrome> --chromium 158=<chrome> \\
        --variants 153 --headless-shell <chrome-headless-shell> --playwright \\
        --xray v26.10.31=<xray> --xray main-ded8443=<xray>

Each `--chromium LABEL=PATH` adds one arm, launched directly and headful. `--variants` names one of those
versions and also collects its headless form; `--headless-shell` and `--playwright` add one more arm each. The
latter needs Playwright installed for this interpreter and launches the `--variants` binary with Playwright's
default arguments.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import functools
import hashlib
import json
import os
import pathlib
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, ContextManager

from .clienthello import features, parse
from .output import publish_text
from .pki import certificate, certificate_pins
from .responder import Capture, H2Responder, context, serve_once
from .tlsrecord import handshake_complete, recv_handshake

__all__ = ["SNI", "SCHEMA", "PAGE", "Arm", "arms", "xray_config", "first_hello", "first_session", "collect",
           "validate", "isolated"]

SNI = "lab.example"
SCHEMA = 2
# After the navigation loads this page, the browser sends one GET and one POST on the same connection.
PAGE = (b"<!doctype html><title>e2</title><script>fetch('/e2/get').then(()=>"
        b"fetch('/e2/post',{method:'POST',body:'x'.repeat(64)}))</script>")
_TIMEOUT = 20.0
_RECV_CAP = 65536
# About 0.1 s after startup the browser rebuilds its certificate verifier and reconnects every open connection, so
# the start page is a data: page that waits this many milliseconds; the sampled first connection comes after that.
_SETTLE_MS = 2000
# At most this many client launches per sample; every failed launch is recorded in the sample file, not dropped.
_ATTEMPTS = 3
# Chromium in a namespace with only lo thinks it is offline and never connects; give it an addressed dummy interface.
_TOPOLOGY = ("ip link set lo up && ip link add cli0 type dummy && ip addr add 10.77.1.1/24 dev cli0"
             ' && ip link set cli0 up && exec "$@"')
_XRAY_SHAPES = (("reality", "tcp", "chrome"), ("reality", "xhttp", "chrome"), ("tls", "tcp", "chrome"),
                ("tls", "xhttp", "chrome"), ("tls", "tcp", None))


@dataclass(frozen=True)
class Arm:
    """One client launched one way. role is reference (the real client), mimic, or control."""

    name: str
    role: str
    binary: pathlib.Path
    launch: dict
    start: Callable[[int], ContextManager[None]]


def isolated() -> dict:
    """Check that this network namespace has only lo and cli0 and no default route, then wait for IPv6 DAD.

    Raises:
        RuntimeError: the interfaces or routes are wrong. Browsers connect to the Internet on their own after
            startup, so collecting with a default route would let traffic leave this machine.
    """
    names = {name for _, name in socket.if_nameindex()}
    if names != {"lo", "cli0"}:
        raise RuntimeError(f"expected a network namespace with only lo and cli0, found {sorted(names)}")
    for family in ("-4", "-6"):
        routes = subprocess.run(["ip", "-j", family, "route", "show", "table", "all", "default"],
                                capture_output=True, text=True, check=True)
        if json.loads(routes.stdout or "[]"):
            raise RuntimeError("the namespace has a default route")
    deadline = time.monotonic() + 10
    # Chromium started before DAD finishes reports ERR_NETWORK_CHANGED and abandons the navigation.
    while subprocess.run(["ip", "-6", "addr", "show", "tentative"], capture_output=True, text=True,
                         check=True).stdout.strip():
        if time.monotonic() > deadline:
            raise RuntimeError("IPv6 addresses did not finish DAD in time")
        time.sleep(0.1)
    return {"interfaces": sorted(names), "default_routes": 0}


@contextlib.contextmanager
def _process(argv: list[str], **environment: str):
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True,
                            env={**os.environ, **environment})
    try:
        yield proc
    finally:
        # Browsers leave child processes behind; signal the whole process group, and KILL it if TERM is not enough.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()


def xray_config(port: int, trigger: int, *, security: str, network: str, fingerprint: str | None,
                public_key: str, client_id: str, trust: pathlib.Path | None = None) -> dict:
    """Xray client config: dokodemo-door in (a knock on `trigger` starts one outbound connection), VLESS out to `port`.

    Arms differ only in security, transport and fingerprint. `trust` is the CA that TLS arms verify the server
    certificate with; REALITY configs never include it.
    """
    outbound = {"protocol": "vless",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": port, "users": [
                    {"id": client_id, "flow": "xtls-rprx-vision", "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                    "serverName": SNI, "publicKey": public_key, "shortId": "", "fingerprint": "chrome"}}}
    config = {"log": {"loglevel": "warning"},
              "inbounds": [{"listen": "127.0.0.1", "port": trigger, "protocol": "dokodemo-door",
                            "settings": {"address": "127.0.0.1", "port": port, "network": "tcp"}}],
              "outbounds": [outbound]}
    settings = (dict(outbound["streamSettings"]["realitySettings"]) if security == "reality"
                else {"serverName": SNI})
    settings.pop("fingerprint", None)
    if fingerprint is not None:
        settings["fingerprint"] = fingerprint
    if security == "tls" and trust is not None:
        settings["certificates"] = [{"usage": "verify", "certificateFile": str(trust)}]
    stream = {"network": network, "security": security,
              "realitySettings" if security == "reality" else "tlsSettings": settings}
    if network == "xhttp":
        stream["xhttpSettings"] = {"path": "/"}
        del outbound["settings"]["vnext"][0]["users"][0]["flow"]
    outbound["streamSettings"] = stream
    return config


def _flat(config: dict) -> dict:
    """Flatten the outbound's `vnext` form into the form with `address`/`port`/`id` side by side, same content."""
    outbound = config["outbounds"][0]
    server = outbound["settings"]["vnext"][0]
    outbound["settings"] = {"address": server["address"], "port": server["port"], **server["users"][0]}
    return config


@functools.lru_cache(maxsize=None)
def _needs_flat(binary: pathlib.Path) -> bool:
    """Whether this Xray binary rejects the `vnext` form. Configs are flattened only for binaries that reject it.

    Raises:
        RuntimeError: the binary accepts neither form.
    """
    for flat in (False, True):
        config = xray_config(1, 2, security="reality", network="tcp", fingerprint="chrome",
                             public_key="k" * 43, client_id=str(uuid.UUID(int=1)))
        with tempfile.TemporaryDirectory() as work:
            path = pathlib.Path(work) / "probe.json"
            path.write_text(json.dumps(_flat(config) if flat else config), encoding="utf-8")
            tested = subprocess.run([str(binary), "run", "-test", "-c", str(path)], capture_output=True,
                                    stdin=subprocess.DEVNULL, timeout=30)
        if tested.returncode == 0:
            return flat
    raise RuntimeError(f"{binary} accepts neither outbound form")


def _browser(binary: pathlib.Path, flags: list[str], pin: str) -> tuple[dict, Callable]:
    def page(port: str) -> str:
        return ("data:text/html,<script>setTimeout(function(){location.replace("
                f"'https://{SNI}:{port}/')}},{_SETTLE_MS})</script>")
    template = [binary.name, "--user-data-dir=<fresh temporary directory>", "--no-first-run",
                "--no-default-browser-check", "--no-sandbox",
                f"--host-resolver-rules=MAP {SNI} 127.0.0.1, MAP * ~NOTFOUND",
                "--ignore-certificate-errors-spki-list=<leaf certificate of this run>", *flags, page("<port>")]

    @contextlib.contextmanager
    def start(port: int):
        with tempfile.TemporaryDirectory() as profile:
            argv = [str(binary), f"--user-data-dir={profile}", *template[2:6],
                    f"--ignore-certificate-errors-spki-list={pin}", *flags, page(str(port))]
            with _process(argv):
                yield
    return {"argv": template}, start


def _playwright(binary: pathlib.Path, pin: str) -> tuple[dict, Callable]:
    def flags(exception: str) -> list[str]:
        return ["--no-proxy-server", f"--ignore-certificate-errors-spki-list={exception}",
                f"--host-resolver-rules=MAP {SNI} 127.0.0.1, MAP * ~NOTFOUND"]

    @contextlib.contextmanager
    def start(port: int):
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=str(binary), headless=False, args=flags(pin))
            try:
                page = browser.new_context(service_workers="block").new_page()
                # Navigating to a bare listener always fails; the bytes needed are sent before it does.
                with contextlib.suppress(Exception):
                    page.goto(f"https://{SNI}:{port}/", timeout=_TIMEOUT * 1000)
                with contextlib.suppress(Exception):
                    page.wait_for_timeout(1500)
                yield
            finally:
                browser.close()
    return {"driver": "playwright chromium.launch(headless=False)", "args": flags("<leaf certificate of this run>"),
            "context": {"service_workers": "block"}}, start


@contextlib.contextmanager
def _knock(port: int, deadline: float):
    """Knock on the Xray inbound and hold that connection open.

    Closing the inbound makes Xray cancel the outbound, and the handshake and requests that follow never happen.
    """
    while True:
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=1.0)
            break
        except OSError:
            if time.monotonic() > deadline:
                raise RuntimeError("could not connect to the Xray inbound port") from None
            time.sleep(0.2)
    with sock:
        sock.sendall(b"\x00")
        yield


def _xray(binary: pathlib.Path, security: str, network: str, fingerprint: str | None,
          trust: pathlib.Path) -> tuple[dict, Callable]:
    public_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    client_id = str(uuid.uuid4())

    @contextlib.contextmanager
    def start(port: int):
        with socket.socket() as spare:
            spare.bind(("127.0.0.1", 0))
            trigger = spare.getsockname()[1]
        config = xray_config(port, trigger, security=security, network=network, fingerprint=fingerprint,
                             public_key=public_key, client_id=client_id, trust=trust)
        if _needs_flat(binary):
            config = _flat(config)
        with tempfile.TemporaryDirectory() as work:
            path = pathlib.Path(work) / "client.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            # Xray falls back to the system trust store when REALITY auth fails, so SSL_CERT_FILE must name this CA.
            with _process([str(binary), "run", "-c", str(path)], SSL_CERT_FILE=str(trust)):
                with _knock(trigger, time.monotonic() + _TIMEOUT):
                    yield
    stream = xray_config(0, 0, security=security, network=network, fingerprint=fingerprint,
                         public_key="<random per run>", client_id="<random per run>",
                         trust=pathlib.Path("<CA of this run>"))["outbounds"][0]["streamSettings"]
    return {"streamSettings": stream, "env": {"SSL_CERT_FILE": "<CA of this run>"},
            "outbound": "written with vnext; flattened to address/port/id for binaries that reject vnext"}, start


def _curl(binary: pathlib.Path) -> tuple[dict, Callable]:
    template = [binary.name, "-sk", "--http2", "--max-time", "5", "--connect-to", f"{SNI}:443:127.0.0.1:<port>",
                f"https://{SNI}/"]

    @contextlib.contextmanager
    def start(port: int):
        with _process([str(binary), *template[1:5], "--connect-to", f"{SNI}:443:127.0.0.1:{port}", template[-1]]):
            yield
    return {"argv": template}, start


def arms(*, chromium: dict[str, pathlib.Path], xray: dict[str, pathlib.Path], curl: pathlib.Path,
         trust: pathlib.Path, leaf: pathlib.Path, variants: str | None = None,
         headless_shell: pathlib.Path | None = None, playwright: bool = False) -> list[Arm]:
    """All arms collected in this run.

    Arm names go into the sample files and result tables, so renaming an arm turns it into a different subject.

    Args:
        chromium: each version gets one arm, launched directly and headful.
        variants: the `chromium` version that also gets the headless forms.
        trust: this run's CA certificate; the Xray arms verify the server against it.
        leaf: the leaf certificate presented by the scripted server.

    Raises:
        ValueError: `variants` is not in `chromium`, or headless forms are requested without naming a version.
    """
    if (variants is None and (headless_shell is not None or playwright)) or (
            variants is not None and variants not in chromium):
        raise ValueError("headless forms need variants to name one of the given Chromium versions")
    pin, = certificate_pins([leaf])
    found = [Arm(f"chromium-{label}/headful", "reference", binary, *_browser(binary, [], pin))
             for label, binary in chromium.items()]
    if variants is not None:
        binary = chromium[variants]
        found.append(Arm(f"chromium-{variants}/headless-new", "reference", binary,
                         *_browser(binary, ["--headless=new"], pin)))
        if headless_shell is not None:
            found.append(Arm(f"chromium-{variants}/headless-shell", "reference", headless_shell,
                             *_browser(headless_shell, [], pin)))
        if playwright:
            found.append(Arm(f"chromium-{variants}/playwright", "reference", binary, *_playwright(binary, pin)))
    for label, binary in xray.items():
        for security, network, fingerprint in _XRAY_SHAPES:
            name = f"xray-{label}/{security}-{network}/{fingerprint or 'unset'}"
            found.append(Arm(name, "mimic", binary, *_xray(binary, security, network, fingerprint, trust)))
    found.append(Arm("curl", "control", curl, *_curl(curl)))
    return found


def _listen() -> socket.socket:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    return listener


def first_hello(start: Callable[[int], ContextManager[None]]) -> bytes:
    """Open a bare listener, launch a fresh client with `start(port)`, and return its first connection's ClientHello.

    Raises:
        RuntimeError: the client did not connect, or its first connection did not carry one complete ClientHello.
    """
    listener, box = _listen(), {}

    def accept() -> None:
        listener.settimeout(_TIMEOUT)
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(_TIMEOUT)
            try:
                first = recv_handshake(conn, _RECV_CAP)
                if handshake_complete(first):
                    box["payload"] = first
            except (OSError, ValueError):
                return
    thread = threading.Thread(target=accept)
    thread.start()
    try:
        with start(listener.getsockname()[1]):
            thread.join(_TIMEOUT + 1)
    finally:
        thread.join(_TIMEOUT + 1)
        listener.close()
    if "payload" not in box:
        raise RuntimeError("the client sent no complete ClientHello on its first connection")
    return box["payload"]


def first_session(start: Callable[[int], ContextManager[None]], tls_context) -> Capture:
    """Start the scripted server, launch a fresh client with `start(port)`, and return what its first connection showed.

    Raises:
        RuntimeError: the client never connected. A failed handshake after connecting does not raise; it is
            reported in `ended` of the result.
    """
    listener, box = _listen(), {}

    def serve() -> None:
        listener.settimeout(_TIMEOUT)
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn:
            box["capture"] = serve_once(conn, tls_context, H2Responder(PAGE), timeout=_TIMEOUT)
    thread = threading.Thread(target=serve)
    thread.start()
    try:
        with start(listener.getsockname()[1]):
            thread.join(2 * _TIMEOUT + 5)
    finally:
        thread.join(2 * _TIMEOUT + 5)
        listener.close()
    if "capture" not in box:
        raise RuntimeError("the client did not connect to the scripted server")
    return box["capture"]


def _identity(binary: pathlib.Path) -> dict:
    argument = "version" if binary.name.startswith("xray") else "--version"
    shown = subprocess.run([str(binary), argument], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL)
    lines = shown.stdout.strip().splitlines()
    if shown.returncode or not lines:
        raise RuntimeError(f"{binary} does not report its version")
    return {"version": lines[0].strip(), "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}


def collect(selected: list[Arm], samples: int, namespace: dict, tls_context,
            log=lambda text: None) -> tuple[dict, dict]:
    """Collect `samples` samples of each kind per arm, arms taking turns. Returns (hello document, session document).

    Arms take turns so that any drift in host state during collection spreads over all arms instead of becoming
    a difference between them. A launch that yields no sample is retried with a fresh client, and every miss is
    recorded in `failures` of both documents.

    Raises:
        RuntimeError: `_ATTEMPTS` launches in a row yield nothing for the same sample.
    """
    identities = {arm.binary: _identity(arm.binary) for arm in selected}
    hellos: dict[str, list] = {arm.name: [] for arm in selected}
    sessions: dict[str, list] = {arm.name: [] for arm in selected}
    failures: list[dict] = []
    started = datetime.now(timezone.utc)

    def attempt(arm: Arm, index: int, kind: str, capture):
        for tries in range(_ATTEMPTS):
            try:
                return capture()
            except RuntimeError as error:
                failures.append({"arm": arm.name, "sample": index, "kind": kind, "error": str(error)})
                if tries == _ATTEMPTS - 1:
                    raise RuntimeError(f"{arm.name}: {kind} sample {index + 1} not collected in {_ATTEMPTS} launches: "
                                       f"{error}") from error

    for index in range(samples):
        for arm in selected:
            hellos[arm.name].append(attempt(arm, index, "hello", lambda: first_hello(arm.start)).hex())
            seen = attempt(arm, index, "session", lambda: first_session(arm.start, tls_context))
            hello_records, at = 0, 0
            while at < len(seen.hello):
                hello_records, at = hello_records + 1, at + 5 + int.from_bytes(seen.hello[at + 3:at + 5], "big")
            sessions[arm.name].append({"records": [list(record) for record in seen.records],
                                       "hello_records": hello_records,
                                       "plaintext": seen.plaintext.hex(), "alpn": seen.alpn,
                                       "version": seen.version, "cipher": seen.cipher, "ended": seen.ended})
        log(f"round {index + 1}/{samples} done")
    head = {"schema": SCHEMA, "sni": SNI, "samples_per_arm": samples,
            "started": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "finished": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "namespace": namespace,
            "failures": failures}

    def document(kind: str, found: dict[str, list]) -> dict:
        return {**head, "kind": kind,
                "arms": [{"arm": arm.name, "role": arm.role, **identities[arm.binary], "launch": arm.launch,
                          "samples": found[arm.name]} for arm in selected]}
    return document("hello", hellos), document("session", sessions)


def validate(text: str, previous: str | None = None) -> None:
    """Check a sample file before it is checked in: valid structure, full count per arm, every hello sample parses.

    Raises:
        ValueError: the structure is wrong, an arm has the wrong number of samples, or a ClientHello does not parse.
    """
    del previous
    document = json.loads(text)
    if (document.get("schema") != SCHEMA or document.get("sni") != SNI or not document.get("arms")
            or document.get("kind") not in ("hello", "session") or not isinstance(document.get("failures"), list)):
        raise ValueError("malformed sample file")
    names = [arm["arm"] for arm in document["arms"]]
    if len(names) != len(set(names)):
        raise ValueError("duplicate arm names in the sample file")
    for arm in document["arms"]:
        if arm["role"] not in ("reference", "mimic", "control") or len(arm["samples"]) != document["samples_per_arm"]:
            raise ValueError(f"{arm['arm']} has the wrong role or sample count")
        if len(arm["binary_sha256"]) != 64 or not arm["version"]:
            raise ValueError(f"{arm['arm']} lacks a client identity")
        for sample in arm["samples"]:
            if document["kind"] == "hello":
                features(parse(bytes.fromhex(sample)))
            elif not sample["records"] or not {"hello_records", "plaintext", "alpn", "version", "cipher",
                                               "ended"} <= set(sample):
                raise ValueError(f"{arm['arm']} has a session sample with missing fields")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, type=pathlib.Path)
    parser.add_argument("--samples", required=True, type=int)
    parser.add_argument("--chromium", required=True, action="append", metavar="LABEL=PATH")
    parser.add_argument("--variants", metavar="LABEL")
    parser.add_argument("--headless-shell", type=pathlib.Path)
    parser.add_argument("--xray", required=True, action="append", metavar="LABEL=PATH")
    parser.add_argument("--curl", type=pathlib.Path, default=pathlib.Path("/usr/bin/curl"))
    parser.add_argument("--playwright", action="store_true")
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    arguments = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(arguments)
    if not args.inside:
        root = str(pathlib.Path(__file__).resolve().parents[1])
        os.environ["PYTHONPATH"] = os.pathsep.join(filter(None, [root, os.environ.get("PYTHONPATH")]))
        os.execvp("unshare", ["unshare", "-rn", "sh", "-c", _TOPOLOGY, "sh", "xvfb-run", "-a",
                              sys.executable, "-m", "parrot_check.collect", "--inside", *arguments])
    namespace = isolated()
    xray = dict(item.split("=", 1) for item in args.xray)
    chromium = dict(item.split("=", 1) for item in args.chromium)
    with tempfile.TemporaryDirectory() as work:
        # Fresh certificates per run: the CA for Xray TLS arms, the leaf for the scripted server and browser SPKI pins.
        pki = pathlib.Path(work)
        certificate(pki, "ca", None)
        certificate(pki, "leaf", "ca", hostname=SNI)
        selected = arms(chromium={label: pathlib.Path(path) for label, path in chromium.items()},
                        xray={label: pathlib.Path(path) for label, path in xray.items()}, curl=args.curl,
                        trust=pki / "ca.pem", leaf=pki / "leaf.pem", variants=args.variants,
                        headless_shell=args.headless_shell, playwright=args.playwright)
        documents = collect(selected, args.samples, namespace,
                            context(str(pki / "leaf.pem"), str(pki / "leaf.key")),
                            log=lambda text: print(text, flush=True))
    args.out.mkdir(parents=True, exist_ok=True)
    for document in documents:
        path = args.out / f"{document['kind']}-samples.json"
        publish_text(path, json.dumps(document, ensure_ascii=False, indent=1) + "\n", validate)
        print(f"wrote {path}: {len(selected)} arms x {args.samples} samples")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
