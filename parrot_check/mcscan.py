"""Probe a vanilla Minecraft server and XMC servers, write observation files, build signature and difference tables.

Three subcommands (run from the repository root):

    python3 -m parrot_check.mcscan vanilla --java <java> --jar <server.jar> --dir <server directory> --out a.json
    python3 -m parrot_check.mcscan xmc --xray LABEL=<xray> [--xray …] --out b.json
    python3 -m parrot_check.mcscan report --vanilla a.json --xmc b.json [--xmc …] --out-dir DIR

The vanilla server runs in the host network, because it fetches service discovery and public keys from Mojang and its
status response lacks fields without them. `vanilla` therefore only starts a server bound to 127.0.0.1 and records
every outside host name the server made a TLS handshake with. `xmc` moves itself into a network namespace with no
default route. The operator must prepare `<server directory>` beforehand and accept the EULA in `eula.txt`.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import pathlib
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict
from datetime import datetime, timezone

from .minecraft import Observation, probes, run_probe
from .closing import STAGE_OBSERVE
from .output import publish_text

__all__ = ["BASE", "ALLOWED_HOSTS", "RECORDED", "xmc_config", "survey", "outbound_hosts", "signatures", "differences",
           "render"]

BASE = "vanilla"
SCHEMA = 1
# The vanilla server may only contact Mojang; any other host name in the handshake log voids the observation.
ALLOWED_HOSTS = ("minecraftservices.com", "mojang.com")
_OBSERVE = 75.0
_SIGNATURE = ("target", "probe", "category", "close_kind", "wait_s", "since_connect_s", "response_bytes", "response",
              "runs", "stable")
_DIFFERENCE = ("subject", "probe", "category", "verdict", "differs_in", "reference", "observed")
# Only server.properties keys that decide pre-login behavior are recorded; the rest, generated secrets too, are not.
RECORDED = ("accepts-transfers", "enable-status", "enforce-secure-profile", "enforce-whitelist",
             "hide-online-players", "max-players", "motd", "network-compression-threshold", "online-mode",
             "prevent-proxy-connections", "rate-limit", "server-ip", "server-port", "white-list")


def xmc_config(port: int, password: str) -> dict:
    """Minimal XMC server config: VLESS inbound, RAW transport with xmc, password mode, one whitelisted player."""
    profile = {"username": "TestUser", "uuid": "00112233-4455-6677-8899-aabbccddeeff",
               "texturesValue": "dmFsdWU=", "texturesSignature": "c2ln"}
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "vless",
                          "settings": {"clients": [{"id": "00000000-0000-4000-8000-000000000001"}],
                                       "decryption": "none"},
                          "streamSettings": {"network": "raw", "finalmask": {"tcp": [
                              {"type": "xmc", "settings": {"password": password, "profiles": [profile]}}]}}}],
            "outbounds": [{"protocol": "freedom"}]}


def survey(port: int, rounds: int, observe: float) -> list[list[dict]]:
    """Run the whole probe catalogue for `rounds` rounds.

    Within a round every probe uses its own connection and all run concurrently; rounds run one after another.
    """
    catalogue, found = probes(), []
    for _ in range(rounds):
        row: dict[str, Observation] = {}

        def one(probe) -> None:
            row[probe.name] = run_probe("127.0.0.1", port, probe, observe=observe)
        threads = [threading.Thread(target=one, args=(probe,)) for probe in catalogue]
        for thread in threads:
            thread.start()
            time.sleep(0.1)
        for thread in threads:
            thread.join()
        found.append([asdict(row[probe.name]) for probe in catalogue])
    return found


def _wait_port(port: int, deadline: float) -> None:
    while True:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            if time.monotonic() > deadline:
                raise RuntimeError(f"port {port} is still not listening") from None
            time.sleep(0.3)


def outbound_hosts(log: str) -> list[str]:
    """Extract every host name the JVM sent as a TLS client from its handshake debug log.

    Raises:
        ValueError: a host name outside `ALLOWED_HOSTS` appears.
    """
    names = sorted({name.rstrip(")") for name in re.findall(r"type=host_name \(0\), value=(\S+)", log)})
    strangers = [name for name in names if not any(name == allowed or name.endswith("." + allowed)
                                                   for allowed in ALLOWED_HOSTS)]
    if strangers:
        raise ValueError(f"vanilla server contacted hosts outside the allowed list: {strangers}")
    return names


def _properties(directory: pathlib.Path) -> dict[str, str]:
    lines = (directory / "server.properties").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def run_vanilla(java: pathlib.Path, jar: pathlib.Path, directory: pathlib.Path, rounds: int, observe: float) -> dict:
    """Start the vanilla server, run the probes, stop it, and return the content of the observation file.

    Raises:
        RuntimeError: the directory has not accepted the EULA, the server is not set to listen on 127.0.0.1 only, it
            did not start, or it contacted a host outside the allowed list.
    """
    properties = _properties(directory)
    if "eula=true" not in (directory / "eula.txt").read_text(encoding="utf-8").split():
        raise RuntimeError("eula.txt in the server directory does not accept the EULA; the operator must accept it")
    if properties.get("server-ip") != "127.0.0.1":
        raise RuntimeError("server.properties must set server-ip=127.0.0.1; "
                           "the vanilla server must not listen on external interfaces")
    port = int(properties["server-port"])
    version = subprocess.run([str(java), "-version"], capture_output=True, text=True).stderr.splitlines()[0]
    with tempfile.TemporaryDirectory() as work:
        log = pathlib.Path(work) / "server.log"
        with open(log, "w", encoding="utf-8") as sink:
            process = subprocess.Popen([str(java), "-Xmx1G", "-Djavax.net.debug=ssl:handshake", "-jar", str(jar),
                                        "nogui"], cwd=directory, stdin=subprocess.PIPE, stdout=sink,
                                       stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 240
                while "]: Done (" not in log.read_text(encoding="utf-8", errors="replace"):
                    if process.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("vanilla server did not start")
                    time.sleep(1)
                # Public keys arrive asynchronously after startup; status responses lack enforcesSecureChat until then.
                time.sleep(5)
                started = datetime.now(timezone.utc)
                found = survey(port, rounds, observe)
            finally:
                with contextlib.suppress(OSError):
                    process.stdin.write(b"stop\n")
                    process.stdin.flush()
                try:
                    process.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        try:
            hosts = outbound_hosts(log.read_text(encoding="utf-8", errors="replace"))
        except ValueError as error:
            raise RuntimeError(str(error)) from error
    return {"schema": SCHEMA, "started": started.strftime("%Y-%m-%dT%H:%M:%SZ"), "observe": observe,
            "targets": [{"target": BASE,
                         "identity": f"server.jar sha1 {hashlib.sha1(jar.read_bytes()).hexdigest()} · {version}",
                         "network": "host network, listening on 127.0.0.1 only", "outbound_hosts": hosts,
                         "properties": {key: properties[key] for key in RECORDED if key in properties},
                         "rounds": found}]}


def run_xmc(binaries: dict[str, pathlib.Path], rounds: int, observe: float) -> dict:
    """Start, probe and stop each XMC server in turn inside the current network namespace, which has no default route.

    Raises:
        RuntimeError: the namespace has a default route, or a server did not start.
    """
    for family in ("-4", "-6"):
        routes = subprocess.run(["ip", "-j", family, "route", "show", "table", "all", "default"],
                                capture_output=True, text=True, check=True)
        if json.loads(routes.stdout or "[]"):
            raise RuntimeError("the network namespace has a default route")
    targets, started = [], datetime.now(timezone.utc)
    for label, binary in binaries.items():
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        version = subprocess.run([str(binary), "version"], capture_output=True, text=True).stdout.splitlines()[0]
        with tempfile.TemporaryDirectory() as work:
            path = pathlib.Path(work) / "server.json"
            # The password is random per run; the XMC server public key derived from it stays out of observation files.
            path.write_text(json.dumps(xmc_config(port, secrets.token_hex(8))), encoding="utf-8")
            process = subprocess.Popen([str(binary), "run", "-c", str(path)], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                _wait_port(port, time.monotonic() + 20)
                found = survey(port, rounds, observe)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        targets.append({"target": label, "identity": version.strip(),
                        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                        "network": "separate network namespace without a default route",
                        "config": xmc_config(0, "<random per run>"), "rounds": found})
    return {"schema": SCHEMA, "started": started.strftime("%Y-%m-%dT%H:%M:%SZ"), "observe": observe,
            "targets": targets}


def signatures(documents: list[dict]) -> dict[str, dict[str, dict]]:
    """Signature of every probe for every target: taken from the first round, plus the round count and agreement.

    stable is `yes`, `no` (signatures differ between rounds) or `n/a` (some round did not reach the observation stage,
    so the cell is not behavior).
    """
    categories = {probe.name: probe.category for probe in probes()}
    table: dict[str, dict[str, dict]] = {}
    for document in documents:
        for target in document["targets"]:
            rows = table.setdefault(target["target"], {})
            for index, first in enumerate(target["rounds"][0]):
                seen = [round_[index] for round_ in target["rounds"]]
                keys = {(row["close_kind"], row["wait_s"], row["response"]) for row in seen}
                observed = all(row["stage"] == STAGE_OBSERVE for row in seen)
                rows[first["probe"]] = {
                    "target": target["target"], "probe": first["probe"], "category": categories[first["probe"]],
                    "close_kind": first["close_kind"], "wait_s": "" if first["wait_s"] is None else first["wait_s"],
                    "since_connect_s": "" if first["total_s"] is None else first["total_s"],
                    "response_bytes": first["response_bytes"], "response": first["response"], "runs": len(seen),
                    "stable": "n/a" if not observed else "yes" if len(keys) == 1 else "no"}
    return table


def differences(table: dict[str, dict[str, dict]]) -> list[dict]:
    """Compare every target under test with the vanilla server, probe by probe.

    verdict is `same`, `differs`, or `unstable` (either side disagrees between rounds or has no observed behavior, so
    the cell gets no verdict).
    """
    found = []
    for subject, rows in table.items():
        if subject == BASE:
            continue
        for name, reference in table[BASE].items():
            observed = rows[name]
            if "yes" not in (reference["stable"], observed["stable"]) or reference["stable"] != observed["stable"]:
                verdict, parts = "unstable", []
            else:
                parts = [label for label, key in (("response", "response"), ("close", "close_kind"), ("wait", "wait_s"))
                         if reference[key] != observed[key]]
                verdict = "differs" if parts else "same"
            shown = [f"{row['close_kind']}@{row['wait_s'] if row['wait_s'] != '' else '-'}s {row['response']}"
                     for row in (reference, observed)]
            found.append({"subject": subject, "probe": name, "category": reference["category"], "verdict": verdict,
                          "differs_in": ",".join(parts), "reference": shown[0], "observed": shown[1]})
    return found


def render(documents: list[dict], digests: list[str]) -> tuple[str, str]:
    """Full text of the signature table and the difference table.

    Raises:
        ValueError: the vanilla baseline is missing, there is no target under test, or two targets share a label.
    """
    table = signatures(documents)
    if BASE not in table or len(table) < 2:
        raise ValueError("need the vanilla baseline and at least one target under test")
    targets = [target for document in documents for target in document["targets"]]
    if len(targets) != len(table):
        raise ValueError("two targets share a label")
    hosts = next(target for target in targets if target["target"] == BASE)["outbound_hosts"]
    header = ["# observations sha256 " + " ".join(digests),
              "# targets " + " | ".join(
                  f"{target['target']}: {target['identity']}"
                  + (f" sha256 {target['binary_sha256'][:12]}" if "binary_sha256" in target else "")
                  + f" ({target['network']})" for target in targets),
              f"# observation window = {documents[0]['observe']:g}s; "
              "close_kind=open only means no close was seen within the window; "
              "wait_s is the whole seconds from the last send to the close (compared), "
              "since_connect_s counts from connecting (recorded in the table only); "
              f"outside hosts the vanilla server made TLS handshakes with: {', '.join(hosts) or 'none'}; "
              "cells with stable=no or n/a get no verdict"]
    rows = [row for target in table.values() for row in target.values()]
    texts = []
    for columns, body in ((_SIGNATURE, rows), (_DIFFERENCE, differences(table))):
        lines = header + ["\t".join(columns)] + ["\t".join(str(row[name]) for name in columns) for row in body]
        texts.append("\n".join(lines) + "\n")
    return texts[0], texts[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    vanilla = commands.add_parser("vanilla")
    vanilla.add_argument("--java", required=True, type=pathlib.Path)
    vanilla.add_argument("--jar", required=True, type=pathlib.Path)
    vanilla.add_argument("--dir", required=True, type=pathlib.Path)
    xmc = commands.add_parser("xmc")
    xmc.add_argument("--xray", required=True, action="append", metavar="LABEL=PATH")
    xmc.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    for command in (vanilla, xmc):
        command.add_argument("--out", required=True, type=pathlib.Path)
        command.add_argument("--rounds", type=int, default=3)
        command.add_argument("--observe", type=float, default=_OBSERVE)
    report = commands.add_parser("report")
    report.add_argument("--vanilla", required=True, type=pathlib.Path)
    report.add_argument("--xmc", required=True, action="append", type=pathlib.Path)
    report.add_argument("--out-dir", required=True, type=pathlib.Path)
    arguments = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(arguments)
    try:
        if args.command == "report":
            raws = [path.read_bytes() for path in (args.vanilla, *args.xmc)]
            documents = [json.loads(raw) for raw in raws]
            signature, difference = render(documents, [hashlib.sha256(raw).hexdigest() for raw in raws])
            publish_text(args.out_dir / "minecraft-signatures.tsv", signature, lambda candidate, old: None)
            publish_text(args.out_dir / "minecraft-diff.tsv", difference, lambda candidate, old: None)
            print(f"wrote {args.out_dir}/minecraft-signatures.tsv and minecraft-diff.tsv")
            return 0
        if args.command == "xmc" and not args.inside:
            root = str(pathlib.Path(__file__).resolve().parents[1])
            os.environ["PYTHONPATH"] = os.pathsep.join(filter(None, [root, os.environ.get("PYTHONPATH")]))
            os.execvp("unshare", ["unshare", "-rn", "sh", "-c", 'ip link set lo up && exec "$@"', "sh",
                                  sys.executable, "-m", "parrot_check.mcscan", "xmc", "--inside",
                                  *arguments[1:]])
        if args.command == "vanilla":
            document = run_vanilla(args.java, args.jar, args.dir, args.rounds, args.observe)
        else:
            document = run_xmc({label: pathlib.Path(path) for label, path in
                                (item.split("=", 1) for item in args.xray)}, args.rounds, args.observe)
    except (RuntimeError, ValueError) as error:
        print(f"aborted: {error}", file=sys.stderr)
        return 1
    publish_text(args.out, json.dumps(document, ensure_ascii=False, indent=1) + "\n", lambda candidate, old: None)
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
