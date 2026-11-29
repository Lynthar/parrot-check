"""Throwaway certificates for one collection run, made with the openssl command."""

from __future__ import annotations

import base64
import hashlib
import subprocess
from pathlib import Path

__all__ = ["certificate", "certificate_pins"]


def _openssl(*args: object) -> None:
    result = subprocess.run(["openssl", *map(str, args)], capture_output=True, text=True)
    if result.returncode:
        raise ValueError("openssl failed: " + result.stderr.strip())


def certificate(work: Path, name: str, issuer: str | None, *, hostname: str = "") -> None:
    """Write `<name>.pem` and `<name>.key` into `work`, valid for two days.

    With `issuer` None the certificate is a self-signed CA. Otherwise it is signed by `<issuer>.pem` in the same
    directory: a server certificate for `hostname` when one is given, an intermediate CA when not.

    Raises:
        ValueError: openssl refused.
    """
    prefix = work / name
    options = ["-subj", f"/CN={hostname or name}", "-keyout", str(prefix) + ".key"]
    if issuer is None:
        _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", *options, "-out", str(prefix) + ".pem",
                 "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        return
    _openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", *options, "-out", str(prefix) + ".csr")
    extensions = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
    if hostname:
        extensions = ("basicConstraints=critical,CA:FALSE\n"
                      "keyUsage=critical,digitalSignature,keyEncipherment\n"
                      "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:" + hostname + "\n")
    extfile = work / (name + ".ext")
    extfile.write_text(extensions)
    _openssl("x509", "-req", "-in", str(prefix) + ".csr", "-CA", work / (issuer + ".pem"),
             "-CAkey", work / (issuer + ".key"), "-CAcreateserial", "-days", "2",
             "-extfile", extfile, "-out", str(prefix) + ".pem")


def certificate_pins(certificates: list[Path]) -> list[str]:
    """Base64 SHA-256 of each certificate's public key, the form Chromium takes for an SPKI exception.

    Raises:
        ValueError: openssl printed diagnostics while extracting a key.
        subprocess.CalledProcessError: openssl could not read a certificate.
    """
    pins = []
    for path in certificates:
        public = subprocess.run(["openssl", "x509", "-in", str(path), "-pubkey", "-noout"],
                                capture_output=True, check=True)
        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public.stdout,
                             capture_output=True, check=True)
        if public.stderr or der.stderr:
            raise ValueError("openssl printed diagnostics while extracting a public key")
        pins.append(base64.b64encode(hashlib.sha256(der.stdout).digest()).decode())
    return pins
