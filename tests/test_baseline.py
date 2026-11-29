"""Checked-in result tables must recompute exactly from checked-in samples and observations; an edit to either fails."""

from __future__ import annotations

import hashlib
import json
import pathlib

import pytest

from parrot_check.collect import validate
from parrot_check.mcscan import RECORDED, differences, signatures
from parrot_check.report import TABLES, build, comparison

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _body(name: str) -> tuple[list[str], list[str]]:
    lines = (ROOT / "results" / name).read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line.startswith("#")], [line for line in lines if not line.startswith("#")]


def _rendered(rows: list[dict], columns: str) -> list[str]:
    return ["\t".join(str(row[column]) for column in columns.split("\t")) for row in rows]


@pytest.mark.parametrize("kind", sorted(TABLES))
def test_checked_in_tables_are_recomputed_from_checked_in_samples(kind):
    raw = (ROOT / "data" / "chrome" / f"{kind}-samples.json").read_bytes()
    validate(raw.decode("utf-8"))
    head, _ = _body(f"{TABLES[kind]}.tsv")
    detail, digest = build(json.loads(raw), *comparison(head[2]))
    for name, rows in ((f"{TABLES[kind]}.tsv", detail), (f"{TABLES[kind]}-summary.tsv", digest)):
        head, body = _body(name)
        assert body[1:] == _rendered(rows, body[0]) and hashlib.sha256(raw).hexdigest() in head[0]


def test_checked_in_minecraft_tables_are_recomputed_from_checked_in_observations():
    raws = [(ROOT / "data" / "minecraft" / name).read_bytes()
            for name in ("vanilla-26.3.json", "xmc.json", "xmc-5c5c49d.json", "xmc-130a3e0.json")]
    table = signatures([json.loads(raw) for raw in raws])
    for name, rows in (("minecraft-signatures.tsv", [row for target in table.values() for row in target.values()]),
                       ("minecraft-diff.tsv", differences(table))):
        head, body = _body(name)
        assert body[1:] == _rendered(rows, body[0])
        assert all(hashlib.sha256(raw).hexdigest() in head[0] for raw in raws)


def test_checked_in_vanilla_observation_keeps_only_the_recorded_properties():
    document = json.loads((ROOT / "data" / "minecraft" / "vanilla-26.3.json").read_text(encoding="utf-8"))
    for target in document["targets"]:
        assert set(target["properties"]) <= set(RECORDED)
