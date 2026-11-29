"""Build per-field difference tables and a one-row-per-pair summary from sample files; write nothing if a control fails.

Usage (run from the repository root):

    python3 -m parrot_check.report \\
        --samples data/chrome/hello-samples.json --samples data/chrome/session-samples.json \\
        --base 158 --same v26.10.31=133 --same main-ded8443=155 --out-dir DIR

`--base` is the Chromium version label taken as the current real client; every arm is compared with its headful
arm. `--same` maps each Xray label to the Chromium version its fingerprint copies, for a second comparison against
that version: the first measures how far behind the mimic is, the second how well it imitates. Point `--out-dir`
at the checked-in `results/` only when updating the baseline on purpose.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

from .collect import validate
from .compare import DIFFERENT, compare, summary
from .firstflight import REQUEST_SCOPED, features as flight_features
from .clienthello import EXTENSION_NAMES, features as hello_features, parse
from .output import publish_text

__all__ = ["VERDICTS", "TABLES", "base_arm", "xray_label", "plan", "build", "render", "comparison"]

VERDICTS = ("same", "differs", "ref-fixed", "mimic-fixed", "dist-differs", "undetected")
# Sample kind -> file name stem of its result tables.
TABLES = {"hello": "chrome-clienthello", "session": "chrome-firstflight"}
_EXTRACT = {"hello": lambda sample: hello_features(parse(bytes.fromhex(sample))), "session": flight_features}
_DETAIL = ("kind", "subject", "reference", "field", "extension", "scope", "verdict", "p", "reference_values",
           "subject_values")
_DIGEST = ("kind", "subject", "reference", "n_subject", "n_reference", "fields", *VERDICTS)


def base_arm(label: str) -> str:
    """The base arm of a Chromium version label: the one launched directly and headful."""
    return f"chromium-{label}/headful"


def xray_label(arm: str) -> str:
    """Extract the label from `xray-<label>/<shape>/<fingerprint>`."""
    return arm.split("/")[0].removeprefix("xray-")


def plan(document: dict, base: str, same: dict[str, str]) -> list[tuple[str, str, list[dict], str, list[dict]]]:
    """List the pairs to compare as (kind, subject, its feature samples, reference, the reference's feature samples).

    Controls come first: every arm used as a reference against itself split in half (must report no difference),
    then a client known to differ against the current base (must report a difference). Then the other real-client
    arms and every mimic against the current base, and last every mimic against the real client of the same version.

    Raises:
        ValueError: a base arm or the control arm is missing, or `same` names a version that was not collected.
    """
    extract = _EXTRACT[document["kind"]]
    found = {arm["arm"]: [extract(sample) for sample in arm["samples"]] for arm in document["arms"]}
    roles = {arm["arm"]: arm["role"] for arm in document["arms"]}
    controls = [name for name, role in roles.items() if role == "control"]
    current = base_arm(base)
    mimics = [name for name, role in roles.items() if role == "mimic"]
    paired = [(name, base_arm(same[xray_label(name)])) for name in mimics if xray_label(name) in same]
    references = [current] + sorted({reference for _, reference in paired} - {current})
    if any(roles.get(name) != "reference" for name in references) or len(controls) != 1:
        raise ValueError(f"the sample file needs the base arms {references} and exactly one control arm")
    pairs = [("negative-control", f"{name}[even runs]", found[name][1::2], f"{name}[odd runs]", found[name][::2])
             for name in references]
    pairs.append(("positive-control", controls[0], found[controls[0]], current, found[current]))
    pairs += [("reference", name, found[name], current, found[current]) for name, role in roles.items()
              if role == "reference" and name != current]
    pairs += [("mimic", name, found[name], current, found[current]) for name in mimics]
    pairs += [("mimic-same-version", name, found[name], reference, found[reference]) for name, reference in paired]
    return pairs


def build(document: dict, base: str, same: dict[str, str]) -> tuple[list[dict], list[dict]]:
    """Compute the per-field detail rows and one summary row per pair; the summary counts only scope=stack fields.

    Raises:
        ValueError: a control failed: a real-client arm split in half reports a difference, or the client known to
            differ reports no constant difference. Without valid controls no other verdict can be trusted, so the
            tables must not be written.
    """
    detail, digest = [], []
    for kind, subject, samples, reference, base_samples in plan(document, base, same):
        rows = compare(base_samples, samples)
        stack = [row for row in rows if row.field not in REQUEST_SCOPED]
        counts = {verdict: sum(row.verdict == verdict for row in stack) for verdict in VERDICTS}
        if kind == "negative-control" and any(row.verdict in DIFFERENT for row in rows):
            raise ValueError(f"negative control failed: {reference.split('[')[0]} split in half reports a difference")
        if kind == "positive-control" and not counts["differs"]:
            raise ValueError("positive control failed: the client known to differ reports no constant difference")
        digest.append({"kind": kind, "subject": subject, "reference": reference, "n_subject": len(samples),
                       "n_reference": len(base_samples), "fields": len(stack), **counts})
        for row in rows:
            code = row.field.split(".")[1] if row.field.startswith("ext.") else ""
            extension = EXTENSION_NAMES.get(int(code, 16), "") if len(code) == 4 and code != "GREASE" else ""
            detail.append({"kind": kind, "subject": subject, "reference": reference, "field": row.field,
                           "extension": extension,
                           "scope": "request" if row.field in REQUEST_SCOPED else "stack",
                           "verdict": row.verdict, "p": "" if row.p is None else f"{row.p:.3e}",
                           "reference_values": summary(row.reference), "subject_values": summary(row.mimic)})
    return detail, digest


def comparison(line: str) -> tuple[str, dict[str, str]]:
    """Read back the base and same-version mapping the tables were built with from a header's `# compare` line."""
    fields = dict(part.split("=", 1) for part in line.removeprefix("# compare ").split(" "))
    same = dict(item.split(":", 1) for item in fields["same"].split(",") if item)
    return fields["base"], same


def render(document: dict, digest_of_samples: str, base: str, same: dict[str, str]) -> tuple[str, str]:
    """Full text of both tables, per-field detail and per-pair summary, under the same header."""
    detail, digest = build(document, base, same)
    clients = " | ".join(sorted({f"{arm['version']} sha256 {arm['binary_sha256'][:12]}" for arm in document["arms"]}))
    header = [f"# samples {document['kind']} sha256 {digest_of_samples} · {document['samples_per_arm']} per arm, "
              f"one fresh process per first connection, {len(document['failures'])} relaunches · "
              f"collected {document['started']}–{document['finished']}",
              f"# clients {clients}",
              f"# compare base={base} same=" + ",".join(f"{label}:{version}"
                                                         for label, version in sorted(same.items())),
              "# verdicts: same/differs is a direct comparison when both sides are constant across these samples; "
              "the other four come from an exact permutation test (column p) with threshold 0.01 divided by the "
              "number of varying fields; verdicts with a p value hold for this batch only, and the samples come "
              "from one host on one date; fields with scope=request depend on the kind of request, are comparable "
              "only when both sides send the same kind, and are left out of the summary table."]
    tables = []
    for columns, rows in ((_DETAIL, detail), (_DIGEST, digest)):
        lines = header + ["\t".join(columns)] + ["\t".join(str(row[name]) for name in columns) for row in rows]
        tables.append("\n".join(lines) + "\n")
    return tables[0], tables[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--samples", required=True, action="append", type=pathlib.Path)
    parser.add_argument("--base", required=True, metavar="CHROMIUM_LABEL")
    parser.add_argument("--same", action="append", default=[], metavar="XRAY_LABEL=CHROMIUM_LABEL")
    parser.add_argument("--out-dir", required=True, type=pathlib.Path)
    args = parser.parse_args(argv)
    same = dict(item.split("=", 1) for item in args.same)
    rendered = []
    try:
        for path in args.samples:
            raw = path.read_bytes()
            validate(raw.decode("utf-8"))
            document = json.loads(raw)
            rendered.append((TABLES[document["kind"]],
                             *render(document, hashlib.sha256(raw).hexdigest(), args.base, same)))
    except (KeyError, ValueError) as error:
        print(f"no tables written: {error}", file=sys.stderr)
        return 1
    for stem, detail, digest in rendered:
        publish_text(args.out_dir / f"{stem}.tsv", detail, lambda candidate, old: None)
        publish_text(args.out_dir / f"{stem}-summary.tsv", digest, lambda candidate, old: None)
        print(f"wrote {args.out_dir}/{stem}.tsv and {stem}-summary.tsv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
