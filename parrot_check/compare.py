"""Field-by-field comparison of two sets of feature samples, with an exact permutation test for the varying fields.

A field that varies on the real client itself (extension order, GREASE collisions, ECH ciphertext length) cannot
be reported as different just because values differ; the question is whether the mimic's distribution of values
can be told apart from the reference's. Each sample must be an independent unit (one connection from a freshly
started process), otherwise the test's p-values come out systematically too small.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from math import comb
from typing import Mapping, Sequence

__all__ = ["MISSING", "DIFFERENT", "Row", "tabulate", "order_pattern", "exact_p", "compare", "summary"]

MISSING = "∅"
# Verdicts meaning the two sides can be told apart; `same` and `undetected` do not.
DIFFERENT = frozenset({"differs", "ref-fixed", "mimic-fixed", "dist-differs"})


@dataclass(frozen=True)
class Row:
    """The comparison result for one field; `p` is set only when at least one side varies."""

    field: str
    verdict: str
    p: float | None
    reference: Counter
    mimic: Counter


def tabulate(samples: Sequence[Mapping[str, str]]) -> dict[str, Counter]:
    """Count values per field; a field absent from a sample is counted as `MISSING`, not skipped."""
    fields = sorted({name for sample in samples for name in sample})
    return {name: Counter(sample.get(name, MISSING) for sample in samples) for name in fields}


def order_pattern(orders: Sequence[str]) -> str:
    """Extension-order positions constant across samples; others become `*`, unequal counts give `lengths vary`."""
    split = [order.split(",") for order in orders]
    if len({len(order) for order in split}) != 1:
        return "lengths vary"
    return ",".join(column[0] if len(set(column)) == 1 else "*" for column in zip(*split))


def exact_p(left: Counter, right: Counter) -> float:
    """Exact permutation test on two value counters; the statistic is the total variation distance.

    Pools both groups, splits the pool back into the two original sizes, and returns the fraction of splits whose
    distance is at least the observed one. The distance is additive over values, so a dynamic program over the
    values counts every split exactly, without sampling.
    """
    n, m = sum(left.values()), sum(right.values())
    totals = {value: left[value] + right[value] for value in left.keys() | right.keys()}

    def distance(count: int, total: int) -> int:
        return abs(count * m - (total - count) * n)

    observed = sum(distance(left[value], total) for value, total in totals.items())
    states = {(0, 0): 1}
    for total in totals.values():
        grown: dict[tuple[int, int], int] = {}
        for (used, score), ways in states.items():
            for count in range(min(total, n - used) + 1):
                key = (used + count, score + distance(count, total))
                grown[key] = grown.get(key, 0) + ways * comb(total, count)
        states = grown
    extreme = sum(ways for (used, score), ways in states.items() if used == n and score >= observed)
    return extreme / comb(n + m, n)


def compare(reference: Sequence[Mapping[str, str]], mimic: Sequence[Mapping[str, str]], *,
            family: float = 0.01) -> list[Row]:
    """Compare the reference samples with the mimic samples field by field.

    Verdicts: `same` both sides constant and equal; `differs` both constant but different; `ref-fixed` reference
    constant while the mimic varies; `mimic-fixed` reference varies while the mimic is constant; `dist-differs` both
    vary and the distributions differ; `undetected` something varies but no difference was detected at this sample
    size. The last four are decided by `exact_p` against the Bonferroni-corrected threshold
    `family / number of varying fields`. An extra row `ext.order.fixed` holds the constant extension-order positions.

    Raises:
        ValueError: either side has no samples.
    """
    if not reference or not mimic:
        raise ValueError("both sides need samples")
    left = [dict(sample) for sample in reference]
    right = [dict(sample) for sample in mimic]
    for samples in (left, right):
        if all("ext.order" in sample for sample in samples):
            pattern = order_pattern([sample["ext.order"] for sample in samples])
            for sample in samples:
                sample["ext.order.fixed"] = pattern
    ref, mim = tabulate(left), tabulate(right)
    fields = sorted(ref.keys() | mim.keys())
    empty_ref, empty_mim = Counter({MISSING: len(left)}), Counter({MISSING: len(right)})
    varying = [name for name in fields
               if len(ref.get(name, empty_ref)) > 1 or len(mim.get(name, empty_mim)) > 1]
    threshold = family / max(1, len(varying))
    rows = []
    for name in fields:
        a, b = ref.get(name, empty_ref), mim.get(name, empty_mim)
        if name not in varying:
            rows.append(Row(name, "same" if a.keys() == b.keys() else "differs", None, a, b))
            continue
        p = exact_p(a, b)
        if p > threshold:
            verdict = "undetected"
        elif len(a) == 1:
            verdict = "ref-fixed"
        elif len(b) == 1:
            verdict = "mimic-fixed"
        else:
            verdict = "dist-differs"
        rows.append(Row(name, verdict, p, a, b))
    return rows


def summary(counter: Counter, limit: int = 4) -> str:
    """Render one field's value distribution as a table cell: every value when few, else the count and the top one."""
    ranked = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    if len(ranked) <= limit:
        return " | ".join(f"{value}×{count}" for value, count in ranked)
    value, count = ranked[0]
    return f"{len(ranked)} distinct/{sum(counter.values())}, top {value}×{count}"
