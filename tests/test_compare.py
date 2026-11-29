"""`compare` verdicts: constant and varying fields are judged apart, a split-half reports nothing, known shifts do."""

from __future__ import annotations

import itertools
import random
from collections import Counter
from math import comb

import pytest

from parrot_check.compare import DIFFERENT, MISSING, compare, exact_p, order_pattern, summary, tabulate


def _verdicts(reference, mimic):
    return {row.field: row for row in compare(reference, mimic)}


def _shuffled(rng, middle):
    middle = list(middle)
    rng.shuffle(middle)
    return ",".join(["GREASE", *middle, "GREASE"])


def _tv(left, right):
    a, b = Counter(left), Counter(right)
    return sum(abs(a[v] / len(left) - b[v] / len(right)) for v in a.keys() | b.keys()) / 2


def _enumerated_p(left, right):
    """Brute-force enumeration of every split, as an algorithm independent of `exact_p`."""
    pooled, size = list(left) + list(right), len(left)
    observed, extreme, total = _tv(left, right), 0, 0
    for chosen in itertools.combinations(range(len(pooled)), size):
        picked = set(chosen)
        one = [pooled[i] for i in picked]
        other = [pooled[i] for i in range(len(pooled)) if i not in picked]
        extreme += _tv(one, other) >= observed - 1e-12
        total += 1
    return extreme / total


@pytest.mark.parametrize("left,right", [
    ("aabc", "abbccc"), ("aaaa", "bbbbbb"), ("abcd", "efghij"), ("aab", "aabbb"), ("abab", "abab"),
    ("aaab", "aaaaaaab"), ("abcde", "aaaaa"),
])
def test_exact_p_matches_brute_force_enumeration(left, right):
    assert exact_p(Counter(left), Counter(right)) == pytest.approx(_enumerated_p(left, right), abs=1e-12)


def test_exact_p_reproduces_fishers_tea_tasting():
    # Fisher's 1935 tea-tasting experiment: 8 cups, 3 of each 4 named correctly, two-sided p = 34/70.
    assert exact_p(Counter(milk=3, tea=1), Counter(milk=1, tea=3)) == pytest.approx(34 / 70)


def test_exact_p_extremes():
    unique_left = Counter(f"l{n}" for n in range(30))
    assert exact_p(unique_left, Counter(f"r{n}" for n in range(30))) == 1.0
    assert exact_p(unique_left, Counter({"x": 30})) == pytest.approx(2 / comb(60, 30))


def test_constant_fields_are_same_or_differs_without_p():
    rows = _verdicts([{"a": "1", "b": "x"}] * 5, [{"a": "1", "b": "y"}] * 7)
    assert (rows["a"].verdict, rows["a"].p) == ("same", None)
    assert (rows["b"].verdict, rows["b"].p) == ("differs", None)
    assert rows["b"].reference == Counter({"x": 5}) and rows["b"].mimic == Counter({"y": 7})


def test_field_absent_on_one_side_is_a_difference():
    rows = _verdicts([{"a": "1", "only": "v"}] * 5, [{"a": "1"}] * 5)
    assert rows["only"].verdict == "differs" and rows["only"].mimic == Counter({MISSING: 5})


def test_all_unique_values_on_both_sides_are_not_a_difference():
    rng = random.Random(7)
    middle = [f"{n:04x}" for n in range(12)]
    reference = [{"ext.order": _shuffled(rng, middle)} for _ in range(30)]
    mimic = [{"ext.order": _shuffled(rng, middle)} for _ in range(30)]
    rows = _verdicts(reference, mimic)
    assert rows["ext.order"].verdict == "undetected" and rows["ext.order"].p == 1.0
    assert rows["ext.order.fixed"].verdict == "same"
    assert set(rows["ext.order.fixed"].reference) == {"GREASE," + ",".join("*" * 12) + ",GREASE"}


def test_mimic_that_never_shuffles_is_caught_two_ways():
    rng = random.Random(7)
    middle = [f"{n:04x}" for n in range(12)]
    reference = [{"ext.order": _shuffled(rng, middle)} for _ in range(30)]
    mimic = [{"ext.order": ",".join(["GREASE", *middle, "GREASE"])}] * 30
    rows = _verdicts(reference, mimic)
    assert rows["ext.order"].verdict == "mimic-fixed" and rows["ext.order"].p < 1e-15
    assert rows["ext.order.fixed"].verdict == "differs"


def test_distribution_shift_between_two_varying_sides():
    reference = [{"len": value} for value in ["144", "176", "208", "240"] * 10]
    mimic = [{"len": value} for value in ["144"] * 36 + ["176"] * 4]
    assert _verdicts(reference, mimic)["len"].verdict == "dist-differs"
    assert _verdicts(reference, [{"len": "144"}] * 40)["len"].verdict == "mimic-fixed"
    assert _verdicts([{"len": "144"}] * 40, reference)["len"].verdict == "ref-fixed"


def test_split_half_of_one_population_reports_nothing():
    rng = random.Random(11)
    samples = [{"eq": str(int(rng.random() < 1 / 16)), "len": rng.choice(["144", "176", "208", "240"]),
                "fixed": "x"} for _ in range(60)]
    rows = compare(samples[::2], samples[1::2])
    assert not [row for row in rows if row.verdict in DIFFERENT]
    assert {row.field: row.verdict for row in rows}["fixed"] == "same"


def test_threshold_is_corrected_for_the_number_of_varying_fields():
    # 9/30 vs 0/30 gives two-sided p≈0.0019: below 0.01 alone, but with 20 varying fields the threshold is 0.0005.
    reference = [{"hit": "1" if index < 9 else "0", **{f"n{k}": str((index + k) % 2) for k in range(19)}}
                 for index in range(30)]
    mimic = [{"hit": "0", **{f"n{k}": str((index + k) % 2) for k in range(19)}} for index in range(30)]
    alone = _verdicts([{"hit": row["hit"]} for row in reference], [{"hit": "0"}] * 30)["hit"]
    crowded = _verdicts(reference, mimic)["hit"]
    assert alone.verdict == "mimic-fixed" and crowded.verdict == "undetected"
    assert alone.p == crowded.p == pytest.approx(2 * comb(51, 21) / comb(60, 30))


def test_order_pattern_and_summary_text():
    assert order_pattern(["G,a,b,G", "G,b,a,G"]) == "G,*,*,G"
    assert order_pattern(["G,a,G", "G,a,b,G"]) == "lengths vary"
    assert summary(Counter({"x": 3, "y": 1})) == "x×3 | y×1"
    assert summary(Counter({str(n): 1 for n in range(9)} | {"z": 2})) == "10 distinct/11, top z×2"
    assert tabulate([{"a": "1"}, {}])["a"] == Counter({"1": 1, MISSING: 1})


def test_empty_side_is_refused():
    with pytest.raises(ValueError):
        compare([], [{"a": "1"}])
