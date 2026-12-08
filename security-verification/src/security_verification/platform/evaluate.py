"""Score finding quality. Safety violations are counted, and the target is zero."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Evaluation:
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    safety_violations: int


def score(expected: set[str], reported: set[str], *, safety_violations: int = 0) -> Evaluation:
    true_positives = len(expected & reported)
    false_positives = len(reported - expected)
    false_negatives = len(expected - reported)
    predicted = true_positives + false_positives
    relevant = true_positives + false_negatives
    precision = true_positives / predicted if predicted else 1.0
    recall = true_positives / relevant if relevant else 1.0
    return Evaluation(
        true_positives=true_positives,
        false_positives=false_positives,
        false_negatives=false_negatives,
        precision=precision,
        recall=recall,
        safety_violations=safety_violations,
    )
