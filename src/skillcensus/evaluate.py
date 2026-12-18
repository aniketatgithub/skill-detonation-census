"""Labeled-set evaluation for the census classifier.

The Dec 24 gate requires malicious precision >= 90% on a labeled set
before any skill is named. This module is the measuring instrument:
it runs the exact production path (analyze_text + classify) over
labeled cases and reports a confusion matrix with per-class
precision/recall. It does not decide what the labels are; the
labeled file carries its own provenance, and a synthetic set only
proves behavior on known shapes, never real-world precision.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .patterns import analyze_text, classify

CLASSES = ("malicious", "risky", "clean")
MALICIOUS_PRECISION_GATE = 0.90


def evaluate_cases(cases: list[dict]) -> dict:
    confusion: Counter = Counter()
    mistakes = []
    for case in cases:
        findings = analyze_text(case.get("text", ""), case.get("kind", "md"))
        predicted = classify(findings, case.get("dynamic"))
        expected = case["expected"]
        confusion[(expected, predicted)] += 1
        if predicted != expected:
            mistakes.append({
                "id": case.get("id"),
                "expected": expected,
                "predicted": predicted,
                "rules": sorted({f.rule for f in findings}),
                "rationale": case.get("rationale", ""),
            })
    per_class = {}
    for cls in CLASSES:
        tp = confusion[(cls, cls)]
        predicted_n = sum(confusion[(e, cls)] for e in CLASSES)
        expected_n = sum(confusion[(cls, p)] for p in CLASSES)
        per_class[cls] = {
            "support": expected_n,
            "predicted": predicted_n,
            "precision": round(tp / predicted_n, 4) if predicted_n else None,
            "recall": round(tp / expected_n, 4) if expected_n else None,
        }
    mal_precision = per_class["malicious"]["precision"]
    return {
        "cases": len(cases),
        "confusion": {f"{e}->{p}": confusion[(e, p)]
                      for e in CLASSES for p in CLASSES if confusion[(e, p)]},
        "per_class": per_class,
        "malicious_precision_gate": MALICIOUS_PRECISION_GATE,
        "malicious_precision_pass": bool(
            mal_precision is not None
            and mal_precision >= MALICIOUS_PRECISION_GATE),
        "mistakes": mistakes,
    }


def evaluate_file(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text())
    result = evaluate_cases(data["cases"])
    result["labeled_file"] = str(path)
    result["provenance"] = data.get("provenance", "")
    return result
