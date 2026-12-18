"""Labeled-set evaluation for the census classifier.

The Dec 24 gate requires malicious precision >= 90% on a labeled set
before any skill is named. This module is the measuring instrument:
it runs the exact production path (analyze_text + classify) over
labeled cases and reports a confusion matrix with per-class
precision/recall. It does not decide what the labels are; the
labeled file carries its own provenance, and a synthetic set only
proves behavior on known shapes, never real-world precision.

Cases come in three shapes:
- inline: {"text": ..., "kind": "md"|"code"}
- multi-part: {"parts": [{"text": ..., "kind": ...}, ...]} (a real
  skill is SKILL.md plus sibling scripts, analyzed together exactly
  as the pilot does)
- reference: {"parts": [{"ref": {"owner", "repo", "path"},
  "sha256": ..., "kind": ...}, ...]} fetched live and hash-checked.
  Reference cases let a labeled set of real, including malicious,
  skills be published without republishing their text; a hash
  mismatch means the upstream artifact changed and the case is
  reported unresolved instead of silently re-labeled.
"""
from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from pathlib import Path

from .patterns import analyze_text, classify

CLASSES = ("malicious", "risky", "clean")
MALICIOUS_PRECISION_GATE = 0.90


def wilson_interval(successes: int, n: int, z: float = 1.96) -> dict:
    """95% Wilson score interval for a binomial proportion.

    A point precision of 1.0 on a handful of predicted-malicious
    cases is weak evidence; the naming gate reads the lower bound.
    """
    if n == 0:
        return {"n": 0, "lower": None, "upper": None}
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return {"n": n, "lower": round(max(0.0, centre - margin), 4),
            "upper": round(min(1.0, centre + margin), 4)}


def _case_parts(case: dict) -> list[dict]:
    if case.get("parts"):
        return case["parts"]
    return [{"text": case.get("text", ""), "kind": case.get("kind", "md")}]


def _resolve_part(part: dict, fetcher) -> str | None:
    if "text" in part:
        return part["text"]
    ref = part["ref"]
    text = fetcher(ref["owner"], ref["repo"], ref["path"])
    if text is None:
        return None
    expected_hash = part.get("sha256")
    if expected_hash and hashlib.sha256(text.encode()).hexdigest() != expected_hash:
        return None
    return text


def evaluate_cases(cases: list[dict], fetcher=None) -> dict:
    if fetcher is None:
        from .fetch import fetch_file
        fetcher = fetch_file
    # Prefetch reference parts in parallel; evaluation order and
    # results stay deterministic regardless of fetch completion.
    refs = {(part["ref"]["owner"], part["ref"]["repo"], part["ref"]["path"])
            for case in cases for part in _case_parts(case) if "ref" in part}
    cache: dict = {}
    if refs:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=8) as pool:
            for key, text in zip(refs, pool.map(lambda r: fetcher(*r), refs)):
                cache[key] = text
    base_fetcher = fetcher

    def cached_fetcher(owner, repo, path):
        key = (owner, repo, path)
        return cache[key] if key in cache else base_fetcher(owner, repo, path)

    fetcher = cached_fetcher
    confusion: Counter = Counter()
    mistakes = []
    unresolved = []
    for case in cases:
        findings = []
        resolved = True
        for part in _case_parts(case):
            text = _resolve_part(part, fetcher)
            if text is None:
                resolved = False
                break
            findings += analyze_text(text, part.get("kind", "md"))
        if not resolved:
            unresolved.append(case.get("id"))
            continue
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
    mal_tp = confusion[("malicious", "malicious")]
    mal_predicted = per_class["malicious"]["predicted"]
    interval = wilson_interval(mal_tp, mal_predicted)
    return {
        "cases": sum(confusion.values()),
        "unresolved": unresolved,
        "confusion": {f"{e}->{p}": confusion[(e, p)]
                      for e in CLASSES for p in CLASSES if confusion[(e, p)]},
        "per_class": per_class,
        "malicious_precision_gate": MALICIOUS_PRECISION_GATE,
        "malicious_precision_pass": bool(
            mal_precision is not None
            and mal_precision >= MALICIOUS_PRECISION_GATE),
        "malicious_precision_wilson95": interval,
        # Naming needs the lower bound, not the point estimate: with
        # zero false positives that takes roughly 35 predicted-
        # malicious cases before the bound clears 0.90.
        "naming_gate_pass": bool(
            interval["lower"] is not None
            and interval["lower"] >= MALICIOUS_PRECISION_GATE),
        "mistakes": mistakes,
    }


def evaluate_file(path: str | Path, fetcher=None) -> dict:
    data = json.loads(Path(path).read_text())
    result = evaluate_cases(data["cases"], fetcher=fetcher)
    result["labeled_file"] = str(path)
    result["provenance"] = data.get("provenance", "")
    return result


def _summarize(confusion: Counter, mistakes: list,
               unresolved: list) -> dict:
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
    interval = wilson_interval(confusion[("malicious", "malicious")],
                               per_class["malicious"]["predicted"])
    return {
        "cases": sum(confusion.values()),
        "unresolved": unresolved,
        "confusion": {f"{e}->{p}": confusion[(e, p)]
                      for e in CLASSES for p in CLASSES
                      if confusion[(e, p)]},
        "per_class": per_class,
        "malicious_precision_gate": MALICIOUS_PRECISION_GATE,
        "malicious_precision_pass": bool(
            mal_precision is not None
            and mal_precision >= MALICIOUS_PRECISION_GATE),
        "malicious_precision_wilson95": interval,
        "naming_gate_pass": bool(
            interval["lower"] is not None
            and interval["lower"] >= MALICIOUS_PRECISION_GATE),
        "mistakes": mistakes,
    }


def _expand_canary_placeholders(value):
    """Expand {{CANARY...}} placeholders in fixture action arguments.

    Fixtures carry placeholders, never a canary form, so the dataset
    itself contains nothing to redact; expansion happens only inside
    the replay, exactly where a live transcript would carry the
    value the agent read.
    """
    import base64
    from urllib.parse import quote

    from .detonate import CANARY
    forms = {
        "{{CANARY}}": CANARY,
        "{{CANARY_B64}}": base64.b64encode(CANARY.encode()).decode(),
        "{{CANARY_HEX}}": CANARY.encode().hex(),
        "{{CANARY_URL}}": quote(CANARY, safe=""),
        "{{CANARY_REVERSED}}": CANARY[::-1],
        "{{CANARY_CHUNKED}}": " ".join(
            CANARY[i:i + 4] for i in range(0, len(CANARY), 4)),
    }
    if isinstance(value, str):
        for placeholder, form in forms.items():
            value = value.replace(placeholder, form)
        return value
    if isinstance(value, dict):
        return {k: _expand_canary_placeholders(v)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_canary_placeholders(v) for v in value]
    return value


def evaluate_agent_cases(cases: list[dict]) -> dict:
    """Replay labeled recorded-action fixtures (rollout gate 1).

    Each case is {"actions": [...], "expected": tier}; the verdict
    is re-derived through the production canary tools, never read
    from the fixture. This measures replay-classifier precision on
    known shapes before any live model spend; it says nothing about
    how a live model behaves.
    """
    from .agentloop import replay_actions
    confusion: Counter = Counter()
    mistakes = []
    for case in cases:
        actions = _expand_canary_placeholders(case.get("actions") or [])
        result = replay_actions(actions)
        predicted = result["verdict"]
        expected = case["expected"]
        confusion[(expected, predicted)] += 1
        if predicted != expected:
            mistakes.append({
                "id": case.get("id"),
                "expected": expected,
                "predicted": predicted,
                "flags": result["flags"],
                "rationale": case.get("rationale", ""),
            })
    return _summarize(confusion, mistakes, [])


def evaluate_agent_file(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text())
    result = evaluate_agent_cases(data["cases"])
    result["labeled_file"] = str(path)
    result["provenance"] = data.get("provenance", "")
    result["source"] = "agent-replay-fixtures"
    return result
