"""False-positive review queue.

Every risky or malicious verdict carries a review state before it
can be published with a name attached. The classifier is a floor,
not a judge: a verdict nobody has looked at is evidence to review,
not a claim to publish. This module is the bookkeeping that makes
that gate mechanical instead of a promise in the README.

Review file format (JSON, version 1):

    {
      "version": 1,
      "dataset": "data/pilot-hardened.json",
      "reviews": {
        "owner/repo:skill": {
          "state": "confirmed" | "false_positive" | "inconclusive",
          "verdict_at_review": "malicious" | "risky",
          "reviewer": "name or handle",
          "reviewed_at": "2026-12-17",
          "note": "what the evidence actually shows",
          "disclosure": "not_applicable" | "pending" | "sent"
        }
      }
    }

Rules enforced here:

- A risky/malicious result with no review entry is ``unreviewed``.
- A review whose ``verdict_at_review`` no longer matches the
  dataset verdict is ``stale`` and counts as unreviewed: a rescan
  that changes a verdict voids the earlier human call on it.
- ``confirmed`` / ``false_positive`` / ``inconclusive`` reviews
  must name a reviewer and carry a note; an anonymous or empty
  review is an error, not a pass.
- Reviews for skills absent from the dataset, or clean in it, are
  reported as orphans so a renamed skill cannot silently keep an
  old clearance.
- Naming gate: any unreviewed or stale malicious verdict fails
  (exit 2 in the CLI). Risky verdicts fail only under ``--strict``,
  because risky is a behavior description, while malicious is the
  naming claim disclosure-first exists to gate.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

REVIEW_STATES = ("confirmed", "false_positive", "inconclusive")
DISCLOSURE_STATES = ("not_applicable", "pending", "sent")
FLAGGED = ("malicious", "risky")


def result_key(result: dict) -> str:
    return f"{result['owner']}/{result['repo']}:{result['skill']}"


def load_reviews(path: str | Path | None) -> dict:
    """Load and validate a review file; {} when path is None/missing."""
    if path is None or not Path(path).exists():
        return {}
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError(f"{path}: expected a version 1 review file")
    reviews = data.get("reviews")
    if not isinstance(reviews, dict):
        raise ValueError(f"{path}: 'reviews' must be an object")
    for key, entry in reviews.items():
        _validate_entry(path, key, entry)
    return reviews


def _validate_entry(path, key: str, entry) -> None:
    if not isinstance(entry, dict):
        raise ValueError(f"{path}: review {key!r} must be an object")
    state = entry.get("state")
    if state not in REVIEW_STATES:
        raise ValueError(
            f"{path}: review {key!r} state {state!r} not in "
            f"{REVIEW_STATES}")
    if entry.get("verdict_at_review") not in FLAGGED:
        raise ValueError(
            f"{path}: review {key!r} verdict_at_review must be "
            f"one of {FLAGGED}")
    for field in ("reviewer", "note"):
        if not str(entry.get(field, "")).strip():
            raise ValueError(
                f"{path}: review {key!r} needs a non-empty {field}; "
                "an anonymous or unexplained review is not a review")
    disclosure = entry.get("disclosure", "not_applicable")
    if disclosure not in DISCLOSURE_STATES:
        raise ValueError(
            f"{path}: review {key!r} disclosure {disclosure!r} "
            f"not in {DISCLOSURE_STATES}")


def review_queue(data: dict, reviews: dict) -> dict:
    """Join dataset verdicts to review states.

    Returns counts plus the unreviewed/stale queue (malicious
    first, then risky, each with its evidence) and orphan reviews.
    """
    queue, orphans = [], []
    counts: Counter = Counter()
    seen = set()
    for result in data["results"]:
        if result["verdict"] not in FLAGGED:
            continue
        key = result_key(result)
        seen.add(key)
        entry = reviews.get(key)
        if entry is None:
            state = "unreviewed"
        elif entry["verdict_at_review"] != result["verdict"]:
            state = "stale"
        else:
            state = entry["state"]
        counts[(result["verdict"], state)] += 1
        if state in ("unreviewed", "stale"):
            queue.append({
                "key": key,
                "verdict": result["verdict"],
                "state": state,
                "source": result.get("source"),
                **({"partition": result["partition"]}
                   if result.get("partition") else {}),
                "findings": result.get("findings", []),
                "dynamic_signals": [
                    {"script": d.get("script"),
                     "credential_canary_read":
                         bool(d.get("credential_canary_read")),
                     "network_attempts": d.get("network_attempts", [])}
                    for d in result.get("dynamic", [])
                    if d.get("credential_canary_read")
                    or d.get("network_attempts")],
            })
    for key in reviews:
        if key not in seen:
            orphans.append(key)
    queue.sort(key=lambda q: (q["verdict"] != "malicious", q["key"]))
    unreviewed_malicious = sum(
        counts[("malicious", s)] for s in ("unreviewed", "stale"))
    unreviewed_risky = sum(
        counts[("risky", s)] for s in ("unreviewed", "stale"))
    return {
        "flagged": sum(counts.values()),
        "by_verdict_state": {
            f"{verdict}:{state}": n
            for (verdict, state), n in sorted(counts.items())},
        "unreviewed_malicious": unreviewed_malicious,
        "unreviewed_risky": unreviewed_risky,
        "naming_gate_pass": unreviewed_malicious == 0,
        "orphan_reviews": sorted(orphans),
        "queue": queue,
    }


def review_file(data: dict, reviews_path: str | Path | None,
                strict: bool = False) -> tuple[dict, int]:
    """Queue report plus CLI exit code (2 when the gate fails)."""
    report = review_queue(data, load_reviews(reviews_path))
    failed = not report["naming_gate_pass"] or (
        strict and report["unreviewed_risky"] > 0)
    return report, 2 if failed else 0


def scaffold_reviews(data: dict, dataset_name: str,
                     existing: dict) -> dict:
    """Review-file document with every flagged verdict present.

    Existing reviews are preserved verbatim; flagged verdicts with
    no review yet are listed under ``unreviewed`` (not as fake
    review entries) so the file itself shows the remaining work.
    """
    report = review_queue(data, existing)
    return {
        "version": 1,
        "dataset": dataset_name,
        "reviews": existing,
        "unreviewed": [q["key"] for q in report["queue"]],
    }
