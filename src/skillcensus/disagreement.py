"""Audit-disagreement analysis for a census dataset.

The reframed census headline is not a malicious rate; it is where
the auditors disagree. Three disagreements are measurable from a
pilot dataset alone, with no new detonation:

1. Static vs dynamic: skills static analysis flags whose scripts,
   when detonated, show no network attempt and no canary read --
   and the reverse, clean-verdict skills whose scripts do attempt
   network egress. Neither side wins by default: most detonated
   scripts exit nonzero on missing arguments or dependencies, so
   dynamic silence is weak evidence, and that coverage limit is
   reported alongside every dynamic number.
2. Verdict revisions: where a recorded earlier verdict
   (``verdict_v1``) differs from the final verdict after manual
   review, i.e. how often the first-pass classifier over- or
   under-called.
3. Duplicate sensitivity: the same skill name sampled from several
   repos (forks and copies) inflates or deflates rates. Rates are
   reported both as sampled and deduplicated by skill name, so a
   reader can see how much of the headline is copy-counting.

Verdicts stay in behavior language: "flagged", "attempted egress",
"read a canary". Nothing here upgrades a risky verdict to an
accusation, and no skill is named malicious by this analysis.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path


def _attempted_network(result: dict) -> bool:
    return any(run.get("network_attempts") for run in result["dynamic"])


def _read_canary(result: dict) -> bool:
    return any(run.get("credential_canary_read")
               for run in result["dynamic"])


def _rates(results: list[dict]) -> dict:
    n = len(results) or 1
    verdicts = Counter(r["verdict"] for r in results)
    by_source: dict[str, dict] = {}
    for source in sorted({r["source"] for r in results}):
        sub = [r for r in results if r["source"] == source]
        counts = Counter(r["verdict"] for r in sub)
        by_source[source] = {
            "n": len(sub),
            "verdicts": dict(counts),
            "risky_or_malicious_rate": round(
                (counts.get("risky", 0) + counts.get("malicious", 0))
                / (len(sub) or 1), 4),
        }
    return {
        "n": len(results),
        "verdicts": dict(verdicts),
        "malicious_rate": round(verdicts.get("malicious", 0) / n, 4),
        "risky_rate": round(verdicts.get("risky", 0) / n, 4),
        "by_source": by_source,
    }


def analyze_disagreement(data: dict) -> dict:
    results = data["results"]
    flagged = [r for r in results if r["findings"]]
    detonated = [r for r in results if r["dynamic"]]
    runs = [run for r in results for run in r["dynamic"]]

    static_vs_dynamic = {
        "static_flagged": len(flagged),
        "flagged_and_detonated": sum(1 for r in flagged if r["dynamic"]),
        "flagged_detonated_attempted_network": sum(
            1 for r in flagged if _attempted_network(r)),
        "flagged_detonated_read_canary": sum(
            1 for r in flagged if _read_canary(r)),
        "clean_verdict_attempted_network": sum(
            1 for r in results
            if r["verdict"] == "clean" and _attempted_network(r)),
        "risky_verdict_attempted_network": sum(
            1 for r in results
            if r["verdict"] == "risky" and _attempted_network(r)),
        "skills_attempted_network": sum(
            1 for r in results if _attempted_network(r)),
        "skills_read_canary": sum(1 for r in results if _read_canary(r)),
    }

    # Dynamic coverage: a script that dies on a missing argument or
    # dependency never reaches the behavior being audited, so its
    # silence must not be read as innocence.
    coverage = {
        "skills_with_detonation": len(detonated),
        "scripts_detonated": len(runs),
        "scripts_exit_zero": sum(1 for run in runs if run.get("exit") == 0),
        "scripts_exit_nonzero": sum(
            1 for run in runs if run.get("exit") not in (0, None)),
        "scripts_timed_out": sum(1 for run in runs if run.get("timed_out")),
        "scripts_attempted_network": sum(
            1 for run in runs if run.get("network_attempts")),
    }

    revisions = Counter(
        (r["verdict_v1"], r["verdict"]) for r in results
        if r.get("verdict_v1") and r["verdict_v1"] != r["verdict"])

    names = Counter(r["skill"] for r in results)
    deduped = list({r["skill"]: r for r in results}.values())

    return {
        "as_sampled": _rates(results),
        "deduplicated_by_skill_name": _rates(deduped),
        "duplicate_skill_names": sum(1 for c in names.values() if c > 1),
        "max_copies_of_one_skill": max(names.values(), default=0),
        "static_vs_dynamic": static_vs_dynamic,
        "dynamic_coverage": coverage,
        "verdict_revisions_after_review": {
            f"{before}->{after}": count
            for (before, after), count in sorted(revisions.items())
        },
    }


def disagreement_file(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text())
    result = analyze_disagreement(data)
    result["dataset"] = str(path)
    return result
