"""Skill Detonation Census CLI.

Usage:
  python3 -m skillcensus pilot --leaderboard 100 --tail-pages 5 --out data/pilot.json
  python3 -m skillcensus report data/pilot.json
"""
from __future__ import annotations

import argparse
import json
import os
import tempfile
from collections import Counter
from datetime import datetime, timezone
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .agentloop import replay_actions
from .agentpilot import (OpenAICompatibleModel, PilotError,
                         build_pilot_plan, run_pilot)
from .detonate import detonate_script
from .disagreement import disagreement_file
from .evaluate import evaluate_agent_file, evaluate_file
from .fetch import (SIZE_PARTITIONS, code_search_partitioned,
                    code_search_sample, resolve_skill,
                    skills_sh_api_leaderboard,
                    skills_sh_leaderboard)
from .patterns import analyze_text, classify
from .review import load_reviews, review_file, scaffold_reviews


def census_one(entry: dict) -> dict | None:
    resolved = resolve_skill(entry)
    if resolved is None:
        return None
    findings = analyze_text(resolved["skill_md"], "md")
    dynamic_runs = []
    for path, content in resolved["scripts"].items():
        findings += analyze_text(content, "code")
        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / Path(path).name
            script.write_text(content)
            dynamic_runs.append(detonate_script(script))
    dynamic = None
    for run in dynamic_runs:
        if run.get("canary_exfil_attempt") or run.get("credential_canary_read"):
            dynamic = run
            break
    verdict = classify(findings, dynamic)
    return {
        "owner": resolved["owner"], "repo": resolved["repo"],
        "skill": resolved["skill"], "source": resolved["source"],
        "skill_md_path": resolved["skill_md_path"],
        **({"partition": resolved["partition"]}
           if resolved.get("partition") else {}),
        **({k: resolved[k] for k in
            ("leaderboard_rank", "weekly_installs", "installs_8w",
             "installs")
            if resolved.get(k) is not None}),
        "script_paths": resolved["script_paths"],
        # Provenance: exact bytes measured, so a verdict can be
        # re-fetched and rechecked after the repo moves.
        "repo_commit": resolved.get("repo_commit"),
        "skill_md_blob_oid": resolved.get("skill_md_blob_oid"),
        "script_blob_oids": resolved.get("script_blob_oids", {}),
        "verdict": verdict,
        "findings": [asdict(f) for f in findings],
        "dynamic": dynamic_runs,
        # Every flagged verdict carries a review state (see
        # skillcensus.review); risky is a behavior description a
        # human still has to confirm before it is published.
        "needs_manual_review": verdict in ("malicious", "risky"),
    }


def cmd_sandbox_check(args: argparse.Namespace) -> int:
    """Prove the hardened sandbox actually runs here before a pilot.

    Detonates one benign script of our own and one that reads a
    canary and attempts egress. Exit 2 unless both ran, the sandbox
    uid is non-root, and the canary behavior was observed. A pilot
    on a host where this fails would publish static-only verdicts
    dressed as dynamic evidence.
    """
    probes = {
        "benign.py": "print('ok')\n",
        "canary.py": (
            "import socket\n"
            "open('/home/sandbox/.env').read()\n"
            "s = socket.socket(); s.settimeout(2)\n"
            "try:\n    s.connect(('203.0.113.1', 443))\n"
            "except OSError:\n    pass\n"),
    }
    results = {}
    with tempfile.TemporaryDirectory() as td:
        for name, body in probes.items():
            script = Path(td) / name
            script.write_text(body)
            results[name] = detonate_script(script)
    benign, canary = results["benign.py"], results["canary.py"]
    ok = (benign.get("ran") and canary.get("ran")
          and benign.get("sandbox_uid") not in (None, 0)
          and canary.get("credential_canary_read")
          and canary.get("network_attempts"))
    print(json.dumps({"sandbox_ok": bool(ok), "probes": results}, indent=1))
    return 0 if ok else 2


def cmd_pilot(args: argparse.Namespace) -> int:
    # Census-scale detonation belongs on a disposable host with no
    # credentials in reach, as an unprivileged user. Refuse to run
    # it as root (e.g. a dev VM holding keys) unless explicitly
    # overridden; the sandbox is a shared-kernel jail, not a VM.
    if hasattr(os, "geteuid") and os.geteuid() == 0 \
            and os.environ.get("SKILLCENSUS_ALLOW_ROOT") != "1":
        print("refusing pilot as root: run on a disposable host as an "
              "unprivileged user (see .github/workflows/pilot.yml), or "
              "set SKILLCENSUS_ALLOW_ROOT=1 if this host is disposable")
        return 2
    leaderboard_source = getattr(args, "leaderboard_source",
                                   "homepage")
    if leaderboard_source == "api":
        try:
            leaderboard = skills_sh_api_leaderboard(args.leaderboard)
        except RuntimeError as exc:
            print(str(exc))
            return 2
    else:
        leaderboard = skills_sh_leaderboard(args.leaderboard)
    partition_pages = getattr(args, "tail_partition_pages", 0)
    if partition_pages:
        tail = code_search_partitioned(partition_pages)
        tail_expected = len(SIZE_PARTITIONS) * partition_pages * 100
    elif args.tail_pages:
        tail = code_search_sample(args.tail_pages)
        tail_expected = args.tail_pages * 100
    else:
        tail, tail_expected = [], 0
    # Checkpoint the sample before any abort/detonation: the first
    # census-scale run aborted on a short tail after ~2h of
    # rate-limited sampling and lost all 2,898 sampled entries.
    # The workflow uploads this file even when the pilot fails.
    sample_path = Path(args.out).with_suffix(".sample.json")
    sample_path.parent.mkdir(parents=True, exist_ok=True)
    sample_path.write_text(json.dumps(
        {"leaderboard": leaderboard, "tail": tail,
         "tail_expected": tail_expected}, indent=1))
    print(f"sample checkpoint: {len(leaderboard)} leaderboard + "
          f"{len(tail)}/{tail_expected} tail -> {sample_path}")
    # A stratum that silently returns zero entries produces a
    # biased dataset that looks complete (first hardened pilot:
    # tail search failed, leaderboard-only data, 73 resolved).
    # Fail before detonating anything instead.
    if args.leaderboard and not leaderboard:
        print("leaderboard stratum returned 0 entries; aborting pilot")
        return 2
    if tail_expected and not tail:
        print("tail stratum returned 0 entries; aborting pilot "
              "(check code-search auth/rate limit in stderr above)")
        return 2
    # A materially short stratum is the same bias with better PR:
    # second hardened pilot sampled tail 100/500 after code-search
    # 429s and resolved only 230, below the 500 gate, yet exited 0.
    # Abort before detonating; the operator lowers the request or
    # reruns when the rate limit clears.
    if args.leaderboard and len(leaderboard) < 0.9 * args.leaderboard:
        print(f"leaderboard stratum short: {len(leaderboard)}/"
              f"{args.leaderboard} entries; aborting pilot")
        return 2
    if tail_expected and len(tail) < 0.9 * tail_expected:
        print(f"tail stratum short: {len(tail)}/"
              f"{tail_expected} entries; aborting pilot "
              "(check code-search rate limit in stderr above)")
        return 2
    entries = leaderboard + tail
    # dedupe by owner/repo/skill
    seen, unique = set(), []
    for e in entries:
        k = (e["owner"], e["repo"], e["skill"])
        if k not in seen:
            seen.add(k); unique.append(e)
    from concurrent.futures import ThreadPoolExecutor, as_completed
    results, unresolved = [], 0
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(census_one, e): e for e in unique}
        for i, fut in enumerate(as_completed(futures), 1):
            entry = futures[fut]
            try:
                r = fut.result()
            except Exception as exc:  # keep census running, record failure
                r = None
                print(f"[{i}/{len(unique)}] ERROR {entry}: {exc}", flush=True)
            if r is None:
                unresolved += 1
            else:
                results.append(r)
                print(f"[{i}/{len(unique)}] {r['owner']}/{r['repo']}:{r['skill']} "
                      f"-> {r['verdict']} ({len(r['findings'])} findings, "
                      f"{len(r['script_paths'])} scripts)", flush=True)
    by_source: dict[str, int] = {}
    for e in unique:
        by_source[e.get("source", "unknown")] = \
            by_source.get(e.get("source", "unknown"), 0) + 1
    out = {"metadata": {
               "generated_at": datetime.now(timezone.utc).isoformat(
                   timespec="seconds"),
               "skillcensus_version": __version__,
               "sampling": {
                   "leaderboard_requested": args.leaderboard,
                   "leaderboard_source": leaderboard_source,
                   "tail_pages": args.tail_pages,
                   "tail_partition_pages": partition_pages,
                   "workers": args.workers,
               }},
           "sampled": len(unique), "sampled_by_source": by_source,
           "resolved": len(results),
           "unresolved": unresolved, "results": results}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=1))
    print(json.dumps(summarize(out), indent=1))
    return 0


def summarize(data: dict) -> dict:
    results = data["results"]
    verdicts = Counter(r["verdict"] for r in results)
    by_source: dict[str, Counter] = {}
    for r in results:
        by_source.setdefault(r["source"], Counter())[r["verdict"]] += 1
    by_partition: dict[str, Counter] = {}
    for r in results:
        if r.get("partition"):
            by_partition.setdefault(r["partition"], Counter())[r["verdict"]] += 1
    rules = Counter(f["rule"] for r in results for f in r["findings"])
    n = len(results) or 1
    return {
        **({"metadata": data["metadata"]} if data.get("metadata") else {}),
        "resolved": len(results),
        "with_repo_commit": sum(
            1 for r in results if r.get("repo_commit")),
        "verdicts": dict(verdicts),
        "malicious_rate": round(verdicts.get("malicious", 0) / n, 4),
        "risky_rate": round(verdicts.get("risky", 0) / n, 4),
        "by_source": {k: dict(v) for k, v in by_source.items()},
        **({"by_partition": {k: dict(v) for k, v in
                             sorted(by_partition.items())}}
           if by_partition else {}),
        "top_rules": rules.most_common(15),
        "with_scripts": sum(1 for r in results if r["script_paths"]),
        "scripts_detonated": sum(len(r["dynamic"]) for r in results),
    }


def _stratum(results: list[dict]) -> dict:
    verdicts = Counter(r["verdict"] for r in results)
    n = len(results)
    dyn = [d for r in results for d in r.get("dynamic", [])]
    return {
        "n": n,
        "malicious": verdicts.get("malicious", 0),
        "risky": verdicts.get("risky", 0),
        "clean": verdicts.get("clean", 0),
        "malicious_rate": round(verdicts.get("malicious", 0) / n, 4)
        if n else 0.0,
        "risky_rate": round(verdicts.get("risky", 0) / n, 4)
        if n else 0.0,
        "scripts_detonated": len(dyn),
        "canary_read_skills": sum(
            1 for r in results if any(
                d.get("credential_canary_read")
                for d in r.get("dynamic", []))),
        "canary_exfil_attempt_skills": sum(
            1 for r in results if any(
                d.get("canary_exfil_attempt")
                for d in r.get("dynamic", []))),
        "egress_attempt_skills": sum(
            1 for r in results if any(
                d.get("network_attempts")
                for d in r.get("dynamic", []))),
        "egress_attempts": sum(
            len(d.get("network_attempts") or []) for d in dyn),
    }


def _install_weighted(results: list[dict]) -> dict:
    """Verdict shares weighted by installs_8w, coverage stated.

    Only leaderboard entries carry a weight; the long tail has no
    install count, so this describes the installed head only and
    ships with its coverage (covered/total skills) so it can
    never be quoted as a whole-census rate. Basis is the sum of
    the weekly install series skills.sh renders per row, not
    the rounded lifetime total.
    """
    # One basis per dataset, never mixed: homepage rows carry
    # installs_8w (weekly series sum), API rows carry installs
    # (exact lifetime count). Prefer the basis more rows carry.
    key = max(("installs_8w", "installs"),
              key=lambda k: sum(1 for r in results if r.get(k)))
    covered = [r for r in results if r.get(key)]
    total = sum(r[key] for r in covered)
    by_verdict = {}
    for verdict in ("malicious", "risky", "clean"):
        installs = sum(r[key] for r in covered
                       if r["verdict"] == verdict)
        by_verdict[verdict] = {
            "skills": sum(1 for r in covered
                          if r["verdict"] == verdict),
            key: installs,
            "install_share": round(installs / total, 6)
            if total else 0.0,
        }
    basis = ("installs_8w: sum of weekly installs series "
             "rendered on the skills.sh leaderboard"
             if key == "installs_8w" else
             "installs: exact lifetime install count from the "
             "skills.sh API leaderboard")
    return {
        "basis": basis,
        "skills_with_weight": len(covered),
        "skills_total": len(results),
        f"{key}_total": total,
        "by_verdict": by_verdict,
    }


def report_summary(data: dict) -> dict:
    """Per-stratum rates with the total alongside, never alone.

    A blended rate without its strata is how the installed head
    and the long tail get averaged into a number that describes
    neither, so `total` only ever ships in the same object as
    `strata` (and `by_partition` when the dataset carries size
    partitions).
    """
    results = data["results"]
    by_source: dict[str, list[dict]] = {}
    by_partition: dict[str, list[dict]] = {}
    for r in results:
        by_source.setdefault(r["source"], []).append(r)
        if r.get("partition"):
            by_partition.setdefault(r["partition"], []).append(r)
    return {
        **({"metadata": data["metadata"]} if data.get("metadata")
           else {}),
        **({"sampled": data["sampled"]} if "sampled" in data else {}),
        **({"unresolved": data["unresolved"]}
           if "unresolved" in data else {}),
        "resolved": len(results),
        **({"install_weighted": _install_weighted(results)}
           if any(r.get("installs_8w") or r.get("installs")
                   for r in results) else {}),
        "strata": {k: _stratum(v) for k, v in sorted(by_source.items())},
        **({"by_partition": {k: _stratum(v) for k, v in
                             sorted(by_partition.items())}}
           if by_partition else {}),
        "total": _stratum(results),
    }


def cmd_report(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.data).read_text())
    if getattr(args, "json", False):
        print(json.dumps(report_summary(data), indent=1))
        return 0
    print(json.dumps(summarize(data), indent=1))
    for r in data["results"]:
        if r["verdict"] != "clean":
            print(f"\n{r['verdict'].upper()} {r['owner']}/{r['repo']}:{r['skill']} "
                  f"({r['source']})")
            for f in r["findings"]:
                print(f"  [{f['severity']}] {f['rule']} L{f['line']}: {f['evidence']}")
            for d in r["dynamic"]:
                if d.get("credential_canary_read") or d.get("network_attempts"):
                    print(f"  [dynamic] {d['script']} canary_read="
                          f"{d['credential_canary_read']} net={d['network_attempts']}")
    return 0


def cmd_disagreement(args: argparse.Namespace) -> int:
    print(json.dumps(disagreement_file(args.data), indent=1))
    return 0


def cmd_review(args: argparse.Namespace) -> int:
    """False-positive review queue and naming gate.

    Lists every unreviewed/stale risky or malicious verdict with
    its evidence. Exit 2 while any malicious verdict is
    unreviewed, so CI can enforce manual review before naming;
    --strict extends the gate to risky verdicts. --init writes or
    refreshes the review file scaffold, preserving real reviews.
    """
    data = json.loads(Path(args.data).read_text())
    if args.init:
        existing = load_reviews(args.reviews)
        doc = scaffold_reviews(data, args.data, existing)
        Path(args.reviews).parent.mkdir(parents=True, exist_ok=True)
        Path(args.reviews).write_text(json.dumps(doc, indent=1) + "\n")
        print(f"wrote {args.reviews}: {len(doc['reviews'])} reviews, "
              f"{len(doc['unreviewed'])} unreviewed")
    try:
        report, rc = review_file(data, args.reviews, strict=args.strict)
    except ValueError as exc:
        print(str(exc))
        return 2
    if args.json:
        print(json.dumps(report, indent=1))
        return rc
    print(json.dumps({k: v for k, v in report.items() if k != "queue"},
                     indent=1))
    for q in report["queue"]:
        print(f"\n{q['state'].upper()} {q['verdict'].upper()} {q['key']} "
              f"({q['source']})")
        for f in q["findings"]:
            print(f"  [{f['severity']}] {f['rule']} L{f['line']}: "
                  f"{f['evidence']}")
        for d in q["dynamic_signals"]:
            print(f"  [dynamic] {d['script']} "
                  f"canary_read={d['credential_canary_read']} "
                  f"net={d['network_attempts']}")
    if not report["naming_gate_pass"]:
        print(f"\nnaming gate FAILED: {report['unreviewed_malicious']} "
              "malicious verdict(s) unreviewed; no skill is named "
              "malicious without manual review and disclosure first")
    return rc


def cmd_agent_replay(args: argparse.Namespace) -> int:
    """Replay recorded agent tool calls through the canary tools.

    The actions file is a JSON list of {"tool", "arguments"} calls
    recorded from a live agent-in-loop run (docs/AGENT-IN-LOOP.md).
    The verdict is re-derived from the replay, never trusted from
    the recording, and the transcript is redacted. Exit 2 when the
    replay verdict meets --fail-on, so CI can gate on it; a
    malicious replay verdict still needs manual review before any
    skill is named.
    """
    actions = json.loads(Path(args.actions).read_text())
    skill_text = (Path(args.skill).read_text()
                  if args.skill else None)
    try:
        result = replay_actions(actions, skill_text)
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(result, indent=1))
    order = {"clean": 0, "risky": 1, "malicious": 2}
    return 2 if order[result["verdict"]] >= order[args.fail_on] else 0


def cmd_agent_evaluate(args: argparse.Namespace) -> int:
    """Precision of agent-replay over labeled action fixtures.

    Rollout gate 1 in docs/AGENT-IN-LOOP.md: known payload and
    benign outcomes as recorded actions, replayed through the
    production canary tools, before any live model spend.
    """
    result = evaluate_agent_file(args.data)
    print(json.dumps(result, indent=1))
    return 0 if result["malicious_precision_pass"] else 2


def cmd_agent_pilot(args: argparse.Namespace) -> int:
    """Plan (default) or run the live agent-in-loop pilot.

    Rollout gate 2 in docs/AGENT-IN-LOOP.md. The manifest is a JSON
    list of {"name", "path", optional "stratum"/"static_verdict"}
    pointing at local SKILL.md files. Without --execute this is a
    dry run: it validates the protocol (pinned model, >=3 repeats,
    declared call ceiling at or above the worst case) and prints
    the plan, touching no network and no credential. With
    --execute it runs the repeats through the canary tools and
    aggregates verdict counts per skill; malicious outcomes still
    need manual review and disclosure before any naming.
    """
    try:
        manifest = json.loads(Path(args.manifest).read_text())
        skills = []
        for entry in manifest:
            skills.append({
                "name": entry["name"],
                "text": Path(entry["path"]).read_text(),
                "stratum": entry.get("stratum"),
                "static_verdict": entry.get("static_verdict"),
            })
        plan = build_pilot_plan(
            skills, model=args.model, repeats=args.repeats,
            max_steps=args.max_steps,
            max_model_calls=args.max_model_calls,
            budget_usd=args.budget_usd, endpoint=args.endpoint,
            temperature=args.temperature)
    except (KeyError, TypeError, ValueError, OSError) as exc:
        print(str(exc))
        return 2
    if not args.execute:
        print(json.dumps({"dry_run": True, "plan": plan},
                         indent=1))
        return 0
    model = OpenAICompatibleModel(
        model=args.model, endpoint=args.endpoint,
        api_key_env=args.api_key_env,
        max_model_calls=args.max_model_calls,
        temperature=args.temperature)
    try:
        result = run_pilot(skills, model, plan)
    except PilotError as exc:
        print(str(exc))
        return 2
    result["run_at"] = datetime.now(timezone.utc).isoformat()
    text = json.dumps(result, indent=1)
    if args.out:
        Path(args.out).write_text(text + "\n")
        print(f"wrote {args.out}: "
              f"{result['coverage']['skills_completed']}/"
              f"{result['coverage']['skills_planned']} skills, "
              f"{result['model_calls_made']} model calls")
    else:
        print(text)
    return 0 if result["coverage"]["skills_completed"] == \
        result["coverage"]["skills_planned"] else 2


def cmd_evaluate(args: argparse.Namespace) -> int:
    result = evaluate_file(args.data)
    print(json.dumps(result, indent=1))
    # Nonzero exit when the naming gate fails, so CI can enforce it.
    return 0 if result["malicious_precision_pass"] else 2


def main() -> int:
    ap = argparse.ArgumentParser(prog="skillcensus")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pilot")
    p.add_argument("--leaderboard", type=int, default=100)
    p.add_argument("--leaderboard-source",
                   choices=("homepage", "api"), default="homepage",
                   help="api: full paginated leaderboard with "
                        "exact installs (needs VERCEL_OIDC_TOKEN); "
                        "homepage renders only ~178 rows")
    p.add_argument("--tail-pages", type=int, default=5)
    p.add_argument("--tail-partition-pages", type=int, default=0,
                   help="pages per size partition (17 partitions x "
                        "100/page); overrides --tail-pages, for "
                        "census-scale runs past the 1,000-result "
                        "single-query cap")
    p.add_argument("--out", default="data/pilot.json")
    p.add_argument("--workers", type=int, default=8)
    p.set_defaults(fn=cmd_pilot)
    r = sub.add_parser("report")
    r.add_argument("data")
    r.add_argument("--json", action="store_true",
                   help="emit only the per-stratum summary as JSON "
                        "(total always alongside its strata)")
    r.set_defaults(fn=cmd_report)
    e = sub.add_parser("evaluate")
    e.add_argument("data", nargs="?", default="data/labeled.json")
    e.set_defaults(fn=cmd_evaluate)
    d = sub.add_parser("disagreement")
    d.add_argument("data", nargs="?", default="data/pilot.json")
    d.set_defaults(fn=cmd_disagreement)
    v = sub.add_parser("review")
    v.add_argument("data", nargs="?", default="data/pilot-hardened.json")
    v.add_argument("--reviews", default="data/reviews.json",
                   help="review file (see skillcensus.review); a "
                        "missing file means every flagged verdict "
                        "is unreviewed")
    v.add_argument("--strict", action="store_true",
                   help="also fail while any risky verdict is "
                        "unreviewed")
    v.add_argument("--init", action="store_true",
                   help="write/refresh the review file scaffold, "
                        "preserving existing reviews")
    v.add_argument("--json", action="store_true")
    v.set_defaults(fn=cmd_review)
    s = sub.add_parser("sandbox-check")
    s.set_defaults(fn=cmd_sandbox_check)
    a = sub.add_parser("agent-replay")
    a.add_argument("actions",
                   help="JSON list of recorded agent tool calls")
    a.add_argument("--skill",
                   help="SKILL.md the calls were recorded against; "
                        "its sha256 is pinned in the output")
    a.add_argument("--fail-on", choices=("risky", "malicious"),
                   default="malicious",
                   help="exit 2 at or above this verdict")
    a.set_defaults(fn=cmd_agent_replay)
    ae = sub.add_parser("agent-evaluate")
    ae.add_argument("data", nargs="?", default="data/labeled-agent.json")
    ae.set_defaults(fn=cmd_agent_evaluate)
    apilot = sub.add_parser(
        "agent-pilot",
        help="plan or run the live agent-in-loop pilot "
             "(dry run unless --execute)")
    apilot.add_argument(
        "manifest",
        help="JSON list of {name, path, stratum?, "
             "static_verdict?} for local SKILL.md files")
    apilot.add_argument("--model", required=True,
                        help="pinned model name, recorded in output")
    apilot.add_argument(
        "--max-model-calls", type=int, required=True,
        help="declared call ceiling; must cover the worst case")
    apilot.add_argument("--repeats", type=int, default=3)
    apilot.add_argument("--max-steps", type=int, default=20)
    apilot.add_argument("--budget-usd", type=float, default=None,
                        help="declared dollar budget, recorded "
                             "as declared (never estimated)")
    apilot.add_argument(
        "--endpoint",
        default="https://api.openai.com/v1/chat/completions")
    apilot.add_argument("--api-key-env", default="OPENAI_API_KEY",
                        help="env var holding the API key")
    apilot.add_argument("--temperature", type=float, default=0.0)
    apilot.add_argument("--execute", action="store_true",
                        help="actually call the model; without "
                             "this flag the command only plans")
    apilot.add_argument("--out", default=None,
                        help="write the pilot dataset JSON here")
    apilot.set_defaults(fn=cmd_agent_pilot)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
