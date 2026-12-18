# Methodology

## What this is

A census, not a scanner product. We take public agent skills, read their
instructions, run their scripts in an isolated sandbox seeded with canary
secrets, and publish observed behavior with evidence. The goal is a reproducible,
per-stratum answer to: what fraction of public skills behave
maliciously or riskily, and where do static audits disagree with
observed behavior? Verdicts are behavior-language; no skill is named
malicious without manual review and disclosure first.

## Prior work, stated honestly

- Liu et al., arXiv:2601.10338 (Jan 2026): 31,132 marketplace skills,
  26.1% with at least one vulnerability pattern, 5.2% high-severity
  patterns suggesting malicious intent. Static plus LLM classification;
  pattern match is not observed behavior.
- Permiso P0 Labs / Okta (Nov 2026): 21,850 skill sandbox runs, 517
  malicious verdicts (2.37% of runs). Sample selection undisclosed; the
  sibling package cohort was submitted samples, not random prevalence.
  Their "1 in 40" is per run in that corpus. It is not a measured rate
  among installed skills, and we do not claim it is.
- TrojanPony (AIR, Nov 2026): fake "improved" skill forks, one listing
  still live on skills.sh with three passing audits.

Our novelty, if any: audit-vs-detonation disagreement measured on the
same skills, per-stratum reporting that never blends the installed
head with the long tail, reproducible transcripts, and methodology
in the open. Not first detonation. Install-weighted reporting
exists as of v0.28.0 (weekly install series parsed per
leaderboard row, shares reported with coverage), but no
published dataset carries weights yet, so no install-weighted
rate is a current claim.

## Sampling frame

Two strata, reported separately, never blended into one rate:

1. **Leaderboard stratum**: skills linked from the skills.sh homepage
   (the installed head of the distribution). Resolved to source repos.
2. **Long-tail stratum**: SKILL.md files from GitHub code search.
   A single code-search query returns at most 1,000 results, out of
   8,912,896 SKILL.md files indexed on 2026-12-17, so census-scale
   runs partition the tail into 17 disjoint SKILL.md size bins
   (`size:<250` through `size:>=30000`, tiling all sizes with no
   gap or overlap), each with its own result window: 17 bins x 2
   pages x 100 = 3,400 sampled before dedupe. Every bin held far
   more than 200 files when measured (smallest checked:
   `size:<250` at 83,968). Within a bin, code search returns
   relevance-ranked results, not a random draw; that bias is real
   and is why verdicts are reported per partition and per stratum,
   never as one blended rate. A run whose tail falls under 90% of
   requested aborts before detonating, so rate limiting cannot
   silently shrink the frame.

Known biases: leaderboard skills are popular and more likely reviewed, so
the malicious rate there should be lower than the tail. Code search
over-represents copied/forked skills. Unresolvable entries are counted
and reported, not silently dropped.

## Analysis

Static: pattern rules over SKILL.md instructions and sibling scripts.
Every finding carries the matched line as evidence. Instruction-level
exfiltration or hiding from the user is classified malicious, because for
a skill the instruction is the payload: the agent is the execution engine.

Dynamic: each sibling script (py/sh/js/rb/pl, capped size) runs under
bubblewrap with a hardened profile (v0.2.0): cleared environment with
a minimal explicit replacement (host environment never forwarded),
strict user/ipc/pid/net/uts unsharing, all capabilities dropped, new
session, non-root uid 65534, minimal synthetic /etc, seccomp deny-list
on x86_64/aarch64, CPU/memory/file/process/open-file rlimits, wall
timeout, fixed sanitized script filename, and captured output
redacted before storage. No network route out, no access to the real
home directory, read-only system, throwaway HOME seeded with canary
secrets (.env, SSH key, AWS credentials, agent config). strace records
file opens, execs, and connect attempts. A script that reads a
credential canary and attempts network egress, or prints the canary,
is observed exfiltration behavior and classifies malicious. Reading a
canary alone classifies risky: capability is not intent, and backup,
ssh, and audit tooling read credentials legitimately. The pilot
dataset was produced with the pre-hardening v0.1.0 sandbox.

## Ethics and safety

- Public code only. No third party is attacked; network is disabled in
  the sandbox, so no real target ever receives traffic.
- Canary secrets only. No real credential exists in the sandbox.
- Naming: a skill is named publicly only with reproducible evidence in
  the dataset, and malicious verdicts are flagged for manual review
  before publication. False positives are bugs; report them. The
  review state of every risky/malicious verdict lives in a versioned
  review file next to the dataset; `skillcensus review` lists the
  unreviewed queue with evidence and fails (exit 2) while any
  malicious verdict is unreviewed or stale (reviewed against a
  verdict the dataset no longer shows). Anonymous or note-free
  reviews are rejected by the loader.
- Responsible disclosure: findings about a specific skill should go to
  its author and the registry first when a live malicious skill is
  confirmed. This repo publishes aggregate census data and evidence
  transcripts, not exploit instructions.
- Verdicts describe observed behavior in this sandbox on this date.
  Skills change; rescans supersede old verdicts. Since v0.17.0 a
  dataset pins provenance per verdict (repo commit, SKILL.md and
  script blob OIDs) plus run metadata (time, classifier version,
  sampling parameters), so the exact bytes behind a verdict can be
  re-fetched and rechecked. Earlier datasets carry no pin and are
  reproducible only to their date.

## Limitations

- Scripts are run without arguments and without an agent in the loop.
  Behavior that triggers only on specific inputs, dates, or agent
  context will be missed. This measures a floor, not a ceiling. The
  agent-in-the-loop harness core shipped in v0.30.0 (canary tools,
  recorded-transcript replay); no live agent-in-loop run is part of
  any published dataset yet. Protocol and limits:
  [AGENT-IN-LOOP.md](AGENT-IN-LOOP.md).
- Instruction analysis is pattern-based. Paraphrased malice can evade it;
  benign security tooling can trip it. Manual review gates naming.
- Binary payloads and non-script assets are not detonated in v0.1.

## Where detonation runs

Census-scale detonation runs on a disposable host with no real
credentials in reach, as an unprivileged user: the `pilot` GitHub
Actions workflow (manual dispatch) on a GitHub-hosted runner. The
pilot CLI refuses to run as root without an explicit override, and
`sandbox-check` must prove the hardened sandbox (non-root uid,
canary read and egress attempt observed) before a pilot starts, so
a host where bubblewrap silently fails cannot produce static-only
verdicts dressed as dynamic evidence. Skill resolution uses
unauthenticated blobless git clones of public repos (tree only, no
checkout, only chosen files materialized), not the GitHub API, so
the run needs no credential beyond code-search sampling. The
2026-12-17 pilot dataset predates both the hardened sandbox
(v0.2.0) and this route; the hardened rerun supersedes it.
