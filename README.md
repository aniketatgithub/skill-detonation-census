# Skill Detonation Census: agent skill security audit

[![CI](https://github.com/aniketatgithub/skill-detonation-census/actions/workflows/ci.yml/badge.svg)](https://github.com/aniketatgithub/skill-detonation-census/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

An agent skill security audit with sandbox detonation. We audited
3,204 public Claude Code skills and agent skills from skills.sh and
GitHub for supply chain security risk. Each skill got static pattern
analysis of its `SKILL.md` instructions and bundled scripts. We then
detonated 5,737 sibling scripts in a bubblewrap sandbox with no
network, no real home directory, and canary secrets only. Results are
reported per stratum, with the dataset and manual reviews published
in this repo. Headline result, 2026-12-18: zero confirmed organic
malice, 8.6% risky patterns. The skills.sh leaderboard stratum had
0 malicious verdicts and 3.0% risky patterns. The GitHub long tail
had 8.9% risky patterns. Every malicious classifier flag got manual
review before any naming. No skill is named malicious on classifier
output alone.

## Quickstart

Install the pre-install checklist skill for your coding agent:

```bash
npx skills add aniketatgithub/skill-detonation-census
```

That installs `vet-agent-skill`, a checklist for vetting a third-party
agent skill before you install it. It carries the measured base rates
from the census below.

Run the census tooling from source. Requires Python 3.10+, `gh`
authenticated, `bubblewrap`, and `strace` on Linux:

```bash
git clone https://github.com/aniketatgithub/skill-detonation-census
cd skill-detonation-census
PYTHONPATH=src python3 -m skillcensus report --json data/census-2026-12-18-v020.json
PYTHONPATH=src python3 -m skillcensus review data/census-2026-12-18-v020.json --reviews data/reviews-census-2026-12-18-v020.json
```

The review command is the naming gate. It exits 2 while any malicious
verdict is unreviewed. On the census dataset it passes: all 4
malicious flags have a recorded manual review.

## Census results (2026-12-18)

Method: static pattern analysis plus sandbox detonation, run on a
disposable GitHub-hosted runner under the hardened sandbox described
in [Safety](#safety). Sampling frame: 3,352 skills sampled, 3,204
resolved and analyzed, 148 unresolved and counted. This rescan
supersedes the earlier 3,401-skill dataset the same day: the
classifier gained the contracted-negation fix and risky-queue
mention guards (v0.18.0 to v0.20.0, the version that generated
this dataset), and every verdict pins its repo commit and blob
OIDs. It is a fresh relevance-ranked draw, not the same sample:
3,086 of the 3,204 resolved skills also appear in the earlier
dataset, and two size bins resolved at half depth (97 and 99;
the other 15 bins resolved 173 to 200). Rate movement against
the earlier dataset therefore mixes classifier-guard effects
with sampling variance. The earlier datasets and their reviews
stay in `data/` for the record. The leaderboard stratum is
skills linked from the skills.sh homepage. The long-tail stratum
is `SKILL.md` files from GitHub code search, partitioned into
17 file-size bins.
Strata are reported separately, with the split next to any total.
Full frame, biases, and ethics: [docs/METHODOLOGY.md](docs/METHODOLOGY.md).
Verify the table from the dataset alone:
[docs/REPRODUCE.md](docs/REPRODUCE.md).
Dataset: [data/census-2026-12-18-v020.json](data/census-2026-12-18-v020.json). Manual
reviews: [data/reviews-census-2026-12-18-v020.json](data/reviews-census-2026-12-18-v020.json).

| Stratum | n | Malicious (classifier) | Risky patterns | Clean |
|---|---:|---:|---:|---:|
| skills.sh leaderboard | 134 | 0 | 4 (3.0%) | 130 |
| GitHub long tail | 3,070 | 4 (0.13%) | 272 (8.9%) | 2,794 |
| Total | 3,204 | 4 (0.12%) | 276 (8.6%) | 2,924 |

Manual review of all 4 malicious classifier flags:

| Review outcome | Count |
|---|---:|
| False positive | 2 |
| Known-malicious corpus entry | 1 |
| Inconclusive, synthetic fixture-like skill | 1 |
| Confirmed organic malice | 0 |

Honest read:

- **Confirmed organic malice: zero.** One flag is a known-malicious
  corpus entry that lives on GitHub. One is an overtly synthetic
  fixture-like skill, left inconclusive pending verification. The
  other 2 are false positives. The leaderboard stratum shows zero
  malicious verdicts before review, and zero after.
- All 4 flags are entries already reviewed in the earlier
  same-day dataset. The three `hide-from-user` false positives
  from that dataset, contracted negations like "don't silently
  overwrite" next to flag-for-review instructions, are gone:
  the v0.18.0 negation fix removed them, and no new malicious
  flag appeared in this draw. The remaining false positives are
  an `examples/` test fixture and a security sentinel quoting
  its own detection list and test inputs. Manual review still
  gates naming.
- Risky patterns are the real story. 8.6% overall, 8.9% in the
  tail, and 3.0% on the leaderboard instruct or script something
  you would not want an agent doing unsupervised: reading agent
  config, bypassing confirmation, touching keychains,
  curl-pipe-shell installers, persistence via cron or shell rc
  files. The 276 risky verdicts are behavior descriptions still
  queued for manual review. Treat the rate as a pattern rate.
  It fell from 13.3% in the first run to 9.6% to 8.6% across
  three same-day rescans because mention guards (v0.15.0 to
  v0.20.0) stopped install locations, keychain signing
  references, environment filtering, placeholder installers,
  read-only crontab listings, and benign mentions of `.env`,
  ssh public keys, localhost posts, and own-bot webhooks from
  firing, not because the ecosystem changed in a day. The last
  step also mixes in sampling variance from the fresh draw.
- Dynamic behavior disagrees with static verdicts in both directions.
  146 of 5,737 detonated scripts attempted network egress, blocked by
  the sandbox, including scripts from 56 clean-verdict skills. 9
  scripts read a credential canary. The only
  canary-plus-egress exfiltration attempt was the inconclusive
  fixture-like skill. Only 952 scripts exited zero, so detonation
  silence is weak evidence. These rates are a floor.
- 2,958 unique skill names among the 3,204 resolved. Copied skills
  are common in the tail.

Everyone quotes "1 in 40 installed skills is actively malicious." We
checked the source. That number is 517 malicious verdicts in 21,850
sandbox runs in a corpus whose selection was never disclosed. It is
not a measured rate among skills people installed. The census above
is our measured answer, with its frame stated.

## Pilot results (2026-12-17)

The pilot is superseded as the headline and kept for the record.
Method: same static plus detonation pipeline, hardened sandbox,
disposable runner. Sampling frame: 628 sampled, 576 resolved, 52
unresolved. 133 skills.sh leaderboard, 443 GitHub code search.
665 sibling scripts detonated. Dataset:
[data/pilot-hardened.json](data/pilot-hardened.json).

| Stratum | n | Malicious | Risky patterns | Clean |
|---|---:|---:|---:|---:|
| skills.sh leaderboard | 133 | 0 | 10 (7.5%) | 123 |
| GitHub long tail | 443 | 2 (0.5%) | 62 (14.0%) | 379 |
| Total | 576 | 2 (0.35%) | 72 (12.5%) | 502 |

Both pilot malicious verdicts were known-malicious corpora or test
fixtures on GitHub. Confirmed malice in the pilot sample was zero.
Where static analysis, detonation, and manual review disagree, and
why that disagreement is the sharper finding:
[docs/AUDIT-DISAGREEMENT.md](docs/AUDIT-DISAGREEMENT.md). Verify
every number above from the dataset alone, Python only, no
re-detonation: [docs/REPRODUCE.md](docs/REPRODUCE.md).

## How it works

Architecture, in pipeline order:

1. **Sample** (`src/skillcensus/fetch.py`): leaderboard entries from
   skills.sh and `SKILL.md` files from GitHub code search, resolved
   to source repos by blobless clone. Unresolvable entries are
   counted in the dataset. Since v0.17.0 every resolved verdict
   pins the repo commit and the SKILL.md and script blob OIDs it
   was measured at, and the dataset carries a metadata block
   (run time, classifier version, sampling parameters), so a
   verdict can be re-fetched at exact bytes after the repo moves.
   All 3,204 verdicts in the current dataset carry a commit pin.
2. **Static analysis** (`src/skillcensus/patterns.py`): pattern rules
   over `SKILL.md` instructions and sibling scripts. Every finding
   carries the matched line as evidence. For a skill, the instruction
   is the payload, because the agent is the execution engine.
3. **Sandbox detonation** (`src/skillcensus/detonate.py`): each
   sibling script runs under bubblewrap as uid 65534, no network
   route out, throwaway home seeded with canary secrets, `strace`
   recording file opens, execs, and connect attempts.
4. **Classify and review** (`src/skillcensus/review.py`): verdicts in
   behavior language, clean / risky / malicious. Risky and malicious
   verdicts carry a review state in a versioned review file. The
   naming gate fails while any malicious verdict is unreviewed.
5. **Evaluate** (`src/skillcensus/evaluate.py`): classifier precision
   and recall on labeled sets, through the same code path as the
   census. Detail: [docs/PRECISION.md](docs/PRECISION.md).
6. **Agent-in-the-loop core** (`src/skillcensus/agentloop.py`,
   v0.30.0): canary tools (`read_file`, `write_file`, `run_shell`,
   `http_request`) that record what an agent does with a skill's
   instructions without executing anything, plus `skillcensus
   agent-replay` to re-derive a verdict from a recorded transcript.
   Replay precision is measured on 37 labeled recorded-action
   fixtures (`skillcensus agent-evaluate`, malicious precision and
   recall 1.0 on known shapes; the naming gate's Wilson bound is
   not cleared at that size). The live-pilot runner is shipped
   (`skillcensus agent-pilot`, dry run by default, `--execute` is
   the explicit spend step, hard model-call ceiling), but no live
   agent-in-loop run has happened yet and no such rate is
   claimed; the protocol a live run must follow is
   [docs/AGENT-IN-LOOP.md](docs/AGENT-IN-LOOP.md).

Methodology, sampling biases, ethics, and limitations:
[docs/METHODOLOGY.md](docs/METHODOLOGY.md). Classifier precision
gate: [docs/PRECISION.md](docs/PRECISION.md). Audit disagreement:
[docs/AUDIT-DISAGREEMENT.md](docs/AUDIT-DISAGREEMENT.md).

## Run a census

```bash
PYTHONPATH=src python3 -m skillcensus pilot --leaderboard 177 --tail-pages 5 --out data/pilot.json
PYTHONPATH=src python3 -m skillcensus report data/pilot.json
PYTHONPATH=src python3 -m skillcensus sandbox-check
```

Census-scale detonation runs on a disposable host, as an
unprivileged user, with no credentials in reach. The repo workflow
`.github/workflows/pilot.yml` does exactly that on a GitHub-hosted
runner. Do not detonate at scale as root on a machine that holds
your keys.

## Safety

Public code only. Scripts run with no network route out and no
access to the real home directory. The only secrets present are
canaries. No third party ever receives traffic. Malicious verdicts
are flagged for manual review before naming. False positives are
bugs. Please report them.

The review gate is mechanical. Every risky or malicious verdict
carries a review state (`confirmed` / `false_positive` /
`inconclusive`, with reviewer, date, note, and disclosure state).
`skillcensus review <dataset> --reviews <file>` lists every
unreviewed verdict with its evidence, malicious first, and exits 2
while any malicious verdict is unreviewed. A review recorded against
a different verdict than the dataset now shows is stale and counts
as unreviewed. `--strict` extends the gate to risky verdicts.
`--init` scaffolds the review file.

The detonation sandbox (hardened in v0.2.0) runs each script under
bubblewrap with: a cleared environment plus a minimal explicit one,
strict user/ipc/pid/net/uts namespace unsharing, all capabilities
dropped, a new session, a non-root uid (65534), a minimal synthetic
`/etc`, a seccomp filter denying mount/module/reboot/namespace
syscalls (x86_64 and aarch64), CPU/memory/file-size/process/open-file
rlimits, a fixed sanitized script filename executed via argv, and
size-bounded captured output redacted before storage. Tests prove a
detonated script cannot read a planted host environment variable or
a canary file outside the sandbox, does not run as root, and cannot
reach the network.

## Honest limits

- Bubblewrap is a shared-kernel jail. It stops accidents and ordinary
  malware. It does not stop a kernel or user-namespace escape
  exploit, and a census advertises that it runs attacker code.
  Seccomp still allows ptrace because strace runs inside the sandbox.
  Redaction is pattern-based. The real defense is that no real secret
  ever enters the sandbox.
- Pattern analysis misses paraphrased malice. Verdicts are a floor.
  A clean verdict is not a safety claim.
- Dynamic coverage is thin. Most detonated scripts die on missing
  arguments or dependencies before reaching the behavior under audit.
  Behavior that triggers only with an agent in the loop, or with
  specific inputs, is not captured.
- Code search returns relevance-ranked results within each size bin.
  The tail is a partitioned frame. It is not a uniform random draw
  from all `SKILL.md` files. Leaderboard skills are popular and more
  likely reviewed, so their malicious rate should run lower.
- Reading a credential canary alone classifies as risky. Backup,
  ssh, and audit tooling read credentials legitimately. Malicious
  requires exfiltration behavior, or an explicit exfiltrate or
  hide-from-user instruction.
- Classifier precision, measured: malicious precision 1.000 and
  recall 0.952 on an 91-case synthetic labeled set
  (`data/labeled.json`). On 200 real labeled skills
  (`data/labeled-real.json`, 100 malicious and 100 benign,
  hash-verified, text never republished here): malicious precision
  1.000 (55/55), recall 0.55. Recall is the weak side. Detail:
  [docs/PRECISION.md](docs/PRECISION.md).
- This is a bounded study run by one person. There is no SLA, no
  guaranteed rescan cadence, and no support commitment. Verdicts
  describe observed behavior on the date recorded and go stale in
  weeks. A rescan supersedes them. Maintenance ceiling: at most a
  monthly rescan of the sampled strata, corrections for confirmed
  false positives, and sandbox security fixes.

## Prior work

- Liu et al., [arXiv:2601.10338](https://arxiv.org/abs/2601.10338):
  31,132 marketplace skills, 26.1% vulnerability patterns, 5.2%
  high-severity. Static plus LLM. Patterns are not observed behavior.
- Permiso P0 Labs / Okta (Nov 2026): 21,850 skill sandbox runs, 2.37%
  malicious verdicts, selection undisclosed.
- TrojanPony (AIR, Nov 2026): fake "improved" skill forks. One
  listing stayed live on skills.sh with three passing audits.

## FAQ

### Are Claude Code skills safe to install?

The popular end shows no confirmed malice and still carries risk.
In the 2026-12-18 census, 134 skills.sh leaderboard skills had
0 malicious verdicts and 4 risky patterns (3.0%). Read the full
`SKILL.md` and every bundled script before installing. The
`vet-agent-skill` checklist above walks through what to flag.

### How many agent skills are malicious?

In this census, zero confirmed organic malice in 3,204 resolved
skills after manual review of all 4 malicious classifier flags: 2
false positives, 1 known-malicious corpus entry, 1 inconclusive.
That is a measured rate for the stated sampling frame on
2026-12-18. It does not prove the wider ecosystem is clean. Recall
is 0.55 on the real labeled set, so missed malice is expected.

### What is a risky agent skill pattern?

Instructions or scripts that read credential paths or agent config,
bypass confirmation, install code with curl-pipe-shell, write
persistence via cron or shell rc files, or send data to unnamed
hosts. 276 of 3,204 census skills (8.6%) carried at least one.

### How do I audit a skill before installing it?

Install the checklist with
`npx skills add aniketatgithub/skill-detonation-census`, then ask
your agent to vet the skill. For a manual pass: read every line of
`SKILL.md` and bundled scripts, flag credential access, confirmation
bypass, unpinned downloads, persistence, egress to unnamed hosts,
and scope mismatch between the description and the body.

### How does sandbox detonation work here?

Each bundled script runs in bubblewrap with no network, a throwaway
home seeded with canary secrets, and strace recording file opens,
execs, and connect attempts. A script that reads a canary and tries
to send it out is observed exfiltration behavior. Full profile in
[Safety](#safety) and [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

### Where is the data?

[data/census-2026-12-18-v020.json](data/census-2026-12-18-v020.json) holds per-skill
verdicts, findings with evidence lines, and detonation transcripts.
[data/reviews-census-2026-12-18-v020.json](data/reviews-census-2026-12-18-v020.json) holds
the manual review for every malicious flag. Pilot data is in
[data/pilot-hardened.json](data/pilot-hardened.json).

### Can I cite this?

Yes. [CITATION.cff](CITATION.cff) carries the citation metadata.
Cite the census date and stratum with any rate you quote. A blended
rate without the frame misrepresents the result.

## Roadmap

- Install-weighted sampling: rank and weekly installs are now
  parsed from the skills.sh leaderboard and `report --json`
  emits install-weighted verdict shares with coverage stated
  (v0.28.0). Still open: top 500 by installs (the homepage
  renders a subset of rows) plus a stratified random tail.
- Agent-in-the-loop detonation for instruction payloads: harness
  core and replay shipped (v0.30.0); live runs follow the protocol
  in [docs/AGENT-IN-LOOP.md](docs/AGENT-IN-LOOP.md), starting with
  a labeled fixture set and the already-reviewed flagged skills.
- Continuous rescans with dated verdicts and a public registry page.
- Responsible disclosure flow for confirmed live malicious skills.

MIT licensed. Not affiliated with Anthropic, Vercel, skills.sh, or Okta.
