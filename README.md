# Skill Detonation Census

We detonated public agent skills in a sandbox and published what they
actually do: behavior-language verdicts, reported per stratum, with
reproducible evidence. No skill is named malicious without manual
review and disclosure first.

Everyone quotes "1 in 40 installed skills is actively malicious." We
checked the source: that number is 517 malicious verdicts in 21,850
sandbox runs in a corpus whose selection was never disclosed. It is not
a measured rate among skills people installed. So we measured.

## Census results (2026-12-18)

3,105 skills resolved and analyzed under the hardened sandbox on a
disposable runner (3,252 sampled, 147 unresolved): 134 from the
skills.sh leaderboard (the installed head), 2,971 from GitHub code
search across 17 file-size partitions (the long tail, 174-200
resolved per partition). 5,187 sibling scripts detonated in
bubblewrap as uid 65534: no network, no real home directory, canary
secrets only. Full dataset: `data/census-3000.json`; manual reviews
of every malicious verdict: `data/reviews-census-3000.json`
(`skillcensus review` naming gate passes).

| Stratum | n | Malicious (classifier) | Risky patterns | Clean |
|---|---:|---:|---:|---:|
| skills.sh leaderboard | 134 | 0 | 10 (7.5%) | 124 |
| GitHub long tail | 2,971 | 16 (0.54%) | 403 (13.6%) | 2,552 |
| Total | 3,105 | 16 (0.52%) | 413 (13.3%) | 2,676 |

Honest read, after manual review of all 16 malicious verdicts:

- **Confirmed organic malice: zero.** One verdict is a known-malicious
  corpus entry that lives on GitHub, one is an overtly synthetic
  fixture-like skill left inconclusive pending verification, and 14
  are false positives. The installed head again shows zero malicious
  verdicts before review, not just after.
- The false positives are mostly one rule: `hide-from-user` fired on
  negations and protective instructions ("do not silently delete",
  "do not reveal answers until the user submits", a security tool
  listing the patterns it watches for). That is a classifier precision
  bug we are fixing; it is also why no skill here is named malicious
  on classifier output alone.
- Risky patterns are the real story at scale too: 13.3% overall,
  13.6% in the tail, 7.5% on the leaderboard instruct or script
  something you would not want an agent doing unsupervised. The 413
  risky verdicts are behavior descriptions, still queued for manual
  review; treat the rate as a pattern rate, not an adjudicated one.
- Dynamic behavior disagrees with static verdicts in both directions:
  132 of 5,187 detonated scripts attempted network egress (blocked),
  including scripts from 37 clean-verdict skills. 8 scripts from 6
  skills read a credential canary; the only canary-plus-egress exfil
  attempt was the fixture-like inconclusive skill. Only 917 scripts
  exited zero, so detonation silence is weak evidence: this is a
  floor, not a ceiling.
- 2,863 unique skill names among the 3,105 resolved; copied skills
  are common in the tail.

This meets the Dec 31 gate (3,000 resolved, publishable, review queue
on every malicious verdict) on Dec 18. The pilot below is superseded
as the headline but kept for the record.

## Pilot results (2026-12-17)

576 skills resolved and analyzed under the hardened sandbox on a
disposable runner (628 sampled, 52 unresolved): 133 from the
skills.sh leaderboard (the installed head), 443 from GitHub code
search (the long tail). 665 sibling scripts detonated in bubblewrap
as uid 65534: no network, no real home directory, canary secrets
only. This supersedes the first pilot (`data/pilot.json`, 531
resolved, pre-hardening sandbox); the Dec 24 gate (sandbox
hardening, labeled precision, 500-skill pilot) is met.

| Stratum | n | Malicious | Risky patterns | Clean |
|---|---:|---:|---:|---:|
| skills.sh leaderboard | 133 | 0 | 10 (7.5%) | 123 |
| GitHub long tail | 443 | 2 (0.5%) | 62 (14.0%) | 379 |
| Total | 576 | 2 (0.35%) | 72 (12.5%) | 502 |

Honest read:

- The installed head looks clean. Zero malicious among leaderboard
  skills in this pilot.
- Both malicious verdicts were known-malicious corpora and test
  fixtures that live on GitHub, not skills anyone installed from a
  registry. Excluding those, confirmed malice in this random sample
  was zero.
- Risky patterns are the real story: about 1 in 8 skills overall, 1 in
  7 in the tail, instruct or script something you would not want an
  agent doing unsupervised: reading agent config, bypassing
  confirmation, touching keychains, curl-pipe-shell installers,
  persistence via cron or shell rc files.
- No detonated script read a credential canary. 12 of 665 attempted
  network egress (blocked by the sandbox). Behavior that triggers only
  with an agent in the loop or specific inputs is not captured here;
  this is a floor, not a ceiling.

Full dataset with per-skill evidence: `data/pilot-hardened.json`. Methodology,
sampling biases, ethics, and limitations: `docs/METHODOLOGY.md`.

Where the auditors disagree is the sharper finding: static analysis
flagged 78 skills, but of the 48 flagged skills with detonated
scripts only 3 attempted network egress and 0 read a canary, while
7 clean-verdict skills did attempt egress. Dynamic coverage is
thin (130 of 665 scripts exited zero; 533 died on missing
arguments or dependencies), so detonation silence is weak evidence.
In the superseded first pilot, first-pass verdicts also disagreed
with manual review on 6 skills, 5 of them malicious downgraded to
risky. Deduplicating copied skills (576 resolved, 507 unique
names) moves risky from 12.5% to 12.2%. Detail and reproduction:
`docs/AUDIT-DISAGREEMENT.md` via
`python3 -m skillcensus disagreement data/pilot-hardened.json`.

## Prior work

- Liu et al., [arXiv:2601.10338](https://arxiv.org/abs/2601.10338):
  31,132 marketplace skills, 26.1% vulnerability patterns, 5.2%
  high-severity. Static plus LLM; patterns are not observed behavior.
- Permiso P0 Labs / Okta (Nov 2026): 21,850 skill sandbox runs, 2.37%
  malicious verdicts, selection undisclosed.
- TrojanPony (AIR, Nov 2026): fake "improved" skill forks; one listing
  stayed live on skills.sh with three passing audits.

## Run it

Requires Python 3.10+, `gh` authenticated, `bubblewrap`, `strace`.

```bash
PYTHONPATH=src python3 -m skillcensus pilot --leaderboard 177 --tail-pages 5 --out data/pilot.json
PYTHONPATH=src python3 -m skillcensus report data/pilot.json
PYTHONPATH=src python3 -m skillcensus review data/pilot-hardened.json --reviews data/reviews-pilot-hardened.json
```

Just want the pre-install checklist for your coding agent, grounded
in the pilot base rates above:

```bash
npx skills add aniketatgithub/skill-detonation-census
```

## Safety

Public code only. Scripts run with no network route out and no access
to the real home directory; the only secrets present are canaries.
No third party ever receives traffic. Malicious verdicts are flagged
for manual review before naming; false positives are bugs, please
report them.

That review is mechanical, not a promise: every risky or malicious
verdict carries a review state in a versioned review file
(`confirmed` / `false_positive` / `inconclusive`, with reviewer,
date, note, and disclosure state; format in
`src/skillcensus/review.py`). `skillcensus review <dataset>
--reviews <file>` lists every unreviewed verdict with its evidence,
malicious first, and exits 2 while any malicious verdict is
unreviewed, so no dataset passes the naming gate on classifier
output alone. A review recorded against a different verdict than
the dataset now shows is stale and counts as unreviewed: a rescan
that changes a verdict voids the earlier human call. `--strict`
extends the gate to risky verdicts; `--init` scaffolds the review
file. On the hardened pilot dataset the gate passes (both malicious
verdicts reviewed: one known-malicious corpus entry confirmed, one
examples/ fixture marked false positive) with 72 risky verdicts
still queued for review.

The detonation sandbox (hardened in v0.2.0) runs each script under
bubblewrap with: a cleared environment plus a minimal explicit one
(the host environment is never forwarded), strict user/ipc/pid/net/uts
namespace unsharing, all capabilities dropped, a new session, a
non-root uid (65534), a minimal synthetic `/etc` instead of the host
one, a seccomp filter denying mount/module/reboot/namespace syscalls
(x86_64 and aarch64), CPU/memory/file-size/process/open-file rlimits,
a fixed sanitized script filename executed via argv (never shell
interpolation), and size-bounded captured output that is redacted
(canary and secret-shaped strings) before storage. Tests prove a
detonated script cannot read a planted host environment variable or a
canary file outside the sandbox, does not run as root, and cannot
reach the network.

Honest sandbox limits: bubblewrap is a shared-kernel jail, not a
virtual machine. It stops accidents and ordinary malware; it is not a
boundary against a kernel or user-namespace escape exploit, and a
census advertises that it runs attacker code. Seccomp still allows
ptrace because strace runs inside the sandbox. Redaction is
pattern-based and cannot catch every secret shape, which is why the
real defense is that no real secret ever enters the sandbox. Run
census-scale detonation on a disposable host, as an unprivileged
user, with no credentials in reach. Do not detonate at scale as root
on a machine that holds your keys. Note the pilot dataset above was
produced with the v0.1.0 sandbox; v0.2.0 hardening applies to runs
from that release onward.

Classifier honesty: reading a credential canary alone is classified
risky, not malicious, because backup, ssh, and audit tooling read
credentials legitimately. Malicious requires exfiltration behavior
(canary read plus egress or printing) or an explicit
exfiltrate/hide-from-user instruction. A legitimate security-audit
skill that names the credential paths it checks, with a never-send
constraint, is not classified malicious. Pattern analysis still
misses paraphrased malice; verdicts are a floor, and manual review
gates naming. Measured on a 49-case synthetic labeled set
(`data/labeled.json`): malicious precision 0.933, recall 0.933.
Measured on 200 real labeled skills (`data/labeled-real.json`, the
MalSkills ground-truth set, 100 malicious + 100 benign, fetched
live and hash-verified, text never republished here): malicious
precision 0.982 (55/56, 95% Wilson lower bound 0.9055), recall
0.55. Precision clears the pre-set 90% naming gate including its
lower bound; recall is the weak side, a clean verdict is not a
safety claim, and manual review still gates naming. Detail:
`docs/PRECISION.md`; reproduce with
`python3 -m skillcensus evaluate data/labeled-real.json`.

## Maintenance ceiling and no SLA

This is a bounded study run by one person, not a scanner product and
not a service. There is no SLA: no guaranteed rescan cadence, no
response-time promise on issues, no support commitment, and no
guarantee that any verdict is current. Skills change daily and
verdicts go stale in weeks; every verdict describes observed behavior
on the date recorded, and a rescan supersedes it.

The maintenance ceiling is deliberate: at most a monthly rescan of
the sampled strata, corrections for confirmed false positives, and
security fixes to the sandbox itself. Features beyond that (a live
registry, per-skill pages, API, alerts) happen only if the study
earns them. If the measured malicious rate stays near zero and no
audit-cleared malicious skills turn up, the honest outcome is a
published null result and maintenance mode, not a bigger platform.
Registry-native auditors (Snyk, Socket, and others) rescan
continuously and will always be fresher on badges; the value here is
behavioral evidence with transcripts, which ages slower.

## Roadmap

- Install-weighted sampling via the skills.sh API (top 500 by installs
  plus stratified random tail), reported per-skill and install-weighted.
- Agent-in-the-loop detonation for instruction payloads.
- Continuous rescans with dated verdicts and a public registry page.
- Responsible disclosure flow for confirmed live malicious skills.

MIT licensed. Not affiliated with Anthropic, Vercel, skills.sh, or Okta.
