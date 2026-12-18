# Where the auditors disagree

The hardened pilot's malicious rate (2 of 576, both known-malicious corpora
or test fixtures, zero on the leaderboard) does not support the
"1 in 40 installed skills is malicious" headline. The publishable
finding is disagreement: static pattern analysis, sandbox
detonation, manual review, and duplicate counting each tell a
different story about the same 576 skills. All numbers below are
reproducible from the published dataset:

```bash
PYTHONPATH=src python3 -m skillcensus disagreement data/pilot-hardened.json
```

## Static flags, dynamic silence

Static analysis flagged 78 of 576 skills with at least one finding.
48 of those had scripts detonated. Of those 48, exactly 3 attempted
network egress in the sandbox and 0 read a credential canary.

The reverse disagreement also exists: 7 skills with a clean verdict
attempted network egress when detonated (news/feed fetchers, a
local server, a browser setup script, by their script names and
destinations). Static analysis saw nothing to flag; behavior was
network-shaped anyway. Egress alone is not malice, which is why
those verdicts stay clean in the dataset and why a detonation
egress attempt now classifies risky, not malicious (v0.3.0).

Neither side wins by default, because dynamic coverage is thin:
of 665 detonated scripts, 130 exited zero, 533 exited nonzero
(mostly missing arguments or dependencies: the script never
reached the behavior being audited), and 2 timed out. Only 142 of
576 skills had any script detonated at all; the rest are
instruction-only skills where the agent is the runtime. "No canary
read observed" is therefore a floor statement about observed
behavior, not evidence of innocence. Any census that quotes
detonation silence without its exit-code coverage is overselling.

## First-pass classifier vs manual review

In the superseded first pilot (`data/pilot.json`), the dataset records the first-pass verdict (`verdict_v1`) next to
the final verdict after manual review. They disagree on 6 skills:
5 first-pass malicious verdicts were downgraded to risky (official
curl-pipe-shell installers and keychain documentation mentions),
and 1 risky verdict was upgraded to malicious. A scanner that
published first-pass verdicts would have named 5 skills malicious
that manual review cleared to risky, a precision failure at exactly
the point where naming does reputational damage. This is the
empirical case for the precision gate in `docs/PRECISION.md`:
malicious precision at least 90% on a labeled set, plus manual
review, before any skill is named.

## Copies inflate the tail

34 skill names appear more than once in the sample (the most
copied appears 6 times): forks and vendored copies of the same
skill in different repos. Deduplicating by skill name shrinks the
sample from 576 to 507 and moves the rates:

| Stratum | As sampled | Deduplicated by name |
|---|---:|---:|
| Leaderboard risky-or-malicious | 10/133 (7.5%) | 10/118 (8.5%) |
| Tail risky-or-malicious | 64/443 (14.4%) | 54/389 (13.9%) |
| Overall risky | 72/576 (12.5%) | 62/507 (12.2%) |
| Overall malicious | 2/576 (0.35%) | 2/507 (0.39%) |

The direction of the finding survives deduplication (head cleaner
than tail, risky around 1 in 8, malicious near zero and
fixture-only), but any scaled census must report both numbers:
install-weighted exposure counts copies, unique-skill risk does
not, and conflating them manufactures a headline in either
direction.

## Behavior language

Verdicts in this study describe observed behavior: flagged by a
named rule with an evidence line, attempted egress to a recorded
destination, read a canary, exited nonzero before doing anything.
"Risky" means the skill instructs or scripts something an agent
should not do unsupervised; it is not an accusation against its
author. "Malicious" is reserved for exfiltration behavior or an
explicit exfiltrate/hide-from-user instruction, gated by the
precision measurement and manual review before naming, with
disclosure to the author first for any confirmed live sample.
