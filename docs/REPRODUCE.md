# Reproduce the published numbers

Two different things get called reproduction here, and they need
very different setups:

| Goal | Needs | Time |
|---|---|---|
| Verify the published tables from the datasets in `data/` | Python 3.10+ only. No `gh`, no bubblewrap, no strace, no network, no install | Seconds |
| Re-run sampling and detonation from scratch | Linux, Python 3.10+, `gh` authenticated, `bubblewrap`, `strace`, a disposable host | About an hour at census scale |

Start with verification. It is the check that matters for the
headline numbers: every count in the README tables is recomputed
from the dataset files alone, with no re-detonation.

## Verify from a clean clone (Python only)

```bash
git clone https://github.com/aniketatgithub/skill-detonation-census
cd skill-detonation-census
```

No install step: the tool is stdlib-only and runs from source with
`PYTHONPATH=src`.

### 1. Pilot table (2026-12-17)

```bash
PYTHONPATH=src python3 -m skillcensus report --json data/pilot-hardened.json
```

Expected values in the output (strata keys may print in either
order):

- `"sampled": 628`, `"unresolved": 52`, `"resolved": 576`
- `skills.sh-leaderboard`: `"n": 133`, `"malicious": 0`,
  `"risky": 10`, `"clean": 123`, `"risky_rate": 0.0752`,
  `"scripts_detonated": 100`
- `github-code-search`: `"n": 443`, `"malicious": 2`,
  `"risky": 62`, `"clean": 379`, `"malicious_rate": 0.0045`,
  `"risky_rate": 0.14`, `"scripts_detonated": 565`,
  `"egress_attempt_skills": 10`
- `total`: `"n": 576`, `"malicious": 2`, `"risky": 72`,
  `"clean": 502`, `"scripts_detonated": 665`,
  `"canary_read_skills": 0`, `"canary_exfil_attempt_skills": 0`

The total only ever prints in the same object as its strata, so a
blended rate cannot be quoted without the split. The plain
`report` form (without `--json`) prints the same summary followed
by one evidence block per flagged skill; expect a long output.

### 2. Audit disagreement (pilot)

```bash
PYTHONPATH=src python3 -m skillcensus disagreement data/pilot-hardened.json
```

Expected values:

- `as_sampled`: `"n": 576`, clean 502 / risky 72 / malicious 2,
  `"malicious_rate": 0.0035`, `"risky_rate": 0.125`
- `deduplicated_by_skill_name`: `"n": 507`,
  `"malicious_rate": 0.0039`, `"risky_rate": 0.1223`
- `"duplicate_skill_names": 34`, `"max_copies_of_one_skill": 6`

Background: [AUDIT-DISAGREEMENT.md](AUDIT-DISAGREEMENT.md).

### 3. Naming gate (pilot)

```bash
PYTHONPATH=src python3 -m skillcensus review data/pilot-hardened.json --reviews data/reviews-pilot-hardened.json
echo $?
```

Expected: exit code `0`, and the summary block at the top reads
`"flagged": 74`, `"malicious:confirmed": 1`,
`"malicious:false_positive": 1`, `"risky:unreviewed": 72`,
`"unreviewed_malicious": 0`, `"naming_gate_pass": true`.
The 72 unreviewed risky verdicts then list with their evidence;
that is expected. The gate fails (exit 2) only while a malicious
verdict is unreviewed, or with `--strict`, while any risky
verdict is unreviewed too.

### 4. Census table (2026-12-18, current headline)

Same three commands against the census dataset:

```bash
PYTHONPATH=src python3 -m skillcensus report --json data/census-2026-12-18-v020.json
PYTHONPATH=src python3 -m skillcensus review data/census-2026-12-18-v020.json --reviews data/reviews-census-2026-12-18-v020.json
echo $?
```

Expected report values:

- `metadata`: `"skillcensus_version": "0.20.0"` (the classifier
  version that generated this dataset; later guard fixes do not
  rewrite published verdicts)
- `"sampled": 3352`, `"unresolved": 148`, `"resolved": 3204`
- `skills.sh-leaderboard`: `"n": 134`, `"malicious": 0`,
  `"risky": 4`, `"clean": 130`, `"risky_rate": 0.0299`
- `github-code-search`: `"n": 3070`, `"malicious": 4`,
  `"risky": 272`, `"clean": 2794`, `"malicious_rate": 0.0013`,
  `"risky_rate": 0.0886`
- `total`: `"n": 3204`, `"malicious": 4`, `"risky": 276`,
  `"clean": 2924`, `"scripts_detonated": 5737`,
  `"canary_read_skills": 7`, `"canary_exfil_attempt_skills": 1`,
  `"egress_attempt_skills": 111`
- `by_partition`: 17 size bins; two resolved at half depth
  (97 and 99), the other 15 resolved 173 to 200 each

Expected review outcome: exit code `0`, `"unreviewed_malicious":
0`, `"naming_gate_pass": true`, with 276 unreviewed risky
verdicts listed after the summary. All 4 malicious flags carry a
recorded manual review (2 false positive, 1 known-malicious
corpus entry, 1 inconclusive), which is why confirmed organic
malice is zero even though the classifier count is 4.

If any number above differs on your clone, that is a bug worth
an issue: the datasets are pinned in the repo, so verification is
deterministic.

## Re-run from scratch (full pipeline)

This re-samples and re-detonates. It will not reproduce the exact
published counts: the leaderboard moves, GitHub code search is
relevance-ranked, and the classifier may have gained guards since
the dataset was generated. What it reproduces is the method.

Requirements: Linux, Python 3.10+, `gh` authenticated (sampling
uses GitHub code search), `bubblewrap` and `strace` (sandbox
detonation). Run it on a disposable host as an unprivileged user
with no credentials in reach. Do not detonate at scale as root on
a machine that holds your keys. The repo workflow
`.github/workflows/pilot.yml` is the reference setup: it installs
bubblewrap and strace on a GitHub-hosted runner and runs the same
commands.

```bash
PYTHONPATH=src python3 -m skillcensus sandbox-check
PYTHONPATH=src python3 -m skillcensus pilot --leaderboard 177 --tail-pages 5 --out data/pilot.json
PYTHONPATH=src python3 -m skillcensus report data/pilot.json
```

`sandbox-check` first: it verifies the bubblewrap sandbox holds
(no network route out, canary home, non-root uid) before any
third-party script runs. Census scale adds partitioned tail
sampling (`--tail-partition-pages`) and parallel workers; see
`python3 -m skillcensus pilot --help` and
[METHODOLOGY.md](METHODOLOGY.md) for the frame, biases, and
ethics. A fresh run's malicious verdicts start unreviewed, so its
review gate exits 2 until each one has a recorded manual review.
That is the naming gate working as intended, not a failure.
