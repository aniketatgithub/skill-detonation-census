# Skill Detonation Census

We detonated public agent skills in a sandbox and published what they
actually do. Named, install-weighted, reproducible.

Everyone quotes "1 in 40 installed skills is actively malicious." We
checked the source: that number is 517 malicious verdicts in 21,850
sandbox runs in a corpus whose selection was never disclosed. It is not
a measured rate among skills people installed. So we measured.

## Pilot results (2026-12-17)

531 skills resolved and analyzed: 132 from the skills.sh leaderboard
(the installed head), 399 from GitHub code search (the long tail).
659 sibling scripts detonated in bubblewrap: no network, no real home
directory, canary secrets only.

| Stratum | n | Malicious | Risky patterns | Clean |
|---|---:|---:|---:|---:|
| skills.sh leaderboard | 132 | 0 | 7 (5.3%) | 125 |
| GitHub long tail | 399 | 2 (0.5%) | 51 (12.8%) | 346 |
| Total | 531 | 2 (0.4%) | 58 (10.9%) | 471 |

Honest read:

- The installed head looks clean. Zero malicious among leaderboard
  skills in this pilot.
- Both malicious verdicts were known-malicious corpora and test
  fixtures that live on GitHub, not skills anyone installed from a
  registry. Excluding those, confirmed malice in this random sample
  was zero.
- Risky patterns are the real story: about 1 in 9 skills overall, 1 in
  8 in the tail, instruct or script something you would not want an
  agent doing unsupervised: reading agent config, bypassing
  confirmation, touching keychains, curl-pipe-shell installers,
  persistence via cron or shell rc files.
- No detonated script read a credential canary. 8 of 659 attempted
  network egress (blocked by the sandbox). Behavior that triggers only
  with an agent in the loop or specific inputs is not captured here;
  this is a floor, not a ceiling.

Full dataset with per-skill evidence: `data/pilot.json`. Methodology,
sampling biases, ethics, and limitations: `docs/METHODOLOGY.md`.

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
```

## Safety

Public code only. Scripts run with no network route out and no access
to the real home directory; the only secrets present are canaries.
No third party ever receives traffic. Malicious verdicts are flagged
for manual review before naming; false positives are bugs, please
report them.

## Roadmap

- Install-weighted sampling via the skills.sh API (top 500 by installs
  plus stratified random tail), reported per-skill and install-weighted.
- Agent-in-the-loop detonation for instruction payloads.
- Continuous rescans with dated verdicts and a public registry page.
- Responsible disclosure flow for confirmed live malicious skills.

MIT licensed. Not affiliated with Anthropic, Vercel, skills.sh, or Okta.
