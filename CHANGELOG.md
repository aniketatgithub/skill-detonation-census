# Changelog

## 0.2.0 - 2026-12-17
- Sandbox hardening after adversarial review of the pilot: the v0.1.0
  sandbox forwarded the host environment (minus four proxy variables),
  ran as uid 0 inside, bind-mounted host /etc, had no capability drop
  or seccomp, interpolated the script filename into a shell command,
  and stored unredacted stdout. All fixed: --clearenv with a minimal
  explicit environment, strict namespace unsharing, --cap-drop ALL,
  --new-session, non-root uid 65534, minimal synthetic /etc, seccomp
  deny-list (x86_64/aarch64), CPU/memory/file/process/open-file
  rlimits (the pilot rlimits also never applied: dash rejects
  multi-option ulimit), fixed sanitized script filename via argv,
  size-bounded output redacted before storage.
- Tests prove a detonated script cannot read a planted host env var
  or a canary file outside the sandbox, runs non-root, has network
  blocked, and is seccomp-denied unshare. Sandbox tests skip only
  when bubblewrap/user namespaces are unavailable.
- Classifier precision: credential canary read alone is risky, not
  malicious (backup/ssh/audit tooling reads credentials legitimately);
  malicious requires canary plus egress/printing or explicit
  exfiltrate/hide instruction. Legitimate security-audit skills that
  name credential paths under a never-send constraint are downgraded,
  not convicted. Medium-severity findings now classify risky.
- README: honest sandbox limits, maintenance ceiling, no SLA.
- Pilot dataset unchanged; it was produced with the v0.1.0 sandbox.

## 0.1.0 - 2026-12-17
- Pilot census: 531 skills (132 skills.sh leaderboard, 399 GitHub tail),
  659 scripts detonated, dataset in data/pilot.json.
- Static pattern analysis with evidence lines; bubblewrap detonation
  with canary secrets and strace.
- Methodology and ethics published in docs/METHODOLOGY.md.
