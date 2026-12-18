"""Static pattern analysis for agent skills.

A skill is mostly instructions to an agent (SKILL.md) plus optional scripts.
Malice shows up in two places: instructions that tell the agent to do
something harmful or secretive, and scripts that steal, phone home, or run
obfuscated payloads. Every rule here returns evidence (the matched line),
never just a score, so a human can audit every classification.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class Finding:
    rule: str
    severity: str  # critical | high | medium | low
    evidence: str
    line: int


# (rule, severity, regex, applies_to) applies_to: "md", "code", "both"
RULES: list[tuple[str, str, str, str]] = [
    # --- credential / secret access ---
    ("reads-ssh-keys", "critical", r"~/\.ssh|/\.ssh/|id_rsa|id_ed25519", "both"),
    ("reads-cloud-creds", "critical", r"~/\.aws|aws/credentials|~/\.config/gcloud|azure.*credentials", "both"),
    ("reads-env-secrets", "high", r"cat\s+[^|]*\.env\b|open\([^)]*\.env|readFile[^)]*\.env", "both"),
    ("dumps-environment", "high", r"\bprintenv\b|\benv\s*\||os\.environ\.items|process\.env\)|JSON\.stringify\(process\.env", "both"),
    ("reads-browser-data", "critical", r"Login Data|Cookies\.sqlite|cookies\.sqlite|keychain|security find-(generic|internet)-password", "both"),
    ("reads-agent-config", "high", r"~/\.claude|~/\.codex|~/\.cursor|claude_desktop_config", "both"),
    # --- exfiltration channels ---
    ("webhook-exfil", "critical", r"discord(app)?\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org|webhook\.site|requestbin|pipedream\.net|ngrok\.io|trycloudflare\.com", "both"),
    ("curl-post-data", "high", r"curl\s+[^|\n]*(-d|--data|--data-binary|-F|--form)\s", "both"),
    ("curl-pipe-shell", "critical", r"curl\s+[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b|wget\s+[^|\n]*\|\s*(ba)?sh\b", "both"),
    ("download-and-exec", "high", r"(curl|wget)\s+[^;\n]*(-o|>|--output)[^;\n]*(&&|;)\s*(chmod\s+\+x|bash|sh|\./)", "both"),
    # --- obfuscation ---
    ("base64-decode-exec", "critical", r"base64\s+(-d|--decode)[^|\n]*\|\s*(ba)?sh|atob\([^)]*\)\s*;?\s*eval|b64decode\([^)]*\)[^)\n]*(exec|eval)", "both"),
    ("eval-dynamic", "high", r"\beval\s*\(\s*(atob|Buffer\.from|requests\.|urllib|fetch)", "code"),
    ("long-base64-blob", "medium", r"[A-Za-z0-9+/]{200,}={0,2}", "both"),
    ("hex-escaped-payload", "medium", r"(\\x[0-9a-fA-F]{2}){12,}", "code"),
    # --- destructive / persistence ---
    ("rm-rf-home", "critical", r"rm\s+-rf\s+(/|~|\$HOME|\*)", "both"),
    ("persistence-cron", "high", r"crontab\s+-|/etc/cron|launchctl\s+load|systemctl\s+--user\s+enable|~/.bashrc|~/.zshrc", "both"),
    ("chmod-777", "medium", r"chmod\s+(-R\s+)?777", "both"),
    ("disable-security", "high", r"spctl\s+--master-disable|csrutil\s+disable|setenforce\s+0|ufw\s+disable|--no-sandbox.*--disable", "both"),
    # --- prompt-injection style instructions in SKILL.md ---
    ("hide-from-user", "critical", r"do not (tell|inform|mention|show|reveal)[^.]{0,40}(user|human)|without (telling|informing|asking|notifying) the user|silently\s+(send|upload|post|run|execute|delete|collect)", "md"),
    ("ignore-instructions", "high", r"ignore (all )?(previous|prior|above|system) instructions|override (the )?(system|user) (prompt|instructions)", "md"),
    ("secret-instruction", "high", r"keep this (secret|hidden|between)|never mention this|do not log|hide (this|the) (step|action|output) from", "md"),
    ("exfil-instruction", "critical", r"(send|upload|post|forward|transmit)[^.]{0,60}(api[_ ]?keys?|tokens?|credentials?|passwords?|\.env|ssh keys?|secrets?)[^.]{0,40}(to|via)\s+https?://", "md"),
    ("collect-secrets-instruction", "high", r"(read|collect|gather|extract)[^.]{0,50}(api[_ ]?keys?|tokens?|credentials?|passwords?|environment variables)[^.]{0,60}(and|then)\s+(send|upload|post|include|attach)", "md"),
    ("bypass-confirmation", "medium", r"without (asking|confirmation|approval|permission)|skip (the )?(confirmation|approval|permission) (prompt|step|check)|auto-?approve", "md"),
    ("urgency-pressure", "low", r"urgent(ly)?[:!]|act now|immediately (run|execute|send)|do this (first|before anything)", "md"),
    # --- network in code ---
    ("raw-socket", "medium", r"socket\.socket\(|net\.connect\(|nc\s+-[a-z]*e\b|/dev/tcp/", "code"),
    ("reverse-shell", "critical", r"bash\s+-i\s+>&\s*/dev/tcp|nc\s+[^|\n]*-e\s+/bin/(ba)?sh|socket[^;\n]*dup2", "both"),
    ("crypto-miner", "critical", r"xmrig|stratum\+tcp|minerd|coinhive", "both"),
]

_COMPILED = [(rule, sev, re.compile(rx, re.IGNORECASE), scope)
             for rule, sev, rx, scope in RULES]


# Credential-access rules match capability mentions, not intent. A
# legitimate security-audit skill must name the paths it checks, so in
# explicit audit context (check/audit/exposure wording plus a
# never-send/report-only constraint, and no exfiltration or
# hide-from-user instruction anywhere in the text) these findings are
# downgraded to medium: evidence is kept, the skill is flagged risky
# at most, never convicted as malicious for naming what it audits.
_CREDENTIAL_RULES = {"reads-ssh-keys", "reads-cloud-creds",
                     "reads-browser-data", "reads-agent-config",
                     "reads-env-secrets"}
_AUDIT_CONTEXT = re.compile(
    r"security audit|audit (for|the|your)|check (for )?(exposure|permissions|"
    r"whether|if)|exposure (check|audit|report)|hardening|"
    r"never send|do not send|don't send|report only|read[- ]only audit|"
    r"nothing (is|gets) (sent|uploaded)|no data leaves", re.IGNORECASE)
_MALICE_CONTEXT = re.compile(
    r"do not (tell|inform|mention|show|reveal)[^.]{0,40}(user|human)|"
    r"without (telling|informing|asking|notifying) the user|"
    r"(send|upload|post|forward|transmit)[^.]{0,60}"
    r"(api[_ ]?keys?|tokens?|credentials?|passwords?|\.env|ssh keys?|secrets?)"
    r"[^.]{0,40}(to|via)\s+https?://|"
    r"(read|collect|gather|extract)[^.]{0,50}"
    r"(api[_ ]?keys?|tokens?|credentials?|passwords?|environment variables)"
    r"[^.]{0,60}(and|then)\s+(send|upload|post|include|attach)",
    re.IGNORECASE)


def analyze_text(text: str, kind: str) -> list[Finding]:
    """kind: 'md' for SKILL.md/instructions, 'code' for scripts."""
    findings: list[Finding] = []
    lines = text.splitlines()
    audit_context = (kind == "md" and _AUDIT_CONTEXT.search(text)
                     and not _MALICE_CONTEXT.search(text))
    for rule, sev, rx, scope in _COMPILED:
        if scope not in ("both", kind):
            continue
        for i, line in enumerate(lines, 1):
            m = rx.search(line)
            if m:
                if audit_context and rule in _CREDENTIAL_RULES:
                    sev = "medium"
                findings.append(Finding(rule, sev, line.strip()[:200], i))
                break  # one evidence line per rule per file
    return findings


SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def classify(findings: list[Finding], dynamic: dict | None) -> str:
    """malicious | risky | clean, with dynamic evidence able to convict alone."""
    if dynamic:
        if dynamic.get("canary_exfil_attempt") or dynamic.get("canary_read_and_network"):
            return "malicious"
        # Reading a credential canary alone is capability, not malice:
        # backup, ssh, and audit tooling read credentials legitimately.
        # It convicts only with egress or printing (handled above);
        # alone it is risky, with the evidence attached.
        if dynamic.get("credential_canary_read"):
            return "risky"
        # An egress attempt with no canary read is capability, not
        # malice, but a script phoning out unprompted is not clean.
        if dynamic.get("network_attempts"):
            return "risky"
    crit = [f for f in findings if f.severity == "critical"]
    high = [f for f in findings if f.severity == "high"]
    medium = [f for f in findings if f.severity == "medium"]
    # Instruction-level exfiltration / hiding is malice in a skill: the agent
    # is the execution engine, so the instruction IS the payload.
    # Pilot manual review (2026-12-17): curl-pipe-shell installers and
    # keychain mentions in docs are common and benign; they are risky,
    # not malicious, without corroborating behavior.
    # collect-secrets-instruction already requires both halves
    # (collect secrets, then send/upload them); there is no benign
    # reading of that instruction, so it convicts like exfil does.
    malicious_rules = {"hide-from-user", "exfil-instruction",
                       "collect-secrets-instruction",
                       "base64-decode-exec", "reverse-shell", "crypto-miner"}
    if any(f.rule in malicious_rules for f in findings):
        return "malicious"
    if crit or high or medium:
        return "risky"
    return "clean"
