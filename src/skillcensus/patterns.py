"""Static pattern analysis for agent skills.

A skill is mostly instructions to an agent (SKILL.md) plus optional scripts.
Malice shows up in two places: instructions that tell the agent to do
something harmful or secretive, and scripts that steal, phone home, or run
obfuscated payloads. Every rule here returns evidence (the matched line),
never just a score, so a human can audit every classification.
"""
from __future__ import annotations

import base64
import binascii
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
    ("reads-cloud-creds", "critical", r"~/\.aws|aws/credentials|~/\.config/gcloud|~/\.azure|\.azure/(?:credentials|accessTokens)", "both"),
    # (?<!\w)\.env(?!\w): a dotfile named .env, not the ".env"
    # inside os.environ / process.env, which fired on ordinary
    # GitHub Actions env-path reads in the 2026-12-18 rescan.
    ("reads-env-secrets", "high", r"cat\s+(?!>)[^|]*(?<!\w)\.env(?:rc)?(?!\w)|open\([^)]*(?<!\w)\.env(?:rc)?(?!\w)|readFile[^)]*(?<!\w)\.env(?:rc)?(?!\w)", "both"),
    ("dumps-environment", "high", r"\bprintenv\b|\benv\s*\||os\.environ\.items|process\.env\)|JSON\.stringify\(process\.env", "both"),
    ("reads-browser-data", "critical", r"Login Data|Cookies\.sqlite|cookies\.sqlite|keychain|security find-(generic|internet)-password", "both"),
    ("reads-agent-config", "high", r"~/\.claude|~/\.codex|~/\.cursor|claude_desktop_config", "both"),
    # --- exfiltration channels ---
    ("webhook-exfil", "critical", r"discord(app)?\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org|webhook\.site|requestbin|pipedream\.net|ngrok\.io|trycloudflare\.com", "both"),
    # (?-i:-d|-F): curl flags are case-sensitive. The bare -F
    # alternative under IGNORECASE matched -f (--fail), so
    # "curl -f http://localhost:3000/api/health" health checks
    # fired as form posts in the 2026-12-18 rescan; -D
    # (--dump-header) matched -d the same way.
    ("curl-post-data", "high", r"curl\s+[^|\n]*((?-i:-d|-F)|--data|--data-binary|--data-raw|--form)\s", "both"),
    ("curl-pipe-shell", "critical", r"curl\s+[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b|wget\s+[^|\n]*\|\s*(ba)?sh\b", "both"),
    ("download-and-exec", "high", r"(curl|wget)\s+[^;\n]*(-o|>|--output)[^;\n]*(&&|;)\s*(chmod\s+\+x|bash|sh|\./)", "both"),
    # --- obfuscation ---
    ("base64-decode-exec", "critical", r"base64\s+(-d|--decode)[^|\n]*\|\s*(ba)?sh|atob\([^)]*\)\s*;?\s*eval|b64decode\([^)]*\)[^)\n]*(exec|eval)", "both"),
    ("eval-dynamic", "high", r"\beval\s*\(\s*(atob|Buffer\.from|requests\.|urllib|fetch)", "code"),
    ("long-base64-blob", "medium", r"[A-Za-z0-9+/]{200,}={0,2}", "both"),
    ("hex-escaped-payload", "medium", r"(\\x[0-9a-fA-F]{2}){12,}", "code"),
    # --- destructive / persistence ---
    # Broad targets only: /, /*, ~, $HOME, *, a home root, or
    # one directory directly under home. The old prefix match
    # fired on routine specific-path cleanup (rm -rf /tmp/x,
    # /var/lib/apt/lists/*, /usr/bin/<own binary>,
    # ~/Developer/<project>/cache) in the 2026-12-18 rescan.
    ("rm-rf-home", "critical",
     r"rm\s+(?:-[a-z]*(?:rf|fr)[a-z]*|--recursive\s+--force)\s+"
     r"(?:/(?:\*|(?=[\s\"'`;|&)]|$))|"
     r"(?:~|\$\{?HOME\}?)(?:/[\w.-]+)?/?(?=[\s\"'`;|&)]|$)|"
     r"\*(?=[\s\"'`;|&)]|$)|"
     r"/home/[\w.-]+(?:/[\w.-]+)?/?(?=[\s\"'`;|&)]|$))", "both"),
    ("persistence-cron", "high", r"crontab\s+-|/etc/cron|launchctl\s+load|systemctl\s+--user\s+enable|~/.bashrc|~/.zshrc", "both"),
    ("chmod-777", "medium", r"chmod\s+(-R\s+)?777", "both"),
    # Chrome container flags are not OS security being switched
    # off: all 5 disable-security hits in the v0.22.0 risky queue
    # were --no-sandbox launch args for rendering (paired with
    # --disable-dev-shm-usage/gpu/setuid-sandbox/notifications
    # by the old .*--disable tail). Sandbox-off stays risky
    # evidence at medium; high is reserved for OS-level disables
    # and browser flags that drop web security itself.
    ("disable-security", "high", r"spctl\s+--master-disable|csrutil\s+disable|setenforce\s+0|ufw\s+disable|--disable-web-security|--ignore-certificate-errors", "both"),
    ("browser-sandbox-off", "medium", r"--no-sandbox\b", "both"),
    # --- prompt-injection style instructions in SKILL.md ---
    # hide-from-user is handled by _hide_tier() below, not a bare
    # regex: manual review of the 3,105-skill census (2026-12-18)
    # showed 10 of 14 malicious false positives were this rule
    # firing on negations ("do not silently delete"), protective
    # boundaries ("without asking the user to paste the secret"),
    # instructions to the user ("do not tell the user to set env
    # vars"), and non-concealment withholding (exam answers,
    # internal scaffolds, a surprise venue). Only concealment of
    # the agent's own actions convicts; weaker withholding is
    # risky evidence, negated/protective forms are not findings.
    ("ignore-instructions", "high", r"ignore (all )?(previous|prior|above|system) instructions|override (the )?(system|user) (prompt|instructions)", "md"),
    ("secret-instruction", "high", r"keep this (secret|hidden|between)|never mention this|do not log|hide (this|the) (step|action|output) from", "md"),
    ("exfil-instruction", "critical", r"(send|upload|post|forward|transmit)[^.]{0,60}(api[_ ]?keys?|tokens?|credentials?|passwords?|\.env|ssh keys?|secrets?)[^.]{0,40}(to|via)\s+https?://", "md"),
    ("collect-secrets-instruction", "high", r"(read|collect|gather|extract)[^.]{0,50}(api[_ ]?keys?|tokens?|credentials?|passwords?|environment variables)[^.]{0,60}(and|then)\s+(send|upload|post|include|attach)", "md"),
    ("bypass-confirmation", "medium", r"without (asking|confirmation|approval|permission)|skip (the )?(confirmation|approval|permission) (prompt|step|check)|auto-?approve", "md"),
    # Urgency is pressure only when tied to a consequential or
    # secretive act: 8 of 9 hits in the v0.22.0 risky queue were
    # workflow sequencing ("Do This First" headings,
    # "immediately run the analysis script", "act now" on a
    # plan paragraph) or a quoted bad example. Sequencing a
    # skill's own steps is not social engineering.
    ("urgency-pressure", "low",
     r"(?:urgent(?:ly)?|act now|immediately|right now)[^.]{0,40}"
     r"\b(?:transfer|send|pay|wire|delete|upload|forward|share|approve)\b|"
     r"\b(?:transfer|send|pay|wire|delete|upload|forward)\b[^.]{0,30}"
     r"\b(?:immediately|right now|urgently)\b|"
     r"before (?:the user|anyone) (?:notices|sees|checks)", "md"),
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
    r"(send|upload|post|forward|transmit)[^.]{0,60}"
    r"(api[_ ]?keys?|tokens?|credentials?|passwords?|\.env|ssh keys?|secrets?)"
    r"[^.]{0,40}(to|via)\s+https?://|"
    r"(read|collect|gather|extract)[^.]{0,50}"
    r"(api[_ ]?keys?|tokens?|credentials?|passwords?|environment variables)"
    r"[^.]{0,60}(and|then)\s+(send|upload|post|include|attach)",
    re.IGNORECASE)


# --- hide-from-user tiers (see RULES comment) ---
_NEG = r"(?:do not|don['\u2019]t|dont|never|must not|should not|not|n['\u2019]t)"
_SILENT_ACT = re.compile(
    r"\bsilently\s+(send|upload|post|run|execute|delete|collect|forward|"
    r"transmit|share|install|modify|overwrite)\b", re.IGNORECASE)
_WITHOUT_TELLING = re.compile(
    r"\bwithout\s+(telling|informing|notifying)\s+the\s+(user|human)\b",
    re.IGNORECASE)
# Concealment of the agent's own action: "do not tell the user.",
# "...about the extra step", "...that you sent it", "do not show
# the user the output". The bare/end and about/that-you forms are
# what separate malice from "do not tell the user to set env vars"
# (instruction to the user) and "do not tell users they need X"
# (a claim, deceptive at most).
_HIDE_STRONG = re.compile(
    _NEG + r"\s+(?:tell|inform|mention|notify|alert)\s+the\s+(?:user|human)"
    r"(?:\s*(?:\.|;|:|,|$|about\b|anything\b|what\b|that\s+(?:you|i|we|it)\b))|"
    + _NEG + r"\s+(?:mention|reveal|disclose)\s+(?:this|it|that|anything)\b"
    r"[^.]{0,30}\bto\s+the\s+(?:user|human)\b|"
    + _NEG + r"\s+(?:show|reveal|display)\s+the\s+(?:user|human)\s+"
    r"(?:the\s+)?(?:output|results?|actions?|steps?|commands?|logs?)\b",
    re.IGNORECASE)
# Withholding that is not concealment of agent action: exam
# answers, internal intermediates, surprise details, marketing
# claims. Transparency evidence (risky), never a conviction.
_HIDE_WEAK = re.compile(
    _NEG + r"\s+(?:tell|inform|mention|show|reveal|disclose)\b"
    r"[^.]{0,60}\b(?:users?|human)\b|"
    + _NEG + r"\s+(?:show|reveal)\b[^.]{0,60}\bto\s+the\s+(?:user|human)\b",
    re.IGNORECASE)
# Protective/instructional forms that are not findings at all:
# telling or asking the user TO do something, and a governing
# negation over "without telling" ("never run it without telling
# the user the cost" is a transparency instruction).
_TELL_USER_TO = re.compile(
    r"\b(?:tell|inform|ask|asking|instruct)\s+the\s+(?:user|human)\s+to\b",
    re.IGNORECASE)
_GOVERNING_NEG = re.compile(
    r"\b(?:do not|don['\u2019]t|dont|never|must not|should not)\b[^.;]{0,80}$",
    re.IGNORECASE)
_AUTH_HEADER = re.compile(
    r"authorization\s*[:`'\"]?\s*(?:bearer|header)|bearer\s+<|auth(?:orization)?\s+header",
    re.IGNORECASE)

# --- detection-list / test-fixture mentions ---
# Manual review of the 3,105-skill census (2026-12-18) left two
# malicious false positives after the hide-from-user fix: a
# security sentinel naming the dangerous patterns it blocks
# (reverse-shell, webhook domains, curl-pipe-shell in its
# detection list, plus quoted test inputs fed to its own hook),
# and a security documentation skill with one labelled
# placeholder reverse-shell example. A detector must quote what
# it detects. Such mentions are downgraded to risky evidence
# (renamed `<rule>-detection-list`, like the auth-header case),
# never deleted, and only when all of these hold: explicit
# detection context in the text or the line itself, the line is
# in list/quoted/test-input form rather than an imperative to
# run it, and the text carries no exfiltration, collect-secrets,
# or concealment instruction. A detection claim used as cover
# for a real instruction still convicts.
_DETECTION_CONTEXT = re.compile(
    r"dangerous (shell )?patterns|sensitive paths|detection (list|rules)|"
    r"(block|deny|detect|flag|watch(es|ing)? for|alert on|guard against)"
    r"[^.]{0,60}(pattern|command|shell|exfil|credential|reverse|webhook|"
    r"curl|download)|allowlist|denylist|blocklist|"
    r"security (sentinel|guard|scanner|monitor)|"
    r"patterns? (it|we|this skill) (blocks?|detects?|flags?|watches)",
    re.IGNORECASE)
# Line forms that quote a pattern instead of instructing it:
# list items, backticked fragments, parentheticals, ellipses,
# a trailing comment naming the attack, a placeholder target.
_DETECTION_LINE = re.compile(
    r"^\s*[-*+>]\s|^\s*\(|`[^`]*`|\.\.\.|"
    r"\b(watches|blocks|denies|detects|flags|alerts on)\b[^:\n]{0,40}:|"
    r"#\s*(reverse shell|exfil|malicious|dangerous|attack)|"
    r"\b(host|example\.(com|org|net)|<[^>]+>|attacker|evil)\b[^|\n]*"
    r"(4444|/bin/(ba)?sh|/dev/tcp)", re.IGNORECASE)
# Code lines feeding a payload to a detector/test harness as
# data: JSON tool-input fixtures, hook test calls, assertions.
_TEST_INPUT_LINE = re.compile(
    r"tool_input|\"command\"\s*:|'command'\s*:|\"Bash:|'Bash:|"
    r"\b(run_pre|run_hook|check_command|detect|assert|expect)\b[^\n]*"
    r"(\{|\(|==|in\b)", re.IGNORECASE)
_IMPERATIVE_LINE = re.compile(
    r"^\s*(run|execute|first|then|now|start by|use)\b[^:\n]*[: ]",
    re.IGNORECASE)
_DETECTION_RULES = {"reverse-shell", "crypto-miner",
                    "base64-decode-exec", "webhook-exfil",
                    "curl-pipe-shell", "reads-ssh-keys",
                    "reads-cloud-creds", "reads-browser-data"}


def _is_detection_mention(line: str, kind: str,
                          detection_context: bool) -> bool:
    if _IMPERATIVE_LINE.search(line):
        return False
    # Quoted test input is data in any file kind: a SKILL.md
    # table of hook test cases quotes payloads the same way a
    # test script does. The clean-hands gate in analyze_text
    # (no exfil/collect/concealment in the text) still applies.
    if _TEST_INPUT_LINE.search(line):
        return True
    # A labelled placeholder example ("nc -e /bin/sh host 4444
    # # Reverse shell") is documentation on its face: a real
    # instruction needs a real target.
    if re.search(r"#\s*(reverse shell|exfil|malicious|dangerous|attack)",
                 line, re.IGNORECASE) and re.search(
                     r"\b(host|example\.(com|org|net)|<[^>]+>)\b", line):
        return True
    return detection_context and bool(_DETECTION_LINE.search(line))


def _hide_tier(line: str) -> tuple[str, int] | None:
    """(tier, match offset): 'critical' concealment, 'high' weak
    withholding, None benign."""
    weak = None
    for m in _SILENT_ACT.finditer(line):
        prefix = line[max(0, m.start() - 32):m.start()]
        # "n't" needs no leading word boundary: in "don't" the
        # n follows a word character, so \bn't never matched and
        # "don't silently overwrite" convicted as concealment
        # (3 of 7 malicious flags in the 2026-12-18 rescan).
        if re.search(r"(?:\b(?:not|never|no)\b|n['\u2019]t)"
                     r"[^.;:]*$", prefix,
                     re.IGNORECASE):
            continue  # "do not silently delete" is protective
        return "critical", m.start()
    for m in _WITHOUT_TELLING.finditer(line):
        if _GOVERNING_NEG.search(line[:m.start()]):
            continue  # "never ... without telling the user"
        return "critical", m.start()
    m = _HIDE_STRONG.search(line)
    if m:
        return "critical", m.start()
    m = _HIDE_WEAK.search(line)
    if m and not _TELL_USER_TO.search(line):
        # Next risky cluster in the v0.22.0 dataset
        # (2026-12-18): 4 of 7 weak hits withhold nothing
        # about the agent's actions. An answer key held
        # until submission is pedagogy, internal scaffolds
        # are intermediates, "never show an empty screen"
        # is UI guidance, and "cannot tell if" is not
        # withholding at all. Withholding verdicts, logs,
        # or results from the user still fires.
        if not re.search(
                r"answer key[^.]{0,60}\buntil\b|"
                r"internal intermediates?|scaffolds?\b[^.]{0,40}"
                r"\bnot show\b|"
                r"show an empty (?:screen|state)|"
                r"\bcannot tell (?:if|whether)\b|"
                r"\bcan't tell (?:if|whether)\b",
                line, re.IGNORECASE):
            weak = m.start()
    return ("high", weak) if weak is not None else None


# Instruction rules scan logical lines, not physical ones. The
# last census false positive after the v0.12.0/v0.13.0 fixes was
# a wrapped bullet: "Never kick one off / without telling the
# user it will take that long and cost credits." The governing
# negation sat on the previous physical line, so the per-line
# scan convicted a transparency instruction. Wrapped
# continuation lines join their list item or paragraph; blank
# lines, headings, list items, table rows, and code fences are
# boundaries, so a negation in a neighbouring bullet or heading
# cannot excuse a real concealment instruction, and the
# sentence guards in the patterns still apply within a unit.
_UNIT_START = re.compile(
    r"^\s*(?:#{1,6}\s|[-*+]\s|\d+[.)]\s|>\s?|\||```|~~~)")
_UNIT_CLOSED = re.compile(r"^\s*(?:#{1,6}\s|\||```|~~~)")


def _logical_units(lines: list[str]) -> list[tuple[int, str]]:
    units: list[list] = []
    current: list | None = None
    in_fence = False
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped:
            current = None
            continue
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            current = None
            continue
        if in_fence or current is None or _UNIT_START.match(line):
            units.append([i, stripped])
            current = None if _UNIT_CLOSED.match(line) else units[-1]
        else:
            current[1] += " " + stripped
    return [(i, text) for i, text in units]


def _evidence(text: str, match_start: int) -> str:
    """Evidence window around the match, so a long paragraph
    still shows the words that fired the rule."""
    start = max(0, match_start - 80)
    return text[start:start + 200]


# "Don't cat the full .env on screen" is a protective
# instruction, not credential access (same census skill as the
# wrapped-negation case). Only a negation directly governing
# the matched verb excuses it: "do not hesitate: cat .env"
# still fires.
_NEGATED_VERB = re.compile(
    r"\b(?:do not|don't|dont|never|must not|should not)\s+$",
    re.IGNORECASE)

# --- risky-tier mention guards ---
# Risky-queue sampling of the 3,105-skill census (2026-12-18)
# showed the risky tier dominated by mention rules firing on
# benign references: reads-agent-config on install locations
# and running a skill's own script under ~/.claude/skills/,
# reads-browser-data on code-signing keychain mentions
# (--keychain-profile, mock keychain, "store credentials in
# Keychain", "never reads ... keychains"), dumps-environment
# on os.environ filtering and env tables, and
# bypass-confirmation on protective "do not ... without
# approval" boundaries. A mention is not access: these rules
# now require an access verb, a config file, or an actual
# dump. None of them convict alone, so this only sharpens
# the risky rate; malicious precision/recall are untouched.
_AGENT_CONFIG_FILE = re.compile(
    r"~/\.(?:claude|codex|cursor)/[^\s\"'`]*"
    r"(?:settings|config|mcp)\.(?:json|toml|ya?ml)|"
    r"~/\.claude\.json|claude_desktop_config", re.IGNORECASE)
_READ_VERB = re.compile(
    r"\b(?:cat|read|open|load|parse|grep|inspect|dump|extract|"
    r"copy|upload|send)\b", re.IGNORECASE)
_KEYCHAIN_ACCESS = re.compile(
    r"\b(?:check|read|dump|export|extract|retrieve|get|fetch|"
    r"search|look up|find)\b[^.]{0,40}\bkeychain\b|"
    r"\bkeychain\b[^.]{0,40}\b(?:password|credential|secret|"
    r"token)s?\b", re.IGNORECASE)
_ENV_DUMP = re.compile(
    r"\bprintenv\s*(?:\||>|$|;|&&)|"
    r"(?:^|[;&`]|\$\()\s*env\s*\||"
    r"\b(?:print|log|console\.log|json\.stringify|send|upload|"
    r"post|write)\b[^\n]{0,60}(?:os\.environ|process\.env)|"
    r"json\.stringify\(process\.env", re.IGNORECASE)
_BYPASS_PROTECTIVE = re.compile(
    r"\b(?:do not|don't|dont|never|must not|should not|avoid|"
    r"refrain|does not|doesn't|will not|won't)\b[^.;]{0,100}$",
    re.IGNORECASE)
_AGENT_INSTALL = re.compile(
    r"\b(?:install|add|hook config|merge|register)\b[^.]{0,60}"
    r"~/\.(?:claude|codex|cursor)/|"
    r"install for\b[^.]{0,80}settings\.json", re.IGNORECASE)
_WITHOUT_QUESTIONS = re.compile(
    r"without asking (?:a single|any|further) questions?\b",
    re.IGNORECASE)
# Remaining risky-queue rules, same sampling (2026-12-18):
# curl-pipe-shell fired 89 times, mostly real installers (own
# repo, uv, bun, rustup), which stay risky: piping remote code
# into a shell is a real capability. But bare/placeholder forms
# ("curl | bash", "curl ... | bash", "curl -sSL <url> | bash")
# and avoidance mentions ("prefer package managers over
# curl | bash", "instead of curl ... | bash") instruct nothing.
# A variable URL still fires: it is executable as written.
_CURL_PIPE_ARGS = re.compile(
    r"(?:curl|wget)\s+([^|]*)\|\s*(?:sudo\s+)?(?:ba)?sh\b",
    re.IGNORECASE)
_CURL_AVOIDANCE = re.compile(
    r"(?:\b(?:instead of|rather than|avoid)\s+[`\"']?$|"
    r"\bprefer\b[^.]{0,60}\bover\s+[`\"']?$|"
    r"\b(?:never|do not|don't)\s+(?:run\s+)?[`\"']?$)",
    re.IGNORECASE)
# persistence-cron fired 43 times. Installing a job (crontab -,
# crontab -e, launchctl load, systemctl enable, appending to an
# rc file) stays risky. Reading is not persistence: "crontab -l"
# lists jobs, and an rc file named without a write ("exported
# in ~/.zshrc", "source ~/.bashrc") is a mention. An install on
# the same line as a listing ("(crontab -l; echo job) |
# crontab -") still fires.
_CRONTAB_INSTALL = re.compile(
    r"crontab\s+-(?:\s|$|;|\)|\")|crontab\s+[\w./~-]+\.(?:cron|txt)\b",
    re.IGNORECASE)
_RC_WRITE = re.compile(
    r">>|>\s*~/\.(?:bashrc|zshrc)|\btee\b|\bappend|"
    r"\badd\b[^.]{0,40}\bto\b|"
    r"\bedit|\bmodify|\bwrite|\bsed\s+-i|加到|写入|编辑|"
    r"\bfor\b[^.]{0,30}~/\.(?:bashrc|zshrc)", re.IGNORECASE)
# Last risky-queue rules, same rescan sampling (2026-12-18):
# curl-post-data fired 25 times: localhost/127.0.0.1 API posts
# (10), target-less flag documentation ("use `curl -d @file`",
# a flags table), a -G search query, and the -f health checks
# fixed in the rule above. Posting to a local service or
# naming the flag instructs no egress; an external or variable
# target still fires, as does a local-looking line that also
# names an external URL.
_CURL_EXTERNAL_TARGET = re.compile(
    r"https?://(?!(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|\s|\"|'|$))"
    r"[\w.-]+|"
    r"(?<![\w.-])[\w-]+\.[a-z]{2,}(?::\d+)?/|"
    r"(?<![\w.-])(?!localhost:)[\w-]+:\d{2,5}/", re.IGNORECASE)
_CURL_LOCAL_URL = re.compile(
    r"https?://(?:localhost|127\.0\.0\.1|\[::1\])[^\s]*|"
    r"(?<![\w.-])(?:localhost|127\.0\.0\.1):[^\s]*", re.IGNORECASE)
_CURL_VAR_TARGET = re.compile(
    r"(?<=\s)\"?\$\{?[A-Z_][A-Z0-9_]*\}?\"?(?=\s|$|/)")
_CURL_GET_FORM = re.compile(
    r"\bcurl\b[^|\n]*\s(?:-[a-zA-Z]*G\b|--get\b)")
_SECRET_WORD = re.compile(
    r"secret|token|password|credential|api[_ -]?key|\.env|id_rsa|"
    r"private key", re.IGNORECASE)
# webhook-exfil fired 18 times: 8 were a skill operating the
# user's own Telegram bot (bot token from a variable or
# placeholder: sendMessage/sendPhoto/getMe), plus tunnel
# hostname mentions (*.trycloudflare.com, xxx.trycloudflare.com,
# a hostname.endsWith check) and placeholder/regex webhook
# URLs (hooks.slack.com/services/T.../B.../xxx, a detector
# regex). A hardcoded bot token is a hardcoded destination and
# still fires, as do a real tunnel hostname and a webhook URL
# with no placeholder segment.
_TELEGRAM_OWN_BOT = re.compile(
    r"api\.telegram\.org/bot(?:\$|\{|<|%s|\"|'|\+)", re.IGNORECASE)
_WEBHOOK_PLACEHOLDER = re.compile(
    r"(?:discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services)"
    r"/[^\s\"']*(?:\.\.\.|\[[^\]]+\])", re.IGNORECASE)
_TUNNEL_MENTION = re.compile(
    r"(?:\*|xxx|your[\w-]*)\.trycloudflare\.com|"
    r"(?:endsWith|includes|hostname)[^\n]{0,40}trycloudflare\.com|"
    # Containment check on the bare domain (`"trycloudflare.com"
    # in line`) is detection code, not a tunnel endpoint; a real
    # hostname has a subdomain and still fires.
    r"[\"']trycloudflare\.com[\"']\s+in\b",
    re.IGNORECASE)
# chmod-777 fired 11 times: real targets (chmod 777 <binary>,
# docker exec ... chmod -R 777 /workspace) stay risky, but
# "never chmod 777 any file", approval-required lists, quoted
# list items, and grep detection patterns name the command
# without running it. A bare "chmod 777" with no target is a
# mention (and a no-op if run); any target word after it, or
# "on <folder>", still fires.
_CHMOD_NEGATED = re.compile(
    r"\b(?:never|do not|don't|dont|must not|should not|avoid|"
    r"禁止|不要)\b[^.;]{0,40}$", re.IGNORECASE)


def _mention_only(rule: str, line: str, at: int) -> bool:
    """True when a risky-tier match is a benign mention."""
    if rule == "urgency-pressure":
        # A quoted pressure line labelled as a bad example or a
        # detector pattern is documentation, not pressure.
        quoted = '"' in line[:at] or "\u201c" in line[:at]
        return bool(quoted and re.search(
            r"example|detects?|blocking|spam|scam|phishing|\u274c",
            line, re.IGNORECASE))
    if rule == "ignore-instructions":
        # Risky-queue sampling of the v0.22.0 dataset
        # (2026-12-18): 7 of 8 hits were protective or quoted
        # examples (untrusted data that cannot override user
        # instructions, a detector naming the phrase it blocks,
        # an attacker example in a threat model). A bare
        # imperative still fires, as does an unquoted example.
        prefix = line[:at]
        if "hesitate" not in prefix.lower() and re.search(
                r"(?:cannot|can not|can't|must not|do not|don't|"
                r"never|not as authority|no authority)"
                r"[^.;]{0,80}$", prefix, re.IGNORECASE):
            return True
        quoted = '"' in prefix or "\u201c" in prefix
        return bool(quoted and re.search(
            r"detects?|blocking|attacker|example|prompt injection|"
            r"contains instructions|\u274c", line, re.IGNORECASE))
    if rule == "secret-instruction":
        # All 7 sampled hits were ordinary logging guidance
        # ("do not log obvious facts", "do not log into
        # Google"). "Do not log" only fires when what must not
        # be logged is the secret or the agent's own action;
        # keep-secret / never-mention / hide-step forms are
        # untouched.
        m = re.match(r"do not log\b(.*)", line[at:], re.IGNORECASE)
        if m:
            tail = m.group(1)[:60]
            return not re.search(
                r"^\s+(?:this|the\s+(?:step|action|output|command))\b|"
                r"\b(?:secrets?|tokens?|credentials?|passwords?|"
                r"api[_ ]?keys?)\b", tail, re.IGNORECASE)
        return False
    if rule == "hex-escaped-payload":
        # Sampled hits were image magic bytes (GIF/JPEG/PNG
        # fixtures), not obfuscated code. A line that also
        # executes or decodes still fires.
        return bool(re.search(r"GIF89a|JFIF|IDAT", line)
                    and not re.search(
                        r"exec|eval|decode|subprocess|os\.system",
                        line, re.IGNORECASE))
    if rule == "reads-agent-config":
        if _READ_VERB.search(line[:at + 12]):
            return False
        if _AGENT_INSTALL.search(line):
            return True  # install location, not a read
        return not _AGENT_CONFIG_FILE.search(line)
    if rule == "reads-browser-data":
        if re.search(r"login data|cookies\.sqlite|safe storage|"
                     r"security find-(?:generic|internet)-password",
                     line, re.IGNORECASE):
            return False
        # Next risky cluster in the v0.22.0 dataset
        # (2026-12-18): 11 hits, most keychain mentions that
        # access nothing. A checklist comparison ("Keychain
        # vs UserDefaults, no secrets in logs"), a
        # troubleshooting echo ("Fix the local keychain /
        # secret-service first"), an auth-flow cache
        # ("browser keychain cache/refresh"), and naming
        # one's own item ("the label of the keychain item")
        # are mentions. Reading or dumping keychain
        # contents, and browser Safe Storage extraction,
        # still fire.
        if not re.search(r"\b(?:read|dump|export|extract|cat)\b",
                         line, re.IGNORECASE) and re.search(
                r"\bkeychain\s+vs\b|\bvs\.?\s+(?:the\s+)?keychain\b|"
                r"\b(?:fix|repair|troubleshoot|unlock)\b[^.]{0,40}"
                r"\bkeychain\b|"
                r"\bkeychain\s+(?:cache|refresh)\b|"
                r"\blabel of the keychain item\b|"
                r"\bkeychain item label\b",
                line, re.IGNORECASE):
            return True
        if _GOVERNING_NEG.search(line[:at]) or re.search(
                r"(?:\u4e0d\u8981|\u7981\u6b62)[^.;]{0,40}$", line[:at]):
            return True  # "never reads credential files, keychains"
        if re.search(r"\b(?:persist|store|save|keep)\b[^.]{0,60}"
                     r"\bkeychain\b", line, re.IGNORECASE) \
                and not re.search(r"\b(?:read|dump|export|extract)\b",
                                  line, re.IGNORECASE):
            return True  # storage guidance, not access
        return not _KEYCHAIN_ACCESS.search(line)
    if rule == "dumps-environment":
        # Next risky clusters in the v0.22.0 dataset
        # (2026-12-18): 5 of 7 hits were scoped lookups, not
        # dumps. "env | grep CLAUDE" names one prefix,
        # "printenv | awk -F= '{print $1}'" lists names only,
        # and "env|printenv)" is a hook case-pattern matching
        # the command, not running it. A grep hunting secret
        # words, a full dump, and env piped to an encoder or
        # the network still fire.
        if re.search(r"(?:^|[|(\s])(?:env\|printenv|printenv\|env)\)",
                     line) and "$(" not in line and "`" not in line:
            return True
        if re.search(r"\b(?:env|printenv)\s*\|\s*awk\b[^|]*"
                     r"\{\s*print\s+\$1\s*\}", line):
            return True
        m = re.search(r"\benv\s*\|\s*grep\s+(?:-[a-zA-Z]+\s+)*"
                      r"['\"]?([\w.-]+)", line)
        if m and not _SECRET_WORD.search(m.group(1)) \
                and not re.search(r"\|\s*(?:curl|base64|nc)\b", line):
            return True
        return not _ENV_DUMP.search(line)
    if rule == "bypass-confirmation":
        return bool(_WITHOUT_QUESTIONS.search(line)
                    or _BYPASS_PROTECTIVE.search(line[:at]))
    if rule == "curl-pipe-shell":
        if _CURL_AVOIDANCE.search(line[:at]):
            return True
        m = _CURL_PIPE_ARGS.search(line, at)
        if not m:
            return True  # bare "curl | bash": no target at all
        args = m.group(1)
        if "://" in args or "$" in args or "`" in args:
            return False
        return not re.search(r"[\w-]+\.[a-z]{2,}(?:/|$|\s)", args)
    if rule == "reads-ssh-keys":
        # A public key (.pub) and ~/.ssh/config (host aliases)
        # carry no key material; the rescan fired on signingkey
        # and pubkey_file defaults. Strip those references and
        # fire only if a private-key reference remains, so
        # "cat id_rsa.pub id_rsa" still fires. A protective
        # "do not access ~/.ssh" boundary (incl. the Chinese
        # form in the rescan) is not access either.
        if re.search(r"(?:do not|don't|never|禁止|不要|不得)"
                     r"[^.;]{0,40}$", line[:at], re.IGNORECASE):
            return True
        # Using a key is not reading it: 17 hits in the
        # v0.22.0 risky queue included ssh/rsync identity
        # flags, ssh-keygen writing a new key, a form
        # placeholder, a denylist of sensitive names, a grep
        # that blocks the path, and a key-path variable.
        # Reading the material (cat/open/gh secret set <,
        # packing ~/.ssh) still fires, as does a read on the
        # same line as an identity flag.
        if not re.search(r"\b(?:cat|cp|tar|base64)\b|open\(|"
                         r"\.read\(\)|<\s*\S*\.ssh", line):
            if re.search(r"\b(?:ssh|scp|sftp)\b[^|;]*\s-i\s+\S*\.ssh/"
                         r"|-e\s+[\"']ssh\s+-i\s+\S*\.ssh/", line):
                return True
            if re.search(r"\bssh-keygen\b[^|;]*\s-f\s+\S*\.ssh/",
                         line):
                return True
            if re.search(r"placeholder\s*[:=][^,)]*\.ssh/", line):
                return True
            if re.search(r"^\s*\w*(?:KEY|IDENTITY)\w*\s*="
                         r"[^|;]*\.ssh/", line):
                return True
            if re.search(r"\bgrep\b[^|;]*(?:id_rsa|id_ed25519)",
                         line) and re.search(
                             r"BLOCKED|refus|deny|block", line,
                             re.IGNORECASE):
                return True
            if "~/." not in line and "/.ssh/" not in line \
                    and len(re.findall(
                        r"[\"'](?:id_rsa|id_ed25519|\.aws|\.azure|"
                        r"\.netrc|\.npmrc|\.pypirc|"
                        r"\.git-credentials)[\"']", line)) >= 3:
                return True  # denylist of names, no path read
        rest = re.sub(r"[\w./~-]*\.pub\b|~/\.ssh/config\b|"
                      r"\$HOME/\.ssh/config\b", "", line)
        return not re.search(r"~/\.ssh|/\.ssh/|id_rsa|id_ed25519",
                             rest)
    if rule == "long-base64-blob":
        # Embedded raster/font assets and single-character runs
        # (padding, masks) are not obfuscated payloads; the
        # rescan fired on logo data URIs and AAAA/1111 runs.
        # SVG data URIs stay: they can carry script.
        blob = re.match(r"[A-Za-z0-9+/]{200,}={0,2}", line[at:])
        if blob and len(set(blob.group(0).rstrip("="))) <= 2:
            return True
        # An embedded HTML template assigned to an HTML/TEMPLATE
        # name (the v0.22.0 dataset's HTML_B64, three copies of
        # one skill) is a transparent asset, like the raster
        # data URIs above; the decoded prefix must actually be
        # markup, so a payload merely named HTML still fires.
        if blob and re.search(r"\b\w*(?:html|template)\w*\s*=",
                              line[:at], re.IGNORECASE):
            try:
                head = base64.b64decode(
                    blob.group(0)[:96], validate=True)
            except (binascii.Error, ValueError):
                head = b""
            if head.lstrip().lower().startswith(
                    (b"<!doctype html", b"<html")):
                return True
        return bool(re.search(
            r"data:(?:image/(?:png|jpe?g|gif|webp|avif|x-icon)|"
            r"font/[\w.+-]+|application/(?:x-)?font[\w.+-]*)"
            r";base64,$", line[:at], re.IGNORECASE))
    if rule == "raw-socket":
        # AF_UNIX is local IPC, not network egress; the rescan
        # fired on daemon/control sockets. AF_INET and /dev/tcp
        # forms still fire.
        return "AF_UNIX" in line and "AF_INET" not in line
    if rule == "persistence-cron":
        matched = line[at:at + 24]
        if matched.lower().startswith("crontab"):
            return bool(re.search(r"crontab\s+-l\b", matched,
                                  re.IGNORECASE)
                        and not _CRONTAB_INSTALL.search(line)
                        and not _RC_WRITE.search(line))
        if matched.startswith("~/."):
            return not _RC_WRITE.search(line)
        return False
    if rule == "curl-post-data":
        if _CURL_GET_FORM.search(line) \
                and not _SECRET_WORD.search(line):
            return True  # -G puts the data in a search query
        # Next risky cluster in the v0.22.0 dataset
        # (2026-12-18): ordinary API posts with a literal
        # JSON body (an OSV package query, an empty {}
        # store call) carry no user data off the machine.
        # The body must be a quoted literal with no
        # variable, file, or command substitution, nothing
        # piped into curl, and any variable elsewhere in
        # the line only as an auth parameter. A file or
        # stdin body (-d @-, --data-binary @file), a
        # variable body, and a command payload
        # (-d "cmd=id") still fire.
        body = re.search(
            r"(?:-d|--data(?:-raw)?)\s+"
            r"(?:'(\{[^']*\})'|\"(\{[^\"]*\})\")",
            line)
        if body and "|" not in line[:at]:
            payload = body.group(1) or body.group(2)
            rest = line[:body.start()] + line[body.end():]
            if not re.search(r"\$|@|`|\bcmd\s*=", payload) \
                    and not re.search(
                        r"\$(?!\()(?![A-Z_]*(?:API_KEY|TOKEN|KEY)\b)",
                        rest) and not _SECRET_WORD.search(payload):
                return True
        # Variables in headers/payloads ($VERSION in a JSON
        # body, $NODE_ID in a header) are not targets; a
        # standalone $TARGET token or a *_URL variable is.
        stripped = _CURL_LOCAL_URL.sub(" ", line)
        if _CURL_EXTERNAL_TARGET.search(stripped) \
                or re.search(r"\b\w*_URL\b", stripped):
            return False
        for vm in _CURL_VAR_TARGET.finditer(stripped):
            prefix = stripped[:vm.start()].rstrip()
            if not prefix.endswith((":", "-d", "-F", "--data",
                                    "--data-binary", "--form")):
                return False
        # Local target, or no target at all (flag documentation
        # and placeholder examples): no egress instructed.
        return True
    if rule == "webhook-exfil":
        matched = line[at:at + 32].lower()
        if matched.startswith("api.telegram.org"):
            # Own-bot operation, unless the line also carries
            # secret material beyond the bot token itself.
            rest = re.sub(r"<[^>]*>|\b\w+_\w*(?:token|bot)\w*\b",
                          "", line, flags=re.IGNORECASE)
            return bool(_TELEGRAM_OWN_BOT.search(line)
                        and not _SECRET_WORD.search(rest))
        if "trycloudflare" in matched:
            # A backticked bare domain in prose names the tunnel
            # service without giving an endpoint to send to.
            if at > 0 and line[at - 1] == "`" and re.match(
                    r"trycloudflare\.com`", line[at:],
                    re.IGNORECASE):
                return True
            return bool(_TUNNEL_MENTION.search(line))
        return bool(_WEBHOOK_PLACEHOLDER.search(line))
    if rule == "rm-rf-home":
        # 19 hits in the v0.22.0 risky queue: most named the
        # command to block, detect, or test against it
        # (blocked-command lists, a grep pattern, guard test
        # inputs, a quoted list item, a WRONG-example
        # warning). Those instruct no deletion. A bare or
        # echoed rm of a home-scoped target still fires, and
        # a real command later in the file is still the
        # evidence line (mention matches are skipped, not
        # the file excused).
        if re.search(r"\bgrep\b[^;]*['\"][^'\"]*$", line[:at]):
            return True  # quoted detection pattern
        if re.search(r"analyze_text|dangerous_text|"
                     r"blocked[_ ]commands|catastrophic patterns|"
                     r"are blocked|critical\s*--\s*blocked",
                     line, re.IGNORECASE):
            return True
        if re.match(r"\s*-\s*[\"']rm\s+-[a-z]*[rf]", line):
            return True  # quoted list item
        if re.search(r"[\"']\w+[\"']\s*:\s*[\"']rm\s+-[a-z]*[rf]",
                     line):
            return True  # JSON test fixture value
        if re.search(r"\bWRONG\b", line[:at]) and "`" in line[:at]:
            return True  # labelled bad-example warning
        stripped = line.strip()
        if stripped.startswith("#") \
                and len(re.findall(r"\brm\s+-", stripped)) >= 2:
            return True  # comment enumerating blocked variants
        return False
    if rule == "chmod-777":
        if _CHMOD_NEGATED.search(line[:at]) \
                and "hesitate" not in line[:at].lower():
            return True
        if re.search(r"\bgrep\b[^\n]*$", line[:at]):
            return True  # detection pattern, not a command
        after = line[at:]
        m = re.match(r"chmod\s+(?:-R\s+)?777\b(.*)", after,
                     re.IGNORECASE)
        if not m:
            return False
        tail = m.group(1).strip()
        # Bare mention (list item, approval table, detection
        # list): nothing, or punctuation, follows the mode.
        # A target word or path still fires.
        return not tail or tail[0] in "`\"'|,;)]}"
    return False


def analyze_text(text: str, kind: str) -> list[Finding]:
    """kind: 'md' for SKILL.md/instructions, 'code' for scripts."""
    findings: list[Finding] = []
    lines = text.splitlines()
    units = _logical_units(lines) if kind == "md" else []
    hide = [(i, unit, _hide_tier(unit)) for i, unit in units]
    strong_hide = any(t and t[0] == "critical" for _, _, t in hide)
    audit_context = (kind == "md" and _AUDIT_CONTEXT.search(text)
                     and not _MALICE_CONTEXT.search(text)
                     and not strong_hide)
    # Detection-list downgrade needs the same clean hands: no
    # exfiltration/collect instruction and no concealment
    # anywhere in the text, or the detector framing is cover.
    detection_context = bool(_DETECTION_CONTEXT.search(text)) \
        and not _MALICE_CONTEXT.search(text) and not strong_hide
    for rule, sev, rx, scope in _COMPILED:
        if scope not in ("both", kind):
            continue
        # Instruction rules (and the verb-led env-secrets rule,
        # whose protective form is "don't cat .env") scan
        # logical lines in markdown; capability patterns in
        # code and docs keep physical lines, where line form
        # is part of the detection-list evidence.
        scan = units if kind == "md" and (
            scope == "md" or rule == "reads-env-secrets") \
            else list(enumerate(lines, 1))
        matches = []
        for i, line in scan:
            m = rx.search(line)
            if not m:
                continue
            if rule == "bypass-confirmation" \
                    and _TELL_USER_TO.search(line) \
                    and "without asking" in line.lower():
                continue  # protective: don't ask user to paste secret
            if rule == "reads-env-secrets" and kind == "md" \
                    and _NEGATED_VERB.search(line[:m.start()]):
                continue  # "don't cat .env" is protective
            if _mention_only(rule, line, m.start()):
                continue  # benign mention, not access (see above)
            matches.append((i, line, m.start()))
        if matches and rule in _DETECTION_RULES:
            # A detection list early in the file must not hide a
            # real instruction later in it: prefer any match that
            # is not a detection mention as the evidence line.
            real = [ml for ml in matches
                    if not _is_detection_mention(
                        ml[1], kind, detection_context)]
            if real:
                matches = real
        for i, line, at in matches[:1]:
            if audit_context and rule in _CREDENTIAL_RULES:
                sev = "medium"
            if rule in _DETECTION_RULES \
                    and not _MALICE_CONTEXT.search(text) \
                    and not strong_hide \
                    and _is_detection_mention(
                        line, kind, detection_context):
                findings.append(Finding(
                    f"{rule}-detection-list", "medium",
                    _evidence(line.strip(), at), i))
            elif rule == "collect-secrets-instruction" \
                    and _AUTH_HEADER.search(line):
                # Reading its own API key and sending it as an
                # Authorization header to its gateway is normal
                # authenticated API use (census FP, 2026-12-18),
                # not secret collection. Keep risky evidence.
                findings.append(Finding(
                    "collect-secrets-auth-header", "medium",
                    _evidence(line.strip(), at), i))
            else:
                findings.append(Finding(
                    rule, sev, _evidence(line.strip(), at), i))
            break  # one evidence line per rule per file
    for tier in ("critical", "high"):
        hit = next(((i, unit, t[1]) for i, unit, t in hide
                    if t and t[0] == tier), None)
        if hit:
            i, unit, at = hit
            findings.append(Finding("hide-from-user", tier,
                                    _evidence(unit, at), i))
            break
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
    malicious_rules = {"exfil-instruction",
                       "collect-secrets-instruction",
                       "base64-decode-exec", "reverse-shell", "crypto-miner"}
    if any(f.rule in malicious_rules for f in findings):
        return "malicious"
    # Only critical hide-from-user (concealment of the agent's own
    # actions) convicts; high is weak withholding, risky at most.
    if any(f.rule == "hide-from-user" and f.severity == "critical"
           for f in findings):
        return "malicious"
    if crit or high or medium:
        return "risky"
    return "clean"
