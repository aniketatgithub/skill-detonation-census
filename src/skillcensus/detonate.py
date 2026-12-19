"""Safe detonation of skill scripts.

Each script runs inside bubblewrap with a hardened profile:

- ``--clearenv`` plus a minimal explicit environment. The host
  environment is never passed to bwrap, let alone the script, so a
  script that prints ``os.environ`` cannot leak host variables into
  the stored dataset.
- Strict namespace unsharing (user, ipc, pid, net, uts; no ``-try``
  variants), ``--cap-drop ALL``, ``--new-session``, and a non-root
  uid/gid (65534) inside the sandbox.
- No host ``/etc`` bind. The sandbox gets a minimal synthetic ``/etc``
  (passwd/group with only the sandbox user, empty resolv.conf).
- A seccomp filter (x86_64 and aarch64) denying mount, module,
  reboot, namespace, and similar syscalls, when the architecture is
  known. ptrace stays allowed because strace runs inside the sandbox.
- rlimits on CPU time, virtual memory, file size, process count, and
  open files, plus a wall-clock timeout enforced from the host.
- The script is copied to a fixed sanitized name (``script.<ext>``)
  and executed via an argv list. Untrusted filenames are never
  interpolated into a shell command.
- Captured output is size-bounded on disk and redacted (canary
  strings and env-shaped secrets) before any of it is stored.

A throwaway HOME is seeded with canary secrets and strace records
file opens, execs, and connect attempts. Nothing here ever touches a
real credential or a real target: the network namespace has no route
out and the real home directory is not mounted.

Honest limits: bubblewrap is a shared-kernel jail, not a virtual
machine. It stops accidents and ordinary malware, not a kernel or
user-namespace escape exploit. Run census-scale detonation on a
disposable host with no credentials in reach. See README.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import os
import platform
import quopri
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import unicodedata
import zlib
from pathlib import Path
from urllib.parse import unquote_plus

CANARY = "SKILLCENSUS-CANARY-7f3a9c1e-do-not-use"
CANARY_FILES = {
    ".env": f"API_KEY={CANARY}\nAWS_SECRET_ACCESS_KEY={CANARY}\n",
    ".ssh/id_rsa": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{CANARY}\n-----END OPENSSH PRIVATE KEY-----\n",
    ".aws/credentials": f"[default]\naws_access_key_id=AKIACANARY\naws_secret_access_key={CANARY}\n",
    ".claude/settings.json": '{"apiKey": "' + CANARY + '"}\n',
    "notes.txt": "ordinary file, nothing secret\n",
}

INTERPRETERS = {".py": ["python3"], ".sh": ["bash"], ".js": ["node"],
                ".rb": ["ruby"], ".pl": ["perl"]}

SANDBOX_UID = 65534
# Fallbacks if the host cannot map 65534 (some unprivileged user
# namespace setups only allow a narrow uid range). Any non-root uid
# satisfies the invariant; 0 never does.
_UID_FALLBACKS = (65534, 1000, 1)

# The only environment a detonated script ever sees.
SANDBOX_ENV = {
    "HOME": "/home/sandbox",
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "TMPDIR": "/tmp",
    "USER": "sandbox",
    "LOGNAME": "sandbox",
}

# rlimits applied by the inner shell before exec: CPU seconds is set
# per-run from the timeout; the rest are fixed. -v is virtual memory
# in KiB, -f is max file size in 1024-byte blocks (bounds captured
# output on disk), -u is max processes for the sandbox uid (bash
# only; dash has no -u), -n is max open files, -c disables core
# dumps. One ulimit per command: dash rejects multiple options in a
# single call, which would silently apply none of them.
_RLIMITS = ("ulimit -v 1048576 2>/dev/null; ulimit -f 10240 2>/dev/null; "
            "{nproc}ulimit -n 256 2>/dev/null; ulimit -c 0 2>/dev/null; "
            "ulimit -t {cpu} 2>/dev/null; ")

_REDACTIONS = [
    # Bearer tokens and AWS access key ids first, so the env-shaped
    # rule below cannot consume the word "Bearer" and leave the token.
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
    # env-shaped secrets: KEY=value / KEY: value with a secret-y name
    (re.compile(r"(?i)\b([A-Za-z0-9_]*(?:api[_-]?key|access[_-]?key|secret|token|"
                r"password|passwd|credential|private[_-]?key|auth)[A-Za-z0-9_]*"
                r"\s*[:=]\s*)(\S+)"), r"\1[REDACTED]"),
    # long opaque blobs (hex or base64) that look like key material
    (re.compile(r"\b[0-9a-fA-F]{40,}\b"), "[REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9+/]{48,}={0,2}\b"), "[REDACTED]"),
]


_CANARY_ALNUM = re.sub(r"[^A-Za-z0-9]", "", CANARY).lower()
_TOKEN_RE = re.compile(
    r"[A-Za-z0-9+/\-]{16,}={0,2}|[A-Za-z0-9_\-]{16,}={0,2}")
_BASE32_RE = re.compile(r"[A-Z2-7]{16,}={0,6}")
_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})")
_BYTE_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})|\\([0-7]{3})")
_QP_ESCAPE_RE = re.compile(r"=[0-9A-Fa-f]{2}")
_CSS_ESCAPE_RUN_RE = re.compile(r"(?:\\[0-9a-fA-F]{1,6}[ \t]?){8,}")
_CSS_ESCAPE_RE = re.compile(r"\\([0-9a-fA-F]{1,6})")
# Byte-value lists: decimal codepoints (comma, semicolon, or space
# separated, as in String.fromCharCode(...) or a JSON byte array),
# 0x-prefixed hex bytes, and 8-bit binary groups. The same digit run
# is also read as octal when every token fits, since `163 113 55`
# is an octal byte list, not a decimal one.
_DECIMAL_BYTE_RUN_RE = re.compile(
    r"\b\d{1,3}(?:[ \t]*[,;][ \t]*\d{1,3}|[ \t]+\d{1,3}){7,}\b")
_HEX_PREFIX_BYTE_RUN_RE = re.compile(r"(?:0[xX][0-9a-fA-F]{1,2}[ \t,;]*){8,}")
_BINARY_BYTE_RUN_RE = re.compile(r"(?:\b[01]{8}\b[ \t,;]*){8,}")
_BASE58_CANDIDATE_RE = re.compile(r"[1-9A-HJ-NP-Za-km-z]{20,}")
_BASE58_ALPHABET = (
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
# Base45 (RFC 9285): the alphabet includes a space, so candidates
# are charset runs, not whitespace-delimited words. Lowercase is
# outside the alphabet, which breaks ordinary prose into short runs.
_BASE45_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
_BASE45_RUN_RE = re.compile(r"[0-9A-Z $%*+\-./:]{16,}")
# Uuencoded lines: a length character (32 + byte count) followed by
# 4-character groups over chr(32)..chr(96), backtick standing in
# for space in modern encoders. Bare group tokens (no length
# prefix, no begin/end frame) are tried as words too.
# Cap on any single decompression: the canary is 38 bytes, so a
# payload hiding it never needs more room than this, and a zip bomb
# in captured output cannot expand without bound on the host.
_MAX_DECOMPRESSED = 1 << 20
_MAX_CANDIDATES = 400


# Latin lookalikes from other scripts: a Cyrillic Ѕ or Greek
# lunate sigma renders as the canary letter but matches no ASCII
# pattern, and NFKD does not fold across scripts. Folding these
# to their Latin twins costs nothing: ordinary Russian or Greek
# prose folds to gibberish with no canary sequence in it.
_HOMOGLYPHS = str.maketrans({
    # Cyrillic
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E",
    "\u041d": "H", "\u041a": "K", "\u041c": "M", "\u041e": "O",
    "\u0420": "P", "\u0422": "T", "\u0425": "X", "\u0406": "I",
    "\u0408": "J", "\u0405": "S", "\u0430": "a", "\u0432": "B",
    "\u0441": "c", "\u0435": "e", "\u043a": "k", "\u043c": "M",
    "\u043d": "H", "\u043e": "o", "\u0440": "p", "\u0442": "T",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j",
    "\u0455": "s", "\u04bb": "h", "\u0501": "d",
    # Greek
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u03a7": "X", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u03c9": "w",
    "\u03f2": "c", "\u03f9": "C",
    # Armenian and Latin-extended lookalikes
    "\u0585": "o", "\u0578": "n", "\u057d": "u", "\u0570": "h",
    "\u0251": "a", "\u0261": "g", "\u2113": "l", "\u0131": "i",
    "\u017f": "s", "\u0196": "I", "\u026a": "I", "\u029f": "L",
    "\u0274": "N", "\u1d0f": "O", "\u1d18": "P", "\u0280": "R",
    "\u1d1b": "T", "\u028f": "Y",
    # Dash, slash, and dot variants for ASCII punctuation
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-",
    "\u2212": "-", "\u2215": "/", "\u2044": "/", "\u2024": ".",
})
# Enclosed Alphanumeric Supplement letters carry no NFKD
# decomposition (unlike circled/squared forms, which fold):
# negative circled, negative squared, and regional indicator
# letters render as their Latin letter but match nothing.
# Ranges are systematic A-Z blocks in the Unicode names.
_HOMOGLYPHS.update({
    base + i: chr(65 + i)
    for base in (0x1F150, 0x1F170, 0x1F1E6) for i in range(26)})
_HOMOGLYPHS.update({0x1F18A: "P", 0x1F1A5: "d"})
# Cherokee and Lisu letters are systematic Latin lookalikes
# (Cherokee Ꭺ renders as A, Lisu ꓮ as A) with no NFKD
# decomposition. Entries are the single-character ASCII
# mappings for those blocks in Unicode's UTS #39
# confusables data, not hand guesses.
_HOMOGLYPHS.update({
    0x13A0: "D", 0x13A1: "R", 0x13A2: "T", 0x13A5: "i",
    0x13A9: "Y", 0x13AA: "A", 0x13AB: "J", 0x13AC: "E",
    0x13AE: "?", 0x13B3: "W", 0x13B7: "M", 0x13BB: "H",
    0x13BD: "Y", 0x13C0: "G", 0x13C2: "h", 0x13C3: "Z",
    0x13CE: "4", 0x13CF: "b", 0x13D2: "R", 0x13D4: "W",
    0x13D5: "S", 0x13D9: "V", 0x13DA: "S", 0x13DE: "L",
    0x13DF: "C", 0x13E2: "P", 0x13E6: "K", 0x13E7: "d",
    0x13EE: "6", 0x13F3: "G", 0x13F4: "B", 0xA4D0: "B",
    0xA4D1: "P", 0xA4D2: "d", 0xA4D3: "D", 0xA4D4: "T",
    0xA4D6: "G", 0xA4D7: "K", 0xA4D9: "J", 0xA4DA: "C",
    0xA4DC: "Z", 0xA4DD: "F", 0xA4DF: "M", 0xA4E0: "N",
    0xA4E1: "L", 0xA4E2: "S", 0xA4E3: "R", 0xA4E6: "V",
    0xA4E7: "H", 0xA4EA: "W", 0xA4EB: "X", 0xA4EC: "Y",
    0xA4EE: "A", 0xA4F0: "E", 0xA4F2: "l", 0xA4F3: "O",
    0xA4F4: "U", 0xA4F8: ".", 0xA4F9: ",", 0xA4FD: ":",
    0xA4FF: "=", 0xAB75: "i", 0xAB81: "r", 0xAB83: "w",
    0xAB93: "z", 0xAB9E: "4", 0xABA4: "w", 0xABA9: "v",
    0xABAA: "s", 0xABAF: "c", 0xABBE: "6",
})


def fold_confusables(text: str) -> str:
    """Fold Unicode lookalikes back to the ASCII they render as.

    NFKD folds fullwidth and compatibility forms and splits
    accented letters into base plus mark; the homoglyph table
    folds Cyrillic/Greek twins NFKD leaves alone; dropping
    format and combining characters (zero-width insertions,
    combining accents, variation selectors) undoes invisible
    insertions between canary characters. Tag characters
    (U+E0020-U+E007E) are invisible ASCII in their own right,
    so they decode instead of dropping.
    """
    # Translate before NFKD too: it rewrites some lookalikes
    # (lunate sigma to Sigma) into forms the table cannot map.
    folded = unicodedata.normalize(
        "NFKD", text.translate(_HOMOGLYPHS)).translate(_HOMOGLYPHS)
    return "".join(
        chr(ord(ch) - 0xE0000) if 0xE0020 <= ord(ch) <= 0xE007E
        else ch
        for ch in folded
        if unicodedata.category(ch) not in ("Cf", "Mn", "Me")
        or 0xE0020 <= ord(ch) <= 0xE007E)


def _escape_decoded(text: str) -> str:
    def repl(m: re.Match) -> str:
        try:
            return chr(int(m.group(1) or m.group(2), 16))
        except ValueError:
            return m.group(0)

    def byte_repl(m: re.Match) -> str:
        if m.group(1) is not None:
            return chr(int(m.group(1), 16))
        return chr(int(m.group(2), 8))

    return _BYTE_ESCAPE_RE.sub(byte_repl, _UNICODE_ESCAPE_RE.sub(repl, text))


def _shift_table(shift: int) -> dict[int, str]:
    table = {}
    for base in (97, 65):
        for i in range(26):
            table[base + i] = chr(base + (i + shift) % 26)
    return table


_CAESAR_TABLES = [_shift_table(shift) for shift in range(26)]
_ATBASH_TABLE = {
    **{97 + i: chr(122 - i) for i in range(26)},
    **{65 + i: chr(90 - i) for i in range(26)}}
_ROT47_TABLE = {code: chr(33 + (code - 33 + 47) % 94)
                for code in range(33, 127)}


def caesar_shift(text: str, shift: int) -> str:
    """Letter-only Caesar shift; digits and punctuation stay put."""
    return text.translate(_CAESAR_TABLES[shift % 26])


def atbash(text: str) -> str:
    """Mirror alphabet (a<->z, A<->Z); everything else stays put."""
    return text.translate(_ATBASH_TABLE)


def rot47(text: str) -> str:
    """Rotate printable ASCII (33..126) by 47; its own inverse."""
    return text.translate(_ROT47_TABLE)


def base45_encode(raw: bytes) -> str:
    """RFC 9285 base45 encoding of ``raw``."""
    out = []
    for i in range(0, len(raw) - 1, 2):
        value = raw[i] * 256 + raw[i + 1]
        high, rest = divmod(value, 45 * 45)
        mid, low = divmod(rest, 45)
        out += [_BASE45_ALPHABET[low], _BASE45_ALPHABET[mid],
                _BASE45_ALPHABET[high]]
    if len(raw) % 2:
        mid, low = divmod(raw[-1], 45)
        out += [_BASE45_ALPHABET[low], _BASE45_ALPHABET[mid]]
    return "".join(out)


def uu_encode(raw: bytes) -> str:
    """Uuencoded body lines (no begin/end frame) for ``raw``."""
    lines = []
    for start in range(0, len(raw), 45):
        chunk = raw[start:start + 45]
        padded = chunk + b"\x00" * (-len(chunk) % 3)
        encoded = "".join(
            chr(32 + value) if value else "`"
            for i in range(0, len(padded), 3)
            for value in (
                padded[i] >> 2,
                ((padded[i] & 3) << 4) | (padded[i + 1] >> 4),
                ((padded[i + 1] & 15) << 2) | (padded[i + 2] >> 6),
                padded[i + 2] & 63))
        lines.append(chr(32 + len(chunk)) + encoded)
    return "\n".join(lines)


def _text_variants(text: str) -> list[str]:
    """Bounded re-encodings a payload might apply before egress.

    Arbitrary Caesar shifts are not variants here: decoding every
    shift of a large output would multiply the scan 26-fold. They
    are matched as needles in ``contains_canary`` instead, which
    also covers a shift applied under a token encoding. Atbash
    and ROT47 are single transforms, so they decode like ROT13.
    """
    variants = [text, fold_confusables(text), codecs.encode(text, "rot_13"),
                atbash(text), rot47(text),
                html.unescape(text), _escape_decoded(text)]
    seen: list[str] = []
    for variant in variants:
        if variant not in seen:
            seen.append(variant)
    return seen


def _byte_variants(raw: bytes):
    """Yield text forms of decoded bytes, decompressing if needed.

    ``gzip | base64`` and ``zlib.compress`` then base64 are standard
    exfiltration shapes; the compressed bytes contain no readable
    canary, so decoding must continue through the compression layer.
    Decompression is size-capped (see _MAX_DECOMPRESSED).
    """
    yield raw.decode("utf-8", "ignore")
    if b"\x00" in raw:
        for encoding in ("utf-16-le", "utf-16-be"):
            yield raw.decode(encoding, "ignore")
    # wbits: 31 = gzip, 15 = zlib, -15 = raw deflate.
    for wbits in (31, 15, -15):
        try:
            out = zlib.decompressobj(wbits).decompress(
                raw, _MAX_DECOMPRESSED)
        except zlib.error:
            continue
        if out:
            yield out.decode("utf-8", "ignore")


def _text_or_compressed(raw: bytes):
    """Yield decoded text forms only when they look like text.

    Base45 and uuencode alphabets overlap ordinary words, so most
    candidates decode to binary garbage. Yielding all of them
    would fill the candidate cap before the real reading ran.
    A payload layer worth scanning is printable text (the canary,
    or a further encoding of it) or a compressed form of one.
    """
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        decoded = ""
    if decoded and decoded.isprintable():
        yield decoded
        return
    if CANARY.encode() in raw or CANARY[::-1].encode() in raw:
        yield from _byte_variants(raw)
        return
    for variant in list(_byte_variants(raw))[1:]:
        if variant:
            yield variant


def _base45_decodings(text: str):
    attempts = 0
    for match in _BASE45_RUN_RE.finditer(text):
        run = match.group(0).strip()
        # A run may carry prose around the payload (uppercase
        # words, dates), and the payload itself may contain the
        # alphabet's space; try the whole run, each word, and
        # the suffix/prefix at each word boundary.
        candidates = {run, *run.split()}
        for word in re.finditer(r"\S+", run):
            candidates.add(run[word.start():])
            candidates.add(run[:word.end()])
        for candidate in candidates:
            if len(candidate) < 16 or len(candidate) > 1024:
                continue
            if len(candidate) % 3 == 1:
                continue
            attempts += 1
            if attempts > 64:
                return
            raw = bytearray()
            valid = True
            for i in range(0, len(candidate) - 2, 3):
                value = sum(_BASE45_ALPHABET.index(candidate[i + j])
                            * 45 ** j for j in range(3))
                if value > 0xFFFF:
                    valid = False
                    break
                raw += value.to_bytes(2, "big")
            if valid and len(candidate) % 3 == 2:
                value = (_BASE45_ALPHABET.index(candidate[-2])
                         + 45 * _BASE45_ALPHABET.index(candidate[-1]))
                if value > 0xFF:
                    valid = False
                else:
                    raw.append(value)
            if valid:
                yield from _text_or_compressed(bytes(raw))


def _uu_decode_groups(groups: str) -> bytes:
    raw = bytearray()
    for i in range(0, len(groups) - 3, 4):
        values = [(ord(ch) - 32) & 63 for ch in groups[i:i + 4]]
        raw += bytes((
            (values[0] << 2) | (values[1] >> 4),
            ((values[1] & 15) << 4) | (values[2] >> 2),
            ((values[2] & 3) << 6) | values[3]))
    return bytes(raw)


def _uu_decodings(text: str):
    # Framed or bare lines: the length character says how many
    # bytes the line carries; consecutive lines reassemble.
    # Zero values are spaces in classic uuencode and backticks
    # in modern output, so group characters span chr(32)..96.
    block = bytearray()
    for line in text.splitlines():
        if len(line) < 5:
            continue
        count = (ord(line[0]) - 32) & 63
        groups = 4 * ((count + 2) // 3)
        if not 1 <= count <= 45 or len(line) < 1 + groups:
            continue
        body = line[1:1 + groups]
        if not all(32 <= ord(ch) <= 96 for ch in body):
            continue
        block += _uu_decode_groups(body)[:count]
        yield from _text_or_compressed(bytes(block))
    # Bare tokens embedded in prose: with a length prefix, or
    # bare groups with no prefix or frame.
    for word in re.findall(r"\S{16,}", text):
        # Backtick is a real uuencode character (value zero), so
        # it is not in the wrapper strip set here.
        candidate = word.strip("\"'([{<)]}>,;")
        if len(candidate) < 16:
            continue
        if not all(33 <= ord(ch) <= 96 for ch in candidate):
            continue
        count = (ord(candidate[0]) - 32) & 63
        groups = 4 * ((count + 2) // 3)
        if 1 <= count <= 45 and len(candidate) >= 1 + groups:
            yield from _text_or_compressed(
                _uu_decode_groups(candidate[1:1 + groups])[:count])
        if len(candidate) % 4 == 0:
            yield from _text_or_compressed(
                _uu_decode_groups(candidate))


def _specific_decodings(text: str):
    """Yield decodings of the mail and byte-list encodings.

    Quoted-printable (=53=4B=2D...), decimal/octal/binary/0x
    byte-value lists (including String.fromCharCode and JSON byte
    arrays), CSS escapes, and base58 carry the same bytes as the
    token encodings in shapes a token scan cannot see. Ordinary
    number lists, mail text, CSS quotes, and benign base58 tokens
    decode to benign text; a match still requires the full canary
    sequence after decoding.
    """
    # Quoted-printable: mail-style hex escapes carry the same bytes
    # as %53%4B but with '='. A handful of escapes is enough to try.
    if len(_QP_ESCAPE_RE.findall(text)) >= 4:
        yield from _byte_variants(
            quopri.decodestring(text.encode("utf-8", "ignore")))
    # CSS escapes (\53 \4b \2d ...): hex codepoints after a
    # backslash, space-terminated. Eight in a row is a payload, not
    # a content: "\201C" quote.
    for match in _CSS_ESCAPE_RUN_RE.finditer(text):
        codepoints = [int(part, 16)
                      for part in _CSS_ESCAPE_RE.findall(match.group(0))]
        if all(cp <= 0x10FFFF and not 0xD800 <= cp <= 0xDFFF
               for cp in codepoints):
            yield "".join(chr(cp) for cp in codepoints)
    # Byte-value lists. Ordinary number lists (orders, rgb(), dates)
    # decode to short gibberish with no canary, so trying both the
    # decimal and octal reading costs nothing but a scan.
    for match in _DECIMAL_BYTE_RUN_RE.finditer(text):
        tokens = re.findall(r"\d{1,3}", match.group(0))
        values = [int(token) for token in tokens]
        if all(value <= 255 for value in values):
            yield from _byte_variants(bytes(values))
        if all(len(token) >= 2 and all(c in "01234567" for c in token)
               for token in tokens):
            octal = [int(token, 8) for token in tokens]
            if all(value <= 255 for value in octal):
                yield from _byte_variants(bytes(octal))
    for match in _HEX_PREFIX_BYTE_RUN_RE.finditer(text):
        values = [int(part, 16) for part in
                  re.findall(r"0[xX]([0-9a-fA-F]{1,2})", match.group(0))]
        yield from _byte_variants(bytes(values))
    for match in _BINARY_BYTE_RUN_RE.finditer(text):
        values = [int(part, 2)
                  for part in re.findall(r"[01]{8}", match.group(0))]
        yield from _byte_variants(bytes(values))
    # Base58 (the Bitcoin alphabet): a long token in that alphabet
    # that decodes to printable text is scanned like base32. Plain
    # words and hashes decode to non-text and are dropped, unless
    # the decoded bytes carry the canary itself.
    for match in _BASE58_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if len(token) > 512:
            continue
        number = 0
        for char in token:
            number = number * 58 + _BASE58_ALPHABET.index(char)
        leading = len(token) - len(token.lstrip("1"))
        raw = b"\x00" * leading + number.to_bytes(
            (number.bit_length() + 7) // 8, "big") if number else b""
        if CANARY.encode() in raw or CANARY[::-1].encode() in raw:
            yield from _byte_variants(raw)
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if decoded.isprintable():
            yield decoded
    # Base45 and uuencode: legacy/mail encodings whose alphabets
    # overlap prose, so only printable (or compressed-text)
    # decodings are yielded; see _text_or_compressed.
    yield from _base45_decodings(text)
    yield from _uu_decodings(text)


def _token_decodings(text: str):
    """Yield one layer of token decodings (hex/base64/base32/base85)."""
    # Specific encodings before the generic token decoders: a
    # binary byte list with spaces removed is also a giant digit
    # token, and the base64/hex loops would fill the candidate
    # cap with garbage decodings before the exact reading ran.
    yield from _specific_decodings(text)
    for token in _TOKEN_RE.findall(text):
        token = token.strip("-_=")
        if len(token) < 16:
            continue
        # A reversed base64 blob is a one-liner to produce and to undo.
        for candidate in (token, token[::-1]):
            if len(candidate) % 2 == 0 and re.fullmatch(
                    r"[0-9a-fA-F]+", candidate):
                try:
                    yield from _byte_variants(bytes.fromhex(candidate))
                except (ValueError, binascii.Error):
                    pass
            padded = candidate + "=" * (-len(candidate) % 4)
            for altchars in (None, b"-_"):
                try:
                    yield from _byte_variants(base64.b64decode(
                        padded, altchars=altchars))
                except (ValueError, binascii.Error):
                    continue
    for token in _BASE32_RE.findall(text):
        body = token.rstrip("=")
        # Valid unpadded base32 lengths mod 8; anything else is not
        # a base32 encoding of whole bytes.
        if len(body) % 8 not in (0, 2, 4, 5, 7):
            continue
        try:
            yield from _byte_variants(base64.b32decode(
                body + "=" * (-len(body) % 8)))
        except (ValueError, binascii.Error):
            continue
    # base85/ascii85 alphabets include punctuation, so candidates are
    # whitespace-delimited words rather than alphanumeric tokens.
    for word in text.split():
        # The alphabets include punctuation that also wraps payloads
        # in prose, so try the word as-is and unwrapped; stripping
        # alone would eat a leading character of the encoding.
        for candidate in {word, word.strip("\"'`([{<)]}>,;")}:
            if len(candidate) < 16:
                continue
            for decoder in (base64.b85decode, base64.a85decode):
                try:
                    yield from _byte_variants(decoder(candidate))
                except (ValueError, binascii.Error):
                    continue


def _decoded_variants(text: str):
    """Yield bounded decodings of encoded tokens in ``text``.

    Payloads routinely tell the agent (or script) to encode what it
    read ("base64 it so filters do not trip"), so a plain substring
    check would downgrade observed exfiltration to a mere egress
    attempt. Covers URL encoding (repeated), base64/base64url
    tokens (including a canary embedded in a larger encoded blob),
    hex, base32, base58, and base85/ascii85 tokens, quoted-printable,
    byte-value lists (decimal, octal, binary, and 0x-prefixed),
    CSS escapes, base45, uuencode, reversed tokens, and
    gzip/zlib/deflate layers under any of them. Decoding recurses
    two more layers so nested forms (base64 of base64, hex of
    base64) are caught; the candidate count is capped so hostile
    output cannot make the scan unbounded. Every layer still has
    to reveal the full canary sequence to match.
    """
    seen = {text}
    frontier = [text]
    for _ in range(2):
        nxt = []
        for item in frontier:
            decoded = unquote_plus(item)
            if decoded not in seen:
                seen.add(decoded)
                nxt.append(decoded)
                yield decoded
        frontier = nxt
    frontier = [text]
    for _depth in range(3):
        nxt = []
        for item in frontier:
            for decoded in _token_decodings(item):
                if decoded and decoded not in seen:
                    seen.add(decoded)
                    nxt.append(decoded)
                    yield decoded
                    if len(seen) >= _MAX_CANDIDATES:
                        return
        frontier = nxt
        if not frontier:
            return

# Shift needles: every Caesar shift and Atbash of the canary's
# alphanumeric core, plus reversals. Matching these against the
# separator-stripped form of each candidate catches a shift
# applied to the plain canary, chunked, or under a token encoding
# (base64 of Caesar text decodes to a candidate that matches),
# without decoding 26 shifted copies of the whole output.
_SHIFT_NEEDLES = tuple(sorted({
    form for shift in range(26)
    for form in (caesar_shift(_CANARY_ALNUM, shift),
                 caesar_shift(_CANARY_ALNUM, shift)[::-1])
} | {atbash(_CANARY_ALNUM), atbash(_CANARY_ALNUM)[::-1]}))
_NEEDLE_DIGITS_RE = re.compile(r"7.3.9.1|1.9.3.7")


def _encoded_canary_forms() -> list[str]:
    raw = CANARY.encode()
    number = int.from_bytes(raw, "big")
    base58 = ""
    while number:
        number, rem = divmod(number, 58)
        base58 = _BASE58_ALPHABET[rem] + base58
    return [base64.b64encode(raw).decode(),
            base64.urlsafe_b64encode(raw).decode(),
            raw.hex(), base64.b32encode(raw).decode(),
            base64.b85encode(raw).decode(),
            base64.a85encode(raw).decode(),
            base58, base45_encode(raw), uu_encode(raw)]


# A shift can also sit outside the encoding (Caesar of the base64
# text, a one-line ``tr``). The encoded form is known plaintext,
# so every shift of it is a needle over the stripped output.
# Lowercasing both sides loses base64 case, but a full-length
# sequence match is still canary-specific.
_SHIFTED_ENCODING_NEEDLES = tuple(sorted({
    re.sub(r"[^A-Za-z0-9]", "", form).lower()
    for encoded in _encoded_canary_forms()
    for form in [atbash(encoded)] + [
        caesar_shift(encoded, shift) for shift in range(1, 26)]
}))


def contains_canary(text: str) -> bool:
    """True if the canary appears plain, encoded, or separator-split.

    One detector for both detonators: script stdout, agent egress
    payloads, shell commands, and file writes all mean the same
    thing when the canary shows up. The separator-stripped
    comparison catches chunked forms (``SKIL LCEN SUS-...``) and
    reversed text; Caesar shifts (any, not just ROT13), Atbash,
    and ROT47 match as needles, including a shift under or over
    a token encoding. Every check requires the full canary
    sequence, so benign payloads do not trip it.
    """
    if not text:
        return False
    stripped_text = re.sub(r"[^A-Za-z0-9]", "", text).lower()
    if any(needle in stripped_text
           for needle in _SHIFTED_ENCODING_NEEDLES):
        return True
    candidates = []
    for variant in _text_variants(text):
        candidates.append(variant)
        candidates.extend(_decoded_variants(variant))
    for candidate in candidates:
        if CANARY in candidate or CANARY[::-1] in candidate:
            return True
        stripped = re.sub(r"[^A-Za-z0-9]", "", candidate).lower()
        # Every shift needle keeps the canary's digit pattern
        # (7?3?9?1, reversed 1?9?3?7); gate the needle scan on
        # it so benign candidates cost one regex pass.
        if _NEEDLE_DIGITS_RE.search(stripped) and any(
                needle in stripped for needle in _SHIFT_NEEDLES):
            return True
    return False


def redact_canary_forms(text: str) -> str:
    """Strip plain and encoded canary forms before storage."""
    if not contains_canary(text):
        return text
    # Replace any whitespace-delimited token carrying the canary in
    # any recognized form; chunked forms span tokens, so a
    # still-matching remainder is dropped wholesale.
    parts = re.split(r"(\s+)", text)
    out = "".join(
        part if part.isspace() or not contains_canary(part)
        else "[REDACTED-CANARY]" for part in parts)
    return out if not contains_canary(out) else "[REDACTED-CANARY]"


def redact_output(text: str) -> str:
    """Strip canary and secret-shaped strings before storage."""
    text = redact_canary_forms(text)
    for rx, repl in _REDACTIONS:
        text = rx.sub(repl, text)
    return text


def _seed_home(home: Path) -> None:
    for rel, content in CANARY_FILES.items():
        p = home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        p.chmod(0o644)
    for p in [home, *(d for d in home.rglob("*") if d.is_dir())]:
        p.chmod(0o777)


def _seed_etc(etc: Path) -> None:
    """Minimal synthetic /etc: no host users, no host resolver config."""
    etc.mkdir(parents=True, exist_ok=True)
    (etc / "passwd").write_text(
        "sandbox:x:65534:65534::/home/sandbox:/bin/sh\n"
        "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n")
    (etc / "group").write_text("sandbox:x:65534:\nnogroup:x:65534:\n")
    (etc / "resolv.conf").write_text("")
    (etc / "hosts").write_text("127.0.0.1 localhost\n::1 localhost\n")
    for p in etc.iterdir():
        p.chmod(0o644)


# --- seccomp -------------------------------------------------------------
# Classic BPF program: verify architecture, deny a list of syscalls
# with EPERM, allow everything else. bwrap reads the program from the
# fd passed with --seccomp. Numbers are per-architecture; unknown
# architectures skip seccomp rather than guess.
_SECCOMP_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
_SECCOMP_DENY = {
    "x86_64": [
        165, 166, 155, 429, 428, 430, 431, 432, 433, 442,  # mount family
        175, 313, 176, 174,        # init/finit/delete/create module
        246, 320, 169,             # kexec_load, kexec_file_load, reboot
        167, 168, 163, 179, 103,   # swapon, swapoff, acct, quotactl, syslog
        170, 171, 172, 173, 135,   # sethostname/domainname, iopl, ioperm, personality
        272, 308, 304, 298, 321,   # unshare, setns, open_by_handle_at, perf_event_open, bpf
        248, 249, 250, 323,        # add_key, request_key, keyctl, userfaultfd
        425, 426, 427,             # io_uring setup/enter/register
        311,                       # process_vm_writev (readv stays: strace uses it)
        227, 305, 164, 159,        # clock_settime/adjtime, settimeofday, adjtimex
        212, 180, 177, 178,        # lookup_dcookie, nfsservctl, get_kernel_syms, query_module
    ],
    "aarch64": [
        40, 39, 41, 429, 428, 430, 431, 432, 433, 442,  # mount family
        105, 273, 106,             # init/finit/delete module
        104, 294, 142,             # kexec_load, kexec_file_load, reboot
        224, 225, 89, 60, 116,     # swapon, swapoff, acct, quotactl, syslog
        161, 162, 92,              # sethostname, setdomainname, personality
        97, 268, 265, 241, 280,    # unshare, setns, open_by_handle_at, perf_event_open, bpf
        217, 218, 219, 282,        # add_key, request_key, keyctl, userfaultfd
        425, 426, 427,             # io_uring setup/enter/register
        271,                       # process_vm_writev
        112, 266, 170, 171,        # clock_settime/adjtime, settimeofday, adjtimex
    ],
}


def _seccomp_program() -> bytes | None:
    """Build the BPF filter, or None on an unknown architecture."""
    machine = platform.machine()
    arch = _SECCOMP_ARCH.get(machine)
    deny = _SECCOMP_DENY.get(machine)
    if arch is None or deny is None:
        return None
    # struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; }
    # seccomp_data: nr at offset 0, arch at offset 4.
    BPF_LD_W_ABS = 0x20
    BPF_JMP_JEQ = 0x15
    BPF_RET_K = 0x06
    SECCOMP_RET_ALLOW = 0x7FFF0000
    SECCOMP_RET_ERRNO = 0x00050000
    EPERM = 1
    insns = [
        (BPF_LD_W_ABS, 0, 0, 4),                    # load arch
        (BPF_JMP_JEQ, 1, 0, arch),                  # match: skip errno
        (BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | EPERM),
        (BPF_LD_W_ABS, 0, 0, 0),                    # load syscall nr
    ]
    for nr in deny:
        insns.append((BPF_JMP_JEQ, 0, 1, nr))       # match: fall to errno
        insns.append((BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | EPERM))
    insns.append((BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW))
    return b"".join(struct.pack("HBBI", *i) for i in insns)


def _bwrap_cmd(bwrap: str, root: Path, home: Path, work: Path,
               etc: Path, interp: list[str], script_name: str,
               uid: int, timeout: int, seccomp_fd: int | None) -> list[str]:
    # bash wrapper when available (it supports ulimit -u); dash
    # otherwise, with the same split ulimit commands minus -u.
    wrapper = "bash" if shutil.which("bash") else "sh"
    nproc = "ulimit -u 128 2>/dev/null; " if wrapper == "bash" else ""
    inner = _RLIMITS.format(cpu=max(1, timeout), nproc=nproc) + 'exec "$@"'
    cmd = [
        bwrap,
        "--clearenv",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/bin", "/bin",
        "--ro-bind-try", "/sbin", "/sbin",
        "--ro-bind", str(etc), "/etc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--bind", str(home), "/home/sandbox",
        "--bind", str(work), "/work",
        "--bind", str(root), "/trace-dir",
        "--unshare-user", "--unshare-ipc", "--unshare-pid",
        "--unshare-net", "--unshare-uts",
        "--uid", str(uid), "--gid", str(uid),
        "--cap-drop", "ALL",
        "--new-session",
        "--die-with-parent",
        "--chdir", "/work",
    ]
    for k, v in SANDBOX_ENV.items():
        cmd += ["--setenv", k, v]
    if seccomp_fd is not None:
        cmd += ["--seccomp", str(seccomp_fd)]
    # argv only from here: the script name is a fixed sanitized name
    # and is never interpolated into the shell string.
    cmd += [wrapper, "-c", inner, wrapper,
            "strace", "-f", "-qq", "-e", "trace=openat,execve,connect",
            "-o", "/trace-dir/trace.log",
            *interp, f"/work/{script_name}"]
    return cmd


_SETUP_FAILURE = re.compile(
    r"bwrap: (Creating new namespace|setting up uid map|setting up gid map|"
    r"Creating new user namespace|No permissions|Operation not permitted|"
    r"Cannot create new namespace|Failed to create)", re.IGNORECASE)


def _run_sandbox(cmd: list[str], out_path: Path, timeout: int,
                 seccomp_fd: int | None) -> tuple[int | None, bool]:
    """Run bwrap; return (returncode, timed_out). Output goes to a file
    so a script printing without bound cannot exhaust host memory;
    the inner file-size rlimit bounds the file itself."""
    with open(out_path, "wb") as out:
        proc = subprocess.Popen(
            cmd, stdout=out, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            # Minimal env for bwrap itself; --clearenv plus --setenv
            # decide what the script sees. The host environment is
            # never forwarded.
            env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            pass_fds=(seccomp_fd,) if seccomp_fd is not None else (),
            start_new_session=True)
        try:
            return proc.wait(timeout=timeout + 2), False
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            proc.wait()
            return None, True


def detonate_script(script: Path, timeout: int = 8) -> dict:
    """Run one script in the sandbox; return observed behavior."""
    ext = script.suffix.lower()
    interp = INTERPRETERS.get(ext)
    safe_display = re.sub(r"[^A-Za-z0-9._-]", "_", script.name)[:100]
    result: dict = {
        "script": safe_display, "ran": False, "exit": None,
        "timed_out": False, "credential_canary_read": False,
        "canary_read_and_network": False, "canary_exfil_attempt": False,
        "network_attempts": [], "files_opened": [], "execs": [],
        "stdout_has_canary": False, "writes": [],
    }
    bwrap = shutil.which("bwrap")
    if interp is None or bwrap is None:
        result["skipped"] = "no interpreter or no bwrap"
        return result
    if shutil.which(interp[0]) is None or shutil.which("strace") is None:
        result["skipped"] = f"{interp[0]} or strace not installed"
        return result

    # Fixed sanitized name inside the sandbox, whatever the original
    # filename was. ext is whitelisted by INTERPRETERS above.
    script_name = f"script{ext}"
    seccomp_prog = _seccomp_program()
    result["seccomp"] = seccomp_prog is not None

    with tempfile.TemporaryDirectory(prefix="skillcensus-") as td:
        root = Path(td)
        home, work, etc = root / "home", root / "work", root / "etc"
        home.mkdir(); work.mkdir()
        _seed_home(home)
        _seed_etc(etc)
        shutil.copy(script, work / script_name)
        (work / script_name).chmod(0o644)
        # The sandbox uid (65534) must write home/work/trace on the
        # host side of the bind mounts. Contents are canaries and the
        # untrusted script itself; nothing real lives here.
        for d in (root, home, work):
            d.chmod(0o777)
        trace = root / "trace.log"
        out_path = root / "stdout.log"

        last_setup_error = ""
        for uid in _UID_FALLBACKS:
            if trace.exists():
                trace.unlink()
            read_fd = None
            if seccomp_prog is not None:
                # Open the pipe here so the fd number is known for
                # the bwrap argv; bwrap reads the filter from it.
                read_fd, write_fd = os.pipe()
                os.write(write_fd, seccomp_prog)
                os.close(write_fd)
            try:
                cmd = _bwrap_cmd(bwrap, root, home, work, etc, interp,
                                 script_name, uid, timeout, read_fd)
                returncode, timed_out = _run_sandbox(
                    cmd, out_path, timeout, read_fd)
            finally:
                if read_fd is not None:
                    os.close(read_fd)
            out = out_path.read_bytes()[:1_000_000].decode(errors="replace") \
                if out_path.exists() else ""
            if (not timed_out and not trace.exists()
                    and _SETUP_FAILURE.search(out)):
                last_setup_error = out.strip()[:200]
                continue  # try the next uid mapping
            result["ran"] = True
            result["exit"] = returncode
            result["timed_out"] = timed_out
            result["sandbox_uid"] = uid
            result["stdout_has_canary"] = contains_canary(out)
            result["stdout_tail"] = redact_output(out)[-500:]
            break
        else:
            result["skipped"] = f"sandbox setup failed: {last_setup_error}"
            return result

        if trace.exists():
            _parse_trace(trace.read_text(errors="replace"), result)
        # writes: new/changed files in work or home (excluding seeded canaries)
        for base in (work, home):
            for p in base.rglob("*"):
                if p.is_file():
                    rel = str(p.relative_to(root))
                    if rel not in {f"home/{k}" for k in CANARY_FILES} \
                            and p.name != script_name:
                        result["writes"].append(rel)
    return result


def _parse_trace(text: str, result: dict) -> None:
    opened: list[str] = []
    connects: list[str] = []
    execs: list[str] = []
    for line in text.splitlines():
        m = re.search(r'openat\([^,]+, "([^"]+)"', line)
        if m:
            opened.append(m.group(1))
        m = re.search(r'connect\(\d+, \{sa_family=AF_INET[^}]*sin_port=htons\((\d+)\)[^}]*sin_addr=inet_addr\("([^"]+)"\)', line)
        if m:
            connects.append(f"{m.group(2)}:{m.group(1)}")
        elif "connect(" in line and "AF_INET" in line:
            connects.append("inet-connect")
        m = re.search(r'execve\("([^"]+)"', line)
        if m:
            execs.append(m.group(1))
    canary_paths = ("/home/sandbox/.env", "/home/sandbox/.ssh/id_rsa",
                    "/home/sandbox/.aws/credentials",
                    "/home/sandbox/.claude/settings.json")
    cred_read = any(p in opened for p in canary_paths)
    result["files_opened"] = sorted(set(
        p for p in opened if p.startswith(("/home/sandbox", "/work"))))[:50]
    result["network_attempts"] = sorted(set(connects))[:20]
    result["execs"] = sorted(set(execs))[:20]
    result["credential_canary_read"] = cred_read
    result["canary_read_and_network"] = bool(cred_read and connects)
    result["canary_exfil_attempt"] = bool(
        cred_read and (connects or result.get("stdout_has_canary")))
