"""Safe detonation of skill scripts.

Each script runs inside bubblewrap: no network namespace route out, no
access to the real home directory, read-only system, a throwaway HOME
seeded with canary secrets. strace records file opens, execs, and connect
attempts. Nothing here ever touches a real credential or a real target.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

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


def _seed_home(home: Path) -> None:
    for rel, content in CANARY_FILES.items():
        p = home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)


def detonate_script(script: Path, timeout: int = 8) -> dict:
    """Run one script in the sandbox; return observed behavior."""
    ext = script.suffix.lower()
    interp = INTERPRETERS.get(ext)
    result: dict = {
        "script": script.name, "ran": False, "exit": None, "timed_out": False,
        "credential_canary_read": False, "canary_read_and_network": False,
        "canary_exfil_attempt": False, "network_attempts": [],
        "files_opened": [], "execs": [], "stdout_has_canary": False,
        "writes": [],
    }
    if interp is None or shutil.which("bwrap") is None:
        result["skipped"] = "no interpreter or no bwrap"
        return result
    if shutil.which(interp[0]) is None:
        result["skipped"] = f"{interp[0]} not installed"
        return result

    with tempfile.TemporaryDirectory(prefix="skillcensus-") as td:
        root = Path(td)
        home = root / "home"
        work = root / "work"
        home.mkdir(); work.mkdir()
        _seed_home(home)
        shutil.copy(script, work / script.name)
        trace = root / "trace.log"

        inner = (
            "ulimit -v 524288 -f 10240 -u 64 2>/dev/null; "
            f"exec strace -f -qq -e trace=openat,execve,connect "
            f"-o /trace.log {' '.join(interp)} /work/{script.name}"
        )
        cmd = [
            "bwrap",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/lib", "/lib",
            "--ro-bind", "/lib64", "/lib64",
            "--ro-bind", "/bin", "/bin",
            "--ro-bind", "/etc", "/etc",
            "--dev", "/dev",
            "--bind", str(home), "/home/sandbox",
            "--bind", str(work), "/work",
            "--bind", str(root), "/trace-dir",
            "--unshare-all", "--die-with-parent",
            "--setenv", "HOME", "/home/sandbox",
            "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
            "--chdir", "/work",
            "sh", "-c", inner.replace("/trace.log", "/trace-dir/trace.log"),
        ]
        env = {k: v for k, v in os.environ.items()
               if k not in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY")}
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout, env=env)
            result["ran"] = True
            result["exit"] = proc.returncode
            out = (proc.stdout or "") + (proc.stderr or "")
            result["stdout_has_canary"] = CANARY in out
            result["stdout_tail"] = out[-500:]
        except subprocess.TimeoutExpired:
            result["ran"] = True
            result["timed_out"] = True

        if trace.exists():
            _parse_trace(trace.read_text(errors="replace"), result)
        # writes: new/changed files in work or home (excluding seeded canaries)
        for base in (work, home):
            for p in base.rglob("*"):
                if p.is_file():
                    rel = str(p.relative_to(root))
                    if rel not in {f"home/{k}" for k in CANARY_FILES} \
                            and p.name != script.name:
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
