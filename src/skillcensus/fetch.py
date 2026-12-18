"""Enumerate and fetch public skills. Public code only.

Sampling uses the skills.sh homepage (leaderboard stratum) and GitHub
code search via ``gh api`` (long-tail stratum, 5 calls). Resolving a
skill to its SKILL.md + sibling scripts does NOT use the GitHub API:
a 500-skill pilot needs thousands of tree/contents calls, which blows
the 1,000/hr GITHUB_TOKEN limit on a disposable CI runner. Instead
each unique repo is shallow-cloned once with ``--filter=blob:none``
(tree only, no blobs, no checkout), listed with ``git ls-tree``, and
only the chosen skill files are materialized with ``git cat-file``.
Clones are unauthenticated HTTPS of public repos, cached per repo for
the life of the process, and deleted on exit. Nothing cloned is ever
executed outside the detonation sandbox; clone hooks/filters are
never run because there is no checkout.
"""
from __future__ import annotations

import atexit
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import urllib.request
from pathlib import Path

SCRIPT_EXTS = (".py", ".sh", ".js", ".rb", ".pl")
MAX_FILE_BYTES = 256_000
CLONE_TIMEOUT = 120

# owner/repo come from scraped HTML and code-search JSON. They end up
# in a clone URL and a filesystem path, so reject anything that is
# not a plain GitHub name before it gets near either.
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def valid_name(name: str) -> bool:
    return bool(_NAME_RE.match(name)) and ".." not in name


def gh_api(path: str) -> dict | list | None:
    proc = subprocess.run(["gh", "api", path], capture_output=True, text=True,
                          timeout=60)
    if proc.returncode != 0:
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def skills_sh_leaderboard(limit: int = 200) -> list[dict]:
    """Parse skill links (owner/repo/skill) from the skills.sh homepage."""
    req = urllib.request.Request("https://skills.sh",
                                 headers={"User-Agent": "skill-census/0.1"})
    html = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
    seen: list[dict] = []
    keys = set()
    for owner, repo, skill in re.findall(
            r'href="/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)"', html):
        if owner in ("agent", "_next") or (owner, repo, skill) in keys:
            continue
        if not (valid_name(owner) and valid_name(repo)):
            continue
        keys.add((owner, repo, skill))
        seen.append({"owner": owner, "repo": repo, "skill": skill,
                     "source": "skills.sh-leaderboard"})
    return seen[:limit]


def code_search_sample(pages: int = 5, per_page: int = 100) -> list[dict]:
    """Long-tail sample: SKILL.md files from GitHub code search."""
    out: list[dict] = []
    for page in range(1, pages + 1):
        data = gh_api(f"search/code?q=filename:SKILL.md&per_page={per_page}&page={page}")
        if not isinstance(data, dict):
            break
        for item in data.get("items", []):
            owner = item["repository"]["owner"]["login"]
            repo = item["repository"]["name"]
            if not (valid_name(owner) and valid_name(repo)):
                continue
            out.append({
                "owner": owner,
                "repo": repo,
                "skill": item["path"].rsplit("/", 2)[-2] if "/" in item["path"] else repo,
                "skill_md_path": item["path"],
                "source": "github-code-search",
            })
    return out


# --- repo resolution via blobless clone -----------------------------------
_clone_lock = threading.Lock()
_clone_cache: dict[tuple[str, str], Path | None] = {}
_clone_root: Path | None = None


def _clone_url(owner: str, repo: str) -> str:
    # Template override exists for tests (local fixture repos) and
    # mirrors; production default is unauthenticated public HTTPS.
    template = os.environ.get(
        "SKILLCENSUS_CLONE_URL_TEMPLATE",
        "https://github.com/{owner}/{repo}.git")
    return template.format(owner=owner, repo=repo)


def _clone_repo(owner: str, repo: str) -> Path | None:
    """Blobless shallow clone, cached per repo. None if it fails."""
    global _clone_root
    if not (valid_name(owner) and valid_name(repo)):
        return None
    key = (owner, repo)
    with _clone_lock:
        if key in _clone_cache:
            return _clone_cache[key]
        if _clone_root is None:
            _clone_root = Path(tempfile.mkdtemp(prefix="skillcensus-clones-"))
            atexit.register(shutil.rmtree, _clone_root, ignore_errors=True)
        dest = _clone_root / f"{owner}--{repo}"
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0",
               "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(_clone_root)}
        try:
            proc = subprocess.run(
                ["git", "clone", "--quiet", "--depth", "1",
                 "--filter=blob:none", "--no-checkout", "--",
                 _clone_url(owner, repo), str(dest)],
                capture_output=True, text=True, timeout=CLONE_TIMEOUT,
                env=env)
            ok = proc.returncode == 0 and (dest / ".git").exists()
        except (subprocess.TimeoutExpired, OSError):
            ok = False
        _clone_cache[key] = dest if ok else None
        return _clone_cache[key]


def parse_ls_tree(output: str) -> list[dict]:
    """Parse ``git ls-tree -rl -z HEAD`` into tree entries."""
    entries = []
    for record in output.split("\0"):
        if not record.strip():
            continue
        meta, _, path = record.partition("\t")
        parts = meta.split()
        if len(parts) != 4:
            continue
        _mode, kind, _oid, size = parts
        entries.append({
            "path": path, "type": kind,
            "size": int(size) if size.isdigit() else 0,
        })
    return entries


def repo_tree(owner: str, repo: str) -> list[dict]:
    clone = _clone_repo(owner, repo)
    if clone is None:
        return []
    proc = subprocess.run(
        ["git", "-C", str(clone), "ls-tree", "-rl", "-z", "HEAD"],
        capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        return []
    return parse_ls_tree(proc.stdout)


def fetch_file(owner: str, repo: str, path: str, size: int = 0) -> str | None:
    if size > MAX_FILE_BYTES:
        return None
    clone = _clone_repo(owner, repo)
    if clone is None:
        return None
    # path comes from ls-tree output; "HEAD:<path>" is one argv entry,
    # never shell-interpolated. cat-file lazy-fetches the single blob
    # from the promisor remote in a blobless clone.
    proc = subprocess.run(
        ["git", "-C", str(clone), "cat-file", "blob", f"HEAD:{path}"],
        capture_output=True, timeout=60)
    if proc.returncode != 0 or len(proc.stdout) > MAX_FILE_BYTES:
        return None
    return proc.stdout.decode("utf-8", "replace")


def resolve_skill(entry: dict) -> dict | None:
    """Find SKILL.md + sibling scripts for a leaderboard/code-search entry."""
    owner, repo, skill = entry["owner"], entry["repo"], entry["skill"]
    tree = repo_tree(owner, repo)
    if not tree:
        return None
    sizes = {t["path"]: t["size"] for t in tree}
    skill_mds = [t["path"] for t in tree
                 if t["path"].endswith("SKILL.md") and t["type"] == "blob"]
    if not skill_mds:
        return None
    chosen = entry.get("skill_md_path")
    if chosen not in skill_mds:
        match = [p for p in skill_mds if f"/{skill}/" in f"/{p}" or p.startswith(f"{skill}/")]
        chosen = match[0] if match else (skill_mds[0] if len(skill_mds) == 1 else None)
    if chosen is None:
        return None
    prefix = chosen.rsplit("/", 1)[0] + "/" if "/" in chosen else ""
    scripts = [t["path"] for t in tree
               if t["path"].startswith(prefix)
               and t["path"].lower().endswith(SCRIPT_EXTS)
               and t["size"] <= MAX_FILE_BYTES][:10]
    md = fetch_file(owner, repo, chosen, sizes.get(chosen, 0))
    if md is None:
        return None
    return {**entry, "skill_md_path": chosen, "skill_md": md,
            "script_paths": scripts,
            "scripts": {p: fetch_file(owner, repo, p, sizes.get(p, 0)) or ""
                        for p in scripts}}
