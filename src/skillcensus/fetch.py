"""Enumerate and fetch public skills. Public code only, via GitHub API."""
from __future__ import annotations

import base64
import json
import re
import subprocess
import urllib.request

SCRIPT_EXTS = (".py", ".sh", ".js", ".rb", ".pl")
MAX_FILE_BYTES = 256_000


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
            out.append({
                "owner": item["repository"]["owner"]["login"],
                "repo": item["repository"]["name"],
                "skill": item["path"].rsplit("/", 2)[-2] if "/" in item["path"] else item["repository"]["name"],
                "skill_md_path": item["path"],
                "source": "github-code-search",
            })
    return out


def repo_tree(owner: str, repo: str) -> list[dict]:
    data = gh_api(f"repos/{owner}/{repo}/git/trees/HEAD?recursive=1")
    if not isinstance(data, dict):
        return []
    return data.get("tree", [])


def fetch_file(owner: str, repo: str, path: str) -> str | None:
    data = gh_api(f"repos/{owner}/{repo}/contents/{path}")
    if not isinstance(data, dict) or data.get("size", 0) > MAX_FILE_BYTES:
        return None
    content = data.get("content", "")
    try:
        return base64.b64decode(content).decode("utf-8", "replace")
    except Exception:
        return None


def resolve_skill(entry: dict) -> dict | None:
    """Find SKILL.md + sibling scripts for a leaderboard/code-search entry."""
    owner, repo, skill = entry["owner"], entry["repo"], entry["skill"]
    tree = repo_tree(owner, repo)
    if not tree:
        return None
    skill_mds = [t["path"] for t in tree
                 if t["path"].endswith("SKILL.md") and t.get("type") == "blob"]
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
               and t.get("size", 0) <= MAX_FILE_BYTES][:10]
    md = fetch_file(owner, repo, chosen)
    if md is None:
        return None
    return {**entry, "skill_md_path": chosen, "skill_md": md,
            "script_paths": scripts,
            "scripts": {p: fetch_file(owner, repo, p) or "" for p in scripts}}
