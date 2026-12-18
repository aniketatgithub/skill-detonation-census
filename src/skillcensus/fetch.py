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
import sys
import tempfile
import time
import threading
import urllib.error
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


_last_gh_error = ""


def gh_api(path: str) -> dict | list | None:
    global _last_gh_error
    try:
        proc = subprocess.run(["gh", "api", path], capture_output=True,
                              text=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError) as exc:
        _last_gh_error = str(exc)
        print(f"gh api {path.split('?')[0]} failed: {exc}", file=sys.stderr)
        return None
    if proc.returncode != 0:
        # Never fail silently: a sampling stratum that quietly returns
        # zero entries produces a biased dataset that looks complete.
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        _last_gh_error = detail[0] if detail else ""
        print(f"gh api {path.split('?')[0]} failed rc={proc.returncode}: "
              f"{_last_gh_error[:200]}", file=sys.stderr)
        return None
    _last_gh_error = ""
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def parse_leaderboard_html(html: str, limit: int = 200) -> list[dict]:
    """Parse leaderboard entries with rank and weekly installs.

    Each rendered row links owner/repo/skill, shows its rank, and
    carries an aria-label with the weekly install series
    ("Weekly installs: 121,665, 115,285, ..."). The displayed
    lifetime total is rounded ("4.9M"), so the weight we record
    is installs_8w, the exact sum of that weekly series. Rows
    without the series still parse, just without a weight: a
    missing weight must shrink install-weighted coverage, never
    silently count as zero installs.
    """
    matches = list(re.finditer(
        r'href="/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)"',
        html))
    seen: list[dict] = []
    keys = set()
    for i, m in enumerate(matches):
        owner, repo, skill = m.groups()
        if owner in ("agent", "_next") or (owner, repo, skill) in keys:
            continue
        if not (valid_name(owner) and valid_name(repo)):
            continue
        keys.add((owner, repo, skill))
        end = matches[i + 1].start() if i + 1 < len(matches) \
            else len(html)
        segment = html[m.end():end]
        entry = {"owner": owner, "repo": repo, "skill": skill,
                 "source": "skills.sh-leaderboard"}
        text = re.sub(r"\s+", " ",
                      re.sub(r"<[^>]+>", " ", segment[:800])).strip()
        rank = re.match(r">?\s*(\d+)\b", text)
        if rank:
            entry["leaderboard_rank"] = int(rank.group(1))
        weekly = re.search(r'Weekly installs: ([0-9, ]+)"', segment)
        if weekly:
            # Series entries are separated by ", " while each
            # entry carries its own thousands commas
            # ("121,665, 115,285, ..."), so split on ", " only.
            series = [int(n.replace(",", ""))
                      for n in weekly.group(1).split(", ")
                      if n.strip()]
            if series:
                entry["weekly_installs"] = series
                entry["installs_8w"] = sum(series)
        seen.append(entry)
    return seen[:limit]


def skills_sh_leaderboard(limit: int = 200) -> list[dict]:
    """Parse skill links (owner/repo/skill) from the skills.sh homepage."""
    req = urllib.request.Request("https://skills.sh",
                                 headers={"User-Agent": "skill-census/0.1"})
    html = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
    return parse_leaderboard_html(html, limit)


def parse_api_leaderboard(payload: dict, start_rank: int = 1) -> list[dict]:
    """Parse one /api/v1/skills page (docs at skills.sh/docs/api).

    Rank is the position in the full leaderboard, so non-GitHub
    rows (well-known sources we cannot resolve to a repo) still
    consume their rank; skipping them must not renumber the rest.
    ``installs`` is the exact lifetime count the API returns.
    """
    rows = []
    for i, item in enumerate(payload.get("data") or []):
        if item.get("sourceType") != "github":
            continue
        source = item.get("source") or ""
        owner, _, repo = source.partition("/")
        skill = item.get("slug") or ""
        if not (valid_name(owner) and valid_name(repo)
                and valid_name(skill)):
            continue
        entry = {"owner": owner, "repo": repo, "skill": skill,
                 "source": "skills.sh-api",
                 "leaderboard_rank": start_rank + i}
        if isinstance(item.get("installs"), int):
            entry["installs"] = item["installs"]
        rows.append(entry)
    return rows


def skills_sh_api_leaderboard(limit: int = 500,
                              token: str | None = None) -> list[dict]:
    """Top-``limit`` leaderboard via the skills.sh API.

    The homepage renders only ~178 rows; the API paginates the
    full leaderboard (per_page up to 500) with exact install
    counts. It requires a Vercel OIDC token (VERCEL_OIDC_TOKEN);
    without one this raises instead of silently falling back to
    the homepage, which would shrink the stratum while keeping
    its name.
    """
    token = token or os.environ.get("VERCEL_OIDC_TOKEN")
    if not token:
        raise RuntimeError(
            "skills.sh API needs VERCEL_OIDC_TOKEN (Vercel OIDC, "
            "see skills.sh/docs/api); refusing to fall back to "
            "the homepage stratum under the API name")
    rows: list[dict] = []
    page = 0
    fetched = 0  # leaderboard rows seen, incl. non-GitHub
    while len(rows) < limit:
        per_page = min(500, limit - len(rows) + 50)
        url = ("https://skills.sh/api/v1/skills?view=all-time"
               f"&page={page}&per_page={per_page}")
        req = urllib.request.Request(url, headers={
            "User-Agent": "skill-census/0.1",
            "Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(
                f"skills.sh API page {page} returned "
                f"{exc.code}; check the OIDC token is fresh "
                "(they rotate roughly every 12 hours)") from exc
        batch = parse_api_leaderboard(payload,
                                      start_rank=fetched + 1)
        fetched += len(payload.get("data") or [])
        rows.extend(batch)
        if not (payload.get("pagination") or {}).get("hasMore") \
                or not payload.get("data"):
            break
        page += 1
    return rows[:limit]


# Returned instead of a page when the server asks for a long
# secondary-rate-limit wait: the caller defers that page to a later
# pass instead of sleeping inline while other partitions could run.
DEFERRED = object()

# Seconds between code-search requests. Code search allows ~10/min;
# 7s pacing still drew repeated 429s on a shared runner IP in the
# first census-scale run, so pace at 4/min and defer long waits.
CODE_SEARCH_PACE = 15


def _code_search_page(query: str, page: int, per_page: int,
                      label: str, defer_over: float | None = None):
    """One code-search page, retrying through 429s.

    Code search is rate-limited far below the core API (10/min).
    Second hardened pilot: page 1 returned 100, pages 2-5 all
    429'd inside seconds, tail silently shrank to one page and
    resolved fell to 230. Callers pace requests apart; here we
    honor the server's retry-after instead of hammering. With
    defer_over set, a retry-after longer than that returns
    DEFERRED immediately: first census-scale run (2026-12-17)
    slept inline through repeated ~730s secondary-limit waits,
    three partitions still failed after retries, and the run
    aborted at 2,898/3,400 tail entries after ~2h with nothing
    checkpointed. Deferring lets other partitions proceed and the
    limit window pass in the meantime.
    """
    from urllib.parse import quote
    for attempt in range(8):
        data = gh_api(f"search/code?q={quote(query)}"
                      f"&per_page={per_page}&page={page}")
        if isinstance(data, dict):
            return data
        if attempt < 7:
            wait = min(10 * (attempt + 1), 60)
            m = re.search(r"try again in ([\d.]+)s", _last_gh_error)
            if m:
                retry_after = float(m.group(1)) + 1
                if defer_over is not None and retry_after > defer_over:
                    print(f"code search {label} page {page} deferred "
                          f"(retry-after {retry_after:.0f}s)",
                          file=sys.stderr)
                    return DEFERRED
                wait = max(wait, min(retry_after, 900))
            print(f"code search {label} page {page} attempt "
                  f"{attempt + 1} failed; waiting {wait:.0f}s",
                  file=sys.stderr)
            time.sleep(wait)
    print(f"code search {label} page {page} failed after retries",
          file=sys.stderr)
    return None


def _search_entries(data: dict, partition: str | None = None) -> list[dict]:
    out = []
    for item in data.get("items", []):
        owner = item["repository"]["owner"]["login"]
        repo = item["repository"]["name"]
        if not (valid_name(owner) and valid_name(repo)):
            continue
        entry = {
            "owner": owner,
            "repo": repo,
            "skill": item["path"].rsplit("/", 2)[-2] if "/" in item["path"] else repo,
            "skill_md_path": item["path"],
            "source": "github-code-search",
        }
        if partition is not None:
            entry["partition"] = partition
        out.append(entry)
    return out


def code_search_sample(pages: int = 5, per_page: int = 100) -> list[dict]:
    """Long-tail sample: SKILL.md files from GitHub code search.

    One query returns at most 1,000 results (10 pages), however
    many SKILL.md files exist (8,912,896 indexed on 2026-12-17).
    For census-scale samples use code_search_partitioned.
    """
    out: list[dict] = []
    for page in range(1, pages + 1):
        if page > 1:
            time.sleep(CODE_SEARCH_PACE)
        data = _code_search_page("filename:SKILL.md", page, per_page,
                                 "tail")
        if data is None:
            print(f"tail stratum has {len(out)} entries so far",
                  file=sys.stderr)
            break
        out += _search_entries(data)
    return out


# Disjoint size bins covering every SKILL.md. Each bin is its own
# code-search query with its own 1,000-result window, so 17 bins
# reach far past the single-query cap. Measured 2026-12-17: even
# the smallest bins hold tens of thousands (size:<250 -> 83,968;
# size:>=30000 -> 169,728), so 2 pages/bin is never bin-starved.
# Within a bin, results are relevance-ranked, not random; that
# bias is disclosed in docs/METHODOLOGY.md and verdicts are
# reported per partition, never blended silently.
SIZE_PARTITIONS = (
    "<250", "250..499", "500..749", "750..999",
    "1000..1499", "1500..1999", "2000..2499", "2500..2999",
    "3000..3999", "4000..4999", "5000..5999", "6000..7999",
    "8000..9999", "10000..14999", "15000..19999",
    "20000..29999", ">=30000",
)


def code_search_partitioned(pages_per_partition: int = 2,
                            per_page: int = 100,
                            partitions: tuple = SIZE_PARTITIONS,
                            ) -> list[dict]:
    """Census-scale tail: size-partitioned code search.

    17 partitions x 2 pages x 100 = 3,400 sampled entries before
    dedupe, sized for the Dec 31 gate (3,000 resolved publishable;
    the hardened pilot resolved 443/451 tail entries). Pages that
    hit a long secondary-rate-limit wait are deferred to a later
    pass (up to 4 passes, 60s cooldown between) instead of sleeping
    inline or truncating their partition: the first census-scale
    run lost 502 entries that way (one page-1 failure also skipped
    its page 2). The caller still aborts if the total falls under
    90% of requested, so a rate-limited run cannot masquerade as a
    complete census.
    """
    out: list[dict] = []
    pending = [(partition, page) for partition in partitions
               for page in range(1, pages_per_partition + 1)]
    first = True
    for pass_no in range(1, 5):
        if not pending:
            break
        if pass_no > 1:
            print(f"code search pass {pass_no}: retrying "
                  f"{len(pending)} deferred pages", file=sys.stderr)
            time.sleep(60)
        still: list[tuple[str, int]] = []
        for partition, page in pending:
            if not first:
                time.sleep(CODE_SEARCH_PACE)
            first = False
            data = _code_search_page(
                f"filename:SKILL.md size:{partition}", page, per_page,
                f"size:{partition}", defer_over=180)
            if data is DEFERRED or data is None:
                still.append((partition, page))
                continue
            out += _search_entries(data, partition=f"size:{partition}")
        pending = still
    if pending:
        print(f"code search gave up on {len(pending)} pages: "
              f"{pending}", file=sys.stderr)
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
    """Parse ``git ls-tree -r -z HEAD`` into tree entries.

    Deliberately NOT ``-l``: in a ``--filter=blob:none`` clone the
    size column lazy-fetches every blob in the repo to measure it,
    which timed out at 60s on large repos in the first hardened
    pilot (104/177 leaderboard entries unresolved, almost all
    ls-tree timeouts; measured locally: -r lists 2,836 entries in
    0.04s, -rl does not finish in 20s). Sizes are checked per
    chosen file in fetch_file instead.
    """
    entries = []
    for record in output.split("\0"):
        if not record.strip():
            continue
        meta, _, path = record.partition("\t")
        parts = meta.split()
        if len(parts) == 3:
            _mode, kind, _oid = parts
            size = ""
        elif len(parts) == 4:
            _mode, kind, _oid, size = parts
        else:
            continue
        entries.append({
            "path": path, "type": kind, "oid": _oid,
            "size": int(size) if size.isdigit() else 0,
        })
    return entries


_tree_cache: dict[tuple[str, str], list[dict]] = {}
_commit_cache: dict[tuple[str, str], str | None] = {}
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


def repo_commit(owner: str, repo: str) -> str | None:
    """HEAD commit of the cached clone, cached per repo.

    A verdict without the commit it was measured at cannot be
    re-fetched or checked once the repo moves: owner/repo/path
    alone silently drifts to whatever HEAD is today. The census
    dataset published 2026-12-18 carried no commit, so its
    verdicts are tied to a date, not to exact bytes. Pin it.
    """
    key = (owner, repo)
    with _clone_lock:
        if key in _commit_cache:
            return _commit_cache[key]
    clone = _clone_repo(owner, repo)
    commit = None
    if clone is not None:
        try:
            proc = subprocess.run(
                ["git", "-C", str(clone), "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=60)
            candidate = proc.stdout.strip()
            if proc.returncode == 0 and _COMMIT_RE.match(candidate):
                commit = candidate
        except (subprocess.TimeoutExpired, OSError):
            commit = None
    with _clone_lock:
        _commit_cache[key] = commit
    return commit


def repo_tree(owner: str, repo: str) -> list[dict]:
    """Tree listing, cached per repo (failures included).

    A repo hosting many sampled skills must be listed once, not
    once per skill; before this cache a single slow repo burned a
    60s timeout for every one of its skills.
    """
    key = (owner, repo)
    with _clone_lock:
        if key in _tree_cache:
            return _tree_cache[key]
    clone = _clone_repo(owner, repo)
    entries: list[dict] = []
    if clone is not None:
        try:
            proc = subprocess.run(
                ["git", "-C", str(clone), "ls-tree", "-r", "-z", "HEAD"],
                capture_output=True, text=True, timeout=60)
            if proc.returncode == 0:
                entries = parse_ls_tree(proc.stdout)
        except (subprocess.TimeoutExpired, OSError):
            entries = []
    with _clone_lock:
        _tree_cache[key] = entries
    return entries


def fetch_file(owner: str, repo: str, path: str, size: int = 0) -> str | None:
    if size > MAX_FILE_BYTES:
        return None
    clone = _clone_repo(owner, repo)
    if clone is None:
        return None
    if not size:
        # Tree listing carries no sizes (see parse_ls_tree); measure
        # only this blob before reading it, so an oversized file is
        # rejected without downloading it whole.
        try:
            probe = subprocess.run(
                ["git", "-C", str(clone), "cat-file", "-s", f"HEAD:{path}"],
                capture_output=True, text=True, timeout=60)
            if probe.returncode != 0 or int(probe.stdout.strip()) > MAX_FILE_BYTES:
                return None
        except (subprocess.TimeoutExpired, OSError, ValueError):
            return None
    # path comes from ls-tree output; "HEAD:<path>" is one argv entry,
    # never shell-interpolated. cat-file lazy-fetches the single blob
    # from the promisor remote in a blobless clone.
    try:
        proc = subprocess.run(
            ["git", "-C", str(clone), "cat-file", "blob", f"HEAD:{path}"],
            capture_output=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return None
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
    oids = {t["path"]: t.get("oid") for t in tree}
    return {**entry, "skill_md_path": chosen, "skill_md": md,
            "repo_commit": repo_commit(owner, repo),
            "skill_md_blob_oid": oids.get(chosen),
            "script_paths": scripts,
            "script_blob_oids": {p: oids.get(p) for p in scripts},
            "scripts": {p: fetch_file(owner, repo, p, sizes.get(p, 0)) or ""
                        for p in scripts}}
