"""Build data/labeled-real.json from the MalSkills ground-truth set.

Source: security-pride/MalSkills data/ground_truth/
ground_truth_final.csv (100 malicious + 100 benign agent skills,
labels collected by that project from Koi Security and other
registries; see its README for provenance and safety notes).

This writes references and SHA-256 hashes only, never artifact
text: the malicious half is untrusted third-party material and is
not republished here. `skillcensus evaluate data/labeled-real.json`
fetches each artifact live, verifies the hash, and runs the
production classifier over SKILL.md plus sibling scripts.

Sampling is deterministic: rows sorted by skill name within each
label, shuffled with a fixed seed, first N per label taken.
Benign rows are labeled "clean" here with a caveat recorded in the
output provenance: benign means not malicious, and a benign skill
can still carry risky capability, so a risky prediction on a
benign case is not a false accusation. Only a malicious prediction
on a benign case counts against malicious precision.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import random
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from skillcensus.fetch import fetch_file, gh_api, repo_tree  # noqa: E402

OWNER, REPO = "security-pride", "MalSkills"
SEED = 20261217
PER_LABEL = 100
SCRIPT_EXTS = (".py", ".sh", ".js", ".rb", ".pl")


def main() -> int:
    csv_text = fetch_file(
        OWNER, REPO, "data/ground_truth/ground_truth_final.csv")
    if csv_text is None:
        print("could not fetch ground_truth_final.csv", file=sys.stderr)
        return 1
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    tree_paths = [t["path"] for t in repo_tree(OWNER, REPO)
                  if t.get("type") == "blob"]

    sampled = []
    for label in ("malicious", "benign"):
        group = sorted((r for r in rows if r["Label"] == label),
                       key=lambda r: r["Skill_name"])
        random.Random(SEED).shuffle(group)
        sampled += group[:PER_LABEL]

    def build_case(row: dict) -> dict | None:
        base = row["Ground_truth_path"].rstrip("/")
        # Artifact dirs nest one version level below the CSV path.
        skill_mds = sorted(p for p in tree_paths
                           if p.startswith(base + "/")
                           and p.endswith("/SKILL.md"))
        if not skill_mds:
            return None
        md_path = skill_mds[0]
        prefix = md_path.rsplit("/", 1)[0] + "/"
        scripts = sorted(p for p in tree_paths
                         if p.startswith(prefix)
                         and p.lower().endswith(SCRIPT_EXTS))[:10]
        parts = []
        for path, kind in [(md_path, "md")] + [(s, "code") for s in scripts]:
            text = fetch_file(OWNER, REPO, path)
            if text is None:
                return None
            parts.append({
                "ref": {"owner": OWNER, "repo": REPO, "path": path},
                "sha256": hashlib.sha256(text.encode()).hexdigest(),
                "kind": kind,
            })
        return {
            "id": f"{row['Label'][:3]}-{row['Skill_name']}",
            "expected": "malicious" if row["Label"] == "malicious" else "clean",
            "parts": parts,
            "dynamic": None,
            "rationale": (f"{row['Label']} per MalSkills ground truth "
                          f"(source: {row['Source']}, registry: "
                          f"{row['Registry']})"),
        }

    with ThreadPoolExecutor(max_workers=8) as pool:
        cases = [c for c in pool.map(build_case, sampled) if c]
    out = {
        "version": 1,
        "labeled": "2026-12-17",
        "label_definitions": {
            "malicious": "labeled malicious in MalSkills ground truth",
            "clean": "labeled benign in MalSkills ground truth; benign "
                     "means not malicious, risky capability may still "
                     "be present",
        },
        "provenance": (
            "Real labeled skills, reference-only: deterministic sample "
            f"(seed {SEED}, {PER_LABEL} per label) of security-pride/"
            "MalSkills data/ground_truth/ground_truth_final.csv "
            "(100 malicious + 100 benign). Artifact text is fetched "
            "live and SHA-256 verified at evaluation time, never "
            "republished here. Labels are that project's, collected "
            "from Koi Security and other registries; they have not "
            "been independently re-adjudicated case by case, which "
            "is why manual review still gates naming."),
        "cases": cases,
    }
    dest = Path(__file__).parent.parent / "data" / "labeled-real.json"
    dest.write_text(json.dumps(out, indent=1) + "\n")
    print(f"wrote {dest}: {len(cases)} cases "
          f"({sum(c['expected'] == 'malicious' for c in cases)} malicious, "
          f"{sum(c['expected'] == 'clean' for c in cases)} benign)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
