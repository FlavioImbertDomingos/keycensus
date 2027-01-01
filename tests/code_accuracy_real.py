"""Precision and recall of the code collector on open-source repositories it was not written for.

    python tests/code_accuracy_real.py               fetch the repositories (once), score, print the table
    python tests/code_accuracy_real.py --write       also write tests/fixtures/code-real/results.json
    python tests/code_accuracy_real.py --check       fail if the score differs from results.json (CI)
    python tests/code_accuracy_real.py --detail      also list every miss and every false result
    python tests/code_accuracy_real.py --unlabelled  list the lines the collector reports that have no label

The repositories, pinned to a commit, are in tests/fixtures/code-real/repos.yaml; the labels, one line each with the
reason, in tests/fixtures/code-real/labels/<language>.tsv; how they were made in tests/fixtures/code-real/RULES.md.
Nothing from the repositories is kept here: they are fetched with git into --cache (default
~/.cache/keycensus/code-real), only the paths listed, at the commit.

A reported result matches a labelled use on the same line with the same algorithm family (AES/GCM for AES-256/GCM;
SHA-1 for SHA-1). Precision is over every result reported; recall over the uses labelled in each repository's
sampled files. `covered` uses are calls to an API the collector matched when the labels were made (0.44.0).
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import subprocess
import sys
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from keycensus.collectors.code import DEFAULT_EXCLUDE_DIRS, LANGUAGES, TEST_PATH, Analysis, _label  # noqa: E402

HERE = Path(__file__).parent / "fixtures" / "code-real"
RESULTS = HERE / "results.json"
NAMES = {"python": "Python", "java": "Java", "go": "Go", "javascript": "JavaScript / TypeScript", "csharp": "C#",
         "c": "C / C++"}  # fmt: skip
SPLITS = ("held-out", "development")

# The candidate lines were found with this search, case ignored, outside comments; then every one was read.
VOCABULARY = re.compile(
    r"(?i)\b(md[245]|sha-?(?:1|224|256|384|512)|sha3[_-]?\d*|ripemd\d*|blake2\w*|des|3des|desede|tripledes|des3|"
    r"des_ede3?\w*|rc[245]|arcfour|blowfish|bf_\w+|aes(?:[_-]?\d+)?\w*|chacha20\w*|camellia\w*|rsa|dsa|ecdsa|ecdh|"
    r"eddsa|ed25519|ed448|x25519|x448|curve25519|secp\d+[rk]1|prime256v1|nistp\d+|p-?(?:256|384|521)|hmac\w*|"
    r"pbkdf2\w*|bcrypt|scrypt|argon2\w*|hkdf|oaep|pss|pkcs1\w*|ml-?kem\w*|ml-?dsa\w*|kyber\w*|dilithium\w*|hashlib|"
    r"messagedigest|keypairgenerator|keygenerator|secretkeyfactory|keyfactory|keyagreement|createhash|createhmac|"
    r"createcipher\w*|createdecipher\w*|createsign|createverify|generatekeypair\w*|evp_\w+|cipher\.getinstance|"
    r"signature\.getinstance|mac\.getinstance|cryptoserviceprovider|hashalgorithmname|rfc2898\w*|keyedhashalgorithm|"
    r"[hrpe]s(?:256|384|512)|crypto\.subtle|subtle\.\w+)\b"
)


def family(label: str) -> str:
    """The algorithm without its size, curve or mode: SHA-256 stays SHA-256, AES-256/GCM is AES, EC-P-256 is EC."""
    name = label.split("/")[0]
    if re.match(r"(?i)(sha|md\d|ripemd)", name):
        return name.upper()
    m = re.match(r"(ML-KEM|ML-DSA)", name)
    return m.group(1) if m else name.split("-")[0]


def load_repos() -> list[dict]:
    return yaml.safe_load((HERE / "repos.yaml").read_text())["repositories"]


def load_labels() -> dict[tuple[str, str, int], dict]:
    out = {}
    for path in sorted((HERE / "labels").glob("*.tsv")):
        with path.open(newline="") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                row["line"] = int(row["line"])
                row["labels"] = [] if row["labels"] == "-" else row["labels"].split(",")
                out[(row["repository"], row["file"], row["line"])] = row
    return out


def _retry(cmd: list[str], tries: int = 4) -> None:
    """Run a git command that downloads; a name that did not resolve for a moment is not a failed test."""
    for left in reversed(range(tries)):
        if subprocess.run(cmd).returncode == 0:
            return
        if left:
            time.sleep(10 * (tries - left))
    raise SystemExit(f"still failing after {tries} tries: {' '.join(cmd)}")


def fetch(repo: dict, cache: Path) -> Path:
    dest = cache / repo["name"].replace("/", "__")
    head = dest / ".git" / "HEAD"
    if head.exists():
        got = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True).stdout
        if got.strip() == repo["commit"]:
            return dest
    dest.mkdir(parents=True, exist_ok=True)
    git = ["git", "-C", str(dest)]
    if not (dest / ".git").exists():
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "remote", "add", "origin", repo["url"]], check=True)
    subprocess.run([*git, "config", "core.sparseCheckout", str(bool(repo["paths"])).lower()], check=True)
    if repo["paths"]:
        subprocess.run([*git, "sparse-checkout", "set", "--no-cone", *[f"/{p}" for p in repo["paths"]]], check=True)
    _retry([*git, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", repo["commit"]])
    _retry([*git, "checkout", "-q", "--force", repo["commit"]])  # a partial clone downloads the files here
    return dest


def walk(root: Path):
    for p in sorted(root.rglob("*")):
        if not p.is_file() or ".git" in p.relative_to(root).parts:
            continue
        rel = p.relative_to(root).as_posix()
        lang = LANGUAGES.get(p.suffix.lower())
        if lang and not TEST_PATH.search(rel) and not any(x in DEFAULT_EXCLUDE_DIRS for x in p.relative_to(root).parts):
            yield p, rel, lang


def reported(root: Path) -> tuple[dict[tuple[str, int], set[str]], set[tuple[str, int]]]:
    """What the collector's analysis reports for this repository, by (file, line); and the calls it lists as not
    read. A signature's or padding's hash counts as reported."""
    an = Analysis()
    for p, rel, lang in walk(root):
        an.add(rel, lang, False, lambda p=p: p.read_bytes().decode("utf-8", "replace"))
    hits, _, unresolved = an.run()
    out: dict[tuple[str, int], set[str]] = {}
    for h in hits:
        out.setdefault((h.file, h.line), set()).update({_label(h)} | ({h.hash} if h.hash else set()))
    return out, {(u["file"], u["line"]) for u in unresolved}


def score_repo(repo: dict, root: Path, labels: dict) -> dict:
    name = repo["name"]
    rep, unres = reported(root)
    s = {"reported": 0, "correct": 0, "exact": 0, "uses": 0, "found": 0, "covered": 0, "covered_found": 0,
         "unresolved": 0, "unresolved_listed": 0, "false": [], "missed": [], "unlabelled": []}  # fmt: skip
    for (f, ln), labs in sorted(rep.items()):
        lab = labels.get((name, f, ln))
        if lab is None:
            s["unlabelled"].append([f, ln, sorted(labs)])
            continue
        want = {family(x) for x in lab["labels"]} if lab["kind"] == "use" else set()
        for x in sorted(labs):
            s["reported"] += 1
            if family(x) in want:
                s["correct"] += 1
                s["exact"] += x in lab["labels"]
            else:
                s["false"].append([f, ln, x, lab["note"]])
    for (r, f, ln), lab in labels.items():
        if r != name or lab["sampled"] != "yes":
            continue
        if lab["kind"] == "use":
            got = {family(x) for x in rep.get((f, ln), ())}
            for fam in sorted({family(x) for x in lab["labels"]}):
                cov = lab["covered"] == "yes"
                s["uses"] += 1
                s["covered"] += cov
                if fam in got:
                    s["found"] += 1
                    s["covered_found"] += cov
                else:
                    s["missed"].append([f, ln, fam, lab["note"]])
        elif lab["kind"] == "unresolved":
            s["unresolved"] += 1
            s["unresolved_listed"] += (f, ln) in unres
    return s


def wilson(k: int, n: int, z: float = 1.96) -> list[float] | None:
    """The 95% Wilson score interval of k out of n."""
    if n == 0:
        return None
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [round(max(0.0, c - h), 3), round(min(1.0, c + h), 3)]


_COUNTS = ("reported", "correct", "exact", "uses", "found", "covered", "covered_found", "unresolved",
           "unresolved_listed")  # fmt: skip


def summarise(repos: list[dict], per_repo: dict[str, dict]) -> dict:
    groups: dict[str, dict] = {}
    for repo in repos:
        s = per_repo[repo["name"]]
        for key in (f"{repo['split']}:{repo['language']}", repo["split"], "all"):
            g = groups.setdefault(key, dict.fromkeys(_COUNTS, 0))
            for c in _COUNTS:
                g[c] += s[c]
    for g in groups.values():
        g["precision"] = wilson(g["correct"], g["reported"])
        g["recall"] = wilson(g["found"], g["uses"])
        g["recall_covered"] = wilson(g["covered_found"], g["covered"])
    return groups


def score(cache: Path) -> dict:
    repos, labels = load_repos(), load_labels()
    per_repo = {r["name"]: score_repo(r, fetch(r, cache), labels) for r in repos}
    return {"repositories": per_repo, "groups": summarise(repos, per_repo)}


def _pct(k: int, n: int) -> str:
    if not n:
        return "none"
    lo, hi = wilson(k, n)
    return f"{k / n * 100:.0f}% ({lo * 100:.0f}-{hi * 100:.0f})"


def table(result: dict) -> str:
    """The table docs/CODE-ANALYSIS.md shows: the held-out repositories by language, then the totals."""
    g = result["groups"]
    repos = load_repos()
    rows = ["| Language | Held-out repositories | Results reported | Precision | Uses labelled | Recall | "
            "Recall, covered APIs | Unresolved calls listed |", "|---|---|---|---|---|---|---|---|"]  # fmt: skip
    for lang, name in NAMES.items():
        x = g[f"held-out:{lang}"]
        held = ", ".join(r["name"].split("/")[1] for r in repos if r["language"] == lang and r["split"] == "held-out")
        rows.append(f"| {name} | {held} | {x['reported']} | {_pct(x['correct'], x['reported'])} | {x['uses']} | "
                    f"{_pct(x['found'], x['uses'])} | {_pct(x['covered_found'], x['covered'])} | "
                    f"{x['unresolved_listed']} of {x['unresolved']} |")  # fmt: skip
    for key, label in (("held-out", "All held-out"), ("development", "All development")):
        x = g[key]
        rows.append(f"| {label} | 12 | {x['reported']} | {_pct(x['correct'], x['reported'])} | {x['uses']} | "
                    f"{_pct(x['found'], x['uses'])} | {_pct(x['covered_found'], x['covered'])} | "
                    f"{x['unresolved_listed']} of {x['unresolved']} |")  # fmt: skip
    return "\n".join(rows)


def _comparable(result: dict) -> dict:
    """The counts, without the lists of misses and false results."""
    return {k: {c: v[c] for c in _COUNTS} for k, v in result["groups"].items()}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "keycensus" / "code-real")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--detail", action="store_true")
    ap.add_argument("--unlabelled", action="store_true")
    a = ap.parse_args(argv)
    result = score(a.cache)
    unlabelled = [(n, *u) for n, s in result["repositories"].items() for u in s["unlabelled"]]
    if a.unlabelled or unlabelled:
        for n, f, ln, labs in unlabelled:
            print(f"unlabelled  {n}  {f}:{ln}  {', '.join(labs)}")
        if unlabelled:
            print(f"{len(unlabelled)} reported lines have no label: label them in tests/fixtures/code-real/labels/")
            return 1
    print(table(result))
    if a.detail:
        for n, s in result["repositories"].items():
            for f, ln, x, note in s["false"]:
                print(f"false   {n}  {f}:{ln}  {x}  ({note})")
            for f, ln, fam, note in s["missed"]:
                print(f"missed  {n}  {f}:{ln}  {fam}  ({note})")
    if a.write:
        RESULTS.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    if a.check:
        want = _comparable(json.loads(RESULTS.read_text()))
        if want != _comparable(result):
            print("the score differs from tests/fixtures/code-real/results.json: run with --write and update the docs")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
