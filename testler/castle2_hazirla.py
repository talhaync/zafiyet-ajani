"""
castle2_hazirla.py - builds a NEW, never-seen CASTLE test set (test-castle2).

Why: the 40 CASTLE programs in test-bagimsiz (dev + final) have all been looked at
while building the filter, so they cannot show whether a new rule really helps.
This script uses only the other 210 CASTLE programs.

What it does:
  1. leaves out the 40 programs used in test-bagimsiz (list below)
  2. picks VULN_PER_CWE vulnerable programs per CWE and SAFE not-vulnerable ones, fixed seed
  3. cleans them the same way as bagimsiz_hazirla.py (comments removed, line numbers kept)
  4. writes c_001.c ... and cevap_anahtari.csv (same columns, so puanla_bagimsiz.py works)

Usage:  python3 castle2_hazirla.py [path-to-CASTLE-Benchmark]     (default: ~/veri/CASTLE-Benchmark)
        writes testler/test-castle2 next to this script

The files are already in testler/test-castle2; run this only to check or rebuild them.
Never tune a rule while looking at these files or their per-file results: that would make
this set a development set like test-bagimsiz, and then nothing would show if a rule really helps.
"""

import csv
import json
import random
import re
import sys
from collections import defaultdict
from pathlib import Path

SEED = 20261229
VULN_PER_CWE = 2            # 25 CWEs -> 50 vulnerable programs
SAFE = 30                   # not-vulnerable programs
HERE = Path(__file__).resolve().parent
OUT_DIR = HERE / "test-castle2"
KB_DIR = HERE.parent / "rag" / "bilgi-tabani"

# Already used in test-bagimsiz/dev and test-bagimsiz/final (bagimsiz_hazirla.py, seed 20261204).
USED = {
    "CASTLE-125-3.c", "CASTLE-125-9.c", "CASTLE-134-6.c", "CASTLE-190-10.c", "CASTLE-190-6.c",
    "CASTLE-190-8.c", "CASTLE-22-5.c", "CASTLE-253-6.c", "CASTLE-327-10.c", "CASTLE-327-2.c",
    "CASTLE-362-10.c", "CASTLE-362-6.c", "CASTLE-369-1.c", "CASTLE-369-10.c", "CASTLE-369-7.c",
    "CASTLE-401-10.c", "CASTLE-401-4.c", "CASTLE-415-3.c", "CASTLE-416-6.c", "CASTLE-416-8.c",
    "CASTLE-476-5.c", "CASTLE-476-7.c", "CASTLE-476-8.c", "CASTLE-522-6.c", "CASTLE-522-9.c",
    "CASTLE-617-5.c", "CASTLE-628-5.c", "CASTLE-628-8.c", "CASTLE-674-5.c", "CASTLE-761-2.c",
    "CASTLE-770-1.c", "CASTLE-78-3.c", "CASTLE-78-9.c", "CASTLE-787-10.c", "CASTLE-787-2.c",
    "CASTLE-798-2.c", "CASTLE-822-4.c", "CASTLE-835-3.c", "CASTLE-843-5.c", "CASTLE-89-5.c",
}

# Same table as bagimsiz_hazirla.py: CWEs we also accept for each expected CWE.
ACCEPT = {
    22: {22, 23, 36, 73}, 78: {77, 78, 88}, 89: {89}, 327: {327, 326, 328}, 787: {787, 119, 120, 121, 122},
    125: {125, 119, 126}, 190: {190, 191, 680}, 401: {401, 772, 404}, 674: {674, 400}, 770: {770, 400, 789},
    835: {835, 400}, 362: {362, 367}, 522: {522, 256, 259, 312}, 798: {798, 259, 321},
    134: {134}, 415: {415}, 416: {416}, 476: {476},
}


def strip_c_style_comments(code: str) -> str:
    """Removes // and /* */ comments, keeps strings and every newline (line numbers stay the same)."""
    out, i, n, state = [], 0, len(code), None
    while i < n:
        ch, nxt = code[i], code[i + 1] if i + 1 < n else ""
        if state is None:
            if ch == "/" and nxt == "/":
                state, i = "line", i + 2
                continue
            if ch == "/" and nxt == "*":
                state, i = "block", i + 2
                continue
            if ch in "\"'":
                state = ch
            out.append(ch)
            i += 1
        elif state == "line":
            if ch == "\n":
                state = None
                out.append("\n")
            i += 1
        elif state == "block":
            if ch == "*" and nxt == "/":
                state, i = None, i + 2
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
        else:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(code[i + 1])
                i += 2
                continue
            if ch == state or ch == "\n":
                state = None
            i += 1
    return "\n".join(line.rstrip() for line in "".join(out).split("\n"))


def clean_c(code: str) -> str:
    code = strip_c_style_comments(code)
    code = re.sub(r"[ \t]*\(INSECURE\)", "", code)
    return code.rstrip("\n") + "\n"


def kb_cwes():
    ids = set()
    for p in KB_DIR.glob("*.md"):
        if p.name != "CWE-catalog.md":
            ids |= {int(x) for x in re.findall(r"CWE-(\d+)", p.read_text(encoding="utf-8"))}
    return ids


def main() -> None:
    root = Path(sys.argv[1]).expanduser() if len(sys.argv) > 1 else Path.home() / "veri" / "CASTLE-Benchmark"
    data = json.loads((root / "datasets" / "CASTLE-C250.json").read_text(encoding="utf-8"))
    rows = [{"id": t["name"], "cwe": int(t["cwe"]), "vulnerable": bool(t["vulnerable"]),
             "lines": t.get("lines") or [], "code": t["code"]} for t in data["tests"] if t["name"] not in USED]
    print(f"CASTLE programs not used before: {len(rows)}")

    rng = random.Random(SEED)
    by_cwe = defaultdict(list)
    for r in rows:
        if r["vulnerable"]:
            by_cwe[r["cwe"]].append(r)
    picked = []
    for cwe in sorted(by_cwe):
        picked += rng.sample(by_cwe[cwe], min(VULN_PER_CWE, len(by_cwe[cwe])))
    picked += rng.sample([r for r in rows if not r["vulnerable"]], SAFE)
    rng.shuffle(picked)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for old in OUT_DIR.glob("*"):
        old.unlink()
    scope = kb_cwes()
    key_rows = []
    for i, r in enumerate(picked, start=1):
        name = f"c_{i:03d}.c"
        (OUT_DIR / name).write_text(clean_c(r["code"]), encoding="utf-8")
        accept = sorted(ACCEPT.get(r["cwe"], {r["cwe"]}))
        key_rows.append([
            name, "yes" if r["vulnerable"] else "no",
            ";".join(str(x) for x in r["lines"]) if r["vulnerable"] else "",
            ";".join(f"CWE-{x}" for x in accept),
            f"castle CWE-{r['cwe']} ({'real vulnerability' if r['vulnerable'] else 'not vulnerable / trap'})",
            "castle", r["id"], f"CWE-{r['cwe']}", f"CWE-{r['cwe']}",
            "yes" if (set(accept) & scope) else "no",
        ])
    with (OUT_DIR / "cevap_anahtari.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["file", "vulnerable", "lines", "acceptable_cwes", "description",
                    "source", "source_id", "category", "expected_cwe", "in_kb_scope"])
        w.writerows(key_rows)
    vuln = sum(r["vulnerable"] for r in picked)
    print(f"written to {OUT_DIR}: {len(picked)} files ({vuln} vulnerable + {len(picked) - vuln} not)")
    if not scope:
        print(f"note: {KB_DIR} not found, in_kb_scope is 'no' everywhere")


if __name__ == "__main__":
    main()
