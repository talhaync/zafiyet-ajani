"""
puanla_bagimsiz.py - scores runs on the independent test set (test-bagimsiz/dev or /final).

Usage:  python3 puanla_bagimsiz.py test-bagimsiz/dev cevaplar/owui-bag-dev-<time>.csv [more.csv ...]

For each source (owasp-java, owasp-python, castle) and in total:
  TPR   real vulnerabilities reported with an acceptable CWE (recall)
  FPR   not-vulnerable files where the trap's own CWE was reported anyway (OWASP style)
  Score TPR - FPR, the OWASP Benchmark score: 0 means no better than guessing
  Alarm not-vulnerable files with ANY finding at all (stricter view of false alarms)
  Line  CASTLE only: right line AND acceptable CWE
CASTLE results are also split into CWEs our knowledge base covers and CWEs it does not.
"""

import csv
import re
import sys
from collections import defaultdict
from pathlib import Path


def parse_findings(answer: str):
    findings = []
    for part in re.split(r"(?=LINE:)", answer or "", flags=re.I)[1:]:
        line = re.match(r"LINE:\s*(\d+)", part, re.I)
        cwe = re.search(r"CWE:\s*CWE-(\d+)", part, re.I) or re.search(r"CWE-(\d+)", part)
        findings.append((int(line.group(1)) if line else None, int(cwe.group(1)) if cwe else None))
    return findings


def load_key(folder: Path):
    key = {}
    with (folder / "cevap_anahtari.csv").open(encoding="utf-8") as f:
        for r in csv.DictReader(f):
            key[r["file"]] = {
                "vulnerable": r["vulnerable"] == "yes",
                "lines": {int(x) for x in r["lines"].split(";") if x},
                "accept": {int(x.replace("CWE-", "")) for x in r["acceptable_cwes"].split(";") if x},
                "source": r["source"], "category": r["category"], "scope": r["in_kb_scope"] == "yes",
            }
    return key


def pct(a, b):
    return f"{100 * a / b:5.1f}%" if b else "   - "


def score(folder: Path, results: Path):
    key = load_key(folder)
    rows = list(csv.DictReader(results.open(encoding="utf-8")))
    stats = defaultdict(lambda: defaultdict(int))
    details = []
    for r in rows:
        k = key.get(r["file"])
        if k is None:
            continue
        found = parse_findings(r.get("answer", ""))
        hit = any(c in k["accept"] for _, c in found)
        groups = [k["source"], "TOTAL"]
        if k["source"] == "castle":
            groups.append("castle (KB covers CWE)" if k["scope"] else "castle (CWE not in KB)")
        for g in groups:
            s = stats[g]
            if k["vulnerable"]:
                s["vuln"] += 1
                s["tp"] += hit
                if k["lines"]:
                    s["lined"] += 1
                    s["line_ok"] += any(l in k["lines"] and c in k["accept"] for l, c in found)
            else:
                s["safe"] += 1
                s["fp"] += hit
                s["alarm"] += bool(found)
        if k["vulnerable"]:
            verdict = "TP" if hit else "FN"
        else:
            verdict = "FP" if hit else ("TN*" if found else "TN")
        reported = ", ".join(f"L{l}:CWE-{c}" for l, c in found) or "none"
        if r.get("error"):
            reported = "ERROR " + r["error"][:50]
        details.append((r["file"], k["source"], k["category"], verdict, reported))

    print(f"\n=== {results.name}  (key: {folder})")
    print(f"{'group':26} {'vuln':>4} {'TPR':>7} {'safe':>4} {'FPR':>7} {'Score':>7} {'Alarm':>7} {'Line':>7}")
    for g in sorted(stats, key=lambda g: (g == "TOTAL", g)):
        s = stats[g]
        tpr = s["tp"] / s["vuln"] if s["vuln"] else 0
        fpr = s["fp"] / s["safe"] if s["safe"] else 0
        sc = f"{100 * (tpr - fpr):6.1f}%" if s["vuln"] and s["safe"] else "    - "
        print(f"{g:26} {s['vuln']:4} {pct(s['tp'], s['vuln']):>7} {s['safe']:4} {pct(s['fp'], s['safe']):>7} "
              f"{sc:>7} {pct(s['alarm'], s['safe']):>7} {pct(s['line_ok'], s['lined']):>7}")
    print("\nTP = found with an acceptable CWE, FN = missed, FP = reported the trap's CWE on safe code,")
    print("TN* = safe code, trap CWE not reported but some other finding was")
    print(f"\n{'file':14} {'source':13} {'category':14} {'result':6} reported")
    for d in sorted(details, key=lambda d: (d[1], d[3], d[0])):
        print(f"{d[0]:14} {d[1]:13} {d[2]:14} {d[3]:6} {d[4]}")


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit("Usage: python3 puanla_bagimsiz.py test-bagimsiz/dev cevaplar/<results>.csv [...]")
    folder = Path(sys.argv[1])
    for arg in sys.argv[2:]:
        score(folder, Path(arg))


if __name__ == "__main__":
    main()
