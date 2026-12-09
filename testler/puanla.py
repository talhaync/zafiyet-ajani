"""
puanla.py - scores result CSV files against the answer key (cevap_anahtari.csv).

Works for both calistir.py and calistir_owui.py results (they share the
"file" and "answer" columns), so old runs can be re-scored with the new key.

Usage:  python3 puanla.py cevaplar/owui-prompt5-....csv [more.csv ...]

For every vulnerability in the answer key it checks:
  line  - a reported LINE is one of the expected lines
  cwe   - a finding ON an expected line has an acceptable CWE
  type  - an acceptable CWE was reported anywhere in the file (line ignored)
A finding that matches no vulnerability of its file is a false alarm.
"""

import csv
import re
import sys
from pathlib import Path

ANSWER_KEY = Path(__file__).resolve().parent / "cevap_anahtari.csv"


def load_key():
    key = {}
    with ANSWER_KEY.open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            entry = key.setdefault(row["file"], [])
            if row["vulnerable"].strip().lower() == "yes":
                entry.append({
                    "lines": {int(x) for x in row["lines"].split(";") if x.strip()},
                    "cwes": {int(x.replace("CWE-", "")) for x in row["acceptable_cwes"].split(";") if x.strip()},
                })
    return key


def parse_findings(answer: str):
    """[(line, cwe)] from the LINE:/CWE: blocks of an answer."""
    findings = []
    for part in re.split(r"(?=LINE:)", answer or "", flags=re.I)[1:]:
        line = re.match(r"LINE:\s*(\d+)", part, re.I)
        cwe = re.search(r"CWE:\s*CWE-(\d+)", part, re.I) or re.search(r"CWE-(\d+)", part)
        findings.append((int(line.group(1)) if line else None, int(cwe.group(1)) if cwe else None))
    return findings


def score_file(vulns, findings):
    used = set()
    results = []
    for v in vulns:
        on_line = [i for i, (ln, _) in enumerate(findings) if ln in v["lines"]]
        line_ok = bool(on_line)
        cwe_ok = any(findings[i][1] in v["cwes"] for i in on_line)
        type_ok = any(c in v["cwes"] for _, c in findings)
        used.update(on_line)
        used.update(i for i, (_, c) in enumerate(findings) if c in v["cwes"])
        results.append((line_ok, cwe_ok, type_ok))
    false_alarms = len(findings) - len(used)
    return results, false_alarms


def score_csv(path: Path, key) -> None:
    with path.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    totals = {"vulns": 0, "line": 0, "cwe": 0, "type": 0, "fa": 0, "clean": 0, "clean_ok": 0}
    print(f"\n=== {path.name}")
    print(f"{'file':28} {'vuln':>4} {'line':>4} {'cwe':>4} {'type':>4} {'false':>5}  reported")
    for row in rows:
        name = row["file"]
        if name not in key:
            continue
        findings = parse_findings(row.get("answer", ""))
        vulns = key[name]
        results, fa = score_file(vulns, findings)
        n = len(vulns)
        line_n = sum(r[0] for r in results)
        cwe_n = sum(r[1] for r in results)
        type_n = sum(r[2] for r in results)
        totals["vulns"] += n
        totals["line"] += line_n
        totals["cwe"] += cwe_n
        totals["type"] += type_n
        totals["fa"] += fa
        if n == 0:
            totals["clean"] += 1
            totals["clean_ok"] += not findings
        reported = ", ".join(f"L{l}:CWE-{c}" for l, c in findings) or "none"
        if row.get("error"):
            reported = "ERROR " + row["error"][:40]
        print(f"{name:28} {n:4} {line_n:4} {cwe_n:4} {type_n:4} {fa:5}  {reported}")
    v = totals["vulns"] or 1
    print(f"\nVulnerabilities: {totals['vulns']}")
    print(f"  right line:          {totals['line']}/{totals['vulns']}  ({100 * totals['line'] // v}%)")
    print(f"  right line + CWE:    {totals['cwe']}/{totals['vulns']}  ({100 * totals['cwe'] // v}%)")
    print(f"  right type anywhere: {totals['type']}/{totals['vulns']}  ({100 * totals['type'] // v}%)")
    print(f"False alarms: {totals['fa']}")
    print(f"Clean files judged clean: {totals['clean_ok']}/{totals['clean']}")


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 puanla.py cevaplar/<results>.csv [...]")
    key = load_key()
    for arg in sys.argv[1:]:
        score_csv(Path(arg), key)


if __name__ == "__main__":
    main()
