"""
on_tarama_puanla.py - scores the PRE-SCAN alone (no model, no Open WebUI) on a test folder
that has a cevap_anahtari.csv (test-castle2, test-bagimsiz/dev, test-bagimsiz/final).

It takes seconds, so it is the quick check after every rule change. It is not the real result:
the real result is the model run (calistir_owui.py + puanla_bagimsiz.py).

Usage:  python3 on_tarama_puanla.py test-castle2            summary only
        python3 on_tarama_puanla.py test-bagimsiz/dev -v    one line per file

Columns:
  TPR    vulnerable files where a "Lines to check" item hints an acceptable CWE
  Line   the same, and on one of the vulnerable lines of the answer key
  FPR    not-vulnerable files where an item hints the trap's own CWE
  Alarm  not-vulnerable files with any "Lines to check" item at all
  net    only the items the answer check (outlet) would add by itself, even if the model says nothing
"""

import csv
import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "rag"))
import zafiyet_on_tarama as P  # noqa: E402


def hints(f) -> set:
    m = re.search(r"usually ([^)]*)\)", P.with_cwe(f.message))
    return {int(x) for x in re.findall(r"CWE-(\d+)", m.group(1))} if m else set()


def net_adds(f) -> bool:
    """Would the answer check add this finding back on its own? (same test as verify_findings)"""
    m = re.search(r"\(possible ([^),]*)", f.message)
    kind = m.group(1) if m else ""
    if kind in P.NET_SKIP:
        return False
    if kind == "buffer overflow" and (not re.match(
            r"(gets|strcpy|strcat|sprintf|vsprintf|scanf|sscanf|fscanf|wcscpy)", f.message) or "only numbers" in f.message):
        return False
    if (kind in P.SINK_OF_KIND or kind in getattr(P, "NET_CONFIRMED", ())) and not f.confirmed:
        return False
    return bool(re.search(r"usually CWE-(\d+)", P.with_cwe(f.message)))


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 on_tarama_puanla.py <test folder> [-v]")
    folder = Path(sys.argv[1])
    verbose = "-v" in sys.argv
    st = defaultdict(int)
    with (folder / "cevap_anahtari.csv").open(encoding="utf-8") as f:
        key = list(csv.DictReader(f))
    for r in key:
        path = folder / r["file"]
        if not path.exists():
            continue
        code = path.read_text(encoding="utf-8", errors="replace")
        lang, findings = P.scan(code, path.name)
        checks = [x for x in findings if x.kind == "check"]
        accept = {int(x.replace("CWE-", "")) for x in r["acceptable_cwes"].split(";") if x}
        lines = {int(x) for x in r["lines"].split(";") if x}
        hit = any(hints(x) & accept for x in checks)
        net = [x for x in checks if net_adds(x)]
        net_hit = any(hints(x) & accept for x in net)
        if r["vulnerable"] == "yes":
            st["vuln"] += 1
            st["tp"] += hit
            st["line"] += any(hints(x) & accept and x.line in lines for x in checks)
            st["net_tp"] += net_hit
            verdict = "TP" if hit else "FN"
        else:
            st["safe"] += 1
            st["fp"] += hit
            st["alarm"] += bool(checks)
            st["net_fp"] += net_hit
            st["net_alarm"] += bool(net)
            verdict = "FP" if hit else ("TN*" if checks else "TN")
        if verbose:
            rep = "; ".join(f"L{x.line}:{'/'.join(map(str, sorted(hints(x)))) or '-'}" for x in checks) or "none"
            print(f"{r['file']:16} {r['category']:10} {verdict:4} key L{sorted(lines) or '-'} -> {rep}")
    v, s = st["vuln"], st["safe"]
    pct = lambda a, b: f"{100 * a / b:5.1f}%" if b else "   - "
    print(f"\n{folder}: {v} vulnerable, {s} not vulnerable (pre-scan only, no model)")
    print(f"pre-scan  TPR {pct(st['tp'], v)}  Line {pct(st['line'], v)}  FPR {pct(st['fp'], s)}  "
          f"Alarm {pct(st['alarm'], s)}  Score {100 * ((st['tp'] / v if v else 0) - (st['fp'] / s if s else 0)):5.1f}")
    print(f"net only  TPR {pct(st['net_tp'], v)}               FPR {pct(st['net_fp'], s)}  "
          f"Alarm {pct(st['net_alarm'], s)}  Score {100 * ((st['net_tp'] / v if v else 0) - (st['net_fp'] / s if s else 0)):5.1f}")


if __name__ == "__main__":
    main()
