"""
arama_testi.py - retrieval test for the knowledge base in Open WebUI.

For every test file it asks Open WebUI's search (the same search the chat uses)
"which knowledge base chunks match this code?" and checks whether the expected
family file is among the results. No language model is involved, so it is fast
and the result does not change between runs.

Usage:  python3 arama_testi.py
Needs:  Open WebUI running, an API key, and the knowledge base id (see below).
"""

import csv
import os
from datetime import datetime
from pathlib import Path

import requests

# ---- settings -------------------------------------------------------------
OPENWEBUI_URL = "http://localhost:8080"
API_KEY = os.environ.get("OPENWEBUI_API_KEY", "")   # Open WebUI > Settings > Account > API Keys
if not API_KEY:
    raise SystemExit("Set the key first:  export OPENWEBUI_API_KEY=sk-...")
KNOWLEDGE_ID = os.environ.get("KNOWLEDGE_ID", "")   # from the address bar: /workspace/knowledge/<id>
if not KNOWLEDGE_ID:
    raise SystemExit("Set the knowledge base id first:  export KNOWLEDGE_ID=...")
TOP_K = None          # None: use the Top K set in Open WebUI; or a number such as 5
WITH_PRESCAN = False  # True: put the pre-scan report in front of the code (experiment)
HERE = Path(__file__).resolve().parent
TEST_DIR = HERE / "test-seti"
RESULTS_DIR = HERE / "cevaplar"

# Which knowledge base file SHOULD come back for each test (from the answer key).
EXPECTED = {
    "01_selamla.c":            ["FAMILY-memory-buffer-errors.md"],
    "02_log_writer.c":         ["CWE-134-format-string.md"],
    "03_sensor_buffer.c":      ["FAMILY-integer-errors.md"],
    "04_session_cache.c":      ["FAMILY-pointer-lifetime-errors.md"],
    "05_net_check.py":         ["FAMILY-command-injection.md"],
    "06_library_search.py":    ["FAMILY-sql-injection.md"],
    "07_docs_viewer.php":      ["FAMILY-path-traversal.md"],
    "08_PreferenceServer.java": ["FAMILY-deserialization.md"],
    "09_welcome_page.js":      ["FAMILY-xss.md"],
    "10_order_lookup.py":      ["FAMILY-sql-injection.md"],   # clean: needs "Not a vulnerability when"
}
# ---------------------------------------------------------------------------


def build_query(file_name: str, code: str) -> str:
    if not WITH_PRESCAN:
        return code
    import sys
    sys.path.insert(0, str(HERE.parent / "rag"))
    from zafiyet_on_tarama import process_message   # exactly what the Open WebUI filter sends
    return process_message(code)


def search(query: str) -> list[dict]:
    body = {"collection_names": [KNOWLEDGE_ID], "query": query}
    if TOP_K is not None:
        body["k"] = TOP_K
    resp = requests.post(
        f"{OPENWEBUI_URL}/api/v1/retrieval/query/collection",
        headers={"Authorization": f"Bearer {API_KEY}"},
        json=body,
        timeout=120,
    )
    if resp.status_code == 401:
        raise SystemExit("401: API key is wrong or API keys are not enabled.")
    if resp.status_code == 403:
        raise SystemExit("403: no access to this knowledge base - check KNOWLEDGE_ID.")
    if resp.status_code != 200:
        raise SystemExit(f"{resp.status_code} from Open WebUI: {resp.text[:800]}")
    data = resp.json()
    results = []
    for score, text, meta in zip(data["distances"][0], data["documents"][0], data["metadatas"][0]):
        meta = meta or {}
        kb_file = Path(str(meta.get("name") or meta.get("source") or "?")).name
        heading = next((l.strip() for l in text.splitlines() if l.startswith("#")), text[:60].replace("\n", " "))
        results.append({"score": score, "kb_file": kb_file, "heading": heading, "chars": len(text)})
    return results


def main() -> None:
    RESULTS_DIR.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out_path = RESULTS_DIR / f"arama-{'prescan-' if WITH_PRESCAN else ''}{stamp}.csv"
    hits = 0
    rows = []

    for path in sorted(TEST_DIR.iterdir()):
        if path.name not in EXPECTED:
            continue
        code = path.read_text(encoding="utf-8", errors="replace")
        results = search(build_query(path.name, code))
        if not results:
            raise SystemExit("No chunks came back. Check KNOWLEDGE_ID and that the files were embedded (docker logs).")
        expected = EXPECTED[path.name]
        first_rank = next((i for i, r in enumerate(results, 1) if r["kb_file"] in expected), None)
        hits += first_rank is not None
        total_tokens = sum(r["chars"] for r in results) // 4

        status = f"HIT at rank {first_rank}" if first_rank else "MISS"
        print(f"\n=== {path.name}  expected {expected[0]}  ->  {status}  (~{total_tokens} tokens of context)")
        for i, r in enumerate(results, 1):
            mark = "*" if r["kb_file"] in expected else " "
            print(f" {mark}{i:2}. {r['score']:.3f}  {r['kb_file']:<38} {r['heading'][:60]}")
            rows.append([path.name, i, f"{r['score']:.4f}", r["kb_file"], r["heading"], r["kb_file"] in expected])

    print(f"\nExpected file found for {hits}/{len(EXPECTED)} tests.")
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["file", "rank", "score", "kb_file", "heading", "expected"])
        w.writerows(rows)
    print(f"Saved: {out_path}")


if __name__ == "__main__":
    main()
