"""
dayaniklilik_calistir.py - robustness tests: long files, two files in one message, Turkish text
around the code, code without a ``` block, CRLF, languages the pre-scan does not know, a question
with no code, and files uploaded with the paper-clip button (done here through the same API).

Every case goes through Open WebUI exactly like the chat: filter -> knowledge -> model. The answer
check (filter outlet) is applied here from zafiyet_on_tarama.py, like calistir_owui.py does.

Run from the testler folder:
    python3 dayaniklilik/dayaniklilik_calistir.py              all cases
    python3 dayaniklilik/dayaniklilik_calistir.py U- Y-        only cases whose id starts with these
Writes: dayaniklilik_sonuc.txt (send this back) and cevaplar/dayaniklilik-<time>.csv
"""

import csv
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

import requests

OPENWEBUI_URL = "http://localhost:8080"
API_KEY = os.environ.get("OPENWEBUI_API_KEY", "")   # Open WebUI > Settings > Account > API Keys
if not API_KEY:
    raise SystemExit("Set the key first:  export OPENWEBUI_API_KEY=sk-...")
MODEL_ID = "zafiyet-denetisi"
NUM_CTX = 16384                      # must match the model's Context Length in Open WebUI
ROOM = max(3000, int((NUM_CTX - 5900) * 2.8))
TIMEOUT_SEC = 1800
PACK = Path(__file__).resolve().parent
HEADERS = {"Authorization": f"Bearer {API_KEY}"}

sys.path.insert(0, str(PACK.parent.parent / "rag"))     # zafiyet_on_tarama.py
from zafiyet_on_tarama import verify_answer, process_message, parse_answer   # noqa: E402
try:
    from zafiyet_on_tarama import TAG_BY_EXT                                    # v6 and later
    NEW_FILTER = True
except ImportError:
    TAG_BY_EXT, NEW_FILTER = {}, False


def upload(path: Path):
    """Uploads a file like the paper-clip button. Returns (file id, status text)."""
    r = requests.post(f"{OPENWEBUI_URL}/api/v1/files/", headers=HEADERS,
                      files={"file": (path.name, path.read_bytes(), "text/plain")}, timeout=300)
    if r.status_code != 200:
        raise RuntimeError(f"upload: {r.status_code} {r.text[:200]}")
    fid = r.json()["id"]
    status = "unknown"
    for _ in range(90):                         # newer versions process the file in the background
        s = requests.get(f"{OPENWEBUI_URL}/api/v1/files/{fid}/process/status", headers=HEADERS, timeout=30)
        if s.status_code != 200:
            time.sleep(5)
            status = f"no status endpoint ({s.status_code}), waited 5 s"
            break
        status = (s.json() or {}).get("status", "unknown")
        if status in ("completed", "failed"):
            break
        time.sleep(1)
    return fid, status


def delete_file(fid: str):
    try:
        requests.delete(f"{OPENWEBUI_URL}/api/v1/files/{fid}", headers=HEADERS, timeout=30)
    except Exception:
        pass


def ask(message: str, file_id: str | None = None):
    body = {"model": MODEL_ID, "messages": [{"role": "user", "content": message}], "stream": False}
    if file_id:
        body["files"] = [{"type": "file", "id": file_id}]
    r = requests.post(f"{OPENWEBUI_URL}/api/chat/completions", headers=HEADERS, json=body, timeout=TIMEOUT_SEC)
    if r.status_code != 200:
        raise RuntimeError(f"{r.status_code} from Open WebUI: {r.text[:300]}")
    data = r.json()
    answer = data["choices"][0]["message"]["content"] or ""
    usage = data.get("usage") or {}
    sources = []
    for s in data.get("sources") or []:
        src = s.get("source") or {}
        sources.append(str(src.get("name") or src.get("id") or "?"))
    return (answer, usage.get("prompt_tokens", usage.get("prompt_eval_count", "")),
            usage.get("completion_tokens", usage.get("eval_count", "")), sources)


def judge(case: dict, blocks: list) -> tuple[str, str]:
    """(status, detail) for one case."""
    found = [(b["line"], b["cwe"]) for b in blocks]
    if case.get("manual"):
        return "ELLE BAK", ""
    if case.get("clean"):
        return ("GECTI (temiz)", "") if not found else ("YANLIS ALARM", f"{len(found)} bulgu")
    levels, used = [], set()
    for t in case["targets"]:
        cw = set(t["cwes"])
        exact = [f for f in found if f[0] in t["lines"] and f[1] in cw]
        near = [f for f in found if f[1] in cw and min(abs(f[0] - l) for l in t["lines"]) <= 2]
        anyl = [f for f in found if f[1] in cw]
        hit = exact or near or anyl
        used.update(hit)
        levels.append(3 if exact else 2 if near else 1 if anyl else 0)
    extra = len([f for f in found if f not in used])
    worst = min(levels)
    status = {3: "GECTI", 2: "SATIR KAYMIS (+-2)", 1: "TUR DOGRU, SATIR YANLIS", 0: "KACIRDI"}[worst]
    if worst == 0 and max(levels) > 0:
        status = f"YARIM ({sum(l > 0 for l in levels)}/{len(levels)})"
    return status, (f"{extra} ek bulgu" if extra else "")


def main():
    only = sys.argv[1:]
    cases = json.loads((PACK / "vakalar.json").read_text(encoding="utf-8"))
    if only:
        cases = [c for c in cases if any(c["id"].startswith(o) for o in only)]
    Path("cevaplar").mkdir(exist_ok=True)
    stamp = f"{datetime.now():%Y%m%d-%H%M%S}"
    csv_path = Path("cevaplar") / f"dayaniklilik-{stamp}.csv"
    rows = []
    print(f"{len(cases)} cases, model {MODEL_ID}")
    for c in cases:
        message = (PACK / c["message"]).read_bytes().decode("utf-8") if c.get("message") else ""
        try:                                     # what the filter makes of it (for size)
            sent = process_message(message, max_chars=ROOM)
        except TypeError:
            sent = process_message(message)
        fid, up_status, error = None, "", ""
        answer = raw = ""
        tok_in = tok_out = ""
        sources = []
        start = time.time()
        try:
            if c.get("upload"):
                fid, up_status = upload(PACK / c["upload"])
            raw, tok_in, tok_out, sources = ask(message, fid)
            checked_text = message
            if c.get("upload") and NEW_FILTER:          # v6 filter puts the uploaded code into the message
                path = PACK / c["upload"]
                tag = TAG_BY_EXT.get(path.suffix.lower(), "")
                checked_text = message.rstrip() + f"\n\n{path.name}:\n```{tag}\n" + \
                    path.read_text(encoding="utf-8").rstrip() + "\n```"
            answer = verify_answer(checked_text, raw)
        except Exception as e:
            error = str(e)
        finally:
            if fid:
                delete_file(fid)
        took = round(time.time() - start, 1)
        blocks = parse_answer(answer) if answer else []
        status, detail = ("HATA", error[:120]) if error else judge(c, blocks)
        full = ""
        try:
            full = "  <-- BAGLAM DOLU (kirpilmis olabilir)" if tok_in != "" and int(tok_in) >= NUM_CTX - 500 else ""
        except (TypeError, ValueError):
            pass
        row = {"id": c["id"], "title": c["title"], "status": status, "detail": detail, "sec": took,
               "tokens_in": tok_in, "tokens_out": tok_out, "chars_sent": len(sent),
               "reported": ", ".join(f"L{b['line']}:CWE-{b['cwe']}" for b in blocks) or "none",
               "upload_status": up_status, "sources": "; ".join(sources), "error": error,
               "answer": answer, "answer_raw": raw, "full": full}
        rows.append(row)
        print(f"{c['id']:16} {took:6.1f}s  in={str(tok_in):>5}  {status:24} {row['reported'][:60]}{full}")

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    by_id = {c["id"]: c for c in cases}
    out = [f"Dayaniklilik testi {stamp}  model={MODEL_ID}  num_ctx={NUM_CTX}", ""]
    out.append(f"{'vaka':16} {'durum':24} {'sn':>6} {'in_tok':>6} {'out':>5} {'gonderilen_kar':>14}  bulunan")
    for r in rows:
        out.append(f"{r['id']:16} {r['status']:24} {r['sec']:6} {str(r['tokens_in']):>6} {str(r['tokens_out']):>5} "
                   f"{r['chars_sent']:>14}  {r['reported'][:70]}{r['full']}")
    out.append("")
    for r in rows:
        c = by_id[r["id"]]
        want = "; ".join(f"{t['name']} satir {t['lines']} CWE {t['cwes']}" for t in c["targets"]) \
            or ("acik yok" if c.get("clean") else "elle bakilacak")
        out += ["=" * 78, f"{r['id']}  {r['title']}", f"beklenen: {want}" + (f"   ({c['note']})" if c.get("note") else ""),
                f"durum: {r['status']} {r['detail']}   sure {r['sec']} sn   tokens in/out {r['tokens_in']}/{r['tokens_out']}"
                f"   filtre sonrasi mesaj {r['chars_sent']} karakter{r['full']}"]
        if r["upload_status"] or r["sources"]:
            out.append(f"yukleme: {r['upload_status']}   kaynaklar: {r['sources'] or '-'}")
        if r["error"]:
            out.append(f"HATA: {r['error']}")
        out += ["--- cevap (kontrol sonrasi):", (r["answer"] or "")[:3000]]
        if r["answer_raw"] and r["answer_raw"].strip() != (r["answer"] or "").strip():
            out += ["--- modelin ham cevabi:", r["answer_raw"][:3000]]
        out.append("")
    Path("dayaniklilik_sonuc.txt").write_text("\n".join(out), encoding="utf-8")
    print(f"\nKaydedildi: dayaniklilik_sonuc.txt  ve  {csv_path}")


if __name__ == "__main__":
    main()
