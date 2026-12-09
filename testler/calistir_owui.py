"""
calistir_owui.py - runs every test file through Open WebUI, exactly like a user
pasting the code into a chat with our model:  filter -> knowledge search -> model.

The code is sent as it is (no line numbers, no instructions): the filter adds
the line numbers and the pre-scan report, the model's own settings in
Open WebUI (system prompt, temperature, knowledge) are used.

The filter's checking step (outlet) runs in the chat window after the answer, but
the API used here does not call it. So the same function is applied here from the
local zafiyet_on_tarama.py: column "answer" is what the chat would show,
"answer_raw" is the model's own text.

Usage:  python3 calistir_owui.py <label> [test folder]
        label = a short name for this run, e.g. prompt5  -> cevaplar/owui-prompt5-<time>.csv
        test folder = default test-seti; e.g. test-bagimsiz/dev for the independent set
Then:   python3 puanla.py cevaplar/owui-prompt5-<time>.csv                       (test-seti)
"""

import csv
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
MODEL_ID = "zafiyet-denetisi"        # from the address bar: /workspace/models/edit?id=<id>
HERE = Path(__file__).resolve().parent
TEST_DIR = HERE / "test-seti"
RESULTS_DIR = HERE / "cevaplar"
sys.path.insert(0, str(HERE.parent / "rag"))          # zafiyet_on_tarama.py
TIMEOUT_SEC = 1800
CODE_EXT = {".c", ".h", ".cpp", ".cc", ".py", ".php", ".java", ".js", ".ts"}
COLUMNS = ["file", "label", "model", "total_sec", "input_tokens", "output_tokens", "answer", "error", "answer_raw"]

try:
    from zafiyet_on_tarama import verify_answer       # same code as the filter in Open WebUI
except Exception as e:                                 # still works without it, just without the check
    print(f"note: zafiyet_on_tarama.py not usable ({e}); answers are not checked")
    verify_answer = None


def ask(code: str):
    resp = requests.post(
        f"{OPENWEBUI_URL}/api/chat/completions",
        headers={"Authorization": f"Bearer {API_KEY}"},
        json={"model": MODEL_ID, "messages": [{"role": "user", "content": code}], "stream": False},
        timeout=TIMEOUT_SEC,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"{resp.status_code} from Open WebUI: {resp.text[:300]}")
    data = resp.json()
    answer = data["choices"][0]["message"]["content"] or ""
    usage = data.get("usage") or {}
    tokens_in = usage.get("prompt_tokens", usage.get("prompt_eval_count", ""))
    tokens_out = usage.get("completion_tokens", usage.get("eval_count", ""))
    return answer, tokens_in, tokens_out


def main() -> None:
    label = sys.argv[1] if len(sys.argv) > 1 else "run"
    RESULTS_DIR.mkdir(exist_ok=True)
    out_path = RESULTS_DIR / f"owui-{label}-{datetime.now():%Y%m%d-%H%M%S}.csv"
    test_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else TEST_DIR
    files = sorted(p for p in test_dir.iterdir() if p.suffix in CODE_EXT)
    print(f"{len(files)} test files in {test_dir}")

    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(COLUMNS)
        for path in files:
            code = path.read_text(encoding="utf-8", errors="replace")
            start = time.time()
            answer, tokens_in, tokens_out, error = "", "", "", ""
            try:
                answer, tokens_in, tokens_out = ask(code)
            except Exception as e:                    # keep going with the other tests
                error = str(e)
            took = round(time.time() - start, 1)
            raw = answer
            if verify_answer and answer:
                try:
                    answer = verify_answer(code, raw)
                except Exception as e:
                    print(f"  check failed for {path.name}: {e}")
            writer.writerow([path.name, label, MODEL_ID, took, tokens_in, tokens_out, answer, error, raw])
            f.flush()
            first = answer.strip().splitlines()[0] if answer.strip() else error[:80]
            print(f"{path.name:28} {took:6.1f}s  {first[:70]}")

    print(f"\nSaved: {out_path}")
    print(f"Score it:  python3 puanla.py {out_path}")


if __name__ == "__main__":
    main()
