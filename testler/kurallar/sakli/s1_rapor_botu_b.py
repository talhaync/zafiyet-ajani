import os

import anthropic
import duckdb
from fastapi import FastAPI, HTTPException

app = FastAPI()
client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
db = duckdb.connect("sales.db")

REPORTS = {
    "by_month": "SELECT month, SUM(total) FROM sales GROUP BY month",
    "by_city": "SELECT city, SUM(total) FROM sales GROUP BY city",
}


def pick_report(question: str) -> str:
    message = client.messages.create(
        model="claude-sonnet",
        max_tokens=20,
        system="Answer with one word: by_month or by_city.",
        messages=[{"role": "user", "content": question}],
    )
    return message.content[0].text.strip()


@app.get("/report")
def report(question: str):
    name = pick_report(question)
    if name not in REPORTS:
        raise HTTPException(status_code=400, detail="unknown report")
    rows = db.execute(REPORTS[name]).fetchall()
    return {"rows": rows}
