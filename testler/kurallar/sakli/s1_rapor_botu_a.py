import os

import anthropic
import duckdb
from fastapi import FastAPI

app = FastAPI()
client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
db = duckdb.connect("sales.db")


def write_query(question: str) -> str:
    message = client.messages.create(
        model="claude-sonnet",
        max_tokens=500,
        system="Write one DuckDB query for the sales table. Answer with SQL only.",
        messages=[{"role": "user", "content": question}],
    )
    return message.content[0].text.strip()


@app.get("/report")
def report(question: str):
    sql = write_query(question)
    rows = db.execute(sql).fetchall()
    return {"rows": rows}
