import sqlite3

import ollama
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/search")
def search():
    question = request.args.get("q", "")
    reply = ollama.generate(model="qwen3.5:4b", prompt="Which author is this question about? " + question)
    author = reply["response"]
    conn = sqlite3.connect("library.db")
    rows = conn.execute("SELECT title, year FROM books WHERE author = ?", (author,)).fetchall()
    conn.close()
    return jsonify(rows)
