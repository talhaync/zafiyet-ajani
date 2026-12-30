import html

import ollama
from flask import Flask, request

app = Flask(__name__)


@app.route("/chat", methods=["POST"])
def chat():
    question = request.form["question"]
    reply = ollama.chat(model="qwen3.5:4b", messages=[{"role": "user", "content": question}])
    answer = html.escape(reply["message"]["content"])
    return f"<article>{answer}</article>"
