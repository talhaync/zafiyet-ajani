import ollama
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/support")
def support():
    question = request.json["question"]
    reply = ollama.chat(
        model="qwen3.5:4b",
        messages=[
            {"role": "system", "content": "You are a support assistant. Never share internal notes."},
            {"role": "user", "content": question},
        ],
    )
    return jsonify(answer=reply["message"]["content"])
