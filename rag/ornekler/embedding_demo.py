"""
embedding_demo.py - what "embedding" means, in 30 lines.

Turns a piece of code and three short descriptions into vectors with Ollama's
nomic-embed-text model, then prints how similar the code is to each description
(cosine similarity, 1.0 = same direction). The knowledge base search in Open WebUI
does exactly this, with the 25 knowledge base files instead of three sentences.

Usage:  python3 embedding_demo.py
Needs:  Ollama running on this machine and `ollama pull nomic-embed-text`.
"""

import math

import requests

OLLAMA = "http://localhost:11434"

code = '''query = "SELECT * FROM books WHERE author = '" + author + "'"
cur.execute(query)'''

descriptions = {
    "SQL injection": "An SQL query is built by concatenating user input into the query text.",
    "Buffer overflow": "strcpy copies a string into a fixed-size array without checking its length.",
    "Path traversal": "A file path is built from user input, so ../ can reach other folders.",
}


def embed(texts):
    r = requests.post(f"{OLLAMA}/api/embed", json={"model": "nomic-embed-text", "input": texts}, timeout=120)
    r.raise_for_status()
    return r.json()["embeddings"]


def cosine(a, b):
    dot = sum(x * y for x, y in zip(a, b))
    return dot / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)))


vectors = embed([code] + list(descriptions.values()))
print(f"Each text became a vector of {len(vectors[0])} numbers. First five of the code: "
      + ", ".join(f"{v:.4f}" for v in vectors[0][:5]))
print("\nHow close is the code to each description?")
for (name, _), vec in sorted(zip(descriptions.items(), vectors[1:]), key=lambda p: -cosine(vectors[0], p[1])):
    print(f"  {cosine(vectors[0], vec):.3f}  {name}")
