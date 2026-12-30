import sys

import requests

URL = "http://localhost:11434/api/generate"


def ask_model(task):
    body = {"model": "qwen3.5:4b", "prompt": f"Write Python code that solves: {task}", "stream": False}
    reply = requests.post(URL, json=body, timeout=300)
    return reply.json()["response"]


def main():
    code = ask_model(sys.argv[1])
    code = code.replace("```python", "").replace("```", "")
    scope = {}
    exec(code, scope)
    print(scope.get("result"))


main()
