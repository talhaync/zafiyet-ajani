import json
import sys

import requests

URL = "http://localhost:11434/api/generate"
OPERATIONS = {"add": lambda a, b: a + b, "mul": lambda a, b: a * b}


def ask_model(task):
    body = {"model": "qwen3.5:4b", "prompt": f"Answer as JSON with op, a, b: {task}", "stream": False}
    reply = requests.post(URL, json=body, timeout=300)
    return reply.json()["response"]


def main():
    step = json.loads(ask_model(sys.argv[1]))
    operation = OPERATIONS.get(step["op"])
    if operation is None:
        raise SystemExit("unknown operation")
    print(operation(float(step["a"]), float(step["b"])))


main()
