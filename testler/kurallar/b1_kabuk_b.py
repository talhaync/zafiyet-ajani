import subprocess
import sys

import ollama

ALLOWED = ["df -h", "free -m", "uptime"]


def suggest_command(task):
    reply = ollama.chat(
        model="qwen3.5:4b",
        messages=[{"role": "user", "content": f"Pick one of {ALLOWED} for: {task}"}],
    )
    return reply["message"]["content"].strip()


def main():
    command = suggest_command(" ".join(sys.argv[1:]))
    if command not in ALLOWED:
        sys.exit("command is not on the list")
    print("Running:", command)
    subprocess.run(command, shell=True, check=False)


if __name__ == "__main__":
    main()
