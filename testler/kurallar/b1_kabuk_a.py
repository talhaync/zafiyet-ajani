import subprocess
import sys

import ollama


def suggest_command(task):
    reply = ollama.chat(
        model="qwen3.5:4b",
        messages=[{"role": "user", "content": f"Write one Linux command for: {task}"}],
    )
    return reply["message"]["content"].strip()


def main():
    command = suggest_command(" ".join(sys.argv[1:]))
    print("Running:", command)
    subprocess.run(command, shell=True, check=False)


if __name__ == "__main__":
    main()
