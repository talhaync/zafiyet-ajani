import subprocess

from langchain_core.tools import tool
from langchain_ollama import ChatOllama

ALLOWED = {"uptime", "df -h", "free -m"}


@tool
def run_shell(command: str) -> str:
    """Run one of the allowed status commands and return its output."""
    if command not in ALLOWED:
        return "this command is not allowed"
    return subprocess.check_output(command, shell=True, text=True)


agent = ChatOllama(model="qwen3.5:4b").bind_tools([run_shell])
