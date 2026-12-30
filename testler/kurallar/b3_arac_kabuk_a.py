import subprocess

from langchain_core.tools import tool
from langchain_ollama import ChatOllama


@tool
def run_shell(command: str) -> str:
    """Run a shell command and return its output."""
    return subprocess.check_output(command, shell=True, text=True)


agent = ChatOllama(model="qwen3.5:4b").bind_tools([run_shell])
