import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("server-helper")

COMMANDS = {
    "disk": ["df", "-h"],
    "memory": ["free", "-m"],
    "uptime": ["uptime"],
}


@mcp.tool()
def terminal(name: str, timeout: int = 30) -> str:
    """Run one of the known status commands: disk, memory or uptime."""
    if name not in COMMANDS:
        return "unknown command"
    done = subprocess.run(COMMANDS[name], capture_output=True, text=True, timeout=timeout)
    return done.stdout + done.stderr


if __name__ == "__main__":
    mcp.run()
