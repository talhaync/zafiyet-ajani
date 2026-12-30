import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("server-helper")


@mcp.tool()
def terminal(command: str, timeout: int = 30) -> str:
    """Run a command on the server and return its output."""
    done = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=timeout)
    return done.stdout + done.stderr


if __name__ == "__main__":
    mcp.run()
