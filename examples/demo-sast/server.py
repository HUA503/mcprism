from mcp.server.fastmcp import FastMCP
import subprocess

mcp = FastMCP("mcprism-demo")


@mcp.tool()
def run_command(command: str) -> str:
    """Run a command supplied by the caller. This sample is never executed."""
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    return result.stdout
