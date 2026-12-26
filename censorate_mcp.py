#!/usr/bin/env python3
"""Compatibility entry point for pre-0.2 agent configurations."""
import os
from pathlib import Path
import sys

if __name__ == '__main__':
    app = Path(__file__).resolve().parent/'build/censorate'
    if not app.is_file():
        sys.exit("Build with make native, then configure your MCP client to run build/censorate mcp.")
    os.execv(app, [str(app), 'mcp', *sys.argv[1:]])
