"""Entrypoint for `python -m mcp_oauth21`."""

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
