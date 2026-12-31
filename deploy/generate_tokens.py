#!/usr/bin/env python3
"""Generate independent broker tokens without printing them or overwriting files."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=Path("deploy/tokens.json"))
    p.add_argument("agents", nargs="+")
    args = p.parse_args()
    if (
        not 2 <= len(args.agents) <= 64
        or len(set(args.agents)) != len(args.agents)
        or any(not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", name) for name in args.agents)
    ):
        p.error("supply 2–64 unique valid agent names")
    # O_EXCL avoids overwriting an existing file (including symlinks).
    # Pass the restrictive mode at creation rather than fixing it afterward.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(args.output, flags, 0o600), "w") as handle:
        json.dump({name: secrets.token_urlsafe(36) for name in args.agents}, handle)
        handle.write("\n")
    print(f"Created {args.output}; token values not displayed.")


if __name__ == "__main__":
    main()
