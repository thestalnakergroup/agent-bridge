#!/usr/bin/env python3
"""Generate disposable credentials for the local PostgreSQL Compose pilot."""
import argparse
import os
from pathlib import Path
import secrets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("secrets"))
    args = parser.parse_args()
    directory = args.output
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Reject symlink output directories and directories accessible to other users.
    # Keep this local-only generator away from the production secret store.
    if directory.is_symlink() or directory.stat().st_mode & 0o077:
        parser.error("output must be a private directory (0700), not a symlink")
    admin, app = secrets.token_urlsafe(36), secrets.token_urlsafe(36)
    values = {
        "pg-admin-password": admin,
        "pg-app-password": app,
        "database-url": f"postgresql://bridge_app:{app}@db:5432/agent_bridge?sslmode=disable",
    }
    paths = [directory / name for name in values]
    if any(path.exists() or path.is_symlink() for path in paths):
        parser.error("credentials already exist; never overwrite a live database password")
    written = []
    try:
        for name, value in values.items():
            path = directory / name
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            written.append(path)
            with os.fdopen(fd, "w") as handle:
                handle.write(value + "\n")
    except Exception:
        for path in written:
            path.unlink(missing_ok=True)
        raise
    print(f"Created {len(written)} credential files in {directory}; values not displayed.")


if __name__ == "__main__":
    main()
