"""Disposable databases on an explicitly supplied local PostgreSQL test instance."""

import os
import secrets
from urllib.parse import parse_qs, urlsplit, urlunsplit

import psycopg
from psycopg import sql


class TestDatabase:
    """Create an isolated, randomly named database and drop only that database.

    The admin connection must point to a local disposable PostgreSQL instance.
    We never use the application's production DATABASE_URL, mutate the admin
    database schema, or drop a caller-supplied database.
    """

    def __init__(self):
        self.admin_url = os.environ.get("BRIDGE_TEST_DATABASE_URL")
        if not self.admin_url:
            raise RuntimeError(
                "BRIDGE_TEST_DATABASE_URL must point to a disposable local PostgreSQL "
                "instance (see README). Tests never use production DATABASE_URL."
            )
        try:
            parsed = urlsplit(self.admin_url)
            if parsed.scheme not in ("postgres", "postgresql") or parsed.hostname not in (
                "127.0.0.1", "localhost", "::1"
            ):
                raise ValueError
            # libpq accepts query parameters such as hostaddr or service
            # that could otherwise override the literal loopback host above.
            if set(parse_qs(parsed.query, keep_blank_values=True)) - {"sslmode"}:
                raise ValueError
            self.hostaddr = "::1" if parsed.hostname == "::1" else "127.0.0.1"
        except ValueError:
            raise RuntimeError("BRIDGE_TEST_DATABASE_URL must be a local PostgreSQL URL") from None
        self.name = "bridge_test_" + secrets.token_hex(12)
        self.url = urlunsplit(
            (parsed.scheme, parsed.netloc, "/" + self.name, parsed.query, "")
        )
        try:
            with psycopg.connect(self.admin_url, hostaddr=self.hostaddr, connect_timeout=5, autocommit=True) as conn:
                conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(self.name)))
        except psycopg.Error:
            raise RuntimeError(
                "Cannot create disposable test database; check local PostgreSQL "
                "availability and that its test role has CREATEDB"
            ) from None
        self.active = True

    def close(self):
        if self.active:
            with psycopg.connect(self.admin_url, hostaddr=self.hostaddr, connect_timeout=5, autocommit=True) as conn:
                conn.execute(
                    sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(self.name))
                )
            self.active = False
