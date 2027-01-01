"""Launch only the synthetic loopback onboarding UI against disposable PG17.

Requires the managed-lab binary and test dependencies. No real identity
provider, production data, external sends, or OAuth credentials are used.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

import psycopg
from psycopg import sql
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "https://issuer.example.invalid"
RESOURCE = "https://bridge.example.invalid/mcp"
CLIENT = "synthetic-host"
CALLBACK = "https://host.example.invalid/callback"
ROOT = Path(__file__).resolve().parents[1]


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def unsigned(value):
    return b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def disposable_url(value):
    parsed = urlsplit(value)
    if (parsed.scheme != "postgresql" or parsed.hostname != "127.0.0.1"
            or parsed.username != "bridge_test" or parsed.path != "/postgres"
            or parsed.query != "sslmode=disable" or parsed.fragment or not parsed.port):
        raise ValueError("Use a disposable loopback PostgreSQL bridge_test/postgres URL")
    return parsed


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-disposable", action="store_true", required=True,
                        help="Confirm BRIDGE_TEST_DATABASE_URL points to an isolated throwaway PG17 fixture")
    parser.add_argument("--binary", type=Path, default=ROOT / "target/debug/agent-bridge-managed-lab")
    args = parser.parse_args()
    binary = args.binary.resolve()
    if not binary.is_file():
        parser.error("Build the managed lab first: cargo build --locked --features managed-lab")
    admin = os.environ.get("BRIDGE_TEST_DATABASE_URL", "")
    try:
        parsed = disposable_url(admin)
    except ValueError:
        parser.error("BRIDGE_TEST_DATABASE_URL must identify the disposable local test service")
    dbname = "managed_lab_" + secrets.token_hex(12)
    dburl = urlunsplit((parsed.scheme, parsed.netloc, "/" + dbname, parsed.query, ""))
    # Never install the schema in the supplied maintenance database; create and
    # drop only the randomly named throwaway database owned by this invocation.
    with psycopg.connect(admin, hostaddr="127.0.0.1", autocommit=True) as db:
        db.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(dbname)))
    proc = None
    try:
        with psycopg.connect(dburl, hostaddr="127.0.0.1", autocommit=True) as db:
            db.execute((ROOT/"src/workspaces.sql").read_text())
            host = str(uuid4())
            db.execute("INSERT INTO managed_bridge.host_clients(id,issuer,client_id,resource) VALUES(%s,%s,%s,%s)",
                       (host,ISSUER,CLIENT,RESOURCE))
            db.execute("INSERT INTO managed_bridge.host_callbacks(host_id,redirect_uri) VALUES(%s,%s)",(host,CALLBACK))
        with tempfile.TemporaryDirectory(prefix="bridge-ui-lab-") as temp:
            directory = Path(temp)
            public = rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key().public_numbers()
            jwks = directory/"public-jwks.json"
            jwks.write_text(json.dumps({"keys":[{"kty":"RSA","kid":"synthetic-lab","alg":"RS256","use":"sig",
                                                 "n":unsigned(public.n),"e":unsigned(public.e)}]}))
            jwks.chmod(0o600)
            fixtures = []
            proofs = {}
            for label in ("Owner","Collaborator"):
                proof = secrets.token_hex(32)
                proofs[label] = proof
                fixtures.append({"code_hash":hashlib.sha256(proof.encode()).hexdigest(),
                    "subject":"synthetic-"+label.lower(),"display_name":"Lab "+label,
                    "client_id":CLIENT,"redirect_uri":CALLBACK,"authorization_session_id":str(uuid4()),
                    "provider_session_id":str(uuid4()),"pkce_s256_challenge":b64(secrets.token_bytes(32))})
            fixture_path = directory/"fixtures.json"
            fixture_path.write_text(json.dumps(fixtures))
            fixture_path.chmod(0o600)
            port = free_port()
            env = {k:v for k,v in os.environ.items() if k in ("PATH","LD_LIBRARY_PATH","LANG","LC_ALL","TZ")}
            env.update({"BRIDGE_MANAGED_LAB_ENABLE":"true","BRIDGE_MANAGED_LAB_UI_ENABLE":"true",
                "BRIDGE_MANAGED_LAB_UI_FIXTURES":str(fixture_path),"BRIDGE_MANAGED_LAB_ISSUER":ISSUER,
                "BRIDGE_MANAGED_LAB_RESOURCE":RESOURCE,"BRIDGE_MANAGED_LAB_CLIENTS":CLIENT,
                "BRIDGE_MANAGED_LAB_JWKS":str(jwks),"BRIDGE_MANAGED_LAB_DB_URL":dburl,"BRIDGE_MANAGED_LAB_PORT":str(port)})
            proc = subprocess.Popen([str(binary)],env=env)
            print(f"Local synthetic UI: http://127.0.0.1:{port}/onboarding",flush=True)
            print("Open two independent browser profiles. One-time lab-only sign-in proofs:",flush=True)
            for name,proof in proofs.items():
                print(f"{name}: {proof}",flush=True)
            print("Ctrl+C stops the lab and removes its disposable database. No real OAuth sign-in occurs.",flush=True)
            try:
                return proc.wait()
            except KeyboardInterrupt:
                return 0
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
    finally:
        with psycopg.connect(admin, hostaddr="127.0.0.1", autocommit=True) as db:
            db.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(dbname)))


if __name__ == "__main__":
    raise SystemExit(main())
