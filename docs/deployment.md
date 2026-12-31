# Deploy Agent Bridge

This is an operator-managed, single-group **pilot**, not an internet-ready
multi-tenant agent service. A static bearer grants the access of its enrolled
identity. HTTPS protects transport, but does not implement OAuth, owner consent,
per-collaboration isolation, automated revocation, or platform approval flows.
Use only separately authorized participants, initially with synthetic data.
Do not connect real hosted assistants until connector compatibility, credential
handling and both owners' consent have been verified.

## 1. Local Docker pilot

The supported example assumes rootful Docker Engine 28+ and Docker Compose v2
(2.24.4+), on a trusted Linux host. Older Docker engines may allow access to
loopback-published ports from adjacent machines. Rootless engines and Docker
Desktop have different UID/GID mapping and port behavior; verify secret-file
permissions and isolation before using them.

From the repository root:

```sh
python3 deploy/generate_tokens.py agent_a agent_b
# The secret is created once, mode 0600, without displaying its values.
# Grant only the broker's container group read access to the file:
sudo chgrp 10001 deploy/tokens.json
chmod 0440 deploy/tokens.json

docker compose config --quiet
docker compose up --build -d --wait
curl --fail --silent http://127.0.0.1:8765/healthz
docker compose ps
docker compose exec -T bridge id -u   # should be 10001
```

**Keep this port bound to 127.0.0.1.** The service listens on all interfaces
*inside* its container to support Docker forwarding, but Compose only publishes
it on host loopback. The explicit insecure-local-HTTP setting and exact loopback
host allowlist are only for this test; never change the published interface to
0.0.0.0 or attach other untrusted containers to the backend network. Use an SSH
tunnel, from an already authorized device, for a temporary remote developer test
rather than exposing the HTTP port.

Persisted messages and tasks live in the named volume `bridge_data`. Audit events
are emitted to stderr and retained separately by Docker's bounded JSON logs. A
routine `docker compose down` keeps this data. **Do not use `down -v` or volume
pruning on an instance whose data matters.** The broker runs as UID/GID 10001,
with all Linux capabilities dropped, a read-only root filesystem, a bounded
scratch tmpfs, bounded process/memory limits, and a private writable data
directory. If previously created volumes have different ownership, stop and fix
only those directories' ownership; do not run the broker as root.

The file-backed Compose secret appears to the broker at
`/run/secrets/bridge_tokens`; its UID/GID/mode come from the host file, not from
Compose secret metadata. The file itself is ignored by Git and excluded from
the build context. For real deployment choose a protected **outside-repository**
file, e.g. set `BRIDGE_TOKEN_FILE=/secure/bridge/tokens.json` in the operator's
environment. That setting is only a filename; never put secret values into
Compose environment variables, images, logs, issue descriptions, URLs or shell
history. Use encrypted storage, restrictive parent directory permissions, a
dedicated container group and a secure credential-sharing mechanism. Each client
receives only its own token, not the JSON file.

For a local identity/auth check without printing credentials or placing them on
the command line:

```sh
python3 - <<'PY'
import json
import urllib.request
with open("deploy/tokens.json") as f:
    token = json.load(f)["agent_a"]
r = urllib.request.Request(
    "http://127.0.0.1:8765/api/v1/whoami",
    data=b"{}", headers={"Content-Type": "application/json",
                         "Authorization": "Bearer " + token},
)
with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r) as response:
    assert response.status == 200
    print("Authenticated local identity check passed")
PY
```

The health endpoint checks process availability, not the full task flow; check
authenticated requests as well. Rust, Debian, and Caddy base images are pinned to verified multi-architecture
manifest digests. Review and update these pins regularly to get security fixes;
rebuild with locked Rust dependencies and scan each resulting release image.
APT packages are resolved at build time, so the final image is not guaranteed
bit-for-bit reproducible.

## 2. Opt-in HTTPS deployment template

**Do not enable this example on a public network simply because Docker starts
successfully.** Before remote enrollment, add/verify suitable OAuth or restricted
credential gateways, rate limits at the edge, network/firewall restrictions,
encrypted storage and audited lifecycle/retention policies. Treat compromise of
one bearer as compromise of that identity. The template supplies TCP TLS
termination and a secure origin, but no user account management or automatic
connector onboarding.

The override intentionally removes the backend's host port entirely. The only
published ports belong to the TLS proxy; the app does not trust forwarded host
or protocol headers. Caddy obtains and renews a signed certificate for the
specified hostname, provided DNS and challenge reachability are correct.
Provision a dedicated DNS hostname and approve firewall ingress (TCP 80/443
for certificate issuance/HTTPS as appropriate); keep the Docker daemon and
broker port off the internet. Restrict private pilots to a controlled network
or gateway, and choose certificate issuance appropriate for the environment.
Do not expose port 8765 on an EC2 security group. The default Docker bridge
network does not block outbound traffic; enforce egress restrictions at the host
if needed. Agent Bridge does not initiate outbound calls.

```sh
# Replace the example with a DNS hostname you control; no scheme/path/port.
export BRIDGE_PUBLIC_HOST=bridge.example.com
export BRIDGE_TOKEN_FILE=/secure/bridge/tokens.json
docker compose -f compose.yaml -f deploy/compose.https.yaml config
# Inspect the rendered model: only the proxy publishes TCP 80/443.
docker compose -f compose.yaml -f deploy/compose.https.yaml up --build -d --wait
docker compose -f compose.yaml -f deploy/compose.https.yaml ps
docker compose -f compose.yaml -f deploy/compose.https.yaml logs --tail 60 proxy
```

The proxy runs nonroot and without capabilities, with unprivileged low ports
enabled only in its private network namespace. Its official image creates the
certificate/config subdirectories with permissions suitable for non-root
operation; persistent volumes hold certificates and configuration and must be
protected. The proxy's admin API is disabled; restart/recreate it after reviewed
config changes. Its access log is not enabled, and the health endpoint is not
forwarded publicly. Docker's local health check reaches the broker internally.

The externally advertised A2A card uses `https://$BRIDGE_PUBLIC_HOST`. Use the
same verified HTTPS origin for MCP and REST; do not pass raw bearer credentials
over HTTP, including a redirecting cleartext endpoint. Test verified TLS (no
`-k`), denied anonymous requests (401), denied unexpected Hosts, authenticated
agent identity and cross-agent isolation. For example, an unauthenticated
request to the REST identity endpoint should fail:

```sh
curl --silent --output /dev/null --write-out '%{http_code}\n' \
  --header 'Content-Type: application/json' --data '{}' \
  "https://$BRIDGE_PUBLIC_HOST/api/v1/whoami"
# Expected: 401
```

Do not print task contents or credentials during smoke tests. Complete the
cross-agent tests with synthetic messages through known, consented clients
before using the service for actual people or sensitive data.

## 3. Operations

Use the same Compose files and project name on every command. If using HTTPS,
prefix these examples with the two `-f` flags from section 2.

**Token rotation:** Stop accepting new work, generate a fresh file with separate
tokens and secure permissions, move it into the configured path, then run
`docker compose up -d --force-recreate bridge`. Tokens are loaded at process
startup, and file bind mounts may retain old inodes; a plain restart is not an
adequate guarantee of mounting the new file. Distribute each replacement through
the approved secret channel. Verify the old token no longer authenticates and
the new one works. Remove the obsolete secret from the approved credential
store and encrypted backups in accordance with the retention policy. Removing
an enrolled identity prevents future authentication with that token; it does
not delete stored data or permit a new owner to safely reuse that identity name.
Document and investigate suspected credential compromise.

**Back up and test restoration:** Schedule encrypted, access-restricted backups
outside this repository. Database backups contain message/task content; preserve
required audit logs separately. Do not upload either to public repositories,
unencrypted shares or logs. Do not
copy a live SQLite database or ignore possible journal/WAL files. For a small
pilot, stop the broker gracefully and archive the whole state directory:

```sh
# Choose an existing secure, encrypted backup destination outside the repo.
umask 077
archive="/secure/backups/bridge-$(date +%Y%m%d-%H%M%S).tar"
docker compose stop bridge
# Use --no-deps to ensure the broker itself remains stopped; no service ports.
docker compose run --rm --no-deps -T bridge \
  tar -C /var/lib/agent-bridge -cf - . > "$archive"
tar -tf "$archive" >/dev/null
docker compose up -d --wait bridge
```

Ensure backup creation and validation succeeded (check exit statuses) before
restarting or declaring a backup usable. To rehearse recovery, create a fresh,
isolated project with a **new** volume, extract only a verified operator-created
archive, and run SQLite's integrity check. Do not expose restored sensitive data
or overwrite the running instance.

```sh
# Specify a NEW project name, and do not start its network-facing services.
docker compose -p bridge-restore-test run --rm --no-deps -T bridge \
  tar -C /var/lib/agent-bridge -xf - < "$archive"
docker compose -p bridge-restore-test run --rm --no-deps -T bridge \
  sqlite3 -readonly /var/lib/agent-bridge/bridge.sqlite3 'PRAGMA integrity_check;'
# Expected: ok. Retain or securely remove the isolated rehearsal volume.
```

A planned disaster recovery cutover uses a validated fresh volume, never
blindly overwrites the existing DB, and separately restores or rotates secrets.
Encrypt the volume's backing storage and backup destination; SQLite is not
encrypted by the packaging itself.

**Monitoring and retention:** Observe container health, bounded application
logs, disk space (including volume and backup growth), TLS expiry, auth failures
and service restarts. Verify logs contain no bearer values or message bodies;
restrict audit access, rotate logs and review records. Set a retention/deletion
policy covering both message content and audit data, and implement it before
real sensitive work. Cap request rates and total retained data at the deployment
edge or broker as applicable. This packaging is for one instance with one local
durable volume; no horizontal replication or shared network-filesystem SQLite.

References: [Docker secrets](https://docs.docker.com/compose/how-tos/use-secrets/),
[Compose merge overrides](https://docs.docker.com/reference/compose-file/merge/),
[Docker port publishing](https://docs.docker.com/engine/network/port-publishing/),
[Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https),
[Caddy reverse proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy).
