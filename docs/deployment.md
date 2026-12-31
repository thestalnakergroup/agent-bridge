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

# Disposable local development database only (not Aurora credentials).
python3 deploy/generate_database_secrets.py
sudo chgrp 999 secrets/pg-admin-password secrets/pg-app-password
chmod 0440 secrets/pg-admin-password secrets/pg-app-password
sudo chgrp 10001 secrets/database-url
chmod 0440 secrets/database-url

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

Persisted messages and tasks live in PostgreSQL's named volume
`postgres_data`; the broker has no local database volume. The official PostgreSQL
image initializes as a privileged bootstrap role and starts as its nonroot
postgres user. The broker connects as a separate, non-superuser role
`bridge_app` which can create and maintain its schema but cannot create
databases/roles. Initialization runs only for a fresh volume, so regenerating
credentials will not rotate an existing role. The database is on a separate
internal Docker network with no published ports; local Compose explicitly allows
non-TLS DB connections only to its local pilot database host.

Audit events are emitted to stderr and retained separately by Docker's bounded
JSON logs. A routine `docker compose down` keeps this data. **Do not use
`down -v` or volume pruning on an instance whose data matters.** The broker runs
as UID/GID 10001, with all Linux capabilities dropped, a read-only root
filesystem, a bounded scratch tmpfs, and bounded process/memory limits.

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
authenticated requests as well. Rust, Debian, PostgreSQL, and Caddy base images are pinned to verified multi-architecture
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

## 3. Remote Aurora PostgreSQL pilot and future ECS

**Do not deploy or provision resources from this template without an approved
design and cost estimate.** Aurora is PostgreSQL-compatible, and the application
uses a standard PostgreSQL connection rather than an AWS-specific data plane.
Use a dedicated database and role for Agent Bridge, not a clinic's database,
schema, credentials or patient data. This pilot is not a HIPAA workload and
must not connect to a health-record/PHI environment. Keep it isolated at the
account/VPC/database and least-privilege role boundaries appropriate to the
deployment.

Before connecting:

- Create a separate encrypted Aurora PostgreSQL database, e.g. `agent_bridge`,
  and a dedicated non-administrator login (e.g. `bridge_app` with NO SUPERUSER,
  NO CREATEDB, NO CREATEROLE, NO REPLICATION). Grant CONNECT and USAGE/CREATE
  only in the application's dedicated schema/database for schema setup. Do not
  grant the cluster administrator credential to the task. For a mature
  deployment, separate migration and runtime roles when the migration flow
  supports that separation.
- Use the Aurora **writer** endpoint, in private subnets; permit port 5432 from
  only the approved bridge task/host security group. No public DB endpoint.
- Require encrypted PostgreSQL transport at the database (`rds.force_ssl` as
  supported by the engine). Validate the server hostname and certificate against
  the current [AWS RDS CA trust bundle](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html).
  The bridge's TLS connector verifies the server certificate and hostname; use
  `DATABASE_CA_FILE` for the RDS CA bundle and never enable the insecure local
  option for Aurora. Use the actual writer DNS endpoint (not an IP or an
  unverified alias).
- Store the DB connection URL and bearer token JSON in protected secret storage,
  e.g. AWS Secrets Manager; never embed them in a task definition, image, Git
  repository, log stream or build argument. Deliver read-only files with
  restrictive Unix permissions and access only for the bridge task identity.

The remote database override is opt-in and prevents the local database service
from starting. Create the database/role and prepare the secret files separately.
The secret URL file contains a PostgreSQL URL of the form
`postgresql://bridge_app:<percent-encoded-password>@<aurora-writer-endpoint>:5432/agent_bridge?sslmode=require`
(the driver uses TLS with hostname and certificate verification; "require"
selects TLS, not an insecure no-verify mode in Agent Bridge). Create this file
through an approved secret-delivery mechanism rather than typing the URL into
shell history. Ensure it is owned/readable by the broker's UID/GID and not
world-readable. CA bundles are public trust material but must be obtained from
a trusted source; make them non-writable by the container. The following
commands contain paths only, not credentials:

```sh
export BRIDGE_TOKEN_FILE=/secure/bridge/tokens.json
export BRIDGE_AURORA_URL_FILE=/secure/bridge/database-url
export BRIDGE_AURORA_CA_FILE=/secure/bridge/rds-ca.pem
# Optional public HTTPS ingress, only after hostname and access review.
export BRIDGE_PUBLIC_HOST=bridge.example.com
docker compose -f compose.yaml -f deploy/compose.https.yaml -f deploy/compose.aurora.yaml config --quiet
# Do not start until the DB endpoint, secret mounts, TLS and access scope are verified:
docker compose -f compose.yaml -f deploy/compose.https.yaml -f deploy/compose.aurora.yaml up --build -d --wait
```

The Aurora override intentionally leaves the disabled local DB under the
`local-db` profile; do not enable that profile while using the Aurora override.
Never use the disposable local credential generator for a remote DB. Omit the
HTTPS override if performing an approved, loopback-only developer smoke test.
Verified PostgreSQL TLS is still required for the DB connection. Check a synthetic write/read
and a known-invalid credential; if TLS fails, fix trust roots or hostname.

For eventual ECS: build the same image into an approved registry, run as
UID 10001 with a read-only root filesystem, bounded task resources and one
replica initially. The service's DB pool limit controls connection usage; size
the pool and task count together. The task needs an ingress health check and
TLS termination at an authorized private gateway or load balancer; the
container is not a public TLS server. Use private task networking with scoped
ingress from the approved ingress target and DB egress to the Aurora SG.
ECS can retrieve scoped Secrets Manager secrets; use a reviewed delivery
mechanism to write them into a private task-scoped shared volume with 0600/0440
permissions before starting the application. The task execution role pulls
images and ships logs; the app should have no broad AWS permissions and no
cluster-admin database credentials. This guide does not register a task,
create a cluster, or modify account resources.

**CloudWatch logging:** keep the structured metadata-only application audit
records on stderr. When deploying ECS, configure the `awslogs` driver using
a pre-created restricted CloudWatch Logs group and the task execution role
(`logs:CreateLogStream`, `logs:PutLogEvents` scoped to the log group/streams).
Start with 30-day retention, subject to the approved retention policy.
The broker emits correlated JSON request, operation, security and lifecycle
events without private payloads. See [structured observability](observability.md)
for the event contract, sample Logs Insights queries and privacy controls. Audit
log access separately, enable encryption, and use budget-conscious alerting. DB
query logging must also avoid logging bound parameters/passwords or stored
message bodies.

## 4. Operations

### Credential rotation and lifecycle

Stop accepting new work, generate replacement agent credentials securely,
move the file into the configured path, then recreate the bridge container.
File bind mounts may retain old inodes; a plain restart does not guarantee
the new file is mounted. Confirm old tokens are rejected and new tokens work.
Distribute only each participant's own token and revoke compromised identities.
Removing an enrolled identity prevents future authentication, but does not
delete their stored data or permit identity reassignment.

For PostgreSQL, rotate the database role password through an independently
authorized administrator/secret manager workflow, update the URL file and
recreate the broker (including its connection pool). Coordinate a maintenance
window so active workers drain before switching credentials. Never regenerate
local passwords against an existing volume as a substitute for rotation;
PostgreSQL initializes only on first startup.

### Backup and recovery

For a local development pilot, use PostgreSQL's logical backup tools, not
a copy of a live data directory. Keep the archive on restricted encrypted
storage outside the repository and protect it just as you protect the DB.
The example uses the local postgres administrator inside the DB container
and a private local socket; do not copy or print any password.

```sh
umask 077
archive="/secure/backups/bridge-$(date +%Y%m%d-%H%M%S).dump"
docker compose exec -T db pg_dump -U postgres -d agent_bridge -Fc > "$archive"
# Inspect object metadata without exposing message contents:
docker compose exec -T db pg_restore --list < "$archive" >/dev/null
```

Rehearse a restore into a separate, fresh database/volume and isolated project
with appropriate role setup (use `pg_restore` and a synthetic data integrity
smoke test). Never restore over the live database. Logical backups contain
application content; audit log backups are separate. For Aurora, configure
encrypted automated backups and point-in-time recovery with approved retention
and test restoring to a separately authorized cluster before cutover. Avoid
using live or patient data in a test.

### Migration and rollback

The earlier prototype used SQLite; this release uses PostgreSQL and does not
import or modify old SQLite files. For the current synthetic pilot, create a
fresh DB. If a future operator must retain prior data, stop all writers, make
verified backups, build an explicit reviewed migration with mapping and row
count/idempotency validation on isolated data, then cut over. Do not point new
software to an old data directory. Take a verified backup before migrations;
if a release cannot use the new schema, roll back to the tested previous
software/schema combination or restore into a separate database and cut over
after approval. Never assume schema upgrades are automatically reversible.

### Monitoring and retention

Observe database connection usage, lock waits, storage, backups, health,
certificate expiry, authentication failures, bounded logs and service
restarts. Set a retention and deletion policy covering both message content
and audit data before real shared work. Cap request rates, total retained
data and connection pool concurrency. Begin with a single broker replica;
validate concurrent behavior, migrations, and retries under failover before
scaling deployment.

References: [Docker secrets](https://docs.docker.com/compose/how-tos/use-secrets/),
[Compose merge overrides](https://docs.docker.com/reference/compose-file/merge/),
[PostgreSQL official image](https://hub.docker.com/_/postgres),
[PostgreSQL backup and restore](https://www.postgresql.org/docs/current/backup.html),
[Amazon RDS TLS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html),
[ECS CloudWatch logging](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/using_awslogs.html),
[Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https).
