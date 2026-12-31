# AWS CLI deployment: shared infrastructure pilot

This is an operator-run, **nonclinical** deployment guide, not an infrastructure
provisioner. The repository's root [ecs-task-definition.json](../ecs-task-definition.json)
follows the checked-in ECS task-definition pattern: render it with local
environment settings, review the resulting JSON, register an immutable image
revision, and update a service explicitly. Do not run blind in another account.
Do not commit the rendered definition, production resource identifiers, secret
values, database dumps, or OAuth enrollment details. There is no Terraform
dependency. Existing deployments and their DNS are not changed by this code.

## Architecture and cost

Reuse an approved nonclinical PostgreSQL RDS instance, ECS cluster, private
Fargate subnets, NAT, public ALB with HTTPS listener and DNS zone in one region.
Create only Bridge-specific ECR repository, task execution role, app secret,
security group, target group, host-specific listener rules, TLS certificate if
needed, DNS record, service and log group. One continuously running Linux/x86
Fargate task uses 0.25 vCPU and 1 GiB (illustratively ~$11/month at US East
on-demand rates, excluding incremental ALB LCU, NAT traffic, ECR, Secrets Manager,
logs, storage, I/O, backups, DNS, and tax). Verify current regional pricing and
shared capacity before approving. Shared DB maintenance/outages, listener
configuration and NAT availability affect this service; this is not high
availability. No Keeks & Co/clinical systems or PHI are in scope.

Traffic: HTTPS public ALB -> app port 8765 via private task ENI; ALB health checks
port 8766 only (Caddy rewrites health Host to the allowed localhost authority;
other paths return 404). The app still enforces canonical Host and HTTPS origin.
The target connection is HTTP within tightly scoped security groups; external
TLS terminates at ALB. DB connections use PostgreSQL verified TLS, not HTTP.
There is no app IAM task role or SSH; task execution IAM pulls images, injects
credentials only into a nonessential init container, and writes logs.

## 1. Verify and record approved dependencies (read-only)

Staging may already have created the dedicated repository, empty secret metadata,
execution role, target group, log group and task SG. Describe existing resources
and reuse them only if correct; skip duplicate create commands. An empty secret
metadata record has no runtime credential version and must not start a task. The
ECR publisher can be a separate GitHub OIDC role limited to the exact repository
and main branch. It must have no runtime secret, ECS deploy, or IAM permissions.

Use a trusted CLI profile with MFA and least privilege. Replace every shell
placeholder with confirmed values outside the repository; commands below are
staged examples, not a script to run wholesale. Start with:

```sh
aws sts get-caller-identity
aws ecs describe-clusters --clusters "$CLUSTER"
aws ec2 describe-subnets --subnet-ids "$SUBNET1" "$SUBNET2"
aws ec2 describe-route-tables --filters "Name=vpc-id,Values=$VPC"
aws elbv2 describe-load-balancers --load-balancer-arns "$ALB"
aws elbv2 describe-listeners --load-balancer-arn "$ALB"
aws elbv2 describe-rules --listener-arn "$HTTPS_LISTENER"
aws rds describe-db-instances --db-instance-identifier "$DB_INSTANCE"
aws ec2 describe-security-groups --group-ids "$ALB_SG" "$DB_SG"
aws route53 list-resource-record-sets --hosted-zone-id "$ZONE"
```

Confirm same VPC/region, at least two private subnets with available IPs, existing
NAT routes, ALB HTTPS cert support, two unused higher-priority rule slots (lower
numeric values) not superseding another matching host, and exact DNS name unused.
If ALB has wildcard rules, compare the match sets and existing traffic before
proceeding. Confirm RDS is encrypted, private, PostgreSQL supported, healthy,
has verified backups, sufficient memory/storage/connections, and no clinical or
regulated data in the shared boundary. Review DB firewall and CloudWatch
capacity metrics over at least 14 days. Record existing listener and SG rules for
rollback. Record only metadata; do not dump unrelated databases.

## 2. Dedicated application DB and credentials (DBA)

An independently approved DBA connects from an existing controlled private
administrative path, using verified TLS, not a public DB port. If there is no
such path, stop until a scoped temporary one-off admin task is separately
approved; never give the runtime task master credentials. Verify role and DB
names are not in use. Create the role disabled first:

```sql
CREATE ROLE agent_bridge_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE DATABASE agent_bridge;
REVOKE CONNECT, TEMPORARY ON DATABASE agent_bridge FROM PUBLIC;
GRANT CONNECT ON DATABASE agent_bridge TO agent_bridge_app;
-- Reconnect as DBA to agent_bridge:
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO agent_bridge_app;
```

The app owns and migrates its own tables in this database, not any other DB,
schema, or global object. Do not make the role database owner or grant it
another role. Verify no memberships, superuser, bypass RLS, CREATE ROLE/DB,
replication privileges, or broad RDS-specific grants. **PostgreSQL privileges
are additive**: revoking CONNECT directly from the app role on other DBs does
not negate a grant to PUBLIC. Check all unrelated database names/privileges
without reading their content:

```sql
SELECT datname, has_database_privilege('agent_bridge_app',datname,'CONNECT')
FROM pg_database WHERE datallowconn AND datname <> 'agent_bridge'
ORDER BY datname;
SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls,
       rolcanlogin FROM pg_roles WHERE rolname='agent_bridge_app';
SELECT granted.rolname FROM pg_auth_members m
JOIN pg_roles granted ON granted.oid=m.roleid
JOIN pg_roles member ON member.oid=m.member
WHERE member.rolname='agent_bridge_app';
```

Do not enable LOGIN until every unrelated accessible database is false and no
privileged memberships exist. If PUBLIC grants permit unrelated connections,
stop. A separately reviewed least-privilege change may affect existing apps;
never revoke their PUBLIC grants as part of this guide. Use a dedicated DB
instance instead if isolation cannot be demonstrated.

Generate one strong URL-safe random password in a protected local process.
Use interactive `psql \password agent_bridge_app` to set the same password
via SCRAM verifier (do not put plaintext in SQL/history/process args). After
verification, `ALTER ROLE agent_bridge_app LOGIN CONNECTION LIMIT 8;`. Set a
small pool (default 4). Verify TLS and current user/database through an
app-role login, and test only its own database's schema rights. If bootstrap is
interrupted, investigate the existing role and database rather than resetting
active credentials. Leave LOGIN disabled until everything is verified.

Prepare an app-only Secrets Manager JSON document as a protected 0600 temporary
file (not in the repo, CI, command history or logs). Members are **strings**:
`database_url` is
`postgresql://agent_bridge_app:<URL-encoded-password>@<writer-endpoint>:5432/agent_bridge?sslmode=verify-full`;
`database_ca_pem` is the region-specific official RDS CA bundle;
`oauth_jwks` is the trusted issuer's public signing JWKS JSON serialized as a
string; `oauth_subjects` is a JSON string mapping approved subjects to distinct
agent aliases. Use the exact HTTPS issuer and audience
`https://<canonical-host>/mcp`. Optional mixed auth adds a `tokens` JSON string
per [security.md](security.md). Prefer OAuth-only. Do not assume a client
supports this OAuth flow until its enrollment/preflight has been tested.
Check serialized UTF-8 size <= 65,536 bytes (Secrets Manager limit), not the
global CA bundle. Never lower TLS verification to make a bundle fit.

```sh
aws secretsmanager create-secret --name "$SECRET_NAME" \
  --description "Agent Bridge runtime only"
# If metadata exists, skip create-secret; after DBA/issuer approval:
aws secretsmanager put-secret-value --secret-id "$RUNTIME_SECRET_ARN" \
  --secret-string "file://$PROTECTED_SECRET_FILE"
```

Do not print or retrieve SecretString in logs/terminal. Securely delete the
temporary file after upload and verify only secret metadata. App-only secret
contains no DBA/admin password. Rotation requires a new ECS deployment, since
injection is at startup; coordinate password changes with the stopped writer.

## 3. Stage network, image, identity, and target

Create a dedicated task SG; permit ingress TCP 8765 and 8766 solely from ALB
SG. No inbound public ports. Allow egress TCP 5432 solely to DB SG and TCP 443
via existing NAT; default allow-all egress must be removed for the new SG only.
Add a DB SG ingress rule TCP 5432 **from new task SG only**. If necessary,
add equivalent narrow ALB SG egress ports to the new task SG without replacing
existing rules. Examples (after creating the SG and capturing returned ID):

```sh
aws ec2 create-security-group --vpc-id "$VPC" --group-name agent-bridge-task --description "Agent Bridge private tasks"
aws ec2 authorize-security-group-ingress --group-id "$TASK_SG" --protocol tcp --port 8765 --source-group "$ALB_SG"
aws ec2 authorize-security-group-ingress --group-id "$TASK_SG" --protocol tcp --port 8766 --source-group "$ALB_SG"
# Only after confirming DB boundary and approving the shared SG change:
aws ec2 authorize-security-group-ingress --group-id "$DB_SG" --protocol tcp --port 5432 --source-group "$TASK_SG"
aws ec2 authorize-security-group-egress --group-id "$TASK_SG" --ip-permissions \
  "IpProtocol=tcp,FromPort=5432,ToPort=5432,UserIdGroupPairs=[{GroupId=$DB_SG}]"
# Enable HTTPS egress if not already configured:
aws ec2 authorize-security-group-egress --group-id "$TASK_SG" --ip-permissions \
  'IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges=[{CidrIp=0.0.0.0/0}]'
# Newly created task SG's default rule ID only; verify it is broad egress:
aws ec2 revoke-security-group-egress --group-id "$TASK_SG" --security-group-rule-ids "$NEW_TASK_DEFAULT_EGRESS_RULE"
```

Record newly created rule IDs; target only these when removing. A 443 egress
CIDR is Internet-wide, not an AWS-only guardrail. Use approved VPC endpoints or
tighter egress gateway if required. Never assign a task public IP.

```sh
aws ecr create-repository --repository-name agent-bridge --image-tag-mutability IMMUTABLE --image-scanning-configuration scanOnPush=true
# Optionally expire untagged images after 7 days. Keep tagged rollback releases.
aws ecr put-lifecycle-policy --repository-name agent-bridge --lifecycle-policy-text '{"rules":[{"rulePriority":1,"description":"Expire untagged images after 7 days","selection":{"tagStatus":"untagged","countType":"sinceImagePushed","countUnit":"days","countNumber":7},"action":{"type":"expire"}}]}'
aws logs create-log-group --log-group-name "$LOG_GROUP"
aws logs put-retention-policy --log-group-name "$LOG_GROUP" --retention-in-days 30
```

Use ECR login from a secure shell, test Docker image and push an immutable
version/commit tag. Resolve its digest:

```sh
aws ecr describe-images --repository-name agent-bridge --image-ids imageTag="$RELEASE_TAG" --query 'imageDetails[0].imageDigest' --output text
```

Use the reviewed x86_64 digest and scan results. The execution role trusts
`ecs-tasks.amazonaws.com` with SourceAccount and same-account ECS SourceArn.
Scope policy to ECR repository (BatchGetImage, GetDownloadUrlForLayer,
BatchCheckLayerAvailability), `ecr:GetAuthorizationToken` on *, exact runtime
secret ARN (GetSecretValue), exact log group streams (CreateLogStream,
PutLogEvents); if using custom KMS, only applicable key decrypt conditional on
Secrets Manager. Grant no task role, no RDS admin secret, no other app grants.
Create/update role and scoped policy with reviewed local JSON and
`aws iam create-role` / `aws iam put-role-policy`. The deploying principal
needs PassRole for this execution role only.

Create IP target group for port 8765 and dedicated health check on 8766:

```sh
aws elbv2 create-target-group --name agent-bridge --protocol HTTP --port 8765 \
  --target-type ip --vpc-id "$VPC" --health-check-protocol HTTP \
  --health-check-port 8766 --health-check-path /healthz --matcher HttpCode=200
```

Confirm an ACM certificate matching canonical host is ISSUED in ALB region;
use DNS validation if new, then add to existing listener (do not replace its
default certificate). Create only new listener rules: one host + path-specific
rule for /healthz returning 404, and a following host-only rule forwarding to
Bridge target group. Use unique reviewed priorities above conflicting generic
path rules. Example:

```sh
aws elbv2 add-listener-certificates --listener-arn "$HTTPS_LISTENER" --certificates CertificateArn="$CERT_ARN"
aws elbv2 create-rule --listener-arn "$HTTPS_LISTENER" --priority "$HEALTH_PRIORITY" \
  --conditions "Field=host-header,Values=$PUBLIC_HOST" 'Field=path-pattern,Values=/healthz' \
  --actions 'Type=fixed-response,FixedResponseConfig={StatusCode=404,ContentType=text/plain}'
aws elbv2 create-rule --listener-arn "$HTTPS_LISTENER" --priority "$BRIDGE_PRIORITY" \
  --conditions "Field=host-header,Values=$PUBLIC_HOST" \
  --actions "Type=forward,TargetGroupArn=$TARGET_GROUP"
```

Do not replace default listener action, certificate or other rules. Do not
publish DNS yet. Confirm every existing host still routes as expected. If
ALB ingress is not already approved public HTTPS, stop rather than broadening.

## 4. Render and register (no runtime secret retrieval)

```sh
export AWS_REGION TASK_FAMILY EXECUTION_ROLE_ARN RUNTIME_SECRET_ARN APP_IMAGE
export DB_HOST PUBLIC_HOST OAUTH_ISSUER LOG_GROUP
export AUTH_MODE=oauth DB_POOL_SIZE=4
umask 077
python3 deploy/ecs-render.py > /tmp/agent-bridge-task.json
python3 -m unittest discover -s deploy -p test_ecs_render.py
aws ecs register-task-definition --cli-input-json file:///tmp/agent-bridge-task.json
```

The renderer accepts only account-consistent ARN/image digest references,
explicit DNS hostname, HTTPS issuer, RDS endpoint, and OAuth or mixed. It never
reads or embeds secret values. Registration itself launches no task. Verify
new revision (save as `TASK_DEFINITION_ARN`) and review its complete
configuration versus source. Private subnet/no-public-IP belong to the ECS
**service**, not task definition. Create service with desired count **zero**:

```sh
aws ecs create-service --cluster "$CLUSTER" --service-name agent-bridge \
  --task-definition "$TASK_DEFINITION_ARN" --launch-type FARGATE \
  --platform-version 1.4.0 --desired-count 0 \
  --network-configuration "awsvpcConfiguration={subnets=[$SUBNET1,$SUBNET2],securityGroups=[$TASK_SG],assignPublicIp=DISABLED}" \
  --load-balancers "targetGroupArn=$TARGET_GROUP,containerName=bridge,containerPort=8765" \
  --deployment-configuration 'minimumHealthyPercent=0,maximumPercent=100,deploymentCircuitBreaker={enable=true,rollback=true}' \
  --health-check-grace-period-seconds 120
```

No ECS Exec. Running one task and replacing it stop-first avoids competing
writers or simultaneous app migration on the shared database. First deployment
has no automatic rollback revision. After separate approval of secret/DB/OAuth,
security rules and service configuration, set desired count 1:

```sh
aws ecs update-service --cluster "$CLUSTER" --service agent-bridge --desired-count 1
aws ecs wait services-stable --cluster "$CLUSTER" --services agent-bridge
aws elbv2 describe-target-health --target-group-arn "$TARGET_GROUP"
aws logs tail "$LOG_GROUP" --since 10m
```

Credential-init has access only to app secret fields and writes permissions
0600/UID10001 before exiting successfully. App must wait for SUCCESS, mounts
secrets read-only, Caddy does not mount them. Failed init must fail deployment
rather than allow insecure fallback. Confirm ECS container exit codes, target
healthy and app lifecycle ready; `/healthz` is liveness only, not proof of DB
writes. With staged TLS host resolution verify real certificate/host (e.g.
`curl --connect-to "$PUBLIC_HOST:443:$ALB_DNS:443" "https://$PUBLIC_HOST/.well-known/oauth-protected-resource/mcp"`
using the application's documented discovery path), authentication rejection
and authorized synthetic task create/read/complete. Do not disable certificate
validation. Verify wrong audience/issuer/subject rejected and no cross-agent
data leakage. Use only synthetic data until a pilot is approved.

## 5. Publication, monitoring and ongoing release

After tests and separate DNS approval, add only the exact canonical Route 53
record as an ALB alias pointing at the approved target. Do not overwrite an
existing DNS record without verifying ownership and rollback. Route53 ALB
aliases use target TTL rather than a manually set record TTL. Keep the exact
canonical HTTPS hostname and issuer/audience stable. After DNS cutover verify
normal resolver results, certificate, authentication and task flow. Never
route arbitrary hosts to this service.

Create CloudWatch alarms for target unhealthy/no healthy target, HTTP target
5XX and elevated latency, ECS CPU/memory and shared RDS free memory/storage,
connections/CPU and credits as appropriate. Use baseline thresholds, alarm
ownership, verified notification destination. The app's JSON metadata events
are described in [observability.md](observability.md). Use
`aws logs tail`, Logs Insights and metrics; logs are nonblocking (can lose
records under pressure) and retained 30 days. Do not enable unredacted ALB
access logs, logging of raw DB statements/bound parameters or credentials.
Never treat logs as authoritative task history. Confirm no sensitive payloads.

For each release build/test/scan an immutable digest, render/register a new
task definition, review DB migration compatibility, update ECS service to
that ARN, wait for healthy targets and run smoke tests. Keep last working
digest/task ARN, secret version metadata, and backups. A rollback to older
code requires database schema compatibility; do not assume reverting an ECS
revision reverses migrations. For runtime secret/JWKS changes, verify updated
config and restart the task; do not edit existing unrelated identity realms.

## 6. Migration from shared pilot to dedicated AWS stack

Before scaling/adding sensitive data, plan independent private PostgreSQL
(Aurora PostgreSQL with suitable ACU bounds and backup/restore, or dedicated
RDS), dedicated ECS service/ALB/network and dedicated credentials. Use CLI,
not an obsolete IaC repo. New stack increases fixed cost but removes shared
DB/network blast radius. Pre-stage new certificate matching **same** canonical
hostname, preserve issuer and exact OAuth resource audience, approved
enrollment, immutable image and verified TLS. Confirm schema/version and
PostgreSQL extension support, region-specific CA, private routing. Never
restore the entire shared DB instance/global grants or unrelated data.

1. Create a dedicated DB with separate restricted role and grant boundary.
   Pre-stage service at desired count zero and new isolated ALB. Back up only
   the Bridge database via encrypted `pg_dump -Fc --no-owner --no-acl` from a
   secure private path. Restrict access to backup file, record checksum and
   source DB/migration version without message data in logs. Test restore to
   a disposable dedicated DB using `pg_restore --exit-on-error --no-owner
   --no-acl` as the appropriate app owner with verified TLS; confirm row
   counts, sequences, constraints, schema migration status and access controls.
2. Agree maintenance window and freeze ingress/new requests. Stop old ECS
   service (desired count zero), wait for tasks to stop, and verify *no app-role
   sessions/writers* on shared DB. Prevent stale deployment restarting (revoke
   LOGIN after old sessions terminate if DBA approves); there must be no dual
   writers. Capture final consistent database-only dump and checksum. Retain
   old DB for rollback under restricted credentials.
3. Restore final dump to **empty** dedicated database, not over live data.
   Verify integrity as above and compare exact per-table counts/checksums using
   protected results (no message content in logs). Start new task with approved
   DB endpoint, password, CA, same auth config and domain. Check target health,
   readiness, negative auth checks, then synthetic or read-only checks via
   direct ALB host override. Do not allow real writes before cutover decision.
4. Switch only canonical DNS alias to new ALB, honoring DNS caching/TTL and
   certificate; validate from independent clients, check task reads/writes,
   identity mapping, idempotency, metrics, old target stopped. Never start old
   writer solely to satisfy stale DNS. Schedule post-cutover monitoring.
5. If cutover fails before new writes, stop new service, confirm no new writes,
   restore old approved role LOGIN/credentials and service, and reverse DNS.
   If new writes occurred, **do not blindly flip DNS**: stop both writers,
   preserve new DB/backup, choose forward fix or verified reconciliation/restore
   into old environment with operator approval and no data loss. Document
   recovery point, replay/idempotency and exact consistency checks. Keep
   verified encrypted backups until explicit retention and teardown approval.

## 7. Rollback and teardown

For first staging failure leave service at zero and preserve logs for diagnosis.
To remove the pilot, stop service and wait for tasks to stop, take verified
database-only backup with agreed retention, then remove only Bridge DNS,
listener rules/cert attachment (only if not used elsewhere), service/target
group and its narrow added SG rules, task SG, app secret with recovery window,
ECR images according to retention, and dedicated role/log resources. Do not
drop database or remove existing shared resources unless separately approved
and backups/rollback are verified. Do not delete shared ALB/listener/cluster,
NAT/subnets, RDS instance, shared IAM roles or unrelated SG rules. Remove
Bridge app role/database only after safe retention and dependency review.

References: [ECS task definition parameters](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html),
[ECS Secrets Manager injection](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/secrets-envvar-secrets-manager.html),
[ALB target group health checks](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/target-group-health-checks.html),
[RDS PostgreSQL SSL](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/PostgreSQL.Concepts.General.SSL.html),
[PostgreSQL privileges](https://www.postgresql.org/docs/current/ddl-priv.html),
[Fargate pricing](https://aws.amazon.com/fargate/pricing/).


## 8. Release-driven delivery (normal path after bootstrap)

The normal CD path is [publish-image.yml](../.github/workflows/publish-image.yml).
A published stable GitHub release tagged `vMAJOR.MINOR.PATCH` (for example,
`v0.2.0`) builds/publishes the exact release commit to the existing private,
immutable ECR repository. Draft and prerelease artifacts are not deployed.
A manually dispatched run from main is the fallback for controlled republish or
redeploy. The workflow checks exact checked-out commit, main ancestry or main
tip for manual fallback, and the latest successful **main push** CI for that
same commit. Green pull-request CI alone is insufficient. Wait for CI before
publishing; if CI is still pending, use the controlled fallback or rerun the
same release workflow once CI succeeds. Do not move or reuse release tags.
Restrict creation/movement/deletion of `v*` tags using GitHub repository
rulesets and protect main; review who can publish releases and edit workflows.
The software gate does not replace repository protections.

Configure these repository variables in GitHub Settings -> Secrets and
variables -> Actions -> Variables. These are deployment identifiers and public
issuer/host configuration, **not actual credential values**; do not commit
their real values to the public repo.

| Variable | Meaning |
| --- | --- |
| `AGENT_BRIDGE_AWS_REGION` | Approved AWS region |
| `AGENT_BRIDGE_ECR_ROLE_ARN` | Scoped OIDC publisher role |
| `AGENT_BRIDGE_DEPLOY_ENABLED` | Exact string `true` only when live CD approved; otherwise publish-only |
| `AGENT_BRIDGE_DEPLOY_ROLE_ARN` | Separate scoped ECS OIDC deploy role |
| `AGENT_BRIDGE_ECS_CLUSTER` | Existing cluster name (not ARN) |
| `AGENT_BRIDGE_EXECUTION_ROLE_ARN` | Existing app task execution role |
| `AGENT_BRIDGE_RUNTIME_SECRET_ARN` | Exact app runtime Secrets Manager ARN, not its value |
| `AGENT_BRIDGE_DB_HOST` | Approved RDS writer endpoint |
| `AGENT_BRIDGE_PUBLIC_HOST` | Canonical HTTPS DNS hostname |
| `AGENT_BRIDGE_OAUTH_ISSUER` | Exact approved HTTPS issuer |
| `AGENT_BRIDGE_AUTH_MODE` | Optional `oauth` default, explicitly `mixed` only if approved |
| `AGENT_BRIDGE_DB_POOL_SIZE` | Optional 4 default; reviewed within DB capacity |

Repository, family, ECS service and log group remain fixed:
`agent-bridge` and `/aws/ecs/agent-bridge`. Both workflow AWS roles must
trust only the expected GitHub OIDC provider, STS audience and exact immutable
repository identity for the protected main and eligible version-tag refs.
GitHub release jobs receive a **tag** ref subject, not a main ref, even if
the commit came from main. Configure the account role trust accordingly.
Never broaden trust to all repositories or PR events. The publisher may
describe/publish only the Agent Bridge ECR repository, plus authorization
token retrieval. The deployment role needs only the intended service
DescribeServices/UpdateService, Agent Bridge family RegisterTaskDefinition
tagged `Project=agent-bridge` and restricted TagResource at registration,
and PassRole for exact Agent Bridge execution role (ECS tasks only). Verify
AWS's current resource/condition support for each policy. The deploy role
does not need GetSecretValue, IAM data reads, ECR push, ALB/DNS, RDS, service
creation or task launch rights. The service itself must carry
`Project=agent-bridge` from bootstrap. Retain immutable commit-tagged images
for rollbacks; do not allow arbitrary principals to publish commit tags.

Publish finishes even with CD disabled. Enabling the repository variable is
**not** a bootstrap operation: first finish sections 1–5 and independently
verify a healthy, running service at desired count 1. The deploy job refuses
zero desired count, pending/incomplete deployments, untagged services,
unexpected task family/network configuration, and missing circuit breaker.
It registers a new tagged definition referencing the immutable ECR digest,
updates the exact existing service (only task-definition ARN), waits for
stable service, and checks that the requested revision is the sole
completed deployment and is running at desired count 1. A silent circuit
breaker rollback is a failure, not a green/CD success. This service-level
check is not evidence of user-facing authorization or application-level
database correctness; retain smoke tests and alarms after deployment.

Use release notes to flag migrations and review compatibility/backups before
publishing. Temporarily set `AGENT_BRIDGE_DEPLOY_ENABLED=false` for a release
requiring exclusive operator cutover or an irreversible migration. Do not
keep deploying if invariant checks fail; inspect the previous service
revision, CloudWatch safe lifecycle logs and target health. If the ECS
deployment circuit breaker rolls back, verify old revision healthy and DB
schema compatibility before any retry. For a manual rollback, use a specific
previously reviewed task ARN and verify the same conditions; never rebuild
an untracked old tag. If an operator is intentionally freezing or migrating
the service, disable CD and wait for in-flight workflow completion **before**
scaling to zero or making changes. GitHub workflow concurrency serializes
release/manual runs but not independent AWS operator actions; coordinate
maintenance explicitly.
