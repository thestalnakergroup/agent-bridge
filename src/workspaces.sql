-- Deliberately not included in runtime migrations.
-- Apply only to a dedicated, disposable/unexposed managed database.
CREATE SCHEMA managed_bridge;
CREATE TABLE managed_bridge.workspaces (
    id TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE managed_bridge.accounts (
    id TEXT PRIMARY KEY,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (issuer, subject)
);
CREATE TABLE managed_bridge.members (
    workspace_id TEXT NOT NULL REFERENCES managed_bridge.workspaces(id),
    id TEXT NOT NULL,
    account_id TEXT NOT NULL REFERENCES managed_bridge.accounts(id),
    alias TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, account_id),
    UNIQUE (workspace_id, alias)
);
-- No assistant connection binding yet: membership is human authorization,
-- not sufficient to access any assistant messages, tasks, or webhooks.
CREATE TABLE managed_bridge.invites (
    workspace_id TEXT NOT NULL REFERENCES managed_bridge.workspaces(id),
    id TEXT NOT NULL,
    target_account_id TEXT NOT NULL REFERENCES managed_bridge.accounts(id),
    alias TEXT NOT NULL,
    issued_by TEXT NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    canceled_at TIMESTAMPTZ,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, issued_by) REFERENCES managed_bridge.members(workspace_id, id),
    CHECK (consumed_at IS NULL OR canceled_at IS NULL)
);

-- Operator-registered public OAuth metadata. No client credentials belong here.
-- A registered client/resource pair is exact, immutable and issuer-specific.
CREATE TABLE managed_bridge.host_clients (
    id TEXT PRIMARY KEY,
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    resource TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    revoked_at TIMESTAMPTZ,
    UNIQUE (issuer, client_id, resource)
);
-- A human account may own multiple assistant connections, potentially on the
-- same OAuth host, in one or many workspaces. Each ID is a permanent selector,
-- NOT a secret and NOT sufficient authorization without the verified grant.
CREATE TABLE managed_bridge.connections (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    host_id TEXT NOT NULL REFERENCES managed_bridge.host_clients(id),
    alias TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    revoked_at TIMESTAMPTZ,
    UNIQUE (workspace_id, alias),
    FOREIGN KEY (workspace_id, member_id) REFERENCES managed_bridge.members(workspace_id, id)
);
CREATE INDEX managed_connections_member ON managed_bridge.connections (workspace_id, member_id);
