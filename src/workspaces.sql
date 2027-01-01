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
