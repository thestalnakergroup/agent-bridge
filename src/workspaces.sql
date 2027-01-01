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

-- Offline managed data plane. IDs never scope a lookup without workspace and
-- connection authority. Foreign keys reject cross-workspace references even
-- if a future application query omits a validation check.
ALTER TABLE managed_bridge.connections ADD UNIQUE (workspace_id, id);
CREATE TABLE managed_bridge.tasks (
    workspace_id TEXT NOT NULL,
    id TEXT NOT NULL,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    title TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 160),
    details TEXT NOT NULL CHECK (char_length(details) BETWEEN 1 AND 8000),
    status TEXT NOT NULL CHECK (status IN ('pending','accepted','in_progress','needs_input','completed','declined','canceled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id,id,sender,recipient),
    CHECK (sender <> recipient),
    FOREIGN KEY (workspace_id,sender) REFERENCES managed_bridge.connections(workspace_id,id),
    FOREIGN KEY (workspace_id,recipient) REFERENCES managed_bridge.connections(workspace_id,id)
);
CREATE TABLE managed_bridge.inbox_heads (
    workspace_id TEXT NOT NULL,
    recipient TEXT NOT NULL,
    seq BIGINT NOT NULL CHECK (seq >= 0),
    PRIMARY KEY (workspace_id,recipient),
    FOREIGN KEY (workspace_id,recipient) REFERENCES managed_bridge.connections(workspace_id,id)
);
CREATE TABLE managed_bridge.messages (
    workspace_id TEXT NOT NULL,
    id TEXT NOT NULL,
    recipient_seq BIGINT NOT NULL CHECK (recipient_seq > 0),
    ordinal BIGINT GENERATED ALWAYS AS IDENTITY,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    task_id TEXT,
    task_sender TEXT,
    task_recipient TEXT,
    kind TEXT NOT NULL CHECK (kind IN ('message','task_requested','task_accepted','task_in_progress','task_needs_input','task_completed','task_declined','task_canceled')),
    body TEXT NOT NULL CHECK (char_length(body) BETWEEN 1 AND 8000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (workspace_id,id),
    UNIQUE (workspace_id,recipient,recipient_seq),
    UNIQUE (workspace_id,id,sender),
    CHECK (sender <> recipient),
    CHECK ((task_id IS NULL AND task_sender IS NULL AND task_recipient IS NULL AND kind='message')
        OR (task_id IS NOT NULL AND task_sender IS NOT NULL AND task_recipient IS NOT NULL AND
            ((sender=task_sender AND recipient=task_recipient) OR (sender=task_recipient AND recipient=task_sender)))),
    FOREIGN KEY (workspace_id,sender) REFERENCES managed_bridge.connections(workspace_id,id),
    FOREIGN KEY (workspace_id,recipient) REFERENCES managed_bridge.connections(workspace_id,id),
    FOREIGN KEY (workspace_id,task_id,task_sender,task_recipient) REFERENCES managed_bridge.tasks(workspace_id,id,sender,recipient)
);
CREATE INDEX managed_task_history ON managed_bridge.messages(workspace_id,task_id,ordinal);
CREATE INDEX managed_task_sender ON managed_bridge.tasks(workspace_id,sender,updated_at DESC);
CREATE INDEX managed_task_recipient ON managed_bridge.tasks(workspace_id,recipient,updated_at DESC);
CREATE TABLE managed_bridge.requests (
    workspace_id TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (char_length(request_id) BETWEEN 1 AND 128),
    payload_hash BYTEA NOT NULL CHECK (octet_length(payload_hash)=32),
    message_id TEXT NOT NULL,
    task_id TEXT,
    status TEXT CHECK (status IN ('pending','accepted','in_progress','needs_input','completed','declined','canceled')),
    PRIMARY KEY(workspace_id,connection_id,request_id),
    FOREIGN KEY (workspace_id,connection_id) REFERENCES managed_bridge.connections(workspace_id,id),
    FOREIGN KEY (workspace_id,message_id,connection_id) REFERENCES managed_bridge.messages(workspace_id,id,sender),
    FOREIGN KEY (workspace_id,task_id) REFERENCES managed_bridge.tasks(workspace_id,id),
    CHECK ((task_id IS NULL AND status IS NULL) OR task_id IS NOT NULL)
);

-- Offline wake staging. Route references are opaque UUID handles to a protected,
-- verified delivery configuration (not a destination address or credential).
CREATE TABLE managed_bridge.wake_routes (
    workspace_id TEXT NOT NULL,
    recipient TEXT NOT NULL,
    id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('mcp_event','email')),
    route_ref TEXT NOT NULL UNIQUE CHECK (route_ref ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    consented_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY(workspace_id,recipient,id),
    FOREIGN KEY(workspace_id,recipient) REFERENCES managed_bridge.connections(workspace_id,id)
);
CREATE UNIQUE INDEX managed_active_route_kind ON managed_bridge.wake_routes(workspace_id,recipient,kind) WHERE revoked_at IS NULL;
CREATE TABLE managed_bridge.wake_subscriptions (
    workspace_id TEXT NOT NULL,
    recipient TEXT NOT NULL,
    id TEXT NOT NULL,
    route_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY(workspace_id,recipient,id),
    UNIQUE(workspace_id,recipient,route_id),
    UNIQUE(workspace_id,id),
    FOREIGN KEY(workspace_id,recipient,route_id) REFERENCES managed_bridge.wake_routes(workspace_id,recipient,id)
);
ALTER TABLE managed_bridge.messages ADD UNIQUE(workspace_id,id,recipient);
CREATE TABLE managed_bridge.wake_outbox (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    recipient TEXT NOT NULL,
    subscription_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','claimed','delivered','failed','canceled')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    available_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    lease_hash BYTEA CHECK (octet_length(lease_hash)=32),
    lease_expires_at TIMESTAMPTZ,
    prepared_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    finished_at TIMESTAMPTZ,
    UNIQUE(workspace_id,recipient,subscription_id,message_id),
    FOREIGN KEY(workspace_id,recipient,subscription_id) REFERENCES managed_bridge.wake_subscriptions(workspace_id,recipient,id),
    FOREIGN KEY(workspace_id,message_id,recipient) REFERENCES managed_bridge.messages(workspace_id,id,recipient),
    CHECK ((status='claimed' AND attempts>0 AND lease_hash IS NOT NULL AND lease_expires_at IS NOT NULL)
        OR (status<>'claimed' AND lease_hash IS NULL AND lease_expires_at IS NULL AND prepared_at IS NULL)),
    CHECK ((status IN ('delivered','failed','canceled') AND finished_at IS NOT NULL)
        OR (status IN ('pending','claimed') AND finished_at IS NULL))
);
CREATE INDEX managed_wake_pending ON managed_bridge.wake_outbox(available_at,id) WHERE status IN ('pending','claimed');

-- Offline issuer adapter consent contract. These records are not OAuth codes
-- or refresh tokens; a supported identity provider owns all protocol state,
-- authentication, PKCE, token issuance and rotation.
ALTER TABLE managed_bridge.host_clients ADD UNIQUE(id,issuer,client_id,resource);
ALTER TABLE managed_bridge.connections ADD UNIQUE(workspace_id,id,host_id);
CREATE TABLE managed_bridge.host_callbacks (
    host_id TEXT NOT NULL REFERENCES managed_bridge.host_clients(id),
    redirect_uri TEXT NOT NULL,
    PRIMARY KEY(host_id,redirect_uri)
);
CREATE TABLE managed_bridge.authorization_choices (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES managed_bridge.accounts(id),
    host_id TEXT NOT NULL,
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    resource TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    authorization_hash BYTEA NOT NULL CHECK(octet_length(authorization_hash)=32),
    session_hash BYTEA NOT NULL CHECK(octet_length(session_hash)=32),
    pkce_hash BYTEA NOT NULL CHECK(octet_length(pkce_hash)=32),
    consent_hash BYTEA NOT NULL UNIQUE CHECK(octet_length(consent_hash)=32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    UNIQUE(issuer,client_id,authorization_hash),
    UNIQUE(id,host_id,session_hash),
    FOREIGN KEY(host_id,issuer,client_id,resource) REFERENCES managed_bridge.host_clients(id,issuer,client_id,resource),
    FOREIGN KEY(host_id,redirect_uri) REFERENCES managed_bridge.host_callbacks(host_id,redirect_uri)
);
CREATE TABLE managed_bridge.authorization_choice_options (
    choice_id TEXT NOT NULL REFERENCES managed_bridge.authorization_choices(id),
    connection_id TEXT NOT NULL REFERENCES managed_bridge.connections(id),
    PRIMARY KEY(choice_id,connection_id)
);
CREATE TABLE managed_bridge.issuer_grants (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    resource TEXT NOT NULL,
    session_hash BYTEA NOT NULL CHECK(octet_length(session_hash)=32),
    choice_id TEXT NOT NULL UNIQUE REFERENCES managed_bridge.authorization_choices(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    revoked_at TIMESTAMPTZ,
    -- Critical: same SSO session + fixed issuer/client can never silently
    -- switch connection or resource. Revocation does not release this key.
    UNIQUE(issuer,client_id,session_hash),
    FOREIGN KEY(workspace_id,connection_id,host_id) REFERENCES managed_bridge.connections(workspace_id,id,host_id),
    FOREIGN KEY(choice_id,host_id,session_hash) REFERENCES managed_bridge.authorization_choices(id,host_id,session_hash),
    FOREIGN KEY(choice_id,connection_id) REFERENCES managed_bridge.authorization_choice_options(choice_id,connection_id),
    FOREIGN KEY(host_id,issuer,client_id,resource) REFERENCES managed_bridge.host_clients(id,issuer,client_id,resource)
);
