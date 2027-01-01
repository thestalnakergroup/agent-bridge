-- Additive, independent schema for the optional MCP Events adapter.
-- The existing messages table is the durable, commit-ordered event journal.
CREATE TABLE IF NOT EXISTS mcp_event_subscriptions (
 id TEXT PRIMARY KEY,
 owner TEXT NOT NULL,
 event_name TEXT NOT NULL CHECK (event_name IN ('bridge.message.received','bridge.task.changed')),
 sender TEXT,
 callback TEXT NOT NULL,
 signing_key BYTEA NOT NULL,
 previous_key BYTEA,
 previous_key_until BIGINT,
 expires_at BIGINT NOT NULL,
 cursor BIGINT NOT NULL CHECK (cursor >= 0),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
 next_attempt BIGINT NOT NULL DEFAULT 0,
 disabled BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS mcp_event_subscriptions_owner ON mcp_event_subscriptions(owner);
CREATE INDEX IF NOT EXISTS mcp_event_subscriptions_due ON mcp_event_subscriptions(next_attempt) WHERE NOT disabled;
