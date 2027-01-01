-- No mailbox addresses, secrets or message content are stored here.
CREATE TABLE IF NOT EXISTS email_wake_progress (
    route_id TEXT PRIMARY KEY,
    cursor BIGINT NOT NULL CHECK (cursor >= 0),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt BIGINT NOT NULL DEFAULT 0,
    paused BOOLEAN NOT NULL DEFAULT FALSE
);
