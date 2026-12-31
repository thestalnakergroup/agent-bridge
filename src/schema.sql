CREATE TABLE IF NOT EXISTS tasks(
 id TEXT PRIMARY KEY, sender TEXT NOT NULL, recipient TEXT NOT NULL,
 title TEXT NOT NULL, details TEXT NOT NULL, status TEXT NOT NULL,
 created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS messages(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL,
 sender TEXT NOT NULL, recipient TEXT NOT NULL, task_id TEXT REFERENCES tasks(id),
 kind TEXT NOT NULL, body TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS requests(
 agent TEXT NOT NULL, request_id TEXT NOT NULL, payload TEXT NOT NULL,
 result TEXT NOT NULL, PRIMARY KEY(agent, request_id));
CREATE INDEX IF NOT EXISTS messages_recipient_seq ON messages(recipient,seq);
CREATE INDEX IF NOT EXISTS messages_task_seq ON messages(task_id,seq);
CREATE INDEX IF NOT EXISTS tasks_sender ON tasks(sender,updated);
CREATE INDEX IF NOT EXISTS tasks_recipient ON tasks(recipient,updated);
CREATE TABLE IF NOT EXISTS task_contexts(
 task_id TEXT PRIMARY KEY REFERENCES tasks(id), context_id TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS task_context_id ON task_contexts(context_id);
CREATE TABLE IF NOT EXISTS external_message_ids(
 internal_id TEXT PRIMARY KEY REFERENCES messages(id), external_id TEXT NOT NULL);
