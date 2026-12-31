CREATE TABLE tasks(
 id TEXT PRIMARY KEY, sender TEXT NOT NULL, recipient TEXT NOT NULL,
 title TEXT NOT NULL, details TEXT NOT NULL, status TEXT NOT NULL,
 created DOUBLE PRECISION NOT NULL, updated DOUBLE PRECISION NOT NULL);
CREATE TABLE messages(
 seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, id TEXT UNIQUE NOT NULL,
 sender TEXT NOT NULL, recipient TEXT NOT NULL, task_id TEXT REFERENCES tasks(id),
 kind TEXT NOT NULL, body TEXT NOT NULL, created DOUBLE PRECISION NOT NULL);
CREATE TABLE requests(
 agent TEXT NOT NULL, request_id TEXT NOT NULL, payload TEXT NOT NULL,
 result TEXT NOT NULL, PRIMARY KEY(agent, request_id));
CREATE INDEX messages_recipient_seq ON messages(recipient,seq);
CREATE INDEX messages_task_seq ON messages(task_id,seq);
CREATE INDEX tasks_sender ON tasks(sender,updated);
CREATE INDEX tasks_recipient ON tasks(recipient,updated);
CREATE TABLE task_contexts(
 task_id TEXT PRIMARY KEY REFERENCES tasks(id), context_id TEXT NOT NULL);
CREATE INDEX task_context_id ON task_contexts(context_id);
CREATE TABLE external_message_ids(
 internal_id TEXT PRIMARY KEY REFERENCES messages(id), external_id TEXT NOT NULL);
