//! Offline data plane for a verified, explicit managed connection grant.
//! No runtime routes and no static-pilot adapter use this code. Every operation
//! derives authority via the connection resolver inside its own transaction.
//! Recipient writes additionally lock and check the live target membership and
//! registered host before reading any idempotency result.
use crate::{
    connections::{Connection, VerifiedConnectionGrant, resolve_connection},
    workspaces::id,
};
use anyhow::{Result, bail, ensure};
use postgres::{Client, Row, Transaction};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub connection_id: String,
    pub alias: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    pub id: String,
    pub sender: String,
    pub recipient: String,
    pub title: String,
    pub details: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: String,
    pub sender: String,
    pub recipient: String,
    pub task_id: Option<String>,
    pub kind: String,
    pub body: String,
}

/// Bound to one recipient; this is a progress marker, not a credential. A
/// different connection cannot reuse it, even in the same human membership.
/// Sequence numbers are per-recipient, not global activity counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxCursor {
    pub recipient: String,
    pub seq: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inbox {
    pub messages: Vec<Message>,
    pub cursor: InboxCursor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskHistory {
    pub task: Task,
    pub messages: Vec<Message>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteReceipt {
    pub message_id: String,
    pub task_id: Option<String>,
    pub status: Option<String>,
}

pub struct SendMessage<'a> {
    pub recipient: &'a str,
    pub body: &'a str,
    pub task_id: Option<&'a str>,
    pub request_id: &'a str,
}
pub struct CreateTask<'a> {
    pub recipient: &'a str,
    pub title: &'a str,
    pub details: &'a str,
    pub request_id: &'a str,
}
pub struct UpdateTask<'a> {
    pub task_id: &'a str,
    pub status: &'a str,
    pub note: &'a str,
    pub request_id: &'a str,
}

fn text(value: &str, max: usize) -> Result<()> {
    ensure!(
        !value.trim().is_empty() && value.chars().count() <= max && !value.contains('\0'),
        "invalid field"
    );
    Ok(())
}

fn limit(value: i64) -> Result<()> {
    ensure!((1..=100).contains(&value), "invalid limit");
    Ok(())
}

fn task(row: &Row) -> Task {
    Task {
        id: row.get(0),
        sender: row.get(1),
        recipient: row.get(2),
        title: row.get(3),
        details: row.get(4),
        status: row.get(5),
    }
}

fn message(row: &Row) -> Message {
    Message {
        id: row.get(0),
        sender: row.get(1),
        recipient: row.get(2),
        task_id: row.get(3),
        kind: row.get(4),
        body: row.get(5),
    }
}

fn participant_task(tx: &mut Transaction<'_>, actor: &Connection, task_id: &str) -> Result<Task> {
    text(task_id, 64)?;
    let row = tx.query_opt(
        "SELECT id,sender,recipient,title,details,status FROM managed_bridge.tasks
         WHERE workspace_id=$1 AND id=$2 AND (sender=$3 OR recipient=$3)",
        &[&actor.workspace_id, &task_id, &actor.connection_id],
    )?;
    row.as_ref()
        .map(task)
        .ok_or_else(|| anyhow::anyhow!("task unavailable"))
}

fn peer(tx: &mut Transaction<'_>, actor: &Connection, recipient: &str) -> Result<()> {
    text(recipient, 64)?;
    ensure!(recipient != actor.connection_id, "recipient unavailable");
    // resolve_connection already holds the workspace lock. Share-lock the
    // recipient's host so operator disablement linearizes against delivery.
    ensure!(
        tx.query_opt(
            "SELECT c.id FROM managed_bridge.connections c
         JOIN managed_bridge.members m ON m.workspace_id=c.workspace_id AND m.id=c.member_id
         JOIN managed_bridge.host_clients h ON h.id=c.host_id
         WHERE c.workspace_id=$1 AND c.id=$2 AND c.revoked_at IS NULL
           AND m.revoked_at IS NULL AND h.revoked_at IS NULL FOR SHARE OF h",
            &[&actor.workspace_id, &recipient],
        )?
        .is_some(),
        "recipient unavailable"
    );
    Ok(())
}

/// Only public aliases and connection refs in the caller's resolved workspace.
pub fn list_peers(
    client: &mut Client,
    grant: VerifiedConnectionGrant<'_>,
    max: i64,
) -> Result<Vec<Peer>> {
    limit(max)?;
    let mut tx = client.transaction()?;
    let actor = resolve_connection(&mut tx, grant)?;
    let peers = tx
        .query(
            "SELECT c.id,c.alias FROM managed_bridge.connections c
         JOIN managed_bridge.members m ON m.workspace_id=c.workspace_id AND m.id=c.member_id
         JOIN managed_bridge.host_clients h ON h.id=c.host_id
         WHERE c.workspace_id=$1 AND c.id<>$2 AND c.revoked_at IS NULL
           AND m.revoked_at IS NULL AND h.revoked_at IS NULL ORDER BY c.alias LIMIT $3",
            &[&actor.workspace_id, &actor.connection_id, &max],
        )?
        .iter()
        .map(|row| Peer {
            connection_id: row.get(0),
            alias: row.get(1),
        })
        .collect();
    tx.commit()?;
    Ok(peers)
}

pub fn read_inbox(
    client: &mut Client,
    grant: VerifiedConnectionGrant<'_>,
    after: Option<&InboxCursor>,
    max: i64,
) -> Result<Inbox> {
    limit(max)?;
    let mut tx = client.transaction()?;
    let actor = resolve_connection(&mut tx, grant)?;
    let head: i64 = tx
        .query_opt(
            "SELECT seq FROM managed_bridge.inbox_heads WHERE workspace_id=$1 AND recipient=$2",
            &[&actor.workspace_id, &actor.connection_id],
        )?
        .map_or(0, |row| row.get(0));
    let seq = match after {
        Some(cursor) => {
            ensure!(
                cursor.recipient == actor.connection_id && (0..=head).contains(&cursor.seq),
                "cursor unavailable"
            );
            cursor.seq
        }
        None => 0,
    };
    let rows=tx.query(
        "SELECT id,sender,recipient,task_id,kind,body,recipient_seq FROM managed_bridge.messages
         WHERE workspace_id=$1 AND recipient=$2 AND recipient_seq>$3 ORDER BY recipient_seq LIMIT $4",
        &[&actor.workspace_id,&actor.connection_id,&seq,&max],
    )?;
    let cursor = InboxCursor {
        recipient: actor.connection_id,
        seq: rows.last().map_or(seq, |row| row.get(6)),
    };
    let messages = rows.iter().map(message).collect();
    tx.commit()?;
    Ok(Inbox { messages, cursor })
}

pub fn get_message(
    client: &mut Client,
    grant: VerifiedConnectionGrant<'_>,
    message_id: &str,
) -> Result<Message> {
    text(message_id, 64)?;
    let mut tx = client.transaction()?;
    let actor = resolve_connection(&mut tx, grant)?;
    let row = tx.query_opt(
        "SELECT id,sender,recipient,task_id,kind,body FROM managed_bridge.messages
         WHERE workspace_id=$1 AND id=$2 AND (sender=$3 OR recipient=$3)",
        &[&actor.workspace_id, &message_id, &actor.connection_id],
    )?;
    let Some(row) = row else {
        bail!("message unavailable");
    };
    let output = message(&row);
    tx.commit()?;
    Ok(output)
}

pub fn list_tasks(
    client: &mut Client,
    grant: VerifiedConnectionGrant<'_>,
    max: i64,
) -> Result<Vec<Task>> {
    limit(max)?;
    let mut tx = client.transaction()?;
    let actor = resolve_connection(&mut tx, grant)?;
    let tasks=tx.query(
        "SELECT id,sender,recipient,title,details,status FROM managed_bridge.tasks
         WHERE workspace_id=$1 AND (sender=$2 OR recipient=$2) ORDER BY updated_at DESC,id LIMIT $3",
        &[&actor.workspace_id,&actor.connection_id,&max],
    )?.iter().map(task).collect();
    tx.commit()?;
    Ok(tasks)
}

pub fn get_task(
    client: &mut Client,
    grant: VerifiedConnectionGrant<'_>,
    task_id: &str,
    max: i64,
) -> Result<TaskHistory> {
    limit(max)?;
    let mut tx = client.transaction()?;
    let actor = resolve_connection(&mut tx, grant)?;
    let task = participant_task(&mut tx, &actor, task_id)?;
    let mut messages: Vec<_>=tx.query(
        "SELECT id,sender,recipient,task_id,kind,body FROM managed_bridge.messages
         WHERE workspace_id=$1 AND task_id=$2 AND (sender=$3 OR recipient=$3) ORDER BY ordinal DESC LIMIT $4",
        &[&actor.workspace_id,&task_id,&actor.connection_id,&max],
    )?.iter().map(message).collect();
    messages.reverse();
    tx.commit()?;
    Ok(TaskHistory { task, messages })
}

fn cache(
    tx: &mut Transaction<'_>,
    actor: &Connection,
    request_id: &str,
    payload: &[u8],
) -> Result<Option<WriteReceipt>> {
    text(request_id, 128)?;
    let row = tx.query_opt(
        "SELECT payload_hash,message_id,task_id,status FROM managed_bridge.requests
         WHERE workspace_id=$1 AND connection_id=$2 AND request_id=$3",
        &[&actor.workspace_id, &actor.connection_id, &request_id],
    )?;
    let Some(row) = row else {
        return Ok(None);
    };
    let hash: Vec<u8> = row.get(0);
    ensure!(
        hash == payload,
        "request ID already used for a different operation"
    );
    Ok(Some(WriteReceipt {
        message_id: row.get(1),
        task_id: row.get(2),
        status: row.get(3),
    }))
}

fn remember(
    tx: &mut Transaction<'_>,
    actor: &Connection,
    request_id: &str,
    payload: &[u8],
    receipt: &WriteReceipt,
) -> Result<()> {
    tx.execute(
        "INSERT INTO managed_bridge.requests(workspace_id,connection_id,request_id,payload_hash,message_id,task_id,status)
         VALUES($1,$2,$3,$4,$5,$6,$7)",
        &[&actor.workspace_id,&actor.connection_id,&request_id,&payload,&receipt.message_id,&receipt.task_id,&receipt.status],
    )?;
    Ok(())
}

fn fingerprint(parts: &[Option<&str>]) -> Result<Vec<u8>> {
    // A structured encoding preserves argument boundaries and distinguishes
    // missing task ID from a string; raw message bodies are not copied here.
    Ok(Sha256::digest(serde_json::to_vec(parts)?).to_vec())
}

fn append(
    tx: &mut Transaction<'_>,
    actor: &Connection,
    recipient: &str,
    body: &str,
    kind: &str,
    related: Option<&Task>,
) -> Result<String> {
    // Per-recipient increment and message insert occur under workspace lock in
    // one transaction. Rollbacks cannot advance a recipient's cursor.
    let seq:i64=tx.query_one(
        "INSERT INTO managed_bridge.inbox_heads(workspace_id,recipient,seq) VALUES($1,$2,1)
         ON CONFLICT(workspace_id,recipient) DO UPDATE SET seq=managed_bridge.inbox_heads.seq+1 RETURNING seq",
        &[&actor.workspace_id,&recipient],
    )?.get(0);
    let message_id = id();
    let task_id = related.map(|task| task.id.as_str());
    let task_sender = related.map(|task| task.sender.as_str());
    let task_recipient = related.map(|task| task.recipient.as_str());
    tx.execute(
        "INSERT INTO managed_bridge.messages(workspace_id,id,recipient_seq,sender,recipient,task_id,task_sender,task_recipient,kind,body)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        &[&actor.workspace_id,&message_id,&seq,&actor.connection_id,&recipient,&task_id,&task_sender,&task_recipient,&kind,&body],
    )?;
    crate::managed_wakes::enqueue_for_message(tx, &actor.workspace_id, recipient, &message_id)?;
    Ok(message_id)
}

pub fn send_message(
    client: &mut Client,
    grant: VerifiedConnectionGrant<'_>,
    command: SendMessage<'_>,
) -> Result<WriteReceipt> {
    text(command.body, 8000)?;
    let mut tx = client.transaction()?;
    let actor = resolve_connection(&mut tx, grant)?;
    peer(&mut tx, &actor, command.recipient)?;
    let related = command
        .task_id
        .map(|tid| participant_task(&mut tx, &actor, tid))
        .transpose()?;
    if let Some(task) = &related {
        ensure!(
            (task.sender == actor.connection_id && task.recipient == command.recipient)
                || (task.recipient == actor.connection_id && task.sender == command.recipient),
            "task unavailable"
        );
    }
    let hash = fingerprint(&[
        Some("message"),
        Some(command.recipient),
        Some(command.body),
        command.task_id,
    ])?;
    if let Some(result) = cache(&mut tx, &actor, command.request_id, &hash)? {
        tx.commit()?;
        return Ok(result);
    }
    let message_id = append(
        &mut tx,
        &actor,
        command.recipient,
        command.body,
        "message",
        related.as_ref(),
    )?;
    let result = WriteReceipt {
        message_id,
        task_id: command.task_id.map(str::to_owned),
        status: None,
    };
    remember(&mut tx, &actor, command.request_id, &hash, &result)?;
    tx.commit()?;
    Ok(result)
}

pub fn create_task(
    client: &mut Client,
    grant: VerifiedConnectionGrant<'_>,
    command: CreateTask<'_>,
) -> Result<WriteReceipt> {
    text(command.title, 160)?;
    text(command.details, 8000)?;
    let mut tx = client.transaction()?;
    let actor = resolve_connection(&mut tx, grant)?;
    peer(&mut tx, &actor, command.recipient)?;
    let hash = fingerprint(&[
        Some("create_task"),
        Some(command.recipient),
        Some(command.title),
        Some(command.details),
    ])?;
    if let Some(result) = cache(&mut tx, &actor, command.request_id, &hash)? {
        tx.commit()?;
        return Ok(result);
    }
    let task = Task {
        id: id(),
        sender: actor.connection_id.clone(),
        recipient: command.recipient.to_owned(),
        title: command.title.to_owned(),
        details: command.details.to_owned(),
        status: "pending".to_owned(),
    };
    tx.execute(
        "INSERT INTO managed_bridge.tasks(workspace_id,id,sender,recipient,title,details,status)
         VALUES($1,$2,$3,$4,$5,$6,'pending')",
        &[
            &actor.workspace_id,
            &task.id,
            &task.sender,
            &task.recipient,
            &task.title,
            &task.details,
        ],
    )?;
    let message_id = append(
        &mut tx,
        &actor,
        command.recipient,
        command.title,
        "task_requested",
        Some(&task),
    )?;
    let receipt = WriteReceipt {
        message_id,
        task_id: Some(task.id),
        status: Some(task.status),
    };
    remember(&mut tx, &actor, command.request_id, &hash, &receipt)?;
    tx.commit()?;
    Ok(receipt)
}

pub fn update_task(
    client: &mut Client,
    grant: VerifiedConnectionGrant<'_>,
    command: UpdateTask<'_>,
) -> Result<WriteReceipt> {
    text(command.note, 8000)?;
    let mut tx = client.transaction()?;
    let actor = resolve_connection(&mut tx, grant)?;
    let task = participant_task(&mut tx, &actor, command.task_id)?;
    let other = if command.status == "canceled" {
        ensure!(
            task.sender == actor.connection_id,
            "only requester can cancel"
        );
        &task.recipient
    } else {
        ensure!(
            task.recipient == actor.connection_id,
            "only assignee can update"
        );
        &task.sender
    };
    ensure!(
        matches!(
            command.status,
            "accepted" | "in_progress" | "needs_input" | "declined" | "completed" | "canceled"
        ),
        "invalid status"
    );
    peer(&mut tx, &actor, other)?;
    let hash = fingerprint(&[
        Some("update_task"),
        Some(command.task_id),
        Some(command.status),
        Some(command.note),
    ])?;
    // Replay still needs live actor/peer and matching participant authority; a
    // legitimate retry after the task advanced returns its original receipt.
    if let Some(result) = cache(&mut tx, &actor, command.request_id, &hash)? {
        tx.commit()?;
        return Ok(result);
    }
    let allowed = if command.status == "canceled" {
        matches!(
            task.status.as_str(),
            "pending" | "accepted" | "in_progress" | "needs_input"
        )
    } else {
        match task.status.as_str() {
            "pending" => matches!(command.status, "accepted" | "declined"),
            "accepted" => matches!(
                command.status,
                "in_progress" | "needs_input" | "completed" | "declined"
            ),
            "in_progress" => matches!(command.status, "needs_input" | "completed" | "declined"),
            "needs_input" => matches!(command.status, "in_progress" | "completed" | "declined"),
            _ => false,
        }
    };
    ensure!(allowed, "invalid task transition");
    tx.execute("UPDATE managed_bridge.tasks SET status=$3,updated_at=clock_timestamp() WHERE workspace_id=$1 AND id=$2",
        &[&actor.workspace_id,&task.id,&command.status])?;
    let message_id = append(
        &mut tx,
        &actor,
        other,
        command.note,
        &format!("task_{}", command.status),
        Some(&task),
    )?;
    let receipt = WriteReceipt {
        message_id,
        task_id: Some(task.id),
        status: Some(command.status.to_owned()),
    };
    remember(&mut tx, &actor, command.request_id, &hash, &receipt)?;
    tx.commit()?;
    Ok(receipt)
}
