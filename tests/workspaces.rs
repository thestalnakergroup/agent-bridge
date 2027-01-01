//! Disposable PostgreSQL integration test. Never point the fixture at production.
use agent_bridge::{connections::*, managed_data::*, managed_wakes::*, workspaces::*};
use postgres::{Config, NoTls};
use std::{env, thread};
use uuid::Uuid;

const OWNER: VerifiedIdentity<'static> = VerifiedIdentity {
    issuer: "https://issuer.example.invalid",
    subject: "owner",
};
const OTHER: VerifiedIdentity<'static> = VerifiedIdentity {
    issuer: "https://other.example.invalid",
    subject: "owner",
};
const PEER: VerifiedIdentity<'static> = VerifiedIdentity {
    issuer: "https://issuer.example.invalid",
    subject: "peer",
};
const THIRD: VerifiedIdentity<'static> = VerifiedIdentity {
    issuer: "https://issuer.example.invalid",
    subject: "third",
};

#[test]
fn managed_membership_transactions() -> anyhow::Result<()> {
    with_database(run)
}

#[test]
fn managed_connection_transactions() -> anyhow::Result<()> {
    with_database(run_connections)
}

#[test]
fn managed_data_transactions() -> anyhow::Result<()> {
    with_database(run_data)
}

#[test]
fn managed_wake_transactions() -> anyhow::Result<()> {
    with_database(run_wakes)
}

#[test]
fn managed_issuer_consent_transactions() -> anyhow::Result<()> {
    with_database(run_consent)
}

fn with_database(test: fn(Config) -> anyhow::Result<()>) -> anyhow::Result<()> {
    let Ok(url) = env::var("BRIDGE_TEST_DATABASE_URL") else {
        eprintln!("BRIDGE_TEST_DATABASE_URL absent; skipping PostgreSQL integration");
        return Ok(());
    };
    let mut config: Config = url.parse()?;
    // Never accept an arbitrary configured database or a real application role.
    anyhow::ensure!(
        config.get_user() == Some("bridge_test")
            && config.get_dbname() == Some("postgres")
            && config.get_hosts().len() == 1
            && matches!(&config.get_hosts()[0], postgres::config::Host::Tcp(host) if host == "127.0.0.1"),
        "managed integration requires a disposable loopback bridge_test/postgres database"
    );
    let mut admin = config.connect(NoTls)?;
    let db = format!("managed_test_{}", Uuid::new_v4().simple());
    admin.batch_execute(&format!("CREATE DATABASE \"{db}\""))?;
    config.dbname(&db);
    let test = test(config);
    admin.batch_execute(&format!("DROP DATABASE \"{db}\" WITH (FORCE)"))?;
    test
}

fn run(config: Config) -> anyhow::Result<()> {
    let mut client = config.connect(NoTls)?;
    install_schema(&mut client)?;
    assert!(install_schema(&mut client).is_err());
    let one = create_workspace(&mut client, OWNER, "owner")?;
    let two = create_workspace(&mut client, OWNER, "owner")?;
    let three = create_workspace(&mut client, OTHER, "owner")?;
    assert_ne!(one.workspace_id, two.workspace_id);
    assert_ne!(one.member_id, two.member_id);
    assert_eq!(
        client
            .query_one("SELECT count(*) FROM managed_bridge.accounts", &[])?
            .get::<_, i64>(0),
        2
    );
    let ws = &one.workspace_id;
    assert!(issue_invite(&mut client, ws, OTHER, PEER, "peer", 60).is_err());
    assert!(issue_invite(&mut client, ws, OWNER, PEER, "owner", 60).is_err());
    assert!(issue_invite(&mut client, ws, OWNER, PEER, "peer", 0).is_err());
    let invite = issue_invite(&mut client, ws, OWNER, PEER, "peer", 60)?;
    let stored_hash: Vec<u8> = client
        .query_one(
            "SELECT token_hash FROM managed_bridge.invites WHERE id = $1",
            &[&invite.id],
        )?
        .get(0);
    assert_eq!(stored_hash.len(), 32);
    assert_ne!(stored_hash, invite.code.as_bytes());
    assert!(redeem_invite(&mut client, &two.workspace_id, PEER, &invite.code).is_err());
    assert!(redeem_invite(&mut client, ws, OTHER, &invite.code).is_err());
    assert!(cancel_invite(&mut client, &three.workspace_id, OTHER, &invite.id).is_err());
    // Concurrent duplicate redemption: exactly one membership and consumption.
    let c = config.clone();
    let code = invite.code.clone();
    let w = ws.clone();
    let worker =
        thread::spawn(move || redeem_invite(&mut c.connect(NoTls).unwrap(), &w, PEER, &code));
    let local = redeem_invite(&mut client, ws, PEER, &invite.code);
    let remote = worker.join().expect("redemption worker panicked");
    let peer = match (local, remote) {
        (Ok(m), Err(_)) | (Err(_), Ok(m)) => m,
        _ => panic!("expected exactly one redemption"),
    };
    assert!(redeem_invite(&mut client, ws, PEER, &invite.code).is_err());
    assert!(issue_invite(&mut client, ws, PEER, THIRD, "third", 60).is_err());
    assert!(revoke_member(&mut client, &two.workspace_id, OWNER, &peer.member_id).is_err());
    assert!(revoke_member(&mut client, ws, OWNER, &one.member_id).is_err());
    {
        let mut tx = client.transaction()?;
        assert_eq!(resolve_active_membership(&mut tx, ws, PEER)?, peer);
        assert!(resolve_active_membership(&mut tx, &two.workspace_id, PEER).is_err());
        tx.commit()?;
    }
    revoke_member(&mut client, ws, OWNER, &peer.member_id)?;
    {
        let mut tx = client.transaction()?;
        assert!(resolve_active_membership(&mut tx, ws, PEER).is_err());
        tx.commit()?;
    }
    assert!(issue_invite(&mut client, ws, OWNER, THIRD, "peer", 60).is_err());
    assert!(issue_invite(&mut client, ws, OWNER, PEER, "new_alias", 60).is_err());
    // Canceled and expired invitations cannot be redeemed.
    let canceled = issue_invite(&mut client, ws, OWNER, THIRD, "third", 60)?;
    cancel_invite(&mut client, ws, OWNER, &canceled.id)?;
    assert!(redeem_invite(&mut client, ws, THIRD, &canceled.code).is_err());
    let expired = issue_invite(&mut client, ws, OWNER, THIRD, "third", 60)?;
    client.execute("UPDATE managed_bridge.invites SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1", &[&expired.id])?;
    assert!(redeem_invite(&mut client, ws, THIRD, &expired.code).is_err());
    // A duplicate pending invite can collide on membership creation. Failure
    // must roll back consumption rather than falsely mark the invite used.
    let first = issue_invite(&mut client, ws, OWNER, THIRD, "third", 60)?;
    let duplicate = issue_invite(&mut client, ws, OWNER, THIRD, "third", 60)?;
    redeem_invite(&mut client, ws, THIRD, &first.code)?;
    assert!(redeem_invite(&mut client, ws, THIRD, &duplicate.code).is_err());
    assert!(
        client
            .query_one(
                "SELECT consumed_at IS NULL FROM managed_bridge.invites WHERE id = $1",
                &[&duplicate.id]
            )?
            .get::<_, bool>(0)
    );
    // Cancellation and redemption must linearize on the workspace lock.
    let pending = issue_invite(&mut client, &two.workspace_id, OWNER, PEER, "peer", 60)?;
    let c = config.clone();
    let w = two.workspace_id.clone();
    let code = pending.code.clone();
    let worker =
        thread::spawn(move || redeem_invite(&mut c.connect(NoTls).unwrap(), &w, PEER, &code));
    let cancel = cancel_invite(&mut client, &two.workspace_id, OWNER, &pending.id);
    let redeem = worker.join().expect("redemption worker panicked");
    assert_ne!(cancel.is_ok(), redeem.is_ok());
    // Synthetic fixture only: promote an existing second membership directly.
    // No production API supports owner promotion yet. Race that owner's grant
    // against revocation and reject a grant even if issued just before revoke.
    let owner2_invite = issue_invite(
        &mut client,
        &three.workspace_id,
        OTHER,
        THIRD,
        "second_owner",
        60,
    )?;
    let owner2 = redeem_invite(&mut client, &three.workspace_id, THIRD, &owner2_invite.code)?;
    client.execute(
        "UPDATE managed_bridge.members SET role = 'owner' WHERE workspace_id = $1 AND id = $2",
        &[&three.workspace_id, &owner2.member_id],
    )?;
    let c = config.clone();
    let w = three.workspace_id.clone();
    let worker = thread::spawn(move || {
        issue_invite(&mut c.connect(NoTls).unwrap(), &w, THIRD, PEER, "peer", 60)
    });
    revoke_member(&mut client, &three.workspace_id, OTHER, &owner2.member_id)?;
    if let Ok(grant) = worker.join().expect("grant worker panicked") {
        assert!(redeem_invite(&mut client, &three.workspace_id, PEER, &grant.code).is_err());
    }
    assert!(issue_invite(&mut client, &three.workspace_id, THIRD, PEER, "peer", 60).is_err());
    Ok(())
}

const RESOURCE: &str = "https://bridge.example.invalid/mcp";
const HOST_CLIENT: &str = "assistant-host";

fn verified_grant<'a>(
    identity: VerifiedIdentity<'a>,
    connection: &'a Connection,
) -> VerifiedConnectionGrant<'a> {
    VerifiedConnectionGrant {
        identity,
        oauth_client_id: HOST_CLIENT,
        resource: RESOURCE,
        connection_id: &connection.connection_id,
        expires_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600,
        provider_binding: None,
    }
}

fn run_connections(config: Config) -> anyhow::Result<()> {
    use std::{sync::mpsc, time::Duration};
    let mut client = config.connect(NoTls)?;
    install_schema(&mut client)?;
    let one = create_workspace(&mut client, OWNER, "owner")?;
    let two = create_workspace(&mut client, OWNER, "owner")?;
    let three = create_workspace(&mut client, OTHER, "owner")?;
    let host = register_host(&mut client, OWNER.issuer, HOST_CLIENT, RESOURCE)?;
    let other_host = register_host(&mut client, OTHER.issuer, HOST_CLIENT, RESOURCE)?;
    assert!(register_host(&mut client, OWNER.issuer, HOST_CLIENT, RESOURCE).is_err());
    assert!(
        register_host(
            &mut client,
            OWNER.issuer,
            HOST_CLIENT,
            "https://user:secret@bridge.example.invalid/mcp"
        )
        .is_err()
    );
    assert!(
        register_host(
            &mut client,
            OWNER.issuer,
            HOST_CLIENT,
            "http://bridge.example.invalid/mcp"
        )
        .is_err()
    );
    assert!(
        create_connection(
            &mut client,
            &one.workspace_id,
            OTHER,
            &other_host,
            "false-owner"
        )
        .is_err()
    );
    assert!(
        create_connection(
            &mut client,
            &one.workspace_id,
            OWNER,
            &other_host,
            "mismatched-issuer"
        )
        .is_err()
    );
    let first = create_connection(&mut client, &one.workspace_id, OWNER, &host, "assistant")?;
    let second = create_connection(&mut client, &two.workspace_id, OWNER, &host, "assistant")?;
    let third = create_connection(
        &mut client,
        &one.workspace_id,
        OWNER,
        &host,
        "second-assistant",
    )?;
    let foreign = create_connection(
        &mut client,
        &three.workspace_id,
        OTHER,
        &other_host,
        "assistant",
    )?;
    assert_ne!(first.connection_id, second.connection_id);
    assert_eq!(first.member_id, third.member_id);
    assert_ne!(first.member_id, second.member_id);
    assert!(create_connection(&mut client, &one.workspace_id, OWNER, &host, "assistant").is_err());
    // Exact grant constraints independently block altered issuer, subject,
    // client, resource and invalid selectors. No caller workspace parameter.
    {
        let mut tx = client.transaction()?;
        assert_eq!(
            resolve_connection(&mut tx, verified_grant(OWNER, &first))?,
            first
        );
        assert_eq!(
            resolve_connection(&mut tx, verified_grant(OWNER, &second))?,
            second
        );
        assert_eq!(
            resolve_connection(&mut tx, verified_grant(OWNER, &third))?,
            third
        );
        assert_eq!(
            resolve_connection(&mut tx, verified_grant(OTHER, &foreign))?,
            foreign
        );
        assert!(resolve_connection(&mut tx, verified_grant(OTHER, &first)).is_err());
        assert!(resolve_connection(&mut tx, verified_grant(PEER, &first)).is_err());
        let grant = verified_grant(OWNER, &first);
        assert!(
            resolve_connection(
                &mut tx,
                VerifiedConnectionGrant {
                    oauth_client_id: "other-host",
                    ..grant
                }
            )
            .is_err()
        );
        assert!(
            resolve_connection(
                &mut tx,
                VerifiedConnectionGrant {
                    resource: "https://bridge.example.invalid/api",
                    ..grant
                }
            )
            .is_err()
        );
        assert!(
            resolve_connection(
                &mut tx,
                VerifiedConnectionGrant {
                    connection_id: "assistant",
                    ..grant
                }
            )
            .is_err()
        );
        assert!(
            resolve_connection(
                &mut tx,
                VerifiedConnectionGrant {
                    connection_id: "",
                    ..grant
                }
            )
            .is_err()
        );
        tx.commit()?;
    }
    // Higher isolation snapshot could bypass revocation freshness; reject it.
    {
        let mut tx = client
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::RepeatableRead)
            .start()?;
        assert!(resolve_connection(&mut tx, verified_grant(OWNER, &first)).is_err());
        tx.rollback()?;
    }
    let invite = issue_invite(&mut client, &one.workspace_id, OWNER, PEER, "peer", 60)?;
    let peer = redeem_invite(&mut client, &one.workspace_id, PEER, &invite.code)?;
    let peer_agent = create_connection(&mut client, &one.workspace_id, PEER, &host, "peer-agent")?;
    assert_eq!(peer_agent.member_id, peer.member_id);
    assert!(revoke_connection(&mut client, &one.workspace_id, PEER, &first.connection_id).is_err());
    assert!(
        revoke_connection(&mut client, &two.workspace_id, OWNER, &first.connection_id).is_err()
    );
    // Revocation waits until a scoped authority transaction finishes.
    {
        let mut tx = client.transaction()?;
        assert_eq!(
            resolve_connection(&mut tx, verified_grant(PEER, &peer_agent))?,
            peer_agent
        );
        let c = config.clone();
        let w = one.workspace_id.clone();
        let connection_id = peer_agent.connection_id.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut conn = c.connect(NoTls).unwrap();
            started_tx.send(()).unwrap();
            done_tx
                .send(revoke_connection(&mut conn, &w, OWNER, &connection_id))
                .unwrap();
        });
        started_rx.recv()?;
        assert!(matches!(
            done_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        tx.commit()?;
        done_rx.recv_timeout(Duration::from_secs(10))??;
        worker.join().expect("revocation worker panicked");
    }
    {
        let mut tx = client.transaction()?;
        assert!(resolve_connection(&mut tx, verified_grant(PEER, &peer_agent)).is_err());
        assert_eq!(
            resolve_connection(&mut tx, verified_grant(OWNER, &first))?,
            first
        );
        tx.commit()?;
    }
    assert!(create_connection(&mut client, &one.workspace_id, PEER, &host, "peer-agent").is_err());
    let after = create_connection(
        &mut client,
        &one.workspace_id,
        PEER,
        &host,
        "new-peer-agent",
    )?;
    revoke_member(&mut client, &one.workspace_id, OWNER, &peer.member_id)?;
    {
        let mut tx = client.transaction()?;
        assert!(resolve_connection(&mut tx, verified_grant(PEER, &after)).is_err());
        tx.commit()?;
    }
    assert!(create_connection(&mut client, &one.workspace_id, PEER, &host, "yet-another").is_err());
    // Self revocation is local; disabling the registered host invalidates
    // every remaining connection at this issuer only, preserving history.
    revoke_connection(&mut client, &one.workspace_id, OWNER, &first.connection_id)?;
    {
        let mut tx = client.transaction()?;
        assert_eq!(
            resolve_connection(&mut tx, verified_grant(OWNER, &second))?,
            second
        );
        let c = config.clone();
        let h = host.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut conn = c.connect(NoTls).unwrap();
            started_tx.send(()).unwrap();
            done_tx.send(revoke_host(&mut conn, &h)).unwrap();
        });
        started_rx.recv()?;
        assert!(matches!(
            done_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        tx.commit()?;
        done_rx.recv_timeout(Duration::from_secs(10))??;
        worker.join().expect("host revocation worker panicked");
    }
    {
        let mut tx = client.transaction()?;
        assert!(resolve_connection(&mut tx, verified_grant(OWNER, &second)).is_err());
        assert!(resolve_connection(&mut tx, verified_grant(OWNER, &third)).is_err());
        assert_eq!(
            resolve_connection(&mut tx, verified_grant(OTHER, &foreign))?,
            foreign
        );
        tx.commit()?;
    }
    assert!(
        create_connection(
            &mut client,
            &one.workspace_id,
            OWNER,
            &host,
            "new-owner-agent"
        )
        .is_err()
    );
    assert!(register_host(&mut client, OWNER.issuer, HOST_CLIENT, RESOURCE).is_err());
    Ok(())
}

fn run_data(config: Config) -> anyhow::Result<()> {
    let mut client = config.connect(NoTls)?;
    install_schema(&mut client)?;
    let one = create_workspace(&mut client, OWNER, "owner")?;
    let two = create_workspace(&mut client, OWNER, "owner")?;
    let other = create_workspace(&mut client, OTHER, "owner")?;
    let host = register_host(&mut client, OWNER.issuer, HOST_CLIENT, RESOURCE)?;
    let other_host = register_host(&mut client, OTHER.issuer, HOST_CLIENT, RESOURCE)?;
    let a = create_connection(&mut client, &one.workspace_id, OWNER, &host, "agent-a")?;
    let b = create_connection(&mut client, &one.workspace_id, OWNER, &host, "agent-b")?;
    let c = create_connection(&mut client, &one.workspace_id, OWNER, &host, "agent-c")?;
    let a2 = create_connection(&mut client, &two.workspace_id, OWNER, &host, "agent-a")?;
    let b2 = create_connection(&mut client, &two.workspace_id, OWNER, &host, "agent-b")?;
    let foreign = create_connection(
        &mut client,
        &other.workspace_id,
        OTHER,
        &other_host,
        "agent-a",
    )?;
    let ga = verified_grant(OWNER, &a);
    let gb = verified_grant(OWNER, &b);
    let gc = verified_grant(OWNER, &c);
    let ga2 = verified_grant(OWNER, &a2);
    let gb2 = verified_grant(OWNER, &b2);
    let gf = verified_grant(OTHER, &foreign);
    assert_eq!(
        list_peers(&mut client, ga, 100)?
            .iter()
            .map(|p| p.alias.as_str())
            .collect::<Vec<_>>(),
        vec!["agent-b", "agent-c"]
    );
    assert_eq!(
        list_peers(&mut client, ga2, 100)?
            .iter()
            .map(|p| p.alias.as_str())
            .collect::<Vec<_>>(),
        vec!["agent-b"]
    );
    assert!(list_peers(&mut client, gf, 100)?.is_empty());

    let simple = |recipient, request_id| SendMessage {
        recipient,
        body: "synthetic",
        task_id: None,
        request_id,
    };
    assert!(send_message(&mut client, ga, simple(&b2.connection_id, "foreign")).is_err());
    assert!(send_message(&mut client, ga, simple(&a.connection_id, "self")).is_err());
    assert!(send_message(&mut client, gf, simple(&b.connection_id, "foreign")).is_err());
    let first = send_message(&mut client, ga, simple(&b.connection_id, "repeat"))?;
    assert_eq!(
        send_message(&mut client, ga, simple(&b.connection_id, "repeat"))?,
        first
    );
    assert!(
        send_message(
            &mut client,
            ga,
            SendMessage {
                body: "changed",
                ..simple(&b.connection_id, "repeat")
            }
        )
        .is_err()
    );
    let cross = send_message(&mut client, ga2, simple(&b2.connection_id, "repeat"))?;
    let intra = send_message(&mut client, gc, simple(&b.connection_id, "repeat"))?;
    assert_ne!(first.message_id, cross.message_id);
    assert_ne!(first.message_id, intra.message_id);
    assert!(get_message(&mut client, gc, &first.message_id).is_err());
    assert!(get_message(&mut client, ga2, &first.message_id).is_err());
    assert!(get_message(&mut client, gf, &first.message_id).is_err());
    assert_eq!(
        get_message(&mut client, gb, &first.message_id)?.body,
        "synthetic"
    );
    let page1 = read_inbox(&mut client, gb, None, 1)?;
    assert_eq!(page1.messages.len(), 1);
    assert_eq!(page1.messages[0].id, first.message_id);
    assert_eq!(page1.cursor.seq, 1);
    assert!(read_inbox(&mut client, gb2, Some(&page1.cursor), 100).is_err());
    assert!(read_inbox(&mut client, gc, Some(&page1.cursor), 100).is_err());
    let page2 = read_inbox(&mut client, gb, Some(&page1.cursor), 100)?;
    assert_eq!(page2.messages[0].id, intra.message_id);
    assert_eq!(page2.cursor.seq, 2);
    let empty = read_inbox(&mut client, gb, Some(&page2.cursor), 100)?;
    assert!(empty.messages.is_empty());
    assert_eq!(empty.cursor, page2.cursor);
    assert_eq!(read_inbox(&mut client, gb2, None, 100)?.cursor.seq, 1);
    assert!(
        read_inbox(
            &mut client,
            gb,
            Some(&InboxCursor {
                recipient: b.connection_id.clone(),
                seq: 100_000
            }),
            100
        )
        .is_err()
    );
    assert!(read_inbox(&mut client, gb, None, 101).is_err());

    let task_command = |recipient, request_id| CreateTask {
        recipient,
        title: "Synthetic task",
        details: "No private data",
        request_id,
    };
    assert!(
        create_task(
            &mut client,
            ga,
            task_command(&b2.connection_id, "foreign-task")
        )
        .is_err()
    );
    assert!(create_task(&mut client, ga, task_command(&b.connection_id, "repeat")).is_err());
    let receipt = create_task(&mut client, ga, task_command(&b.connection_id, "task"))?;
    assert_eq!(
        create_task(&mut client, ga, task_command(&b.connection_id, "task"))?,
        receipt
    );
    let tid = receipt.task_id.as_deref().unwrap();
    assert!(get_task(&mut client, gc, tid, 100).is_err());
    assert!(get_task(&mut client, ga2, tid, 100).is_err());
    assert!(get_task(&mut client, gf, tid, 100).is_err());
    assert!(list_tasks(&mut client, gc, 100)?.is_empty());
    assert!(list_tasks(&mut client, ga2, 100)?.is_empty());
    assert_eq!(list_tasks(&mut client, gb, 100)?[0].id, tid);
    assert!(
        send_message(
            &mut client,
            ga,
            SendMessage {
                task_id: Some(tid),
                ..simple(&c.connection_id, "invalid-link")
            }
        )
        .is_err()
    );
    assert!(
        send_message(
            &mut client,
            ga2,
            SendMessage {
                task_id: Some(tid),
                ..simple(&b2.connection_id, "foreign-link")
            }
        )
        .is_err()
    );
    assert!(
        send_message(
            &mut client,
            gc,
            SendMessage {
                task_id: Some(tid),
                ..simple(&b.connection_id, "foreign-link")
            }
        )
        .is_err()
    );
    let reply = send_message(
        &mut client,
        gb,
        SendMessage {
            task_id: Some(tid),
            ..simple(&a.connection_id, "reply")
        },
    )?;
    assert_eq!(
        get_message(&mut client, ga, &reply.message_id)?
            .task_id
            .as_deref(),
        Some(tid)
    );
    let change = |status, request_id| UpdateTask {
        task_id: tid,
        status,
        note: "Synthetic transition",
        request_id,
    };
    assert!(update_task(&mut client, gb, change("completed", "bad-complete")).is_err());
    assert!(update_task(&mut client, ga, change("accepted", "sender-accept")).is_err());
    assert!(update_task(&mut client, gb, change("canceled", "assignee-cancel")).is_err());
    assert!(update_task(&mut client, ga2, change("canceled", "cross-tenant")).is_err());
    let accepted = update_task(&mut client, gb, change("accepted", "accept"))?;
    update_task(&mut client, gb, change("needs_input", "input"))?;
    update_task(&mut client, gb, change("in_progress", "resume"))?;
    update_task(&mut client, gb, change("completed", "finish"))?;
    assert_eq!(
        update_task(&mut client, gb, change("accepted", "accept"))?,
        accepted
    );
    assert!(update_task(&mut client, gb, change("declined", "terminal")).is_err());
    assert!(update_task(&mut client, ga, change("canceled", "terminal")).is_err());
    let history = get_task(&mut client, ga, tid, 100)?;
    assert_eq!(history.task.status, "completed");
    assert_eq!(
        history
            .messages
            .iter()
            .map(|m| m.kind.as_str())
            .collect::<Vec<_>>(),
        vec![
            "task_requested",
            "message",
            "task_accepted",
            "task_needs_input",
            "task_in_progress",
            "task_completed"
        ]
    );
    let canceled = create_task(
        &mut client,
        ga,
        task_command(&b.connection_id, "cancel-task"),
    )?;
    update_task(
        &mut client,
        ga,
        UpdateTask {
            task_id: canceled.task_id.as_deref().unwrap(),
            status: "canceled",
            note: "Synthetic cancellation",
            request_id: "cancel",
        },
    )?;

    // Direct malicious SQL must still fail cross-workspace references and
    // receipts which point to another sender's message; application checks
    // are not the only line of defense.
    let wrong_id = Uuid::new_v4().to_string();
    assert!(client.execute("INSERT INTO managed_bridge.tasks(workspace_id,id,sender,recipient,title,details,status) VALUES($1,$2,$3,$4,'x','x','pending')",
      &[&one.workspace_id,&wrong_id,&a.connection_id,&b2.connection_id]).is_err());
    assert!(client.execute("INSERT INTO managed_bridge.messages(workspace_id,id,recipient_seq,sender,recipient,task_id,task_sender,task_recipient,kind,body) VALUES($1,$2,999,$3,$4,$5,$6,$7,'message','x')",
      &[&two.workspace_id,&wrong_id,&a2.connection_id,&b2.connection_id,&tid,&a.connection_id,&b.connection_id]).is_err());
    assert!(client.execute("INSERT INTO managed_bridge.requests(workspace_id,connection_id,request_id,payload_hash,message_id) VALUES($1,$2,'forged',$3,$4)",
      &[&one.workspace_id,&c.connection_id,&vec![0u8;32],&first.message_id]).is_err());

    // Synthetic failure injection after both new task and inbox append:
    // the idempotency insert constraint rolls back every preceding write.
    let previous_cursor = read_inbox(&mut client, gb, None, 100)?.cursor;
    let previous_tasks = list_tasks(&mut client, ga, 100)?.len();
    client.batch_execute("ALTER TABLE managed_bridge.requests ADD CONSTRAINT synthetic_failure CHECK (request_id <> 'forced-failure')")?;
    assert!(
        create_task(
            &mut client,
            ga,
            task_command(&b.connection_id, "forced-failure")
        )
        .is_err()
    );
    assert_eq!(list_tasks(&mut client, ga, 100)?.len(), previous_tasks);
    assert_eq!(
        read_inbox(&mut client, gb, None, 100)?.cursor,
        previous_cursor
    );
    client
        .batch_execute("ALTER TABLE managed_bridge.requests DROP CONSTRAINT synthetic_failure")?;
    create_task(
        &mut client,
        ga,
        task_command(&b.connection_id, "forced-failure"),
    )?;
    assert_eq!(
        read_inbox(&mut client, gb, None, 100)?.cursor.seq,
        previous_cursor.seq + 1
    );

    // Concurrent retries produce exactly one write and an identical receipt.
    let remote = config.clone();
    let sender = a.clone();
    let recipient = b.connection_id.clone();
    let worker = thread::spawn(move || {
        send_message(
            &mut remote.connect(NoTls).unwrap(),
            verified_grant(OWNER, &sender),
            SendMessage {
                recipient: &recipient,
                body: "parallel",
                task_id: None,
                request_id: "parallel-key",
            },
        )
    });
    let local = send_message(
        &mut client,
        ga,
        SendMessage {
            recipient: &b.connection_id,
            body: "parallel",
            task_id: None,
            request_id: "parallel-key",
        },
    )?;
    assert_eq!(worker.join().expect("retry worker panicked")?, local);
    assert_eq!(
        read_inbox(&mut client, gb, None, 100)?
            .messages
            .iter()
            .filter(|m| m.id == local.message_id)
            .count(),
        1
    );

    // Revocation races a new write. If write linearized first it may commit;
    // no cached or new operations may succeed once the revoke completes.
    let remote = config.clone();
    let sender = c.clone();
    let recipient = b.connection_id.clone();
    let worker = thread::spawn(move || {
        send_message(
            &mut remote.connect(NoTls).unwrap(),
            verified_grant(OWNER, &sender),
            SendMessage {
                recipient: &recipient,
                body: "race",
                task_id: None,
                request_id: "race",
            },
        )
    });
    revoke_connection(&mut client, &one.workspace_id, OWNER, &c.connection_id)?;
    let _ = worker.join().expect("race worker panicked");
    assert!(send_message(&mut client, gc, simple(&b.connection_id, "repeat")).is_err());
    assert!(send_message(&mut client, gc, simple(&b.connection_id, "fresh")).is_err());
    assert!(read_inbox(&mut client, gc, None, 100).is_err());
    assert!(get_message(&mut client, gc, &intra.message_id).is_err());
    assert!(
        !list_peers(&mut client, ga, 100)?
            .iter()
            .any(|p| p.connection_id == c.connection_id)
    );
    revoke_connection(&mut client, &one.workspace_id, OWNER, &b.connection_id)?;
    assert!(send_message(&mut client, ga, simple(&b.connection_id, "repeat")).is_err());
    assert!(create_task(&mut client, ga, task_command(&b.connection_id, "task")).is_err());
    // Existing history is retained for the remaining active participant.
    assert_eq!(
        get_task(&mut client, ga, tid, 100)?.task.status,
        "completed"
    );
    assert_eq!(
        get_message(&mut client, ga, &first.message_id)?.body,
        "synthetic"
    );
    assert!(get_task(&mut client, gb, tid, 100).is_err());
    assert_eq!(
        get_message(&mut client, ga2, &cross.message_id)?.body,
        "synthetic"
    );
    Ok(())
}

fn run_wakes(config: Config) -> anyhow::Result<()> {
    let mut client = config.connect(NoTls)?;
    install_schema(&mut client)?;
    let one = create_workspace(&mut client, OWNER, "owner")?;
    let two = create_workspace(&mut client, OWNER, "owner")?;
    let host = register_host(&mut client, OWNER.issuer, HOST_CLIENT, RESOURCE)?;
    let a = create_connection(&mut client, &one.workspace_id, OWNER, &host, "agent-a")?;
    let invite = issue_invite(&mut client, &one.workspace_id, OWNER, PEER, "peer", 60)?;
    let peer = redeem_invite(&mut client, &one.workspace_id, PEER, &invite.code)?;
    let b = create_connection(&mut client, &one.workspace_id, PEER, &host, "agent-b")?;
    let a2 = create_connection(&mut client, &two.workspace_id, OWNER, &host, "agent-a")?;
    let b2 = create_connection(&mut client, &two.workspace_id, OWNER, &host, "agent-b")?;
    let ga = verified_grant(OWNER, &a);
    let gb = verified_grant(PEER, &b);
    let ga2 = verified_grant(OWNER, &a2);
    let gb2 = verified_grant(OWNER, &b2);
    let send = |recipient, request_id| SendMessage {
        recipient,
        body: "synthetic content not sent by wake",
        task_id: None,
        request_id,
    };
    let initial = send_message(&mut client, ga, send(&b.connection_id, "before-subscribe"))?;
    assert!(claim_next(&mut client)?.is_none());
    let ref_mcp = Uuid::new_v4().to_string();
    let ref_email = Uuid::new_v4().to_string();
    let ref_other = Uuid::new_v4().to_string();
    let consent = VerifiedRouteConsent {
        member: PEER,
        recipient_connection_id: &b.connection_id,
        route_ref: &ref_mcp,
        kind: WakeKind::McpEvent,
    };
    assert!(subscribe(&mut client, ga, consent).is_err());
    assert!(
        subscribe(
            &mut client,
            gb,
            VerifiedRouteConsent {
                member: OWNER,
                ..consent
            }
        )
        .is_err()
    );
    assert!(
        subscribe(
            &mut client,
            gb,
            VerifiedRouteConsent {
                recipient_connection_id: &b2.connection_id,
                ..consent
            }
        )
        .is_err()
    );
    assert!(
        subscribe(
            &mut client,
            gb,
            VerifiedRouteConsent {
                route_ref: "https://invalid.example/callback",
                ..consent
            }
        )
        .is_err()
    );
    let mcp = subscribe(&mut client, gb, consent)?;
    let email = subscribe(
        &mut client,
        gb,
        VerifiedRouteConsent {
            route_ref: &ref_email,
            kind: WakeKind::Email,
            ..consent
        },
    )?;
    assert!(
        subscribe(
            &mut client,
            gb,
            VerifiedRouteConsent {
                route_ref: &Uuid::new_v4().to_string(),
                ..consent
            }
        )
        .is_err()
    );
    assert!(
        subscribe(
            &mut client,
            gb2,
            VerifiedRouteConsent {
                member: OWNER,
                recipient_connection_id: &b2.connection_id,
                route_ref: &ref_mcp,
                kind: WakeKind::McpEvent
            }
        )
        .is_err()
    );
    let foreign = subscribe(
        &mut client,
        gb2,
        VerifiedRouteConsent {
            member: OWNER,
            recipient_connection_id: &b2.connection_id,
            route_ref: &ref_other,
            kind: WakeKind::McpEvent,
        },
    )?;
    assert_eq!(list_subscriptions(&mut client, gb)?.len(), 2);
    assert_eq!(list_subscriptions(&mut client, gb2)?, vec![foreign.clone()]);
    assert!(list_subscriptions(&mut client, ga)?.is_empty());
    assert!(unsubscribe(&mut client, ga, &mcp.id).is_err());
    assert!(unsubscribe(&mut client, gb2, &mcp.id).is_err());
    assert!(
        revoke_subscription_management(&mut client, &two.workspace_id, OWNER, &mcp.id).is_err()
    );
    assert!(
        revoke_subscription_management(&mut client, &one.workspace_id, PEER, &foreign.id).is_err()
    );
    assert!(claim_next(&mut client)?.is_none());

    let m = send_message(&mut client, ga, send(&b.connection_id, "wake"))?;
    assert_eq!(
        send_message(&mut client, ga, send(&b.connection_id, "wake"))?,
        m
    );
    let count = |client: &mut postgres::Client| -> anyhow::Result<i64> {
        Ok(client
            .query_one("SELECT count(*) FROM managed_bridge.wake_outbox", &[])?
            .get(0))
    };
    assert_eq!(count(&mut client)?, 2);
    assert_eq!(
        client
            .query_one(
                "SELECT count(*) FROM managed_bridge.wake_outbox WHERE message_id=$1",
                &[&initial.message_id]
            )?
            .get::<_, i64>(0),
        0
    );
    let task = create_task(
        &mut client,
        ga,
        CreateTask {
            recipient: &b.connection_id,
            title: "Synthetic",
            details: "not in wake",
            request_id: "task",
        },
    )?;
    assert_eq!(count(&mut client)?, 4);
    let foreign_msg = send_message(&mut client, ga2, send(&b2.connection_id, "wake"))?;
    assert_eq!(count(&mut client)?, 5);
    client.batch_execute("ALTER TABLE managed_bridge.requests ADD CONSTRAINT synthetic_wake_failure CHECK (request_id <> 'force-rollback')")?;
    assert!(send_message(&mut client, ga, send(&b.connection_id, "force-rollback")).is_err());
    assert_eq!(count(&mut client)?, 5);
    client.batch_execute(
        "ALTER TABLE managed_bridge.requests DROP CONSTRAINT synthetic_wake_failure",
    )?;

    // Composite DB constraints prevent substituting a foreign workspace or
    // another recipient's message, even if application code is bypassed.
    assert!(client.execute("INSERT INTO managed_bridge.wake_outbox(id,workspace_id,recipient,subscription_id,message_id)
        VALUES($1,$2,$3,$4,$5)", &[&Uuid::new_v4().to_string(),&one.workspace_id,&b.connection_id,&mcp.id,&foreign_msg.message_id]).is_err());
    assert!(client.execute("INSERT INTO managed_bridge.wake_outbox(id,workspace_id,recipient,subscription_id,message_id)
        VALUES($1,$2,$3,$4,$5)", &[&Uuid::new_v4().to_string(),&two.workspace_id,&b2.connection_id,&mcp.id,&foreign_msg.message_id]).is_err());

    let claim = claim_next(&mut client)?.expect("wake claim");
    assert!(ack_delivery(&mut client, &claim, DeliveryOutcome::Delivered).is_err());
    let prepared = prepare_delivery(&mut client, &claim)?;
    assert_eq!(prepared.signal.event_id, claim.event_id());
    let serialized = serde_json::to_value(&prepared.signal)?;
    assert_eq!(
        serialized
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["event_id", "message_id"]
    );
    assert!(!serialized.to_string().contains("synthetic"));
    assert!(prepare_delivery(&mut client, &claim).is_err());
    let stable_signal = prepared.signal;
    assert_eq!(
        ack_delivery(&mut client, &claim, DeliveryOutcome::Retry)?,
        AckState::RetryScheduled
    );
    assert!(ack_delivery(&mut client, &claim, DeliveryOutcome::Delivered).is_err());
    // Make this retry due ahead of other rows in a disposable fixture.
    client.execute("UPDATE managed_bridge.wake_outbox SET available_at=clock_timestamp()-interval '1 day' WHERE id=$1",&[&claim.event_id()])?;
    let retry = claim_next(&mut client)?.expect("retry claim");
    assert_eq!(retry.event_id(), claim.event_id());
    assert!(prepare_delivery(&mut client, &claim).is_err());
    assert_eq!(prepare_delivery(&mut client, &retry)?.signal, stable_signal);
    assert_eq!(
        ack_delivery(&mut client, &retry, DeliveryOutcome::Delivered)?,
        AckState::Delivered
    );
    assert!(ack_delivery(&mut client, &retry, DeliveryOutcome::Delivered).is_err());

    // Expired leases cannot prepare/ack. Reclaim preserves event identity and
    // changes the hashed lease, with a finite attempt cap.
    let exp = claim_next(&mut client)?.expect("next wake");
    let old_hash: Vec<u8> = client
        .query_one(
            "SELECT lease_hash FROM managed_bridge.wake_outbox WHERE id=$1",
            &[&exp.event_id()],
        )?
        .get(0);
    assert_eq!(old_hash.len(), 32);
    client.execute("UPDATE managed_bridge.wake_outbox SET lease_expires_at=clock_timestamp()-interval '1 second',available_at=clock_timestamp()-interval '1 day' WHERE id=$1",&[&exp.event_id()])?;
    assert!(prepare_delivery(&mut client, &exp).is_err());
    assert!(ack_delivery(&mut client, &exp, DeliveryOutcome::Retry).is_err());
    let expired_retry = claim_next(&mut client)?.expect("expired lease reclaim");
    assert_eq!(expired_retry.event_id(), exp.event_id());
    assert_ne!(
        client
            .query_one(
                "SELECT lease_hash FROM managed_bridge.wake_outbox WHERE id=$1",
                &[&exp.event_id()]
            )?
            .get::<_, Vec<u8>>(0),
        old_hash
    );
    for attempt in 2..=5 {
        let current = if attempt == 2 {
            // Work with a reference to the initial reclaimed lease.
            assert_eq!(
                ack_delivery(&mut client, &expired_retry, DeliveryOutcome::Retry)?,
                AckState::RetryScheduled
            );
            continue;
        } else {
            client.execute("UPDATE managed_bridge.wake_outbox SET available_at=clock_timestamp()-interval '1 day' WHERE id=$1",&[&exp.event_id()])?;
            claim_next(&mut client)?.expect("bounded retry")
        };
        assert_eq!(current.event_id(), exp.event_id());
        let result = ack_delivery(&mut client, &current, DeliveryOutcome::Retry)?;
        assert_eq!(
            result,
            if attempt == 5 {
                AckState::Failed
            } else {
                AckState::RetryScheduled
            }
        );
    }

    // Finish all remaining work, asserting exact recipient and route handle.
    while let Some(claim) = claim_next(&mut client)? {
        let p = prepare_delivery(&mut client, &claim)?;
        if p.recipient == b.connection_id {
            assert!(p.signal.message_id == m.message_id || p.signal.message_id == task.message_id);
            assert_eq!(
                p.route_ref,
                match p.kind {
                    WakeKind::McpEvent => ref_mcp.clone(),
                    WakeKind::Email => ref_email.clone(),
                }
            );
        } else {
            assert_eq!(p.recipient, b2.connection_id);
            assert_eq!(p.signal.message_id, foreign_msg.message_id);
            assert_eq!(p.route_ref, ref_other);
        }
        ack_delivery(&mut client, &claim, DeliveryOutcome::Delivered)?;
    }
    // Task state changes notify only the other participant's current route.
    let owner_route = Uuid::new_v4().to_string();
    let owner_subscription = subscribe(
        &mut client,
        ga,
        VerifiedRouteConsent {
            member: OWNER,
            recipient_connection_id: &a.connection_id,
            route_ref: &owner_route,
            kind: WakeKind::McpEvent,
        },
    )?;
    assert!(
        revoke_subscription_management(
            &mut client,
            &one.workspace_id,
            PEER,
            &owner_subscription.id
        )
        .is_err()
    );
    let changed = update_task(
        &mut client,
        gb,
        UpdateTask {
            task_id: task.task_id.as_deref().unwrap(),
            status: "accepted",
            note: "synthetic note",
            request_id: "accept",
        },
    )?;
    let lifecycle = claim_next(&mut client)?.expect("task lifecycle wake");
    let p = prepare_delivery(&mut client, &lifecycle)?;
    assert_eq!(p.recipient, a.connection_id);
    assert_eq!(p.signal.message_id, changed.message_id);
    assert_eq!(p.route_ref, owner_route);
    ack_delivery(&mut client, &lifecycle, DeliveryOutcome::Delivered)?;
    unsubscribe(&mut client, ga, &owner_subscription.id)?;
    // Two worker claims racing the only pending outbox row cannot both lease it.
    send_message(
        &mut client,
        ga2,
        send(&b2.connection_id, "concurrent-claims"),
    )?;
    let remote = config.clone();
    let worker = thread::spawn(move || claim_next(&mut remote.connect(NoTls).unwrap()));
    let local = claim_next(&mut client)?;
    let concurrent = worker.join().expect("claim worker panicked")?;
    let single = match (local, concurrent) {
        (Some(c), None) | (None, Some(c)) => c,
        _ => panic!("expected a single lease"),
    };
    prepare_delivery(&mut client, &single)?;
    ack_delivery(&mut client, &single, DeliveryOutcome::Delivered)?;

    send_message(&mut client, ga, send(&b.connection_id, "cancel-pending"))?;
    let claimed = claim_next(&mut client)?.expect("claim before unsubscribe");
    let p = prepare_delivery(&mut client, &claimed)?;
    // Owner disables exact subscription even without assistant credentials.
    revoke_subscription_management(&mut client, &one.workspace_id, OWNER, &p.subscription_id)?;
    assert!(prepare_delivery(&mut client, &claimed).is_err());
    assert!(ack_delivery(&mut client, &claimed, DeliveryOutcome::Delivered).is_err());
    let remaining = if p.subscription_id == mcp.id {
        &email
    } else {
        &mcp
    };
    unsubscribe(&mut client, gb, &remaining.id)?;
    assert!(claim_next(&mut client)?.is_none());
    assert!(list_subscriptions(&mut client, gb)?.is_empty());
    assert!(subscribe(&mut client, gb, consent).is_err()); // route handles never recycled
    let renewed = subscribe(
        &mut client,
        gb,
        VerifiedRouteConsent {
            route_ref: &Uuid::new_v4().to_string(),
            ..consent
        },
    )?;
    assert_ne!(renewed.id, mcp.id);
    send_message(&mut client, ga, send(&b.connection_id, "revoke-member"))?;
    let inflight = claim_next(&mut client)?.expect("claim before member revoke");
    revoke_member(&mut client, &one.workspace_id, OWNER, &peer.member_id)?;
    assert!(prepare_delivery(&mut client, &inflight).is_err());
    assert!(ack_delivery(&mut client, &inflight, DeliveryOutcome::Retry).is_err());
    assert!(send_message(&mut client, ga, send(&b.connection_id, "after-revoke")).is_err());
    assert!(list_subscriptions(&mut client, gb).is_err());
    // Claim/ack rechecks host after prepare as well; nothing can unsend an
    // already in-flight external request, so only a canceled state is recorded.
    send_message(
        &mut client,
        ga2,
        send(&b2.connection_id, "before-host-revoke"),
    )?;
    let claim = claim_next(&mut client)?.expect("foreign wake");
    prepare_delivery(&mut client, &claim)?;
    revoke_host(&mut client, &host)?;
    assert_eq!(
        ack_delivery(&mut client, &claim, DeliveryOutcome::Delivered)?,
        AckState::Canceled
    );
    assert!(claim_next(&mut client)?.is_none());
    Ok(())
}

fn run_consent(config: Config) -> anyhow::Result<()> {
    use agent_bridge::connections::ProviderBinding;
    use agent_bridge::issuer_consent::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    const CALLBACK: &str = "https://host.example.invalid/callback";
    const UNENROLLED: VerifiedIdentity<'static> = VerifiedIdentity {
        issuer: "https://issuer.example.invalid",
        subject: "new-account",
    };
    let mut client = config.connect(NoTls)?;
    install_schema(&mut client)?;
    let one = create_workspace(&mut client, OWNER, "owner")?;
    let two = create_workspace(&mut client, OWNER, "owner")?;
    let host = register_host(&mut client, OWNER.issuer, HOST_CLIENT, RESOURCE)?;
    register_callback(&mut client, &host, CALLBACK)?;
    assert!(register_callback(&mut client, &host, "https://host.example.invalid/*").is_err());
    assert!(register_callback(&mut client, &host, CALLBACK).is_err());
    let a = create_connection(&mut client, &one.workspace_id, OWNER, &host, "agent-a")?;
    let a2 = create_connection(&mut client, &two.workspace_id, OWNER, &host, "agent-a")?;
    let invite = issue_invite(&mut client, &one.workspace_id, OWNER, PEER, "peer", 60)?;
    let peer = redeem_invite(&mut client, &one.workspace_id, PEER, &invite.code)?;
    let b = create_connection(&mut client, &one.workspace_id, PEER, &host, "agent-b")?;
    let pkce = URL_SAFE_NO_PAD.encode([7u8; 32]);
    let different_pkce = URL_SAFE_NO_PAD.encode([8u8; 32]);
    let session = VerifiedIssuerSession {
        identity: OWNER,
        client_id: HOST_CLIENT,
        resource: RESOURCE,
        session_id: "issuer-sso-one",
    };
    let auth = VerifiedAuthorization {
        session,
        authorization_session_id: "oidc-auth-one",
        redirect_uri: CALLBACK,
        pkce_s256_challenge: &pkce,
    };
    let auth2 = VerifiedAuthorization {
        session: VerifiedIssuerSession {
            session_id: "issuer-sso-two",
            ..session
        },
        authorization_session_id: "oidc-auth-two",
        ..auth
    };
    let unknown = VerifiedAuthorization {
        session: VerifiedIssuerSession {
            identity: UNENROLLED,
            session_id: "issuer-sso-new",
            ..session
        },
        authorization_session_id: "oidc-auth-new",
        ..auth
    };
    assert!(matches!(
        begin_consent(&mut client, unknown)?,
        ConsentOffer::NeedsMembership
    ));
    // An account-first newcomer can now be explicitly bound by owner after
    // identity verification, but invitation acceptance alone grants no host connection.
    let invitation = issue_invite(
        &mut client,
        &one.workspace_id,
        OWNER,
        UNENROLLED,
        "new-account",
        60,
    )?;
    assert!(matches!(
        begin_consent(&mut client, unknown)?,
        ConsentOffer::NeedsMembership
    ));
    redeem_invite(&mut client, &one.workspace_id, UNENROLLED, &invitation.code)?;
    assert!(matches!(
        begin_consent(&mut client, unknown)?,
        ConsentOffer::NeedsConnection
    ));
    let new_connection = create_connection(
        &mut client,
        &one.workspace_id,
        UNENROLLED,
        &host,
        "new-agent",
    )?;
    let ConsentOffer::Choose(new_offer) = begin_consent(&mut client, unknown)? else {
        panic!("expected explicit consent even for one connection");
    };
    assert_eq!(new_offer.choices.len(), 1);
    assert_eq!(
        new_offer.choices[0].connection_id,
        new_connection.connection_id
    );
    assert!(resolve_issuer_grant(&mut client, unknown.session).is_err());

    assert!(
        begin_consent(
            &mut client,
            VerifiedAuthorization {
                redirect_uri: "https://host.example.invalid/other",
                ..auth
            }
        )
        .is_err()
    );
    assert!(
        begin_consent(
            &mut client,
            VerifiedAuthorization {
                pkce_s256_challenge: "plain",
                ..auth
            }
        )
        .is_err()
    );
    assert!(
        begin_consent(
            &mut client,
            VerifiedAuthorization {
                session: VerifiedIssuerSession {
                    client_id: "other-client",
                    ..session
                },
                ..auth
            }
        )
        .is_err()
    );
    let ConsentOffer::Choose(first) = begin_consent(&mut client, auth)? else {
        panic!("consent unavailable");
    };
    let ConsentOffer::Choose(second) = begin_consent(&mut client, auth2)? else {
        panic!("consent unavailable");
    };
    assert_eq!(
        first
            .choices
            .iter()
            .map(|c| c.connection_id.as_str())
            .collect::<std::collections::BTreeSet<_>>(),
        [&a.connection_id[..], &a2.connection_id[..]]
            .into_iter()
            .collect()
    );
    assert!(begin_consent(&mut client, auth).is_err()); // same auth transaction cannot be replayed
    assert!(confirm_consent(&mut client, auth2, &first.id, &first.code, &a.connection_id).is_err());
    assert!(confirm_consent(&mut client, auth, &first.id, &second.code, &a.connection_id).is_err());
    assert!(
        confirm_consent(
            &mut client,
            VerifiedAuthorization {
                pkce_s256_challenge: &different_pkce,
                ..auth
            },
            &first.id,
            &first.code,
            &a.connection_id
        )
        .is_err()
    );
    assert!(
        confirm_consent(
            &mut client,
            VerifiedAuthorization {
                session: VerifiedIssuerSession {
                    identity: PEER,
                    ..session
                },
                ..auth
            },
            &first.id,
            &first.code,
            &a.connection_id
        )
        .is_err()
    );
    assert!(confirm_consent(&mut client, auth, &first.id, &first.code, &b.connection_id).is_err());
    // A connection created after the form was shown cannot be substituted for
    // the snapshot of explicitly displayed choices.
    let later = create_connection(&mut client, &one.workspace_id, OWNER, &host, "later")?;
    assert!(
        confirm_consent(
            &mut client,
            auth,
            &first.id,
            &first.code,
            &later.connection_id
        )
        .is_err()
    );
    let g1 = confirm_consent(&mut client, auth, &first.id, &first.code, &a.connection_id)?;
    let g2 = confirm_consent(
        &mut client,
        auth2,
        &second.id,
        &second.code,
        &a2.connection_id,
    )?;
    assert_eq!(g1.connection_id, a.connection_id);
    assert_eq!(g2.connection_id, a2.connection_id);
    let stored_hash: Vec<u8> = client
        .query_one(
            "SELECT consent_hash FROM managed_bridge.authorization_choices WHERE id=$1",
            &[&first.id],
        )?
        .get(0);
    assert_eq!(stored_hash.len(), 32);
    assert_ne!(stored_hash, first.code.as_bytes());
    assert!(confirm_consent(&mut client, auth, &first.id, &first.code, &a2.connection_id).is_err());
    // Refresh has no selector argument; same exact provider context resolves
    // the original grant even when another session selected another workspace.
    for _ in 0..3 {
        assert_eq!(resolve_issuer_grant(&mut client, session)?, g1);
        assert_eq!(resolve_issuer_grant(&mut client, auth2.session)?, g2);
    }
    assert!(
        resolve_issuer_grant(
            &mut client,
            VerifiedIssuerSession {
                identity: PEER,
                ..session
            }
        )
        .is_err()
    );
    assert!(
        resolve_issuer_grant(
            &mut client,
            VerifiedIssuerSession {
                client_id: "other-client",
                ..session
            }
        )
        .is_err()
    );
    assert!(
        resolve_issuer_grant(
            &mut client,
            VerifiedIssuerSession {
                resource: "https://bridge.example.invalid/other",
                ..session
            }
        )
        .is_err()
    );
    let alternate_resource = "https://bridge.example.invalid/alternate/mcp";
    let alternate_host = register_host(&mut client, OWNER.issuer, HOST_CLIENT, alternate_resource)?;
    register_callback(&mut client, &alternate_host, CALLBACK)?;
    create_connection(
        &mut client,
        &one.workspace_id,
        OWNER,
        &alternate_host,
        "alternate-resource",
    )?;
    assert!(
        begin_consent(
            &mut client,
            VerifiedAuthorization {
                session: VerifiedIssuerSession {
                    resource: alternate_resource,
                    ..session
                },
                authorization_session_id: "other-resource-flow",
                ..auth
            }
        )
        .is_err()
    );
    assert!(
        begin_consent(
            &mut client,
            VerifiedAuthorization {
                authorization_session_id: "rebind-one",
                ..auth
            }
        )
        .is_err()
    );
    let binding = ProviderBinding {
        grant_id: &g1.grant_id,
        session_id: session.session_id,
    };
    let mut granted = verified_grant(OWNER, &a);
    granted.provider_binding = Some(binding);
    assert!(list_peers(&mut client, granted, 100).is_ok());
    assert!(
        list_peers(
            &mut client,
            VerifiedConnectionGrant {
                connection_id: &a2.connection_id,
                ..granted
            },
            100
        )
        .is_err()
    );
    assert!(
        list_peers(
            &mut client,
            VerifiedConnectionGrant {
                provider_binding: Some(ProviderBinding {
                    grant_id: &g2.grant_id,
                    ..binding
                }),
                ..granted
            },
            100
        )
        .is_err()
    );
    assert!(
        list_peers(
            &mut client,
            VerifiedConnectionGrant {
                provider_binding: Some(ProviderBinding {
                    session_id: "issuer-sso-two",
                    ..binding
                }),
                ..granted
            },
            100
        )
        .is_err()
    );

    // One provider SSO session raced through two authorization requests:
    // uniqueness permits one binding, never a last-write-wins switch.
    let race_s = VerifiedIssuerSession {
        session_id: "issuer-sso-race",
        ..session
    };
    let race_a = VerifiedAuthorization {
        session: race_s,
        authorization_session_id: "race-a",
        ..auth
    };
    let race_b = VerifiedAuthorization {
        session: race_s,
        authorization_session_id: "race-b",
        ..auth
    };
    let ConsentOffer::Choose(r1) = begin_consent(&mut client, race_a)? else {
        panic!("missing race challenge");
    };
    let ConsentOffer::Choose(r2) = begin_consent(&mut client, race_b)? else {
        panic!("missing race challenge");
    };
    // Scoped worker borrows immutable verified contexts without retaining credentials.
    thread::scope(|scope| -> anyhow::Result<()> {
        let remote = config.clone();
        let r1_ref = &r1;
        let a_ref = &a;
        let worker = scope.spawn(move || {
            confirm_consent(
                &mut remote.connect(NoTls).unwrap(),
                race_a,
                &r1_ref.id,
                &r1_ref.code,
                &a_ref.connection_id,
            )
        });
        let local = confirm_consent(&mut client, race_b, &r2.id, &r2.code, &a2.connection_id);
        let other = worker.join().expect("consent worker panicked");
        let chosen = match (local, other) {
            (Ok(g), Err(_)) | (Err(_), Ok(g)) => g,
            _ => panic!("expected exactly one grant"),
        };
        assert_eq!(resolve_issuer_grant(&mut client, race_s)?, chosen);
        Ok(())
    })?;

    assert!(revoke_issuer_grant(&mut client, &one.workspace_id, PEER, &g1.grant_id).is_err());
    assert!(revoke_issuer_grant(&mut client, &two.workspace_id, OWNER, &g1.grant_id).is_err());
    revoke_issuer_grant(&mut client, &one.workspace_id, OWNER, &g1.grant_id)?;
    assert!(resolve_issuer_grant(&mut client, session).is_err());
    assert!(list_peers(&mut client, granted, 100).is_err());
    assert_eq!(resolve_issuer_grant(&mut client, auth2.session)?, g2);
    assert!(
        begin_consent(
            &mut client,
            VerifiedAuthorization {
                authorization_session_id: "after-revoke",
                ..auth
            }
        )
        .is_err()
    );
    let reconnect = VerifiedAuthorization {
        session: VerifiedIssuerSession {
            session_id: "new-independent-session",
            ..session
        },
        authorization_session_id: "new-flow",
        ..auth
    };
    let ConsentOffer::Choose(offer) = begin_consent(&mut client, reconnect)? else {
        panic!("reconnect unavailable");
    };
    let renewed = confirm_consent(
        &mut client,
        reconnect,
        &offer.id,
        &offer.code,
        &a.connection_id,
    )?;
    assert_ne!(renewed.grant_id, g1.grant_id);
    assert_eq!(
        resolve_issuer_grant(&mut client, reconnect.session)?,
        renewed
    );
    let peer_authorization = VerifiedAuthorization {
        session: VerifiedIssuerSession {
            identity: PEER,
            session_id: "peer-session",
            ..session
        },
        authorization_session_id: "peer-flow",
        ..auth
    };
    let ConsentOffer::Choose(peer_offer) = begin_consent(&mut client, peer_authorization)? else {
        panic!("peer consent unavailable");
    };
    let peer_grant = confirm_consent(
        &mut client,
        peer_authorization,
        &peer_offer.id,
        &peer_offer.code,
        &b.connection_id,
    )?;
    assert_eq!(
        resolve_issuer_grant(&mut client, peer_authorization.session)?,
        peer_grant
    );
    revoke_member(&mut client, &one.workspace_id, OWNER, &peer.member_id)?;
    assert!(resolve_issuer_grant(&mut client, peer_authorization.session).is_err());
    let expired = VerifiedAuthorization {
        session: VerifiedIssuerSession {
            session_id: "expires",
            ..session
        },
        authorization_session_id: "expired-flow",
        ..auth
    };
    let ConsentOffer::Choose(expired_offer) = begin_consent(&mut client, expired)? else {
        panic!("expired offer missing");
    };
    client.execute("UPDATE managed_bridge.authorization_choices SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1",&[&expired_offer.id])?;
    assert!(
        confirm_consent(
            &mut client,
            expired,
            &expired_offer.id,
            &expired_offer.code,
            &a.connection_id
        )
        .is_err()
    );
    revoke_connection(&mut client, &two.workspace_id, OWNER, &a2.connection_id)?;
    assert!(resolve_issuer_grant(&mut client, auth2.session).is_err());
    revoke_host(&mut client, &host)?;
    assert!(resolve_issuer_grant(&mut client, reconnect.session).is_err());
    Ok(())
}
