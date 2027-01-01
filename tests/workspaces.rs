//! Disposable PostgreSQL integration test. Never point the fixture at production.
use agent_bridge::workspaces::*;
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
    let test = run(config);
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
