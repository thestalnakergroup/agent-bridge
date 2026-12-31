//! Domain-facing storage boundary. Transports never depend on a database driver.
//!
//! Adapters must preserve the same authorization and transactional guarantees:
//! participant-scoped reads, assignee-only valid state transitions, atomic writes
//! and request-id deduplication, and commit-ordered inbox cursors. The broker
//! validates enrolled actors and outbound targets independently of persistence.
//! A different engine requires its own implementation and protocol contract tests.

use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::Arc};

pub trait StorageAdapter: Send + Sync {
    fn read_inbox(&self, agent: &str, query: Value) -> Result<Value>;
    fn list_tasks(&self, agent: &str, query: Value) -> Result<Value>;
    fn get_task(&self, agent: &str, query: Value) -> Result<Value>;
    fn send_message(&self, agent: &str, command: Value) -> Result<Value>;
    fn create_task(&self, agent: &str, command: Value) -> Result<Value>;
    fn update_task(&self, agent: &str, command: Value) -> Result<Value>;

    // Requester/target-scoped task operations support peer-native adapters.
    // They read/write the same records as the general mailbox operations.
    fn get_outbound_task(
        &self,
        requester: &str,
        target: &str,
        task: &str,
        history: i64,
    ) -> Result<Value>;
    fn send_outbound_task(&self, requester: &str, target: &str, command: Value) -> Result<Value>;
    fn cancel_outbound_task(&self, requester: &str, target: &str, task: &str) -> Result<Value>;
    fn list_outbound_tasks(&self, requester: &str, target: &str, query: &Value) -> Result<Value>;
}

#[derive(Clone)]
pub struct Broker {
    storage: Arc<dyn StorageAdapter>,
    agents: Arc<BTreeSet<String>>,
}

impl Broker {
    pub fn new(adapter: impl StorageAdapter + 'static, agents: BTreeSet<String>) -> Result<Self> {
        ensure!(
            agents.len() >= 2,
            "At least two separately authorized agents required"
        );
        Ok(Self {
            storage: Arc::new(adapter),
            agents: Arc::new(agents),
        })
    }
    pub fn known_peer(&self, requester: &str, target: &str) -> bool {
        self.agents.contains(requester) && self.agents.contains(target) && requester != target
    }
    fn actor(&self, agent: &str) -> Result<()> {
        ensure!(self.agents.contains(agent), "Unknown or unauthorized agent");
        Ok(())
    }
    fn outbound_peer(&self, requester: &str, target: &str) -> Result<()> {
        ensure!(self.known_peer(requester, target), "Task not found");
        Ok(())
    }
    pub fn call(&self, agent: &str, name: &str, args: Value) -> Result<Value> {
        self.actor(agent)?;
        // Keep input envelope and actor validation at the common boundary.
        let allowed: &[&str] = match name {
            "whoami" => &[],
            "read_inbox" => &["after", "limit"],
            "list_tasks" => &["limit"],
            "get_task" => &["task_id"],
            "send_message" => &["recipient", "body", "request_id", "task_id"],
            "create_task" => &["recipient", "title", "details", "request_id"],
            "update_task" => &["task_id", "status", "note", "request_id"],
            _ => bail!("Unknown action"),
        };
        let obj = args
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("JSON object required"))?;
        ensure!(
            obj.keys().all(|k| allowed.contains(&k.as_str())),
            "Unknown argument"
        );
        if matches!(name, "send_message" | "create_task") {
            let recipient = args["recipient"].as_str().unwrap_or("").trim();
            ensure!(
                self.known_peer(agent, recipient),
                "Recipient must be another enrolled agent"
            );
        }
        match name {
            "whoami" => Ok(
                json!({"agent":agent,"peers":self.agents.iter().filter(|a|a.as_str()!=agent).collect::<Vec<_>>()}),
            ),
            "read_inbox" => self.storage.read_inbox(agent, args),
            "list_tasks" => self.storage.list_tasks(agent, args),
            "get_task" => self.storage.get_task(agent, args),
            "send_message" => self.storage.send_message(agent, args),
            "create_task" => self.storage.create_task(agent, args),
            "update_task" => self.storage.update_task(agent, args),
            _ => unreachable!(),
        }
    }
    pub fn a2a_get(
        &self,
        requester: &str,
        target: &str,
        task: &str,
        history: i64,
    ) -> Result<Value> {
        self.outbound_peer(requester, target)?;
        self.storage
            .get_outbound_task(requester, target, task, history)
    }
    pub fn a2a_send(&self, requester: &str, target: &str, args: Value) -> Result<Value> {
        self.outbound_peer(requester, target)?;
        self.storage.send_outbound_task(requester, target, args)
    }
    pub fn a2a_cancel(&self, requester: &str, target: &str, task: &str) -> Result<Value> {
        self.outbound_peer(requester, target)?;
        self.storage.cancel_outbound_task(requester, target, task)
    }
    pub fn a2a_list(&self, requester: &str, target: &str, query: &Value) -> Result<Value> {
        self.outbound_peer(requester, target)?;
        self.storage.list_outbound_tasks(requester, target, query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A deliberately non-persistent test adapter proves that no SQL client or
    // database configuration is needed by the protocol-facing broker.
    struct TestAdapter;
    macro_rules! stub {
        ($($name:ident),*) => {
            $(fn $name(&self, agent: &str, args: Value) -> Result<Value> {
                Ok(json!({"operation": stringify!($name), "actor": agent, "args": args}))
            })*
        };
    }
    impl StorageAdapter for TestAdapter {
        stub!(
            read_inbox,
            list_tasks,
            get_task,
            send_message,
            create_task,
            update_task
        );
        fn get_outbound_task(
            &self,
            requester: &str,
            target: &str,
            task: &str,
            history: i64,
        ) -> Result<Value> {
            Ok(json!({"requester": requester, "target": target, "task": task, "history": history}))
        }
        fn send_outbound_task(
            &self,
            requester: &str,
            target: &str,
            command: Value,
        ) -> Result<Value> {
            Ok(json!({"requester": requester, "target": target, "command": command}))
        }
        fn cancel_outbound_task(&self, requester: &str, target: &str, task: &str) -> Result<Value> {
            Ok(json!({"requester": requester, "target": target, "task": task}))
        }
        fn list_outbound_tasks(
            &self,
            requester: &str,
            target: &str,
            query: &Value,
        ) -> Result<Value> {
            Ok(json!({"requester": requester, "target": target, "query": query}))
        }
    }
    #[test]
    fn facade_routes_operations_and_rejects_unknown_identities() -> Result<()> {
        let broker = Broker::new(
            TestAdapter,
            BTreeSet::from(["a".to_owned(), "b".to_owned()]),
        )?;
        assert_eq!(
            broker.call("a", "whoami", json!({}))?["peers"],
            json!(["b"])
        );
        assert_eq!(
            broker.call("a", "read_inbox", json!({"limit":2}))?["operation"],
            "read_inbox"
        );
        assert_eq!(
            broker.call("b", "create_task", json!({"recipient":"a"}))?["actor"],
            "b"
        );
        assert_eq!(broker.a2a_get("a", "b", "test", 5)?["history"], 5);
        assert!(broker.call("unknown", "read_inbox", json!({})).is_err());
        assert!(
            broker
                .call("a", "send_message", json!({"recipient":"unknown"}))
                .is_err()
        );
        assert!(
            broker
                .call("a", "send_message", json!({"recipient":"a"}))
                .is_err()
        );
        assert!(
            broker
                .call("a", "read_inbox", json!({"sender":"b"}))
                .is_err()
        );
        assert!(broker.a2a_get("a", "a", "test", 5).is_err());
        assert!(broker.a2a_get("unknown", "b", "test", 5).is_err());
        Ok(())
    }
}
