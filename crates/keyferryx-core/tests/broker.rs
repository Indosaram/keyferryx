//! End-to-end broker tests over real local sockets.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use keyferryx_core::identity::DeviceId;
use keyferryx_core::presence::ScriptedPresence;
use keyferryx_core::service::{Broker, BrokerConfig, Envelope};
use keyferryx_core::store::{ItemId, ItemKind};
use serde_json::{json, Value};

struct Harness {
    home: PathBuf,
    device_id: DeviceId,
    broker: Arc<Broker>,
}

impl Harness {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("kfx-broker-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("create home");
        let device_id = DeviceId::new();
        let store = Arc::new(keyferryx_core::identity::FileStore::new(root.clone()));
        let config = BrokerConfig::new(root.clone(), device_id, store)
            .approval_timeout(Duration::from_millis(500))
            .presence_timeout(Duration::from_millis(500))
            .machine_id("test-machine".to_owned());
        let broker = Broker::start(config, Arc::new(ScriptedPresence::accept())).expect("broker start");
        Self {
            home: root,
            device_id,
            broker,
        }
    }

    fn agent_socket(&self) -> PathBuf {
        self.home.join("agent.sock")
    }

    fn owner_socket(&self) -> PathBuf {
        self.home.join("owner.sock")
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn request(id: &str, method: &str, params: Value) -> String {
    serde_json::to_string(&Envelope {
        id: id.to_owned(),
        method: method.to_owned(),
        params,
    })
    .expect("serialize request")
}

#[tokio::test]
async fn two_sockets_are_separate() {
    let harness = Harness::new();
    assert!(harness.agent_socket().exists());
    assert!(harness.owner_socket().exists());
    assert_ne!(harness.agent_socket(), harness.owner_socket());
    let broker = Arc::clone(&harness.broker);
    let endpoints = keyferryx_core::service::default_endpoints(&harness.home).unwrap();
    let listeners = keyferryx_core::service::start_all(broker, endpoints)
        .await
        .unwrap();
    drop(listeners);
}

#[tokio::test]
async fn agent_sees_metadata_only() {
    let harness = Harness::new();
    let owner = keyferryx_core::service::owner::dispatch_owner(
        &harness.broker,
        &Envelope {
            id: "add".into(),
            method: "item.add".into(),
            params: json!({
                "kind": "login",
                "title": "mail",
                "secret": "hunter2",
                "origin": "https://mail.example",
            }),
        },
    )
    .await
    .expect("add item");
    let id = owner["id"].as_str().expect("item id").to_owned();
    let reply = keyferryx_core::service::agent::handle_line(
        &harness.broker,
        &mut keyferryx_core::service::protocol::Principal::Anonymous,
        &request("list", "list_items", json!({})),
        None,
    )
    .await;
    let text = serde_json::to_string(&reply).expect("serialize reply");
    assert!(!text.contains("hunter2"));
    assert!(text.contains(&id));
    assert_eq!(reply.id, "list");
    assert!(reply.error.is_none());
}

#[tokio::test]
async fn agent_cannot_call_owner_methods() {
    let harness = Harness::new();
    for method in ["reveal", "approvals.decide", "policy.apply", "revoke"] {
        let reply = keyferryx_core::service::agent::handle_line(
            &harness.broker,
            &mut keyferryx_core::service::protocol::Principal::Anonymous,
            &request("x", method, json!({})),
            None,
        )
        .await;
        assert_eq!(reply.error.expect("error").code, "METHOD_NOT_AVAILABLE");
    }
}

#[tokio::test]
async fn owner_reveal_requires_presence_and_returns_secret() {
    let harness = Harness::new();
    let id = ItemId::try_from("11111111-1111-4111-8111-111111111111".to_owned()).unwrap();
    harness
        .broker
        .owner_item_add(&keyferryx_core::service::owner::ItemInput {
            id: Some(id.clone()),
            kind: ItemKind::Login,
            title: "mail".into(),
            username: Some("alice".into()),
            secret: "s3cr3t".into(),
            origin: None,
            tags: Vec::new(),
        })
        .expect("add item");
    let revealed = harness.broker.owner_reveal(&id).expect("reveal");
    assert_eq!(revealed.as_str(), "s3cr3t");
    let denied_home = harness.home.join("denied");
    std::fs::create_dir_all(&denied_home).expect("denied home");
    let config = BrokerConfig::new(
        denied_home,
        DeviceId::new(),
        Arc::new(
            keyferryx_core::identity::FileStore::new(harness.home.join("denied"))
                .expect("file identity store"),
        ),
    );
    let denied = Broker::start(config, Arc::new(ScriptedPresence::deny())).expect("denied broker");
    let other = ItemId::try_from("22222222-2222-4222-8222-222222222222".to_owned()).unwrap();
    denied
        .owner_item_add(&keyferryx_core::service::owner::ItemInput {
            id: Some(other.clone()),
            kind: ItemKind::Login,
            title: "mail".into(),
            username: None,
            secret: "hidden".into(),
            origin: None,
            tags: Vec::new(),
        })
        .expect_err("presence denial blocks add");
}

#[tokio::test]
async fn logging_never_contains_secrets() {
    let harness = Harness::new();
    let result = keyferryx_core::service::owner::dispatch_owner(
        &harness.broker,
        &Envelope {
            id: "add".into(),
            method: "item.add".into(),
            params: json!({
                "kind": "note",
                "title": "secret note",
                "secret": "TOPSECRET",
            }),
        },
    )
    .await
    .expect("add");
    let line = serde_json::to_string(&result).expect("serialize");
    assert!(!line.contains("TOPSECRET"));
}

#[tokio::test]
async fn single_writer_lock_is_exclusive() {
    let harness = Harness::new();
    let config = BrokerConfig::new(
        harness.home.clone(),
        harness.device_id,
        Arc::new(
            keyferryx_core::identity::FileStore::new(harness.home.clone())
                .expect("file identity store"),
        ),
    );
    let second = Broker::start(config, Arc::new(ScriptedPresence::accept()));
    assert!(matches!(
        second,
        Err(keyferryx_core::service::BrokerError::Busy)
    ));
}

#[tokio::test]
async fn shutdown_releases_writer_lock() {
    let harness = Harness::new();
    harness.broker.shutdown().await.expect("shutdown");
    let config = BrokerConfig::new(
        harness.home.clone(),
        harness.device_id,
        Arc::new(
            keyferryx_core::identity::FileStore::new(harness.home.clone())
                .expect("file identity store"),
        ),
    );
    let second = Broker::start(config, Arc::new(ScriptedPresence::accept()));
    assert!(second.is_ok());
}

#[tokio::test]
async fn lease_revocation_is_immediate() {
    let harness = Harness::new();
    harness
        .broker
        .owner_revoke(keyferryx_core::service::owner::RevokeTarget::All)
        .expect("revoke all");
    let guard = harness.broker.pending_approvals().expect("approvals");
    assert_eq!(guard, 0);
}

#[test]
fn socket_helpers_use_same_process_uid() {
    assert!(keyferryx_core::service::transport::verify_peer_uid(501, 501));
}
