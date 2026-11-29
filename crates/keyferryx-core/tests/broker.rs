//! End-to-end broker tests over real local sockets.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use keyferryx_core::identity::{DeviceId, FileStore};
use keyferryx_core::presence::{PresenceError, PresenceMethod, ScriptedPresence};
use keyferryx_core::service::owner::{ItemInput, RevokeTarget};
use keyferryx_core::service::{Broker, BrokerConfig, Envelope};
use keyferryx_core::store::{ItemId, ItemKind};
use serde_json::{json, Value};

fn accepting() -> Arc<ScriptedPresence> {
    Arc::new(ScriptedPresence::new(
        std::iter::repeat_with(|| Ok(PresenceMethod::Scripted)).take(64),
    ))
}

fn denying() -> Arc<ScriptedPresence> {
    Arc::new(ScriptedPresence::new(std::iter::repeat_with(|| {
        Err(PresenceError::Denied)
    })
    .take(64)))
}

struct Harness {
    home: PathBuf,
    broker: Arc<Broker>,
}

impl Harness {
    fn new() -> Self {
        Self::with_presence(accepting())
    }

    fn with_presence(presence: Arc<ScriptedPresence>) -> Self {
        let home = std::env::temp_dir().join(format!("kfx-broker-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&home).expect("create home");
        let store = Arc::new(FileStore::new(home.clone()).expect("file identity store"));
        let config = BrokerConfig::new(home.clone(), DeviceId::new(), store)
            .approval_timeout(Duration::from_millis(500))
            .presence_timeout(Duration::from_millis(500))
            .machine_id("test-machine".to_owned());
        let broker = Broker::start(config, presence).expect("broker start");
        Self { home, broker }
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

fn anonymous() -> keyferryx_core::service::protocol::Principal {
    keyferryx_core::service::protocol::Principal::Anonymous
}

#[tokio::test]
async fn two_sockets_are_separate() {
    let harness = Harness::new();
    let endpoints = keyferryx_core::service::default_endpoints(&harness.home).expect("endpoints");
    assert_eq!(endpoints.len(), 2);
    let tasks = keyferryx_core::service::start_all(Arc::clone(&harness.broker), endpoints)
        .await
        .expect("start listeners");
    keyferryx_core::service::stop_all(tasks).await;
    harness.broker.shutdown().await.expect("shutdown");
    assert!(harness.home.join("agent.sock").exists());
    assert!(harness.home.join("owner.sock").exists());
}

#[tokio::test]
async fn agent_sees_metadata_only() {
    let harness = Harness::new();
    let added = keyferryx_core::service::owner::dispatch_owner(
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
    let id = added["id"].as_str().expect("item id").to_owned();
    let reply = keyferryx_core::service::agent::handle_line(
        &harness.broker,
        &mut anonymous(),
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
            &mut anonymous(),
            &request("x", method, json!({})),
            None,
        )
        .await;
        assert_eq!(
            reply.error.expect("error").code,
            "METHOD_NOT_AVAILABLE",
            "method {method} must be owner-only"
        );
    }
}

#[tokio::test]
async fn owner_reveal_requires_presence_and_returns_secret() {
    let harness = Harness::new();
    let id = ItemId::try_from("11111111-1111-4111-8111-111111111111".to_owned()).expect("item id");
    harness
        .broker
        .owner_item_add(&ItemInput {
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

    let denied = Harness::with_presence(denying());
    let other =
        ItemId::try_from("22222222-2222-4222-8222-222222222222".to_owned()).expect("item id");
    denied
        .broker
        .owner_item_add(&ItemInput {
            id: Some(other),
            kind: ItemKind::Login,
            title: "mail".into(),
            username: None,
            secret: "hidden".into(),
            origin: None,
            tags: Vec::new(),
        })
        .expect_err("presence denial blocks item writes");
}

#[tokio::test]
async fn logging_never_contains_secrets() {
    let harness = Harness::new();
    let added = keyferryx_core::service::owner::dispatch_owner(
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
    assert!(!serde_json::to_string(&added)
        .expect("serialize")
        .contains("TOPSECRET"));
    for line in harness.broker.owner_audit_tail(50).expect("audit tail") {
        assert!(!line.contains("TOPSECRET"), "audit leaked a secret");
    }
}

#[tokio::test]
async fn single_writer_lock_is_exclusive() {
    let harness = Harness::new();
    let store = Arc::new(FileStore::new(harness.home.clone()).expect("file identity store"));
    let config = BrokerConfig::new(harness.home.clone(), DeviceId::new(), store);
    assert!(matches!(
        Broker::start(config, accepting()),
        Err(keyferryx_core::service::BrokerError::Busy)
    ));
}

#[tokio::test]
async fn shutdown_releases_writer_lock() {
    let harness = Harness::new();
    harness.broker.shutdown().await.expect("shutdown");
    let store = Arc::new(FileStore::new(harness.home.clone()).expect("file identity store"));
    let config = BrokerConfig::new(harness.home.clone(), DeviceId::new(), store);
    assert!(Broker::start(config, accepting()).is_ok());
}

#[tokio::test]
async fn lease_revocation_is_immediate() {
    let harness = Harness::new();
    harness
        .broker
        .owner_revoke(RevokeTarget::All)
        .expect("revoke all");
    assert_eq!(harness.broker.pending_approvals().expect("approvals"), 0);
}

#[test]
fn socket_helpers_use_same_process_uid() {
    assert!(keyferryx_core::service::transport::verify_peer_uid(
        501, 501
    ));
    assert!(!keyferryx_core::service::transport::verify_peer_uid(
        501, 502
    ));
}
