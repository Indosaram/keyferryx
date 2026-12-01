//! Todo 19/21 upstream additions: browser fill, multi-recipient store, the
//! shared audit seam, owner item listing, ACL degradation and approval watches.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keyferryx_core::audit::{Event, Record};
use keyferryx_core::identity::{
    load_for_broker, record_acl_strength, AclStrength, DeviceId, MemoryStore,
};
use keyferryx_core::presence::{PresenceError, PresenceMethod, ScriptedPresence};
use keyferryx_core::service::owner::{dispatch_owner, ItemInput};
use keyferryx_core::service::protocol::Principal;
use keyferryx_core::service::{
    agent, Broker, BrokerConfig, BrokerError, BrowserFillFuture, BrowserFillHandler,
    BrowserFillOutcome, BrowserFillRequest,
};
use keyferryx_core::store::{Device, ItemId, ItemKind, Store, StoreError, UnixSeconds};
use serde_json::{json, Value};
use tokio::time::timeout;
use uuid::Uuid;

const STEP: Duration = Duration::from_secs(10);
const SECRET: &str = "KFX-BROWSER-CANARY-91f2";
const ORIGIN: &str = "https://mail.example";
fn accepting() -> Arc<ScriptedPresence> {
    Arc::new(ScriptedPresence::new(
        std::iter::repeat_with(|| Ok(PresenceMethod::Scripted)).take(32),
    ))
}

fn denying_after_first() -> Arc<ScriptedPresence> {
    let outcomes = std::iter::once(Ok(PresenceMethod::Scripted))
        .chain(std::iter::repeat_with(|| Err(PresenceError::Denied)).take(31));
    Arc::new(ScriptedPresence::new(outcomes))
}

/// Records each fill and resolves exactly one known tab.
#[derive(Default)]
struct RecordingHandler {
    fills: Mutex<Vec<(String, String, String)>>,
    secrets_seen: AtomicUsize,
}

impl BrowserFillHandler for RecordingHandler {
    fn resolve_tab_origin<'a>(&'a self, tab: &'a str) -> BrowserFillFuture<'a, String> {
        Box::pin(async move {
            if tab == "known-tab" {
                Ok(ORIGIN.to_owned())
            } else {
                Err(BrokerError::Transport("unknown tab".to_owned()))
            }
        })
    }

    fn execute_fill<'a>(
        &'a self,
        request: BrowserFillRequest,
    ) -> BrowserFillFuture<'a, BrowserFillOutcome> {
        Box::pin(async move {
            if request.secret.is_empty() {
                return Err(BrokerError::Transport("empty secret".to_owned()));
            }
            self.secrets_seen.fetch_add(1, Ordering::SeqCst);
            self.fills.lock().expect("fills").push((
                request.tab.clone(),
                request.origin.clone(),
                request.principal.clone(),
            ));
            Ok(BrowserFillOutcome { filled: true })
        })
    }
}

struct Harness {
    home: std::path::PathBuf,
    broker: Arc<Broker>,
    handler: Arc<RecordingHandler>,
    with_handler: bool,
}

impl Harness {
    fn home() -> std::path::PathBuf {
        let home = std::env::temp_dir().join(format!("kfx-upstream-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&home).expect("create home");
        home
    }

    fn start(
        presence: Arc<ScriptedPresence>,
        handler: Option<Arc<RecordingHandler>>,
        approval_timeout: Duration,
    ) -> Self {
        let home = Self::home();
        let mut config = BrokerConfig::new(
            home.clone(),
            DeviceId::new(),
            Arc::new(MemoryStore::default()),
        )
        .approval_timeout(approval_timeout)
        .presence_timeout(Duration::from_millis(500))
        .machine_id("upstream-machine".to_owned());
        let with_handler = handler.is_some();
        let handler = handler.unwrap_or_default();
        if with_handler {
            config = config.with_browser_fill_handler(handler.clone());
        }
        let broker = Broker::start(config, presence).expect("broker start");
        Self {
            home,
            broker,
            handler,
            with_handler,
        }
    }

    fn add_item(&self, origin: Option<&str>) -> ItemId {
        let id = ItemId::new();
        self.broker
            .owner_item_add(&ItemInput {
                id: Some(id.clone()),
                kind: ItemKind::Login,
                title: "mail".to_owned(),
                username: Some("alice".to_owned()),
                secret: SECRET.to_owned(),
                origin: origin.map(str::to_owned),
                tags: Vec::new(),
            })
            .expect("add item");
        id
    }

    fn enroll(&self, identity: &keyferryx_core::identity::Identity, revoked: bool) {
        let mut store = self.broker.store_for_test().expect("store");
        if store
            .get_device(identity.device_id())
            .expect("device lookup")
            .is_some()
        {
            store
                .update_device(&Device {
                    device_id: identity.device_id(),
                    x25519_recipient: identity.recipient(),
                    ed25519_pub: identity.verifying_key().to_bytes(),
                    name: "laptop".to_owned(),
                    added_at: UnixSeconds::new(0),
                    revoked_at: revoked.then(|| UnixSeconds::new(1)),
                })
                .expect("update device");
            return;
        }
        store
            .add_device(&Device {
                device_id: identity.device_id(),
                x25519_recipient: identity.recipient(),
                ed25519_pub: identity.verifying_key().to_bytes(),
                name: "laptop".to_owned(),
                added_at: UnixSeconds::new(0),
                revoked_at: revoked.then(|| UnixSeconds::new(1)),
            })
            .expect("enroll device");
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

async fn call(broker: &Arc<Broker>, principal: &str, method: &str, params: Value) -> Value {
    let mut principal = Principal::Agent {
        name: principal.to_owned(),
        capability: String::new(),
    };
    let line = serde_json::to_string(&keyferryx_core::service::Envelope {
        id: "t".to_owned(),
        method: method.to_owned(),
        params,
    })
    .expect("serialize");
    let reply = timeout(
        STEP,
        agent::handle_line(broker, &mut principal, &line, None),
    )
    .await
    .expect("dispatch within bound");
    serde_json::to_value(reply).expect("reply to json")
}

/// Approves the first pending request, waking on the approval watch.
async fn approve_pending(broker: &Arc<Broker>) {
    let mut approvals = broker.subscribe_approvals();
    loop {
        let pending = broker.owner_approvals_list().expect("list approvals");
        if let Some(approval) = pending.first() {
            broker
                .owner_decide(approval.id, true, None, false)
                .await
                .expect("approve");
            return;
        }
        timeout(STEP, approvals.changed())
            .await
            .expect("approval notification within bound")
            .expect("approval watch alive");
    }
}

/// Requests a browser-fill lease, approving the forced Ask decision.
async fn browser_lease(broker: &Arc<Broker>, item: &ItemId, origin: &str) -> (Uuid, String) {
    let pending = tokio::spawn({
        let broker = Arc::clone(broker);
        let item = item.to_string();
        let origin = origin.to_owned();
        async move {
            call(
                &broker,
                "agent",
                "request_lease",
                json!({
                    "item": item,
                    "purpose": {"kind": "browser_fill", "origin": origin},
                    "reason": "browser fill",
                }),
            )
            .await
        }
    });
    approve_pending(broker).await;
    let reply = pending.await.expect("request task");
    assert!(reply["error"].is_null(), "{reply}");
    let lease_id =
        Uuid::parse_str(reply["result"]["lease_id"].as_str().expect("lease id")).expect("uuid");
    let token = reply["result"]["token"].as_str().expect("token").to_owned();
    (lease_id, token)
}

#[tokio::test]
async fn hello_advertises_browser_fill_only_with_a_handler() {
    let with_handler = Harness::start(
        accepting(),
        Some(Arc::default()),
        Duration::from_millis(200),
    );
    let without = Harness::start(accepting(), None, Duration::from_millis(200));

    let advertised = call(&with_handler.broker, "agent", "hello", json!({})).await;
    let hidden = call(&without.broker, "agent", "hello", json!({})).await;

    let caps = |value: &Value| -> Vec<String> {
        value["result"]["capabilities"]
            .as_array()
            .expect("capabilities")
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    assert!(caps(&advertised).iter().any(|cap| cap == "browserFill"));
    assert!(!caps(&hidden).iter().any(|cap| cap == "browserFill"));
    with_handler.broker.shutdown().await.expect("shutdown");
    without.broker.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn browser_fill_is_unsupported_without_a_handler() {
    let harness = Harness::start(accepting(), None, Duration::from_millis(200));
    assert!(!harness.with_handler);
    let item = harness.add_item(Some(ORIGIN));
    let reply = call(
        &harness.broker,
        "agent",
        "browser_fill",
        json!({ "item": item.to_string(), "tab": "known-tab" }),
    )
    .await;
    assert_eq!(reply["error"]["code"], "UNSUPPORTED");
    harness.broker.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn browser_fill_runs_policy_approval_and_returns_no_secret() {
    let harness = Harness::start(accepting(), Some(Arc::default()), Duration::from_secs(2));
    let item = harness.add_item(Some(ORIGIN));
    let pending = tokio::spawn({
        let broker = Arc::clone(&harness.broker);
        let item = item.to_string();
        async move {
            call(
                &broker,
                "agent",
                "browser_fill",
                json!({ "item": item, "tab": "known-tab", "reason": "agent fill" }),
            )
            .await
        }
    });
    approve_pending(&Arc::clone(&harness.broker)).await;
    let reply = pending.await.expect("fill task");

    assert!(reply["error"].is_null(), "{reply}");
    let result = &reply["result"];
    assert_eq!(result["ok"], json!(true));
    assert_eq!(result["item_id"], json!(item.to_string()));
    assert_eq!(result["origin"], json!(ORIGIN));
    assert!(result["lease_id"].is_string());
    assert_eq!(result["filled"], json!(true));
    assert!(result.get("result").is_none());
    assert!(!reply.to_string().contains(SECRET), "secret leaked");
    assert_eq!(harness.handler.secrets_seen.load(Ordering::SeqCst), 1);
    assert_eq!(
        harness.handler.fills.lock().expect("fills").as_slice(),
        &[(
            "known-tab".to_owned(),
            ORIGIN.to_owned(),
            "agent".to_owned()
        )]
    );
    let audit = harness.broker.owner_audit_tail(50).expect("audit tail");
    assert!(audit.iter().any(|line| line.contains("lease_used")));
    assert!(!audit.iter().any(|line| line.contains(SECRET)));
    harness.broker.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn browser_fill_lease_must_match_the_live_tab_origin() {
    let harness = Harness::start(
        accepting(),
        Some(Arc::default()),
        Duration::from_millis(500),
    );
    let item = harness.add_item(Some(ORIGIN));
    let (_lease_id, token) = browser_lease(&harness.broker, &item, "https://other.example").await;

    let reply = call(
        &harness.broker,
        "agent",
        "browser_fill",
        json!({ "item": item.to_string(), "tab": "known-tab", "lease_token": token }),
    )
    .await;
    assert_eq!(reply["error"]["code"], "DENIED");
    assert_eq!(harness.handler.secrets_seen.load(Ordering::SeqCst), 0);
    let audit = harness.broker.owner_audit_tail(50).expect("audit tail");
    assert!(audit.iter().any(|line| line.contains("origin_mismatch")));
    harness.broker.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn browser_fill_with_a_valid_lease_fills_and_consumes_one_use() {
    let harness = Harness::start(
        accepting(),
        Some(Arc::default()),
        Duration::from_millis(500),
    );
    let item = harness.add_item(Some(ORIGIN));
    let (lease_id, token) = browser_lease(&harness.broker, &item, ORIGIN).await;

    let reply = call(
        &harness.broker,
        "agent",
        "browser_fill",
        json!({ "item": item.to_string(), "tab": "known-tab", "lease_token": token }),
    )
    .await;
    assert!(reply["error"].is_null(), "{reply}");
    assert_eq!(reply["result"]["lease_id"], json!(lease_id.to_string()));
    assert_eq!(harness.handler.secrets_seen.load(Ordering::SeqCst), 1);
    harness.broker.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn browser_fill_refuses_an_item_origin_mismatch() {
    let harness = Harness::start(
        accepting(),
        Some(Arc::default()),
        Duration::from_millis(200),
    );
    let item = harness.add_item(Some("https://elsewhere.example"));
    let reply = call(
        &harness.broker,
        "agent",
        "browser_fill",
        json!({ "item": item.to_string(), "tab": "known-tab" }),
    )
    .await;
    assert_eq!(reply["error"]["code"], "DENIED");
    assert_eq!(harness.handler.secrets_seen.load(Ordering::SeqCst), 0);
    harness.broker.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn browser_fill_denies_when_presence_is_refused() {
    let harness = Harness::start(
        denying_after_first(),
        Some(Arc::default()),
        Duration::from_millis(200),
    );
    let item = harness.add_item(Some(ORIGIN));
    let reply = call(
        &harness.broker,
        "agent",
        "browser_fill",
        json!({ "item": item.to_string(), "tab": "known-tab" }),
    )
    .await;
    assert_eq!(reply["error"]["code"], "REJECTED");
    assert_eq!(harness.handler.secrets_seen.load(Ordering::SeqCst), 0);
    harness.broker.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn enrolled_device_decrypts_writes_and_revoked_device_does_not() {
    let harness = Harness::start(accepting(), None, Duration::from_millis(200));
    let device =
        load_for_broker(&MemoryStore::default(), DeviceId::new()).expect("device identity");
    harness.enroll(&device, false);

    let added = harness.add_item(Some(ORIGIN));
    let device_store = Store::open(&harness.home, &device, &[device.recipient()]).expect("store");
    let read = device_store.get(&added).expect("device decrypts new items");
    assert_eq!(read.item.secret.expose_secret(), SECRET);

    harness.enroll(&device, true);
    let after_revoke = ItemId::new();
    harness
        .broker
        .owner_item_add(&ItemInput {
            id: Some(after_revoke.clone()),
            kind: ItemKind::Login,
            title: "after revoke".to_owned(),
            username: None,
            secret: SECRET.to_owned(),
            origin: None,
            tags: Vec::new(),
        })
        .expect("add after revoke");
    assert!(matches!(
        device_store.get(&after_revoke),
        Err(StoreError::Integrity)
    ));
    let owner = harness.broker.store_for_test().expect("owner store");
    assert_eq!(
        owner.get(&after_revoke).expect("owner read").item.title,
        "after revoke"
    );
    harness.broker.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn owner_items_list_returns_metadata_only() {
    let harness = Harness::start(accepting(), None, Duration::from_millis(200));
    let item = harness.add_item(Some(ORIGIN));
    let listed = dispatch_owner(
        &harness.broker,
        &keyferryx_core::service::Envelope {
            id: "list".to_owned(),
            method: "items.list".to_owned(),
            params: json!({}),
        },
    )
    .await
    .expect("items.list");
    let wire = listed.to_string();
    assert!(!wire.contains(SECRET), "items.list leaked a secret");
    assert!(wire.contains(&item.to_string()));
    assert!(wire.contains(ORIGIN));
    assert!(listed[0]["username"].is_null());
    harness.broker.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn owner_item_add_refuses_an_existing_id_instead_of_overwriting() {
    let harness = Harness::start(accepting(), None, Duration::from_millis(200));
    let item = harness.add_item(None);
    let error = harness
        .broker
        .owner_item_add(&ItemInput {
            id: Some(item.clone()),
            kind: ItemKind::Note,
            title: "replacement".to_owned(),
            username: None,
            secret: "different".to_owned(),
            origin: None,
            tags: Vec::new(),
        })
        .expect_err("existing id must be refused");
    assert!(matches!(
        error,
        BrokerError::Store(StoreError::AlreadyExists)
    ));
    let store = harness.broker.store_for_test().expect("store");
    assert_eq!(store.get(&item).expect("item").item.title, "mail");
    harness.broker.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn append_audit_record_extends_the_signed_chain() {
    let harness = Harness::start(accepting(), None, Duration::from_millis(200));
    harness
        .broker
        .append_audit_record(Record {
            event: Event::LeaseUsed,
            principal: "agent".to_owned(),
            item_id: None,
            lease_id: None,
            purpose_kind: Some("browser".to_owned()),
            approver: None,
            denial_reason: None,
        })
        .expect("append audit record");
    harness
        .broker
        .owner_audit_verify()
        .expect("chain verifies after a direct append");
    let tail = harness.broker.owner_audit_tail(5).expect("audit tail");
    assert!(tail.iter().any(|line| line.contains("browser")));
    harness.broker.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn acl_degraded_is_surfaced_and_audited_at_start() {
    let home = Harness::home();
    let store = Arc::new(MemoryStore::default());
    let device = DeviceId::new();
    let identity = load_for_broker(store.as_ref(), device).expect("identity");
    record_acl_strength(&home, &identity, AclStrength::Default).expect("record default marker");
    let config = BrokerConfig::new(home.clone(), device, Arc::clone(&store) as Arc<_>)
        .approval_timeout(Duration::from_millis(200))
        .presence_timeout(Duration::from_millis(200))
        .machine_id("upstream-machine".to_owned());
    let broker = Broker::start(config, accepting()).expect("broker start");
    assert!(broker.acl_degraded());
    let status = call(&broker, "agent", "status", json!({})).await;
    assert_eq!(status["result"]["acl_degraded"], json!(true));
    let tail = broker.owner_audit_tail(10).expect("audit tail");
    assert!(tail
        .iter()
        .any(|line| line.contains("acl_default_fallback")));
    broker.shutdown().await.expect("shutdown");

    record_acl_strength(&home, &identity, AclStrength::BinaryScoped).expect("record scoped marker");
    let config = BrokerConfig::new(home.clone(), device, Arc::clone(&store) as Arc<_>)
        .machine_id("upstream-machine".to_owned());
    let broker = Broker::start(config, accepting()).expect("broker start");
    assert!(!broker.acl_degraded());
    assert_eq!(AclStrength::BinaryScoped.degradation_reason(), None);
    broker.shutdown().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn subscribe_approvals_fires_for_requests_and_decisions() {
    let harness = Harness::start(accepting(), Some(Arc::default()), Duration::from_secs(2));
    let item = harness.add_item(None);
    let mut watch = harness.broker.subscribe_approvals();
    let before = *watch.borrow_and_update();

    let pending = tokio::spawn({
        let broker = Arc::clone(&harness.broker);
        let item = item.to_string();
        async move {
            call(
                &broker,
                "agent",
                "request_lease",
                json!({
                    "item": item,
                    "purpose": {"kind": "browser_fill", "origin": ORIGIN},
                    "reason": "watch me",
                }),
            )
            .await
        }
    });
    timeout(STEP, watch.changed())
        .await
        .expect("approval added notification within bound")
        .expect("approval watch alive");
    let after_request = *watch.borrow_and_update();
    assert_ne!(before, after_request);

    approve_pending(&Arc::clone(&harness.broker)).await;
    let reply = pending.await.expect("pending task");
    assert!(reply["error"].is_null(), "{reply}");
    timeout(STEP, watch.changed())
        .await
        .expect("approval resolved notification within bound")
        .expect("approval watch alive");
    assert_ne!(after_request, *watch.borrow_and_update());
    harness.broker.shutdown().await.expect("shutdown");
}
