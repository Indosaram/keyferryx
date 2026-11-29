//! End-to-end HTTP delivery tests against local wiremock servers.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use keyferryx_core::identity::{DeviceId, FileStore};
use keyferryx_core::lease::{issue as issue_lease, Lease, LeaseInput, LeasePurpose, Purpose};
use keyferryx_core::presence::{PresenceError, PresenceMethod, ScriptedPresence};
use keyferryx_core::service::owner::ItemInput;
use keyferryx_core::service::{Broker, BrokerConfig, Envelope};
use keyferryx_core::store::{ItemId, ItemKind};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::time::timeout;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const STEP: Duration = Duration::from_secs(15);
const SECRET: &str = "KFX-CANARY-7f3a9-s3cr3t+/=";
const TITLE: &str = "http key";
const HEADER: &str = "Authorization";
const PRINCIPAL: &str = "agent:http-test";

struct Harness {
    home: PathBuf,
    broker: Arc<Broker>,
}

impl Harness {
    fn new() -> Self {
        let home = std::env::temp_dir().join(format!("kfx-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&home).expect("create home");
        let store = Arc::new(FileStore::new(&home).expect("file identity store"));
        let device = DeviceId::new();
        let config = BrokerConfig::new(home.clone(), device, store)
            .machine_id("test-machine".to_owned());
        let presence = Arc::new(ScriptedPresence::new(std::iter::repeat_with(|| {
            Ok(PresenceMethod::Scripted)
        })
        .take(64)));
        let broker = Broker::start(config, presence).expect("broker start");
        Self { home, broker }
    }

    fn item(&self, id: &str) -> ItemId {
        let id = ItemId::try_from(id.to_owned()).expect("item id");
        self.broker
            .owner_item_add(&ItemInput {
                id: Some(id.clone()),
                kind: ItemKind::ApiKey,
                title: TITLE.to_owned(),
                username: None,
                secret: SECRET.to_owned(),
                origin: None,
                tags: Vec::new(),
            })
            .expect("add item");
        id
    }

    fn lease(&self, item_id: &ItemId, host_allow: Vec<String>) -> String {
        let lease = Lease::new(LeaseInput {
            lease_id: uuid::Uuid::new_v4(),
            item_id: uuid::Uuid::parse_str(&String::from(item_id.clone())).expect("uuid"),
            principal: PRINCIPAL.to_owned(),
            machine_id: "test-machine".to_owned(),
            purpose: LeasePurpose::http(
                keyferryx_core::lease::HttpPurpose::new(host_allow, HEADER, Some("Bearer ".into()))
                    .expect("http purpose"),
            )
            .expect("purpose"),
            issued_at: keyferryx_core::service::broker::now_secs(),
            expires_at: keyferryx_core::service::broker::now_secs() + 3600,
            max_uses: 64,
            nonce: [7; 16],
        })
        .expect("lease");
        let mut store = self.broker.store().expect("store");
        let mut state = self.broker.lease_state(&store).expect("lease state");
        issue_lease(&self.broker.identity, &lease, &mut state).expect("issue")
    }

    async fn request(&self, params: Value) -> keyferryx_core::service::Reply {
        let mut stream = tokio::net::UnixStream::connect(self.home.join("agent.sock"))
            .await
            .expect("connect agent socket");
        let line = serde_json::to_string(&Envelope {
            id: "http".into(),
            method: "http_request".into(),
            params,
        })
        .expect("serialize request");
        timeout(STEP, stream.write_all(line.as_bytes()))
            .await
            .expect("write within bound")
            .expect("write");
        timeout(STEP, stream.write_all(b"\n"))
            .await
            .expect("newline within bound")
            .expect("newline");
        let mut response = String::new();
        timeout(STEP, BufReader::new(stream).read_line(&mut response))
            .await
            .expect("reply within bound")
            .expect("read reply");
        serde_json::from_str(&response).expect("parse reply")
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn error_code(reply: &keyferryx_core::service::Reply) -> &str {
    reply.error.as_ref().expect("expected error").code.as_str()
}

fn result(reply: &keyferryx_core::service::Reply) -> &Value {
    reply.result.as_ref().expect("expected result")
}

fn deny_events(harness: &Harness) -> usize {
    harness
        .broker
        .owner_audit_tail(100)
        .expect("audit tail")
        .iter()
        .filter(|line| line.contains("\"event\":\"lease_denied\""))
        .count()
}

fn host(server: &MockServer) -> String {
    let uri = server.uri();
    let without = uri.strip_prefix("http://").expect("http uri");
    without.split(':').next().expect("host").to_owned()
}

fn allow(server: &MockServer) -> Vec<String> {
    vec![host(server)]
}

#[tokio::test]
async fn allowed_get_injects_header_and_redacts_echo() {
    let server = MockServer::start().await;
    let expected = format!("Bearer {SECRET}");
    Mock::given(method("GET"))
        .and(path("/echo"))
        .and(header(HEADER, expected.as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!("echo={SECRET}"))
                .insert_header("X-Echo", SECRET),
        )
        .expect(1)
        .mount(&server)
        .await;
    let harness = Harness::new();
    let id = harness.item("11111111-1111-4111-8111-111111111111");
    let token = harness.lease(&id, allow(&server));
    let reply = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": format!("{}/echo", server.uri()),
            "headers": {},
            "body": null,
        }))
        .await;
    assert!(reply.error.is_none(), "{:?}", reply.error);
    let marker = format!("[REDACTED:{TITLE}]");
    assert_eq!(result(&reply)["body"], json!(format!("echo={marker}")));
    assert_eq!(result(&reply)["headers"]["x-echo"], json!(marker));
    assert_eq!(deny_events(&harness), 0);
}

#[tokio::test]
async fn body_template_is_sent_literally() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/literal"))
        .and(wiremock::matchers::body_string("{{secret}}"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .expect(1)
        .mount(&server)
        .await;
    let harness = Harness::new();
    let id = harness.item("22222222-2222-4222-8222-222222222222");
    let token = harness.lease(&id, allow(&server));
    let reply = harness
        .request(json!({
            "lease_token": token,
            "method": "POST",
            "url": format!("{}/literal", server.uri()),
            "headers": {},
            "body": "{{secret}}",
        }))
        .await;
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(result(&reply)["body"], json!("ok"));
}

#[tokio::test]
async fn agent_header_override_is_refused_before_any_http_call() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let harness = Harness::new();
    let id = harness.item("33333333-3333-4333-8333-333333333333");
    let token = harness.lease(&id, allow(&server));
    let reply = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": format!("{}/echo", server.uri()),
            "headers": {"authorization": "Bearer evil"},
        }))
        .await;
    assert_eq!(error_code(&reply), "FORBIDDEN_HEADER_OVERRIDE");
    assert_eq!(deny_events(&harness), 1);
}

#[tokio::test]
async fn disallowed_host_is_refused_before_any_http_call() {
    let harness = Harness::new();
    let id = harness.item("44444444-4444-4444-8444-444444444444");
    let token = harness.lease(&id, vec!["allowed.example.test".to_owned()]);
    let reply = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": "https://attacker.test/",
            "headers": {},
        }))
        .await;
    assert_eq!(error_code(&reply), "HOST_NOT_ALLOWED");
    assert_eq!(deny_events(&harness), 1);
}

#[tokio::test]
async fn plain_http_to_non_loopback_is_refused() {
    let harness = Harness::new();
    let id = harness.item("55555555-5555-4555-8555-555555555555");
    let token = harness.lease(&id, vec!["example.com".to_owned()]);
    let reply = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": "http://example.com/",
            "headers": {},
        }))
        .await;
    assert_eq!(error_code(&reply), "INSECURE_SCHEME");
    assert_eq!(deny_events(&harness), 1);
}

#[tokio::test]
async fn cross_origin_redirect_drops_secret_header() {
    let second = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/next"))
        .and(header(HEADER, format!("Bearer {SECRET}")).not())
        .respond_with(ResponseTemplate::new(200).set_body_string("second"))
        .expect(1)
        .mount(&second)
        .await;
    let first = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/start"))
        .and(header(HEADER, format!("Bearer {SECRET}")))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", format!("{}/next", second.uri())),
        )
        .expect(1)
        .mount(&first)
        .await;
    let harness = Harness::new();
    let id = harness.item("66666666-6666-4666-8666-666666666666");
    let mut next = allow(&first);
    next.extend(allow(&second));
    let token = harness.lease(&id, next);
    let reply = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": format!("{}/start", first.uri()),
            "headers": {},
        }))
        .await;
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(result(&reply)["body"], json!("second"));
}

#[tokio::test]
async fn redirect_to_disallowed_host_is_refused_before_contact() {
    let second = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&second)
        .await;
    let first = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", format!("{}/next", second.uri())),
        )
        .expect(1)
        .mount(&first)
        .await;
    let harness = Harness::new();
    let id = harness.item("77777777-7777-4777-8777-777777777777");
    let token = harness.lease(&id, allow(&first));
    let reply = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": format!("{}/start", first.uri()),
            "headers": {},
        }))
        .await;
    assert_eq!(error_code(&reply), "HOST_NOT_ALLOWED");
    assert_eq!(deny_events(&harness), 1);
}

#[tokio::test]
async fn oversized_response_is_refused() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(vec![b'x'; 10 * 1024 * 1024 + 1]),
        )
        .expect(1)
        .mount(&server)
        .await;
    let harness = Harness::new();
    let id = harness.item("88888888-8888-4888-8888-888888888888");
    let token = harness.lease(&id, allow(&server));
    let reply = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": server.uri(),
            "headers": {},
        }))
        .await;
    assert_eq!(error_code(&reply), "RESPONSE_TOO_LARGE");
    assert_eq!(deny_events(&harness), 1);
}

#[test]
fn wildcard_allow_matches_only_subdomains() {
    let allow = vec!["*.example.com".to_owned()];
    assert!(keyferryx_core::service::http_policy::host_allowed_for_test(
        "api.example.com",
        &allow
    ));
    assert!(!keyferryx_core::service::http_policy::host_allowed_for_test(
        "example.com",
        &allow
    ));
    assert!(!keyferryx_core::service::http_policy::host_allowed_for_test(
        "evil-example.com",
        &allow
    ));
}
