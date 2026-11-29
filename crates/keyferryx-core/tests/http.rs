//! End-to-end HTTP delivery tests against local wiremock servers.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use keyferryx_core::identity::{DeviceId, FileStore};
use keyferryx_core::presence::{PresenceError, ScriptedPresence};
use keyferryx_core::service::owner::ItemInput;
use keyferryx_core::service::{
    default_endpoints, start_all, stop_all, Broker, BrokerConfig, Envelope, Principal, Reply,
};
use keyferryx_core::store::{ItemId, ItemKind};
use serde_json::{json, Value};
use tokio::task::JoinSet;
use tokio::time::timeout;
use wiremock::matchers::{header, method, path};
use wiremock::{Match, Mock, MockServer, Request, ResponseTemplate};

const STEP: Duration = Duration::from_secs(15);
const SECRET: &str = "KFX-CANARY-7f3a9-s3cr3t+/=";
const TITLE: &str = "http key";
const HEADER: &str = "Authorization";
const PRINCIPAL: &str = "agent:cli:http-agent";

struct NoHeader(String);

impl Match for NoHeader {
    fn matches(&self, request: &Request) -> bool {
        request
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            != Some(self.0.as_str())
    }
}

struct Harness {
    home: PathBuf,
    broker: Arc<Broker>,
    principal: Principal,
    capability: String,
    tasks: JoinSet<()>,
}

impl Harness {
    async fn new() -> Self {
        let home = std::env::temp_dir().join(format!("kfx-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&home).expect("create home");
        let store = Arc::new(FileStore::new(&home).expect("file identity store"));
        let device = DeviceId::new();
        let config = BrokerConfig::new(home.clone(), device, store)
            .approval_timeout(Duration::from_secs(5))
            .machine_id("test-machine".to_owned());
        let presence = Arc::new(ScriptedPresence::new(
            std::iter::repeat_with(|| Err(PresenceError::Denied)).take(64),
        ));
        let broker = Broker::start(config, presence).expect("broker start");
        let capability = broker
            .owner_mint_session_capability(PRINCIPAL)
            .expect("register agent capability");
        let principal = Principal::Agent {
            name: PRINCIPAL.to_owned(),
            capability: capability.clone(),
        };
        let endpoints = default_endpoints(&home).expect("endpoints");
        let tasks = start_all(Arc::clone(&broker), endpoints)
            .await
            .expect("start listeners");
        Self {
            home,
            broker,
            principal,
            capability,
            tasks,
        }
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

    async fn lease(&mut self, item_id: &ItemId, host_allow: Vec<String>) -> String {
        let approver = tokio::spawn({
            let broker = Arc::clone(&self.broker);
            async move {
                for _ in 0..200 {
                    let approvals = broker.owner_approvals_list().expect("list approvals");
                    if let Some(approval) = approvals.first() {
                        broker
                            .owner_decide(approval.id, true, None, false)
                            .await
                            .expect("decide approval");
                        return;
                    }
                    tokio::task::yield_now().await;
                }
                panic!("approval never became pending");
            }
        });
        let envelope = Envelope {
            id: "lease".to_owned(),
            method: "request_lease".to_owned(),
            params: json!({
                "item": item_id.to_string(),
                "purpose": {
                    "kind": "http",
                    "host_allow": host_allow,
                    "header_name": HEADER,
                },
                "reason": "http test",
            }),
        };
        let result = timeout(
            STEP,
            keyferryx_core::service::agent::dispatch(
                &self.broker,
                &mut self.principal,
                &envelope,
                None,
            ),
        )
        .await
        .expect("lease within bound")
        .expect("lease request");
        approver.await.expect("approver task");
        result["token"].as_str().expect("lease token").to_owned()
    }

    async fn request(
        &mut self,
        params: Value,
    ) -> Result<Value, keyferryx_core::service::BrokerError> {
        let envelope = Envelope {
            id: "http".to_owned(),
            method: "http_request".to_owned(),
            params,
        };
        timeout(
            STEP,
            keyferryx_core::service::agent::dispatch(
                &self.broker,
                &mut self.principal,
                &envelope,
                None,
            ),
        )
        .await
        .expect("http within bound")
    }

    async fn shutdown(mut self) {
        self.broker.shutdown().await.expect("shutdown");
        timeout(STEP, stop_all(self.tasks))
            .await
            .expect("listener tasks stop within bound");
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn error_code(error: &keyferryx_core::service::BrokerError) -> &'static str {
    match error {
        keyferryx_core::service::BrokerError::Http(error) => {
            keyferryx_core::service::http::error_code(error)
        }
        _ => "UNEXPECTED_ERROR",
    }
}

fn result(reply: &Value) -> &Value {
    reply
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
    server
        .uri()
        .strip_prefix("http://")
        .expect("http uri")
        .split(':')
        .next()
        .expect("host")
        .to_owned()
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
    let mut harness = Harness::new().await;
    let id = harness.item("11111111-1111-4111-8111-111111111111");
    let token = harness.lease(&id, allow(&server)).await;
    let reply = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": format!("{}/echo", server.uri()),
            "headers": {},
            "body": null,
        }))
        .await
        .expect("http request");
    let marker = format!("[REDACTED:{TITLE}]");
    assert_eq!(result(&reply)["body"], json!(format!("echo={marker}")));
    assert_eq!(result(&reply)["headers"]["x-echo"], json!(marker));
    assert_eq!(deny_events(&harness), 0);
    harness.shutdown().await;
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
    let mut harness = Harness::new().await;
    let id = harness.item("22222222-2222-4222-8222-222222222222");
    let token = harness.lease(&id, allow(&server)).await;
    let reply = harness
        .request(json!({
            "lease_token": token,
            "method": "POST",
            "url": format!("{}/literal", server.uri()),
            "headers": {},
            "body": "{{secret}}",
        }))
        .await
        .expect("http request");
    assert_eq!(result(&reply)["body"], json!("ok"));
    harness.shutdown().await;
}

#[tokio::test]
async fn agent_header_override_is_refused_before_any_http_call() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let mut harness = Harness::new().await;
    let id = harness.item("33333333-3333-4333-8333-333333333333");
    let token = harness.lease(&id, allow(&server)).await;
    let error = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": format!("{}/echo", server.uri()),
            "headers": {"authorization": "Bearer evil"},
        }))
        .await
        .expect_err("forbidden header must fail");
    assert_eq!(error_code(&error), "FORBIDDEN_HEADER_OVERRIDE");
    assert_eq!(deny_events(&harness), 1);
    harness.shutdown().await;
}

#[tokio::test]
async fn disallowed_host_is_refused_before_any_http_call() {
    let mut harness = Harness::new().await;
    let id = harness.item("44444444-4444-4444-8444-444444444444");
    let token = harness
        .lease(&id, vec!["allowed.example.test".to_owned()])
        .await;
    let error = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": "https://attacker.test/",
            "headers": {},
        }))
        .await
        .expect_err("disallowed host must fail");
    assert_eq!(error_code(&error), "HOST_NOT_ALLOWED");
    assert_eq!(deny_events(&harness), 1);
    harness.shutdown().await;
}

#[tokio::test]
async fn plain_http_to_non_loopback_is_refused() {
    let mut harness = Harness::new().await;
    let id = harness.item("55555555-5555-4555-8555-555555555555");
    let token = harness.lease(&id, vec!["example.com".to_owned()]).await;
    let error = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": "http://example.com/",
            "headers": {},
        }))
        .await
        .expect_err("insecure scheme must fail");
    assert_eq!(error_code(&error), "INSECURE_SCHEME");
    assert_eq!(deny_events(&harness), 1);
    harness.shutdown().await;
}

#[tokio::test]
async fn cross_origin_redirect_drops_secret_header() {
    let second = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/next"))
        .and(NoHeader(format!("Bearer {SECRET}")))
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
    let mut harness = Harness::new().await;
    let id = harness.item("66666666-6666-4666-8666-666666666666");
    let mut next = allow(&first);
    next.extend(allow(&second));
    let token = harness.lease(&id, next).await;
    let reply = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": format!("{}/start", first.uri()),
            "headers": {},
        }))
        .await
        .expect("http request");
    assert_eq!(result(&reply)["body"], json!("second"));
    harness.shutdown().await;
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
    let mut harness = Harness::new().await;
    let id = harness.item("77777777-7777-4777-8777-777777777777");
    let token = harness.lease(&id, allow(&first)).await;
    let error = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": format!("{}/start", first.uri()),
            "headers": {},
        }))
        .await
        .expect_err("redirect to disallowed host must fail");
    assert_eq!(error_code(&error), "HOST_NOT_ALLOWED");
    assert_eq!(deny_events(&harness), 1);
    harness.shutdown().await;
}

#[tokio::test]
async fn oversized_response_is_refused() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 10 * 1024 * 1024 + 1]))
        .expect(1)
        .mount(&server)
        .await;
    let mut harness = Harness::new().await;
    let id = harness.item("88888888-8888-4888-8888-888888888888");
    let token = harness.lease(&id, allow(&server)).await;
    let error = harness
        .request(json!({
            "lease_token": token,
            "method": "GET",
            "url": server.uri(),
            "headers": {},
        }))
        .await
        .expect_err("oversized response must fail");
    assert_eq!(error_code(&error), "RESPONSE_TOO_LARGE");
    assert_eq!(deny_events(&harness), 1);
    harness.shutdown().await;
}

#[test]
fn wildcard_allow_matches_only_subdomains() {
    let allow = vec!["*.example.com".to_owned()];
    assert!(keyferryx_core::service::http_policy::host_allowed_for_test(
        "api.example.com",
        &allow
    ));
    assert!(
        !keyferryx_core::service::http_policy::host_allowed_for_test("example.com", &allow)
    );
    assert!(
        !keyferryx_core::service::http_policy::host_allowed_for_test("evil-example.com", &allow)
    );
}
