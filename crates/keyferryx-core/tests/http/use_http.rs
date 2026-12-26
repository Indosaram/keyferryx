//! One-request operations: the item decides where its value may go.

use super::shared::{allow, Harness, HEADER, SECRET};
use keyferryx_core::service::provider_admin::ItemPatch;
use serde_json::{json, Value};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ITEM: &str = "22222222-2222-4222-8222-222222222222";

fn delivery(hosts: &[String]) -> ItemPatch {
    serde_json::from_value(json!({ "settings": {
        "kfx.http.hosts": hosts.join("\n"),
        "kfx.http.header": HEADER,
        "kfx.http.prefix": "Bearer ",
    }}))
    .expect("patch")
}

fn call(server: &MockServer) -> Value {
    json!({ "item": ITEM, "method": "GET", "url": format!("{}/v1", server.uri()) })
}

#[tokio::test]
async fn one_request_is_approved_sent_with_the_items_rule_and_redacted() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1"))
        .and(header(HEADER, format!("Bearer {SECRET}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("saw {SECRET}")))
        .expect(1)
        .mount(&server)
        .await;
    let mut harness = Harness::new();
    let id = harness.item(ITEM);
    harness
        .broker
        .owner_item_patch(&id, delivery(&allow(&server)))
        .expect("set delivery");
    let reply = harness
        .approved("use.http", call(&server))
        .await
        .expect("use.http");
    assert_eq!(reply["status"], json!(200));
    assert!(!reply.to_string().contains(SECRET));
    harness.shutdown().await;
}

#[tokio::test]
async fn an_item_without_a_delivery_rule_is_refused_before_asking_the_owner() {
    let server = MockServer::start().await;
    let mut harness = Harness::new();
    harness.item(ITEM);
    let error = harness
        .dispatch("use.http", call(&server))
        .await
        .expect_err("no delivery rule");
    assert_eq!(
        keyferryx_core::service::error_code(&error),
        "DELIVERY_NOT_CONFIGURED"
    );
    assert_eq!(harness.broker.pending_approvals().expect("pending"), 0);
    assert!(server.received_requests().await.expect("requests").is_empty());
    harness.shutdown().await;
}

#[tokio::test]
async fn an_agent_cannot_send_the_value_to_a_host_the_item_does_not_name() {
    let server = MockServer::start().await;
    let mut harness = Harness::new();
    let id = harness.item(ITEM);
    harness
        .broker
        .owner_item_patch(&id, delivery(&["api.example.com".to_owned()]))
        .expect("set delivery");
    harness
        .approved("use.http", call(&server))
        .await
        .expect_err("host is not allowed");
    assert!(server.received_requests().await.expect("requests").is_empty());
    harness.shutdown().await;
}
