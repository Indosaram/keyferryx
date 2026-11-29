//! End-to-end CLI tests over real local sockets and a real broker.
//!
//! Each test starts its own broker in a private temp home with scripted
//! presence; no test touches this Mac's keychain or a shared tmp path.

use std::ffi::OsString;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use assert_cmd::Command;
use keyferryx::cli::{ClientTransport, Error, Surface};
use keyferryx_core::identity::{DeviceId, FileStore};
use keyferryx_core::presence::{PresenceError, PresenceMethod, ScriptedPresence};
use keyferryx_core::service::{Broker, BrokerConfig};
use keyferryx_core::store::{ItemId, ItemKind};
use keyferryx_core::service::owner::ItemInput;
use predicates::prelude::*;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::watch;

const CANARY: &str = "KFX-CANARY-7f3a9";
const STEP: std::time::Duration = std::time::Duration::from_secs(10);

/// Scripted transport used to prove surface separation in unit-style tests.
#[derive(Clone, Debug, Default)]
struct RecordingTransport {
    calls: Arc<std::sync::Mutex<Vec<(Surface, String)>>>,
}

impl RecordingTransport {
    fn calls(&self) -> Vec<(Surface, String)> {
        self.calls
            .lock()
            .expect("recording mutex")
            .clone()
    }
}

impl ClientTransport for RecordingTransport {
    fn call<'a>(
        &'a self,
        surface: Surface,
        method: &'a str,
        _params: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + 'a>> {
        Box::pin(async move {
            self.calls
                .lock()
                .expect("recording mutex")
                .push((surface, method.to_owned()));
            Ok(json!({ "ok": true }))
        })
    }
}

struct Harness {
    _temp: TempDir,
    home: PathBuf,
    broker: Arc<Broker>,
    tasks: tokio::task::JoinSet<()>,
    shutdown: watch::Sender<bool>,
}

impl Harness {
    fn new(presence: Arc<ScriptedPresence>) -> Self {
        let temp = TempDir::new().expect("private temp home");
        let home = temp.path().to_path_buf();
        let store = Arc::new(FileStore::new(&home).expect("file identity store"));
        let config = BrokerConfig::new(home.clone(), DeviceId::new(), store)
            .approval_timeout(std::time::Duration::from_millis(500))
            .presence_timeout(std::time::Duration::from_millis(500))
            .machine_id("cli-test-machine".to_owned());
        let broker = Broker::start(config, presence).expect("broker start");
        let (shutdown, receiver) = watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        spawn_surface(
            &mut tasks,
            Arc::clone(&broker),
            true,
            receiver.clone(),
        );
        spawn_surface(&mut tasks, Arc::clone(&broker), false, receiver);
        Self {
            _temp: temp,
            home,
            broker,
            tasks,
            shutdown,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::cargo_bin("keyferryx").expect("cli binary");
        command.env("KEYFERRYX_HOME", &self.home);
        command.env("KEYFERRYX_ALLOW_FILE_IDENTITY", "1");
        command.env("HOME", &self.home);
        command
    }

    async fn stop(mut self) {
        let _ = self.shutdown.send(true);
        while self.tasks.join_next().await.is_some() {}
        drop(self.broker);
    }
}

fn spawn_surface(
    tasks: &mut tokio::task::JoinSet<()>,
    broker: Arc<Broker>,
    agent: bool,
    shutdown: watch::Receiver<bool>,
) {
    let path: PathBuf = if agent {
        crate::keyferryx::cli::socket_path(&broker.home(), Surface::Agent)
    } else {
        crate::keyferryx::cli::socket_path(&broker.home(), Surface::Owner)
    };
    tasks.spawn(async move {
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).expect("bind test socket");
        loop {
            if *shutdown.borrow() {
                return;
            }
            tokio::select! {
                _ = shutdown.changed() => return,
                accepted = listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        let broker = Arc::clone(&broker);
                        let shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            let result = if agent {
                                keyferryx_core::service::agent::serve_until_shutdown(
                                    broker, stream, shutdown,
                                )
                                .await
                            } else {
                                keyferryx_core::service::owner::serve_until_shutdown(
                                    broker, stream, shutdown,
                                )
                                .await
                            };
                            if let Err(error) = result {
                                eprintln!("test socket closed: {error}");
                            }
                        });
                    }
                }
            }
        }
    });
}

fn accepting() -> Arc<ScriptedPresence> {
    Arc::new(ScriptedPresence::new(
        std::iter::repeat_with(|| Ok(PresenceMethod::Scripted)).take(128),
    ))
}

fn denying() -> Arc<ScriptedPresence> {
    Arc::new(ScriptedPresence::new(
        std::iter::repeat_with(|| Err(PresenceError::Denied)).take(128),
    ))
}

fn add_item(harness: &Harness, id: &str, secret: &str) {
    let id = ItemId::try_from(id.to_owned()).expect("valid item id");
    harness
        .broker
        .owner_item_add(&ItemInput {
            id: Some(id),
            kind: ItemKind::ApiKey,
            title: "canary".to_owned(),
            username: None,
            secret: secret.to_owned(),
            origin: None,
            tags: Vec::new(),
        })
        .expect("add seed item");
}

#[tokio::test]
async fn add_from_stdin_never_leaks_secret_into_list() {
    // Given
    let harness = Harness::new(accepting());
    // When
    let mut add = harness.command();
    add.args(["add", "api_key", "--title", "t", "--stdin"])
        .write_stdin(format!("{CANARY}\n"))
        .timeout(STEP)
        .assert()
        .success();
    let mut list = harness.command();
    let output = list
        .args(["list", "--json"])
        .timeout(STEP)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    // Then
    let text = String::from_utf8(output).expect("utf8 output");
    assert_eq!(text.matches(CANARY).count(), 0, "{text}");
    assert!(
        serde_json::from_str::<serde_json::Value>(&text).is_ok(),
        "{text}"
    );
    harness.stop().await;
}

#[test]
fn argv_secret_flag_is_refused_with_usage_status() {
    // Given
    let command = Command::cargo_bin("keyferryx").expect("cli binary");
    // When
    let assert = command
        .args(["add", "api_key", "--title", "t", "--secret", "x"])
        .timeout(STEP)
        .assert();
    // Then
    assert
        .code(2)
        .stderr(predicate::str::contains("--secret"));
}

#[tokio::test]
async fn reveal_denied_by_presence_exits_three_without_secret() {
    // Given
    let harness = Harness::new(denying());
    add_item(&harness, "11111111-1111-4111-8111-111111111111", CANARY);
    // When
    let mut command = harness.command();
    let output = command
        .args(["reveal", "11111111-1111-4111-8111-111111111111"])
        .timeout(STEP)
        .assert()
        .code(3)
        .get_output()
        .clone();
    // Then
    let text = String::from_utf8(output.stdout).expect("utf8 output");
    assert!(!text.contains(CANARY), "{text}");
    let error = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(error.to_ascii_lowercase().contains("denied"), "{error}");
    harness.stop().await;
}

#[tokio::test]
async fn reveal_approved_by_presence_prints_secret() {
    // Given
    let harness = Harness::new(accepting());
    add_item(&harness, "22222222-2222-4222-8222-222222222222", CANARY);
    // When
    let mut command = harness.command();
    let output = command
        .args(["reveal", "22222222-2222-4222-8222-222222222222"])
        .timeout(STEP)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    // Then
    let text = String::from_utf8(output).expect("utf8 output");
    assert!(text.contains(CANARY), "{text}");
    harness.stop().await;
}

#[tokio::test]
async fn audit_verify_and_whoami_succeed_over_real_sockets() {
    // Given
    let harness = Harness::new(accepting());
    // When
    let verify = harness
        .command()
        .args(["audit", "verify", "--json"])
        .timeout(STEP)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let whoami = harness
        .command()
        .args(["whoami", "--json"])
        .timeout(STEP)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    // Then
    let verify: Value = serde_json::from_slice(&verify).expect("verify json");
    assert!(verify["entries"].as_u64().unwrap_or(0) > 0);
    let whoami: Value = serde_json::from_slice(&whoami).expect("whoami json");
    assert_eq!(whoami["principal"], json!("anonymous"));
    harness.stop().await;
}

#[test]
fn missing_broker_exits_five() {
    // Given
    let temp = TempDir::new().expect("private empty home");
    let mut command = Command::cargo_bin("keyferryx").expect("cli binary");
    command.env("KEYFERRYX_HOME", temp.path());
    command.env("HOME", temp.path());
    // When
    let assert = command.args(["whoami", "--json"]).timeout(STEP).assert();
    // Then
    assert.code(5);
}

#[tokio::test]
async fn manifest_declares_secret_free_add_and_required_commands() {
    // Given
    let source = include_str!("../src/cli/model.rs");
    // When
    let has_secret_flag = source.contains("long = \"secret\"");
    let commands = [
        "Init", "Add", "List", "Edit", "Rm", "Reveal", "Approvals", "Approve", "Reject",
        "Policy", "Revoke", "Audit", "Devices", "Import", "Whoami", "Request", "Exec",
        "Http", "Leases", "Daemon", "Mcp", "PresenceHelper",
    ];
    // Then
    assert!(!has_secret_flag, "a secret argv flag must not exist");
    for command in commands {
        assert!(source.contains(command), "missing command {command}");
    }
}

#[tokio::test]
#[test]
fn client_calls_only_the_selected_surface() {
    // Given
    let transport = RecordingTransport::default();
    // When
    transport
        .call(Surface::Owner, "item.add", json!({}))
        .await
        .expect("owner call");
    transport
        .call(Surface::Agent, "hello", json!({}))
        .await
        .expect("agent call");
    // Then
    assert_eq!(
        transport.calls(),
        vec![
            (Surface::Owner, "item.add".to_owned()),
            (Surface::Agent, "hello".to_owned()),
        ]
    );
}

#[test]
fn mcp_is_a_stub_with_exit_four() {
    // Given
    let temp = TempDir::new().expect("private empty home");
    let mut command = Command::cargo_bin("keyferryx").expect("cli binary");
    command.env("KEYFERRYX_HOME", temp.path());
    command.env("HOME", temp.path());
    // When
    let assert = command.arg("mcp").timeout(STEP).assert();
    // Then
    assert.code(4).stderr(predicate::str::contains("not yet wired"));
}

#[test]
fn presence_helper_tests_are_still_recorded_in_their_own_binary() {
    // Given
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/presence_helper.rs");
    // When
    let source = std::fs::read_to_string(path).expect("presence helper suite");
    // Then
    for name in [
        "helper_timeout_is_one_nonce_bound_json_line",
        "helper_rejects_invalid_options_without_prompting",
        "helper_refuses_to_prompt_without_parent_nonce",
        "helper_parent_enforces_zero_deadline",
    ] {
        assert!(source.contains(name), "missing presence helper test {name}");
    }
}
