//! End-to-end exec tests over a real agent socket and a real compiled child.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use keyferryx_core::identity::{DeviceId, FileStore};
use keyferryx_core::lease::ArgSlot;
use keyferryx_core::presence::{PresenceMethod, ScriptedPresence};
use keyferryx_core::service::owner::ItemInput;
use keyferryx_core::service::{Broker, BrokerConfig, Envelope, Reply};
use keyferryx_core::store::{ItemId, ItemKind};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::time::timeout;
use uuid::Uuid;

const STEP: Duration = Duration::from_secs(10);
const SECRET: &str = "KFX-CANARY-7f3a9";
const TITLE: &str = "gh token";

fn accepting() -> Arc<ScriptedPresence> {
    Arc::new(ScriptedPresence::new(
        std::iter::repeat_with(|| Ok(PresenceMethod::Scripted)).take(128),
    ))
}

struct Harness {
    home: PathBuf,
    broker: Arc<Broker>,
    item: ItemId,
    tasks: Option<tokio::task::JoinSet<()>>,
}

impl Harness {
    async fn new() -> Self {
        let home = std::env::temp_dir().join(format!("kfx-exec-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&home).expect("create home");
        let store = Arc::new(FileStore::new(&home).expect("identity store"));
        let config = BrokerConfig::new(home.clone(), DeviceId::new(), store)
            .approval_timeout(Duration::from_secs(3))
            .presence_timeout(Duration::from_millis(500))
            .machine_id("test-machine".to_owned());
        let broker = Broker::start(config, accepting()).expect("broker start");
        let item = ItemId::try_from(Uuid::new_v4().to_string()).expect("item id");
        broker
            .owner_item_add(&ItemInput {
                id: Some(item.clone()),
                kind: ItemKind::ApiKey,
                title: TITLE.to_owned(),
                username: None,
                secret: SECRET.to_owned(),
                origin: None,
                tags: Vec::new(),
            })
            .expect("add item");
        let endpoints = keyferryx_core::service::default_endpoints(&home).expect("endpoints");
        let tasks = keyferryx_core::service::start_all(Arc::clone(&broker), endpoints)
            .await
            .expect("listeners");
        Self {
            home,
            broker,
            item,
            tasks: Some(tasks),
        }
    }

    fn socket(&self) -> PathBuf {
        self.home.join("agent.sock")
    }

    async fn stop(&mut self) {
        let tasks = self.tasks.take().expect("listener tasks");
        self.broker.shutdown().await.expect("shutdown");
        timeout(STEP, keyferryx_core::service::stop_all(tasks))
            .await
            .expect("stop listeners");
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

async fn roundtrip(path: &Path, lines: &[String]) -> Vec<Reply> {
    let stream = timeout(STEP, async {
        loop {
            match tokio::net::UnixStream::connect(path).await {
                Ok(stream) => return stream,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    tokio::task::yield_now().await;
                }
                Err(error) => panic!("connect socket: {error}"),
            }
        }
    })
    .await
    .expect("connect within bound");
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    for line in lines {
        timeout(STEP, writer.write_all(line.as_bytes()))
            .await
            .expect("write within bound")
            .expect("write request");
        timeout(STEP, writer.write_all(b"\n"))
            .await
            .expect("newline within bound")
            .expect("write newline");
        timeout(STEP, writer.flush())
            .await
            .expect("flush within bound")
            .expect("flush request");
    }
    let mut replies = Vec::new();
    for _ in lines {
        let mut line = String::new();
        timeout(STEP, reader.read_line(&mut line))
            .await
            .expect("reply within bound")
            .expect("read reply");
        replies.push(serde_json::from_str(&line).expect("parse reply"));
    }
    replies
}

fn error_code(reply: &Reply) -> &str {
    reply
        .error
        .as_ref()
        .expect("expected error reply")
        .code
        .as_str()
}

fn result(reply: &Reply) -> &Value {
    reply.result.as_ref().expect("expected result reply")
}

fn fixture_program() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_print_env_len"))
}

fn mode_slot() -> Vec<ArgSlot> {
    vec![ArgSlot::Param {
        name: "mode".to_owned(),
        pattern: "len|raw|b64|env|exit7".to_owned(),
    }]
}

fn copied_fixture() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kfx-exec-bin-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create bin dir");
    let path = dir.join("print_env_len");
    std::fs::copy(fixture_program(), &path).expect("copy fixture");
    path
}

async fn exec_lease(
    harness: &Harness,
    program: &Path,
    slots: Vec<ArgSlot>,
    interpreter: bool,
) -> String {
    let broker = Arc::clone(&harness.broker);
    let approver = tokio::spawn(async move {
        for _ in 0..200 {
            if let Some(approval) = broker
                .owner_approvals_list()
                .expect("list approvals")
                .first()
            {
                broker
                    .owner_decide(approval.id, true, None, interpreter)
                    .await
                    .expect("approve exec lease");
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("approval never became pending");
    });
    let replies = roundtrip(
        &harness.socket(),
        &[request(
            "lease",
            "request_lease",
            json!({
                "item": harness.item.to_string(),
                "reason": "exec test",
                "purpose": {
                    "kind": "exec",
                    "program_path": program.to_string_lossy(),
                    "interpreter": interpreter,
                    "argv_template": slots,
                    "env_name": "KEYFERRYX_SECRET",
                },
            }),
        )],
    )
    .await;
    approver.await.expect("approver task");
    assert!(replies[0].error.is_none(), "{:?}", replies[0].error);
    result(&replies[0])["token"]
        .as_str()
        .expect("lease token")
        .to_owned()
}

async fn exec_call(harness: &Harness, token: &str, argv: Value, cwd: Option<&Path>) -> Reply {
    let mut params = json!({ "lease_token": token, "params": argv });
    if let Some(cwd) = cwd {
        params["cwd"] = json!(cwd.to_string_lossy());
    }
    roundtrip(&harness.socket(), &[request("exec", "exec", params)])
        .await
        .remove(0)
}

#[tokio::test]
async fn interpreter_programs_are_refused_without_approval() {
    let mut harness = Harness::new().await;
    for program in ["/usr/bin/env", "/bin/sh"] {
        let token = exec_lease(&harness, Path::new(program), Vec::new(), false).await;
        let reply = exec_call(&harness, &token, json!({}), None).await;
        assert_eq!(error_code(&reply), "INTERPRETER_REFUSED", "{program}");
    }
    harness.stop().await;
}

#[tokio::test]
async fn shell_argv_cannot_turn_a_pinned_program_into_a_command() {
    let mut harness = Harness::new().await;
    let program = fixture_program();
    let slots = vec![ArgSlot::Param {
        name: "arg".to_owned(),
        pattern: "[a-z]+".to_owned(),
    }];
    let token = exec_lease(&harness, &program, slots, false).await;
    let reply = exec_call(&harness, &token, json!({ "arg": "x;rm" }), None).await;
    assert_eq!(error_code(&reply), "INVALID_ARGS");
    harness.stop().await;
}

#[tokio::test]
async fn pinned_fixture_reports_secret_length_and_redacts_echoes() {
    let mut harness = Harness::new().await;
    let program = fixture_program();
    let len_token = exec_lease(&harness, &program, mode_slot(), false).await;
    let len_reply = exec_call(&harness, &len_token, json!({ "mode": "len" }), None).await;
    assert!(len_reply.error.is_none(), "{:?}", len_reply.error);
    assert_eq!(result(&len_reply)["exit_code"], json!(0));
    assert_eq!(
        result(&len_reply)["stdout"]
            .as_str()
            .expect("stdout")
            .trim(),
        SECRET.len().to_string()
    );

    let raw_token = exec_lease(&harness, &program, mode_slot(), false).await;
    let b64_token = exec_lease(&harness, &program, mode_slot(), false).await;
    let raw = exec_call(&harness, &raw_token, json!({ "mode": "raw" }), None).await;
    let b64 = exec_call(&harness, &b64_token, json!({ "mode": "b64" }), None).await;
    for reply in [&raw, &b64] {
        let text = serde_json::to_string(reply).expect("serialize reply");
        assert!(!text.contains(SECRET));
        assert!(text.contains(&format!("[REDACTED:{TITLE}]")));
    }
    harness.stop().await;
}

#[tokio::test]
async fn mutating_the_pinned_binary_refuses_execution() {
    let mut harness = Harness::new().await;
    let program = copied_fixture();
    let token = exec_lease(&harness, &program, mode_slot(), false).await;
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&program)
        .expect("open fixture");
    file.write_all(b"x").expect("mutate fixture");
    drop(file);
    let reply = exec_call(&harness, &token, json!({}), None).await;
    assert_eq!(error_code(&reply), "PROGRAM_CHANGED");
    harness.stop().await;
}

#[tokio::test]
async fn invalid_argv_parameter_refuses_execution() {
    let mut harness = Harness::new().await;
    let program = fixture_program();
    let slots = vec![ArgSlot::Param {
        name: "mode".to_owned(),
        pattern: "[a-z]+".to_owned(),
    }];
    let token = exec_lease(&harness, &program, slots, false).await;
    let reply = exec_call(&harness, &token, json!({ "mode": "--x;rm" }), None).await;
    assert_eq!(error_code(&reply), "INVALID_ARGS");
    harness.stop().await;
}

#[tokio::test]
async fn child_environment_contains_only_base_vars_and_the_lease_var() {
    let mut harness = Harness::new().await;
    let program = fixture_program();
    let token = exec_lease(&harness, &program, mode_slot(), false).await;
    std::env::set_var("KFX_PARENT_LEAK", "should-not-appear");
    let reply = exec_call(&harness, &token, json!({ "mode": "env" }), None).await;
    let stdout = result(&reply)["stdout"]
        .as_str()
        .expect("stdout")
        .to_owned();
    assert!(!stdout.contains("KFX_PARENT_LEAK"));
    assert!(stdout.contains("KEYFERRYX_SECRET"));
    harness.stop().await;
}
