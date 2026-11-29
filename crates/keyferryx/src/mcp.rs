//! stdio-only MCP server. Every tool is an agent-surface operation; none returns secret values.

use std::collections::HashMap;
use std::env;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use keyferryx_core::service::{Envelope, Reply};
use keyferryx_core::store::default_home;
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    tool, tool_router,
    transport::IntoTransport,
    ServiceExt,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};

/// Timeout for one broker request.
pub const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Agent-surface transport used by the MCP server.
///
/// The injected implementation in tests and in Ferryx is the only seam this module needs; any
/// implementation must speak the broker's NDJSON agent protocol and must never expose owner
/// methods.
pub trait McpAgentClient: Send + Sync {
    /// Sends one request and returns its reply.
    fn call(
        &self,
        request: Envelope,
    ) -> Pin<Box<dyn Future<Output = Result<Reply, io::Error>> + Send + '_>>;
}

/// Connects to the standalone broker's agent socket: Unix domain socket, or loopback TCP with
/// `hello{transport_token}` present in the request params on non-Unix hosts.
#[derive(Clone, Debug)]
pub struct SocketAgentClient {
    home: PathBuf,
    capability: Option<String>,
    transport_token: Option<String>,
}

impl SocketAgentClient {
    /// Reads the capability from `KEYFERRYX_SESSION_TOKEN` (Ferryx) or
    /// `KEYFERRYX_AGENT_CAPABILITY` (standalone) and the transport token from
    /// `KEYFERRYX_AGENT_TRANSPORT_TOKEN`.
    #[must_use]
    pub fn from_env() -> Self {
        let capability = env::var("KEYFERRYX_SESSION_TOKEN")
            .ok()
            .filter(|value| !value.is_empty())
            .or_else(|| {
                env::var("KEYFERRYX_AGENT_CAPABILITY")
                    .ok()
                    .filter(|value| !value.is_empty())
            });
        let transport_token = env::var("KEYFERRYX_AGENT_TRANSPORT_TOKEN")
            .ok()
            .filter(|value| !value.is_empty());
        let home = default_home().unwrap_or_else(|_| PathBuf::from("."));
        Self {
            home,
            capability,
            transport_token,
        }
    }

    /// Creates a client for an explicit broker home and optional capability.
    #[must_use]
    pub fn new(home: PathBuf, capability: Option<String>, transport_token: Option<String>) -> Self {
        Self {
            home,
            capability,
            transport_token,
        }
    }
}

impl McpAgentClient for SocketAgentClient {
    fn call(
        &self,
        mut request: Envelope,
    ) -> Pin<Box<dyn Future<Output = Result<Reply, io::Error>> + Send + '_>> {
        Box::pin(async move {
            if request.method == "hello" {
                if let Some(capability) = &self.capability {
                    request.params["capability"] = json!(capability);
                }
                #[cfg(not(unix))]
                if let Some(token) = &self.transport_token {
                    request.params["transport_token"] = json!(token);
                }
            }
            let line = serde_json::to_string(&request).map_err(io::Error::other)?;
            #[cfg(unix)]
            let reply: Reply = {
                use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

                let _ = &self.transport_token;
                let path = self.home.join("agent.sock");
                let stream = tokio::net::UnixStream::connect(&path).await?;
                let (reader, mut writer) = tokio::io::split(stream);
                let mut reader = BufReader::new(reader);
                writer.write_all(line.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
                let mut response = String::new();
                tokio::time::timeout(REQUEST_TIMEOUT, reader.read_line(&mut response))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "broker reply timeout")
                    })??;
                serde_json::from_str(&response).map_err(io::Error::other)?
            };
            #[cfg(not(unix))]
            let reply: Reply = {
                use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

                let token = self.transport_token.as_deref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "KEYFERRYX_AGENT_TRANSPORT_TOKEN is required on non-Unix hosts",
                    )
                })?;
                let port_path = self.home.join("agent.port");
                let port = tokio::fs::read_to_string(&port_path).await?;
                let port: u16 = port.trim().parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid agent port file")
                })?;
                let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
                let (reader, mut writer) = tokio::io::split(stream);
                let mut reader = BufReader::new(reader);
                if request.method != "hello" {
                    let hello = Envelope {
                        id: format!("{}-hello", request.id),
                        method: "hello".to_owned(),
                        params: json!({ "transport_token": token }),
                    };
                    writer
                        .write_all(
                            serde_json::to_string(&hello)
                                .map_err(io::Error::other)?
                                .as_bytes(),
                        )
                        .await?;
                    writer.write_all(b"\n").await?;
                    writer.flush().await?;
                    let mut greeting = String::new();
                    tokio::time::timeout(REQUEST_TIMEOUT, reader.read_line(&mut greeting))
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "broker hello timeout")
                        })??;
                    let greeting: Reply =
                        serde_json::from_str(&greeting).map_err(io::Error::other)?;
                    if greeting.error.is_some() {
                        return Err(io::Error::other("broker hello failed"));
                    }
                }
                writer.write_all(line.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
                let mut response = String::new();
                tokio::time::timeout(REQUEST_TIMEOUT, reader.read_line(&mut response))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "broker reply timeout")
                    })??;
                serde_json::from_str(&response).map_err(io::Error::other)?
            };
            Ok(reply)
        })
    }
}

#[derive(Clone)]
pub struct KeyferryxMcp {
    client: Arc<dyn McpAgentClient>,
    browser_fill: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("{code}: {message}")]
struct ToolFailure {
    code: &'static str,
    message: String,
}

impl ToolFailure {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            code: "BAD_REQUEST",
            message: message.into(),
        }
    }

    fn result(&self) -> CallToolResult {
        CallToolResult::error(vec![ContentBlock::text(format!(
            "{}: {}",
            self.code, self.message
        ))])
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EmptyParams {}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AccessRequest {
    /// Vault item id (metadata is listed by `list_items`).
    item: String,
    /// Purpose kind: `browser_fill`, `http`, `exec`, or `ssh`.
    purpose: String,
    /// Origin, host allowlist, or program path for the requested purpose.
    reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExecRequest {
    lease_token: Option<String>,
    item: Option<String>,
    env_name: Option<String>,
    program: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    params: HashMap<String, String>,
    cwd: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HttpRequest {
    lease_token: Option<String>,
    item: Option<String>,
    method: String,
    url: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    body: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LeaseIdRequest {
    lease_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RevokeRequest {
    lease_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BrowserFillRequest {
    item: String,
    tab: String,
}

#[tool_router(server_handler)]
impl KeyferryxMcp {
    /// Run the MCP stdio server over an injected agent-surface client.
    pub async fn serve<T, E, A>(
        client: Arc<dyn McpAgentClient>,
        transport: T,
    ) -> Result<rmcp::service::RunningService<rmcp::RoleServer, Self>, String>
    where
        T: IntoTransport<rmcp::RoleServer, E, A>,
        E: std::error::Error + Send + Sync + 'static,
    {
        let reply = Self::request(client.as_ref(), "hello", json!({}))
            .await
            .map_err(|error| error.to_string())?;
        let browser_fill = Self::advertises_browser_fill(&reply);
        let server = Self {
            client,
            browser_fill,
        };
        let service = server
            .serve(transport)
            .await
            .map_err(|error| error.to_string())?;
        Ok(service)
    }

    fn advertises_browser_fill(reply: &Reply) -> bool {
        reply
            .result
            .as_ref()
            .and_then(|value| value.get("capabilities"))
            .and_then(Value::as_array)
            .is_some_and(|caps| caps.iter().any(|cap| cap.as_str() == Some("browserFill")))
    }

    async fn request(
        client: &dyn McpAgentClient,
        method: &str,
        params: Value,
    ) -> Result<Reply, ToolFailure> {
        let id = uuid::Uuid::new_v4().to_string();
        let reply = client
            .call(Envelope {
                id: id.clone(),
                method: method.to_owned(),
                params,
            })
            .await
            .map_err(|error| ToolFailure::bad_request(format!("broker transport: {error}")))?;
        if reply.id != id {
            return Err(ToolFailure::bad_request("broker reply id mismatch"));
        }
        Ok(reply)
    }

    fn result(reply: Reply) -> CallToolResult {
        match reply.error {
            Some(error) => CallToolResult::error(vec![ContentBlock::text(format!(
                "{}: {}",
                error.code, error.message
            ))]),
            None => CallToolResult::success(vec![ContentBlock::text(
                serde_json::Value::to_string(&reply.result.unwrap_or(Value::Null)),
            )]),
        }
    }

    #[tool(description = "Lists metadata summaries only and never returns secret values.")]
    async fn list_items(&self, _parameters: Parameters<EmptyParams>) -> CallToolResult {
        match Self::request(self.client.as_ref(), "list_items", json!({})).await {
            Ok(reply) => Self::result(reply),
            Err(error) => error.result(),
        }
    }

    #[tool(
        description = "Requests a scoped lease from the broker and never returns secret values."
    )]
    async fn request_access(
        &self,
        Parameters(request): Parameters<AccessRequest>,
    ) -> CallToolResult {
        let purpose = match request.purpose.as_str() {
            "browser_fill" => json!({ "kind": "browser_fill", "origin": request.reason }),
            "exec" => {
                json!({ "kind": "exec", "program_path": request.reason, "interpreter": false })
            }
            "http" | "ssh" => {
                return ToolFailure::bad_request(
                    "use exec_with_secret or http_request for this purpose",
                )
                .result()
            }
            other => return ToolFailure::bad_request(format!("unknown purpose: {other}")).result(),
        };
        let params = json!({
            "item": request.item,
            "purpose": purpose,
            "reason": request.reason,
        });
        match Self::request(self.client.as_ref(), "request_lease", params).await {
            Ok(reply) => Self::result(reply),
            Err(error) => error.result(),
        }
    }

    #[tool(description = "Runs a pinned broker-side exec and never returns secret values.")]
    async fn exec_with_secret(
        &self,
        Parameters(request): Parameters<ExecRequest>,
    ) -> CallToolResult {
        let lease_token = match request.lease_token {
            Some(token) => token,
            None => {
                return ToolFailure::bad_request("lease_token is required").result();
            }
        };
        let params = json!({
            "lease_token": lease_token,
            "item": request.item,
            "env_name": request.env_name,
            "program": request.program,
            "args": request.args,
            "params": request.params,
            "cwd": request.cwd,
        });
        match Self::request(self.client.as_ref(), "exec", params).await {
            Ok(reply) => Self::result(reply),
            Err(error) => error.result(),
        }
    }

    #[tool(description = "Sends a brokered HTTP request and never returns secret values.")]
    async fn http_request(&self, Parameters(request): Parameters<HttpRequest>) -> CallToolResult {
        let lease_token = match request.lease_token {
            Some(token) => token,
            None => return ToolFailure::bad_request("lease_token is required").result(),
        };
        let params = json!({
            "lease_token": lease_token,
            "item": request.item,
            "method": request.method,
            "url": request.url,
            "headers": request.headers,
            "body": request.body,
        });
        match Self::request(self.client.as_ref(), "http_request", params).await {
            Ok(reply) => Self::result(reply),
            Err(error) => error.result(),
        }
    }

    #[tool(description = "Checks the caller's lease status and never returns secret values.")]
    async fn lease_status(
        &self,
        Parameters(request): Parameters<LeaseIdRequest>,
    ) -> CallToolResult {
        match Self::request(
            self.client.as_ref(),
            "lease_status",
            json!({ "lease_id": request.lease_id }),
        )
        .await
        {
            Ok(reply) => Self::result(reply),
            Err(error) => error.result(),
        }
    }

    #[tool(description = "Revokes the caller's own lease(s) and never returns secret values.")]
    async fn revoke_my_leases(
        &self,
        Parameters(request): Parameters<RevokeRequest>,
    ) -> CallToolResult {
        let params = match request.lease_id {
            Some(lease_id) => json!({ "lease_id": lease_id }),
            None => json!({}),
        };
        match Self::request(self.client.as_ref(), "revoke_own", params).await {
            Ok(reply) => Self::result(reply),
            Err(error) => error.result(),
        }
    }

    #[tool(
        description = "Fills a browser login when Ferryx advertises browserFill and never returns secret values."
    )]
    async fn browser_fill_login(
        &self,
        Parameters(request): Parameters<BrowserFillRequest>,
    ) -> CallToolResult {
        if !self.browser_fill {
            return CallToolResult::error(vec![ContentBlock::text(
                "Unsupported outside Ferryx: broker does not advertise browserFill",
            )]);
        }
        let params = json!({
            "item": request.item,
            "tab": request.tab,
            "reason": "agent browser fill",
        });
        match Self::request(self.client.as_ref(), "browser_fill", params).await {
            Ok(reply) => Self::result(reply),
            Err(error) => error.result(),
        }
    }
}

/// Serves MCP on an already-created transport using a supplied agent client.
///
/// # Errors
/// Returns an MCP protocol error when initialization fails.
pub async fn serve_agent_client<T, E, A>(
    client: Arc<dyn McpAgentClient>,
    transport: T,
) -> Result<rmcp::service::RunningService<rmcp::RoleServer, KeyferryxMcp>, String>
where
    T: rmcp::transport::IntoTransport<rmcp::RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    KeyferryxMcp::serve(client, transport).await
}

/// Runs the MCP server on stdin/stdout against the standalone or Ferryx-injected agent socket.
///
/// # Errors
/// Returns an MCP protocol error when initialization or the stdio service fails.
pub async fn run_stdio() -> Result<(), String> {
    let client = Arc::new(SocketAgentClient::from_env());
    let (stdin, stdout) = rmcp::transport::stdio();
    let service = serve_agent_client(client, (stdin, stdout)).await?;
    service.waiting().await.map_err(|error| error.to_string())?;
    Ok(())
}
