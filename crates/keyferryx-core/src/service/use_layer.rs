//! One-request agent operations: authorize, use the secret, return the redacted result.
//!
//! The agent names an item and an operation. Where the value may go comes from the item, so an
//! agent cannot point a secret at a host of its choosing. See `docs/use-layer.md`.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::lease::{ArgSlot, ExecLeaseInput, HttpPurpose, LeasePurpose};
use crate::store::{Item, ItemId, SecretString};

use super::broker::{Broker, BrokerError};
use super::protocol::{Principal, WirePurpose};

/// Field holding the newline-separated hosts the value may be sent to.
pub const FIELD_HTTP_HOSTS: &str = "kfx.http.hosts";
/// Field naming the one header that carries the value.
pub const FIELD_HTTP_HEADER: &str = "kfx.http.header";
/// Field holding the literal text placed before the value.
pub const FIELD_HTTP_PREFIX: &str = "kfx.http.prefix";

/// Refusals specific to one-request operations.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum UseError {
    /// No item has this id or title.
    #[error("no vault item has this id or title")]
    ItemNotFound,
    /// Several items share this title.
    #[error("several vault items have this title; use the item id")]
    ItemAmbiguous,
    /// The owner has not said where this value may be sent.
    #[error("the item has no HTTP delivery rule; the owner must set its hosts and header")]
    DeliveryNotConfigured,
}

impl UseError {
    /// Stable wire code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ItemNotFound => "ITEM_NOT_FOUND",
            Self::ItemAmbiguous => "ITEM_AMBIGUOUS",
            Self::DeliveryNotConfigured => "DELIVERY_NOT_CONFIGURED",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpUse {
    item: String,
    method: String,
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunUse {
    item: String,
    program: PathBuf,
    #[serde(default)]
    args: Vec<String>,
    env: String,
    #[serde(default)]
    cwd: Option<PathBuf>,
    #[serde(default)]
    reason: Option<String>,
}

fn find_item(broker: &Broker, wanted: &str) -> Result<Item, BrokerError> {
    let store = broker.store()?;
    let id = match ItemId::try_from(wanted.to_owned()) {
        Ok(id) => id,
        Err(_) => {
            let mut matches = store
                .list()?
                .into_iter()
                .filter(|item| item.title == wanted);
            let first = matches.next().ok_or(UseError::ItemNotFound)?;
            if matches.next().is_some() {
                return Err(UseError::ItemAmbiguous.into());
            }
            first.id
        }
    };
    Ok(store.get(&id)?.item)
}

pub(super) fn http_delivery(item: &Item) -> Result<HttpPurpose, BrokerError> {
    let field = |name: &str| item.fields.get(name).map(SecretString::expose_secret);
    let (Some(hosts), Some(header)) = (field(FIELD_HTTP_HOSTS), field(FIELD_HTTP_HEADER)) else {
        return Err(UseError::DeliveryNotConfigured.into());
    };
    let hosts = hosts
        .lines()
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
        .collect();
    Ok(HttpPurpose::new(
        hosts,
        header,
        field(FIELD_HTTP_PREFIX).map(str::to_owned),
    )?)
}

/// Builds the operation a grant covers. Without an explicit purpose it is the item's HTTP rule.
pub(super) fn grant_purpose(
    broker: &Broker,
    item: &ItemId,
    params: &Value,
) -> Result<crate::lease::Purpose, BrokerError> {
    match params.get("purpose") {
        Some(purpose) => Ok(super::broker::parse_purpose(purpose)?.1),
        None => Ok(LeasePurpose::http(http_delivery(
            &broker.store()?.get(item)?.item,
        )?)?),
    }
}

/// Handles `use.http`.
///
/// # Errors
/// Returns lookup, authorization, provider or HTTP failures with stable codes.
pub(super) async fn http(
    broker: &Arc<Broker>,
    principal: &Principal,
    params: &Value,
) -> Result<Value, BrokerError> {
    let request: HttpUse = serde_json::from_value(params.clone())?;
    let item = find_item(broker, &request.item)?;
    let purpose = LeasePurpose::http(http_delivery(&item)?)?;
    let grant = super::agent::authorize(
        broker,
        principal,
        item.id,
        WirePurpose::from_lease(&purpose),
        purpose,
        request
            .reason
            .unwrap_or_else(|| format!("{} {}", request.method, request.url)),
    )
    .await?;
    let call = json!({
        "lease_token": grant.token,
        "method": request.method,
        "url": request.url,
        "headers": request.headers,
        "body": request.body,
    });
    super::http::execute(broker, principal.as_str(), &call).await
}

/// Handles `use.run`. The approved lease pins the program bytes and every argument literally.
///
/// # Errors
/// Returns lookup, authorization, provider or execution failures with stable codes.
pub(super) async fn run(
    broker: &Arc<Broker>,
    principal: &Principal,
    params: &Value,
) -> Result<Value, BrokerError> {
    let request: RunUse = serde_json::from_value(params.clone())?;
    let item = find_item(broker, &request.item)?;
    let program = std::fs::canonicalize(&request.program)
        .map_err(|_| crate::lease::LeaseError::NonCanonicalPath)?;
    let purpose = LeasePurpose::exec(ExecLeaseInput {
        program_path: program,
        argv_template: request.args.into_iter().map(ArgSlot::Literal).collect(),
        env_name: request.env,
        interpreter_approved: false,
    })?;
    let grant = super::agent::authorize(
        broker,
        principal,
        item.id,
        WirePurpose::from_lease(&purpose),
        purpose,
        request.reason.unwrap_or_else(|| "run a program".to_owned()),
    )
    .await?;
    let result = super::exec::execute(
        broker,
        &super::exec::ExecRequest {
            principal: principal.as_str(),
            token: &grant.token,
            params: &HashMap::new(),
            cwd: request.cwd.as_deref(),
            requested_program: None,
        },
    )
    .await
    .map_err(BrokerError::Exec)?;
    Ok(serde_json::to_value(result)?)
}
