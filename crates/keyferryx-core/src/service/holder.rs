//! Requests between this broker and the machine that holds the owner's vault.
//!
//! A machine without the owner's secrets keeps its own broker, which knows which local process is
//! asking. An item that broker does not have is requested from the holder through a host hook.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{json, Value};

use super::broker::{Broker, BrokerError};
use super::protocol::Principal;
use super::use_layer::{find_item, UseError};

/// Methods a machine without the item may ask its holder for.
pub const HOLDER_METHODS: [&str; 5] = ["list_items", "need", "use.http", "use.run", "use.fill"];
const MAX_PRINCIPAL_BYTES: usize = 256;

/// Refusal or transport failure reported by the holder.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{message}")]
pub struct HolderError {
    /// Stable wire code, such as `HOLDER_OFFLINE` or the holder's own refusal code.
    pub code: String,
    /// Text without secret data.
    pub message: String,
}

/// Boxed future used by [`Holder`].
pub type HolderFuture<'a> = Pin<Box<dyn Future<Output = Result<Value, HolderError>> + Send + 'a>>;

/// Host hook that reaches the machine holding the vault.
///
/// `use.run` is the host's to complete: it must run the program on this machine with a value the
/// holder sealed to it, and return only the redacted result.
pub trait Holder: Send + Sync {
    /// Performs one of [`HOLDER_METHODS`] for a local principal.
    fn call<'a>(&'a self, principal: &'a str, method: &'a str, params: Value) -> HolderFuture<'a>;
}

/// Asks the holder when this broker does not have the item. `None` means: handle it here.
pub(super) async fn forward(
    broker: &Arc<Broker>,
    principal: &Principal,
    method: &str,
    params: &Value,
) -> Option<Result<Value, BrokerError>> {
    let holder = broker.holder()?;
    let name = match method {
        "use.http" | "use.run" | "use.fill" | "browser_fill" => "item",
        "need" => "title",
        _ => return None,
    };
    let wanted = params.get(name).and_then(Value::as_str)?;
    match find_item(broker, wanted) {
        Err(BrokerError::Use(UseError::ItemNotFound)) => {}
        _ => return None,
    }
    let method = if method == "browser_fill" {
        "use.fill"
    } else {
        method
    };
    Some(
        holder
            .call(principal.as_str(), method, params.clone())
            .await
            .map_err(BrokerError::Holder),
    )
}

/// The holder's item summaries, to be listed after the local ones.
pub(super) async fn items(
    broker: &Arc<Broker>,
    principal: &Principal,
) -> Result<Vec<Value>, BrokerError> {
    let Some(holder) = broker.holder() else {
        return Ok(Vec::new());
    };
    let items = holder
        .call(principal.as_str(), "list_items", json!({}))
        .await
        .map_err(BrokerError::Holder)?;
    Ok(serde_json::from_value(items)?)
}

/// Principal of a request that another machine makes for one of its own principals.
///
/// Only `machine_id` is authenticated. The rest is that machine's claim, kept visible so the
/// owner can see it and a grant can name it.
///
/// # Errors
/// Returns a bad request when a part could be confused with another principal.
pub fn machine_principal(machine_id: &str, claimed: &str) -> Result<Principal, BrokerError> {
    let printable = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_graphic());
    if !printable(machine_id)
        || machine_id.contains(['/', ':', '*'])
        || !printable(claimed)
        || claimed.contains('*')
        || machine_id.len() + claimed.len() > MAX_PRINCIPAL_BYTES
    {
        return Err(BrokerError::BadRequest(
            "invalid machine principal".to_owned(),
        ));
    }
    Ok(Principal::Agent {
        name: format!("machine:{machine_id}/{claimed}"),
        capability: String::new(),
    })
}

/// Serves one request from another machine. It is never forwarded again, and `use.run` is refused
/// because the program must run on that machine: see [`Broker::host_remote_run`].
///
/// # Errors
/// Returns the same errors as the local agent surface.
pub async fn serve_machine(
    broker: &Arc<Broker>,
    principal: &Principal,
    method: &str,
    params: &Value,
) -> Result<Value, BrokerError> {
    match method {
        "list_items" => super::agent::list_local_items(broker),
        "need" => super::use_layer::need(broker, principal, params).await,
        "use.http" => super::use_layer::http(broker, principal, params).await,
        "use.fill" => super::agent::browser_fill(broker, principal, params).await,
        _ => Err(BrokerError::MethodNotAvailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_cannot_name_a_principal_of_this_or_another_machine() {
        let principal = machine_principal("dev-1", "ferryx:ws:pane").expect("principal");
        assert_eq!(principal.as_str(), "machine:dev-1/ferryx:ws:pane");
        for (machine, claimed) in [
            ("dev-1/x", "a"),
            ("dev:1", "a"),
            ("", "a"),
            ("dev-1", ""),
            ("dev-1", "a*"),
            ("dev-1", "a\nb"),
        ] {
            assert!(machine_principal(machine, claimed).is_err());
        }
    }
}
