//! Newline-delimited JSON v1 wire types shared by both broker surfaces.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    lease::Purpose,
    store::{ItemId, ItemKind},
};

/// Envelope accepted on either surface. Unknown fields are rejected.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub id: String,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

/// Newline-delimited reply envelope. Secrets never appear in `result`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

/// Machine-readable error body.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<bool>,
}

/// Agent request envelope.
pub type AgentRequest = Envelope;
/// Agent response envelope.
pub type AgentResponse = Reply;

/// Meaning of a broker capability token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Principal {
    Anonymous,
    Agent { name: String, capability: String },
}

impl Principal {
    /// Principal string bound into leases and audit records.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Anonymous => "anonymous",
            Self::Agent { name, .. } => name,
        }
    }
}

/// Metadata-only view of one vault item.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ItemSummary {
    pub id: ItemId,
    pub kind: ItemKind,
    pub title: String,
    pub tags: Vec<String>,
    pub origin: Option<String>,
    pub version: i64,
}

/// Response for `status`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub ready: bool,
    pub device_id: String,
    pub writer_epoch: u64,
    pub pending_approvals: usize,
    /// True when the identity keystore ACL fell back to platform default.
    #[serde(default)]
    pub acl_degraded: bool,
}

/// Response for a successful `request_lease`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseGrant {
    pub lease_id: Uuid,
    pub token: String,
    pub expires_at: i64,
}

/// Response for `lease_status`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseStatus {
    pub lease_id: Uuid,
    pub active: bool,
    pub revoked: bool,
    pub expired: bool,
    pub uses: u32,
}

/// Metadata for a pending owner approval.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalInfo {
    pub id: Uuid,
    pub kind: ApprovalKind,
    pub principal: String,
    pub item_id: Option<ItemId>,
    pub requested_ttl: u64,
    pub requested_uses: u32,
    /// Pinned program metadata shown to the owner before approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_details: Option<ExecApprovalDetails>,
}

/// Metadata the owner reviews before approving an exec lease.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecApprovalDetails {
    pub program_path: String,
    pub program_sha256: String,
    pub argv_template: Vec<crate::lease::ArgSlot>,
    pub interpreter_warning: bool,
}

/// Why the owner is being asked.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalKind {
    RegisterAgent {
        name: String,
    },
    Lease {
        item_id: ItemId,
        purpose: WirePurpose,
        reason: String,
    },
    /// An agent needs a secret that is not registered yet. The delivery fields are only its
    /// suggestion; the owner sets the real ones.
    Need(NeedRequest),
}

/// A secret an agent asks the owner to register. It never carries a value.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NeedRequest {
    pub title: String,
    pub item_kind: ItemKind,
    pub reason: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
}

fn default_env_name() -> String {
    "KEYFERRYX_SECRET".to_owned()
}

/// Purpose projection sent to the owner. Never includes secret data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WirePurpose {
    Exec {
        program_path: String,
        interpreter: bool,
        #[serde(default)]
        argv_template: Vec<crate::lease::ArgSlot>,
        #[serde(default = "default_env_name")]
        env_name: String,
    },
    Http {
        host_allow: Vec<String>,
        header_name: String,
    },
    BrowserFill {
        origin: String,
    },
    SshAskpass {
        host: String,
    },
}

impl WirePurpose {
    /// Projects a validated lease purpose to owner-visible metadata.
    #[must_use]
    pub fn from_lease(purpose: &Purpose) -> Self {
        match purpose {
            Purpose::Exec {
                program_path,
                argv_template,
                env_name,
                interpreter_approved,
                ..
            } => Self::Exec {
                program_path: program_path.to_string_lossy().into_owned(),
                interpreter: *interpreter_approved,
                argv_template: argv_template.clone(),
                env_name: env_name.clone(),
            },
            Purpose::Http {
                host_allow,
                header_name,
                ..
            } => Self::Http {
                host_allow: host_allow.clone(),
                header_name: header_name.clone(),
            },
            Purpose::BrowserFill { origin } => Self::BrowserFill {
                origin: origin.clone(),
            },
            Purpose::SshAskpass { host } => Self::SshAskpass { host: host.clone() },
        }
    }
}

/// Result of an owner decision on a pending approval.
#[derive(Clone, Debug)]
pub enum ApprovalOutcome {
    Register {
        principal: String,
        capability: String,
    },
    Lease(LeaseGrant),
    /// The owner registered or chose this item for a [`NeedRequest`].
    Provided(ItemId),
    Rejected {
        timeout: bool,
    },
}
