//! Token issuance and verification for signed lease metadata.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer, Verifier};

use crate::identity::Identity;

use super::{state::check_time, Lease, LeaseError, LeaseStateStore};

/// Encodes a token as `base64url(postcard(lease)).base64url(signature)`.
///
/// # Errors
/// Returns [`LeaseError::MalformedToken`] when serialization fails.
pub fn issue(identity: &Identity, lease: &Lease) -> Result<String, LeaseError> {
    let payload = postcard::to_allocvec(lease).map_err(|_| LeaseError::MalformedToken)?;
    let encoded = URL_SAFE_NO_PAD.encode(payload);
    let signature = URL_SAFE_NO_PAD.encode(identity.sign(encoded.as_bytes()).to_bytes());
    Ok(format!("{encoded}.{signature}"))
}

/// Alias for [`issue`] used by broker callers.
///
/// # Errors
/// Returns [`LeaseError::MalformedToken`] when serialization fails.
pub fn issue_token(identity: &Identity, lease: &Lease) -> Result<String, LeaseError> {
    issue(identity, lease)
}

/// Verifies a token, applies all scope checks and consumes one use atomically.
///
/// # Errors
/// Returns the first failing scope check: signature, time, machine, principal,
/// revocation, then uses.
pub fn verify(
    token: &str,
    now: i64,
    expected_machine: &str,
    expected_principal: &str,
    store: &mut LeaseStateStore<'_>,
) -> Result<(), LeaseError> {
    let (payload, signature) = token.split_once('.').ok_or(LeaseError::MalformedToken)?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| LeaseError::MalformedToken)?;
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| LeaseError::MalformedToken)?;
    let verifying_key = store.verifying_key();
    verifying_key
        .verify(payload.as_bytes(), &signature)
        .map_err(|_| LeaseError::BadSignature)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| LeaseError::MalformedToken)?;
    let lease: Lease = postcard::from_bytes(&bytes).map_err(|_| LeaseError::MalformedToken)?;
    check_time(&lease, now)?;
    if lease.machine_id != expected_machine {
        return Err(LeaseError::MachineMismatch);
    }
    if lease.principal != expected_principal {
        return Err(LeaseError::PrincipalMismatch);
    }
    store.consume(&lease, now)
}
