//! Signed lease use-count and revocation state with fail-safe load.

use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::identity::Identity;

use super::{Lease, LeaseError};

/// Persistence errors for the signed lease-state file.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum LeaseStoreError {
    /// File or directory access failed.
    #[error("lease state I/O failed: {0}")]
    Io(String),
    /// State JSON could not be parsed.
    #[error("lease state JSON is invalid")]
    Parse,
    /// State signature did not verify.
    #[error("lease state signature is invalid")]
    Signature,
    /// State was loaded in fail-safe mode and cannot be persisted.
    #[error("lease state integrity failed; all leases are revoked")]
    IntegrityFailed,
}

impl From<io::Error> for LeaseStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StateFile {
    device_id: String,
    records: Vec<StateRecord>,
    revoked_principals: BTreeSet<String>,
    revoked_items: BTreeSet<String>,
    revoke_all: bool,
    signature: String,
}

impl StateFile {
    fn unsigned_bytes(&self) -> Result<Vec<u8>, LeaseStoreError> {
        let unsigned = Self {
            signature: String::new(),
            ..self.clone()
        };
        serde_json::to_vec(&unsigned).map_err(|_| LeaseStoreError::Parse)
    }

    fn sign(&mut self, identity: &Identity) -> Result<(), LeaseStoreError> {
        let signature = identity.sign(&self.unsigned_bytes()?).to_bytes();
        self.signature = URL_SAFE_NO_PAD.encode(signature);
        Ok(())
    }

    fn verify(&self, identity: &Identity) -> Result<(), LeaseStoreError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.signature)
            .map_err(|_| LeaseStoreError::Signature)?;
        let signature = Signature::from_slice(&bytes).map_err(|_| LeaseStoreError::Signature)?;
        identity
            .verifying_key()
            .verify(&self.unsigned_bytes()?, &signature)
            .map_err(|_| LeaseStoreError::Signature)
    }

    fn blocked(&self, lease: &Lease) -> bool {
        self.revoke_all
            || self.revoked_principals.contains(&lease.principal)
            || self.revoked_items.contains(&lease.item_id.to_string())
            || self
                .records
                .iter()
                .any(|record| record.lease_id == lease.lease_id && record.revoked)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StateRecord {
    lease_id: Uuid,
    uses: u32,
    revoked: bool,
}

/// Signed use counts and revocations. All mutations are atomically persisted.
#[derive(Debug)]
pub struct LeaseStateStore<'a> {
    home: PathBuf,
    identity: &'a Identity,
    state: StateFile,
    integrity_failed: bool,
}

impl<'a> LeaseStateStore<'a> {
    /// Loads `<home>/leases.json`, failing closed to revoke-all on corruption.
    ///
    /// # Errors
    /// Returns I/O failures other than a missing file.
    pub fn open(home: &Path, identity: &'a Identity) -> Result<Self, LeaseStoreError> {
        fs::create_dir_all(home)?;
        let path = home.join("leases.json");
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let state = fresh_state(identity)?;
                let mut store = Self {
                    home: home.to_path_buf(),
                    identity,
                    state,
                    integrity_failed: false,
                };
                state_sign(&mut store.state, identity)?;
                store.write()?;
                return Ok(store);
            }
            Err(error) => return Err(error.into()),
        };
        let parsed = serde_json::from_slice::<StateFile>(&bytes).ok();
        let valid = parsed.as_ref().is_some_and(|state| {
            state.device_id == identity.device_id().to_string() && state.verify(identity).is_ok()
        });
        let integrity_failed = !valid;
        let state = if valid {
            parsed.ok_or(LeaseStoreError::IntegrityFailed)?
        } else {
            let mut revoked = fresh_state(identity)?;
            revoked.revoke_all = true;
            state_sign(&mut revoked, identity)?;
            revoked
        };
        Ok(Self {
            home: home.to_path_buf(),
            identity,
            state,
            integrity_failed,
        })
    }

    /// True when load detected a parse or signature failure.
    pub const fn integrity_failed(&self) -> bool {
        self.integrity_failed
    }

    /// Number of recorded successful uses.
    pub fn uses(&self, lease_id: &Uuid) -> u32 {
        self.state
            .records
            .iter()
            .find(|record| &record.lease_id == lease_id)
            .map_or(0, |record| record.uses)
    }

    /// True when this lease id was revoked or state failed integrity.
    pub fn is_revoked(&self, lease_id: &Uuid) -> bool {
        if self.integrity_failed {
            return true;
        }
        self.state.revoke_all
            || self
                .state
                .records
                .iter()
                .any(|record| &record.lease_id == lease_id && record.revoked)
    }

    /// Verifying key for the device that owns this state file.
    pub(super) fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.identity.verifying_key()
    }

    /// Records one successful use and atomically persists the increment.
    ///
    /// # Errors
    /// Returns a persistence error or [`LeaseError::MaxUsesExceeded`].
    pub fn consume(&mut self, lease: &Lease, now: i64) -> Result<(), LeaseError> {
        if self.integrity_failed {
            return Err(LeaseError::Revoked);
        }
        check_time(lease, now)?;
        if self.state.blocked(lease) {
            return Err(LeaseError::Revoked);
        }
        let record = match self
            .state
            .records
            .iter_mut()
            .find(|record| record.lease_id == lease.lease_id)
        {
            Some(record) => record,
            None => {
                self.state.records.push(StateRecord {
                    lease_id: lease.lease_id,
                    uses: 0,
                    revoked: false,
                });
                self.state
                    .records
                    .last_mut()
                    .ok_or(LeaseStoreError::IntegrityFailed)?
            }
        };
        let next = record
            .uses
            .checked_add(1)
            .ok_or(LeaseError::MaxUsesExceeded)?;
        if next > lease.max_uses {
            return Err(LeaseError::MaxUsesExceeded);
        }
        record.uses = next;
        self.save()?;
        Ok(())
    }

    /// Revoke one lease id.
    ///
    /// # Errors
    /// Returns a persistence error when the signed state cannot be written.
    pub fn revoke_lease(&mut self, lease_id: Uuid) -> Result<(), LeaseStoreError> {
        if let Some(record) = self
            .state
            .records
            .iter_mut()
            .find(|record| record.lease_id == lease_id)
        {
            record.revoked = true;
        } else {
            self.state.records.push(StateRecord {
                lease_id,
                uses: 0,
                revoked: true,
            });
        }
        self.save()
    }

    /// Revoke every lease for one principal.
    ///
    /// # Errors
    /// Returns a persistence error when the signed state cannot be written.
    pub fn revoke_principal(&mut self, principal: &str) -> Result<(), LeaseStoreError> {
        self.state.revoked_principals.insert(principal.to_owned());
        self.save()
    }

    /// Revoke every lease for one item.
    ///
    /// # Errors
    /// Returns a persistence error when the signed state cannot be written.
    pub fn revoke_item(&mut self, item_id: Uuid) -> Result<(), LeaseStoreError> {
        self.state.revoked_items.insert(item_id.to_string());
        self.save()
    }

    /// Revoke all leases permanently.
    ///
    /// # Errors
    /// Returns a persistence error when the signed state cannot be written.
    pub fn revoke_all(&mut self) -> Result<(), LeaseStoreError> {
        self.state.revoke_all = true;
        self.save()
    }

    /// Atomically writes the current signed state.
    ///
    /// # Errors
    /// Returns [`LeaseStoreError::IntegrityFailed`] in fail-safe mode.
    pub fn persist(&mut self) -> Result<(), LeaseStoreError> {
        self.save()
    }

    fn save(&mut self) -> Result<(), LeaseStoreError> {
        if self.integrity_failed {
            return Err(LeaseStoreError::IntegrityFailed);
        }
        state_sign(&mut self.state, self.identity)?;
        self.write()
    }

    fn write(&self) -> Result<(), LeaseStoreError> {
        let path = self.home.join("leases.json");
        let temporary = self.home.join("leases.json.tmp");
        let bytes = serde_json::to_vec(&self.state).map_err(|_| LeaseStoreError::Parse)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temporary)?;
        {
            use std::io::Write as _;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        drop(file);
        fs::rename(&temporary, &path)?;
        Ok(())
    }
}

/// Free adapter for revoking one lease.
///
/// # Errors
/// Returns a lease-state persistence error.
pub fn revoke_lease(
    store: &mut LeaseStateStore<'_>,
    lease_id: Uuid,
) -> Result<(), LeaseStoreError> {
    store.revoke_lease(lease_id)
}

/// Free adapter for revoking a principal.
///
/// # Errors
/// Returns a lease-state persistence error.
pub fn revoke_principal(
    store: &mut LeaseStateStore<'_>,
    principal: &str,
) -> Result<(), LeaseStoreError> {
    store.revoke_principal(principal)
}

/// Free adapter for revoking an item.
///
/// # Errors
/// Returns a lease-state persistence error.
pub fn revoke_item(store: &mut LeaseStateStore<'_>, item_id: Uuid) -> Result<(), LeaseStoreError> {
    store.revoke_item(item_id)
}

/// Free adapter for revoking everything.
///
/// # Errors
/// Returns a lease-state persistence error.
pub fn revoke_all(store: &mut LeaseStateStore<'_>) -> Result<(), LeaseStoreError> {
    store.revoke_all()
}

pub(super) fn check_time(lease: &Lease, now: i64) -> Result<(), LeaseError> {
    if now < lease.issued_at.saturating_sub(super::CLOCK_SKEW) {
        return Err(LeaseError::ClockSkew);
    }
    if now >= lease.expires_at {
        return Err(LeaseError::Expired);
    }
    Ok(())
}

fn fresh_state(identity: &Identity) -> Result<StateFile, LeaseStoreError> {
    Ok(StateFile {
        device_id: identity.device_id().to_string(),
        ..StateFile::default()
    })
}

fn state_sign(state: &mut StateFile, identity: &Identity) -> Result<(), LeaseStoreError> {
    state.sign(identity)
}
