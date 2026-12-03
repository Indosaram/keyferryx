//! Additive encrypted-blob access for multi-device sync.
//!
//! Sync peers exchange only opaque age ciphertext. This module reads and writes the exact
//! blob bytes the store owns; no private key or plaintext is exposed.
//!
//! A record is accepted only when it is signed by an enrolled, unrevoked device and
//! that signature verifies against the Ed25519 key this store has on file for the
//! named writer. The writer id is *not* authentication on its own: it is a string a
//! relay can copy from any observed record, so the check that matters is the
//! signature over the record body. A relay that holds only ciphertext therefore
//! cannot mint, tombstone or replace an item, because it has no device key to sign
//! with. Inside a single homed vault this stops a hostile relay; it does not make the
//! device registry itself trustworthy, since a same-UID writer can still enroll a
//! device row of its own (see the threat model).

use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest as _, Sha256};

use crate::identity::Identity;
use crate::store::{
    devices::{read_device, write_meta},
    types::ItemId,
    Store, StoreError,
};

/// Domain separator: a sync-record signature can never be replayed as another type.
const SIGNATURE_DOMAIN: &[u8] = b"keyferryx-sync-record-v1\0";

/// Wire record carrying an item id, version and encrypted blob.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncRecord {
    pub id: ItemId,
    pub version: i64,
    pub updated_at: i64,
    pub deleted: bool,
    pub blob: Vec<u8>,
    pub writer_device_id: String,
    /// Ed25519 signature by `writer_device_id` over [`SyncRecord::preimage`].
    pub signature: Vec<u8>,
}

impl SyncRecord {
    /// Canonical, domain-separated bytes the writer signs and this store verifies.
    ///
    /// Every field that changes what the row becomes is bound: the item id, the
    /// version, the timestamp, the tombstone flag, a digest of the exact blob, and
    /// the writer id. The blob is hashed rather than copied so a large ciphertext
    /// is signed cheaply while still being the bytes that get stored.
    fn preimage(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(SIGNATURE_DOMAIN.len() + self.id.to_string().len() + 64);
        bytes.extend_from_slice(SIGNATURE_DOMAIN);
        bytes.extend_from_slice(self.id.to_string().as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(&self.updated_at.to_be_bytes());
        bytes.push(u8::from(self.deleted));
        bytes.extend_from_slice(&Sha256::digest(&self.blob));
        bytes.extend_from_slice(self.writer_device_id.as_bytes());
        bytes
    }

    /// Binds this record to `writer`: sets the writer id and signs the body.
    ///
    /// The writer must be the device the record claims, otherwise the store will
    /// refuse it at apply time because the signature cannot verify against the
    /// enrolled key for that id.
    pub fn seal(&mut self, writer: &Identity) {
        self.writer_device_id = writer.device_id().to_string();
        self.signature = writer.sign(&self.preimage()).to_bytes().to_vec();
    }
}

/// Key prefix for the per-item writer device id, stored in the opaque metadata table.
const WRITER_KEY_PREFIX: &str = "sync_writer:";

impl Store<'_> {
    /// Reads the raw encrypted blob and metadata for one item.
    ///
    /// # Errors
    /// Returns [`StoreError::Integrity`] when a malformed id is stored.
    pub fn sync_blob(&self, id: &ItemId) -> Result<Option<crate::store::SyncBlob>, StoreError> {
        let row = self
            .connection
            .query_row(
                "SELECT version, updated_at, deleted, blob FROM items WHERE id = ?1",
                [id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, bool>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((version, updated_at, deleted, blob)) = row else {
            return Ok(None);
        };
        let writer = self
            .get_meta(&format!("{WRITER_KEY_PREFIX}{id}"))?
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default();
        Ok(Some((version, updated_at, deleted, writer, blob)))
    }

    /// Applies one encrypted blob from an approved peer without decrypting it.
    ///
    /// Lamport versions never decrease; a lower version is a no-op. Conflict resolution is the
    /// caller's responsibility, so this method preserves the winning record's exact version.
    ///
    /// The revocation check, the version check, the row write and the writer
    /// attribution all run inside one immediate transaction. A device revoked on
    /// another connection therefore cannot have a record it signed land afterwards,
    /// and two connections racing on one item converge on the highest version rather
    /// than interleaving a row with another record's writer.
    ///
    /// The signature binds the record's own item id, so a record signed for one item
    /// is refused when presented under another. Without that check a relay holding a
    /// single legitimately signed record could replay it against any id and tombstone
    /// or overwrite a different item.
    ///
    /// # Errors
    /// Returns [`StoreError::SyncUnauthenticated`] when the writer is not an active
    /// enrolled device, the record signature does not verify against that device's
    /// key, or `record` was signed for a different item id, and SQLite errors on write.
    pub fn apply_sync_blob(&mut self, id: &ItemId, record: &SyncRecord) -> Result<(), StoreError> {
        if *id != record.id {
            return Err(StoreError::SyncUnauthenticated);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        authorize_writer(&transaction, record)?;
        let current: Option<i64> = transaction
            .query_row(
                "SELECT version FROM items WHERE id = ?1",
                [id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        if current.is_some_and(|current| current > record.version) {
            return Ok(());
        }
        if record.deleted {
            if transaction.execute(
                "UPDATE items SET version = ?2, updated_at = ?3, deleted = 1, blob = NULL \
                 WHERE id = ?1",
                params![id.to_string(), record.version, record.updated_at],
            )? == 0
            {
                transaction.execute(
                    "INSERT INTO items (id, version, updated_at, deleted, blob) \
                     VALUES (?1, ?2, ?3, 1, NULL)",
                    params![id.to_string(), record.version, record.updated_at],
                )?;
            }
        } else {
            transaction.execute(
                "INSERT INTO items (id, version, updated_at, deleted, blob) \
                 VALUES (?1, ?2, ?3, 0, ?4) \
                 ON CONFLICT(id) DO UPDATE SET version = excluded.version, \
                 updated_at = excluded.updated_at, deleted = 0, blob = excluded.blob",
                params![
                    id.to_string(),
                    record.version,
                    record.updated_at,
                    record.blob,
                ],
            )?;
        }
        write_meta(
            &transaction,
            &format!("{WRITER_KEY_PREFIX}{id}"),
            record.writer_device_id.as_bytes(),
        )?;
        transaction.commit()?;
        Ok(())
    }
}

/// Authenticates a record: the writer must be an active enrolled device and the
/// body must carry that device's signature.
///
/// Reads through the caller's transaction so the enrolled, unrevoked decision is the
/// same snapshot the row write commits against. The id is checked first so an
/// unparsable or unknown writer never reaches key parsing, and every failure surfaces
/// as the same error so a peer cannot use the distinction as an oracle for which
/// device ids exist.
///
/// # Errors
/// Returns [`StoreError::SyncUnauthenticated`] for an unknown, revoked or unparsable
/// writer, a key that cannot be decoded, or a bad signature.
fn authorize_writer(connection: &Connection, record: &SyncRecord) -> Result<(), StoreError> {
    let device_id = record
        .writer_device_id
        .parse::<crate::identity::DeviceId>()
        .map_err(|_| StoreError::SyncUnauthenticated)?;
    let device = read_device(connection, device_id)?
        .filter(|row| row.revoked_at.is_none())
        .ok_or(StoreError::SyncUnauthenticated)?;
    let key = VerifyingKey::from_bytes(&device.ed25519_pub)
        .map_err(|_| StoreError::SyncUnauthenticated)?;
    let signature =
        Signature::from_slice(&record.signature).map_err(|_| StoreError::SyncUnauthenticated)?;
    key.verify_strict(&record.preimage(), &signature)
        .map_err(|_| StoreError::SyncUnauthenticated)
}
