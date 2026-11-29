use super::*;
use crate::store::SyncRecord;

fn record(id: &ItemId, version: i64, blob: Vec<u8>, deleted: bool) -> SyncRecord {
    SyncRecord {
        id: id.clone(),
        version,
        updated_at: 1_700_000_000 + version,
        deleted,
        blob,
        writer_device_id: "peer-device".to_owned(),
    }
}

#[test]
fn sync_blob_reads_the_exact_encrypted_row() {
    // Given
    let home = tempfile::tempdir().unwrap();
    let identity = identity();
    let mut store = Store::open(home.path(), &identity, &[identity.recipient()]).unwrap();
    let existing = item(ItemKind::Login, "peer item");
    let version = store.add(&existing).unwrap();
    // When
    let blob = store.sync_blob(&existing.id).unwrap();
    // Then
    let (stored_version, _, deleted, writer, stored_blob) = blob.unwrap();
    assert_eq!(stored_version, version.value());
    assert!(!deleted);
    assert_eq!(writer, "");
    assert!(stored_blob.is_some());
    assert_eq!(store.sync_blob(&ItemId::new()).unwrap(), None);
}

#[test]
fn apply_sync_blob_preserves_the_peer_ciphertext_and_writer() {
    // Given
    let home = tempfile::tempdir().unwrap();
    let identity = identity();
    let mut store = Store::open(home.path(), &identity, &[identity.recipient()]).unwrap();
    let peer = item(ItemKind::ApiKey, "from peer");
    let source = tempfile::tempdir().unwrap();
    let mut source_store = Store::open(source.path(), &identity, &[identity.recipient()]).unwrap();
    source_store.add(&peer).unwrap();
    let peer_ciphertext = source_store
        .sync_blob(&peer.id)
        .unwrap()
        .unwrap()
        .4
        .unwrap();
    let incoming = record(&peer.id, 42, peer_ciphertext.clone(), false);
    // When
    store.apply_sync_blob(&peer.id, &incoming).unwrap();
    // Then
    let (version, updated_at, deleted, writer, blob) = store.sync_blob(&peer.id).unwrap().unwrap();
    assert_eq!(version, 42);
    assert_eq!(updated_at, incoming.updated_at);
    assert!(!deleted);
    assert_eq!(writer, "peer-device");
    assert_eq!(blob, Some(peer_ciphertext));
    assert_eq!(store.get(&peer.id).unwrap().item, peer);
}

#[test]
fn apply_sync_blob_ignores_an_older_version() {
    // Given
    let home = tempfile::tempdir().unwrap();
    let identity = identity();
    let mut store = Store::open(home.path(), &identity, &[identity.recipient()]).unwrap();
    let existing = item(ItemKind::Note, "local");
    let version = store.add(&existing).unwrap();
    let (_, _, _, _, original_blob) = store.sync_blob(&existing.id).unwrap().unwrap();
    let stale = record(&existing.id, version.value() - 1, b"stale".to_vec(), false);
    // When
    store.apply_sync_blob(&existing.id, &stale).unwrap();
    // Then
    let (stored_version, _, _, writer, blob) = store.sync_blob(&existing.id).unwrap().unwrap();
    assert_eq!(stored_version, version.value());
    assert_eq!(blob, original_blob);
    assert_eq!(writer, "");
}

#[test]
fn apply_sync_blob_writes_a_tombstone() {
    // Given
    let home = tempfile::tempdir().unwrap();
    let identity = identity();
    let mut store = Store::open(home.path(), &identity, &[identity.recipient()]).unwrap();
    let id = ItemId::new();
    let tombstone = record(&id, 7, Vec::new(), true);
    // When
    store.apply_sync_blob(&id, &tombstone).unwrap();
    // Then
    let (version, _, deleted, writer, blob) = store.sync_blob(&id).unwrap().unwrap();
    assert_eq!(version, 7);
    assert!(deleted);
    assert_eq!(writer, "peer-device");
    assert_eq!(blob, None);
    assert!(matches!(store.get(&id), Err(StoreError::NotFound)));
}
