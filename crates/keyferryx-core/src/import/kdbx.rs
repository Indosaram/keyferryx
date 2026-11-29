//! KeePass KDBX import adapter.
//!
//! Uses the `keepass` crate with `save_kdbx4` enabled so the same dependency can
//! build a small KDBX4 fixture for tests. Imported entries become store items
//! with group names copied into tags; secrets are never logged.

use keepass::db::{Database, Entry, Value};
use keepass::DatabaseKey;

use super::{new_item_id, ImportError, ImportedItem};
use crate::store::{Item, ItemKind, SecretString};

/// Parses one KDBX4 database, returning one item per KeePass entry.
///
/// # Errors
/// Returns an error for unsupported versions, wrong passwords or malformed XML.
pub fn parse_kdbx(data: &[u8], password: &str) -> Result<Vec<ImportedItem>, ImportError> {
    let key = DatabaseKey::new().with_password(password);
    let database =
        Database::parse(data, key).map_err(|error| ImportError::Kdbx(error.to_string()))?;
    let group_names = collect_group_names(&database);
    let mut items = Vec::new();
    for entry in database.iter_all_entries() {
        items.push(convert_entry(&entry, &group_names)?);
    }
    Ok(items)
}

/// Writes a minimal KDBX4 database for fixture generation.
///
/// # Errors
/// Returns an error when the in-memory database cannot be serialized.
pub fn build_kdbx_fixture(
    entries: &[(String, String, String, String)],
) -> Result<Vec<u8>, ImportError> {
    use keepass::db::fields;

    let mut database = Database::new();
    for (title, username, password, group_name) in entries {
        let mut root = database.root_mut();
        if root.group_by_name_mut(group_name).is_none() {
            let mut added = root.add_group();
            added.name = group_name.to_owned();
        }
        let mut group = root
            .group_by_name_mut(group_name)
            .expect("group was inserted above");
        let mut entry = group.add_entry();
        entry.set_unprotected(fields::TITLE, title);
        entry.set_unprotected(fields::USERNAME, username);
        entry.set_protected(fields::PASSWORD, password);
        entry.set_unprotected(fields::URL, "https://example.test");
    }
    let mut bytes = Vec::new();
    database
        .save(
            &mut bytes,
            DatabaseKey::new().with_password("kfx-kdbx-password"),
        )
        .map_err(|error| ImportError::Kdbx(error.to_string()))?;
    Ok(bytes)
}

fn collect_group_names(database: &Database) -> Vec<String> {
    database
        .iter_all_groups()
        .filter_map(|group| {
            let name = group.name.trim();
            (!name.is_empty()).then(|| name.to_owned())
        })
        .collect()
}

fn convert_entry(entry: &Entry, group_names: &[String]) -> Result<ImportedItem, ImportError> {
    let title = field(entry, "Title").unwrap_or("Untitled");
    let username = field(entry, "UserName").map(str::to_owned);
    let password = field(entry, "Password").unwrap_or_default().to_owned();
    let url = field(entry, "URL").map(str::to_owned);
    let notes = field(entry, "Notes").map(str::to_owned);
    let mut fields = std::collections::BTreeMap::new();
    for (key, value) in &entry.fields {
        if matches!(key.as_str(), "Title" | "UserName" | "Password") {
            continue;
        }
        fields.insert(key.clone(), SecretString::new(value.get().to_owned()));
    }
    let mut tags = entry.tags.clone();
    tags.extend(group_names.iter().cloned());
    tags.sort();
    tags.dedup();
    let id = new_item_id()?;
    Ok(ImportedItem {
        id: id.clone(),
        item: Item {
            id,
            kind: ItemKind::Login,
            title: title.to_owned(),
            username: username.map(SecretString::new),
            secret: SecretString::new(password),
            origin: url,
            fields,
            tags,
            totp: notes.map(SecretString::new),
        },
    })
}

fn field<'a>(entry: &'a Entry, key: &str) -> Option<&'a str> {
    entry.fields.get(key).map(Value::get).map(String::as_str)
}
