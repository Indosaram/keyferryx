//! Library entry point for the broker-backed CLI.
//!
//! Ferryx hosts this module directly for `ferryx-cli vault`; no client in this
//! crate ever opens `vault.db` or a keystore. The daemon is the only owner of
//! broker-side identity.

pub mod cli;
pub mod daemon;
pub mod presence_helper;
