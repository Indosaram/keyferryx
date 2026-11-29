//! End-to-end HTTP delivery tests against local wiremock servers.

#[path = "http/allowed.rs"]
mod allowed;
#[path = "http/refused.rs"]
mod refused;
#[path = "http/shared.rs"]
mod shared;
