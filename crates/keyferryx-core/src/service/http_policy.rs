//! Validation rules for brokered HTTP delivery.
//!
//! This module owns the allowlist, scheme and header guards. It never sees the
//! secret and never performs I/O.

use std::collections::BTreeMap;

use base64::Engine as _;
use reqwest::header::HeaderValue;
use reqwest::{Method, StatusCode};
use url::{Host, Url};
use zeroize::Zeroizing;

use super::http::HttpError;

/// Parses an agent-supplied method into the fixed supported set.
///
/// # Errors
/// Returns [`HttpError::InvalidRequest`] for an unsupported verb.
pub(crate) fn parse_method(text: &str) -> Result<Method, HttpError> {
    match text.to_ascii_uppercase().as_str() {
        "GET" => Ok(Method::GET),
        "POST" => Ok(Method::POST),
        "PUT" => Ok(Method::PUT),
        "PATCH" => Ok(Method::PATCH),
        "DELETE" => Ok(Method::DELETE),
        "HEAD" => Ok(Method::HEAD),
        "OPTIONS" => Ok(Method::OPTIONS),
        _ => Err(HttpError::InvalidRequest("unsupported method".to_owned())),
    }
}

/// Validates agent-supplied headers against the broker-owned header.
///
/// # Errors
/// Returns [`HttpError::ForbiddenHeaderOverride`] or [`HttpError::InvalidHeader`].
pub(crate) fn check_headers(
    headers: &BTreeMap<String, String>,
    leased_header: &str,
) -> Result<(), HttpError> {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case(leased_header) {
            return Err(HttpError::ForbiddenHeaderOverride);
        }
        if !valid_header(name, value) {
            return Err(HttpError::InvalidHeader);
        }
    }
    Ok(())
}

fn valid_header(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'!'))
        && !value
            .bytes()
            .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
}

/// Checks the scheme and host of one URL against the lease allowlist.
///
/// # Errors
/// Returns [`HttpError::InsecureScheme`] or [`HttpError::HostNotAllowed`].
pub(crate) fn validate_target(target: &Url, host_allow: &[String]) -> Result<(), HttpError> {
    match target.scheme() {
        "https" => {}
        "http" if target.host().is_some_and(|host| is_loopback(&host)) => {}
        _ => return Err(HttpError::InsecureScheme),
    }
    match target.host_str() {
        Some(host) if host_allowed(host, host_allow) => Ok(()),
        _ => Err(HttpError::HostNotAllowed),
    }
}

fn is_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => address.is_loopback(),
        Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
    }
}

fn host_allowed(host: &str, host_allow: &[String]) -> bool {
    let lower = host.to_ascii_lowercase();
    host_allow.iter().any(|entry| {
        let pattern = entry.to_ascii_lowercase();
        match pattern.strip_prefix("*.") {
            Some(suffix) => lower
                .strip_suffix(suffix)
                .is_some_and(|prefix| !prefix.is_empty() && prefix.ends_with('.')),
            None => lower == pattern,
        }
    })
}

/// Test-only expose of the host matcher so integration tests can pin wildcard scope.
#[doc(hidden)]
#[must_use]
pub fn host_allowed_for_test(host: &str, host_allow: &[String]) -> bool {
    host_allowed(host, host_allow)
}

/// `(scheme, host, effective port)` identifying one origin.
#[must_use]
pub(crate) fn origin(target: &Url) -> (String, String, Option<u16>) {
    (
        target.scheme().to_ascii_lowercase(),
        target.host_str().unwrap_or_default().to_ascii_lowercase(),
        target.port_or_known_default(),
    )
}

/// True for statuses the broker follows manually.
#[must_use]
pub(crate) const fn is_redirect(status: StatusCode) -> bool {
    status.as_u16() == 301
        || status.as_u16() == 302
        || status.as_u16() == 303
        || status.as_u16() == 307
        || status.as_u16() == 308
}

/// Builds the single secret header value from the lease prefix and secret.
#[must_use]
pub(crate) fn secret_header_value(prefix: Option<&str>, secret: &str) -> Zeroizing<String> {
    Zeroizing::new(format!("{}{secret}", prefix.unwrap_or_default()))
}

/// Converts a secret header value into a wire-safe `HeaderValue`.
///
/// # Errors
/// Returns [`HttpError::InvalidRequest`] when the lease prefix produces invalid bytes.
pub(crate) fn header_value(text: &Zeroizing<String>) -> Result<HeaderValue, HttpError> {
    HeaderValue::from_str(text.as_str())
        .map_err(|_| HttpError::InvalidRequest("lease header value is invalid".to_owned()))
}

/// Stable error code emitted on the agent wire.
#[must_use]
pub fn error_code(error: &HttpError) -> &'static str {
    match error {
        HttpError::InsecureScheme => "INSECURE_SCHEME",
        HttpError::HostNotAllowed => "HOST_NOT_ALLOWED",
        HttpError::ForbiddenHeaderOverride => "FORBIDDEN_HEADER_OVERRIDE",
        HttpError::InvalidHeader => "INVALID_HEADER",
        HttpError::TooManyRedirects => "TOO_MANY_REDIRECTS",
        HttpError::ResponseTooLarge => "RESPONSE_TOO_LARGE",
        HttpError::WrongPurpose => "WRONG_PURPOSE",
        HttpError::InvalidLease => "LEASE_FAILED",
        HttpError::InvalidRequest(_) => "BAD_REQUEST",
        HttpError::Exchange(_) => "HTTP_FAILED",
    }
}

/// Encodes the secret as URL-safe base64 without padding for lease decoding.
pub(crate) fn decode_lease_payload(payload: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_allow_matches_only_subdomains() {
        let allow = vec!["*.example.com".to_owned()];
        assert!(host_allowed("api.example.com", &allow));
        assert!(host_allowed("API.EXAMPLE.COM", &allow));
        assert!(!host_allowed("example.com", &allow));
        assert!(!host_allowed("evil-example.com", &allow));
    }

    #[test]
    fn prefix_is_prepended_once_inside_one_header() {
        let value = secret_header_value(Some("Bearer "), "token");
        assert_eq!(value.expose_secret(), "Bearer token");
    }

    #[test]
    fn control_characters_in_agent_headers_are_refused() {
        let mut headers = BTreeMap::new();
        headers.insert("X-Test".to_owned(), "bad\r\nvalue".to_owned());
        assert_eq!(
            check_headers(&headers, "Authorization"),
            Err(HttpError::InvalidHeader)
        );
    }
}
