//! Well-known variables, the service each belongs to, and the calls on those
//! services that make or reveal a key.

use super::conf::{split_url, Bind};
use super::core::Slot;

/// Header names that exist to carry a key. A stand-in in any other header, in
/// the path or in a body stays a stand-in.
const KEY_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-auth-token",
    "x-auth-key",
    "private-token",
    "x-access-token",
];

pub fn default_slots() -> Vec<Slot> {
    KEY_HEADERS
        .iter()
        .map(|h| Slot::Header(h.to_string()))
        .collect()
}

/// `(variable, destinations)`.
const TABLE: &[(&str, &[&str])] = &[
    ("ANTHROPIC_API_KEY", &["https://api.anthropic.com"]),
    ("OPENAI_API_KEY", &["https://api.openai.com"]),
];

/// The built-in bindings for `var`, empty when the name says nothing.
pub fn binds(var: &str) -> Vec<Bind> {
    TABLE
        .iter()
        .filter(|(v, _)| *v == var)
        .flat_map(|(_, urls)| urls.iter())
        .filter_map(|u| split_url(u).ok().map(|(b, _)| b))
        .collect()
}
