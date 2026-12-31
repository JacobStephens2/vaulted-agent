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

/// Host keys that these services publish, as `known_hosts` lines. Checked against
/// the fingerprints in their documentation.
pub const HOST_KEYS: &[&str] = &[
    "github.com,[ssh.github.com]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
    "github.com,[ssh.github.com]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
    "gitlab.com,[altssh.gitlab.com]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf",
    "gitlab.com,[altssh.gitlab.com]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFSMqzJeV9rUzU4kWitGjeR4PWSa29SPqJ1fVkhtj3Hw9xjLVXVYrU9QlYWrOLXBpQ6KWjbjTDTdDkoohFzgbEY=",
    "bitbucket.org,[altssh.bitbucket.org]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa0MuJ2e2gKTKqu+UUO",
    "bitbucket.org,[altssh.bitbucket.org]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPIQmuzMBuKdWeF4+a2sjSSpBK0iqitSQ+5BM9KhpexuGt20JpTVM7u5BDZngncgrqDMbWdxMWWOGtZ9UgbqgZE=",
];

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
