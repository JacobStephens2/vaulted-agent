//! The heart of the gate: which key may go where, and nothing else.
//!
//! Pure. No sockets, files, clock or logging. Every real key the gate holds
//! lives in a [`Keyring`], and the only ways to get bytes derived from one are:
//!
//! - [`Keyring::fill`], which swaps stand-ins for keys inside one auth slot, and
//! - [`Keyring::unlock`], which lends a key to a protocol signer,
//!
//! and both take the destination the caller has already verified. If the key is
//! not bound to that destination, the result does not depend on the key.
//!
//! Written in plain loops over byte slices on purpose, so it can be proved.

/// The protocol a destination speaks. Part of its identity: a key bound to
/// `https://db.example.com` is not usable for Postgres on the same host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    Https,
    /// Unencrypted HTTP. Accepted in a binding for loopback hosts only.
    HttpLoopback,
    Aws,
    Postgres,
    Mysql,
    Redis,
    Ssh,
}

/// A verified place a key may go: protocol, host, port. `host` is lower case,
/// without a trailing dot, and is an exact name except for a leading `*.`,
/// which only ever appears on the binding side.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Dest {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
}

impl Dest {
    /// Does the binding `self` cover the verified destination `to`?
    pub fn covers(&self, to: &Dest) -> bool {
        self.scheme == to.scheme && self.port == to.port && host_covers(&self.host, &to.host)
    }
}

/// `*.example.com` covers any name that ends in `.example.com` with a non-empty
/// left part; anything else must match exactly.
fn host_covers(pattern: &str, host: &str) -> bool {
    let p = pattern.as_bytes();
    let h = host.as_bytes();
    if p.len() > 2 && p[0] == b'*' && p[1] == b'.' {
        let suffix = &p[1..];
        h.len() > suffix.len() && h[0] != b'.' && h[h.len() - suffix.len()..] == *suffix
    } else {
        p == h
    }
}

/// Where in a request a stand-in may become a key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Slot {
    /// A request header, lower case.
    Header(String),
    /// A query parameter, exact case.
    Query(String),
    /// The login step of a protocol that is not HTTP, or a request signer.
    Login,
}

/// One key, its stand-in and where it may go.
struct Entry {
    var: String,
    stand_in: Vec<u8>,
    key: Vec<u8>,
    dests: Vec<Dest>,
    slots: Vec<Slot>,
}

/// Every key one gate session holds.
#[derive(Default)]
pub struct Keyring {
    entries: Vec<Entry>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Keyring({} keys)", self.entries.len())
    }
}

impl Keyring {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hold `key` for `var`. `stand_in` must be unique and must not occur in
    /// `key`; the caller makes it from a random source.
    pub fn add(
        &mut self,
        var: &str,
        stand_in: Vec<u8>,
        key: Vec<u8>,
        dests: Vec<Dest>,
        slots: Vec<Slot>,
    ) {
        self.entries.push(Entry {
            var: var.to_string(),
            stand_in,
            key,
            dests,
            slots,
        });
    }

    /// Is any key bound to `to`? Hosts with none are tunnelled untouched.
    pub fn guards(&self, to: &Dest) -> bool {
        self.entries.iter().any(|e| bound(&e.dests, to))
    }

    /// Swap each stand-in inside `value` for its key, for the keys bound to
    /// `to` that may sit in `slot`. Any other stand-in stays as it is.
    pub fn fill(&self, to: &Dest, slot: &Slot, value: &[u8]) -> Vec<u8> {
        let mut out = value.to_vec();
        for e in &self.entries {
            if bound(&e.dests, to) && allowed(&e.slots, slot) {
                out = replace(&out, &e.stand_in, &e.key);
            }
        }
        out
    }

    /// Lend the key behind exactly this stand-in to a signer for `to`.
    pub fn unlock(&self, to: &Dest, stand_in: &[u8]) -> Option<&[u8]> {
        for e in &self.entries {
            if bound(&e.dests, to) && allowed(&e.slots, &Slot::Login) && e.stand_in == stand_in {
                return Some(&e.key);
            }
        }
        None
    }

    /// Lend the key of variable `var` to a signer for `to`. For listeners that
    /// serve one binding, such as the ssh agent.
    pub fn unlock_var(&self, to: &Dest, var: &str) -> Option<&[u8]> {
        for e in &self.entries {
            if bound(&e.dests, to) && allowed(&e.slots, &Slot::Login) && e.var == var {
                return Some(&e.key);
            }
        }
        None
    }

    /// The stand-ins a signer may be asked to sign for at `to`. A signed request does not carry
    /// its secret, so the signer has to try each one. No key is in the result.
    pub fn stand_ins<'a>(&'a self, to: &'a Dest) -> impl Iterator<Item = &'a [u8]> {
        self.entries
            .iter()
            .filter(|e| bound(&e.dests, to) && allowed(&e.slots, &Slot::Login))
            .map(|e| e.stand_in.as_slice())
    }

    /// The scrubber for replies on their way to the agent. It knows every key
    /// of the session, not only those bound to the replying host.
    pub fn scrubber(&self) -> super::scrub::Patterns {
        super::scrub::Patterns::new(self.entries.iter().map(|e| e.key.as_slice()))
    }
}

fn bound(dests: &[Dest], to: &Dest) -> bool {
    let mut i = 0;
    while i < dests.len() {
        if dests[i].covers(to) {
            return true;
        }
        i += 1;
    }
    false
}

fn allowed(slots: &[Slot], slot: &Slot) -> bool {
    let mut i = 0;
    while i < slots.len() {
        if slots[i] == *slot {
            return true;
        }
        i += 1;
    }
    false
}

/// `hay` with every non-overlapping occurrence of `needle`, left to right,
/// replaced by `with`.
fn replace(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < hay.len() {
        if !needle.is_empty() && matches_at(hay, i, needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

fn matches_at(hay: &[u8], at: usize, needle: &[u8]) -> bool {
    if hay.len() - at < needle.len() {
        return false;
    }
    let mut j = 0;
    while j < needle.len() {
        if hay[at + j] != needle[j] {
            return false;
        }
        j += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn https(host: &str) -> Dest {
        Dest {
            scheme: Scheme::Https,
            host: host.into(),
            port: 443,
        }
    }

    fn ring() -> Keyring {
        let mut r = Keyring::new();
        r.add(
            "API",
            b"va-standin-1".to_vec(),
            b"REALKEY".to_vec(),
            vec![https("api.example.com"), https("*.corp.example")],
            vec![Slot::Header("authorization".into())],
        );
        r.add(
            "DB",
            b"va-standin-2".to_vec(),
            b"dbpass".to_vec(),
            vec![Dest {
                scheme: Scheme::Postgres,
                host: "db".into(),
                port: 5432,
            }],
            vec![Slot::Login],
        );
        r
    }

    #[test]
    fn a_stand_in_becomes_the_key_only_at_its_own_service_and_slot() {
        let r = ring();
        let auth = Slot::Header("authorization".into());
        let v = b"Bearer va-standin-1";
        assert_eq!(
            r.fill(&https("api.example.com"), &auth, v),
            b"Bearer REALKEY"
        );
        assert_eq!(
            r.fill(&https("a.corp.example"), &auth, v),
            b"Bearer REALKEY"
        );
        for host in [
            "evil.example",
            "corp.example",
            ".corp.example",
            "xcorp.example",
            "api.example.com.evil.example",
        ] {
            assert_eq!(r.fill(&https(host), &auth, v), v, "{host}");
        }
        assert_eq!(
            r.fill(&https("api.example.com"), &Slot::Header("x-note".into()), v),
            v
        );
        let mut other_port = https("api.example.com");
        other_port.port = 8443;
        assert_eq!(r.fill(&other_port, &auth, v), v);
    }

    #[test]
    fn unlock_needs_the_exact_stand_in_and_service() {
        let r = ring();
        let db = Dest {
            scheme: Scheme::Postgres,
            host: "db".into(),
            port: 5432,
        };
        assert_eq!(r.unlock(&db, b"va-standin-2"), Some(&b"dbpass"[..]));
        assert_eq!(r.unlock(&db, b"va-standin-1"), None);
        assert_eq!(r.unlock(&db, b"va-standin-"), None);
        assert_eq!(r.unlock(&https("api.example.com"), b"va-standin-2"), None);
        assert_eq!(r.unlock_var(&db, "DB"), Some(&b"dbpass"[..]));
        assert_eq!(r.unlock_var(&db, "API"), None);
    }

    #[test]
    fn debug_shows_no_key() {
        assert_eq!(format!("{:?}", ring()), "Keyring(2 keys)");
    }
}
