//! The keyring: which key may go where.
//!
//! Every real key the gate holds lives in a [`Keyring`], and the only ways to
//! get bytes derived from one are:
//!
//! - [`Keyring::fill`], which swaps stand-ins for keys inside one auth slot, and
//! - [`Keyring::unlock`] and [`Keyring::unlock_var`], which lend a key to a
//!   protocol signer,
//!
//! and all take the destination the caller has already verified. If the key is
//! not bound to that destination, the result does not depend on the key.
//!
//! The deciding is done in [`proved`](super::proved), which is proved to do
//! exactly this for every input (proof/README.md). This file only owns the data
//! and passes pointers to it, and is trusted: keep it short enough to check by
//! reading.

use super::proved;
use super::scrub::{self, secret_part, Patterns};

/// The protocol a destination speaks. Part of its identity: a key bound to
/// `https://db.example.com` is not usable for Postgres on the same host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    Https,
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
        // SAFETY: both places point into `self` and `to`, borrowed for the call.
        unsafe { proved::covers(&place(self), &place(to)) }
    }
}

/// Where in a request a stand-in may become a key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Slot {
    /// A request header, lower case.
    Header(String),
    /// A query parameter, exact case.
    Query(String),
    /// The path of a request, right after exactly this text.
    Path(String),
    /// The login step of a protocol that is not HTTP, or a request signer.
    Login,
}

/// One key, its stand-in and where it may go.
#[derive(Clone)]
struct Entry {
    var: String,
    stand_in: Vec<u8>,
    key: Vec<u8>,
    dests: Vec<Dest>,
    slots: Vec<Slot>,
}

/// Every key one gate session holds.
#[derive(Clone, Default)]
pub struct Keyring {
    entries: Vec<Entry>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Keyring({} keys)", self.entries.len())
    }
}

impl Keyring {
    #[cfg(test)]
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
        // SAFETY: see `rows`.
        self.rows(|es| unsafe { proved::guards(es.as_ptr(), es.len(), &place(to)) })
    }

    /// Swap each stand-in inside `value` for its key, for the keys bound to
    /// `to` that may sit in `slot`. Any other stand-in stays as it is.
    pub fn fill(&self, to: &Dest, slot: &Slot, value: &[u8]) -> Vec<u8> {
        let mut out = value.to_vec();
        // SAFETY: see `rows`.
        let start = self.rows(|es| unsafe {
            proved::fill(es.as_ptr(), es.len(), &place(to), &field(slot), &mut out)
        });
        out.drain(..start);
        out
    }

    /// Lend the key behind exactly this stand-in to a signer for `to`.
    pub fn unlock(&self, to: &Dest, stand_in: &[u8]) -> Option<&[u8]> {
        self.lend(to, false, stand_in)
    }

    /// Lend the key of variable `var` to a signer for `to`. For listeners that
    /// serve one binding, such as the ssh agent.
    pub fn unlock_var(&self, to: &Dest, var: &str) -> Option<&[u8]> {
        self.lend(to, true, var.as_bytes())
    }

    /// The stand-ins a signer may be asked to sign for at `to`. A signed request does not carry
    /// its secret, so the signer has to try each one. No key is in the result.
    pub fn stand_ins<'a>(&'a self, to: &'a Dest) -> impl Iterator<Item = &'a [u8]> {
        self.entries
            .iter()
            .filter(|e| e.dests.iter().any(|d| d.covers(to)) && e.slots.contains(&Slot::Login))
            .map(|e| e.stand_in.as_slice())
    }

    /// The names of the [`Slot::Path`]s of the keys bound to `to`: where in a
    /// path `fill` may have something to do. No key is in the result.
    pub fn path_places<'a>(&'a self, to: &'a Dest) -> impl Iterator<Item = &'a str> {
        let bound = |e: &&Entry| e.dests.iter().any(|d| d.covers(to));
        let slots = self.entries.iter().filter(bound).flat_map(|e| &e.slots);
        slots.filter_map(|s| match s {
            Slot::Path(before) => Some(before.as_str()),
            _ => None,
        })
    }

    fn lend(&self, to: &Dest, by_var: bool, want: &[u8]) -> Option<&[u8]> {
        // SAFETY: see `rows`.
        let i = self.rows(|es| unsafe {
            let (p, n) = (want.as_ptr(), want.len());
            proved::unlock(es.as_ptr(), es.len(), &place(to), by_var, p, n)
        });
        Some(&self.entries.get(i)?.key)
    }

    /// Show the entries, in order, to a function of `proved`, which reads them
    /// through pointers. Every pointer and length comes from a live slice that
    /// outlives the call to `f` and does not change during it.
    fn rows<R>(&self, f: impl FnOnce(&[proved::Entry]) -> R) -> R {
        let parts: Vec<(Vec<_>, Vec<_>)> = self
            .entries
            .iter()
            .map(|e| {
                (
                    e.dests.iter().map(place).collect(),
                    e.slots.iter().map(field).collect(),
                )
            })
            .collect();
        let rows: Vec<_> = self
            .entries
            .iter()
            .zip(&parts)
            .map(|(e, (places, fields))| proved::Entry {
                var: e.var.as_ptr(),
                var_len: e.var.len(),
                stand_in: e.stand_in.as_ptr(),
                stand_in_len: e.stand_in.len(),
                key: e.key.as_ptr(),
                key_len: e.key.len(),
                places: places.as_ptr(),
                places_len: places.len(),
                fields: fields.as_ptr(),
                fields_len: fields.len(),
            })
            .collect();
        f(&rows)
    }

    /// The scrubber for anything that goes to the agent: every key that is ever
    /// sent anywhere. An ssh key only signs, and a key without a place stays here.
    pub fn scrubber(&self) -> Patterns {
        self.patterns(|e| e.dests.iter().any(|d| d.scheme != Scheme::Ssh))
    }

    /// The scrubber for replies of web services: every key that one may be sent.
    pub fn web_scrubber(&self) -> Patterns {
        self.patterns(|e| {
            let web = |d: &Dest| matches!(d.scheme, Scheme::Https | Scheme::Aws);
            e.dests.iter().any(web)
        })
    }

    /// The scrubber for replies of the database at `to`. It leaves passwords of
    /// fewer than 16 characters alone. Someone who can query a database can have
    /// it repeat a whole list of guesses, and a mask would point out the right
    /// one; and a database does not repeat the password it was given.
    pub fn scrubber_for(&self, to: &Dest) -> Patterns {
        self.patterns(|e| {
            e.dests.iter().any(|d| d.covers(to)) && secret_part(&e.key).len() >= scrub::BYTES
        })
    }

    fn patterns(&self, wanted: impl Fn(&Entry) -> bool) -> Patterns {
        let keys = self.entries.iter().filter(|e| wanted(e));
        Patterns::new(keys.map(|e| e.key.as_slice()))
    }
}

/// `d` as `proved` sees it. Valid while `d` is borrowed.
fn place(d: &Dest) -> proved::Place {
    proved::Place {
        scheme: d.scheme as u8,
        port: d.port,
        host: d.host.as_ptr(),
        host_len: d.host.len(),
    }
}

/// `s` as `proved` sees it. Valid while `s` is borrowed.
fn field(s: &Slot) -> proved::Field {
    let (kind, name) = match s {
        Slot::Header(n) => (0, n.as_str()),
        Slot::Query(n) => (1, n.as_str()),
        Slot::Login => (proved::LOGIN, ""),
        Slot::Path(n) => (3, n.as_str()),
    };
    proved::Field {
        kind,
        name: name.as_ptr(),
        name_len: name.len(),
    }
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
    fn each_scrubber_knows_the_keys_that_matter_there() {
        let at = |scheme, host: &str| Dest {
            scheme,
            host: host.into(),
            port: 1,
        };
        let mut r = Keyring::new();
        let web = at(Scheme::Https, "web");
        let db = at(Scheme::Postgres, "db");
        for (key, dests) in [
            ("web-key-0123456789", vec![web]),
            ("db-long-0123456789", vec![db.clone()]),
            ("db-weak", vec![db.clone()]),
            ("ssh-key-0123456789", vec![at(Scheme::Ssh, "ssh")]),
            ("no-place-0123456789", vec![]),
        ] {
            r.add("V", vec![], key.into(), dests, vec![]);
        }
        let masked = |p: Patterns| -> Vec<bool> {
            let hidden = |e: &Entry| {
                let mut b = e.key.clone();
                p.mask_all(&mut b);
                b != e.key
            };
            r.entries.iter().map(hidden).collect()
        };
        assert_eq!(masked(r.scrubber()), [true, true, true, false, false]);
        assert_eq!(masked(r.web_scrubber()), [true, false, false, false, false]);
        assert_eq!(
            masked(r.scrubber_for(&db)),
            [false, true, false, false, false]
        );
    }

    #[test]
    fn debug_shows_no_key() {
        assert_eq!(format!("{:?}", ring()), "Keyring(2 keys)");
    }

    /// The rules as first written, in ordinary Rust, to compare with `proved`.
    mod before {
        use super::*;

        pub fn covers(b: &Dest, to: &Dest) -> bool {
            let host = match b.host.strip_prefix("*.") {
                Some(s) if !s.is_empty() => {
                    let left = to.host.strip_suffix(s).and_then(|x| x.strip_suffix('.'));
                    left.is_some_and(|x| !x.is_empty() && !x.starts_with('.'))
                }
                _ => b.host == to.host,
            };
            b.scheme == to.scheme && b.port == to.port && host
        }

        fn bound(e: &Entry, to: &Dest) -> bool {
            e.dests.iter().any(|d| covers(d, to))
        }

        pub fn guards(r: &Keyring, to: &Dest) -> bool {
            r.entries.iter().any(|e| bound(e, to))
        }

        pub fn fill(r: &Keyring, to: &Dest, slot: &Slot, value: &str) -> String {
            let mut out = value.to_string();
            for e in &r.entries {
                if bound(e, to) && e.slots.contains(slot) && !e.stand_in.is_empty() {
                    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
                    out = out.replace(&text(&e.stand_in), &text(&e.key));
                }
            }
            out
        }

        pub fn lend<'r>(
            r: &'r Keyring,
            to: &Dest,
            is: impl Fn(&Entry) -> bool,
        ) -> Option<&'r [u8]> {
            let ok = |e: &&Entry| bound(e, to) && e.slots.contains(&Slot::Login) && is(e);
            r.entries.iter().find(ok).map(|e| e.key.as_slice())
        }
    }

    #[test]
    fn proved_and_ordinary_code_agree() {
        // A small repeatable random source; tiny alphabets make matches common.
        let mut seed = 7u64;
        let mut below = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        const HOSTS: [&str; 12] = [
            "a.b", "x.a.b", "xa.b", ".a.b", "y.x.a.b", "b", "", "*.", "*.a.b", "*.b", "*", "*x.a.b",
        ];
        let (mut filled, mut lent) = (0, 0);
        for _ in 0..20_000 {
            let mut text = |max: usize| -> String {
                (0..below(max + 1)).map(|_| ['a', 'b'][below(2)]).collect()
            };
            let words: Vec<String> = (0..12).map(|_| text(3)).collect();
            let value = text(12);
            let mut dest = || Dest {
                scheme: [Scheme::Https, Scheme::Ssh][below(8) / 7],
                host: HOSTS[below(HOSTS.len())].into(),
                port: [443, 22][below(8) / 7],
            };
            let dests: Vec<Dest> = (0..8).map(|_| dest()).collect();
            let to = dest();
            let slots = [
                Slot::Header("a".into()),
                Slot::Header("b".into()),
                Slot::Query("a".into()),
                Slot::Path("a".into()),
                Slot::Login,
            ];
            let mut r = Keyring::new();
            for k in 0..below(5) {
                r.add(
                    &words[k],
                    words[4 + k].clone().into_bytes(),
                    words[8 + k].clone().into_bytes(),
                    dests[k..k + below(4)].to_vec(),
                    slots[below(4)..].to_vec(),
                );
            }
            for d in &dests {
                assert_eq!(d.covers(&to), before::covers(d, &to), "{d:?} {to:?}");
            }
            assert_eq!(r.guards(&to), before::guards(&r, &to));
            for slot in &slots {
                let want = before::fill(&r, &to, slot, &value);
                filled += usize::from(want != value);
                assert_eq!(r.fill(&to, slot, value.as_bytes()), want.as_bytes());
            }
            let w = &words[below(8)];
            let want = before::lend(&r, &to, |e| e.stand_in == w.as_bytes());
            assert_eq!(r.unlock(&to, w.as_bytes()), want);
            let want = before::lend(&r, &to, |e| e.var == *w);
            assert_eq!(r.unlock_var(&to, w), want);
            lent += usize::from(want.is_some());
        }
        assert!(filled > 1000 && lent > 1000, "{filled} {lent}");
    }
}
