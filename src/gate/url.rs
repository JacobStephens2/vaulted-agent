//! Web addresses that carry secrets: a webhook, a Sentry DSN, a login or a
//! token in the query.
//!
//! The agent gets the same address with a stand-in in each secret place, and
//! the gate puts the secret back in that place, at that host, and nowhere else.
//! Which parts are secret is decided by what is certainly not: numbers, short
//! words and version names. Everything else counts as a secret.

use std::collections::HashSet;

use super::conf::{split_url, unpercent};
use super::core::{Dest, Scheme, Slot};
use super::known;

/// One secret found in an address.
pub struct Found {
    pub stand_in: String,
    pub key: String,
    pub dests: Vec<Dest>,
    pub slots: Vec<Slot>,
}

/// An address made safe for the agent.
pub struct Safe {
    pub text: String,
    /// Empty if nothing in it looked like a secret.
    pub found: Vec<Found>,
    /// What was left in beside it: short words and numbers, which could be
    /// weak secrets. Without those that are usual in such an address.
    pub left: Vec<String>,
}

impl Safe {
    /// Where the secrets in it belong, as `gate.conf` writes it.
    pub fn host(&self) -> Option<String> {
        let d = self.found.first()?.dests.first()?;
        Some(super::http::authority(d))
    }
}

/// Take the secrets out of `value`. `None` if it is not an address this can
/// take apart; then all of it has to count as the secret. `new` makes a
/// stand-in for the key it is given. `marked` are places that hold a secret
/// whatever it looks like.
pub fn hide(value: &str, marked: &[Slot], new: &mut dyn FnMut(&str) -> String) -> Option<Safe> {
    let (scheme, rest) = value.split_once("://")?;
    let https = scheme.eq_ignore_ascii_case("https");
    if !https && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    // A fragment is never sent, and `\` counts as `/` in some programs.
    if !rest.bytes().all(|b| b.is_ascii_graphic()) || rest.contains(['#', '\\', '"', '*']) {
        return None;
    }
    let (rest, query) = match rest.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (rest, None),
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };
    let (login, host) = match authority.rsplit_once('@') {
        Some((l, h)) => (Some(l), h),
        None => (None, authority),
    };
    // `u:12/w@host`: a password with a slash in it, or a port and an odd path.
    if login.is_none() && host.contains(':') && path.is_some_and(|p| p.contains('@')) {
        return None;
    }
    let to = split_url(&format!("https://{host}")).ok()?.0.dest;
    let mut safe = Safe {
        text: format!("{scheme}://"),
        found: Vec::new(),
        left: Vec::new(),
    };
    let mut usual = USUAL_AT
        .iter()
        .any(|h| to.host == *h || h.starts_with('.') && to.host.ends_with(h));
    let segments: Vec<&str> = path.unwrap_or_default().split('/').collect();

    if let Some(login) = login {
        let (user, password) = match login.split_once(':') {
            Some((u, p)) => (u, Some(p)),
            None => (login, None),
        };
        let mut slots = known::default_slots();
        // A Sentry DSN ends in the number of a project, and the programs send
        // its "user" in these places.
        if segments.last().is_some_and(|s| is_number(s)) {
            usual = true;
            slots.push(Slot::Header("x-sentry-auth".into()));
            slots.push(Slot::Query("sentry_key".into()));
        }
        let mut part = |raw: &str, secret: bool| -> Option<String> {
            let key = unpercent(raw).ok()?;
            if !secret || key.is_empty() {
                return Some(raw.to_string());
            }
            let stand_in = new(&key);
            safe.found.push(Found {
                stand_in: stand_in.clone(),
                key,
                dests: vec![to.clone()],
                slots: slots.clone(),
            });
            Some(stand_in)
        };
        let user = part(user, !is_plain(&unpercent(user).ok()?))?;
        safe.text += &user;
        if let Some(p) = password {
            let p = part(p, true)?;
            safe.text += &format!(":{p}");
        }
        safe.text += "@";
    }
    safe.text += host;

    if path.is_some() {
        safe.text += "/";
        let secret = |i: &usize| {
            let s = segments[*i];
            let before = format!("/{}", segments[..*i].join("/"));
            let is_here = |m: &Slot| matches!(m, Slot::Path(p) if p.trim_end_matches('/') == before.trim_end_matches('/'));
            if !s.is_empty() && marked.iter().any(is_here) {
                return true;
            }
            let named = *i > 0 && is_secret_name(segments[*i - 1]) && s.len() >= 4;
            named || !unpercent(s).is_ok_and(|s| is_plain(&s))
        };
        let all: Vec<usize> = (0..segments.len()).filter(secret).collect();
        let odd = |i: &usize| !all.contains(i) && !is_usual(segments[*i]);
        let odd = (0..segments.len()).filter(odd);
        safe.left.extend(odd.map(|i| segments[i].to_string()));
        if let (Some(&first), Some(&last)) = (all.first(), all.last()) {
            // The parts before it are the workspace and the app; programs that
            // read the address want to see them.
            let first = if to.host == "hooks.slack.com" {
                last
            } else {
                first
            };
            let before: String = segments[..first].iter().map(|s| format!("{s}/")).collect();
            let after: String = segments[last + 1..]
                .iter()
                .map(|s| format!("/{s}"))
                .collect();
            let key = segments[first..=last].join("/");
            let stand_in = new(&key);
            safe.text += &format!("{before}{stand_in}{after}");
            let (dests, places) = discord(&to, &before)
                .unwrap_or_else(|| (vec![to.clone()], vec![format!("/{before}")]));
            // The service may repeat it decoded, and then it has to be known
            // to the scrubber in that form. Nothing can ever ask for this one.
            if let Some(decoded) = unpercent(&key).ok().filter(|d| *d != key) {
                safe.found.push(Found {
                    stand_in: new(&decoded),
                    key: decoded,
                    dests: dests.clone(),
                    slots: Vec::new(),
                });
            }
            safe.found.push(Found {
                stand_in,
                key,
                dests,
                slots: places.into_iter().map(Slot::Path).collect(),
            });
        } else {
            safe.text += path.unwrap_or_default();
        }
    }

    if let Some(query) = query {
        let mut parts = Vec::new();
        for kv in query.split('&') {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let name = unpercent(k).ok()?;
            let key = unpercent(&v.replace('+', "%20")).ok()?;
            if v.is_empty() && is_plain(&name) {
                parts.push(kv.to_string());
                continue;
            }
            // `?TOKEN`, a value without a name.
            if v.is_empty() {
                return None;
            }
            let named = is_secret_name(&name) && key.len() >= 4
                || marked.contains(&Slot::Query(name.clone()));
            if !named && key.split('/').all(is_plain) {
                parts.push(kv.to_string());
                if !name.contains("version") {
                    safe.left.push(kv.to_string());
                }
                continue;
            }
            let stand_in = new(&key);
            parts.push(format!("{k}={stand_in}"));
            safe.found.push(Found {
                stand_in,
                key,
                dests: vec![to.clone()],
                slots: vec![Slot::Query(name)],
            });
        }
        safe.text += &format!("?{}", parts.join("&"));
    }
    debug_assert!(to.scheme == Scheme::Https);
    if !https && !safe.found.is_empty() {
        return None; // No secret goes out unencrypted.
    }
    if usual || safe.found.is_empty() {
        safe.left.clear();
    }
    Some(safe)
}

/// Services whose addresses are known: what is left in them is no secret.
const USUAL_AT: &[&str] = &[
    "hooks.slack.com",
    "discord.com",
    "discordapp.com",
    ".discord.com",
    ".webhook.office.com",
    ".logic.azure.com",
    "maker.ifttt.com",
];

/// Is this what paths are made of everywhere?
fn is_usual(s: &str) -> bool {
    let words = [
        "", "api", "rest", "services", "in", "hook", "hooks", "webhook", "webhooks",
    ];
    words.contains(&s) || s.strip_prefix('v').is_some_and(is_number)
}

/// Discord's libraries read the ID and the token out of the address, and put
/// them into one of their own, with the version of the interface in it.
fn discord(to: &Dest, before: &str) -> Option<(Vec<Dest>, Vec<String>)> {
    let ours = |h: &str| h == "discord.com" || h == "discordapp.com" || h.ends_with(".discord.com");
    let id = before
        .strip_suffix('/')?
        .rsplit_once("webhooks/")
        .filter(|(_, id)| ours(&to.host) && is_number(id))?
        .1;
    let mut dests = vec![to.clone()];
    if to.host != "discord.com" {
        dests.push(Dest {
            host: "discord.com".into(),
            ..to.clone()
        });
    }
    let mut places: HashSet<String> = (6..=12)
        .map(|v| format!("/api/v{v}/webhooks/{id}/"))
        .collect();
    places.insert(format!("/api/webhooks/{id}/"));
    places.insert(format!("/{before}"));
    let mut places: Vec<String> = places.into_iter().collect();
    places.sort();
    Some((dests, places))
}

fn is_number(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Does the name of a parameter say that its value is secret?
fn is_secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let anywhere = ["token", "secret", "password", "signature", "credential"];
    let at_the_end = ["key", "sig", "pwd", "pass", "auth", "code", "hash", "pin"];
    anywhere.iter().any(|w| name.contains(w)) || at_the_end.iter().any(|w| name.ends_with(w))
}

/// Certainly not a secret: words, numbers and versions, not too long together.
fn is_plain(s: &str) -> bool {
    let word = |w: &str| {
        let digits = w.len() - w.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let letters = &w[..w.len() - digits];
        // v1, v2beta1, oauth2
        let version = letters
            .strip_prefix('v')
            .map(|r| r.trim_start_matches(|c: char| c.is_ascii_digit()))
            .is_some_and(|r| ["alpha", "beta", "rc"].contains(&r) && digits <= 3);
        letters.is_empty() && digits <= 20
            || letters.len() <= 15
                && letters.bytes().all(|b| b.is_ascii_alphabetic())
                && digits <= 3
            || version
    };
    let long = s.len() >= 24;
    !long
        && s.split(['-', '_', '.', ':', '@', ',', ' ', '+', '~'])
            .all(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(url: &str) -> Option<Safe> {
        let mut n = 0;
        hide(url, &[], &mut |_| {
            n += 1;
            format!("STANDIN{n}")
        })
    }

    #[track_caller]
    fn check(url: &str, text: &str, keys: &[&str]) {
        let s = run(url).unwrap_or_else(|| panic!("{url}"));
        assert_eq!(s.text, text);
        let got: Vec<&str> = s.found.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(got, keys, "{url}");
    }

    #[test]
    fn the_secret_parts_of_an_address_become_stand_ins() {
        check(
            concat!(
                // In two parts, or GitHub takes it for a real one.
                "https://hooks.slack",
                ".com/services/T0AB12CD3/B0AB12CD4/xYz123xYz123xYz123xYz123"
            ),
            "https://hooks.slack.com/services/T0AB12CD3/B0AB12CD4/STANDIN1",
            &["xYz123xYz123xYz123xYz123"],
        );
        check(
            "https://discord.com/api/webhooks/123456789012345678/aB3_d-F5gh/slack?wait=true",
            "https://discord.com/api/webhooks/123456789012345678/STANDIN1/slack?wait=true",
            &["aB3_d-F5gh"],
        );
        check(
            "https://corp.webhook.office.com/webhookb2/1a2b-3c4d@5e6f-7a8b/IncomingWebhook/9c0d1e/2f3a4b",
            "https://corp.webhook.office.com/webhookb2/STANDIN1",
            &["1a2b-3c4d@5e6f-7a8b/IncomingWebhook/9c0d1e/2f3a4b"],
        );
        check(
            "https://prod-1.westeurope.logic.azure.com:443/workflows/0a1b2c3d4e/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=aB%2Bc%3D",
            "https://prod-1.westeurope.logic.azure.com:443/workflows/STANDIN1/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=STANDIN2",
            &["0a1b2c3d4e", "aB+c="],
        );
        check(
            "https://0123456789abcdef0123456789abcdef@o123.ingest.sentry.io/456",
            "https://STANDIN1@o123.ingest.sentry.io/456",
            &["0123456789abcdef0123456789abcdef"],
        );
        check(
            "https://app:p%40ss@api.example.com:8443/v1/feed?token=abcd&page=2",
            "https://app:STANDIN1@api.example.com:8443/v1/feed?token=STANDIN2&page=2",
            &["p@ss", "abcd"],
        );
        check(
            "https://maker.ifttt.com/trigger/ev/with/key/letmein",
            "https://maker.ifttt.com/trigger/ev/with/key/STANDIN1",
            &["letmein"],
        );
        // Also masked as the service may show it.
        check(
            "https://h.example.com/in/a1%2Fb2c3",
            "https://h.example.com/in/STANDIN1",
            &["a1/b2c3", "a1%2Fb2c3"],
        );
    }

    #[test]
    fn an_address_without_a_secret_stays_as_it_is() {
        for url in [
            "https://api.example.com",
            "https://api.example.com/v1beta1/",
            "http://localhost:3000/app",
            "https://git@github.com/some-org/some-repo.git",
            "https://api.example.com/oauth2/v2.1?version=2024-01-31&lang=en",
        ] {
            check(url, url, &[]);
        }
    }

    #[test]
    fn what_cannot_be_taken_apart_is_a_secret_as_a_whole() {
        for url in [
            "http://hooks.example.com/x7Gk2pQ9",
            "https://hooks.example.com/a#x7Gk2pQ9",
            "https://hooks.example.com/a?x7Gk2pQ9",
            "https://hooks.example.com/a b",
            "https://u:12/w@example.com/",
            "https://*.example.com/x7Gk2pQ9",
            "ftp://example.com/x",
            "https://hooks.example.com/a?token=%zz",
        ] {
            assert!(run(url).is_none(), "{url}");
        }
    }

    #[test]
    fn it_says_which_words_stayed_and_hides_those_that_are_marked() {
        let url = "https://app:x7Gk2pQ9@h.example.com/api/v2/hook/letmein?room=7&api-version=3";
        assert_eq!(run(url).unwrap().left, ["letmein", "room=7"]);
        let plain = run("https://h.example.com/hook/letmein").unwrap();
        assert!(plain.left.is_empty());
        let slack = concat!("https://hooks.slack", ".com/services/T0/B0/x7Gk2pQ9");
        assert!(run(slack).unwrap().left.is_empty());
        for mark in ["/api/v2/hook", "/api/v2/hook/"] {
            let marks = [Slot::Path(mark.into()), Slot::Query("room".into())];
            let s = hide(url, &marks, &mut |_| "S".into()).unwrap();
            let want = "https://app:S@h.example.com/api/v2/hook/S?room=S&api-version=3";
            assert_eq!(s.text, want);
            assert!(s.left.is_empty());
        }
    }

    #[test]
    fn a_secret_goes_back_to_its_own_place() {
        let s = run("https://ptb.discord.com/api/webhooks/42/aB3_d-F5gh").unwrap();
        let f = &s.found[0];
        assert!(f.slots.contains(&Slot::Path("/api/webhooks/42/".into())));
        assert!(f
            .slots
            .contains(&Slot::Path("/api/v10/webhooks/42/".into())));
        assert_eq!(f.dests.len(), 2);
        let s = run("https://hooks.example.com/in/x7Gk2pQ9/now").unwrap();
        assert_eq!(s.found[0].slots, [Slot::Path("/in/".into())]);
    }
}
