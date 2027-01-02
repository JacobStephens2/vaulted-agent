//! The AWS variables in a Manifest: which belong together, where they go, and
//! what the agent sees instead.
//!
//! The access key ID gets a stand-in too. AWS does not call it a secret, but it
//! names the account, and nothing the agent does needs the real one: tools
//! print it (`aws configure list`) and put it in signatures, where the gate
//! puts the real one back. An operator who wants it shown can say
//! `open = AWS_ACCESS_KEY_ID`.

use std::collections::BTreeMap;

use super::rds;
use crate::gate::conf::{split_url, Bind, GateConf};
use crate::gate::core::{Scheme, Slot};

/// AWS itself, in every partition with public endpoints.
pub const HOSTS: &[&str] = &[
    "aws://*.amazonaws.com",
    "aws://*.amazonaws.com.cn",
    "aws://*.amazonaws.eu",
    "aws://*.api.aws",
];

#[derive(Clone, Copy, PartialEq)]
enum Part {
    Id,
    Secret,
    Token,
}

/// Longest first: `SECRET_ACCESS_KEY` ends in `ACCESS_KEY`.
const ENDINGS: &[(&str, Part)] = &[
    ("SECRET_ACCESS_KEY", Part::Secret),
    ("ACCESS_KEY_SECRET", Part::Secret),
    ("SECRET_KEY", Part::Secret),
    ("ACCESS_KEY_ID", Part::Id),
    ("ACCESS_KEY", Part::Id),
    ("SESSION_TOKEN", Part::Token),
    ("SECURITY_TOKEN", Part::Token),
];

/// `PROD_AWS_SECRET_ACCESS_KEY` is the secret of `PROD_AWS_`.
fn split(var: &str) -> Option<(&str, Part)> {
    ENDINGS
        .iter()
        .find_map(|(end, part)| var.strip_suffix(end).map(|stem| (stem, *part)))
}

/// Every place the key of `var` may go. The parts of an AWS login go where its
/// secret goes, so one `bind =` line for the secret is enough for all three.
///
/// As everywhere, lines in `gate.conf` take the place of the built-in hosts. The
/// exceptions are lines for a Kubernetes cluster (`aws://HOST/NAME`) and for a
/// database that takes AWS logins (`rds`): each is one more place, and who adds
/// one does not mean to give up AWS.
pub fn binds(var: &str, conf: &GateConf) -> Vec<Bind> {
    let part = split(var);
    let secrets = ENDINGS.iter().filter(|(_, p)| *p == Part::Secret);
    let mut binds = match part {
        Some((stem, _)) => {
            let set = conf.binds.get(var).or_else(|| {
                let mut lines = secrets.map(|(end, _)| conf.binds.get(&format!("{stem}{end}")));
                lines.find_map(|b| b)
            });
            let mut binds = match set {
                // Another line for the secret is not about its ID.
                Some(b) if !conf.binds.contains_key(var) => b
                    .iter()
                    .filter(|b| b.dest.scheme == Scheme::Aws || rds::is_for(b))
                    .cloned()
                    .collect(),
                Some(b) => b.clone(),
                None => Vec::new(),
            };
            let only_extras = binds
                .iter()
                .all(|b| b.dest.scheme == Scheme::Aws && !b.path.is_empty() || rds::is_for(b));
            if stem.ends_with("AWS_") && only_extras && (set.is_none() || !binds.is_empty()) {
                let hosts = HOSTS.iter().filter_map(|u| split_url(u).ok());
                binds.extend(hosts.map(|(b, _)| b));
            } else if set.is_none() {
                binds = conf.binds_for(var);
            }
            binds
        }
        None => conf.binds_for(var),
    };
    // Only a secret may be used to sign, and only an ID or a token may be put
    // into a request. Mixed up, the secret itself could be sent.
    for b in binds.iter_mut().filter(|b| b.dest.scheme == Scheme::Aws) {
        b.slots = vec![match part {
            Some((_, Part::Id)) => id_slot(),
            Some((_, Part::Token)) => token_slot(),
            _ => Slot::Login,
        }];
    }
    binds
}

/// Is `var` named like a part of an AWS login? With `strictly`, names such as
/// `REDIS_ACCESS_KEY`, which other services use too, do not count.
pub fn is_part(var: &str, strictly: bool) -> bool {
    split(var).is_some_and(|(stem, _)| !strictly || stem.ends_with("AWS_"))
}

/// The variables that may hold the ID, and those for the token, of the login
/// whose secret is in `secret`.
pub fn beside(secret: &str) -> Option<[Vec<String>; 2]> {
    let (stem, Part::Secret) = split(secret)? else {
        return None;
    };
    Some([Part::Id, Part::Token].map(|want| {
        let ends = ENDINGS.iter().filter(|(_, p)| *p == want);
        ends.map(|(end, _)| format!("{stem}{end}")).collect()
    }))
}

/// Where a key ID goes, in the header and in a presigned URL alike.
pub fn id_slot() -> Slot {
    Slot::Query("X-Amz-Credential".into())
}

pub fn token_slot() -> Slot {
    Slot::Header("x-amz-security-token".into())
}

/// A stand-in of the shape AWS tools expect: 20 capitals and digits for an ID,
/// 40 characters for a secret. The ID only has to be unique.
pub fn stand_in(
    var: &str,
    value: &str,
    binds: &[Bind],
    random: &mut dyn FnMut(usize) -> String,
) -> Option<String> {
    if !binds.iter().any(|b| b.dest.scheme == Scheme::Aws) {
        return None;
    }
    match split(var)?.1 {
        Part::Id => {
            // Temporary logins start with ASIA, and some tools look.
            let kind = match value.starts_with("ASIA") {
                true => "ASIA",
                false => "AKIA",
            };
            Some(format!("{kind}{}", random(16).to_ascii_uppercase()))
        }
        Part::Secret => Some(random(40)),
        Part::Token => None,
    }
}

/// A region is not a secret, and with a stand-in for one no address is right.
pub fn is_plain(var: &str, value: &str) -> bool {
    let mut parts = value.split('-');
    let word = |p: Option<&str>| {
        p.is_some_and(|p| (2..=9).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_lowercase()))
    };
    matches!(var, "AWS_REGION" | "AWS_DEFAULT_REGION")
        && value.len() <= 20
        && word(parts.next())
        && word(parts.next())
        && value
            .rsplit('-')
            .next()
            .is_some_and(|n| n.len() == 1 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// S3 directory buckets have clients fetch a session key first, which the gate
/// refuses. Clients can sign with the ordinary key instead when asked.
pub fn no_express_sessions(env: &mut BTreeMap<String, String>) {
    env.entry("AWS_S3_DISABLE_EXPRESS_SESSION_AUTH".into())
        .or_insert_with(|| "true".into());
}
