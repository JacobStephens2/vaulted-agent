//! Logins to RDS and Aurora databases with an AWS key instead of a password.
//!
//! `bind = AWS_SECRET_ACCESS_KEY = postgres://USER@HOST:5432/DB?iam=REGION`
//!
//! What `aws rds generate-db-auth-token` prints is a database password that works
//! for 15 minutes. The agent must not have one, so the gate makes it, for each
//! login to the server the binding names.

use std::time::{SystemTime, UNIX_EPOCH};

use super::{env, v4, Headers};
use crate::gate::conf::Bind;
use crate::gate::core::{Dest, Scheme};
use crate::gate::Ctx;

/// Does this database take AWS logins?
pub fn is_for(b: &Bind) -> bool {
    b.dest.scheme == Scheme::Postgres && b.option("iam").is_some()
}

/// The variables with the ID and the token that go with the secret in `var`.
/// `None` if `var` does not hold a secret.
pub fn parts(var: &str) -> Option<[Vec<String>; 2]> {
    env::beside(var)
}

/// Refuse a binding that would send an AWS key itself to a database, and one
/// that asks for an AWS login without an AWS key.
pub fn check(var: &str, b: &Bind) -> Result<(), String> {
    let database = matches!(
        b.dest.scheme,
        Scheme::Postgres | Scheme::Mysql | Scheme::Redis
    );
    match b.option("iam") {
        _ if !database => Ok(()),
        Some(_) if b.dest.scheme != Scheme::Postgres => {
            Err(format!("{var}: iam= works for postgres:// only"))
        }
        Some(_) if !env::is_part(var, false) => Err(format!(
            "{var}: iam= is for an AWS secret, such as AWS_SECRET_ACCESS_KEY"
        )),
        Some(r) if r.is_empty() || !r.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') => {
            Err(format!("{var}: iam= expects a region, such as eu-west-1"))
        }
        None if env::is_part(var, true) => Err(format!(
            "{var}: an AWS key is not a database password. For a PostgreSQL user that logs in \
             with IAM, add ?iam=REGION to the URL"
        )),
        _ => Ok(()),
    }
}

/// The password for `role` at `to`, made from the AWS secret in `var`.
pub fn password(
    ctx: &Ctx,
    to: &Dest,
    var: &str,
    role: &str,
    region: &str,
    now: SystemTime,
) -> Result<String, String> {
    let find = |vars: &[String]| {
        let key = vars.iter().find_map(|v| ctx.ring.unlock_var(to, v))?;
        Some(String::from_utf8_lossy(key).into_owned())
    };
    let [ids, tokens] = parts(var).ok_or(format!("iam= is for an AWS secret, not for {var}"))?;
    let secret = ctx.ring.unlock_var(to, var);
    let (Some(secret), Some(id)) = (secret, find(&ids)) else {
        return Err(format!(
            "an AWS login needs {} from the vault next to {var}, and not under open =",
            ids.join(" or ")
        ));
    };
    let date = utc(now);
    let mut claim = v4::Claim {
        scope: format!("{}/{region}/rds-db/aws4_request", &date[..8]),
        id,
        date,
        signed: vec!["host".into()],
        signature: String::new(),
        presigned: true,
    };
    let text = |s: &str| v4::encode(s.as_bytes(), false);
    let mut target = format!(
        "/?Action=connect&DBUser={}&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}\
         &X-Amz-Date={}&X-Amz-Expires=900&X-Amz-SignedHeaders=host",
        text(role),
        text(&format!("{}/{}", claim.id, claim.scope)),
        claim.date
    );
    if let Some(token) = find(&tokens) {
        target += &format!("&X-Amz-Security-Token={}", text(&token));
    }
    let host = format!("{}:{}", to.host, to.port);
    let headers: Headers = vec![("host".into(), host.clone().into())];
    let empty = v4::sha256(b"");
    let how = v4::readings().next().ok_or("no way to sign")?;
    let hash = v4::canonical_hash(how, "GET", &target, &headers, &claim.signed, &empty)?;
    claim.signature = claim.signature(&claim.signing_key(secret), &hash);
    Ok(format!(
        "{host}{target}&X-Amz-Signature={}",
        claim.signature
    ))
}

/// `20260102T030405Z`
fn utc(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let (days, s) = (secs / 86400, secs % 86400);
    // Years that begin in March, so that a leap day is the last day of one.
    let z = days + 719_468;
    let (era, day) = (z / 146_097, z % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let m = (5 * day + 2) / 153;
    let (month, day) = (
        if m < 10 { m + 3 } else { m - 9 },
        day - (153 * m + 2) / 5 + 1,
    );
    let year = era * 400 + year + u64::from(month <= 2);
    let (h, min, s) = (s / 3600, s / 60 % 60, s % 60);
    format!("{year:04}{month:02}{day:02}T{h:02}{min:02}{s:02}Z")
}
