//! Logins that AWS tools sign on the spot, without a call the gate could see,
//! and then send as an ordinary token or password.
//!
//! - EKS: `aws eks get-token` presigns `sts GetCallerIdentity` for one cluster,
//!   by name, and kubectl sends the address as a bearer token.
//! - CodeCommit: `aws codecommit credential-helper` signs the path of the
//!   repository, and git sends key ID and signature as user and password.
//!
//! Both say nothing but "I am this account, to this service", so the gate may
//! make them anew: at the service they are for, and in this exact form only.

use super::{
    aws, env, header, making, not_ours, put_token, real_id, set_header, sign_v4, signer_of, v4,
    Headers,
};
use crate::gate::core::Dest;
use crate::gate::scrub::{b64, unb64};
use crate::gate::Ctx;

const CLUSTER_TOKEN: &str = "k8s-aws-v1.";
const CLUSTER_NAME: &str = "x-k8s-aws-id";

/// The name of the Kubernetes cluster at `to`, from `gate.conf`:
/// `bind = AWS_SECRET_ACCESS_KEY = aws://HOST/NAME`. The name is part of what is
/// signed and not in the token.
fn cluster<'a>(ctx: &'a Ctx, to: &Dest) -> Option<&'a str> {
    let at = aws(to);
    let mut binds = ctx.net.conf().binds.values().flatten();
    binds
        .find(|b| b.dest == at && !b.path.is_empty())
        .map(|b| b.path.as_str())
}

/// EKS clusters live under Amazon's name but have certificates of their own,
/// which their clients pin, and take other logins than AWS ones. One that is not
/// in `gate.conf` has to be left alone.
pub fn unnamed_cluster(ctx: &Ctx, to: &Dest) -> bool {
    let eks = [".eks.amazonaws.com", ".eks.amazonaws.com.cn"]
        .iter()
        .any(|s| to.host.ends_with(s))
        || to.host.ends_with(".api.aws") && to.host.contains(".eks-cluster.");
    eks && cluster(ctx, to).is_none()
}

/// Make the login in the `Authorization` header anew, if there is one of these.
pub fn sign(ctx: &Ctx, to: &Dest, target: &str, headers: &mut Headers) -> Result<(), String> {
    let Some(auth) = header(headers, "authorization")? else {
        return Ok(());
    };
    let Some((kind, value)) = auth.split_once(' ') else {
        return Ok(());
    };
    let (kind, value) = (kind.to_ascii_lowercase(), value.trim());
    let new = match (kind.as_str(), value.strip_prefix(CLUSTER_TOKEN)) {
        ("bearer", Some(address)) => match cluster(ctx, to) {
            Some(name) => cluster_token(ctx, to, name, address)?,
            None => None,
        },
        ("basic", _) => match git_region(&to.host) {
            Some(region) => git_password(ctx, to, region, target, value)?,
            None => None,
        },
        _ => None,
    };
    if let Some(new) = new {
        set_header(headers, "authorization", new);
    }
    Ok(())
}

fn cluster_token(
    ctx: &Ctx,
    to: &Dest,
    name: &str,
    address: &str,
) -> Result<Option<String>, String> {
    let bad = || "the cluster token is not one `aws eks get-token` makes".to_string();
    let plain = address.replace('-', "+").replace('_', "/");
    let url = unb64(plain.as_bytes())
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(bad)?;
    let (host, target) = url
        .strip_prefix("https://")
        .and_then(|u| u.split_once('/'))
        .ok_or_else(bad)?;
    let mut target = format!("/{target}");
    let query = target.strip_prefix("/?").ok_or_else(bad)?;
    let mut headers: Headers = vec![
        ("host".into(), host.into()),
        (CLUSTER_NAME.into(), name.into()),
    ];
    let claim = v4::Claim::read(query, &headers)?.ok_or_else(bad)?;
    let who_am_i = making::makes_key(host, claim.service(), &target, &headers, b"").is_none();
    if claim.service() != "sts" || !claim.signed.iter().any(|h| h == CLUSTER_NAME) || !who_am_i {
        return Err(bad());
    }
    sign_v4(ctx, to, "GET", &mut target, &mut headers, None, claim).map_err(|e| {
        format!("{e}. The gate expects a token for the cluster {name}, as gate.conf says")
    })?;
    let url = b64(format!("https://{host}{target}").as_bytes());
    let url = String::from_utf8_lossy(&url)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    Ok(Some(format!("Bearer {CLUSTER_TOKEN}{url}")))
}

/// `git-codecommit.REGION.amazonaws.com`, also as a private endpoint.
fn git_region(host: &str) -> Option<&str> {
    let mut labels = host.split('.');
    labels.find(|l| matches!(*l, "git-codecommit" | "git-codecommit-fips"))?;
    labels.next()
}

fn git_password(
    ctx: &Ctx,
    to: &Dest,
    region: &str,
    target: &str,
    value: &str,
) -> Result<Option<String>, String> {
    // user = ID or ID%TOKEN, password = 20260102T030405Z<signature>
    let pair = unb64(value.as_bytes()).and_then(|b| String::from_utf8(b).ok());
    let Some((user, date, signature)) = pair.as_deref().and_then(|p| {
        let (user, password) = p.split_once(':')?;
        let (date, signature) = password.split_once('Z')?;
        (date.len() == 15 && signature.len() == 64).then_some((user, date, signature))
    }) else {
        // Git logins of an IAM user are ordinary passwords.
        return Ok(None);
    };
    let (id, token) = user
        .split_once('%')
        .map_or((user, None), |(a, b)| (a, Some(b)));
    let day = date.get(..8).unwrap_or_default();
    let claim = v4::Claim {
        id: id.to_string(),
        scope: format!("{day}/{region}/codecommit/aws4_request"),
        date: date.to_string(),
        signed: Vec::new(),
        signature: signature.to_string(),
        presigned: false,
    };
    let path = target.split('?').next().unwrap_or_default();
    let repository = ["/info/refs", "/git-upload-pack", "/git-receive-pack"]
        .iter()
        .find_map(|end| path.strip_suffix(end))
        .unwrap_or(path);
    let hash = v4::sha256(format!("GIT\n{repository}\n\nhost:{}\n\nhost\n", to.host).as_bytes());
    let at = aws(to);
    let Some((stand_in, _)) = signer_of(ctx, &at, &claim, &hash) else {
        return not_ours(ctx, &at, id).map(|_| None);
    };
    let Some(secret) = ctx.ring.unlock(&at, stand_in) else {
        return Ok(None);
    };
    let mut user = real_id(ctx, &at, id)?;
    if let Some(token) = token {
        let mut h: Headers = vec![("x-amz-security-token".into(), token.into())];
        put_token(ctx, to, &mut String::new(), &mut h)?;
        user = format!("{user}%{}", String::from_utf8_lossy(&h[0].1));
    }
    let signature = claim.signature(&claim.signing_key(secret), &hash);
    let pair = b64(format!("{user}:{date}Z{signature}").as_bytes());
    Ok(Some(format!("Basic {}", String::from_utf8_lossy(&pair))))
}
