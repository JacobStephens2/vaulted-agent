//! AWS: a request signed with a stand-in is checked, then signed again with
//! the key.
//!
//! An AWS secret is never sent, only used to sign, so there is nothing to swap.
//! The gate computes the signature the stand-in should have given. If the
//! request carries exactly that one, it came from the agent, and the gate signs
//! the same request with the real key. Nothing else about it changes, except
//! the key ID and the session token.
//!
//! A request that has nothing to do with a stand-in goes on as it is: a public
//! bucket needs no signature, and a login the agent made itself is its own.
//!
//! Presigned URLs the agent makes work through the gate and nowhere else.
//! Logins for EKS clusters and CodeCommit are signed again too (`logins`), and
//! the gate makes those for RDS databases itself (`rds`).
//!
//! Not covered, and failing with the service's own error:
//! - `generate_presigned_post`. The signature covers a policy inside a form that
//!   names the key ID and token, so the whole upload would have to be written
//!   anew. Such forms are made for browsers, which do not go through the gate.

mod calls;
mod chunked;
mod env;
mod logins;
mod making;
pub mod rds;
#[cfg(test)]
pub mod tests;
mod v2;
mod v4;

pub use chunked::ChunkSigner;
pub use env::{binds, is_plain, no_express_sessions, stand_in, HOSTS};

use super::core::{Dest, Scheme, Slot};
use super::http::NAMES;
use super::Ctx;

pub type Headers = Vec<(String, Vec<u8>)>;

/// Largest body read into memory to sign it. Uploads to S3 are not: they carry
/// their hash in a header. The largest other call is a Lambda function sent
/// inline, 50 MB before base64.
pub const LARGEST_BODY: usize = 80 << 20;

/// How long after now a signature may be good, in seconds. An agent can date a
/// request as it likes, and somewhere a service may repeat or log it. It goes
/// out at once, so it needs no more than what clocks may differ by.
const LONGEST: u64 = 3600;

/// What the proxy does with the body.
pub enum BodyMode {
    AsIs,
    /// Pass the body through the signer. Its length does not change.
    Rechunk(Box<ChunkSigner>),
}

/// Services that pass on what a customer's program or model said, or documents a
/// customer stored, as they are. These may well have a token in them.
const DOCUMENTS: &[&str] = &[
    "aoss",
    "appconfig",
    "bedrock",
    "bedrock-agentcore",
    "es",
    "iotdata",
    "iotdevicegateway",
    "lambda",
    "neptune-db",
    "sagemaker",
];

/// A request that was signed again, or needed no such thing.
pub struct Signed {
    pub mode: BodyMode,
    /// The fields that hold a login if the reply has one, and what to say then.
    pub watch: Option<(Vec<&'static str>, String)>,
}

impl From<BodyMode> for Signed {
    fn from(mode: BodyMode) -> Self {
        Signed { mode, watch: None }
    }
}

/// Is there an AWS key for this host?
pub fn handles(ctx: &Ctx, to: &Dest) -> bool {
    to.scheme == Scheme::Https && ctx.ring.guards(&aws(to)) && !logins::unnamed_cluster(ctx, to)
}

/// Must the whole body be read before [`sign`]? Then this is the most to accept.
pub fn needs_body(to: &Dest, target: &str, headers: &Headers) -> Option<usize> {
    let query = target.split_once('?').map_or("", |(_, q)| q);
    // An error comes back from `sign`, with words.
    let claim = v4::Claim::read(query, headers).ok()??;
    let hashed = has(headers, "x-amz-content-sha256")
        // A presigned upload to S3 does not cover the body.
        || claim.presigned && claim.service().starts_with("s3");
    (!hashed || making::in_body(&to.host, claim.service(), headers)).then_some(LARGEST_BODY)
}

/// Sign the request again with the real key, if it was signed with a stand-in.
///
/// Call it with the headers as the agent sent them, before any is dropped. It
/// leaves the ones a proxy may change out of the new signature (see
/// `v4::NOT_SIGNED`); no other may change afterwards. `body` is the whole body
/// if [`needs_body`] asked for it. An error is for the agent to read.
pub fn sign(
    ctx: &Ctx,
    to: &Dest,
    method: &str,
    target: &mut String,
    headers: &mut Headers,
    body: Option<&[u8]>,
) -> Result<Signed, String> {
    let query = target.split_once('?').map_or("", |(_, q)| q);
    if let Some(claim) = v4::Claim::read(query, headers)? {
        return sign_v4(ctx, to, method, target, headers, body, claim);
    }
    if let Some(claim) = v2::Claim::read(query, headers)? {
        return sign_v2(ctx, to, method, target, headers, claim).map(Signed::from);
    }
    logins::sign(ctx, to, target, headers)?;
    // Version 4A has a key pair made from the secret. Say so, rather than let
    // AWS answer that it does not know the key.
    let auth = header(headers, "authorization")?.unwrap_or_default();
    let ours = |s: &str| ctx.ring.fill(&aws(to), &env::id_slot(), s.as_bytes()) != s.as_bytes();
    if ours(&auth) || ours(query) {
        return Err(
            "this request is signed in a way the gate cannot redo; only AWS signature version 4 \
             is supported (not 4A, which multi-region access points need)"
                .into(),
        );
    }
    Ok(BodyMode::AsIs.into())
}

fn sign_v4(
    ctx: &Ctx,
    to: &Dest,
    method: &str,
    target: &mut String,
    headers: &mut Headers,
    body: Option<&[u8]>,
    mut claim: v4::Claim,
) -> Result<Signed, String> {
    let at = aws(to);
    let query = target.split_once('?').map_or("", |(_, q)| q);

    // What the signature may have taken the body to be.
    const UNSIGNED: &str = "UNSIGNED-PAYLOAD";
    let payloads = match header(headers, "x-amz-content-sha256")? {
        // Whether the call makes a key is judged by the body that is sent. The
        // signature must not be good for another one.
        Some(h)
            if h.len() == 64 && body.is_some_and(|b| !h.eq_ignore_ascii_case(&v4::sha256(b))) =>
        {
            return Err("x-amz-content-sha256 is the hash of another body".into());
        }
        Some(h) => vec![h],
        None => {
            let mut p: Vec<String> = v4::param(query, "X-Amz-Content-Sha256")?
                .into_iter()
                .collect();
            p.extend(body.map(v4::sha256));
            if claim.presigned {
                p.extend([UNSIGNED.to_string(), v4::sha256(b"")]);
            }
            p
        }
    };

    let mut found = None;
    'search: for payload in payloads {
        for how in v4::readings() {
            let hash = v4::canonical_hash(how, method, target, headers, &claim.signed, &payload)?;
            if let Some((stand_in, key)) = signer_of(ctx, &at, &claim, &hash) {
                found = Some((stand_in, key, how, payload));
                break 'search;
            }
        }
    }
    let Some((stand_in, their_key, how, payload)) = found else {
        return not_ours(ctx, &at, &claim.id).map(Signed::from);
    };
    let secret = ctx
        .ring
        .unlock(&at, stand_in)
        .ok_or_else(|| not_known(&claim.id))?;

    // Not `to`: a login for a cluster is a request to STS inside another one.
    let host = header(headers, "host")?.unwrap_or_default();
    let host = host.split(':').next().unwrap_or_default().to_lowercase();
    if !making::fits(&host, claim.service()) {
        return Err(format!(
            "the request is signed for a service that is not the one at {host}"
        ));
    }
    let call = making::makes_key(
        &to.host,
        claim.service(),
        method,
        target,
        headers,
        body.unwrap_or_default(),
    );
    let allowed = may_make_keys(ctx, to);
    let watch = match call {
        _ if allowed => None,
        Err(call) => return Err(blocked(to, &call, making::holds(&call))),
        _ if making::is_object_store(&host, claim.service()) => None,
        Ok(mut names) => {
            // The table knows the fields of the calls it names.
            let theirs = somebodys_code(&host) || DOCUMENTS.contains(&claim.service());
            let some = if names.is_empty() && !theirs {
                NAMES
            } else {
                &NAMES[..1]
            };
            names.extend(some);
            Some((names, held_back(to)))
        }
    };

    limit_time(&claim, target)?;
    let id = real_id(ctx, &at, &claim.id)?;
    put_token(ctx, to, target, headers)?;
    claim.drop_unsteady();
    // A header may hold another key, such as the x-api-key of an API Gateway,
    // and be signed as well. Swapped later, it would break the signature.
    for (k, v) in headers.iter_mut() {
        let name = k.to_ascii_lowercase();
        if claim.signed.contains(&name) {
            *v = ctx.ring.fill(to, &Slot::Header(name), v);
        }
    }
    let credential = format!("{id}/{}", claim.scope);
    let signed = claim.signed.join(";");
    if claim.presigned {
        set_params(
            target,
            &[
                ("X-Amz-Credential", &credential),
                ("X-Amz-SignedHeaders", &signed),
            ],
        );
    }
    let real_key = claim.signing_key(secret);
    let hash = v4::canonical_hash(how, method, target, headers, &claim.signed, &payload)?;
    let signature = claim.signature(&real_key, &hash);
    if claim.presigned {
        set_params(target, &[("X-Amz-Signature", &signature)]);
    } else {
        let value = format!(
            "AWS4-HMAC-SHA256 Credential={credential}, SignedHeaders={signed}, Signature={signature}"
        );
        set_header(headers, "authorization", value);
    }

    let mode = match payload.strip_prefix("STREAMING-") {
        None | Some("UNSIGNED-PAYLOAD-TRAILER") => BodyMode::AsIs,
        Some(kind @ ("AWS4-HMAC-SHA256-PAYLOAD" | "AWS4-HMAC-SHA256-PAYLOAD-TRAILER")) => {
            BodyMode::Rechunk(Box::new(ChunkSigner {
                stand_in: their_key,
                real: real_key,
                context: format!("{}\n{}\n", claim.date, claim.scope),
                theirs: claim.signature,
                ours: signature,
                trailer: kind.ends_with("TRAILER"),
                held: Vec::new(),
                state: chunked::State::Pieces,
            }))
        }
        Some(_) => {
            return Err(format!(
                "the gate cannot sign a body of the kind {payload} again"
            ))
        }
    };
    Ok(Signed { mode, watch })
}

/// Let nothing be signed that is good for long after the session, see [`LONGEST`].
fn limit_time(claim: &v4::Claim, target: &mut String) -> Result<(), String> {
    let latest = v4::now() + LONGEST;
    let date = v4::seconds(&claim.date).ok_or("the date of the AWS signature is not valid")?;
    if date > latest {
        return Err(format!(
            "the request is dated {}, which is in the future. Is the clock right?",
            claim.date
        ));
    }
    let query = target.split_once('?').map_or("", |(_, q)| q);
    if let Some(asked) = v4::param(query, "X-Amz-Expires")? {
        if claim.presigned && asked.parse().map_or(true, |s: u64| s > latest - date) {
            set_params(target, &[("X-Amz-Expires", &(latest - date).to_string())]);
        }
    }
    Ok(())
}

fn sign_v2(
    ctx: &Ctx,
    to: &Dest,
    method: &str,
    target: &mut String,
    headers: &mut Headers,
    mut claim: v2::Claim,
) -> Result<BodyMode, String> {
    let at = aws(to);
    let found = claim
        .readings(method, target, headers, &to.host)?
        .into_iter()
        .enumerate()
        .find_map(|(i, text)| {
            ctx.ring
                .stand_ins(&at)
                .find(|s| v2::signature(s, &text) == claim.signature)
                .map(|s| (i, s))
        });
    let Some((reading, stand_in)) = found else {
        return not_ours(ctx, &at, &claim.id);
    };
    let secret = ctx
        .ring
        .unlock(&at, stand_in)
        .ok_or_else(|| not_known(&claim.id))?;
    let id = real_id(ctx, &at, &claim.id)?;
    put_token(ctx, to, target, headers)?;
    claim.end_by(v4::now() + LONGEST);
    let text = claim
        .readings(method, target, headers, &to.host)?
        .swap_remove(reading);
    claim.write(&id, &v2::signature(secret, &text), target, headers);
    Ok(BodyMode::AsIs)
}

/// The stand-in that made this signature, and the key AWS derives from it.
fn signer_of<'a>(
    ctx: &'a Ctx,
    at: &'a Dest,
    claim: &v4::Claim,
    hash: &str,
) -> Option<(&'a [u8], ring::hmac::Key)> {
    ctx.ring
        .stand_ins(at)
        .map(|s| (s, claim.signing_key(s)))
        .find(|(_, key)| claim.signature(key, hash) == claim.signature)
}

/// No stand-in made this signature. With a key ID of ours that is a mistake or
/// a stranger; with any other it is somebody's own login.
fn not_ours(ctx: &Ctx, at: &Dest, id: &str) -> Result<BodyMode, String> {
    match ctx.ring.fill(at, &env::id_slot(), id.as_bytes()) == id.as_bytes() {
        true => Ok(BodyMode::AsIs),
        false => Err(not_known(id)),
    }
}

fn not_known(id: &str) -> String {
    format!("the signature was not made with the secret the agent was given for {id}")
}

/// The ID that belongs with the key. One the gate does not hold is not a secret
/// here (`open = AWS_ACCESS_KEY_ID`) and stays.
fn real_id(ctx: &Ctx, at: &Dest, id: &str) -> Result<String, String> {
    sendable(
        &ctx.ring.fill(at, &env::id_slot(), id.as_bytes()),
        "access key ID",
    )
}

fn sendable(v: &[u8], what: &str) -> Result<String, String> {
    match std::str::from_utf8(v.trim_ascii()) {
        Ok(s) if s.bytes().all(|b| b.is_ascii_graphic()) => Ok(s.to_string()),
        _ => Err(format!(
            "the AWS {what} in the vault is not one line of text"
        )),
    }
}

/// Put the real session token where its stand-in is.
fn put_token(
    ctx: &Ctx,
    to: &Dest,
    target: &mut String,
    headers: &mut Headers,
) -> Result<(), String> {
    const NAME: &str = "x-amz-security-token";
    let at = aws(to);
    let real = |v: &[u8]| -> Result<Option<String>, String> {
        let token = ctx.ring.fill(&at, &env::token_slot(), v);
        if token == v {
            return Ok(None);
        }
        if somebodys_code(&to.host) && !named(ctx, to) {
            return Err(format!(
                "{} runs a customer's code, which would see the session token; to allow it, name \
                 the host in gate.conf: bind = AWS_SECRET_ACCESS_KEY = aws://{}",
                to.host, to.host
            ));
        }
        sendable(&token, "session token").map(Some)
    };
    for (k, v) in headers.iter_mut() {
        if k.eq_ignore_ascii_case(NAME) {
            if let Some(t) = real(v)? {
                *v = t.into_bytes();
            }
        }
    }
    let query = target.split_once('?').map_or("", |(_, q)| q);
    let tokens: Vec<(String, String)> = params(query)
        .filter(|(k, _)| k.eq_ignore_ascii_case(NAME))
        .collect();
    for (k, v) in tokens {
        if let Some(t) = real(v.as_bytes())? {
            set_params(target, &[(&k, &t)]);
        }
    }
    Ok(())
}

/// Hosts under Amazon's name where the headers of a request reach a program any
/// customer may have written. A signature is worth nothing there, a session
/// token is not theirs to see.
fn somebodys_code(host: &str) -> bool {
    host.ends_with(".on.aws")
        || host
            .split('.')
            .any(|l| l == "execute-api" || l.starts_with("appsync"))
}

/// Is this a name Amazon gives out, for itself or for a customer?
fn amazons(host: &str) -> bool {
    without_suffix(host).is_some()
}

fn without_suffix(host: &str) -> Option<&str> {
    [
        ".amazonaws.com",
        ".amazonaws.com.cn",
        ".amazonaws.eu",
        ".api.aws",
        ".on.aws",
    ]
    .iter()
    .find_map(|s| host.strip_suffix(s))
}

/// Is this one of Amazon's own services? None of them repeats a login, so a
/// compressed object may pass although the gate cannot look into it.
pub fn is_amazons_own(host: &str) -> bool {
    (host.ends_with(".amazonaws.com") || host.ends_with(".amazonaws.com.cn"))
        && !somebodys_code(host)
}

/// Does `gate.conf` name exactly this host?
fn named(ctx: &Ctx, to: &Dest) -> bool {
    let at = aws(to);
    let mut binds = ctx.net.conf().binds.values().flatten();
    binds.any(|b| b.dest == at)
}

fn may_make_keys(ctx: &Ctx, to: &Dest) -> bool {
    let at = aws(to);
    ctx.net.conf().allow_key_making.iter().any(|host| {
        let host = host.clone();
        Dest { host, ..at.clone() }.covers(&at)
    })
}

fn blocked(to: &Dest, call: &str, holds: &str) -> String {
    let why = "is blocked, because the answer could hand the agent";
    format!("{call} {why} {holds}. {}", way_out(to))
}

/// The call was sent and may have changed something, so do not call it blocked.
fn held_back(to: &Dest) -> String {
    let why = "the service has done this call, but its answer holds a key, password or login";
    format!("{why} and was held back. {}", way_out(to))
}

fn way_out(to: &Dest) -> String {
    format!(
        "If the agent should have that, the operator can add this line to \
         /etc/vaulted-agent/gate.conf and start the agent again: allow_key_making = {}",
        to.host
    )
}

/// A refusal in the form AWS clients print: content type and body, for a 403.
pub fn refusal(target: &str, headers: &Headers, text: &str) -> (&'static str, String) {
    let query = target.split_once('?').map_or("", |(_, q)| q);
    let json = v4::Claim::read(query, headers).is_ok_and(|c| {
        c.is_some_and(|c| {
            !making::form(headers)
                && !c.service().starts_with("s3")
                && !["iam", "sts"].contains(&c.service())
        })
    });
    let text = format!("vaulted-agent gate: {text}");
    if json {
        let v = serde_json::json!({ "__type": "VaultedAgentGate", "message": text });
        return ("application/x-amz-json-1.1", v.to_string());
    }
    let text = text
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    (
        "application/xml",
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ErrorResponse><Error><Type>Sender</Type>\
             <Code>VaultedAgentGate</Code><Message>{text}</Message></Error>\
             <RequestId>gate</RequestId></ErrorResponse>"
        ),
    )
}

fn aws(to: &Dest) -> Dest {
    Dest {
        scheme: Scheme::Aws,
        ..to.clone()
    }
}

fn has(headers: &Headers, name: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
}

/// The one value of a header. Two of them would let the gate and the service
/// read different requests.
fn header(headers: &Headers, name: &str) -> Result<Option<String>, String> {
    let mut found = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
    let first = found.next();
    if found.next().is_some() {
        return Err(format!("the request has more than one {name} header"));
    }
    Ok(first.map(|(_, v)| String::from_utf8_lossy(v.trim_ascii()).into_owned()))
}

fn set_header(headers: &mut Headers, name: &str, value: String) {
    for (k, v) in headers.iter_mut() {
        if k.eq_ignore_ascii_case(name) {
            *v = value.clone().into_bytes();
        }
    }
}

/// Decoded parameters of a query or a form. In a form `+` is a space, which the
/// caller has to have replaced.
fn params(query: &str) -> impl Iterator<Item = (String, String)> + '_ {
    let text = |s: &str| String::from_utf8_lossy(&v4::decode(s)).into_owned();
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(move |p| p.split_once('=').unwrap_or((p, "")))
        .map(move |(k, v)| (text(k), text(v)))
}

fn set_params(target: &mut String, values: &[(&str, &str)]) {
    if let Some((path, query)) = target.split_once('?') {
        let mut query = query.to_string();
        for (k, v) in values {
            query = v4::set_param(&query, k, v);
        }
        *target = format!("{path}?{query}");
    }
}
