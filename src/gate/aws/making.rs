//! Calls whose answer is a key.
//!
//! The agent may use the key it was given, but these answer with another one:
//! a login or token made from the bound key, which works from anywhere, or a
//! secret somebody put in a store so that it would not lie about. Either would
//! leave the agent holding a key, so they are refused unless `gate.conf` names
//! the host under `allow_key_making`.
//!
//! Reading a secret store is on the list although it does not reveal the bound
//! key: the promise is that the agent reads no key, and a store is where the
//! others are. `ecr get-login-password` is on it because a registry password
//! made from the key is good for twelve hours on any machine. Calls that hand
//! out ordinary data stay open, `kms decrypt` among them.
//!
//! Only calls signed with a stand-in get here. What the agent does with a login
//! of its own is its own affair.

use super::v4::decode;
use super::{params, Headers};

/// Names of calls, in any service, in lower case.
const MAKING: &[&str] = &[
    // iam
    "changepassword",
    "createaccesskey",
    "createloginprofile",
    "createservicespecificcredential",
    "resetservicespecificcredential",
    "updateloginprofile",
    "uploadsigningcertificate",
    "uploadsshpublickey",
    // secretsmanager
    "batchgetsecretvalue",
    "getsecretvalue",
    // cognito-identity
    "getcredentialsforidentity",
    "getopenidtoken",
    "getopenidtokenfordeveloperidentity",
    // ecr, ecr-public
    "getauthorizationtoken",
    // redshift, redshift-serverless
    "getclustercredentials",
    "getclustercredentialswithiam",
    "getcredentials",
    // lakeformation
    "assumedecoratedrolewithsaml",
    "gettemporarydatalocationcredentials",
    "gettemporarygluepartitioncredentials",
    "gettemporarygluetablecredentials",
    // lightsail
    "createbucketaccesskey",
    "createcontainerserviceregistrylogin",
    "downloaddefaultkeypair",
    "getinstanceaccessdetails",
    "getrelationaldatabasemasteruserpassword",
    // emr
    "getclustersessioncredentials",
];

/// Everything else `sts` does is making credentials, now and in the future.
const STS_OPEN: &[&str] = &[
    "decodeauthorizationmessage",
    "getaccesskeyinfo",
    "getcalleridentity",
];

/// Services whose calls can only be told apart by their body.
pub fn in_body(host: &str, service: &str, headers: &Headers) -> bool {
    let upload = service.starts_with("s3");
    (form(headers) && !upload) || ["iam", "ssm", "sts"].iter().any(|s| is(host, service, s))
}

/// `Some(name)` if this call answers with a key.
pub fn makes_key(
    host: &str,
    service: &str,
    target: &str,
    headers: &Headers,
    body: &[u8],
) -> Option<String> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = String::from_utf8_lossy(&decode(path)).to_ascii_lowercase();
    let iam = is(host, service, "iam");
    let sts = is(host, service, "sts");
    let is_action = |(k, v): (String, String)| k.eq_ignore_ascii_case("action").then_some(v);

    let mut calls: Vec<String> = params(query).filter_map(is_action).collect();
    if iam || sts || form(headers) {
        calls
            .extend(params(&String::from_utf8_lossy(body).replace('+', " ")).filter_map(is_action));
    }
    for (_, v) in headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-amz-target"))
    {
        let v = String::from_utf8_lossy(v);
        calls.push(v.rsplit('.').next().unwrap_or_default().to_string());
    }
    if service == "lakeformation" || path.contains("/operation/") {
        calls.push(path.rsplit('/').next().unwrap_or_default().to_string());
    }

    if (iam || sts) && calls.is_empty() {
        return Some("a call without a readable Action".into());
    }
    for call in calls {
        let name = call.trim().to_ascii_lowercase();
        let secret_parameter = is(host, service, "ssm")
            && name.starts_with("getparameter")
            && !plainly_without_decryption(headers, body);
        if (sts && !STS_OPEN.contains(&name.as_str()))
            || MAKING.contains(&name.as_str())
            || secret_parameter
        {
            // From the request, so keep it to something that prints.
            return Some(
                call.chars()
                    .filter(char::is_ascii_alphanumeric)
                    .take(60)
                    .collect(),
            );
        }
    }
    let rest = |s: &str, suffix: &str| is(host, service, s) && path.ends_with(suffix);
    if rest("codeartifact", "/v1/authorization-token") {
        return Some("GetAuthorizationToken".into());
    }
    if rest("s3-control", "/accessgrantsinstance/dataaccess") {
        return Some("GetDataAccess".into());
    }
    if service == "s3express" && params(query).any(|(k, _)| k == "session") {
        return Some("CreateSession".into());
    }
    None
}

/// What the answer to `call` holds, for the message that refuses it.
pub fn holds(call: &str) -> &'static str {
    match call.to_ascii_lowercase().as_str() {
        "getauthorizationtoken" => {
            "a registry password that works for hours on any machine (docker login keeps it)"
        }
        "getsecretvalue" | "batchgetsecretvalue" => "the stored secret itself",
        c if c.starts_with("getparameter") => "a stored secret, decrypted",
        c if c.starts_with("assumerole") => "keys for that role, good on any machine",
        _ => "a new key or login, good on any machine",
    }
}

/// The signature names the service and AWS checks that it is the right one, but
/// a look at the host costs nothing. In an S3 host a label can be a bucket.
fn is(host: &str, service: &str, name: &str) -> bool {
    let named = |l: &str| l == name || l.strip_suffix("-fips") == Some(name);
    service == name
        || (name == "s3-control" || !service.starts_with("s3")) && host.split('.').any(named)
}

pub fn form(headers: &Headers) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && v.to_ascii_lowercase()
                .windows(21)
                .any(|w| w == b"x-www-form-urlencoded")
    })
}

/// Parameters come back encrypted unless `WithDecryption` is true. The body is
/// read strictly, because one the gate and AWS read differently would be a way
/// around: JSON in UTF-8, uncompressed, no escapes, and no other value than
/// `false` anywhere behind the name.
fn plainly_without_decryption(headers: &Headers, body: &[u8]) -> bool {
    let packed = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"));
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    if packed || text.contains('\\') || serde_json::from_str::<serde_json::Value>(text).is_err() {
        return false;
    }
    let text: String = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    text.split("withdecryption")
        .skip(1)
        .all(|after| after.starts_with("\":false"))
}
