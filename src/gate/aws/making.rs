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
//! `MAKING` and the rules below it were written by hand. The table in `calls` is
//! made from Amazon's own descriptions of all its services, and is matched by
//! service, because a name such as `CreateChannel` is harmless in another one.
//! What Amazon adds after that is left to `http::catch`, which looks for a secret
//! key in the answer.
//!
//! Only calls signed with a stand-in get here. What the agent does with a login
//! of its own is its own affair.

use super::calls::{CALLS, SIGNED_AS};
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
    (form(headers) && !upload)
        || is(host, service, "ssm")
        || QUERY.iter().any(|s| is(host, service, s))
}

/// Services that know a call by its `Action` alone. They read the body for it
/// whatever its type is said to be.
const QUERY: &[&str] = &["ec2", "iam", "redshift", "sts"];

/// `Err(name)` if this call answers with a key, else the fields in which it may
/// do so.
pub fn makes_key(
    host: &str,
    service: &str,
    method: &str,
    target: &str,
    headers: &Headers,
    body: &[u8],
) -> Result<Vec<&'static str>, String> {
    let (raw_path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = String::from_utf8_lossy(&decode(raw_path)).to_ascii_lowercase();
    let path = path.trim_end_matches('/');
    let by_query = QUERY.iter().any(|s| is(host, service, s));
    let sts = is(host, service, "sts");
    let is_action = |(k, v): (String, String)| k.eq_ignore_ascii_case("action").then_some(v);

    let mut calls: Vec<String> = params(query).filter_map(is_action).collect();
    if by_query || form(headers) {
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
    if path.contains("/operation/") {
        calls.push(path.rsplit('/').next().unwrap_or_default().to_string());
    }

    if by_query && calls.is_empty() {
        return Err("a call without a readable Action".into());
    }
    for call in &calls {
        let name = call.trim().to_ascii_lowercase();
        let secret_parameter = is(host, service, "ssm")
            && name.starts_with("getparameter")
            && !plainly_without_decryption(headers, body);
        if (sts && !STS_OPEN.contains(&name.as_str()))
            || MAKING.contains(&name.as_str())
            || secret_parameter
        {
            // From the request, so keep it to something that prints.
            return Err(call
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .take(60)
                .collect());
        }
    }
    let rest = |s: &str, suffix: &str| is(host, service, s) && path.ends_with(suffix);
    if rest("codeartifact", "/v1/authorization-token") {
        return Err("GetAuthorizationToken".into());
    }
    if rest("s3-control", "/accessgrantsinstance/dataaccess") {
        return Err("GetDataAccess".into());
    }
    if service == "s3express" && params(query).any(|(k, _)| k == "session") {
        return Err("CreateSession".into());
    }
    let mut fields = Vec::new();
    for (name, watched) in in_table(host, service, method, raw_path, query, headers, &calls) {
        match watched {
            Some(watched) => fields.extend(watched.split(',')),
            None => return Err(name.into()),
        }
    }
    Ok(fields)
}

/// The rows of the table that describe this call, by its name or by method and
/// path: the name, and the fields that are watched if it is not refused.
fn in_table(
    host: &str,
    service: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &Headers,
    calls: &[String],
) -> Vec<(&'static str, Option<&'static str>)> {
    let mut found = Vec::new();
    let mut methods = vec![method.as_bytes()];
    for (k, v) in headers {
        if crate::gate::http::OVERRIDES.contains(&k.to_ascii_lowercase().as_str()) {
            methods.push(v.trim_ascii());
        }
    }
    let paths = readings(path);
    let known = |names: &str| names.split(' ').any(|n| is(host, service, n));
    let rows = CALLS.iter().filter(|(names, _)| known(names));
    for row in rows.flat_map(|(_, rows)| rows.lines()) {
        let (row, watched) = match row.split_once(" =") {
            Some((row, fields)) => (row, Some(fields)),
            None => (row, None),
        };
        let mut row = row.split(' ');
        let name = row.next().unwrap_or_default();
        if !name.is_empty() && calls.iter().any(|c| c.trim().eq_ignore_ascii_case(name)) {
            found.push((name, watched));
            continue;
        }
        let (Some(method), Some(route)) = (row.next(), row.next()) else {
            continue;
        };
        let (route, asked) = route.split_once('?').unwrap_or((route, ""));
        let (key, value) = asked.split_once('=').unwrap_or((asked, ""));
        if methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method.as_bytes()))
            && paths.iter().any(|p| leads_to(route, p))
            && (key.is_empty()
                || params(query).any(|(k, v)| {
                    k.eq_ignore_ascii_case(key)
                        && (value.is_empty() || v.eq_ignore_ascii_case(value))
                }))
        {
            found.push((name, watched));
        }
    }
    found
}

/// The segments of a path in every way a service may read it: split before the
/// percent-encoding is undone or after, with dots taken as names or as steps.
fn readings(path: &str) -> Vec<Vec<String>> {
    let text = |s: &str| String::from_utf8_lossy(&decode(s)).into_owned();
    let split = |s: &str| -> Vec<String> { s.split('/').map(String::from).collect() };
    let mut all = vec![
        split(path).iter().map(|s| text(s)).collect(),
        split(&text(path)),
    ];
    for i in 0..2 {
        all[i].retain(|s| !s.is_empty());
        let mut walked = Vec::new();
        for s in &all[i] {
            match s.as_str() {
                "." => {}
                ".." => drop(walked.pop()),
                _ => walked.push(s.clone()),
            }
        }
        all.push(walked);
    }
    all
}

/// Does `/a/{x}/b` describe this path? `{x}` stands for any one segment.
fn leads_to(route: &str, path: &[String]) -> bool {
    let route = route.split('/').filter(|s| !s.is_empty());
    route.clone().count() == path.len()
        && route
            .zip(path)
            .all(|(r, p)| r.starts_with('{') || r.eq_ignore_ascii_case(p))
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

/// By its signature or by its host. At S3 a part of the host can be a bucket, so
/// there only the label that names the service counts.
fn is(host: &str, service: &str, name: &str) -> bool {
    let named = |l: &str| l.strip_suffix("-fips").unwrap_or(l) == name;
    service == name
        || match service_label(host) {
            Some(l) if is_s3(l) => named(l),
            None if service.starts_with("s3") => false,
            _ => host.split('.').any(named),
        }
}

/// The label of an Amazon host that names the service: the last one that is not
/// about the region.
fn service_label(host: &str) -> Option<&str> {
    let of_region = |l: &str| {
        let words = l.split('-').rev().collect::<Vec<_>>();
        let letters = |w: &&str| w.bytes().all(|b| b.is_ascii_lowercase());
        words.len() > 2
            && words[0].bytes().all(|b| b.is_ascii_digit())
            && words[1..].iter().all(letters)
            || ["global", "dualstack", "vpce", "us-gov"].contains(&l)
    };
    let name = super::without_suffix(host)?;
    name.rsplit('.').find(|l| !of_region(l))
}

/// `s3`, `s3-us-west-2`, `s3-control`, `s3express-use1-az4` and so on. Tables,
/// vectors and files are services of their own.
fn is_s3(label: &str) -> bool {
    label == "s3" || label.starts_with("s3-") || label.starts_with("s3express")
}

/// Is this where S3 keeps objects? They are the customer's own data and may hold
/// anything. S3 Control is not: it hands out keys.
pub fn is_object_store(host: &str, service: &str) -> bool {
    is_s3(service_label(host).unwrap_or(service)) && !is(host, service, "s3-control")
}

/// Can a request signed for `service` be meant for this host? Amazon turns down
/// a wrong one, but what the gate allows should not hang on that.
pub fn fits(host: &str, service: &str) -> bool {
    let Some(label) = service_label(host) else {
        return true;
    };
    let label = label.strip_suffix("-fips").unwrap_or(label);
    let service = service.to_ascii_lowercase();
    if is_s3(label) || is_s3(&service) {
        return is_s3(label) && is_s3(&service);
    }
    label.starts_with(&service)
        || service.starts_with(label)
        || label.ends_with(&format!("-{service}"))
        || SIGNED_AS.contains(&(label, &service))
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
