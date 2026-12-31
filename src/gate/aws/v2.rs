//! The old S3 signature, version 2. boto3 still uses it for the presigned URLs
//! it makes by default in the older regions, and some S3 tools know no other.

use ring::hmac;

use super::v4::{decode, param, set_param};
use super::{amazons, has, header, params, somebodys_code, Headers};
use crate::gate::scrub::b64;

/// Query parameters that are part of what is signed.
const SIGNED_PARAMS: &[&str] = &[
    "accelerate",
    "acl",
    "analytics",
    "cors",
    "defaultObjectAcl",
    "delete",
    "inventory",
    "lifecycle",
    "location",
    "logging",
    "metrics",
    "notification",
    "object-lock",
    "partNumber",
    "policy",
    "replication",
    "requestPayment",
    "response-cache-control",
    "response-content-disposition",
    "response-content-encoding",
    "response-content-language",
    "response-content-type",
    "response-expires",
    "restore",
    "select",
    "select-type",
    "storageClass",
    "tagging",
    "torrent",
    "uploadId",
    "uploads",
    "versionId",
    "versioning",
    "versions",
    "website",
];

pub struct Claim {
    pub id: String,
    pub signature: String,
    /// The expiry of a presigned URL, which takes the place of the date.
    expires: Option<String>,
}

impl Claim {
    pub fn read(query: &str, headers: &Headers) -> Result<Option<Self>, String> {
        let auth = header(headers, "authorization")?.unwrap_or_default();
        if let Some((id, signature)) = auth.strip_prefix("AWS ").and_then(|a| a.rsplit_once(':')) {
            return Ok(Some(Self {
                id: id.trim().to_string(),
                signature: signature.to_string(),
                expires: None,
            }));
        }
        Ok(
            match (
                param(query, "AWSAccessKeyId")?,
                param(query, "Signature")?,
                param(query, "Expires")?,
            ) {
                (Some(id), Some(signature), Some(expires)) => Some(Self {
                    id,
                    signature,
                    expires: Some(expires),
                }),
                _ => None,
            },
        )
    }

    /// A presigned address may be good for years, and works from anywhere once
    /// signed with the key. Make it end at `latest`.
    pub fn end_by(&mut self, latest: u64) {
        if let Some(e) = &mut self.expires {
            if e.parse().map_or(true, |e: u64| e > latest) {
                *e = latest.to_string();
            }
        }
    }

    /// Every string this request may stand for, see [`buckets`].
    pub fn readings(
        &self,
        method: &str,
        target: &str,
        headers: &Headers,
        host: &str,
    ) -> Result<Vec<String>, String> {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        // A presigned URL may carry headers as parameters.
        let one = |name: &str| -> Result<String, String> {
            Ok(match header(headers, name)? {
                Some(v) => v,
                None if self.expires.is_some() => param(query, name)?.unwrap_or_default(),
                None => String::new(),
            })
        };
        let mut amz: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), text(v)))
            .chain(params(query).filter(|(k, _)| self.expires.is_some() && !has(headers, k)))
            .filter(|(k, _)| k.starts_with("x-amz-"))
            .collect();
        amz.sort_by(|a, b| a.0.cmp(&b.0));
        let date = match &self.expires {
            Some(e) => e.clone(),
            // With x-amz-date the date line is empty: it is signed as a header.
            None if amz.iter().any(|(k, _)| k == "x-amz-date") => String::new(),
            None => one("date")?,
        };
        let mut head = format!(
            "{method}\n{}\n{}\n{date}\n",
            one("content-md5")?,
            one("content-type")?
        );
        for (i, (k, v)) in amz.iter().enumerate() {
            if i > 0 && amz[i - 1].0 == *k {
                head.pop();
                head.push_str(&format!(",{v}\n"));
            } else {
                head.push_str(&format!("{k}:{v}\n"));
            }
        }
        let mut sub: Vec<(&str, String)> = query
            .split('&')
            .map(|p| p.split_once('=').map_or((p, None), |(k, v)| (k, Some(v))))
            .filter(|(k, _)| SIGNED_PARAMS.contains(k))
            .map(|(k, v)| {
                let v = v.map(|v| format!("={}", String::from_utf8_lossy(&decode(v))));
                (k, v.unwrap_or_default())
            })
            .collect();
        sub.sort();
        let sub: Vec<String> = sub.into_iter().map(|(k, v)| format!("{k}{v}")).collect();
        let sub = match sub.len() {
            0 => String::new(),
            _ => format!("?{}", sub.join("&")),
        };
        let buckets = buckets(host)?;
        // boto3 asks for /bucket and signs /bucket/.
        let slash = buckets[0].is_empty().then(|| format!("{head}{path}/{sub}"));
        Ok(buckets
            .iter()
            .map(|bucket| format!("{head}{bucket}{path}{sub}"))
            .chain(slash)
            .collect())
    }

    /// Put the real ID and the new signature where the old ones were.
    pub fn write(&self, id: &str, signature: &str, target: &mut String, headers: &mut Headers) {
        if self.expires.is_none() {
            super::set_header(headers, "authorization", format!("AWS {id}:{signature}"));
        } else if let Some((path, query)) = target.split_once('?') {
            let query = set_param(query, "AWSAccessKeyId", id);
            let query = set_param(
                &query,
                "Expires",
                self.expires.as_deref().unwrap_or_default(),
            );
            *target = format!("{path}?{}", set_param(&query, "Signature", signature));
        }
    }
}

/// What belongs in front of the path, because the bucket is in the host name:
/// `/bucket`, or nothing.
///
/// The host is not signed, so a signature that reaches anyone but S3, or S3 for
/// another bucket, which repeats it in its error, can be used elsewhere. At
/// Amazon the name says which bucket it is. Other hosts are there because
/// `gate.conf` names them, and only they know where the bucket ends.
fn buckets(host: &str) -> Result<Vec<String>, String> {
    if !amazons(host) {
        let ends = host.match_indices('.').map(|(i, _)| i);
        let named = ends.map(|i| format!("/{}", &host[..i]));
        return Ok(std::iter::once(String::new()).chain(named).collect());
    }
    let labels: Vec<&str> = host.split('.').collect();
    let s3 = |l: &&str| *l == "s3" || l.starts_with("s3-");
    match labels.iter().rposition(s3) {
        Some(0) if !somebodys_code(host) => Ok(vec![String::new()]),
        Some(n) if !somebodys_code(host) => Ok(vec![format!("/{}", labels[..n].join("."))]),
        _ => Err(format!(
            "AWS signature version 2 is for S3 only, and {host} is not S3"
        )),
    }
}

pub fn signature(secret: &[u8], text: &str) -> String {
    let k = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let s = b64(hmac::sign(&k, text.as_bytes()).as_ref());
    String::from_utf8_lossy(&s).into_owned()
}

fn text(v: &[u8]) -> String {
    String::from_utf8_lossy(v.trim_ascii()).into_owned()
}
