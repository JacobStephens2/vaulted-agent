//! `vectors.json` holds the same requests signed twice, with the stand-ins and
//! with the "real" login, by botocore 1.45 and, for signed chunks, minio-go 7.

use std::collections::HashMap;

use super::*;
use crate::gate::conf::GateConf;
use crate::gate::plan::{plan, Plan};
use crate::secret::SecretValue;

const ID: &str = "ASIA0123456789ABCDEF";
const SECRET: &str = "0123456789abcdef0123456789abcdef01234567";
const TOKEN: &str = "va0123456789abcdef0123456789abcdef01234567";
const REAL: [(&str, &str); 3] = [
    ("AWS_ACCESS_KEY_ID", "ASIAIOSFODNN7EXAMPLE"),
    (
        "AWS_SECRET_ACCESS_KEY",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    ),
    ("AWS_SESSION_TOKEN", "FwoGZXIvYXdzEXAMPLE/+token=="),
];

/// A cluster is one more place: AWS itself stays bound.
const CLUSTER: &str = "0a1b.gr7.us-east-1.eks.amazonaws.com";
const WITH_CLUSTER: &str =
    "bind = AWS_SECRET_ACCESS_KEY = aws://0A1B.gr7.us-east-1.eks.amazonaws.com/my-cluster";

fn planned(secrets: &[(&str, &str)], conf: &GateConf) -> Plan {
    let secrets: HashMap<_, _> = secrets
        .iter()
        .map(|(k, v)| (k.to_string(), SecretValue::new(*v)))
        .collect();
    let mut digits = |n: usize| "0123456789abcdef".chars().cycle().take(n).collect();
    plan(&secrets, &[], &[], conf, &mut digits).unwrap()
}

pub fn ctx(conf: &str) -> Ctx {
    let conf = GateConf::parse(conf).unwrap();
    let p = planned(&REAL, &conf);
    Ctx {
        patterns: p.ring.scrubber(),
        ring: p.ring,
        net: crate::gate::net::Net::new(conf).unwrap(),
        // SAFETY: no arguments, cannot fail.
        agent_uid: unsafe { libc::getuid() },
        local_tls: crate::gate::http::Ca::new()
            .unwrap()
            .local_config()
            .unwrap(),
    }
}

fn https(host: &str) -> Dest {
    Dest {
        scheme: Scheme::Https,
        host: host.into(),
        port: 443,
    }
}

pub struct Req {
    host: String,
    method: String,
    target: String,
    headers: Headers,
    body: Vec<u8>,
}

impl Req {
    fn read(v: &serde_json::Value, side: &str) -> Self {
        let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
        let body = v[side].get("body").unwrap_or(&v["body"]);
        let mut body = text(body);
        for n in [65536, 1024] {
            body = body.replace(&format!("<a*{n}>"), &"a".repeat(n));
        }
        Self {
            host: text(&v["host"]),
            method: text(&v["method"]),
            target: text(&v[side]["target"]),
            headers: v[side]["headers"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), text(v).into_bytes()))
                .collect(),
            body: body.into_bytes(),
        }
    }

    /// As a client sends it.
    pub fn raw(&self) -> Vec<u8> {
        let mut raw = format!("{} {} HTTP/1.1\r\n", self.method, self.target).into_bytes();
        for (k, v) in &self.headers {
            raw.extend([k.as_bytes(), b": ", v, b"\r\n"].concat());
        }
        raw.extend(format!("Content-Length: {}\r\n\r\n", self.body.len()).bytes());
        raw.extend(&self.body);
        raw
    }

    fn sign(&mut self, ctx: &Ctx) -> Result<BodyMode, String> {
        let to = https(&self.host);
        let body = needs_body(&to, &self.target, &self.headers).map(|_| self.body.clone());
        sign(
            ctx,
            &to,
            &self.method,
            &mut self.target,
            &mut self.headers,
            body.as_deref(),
        )
        .map(|s| s.mode)
    }

    /// Target and headers as text, without the optional space in the list.
    fn shown(&self) -> String {
        let mut h: Vec<String> = self
            .headers
            .iter()
            .map(|(k, v)| format!("{k}: {}\n", String::from_utf8_lossy(v).replace(", ", ",")))
            .collect();
        h.sort();
        format!("{}\n{}", self.target, h.concat())
    }
}

fn vectors() -> serde_json::Map<String, serde_json::Value> {
    match serde_json::from_str(include_str!("vectors.json")).unwrap() {
        serde_json::Value::Object(m) => m,
        _ => panic!(),
    }
}

fn vector(name: &str) -> Req {
    Req::read(&vectors()[name], "sent")
}

fn refused(r: &mut Req, ctx: &Ctx) -> String {
    match r.sign(ctx) {
        Ok(_) => panic!("signed: {}", r.shown()),
        Err(e) => e,
    }
}

#[test]
fn a_request_comes_out_as_if_signed_with_the_real_login() {
    let ctx = ctx(WITH_CLUSTER);
    for (name, v) in vectors() {
        let (mut got, want) = (Req::read(&v, "sent"), Req::read(&v, "want"));
        assert!(handles(&ctx, &https(&got.host)));
        let mode = got.sign(&ctx).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(got.shown(), want.shown(), "{name}");
        let BodyMode::Rechunk(first) = mode else {
            assert!(!name.contains("chunks"), "{name}");
            continue;
        };
        let mut signer = Some(first);
        for size in [1000, 7, 1 << 20] {
            let mut s = match signer.take() {
                Some(s) => s,
                None => match Req::read(&v, "sent").sign(&ctx) {
                    Ok(BodyMode::Rechunk(s)) => s,
                    _ => panic!(),
                },
            };
            let mut out = Vec::new();
            for piece in got.body.chunks(size) {
                out.extend(s.push(piece).unwrap());
            }
            out.extend(s.finish().unwrap());
            assert!(out == want.body, "{name} in pieces of {size}");
        }
    }
}

#[test]
fn chunks_that_were_changed_cut_short_or_added_to_are_refused() {
    let ctx = ctx("");
    let mut sent = vector("signed chunks");
    let good = sent.body.clone();
    let run = |body: &[u8]| -> Result<(), String> {
        let mut again = vector("signed chunks");
        let Ok(BodyMode::Rechunk(mut s)) = again.sign(&ctx) else {
            panic!()
        };
        s.push(body)?;
        s.finish().map(|_| ())
    };
    run(&good).unwrap();
    sent.body[200] = b'b';
    assert!(run(&sent.body).unwrap_err().contains("signature is wrong"));
    assert!(run(&good[..good.len() - 90])
        .unwrap_err()
        .contains("ended early"));
    assert!(run(&[&good[..], b"x"].concat())
        .unwrap_err()
        .contains("goes on"));
    assert!(run(b"ffffffff;chunk-signature=0\r\n")
        .unwrap_err()
        .contains("larger"));
    assert!(run(&[b'0'; 300]).unwrap_err().contains("length"));
}

#[test]
fn a_signature_by_anything_but_the_stand_in_is_refused() {
    let ctx = ctx("");
    for name in [
        "JSON service, body hashed",
        "s3 presigned",
        "version 2 presigned",
    ] {
        // Another request than the one that was signed.
        let mut r = vector(name);
        r.target = r.target.replacen('/', "/other", 1);
        assert!(
            refused(&mut r, &ctx).contains("was not made with"),
            "{name}"
        );
    }
    let mut r = vector("JSON service, body hashed");
    r.body.push(b' ');
    refused(&mut r, &ctx);
    let mut r = vector("s3 presigned");
    r.target.push_str("&X-Amz-Date=20260102T030405Z");
    assert!(refused(&mut r, &ctx).contains("twice"));
}

#[test]
fn requests_that_are_not_ours_go_on_untouched() {
    let ctx = ctx("");
    let mut own = vector("JSON service, body hashed");
    let auth = String::from_utf8_lossy(&own.headers[0].1).replace(ID, "ASIAOTHER");
    set_header(&mut own.headers, "authorization", auth);
    own.body.push(b' ');
    let mut public = vector("s3, awkward key");
    public.headers.remove(0);
    for r in [&mut own, &mut public] {
        let before = r.shown();
        assert!(matches!(r.sign(&ctx), Ok(BodyMode::AsIs)));
        assert_eq!(r.shown(), before);
    }
    assert!(!handles(&ctx, &https("api.example.com")));
    assert!(!handles(&ctx, &https("amazonaws.com.evil.example")));
}

#[test]
fn a_cluster_is_left_alone_until_gate_conf_names_it() {
    assert!(!handles(&ctx(""), &https(CLUSTER)));
    assert!(handles(&ctx(WITH_CLUSTER), &https(CLUSTER)));
    assert!(handles(&ctx(""), &https("eks.us-east-1.amazonaws.com")));
}

#[test]
fn a_cluster_token_is_made_anew_in_its_exact_form_only() {
    let ctx_ = ctx(WITH_CLUSTER);
    let token = |r: &Req| -> String {
        let auth = &r.headers.iter().find(|h| h.0 == "Authorization").unwrap().1;
        let b = &auth[b"Bearer k8s-aws-v1.".len()..];
        String::from_utf8(crate::gate::scrub::unb64(b).unwrap()).unwrap()
    };
    let with = |url: &str| {
        let mut r = vector("EKS token");
        let b = String::from_utf8(crate::gate::scrub::b64(url.as_bytes())).unwrap();
        set_header(
            &mut r.headers,
            "authorization",
            format!("Bearer k8s-aws-v1.{b}"),
        );
        r
    };
    let good = token(&vector("EKS token"));
    with(&good).sign(&ctx_).unwrap();
    for (from, to, want) in [
        ("GetCallerIdentity", "AssumeRole", "not one"),
        ("%2Fsts%2F", "%2Fs3%2F", "not one"),
        ("host%3Bx-k8s-aws-id", "host", "not one"),
        ("https://sts.", "https://sts2.", "was not made with"),
        ("X-Amz-Expires=60", "X-Amz-Expires=61", "was not made with"),
    ] {
        assert!(good.contains(from), "{good}");
        let e = refused(&mut with(&good.replace(from, to)), &ctx_);
        assert!(e.contains(want), "{to}: {e}");
    }
    let other = ctx(&WITH_CLUSTER.replace("my-cluster", "other"));
    let e = refused(&mut with(&good), &other);
    assert!(e.contains("for the cluster other"), "{e}");
    // At any other host the token stays a stand-in.
    let mut r = with(&good);
    r.host = "s3.amazonaws.com".into();
    let before = r.shown();
    r.sign(&ctx_).unwrap();
    assert_eq!(r.shown(), before);
}

#[test]
fn a_git_password_is_for_one_repository() {
    let mut r = vector("CodeCommit password");
    r.target = r.target.replace("my-repo", "other");
    assert!(refused(&mut r, &ctx("")).contains("was not made with"));
    let mut r = vector("CodeCommit password");
    r.target = "/v1/repos/my-repo/git-receive-pack".into();
    let before = r.shown();
    r.sign(&ctx("")).unwrap();
    assert_ne!(r.shown(), before);
}

/// Service, host, target, headers, body.
pub type Call<'a> = (&'a str, &'a str, &'a str, &'a [(&'a str, &'a str)], &'a str);

/// Sign a request with the stand-ins, as a client would.
fn signed_by_agent(
    service: &str,
    host: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Req {
    signed("POST", (service, host, target, headers, body))
}

pub fn signed(method: &str, (service, host, target, headers, body): Call) -> Req {
    let mut r = Req {
        host: host.into(),
        method: method.into(),
        target: target.into(),
        headers: headers
            .iter()
            .chain(&[("x-amz-date", "20260102T030405Z"), ("host", host)])
            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
            .collect(),
        body: body.into(),
    };
    let mut names: Vec<String> = r.headers.iter().map(|h| h.0.clone()).collect();
    names.sort();
    let claim = |signature: &str| {
        format!(
            "AWS4-HMAC-SHA256 Credential={ID}/20260102/us-east-1/{service}/aws4_request, \
             SignedHeaders={}, Signature={signature}",
            names.join(";")
        )
        .into_bytes()
    };
    r.headers
        .push(("Authorization".into(), claim(&"0".repeat(64))));
    let c = v4::Claim::read("", &r.headers).unwrap().unwrap();
    let hash = v4::canonical_hash(
        v4::readings().next().unwrap(),
        method,
        target,
        &r.headers,
        &names,
        &v4::sha256(body.as_bytes()),
    )
    .unwrap();
    let signature = c.signature(&c.signing_key(SECRET.as_bytes()), &hash);
    r.headers.last_mut().unwrap().1 = claim(&signature);
    r
}

#[test]
fn a_secret_stand_in_is_never_swapped_into_the_request() {
    // The secret's stand-in where an ID or a token belongs must stay what it is.
    let ctx = ctx("");
    let mut r = signed_by_agent(
        "s3",
        "b.s3.amazonaws.com",
        "/",
        &[("x-amz-security-token", SECRET)],
        "",
    );
    r.sign(&ctx).unwrap();
    assert!(r
        .shown()
        .contains(&format!("x-amz-security-token: {SECRET}")));
    assert!(!r.shown().contains("wJalr"));
    let mut r = vector("s3 presigned");
    r.target = r.target.replace(ID, SECRET);
    r.sign(&ctx).unwrap();
    assert!(!r.shown().contains("wJalr"));
}

#[test]
fn calls_that_answer_with_a_key_are_refused() {
    const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");
    let sts = "sts.us-east-1.amazonaws.com";
    let ssm = "ssm.us-east-1.amazonaws.com";
    let get = [("x-amz-target", "AmazonSSM.GetParameter")];
    let bad: &[Call] = &[
        (
            "iam",
            "iam.amazonaws.com",
            "/",
            &[FORM],
            "Version=1&Action=CreateAccessKey",
        ),
        (
            "iam",
            "iam.amazonaws.com",
            "/",
            &[],
            "%41ction=Create%41ccessKey",
        ),
        (
            "iam",
            "iam.amazonaws.com",
            "/?Action=ListUsers",
            &[],
            "Action=CreateLoginProfile",
        ),
        ("sts", sts, "/", &[FORM], "Action=AssumeRole"),
        ("sts", sts, "/", &[FORM], "Action=GetFederationToken"),
        ("sts", sts, "/", &[FORM], "Action=SomethingNew"),
        (
            "sts",
            sts,
            "/",
            &[("content-type", "multipart/form-data")],
            "?",
        ),
        ("sts", "minio.internal", "/", &[FORM], "Action=AssumeRole"),
        (
            "secretsmanager",
            "secretsmanager.us-east-1.amazonaws.com",
            "/",
            &[("x-amz-target", "secretsmanager.GetSecretValue")],
            "{}",
        ),
        (
            "ssm",
            ssm,
            "/",
            &get,
            r#"{"Name":"a","WithDecryption": true}"#,
        ),
        (
            "ssm",
            ssm,
            "/",
            &get,
            r#"{"WithDecryption":false,"WithDecryption":true}"#,
        ),
        ("ssm", ssm, "/", &get, r#"{"With\u0044ecryption":true}"#),
        ("ssm", ssm, "/", &get, "{\0\"\0"),
        (
            "ecr",
            "api.ecr.us-east-1.amazonaws.com",
            "/",
            &[(
                "x-amz-target",
                "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken",
            )],
            "{}",
        ),
        (
            "codeartifact",
            "codeartifact.us-east-1.amazonaws.com",
            "/v1/authorization-token?domain=d",
            &[],
            "",
        ),
        (
            "lakeformation",
            "lakeformation.us-east-1.amazonaws.com",
            "/GetTemporaryGlueTableCredentials",
            &[],
            "{}",
        ),
        (
            "s3",
            "1.s3-control.us-east-1.amazonaws.com",
            "/v20180820/accessgrantsinstance/dataaccess",
            &[],
            "",
        ),
        (
            "s3express",
            "b--x-s3.s3express-use1-az4.us-east-1.amazonaws.com",
            "/?session",
            &[],
            "",
        ),
    ];
    let conf = "bind = AWS_SECRET_ACCESS_KEY = aws://*.amazonaws.com\n\
                bind = AWS_SECRET_ACCESS_KEY = aws://minio.internal\n";
    let closed = ctx(conf);
    let open = ctx(&format!(
        "{conf}allow_key_making = *.amazonaws.com, minio.internal"
    ));
    for (service, host, target, headers, body) in bad {
        let make = || signed_by_agent(service, host, target, headers, body);
        let e = refused(&mut make(), &closed);
        assert!(e.contains(&format!("allow_key_making = {host}")), "{e}");
        assert!(make().sign(&open).is_ok(), "{target} {body}");
    }
    let good: &[Call] = &[
        ("iam", "iam.amazonaws.com", "/", &[FORM], "Action=ListUsers"),
        ("sts", sts, "/", &[FORM], "Action=GetCallerIdentity"),
        ("ssm", ssm, "/", &get, r#"{"Name":"a"}"#),
        (
            "ssm",
            ssm,
            "/",
            &get,
            r#"{"Name":"a","WithDecryption" : false}"#,
        ),
        // A bucket may be called anything.
        ("s3", "iam.s3.amazonaws.com", "/GetSecretValue", &[], ""),
    ];
    for (service, host, target, headers, body) in good {
        let mut r = signed_by_agent(service, host, target, headers, body);
        r.sign(&closed).unwrap();
    }
}

/// What `makes_key` says to a call nobody signed.
/// `fields=a,b` for a call that is answered if these are empty.
fn told(method: &str, service: &str, host: &str, target: &str, name: &str) -> Option<String> {
    let mut headers = Vec::new();
    if !name.is_empty() {
        headers.push(("X-Amz-Target".into(), format!("Some_2020.{name}").into()));
    }
    match making::makes_key(host, service, method, target, &headers, b"") {
        Err(call) => Some(call),
        Ok(fields) if fields.is_empty() => None,
        Ok(fields) => Some(format!("fields={}", fields.join(","))),
    }
}

#[test]
fn every_call_in_the_table_is_refused_however_it_is_written() {
    let mut rows = 0;
    for (names, calls) in calls::CALLS {
        for (row, name) in calls
            .lines()
            .flat_map(|r| names.split(' ').map(move |n| (r, n)))
        {
            let (row, fields) = match row.split_once(" =") {
                Some((row, fields)) => (row, Some(format!("fields={fields}"))),
                None => (row, None),
            };
            let words: Vec<&str> = row.split(' ').collect();
            let Some(&call) = words.first().filter(|w| !w.is_empty()) else {
                continue;
            };
            rows += 1;
            let host = format!("{name}.us-east-1.amazonaws.com");
            let by_name = |target: &str, name: &str| told("POST", "other", &host, target, name);
            for told in [
                by_name("/", call),
                by_name("/", &call.to_ascii_lowercase()),
                by_name(&format!("/service/X/operation/{call}"), ""),
                by_name(&format!("/service/X/operation/{call}/"), ""),
                by_name(&format!("/?Action={call}"), ""),
            ] {
                let want = fields.as_deref().unwrap_or(call);
                assert!(told.is_some_and(|t| t.eq_ignore_ascii_case(want)), "{row}");
            }
            let [_, method, route] = words[..] else {
                assert_eq!(words.len(), 1, "{row}");
                continue;
            };
            let (path, query) = route.split_once('?').unwrap_or((route, ""));
            let fill = |with: &str| {
                let segments = path.split('/');
                let segments = segments.map(|s| if s.starts_with('{') { with } else { s });
                segments.collect::<Vec<_>>().join("/")
            };
            // An ARN, as a client writes it into a path.
            let arn = fill("arn%3Aaws%3Ax%2Fy");
            let coded = arn.replace('s', "%73").replace('e', "%65");
            let slashes = fill("x").replace('/', "%2F").replacen("%2F", "/", 1);
            for target in [
                format!("{arn}?{query}"),
                format!("{arn}/?a=b&{query}"),
                format!("{coded}?{}", query.replace('o', "%6f")),
                format!("/{arn}//?{query}"),
                format!("/./x/..{arn}?{query}"),
                format!("{}?{query}", arn.to_ascii_uppercase()),
                format!("{slashes}?{query}"),
            ] {
                assert!(
                    told(method, "other", &host, &target, "").is_some(),
                    "{row}: {target}"
                );
                assert_eq!(told(method, "other", "x.amazonaws.com", &target, ""), None);
            }
            let other = vec![("X-HTTP-Method-Override".into(), method.into())];
            let target = format!("{arn}?{query}");
            let got = making::makes_key(&host, name, "PATCH", &target, &other, b"");
            assert!(got.is_err() || fields.is_some(), "{row}");
            assert!(got.is_err() || got.is_ok_and(|f| !f.is_empty()), "{row}");
        }
    }
    assert!(rows > 300, "{rows}");
}

#[test]
fn the_calls_an_attacker_found_are_refused_and_ordinary_ones_are_not() {
    let told = |service: &str, call: &str| {
        let host = format!("{service}.us-east-1.amazonaws.com");
        match call.split_once(' ') {
            Some((method, target)) => told(method, service, &host, target, ""),
            None => told("POST", service, &host, "/", call),
        }
    };
    for (service, call) in [
        ("lakeformation", "POST /GetTemporaryGlueFunctionCredentials"),
        ("deadline", "GET /2023-10-12/farms/f/queues/q/user-roles"),
        ("deadline", "GET /2023-10-12/farms/f/fleets/f/read-roles"),
        ("eks-auth", "POST /clusters/c/assume-role-for-pod-identity"),
        ("sso-oauth", "POST /token?aws_iam=t"),
        ("ssm", "GetAccessToken"),
        ("ssm", "StartSession"),
        ("ec2", "CreateKeyPair"),
        ("license-manager", "GetAccessToken"),
        ("apigateway", "POST /apikeys"),
    ] {
        let told = told(service, call);
        assert!(told.is_some_and(|t| !t.contains('=')), "{service} {call}");
    }
    for (service, call, fields) in [
        ("amplify", "GET /apps", "basicauthcredentials"),
        ("apigateway", "GET /apikeys?includeValues=true", "value"),
        ("cognito-idp", "DescribeUserPoolClient", "clientsecret"),
        ("dataexchange", "GET /v1/jobs/1", "apikey"),
        ("ds", "DescribeDirectories", "sharedsecret"),
    ] {
        assert_eq!(told(service, call), Some(format!("fields={fields}")));
    }
    for (service, call) in [
        ("amplify", "GET /apps/a/branches/b/jobs"),
        ("apigateway", "GET /restapis"),
        ("chime", "POST /channels"),
        ("cognito-idp", "AdminGetUser"),
        ("dynamodb", "GetItem"),
        ("ec2", "DescribeInstances"),
        ("ecs", "DescribeTasks"),
        ("eks", "GET /clusters/c"),
        ("firehose", "PutRecord"),
        ("glue", "GetTables"),
        ("kms", "Decrypt"),
        (
            "lambda",
            "POST /2015-03-31/functions/GetCredentials/invocations",
        ),
        ("logs", "FilterLogEvents"),
        ("medialive", "POST /prod/channels"),
        ("quicksight", "GET /accounts/1/dashboards/d"),
        // The id of a secret, and certificates.
        ("ssm-sap", "POST /get-database"),
        ("rolesanywhere", "GET /subject/s"),
        ("s3", "GET /apikeys"),
    ] {
        assert_eq!(told(service, call), None, "{service} {call}");
    }
}

#[test]
fn a_signature_is_for_the_service_at_that_host() {
    let ctx = ctx("bind = AWS_SECRET_ACCESS_KEY = aws://*.amazonaws.com\n\
                   bind = AWS_SECRET_ACCESS_KEY = aws://*.api.aws\n\
                   bind = AWS_SECRET_ACCESS_KEY = aws://sts.minio.internal\n");
    const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");
    let send = |service: &str, host: &str, body: &str| {
        signed_by_agent(service, host, "/", &[FORM], body).sign(&ctx)
    };
    for host in ["sts.amazonaws.com", "sts-fips.us-gov-west-1.amazonaws.com"] {
        for service in ["s3", "s3express", "s3-outposts", "ec2"] {
            let Err(e) = send(service, host, "Action=GetSessionToken") else {
                panic!("{service} at {host}")
            };
            assert!(e.contains("a service that is not the one"), "{e}");
        }
    }
    for (service, host) in [
        ("sts", "b.s3.us-east-1.amazonaws.com"),
        ("s3", "s3tables.us-east-1.amazonaws.com"),
        ("dynamodb", "secretsmanager.us-east-1.api.aws"),
    ] {
        assert!(send(service, host, "").is_err(), "{service} at {host}");
    }
    for (service, host) in [
        // Buckets with such names, at every kind of S3 host.
        ("s3", "sts.s3.amazonaws.com"),
        ("s3", "iam.s3.us-east-1.amazonaws.com"),
        ("s3", "sts.s3-us-west-2.amazonaws.com"),
        ("s3", "sts.s3.dualstack.us-east-1.amazonaws.com"),
        ("s3", "sts.s3-accelerate.dualstack.amazonaws.com"),
        ("s3", "s3-fips.us-gov-west-1.amazonaws.com"),
        ("s3", "s3.cn-north-1.amazonaws.com.cn"),
        ("s3", "sts-1.s3-accesspoint.us-east-1.amazonaws.com"),
        ("s3", "sts.accesspoint.s3-global.amazonaws.com"),
        ("s3", "1.s3-control.us-east-1.amazonaws.com"),
        ("s3", "sts.bucket.vpce-1a.s3.us-east-1.vpce.amazonaws.com"),
        (
            "s3-outposts",
            "ap-1.op-1.s3-outposts.us-east-1.amazonaws.com",
        ),
        (
            "s3-object-lambda",
            "ap-1.s3-object-lambda.us-east-1.amazonaws.com",
        ),
        (
            "s3express",
            "sts--x-s3.s3express-use1-az4.us-east-1.amazonaws.com",
        ),
        ("s3", "sts.minio.internal"),
        // Names that differ, and hosts that a customer gets.
        ("ses", "email.us-east-1.amazonaws.com"),
        ("sso-oauth", "oidc.us-east-1.amazonaws.com"),
        ("ecr", "api.ecr.us-east-1.amazonaws.com"),
        ("bedrock", "bedrock-runtime.us-east-1.api.aws"),
        (
            "aws-marketplace",
            "metering.marketplace.us-east-1.amazonaws.com",
        ),
        ("execute-api", "abc.execute-api.us-east-1.amazonaws.com"),
        ("execute-api", "participant.connect.us-east-1.amazonaws.com"),
        ("iotdevicegateway", "a1-ats.iot.us-east-1.amazonaws.com"),
        ("neptune-db", "c.cluster-1.us-east-1.neptune.amazonaws.com"),
        ("es", "search-sts-1.us-east-1.es.amazonaws.com"),
        (
            "monitoring",
            "vpce-1.monitoring.us-east-1.vpce.amazonaws.com",
        ),
        ("lambda", "lambda.eusc-de-east-1.amazonaws.eu"),
    ] {
        if let Err(e) = send(service, host, "") {
            panic!("{service} at {host}: {e}");
        }
    }
}

/// All calls there are, as `scripts/aws_key_calls.py --all FILE` lists them.
/// Those meant to be refused or watched are, and no other.
/// `CALLS=FILE cargo test every_call_amazon_describes -- --ignored`
#[test]
#[ignore = "needs a list made from an installed botocore"]
fn every_call_amazon_describes() {
    let all = std::fs::read_to_string(std::env::var("CALLS").unwrap()).unwrap();
    let mut wrong = Vec::new();
    for line in all.lines() {
        let [service, prefix, protocol, call, method, uri, want] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("{line}")
        };
        let host = format!("{prefix}.us-east-1.amazonaws.com");
        assert!(making::fits(&host, service), "{line}");
        // Refused by rules of their own: parameters only where they come
        // decrypted, and a session at the hosts of S3 Express.
        if call.starts_with("GetParameter") || prefix == "iam-toolbox" || prefix == "s3" {
            continue;
        }
        let got = if protocol.starts_with("rest") {
            let uri = uri.replace(['{', '}', '+'], "");
            told(method, service, &host, &uri, "")
        } else {
            told(method, service, &host, "/", call)
        };
        let got_is = match &got {
            Some(got) if got.contains('=') => "watched",
            Some(_) => "refused",
            None => "open",
        };
        if got_is != want {
            wrong.push(format!("{line}: {got:?}"));
        }
    }
    assert!(all.lines().count() > 20_000);
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}

/// A request with a version 2 signature that ends at `expires`.
fn signed_v2(host: &str, target: &str, expires: u64) -> Req {
    let text = format!("GET\n\n\n{expires}\n{target}");
    let signature = v4::encode(v2::signature(SECRET.as_bytes(), &text).as_bytes(), false);
    Req {
        host: host.into(),
        method: "GET".into(),
        target: format!("{target}?AWSAccessKeyId={ID}&Signature={signature}&Expires={expires}"),
        headers: vec![("host".into(), host.into())],
        body: Vec::new(),
    }
}

#[test]
fn a_version_2_signature_goes_only_where_it_says() {
    // It does not cover the host. Whoever sees it can use it at S3, so it must
    // not reach a stranger, nor S3 for another bucket: the error repeats it.
    let ctx = ctx("bind = AWS_SECRET_ACCESS_KEY = aws://*.amazonaws.com\n\
                   bind = AWS_SECRET_ACCESS_KEY = aws://minio.internal\n");
    for host in [
        "abc.execute-api.us-east-1.amazonaws.com",
        "s3.execute-api.us-east-1.amazonaws.com",
        "dynamodb.us-east-1.amazonaws.com",
        "mine.s3.amazonaws.com",
        "mine.s3.dualstack.us-east-1.amazonaws.com",
    ] {
        refused(&mut signed_v2(host, "/victim/x", 1767323105), &ctx);
    }
    for host in [
        "s3.amazonaws.com",
        "s3-eu-west-1.amazonaws.com",
        "s3.eu-west-1.amazonaws.com",
        "minio.internal",
    ] {
        signed_v2(host, "/buck/x", 1767323105).sign(&ctx).unwrap();
    }
}

#[test]
fn no_signature_outlives_the_session_for_long() {
    let ctx = ctx("");
    let now = v4::now();
    let mut r = signed_v2("s3.amazonaws.com", "/buck/x", 4102444800);
    r.sign(&ctx).unwrap();
    let (_, query) = r.target.split_once('?').unwrap();
    let until: u64 = v4::param(query, "Expires")
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();
    assert!((now + 3600..now + 3660).contains(&until), "{until}");

    // Presigned an age ago for an age: what is over already stays over.
    let long = |date: &str, seconds: &str| {
        let query = format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={ID}%2F{}%2Fus-east-1%2Fs3%2F\
             aws4_request&X-Amz-Date={date}&X-Amz-Expires={seconds}&X-Amz-SignedHeaders=host",
            &date[..8]
        );
        let headers = vec![("host".to_string(), b"b.s3.amazonaws.com".to_vec())];
        let mut target = format!("/x?{query}&X-Amz-Signature={}", "0".repeat(64));
        let c = v4::Claim::read(&target[3..], &headers).unwrap().unwrap();
        let how = v4::readings().next().unwrap();
        let signed = ["host".to_string()];
        let hash =
            v4::canonical_hash(how, "GET", &target, &headers, &signed, "UNSIGNED-PAYLOAD").unwrap();
        let signature = c.signature(&c.signing_key(SECRET.as_bytes()), &hash);
        target = format!("/x?{query}&X-Amz-Signature={signature}");
        Req {
            host: "b.s3.amazonaws.com".into(),
            method: "GET".into(),
            target,
            headers,
            body: Vec::new(),
        }
    };
    let mut r = long("20260102T030405Z", "604800000");
    r.sign(&ctx).unwrap();
    let got = v4::param(r.target.split_once('?').unwrap().1, "X-Amz-Expires").unwrap();
    let until = v4::seconds("20260102T030405Z").unwrap() + got.unwrap().parse::<u64>().unwrap();
    assert!((now + 3600..now + 3660).contains(&until), "{until}");

    // One made for later would be good at any time the agent likes.
    let e = refused(&mut long("20990102T030405Z", "60"), &ctx);
    assert!(e.contains("in the future"), "{e}");
    assert_eq!(v4::seconds("20240229T235959Z"), Some(1709251199));
    assert_eq!(v4::seconds("20260102T0304zzZ"), None);
}

#[test]
fn the_body_that_is_checked_is_the_one_that_is_signed() {
    // At an address of the agent's own, a program would take the signature for
    // the other body to STS.
    let host = "abc.execute-api.us-east-1.amazonaws.com";
    let other = v4::sha256(b"Action=AssumeRole&RoleArn=x");
    let form = ("content-type", "application/x-www-form-urlencoded");
    let hash = [form, ("x-amz-content-sha256", other.as_str())];
    let body = "Action=GetCallerIdentity";
    let mut r = signed_by_agent("sts", host, "/", &hash, body);
    // Sign it for the hash in the header.
    let claim = v4::Claim::read("", &r.headers).unwrap().unwrap();
    let how = v4::readings().next().unwrap();
    let text = v4::canonical_hash(how, "POST", "/", &r.headers, &claim.signed, &other).unwrap();
    let signature = claim.signature(&claim.signing_key(SECRET.as_bytes()), &text);
    let auth = String::from_utf8_lossy(&r.headers.last().unwrap().1).into_owned();
    set_header(
        &mut r.headers,
        "authorization",
        auth.replace(&claim.signature, &signature),
    );
    let e = refused(&mut r, &ctx(""));
    assert!(e.contains("another body"), "{e}");
}

#[test]
fn a_session_token_does_not_go_to_somebodys_code() {
    let host = "abc.execute-api.us-east-1.amazonaws.com";
    let make = |h: &[(&str, &str)]| signed_by_agent("execute-api", host, "/x", h, "");
    let token = [("x-amz-security-token", TOKEN)];
    let e = refused(&mut make(&token), &ctx(""));
    assert!(e.contains("session token"), "{e}");
    make(&[]).sign(&ctx("")).unwrap();
    let named = ctx(&format!("bind = AWS_SECRET_ACCESS_KEY = aws://{host}"));
    make(&token).sign(&named).unwrap();
}

#[test]
fn only_steady_headers_are_signed_again() {
    let ctx = ctx("");
    let mut r = signed_by_agent(
        "s3",
        "b.s3.amazonaws.com",
        "/",
        &[("accept-encoding", "identity"), ("content-length", "0")],
        "",
    );
    r.sign(&ctx).unwrap();
    assert!(r
        .shown()
        .contains("SignedHeaders=content-length;host;x-amz-date,"));
}

#[test]
fn what_cannot_be_signed_again_is_said_in_words() {
    let ctx = ctx("");
    let mut r = vector("s3, awkward key");
    r.headers[0].1 = format!("AWS4-ECDSA-P256-SHA256 Credential={ID}/x").into();
    let e = refused(&mut r, &ctx);
    assert!(e.contains("version 4 is supported"), "{e}");
    let (kind, body) = refusal(&r.target, &r.headers, "a <b> & c");
    assert_eq!(kind, "application/xml");
    assert!(body.contains("<Message>vaulted-agent gate: a &lt;b&gt; &amp; c</Message>"));
    let r = vector("JSON service, body hashed");
    let (_, body) = refusal(&r.target, &r.headers, "no");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["message"], "vaulted-agent gate: no");
}

#[test]
fn the_agent_gets_a_working_set_of_variables() {
    let mut secrets = REAL.to_vec();
    secrets.extend([
        ("AWS_REGION", "eu-central-1"),
        ("AWS_DEFAULT_REGION", "s3cr3t-value"),
        ("BACKUP_ACCESS_KEY_ID", "minioadmin"),
        ("BACKUP_SECRET_KEY", "miniosecret"),
    ]);
    let conf = "bind = BACKUP_SECRET_KEY = aws://minio.internal:9000";
    let p = planned(&secrets, &GateConf::parse(conf).unwrap());
    assert_eq!(p.env["AWS_ACCESS_KEY_ID"], ID);
    assert_eq!(p.env["AWS_SECRET_ACCESS_KEY"], SECRET);
    assert_eq!(p.env["AWS_SESSION_TOKEN"], TOKEN);
    assert_eq!(p.env["AWS_REGION"], "eu-central-1");
    assert_ne!(p.env["AWS_DEFAULT_REGION"], "s3cr3t-value");
    assert_eq!(p.env["BACKUP_ACCESS_KEY_ID"], "AKIA0123456789ABCDEF");
    assert_eq!(p.env["AWS_S3_DISABLE_EXPRESS_SESSION_AUTH"], "true");
    let minio = Dest {
        scheme: Scheme::Aws,
        host: "minio.internal".into(),
        port: 9000,
    };
    assert_eq!(
        p.ring
            .fill(&minio, &env::id_slot(), b"AKIA0123456789ABCDEF"),
        b"minioadmin"
    );
    assert_eq!(
        p.ring.unlock(&minio, SECRET.as_bytes()),
        Some(&b"miniosecret"[..])
    );
    // One login does not go to the other's service.
    assert_eq!(
        p.ring.fill(&minio, &env::id_slot(), ID.as_bytes()),
        ID.as_bytes()
    );
    assert!(
        !p.notes.iter().any(|n| n.contains("ACCESS")),
        "{:?}",
        p.notes
    );
}

#[test]
fn only_amazons_own_replies_pass_unread() {
    for host in [
        "b.s3.us-east-1.amazonaws.com",
        "s3.cn-north-1.amazonaws.com.cn",
    ] {
        assert!(is_amazons_own(host), "{host}");
    }
    for host in [
        "x.execute-api.us-east-1.amazonaws.com",
        "x.lambda-url.us-east-1.on.aws",
        "api.corp.example",
        "s3.amazonaws.com.evil.example",
    ] {
        assert!(!is_amazons_own(host), "{host}");
    }
}

const RDS: &str = "db1.x.eu-west-1.rds.amazonaws.com";

#[test]
fn a_database_login_is_made_as_the_aws_tools_make_it() {
    let conf = format!("bind = AWS_SECRET_ACCESS_KEY = postgres://app@{RDS}/shop?iam=eu-west-1");
    let to = GateConf::parse(&conf).unwrap().binds["AWS_SECRET_ACCESS_KEY"][0]
        .dest
        .clone();
    // 2028-02-29T03:04:05Z. The tokens are from botocore 1.45.
    let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_835_406_245);
    let make = |ctx: &Ctx, var| rds::password(ctx, &to, var, "app+ro", "eu-west-1", now);
    let start = format!(
        "{RDS}:5432/?Action=connect&DBUser=app%2Bro&X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Credential=ASIAIOSFODNN7EXAMPLE%2F20280229%2Feu-west-1%2Frds-db%2Faws4_request\
         &X-Amz-Date=20280229T030405Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host"
    );
    let with_token = format!(
        "{start}&X-Amz-Security-Token=FwoGZXIvYXdzEXAMPLE%2F%2Btoken%3D%3D&X-Amz-Signature=\
         3edff46811ef75c93a585896d0699f56c2712bddafce20ea40f2efa1000fb92a"
    );
    let without = format!(
        "{start}&X-Amz-Signature=135ffec0debbc62d948c80bcaee8c54a9bcfb515b3ee51d633d4b37699999c31"
    );
    assert_eq!(make(&ctx(&conf), "AWS_SECRET_ACCESS_KEY"), Ok(with_token));
    let open = format!("{conf}\nopen = AWS_SESSION_TOKEN");
    assert_eq!(make(&ctx(&open), "AWS_SECRET_ACCESS_KEY"), Ok(without));
    let open = format!("{conf}\nopen = AWS_ACCESS_KEY_ID");
    let e = make(&ctx(&open), "AWS_SECRET_ACCESS_KEY").unwrap_err();
    assert!(e.contains("needs AWS_ACCESS_KEY_ID"), "{e}");
    assert!(make(&ctx(&conf), "AWS_ACCESS_KEY_ID").is_err());
}

#[test]
fn a_database_with_aws_logins_is_one_more_place_with_one_listener() {
    let conf = |var: &str, url: &str| GateConf::parse(&format!("bind = {var} = {url}")).unwrap();
    let url = format!("postgres://app@{RDS}/shop?iam=eu-west-1");
    let mut p = planned(&REAL, &conf("AWS_SECRET_ACCESS_KEY", &url));
    assert_eq!(p.locals.len(), 1);
    assert_eq!(p.locals[0].var, "AWS_SECRET_ACCESS_KEY");
    let s3 = Dest {
        scheme: Scheme::Aws,
        ..https("s3.amazonaws.com")
    };
    assert!(p.ring.unlock_var(&s3, "AWS_SECRET_ACCESS_KEY").is_some());
    crate::gate::plan::finish(&mut p, &[4242], &[]);
    let env = |k: &str| p.env[k].as_str();
    assert_eq!(env("PGPASSWORD"), env("AWS_SECRET_ACCESS_KEY"));
    assert_eq!(
        [
            env("PGHOST"),
            env("PGPORT"),
            env("PGUSER"),
            env("PGDATABASE")
        ],
        ["127.0.0.1", "4242", "app", "shop"]
    );

    let secrets = |var: &str| HashMap::from([(var.to_string(), SecretValue::new("k".repeat(40)))]);
    let go = |var: &str, url: &str| {
        plan(&secrets(var), &[], &[], &conf(var, url), &mut |n| {
            "0".repeat(n)
        })
        .map(|p| p.locals.len())
        .map_err(|e| e.to_string())
    };
    for (var, url, want) in [
        (
            "AWS_SECRET_ACCESS_KEY",
            "postgres://app@h/d",
            "not a database password",
        ),
        ("AWS_ACCESS_KEY_ID", "redis://h", "not a database password"),
        (
            "AWS_SECRET_ACCESS_KEY",
            "mysql://app@h/d?iam=eu-west-1",
            "postgres:// only",
        ),
        (
            "AWS_SECRET_ACCESS_KEY",
            "postgres://app@h/d?iam=",
            "a region",
        ),
        (
            "DB_PASSWORD",
            "postgres://app@h/d?iam=eu-west-1",
            "for an AWS secret",
        ),
    ] {
        let e = go(var, url).unwrap_err();
        assert!(e.contains(want), "{e}");
    }
    // Others call a plain password an access key.
    assert_eq!(go("REDIS_ACCESS_KEY", "redis://h"), Ok(1));
    assert_eq!(go("DB_SECRET_KEY", "postgres://app@h/d"), Ok(1));
}
