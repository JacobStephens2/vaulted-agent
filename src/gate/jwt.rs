//! Private keys that programs sign web tokens (JWTs) with: those of Google
//! service accounts and GitHub Apps.
//!
//! The agent gets a private key of its own instead. Where it sends something it
//! signed with that, the gate signs the same text with the real key and sends
//! this one on. If the service answers with an access token, the agent gets a
//! stand-in for it, which works like any other from then on.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use ring::rand::SystemRandom;
use ring::rsa::PublicKeyComponents;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256};
use serde_json::Value;

use super::conf::unpercent;
use super::core::{Dest, Keyring, Scheme, Slot};
use super::known;
use super::plan::stand_in;
use super::scrub::{b64, unb64, Patterns};
use super::serve::hex;
use super::ssh::key::Private;

// Every key made here has the same two primes, and they are no secret. What
// only the agent and the gate know, and what tells two such keys apart, is the
// public exponent. (Finding new primes takes long, and `ring` cannot do it.)
const P: &str = concat!(
    "e2538794aede31a57e810e1328e7453d80d89ea176118ede6f58bb03b4c289a435bddb30f983a641",
    "5c683e1a165fb326663a9a9faae23f4165dfa492c5228fbed3202f0f316f3ee4ad0e618677b70d0c",
    "b181daef3bc494f5090d95bbd14053389517015197afcdee680c4dcb932cd032f814cd1187c40d5b",
    "797d18ebea259de5",
);
const Q: &str = concat!(
    "bdb99e55b479c65d631f05f7b7d11abc0272f8645720fe05bea6fb97392177598e7eb2fb60fe619e",
    "51f09abcc454836ce13665453c3529c0fb33eac668f63e56bc6d8840ed01eec3263995852f5c1381",
    "9b5a66681745d232299168f90d901a39b49e6badd5e7ce35471e903e8ad18ebf4911c8f0047d3e87",
    "b938cdcfcc7c4c8f",
);
const N: &str = concat!(
    "a7bbc571128495b30c7a2fb1bb3fc47067a8c91ab22dd85a18d1f38244e72e2bb86c906edb196b76",
    "92b1c87de07d497a23952104a8bb5fff7051dd3b832e349b441d64662d2fa74d205d7f5354c215b3",
    "d92d56602d00bd037a415237967c886c4d8647358a49d897cdad6b5a3f3d98cb2222c779caa05cc9",
    "c5dc81694f4467beff0bb143b72adbbbf7fb60337f566374e1df88b405a5117373df5e1ec656c90d",
    "162238c1c30e69700d2c19740d74c0d85a78470c0727bf0a2145e50a042d84f76a29dcfaf8db3337",
    "34b55c5c3a3a802e8431e8495b6085285f7a313eb22165638170c57e4981e00b103fc3f7412ca6a6",
    "c1e3e6f8036a58f88c156680eccf2eeb",
);
const PHI: &str = concat!(
    "a7bbc571128495b30c7a2fb1bb3fc47067a8c91ab22dd85a18d1f38244e72e2bb86c906edb196b76",
    "92b1c87de07d497a23952104a8bb5fff7051dd3b832e349b441d64662d2fa74d205d7f5354c215b3",
    "d92d56602d00bd037a415237967c886c4d8647358a49d897cdad6b5a3f3d98cb2222c779caa05cc9",
    "c5dc81694f4467bd5efe8b5953d2e3b9165b4c289e9e037b5e93f1ae3872848f45dfa783d872c80f",
    "51e5aa95688c61905ed3409d32c08a451307472720105607c03255b0d614b6e1da9c25aada6a058f",
    "616d655093275fa03755a6f208561e012cdb3289d350f7f137bb587edbea43e76114e5ed232e47b4",
    "80bd50f677290d15595f7fc5362d4478",
);
const Q_INVERSE: &str = concat!(
    "a00ddb59c559bd9915a362a72e9786e774123d97e532703410ac755981192f16b1f2a71a4c7bb5c1",
    "b754a882ade79defdf41c29129f3e653e828de270df88bf24b25ef7c373385aa7de42b3f0f238192",
    "acc631edac63afdbd8c37f56aca8e45604854107cd51829d6152d446c8995bab71ac6f7ddd49c2af",
    "d27c092aeec3d7f1",
);

/// What the agent gets in place of a variable that holds a private key.
pub struct Hidden {
    pub text: String,
    /// The public exponent of the agent's key.
    pub stand_in: Vec<u8>,
    /// The real key alone, as PEM.
    pub key: String,
}

const SERVICE_ACCOUNT: &[&str] = &[
    "type",
    "project_id",
    "private_key_id",
    "client_email",
    "client_id",
    "auth_uri",
    "auth_provider_x509_cert_url",
    "client_x509_cert_url",
    "universe_domain",
];

/// Is this the key file of a Google service account, as it is or in base64?
pub fn service_account(value: &str, random: &mut dyn FnMut(usize) -> String) -> Option<Hidden> {
    let (text, encoded) = opened(value, "service_account")?;
    let old: Value = serde_json::from_str(&text).ok()?;
    let token_uri = old["token_uri"].as_str()?;
    let known = [GOOGLE_TOKENS, "https://accounts.google.com/o/oauth2/token"];
    if old["type"] != "service_account" || !known.contains(&token_uri) {
        return None;
    }
    let mut h = private_key(old["private_key"].as_str()?, random)?;
    let mut new: serde_json::Map<String, Value> = SERVICE_ACCOUNT
        .iter()
        .filter_map(|k| Some((k.to_string(), old.get(k)?.clone())))
        .collect();
    new.insert("token_uri".into(), GOOGLE_TOKENS.into());
    new.insert("private_key".into(), h.text.into());
    h.text = closed(Value::Object(new).to_string(), encoded);
    Some(h)
}

const GOOGLE_TOKENS: &str = "https://oauth2.googleapis.com/token";

/// Is this an RSA private key, as it is or in base64? The agent's own comes in
/// the same form.
pub fn private_key(value: &str, random: &mut dyn FnMut(usize) -> String) -> Option<Hidden> {
    let (key, encoded) = opened(value, "PRIVATE KEY-----")?;
    let is_rsa = matches!(Private::read(&key), Ok(Private::Rsa(_)));
    if !is_rsa || !key.trim_start().starts_with("-----BEGIN ") {
        return None;
    }
    let (e, der) = loop {
        // Some programs take no exponent of more than 31 bits.
        let e = u32::from_str_radix(&random(8), 16).ok()? >> 1 | 1 << 30 | 1;
        if let Some(der) = pkcs1(e) {
            break (e, der);
        }
    };
    let (label, der) = if key.contains("BEGIN RSA PRIVATE KEY") {
        ("RSA PRIVATE KEY", der)
    } else {
        let rsa = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0];
        let parts = [number(&[0]), tagged(0x30, &rsa), tagged(4, &der)];
        ("PRIVATE KEY", tagged(0x30, &parts.concat()))
    };
    let body = String::from_utf8(b64(&der)).ok()?;
    let mut text = format!("-----BEGIN {label}-----\n");
    for (i, c) in body.chars().enumerate() {
        if i > 0 && i % 64 == 0 {
            text.push('\n');
        }
        text.push(c);
    }
    text += &format!("\n-----END {label}-----\n");
    if key.contains("\\n") {
        text = text.replace('\n', "\\n");
    }
    Some(Hidden {
        text: closed(text, encoded),
        stand_in: e.to_be_bytes().to_vec(),
        key,
    })
}

/// `value`, which has `mark` in it, and whether it had to be decoded.
fn opened(value: &str, mark: &str) -> Option<(String, bool)> {
    if value.contains(mark) {
        return Some((value.to_string(), false));
    }
    let bytes: Vec<u8> = value.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let text = String::from_utf8(unb64(&bytes)?).ok()?;
    text.contains(mark).then_some((text, true))
}

fn closed(text: String, encoded: bool) -> String {
    if encoded {
        String::from_utf8_lossy(&b64(text.as_bytes())).into_owned()
    } else {
        text
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    let digit = |c: &u8| (*c as char).to_digit(16).unwrap_or(0) as u8;
    let pairs = hex.as_bytes().chunks(2);
    pairs
        .map(|p| p.iter().fold(0, |n, c| n << 4 | digit(c)))
        .collect()
}

/// The agent's private key with the public exponent `e`, unless there is none.
fn pkcs1(e: u32) -> Option<Vec<u8>> {
    let less_one = |prime: &str| {
        let mut p = bytes(prime);
        *p.last_mut()? -= 1; // It is odd.
        Some(p)
    };
    let parts = [
        number(&[0]),
        number(&bytes(N)),
        number(&e.to_be_bytes()),
        number(&inverse(e, &bytes(PHI))?),
        number(&bytes(P)),
        number(&bytes(Q)),
        number(&inverse(e, &less_one(P)?)?),
        number(&inverse(e, &less_one(Q)?)?),
        number(&bytes(Q_INVERSE)),
    ];
    Some(tagged(0x30, &parts.concat()))
}

/// The number that gives 1 when multiplied by `e`, modulo `m`.
fn inverse(e: u32, m: &[u8]) -> Option<Vec<u8>> {
    let e = u64::from(e);
    let rest = m.iter().fold(0, |r, b| (r << 8 | u64::from(*b)) % e);
    // Euclid's algorithm; `x` times `rest` is `a`, modulo `e`.
    let (mut a, mut b, mut x, mut y) = (e as i64, rest as i64, 0, 1);
    while b != 0 {
        let q = a / b;
        (a, b) = (b, a - q * b);
        (x, y) = (y, x - q * y);
    }
    if a != 1 {
        return None;
    }
    // With this factor, `m` times it plus 1 can be divided by `e`.
    let factor = (-x).rem_euclid(e as i64) as u64;
    let mut n = vec![0; m.len() + 4];
    let mut carry = 1;
    for (i, out) in n.iter_mut().enumerate().rev() {
        let digit = i.checked_sub(4).map_or(0, |i| u64::from(m[i]));
        let t = digit * factor + carry;
        *out = t as u8;
        carry = t >> 8;
    }
    let mut rest = 0;
    for b in &mut n {
        let t = rest << 8 | u64::from(*b);
        *b = (t / e) as u8;
        rest = t % e;
    }
    Some(n)
}

/// One element of DER.
fn tagged(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let length = match n {
        0..=0x7f => vec![n as u8],
        0x80..=0xff => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    };
    [&[tag], &length[..], content].concat()
}

/// A whole number in DER, whose first bit is the sign.
fn number(n: &[u8]) -> Vec<u8> {
    let zeros = n.iter().take_while(|b| **b == 0).count();
    let n = &n[zeros.min(n.len() - 1)..];
    let sign: &[u8] = if n[0] < 0x80 { &[] } else { &[0] };
    tagged(2, &[sign, n].concat())
}

fn plain_bytes(part: &str) -> Option<Vec<u8>> {
    unb64(part.replace('-', "+").replace('_', "/").as_bytes())
}

/// The JSON object in one part of a token.
fn read(part: &str) -> Option<Value> {
    let v: Value = serde_json::from_slice(&plain_bytes(part)?).ok()?;
    v.is_object().then_some(v)
}

/// Google takes an hour at most and GitHub ten minutes, but a signature that
/// gets out must not depend on that. The rest is for clocks that disagree.
const LONGEST: f64 = 3600.0 + 300.0;

fn now() -> f64 {
    let t = SystemTime::now().duration_since(UNIX_EPOCH);
    t.map_or(0.0, |t| t.as_secs_f64())
}

/// The same token as `jwt`, signed with the real key, if `jwt` is signed with
/// the agent's key for one that may be used at `to`.
fn sign_again(ring: &Keyring, to: &Dest, jwt: &str) -> Option<String> {
    let (text, signature) = jwt.rsplit_once('.')?;
    let (head, claims) = text.split_once('.')?;
    let ends = read(claims)?["exp"].as_f64()?;
    if read(head)?["alg"] != "RS256" || ends > now() + LONGEST {
        return None;
    }
    let (n, signature) = (bytes(N), plain_bytes(signature)?);
    let stand_in = ring.stand_ins(to).find(|e| {
        let own = PublicKeyComponents { n: &n[..], e };
        let how = &RSA_PKCS1_2048_8192_SHA256;
        own.verify(how, text.as_bytes(), &signature).is_ok()
    })?;
    let key = std::str::from_utf8(ring.unlock(to, stand_in)?).ok()?;
    let Ok(Private::Rsa(key)) = Private::read(key) else {
        return None;
    };
    let mut signed = vec![0; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        text.as_bytes(),
        &mut signed,
    )
    .ok()?;
    let signed = String::from_utf8(b64(&signed)).ok()?;
    let signed = signed.replace('+', "-").replace('/', "_");
    Some(format!("{text}.{}", signed.trim_end_matches('=')))
}

/// The token in a login header, and the same one signed with the real key.
pub fn in_header(ring: &Keyring, to: &Dest, value: &[u8]) -> Option<(String, String)> {
    let jwt = std::str::from_utf8(value).ok()?.split_once(' ')?.1.trim();
    Some((jwt.into(), sign_again(ring, to, jwt)?))
}

/// A call that answers with an access token.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Call {
    Google,
    GitHub,
}

/// Is this such a call, at a service the gate holds a private key for?
pub fn call(ring: &Keyring, to: &Dest, method: &str, target: &str) -> Option<Call> {
    if method != "POST" || to.scheme != Scheme::Https || ring.stand_ins(to).next().is_none() {
        return None;
    }
    if to.host == "oauth2.googleapis.com" {
        return (target == "/token").then_some(Call::Google);
    }
    let id = target
        .strip_prefix("/api/v3")
        .unwrap_or(target)
        .strip_prefix("/app/installations/")?
        .strip_suffix("/access_tokens")?;
    let number = !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit());
    number.then_some(Call::GitHub)
}

/// The body of Google's call with the token in it signed again, and that token.
pub fn google_body(ring: &Keyring, to: &Dest, body: &[u8]) -> Result<(String, String), String> {
    let no = || "only a token signed with the private key of this session can be exchanged";
    let form = std::str::from_utf8(body).map_err(|_| no())?;
    let field = |name: &str| {
        let mut all = form.split('&').filter_map(|kv| kv.split_once('='));
        let (_, v) = all.find(|(k, _)| *k == name)?;
        unpercent(&v.replace('+', "%20")).ok()
    };
    let grant = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    let jwt = field("assertion").filter(|_| field("grant_type").as_deref() == Some(grant));
    let jwt = jwt.and_then(|j| sign_again(ring, to, &j)).ok_or_else(no)?;
    let grant = grant.replace(':', "%3A");
    Ok((format!("grant_type={grant}&assertion={jwt}"), jwt))
}

/// Does this token ask Google for one that proves who sent it, to whom it names?
pub fn asks_for_id(jwt: &str) -> bool {
    let claims = jwt.split('.').nth(1).and_then(read);
    claims.is_some_and(|c| !c["target_audience"].is_null())
}

/// The keyring with what has been added since the session began. It does not
/// change; a new one takes its place.
pub struct Live {
    pub ring: Keyring,
    pub patterns: Patterns,
}

/// A stand-in and a key with an end.
struct Lent {
    stand_in: String,
    key: String,
    dests: Vec<Dest>,
}

/// Everything the web proxy can fill in: the keys of the session, and what was
/// made with them.
pub struct Tokens {
    first: Keyring,
    now: Mutex<Now>,
}

struct Now {
    /// Tokens signed here. Each serves for one call or a few.
    signed: Vec<Lent>,
    /// Access tokens that services gave.
    given: Vec<Lent>,
    live: Arc<Live>,
}

/// How many signed tokens to know, beside the one a request has in it.
const SIGNED: usize = 2;
/// How many bytes of access tokens to know. The older ones go first, and whoever
/// still has the stand-in of one is told by the service to get a new one.
const GIVEN: usize = 8 * 1024;

impl Tokens {
    pub fn new(ring: &Keyring) -> Self {
        let live = Arc::new(Live {
            patterns: ring.web_scrubber(),
            ring: ring.clone(),
        });
        Self {
            first: ring.clone(),
            now: Mutex::new(Now {
                signed: Vec::new(),
                given: Vec::new(),
                live,
            }),
        }
    }

    pub fn live(&self) -> Arc<Live> {
        let now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        now.live.clone()
    }

    /// Returns the keyring with `new` in it, which a later one may not have.
    fn add(&self, list: fn(&mut Now) -> &mut Vec<Lent>, new: Lent) -> Arc<Live> {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        list(&mut now).push(new);
        let extra = now.signed.len().saturating_sub(SIGNED);
        now.signed.drain(..extra);
        while now.given.len() > 1 && now.given.iter().map(|t| t.key.len()).sum::<usize>() > GIVEN {
            now.given.remove(0);
        }
        let mut ring = self.first.clone();
        for t in now.signed.iter().chain(&now.given) {
            let (stand_in, key) = (t.stand_in.clone().into(), t.key.clone().into());
            ring.add("", stand_in, key, t.dests.clone(), known::default_slots());
        }
        now.live = Arc::new(Live {
            patterns: ring.web_scrubber(),
            ring,
        });
        now.live.clone()
    }

    /// If `value`, a login header for `to`, has a token signed with the agent's
    /// key, sign it with the real one. Returns the keyring that can fill it in.
    pub fn sign(&self, live: &Live, to: &Dest, value: &[u8]) -> Option<Arc<Live>> {
        let slot = Slot::Header("authorization".into());
        if live.ring.stand_ins(to).next().is_none() || live.ring.fill(to, &slot, value) != value {
            return None;
        }
        let (stand_in, key) = in_header(&live.ring, to, value)?;
        let lent = Lent {
            stand_in,
            key,
            dests: vec![to.clone()],
        };
        Some(self.add(|n| &mut n.signed, lent))
    }

    /// The answer of `to` to a [`Call`], with stand-ins for the tokens in it.
    /// `sent` is the signed token that went there.
    pub fn receive(&self, call: Call, to: &Dest, sent: &str, body: &[u8]) -> Vec<u8> {
        let mut answer: Value = serde_json::from_slice(body).unwrap_or_default();
        let mut found = false;
        for name in ["access_token", "id_token", "refresh_token", "token"] {
            let Some(token) = answer.get(name).and_then(Value::as_str).map(str::to_string) else {
                continue;
            };
            let own = stand_in(&token, &mut hex);
            answer[name] = own.clone().into();
            found = true;
            let lent = Lent {
                stand_in: own,
                key: token,
                dests: dests(call, to),
            };
            self.add(|n| &mut n.given, lent);
        }
        let failed = ["error", "message"].iter().any(|k| answer.get(k).is_some());
        let mut out = if found {
            answer.to_string().into_bytes()
        } else if failed {
            body.to_vec()
        } else {
            let why = "vaulted-agent gate: the service sent something other than a token";
            serde_json::json!({ "error": why, "message": why })
                .to_string()
                .into_bytes()
        };
        self.live().patterns.mask_all(&mut out);
        Patterns::new([sent.as_bytes()].into_iter()).mask_all(&mut out);
        out
    }
}

/// Where the access tokens of a service may go.
fn dests(call: Call, to: &Dest) -> Vec<Dest> {
    let at = |host: &str| Dest {
        host: host.into(),
        ..to.clone()
    };
    match call {
        Call::Google => vec![at("*.googleapis.com")],
        Call::GitHub if to.host == "api.github.com" => known::binds("GITHUB_TOKEN")
            .into_iter()
            .map(|b| b.dest)
            .collect(),
        Call::GitHub => vec![to.clone()],
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const REAL: &str = include_str!("ssh/testdata/rsa-pkcs1");

    pub fn at(host: &str) -> Dest {
        Dest {
            scheme: Scheme::Https,
            host: host.into(),
            port: 443,
        }
    }

    fn sign(pem: &str, text: &str) -> Vec<u8> {
        let Ok(Private::Rsa(k)) = Private::read(pem) else {
            panic!("{pem}");
        };
        let mut s = vec![0; k.public().modulus_len()];
        let random = SystemRandom::new();
        k.sign(&RSA_PKCS1_SHA256, &random, text.as_bytes(), &mut s)
            .unwrap();
        s
    }

    fn url(b: &[u8]) -> String {
        let s = String::from_utf8(b64(b)).unwrap();
        s.replace('+', "-").replace('/', "_").replace('=', "")
    }

    /// What a program does with the private key it has.
    pub fn token(pem: &str, claims: &str) -> String {
        let text = format!("{}.{}", url(br#"{"alg":"RS256"}"#), url(claims.as_bytes()));
        format!("{text}.{}", url(&sign(pem, &text)))
    }

    /// The real key bound to `to`, and the agent's.
    pub fn held(ring: &mut Keyring, to: Dest) -> String {
        let h = private_key(REAL, &mut hex).unwrap();
        ring.add("KEY", h.stand_in, h.key.into(), vec![to], vec![Slot::Login]);
        h.text
    }

    fn account(real: &str) -> String {
        serde_json::json!({
            "type": "service_account", "private_key": real, "token_uri": GOOGLE_TOKENS,
            "client_email": "a@p.example", "more": "not known, so it may be secret",
        })
        .to_string()
    }

    #[test]
    fn the_agent_gets_a_working_key_of_its_own_in_the_same_form() {
        let new = |v: &str| private_key(v, &mut hex).unwrap();
        let a = new(REAL);
        assert!(a.text.starts_with("-----BEGIN RSA PRIVATE KEY-----\n"));
        assert_ne!(a.text, new(REAL).text);
        let shared = |l: &&str| l.len() == 64 && REAL.contains(*l);
        assert_eq!(a.text.lines().find(shared), None);
        for _ in 0..20 {
            sign(&new(REAL).text, "x"); // `ring` checks that its parts agree.
        }
        let escaped = new(&REAL.replace('\n', "\\n")).text;
        assert!(!escaped.contains('\n') && escaped.contains("-----\\n"));
        let coded = new(&String::from_utf8(b64(REAL.as_bytes())).unwrap()).text;
        assert!(unb64(coded.as_bytes())
            .unwrap()
            .starts_with(b"-----BEGIN RSA"));
        for other in ["", "x", include_str!("ssh/testdata/ed25519-pkcs8")] {
            assert!(private_key(other, &mut hex).is_none());
        }

        let h = service_account(&account(REAL), &mut hex).unwrap();
        let v: Value = serde_json::from_str(&h.text).unwrap();
        assert_eq!(v["client_email"], "a@p.example");
        assert!(v.get("more").is_none());
        let other = account(REAL).replace("oauth2.googleapis.com", "evil.example");
        assert!(service_account(&other, &mut hex).is_none());
    }

    #[test]
    fn only_what_the_agents_key_signed_is_signed_again_and_only_for_its_service() {
        let (mut ring, to) = (Keyring::default(), at("api.github.com"));
        let own = held(&mut ring, to.clone());
        let ends = |after: f64| format!(r#"{{"iss":"7","exp":{}}}"#, (now() + after) as u64);
        let soon = ends(3600.0);
        let ours = token(&own, &soon);
        assert_eq!(sign_again(&ring, &to, &ours), Some(token(REAL, &soon)));
        assert_eq!(sign_again(&ring, &at("evil.example"), &ours), None);
        let another = private_key(REAL, &mut hex).unwrap().text;
        let (text, _) = ours.rsplit_once('.').unwrap();
        for bad in [
            token(&another, &soon),
            token(&own, r#"{"iss":"7"}"#),
            token(&own, r#"{"iss":"7","exp":"9999999999"}"#),
            token(&own, &ends(7200.0)),
            token(&own, "not a claim"),
            ours.replacen("ey", "eY", 1),
            format!("{text}."),
            text.to_string(),
        ] {
            assert_eq!(sign_again(&ring, &to, &bad), None, "{bad}");
        }
    }

    #[test]
    fn an_access_token_stays_here_and_its_stand_in_works() {
        let to = at("oauth2.googleapis.com");
        let mut ring = Keyring::default();
        let own = held(&mut ring, at("*.googleapis.com"));
        assert_eq!(call(&ring, &to, "POST", "/token"), Some(Call::Google));
        assert_eq!(call(&ring, &to, "POST", "/revoke"), None);
        assert_eq!(call(&ring, &at("other.example"), "POST", "/token"), None);

        let soon = format!(r#"{{"exp":{}}}"#, now() as u64 + 3600);
        let grant = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer";
        let form = format!("assertion={}&{grant}", token(&own, &soon));
        let (form, sent) = google_body(&ring, &to, form.as_bytes()).unwrap();
        assert_eq!(sent, token(REAL, &soon));
        assert!(form.ends_with(&sent) && !asks_for_id(&sent));
        assert!(asks_for_id(&token(&own, r#"{"target_audience":"x"}"#)));
        let stolen = "grant_type=refresh_token&refresh_token=x";
        assert!(google_body(&ring, &to, stolen.as_bytes()).is_err());

        let real = format!("ya29.{}", hex(100));
        let tokens = Tokens::new(&ring);
        let answer = format!(r#"{{"access_token":"{real}","note":"{real} {sent}"}}"#);
        let told = tokens.receive(Call::Google, &to, &sent, answer.as_bytes());
        let told: Value = serde_json::from_slice(&told).unwrap();
        let (own, note) = (&told["access_token"], told["note"].as_str().unwrap());
        assert!(!note.contains(&real[10..40]) && !note.contains(&sent[sent.len() - 30..]));
        let own = own.as_str().unwrap().as_bytes();
        let slot = Slot::Header("authorization".into());
        let fill = |host| tokens.live().ring.fill(&at(host), &slot, own);
        assert_eq!(fill("storage.googleapis.com"), real.as_bytes());
        assert_eq!(fill("api.github.com"), own);

        // An answer of another form is not passed on, an error is.
        for (answer, passes) in [
            (r#"{"accessToken":"x9"}"#, false),
            ("x9", false),
            (r#"{"error":"x9"}"#, true),
        ] {
            let told = tokens.receive(Call::Google, &to, "", answer.as_bytes());
            assert_eq!(String::from_utf8(told).unwrap().contains("x9"), passes);
        }
        for _ in 0..3 {
            let answer = format!(r#"{{"token":"{}"}}"#, hex(GIVEN / 2 - 1));
            tokens.receive(Call::GitHub, &to, "", answer.as_bytes());
        }
        assert_eq!(tokens.now.lock().unwrap().given.len(), 2);
    }
}
