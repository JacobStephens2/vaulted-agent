//! Finds a secret in a reply by its field, while it streams by.
//!
//! Calls that answer with a key are refused by name (`aws::making`), but Amazon
//! adds services faster than any list grows, and some answers hold a secret only
//! now and then. This looks at the answer instead: a field `SecretAccessKey`, or
//! another of the names given, with a value in it, in the forms web services
//! answer in. A document or log line that merely has such text in it is quoted,
//! `\"` in JSON and `&lt;` in XML, and passes.
//!
//! The finding comes with the first character of the value, so nothing has to be
//! held back: what was sent before does no harm.
//!
//! Other companies' keys have no such name, but many begin in a way of their own
//! (`known::fresh_keys`). There it is a JSON field that is named like a key, with
//! a value that begins like one. It is found some characters in, when what was sent
//! is still no use. Text, code and documentation pass: a chat message or a file
//! comes in a field that is not named so, or as a value with more in front.

use std::sync::Arc;

use flate2::Crc;

use super::request::Refusal;

/// What a login is called in any answer, in lower case and without `_` and `-`,
/// as fields are compared. The script that makes the table of calls checks that
/// no call it leaves open has such a field.
pub const NAMES: &[&str] = &[
    "secretaccesskey",
    "accesstoken",
    "bearertoken",
    "refreshtoken",
    "sessiontoken",
];

/// No name that is looked for is longer.
const LONGEST: usize = 64;

type Names = Arc<[&'static str]>;

/// A reply to look into, and what to say if something is found.
#[derive(Clone)]
pub struct Watch {
    pub names: Vec<&'static str>,
    /// Look for keys that begin like this instead, see `known::fresh_keys`.
    pub starts: Option<&'static str>,
    pub refusal: Refusal,
}

/// How deep CBOR may nest. AWS itself allows 32 levels in a document.
const DEEP: usize = 512;

pub struct Catch {
    /// The first bytes, until they tell what it is.
    first: Vec<u8>,
    form: Form,
    names: Names,
}

enum Form {
    Unknown,
    /// Also text of any other kind, and data that is none.
    Json(Json),
    Xml(Xml),
    Cbor(Cbor),
    Events(Events),
    Fresh(Fresh),
}

impl Catch {
    pub fn new(names: impl Into<Names>) -> Self {
        Self {
            first: Vec::new(),
            form: Form::Unknown,
            names: names.into(),
        }
    }

    /// Looks in JSON for keys that begin like one of `starts`.
    pub fn fresh(starts: &'static str) -> Self {
        Self {
            first: Vec::new(),
            names: [].into(),
            form: Form::Fresh(Fresh {
                starts,
                escaped: false,
                escape: Escape::default(),
                text: None,
                last: Vec::new(),
                named: false,
            }),
        }
    }

    /// Is there a key in the reply, now that `data` came too?
    pub fn sees(&mut self, data: &[u8]) -> bool {
        let first;
        let mut data = data;
        if let Form::Unknown = self.form {
            self.first.extend_from_slice(data);
            match form_of(&self.first, &self.names) {
                Some(form) => self.form = form,
                None => return false,
            }
            first = std::mem::take(&mut self.first);
            data = &first;
        }
        match &mut self.form {
            Form::Unknown => false,
            Form::Json(f) => data.iter().any(|&b| f.sees(b)),
            Form::Xml(f) => data.iter().any(|&b| f.sees(b)),
            Form::Cbor(f) => data.iter().any(|&b| f.sees(b)),
            Form::Events(f) => f.sees(data),
            Form::Fresh(f) => data.iter().any(|&b| f.sees(b)),
        }
    }
}

/// What a reply is by how it begins. `None` if there is too little of it.
fn form_of(first: &[u8], names: &Names) -> Option<Form> {
    const MARK: &[u8] = b"\xef\xbb\xbf";
    let text = first.strip_prefix(MARK).unwrap_or(first);
    let start = text.iter().find(|b| !b.is_ascii_whitespace());
    Some(match (first, start?) {
        _ if first.len() < 3 && MARK.starts_with(first) => return None,
        ([0, ..], _) if first.len() < 12 => return None,
        ([0, ..], _) if prelude(first).is_some() => Form::Events(Events::new(names)),
        // A map, or the tag that says it is CBOR. No text begins like this.
        ([0xa0..=0xbf | 0xd9, ..], _) => Form::Cbor(Cbor {
            name: Name::new(names),
            ..Cbor::default()
        }),
        (_, b'<') => Form::Xml(Xml {
            name: Name::new(names),
            at: Tag::Text,
        }),
        _ => Form::Json(Json {
            name: Name::new(names),
            ..Json::default()
        }),
    })
}

/// The name of a field as it is read, and those that are looked for.
#[derive(Default)]
struct Name {
    read: Vec<u8>,
    names: Names,
}

impl Name {
    fn new(names: &Names) -> Self {
        Self {
            read: Vec::with_capacity(LONGEST),
            names: names.clone(),
        }
    }

    /// Can it still become one of them?
    fn takes(&mut self, b: u8) -> bool {
        match b {
            b'_' | b'-' => true,
            _ if b.is_ascii_alphanumeric() && self.read.len() < LONGEST => {
                self.read.push(b.to_ascii_lowercase());
                true
            }
            _ => false,
        }
    }

    fn is_one(&self) -> bool {
        self.names.iter().any(|n| n.as_bytes() == self.read)
    }
}

/// What a value so far says: services that show part of a secret, or none of it,
/// show stars. A password may begin with one.
fn is_secret(b: u8, stars: &mut u8) -> Option<bool> {
    if b != b'*' {
        return Some(true);
    }
    *stars += 1;
    (*stars == 3).then_some(false)
}

/// Undoes `\\u0041` and `\\x41` in a JSON string.
#[derive(Default)]
struct Escape {
    /// Digits still to come, or [`KIND`] behind the backslash.
    left: u8,
    code: u32,
}

const KIND: u8 = 8;

impl Escape {
    /// The next character, if `b` completes one. 0 stands for any that no name
    /// or key has in it.
    fn undo(&mut self, b: u8) -> Option<u8> {
        self.left = match (self.left, b) {
            (0, b'\\') => KIND,
            (0, _) => return Some(b),
            (KIND, b'u' | b'x') => {
                self.code = 0;
                if b == b'u' {
                    4
                } else {
                    2
                }
            }
            (left, _) => {
                let digit = char::from(b).to_digit(16).filter(|_| left != KIND);
                self.code = self.code << 4 | digit.unwrap_or_default();
                if digit.is_none() || left == 1 {
                    self.left = 0;
                    let c = u8::try_from(self.code).ok();
                    return Some(c.filter(|_| digit.is_some()).unwrap_or(0));
                }
                left - 1
            }
        };
        None
    }
}

#[derive(Default)]
struct Json {
    escaped: bool,
    escape: Escape,
    at: At,
    name: Name,
}

#[derive(Default)]
enum At {
    #[default]
    Any,
    Name,
    /// After the name: before the colon, and behind it.
    Colon,
    Value,
    /// In the value, with so many stars before.
    Secret(u8),
}

impl Json {
    fn sees(&mut self, b: u8) -> bool {
        let quote = b == b'"' && !self.escaped;
        self.escaped = b == b'\\' && !self.escaped;
        self.at = match self.at {
            At::Secret(mut stars) if !quote => match is_secret(b, &mut stars) {
                Some(true) => return true,
                Some(false) => At::Any,
                None => At::Secret(stars),
            },
            At::Name if quote && self.name.is_one() => At::Colon,
            At::Colon if b == b':' => At::Value,
            At::Value if quote => At::Secret(0),
            At::Colon if b.is_ascii_whitespace() => At::Colon,
            At::Value if b.is_ascii_whitespace() => At::Value,
            // Any quote may be the one before the name.
            _ if quote => {
                self.name.read.clear();
                self.escape.left = 0;
                At::Name
            }
            At::Name => match self.escape.undo(b) {
                Some(b) if !self.name.takes(b) => At::Any,
                _ => At::Name,
            },
            _ => At::Any,
        };
        false
    }
}

struct Fresh {
    /// How the keys begin, with a space between.
    starts: &'static str,
    escaped: bool,
    escape: Escape,
    /// The start of the string being read, and of the last one.
    text: Option<Vec<u8>>,
    last: Vec<u8>,
    /// The last field is named like a key.
    named: bool,
}

/// So much of a key may go out. The shortest there are have 20 characters.
const PART: usize = 12;

impl Fresh {
    fn sees(&mut self, b: u8) -> bool {
        let quote = b == b'"' && !self.escaped;
        self.escaped = b == b'\\' && !self.escaped;
        match &mut self.text {
            Some(text) if quote => {
                self.last = std::mem::take(text);
                self.text = None;
            }
            Some(text) if text.len() < 64 => {
                let Some(b) = self.escape.undo(b) else {
                    return false;
                };
                text.push(b);
                return self.named && is_fresh(self.starts, text);
            }
            Some(_) => {}
            None if quote => {
                self.escape.left = 0;
                self.text = Some(Vec::new());
            }
            None if b == b':' => self.named = is_key_name(&self.last),
            None => {}
        }
        false
    }
}

fn is_fresh(starts: &str, text: &[u8]) -> bool {
    starts.split(' ').any(|start| {
        let tail = text.strip_prefix(start.as_bytes());
        // One that is shown in part only goes on with dots or stars.
        let word = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
        tail.is_some_and(|t| t.len() > PART && t.iter().all(word))
    })
}

fn is_key_name(name: &[u8]) -> bool {
    let name = String::from_utf8_lossy(name).to_ascii_lowercase();
    let words = ["key", "token", "secret", "value", "passw", "credential"];
    // GitHub puts one that lasts minutes into every reply about a repository.
    words.iter().any(|w| name.contains(w)) && name != "temp_clone_token"
}

struct Xml {
    at: Tag,
    name: Name,
}

enum Tag {
    Text,
    /// In a tag: is it still a name that could be one of them?
    Name(bool),
    /// Behind the name, and whether a `/` came last.
    Rest(bool),
    /// Behind the tag, with so many stars, and whether a `<` came.
    Secret(u8, bool),
}

impl Xml {
    fn sees(&mut self, b: u8) -> bool {
        let space = b.is_ascii_whitespace();
        let begins = match self.at {
            Tag::Text => b'<',
            _ => b':',
        };
        self.at = match self.at {
            // The name begins, or what came before was the namespace.
            Tag::Text | Tag::Name(_) if b == begins => {
                self.name.read.clear();
                Tag::Name(true)
            }
            Tag::Text => Tag::Text,
            Tag::Name(true) if (space || b == b'/') && self.name.is_one() => Tag::Rest(b == b'/'),
            Tag::Name(true) if b == b'>' && self.name.is_one() => Tag::Secret(0, false),
            Tag::Name(_) if b == b'>' => Tag::Text,
            Tag::Name(open) => Tag::Name(open && self.name.takes(b)),
            Tag::Rest(true) if b == b'>' => Tag::Text,
            Tag::Rest(_) if b == b'>' => Tag::Secret(0, false),
            Tag::Rest(_) => Tag::Rest(b == b'/'),
            Tag::Secret(stars, false) if b == b'<' => Tag::Secret(stars, true),
            Tag::Secret(stars, false) if space => Tag::Secret(stars, false),
            Tag::Secret(_, true) if b == b'/' => Tag::Text,
            Tag::Secret(_, true) => return true,
            Tag::Secret(mut stars, _) => match is_secret(b, &mut stars) {
                Some(true) => return true,
                Some(false) => Tag::Text,
                None => Tag::Secret(stars, false),
            },
        };
        false
    }
}

/// Reads the structure, because in CBOR nothing is quoted: a text looks the same
/// wherever it is.
#[derive(Default)]
struct Cbor {
    /// The first byte of an item, and how many bytes of its number are missing.
    head: u8,
    missing: u8,
    number: u64,
    /// What is left of a string.
    skip: u64,
    /// The key being read, or the last one, and whether it can be one of ours.
    name: Name,
    fits: bool,
    in_key: bool,
    /// The next byte belongs to the value, which began with so many stars.
    secret: bool,
    stars: u8,
    open: Vec<Open>,
    /// It is not CBOR, or has ended.
    over: bool,
}

struct Open {
    map: bool,
    /// Items still to come, unless a mark ends them.
    left: Option<u64>,
    /// In a map, the next item is a key.
    key: bool,
}

impl Cbor {
    fn sees(&mut self, b: u8) -> bool {
        if self.over {
            return false;
        }
        if self.skip > 0 {
            if self.secret {
                match is_secret(b, &mut self.stars) {
                    Some(true) => return true,
                    Some(false) => self.secret = false,
                    None => {}
                }
            }
            if self.in_key {
                self.fits &= self.name.takes(b);
            }
            self.skip -= 1;
            if self.skip == 0 {
                self.item_ends();
            }
            return false;
        }
        if self.missing > 0 {
            self.number = self.number << 8 | u64::from(b);
            self.missing -= 1;
            return self.missing == 0 && self.item(Some(self.number));
        }
        self.head = b;
        self.number = 0;
        match b & 31 {
            n @ 0..=23 => self.item(Some(n.into())),
            n @ 24..=27 => {
                self.missing = 1 << (n - 24);
                false
            }
            31 => self.item(None),
            _ => {
                self.over = true;
                false
            }
        }
    }

    /// The head of an item is complete.
    fn item(&mut self, number: Option<u64>) -> bool {
        let kind = self.head >> 5;
        let is_key = self.open.last().is_some_and(|o| o.map && o.key);
        if is_key {
            self.name.read.clear();
            self.fits = true;
        }
        match (kind, number) {
            // The mark that ends a list, a map or a text in pieces.
            (7, None) => {
                self.over = self.open.pop().is_none_or(|o| o.left.is_some());
                self.item_ends();
            }
            (0 | 1 | 7, Some(_)) => self.item_ends(),
            (2 | 3, Some(n)) => {
                self.in_key = is_key;
                self.secret = !is_key && n > 0 && self.key_is_ours();
                self.stars = 0;
                self.skip = n;
                if n == 0 {
                    self.item_ends();
                }
            }
            // A text in pieces is a list of texts.
            (2 | 3, None) => self.begin(false, None),
            (4, n) => self.begin(false, n),
            (5, n) => self.begin(true, n.map(|n| n.saturating_mul(2))),
            // A tag: the item itself follows.
            (6, Some(_)) => {}
            _ => self.over = true,
        }
        false
    }

    fn begin(&mut self, map: bool, left: Option<u64>) {
        self.open.push(Open {
            map,
            left,
            key: true,
        });
        self.over |= self.open.len() > DEEP;
        if left == Some(0) {
            self.open.pop();
            self.item_ends();
        }
    }

    fn item_ends(&mut self) {
        while let Some(o) = self.open.last_mut() {
            o.key = !o.key;
            if let Some(n) = &mut o.left {
                *n -= 1;
                if *n == 0 {
                    self.open.pop();
                    continue;
                }
            }
            return;
        }
        self.over = true;
    }

    /// Is this the value of the last key? Behind a map or list in between, that
    /// was another one, but a text in pieces is one level down.
    fn key_is_ours(&self) -> bool {
        self.fits
            && self.name.is_one()
            && match &self.open[..] {
                [.., m, o] if !o.map => m.map && !m.key && o.left.is_none(),
                [.., o] => o.map,
                [] => false,
            }
    }
}

/// `application/vnd.amazon.eventstream`: messages with a payload each.
struct Events {
    /// The first 12 bytes of a message.
    prelude: Vec<u8>,
    /// Left of the headers, of the payload, and of the checksum after it.
    headers: usize,
    payload: usize,
    sum: usize,
    inner: Box<Catch>,
    over: bool,
}

/// Lengths of the headers and the payload, if the checksum is right.
fn prelude(b: &[u8]) -> Option<(usize, usize)> {
    let n = |at: usize| Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?));
    let mut sum = Crc::new();
    sum.update(b.get(..8)?);
    let (all, headers) = (n(0)? as usize, n(4)? as usize);
    let payload = all.checked_sub(headers.checked_add(16)?)?;
    (n(8)? == sum.sum()).then_some((headers, payload))
}

impl Events {
    fn new(names: &Names) -> Self {
        Self {
            prelude: Vec::new(),
            headers: 0,
            payload: 0,
            sum: 0,
            inner: Box::new(Catch::new(names.clone())),
            over: false,
        }
    }

    fn sees(&mut self, mut data: &[u8]) -> bool {
        while !data.is_empty() && !self.over {
            let mut take = |left: &mut usize| {
                let (now, rest) = data.split_at((*left).min(data.len()));
                *left -= now.len();
                data = rest;
                now
            };
            if self.headers > 0 {
                take(&mut self.headers);
            } else if self.payload > 0 {
                let now = take(&mut self.payload);
                if self.inner.sees(now) {
                    return true;
                }
            } else if self.sum > 0 {
                take(&mut self.sum);
            } else {
                let now = take(&mut (12 - self.prelude.len()));
                self.prelude.extend_from_slice(now);
                if self.prelude.len() == 12 {
                    match prelude(&self.prelude) {
                        Some((headers, payload)) => {
                            (self.headers, self.payload, self.sum) = (headers, payload, 4);
                            *self.inner = Catch::new(self.inner.names.clone());
                        }
                        None => self.over = true,
                    }
                    self.prelude.clear();
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Is it seen, in one piece and in every two and in single bytes?
    fn sees(reply: &[u8]) -> bool {
        let new = || Catch::new([NAMES, &["password"]].concat());
        let whole = new().sees(reply);
        for at in 0..reply.len() {
            let mut c = new();
            let halves = c.sees(&reply[..at]) || c.sees(&reply[at..]);
            assert_eq!(halves, whole, "{at} {}", String::from_utf8_lossy(reply));
        }
        let mut c = new();
        assert_eq!(reply.chunks(1).any(|b| c.sees(b)), whole);
        whole
    }

    fn event(payload: &[u8]) -> Vec<u8> {
        let headers = b"\x0b:event-type\x07\x00\x05Chunk";
        let all = 16 + headers.len() + payload.len();
        let mut m = [
            (all as u32).to_be_bytes(),
            (headers.len() as u32).to_be_bytes(),
        ]
        .concat();
        let sum = |m: &[u8]| {
            let mut c = Crc::new();
            c.update(m);
            c.sum().to_be_bytes()
        };
        m.extend(sum(&m));
        m.extend(headers);
        m.extend(payload);
        m.extend(sum(&m));
        m
    }

    fn text(s: &str) -> Vec<u8> {
        match s.len() {
            n @ 0..=23 => [&[0x60 + n as u8], s.as_bytes()].concat(),
            n => [&[0x78, n as u8], s.as_bytes()].concat(),
        }
    }

    #[test]
    fn a_fresh_key_is_seen_by_how_it_begins() {
        let sees = |starts: &'static str, reply: &str| {
            let whole = Catch::fresh(starts).sees(reply.as_bytes());
            let mut c = Catch::fresh(starts);
            assert_eq!(reply.as_bytes().chunks(1).any(|b| c.sees(b)), whole);
            whole
        };
        let git = "ghs_ github_pat_";
        for reply in [
            r#"{"token":"ghs_0123456789abcdef0123"}"#,
            r#"{"a":"\\","new_key" : { "value" :"github_pat_0123456789abcdef"}}"#,
            r#"{"tokens":["x","ghs_0123456789abcdef"]}"#,
            r#"{"t\u006Fken":"\u0067hs_0123456789abcdef"}"#,
        ] {
            assert!(sees(git, reply), "{reply}");
        }
        for reply in [
            r#"{"body":"ghs_0123456789abcdef0123"}"#,
            r#"{"token":"use ghs_0123456789abcdef0123"}"#,
            r#"{"token":"ghs_0123...cdef and more"}"#,
            r#"{"token":"ghs_************************"}"#,
            r#"{"token":"glpat-0123456789abcdef"}"#,
            r#"{"temp_clone_token":"ghs_0123456789abcdef"}"#,
            r#"{"content":"{\"token\":\"ghs_0123456789abcdef\"}"}"#,
            r#"{"token":"","name":"ghs_0123456789abcdef"}"#,
        ] {
            assert!(!sees(git, reply), "{reply}");
        }
    }

    #[test]
    fn a_secret_key_is_seen_in_every_form() {
        for reply in [
            r#"{"Credentials":{"AccessKeyId":"A","SecretAccessKey":"x"}}"#,
            "\n {\"secret_access_key\" :\r\n \"x\"}",
            r#"{"a":"","b":"\\","secretAccessKey":"x"}"#,
            "data: {\"SECRET-ACCESS-KEY\":\"x\"}\n\n",
            r#"{"secret\u0041ccess\x4bey":"x"}"#,
            r#"{"token":"t","PassWord":"**x"}"#,
            "<R><password>*x</password></R>",
            "<?xml version=\"1.0\"?><R><SecretAccessKey>x</SecretAccessKey></R>",
            "\u{feff}<ns:R><ns:secretAccessKey a=\"/\">\n x</ns:secretAccessKey></ns:R>",
            "<R><SecretAccessKey><![CDATA[x]]></SecretAccessKey></R>",
        ] {
            assert!(sees(reply.as_bytes()), "{reply}");
        }
        let key = text("SecretAccessKey");
        for value in [text("x"), [&[0x7f][..], &text("x"), &[0xff]].concat()] {
            let flat = [&[0xa2][..], &text("A"), &[0x18, 9], &key, &value].concat();
            let deep = [
                &[0xd9, 0xd9, 0xf7, 0xbf][..],
                &text("L"),
                &[0x82, 0xf6, 0xa1],
                &text("d"),
                &[0xfb, 0, 0, 0, 0, 0, 0, 0, 0],
                &text("C"),
                &flat,
                &[0xff],
            ]
            .concat();
            assert!(sees(&flat) && sees(&deep));
            assert!(sees(&[event(b"{}"), event(b""), event(&flat)].concat()));
        }
        let events = [event(b"{\"a\":1}"), event(br#"{"secretAccessKey":"x"}"#)];
        assert!(sees(&events.concat()));
    }

    #[test]
    fn text_about_one_and_empty_fields_pass() {
        for reply in [
            "",
            r#"{"message":"{\"SecretAccessKey\": \"x\"}"}"#,
            r#"{"message":"\\\"SecretAccessKey\\\":\\\"x\\\""}"#,
            r#"{"Name":"SecretAccessKey","Value":"x"}"#,
            r#"{"SecretAccessKey":null,"b":"x"}"#,
            r#"{"SecretAccessKey":"","b":"x"}"#,
            r#"{"SecretAccessKey":"****","b":"x"}"#,
            r#"{"SecretAccessKey":"****WXYZ","password":"","passwords":"x","b":"password"}"#,
            "<R><password>****</password><Any>password</Any></R>",
            r#"{"SecretAccessKey":{"S":"x"}}"#,
            r#"{"SecretAccessKeyId":"x","TheSecretAccessKey":"x"}"#,
            "<R><M>&lt;SecretAccessKey&gt;x&lt;/SecretAccessKey&gt;</M></R>",
            "<R><M>{\"SecretAccessKey\":\"x\"}</M></R>",
            "<R><SecretAccessKey/><SecretAccessKey></SecretAccessKey>x</R>",
            "<R><SecretAccessKeyId>x</SecretAccessKeyId></R>",
        ] {
            assert!(!sees(reply.as_bytes()), "{reply}");
        }
        let key = text("SecretAccessKey");
        let list = [&[0xa1][..], &text("Names"), &[0x82], &key, &text("x")].concat();
        let twice = [&[0xa2][..], &text("a"), &key, &text("b"), &text("x")].concat();
        let quoted = [
            &[0xa1][..],
            &text("m"),
            &text("oSecretAccessKeyax and {\"SecretAccessKey\":\"x\"}"),
        ]
        .concat();
        let map = [&[0xa1][..], &key, &[0xa1], &text("S"), &text("x")].concat();
        let number = [&[0xa1][..], &key, &[0xa1, 1], &text("x")].concat();
        let empty = [&[0xa2][..], &key, &[0x60], &text("b"), &text("x")].concat();
        for reply in [&list, &twice, &quoted, &map, &number, &empty] {
            assert!(!sees(reply), "{reply:x?}");
            assert!(!sees(&event(reply)));
        }
        // Data that only begins like CBOR or like an event stream.
        assert!(!sees(&[0xbf; 600]));
        assert!(!sees(&[0; 40]));
        assert!(!sees(&[&[0x9f; 600][..], b"\xff\x1c"].concat()));
    }
}
