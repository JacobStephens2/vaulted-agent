//! GraphQL: which call it is stands in the body, so the body has to be read.
//!
//! What a reply can hold is written out in the request, as the names of its
//! fields. A request that asks for a field with a stored or a new credential in
//! it is refused, and so is one that cannot be read for certain.

use std::collections::HashSet;

use super::head::{self, Headers};
use crate::gate::known;

/// The largest body to read. Real queries are a few kilobytes.
pub const LARGEST: usize = 8 << 20;

/// Why the request must not go out, if it must not.
pub fn check(host: &str, target: &str, h: &Headers, body: &[u8]) -> Result<(), String> {
    let unread = |why: &str| {
        Err(format!(
            "this GraphQL request cannot be checked for calls that make or reveal a key: {why}"
        ))
    };
    if head::words(h, "upgrade").iter().any(|u| u == "websocket") {
        return unread("a websocket can carry any call. Send it as a POST");
    }
    if head::words(h, "content-encoding")
        .iter()
        .any(|e| e != "identity")
    {
        return unread("its body is compressed");
    }
    let mut documents = Vec::new();
    let query = target.split_once('?').map_or("", |(_, q)| q);
    if !in_query(query, &mut documents) {
        return unread("its address has a stored query, or one that is not valid text");
    }
    if !body.trim_ascii().is_empty() {
        let json = head::words(h, "content-type")
            .iter()
            .any(|t| t.split(';').next() == Some("application/json"));
        // curl calls JSON a form unless told otherwise, and some services then
        // read it as JSON. As a form it must not have a second meaning.
        if !json && body.iter().any(|b| b"&;".contains(b)) {
            return unread("send it with Content-Type: application/json");
        }
        if !in_body(body, &mut documents) {
            return unread("its body has to be JSON with one \"query\" for each call");
        }
    }
    for d in &documents {
        let Some((changes, fields)) = fields(d) else {
            return unread("the query is not valid GraphQL");
        };
        if let Some(f) = fields.iter().find(|f| shows_a_key(host, f, changes)) {
            return Err(format!(
                "this GraphQL request asks for \"{f}\", which makes or reveals a key that the \
                 agent could then keep"
            ));
        }
    }
    Ok(())
}

/// Collect the documents in the query of an address. False if one is hidden.
fn in_query(query: &str, documents: &mut Vec<String>) -> bool {
    query.split('&').filter(|kv| !kv.is_empty()).all(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let read = |s: &str| crate::gate::conf::unpercent(&s.replace('+', "%20"));
        let (Ok(k), Ok(v)) = (read(k), read(v)) else {
            return false;
        };
        let k = k.to_ascii_lowercase();
        let name = k.split('[').next().unwrap_or_default().trim();
        if name == "query" {
            documents.push(v);
        }
        ![
            "extensions",
            "operations",
            "_json",
            "id",
            "documentid",
            "queryid",
            "hash",
        ]
        .contains(&name)
    })
}

/// Collect the documents of a JSON body: one call, or a list of them.
fn in_body(body: &[u8], documents: &mut Vec<String>) -> bool {
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    // The parser keeps the last of two equal names. Others keep the first.
    if !names_are_unique(body) {
        return false;
    }
    let calls = match json {
        serde_json::Value::Array(calls) => calls,
        one => vec![one],
    };
    calls.iter().all(|call| {
        let Some(call) = call.as_object() else {
            return false;
        };
        let mut queries = call.iter().filter(|(k, _)| k.eq_ignore_ascii_case("query"));
        let (Some((_, q)), None) = (queries.next(), queries.next()) else {
            return false;
        };
        q.as_str().map(|q| documents.push(q.to_string())).is_some()
    })
}

/// Has each call in this valid JSON every name once?
fn names_are_unique(json: &[u8]) -> bool {
    let mut open = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 0;
    while i < json.len() {
        match json[i] {
            c @ (b'{' | b'[') => {
                open.push(c);
                if c == b'{' && !open[..open.len() - 1].contains(&b'{') {
                    seen.clear();
                }
            }
            b'}' | b']' => {
                open.pop();
            }
            b'"' => {
                let from = i;
                i += 1;
                while json.get(i).is_some_and(|&c| c != b'"') {
                    i += if json[i] == b'\\' { 2 } else { 1 };
                }
                let after = json.get(i + 1..).unwrap_or_default().trim_ascii_start();
                let of_a_call = open.iter().filter(|&&c| c == b'{').count() == 1;
                if of_a_call && open.last() == Some(&b'{') && after.starts_with(b":") {
                    let name: Option<String> = json
                        .get(from..=i)
                        .and_then(|n| serde_json::from_slice(n).ok());
                    if !name.is_some_and(|n| seen.insert(n)) {
                        return false;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    true
}

/// The names of all fields a document asks for, without aliases and arguments,
/// and whether it changes anything. `None` if it is not valid.
fn fields(doc: &str) -> Option<(bool, Vec<String>)> {
    let b = doc.trim_start_matches('\u{feff}').as_bytes();
    let mut out = Vec::new();
    let mut changes = false;
    let (mut braces, mut parens) = (0usize, 0usize);
    // What came before: a name, or the sign that decides what the next name is.
    let mut before = String::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => {}
            b'#' => {
                while b.get(i + 1).is_some_and(|c| !b"\r\n".contains(c)) {
                    i += 1;
                }
            }
            b'"' => {
                i = after_string(b, i)?;
                continue;
            }
            b'(' => parens += 1,
            b')' => parens = parens.checked_sub(1)?,
            _ if parens > 0 => {
                if !(c.is_ascii_graphic()) {
                    return None;
                }
            }
            b'{' => {
                braces += 1;
                before = "{".into();
            }
            b'}' => {
                braces = braces.checked_sub(1)?;
                before = "}".into();
            }
            b'.' if b[i..].starts_with(b"...") => {
                i += 2;
                before = "...".into();
            }
            b'@' => before = "@".into(),
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let word = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
                let n = b[i..].iter().take_while(|c| word(c)).count();
                let name = String::from_utf8_lossy(&b[i..i + n]).into_owned();
                i += n;
                let alias = braces > 0 && is_followed_by_colon(&b[i..])?;
                match before.as_str() {
                    // A fragment, the type it is for, or a directive.
                    "..." if name == "on" => before = "on".into(),
                    "..." | "on" | "@" => before = "name".into(),
                    _ if braces == 0 => {
                        changes |= name == "mutation" && matches!(before.as_str(), "" | "}");
                        before = "name".into();
                    }
                    _ if alias => before = "alias".into(),
                    _ => {
                        out.push(name);
                        before = "name".into();
                    }
                }
                continue;
            }
            b':' if before == "alias" => {}
            _ => return None,
        }
        i += 1;
    }
    (braces == 0 && parens == 0).then_some((changes, out))
}

/// Is a colon the next thing after spaces, commas and comments?
fn is_followed_by_colon(b: &[u8]) -> Option<bool> {
    let mut i = 0;
    while let Some(c) = b.get(i) {
        match c {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => i += 1,
            b'#' => i += b[i..].iter().take_while(|c| !b"\r\n".contains(c)).count(),
            c => return Some(*c == b':'),
        }
    }
    // A name inside braces cannot be the last thing.
    None
}

/// Where the string that begins at `i` is over.
fn after_string(b: &[u8], mut i: usize) -> Option<usize> {
    if b[i..].starts_with(b"\"\"\"") {
        i += 3;
        loop {
            let rest = b.get(i..).filter(|r| !r.is_empty())?;
            if rest.starts_with(b"\\\"\"\"") {
                i += 4;
            } else if rest.starts_with(b"\"\"\"") {
                return Some(i + 3);
            } else {
                i += 1;
            }
        }
    }
    i += 1;
    loop {
        match b.get(i)? {
            b'"' => return Some(i + 1),
            b'\r' | b'\n' => return None,
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
}

/// Does the field `name` hold a credential? `changes` is for the names of
/// mutations, which often answer with the new credential itself.
fn shows_a_key(host: &str, name: &str, changes: bool) -> bool {
    let n: String = name.to_ascii_lowercase().replace('_', "");
    if known::GRAPHQL_KEYS
        .iter()
        .any(|(h, names)| (*h == "*" || *h == host) && names.contains(&n.as_str()))
    {
        return true;
    }
    // Says something about a credential, or ends one.
    const ABOUT: &[&str] = &[
        "has",
        "is",
        "can",
        "viewercan",
        "requires",
        "delete",
        "revoke",
        "remove",
        "destroy",
    ];
    if ABOUT.iter().any(|p| n.starts_with(p))
        || n.contains("jobtokenscope")
        || n.ends_with("revoke")
    {
        return false;
    }
    const ENDS: &[&str] = &[
        "token",
        "secret",
        "password",
        "privatekey",
        "secretkey",
        "accesskey",
        "apikey",
        "tokenvalue",
        "secretvalue",
        "tokenheader",
        "recoverycodes",
        "connectionstring",
    ];
    const MAKES: &[&str] = &[
        "token",
        "secret",
        "password",
        "privatekey",
        "accesskey",
        "apikey",
        "credential",
        "recoverycode",
    ];
    ENDS.iter().any(|w| n.ends_with(w)) || changes && MAKES.iter().any(|w| n.contains(w))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(host: &str, doc: &str) -> bool {
        let body = serde_json::json!({ "query": doc }).to_string();
        let h = vec![("Content-Type".to_string(), b"application/json".to_vec())];
        check(host, "/graphql", &h, body.as_bytes()).is_ok()
    }

    #[test]
    fn calls_that_answer_with_a_key_are_refused() {
        for (host, doc) in [
            ("gitlab.com", "mutation { personalAccessTokenCreate(input: {name: \"x\"}) { token } }"),
            ("gitlab.com", "mutation M($i: X!) { runnerCreate(input: $i) { runner { a: ephemeralAuthenticationToken } } }"),
            ("gitlab.com", "{ project(fullPath: \"a/b\") { ciVariables { nodes { key value } } } }"),
            ("api.linear.app", "mutation { apiKeyCreate(input: {}) { success } }"),
            ("api.linear.app", "{ webhooks { nodes { secret } } }"),
            ("backboard.railway.com", "query v { variables(projectId: \"p\") }"),
            ("backboard.railway.com", "mutation { projectTokenCreate(input: {}) }"),
            ("backboard.railway.com", "mutation { sshPublicKeyCreate(input: {}) { id } }"),
            ("backboard.railway.com", "{ bucketS3Credentials(id: 1) { secretAccessKey } }"),
            ("api.expo.dev", "{ app { byId(appId: 1) { environmentVariables { name value } } } }"),
            ("api.wandb.ai", "mutation { generateApiKey(input: {}) { apiKey { name } } }"),
            ("api.newrelic.com", "{ actor { apiAccess { keySearch(query: {}) { keys { key } } } } }"),
            ("api.fly.io", "mutation{createLimitedAccessToken(input:{}){limitedAccessToken{tokenHeader}}}"),
            ("graphql.buildkite.com", "mutation { clusterAgentTokenCreate(input: {}) { clientMutationId } }"),
            ("graphql.buildkite.com", "{ organization(slug: \"a\") { agentTokens { edges { node { token } } } } }"),
            ("api.github.com", "mutation { regenerateVerifiableDomainToken(input: {id: 1}) { verificationToken } }"),
            // Hidden in all the ways the language offers.
            ("api.linear.app", "query a { ...F } fragment F on Query { webhooks { nodes { id:secret } } }"),
            ("api.linear.app", "{ webhooks { nodes { id #\"\n secret #: x\n } } }"),
            ("api.linear.app", "{ a(s: \"\"\" \\\"\"\" \"\"\") { ... on Webhook @include(if: true) { secret } } }"),
            ("api.linear.app", "{ a(s: \"){\\\"\") { secret } }"),
            ("api.linear.app", "query q { id } mutation m { x: apiKeyCreate { ok } }"),
        ] {
            assert!(!ask(host, doc), "{doc}");
        }
    }

    #[test]
    fn ordinary_calls_pass() {
        for (host, doc) in [
            ("api.github.com", "query($owner: String!) { repository(owner: $owner, name: \"token\") { issues(first: 5) { nodes { title number } } } }"),
            ("api.github.com", "mutation { addComment(input: {subjectId: \"a\", body: \"my secret { token }\"}) { clientMutationId } }"),
            ("api.linear.app", "mutation I($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id url } } }"),
            ("api.linear.app", "{ secret: viewer { id } }"),
            ("gitlab.com", "{ currentUser { personalAccessTokens { nodes { name expiresAt } } } }"),
            ("gitlab.com", "mutation { ciJobTokenScopeAddProject(input: {}) { errors } }"),
            ("graphql.buildkite.com", "mutation { agentTokenRevoke(input: {id: 1}) { clientMutationId } }"),
            ("api.fly.io", "{ apps { nodes { name hostname } } }"),
            ("api.expo.dev", "{ app { byId(appId: 1) { environmentVariables { name } } } }"),
            ("api.wandb.ai", "mutation { upsertBucket(input: {}) { bucket { id name } } }"),
        ] {
            assert!(ask(host, doc), "{doc}");
        }
    }

    #[test]
    fn what_cannot_be_read_for_certain_is_refused() {
        let json = vec![("Content-Type".to_string(), b"application/json".to_vec())];
        let bad = |target: &str, h: &Headers, body: &str| {
            assert!(
                check("api.linear.app", target, h, body.as_bytes()).is_err(),
                "{target} {body}"
            );
        };
        for body in [
            "query=mutation{apiKeyCreate{ok}}",
            "{\"extensions\":{\"persistedQuery\":{\"sha256Hash\":\"a\"}}}",
            "{\"query\":\"{a}\",\"query\":\"{b}\"}",
            "{\"query\":\"{a}\",\"\\u0071uery\":\"{b}\"}",
            "{\"query\":\"{a}\",\"Query\":\"{b}\"}",
            "[{\"query\":\"{a}\"},{\"query\":\"{b\"}]",
            "{\"query\":\"{a \u{e9}}\"}",
            "{\"query\":[\"{a}\"]}",
            "\u{1f}\u{8b}",
        ] {
            bad("/graphql", &json, body);
        }
        bad(
            "/graphql",
            &vec![],
            "{\"query\":\"{a}\",\"x\":\"&query={webhooks{secret}}\"}",
        );
        bad("/graphql?query=%7Bwebhooks%7Bsecret%7D%7D", &json, "");
        bad("/graphql?extensions=%7B%7D", &json, "");
        let gz = [
            json.clone(),
            vec![("Content-Encoding".into(), b"gzip".to_vec())],
        ]
        .concat();
        bad("/graphql", &gz, "{\"query\":\"{a}\"}");
        let ws = vec![("Upgrade".to_string(), b"websocket".to_vec())];
        bad("/graphql", &ws, "");

        let good = |h: &Headers, body: &str| {
            assert_eq!(
                check("api.linear.app", "/graphql", h, body.as_bytes()),
                Ok(()),
                "{body}"
            );
        };
        good(&json, "[{\"query\":\"{a}\",\"variables\":{\"query\":1,\"b\":{\"query\":2}}},{\"query\":\"{b}\"}]");
        // As `curl -d` sends it.
        good(&vec![], "{\"query\":\"{a}\"}");
        good(&json, "");
    }
}
