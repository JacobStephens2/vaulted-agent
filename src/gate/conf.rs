//! `gate.conf`: where each key may go.
//!
//! Read by the gate only, from the machine config directory, which the agent's
//! account must not be able to write (`account::trusted`). A line the gate does
//! not understand is an error with its number, never ignored: a binding that
//! silently fell away would look like a broken key.

use std::collections::HashMap;
use std::net::IpAddr;

use super::core::{Dest, Scheme, Slot};
use super::known;
use crate::conf_file::{ConfFile, Line};
use crate::error::{Error, Result};

/// One place a key may go, as written in `gate.conf`, the built-in table, or
/// derived from a URL that carries its own password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub dest: Dest,
    pub slots: Vec<Slot>,
    /// Login name in the URL, for database, cache and ssh bindings.
    pub user: Option<String>,
    /// Path without the slash: the database name.
    pub path: String,
    /// Query part as written: `sslmode=verify-full`.
    pub query: String,
}

impl Bind {
    /// One option from the query part, decoded.
    pub fn option(&self, name: &str) -> Option<String> {
        self.query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            k.eq_ignore_ascii_case(name).then(|| unpercent(v).ok())?
        })
    }
}

/// A PEM file of roots for the gate's own outgoing TLS.
#[derive(Debug, Clone)]
pub struct Ca {
    pub path: String,
    /// The hosts it may vouch for, from `ca = PATH for HOST, *.HOST`. `None`
    /// for a plain `ca = PATH`: every host but the public services the gate
    /// knows by itself, so that whoever runs a private CA cannot pose as them.
    pub hosts: Option<Vec<String>>,
}

impl Ca {
    fn parse(value: &str) -> std::result::Result<Self, String> {
        let Some((path, hosts)) = value.rsplit_once(" for ") else {
            let path = value.to_string();
            return Ok(Self { path, hosts: None });
        };
        let hosts = words(hosts).map(|h| {
            if h == "*" {
                return Ok(h);
            }
            let bare = |b: &Bind| b.dest.port == 443 && b.user.is_none() && b.path.is_empty();
            match split_url(&format!("https://{h}")) {
                Ok((b, None)) if bare(&b) => Ok(b.dest.host),
                _ => Err(format!("'{h}' is not a host name")),
            }
        });
        let hosts = hosts.collect::<std::result::Result<Vec<_>, _>>()?;
        if hosts.is_empty() {
            return Err("ca expects PATH, or PATH for HOST".into());
        }
        Ok(Self {
            path: path.trim().to_string(),
            hosts: Some(hosts),
        })
    }

    pub fn vouches_for(&self, host: &str) -> bool {
        match &self.hosts {
            Some(list) => list.iter().any(|p| p == "*" || covers(p, host)),
            None => !known::is_public(host),
        }
    }

    /// Is it limited to some hosts? Such a limit cannot be put into the file of
    /// roots that the agent gets.
    pub fn is_limited(&self) -> bool {
        self.hosts
            .as_ref()
            .is_some_and(|l| !l.iter().any(|h| h == "*"))
    }
}

/// Is `host` meant by `pattern`, by the rules for `bind`?
pub fn covers(pattern: &str, host: &str) -> bool {
    let at = |host: &str| Dest {
        scheme: Scheme::Https,
        host: host.into(),
        port: 443,
    };
    at(pattern).covers(&at(host))
}

#[derive(Debug, Clone, Default)]
pub struct GateConf {
    pub binds: HashMap<String, Vec<Bind>>,
    /// Variables that are not secrets and pass through as they are.
    pub open: Vec<String>,
    pub ca: Vec<Ca>,
    /// `host:port` of an HTTP proxy the gate goes out through.
    pub upstream_proxy: Option<String>,
    pub resolve: HashMap<String, IpAddr>,
    /// `known_hosts` lines for ssh bindings.
    pub known_hosts: Vec<String>,
    /// Hosts on which calls that make new keys are let through.
    pub allow_key_making: Vec<String>,
    /// Groups of host names the operator declares to be one database server,
    /// each reached by addresses that no name shows together (a tunnel, a
    /// pooler on another machine, a container address beside its published
    /// port, a replica). A weak password at one locks the gate's logins at all.
    pub same_server: Vec<Vec<String>>,
}

impl GateConf {
    pub fn parse(text: &str) -> Result<Self> {
        let mut c = Self::default();
        let conf = ConfFile::parse(text);
        for line in conf.lines() {
            let (n, key, value) = match line {
                Line::Comment => continue,
                Line::Malformed { lineno } => return Err(bad(lineno, "expected key = value")),
                Line::Entry { lineno, key, value } => (lineno, key, value),
            };
            match key {
                "bind" => {
                    let (var, target) = value
                        .split_once('=')
                        .map(|(a, b)| (a.trim(), b.trim()))
                        .ok_or_else(|| bad(n, "bind expects VAR = https://host"))?;
                    if !crate::validate::validate_var_name(var) {
                        return Err(bad(n, &format!("'{var}' is not a variable name")));
                    }
                    let bind = parse_bind(target).map_err(|m| bad(n, &m))?;
                    c.binds.entry(var.to_string()).or_default().push(bind);
                }
                "open" => c.open.extend(words(value)),
                "ca" => c.ca.push(Ca::parse(value).map_err(|m| bad(n, &m))?),
                "upstream_proxy" => {
                    let hp = value.trim_start_matches("http://").trim_end_matches('/');
                    if hp.contains('/') || !hp.contains(':') {
                        return Err(bad(n, "upstream_proxy expects http://host:port"));
                    }
                    c.upstream_proxy = Some(hp.to_string());
                }
                "resolve" => {
                    let (host, ip) = value
                        .split_once('=')
                        .map(|(a, b)| (a.trim(), b.trim()))
                        .ok_or_else(|| bad(n, "resolve expects host = address"))?;
                    let ip = ip
                        .parse()
                        .map_err(|_| bad(n, &format!("'{ip}' is not an IP address")))?;
                    c.resolve.insert(normal_host(host), ip);
                }
                "same" => {
                    let hosts: Vec<String> = value
                        .split([' ', '\t', ','])
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(normal_host)
                        .collect();
                    if hosts.len() < 2 {
                        return Err(bad(n, "same expects two or more host names"));
                    }
                    c.same_server.push(hosts);
                }
                "known_host" => c.known_hosts.push(value.to_string()),
                "allow_key_making" => {
                    c.allow_key_making
                        .extend(words(value).map(|h| normal_host(&h)));
                }
                _ => return Err(bad(n, &format!("unknown key '{key}'"))),
            }
        }
        Ok(c)
    }

    /// Every place the key of `var` may go: `gate.conf`, else the built-in
    /// table for well-known names. A line in `gate.conf` replaces the built-in
    /// ones for that variable, so a binding can be narrowed.
    pub fn binds_for(&self, var: &str) -> Vec<Bind> {
        match self.binds.get(var) {
            Some(b) => b.clone(),
            None => known::binds(var),
        }
    }

    /// Did the operator declare these two hosts the same server with `same =`?
    pub fn grouped(&self, a: &str, b: &str) -> bool {
        let (a, b) = (normal_host(a), normal_host(b));
        self.same_server
            .iter()
            .any(|g| g.contains(&a) && g.contains(&b))
    }
}

fn words(v: &str) -> impl Iterator<Item = String> + '_ {
    v.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn bad(n: usize, msg: &str) -> Error {
    Error::Message(format!("gate.conf:{n}: {msg}"))
}

/// Lower case, no trailing dot, no brackets around an IPv6 address.
pub fn normal_host(h: &str) -> String {
    h.trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

pub fn is_loopback(host: &str) -> bool {
    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// `scheme://[user@]host[:port][/path][?query] [header:NAME] [query:NAME] [path:/TEXT]`
pub fn parse_bind(target: &str) -> std::result::Result<Bind, String> {
    let mut parts = target.split_whitespace();
    let url = parts.next().unwrap_or_default();
    let (url, password) = split_url(url)?;
    if password.is_some() {
        return Err("a password does not belong in gate.conf".into());
    }
    let mut bind = url;
    for extra in parts {
        let slot = match extra.split_once(':') {
            Some(("header", h)) if !h.is_empty() => Slot::Header(h.to_ascii_lowercase()),
            Some(("query", q)) if !q.is_empty() => Slot::Query(q.to_string()),
            Some(("path", p)) if p.starts_with('/') => Slot::Path(p.to_string()),
            _ => {
                return Err(format!(
                    "'{extra}' is not header:NAME, query:NAME or path:/TEXT-BEFORE-THE-KEY"
                ))
            }
        };
        if bind.dest.scheme != Scheme::Https {
            return Err("header:, query: and path: are for https:// only".into());
        }
        bind.slots.push(slot);
    }
    Ok(bind)
}

/// Split a URL into a binding and the password it carries, if any. The
/// password is percent-decoded.
pub fn split_url(url: &str) -> std::result::Result<(Bind, Option<String>), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "expected scheme://host".to_string())?;
    let (scheme, port) = match scheme.to_ascii_lowercase().as_str() {
        "https" => (Scheme::Https, 443),
        // On loopback too: any local program could be the one listening there.
        "http" => return Err("http:// would send the key unencrypted; use https://".into()),
        "aws" => (Scheme::Aws, 443),
        "postgres" | "postgresql" => (Scheme::Postgres, 5432),
        "mysql" | "mariadb" => (Scheme::Mysql, 3306),
        "redis" | "rediss" => (Scheme::Redis, 6379),
        "ssh" => (Scheme::Ssh, 22),
        other => return Err(format!("'{other}://' is not supported")),
    };
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    // The only scheme that says it in its name instead of an option.
    let query = if url.to_ascii_lowercase().starts_with("rediss:") {
        format!("tls=on&{query}")
    } else {
        query.to_string()
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (user, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (user, password) =
        match user.map(|u| u.split_once(':').map_or((u, None), |(a, b)| (a, Some(b)))) {
            Some((u, p)) => (
                Some(unpercent(u)?).filter(|u| !u.is_empty()),
                p.map(unpercent).transpose()?,
            ),
            None => (None, None),
        };
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, p) = v6.split_once(']').ok_or("unclosed '['")?;
        (h, p.strip_prefix(':'))
    } else {
        hostport
            .split_once(':')
            .map_or((hostport, None), |(h, p)| (h, Some(p)))
    }
    .pipe(|(h, p)| match p {
        Some(p) => p
            .parse::<u16>()
            .map(|p| (normal_host(h), p))
            .map_err(|_| format!("'{p}' is not a port")),
        None => Ok((normal_host(h), port)),
    })?;
    let stars = host.matches('*').count();
    if host.is_empty()
        || stars > 1
        || (stars == 1 && !(host.starts_with("*.") && host.matches('.').count() >= 2))
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_*:".contains(&b))
    {
        return Err(format!("'{host}' is not a host this can bind to"));
    }
    let slots = match scheme {
        Scheme::Https => known::default_slots(),
        _ => vec![Slot::Login],
    };
    Ok((
        Bind {
            dest: Dest { scheme, host, port },
            slots,
            user,
            path: path.to_string(),
            query,
        },
        password,
    ))
}

trait Pipe: Sized {
    fn pipe<T>(self, f: impl FnOnce(Self) -> T) -> T {
        f(self)
    }
}
impl<T> Pipe for T {}

pub fn unpercent(s: &str) -> std::result::Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3).ok_or("bad percent-encoding")?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| "bad percent-encoding")?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "bad percent-encoding".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bind_names_one_place() {
        let c = GateConf::parse(
            "bind = CORP = https://API.corp.example.:8443 header:X-Corp-Key\n\
             bind = DB = postgres://app@db.internal/app?sslmode=verify-full\n\
             open = AWS_REGION, STAGE\nresolve = api.corp.example = 127.0.0.1\n\
             upstream_proxy = http://proxy:3128\n",
        )
        .unwrap();
        let corp = &c.binds["CORP"][0];
        assert_eq!(corp.dest.host, "api.corp.example");
        assert_eq!(corp.dest.port, 8443);
        assert!(corp.slots.contains(&Slot::Header("x-corp-key".into())));
        assert!(corp.slots.contains(&Slot::Header("authorization".into())));
        let db = &c.binds["DB"][0];
        assert_eq!(db.user.as_deref(), Some("app"));
        assert_eq!(
            (db.path.as_str(), db.query.as_str()),
            ("app", "sslmode=verify-full")
        );
        assert_eq!(db.dest.port, 5432);
        assert_eq!(c.open, ["AWS_REGION", "STAGE"]);
        assert_eq!(c.upstream_proxy.as_deref(), Some("proxy:3128"));
    }

    #[test]
    fn unsafe_or_unknown_lines_are_refused_with_their_number() {
        for (line, want) in [
            ("bind = K = http://api.example.com", "use https://"),
            ("bind = K = http://localhost:8080", "use https://"),
            ("bind = K = https://*.com", "not a host"),
            ("bind = K = https://a*b.example.com", "not a host"),
            (
                "bind = K = https://u:pw@h.example",
                "password does not belong",
            ),
            ("bind = K = ftp://h", "not supported"),
            ("bind = K = https://h.example cookie:x", "header:NAME"),
            ("binds = K = https://h.example", "unknown key"),
            ("nonsense", "expected key"),
        ] {
            let e = GateConf::parse(&format!("# first\n{line}\n"))
                .unwrap_err()
                .to_string();
            assert!(
                e.starts_with("gate.conf:2:") && e.contains(want),
                "{line}: {e}"
            );
        }
    }

    #[test]
    fn a_ca_vouches_for_its_own_hosts_only() {
        let c = GateConf::parse(
            "ca = /plain.pem\nca = /db.pem for DB.internal, *.corp.example\nca = /all.pem for *\n",
        )
        .unwrap();
        let who = |host: &str| -> Vec<bool> { c.ca.iter().map(|a| a.vouches_for(host)).collect() };
        assert_eq!(who("db.internal"), [true, true, true]);
        assert_eq!(who("api.corp.example"), [true, true, true]);
        assert_eq!(who("corp.example"), [true, false, true]);
        for public in ["api.openai.com", "github.com", "s3.eu-west-1.amazonaws.com"] {
            assert_eq!(who(public), [false, false, true], "{public}");
        }
        let limited: Vec<bool> = c.ca.iter().map(Ca::is_limited).collect();
        assert_eq!(limited, [false, true, false]);
        for bad in [
            "/x.pem for ,",
            "/x.pem for h/path",
            "/x.pem for *.com",
            "/x for h:1",
        ] {
            assert!(GateConf::parse(&format!("ca = {bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn same_groups_hosts_that_no_address_shows_together() {
        let c = GateConf::parse(
            "same = db.internal TUNNEL.local, pooler.host.\nsame = a.example b.example\n",
        )
        .unwrap();
        // One group, normalized (lower case, no trailing dot), split on spaces
        // or commas.
        assert_eq!(
            c.same_server[0],
            ["db.internal", "tunnel.local", "pooler.host"]
        );
        assert!(c.grouped("db.internal", "pooler.host"));
        assert!(c.grouped("DB.internal.", "tunnel.local"));
        assert!(c.grouped("a.example", "b.example"));
        // Hosts from different lines are not one group.
        assert!(!c.grouped("db.internal", "a.example"));
        // A host not named at all.
        assert!(!c.grouped("db.internal", "other.host"));
        // Fewer than two hosts is refused with the line number.
        let e = GateConf::parse("# x\nsame = only.one\n")
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("gate.conf:2:") && e.contains("two or more"),
            "{e}"
        );
    }

    #[test]
    fn a_url_gives_up_its_password() {
        let (b, p) = split_url("postgres://u%40x:p%2Fw%40d@[::1]:6000/db").unwrap();
        assert_eq!(b.user.as_deref(), Some("u@x"));
        assert_eq!(p.as_deref(), Some("p/w@d"));
        assert_eq!((b.dest.host.as_str(), b.dest.port), ("::1", 6000));
        assert_eq!(split_url("rediss://h/1").unwrap().0.query, "tls=on&");
    }
}
