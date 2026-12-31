//! Secrets in, keyring and child environment out. No sockets: a database
//! binding is returned as a [`Local`] for `serve` to open, and the port it gets
//! is filled into the environment afterwards.

use std::collections::{BTreeMap, HashMap};

use super::aws;
use super::conf::{split_url, Bind, GateConf};
use super::core::{Keyring, Scheme, Slot};
use super::known;
use super::scrub::{secret_part, BYTES};
use super::{jwt, url, Ctx};
use crate::error::{Error, Result};
use crate::secret::SecretValue;

/// A listener the session needs, and the variables that must name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    pub var: String,
    pub bind: Bind,
    pub stand_in: String,
    /// The secret was a whole URL, so the variable gets a URL back.
    pub was_url: Option<String>,
}

#[derive(Debug, Default)]
pub struct Plan {
    pub ring: Keyring,
    pub env: BTreeMap<String, String>,
    /// Database and cache listeners.
    pub locals: Vec<Local>,
    /// Variables that hold an ssh private key, with where each may sign in.
    pub ssh: Vec<(String, Bind)>,
    pub notes: Vec<String>,
}

/// Build the session. `random` returns that many random hex characters.
pub fn plan(
    secrets: &HashMap<String, SecretValue>,
    literals: &[String],
    aliases: &[(String, String)],
    conf: &GateConf,
    random: &mut dyn FnMut(usize) -> String,
) -> Result<Plan> {
    let mut p = Plan::default();
    let mut unbound = Vec::new();
    let mut plain_urls = Vec::new();
    let mut names: Vec<_> = secrets.keys().collect();
    names.sort();
    for var in names {
        let value = secrets[var].expose();
        if value.is_empty()
            || conf.open.contains(var)
            || literals.contains(var)
            || aws::is_plain(var, value)
            || is_plain(var, value)
        {
            p.env.insert(var.clone(), value.to_string());
            // No listener, so what goes with the password names the server itself.
            let open = conf.binds.get(var).filter(|_| conf.open.contains(var));
            for b in open.into_iter().flatten() {
                for (k, v) in beside(var, b, value, &b.dest.host, b.dest.port, true) {
                    p.env.entry(k).or_insert(v);
                }
            }
            continue;
        }
        let own_bind = conf.binds.get(var);
        if let Some((hidden, binds)) = signing_key(var, value, conf, random)? {
            let dests = binds.into_iter().map(|b| b.dest).collect();
            let key = hidden.key.into_bytes();
            p.ring
                .add(var, hidden.stand_in, key, dests, vec![Slot::Login]);
            p.env.insert(var.clone(), hidden.text);
            continue;
        }
        let marked: Vec<Slot> = own_bind
            .into_iter()
            .flatten()
            .flat_map(|b| b.slots.clone())
            .collect();
        if let Some(safe) = url::hide(value, &marked, &mut |key| stand_in(key, random)) {
            // A line in `gate.conf` for another host means something else by it.
            let agrees = |f: &url::Found| {
                own_bind.is_none_or(|bs| bs.iter().any(|b| b.dest.covers(&f.dests[0])))
            };
            // And whoever binds it says that there is a secret in it.
            let overlooked = safe.found.is_empty() && own_bind.is_some();
            if safe.found.iter().all(agrees) && !overlooked {
                if safe.found.is_empty() {
                    plain_urls.push(var.clone());
                }
                if let (Some(to), None, false) = (safe.host(), own_bind, safe.left.is_empty()) {
                    p.notes.push(format!(
                        "{var}: the agent can read these parts of the web address, because short \
                         words and numbers count as not secret: {}. If one is a secret, name the \
                         text before it in gate.conf: bind = {var} = https://{to} path:/TEXT \
                         (or query:NAME). If none is: bind = {var} = https://{to}",
                        safe.left.join(", ")
                    ));
                }
                for f in safe.found {
                    let (stand_in, key) = (f.stand_in.into_bytes(), f.key.into_bytes());
                    p.ring.add(var, stand_in, key, f.dests, f.slots);
                }
                p.env.insert(var.clone(), safe.text);
                continue;
            }
        }
        let stand_in = stand_in(value, random);
        // A URL that carries its own password says where it belongs.
        if let Some((scheme, _)) = value.split_once("://") {
            if let Ok((bind, Some(password))) = split_url(value) {
                if let Scheme::Postgres | Scheme::Mysql | Scheme::Redis = bind.dest.scheme {
                    p.ring.add(
                        var,
                        stand_in.clone().into_bytes(),
                        password.into_bytes(),
                        vec![bind.dest.clone()],
                        vec![Slot::Login],
                    );
                    p.locals.push(Local {
                        var: var.clone(),
                        bind,
                        stand_in,
                        was_url: Some(scheme.to_string()),
                    });
                    continue;
                }
            }
        }
        let mut binds = aws::binds(var, conf);
        if binds.is_empty() {
            binds.extend(by_neighbours(var, secrets));
        }
        let stand_in = aws::stand_in(var, value, &binds, random).unwrap_or(stand_in);
        if binds.is_empty() {
            if value.contains("PRIVATE KEY-----") {
                p.notes.push(format!(
                    "{var} holds a private key and no service for it is known. If it is for ssh, \
                     name the login in gate.conf: bind = {var} = ssh://git@github.com"
                ));
            } else {
                unbound.push(var.clone());
            }
        }
        let google = binds.iter().any(|b| b.dest.host == "*.googleapis.com");
        if google && value.trim_start().starts_with('{') {
            p.notes.push(format!(
                "{var} holds a Google login the gate cannot use, so it works nowhere. It takes \
                 the key file of a service account"
            ));
        }
        let mut slots: Vec<Slot> = Vec::new();
        for b in &binds {
            aws::rds::check(var, b).map_err(|e| Error::Message(format!("gate.conf: {e}")))?;
            for s in &b.slots {
                if !slots.contains(s) {
                    slots.push(s.clone());
                }
            }
            match b.dest.scheme {
                Scheme::Ssh => p.ssh.push((var.clone(), b.clone())),
                // The ID and the token of an AWS login: its secret has the listener.
                Scheme::Postgres if aws::rds::is_for(b) && aws::rds::parts(var).is_none() => {}
                Scheme::Postgres | Scheme::Mysql | Scheme::Redis => p.locals.push(Local {
                    var: var.clone(),
                    bind: b.clone(),
                    stand_in: stand_in.clone(),
                    was_url: None,
                }),
                Scheme::Aws => aws::no_express_sessions(&mut p.env),
                _ => {}
            }
        }
        // Slots are kept per destination: a header allowed at one host is not
        // thereby allowed at another.
        if binds.len() <= 1 {
            let dests = binds.iter().map(|b| b.dest.clone()).collect();
            p.ring.add(
                var,
                stand_in.clone().into_bytes(),
                value.as_bytes().to_vec(),
                dests,
                slots,
            );
        } else {
            for b in &binds {
                p.ring.add(
                    var,
                    stand_in.clone().into_bytes(),
                    value.as_bytes().to_vec(),
                    vec![b.dest.clone()],
                    b.slots.clone(),
                );
            }
        }
        p.env.insert(var.clone(), stand_in);
    }
    if !plain_urls.is_empty() {
        p.notes.push(format!(
            "{}: a web address in which nothing looks like a secret, so the agent gets it as it is. \
             If that is right, list it under open = in gate.conf.",
            plain_urls.join(", ")
        ));
    }
    if !unbound.is_empty() {
        p.notes.push(format!(
            "no known service for {}: the agent gets a stand-in that works nowhere. \
             Name the service in gate.conf (bind = NAME = https://host), or list it under open = if it is not a secret.",
            unbound.join(", ")
        ));
    }
    for (target, source) in aliases {
        if !secrets.contains_key(source) {
            return Err(Error::Message(format!(
                "alias {target} = {source}: source is not in the resolved manifest"
            )));
        }
    }
    Ok(p)
}

/// A private key that signs web tokens, and where those go.
fn signing_key(
    var: &str,
    value: &str,
    conf: &GateConf,
    random: &mut dyn FnMut(usize) -> String,
) -> Result<Option<(jwt::Hidden, Vec<Bind>)>> {
    let own = conf.binds.get(var).cloned();
    if let Some(hidden) = jwt::service_account(value, random) {
        let binds = own.unwrap_or_else(|| known::binds("GOOGLE_APPLICATION_CREDENTIALS"));
        if !binds.iter().all(|b| b.dest.host == "*.googleapis.com") {
            return Err(Error::Message(format!(
                "gate.conf: {var} holds a Google service account, whose key goes to \
                 https://*.googleapis.com. Remove its bind line"
            )));
        }
        return Ok(Some((hidden, binds)));
    }
    let binds = own.unwrap_or_else(|| known::binds(var));
    if binds.is_empty() || binds.iter().any(|b| b.dest.scheme != Scheme::Https) {
        return Ok(None);
    }
    Ok(jwt::private_key(value, random).map(|h| (h, binds)))
}

/// Names of settings that say where and as whom to log in. They are not keys,
/// and programs need them as they are.
const PLAIN: &[&str] = &[
    "HOST", "HOSTNAME", "PORT", "USER", "USERNAME", "DATABASE", "DBNAME", "SSLMODE",
];

fn is_plain(var: &str, value: &str) -> bool {
    let named = PLAIN.iter().any(|p| {
        var.strip_suffix(p)
            .is_some_and(|stem| stem.is_empty() || stem.ends_with('_') || stem == "PG")
    });
    named
        && value.len() <= 253
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@:".contains(&b))
        // `user:password@host`
        && !value.rsplit_once('@').is_some_and(|(u, _)| u.contains(':'))
        && !PREFIXES.iter().any(|(p, _)| value.starts_with(p))
}

/// Where a database password belongs, from the settings beside it in the same
/// Manifest: `DB_PASSWORD` next to `DB_HOST` and `DB_PORT`, `PGPASSWORD` next to
/// `PGHOST`. The Manifest is out of the agent's reach, like `gate.conf`.
fn by_neighbours(var: &str, secrets: &HashMap<String, SecretValue>) -> Option<Bind> {
    let stem = LOGIN_WORDS.iter().find_map(|s| var.strip_suffix(s))?;
    let get = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| secrets.get(&format!("{stem}{n}")))
            .map(|v| v.expose().to_string())
            .filter(|v| !v.is_empty())
    };
    let host = get(&["HOST", "HOSTNAME"])?;
    let port = get(&["PORT", "TCP_PORT"]);
    let kind = [
        ("postgres", "PG", "POSTGRES", "5432"),
        ("mysql", "MYSQL", "MARIADB", "3306"),
        ("redis", "REDIS", "VALKEY", "6379"),
    ]
    .iter()
    .find(|(_, a, b, p)| {
        stem.starts_with(a) || stem.contains(b) || port.as_deref().is_some_and(|x| x == *p)
    })?;
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let port = port.unwrap_or_else(|| kind.3.to_string());
    let (mut bind, _) = split_url(&format!("{}://{host}:{port}", kind.0)).ok()?;
    bind.user = get(&["USER", "USERNAME"]);
    let db = get(&["DATABASE", "DBNAME", "NAME", "DB"]);
    bind.path = db.map(|d| pct(&d)).unwrap_or_default();
    bind.query = get(&["SSLMODE"])
        .map(|m| format!("sslmode={m}"))
        .unwrap_or_default();
    Some(bind)
}

/// Endings of the name of a login password.
const LOGIN_WORDS: &[&str] = &["PASSWORD", "PASSWD", "PASS", "PWD"];

/// The variables that say where and as whom to log in with the password in `var`.
/// `taken`: PGPASSWORD holds another one.
fn beside(
    var: &str,
    bind: &Bind,
    password: &str,
    host: &str,
    port: u16,
    taken: bool,
) -> Vec<(String, String)> {
    let user = bind.user.clone().unwrap_or_default();
    let set: Vec<(String, String)> = match bind.dest.scheme {
        // With an AWS login there is no password whose name says more.
        Scheme::Postgres if var == "PGPASSWORD" || aws::rds::is_for(bind) && !taken => {
            vec![
                ("PGPASSWORD".into(), password.into()),
                ("PGHOST".into(), host.into()),
                ("PGPORT".into(), port.to_string()),
                ("PGUSER".into(), user),
                (
                    "PGDATABASE".into(),
                    super::conf::unpercent(&bind.path).unwrap_or_default(),
                ),
            ]
        }
        Scheme::Mysql if var == "MYSQL_PWD" => vec![
            ("MYSQL_HOST".into(), host.into()),
            ("MYSQL_TCP_PORT".into(), port.to_string()),
        ],
        // DB_PASSWORD, DB_PASS, DBPASSWORD -> DB_HOST, DB_PORT
        _ => LOGIN_WORDS
            .iter()
            .find_map(|s| var.strip_suffix(s))
            .map(|stem| {
                vec![
                    (format!("{stem}HOST"), host.into()),
                    (format!("{stem}PORT"), port.to_string()),
                ]
            })
            .unwrap_or_default(),
    };
    set.into_iter().filter(|(_, v)| !v.is_empty()).collect()
}

/// Why a database login is refused for its password alone, and the ways out. For
/// the agent's client and for the operator at launch alike. MySQL clients cut a
/// message at 512 bytes.
pub fn weak(var: &str, flaw: &str, better: &str) -> String {
    format!(
        "refused, because the database password {var} {flaw}. An agent could work it out from \
         the form the server stores, which SQL reaches in ways that the gate cannot see. Use \
         {better}. If it is no secret (a local test database), add to \
         /etc/vaulted-agent/gate.conf: open = {var} -- Then start the agent again"
    )
}

/// Which password here is too short for `local` to be used: its own, or that of
/// another one of `all` at the same server. A login with a long password can read the
/// stored form of the short one as well as its own.
pub fn short_here<'a>(ctx: &Ctx, local: &'a Local, all: &'a [Local]) -> Option<&'a Local> {
    let short = |l: &Local| {
        let key = ctx.ring.unlock(&l.bind.dest, l.stand_in.as_bytes());
        !aws::rds::is_for(&l.bind) && key.is_some_and(|k| secret_part(k).len() < BYTES)
    };
    let near = |l: &&Local| ctx.net.same_server(&l.bind.dest, &local.bind.dest);
    // The length first: only a short one is worth a look into the DNS.
    let mut others = all.iter().filter(|l| short(l)).filter(near);
    short(local).then_some(local).or_else(|| others.next())
}

/// Fill in what needed a port: the address of each database listener. Then
/// apply aliases, which copy the finished value (never a key).
pub fn finish(p: &mut Plan, ports: &[u16], aliases: &[(String, String)]) {
    for (l, port) in p.locals.iter().zip(ports) {
        let user = l.bind.user.clone().unwrap_or_default();
        if let Some(scheme) = &l.was_url {
            // The gate speaks TLS to the server; the last step is loopback.
            let scheme = if scheme == "rediss" { "redis" } else { scheme };
            let query = local_query(l.bind.dest.scheme, &l.bind.query);
            let url = format!(
                "{scheme}://{}:{}@127.0.0.1:{port}/{}{query}",
                pct(&user),
                l.stand_in,
                l.bind.path
            );
            p.env.insert(l.var.clone(), url);
            continue;
        }
        let taken = p.env.contains_key("PGPASSWORD");
        let set = beside(&l.var, &l.bind, &l.stand_in, "127.0.0.1", *port, taken);
        p.env.extend(set);
    }
    for (target, source) in aliases {
        if let Some(v) = p.env.get(source).cloned() {
            p.env.insert(target.clone(), v);
        }
    }
}

/// If the Manifest has PostgreSQL clients check certificates, have them accept
/// the gate's, which is in `bundle` along with all roots the gate trusts.
/// Otherwise leave it: with this variable set, `sslmode=require` checks too,
/// and the agent's other databases may not pass.
pub fn trust_locals(p: &mut Plan, bundle: &str) {
    let local = |l: &Local| l.bind.dest.scheme == Scheme::Postgres;
    if !p.locals.iter().any(local) {
        return;
    }
    let mut checks = false;
    for (k, v) in &mut p.env {
        if k.ends_with("SSLROOTCERT") {
            *v = bundle.into();
            checks = true;
        }
        checks |= k.ends_with("SSLMODE") && v.starts_with("verify");
    }
    if checks {
        p.env.insert("PGSSLROOTCERT".into(), bundle.into());
    }
}

/// Query options that describe TLS to the server are the gate's business now.
fn local_query(scheme: Scheme, query: &str) -> String {
    let mut keep: Vec<&str> = query
        .split('&')
        .filter(|kv| {
            let k = kv
                .split('=')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            !k.is_empty()
                && !k.starts_with("ssl")
                && !k.starts_with("tls")
                && k != "channel_binding"
                && k != "require_auth"
                && k != "password"
        })
        .collect();
    // Only in place of another: not every client knows this option, and the
    // variable PGSSLMODE would change the agent's other databases as well.
    if scheme == Scheme::Postgres && query.to_ascii_lowercase().contains("sslmode=") {
        keep.push("sslmode=disable");
    }
    if keep.is_empty() {
        String::new()
    } else {
        format!("?{}", keep.join("&"))
    }
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|c| {
            if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) {
                (c as char).to_string()
            } else {
                format!("%{c:02X}")
            }
        })
        .collect()
}

/// Public prefixes that programs check before they will use a key. Keeping one
/// tells the agent only which service issued the key, which the variable name
/// says already. Longest first.
pub(super) const PREFIXES: &[(&str, usize)] = &[
    ("sk-ant-api03-", 95),
    ("sk-ant-oat01-", 95),
    ("sk-ant-", 95),
    ("sk-proj-", 148),
    ("sk-svcacct-", 148),
    ("sk-or-v1-", 64),
    ("sk-", 48),
    ("github_pat_", 82),
    ("ghp_", 36),
    ("gho_", 36),
    ("ghs_", 36),
    ("ghu_", 36),
    ("glpat-", 20),
    ("xoxb-", 50),
    ("xoxp-", 50),
    ("xapp-", 50),
    ("sk_live_", 99),
    ("sk_test_", 99),
    ("rk_live_", 99),
    ("rk_test_", 99),
    ("AIza", 35),
    ("npm_", 36),
    ("pypi-", 150),
    ("hf_", 34),
    ("SG.", 66),
    ("dop_v1_", 64),
    ("xai-", 80),
    ("gsk_", 52),
    ("pplx-", 48),
    ("r8_", 37),
    ("AKIA", 16),
];

/// A random stand-in. Its length depends on the kind of key alone, so it says
/// nothing about this one.
pub(super) fn stand_in(value: &str, random: &mut dyn FnMut(usize) -> String) -> String {
    for (prefix, tail) in PREFIXES {
        if value.starts_with(prefix) {
            return format!("{prefix}{}", random((*tail).max(32)));
        }
    }
    // Programs check that a Discord webhook ends in 68 characters, and that a
    // Telegram token begins with the number of its bot, which is public.
    if value.len() == 68 && value.bytes().all(is_word) {
        return random(68);
    }
    if let Some((bot, rest)) = value.split_once(':') {
        let number = (6..=12).contains(&bot.len()) && bot.bytes().all(|b| b.is_ascii_digit());
        if number && rest.len() == 35 && rest.bytes().all(is_word) {
            return format!("{bot}:{}", random(35));
        }
    }
    format!("va{}", random(40))
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets(pairs: &[(&str, &str)]) -> HashMap<String, SecretValue> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), SecretValue::new(*v)))
            .collect()
    }

    fn run(pairs: &[(&str, &str)], conf: &str, aliases: &[(String, String)]) -> Plan {
        let mut n = 0;
        let mut random = |len: usize| {
            n += 1;
            format!("{n:0len$x}")
        };
        let conf = GateConf::parse(conf).unwrap();
        let mut p = plan(&secrets(pairs), &[], aliases, &conf, &mut random).unwrap();
        let ports: Vec<u16> = (0..p.locals.len()).map(|i| 7000 + i as u16).collect();
        finish(&mut p, &ports, aliases);
        p
    }

    #[test]
    fn a_short_password_counts_for_every_login_at_its_server() {
        let who = |urls: [&str; 2]| -> [Option<String>; 2] {
            let conf = "resolve = db.example = 127.0.0.1\nresolve = far.example = 10.9.8.7";
            let (ctx, all) = super::super::relay::tests::session_of(&urls, conf, 0);
            [0, 1].map(|i| short_here(&ctx, &all[i], &all).map(|l| l.var.clone()))
        };
        let both = [Some("DB1".to_string()), Some("DB1".to_string())];
        let own = [None, Some("DB1".to_string())];
        for s in ["mysql", "postgres"] {
            let pair = |a: &str, b: &str| {
                let (a, b) = (
                    format!("{s}://admin@{a}/x"),
                    format!("{s}://rpt:iloveyou@{b}/y"),
                );
                who([&a, &b])
            };
            for (a, b) in [
                ("127.0.0.1", "127.0.0.1"),
                ("127.0.0.1", "localhost"),
                ("127.0.0.1", "127.0.0.1:7"),
                ("db.example", "localhost"),
                ("[::1]", "db.example"),
            ] {
                assert_eq!(pair(a, b), both, "{s} {a} {b}");
            }
            assert_eq!(pair("127.0.0.1", "far.example"), own);
        }
        // The gate connects by TCP only. A socket named in an option changes nothing,
        // and one in place of the host is no binding.
        let socket = "mysql://rpt:iloveyou@localhost/y?socket=/run/mysqld/mysqld.sock";
        assert_eq!(who(["mysql://admin@127.0.0.1", socket]), both);
        for url in [
            "mysql://rpt:iloveyou@/y?socket=/run/mysqld/mysqld.sock",
            "postgres://rpt:iloveyou@/y?host=/run/postgresql",
            "postgres://rpt:iloveyou@%2Frun%2Fpostgresql/y",
        ] {
            assert!(split_url(url).is_err(), "{url}");
        }
        let mixed = ["mysql://a@h:7", "postgres://b:iloveyou@h:7"];
        assert_eq!(who(mixed), own);
        // An IAM login has no password of its own that could be short.
        let iam = "postgres://rpt:iloveyou@127.0.0.1/y?iam=eu-west-1";
        assert_eq!(who(["postgres://admin@127.0.0.1", iam]), [None, None]);
    }

    #[test]
    fn no_part_of_a_password_in_a_url_is_left_behind() {
        let p = run(
            &[
                ("FEED", "https://u:R3al@R3al2@feed.example.com/x"),
                ("PROXY_HOST", "u:R3al@proxy.example.com"),
                (
                    "DATABASE_URL",
                    "postgres://u:R3al@db.internal/a?password=R3al&x=1",
                ),
            ],
            "",
            &[],
        );
        for (k, v) in &p.env {
            assert!(!v.contains("R3al"), "{k}={v}");
        }
        assert!(p.env["FEED"].ends_with("@feed.example.com/x"));
    }

    #[test]
    fn no_key_reaches_the_environment() {
        let keys = [
            ("OPENAI_API_KEY", "sk-proj-REALREALREAL"),
            (
                "DATABASE_URL",
                "postgres://app:R3al%2Fpw@db.internal/app?sslmode=require&x=1",
            ),
            ("DB_PASSWORD", "R3al-pw-2"),
            ("MYSTERY", "R3al-mystery"),
        ];
        let p = run(
            &keys,
            "bind = DB_PASSWORD = mysql://app@db2.internal/app",
            &[("ALSO".into(), "OPENAI_API_KEY".into())],
        );
        for v in p.env.values() {
            assert!(!v.contains("REAL") && !v.contains("R3al"), "{v}");
        }
        assert!(p.env["OPENAI_API_KEY"].starts_with("sk-proj-"));
        assert_eq!(p.env["ALSO"], p.env["OPENAI_API_KEY"]);
        // Locals keep name order: DATABASE_URL, then DB_PASSWORD.
        let url = &p.env["DATABASE_URL"];
        assert!(
            url.starts_with("postgres://app:va")
                && url.ends_with("@127.0.0.1:7000/app?x=1&sslmode=disable"),
            "{url}"
        );
        assert_eq!(
            (p.env["DB_HOST"].as_str(), p.env["DB_PORT"].as_str()),
            ("127.0.0.1", "7001")
        );
        assert!(p.notes[0].contains("MYSTERY"));
    }

    #[test]
    fn a_password_beside_its_host_needs_no_line_in_gate_conf() {
        let p = run(
            &[
                ("PGHOST", "db.internal"),
                ("PGUSER", "app"),
                ("PGPASSWORD", "R3al"),
                ("PGDATABASE", "100% app"),
                ("SHOP_DB_HOST", "10.0.0.7"),
                ("SHOP_DB_PORT", "3306"),
                ("SHOP_DB_PASSWORD", "R3al"),
                ("ODD_USER", "ghp_0123456789"),
            ],
            "",
            &[],
        );
        let to = |i: usize| {
            let d = &p.locals[i].bind.dest;
            (d.scheme, d.host.as_str(), d.port)
        };
        assert_eq!(to(0), (Scheme::Postgres, "db.internal", 5432));
        assert_eq!(to(1), (Scheme::Mysql, "10.0.0.7", 3306));
        assert_eq!(p.env["PGHOST"], "127.0.0.1");
        assert_eq!(p.env["PGUSER"], "app");
        assert_eq!(p.env["PGDATABASE"], "100% app");
        assert_eq!(p.locals[0].bind.path, "100%25%20app");
        assert_eq!(p.env["SHOP_DB_PORT"], "7001");
        assert_ne!(p.env["ODD_USER"], "ghp_0123456789");
    }

    #[test]
    fn open_and_empty_values_pass_as_they_are() {
        let p = run(
            &[("REGION", "eu-west-1"), ("EMPTY", "")],
            "open = REGION",
            &[],
        );
        assert_eq!(p.env["REGION"], "eu-west-1");
        assert_eq!(p.env["EMPTY"], "");
        assert!(p.notes.is_empty());
    }

    #[test]
    fn an_open_password_still_comes_with_its_server() {
        let conf = "bind = PGPASSWORD = postgres://postgres@localhost:5433/dev\n\
                    bind = CACHE_PASSWORD = redis://localhost\n\
                    open = PGPASSWORD, CACHE_PASSWORD, CACHE_PORT";
        let vars = [
            ("PGPASSWORD", "pw"),
            ("CACHE_PASSWORD", "pw"),
            ("CACHE_PORT", "1"),
        ];
        let p = run(&vars, conf, &[]);
        assert!(p.locals.is_empty());
        for (k, v) in [
            ("PGPASSWORD", "pw"),
            ("PGHOST", "localhost"),
            ("PGPORT", "5433"),
            ("PGUSER", "postgres"),
            ("PGDATABASE", "dev"),
            ("CACHE_HOST", "localhost"),
            ("CACHE_PORT", "1"),
        ] {
            assert_eq!(p.env[k], v, "{k}");
        }
    }

    #[test]
    fn a_refusal_fits_a_mysql_message() {
        let var = "ANALYTICS_DATABASE_PASSWORD";
        let better = "a long random password with scram-sha-256";
        let text = weak(var, "is stored as md5, which logs in as it is", better);
        let all = text.len() + "vaulted-agent gate: ".len();
        assert!(all < 512, "{all}");
    }

    #[test]
    fn postgres_clients_check_the_gate_only_if_they_were_to_check() {
        let bind = "bind = PGPASSWORD = postgres://app@db.internal/app";
        let after = |pairs: &[(&str, &str)]| {
            let mut p = run(pairs, bind, &[]);
            trust_locals(&mut p, "/bundle");
            let get = |k: &str| p.env.get(k).cloned().unwrap_or_default();
            (get("PGSSLMODE"), get("PGSSLROOTCERT"))
        };
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        let pw = ("PGPASSWORD", "R3al-pw");
        assert_eq!(after(&[pw]), pair("", ""));
        assert_eq!(after(&[pw, ("PGSSLMODE", "require")]), pair("require", ""));
        assert_eq!(
            after(&[pw, ("PGSSLMODE", "verify-full")]),
            pair("verify-full", "/bundle")
        );
        let own = [
            pw,
            ("DB_SSLMODE", "verify-ca"),
            ("PGSSLROOTCERT", "/rds.pem"),
        ];
        assert_eq!(after(&own), pair("", "/bundle"));
        // Without a database behind the gate this is someone else's setting.
        assert_eq!(
            after(&[("PGSSLMODE", "verify-full")]),
            pair("verify-full", "")
        );
        assert_eq!(local_query(Scheme::Postgres, "x=1"), "?x=1");
    }

    #[test]
    fn a_web_address_keeps_its_form_and_loses_its_secret() {
        let secret = "R3alR3alR3alR3alR3alR3al";
        let discord = "R3al".repeat(17);
        let p = run(
            &[
                ("API_URL", "https://api.example.com/v1"),
                ("BOT_TOKEN", &format!("123456789:{}", "R3al-".repeat(7))),
                (
                    "DISCORD_WEBHOOK_URL",
                    &format!("https://discord.com/api/webhooks/42/{discord}"),
                ),
                ("ODD", "https://odd.example.com/letmein"),
                ("MOVED", &format!("https://old.example.com/in/{secret}")),
                (
                    "SLACK_WEBHOOK_URL",
                    &format!("https://hooks.slack.com/services/T0/B0/{secret}"),
                ),
                (
                    "WEAK",
                    &format!("https://a:{secret}@h.example.com/hook/letmein"),
                ),
                (
                    "WEAK2",
                    &format!("https://a:{secret}@h.example.com/hook/letmein"),
                ),
            ],
            "bind = MOVED = https://new.example.com\nbind = ODD = https://odd.example.com\n\
             bind = WEAK2 = https://h.example.com path:/hook",
            &[],
        );
        for v in p.env.values() {
            assert!(!v.contains("R3al"), "{v}");
        }
        assert_eq!(p.env["API_URL"], "https://api.example.com/v1");
        assert!(p.notes[0].starts_with("WEAK: ") && p.notes[0].contains(": letmein."));
        assert!(p.notes[1].starts_with("API_URL: "), "{:?}", p.notes);
        assert!(p.env["WEAK"].ends_with("/hook/letmein"));
        assert!(!p.env["WEAK2"].contains("letmein"));
        let (id, token) = p.env["BOT_TOKEN"].split_once(':').unwrap();
        assert_eq!((id, token.len()), ("123456789", 35));
        let to = |host: &str| crate::gate::core::Dest {
            scheme: Scheme::Https,
            host: host.into(),
            port: 443,
        };
        let (place, token) = p.env["DISCORD_WEBHOOK_URL"]
            .strip_prefix("https://discord.com")
            .unwrap()
            .split_at("/api/webhooks/42/".len());
        assert_eq!(token.len(), 68);
        let fill = |host: &str| {
            let slot = Slot::Path(place.into());
            p.ring.fill(&to(host), &slot, token.as_bytes())
        };
        assert_eq!(fill("discord.com"), discord.as_bytes());
        assert_eq!(fill("evil.example"), token.as_bytes());
        assert!(p.env["ODD"].starts_with("va"));
        // Bound elsewhere, so the whole of it is the key there.
        assert!(!p.env["MOVED"].contains("example.com"));
        assert!(p.env["SLACK_WEBHOOK_URL"].starts_with("https://hooks.slack.com/services/T0/B0/va"));
    }

    #[test]
    fn a_key_that_signs_web_tokens_stays_here() {
        let key = include_str!("ssh/testdata/rsa-pkcs1");
        let account = serde_json::json!({
            "type": "service_account", "private_key": key, "client_email": "a@p.example",
            "token_uri": "https://oauth2.googleapis.com/token",
        })
        .to_string();
        let pairs = [
            ("ANY_NAME", account.as_str()),
            ("GITHUB_APP_PRIVATE_KEY", key),
            ("OWN_APP", key),
            ("GOOGLE_CREDENTIALS", r#"{"type":"authorized_user"}"#),
        ];
        let conf = "bind = OWN_APP = https://ghe.corp.example";
        let p = run(&pairs, conf, &[]);
        assert!(p.notes.len() == 1 && p.ssh.is_empty(), "{:?}", p.notes);
        assert!(p.notes[0].starts_with("GOOGLE_CREDENTIALS "));
        let secret = key.lines().nth(3).unwrap();
        let signs = |v: &&str| *v != "GOOGLE_CREDENTIALS";
        for var in p.env.keys().map(String::as_str).filter(signs) {
            let v = &p.env[var];
            assert!(
                v.contains("PRIVATE KEY-----") && !v.contains(secret),
                "{var}"
            );
        }
        for (var, host) in [
            ("ANY_NAME", "oauth2.googleapis.com"),
            ("GITHUB_APP_PRIVATE_KEY", "api.github.com"),
            ("OWN_APP", "ghe.corp.example"),
        ] {
            let to = crate::gate::jwt::tests::at(host);
            assert!(p.ring.unlock_var(&to, var).is_some(), "{var}");
        }
        let conf = GateConf::parse("bind = ANY_NAME = https://other.example").unwrap();
        let mut random = crate::gate::serve::hex;
        assert!(plan(&secrets(&pairs), &[], &[], &conf, &mut random).is_err());
    }

    #[test]
    fn a_stand_in_says_nothing_about_the_length_of_the_key() {
        let mut r = |n: usize| "0".repeat(n);
        assert_eq!(
            stand_in("ab", &mut r).len(),
            stand_in(&"x".repeat(500), &mut r).len()
        );
    }
}
