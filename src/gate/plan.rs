//! Secrets in, keyring and child environment out. No sockets: a database
//! binding is returned as a [`Local`] for `serve` to open, and the port it gets
//! is filled into the environment afterwards.

use std::collections::{BTreeMap, HashMap};

use super::aws;
use super::conf::{split_url, Bind, GateConf};
use super::core::{Keyring, Scheme, Slot};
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
            continue;
        }
        let stand_in = stand_in(value, random);
        // A URL that carries its own password says where it belongs.
        if let Some((scheme, _)) = value.split_once("://") {
            if let Ok((bind, Some(password))) = split_url(value) {
                match bind.dest.scheme {
                    Scheme::Postgres | Scheme::Mysql | Scheme::Redis => {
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
                    Scheme::Https => {
                        let user = bind.user.clone().unwrap_or_default();
                        p.env.insert(
                            var.clone(),
                            value.replacen(
                                // Up to the last `@`, as `split_url` reads it:
                                // a password may have one of its own.
                                value
                                    .split_once("://")
                                    .and_then(|(_, r)| r.split(['/', '?']).next())
                                    .and_then(|authority| authority.rsplit_once('@'))
                                    .map(|(a, _)| a)
                                    .unwrap_or_default(),
                                &format!("{user}:{stand_in}"),
                                1,
                            ),
                        );
                        p.ring.add(
                            var,
                            stand_in.into_bytes(),
                            password.into_bytes(),
                            vec![bind.dest],
                            bind.slots,
                        );
                        continue;
                    }
                    _ => {}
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
        let set: Vec<(String, String)> = match l.bind.dest.scheme {
            // With an AWS login there is no password whose name says more.
            Scheme::Postgres
                if l.var == "PGPASSWORD"
                    || aws::rds::is_for(&l.bind) && !p.env.contains_key("PGPASSWORD") =>
            {
                vec![
                    ("PGPASSWORD".into(), l.stand_in.clone()),
                    ("PGHOST".into(), "127.0.0.1".into()),
                    ("PGPORT".into(), port.to_string()),
                    ("PGUSER".into(), user),
                    (
                        "PGDATABASE".into(),
                        super::conf::unpercent(&l.bind.path).unwrap_or_default(),
                    ),
                ]
            }
            Scheme::Mysql if l.var == "MYSQL_PWD" => vec![
                ("MYSQL_HOST".into(), "127.0.0.1".into()),
                ("MYSQL_TCP_PORT".into(), port.to_string()),
            ],
            // DB_PASSWORD, DB_PASS, DBPASSWORD -> DB_HOST, DB_PORT
            _ => LOGIN_WORDS
                .iter()
                .find_map(|s| l.var.strip_suffix(s))
                .map(|stem| {
                    vec![
                        (format!("{stem}HOST"), "127.0.0.1".into()),
                        (format!("{stem}PORT"), port.to_string()),
                    ]
                })
                .unwrap_or_default(),
        };
        p.env.extend(set.into_iter().filter(|(_, v)| !v.is_empty()));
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

/// A random stand-in. Its length depends on the public prefix alone, so it says
/// nothing about the key.
fn stand_in(value: &str, random: &mut dyn FnMut(usize) -> String) -> String {
    for (prefix, tail) in PREFIXES {
        if value.starts_with(prefix) {
            return format!("{prefix}{}", random((*tail).max(32)));
        }
    }
    format!("va{}", random(40))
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
    fn a_stand_in_says_nothing_about_the_length_of_the_key() {
        let mut r = |n: usize| "0".repeat(n);
        assert_eq!(
            stand_in("ab", &mut r).len(),
            stand_in(&"x".repeat(500), &mut r).len()
        );
    }
}
