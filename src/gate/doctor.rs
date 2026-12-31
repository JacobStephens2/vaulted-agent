//! The gate's part of `va doctor`: is each promise it makes true on this
//! machine? Offline, and answered without reading a key.

use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;

use super::account::{self, gid_of, uid_of};
use super::conf::{split_url, Bind, GateConf};
use super::core::Scheme;
use super::postgres::SHORT;
use super::scrub::secret_part;
use super::setup::{agent_verdict, rule_agents};
use crate::config::{Backend, Paths};
use crate::inventory::Binding;
use crate::uninstall::GATE_SUDOERS_FILE;

/// What the rest of the report asks the gate about.
pub struct Gate {
    pub issues: usize,
    pub warnings: usize,
    user: String,
    conf: Option<GateConf>,
    /// The agent's and the gate's uid, when both accounts exist.
    uids: Option<(u32, u32)>,
    gate_gid: Option<u32>,
}

/// Check the gate and print what was found. `agent` is the account launches
/// run as.
pub fn report(paths: &Paths, gate: &str, agent: &str) -> Gate {
    let mut g = Gate {
        issues: 0,
        warnings: 0,
        user: gate.to_string(),
        conf: None,
        uids: uid_of(agent).zip(uid_of(gate)),
        gate_gid: gid_of(gate),
    };
    println!("\ngate: on (keys are held by {gate}, agents run as {agent})");
    if g.uids.is_none() {
        g.error(&format!(
            "the account {} does not exist",
            if uid_of(gate).is_none() { gate } else { agent }
        ));
    }
    g.accounts(gate, agent);
    g.rule(gate, agent);
    g.files(paths);
    g.conf(paths);
    if g.issues > 0 {
        println!("  To repair the gate: sudo vaulted-agent setup gate");
    }
    println!();
    g
}

impl Gate {
    fn error(&mut self, m: &str) {
        println!("  ERROR: {}", m.trim_start_matches("gate: "));
        self.issues += 1;
    }

    fn warn(&mut self, m: &str) {
        println!("  WARN: {m}");
        self.warnings += 1;
    }

    fn accounts(&mut self, gate: &str, agent: &str) {
        let launcher = account::launcher();
        if uid_of(agent) == Some(0) {
            self.error("agents would run as root, which can read every key");
            return;
        }
        let verdict = if agent == crate::privilege::current_user() {
            account::judge(
                &account::grants(&account::sudo_listing(None)),
                &account::group_names(None),
                &account::open_sockets(),
                gate,
                &launcher,
            )
        } else {
            agent_verdict(agent, gate, &launcher)
        };
        for r in &verdict.refuse {
            self.error(&format!("{agent} is as good as root: {r}"));
        }
        for w in &verdict.warn {
            self.warn(&format!("{agent}: {w}"));
        }
        if verdict.refuse.is_empty() {
            println!("  {agent} cannot become root or {gate} without a password");
        }
    }

    fn rule(&mut self, gate: &str, agent: &str) {
        let launcher = account::launcher();
        let other = (agent != crate::privilege::current_user()).then_some(agent);
        let listed = account::grants(&account::sudo_listing(other))
            .iter()
            .any(|g| g.is_gate_rule(gate, &launcher));
        // Only root can read the file or ask about another account.
        let written = std::fs::read_to_string(GATE_SUDOERS_FILE)
            .is_ok_and(|t| rule_agents(&t, gate, &launcher).iter().any(|a| a == agent));
        if listed || written {
            println!("  sudo rule: ok");
        } else if other.is_some() && !crate::token_file::is_euid_root() {
            println!("  sudo rule: not checked (only {agent} or root can ask)");
        } else {
            self.error(&format!("sudo does not let {agent} start the gate"));
        }
    }

    fn files(&mut self, paths: &Paths) {
        let Some((agent_uid, gate_uid)) = self.uids else {
            return;
        };
        for p in [&paths.op_env_file, &paths.bws_env_file, &paths.age_key_file] {
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            match std::fs::metadata(p) {
                Ok(m) if account::is_closed(&m, gate_uid) => {
                    println!("  {name}: closed ({} only)", self.user);
                }
                Ok(_) => self.error(&format!(
                    "{} holds keys and other accounts may read it",
                    p.display()
                )),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => self.error(&format!("{}: {e}", p.display())),
            }
        }
        for p in [&account::launcher(), &paths.defaults_file] {
            if let Err(e) = account::trusted_by(p, agent_uid, gate_uid) {
                self.error(&e.to_string());
            }
        }
    }

    fn conf(&mut self, paths: &Paths) {
        let file = paths.config_dir.join("gate.conf");
        let parsed = match std::fs::read_to_string(&file) {
            Ok(t) => GateConf::parse(&t),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                println!("  gate.conf: none (built-in services only)");
                self.conf = Some(GateConf::default());
                return;
            }
            Err(e) => return self.error(&format!("{}: {e}", file.display())),
        };
        match parsed {
            Ok(c) => {
                println!("  gate.conf: ok");
                self.conf = Some(c);
            }
            Err(e) => self.error(&e.to_string()),
        }
        if let Some((a, g)) = self.uids {
            let cas = self.conf.iter().flat_map(|c| &c.ca);
            let files: Vec<_> = cas.map(|c| c.path.clone().into()).chain([file]).collect();
            for f in files {
                if let Err(e) = account::trusted_by(&f, a, g) {
                    self.error(&e.to_string());
                }
            }
        }
    }

    /// Can those read a Manifest who should? `Ok` with a line to print in place
    /// of a check of its text, if this account cannot, and need not: it runs
    /// the agents. `Err` if the gate cannot. `None` if there is nothing to say.
    pub fn manifest_access(&self, b: &Binding) -> Option<Result<String, String>> {
        let (_, gate_uid) = self.uids?;
        let m = std::fs::metadata(&b.manifest).ok()?;
        if !account::may_read(&m, gate_uid, self.gate_gid?) {
            return Some(Err(format!(
                "{} cannot read {}, so launches are refused. To let it: \
                 sudo vaulted-agent setup gate",
                self.user,
                b.manifest.display()
            )));
        }
        std::fs::File::open(&b.manifest).is_err().then(|| {
            Ok(format!(
                "manifest closed to agents ({}). Its names: sudo vaulted-agent secrets which",
                b.manifest.display()
            ))
        })
    }

    /// One line per variable: where its key may go. Returns the warnings.
    pub fn report_keys(&self, b: &Binding) -> usize {
        let Some(conf) = &self.conf else { return 0 };
        let Ok(text) = std::fs::read_to_string(&b.manifest) else {
            return 0;
        };
        let mut warnings = 0;
        let entries = crate::manifest_entry::parse(&text).entries;
        let public = std::fs::metadata(&b.manifest).is_ok_and(|m| m.mode() & 0o004 != 0);
        if let (Some((a, g)), false) = (self.uids, entries.is_empty()) {
            let open = std::fs::metadata(&b.manifest).is_ok_and(|m| !account::is_closed(&m, g));
            if b.backend == Backend::Plainfile && open {
                println!("  WARN: this file holds keys and is not closed to agents, so launches are refused");
                warnings += 1;
            }
            if let Err(e) = account::trusted_by(&b.manifest, a, g) {
                println!("  WARN: {}", e.to_string().trim_start_matches("gate: "));
                warnings += 1;
            }
        }
        let mut unknown = Vec::new();
        for e in &entries {
            if conf.open.contains(&e.var)
                || (public && b.backend == Backend::OnePassword && !e.value.contains("op://"))
            {
                println!("    {} -> the agent, as it is (not a secret)", e.var);
                continue;
            }
            let places: Vec<String> = conf
                .binds_for(&e.var)
                .iter()
                .map(|b| place(b.dest.scheme, &b.dest.host, b.dest.port))
                .collect();
            if places.is_empty() {
                unknown.push(e.var.as_str());
            } else {
                println!("    {} -> {}", e.var, places.join(", "));
            }
            let value = (b.backend == Backend::Plainfile).then_some(e.value.as_str());
            match short_login(conf, &e.var, value) {
                Some(true) => {
                    println!("  WARN: {} is a short password. {READER}", e.var);
                    warnings += 1;
                }
                Some(false) => println!("      {READER}"),
                None => {}
            }
        }
        if !unknown.is_empty() {
            println!(
                "  WARN: no known service for {}. Such a key works nowhere, unless it is a URL \
                 that carries its own secret. Say where it belongs in gate.conf \
                 (bind = NAME = https://host)",
                unknown.join(", ")
            );
            warnings += 1;
        }
        warnings
    }

    /// Can the gate find the Backend's program? Returns the errors.
    pub fn report_tool(&self, be: Backend) -> usize {
        let (Some(cli), Some((a, g))) = (be.required_cli(), self.uids) else {
            return 0;
        };
        match account::gate_tool(cli.executable, &account::gate_path(a, g), a, g) {
            Ok(_) => 0,
            Err(e) => {
                println!("  ERROR: {}", e.to_string().trim_start_matches("gate: "));
                1
            }
        }
    }
}

const READER: &str = "If this database user can read stored passwords (postgres and root can on \
     most servers), agents could work out a password of fewer than 16 characters, so the gate \
     refuses the login. PostgreSQL has ways to them that the gate cannot see: use a long random \
     password there for any user. If the password is no secret: open = NAME in gate.conf";

/// Is this a database password that agents might get at: a short one (`true`), or
/// that of the usual superuser in a length that only the vault knows (`false`)?
fn short_login(conf: &GateConf, var: &str, value: Option<&str>) -> Option<bool> {
    let (binds, password) = match value.map(split_url) {
        Some(Ok((bind, Some(password)))) => (vec![bind], Some(password)),
        _ => (conf.binds_for(var), value.map(str::to_string)),
    };
    let short = password.map(|p| secret_part(p.as_bytes()).len() < SHORT);
    let counts = |b: &Bind| {
        let user = b.user.as_deref();
        match b.dest.scheme {
            Scheme::Postgres if b.option("iam").is_some() => false,
            Scheme::Postgres => short == Some(true) || user == Some("postgres"),
            Scheme::Mysql => user == Some("root"),
            _ => false,
        }
    };
    match short {
        _ if !binds.iter().any(counts) => None,
        Some(false) => None,
        _ => Some(short.is_some()),
    }
}

fn place(scheme: Scheme, host: &str, port: u16) -> String {
    let (name, usual) = match scheme {
        Scheme::Https => ("https", 443),
        Scheme::Aws => ("aws", 443),
        Scheme::Postgres => ("postgres", 5432),
        Scheme::Mysql => ("mysql", 3306),
        Scheme::Redis => ("redis", 6379),
        Scheme::Ssh => ("ssh", 22),
    };
    if port == usual {
        format!("{name}://{host}")
    } else {
        format!("{name}://{host}:{port}")
    }
}

/// `secrets which` shows the same, for whoever may read the names.
pub fn places(paths: &Paths, var: &str) -> Option<String> {
    let conf = match std::fs::read_to_string(paths.config_dir.join("gate.conf")) {
        Ok(t) => GateConf::parse(&t).ok()?,
        Err(_) => GateConf::default(),
    };
    if conf.open.iter().any(|v| v == var) {
        return Some("the agent, as it is".into());
    }
    let p: Vec<String> = conf
        .binds_for(var)
        .iter()
        .map(|b| place(b.dest.scheme, &b.dest.host, b.dest.port))
        .collect();
    Some(if p.is_empty() {
        "no known service (gate.conf)".into()
    } else {
        p.join(", ")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_database_password_is_pointed_out() {
        let conf = GateConf::parse(
            "bind = ROOT_PW = postgres://postgres@db/d\nbind = MY_PW = mysql://root@db/d\nbind = APP_PW = postgres://app@db/d",
        )
        .unwrap();
        let long = "k".repeat(SHORT);
        let url = |pw: &str| format!("postgres://postgres:{pw}@db/d");
        for (var, value, want) in [
            ("ROOT_PW", None, Some(false)),
            ("ROOT_PW", Some("tiger7"), Some(true)),
            ("ROOT_PW", Some(&*long), None),
            ("MY_PW", None, Some(false)),
            ("MY_PW", Some("tiger7"), Some(true)),
            ("APP_PW", None, None),
            ("APP_PW", Some("tiger7"), Some(true)),
            ("APP_PW", Some(&*long), None),
            ("DATABASE_URL", None, None),
            ("DATABASE_URL", Some(&*url("tiger7")), Some(true)),
            ("DATABASE_URL", Some(&*url(&long)), None),
        ] {
            assert_eq!(short_login(&conf, var, value), want, "{var} {value:?}");
        }
    }
}
