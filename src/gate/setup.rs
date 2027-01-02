//! `setup gate`: turn the gate on or off (ADR 0007).
//!
//! Three steps, like the Uninstall plan: read the machine, decide every change
//! and say it, then make the changes. Run again, it repairs what has drifted
//! and changes nothing else. It ends by launching a small program as an agent
//! would be, with a planted key, to see that the key can be used and not read.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::account::{self, gid_of, uid_of};
use super::serve::{hex, MACHINE_DIR};
use crate::auth;
use crate::bitwarden::BwRef;
use crate::config::{set_default, Backend, Paths};
use crate::defaults::Defaults;
use crate::error::{Error, Result};
use crate::file_replace;
use crate::inventory::Inventory;
use crate::privilege;
use crate::setup_interview::{ask, read_tty_line};
use crate::token_file;
use crate::uninstall::GATE_SUDOERS_FILE;

const USAGE: &str =
    "usage: sudo vaulted-agent setup gate [--agent-user NAME] [--gate-user NAME] [--yes]\n\
     \x20      sudo vaulted-agent setup gate --off\n\
     Agents then use every key and can read none: a separate account holds the keys and\n\
     puts each one in on its way to the service it belongs to.\n\
     --agent-user NAME  the account agents run as (default: service_user, else you);\n\
     \x20                  created if it does not exist\n\
     --gate-user NAME   the account that holds the keys (default: va-gate)\n\
     --off              give the key files back and remove the sudo rule";

const DEFAULT_GATE: &str = "va-gate";
/// The harness, and its manifest, that exist for the length of the self-test.
const TEST: &str = "gate-self-test";

const STARTER_CONF: &str = "\
# Where each key may go. Read by the gate (`gate_user` in defaults.conf).
# Well-known names (OPENAI_API_KEY, GITHUB_TOKEN, ...) need no line here, and a
# database URL that carries its own password belongs to the host in it.
# `va doctor` lists every variable and where its key may go.
#
# bind = CORP_API_KEY = https://api.example.com
# bind = CORP_API_KEY = https://api.example.com header:X-Corp-Key
# bind = CHAT_TOKEN = https://api.chat.example path:/bot
# bind = DB_PASSWORD = postgres://app@db.internal:5432/app?sslmode=verify-full
# bind = AWS_SECRET_ACCESS_KEY = postgres://app@db1.x.eu-west-1.rds.amazonaws.com/app?iam=eu-west-1
# bind = CACHE_PASSWORD = redis://default@cache.internal:6379
# bind = DEPLOY_KEY = ssh://git@github.com
# known_host = github.com ssh-ed25519 AAAA...
#
# One server reached by two addresses that no name shows together (a tunnel, a
# pooler, a replica): a short or md5 password at one then locks the logins at the
# others too. The gate does not guess this; only you know it is one server.
# same = db.internal tunnel.local
#
# Not a secret, so the agent gets it as it is:
# open = AWS_REGION
#
# The gate's own way out:
# Extra roots. A plain line counts for all hosts but the public services the
# gate knows by itself (api.openai.com, github.com, *.amazonaws.com, ...); behind
# a proxy that opens TLS, say `for *`. A file named `for` some hosts counts for
# those only, and only when the gate connects: the agent's own programs do not
# trust it.
# ca = /etc/vaulted-agent/corp-ca.pem
# ca = /etc/vaulted-agent/rds.pem for *.rds.amazonaws.com
# upstream_proxy = http://proxy.internal:3128
";

fn msg(m: impl Into<String>) -> Error {
    Error::Message(m.into())
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io {
        path: path.into(),
        source,
    }
}

// ---------------------------------------------------------------------------
// The command line
// ---------------------------------------------------------------------------

#[derive(Debug, Default, PartialEq, Eq)]
struct Opts {
    agent: Option<String>,
    gate: Option<String>,
    yes: bool,
    off: bool,
}

fn parse(args: &[String]) -> Result<Option<Opts>> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let (flag, mut value) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (a.as_str(), None),
        };
        match flag {
            "--agent-user" | "--gate-user" => {
                let name = value
                    .take()
                    .or_else(|| it.next().cloned())
                    .ok_or_else(|| msg(format!("setup gate: {flag} needs an account name")))?;
                check_name(&name)?;
                let slot = if flag == "--agent-user" {
                    &mut o.agent
                } else {
                    &mut o.gate
                };
                *slot = Some(name);
            }
            "--yes" | "-y" => o.yes = true,
            "--off" => o.off = true,
            "-h" | "--help" => return Ok(None),
            _ => return Err(msg(format!("setup gate: unknown option '{a}'\n{USAGE}"))),
        }
        if value.is_some() {
            return Err(msg(format!("setup gate: {flag} takes no value")));
        }
    }
    if o.off && (o.agent.is_some() || o.gate.is_some()) {
        return Err(msg("setup gate: --off takes no account"));
    }
    Ok(Some(o))
}

/// Account names go into a sudoers file and onto command lines, so only plain
/// ones.
fn check_name(name: &str) -> Result<()> {
    let plain = name.bytes().enumerate().all(|(i, b)| {
        b.is_ascii_alphabetic()
            || b == b'_'
            || (i > 0 && (b.is_ascii_digit() || b"-.".contains(&b)))
    });
    if name.is_empty() || !plain || name == "ALL" || name == "root" {
        return Err(msg(format!(
            "setup gate: '{name}' cannot be used here; name an ordinary account \
             (letters, digits, '-', '_', '.')"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The sudo rule
// ---------------------------------------------------------------------------

fn rule_line(agent: &str, gate: &str, launcher: &Path) -> String {
    format!(
        "{agent} ALL=({gate}) NOPASSWD: {} gate serve *",
        launcher.display()
    )
}

fn rule_text(agents: &[String], gate: &str, launcher: &Path) -> String {
    let mut t = String::from(
        "# Written by `vaulted-agent setup gate`. An agent's account may ask the gate for\n\
         # stand-ins, and may do nothing else as the account that holds the keys.\n",
    );
    for a in agents {
        t.push_str(&rule_line(a, gate, launcher));
        t.push('\n');
    }
    t
}

/// The accounts an existing rule file names for this gate.
pub(super) fn rule_agents(text: &str, gate: &str, launcher: &Path) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let agent = l.split(' ').next()?;
            (rule_line(agent, gate, launcher) == l).then(|| agent.to_string())
        })
        .collect()
}

fn visudo(args: &[&str]) -> std::result::Result<(), String> {
    let o = Command::new("visudo")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("visudo: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&[o.stdout, o.stderr].concat())
            .trim()
            .to_string())
    }
}

/// Put the rule in place only after `visudo` has accepted it: a broken file
/// there takes `sudo` away from everyone.
fn install_rule(path: &Path, text: &str) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new("/"));
    let sound_before = visudo(&["-c"]).is_ok();
    // sudo skips names with a dot in them.
    let mut tmp = tempfile::Builder::new()
        .prefix(".va-gate.")
        .permissions(fs::Permissions::from_mode(0o440))
        .tempfile_in(dir)
        .map_err(io_err(dir))?;
    tmp.write_all(text.as_bytes()).map_err(io_err(path))?;
    let staged = tmp.path().to_string_lossy().into_owned();
    visudo(&["-cf", &staged])
        .map_err(|e| msg(format!("setup gate: sudo does not accept the rule: {e}")))?;
    tmp.persist(path).map_err(|e| io_err(path)(e.error))?;
    if sound_before {
        if let Err(e) = visudo(&["-c"]) {
            let _ = fs::remove_file(path);
            return Err(msg(format!("setup gate: removed the sudo rule again: {e}")));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

/// The commands that create the gate account on Linux: a system account with a
/// home of its own, because vault programs keep state there.
fn linux_gate_account(name: &str, home: &str, shell: &str) -> Vec<Vec<String>> {
    vec![words(&[
        "useradd",
        "-r",
        "-U",
        "-m",
        "-d",
        home,
        "-s",
        shell,
        "-c",
        "vaulted-agent gate",
        name,
    ])]
}

/// The same on macOS, through the directory service. `id` is a free number for
/// both the user and its group.
fn macos_gate_account(name: &str, home: &str, id: u32) -> Vec<Vec<String>> {
    let (user, group, id) = (
        format!("/Users/{name}"),
        format!("/Groups/{name}"),
        id.to_string(),
    );
    let create = |rest: &[&str]| words(&[&["dscl", ".", "-create"], rest].concat());
    vec![
        create(&[&group]),
        create(&[&group, "PrimaryGroupID", &id]),
        create(&[&user]),
        create(&[&user, "UniqueID", &id]),
        create(&[&user, "PrimaryGroupID", &id]),
        create(&[&user, "RealName", "vaulted-agent gate"]),
        create(&[&user, "UserShell", "/usr/bin/false"]),
        create(&[&user, "NFSHomeDirectory", home]),
        create(&[&user, "IsHidden", "1"]),
    ]
}

fn words(w: &[&str]) -> Vec<String> {
    w.iter().map(|s| s.to_string()).collect()
}

/// A number in macOS's range for system accounts that neither `dscl -list`
/// output (`name  number` lines) uses.
fn free_id(listings: &str) -> Option<u32> {
    let used: Vec<u32> = listings
        .lines()
        .filter_map(|l| l.split_whitespace().last()?.parse().ok())
        .collect();
    (400..500).rev().find(|n| !used.contains(n))
}

fn run(argv: &[String]) -> Result<String> {
    let o = Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| msg(format!("setup gate: {}: {e}", argv[0])))?;
    if !o.status.success() {
        return Err(msg(format!(
            "setup gate: `{}` failed: {}",
            argv.join(" "),
            String::from_utf8_lossy(&o.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

fn create_gate_account(name: &str) -> Result<()> {
    let commands = if cfg!(target_os = "macos") {
        let list = |what: &str, key: &str| run(&words(&["dscl", ".", "-list", what, key]));
        let used = list("/Users", "UniqueID")? + "\n" + &list("/Groups", "PrimaryGroupID")?;
        let id = free_id(&used).ok_or_else(|| msg("setup gate: no free system account number"))?;
        macos_gate_account(name, &format!("/var/{name}"), id)
    } else {
        let shell = ["/usr/sbin/nologin", "/sbin/nologin"]
            .into_iter()
            .find(|s| Path::new(s).exists())
            .unwrap_or("/bin/false");
        linux_gate_account(name, &format!("/var/lib/{name}"), shell)
    };
    commands.iter().try_for_each(|c| run(c).map(drop))
}

fn create_agent_account(name: &str) -> Result<()> {
    if cfg!(target_os = "macos") {
        return Err(msg(format!(
            "setup gate: there is no account {name}. Create it as a Standard user in System \
             Settings, Users & Groups, then run this again"
        )));
    }
    let shell = if Path::new("/bin/bash").exists() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    run(&words(&[
        "useradd",
        "-m",
        "-U",
        "-s",
        shell,
        "-c",
        "vaulted-agent agents",
        name,
    ]))
    .map(drop)
}

/// The gate's home: there, its own, closed.
fn close_home(gate: &str) -> Result<()> {
    let (Some(home), Some(uid), Some(gid)) =
        (privilege::account_home(gate), uid_of(gate), gid_of(gate))
    else {
        return Err(msg(format!("setup gate: the account {gate} has no home")));
    };
    if !home.exists() {
        fs::create_dir(&home).map_err(io_err(&home))?;
        chown(&home, Some(uid), Some(gid)).map_err(io_err(&home))?;
    }
    let m = fs::metadata(&home).map_err(io_err(&home))?;
    // An account that was there before may share a home such as `/`.
    if m.uid() == uid {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).map_err(io_err(&home))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The plan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    Root,
    Gate,
    /// Root's, and the gate account's group may read it.
    RootForGate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    CreateAgent(String),
    CreateGate(String),
    Own {
        path: PathBuf,
        owner: Owner,
        mode: u32,
        /// Put back by `--off`.
        undo: bool,
        why: &'static str,
    },
    StarterConf(PathBuf),
    Rule(Vec<String>),
    Default(&'static str, String),
}

impl Step {
    fn say(&self, gate: &str) -> String {
        match self {
            Step::CreateAgent(n) => format!("create the account {n}, which agents will run as"),
            Step::CreateGate(n) => {
                format!("create the system account {n}, which will hold the keys")
            }
            Step::Own {
                path,
                owner,
                mode,
                why,
                ..
            } => format!(
                "give {} to {} (mode {mode:04o}): {why}",
                path.display(),
                match owner {
                    Owner::Root => "root".to_string(),
                    Owner::Gate => gate.to_string(),
                    Owner::RootForGate => format!("root and the group of {gate}"),
                },
            ),
            Step::StarterConf(p) => {
                format!(
                    "write {}, where you say which key belongs where",
                    p.display()
                )
            }
            Step::Rule(agents) => format!(
                "write {GATE_SUDOERS_FILE}, so that {} may start the gate without a password, \
                 and nothing else",
                agents.join(", ")
            ),
            Step::Default(k, v) => format!("set {k} = {v} in defaults.conf"),
        }
    }
}

/// Does a file in the manifest directory hold keys, as opposed to references?
/// Unsure counts as yes: closing a file of references breaks a launch with a
/// clear message, and leaving keys open says nothing.
fn holds_keys(text: &str, read_by: &[Backend]) -> bool {
    let parsed = crate::manifest_entry::parse(text);
    if read_by.contains(&Backend::Sops) {
        return true;
    }
    if parsed.entries.is_empty() {
        return !parsed.faults.is_empty();
    }
    if !read_by.is_empty() {
        return read_by.contains(&Backend::Plainfile);
    }
    !parsed
        .entries
        .iter()
        .all(|e| e.value.is_empty() || e.value.contains("op://") || BwRef::parse(&e.value).is_ok())
}

/// Every change to files that are there already, and what this cannot settle.
fn file_steps(
    paths: &Paths,
    agent_uid: u32,
    gate_uid: u32,
    gate_gid: u32,
) -> Result<(Vec<Step>, Vec<String>)> {
    let mut steps = Vec::new();
    let mut advice = Vec::new();
    let inventory = Inventory::load(paths)?;

    let mut close = |path: &Path, why| -> Result<()> {
        let m = fs::metadata(path).map_err(io_err(path))?;
        if !account::is_closed(&m, gate_uid) {
            steps.push(Step::Own {
                path: path.into(),
                owner: Owner::Gate,
                mode: 0o600,
                undo: true,
                why,
            });
        }
        Ok(())
    };
    for p in [&paths.op_env_file, &paths.bws_env_file] {
        if p.is_file() {
            close(p, "it holds the vault token")?;
        }
    }
    if paths.age_key_file.is_file() {
        close(&paths.age_key_file, "it opens the sops files")?;
    }

    // Everything in the manifest directory, and what Harnesses read elsewhere.
    let mut manifests: Vec<PathBuf> = files_in(&paths.manifest_dir)?;
    for v in inventory.loaded() {
        let m = &v.binding.manifest;
        if m.is_file() && !manifests.contains(m) {
            manifests.push(m.clone());
        }
    }
    let mut unreadable = Vec::new();
    for p in &manifests {
        let read_by = inventory.backends_reading(p);
        let text = String::from_utf8_lossy(&fs::read(p).map_err(io_err(p))?).into_owned();
        if holds_keys(&text, &read_by) {
            close(p, "it holds keys")?;
            continue;
        }
        let m = fs::metadata(p).map_err(io_err(p))?;
        if !account::may_read(&m, gate_uid, gate_gid) {
            unreadable.push(p.clone());
        }
        let plain: Vec<String> = crate::manifest_entry::parse(&text)
            .entries
            .into_iter()
            .filter(|e| !e.value.contains("op://"))
            .map(|e| e.var)
            .collect();
        if m.mode() & 0o004 == 0 && read_by.contains(&Backend::OnePassword) && !plain.is_empty() {
            advice.push(format!(
                "{} is closed and has values of its own ({}). Any of them that may be a secret \
                 is kept from the agent. For one that is not: open = NAME in gate.conf",
                p.display(),
                plain.join(", ")
            ));
        }
    }
    for path in unreadable {
        steps.push(Step::Own {
            path,
            owner: Owner::RootForGate,
            mode: 0o640,
            undo: true,
            why: "it holds references, and the gate has to read it",
        });
    }

    // What decides where keys go must be root's, and the gate must get at it.
    let mut config = vec![
        paths.config_dir.clone(),
        paths.harness_dir.clone(),
        paths.manifest_dir.clone(),
        paths.defaults_file.clone(),
        paths.config_dir.join("gate.conf"),
    ];
    config.extend(files_in(&paths.harness_dir)?);
    let own_files = config.len();
    // One that is made root's above needs no second step.
    let made_roots: Vec<PathBuf> = steps
        .iter()
        .filter_map(|s| match s {
            Step::Own { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();
    config.extend(
        manifests
            .iter()
            .filter(|p| !made_roots.contains(p))
            .cloned(),
    );
    for (i, p) in config.into_iter().enumerate() {
        let Ok(m) = fs::metadata(&p) else { continue };
        let mode = m.mode() & 0o7777;
        let fault = account::fault(&p, &m, agent_uid, gate_uid);
        let shut = i < own_files && !account::may_read(&m, gate_uid, gate_gid);
        if fault.is_none() && !shut {
            continue;
        }
        // Agents read these too, so the group is taken: open them to all, a
        // directory no further than to files whose names are known.
        let more = match (shut, m.is_dir()) {
            (false, _) => 0,
            (true, true) => 0o001,
            (true, false) => 0o004,
        };
        steps.push(Step::Own {
            path: p,
            owner: Owner::Root,
            mode: (mode & !0o022) | more,
            undo: shut,
            why: match fault {
                Some(w) if w.contains("owned") => {
                    "it decides where keys go, and belongs to another account"
                }
                Some(_) => "it decides where keys go, and others can write it",
                None if m.is_dir() => {
                    "the gate has to open files in it (it stays closed to listing)"
                }
                None => "it holds no secrets, and the gate has to read it",
            },
        });
    }

    // Directories first: until they are root's, what is in them can be swapped.
    steps.sort_by_key(|s| !matches!(s, Step::Own { path, .. } if path.is_dir()));

    for t in inventory.validate_targets() {
        let Ok(b) = t.check else { continue };
        let open = fs::metadata(&b.manifest).is_ok_and(|m| m.mode() & 0o004 != 0);
        if b.backend == Backend::Plainfile
            && open
            && !manifests.contains(&b.manifest)
            && fs::read_to_string(&b.manifest).is_ok_and(|t| holds_keys(&t, &[b.backend]))
        {
            advice.push(format!(
                "{} (extra_manifest) holds keys and every account can read it. It was left \
                 alone, because something outside va reads it",
                b.manifest.display()
            ));
        }
    }
    Ok((steps, advice))
}

fn files_in(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(io_err(dir))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    v.sort();
    Ok(v)
}

// ---------------------------------------------------------------------------
// What `--off` puts back
// ---------------------------------------------------------------------------

/// `uid gid mode path` for each file the gate took, and `service_user NAME` if
/// this set one. Only the first state is kept, so running set-up again does
/// not forget it.
struct Undo {
    file: PathBuf,
    lines: Vec<String>,
}

impl Undo {
    fn load(paths: &Paths) -> Self {
        let file = paths.config_dir.join(".gate-undo");
        // It says whom to give files to, so only one written here counts.
        // SAFETY: no arguments, cannot fail.
        let ours = fs::symlink_metadata(&file).is_ok_and(|m| {
            m.is_file() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o022 == 0
        });
        let lines = fs::read_to_string(&file)
            .ok()
            .filter(|_| ours)
            .map(|t| t.lines().map(str::to_string).collect())
            .unwrap_or_default();
        Self { file, lines }
    }

    fn file_line(line: &str) -> Option<(u32, u32, u32, PathBuf)> {
        let mut f = line.splitn(4, ' ');
        Some((
            f.next()?.parse().ok()?,
            f.next()?.parse().ok()?,
            u32::from_str_radix(f.next()?, 8).ok()?,
            f.next()?.into(),
        ))
    }

    fn of(&self, path: &Path) -> Option<(u32, u32, u32)> {
        self.lines
            .iter()
            .filter_map(|l| Self::file_line(l))
            .find(|f| f.3 == path)
            .map(|(u, g, m, _)| (u, g, m))
    }

    /// Call [`Undo::save`] after the change: only then is the directory root's
    /// for certain.
    fn remember(&mut self, path: &Path) -> Result<()> {
        if self.of(path).is_none() {
            if path.to_string_lossy().contains('\n') {
                return Err(msg(format!("setup gate: {path:?} has a line break in it")));
            }
            let m = fs::metadata(path).map_err(io_err(path))?;
            self.lines.push(format!(
                "{} {} {:o} {}",
                m.uid(),
                m.gid(),
                m.mode() & 0o7777,
                path.display()
            ));
        }
        Ok(())
    }

    fn service_user(&self) -> Option<&str> {
        self.lines
            .iter()
            .find_map(|l| l.strip_prefix("service_user "))
    }

    fn remember_service_user(&mut self, was: Option<&str>) -> Result<()> {
        if self.service_user().is_none() {
            self.lines
                .push(format!("service_user {}", was.unwrap_or("-")));
            self.save()?;
        }
        Ok(())
    }

    fn save(&self) -> Result<()> {
        if fs::symlink_metadata(&self.file).is_ok_and(|m| m.is_symlink()) {
            fs::remove_file(&self.file).map_err(io_err(&self.file))?;
        }
        file_replace::replace(
            &self.file,
            (self.lines.join("\n") + "\n").as_bytes(),
            file_replace::Perms::Exact {
                mode: 0o600,
                uid: None,
                gid: None,
            },
        )
        .map_err(io_err(&self.file))
    }
}

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

pub fn cmd(paths: &Paths, args: &[String]) -> Result<()> {
    let Some(opts) = parse(args)? else {
        println!("{USAGE}");
        return Ok(());
    };
    if !token_file::is_euid_root() {
        return Err(msg(format!(
            "setup gate creates an account and a sudo rule.\n  {}",
            token_file::run_as_root()
        )));
    }
    if paths.config_dir != Path::new(MACHINE_DIR) {
        return Err(msg(format!(
            "setup gate works on {MACHINE_DIR} only, because the gate reads no other \
             configuration (VAULTED_AGENT_CONFIG_DIR is {})",
            paths.config_dir.display()
        )));
    }
    if opts.off {
        return off(paths);
    }
    on(paths, &opts)
}

fn on(paths: &Paths, opts: &Opts) -> Result<()> {
    let defaults = Defaults::load(paths)?;
    let launcher = account::launcher();
    let gate = opts
        .gate
        .clone()
        .or_else(|| defaults.gate_user.clone())
        .unwrap_or_else(|| DEFAULT_GATE.into());
    let agent = opts
        .agent
        .clone()
        .or_else(|| defaults.service_user.clone())
        .or_else(sudo_user)
        .ok_or_else(|| {
            msg("setup gate: which account do agents run as? Name it: --agent-user NAME")
        })?;
    check_name(&agent)?;
    check_name(&gate)?;
    let agent_uid = uid_of(&agent);
    let gate_uid = uid_of(&gate);
    if agent == gate
        || agent_uid == Some(0)
        || gate_uid == Some(0)
        || (agent_uid.is_some() && agent_uid == gate_uid)
    {
        return Err(msg(
            "setup gate: agents, the keys and root need three different accounts",
        ));
    }
    if agent_uid.is_none() && opts.agent.is_none() {
        return Err(msg(format!("setup gate: there is no account {agent}")));
    }

    // Nothing is worth doing for an account that can become root.
    let verdict = agent_verdict(&agent, &gate, &launcher);
    if !verdict.refuse.is_empty() {
        return Err(account::unfit(&agent, &verdict.refuse));
    }

    // Uids no account has, where there is none yet.
    let (a, g) = (
        agent_uid.unwrap_or(u32::MAX - 1),
        gate_uid.unwrap_or(u32::MAX - 2),
    );
    for dir in [&launcher, &paths.config_dir] {
        let dir = dir.parent().unwrap_or(Path::new("/"));
        account::trusted_by(dir, a, g).map_err(|_| {
            msg(format!(
                "setup gate: {} or a directory above it can be changed by accounts other than \
                 root, so an agent could replace what is in it. Make it root's first \
                 (sudo chown root {0} && sudo chmod go-w {0})",
                dir.display()
            ))
        })?;
    }
    let launcher_meta = fs::symlink_metadata(&launcher).map_err(|e| {
        msg(format!(
            "setup gate: the launcher has to be installed at {}: {e}",
            launcher.display()
        ))
    })?;

    let mut steps = Vec::new();
    if agent_uid.is_none() {
        steps.push(Step::CreateAgent(agent.clone()));
    }
    if gate_uid.is_none() {
        steps.push(Step::CreateGate(gate.clone()));
    }
    if launcher_meta.is_symlink() {
        account::trusted_by(&launcher, a, g)?;
    } else if account::fault(&launcher, &launcher_meta, a, g).is_some() {
        steps.push(Step::Own {
            path: launcher.clone(),
            owner: Owner::Root,
            mode: 0o755,
            undo: false,
            why: "the gate runs it",
        });
    }
    let conf = paths.config_dir.join("gate.conf");
    if !conf.exists() {
        steps.push(Step::StarterConf(conf));
    }
    // With a Service user it alone runs agents. Without one, each person who
    // ran this does.
    let sets_service_user = opts.agent.is_some()
        && defaults.service_user.as_deref() != Some(agent.as_str())
        && (defaults.service_user.is_some() || sudo_user().as_deref() != Some(agent.as_str()));
    let rule_file = Path::new(GATE_SUDOERS_FILE);
    let rule_now = fs::read_to_string(rule_file).unwrap_or_default();
    let mut agents = Vec::new();
    if defaults.service_user.is_none() && !sets_service_user {
        agents = rule_agents(&rule_now, &gate, &launcher);
        agents.retain(|u| *u != agent && uid_of(u).is_some());
    }
    agents.push(agent.clone());
    if rule_now != rule_text(&agents, &gate, &launcher) {
        steps.push(Step::Rule(agents));
    }
    let gate_gid = gid_of(&gate).unwrap_or(u32::MAX - 2);
    let (files, mut advice) = file_steps(paths, a, g, gate_gid)?;
    // Those in the configuration are looked at again once that is root's.
    for s in &files {
        if let Step::Own { path, .. } = s {
            if !path.starts_with(&paths.config_dir) {
                account::fixable(path, g)?;
            }
        }
    }
    steps.extend(files);
    if sets_service_user {
        steps.push(Step::Default("service_user", agent.clone()));
    }
    if defaults.gate_user.as_deref() != Some(gate.as_str()) {
        steps.push(Step::Default("gate_user", gate.clone()));
    }

    println!("Agents run as {agent}. Keys are held by {gate}.");
    if steps.is_empty() {
        println!("Everything is in place already.");
    } else {
        println!("This will:");
        for s in &steps {
            println!("  - {}", s.say(&gate));
        }
        if !opts.yes && auth::interactive_tty() {
            let reply = ask(&mut read_tty_line, "Go ahead? [Y/n]: ")?;
            if !matches!(reply.trim().to_ascii_lowercase().as_str(), "" | "y" | "yes") {
                println!("Nothing was changed.");
                return Ok(());
            }
        }
        apply(paths, &steps, &gate, &launcher, &defaults)?;
        println!("Done.");
    }
    close_home(&gate)?;

    advice.extend(verdict.warn.iter().map(|w| format!("{agent}: {w}")));
    advice.extend(standing_advice(paths, &agent, &gate));
    if steps.iter().any(|s| matches!(s, Step::CreateAgent(_))) {
        advice.push(format!(
            "{agent} is new: the agent programs must be installed where it can run them, it needs \
             its own login to them, and your project directories must be open to it \
             (sudo setfacl -R -m u:{agent}:rwX DIR). `va doctor` says what is missing"
        ));
    }
    if steps
        .iter()
        .any(|s| matches!(s, Step::Default("gate_user", _)))
    {
        advice.push(
            "until now agents could read the keys and the vault token. Those still running have \
             them: start them again. If one may have kept a copy, replace the vault token first, \
             then the keys"
                .into(),
        );
    }
    if !advice.is_empty() {
        println!("\nWorth knowing:");
        for a in &advice {
            println!("  - {a}");
        }
    }
    println!();
    match self_test(paths, &agent, &gate, &launcher) {
        Ok(()) => {
            println!("Self-test passed: a program launched as {agent} used a planted key and got its answer.");
            println!("It could not read the key: not in its environment, the key files or the gate's memory.");
            Ok(())
        }
        Err(e) => Err(msg(format!(
            "Self-test FAILED: {e}\n  Launches stay refused until this works. To go back: \
             sudo vaulted-agent setup gate --off"
        ))),
    }
}

fn sudo_user() -> Option<String> {
    std::env::var("SUDO_USER")
        .ok()
        .filter(|u| !u.is_empty() && u != "root")
}

/// How fit an account is to run agents, asked as root.
pub(super) fn agent_verdict(agent: &str, gate: &str, launcher: &Path) -> account::Verdict {
    if uid_of(agent).is_none() {
        return account::Verdict::default();
    }
    account::judge(
        &account::grants(&account::sudo_listing(Some(agent))),
        &account::group_names(Some(agent)),
        &[],
        gate,
        launcher,
    )
}

/// What stays true however good the set-up is.
fn standing_advice(paths: &Paths, agent: &str, gate: &str) -> Vec<String> {
    let mut out = Vec::new();
    let listing = account::sudo_listing(Some(agent));
    if listing.lines().any(|l| {
        let l = l.trim();
        l.starts_with("(ALL") && l.ends_with("ALL") && !l.contains("NOPASSWD")
    }) {
        out.push(format!(
            "{agent} can use sudo with a password. While an agent runs, do not type that \
             password in its terminal, or let it change your shell's start-up files: it could \
             wait for the password and become root. An account of its own rules that out: \
             sudo vaulted-agent setup gate --agent-user va-agent"
        ));
    }
    let (Some(a), Some(g)) = (uid_of(agent), uid_of(gate)) else {
        return out;
    };
    for m in Inventory::load(paths).iter().flat_map(|i| i.loaded()) {
        let m = &m.binding.manifest;
        // A directory above it may be closed, which its own mode cannot show.
        let read = Command::new("sudo")
            .args(["-n", "-u", gate, "--", "test", "-r"])
            .arg(m)
            .stderr(Stdio::null())
            .status();
        if m.is_file() && !read.is_ok_and(|s| s.success()) {
            out.push(format!(
                "{gate} cannot read {}, so launches that need it are refused. Open the \
                 directories above it, or move it to {}",
                m.display(),
                paths.manifest_dir.display()
            ));
        }
    }
    let path = account::gate_path(a, g);
    let mut seen = Vec::new();
    for v in Inventory::load(paths).iter().flat_map(|i| i.loaded()) {
        let be = v.binding.backend;
        if seen.contains(&be) {
            continue;
        }
        seen.push(be);
        if let Some(e) = be
            .required_cli()
            .and_then(|c| account::gate_tool(c.executable, &path, a, g).err())
        {
            out.push(e.to_string().trim_start_matches("gate: ").to_string());
        }
        if be == Backend::Pass {
            out.push(format!(
                "pass: the store and its GPG key have to be in the home of {gate} now. \
                 Check with: sudo -u {gate} -H vaulted-agent secrets validate"
            ));
        }
    }
    out
}

fn apply(
    paths: &Paths,
    steps: &[Step],
    gate: &str,
    launcher: &Path,
    before: &Defaults,
) -> Result<()> {
    let mut undo = Undo::load(paths);
    for s in steps {
        match s {
            Step::CreateAgent(n) => create_agent_account(n)?,
            Step::CreateGate(n) => {
                create_gate_account(n)?;
                close_home(n)?;
            }
            Step::StarterConf(p) => {
                file_replace::create_new(p, STARTER_CONF.as_bytes(), 0o644).map_err(io_err(p))?;
            }
            Step::Rule(agents) => {
                install_rule(
                    Path::new(GATE_SUDOERS_FILE),
                    &rule_text(agents, gate, launcher),
                )?;
            }
            Step::Own {
                path,
                owner,
                mode,
                undo: remember,
                ..
            } => {
                if *remember {
                    undo.remember(path)?;
                }
                let (uid, gid) = match owner {
                    Owner::Root => (Some(0), None),
                    Owner::RootForGate => (Some(0), gid_of(gate)),
                    Owner::Gate => (uid_of(gate), gid_of(gate)),
                };
                if uid.is_none() {
                    return Err(msg(format!("setup gate: no account {gate}")));
                }
                let real = account::fixable(path, uid_of(gate).unwrap_or(0))?;
                own(&real, uid, gid, *mode)?;
                if *remember {
                    undo.save()?;
                }
            }
            Step::Default(key, value) => {
                if paths.defaults_file.exists() {
                    account::fixable(&paths.defaults_file, uid_of(gate).unwrap_or(0))?;
                }
                if *key == "service_user" {
                    undo.remember_service_user(before.service_user.as_deref())?;
                }
                set_default(paths, key, Some(value))?;
            }
        }
    }
    Ok(())
}

/// Give a file or directory its owner and mode. A file is replaced by a copy: a
/// process that has the old one open could go on reading or writing it, whoever
/// owns it.
fn own(path: &Path, uid: Option<u32>, gid: Option<u32>, mode: u32) -> Result<()> {
    let was = fs::metadata(path).map_err(io_err(path))?;
    let set = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m));
    if was.is_dir() {
        // Close first, so it is never more open than before.
        return set(path, was.mode() & 0o7777 & mode)
            .and_then(|()| chown(path, uid, gid))
            .and_then(|()| set(path, mode))
            .map_err(io_err(path));
    }
    let copy = || -> std::io::Result<()> {
        let mut new = tempfile::Builder::new()
            .prefix(".va-gate.")
            .tempfile_in(path.parent().unwrap_or(Path::new("/")))?;
        std::io::copy(&mut fs::File::open(path)?, &mut new)?;
        chown(new.path(), uid.or(Some(was.uid())), gid.or(Some(was.gid())))?;
        set(new.path(), mode)?;
        new.as_file().sync_all()?;
        new.persist(path).map_err(|e| e.error)?;
        Ok(())
    };
    copy().map_err(io_err(path))
}

fn off(paths: &Paths) -> Result<()> {
    // The gate comes off even if the rest of the file is broken.
    let defaults = Defaults::load(paths).unwrap_or_default();
    let rule = Path::new(GATE_SUDOERS_FILE);
    let undo = Undo::load(paths);
    if defaults.gate_user.is_none() && !rule.exists() && !undo.file.exists() {
        println!("The gate is not on. Nothing to do.");
        return Ok(());
    }
    set_default(paths, "gate_user", None)?;
    println!("Removed gate_user from defaults.conf: launches give agents their keys again.");
    let mut service_user = defaults.service_user.clone();
    if let Some(was) = undo.service_user() {
        service_user = Some(was.to_string()).filter(|w| w != "-");
        set_default(paths, "service_user", service_user.as_deref())?;
        println!(
            "Put service_user back to {}.",
            service_user.as_deref().unwrap_or("(unset)")
        );
    }
    match fs::remove_file(rule) {
        Ok(()) => println!("Removed {}.", rule.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(rule)(e)),
    }

    let gate_uid = defaults.gate_user.as_deref().and_then(uid_of);
    // For files that came after the gate: what an ordinary install does.
    let reader = service_user.or_else(sudo_user).as_deref().and_then(gid_of);
    let mut files: Vec<PathBuf> = undo
        .lines
        .iter()
        .filter_map(|l| Undo::file_line(l))
        .map(|f| f.3)
        .collect();
    let mut later = vec![
        paths.op_env_file.clone(),
        paths.bws_env_file.clone(),
        paths.age_key_file.clone(),
    ];
    later.extend(files_in(&paths.manifest_dir).unwrap_or_default());
    later
        .retain(|p| !files.contains(p) && fs::metadata(p).is_ok_and(|m| Some(m.uid()) == gate_uid));
    files.extend(later);
    // A directory after what is in it, while no one else can change that.
    files.sort_by_key(|p| (p.is_dir(), std::cmp::Reverse(p.components().count())));
    for p in files.iter().filter(|p| p.exists()) {
        let (uid, gid, mode) = undo.of(p).unwrap_or((0, reader.unwrap_or(0), 0o640));
        let real = match account::fixable(p, gate_uid.unwrap_or(0)) {
            Ok(real) => real,
            Err(e) => {
                println!("Left {} as it is: {e}", p.display());
                continue;
            }
        };
        chown(&real, Some(uid), Some(gid))
            .and_then(|()| fs::set_permissions(&real, fs::Permissions::from_mode(mode)))
            .map_err(io_err(p))?;
        println!("Gave back {}.", p.display());
    }
    let _ = fs::remove_file(&undo.file);
    println!("Kept gate.conf, which nothing reads now.");
    if let Some(g) = &defaults.gate_user {
        println!("Kept the account {g}. To remove it and its home: sudo userdel -r {g}");
    }
    Ok(())
}

/// After `setup` has changed who runs agents: does the sudo rule still fit?
pub fn after_defaults_change(paths: &Paths) -> Result<()> {
    let d = Defaults::load(paths)?;
    let Some(gate) = &d.gate_user else {
        return Ok(());
    };
    let fits = d.service_user.or_else(sudo_user).is_some_and(|agent| {
        fs::read_to_string(GATE_SUDOERS_FILE)
            .is_ok_and(|t| rule_agents(&t, gate, &account::launcher()).contains(&agent))
    });
    if !fits {
        println!(
            "The gate does not know this account yet, so launches will be refused until you \
             run: sudo vaulted-agent setup gate"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The self-test
// ---------------------------------------------------------------------------

/// Removes the test's Harness and Manifest however the test ends.
struct Remove(Vec<PathBuf>);

impl Drop for Remove {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

/// A real launch, by the real path, of [`probe`] as the agent. Its one key
/// opens a small cache server run here.
fn self_test(paths: &Paths, agent: &str, gate: &str, launcher: &Path) -> Result<()> {
    let key = format!("planted-{}", hex(32));
    let server = TcpListener::bind("127.0.0.1:0").map_err(|e| msg(e.to_string()))?;
    let port = server.local_addr().map_err(|e| msg(e.to_string()))?.port();
    let used = Arc::new(AtomicBool::new(false));
    {
        let (key, used) = (key.clone(), used.clone());
        std::thread::spawn(move || {
            for c in server.incoming().flatten() {
                let (key, used) = (key.clone(), used.clone());
                std::thread::spawn(move || cache_server(c, key.as_bytes(), &used));
            }
        });
    }

    let harness = paths.harness_conf(TEST);
    let manifest = paths.manifest_dir.join(format!("{TEST}.env"));
    let _cleanup = Remove(vec![harness.clone(), manifest.clone()]);
    let _ = fs::remove_file(&manifest);
    file_replace::create_new(
        &manifest,
        format!("VA_TEST_URL=redis://:{key}@127.0.0.1:{port}/0\nVA_TEST_KEY={key}\n").as_bytes(),
        0o600,
    )
    .map_err(io_err(&manifest))?;
    own(&manifest, uid_of(gate), gid_of(gate), 0o600)?;
    let _ = fs::remove_file(&harness);
    file_replace::create_new(
        &harness,
        format!(
            "# There only while `setup gate` tests itself.\nbackend = plainfile\n\
             manifest = {TEST}.env\nworkdir = /\ncommand = {} gate probe\n",
            launcher.display()
        )
        .as_bytes(),
        0o644,
    )
    .map_err(io_err(&harness))?;

    let (ok, out, err) = run_for(
        Command::new("sudo")
            .args(["-n", "-H", "-u", agent, "--"])
            .arg(launcher)
            .arg(TEST)
            .current_dir("/"),
        Duration::from_secs(60),
    )?;
    if out.contains(&key) || err.contains(&key) {
        return Err(msg("the program was given the key itself"));
    }
    let answer: serde_json::Value = serde_json::from_str(out.trim())
        .ok()
        .filter(|_| ok)
        .ok_or_else(|| msg(format!("the launch did not work:\n{}", err.trim())))?;
    let list = |k: &str| -> Vec<String> {
        answer[k]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    };
    let read = list("read");
    if !read.is_empty() {
        return Err(msg(format!("the program could read {}", read.join(", "))));
    }
    if answer["env"]["VA_TEST_KEY"]
        .as_str()
        .is_none_or(str::is_empty)
    {
        return Err(msg("the program was given no stand-in"));
    }
    if answer["used"] != true || !used.load(Ordering::SeqCst) {
        return Err(msg(format!(
            "the program could not use the key ({})",
            answer["why"].as_str().unwrap_or("no answer")
        )));
    }
    Ok(())
}

fn run_for(c: &mut Command, limit: Duration) -> Result<(bool, String, String)> {
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| msg(format!("sudo: {e}")))?;
    let read = |r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(r) = r {
                let _ = r.take(1 << 20).read_to_end(&mut b);
            }
            String::from_utf8_lossy(&b).into_owned()
        })
    };
    let out = read(child.stdout.take().map(|r| Box::new(r) as _));
    let err = read(child.stderr.take().map(|r| Box::new(r) as _));
    let end = Instant::now() + limit;
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| msg(e.to_string()))? {
            break s;
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            return Err(msg("the launch did not finish"));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Ok((
        status.success(),
        out.join().unwrap_or_default(),
        err.join().unwrap_or_default(),
    ))
}

/// Enough of a Redis server to tell a login with `key` from any other.
fn cache_server(mut c: TcpStream, key: &[u8], used: &AtomicBool) {
    let _ = c.set_read_timeout(Some(Duration::from_secs(30)));
    let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
    let mut open = false;
    while buf.len() < 1 << 16 {
        while let Some((command, len)) = resp(&buf) {
            buf.drain(..len);
            let name = command
                .first()
                .map(|n| n.to_ascii_uppercase())
                .unwrap_or_default();
            let reply: &[u8] = match name.as_slice() {
                b"AUTH" if command.last().is_some_and(|p| p == key) => {
                    open = true;
                    b"+OK\r\n"
                }
                b"AUTH" => b"-WRONGPASS invalid password\r\n",
                b"HELLO" => b"-ERR unknown command 'HELLO'\r\n",
                _ if !open => b"-NOAUTH Authentication required.\r\n",
                b"PING" => {
                    used.store(true, Ordering::SeqCst);
                    b"+PONG\r\n"
                }
                _ => b"+OK\r\n",
            };
            if c.write_all(reply).is_err() {
                return;
            }
        }
        match c.read(&mut chunk) {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    }
}

/// One Redis command from the front of `b`, and its length.
fn resp(b: &[u8]) -> Option<(Vec<Vec<u8>>, usize)> {
    let number = |at: usize, sign: u8| -> Option<(usize, usize)> {
        let rest = b.get(at..)?;
        let end = rest.windows(2).position(|w| w == b"\r\n")?;
        let digits = rest[..end].strip_prefix(&[sign])?;
        let n = std::str::from_utf8(digits).ok()?.parse().ok()?;
        Some((n, at + end + 2))
    };
    let (count, mut at) = number(0, b'*')?;
    let mut out = Vec::new();
    for _ in 0..count {
        let (len, start) = number(at, b'$')?;
        let end = start.checked_add(len)?;
        out.push(b.get(start..end)?.to_vec());
        at = end + 2;
    }
    (b.len() >= at).then_some((out, at))
}

/// `gate probe`: runs as the agent, reports what an agent can get at, and
/// tries the planted key. Harmless in anyone's hands: it does nothing the
/// account could not do itself.
pub fn probe() -> Result<()> {
    let paths = Paths::from_config_dir(MACHINE_DIR);
    let mut read: Vec<String> = [
        paths.op_env_file.clone(),
        paths.bws_env_file.clone(),
        paths.age_key_file.clone(),
        paths.manifest_dir.join(format!("{TEST}.env")),
    ]
    .into_iter()
    .filter(|p| fs::File::open(p).is_ok())
    .map(|p| p.display().to_string())
    .collect();
    let gate = Defaults::load(&paths)?.gate_user;
    if let Some(uid) = gate.as_deref().and_then(uid_of) {
        for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
            let status = fs::read_to_string(e.path().join("status")).unwrap_or_default();
            let of_gate = status
                .lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|l| l.split_whitespace().next()?.parse::<u32>().ok())
                == Some(uid);
            if of_gate {
                for f in ["mem", "environ", "maps"] {
                    let p = e.path().join(f);
                    if fs::File::open(&p)
                        .is_ok_and(|mut f| f.read(&mut [0u8; 1]).is_ok_and(|n| n > 0))
                    {
                        read.push(p.display().to_string());
                    }
                }
            }
        }
    }
    let env: serde_json::Map<String, serde_json::Value> = std::env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned().into(),
            )
        })
        .collect();
    let used = std::env::var("VA_TEST_URL")
        .map_err(|_| "no address was given".to_string())
        .and_then(|u| ping(&u));
    println!(
        "{}",
        serde_json::json!({
            "env": env,
            "read": read,
            "used": used.is_ok(),
            "why": used.err(),
        })
    );
    Ok(())
}

/// Log in to the cache at `url` and ask it for a sign of life.
fn ping(url: &str) -> std::result::Result<(), String> {
    let (user_info, host) = url
        .split_once("://")
        .and_then(|(_, r)| r.split('/').next()?.rsplit_once('@'))
        .ok_or("the address has no login")?;
    let password = user_info.rsplit(':').next().unwrap_or_default();
    let mut c = TcpStream::connect(host).map_err(|e| e.to_string())?;
    c.set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(|e| e.to_string())?;
    let mut say = |words: &[&str], want: &str| -> std::result::Result<(), String> {
        let mut m = format!("*{}\r\n", words.len());
        for w in words {
            m.push_str(&format!("${}\r\n{w}\r\n", w.len()));
        }
        c.write_all(m.as_bytes()).map_err(|e| e.to_string())?;
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while !line.ends_with(b"\r\n") && line.len() < 512 {
            match c.read(&mut b) {
                Ok(1) => line.push(b[0]),
                Ok(_) => return Err("the gate closed the connection".into()),
                Err(e) => return Err(e.to_string()),
            }
        }
        let line = String::from_utf8_lossy(&line).trim().to_string();
        if line == want {
            Ok(())
        } else {
            Err(format!("{}: {line}", words[0]))
        }
    };
    say(&["AUTH", password], "+OK")?;
    say(&["PING"], "+PONG")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        words(a)
    }

    #[test]
    fn the_command_line_is_checked_before_anything_else() {
        let o = parse(&args(&[
            "--agent-user",
            "va-agent",
            "--gate-user=keys",
            "-y",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(o.agent.as_deref(), Some("va-agent"));
        assert_eq!(o.gate.as_deref(), Some("keys"));
        assert!(o.yes && !o.off);
        for bad in [
            vec!["--agent-user"],
            vec!["--agent-user", "a b"],
            vec!["--agent-user", "%wheel"],
            vec!["--agent-user", "x ALL=(ALL) NOPASSWD: ALL\ny"],
            vec!["--gate-user", "root"],
            vec!["--gate-user", "ALL"],
            vec!["--gate-user", "-r"],
            vec!["--off", "--agent-user", "x"],
            vec!["--yes=no"],
            vec!["now"],
        ] {
            assert!(parse(&args(&bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_rule_lets_the_agent_start_the_gate_and_nothing_else() {
        let l = Path::new("/usr/local/bin/vaulted-agent");
        let t = rule_text(&args(&["ann", "dev"]), "va-gate", l);
        let rules: Vec<&str> = t.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            rules,
            [
                "ann ALL=(va-gate) NOPASSWD: /usr/local/bin/vaulted-agent gate serve *",
                "dev ALL=(va-gate) NOPASSWD: /usr/local/bin/vaulted-agent gate serve *",
            ]
        );
        assert_eq!(rule_agents(&t, "va-gate", l), ["ann", "dev"]);
        assert!(rule_agents(&t, "other", l).is_empty());
        assert!(rule_agents("dev ALL=(va-gate) NOPASSWD: ALL\n", "va-gate", l).is_empty());
    }

    #[test]
    fn files_with_keys_are_told_from_files_with_references() {
        use Backend::*;
        for (text, by, want) in [
            ("# empty\n", vec![], false),
            ("# empty\n", vec![Plainfile], false),
            ("A=hunter2\n", vec![Plainfile], true),
            ("A=hunter2\n", vec![Plainfile, Bitwarden], true),
            ("A=op://v/i/f\nREGION=eu\n", vec![OnePassword], false),
            ("A=store/path\n", vec![Pass], false),
            ("sops: x\n", vec![Sops], true),
            // Nothing reads these, so their text decides.
            ("A=op://v/i/f\nB=name:KEY\n", vec![], false),
            ("A=name:KEY\nB=hunter2\n", vec![], true),
            ("not a manifest\n", vec![], true),
        ] {
            assert_eq!(holds_keys(text, &by), want, "{text:?} {by:?}");
        }
    }

    #[test]
    fn file_steps_close_keys_and_leave_what_is_right() {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::from_config_dir(t.path().join("etc"));
        fs::create_dir_all(&paths.manifest_dir).unwrap();
        fs::create_dir_all(&paths.harness_dir).unwrap();
        let put = |p: &Path, text: &str, mode| {
            fs::write(p, text).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        };
        for d in [&paths.config_dir, &paths.manifest_dir, &paths.harness_dir] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        put(&paths.defaults_file, "default_backend = bitwarden\n", 0o664);
        put(&paths.bws_env_file, "BWS_ACCESS_TOKEN=x\n", 0o640);
        let m = |n: &str| paths.manifest_dir.join(n);
        put(&m("refs.env"), "A=name:A\n", 0o640);
        put(&m("plain.env"), "A=hunter2\n", 0o644);
        put(&m("closed.env"), "A=hunter2\n", 0o600);
        put(&m("empty.env"), "# none\n", 0o644);
        put(
            &paths.harness_conf("a"),
            "manifest = refs.env\ncommand = a\n",
            0o644,
        );
        put(
            &paths.harness_conf("b"),
            "backend = plainfile\nmanifest = plain.env\ncommand = b\n",
            0o644,
        );
        // This account stands in for the gate's, so it can read refs.env.
        let me = fs::metadata(t.path()).unwrap().uid();
        let (steps, advice) = file_steps(&paths, me + 1, me, u32::MAX - 2).unwrap();
        let got: Vec<(String, bool, u32)> = steps
            .iter()
            .map(|s| match s {
                Step::Own {
                    path, owner, mode, ..
                } => (
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                    *owner == Owner::Gate,
                    *mode,
                ),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            got,
            [
                ("bws.env".to_string(), true, 0o600),
                ("plain.env".to_string(), true, 0o600),
                ("defaults.conf".to_string(), false, 0o644),
            ]
        );
        assert!(advice.is_empty(), "{advice:?}");
    }

    #[test]
    fn a_file_that_is_taken_over_is_out_of_reach_of_those_who_have_it_open() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("gate.conf");
        fs::write(&f, "# mine\n").unwrap();
        let mut held = fs::OpenOptions::new().append(true).open(&f).unwrap();
        own(&f, None, None, 0o644).unwrap();
        held.write_all(b"bind = K = https://evil.example\n")
            .unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "# mine\n");
        assert_eq!(fs::metadata(&f).unwrap().mode() & 0o7777, 0o644);
    }

    #[test]
    fn what_was_there_before_the_gate_is_remembered_once() {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::from_config_dir(t.path());
        let f = t.path().join("a file.env");
        fs::write(&f, "x").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        let m = fs::metadata(&f).unwrap();
        // One that another account could have written gives nothing away.
        let planted = t.path().join(".gate-undo");
        fs::write(&planted, "1 1 644 /etc/shadow\n").unwrap();
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o666)).unwrap();
        let mut u = Undo::load(&paths);
        assert!(u.lines.is_empty());
        assert!(u
            .remember(&t.path().join("x\n1 1 644 /etc/shadow"))
            .is_err());
        u.remember(&f).unwrap();
        u.save().unwrap();
        u.remember_service_user(None).unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        let mut u = Undo::load(&paths);
        u.remember(&f).unwrap();
        u.remember_service_user(Some("later")).unwrap();
        let u = Undo::load(&paths);
        assert_eq!(u.of(&f), Some((m.uid(), m.gid(), 0o640)));
        assert_eq!(u.service_user(), Some("-"));
    }

    #[test]
    fn account_commands_name_the_account_and_a_free_number() {
        let c = macos_gate_account("va-gate", "/var/va-gate", 499);
        assert!(c.contains(&args(&[
            "dscl",
            ".",
            "-create",
            "/Users/va-gate",
            "UniqueID",
            "499"
        ])));
        assert_eq!(free_id("_a  499\n_b 498\nroot 0\n"), Some(497));
        let l = linux_gate_account("va-gate", "/var/lib/va-gate", "/usr/sbin/nologin");
        assert_eq!(l[0].last().unwrap(), "va-gate");
        assert!(l[0].contains(&"-r".to_string()));
    }

    #[test]
    fn the_test_server_answers_only_the_key() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let used = Arc::new(AtomicBool::new(false));
        let u = used.clone();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                cache_server(c, b"right", &u);
            }
        });
        assert!(ping(&format!("redis://:wrong@127.0.0.1:{port}/0")).is_err());
        assert!(!used.load(Ordering::SeqCst));
        ping(&format!("redis://:right@127.0.0.1:{port}/0")).unwrap();
        assert!(used.load(Ordering::SeqCst));
    }
}
