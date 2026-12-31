//! `gate serve`: the process that holds the keys, under the gate account.

use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::conf::GateConf;
use super::core::Scheme;
use super::{account, http, mysql, net, plan, postgres, redis, ssh, Ctx, Shared};
use crate::auth::{TokenCache, TokenKind, TokenSource};
use crate::backend::{self, ResolveInput};
use crate::config::{Backend, Harness, Paths};
use crate::defaults::Defaults;
use crate::error::{Error, Result};
use crate::inventory::{Binding, Inventory};
use crate::secret::SecretValue;

/// The only configuration a gate reads: never the caller's idea of one.
pub const MACHINE_DIR: &str = "/etc/vaulted-agent";

/// Entry point for `gate serve NAME [-m M]` and `gate serve --backend B -m M`.
///
/// Returns in the parent once the session is up (or refused). The session
/// itself is a detached child that ends with the agent.
pub fn cmd(args: &[String]) -> Result<()> {
    let Some((first, args)) = args.split_first() else {
        return Err(usage());
    };
    match first.as_str() {
        "serve" => {}
        // What `setup gate` launches as the agent of its self-test.
        "probe" => return super::setup::probe(),
        _ => return Err(usage()),
    }
    account::harden()?;
    let paths = Paths::from_config_dir(MACHINE_DIR);
    let agent_uid = account::agent_uid()?;
    account::detach(|| session(&paths, args, agent_uid))
}

fn usage() -> Error {
    Error::Message(
        "gate serve NAME [-m MANIFEST] is started by the launcher; to set the gate up, run: \
         sudo vaulted-agent setup gate"
            .into(),
    )
}

struct Ask {
    pid: u32,
    /// The asking side sent a Manager token.
    token: bool,
}

fn read_ask() -> Result<Ask> {
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(1 << 16)
        .read_line(&mut line)
        .map_err(|e| Error::Message(format!("gate: {e}")))?;
    let v: serde_json::Value = serde_json::from_str(&line)
        .map_err(|_| Error::Message("gate serve is started by the launcher, not by hand".into()))?;
    let pid = v["pid"]
        .as_u64()
        .and_then(|p| u32::try_from(p).ok())
        .ok_or_else(|| Error::Message("gate: no launcher pid".into()))?;
    // auth_mode = prompt: the person typed the Manager token at the launcher.
    let mut token = false;
    for name in [TokenKind::Bws, TokenKind::Op].map(TokenKind::env_var) {
        if let Some(t) = v["token"][name].as_str() {
            std::env::set_var(name, t);
            token = true;
        }
    }
    Ok(Ask { pid, token })
}

/// Set up one session. What it returns serves until the agent is gone.
fn session(paths: &Paths, args: &[String], agent_uid: u32) -> Result<account::Serving> {
    let ask = read_ask()?;
    let agent = account::Watch::new(ask.pid, agent_uid)?;
    account::trusted(&paths.defaults_file, agent_uid)?;
    let defaults = Defaults::load(paths)?;
    for keys in [&paths.op_env_file, &paths.bws_env_file, &paths.age_key_file] {
        account::closed(keys)?;
    }
    let (binding, aliases) = select(paths, &defaults, args, agent_uid)?;
    let conf_file = paths.config_dir.join("gate.conf");
    let conf = match std::fs::read_to_string(&conf_file) {
        Ok(t) => {
            account::trusted(&conf_file, agent_uid)?;
            GateConf::parse(&t)?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => GateConf::default(),
        Err(e) => {
            return Err(Error::Io {
                path: conf_file,
                source: e,
            })
        }
    };
    for ca in &conf.ca {
        account::trusted(Path::new(&ca.path), agent_uid)?;
    }
    if ask.token {
        nothing_to_mix(&binding, &conf)?;
    }
    let mut secrets = resolve(paths, &defaults, &binding, agent_uid)?;
    let mut literals = literals(&binding);
    let own_words = |var: &str| !ask.token || literals.iter().any(|l| l == var);
    let key_file = match secrets.get(KEY_FILE).map(|v| v.expose().to_string()) {
        Some(p)
            if p.starts_with('/')
                && own_words(KEY_FILE)
                && !conf.open.iter().any(|o| o == KEY_FILE) =>
        {
            secrets.insert(KEY_FILE.into(), read_key_file(Path::new(&p), agent_uid)?);
            literals.retain(|l| l != KEY_FILE);
            true
        }
        _ => false,
    };

    let mut random = |n: usize| hex(n);
    let mut p = plan::plan(&secrets, &literals, &aliases, &conf, &mut random)?;
    drop(secrets);

    let dir = SessionDir::new()?;
    let ca = http::Ca::new()?;
    let net = net::Net::new(conf)?;
    let bundle = dir.0.join("ca.pem");
    let own = dir.0.join("gate-ca.pem");
    write_public(&own, &ca.pem())?;
    write_public(&bundle, &format!("{}{}", ca.pem(), net.roots_pem()))?;
    if let (true, Some(v)) = (key_file, p.env.get_mut(KEY_FILE)) {
        let file = dir.0.join("google.json");
        write_public(&file, v)?;
        *v = file.display().to_string();
    }

    let ctx: Shared = Arc::new(Ctx {
        patterns: p.ring.scrubber(),
        ring: std::mem::take(&mut p.ring),
        net,
        local_tls: ca.local_config()?,
        agent_uid,
    });

    p.notes.extend(risky(&ctx, &p.locals));
    let postgres = |l: &&plan::Local| l.bind.dest.scheme == Scheme::Postgres;
    let logins: Vec<_> = p.locals.iter().filter(postgres).cloned().collect();
    let mut ports = Vec::new();
    for l in &p.locals {
        let (listener, port) = listen()?;
        ports.push(port);
        let (ctx, l, logins) = (ctx.clone(), l.clone(), logins.clone());
        std::thread::spawn(move || match l.bind.dest.scheme {
            Scheme::Postgres => postgres::serve(ctx, listener, l, logins),
            Scheme::Mysql => mysql::serve(ctx, listener, l),
            _ => redis::serve(ctx, listener, l),
        });
    }
    plan::finish(&mut p, &ports, &aliases);
    plan::trust_locals(&mut p, &bundle.display().to_string());

    let mut known_hosts = Vec::new();
    if !p.ssh.is_empty() {
        let sock = dir.0.join("agent.sock");
        let started = ssh::start(ctx.clone(), &sock, &p.ssh)?;
        p.env.extend(started.env);
        p.notes.extend(started.notes);
        known_hosts = started.known_hosts;
        // The variable that held the private key names nothing useful now.
        for (var, _) in &p.ssh {
            p.env.remove(var);
        }
    }

    let (listener, port) = listen()?;
    {
        let ctx = ctx.clone();
        std::thread::spawn(move || http::serve(ctx, listener, ca));
    }
    let direct = http::no_proxy(ctx.net.conf());
    web_env(&mut p.env, port, &direct, &own, &bundle);

    let answer = serde_json::json!({ "env": p.env, "notes": p.notes, "known_hosts": known_hosts });
    let mut out = std::io::stdout().lock();
    writeln!(out, "{answer}")
        .and_then(|()| out.flush())
        .map_err(|e| Error::Message(format!("gate: {e}")))?;
    drop(out);
    Ok(account::Serving::new(move || {
        agent.wait();
        drop(dir);
    }))
}

/// What the operator should know about these database logins. A server that
/// takes its time does not hold up the launch for long.
fn risky(ctx: &Shared, logins: &[plan::Local]) -> Vec<String> {
    let (tell, told) = std::sync::mpsc::channel();
    let mut postgres = logins.to_vec();
    postgres.retain(|l| l.bind.dest.scheme == Scheme::Postgres);
    let mut notes = vec![None; logins.len()];
    for (i, l) in logins.iter().enumerate() {
        if l.bind.dest.scheme == Scheme::Postgres {
            notes[i] = postgres::short(ctx, l);
        }
        let (tell, ctx, l) = (tell.clone(), ctx.clone(), l.clone());
        let all = postgres.clone();
        std::thread::spawn(move || {
            let warning = match l.bind.dest.scheme {
                Scheme::Postgres => postgres::warn(ctx, l, all),
                Scheme::Mysql => mysql::short(&ctx, &l),
                _ => None,
            };
            if let Some(w) = warning {
                let _ = tell.send((i, w));
            }
        });
    }
    drop(tell);
    let end = Instant::now() + Duration::from_secs(2);
    let left = || end.saturating_duration_since(Instant::now());
    // What the server says is more to the point.
    while let Ok((i, w)) = told.recv_timeout(left()) {
        notes[i] = Some(w);
    }
    notes.into_iter().flatten().collect()
}

/// Which Manifest, resolved by which Backend. Everything it depends on has to
/// be out of the agent's reach, because a Manifest decides which keys are read.
/// The agent's account can run this with any arguments, so the rules the
/// launcher applies are applied here again.
fn select(
    paths: &Paths,
    defaults: &Defaults,
    args: &[String],
    agent_uid: u32,
) -> Result<(Binding, Vec<(String, String)>)> {
    let (mut name, mut backend, mut manifest) = (None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-m" => manifest = Some(it.next().ok_or_else(usage)?.clone()),
            "--backend" => backend = Some(it.next().ok_or_else(usage)?.parse::<Backend>()?),
            s if s.starts_with('-') || name.is_some() => return Err(usage()),
            s => name = Some(s.to_string()),
        }
    }
    let run_allowed = defaults.allow_run || defaults.service_user.is_none();
    // Did the agent's account choose the file, or the configuration?
    let mut configured = false;
    let (backend, manifest, aliases) = match (name, backend, manifest) {
        (Some(name), None, chosen) => {
            // The name is checked before it becomes part of a path.
            let h = Harness::load(paths, &name)?;
            account::trusted(&paths.harness_conf(&name), agent_uid)?;
            let backend = h.backend.unwrap_or(defaults.default_backend);
            if chosen.is_some() && backend.manifest_holds_secret_values() && !run_allowed {
                return Err(Error::Message(format!(
                    "gate: -m is refused on {backend} harness '{name}' while run is disabled"
                )));
            }
            if let Some(m) = &chosen {
                on_offer(paths, m)?;
            }
            configured = chosen
                .as_ref()
                .is_none_or(|m| paths.resolve_manifest(m) == paths.resolve_manifest(&h.manifest));
            (backend, chosen.unwrap_or(h.manifest), h.aliases)
        }
        (None, Some(b), Some(m)) if run_allowed => {
            on_offer(paths, &m)?;
            (b, m, Vec::new())
        }
        _ => return Err(usage()),
    };
    let binding = Binding {
        backend,
        manifest: paths.resolve_manifest(manifest),
    };
    account::trusted(&binding.manifest, agent_uid)?;
    if let Err(e) = std::fs::File::open(&binding.manifest) {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(Error::Message(format!(
                "gate: the gate account cannot read {}. To let it: sudo vaulted-agent setup gate",
                binding.manifest.display()
            )));
        }
        return Err(Error::Io {
            path: binding.manifest,
            source: e,
        });
    }
    // References are quoted in error messages, so the caller cannot have a
    // closed file read as one: it may hold keys. In a Harness's own Manifest
    // the configuration says that these are references.
    if !configured && !backend.manifest_holds_secret_values() && !is_open(&binding.manifest) {
        return Err(Error::Message(format!(
            "gate: {} is closed to other accounts, so as a manifest chosen with -m it is taken \
             to hold keys, not references. Name it in a harness, or if it holds references \
             only: sudo chmod 644 {0}",
            binding.manifest.display()
        )));
    }
    Ok((binding, aliases))
}

/// The agent's account can send a token too: one for a vault of its own, whose
/// answers it chooses. Put into one file with keys of the operator's, they could
/// say where those go (`postgres://app:KEY@{{ op://V/db/host }}/app`). So with a
/// token from outside, a closed 1Password file may hold references only.
fn nothing_to_mix(binding: &Binding, conf: &GateConf) -> Result<()> {
    if binding.backend != Backend::OnePassword || is_open(&binding.manifest) {
        return Ok(());
    }
    let mixed: Vec<String> = crate::validate::validate_manifest_file(binding)?
        .into_entries()
        .into_iter()
        .filter(|(var, value)| !conf.open.contains(var) && !is_one_reference(value))
        .map(|(var, _)| var)
        .collect();
    if mixed.is_empty() {
        return Ok(());
    }
    Err(Error::Message(format!(
        "gate: {} is closed and has text of its own in {}, which may be a secret. With a vault \
         token given at launch it may hold references only. Move the value to the vault, or if \
         it is not a secret: open = NAME in gate.conf",
        binding.manifest.display(),
        mixed.join(", ")
    )))
}

fn is_one_reference(value: &str) -> bool {
    let v = value.trim();
    let v = v
        .strip_prefix("{{")
        .and_then(|v| v.strip_suffix("}}"))
        .map_or(v, str::trim);
    let (path, query) = v.split_once('?').unwrap_or((v, "attribute="));
    crate::onepassword::is_readable(path)
        && ["attribute=", "ssh-format="]
            .iter()
            .any(|q| query.starts_with(q))
}

/// Names a file that holds the key of a Google service account. The gate reads
/// it, and the agent gets the name of another.
const KEY_FILE: &str = "GOOGLE_APPLICATION_CREDENTIALS";

/// The path comes from the operator: from a Manifest, or from a vault that is
/// read with the operator's token. No error may quote the file.
fn read_key_file(path: &Path, agent_uid: u32) -> Result<SecretValue> {
    let bad = |why: &str| {
        Error::Message(format!(
            "gate: {KEY_FILE} names {}, {why}. Give it to the gate's account alone, in a \
             directory only root can write to, such as /etc/vaulted-agent: \
             chown {} FILE; chmod 600 FILE",
            path.display(),
            crate::privilege::current_user()
        ))
    };
    let real = account::trusted(path, agent_uid).map_err(|_| bad("which others can change"))?;
    let m = std::fs::metadata(&real).map_err(|_| bad("which cannot be found"))?;
    // SAFETY: no arguments, cannot fail.
    if !m.is_file() || !account::is_closed(&m, unsafe { libc::geteuid() }) {
        return Err(bad("which is not closed to other accounts"));
    }
    let mut text = String::new();
    std::fs::File::open(&real)
        .and_then(|f| f.take(1 << 16).read_to_string(&mut text))
        .map_err(|_| bad("which cannot be read"))?;
    if super::jwt::service_account(&text, &mut hex).is_none() {
        return Err(Error::Message(format!(
            "gate: {KEY_FILE} names {}, which is not the key file of a service account, the \
             only kind the gate can use",
            path.display()
        )));
    }
    Ok(SecretValue::new(text))
}

fn is_open(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.mode() & 0o004 != 0)
}

/// May the caller choose this Manifest? One in the manifest directory, or one
/// that the configuration names itself. Any other file the gate can read (its
/// token file, say) is not a Manifest.
fn on_offer(paths: &Paths, manifest: &str) -> Result<()> {
    let path = paths.resolve_manifest(manifest);
    let inside = path.strip_prefix(&paths.manifest_dir).is_ok_and(|rest| {
        rest.components().count() > 0
            && rest
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
    });
    if inside || !Inventory::load(paths)?.backends_reading(&path).is_empty() {
        return Ok(());
    }
    Err(Error::Message(format!(
        "gate: a manifest chosen at launch must be in {} or be named by a harness or \
         extra_manifest in the configuration, and {} is not",
        paths.manifest_dir.display(),
        path.display()
    )))
}

fn resolve(
    paths: &Paths,
    defaults: &Defaults,
    binding: &Binding,
    agent_uid: u32,
) -> Result<HashMap<String, SecretValue>> {
    // SAFETY: no arguments, cannot fail.
    let path = account::gate_path(agent_uid, unsafe { libc::geteuid() });
    if let Some(cli) = binding.backend.required_cli() {
        // SAFETY: as above.
        account::gate_tool(cli.executable, &path, agent_uid, unsafe { libc::geteuid() })?;
    }
    std::env::set_var("PATH", path);
    // Vault programs take their settings from here, the server's address too.
    let home = std::env::var_os("HOME").map(PathBuf::from);
    match home.filter(|h| h.exists()) {
        Some(home) => drop(account::trusted(&home, agent_uid)?),
        None => std::env::set_var("HOME", "/nonexistent"),
    }
    let source = TokenSource::from_configured_mode(defaults.auth_mode, false);
    let got = backend::resolve_with(
        ResolveInput::Launch(binding),
        paths,
        &mut TokenCache::new(paths, source),
    );
    for name in crate::env_scrub::MANAGER_TOKEN_VARS {
        std::env::remove_var(name);
    }
    if binding.backend.manifest_holds_secret_values() {
        // Its errors quote the file, and this goes to the agent's terminal.
        // `sops` does so with any line it cannot read, of any file.
        let got = got.map_err(|_| {
            Error::Message(format!(
                "gate: {} cannot be read as a {} file. To see why: \
                 sudo vaulted-agent secrets validate",
                binding.manifest.display(),
                binding.backend
            ))
        })?;
        if binding.backend == Backend::Plainfile && !got.is_empty() {
            account::closed(&binding.manifest)?;
        }
        return Ok(got);
    }
    got.inspect_err(|e| {
        if let Error::Resolve(failure) = e {
            for b in failure.blame_lines() {
                eprintln!("    {b}");
            }
        }
    })
}

/// Lines of a 1Password refs file with no `op://` in them hold plain text the
/// operator wrote there (a region, a URL). Those are not secrets.
fn literals(binding: &Binding) -> Vec<String> {
    // In a file that is closed to others a plain value may be a secret. The
    // agent then gets a stand-in, and a note that names `open =`.
    if binding.backend != Backend::OnePassword || !is_open(&binding.manifest) {
        return Vec::new();
    }
    crate::validate::validate_manifest_file(binding)
        .map(|c| {
            c.into_entries()
                .into_iter()
                .filter(|(_, v)| !v.contains("op://"))
                .map(|(k, _)| k)
                .collect()
        })
        .unwrap_or_default()
}

fn listen() -> Result<(TcpListener, u16)> {
    let l = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| Error::Message(format!("gate: cannot listen on loopback: {e}")))?;
    let port = l
        .local_addr()
        .map_err(|e| Error::Message(format!("gate: {e}")))?
        .port();
    Ok((l, port))
}

/// Point every common client at the gate, and make it accept the gate's
/// certificate. Programs that ignore these reach the service directly and hold
/// only a stand-in there.
fn web_env(
    env: &mut std::collections::BTreeMap<String, String>,
    port: u16,
    direct: &str,
    own: &Path,
    bundle: &Path,
) {
    let proxy = format!("http://127.0.0.1:{port}");
    for k in ["HTTPS_PROXY", "https_proxy"] {
        env.insert(k.into(), proxy.clone());
    }
    // gcloud takes these before the above, from `keep =` or its own settings too.
    env.insert("CLOUDSDK_PROXY_TYPE".into(), "http".into());
    env.insert("CLOUDSDK_PROXY_ADDRESS".into(), "127.0.0.1".into());
    env.insert("CLOUDSDK_PROXY_PORT".into(), port.to_string());
    for k in ["NO_PROXY", "no_proxy"] {
        env.insert(k.into(), direct.into());
    }
    let bundle = bundle.display().to_string();
    for k in [
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "AWS_CA_BUNDLE",
        "PIP_CERT",
        "CARGO_HTTP_CAINFO",
        "CODEX_CA_CERTIFICATE",
        "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
        "DENO_CERT",
    ] {
        env.insert(k.into(), bundle.clone());
    }
    env.insert("NODE_EXTRA_CA_CERTS".into(), own.display().to_string());
    env.insert("NODE_USE_ENV_PROXY".into(), "1".into());
}

fn write_public(path: &Path, text: &str) -> Result<()> {
    std::fs::write(path, text)
        .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)))
        .map_err(|e| Error::Io {
            path: path.into(),
            source: e,
        })
}

/// Holds the session's certificate and ssh socket. Removed at the end.
struct SessionDir(PathBuf, #[allow(dead_code)] std::fs::File);

const SESSION_DIR: &str = "va-gate-";

impl SessionDir {
    fn new() -> Result<Self> {
        let tmp = Path::new("/tmp");
        sweep(tmp);
        let made = || -> std::io::Result<Self> {
            let dir = tempfile::Builder::new()
                .prefix(&format!("{SESSION_DIR}{}-", std::process::id()))
                .tempdir_in(tmp)?;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))?;
            // systemd-tmpfiles leaves a locked directory alone however old it
            // gets, so a session may last longer than /tmp's cleaning interval.
            let lock = std::fs::File::open(dir.path())?;
            // SAFETY: a descriptor that is open for the whole call.
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            Ok(Self(dir.keep(), lock))
        };
        made().map_err(|e| Error::Message(format!("gate: cannot make a session directory: {e}")))
    }
}

impl Drop for SessionDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Remove what gates that were killed left behind: directories of this account
/// whose process is gone. They hold no key.
fn sweep(tmp: &Path) {
    // SAFETY: no arguments, cannot fail.
    let own = unsafe { libc::geteuid() };
    for entry in std::fs::read_dir(tmp).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix(SESSION_DIR))
            .and_then(|n| n.split_once('-'))
            .and_then(|(pid, _)| pid.parse::<i32>().ok())
            .filter(|p| *p > 0)
        else {
            continue;
        };
        let ours = entry.metadata().is_ok_and(|m| m.is_dir() && m.uid() == own);
        // SAFETY: signal 0 only asks; a live gate of this account answers 0.
        if ours && unsafe { libc::kill(pid, 0) } != 0 {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// `n` random hex characters from the operating system.
pub fn hex(n: usize) -> String {
    use ring::rand::SecureRandom;
    let mut b = vec![0u8; n.div_ceil(2)];
    // A gate without randomness must not make guessable stand-ins.
    #[allow(clippy::expect_used)]
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("the operating system's random source failed");
    let mut s: String = b.iter().map(|x| format!("{x:02x}")).collect();
    s.truncate(n);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_is_read_only_if_it_is_closed_and_errors_do_not_quote_it() {
        // SAFETY: no arguments, cannot fail.
        let agent = unsafe { libc::geteuid() } + 1;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sa.json");
        let account = serde_json::json!({
            "type": "service_account", "token_uri": "https://oauth2.googleapis.com/token",
            "private_key": include_str!("ssh/testdata/rsa-pkcs1"),
        })
        .to_string();
        let write = |text: &str, mode| {
            std::fs::write(&file, text).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            read_key_file(&file, agent).map_err(|e| e.to_string())
        };
        assert_eq!(write(&account, 0o600).unwrap().expose(), account);
        assert!(write(&account, 0o644).unwrap_err().contains("not closed"));
        assert!(!write("R3al", 0o600).unwrap_err().contains("R3al"));
        assert!(read_key_file(&dir.path().join("none"), agent).is_err());
    }

    #[test]
    fn only_configured_manifests_can_be_chosen_at_launch() {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::from_config_dir(t.path().join("etc"));
        std::fs::create_dir_all(&paths.manifest_dir).unwrap();
        std::fs::create_dir_all(&paths.harness_dir).unwrap();
        std::fs::write(
            &paths.defaults_file,
            "extra_manifest = /srv/a.env = plainfile\n",
        )
        .unwrap();
        std::fs::write(
            paths.harness_conf("claude"),
            "manifest = /srv/b.env\ncommand = claude\n",
        )
        .unwrap();
        let inside = paths.manifest_dir.join("x.env").display().to_string();
        for ok in ["x.env", "team/x.env", &inside, "/srv/a.env", "/srv/b.env"] {
            assert!(on_offer(&paths, ok).is_ok(), "{ok}");
        }
        let token = paths.op_env_file.display().to_string();
        let sneaky = format!("{}/../op.env", paths.manifest_dir.display());
        for no in ["../op.env", &token, &sneaky, "/etc/shadow", ""] {
            assert!(on_offer(&paths, no).is_err(), "{no}");
        }
    }

    #[test]
    fn a_token_from_outside_is_not_mixed_with_keys_in_the_file() {
        let t = tempfile::tempdir().unwrap();
        let manifest = t.path().join("refs.env");
        let check = |text: &str, mode| {
            std::fs::write(&manifest, text).unwrap();
            std::fs::set_permissions(&manifest, std::fs::Permissions::from_mode(mode)).unwrap();
            let binding = Binding {
                backend: Backend::OnePassword,
                manifest: manifest.clone(),
            };
            let conf = GateConf::parse("open = AWS_REGION").unwrap();
            nothing_to_mix(&binding, &conf).map_err(|e| e.to_string())
        };
        let refs = "A=op://V/item/field\nB=\"{{ op://V/my item/field }}\"\n\
                    C=op://V/item/one-time password?attribute=otp\nAWS_REGION=us-east-1\n";
        assert_eq!(check(refs, 0o600), Ok(()));
        for mixed in [
            "DB=postgres://app:R3al@{{ op://V/db/host }}/app",
            "DB=op://V/db/host:R3al",
            "DB_HOST=op://V/db/host\nDB=R3al",
        ] {
            let why = check(mixed, 0o640).unwrap_err();
            assert!(why.contains(" DB,") && !why.contains("R3al"), "{why}");
            // The agent can read an open file anyway.
            assert_eq!(check(mixed, 0o644), Ok(()));
        }
    }

    #[test]
    fn a_dead_gates_directory_is_swept_and_a_live_ones_is_not() {
        let t = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        let dir = |n: String| {
            let d = t.path().join(n);
            std::fs::create_dir(&d).unwrap();
            std::fs::write(d.join("ca.pem"), "x").unwrap();
            d
        };
        let dead = dir(format!("va-gate-{}-abc", child.id()));
        let live = dir(format!("va-gate-{}-abc", std::process::id()));
        let other = dir("va-gate-notes".into());
        sweep(t.path());
        assert!(!dead.exists());
        assert!(live.exists() && other.exists());
    }
}
