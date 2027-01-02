//! A real socket and hand-made messages; no `ssh` or `sshd` needed.

use super::*;
use crate::gate::conf::GateConf;
use crate::gate::{core::Keyring, net::Net, Ctx};
use ring::signature::{Ed25519KeyPair, KeyPair};

/// Keys made for these tests and used nowhere else.
macro_rules! file {
    ($name:literal) => {
        include_str!(concat!("testdata/", $name))
    };
}

fn blob(public: &str) -> Vec<u8> {
    unb64(public.split(' ').nth(1).unwrap().as_bytes()).unwrap()
}

#[test]
fn every_format_is_read_however_the_vault_mangled_it() {
    for (private, public) in [
        (file!("ed25519"), file!("ed25519.pub")),
        (file!("ed25519-pkcs8"), file!("ed25519-pkcs8.pub")),
        (file!("nistp256"), file!("nistp256.pub")),
        (file!("nistp256-pkcs8"), file!("nistp256-pkcs8.pub")),
        (file!("nistp384-sec1"), file!("nistp384-sec1.pub")),
        (file!("rsa"), file!("rsa.pub")),
        (file!("rsa-pkcs1"), file!("rsa-pkcs1.pub")),
    ] {
        for text in [
            private.to_string(),
            private.replace('\n', "\r\n"),
            private.replace('\n', " "),
            private.replace('\n', "\\n"),
            private.replace('\n', ""),
            format!("  \"{}\"", private.trim()),
        ] {
            let key = Private::read(&text).unwrap_or_else(|e| panic!("{public}: {e}"));
            assert_eq!(key.public(), blob(public), "{public}");
            for flags in [2, 4] {
                let s = key.sign(flags, b"data").unwrap();
                assert!(key::verify(&key.public(), b"data", &s), "{public}");
                assert!(!key::verify(&key.public(), b"Data", &s), "{public}");
            }
        }
    }
    let rsa = Private::read(file!("rsa")).unwrap();
    assert!(rsa.sign(0, b"data").is_none(), "SHA-1");
}

#[test]
fn a_key_that_cannot_be_used_says_why_and_shows_nothing() {
    let half = &file!("ed25519")[..200];
    for (text, want) in [
        (file!("passphrase"), "passphrase"),
        (file!("passphrase-pem"), "passphrase"),
        (
            "-----BEGIN ENCRYPTED PRIVATE KEY----- AAAA -----END ENCRYPTED PRIVATE KEY-----",
            "passphrase",
        ),
        (file!("nistp521"), "of a kind"),
        ("PuTTY-User-Key-File-3: ssh-ed25519", "PuTTY"),
        ("hunter2", "not an ssh private key"),
        ("", "not an ssh private key"),
        (half, "damaged"),
    ] {
        let why = Private::read(text).err().unwrap();
        assert!(why.contains(want), "{why}");
        let (_dir, _sock, started) = session("", &[("K", "ssh://git@h", text)]);
        assert!(started.notes[0].starts_with("K cannot be used for ssh: "));
    }
}

/// Any cut or changed byte gives an error or a key, never a panic.
#[test]
fn damaged_keys_do_not_panic() {
    for text in [file!("ed25519"), file!("nistp256-pkcs8"), file!("rsa")] {
        let (head, rest) = text.split_once("KEY-----").unwrap();
        let (body, tail) = rest.split_once("-----END").unwrap();
        let raw = unb64(body.replace('\n', "").as_bytes()).unwrap();
        for i in (0..raw.len()).step_by(raw.len().div_ceil(60)) {
            let mut changed = raw.clone();
            changed[i] ^= 0xff;
            for bad in [&changed, &raw[..i]] {
                let bad = String::from_utf8(b64(bad)).unwrap();
                let _ = Private::read(&format!("{head}KEY-----{bad}-----END{tail}"));
            }
        }
    }
}

struct Host(Ed25519KeyPair);

impl Host {
    fn new(seed: u8) -> Self {
        Self(Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap())
    }
    fn key(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, b"ssh-ed25519");
        put(&mut out, self.0.public_key().as_ref());
        out
    }
    fn pin(&self, names: &str) -> String {
        let key = String::from_utf8(b64(&self.key())).unwrap();
        format!("known_host = {names} ssh-ed25519 {key}\n")
    }
    fn bind(&self, session: &[u8], forwarded: u8) -> Vec<u8> {
        let mut signature = Vec::new();
        put(&mut signature, b"ssh-ed25519");
        put(&mut signature, self.0.sign(session).as_ref());
        bind(&self.key(), session, &signature, forwarded)
    }
}

fn bind(key: &[u8], session: &[u8], signature: &[u8], forwarded: u8) -> Vec<u8> {
    let mut m = vec![EXTENSION];
    put(&mut m, b"session-bind@openssh.com");
    put(&mut m, key);
    put(&mut m, session);
    put(&mut m, signature);
    m.push(forwarded);
    m
}

struct Login<'a> {
    session: &'a [u8],
    message: u8,
    user: &'a str,
    service: &'a str,
    method: &'a str,
    algorithm: &'a str,
    key: Vec<u8>,
    host_key: Option<Vec<u8>>,
}

impl<'a> Login<'a> {
    fn new(session: &'a [u8], user: &'a str) -> Self {
        Self {
            session,
            message: 50,
            user,
            service: "ssh-connection",
            method: "publickey",
            algorithm: "ssh-ed25519",
            key: blob(file!("ed25519.pub")),
            host_key: None,
        }
    }
    fn data(&self) -> Vec<u8> {
        let mut d = Vec::new();
        put(&mut d, self.session);
        d.push(self.message);
        put(&mut d, self.user.as_bytes());
        put(&mut d, self.service.as_bytes());
        put(&mut d, self.method.as_bytes());
        d.push(1);
        put(&mut d, self.algorithm.as_bytes());
        put(&mut d, &self.key);
        if let Some(k) = &self.host_key {
            put(&mut d, k);
        }
        d
    }
}

fn sign(key: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    let mut m = vec![SIGN];
    put(&mut m, key);
    put(&mut m, data);
    m.extend_from_slice(&flags.to_be_bytes());
    m
}

type Session = (tempfile::TempDir, std::path::PathBuf, Started);

fn session_for(uid: u32, conf: &str, keys: &[(&str, &str, &str)]) -> Session {
    let mut ring = Keyring::new();
    let mut binds = Vec::new();
    for (var, to, text) in keys {
        let b = crate::gate::conf::parse_bind(to).unwrap();
        ring.add(
            var,
            b"stand-in".to_vec(),
            text.as_bytes().to_vec(),
            vec![b.dest.clone()],
            b.slots.clone(),
        );
        binds.push((var.to_string(), b));
    }
    let ctx = Arc::new(Ctx {
        patterns: ring.scrubber(),
        ring,
        net: Net::new(GateConf::parse(conf).unwrap()).unwrap(),
        local_tls: crate::gate::http::Ca::new()
            .unwrap()
            .local_config()
            .unwrap(),
        agent_uid: uid,
    });
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("s");
    let started = start(ctx, &sock, &binds).unwrap();
    (dir, sock, started)
}

fn session(conf: &str, keys: &[(&str, &str, &str)]) -> Session {
    session_for(unsafe { libc::geteuid() }, conf, keys)
}

struct Client(UnixStream);

impl Client {
    fn new(sock: &Path) -> Self {
        Self(UnixStream::connect(sock).unwrap())
    }
    fn ask(&mut self, msg: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        put(&mut m, msg);
        self.0.write_all(&m).unwrap();
        let mut len = [0; 4];
        self.0.read_exact(&mut len).unwrap();
        let mut answer = vec![0; u32::from_be_bytes(len) as usize];
        self.0.read_exact(&mut answer).unwrap();
        answer
    }
    fn count(&mut self) -> u8 {
        let a = self.ask(&[LIST]);
        assert_eq!(a[0], LIST_ANSWER);
        a[4]
    }
}

const S: &[u8] = &[7; 32];

#[test]
fn it_signs_a_login_at_the_pinned_host_and_nothing_else() {
    let (host, other) = (Host::new(1), Host::new(2));
    let conf = host.pin("[h.example]:2222") + &other.pin("else.example");
    let (_dir, sock, started) = session(
        &conf,
        &[
            ("K", "ssh://git@h.example:2222", file!("ed25519")),
            ("R", "ssh://else.example", file!("rsa")),
        ],
    );
    let key = blob(file!("ed25519.pub"));
    let good = Login::new(S, "git").data();

    let mut c = Client::new(&sock);
    assert_eq!(c.count(), 2);
    assert_eq!(c.ask(&host.bind(S, 0)), [SUCCESS]);
    assert_eq!(c.count(), 1, "only the keys for this host");
    let mut hostbound = Login::new(S, "git");
    hostbound.method = "publickey-hostbound-v00@openssh.com";
    hostbound.host_key = Some(host.key());
    for data in [&good, &hostbound.data()] {
        let a = c.ask(&sign(&key, data, 0));
        assert_eq!(a[0], SIGN_ANSWER);
        assert!(key::verify(&key, data, Reader(&a[1..]).string().unwrap()));
    }

    // Everything a proved connection may still not have signed.
    let login = |change: &dyn Fn(&mut Login)| {
        let mut l = Login::new(S, "git");
        change(&mut l);
        l.data()
    };
    let mut longer = good.clone();
    longer.push(0);
    let mut file_signature = b"SSHSIG".to_vec();
    for part in ["git", "", "sha512", "hash"] {
        put(&mut file_signature, part.as_bytes());
    }
    for (what, data) in [
        ("another session", login(&|l| l.session = &[8; 32])),
        ("another user", login(&|l| l.user = "root")),
        ("another message", login(&|l| l.message = 51)),
        ("another service", login(&|l| l.service = "ssh-userauth")),
        ("another method", login(&|l| l.method = "hostbased")),
        ("a certificate", login(&|l| l.algorithm = "ssh-rsa")),
        ("a different key inside", login(&|l| l.key = vec![1])),
        (
            "a host key that is not this host's",
            login(&|l| {
                l.method = "publickey-hostbound-v00@openssh.com";
                l.host_key = Some(other.key());
            }),
        ),
        (
            "the host key left out",
            login(&|l| l.method = "publickey-hostbound-v00@openssh.com"),
        ),
        ("more after the end", longer),
        ("less than all of it", good[..good.len() - 1].to_vec()),
        ("a git commit", file_signature),
        ("nothing", Vec::new()),
    ] {
        assert_eq!(c.ask(&sign(&key, &data, 0)), [FAILURE], "{what}");
    }
    let mut rsa_here = Login::new(S, "git");
    rsa_here.key = blob(file!("rsa.pub"));
    rsa_here.algorithm = "rsa-sha2-512";
    assert_eq!(
        c.ask(&sign(&rsa_here.key, &rsa_here.data(), 4)),
        [FAILURE],
        "a key of another host"
    );

    // Any user where the binding names none, but never SHA-1.
    let mut c = Client::new(&sock);
    assert_eq!(c.ask(&other.bind(S, 0)), [SUCCESS]);
    rsa_here.user = "anyone";
    for (flags, want) in [(4, SIGN_ANSWER), (2, FAILURE), (0, FAILURE)] {
        let a = c.ask(&sign(&rsa_here.key, &rsa_here.data(), flags));
        assert_eq!(a[0], want, "{flags}");
    }
    assert_eq!(started.known_hosts.len(), 2);
    assert!(started.known_hosts[0].starts_with("[h.example]:2222 ssh-ed25519 AAAA"));
}

#[test]
fn a_connection_that_does_not_prove_its_host_gets_no_signature() {
    let (host, other) = (Host::new(1), Host::new(2));
    let (_dir, sock, _) = session(
        &host.pin("h.example"),
        &[("K", "ssh://git@h.example", file!("ed25519"))],
    );
    let ask = sign(&blob(file!("ed25519.pub")), &Login::new(S, "git").data(), 0);
    let mut signature = Vec::new();
    put(&mut signature, b"ssh-ed25519");
    put(&mut signature, other.0.sign(S).as_ref());
    let forged = bind(&host.key(), S, &signature, 0);
    let mut cut = host.bind(S, 0);
    cut.pop();
    for (what, first, listed) in [
        ("an old client", vec![], 1),
        ("a host that is not pinned", vec![other.bind(S, 0)], 1),
        ("a signature by another key", vec![forged.clone()], 1),
        ("a second try", vec![forged, host.bind(S, 0)], 1),
        ("two sessions", vec![host.bind(S, 0), host.bind(S, 0)], 1),
        ("an incomplete claim", vec![cut], 1),
        ("a forwarded agent", vec![host.bind(S, 1)], 0),
        (
            "a login beyond a forwarded agent",
            vec![host.bind(S, 1), host.bind(S, 0)],
            0,
        ),
    ] {
        let mut c = Client::new(&sock);
        for m in &first {
            c.ask(m);
        }
        assert_eq!(c.ask(&ask), [FAILURE], "{what}");
        assert_eq!(c.count(), listed, "{what}");
    }
    // A host key signs longer things than session identifiers.
    let claim = Client::new(&sock).ask(&host.bind(&[7; 65], 0));
    assert_eq!(claim, [FAILURE]);
    // Add, remove, remove all, lock, and an extension it does not know.
    let mut c = Client::new(&sock);
    for m in [
        &[17u8, 0][..],
        &[18],
        &[19],
        &[22],
        &[25],
        &[27, 0, 0, 0, 0],
    ] {
        assert_eq!(c.ask(m), [FAILURE]);
    }
    // A length no real client sends ends the connection.
    c.0.write_all(&u32::MAX.to_be_bytes()).unwrap();
    assert_eq!(c.0.read(&mut [0; 8]).unwrap_or(0), 0);
}

#[test]
fn another_account_gets_no_answer() {
    let host = Host::new(1);
    let uid = unsafe { libc::geteuid() } + 1;
    let (_dir, sock, _) = session_for(
        uid,
        &host.pin("h"),
        &[("K", "ssh://git@h", file!("ed25519"))],
    );
    let mut c = Client::new(&sock);
    let _ = c.0.write_all(&[0, 0, 0, 1, LIST]);
    assert_eq!(c.0.read(&mut [0; 8]).unwrap_or(0), 0);
}

#[test]
fn a_host_without_a_pinned_key_is_named_at_launch() {
    let host = Host::new(1);
    let (_dir, sock, started) = session(
        &host.pin("other.example"),
        &[
            ("K", "ssh://git@h.example:2222", file!("ed25519")),
            ("K", "ssh://git@github.com", file!("ed25519")),
        ],
    );
    assert!(started.notes[0].contains("K cannot be used at [h.example]:2222"));
    // The other binding of the same key still works, with the built-in pins.
    assert_eq!(started.known_hosts.len(), 2);
    assert!(started.known_hosts[0].starts_with("github.com ssh-ed25519 "));
    assert_eq!(Client::new(&sock).count(), 1);
}

/// `ssh-keygen -H` of `h.example` and of `[h.example]:2222`.
const HASHED: &str = "|1|wI/80TEcUFBXvkTs1KlNNGwpZAg=|k+cQZnDapUzGi3xQYmdQI8bjFfY=";
const HASHED_PORT: &str = "|1|nwdERGHvJ/YVrlRA8bvcUZo5E/c=|MGC7HIPKUkIxf3jlzd5UYoqTnQ0=";

#[test]
fn known_host_lines_name_hosts_as_ssh_does() {
    let at = |s: &str| crate::gate::conf::parse_bind(s).unwrap().dest;
    let key = Host::new(1).pin("NAMES").replace("known_host = ", "");
    for (names, bind, want) in [
        ("h.example", "ssh://h.example", true),
        ("H.Example,10.0.0.1", "ssh://10.0.0.1", true),
        ("h.example", "ssh://h.example:2222", true),
        ("[h.example]:2222", "ssh://h.example:2222", true),
        ("[h.example]:2222", "ssh://h.example", false),
        ("[::1]:2222", "ssh://[::1]:2222", true),
        ("*.example", "ssh://h.example", true),
        ("h.example", "ssh://*.corp.example", false),
        ("a.corp.example", "ssh://*.corp.example", true),
        ("h.example", "ssh://xh.example", false),
        (HASHED, "ssh://h.example", true),
        (HASHED, "ssh://g.example", false),
        (HASHED_PORT, "ssh://h.example:2222", true),
        (HASHED_PORT, "ssh://h.example", false),
    ] {
        let pin = Pin::parse(&key.replace("NAMES", names)).unwrap();
        let to = at(bind);
        let found: Vec<_> = pin.names(&to).collect();
        assert_eq!(!found.is_empty(), want, "{names} for {bind}");
        assert!(found.iter().all(|d| to.covers(d)));
    }
    for bad in [
        "h.example",
        "h.example ssh-ed25519",
        "h.example ssh-ed25519 !!!!",
        "h.example ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
        "@cert-authority *.example ssh-ed25519 AAAA",
        "!h.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
    ] {
        assert!(Pin::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn the_built_in_host_keys_have_the_published_fingerprints() {
    let got: Vec<String> = known::HOST_KEYS
        .iter()
        .map(|l| {
            let key = Pin::parse(l).unwrap().key;
            let hash = ring::digest::digest(&ring::digest::SHA256, &key);
            String::from_utf8(b64(hash.as_ref())).unwrap()
        })
        .collect();
    assert_eq!(
        got,
        [
            "+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU=",
            "p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM=",
            "eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8=",
            "HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw=",
            "ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM=",
            "FC73VB6C4OQLSCrjEayhMp9UMxS97caD/Yyi2bhW/J0=",
        ]
    );
}

#[test]
fn pinned_hosts_are_added_to_known_hosts_once() {
    let home = tempfile::tempdir().unwrap();
    let line = |h: &str| Host::new(1).pin(h).trim()["known_host = ".len()..].to_string();
    let lines = [line("a.example"), line("[a.example]:2222")];
    trust(home.path(), &lines).unwrap();
    trust(home.path(), &lines).unwrap();
    let file = home.path().join(".ssh/known_hosts");
    let text = std::fs::read_to_string(&file).unwrap();
    assert_eq!(text, format!("{}\n{}\n", lines[0], lines[1]));
    // What is there stays as it is, hashed names count, and a missing last
    // line break does not glue two lines together.
    let own = format!("# mine\n{}", line(HASHED));
    std::fs::write(&file, &own).unwrap();
    trust(home.path(), &[line("h.example"), line("b.example")]).unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    assert_eq!(text, format!("{own}\n{}\n", line("b.example")));
}

#[test]
fn a_host_key_that_ssh_prefers_and_the_gate_does_not_know_is_reported() {
    let home = tempfile::tempdir().unwrap();
    let line = |text: &str| format!("h.example {}", text.trim());
    let (ed, rsa) = (line(file!("ed25519.pub")), line(file!("rsa.pub")));
    let trust = |l: &String| trust(home.path(), std::slice::from_ref(l)).unwrap();
    assert!(trust(&rsa).is_empty());
    assert!(trust(&rsa).is_empty());
    assert!(trust(&ed).is_empty(), "ssh now prefers the pinned one");
    assert_eq!(trust(&rsa), ["h.example"]);
    assert!(super::trust(home.path(), &[rsa, ed]).unwrap().is_empty());
}

#[test]
fn old_ssh_versions_are_recognised() {
    assert_eq!(version("OpenSSH_9.6p1 Ubuntu, OpenSSL"), Some((9, 6)));
    assert_eq!(version("OpenSSH_8.10"), Some((8, 10)));
    assert_eq!(version("Sun_SSH_1.1"), None);
}
