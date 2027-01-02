//! The launcher's side of the gate, with `sudo` and `id` replaced on PATH.
//! What needs real accounts is in `tests/gate_e2e.sh`.

mod common;

use common::CliSeam;
use std::fs;
use std::process::{Command, Output};

const KEY: &str = "sk-proj-THE-REAL-KEY";

fn am_root() -> bool {
    Command::new("id").arg("-u").output().unwrap().stdout == b"0\n"
}

/// Whether the gate must refuse the account these tests run as: root, or, as on
/// GitHub's Ubuntu runners, a member of `docker`. `tests/gate_e2e.sh` launches
/// from an account made for it.
fn is_unfit() -> bool {
    let groups = Command::new("id").arg("-Gn").output().unwrap().stdout;
    am_root()
        || String::from_utf8_lossy(&groups)
            .split_whitespace()
            .any(|g| g == "docker")
}

/// A gated Harness whose agent records its environment, and a `sudo` that
/// answers `-l` with `listing` and otherwise runs `gate`.
fn seam(listing: &str, gate: &str) -> CliSeam {
    let s = CliSeam::new();
    s.install_stub_agent("agent");
    fs::write(
        s.config_dir.join("defaults.conf"),
        "gate_user = va-gate\ndefault_backend = plainfile\n",
    )
    .unwrap();
    fs::write(
        s.config_dir.join("harnesses.d/h.conf"),
        "manifest = keys.env\ncommand = agent\nworkdir = caller\n",
    )
    .unwrap();
    fs::write(
        s.config_dir.join("manifests/keys.env"),
        format!("OPENAI_API_KEY={KEY}\n"),
    )
    .unwrap();
    let log = s.root.join("sudo.log");
    s.write_executable(
        "sudo",
        &format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\ncase \"$*\" in\n\
             *' -l'*|-l*) printf '%s\\n' '{listing}' ;;\n\
             -K) ;;\n\
             *' true') exit 1 ;;\n\
             *'gate serve'*) read -r ask; {gate} ;;\n\
             *) exit 1 ;;\nesac\n",
            log.display()
        ),
    );
    s
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn the_agent_gets_what_the_gate_answers_and_never_the_key() {
    let s = seam(
        "",
        r#"printf '%s\n' '{"env":{"OPENAI_API_KEY":"stand-in"},"notes":["a note"]}'"#,
    );
    let o = s.vaulted_agent().args(["h", "x"]).output().unwrap();
    if is_unfit() {
        // Such an account could read the gate, so nothing is launched.
        assert!(!o.status.success());
        assert!(text(&o).contains("--agent-user"), "{}", text(&o));
        return;
    }
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("gate: a note"));
    let record = s.read_stub_record("agent");
    assert!(record.contains("OPENAI_API_KEY=stand-in"), "{record}");
    assert!(!record.contains(KEY));
    let log = fs::read_to_string(s.root.join("sudo.log")).unwrap();
    let asked = log.lines().find(|l| l.contains("gate serve")).unwrap();
    assert!(asked.starts_with("-n -u va-gate -- "), "{asked}");
    assert!(asked.ends_with("vaulted-agent gate serve h"), "{asked}");
}

#[test]
fn a_gate_that_does_not_answer_means_no_launch() {
    for gate in ["exit 1", "echo nonsense", "exit 0", "echo '{}'"] {
        let s = seam("", gate);
        let o = s.vaulted_agent().arg("h").output().unwrap();
        assert!(!o.status.success(), "{gate}");
        assert!(!s.work_dir.join("agent.record").exists(), "{gate}");
        assert!(!text(&o).contains(KEY), "{gate}");
    }
}

#[test]
fn an_account_that_can_become_root_is_not_launched_for() {
    let s = seam(
        "User x may run the following commands on host:\n    (ALL) NOPASSWD: ALL",
        r#"printf '%s\n' '{"env":{},"notes":[]}'"#,
    );
    let o = s.vaulted_agent().arg("h").output().unwrap();
    assert!(!o.status.success());
    let t = text(&o);
    assert!(
        t.contains("root") && t.contains("setup gate --agent-user"),
        "{t}"
    );
    assert!(!s.work_dir.join("agent.record").exists());
}

#[test]
fn setting_up_the_gate_needs_root_and_the_machine_configuration() {
    let s = CliSeam::new();
    s.write_executable("id", "#!/bin/sh\necho 1000\n");
    let o = s
        .vaulted_agent()
        .args(["setup", "gate", "--yes"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(
        text(&o).contains("sudo vaulted-agent setup gate --yes"),
        "{}",
        text(&o)
    );

    // As root, but on a configuration the gate would never read.
    s.write_executable("id", "#!/bin/sh\necho 0\n");
    let o = s.vaulted_agent().args(["setup", "gate"]).output().unwrap();
    assert!(!o.status.success());
    assert!(text(&o).contains("/etc/vaulted-agent only"), "{}", text(&o));
    let left: Vec<_> = fs::read_dir(&s.config_dir).unwrap().flatten().collect();
    assert_eq!(left.len(), 2, "only the two directories: {left:?}");

    let o = s
        .vaulted_agent()
        .args(["setup", "gate", "--agent-user", "x ALL=(ALL) ALL"])
        .output()
        .unwrap();
    assert!(text(&o).contains("cannot be used here"), "{}", text(&o));
}

#[test]
fn doctor_says_what_is_wrong_with_the_gate() {
    let s = seam("", "exit 1");
    fs::write(
        s.config_dir.join("defaults.conf"),
        "gate_user = va-no-such-account\ndefault_backend = plainfile\n",
    )
    .unwrap();
    fs::write(
        s.config_dir.join("manifests/keys.env"),
        format!("OPENAI_API_KEY={KEY}\nA_PASSWORD=x\nB_PASSWORD=x\n"),
    )
    .unwrap();
    fs::write(
        s.config_dir.join("gate.conf"),
        "bind = A_PASSWORD = mysql://app@db.internal/app\n\
         bind = B_PASSWORD = postgres://app@db.internal/app\n",
    )
    .unwrap();
    let o = s.vaulted_agent().arg("doctor").output().unwrap();
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert!(t.contains("va-no-such-account does not exist"), "{t}");
    assert!(t.contains("sudo vaulted-agent setup gate"), "{t}");
    assert!(
        t.contains("OPENAI_API_KEY -> https://api.openai.com"),
        "{t}"
    );
    for var in ["A_PASSWORD", "B_PASSWORD"] {
        assert!(
            t.contains(&format!("WARN: {var} is a short password")),
            "{t}"
        );
    }
    assert!(!t.contains(KEY));
}
