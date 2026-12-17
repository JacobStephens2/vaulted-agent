mod common;

use common::CliSeam;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u32>()
                .ok()
        })
        .unwrap_or(1)
        == 0
}

fn write_plain_harness(seam: &CliSeam, name: &str, manifest: &str, command: &str) {
    fs::write(
        seam.config_dir.join(format!("harnesses.d/{name}.conf")),
        format!("backend  = plainfile\nmanifest = {manifest}\ncommand  = {command}\n"),
    )
    .unwrap();
}

fn install_fake_sops(seam: &CliSeam) {
    // A fake `sops` that decrypts by manifest name, so a test can tell the
    // configured file's values from the override's.
    seam.write_executable(
        "sops",
        "#!/usr/bin/env bash\nset -euo pipefail\ncase \"${2-}\" in\n  *narrow*) echo 'REPORTING_DB_PASS=readonly' ;;\n  *) echo 'APP_DB_PASS=configured' ;;\nesac\n",
    );
    fs::write(seam.config_dir.join("age.key"), "AGE-SECRET-KEY-TEST\n").unwrap();
}

fn write_sops_harness(seam: &CliSeam, name: &str, manifest: &str, command: &str) {
    install_fake_sops(seam);
    fs::write(
        seam.config_dir.join(format!("harnesses.d/{name}.conf")),
        format!("backend  = sops\nmanifest = {manifest}\ncommand  = {command}\n"),
    )
    .unwrap();
}

#[test]
fn plainfile_launch_injects_only_manifest_secrets() {
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/full.env"),
        "APP_DB_PASS=corr3ct\nGH_TOKEN=ghp_example\n",
    )
    .unwrap();
    write_plain_harness(&seam, "claude", "full.env", "agent");

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .env("PARENT_ONLY_SECRET", "must-not-appear")
        .env("BWS_ACCESS_TOKEN", "manager-must-not-appear")
        .arg("claude")
        .output()
        .expect("launch");
    assert!(
        out.status.success(),
        "stderr={} stdout={}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let rec = seam.read_stub_record("agent");
    assert!(rec.contains("ENV APP_DB_PASS"), "{rec}");
    assert!(rec.contains("ENV GH_TOKEN"), "{rec}");
    assert!(
        !rec.contains("PARENT_ONLY_SECRET"),
        "parent secret leaked: {rec}"
    );
    assert!(
        !rec.contains("BWS_ACCESS_TOKEN"),
        "manager token leaked: {rec}"
    );
}

#[test]
fn narrow_manifest_omits_secrets_not_named() {
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/readonly.env"),
        "APP_DB_PASS=readonly-only\n",
    )
    .unwrap();
    write_plain_harness(&seam, "grok", "readonly.env", "agent");

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .arg("grok")
        .output()
        .expect("launch");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rec = seam.read_stub_record("agent");
    assert!(rec.contains("ENV APP_DB_PASS"), "{rec}");
    assert!(!rec.contains("GH_TOKEN"), "{rec}");
}

#[test]
fn missing_manifest_fails_closed() {
    let seam = CliSeam::new();
    write_plain_harness(&seam, "broken", "does-not-exist.env", "true");
    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .arg("broken")
        .output()
        .expect("launch");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("manifest") || err.contains("not found") || err.contains("No such"),
        "{err}"
    );
}

#[test]
fn bash_harness_appends_extra_args() {
    let seam = CliSeam::new();
    // Harness command is the stub name so the plan cannot resolve to /bin/bash.
    seam.install_stub_agent("va-bash-stub");
    fs::write(
        seam.config_dir.join("manifests/empty.env"),
        "APP_TOKEN=from-manifest\n",
    )
    .unwrap();
    write_plain_harness(&seam, "bash", "empty.env", "va-bash-stub");

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .args(["bash", "./script.sh", "--flag"])
        .output()
        .expect("launch");
    assert!(
        out.status.success(),
        "stderr={} stdout={}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let rec = seam.read_stub_record("va-bash-stub");
    assert!(
        rec.contains("ARGV:") && rec.contains("./script.sh") && rec.contains("--flag"),
        "extra args missing from child argv: {rec}"
    );
    assert!(rec.contains("ENV APP_TOKEN"), "{rec}");
}

#[test]
fn shipped_agy_harness_injects_manifest_and_preserves_native_args() {
    let seam = CliSeam::new();
    let home = seam.root.join("home");
    let home_bin = home.join(".local/bin");
    fs::create_dir_all(&home_bin).unwrap();
    fs::rename(seam.install_stub_agent("agy"), home_bin.join("agy")).unwrap();
    fs::write(
        seam.config_dir.join("manifests/empty.env"),
        "APP_TOKEN=from-manifest\n",
    )
    .unwrap();
    fs::copy(
        format!("{}/etc/harnesses.d/agy.conf", env!("CARGO_MANIFEST_DIR")),
        seam.config_dir.join("harnesses.d/agy.conf"),
    )
    .unwrap();

    let out = seam
        .vaulted_agent()
        .env("HOME", home)
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .args(["agy", "-p", "review this", "--conversation", "conv-123"])
        .output()
        .expect("launch");
    assert!(
        out.status.success(),
        "stderr={} stdout={}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let rec = seam.read_stub_record("agy");
    assert!(
        rec.contains("ARGV: -p review\\ this --conversation conv-123"),
        "native AGY args changed: {rec}"
    );
    assert!(rec.contains("ENV APP_TOKEN"), "{rec}");
}

#[test]
fn shipped_muse_harness_injects_manifest_and_preserves_native_args() {
    let seam = CliSeam::new();
    let home = seam.root.join("home");
    let home_bin = home.join(".local/bin");
    fs::create_dir_all(&home_bin).unwrap();
    fs::rename(seam.install_stub_agent("muse"), home_bin.join("muse")).unwrap();
    fs::write(
        seam.config_dir.join("manifests/empty.env"),
        "APP_TOKEN=from-manifest\n",
    )
    .unwrap();
    fs::copy(
        format!("{}/etc/harnesses.d/muse.conf", env!("CARGO_MANIFEST_DIR")),
        seam.config_dir.join("harnesses.d/muse.conf"),
    )
    .unwrap();

    for (args, expected) in [
        (vec!["--yolo"], "ARGV: --yolo"),
        (vec!["resume", "--last"], "ARGV: resume --last"),
        (
            vec!["exec", "--yolo", "review this"],
            "ARGV: exec --yolo review\\ this",
        ),
    ] {
        let out = seam
            .vaulted_agent()
            .env("HOME", &home)
            .env("BWS_ACCESS_TOKEN", "synthetic-manager-token")
            .env("OP_SERVICE_ACCOUNT_TOKEN", "synthetic-manager-token")
            .env("PARENT_ONLY_SECRET", "must-not-appear")
            .arg("muse")
            .args(args)
            .output()
            .expect("launch");
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rec = seam.read_stub_record("muse");
        assert_eq!(rec.lines().next(), Some(expected));
        assert!(rec.contains("ENV APP_TOKEN=from-manifest\n"), "{rec}");
        let cwd = fs::canonicalize(&seam.work_dir).unwrap();
        assert!(
            rec.contains(&format!("ENV PWD={}\n", cwd.display())),
            "{rec}"
        );
        for excluded in [
            "BWS_ACCESS_TOKEN",
            "OP_SERVICE_ACCOUNT_TOKEN",
            "PARENT_ONLY_SECRET",
        ] {
            assert!(!rec.contains(excluded), "{excluded} leaked: {rec}");
        }
    }
}

#[test]
fn shipped_codex_harness_preserves_extra_args_without_approval_conflict() {
    let seam = CliSeam::new();
    let home = seam.root.join("home");
    let home_bin = home.join(".local/bin");
    fs::create_dir_all(&home_bin).unwrap();
    fs::rename(seam.install_stub_agent("codex"), home_bin.join("codex")).unwrap();
    seam.install_fake_op();
    fs::write(
        seam.config_dir.join("defaults.conf"),
        "auth_mode = file\ndefault_backend = onepassword\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("op.env"),
        "OP_SERVICE_ACCOUNT_TOKEN=dummy\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("manifests/limited.env.tpl"),
        "APP_TOKEN=from-manifest\n",
    )
    .unwrap();
    fs::copy(
        format!("{}/etc/harnesses.d/codex.conf", env!("CARGO_MANIFEST_DIR")),
        seam.config_dir.join("harnesses.d/codex.conf"),
    )
    .unwrap();

    let out = seam
        .vaulted_agent()
        .env("HOME", home)
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .args(["codex", "--yolo"])
        .output()
        .expect("launch");
    assert!(
        out.status.success(),
        "stderr={} stdout={}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let rec = seam.read_stub_record("codex");
    assert!(
        rec.contains("ARGV: -s danger-full-access --yolo"),
        "shipped codex harness argv mismatch: {rec}"
    );
    assert!(
        !rec.contains("-a on-request"),
        "must not bake in -a on-request: {rec}"
    );
    assert!(rec.contains("ENV APP_TOKEN"), "{rec}");
}

#[test]
fn manifest_override_swaps_which_secrets_reach_the_agent() {
    // `va -m other.env claude` — the harness still decides the command, the
    // workdir and the backend; only which credentials it carries changes.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/wide.env"),
        "APP_DB_PASS=corr3ct\nGH_TOKEN=ghp_example\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("manifests/narrow.env"),
        "REPORTING_DB_PASS=readonly\n",
    )
    .unwrap();
    write_plain_harness(&seam, "claude", "wide.env", "agent");

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .args(["-m", "narrow.env", "claude"])
        .output()
        .expect("launch");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let rec = seam.read_stub_record("agent");
    assert!(rec.contains("ENV REPORTING_DB_PASS"), "{rec}");
    // The harness default must be gone, not merged with the override.
    assert!(!rec.contains("ENV APP_DB_PASS"), "{rec}");
    assert!(!rec.contains("ENV GH_TOKEN"), "{rec}");

    // Announced, so a scrollback search can find which launch was overridden.
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("narrow.env"), "{err}");
}

#[test]
fn plainfile_manifest_override_is_refused_before_resolve_when_run_is_refused() {
    // A Service user with `run` refused (the default: no `allow_run = yes`)
    // means a grant of this launcher must not become a way to name any file
    // that account can read. The override does not change the Backend, so a
    // plainfile Harness still treats the named file as secret values. Reject
    // it before that file is resolved, and do not launch.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/wide.env"),
        "APP_DB_PASS=configured\n",
    )
    .unwrap();
    let override_path = seam.config_dir.join("manifests/narrow.env");
    fs::write(&override_path, "LEAKED=from-override\n").unwrap();
    // Owner can still stat this. A resolve has to read it, and that fails
    // for anyone but root. The refusal must not be that read error.
    fs::set_permissions(&override_path, fs::Permissions::from_mode(0o000)).unwrap();
    write_plain_harness(&seam, "claude", "wide.env", "agent");
    fs::write(
        seam.config_dir.join("defaults.conf"),
        "service_user = conductor\n",
    )
    .unwrap();

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .env("VAULTED_AGENT_NO_REEXEC", "1")
        .args(["-m", "narrow.env", "claude"])
        .output()
        .expect("launch");
    let err = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains("-m is refused on plainfile harness 'claude'"),
        "{err}"
    );
    assert!(err.contains("service_user=conductor"), "{err}");
    assert!(err.contains("run is disabled"), "{err}");
    assert!(err.contains("does not change the backend"), "{err}");
    assert!(
        !err.contains("launching with manifest"),
        "override was accepted: {err}"
    );
    assert!(!stdout.contains("from-override"), "{stdout}");
    assert!(!err.contains("from-override"), "{err}");
    if !is_root() {
        assert!(
            !err.contains("Permission denied"),
            "override was resolved: {err}"
        );
    }
    assert!(
        !seam.work_dir.join("agent.record").exists(),
        "harness launched: {err}"
    );
}

#[test]
fn plainfile_manifest_override_still_launches_when_run_is_allowed() {
    // `allow_run = yes` is the explicit grant that restores `run`. The same
    // grant restores a plainfile Manifest override: the caller can already
    // name any file through `run -m`.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/wide.env"),
        "APP_DB_PASS=configured\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("manifests/narrow.env"),
        "REPORTING_DB_PASS=readonly\n",
    )
    .unwrap();
    write_plain_harness(&seam, "claude", "wide.env", "agent");
    fs::write(
        seam.config_dir.join("defaults.conf"),
        "service_user = conductor\nallow_run = yes\n",
    )
    .unwrap();

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .env("VAULTED_AGENT_NO_REEXEC", "1")
        .args(["-m", "narrow.env", "claude"])
        .output()
        .expect("launch");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rec = seam.read_stub_record("agent");
    assert!(rec.contains("ENV REPORTING_DB_PASS=readonly"), "{rec}");
    assert!(!rec.contains("ENV APP_DB_PASS"), "{rec}");
}

#[test]
fn sops_manifest_override_is_refused_before_resolve_when_run_is_refused() {
    // A sops Manifest holds secret values too, encrypted at rest and
    // decrypted with the Service user's age key. The override does not
    // change the Backend, so naming another encrypted file would let the
    // caller choose any file that account can decrypt. Reject it before
    // that file is resolved, and do not launch.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/wide.env"),
        "APP_DB_PASS=encrypted\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("manifests/narrow.env"),
        "REPORTING_DB_PASS=encrypted\n",
    )
    .unwrap();
    write_sops_harness(&seam, "claude", "wide.env", "agent");
    fs::write(
        seam.config_dir.join("defaults.conf"),
        "service_user = conductor\n",
    )
    .unwrap();

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .env("VAULTED_AGENT_NO_REEXEC", "1")
        .args(["-m", "narrow.env", "claude"])
        .output()
        .expect("launch");
    let err = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains("-m is refused on sops harness 'claude'"),
        "{err}"
    );
    assert!(err.contains("service_user=conductor"), "{err}");
    assert!(err.contains("run is disabled"), "{err}");
    assert!(err.contains("does not change the backend"), "{err}");
    assert!(
        !err.contains("launching with manifest"),
        "override was accepted: {err}"
    );
    assert!(!stdout.contains("readonly"), "{stdout}");
    assert!(!err.contains("readonly"), "{err}");
    assert!(
        !seam.work_dir.join("agent.record").exists(),
        "harness launched: {err}"
    );
}

#[test]
fn sops_manifest_override_still_launches_when_run_is_allowed() {
    // `allow_run = yes` is the explicit grant that restores `run`. The same
    // grant restores a sops Manifest override: the caller can already name
    // any file through `run -m`.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/wide.env"),
        "APP_DB_PASS=encrypted\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("manifests/narrow.env"),
        "REPORTING_DB_PASS=encrypted\n",
    )
    .unwrap();
    write_sops_harness(&seam, "claude", "wide.env", "agent");
    fs::write(
        seam.config_dir.join("defaults.conf"),
        "service_user = conductor\nallow_run = yes\n",
    )
    .unwrap();

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .env("VAULTED_AGENT_NO_REEXEC", "1")
        .args(["-m", "narrow.env", "claude"])
        .output()
        .expect("launch");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rec = seam.read_stub_record("agent");
    assert!(rec.contains("ENV REPORTING_DB_PASS=readonly"), "{rec}");
    assert!(!rec.contains("ENV APP_DB_PASS"), "{rec}");
}

#[test]
fn sops_manifest_override_is_refused_when_sops_is_the_default_backend() {
    // The refusal judges the Backend the launch will use. A Harness with no
    // `backend =` line falls back to `default_backend`, and the override
    // does not change either, so a sops default refuses the same way.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/wide.env"),
        "APP_DB_PASS=encrypted\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("manifests/narrow.env"),
        "REPORTING_DB_PASS=encrypted\n",
    )
    .unwrap();
    install_fake_sops(&seam);
    fs::write(
        seam.config_dir.join("harnesses.d/claude.conf"),
        "manifest = wide.env\ncommand = agent\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("defaults.conf"),
        "default_backend = sops\nservice_user = conductor\n",
    )
    .unwrap();

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .env("VAULTED_AGENT_NO_REEXEC", "1")
        .args(["-m", "narrow.env", "claude"])
        .output()
        .expect("launch");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains("-m is refused on sops harness 'claude'"),
        "{err}"
    );
    assert!(
        !seam.work_dir.join("agent.record").exists(),
        "harness launched: {err}"
    );
}

#[test]
fn sops_refusal_never_invokes_the_sops_binary() {
    // The refusal must precede resolve, not merely launch: the fake `sops`
    // records any invocation, so a resolve-then-refuse order fails here
    // even though resolved secrets are never printed.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/wide.env"),
        "APP_DB_PASS=encrypted\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("manifests/narrow.env"),
        "REPORTING_DB_PASS=encrypted\n",
    )
    .unwrap();
    write_sops_harness(&seam, "claude", "wide.env", "agent");
    let marker = seam.work_dir.join("sops-invoked");
    seam.write_executable(
        "sops",
        &format!(
            "#!/usr/bin/env bash\ntouch {}\necho 'REPORTING_DB_PASS=readonly'\n",
            marker.display()
        ),
    );
    fs::write(
        seam.config_dir.join("defaults.conf"),
        "service_user = conductor\n",
    )
    .unwrap();
    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .env("VAULTED_AGENT_NO_REEXEC", "1")
        .args(["-m", "narrow.env", "claude"])
        .output()
        .expect("launch");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains("-m is refused on sops harness 'claude'"),
        "{err}"
    );
    assert!(!marker.exists(), "sops binary was invoked before refusal");
    assert!(!seam.work_dir.join("agent.record").exists(), "{err}");
}

#[test]
fn sops_manifest_override_launches_when_no_service_user_is_set() {
    // The refusal needs a Service user *and* disabled `run`. With no
    // defaults.conf there is no Service user, so -m must proceed.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/wide.env"),
        "APP_DB_PASS=encrypted\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("manifests/narrow.env"),
        "REPORTING_DB_PASS=encrypted\n",
    )
    .unwrap();
    write_sops_harness(&seam, "claude", "wide.env", "agent");
    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .args(["-m", "narrow.env", "claude"])
        .output()
        .expect("launch");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rec = seam.read_stub_record("agent");
    assert!(rec.contains("ENV REPORTING_DB_PASS=readonly"), "{rec}");
    assert!(!rec.contains("ENV APP_DB_PASS"), "{rec}");
}

#[test]
fn vault_backend_manifest_override_still_resolves_when_run_is_refused() {
    // The override does not change the Backend. A Bitwarden Harness still
    // takes `-m` while `run` is refused: the named file is refs, resolved
    // with the Service user's token, not a file of secret values.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/wide.env.refs"),
        "OPENAI_API_KEY=name:wide-key\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("manifests/narrow.env.refs"),
        "OPENAI_API_KEY=name:narrow-key\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("harnesses.d/claude.conf"),
        "backend = bitwarden\nmanifest = wide.env.refs\ncommand = agent\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("defaults.conf"),
        "service_user = conductor\n",
    )
    .unwrap();

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .env("VAULTED_AGENT_NO_REEXEC", "1")
        .args(["-m", "narrow.env.refs", "claude"])
        .output()
        .expect("launch");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains("launching with manifest 'narrow.env.refs'"),
        "{err}"
    );
    assert!(!err.contains("-m is refused"), "{err}");
    assert!(
        err.contains("bws.env") || err.contains("BWS_ACCESS_TOKEN"),
        "override was not resolved: {err}"
    );
    assert!(!seam.work_dir.join("agent.record").exists(), "{err}");
}

#[test]
fn bitwarden_override_does_not_echo_raw_file_values_when_run_is_refused() {
    // A Bitwarden Harness still accepts `-m` while `run` is refused, and the
    // named file is read as the Service user. A delegated caller can point it
    // at a dotenv file only that account can read, including a token file.
    // The fault names the variable and the accepted form, and does not include
    // the value (issue #200). The value below is a harmless local fixture,
    // not a credential. Validation of a non-ref fails before any vault CLI.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/wide.env.refs"),
        "OPENAI_API_KEY=name:wide-key\n",
    )
    .unwrap();
    let outside = seam.work_dir.join("token.env");
    fs::write(&outside, "BWS_ACCESS_TOKEN=harmless-local-secret-value\n").unwrap();
    fs::write(
        seam.config_dir.join("harnesses.d/claude.conf"),
        "backend = bitwarden\nmanifest = wide.env.refs\ncommand = agent\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("defaults.conf"),
        "service_user = conductor\n",
    )
    .unwrap();

    let outside_arg = outside.display().to_string();
    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .env("VAULTED_AGENT_NO_REEXEC", "1")
        // A dummy manager token so resolution gets past token load and
        // actually reads the named file. Not a real credential.
        .env("BWS_ACCESS_TOKEN", "dummy-local-manager-token")
        .args(["-m", &outside_arg, "claude"])
        .output()
        .expect("launch");
    let err = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains("launching with manifest"),
        "override was refused rather than read: {err}"
    );
    assert!(!err.contains("-m is refused"), "{err}");
    assert!(
        err.contains(
            "BWS_ACCESS_TOKEN bad bitwarden ref (use UUID, uuid:UUID, name:KEY, or project:PROJECT/KEY)"
        ),
        "{err}"
    );
    assert!(
        !err.contains("harmless-local-secret-value"),
        "caller saw file contents on stderr: {err}"
    );
    assert!(
        !stdout.contains("harmless-local-secret-value"),
        "caller saw file contents on stdout: {stdout}"
    );
    assert!(
        !seam.work_dir.join("agent.record").exists(),
        "{err}{stdout}"
    );
}

#[test]
fn manifest_override_accepts_the_long_and_inline_spellings() {
    for args in [
        vec!["--manifest", "narrow.env", "claude"],
        vec!["--manifest=narrow.env", "claude"],
    ] {
        let seam = CliSeam::new();
        seam.install_stub_agent("agent");
        fs::write(seam.config_dir.join("manifests/wide.env"), "A=1\n").unwrap();
        fs::write(seam.config_dir.join("manifests/narrow.env"), "B=2\n").unwrap();
        write_plain_harness(&seam, "claude", "wide.env", "agent");

        let out = seam
            .vaulted_agent()
            .env("VAULTED_AGENT_HANDOFF", "spawn")
            .args(&args)
            .output()
            .expect("launch");
        assert!(out.status.success(), "{args:?}");
        let rec = seam.read_stub_record("agent");
        assert!(rec.contains("ENV B"), "{args:?} {rec}");
        assert!(!rec.contains("ENV A"), "{args:?} {rec}");
    }
}

#[test]
fn a_missing_override_manifest_fails_before_the_agent_starts() {
    // Otherwise the manifest reads as empty and the agent launches with nothing
    // in its environment, failing later for reasons that look unrelated.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(seam.config_dir.join("manifests/wide.env"), "A=1\n").unwrap();
    write_plain_harness(&seam, "claude", "wide.env", "agent");

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .args(["-m", "typo.env", "claude"])
        .output()
        .expect("launch");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no manifest at"), "{err}");
    assert!(!seam.work_dir.join("agent.record").exists());
}

#[test]
fn manifest_override_is_refused_in_front_of_a_management_command() {
    // `run` and `refresh` read their own -m after the command name; a launcher
    // -m in front would be read by neither and silently do nothing.
    let seam = CliSeam::new();
    let out = seam
        .vaulted_agent()
        .args(["-m", "some.env", "doctor"])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("applies to a harness launch") || err.contains("not to 'doctor'"),
        "{err}"
    );
}

#[test]
fn empty_manifest_override_is_rejected() {
    let seam = CliSeam::new();
    let out = seam
        .vaulted_agent()
        .args(["--manifest=", "claude"])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("non-empty"), "{err}");
}

#[test]
fn a_launch_that_cannot_resolve_names_the_variable_not_just_the_item() {
    // The failure an operator actually meets: an item renamed in the vault
    // leaves a well-formed reference that stops resolving, so nothing offline
    // catches it and the launch is where it surfaces. op names the item; the
    // manifest entry is what can be acted on.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    seam.install_fake_op();
    fs::write(
        seam.config_dir.join("manifests/m.env.tpl"),
        "GOOD=op://Orchestrator/anthropic/conductor-api-key\n\
         GHOST=op://Orchestrator/renamed-away/password\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("harnesses.d/claude.conf"),
        "backend  = onepassword\nmanifest = m.env.tpl\ncommand  = agent\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("defaults.conf"),
        "auth_mode = file\ndefault_backend = onepassword\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("op.env"),
        "OP_SERVICE_ACCOUNT_TOKEN=dummy\n",
    )
    .unwrap();

    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .arg("claude")
        .output()
        .expect("launch");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("GHOST"), "{err}");
    assert!(
        err.contains("op://Orchestrator/renamed-away/password"),
        "{err}"
    );
    // The one that resolves must not be blamed beside it.
    assert!(!err.contains("GOOD\n"), "{err}");
    // And it must point at the command that confirms a fix.
    assert!(err.contains("secrets validate"), "{err}");
    // Still a failed launch: the agent must not have run.
    assert!(!seam.work_dir.join("agent.record").exists());
}

#[test]
fn a_launch_that_resolves_says_nothing_extra() {
    // The blame block must not appear on a healthy launch.
    let seam = CliSeam::new();
    seam.install_stub_agent("agent");
    fs::write(
        seam.config_dir.join("manifests/ok.env"),
        "APP_DB_PASS=corr3ct\n",
    )
    .unwrap();
    write_plain_harness(&seam, "claude", "ok.env", "agent");
    let out = seam
        .vaulted_agent()
        .env("VAULTED_AGENT_HANDOFF", "spawn")
        .arg("claude")
        .output()
        .expect("launch");
    assert!(out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("could not resolve"), "{err}");
    assert!(!err.contains("secrets validate"), "{err}");
}
