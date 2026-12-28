//! `va refresh` splits Bitwarden refs that bash 0.3.0 glued onto one line.

mod common;

use common::CliSeam;
use std::fs;

#[test]
fn refresh_splits_glued_name_refs_even_when_every_secret_is_already_named() {
    // The substring `name:META_AI_API_KEY` sits inside the glued blob, so
    // merge used to treat every secret as mapped and write nothing.
    let seam = CliSeam::new();
    let map = seam.write_secrets_json(
        "vault.json",
        r#"{"OPENAI_API_KEY": "a", "META_AI_API_KEY": "b", "FIREWORKS_API_KEY": "c"}"#,
    );
    seam.install_fake_bws(&map);
    let path = seam.config_dir.join("manifests/bws.refs");
    let glued = "META_AI_API_KEY=name:META_AI_API_KEYFIREWORKS_API_KEY=name:FIREWORKS_API_KEY";
    let protected =
        format!("OPENAI_API_KEY=\"start\r\n{glued}\r\nend\"\r\n{glued}\nbare continuation\n");
    fs::write(&path, format!("{protected}{glued}\n")).unwrap();
    fs::write(
        seam.config_dir.join("harnesses.d/grok.conf"),
        "backend = bitwarden\nmanifest = bws.refs\ncommand = true\n",
    )
    .unwrap();
    fs::write(
        seam.config_dir.join("bws.env"),
        "BWS_ACCESS_TOKEN=test-token\n",
    )
    .unwrap();

    let expected = format!(
        "{protected}META_AI_API_KEY=name:META_AI_API_KEY\nFIREWORKS_API_KEY=name:FIREWORKS_API_KEY\n"
    );
    for (summary, unjudged) in [
        ("Split 2 mapping(s) that were glued onto one line", 3),
        ("No new mappings", 2),
    ] {
        let out = seam
            .vaulted_agent()
            .args(["refresh", "--all"])
            .env("VAULTED_AGENT_AUTH_MODE", "file")
            .env("VAULTED_AGENT_NO_REEXEC", "1")
            .output()
            .expect("run refresh");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{text}");
        assert!(text.contains(summary), "{text}");
        assert!(
            text.contains(&format!("Refs refresh cannot judge ({unjudged} ")),
            "{text}"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), expected);
    }
}
