//! Vault backends: resolve a manifest into env var → SecretValue.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::auth::{TokenCache, TokenKind};
use crate::bitwarden::{BwListing, BwRef, Lookup};
use crate::config::{parse_dotenv_keys, Backend, Paths};
use crate::error::{Error, Result};
use crate::inventory::Binding;
use crate::onepassword::{self, OpListing};
use crate::secret::{ManagerToken, SecretValue};
use crate::validate::{is_placeholder_secret_value, validate_manifest_file, CheckedManifest};

/// Run `program` to completion. Failing to start it is an error; a non-zero
/// exit is the caller's to judge.
fn run_output(program: &str, args: &[&str], env: &[(&str, &str)]) -> Result<Output> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output()
        .map_err(|e| Error::Message(format!("{program}: {e}")))
}

fn run_capture(program: &str, args: &[&str], env: &[(&str, &str)]) -> Result<String> {
    let out = run_output(program, args, env)?;
    captured_output(program, args, out)
}

fn captured_output(program: &str, args: &[&str], out: Output) -> Result<String> {
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(Error::Message(format!(
            "{program} {} failed: {err}",
            args.join(" ")
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The single rejection detection point for vault CLI calls. Other failures
/// keep their stderr verbatim, including `op inject`'s Resolve failure.
fn run_vault_output(kind: TokenKind, args: &[&str], token: &ManagerToken) -> Result<Output> {
    let program = kind.program();
    let out = run_output(program, args, &[(kind.env_var(), token.expose())])?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if let Some(line) = rejection_detail(kind, &stderr) {
            let detail = format!("{program} {} failed: {}", args.join(" "), line.trim());
            let message = match &token.origin {
                Some(origin) => format!("{}\n  {detail}", origin.rejected(kind, "")),
                // Token capture has its own source-aware explanation.
                None => detail,
            };
            return Err(Error::TokenRejected(message));
        }
    }
    Ok(out)
}

fn rejection_detail(kind: TokenKind, stderr: &str) -> Option<&str> {
    stderr
        .lines()
        .take_while(|line| {
            let line = line.trim();
            line != "Location:" && !line.starts_with("Backtrace ")
        })
        .find(|line| {
            let lower = line.trim().to_ascii_lowercase();
            // Only explicit authentication signatures. A bare 401 substring
            // could be an item id, URL or source-code line number; a 403 may
            // mean this valid token lacks permission to one item.
            (kind == TokenKind::Bws && lower.contains("\"invalid_client\""))
                || lower == "unauthorized"
                || ["[401 ", "(401)", "401 unauthorized"]
                    .iter()
                    .any(|signature| lower.contains(signature))
                || lower.split_once("status code:").is_some_and(|(_, status)| {
                    status
                        .trim_start()
                        .split(|c: char| !c.is_ascii_digit())
                        .next()
                        == Some("401")
                })
        })
}

fn run_vault_capture(kind: TokenKind, args: &[&str], token: &ManagerToken) -> Result<String> {
    let out = run_vault_output(kind, args, token)?;
    captured_output(kind.program(), args, out)
}

/// What a Backend reports when a Manifest will not resolve: the Manifest, the
/// Backend's own message, and the Manifest entries it implicates.
///
/// Built where the Backend learns of the failure, so the launch and `secrets
/// validate` render it without reading the Manifest again or searching its
/// text. Its display text is the error the operator has always seen.
#[derive(Debug)]
pub struct ResolveFailure {
    pub manifest: PathBuf,
    pub cause: ResolveCause,
}

/// Why a Manifest did not resolve, one variant per Backend that reports it.
/// The plainfile, pass and sops resolves keep their plain errors: nothing
/// blames them.
#[derive(Debug)]
pub enum ResolveCause {
    /// Bitwarden resolves one reference at a time, so it knows the variable
    /// whose reference matched no listed secret: a **Dangling ref**.
    NoMatch { var: String, reference: String },
    /// `op inject` exited non-zero. It fails the whole file and names only an
    /// item, so the entries are inferred from its message; there may be none
    /// (an authentication error, say).
    Inject {
        message: String,
        implicated: Vec<(String, String)>,
    },
}

impl ResolveFailure {
    /// One `VAR\n      <reference>` line per implicated entry.
    ///
    /// None for a no-match: its display text already names the variable, the
    /// file and the remedy. The blame block is for failures whose message does
    /// not name the variable.
    pub fn blame_lines(&self) -> Vec<String> {
        match &self.cause {
            ResolveCause::NoMatch { .. } => Vec::new(),
            ResolveCause::Inject { implicated, .. } => implicated
                .iter()
                .map(|(var, reference)| format!("{var}\n      {reference}"))
                .collect(),
        }
    }
}

impl fmt::Display for ResolveFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let manifest = self.manifest.display();
        match &self.cause {
            ResolveCause::NoMatch { var, reference } => write!(
                f,
                "no secret matched {reference} ({var} in {manifest})\n  \
                 The secret may have been renamed or removed. Remove the dangling \
                 mapping with: vaulted-agent refresh --prune"
            ),
            ResolveCause::Inject { message, .. } => {
                write!(f, "op inject -i {manifest} failed: {message}")
            }
        }
    }
}

fn secret_values(
    entries: impl IntoIterator<Item = (String, String)>,
) -> HashMap<String, SecretValue> {
    entries
        .into_iter()
        .map(|(k, v)| (k, SecretValue::new(v)))
        .collect()
}

fn bws_list_json(token: &ManagerToken) -> Result<String> {
    run_vault_capture(
        TokenKind::Bws,
        &["secret", "list", "--output", "json"],
        token,
    )
}

/// The secret id a launch injects for `r`, judged against the listing.
/// `None` when the reference matched nothing; each caller says so in its own
/// words.
///
/// The one place a lookup is judged for the launch; an absent reference
/// becomes the launch's **Resolve failure** in `resolve_bitwarden`. `refresh`
/// judges the same lookup, so a line it calls resolvable is exactly a line this
/// accepts.
pub(crate) fn id_from_listing(listing: &BwListing, r: &str) -> Result<Option<String>> {
    match listing.lookup(r) {
        Lookup::Found(s) => Ok(Some(s.id.clone())),
        Lookup::Absent => Ok(None),
        Lookup::Ambiguous(_) => Err(match BwRef::parse(r) {
            Ok(BwRef::Name(key)) => Error::Message(format!(
                "multiple secrets named {key}; use project:PROJECT/{key}"
            )),
            // Same key in the same project: only the id tells them apart.
            _ => Error::Message(format!(
                "multiple secrets match {r}; use the secret's UUID (uuid:UUID)"
            )),
        }),
        // The launch validates first, so only `secrets get` reaches this. The
        // fault words it as the Manifest check does, without the variable.
        Lookup::NotARef(fault) => Err(Error::Message(fault.to_string())),
    }
}

/// Lookup metadata lives only for one resolution; UUIDs need no listing.
struct BwsRefResolver<'a> {
    token: &'a ManagerToken,
    listing: Option<BwListing>,
}

impl<'a> BwsRefResolver<'a> {
    fn new(token: &'a ManagerToken) -> Self {
        Self {
            token,
            listing: None,
        }
    }

    /// `None` when `r` matched no listed secret.
    fn resolve_id(&mut self, r: &str) -> Result<Option<String>> {
        // Saves one `bws secret list` per manifest of UUID refs. The answer is
        // the same: `bws secret get` on an id the token cannot see fails just
        // as a listing miss would. A placeholder UUID is a fault, not an id, so
        // it fails in the lookup below; the launch's validate pass has already
        // refused it.
        if let Ok(BwRef::Id(id)) = BwRef::parse(r) {
            return Ok(Some(id.to_string()));
        }
        let listing = match self.listing {
            Some(ref listing) => listing,
            None => self
                .listing
                .insert(BwListing::from_json(&bws_list_json(self.token)?)?),
        };
        id_from_listing(listing, r)
    }
}

/// Extract secret value from `bws secret get --output json`.
pub fn parse_bws_get_value_json(stdout: &str) -> Result<String> {
    let v: serde_json::Value = serde_json::from_str(stdout)
        .map_err(|e| Error::Message(format!("bws secret get JSON: {e}")))?;
    v.get("value")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| Error::Message("bws secret get missing value field".into()))
}

fn bws_get_value(token: &ManagerToken, id: &str) -> Result<String> {
    let stdout = run_vault_capture(
        TokenKind::Bws,
        &["secret", "get", id, "--output", "json"],
        token,
    )?;
    parse_bws_get_value_json(&stdout)
}

/// Resolve a bitwarden ref to secret id (for secrets get).
pub fn bws_resolve_ref(token: &ManagerToken, r: &str) -> Result<String> {
    BwsRefResolver::new(token)
        .resolve_id(r)?
        .ok_or_else(|| Error::Message(format!("no secret matched {r}")))
}

/// Fetch secret value by id (for secrets get).
pub fn bws_secret_value(token: &ManagerToken, id: &str) -> Result<String> {
    bws_get_value(token, id)
}

fn resolve_bitwarden(
    checked: CheckedManifest<'_>,
    token: &ManagerToken,
) -> Result<HashMap<String, SecretValue>> {
    let manifest = &checked.binding().manifest;
    let mut out = HashMap::new();
    let mut resolver = BwsRefResolver::new(token);
    for (var, r) in checked.into_entries() {
        let Some(id) = resolver.resolve_id(&r)? else {
            return Err(Error::Resolve(ResolveFailure {
                manifest: manifest.to_path_buf(),
                cause: ResolveCause::NoMatch { var, reference: r },
            }));
        };
        let value = bws_get_value(token, &id)?;
        out.insert(var, SecretValue::new(value));
    }
    Ok(out)
}

fn resolve_onepassword(
    checked: CheckedManifest<'_>,
    token: &ManagerToken,
) -> Result<HashMap<String, SecretValue>> {
    // `op inject` reads the whole template, including references in comments.
    let manifest = &checked.binding().manifest;
    let out = run_vault_output(
        TokenKind::Op,
        &["inject", "-i", &manifest.to_string_lossy()],
        token,
    )?;
    if !out.status.success() {
        let message = String::from_utf8_lossy(&out.stderr).into_owned();
        let implicated = onepassword::implicated_entries(&checked.into_entries(), &message);
        return Err(Error::Resolve(ResolveFailure {
            manifest: manifest.to_path_buf(),
            cause: ResolveCause::Inject {
                message,
                implicated,
            },
        }));
    }
    let raw = parse_resolved("op inject", &String::from_utf8_lossy(&out.stdout))?;
    Ok(secret_values(raw))
}

fn resolve_pass(checked: CheckedManifest<'_>) -> Result<HashMap<String, SecretValue>> {
    let mut out = HashMap::new();
    for (var, r) in checked.into_entries() {
        let stdout = run_capture("pass", &["show", &r], &[])?;
        // Full multi-line password store entry (first line is conventionally the secret).
        // Keep the whole body so multi-line notes are not truncated into false env vars.
        let value = stdout.trim_end_matches('\n').to_string();
        out.insert(var, SecretValue::new(value));
    }
    Ok(out)
}

/// Parse text that holds secret values. A fault is named by its line only: the
/// parser's own message can quote part of a secret.
fn parse_resolved(source: &str, text: &str) -> Result<HashMap<String, String>> {
    if let Some(fault) = crate::manifest_entry::parse(text).faults.first() {
        return Err(Error::Message(format!(
            "{source}: line {} of the output is not KEY=value. \
             A value of several lines needs double quotes around it",
            fault.line
        )));
    }
    parse_dotenv_keys(text)
}

fn check_decrypted_dotenv(text: &str) -> Result<HashMap<String, String>> {
    let values = parse_resolved("sops", text)?;
    // Fail closed on clear misconfiguration only — not on legitimate secret values
    // that happen to contain substrings like "REPLACE".
    for (var, val) in &values {
        if is_placeholder_secret_value(val) {
            return Err(Error::Message(format!(
                "sops: {var} looks like a placeholder value"
            )));
        }
    }
    Ok(values)
}

fn resolve_sops(manifest: &Path, age_key: &Path) -> Result<HashMap<String, SecretValue>> {
    if !age_key.is_file() {
        return Err(Error::Message(format!(
            "backend 'sops' needs {}",
            age_key.display()
        )));
    }
    let stdout = run_capture(
        "sops",
        &["--decrypt", &manifest.to_string_lossy()],
        &[("SOPS_AGE_KEY_FILE", &age_key.to_string_lossy())],
    )?;
    let raw = check_decrypted_dotenv(&stdout)?;
    if raw.is_empty() && !stdout.trim().is_empty() {
        // Still allow empty after comments-only; if ciphertext decrypt produced
        // unparseable lines, surface that as fail-closed when no keys.
        let has_kv = stdout.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#') && t.contains('=')
        });
        if has_kv {
            return Err(Error::Message(
                "sops: decrypted content has no valid KEY=value lines".into(),
            ));
        }
    }
    Ok(secret_values(raw))
}

pub(crate) enum ResolveInput<'a> {
    Launch(&'a Binding),
    Checked(CheckedManifest<'a>),
}

impl<'a> ResolveInput<'a> {
    fn binding(&self) -> &'a Binding {
        match self {
            Self::Launch(binding) => binding,
            Self::Checked(checked) => checked.binding(),
        }
    }

    fn check(self) -> Result<CheckedManifest<'a>> {
        match self {
            Self::Launch(binding) => validate_manifest_file(binding),
            Self::Checked(checked) => Ok(checked),
        }
    }
}

/// Resolve a Manifest, taking any Manager token from `tokens`, the cache one
/// invocation owns. Launch uses a fresh cache, while `secrets validate` shares
/// it across the Pre-flight report's resolves.
pub(crate) fn resolve_with(
    input: ResolveInput<'_>,
    paths: &Paths,
    tokens: &mut TokenCache<'_>,
) -> Result<HashMap<String, SecretValue>> {
    let binding = input.binding();
    match binding.backend {
        Backend::Plainfile => Ok(secret_values(input.check()?.into_entries())),
        Backend::Bitwarden => {
            let token = tokens.get(TokenKind::Bws)?;
            resolve_bitwarden(input.check()?, token)
        }
        Backend::OnePassword => {
            let token = tokens.get(TokenKind::Op)?;
            resolve_onepassword(input.check()?, token)
        }
        Backend::Pass => resolve_pass(input.check()?),
        Backend::Sops => resolve_sops(&binding.manifest, &paths.age_key_file),
    }
}

/// The Bitwarden listing, for setup, refresh and `secrets list`.
pub fn bws_listing(token: &ManagerToken) -> Result<BwListing> {
    BwListing::from_json(&bws_list_json(token)?)
}

/// Verify a 1Password service-account token without touching any item.
///
/// `op whoami` is the cheapest live check the token can pass, and unlike
/// `item list` it does not depend on the account seeing any vault yet.
pub fn op_whoami(token: &ManagerToken) -> Result<()> {
    run_vault_capture(TokenKind::Op, &["whoami", "--format", "json"], token)?;
    Ok(())
}

/// List 1Password items the token can see.
///
/// Items only - fields are fetched per item with `op_item_json`, because
/// `op item list` does not include them and expanding every item up front costs
/// one `op` call per item (~50s for a 60-item vault).
pub fn op_list_items(token: &ManagerToken, vault: Option<&str>) -> Result<OpListing> {
    let mut args: Vec<&str> = vec!["item", "list", "--format", "json"];
    if let Some(v) = vault {
        args.push("--vault");
        args.push(v);
    }
    let json = run_vault_capture(TokenKind::Op, &args, token)?;
    OpListing::from_json(&json)
}

/// One `op item get`, returned raw for `OpListing::expand`, which reads it
/// twice for one round trip.
///
/// `vault` is required in practice: a service-account token cannot run
/// `op item get` without one ("a vault query must be provided when this command
/// is called by a service account"), and service accounts are how this tool
/// authenticates. It stays optional so a user-authenticated `op` still works.
pub fn op_item_json(token: &ManagerToken, item_id: &str, vault: Option<&str>) -> Result<String> {
    let mut args: Vec<&str> = vec!["item", "get", item_id, "--format", "json"];
    if let Some(v) = vault.filter(|v| !v.is_empty()) {
        args.push("--vault");
        args.push(v);
    }
    run_vault_capture(TokenKind::Op, &args, token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_checked_plainfile_resolves_its_last_values_without_the_source() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::from_config_dir(dir.path());
        let binding = Binding {
            backend: Backend::Plainfile,
            manifest: dir.path().join("values.env"),
        };
        fs::write(
            &binding.manifest,
            "KEY='earlier'\nLITERAL='a # b'\nKEY=\"first\nsecond\"\n",
        )
        .unwrap();
        let checked = validate_manifest_file(&binding).unwrap();
        fs::remove_file(&binding.manifest).unwrap();

        let mut tokens =
            TokenCache::with_loader(|kind| panic!("unexpected token request: {kind:?}"));
        let values = resolve_with(ResolveInput::Checked(checked), &paths, &mut tokens).unwrap();
        assert_eq!(values.len(), 2);
        assert_eq!(values["KEY"].expose(), "first\nsecond");
        assert_eq!(values["LITERAL"].expose(), "a # b");
    }

    #[test]
    fn parse_name_ref() {
        let j = r#"[{"id":"id1","key":"openai-api-key","project":{"name":"tools"}}]"#;
        let listing = BwListing::from_json(j).unwrap();
        assert_eq!(
            id_from_listing(&listing, "name:openai-api-key").unwrap(),
            Some("id1".to_string())
        );
    }

    #[test]
    fn a_lookup_maps_to_the_launch_errors() {
        let listing = BwListing::from_json(
            r#"[{"id":"b","key":"DUP","project":{"name":"tools"}},
                {"id":"c","key":"DUP","project":{"name":"tools"}}]"#,
        )
        .unwrap();
        let err = |r: &str| id_from_listing(&listing, r).unwrap_err().to_string();
        // Absent is not an error here: the launch and `secrets get` word it.
        assert_eq!(id_from_listing(&listing, "name:GONE").unwrap(), None);
        assert_eq!(
            err("name:DUP"),
            "multiple secrets named DUP; use project:PROJECT/DUP"
        );
        // A `project:` used to take the first match in listing order.
        let e = err("project:tools/DUP");
        assert!(
            e.contains("multiple secrets match project:tools/DUP"),
            "{e}"
        );
        assert!(e.contains("uuid:UUID"), "{e}");
        // Malformed refs read as the Manifest check words them, without the
        // variable (`secrets get` skips validate).
        assert_eq!(err("project:tools"), "want project:PROJECT/SECRET");
        assert_eq!(err("project:/DUP"), "want project:PROJECT/SECRET");
        assert_eq!(err("project:tools/"), "want project:PROJECT/SECRET");
        assert_eq!(err("name:"), "empty name: ref (use name:KEY)");
        assert_eq!(
            err("junk"),
            "bad bitwarden ref (use UUID, uuid:UUID, name:KEY, or project:PROJECT/KEY)"
        );
        // A pasted secret is not a reference, and the fault must not repeat it.
        let secret = "sentinel-secret-value-not-real";
        let echoed = err(secret);
        assert!(
            echoed.contains("use UUID, uuid:UUID, name:KEY, or project:PROJECT/KEY"),
            "{echoed}"
        );
        assert!(!echoed.contains(secret), "{echoed}");
        // `secrets get` skips the Manifest check. A newline is still not a
        // reference, and the fault still omits the text (issue #204).
        let broken = err(&format!("name:openai-api-key\n{secret}"));
        assert_eq!(
            broken,
            "bad bitwarden ref (a reference cannot contain a newline; use UUID, uuid:UUID, name:KEY, or project:PROJECT/KEY)"
        );
        assert!(!broken.contains(secret), "{broken}");
    }

    fn failure(cause: ResolveCause) -> ResolveFailure {
        ResolveFailure {
            manifest: PathBuf::from("/etc/va/manifests/m.env"),
            cause,
        }
    }

    #[test]
    fn a_no_match_names_the_variable_the_file_and_the_remedy() {
        let f = failure(ResolveCause::NoMatch {
            var: "OPENAI_API_KEY".into(),
            reference: "name:gone".into(),
        });
        assert_eq!(
            f.to_string(),
            "no secret matched name:gone (OPENAI_API_KEY in /etc/va/manifests/m.env)\n  \
             The secret may have been renamed or removed. Remove the dangling \
             mapping with: vaulted-agent refresh --prune"
        );
        // The display text already names the variable: no blame block.
        assert!(f.blame_lines().is_empty());
    }

    #[test]
    fn an_inject_failure_shows_op_and_blames_each_implicated_entry() {
        let f = failure(ResolveCause::Inject {
            message: "could not find item gone in vault V\n".into(),
            implicated: vec![
                ("A".into(), "op://V/gone/f".into()),
                ("B".into(), "op://V/gone/g".into()),
            ],
        });
        assert_eq!(
            f.to_string(),
            "op inject -i /etc/va/manifests/m.env failed: could not find item gone in vault V\n"
        );
        assert_eq!(
            f.blame_lines(),
            vec![
                "A\n      op://V/gone/f".to_string(),
                "B\n      op://V/gone/g".to_string(),
            ]
        );
    }

    #[test]
    fn parse_get_value() {
        assert_eq!(
            parse_bws_get_value_json(r#"{"value":"sk-x"}"#).unwrap(),
            "sk-x"
        );
    }

    #[test]
    fn sops_placeholder_fails() {
        assert!(check_decrypted_dotenv("X=REPLACE_WITH_SECRET\n").is_err());
    }

    #[test]
    fn sops_value_with_replace_substring_ok() {
        assert!(check_decrypted_dotenv("X=please-REPLACE-now\n").is_ok());
    }
}
