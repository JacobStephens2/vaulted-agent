//! Compose a merge or replacement of a Refs file in memory.
//!
//! Backend style determines the header, mapping identity, glued-line
//! recovery and `# exclude:` directives.

use std::collections::HashSet;
use std::path::Path;

use super::{MappingWrite, RefsFile, RefsSnapshot, EXCLUDE_KEYWORD};
use crate::bitwarden::{
    key_to_var, name_line, recorded_uuid, reference_of, split_glued_bitwarden_line, BwListing,
    BwRef, BwSecret,
};
use crate::error::Result;
use crate::onepassword::OpRef;

/// Merge into what is there, or regenerate the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    /// Append only what the file does not already map.
    Merge,
    /// Rewrite the file from the mappings given.
    Replace,
}

impl WriteMode {
    /// The mode a run writes with: the one asked for, otherwise replace when
    /// the file does not exist yet and merge when it does.
    pub fn settle(asked: Option<WriteMode>, path: &Path) -> WriteMode {
        Self::for_existing(asked, path.is_file())
    }

    pub(super) fn for_existing(asked: Option<WriteMode>, exists: bool) -> WriteMode {
        asked.unwrap_or(if exists {
            WriteMode::Merge
        } else {
            WriteMode::Replace
        })
    }
}

/// Which Backend's Refs file is being written.
#[derive(Debug, Clone, Copy)]
pub enum RefsStyle<'a> {
    /// Glued 0.3.0 lines are split on merge.
    Bitwarden,
    /// Exclusion patterns are carried on replace and recorded on merge.
    OnePassword { exclusions: &'a [String] },
}

/// What a secret a mapping points at is, for the "already mapped?" check.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Identity {
    Bitwarden(BwSecret),
    OnePassword { reference: String },
}

/// One generated mapping: the variable it claims, the exact line to write and
/// the secret it points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    var: String,
    line: String,
    identity: Identity,
}

impl Mapping {
    /// A Bitwarden secret's mapping, carrying its source recording (ADR-0004).
    pub fn bitwarden(secret: &BwSecret) -> Mapping {
        let (id, key) = (secret.id.as_str(), secret.key.as_str());
        let shaped = !key.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-'));
        let (var, line) = if shaped {
            // The recording is what makes a later rename reportable rather than
            // a dangling ref plus an unrelated-looking new line (ADR-0004). The
            // UUID-form fallback below already carries the identity in the value.
            let var = key_to_var(key);
            let line = name_line(&var, key, id);
            (var, line)
        } else {
            ("SECRET".to_string(), format!("SECRET={id}"))
        };
        Mapping {
            var,
            line,
            identity: Identity::Bitwarden(secret.clone()),
        }
    }

    /// Mappings for the selected secrets of a `bws` listing, in listing order.
    /// `None` selects every secret.
    pub fn bitwarden_selection(listing: &BwListing, indices: Option<&[usize]>) -> Vec<Mapping> {
        listing
            .secrets()
            .iter()
            .enumerate()
            .filter(|(i, _)| indices.is_none_or(|sel| sel.contains(i)))
            .map(|(_, secret)| Mapping::bitwarden(secret))
            .collect()
    }

    /// A 1Password field's mapping under the variable refresh derived for it.
    pub fn onepassword(var: &str, reference: &str) -> Mapping {
        Mapping {
            var: var.to_string(),
            line: format!("{var}={reference}"),
            identity: Identity::OnePassword {
                reference: reference.to_string(),
            },
        }
    }
}

/// What one write did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefsWrite {
    /// Mapping lines written: every line on replace, only new ones on merge.
    pub added: usize,
    /// Mappings split out of a 0.3.0 glued line (Bitwarden merge only).
    pub recovered: usize,
    /// Exclusion patterns the file did not record before this write.
    pub recorded: usize,
}

/// Write `mappings` into the Refs file at `path`.
///
/// Replace keeps the first mapping per variable. Merge appends only mappings
/// whose secret the file does not already map, under a variable neither the
/// file nor an earlier mapping in this run claims (story #14), and reuses a
/// trailing separator from the same `source` (#80). A merge that changes
/// nothing leaves the file untouched; into a missing or empty file it writes
/// what replace would.
///
/// An existing file keeps its mode; a new one is 0644.
pub fn write_refs(
    path: &Path,
    mappings: &[Mapping],
    mode: WriteMode,
    style: RefsStyle,
    source: &str,
) -> Result<RefsWrite> {
    let write = MappingWrite {
        mappings,
        mode,
        style,
        source,
    };
    Ok(RefsSnapshot::read(path)?.update(&[], Some(write))?.written)
}

pub(super) fn write_body(mut existing: String, write: MappingWrite<'_>) -> (String, RefsWrite) {
    let MappingWrite {
        mappings,
        mode,
        style,
        source,
    } = write;
    let mut file = RefsFile::read(&existing);
    let mut patterns = Vec::new();
    let mut recorded_before = 0;
    let style = match style {
        RefsStyle::Bitwarden => RefsStyle::Bitwarden,
        RefsStyle::OnePassword { exclusions } => {
            patterns = file.exclusions();
            recorded_before = patterns.len();
            for pattern in exclusions {
                if !patterns.contains(pattern) {
                    patterns.push(pattern.clone());
                }
            }
            RefsStyle::OnePassword {
                exclusions: &patterns,
            }
        }
    };
    let fresh = &patterns[recorded_before..];

    if mode == WriteMode::Replace || existing.trim().is_empty() {
        let (body, added) = replace_body(mappings, style, source);
        // A merge that maps nothing leaves even an empty file alone.
        if mode == WriteMode::Merge && added == 0 && fresh.is_empty() {
            return (existing, RefsWrite::default());
        }
        return (
            body,
            RefsWrite {
                added,
                recovered: 0,
                recorded: fresh.len(),
            },
        );
    }

    let mut recovered = 0;
    if matches!(style, RefsStyle::Bitwarden) {
        let (body, count) = split_glued_bitwarden_text(&file);
        if count > 0 {
            // Membership and the last section belong to the recovered text.
            existing = body;
            file = RefsFile::read(&existing);
            recovered = count;
        }
    }
    let (new_lines, added) = new_mapping_lines(&file, mappings);
    if added == 0 && recovered == 0 && fresh.is_empty() {
        return (existing, RefsWrite::default());
    }
    // Patterns given on this run and not yet written down are recorded even
    // when nothing was added, so `--exclude` takes effect on the next refresh
    // rather than only on one that happened to find new fields.
    let block = format!("{}{new_lines}", exclusion_lines(fresh));
    let body = if block.is_empty() {
        existing
    } else if file.ends_in_section(&banner_line(source)) {
        // The file already ends in this source's banner, so the new lines
        // belong under it. A fresh banner every run left real installs with a
        // ladder of empty separators (issue #80).
        let mut b = existing;
        if !b.ends_with('\n') {
            b.push('\n');
        }
        b.push_str(&block);
        b
    } else {
        existing.insert_str(
            file.append_offset(),
            &format!("\n\n{}\n{block}", banner_line(source)),
        );
        existing
    };
    (
        body,
        RefsWrite {
            added,
            recovered,
            recorded: fresh.len(),
        },
    )
}

/// The whole file replace writes, and how many mappings it holds.
fn replace_body(mappings: &[Mapping], style: RefsStyle, source: &str) -> (String, usize) {
    let mut body = match style {
        RefsStyle::Bitwarden => format!(
            "# Bitwarden Secrets Manager refs (no secret values). Generated by {source}.\n\
             # Forms: UUID | uuid:UUID | name:KEY | project:PROJECT/KEY\n\
             # A trailing `# uuid:UUID` records the secret a line was generated from.\n\
             # Update: vaulted-agent refresh\n\
             # Values fetched live at launch.\n"
        ),
        // The form line deliberately does not spell out a literal reference.
        // `op inject` substitutes every reference it finds in the file,
        // comments included, so an illustrative op://VAULT/ITEM/FIELD in this
        // header is read as a real reference and the whole injection dies on
        // "VAULT isn't a vault in this account" - taking every genuine entry
        // below it down too.
        RefsStyle::OnePassword { exclusions } => {
            let mut h = format!(
                "# 1Password refs (no secret values). Generated by {source}.\n\
                 # Form: VAR= a secret reference (vault, item and field, slash separated).\n\
                 # Update: vaulted-agent refresh\n\
                 # Values fetched live at launch.\n"
            );
            // Rewriting the file must not silently re-admit what the operator
            // excluded, so the directives are carried into the new header
            // rather than dropped with the rest of the old content.
            if !exclusions.is_empty() {
                h.push_str("# Names refresh will not map (vaulted-agent refresh --exclude):\n");
                h.push_str(&exclusion_lines(exclusions));
            }
            h
        }
    };
    body.push('\n');
    let mut seen = HashSet::new();
    let mut added = 0usize;
    for m in mappings {
        if !seen.insert(m.var.as_str()) {
            continue;
        }
        body.push_str(&m.line);
        body.push('\n');
        added += 1;
    }
    (body, added)
}

/// Select the lines to append in candidate order, keeping the first eligible
/// mapping for each new variable.
fn new_mapping_lines(existing: &RefsFile, mappings: &[Mapping]) -> (String, usize) {
    if mappings.is_empty() {
        return (String::new(), 0);
    }
    let index = ExistingMappings::new(existing);
    let mut lines = String::new();
    let mut claimed = HashSet::new();
    for m in mappings {
        // Story #14 protects operator-pinned variables. A candidate only
        // claims its variable after both checks against the file pass.
        if index.contains_identity(&m.identity)
            || index.variables.contains(m.var.as_str())
            || !claimed.insert(m.var.as_str())
        {
            continue;
        }
        lines.push_str(&m.line);
        lines.push('\n');
    }
    (lines, claimed.len())
}

/// Membership of mappings already in the file, before any candidates are
/// accepted. The candidate Backend determines which reference keys to check.
#[derive(Default)]
struct ExistingMappings<'a> {
    variables: HashSet<&'a str>,
    bitwarden: HashSet<BwRef<'a>>,
    onepassword: HashSet<OpMatchKey<'a>>,
}

impl<'a> ExistingMappings<'a> {
    fn new(file: &'a RefsFile) -> Self {
        let mut index = Self::default();
        for (entry, _) in file.entries() {
            index.variables.insert(entry.var.as_str());
            let value = entry.value.as_str();
            if let Ok(reference) = BwRef::parse(reference_of(value)) {
                index.bitwarden.insert(reference);
            }
            // A Source recording also represents its secret, even if the
            // primary reference is malformed or selects another secret.
            if let Some(id) = recorded_uuid(value) {
                index.bitwarden.insert(BwRef::Id(id));
            }
            index.onepassword.insert(OpMatchKey::new(value));
        }
        index
    }

    fn contains_identity(&self, identity: &Identity) -> bool {
        match identity {
            Identity::Bitwarden(secret) => secret
                .match_keys()
                .iter()
                .any(|key| self.bitwarden.contains(key)),
            Identity::OnePassword { reference } => {
                self.onepassword.contains(&OpMatchKey::new(reference))
            }
        }
    }
}

/// The canonical 1Password field or the exact text outside the grammar.
#[derive(PartialEq, Eq, Hash)]
enum OpMatchKey<'a> {
    Reference(OpRef<'a>),
    Raw(&'a str),
}

impl<'a> OpMatchKey<'a> {
    fn new(value: &'a str) -> Self {
        match OpRef::parse(value) {
            Some(reference) => Self::Reference(reference.canonical()),
            None => Self::Raw(value),
        }
    }
}

/// Split glued mappings and keep every untouched physical line as read.
fn split_glued_bitwarden_text(file: &RefsFile) -> (String, usize) {
    let mut recovered = 0usize;
    let mut out = String::new();
    for (chunk, editable) in file.chunks() {
        if let Some(parts) = editable.and_then(split_glued_bitwarden_line) {
            recovered += parts.len();
            let ending = if chunk.ends_with("\r\n") {
                "\r\n"
            } else {
                "\n"
            };
            out.push_str(&parts.join(ending));
            if chunk.ends_with('\n') {
                out.push_str(ending);
            }
        } else {
            out.push_str(chunk);
        }
    }
    (out, recovered)
}

/// The separator merge puts above the lines it appends.
///
/// A separator, never an ownership mark: real installs carry operator-written
/// lines above every banner in the file (ADR-0003).
fn banner_line(source: &str) -> String {
    format!("# --- appended by {source} ---")
}

/// Directive lines for every pattern.
fn exclusion_lines(patterns: &[String]) -> String {
    patterns
        .iter()
        .map(|p| format!("# {EXCLUDE_KEYWORD} {p}\n"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refs::read_exclusions;
    use std::fs;

    const SRC: &str = "test";

    fn op(pairs: &[(&str, &str)]) -> Vec<Mapping> {
        pairs
            .iter()
            .map(|(v, r)| Mapping::onepassword(v, r))
            .collect()
    }

    /// Mappings for secrets in project `tools`.
    fn bw(secrets: &[(&str, &str)]) -> Vec<Mapping> {
        secrets
            .iter()
            .map(|(id, key)| Mapping::bitwarden(&BwSecret::new(id, key, "tools")))
            .collect()
    }

    fn op_style(exclusions: &[String]) -> RefsStyle<'_> {
        RefsStyle::OnePassword { exclusions }
    }

    fn merge(p: &Path, m: &[Mapping], style: RefsStyle) -> RefsWrite {
        write_refs(p, m, WriteMode::Merge, style, SRC).unwrap()
    }

    fn replace(p: &Path, m: &[Mapping], style: RefsStyle) -> RefsWrite {
        write_refs(p, m, WriteMode::Replace, style, SRC).unwrap()
    }

    fn mapping_lines(body: &str) -> Vec<&str> {
        body.lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#') && t.contains('=')
            })
            .collect()
    }

    #[cfg(unix)]
    fn mode_of(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn mode_defaults_to_replace_when_missing_and_merge_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.refs");
        assert_eq!(WriteMode::settle(None, &p), WriteMode::Replace);
        fs::write(&p, "").unwrap();
        assert_eq!(WriteMode::settle(None, &p), WriteMode::Merge);
        assert_eq!(
            WriteMode::settle(Some(WriteMode::Replace), &p),
            WriteMode::Replace
        );
    }

    #[test]
    fn substring_uuid_in_comment_is_not_a_hit() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        fs::write(
            &p,
            "# note about 00000000-0000-0000-0000-000000000001\nOPENAI=name:other\n",
        )
        .unwrap();
        let m = bw(&[("00000000-0000-0000-0000-000000000001", "openai-api-key")]);
        assert_eq!(
            merge(&p, &m, RefsStyle::Bitwarden),
            RefsWrite {
                added: 1,
                ..RefsWrite::default()
            }
        );
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            "# note about 00000000-0000-0000-0000-000000000001\n\
             OPENAI=name:other\n\n\n\
             # --- appended by test ---\n\
             OPENAI_API_KEY=name:openai-api-key # uuid:00000000-0000-0000-0000-000000000001\n"
        );
    }

    #[test]
    fn bitwarden_replace_writes_the_header_and_keeps_the_first_mapping_per_var() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        fs::write(&p, "OLD=name:OLD\n").unwrap();
        let out = replace(
            &p,
            &bw(&[("id1", "OPENAI_API_KEY"), ("id2", "openai-api-key")]),
            RefsStyle::Bitwarden,
        );
        assert_eq!(out.added, 1);
        let body = fs::read_to_string(&p).unwrap();
        assert!(body.starts_with(
            "# Bitwarden Secrets Manager refs (no secret values). Generated by test.\n"
        ));
        assert_eq!(
            mapping_lines(&body),
            vec!["OPENAI_API_KEY=name:OPENAI_API_KEY"]
        );
    }

    #[test]
    fn bitwarden_merge_into_a_missing_file_writes_the_replace_header() {
        let dir = tempfile::tempdir().unwrap();
        let merged = dir.path().join("merged.refs");
        let replaced = dir.path().join("replaced.refs");
        let m = bw(&[("id1", "OPENAI_API_KEY")]);
        assert_eq!(merge(&merged, &m, RefsStyle::Bitwarden).added, 1);
        replace(&replaced, &m, RefsStyle::Bitwarden);
        assert_eq!(
            fs::read_to_string(&merged).unwrap(),
            fs::read_to_string(&replaced).unwrap()
        );
    }

    #[test]
    fn op_merge_into_an_empty_file_writes_the_replace_header() {
        let dir = tempfile::tempdir().unwrap();
        let merged = dir.path().join("merged.refs");
        let replaced = dir.path().join("replaced.refs");
        fs::write(&merged, "").unwrap();
        let m = op(&[("A_KEY", "op://V/a/key")]);
        let ex = vec!["*_USERNAME".to_string()];
        merge(&merged, &m, op_style(&ex));
        replace(&replaced, &m, op_style(&ex));
        assert_eq!(
            fs::read_to_string(&merged).unwrap(),
            fs::read_to_string(&replaced).unwrap()
        );
    }

    #[test]
    fn generated_header_carries_no_resolvable_reference() {
        // `op inject` resolves every reference in the file, comments included.
        // An illustrative op://VAULT/ITEM/FIELD in the header is therefore a
        // real lookup that fails, and one failed lookup aborts the injection of
        // the entire manifest. Only lines written by refresh may contain a
        // reference, and every one of those is a genuine entry.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        replace(
            &p,
            &op(&[("A_KEY", "op://V/anthropic/conductor-api-key")]),
            op_style(&[]),
        );

        for line in fs::read_to_string(&p).unwrap().lines() {
            if line.trim_start().starts_with('#') {
                assert!(
                    !line.contains("op://"),
                    "header comment carries a reference op inject would try to resolve: {line}"
                );
            }
        }
    }

    #[test]
    fn op_merge_skips_references_and_vars_already_present() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");

        let entries = op(&[
            ("A_KEY", "op://V/anthropic/conductor-api-key"),
            ("B_KEY", "op://V/github token/tok"),
        ]);
        replace(&p, &entries, op_style(&[]));
        let first = fs::read_to_string(&p).unwrap();
        assert!(first.contains("A_KEY=op://V/anthropic/conductor-api-key"));

        // Same entries again: nothing new.
        assert_eq!(merge(&p, &entries, op_style(&[])).added, 0);
        assert_eq!(fs::read_to_string(&p).unwrap(), first);

        // A new reference under a VAR the operator already pinned is skipped
        // rather than appended as a second mapping.
        let clash = op(&[("A_KEY", "op://V/other/field")]);
        assert_eq!(merge(&p, &clash, op_style(&[])).added, 0);

        // A genuinely new one is appended.
        let fresh = op(&[("C_KEY", "op://V/third/field")]);
        assert_eq!(merge(&p, &fresh, op_style(&[])).added, 1);
        assert!(fs::read_to_string(&p)
            .unwrap()
            .contains("C_KEY=op://V/third/field"));
    }

    #[test]
    fn merge_claims_a_var_only_for_the_first_eligible_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        fs::write(&p, "PINNED=op://V/p/f\n").unwrap();
        let out = merge(
            &p,
            &op(&[
                ("A_KEY", "op://V/p/f"),
                ("A_KEY", "op://V/a/one"),
                ("A_KEY", "op://V/a/two"),
                ("B_KEY", "op://V/a/one"),
            ]),
            op_style(&[]),
        );
        assert_eq!(
            out,
            RefsWrite {
                added: 2,
                ..RefsWrite::default()
            }
        );
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            "PINNED=op://V/p/f\n\n\n\
             # --- appended by test ---\n\
             A_KEY=op://V/a/one\n\
             B_KEY=op://V/a/one\n"
        );
    }

    #[test]
    fn merge_skips_when_var_already_mapped_to_different_ref() {
        // Would produce OPENAI_API_KEY=name:openai.api.key — must not append.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        let before = "OPENAI_API_KEY=uuid:00000000-0000-0000-0000-000000000009\n";
        fs::write(&p, before).unwrap();
        let m = bw(&[("other-id", "openai.api.key")]);
        assert_eq!(merge(&p, &m, RefsStyle::Bitwarden), RefsWrite::default());
        assert_eq!(fs::read_to_string(&p).unwrap(), before);
    }

    #[test]
    fn merge_recognises_a_field_the_operator_mapped_without_the_section() {
        // The duplicate that started this: a curated GH_ETA_FACTORY_APP_ID and
        // a generated ETA_FACTORY_GITHUB_APP_ADD_MORE_APP_ID are one field, and
        // comparing reference strings byte for byte saw two. Every such pair
        // reached the agent as the same credential under two names.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        fs::write(
            &p,
            "GH_ETA_FACTORY_APP_ID=op://Orchestrator/eta-factory-github-app/app-id\n",
        )
        .unwrap();

        let generated = op(&[(
            "ETA_FACTORY_GITHUB_APP_APP_ID",
            "op://Orchestrator/eta-factory-github-app/add more/app-id",
        )]);
        assert_eq!(merge(&p, &generated, op_style(&[])).added, 0);
        assert!(!fs::read_to_string(&p).unwrap().contains("add more"));

        // The reverse direction too: a curated section-qualified line already
        // covers the unqualified form of the same field.
        let q = dir.path().join("q.refs");
        fs::write(&q, "PINNED=op://V/item/add more/app-id\n").unwrap();
        let plain = op(&[("ITEM_APP_ID", "op://V/item/app-id")]);
        assert_eq!(merge(&q, &plain, op_style(&[])).added, 0);

        // A genuinely different field on the same item is still added.
        let other = op(&[("ITEM_TOKEN", "op://V/item/add more/token")]);
        assert_eq!(merge(&q, &other, op_style(&[])).added, 1);
    }

    #[test]
    fn op_merge_keeps_named_sections_case_and_raw_references_distinct() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        fs::write(&p, "PINNED=op://V/host/mysql/password\nRAW='op://V/host'\n").unwrap();
        let m = op(&[
            ("SAME_SECTION", "op://V/host/mysql/password"),
            ("SAME_RAW", "op://V/host"),
            ("DEFAULT_SECTION", "op://V/host/password"),
            ("SECTION_CASE", "op://V/host/MySQL/password"),
            ("VAULT_CASE", "op://v/host/mysql/password"),
            ("RAW_CASE", "op://V/HOST"),
        ]);
        assert_eq!(
            merge(&p, &m, op_style(&[])),
            RefsWrite {
                added: 4,
                ..RefsWrite::default()
            }
        );
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            "PINNED=op://V/host/mysql/password\n\
             RAW='op://V/host'\n\n\n\
             # --- appended by test ---\n\
             DEFAULT_SECTION=op://V/host/password\n\
             SECTION_CASE=op://V/host/MySQL/password\n\
             VAULT_CASE=op://v/host/mysql/password\n\
             RAW_CASE=op://V/HOST\n"
        );
    }

    #[test]
    fn merge_after_an_unclosed_quote_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        fs::write(&p, "A=\"start\n# exclude: BLOCK_*\n").unwrap();
        let mappings = op(&[("Y", "op://V/item/key")]);
        let exclusions = vec!["BLOCK_*".to_string()];
        let first = merge(&p, &mappings, op_style(&exclusions));
        let before = fs::read_to_string(&p).unwrap();
        let second = merge(&p, &mappings, op_style(&exclusions));
        assert_eq!((second.added, second.recorded), (0, 0));
        assert_eq!(fs::read_to_string(&p).unwrap(), before);
        assert_eq!((first.added, first.recorded), (1, 1));
        assert_eq!(read_exclusions(&before), exclusions);
        assert_eq!(
            before,
            "\n\n# --- appended by test ---\n# exclude: BLOCK_*\nY=op://V/item/key\n\
             A=\"start\n# exclude: BLOCK_*\n"
        );
    }

    #[test]
    fn replacement_and_empty_merge_write_a_requested_pattern_once() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        let ex = vec!["BLOCK_*".to_string(), "BLOCK_*".to_string()];
        for (mode, before) in [
            (WriteMode::Replace, "A=\"start\n# exclude: BLOCK_*\nend\"\n"),
            (WriteMode::Merge, ""),
        ] {
            fs::write(&p, before).unwrap();
            let out = write_refs(&p, &[], mode, op_style(&ex), "test").unwrap();
            assert_eq!(out.recorded, 1);
            let body = fs::read_to_string(&p).unwrap();
            assert_eq!(body.matches("# exclude: BLOCK_*").count(), 1);
        }
    }

    #[test]
    fn exclusions_survive_both_modes() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        let entries = op(&[("A_KEY", "op://V/anthropic/key")]);
        let ex = vec!["*_USERNAME".to_string()];

        // Replace rewrites the file, and must not drop the operator's patterns
        // along with the content: the next refresh would re-admit everything.
        replace(&p, &entries, op_style(&ex));
        assert_eq!(read_exclusions(&fs::read_to_string(&p).unwrap()), ex);

        // Merge records a pattern first seen on this run even when it found no
        // new mappings, so --exclude takes effect on a run that happens to add
        // nothing.
        let embedded = "B=\"start\n# exclude: ZOOM_*\nend\"\n";
        let operator = format!("{}{embedded}", fs::read_to_string(&p).unwrap());
        fs::write(&p, &operator).unwrap();
        let more = vec!["*_USERNAME".to_string(), "ZOOM_*".to_string()];
        let mut requested = more.clone();
        requested.push("ZOOM_*".to_string());
        let out = merge(&p, &entries, op_style(&requested));
        assert_eq!((out.added, out.recorded), (0, 1));
        let before = fs::read_to_string(&p).unwrap();
        assert_eq!(read_exclusions(&before), more);
        assert_eq!(before.matches("# exclude: ZOOM_*").count(), 2);

        // Recorded once, not appended again on every subsequent run.
        assert_eq!(merge(&p, &entries, op_style(&more)), RefsWrite::default());
        assert_eq!(fs::read_to_string(&p).unwrap(), before);
    }

    #[test]
    fn merge_reuses_only_the_top_level_separator_for_this_source() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        let banner = "# --- appended by test ---";
        let embedded = format!("A=\"start\n{banner}\nY=\"");
        let mappings = op(&[("A", "op://V/a/key"), ("Y", "op://V/y/key")]);
        for (before, separator) in [
            (embedded.clone(), format!("\n\n{banner}")),
            (format!("{banner}\n{embedded}"), String::new()),
            (
                format!("{banner}\n\n#exclude KEEP_*\n{embedded}"),
                String::new(),
            ),
            (
                format!("{banner}\n# operator\n{embedded}"),
                format!("\n\n{banner}"),
            ),
            (
                format!("{banner}\n{embedded}\nbad key=x"),
                format!("\n\n{banner}"),
            ),
            (
                format!("# --- appended by setup ---\n{embedded}"),
                format!("\n\n{banner}"),
            ),
        ] {
            fs::write(&p, &before).unwrap();
            assert_eq!(merge(&p, &mappings, op_style(&[])).added, 1);
            let expected = format!("{before}{separator}\nY=op://V/y/key\n");
            assert_eq!(fs::read_to_string(&p).unwrap(), expected);
            assert_eq!(merge(&p, &mappings, op_style(&[])), RefsWrite::default());
            assert_eq!(fs::read_to_string(&p).unwrap(), expected);
        }
    }

    #[test]
    fn op_merge_twice_reuses_one_separator() {
        // The #80 rule, which 1Password never received: a merge whose file
        // already ends in this source's separator appends under it.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        fs::write(&p, "PINNED=op://V/p/f\n").unwrap();
        merge(&p, &op(&[("A_KEY", "op://V/a/key")]), op_style(&[]));
        // An exclusion recorded under the separator does not end its section.
        let ex = vec!["ZOOM_*".to_string()];
        merge(&p, &op(&[]), op_style(&ex));
        merge(&p, &op(&[("B_KEY", "op://V/b/key")]), op_style(&ex));

        let body = fs::read_to_string(&p).unwrap();
        assert_eq!(
            body.matches("# --- appended by test ---").count(),
            1,
            "{body}"
        );
        assert_eq!(
            mapping_lines(&body),
            vec![
                "PINNED=op://V/p/f",
                "A_KEY=op://V/a/key",
                "B_KEY=op://V/b/key"
            ],
            "{body}"
        );
        assert_eq!(read_exclusions(&body), ex);
    }

    #[test]
    fn merge_does_not_stack_a_banner_on_every_run() {
        // A real install grew one banner and two blank lines per refresh
        // (issue #80). The banner is a separator, so one is enough.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        fs::write(&p, "OPERATOR_PINNED=name:PINNED\n").unwrap();

        let first = bw(&[("id1", "OPENAI_API_KEY")]);
        assert_eq!(merge(&p, &first, RefsStyle::Bitwarden).added, 1);
        let second = bw(&[("id2", "META_AI_API_KEY")]);
        assert_eq!(merge(&p, &second, RefsStyle::Bitwarden).added, 1);

        let body = fs::read_to_string(&p).unwrap();
        assert_eq!(
            body.matches("# --- appended by test ---").count(),
            1,
            "{body}"
        );
        // `contains` would pass if both mappings were glued onto one line, which
        // is the 0.3.0 bash refresh bug. Each mapping has to be its own line.
        assert_eq!(
            mapping_lines(&body),
            vec![
                "OPERATOR_PINNED=name:PINNED",
                "OPENAI_API_KEY=name:OPENAI_API_KEY",
                "META_AI_API_KEY=name:META_AI_API_KEY",
            ],
            "{body}"
        );
        // The operator's line is still above the separator, untouched.
        assert!(body.starts_with("OPERATOR_PINNED=name:PINNED\n"), "{body}");
    }

    #[test]
    fn merge_opens_a_new_banner_below_an_operator_header() {
        // A comment the operator wrote after the last banner ends refresh's
        // section: appending into it would put mappings under someone else's
        // heading. Existing banners are never collapsed retroactively.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        fs::write(
            &p,
            "# --- appended by test ---\nA=name:A\n\n# operator: staging keys below\nB=name:B\n",
        )
        .unwrap();
        assert_eq!(
            merge(&p, &bw(&[("id", "NEW_KEY")]), RefsStyle::Bitwarden).added,
            1
        );
        let body = fs::read_to_string(&p).unwrap();
        assert_eq!(
            body.matches("# --- appended by test ---").count(),
            2,
            "{body}"
        );
    }

    #[test]
    fn generated_lines_record_the_source_uuid() {
        let u = "11111111-1111-1111-1111-111111111111";
        assert_eq!(
            Mapping::bitwarden(&BwSecret::new(u, "ASSEMBLY_AI_API_KEY", "")).line,
            format!("ASSEMBLY_AI_API_KEY=name:ASSEMBLY_AI_API_KEY # uuid:{u}")
        );
        // The UUID-form fallback already carries the identity.
        assert_eq!(
            Mapping::bitwarden(&BwSecret::new(u, "has spaces", "")).line,
            format!("SECRET={u}")
        );

        // And the recording reaches the file on both modes.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        fs::write(&p, "PINNED=name:P\n").unwrap();
        let m = bw(&[(u, "ASSEMBLY_AI_API_KEY")]);
        merge(&p, &m, RefsStyle::Bitwarden);
        let recorded = format!("ASSEMBLY_AI_API_KEY=name:ASSEMBLY_AI_API_KEY # uuid:{u}\n");
        assert!(fs::read_to_string(&p).unwrap().contains(&recorded));
        replace(&p, &m, RefsStyle::Bitwarden);
        assert!(fs::read_to_string(&p).unwrap().contains(&recorded));
    }

    #[test]
    fn a_merge_that_maps_nothing_leaves_an_empty_file_alone() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        fs::write(&p, "").unwrap();
        assert_eq!(merge(&p, &[], RefsStyle::Bitwarden), RefsWrite::default());
        assert_eq!(fs::read_to_string(&p).unwrap(), "");
        let missing = dir.path().join("missing.refs");
        assert_eq!(merge(&missing, &[], op_style(&[])), RefsWrite::default());
        assert!(!missing.exists());
    }

    #[test]
    fn selection_keeps_listing_order_and_honours_indices() {
        let secrets = BwListing::new(vec![
            BwSecret::new("id0", "A", ""),
            BwSecret::new("id1", "B", ""),
            BwSecret::new("id2", "C", ""),
        ]);
        let vars = |m: Vec<Mapping>| m.into_iter().map(|m| m.var).collect::<Vec<_>>();
        assert_eq!(
            vars(Mapping::bitwarden_selection(&secrets, None)),
            ["A", "B", "C"]
        );
        assert_eq!(
            vars(Mapping::bitwarden_selection(&secrets, Some(&[2, 0]))),
            ["A", "C"]
        );
    }

    #[test]
    fn merge_sees_a_secret_still_mapped_under_its_old_key() {
        // The whole point of the recording: after a vault-side rename the old
        // line is the same secret, so merge must not append a second mapping
        // for it. "1 dangling, 1 new" becomes "1 renamed".
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        let u = "00000000-0000-0000-0000-000000000001";
        let before = format!("ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY # uuid:{u}\n");
        fs::write(&p, &before).unwrap();
        let out = merge(&p, &bw(&[(u, "ASSEMBLY_AI_API_KEY")]), RefsStyle::Bitwarden);
        assert_eq!(out, RefsWrite::default());
        assert_eq!(fs::read_to_string(&p).unwrap(), before);
    }

    #[test]
    fn merge_checks_source_recordings_independently_of_the_primary_ref() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        let before = "\
            BROKEN=unknown # uuid:00000000-0000-0000-0000-000000000001\n\
            EDITED=name:OTHER # uuid:00000000-0000-0000-0000-000000000002\n";
        fs::write(&p, before).unwrap();
        let m = bw(&[
            ("00000000-0000-0000-0000-000000000001", "FIRST"),
            ("00000000-0000-0000-0000-000000000002", "SECOND"),
            ("00000000-0000-0000-0000-000000000003", "OTHER"),
        ]);
        assert_eq!(merge(&p, &m, RefsStyle::Bitwarden), RefsWrite::default());
        assert_eq!(fs::read_to_string(&p).unwrap(), before);
    }

    #[test]
    fn merge_recognises_every_bitwarden_form() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        let before = "\
            A=00000000-0000-0000-0000-00000000000a\n\
            B=uuid:00000000-0000-0000-0000-00000000000b\n\
            C=name:KEY_C\n\
            D=project:tools/KEY_D\n";
        fs::write(&p, before).unwrap();
        let mut m = bw(&[
            ("00000000-0000-0000-0000-00000000000a", "KEY_A"),
            ("00000000-0000-0000-0000-00000000000b", "KEY_B"),
            ("id-c", "KEY_C"),
            ("id-d", "KEY_D"),
        ]);
        m.push(Mapping::bitwarden(&BwSecret::new(
            "other-id", "KEY_C", "other",
        )));
        assert_eq!(merge(&p, &m, RefsStyle::Bitwarden), RefsWrite::default());
        assert_eq!(fs::read_to_string(&p).unwrap(), before);
    }

    #[test]
    fn bitwarden_merge_matches_keys_projects_and_ids_case_sensitively() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        fs::write(
            &p,
            "BY_KEY=name:key\n\
             BY_PROJECT=project:Tools/project-key\n\
             BY_ID=uuid:00000000-0000-0000-0000-00000000000a\n",
        )
        .unwrap();
        let m = bw(&[
            ("id-k", "KEY"),
            ("id-p", "project-key"),
            ("00000000-0000-0000-0000-00000000000A", "ID_KEY"),
        ]);
        assert_eq!(
            merge(&p, &m, RefsStyle::Bitwarden),
            RefsWrite {
                added: 3,
                ..RefsWrite::default()
            }
        );
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            "BY_KEY=name:key\n\
             BY_PROJECT=project:Tools/project-key\n\
             BY_ID=uuid:00000000-0000-0000-0000-00000000000a\n\n\n\
             # --- appended by test ---\n\
             KEY=name:KEY\n\
             PROJECT_KEY=name:project-key\n\
             ID_KEY=name:ID_KEY # uuid:00000000-0000-0000-0000-00000000000A\n"
        );
    }

    #[test]
    fn a_key_containing_a_slash_is_already_mapped_by_its_project_ref() {
        // `refresh` generates this shape. Splitting on the last `/` read the
        // key as `b`, missed the mapping and appended a duplicate.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        let before = "AB=project:P/a/b\n";
        fs::write(&p, before).unwrap();
        let m = [Mapping::bitwarden(&BwSecret::new("id-ab", "a/b", "P"))];
        assert_eq!(merge(&p, &m, RefsStyle::Bitwarden), RefsWrite::default());
        assert_eq!(fs::read_to_string(&p).unwrap(), before);
    }

    #[test]
    fn a_mapping_into_another_project_does_not_block_this_one() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        fs::write(&p, "Q_SHARED=project:Q/SHARED\n").unwrap();
        let m = [Mapping::bitwarden(&BwSecret::new("id-p", "SHARED", "P"))];
        assert_eq!(merge(&p, &m, RefsStyle::Bitwarden).added, 1);
        assert!(fs::read_to_string(&p)
            .unwrap()
            .contains("SHARED=name:SHARED"));
    }

    #[test]
    fn merge_recovers_only_standalone_glued_mappings() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        let quoted = "A=\"start\nB=name:BC=name:C\nend\"\n";
        fs::write(&p, quoted).unwrap();
        assert_eq!(merge(&p, &[], RefsStyle::Bitwarden), RefsWrite::default());
        assert_eq!(fs::read_to_string(&p).unwrap(), quoted);

        let bare = "B=name:BC=name:C\r\ncontinued\r\n";
        let tail = "BAD=\"open\nB=name:BC=name:C\n# exclude: *";
        fs::write(
            &p,
            format!("{quoted}{bare}bad key=x\nD=name:DE=name:E\r\n{tail}"),
        )
        .unwrap();
        let mappings = bw(&[("id-d", "D"), ("id-e", "E")]);
        let out = merge(&p, &mappings, RefsStyle::Bitwarden);
        assert_eq!(
            out,
            RefsWrite {
                recovered: 2,
                ..RefsWrite::default()
            }
        );
        let expected = format!("{quoted}{bare}bad key=x\nD=name:D\r\nE=name:E\r\n{tail}");
        assert_eq!(fs::read_to_string(&p).unwrap(), expected);
        assert_eq!(
            merge(&p, &mappings, RefsStyle::Bitwarden),
            RefsWrite::default()
        );
        assert_eq!(fs::read_to_string(&p).unwrap(), expected);
    }

    #[test]
    fn merge_splits_a_glued_line_even_when_every_secret_looks_already_mapped() {
        // Substring search on the glued line matches `name:META_AI_API_KEY`
        // inside the blob, so merge used to report "nothing to add" and leave
        // the file broken. Repair has to run first, and has to write even
        // when added == 0.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        fs::write(
            &p,
            "OPENAI_API_KEY=name:OPENAI_API_KEY\n\
             META_AI_API_KEY=name:META_AI_API_KEYFIREWORKS_API_KEY=name:FIREWORKS_API_KEY\n",
        )
        .unwrap();
        let secrets = bw(&[
            ("id-o", "OPENAI_API_KEY"),
            ("id-m", "META_AI_API_KEY"),
            ("id-f", "FIREWORKS_API_KEY"),
        ]);
        let out = merge(&p, &secrets, RefsStyle::Bitwarden);
        assert_eq!(out.added, 0, "already mapped once split");
        assert_eq!(out.recovered, 2, "{out:?}");
        let body = fs::read_to_string(&p).unwrap();
        assert_eq!(
            mapping_lines(&body),
            vec![
                "OPENAI_API_KEY=name:OPENAI_API_KEY",
                "META_AI_API_KEY=name:META_AI_API_KEY",
                "FIREWORKS_API_KEY=name:FIREWORKS_API_KEY",
            ],
            "{body}"
        );
    }

    #[test]
    fn bitwarden_merge_does_not_duplicate_a_quoted_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        let before = "MINE=\"name:ASSEMBLY_AI_API_KEY\"\n";
        fs::write(&p, before).unwrap();
        let m = bw(&[(
            "ea6db86f-0000-0000-0000-000000000001",
            "ASSEMBLY_AI_API_KEY",
        )]);
        assert_eq!(merge(&p, &m, RefsStyle::Bitwarden).added, 0);
        assert_eq!(fs::read_to_string(&p).unwrap(), before);
    }

    #[test]
    fn op_merge_does_not_duplicate_a_quoted_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        let before = "MINE='op://Orchestrator/db.example.com/password'\n";
        fs::write(&p, before).unwrap();
        let m = op(&[(
            "DB_EXAMPLE_COM_PASSWORD",
            "op://Orchestrator/db.example.com/password",
        )]);
        assert_eq!(merge(&p, &m, op_style(&[])).added, 0);
        assert_eq!(fs::read_to_string(&p).unwrap(), before);
    }

    #[test]
    fn merge_uses_parsed_variables_even_when_the_manifest_has_faults() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        fs::write(
            &p,
            "malformed line\nPINNED=\"literal\nINNER=op://V/a/f\n\"\n",
        )
        .unwrap();
        let m = op(&[
            ("PINNED", "op://V/p/f"),
            ("pinned", "op://V/lower/f"),
            ("INNER", "op://V/a/f"),
        ]);
        assert_eq!(
            merge(&p, &m, op_style(&[])),
            RefsWrite {
                added: 2,
                ..RefsWrite::default()
            }
        );
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            "malformed line\nPINNED=\"literal\nINNER=op://V/a/f\n\"\n\n\n\
             # --- appended by test ---\n\
             pinned=op://V/lower/f\n\
             INNER=op://V/a/f\n"
        );
    }

    #[test]
    fn merge_checks_reference_identity_by_mapping_backend() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("mixed.refs");
        let before = "PINNED_OP=op://V/item/add more/f\nPINNED_BW=name:KEY\n";
        fs::write(&p, before).unwrap();
        let m = [
            Mapping::onepassword("NEW_OP", "op://V/item/f"),
            Mapping::bitwarden(&BwSecret::new("id-k", "KEY", "tools")),
        ];
        for style in [RefsStyle::Bitwarden, op_style(&[])] {
            assert_eq!(merge(&p, &m, style), RefsWrite::default());
            assert_eq!(fs::read_to_string(&p).unwrap(), before);
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_mode_survives_merge_and_replace_on_both_backends() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let cases: [(&str, Vec<Mapping>, RefsStyle); 2] = [
            ("bws.refs", bw(&[("id1", "NEW_KEY")]), RefsStyle::Bitwarden),
            ("op.refs", op(&[("NEW_KEY", "op://V/n/k")]), op_style(&[])),
        ];
        for (name, m, style) in cases {
            let p = dir.path().join(name);
            fs::write(&p, "PINNED=name:P\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
            assert_eq!(merge(&p, &m, style).added, 1);
            assert_eq!(mode_of(&p), 0o640, "{name} after merge");
            replace(&p, &m, style);
            assert_eq!(mode_of(&p), 0o640, "{name} after replace");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_new_file_is_0644_on_both_backends_and_modes() {
        let dir = tempfile::tempdir().unwrap();
        let cases: [(&str, WriteMode, Vec<Mapping>, RefsStyle); 4] = [
            (
                "bm",
                WriteMode::Merge,
                bw(&[("id", "K")]),
                RefsStyle::Bitwarden,
            ),
            (
                "br",
                WriteMode::Replace,
                bw(&[("id", "K")]),
                RefsStyle::Bitwarden,
            ),
            (
                "om",
                WriteMode::Merge,
                op(&[("K", "op://V/i/f")]),
                op_style(&[]),
            ),
            (
                "or",
                WriteMode::Replace,
                op(&[("K", "op://V/i/f")]),
                op_style(&[]),
            ),
        ];
        for (name, mode, m, style) in cases {
            let p = dir.path().join(name);
            write_refs(&p, &m, mode, style, SRC).unwrap();
            assert_eq!(mode_of(&p), 0o644, "{name}");
        }
    }

    #[test]
    fn no_temp_file_is_left_behind() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.refs");
        replace(&p, &bw(&[("id1", "A")]), RefsStyle::Bitwarden);
        merge(&p, &bw(&[("id2", "B")]), RefsStyle::Bitwarden);
        let ex = vec!["Z_*".to_string()];
        let q = dir.path().join("y.refs");
        replace(&q, &op(&[("A", "op://V/a/f")]), op_style(&[]));
        merge(&q, &op(&[]), op_style(&ex));
        let mut names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["x.refs", "y.refs"]);
    }
}
