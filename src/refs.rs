//! Refs files: generating, judging and editing the lines `refresh` and `setup`
//! manage, for Bitwarden and 1Password.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::bitwarden::{mapping_line, recorded_uuid, reference_of, BwListing, BwSecret, Lookup};
use crate::error::{Error, Result};
use crate::file_replace::{self, Perms};
use crate::manifest_entry::{self, Entry, Kind, Span};
use crate::onepassword::{Lookup as OpLookup, OpListing};

mod writer;
pub use writer::{write_refs, Mapping, RefsStyle, RefsWrite, WriteMode};

/// Keep the parser's boundaries and the original bytes together. Whole
/// entries reserve variables, but only standalone mappings can be rewritten.
struct RefsFile<'a> {
    spans: Vec<Span<'a>>,
}

impl<'a> RefsFile<'a> {
    fn read(text: &'a str) -> Self {
        let mut spans = Vec::new();
        manifest_entry::walk(text, |span| spans.push(span));
        Self { spans }
    }

    fn entries(&self) -> impl Iterator<Item = (&Entry, &'a str)> {
        self.spans.iter().filter_map(|span| match &span.kind {
            Kind::Mapping(entry) => Some((entry, span.text)),
            _ => None,
        })
    }

    fn editable_line(entry: &Entry, text: &'a str) -> Option<&'a str> {
        (!entry.is_multiline()).then(|| text.trim_end_matches(['\r', '\n']))
    }

    /// Supply every original chunk for copying and a line only for editable entries.
    fn chunks(&self) -> impl Iterator<Item = (&'a str, Option<&'a str>)> + '_ {
        self.spans.iter().map(|span| {
            let line = match &span.kind {
                Kind::Mapping(entry) => Self::editable_line(entry, span.text),
                _ => None,
            };
            (span.text, line)
        })
    }

    fn exclusions(&self) -> Vec<String> {
        let mut out = Vec::new();
        for pattern in self.spans.iter().filter_map(Self::exclusion) {
            if !out.iter().any(|p: &String| p == pattern) {
                out.push(pattern.to_owned());
            }
        }
        out
    }

    fn exclusion(span: &Span<'a>) -> Option<&'a str> {
        if !matches!(span.kind, Kind::Comment) {
            return None;
        }
        // Operators hand-edit these directives, with or without a space after '#'.
        let body = span.text.trim_start().strip_prefix('#')?.trim_start();
        let pattern = body
            .strip_prefix(EXCLUDE_KEYWORD)
            .or_else(|| body.strip_prefix("exclude "))?
            .trim();
        (!pattern.is_empty()).then_some(pattern)
    }

    /// A mapping occupies one place in the section, however many lines it spans.
    /// An operator heading or a parse fault ends the section.
    fn ends_in_section(&self, banner: &str) -> bool {
        for span in self.spans.iter().rev() {
            match span.kind {
                Kind::Blank | Kind::Mapping(_) => continue,
                Kind::Comment if Self::exclusion(span).is_some() => continue,
                Kind::Comment => return span.text.trim() == banner,
                Kind::Fault(_) | Kind::UnclosedQuote(_) => return false,
            }
        }
        false
    }

    /// A new block belongs after all complete spans. Anything written after
    /// an unclosed quote would be swallowed on the next read.
    fn append_offset(&self) -> usize {
        self.spans
            .iter()
            .take_while(|span| !matches!(span.kind, Kind::UnclosedQuote(_)))
            .map(|span| span.text.len())
            .sum()
    }
}

/// How one refs-file line stands against the secret listing `refresh` fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefFate {
    /// The reference names a secret the manager token can see.
    Resolvable,
    /// A well-formed Bitwarden reference matching nothing in the listing: a
    /// **dangling ref**, fatal to every launch through this manifest.
    Dangling,
    /// The reference matches nothing, but the UUID the line records names a
    /// secret still there under a different key: a **rename**. Repairable
    /// rather than prunable (ADR-0004).
    Renamed,
    /// An **ambiguous ref** (`CONTEXT.md`): the reference matches more than
    /// one listed secret, so the launch fails closed rather than pick one.
    /// Bitwarden only. Not dangling — the secrets exist, and pruning would
    /// delete a mapping to them (ADR-0003) — and not repairable, because which
    /// secret was meant is the operator's choice (ADR-0004). Reported, never
    /// edited.
    Ambiguous,
    /// Not a reference this can judge — an unknown shape, a placeholder, or a
    /// value carried across several lines. Reported, never pruned: shape is
    /// `secrets validate`'s concern (ADR-0003).
    Unjudged,
    /// An **unchecked ref** (`CONTEXT.md`): the reference names a live item
    /// whose fields this run never read, so nothing was learned about it either
    /// way. 1Password only — fields cost one `op item get` apiece, and
    /// `refresh` judges only what it already fetched (ADR-0005). Reported so
    /// the gap is visible, never pruned.
    Unchecked,
}

/// One mapping line, with its verdict against the listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedRef {
    pub var: String,
    /// The value with surrounding quotes removed, as the launch reads it.
    pub reference: String,
    /// The entry's first physical line exactly as it stands in the file,
    /// newline excluded. Prune matches on this, and it is what gets printed
    /// when a line is removed — scrollback is the recovery path.
    pub line: String,
    pub fate: RefFate,
    /// For `Renamed`: the key the recorded secret carries now.
    pub renamed_to: Option<String>,
    /// For `Ambiguous`: every listed secret the reference matches.
    pub candidates: Vec<BwSecret>,
}

impl ScannedRef {
    /// The line this mapping should become once the rename is applied.
    ///
    /// The **variable name does not change**. It is the contract with the agent
    /// and with any harness `alias =` reading it; the vault-side key is only
    /// how the secret is addressed. Rewriting the VAR would break the consumer
    /// silently, which is the failure ADR-0004 set out to remove.
    ///
    /// The new key is addressed the way the generate path would address it:
    /// in `name:` form when it fits that shape, and in the UUID form when it
    /// does not, so a key refresh did not choose cannot write a malformed
    /// reference or a further mapping into the file.
    pub fn repaired_line(&self) -> Option<String> {
        let key = self.renamed_to.as_deref()?;
        let uuid = recorded_uuid(&self.reference)?;
        Some(mapping_line(&self.var, key, uuid))
    }
}

/// Classify every mapping line in a Bitwarden refs file against the listing
/// `refresh` already holds. No vault calls: the listing is the whole world.
///
/// Each line goes through the same lookup the launch resolves with, so a line
/// called resolvable here is a line the launch accepts. Absent is a rename when
/// the line's source recording names a listed secret, dangling otherwise;
/// ambiguous is its own fate, never pruned or repaired.
///
/// Values are read as the launch reads them, so a quoted `A="name:KEY"` is
/// judged by `name:KEY`. Prune still works on physical lines — it has to put the
/// file back byte for byte, and only a physical line can be dropped from it. A
/// value carried across lines is never a Bitwarden reference, so it is marked
/// `Unjudged` rather than risking a partial removal.
pub fn scan_bitwarden_refs(text: &str, listing: &BwListing) -> Vec<ScannedRef> {
    scan_refs(text, |value| match listing.lookup(reference_of(value)) {
        Lookup::Found(_) => Verdict::of(RefFate::Resolvable),
        // Only consulted for a reference that already failed to match, so a
        // working mapping is never reclassified on a stale recording.
        Lookup::Absent => match recorded_uuid(value).and_then(|u| listing.by_id(u)) {
            Some(now) => Verdict {
                renamed_to: Some(now.key.clone()),
                ..Verdict::of(RefFate::Renamed)
            },
            None => Verdict::of(RefFate::Dangling),
        },
        Lookup::Ambiguous(candidates) => Verdict {
            candidates: candidates.into_iter().cloned().collect(),
            ..Verdict::of(RefFate::Ambiguous)
        },
        Lookup::NotARef(_) => Verdict::of(RefFate::Unjudged),
    })
}

/// What a backend says about one value.
struct Verdict {
    fate: RefFate,
    renamed_to: Option<String>,
    candidates: Vec<BwSecret>,
}

impl Verdict {
    fn of(fate: RefFate) -> Verdict {
        Verdict {
            fate,
            renamed_to: None,
            candidates: Vec::new(),
        }
    }
}

/// Walk a refs file's entries, letting the backend say what each value means.
/// The walk is the part both backends must agree on: prune puts the file back
/// byte for byte, so what counts as one mapping line cannot differ by backend
/// even where "does not resolve" does. Entries come from the parser the launch
/// uses, so a line inside another entry's multi-line value is never mistaken
/// for a mapping of its own.
fn scan_refs(text: &str, classify: impl Fn(&str) -> Verdict) -> Vec<ScannedRef> {
    RefsFile::read(text)
        .entries()
        .map(|(e, raw)| {
            let (line, verdict) = match RefsFile::editable_line(e, raw) {
                Some(line) => (line, classify(&e.value)),
                None => (
                    raw.lines()
                        .next()
                        .unwrap_or_default()
                        .trim_end_matches('\r'),
                    Verdict::of(RefFate::Unjudged),
                ),
            };
            ScannedRef {
                var: e.var.clone(),
                reference: e.value.clone(),
                line: line.to_string(),
                fate: verdict.fate,
                renamed_to: verdict.renamed_to,
                candidates: verdict.candidates,
            }
        })
        .collect()
}

/// What `refresh` wants to do to one physical line of a refs file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefEdit {
    /// Drop the line: a dangling ref, already fatal to every launch through
    /// this manifest (ADR-0003).
    Remove,
    /// Replace the line with this text: a rename, repaired in place (ADR-0004).
    Rewrite(String),
}

/// Apply exactly these edits to a refs file, keeping every other byte:
/// comments, blank lines, ordering, UUID-form refs, operator headers.
///
/// One pass and one write, so a run that both removes a deleted secret and
/// repairs a renamed one cannot leave the file half-corrected.
///
/// Written through File replace, as every Refs file write is: a truncated
/// manifest is an install that launches nothing.
pub fn edit_refs_lines(path: &Path, edits: &[(String, RefEdit)]) -> Result<Vec<(String, RefEdit)>> {
    if edits.is_empty() {
        return Ok(Vec::new());
    }
    let snapshot = RefsSnapshot::read(path)?;
    if snapshot.text().is_none() {
        return Err(refs_io(path, io::ErrorKind::NotFound.into()));
    }
    Ok(snapshot.update(edits, None)?.applied)
}

/// The Refs file as read before gathering mappings or asking for consent.
pub(crate) struct RefsSnapshot<'a> {
    path: &'a Path,
    destination: RefsDestination,
    text: String,
}

#[derive(PartialEq, Eq)]
enum RefsDestination {
    Existing(PathBuf),
    Missing(PathBuf),
}

impl RefsDestination {
    fn inspect(path: &Path) -> io::Result<Self> {
        let missing = match fs::canonicalize(path) {
            Ok(target) => return Ok(Self::Existing(target)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => e,
            Err(e) => return Err(e),
        };
        // A dangling symlink occupies the path even though it cannot resolve.
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(missing),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let name = path.file_name().ok_or(missing)?;
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        // If the leaf is absent, resolving its parent still tells us where
        // File replace would create it, including through directory symlinks.
        let resolved_parent = match Self::inspect(parent)? {
            Self::Existing(target) | Self::Missing(target) => target,
        };
        Ok(Self::Missing(resolved_parent.join(name)))
    }
}

/// The mapping portion of an update. An edits-only update omits this plan.
#[derive(Clone, Copy)]
pub(crate) struct MappingWrite<'a> {
    pub mappings: &'a [Mapping],
    pub mode: WriteMode,
    pub style: RefsStyle<'a>,
    pub source: &'a str,
}

/// What landed in a successful Refs file update.
#[derive(Debug)]
pub(crate) struct RefsUpdate {
    pub applied: Vec<(String, RefEdit)>,
    pub written: RefsWrite,
}

impl<'a> RefsSnapshot<'a> {
    pub(crate) fn read(path: &'a Path) -> Result<Self> {
        let destination = RefsDestination::inspect(path).map_err(|e| refs_io(path, e))?;
        let text = match &destination {
            RefsDestination::Existing(target) => {
                let bytes = read_regular_file(target).map_err(|e| refs_io(path, e))?;
                String::from_utf8(bytes)
                    .map_err(|e| refs_io(path, io::Error::new(io::ErrorKind::InvalidData, e)))?
            }
            RefsDestination::Missing(_) => String::new(),
        };
        Ok(Self {
            path,
            destination,
            text,
        })
    }

    pub(crate) fn text(&self) -> Option<&str> {
        matches!(self.destination, RefsDestination::Existing(_)).then_some(self.text.as_str())
    }

    pub(crate) fn write_mode(&self, asked: Option<WriteMode>) -> WriteMode {
        WriteMode::for_existing(asked, self.text().is_some())
    }

    pub(crate) fn update(
        self,
        edits: &[(String, RefEdit)],
        write: Option<MappingWrite<'_>>,
    ) -> Result<RefsUpdate> {
        self.update_with(edits, write, replace_refs_file)
    }

    fn update_with(
        self,
        edits: &[(String, RefEdit)],
        write: Option<MappingWrite<'_>>,
        replace: impl FnOnce(&Path, &str) -> Result<()>,
    ) -> Result<RefsUpdate> {
        let original = self.text.as_str();
        let (body, applied) =
            if edits.is_empty() || write.is_some_and(|plan| plan.mode == WriteMode::Replace) {
                (original.to_owned(), Vec::new())
            } else {
                edit_body(original, edits)
            };
        let (body, written) = match write {
            Some(plan) => writer::write_body(body, plan),
            None => (body, RefsWrite::default()),
        };
        if body == original {
            return Ok(RefsUpdate {
                applied: Vec::new(),
                written,
            });
        }

        if !self.destination_matches() {
            return Err(Error::Message(format!(
                "Refs file {} changed since it was read. Please retry.",
                self.path.display()
            )));
        }
        replace(self.path, &body)?;
        Ok(RefsUpdate { applied, written })
    }

    /// A check immediately before File replace. Compare raw bytes so even a
    /// change to content that is no longer valid UTF-8 requires a retry.
    fn destination_matches(&self) -> bool {
        if !RefsDestination::inspect(self.path).is_ok_and(|observed| observed == self.destination) {
            return false;
        }
        match &self.destination {
            RefsDestination::Missing(_) => true,
            RefsDestination::Existing(target) => {
                read_regular_file(target).is_ok_and(|bytes| bytes == self.text.as_bytes())
            }
        }
    }
}

fn read_regular_file(path: &Path) -> io::Result<Vec<u8>> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular Refs file",
        ));
    }
    fs::read(path)
}

fn edit_body(text: &str, edits: &[(String, RefEdit)]) -> (String, Vec<(String, RefEdit)>) {
    let planned: HashMap<&str, &RefEdit> = edits.iter().map(|(l, e)| (l.as_str(), e)).collect();
    let mut body = String::with_capacity(text.len());
    // What actually changed, in file order — a line the operator wrote twice is
    // edited twice, and the report has to say so.
    let mut applied: Vec<(String, RefEdit)> = Vec::new();
    for (chunk, editable) in RefsFile::read(text).chunks() {
        let line = chunk.strip_suffix('\n').unwrap_or(chunk);
        let edit = editable.and_then(|key| planned.get(key));
        match edit {
            Some(RefEdit::Remove) => {
                applied.push((line.to_string(), RefEdit::Remove));
                continue;
            }
            Some(RefEdit::Rewrite(new)) if new != line => {
                applied.push((line.to_string(), RefEdit::Rewrite(new.clone())));
                body.push_str(new);
                if chunk.ends_with('\n') {
                    body.push('\n');
                }
                continue;
            }
            _ => body.push_str(chunk),
        }
    }
    (body, applied)
}

/// Write a whole Refs file through File replace: whole or not at all, keeping
/// the manifest's owner, group and mode so the Service user can still read it.
fn replace_refs_file(path: &Path, body: &str) -> Result<()> {
    file_replace::replace(path, body.as_bytes(), Perms::Keep).map_err(|e| refs_io(path, e))
}

fn refs_io(path: &Path, source: io::Error) -> Error {
    Error::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Classify every mapping line in a 1Password refs file against the
/// **1Password listing** this run fetched. No extra vault calls — same rule as
/// Bitwarden, different listing. The fate is the lookup, read off: a reference
/// into an item this run never expanded is unchecked, never dangling (ADR-0005).
pub fn scan_op_refs(text: &str, listing: &OpListing) -> Vec<ScannedRef> {
    scan_refs(text, |value| {
        Verdict::of(match listing.lookup(value) {
            OpLookup::Found(_) => RefFate::Resolvable,
            OpLookup::Absent => RefFate::Dangling,
            OpLookup::Unexpanded => RefFate::Unchecked,
            OpLookup::NotARef => RefFate::Unjudged,
        })
    })
}

/// Keyword of the comment recording a variable name `refresh` must never map
/// (`# exclude: PATTERN`). The writer spells it out and `read_exclusions` reads
/// it back, so both take it from here.
const EXCLUDE_KEYWORD: &str = "exclude:";

/// Variable-name patterns the manifest records as "do not map these".
///
/// `refresh` maps every referenceable field of every item it is given. That is
/// the right default for a vault of credentials and the wrong one for the
/// fields sitting beside them: the `username` next to a password, or a login
/// item whose password field holds `google` because the account signs in with
/// Google. Without this they become variables in the agent's environment, and
/// the only way to be rid of them is to hand-edit a file `refresh` will
/// repopulate on its next run.
///
/// The patterns live in the manifest rather than only in a flag, because that
/// next run is the whole problem: an exclusion the operator has to remember to
/// retype is one refresh away from being undone.
pub fn read_exclusions(text: &str) -> Vec<String> {
    RefsFile::read(text).exclusions()
}

/// True when `name` matches any pattern. `*` matches any run of characters and
/// `?` a single one; everything else is literal. Matching ignores case, so
/// `*_username` and `*_USERNAME` both catch the variables refresh generates.
pub fn is_excluded(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|p| matches_pattern(p, name))
}

/// Anchored glob over the whole name, `*` and `?` only. Backtracks on the last
/// `*` rather than recursing, so a pattern of all stars cannot blow the stack.
pub fn matches_pattern(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut after_star) = (None, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi].eq_ignore_ascii_case(&n[ni])) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            after_star = ni;
        } else if let Some(s) = star {
            pi = s + 1;
            after_star += 1;
            ni = after_star;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// A menu reply: `all`, or comma-separated numbers and `a-b` ranges.
///
/// Ranges matter at the size these menus reach. A 65-item vault makes
/// "everything but the last few" a line of sixty numbers, so the affordance
/// people reach for anyway — `1-40, 45, 50-60` — should be the one that works.
/// A descending range (`20-5`) is read as the same span rather than rejected;
/// it is unambiguous, and refusing it teaches nothing.
///
/// Duplicates are collapsed and the result is ordered, so overlapping ranges
/// select each item once.
pub fn parse_index_list(s: &str, n: usize) -> Result<Vec<usize>> {
    if s.trim() == "all" {
        return Ok((0..n).collect());
    }
    let one = |tok: &str| -> Result<usize> {
        let num: usize = tok
            .trim()
            .parse()
            .map_err(|_| Error::Message(format!("bad index {}", tok.trim())))?;
        if num == 0 || num > n {
            return Err(Error::Message(format!("index out of range: {num}")));
        }
        Ok(num)
    };

    let mut out: Vec<usize> = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        // Split on the first '-' only: indices are positive, so a second one is
        // a typo rather than a nested range, and `one()` reports it as such.
        match part.split_once('-') {
            Some((lo, hi)) => {
                let (lo, hi) = (one(lo)?, one(hi)?);
                let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
                out.extend((lo..=hi).map(|i| i - 1));
            }
            None => out.push(one(part)? - 1),
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs_update_submits_one_body_with_repairs_removals_and_new_mappings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bws.refs");
        let protected = "A=\"start\r\nREUSED=name:gone\r\nB=name:BC=name:C\r\nend\"\r\n";
        let before = format!(
            "# operator header \r\n\
                      {protected}\
                      REUSED=name:gone\r\n\
                      KEEP=name:old # uuid:00000000-0000-0000-0000-000000000001\n\
                      B=name:BC=name:C\r\n\
                      REUSED=name:gone\r\n\
                      AWS_REGION=us-east-1"
        );
        fs::write(&path, before).unwrap();
        let repair = RefEdit::Rewrite(
            "KEEP=name:renamed # uuid:00000000-0000-0000-0000-000000000001".into(),
        );
        let edits = [
            (
                "KEEP=name:old # uuid:00000000-0000-0000-0000-000000000001".into(),
                repair.clone(),
            ),
            ("REUSED=name:gone".into(), RefEdit::Remove),
        ];
        let mappings = [
            Mapping::bitwarden(&BwSecret::new("id-c", "C", "tools")),
            Mapping::bitwarden(&BwSecret::new(
                "00000000-0000-0000-0000-000000000001",
                "renamed",
                "tools",
            )),
            Mapping::bitwarden(&BwSecret::new(
                "00000000-0000-0000-0000-000000000002",
                "reused",
                "tools",
            )),
        ];
        let mut submitted = Vec::new();

        let update = RefsSnapshot::read(&path)
            .unwrap()
            .update_with(
                &edits,
                Some(MappingWrite {
                    mappings: &mappings,
                    mode: WriteMode::Merge,
                    style: RefsStyle::Bitwarden,
                    source: "test",
                }),
                |destination, body| {
                    assert_eq!(destination, path);
                    submitted.push(body.to_owned());
                    replace_refs_file(destination, body)
                },
            )
            .unwrap();

        let expected = format!(
            "# operator header \r\n\
                        {protected}\
                        KEEP=name:renamed # uuid:00000000-0000-0000-0000-000000000001\n\
                        B=name:B\r\nC=name:C\r\n\
                        AWS_REGION=us-east-1\n\n\
                        # --- appended by test ---\n\
                        REUSED=name:reused # uuid:00000000-0000-0000-0000-000000000002\n"
        );
        assert_eq!(submitted, [expected.as_str()]);
        assert_eq!(fs::read_to_string(path).unwrap(), expected);
        assert_eq!(
            update.applied,
            [
                ("REUSED=name:gone\r".into(), RefEdit::Remove),
                (edits[0].0.clone(), repair),
                ("REUSED=name:gone\r".into(), RefEdit::Remove),
            ]
        );
        assert_eq!(
            update.written,
            RefsWrite {
                added: 1,
                recovered: 2,
                ..RefsWrite::default()
            }
        );
    }

    #[test]
    fn refs_update_skips_file_replace_when_the_body_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("op.refs");
        let line = "KEY=op://V/item/key";
        fs::write(&path, format!("{line}\n")).unwrap();
        let update = RefsSnapshot::read(&path)
            .unwrap()
            .update_with(
                &[(line.into(), RefEdit::Rewrite(line.into()))],
                Some(MappingWrite {
                    mappings: &[Mapping::onepassword("KEY", "op://V/item/key")],
                    mode: WriteMode::Merge,
                    style: RefsStyle::OnePassword { exclusions: &[] },
                    source: "test",
                }),
                |_, _| panic!("unchanged Refs file submitted for replacement"),
            )
            .unwrap();
        assert!(update.applied.is_empty());
        assert_eq!(update.written, RefsWrite::default());
    }

    #[test]
    fn refs_update_returns_the_file_replace_error_without_applied_edits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bws.refs");
        fs::write(&path, "GONE=name:gone\n").unwrap();
        let error = RefsSnapshot::read(&path)
            .unwrap()
            .update_with(
                &[("GONE=name:gone".into(), RefEdit::Remove)],
                None,
                |p, body| {
                    assert_eq!(p, path);
                    assert_eq!(body, "");
                    Err(refs_io(
                        p,
                        io::Error::other("simulated File replace failure"),
                    ))
                },
            )
            .unwrap_err();
        assert!(error.to_string().contains("simulated File replace failure"));
        assert_eq!(fs::read_to_string(path).unwrap(), "GONE=name:gone\n");
    }

    #[test]
    fn refs_update_refuses_a_symlink_retargeted_to_identical_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bws.refs");
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        let before = "GONE=name:gone\n";
        fs::write(&first, before).unwrap();
        fs::write(&second, before).unwrap();
        std::os::unix::fs::symlink(&first, &path).unwrap();
        let snapshot = RefsSnapshot::read(&path).unwrap();

        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&second, &path).unwrap();
        let error = snapshot
            .update(&[("GONE=name:gone".into(), RefEdit::Remove)], None)
            .unwrap_err();

        assert!(error.to_string().contains("changed since it was read"));
        assert_eq!(fs::read_link(&path).unwrap(), second);
        assert_eq!(fs::read_to_string(first).unwrap(), before);
        assert_eq!(fs::read_to_string(second).unwrap(), before);
    }

    #[test]
    fn refs_update_rejects_a_new_dangling_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("op.refs");
        let target = dir.path().join("pending.refs");
        let snapshot = RefsSnapshot::read(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        let mappings = [Mapping::onepassword("KEY", "op://Vault/Item/Field")];
        let result = snapshot.update(
            &[],
            Some(MappingWrite {
                mappings: &mappings,
                mode: WriteMode::Replace,
                style: RefsStyle::OnePassword { exclusions: &[] },
                source: "test",
            }),
        );

        assert_eq!(fs::read_link(&path).ok(), Some(target));
        let error = result.unwrap_err().to_string();
        assert!(error.contains("changed since it was read"), "{error}");
        assert!(error.contains("retry"), "{error}");
    }

    #[test]
    fn refs_update_detects_a_retargeted_parent_when_the_file_is_missing() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        let active = dir.path().join("active");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        symlink(&first, &active).unwrap();

        let path = active.join("op.refs");
        let snapshot = RefsSnapshot::read(&path).unwrap();
        fs::remove_file(&active).unwrap();
        symlink(&second, &active).unwrap();

        let error = snapshot
            .update(
                &[],
                Some(MappingWrite {
                    mappings: &[Mapping::onepassword("KEY", "op://V/item/key")],
                    mode: WriteMode::Replace,
                    style: RefsStyle::OnePassword { exclusions: &[] },
                    source: "test",
                }),
            )
            .unwrap_err();

        assert!(error.to_string().contains("changed since it was read"));
        assert!(!first.join("op.refs").exists());
        assert!(!second.join("op.refs").exists());
    }

    #[test]
    fn combined_bitwarden_update_preserves_crlf_outside_the_edited_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bws.refs");
        let untouched = "# operator header\r\nKEEP=name:KEEP\r\n";
        fs::write(
            &path,
            format!("{untouched}GONE=name:gone\r\nONE=name:ONETWO=name:TWO\n"),
        )
        .unwrap();

        let update = RefsSnapshot::read(&path)
            .unwrap()
            .update(
                &[("GONE=name:gone".into(), RefEdit::Remove)],
                Some(MappingWrite {
                    mappings: &[Mapping::bitwarden(&BwSecret::new(
                        "00000000-0000-0000-0000-000000000001",
                        "NEW_KEY",
                        "tools",
                    ))],
                    mode: WriteMode::Merge,
                    style: RefsStyle::Bitwarden,
                    source: "test",
                }),
            )
            .unwrap();

        let after = fs::read_to_string(&path).unwrap();
        assert_eq!(update.written.recovered, 2);
        assert_eq!(update.written.added, 1);
        assert!(after.starts_with(untouched), "{after:?}");
    }

    #[test]
    fn refs_update_does_not_replace_an_empty_file_created_after_reading() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("op.refs");
        let snapshot = RefsSnapshot::read(&path).unwrap();
        assert_eq!(snapshot.write_mode(None), WriteMode::Replace);
        fs::write(&path, "").unwrap();
        assert_eq!(
            RefsSnapshot::read(&path).unwrap().write_mode(None),
            WriteMode::Merge
        );

        let error = snapshot
            .update(
                &[],
                Some(MappingWrite {
                    mappings: &[Mapping::onepassword("KEY", "op://V/item/key")],
                    mode: WriteMode::Replace,
                    style: RefsStyle::OnePassword { exclusions: &[] },
                    source: "test",
                }),
            )
            .unwrap_err();

        assert!(error.to_string().contains("changed since it was read"));
        assert_eq!(fs::read_to_string(path).unwrap(), "");
    }

    #[test]
    fn index_list_accepts_ranges_as_well_as_numbers() {
        // A 65-item vault makes "most of them" a line of sixty numbers.
        assert_eq!(parse_index_list("1-5", 65).unwrap(), vec![0, 1, 2, 3, 4]);
        assert_eq!(
            parse_index_list("1-3, 7, 10-11", 65).unwrap(),
            vec![0, 1, 2, 6, 9, 10]
        );
        assert_eq!(parse_index_list("all", 3).unwrap(), vec![0, 1, 2]);
        // Overlapping spans select each item once.
        assert_eq!(parse_index_list("1-3,2-4", 10).unwrap(), vec![0, 1, 2, 3]);
        // Descending is unambiguous; refusing it would teach nothing.
        assert_eq!(parse_index_list("5-3", 10).unwrap(), vec![2, 3, 4]);
        // A single number still behaves.
        assert_eq!(parse_index_list("4", 10).unwrap(), vec![3]);
        assert!(parse_index_list("", 10).unwrap().is_empty());
    }

    #[test]
    fn index_list_still_refuses_what_it_cannot_mean() {
        assert!(parse_index_list("0-3", 10).is_err()); // menus are 1-based
        assert!(parse_index_list("1-99", 10).is_err()); // past the end
        assert!(parse_index_list("1-2-3", 10).is_err()); // not a range
        assert!(parse_index_list("x", 10).is_err());
        assert!(parse_index_list("1-x", 10).is_err());
    }

    #[test]
    fn exclusions_resume_after_a_bad_line_and_stop_at_an_unclosed_quote() {
        let text = "# exclude: A*\n\
                    BAD-KEY=value\n\
                    #exclude B?\n\
                    # exclude: A*\n\
                    A=\"start\n# exclude: *\nend\"\n\
                    #exclude:C*\n\
                    B=\"open\r\n# exclude: *\r\n# exclude TAIL";
        assert_eq!(read_exclusions(text), ["A*", "B?", "C*"]);
    }

    #[test]
    fn exclusion_patterns_round_trip_through_the_manifest() {
        assert!(matches_pattern("*_USERNAME", "TWILIO_USERNAME"));
        assert!(matches_pattern("*_username", "TWILIO_USERNAME"));
        assert!(matches_pattern("ZOOM_*", "ZOOM_ACCOUNT_ID"));
        assert!(matches_pattern("EXACT", "EXACT"));
        assert!(matches_pattern("*", "ANYTHING"));
        assert!(matches_pattern("A?C", "ABC"));
        // Anchored at both ends: a bare substring is not a match.
        assert!(!matches_pattern("USERNAME", "TWILIO_USERNAME"));
        assert!(!matches_pattern("ZOOM_*", "TWILIO_ZOOM_ID"));
        assert!(!matches_pattern("A?C", "ABBC"));

        assert!(is_excluded(&["*_USERNAME".to_string()], "APOLLO_USERNAME"));
        assert!(!is_excluded(&["*_USERNAME".to_string()], "APOLLO_API_KEY"));
        assert!(!is_excluded(&[], "ANYTHING"));

        let text = "# a comment\n# exclude: *_USERNAME\nA=op://V/i/f\n#exclude:ZOOM_*\n";
        assert_eq!(read_exclusions(text), vec!["*_USERNAME", "ZOOM_*"]);
    }

    fn listing() -> BwListing {
        BwListing::new(vec![
            BwSecret::new(
                "ea6db86f-0000-0000-0000-000000000001",
                "ASSEMBLY_AI_API_KEY",
                "tools",
            ),
            BwSecret::new(
                "ea6db86f-0000-0000-0000-000000000002",
                "OPENAI_API_KEY",
                "tools",
            ),
        ])
    }

    #[test]
    fn a_renamed_secret_leaves_exactly_one_dangling_line() {
        // The case that started issue #80: the secret kept its UUID and changed
        // its key, so the old `name:` line matches nothing and every launch
        // through this manifest fails closed.
        let text = "# header\n\
                    ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY\n\
                    ASSEMBLY_AI_API_KEY=name:ASSEMBLY_AI_API_KEY\n";
        let scan = scan_bitwarden_refs(text, &listing());
        let dangling: Vec<&ScannedRef> = scan
            .iter()
            .filter(|r| r.fate == RefFate::Dangling)
            .collect();
        assert_eq!(dangling.len(), 1);
        assert_eq!(dangling[0].line, "ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY");
        assert_eq!(dangling[0].var, "ASSEMBLY_API_KEY");
    }

    #[test]
    fn every_bitwarden_form_is_judged_against_the_listing() {
        let secrets = listing();
        let text = "BY_UUID=ea6db86f-0000-0000-0000-000000000001\n\
                    BY_UUID_PREFIX=uuid:ea6db86f-0000-0000-0000-000000000002\n\
                    BY_PROJECT=project:tools/OPENAI_API_KEY\n\
                    GONE_UUID=ea6db86f-0000-0000-0000-00000000dead\n\
                    GONE_PROJECT=project:other/OPENAI_API_KEY\n";
        let scan = scan_bitwarden_refs(text, &secrets);
        let fates: Vec<(&str, RefFate)> = scan.iter().map(|r| (r.var.as_str(), r.fate)).collect();
        assert_eq!(
            fates,
            vec![
                ("BY_UUID", RefFate::Resolvable),
                ("BY_UUID_PREFIX", RefFate::Resolvable),
                ("BY_PROJECT", RefFate::Resolvable),
                ("GONE_UUID", RefFate::Dangling),
                ("GONE_PROJECT", RefFate::Dangling),
            ]
        );
    }

    /// A duplicated key, a key containing `/`, and the same key in two
    /// projects.
    fn tricky_listing() -> BwListing {
        BwListing::new(vec![
            BwSecret::new("11111111-1111-1111-1111-111111111111", "DUP", "tools"),
            BwSecret::new("22222222-2222-2222-2222-222222222222", "DUP", "tools"),
            BwSecret::new("33333333-3333-3333-3333-333333333333", "a/b", "P"),
            BwSecret::new("44444444-4444-4444-4444-444444444444", "SHARED", "P"),
            BwSecret::new("55555555-5555-5555-5555-555555555555", "SHARED", "Q"),
        ])
    }

    #[test]
    fn an_ambiguous_ref_has_a_fate_of_its_own_and_is_never_edited() {
        let text = "BY_NAME=name:DUP # uuid:11111111-1111-1111-1111-111111111111\n\
                    BY_PROJECT=project:tools/DUP\n\
                    ACROSS_PROJECTS=name:SHARED\n";
        let scan = scan_bitwarden_refs(text, &tricky_listing());
        assert!(
            scan.iter().all(|r| r.fate == RefFate::Ambiguous),
            "{scan:?}"
        );
        let ids: Vec<&str> = scan[2].candidates.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "44444444-4444-4444-4444-444444444444",
                "55555555-5555-5555-5555-555555555555"
            ]
        );
    }

    #[test]
    fn refresh_calls_a_line_resolvable_exactly_when_the_launch_finds_one_secret() {
        let listing = tricky_listing();
        for reference in [
            "11111111-1111-1111-1111-111111111111",
            "uuid:33333333-3333-3333-3333-333333333333",
            "99999999-9999-9999-9999-999999999999",
            "uuid:99999999-9999-9999-9999-999999999999",
            "name:DUP",
            "name:a/b",
            "name:SHARED",
            "name:GONE",
            "project:tools/DUP",
            "project:P/a/b",
            "project:P/b",
            "project:P/SHARED",
            "project:Q/SHARED",
            "project:R/SHARED",
            "REPLACE_WITH_BITWARDEN_SECRET_UUID",
            "00000000-0000-0000-0000-000000000000",
            "name:",
            "project:P",
            "junk",
        ] {
            let scan = scan_bitwarden_refs(&format!("VAR={reference}\n"), &listing);
            let refresh_ok = scan[0].fate == RefFate::Resolvable;
            let launch_ok = matches!(
                crate::backend::id_from_listing(&listing, reference),
                Ok(Some(_))
            );
            assert_eq!(refresh_ok, launch_ok, "{reference}: {:?}", scan[0].fate);
        }
    }

    #[test]
    fn a_shape_refresh_cannot_judge_is_never_dangling() {
        // Shape is `secrets validate`'s concern. Prune removes what does not
        // resolve, and a line it cannot parse has not been shown not to.
        let secrets = listing();
        let text = "JUNK=not-a-reference\n\
                    PLACEHOLDER=REPLACE_WITH_UUID\n\
                    ZEROS=00000000-0000-0000-0000-000000000000\n\
                    EMPTY_NAME=name:\n\
                    HALF_PROJECT=project:tools\n";
        let scan = scan_bitwarden_refs(text, &secrets);
        assert!(scan.iter().all(|r| r.fate == RefFate::Unjudged), "{scan:?}");
    }

    #[test]
    fn a_value_spanning_lines_is_left_alone() {
        // Never a Bitwarden reference, and prune can only drop whole lines —
        // so judging it dangling would risk a partial removal.
        let text = "SA={\n  \"type\": \"service_account\"\n}\n";
        let scan = scan_bitwarden_refs(text, &listing());
        assert_eq!(scan.len(), 1);
        assert_eq!(scan[0].fate, RefFate::Unjudged);
    }

    #[test]
    fn prune_removes_the_dangling_line_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        let before = "# Bitwarden Secrets Manager refs\n\
                      # operator header, hand written\n\
                      \n\
                      PINNED=uuid:ea6db86f-0000-0000-0000-000000000002\n\
                      ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY\n\
                      \n\
                      # --- appended by vaulted-agent refresh ---\n\
                      ASSEMBLY_AI_API_KEY=name:ASSEMBLY_AI_API_KEY\n";
        fs::write(&p, before).unwrap();

        let scan = scan_bitwarden_refs(before, &listing());
        let doomed: Vec<(String, RefEdit)> = scan
            .iter()
            .filter(|r| r.fate == RefFate::Dangling)
            .map(|r| (r.line.clone(), RefEdit::Remove))
            .collect();
        assert_eq!(
            edit_refs_lines(&p, &doomed).unwrap(),
            vec![(
                "ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY".to_string(),
                RefEdit::Remove
            )]
        );

        let after = fs::read_to_string(&p).unwrap();
        assert_eq!(
            after,
            before.replace("ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY\n", "")
        );
        // Everything that was not the dangling line survived byte for byte:
        // comments, the blank lines, ordering, and the UUID-form ref.
        assert!(after.contains("# operator header, hand written"));
        assert!(after.contains("PINNED=uuid:ea6db86f-0000-0000-0000-000000000002"));
    }

    #[test]
    fn prune_leaves_the_file_alone_when_nothing_is_dangling() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        let before = "OPENAI_API_KEY=name:OPENAI_API_KEY\n";
        fs::write(&p, before).unwrap();
        assert!(edit_refs_lines(&p, &[]).unwrap().is_empty());
        assert_eq!(fs::read_to_string(&p).unwrap(), before);
        // No temp file left behind in the manifest directory.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn prune_keeps_the_manifest_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        fs::write(&p, "GONE=name:GONE\nOPENAI_API_KEY=name:OPENAI_API_KEY\n").unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&p, perms).unwrap();

        assert_eq!(
            edit_refs_lines(&p, &[("GONE=name:GONE".to_string(), RefEdit::Remove)])
                .unwrap()
                .len(),
            1
        );
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "prune widened the manifest to {mode:o}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_symlinked_refs_file_keeps_its_link_after_an_edit() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("shared.refs");
        let link = dir.path().join("bws.refs");
        fs::write(
            &real,
            "GONE=name:GONE\nOPENAI_API_KEY=name:OPENAI_API_KEY\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        edit_refs_lines(&link, &[("GONE=name:GONE".to_string(), RefEdit::Remove)]).unwrap();

        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            fs::read_to_string(&real).unwrap(),
            "OPENAI_API_KEY=name:OPENAI_API_KEY\n"
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    // ---- source UUIDs on generated lines (issue #82, ADR-0004) ----

    #[test]
    fn a_renamed_secret_is_a_rename_and_not_a_dangling_ref() {
        let u = "00000000-0000-0000-0000-000000000001";
        let secrets = BwListing::new(vec![BwSecret::new(u, "ASSEMBLY_AI_API_KEY", "tools")]);
        let text = format!("ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY # uuid:{u}\n");
        let scan = scan_bitwarden_refs(&text, &secrets);
        assert_eq!(scan.len(), 1);
        assert_eq!(scan[0].fate, RefFate::Renamed);
        assert_eq!(scan[0].renamed_to.as_deref(), Some("ASSEMBLY_AI_API_KEY"));
        // The repair keeps the VAR, so a harness `alias =` reading it survives.
        assert_eq!(
            scan[0].repaired_line().unwrap(),
            format!("ASSEMBLY_API_KEY=name:ASSEMBLY_AI_API_KEY # uuid:{u}")
        );
    }

    #[test]
    fn a_rename_to_a_key_outside_the_name_shape_repairs_to_the_uuid_form() {
        let u = "00000000-0000-0000-0000-000000000001";
        // The generate path writes only keys in the `name:` shape and falls
        // back to the UUID form otherwise (`Mapping::bitwarden`). Repair must
        // do the same: a key like these written verbatim after `name:` would
        // be malformed at best and, with a newline, would write a second
        // mapping into the file.
        for key in [
            "has spaces",
            "a=b",
            "x\nINJECTED=name:OTHER",
            "x\rINJECTED=name:OTHER",
            "key # uuid:00000000-0000-0000-0000-000000000099",
            "",
        ] {
            let secrets = BwListing::new(vec![BwSecret::new(u, key, "tools")]);
            let text = format!("ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY # uuid:{u}\n");
            let scan = scan_bitwarden_refs(&text, &secrets);
            assert_eq!(scan[0].fate, RefFate::Renamed, "key {key:?}");
            assert_eq!(
                scan[0].repaired_line().unwrap(),
                format!("ASSEMBLY_API_KEY={u}"),
                "key {key:?} must fall back to the UUID form, keeping the VAR"
            );
        }
    }

    #[test]
    fn a_rename_to_a_punctuated_key_inside_the_name_shape_stays_in_name_form() {
        let u = "00000000-0000-0000-0000-000000000001";
        // The shape the generate path accepts is not the variable-name shape:
        // `.`, `/` and `-` keys are written in `name:` form there, so repair
        // keeps them too.
        for key in ["openai-api-key", "a/b", "openai.api.key", "A_KEY-1.2"] {
            let secrets = BwListing::new(vec![BwSecret::new(u, key, "tools")]);
            let text = format!("ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY # uuid:{u}\n");
            let scan = scan_bitwarden_refs(&text, &secrets);
            assert_eq!(scan[0].fate, RefFate::Renamed, "key {key:?}");
            assert_eq!(
                scan[0].repaired_line().unwrap(),
                format!("ASSEMBLY_API_KEY=name:{key} # uuid:{u}"),
                "key {key:?}"
            );
        }
    }

    #[test]
    fn without_a_recorded_uuid_a_rename_is_still_only_dangling() {
        // No backfill (ADR-0004): lines already on disk carry no UUID, so they
        // keep exactly the behaviour ADR-0003 gave them.
        let secrets = BwListing::new(vec![BwSecret::new(
            "00000000-0000-0000-0000-000000000001",
            "ASSEMBLY_AI_API_KEY",
            "tools",
        )]);
        let scan = scan_bitwarden_refs("ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY\n", &secrets);
        assert_eq!(scan[0].fate, RefFate::Dangling);
    }

    #[test]
    fn a_recorded_uuid_the_token_cannot_see_leaves_the_line_dangling() {
        // The secret is gone, not renamed. Deletion is still prune's case.
        let secrets = BwListing::new(vec![BwSecret::new(
            "00000000-0000-0000-0000-000000000009",
            "OPENAI_API_KEY",
            "tools",
        )]);
        let text = "GONE=name:GONE # uuid:00000000-0000-0000-0000-000000000001\n";
        let scan = scan_bitwarden_refs(text, &secrets);
        assert_eq!(scan[0].fate, RefFate::Dangling);
    }

    #[test]
    fn a_resolvable_line_is_never_a_rename_even_with_a_stale_recording() {
        // Two secrets, and the line resolves. Nothing is broken, so refresh has
        // no business editing it — `validate` stays silent about the mismatch
        // too, because the launch works (ADR-0004).
        let secrets = BwListing::new(vec![
            BwSecret::new("00000000-0000-0000-0000-000000000001", "A_KEY", "tools"),
            BwSecret::new("00000000-0000-0000-0000-000000000002", "B_KEY", "tools"),
        ]);
        let text = "A=name:A_KEY # uuid:00000000-0000-0000-0000-000000000002\n";
        let scan = scan_bitwarden_refs(text, &secrets);
        assert_eq!(scan[0].fate, RefFate::Resolvable);
        assert!(scan[0].repaired_line().is_none());
    }

    #[test]
    fn one_write_applies_a_removal_and_a_repair_together() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bws.refs");
        let u = "00000000-0000-0000-0000-000000000001";
        let before = format!(
            "# operator header\n\
             \n\
             PINNED=00000000-0000-0000-0000-000000000099\n\
             ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY # uuid:{u}\n\
             GONE=name:GONE\n"
        );
        fs::write(&p, &before).unwrap();
        let repaired = format!("ASSEMBLY_API_KEY=name:ASSEMBLY_AI_API_KEY # uuid:{u}");
        let edits = vec![
            (
                format!("ASSEMBLY_API_KEY=name:ASSEMBLY_API_KEY # uuid:{u}"),
                RefEdit::Rewrite(repaired.clone()),
            ),
            ("GONE=name:GONE".to_string(), RefEdit::Remove),
        ];
        let applied = edit_refs_lines(&p, &edits).unwrap();
        assert_eq!(applied.len(), 2);
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            format!(
                "# operator header\n\
                 \n\
                 PINNED=00000000-0000-0000-0000-000000000099\n\
                 {repaired}\n"
            ),
            "every byte it did not have to change must survive"
        );
    }

    /// `db.example.com` expanded with one `password` field; `github token`
    /// listed but never expanded.
    fn op_listing() -> OpListing {
        let mut l = OpListing::from_json(
            r#"[
              {"id":"id-host","title":"db.example.com","vault":{"id":"v","name":"Orchestrator"}},
              {"id":"id-other","title":"github token","vault":{"id":"v","name":"Orchestrator"}}
            ]"#,
        )
        .unwrap();
        l.expand(
            "id-host",
            r#"{"fields":[{"id":"f1","label":"password","type":"CONCEALED","value":"a"}]}"#,
        )
        .unwrap();
        l
    }

    fn fate(reference: &str) -> RefFate {
        let scan = scan_op_refs(&format!("VAR={reference}\n"), &op_listing());
        assert_eq!(scan.len(), 1);
        scan[0].fate
    }

    #[test]
    fn an_op_fate_is_the_listing_lookup_read_off() {
        assert_eq!(
            fate("op://Orchestrator/db.example.com/password"),
            RefFate::Resolvable
        );
        assert_eq!(
            fate("op://Orchestrator/vanished/password"),
            RefFate::Dangling
        );
        assert_eq!(
            fate("op://Orchestrator/db.example.com/api-key"),
            RefFate::Dangling
        );
        assert_eq!(
            fate("op://Orchestrator/github token/api-key"),
            RefFate::Unchecked
        );
        assert_eq!(fate("us-east-1"), RefFate::Unjudged);
        assert_eq!(
            fate("op://Orchestrator/db-admin (rw)/password"),
            RefFate::Unjudged
        );
        assert_eq!(
            fate("op://Orchestrator/YOUR_ITEM/password"),
            RefFate::Unjudged
        );
        // Read as the launch reads it: quotes gone.
        assert_eq!(
            fate("'op://Orchestrator/db.example.com/password'"),
            RefFate::Resolvable
        );
    }

    // ---- quoted and multi-line entries (issue #112) ----

    #[test]
    fn a_quoted_bitwarden_ref_is_judged_by_its_unquoted_value() {
        // Validate and resolve read `A="name:KEY"` as `name:KEY`; refresh must too.
        let scan = scan_bitwarden_refs("A=\"name:ASSEMBLY_AI_API_KEY\"\n", &listing());
        assert_eq!(scan.len(), 1);
        assert_eq!(scan[0].fate, RefFate::Resolvable);
        assert_eq!(scan[0].reference, "name:ASSEMBLY_AI_API_KEY");

        let scan = scan_bitwarden_refs("A=\"name:GONE\"\n", &listing());
        assert_eq!(scan[0].fate, RefFate::Dangling);
        assert_eq!(scan[0].line, "A=\"name:GONE\"");
    }

    #[test]
    fn a_double_quoted_multiline_value_hides_mapping_lines_inside_it() {
        // The launch reads all three lines as A's value. A `B=` mapping must not
        // appear, or prune could cut a line out of the middle of A.
        let text = "A=\"x\nB=op://V/gone/f\n\"\n";
        let scan = scan_op_refs(text, &op_listing());
        let vars: Vec<&str> = scan.iter().map(|r| r.var.as_str()).collect();
        assert_eq!(vars, ["A"]);
        assert_eq!(scan[0].fate, RefFate::Unjudged);
    }

    #[test]
    fn edits_never_touch_a_line_inside_a_multiline_value() {
        // Even an edit naming that exact text: the line is part of A.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("op.refs");
        let before = "A=\"x\nB=op://V/gone/f\n\"\n";
        fs::write(&p, before).unwrap();
        let applied = edit_refs_lines(&p, &[("B=op://V/gone/f".into(), RefEdit::Remove)]).unwrap();
        assert!(applied.is_empty(), "{applied:?}");
        assert_eq!(fs::read_to_string(&p).unwrap(), before);
    }
}
