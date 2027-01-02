# vaulted-agent

[![CI](https://github.com/JacobStephens2/vaulted-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/JacobStephens2/vaulted-agent/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/JacobStephens2/vaulted-agent)](https://github.com/JacobStephens2/vaulted-agent/releases/latest)

Give Claude Code, Codex, Grok, Kimi Code, Antigravity, and Muse Code real vault credentials
**in-process** - without leaving a pile of `.env` files on disk.
(Kimi Code 0.33+ currently needs `env = KIMI_CODE_LEGACY_FLAG = 1` on the
harness until [kimi-code#2746](https://github.com/MoonshotAI/kimi-code/pull/2746)
ships; see [AGENTS.md](AGENTS.md) and issue #70.)

One launcher (`va`), one secrets backend (1Password, Bitwarden Secrets Manager,
pass, sops, …), **per-agent manifests** for blast radius. Optional **prompt
auth**: paste the vault token at each launch so even the manager token need not
live on disk. Same scrub/resolve/exec path for one-shot tools via `va run`.

**macOS and Linux.** Product page: [vaultedagent.com](https://vaultedagent.com/) ·
Latest: [v0.4.27](https://github.com/JacobStephens2/vaulted-agent/releases/tag/v0.4.27)
(Rust runtime; Bash retired — see [MIGRATION.md](MIGRATION.md))

## Contents

- [Quick start](#quick-start) · [Everyday commands](#everyday-commands)
- [How it works](#how-it-works) · [Honest claim](#the-honest-claim)
- **[The gate](#the-gate-agents-use-keys-and-never-hold-them)** · [Install details](#install-details) · [Configuration](#configuration) · [Backends](#backends)
- [Uninstall](#uninstall) · [MIGRATION.md](MIGRATION.md) · **[AGENTS.md](AGENTS.md)** (agent-oriented contract)

## Quick start

Three steps. Rust binary on macOS and Linux.

### 1. Install

```bash
curl -fsSL https://vaultedagent.com/install.sh | bash
```

Installs `vaulted-agent` and `va`, detects agents on PATH (`claude`, `codex`,
`grok`, `kimi`, `agy`, `muse`) and `bash`, and can ask for a vault backend + auth mode. Pin:
`VAULTED_AGENT_VERSION=v0.4.27` (or `latest`).

### 2. Wire a vault

```bash
va setup          # auth mode, who agents run as, start directory, vault backend
va doctor         # health check as the account a launch would use
```

`va setup` (interactive) also asks **who agents run as** (you vs a
`service_user`) and **where they start** (`workdir = caller` vs a fixed path),
and warns when those two combine on a locked-down home. Non-interactive setup
leaves existing choices alone.

Day-one harnesses (`plainfile` + `empty.env`) start with **no vault secrets**
until you set them up. `va setup bitwarden` (or `onepassword`, `pass`) records
`default_backend`, creates the starter refs file if it is missing, and rewires
every day-one harness to it, adding `workdir = caller` where none is set; it
prints which harnesses it wired and which it left alone, and why. Bitwarden
setup then maps your secrets into that refs file (env var → secret *reference*
only). `va setup <backend> --wire-only` does the wiring and stops before the
token. `sops` records `default_backend` only.

Setup checks the selected Backend's executable (`bws` for Bitwarden Secrets
Manager, `op` for 1Password, `pass`, or `sops`) before Token capture or live
vault work. Full setup (including `--set-token`) fails if the tool is missing
or not executable. Checks cover setup's PATH and the configured launch
account's sudo PATH; a denied account check is reported as incomplete too.
Install the named CLI using the official link in the diagnostic, make it
available to both accounts, and rerun `va setup <backend>`. `--wire-only`
still completes wiring and returns success, with an incomplete-vault warning.
No CLI is required for skipping vault setup or launching plainfile Harnesses.

### 3. Launch

```bash
va claude
va codex
va grok
va kimi           # --auto; vault inject OPENAI_API_KEY (by provider type); see AGENTS.md
va agy            # bare AGY; native permissions, authentication, and conversation args
va muse           # bare Muse Code; preserves Muse's configured permissions
va muse --yolo    # inject the manifest, then launch Muse in native yolo mode
va bash           # secrets-injected shell; extra argv is appended
va bash ./script.sh
```

With `auth_mode=prompt`, paste the vault manager token when asked (not written
to disk). Force once on the `va` path: `va -p grok` (`-p` goes before the
harness name; after it, `-p` is the agent's). The same `-p` in front of any
command that loads a manager token forces the prompt there too:
`va -p secrets validate`, `va -p refresh`, `va -p run …`. Under a `*-conductor`
symlink, `-p` is the agent's flag; use `VAULTED_AGENT_PROMPT_AUTH=1` for prompt
auth there.

## Everyday commands

```bash
va                        # list harnesses
va pick                   # interactive menu
va -m readonly.env.tpl claude   # this launch only, against another manifest
va claude --resume <id>   # agent args pass through; resume shape is normalized
va agy --continue          # AGY arguments pass through unchanged; short form: -c
va agy --conversation <id>
va muse resume --last     # native Muse arguments pass through unchanged
va bash                   # interactive shell with the harness manifest
va bash ./script.sh       # same env, run a script; not `va run`
va doctor
va secrets list           # Bitwarden SM (same auth as launches)
va secrets validate           # resolves every ref in every manifest, against the vault
va secrets validate --offline # syntax only, no token needed
va refresh                # build/update a refs file (Bitwarden or 1Password)
va edit-manifest          # open a refs file in $EDITOR; check on save
va auth-mode prompt       # or: file
va update                 # update the binary and add missing detected Harnesses
va update --sync-harnesses # add missing Harnesses without downloading a binary
va update v0.4.27         # pin; --check / --dry-run do not write
sudo va uninstall
```

AGY owns its login and settings under the launch account's home. A launch under
`service_user` does not inherit the invoking user's AGY login. Vaulted-agent
injects the Harness manifest, but AGY uses an injected `GEMINI_API_KEY` only
when its own settings select `modelProvider = gemini`; see [AGENTS.md](AGENTS.md).

**Building a refs file from 1Password.** `va refresh` lists the items the token
can see and asks which to include; each chosen item's fields become
`VAR=op://VAULT/ITEM/FIELD` lines. Only the items you pick are read, so the
prompt appears immediately rather than after a call per item. Refresh output is
meant to inject without hand-editing: notes fields are skipped, item titles
`op` cannot parse fall back to the item id, and the generated header never
contains a sample `op://` that would abort inject. To hand-edit an existing
refs file with the same checks doctor uses, run `va edit-manifest`.

```bash
va refresh                        # backend comes from your harnesses
va refresh --backend onepassword  # or say it explicitly
va refresh --exclude '*_USERNAME' # and never map these
va refresh --all --prune          # and remove mappings that resolve to nothing
```

```
Items visible to this token:
   1) anthropic  (Orchestrator)
   2) mysql8.etadventures.com  (Orchestrator)
   3) github token  (Orchestrator)

Items to include (e.g. 1,4,7 - blank for all):
```

Fields in a section are referenced as `op://VAULT/ITEM/SECTION/FIELD`. That
matters: one item can hold several fields with the same label in different
sections - a host item with a top-level `password` plus one per section - and
they are different secrets. Pick the items an agent actually needs; a manifest
naming the whole vault hands every secret to every agent it launches, which is
the opposite of what manifests are for.

A section the operator named goes into the variable name, because the label
alone is not unique within an item. The one 1Password supplies itself does not:
fields added without choosing a section land in a section labelled `add more`,
and `ANTHROPIC_CONDUCTOR_API_KEY` is the name worth having.

**Leaving fields out.** An item holds more than its credential - the `username`
beside the password, or a password field reading `google` because the account
signs in with Google. `--exclude` takes a variable-name pattern (`*` and `?`,
whole name, case-insensitive), repeats, and is recorded in the manifest as an
`# exclude:` line so later runs honour it without retyping. Excluded fields are
listed on every run rather than dropped quietly. Delete the line to map them
again.

**Refs that no longer resolve.** An item renamed or deleted in the vault leaves a
mapping behind, and `op inject` fails the *whole manifest* on one such reference —
so one stale line stops every launch through it. `refresh` reports those on every
run and removes them under `--prune` (or an interactive `[y/N]`, defaulting to no),
keeping every other byte of the file.

What it can say depends on what the run fetched: items come from one `op item
list`, fields only for the items it expanded, so `--all --prune` gives full
coverage and a narrow selection prunes narrowly. Mappings into items it did not
open are listed as unchecked and never touched — including an item whose read
failed, because a transient vault error is not evidence a secret is gone. An
`op://` line records no source id, so a renamed item cannot be told apart from a
deleted one; both are removed rather than repaired, unlike the Bitwarden case
below.

A mapping that still resolves but whose name matches a recorded `# exclude:` is
listed under its own heading and **kept**. Exclusion governs what `refresh` adds;
prune removes only what does not resolve. Delete the line with `va edit-manifest`
if you want the variable gone.

**Launching against another manifest.** `va -m <manifest> <harness>` runs a
harness against a manifest other than its configured one, for taking a narrower
set of credentials into a session without editing config. It replaces the
manifest rather than merging, errors if the file is missing, and prints which
manifest it used. Also works with `va -m <manifest> pick`. The override does
not change the harness backend.

It is a launcher flag, so it goes before the harness name. It is **refused under
a `*-conductor` symlink**, alongside `-H`: that symlink is what lets a sudoers
rule grant one harness and have it mean one set of credentials, and a flag
naming the manifest would undo it. On the direct `va` path the override is
allowed when no service user is set, or when `run` is allowed, because a caller
who can run `va` can already run `va run -m` with any manifest. That equivalence
stops once a service user is set and `run` is refused. A plainfile or sops
harness then rejects `-m` before that manifest is resolved: the file holds
secret values (sops keeps them encrypted at rest, decrypted with the service
user's age key), and naming it would let the caller choose any file the
service user can read. A refs-backend harness (bitwarden, onepassword, pass)
still accepts the override.

With `service_user` and a sudoers rule that only names `vaulted-agent claude`,
a line that starts with `-m` will not match. Use conductor links for delegated
grants, or add rules that allow the launcher flags before the harness name.

**`va doctor`** runs as `service_user` when configured (same hop as a launch)
and reports token files as `present`, `missing`, or `unreadable` - never
collapsing permission denied into missing. For 1Password harnesses it also
flags `op://` references the scanner cannot parse (plain literals are fine).

**One-shot (any command, no harness file):**

```bash
va -p run -m openai.env.refs --backend bitwarden -- \
  python gpt_image.py generate "a lighthouse" --output out.png
```

**When secrets change (Bitwarden SM):**

| In Secrets Manager | What to run |
|---|---|
| Rotated a value | Nothing — next launch fetches live |
| Added a secret you want mapped | `va refresh` (merge) or `va refresh --replace --all` |
| Renamed or removed a secret | `va refresh --prune` (removes mappings nothing resolves; repairs renamed ones on Bitwarden) |
| Launch fails on a huge `name:KEYOTHER=name:OTHER` ref | `va refresh` (splits the bash 0.3.0 glued line) |
| Removed or fixed a mapping | `va edit-manifest` (checks on save) or edit the refs file by hand |

**Install options** (clone, shared host, flags): [Install details](#install-details).  
**Auth / backends / harness format:** [Configuration](#configuration) · [Backends](#backends).

## How it works

```
you $ va claude --resume <session-id>
      │
      │  first argument selects the harness; rest → agent
      ▼
  /usr/local/bin/vaulted-agent   (alias: va)
      │
      ├─ optional sudo -u <service>       become the service account
      ├─ cd workdir                       caller cwd by default (sessions / resume)
      ├─ scrub environment                allowlist only; nothing inherited rides along
      ├─ load vault auth                  op.env / bws.env, or prompt (auth_mode)
      ├─ resolve manifest refs            op inject / bws secret get / …
      ├─ unset vault token                the agent must not inherit the master key
      └─ exec claude … --resume <id>
             │
             └─ secrets live here, in this process, until it exits
```

**Thesis:** treat the agent as the unit of authorization. Manifests are
blast-radius control, not containment.

Writeup: [One vault, three agents](https://stephens.page/blog/one-vault-three-agents-writing-the-pattern-down-found-five-bugs/) ·
Latest: [v0.4.27](https://github.com/JacobStephens2/vaulted-agent/releases/tag/v0.4.27)

## The honest claim

This section describes a machine **without** the
[gate](#the-gate-agents-use-keys-and-never-hold-them). With it, the agent holds
no key and cannot read the vault token.

This is **not** automatically "no secrets on disk." With `auth_mode=file`, one
credential stays on disk: the vault service-account token in `op.env` or
`bws.env` (mode `0640`, readable by the service account). With
`auth_mode=prompt`, the launcher never writes that token either - you paste it
each launch. **Resolved secrets** (API keys, DB passwords) are never written by
the launcher in either mode; they live only in the child process environment.

What you get for that trade:

- **One credential on disk instead of thirty** (or zero manager tokens on disk
  with prompt auth). A backup, a stray `tar`, a misconfigured sync, or a
  readable dotfile exposes one token, not the fleet.
- **Central revocation.** Rotate in the vault and every future launch picks it
  up. There is no scavenger hunt through `.env` files.
- **A written answer to "which agent could reach what."** Manifests are the
  answer, and they are diffable and reviewable.
- **Nothing on the command line**, so `ps` shows nothing to any user on the box.
- **`va run`** for tools and scripts without inventing a harness per binary.
- **Fail-closed manifests** - placeholders and bad UUIDs never reach the vault.

What it does **not** protect against, stated plainly because a repo about
credential handling should not leave you to discover these:

- **The agent can read its own environment**, and so can anything running as
  the same user, via `/proc/<pid>/environ`. This is unavoidable: the agent
  needs the credentials to do the work. The mitigations are a dedicated
  service account with no other processes, and a narrow manifest.
- **The agent can exfiltrate what it holds.** It has a shell. A prompt
  injection that reaches a tool call can use every credential in its manifest.
  A narrow manifest limits how much that costs you; nothing here prevents it.
- **A harness can read past its own manifest** when the vault token is on disk
  (`auth_mode=file`). The launcher runs as the same account it hands off to;
  that account can read `bws.env` / `op.env` and query the vault directly.
  Dropping the token before `exec` stops it being *inherited*, which rules out
  accidents and casual reuse by tools that read `OP_SERVICE_ACCOUNT_TOKEN` or
  `BWS_ACCESS_TOKEN` on sight - but it is not a wall against an agent that goes
  looking. Treat manifests as blast radius control, not as containment. Making
  them containment needs privilege separation, which is what the gate is. Prompt auth removes
  the on-disk token file but does not stop an agent that already holds resolved
  secrets.
- **No TTY for a token prompt** when one agent shells out to another. Use
  `auth_mode=file`, or export the vault token in the parent before
  `va …`. The launcher’s error text says this explicitly.
- **The vault token is a master key** for whatever it can read. Scope the
  service account to a single vault, and only the items an agent needs.
- **Root can read everything.** Nothing here defends against a compromised
  host.

## Install details

If you already have the tree (clone, release tarball, or the remote
bootstrap's temp dir), the real installer is:

```bash
sudo ./install.sh
```

By default agents run as **you** - the user who invoked `install.sh` - and the
command is symlinked into your `~/.local/bin` so it is on your PATH. That is
the right default on a personal machine and needs no setup.

**On a shared host, use a dedicated account instead:**

```bash
sudo useradd --system --home-dir /srv/agent --create-home --shell /bin/bash agent
sudo ./install.sh --user agent --allow-user alice
```

The reason is the threat model above: everything running as the agent's user
can read the agent's environment through `/proc/<pid>/environ`. When that user
is you, that is your shell, your editor, and anything else you happen to be
running. A dedicated account with nothing else in it makes "the same user" as
small a set as possible, and makes the audit trail say "the agent did this"
rather than naming a person. Running as root is refused outright.

Agent CLIs are detected by the installed launcher: the installer's detection
*is* `vaulted-agent update --sync-harnesses` (Harness discovery), run with
`--user` (defaulting to you) as the launch account. It searches that account's
`PATH` (through a `sudo -n` `command -v` probe when it is another account),
its `~/.local/bin` and `~/.grok/bin`, the `bin` directories of existing
Harnesses, and the system directories. A CLI installed only for the invoking
user is skipped with a message naming both accounts — install it for the
service account, or configure that `harnesses.d/<name>.conf` explicitly. A
re-install on a host whose Harnesses agree on a Backend and Manifest gives new
Harnesses that binding, as `va update` does; a fresh install starts them on
`plainfile` + `empty.env`. `--dry-run` asks the release binary with
`--dry-run`, which writes nothing.

`install.sh` installs the Rust binary and never overwrites a config file you
have edited. Its vault questions become launcher calls: `vaulted-agent
auth-mode`, `vaulted-agent setup <backend> --wire-only` (the same Vault wiring
as `va setup <backend>`), and, with `auth_mode = file`, the Manager token piped
to `vaulted-agent setup <backend> --set-token`. Install-time tokens are
therefore **verified against the vault before they are stored**; a rejected
token does not stop the install, which says the token was not stored and shows
the launcher's reason. If the selected Backend's CLI is unavailable, installation
still finishes, skips reading/requesting/verifying a Manager token in either
Auth mode, and repeats the incomplete-vault warning in its final summary.
Launcher installation and Vault wiring alone do not make credentials ready.
Skipping the backend leaves `default_backend` as it is.
On a fresh Bitwarden install the starter refs file is `openai.env.refs` (it
used to be `bitwarden.refs`; hosts that have one keep using it). Useful flags:

| flag | |
|---|---|
| `--user NAME` | the service account to run agents as; defaults to you (writes `service_user` in defaults.conf when explicit) |
| `--no-link` | skip the default `~/.local/bin` symlink |
| `--no-va` | skip the short `va` alias (default is to install it) |
| `--no-auto-harness` | skip Harness discovery (`update --sync-harnesses`): detect no agent CLI and write no live harness |
| `--no-setup` | skip interactive vault backend questions |
| `--backend NAME` | `onepassword`, `bitwarden`, `pass`, `sops`, or `skip`. Runs `setup NAME --wire-only` (also under `--no-setup`); `skip` writes nothing about the backend |
| `--auth-mode MODE` | `file` (token on disk) or `prompt` (paste each launch). A fresh install records `file`; a re-install without it keeps the current mode |
| `--op-token-file PATH` | OP_SERVICE_ACCOUNT_TOKEN from this file (not argv), verified then stored in `op.env`; ignored when `--auth-mode prompt` |
| `--bws-token-file PATH` | BWS_ACCESS_TOKEN from this file, verified then stored in `bws.env`; ignored when `--auth-mode prompt` |
| `--op-env FILE` | token source: an existing env file whose `OP_SERVICE_ACCOUNT_TOKEN` is verified and stored in `<config>/op.env`, the only file the launcher reads (with `--backend onepassword`) |
| `--workdir DIR` | working directory; defaults to that account's home |
| `--links a,b,c` | also create `a-conductor`, `b-conductor`, … symlinks |
| `--allow-user NAME` | write a sudoers rule letting NAME launch any harness |
| `--link-user NAME` | symlink into NAME's `~/.local/bin`, so the command is on their PATH |
| `--force` | replace a pre-existing path that is not our symlink |
| `--dry-run` | print what it would do |

If a symlink path is already taken by something that is not ours, it stops
rather than replacing it. A box that already has launchers of its own using
those names keeps them unless you pass `--force`.

**If `vaulted-agent` comes back "command not found" afterwards**, `/usr/local/bin`
is not on your PATH - which is common enough to be worth expecting. Either
re-run with `--link-user <you>`, or link it yourself:

```bash
mkdir -p ~/.local/bin && ln -s /usr/local/bin/vaulted-agent ~/.local/bin/vaulted-agent
```

The link can live in any directory on your PATH. The sudo re-exec always
rebuilds the path as `/usr/local/bin/vaulted-agent`, so your sudoers rule
matches either way.

`install.sh` warns when it can prove the command is unreachable, but it cannot
prove the opposite: `$PATH` under sudo is root's `secure_path`, and `su -l`
synthesizes one from `/etc/login.defs`. Both routinely contain `/usr/local/bin`
when your interactive shell does not. So it also prints `command -v
vaulted-agent` for you to run in your own shell, where the answer is real.

That is enough to run it as the service account:

```console
$ sudo -u agent vaulted-agent            # lists the configured harnesses
$ sudo -u agent vaulted-agent claude
```

Or choose one interactively:

```console
$ vaulted-agent pick

   1) claude           claude --permission-mode auto           full.env.tpl
   2) claude-ro        claude --permission-mode auto           readonly.env.tpl
   3) codex            codex -s danger-full-access             limited.env.tpl
   4) grok             grok                                    readonly.env.tpl

harness [1-4, q to quit]: 2
```

Picking resolves to a concrete harness and then re-execs as though you had
typed `vaulted-agent claude-ro`, so per-harness sudoers rules still apply and
you are never authorized for more by choosing from a menu. `pick` is reserved
unless a harness of that name genuinely exists.

### Letting people launch without a password prompt

Two ways, and the choice is really about how precisely you need to authorize.

**If everyone who can launch an agent may launch every harness**, one rule is
enough:

```sudoers
# /etc/sudoers.d/vaulted-agent
alice ALL=(agent) NOPASSWD: /usr/local/bin/vaulted-agent
```

Then `vaulted-agent claude` and `vaulted-agent codex` both work, and adding a
harness needs no sudoers change. Note what this grants: *any* harness,
including ones added later.

**If different people get different harnesses**, install a symlink per harness
and name each path:

```bash
sudo ln -s /usr/local/bin/vaulted-agent /usr/local/bin/claude-conductor
sudo ln -s /usr/local/bin/vaulted-agent /usr/local/bin/codex-conductor
sudo ln -s /usr/local/bin/vaulted-agent /usr/local/bin/grok-conductor
```

```sudoers
alice ALL=(agent) NOPASSWD: /usr/local/bin/claude-conductor
alice ALL=(agent) NOPASSWD: /usr/local/bin/codex-conductor
bob   ALL=(agent) NOPASSWD: /usr/local/bin/grok-conductor
```

Invoked through a link the link name is authoritative and `-H` is refused, so
Bob cannot reach Alice's harnesses. This is the form to prefer, because it
needs no argument matching: each rule is a plain path.

You *can* authorize the positional form per harness instead, and the launcher
refuses `vaulted-agent grok -H claude` specifically so that this holds:

```sudoers
bob ALL=(agent) NOPASSWD: /usr/local/bin/vaulted-agent grok
bob ALL=(agent) NOPASSWD: /usr/local/bin/vaulted-agent grok *
```

Both lines are needed, since the first matches only the bare invocation. Two
rules with a wildcard is more to get right than one path, which is why the
symlinks stay the recommendation for this case.

Every rule above names this launcher because that is the command the re-exec
hands to sudo. It matters that nothing is prefixed to it: an earlier version put
`env KEY=val …` in front, so the command sudo matched was `/usr/bin/env` and a
rule naming the launcher never matched at all. It looked like it worked, because
the people testing it already held blanket sudo. If you are carrying such a rule
forward from before v0.4.3, check it actually matches — `sudo -l -U alice`.

### `run` and delegation

`run` takes its command from the caller rather than from a `command =` line that
root wrote, so it is the one subcommand that turns this launcher into a general
executor. Granting someone `vaulted-agent` for one harness would otherwise also
grant them `run -- /bin/sh` as the service account.

So `run` is **disabled whenever `service_user` is set**, which is the signal that
the launcher is delegated. On a single-operator machine with no service account
it is unchanged, since there it grants nothing the caller did not already have.
To restore it deliberately:

```conf
# /etc/vaulted-agent/defaults.conf
allow_run = yes
```

For the same reason `VAULTED_AGENT_CONFIG_DIR` is **not** carried across the hop.
A caller-chosen config directory would let anyone entitled to one harness supply
their own harness file — and a harness file names its own `command =`. The
elevated side always reads the machine config directory. Point
`VAULTED_AGENT_CONFIG_DIR` at a test tree and it still works exactly as before
when no elevation happens.

Finally, resist giving the service account broad sudo. It is the account your
agent runs as, and `agent ALL=(ALL) NOPASSWD: ALL` makes every manifest
boundary above it decorative — and turns each of the paragraphs above from a
hardening measure into the only thing standing between a harness grant and root.

Maintainers: cut a release with `scripts/release.sh release vX.Y.Z` from a
clean `main`. It opens and merges the version-bump PR, tags, and refreshes the
hosted installer. The `curl … | bash` one-liner serves `install-remote.sh` from
this repo; the script will not refresh the hosted copy until the GitHub assets
exist. See
[docs/hosting-the-installer.md](docs/hosting-the-installer.md).

## Updating

`va update` installs the requested release, then uses that release's automatic defaults
(shared with the installer) to add missing Harnesses for detected agents (including Muse). Existing
profiles are preserved, including custom commands and Manifest choices. The
updater does not run `install.sh`, resolve vault secrets, or rewrite defaults,
token files, or existing Manifests.

When all existing Harnesses agree on a Backend and Manifest, new Harnesses use
that pair. If they disagree, cannot be read, or none exist, new Harnesses start
with `plainfile` and a verified empty `empty.env`; output tells you to configure
their Backend and Manifest. Existing nonempty `empty.env` files are refused as
starters. Agent-specific aliases and permission settings from other profiles
are not copied. New Harnesses use the installer’s default command and caller directory.

Root-owned machine configuration triggers a sudo retry. Discovery searches as
the configured Service user (or the invoking user under sudo): that account's
`PATH`, local binary directories, existing Harness `bin` directories and the
system directories. A CLI found only for the invoking account is reported with
the remedy and no Harness is written for it. Custom config directories
must be writable by the caller; their paths are not forwarded through sudo.

`va update --sync-harnesses` adds missing Harnesses without downloading or
replacing the binary. `--check` and `--dry-run` leave installed files and
configuration unchanged. Downgrading to a release without Harness sync support
preserves configuration and reports that sync was skipped.

**First upgrade from v0.4.23 or earlier:** the old updater only replaces the
binary. Once the new binary is installed, run `va update --sync-harnesses`
(or `va update` again) to add missing profiles. Subsequent updates handle both
steps in one command.

## Uninstall

Remove it the same way you run agents - uninstall lives **in the installed
binary**, so you do not need the git tree (works after a `curl | bash` install):

```bash
sudo vaulted-agent uninstall              # interactive; keeps config
sudo vaulted-agent uninstall --purge      # also remove config
sudo vaulted-agent uninstall --dry-run    # show the plan only
sudo vaulted-agent uninstall --yes        # no prompts (scripts/cron)
# short alias:
sudo va uninstall --purge
```

It prompts when a terminal is present, lists the exact paths it would remove,
and asks once more before deleting. A symlink is only removed when it resolves
to this launcher; anything else at those paths is left alone (“not ours”).

Config is kept without `--purge`, since harness files are usually hand-written.
**Backend credentials are never removed** - `op.env`, `bws.env` and `age.key`
may be shared with other tooling. Delete those yourself if you want them gone.
`--purge` removes everything else in the config directory, and the directory
itself only when none of those files is in it. A removal that fails is
reported, the rest still run, and the command exits non-zero.

Add `--link-user NAME` to also remove that user's `~/.local/bin` symlink; the
user who invoked sudo is checked automatically.

From a checkout, `sudo ./install.sh --uninstall …` runs the same code: the
installed launcher's `uninstall` when there is one, otherwise the binary an
install from that checkout would use.

## Configuration

One file per harness in `harnesses.d/`, named for the harness. `claude.conf`
is what `claude-conductor` launches:

```ini
# /etc/vaulted-agent/harnesses.d/claude.conf
bin      = $HOME/.local/bin
manifest = full.env.tpl
labels   = yes
command  = claude --permission-mode auto
```

| key        | meaning                                                            |
|------------|--------------------------------------------------------------------|
| `backend`  | `onepassword`, `bitwarden`, `sops`, `pass`, or `plainfile`          |
| `manifest` | the secrets to load. **This is the blast radius.**                  |
| `bin`      | prepended to `PATH` before exec; `$HOME` expands                    |
| `workdir`  | agent cwd: `caller` (or unset) → your shell’s directory (needed for `--resume` / project sessions); or an absolute/`$HOME` path |
| `labels`   | map non-UUID `--resume`/`--session-id` values to a stable UUIDv5    |
| `keep`     | extra variables surviving the environment scrub, comma separated    |
| `alias`    | repeatable: `TARGET = SOURCE` — copy an injected secret onto another name in this harness's child env only (fail closed if SOURCE missing; see issue #66) |
| `env`      | repeatable: `NAME = value` — non-secret child env (not vault material; e.g. temporary `KIMI_CODE_LEGACY_FLAG` on kimi.conf, issue #70) |
| `command`  | the command line, split on whitespace                               |
| `arg`      | one further argument, verbatim. Repeatable, and the only way to pass one containing a space |

See [Resume sessions](#resume-sessions) above for `va claude|codex|grok|kimi|agy|muse`
resume examples. Native CLIs still differ without `va`: Claude/Grok use
`--resume`; Codex uses the `resume` subcommand; Kimi Code uses `--continue` /
`--session` (and accepts `--resume` as an alias). AGY keeps its native
`--continue` / `-c` and `--conversation <id>` arguments unchanged under `va`.

Whitespace around the key, the `=`, and the value is ignored, so align them
however you like. Your own arguments are appended after the configured ones.

Manifests say what each harness may reach. **1Password** (`op://` refs):

```
APP_DB_HOST=op://AgentVault/app-database/hostname
APP_DB_USER=op://AgentVault/app-database/mysql/username
APP_DB_PASS=op://AgentVault/app-database/mysql/password
GH_TOKEN=op://AgentVault/github/fine-grained-token
```

**Bitwarden** (UUID / `name:` / `project:`; see [Bitwarden Secrets Manager](#bitwarden-secrets-manager)):

```
OPENAI_API_KEY=name:openai-api-key
GH_TOKEN=project:tools/github-token
```

A refs manifest holds references, never values, so it is safe to commit and
safe to leave world-readable. Adding a secret is one line plus a vault entry;
the next launch has it. Syntax is checked before resolve
(`va secrets validate`, `va doctor`, every launch).

The same agent can appear more than once: `claude.conf` and `claude-ro.conf`
run the identical command against different manifests. Separate files and
separate symlinks are what let the sudoers file distinguish who may launch it
with credentials that can change production and who gets the read-only set.

**Why this format.** Config is *parsed*, never sourced. That is the whole of
the safety argument, and it would hold just as well for JSON or a
whitespace-aligned table. Sourcing is what would be unsafe - it turns the
config file into arbitrary shell executed as the account holding the vault
token - and it is what most shell projects do.

Given that, the choice among safe formats is about editing failure modes, and
drop-in `key = value` files win on three:

- A structured format (JSON, YAML, TOML) needs a parser. In bash that means
  shelling out to `python3` or `jq` in the launch path, then getting values
  back into the shell without `eval`. It is doable, but adding an interpreter
  to the critical path of a credential launcher is a poor trade for syntax.
  JSON also has no comments, and the config deserves them.
- An aligned table makes column position load-bearing. Someone tidying the
  alignment can shift a field, and a value can never contain a space.
- Drop-in files make adding a harness a new file rather than an edit to a
  shared one, which is how `sudoers.d` and `systemd` units already work, and
  they map one-to-one onto the symlink and the sudoers line.

So: yes, the spacing in the examples is purely cosmetic, and no, the
free-form-ness was never what made it safe.

### Manifests nothing launches from

A machine usually reads more manifests than it launches from: a refs file that
systemd units, a deploy script, or a status page resolve for themselves. No
harness names it, so `va secrets validate` — the check you run after touching
the vault — never looked at it, and reported every harness green while the
units reading that file were down. That is what happened on 2026-09-03: a
deleted vault item took four units out for six hours, and the documented gate
said everything was fine.

Record those files, repeatably, and validate covers them:

```conf
# /etc/vaulted-agent/defaults.conf
extra_manifest = /srv/orchestration/env.tpl
extra_manifest = /etc/other/refs.env = plainfile
```

A relative path resolves against the manifest directory; the backend defaults
to `default_backend` and may be named per entry. `va secrets validate` then
names every file it checked, pass or fail, and exits non-zero on any reference
it could not resolve — so it is usable from a timer:

```
claude (/etc/vaulted-agent/manifests/full.env.tpl): ok (252 variable(s) resolved)
/srv/orchestration/env.tpl: FAIL (…)
    CLOUD_BEAVER_DB_ADMIN_PASSWORD
      op://Orchestrator/db-admin/password
```

An extra manifest is validated and nothing else. It has no command, does not
appear in `va` or `va pick`, and cannot be launched — see
[ADR-0006](docs/adr/0006-validate-every-manifest-the-machine-reads.md). A
recorded path that is missing, or a line that cannot be parsed, is a failure
rather than a skip: an operator who lists a file believes it is being checked.

This covers references in *manifests*. A script that calls `op read` directly
is outside any manifest and outside this check.

## Backends

Set per harness with `backend =`, or set machine default `default_backend` in
`/etc/vaulted-agent/defaults.conf` (install `--backend`, or edit the file).

| backend | manifest is | on-disk credential | resolves |
|---|---|---|---|
| `onepassword` | `VAR=op://vault/item/field` | `op.env` (`OP_SERVICE_ACCOUNT_TOKEN`) when `auth_mode=file` | whole file, one `op inject` |
| `bitwarden` | `VAR=<uuid\|uuid:…\|name:KEY\|project:P/KEY>` (optional trailing `# uuid:…`) | `bws.env` (`BWS_ACCESS_TOKEN`) when `auth_mode=file` | one `bws secret get` per line (names resolved via `bws secret list`) |
| `pass` | `VAR=store/entry/path` | the service account's GPG key | one `pass show` per line |
| `sops` | a sops-encrypted dotenv | `age.key` | whole file, one `sops --decrypt` |
| `plainfile` | a plain dotenv | the manifest itself | nothing to resolve |

### Auth mode (`file` vs `prompt`)

Machine-wide default lives in `/etc/vaulted-agent/defaults.conf`
(`auth_mode = file|prompt`). This controls **where the vault manager token
comes from**, not where resolved secrets are stored (those are never written).

| mode | Token provision | On disk |
|---|---|---|
| `file` | Read from dotenv at launch | 1Password: `/etc/vaulted-agent/op.env` (`OP_SERVICE_ACCOUNT_TOKEN=…`). Bitwarden: `/etc/vaulted-agent/bws.env` (`BWS_ACCESS_TOKEN=…`). Mode `0640`, root + service-user group. |
| `prompt` | Paste on a TTY each launch (or inherit if already exported) | **Nothing** written by the launcher. |

Set at install (interactive question, or `--auth-mode`), or later:

```bash
vaulted-agent auth-mode              # interactive (TTY) or print current
vaulted-agent auth-mode prompt       # nothing on disk
vaulted-agent auth-mode file         # use op.env / bws.env
va -p claude                         # force prompt for this launch only
```

**How the token is chosen on a single launch** (first match wins for “prompt
this launch”). The same order applies to every command that loads a manager
token - `secrets validate|list|get`, `refresh`, `setup`, `run`, `pick` - and
`-p` / `--prompt-auth` before the command name reaches each of them:

1. `-p` / `--prompt-auth`  
2. `VAULTED_AGENT_PROMPT_AUTH=1`  
3. `VAULTED_AGENT_AUTH_MODE=prompt|file`  
4. `defaults.conf` `auth_mode`  
5. built-in default `file`  

Within a launch, if the token is already in the environment, that wins over
file and prompt. If `auth_mode=file` but the file is **missing** and a TTY
exists, the launcher offers a one-shot “this launch only” paste. If the file is
**present but unreadable** (typical when it is `root:service_user` mode `0640`
and this process is not that user), the launcher **fails closed** with a message
that names the effective user and points at `service_user` - it does not pretend
the file is missing or invite you to paste a vault service-account token.

| Failure on launch, `refresh` or `secrets validate` | Meaning and remedy |
|---|---|
| `BWS_ACCESS_TOKEN` / `OP_SERVICE_ACCOUNT_TOKEN … rejected by the vault` | The vault rejected the Manager token (Bitwarden `invalid_client`, or an explicit HTTP 401 / Unauthorized response). The message names the actual source and keeps the backend's one-line error without backtrace boilerplate. For a file, rotate with `printf %s "$TOKEN" \| sudo vaulted-agent setup <backend> --set-token`; for an export, unset the named variable or export a working token; for a paste, paste a working token next invocation. |

These rejections fail closed without retrying or writing a token file. Other
backend failures keep their existing messages; `doctor` stays offline.

**`va setup` and the token file.** On a TTY, setup first asks how vault manager
tokens should be supplied (same menu as install / `auth-mode`):

```text
How should vault tokens be supplied at launch?
  1) file    — store once in op.env / bws.env (no prompt each run)
  2) prompt  — paste token each launch; nothing stored on disk
```

That choice is written to `defaults.conf` before backend work. Non-interactive
setup leaves the existing `auth_mode` alone.

**Token capture.** When `auth_mode=file`, there is no token file yet and none is
exported, setup obtains the token itself rather than leaving you to hand-edit
`op.env` / `bws.env`. On a TTY it prints the vault console URL (it never opens a
browser - setup runs under `sudo` on servers) and reads the paste with echo off;
an empty paste skips with a "write it later" note. The paste is shape-checked
first, so a master password or a login API key is caught before it reaches the
vault, and then **verified live** (`bws secret list` / `op whoami`) - an invalid
token never lands on disk. A rejected paste is re-prompted once.

Without a terminal, pipe it under `--set-token`:

```bash
printf %s "$TOKEN" | sudo vaulted-agent setup bitwarden --set-token
printf %s "$TOKEN" | sudo vaulted-agent setup onepassword --set-token
```

`--set-token` is also how you **rotate**: stdin outranks an exported token, so a
rotation cannot silently re-store the stale value that is still in your shell. A
leading `BWS_ACCESS_TOKEN=` / `OP_SERVICE_ACCOUNT_TOKEN=` is stripped, so a line
copied out of a token file works; embedded newlines, a stray `=`, and empty
input are refused rather than stored. The piped value is **not** shape-checked -
a pipe is deliberate, and the live verify is the authority on whether the token
works. Verification failure exits non-zero with nothing written. Running
`--set-token` with stdin still attached to a terminal is an error, not a wait:
it tells you to pipe it, or to drop the flag and paste interactively.

A token that is already exported, or already in the token file, goes through
capture too: it is **verified live** before setup keeps it, and stored again
under `auth_mode=file` (identical bytes are not rewritten; mode and group are
repaired). A rejected one fails setup with nothing written, and a rejected token
file is left as it is - rotate it with `--set-token`. Verifying needs `op` /
`bws` on PATH even when a token is already present.

Capture never fires for a token file that exists but **cannot be read** - that is
a permissions fault, and overwriting it would clobber a working credential and
hide the fault. It never runs on the launch path either: stdin there belongs to
the agent.

Then, for the vault backend: 1Password setup writes `op.env` and Bitwarden
writes `bws.env` **only when** `auth_mode=file`. Under `auth_mode=prompt`,
setup uses the token only in-process for `bws secret list` / refs building,
then exits — nothing persisted. It prints:

```text
auth_mode=prompt — token not written to disk (good).
  To store it anyway: vaulted-agent auth-mode file, then re-run setup.
```

The split that matters is not which vendor, it is **reference versus payload**.

With `onepassword`, `bitwarden` and `pass`, the manifest names secrets it does
not contain. It is safe to commit, safe to leave world-readable, and reviewing
a change to it tells you exactly which credentials an agent gained or lost.
Rotation happens in the vault and the next launch picks it up.

With `sops` and `plainfile`, the manifest *is* the secrets. Per-harness
scoping then means maintaining a separate encrypted file per harness, and
rotation means re-encrypting and redeploying every one of them. `sops` at
least keeps them encrypted at rest and diffable in git; `plainfile` is a
0600 dotenv with none of the benefits this repo argues for, included so the
pattern can be demonstrated without signing up for anything. Do not reach for
it in production.

Per-key backends cost a round trip per variable, which is slower on a large
manifest. They buy something in return: a value containing a newline cannot
run over into the next variable, because each one is fetched and exported on
its own rather than parsed out of a shared document.

Adding a sixth backend is one `case` arm in `resolve`, which is also how you
would swap in `vault`, `chamber`, `aws-vault`, or `gopass`.

### Bitwarden Secrets Manager

The `bitwarden` backend is **Secrets Manager** (`bws`), not the personal vault
CLI (`bw`).

| | |
|---|---|
| Credential | `BWS_ACCESS_TOKEN` - a **Machine Account access token** (Machine Accounts → Access Tokens) |
| Not valid | personal vault master password, login API key, session tokens |
| On disk (`auth_mode=file`) | `/etc/vaulted-agent/bws.env` → `BWS_ACCESS_TOKEN=…` (`0640`) |
| On disk (`auth_mode=prompt`) | none - paste each launch |

Wrong token types fail with errors such as “Doesn't contain a decryption key.”

**Reference forms** in a refs manifest (no secret values in the file):

| Form | Example |
|---|---|
| UUID | `OPENAI_API_KEY=6a1c0e94-…` |
| `uuid:` | `OPENAI_API_KEY=uuid:6a1c0e94-…` |
| `name:` | `OPENAI_API_KEY=name:openai-api-key` |
| `project:/` | `OPENAI_API_KEY=project:tools/openai-api-key` |

Names and project-qualified references share one `bws secret list` per manifest
resolution. UUID-only and empty manifests need no listing. Lookup metadata is
kept only for that resolution; each launch fetches current vault state and still
runs one `bws secret get` per mapping. No lookup data or secret values are cached
between launches. Prefer `vaulted-agent secrets list` / `vaulted-agent setup`
over raw `bws` so auth matches launches.

**Refs file (what setup / refresh write).** After listing secrets, setup (or
`va refresh`) can write a **refs file** under `/etc/vaulted-agent/manifests/`
(default name `openai.env.refs`). That is only a filename for lines like
`OPENAI_API_KEY=name:…` - not a secret, not the access token. When harnesses
on `bitwarden` already name a refs file, setup and refresh use that one instead.
Setup points every day-one harness at it; point another harness at it with
`backend = bitwarden` and `manifest = openai.env.refs`, or:

```bash
va run -m openai.env.refs --backend bitwarden -- your-command
```

When you **add** secrets in Secrets Manager later (same process as setup’s
refs builder, on an existing file):

```bash
va refresh openai.env.refs              # merge: show what’s new, append picks
va refresh openai.env.refs --all        # append every not-yet-mapped secret
va refresh openai.env.refs --replace --all   # rewrite file from scratch
va refresh openai.env.refs --prune           # also fix mappings that resolve to nothing
```

**Renaming** a secret is the case merge alone cannot finish. Lines `setup` and
`refresh` generate record which secret they came from, as a trailing comment:

```
ASSEMBLY_AI_API_KEY=name:ASSEMBLY_AI_API_KEY # uuid:ea6db86f-e103-4153-a71e-b4b100c30b65
```

With that recording present, a rename is reported as a **rename** and repaired:
`refresh` rewrites the reference on that one line and **keeps the variable
name**, so an agent — or a harness `alias =` — reading `ASSEMBLY_API_KEY` keeps
working. The recording is metadata; it is stripped before the reference is
resolved, and it never carries secret material.

Without a recording — any line written before this existed, or one you pinned by
hand — the old mapping stays behind as a **dangling ref** that fails every launch
through that manifest. `refresh` never backfills recordings onto lines already on
disk, so those keep exactly their old behaviour.

Either way `refresh` reports what it found on every run and changes the file only
under `--prune` (or an interactive `[y/N]`, defaulting to no). The edit is
surgical — comments, blank lines, ordering, and UUID-form refs all survive, which
`--replace` cannot promise. Changed lines print verbatim, and there is no backup
file, so keep the scrollback.

Rotating a secret’s **value** in SM needs no refresh - the next launch fetches
it live. Placeholder values (`REPLACE_…`, all-zero UUIDs, …) are rejected by
`secrets validate`, `doctor`, and every launch before talking to the vault.

## The gate: agents use keys and never hold them

```bash
sudo vaulted-agent setup gate     # says what it will change, asks, then tests itself
va claude                         # as before
sudo vaulted-agent setup gate --off
```

Without a gate, the agent's account can read every key it was given, and the
vault token too. With it, a third account (`va-gate`) owns the token files and
holds the keys. Each launch starts one gate, which gives the agent
**stand-ins**: values that look like the keys and work only through the gate,
which puts the real key in on the way to the service it belongs to. The gate
ends with its agent. There is no daemon.

The agent reaches bound services through an HTTPS proxy the launcher points it
at (`HTTPS_PROXY` and the CA variables in its environment), where the gate swaps
the stand-in for the real key. A client that honors those — `curl`, `git`,
`requests`, `httpx`, `boto3`, Node — works with no change. One that ignores them
sends the stand-in straight to the service, and the call fails closed: the
stand-in is not a key, so the request fails and nothing leaks. Python `aiohttp`
is the known case that ignores the environment unless the code passes
`ClientSession(trust_env=True)`; AGENTS.md tells the agent to honor the proxy or
route the call through a client that does.

`setup gate` creates the account, adds one narrow sudo rule
(`AGENT ALL=(va-gate) NOPASSWD: /usr/local/bin/vaulted-agent gate serve *`),
closes the files that hold keys, writes a commented `gate.conf` and sets
`gate_user` in `defaults.conf`. It then launches a small program with a planted
key and reports whether the key could be used and could not be read. Run it
again at any time: it repairs what has drifted and changes nothing else.

**Where a key may go.** Well-known variables (`OPENAI_API_KEY`, `GITHUB_TOKEN`,
...) and database URLs that carry their own password need no configuration.
Name the rest in `/etc/vaulted-agent/gate.conf`:

```ini
bind = CORP_API_KEY = https://api.example.com
bind = DB_PASSWORD = postgres://app@db.internal:5432/app?sslmode=verify-full
bind = CHAT_TOKEN = https://api.chat.example path:/bot
open = AWS_REGION
```

A key goes into the usual login headers. Words after the address name another
place, and there may be several:

| After the address | The key goes |
|---|---|
| `header:NAME` | into that header |
| `query:NAME` | into that parameter: `?NAME=KEY` |
| `path:/TEXT` | into the path, right after exactly `/TEXT` and up to the next `/`. With `path:/bot`, `/botKEY/send` works; for `/hook/KEY` write `path:/hook/` |

A web address with a secret inside needs no line either: a Slack, Discord or
Teams webhook, a Sentry DSN, `https://user:password@host/?token=...`. The agent
gets the same address with stand-ins in the secret parts. Short words, numbers
and version names in it count as not secret, and the launch names those that stay
readable beside a hidden part. If one is a secret after all
(`https://app:PASSWORD@host/hook/letmein`), name the text before it:

```ini
bind = HOOK_URL = https://host path:/hook/
```

The same line without `path:` says that you have looked. An address with
nothing secret-looking in it is given to the agent as it is, and the launch says
so.

**Private keys that sign web tokens.** The key file of a Google service account
(its JSON in any variable, or the file's path in
`GOOGLE_APPLICATION_CREDENTIALS`) and a GitHub App's key
(`GITHUB_APP_PRIVATE_KEY`, or any variable with
`bind = NAME = https://api.github.com`) stay with the gate too. The agent gets a
private key of its own, in the same form. The gate signs again what a program
signs with it, and the access token that Google or GitHub answers with becomes a
stand-in as well. A key file named by its path must be readable by the gate's
account only. Not possible: Google's ID tokens, and Google libraries that use
gRPC, because the gate does not speak HTTP/2 (many have a REST option).

`va doctor` lists each variable and where its key may go, Harness by Harness:
the answer to "what can this agent reach?". For Manifests your account cannot
read, `sudo vaulted-agent secrets which` gives the same. A key with no known
service gets a stand-in that works nowhere, and the launch says so.

A Refs file may stay closed to other accounts, and `setup gate` lets the gate's
group read it. An agent cannot choose a closed file with `-m`, because it may
hold keys. A plain value in a closed file counts as a possible secret unless
`open =` names it.

A PostgreSQL user on RDS or Aurora that logs in with IAM has no password. Bind
the AWS secret with the region, and the gate makes a login token for each
connection. The agent finds the database under `PGHOST`, `PGPORT` and so on:

```ini
bind = AWS_SECRET_ACCESS_KEY = postgres://app@db1.x.eu-west-1.rds.amazonaws.com:5432/app?iam=eu-west-1
ca = /etc/vaulted-agent/rds.pem for *.rds.amazonaws.com
```

**One server reached by two addresses.** A short or md5 database password is
refused on its own binding whatever a login may read, because SQL reaches the
stored form by paths the gate cannot see. When the same server is reached by
addresses that no name shows together — a tunnel, a pooler on another machine, a
container's address beside its published port — say so, and that refusal extends
to every login there, so a long-password superuser at one address cannot read the
weak one's stored form:

```ini
same = db.internal tunnel.local
```

The gate does not guess this: from the outside a second address is as likely a
replica or another server, and only you know it is the same one.

**Private certificate authorities.** Whoever runs a CA that the gate trusts could
pose as any service that CA counts for, and collect its key. So say how far it goes:

| Line in `gate.conf` | Counts for |
|---|---|
| `ca = PATH for db.internal, *.corp.example` | those hosts, when the gate connects. The agent's own programs do not trust it, because a file of roots cannot be limited to some hosts |
| `ca = PATH` | every host except the public services the gate knows by itself (`api.openai.com`, `github.com`, `*.amazonaws.com`, ...) |
| `ca = PATH for *` | every host. Needed behind a company proxy that opens TLS |

The file must be unwritable by the agent's account, like `gate.conf`.

**Which account agents run as.** It must not be able to become root without a
password, so passwordless `sudo` and the `docker`, `lxd`, `libvirt` and `disk`
groups are refused, at set-up and at each launch. Your own account with
password-protected `sudo` is accepted, with one thing to know: an agent running
as you could wait for you to type that password. Do not type it in the agent's
terminal, or give agents an account of their own, which rules this out:

```bash
sudo vaulted-agent setup gate --agent-user va-agent   # created if missing
```

**Commands that need the vault token** run as root now, because your account
can no longer read it: `sudo vaulted-agent secrets validate`, `refresh`,
`secrets which`, `setup <backend> --set-token`, and `edit-manifest` for a file
that holds keys. Run without `sudo`, they print the exact command.
`sudo -u va-gate -H vaulted-agent secrets validate` checks as the gate itself.
That matters for `pass`, whose store and GPG key must be in the gate account's
home.

**Calls that hand out keys** are refused at the services the gate knows, such as
creating a token or reading stored variables, also through GraphQL. For AWS the
list is made from Amazon's own descriptions of its services, so it also covers calls
such as `ec2 create-key-pair` and `apigateway create-api-key`. Calls that list or
describe things are answered unless a secret is really among them, for example the
password of an Amplify app or the shared key of a VPN. For services that are newer
than the list, an AWS reply is cut off where a `SecretAccessKey` or a session,
access, refresh or bearer token begins. Objects in S3 are left alone.
For Google, GitHub and some 35 other services the list was made from their own
descriptions and official packages. It also covers calls that put a login of the
agent's own on the account, such as adding an SSH key, and batch calls whose parts the
gate does not read. So a few commands do not work: `vercel env pull`,
`doctl databases`, and the `gcloud compute` commands that use Google's `/batch`.
At GitHub, GitLab, Slack, Stripe and others whose keys begin in a known way (`ghs_`,
`xoxb-`), a JSON reply is also held back if a field in it holds a new one.
`allow_key_making = HOST` lets all of these through.

**PostgreSQL passwords must be long and random, or `open`.** The server keeps a form
of each password. A short password can be guessed from it, and one stored as md5
logs in as it is. SQL reaches that form in ways the gate cannot see (a view, a
function, a table with a copy), so the gate cannot prove that an agent does not get
it. It therefore refuses every login whose password has fewer than 16 characters or
is stored as md5, whatever the user may read, and the launch says so. It also refuses
the other logins of the launch at that server, as one of them could read it. The same
server means the same address after resolving names, whatever the port, and all
addresses of this machine are one. So a throwaway database on `localhost` closes
the tunnel to production on the next port, until its password is long or `open`. There
are two ways out:

- Give the user a random password of 16 characters or more, with
  `password_encryption = 'scram-sha-256'`. With PgBouncer in front, set its
  `auth_type = scram-sha-256` as well: under `md5` the gate cannot tell the two apart.
- If the password is no secret, as with `postgres/postgres` on your own machine, add
  `open = PGPASSWORD` to `gate.conf`. The agent then gets it as it is and connects
  directly, with `PGHOST` and so on filled in from the `bind =` line if there is one.

The gate does not notice one server behind two addresses: a tunnel, a container's own
address beside its published port, a pooler on another machine, a replica. Nor does it
notice a long password stored as md5 while its own address is down. A login that is let
in could then read the stored form of a short or md5 one. With a long random password
under `scram-sha-256` for every database login the agent uses, that form is of no use.

Whatever looks like a stored password (`md5` and 32 hex digits, or a SCRAM verifier)
is also masked in every reply. If your own tables hold such text, it reads as stars,
in a dump too.

A PostgreSQL **replication** connection (`pg_basebackup`, a replica, change data
capture) is refused whatever the password, because it can copy the whole server.
Run those without the gate.

The gate refuses every MySQL or MariaDB password of fewer than 16 characters that it
holds, whatever the login may read, and says so at launch. While it holds one, it also
refuses the other MySQL and MariaDB logins to the same server, because they could read
the stored form. The same server means the same address after resolving names, whatever
the port.

**What it does not do.** It stops theft, not misuse: while it runs, an agent can
ask a service for anything its key allows. Every process of the agent's account
can start a session for any Harness on the machine, and can use the stand-ins and
the ssh socket of any session that is running. So a Harness with fewer keys does
not hold back an agent while another one runs under the same account. A job that outlives its
agent (`nohup`) loses its keys when the agent ends. With `auth_mode = prompt`
the token passes through a process of the agent's account, before the agent
starts. A key exported in your shell's start-up files is outside all of this.
The design is in [docs/adr/0007-the-gate.md](docs/adr/0007-the-gate.md).

## Seven, actually

**7. Exported shell functions survive a variable scrub.** Removing every
exported variable not on an allowlist looks like it produces a clean
environment. It does not. Bash carries exported functions in the environment
as `BASH_FUNC_name%%=() { ... }` and rebuilds them in the child, and they are
invisible to `compgen -e`, so a loop over exported *variables* never sees
them and `unset NAME` would not remove them anyway:

```console
$ vaulted-agent claude          # before the fix
BASH_FUNC_which%%   BASH_FUNC_module%%   BASH_FUNC_scl%%   BASH_FUNC_ml%%
```

Harmless-looking, and on most systems those come from `/etc/profile.d`. But
the mechanism is the point: a caller can export a function named `git`,
`curl`, or `ssh`, and the agent calls it instead of the binary it meant to
run. The fix is a second pass with `declare -Fx` and `unset -f`.

This one is easy to miss if you only inspect `compgen -e` or a success banner:
inspect what the agent process actually received (`/proc/<pid>/environ`, or a
one-shot harness that prints env) after a scrub.

## Dependencies

**Runtime** is a single Rust binary (`vaulted-agent` / `va`). Normal install
uses a GitHub release asset (or `VAULTED_AGENT_BIN`); source install needs
`cargo` once to build. Host tools by backend:

The Linux assets are statically linked against musl, so there is no minimum
glibc and no shared-library requirement — the same binary runs on RHEL/Rocky 9,
Debian, Ubuntu, and Alpine. See
[ADR 0001](docs/adr/0001-static-musl-linux-releases.md) for why, and before
changing it.

> Installed from a release up to v0.4.0 on a distro older than Ubuntu 24.04 and
> got `va: /lib64/libc.so.6: version 'GLIBC_2.39' not found (required by va)`?
> Those assets were glibc-linked and built on a newer runner, so `ld.so` refuses
> to load them. Re-run the installer at v0.4.1 or later, or build on the host
> (`cargo build --release --locked` then `sudo ./install.sh`). Nothing needs to
> change on the machine — installing glibc 2.39 under RHEL 9 is not a supported
> operation, and the binary does not actually use anything from it.

| feature | needs on PATH |
|---|---|
| `backend = bitwarden` | `bws` (JSON parsed in-process; no python3) |
| `backend = onepassword` | `op` |
| `backend = pass` | `pass` |
| `backend = sops` | `sops` |
| `labels = yes` | nothing extra (UUIDv5 in-process) |

`pick` is a numbered menu on `/dev/tty`, not `fzf`. See [MIGRATION.md](MIGRATION.md)
for Bash → Rust notes.

## Six things that are easy to get wrong

These are the bugs this launcher exists to not have. Each one was found in a
working implementation of this pattern.

**1. `<<<` writes your secrets to `/tmp`.** The natural way to walk the
resolved output is a here-string:

```bash
injected=$(op inject -i "$manifest")
while IFS= read -r line; do export "$line"; done <<< "$injected"   # DO NOT
```

Bash serves a here-string from a pipe only while it fits in the pipe buffer,
and spills to a `/tmp/sh-thd.XXXXXX` file above it. On Linux that threshold is
64 KiB, and the pipe optimisation only arrived in bash 5.1 - earlier versions
write the file unconditionally. So this code is correct until your manifest
grows, and then it silently writes every secret to disk. Check for yourself:

```console
$ bash -c 'readlink /proc/self/fd/0' <<< "small"
pipe:[112050729]
$ big=$(head -c 100000 /dev/zero | tr '\0' a)
$ bash -c 'readlink /proc/self/fd/0' <<< "$big"
/tmp/sh-thd.PJd9QD (deleted)
```

`vaulted-agent` walks the string with parameter expansion instead. It never
leaves memory, it keeps `op inject`'s exit status, and it runs in the current
shell so the exports survive.

**2. The vault token rides along into the agent.** Sourcing the token file
with `set -a` exports it, and `exec`ing the agent hands it over:

```bash
set -a; . op.env; set +a                         # exports OP_SERVICE_ACCOUNT_TOKEN
...
exec claude                                        # which now inherits it
```

The agent is now holding the credential that unlocks the whole vault, so it
can read every item, not just the ones in its manifest. Per-harness manifests
are decorative until you `unset OP_SERVICE_ACCOUNT_TOKEN` before the handoff.

**3. Injection only adds; you must also subtract.** A narrow manifest
constrains nothing if the process inherits a wide environment. `sudo` resets
the environment on the cross-user hop, which makes this look handled - but the
launcher also runs with no sudo hop at all: from cron as the service account,
from a service-account login shell, and above all when **one agent shells out
to another**, which is the whole point of running several. In that path the
child inherits the parent's full set and the manifest describes a boundary
that does not exist. `vaulted-agent` scrubs to an allowlist before injecting,
so the agent receives exactly its manifest plus `PASSTHROUGH_VARS`.

**4. `readlink -f "$0"` breaks per-path sudoers.** With symlink dispatch, the
reflex when re-execing under `sudo` is to resolve `$0` to the real script. Do
that and every invocation re-execs as `/usr/local/bin/vaulted-agent`, matching
none of the per-harness sudoers rules, and quietly requiring the caller to be
entitled to the launcher itself. Re-exec through the path that was *invoked*.

**5. `eval` mangles perfectly legal secrets.** Passwords contain `$`,
backticks, quotes and spaces. `eval "$line"` re-expands them, which corrupts
some values and executes others. `export "$line"` assigns the whole string as
`name=value` with no further expansion.

**6. Your comments come back through `op inject`.** The manifest is a template,
so comment lines survive substitution and land in the loop with everything
else. A documentation line like

```
#   KEY=op://<vault>/<item>/<field>
```

contains an `=`, and a skip test that only rejects blank lines will hand it to
`export`, which fails with `not a valid identifier` and takes the launch down
with it. Beware also that in bash, `[[ "$line" == [[:space:]]*"#"* ]]` does
*not* match a line that starts with `#` at column one. Trim the line first,
then test its first character.

## Non-interactive use

The same pattern works for a daemon that needs vault secrets, with one
difference: there is no process to inject into until systemd starts it, so the
resolved values have to land somewhere the unit can read.

Render them into a tmpfs under `RuntimeDirectory=`, never onto persistent
disk, and let the token stay in the `ExecStartPre` script rather than the
service environment:

```ini
[Service]
RuntimeDirectory=myservice
RuntimeDirectoryMode=0750
ExecStartPre=/usr/local/bin/render-env
EnvironmentFile=/run/myservice/env
```

`/run` is tmpfs, so the file is gone on reboot and never hits the block
device. It is a genuine step down in protection from the interactive case -
the values exist as a file, readable by that unit's user, for the lifetime of
the service. Prefer the launcher where you can.

## Prior art, and what this is not

Runtime secret injection is not new: `op run`, `sops exec-env`,
`vault agent`, `chamber exec`, and `aws-vault exec` all do a version of it,
and any of them drops into the `case` statement alongside the five here.

What is specific to this repo is treating **the agent as the unit of
authorization**. An AI agent holding a shell is not a normal program: it
improvises, it acts on text handed to it by other systems, and you may not
extend the same trust to every vendor's. This is a way to give several of them
credentials from one vault while writing down, per agent, exactly which
credentials those are.

## Provenance

Generalized from a production setup where agents from three vendors share one
vault, each carrying its own manifest.

Paths, account names, and vault layout in this repo deliberately differ from
that deployment. Adapt the examples rather than copying them as a working
configuration.

## License

MIT.
