# 0007: the gate - agents use keys and never hold them

Status: accepted. Applies when `gate_user` is set in `defaults.conf`.

## Context

Until now vaulted-agent kept secrets off the disk and gave them to the agent in
its environment. The agent's account, and anything running as it, could read
every one (`env`, `/proc/PID/environ`, the Manager token in `op.env`). The README
called this unavoidable, and privilege separation "the shape to build".

## Decision

A third account, the **gate account**, owns the token files, resolves the
Manifest and holds the keys in memory. The launcher starts one gate per launch
(`sudo -u GATE vaulted-agent gate serve HARNESS`), receives **stand-ins** and
loopback addresses, and execs the agent with those. The gate puts the key in at
the last step, towards the service it is bound to, and ends with the agent.

- **No daemon.** One session per launch, watched by pid. Nothing to supervise,
  and two agents never share a gate.
- **All or nothing.** With `gate_user` set there is no ungated Harness. One would
  need the Manager token readable by the agent's account, which gives away the
  rest.
- **Bound by destination.** A key works at the hosts named for it in `gate.conf`
  or in the built-in table, only in a header or login step that exists to carry
  a key. A key with no known service gets a stand-in that works nowhere, and
  the launch says so. It does not fall back to handing over the key.
- **A private CA vouches for its own hosts.** `ca = PATH for HOST` limits it. A
  plain `ca = PATH` never counts for hosts of the built-in table, or one leaked
  company CA could collect every key. Behind a proxy that opens TLS that is what
  the operator wants, and `for *` says so. The agent's bundle holds only the
  unlimited ones, because a bundle has no way to name hosts.
- **Own process for the key, small pure core for the rule.** `src/gate/proved.rs`
  decides where a key may go and masks replies. It has no I/O and is proved
  (proof/README.md).
- **Replies are scrubbed** of the key and its common encodings, because services
  echo requests. The scrubber undoes escapes (URL, JSON, HTML, UTF-16) as it
  reads, so a key is found with any of its characters escaped. Then it looks once
  more at text that was only broken up to print it: a line break with the white
  space around it counts as nothing, and so do up to two spaces, colons or dashes
  between hex digits (`base64`, `fold`, `od -An -tx1`, `openssl`). A mask also
  answers a guess, so only runs that carry 16 characters of a key's secret part
  are masked, or the whole of a shorter one. Database replies leave keys shorter
  than that alone: a query can repeat a word list, and the mask would show which
  word is the password, while a database does not repeat the password it was
  given.

## Invariants (additions to CONTEXT.md)

1. No key of a gated launch is ever in the agent account's environment, argv,
   files or memory. A Manager token typed at the prompt passes through the
   launcher before the agent exists, and nowhere else.
2. Everything that decides where a key goes (`defaults.conf`, `gate.conf`, the
   Harness, the Manifest, the `ca =` files) must be unwritable by the agent
   account. The gate checks this itself, each launch.
3. The gate sends a key only to a host that TLS has verified, or over loopback to
   a listener it knows not to be the agent's. Over a link that is not verified it
   will at most prove knowledge of a password (Postgres SCRAM, 4096 rounds or
   more, server signature checked), which does not hand it over.
4. An account that can become root or the gate account is refused as an agent.

## What this does not do

It stops theft, not misuse: an agent can still ask the service to do anything
the key allows, for as long as it runs. A service that returns the key
transformed (reversed, encrypted, escaped twice in different ways) is beyond
scrubbing. Logins the agent creates and stores itself are its own.

Of a key that is broken into pieces of fewer than 16 characters, these stay open:

- Anything but white space between the pieces: `=` at line ends
  (quoted-printable), `" + "`, comment signs, `0x5a, 0x71`, and the addresses at
  the start of each line of a hex dump. Pieces that carry 16 characters are masked
  there too, so of a dump with 16 bytes a line, the first and last line can stay.
- Blank lines between the pieces, and spaces between pieces that are not hex.
  Taking those as nothing would join ordinary words, and hold back the events of
  a stream until the next one.
- Hex with its bytes swapped (`od -x`).
- Keys shorter than 16 characters, and any 16 characters spread over more than
  4 KB.
- The start of a key in a live stream. If other text stands before the key on its
  line, the service breaks the key within the first 15 characters, and the
  stream pauses exactly at that line end, then those up to 15 characters reach the
  agent before the rest shows that they were a key. For a key of 16 to 20
  characters that is most of it. Waiting there instead would hold back every line
  of a live log. It cannot happen in a header, in a reply with a Content-Length,
  within one chunk or one message, or on a line that is nothing but the key: there
  the gate waits.

## Rejected

- **A shared daemon**: something to install, supervise and attack, and sessions
  would share stand-ins.
- **Same-account gate with ptrace protection**: the agent's account could still
  read the token file, or start its own resolver.
- **Network-level redirection (iptables, a network namespace)**: needs root per
  launch and has no equivalent on macOS. Programs that ignore the proxy settings
  reach the service with a stand-in, which fails closed.
