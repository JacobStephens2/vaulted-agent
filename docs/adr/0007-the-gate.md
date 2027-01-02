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
- **The gate refuses any PostgreSQL password it holds that is short or stored as
  md5.** The server keeps a stored form of each password (`pg_authid`). One of fewer
  than 16 characters can be guessed offline from it, and an md5 one logs in as it is.
  The gate cannot prove that no SQL path reaches that form. An earlier version asked
  the server what the user may read, and lost: a view, a function with its owner's
  rights and a plain table that an audit job had filled all gave the form away, and
  `reverse()` took it past the masks. So what the user may read no longer counts.
  There are two fixes, and the message names both: a long random password with
  `scram-sha-256`, or `open = NAME` if the password is no secret. A `bind =` line for
  an `open` name still fills in the address, so that a throwaway database
  (`postgres/postgres`) is one line of work.
  - A short password is refused before the server is contacted. Only the length is
    known, so the docs ask for a random one.
  - The server gives md5 away by asking for it. Where it asks for no password or for
    clear text, the gate asks whether the form is md5, and refuses a yes.
  - The other logins of the launch at the same server are refused as well, because one
    of them could read the weak one: a superuser with a good password can. The same
    server means the same address after resolving names, whatever the port. Names were
    compared at first, and an attacker bound one server as `127.0.0.1` and as
    `localhost`. The rules are those for MySQL below. A unix socket cannot be bound.
  - For md5 the first login asks each of the others at its server. If nothing answers
    at another name or port, it does not count for now, and the next login asks again:
    a tunnel that is down must not close the rest.
- **What looks like a stored PostgreSQL password is masked in every reply**, also in
  hex: `md5` with 32 hex digits, and the two keys of a SCRAM verifier. For the long
  passwords that are left this is defence in depth, and SQL gets past it
  (`reverse()`, base64), but nobody can guess such a password from its SCRAM form. It
  goes by shape because a mask for the bound password alone would answer guesses. The
  price: an application's own column in one of these forms reads as stars, and
  `pg_dumpall` through the gate loses the passwords.
- **PostgreSQL replication connections are refused.** `BASE_BACKUP` sends the files
  of the whole server, stored passwords of all roles included, and works in both
  replication modes. Masks do not help: the client can ask for a compressed copy,
  and a masked copy is a damaged one, which shows only when it is needed. The price
  is that change data capture (logical replication) cannot go through the gate either.
- **The other databases' stored passwords are masked by shape.** MySQL's and
  MariaDB's forms (`*HEX`, `$A$005$`, `$5$` with 20 characters of salt, `P0:`),
  also in hex, become `*` in every reply, whoever they belong to: a mask for the
  bound password alone would answer guesses. The price is that an application's
  own table in one of these forms (the old `PASSWORD()` function) reads as stars,
  and that a dump of the `mysql` schema made through the gate cannot be restored.
  MariaDB's `ed25519` looks like any token of 43 characters, so it is masked only on
  a connection that has asked for stored passwords, and so is Redis' SHA-256.

- **Private keys that sign logins (Google service accounts, GitHub Apps).** The
  agent gets a private key of its own. The gate signs what that key signed again
  with the real one, on its way to the service, and only if it ends within an
  hour, so that a signature that got out would soon be worthless. It does not
  judge the other claims: what the key may do is the service's affair. The access
  token that comes back becomes a stand-in too.

- **AWS calls that answer with a login are refused by a table and by a look at
  the reply.** `scripts/aws_key_calls.py` makes the table from the service
  descriptions in botocore and stops at anything nobody has decided on yet, so run
  it again with a newer botocore from time to time. Calls that always answer with a
  login are refused and never sent. Many lists and descriptions only have room for
  one, such as the password an Amplify app may have. They are sent, and the gate
  reads the reply: it is broken off where one of the fields named in the table gets
  a value (JSON, XML, CBOR, event streams). A short reply waits until it is complete,
  so that the agent gets the reason instead. For what Amazon adds later, the same is
  done with every reply to a request signed with a real key, for `SecretAccessKey`
  and for access, bearer, refresh and session tokens. `allow_key_making` turns all of
  this off for a host.
- **What the look at AWS replies leaves out.** Other names, such as `Password`,
  `Token` or `ClientSecret`, are looked for only in the calls the table gives them
  for: elsewhere Amazon uses them for blanked values, page marks and settings. The
  answers of customers' own programs, models and document stores (Lambda, API
  Gateway, Bedrock, OpenSearch and the like) are searched for `SecretAccessKey` only. S3 objects are not searched, since they may hold anything,
  and version 2 signatures go to S3 alone. Nor are the replies of an EKS cluster or a
  CodeCommit repository: those are the customer's own objects and files, and neither
  service hands out AWS logins. Websocket frames are not searched either.
- **Other services' calls that make or reveal a key are refused by a table too**
  (`KEY_MAKING` in `src/gate/known.rs`). `scripts/key-calls.py` checks it: it reads
  the reply schemas of every Google API, of GitHub, Netlify and Heroku, and the
  paths in the SDKs of 34 more services. Every call that names a key is either
  refused or has a reason in the script, and `tests/key-calls.tsv` holds examples of
  both. Raise the versions there from time to time. Some services, such as Supabase
  and Render, publish no description, so their lines are written by hand. An SDK
  does not tell what a call answers with, so a key behind an innocent path is missed.
- **What stays open there on purpose:** lists that show only the names of keys,
  settings of a deployed program that may hold a key by mistake, links to one file
  that last minutes, GitHub's `temp_clone_token` (it is in every reply about a
  repository), and keys that are meant for web pages, such as Firebase's.
- **A second look at those replies goes by how a key begins** (`FRESH`), for the
  companies whose keys do so in a way of their own. A key counts only if it begins the
  value of a JSON field whose name has a word like `token`, `key` or `value` in it, so
  documentation, code, chat and search results pass. Files that GitHub sends raw have
  another type than JSON and are not searched. Google's have no usable beginning:
  `AIza` stands on public web pages, `GOOG1E` is only the name of a key.

  Looking at replies, here and for AWS, is only a backstop; the tables of calls are the
  main defence. It finds a key of a known shape or under a known name, also if the
  JSON has the name escaped (`\u0041`, `\x41`). A service that returns a fresh key
  under a name nobody expects, or escaped in some other way, is not caught. The real
  services are not known to do that for the calls the gate lets through.
- **A signature must name the service of its host.** Otherwise a call to STS signed
  as one to S3 would be judged as one to S3. Amazon refuses it too, but the gate
  should not depend on that.

## Invariants (additions to CONTEXT.md)

1. No key of a gated launch is ever in the agent account's environment, argv,
   files or memory. A Manager token typed at the prompt passes through the
   launcher before the agent exists, and nowhere else.
2. Everything that decides where a key goes (`defaults.conf`, `gate.conf`, the
   Harness, the Manifest, the `ca =` files) must be unwritable by the agent
   account. The gate checks this itself, each launch.
3. The gate sends a key only to a host that TLS has verified, or over loopback to
   a listener it knows not to be the agent's. Over any other link it will at most
   prove knowledge of a password (Postgres SCRAM, server signature checked), which
   does not hand it over. There it insists on 4096 rounds or more, because an
   impostor could ask for one and guess quickly. The right server may ask for fewer:
   it has the stored form already.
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

This last case is the whole of the line-break residual, and an exhaustive check
pins it. `the_line_break_residual_is_bounded` (in `scrub.rs`) enumerates every
first-line-piece length, a representative-complete set of break encodings, each
surrounding-context class and, for the stream, the eager pause after every byte,
in the raw, hex and base64 forms. It proves that at a known length the line-break
pass masks the key in full, and that a live stream leaks at most one contiguous
run of the first line, always shorter than a single match window (fewer than 16
key characters; at most 31 of the 32 a 16-byte key takes in hex), and nothing at
all when the key opens its line. The encoding matcher it feeds is proved for all
inputs by VeriFast (`proof/`); this check bounds the reassembly around it over
that structural domain.

**The account is the boundary, not the Harness.** Two sessions of one account can
use each other's stand-ins and ssh socket: the system shows each process the
environment of the others, and `/proc/net/unix` lists every socket. A random socket
name, or a check that the caller descends from the agent, would look like a wall
and not be one, and the second would break jobs that detach. With a stored
Manager token this gives nothing new, as the account can start any Harness itself.
With `auth_mode = prompt` it does: while a session runs, other processes of the
account can use its keys, though not read them.

**What the gate cannot tell about a PostgreSQL password.**

- How it is stored, if the server asks for none or for clear text and the user may
  not see `pg_authid`. Such a login is let through if the password is long.
- That two bindings lead to the same server, if their addresses differ: a tunnel, a
  pooler on another machine, a container's own address beside its published port, a
  replica. A short or md5 password is still refused itself, but a superuser at the
  other address could read its stored form. The operator declares these one server with
  `same =` in `gate.conf` (below), which the gate cannot tell apart from a replica on
  its own.
- That a long password is stored as md5, while nothing answers at the name or port it
  is bound to and another login reaches the same server.
- What a pooler stores. If PgBouncer asks for md5, the login is refused, even if the
  server behind it uses SCRAM.
- Whether a long password is random.

The remedy for the first three is the rule itself: a long random password, stored as
`scram-sha-256`, for every database login the agent uses. A login that is let in may
then read the stored form of another one, past the masks too (`reverse()`), and has
nothing it could guess or log in with. So the gate does not look for servers with two
addresses on its own: comparing PostgreSQL's system identifier would need a login at
every binding, has no like in MySQL, and takes a replica or a copy for the same server.
An operator who knows two addresses are one server, and cannot give every login there a
long random password, declares it instead: `same = db.internal tunnel.local` in
`gate.conf` names the addresses of one server, and a short or md5 password at any of
them then refuses the logins at the others too. The operator declares it because only
they can tell a shared server from a replica; the gate never groups addresses it was
not told to.

The launch waits up to two seconds for the servers, so if one takes longer, the first
connection brings the news about md5. `va doctor` stays offline and sees only what a
plainfile Manifest shows.

**Every MySQL and MariaDB password of fewer than 16 characters is refused**, at launch
and when a client connects, before the server gets anything. SQL can reach the form in
which the server stores it by paths the gate cannot see: a view on a view, an audit
table copied from `mysql.user`, a routine with its owner's rights. On the way it can be
turned around (`REVERSE()`, `TO_BASE64()`), past every mask, and a short password can
then be guessed. The gate first looked at what each login may read, and an attacker
came in through an ordinary one. The length it knows for sure. No form that the gate
can log in with is of use as it is stored, so nothing else is asked. A password that
is long but not random is not noticed. The way out is `open = NAME`. `va doctor` sees
only the length of passwords in a plainfile Manifest.

**One such password closes its server to every MySQL login of the launch**, also to
those with long passwords, because any of them may read the short one's stored form.
The same server means the same address after resolving names, whatever the port: a
second port may be published from the same server, or belong to a pooler before it. All
addresses of the gate's own machine count as one, and a name that cannot be resolved
here (left to `upstream_proxy`, say) counts as every server. So a short password for
one local test server closes the others on that machine too, until it is long or
`open`. Not noticed: a server with two addresses that no name shows together, such as
a container's own address beside its published port, a tunnel, or a replica. The gate
knows only its own keys. Other accounts of the server with short passwords are not
its affair.

With 16 random characters or more the stored form is of no use, and the masks are a
second layer. MariaDB shows every user its own hash in `SHOW GRANTS`, in whatever
character set the client asks for, and the masks know those. MariaDB's `ed25519` can
still get out, but the gate cannot log in with it.

**Short Redis passwords are not refused.** Redis shows one, or its SHA-256, in
replies to `CONFIG` and `ACL` only. Those are masked, and scripts and functions may not
call them (checked with 6.2 and 7.0).

## Rejected

- **A shared daemon**: something to install, supervise and attack, and sessions
  would share stand-ins.
- **Same-account gate with ptrace protection**: the agent's account could still
  read the token file, or start its own resolver.
- **Network-level redirection (iptables, a network namespace)**: needs root per
  launch and has no equivalent on macOS. Programs that ignore the proxy settings
  reach the service with a stand-in, which fails closed - the call fails, no key
  leaks. Most clients honor `HTTPS_PROXY` and the CA variables; Python `aiohttp`
  is the known one that does not, unless the code passes
  `ClientSession(trust_env=True)`. AGENTS.md tells the agent to make its client
  honor the proxy, or to route the call through one that does.
