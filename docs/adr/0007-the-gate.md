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
- **A PostgreSQL login that could get a password out is refused.** Superusers,
  members of `pg_read_all_data` and a few more can read the stored form of
  passwords (`pg_authid`), and no mask holds against SQL that computes on it:
  `reverse()`, one character per row. A short password can be guessed offline from
  that form, and an md5 one logs in as it is. So the gate asks the server at each
  login, before the client gets to speak, whether this user can read stored
  passwords. If it can, and a password the gate holds for that server has fewer
  than 16 secret characters or is stored as md5, the connection is refused, with the
  ways out in the message. A server that does not answer, or oddly, counts as one
  where the user can. For most throwaway databases (`postgres/postgres`) this is a
  surprise, so the message has the one line that lifts it, `open = NAME`, and a
  `bind =` line for the same name then still fills in the address.
- **A database password must be long and random, or `open`; for others there is no
  promise.** The check above sees direct grants, roles, and views and functions that
  work with the rights of an owner who can read stored passwords, one step deep
  (extensions excepted). SQL has more paths than that. So the launch warns of every
  PostgreSQL password that is short or may be stored as md5, whatever its login is
  allowed, and even if the server does not answer.
- **What looks like a stored PostgreSQL password is masked in every reply**, also in
  hex: `md5` with 32 hex digits, and the two keys of a SCRAM verifier. This is the
  second layer where the check says no and is wrong. It goes by shape because a mask
  for the bound password alone would answer guesses: SQL computes
  `md5('guess' || 'role')`, and the server tells the salt of a SCRAM form to anyone
  who starts a login. The price: an application's own column in one of these forms
  reads as stars, and `pg_dumpall` through the gate loses the passwords.
- **PostgreSQL replication connections are refused.** `BASE_BACKUP` sends the files
  of the whole server, stored passwords of all roles included, and works in both
  replication modes. Masks do not help: the client can ask for a compressed copy,
  and a masked copy is a damaged one, which shows only when it is needed. The price is that change data capture (logical replication)
  cannot go through the gate either.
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

**The account is the boundary, not the Harness.** Two sessions of one account can
use each other's stand-ins and ssh socket: the system shows each process the
environment of the others, and `/proc/net/unix` lists every socket. A random socket
name, or a check that the caller descends from the agent, would look like a wall
and not be one, and the second would break jobs that detach. With a stored
Manager token this gives nothing new, as the account can start any Harness itself.
With `auth_mode = prompt` it does: while a session runs, other processes of the
account can use its keys, though not read them.

**What the check of PostgreSQL logins does not see.**

- It runs once, when a connection opens. PostgreSQL applies a grant at once, so an
  ordinary user who is given `pg_read_all_data` while connected can read stored
  passwords until that connection ends; the next one is refused. The agent cannot
  bring this about with the gate's keys: a login that could make the grant can read
  stored passwords too, and is refused for the weak password next to it. It takes an
  administrator outside the gate, who would be handing out those passwords anyway.
- A view on a view with another owner between, a table or foreign table that holds a
  copy, and whatever an extension offers. That a login can create functions does not
  count against it: they run with its own rights, and what they could trick is a
  function with an owner's rights, which does count. Before version 15 every login can create
  functions, so all short passwords would be refused.
- Where the gate cannot look at the stored form itself (roles that read files, the
  console of a pooler), it goes by how the server asks for the password. If a pooler
  in front hides an md5 form behind another method, it does not notice.

In all these cases only the masks are left, and SQL gets past those.

A login with a long password and SCRAM still gets at the stored form, past the masks
(`reverse()`, base64). Nobody can guess the password from it. The launch waits up to
two seconds for the servers, so if one takes longer, only its short passwords are
reported. `va doctor` stays offline and sees only what a plainfile Manifest shows.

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
  reach the service with a stand-in, which fails closed.
