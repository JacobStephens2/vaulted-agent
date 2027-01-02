# What is proved

`src/gate/proved.rs` holds the decisions that keep a key safe. Its comments
contain a proof that [VeriFast](https://github.com/verifast/verifast) checks.
For every input, of any length:

1. **A key goes only where it is bound.** `fill` replaces a stand-in by its key
   only if one of the key's bindings covers the destination and allows the slot.
   It changes nothing else. If a key is not bound there, the output is the same
   whatever that key is.
2. **A login key is lent only for its exact stand-in** (or, where the gate itself
   asks, its variable's name), at a destination and for a login that it is bound
   to.
3. **A binding covers a host only if** scheme and port are equal and the host is
   equal or, for `*.example.com`, is a name in front of `.example.com`.
4. **Replies are masked fully and only where needed.** Each byte of each
   occurrence of a pattern becomes `*`, also where some or all characters are
   escaped (`%2F`, `\/`, `\u002F`, `\x2F`, `&#47;`, `&#x2F;`, `&amp;`, UTF-16;
   `fix first` is the exact list). All other bytes, and the length, stay. A
   stream gives the same result however it is split, and what is held back
   between pieces is joined correctly. The lookup table, the reading of escapes
   and the skipping of text between delimiters are part of the proof.

It also shows that this code stays within its memory, does not overflow, and
panics only if a `Vec` cannot grow.

To check: read the `fix` definitions (the rules), the `req` and `ens` lines of the
`pub` functions, and the statements `fill_no_flow`, `masked_hides`, `masked_keeps`
and `stream_as_whole`. Then run `proof/check.sh` (x86_64 Linux). It fails on any
error and on any unproved assumption. It also breaks the code in the ways listed
in `mutants.txt`, and claims `false` in every function and loop; the checker must
reject each one.

# What is trusted

- VeriFast, and its descriptions of `Vec`, pointers and arithmetic. It reads the
  code through a pinned nightly compiler; the release is built with stable.
- The Rust compiler, its library, the OS and the hardware.
- `core.rs` and `scrub.rs`, which pass the data in. They must meet the `req`
  lines. `scrub.rs` also chooses the patterns: which pieces of a key to look
  for, and their base64, hex and JSON forms. Tests cover both files. One escapes
  random keys in random ways with encoders of its own and compares every byte.
- `wrap.rs`, which puts text together that was broken over lines, and hex that was
  printed in groups, for a second run of the proved matcher. What it finds is
  added to what the first run masked, so a mistake in it cannot uncover that -- it
  can only miss a key that was broken up. Two tests guard against that. One breaks
  random keys at random places, splits the text at random, and compares every
  byte. The other, `the_line_break_residual_is_bounded`, is exhaustive over the
  structure that decides the pass -- every first-line-piece length, a
  representative-complete set of break encodings, each surrounding context, the
  eager pause after every byte, in raw, hex and base64 -- and proves that at a
  known length nothing of the key escapes, and that a live stream leaks at most
  one run of the first line, shorter than a single match window, and nothing when
  the key opens its line (ADR 0007).
- Whoever calls them: that TLS verified the host asked about, and that replies
  do go through the scrubber.

# What is not proved

- That the code ends. Every loop has a counter that goes one way to a fixed end.
- That every way to write a key is known. A key that is escaped in two different
  ways, one on top of the other (`%252F`), or has more than 7 backslashes before
  a character, is not found. ADR 0007 lists what stays open for keys in pieces.
- That timing gives nothing away. The code is built so that a nearly right guess
  takes as long as a wrong one; a test measures it (`near_miss` in `scrub.rs`).
- The line-break reassembly in `wrap.rs`, by deduction for all inputs. VeriFast
  reads the pointer style of `proved.rs`, not the iterators and slices of
  `wrap.rs`. Its completeness is instead bounded by the exhaustive structural
  check above; its output can in any case only add to what the proved matcher
  masked, never take away.
