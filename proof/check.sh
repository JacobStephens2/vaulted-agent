#!/usr/bin/env bash
# Check the proof in src/gate/proved.rs, then check that the checker would notice
# if it were wrong. Installs what it needs, pinned. x86_64 Linux only.
set -euo pipefail
cd "$(dirname "$0")/.."

src=src/gate/proved.rs
# VeriFast 26.10 reads Rust through the internals of exactly this compiler.
toolchain=nightly-2026-09-25
# Store paths name their content's recipe; Nix also checks cache.nixos.org's signature.
verifast=/nix/store/f5qhkzgpfs2vgsgmpn79jr7mfwlgjsgk-verifast-26.10
zlib=/nix/store/h7gap3aww3525par4qvw337gdffs2hfc-zlib-1.4 # rustc's driver needs it

if ! rustup component list --toolchain "$toolchain" 2>/dev/null | grep -q '^rustc-dev.*(installed)'; then
  rustup toolchain install "$toolchain" --profile minimal -c rustc-dev,llvm-tools-preview,rust-src
fi
if ! [ -d "$verifast" ] || ! [ -d "$zlib" ]; then
  command -v nix-store >/dev/null || { echo "check.sh: needs nix-store (apt-get install nix-bin)" >&2; exit 1; }
  root=(); [ "$(id -u)" = 0 ] || root=(sudo)
  "${root[@]}" nix-store --realise "$verifast" "$zlib" --option substituters https://cache.nixos.org
fi

work=$(mktemp -d)
trap 'rm -r "$work"' EXIT

# Without -allow_assume, VeriFast refuses `assume`, `assume_correct` and lemmas
# without a proof, so a pass rests on no assumption of ours.
check() {
  LD_LIBRARY_PATH="$zlib/lib" "$verifast/bin/verifast" -c "$1" -rustc_arg --edition=2021 2>&1
}

if ! check "$src" >"$work/log"; then
  grep -v '^\s*$' "$work/log"
  echo "check.sh: the proof of $src FAILED" >&2
  exit 1
fi
grep '0 errors found' "$work/log"

# rejected FILE WHAT: the checker must say no, and because of the proof, not of a typo.
bad=0 count=0
rejected() {
  count=$((count + 1))
  if check "$1" >"$work/log"; then
    echo "NOT NOTICED: $2" >&2
    bad=1
  elif ! grep -qE 'error: (Cannot prove|No matching|Assertion might|Potential|Pointer may|Function leaks|Consuming|The arguments)' "$work/log"; then
    echo "REJECTED FOR ANOTHER REASON: $2" >&2
    grep -m1 'error' "$work/log" >&2 || true
    bad=1
  fi
}

# Break the code in each of these ways. Lines: old text => new text; the old
# text must occur exactly once.
while IFS= read -r line; do
  [ -n "$line" ] || continue
  OLD=${line%% => *} NEW=${line#* => } perl -0pe '
    my $n = () = /\Q$ENV{OLD}\E/g; die "mutant matches $n times: $ENV{OLD}\n" if $n != 1;
    s/\Q$ENV{OLD}\E/$ENV{NEW}/' "$src" >"$work/m.rs"
  rejected "$work/m.rs" "$line"
done <proof/mutants.txt

# `false` must not be provable at the start of any function: that would mean a
# `req` that nothing can meet, and an empty proof.
for n in $(awk '/^(pub )?unsafe fn /{f=1} f && /^{$/{print NR; f=0}' "$src"); do
  sed "${n}s/.*/{ \/\/@ assert false;/" "$src" >"$work/m.rs"
  rejected "$work/m.rs" "false provable at line $n"
done
[ "$bad" = 0 ] || exit 1
echo "$count broken versions, all rejected"
