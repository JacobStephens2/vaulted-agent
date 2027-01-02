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
  LD_LIBRARY_PATH="$zlib/lib" "$verifast/bin/verifast" -c "${@:2}" "$1" -rustc_arg --edition=2021 2>&1
}

if ! check "$src" >"$work/log"; then
  grep -v '^\s*$' "$work/log"
  echo "check.sh: the proof of $src FAILED" >&2
  exit 1
fi
grep '0 errors found' "$work/log"

# Break the code in each of these ways. Lines: old text => new text; the old
# text must occur exactly once. Only the function that has it is checked again:
# the rest relies on what that function promises, which stays the same.
mkdir "$work/m"
count=0
while IFS= read -r line; do
  [ -n "$line" ] || continue
  count=$((count + 1))
  OLD=${line%% => *} NEW=${line#* => } perl -0pe '
    my $n = () = /\Q$ENV{OLD}\E/g; die "mutant matches $n times: $ENV{OLD}\n" if $n != 1;
    s/\Q$ENV{OLD}\E/$ENV{NEW}/' "$src" >"$work/m/$count.rs"
  echo "$line" >"$work/m/$count.what"
  grep -nF -m1 -- "${line%% => *}" "$src" | cut -d: -f1 >"$work/m/$count.line"
done <proof/mutants.txt

# `false` must not be provable at the start of any function, nor in any loop:
# that would mean a `req` or `inv` that nothing can meet, and an empty proof.
for n in $(awk '/^(pub )?unsafe fn / {f = 1}
                f && /^{$/ || /^ *\/\/@ inv / || i && /@\*\/$/ {print NR; f = i = 0}
                /^ *\/\*@ inv / {i = 1}' "$src"); do
  count=$((count + 1))
  sed "${n}a //@ assert false;" "$src" >"$work/m/$count.rs"
  echo "false provable at line $n" >"$work/m/$count.what"
  echo "$n" >"$work/m/$count.line"
done

# The checker must say no, and because of the proof, not of a typo.
rejected() {
  what=$(cat "${1%.rs}.what")
  fn=$(awk -v n="$(cat "${1%.rs}.line")" 'NR <= n && /^(pub )?unsafe fn / {f = NR} END {print f}' "$1")
  # With -focus the exit code is no help: all other functions count as dead code.
  check "$1" -focus "$1:$fn" >"$1.log" || true
  if ! grep -q 'error' < <(grep -v '^0 errors found' "$1.log"); then
    echo "NOT NOTICED: $what"
  elif ! grep -qE 'error: (Cannot prove|No matching|Assertion might|Potential|Pointer may|Function leaks|Consuming|The arguments)' "$1.log"; then
    echo "REJECTED FOR ANOTHER REASON: $what"
    grep -m1 'error' "$1.log" || true
  fi
}
export -f check rejected
export zlib verifast
find "$work/m" -name '*.rs' -print0 | xargs -0 -P "$(getconf _NPROCESSORS_ONLN)" -I{} bash -c 'rejected "$1"' _ {} >"$work/bad"
if [ -s "$work/bad" ]; then
  cat "$work/bad" >&2
  exit 1
fi
echo "$count broken versions, all rejected"
