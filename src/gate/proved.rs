//! The decisions the gate must get right, with the proof that it does.
//!
//! `core` and `scrub` own the data and call in here. The lines in `//@` and
//! `/*@ @*/` are read by VeriFast (`proof/check.sh`, proof/README.md) and are
//! plain comments to rustc. In them, `req` is what a caller must provide, `ens`
//! what it gets back, `inv` what stays true around a loop, `fix` a definition
//! and `lem` a proved statement. The rules are the `fix`es; everything else is
//! there to show that the code follows them.
//!
//! What a passing check means for the code here, for every input: it does what
//! its `ens` says, stays within the memory it was given, and does not overflow
//! or panic (`on_unwind_ens` other than false: only a `Vec` that cannot grow).
//! Ending is not checked by the tool, but nothing is recursive, and every loop
//! has a counter that goes one way in each round, up to a fixed bound or down
//! to 0.
//!
//! Slices are pointer and length here, since VeriFast cannot follow `x[i]`.

// VeriFast follows neither ranges nor structs that would hold the arguments.
#![allow(clippy::manual_range_contains, clippy::too_many_arguments)]

//@ use std::alloc::Global;
//@ use std::vec::Vec;

/// A binding's destination, or one to ask about: protocol number, port, host.
pub struct Place {
    pub scheme: u8,
    pub port: u16,
    pub host: *const u8,
    pub host_len: usize,
}

/// A slot of a request: its kind, and a name for the kinds that have one.
pub struct Field {
    pub kind: u8,
    pub name: *const u8,
    pub name_len: usize,
}

/// The `Field::kind` of a login step.
pub const LOGIN: u8 = 2;

/// One key as the core sees it: where everything about it lies in memory.
pub struct Entry {
    pub var: *const u8,
    pub var_len: usize,
    pub stand_in: *const u8,
    pub stand_in_len: usize,
    pub key: *const u8,
    pub key_len: usize,
    pub places: *const Place,
    pub places_len: usize,
    pub fields: *const Field,
    pub fields_len: usize,
}

/*@

// ---- What the memory means ------------------------------------------------

inductive place = place(u8, u16, list<u8>);                 // scheme, port, host
inductive field = field(u8, list<u8>);                      // kind, name
inductive entry = entry(list<u8>, list<u8>, list<u8>, list<place>, list<field>); // var, stand-in, key, places, fields

pred place_at(p: *Place; m: place) =
    (*p).scheme |-> ?s &*& (*p).port |-> ?o &*& (*p).host |-> ?h &*& (*p).host_len |-> ?n &*&
    struct_Place_padding(p) &*& h[..n] |-> ?bs &*& m == place(s, o, bs);

pred field_at(p: *Field; m: field) =
    (*p).kind |-> ?k &*& (*p).name |-> ?h &*& (*p).name_len |-> ?n &*&
    struct_Field_padding(p) &*& h[..n] |-> ?bs &*& m == field(k, bs);

pred places(p: *Place, n: usize; ms: list<place>) =
    pointer_within_limits(p) == true &*&
    if n == 0 { ms == nil } else { place_at(p, ?m) &*& places(p + 1, n - 1, ?ms0) &*& ms == cons(m, ms0) };

pred fields(p: *Field, n: usize; ms: list<field>) =
    pointer_within_limits(p) == true &*&
    if n == 0 { ms == nil } else { field_at(p, ?m) &*& fields(p + 1, n - 1, ?ms0) &*& ms == cons(m, ms0) };

pred entry_at(p: *Entry; m: entry) =
    (*p).var |-> ?v &*& (*p).var_len |-> ?vn &*& v[..vn] |-> ?var &*&
    (*p).stand_in |-> ?s &*& (*p).stand_in_len |-> ?sn &*& s[..sn] |-> ?st &*&
    (*p).key |-> ?k &*& (*p).key_len |-> ?kn &*& k[..kn] |-> ?key &*&
    (*p).places |-> ?ps &*& (*p).places_len |-> ?pn &*& places(ps, pn, ?pl) &*&
    (*p).fields |-> ?fs &*& (*p).fields_len |-> ?fn_ &*& fields(fs, fn_, ?fl) &*&
    struct_Entry_padding(p) &*& m == entry(var, st, key, pl, fl);

pred entries(p: *Entry, n: usize; ms: list<entry>) =
    pointer_within_limits(p) == true &*&
    if n == 0 { ms == nil } else { entry_at(p, ?m) &*& entries(p + 1, n - 1, ?ms0) &*& ms == cons(m, ms0) };

lem_auto places_len()
    req [?q]places(?p, ?n, ?ms);
    ens [q]places(p, n, ms) &*& length(ms) == n;
{
    open places(p, n, ms);
    if n != 0 { places_len(); }
    close [q]places(p, n, ms);
}

// Lift out element `i` of the array, and put it back.
lem places_out(p: *Place, i: i32)
    req [?q]places(p, ?n, ?ms) &*& 0 <= i &*& i < n;
    ens pointer_within_limits(p + i) == true &*& [q]places(p, i, take(i, ms)) &*& [q]place_at(p + i, nth(i, ms)) &*& [q]places(p + i + 1, n - i - 1, drop(i + 1, ms));
{
    open places(p, n, ms);
    if i == 0 {
        close [q]places(p, 0, nil);
    } else {
        places_out(p + 1, i - 1);
        close [q]places(p, i, take(i, ms));
    }
}

lem places_in(p: *Place, i: i32, ms: list<place>)
    req 0 <= i &*& i < length(ms) &*& [?q]places(p, i, take(i, ms)) &*& [q]place_at(p + i, nth(i, ms)) &*& [q]places(p + i + 1, length(ms) - i - 1, drop(i + 1, ms));
    ens [q]places(p, length(ms), ms);
{
    match ms {
        nil => {}
        cons(m, ms0) => {
            open places(p, i, take(i, ms));
            if i != 0 { places_in(p + 1, i - 1, ms0); }
            close [q]places(p, length(ms), ms);
        }
    }
}

lem_auto fields_len()
    req [?q]fields(?p, ?n, ?ms);
    ens [q]fields(p, n, ms) &*& length(ms) == n;
{
    open fields(p, n, ms);
    if n != 0 { fields_len(); }
    close [q]fields(p, n, ms);
}

// Lift out element `i` of the array, and put it back.
lem fields_out(p: *Field, i: i32)
    req [?q]fields(p, ?n, ?ms) &*& 0 <= i &*& i < n;
    ens pointer_within_limits(p + i) == true &*& [q]fields(p, i, take(i, ms)) &*& [q]field_at(p + i, nth(i, ms)) &*& [q]fields(p + i + 1, n - i - 1, drop(i + 1, ms));
{
    open fields(p, n, ms);
    if i == 0 {
        close [q]fields(p, 0, nil);
    } else {
        fields_out(p + 1, i - 1);
        close [q]fields(p, i, take(i, ms));
    }
}

lem fields_in(p: *Field, i: i32, ms: list<field>)
    req 0 <= i &*& i < length(ms) &*& [?q]fields(p, i, take(i, ms)) &*& [q]field_at(p + i, nth(i, ms)) &*& [q]fields(p + i + 1, length(ms) - i - 1, drop(i + 1, ms));
    ens [q]fields(p, length(ms), ms);
{
    match ms {
        nil => {}
        cons(m, ms0) => {
            open fields(p, i, take(i, ms));
            if i != 0 { fields_in(p + 1, i - 1, ms0); }
            close [q]fields(p, length(ms), ms);
        }
    }
}

lem_auto entries_len()
    req [?q]entries(?p, ?n, ?ms);
    ens [q]entries(p, n, ms) &*& length(ms) == n;
{
    open entries(p, n, ms);
    if n != 0 { entries_len(); }
    close [q]entries(p, n, ms);
}

// Lift out element `i` of the array, and put it back.
lem entries_out(p: *Entry, i: i32)
    req [?q]entries(p, ?n, ?ms) &*& 0 <= i &*& i < n;
    ens pointer_within_limits(p + i) == true &*& [q]entries(p, i, take(i, ms)) &*& [q]entry_at(p + i, nth(i, ms)) &*& [q]entries(p + i + 1, n - i - 1, drop(i + 1, ms));
{
    open entries(p, n, ms);
    if i == 0 {
        close [q]entries(p, 0, nil);
    } else {
        entries_out(p + 1, i - 1);
        close [q]entries(p, i, take(i, ms));
    }
}

lem entries_in(p: *Entry, i: i32, ms: list<entry>)
    req 0 <= i &*& i < length(ms) &*& [?q]entries(p, i, take(i, ms)) &*& [q]entry_at(p + i, nth(i, ms)) &*& [q]entries(p + i + 1, length(ms) - i - 1, drop(i + 1, ms));
    ens [q]entries(p, length(ms), ms);
{
    match ms {
        nil => {}
        cons(m, ms0) => {
            open entries(p, i, take(i, ms));
            if i != 0 { entries_in(p + 1, i - 1, ms0); }
            close [q]entries(p, length(ms), ms);
        }
    }
}

// ---- The rules ------------------------------------------------------------

fix prefix(a: list<u8>, h: list<u8>) -> bool {
    match a {
        nil => true,
        cons(x, a0) => match h { nil => false, cons(y, h0) => x == y && prefix(a0, h0) }
    }
}

// `p` starts with "*." and goes on.
fix starred(p: list<u8>) -> bool {
    match p {
        nil => false,
        cons(a, p1) => match p1 { nil => false, cons(b, p2) => a == '*' && b == '.' && p2 != nil }
    }
}

// Does the host of a binding, `p`, cover the host `h`? See host_star_sound and host_star_complete.
fix host_ok(p: list<u8>, h: list<u8>) -> bool {
    if starred(p) {
        length(h) >= length(p) && head(h) != '.' && drop(length(h) - length(p) + 1, h) == tail(p)
    } else {
        p == h
    }
}

fix covers(b: place, to: place) -> bool {
    match b { place(s, o, p) => match to { place(ts, to_, th) => s == ts && o == to_ && host_ok(p, th) } }
}

fix any_covers(ps: list<place>, to: place) -> bool {
    match ps { nil => false, cons(b, ps0) => covers(b, to) || any_covers(ps0, to) }
}

fix any_field(fs: list<field>, f: field) -> bool {
    match fs { nil => false, cons(g, fs0) => g == f || any_field(fs0, f) }
}

fix is_login(f: field) -> bool { match f { field(k, n) => k == 2 } }

fix any_login(fs: list<field>) -> bool {
    match fs { nil => false, cons(g, fs0) => is_login(g) || any_login(fs0) }
}

lem prefix_length(a: list<u8>, h: list<u8>)
    req prefix(a, h) == true;
    ens length(a) <= length(h);
{
    match a { nil => {} cons(x, a0) => { match h { nil => {} cons(y, h0) => { prefix_length(a0, h0); } } } }
}

lem prefix_eq(a: list<u8>, h: list<u8>)
    req length(a) == length(h);
    ens prefix(a, h) == (a == h);
{
    match a {
        nil => { match h { nil => {} cons(y, h0) => {} } }
        cons(x, a0) => { match h { nil => {} cons(y, h0) => { prefix_eq(a0, h0); } } }
    }
}

// `h` with every occurrence of `a` replaced by `b`: leftmost first, not overlapping.
// `skip` counts the bytes of a match still to be passed over.
fix repl(h: list<u8>, a: list<u8>, b: list<u8>, skip: i32) -> list<u8> {
    match h {
        nil => nil,
        cons(x, t) =>
            if skip > 0 { repl(t, a, b, skip - 1) }
            else if prefix(a, h) { append(b, repl(t, a, b, length(a) - 1)) }
            else { cons(x, repl(t, a, b, 0)) }
    }
}

// `fill` may put this key into slot `f` of a request to `to`.
fix opens(e: entry, to: place, f: field) -> bool {
    match e { entry(v, st, k, ps, fs) => any_covers(ps, to) && any_field(fs, f) && st != nil }
}

fix any_opens(es: list<entry>, to: place, f: field) -> bool {
    match es { nil => false, cons(e, es0) => opens(e, to, f) || any_opens(es0, to, f) }
}

fix swapped(e: entry, value: list<u8>) -> list<u8> {
    match e { entry(v, st, k, ps, fs) => repl(value, st, k, 0) }
}

// What `fill` returns: each key that may go here takes the place of its stand-in, nothing else happens.
fix filled(es: list<entry>, to: place, f: field, value: list<u8>) -> list<u8> {
    match es { nil => value, cons(e, es0) => filled(es0, to, f, if opens(e, to, f) { swapped(e, value) } else { value }) }
}

fix any_bound(es: list<entry>, to: place) -> bool {
    match es {
        nil => false,
        cons(e, es0) => match e { entry(v, st, k, ps, fs) => any_covers(ps, to) } || any_bound(es0, to)
    }
}

// `unlock` may lend this key: bound to `to`, usable for a login, and asked for by its own name.
fix lends(e: entry, to: place, by_var: bool, want: list<u8>) -> bool {
    match e { entry(v, st, k, ps, fs) => any_covers(ps, to) && any_login(fs) && if by_var { v == want } else { st == want } }
}

// Index of the first key lent, or the number of keys.
fix first_lent(es: list<entry>, to: place, by_var: bool, want: list<u8>) -> i32 {
    match es { nil => 0, cons(e, es0) => if lends(e, to, by_var, want) { 0 } else { 1 + first_lent(es0, to, by_var, want) } }
}

lem drop_drop_<t>(m: i32, n: i32, xs: list<t>)
    req 0 <= m &*& 0 <= n &*& m + n <= length(xs);
    ens drop(m, drop(n, xs)) == drop(m + n, xs);
{
    match xs { nil => {} cons(x, t) => { if n > 0 { drop_drop_(m, n - 1, t); } } }
}

lem repl_skip(h: list<u8>, a: list<u8>, b: list<u8>, k: i32)
    req 0 <= k &*& k <= length(h);
    ens repl(h, a, b, k) == repl(drop(k, h), a, b, 0);
{
    match h { nil => {} cons(x, t) => { if k > 0 { repl_skip(t, a, b, k - 1); } } }
}

// ---- Scrubbing: proofs -------------------------------------------------------

lem prefix_nth(p: list<u8>, h: list<u8>, j: i32)
    req prefix(p, h) == true &*& 0 <= j &*& j < length(p);
    ens nth(j, p) == nth(j, h);
{
    match p { nil => {} cons(x, p0) => { match h { nil => {} cons(y, h0) => { if j > 0 { prefix_nth(p0, h0, j - 1); } } } } }
}

lem prefix_word8(p: list<u8>, h: list<u8>, o: i32)
    req prefix(p, h) == true &*& 0 <= o &*& o + 8 <= length(p);
    ens word8(p, o) == word8(h, o);
{
    prefix_nth(p, h, o + 0);
    prefix_nth(p, h, o + 1);
    prefix_nth(p, h, o + 2);
    prefix_nth(p, h, o + 3);
    prefix_nth(p, h, o + 4);
    prefix_nth(p, h, o + 5);
    prefix_nth(p, h, o + 6);
    prefix_nth(p, h, o + 7);
}

lem prefix_word4(p: list<u8>, h: list<u8>, o: i32)
    req prefix(p, h) == true &*& 0 <= o &*& o + 4 <= length(p);
    ens word4(p, o) == word4(h, o);
{
    prefix_nth(p, h, o + 0);
    prefix_nth(p, h, o + 1);
    prefix_nth(p, h, o + 2);
    prefix_nth(p, h, o + 3);
}

lem prefix_word2(p: list<u8>, h: list<u8>, o: i32)
    req prefix(p, h) == true &*& 0 <= o &*& o + 2 <= length(p);
    ens word2(p, o) == word2(h, o);
{
    prefix_nth(p, h, o + 0);
    prefix_nth(p, h, o + 1);
}

lem drop_word8(i: i32, h: list<u8>, o: i32)
    req 0 <= i &*& 0 <= o &*& i + o + 8 <= length(h);
    ens word8(drop(i, h), o) == word8(h, i + o);
{
    nth_drop(o + 0, i, h);
    nth_drop(o + 1, i, h);
    nth_drop(o + 2, i, h);
    nth_drop(o + 3, i, h);
    nth_drop(o + 4, i, h);
    nth_drop(o + 5, i, h);
    nth_drop(o + 6, i, h);
    nth_drop(o + 7, i, h);
}

lem drop_word4(i: i32, h: list<u8>, o: i32)
    req 0 <= i &*& 0 <= o &*& i + o + 4 <= length(h);
    ens word4(drop(i, h), o) == word4(h, i + o);
{
    nth_drop(o + 0, i, h);
    nth_drop(o + 1, i, h);
    nth_drop(o + 2, i, h);
    nth_drop(o + 3, i, h);
}

lem drop_word2(i: i32, h: list<u8>, o: i32)
    req 0 <= i &*& 0 <= o &*& i + o + 2 <= length(h);
    ens word2(drop(i, h), o) == word2(h, i + o);
{
    nth_drop(o + 0, i, h);
    nth_drop(o + 1, i, h);
}

// Equal bytes have equal hashes, so looking up the hash misses no pattern.
lem number_prefix(p: list<u8>, h: list<u8>, s: salt)
    req prefix(p, h) == true &*& length(p) >= 3;
    ens number_of(p, s) == number(h, probe(length(p)), s);
{
    let w = probe(length(p));
    if w >= 8 { prefix_word8(p, h, 0); prefix_word8(p, h, w - 8); }
    else if w >= 4 { prefix_word4(p, h, 0); prefix_word4(p, h, w - 4); }
    else { prefix_word2(p, h, 0); prefix_word2(p, h, 1); }
}

lem longest_match_nonneg(ps: list<list<u8>>, h: list<u8>)
    req true;
    ens 0 <= longest_match(ps, h);
{
    match ps { nil => {} cons(p, ps0) => { longest_match_nonneg(ps0, h); } }
}

lem class_match_nonneg(ps: list<list<u8>>, h: list<u8>, w: i32)
    req true;
    ens 0 <= class_match(ps, h, w);
{
    match ps { nil => {} cons(p, ps0) => { class_match_nonneg(ps0, h, w); } }
}

lem bucket_match_nonneg(ps: list<list<u8>>, h: list<u8>, x: i32, s: salt)
    req true;
    ens 0 <= bucket_match(ps, h, x, s);
{
    match ps { nil => {} cons(p, ps0) => { bucket_match_nonneg(ps0, h, x, s); } }
}

lem match_at_least(ps: list<list<u8>>, h: list<u8>, p: list<u8>)
    req has(ps, p) == true;
    ens written(p, h) <= longest_match(ps, h) &*& written(p, h) <= class_match(ps, h, probe(length(p)));
{
    match ps { nil => {} cons(q, ps0) => { if q != p { match_at_least(ps0, h, p); } } }
}

// "There is a match" means what it says: `h` starts with a pattern `result`, escaped or not.
lem match_is_pattern(ps: list<list<u8>>, h: list<u8>) -> list<u8>
    req longest_match(ps, h) > 0;
    ens has(ps, result) == true &*& written(result, h) == longest_match(ps, h);
{
    match ps {
        nil => {}
        cons(p, ps0) => {
            if written(p, h) >= longest_match(ps0, h) { return p; }
            return match_is_pattern(ps0, h);
        }
    }
}

lem probed_at(ps: list<list<u8>>, ws: list<usize>, p: list<u8>)
    req all_probed(ps, ws) == true &*& has(ps, p) == true;
    ens has_word(ws, probe(length(p))) == true;
{
    match ps { nil => {} cons(q, ps0) => { if q != p { probed_at(ps0, ws, p); } } }
}

lem classes_nonneg(ps: list<list<u8>>, h: list<u8>, ws: list<usize>)
    req true;
    ens 0 <= classes_match(ps, h, ws);
{
    match ws { nil => {} cons(v, ws0) => { classes_nonneg(ps, h, ws0); class_match_nonneg(ps, h, v); } }
}

lem classes_at_least(ps: list<list<u8>>, h: list<u8>, ws: list<usize>, w: i32)
    req has_word(ws, w) == true;
    ens class_match(ps, h, w) <= classes_match(ps, h, ws);
{
    match ws { nil => {} cons(v, ws0) => { if v != w { classes_at_least(ps, h, ws0, w); } } }
}

// Looking for each hashed length in turn finds the longest match.
lem classes_enough(ps: list<list<u8>>, h: list<u8>, ws: list<usize>)
    req all_probed(ps, ws) == true;
    ens longest_match(ps, h) <= classes_match(ps, h, ws);
{
    if longest_match(ps, h) > 0 {
        let p = match_is_pattern(ps, h);
        match_at_least(ps, h, p);
        probed_at(ps, ws, p);
        classes_at_least(ps, h, ws, probe(length(p)));
    } else {
        classes_nonneg(ps, h, ws);
    }
}

lem bucket_bounds(ps: list<list<u8>>, t: i32, s: salt, few: usize)
    req true;
    ens 0 <= bucket(ps, t, s, few) &*& bucket(ps, t, s, few) <= length(ps);
{
    match ps { nil => {} cons(p, ps0) => { bucket_bounds(ps0, t, s, few); } }
}

// The search may go straight to the bucket.
lem bucket_skip(ps: list<list<u8>>, h: list<u8>, x: i32, s: salt, few: usize)
    req true;
    ens bucket_match(ps, h, x, s) == bucket_match(drop(length(ps) - bucket(ps, home(x, few), s, few), ps), h, x, s);
{
    match ps {
        nil => {}
        cons(p, ps0) => {
            bucket_match_nonneg(ps0, h, x, s);
            bucket_bounds(ps0, home(x, few), s, few);
            if home_of(p, s, few) != home(x, few) { bucket_skip(ps0, h, x, s, few); }
        }
    }
}

lem bucket_head(ps: list<list<u8>>, t: i32, s: salt, few: usize)
    req bucket(ps, t, s, few) != 0;
    ens home_of(head(drop(length(ps) - bucket(ps, t, s, few), ps)), s, few) == t;
{
    match ps { nil => {} cons(p, ps0) => { bucket_bounds(ps0, t, s, few); if home_of(p, s, few) != t { bucket_head(ps0, t, s, few); } } }
}

lem table_lengths(ps: list<list<u8>>, s: salt, few: usize)
    req true;
    ens length(nexts(ps, s, few)) == length(ps) &*& length(starts(ps)) == length(ps) + 1 &*& nth(length(ps), starts(ps)) == length(flat(ps));
{
    match ps { nil => {} cons(p, ps0) => { table_lengths(ps0, s, few); nth_append_r(starts(ps0), [length(flat(ps0)) + length(p)], 0); } }
}

lem drop_append_l<t>(n: i32, xs: list<t>, ys: list<t>)
    req 0 <= n &*& n <= length(xs);
    ens drop(n, append(xs, ys)) == append(drop(n, xs), ys);
{
    match xs { nil => {} cons(x, xs0) => { if n > 0 { drop_append_l(n - 1, xs0, ys); } } }
}

lem digit_plain(c: i32, base: i32)
    req digit(c, base) < 256;
    ens !delim(c);
{}

lem hex2_bounds(h: list<u8>)
    req true;
    ens 0 <= hex2(h) &*& hex2(h) <= 256;
{
    match h { nil => {} cons(a, h1) => { match h1 { nil => {} cons(b, h2) => {} } } }
}

lem hex4_bounds(h: list<u8>)
    req true;
    ens 0 <= hex4(h) &*& hex4(h) <= 256;
{
    match h { nil => {} cons(a, h1) => { match h1 { nil => {} cons(b, h2) => { hex2_bounds(h2); } } } }
}

lem hex2_long(h: list<u8>)
    req true;
    ens hex2(h) == 256 || length(h) >= 2;
{
    match h { nil => {} cons(a, h1) => { match h1 { nil => {} cons(b, h2) => {} } } }
}

lem hex4_long(h: list<u8>)
    req true;
    ens hex4(h) == 256 || length(h) >= 4;
{
    match h { nil => {} cons(a, h1) => { match h1 { nil => {} cons(b, h2) => { hex2_long(h2); } } } }
}

lem hex2_plain(h: list<u8>, j: i32)
    req 0 <= j &*& j < 2 &*& hex2(h) < 256;
    ens !delim(nth(j, h));
{
    match h { nil => {} cons(a, h1) => { match h1 { nil => {} cons(b, h2) => {
        if digit(a, 16) < 16 && digit(b, 16) < 16 {
            digit_plain(a, 16);
            digit_plain(b, 16);
            if j < 1 { assert j == 0; } else { assert j == 1; }
        }
    } } } }
}

lem hex4_plain(h: list<u8>, j: i32)
    req 0 <= j &*& j < 4 &*& hex4(h) < 256;
    ens !delim(nth(j, h));
{
    match h { nil => {} cons(a, h1) => { match h1 { nil => {} cons(b, h2) => {
        if a == '0' && b == '0' {
            if j >= 2 { hex2_plain(h2, j - 2); } else { if j < 1 { assert j == 0; } else { assert j == 1; } }
        }
    } } } }
}

lem hex2_append(h: list<u8>, f: list<u8>, fs: list<u8>)
    req length(h) >= 2 || has_stop(h, fs);
    ens hex2(append(h, f)) == hex2(h);
{
    match h { nil => {} cons(a, h1) => { match h1 {
        nil => { match f { nil => {} cons(b, f1) => {} } }
        cons(b, h2) => {}
    } } }
}

lem hex4_append(h: list<u8>, f: list<u8>, fs: list<u8>)
    req length(h) >= 4 || has_stop(h, fs);
    ens hex4(append(h, f)) == hex4(h);
{
    match h { nil => {} cons(a, h1) => { match h1 {
        nil => { match f { nil => {} cons(b, f1) => {} } }
        cons(b, h2) => { if a == '0' && b == '0' { hex2_append(h2, f, fs); } }
    } } }
}

lem numeral_append(h: list<u8>, f: list<u8>, base: i32, n: i32, v: i32, k: i32, fs: list<u8>)
    req 0 <= n &*& base <= 256 &*& (length(h) > n || has_stop(h, fs));
    ens numeral(append(h, f), base, n, v, k) == numeral(h, base, n, v, k);
{
    match h { nil => {} cons(c, h0) => {
        if c == ';' {} else if n <= 0 {} else if digit(c, base) >= base {} else if v >= 1099511627776 {}
        else { numeral_append(h0, f, base, n - 1, shift(v, base) + digit(c, base), k + 1, fs); }
    } }
}

lem numeral_bounds(h: list<u8>, base: i32, n: i32, v: i32, k: i32)
    req 0 <= k &*& 0 <= n;
    ens width(numeral(h, base, n, v, k)) == 0 || k < width(numeral(h, base, n, v, k)) &&
        width(numeral(h, base, n, v, k)) <= k + n + 1 && width(numeral(h, base, n, v, k)) <= k + length(h);
{
    match h { nil => {} cons(c, h0) => {
        if c == ';' {} else if n <= 0 {} else if digit(c, base) >= base {} else if v >= 1099511627776 {}
        else { numeral_bounds(h0, base, n - 1, shift(v, base) + digit(c, base), k + 1); }
    } }
}

lem numeral_plain(h: list<u8>, base: i32, n: i32, v: i32, k: i32, j: i32)
    req 0 <= j &*& 0 <= k &*& j < width(numeral(h, base, n, v, k)) - k &*& base <= 256;
    ens !delim(nth(j, h));
{
    match h { nil => {} cons(c, h0) => {
        if c == ';' {} else if j == 0 { digit_plain(c, base); } else { numeral_plain(h0, base, n - 1, shift(v, base) + digit(c, base), k + 1, j - 1); }
    } }
}

lem entity_append(h: list<u8>, f: list<u8>, fs: list<u8>)
    req length(h) >= 7 || has_stop(h, fs);
    ens entity(append(h, f)) == entity(h);
{
    match h { nil => {} cons(c, h1) => {
        if c == '#' {
            match h1 {
                nil => {}
                cons(d, h2) => {
                    if d == 'x' || d == 'X' { numeral_append(h2, f, 16, 4, 0, 3, fs); } else { numeral_append(h1, f, 10, 5, 0, 2, fs); }
                }
            }
        } else { numeral_append(h, f, 256, 4, 0, 1, fs); }
    } }
}

lem entity_bounds(h: list<u8>)
    req true;
    ens width(entity(h)) == 0 || 1 < width(entity(h)) && width(entity(h)) <= 8 && width(entity(h)) <= 1 + length(h);
{
    match h { nil => {} cons(c, h1) => {
        if c == '#' {
            match h1 { nil => {} cons(d, h2) => { numeral_bounds(h2, 16, 4, 0, 3); numeral_bounds(h1, 10, 5, 0, 2); } }
        } else { numeral_bounds(h, 256, 4, 0, 1); }
    } }
}

lem entity_plain(h: list<u8>, j: i32)
    req 0 <= j &*& j < width(entity(h)) - 1;
    ens !delim(nth(j, h));
{
    match h { nil => {} cons(c, h1) => {
        if c == '#' {
            match h1 { nil => {} cons(d, h2) => {
                if d == 'x' || d == 'X' {
                    if j < 1 {} else if j < 2 { assert j == 1; } else { numeral_plain(h2, 16, 4, 0, 3, j - 2); }
                } else {
                    if j < 1 {} else { numeral_plain(h1, 10, 5, 0, 2, j - 1); }
                }
            } }
        } else { numeral_plain(h, 256, 4, 0, 1, j); }
    } }
}

lem slashes_bounds(h: list<u8>, n: i32)
    req 0 <= n;
    ens 0 <= slashes(h, n) &*& slashes(h, n) <= n &*& slashes(h, n) <= length(h);
{
    match h { nil => {} cons(c, h0) => { if n > 0 && (c == 0 || c == '\\') { slashes_bounds(h0, n - 1); } } }
}

lem slashes_plain(h: list<u8>, n: i32, j: i32)
    req 0 <= j &*& j < slashes(h, n);
    ens nth(j, h) == 0 || nth(j, h) == '\\';
{
    match h { nil => {} cons(c, h0) => { if j > 0 { slashes_plain(h0, n - 1, j - 1); } } }
}

lem slashes_append(h: list<u8>, f: list<u8>, n: i32, fs: list<u8>)
    req 0 <= n &*& (length(h) > n || has_stop(h, fs));
    ens slashes(append(h, f), n) == slashes(h, n) &*& !has_stop(h, fs) || slashes(h, n) < length(h) && has_stop(drop(slashes(h, n), h), fs);
{
    match h { nil => {} cons(c, h0) => { if n > 0 && (c == 0 || c == '\\') { slashes_append(h0, f, n - 1, fs); } } }
}

lem has_stop_in(h: list<u8>, fs: list<u8>) -> i32
    req has_stop(h, fs) == true;
    ens 0 <= result &*& result < length(h) &*& stop(nth(result, h), fs) == true;
{
    match h { nil => {} cons(c, h0) => { if stop(c, fs) { return 0; } else { let i = has_stop_in(h0, fs); return i + 1; } } }
}

lem has_stop_at(h: list<u8>, i: i32, fs: list<u8>)
    req 0 <= i &*& i < length(h) &*& stop(nth(i, h), fs) == true;
    ens has_stop(h, fs) == true;
{
    match h { nil => {} cons(x, t) => { if i > 0 { has_stop_at(t, i - 1, fs); } } }
}

lem first_bounds(h: list<u8>)
    req true;
    ens 0 <= width(first(h)) &*& width(first(h)) <= 8 &*& width(first(h)) <= length(h) &*& (width(first(h)) > 0 || length(h) <= 7);
{
    let k = slashes(h, 7);
    slashes_bounds(h, 7);
    length_drop(k, h);
    match drop(k, h) { nil => {} cons(c, t) => {
        entity_bounds(t);
        hex2_long(t);
        hex4_long(t);
    } }
}

// What follows changes nothing about the first character, once 8 bytes or a delimiter are there.
lem first_append(h: list<u8>, f: list<u8>, fs: list<u8>)
    req length(h) >= 8 || has_stop(h, fs);
    ens first(append(h, f)) == first(h) &*& width(first(h)) > 0;
{
    let k = slashes(h, 7);
    slashes_bounds(h, 7);
    slashes_append(h, f, 7, fs);
    drop_append_l(k, h, f);
    if k > 0 { nth_append(h, f, k - 1); }
    first_bounds(h);
    length_drop(k, h);
    match drop(k, h) {
        nil => {}
        cons(c, t) => {
            if !has_stop(h, fs) || !stop(c, fs) {
                if k == 0 && c == '%' { hex2_append(t, f, fs); }
                if k == 0 && c == '&' { entity_append(t, f, fs); }
                if k <= 3 && c == 'x' { hex2_append(t, f, fs); }
                if k <= 3 && c == 'u' { hex4_append(t, f, fs); }
            }
        }
    }
}

// A delimiter is never part of an escape; it can only be the character itself.
lem first_stop(h: list<u8>, j: i32)
    req 0 <= j &*& j < width(first(h)) &*& delim(nth(j, h)) == true;
    ens byte(first(h)) == nth(j, h);
{
    let k = slashes(h, 7);
    slashes_bounds(h, 7);
    if j < k { slashes_plain(h, 7, j); }
    match drop(k, h) { nil => {} cons(c, t) => {
        length_drop(k, h);
        first_bounds(h);
        nth_drop(j - k, k, h);
        if j > k {
            if k == 0 && c == '%' { hex2_plain(t, j - k - 1); }
            if k == 0 && c == '&' { entity_plain(t, j - k - 1); }
            if k > 0 && c == 'x' { hex2_plain(t, j - k - 1); }
            if k > 0 && c == 'u' { hex4_plain(t, j - k - 1); }
        }
    } }
}

lem reads_bounds(p: list<u8>, h: list<u8>)
    req true;
    ens reads(p, h) == -1 || length(p) <= reads(p, h) && reads(p, h) <= 8 * length(p) && reads(p, h) <= length(h);
{
    match p { nil => {} cons(c, p0) => {
        first_bounds(h);
        reads_bounds(p0, drop(width(first(h)), h));
        length_drop(width(first(h)), h);
    } }
}

lem reads_append(p: list<u8>, h: list<u8>, f: list<u8>, fs: list<u8>)
    req free_of(p, fs) == true &*& length(h) >= 8 * length(p) || has_stop(h, fs);
    ens reads(p, append(h, f)) == reads(p, h);
{
    match p { nil => {} cons(c, p0) => {
        let n = width(first(h));
        first_append(h, f, fs);
        first_bounds(h);
        length_drop(n, h);
        drop_append_l(n, h, f);
        if byte(first(h)) == c {
            if has_stop(h, fs) {
                let j = has_stop_in(h, fs);
                if j < n { first_stop(h, j); }
                nth_drop(j - n, n, h);
                has_stop_at(drop(n, h), j - n, fs);
            }
            reads_append(p0, drop(n, h), f, fs);
        }
    } }
}

lem reads_no_stop(p: list<u8>, h: list<u8>, j: i32, fs: list<u8>)
    req free_of(p, fs) == true &*& 0 <= j &*& j < length(p) &*& j < length(h) &*& stop(nth(j, h), fs) == true;
    ens reads(p, h) == -1;
{
    match p { nil => {} cons(c, p0) => {
        let n = width(first(h));
        first_bounds(h);
        if j < n { first_stop(h, j); }
        else {
            length_drop(n, h);
            nth_drop(j - n, n, h);
            if n > 0 { reads_no_stop(p0, drop(n, h), j - n, fs); }
        }
    } }
}

lem written_bounds(p: list<u8>, h: list<u8>)
    req true;
    ens 0 <= written(p, h) &*& written(p, h) <= length(h) &*& written(p, h) <= 8 * length(p) &*& written(p, h) == 0 || written(p, h) >= length(p);
{
    reads_bounds(p, h);
    if prefix(p, h) { prefix_length(p, h); }
}

lem buckets_at(ps: list<list<u8>>, hs: list<usize>, t: i32, i: i32, s: salt, few: usize)
    req buckets_from(ps, hs, t, s, few) == true &*& 0 <= i &*& i < length(hs);
    ens nth(i, hs) == bucket(ps, t + i, s, few);
{
    match hs { nil => {} cons(h, hs0) => { if i > 0 { buckets_at(ps, hs0, t + 1, i - 1, s, few); } } }
}

lem all_fit_drop(ps: list<list<u8>>, longest: i32, n: i32)
    req all_fit(ps, longest) == true &*& 0 <= n &*& n <= length(ps);
    ens all_fit(drop(n, ps), longest) == true;
{
    match ps { nil => {} cons(p, ps0) => { if n > 0 { all_fit_drop(ps0, longest, n - 1); } } }
}

lem has_dropped(ps: list<list<u8>>, n: i32)
    req 0 <= n &*& n < length(ps);
    ens has(ps, head(drop(n, ps))) == true;
{
    match ps { nil => {} cons(p, ps0) => { if n > 0 { has_dropped(ps0, n - 1); } } }
}

lem probes_fit_at(ws: list<usize>, i: i32)
    req probes_fit(ws) == true &*& 0 <= i &*& i < length(ws);
    ens 3 <= nth(i, ws) &*& nth(i, ws) <= 16;
{
    match ws { nil => {} cons(w, ws0) => { if i > 0 { probes_fit_at(ws0, i - 1); } } }
}

lem take_plus_one<t>(i: i32, xs: list<t>)
    req 0 <= i &*& i < length(xs);
    ens take(i + 1, xs) == append(take(i, xs), [nth(i, xs)]);
{
    match xs { nil => {} cons(x, xs0) => { if i > 0 { take_plus_one(i - 1, xs0); } } }
}

lem put_append<t>(xs: list<t>, y: t, ys: list<t>, z: t)
    req true;
    ens put(length(xs), z, append(xs, cons(y, ys))) == append(xs, cons(z, ys));
{
    match xs { nil => {} cons(x, xs0) => { put_append(xs0, y, ys, z); } }
}

lem nth_put<t>(j: i32, i: i32, x: t, xs: list<t>)
    req 0 <= i &*& i < length(xs);
    ens nth(j, put(i, x, xs)) == (if i == j { x } else { nth(j, xs) }) &*& length(put(i, x, xs)) == length(xs);
{
    match xs { nil => {} cons(y, xs0) => {
        if i > 0 {
            nth_put(j - 1, i - 1, x, xs0);
        }
    } }
}

lem unused(ps: list<list<u8>>, us: list<u8>, h: list<u8>, x: i32, s: salt)
    req all_used(ps, us, s) == true &*& nth(x, us) == 0;
    ens bucket_match(ps, h, x, s) == 0;
{
    match ps { nil => {} cons(p, ps0) => { unused(ps0, us, h, x, s); } }
}

lem all_used_put(ps: list<list<u8>>, us: list<u8>, x: i32, s: salt)
    req all_used(ps, us, s) == true &*& 0 <= x &*& x < length(us);
    ens all_used(ps, put(x, 1, us), s) == true;
{
    match ps { nil => {} cons(p, ps0) => { nth_put(number_of(p, s), x, 1, us); all_used_put(ps0, us, x, s); } }
}

lem zeros_buckets(hs: list<usize>, t: i32, s: salt, few: usize)
    req zeros(hs) == true;
    ens buckets_from(nil, hs, t, s, few) == true;
{
    match hs { nil => {} cons(h, hs0) => { zeros_buckets(hs0, t + 1, s, few); } }
}

lem buckets_below(p: list<u8>, ps: list<list<u8>>, hs: list<usize>, t: i32, s: salt, few: usize)
    req buckets_from(ps, hs, t, s, few) == true &*& home_of(p, s, few) < t;
    ens buckets_from(cons(p, ps), hs, t, s, few) == true;
{
    match hs { nil => {} cons(h, hs0) => { buckets_below(p, ps, hs0, t + 1, s, few); } }
}

lem buckets_put(p: list<u8>, ps: list<list<u8>>, hs: list<usize>, t: i32, s: salt, few: usize)
    req buckets_from(ps, hs, t, s, few) == true &*& t <= home_of(p, s, few) &*& home_of(p, s, few) < t + length(hs);
    ens buckets_from(cons(p, ps), put(home_of(p, s, few) - t, 1 + length(ps), hs), t, s, few) == true;
{
    match hs { nil => {} cons(h, hs0) => {
        if home_of(p, s, few) == t { buckets_below(p, ps, hs0, t + 1, s, few); } else { buckets_put(p, ps, hs0, t + 1, s, few); }
    } }
}

lem free_put(p: list<u8>, fs: list<u8>, c: i32)
    req free_of(p, fs) == true &*& length(fs) == 256 &*& 0 <= c &*& c < 256;
    ens free_of(p, put(c, 0, fs)) == true;
{
    match p { nil => {} cons(d, p0) => { nth_put(d, c, 0, fs); free_put(p0, fs, c); } }
}

lem all_free_put(ps: list<list<u8>>, fs: list<u8>, c: i32)
    req all_free_of(ps, fs) == true &*& length(fs) == 256 &*& 0 <= c &*& c < 256;
    ens all_free_of(ps, put(c, 0, fs)) == true;
{
    match ps { nil => {} cons(p, ps0) => { free_put(p, fs, c); all_free_put(ps0, fs, c); } }
}

lem free_append(p: list<u8>, c: u8, fs: list<u8>)
    req free_of(p, fs) == true &*& !stop(c, fs);
    ens free_of(append(p, [c]), fs) == true;
{
    match p { nil => {} cons(d, p0) => { free_append(p0, c, fs); } }
}

lem has_word_append(ws: list<usize>, w: usize, v: i32)
    req true;
    ens has_word(append(ws, [w]), v) == (has_word(ws, v) || w == v);
{
    match ws { nil => {} cons(x, ws0) => { has_word_append(ws0, w, v); } }
}

lem all_probed_append(ps: list<list<u8>>, ws: list<usize>, w: usize)
    req all_probed(ps, ws) == true;
    ens all_probed(ps, append(ws, [w])) == true;
{
    match ps { nil => {} cons(p, ps0) => { has_word_append(ws, w, probe(length(p))); all_probed_append(ps0, ws, w); } }
}

lem probes_fit_append(ws: list<usize>, w: usize)
    req probes_fit(ws) == true &*& 3 <= w &*& w <= 16;
    ens probes_fit(append(ws, [w])) == true;
{
    match ws { nil => {} cons(x, ws0) => { probes_fit_append(ws0, w); } }
}

lem all_fit_up(ps: list<list<u8>>, longest: i32, longest1: i32)
    req all_fit(ps, longest) == true &*& longest <= longest1;
    ens all_fit(ps, longest1) == true;
{
    match ps { nil => {} cons(p, ps0) => { all_fit_up(ps0, longest, longest1); } }
}

lem all_long_down(ps: list<list<u8>>, shortest: i32, shortest1: i32)
    req all_long(ps, shortest) == true &*& shortest1 <= shortest;
    ens all_long(ps, shortest1) == true;
{
    match ps { nil => {} cons(p, ps0) => { all_long_down(ps0, shortest, shortest1); } }
}

lem all_long_drop(ps: list<list<u8>>, shortest: i32, n: i32)
    req all_long(ps, shortest) == true &*& 0 <= n &*& n <= length(ps);
    ens all_long(drop(n, ps), shortest) == true;
{
    match ps { nil => {} cons(p, ps0) => { if n > 0 { all_long_drop(ps0, shortest, n - 1); } } }
}

// A match would contain the delimiter.
lem stop_in(p: list<u8>, h: list<u8>, j: i32, fs: list<u8>)
    req free_of(p, fs) == true &*& 0 <= j &*& j < length(p) &*& j < length(h) &*& stop(nth(j, h), fs) == true;
    ens !prefix(p, h);
{
    match p { nil => {} cons(c, p0) => { match h { nil => {} cons(x, h0) => { if j > 0 { stop_in(p0, h0, j - 1, fs); } } } } }
}

lem no_match(ps: list<list<u8>>, h: list<u8>, j: i32, fs: list<u8>)
    req all_free_of(ps, fs) == true &*& all_long(ps, j + 1) == true &*& 0 <= j &*& j < length(h) &*& stop(nth(j, h), fs) == true;
    ens longest_match(ps, h) == 0;
{
    match ps { nil => {} cons(p, ps0) => { stop_in(p, h, j, fs); reads_no_stop(p, h, j, fs); no_match(ps0, h, j, fs); } }
}

// If the last byte of the shortest possible match is a delimiter, no match begins up to there.
lem skip_harmless(ps: list<list<u8>>, h: list<u8>, d: i32, j: i32, k: i32, fs: list<u8>)
    req all_free_of(ps, fs) == true &*& all_long(ps, j + 1) == true &*& 0 <= j &*& j < length(h) &*& stop(nth(j, h), fs) == true &*& 0 <= d &*& d <= j + 1 &*& d <= k;
    ens masked(ps, h, 0) == append(take(d, h), masked(ps, drop(d, h), 0)) &*& carry_after(ps, h, 0, k) == carry_after(ps, drop(d, h), 0, k - d);
{
    match h { nil => {} cons(x, t) => {
        if d > 0 {
            no_match(ps, h, j, fs);
            if d > 1 {
                all_long_down(ps, j + 1, j);
                skip_harmless(ps, t, d - 1, j - 1, k - 1, fs);
            }
        }
    } }
}

lem put_next<t>(k: i32, h: t, ns: list<t>)
    req 0 <= k &*& k < length(ns);
    ens take(k + 1, put(k, h, ns)) == append(take(k, ns), [h]);
{
    match ns { nil => {} cons(n, ns0) => { if k > 0 { put_next(k - 1, h, ns0); } } }
}

lem take_more<t>(i: i32, d: i32, m: list<t>)
    req 0 <= i &*& 0 <= d &*& i + d <= length(m);
    ens take(i + d, m) == append(take(i, m), take(d, drop(i, m)));
{
    match m { nil => {} cons(x, m0) => { if i > 0 { take_more(i - 1, d, m0); } } }
}

// `d` more bytes of `bs` are as they should be, so `d` more are done.
lem skip_done(i: i32, d: i32, m: list<u8>, bs: list<u8>, rest: list<u8>)
    req 0 <= i &*& 0 <= d &*& i + d <= length(bs) &*& length(m) == length(bs) &*& drop(i, m) == append(take(d, drop(i, bs)), rest);
    ens append(take(i, m), drop(i, bs)) == append(take(i + d, m), drop(i + d, bs)) &*& drop(i + d, m) == rest;
{
    take_more(i, d, m);
    drop_drop_(d, i, bs);
    drop_drop_(d, i, m);
    append_take_drop_n(drop(i, bs), d);
    append_assoc(take(i, m), take(d, drop(i, bs)), drop(i + d, bs));
    take_append_l(d, take(d, drop(i, bs)), rest);
    drop_append(d, take(d, drop(i, bs)), rest);
}

lem only_delims_at(fs: list<u8>, t: i32, i: i32)
    req only_delims(fs, t) == true &*& 0 <= i &*& i < length(fs) &*& nth(i, fs) != 0;
    ens delim(t + i) == true;
{
    match fs { nil => {} cons(f, fs0) => { if i > 0 { only_delims_at(fs0, t + 1, i - 1); } } }
}

lem only_delims_put(fs: list<u8>, t: i32, i: i32)
    req only_delims(fs, t) == true &*& 0 <= i &*& i < length(fs);
    ens only_delims(put(i, 0, fs), t) == true;
{
    match fs { nil => {} cons(f, fs0) => { if i > 0 { only_delims_put(fs0, t + 1, i - 1); } } }
}

lem only_delims_append(fs: list<u8>, t: i32, f: u8)
    req only_delims(fs, t) == true &*& f == 0 || delim(t + length(fs));
    ens only_delims(append(fs, [f]), t) == true;
{
    match fs { nil => {} cons(f0, fs0) => { only_delims_append(fs0, t + 1, f); } }
}

lem prefix_take(w: i32, p: list<u8>, q: list<u8>)
    req prefix(p, q) == true &*& 0 <= w &*& w <= length(p);
    ens prefix(take(w, p), q) == true;
{
    match p { nil => {} cons(c, p0) => { match q { nil => {} cons(d, q0) => { if w > 0 { prefix_take(w - 1, p0, q0); } } } } }
}

lem prefix_self(p: list<u8>)
    req true;
    ens prefix(p, p) == true;
{
    match p { nil => {} cons(c, p0) => { prefix_self(p0); } }
}

lem prefix_through(w: i32, p: list<u8>, q: list<u8>)
    req prefix(p, q) == true &*& 0 <= w &*& w <= length(p);
    ens prefix(take(w, p), q) == true;
{
    prefix_take(w, p, q);
}

// The hash of `w` bytes depends on these alone.
lem number_take(w: i32, p: list<u8>, q: list<u8>, s: salt)
    req 3 <= w &*& w <= 16 &*& w <= length(p) &*& prefix(take(w, p), q) == true;
    ens number(p, w, s) == number(q, w, s);
{
    prefix_self(p);
    prefix_take(w, p, p);
    number_prefix(take(w, p), p, s);
    number_prefix(take(w, p), q, s);
}

// If `h` reads as `p`, then the characters read from `h` are those of `p`.
lem same_reading(p: list<u8>, ds: list<u8>, h: list<u8>, w: i32, cap: i32, fs: list<u8>)
    req reads(p, h) >= 0 &*& free_of(p, fs) == true &*& decoded(ds, h, cap, fs) == true &*& 0 <= w &*& w <= length(p) &*& w <= cap;
    ens w <= length(ds) &*& prefix(take(w, p), ds) == true;
{
    match p { nil => {} cons(c, p0) => {
        if w > 0 {
            match ds { nil => {} cons(d, ds0) => {
                let n = width(first(h));
                first_bounds(h);
                reads_bounds(ds0, drop(n, h));
                length_drop(n, h);
                drop_drop_(reads(ds0, drop(n, h)), n, h);
                same_reading(p0, ds0, drop(n, h), w - 1, cap - 1, fs);
            } }
        }
    } }
}

lem take_less<t>(a: i32, n: i32, xs: list<t>)
    req 0 <= a &*& a <= n &*& n <= length(xs);
    ens take(a, take(n, xs)) == take(a, xs);
{
    match xs { nil => {} cons(x, xs0) => { if a > 0 { take_less(a - 1, n - 1, xs0); } } }
}

lem prefix_trans(p: list<u8>, q: list<u8>, h: list<u8>)
    req prefix(p, q) == true &*& prefix(q, h) == true;
    ens prefix(p, h) == true;
{
    match p { nil => {} cons(c, p0) => { match q { nil => {} cons(d, q0) => { match h { nil => {} cons(e, h0) => { prefix_trans(p0, q0, h0); } } } } } }
}

// If `p` does not begin like the characters read from `h`, then `h` does not read as `p`.
lem far_reads(ps: list<list<u8>>, p: list<u8>, ds: list<u8>, h: list<u8>, w: i32, fs: list<u8>)
    req has(ps, p) == true &*& all_free_of(ps, fs) == true &*& decoded(ds, h, 16, fs) == true &*& 0 <= w &*& w <= length(p) &*& w <= 16;
    ens reads(p, h) < 0 || prefix(take(w, p), ds) == true;
{
    match ps { nil => {} cons(q, ps0) => {
        if q == p { if reads(p, h) >= 0 { same_reading(p, ds, h, w, 16, fs); } }
        else { far_reads(ps0, p, ds, h, w, fs); }
    } }
}

lem begins_or_not(ps: list<list<u8>>, p: list<u8>, plain: bool, cs: list<u8>, m: i32, h: list<u8>, fs: list<u8>)
    req has(ps, p) == true &*& all_free_of(ps, fs) == true &*& decoded(upcoming(plain, cs, m, h), h, 16, fs) == true;
    ens reads(p, h) < 0 || prefix(upcoming(true, nil, 0, p), if plain { h } else { take(m, cs) }) == true;
{
    let w = if length(p) < 16 { length(p) } else { 16 };
    let ds = upcoming(plain, cs, m, h);
    far_reads(ps, p, ds, h, w, fs);
    if plain && reads(p, h) >= 0 {
        prefix_self(h);
        prefix_take(if length(h) < 16 { length(h) } else { 16 }, h, h);
        prefix_trans(take(w, p), ds, h);
    }
}

// Two lookups are enough to find all patterns with `w` hashed bytes: one with
// the text as it is and one with its escapes undone.
lem class_bound(ps: list<list<u8>>, h: list<u8>, w: i32, ds: list<u8>, fs: list<u8>, s: salt, r: i32)
    req all_free_of(ps, fs) == true &*& 3 <= w &*& w <= 16 &*& 0 <= r &*&
        length(h) < w || bucket_match(ps, h, number(h, w, s), s) <= r &*&
        starts_zero(h) || decoded(ds, h, 16, fs) && (length(ds) < w || bucket_match(ps, h, number(ds, w, s), s) <= r);
    ens class_match(ps, h, w) <= r;
{
    match ps { nil => {} cons(p, ps0) => {
        if length(h) >= w { bucket_match_nonneg(ps0, h, number(h, w, s), s); }
        bucket_match_nonneg(ps0, h, number(ds, w, s), s);
        class_bound(ps0, h, w, ds, fs, s, r);
        if probe(length(p)) == w && written(p, h) > 0 {
            prefix_self(p);
            if prefix(p, h) {
                prefix_length(p, h);
                prefix_take(w, p, h);
                number_take(w, p, h, s);
            }
            if !starts_zero(h) && reads(p, h) > 0 {
                same_reading(p, ds, h, w, 16, fs);
                number_take(w, p, ds, s);
            }
        }
    } }
}

lem plain_reads(k: i32, h: list<u8>)
    req 0 <= k &*& k <= length(h) &*& plain(take(k, h)) == true;
    ens reads(take(k, h), h) == k;
{
    match h { nil => {} cons(c, h0) => {
        if k > 0 {
            plain_reads(k - 1, h0);
            assert slashes(h, 7) == 0;
            assert first(h) == glyph(1, c);
        }
    } }
}

lem plain_drop(h: list<u8>, a: i32, d: i32)
    req plain(take(a, h)) == true &*& 0 <= d &*& d <= a &*& a <= length(h);
    ens plain(take(a - d, drop(d, h))) == true;
{
    match h { nil => {} cons(c, h0) => { if d > 0 { plain_drop(h0, a - 1, d - 1); } } }
}

lem plain_less(h: list<u8>, a: i32, d: i32)
    req plain(take(a, h)) == true &*& 0 <= d &*& d <= a &*& a <= length(h);
    ens plain(take(d, h)) == true;
{
    match h { nil => {} cons(c, h0) => { if d > 0 { plain_less(h0, a - 1, d - 1); } } }
}

lem plain_append(h: list<u8>, c: u8)
    req plain(h) == true &*& !escape(c);
    ens plain(append(h, [c])) == true;
{
    match h { nil => {} cons(d, h0) => { plain_append(h0, c); } }
}

lem reads_one_more(ds: list<u8>, c: u8, h: list<u8>)
    req reads(ds, h) >= 0 &*& width(first(drop(reads(ds, h), h))) > 0 &*& byte(first(drop(reads(ds, h), h))) == c;
    ens reads(append(ds, [c]), h) == reads(ds, h) + width(first(drop(reads(ds, h), h)));
{
    match ds { nil => {} cons(d, ds0) => {
        let n = width(first(h));
        first_bounds(h);
        reads_bounds(ds0, drop(n, h));
        length_drop(n, h);
        drop_drop_(reads(ds0, drop(n, h)), n, h);
        reads_one_more(ds0, c, drop(n, h));
    } }
}

lem quiet_more(ps: list<list<u8>>, h: list<u8>, d: i32)
    req quiet(ps, h, d) == true &*& 0 <= d &*& longest_match(ps, drop(d, h)) == 0;
    ens quiet(ps, h, d + 1) == true;
{
    match h { nil => {} cons(x, t) => { if d > 0 { quiet_more(ps, t, d - 1); } else { match t { nil => {} cons(y, u) => {} } } } }
}

lem quiet_harmless(ps: list<list<u8>>, h: list<u8>, d: i32, k: i32)
    req quiet(ps, h, d) == true &*& 0 <= d &*& d <= length(h) &*& d <= k;
    ens masked(ps, h, 0) == append(take(d, h), masked(ps, drop(d, h), 0)) &*& carry_after(ps, h, 0, k) == carry_after(ps, drop(d, h), 0, k - d);
{
    match h { nil => {} cons(x, t) => { if d > 0 { quiet_harmless(ps, t, d - 1, k - 1); } } }
}

lem quiet_done(ps: list<list<u8>>, i: i32, d: i32, m: list<u8>, bs: list<u8>, k: i32)
    req quiet(ps, drop(i, bs), d) == true &*& 0 <= i &*& 0 <= d &*& i + d <= k &*& k <= length(bs) &*& length(m) == length(bs) &*&
        drop(i, m) == masked(ps, drop(i, bs), 0);
    ens append(take(i, m), drop(i, bs)) == append(take(i + d, m), drop(i + d, bs)) &*& drop(i + d, m) == masked(ps, drop(i + d, bs), 0) &*&
        carry_after(ps, drop(i, bs), 0, k - i) == carry_after(ps, drop(i + d, bs), 0, k - (i + d));
{
    length_drop(i, bs);
    quiet_harmless(ps, drop(i, bs), d, k - i);
    drop_drop_(d, i, bs);
    skip_done(i, d, m, bs, masked(ps, drop(i + d, bs), 0));
}

lem clean_drop(until: i32, i: i32, d: i32, bs: list<u8>)
    req clean(until, i, bs) == true &*& 0 <= i &*& 0 <= d &*& until <= length(bs) &*& i + d <= length(bs);
    ens clean(until, i + d, bs) == true;
{
    if i + d < until {
        length_drop(i, bs);
        plain_drop(drop(i, bs), until - i, d);
        drop_drop_(d, i, bs);
    }
}

lem clean_near(until: i32, i: i32, bs: list<u8>)
    req clean(until, i, bs) == true &*& 0 <= i &*& i <= until &*& until <= length(bs) &*& until == length(bs) || until - i >= 16;
    ens plain(upcoming(true, nil, 0, drop(i, bs))) == true;
{
    length_drop(i, bs);
    plain_less(drop(i, bs), until - i, if length(bs) - i < 16 { length(bs) - i } else { 16 });
}

lem stop_quiet(ps: list<list<u8>>, i: i32, d: i32, j: i32, m: list<u8>, bs: list<u8>, k: i32, fs: list<u8>)
    req all_free_of(ps, fs) == true &*& all_long(ps, j + 1) == true &*& 0 <= i &*& 0 <= j &*& i + j < length(bs) &*& stop(nth(j, drop(i, bs)), fs) == true &*&
        0 <= d &*& d <= j + 1 &*& i + d <= k &*& k <= length(bs) &*& length(m) == length(bs) &*& drop(i, m) == masked(ps, drop(i, bs), 0);
    ens append(take(i, m), drop(i, bs)) == append(take(i + d, m), drop(i + d, bs)) &*& drop(i + d, m) == masked(ps, drop(i + d, bs), 0) &*&
        carry_after(ps, drop(i, bs), 0, k - i) == carry_after(ps, drop(i + d, bs), 0, k - (i + d));
{
    length_drop(i, bs);
    skip_harmless(ps, drop(i, bs), d, j, k - i, fs);
    drop_drop_(d, i, bs);
    skip_done(i, d, m, bs, masked(ps, drop(i + d, bs), 0));
}

lem one_done(ps: list<list<u8>>, i: i32, before: i32, m: list<u8>, bs: list<u8>, k: i32)
    req 0 <= i &*& i < k &*& k <= length(bs) &*& length(m) == length(bs) &*& drop(i, m) == masked(ps, drop(i, bs), before);
    ens covered(append(take(i, m), drop(i, bs)), i, max_(before, longest_match(ps, drop(i, bs)))) == append(take(i + 1, m), drop(i + 1, bs)) &*&
        drop(i + 1, m) == masked(ps, drop(i + 1, bs), max_(0, max_(before, longest_match(ps, drop(i, bs))) - 1)) &*&
        carry_after(ps, drop(i, bs), before, k - i) == carry_after(ps, drop(i + 1, bs), max_(0, max_(before, longest_match(ps, drop(i, bs))) - 1), k - (i + 1));
{
    drop_n_plus_one(i, bs);
    drop_n_plus_one(i, m);
    take_plus_one(i, m);
    put_append(take(i, m), nth(i, bs), drop(i + 1, bs), '*');
    append_assoc(take(i, m), [nth(i, m)], drop(i + 1, bs));
}

lem carry_after_none(ps: list<list<u8>>, h: list<u8>, carry: i32)
    req true;
    ens carry_after(ps, h, carry, 0) == carry;
{
    match h { nil => {} cons(x, t) => {} }
}

// What the arrays say about the k-th pattern.
lem table_at(ps: list<list<u8>>, k: i32, s: salt, few: usize) -> list<u8>
    req 1 <= k &*& k <= length(ps);
    ens drop(length(ps) - k, ps) == cons(result, drop(length(ps) - k + 1, ps)) &*&
        nth(k - 1, nexts(ps, s, few)) == bucket(drop(length(ps) - k + 1, ps), home_of(result, s, few), s, few) &*&
        nth(k, starts(ps)) == nth(k - 1, starts(ps)) + length(result) &*&
        0 <= nth(k - 1, starts(ps)) &*& nth(k, starts(ps)) <= length(flat(ps)) &*&
        take(length(result), drop(nth(k - 1, starts(ps)), flat(ps))) == result;
{
    match ps {
        nil => {}
        cons(p, ps0) => {
            table_lengths(ps0, s, few);
            if k == length(ps) {
                nth_append_r(nexts(ps0, s, few), [bucket(ps0, home_of(p, s, few), s, few)], 0);
                nth_append(starts(ps0), [length(flat(ps0)) + length(p)], k - 1);
                nth_append_r(starts(ps0), [length(flat(ps0)) + length(p)], 0);
                drop_append(length(flat(ps0)), flat(ps0), p);
                return p;
            } else {
                let r = table_at(ps0, k, s, few);
                nth_append(nexts(ps0, s, few), [bucket(ps0, home_of(p, s, few), s, few)], k - 1);
                nth_append(starts(ps0), [length(flat(ps0)) + length(p)], k - 1);
                nth_append(starts(ps0), [length(flat(ps0)) + length(p)], k);
                drop_append_l(nth(k - 1, starts(ps0)), flat(ps0), p);
                take_append_l(length(r), drop(nth(k - 1, starts(ps0)), flat(ps0)), p);
                return r;
            }
        }
    }
}

lem masked_length(ps: list<list<u8>>, h: list<u8>, carry: i32)
    req true;
    ens length(masked(ps, h, carry)) == length(h);
{
    match h {
        nil => {}
        cons(x, t) => { masked_length(ps, t, 0); masked_length(ps, t, max_(carry, longest_match(ps, h)) - 1); }
    }
}

lem prefix_append(p: list<u8>, h: list<u8>, f: list<u8>)
    req length(p) <= length(h);
    ens prefix(p, append(h, f)) == prefix(p, h);
{
    match p { nil => {} cons(x, p0) => { match h { nil => {} cons(y, h0) => { prefix_append(p0, h0, f); } } } }
}

lem stop_blocks(p: list<u8>, h: list<u8>, f: list<u8>, fs: list<u8>)
    req has_stop(h, fs) == true &*& free_of(p, fs) == true;
    ens prefix(p, append(h, f)) == prefix(p, h);
{
    match p { nil => {} cons(x, p0) => { match h { nil => {} cons(y, h0) => {
        if x == y { stop_blocks(p0, h0, f, fs); }
    } } } }
}

// If the rest `h` is long enough, or holds a delimiter, what follows changes nothing about matches at its start.
lem match_settled(ps: list<list<u8>>, h: list<u8>, f: list<u8>, longest: i32, fs: list<u8>)
    req all_fit(ps, longest) == true &*& all_free_of(ps, fs) == true &*& length(h) >= 8 * longest || has_stop(h, fs);
    ens longest_match(ps, append(h, f)) == longest_match(ps, h);
{
    match ps {
        nil => {}
        cons(p, ps0) => {
            match_settled(ps0, h, f, longest, fs);
            if has_stop(h, fs) { stop_blocks(p, h, f, fs); } else { prefix_append(p, h, f); }
            reads_append(p, h, f, fs);
            match h { nil => {} cons(x, t) => {} }
        }
    }
}

// ---- What follows from the rules -------------------------------------------
// Nobody calls these: they say in plain terms what the definitions above amount to.

// A `*.` binding covers only hosts of the form x + "." + s, where x is not empty and does not start with a dot...
lem host_star_sound(s: list<u8>, h: list<u8>) -> list<u8>
    req s != nil &*& host_ok(cons('*', cons('.', s)), h) == true;
    ens h == append(result, cons('.', s)) &*& result != nil &*& head(result) != '.';
{
    match s { nil => {} cons(s1, s2) => {} }
    let n = length(h) - length(s) - 1;
    append_take_drop_n(h, n);
    match h { nil => {} cons(h1, h2) => {} }
    match take(n, h) { nil => {} cons(x1, x2) => {} }
    return take(n, h);
}

// ... and it covers all of them.
lem host_star_complete(s: list<u8>, x: list<u8>)
    req s != nil &*& x != nil &*& head(x) != '.';
    ens host_ok(cons('*', cons('.', s)), append(x, cons('.', s))) == true;
{
    match s { nil => {} cons(s1, s2) => {} }
    match x { nil => {} cons(x1, x2) => {} }
    drop_append(length(x), x, cons('.', s));
}

// Any other binding covers exactly the host it names.
lem host_exact(p: list<u8>, h: list<u8>)
    req !starred(p);
    ens host_ok(p, h) == (p == h);
{
}

// If no key may go here, the value goes through as it came.
lem fill_nothing(es: list<entry>, to: place, f: field, value: list<u8>)
    req !any_opens(es, to, f);
    ens filled(es, to, f, value) == value;
{
    match es { nil => {} cons(e, es0) => { fill_nothing(es0, to, f, value); } }
}

// Two runs with keyrings that differ only in one key, which is not bound to `to`
// (or not allowed in slot `f`), give the same bytes: the output says nothing about that key.
lem fill_no_flow(before: list<entry>, var: list<u8>, stand_in: list<u8>, key1: list<u8>, key2: list<u8>, ps: list<place>, fs: list<field>, after: list<entry>, to: place, f: field, value: list<u8>)
    req !any_covers(ps, to) || !any_field(fs, f);
    ens filled(append(before, cons(entry(var, stand_in, key1, ps, fs), after)), to, f, value)
        == filled(append(before, cons(entry(var, stand_in, key2, ps, fs), after)), to, f, value);
{
    match before {
        nil => {}
        cons(e, before0) => {
            fill_no_flow(before0, var, stand_in, key1, key2, ps, fs, after, to, f, if opens(e, to, f) { swapped(e, value) } else { value });
        }
    }
}

// Which key `unlock` lends does not depend on what any key is.
lem unlock_no_flow(before: list<entry>, var: list<u8>, stand_in: list<u8>, key1: list<u8>, key2: list<u8>, ps: list<place>, fs: list<field>, after: list<entry>, to: place, by_var: bool, want: list<u8>)
    req true;
    ens first_lent(append(before, cons(entry(var, stand_in, key1, ps, fs), after)), to, by_var, want)
        == first_lent(append(before, cons(entry(var, stand_in, key2, ps, fs), after)), to, by_var, want);
{
    match before {
        nil => {}
        cons(e, before0) => { unlock_no_flow(before0, var, stand_in, key1, key2, ps, fs, after, to, by_var, want); }
    }
}

// ---- Scrubbing: how a key may be written -----------------------------------

fix max_(a: i32, b: i32) -> i32 { if a < b { b } else { a } }

// The delimiters: space and what is below it except 0, and " ' , [ ] { }
fix delim(c: i32) -> bool {
    1 <= c && c <= 32 || c == 34 || c == 39 || c == 44 || c == 91 || c == 93 || c == 123 || c == 125
}

// `fs` says which of these are delimiters now: those in no pattern.
fix stop(c: i32, fs: list<u8>) -> bool { delim(c) && nth(c, fs) != 0 }

// One character as a text may have it: how many bytes it takes (0: there is none), and which it is.
inductive glyph = glyph(i32, i32);
fix width(g: glyph) -> i32 { match g { glyph(n, c) => n } }
fix byte(g: glyph) -> i32 { match g { glyph(n, c) => c } }

// The value of a digit, or `base` or more. The digits to base 256 are the letters a to z.
fix digit(c: i32, base: i32) -> i32 {
    if base == 256 { if 97 <= c && c <= 122 { c } else { 256 } }
    else if 48 <= c && c <= 57 { c - 48 }
    else if 97 <= c && c <= 102 { c - 87 }
    else if 65 <= c && c <= 70 { c - 55 }
    else { 256 }
}

// Two hex digits, or 256.
fix hex2(h: list<u8>) -> i32 {
    match h { nil => 256, cons(a, h1) => match h1 { nil => 256, cons(b, h2) =>
        if digit(a, 16) < 16 && digit(b, 16) < 16 { digit(a, 16) * 16 + digit(b, 16) } else { 256 } } }
}

// "00" and two hex digits, or 256.
fix hex4(h: list<u8>) -> i32 {
    match h { nil => 256, cons(a, h1) => match h1 { nil => 256, cons(b, h2) =>
        if a == '0' && b == '0' { hex2(h2) } else { 256 } } }
}

fix shift(v: i32, base: i32) -> i32 { if base == 10 { v * 10 } else if base == 16 { v * 16 } else { v * 256 } }

// `v` and up to `n` more digits, then a semicolon. `k` bytes came before.
fix numeral(h: list<u8>, base: i32, n: i32, v: i32, k: i32) -> glyph {
    match h {
        nil => glyph(0, 0),
        cons(c, h0) =>
            if c == ';' { glyph(k + 1, v) }
            else if n <= 0 || digit(c, base) >= base || v >= 1099511627776 { glyph(0, 0) }
            else { numeral(h0, base, n - 1, shift(v, base) + digit(c, base), k + 1) }
    }
}

// The names amp, lt, gt, quot and apos, read as numbers.
fix named(v: i32) -> i32 {
    if v == 6385008 { '&' } else if v == 27764 { '<' } else if v == 26484 { '>' }
    else if v == 1903521652 { '"' } else if v == 1634758515 { '\'' } else { 256 }
}

// What follows an `&`: `#47;`, `#x2F;`, `amp;`
fix entity(h: list<u8>) -> glyph {
    match h { nil => glyph(0, 0), cons(c, h1) =>
        if c == '#' {
            match h1 { nil => glyph(0, 0), cons(d, h2) =>
                if d == 'x' || d == 'X' { numeral(h2, 16, 4, 0, 3) } else { numeral(h1, 10, 5, 0, 2) } }
        } else { glyph(width(numeral(h, 256, 4, 0, 1)), named(byte(numeral(h, 256, 4, 0, 1)))) } }
}

// How many backslashes and zeros `h` starts with, counted up to `n`.
fix slashes(h: list<u8>, n: i32) -> i32 {
    match h { nil => 0, cons(c, h0) => if n > 0 && (c == 0 || c == '\\') { 1 + slashes(h0, n - 1) } else { 0 } }
}

// What `t` starts with, after `k` backslashes and zeros. The last one was a backslash if `esc`.
fix coded(k: i32, esc: bool, t: list<u8>) -> glyph {
    match t {
        nil => glyph(0, 0),
        cons(c, u) =>
            if k == 0 && c == '%' && hex2(u) < 256 { glyph(3, hex2(u)) }
            else if k == 0 && c == '&' && width(entity(u)) > 0 && byte(entity(u)) < 256 { entity(u) }
            else if k <= 3 && esc && c == 'x' && hex2(u) < 256 { glyph(k + 3, hex2(u)) }
            else if k <= 3 && esc && c == 'u' && hex4(u) < 256 { glyph(k + 5, hex4(u)) }
            else { glyph(k + 1, c) }
    }
}

// The character that `h` starts with: `/`, `\/`, `%2F`, `\u002F`, `\x2F`, `&#47;`, ...
// Zeros before it are skipped, as in UTF-16, and so are backslashes: text that
// was escaped twice has more of them.
fix first(h: list<u8>) -> glyph {
    coded(slashes(h, 7), slashes(h, 7) > 0 && nth(slashes(h, 7) - 1, h) == '\\', drop(slashes(h, 7), h))
}

// How many bytes of `h` it takes to read `p`, or -1 if that is not what it says.
fix reads(p: list<u8>, h: list<u8>) -> i32 {
    match p {
        nil => 0,
        cons(c, p0) =>
            if width(first(h)) > 0 && byte(first(h)) == c && reads(p0, drop(width(first(h)), h)) >= 0 {
                width(first(h)) + reads(p0, drop(width(first(h)), h))
            } else { -1 }
    }
}

fix starts_zero(h: list<u8>) -> bool { match h { nil => true, cons(c, h0) => c == 0 } }

// How many bytes `p` takes at the start of `h`, as it is or with some or all of
// its characters escaped; or 0. Zeros before it are left: they may end the field before.
fix written(p: list<u8>, h: list<u8>) -> i32 {
    max_(if prefix(p, h) { length(p) } else { 0 }, if starts_zero(h) { 0 } else { max_(0, reads(p, h)) })
}

// No byte of `p` is a delimiter.
fix free_of(p: list<u8>, fs: list<u8>) -> bool {
    match p { nil => true, cons(c, p0) => !stop(c, fs) && free_of(p0, fs) }
}

// Only the bytes that `delim` names are marked in `fs`, which begins with the mark of byte `t`.
fix only_delims(fs: list<u8>, t: i32) -> bool {
    match fs { nil => true, cons(f, fs0) => (f == 0 || delim(t)) && only_delims(fs0, t + 1) }
}

fix has_stop(h: list<u8>, fs: list<u8>) -> bool {
    match h { nil => false, cons(c, h0) => stop(c, fs) || has_stop(h0, fs) }
}

// ---- Scrubbing: what must be masked ----------------------------------------

fix put<t>(i: i32, x: t, xs: list<t>) -> list<t> { append(take(i, xs), cons(x, drop(i + 1, xs))) }


// The most bytes that one of the patterns `ps` takes at the start of `h`, or 0.
fix longest_match(ps: list<list<u8>>, h: list<u8>) -> i32 {
    match ps { nil => 0, cons(p, ps0) => max_(written(p, h), longest_match(ps0, h)) }
}

// `h` after byte `i` was dealt with, where a match has `left` bytes to go.
fix covered(h: list<u8>, i: i32, left: i32) -> list<u8> { if left > 0 { put(i, '*', h) } else { h } }

// No match begins in the first `d` bytes of `h`.
fix quiet(ps: list<list<u8>>, h: list<u8>, d: i32) -> bool {
    match h { nil => true, cons(x, t) => d <= 0 || longest_match(ps, h) == 0 && quiet(ps, t, d - 1) }
}

fix has(ps: list<list<u8>>, p: list<u8>) -> bool {
    match ps { nil => false, cons(q, ps0) => q == p || has(ps0, p) }
}

// `h` with every byte of every match masked. The first `carry` bytes are inside a match that began earlier.
fix masked(ps: list<list<u8>>, h: list<u8>, carry: i32) -> list<u8> {
    match h {
        nil => nil,
        cons(x, t) =>
            if max_(carry, longest_match(ps, h)) > 0 { cons('*', masked(ps, t, max_(carry, longest_match(ps, h)) - 1)) }
            else { cons(x, masked(ps, t, 0)) }
    }
}

// The carry after the first `k` bytes of `h`.
fix carry_after(ps: list<list<u8>>, h: list<u8>, carry: i32, k: i32) -> i32 {
    match h {
        nil => carry,
        cons(x, t) =>
            if k <= 0 { carry }
            else if max_(carry, longest_match(ps, h)) > 0 { carry_after(ps, t, max_(carry, longest_match(ps, h)) - 1, k - 1) }
            else { carry_after(ps, t, 0, k - 1) }
    }
}

// ---- Scrubbing: the table ---------------------------------------------------
// Patterns are kept newest first, so the k-th added is the head of the last k.

fix word8(h: list<u8>, o: i32) -> i32 {
    nth(o, h) + nth(o + 1, h) * 256 + nth(o + 2, h) * 65536 + nth(o + 3, h) * 16777216 + nth(o + 4, h) * 4294967296 + nth(o + 5, h) * 1099511627776 + nth(o + 6, h) * 281474976710656 + nth(o + 7, h) * 72057594037927936
}

fix word4(h: list<u8>, o: i32) -> i32 { nth(o, h) + nth(o + 1, h) * 256 + nth(o + 2, h) * 65536 + nth(o + 3, h) * 16777216 }

fix word2(h: list<u8>, o: i32) -> i32 { nth(o, h) + nth(o + 1, h) * 256 }

// The secret constants of a table's hash, and its size less one.
inductive salt = salt(u64, u64, usize);

fix slot_of(j: usize, mask: usize) -> i32 { if j & mask <= mask { j & mask } else { 0 } }

fix mixed(x: i32, y: i32, s: salt) -> i32 {
    match s { salt(a, b, mask) => slot_of((x * a + y * b) / 18446744073709551616 % 4294967296, mask) }
}

// The hash of the first `w` bytes of `h`, for 3 <= w <= 16. All of them go in at once.
fix number(h: list<u8>, w: i32, s: salt) -> i32 {
    if w >= 8 { mixed(word8(h, 0), word8(h, w - 8), s) }
    else if w >= 4 { mixed(word4(h, 0), word4(h, w - 4), s) }
    else { mixed(word2(h, 0), word2(h, 1), s) }
}

// How many bytes of a pattern of length `n` are hashed.
fix probe(n: i32) -> i32 { if n < 16 { n } else { 16 } }

fix number_of(p: list<u8>, s: salt) -> i32 { number(p, probe(length(p)), s) }

// `longest_match`, but only of the patterns that are found by hashing `w` bytes.
fix class_match(ps: list<list<u8>>, h: list<u8>, w: i32) -> i32 {
    match ps { nil => 0, cons(p, ps0) => max_(if probe(length(p)) == w { written(p, h) } else { 0 }, class_match(ps0, h, w)) }
}

// The same, of the patterns with the hash `x`.
fix bucket_match(ps: list<list<u8>>, h: list<u8>, x: i32, s: salt) -> i32 {
    match ps { nil => 0, cons(p, ps0) => max_(if number_of(p, s) == x { written(p, h) } else { 0 }, bucket_match(ps0, h, x, s)) }
}

// Nothing more can be read of a key: the text ends, or a delimiter comes.
fix ended(h: list<u8>, fs: list<u8>) -> bool { width(first(h)) == 0 || stop(byte(first(h)), fs) }

// `ds` are the first 16 characters of `h` with escapes undone, or all there are before the end or a delimiter.
fix decoded(ds: list<u8>, h: list<u8>, cap: i32, fs: list<u8>) -> bool {
    reads(ds, h) >= 0 && (length(ds) >= cap || ended(drop(reads(ds, h), h), fs))
}

// The next characters, at most 16: `h` itself if it is `plain`, else the first `m` of `cs`.
fix upcoming(plain: bool, cs: list<u8>, m: i32, h: list<u8>) -> list<u8> {
    if plain { take(if length(h) < 16 { length(h) } else { 16 }, h) } else { take(m, cs) }
}

// No byte that an escape may begin with.
fix escape(c: i32) -> bool { c == 0 || c == '\\' || c == '%' || c == '&' }
fix plain(h: list<u8>) -> bool { match h { nil => true, cons(c, h0) => !escape(c) && plain(h0) } }
fix clean(until: i32, i: i32, bs: list<u8>) -> bool { until <= i || plain(take(until - i, drop(i, bs))) }

fix classes_match(ps: list<list<u8>>, h: list<u8>, ws: list<usize>) -> i32 {
    match ws { nil => 0, cons(w, ws0) => max_(class_match(ps, h, w), classes_match(ps, h, ws0)) }
}

fix has_word(ws: list<usize>, w: i32) -> bool {
    match ws { nil => false, cons(v, ws0) => v == w || has_word(ws0, w) }
}

fix all_probed(ps: list<list<u8>>, ws: list<usize>) -> bool {
    match ps { nil => true, cons(p, ps0) => has_word(ws, probe(length(p))) && all_probed(ps0, ws) }
}

fix probes_fit(ws: list<usize>) -> bool {
    match ws { nil => true, cons(w, ws0) => 3 <= w && w <= 16 && probes_fit(ws0) }
}

fix all_fit(ps: list<list<u8>>, longest: i32) -> bool {
    match ps { nil => true, cons(p, ps0) => length(p) >= 3 && length(p) <= longest && all_fit(ps0, longest) }
}

fix all_long(ps: list<list<u8>>, shortest: i32) -> bool {
    match ps { nil => true, cons(p, ps0) => length(p) >= shortest && all_long(ps0, shortest) }
}

// 1 + the index of the newest pattern with number `t`, or 0.
// The place in `heads` for the hash `x`.
fix home(x: usize, few: usize) -> i32 { slot_of(x, few) }
fix home_of(p: list<u8>, s: salt, few: usize) -> i32 { home(number_of(p, s), few) }

fix bucket(ps: list<list<u8>>, t: i32, s: salt, few: usize) -> i32 {
    match ps { nil => 0, cons(p, ps0) => if home_of(p, s, few) == t { 1 + length(ps0) } else { bucket(ps0, t, s, few) } }
}

fix buckets_from(ps: list<list<u8>>, hs: list<usize>, t: i32, s: salt, few: usize) -> bool {
    match hs { nil => true, cons(h, hs0) => h == bucket(ps, t, s, few) && buckets_from(ps, hs0, t + 1, s, few) }
}

// `us` is not zero where a pattern has its hash.
fix all_used(ps: list<list<u8>>, us: list<u8>, s: salt) -> bool {
    match ps { nil => true, cons(p, ps0) => nth(number_of(p, s), us) != 0 && all_used(ps0, us, s) }
}

fix zeros(hs: list<usize>) -> bool { match hs { nil => true, cons(h, hs0) => h == 0 && zeros(hs0) } }

fix nexts(ps: list<list<u8>>, s: salt, few: usize) -> list<usize> {
    match ps { nil => nil, cons(p, ps0) => append(nexts(ps0, s, few), [bucket(ps0, home_of(p, s, few), s, few)]) }
}

fix flat(ps: list<list<u8>>) -> list<u8> {
    match ps { nil => nil, cons(p, ps0) => append(flat(ps0), p) }
}

fix starts(ps: list<list<u8>>) -> list<usize> {
    match ps { nil => [0], cons(p, ps0) => append(starts(ps0), [length(flat(ps0)) + length(p)]) }
}

fix all_free_of(ps: list<list<u8>>, fs: list<u8>) -> bool {
    match ps { nil => true, cons(p, ps0) => free_of(p, fs) && all_free_of(ps0, fs) }
}

// `b` may be cut after `k` bytes: no match that begins before the cut can depend on what comes after `b`.
fix cut_ok(b: list<u8>, k: i32, longest: i32, fs: list<u8>) -> bool {
    0 <= k && k <= length(b) && (k == 0 || k + 8 * longest <= length(b) + 1 || stop(nth(k - 1, b), fs))
}

lem carry_hides(ps: list<list<u8>>, h: list<u8>, carry: i32, j: i32)
    req 0 <= j &*& j < length(h) &*& j < max_(carry, longest_match(ps, h));
    ens nth(j, masked(ps, h, carry)) == '*';
{
    match h { nil => {} cons(x, t) => { if j > 0 { carry_hides(ps, t, max_(carry, longest_match(ps, h)) - 1, j - 1); } } }
}

// Every byte of every occurrence of a pattern is masked: if `p` is written at `i`, byte `j` of it is '*'.
lem masked_hides(ps: list<list<u8>>, h: list<u8>, carry: i32, p: list<u8>, i: i32, j: i32)
    req has(ps, p) == true &*& 0 <= i &*& i <= j &*& j < i + written(p, drop(i, h)) &*& i <= length(h);
    ens nth(j, masked(ps, h, carry)) == '*';
{
    match h {
        nil => { written_bounds(p, h); }
        cons(x, t) => {
            if i == 0 {
                match_at_least(ps, h, p);
                written_bounds(p, h);
                carry_hides(ps, h, carry, j);
            } else {
                masked_hides(ps, t, max_(carry, longest_match(ps, h)) - 1, p, i - 1, j - 1);
                masked_hides(ps, t, 0, p, i - 1, j - 1);
            }
        }
    }
}

// Byte `j` of `h` is part of an occurrence of a pattern.
fix inside(ps: list<list<u8>>, h: list<u8>, j: i32) -> bool {
    match h { nil => false, cons(x, t) => 0 <= j && (j < longest_match(ps, h) || j > 0 && inside(ps, t, j - 1)) }
}

// Every other byte is left as it is.
lem masked_keeps(ps: list<list<u8>>, h: list<u8>, carry: i32, j: i32)
    req 0 <= j &*& j < length(h) &*& carry <= j &*& !inside(ps, h, j);
    ens nth(j, masked(ps, h, carry)) == nth(j, h);
{
    match h {
        nil => {}
        cons(x, t) => {
            if j > 0 {
                masked_keeps(ps, t, 0, j - 1);
                masked_keeps(ps, t, max_(carry, longest_match(ps, h)) - 1, j - 1);
            }
        }
    }
}

// Cutting `b` where `cut_ok` allows and masking the parts one after the other
// gives the same as masking all at once, whatever `f` follows `b`.
lem cut_harmless(ps: list<list<u8>>, b: list<u8>, f: list<u8>, carry: i32, k: i32, longest: i32, fs: list<u8>)
    req all_fit(ps, longest) == true &*& all_free_of(ps, fs) == true &*& cut_ok(b, k, longest, fs) == true;
    ens masked(ps, append(b, f), carry) == append(take(k, masked(ps, b, carry)), masked(ps, append(drop(k, b), f), carry_after(ps, b, carry, k)));
{
    match b {
        nil => {}
        cons(x, t) => {
            if k > 0 {
                if k + 8 * longest > length(b) + 1 { has_stop_at(b, k - 1, fs); }
                match_settled(ps, b, f, longest, fs);
                cut_harmless(ps, t, f, 0, k - 1, longest, fs);
                cut_harmless(ps, t, f, max_(carry, longest_match(ps, b)) - 1, k - 1, longest, fs);
            }
        }
    }
}

// A stream: pieces, each with the place where it was cut.
inductive piece = piece(list<u8>, i32);

fix joined(cs: list<piece>) -> list<u8> {
    match cs { nil => nil, cons(c, cs0) => match c { piece(d, k) => append(d, joined(cs0)) } }
}

fix cuts_ok(cs: list<piece>, held: list<u8>, longest: i32, fs: list<u8>) -> bool {
    match cs { nil => true, cons(c, cs0) => match c { piece(d, k) =>
        cut_ok(append(held, d), k, longest, fs) && cuts_ok(cs0, drop(k, append(held, d)), longest, fs) } }
}

// What the agent gets: from each piece, with what was held before it, the part up to the cut; at the end, the rest.
fix streamed(ps: list<list<u8>>, cs: list<piece>, held: list<u8>, carry: i32) -> list<u8> {
    match cs { nil => masked(ps, held, carry), cons(c, cs0) => match c { piece(d, k) =>
        append(take(k, masked(ps, append(held, d), carry)),
            streamed(ps, cs0, drop(k, append(held, d)), carry_after(ps, append(held, d), carry, k))) } }
}

// However a stream is split, the agent gets the same as if it were masked whole.
lem stream_as_whole(ps: list<list<u8>>, cs: list<piece>, held: list<u8>, carry: i32, longest: i32, fs: list<u8>)
    req all_fit(ps, longest) == true &*& all_free_of(ps, fs) == true &*& cuts_ok(cs, held, longest, fs) == true;
    ens streamed(ps, cs, held, carry) == masked(ps, append(held, joined(cs)), carry);
{
    match cs {
        nil => {}
        cons(c, cs0) => {
            match c { piece(d, k) => {
                let b = append(held, d);
                append_assoc(held, d, joined(cs0));
                cut_harmless(ps, b, joined(cs0), carry, k, longest, fs);
                stream_as_whole(ps, cs0, drop(k, b), carry_after(ps, b, carry, k), longest, fs);
            } }
        }
    }
}

@*/

unsafe fn at(p: *const u8, i: usize) -> u8
//@ req [?f]p[..?n] |-> ?bs &*& i < n;
//@ ens [f]p[..n] |-> bs &*& result == nth(i, bs);
//@ on_unwind_ens false;
{
    //@ array_split(p as *u8, i);
    //@ open array::<u8>(p as *u8 + i, _, _);
    let r = unsafe { *p.add(i) };
    //@ close [f]array::<u8>(p as *u8 + i, n - i, drop(i, bs));
    //@ array_join(p as *u8);
    //@ drop_n_plus_one(i, bs);
    r
}

unsafe fn matches_at(h: *const u8, n: usize, i: usize, p: *const u8, m: usize) -> bool
//@ req [?f]h[..n] |-> ?hs &*& [?g]p[..m] |-> ?ps &*& i <= n;
//@ ens [f]h[..n] |-> hs &*& [g]p[..m] |-> ps &*& result == prefix(ps, drop(i, hs));
//@ on_unwind_ens false;
{
    if n - i < m {
        //@ if prefix(ps, drop(i, hs)) { prefix_length(ps, drop(i, hs)); }
        return false;
    }
    let mut j = 0;
    loop {
        //@ inv [f]h[..n] |-> hs &*& [g]p[..m] |-> ps &*& j <= m &*& prefix(ps, drop(i, hs)) == prefix(drop(j, ps), drop(i + j, hs));
        if j == m {
            return true;
        }
        //@ drop_n_plus_one(j, ps);
        //@ drop_n_plus_one(i + j, hs);
        if unsafe { at(h, i + j) } != unsafe { at(p, j) } {
            return false;
        }
        j += 1;
    }
}

unsafe fn same(a: *const u8, n: usize, b: *const u8, m: usize) -> bool
//@ req [?f]a[..n] |-> ?as_ &*& [?g]b[..m] |-> ?bs;
//@ ens [f]a[..n] |-> as_ &*& [g]b[..m] |-> bs &*& result == (as_ == bs);
//@ on_unwind_ens false;
{
    //@ if n == m { prefix_eq(bs, as_); }
    n == m && unsafe { matches_at(a, n, 0, b, m) }
}

/// Does the host of a binding, `p`, cover the verified host `h`?
unsafe fn host_covers(p: *const u8, m: usize, h: *const u8, n: usize) -> bool
//@ req [?f]p[..m] |-> ?ps &*& [?g]h[..n] |-> ?hs;
//@ ens [f]p[..m] |-> ps &*& [g]h[..n] |-> hs &*& result == host_ok(ps, hs);
//@ on_unwind_ens false;
{
    /*@
    match ps { nil => {} cons(a, p1) => { match p1 { nil => {} cons(b, p2) => { match p2 { nil => {} cons(c, p3) => {} } } } } }
    @*/
    if m > 2 && unsafe { at(p, 0) } == b'*' && unsafe { at(p, 1) } == b'.' {
        //@ match hs { nil => {} cons(x, h0) => {} }
        if n < m || unsafe { at(h, 0) } == b'.' {
            return false;
        }
        //@ open array::<u8>(p as *u8, m, ps);
        let r = unsafe { matches_at(h, n, n - m + 1, p.add(1), m - 1) };
        //@ close [f]array::<u8>(p as *u8, m, ps);
        //@ prefix_eq(tail(ps), drop(n - m + 1, hs));
        r
    } else {
        unsafe { same(p, m, h, n) }
    }
}

pub unsafe fn covers(b: *const Place, to: *const Place) -> bool
//@ req [?f]place_at(b as *Place, ?bm) &*& [?g]place_at(to as *Place, ?tm);
//@ ens [f]place_at(b as *Place, bm) &*& [g]place_at(to as *Place, tm) &*& result == covers(bm, tm);
//@ on_unwind_ens false;
{
    //@ open place_at(b as *Place, bm);
    //@ open place_at(to as *Place, tm);
    let r = unsafe {
        (*b).scheme == (*to).scheme
            && (*b).port == (*to).port
            && host_covers((*b).host, (*b).host_len, (*to).host, (*to).host_len)
    };
    //@ close [f]place_at(b as *Place, bm);
    //@ close [g]place_at(to as *Place, tm);
    r
}

unsafe fn any_covers(ps: *const Place, n: usize, to: *const Place) -> bool
//@ req [?f]places(ps as *Place, n, ?ms) &*& [?g]place_at(to as *Place, ?tm);
//@ ens [f]places(ps as *Place, n, ms) &*& [g]place_at(to as *Place, tm) &*& result == any_covers(ms, tm);
//@ on_unwind_ens false;
{
    let mut i = 0;
    loop {
        //@ inv [f]places(ps as *Place, n, ms) &*& [g]place_at(to as *Place, tm) &*& i <= n &*& any_covers(ms, tm) == any_covers(drop(i, ms), tm);
        if i == n {
            return false;
        }
        //@ drop_n_plus_one(i, ms);
        //@ places_out(ps as *Place, i);
        let r = unsafe { covers(ps.add(i), to) };
        //@ places_in(ps as *Place, i, ms);
        if r {
            return true;
        }
        i += 1;
    }
}

unsafe fn any_field(fs: *const Field, n: usize, f: *const Field) -> bool
//@ req [?q]fields(fs as *Field, n, ?ms) &*& [?g]field_at(f as *Field, ?fm);
//@ ens [q]fields(fs as *Field, n, ms) &*& [g]field_at(f as *Field, fm) &*& result == any_field(ms, fm);
//@ on_unwind_ens false;
{
    let mut i = 0;
    loop {
        //@ inv [q]fields(fs as *Field, n, ms) &*& [g]field_at(f as *Field, fm) &*& i <= n &*& any_field(ms, fm) == any_field(drop(i, ms), fm);
        if i == n {
            return false;
        }
        //@ drop_n_plus_one(i, ms);
        //@ fields_out(fs as *Field, i);
        let e = unsafe { fs.add(i) };
        //@ open field_at(fs as *Field + i, nth(i, ms));
        //@ open field_at(f as *Field, fm);
        let r = unsafe {
            (*e).kind == (*f).kind && same((*e).name, (*e).name_len, (*f).name, (*f).name_len)
        };
        //@ close [q]field_at(fs as *Field + i, nth(i, ms));
        //@ close [g]field_at(f as *Field, fm);
        //@ fields_in(fs as *Field, i, ms);
        if r {
            return true;
        }
        i += 1;
    }
}

unsafe fn any_login(fs: *const Field, n: usize) -> bool
//@ req [?q]fields(fs as *Field, n, ?ms);
//@ ens [q]fields(fs as *Field, n, ms) &*& result == any_login(ms);
//@ on_unwind_ens false;
{
    let mut i = 0;
    loop {
        //@ inv [q]fields(fs as *Field, n, ms) &*& i <= n &*& any_login(ms) == any_login(drop(i, ms));
        if i == n {
            return false;
        }
        //@ drop_n_plus_one(i, ms);
        //@ fields_out(fs as *Field, i);
        let e = unsafe { fs.add(i) };
        //@ open field_at(fs as *Field + i, nth(i, ms));
        let r = unsafe { (*e).kind == LOGIN };
        //@ close [q]field_at(fs as *Field + i, nth(i, ms));
        //@ fields_in(fs as *Field, i, ms);
        if r {
            return true;
        }
        i += 1;
    }
}

/// Is any key bound to `to`?
pub unsafe fn guards(es: *const Entry, n: usize, to: *const Place) -> bool
//@ req [?q]entries(es as *Entry, n, ?ms) &*& [?g]place_at(to as *Place, ?tm);
//@ ens [q]entries(es as *Entry, n, ms) &*& [g]place_at(to as *Place, tm) &*& result == any_bound(ms, tm);
//@ on_unwind_ens false;
{
    let mut i = 0;
    loop {
        //@ inv [q]entries(es as *Entry, n, ms) &*& [g]place_at(to as *Place, tm) &*& i <= n &*& any_bound(ms, tm) == any_bound(drop(i, ms), tm);
        if i == n {
            return false;
        }
        //@ drop_n_plus_one(i, ms);
        //@ entries_out(es as *Entry, i);
        let e = unsafe { es.add(i) };
        //@ open entry_at(es as *Entry + i, nth(i, ms));
        let r = unsafe { any_covers((*e).places, (*e).places_len, to) };
        //@ close [q]entry_at(es as *Entry + i, nth(i, ms));
        //@ entries_in(es as *Entry, i, ms);
        if r {
            return true;
        }
        i += 1;
    }
}

/// The index of the first key that `to` may borrow for the stand-in (or, if
/// `by_var`, the variable) `want`; `n` if there is none.
pub unsafe fn unlock(
    es: *const Entry,
    n: usize,
    to: *const Place,
    by_var: bool,
    want: *const u8,
    want_len: usize,
) -> usize
//@ req [?q]entries(es as *Entry, n, ?ms) &*& [?g]place_at(to as *Place, ?tm) &*& [?h]want[..want_len] |-> ?w;
//@ ens [q]entries(es as *Entry, n, ms) &*& [g]place_at(to as *Place, tm) &*& [h]want[..want_len] |-> w &*& result == first_lent(ms, tm, by_var, w) &*& result <= n &*& result == n || lends(nth(result, ms), tm, by_var, w);
//@ on_unwind_ens false;
{
    let mut i = 0;
    loop {
        //@ inv [q]entries(es as *Entry, n, ms) &*& [g]place_at(to as *Place, tm) &*& [h]want[..want_len] |-> w &*& i <= n &*& first_lent(ms, tm, by_var, w) == i + first_lent(drop(i, ms), tm, by_var, w);
        if i == n {
            return n;
        }
        //@ drop_n_plus_one(i, ms);
        //@ entries_out(es as *Entry, i);
        let e = unsafe { es.add(i) };
        //@ open entry_at(es as *Entry + i, nth(i, ms));
        let r = unsafe {
            any_covers((*e).places, (*e).places_len, to)
                && any_login((*e).fields, (*e).fields_len)
                && if by_var {
                    same((*e).var, (*e).var_len, want, want_len)
                } else {
                    same((*e).stand_in, (*e).stand_in_len, want, want_len)
                }
        };
        //@ close [q]entry_at(es as *Entry + i, nth(i, ms));
        //@ entries_in(es as *Entry, i, ms);
        if r {
            return i;
        }
        i += 1;
    }
}

unsafe fn emit(out: &mut Vec<u8>, b: u8)
//@ req *out |-> ?v0 &*& Vec::<u8, Global>(v0, _, ?o);
//@ ens *out |-> ?v1 &*& Vec::<u8, Global>(v1, _, append(o, [b]));
//@ on_unwind_ens *out |-> ?v1 &*& Vec::<u8, Global>(v1, _, _);
{
    out.reserve(1);
    //@ let q = precreate_ref(out);
    //@ std::vec::init_ref_Vec::<u8, Global>(q);
    let n = out.len();
    //@ std::vec::end_ref_Vec::<u8, Global>(q);
    //@ let buf = std::vec::Vec_separate_buffer::<u8, Global>(*out);
    let p = out.as_mut_ptr();
    //@ open array_::<u8>(buf + n, _, _);
    unsafe { *p.add(n) = b };
    //@ close array::<u8>(buf + n + 1, 0, []);
    //@ close array::<u8>(buf + n, 1, [b]);
    //@ array_join(buf);
    unsafe { out.set_len(n + 1) };
    //@ std::vec::Vec_unseparate_buffer::<u8, Global>(*out);
}

unsafe fn emit_all(out: &mut Vec<u8>, p: *const u8, n: usize)
//@ req *out |-> ?v0 &*& Vec::<u8, Global>(v0, _, ?o) &*& [?f]p[..n] |-> ?bs;
//@ ens *out |-> ?v1 &*& Vec::<u8, Global>(v1, _, append(o, bs)) &*& [f]p[..n] |-> bs;
//@ on_unwind_ens *out |-> ?v1 &*& Vec::<u8, Global>(v1, _, _) &*& [f]p[..n] |-> bs;
{
    let mut i = 0;
    loop {
        //@ inv *out |-> ?v &*& Vec::<u8, Global>(v, _, ?cur) &*& [f]p[..n] |-> bs &*& i <= n &*& append(cur, drop(i, bs)) == append(o, bs);
        if i == n {
            return;
        }
        //@ drop_n_plus_one(i, bs);
        //@ append_assoc(cur, [nth(i, bs)], drop(i + 1, bs));
        unsafe { emit(out, at(p, i)) };
        i += 1;
    }
}

/// `matches_at`, but on the first `end` bytes of `out`.
unsafe fn out_matches(out: &mut Vec<u8>, end: usize, i: usize, p: *const u8, m: usize) -> bool
//@ req *out |-> ?v &*& Vec::<u8, Global>(v, ?cap, ?o) &*& [?g]p[..m] |-> ?ps &*& i <= end &*& end <= length(o);
//@ ens *out |-> ?v1 &*& Vec::<u8, Global>(v1, cap, o) &*& [g]p[..m] |-> ps &*& result == prefix(ps, drop(i, take(end, o)));
//@ on_unwind_ens false;
{
    //@ let buf = std::vec::Vec_separate_buffer::<u8, Global>(*out);
    let b = out.as_mut_ptr();
    //@ array_split(buf, end);
    let r = unsafe { matches_at(b, end, i, p, m) };
    //@ array_join(buf);
    //@ std::vec::Vec_unseparate_buffer::<u8, Global>(*out);
    r
}

unsafe fn out_at(out: &mut Vec<u8>, i: usize) -> u8
//@ req *out |-> ?v &*& Vec::<u8, Global>(v, ?cap, ?o) &*& i < length(o);
//@ ens *out |-> ?v1 &*& Vec::<u8, Global>(v1, cap, o) &*& result == nth(i, o);
//@ on_unwind_ens false;
{
    //@ let buf = std::vec::Vec_separate_buffer::<u8, Global>(*out);
    let b = out.as_mut_ptr();
    let r = unsafe { at(b, i) };
    //@ std::vec::Vec_unseparate_buffer::<u8, Global>(*out);
    r
}

/// Append to `out` a copy of its own bytes from `start` to its end, with every
/// occurrence of `a` replaced by `b`.
unsafe fn replace_tail(out: &mut Vec<u8>, start: usize, end: usize, a: *const u8, m: usize, b: *const u8, k: usize)
//@ req *out |-> ?v0 &*& Vec::<u8, Global>(v0, _, ?o) &*& [?f]a[..m] |-> ?as_ &*& [?g]b[..k] |-> ?bs &*& start <= end &*& end == length(o) &*& 0 < m;
//@ ens *out |-> ?v1 &*& Vec::<u8, Global>(v1, _, append(o, repl(drop(start, o), as_, bs, 0))) &*& [f]a[..m] |-> as_ &*& [g]b[..k] |-> bs;
//@ on_unwind_ens *out |-> ?v1 &*& Vec::<u8, Global>(v1, _, _) &*& [f]a[..m] |-> as_ &*& [g]b[..k] |-> bs;
{
    let mut i = start;
    loop {
        /*@ inv *out |-> ?v &*& Vec::<u8, Global>(v, _, ?all) &*& [f]a[..m] |-> as_ &*& [g]b[..k] |-> bs &*&
                start <= i &*& i <= end &*& all == append(o, drop(end, all)) &*&
                append(drop(end, all), repl(drop(i, o), as_, bs, 0)) == repl(drop(start, o), as_, bs, 0); @*/
        if i == end {
            return;
        }
        //@ let done = drop(end, all);
        //@ drop_n_plus_one(i, o);
        //@ take_append(end, o, done);
        //@ nth_append(o, done, i);
        if unsafe { out_matches(out, end, i, a, m) } {
            //@ prefix_length(as_, drop(i, o));
            //@ repl_skip(drop(i + 1, o), as_, bs, m - 1);
            //@ drop_drop_(m - 1, i + 1, o);
            //@ append_assoc(done, bs, repl(drop(i + m, o), as_, bs, 0));
            //@ append_assoc(o, done, bs);
            unsafe { emit_all(out, b, k) };
            //@ drop_append(end, o, append(done, bs));
            i += m;
        } else {
            //@ append_assoc(done, [nth(i, o)], repl(drop(i + 1, o), as_, bs, 0));
            //@ append_assoc(o, done, [nth(i, o)]);
            let c = unsafe { out_at(out, i) };
            unsafe { emit(out, c) };
            //@ drop_append(end, o, append(done, [nth(i, o)]));
            i += 1;
        }
    }
}

/// `out` holds a value for slot `f` of a request to `to`. Swap each stand-in in
/// it for its key, for the keys that may go there. The answer is what `out`
/// holds from the returned index on; before it lie earlier stages.
pub unsafe fn fill(es: *const Entry, n: usize, to: *const Place, f: *const Field, out: &mut Vec<u8>) -> usize
/*@ req [?q]entries(es as *Entry, n, ?ms) &*& [?g]place_at(to as *Place, ?tm) &*& [?h]field_at(f as *Field, ?fm) &*&
        *out |-> ?v0 &*& Vec::<u8, Global>(v0, _, ?val); @*/
/*@ ens [q]entries(es as *Entry, n, ms) &*& [g]place_at(to as *Place, tm) &*& [h]field_at(f as *Field, fm) &*&
        *out |-> ?v1 &*& Vec::<u8, Global>(v1, _, ?o) &*& result <= length(o) &*& drop(result, o) == filled(ms, tm, fm, val); @*/
/*@ on_unwind_ens [q]entries(es as *Entry, ?i, _) &*& [q]entry_at(es as *Entry + i, _) &*& [q]entries(es as *Entry + i + 1, n - i - 1, _) &*&
        [g]place_at(to as *Place, tm) &*& [h]field_at(f as *Field, fm) &*& *out |-> ?v1 &*& Vec::<u8, Global>(v1, _, _); @*/
{
    let mut start = 0;
    let mut i = 0;
    loop {
        /*@ inv [q]entries(es as *Entry, n, ms) &*& [g]place_at(to as *Place, tm) &*& [h]field_at(f as *Field, fm) &*&
                *out |-> ?v &*& Vec::<u8, Global>(v, _, ?o) &*& start <= length(o) &*& i <= n &*&
                filled(drop(i, ms), tm, fm, drop(start, o)) == filled(ms, tm, fm, val); @*/
        if i == n {
            return start;
        }
        //@ drop_n_plus_one(i, ms);
        //@ entries_out(es as *Entry, i);
        let e = unsafe { es.add(i) };
        //@ open entry_at(es as *Entry + i, nth(i, ms));
        //@ assert nth(i, ms) == entry(_, ?st, _, _, _);
        //@ match st { nil => {} cons(s0, st0) => {} }
        if unsafe {
            (*e).stand_in_len != 0
                && any_covers((*e).places, (*e).places_len, to)
                && any_field((*e).fields, (*e).fields_len, f)
        } {
            //@ let q1 = precreate_ref(out);
            //@ std::vec::init_ref_Vec::<u8, Global>(q1);
            let end = out.len();
            //@ std::vec::end_ref_Vec::<u8, Global>(q1);
            unsafe { replace_tail(out, start, end, (*e).stand_in, (*e).stand_in_len, (*e).key, (*e).key_len) };
            //@ drop_append(end, o, swapped(nth(i, ms), drop(start, o)));
            start = end;
        }
        //@ close [q]entry_at(es as *Entry + i, nth(i, ms));
        //@ entries_in(es as *Entry, i, ms);
        i += 1;
    }
}

/// Patterns to mask, found by a hash of their first 16 bytes (or of all, if fewer).
///
/// Time must not tell how much of a pattern some text has right: the agent could
/// find a key out one character at a time. So 16 bytes are hashed at once, with
/// constants the agent does not know, and compared to the end in any case.
pub struct Table {
    /// For each hash, 0 if no pattern has it. Large, so that this is so for most.
    pub used: *const u8,
    /// For the end of each hash, 1 + the index of its newest pattern, or 0.
    pub heads: *const usize,
    /// For each pattern, the same for the next older one with that end.
    pub next: *const usize,
    /// Where each pattern starts in `bytes`; then, where the last one ends.
    pub starts: *const usize,
    pub bytes: *const u8,
    /// For each byte value, 0 unless it is a delimiter, one that is in no pattern.
    pub stops: *const u8,
    /// The different numbers of bytes that are hashed.
    pub probes: *const usize,
    pub probes_len: usize,
    /// No pattern is shorter than this, or longer than that.
    pub shortest: usize,
    pub longest: usize,
    /// Two secret constants.
    pub a: u64,
    pub b: u64,
    /// The length of `used`, a power of two, less one.
    pub mask: usize,
    /// The same for `heads`, which is much shorter.
    pub few: usize,
}

/*@

// The lists stand for the patterns `ps` and the delimiters `fs`.
fix is_table(us: list<u8>, hs: list<usize>, ws: list<usize>, shortest: usize, longest: usize, a: u64, b: u64, mask: usize, few: usize, ps: list<list<u8>>, fs: list<u8>) -> bool {
    length(hs) == few + 1 && length(us) == mask + 1 && all_used(ps, us, salt(a, b, mask)) && 0 <= mask && 0 <= few && buckets_from(ps, hs, 0, salt(a, b, mask), few) && length(fs) == 256 &&
    all_probed(ps, ws) && probes_fit(ws) && 1 <= shortest && all_long(ps, shortest) && all_fit(ps, longest) && only_delims(fs, 0) && all_free_of(ps, fs) &&
    a <= 9223372036854775807 && b <= 9223372036854775807
}

pred table(t: *Table, v: Table, ps: list<list<u8>>, fs: list<u8>, us: list<u8>, hs: list<usize>, ws: list<usize>) =
    (*t).used |-> v.used &*& (*t).heads |-> v.heads &*& (*t).next |-> v.next &*& (*t).starts |-> v.starts &*& (*t).bytes |-> v.bytes &*& (*t).stops |-> v.stops &*&
    (*t).probes |-> v.probes &*& (*t).probes_len |-> v.probes_len &*& (*t).shortest |-> v.shortest &*& (*t).longest |-> v.longest &*& (*t).a |-> v.a &*& (*t).b |-> v.b &*& (*t).mask |-> v.mask &*& (*t).few |-> v.few &*&
    struct_Table_padding(t) &*&
    v.used[..v.mask + 1] |-> us &*& v.heads[..v.few + 1] |-> hs &*& v.next[..length(ps)] |-> nexts(ps, salt(v.a, v.b, v.mask), v.few) &*& v.starts[..length(ps) + 1] |-> starts(ps) &*&
    v.bytes[..length(flat(ps))] |-> flat(ps) &*& v.stops[..256] |-> fs &*& v.probes[..v.probes_len] |-> ws &*&
    is_table(us, hs, ws, v.shortest, v.longest, v.a, v.b, v.mask, v.few, ps, fs) == true;

@*/

unsafe fn word_at(p: *const usize, i: usize) -> usize
//@ req [?f]p[..?n] |-> ?ws &*& i < n;
//@ ens [f]p[..n] |-> ws &*& result == nth(i, ws);
//@ on_unwind_ens false;
{
    //@ array_split(p as *usize, i);
    //@ open array::<usize>(p as *usize + i, _, _);
    let r = unsafe { *p.add(i) };
    //@ close [f]array::<usize>(p as *usize + i, n - i, drop(i, ws));
    //@ array_join(p as *usize);
    //@ drop_n_plus_one(i, ws);
    r
}

/// `matches_at`, but always looks at all `m` bytes.
unsafe fn matches_whole(h: *const u8, n: usize, i: usize, p: *const u8, m: usize) -> bool
//@ req [?f]h[..n] |-> ?hs &*& [?g]p[..m] |-> ?ps &*& i <= n;
//@ ens [f]h[..n] |-> hs &*& [g]p[..m] |-> ps &*& result == prefix(ps, drop(i, hs));
//@ on_unwind_ens false;
{
    if m > n - i {
        //@ if prefix(ps, drop(i, hs)) { prefix_length(ps, drop(i, hs)); }
        return false;
    }
    let mut same = 0;
    let mut j = 0;
    loop {
        //@ inv [f]h[..n] |-> hs &*& [g]p[..m] |-> ps &*& j <= m &*& 0 <= same &*& same <= j &*& prefix(ps, drop(i, hs)) == (same == j && prefix(drop(j, ps), drop(i + j, hs)));
        if j == m {
            return same == m;
        }
        //@ drop_n_plus_one(j, ps);
        //@ drop_n_plus_one(i + j, hs);
        same += (unsafe { at(h, i + j) } == unsafe { at(p, j) }) as usize;
        j += 1;
    }
}

unsafe fn digit(c: u8, base: usize) -> usize
//@ req true;
//@ ens result == digit(c, base) &*& result <= 256;
//@ on_unwind_ens false;
{
    //@ produce_limits(c);
    if base == 256 {
        if 97 <= c && c <= 122 { c as usize } else { 256 }
    } else if 48 <= c && c <= 57 {
        c as usize - 48
    } else if 97 <= c && c <= 102 {
        c as usize - 87
    } else if 65 <= c && c <= 70 {
        c as usize - 55
    } else {
        256
    }
}

unsafe fn hex2(b: *const u8, n: usize, i: usize) -> usize
//@ req [?f]b[..n] |-> ?bs &*& i <= n;
//@ ens [f]b[..n] |-> bs &*& result == hex2(drop(i, bs)) &*& result <= 256;
//@ on_unwind_ens false;
{
    //@ hex2_long(drop(i, bs));
    //@ length_drop(i, bs);
    if n - i < 2 {
        return 256;
    }
    //@ drop_n_plus_one(i, bs);
    //@ drop_n_plus_one(i + 1, bs);
    let (x, y) = unsafe { (digit(at(b, i), 16), digit(at(b, i + 1), 16)) };
    if x < 16 && y < 16 {
        x * 16 + y
    } else {
        256
    }
}

unsafe fn hex4(b: *const u8, n: usize, i: usize) -> usize
//@ req [?f]b[..n] |-> ?bs &*& i <= n;
//@ ens [f]b[..n] |-> bs &*& result == hex4(drop(i, bs)) &*& result <= 256;
//@ on_unwind_ens false;
{
    //@ hex4_long(drop(i, bs));
    //@ length_drop(i, bs);
    if n - i < 4 {
        return 256;
    }
    //@ drop_n_plus_one(i, bs);
    //@ drop_n_plus_one(i + 1, bs);
    if unsafe { at(b, i) } == b'0' && unsafe { at(b, i + 1) } == b'0' {
        unsafe { hex2(b, n, i + 2) }
    } else {
        256
    }
}

unsafe fn numeral(b: *const u8, n: usize, i: usize, base: usize, digits: usize, k: usize) -> (usize, usize)
//@ req [?f]b[..n] |-> ?bs &*& i <= n &*& digits <= 5 &*& k <= 3 &*& base == 10 || base == 16 || base == 256;
//@ ens [f]b[..n] |-> bs &*& glyph(result.0, result.1) == numeral(drop(i, bs), base, digits, 0, k);
//@ on_unwind_ens false;
{
    let mut v = 0;
    let mut j = i;
    loop {
        /*@ inv [f]b[..n] |-> bs &*& i <= j &*& j <= n &*& j - i <= digits &*& 0 <= v &*& v <= 300000000000000 &*&
                numeral(drop(i, bs), base, digits, 0, k) == numeral(drop(j, bs), base, digits - (j - i), v, k + (j - i)); @*/
        if j == n {
            return (0, 0);
        }
        //@ drop_n_plus_one(j, bs);
        let c = unsafe { at(b, j) };
        if c == b';' {
            return (k + (j - i) + 1, v);
        }
        let d = unsafe { digit(c, base) };
        if j - i == digits || d >= base || v >= 1099511627776 {
            return (0, 0);
        }
        v = if base == 10 { v * 10 } else if base == 16 { v * 16 } else { v * 256 } + d;
        j += 1;
    }
}

unsafe fn entity(b: *const u8, n: usize, i: usize) -> (usize, usize)
//@ req [?f]b[..n] |-> ?bs &*& i <= n;
//@ ens [f]b[..n] |-> bs &*& glyph(result.0, result.1) == entity(drop(i, bs));
//@ on_unwind_ens false;
{
    if i == n {
        return (0, 0);
    }
    //@ drop_n_plus_one(i, bs);
    if unsafe { at(b, i) } != b'#' {
        let (w, v) = unsafe { numeral(b, n, i, 256, 4, 1) };
        // The names amp, lt, gt, quot and apos.
        let c = if v == 6385008 { 38 } else if v == 27764 { 60 } else if v == 26484 { 62 }
            else if v == 1903521652 { 34 } else if v == 1634758515 { 39 } else { 256 };
        return (w, c);
    }
    if n - i < 2 {
        //@ match drop(i + 1, bs) { nil => {} cons(d, r) => { length_drop(i + 1, bs); } }
        return (0, 0);
    }
    //@ drop_n_plus_one(i + 1, bs);
    let c = unsafe { at(b, i + 1) };
    if c == b'x' || c == b'X' {
        unsafe { numeral(b, n, i + 2, 16, 4, 3) }
    } else {
        unsafe { numeral(b, n, i + 1, 10, 5, 2) }
    }
}

/// The character at `i`, escaped or not: 256 times the bytes it takes, plus its
/// value. (Not a pair, because VeriFast loses track of pairs in loops.)
pub unsafe fn first(b: *const u8, n: usize, i: usize) -> usize
//@ req [?f]b[..n] |-> ?bs &*& i <= n;
//@ ens [f]b[..n] |-> bs &*& 0 <= result &*& result == width(first(drop(i, bs))) * 256 + byte(first(drop(i, bs))) &*& 0 <= byte(first(drop(i, bs))) &*& byte(first(drop(i, bs))) <= 255;
//@ on_unwind_ens false;
{
    //@ let h = drop(i, bs);
    //@ first_bounds(h);
    //@ length_drop(i, bs);
    let mut k = 0;
    loop {
        //@ inv [f]b[..n] |-> bs &*& 0 <= k &*& k <= 7 &*& i + k <= n &*& slashes(h, 7) == k + slashes(drop(k, h), 7 - k);
        //@ drop_drop_(k, i, bs);
        //@ slashes_bounds(drop(k, h), 7 - k);
        //@ length_drop(k, h);
        if k == 7 || i + k == n {
            break;
        }
        //@ drop_n_plus_one(k, h);
        //@ nth_drop(k, i, bs);
        let z = unsafe { at(b, i + k) };
        if z != 0 && z != b'\\' {
            break;
        }
        k += 1;
    }
    //@ assert slashes(h, 7) == k;
    let j = i + k;
    if j == n {
        //@ assert drop(k, h) == nil;
        return 0;
    }
    //@ drop_n_plus_one(j, bs);
    //@ assert drop(k, h) == cons(nth(j, bs), drop(j + 1, bs));
    //@ if k > 0 { nth_drop(k - 1, i, bs); }
    let c = unsafe { at(b, j) };
    //@ produce_limits(c);
    if k == 0 {
        if c == b'%' {
            let v = unsafe { hex2(b, n, j + 1) };
            if v < 256 {
                return 3 * 256 + v;
            }
        } else if c == b'&' {
            let (w, v) = unsafe { entity(b, n, j + 1) };
            if w > 0 && v < 256 {
                return w * 256 + v;
            }
        }
    } else if k <= 3 && unsafe { at(b, j - 1) } == b'\\' {
        if c == b'x' {
            let v = unsafe { hex2(b, n, j + 1) };
            if v < 256 {
                return (k + 3) * 256 + v;
            }
        } else if c == b'u' {
            let v = unsafe { hex4(b, n, j + 1) };
            if v < 256 {
                return (k + 5) * 256 + v;
            }
        }
    }
    (k + 1) * 256 + c as usize
}

/// How many bytes from `i` on it takes to read `p` with escapes undone, or 0.
/// Goes to the end of `p` in any case.
unsafe fn reads(b: *const u8, n: usize, i: usize, p: *const u8, m: usize) -> usize
//@ req [?f]b[..n] |-> ?bs &*& [?g]p[..m] |-> ?ps &*& i <= n;
//@ ens [f]b[..n] |-> bs &*& [g]p[..m] |-> ps &*& result == max_(0, reads(ps, drop(i, bs)));
//@ on_unwind_ens false;
{
    //@ let h = drop(i, bs);
    //@ reads_bounds(ps, h);
    let mut o = i;
    let mut same = 0;
    let mut j = 0;
    loop {
        /*@ inv [f]b[..n] |-> bs &*& [g]p[..m] |-> ps &*& i <= o &*& o <= n &*& 0 <= same &*& same <= j &*& j <= m &*&
                reads(ps, h) == (if same == j && reads(drop(j, ps), drop(o, bs)) >= 0 { o - i + reads(drop(j, ps), drop(o, bs)) } else { -1 }); @*/
        if j == m {
            return if same == m { o - i } else { 0 };
        }
        //@ drop_n_plus_one(j, ps);
        //@ first_bounds(drop(o, bs));
        //@ length_drop(o, bs);
        let one = unsafe { first(b, n, o) };
        //@ div_rem_nonneg_unique(one, 256, width(first(drop(o, bs))), byte(first(drop(o, bs))));
        let w = one / 256;
        if w == 0 {
            return 0;
        }
        //@ drop_drop_(w, o, bs);
        //@ reads_bounds(drop(j + 1, ps), drop(o + w, bs));
        same += (one % 256 == unsafe { at(p, j) } as usize) as usize;
        o += w;
        j += 1;
    }
}

unsafe fn load8(b: *const u8, i: usize) -> u64
//@ req [?f]b[..?n] |-> ?bs &*& i + 8 <= n;
//@ ens [f]b[..n] |-> bs &*& result == word8(bs, i) &*& 0 <= result &*& result <= u64::MAX;
//@ on_unwind_ens false;
{
    let c0 = unsafe { at(b, i) };
    let c1 = unsafe { at(b, i + 1) };
    let c2 = unsafe { at(b, i + 2) };
    let c3 = unsafe { at(b, i + 3) };
    let c4 = unsafe { at(b, i + 4) };
    let c5 = unsafe { at(b, i + 5) };
    let c6 = unsafe { at(b, i + 6) };
    let c7 = unsafe { at(b, i + 7) };
    //@ produce_limits(c0);
    //@ produce_limits(c1);
    //@ produce_limits(c2);
    //@ produce_limits(c3);
    //@ produce_limits(c4);
    //@ produce_limits(c5);
    //@ produce_limits(c6);
    //@ produce_limits(c7);
    c0 as u64
        + c1 as u64 * 256
        + c2 as u64 * 65536
        + c3 as u64 * 16777216
        + c4 as u64 * 4294967296
        + c5 as u64 * 1099511627776
        + c6 as u64 * 281474976710656
        + c7 as u64 * 72057594037927936
}

unsafe fn load4(b: *const u8, i: usize) -> u64
//@ req [?f]b[..?n] |-> ?bs &*& i + 4 <= n;
//@ ens [f]b[..n] |-> bs &*& result == word4(bs, i) &*& 0 <= result &*& result <= u64::MAX;
//@ on_unwind_ens false;
{
    let c0 = unsafe { at(b, i) };
    let c1 = unsafe { at(b, i + 1) };
    let c2 = unsafe { at(b, i + 2) };
    let c3 = unsafe { at(b, i + 3) };
    //@ produce_limits(c0);
    //@ produce_limits(c1);
    //@ produce_limits(c2);
    //@ produce_limits(c3);
    c0 as u64
        + c1 as u64 * 256
        + c2 as u64 * 65536
        + c3 as u64 * 16777216
}

unsafe fn load2(b: *const u8, i: usize) -> u64
//@ req [?f]b[..?n] |-> ?bs &*& i + 2 <= n;
//@ ens [f]b[..n] |-> bs &*& result == word2(bs, i) &*& 0 <= result &*& result <= u64::MAX;
//@ on_unwind_ens false;
{
    let c0 = unsafe { at(b, i) };
    let c1 = unsafe { at(b, i + 1) };
    //@ produce_limits(c0);
    //@ produce_limits(c1);
    c0 as u64
        + c1 as u64 * 256
}

unsafe fn mixed(x: u64, y: u64, a: u64, b: u64, mask: usize) -> usize
//@ req a <= 9223372036854775807 &*& b <= 9223372036854775807;
//@ ens result == mixed(x, y, salt(a, b, mask)) &*& 0 <= result &*& result <= mask;
//@ on_unwind_ens false;
{
    //@ produce_limits(x);
    //@ produce_limits(y);
    //@ produce_limits(a);
    //@ produce_limits(b);
    //@ produce_limits(mask);
    //@ mul_mono_l(x, 18446744073709551615, a);
    //@ mul_mono_l(y, 18446744073709551615, b);
    //@ mul_mono_l(0, x, a);
    //@ mul_mono_l(0, y, b);
    let h = x as u128 * a as u128 + y as u128 * b as u128;
    //@ div_rem_nonneg(h, 18446744073709551616);
    //@ div_rem_nonneg(h / 18446744073709551616, 4294967296);
    let j = (h / 18446744073709551616 % 4294967296) as usize & mask;
    //@ produce_limits(j);
    // Always so; written out because VeriFast knows nothing about `&`.
    if j <= mask {
        j
    } else {
        0
    }
}

/// The place in `heads` for the hash `x`: its end.
unsafe fn home(x: usize, few: usize) -> usize
//@ req true;
//@ ens result == home(x, few) &*& 0 <= result &*& result <= few;
//@ on_unwind_ens false;
{
    //@ produce_limits(few);
    let j = x & few;
    //@ produce_limits(j);
    // Always so, as above.
    if j <= few {
        j
    } else {
        0
    }
}

/// The hash of `w` bytes of `b` from `i` on.
unsafe fn number(b: *const u8, i: usize, w: usize, a: u64, k: u64, mask: usize) -> usize
//@ req [?f]b[..?n] |-> ?bs &*& 3 <= w &*& w <= 16 &*& i + w <= n &*& a <= 9223372036854775807 &*& k <= 9223372036854775807;
//@ ens [f]b[..n] |-> bs &*& result == number(drop(i, bs), w, salt(a, k, mask)) &*& 0 <= result &*& result <= mask;
//@ on_unwind_ens false;
{
    if w >= 8 {
        //@ drop_word8(i, bs, 0);
        //@ drop_word8(i, bs, w - 8);
        unsafe { mixed(load8(b, i), load8(b, i + w - 8), a, k, mask) }
    } else if w >= 4 {
        //@ drop_word4(i, bs, 0);
        //@ drop_word4(i, bs, w - 4);
        unsafe { mixed(load4(b, i), load4(b, i + w - 4), a, k, mask) }
    } else {
        //@ drop_word2(i, bs, 0);
        //@ drop_word2(i, bs, 1);
        unsafe { mixed(load2(b, i), load2(b, i + 1), a, k, mask) }
    }
}

/// Are the first 16 characters of pattern `s..e` of `all`, or all it has, those
/// at `i`, or if not `plain` the first of the `m` in `chars`?
unsafe fn begins(b: *const u8, n: usize, i: usize, plain: bool, chars: *const u8, m: usize, all: *const u8, s: usize, e: usize) -> bool
//@ req [?g]b[..n] |-> ?bs &*& [?c]chars[..16] |-> ?cs &*& [?f]all[..?len] |-> ?as_ &*& s <= e &*& e <= len &*& i <= n &*& m <= 16;
/*@ ens [g]b[..n] |-> bs &*& [c]chars[..16] |-> cs &*& [f]all[..len] |-> as_ &*&
        result == prefix(upcoming(true, nil, 0, take(e - s, drop(s, as_))), if plain { drop(i, bs) } else { take(m, cs) }); @*/
//@ on_unwind_ens false;
{
    let w = if e - s < 16 { e - s } else { 16 };
    //@ array_split(all as *u8, s);
    //@ array_split(all as *u8 + s, w);
    //@ take_less(w, e - s, drop(s, as_));
    //@ array_split(chars as *u8, m);
    let r = if plain {
        unsafe { matches_whole(b, n, i, all.add(s), w) }
    } else {
        unsafe { matches_whole(chars, m, 0, all.add(s), w) }
    };
    //@ array_join(chars as *u8);
    //@ array_join(all as *u8 + s);
    //@ array_join(all as *u8);
    r
}

/// The bytes from `i` on that are pattern `s..e` of `all`, as it is or escaped; or 0.
/// If not `escaped`, the caller knows that it is not there with escapes.
unsafe fn written(b: *const u8, n: usize, i: usize, all: *const u8, s: usize, e: usize, escaped: bool) -> usize
/*@ req [?g]b[..n] |-> ?bs &*& [?f]all[..?len] |-> ?as_ &*& s <= e &*& e <= len &*& i < n &*&
        escaped || starts_zero(drop(i, bs)) || reads(take(e - s, drop(s, as_)), drop(i, bs)) < 0; @*/
//@ ens [g]b[..n] |-> bs &*& [f]all[..len] |-> as_ &*& result == written(take(e - s, drop(s, as_)), drop(i, bs));
//@ on_unwind_ens false;
{
    //@ array_split(all as *u8, s);
    //@ array_split(all as *u8 + s, e - s);
    //@ drop_n_plus_one(i, bs);
    let as_is = if unsafe { matches_whole(b, n, i, all.add(s), e - s) } { e - s } else { 0 };
    let read = if escaped && unsafe { at(b, i) } != 0 { unsafe { reads(b, n, i, all.add(s), e - s) } } else { 0 };
    //@ array_join(all as *u8 + s);
    //@ array_join(all as *u8);
    if read < as_is {
        as_is
    } else {
        read
    }
}

/// Look for the patterns with the hash `x`: 0, or the bytes that one of them
/// takes from `i` on, the most unless some other takes more. The next characters
/// are the `m` in `chars`, or if `plain` the bytes themselves.
unsafe fn look(t: *const Table, b: *const u8, n: usize, i: usize, plain: bool, chars: *const u8, m: usize, x: usize) -> usize
/*@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& [?g]b[..n] |-> ?bs &*& [?c]chars[..16] |-> ?cs &*& x <= v.mask &*& i < n &*& m <= 16 &*&
        decoded(upcoming(plain, cs, m, drop(i, bs)), drop(i, bs), 16, fs) == true; @*/
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& [c]chars[..16] |-> cs &*& bucket_match(ps, drop(i, bs), x, salt(v.a, v.b, v.mask)) <= result &*& result <= longest_match(ps, drop(i, bs));
//@ on_unwind_ens false;
{
    //@ let h = drop(i, bs);
    //@ longest_match_nonneg(ps, h);
    //@ let s = salt(v.a, v.b, v.mask);
    //@ open table(t as *Table, v, ps, fs, us, hs, ws);
    if unsafe { at((*t).used, x) } == 0 {
        //@ unused(ps, us, h, x, s);
        //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
        return 0;
    }
    let mut best = 0;
    let y = unsafe { home(x, (*t).few) };
    //@ buckets_at(ps, hs, 0, y, s, v.few);
    //@ bucket_bounds(ps, y, s, v.few);
    //@ bucket_skip(ps, h, x, s, v.few);
    let mut k = unsafe { word_at((*t).heads, y) };
    //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
    //@ if bucket(ps, y, s, v.few) != 0 { bucket_head(ps, y, s, v.few); }
    //@ table_lengths(ps, s, v.few);
    // `k` only gets smaller: `next` leads to older patterns.
    loop {
        /*@ inv [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& [c]chars[..16] |-> cs &*&
                0 <= k &*& k <= length(ps) &*& 0 <= best &*& best <= longest_match(ps, h) &*&
                k == 0 || home_of(head(drop(length(ps) - k, ps)), s, v.few) == y &*&
                bucket_match(ps, h, x, s) <= max_(best, bucket_match(drop(length(ps) - k, ps), h, x, s)); @*/
        if k == 0 {
            return best;
        }
        //@ let p = table_at(ps, k, s, v.few);
        //@ let older = drop(length(ps) - k + 1, ps);
        //@ open table(t as *Table, v, ps, fs, us, hs, ws);
        let from = unsafe { word_at((*t).starts, k - 1) };
        let to = unsafe { word_at((*t).starts, k) };
        let near = unsafe { begins(b, n, i, plain, chars, m, (*t).bytes, from, to) };
        //@ has_dropped(ps, length(ps) - k);
        //@ begins_or_not(ps, p, plain, cs, m, h, fs);
        let r = unsafe { written(b, n, i, (*t).bytes, from, to, near) };
        //@ match_at_least(ps, h, p);
        if r > best {
            best = r;
        }
        k = unsafe { word_at((*t).next, k - 1) };
        //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
        //@ bucket_skip(older, h, x, s, v.few);
        //@ bucket_bounds(older, y, s, v.few);
        //@ if bucket(older, y, s, v.few) != 0 { bucket_head(older, y, s, v.few); }
        //@ drop_drop_(length(older) - bucket(older, y, s, v.few), length(ps) - length(older), ps);
    }
}

/// Put the characters from `i` on into `chars`, with escapes undone: 16 of
/// them, or as many as there are before the end or a delimiter.
unsafe fn undo(t: *const Table, b: *const u8, n: usize, i: usize, chars: *mut u8) -> usize
//@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& [?g]b[..n] |-> ?bs &*& i <= n &*& chars[..16] |-> ?cs1;
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& chars[..16] |-> ?cs &*& 0 <= result &*& result <= 16 &*& decoded(take(result, cs), drop(i, bs), 16, fs) == true;
//@ on_unwind_ens false;
{
    //@ let h = drop(i, bs);
    //@ open table(t as *Table, v, ps, fs, us, hs, ws);
    let mut o = i;
    let mut m = 0;
    loop {
        /*@ inv [f](*t).stops |-> v.stops &*& [f]v.stops[..256] |-> fs &*& [g]b[..n] |-> bs &*& chars[..16] |-> ?cs &*&
                0 <= m &*& m <= 16 &*& i <= o &*& o <= n &*& reads(take(m, cs), h) == o - i; @*/
        //@ drop_drop_(o - i, i, bs);
        if m == 16 {
            break;
        }
        //@ first_bounds(drop(o, bs));
        //@ length_drop(o, bs);
        let one = unsafe { first(b, n, o) };
        //@ div_rem_nonneg_unique(one, 256, width(first(drop(o, bs))), byte(first(drop(o, bs))));
        let w = one / 256;
        let c = one % 256;
        if w == 0 {
            break;
        }
        if unsafe { at((*t).stops, c) } != 0 {
            //@ only_delims_at(fs, 0, c);
            break;
        }
        unsafe { put(chars, m, c as u8) };
        //@ put_next(m, c as u8, cs);
        //@ reads_one_more(take(m, cs), c as u8, h);
        m += 1;
        o += w;
    }
    //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
    m
}

/// The most bytes that a pattern takes from `i` on, or 0. `plain` says that no
/// escape begins in the next 16 bytes. `chars` is room to work in.
unsafe fn hit(t: *const Table, b: *const u8, n: usize, i: usize, plain: bool, chars: *mut u8) -> usize
/*@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& [?g]b[..n] |-> ?bs &*& i < n &*& chars[..16] |-> ?cs2 &*&
        !plain || plain(upcoming(true, nil, 0, drop(i, bs))); @*/
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& chars[..16] |-> ?cs3 &*& result == longest_match(ps, drop(i, bs));
//@ on_unwind_ens false;
{
    //@ let h = drop(i, bs);
    //@ let s = salt(v.a, v.b, v.mask);
    //@ length_drop(i, bs);
    let m = if plain { 0 } else { unsafe { undo(t, b, n, i, chars) } };
    //@ assert chars[..16] |-> ?cs;
    //@ let near = if n - i < 16 { n - i } else { 16 };
    //@ let ds = if plain { take(near, h) } else { take(m, cs) };
    //@ if plain { plain_reads(near, h); }
    //@ open table(t as *Table, v, ps, fs, us, hs, ws);
    let count = unsafe { (*t).probes_len };
    let a = unsafe { (*t).a };
    let k = unsafe { (*t).b };
    let mask = unsafe { (*t).mask };
    //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
    //@ classes_enough(ps, h, ws);
    //@ longest_match_nonneg(ps, h);
    let mut best = 0;
    let mut c = 0;
    loop {
        /*@ inv [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& chars[..16] |-> cs &*&
                0 <= c &*& c <= count &*& 0 <= best &*& best <= longest_match(ps, h) &*&
                classes_match(ps, h, ws) <= max_(best, classes_match(ps, h, drop(c, ws))); @*/
        if c == count {
            return best;
        }
        //@ open table(t as *Table, v, ps, fs, us, hs, ws);
        //@ drop_n_plus_one(c, ws);
        //@ probes_fit_at(ws, c);
        let w = unsafe { word_at((*t).probes, c) };
        //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
        if w <= n - i {
            let x = unsafe { number(b, i, w, a, k, mask) };
            let r = unsafe { look(t, b, n, i, plain, chars, m, x) };
            if r > best {
                best = r;
            }
            //@ if plain { prefix_self(h); prefix_take(near, h, h); prefix_self(ds); prefix_take(w, ds, ds); prefix_through(w, ds, h); number_take(w, ds, h, s); }
        }
        if w <= m {
            let x = unsafe { number(chars, 0, w, a, k, mask) };
            //@ if !plain { prefix_self(cs); prefix_take(m, cs, cs); prefix_self(ds); prefix_take(w, ds, ds); prefix_through(w, ds, cs); number_take(w, ds, cs, s); }
            let r = unsafe { look(t, b, n, i, plain, chars, m, x) };
            if r > best {
                best = r;
            }
        }
        //@ class_bound(ps, h, w, ds, fs, s, best);
        c += 1;
    }
}

/// Is there surely no match at `i`, where no escape begins in the next 16 bytes?
unsafe fn nothing(t: *const Table, b: *const u8, i: usize) -> bool
/*@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& [?g]b[..?n] |-> ?bs &*& i + 16 <= n &*&
        plain(upcoming(true, nil, 0, drop(i, bs))) == true; @*/
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& !result || longest_match(ps, drop(i, bs)) == 0;
//@ on_unwind_ens false;
{
    //@ let h = drop(i, bs);
    //@ let s = salt(v.a, v.b, v.mask);
    //@ length_drop(i, bs);
    //@ plain_reads(16, h);
    //@ longest_match_nonneg(ps, h);
    //@ open table(t as *Table, v, ps, fs, us, hs, ws);
    //@ classes_enough(ps, h, ws);
    let count = unsafe { (*t).probes_len };
    let a = unsafe { (*t).a };
    let k = unsafe { (*t).b };
    let mask = unsafe { (*t).mask };
    //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
    let mut c = 0;
    loop {
        /*@ inv [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& 0 <= c &*& c <= count &*&
                classes_match(ps, h, ws) <= max_(0, classes_match(ps, h, drop(c, ws))); @*/
        if c == count {
            return true;
        }
        //@ open table(t as *Table, v, ps, fs, us, hs, ws);
        //@ drop_n_plus_one(c, ws);
        //@ probes_fit_at(ws, c);
        let w = unsafe { word_at((*t).probes, c) };
        let x = unsafe { number(b, i, w, a, k, mask) };
        let used = unsafe { at((*t).used, x) };
        //@ if used == 0 { unused(ps, us, h, x, s); }
        //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
        if used != 0 {
            return false;
        }
        //@ prefix_self(h);
        //@ prefix_take(16, h, h);
        //@ prefix_self(take(16, h));
        //@ prefix_through(w, take(16, h), h);
        //@ number_take(w, take(16, h), h, s);
        //@ class_bound(ps, h, w, take(16, h), fs, s, 0);
        c += 1;
    }
}

/// Go on from `i` while there is surely no match, to `k` at most, or to where a
/// delimiter allows to skip. No escape begins before `until`.
unsafe fn ahead(t: *const Table, b: *const u8, n: usize, i: usize, until: usize, k: usize) -> usize
/*@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& [?g]b[..n] |-> ?bs &*& i <= k &*& k <= n &*& i <= until &*& until <= n &*&
        clean(until, i, bs) == true; @*/
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& i <= result &*& result <= k &*& result <= until &*& quiet(ps, drop(i, bs), result - i) == true;
//@ on_unwind_ens false;
{
    let s = unsafe { shortest(t) };
    let mut j = i;
    //@ match drop(i, bs) { nil => {} cons(x, r) => {} }
    loop {
        //@ inv [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& i <= j &*& j <= k &*& j <= until &*& quiet(ps, drop(i, bs), j - i) == true;
        if j == k || until - j < 16 || n - j >= s && unsafe { delimiter(t, b, j + s - 1) } {
            return j;
        }
        //@ clean_drop(until, i, j - i, bs);
        //@ clean_near(until, j, bs);
        //@ drop_drop_(j - i, i, bs);
        if !unsafe { nothing(t, b, j) } {
            return j;
        }
        //@ quiet_more(ps, drop(i, bs), j - i);
        j += 1;
    }
}

/// Where the `n` bytes of `b` may be cut so that the first part can leave: at
/// the end, or after the last delimiter, or where no pattern fits in the rest.
/// Looks at `longest` and the delimiters only, not at how far a match has got.
/// An escaped character has 8 bytes at most.
unsafe fn cut(t: *const Table, b: *const u8, n: usize) -> usize
//@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& [?g]b[..n] |-> ?bs;
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& cut_ok(bs, result, v.longest, fs) == true &*& n == result || n - result < 8 * v.longest;
//@ on_unwind_ens false;
{
    //@ open table(t as *Table, v, ps, fs, us, hs, ws);
    let mut k = n;
    loop {
        /*@ inv [f](*t).longest |-> v.longest &*& [f](*t).stops |-> v.stops &*& [f]v.stops[..256] |-> fs &*& [g]b[..n] |-> bs &*&
                0 <= k &*& k <= n &*& n == k || n - k < 8 * v.longest; @*/
        //@ div_rem_nonneg(n - k + 1, 8);
        if k == 0 || (n - k + 1) / 8 >= unsafe { (*t).longest } {
            break;
        }
        let c = unsafe { at(b, k - 1) };
        //@ produce_limits(c);
        if unsafe { at((*t).stops, c as usize) } != 0 {
            //@ only_delims_at(fs, 0, c);
            break;
        }
        k -= 1;
    }
    //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
    k
}

unsafe fn shortest(t: *const Table) -> usize
//@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws);
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& result == v.shortest &*& 1 <= result &*& all_long(ps, result) == true &*& all_free_of(ps, fs) == true;
//@ on_unwind_ens false;
{
    //@ open table(t as *Table, v, ps, fs, us, hs, ws);
    let r = unsafe { (*t).shortest };
    //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
    r
}

unsafe fn delimiter(t: *const Table, b: *const u8, i: usize) -> bool
//@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& [?g]b[..?n] |-> ?bs &*& i < n;
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& result == stop(nth(i, bs), fs);
//@ on_unwind_ens false;
{
    let c = unsafe { at(b, i) };
    //@ produce_limits(c);
    //@ open table(t as *Table, v, ps, fs, us, hs, ws);
    let r = unsafe { at((*t).stops, c as usize) } != 0;
    //@ if r { only_delims_at(fs, 0, c); }
    //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
    r
}

unsafe fn put(p: *mut u8, i: usize, x: u8)
//@ req p[..?n] |-> ?bs &*& i < n;
//@ ens p[..n] |-> put(i, x, bs);
//@ on_unwind_ens false;
{
    //@ array_split(p, i);
    //@ drop_n_plus_one(i, bs);
    //@ open array::<u8>(p + i, _, _);
    unsafe { *p.add(i) = x };
    //@ close array::<u8>(p + i, n - i, cons(x, drop(i + 1, bs)));
    //@ array_join(p);
}

/// How far from `i` on no escape begins, 16 bytes at least or up to one.
/// `from` is an earlier answer.
unsafe fn plain_until(b: *const u8, n: usize, i: usize, from: usize) -> usize
//@ req [?f]b[..n] |-> ?bs &*& i <= n &*& from <= n &*& clean(from, i, bs) == true;
//@ ens [f]b[..n] |-> bs &*& i <= result &*& result <= n &*& clean(result, i, bs) == true;
//@ on_unwind_ens false;
{
    //@ length_drop(i, bs);
    if from > i && from - i >= 16 {
        return from;
    }
    let mut j = if from < i { i } else { from };
    loop {
        //@ inv [f]b[..n] |-> bs &*& i <= j &*& j <= n &*& clean(j, i, bs) == true;
        if j == n || j - i >= 256 {
            return j;
        }
        let c = unsafe { at(b, j) };
        // A sum and not `||`, which would take a hard to predict branch.
        if (c == 0) as usize + (c == b'\\') as usize + (c == b'%') as usize + (c == b'&') as usize != 0 {
            return j;
        }
        //@ nth_drop(j - i, i, bs);
        //@ take_plus_one(j - i, drop(i, bs));
        //@ plain_append(take(j - i, drop(i, bs)), c);
        j += 1;
    }
}

/// Mask byte `i` if it is in a match: one that began before and has `left` bytes
/// to go, or one of `r` bytes that begins here. Returns what is left after it.
unsafe fn cover(b: *mut u8, i: usize, left: usize, r: usize) -> usize
//@ req b[..?n] |-> ?bs &*& i < n;
//@ ens b[..n] |-> covered(bs, i, max_(left, r)) &*& result == max_(0, max_(left, r) - 1);
//@ on_unwind_ens false;
{
    let most = if r > left { r } else { left };
    if most == 0 {
        return 0;
    }
    unsafe { put(b, i, b'*') };
    most - 1
}

/// Mask what is in the table in the `n` bytes of `b`, of which the first
/// `carry` are inside a match that began earlier. Unless this is the `last`
/// piece, stop at the cut. Returns how many bytes are done, and the carry there.
/// `chars` is room for 16 bytes to work in.
pub unsafe fn scan(t: *const Table, b: *mut u8, n: usize, carry: usize, last: bool, chars: *mut u8) -> (usize, usize)
//@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& b[..n] |-> ?bs &*& chars[..16] |-> ?cs1;
/*@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& b[..n] |-> append(take(result.0, masked(ps, bs, carry)), drop(result.0, bs)) &*& chars[..16] |-> ?cs2 &*&
        0 <= result.0 &*& result.0 <= n &*&
        if last { result.0 == n } else { cut_ok(bs, result.0, v.longest, fs) == true &*& n == result.0 || n - result.0 < 8 * v.longest } &*&
        result.1 == carry_after(ps, bs, carry, result.0); @*/
//@ on_unwind_ens false;
{
    let k = if last { n } else { unsafe { cut(t, b, n) } };
    let mut left = carry;
    let mut i = 0;
    // From `i` up to here, no escape begins.
    let mut plain = 0;
    //@ let m = masked(ps, bs, carry);
    //@ masked_length(ps, bs, carry);
    loop {
        /*@ inv [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& b[..n] |-> append(take(i, m), drop(i, bs)) &*& chars[..16] |-> ?cs3 &*&
                0 <= plain &*& plain <= n &*& clean(plain, i, bs) == true &*&
                0 <= i &*& i <= k &*& k <= n &*& 0 <= left &*&
                drop(i, m) == masked(ps, drop(i, bs), left) &*&
                carry_after(ps, bs, carry, k) == carry_after(ps, drop(i, bs), left, k - i); @*/
        if i == k {
            //@ carry_after_none(ps, drop(i, bs), left);
            return (k, left);
        }
        // No match begins before a delimiter that every match from here would contain.
        let s = unsafe { shortest(t) };
        if left == 0 && n - i >= s && unsafe { delimiter(t, b, i + s - 1) } {
            let d = if k - i < s { k - i } else { s };
            //@ length_drop(i, bs);
            //@ nth_append_r(take(i, m), drop(i, bs), s - 1);
            //@ stop_quiet(ps, i, d, s - 1, m, bs, k, fs);
            //@ clean_drop(plain, i, d, bs);
            i += d;
            continue;
        }
        //@ drop_n_plus_one(i, bs);
        //@ drop_append(i, take(i, m), drop(i, bs));
        plain = unsafe { plain_until(b, n, i, plain) };
        // Most of a text goes by here.
        if left == 0 {
            let j = unsafe { ahead(t, b, n, i, plain, k) };
            if j > i {
                //@ quiet_done(ps, i, j - i, m, bs, k);
                //@ clean_drop(plain, i, j - i, bs);
                i = j;
                continue;
            }
        }
        let clean = plain == n || plain - i >= 16;
        //@ if clean { clean_near(plain, i, bs); }
        let r = unsafe { hit(t, b, n, i, clean, chars) };
        //@ let before = left;
        left = unsafe { cover(b, i, left, r) };
        //@ one_done(ps, i, before, m, bs, k);
        //@ clean_drop(plain, i, 1, bs);
        i += 1;
    }
}

/// Copy `n` bytes to the end of `out`, which has room for them.
unsafe fn append_fit(out: &mut Vec<u8>, p: *const u8, n: usize)
//@ req *out |-> ?v0 &*& Vec::<u8, Global>(v0, ?room, ?o) &*& length(o) + n <= room &*& [?f]p[..n] |-> ?bs;
//@ ens *out |-> ?v1 &*& Vec::<u8, Global>(v1, _, append(o, bs)) &*& [f]p[..n] |-> bs;
//@ on_unwind_ens false;
{
    //@ let q = precreate_ref(out);
    //@ std::vec::init_ref_Vec::<u8, Global>(q);
    let len = out.len();
    //@ std::vec::end_ref_Vec::<u8, Global>(q);
    //@ let buf = std::vec::Vec_separate_buffer::<u8, Global>(*out);
    let to = out.as_mut_ptr();
    //@ array__split(buf + len, n);
    unsafe { std::ptr::copy_nonoverlapping(p, to.add(len), n) };
    //@ array_join(buf);
    unsafe { out.set_len(len + n) };
    //@ std::vec::Vec_unseparate_buffer::<u8, Global>(*out);
}

/// One step of a stream. `b` has what was held back before; now add `piece` and
/// mask. What can leave stays in `b`, the rest is held back in `rest`. Returns
/// the carry for the next step. With the `last` piece nothing is held back.
pub unsafe fn step(t: *const Table, b: &mut Vec<u8>, carry: usize, piece: *const u8, n: usize, last: bool, rest: &mut Vec<u8>, chars: *mut u8) -> usize
/*@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& *b |-> ?v0 &*& Vec::<u8, Global>(v0, _, ?held) &*& [?g]piece[..n] |-> ?d &*&
        *rest |-> ?r0 &*& Vec::<u8, Global>(r0, _, nil) &*& chars[..16] |-> ?cs0; @*/
/*@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]piece[..n] |-> d &*& chars[..16] |-> ?cs1 &*&
        *b |-> ?v1 &*& Vec::<u8, Global>(v1, _, ?out) &*& *rest |-> ?r1 &*& Vec::<u8, Global>(r1, _, ?after) &*&
        out == take(length(out), masked(ps, append(held, d), carry)) &*& after == drop(length(out), append(held, d)) &*&
        result == carry_after(ps, append(held, d), carry, length(out)) &*&
        if last { after == nil } else { cut_ok(append(held, d), length(out), v.longest, fs) == true &*& after == nil || length(after) < 8 * v.longest }; @*/
/*@ on_unwind_ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]piece[..n] |-> d &*& chars[..16] |-> ?cs1 &*&
        *b |-> ?v1 &*& Vec::<u8, Global>(v1, _, _) &*& *rest |-> ?r1 &*& Vec::<u8, Global>(r1, _, _); @*/
{
    b.reserve(n);
    unsafe { append_fit(b, piece, n) };
    //@ let bs = append(held, d);
    //@ let m = masked(ps, bs, carry);
    //@ masked_length(ps, bs, carry);
    //@ let q = precreate_ref(b);
    //@ std::vec::init_ref_Vec::<u8, Global>(q);
    let len = b.len();
    //@ std::vec::end_ref_Vec::<u8, Global>(q);
    //@ let buf = std::vec::Vec_separate_buffer::<u8, Global>(*b);
    let p = b.as_mut_ptr();
    let done = unsafe { scan(t, p, len, carry, last, chars) };
    let k = done.0;
    //@ std::vec::Vec_unseparate_buffer::<u8, Global>(*b);
    rest.reserve(len - k);
    //@ let buf1 = std::vec::Vec_separate_buffer::<u8, Global>(*b);
    let p = b.as_mut_ptr();
    //@ length_take(k, m);
    //@ drop_append(k, take(k, m), drop(k, bs));
    //@ take_append_l(k, take(k, m), drop(k, bs));
    //@ array_split(buf1, k);
    unsafe { append_fit(rest, p.add(k), len - k) };
    //@ array_to_array_(buf1 + k);
    //@ array__join(buf1 + k);
    unsafe { b.set_len(k) };
    //@ std::vec::Vec_unseparate_buffer::<u8, Global>(*b);
    done.1
}

unsafe fn put_word(p: *mut usize, i: usize, x: usize)
//@ req p[..?n] |-> ?ws &*& i < n;
//@ ens p[..n] |-> put(i, x, ws);
//@ on_unwind_ens false;
{
    //@ array_split(p, i);
    //@ drop_n_plus_one(i, ws);
    //@ open array::<usize>(p + i, _, _);
    unsafe { *p.add(i) = x };
    //@ close array::<usize>(p + i, n - i, cons(x, drop(i + 1, ws)));
    //@ array_join(p);
}

unsafe fn known(p: *const usize, n: usize, w: usize) -> bool
//@ req [?f]p[..n] |-> ?ws;
//@ ens [f]p[..n] |-> ws &*& result == has_word(ws, w);
//@ on_unwind_ens false;
{
    let mut i = 0;
    loop {
        //@ inv [f]p[..n] |-> ws &*& 0 <= i &*& i <= n &*& has_word(ws, w) == has_word(drop(i, ws), w);
        if i == n {
            return false;
        }
        //@ drop_n_plus_one(i, ws);
        if unsafe { word_at(p, i) } == w {
            return true;
        }
        i += 1;
    }
}

/// The `n` bytes of `p` are no delimiters.
unsafe fn clear(stops: *mut u8, p: *const u8, n: usize)
//@ req exists::<list<list<u8>>>(?ps) &*& stops[..256] |-> ?fs &*& [?f]p[..n] |-> ?bs &*& all_free_of(ps, fs) == true &*& only_delims(fs, 0) == true;
//@ ens stops[..256] |-> ?fs1 &*& [f]p[..n] |-> bs &*& free_of(bs, fs1) == true &*& all_free_of(ps, fs1) == true &*& only_delims(fs1, 0) == true;
//@ on_unwind_ens false;
{
    //@ open exists(ps);
    let mut i = 0;
    loop {
        /*@ inv stops[..256] |-> ?fs1 &*& [f]p[..n] |-> bs &*& 0 <= i &*& i <= n &*&
                free_of(take(i, bs), fs1) == true &*& all_free_of(ps, fs1) == true &*& only_delims(fs1, 0) == true; @*/
        if i == n {
            return;
        }
        let c = unsafe { at(p, i) };
        //@ produce_limits(c);
        unsafe { put(stops, c as usize, 0) };
        //@ nth_put(c, c, 0, fs1);
        //@ only_delims_put(fs1, 0, c);
        //@ free_put(take(i, bs), fs1, c);
        //@ all_free_put(ps, fs1, c);
        //@ take_plus_one(i, bs);
        //@ free_append(take(i, bs), c, put(c, 0, fs1));
        i += 1;
    }
}

/// Mark the delimiters.
unsafe fn mark(stops: *mut u8)
//@ req stops[..256] |-> ?fs0;
//@ ens stops[..256] |-> ?fs &*& only_delims(fs, 0) == true;
//@ on_unwind_ens false;
{
    let mut c = 0;
    loop {
        //@ inv stops[..256] |-> ?fs &*& 0 <= c &*& c <= 256 &*& only_delims(take(c, fs), 0) == true;
        if c == 256 {
            return;
        }
        let is = 1 <= c && c <= 32 || c == 34 || c == 39 || c == 44 || c == 91 || c == 93 || c == 123 || c == 125;
        unsafe { put(stops, c, is as u8) };
        //@ put_next(c, is as u8, fs);
        //@ only_delims_append(take(c, fs), 0, is as u8);
        c += 1;
    }
}

/// Fill in the arrays of a table for the `m` patterns that stand in `bytes`, one
/// after the other, as `starts` says. Returns `probes_len`, `shortest` and `longest`.
pub unsafe fn build(used: *mut u8, heads: *mut usize, next: *mut usize, starts: *const usize, bytes: *const u8, stops: *mut u8, probes: *mut usize, m: usize, a: u64, b: u64, mask: usize, few: usize) -> (usize, usize, usize)
/*@ req exists::<list<list<u8>>>(?ps) &*& length(ps) == m &*& all_long(ps, 3) == true &*&
        starts[..m + 1] |-> starts(ps) &*& bytes[..length(flat(ps))] |-> flat(ps) &*&
        used[..mask + 1] |-> ?us0 &*& heads[..few + 1] |-> ?hs0 &*& zeros(hs0) == true &*& next[..m] |-> ?ns0 &*& stops[..256] |-> ?fs0 &*& probes[..m] |-> ?ws0 &*&
        a <= 9223372036854775807 &*& b <= 9223372036854775807; @*/
/*@ ens starts[..m + 1] |-> starts(ps) &*& bytes[..length(flat(ps))] |-> flat(ps) &*&
        used[..mask + 1] |-> ?us &*& heads[..few + 1] |-> ?hs &*& next[..m] |-> nexts(ps, salt(a, b, mask), few) &*& stops[..256] |-> ?fs &*&
        probes[..result.0] |-> ?ws &*& (probes + result.0)[..m - result.0] |-> ?rest &*&
        is_table(us, hs, ws, result.1, result.2, a, b, mask, few, ps, fs) == true; @*/
//@ on_unwind_ens false;
{
    //@ open exists(ps);
    //@ let s = salt(a, b, mask);
    //@ produce_limits(mask);
    //@ produce_limits(few);
    let mut c = 0;
    let mut shortest = 16;
    let mut longest = 0;
    let mut k = 0;
    //@ zeros_buckets(hs0, 0, s, few);
    //@ table_lengths(ps, s, few);
    //@ close array::<usize>(probes, 0, nil);
    unsafe { mark(stops) };
    loop {
        /*@ inv starts[..m + 1] |-> starts(ps) &*& bytes[..length(flat(ps))] |-> flat(ps) &*&
                used[..mask + 1] |-> ?us &*& heads[..few + 1] |-> ?hs &*& next[..m] |-> ?ns &*& stops[..256] |-> ?fs &*&
                probes[..c] |-> ?ws &*& (probes + c)[..m - c] |-> ?rest &*&
                0 <= c &*& c <= k &*& k <= m &*& take(k, ns) == nexts(drop(m - k, ps), s, few) &*&
                is_table(us, hs, ws, shortest, longest, a, b, mask, few, drop(m - k, ps), fs) == true &*& shortest <= 16; @*/
        if k == m {
            return (c, shortest, longest);
        }
        //@ let q = table_at(ps, k + 1, s, few);
        //@ let older = drop(m - k, ps);
        //@ all_long_drop(ps, 3, m - k - 1);
        let from = unsafe { word_at(starts, k) };
        let n = unsafe { word_at(starts, k + 1) } - from;
        //@ array_split(bytes as *u8, from);
        //@ array_split(bytes as *u8 + from, n);
        let p = unsafe { bytes.add(from) };
        let w = if n < 16 { n } else { 16 };
        let x = unsafe { number(p, 0, w, a, b, mask) };
        let y = unsafe { home(x, few) };
        //@ buckets_at(older, hs, 0, y, s, few);
        let h = unsafe { word_at(heads, y) };
        unsafe { put_word(next, k, h) };
        //@ put_next(k, h, ns);
        unsafe { put_word(heads, y, k + 1) };
        unsafe { put(used, x, 1) };
        //@ all_used_put(older, us, x, s);
        //@ buckets_put(q, older, hs, 0, s, few);
        //@ nth_put(x, x, 1, us);
        //@ nth_put(0, y, k + 1, hs);
        //@ close exists(older);
        unsafe { clear(stops, p, n) };
        //@ array_join(bytes as *u8 + from);
        //@ array_join(bytes as *u8);
        if !unsafe { known(probes, c, w) } {
            //@ open array::<usize>(probes + c, _, _);
            unsafe { *probes.add(c) = w };
            //@ close array::<usize>(probes + c + 1, 0, nil);
            //@ close array::<usize>(probes + c, 1, [w]);
            //@ array_join(probes);
            //@ all_probed_append(older, ws, w);
            //@ probes_fit_append(ws, w);
            //@ has_word_append(ws, w, w);
            c += 1;
        }
        //@ let short = shortest;
        //@ let long = longest;
        if n < shortest {
            shortest = n;
        }
        if n > longest {
            longest = n;
        }
        //@ all_long_down(older, short, shortest);
        //@ all_fit_up(older, long, longest);
        k += 1;
    }
}
