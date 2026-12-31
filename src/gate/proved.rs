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

lem longest_match_bound(ps: list<list<u8>>, h: list<u8>)
    req true;
    ens longest_match(ps, h) <= length(h);
{
    match ps { nil => {} cons(p, ps0) => { longest_match_bound(ps0, h); if prefix(p, h) { prefix_length(p, h); } } }
}

lem class_match_nonneg(ps: list<list<u8>>, h: list<u8>, w: i32)
    req true;
    ens 0 <= class_match(ps, h, w);
{
    match ps { nil => {} cons(p, ps0) => { class_match_nonneg(ps0, h, w); } }
}

lem class_match_short(ps: list<list<u8>>, h: list<u8>, w: i32)
    req length(h) < w;
    ens class_match(ps, h, w) == 0;
{
    match ps { nil => {} cons(p, ps0) => { class_match_short(ps0, h, w); if prefix(p, h) { prefix_length(p, h); } } }
}

lem match_at_least(ps: list<list<u8>>, h: list<u8>, p: list<u8>)
    req has(ps, p) == true &*& prefix(p, h) == true;
    ens length(p) <= longest_match(ps, h) &*& length(p) <= class_match(ps, h, probe(length(p)));
{
    match ps { nil => {} cons(q, ps0) => { if q != p { match_at_least(ps0, h, p); } } }
}

// "There is a match" means what it says: a pattern `result` that `h` starts with.
lem match_is_pattern(ps: list<list<u8>>, h: list<u8>) -> list<u8>
    req longest_match(ps, h) > 0;
    ens has(ps, result) == true &*& prefix(result, h) == true &*& length(result) == longest_match(ps, h);
{
    match ps {
        nil => {}
        cons(p, ps0) => {
            if prefix(p, h) && length(p) >= longest_match(ps0, h) { return p; }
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

lem bucket_bounds(ps: list<list<u8>>, t: i32, s: salt)
    req true;
    ens 0 <= bucket(ps, t, s) &*& bucket(ps, t, s) <= length(ps);
{
    match ps { nil => {} cons(p, ps0) => { bucket_bounds(ps0, t, s); } }
}

// Patterns with another hash than `h` do not match, so the search may go straight to the bucket.
lem bucket_skip(ps: list<list<u8>>, h: list<u8>, w: i32, longest: i32, s: salt)
    req all_fit(ps, longest) == true;
    ens class_match(ps, h, w) == class_match(drop(length(ps) - bucket(ps, number(h, w, s), s), ps), h, w);
{
    match ps {
        nil => {}
        cons(p, ps0) => {
            class_match_nonneg(ps0, h, w);
            if number_of(p, s) != number(h, w, s) {
                bucket_bounds(ps0, number(h, w, s), s);
                if prefix(p, h) { number_prefix(p, h, s); }
                bucket_skip(ps0, h, w, longest, s);
            }
        }
    }
}

lem bucket_head(ps: list<list<u8>>, t: i32, s: salt)
    req bucket(ps, t, s) != 0;
    ens number_of(head(drop(length(ps) - bucket(ps, t, s), ps)), s) == t;
{
    match ps { nil => {} cons(p, ps0) => { bucket_bounds(ps0, t, s); if number_of(p, s) != t { bucket_head(ps0, t, s); } } }
}

lem table_lengths(ps: list<list<u8>>, s: salt)
    req true;
    ens length(nexts(ps, s)) == length(ps) &*& length(starts(ps)) == length(ps) + 1 &*& nth(length(ps), starts(ps)) == length(flat(ps));
{
    match ps { nil => {} cons(p, ps0) => { table_lengths(ps0, s); nth_append_r(starts(ps0), [length(flat(ps0)) + length(p)], 0); } }
}

lem drop_append_l<t>(n: i32, xs: list<t>, ys: list<t>)
    req 0 <= n &*& n <= length(xs);
    ens drop(n, append(xs, ys)) == append(drop(n, xs), ys);
{
    match xs { nil => {} cons(x, xs0) => { if n > 0 { drop_append_l(n - 1, xs0, ys); } } }
}

lem buckets_at(ps: list<list<u8>>, hs: list<usize>, t: i32, i: i32, s: salt)
    req buckets_from(ps, hs, t, s) == true &*& 0 <= i &*& i < length(hs);
    ens nth(i, hs) == bucket(ps, t + i, s);
{
    match hs { nil => {} cons(h, hs0) => { if i > 0 { buckets_at(ps, hs0, t + 1, i - 1, s); } } }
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

lem marks_at(us: list<u8>, hs: list<usize>, i: i32)
    req marks(us, hs) == true &*& length(us) == length(hs) &*& 0 <= i &*& i < length(us) &*& nth(i, us) == 0;
    ens nth(i, hs) == 0;
{
    match us { nil => {} cons(u, us0) => { match hs { nil => {} cons(h, hs0) => { if i > 0 { marks_at(us0, hs0, i - 1); } } } } }
}

lem marks_put(us: list<u8>, hs: list<usize>, i: i32, h: usize)
    req marks(us, hs) == true &*& length(us) == length(hs) &*& 0 <= i &*& i < length(us);
    ens marks(put(i, 1, us), put(i, h, hs)) == true;
{
    match us { nil => {} cons(u, us0) => { match hs { nil => {} cons(h0, hs0) => { if i > 0 { marks_put(us0, hs0, i - 1, h); } } } } }
}

lem zeros_mark(us: list<u8>, hs: list<usize>)
    req zeros(hs) == true;
    ens marks(us, hs) == true;
{
    match us { nil => {} cons(u, us0) => { match hs { nil => {} cons(h, hs0) => { zeros_mark(us0, hs0); } } } }
}

lem zeros_buckets(hs: list<usize>, t: i32, s: salt)
    req zeros(hs) == true;
    ens buckets_from(nil, hs, t, s) == true;
{
    match hs { nil => {} cons(h, hs0) => { zeros_buckets(hs0, t + 1, s); } }
}

lem buckets_below(p: list<u8>, ps: list<list<u8>>, hs: list<usize>, t: i32, s: salt)
    req buckets_from(ps, hs, t, s) == true &*& number_of(p, s) < t;
    ens buckets_from(cons(p, ps), hs, t, s) == true;
{
    match hs { nil => {} cons(h, hs0) => { buckets_below(p, ps, hs0, t + 1, s); } }
}

lem buckets_put(p: list<u8>, ps: list<list<u8>>, hs: list<usize>, t: i32, s: salt)
    req buckets_from(ps, hs, t, s) == true &*& t <= number_of(p, s) &*& number_of(p, s) < t + length(hs);
    ens buckets_from(cons(p, ps), put(number_of(p, s) - t, 1 + length(ps), hs), t, s) == true;
{
    match hs { nil => {} cons(h, hs0) => {
        if number_of(p, s) == t { buckets_below(p, ps, hs0, t + 1, s); } else { buckets_put(p, ps, hs0, t + 1, s); }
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
    req free_of(p, fs) == true &*& nth(c, fs) == 0;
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
    req free_of(p, fs) == true &*& 0 <= j &*& j < length(p) &*& j < length(h) &*& nth(nth(j, h), fs) != 0;
    ens !prefix(p, h);
{
    match p { nil => {} cons(c, p0) => { match h { nil => {} cons(x, h0) => { if j > 0 { stop_in(p0, h0, j - 1, fs); } } } } }
}

lem no_match(ps: list<list<u8>>, h: list<u8>, j: i32, fs: list<u8>)
    req all_free_of(ps, fs) == true &*& all_long(ps, j + 1) == true &*& 0 <= j &*& j < length(h) &*& nth(nth(j, h), fs) != 0;
    ens longest_match(ps, h) == 0;
{
    match ps { nil => {} cons(p, ps0) => { stop_in(p, h, j, fs); no_match(ps0, h, j, fs); } }
}

// If the last byte of the shortest possible match is a delimiter, no match begins up to there.
lem skip_harmless(ps: list<list<u8>>, h: list<u8>, d: i32, j: i32, k: i32, fs: list<u8>)
    req all_free_of(ps, fs) == true &*& all_long(ps, j + 1) == true &*& 0 <= j &*& j < length(h) &*& nth(nth(j, h), fs) != 0 &*& 0 <= d &*& d <= j + 1 &*& d <= k;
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

lem put_next(k: i32, h: usize, ns: list<usize>)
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

lem carry_after_none(ps: list<list<u8>>, h: list<u8>, carry: i32)
    req true;
    ens carry_after(ps, h, carry, 0) == carry;
{
    match h { nil => {} cons(x, t) => {} }
}

// What the arrays say about the k-th pattern.
lem table_at(ps: list<list<u8>>, k: i32, s: salt) -> list<u8>
    req 1 <= k &*& k <= length(ps);
    ens drop(length(ps) - k, ps) == cons(result, drop(length(ps) - k + 1, ps)) &*&
        nth(k - 1, nexts(ps, s)) == bucket(drop(length(ps) - k + 1, ps), number_of(result, s), s) &*&
        nth(k, starts(ps)) == nth(k - 1, starts(ps)) + length(result) &*&
        0 <= nth(k - 1, starts(ps)) &*& nth(k, starts(ps)) <= length(flat(ps)) &*&
        take(length(result), drop(nth(k - 1, starts(ps)), flat(ps))) == result;
{
    match ps {
        nil => {}
        cons(p, ps0) => {
            table_lengths(ps0, s);
            if k == length(ps) {
                nth_append_r(nexts(ps0, s), [bucket(ps0, number_of(p, s), s)], 0);
                nth_append(starts(ps0), [length(flat(ps0)) + length(p)], k - 1);
                nth_append_r(starts(ps0), [length(flat(ps0)) + length(p)], 0);
                drop_append(length(flat(ps0)), flat(ps0), p);
                return p;
            } else {
                let r = table_at(ps0, k, s);
                nth_append(nexts(ps0, s), [bucket(ps0, number_of(p, s), s)], k - 1);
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
    req all_fit(ps, longest) == true &*& all_free_of(ps, fs) == true &*& length(h) >= longest || has_stop(h, fs);
    ens longest_match(ps, append(h, f)) == longest_match(ps, h);
{
    match ps {
        nil => {}
        cons(p, ps0) => {
            match_settled(ps0, h, f, longest, fs);
            if length(h) >= longest { prefix_append(p, h, f); } else { stop_blocks(p, h, f, fs); }
        }
    }
}

lem has_stop_at(h: list<u8>, i: i32, fs: list<u8>)
    req 0 <= i &*& i < length(h) &*& nth(nth(i, h), fs) != 0;
    ens has_stop(h, fs) == true;
{
    match h { nil => {} cons(x, t) => { if i > 0 { has_stop_at(t, i - 1, fs); } } }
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

// ---- Scrubbing: what must be masked ----------------------------------------

fix put<t>(i: i32, x: t, xs: list<t>) -> list<t> { append(take(i, xs), cons(x, drop(i + 1, xs))) }

fix max_(a: i32, b: i32) -> i32 { if a < b { b } else { a } }

// Length of the longest of the patterns `ps` that `h` starts with, or 0.
fix longest_match(ps: list<list<u8>>, h: list<u8>) -> i32 {
    match ps { nil => 0, cons(p, ps0) => max_(if prefix(p, h) { length(p) } else { 0 }, longest_match(ps0, h)) }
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
    match ps { nil => 0, cons(p, ps0) => max_(if probe(length(p)) == w && prefix(p, h) { length(p) } else { 0 }, class_match(ps0, h, w)) }
}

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
fix bucket(ps: list<list<u8>>, t: i32, s: salt) -> i32 {
    match ps { nil => 0, cons(p, ps0) => if number_of(p, s) == t { 1 + length(ps0) } else { bucket(ps0, t, s) } }
}

fix buckets_from(ps: list<list<u8>>, hs: list<usize>, t: i32, s: salt) -> bool {
    match hs { nil => true, cons(h, hs0) => h == bucket(ps, t, s) && buckets_from(ps, hs0, t + 1, s) }
}

// `us` is zero only where `hs` is.
fix marks(us: list<u8>, hs: list<usize>) -> bool {
    match us { nil => true, cons(u, us0) => match hs { nil => true, cons(h, hs0) => (u != 0 || h == 0) && marks(us0, hs0) } }
}

fix zeros(hs: list<usize>) -> bool { match hs { nil => true, cons(h, hs0) => h == 0 && zeros(hs0) } }

fix nexts(ps: list<list<u8>>, s: salt) -> list<usize> {
    match ps { nil => nil, cons(p, ps0) => append(nexts(ps0, s), [bucket(ps0, number_of(p, s), s)]) }
}

fix flat(ps: list<list<u8>>) -> list<u8> {
    match ps { nil => nil, cons(p, ps0) => append(flat(ps0), p) }
}

fix starts(ps: list<list<u8>>) -> list<usize> {
    match ps { nil => [0], cons(p, ps0) => append(starts(ps0), [length(flat(ps0)) + length(p)]) }
}

// `fs` marks the delimiters among the 256 byte values: no pattern contains one.
fix free_of(p: list<u8>, fs: list<u8>) -> bool {
    match p { nil => true, cons(c, p0) => nth(c, fs) == 0 && free_of(p0, fs) }
}

fix all_free_of(ps: list<list<u8>>, fs: list<u8>) -> bool {
    match ps { nil => true, cons(p, ps0) => free_of(p, fs) && all_free_of(ps0, fs) }
}

fix has_stop(h: list<u8>, fs: list<u8>) -> bool {
    match h { nil => false, cons(c, h0) => nth(c, fs) != 0 || has_stop(h0, fs) }
}

// `b` may be cut after `k` bytes: no match that begins before the cut can depend on what comes after `b`.
fix cut_ok(b: list<u8>, k: i32, longest: i32, fs: list<u8>) -> bool {
    0 <= k && k <= length(b) && (k == 0 || k + longest <= length(b) + 1 || nth(nth(k - 1, b), fs) != 0)
}

lem carry_hides(ps: list<list<u8>>, h: list<u8>, carry: i32, j: i32)
    req 0 <= j &*& j < length(h) &*& j < max_(carry, longest_match(ps, h));
    ens nth(j, masked(ps, h, carry)) == '*';
{
    match h { nil => {} cons(x, t) => { if j > 0 { carry_hides(ps, t, max_(carry, longest_match(ps, h)) - 1, j - 1); } } }
}

// Every byte of every occurrence of a pattern is masked: if `p` stands at `i`, byte `j` of it is '*'.
lem masked_hides(ps: list<list<u8>>, h: list<u8>, carry: i32, p: list<u8>, i: i32, j: i32)
    req has(ps, p) == true &*& 0 <= i &*& i <= j &*& j < i + length(p) &*& i <= length(h) &*& prefix(p, drop(i, h)) == true;
    ens nth(j, masked(ps, h, carry)) == '*';
{
    match h {
        nil => { prefix_length(p, h); }
        cons(x, t) => {
            if i == 0 {
                match_at_least(ps, h, p);
                prefix_length(p, h);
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
                if k + longest > length(b) + 1 { has_stop_at(b, k - 1, fs); }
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
    /// For each hash, 0 if no pattern has it. The same as `heads`, but fits the cache.
    pub used: *const u8,
    /// For each hash, 1 + the index of its newest pattern, or 0.
    pub heads: *const usize,
    /// For each pattern, the same for the next older one with its hash.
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
    /// The length of `heads`, a power of two, less one.
    pub mask: usize,
}

/*@

// The lists stand for the patterns `ps` and the delimiters `fs`.
fix is_table(us: list<u8>, hs: list<usize>, ws: list<usize>, shortest: usize, longest: usize, a: u64, b: u64, mask: usize, ps: list<list<u8>>, fs: list<u8>) -> bool {
    length(hs) == mask + 1 && length(us) == mask + 1 && marks(us, hs) && 0 <= mask && buckets_from(ps, hs, 0, salt(a, b, mask)) && length(fs) == 256 &&
    all_probed(ps, ws) && probes_fit(ws) && 1 <= shortest && all_long(ps, shortest) && all_fit(ps, longest) && all_free_of(ps, fs) &&
    a <= 9223372036854775807 && b <= 9223372036854775807
}

pred table(t: *Table, v: Table, ps: list<list<u8>>, fs: list<u8>, us: list<u8>, hs: list<usize>, ws: list<usize>) =
    (*t).used |-> v.used &*& (*t).heads |-> v.heads &*& (*t).next |-> v.next &*& (*t).starts |-> v.starts &*& (*t).bytes |-> v.bytes &*& (*t).stops |-> v.stops &*&
    (*t).probes |-> v.probes &*& (*t).probes_len |-> v.probes_len &*& (*t).shortest |-> v.shortest &*& (*t).longest |-> v.longest &*& (*t).a |-> v.a &*& (*t).b |-> v.b &*& (*t).mask |-> v.mask &*&
    struct_Table_padding(t) &*&
    v.used[..v.mask + 1] |-> us &*& v.heads[..v.mask + 1] |-> hs &*& v.next[..length(ps)] |-> nexts(ps, salt(v.a, v.b, v.mask)) &*& v.starts[..length(ps) + 1] |-> starts(ps) &*&
    v.bytes[..length(flat(ps))] |-> flat(ps) &*& v.stops[..256] |-> fs &*& v.probes[..v.probes_len] |-> ws &*&
    is_table(us, hs, ws, v.shortest, v.longest, v.a, v.b, v.mask, ps, fs) == true;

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

/// Do the bytes of `all` from `s` to `e` stand in `b` at `i`?
unsafe fn part_matches(b: *const u8, n: usize, i: usize, all: *const u8, s: usize, e: usize) -> bool
//@ req [?g]b[..n] |-> ?bs &*& [?f]all[..?len] |-> ?as_ &*& s <= e &*& e <= len &*& i <= n;
//@ ens [g]b[..n] |-> bs &*& [f]all[..len] |-> as_ &*& result == prefix(take(e - s, drop(s, as_)), drop(i, bs));
//@ on_unwind_ens false;
{
    //@ array_split(all as *u8, s);
    //@ array_split(all as *u8 + s, e - s);
    let r = unsafe { matches_whole(b, n, i, all.add(s), e - s) };
    //@ array_join(all as *u8 + s);
    //@ array_join(all as *u8);
    r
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

/// Look for the patterns found by hashing `w` bytes: 0, or the length of one
/// that stands in `b` at `i`, the longest unless some other is longer.
unsafe fn look(t: *const Table, b: *const u8, n: usize, i: usize, w: usize) -> usize
//@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& [?g]b[..n] |-> ?bs &*& 3 <= w &*& w <= 16 &*& i <= n;
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& class_match(ps, drop(i, bs), w) <= result &*& result <= longest_match(ps, drop(i, bs));
//@ on_unwind_ens false;
{
    //@ let h = drop(i, bs);
    //@ longest_match_nonneg(ps, h);
    if n - i < w {
        //@ class_match_short(ps, h, w);
        return 0;
    }
    //@ let s = salt(v.a, v.b, v.mask);
    //@ open table(t as *Table, v, ps, fs, us, hs, ws);
    let x = unsafe { number(b, i, w, (*t).a, (*t).b, (*t).mask) };
    //@ buckets_at(ps, hs, 0, x, s);
    if unsafe { at((*t).used, x) } == 0 {
        //@ marks_at(us, hs, x);
        //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
        //@ bucket_skip(ps, h, w, v.longest, s);
        return 0;
    }
    let mut best = 0;
    let mut k = unsafe { word_at((*t).heads, x) };
    //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
    //@ bucket_bounds(ps, x, s);
    //@ bucket_skip(ps, h, w, v.longest, s);
    //@ if bucket(ps, x, s) != 0 { bucket_head(ps, x, s); }
    //@ table_lengths(ps, s);
    // `k` only gets smaller: `next` leads to older patterns.
    loop {
        /*@ inv [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*&
                0 <= k &*& k <= length(ps) &*& 0 <= best &*& best <= longest_match(ps, h) &*&
                k == 0 || number_of(head(drop(length(ps) - k, ps)), s) == x &*&
                class_match(ps, h, w) <= max_(best, class_match(drop(length(ps) - k, ps), h, w)); @*/
        if k == 0 {
            return best;
        }
        //@ let p = table_at(ps, k, s);
        //@ let older = drop(length(ps) - k + 1, ps);
        //@ open table(t as *Table, v, ps, fs, us, hs, ws);
        let from = unsafe { word_at((*t).starts, k - 1) };
        let to = unsafe { word_at((*t).starts, k) };
        if unsafe { part_matches(b, n, i, (*t).bytes, from, to) } && to - from > best {
            //@ has_dropped(ps, length(ps) - k);
            //@ match_at_least(ps, h, p);
            best = to - from;
        }
        k = unsafe { word_at((*t).next, k - 1) };
        //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
        //@ all_fit_drop(ps, v.longest, length(ps) - length(older));
        //@ bucket_skip(older, h, w, v.longest, s);
        //@ bucket_bounds(older, x, s);
        //@ if bucket(older, x, s) != 0 { bucket_head(older, x, s); }
        //@ drop_drop_(length(older) - bucket(older, x, s), length(ps) - length(older), ps);
    }
}

/// Length of the longest pattern that stands in `b` at `i`, or 0.
unsafe fn hit(t: *const Table, b: *const u8, n: usize, i: usize) -> usize
//@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& [?g]b[..n] |-> ?bs &*& i <= n;
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& result == longest_match(ps, drop(i, bs));
//@ on_unwind_ens false;
{
    //@ let h = drop(i, bs);
    //@ open table(t as *Table, v, ps, fs, us, hs, ws);
    let m = unsafe { (*t).probes_len };
    //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
    //@ classes_enough(ps, h, ws);
    //@ longest_match_nonneg(ps, h);
    let mut best = 0;
    let mut c = 0;
    loop {
        /*@ inv [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*&
                0 <= c &*& c <= m &*& 0 <= best &*& best <= longest_match(ps, h) &*&
                classes_match(ps, h, ws) <= max_(best, classes_match(ps, h, drop(c, ws))); @*/
        if c == m {
            return best;
        }
        //@ open table(t as *Table, v, ps, fs, us, hs, ws);
        //@ drop_n_plus_one(c, ws);
        //@ probes_fit_at(ws, c);
        let w = unsafe { word_at((*t).probes, c) };
        //@ close [f]table(t as *Table, v, ps, fs, us, hs, ws);
        let r = unsafe { look(t, b, n, i, w) };
        if r > best {
            best = r;
        }
        c += 1;
    }
}

/// Where the `n` bytes of `b` may be cut so that the first part can leave: at
/// the end, or after the last delimiter, or where no pattern fits in the rest.
/// Looks at `longest` and the delimiters only, not at how far a match has got.
unsafe fn cut(t: *const Table, b: *const u8, n: usize) -> usize
//@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& [?g]b[..n] |-> ?bs;
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& cut_ok(bs, result, v.longest, fs) == true &*& n == result || n - result < v.longest;
//@ on_unwind_ens false;
{
    //@ open table(t as *Table, v, ps, fs, us, hs, ws);
    let mut k = n;
    loop {
        /*@ inv [f](*t).longest |-> v.longest &*& [f](*t).stops |-> v.stops &*& [f]v.stops[..256] |-> fs &*& [g]b[..n] |-> bs &*&
                0 <= k &*& k <= n &*& n == k || n - k < v.longest; @*/
        if k == 0 || n - k + 1 >= unsafe { (*t).longest } {
            break;
        }
        let c = unsafe { at(b, k - 1) };
        //@ produce_limits(c);
        if unsafe { at((*t).stops, c as usize) } != 0 {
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
//@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& [g]b[..n] |-> bs &*& result == (nth(nth(i, bs), fs) != 0);
//@ on_unwind_ens false;
{
    let c = unsafe { at(b, i) };
    //@ produce_limits(c);
    //@ open table(t as *Table, v, ps, fs, us, hs, ws);
    let r = unsafe { at((*t).stops, c as usize) } != 0;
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

/// Mask what is in the table in the `n` bytes of `b`, of which the first
/// `carry` are inside a match that began earlier. Unless this is the `last`
/// piece, stop at the cut. Returns how many bytes are done, and the carry there.
pub unsafe fn scan(t: *const Table, b: *mut u8, n: usize, carry: usize, last: bool) -> (usize, usize)
//@ req [?f]table(t as *Table, ?v, ?ps, ?fs, ?us, ?hs, ?ws) &*& b[..n] |-> ?bs;
/*@ ens [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& b[..n] |-> append(take(result.0, masked(ps, bs, carry)), drop(result.0, bs)) &*&
        if last { result.0 == n } else { cut_ok(bs, result.0, v.longest, fs) == true &*& n == result.0 || n - result.0 < v.longest } &*&
        result.1 == carry_after(ps, bs, carry, result.0); @*/
//@ on_unwind_ens false;
{
    let k = if last { n } else { unsafe { cut(t, b, n) } };
    let mut left = carry;
    let mut i = 0;
    //@ let m = masked(ps, bs, carry);
    //@ masked_length(ps, bs, carry);
    loop {
        /*@ inv [f]table(t as *Table, v, ps, fs, us, hs, ws) &*& b[..n] |-> append(take(i, m), drop(i, bs)) &*&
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
            //@ skip_harmless(ps, drop(i, bs), d, s - 1, k - i, fs);
            //@ drop_drop_(d, i, bs);
            //@ skip_done(i, d, m, bs, masked(ps, drop(i + d, bs), 0));
            i += d;
            continue;
        }
        //@ drop_n_plus_one(i, bs);
        //@ drop_n_plus_one(i, m);
        //@ take_plus_one(i, m);
        //@ drop_append(i, take(i, m), drop(i, bs));
        let r = unsafe { hit(t, b, n, i) };
        if r > left {
            left = r;
        }
        if left > 0 {
            unsafe { put(b, i, b'*') };
            //@ put_append(take(i, m), nth(i, bs), drop(i + 1, bs), '*');
            left -= 1;
        }
        //@ append_assoc(take(i, m), [nth(i, m)], drop(i + 1, bs));
        i += 1;
    }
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
//@ req exists::<list<list<u8>>>(?ps) &*& stops[..256] |-> ?fs &*& [?f]p[..n] |-> ?bs &*& all_free_of(ps, fs) == true;
//@ ens stops[..256] |-> ?fs1 &*& [f]p[..n] |-> bs &*& free_of(bs, fs1) == true &*& all_free_of(ps, fs1) == true;
//@ on_unwind_ens false;
{
    //@ open exists(ps);
    let mut i = 0;
    loop {
        /*@ inv stops[..256] |-> ?fs1 &*& [f]p[..n] |-> bs &*& 0 <= i &*& i <= n &*&
                free_of(take(i, bs), fs1) == true &*& all_free_of(ps, fs1) == true; @*/
        if i == n {
            return;
        }
        let c = unsafe { at(p, i) };
        //@ produce_limits(c);
        unsafe { put(stops, c as usize, 0) };
        //@ nth_put(c, c, 0, fs1);
        //@ free_put(take(i, bs), fs1, c);
        //@ all_free_put(ps, fs1, c);
        //@ take_plus_one(i, bs);
        //@ free_append(take(i, bs), c, put(c, 0, fs1));
        i += 1;
    }
}

/// Fill in the arrays of a table for the `m` patterns that stand in `bytes`, one
/// after the other, as `starts` says. Returns `probes_len`, `shortest` and `longest`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn build(used: *mut u8, heads: *mut usize, next: *mut usize, starts: *const usize, bytes: *const u8, stops: *mut u8, probes: *mut usize, m: usize, a: u64, b: u64, mask: usize) -> (usize, usize, usize)
/*@ req exists::<list<list<u8>>>(?ps) &*& length(ps) == m &*& all_long(ps, 3) == true &*&
        starts[..m + 1] |-> starts(ps) &*& bytes[..length(flat(ps))] |-> flat(ps) &*&
        used[..mask + 1] |-> ?us0 &*& heads[..mask + 1] |-> ?hs0 &*& zeros(hs0) == true &*& next[..m] |-> ?ns0 &*& stops[..256] |-> ?fs0 &*& probes[..m] |-> ?ws0 &*&
        a <= 9223372036854775807 &*& b <= 9223372036854775807; @*/
/*@ ens starts[..m + 1] |-> starts(ps) &*& bytes[..length(flat(ps))] |-> flat(ps) &*&
        used[..mask + 1] |-> ?us &*& heads[..mask + 1] |-> ?hs &*& next[..m] |-> nexts(ps, salt(a, b, mask)) &*& stops[..256] |-> ?fs &*&
        probes[..result.0] |-> ?ws &*& (probes + result.0)[..m - result.0] |-> ?rest &*&
        is_table(us, hs, ws, result.1, result.2, a, b, mask, ps, fs) == true; @*/
//@ on_unwind_ens false;
{
    //@ open exists(ps);
    //@ let s = salt(a, b, mask);
    //@ produce_limits(mask);
    let mut c = 0;
    let mut shortest = 16;
    let mut longest = 0;
    let mut k = 0;
    //@ zeros_mark(us0, hs0);
    //@ zeros_buckets(hs0, 0, s);
    //@ table_lengths(ps, s);
    //@ close array::<usize>(probes, 0, nil);
    loop {
        /*@ inv starts[..m + 1] |-> starts(ps) &*& bytes[..length(flat(ps))] |-> flat(ps) &*&
                used[..mask + 1] |-> ?us &*& heads[..mask + 1] |-> ?hs &*& next[..m] |-> ?ns &*& stops[..256] |-> ?fs &*&
                probes[..c] |-> ?ws &*& (probes + c)[..m - c] |-> ?rest &*&
                0 <= c &*& c <= k &*& k <= m &*& take(k, ns) == nexts(drop(m - k, ps), s) &*&
                is_table(us, hs, ws, shortest, longest, a, b, mask, drop(m - k, ps), fs) == true &*& shortest <= 16; @*/
        if k == m {
            return (c, shortest, longest);
        }
        //@ let q = table_at(ps, k + 1, s);
        //@ let older = drop(m - k, ps);
        //@ all_long_drop(ps, 3, m - k - 1);
        let from = unsafe { word_at(starts, k) };
        let n = unsafe { word_at(starts, k + 1) } - from;
        //@ array_split(bytes as *u8, from);
        //@ array_split(bytes as *u8 + from, n);
        let p = unsafe { bytes.add(from) };
        let w = if n < 16 { n } else { 16 };
        let x = unsafe { number(p, 0, w, a, b, mask) };
        //@ buckets_at(older, hs, 0, x, s);
        let h = unsafe { word_at(heads, x) };
        unsafe { put_word(next, k, h) };
        //@ put_next(k, h, ns);
        unsafe { put_word(heads, x, k + 1) };
        unsafe { put(used, x, 1) };
        //@ marks_put(us, hs, x, k + 1);
        //@ buckets_put(q, older, hs, 0, s);
        //@ nth_put(0, x, 1, us);
        //@ nth_put(0, x, k + 1, hs);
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
