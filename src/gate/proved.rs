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
//! Ending is not checked by the tool, but every loop has an index that only
//! goes up, to a fixed bound, and nothing is recursive.
//!
//! Slices are pointer and length here, since VeriFast cannot follow `x[i]`.

//@ use std::alloc::Global;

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

lem drop_drop_(m: i32, n: i32, xs: list<u8>)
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
//@ req *out |-> ?v0 &*& std::vec::Vec::<u8, Global>(v0, _, ?o);
//@ ens *out |-> ?v1 &*& std::vec::Vec::<u8, Global>(v1, _, append(o, [b]));
//@ on_unwind_ens *out |-> ?v1 &*& std::vec::Vec::<u8, Global>(v1, _, _);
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
//@ req *out |-> ?v0 &*& std::vec::Vec::<u8, Global>(v0, _, ?o) &*& [?f]p[..n] |-> ?bs;
//@ ens *out |-> ?v1 &*& std::vec::Vec::<u8, Global>(v1, _, append(o, bs)) &*& [f]p[..n] |-> bs;
//@ on_unwind_ens *out |-> ?v1 &*& std::vec::Vec::<u8, Global>(v1, _, _) &*& [f]p[..n] |-> bs;
{
    let mut i = 0;
    loop {
        //@ inv *out |-> ?v &*& std::vec::Vec::<u8, Global>(v, _, ?cur) &*& [f]p[..n] |-> bs &*& i <= n &*& append(cur, drop(i, bs)) == append(o, bs);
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
//@ req *out |-> ?v &*& std::vec::Vec::<u8, Global>(v, ?cap, ?o) &*& [?g]p[..m] |-> ?ps &*& i <= end &*& end <= length(o);
//@ ens *out |-> ?v1 &*& std::vec::Vec::<u8, Global>(v1, cap, o) &*& [g]p[..m] |-> ps &*& result == prefix(ps, drop(i, take(end, o)));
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
//@ req *out |-> ?v &*& std::vec::Vec::<u8, Global>(v, ?cap, ?o) &*& i < length(o);
//@ ens *out |-> ?v1 &*& std::vec::Vec::<u8, Global>(v1, cap, o) &*& result == nth(i, o);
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
//@ req *out |-> ?v0 &*& std::vec::Vec::<u8, Global>(v0, _, ?o) &*& [?f]a[..m] |-> ?as_ &*& [?g]b[..k] |-> ?bs &*& start <= end &*& end == length(o) &*& 0 < m;
//@ ens *out |-> ?v1 &*& std::vec::Vec::<u8, Global>(v1, _, append(o, repl(drop(start, o), as_, bs, 0))) &*& [f]a[..m] |-> as_ &*& [g]b[..k] |-> bs;
//@ on_unwind_ens *out |-> ?v1 &*& std::vec::Vec::<u8, Global>(v1, _, _) &*& [f]a[..m] |-> as_ &*& [g]b[..k] |-> bs;
{
    let mut i = start;
    loop {
        /*@ inv *out |-> ?v &*& std::vec::Vec::<u8, Global>(v, _, ?all) &*& [f]a[..m] |-> as_ &*& [g]b[..k] |-> bs &*&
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
        *out |-> ?v0 &*& std::vec::Vec::<u8, Global>(v0, _, ?val); @*/
/*@ ens [q]entries(es as *Entry, n, ms) &*& [g]place_at(to as *Place, tm) &*& [h]field_at(f as *Field, fm) &*&
        *out |-> ?v1 &*& std::vec::Vec::<u8, Global>(v1, _, ?o) &*& result <= length(o) &*& drop(result, o) == filled(ms, tm, fm, val); @*/
/*@ on_unwind_ens [q]entries(es as *Entry, ?i, _) &*& [q]entry_at(es as *Entry + i, _) &*& [q]entries(es as *Entry + i + 1, n - i - 1, _) &*&
        [g]place_at(to as *Place, tm) &*& [h]field_at(f as *Field, fm) &*& *out |-> ?v1 &*& std::vec::Vec::<u8, Global>(v1, _, _); @*/
{
    let mut start = 0;
    let mut i = 0;
    loop {
        /*@ inv [q]entries(es as *Entry, n, ms) &*& [g]place_at(to as *Place, tm) &*& [h]field_at(f as *Field, fm) &*&
                *out |-> ?v &*& std::vec::Vec::<u8, Global>(v, _, ?o) &*& start <= length(o) &*& i <= n &*&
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
