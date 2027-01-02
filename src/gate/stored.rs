//! The forms in which PostgreSQL, MySQL, MariaDB and Redis keep a password.
//!
//! A login with the right to read them gets its own as well, and a short
//! password can be worked out from it. They are recognised by their shape, all
//! of them, and not by being the bound password's: a mask that only that one
//! gets would tell whoever has the server repeat a list of guesses which is
//! right. Lengths stay as they are.

/// Fields of `mysql.user` as they are, in the text of `SHOW CREATE USER`, `SHOW
/// GRANTS` and dumps (with some characters escaped), all that in hex, and in every
/// character set of the servers.
///
/// | plugin                  | form                                             |
/// |-------------------------|--------------------------------------------------|
/// | `mysql_native_password` | `*` and 40 upper case hex digits                 |
/// | `caching_sha2_password` | `$A$005$`, 20 characters of salt, 43 of the hash |
/// | `sha256_password`       | `$5$`, 20 characters of salt, `$`, 43 of the hash|
/// | `parsec`                | `P0:`, 24 characters of salt, `:`, 43 of the key |
///
/// Crypt's own `$5$` hashes, which other programs store, have less salt.
pub fn mysql(b: &mut [u8]) {
    let mut at = 0;
    while let Some(n) = b[at..].iter().position(|&c| STARTS[c as usize]) {
        at += n;
        let rest = &b[at..];
        let (found, step) = match rest {
            [b'*' | b'$' | b'P', 0, 0, 0, ..] => (shape(&|i| wide(rest, i, 4)), 4),
            [b'*' | b'$' | b'P', 0, ..] => (shape(&|i| wide(rest, i, 2)), 2),
            [b'*' | b'$' | b'P', ..] => (shape(&|i| rest.get(i).copied()), 1),
            [b'2', b'A' | b'a' | b'4', ..] | [b'5', b'0', ..] => (shape(&|i| hex_at(rest, i)), 2),
            [b'@', b'0', b'0', b'2', ..] => {
                let (text, places) = names_undone(rest);
                let found = shape(&|i| text.get(i).copied());
                (found.map(|(from, to)| (places[from], places[to])), 1)
            }
            _ => (None, 1),
        };
        at += match found {
            Some((from, to)) if step == 4 || rest.get(1) == Some(&0) => {
                // Only the characters, which may have the zeros on either side.
                let all = b[at + from * step..].iter_mut().step_by(step);
                all.take(to - from).for_each(|c| *c = b'*');
                (to - 1) * step + 1
            }
            Some((from, to)) => {
                b[at + from * step..at + to * step].fill(b'*');
                to * step
            }
            None => 1,
        };
    }
}

/// Bytes with which a form can begin in one of its writings.
const STARTS: [bool; 256] = {
    let mut t = [false; 256];
    let all = b"*$P25@";
    let mut i = 0;
    while i < all.len() {
        t[all[i] as usize] = true;
        i += 1;
    }
    t
};

/// Character `i` of a text of `step` bytes a character, in either byte order.
/// `b` begins with the one byte of its first that is not zero. The agent picks
/// the character set of every reply: `set character_set_results = utf16`.
fn wide(b: &[u8], i: usize, step: usize) -> Option<u8> {
    let at = i * step;
    let c = *b.get(at)?;
    let zeros = &b[(at + 1).saturating_sub(step)..at];
    zeros.iter().all(|&z| z == 0).then_some(c)
}

/// The same for MariaDB's character set `filename`, which writes `$` as `@0024`.
/// Gives as much text as a form can have, and where in `b` each character is.
fn names_undone(b: &[u8]) -> (Vec<u8>, Vec<usize>) {
    let (mut text, mut places) = (Vec::new(), vec![0]);
    let mut at = 0;
    while text.len() < 200 && at < b.len() {
        let code = b.get(at + 1..at + 5).filter(|_| b[at] == b'@');
        let c = code.and_then(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok());
        text.push(c.unwrap_or(b[at]));
        at += if c.is_some() { 5 } else { 1 };
        places.push(at);
    }
    (text, places)
}

/// Byte `i` of what `b` has in hex.
fn hex_at(b: &[u8], i: usize) -> Option<u8> {
    let digit = |i: usize| char::from(*b.get(i)?).to_digit(16);
    Some((digit(2 * i)? << 4 | digit(2 * i + 1)?) as u8)
}

/// Characters of a hash or key of 32 bytes, in any kind of base64.
const HASH: usize = 43;
const SALT: usize = 20;
/// With every character of it as `\u001f`.
const LONGEST_SALT: usize = SALT * 6;

/// Does one of the forms begin here? Then where its secret part lies.
fn shape(at: &dyn Fn(usize) -> Option<u8>) -> Option<(usize, usize)> {
    let all =
        |from: usize, n: usize, is: fn(u8) -> bool| (from..from + n).all(|i| at(i).is_some_and(is));
    let crypt = |c: u8| c.is_ascii_alphanumeric() || c == b'.' || c == b'/';
    match (at(0)?, at(1)?, at(2)?) {
        (b'*', ..) => {
            let digit = |c: u8| c.is_ascii_digit() || (b'A'..=b'F').contains(&c);
            all(1, 40, digit).then_some((1, 41))
        }
        (b'$', b'5', b'$') => {
            let end = (3..=3 + LONGEST_SALT).find(|&i| at(i) == Some(b'$'))?;
            (end >= 3 + SALT && all(end + 1, HASH, crypt)).then_some((3, end + 1 + HASH))
        }
        (b'$', b'A', b'$') if all(3, 3, |c| c.is_ascii_hexdigit()) && at(6)? == b'$' => {
            let first = 7 + SALT;
            let hash = (first..=7 + LONGEST_SALT).find(|&i| all(i, HASH, crypt))?;
            let mut end = hash + HASH;
            // Escaped, so in a text, where a quote ends it. The end of the salt
            // may have been taken for the start of the hash. Where that leaves
            // `hash` at `first`, this could as well be a row, whose next byte is
            // a length: a letter or two of the hash may stay. The salt never
            // does, and without it they say nothing.
            while hash > first && end < hash + HASH + SALT && at(end).is_some_and(crypt) {
                end += 1;
            }
            Some((7, end))
        }
        (b'P', _, b':') => {
            let ok = all(3, 24, is_base64) && at(27)? == b':' && all(28, HASH, is_base64);
            ok.then_some((3, 28 + HASH))
        }
        _ => None,
    }
}

fn is_base64(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'+' || c == b'/'
}

/// The same for MariaDB's `ed25519`, which is 43 characters of base64 and no
/// more, as many a harmless token is. So only where passwords are asked for.
pub fn mariadb(b: &mut [u8]) {
    mysql(b);
    // Between quotes, in the hex of a text such as `global_priv.priv`.
    let whole = 2 * HASH + 4;
    for at in 0..b.len().saturating_sub(whole - 1) {
        let text = &b[at..at + whole];
        let quote = &text[..2];
        if matches!(quote, b"22" | b"27")
            && text.ends_with(quote)
            && (1..=HASH).all(|i| hex_at(text, i).is_some_and(is_base64))
        {
            b[at + 2..at + whole - 2].fill(b'*');
        }
    }
    for (is, n) in [
        (is_base64 as fn(u8) -> bool, HASH),
        (|c| c.is_ascii_hexdigit(), 2 * HASH),
    ] {
        let mut at = 0;
        while at < b.len() {
            let run = b[at..].iter().take_while(|&&c| is(c)).count();
            // In a row, the byte before a field is its length. It can look like
            // one more character, and so can the one after it. With other fields
            // of `mysql.user` around, a run stays short.
            let length = n as u8;
            let alone = run == n && b.get(at + n) != Some(&b'=');
            let first = if alone || run > n && at > 0 && b[at - 1] == length {
                Some(at)
            } else if (n + 1..3 * n).contains(&run) {
                let marks = at..at + run - n;
                marks.clone().find(|&i| b[i] == length).map(|i| i + 1)
            } else {
                None
            };
            if let Some(from) = first {
                b[from..from + n].fill(b'*');
            }
            at += run.max(1);
        }
    }
}

/// `rolpassword` of PostgreSQL's `pg_authid`: `SCRAM-SHA-256$`, rounds, `:`, salt,
/// `$` and two keys in base64 with a `:` between them, or `md5` and 32 hex digits;
/// also in hex. The two keys count without their start too.
pub fn postgres(b: &mut [u8]) {
    postgres_from(b, b.len());
}

/// More than such a form can be long, in hex.
pub const LONGEST_POSTGRES: usize = 512;

/// The forms that begin before `end`. The rest of the last one may lie behind it.
pub fn postgres_from(b: &mut [u8], end: usize) {
    let mut at = 0;
    while at < end {
        // Cheap questions first: this runs over whole dumps.
        let byte = |i: usize| b.get(at + i).copied().unwrap_or(0);
        let starts = matches!(b[at], b'S' | b'm' | b'5' | b'6');
        let joined = byte(HASH) == b'=' && byte(HASH + 1) == b':';
        let joined_hex = byte(2 * HASH) == b'3' && byte(2 * HASH + 2) == b'3';
        if !(starts || joined || joined_hex) {
            at += 1;
            continue;
        }
        let rest = &b[at..];
        let plain = |i: usize| rest.get(i).copied();
        let hex = |i: usize| hex_at(rest, i);
        let doubled = |(from, to)| (2 * from, 2 * to);
        let found = role(&plain)
            .or_else(|| two_keys(&plain))
            .or_else(|| role(&hex).or_else(|| two_keys(&hex)).map(doubled));
        at += match found {
            Some((from, to)) => {
                b[at + from..at + to].fill(b'*');
                to
            }
            None => 1,
        };
    }
}

/// Both keys with the `:` between them.
const KEYS: usize = 2 * (HASH + 1) + 1;

fn two_keys(at: &dyn Fn(usize) -> Option<u8>) -> Option<(usize, usize)> {
    let key = |from: usize| {
        (from..from + HASH).all(|i| at(i).is_some_and(is_base64)) && at(from + HASH) == Some(b'=')
    };
    (at(HASH + 1) == Some(b':') && key(0) && key(HASH + 2)).then_some((0, KEYS))
}

/// One of the two forms with its start; what follows that may be cut short.
fn role(at: &dyn Fn(usize) -> Option<u8>) -> Option<(usize, usize)> {
    let starts = |s: &[u8]| s.iter().enumerate().all(|(i, c)| at(i) == Some(*c));
    let run = |from: usize, most: usize, is: fn(u8) -> bool| {
        from + (from..from + most)
            .take_while(|&i| at(i).is_some_and(is))
            .count()
    };
    if starts(b"md5") {
        let end = run(3, 32, |c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        return (end >= 3 + super::scrub::BYTES).then_some((3, end));
    }
    let start = b"SCRAM-SHA-256$";
    if !starts(start) {
        return None;
    }
    let salt = run(start.len(), 10, |c| c.is_ascii_digit());
    let end = run(salt + 1, 100, |c| is_base64(c) || c == b'=');
    if at(salt) != Some(b':') || at(end) != Some(b'$') {
        return None;
    }
    // Some of it may be masked already.
    let keys = end + 1;
    let end = run(keys, KEYS, |c| is_base64(c) || b"=:*".contains(&c));
    (end > keys).then_some((keys, end))
}

/// Redis keeps an unsalted SHA-256 in hex.
pub fn redis(b: &mut [u8]) {
    for run in b.split_mut(|c| !c.is_ascii_hexdigit()) {
        if run.len() >= 64 {
            run.fill(b'*');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Made up, in the forms that MySQL 8.0 and MariaDB store.
    const NATIVE: &str = "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19";
    const SHA2: &str =
        "$A$005$z\x0b\x1f'x\\-&\x07Oq\"\n\x01\x7f0Kjk%Yw3vRk0XyVhR2m1cC4o0yq2Zr7l9b1x/JtPqL5nE8.A";
    const SHA256: &str =
        "$5$\x02%f\"T\\kq'\n9Zb\x11\x13aK}uA$Xy3vRk0XyVhR2m1cC4o0yq2Zr7l9b1x/JtPqL5nE8.A";
    const ED: &str = "ZIgUREUg5PVgQ6LskhXmO+eZLS0nC8be6HPjYWR4YJY";
    const PARSEC: &str = "P0:lhXyNv1cIxpB8EnTxR7ON7S7:1l3rWRW1/jw45yrvYXB8eh02wzk7lcJcz4CMcWw2b+8";

    fn hex(s: &[u8]) -> String {
        s.iter().map(|c| format!("{c:02X}")).collect()
    }

    fn row(fields: &[&[u8]]) -> Vec<u8> {
        let one = |f: &&[u8]| [&[f.len() as u8][..], f].concat();
        fields.iter().map(one).collect::<Vec<_>>().concat()
    }

    fn sql(s: &str) -> String {
        s.replace('\\', "\\\\")
            .replace('\n', "\\n")
            .replace('\'', "\\'")
            .replace('"', "\\\"")
    }

    fn json(s: &str) -> String {
        serde_json::Value::from(s).to_string()
    }

    /// Nothing of `form` beyond its public start may be left in `b`, and what
    /// is around it must be as it was.
    fn check(how: fn(&mut [u8]), before: &[u8], form: &[u8], after: &[u8], public: usize) {
        let mut b = [before, form, after].concat();
        how(&mut b);
        let shown = String::from_utf8_lossy(&b).into_owned();
        assert_eq!(
            &b[..before.len() + public],
            &[before, &form[..public]].concat(),
            "{shown}"
        );
        let end = before.len() + form.len();
        assert!(
            b[before.len() + public..end].iter().all(|&c| c == b'*'),
            "{shown}"
        );
        assert_eq!(&b[end..], after, "{shown}");
    }

    const SCRAM: &str = "SCRAM-SHA-256$4096:qrAT9JbQSQhuXSuPr0xKCg==$8OCYF8Qw1PpPXwJAptow6BQDqcSH8HHSd/flLsTmW/8=:KCdzo4rjSd+zub56001fCQYb/CoYq7mBEZtVBFzYdXo=";
    const MD5: &str = "md57344dc9066911c0cd55d7e1ffb9525fd";

    #[test]
    fn postgresql_forms_are_hidden() {
        // The start, the rounds and the salt are told to anyone who logs in.
        let keys = SCRAM.rfind('$').unwrap() + 1;
        for (form, public) in [(SCRAM, keys), (MD5, 3)] {
            for (before, after) in [("", ""), ("x|", "|t"), ("{\"p\":\"", "\"}")] {
                let [b, a] = [before, after].map(str::as_bytes);
                check(postgres, b, form.as_bytes(), a, public);
                let low = hex(form.as_bytes()).to_lowercase();
                check(postgres, b, low.as_bytes(), a, 2 * public);
                check(postgres, b, hex(form.as_bytes()).as_bytes(), a, 2 * public);
            }
        }
        // Without its start, or its end.
        check(postgres, b"", &SCRAM.as_bytes()[keys..], b" ", 0);
        check(postgres, b"", &SCRAM.as_bytes()[..keys + 30], b" ", keys);
        for harmless in [
            "7344dc9066911c0cd55d7e1ffb9525fd",
            "md5sum of 7344dc9066911c0cd55d7e1ffb9525fd",
            "sha256-8OCYF8Qw1PpPXwJAptow6BQDqcSH8HHSd/flLsTmW/8=",
            "SCRAM-SHA-256$4096:",
            "SCRAM-SHA-256",
        ] {
            let mut b = harmless.as_bytes().to_vec();
            postgres(&mut b);
            assert_eq!(b, harmless.as_bytes());
        }
    }

    #[test]
    fn a_stored_password_is_hidden_in_every_field_and_text() {
        for (form, public) in [(NATIVE, 1), (SHA2, 7), (SHA256, 3), (PARSEC, 3)] {
            let f = form.as_bytes();
            assert!(f.len() < 251);
            // The next field may have a length that looks like a letter.
            for next in [&b"N"[..], &[b'x'; 0x41], &[b'x'; 0x30]] {
                let row = row(&[b"app", f, next]);
                let at = 5;
                check(mysql, &row[..at], f, &row[at + f.len()..], public);
            }
            let created = b"CREATE USER `app`@`%` IDENTIFIED WITH 'plugin' AS '";
            check(mysql, created, f, b"' REQUIRE NONE", public);
        }
    }

    #[test]
    fn also_escaped() {
        for (form, public) in [(SHA2, 7), (SHA256, 3)] {
            for text in [sql(form), sql(&sql(form)), form.replace('\'', "''")] {
                check(mysql, b"AS '", text.as_bytes(), b"' REQUIRE", public);
            }
            let text = json(form);
            let text = text.trim_matches('"').as_bytes();
            check(mysql, b"{\"additional_password\": \"", text, b"\"}", public);
        }
    }

    #[test]
    fn also_in_hex() {
        for (form, public) in [(NATIVE, 1), (SHA2, 7), (SHA256, 3), (PARSEC, 3)] {
            let h = hex(form.as_bytes());
            check(mysql, b"AS 0x", h.as_bytes(), b" REQUIRE", public * 2);
            let low = h.to_lowercase();
            check(mysql, b"\x52", low.as_bytes(), b"\x01N", public * 2);
        }
    }

    #[test]
    fn also_in_other_character_sets() {
        for (form, public) in [(NATIVE, 1), (SHA2, 7), (SHA256, 3)] {
            let text = format!("GRANT USAGE ON *.* TO `u` IDENTIFIED '{form}' x");
            let from = text.find(form).unwrap() + public;
            let shown = text.replace(&form[public..], &"*".repeat(form.len() - public));
            let utf = |s: &str, zeros: [usize; 2]| -> Vec<u8> {
                let zeros = zeros.map(|n| vec![0; n]);
                let all = s.bytes().map(|c| [&zeros[0][..], &[c], &zeros[1]].concat());
                all.collect::<Vec<_>>().concat()
            };
            for z in [[1, 0], [0, 1], [3, 0], [0, 3]] {
                let mut b = utf(&text, z);
                mysql(&mut b);
                assert_eq!(b, utf(&shown, z), "{form} {z:?}");
            }
            let name = |s: &str| -> String {
                let one = |c: char| match c {
                    _ if c.is_ascii_alphanumeric() => c.to_string(),
                    _ => format!("@{:04x}", c as u8),
                };
                s.chars().map(one).collect()
            };
            let mut b = name(&text).into_bytes();
            mysql(&mut b);
            let (public, rest) = (name(&text[..from]), name(&form[public..]).len());
            let whole = format!("{public}{}@0027@0020x", "*".repeat(rest));
            assert_eq!(String::from_utf8(b).unwrap(), whole);
        }
    }

    #[test]
    fn ed25519_is_hidden_when_asked_for() {
        let f = ED.as_bytes();
        for next in [&b"N"[..], &[b'x'; 0x41]] {
            let row = row(&[b"localhost", b"app", b"ed25519", f, next]);
            let at = row.len() - next.len() - 1 - f.len();
            check(mariadb, &row[..at], f, &row[at + f.len()..], 0);
        }
        check(mariadb, b"VIA ed25519 USING '", f, b"' ", 0);
        check(mariadb, b"\"authentication_string\":\"", f, b"\",", 0);
        let whole = hex(format!("{{\"authentication_string\":\"{ED}\"}}").as_bytes());
        let at = 2 * "{\"authentication_string\":\"".len();
        let (before, rest) = whole.as_bytes().split_at(at);
        check(mariadb, before, &rest[..86], &rest[86..], 0);
        check(mariadb, b"V", hex(f).as_bytes(), b"\x01N", 0);
        let mut b = f.to_vec();
        mysql(&mut b);
        assert_eq!(b, f);
    }

    #[test]
    fn other_data_is_left_alone() {
        let crypt = "$5$rounds=5000$saltsaltsaltsalt$Xy3vRk0XyVhR2m1cC4o0yq2Zr7l9b1x/JtPqL5nE8.A";
        let git = "e83c5163316f89bfbde7d9ab23ca2e25604af290";
        let blob = "+/8A".repeat(100);
        for text in [
            crypt,
            &crypt.replace("rounds=5000$", ""),
            git,
            "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
            "a * 40 = $5$ and $A$ 2A24 P0: ",
            &blob,
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        ] {
            let mut b = text.as_bytes().to_vec();
            mariadb(&mut b);
            assert_eq!(b, text.as_bytes());
        }
    }

    #[test]
    fn pieces_and_ends_do_no_harm() {
        let all = [NATIVE, SHA2, SHA256, PARSEC, ED].concat();
        let hex = hex(all.as_bytes());
        for text in [all.as_bytes(), hex.as_bytes()] {
            for from in 0..text.len() {
                mariadb(&mut text[from..].to_vec());
                mariadb(&mut text[..from].to_vec());
            }
        }
    }
}
