//! Can a MySQL or MariaDB login read the passwords its server stores?
//!
//! The answer is yes unless `SHOW GRANTS` says otherwise in lines known here.
//! Its own entry a login can always ask for (`SHOW CREATE USER`, `SHOW GRANTS`).
//! MySQL then writes `<secret>`, and MariaDB the hash. But no SQL can go on with
//! what these commands show, so `stored` masks it for good.

/// The first column of a query's rows, or the number of the server's error.
pub type Answer = Result<Vec<String>, u16>;

#[derive(Debug, PartialEq)]
pub enum Rights {
    Ordinary,
    Reads,
    /// Not in so many words, but the gate cannot rule it out.
    Unclear,
}

/// What the login may do, also in roles it has not turned on. `ask` runs one
/// query, and gives `None` if the answer makes no sense.
pub fn rights(mariadb: bool, ask: &mut dyn FnMut(&str) -> Option<Answer>) -> Rights {
    for q in [
        "select authentication_string from mysql.user limit 0",
        "select priv from mysql.global_priv limit 0",
    ] {
        match ask(q) {
            // Access denied to the database, table or column.
            Some(Err(1044 | 1142 | 1143)) => {}
            Some(Ok(_)) => return Rights::Reads,
            _ => return Rights::Unclear,
        }
    }
    match is_ordinary(mariadb, ask) {
        Some(()) => Rights::Ordinary,
        None => Rights::Unclear,
    }
}

fn is_ordinary(mariadb: bool, ask: &mut dyn FnMut(&str) -> Option<Answer>) -> Option<()> {
    let mut show = |q: &str| -> Option<Vec<Line>> {
        let lines = ask(q)?.ok()?;
        lines.iter().map(|l| judge(l)).collect()
    };
    // Whatever the server's own setting, names come in backquotes.
    show("set sql_mode = '', character_set_results = NULL")?;
    let mut roles = Vec::new();
    let lines = show("show grants")?;
    if lines.is_empty() {
        return None;
    }
    for l in lines {
        match l {
            Line::Harmless => {}
            Line::Roles(r) => roles.push(r),
        }
    }
    // What a role has from other roles is listed with its own.
    if mariadb {
        for r in roles {
            show(&format!("set role {r}"))?;
            show("show grants for current_role()")?;
        }
    } else if !roles.is_empty() {
        let q = format!("show grants for current_user() using {}", roles.join(", "));
        show(&q)?;
    }
    Some(())
}

#[derive(Debug, PartialEq)]
enum Line {
    Harmless,
    /// Roles the login may turn on, as the server writes them.
    Roles(String),
}

/// Rights to the whole server that lead to no table and no file.
const HARMLESS: &[&str] = &[
    "USAGE",
    "PROCESS",
    "RELOAD",
    "SHOW DATABASES",
    "SHOW VIEW",
    "LOCK TABLES",
    "CREATE TEMPORARY TABLES",
    "REPLICATION CLIENT",
];

/// One line of `SHOW GRANTS`. `None` if it may give a way to stored passwords.
fn judge(line: &str) -> Option<Line> {
    if line.starts_with("SET DEFAULT ROLE ") {
        return Some(Line::Harmless);
    }
    let (what, _) = cut(line.strip_prefix("GRANT ")?, " TO ")?;
    let Some((rights, on)) = cut(what, " ON ") else {
        return what.starts_with('`').then(|| Line::Roles(what.into()));
    };
    if on == "*.*" {
        let harmless = rights.split(',').all(|r| HARMLESS.contains(&r.trim()));
        return harmless.then_some(Line::Harmless);
    }
    let on = ["TABLE ", "PROCEDURE ", "FUNCTION "]
        .iter()
        .find_map(|p| on.strip_prefix(p))
        .unwrap_or(on);
    let (db, table) = cut(on, ".")?;
    let db = db.strip_prefix('`')?.strip_suffix('`')?;
    let table = table.trim_matches('`');
    let public = table == "proc" || table.starts_with("time_zone");
    (public || !like(db.as_bytes(), b"mysql")).then_some(Line::Harmless)
}

/// Split at the first `at` that is not inside a quoted name.
fn cut<'a>(s: &'a str, at: &str) -> Option<(&'a str, &'a str)> {
    let mut quoted = false;
    for (i, c) in s.char_indices() {
        if c == '`' {
            quoted = !quoted;
        } else if !quoted && s[i..].starts_with(at) {
            return Some((&s[..i], &s[i + at.len()..]));
        }
    }
    None
}

/// The name of a database in a grant is a pattern.
fn like(pattern: &[u8], name: &[u8]) -> bool {
    match (pattern, name) {
        ([], _) => name.is_empty(),
        ([b'%', b'%', ..], _) => like(&pattern[1..], name),
        ([b'%', rest @ ..], _) => (0..=name.len()).any(|i| like(rest, &name[i..])),
        ([b'\\', p, rest @ ..], [n, more @ ..]) => p.eq_ignore_ascii_case(n) && like(rest, more),
        ([p, rest @ ..], [n, more @ ..]) => {
            (*p == b'_' || p.eq_ignore_ascii_case(n)) && like(rest, more)
        }
        (_, []) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_grants_are_told_from_ways_to_the_stored_passwords() {
        for l in [
            "GRANT USAGE ON *.* TO `app`@`%`",
            "GRANT USAGE ON *.* TO `app`@`%` IDENTIFIED BY PASSWORD '*DA19514F' WITH GRANT OPTION",
            "GRANT PROCESS, SHOW DATABASES ON *.* TO `app`@`%`",
            "GRANT ALL PRIVILEGES ON `shop`.* TO `app`@`%` WITH GRANT OPTION",
            "GRANT ALL PRIVILEGES ON `app\\_%`.* TO `app`@`%`",
            "GRANT SELECT (`a ON *.*`, `b`), INSERT (`c`) ON `shop`.`t` TO `app`@`%`",
            "GRANT EXECUTE ON PROCEDURE `shop`.`mysql` TO `app`@`%`",
            "GRANT SELECT ON `mysql`.`proc` TO `app`@`%`",
            "GRANT SELECT ON `mysql`.`time_zone_name` TO `app`@`%`",
            "SET DEFAULT ROLE `r` FOR `app`@`%`",
        ] {
            assert_eq!(judge(l), Some(Line::Harmless), "{l}");
        }
        for l in [
            "GRANT ALL PRIVILEGES ON *.* TO `root`@`localhost`",
            "GRANT SELECT, PROCESS ON *.* TO `app`@`%`",
            "GRANT FILE ON *.* TO `app`@`%`",
            "GRANT SET_USER_ID ON *.* TO `app`@`%`",
            "GRANT PROXY ON ''@'' TO 'root'@'localhost' WITH GRANT OPTION",
            "GRANT SELECT ON `mysql`.* TO `app`@`%`",
            "GRANT SELECT ON `MySQL`.`user` TO `app`@`%`",
            "GRANT SELECT ON `%`.* TO `app`@`%`",
            "GRANT SELECT ON `my_q%`.* TO `app`@`%`",
            "GRANT SELECT ON \"shop\".* TO \"app\"@\"%\"",
            "REVOKE SELECT ON `mysql`.* FROM `app`@`%`",
            "",
            "odd",
        ] {
            assert_eq!(judge(l), None, "{l}");
        }
        let roles = judge("GRANT `a`@`%`,`b TO c`@`%` TO `app`@`%` WITH ADMIN OPTION");
        assert_eq!(roles, Some(Line::Roles("`a`@`%`,`b TO c`@`%`".into())));
    }

    #[test]
    fn roles_count_and_an_odd_answer_is_no_all_clear() {
        const NO: Option<Answer> = Some(Err(1142));
        let try_it = |mariadb, table: Option<Answer>, show: &str, role: &str| {
            let rows = |s: &str| Some(Ok(s.lines().map(str::to_string).collect()));
            rights(mariadb, &mut |q| match q {
                _ if q.contains("mysql.") => table.clone(),
                "show grants" => rows(show),
                "show grants for current_user() using `r`@`%`"
                | "show grants for current_role()" => rows(role),
                "set role `r`" => rows(""),
                _ if q.starts_with("set sql_mode") => rows(""),
                _ => None,
            })
        };
        const USER: &str = "GRANT USAGE ON *.* TO `u`@`%`\n";
        let maria = format!("GRANT `r` TO `u`@`%`\n{USER}");
        let mysql = format!("{USER}GRANT `r`@`%` TO `u`@`%`\n");
        let fine = "GRANT SELECT ON `shop`.* TO `r`";
        let reader = "GRANT SELECT ON `mysql`.* TO `r`";
        for (m, show) in [(true, &maria), (false, &mysql)] {
            assert_eq!(try_it(m, NO, show, fine), Rights::Ordinary);
            assert_eq!(try_it(m, NO, show, reader), Rights::Unclear);
        }
        assert_eq!(try_it(false, NO, USER, ""), Rights::Ordinary);
        assert_eq!(try_it(false, NO, "", ""), Rights::Unclear);
        assert_eq!(try_it(false, Some(Ok(vec![])), USER, ""), Rights::Reads);
        for odd in [None, Some(Err(1146)), Some(Err(2013))] {
            assert_eq!(try_it(false, odd, USER, ""), Rights::Unclear);
        }
    }
}
