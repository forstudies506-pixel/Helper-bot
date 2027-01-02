//! Python: a value written into the text of a query becomes a value passed next to it.
//!
//! ```text
//!     db.execute(f"SELECT * FROM notes WHERE id = '{id}'")   ->   db.execute("SELECT * FROM notes WHERE id = ?", (id,))
//!
//! ```
//! Only on one line, only where it is certain what is text and what is a value, and only when the database
//! library is known, because each writes the empty place in its own way.
use crate::util::rx;

/// Which database libraries a Python file uses: 1 for those that take values in another way, 2 for `?`, 4 for `%s`.
pub fn library(text: &str) -> u8 {
    let has = |p: &str| rx(&format!(r"^\s*(?:import|from)\s+(?:[\w.]+\s*,\s*)*(?:{p})\b"));
    let (other, lite, big) = (has("sqlalchemy|flask_sqlalchemy|cs50|databases|asyncpg|aiopg|records|oracledb|cx_Oracle|pyodbc|pymssql|duckdb|clickhouse_driver|google"), has("sqlite3|aiosqlite"), has("psycopg2|psycopg|pymysql|MySQLdb|mysql|flask_mysqldb|mariadb"));
    text.lines().filter(|l| l.contains("import")).map(|l| { let is = |r: &fancy_regex::Regex| r.is_match(l).unwrap_or(false); u8::from(is(&other)) | u8::from(is(&lite)) * 2 | u8::from(is(&big)) * 4 }).fold(0, |a, b| a | b)
}

/// How the database library around this file marks the place of a value. The file itself knows best, then its own
/// folder, then the folders above: a repository can hold several projects. None if it isn't clear.
pub fn mark(file: &str, used: &[(String, u8)]) -> Option<&'static str> {
    let say = |kinds: u8| match kinds { 2 => Some("?"), 4 => Some("%s"), _ => None };
    if let Some((_, k)) = used.iter().find(|(f, _)| f == file) { return say(*k); }
    let mut dir = file;
    loop {
        dir = crate::util::dirname(dir);
        let kinds = used.iter().filter(|(f, _)| dir.is_empty() || f.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))).fold(0, |a, (_, k)| a | k);
        if kinds != 0 { return say(kinds); }
        if dir.is_empty() { return None; }
    }
}

/// Where the bracket that opens at `at` closes, minding quotes.
fn closes(t: &str, at: usize) -> Option<usize> {
    let (mut depth, mut quote, mut skip) = (0i32, None, false);
    for (i, c) in t[at..].char_indices() {
        if skip { skip = false; continue; }
        match (quote, c) {
            (Some(_), '\\') => skip = true,
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '#') => return None,
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')' | ']' | '}') => { depth -= 1; if depth == 0 { return Some(at + i); } }
            _ => {}
        }
    }
    None
}

/// Cut at commas that aren't inside brackets or quotes.
fn list(t: &str) -> Vec<String> {
    let (mut out, mut depth, mut quote, mut from) = (Vec::new(), 0i32, None, 0);
    for (i, c) in t.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')' | ']' | '}') => depth -= 1,
            (None, ',') if depth == 0 => { out.push(t[from..i].trim().to_string()); from = i + 1; }
            _ => {}
        }
    }
    out.push(t[from..].trim().to_string());
    if out.last().is_some_and(String::is_empty) { out.pop(); }
    out
}

/// One value without anything loose around it: a name, a call, an item.
fn plain(e: &str) -> bool { !e.is_empty() && list(e).len() == 1 && rx(r#"^[A-Za-z_][\w.]*(?:\[[^\[\]]*\]|\([^()]*(?:\([^()]*\)[^()]*)*\)|\.\w+)*$"#).is_match(e).unwrap_or(false) }

/// The text of the query and the values in it, in turn: text, value, text, value, text.
fn pieces(call: &str) -> Option<(Vec<String>, Vec<String>)> {
    let c = rx(r#"^\s*(?<f>[fF]?)(?<q>["'])(?<text>(?:(?!\k<q>)[^\\])*)\k<q>(?<rest>.*)$"#).captures(call).ok().flatten()?;
    let (text, rest) = (c["text"].to_string(), c["rest"].trim().to_string());
    if text.is_empty() { return None; } // the start of a """ string
    let (mut texts, mut values) = (vec![String::new()], Vec::new());
    let value = |v: &str, texts: &mut Vec<String>, values: &mut Vec<String>| { if !plain(v) { return false; } values.push(v.to_string()); texts.push(String::new()); true };
    if !c["f"].is_empty() {
        if !rest.is_empty() { return None; }
        let mut i = 0;
        while i < text.len() {
            let left = &text[i..];
            if left.starts_with("{{") || left.starts_with("}}") { texts.last_mut()?.push_str(&left[..1]); i += 2; }
            else if left.starts_with('{') { let end = closes(&text, i)?; if !value(text[i + 1..end].trim(), &mut texts, &mut values) { return None; } i = end + 1; }
            else { let c = left.chars().next()?; texts.last_mut()?.push(c); i += c.len_utf8(); }
        }
    } else if let Some(v) = rest.strip_prefix('%') {
        let v = v.trim();
        let all = if v.starts_with('(') && closes(v, 0) == Some(v.len() - 1) { list(&v[1..v.len() - 1]) } else { vec![v.to_string()] };
        let mut next = all.iter();
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c != '%' { texts.last_mut()?.push(c); continue; }
            match chars.next()? { '%' => texts.last_mut()?.push('%'), 's' | 'd' => if !value(next.next()?, &mut texts, &mut values) { return None; }, _ => return None }
        }
        if next.next().is_some() { return None; }
    } else if let Some(v) = rest.strip_prefix(".format").map(str::trim).filter(|v| v.starts_with('(') && closes(v, 0) == Some(v.len() - 1)) {
        let all = list(&v[1..v.len() - 1]);
        let parts: Vec<&str> = text.split("{}").collect();
        if parts.len() != all.len() + 1 || parts.iter().any(|p| p.contains(['{', '}'])) { return None; }
        for (i, p) in parts.iter().enumerate() { texts.last_mut()?.push_str(p); if i < all.len() && !value(&all[i], &mut texts, &mut values) { return None; } }
    } else if rest.starts_with('+') {
        texts[0] = text;
        let mut left = rest;
        while let Some(r) = left.strip_prefix('+').map(|r| r.trim().to_string()) {
            if let Some(c) = rx(r#"^(["'])((?:(?!\1)[^\\])*)\1\s*"#).captures(&r).ok().flatten() { texts.last_mut()?.push_str(&c[2]); left = r[c.get(0)?.end()..].to_string(); continue; }
            let end = { let (mut depth, mut quote, mut at) = (0i32, None, r.len()); for (i, c) in r.char_indices() { match (quote, c) { (Some(q), c) if c == q => quote = None, (Some(_), _) => {} (None, '"' | '\'') => quote = Some(c), (None, '(' | '[') => depth += 1, (None, ')' | ']') => depth -= 1, (None, '+') if depth == 0 => { at = i; break; } _ => {} } } at };
            if !value(r[..end].trim(), &mut texts, &mut values) { return None; }
            left = r[end..].to_string();
        }
        if !left.is_empty() { return None; }
    } else { return None; }
    (!values.is_empty()).then_some((texts, values))
}

pub fn repair(line: &str, mark: &str) -> Option<String> {
    let at = rx(r"\.execute\(").find(line).ok().flatten()?.end();
    let end = closes(line, at - 1)?;
    let (mut texts, mut values) = pieces(&line[at..end])?;
    for i in 0..values.len() {
        let is = |p: &str, t: &str| rx(p).is_match(t).unwrap_or(false);
        // LIKE '%x%': the quotes go, and the signs belong to the value.
        let open = rx(r"'(%?)$").captures(&texts[i]).ok().flatten().map(|c| c[1].to_string());
        let close = rx(r"^(%?)'").captures(&texts[i + 1]).ok().flatten().map(|c| c[1].to_string());
        if let (Some(a), Some(b)) = (open, close) {
            let n = texts[i].len() - 1 - a.len();
            texts[i].truncate(n);
            texts[i + 1] = texts[i + 1][b.len() + 1..].to_string();
            if !a.is_empty() || !b.is_empty() {
                let sign = |s: &str, before: bool| if s.is_empty() { String::new() } else if before { "\"%\" + ".into() } else { " + \"%\"".into() };
                values[i] = format!("{}str({}){}", sign(&a, true), values[i], sign(&b, false));
            }
            if is(r"(?i)\b(?:from|join|into|update|table|by|as)\s*$", &texts[i]) { return None; }
        } else {
            // Without quotes it could be a column, a list or a piece of the query, except in these places.
            if !is(r"(?i)(?:[=<>]|\b(?:like|limit|offset|between))\s*$", &texts[i]) || !is(r"^\s*(?:$|[);,]|\s)", &texts[i + 1]) { return None; }
            if mark == "%s" && is(r"(?i)\b(?:limit|offset)\s*$", &texts[i]) { return None; }
        }
        // Still inside quotes.
        if texts[..=i].concat().matches('\'').count() % 2 == 1 { return None; }
    }
    if texts.iter().any(|t| t.contains('?') || t.contains("%s") || t.contains('"')) { return None; }
    if mark == "%s" { for t in &mut texts { *t = t.replace('%', "%%"); } }
    let one = if values.len() == 1 { "," } else { "" };
    Some(format!("{}\"{}\", ({}{one}){}", &line[..at], texts.join(mark), values.join(", "), &line[end..]))
}

/// Does the repaired call still pass one value for every place in the query?
pub fn trouble(after: &str) -> Option<&'static str> {
    let parts = rx(r"\.execute\(").find(after).ok().flatten().and_then(|m| { let all = list(&after[m.end()..closes(after, m.end() - 1)?]); (all.len() == 2).then_some(all) });
    let Some(p) = parts.filter(|p| p[1].starts_with('(') && p[1].ends_with(')')) else { return Some("the values were no longer passed to the query") };
    let places = rx(r"\?|%s").find_iter(&p[0]).flatten().count();
    (places != list(&p[1][1..p[1].len() - 1]).len()).then_some("the number of values no longer matched the query")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_leave_the_text_of_a_query() {
        for (old, new) in [
            (r#"    cur.execute(f"SELECT * FROM users WHERE name = '{name}' AND age > {age}")"#, r#"    cur.execute("SELECT * FROM users WHERE name = ? AND age > ?", (name, age))"#),
            (r#"    r = db.execute("select body from notes where id = '%s'" % request.args.get("id", "1")).fetchall()"#, r#"    r = db.execute("select body from notes where id = ?", (request.args.get("id", "1"),)).fetchall()"#),
            (r#"    return str(db.execute("select a from t where id = '%s'" % g("id", "1")).fetchall())"#, r#"    return str(db.execute("select a from t where id = ?", (g("id", "1"),)).fetchall())"#),
            (r#"c.execute("INSERT INTO t (a, b) VALUES ('%s', '%s')" % (a, b["x"]))"#, r#"c.execute("INSERT INTO t (a, b) VALUES (?, ?)", (a, b["x"]))"#),
            (r#"c.execute("SELECT * FROM t WHERE a = '" + a + "' AND b = '" + str(b) + "'")"#, r#"c.execute("SELECT * FROM t WHERE a = ? AND b = ?", (a, str(b)))"#),
            (r#"c.execute("DELETE FROM t WHERE id = {}".format(id))"#, r#"c.execute("DELETE FROM t WHERE id = ?", (id,))"#),
            (r#"c.execute(f"SELECT * FROM t WHERE a LIKE '%{q}%'")"#, r#"c.execute("SELECT * FROM t WHERE a LIKE ?", ("%" + str(q) + "%",))"#),
        ] { let got = repair(old, "?"); assert_eq!(got.as_deref(), Some(new)); assert_eq!(trouble(new), None); }
        assert_eq!(repair(r#"c.execute(f"SELECT * FROM t WHERE a LIKE 'x%' AND b = '{b}'")"#, "%s").as_deref(), Some(r#"c.execute("SELECT * FROM t WHERE a LIKE 'x%%' AND b = %s", (b,))"#));
        // A table, a column, a list, a piece of the query, two values already, half a value: a person has to look.
        for no in [
            r#"c.execute(f"SELECT * FROM {table} WHERE id = 1")"#, r#"c.execute(f"SELECT * FROM t ORDER BY {col}")"#, r#"c.execute(f"INSERT INTO t VALUES ({marks})", rows)"#,
            r#"c.execute(f"SELECT * FROM t WHERE {where}")"#, r#"c.execute(f"SELECT * FROM t WHERE id IN ({ids})")"#, r#"c.execute(f"SELECT * FROM t WHERE a = 'x_{a}'")"#,
            r#"c.execute(f"SELECT * FROM t WHERE a = '{a}' AND b = ?", (b,))"#, r#"c.execute(f"SELECT * FROM t WHERE a = {a:>5}")"#, r#"c.execute("SELECT 1" % a + b)"#, r#"c.execute(f"""SELECT {a}""")"#,
            r#"c.execute("SELECT * FROM t WHERE a = '" + a"#, r#"c.execute(f"SELECT * FROM t WHERE a = {a}{b}")"#,
        ] { assert_eq!(repair(no, "?"), None, "{no}"); }
        let used = |list: &[(&str, &str)]| -> Vec<(String, u8)> { list.iter().map(|(f, t)| (f.to_string(), library(t))).filter(|x| x.1 != 0).collect() };
        let one = |t: &str| mark("a.py", &used(&[("a.py", t)]));
        assert_eq!((one("import os, sqlite3\n"), one("import psycopg2\n"), one("import sqlite3\nfrom sqlalchemy import text\n"), one("x = 1\n")), (Some("?"), Some("%s"), None, None));
        // Two projects side by side: each one's own library counts, and where neither is nearer nobody guesses.
        let two = used(&[("shop/app/db.py", "import pymysql\n"), ("blog/db.py", "from flask import g\nimport sqlite3\n")]);
        assert_eq!((mark("shop/app/views.py", &two), mark("blog/views.py", &two), mark("shop/run.py", &two), mark("tool.py", &two)), (Some("%s"), Some("?"), Some("%s"), None));
    }
}
