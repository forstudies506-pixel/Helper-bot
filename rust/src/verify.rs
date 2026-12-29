//! The self-check. After every repair Helper Bot looks at what it changed and tests that everything still
//! works. A repair that broke something is taken back, and then all the tests run again from the start,
//! until they are clean. Nothing here runs the project's code, so it is safe on a server; `trial.rs` does
//! that part, on the owner's own computer.
use crate::fixers::Line;
use crate::harden::Addition;
use crate::model::Finding;
use crate::util::{basename, dirname, extension, is_match, rx};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// One test, in words, with how many things it looked at.
#[derive(Clone, Debug, Serialize)]
pub struct Check { pub what: String, pub count: usize }

/// A repair that was taken back.
#[derive(Clone, Debug, Serialize)]
pub struct Undone { pub what: String, pub file: String, pub line: usize, pub why: String, #[serde(skip)] pub id: String }

#[derive(Clone, Debug, Default, Serialize)]
pub struct SelfCheck {
    /// Lines repaired and added files connected, after anything was taken back.
    pub repaired: usize,
    pub connected: usize,
    pub files: usize,
    /// How often the whole list of tests ran. The last time, all of them passed.
    pub rounds: usize,
    pub checks: Vec<Check>,
    pub undone: Vec<Undone>,
}

/// Something that would not work as before. `ids` says which repairs did it, if that is known: a finding's
/// id for a repaired line, `+path` for a connected file.
#[derive(Clone, Debug)]
pub struct Problem { pub file: String, pub why: String, pub ids: Vec<String> }

/// A repaired copy, as it would be handed over.
pub struct Repaired<'a> {
    pub old: &'a HashMap<String, String>,
    /// What a visitor's browser gets: the pages with all their scripts and styles.
    pub front: &'a HashMap<String, String>,
    /// Edited files only.
    pub new: &'a BTreeMap<String, String>,
    pub lines: &'a [Line],
    pub plan: &'a [Addition],
    pub connected: &'a [String],
    pub findings: &'a [Finding],
    /// Is there a file at this path in the project itself?
    pub exists: &'a dyn Fn(&str) -> bool,
}

const SCRIPT: &[&str] = &[".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html", ".htm"];
fn script(f: &str) -> bool { SCRIPT.contains(&extension(f).as_str()) }

/// `./x` as seen from a file, as a path from the top of the project.
fn resolve(from: &str, link: &str) -> String {
    let mut parts: Vec<&str> = dirname(from).split('/').filter(|p| !p.is_empty()).collect();
    for p in link.split('/') { match p { "." | "" => {} ".." => { parts.pop(); } x => parts.push(x) } }
    parts.join("/")
}

/// Does this file run in the visitor's browser? Server settings don't exist there.
pub fn in_browser(file: &str, texts: &HashMap<String, String>) -> bool { side(file, texts, 0) }

fn side(file: &str, texts: &HashMap<String, String>, deep: usize) -> bool {
    if [".html", ".htm", ".vue", ".svelte", ".jsx", ".tsx"].contains(&extension(file).as_str()) || file.ends_with(".component.ts") { return true; }
    let Some(t) = texts.get(file) else { return false };
    let name = basename(file);
    // A page loads it by name.
    let page = rx(&format!(r#"(?i)<script\b[^>]*\bsrc\s*=\s*["'][^"']*\b{}["'?]"#, fancy_regex::escape(name)));
    if texts.iter().any(|(f, x)| [".html", ".htm", ".ejs", ".hbs", ".pug", ".php", ".jsp", ".erb"].contains(&extension(f).as_str()) && x.contains(name) && page.is_match(x).unwrap_or(false)) { return true; }
    // The old way of loading scripts in a page, which also has a `require` of its own.
    if is_match(r#"(?m)^\s*define\s*\(\s*(?:\[|["'`]|function)"#, t) { return true; }
    let served = format!("/{}", file.to_lowercase());
    if ["/static/", "/public/", "/www/", "/wwwroot/", "/webroot/"].iter().any(|d| served.contains(d)) && !is_match(r#"\bprocess\.env\b|require\s*\(\s*["'](?:express|fs|path|http|dotenv)["']"#, t) { return true; }
    let server = r#"\brequire\s*\(\s*["'`]|\bmodule\.exports\b|\bprocess\.(?:env|argv|exit|cwd|on)\b|^#!|\bfrom\s*["'](?:node:|fs|path|express|http|https|crypto|os|url|child_process|koa|fastify|mongoose|pg|mysql2?|sequelize|dotenv)["'/]|\b__dirname\b|\bDeno\."#;
    if is_match(server, t) { return false; }
    let browser = r"\b(?:document|window|localStorage|sessionStorage|navigator|location)\.|\$\(\s*(?:document|function|[\x22'.#])|\baddEventListener\(|\bXMLHttpRequest\b|\bjQuery\b";
    if is_match(browser, t) { return true; }
    let l = served;
    if ["/assets/js/", "/frontend/", "/client/", "/resources/lessons/", "/browser/"].iter().any(|d| l.contains(d)) { return true; }
    if deep > 3 { return false; }
    // Neither side shows in the file itself, so go by who loads it.
    let stem = name.rsplit_once('.').map(|x| x.0).unwrap_or(name);
    let loads = rx(&format!(r#"(?:require\s*\(\s*|from\s*|import\s*\(?\s*)["'`][^"'`]*\b{}(?:\.\w+)?["'`]"#, fancy_regex::escape(stem)));
    let mut users: Vec<&String> = texts.iter().filter(|(f, x)| f.as_str() != file && script(f) && x.contains(stem) && loads.is_match(x).unwrap_or(false)).map(|x| x.0).collect();
    users.sort();
    match users.iter().take(5).map(|u| side(u, texts, deep + 1)).reduce(|a, b| a && b) { Some(b) => b, None => !is_match(r"\b(?:export|exports)\b", t) }
}

/// The repaired lines in their old places, so that line numbers still match.
pub fn in_place(r: &Repaired, file: &str) -> String {
    let mut lines: Vec<&str> = r.old.get(file).map(|t| t.split('\n').collect()).unwrap_or_default();
    for l in r.lines.iter().filter(|l| l.file == file) { if let Some(x) = lines.get_mut(l.line - 1) { *x = &l.after; } }
    lines.join("\n")
}

/// Every key of a settings file, with its value.
fn settings_of(v: &serde_json::Value, at: String, out: &mut BTreeSet<String>) {
    match v {
        serde_json::Value::Object(o) => for (k, x) in o { settings_of(x, format!("{at}/{k}"), out); },
        // A rule may move down the list, but it has to stay in it.
        serde_json::Value::Array(a) => for x in a { settings_of(x, format!("{at}/*"), out); },
        x => { out.insert(format!("{at}={x}")); }
    }
}

fn many(n: usize, one: &str, more: &str) -> String { if n == 1 { format!("1 {one}") } else { format!("{n} {more}") } }

/// Run every test on the repaired copy. Returns what was looked at, and what would no longer work.
pub fn check(r: &Repaired) -> (Vec<Check>, Vec<Problem>) {
    let mut bad: Vec<Problem> = Vec::new();
    let mut done: Vec<Check> = Vec::new();
    let on = |file: &str| -> Vec<&Line> { r.lines.iter().filter(|l| l.file == file).collect() };
    let live: Vec<&Addition> = r.plan.iter().filter(|a| !(r.exists)(&a.path)).collect();
    let added = |path: &str| live.iter().find(|a| a.path == path).copied();
    let fail = |bad: &mut Vec<Problem>, file: &str, why: String, ids: Vec<String>| bad.push(Problem { file: file.into(), why, ids });

    // 1. Every changed file still reads, and so does every added one.
    for (f, t) in r.new { if !crate::harden::still_reads(f, r.old.get(f).map(String::as_str).unwrap_or(""), t) { fail(&mut bad, f, "the file no longer read correctly with it".into(), vec![]); } }
    for a in &live { if !crate::harden::still_reads(&a.path, "", &a.content) || a.content.contains("__PERMISSIONS__") || a.content.contains("__PORT__") { fail(&mut bad, &a.path, "the added file did not read correctly".into(), vec![format!("+{}", a.path)]); } }
    if !r.new.is_empty() { done.push(Check { what: format!("{} still {} correctly", many(r.new.len(), "changed file", "changed files"), if r.new.len() == 1 { "reads" } else { "read" }), count: r.new.len() }); }

    // 2. Every address that answered is still there, and every function.
    let (mut routes, mut names) = (0, 0);
    for (f, t) in r.new {
        let Some(before) = r.old.get(f) else { continue };
        let ways = |text: &str| -> Vec<(String, String)> { let m: HashMap<String, String> = [(f.clone(), text.to_string())].into_iter().collect(); let mut v: Vec<_> = crate::threats::find_entry_points(&[f.clone()], &m).into_iter().map(|e| (e.method, e.path)).collect(); v.sort(); v };
        let (a, mut b) = (ways(before), ways(t));
        routes += a.len();
        for x in a { match b.iter().position(|y| *y == x) { Some(i) => { b.remove(i); } None => fail(&mut bad, f, format!("`{} {}` was no longer there with it", x.0, x.1), vec![]) } }
        let (a, b) = (crate::trace::names(before, &extension(f)), crate::trace::names(t, &extension(f)));
        names += a.len();
        if let Some(x) = a.iter().find(|x| !b.contains(*x)) { fail(&mut bad, f, format!("`{x}` was no longer there with it"), vec![]); }
    }
    if routes > 0 { done.push(Check { what: format!("{} {} still there", many(routes, "page or endpoint", "pages and endpoints"), if routes == 1 { "is" } else { "are" }), count: routes }); }
    if names > 0 { done.push(Check { what: format!("{} still there", many(names, "function is", "functions are")), count: names }); }

    // 3. Whatever was connected can be found, gives what is asked of it, and clashes with nothing.
    let mut links = 0;
    for (f, t) in r.new {
        let old = r.old.get(f).map(String::as_str).unwrap_or("");
        let mut had: HashMap<&str, usize> = HashMap::new();
        for l in old.lines() { *had.entry(l.trim()).or_default() += 1; }
        // Lines that weren't there before, a second copy of one that was included.
        let fresh: Vec<bool> = t.lines().map(|l| match had.get_mut(l.trim()) { Some(n) if *n > 0 => { *n -= 1; false } _ => true }).collect();
        for (i, l) in t.lines().enumerate().filter(|(i, _)| fresh[*i]) {
            let js = rx(r#"(?:const (\w+) = require\(|import (\w+) from )['"](\.[^'"]+)['"]"#).captures(l).ok().flatten().map(|c| (c.get(1).or(c.get(2)).map(|m| m.as_str().to_string()).unwrap_or_default(), resolve(f, &c[3])));
            let py = rx(r"^\s*from (\.?)(\w+) import (\w+)\s*$").captures(l).ok().flatten().filter(|_| f.ends_with(".py")).map(|c| (c[3].to_string(), resolve(f, &format!("./{}.py", &c[2]))));
            let Some((name, path)) = js.or(py) else { continue };
            links += 1;
            let who = if r.connected.contains(&path) { vec![format!("+{path}")] } else { vec![] };
            let gives = |c: &str| if path.ends_with(".py") { is_match(&format!(r"(?m)^def {name}\("), c) } else { is_match(&format!(r"module\.exports\s*=\s*{name}\b"), c) };
            let there = match added(&path) { Some(a) => gives(&a.content), None => (r.exists)(&path) && r.old.get(&path).is_some_and(|c| gives(c)) };
            if !there { fail(&mut bad, f, format!("`{path}` could not be loaded from it"), who.clone()); }
            if is_match(&format!(r"(?<![\w.$'\x22/-]){name}(?![\w'\x22-])"), old) { fail(&mut bad, f, format!("the file already uses the name `{name}` for something else"), who.clone()); }
            // A name can only be used after the line that brings it in.
            if t.lines().take(i).enumerate().any(|(k, x)| fresh[k] && is_match(&format!(r"(?<![\w.$/'\x22]){name}[.(]"), x)) { fail(&mut bad, f, format!("`{name}` was used before it was loaded"), who); }
        }
        for l in on(f).into_iter().filter(|l| l.after.contains("helperbot.") && !l.before.contains("helperbot.")) {
            if !is_match(r"(?m)^\s*(?:const helperbot = require\(|import helperbot from )", t) { fail(&mut bad, f, "the function it needs was not loaded in this file".into(), vec![l.id.clone()]); }
        }
    }
    if links > 0 { done.push(Check { what: format!("{} to the added files {}", many(links, "connection", "connections"), if links == 1 { "works" } else { "work" }), count: links }); }

    // 4. Each repaired line still does what it did, in the place where it runs.
    let mut given: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut browser: HashMap<&str, bool> = HashMap::new();
    for l in r.lines {
        let mut no = |why: &str| fail(&mut bad, &l.file, why.into(), vec![l.id.clone()]);
        if l.after.contains("process.env.") && !l.before.contains("process.env.") {
            if *browser.entry(l.file.as_str()).or_insert_with(|| in_browser(&l.file, r.old)) { no("this file runs in the visitor's browser, where server settings don't exist. Move the key to your server instead"); continue; }
            // Two different keys must not end up in one setting.
            for (name, was) in moved(&l.before, &l.after) {
                match given.get(&name) { Some((v, _)) if *v != was => no(&format!("two different values would have shared the setting `{name}`")), Some(_) => {} None => { given.insert(name, (was, l.file.clone())); } }
            }
        }
        if l.fixer == "sql_param" { if let Some(why) = query_trouble(&l.before, &l.after, r.old.get(&l.file).map(String::as_str).unwrap_or("")) { no(why); } }
        if l.fixer == "py_sql" { if let Some(why) = crate::pysql::trouble(&l.after) { no(why); } }
        if l.fixer == "admin_guard" && !knows_admins(r.old) { no("nothing in the project gives a user the role `admin`, so it would have locked everyone out. Add your own check there"); }
    }
    if !r.lines.is_empty() { done.push(Check { what: format!("{} still {} what {} did", many(r.lines.len(), "repaired line", "repaired lines"), if r.lines.len() == 1 { "does" } else { "do" }, if r.lines.len() == 1 { "it" } else { "they" }), count: r.lines.len() }); }

    // 5. The problem is really gone, and nothing new came in its place.
    let files: BTreeSet<&str> = r.lines.iter().map(|l| l.file.as_str()).collect();
    let mut texts: HashMap<String, String> = HashMap::new();
    for f in &files {
        let Some(old) = r.old.get(*f) else { continue };
        let new = in_place(r, f);
        let (a, b) = (crate::scan::one_file(f, old), crate::scan::one_file(f, &new));
        for l in on(f) {
            let rule = r.findings.iter().find(|x| x.id == l.id).map(|x| x.rule.as_str()).unwrap_or("");
            let at = |v: &[Finding]| v.iter().filter(|x| x.line == l.line && x.rule == rule).count();
            if at(&a) > 0 && at(&b) > 0 { fail(&mut bad, f, "the problem was still there after it".into(), vec![l.id.clone()]); }
        }
        let count = |v: &[Finding], rule: &str, line: usize| v.iter().filter(|x| x.rule == rule && x.line == line).count();
        for x in &b { if count(&b, &x.rule, x.line) > count(&a, &x.rule, x.line) { fail(&mut bad, f, format!("it brought a new problem: {}", x.title.to_lowercase()), on(f).iter().filter(|l| l.line == x.line).map(|l| l.id.clone()).collect()); } }
        texts.insert(f.to_string(), new);
    }
    // Follow the values once more: does what a visitor sends still reach a repaired line?
    let reached = if texts.is_empty() { HashSet::new() } else { crate::trace::reached(&texts) };
    for l in r.lines {
        let Some(x) = r.findings.iter().find(|x| x.id == l.id) else { continue };
        if reached.contains(&(l.file.clone(), l.line, x.cwe.clone())) { fail(&mut bad, &l.file, "what a visitor sends still got through after it".into(), vec![l.id.clone()]); }
    }
    for a in &live {
        let one: HashMap<String, String> = [(a.path.clone(), a.content.clone())].into_iter().collect();
        let mut found = crate::scan::one_file(&a.path, &a.content);
        found.extend(crate::malware::checks(&[a.path.clone()], &one));
        if let Some(x) = found.iter().find(|x| x.cleared.is_none()) { fail(&mut bad, &a.path, format!("it brought a new problem: {}", x.title.to_lowercase()), vec![format!("+{}", a.path)]); }
    }
    let gone = r.lines.len();
    if gone > 0 { done.push(Check { what: format!("{} really gone, and no new ones came with the repairs", many(gone, "problem is", "problems are")), count: gone }); }

    // 6. Settings files keep everything that was in them, and pages may still load what they use.
    let (mut kept, mut loads) = (0, 0);
    for (f, t) in r.new.iter().filter(|(f, _)| f.ends_with(".json")) {
        let read = |x: &str| { let mut s = BTreeSet::new(); if let Ok(v) = serde_json::from_str(x) { settings_of(&v, String::new(), &mut s); } s };
        let (a, b) = (read(r.old.get(f).map(String::as_str).unwrap_or("")), read(t));
        kept += a.len();
        if !a.is_subset(&b) { fail(&mut bad, f, "one of your own settings was missing with it".into(), vec![]); }
    }
    for a in &live {
        let to = a.wire.iter().find(|w| matches!(w.1, crate::harden::Place::Whole)).map(|w| w.0.clone());
        if !(a.path.ends_with("vercel.json") || a.path.ends_with("_headers")) { continue; }
        let dir = to.map(|f| dirname(&f).to_string()).unwrap_or_else(|| if a.path.starts_with(crate::harden::OUT) { crate::headers::publish_dir(r.old).unwrap_or_default() } else { dirname(&a.path).to_string() });
        let (n, blocked) = crate::headers::blocked(&a.content, r.front, &dir);
        loads += n;
        if let Some(x) = blocked.first() { fail(&mut bad, &a.path, format!("your pages use {x}, and it would have been blocked"), vec![format!("+{}", a.path)]); }
    }
    if kept > 0 { done.push(Check { what: format!("{} still there", many(kept, "setting of yours is", "settings of yours are")), count: kept }); }
    if loads > 0 { done.push(Check { what: format!("{} your pages load {} still allowed", many(loads, "thing", "things"), if loads == 1 { "is" } else { "are" }), count: loads }); }
    (done, bad)
}

/// Settings that came in, with the value each of them had: (`API_KEY`, `abc`).
pub fn moved(before: &str, after: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for c in rx(r"process\.env\.([A-Za-z_]\w*)").captures_iter(after).flatten() {
        let (m, name) = (c.get(0).unwrap(), c[1].to_string());
        if before.contains(m.as_str()) { continue; }
        // What stands on either side of it is unchanged, so the rest is the old value.
        let (left, right) = (&after[..m.start()], &after[m.end()..]);
        if let Some(mid) = before.strip_prefix(left).and_then(|b| b.strip_suffix(right)) { out.push((name, mid.trim_matches(['"', '\'', '`']).to_string())); }
    }
    out
}

/// Would a query with its values passed apart still ask the same thing?
fn query_trouble(before: &str, after: &str, whole: &str) -> Option<&'static str> {
    let marks = |s: &str| rx(r"\?|\$\d").find_iter(s).flatten().count();
    let new = marks(after).saturating_sub(marks(before));
    let c = rx(r#"(["'`])((?:\\.|(?!\1).)*(?:\?|\$1)(?:\\.|(?!\1).)*)\1\s*,\s*(?:\{\s*replacements:\s*)?(\[?)"#).captures(after).ok().flatten();
    let Some(c) = c else { return Some("the value was no longer passed to the query") };
    let q = c[2].to_string();
    let at = q.find(['?', '$']).unwrap_or(0);
    if new != 1 { return Some("the number of values no longer matched the query"); }
    if q[..at].matches('\'').count() % 2 == 1 { return Some("the database would have searched for a question mark instead of the value"); }
    if is_match(r"(?i)\b(?:from|join|into|update|table|by|asc|desc|select|in\s*\()\s*$", &q[..at]) { return Some("a table, column or list can't be passed as a value"); }
    if is_match(r"\]\s*,\s*\[", after) && !is_match(r"\]\s*,\s*\[", before) { return Some("the query already had a list of values"); }
    if after.contains(".prepare(") || is_match(r#"["'`]\s*,\s*\["#, after) && (after.contains("sequelize.query(") || after.contains("RawUnsafe(") || is_match(r#"(?:require\(|from)\s*["']mssql"#, whole)) { return Some("this database library takes its values in another way"); }
    None
}

/// Does the project hand out an admin role anywhere?
fn knows_admins(texts: &HashMap<String, String>) -> bool {
    let role = rx(r#"(?i)\brole["'`]?\s*(?:[:=]|===?|,|TEXT|VARCHAR)[^\n]{0,60}|["'`]admin["'`][^\n]{0,40}\brole\b"#);
    let user = rx(r"\breq\.user\b|\bsession\.user\b");
    let code: Vec<&String> = texts.iter().filter(|(f, _)| (script(f) || f.ends_with(".sql") || f.ends_with(".prisma")) && !crate::stack::aside(f)).map(|x| x.1).collect();
    code.iter().any(|t| role.is_match(t).unwrap_or(false)) && code.iter().any(|t| user.is_match(t).unwrap_or(false))
}
