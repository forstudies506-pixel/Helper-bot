//! The second look. The line-by-line rules in rules.rs are quick but can't tell where a value comes from.
//! This reads the code with a real parser, follows what a visitor sends through functions and files, and then
//!   - adds holes the rules could not see,
//!   - confirms the alarms it can prove, with the route the value takes,
//!   - rules out the ones it can show to be harmless, and says why,
//!   - lists the places it could not judge, instead of keeping quiet about them.
mod engine;
mod ir;
mod know;
mod lower;
#[cfg(test)]
mod tests;

use crate::model::{finding, severity_rank, Finding, Step, SEVERITY_ORDER};
use crate::util::extension;
use engine::{Engine, CLEANED, FIXED, PARAM, UNKNOWN, VISITOR};
use know::Bad;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

/// Where something could still hide.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Blind {
    /// Files whose values were followed.
    pub followed: usize,
    /// Read line by line only.
    pub by_line: usize,
    /// Dangerous calls that use a value we could not trace: (file, line, what it is).
    pub open: Vec<(String, usize, String)>,
    pub open_total: usize,
    /// Source files in languages there are no rules for: (language, how many).
    pub unread: Vec<(String, usize)>,
    /// Pages with scripts written into them, where only proven problems are listed.
    pub in_pages: usize,
    /// Too big to read.
    pub too_big: usize,
    /// Ran out of time before following everything.
    pub cut_short: bool,
    /// Which files were read at all, and why the others weren't.
    pub cover: crate::coverage::Coverage,
}

struct Out { raws: HashMap<(String, usize), engine::Raw>, hits: Vec<(Bad, String, usize, Vec<Step>, bool, &'static str)>, spots: HashMap<(String, usize, Bad), (u8, Callers)>, text: HashSet<usize>, covered: HashSet<String>, late: bool }
#[derive(Clone, Copy, PartialEq)]
enum Callers { None, Fixed, Other }

const FILE_MAX: usize = 400_000;
const ALL_MAX: usize = 16_000_000;

fn work(files: &[&String], texts: &HashMap<String, String>, marks: &HashMap<String, Vec<(usize, usize, usize, usize)>>, limit: Duration) -> Out {
    let until = Instant::now() + limit;
    let mut mods = Vec::new();
    let mut text = HashSet::new();
    let mut covered = HashSet::new();
    let (mut size, mut late) = (0, false);
    for rel in files {
        let t = &texts[*rel];
        let ext = extension(rel);
        let Some(lang) = lower::lang_of(&ext) else { continue };
        if t.is_empty() || t.len() > FILE_MAX { continue; }
        // Minified code has no lines to point at.
        if t.len() > 5000 && t.len() / t.lines().count().max(1) > 400 { continue; }
        size += t.len();
        if size > ALL_MAX || Instant::now() + limit / 3 > until { late = true; break; }
        let Some((tree, src)) = lower::parse(t, &ext) else { continue };
        for (i, line, a, b) in marks.get(*rel).map(|v| v.as_slice()).unwrap_or(&[]) { if lower::is_text(&tree, &src, *line, *a, *b) { text.insert(*i); } }
        mods.push(lower::lower(rel, &tree, &src, lang));
        if !matches!(ext.as_str(), ".html" | ".htm" | ".vue" | ".svelte") { covered.insert(rel.to_string()); }
    }
    let mut eng = Engine::new(&mods, texts, until);
    eng.run();
    let name = |f: u32| mods[f as usize].rel.clone();
    let hits = eng.hits.iter().map(|h| (h.bad, name(h.file), h.line as usize, h.steps.iter().map(|s| Step { file: name(s.file), line: s.line as usize, what: s.what.clone() }).collect(), h.weak, know::prefix(mods[h.file as usize].lang))).collect();
    // Who passes what to the function a dangerous spot sits in?
    let callers = |k: &(u32, u32, Bad)| -> Callers {
        let Some(v) = eng.needs.get(k) else { return Callers::None };
        let mut any = false;
        for (at, i) in v { match eng.given.get(&(*at, *i)) { None => return Callers::None, Some(s) if s & (VISITOR | PARAM | UNKNOWN) != 0 => return Callers::Other, Some(_) => any = true } }
        if any { Callers::Fixed } else { Callers::None }
    };
    let spots = eng.spots.iter().map(|(k, s)| ((name(k.0), k.1 as usize, k.2), (*s, callers(k)))).collect();
    late |= eng.late;
    let raws = eng.raws.iter().map(|(k, r)| ((name(k.0), k.1 as usize), (**r).clone())).collect();
    Out { raws, hits, spots, text, covered, late }
}

/// How many places a real parser can't make sense of. None for a language it doesn't read.
pub fn mistakes(text: &str, ext: &str) -> Option<usize> {
    let (tree, _) = lower::parse(text, ext)?;
    let (mut n, mut stack) = (0, vec![tree.root_node()]);
    while let Some(x) = stack.pop() {
        if x.is_error() || x.is_missing() { n += 1; }
        if x.has_error() { for i in 0..x.child_count() { if let Some(c) = x.child(i as u32) { stack.push(c); } } }
    }
    Some(n)
}

/// The functions, classes and exported names in a file.
pub fn names(text: &str, ext: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let Some((tree, src)) = lower::lang_of(ext).filter(|_| text.len() <= FILE_MAX).and_then(|_| lower::parse(text, ext)) else { return out };
    let mut stack = vec![tree.root_node()];
    while let Some(n) = stack.pop() {
        let k = n.kind();
        if k.contains("function") || k.contains("method") || k.contains("class") || k == "constructor_declaration" {
            if let Some(name) = n.child_by_field_name("name").and_then(|x| src.get(x.byte_range())) { out.insert(name.to_string()); }
        }
        for i in 0..n.child_count() { if let Some(c) = n.child(i as u32) { stack.push(c); } }
    }
    for c in crate::util::rx(r"(?m)^\s*(?:module\.)?exports\.(\w+)\s*=|^\s*export\s+(?:const|let|var)\s+(\w+)").captures_iter(text).flatten() { if let Some(m) = c.get(1).or(c.get(2)) { out.insert(m.as_str().to_string()); } }
    out
}

/// Deeply nested code needs a deep stack; this one is only used as far as it is touched. A browser gives every program
/// one stack of its own, and there a crash is caught outside.
fn with_room<T: Send>(f: impl FnOnce() -> T + Send) -> Option<T> {
    if cfg!(target_arch = "wasm32") { return Some(f()); }
    std::thread::scope(|s| std::thread::Builder::new().stack_size(128 << 20).spawn_scoped(s, f).ok().and_then(|h| h.join().ok()))
}

/// Lines where something a visitor sends provably does harm, in these files alone: (file, line, kind).
pub fn reached(texts: &HashMap<String, String>) -> HashSet<(String, usize, String)> {
    let mut files: Vec<&String> = texts.keys().filter(|f| lower::lang_of(&extension(f)).is_some()).collect();
    files.sort();
    let out = with_room(|| work(&files, texts, &HashMap::new(), Duration::from_secs(60)));
    out.map(|o| o.hits.into_iter().filter(|h| !h.4).map(|h| (h.1, h.2, h.0.about().cwe.to_string())).collect()).unwrap_or_default()
}

/// These rules look for words that belong inside text or a page.
fn may_sit_in_text(rule: &str) -> bool { matches!(rule, "PY-XSS-SAFE" | "RB-XSS" | "HTML-MIXED" | "JS-XSS-TEMPLATE" | "JS-XSS-RAW" | "PY-SQLI-BUILD") }

fn step_down(sev: &str) -> String { SEVERITY_ORDER[(severity_rank(sev) + 1).min(3)].to_string() }

fn rule_out(f: &mut Finding, why: &str) { f.cleared = Some(why.to_string()); f.sure = "cleared".into(); f.fixer = None; }

pub fn second_look(files: &[String], texts: &HashMap<String, String>, scope: &crate::scope::Scope, findings: &mut Vec<Finding>) -> Blind {
    let own: Vec<&String> = files.iter().filter(|f| !scope.aside(f) && lower::lang_of(&extension(f)).is_some()).collect();
    let mut marks: HashMap<String, Vec<(usize, usize, usize, usize)>> = HashMap::new();
    for (i, f) in findings.iter().enumerate() { if f.span.1 > f.span.0 && !may_sit_in_text(&f.rule) { marks.entry(f.file.clone()).or_default().push((i, f.line, f.span.0, f.span.1)); } }
    let limit = Duration::from_secs(std::env::var("HELPERBOT_TRACE_SECONDS").ok().and_then(|v| v.parse().ok()).unwrap_or(900));
    let out = with_room(|| work(&own, texts, &marks, limit));
    let mut blind = Blind { cut_short: true, ..Blind::default() };
    let Some(out) = out else { return blind };
    blind.cut_short = out.late;
    blind.followed = out.covered.len();
    let inline = crate::util::rx(r"(?is)<script\b(?![^>]*\bsrc\s*=)(?![^>]*json)[^>]*>(?:(?!</script>).){300,}?");
    blind.in_pages = files.iter().filter(|f| !scope.aside(f) && matches!(extension(f).as_str(), ".html" | ".htm") && inline.is_match(&texts[*f]).unwrap_or(true)).count();
    blind.by_line = files.iter().filter(|f| !scope.aside(f) && !out.covered.contains(*f) && [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".php", ".java", ".kt", ".rb", ".erb", ".go", ".cs"].contains(&extension(f).as_str())).count();

    // The best evidence for each spot: proven before suspected, then the shortest route.
    let mut best: BTreeMap<(String, usize, Bad), (Vec<Step>, bool, &'static str)> = BTreeMap::new();
    for (bad, file, line, steps, weak, lang) in out.hits {
        match best.get(&(file.clone(), line, bad)) { Some(b) if (b.1, b.0.len()) <= (weak, steps.len()) => {} _ => { best.insert((file, line, bad), (steps, weak, lang)); } }
    }
    let code = |c: &str| Bad::from_cwe(c);
    for (i, f) in findings.iter_mut().enumerate() {
        if f.aside || f.line == 0 { continue; }
        if out.text.contains(&i) { rule_out(f, "This is text inside quotes or a comment, not code that runs."); continue; }
        let Some(bad) = code(&f.cwe) else { continue };
        if !out.covered.contains(&f.file) || f.source != "builtin" { continue; }
        // Rules that aren't about where a value comes from.
        if matches!(f.rule.as_str(), "JS-XSS-REACT" | "PY-XSS-SAFE" | "HTML-MIXED") && !best.contains_key(&(f.file.clone(), f.line, bad)) && !out.spots.contains_key(&(f.file.clone(), f.line, bad)) { continue; }
        let near: Vec<Bad> = if bad == Bad::Path { vec![Bad::Path, Bad::Include] } else if bad == Bad::Code { vec![Bad::Code, Bad::Template] } else { vec![bad] };
        if let Some((k, (steps, weak, _))) = near.iter().find_map(|b| best.get(&(f.file.clone(), f.line, *b)).map(|v| (*b, v.clone()))) {
            f.sure = if weak { "likely" } else { "confirmed" }.into();
            f.route = steps;
            let sev = k.about().severity;
            if !weak && severity_rank(sev) < severity_rank(&f.severity) { f.severity = sev.into(); }
            best.remove(&(f.file.clone(), f.line, k));
            continue;
        }
        let Some((s, callers)) = near.iter().find_map(|b| out.spots.get(&(f.file.clone(), f.line, *b))) else { continue };
        if s & VISITOR != 0 { continue; }
        if *s == FIXED { rule_out(f, "Only values written in the code get here, nothing a visitor sends."); }
        else if s & (UNKNOWN | PARAM) == 0 { rule_out(f, "The value is cleaned, checked or turned into a number before it gets here."); }
        else if s & UNKNOWN == 0 && *callers == Callers::Fixed { f.sure = "check".into(); f.why = "Every call we found passes a fixed or cleaned value. It becomes a hole if anyone passes in something a visitor typed.".into(); }
        else if s & UNKNOWN == 0 { f.why = "It depends on what is passed to this function. We found no call that passes visitor input.".into(); if f.severity == "critical" { f.severity = "high".into(); } }
        else {
            f.why = "We couldn't trace where this value comes from.".into();
            if f.severity == "critical" { f.severity = "high".into(); }
            // Name the parts, so nobody has to hunt for them. Where the code escapes the rest, these are probably known to be safe.
            if let Some(r) = out.raws.get(&(f.file.clone(), f.line)).filter(|r| bad == Bad::Html && !r.names.is_empty()) {
                let names: Vec<String> = r.names.iter().take(6).map(|n| format!("`{n}`")).collect();
                let more = if r.names.len() > 6 { " and more" } else { "" };
                if r.escapes && !r.unclear { f.sure = "check".into(); f.why = format!("The rest is escaped, a number or fixed text. Only {}{more} go{} in as {}. Make sure a visitor can't choose {}, or escape {} too.", names.join(", "), if names.len() == 1 { "es" } else { "" }, if names.len() == 1 { "it is" } else { "they are" }, if names.len() == 1 { "it" } else { "them" }, if names.len() == 1 { "it" } else { "them" }); }
                else { f.why = format!("We couldn't trace {}{more}. Check that a visitor can't choose {}.", names.join(", "), if names.len() == 1 { "it" } else { "them" }); }
            }
        }
    }
    let had: HashSet<(String, usize, String)> = findings.iter().filter(|f| f.cleared.is_none()).map(|f| (f.file.clone(), f.line, f.cwe.clone())).collect();
    for ((file, line, bad), (steps, weak, lang)) in best {
        let a = bad.about();
        if had.contains(&(file.clone(), line, a.cwe.to_string())) { continue; }
        let snippet = texts.get(&file).and_then(|t| t.lines().nth(line - 1)).unwrap_or("").trim().to_string();
        if snippet.contains("helperbot-ignore") { continue; }
        let sev = if weak { step_down(a.severity) } else { a.severity.to_string() };
        let mut f = finding(&format!("{lang}-{}", a.id), &sev, a.cwe, a.owasp, a.title, a.explain, a.fix, &file, line, &snippet, None, "report", "builtin");
        f.sure = if weak { "likely" } else { "confirmed" }.into();
        // The value sits right there on the line, so the same one-line repairs fit.
        if lang == "JS" { f.fixer = match bad { Bad::Sql => Some("sql_param"), Bad::Path => Some("safe_path"), Bad::Html if snippet.contains("res.send(") || snippet.contains("res.write(") || snippet.contains("res.end(") => Some("escape_html"), _ => None }.map(String::from); if f.fixer.is_some() { f.mode = "edit".into(); } }
        if weak { f.why = "The value passes through a check or a function we can't judge on the way.".into(); }
        f.route = steps;
        findings.push(f);
    }
    // A hole found by the tracer replaces a "ruled out" note about the same line.
    let proven: HashSet<(String, usize, String)> = findings.iter().filter(|f| f.cleared.is_none()).map(|f| (f.file.clone(), f.line, f.cwe.clone())).collect();
    findings.retain(|f| f.cleared.is_none() || !proven.contains(&(f.file.clone(), f.line, f.cwe.clone())));

    let flagged: HashSet<(&str, usize)> = findings.iter().filter(|f| f.cleared.is_none()).map(|f| (f.file.as_str(), f.line)).collect();
    let mut open: Vec<(String, usize, String)> = out.spots.iter().filter(|((file, line, bad), (s, c))| matches!(bad, Bad::Sql | Bad::Cmd | Bad::Code | Bad::Load | Bad::Template | Bad::Include) && s & VISITOR == 0 && (s & UNKNOWN != 0 || s & PARAM != 0 && *c != Callers::Fixed) && !flagged.contains(&(file.as_str(), *line)))
        .map(|((file, line, bad), _)| (file.clone(), *line, format!("a value here {}", bad.about().does))).collect();
    open.sort();
    open.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    blind.open_total = open.len();
    open.truncate(8);
    blind.open = open;
    blind
}

/// What this project has that nothing here reads.
pub fn unread(root: &str, blind: &mut Blind) {
    const OTHER: &[(&str, &str)] = &[(".c", "C"), (".cc", "C++"), (".cpp", "C++"), (".rs", "Rust"), (".swift", "Swift"), (".scala", "Scala"), (".dart", "Dart"), (".lua", "Lua"), (".pl", "Perl"), (".ex", "Elixir"), (".exs", "Elixir"), (".jsp", "JSP"), (".sol", "Solidity"), (".groovy", "Groovy"), (".clj", "Clojure"), (".r", "R"), (".m", "Objective-C"), (".vb", "Visual Basic"), (".cshtml", "Razor"), (".ipynb", "Notebook")];
    let mut n: BTreeMap<&str, usize> = BTreeMap::new();
    let walk = walkdir::WalkDir::new(root).sort_by_file_name().into_iter().filter_entry(|e| e.depth() == 0 || !e.file_type().is_dir() || { let x = e.file_name().to_string_lossy(); !crate::scan::SKIP_DIRS.contains(&x.as_ref()) && !crate::scope::VENDORED.contains(&x.as_ref()) });
    for e in walk.flatten().filter(|e| e.file_type().is_file()) {
        let ext = extension(&e.file_name().to_string_lossy()).to_lowercase();
        if let Some((_, l)) = OTHER.iter().find(|o| o.0 == ext) { *n.entry(l).or_default() += 1; }
        else if crate::scan::TEXT_EXT.contains(&ext.as_str()) && ext != ".json" && e.metadata().is_ok_and(|m| m.len() > crate::scan::MAX_BYTES) { blind.too_big += 1; }
    }
    let mut v: Vec<(String, usize)> = n.into_iter().map(|(l, c)| (l.to_string(), c)).collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.1));
    v.truncate(4);
    blind.unread = v;
    let _ = CLEANED;
}
