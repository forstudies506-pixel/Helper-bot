//! What a visitor watches while their project is worked on. Everything here is taken from the project
//! itself: its own page, its own lines, the files added and the edits made. Keys are always masked.
use crate::harden::HardenResult;
use crate::model::Finding;
use crate::secrets::{self, Leak};
use crate::threats::ThreatResult;
use crate::util::rx;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};

const SKIP: &[&str] = &[".git", "node_modules", "vendor", "dist", "build", "target", ".next", "__pycache__", "venv", ".venv"];

fn walk(root: &Path) -> Vec<String> { files(root, SKIP) }

fn files(root: &Path, skip: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = walkdir::WalkDir::new(root).sort_by_file_name().into_iter()
        .filter_entry(|e| e.depth() == 0 || !skip.contains(&e.file_name().to_string_lossy().as_ref()))
        .flatten().filter(|e| e.file_type().is_file())
        .filter_map(|e| Some(e.path().strip_prefix(root).ok()?.to_string_lossy().replace('\\', "/")))
        .collect();
    v.sort_by(|a, b| a.matches('/').count().cmp(&b.matches('/').count()).then(a.cmp(b)));
    v
}

/// One line, safe to show: keys masked, and nothing endless.
fn safe(line: &str) -> String {
    let t = line.trim();
    // The body of a pasted private key has no name next to it, so it is recognised by its shape.
    if t.len() >= 40 && t.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)) { return "••••••••".into(); }
    let mut s: String = secrets::redact(&line.replace('\t', "  ")).chars().take(140).collect();
    if line.chars().count() > 140 { s.push('…'); }
    s
}

fn text(root: &Path, rel: &str) -> Option<String> {
    let p = Path::new(rel);
    if p.components().any(|c| !matches!(c, Component::Normal(_))) { return None; }
    let full = root.join(p);
    let m = std::fs::symlink_metadata(&full).ok()?;
    if !m.is_file() || m.len() > 1_000_000 { return None; }
    std::fs::read(full).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// A few lines around the one that matters.
fn peek(root: &Path, rel: &str, line: usize) -> Option<Value> {
    let t = text(root, rel)?;
    let all: Vec<&str> = t.lines().collect();
    if line == 0 || line > all.len() { return None; }
    let from = line.saturating_sub(5).max(1);
    let lines: Vec<String> = all[from - 1..all.len().min(from + 10)].iter().map(|l| safe(l)).collect();
    Some(json!({"file": rel, "from": from, "hit": line, "lines": lines}))
}

pub fn fetched(root: &Path, page: bool) -> Value {
    let all = walk(root);
    json!({"files": all.iter().take(60).collect::<Vec<_>>(), "total": files(root, &[".git"]).len(), "page": page})
}

pub fn leaks(root: &Path, found: &[Leak], commits: usize) -> Value {
    let real: Vec<&Leak> = found.iter().filter(|l| !l.likely_fake && !l.sample_only && l.kind != "public").collect();
    let mut order = real.clone();
    order.sort_by_key(|l| !l.in_files);
    // One per file, so the window doesn't show the same lines twice.
    let mut seen = std::collections::HashSet::new();
    let items: Vec<Value> = order.iter().filter(|l| seen.insert(l.places.first().map(|p| &p.file))).take(4).map(|l| {
        let at = l.places.first();
        let mut v = at.filter(|_| l.in_files && l.kind == "key" && l.hidden.is_empty()).and_then(|p| peek(root, &p.file, p.line)).unwrap_or_else(|| json!({"file": at.map(|p| p.file.clone()), "lines": [l.preview], "hit": 1, "from": 1}));
        v["note"] = json!(if l.in_files { l.name.clone() } else { format!("{}, still in git history", l.name) });
        v
    }).collect();
    json!({"items": items, "total": real.len(), "commits": commits})
}

pub fn map(root: &Path, th: &ThreatResult) -> Value {
    let rank = |f: &Finding| match f.severity.as_str() { "critical" => 0, "high" => 1, "medium" => 2, _ => 3 };
    let mut fs: Vec<&Finding> = th.groups.values().flatten().collect();
    fs.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    let mut seen = std::collections::HashSet::new();
    let items: Vec<Value> = fs.iter().filter(|f| seen.insert(&f.rule)).filter_map(|f| { let mut v = peek(root, &f.file, f.line as usize)?; v["note"] = json!(f.title); Some(v) }).take(4).collect();
    json!({"items": items, "ways_in": th.entry_points.len(), "total": fs.len()})
}

pub fn harden(src: &Path, hr: &HardenResult) -> Value {
    let out = Path::new(&hr.target);
    let added: Vec<Value> = hr.added.iter().take(6).map(|a| {
        let t = text(out, &a.path).unwrap_or_default();
        json!({"file": a.path, "note": a.title, "from": 1, "lines": t.lines().take(26).map(|l| l.replace('\t', "  ").chars().take(140).collect::<String>()).collect::<Vec<_>>()})
    }).collect();
    let mut names: Vec<&String> = hr.applied.keys().collect();
    names.sort_by_key(|n| (n.ends_with(".json"), n.to_string()));
    let edits: Vec<Value> = names.iter().filter_map(|n| {
        let before = text(src, n)?;
        let diff = similar::TextDiff::from_lines(before.as_str(), hr.applied[*n].as_str());
        // The first change in the file, with its surroundings.
        let group = diff.grouped_ops(3).into_iter().next()?;
        let lines: Vec<Value> = group.iter().flat_map(|op| diff.iter_changes(op)).take(16).map(|c| {
            let k = match c.tag() { similar::ChangeTag::Delete => "-", similar::ChangeTag::Insert => "+", _ => " " };
            json!([k, safe(c.value().trim_end_matches(['\n', '\r']))])
        }).collect();
        Some(json!({"file": n, "from": group.first()?.old_range().start + 1, "lines": lines}))
    }).take(4).collect();
    json!({"added": added, "added_total": hr.added.len(), "edits": edits, "edits_total": hr.applied.len()})
}

pub fn verified(prints: &std::collections::BTreeMap<String, String>, check: &crate::verify::SelfCheck) -> Value {
    json!({"checks": check.checks.iter().map(|c| &c.what).collect::<Vec<_>>(), "rounds": check.rounds, "undone": check.undone.iter().map(|u| json!({"file": u.file, "why": u.why})).take(4).collect::<Vec<_>>(),"files": prints.iter().take(24).map(|(n, h)| json!([n, h.chars().take(12).collect::<String>()])).collect::<Vec<_>>(), "total": prints.len()})
}

/* ---- the project's own page ---- */

/// If the project has a page that can be shown as it is, make a single-file copy of it: its own
/// styles and small pictures inside, no scripts. It is only ever shown in a locked-down frame.
pub fn page(root: &Path) -> Option<String> {
    let mut names: Vec<String> = files(root, &[".git", "node_modules", "vendor", "target", "venv", ".venv"]).into_iter()
        .filter(|n| { let l = n.to_lowercase(); (l == "index.html" || l.ends_with("/index.html")) && l.matches('/').count() <= 4 && !["test", "example", "coverage", "template"].iter().any(|w| l.contains(w)) }).collect();
    names.sort_by_key(|n| n.matches('/').count());
    names.iter().take(6).find_map(|n| build(root, n))
}

fn build(root: &Path, rel: &str) -> Option<String> {
    let mut h = text(root, rel)?;
    for bad in [r"(?is)<script\b.*?</script\s*>", r"(?is)<noscript\b.*?</noscript\s*>", r"(?is)<(?:iframe|object|embed)\b.*?>", r"(?is)<base\b[^>]*>", r"(?is)<meta\b[^>]*http-equiv[^>]*>", r"(?s)<!--.*?-->"] {
        h = rx(bad).replace_all(&h, "").into_owned();
    }
    let dir = Path::new(rel).parent().unwrap_or(Path::new("")).to_path_buf();
    let mut css = 0usize;
    let link = rx(r"(?is)<link\b[^>]*>");
    let href = rx(r#"(?is)\bhref\s*=\s*["']?([^"'\s>]+)"#);
    h = link.replace_all(&h, |c: &fancy_regex::Captures| {
        let tag = &c[0];
        if !tag.to_lowercase().contains("stylesheet") { return String::new(); }
        let t = href.captures(tag).ok().flatten().and_then(|m| local(root, &dir, &m[1])).and_then(|p| text(root, &p));
        match t { Some(t) if css + t.len() < 600_000 => { css += t.len(); format!("<style>{}</style>", t.replace("</", "<\\/")) } _ => String::new() }
    }).into_owned();
    let inline: usize = rx(r"(?is)<style\b[^>]*>(.*?)</style").captures_iter(&h).flatten().map(|m| m[1].len()).sum();
    let bare = rx(r"(?is)<style\b.*?</style\s*>|<title\b.*?</title\s*>|<[^>]+>").replace_all(&h, " ").into_owned();
    // An empty shell (most React apps) or an unstyled page would be a poor likeness: show code instead.
    if inline < 400 || bare.split_whitespace().map(str::len).sum::<usize>() < 80 || bare.contains("{{") || bare.contains("{%") { return None; }
    let mut left = 1_500_000usize;
    let src = rx(r#"(?is)(<img\b[^>]*?\bsrc\s*=\s*)["']?([^"'\s>]+)["']?"#);
    h = src.replace_all(&h, |c: &fancy_regex::Captures| {
        let data = local(root, &dir, &c[2]).and_then(|p| picture(root, &p, &mut left)).unwrap_or_default();
        format!("{}\"{}\"", &c[1], data)
    }).into_owned();
    Some(h)
}

fn local(root: &Path, dir: &Path, link: &str) -> Option<String> {
    let link = link.split(['?', '#']).next()?;
    if link.is_empty() || link.contains(':') || link.starts_with("//") { return None; }
    let joined = if let Some(l) = link.strip_prefix('/') { dir.join(l) } else { dir.join(link) };
    let mut clean = PathBuf::new();
    for c in joined.components() {
        match c { Component::Normal(x) => clean.push(x), Component::ParentDir => { if !clean.pop() { return None; } } Component::CurDir => {} _ => return None }
    }
    // Servers often mount a folder under another name (/static/a.css), so also look right beside the page.
    let beside = dir.join(clean.file_name()?);
    [clean, beside].into_iter().find(|p| root.join(p).is_file()).map(|p| p.to_string_lossy().replace('\\', "/"))
}

fn picture(root: &Path, rel: &str, left: &mut usize) -> Option<String> {
    let kind = match rel.rsplit('.').next()?.to_lowercase().as_str() { "png" => "png", "jpg" | "jpeg" => "jpeg", "gif" => "gif", "webp" => "webp", "svg" => "svg+xml", _ => return None };
    let full = root.join(rel);
    let m = std::fs::symlink_metadata(&full).ok()?;
    if !m.is_file() || m.len() as usize > (*left).min(400_000) { return None; }
    let b = std::fs::read(full).ok()?;
    *left -= b.len().min(*left);
    Some(format!("data:image/{kind};base64,{}", base64(&b)))
}

fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len() * 4 / 3 + 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 { s.push(if i <= c.len() { A[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' }); }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(files: &[(&str, &str)]) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hb-live-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&d);
        for (n, t) in files { let p = d.join(n); std::fs::create_dir_all(p.parent().unwrap()).unwrap(); std::fs::write(p, t).unwrap(); }
        d
    }

    #[test]
    fn page_keeps_styles_and_drops_scripts() {
        let css = "body{color:red}".repeat(40);
        let words = "Welcome to our little bakery in the old town. ".repeat(4);
        let d = site(&[("index.html", &format!("<link rel=stylesheet href='css/a.css'><link rel=stylesheet href='../../etc/passwd'><script>steal()</script><h1>{words}</h1><img src=\"p.svg\"><img src='https://x.y/z.png'>")), ("css/a.css", &css), ("p.svg", "<svg/>")]);
        let p = page(&d).unwrap();
        assert!(p.contains("color:red") && p.contains("data:image/svg+xml;base64,PHN2Zy8+") && !p.contains("steal") && !p.contains("x.y") && !p.contains("passwd"));
        assert!(page(&site(&[("index.html", "<div id=root></div><script src=/main.js></script>")])).is_none());
    }

    #[test]
    fn shown_lines_never_carry_a_key() {
        let key = format!("AKIA{}", "Q3EGRTNZ7XKLP2VW");
        let d = site(&[("a.js", &format!("const a = 1;\nconst k = '{key}';\nMIIEpAIBAAKCAQEA7bq2n1vJ8xY0ZlqkT5pVw3Yt9\n"))]);
        let v = peek(&d, "a.js", 2).unwrap().to_string();
        assert!(!v.contains(&key) && !v.contains("MIIEpA"), "{v}");
        assert!(peek(&d, "../a.js", 1).is_none());
    }

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!((base64(b"M"), base64(b"Ma"), base64(b"Man")), ("TQ==".into(), "TWE=".into(), "TWFu".into()));
    }
}
