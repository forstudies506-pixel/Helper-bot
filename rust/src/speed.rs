//! How heavy a page is to download, before and after. Worked out from the project's own files: what the page
//! loads, how big that is, and how big it is once compressed. `trial.rs` measures the real thing on the
//! owner's computer; nothing here pretends to.
use crate::stack::Stack;
use crate::util::{basename, dirname, extension, rx};
use serde::Serialize;
use std::collections::HashMap;
use std::io::Write;

/// Hosts that compress what they send, without being asked.
const DO_IT_THEMSELVES: &[&str] = &["Vercel", "Netlify", "Cloudflare", "GitHub Pages", "Firebase", "Render"];
/// The slow 4G phone that Google's Lighthouse tests with: 1.6 megabits a second.
pub const PHONE_BYTES_A_SECOND: f64 = 1_600_000.0 / 8.0;

/// Who already compresses this project's answers, if anyone does.
pub fn compressed_by(texts: &HashMap<String, String>, stack: &Stack) -> Option<String> {
    if let Some(h) = stack.hosting.iter().find(|h| DO_IT_THEMSELVES.iter().any(|d| h.starts_with(d))) { return Some(h.clone()); }
    let own = |f: &String| !crate::stack::aside(f);
    let code = rx(r#"require\(\s*["'](?:compression|shrink-ray(?:-current)?|express-static-gzip|koa-compress|@fastify/compress)["']|from\s+["'](?:compression|shrink-ray(?:-current)?|express-static-gzip|koa-compress|@fastify/compress)["']|\bGZipMiddleware\b|\bflask_compress\b|\bBrotliMiddleware\b|Content-Encoding["']\s*[,:\]]|helperbot-speed\b|import harden\b"#);
    if texts.iter().any(|(f, t)| own(f) && !crate::scope::ours(f) && [".js", ".ts", ".mjs", ".cjs", ".py"].contains(&extension(f).as_str()) && code.is_match(t).unwrap_or(false)) { return Some("your app".into()); }
    let proxy = rx(r"(?m)^\s*gzip\s+on\s*;|^\s*encode\s+.*\b(?:gzip|zstd)\b");
    if texts.iter().any(|(f, t)| own(f) && proxy.is_match(t).unwrap_or(false)) { return Some("your web server".into()); }
    None
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Weight {
    /// The page that was weighed, and how many files of the project it loads.
    pub page: String,
    pub files: usize,
    /// What a first visit downloads, in bytes. Pictures and files from other sites aren't in it.
    pub before: usize,
    pub after: usize,
    /// Who compressed it already, so that nothing changes.
    pub by: Option<String>,
}

pub fn squeezed(text: &str) -> usize {
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
    let _ = z.write_all(text.as_bytes());
    z.finish().map(|v| v.len()).unwrap_or(text.len())
}

/// Weigh the page a visitor meets first, with its own scripts and styles.
pub fn weigh(texts: &HashMap<String, String>, already: Option<String>, helped: bool) -> Option<Weight> {
    let page_ext = [".html", ".htm", ".ejs", ".hbs", ".jinja2", ".j2"];
    let mut pages: Vec<&String> = texts.keys().filter(|f| page_ext.contains(&extension(f).as_str()) && !crate::stack::aside(f) && !f.contains("helperbot-hardening/") && !basename(f).starts_with('_')).collect();
    // The front page, not one of its parts.
    let whole = |f: &String| rx(r"(?i)<(?:html|body|!doctype)\b").is_match(&texts[f]).unwrap_or(false);
    pages.sort_by_key(|f| (!whole(f), !matches!(basename(f).split('.').next(), Some("index" | "home" | "base" | "layout")), f.matches('/').count(), f.as_str()));
    let page = *pages.first()?;
    let mut parts: Vec<&String> = vec![page];
    for c in rx(r#"(?is)<(?:script\b[^>]*?\bsrc|link\b[^>]*?\bhref)\s*=\s*["']([^"']+)["']"#).captures_iter(&texts[page]).flatten() {
        let link = c[1].to_string();
        // `{{ url_for('static', filename='css/a.css') }}` and `<%= base %>/a.js` name the file as well.
        let link = rx(r#"filename\s*=\s*["']([^"']+)"#).captures(&link).ok().flatten().map(|m| m[1].to_string()).unwrap_or_else(|| rx(r"\{\{.*?\}\}|<%.*?%>|\{%.*?%\}").replace_all(&link, "").into_owned());
        let link = link.split(['?', '#']).next().unwrap_or("").to_string();
        if link.contains("//") || ![".js", ".mjs", ".css", ".svg", ".json"].contains(&extension(&link).as_str()) { continue; }
        let mut at: Vec<&str> = if link.starts_with('/') { vec![] } else { dirname(page).split('/').filter(|p| !p.is_empty()).collect() };
        for p in link.split('/') { match p { "" | "." => {} ".." => { at.pop(); } x => at.push(x) } }
        let (exact, tail) = (at.join("/"), format!("/{}", link.trim_start_matches(['/', '.'])));
        let found = texts.get_key_value(&exact).map(|x| x.0).or_else(|| { let mut v: Vec<&String> = texts.keys().filter(|f| f.ends_with(&tail)).collect(); v.sort_by_key(|f| (f.len(), f.as_str())); v.first().copied() });
        if let Some(f) = found { if !parts.contains(&f) { parts.push(f); } }
    }
    let raw: usize = parts.iter().map(|f| texts[*f].len()).sum();
    // One small page is on the screen at once either way; a graph about it would say nothing.
    if raw < 2048 { return None; }
    let small: usize = parts.iter().map(|f| if texts[*f].len() < 1024 { texts[*f].len() } else { squeezed(&texts[*f]) }).sum();
    let (before, after) = if already.is_some() { (small, small) } else if helped { (raw, small) } else { (raw, raw) };
    Some(Weight { page: page.clone(), files: parts.len(), before, after, by: already })
}
