//! Security headers that fit the site they are for. A copied-in policy either protects nothing or breaks
//! the page, so this one is made from what the pages really load, and says less when it can't be sure.
use crate::util::{basename, dirname, extension, rx};
use std::collections::{BTreeSet, HashMap};

/// Everything that ends up in a visitor's browser: pages and scripts, and also the styles and bundled libraries
/// that the rules don't read. What a page is allowed to do has to be decided from all of it.
pub fn front(root: &str, texts: &HashMap<String, String>) -> HashMap<String, String> {
    const WEB: &[&str] = &[".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".htm", ".vue", ".svelte", ".ejs", ".hbs", ".pug", ".php", ".jinja", ".jinja2", ".j2", ".erb"];
    let mut out: HashMap<String, String> = texts.iter().filter(|(f, _)| WEB.contains(&extension(f).as_str()) || matches!(basename(f), "vercel.json" | "netlify.toml")).map(|(f, t)| (f.clone(), t.clone())).collect();
    let skip = ["node_modules", ".git", "venv", ".venv", "__pycache__", "helperbot-out"];
    let mut room = 30_000_000u64;
    let walk = walkdir::WalkDir::new(root).sort_by_file_name().into_iter().filter_entry(|e| e.depth() == 0 || !e.file_type().is_dir() || !skip.contains(&e.file_name().to_string_lossy().as_ref()));
    for e in walk.flatten().filter(|e| e.file_type().is_file()) {
        let name = e.file_name().to_string_lossy().into_owned();
        let size = e.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
        if !(name.ends_with(".css") || name.ends_with(".min.js") || name.ends_with(".js")) || size > 3_000_000 || size > room { continue; }
        let Ok(rel) = e.path().strip_prefix(root) else { continue };
        let rel = rel.to_string_lossy().replace('\\', "/");
        if out.contains_key(&rel) || crate::stack::aside(&rel) { continue; }
        room -= size;
        out.insert(rel.clone(), crate::scan::read_text(root, &rel));
    }
    out
}

/// Libraries that run text as code or load more of themselves.
const FREE: &str = r"(?i)alpine|vue(?!.*runtime)|babel|angular|mathjax|tailwind|htmx|petite|jsrender|underscore|lodash|handlebars";

/// Leaves the camera, microphone and location to the site itself if its code asks for them.
pub fn permissions(texts: &HashMap<String, String>) -> String {
    let own = |f: &String| [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".htm", ".vue", ".svelte", ".ejs", ".hbs", ".pug", ".php"].contains(&extension(f).as_str());
    let uses = |p: &str| texts.iter().any(|(f, t)| own(f) && rx(p).is_match(t).unwrap_or(false));
    let frame = |what: &str| uses(&format!(r#"(?i)allow\s*=\s*["'][^"']*\b{what}"#));
    let (cam, geo) = (uses(r"getUserMedia|mediaDevices|webkitGetUserMedia"), uses(r"navigator\.geolocation|\.geolocation\b|useGeolocation"));
    let mut v = Vec::new();
    for (name, used) in [("camera", cam), ("microphone", cam || uses(r"SpeechRecognition")), ("geolocation", geo)] {
        // A page from elsewhere is allowed to use it: whose, we can't tell, so leave it out.
        if !frame(name) { v.push(format!("{name}=({})", if used { "self" } else { "" })); }
    }
    if v.is_empty() { "payment=()".into() } else { v.join(", ") }
}

/// Harmless on any site: nobody else can frame it, no plug-ins, no changed base address.
pub const LIGHT: &str = "frame-ancestors 'self'; base-uri 'self'; object-src 'none'";

pub struct Policy {
    pub text: String,
    /// It limits which scripts may run.
    pub full: bool,
    /// Why it doesn't go further.
    pub because: Option<String>,
}

const LIBRARY_HOSTS: &[&str] = &["cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "code.jquery.com", "ajax.googleapis.com", "maxcdn.bootstrapcdn.com", "stackpath.bootstrapcdn.com", "cdn.plot.ly", "d3js.org"];

/// A Content-Security-Policy for the pages under `dir`, from what they load.
pub fn policy(texts: &HashMap<String, String>, dir: &str, built: bool) -> Policy {
    let light = |why: &str| Policy { text: LIGHT.into(), full: false, because: Some(why.into()) };
    let under = |f: &str| dir.is_empty() || f.starts_with(&format!("{dir}/"));
    let served: Vec<(&String, &String)> = texts.iter().filter(|(f, _)| under(f) && !crate::stack::aside(f) && !f.contains("helperbot-hardening/")).collect();
    let pages: Vec<_> = served.iter().filter(|(f, _)| [".html", ".htm"].contains(&extension(f).as_str())).collect();
    if pages.is_empty() { return light("there are no plain HTML pages to read"); }
    if built { return light("the pages are put together by a build step, so what they load isn't in the code"); }

    let host = |u: &str| rx(r"^(?:https?:)?//([\w.-]+(?::\d+)?)").captures(u).ok().flatten().map(|c| c[1].to_lowercase());
    let (mut script, mut style, mut font, mut frame, mut form, mut connect) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let (mut inline, mut any_connect, mut any_frame, mut eval) = (false, false, false, false);
    let mut code = String::new();
    for (_, t) in &pages {
        for c in rx(r"(?is)<script\b([^>]*)>(.*?)</script>").captures_iter(t).flatten() {
            let tag = c[1].to_string();
            if let Ok(Some(s)) = rx(r#"(?i)\bsrc\s*=\s*["']?([^"'\s>]+)"#).captures(&tag) {
                if let Some(h) = host(&s[1]) {
                    if !LIBRARY_HOSTS.contains(&h.as_str()) { return light(&format!("the script from {h} may load more scripts from places we can't see")); }
                    if rx(FREE).is_match(&s[1]).unwrap_or(false) { return light(&format!("{} needs more freedom than a strict policy gives", basename(&s[1]))); }
                    script.insert(h);
                } else if rx(FREE).is_match(basename(&s[1])).unwrap_or(false) { return light(&format!("{} needs more freedom than a strict policy gives", basename(&s[1]).split('?').next().unwrap_or(""))); }
            } else if !rx(r#"(?i)type\s*=\s*["'](application/(ld\+)?json|text/(template|x-|plain))"#).is_match(&tag).unwrap_or(false) && !c[2].trim().is_empty() { inline = true; code += &c[2]; code.push('\n'); }
        }
        if rx(r#"(?i)<[a-z][^>]*\son[a-z]+\s*=\s*["']|href\s*=\s*["']javascript:"#).is_match(t).unwrap_or(false) { inline = true; }
        for c in rx(r#"(?is)<link\b[^>]*>"#).find_iter(t).flatten() {
            let tag = c.as_str();
            if !rx(r"(?i)stylesheet").is_match(tag).unwrap_or(false) { continue; }
            if let Some(h) = rx(r#"(?i)href\s*=\s*["']([^"']+)"#).captures(tag).ok().flatten().and_then(|s| host(&s[1])) { if h == "fonts.googleapis.com" { font.insert("fonts.gstatic.com".to_string()); } else { font.insert(h.clone()); } style.insert(h); }
        }
        for c in rx(r#"(?i)<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)"#).captures_iter(t).flatten() { if let Some(h) = host(&c[1]) { frame.insert(h); } }
        for c in rx(r#"(?i)<form\b[^>]*\baction\s*=\s*["']([^"']+)"#).captures_iter(t).flatten() { if let Some(h) = host(&c[1]) { form.insert(h); } }
    }
    for (f, t) in &served {
        match extension(f).as_str() {
            ".js" | ".mjs" => { code += t; code.push('\n'); }
            ".css" => {}
            _ => continue,
        }
    }
    let css: Vec<&String> = served.iter().filter(|(f, _)| [".css", ".html", ".htm"].contains(&extension(f).as_str())).map(|x| x.1).collect();
    for t in css {
        for c in rx(r#"(?i)@import\s+(?:url\()?\s*["']?((?:https?:)?//[^"')\s;]+)"#).captures_iter(t).flatten() { if let Some(h) = host(&c[1]) { if h == "fonts.googleapis.com" { font.insert("fonts.gstatic.com".to_string()); } else { font.insert(h.clone()); } style.insert(h); } }
        for c in rx(r#"(?is)@font-face\s*\{(.*?)\}"#).captures_iter(t).flatten() { for u in rx(r#"url\(\s*["']?([^"')\s]+)"#).captures_iter(&c[1]).flatten() { if let Some(h) = host(&u[1]) { font.insert(h); } } }
    }
    let has = |p: &str| rx(p).is_match(&code).unwrap_or(false);
    // Scripts that bring in more scripts: fine if we can read from where.
    if has(r#"createElement\(\s*["'`]script["'`]"#) || has(r"importScripts\(|document\.write\(") || has(r#"\bimport\(\s*(?!["'`]\.?\.?/)"#) { return light("its own code loads more scripts while it runs"); }
    if has(r#"serviceWorker\.register"#) && has(r"importScripts") { return light("its service worker loads more scripts"); }
    if has(r"(?<![\w.$])eval\(|new Function\(|WebAssembly\.") { eval = true; }
    if has(r#"insertAdjacentHTML|innerHTML|outerHTML|setAttribute\(\s*["'`]on"#) && has(r#"["'`\s]on(click|change|input|submit|load|error|mouse\w+|key\w+)\s*=\s*\\?["'`]"#) { inline = true; }
    if has(r#"createElement\(\s*["'`]iframe|<iframe"#) { any_frame = true; }
    for c in rx(r#"["'`]((?:https?|wss?)://[\w.-]+(?::\d+)?)"#).captures_iter(&code).flatten() { let u = c[1].to_lowercase(); if !u.contains("www.w3.org") { connect.insert(u); } }
    for c in rx(r#"(?:\bfetch|\bnew WebSocket|\bnew EventSource|sendBeacon)\s*\(\s*([^,)\n]{1,80})|\.open\(\s*["'`]\w+["'`]\s*,\s*([^,)\n]{1,80})"#).captures_iter(&code).flatten() {
        let a = c.get(1).or(c.get(2)).map(|m| m.as_str().trim()).unwrap_or("");
        if !rx(r#"^["'`](https?:|wss?:|/|\.|[\w-]+[/.?"'`])"#).is_match(a).unwrap_or(false) { any_connect = true; }
    }
    if has(r"\baxios\b|XMLHttpRequest\b|\$\.(ajax|get|post)\(") { any_connect = true; }

    let list = |own: &str, more: &BTreeSet<String>| { let mut v = vec![own.to_string()]; v.extend(more.iter().map(|h| if h.contains("://") { h.clone() } else { format!("https://{h}") })); v.join(" ") };
    let mut script_src = list("'self'", &script);
    if inline { script_src += " 'unsafe-inline'"; }
    if eval { script_src += " 'unsafe-eval'"; }
    let connect_src = if any_connect { list("'self' https: wss: data: blob:", &connect.iter().filter(|u| u.starts_with("http:") || u.starts_with("ws:")).cloned().collect()) } else { list("'self' data: blob:", &connect) };
    let text = [
        "default-src 'self'".to_string(), format!("script-src {script_src}"), format!("style-src {}", list("'self' 'unsafe-inline'", &style)), format!("font-src {}", list("'self' data:", &font)),
        "img-src 'self' data: blob: https:".into(), "media-src 'self' data: blob: https:".into(), format!("connect-src {connect_src}"),
        format!("frame-src {}", if any_frame { "'self' https:".to_string() } else { list("'self'", &frame) }), "worker-src 'self' blob:".into(), "manifest-src 'self'".into(),
        format!("form-action {}", list("'self'", &form)), LIGHT.into(),
    ].join("; ");
    Policy { text, full: true, because: inline.then(|| "the pages have scripts written into them, so scripts inside a page stay allowed; move them into files to make it strict".to_string()) }
}

/// The headers a site should send, with values that fit it.
pub fn wanted(csp: &str, permissions: &str) -> Vec<(&'static str, String)> {
    vec![("Content-Security-Policy", csp.into()), ("X-Content-Type-Options", "nosniff".into()), ("X-Frame-Options", "SAMEORIGIN".into()), ("Referrer-Policy", "strict-origin-when-cross-origin".into()), ("Permissions-Policy", permissions.into())]
}

fn everywhere(source: &str) -> bool { matches!(source, "/(.*)" | "/(.*)?" | "/:path*" | "/:path(.*)" | "/:path(.*)?" | "(.*)" | "/.*") }

pub enum Vercel { Fine, CantAdd, New { text: String, added: Vec<String> } }

/// Their own vercel.json with the missing headers added and nothing else touched.
pub fn vercel(text: &str, want: &[(&'static str, String)]) -> Vercel {
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(text) else { return Vercel::CantAdd };
    // Vercel refuses a file that has both.
    if v.get("routes").is_some() || !v.is_object() { return Vercel::CantAdd; }
    let rules = v.get("headers").and_then(|h| h.as_array()).cloned().unwrap_or_default();
    let pairs = |all: bool| -> Vec<(String, String)> { rules.iter().filter(|r| !all || r["source"].as_str().is_some_and(everywhere)).flat_map(|r| r["headers"].as_array().cloned().unwrap_or_default()).filter_map(|h| Some((h["key"].as_str()?.to_lowercase(), h["value"].as_str()?.to_string()))).collect() };
    let (sent, some) = (pairs(true), pairs(false));
    let csp = some.iter().find(|h| h.0 == "content-security-policy").map(|h| h.1.clone());
    let missing: Vec<(&str, String)> = want.iter().filter(|(k, _)| {
        let k = k.to_lowercase();
        if k == "content-security-policy" { return csp.is_none(); }
        if k == "x-frame-options" && csp.as_deref().is_some_and(|c| c.contains("frame-ancestors")) { return false; }
        !sent.iter().any(|h| h.0 == k)
    }).map(|(k, x)| (*k, x.clone())).collect();
    if missing.is_empty() { return Vercel::Fine; }
    let new: Vec<serde_json::Value> = missing.iter().map(|(k, x)| serde_json::json!({"key": k, "value": x})).collect();
    let theirs = v.get("headers").is_none();
    let o = v.as_object_mut().unwrap();
    let list = o.entry("headers").or_insert_with(|| serde_json::json!([]));
    let Some(list) = list.as_array_mut() else { return Vercel::CantAdd };
    match list.iter_mut().find(|r| r["source"].as_str().is_some_and(everywhere) && r.get("has").is_none() && r.get("missing").is_none()).and_then(|r| r["headers"].as_array_mut()) {
        Some(h) => h.extend(new),
        // First in the list, so a rule of theirs for one page still wins.
        None => list.insert(0, serde_json::json!({"source": "/(.*)", "headers": new})),
    }
    let neat = splice(text, &missing, theirs).filter(|t| serde_json::from_str::<serde_json::Value>(t).is_ok_and(|x| x == v));
    Vercel::New { text: neat.unwrap_or_else(|| serde_json::to_string_pretty(&v).unwrap() + "\n"), added: missing.iter().map(|m| m.0.to_string()).collect() }
}

/// Writes the new headers into the text itself, so that nothing else in the file moves. Whether that worked out
/// is checked by the caller.
fn splice(text: &str, new: &[(&str, String)], first: bool) -> Option<String> {
    let one = |k: &str, x: &str| format!("{{ \"key\": {}, \"value\": {} }}", serde_json::json!(k), serde_json::json!(x));
    if first {
        let end = text.rfind('}')?;
        let body = text[..end].trim_end();
        let pad = text.lines().find_map(|l| { let t = l.trim_start(); (t.starts_with('"') && t.len() < l.len()).then(|| l[..l.len() - t.len()].to_string()) }).unwrap_or_else(|| "  ".into());
        let list = new.iter().map(|(k, x)| format!("{pad}{pad}{pad}{pad}{}", one(k, x))).collect::<Vec<_>>().join(",\n");
        return Some(format!("{body}{}\n{pad}\"headers\": [\n{pad}{pad}{{\n{pad}{pad}{pad}\"source\": \"/(.*)\",\n{pad}{pad}{pad}\"headers\": [\n{list}\n{pad}{pad}{pad}]\n{pad}{pad}}}\n{pad}]\n}}\n", if body.ends_with('{') { "" } else { "," }));
    }
    let source = rx(r#""source"\s*:\s*"([^"]*)""#).captures_iter(text).flatten().find(|c| everywhere(&c[1]))?.get(0)?.end();
    let open = source + rx(r#""headers"\s*:\s*\["#).find(&text[source..]).ok()??.end();
    let (mut deep, mut quoted, mut skip, mut end) = (1, false, false, None);
    for (i, c) in text[open..].char_indices() {
        if skip { skip = false; continue; }
        match c { '\\' if quoted => skip = true, '"' => quoted = !quoted, '[' if !quoted => deep += 1, ']' if !quoted => { deep -= 1; if deep == 0 { end = Some(open + i); break; } } _ => {} }
    }
    let end = end?;
    let body = text[open..end].trim_end();
    let last = body.lines().rev().find(|l| !l.trim().is_empty())?;
    let line = &text[..open + body.len()];
    let line = &line[line.rfind('\n').map_or(0, |i| i + 1)..];
    let pad: String = line.chars().take_while(|c| c.is_whitespace()).collect();
    let _ = last;
    Some(format!("{}{},\n{}{}", &text[..open], body, new.iter().map(|(k, x)| format!("{pad}{}", one(k, x))).collect::<Vec<_>>().join(",\n"), &text[open + body.len()..]))
}

/// The `_headers` file that Netlify and Cloudflare Pages read.
pub fn static_file(want: &[(&'static str, String)]) -> String {
    let mut t = String::from("# Added by Helper Bot: security headers. Netlify and Cloudflare Pages read this file from the folder\n# they publish. The policy lists what the pages load now; add a host here when you add one to a page.\n/*\n");
    for (k, v) in want { t += &format!("  {k}: {v}\n"); }
    t
}

/// Does a source list of a policy allow this address?
fn allows(list: &str, url: &str) -> bool {
    let url = if let Some(r) = url.strip_prefix("//") { format!("https://{r}") } else { url.to_string() };
    let scheme = url.split_once(':').map(|x| x.0).filter(|x| !x.contains(['/', '.', '?', '#']));
    let host = url.split_once("://").map(|x| x.1.split(['/', '?', '#']).next().unwrap_or("").to_lowercase());
    list.split_whitespace().any(|s| match s {
        "*" => !matches!(scheme, Some("data" | "blob")),
        "'self'" => scheme.is_none(),
        _ if s.ends_with(':') => scheme.is_some_and(|x| s[..s.len() - 1] == *x || s == "https:" && x == "wss"),
        _ => s.split_once("://").is_some_and(|(k, h)| scheme == Some(k) && host.as_deref().is_some_and(|x| x == h || h.strip_prefix('*').is_some_and(|e| x.ends_with(e)))),
    })
}

/// Checks a finished header file against the pages it is for, without looking at how it was made: how many
/// things the pages load, and which of them the policy would stop.
pub fn blocked(file: &str, texts: &HashMap<String, String>, dir: &str) -> (usize, Vec<String>) {
    let csp = match serde_json::from_str::<serde_json::Value>(file) {
        Ok(v) => v["headers"].as_array().into_iter().flatten().filter(|r| r["source"].as_str().is_some_and(everywhere)).flat_map(|r| r["headers"].as_array().cloned().unwrap_or_default())
            .find(|h| h["key"].as_str().is_some_and(|k| k.eq_ignore_ascii_case("content-security-policy"))).and_then(|h| h["value"].as_str().map(String::from)),
        Err(_) => file.lines().find_map(|l| l.trim().strip_prefix("Content-Security-Policy:")).map(String::from),
    };
    let Some(csp) = csp else { return (0, vec![]) };
    // Their own policy, left as it was.
    if texts.iter().any(|(f, t)| basename(f) == "vercel.json" && t.contains(&csp)) { return (0, vec![]); }
    let rules: HashMap<String, String> = csp.split(';').filter_map(|d| { let d = d.trim(); let (k, v) = d.split_once(' ').unwrap_or((d, "")); (!k.is_empty()).then(|| (k.to_lowercase(), v.to_string())) }).collect();
    let (mut n, mut bad) = (0, Vec::new());
    let mut look = |kind: &str, what: &str| {
        let Some(list) = rules.get(kind).or_else(|| if kind == "form-action" { None } else { rules.get("default-src") }) else { n += 1; return };
        n += 1;
        let ok = if what == "inline" { list.contains("'unsafe-inline'") } else { allows(list, what) };
        if !ok { bad.push(if what == "inline" { "a script written into a page".to_string() } else { format!("`{}`", what.chars().take(80).collect::<String>()) }); }
    };
    let mut names: Vec<&String> = texts.keys().filter(|f| (dir.is_empty() || f.starts_with(&format!("{dir}/"))) && !crate::stack::aside(f) && !f.contains("helperbot-hardening/")).collect();
    names.sort();
    for f in names {
        let (t, ext) = (&texts[f], extension(f));
        if [".html", ".htm"].contains(&ext.as_str()) {
            for c in rx(r#"(?is)<script\b([^>]*)>(.*?)</script>"#).captures_iter(t).flatten() {
                match rx(r#"(?i)\bsrc\s*=\s*["']?([^"'\s>]+)"#).captures(&c[1]).ok().flatten() {
                    Some(s) => look("script-src", &s[1]),
                    None if !c[2].trim().is_empty() && !rx(r"(?i)json|text/(?:template|x-|plain)").is_match(&c[1]).unwrap_or(false) => look("script-src", "inline"),
                    None => {}
                }
            }
            for c in rx(r"(?is)<(link|iframe|img)\b[^>]*>").captures_iter(t).flatten() {
                let (tag, kind) = (c[0].to_string(), c[1].to_lowercase());
                if kind == "link" && !rx(r"(?i)stylesheet").is_match(&tag).unwrap_or(false) { continue; }
                let Some(u) = rx(r#"(?i)\b(?:href|src)\s*=\s*["']([^"'{}<]+)["']"#).captures(&tag).ok().flatten() else { continue };
                look(match kind.as_str() { "link" => "style-src", "iframe" => "frame-src", _ => "img-src" }, &u[1]);
            }
            for c in rx(r#"(?i)<form\b[^>]*\baction\s*=\s*["']([^"'{}<]+)["']"#).captures_iter(t).flatten() { look("form-action", &c[1]); }
        }
        if [".js", ".mjs", ".html", ".htm"].contains(&ext.as_str()) {
            for c in rx(r#"(?:\bfetch|\bnew WebSocket|\bnew EventSource|\bsendBeacon)\s*\(\s*["'`]([^"'`$\s]+)["'`]"#).captures_iter(t).flatten() { look("connect-src", &c[1]); }
        }
        if [".css", ".html", ".htm"].contains(&ext.as_str()) {
            for c in rx(r"(?is)@font-face\s*\{(.*?)\}").captures_iter(t).flatten() { for u in rx(r#"url\(\s*["']?([^"')\s]+)"#).captures_iter(&c[1]).flatten() { look("font-src", &u[1]); } }
        }
    }
    (n, bad)
}

/// Where the pages of a project on Netlify are published from.
pub fn publish_dir(texts: &HashMap<String, String>) -> Option<String> {
    let (f, t) = texts.iter().filter(|(f, _)| basename(f) == "netlify.toml" && !crate::stack::aside(f)).min_by_key(|x| x.0.len())?;
    let p = rx(r#"(?m)^\s*publish\s*=\s*["']([^"']+)["']"#).captures(t).ok()??[1].trim_matches(['/', '.']).to_string();
    let d = dirname(f);
    Some(if d.is_empty() || p.is_empty() { format!("{d}{p}") } else { format!("{d}/{p}") })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn site(files: &[(&str, &str)]) -> HashMap<String, String> { files.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect() }

    #[test]
    fn keeps_what_the_site_already_sends() {
        let own = r#"{"rewrites":[],"headers":[{"source":"/(.*)","headers":[{"key":"Content-Security-Policy","value":"default-src 'self'; frame-ancestors 'none'"},{"key":"Referrer-Policy","value":"same-origin"}]},{"source":"/static/(.*)","headers":[{"key":"Cache-Control","value":"x"}]}]}"#;
        let Vercel::New { text, added } = vercel(own, &wanted("OURS", "camera=()")) else { panic!() };
        assert_eq!(added, ["X-Content-Type-Options", "Permissions-Policy"]);
        assert!(text.contains("default-src 'self'; frame-ancestors 'none'") && text.contains("\"same-origin\"") && !text.contains("OURS") && !text.contains("X-Frame-Options"));
        assert!(text.find("rewrites").unwrap() < text.find("headers").unwrap(), "their order is kept");
        // Again on the result: nothing left to add.
        assert!(matches!(vercel(&text, &wanted("OURS", "camera=()")), Vercel::Fine));
        assert!(matches!(vercel(r#"{"routes":[]}"#, &wanted("x", "y")), Vercel::CantAdd));
    }

    #[test]
    fn a_rule_for_one_page_still_wins() {
        let Vercel::New { text, .. } = vercel(r#"{"headers":[{"source":"/embed","headers":[{"key":"X-Frame-Options","value":"ALLOWALL"}]}]}"#, &wanted("P", "Q")) else { panic!() };
        assert!(text.find("/(.*)").unwrap() < text.find("/embed").unwrap());
    }

    #[test]
    fn the_policy_fits_the_pages() {
        let s = site(&[("index.html", r#"<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter"><script src="app.js"></script><video><source src="https://v.example/x.mp4"></video>"#), ("app.js", "fetch('/api/x'); fetch('https://api.example.com/v1')")]);
        let p = policy(&s, "", false);
        assert!(p.full && p.text.contains("script-src 'self';") && p.text.contains("https://fonts.gstatic.com") && p.text.contains("connect-src 'self' data: blob: https://api.example.com;"), "{}", p.text);
        // Handlers written into the page need their freedom; analytics could load anything.
        assert!(policy(&site(&[("index.html", "<button onclick=\"go()\">x</button>")]), "", false).text.contains("'unsafe-inline'"));
        assert_eq!(policy(&site(&[("index.html", "<script src=\"https://www.googletagmanager.com/gtag/js\"></script>")]), "", false).text, LIGHT);
        assert_eq!(policy(&s, "", true).text, LIGHT);
    }

    #[test]
    fn leaves_the_camera_to_a_site_that_uses_it() {
        assert_eq!(permissions(&site(&[("a.js", "navigator.mediaDevices.getUserMedia({video:true})")])), "camera=(self), microphone=(self), geolocation=()");
        assert_eq!(permissions(&site(&[("a.html", "<iframe allow=\"camera; microphone\" src=\"https://meet.example\">")])), "geolocation=()");
    }
}
