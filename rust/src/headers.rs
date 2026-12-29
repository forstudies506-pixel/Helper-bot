//! Security headers that fit the site they are for. A copied-in policy either protects nothing or breaks
//! the page, so this one is made from what the pages really load, and says less when it can't be sure.
use crate::util::{basename, dirname, extension, rx};
use std::collections::{BTreeSet, HashMap};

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
                    if rx(r"(?i)alpine|vue(?!.*runtime)|babel|angular|mathjax|tailwind|htmx|petite|jsrender|underscore|lodash|handlebars").is_match(&s[1]).unwrap_or(false) { return light(&format!("{} needs more freedom than a strict policy gives", basename(&s[1]))); }
                    script.insert(h);
                }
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
    let o = v.as_object_mut().unwrap();
    let list = o.entry("headers").or_insert_with(|| serde_json::json!([]));
    let Some(list) = list.as_array_mut() else { return Vercel::CantAdd };
    match list.iter_mut().find(|r| r["source"].as_str().is_some_and(everywhere) && r.get("has").is_none() && r.get("missing").is_none()).and_then(|r| r["headers"].as_array_mut()) {
        Some(h) => h.extend(new),
        // First in the list, so a rule of theirs for one page still wins.
        None => list.insert(0, serde_json::json!({"source": "/(.*)", "headers": new})),
    }
    Vercel::New { text: serde_json::to_string_pretty(&v).unwrap() + "\n", added: missing.iter().map(|m| m.0.to_string()).collect() }
}

/// The `_headers` file that Netlify and Cloudflare Pages read.
pub fn static_file(want: &[(&'static str, String)]) -> String {
    let mut t = String::from("# Added by Helper Bot: security headers. Netlify and Cloudflare Pages read this file from the folder\n# they publish. The policy lists what the pages load now; add a host here when you add one to a page.\n/*\n");
    for (k, v) in want { t += &format!("  {k}: {v}\n"); }
    t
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
