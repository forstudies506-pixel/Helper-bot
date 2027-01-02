//! Threat view: map entry points and sort every finding into way-in / way-out / run-code.
use crate::model::*;
use crate::scan::{self, ScanResult};
use crate::util::{basename, extension, rx};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};

pub const WAY_IN: &str = "way_in";
pub const WAY_OUT: &str = "way_out";
pub const RUN_CODE: &str = "run_code";

pub fn group_title(g: &str) -> &'static str {
    match g {
        WAY_IN => "Ways in: an attacker can get access",
        WAY_OUT => "Ways out: data or information can leak",
        _ => "Ways to run code: malware or a virus can attack the server",
    }
}

const INPUT_METHODS: [&str; 6] = ["POST", "PUT", "PATCH", "DELETE", "ALL", "ANY"];
const AUTH_HINT: &str = r#"(?i)auth|login_required|jwt_required|requireAdmin|requireUser|isAuthenticated|verifyToken|protect\b|ensureLoggedIn|isLoggedIn|loggedIn\b|CurrentUser|current_user|passport\.authenticate|Depends\(.*(user|auth)"#;
const RATE_HINT: &str = r#"(?i)dosProtect\(|helperbot_security import|rateLimit|rate-limit|rate_limit|limiter|slowapi|flask_limiter|throttle|too many requests|\b429\b"#;

fn cwe_groups(cwe: &str) -> BTreeSet<&'static str> {
    let mut s = BTreeSet::new();
    let mut add = |g: &'static str| {
        s.insert(g);
    };
    match cwe {
        "CWE-306" | "CWE-307" | "CWE-287" | "CWE-347" | "CWE-352" | "CWE-770" | "CWE-338" | "CWE-1327" | "CWE-1392" => add(WAY_IN),
        "CWE-693" | "CWE-798" | "CWE-1004" | "CWE-942" | "CWE-79" | "CWE-22" | "CWE-732" | "CWE-943" | "CWE-611" => {
            add(WAY_IN);
            add(WAY_OUT);
        }
        "CWE-89" => {
            add(WAY_IN);
            add(WAY_OUT);
            add(RUN_CODE);
        }
        "CWE-538" | "CWE-209" | "CWE-200" | "CWE-319" | "CWE-922" | "CWE-328" | "CWE-295" | "CWE-497" | "CWE-532" | "CWE-311" | "CWE-312" | "CWE-530" | "CWE-527" => add(WAY_OUT),
        "CWE-78" | "CWE-94" | "CWE-95" | "CWE-502" | "CWE-98" | "CWE-434" | "CWE-494" | "CWE-506" | "CWE-507" => add(RUN_CODE),
        "CWE-829" => {
            add(RUN_CODE);
            add(WAY_OUT);
        }
        "CWE-1395" => {
            add(RUN_CODE);
            add(WAY_IN);
            add(WAY_OUT);
        }
        "CWE-489" => {
            add(RUN_CODE);
            add(WAY_OUT);
        }
        "CWE-284" | "CWE-269" => add(WAY_IN),
        "CWE-250" => {
            add(RUN_CODE);
            add(WAY_IN);
        }
        "CWE-draft" => {
            add(WAY_IN);
            add(RUN_CODE);
        }
        "CWE-1336" => {
            add(RUN_CODE);
            add(WAY_IN);
        }
        _ => {}
    }
    s
}

const PROJECT_NO_GROUP: [&str; 3] = ["PRJ-NO-README", "PRJ-NO-CI", "PRJ-NO-TESTS"];

pub fn classify(f: &Finding) -> Vec<String> {
    if let Some(ref pg) = f.preset_groups {
        let mut v = pg.clone();
        v.sort();
        return v;
    }
    if PROJECT_NO_GROUP.contains(&f.rule.as_str()) {
        return Vec::new();
    }
    let mut groups: BTreeSet<&'static str> = BTreeSet::new();
    for caps in rx(r#"CWE-\d+"#).find_iter(&f.cwe).flatten().map(|m| m.as_str().to_string()).collect::<Vec<_>>() {
        for g in cwe_groups(&caps) {
            groups.insert(g);
        }
    }
    if groups.is_empty() && (f.rule.starts_with("SEC-") || f.rule.starts_with("GITLEAKS")) {
        groups.insert(WAY_IN);
        groups.insert(WAY_OUT);
    }
    if groups.is_empty() && (f.rule.starts_with("DEP-") || f.rule.starts_with("NPM-")) {
        groups.insert(RUN_CODE);
        groups.insert(WAY_IN);
        groups.insert(WAY_OUT);
    }
    if groups.is_empty() {
        return vec![WAY_OUT.to_string()];
    }
    groups.into_iter().map(|s| s.to_string()).collect()
}

#[derive(Clone, Serialize)]
pub struct EntryPoint {
    pub kind: String,
    pub method: String,
    pub path: String,
    pub file: String,
    pub line: usize,
    pub auth: bool,
    pub takes_input: bool,
}

fn line_of(text: &str, byte_off: usize) -> usize {
    text[..byte_off.min(text.len())].matches('\n').count() + 1
}

pub fn find_entry_points(files: &[String], texts: &HashMap<String, String>) -> Vec<EntryPoint> {
    let mut eps = Vec::new();
    let auth_rx = rx(AUTH_HINT);
    let add = |kind: &str, method: &str, path: &str, rel: &str, line: usize, ctx: &str, takes: Option<bool>, eps: &mut Vec<EntryPoint>| {
        let method = method.to_uppercase();
        let takes_input = takes.unwrap_or_else(|| INPUT_METHODS.contains(&method.as_str()));
        eps.push(EntryPoint {
            kind: kind.to_string(),
            method: method.clone(),
            path: path.to_string(),
            file: rel.to_string(),
            line,
            auth: auth_rx.is_match(ctx).unwrap_or(false),
            takes_input,
        });
    };

    let js_route = rx(r#"\b(app|router|server)\.(get|post|put|patch|delete|all)\(\s*['"`]([^'"`]+)"#);
    let py_route = rx(r#"@(\w+)\.(route|get|post|put|patch|delete)\(\s*['"]([^'"]+)['"](.*)"#);
    let py_methods = rx(r#"methods\s*=\s*\[([^\]]*)\]"#);
    let do_handler = rx(r#"(?m)^(\s*)def do_(GET|POST|PUT|PATCH|DELETE)\b.*$"#);
    let req_js = rx(r#"req\.(query|params|body|files?)"#);
    let req_py = rx(r#"request\.(args|form|json|files|get_json|values)"#);

    for rel in files {
        let text = &texts[rel];
        let lines: Vec<&str> = text.lines().collect();
        let ext = extension(rel);
        if [".js", ".ts", ".mjs", ".cjs"].contains(&ext.as_str()) {
            for (i, l) in lines.iter().enumerate() {
                if let Ok(Some(caps)) = js_route.captures(l) {
                    let method = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                    let path = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                    let hi = (i + 8).min(lines.len());
                    let window = lines[i..hi].join("\n");
                    let takes = INPUT_METHODS.contains(&method.to_uppercase().as_str()) || req_js.is_match(&window).unwrap_or(false);
                    add("express route", method, path, rel, i + 1, l, Some(takes), &mut eps);
                }
            }
            // A server without a framework compares the address itself.
            if rx(r#"createServer\(|\breq\.method\b"#).is_match(text).unwrap_or(false) {
                let by_hand = rx(r#"\b(?:pathname|req\.url|route|path)\s*===?\s*['"`](/[\w./:-]*)['"`]"#);
                let how = rx(r#"\bmethod\s*===?\s*['"`]([A-Z]+)['"`]"#);
                let mut refuses = false; // once it has answered 401, what follows needs a login
                for (i, l) in lines.iter().enumerate() {
                    if rx(r"\b401\b").is_match(l).unwrap_or(false) && rx(r"\breturn\b").is_match(l).unwrap_or(false) && !by_hand.is_match(l).unwrap_or(false) { refuses = true; }
                    if let Ok(Some(c)) = by_hand.captures(l) {
                        let m = how.captures(l).ok().flatten().map(|m| m[1].to_string()).unwrap_or_else(|| "GET".into());
                        let takes = INPUT_METHODS.contains(&m.as_str());
                        add("node server", &m, &c[1], rel, i + 1, if refuses { "requireUser" } else { l }, Some(takes), &mut eps);
                    }
                }
            }
        } else if ext == ".py" {
            for (i, l) in lines.iter().enumerate() {
                if let Ok(Some(caps)) = py_route.captures(l) {
                    let mut meth = caps.get(2).map(|m| m.as_str().to_string()).unwrap_or_default();
                    let rest = caps.get(4).map(|m| m.as_str()).unwrap_or("");
                    if meth == "route" {
                        meth = py_methods
                            .captures(rest)
                            .ok()
                            .flatten()
                            .and_then(|c| c.get(1).map(|m| {
                                m.as_str().split(',').map(|x| x.trim().trim_matches(|ch| ch == '\'' || ch == '"' || ch == ' ')).collect::<Vec<_>>().join(",")
                            }))
                            .unwrap_or_else(|| "GET".to_string());
                    }
                    let lo = i.saturating_sub(4);
                    // FastAPI names the signed-in user among the arguments, a few lines further on.
                    let end = (i + 1..(i + 12).min(lines.len())).find(|k| lines[*k].trim_end().ends_with(':')).unwrap_or(i + 1);
                    let ctx = lines[lo..(end + 1).min(lines.len())].join("\n");
                    let body = lines[i..(i + 15).min(lines.len())].join("\n");
                    let mu = meth.to_uppercase();
                    let takes = INPUT_METHODS.iter().any(|m| mu.contains(m)) || req_py.is_match(&body).unwrap_or(false);
                    add("python route", &meth, caps.get(3).map(|m| m.as_str()).unwrap_or(""), rel, i + 1, &ctx, Some(takes), &mut eps);
                }
            }
            for m in do_handler.captures_iter(text).flatten() {
                let whole = m.get(0).unwrap();
                let indent = m.get(1).map(|x| x.as_str()).unwrap_or("");
                let meth = m.get(2).map(|x| x.as_str()).unwrap_or("");
                let rest = &text[whole.end()..];
                let nxt = rx(&format!(r#"(?m)^{}(def |@)"#, fancy_regex::escape(indent)));
                let body = match nxt.find(rest).ok().flatten() {
                    Some(mm) => &rest[..mm.start()],
                    None => rest,
                };
                let path_rx = rx(r#"path\s*(?:==|!=)\s*["'](/[^"']*)["']"#);
                let mut paths: Vec<String> = path_rx.captures_iter(body).flatten().filter_map(|c| c.get(1).map(|m| m.as_str().to_string())).collect();
                paths.sort();
                paths.dedup();
                let takes = rx(r#"rfile|_read_json|parse_qs|query"#).is_match(body).unwrap_or(false);
                let hl = line_of(text, whole.start());
                let plist = if paths.is_empty() { vec!["(any path)".to_string()] } else { paths };
                for p in plist {
                    add("python http.server handler", meth, &p, rel, hl, body, Some(takes), &mut eps);
                }
            }
        } else if ext == ".php" {
            if rx(r#"\$_(GET|POST|REQUEST|COOKIE|FILES)"#).is_match(text).unwrap_or(false) {
                let ctx = truncate(text, 2000);
                add("php page", if rx(r"\$_(POST|FILES|REQUEST)").is_match(text).unwrap_or(false) { "POST" } else { "GET" }, &format!("/{rel}"), rel, 1, &ctx, Some(true), &mut eps);
            }
        } else if ext == ".html" || ext == ".htm" {
            for m in rx(r#"(?s)<form\b[^>]*>"#).find_iter(text).flatten() {
                let tag = m.as_str();
                let line = line_of(text, m.start());
                let action = rx(r#"action=["']([^"']*)"#).captures(tag).ok().flatten().and_then(|c| c.get(1).map(|x| x.as_str().to_string()));
                let method = rx(r#"method=["']([^"']*)"#).captures(tag).ok().flatten().and_then(|c| c.get(1).map(|x| x.as_str().to_string()));
                add("html form", &method.unwrap_or_else(|| "GET".into()), &action.unwrap_or_else(|| "(same page)".into()), rel, line, "", Some(true), &mut eps);
            }
        }
        if rel.starts_with("api/") && [".py", ".js", ".ts"].contains(&ext.as_str()) {
            let reads = rx(r#"rfile|request\.|req\.(body|query)|_read_json|json\(\)"#).is_match(text).unwrap_or(false);
            let kind = if reads { "serverless function".to_string() } else { "serverless function (reuses a handler above)".to_string() };
            let stem = rel.rsplit_once('.').map(|(a, _)| a).unwrap_or(rel);
            add(&kind, "ANY", &format!("/{stem}"), rel, 1, text, Some(reads), &mut eps);
        }
    }
    eps
}

fn tf(rid: &str, sev: &str, cwe: &str, title: &str, explain: &str, fix: &str, file: &str, line: usize, snippet: &str, groups: Option<Vec<String>>) -> Finding {
    let mut f = finding(rid, sev, cwe, "", title, explain, fix, file, line, snippet, None, "report", "threats");
    f.preset_groups = groups;
    f
}

static SECRET_WORD: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"(?i)password|passwd|pwd|secret|token|jwt|api_?key|access_?key|private_?key").expect("fixed pattern"));

/// Is a password, token or key itself printed, rather than a sentence about one?
fn logs_a_secret(line: &str, ext: &str) -> bool {
    let call = match ext {
        ".js" | ".jsx" | ".ts" | ".tsx" | ".mjs" | ".cjs" | ".vue" | ".svelte" => r"\b(?:console\.(?:log|info|debug|warn|error)|logger\.\w+|log\.\w+)\(",
        ".py" => r"(?<![\w.])(?:print|logger\.\w+|logging\.\w+|log\.\w+)\(",
        ".java" | ".kt" => r"\b(?:System\.out\.print(?:ln|f)?|log(?:ger)?\.\w+)\(",
        ".php" => r"\berror_log\(", ".rb" => r"\b(?:puts|logger\.\w+)\b", ".go" => r"\b(?:fmt|log)\.Print\w*\(", ".cs" => r"\b(?:Console\.WriteLine|_?logger\.\w+)\(",
        _ => return false,
    };
    let Ok(Some(m)) = rx(call).find(line) else { return false };
    let args = &line[m.end()..];
    // Keep ${value} and {value}, drop the words around them.
    let mut kept: String = rx(r"\$\{([^}]*)\}").captures_iter(args).flatten().map(|c| format!("{} ", &c[1])).collect();
    if ext == ".py" { kept += &rx(r#"f(["'])(.*?)\1"#).captures_iter(args).flatten().flat_map(|c| rx(r"\{([^{}:!]*)").captures_iter(&c[2]).flatten().map(|x| format!("{} ", &x[1])).collect::<Vec<_>>()).collect::<String>(); }
    kept += &rx(r#"(["'`])(?:\\.|(?!\1).)*\1"#).replace_all(args, " ");
    rx(r"(?i)(?<![\w])(?:[\w.]*[._])?(password|passwd|pwd|secret|token|jwt|api_?key|access_?key|private_?key)(?![\w(]|\s*(?:\.length|\?|[=!]==?\s*(?:null|undefined|None)|is\s+(?:not\s+)?None))").is_match(&kept).unwrap_or(false)
}

/// Problems that show in how the project is put together: what is open, what it loads, how it is served.
pub fn extra_checks(files: &[String], texts: &HashMap<String, String>, eps: &[EntryPoint], scope: &crate::scope::Scope) -> Vec<Finding> {
    let mut out = Vec::new();
    // Words in a README or a test say nothing about what the app does.
    let any_file = |pat: &str| texts.iter().any(|(f, t)| !scope.aside(f) && !crate::scope::ours(f) && rx(pat).is_match(t).unwrap_or(false));
    let has_rate = any_file(RATE_HINT);
    let has_prod_server = any_file(r#"gunicorn|waitress|uwsgi|hypercorn"#);
    let login_rx = rx(r#"(?i)login|signin|sign-in|signup|register|reset|\btoken\b|\bauth\b"#);

    if let Some(e) = eps.iter().find(|e| !has_rate && e.kind != "html form" && e.kind != "express route" && !scope.aside(&e.file) && e.method.split(',').any(|m| m == "POST" || m == "ANY") && login_rx.is_match(&e.path).unwrap_or(false)) {
        out.push(tf("TH-LOGIN-NO-LIMIT", "high", "CWE-307", "Login has no rate limit",
            "An attacker can try thousands of passwords a minute against a real account.",
            "Make someone wait after about 10 failed logins, counted for each visitor.", &e.file, e.line, "", None));
    }

    // One finding for the whole app: the cure is one limit in front of everything.
    let mut open: Vec<&EntryPoint> = Vec::new();
    for ep in eps {
        if ep.takes_input && !ep.auth && !has_rate && ep.kind != "html form" && !scope.aside(&ep.file) && INPUT_METHODS.iter().any(|m| ep.method.split(',').any(|x| x == *m)) && !login_rx.is_match(&ep.path).unwrap_or(false) && !open.iter().any(|o| o.path == ep.path && o.method == ep.method) { open.push(ep); }
    }
    if let Some(first) = open.first() {
        let named: Vec<String> = open.iter().take(4).map(|e| format!("{} {}", e.method, e.path)).collect();
        let title = if open.len() == 1 { format!("Public endpoint {} accepts input with no rate limit", named[0]) } else { format!("{} public endpoints accept input with no rate limit", open.len()) };
        out.push(tf("TH-PUBLIC-NO-LIMIT", "medium", "CWE-770", &title,
            &format!("Anyone on the internet can call {} as often as they like. Bots can flood it, run up your hosting bill and take the site down.{}", if open.len() == 1 { "this" } else { "these" }, if open.len() > 1 { format!(" They are {}{}.", named.join(", "), if open.len() > 4 { format!(" and {} more", open.len() - 4) } else { String::new() }) } else { String::new() }),
            "Add a rate limit (in the app, or your host's firewall such as Vercel Firewall or AWS WAF) and require login if the data is private.",
            &first.file, first.line, "", None));
    }

    let mut loaded: HashSet<String> = HashSet::new();
    let tag_rx = rx(r#"(?is)<(script|link)\b[^>]*>"#);
    let src_rx = rx(r#"(?:src|href)=["'](https?://[^"']+)"#);
    let host_rx = rx(r#"https?://([^/]+)"#);
    for rel in files {
        let text = &texts[rel];
        let ext = extension(rel);
        let lines: Vec<&str> = text.lines().collect();
        if ext == ".html" || ext == ".htm" {
            for m in tag_rx.find_iter(text).flatten() {
                let tag = m.as_str();
                let kind = rx(r#"(?i)^<(script|link)"#).captures(tag).ok().flatten().and_then(|c| c.get(1).map(|x| x.as_str().to_lowercase())).unwrap_or_default();
                let src = match src_rx.captures(tag).ok().flatten().and_then(|c| c.get(1).map(|x| x.as_str().to_string())) {
                    Some(s) => s,
                    None => continue,
                };
                if tag.contains("integrity=") {
                    continue;
                }
                if kind == "link" && !tag.contains("stylesheet") {
                    continue;
                }
                if src.contains("fonts.googleapis.com") {
                    continue;
                }
                // The same library on twenty pages is one thing to fix.
                if !scope.aside(rel) && !loaded.insert(src.clone()) { continue; }
                let line = line_of(text, m.start());
                let host = host_rx.captures(&src).ok().flatten().and_then(|c| c.get(1).map(|x| x.as_str().to_string())).unwrap_or_default();
                let is_script = kind == "script";
                let mut f = tf("TH-NO-SRI", if is_script { "medium" } else { "low" }, "CWE-829",
                    &format!("{} from {host} loaded without an integrity hash", if is_script { "Script" } else { "Stylesheet" }),
                    if is_script { "If that site is hacked, the attacker's code runs inside your page and can steal what visitors type." }
                    else { "If that site is hacked or changes the file, it can alter your page or track visitors." },
                    "Host the file yourself, or add an integrity=\"sha384-...\" hash with crossorigin=\"anonymous\".",
                    rel, line, &tag.replace('\n', " "), if is_script { None } else { Some(vec![WAY_OUT.to_string()]) });
                if is_script && crate::sri::fits(&src) { f.fixer = Some("sri".into()); }
                out.push(f);
            }
        }
        let (multer, py_upload, php_upload) = (text.contains("multer("), ext == ".py" && text.contains("request.files") && !text.contains("secure_filename"), text.contains("move_uploaded_file("));
        // In a script or a build file it runs. In a program's text it is only words.
        let runs = [".sh", ".bash", ".yml", ".yaml", ".toml"].contains(&ext.as_str()) || crate::scan::is_dockerfile(&basename(rel).to_lowercase()) || ["package.json", "Makefile"].contains(&basename(rel));
        let prints = SECRET_WORD.is_match(text);
        for (i, l) in lines.iter().enumerate().filter(|_| multer || py_upload || php_upload || runs || prints) {
            let s = l.trim();
            if s.starts_with('#') || s.starts_with("//") {
                continue;
            }
            if multer && rx(r#"\bmulter\("#).is_match(l).unwrap_or(false) && !rx(r#"fileFilter|limits"#).is_match(&lines[i..(i + 6).min(lines.len())].join("\n")).unwrap_or(false) {
                out.push(tf("TH-UPLOAD", "high", "CWE-434", "File upload with no type or size check",
                    "An attacker can upload a script or malware and, if it is served or run, take over the server.",
                    "Set limits.fileSize and a fileFilter allow-list, store uploads outside the web root (for example a private S3 bucket) and give them random names.",
                    rel, i + 1, l, None));
            }
            if py_upload && rx(r#"\.save\(.*\bfilename\b"#).is_match(l).unwrap_or(false) {
                out.push(tf("TH-UPLOAD", "high", "CWE-434", "Uploaded file saved with its original name",
                    "A name like ../../app.py can overwrite your code, and uploaded scripts may be run.",
                    "Use secure_filename, check the type and size, and save outside the code folder.", rel, i + 1, l, None));
            }
            if php_upload && rx(r#"move_uploaded_file\("#).is_match(l).unwrap_or(false) {
                let mut f = tf("TH-UPLOAD", "high", "CWE-434", "PHP file upload",
                    "Uploaded .php files in a web folder can be run by visiting them.",
                    "Check the type, rename with a random name and extension allow-list, and store outside the web root.", rel, i + 1, l, None);
                if rx(r#"(?i)getimagesize|finfo|mime_content_type|imagecreatefrom|in_array\([^)]*(ext|type)|(ext|type)\w*\s*[!=]==?\s*['"](jpe?g|png|gif|image)"#).is_match(text).unwrap_or(false) {
                    f.sure = "check".into();
                    f.why = "The code checks the file's type. Make sure that check can't be fooled by a second extension, and that the folder can't run scripts.".into();
                }
                out.push(f);
            }
            if runs && l.contains('|') && rx(r#"(curl|wget)[^|\n]*\|\s*(sudo\s+)?(sh|bash)\b"#).is_match(l).unwrap_or(false) {
                out.push(tf("TH-PIPE-SHELL", "high", "CWE-494", "Script downloaded and run straight from the internet",
                    "Whoever controls that URL controls your server or build machine.",
                    "Download the file, check its hash or signature, then run it.", rel, i + 1, l, None));
            }
            if prints && SECRET_WORD.is_match(l) && logs_a_secret(l, &ext) {
                out.push(tf("TH-LOG-SECRET", "medium", "CWE-532", "Password, token or key written to the logs",
                    "Logs are copied to many places and read by many people; secrets in them leak.",
                    "Log the event, never the value.", rel, i + 1, l, None));
            }
        }
        if basename(rel) == "package.json" {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                if let Some(scripts) = v.get("scripts").and_then(|s| s.as_object()) {
                    for k in ["preinstall", "install", "postinstall"] {
                        if let Some(val) = scripts.get(k).and_then(|x| x.as_str()) {
                            let needle = format!("\"{k}\"");
                            let line = lines.iter().position(|l| l.contains(&needle)).map(|i| i + 1).unwrap_or(0);
                            out.push(tf("TH-INSTALL-SCRIPT", "low", "CWE-829", &format!("Code runs automatically on npm install ({k})"),
                                "Install scripts run with your user's rights on every machine that installs the project.",
                                "Make sure the script is yours and needed; run installs in CI with --ignore-scripts where possible.",
                                rel, line, &format!("\"{k}\": \"{val}\""), None));
                        }
                    }
                }
            }
        }
        if ext == ".py" && rx(r#"\.run\("#).is_match(text).unwrap_or(false) && text.contains("Flask(") && !has_prod_server {
            // In Flask's own documentation strings the same line is only an example.
            let code = crate::scope::code_lines(text, &ext);
            let line = lines.iter().enumerate().position(|(i, l)| code.get(i) == Some(&true) && rx(r#"^\s*\w+\.run\("#).is_match(l).unwrap_or(false)).map(|i| i + 1).unwrap_or(0);
            if line > 0 {
                out.push(tf("TH-DEV-SERVER", "low", "CWE-497", "Flask development server used to serve the app",
                    "Flask's built-in server is for development: it reveals its version and is not hardened for public traffic.",
                    "Run with gunicorn or waitress when the app is shared or deployed.", rel, line, "", None));
            }
        }
        if ext == ".py" && text.contains("BaseHTTPRequestHandler") && !text.contains("sys_version") {
            let line = lines.iter().position(|l| l.contains("BaseHTTPRequestHandler)")).map(|i| i + 1).unwrap_or(0);
            out.push(tf("TH-VERSION", "low", "CWE-497", "Server header reveals the Python version",
                "Attackers use exact versions to pick known exploits.",
                "Set sys_version = \"\" and a plain server_version on the handler class.", rel, line, "", None));
        }
    }

    let pages = files.iter().any(|f| [".html", ".htm"].contains(&extension(f).as_str()) && !scope.aside(f));
    for vercel in files.iter().filter(|f| basename(f) == "vercel.json" && !scope.aside(f) && !f.contains("helperbot-hardening")) {
        if pages && !texts[vercel].contains("\"headers\"") {
            out.push(tf("TH-DEPLOY-HEADERS", "low", "CWE-693", "Deployed pages have no security headers",
                "Without Content-Security-Policy and frame-ancestors, other sites can frame your pages (clickjacking) and injected scripts are not limited.",
                "Add a headers block to vercel.json: Content-Security-Policy, X-Frame-Options or frame-ancestors, Referrer-Policy, Permissions-Policy.",
                vercel, 1, "", None));
            break;
        }
    }
    out
}

pub struct ThreatResult {
    pub root: String,
    pub files_scanned: usize,
    pub tools_used: Vec<String>,
    pub tools_skipped: Vec<String>,
    pub entry_points: Vec<EntryPoint>,
    pub groups: HashMap<String, Vec<Finding>>,
    pub hygiene: Vec<Finding>,
    pub vulnerabilities: Vec<Finding>,
    pub counts: scan::Counts,
    pub score: i64,
    /// The scan it is based on, so nobody has to run it again.
    pub scan: ScanResult,
}

pub fn analyse(root: &str) -> ThreatResult { analyse_with(root, None) }

pub fn analyse_with(root: &str, found: Option<Vec<crate::secrets::Leak>>) -> ThreatResult {
    let base: ScanResult = scan::scan_with(root, found);
    let files = scan::iter_files(&base.root);
    let texts: HashMap<String, String> = files.iter().map(|f| (f.clone(), scan::read_text(&base.root, f))).collect();
    let eps = find_entry_points(&files, &texts);
    let scope = crate::scope::Scope::of(&files);
    let eps: Vec<EntryPoint> = eps.into_iter().filter(|e| !scope.aside(&e.file)).collect();
    let mut findings = base.findings.clone();
    // Reported apart by the caller; this map is about the running app.
    findings.retain(|f| f.counts());
    scan::sort_findings(&mut findings);
    let mut groups: HashMap<String, Vec<Finding>> = HashMap::new();
    groups.insert(WAY_IN.into(), vec![]);
    groups.insert(WAY_OUT.into(), vec![]);
    groups.insert(RUN_CODE.into(), vec![]);
    let mut hygiene = Vec::new();
    let mut vulns = Vec::new();
    for mut f in findings {
        let g = classify(&f);
        f.groups = g.clone();
        if g.is_empty() {
            hygiene.push(f.clone());
        } else {
            for gr in &g {
                groups.get_mut(gr).unwrap().push(f.clone());
            }
            vulns.push(f);
        }
    }
    let counts = scan::Counts::of(&vulns);
    let score = score(&vulns);
    ThreatResult {
        root: base.root.clone(),
        files_scanned: base.files_scanned,
        tools_used: base.tools_used.clone(),
        tools_skipped: base.tools_skipped.clone(),
        entry_points: eps,
        groups,
        hygiene,
        vulnerabilities: vulns,
        counts,
        score,
        scan: base,
    }
}

pub fn to_markdown(res: &ThreatResult) -> String {
    let name = basename(&res.root);
    let eps = &res.entry_points;
    let mut out: Vec<String> = vec![
        format!("# Vulnerability report: {name}"),
        String::new(),
        "A vulnerability is (1) a way in for an attacker, (2) a way for data to leak out, or (3) a way for malware or a virus to run code on the server.".to_string(),
        String::new(),
    ];
    let counts = &res.counts;
    let parts: Vec<String> = [("critical", counts.critical), ("high", counts.high), ("medium", counts.medium), ("low", counts.low)]
        .iter()
        .filter(|(_, v)| *v > 0)
        .map(|(k, v)| format!("{v} {k}"))
        .collect();
    out.push(format!("**Score {}/100** · {} vulnerabilities · {}", res.score, res.vulnerabilities.len(), parts.join(" · ")));
    out.push(String::new());
    out.push(format!("## Attack surface: {} entry points", eps.len()));
    out.push(String::new());
    out.push("| Method | Path | Kind | Login check | Takes input | Where |".into());
    out.push("| --- | --- | --- | --- | --- | --- |".into());
    for e in eps {
        out.push(format!("| {} | `{}` | {} | {} | {} | `{}:{}` |", e.method, e.path, e.kind, if e.auth { "yes" } else { "no" }, if e.takes_input { "yes" } else { "no" }, e.file, e.line));
    }
    for g in [WAY_IN, WAY_OUT, RUN_CODE] {
        let items = &res.groups[g];
        out.push(String::new());
        out.push(format!("## {} ({})", group_title(g), items.len()));
        out.push(String::new());
        if items.is_empty() {
            out.push("None found.".into());
            continue;
        }
        out.push("| Severity | Problem | Where | Fix |".into());
        out.push("| --- | --- | --- | --- |".into());
        for f in items {
            out.push(format!("| {} | **{}** ({}). {} | `{}` | {} |", f.severity, f.title, f.cwe, f.explain, f.loc(), f.fix));
        }
    }
    if !res.hygiene.is_empty() {
        out.push(String::new());
        out.push("## Good practice (not vulnerabilities)".into());
        out.push(String::new());
        for f in &res.hygiene {
            out.push(format!("- {}: {}", f.title, f.fix));
        }
    }
    out.push(String::new());
    let skipped = if res.tools_skipped.is_empty() { String::new() } else { format!(". Skipped: {}", res.tools_skipped.join("; ")) };
    out.push(format!("_Tools: {}{}._", res.tools_used.join(", "), skipped));
    out.join("\n") + "\n"
}
