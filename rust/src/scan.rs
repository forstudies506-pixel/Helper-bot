//! Scanner: runs the built-in rules over every text file in a project.
use crate::model::*;
use crate::rules::*;
use crate::util::*;
use crate::infra;
use fancy_regex::Regex;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;
use walkdir::WalkDir;

pub const SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".next", "vendor",
    "helperbot-out", "coverage",
];
pub const SKIP_FILES: &[&str] = &["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock"];
pub const TEXT_EXT: &[&str] = &[
    ".md", ".sh", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".php", ".html", ".htm", ".json",
    ".yml", ".yaml", ".env", ".txt", ".cfg", ".ini", ".toml", ".conf", ".rb", ".erb", ".go", ".java", ".kt", ".cs", ".vue", ".svelte", ".tf", ".hcl",
    ".ejs", ".hbs", ".handlebars", ".mustache", ".njk", ".twig", ".jinja", ".jinja2", ".j2", ".pug",
];
pub const MAX_BYTES: u64 = 1_000_000;

pub fn is_dockerfile(name: &str) -> bool {
    let low = name.to_lowercase();
    low == "dockerfile" || low.starts_with("dockerfile.") || low.ends_with(".dockerfile")
}

pub fn is_env_file(name: &str) -> bool {
    name == ".env"
        || (name.starts_with(".env.")
            && name != ".env.example"
            && name != ".env.sample"
            && name != ".env.template")
}

/// By its name: is this a file the rules read?
pub fn worth_scanning(rel: &str) -> bool {
    let name = basename(rel);
    !SKIP_FILES.contains(&name) && !name.ends_with(".min.js") && (TEXT_EXT.contains(&extension(name).as_str()) || is_env_file(name) || name == ".gitignore" || is_dockerfile(name))
}

pub fn iter_files(root: &str) -> Vec<String> {
    let root_path = Path::new(root);
    let mut files = Vec::new();
    let walker = WalkDir::new(root).sort_by_file_name().into_iter().filter_entry(|e| {
        if e.depth() > 0 && e.file_type().is_dir() {
            let n = e.file_name().to_string_lossy();
            return !SKIP_DIRS.contains(&n.as_ref()) && !crate::scope::VENDORED.contains(&n.as_ref());
        }
        true
    });
    for entry in walker.flatten() {
        if !entry.file_type().is_file() || entry.path_is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if SKIP_FILES.contains(&name.as_str()) || name.ends_with(".min.js") {
            continue;
        }
        let ext = extension(&name);
        if !TEXT_EXT.contains(&ext.as_str()) && !is_env_file(&name) && name != ".gitignore" && !is_dockerfile(&name) {
            continue;
        }
        if entry.metadata().map(|m| m.len() > MAX_BYTES).unwrap_or(true) {
            continue;
        }
        if let Ok(rel) = entry.path().strip_prefix(root_path) {
            files.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    files.sort();
    files
}

pub fn read_text(root: &str, rel: &str) -> String {
    match std::fs::read(Path::new(root).join(rel)) {
        Ok(bytes) => {
            // Don't hold binary blobs in memory as giant strings: a NUL byte in the first
            // chunk means this isn't source we can scan, so skip it (keeps RAM to real code).
            let probe = &bytes[..bytes.len().min(8192)];
            if probe.contains(&0) {
                return String::new();
            }
            String::from_utf8_lossy(&bytes).into_owned()
        }
        Err(_) => String::new(),
    }
}

pub fn gitignored_env(root: &str) -> bool {
    let path = Path::new(root).join(".gitignore");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return false,
    };
    for raw in text.lines() {
        let p = raw.trim();
        if p.is_empty() || p.starts_with('#') || p.starts_with('!') {
            continue;
        }
        let p = p.trim_start_matches('/');
        if glob_match(p, ".env") {
            return true;
        }
    }
    false
}

struct Compiled {
    code: Vec<(CodeRule, Regex, Option<Regex>)>,
    secret: Vec<(SecretRule, Regex)>,
    /// One pass over a line says which rules could match at all, instead of trying a hundred in turn.
    maybe: HashMap<String, Maybe>,
    maybe_secret: Maybe,
    placeholder: Regex,
    rule_count: usize,
}

struct Maybe { set: regex::RegexSet, of: Vec<usize>, always: Vec<usize> }

impl Maybe {
    fn new<'a>(patterns: impl Iterator<Item = (usize, &'a str)>) -> Maybe {
        let (mut of, mut always, mut list) = (Vec::new(), Vec::new(), Vec::new());
        for (i, p) in patterns { let l = loose(p); if regex::Regex::new(&l).is_ok() { of.push(i); list.push(l); } else { always.push(i); } }
        Maybe { set: regex::RegexSetBuilder::new(&list).size_limit(64 << 20).dfa_size_limit(8 << 20).build().expect("each pattern compiled on its own"), of, always }
    }
    fn hits(&self, line: &str) -> Vec<usize> {
        let m = self.set.matches(line);
        if !m.matched_any() && self.always.is_empty() { return vec![]; }
        let mut v: Vec<usize> = m.iter().map(|i| self.of[i]).chain(self.always.iter().copied()).collect();
        v.sort_unstable();
        v
    }
}

/// The same pattern without its look-around conditions and back-references. It matches everything the
/// real one does and a little more, which is all a first pass needs.
fn loose(p: &str) -> String {
    let b = p.as_bytes();
    let mut out = String::new();
    let (mut i, mut class) = (0, false);
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            // Word edges go too: with them the first pass is many times slower on text that isn't English.
            if !class && b[i + 1].is_ascii_digit() { out += ".*"; } else if !class && b[i + 1] == b'b' {} else { out.push_str(&p[i..i + 2]); }
            i += 2;
            continue;
        }
        if class { if b[i] == b']' { class = false; } }
        else if b[i] == b'[' { class = true; }
        else if ["(?!", "(?=", "(?<!", "(?<="].iter().any(|l| p[i..].starts_with(l)) {
            let (mut depth, mut inner) = (0, false);
            while i < b.len() {
                match b[i] { b'\\' => i += 1, b'[' if !inner => inner = true, b']' if inner => inner = false, b'(' if !inner => depth += 1, b')' if !inner => { depth -= 1; if depth == 0 { i += 1; break; } } _ => {} }
                i += 1;
            }
            continue;
        }
        let n = p[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&p[i..i + n]);
        i += n;
    }
    out
}

fn compiled() -> Compiled {
    let code: Vec<_> = code_rules()
        .into_iter()
        .map(|r| {
            let rx = compile(r.id, r.pattern);
            let un = r.unless.map(|u| compile(r.id, u));
            (r, rx, un)
        })
        .collect();
    let secret: Vec<_> = secret_rules()
        .into_iter()
        .map(|r| {
            let rx = compile(r.id, r.pattern);
            (r, rx)
        })
        .collect();
    let rule_count = code.len() + secret.len() + infra::INFRA_RULE_COUNT + crate::doors::RULES;
    let mut exts: Vec<&str> = code.iter().flat_map(|c| c.0.exts.iter().copied()).collect();
    exts.sort_unstable();
    exts.dedup();
    let maybe = exts.iter().map(|e| (e.to_string(), Maybe::new(code.iter().enumerate().filter(|(_, c)| c.0.exts.contains(e)).map(|(i, c)| (i, c.0.pattern))))).collect();
    let maybe_secret = Maybe::new(secret.iter().enumerate().map(|(i, c)| (i, c.0.pattern)));
    Compiled { maybe, maybe_secret, code, secret, placeholder: compile("PLACEHOLDER", PLACEHOLDER), rule_count }
}

const SAFE_XML: &str = r#"disallow-doctype-decl"\s*,\s*true|external-(general|parameter)-entities"\s*,\s*false|(SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES|supportDTD|isSupportingExternalEntities)"?\s*,\s*(Boolean\.)?(false|FALSE)|ACCESS_EXTERNAL_DTD|FEATURE_SECURE_PROCESSING\s*,\s*true"#;

/// Is a random number here used for a token, a code, a password or the like?
fn guards_something(lines: &[&str], at: usize) -> bool {
    let near = &lines[at.saturating_sub(4)..(at + 6).min(lines.len())];
    near.iter().any(|l| is_match(r"(?i)token|secret|passw|session(?!_state)|cookie|\botp\b|_otp|csrf|nonce|\bsalt|api_?key|reset_?(code|link)|remember_?me|verif\w*_?code|invite_?code|auth_?code", l))
}

const ESCAPED: &str = r"(?i)(?<![\w])(\w*escape\w*|esc|escHtml|esc_\w+|sanitiz\w*|DOMPurify\.sanitize)\(";

fn span(rx: &Regex, line: &str, group: usize) -> Option<(usize, usize)> {
    let caps = rx.captures(line).ok()??;
    let m = caps.get(group)?;
    Some((m.start(), m.end()))
}

fn scan_file(rel: &str, text: &str, env_ignored: bool, c: &Compiled) -> Vec<Finding> {
    let mut out = Vec::new();
    let ext = extension(rel);
    let name = basename(rel);
    let env_file = is_env_file(name);
    let is_code = crate::scope::code_lines(text, &ext);
    // A file with its own escaping function, used throughout, has at least thought about this.
    let lines: Vec<&str> = text.lines().collect();
    let maybe = c.maybe.get(&ext);
    let escapes = JS.contains(&ext.as_str()) && crate::util::rx(ESCAPED).find_iter(text).take(4).count() >= 4;
    for (i, line) in text.lines().enumerate() {
        let lineno = i + 1;
        if line.contains("helperbot-ignore") {
            continue;
        }
        let stripped = line.trim();
        if is_code.get(i).copied().unwrap_or(true) {
            for at in maybe.map(|m| m.hits(line)).unwrap_or_default() {
                let (rule, rx, un) = &c.code[at];
                if let Ok(Some(found)) = rx.find(line) {
                    if let Some(u) = un {
                        if u.is_match(line).unwrap_or(false) {
                            continue;
                        }
                    }
                    // Dice rolls and shuffles are fine; only what guards something matters.
                    if rule.cwe == "CWE-338" && rule.id != "JS-WEAK-RANDOM" && !guards_something(&lines, i) { continue; }
                    // A merge that copies every key, including __proto__, and calls itself for the inner ones.
                    if rule.id == "JS-PROTO" {
                        let near = (i.saturating_sub(12)..(i + 8).min(lines.len())).filter(|j| is_code[*j]).map(|j| lines[j].split(" //").next().unwrap_or("")).collect::<Vec<_>>().join("\n");
                        if is_match(r"__proto__|prototype|hasOwn|Object\.create\(null\)|\bMap\(", &near) || !is_match(r"(?i)\b\w*(merge|extend|assign|defaults|clone|deep|copy)\w*\([^()]*\[\w+\]", &near) { continue; }
                    }
                    // if not verify: … is an option somebody can choose, not a decision made here.
                    let optional = rule.cwe == "CWE-295" && lines[i.saturating_sub(6)..i].iter().any(|l| is_match(r"(?i)^\s*(\}?\s*(el(se\s*)?)?if|unless|when|case)\b.*(verif|insecure|cert|check|skip|trust|validat|ssl|tls)|^\s*else\b", l));
                    // Set up safely further down the same file.
                    if rule.id == "JAVA-XXE" && is_match(SAFE_XML, text) && !is_match(r#"disallow-doctype-decl"\s*,\s*false|external-(general|parameter)-entities"\s*,\s*true"#, text) { continue; }
                    let snip = match rule.mask_group {
                        Some(g) => span(rx, line, g).map(|(s, e)| mask(line, s, e).trim().to_string()),
                        None => None,
                    };
                    let snippet = snip.unwrap_or_else(|| stripped.to_string());
                    // Something on the line is escaped, so this may well be fine: worth a look, not an alarm.
                    let severity = match rule.id {
                        "JS-XSS-INNERHTML" if escapes || crate::util::rx(ESCAPED).is_match(line).unwrap_or(false) => "medium",
                        // The project's own file, not something sent by a visitor.
                        "PY-DESERIAL" if line.contains(".load(open(") || line.contains(".load(f)") => "medium",
                        _ => rule.severity,
                    };
                    let mut f = finding(rule.id, severity, rule.cwe, rule.owasp, rule.title, rule.explain,
                        rule.fix, rel, lineno, &snippet, rule.fixer, rule.mode, "builtin");
                    f.span = (found.start(), found.end());
                    if rule.cwe == "CWE-1333" { f.sure = "check".into(); f.why = "Whether it matters depends on how long the text can be.".into(); }
                    if optional { f.sure = "check".into(); f.why = "It looks like an option that is only used when someone asks for it.".into(); }
                    out.push(f);
                }
            }
        }
        if env_file {
            continue;
        }
        for at in c.maybe_secret.hits(line) {
            let (rule, rx) = &c.secret[at];
            let caps = match rx.captures(line) {
                Ok(Some(caps)) => caps,
                _ => continue,
            };
            // AWS's published sample key: nothing to report in a comment, and never a live one in code.
            let sample_key = rule.id == "SEC-AWS" && caps.get(0).is_some_and(|m| m.as_str().ends_with("EXAMPLE"));
            if sample_key && !is_code.get(i).copied().unwrap_or(true) { continue; }
            if rule.id == "SEC-PRIVKEY" && !crate::secrets::key_follows(&lines[i..(i + 8).min(lines.len())].join("\n")[caps.get(0).map_or(0, |m| m.end())..]) { continue; }
            // Firebase gives its key to every visitor. The key finder lists it as such.
            if rule.id == "SEC-GOOGLE" && crate::secrets::firebase(text) { continue; }
            let mut severity = if sample_key { "medium" } else { rule.severity };
            if rule.id == "SEC-GENERIC" {
                if let Some(v) = caps.get(5) {
                    if crate::secrets::looks_fake(rel, line, v.start(), v.end()) { severity = "medium"; }
                    if v.as_str().starts_with("AIza") && crate::secrets::firebase(text) { continue; }
                    if c.placeholder.is_match(v.as_str()).unwrap_or(false) || crate::secrets::not_a_value(v.as_str()) || crate::secrets::public_by_design(caps.get(1).map_or("", |n| n.as_str()), v.as_str()) || crate::secrets::a_plain_word(caps.get(1).map_or("", |n| n.as_str()), v.as_str()) {
                        continue;
                    }
                }
            }
            let snippet = match rule.mask_group {
                Some(g) => caps
                    .get(g)
                    .map(|m| mask(line, m.start(), m.end()).trim().to_string())
                    .unwrap_or_else(|| truncate(stripped, 40) + " ..."),
                None => truncate(stripped, 40) + " ...",
            };
            let is_js = [".js", ".ts", ".mjs", ".cjs"].contains(&ext.as_str());
            let fixer = if rule.id != "SEC-PRIVKEY" && is_js { Some("secret_env") } else { None };
            let mode = if fixer.is_some() { "edit" } else { "report" };
            out.push(finding(rule.id, severity, SECRET_CWE, SECRET_OWASP, rule.title, SECRET_EXPLAIN,
                SECRET_FIX, rel, lineno, &snippet, fixer, mode, "builtin"));
        }
    }
    if env_file && !env_ignored {
        let env_rx = rx(r#"\s*([A-Z0-9_]*(KEY|SECRET|PASSWORD|PASS|TOKEN)[A-Z0-9_]*)\s*=\s*(\S{4,})"#);
        for (i, line) in text.lines().enumerate() {
            if let Ok(Some(caps)) = env_rx.captures(line) {
                // anchored at start like Python re.match
                if caps.get(0).map(|m| m.start()).unwrap_or(1) != 0 {
                    continue;
                }
                if caps.get(3).is_some_and(|m| crate::util::is_match(r"(?i)^(change.?(me|this|it)|your[-_]|example|placeholder|xxx|<)", m.as_str())) { continue; }
                let n = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                if crate::secrets::public_by_design(n, caps.get(3).map_or("", |m| m.as_str().trim_matches(['"', '\'']))) { continue; }
                let title = format!("Secret {n} in a .env file that git will commit");
                let snippet = caps
                    .get(3)
                    .map(|m| mask(line, m.start(), m.end()).trim().to_string())
                    .unwrap_or_default();
                out.push(finding("SEC-ENV-COMMITTED", "high", "CWE-538", "A05 Security Misconfiguration",
                    &title,
                    ".env is not listed in .gitignore, so this secret will be pushed to GitHub with the code.",
                    "Add .env to .gitignore, and rotate the secret if it was ever pushed.",
                    rel, i + 1, &snippet, None, "auto", "builtin"));
            }
        }
    }
    out
}

fn project_checks(_root: &str, files: &[String], texts: &HashMap<String, String>, env_ignored: bool, scope: &crate::scope::Scope) -> Vec<Finding> {
    let mut out = Vec::new();
    let js: Vec<&String> = files
        .iter()
        .filter(|f| [".js", ".mjs", ".cjs", ".ts"].iter().any(|e| f.ends_with(e)) && !scope.aside(f))
        .collect();
    // Ask "does any JS file contain X?" by scanning lazily and stopping at the first hit,
    // instead of copying every JS file into one big string (saves a full second copy of the code).
    let any_js = |pat: &str| js.iter().filter(|f| !crate::scope::ours(f)).any(|f| texts.get(*f).map(|t| is_match(pat, t)).unwrap_or(false));

    let express = rx(r#"=\s*express\(\s*\)"#);
    let mut app_file = None;
    let mut app_line = 0usize;
    'outer: for f in &js {
        let code = crate::scope::code_lines(&texts[*f], &extension(f));
        for (i, line) in texts[*f].lines().enumerate() {
            if code.get(i) == Some(&true) && express.is_match(line).unwrap_or(false) {
                app_file = Some((*f).clone());
                app_line = i + 1;
                break 'outer;
            }
        }
    }

    let pf = |rid: &str, sev: &str, title: &str, explain: &str, fix: &str, file: &str, line: usize, cwe: &str, owasp: &str, fixer: Option<&str>, mode: &str| {
        let f = if file.is_empty() { "(project)" } else { file };
        finding(rid, sev, cwe, owasp, title, explain, fix, f, line, "", fixer, mode, "builtin")
    };

    if let Some(ref af) = app_file {
        if !any_js(r#"\bhelmet\b|\bhelperbot\.security\b|(?i)["'`](?:Content-Security-Policy|X-Frame-Options|X-Content-Type-Options)["'`]\s*[,:]"#) {
            out.push(pf("PRJ-NO-HEADERS", "high", "Security headers are missing",
                "Without headers such as Content-Security-Policy and HSTS, browsers give fewer protections against XSS, clickjacking and sniffing.",
                "Add helmet as middleware.", af, app_line, "CWE-693", "A05 Security Misconfiguration", Some("security_middleware"), "auto"));
        }
        let login_rx = rx(r#"\.(post|get)\(\s*['"`][^'"`]*(login|signin|auth|register|signup|reset)"#);
        let mut login: Option<(String, usize)> = None;
        'l: for f in &js {
            for (i, line) in texts[*f].lines().enumerate() {
                if login_rx.is_match(line).unwrap_or(false) {
                    login = Some(((*f).clone(), i + 1));
                    break 'l;
                }
            }
        }
        if let Some((lf, ll)) = login {
            if !any_js(r#"rateLimit|rate-limit|express-slow-down|\bhelperbot\.security\b"#) {
                out.push(pf("PRJ-NO-RATELIMIT", "high", "Login has no rate limit",
                    "An attacker can try thousands of passwords per minute against this login.",
                    "Limit login, signup and reset attempts per IP.", &lf, ll, "CWE-307",
                    "A07 Identification and Authentication Failures", Some("security_middleware"), "auto"));
            }
        }
    }

    // The same for a Python server that hands out pages, unless something in the project sends them already.
    let py = |pat: &str| files.iter().any(|f| f.ends_with(".py") && !scope.aside(f) && !crate::scope::ours(f) && texts.get(f).is_some_and(|t| is_match(pat, t)));
    let pages = || files.iter().any(|f| [".html", ".htm", ".jinja2", ".j2"].contains(&extension(f).as_str()) && !scope.aside(f) && !f.to_lowercase().contains("mail"));
    // On these hosts the pages' headers come from a settings file, which has a check of its own.
    let hosted = files.iter().any(|f| matches!(basename(f), "vercel.json" | "netlify.toml") && !scope.aside(f));
    if app_file.is_none() && !hosted && py(r"(?m)^\s*\w+\s*(?::\s*FastAPI\s*)?=\s*(?:Flask|FastAPI)\(|\((?:http\.server\.)?(?:Base|Simple)HTTPRequestHandler\)") && pages() {
        let sent = files.iter().any(|f| !scope.aside(f) && !crate::scope::ours(f) && ![".md", ".html", ".htm"].contains(&extension(f).as_str()) && texts.get(f).is_some_and(|t| is_match(r"(?i)content-security-policy|x-frame-options|flask_talisman|secure_headers|\bimport harden\b", t)));
        let app = crate::harden::detect_app(texts);
        if let Some((f, line, _)) = app.flask.or(app.fastapi).or(app.pyserver).filter(|_| !sent) {
            out.push(pf("PRJ-NO-HEADERS", "medium", "Security headers are missing",
                "Without headers such as Content-Security-Policy, other sites can show your pages inside theirs and trick visitors into clicking, and browsers protect less against injected scripts.",
                "Send X-Frame-Options, X-Content-Type-Options, Referrer-Policy and a Content-Security-Policy with every answer.", &f, line, "CWE-693", "A05 Security Misconfiguration", None, "auto"));
        }
    }

    let has_env = files.iter().any(|f| is_env_file(basename(f)) && !scope.aside(f));
    if has_env && !env_ignored {
        out.push(pf("PRJ-ENV-NOT-IGNORED", "high", ".env is not in .gitignore",
            "Your secrets file will be uploaded to GitHub on the next push.",
            "Add .env to .gitignore.", ".gitignore", 0, "CWE-538", "A05 Security Misconfiguration", Some("gitignore_env"), "auto"));
    }
    let lower: Vec<String> = files.iter().map(|f| f.to_lowercase()).collect();
    if !lower.iter().any(|f| f.starts_with("readme")) {
        out.push(pf("PRJ-NO-README", "low", "No README",
            "Nobody, including future you, knows how to set up or deploy this.",
            "Add a README covering setup, environment variables and deployment.", "", 0, "", "", None, "report"));
    }
    if !lower.iter().any(|f| f.starts_with(".github/workflows/")) {
        out.push(pf("PRJ-NO-CI", "low", "No CI pipeline",
            "Nothing checks the code automatically on each push.",
            "Add a GitHub Actions workflow that runs tests and this scanner.", "", 0, "", "", None, "report"));
    }
    let test_rx = rx(r#"(^|/)(tests?|__tests__|spec)/|\.(test|spec)\."#);
    if !lower.iter().any(|f| test_rx.is_match(f).unwrap_or(false)) {
        out.push(pf("PRJ-NO-TESTS", "low", "No automated tests",
            "Fixes can break things without anyone noticing.",
            "Add tests for login, validation and role checks.", "", 0, "", "", None, "report"));
    }
    out
}

pub fn vtuple(v: &str) -> Option<(u32, u32, u32)> {
    let caps = rx(r#"(\d+)(?:\.(\d+))?(?:\.(\d+))?"#).captures(v).ok()??;
    let g = |i: usize| caps.get(i).and_then(|m| m.as_str().parse::<u32>().ok()).unwrap_or(0);
    Some((g(1), g(2), g(3)))
}

fn dep_checks(root: &str, files: &[String]) -> Vec<Finding> {
    let mut out = Vec::new();
    let check = |eco: &str, name: &str, ver: &str, file: &str, line: usize, out: &mut Vec<Finding>| {
        let v = match vtuple(ver) {
            Some(v) => v,
            None => return,
        };
        let advs = if eco == "npm" { advisories_npm() } else { advisories_pypi() };
        for adv in advs {
            if adv.name != name.to_lowercase() {
                continue;
            }
            if let (Some(sf), Some(sb)) = (adv.safe_from, adv.safe_below) {
                if vtuple(sf) <= Some(v) && Some(v) < vtuple(sb) {
                    continue;
                }
            }
            let hit = match adv.fixed {
                None => true,
                Some(fx) => Some(v) < vtuple(fx),
            };
            if hit {
                let fixtxt = match adv.fixed {
                    None => format!("Remove {name}; no fixed version exists."),
                    Some(fx) => format!("Upgrade {name} to {fx} or later, then run your tests."),
                };
                let title = format!("{name} {ver} has a known vulnerability ({})", adv.cve);
                let explain = format!("This version is affected by {}.", adv.summary);
                let snip = format!("\"{name}\": \"{ver}\"");
                out.push(finding("DEP-VULN", adv.severity, "CWE-1395", "A06 Vulnerable and Outdated Components",
                    &title, &explain, &fixtxt, file, line, &snip, None, "report", "builtin"));
            }
        }
    };

    for rel in files {
        let base = basename(rel);
        if base == "package.json" {
            let text = read_text(root, rel);
            let pkg: serde_json::Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let lock_path = Path::new(root).join(dirname(rel)).join("package-lock.json");
            let lock: serde_json::Value = std::fs::read_to_string(&lock_path)
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or(serde_json::Value::Null);
            for section in ["dependencies", "devDependencies"] {
                if let Some(obj) = pkg.get(section).and_then(|v| v.as_object()) {
                    for (name, spec) in obj {
                        if pkg.get("name").and_then(|n| n.as_str()) == Some(name) { continue; } // a library testing against its own last release
                        let locked = lock
                            .get("packages")
                            .and_then(|p| p.get(format!("node_modules/{name}")))
                            .and_then(|p| p.get("version"))
                            .and_then(|v| v.as_str());
                        let ver = locked.map(|s| s.to_string()).unwrap_or_else(|| spec.as_str().unwrap_or("").to_string());
                        let needle = format!("\"{name}\"");
                        let line = text.lines().position(|l| l.contains(&needle)).map(|i| i + 1).unwrap_or(0);
                        check("npm", name, &ver, rel, line, &mut out);
                    }
                }
            }
        } else if base == "requirements.txt" {
            let req_rx = rx(r#"\s*([A-Za-z0-9_.-]+)\s*(==|>=|~=)\s*([\d.]+)"#);
            for (i, line) in read_text(root, rel).lines().enumerate() {
                if let Ok(Some(caps)) = req_rx.captures(line) {
                    if caps.get(0).map(|m| m.start()).unwrap_or(1) != 0 {
                        continue;
                    }
                    let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                    let ver = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                    check("pypi", name, ver, rel, i + 1, &mut out);
                }
            }
        }
    }
    out
}

pub fn dedupe(findings: Vec<Finding>) -> Vec<Finding> {
    let mut sorted = findings;
    sorted.sort_by_key(|f| (f.cleared.is_some(), f.sure != "confirmed", severity_rank(&f.severity)));
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for f in sorted {
        let key = if f.line > 0 {
            let third = if f.cwe.is_empty() { f.rule.clone() } else { f.cwe.clone() };
            format!("L|{}|{}|{}", f.file, f.line, third)
        } else {
            format!("R|{}|{}|{}", f.rule, f.file, f.title)
        };
        if seen.insert(key) {
            out.push(f);
        }
    }
    out
}

pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
}

#[derive(Serialize, Clone, Default)]
pub struct Counts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl Counts {
    pub fn of(findings: &[Finding]) -> Counts {
        let mut c = Counts::default();
        for f in findings.iter().filter(|f| f.counts()) {
            match f.severity.as_str() {
                "critical" => c.critical += 1,
                "high" => c.high += 1,
                "medium" => c.medium += 1,
                _ => c.low += 1,
            }
        }
        c
    }
}

#[derive(Clone)]
pub struct ScanResult {
    pub root: String,
    pub files_scanned: usize,
    pub tools_used: Vec<String>,
    pub tools_skipped: Vec<String>,
    pub rules: usize,
    pub score: i64,
    pub counts: Counts,
    pub findings: Vec<Finding>,
    /// What could not be judged.
    pub blind: crate::trace::Blind,
}


fn rules() -> &'static Compiled {
    static RULES: std::sync::OnceLock<Compiled> = std::sync::OnceLock::new();
    RULES.get_or_init(compiled)
}

/// What the line-by-line rules say about one file.
pub fn one_file(rel: &str, text: &str) -> Vec<Finding> { scan_file(rel, text, true, rules()) }

/// A second scan after files were added. Files that were there before have not changed, so only the new ones
/// are read again, along with everything that depends on the project as a whole.
pub fn again(root: &str, texts: &HashMap<String, String>, new: &std::collections::HashSet<String>) -> Vec<Finding> {
    let mut files: Vec<String> = texts.keys().cloned().collect();
    files.sort();
    let fresh: Vec<String> = files.iter().filter(|f| new.contains(*f)).cloned().collect();
    let env_ignored = gitignored_env(root);
    let mut findings = Vec::new();
    for f in files.iter().filter(|f| new.contains(*f) || is_env_file(basename(f))) { findings.extend(scan_file(f, &texts[f], env_ignored, rules())); }
    let scope = crate::scope::Scope::of(&files);
    findings.extend(project_checks(root, &files, texts, env_ignored, &scope));
    findings.extend(infra::infra_checks(root, &fresh, texts));
    findings.extend(crate::doors::checks(root, &files, texts));
    findings.extend(crate::malware::checks(&fresh, texts));
    let routes = crate::threats::find_entry_points(&files, texts);
    findings.extend(crate::threats::extra_checks(&files, texts, &routes, &scope));
    let mut leaks = crate::secrets::Leaks::default();
    crate::secrets::scan_texts(texts.iter().filter(|(f, _)| new.contains(*f)), env_ignored, &mut leaks);
    findings.extend(crate::secrets::to_findings(&leaks.finish(), &findings));
    scope.sort(&mut findings);
    dedupe(findings)
}

/// Rules whose answer can change when files are added next to a file, rather than in it.
pub fn looks_around(rule: &str) -> bool { ["PRJ-", "TH-", "OPEN-", "EXPOSED-FILE", "SEC-ENV-COMMITTED"].iter().any(|p| rule.starts_with(p)) }

pub fn scan(root: &str) -> ScanResult {
    let root = crate::util::real(root)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| root.to_string());
    let files = iter_files(&root);
    let texts: HashMap<String, String> = files.iter().map(|f| (f.clone(), read_text(&root, f))).collect();
    let env_ignored = gitignored_env(&root);
    let c = rules();
    let mut findings = Vec::new();
    for f in &files {
        findings.extend(scan_file(f, &texts[f], env_ignored, c));
    }
    let scope = crate::scope::Scope::of(&files);
    findings.extend(project_checks(&root, &files, &texts, env_ignored, &scope));
    findings.extend(dep_checks(&root, &files));
    findings.extend(infra::infra_checks(&root, &files, &texts));
    findings.extend(crate::doors::checks(&root, &files, &texts));
    findings.extend(crate::malware::checks(&files, &texts));
    let routes = crate::threats::find_entry_points(&files, &texts);
    let open = crate::threats::extra_checks(&files, &texts, &routes, &scope);
    // The login limit is the same limit; one finding is enough.
    let login = findings.iter().chain(&open).any(|f| matches!(f.rule.as_str(), "PRJ-NO-RATELIMIT" | "TH-LOGIN-NO-LIMIT"));
    findings.extend(open.into_iter().filter(|f| !(login && f.rule == "TH-PUBLIC-NO-LIMIT")));
    // Provider keys in any file, including bundles and key files the code rules don't read.
    let mut leaks = crate::secrets::Leaks::default();
    crate::secrets::scan_files(&root, env_ignored, &mut leaks);
    let more = crate::secrets::to_findings(&leaks.finish(), &findings);
    findings.extend(more);
    // A key file whose contents were recognised is already reported with its line; don't list it twice.
    let read: std::collections::HashSet<String> = findings.iter().filter(|f| f.rule.starts_with("SEC-") && f.line > 0).map(|f| f.file.clone()).collect();
    findings.retain(|f| !(f.title == infra::KEY_FILE && read.contains(&f.file)));
    let private = crate::secrets::ignored(&root);
    if !private.is_empty() { findings.retain(|f| !((f.rule.starts_with("SEC-") || f.rule.starts_with("DATA-") || f.rule == "EXPOSED-FILE") && private.contains(f.file.split(": ").next().unwrap_or(&f.file)))); }
    // A rule masks only its own match; a line can hold a second credential.
    for f in findings.iter_mut() {
        f.snippet = crate::secrets::redact(&f.snippet);
    }
    scope.sort(&mut findings);
    let mut blind = crate::trace::second_look(&files, &texts, &scope, &mut findings);
    crate::trace::unread(&root, &mut blind);
    let mut findings = dedupe(findings);
    scope.sort(&mut findings);
    sort_findings(&mut findings);
    let counts = Counts::of(&findings);
    let score = score(&findings);
    ScanResult {
        root,
        files_scanned: files.len(),
        tools_used: vec!["helperbot built-in rules".to_string()],
        tools_skipped: vec![],
        rules: c.rule_count,
        score,
        counts,
        findings,
        blind,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_pass_never_loses_a_match() {
        assert_eq!(loose(r#"(?<![\w.])eval\((?!\s*["')(])x"#), r#"eval\(x"#);
        assert_eq!(loose(r#"(['"])a[(?!b]\1"#), r#"(['"])a[(?!b].*"#);
        for r in code_rules() { assert!(regex::Regex::new(&loose(r.pattern)).is_ok(), "{} needs the slow path", r.id); }
    }
}
