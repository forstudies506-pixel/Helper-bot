//! Threat view of a project. A vulnerability is
//!   1. WAY IN   - an entry point through which an attacker can get access,
//!   2. WAY OUT  - a path through which data or information can leak,
//!   3. RUN CODE - a route through which malware or a virus can attack the server.
//! This module maps every entry point, adds checks the line rules cannot see, and sorts every finding
//! into one or more of the three groups.

use crate::finding::*;
use crate::scan::{self, ScanResult};
use fancy_regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::LazyLock;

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

fn cwe_groups(c: &str) -> &'static [&'static str] {
    match c {
        "CWE-306" | "CWE-307" | "CWE-287" | "CWE-347" | "CWE-352" | "CWE-770" | "CWE-338" | "CWE-1327" | "CWE-284"
        | "CWE-269" | "CWE-1392" => &[WAY_IN],
        "CWE-693" | "CWE-798" | "CWE-1004" | "CWE-942" | "CWE-79" | "CWE-22" | "CWE-732" | "CWE-943" | "CWE-611" => {
            &[WAY_IN, WAY_OUT]
        }
        "CWE-89" | "CWE-1395" => &[WAY_IN, WAY_OUT, RUN_CODE],
        "CWE-538" | "CWE-209" | "CWE-200" | "CWE-319" | "CWE-922" | "CWE-328" | "CWE-295" | "CWE-497" | "CWE-532"
        | "CWE-311" | "CWE-312" | "CWE-530" | "CWE-527" => &[WAY_OUT],
        "CWE-78" | "CWE-95" | "CWE-502" | "CWE-98" | "CWE-434" | "CWE-494" => &[RUN_CODE],
        "CWE-829" | "CWE-489" => &[RUN_CODE, WAY_OUT],
        "CWE-250" | "CWE-draft" | "CWE-1336" => &[RUN_CODE, WAY_IN],
        _ => &[],
    }
}

static AUTH_HINT: LazyLock<Regex> = LazyLock::new(|| {
    rx(r"(?i)auth|login_required|jwt_required|requireAdmin|requireUser|isAuthenticated|verifyToken|protect\b|ensureLoggedIn|passport\.authenticate|Depends\(.*(user|auth)")
});
static RATE_HINT: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)rateLimit|rate-limit|rate_limit|limiter|slowapi|flask_limiter|throttle"));
const INPUT_METHODS: [&str; 6] = ["POST", "PUT", "PATCH", "DELETE", "ALL", "ANY"];

fn takes_input_method(m: &str) -> bool {
    INPUT_METHODS.contains(&m)
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryPoint {
    pub kind: String,
    pub method: String,
    pub path: String,
    pub file: String,
    pub line: usize,
    pub auth: bool,
    pub takes_input: bool,
}

#[allow(clippy::too_many_arguments)]
fn tf(rid: &str, sev: &str, cwe: &str, title: &str, explain: &str, fix: &str, file: &str, line: usize, snippet: &str,
      groups: Option<Vec<&str>>) -> Finding {
    let info = RuleInfo { id: rid, severity: sev, cwe, owasp: "", title, explain, fix, fixer: None, mode: "report" };
    let mut f = Finding::make(&info, file, line, snippet, "threats");
    f.preset_groups = groups.map(|g| g.into_iter().map(String::from).collect());
    f
}

static EXPRESS_ROUTE: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"\b(app|router|server)\.(get|post|put|patch|delete|all)\(\s*['"`]([^'"`]+)"#));
static REQ_INPUT: LazyLock<Regex> = LazyLock::new(|| rx(r"req\.(query|params|body|files?)"));
static PY_ROUTE: LazyLock<Regex> = LazyLock::new(|| rx(r#"@(\w+)\.(route|get|post|put|patch|delete)\(\s*['"]([^'"]+)['"](.*)"#));
static PY_METHODS: LazyLock<Regex> = LazyLock::new(|| rx(r"methods\s*=\s*\[([^\]]*)\]"));
static PY_INPUT: LazyLock<Regex> = LazyLock::new(|| rx(r"request\.(args|form|json|files|get_json|values)"));
static DO_METHOD: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^(\s*)def do_(GET|POST|PUT|PATCH|DELETE)\b.*$"));
static HANDLER_PATH: LazyLock<Regex> = LazyLock::new(|| rx(r#"path\s*(?:==|!=)\s*["'](/[^"']*)["']"#));
static HANDLER_INPUT: LazyLock<Regex> = LazyLock::new(|| rx(r"rfile|_read_json|parse_qs|query"));
static PHP_INPUT: LazyLock<Regex> = LazyLock::new(|| rx(r"\$_(GET|POST|REQUEST|COOKIE|FILES)"));
static FORM: LazyLock<Regex> = LazyLock::new(|| rx(r"(?is)<form\b[^>]*>"));
static FORM_ACTION: LazyLock<Regex> = LazyLock::new(|| rx(r#"action=["']([^"']*)"#));
static FORM_METHOD: LazyLock<Regex> = LazyLock::new(|| rx(r#"method=["']([^"']*)"#));
static SERVERLESS_READS: LazyLock<Regex> = LazyLock::new(|| rx(r"rfile|request\.|req\.(body|query)|_read_json|json\(\)"));

fn line_of(text: &str, byte: usize) -> usize {
    text[..byte].matches('\n').count() + 1
}

fn window(ls: &[&str], lo: isize, hi: usize) -> String {
    let lo = lo.max(0) as usize;
    let hi = hi.min(ls.len());
    if lo >= hi {
        return String::new();
    }
    ls[lo..hi].join("\n")
}

pub fn find_entry_points(files: &[String], texts: &BTreeMap<String, String>) -> Vec<EntryPoint> {
    let mut eps = Vec::new();
    let mut add = |kind: &str, method: &str, path: &str, rel: &str, line: usize, ctx: &str, takes: Option<bool>| {
        let method = method.to_uppercase();
        let takes_input = takes.unwrap_or_else(|| takes_input_method(&method));
        eps.push(EntryPoint { kind: kind.into(), method, path: path.into(), file: rel.into(), line,
            auth: is_match(&AUTH_HINT, ctx), takes_input });
    };
    for rel in files {
        let text = &texts[rel];
        let ls = lines(text);
        let x = ext(rel);
        if [".js", ".ts", ".mjs", ".cjs"].contains(&x.as_str()) {
            for (i0, l) in ls.iter().enumerate() {
                if let Some(m) = find(&EXPRESS_ROUTE, l) {
                    let takes = takes_input_method(&m[2].to_uppercase()) || is_match(&REQ_INPUT, &window(&ls, i0 as isize, i0 + 9));
                    add("express route", &m[2], &m[3], rel, i0 + 1, l, Some(takes));
                }
            }
        } else if x == ".py" {
            for (i0, l) in ls.iter().enumerate() {
                let i = i0 + 1;
                if let Some(m) = find(&PY_ROUTE, l) {
                    let mut meth = m[2].to_string();
                    if meth == "route" {
                        meth = match find(&PY_METHODS, &m[4]) {
                            Some(mm) => mm[1].split(',').map(|s| s.trim_matches(|c| c == ' ' || c == '\'' || c == '"')).collect::<Vec<_>>().join(","),
                            None => "GET".into(),
                        };
                    }
                    let ctx = window(&ls, i as isize - 4, i + 2);
                    let body = window(&ls, i as isize, i + 15);
                    let up = meth.to_uppercase();
                    let takes = INPUT_METHODS.iter().any(|x| up.contains(x)) || is_match(&PY_INPUT, &body);
                    add("python route", &meth, &m[3], rel, i, &ctx, Some(takes));
                }
            }
            for m in DO_METHOD.captures_iter(text).flatten() {
                let whole = m.get(0).unwrap();
                let (indent, meth) = (m[1].to_string(), m[2].to_string());
                let rest = &text[whole.end()..];
                let nxt = rx(&format!("(?m)^{}(def |@)", fancy_regex::escape(&indent)));
                let body = match nxt.find(rest).ok().flatten() {
                    Some(n) => &rest[..n.start()],
                    None => rest,
                };
                let paths: BTreeSet<String> = HANDLER_PATH.captures_iter(body).flatten().map(|c| c[1].to_string()).collect();
                let takes = is_match(&HANDLER_INPUT, body);
                let hl = line_of(text, whole.start());
                if paths.is_empty() {
                    add("python http.server handler", &meth, "(any path)", rel, hl, body, Some(takes));
                }
                for p in &paths {
                    add("python http.server handler", &meth, p, rel, hl, body, Some(takes));
                }
            }
        } else if x == ".php" {
            if is_match(&PHP_INPUT, text) {
                add("php page", "ANY", &format!("/{rel}"), rel, 1, &take(text, 2000), Some(true));
            }
        } else if x == ".html" || x == ".htm" {
            for m in FORM.find_iter(text).flatten() {
                let tag = m.as_str();
                let action = find(&FORM_ACTION, tag).map(|c| c[1].to_string()).unwrap_or("(same page)".into());
                let method = find(&FORM_METHOD, tag).map(|c| c[1].to_string()).unwrap_or("GET".into());
                add("html form", &method, &action, rel, line_of(text, m.start()), "", Some(true));
            }
        }
        if rel.starts_with("api/") && [".py", ".js", ".ts"].contains(&x.as_str()) {
            let reads = is_match(&SERVERLESS_READS, text);
            let stem = &rel[..rel.len() - x.len()];
            let kind = if reads { "serverless function" } else { "serverless function (reuses a handler above)" };
            add(kind, "ANY", &format!("/{stem}"), rel, 1, text, Some(reads));
        }
    }
    eps
}

static LOGINISH: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)login|signin|signup|register|reset"));
static SCRIPT_LINK: LazyLock<Regex> = LazyLock::new(|| rx(r"(?is)<(script|link)\b[^>]*>"));
static SRC_HREF: LazyLock<Regex> = LazyLock::new(|| rx(r#"(?:src|href)=["'](https?://[^"']+)"#));
static HOST: LazyLock<Regex> = LazyLock::new(|| rx(r"https?://([^/]+)"));
static MULTER: LazyLock<Regex> = LazyLock::new(|| rx(r"\bmulter\("));
static MULTER_OK: LazyLock<Regex> = LazyLock::new(|| rx(r"fileFilter|limits"));
static REQ_FILES: LazyLock<Regex> = LazyLock::new(|| rx(r"request\.files"));
static SAVE: LazyLock<Regex> = LazyLock::new(|| rx(r"\.save\("));
static PHP_UPLOAD: LazyLock<Regex> = LazyLock::new(|| rx(r"move_uploaded_file\("));
static PIPE_SHELL: LazyLock<Regex> = LazyLock::new(|| rx(r"(curl|wget)[^|\n]*\|\s*(sudo\s+)?(sh|bash)\b"));
static LOG_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    rx(r"(?i)(console\.(log|info|debug)|print|logger\.\w+|logging\.\w+)\(.*\b(password|passwd|secret|token|api_?key)\b")
});
static DOT_RUN: LazyLock<Regex> = LazyLock::new(|| rx(r"\.run\("));
static PROD_SERVER: LazyLock<Regex> = LazyLock::new(|| rx(r"gunicorn|waitress|uwsgi"));
static APP_RUN: LazyLock<Regex> = LazyLock::new(|| rx(r"app\.run\("));

pub fn extra_checks(files: &[String], texts: &BTreeMap<String, String>, eps: &[EntryPoint]) -> Vec<Finding> {
    let mut out = Vec::new();
    let alltext = texts.values().map(String::as_str).collect::<Vec<_>>().join("\n");
    let has_rate = is_match(&RATE_HINT, &alltext);
    let mut seen = HashSet::new();
    for ep in eps {
        let key = (ep.path.clone(), ep.method.clone());
        if ep.takes_input && !ep.auth && !has_rate && !seen.contains(&key) && ep.kind != "html form"
            && takes_input_method(&ep.method) && !is_match(&LOGINISH, &ep.path)
        {
            seen.insert(key);
            out.push(tf("TH-PUBLIC-NO-LIMIT", "medium", "CWE-770",
                &format!("Public endpoint {} {} accepts input with no rate limit", ep.method, ep.path),
                "Anyone on the internet can call this as often as they like. Bots can guess passwords, flood it, or run up your hosting bill and take the site down.",
                "Add a rate limit (app middleware, or your host's firewall such as Vercel Firewall or AWS WAF) and require login if the data is private.",
                &ep.file, ep.line, "", None));
        }
    }
    for rel in files {
        let text = &texts[rel];
        let x = ext(rel);
        let ls = lines(text);
        if x == ".html" || x == ".htm" {
            for m in SCRIPT_LINK.captures_iter(text).flatten() {
                let whole = m.get(0).unwrap();
                let tag = whole.as_str();
                let Some(src) = find(&SRC_HREF, tag) else { continue };
                if tag.contains("integrity=") {
                    continue;
                }
                let is_script = m[1].to_lowercase() == "script";
                if !is_script && !tag.contains("stylesheet") {
                    continue;
                }
                if src[1].contains("fonts.googleapis.com") {
                    continue;
                }
                let host = find(&HOST, &src[1]).map(|h| h[1].to_string()).unwrap_or_default();
                out.push(tf("TH-NO-SRI", if is_script { "high" } else { "low" }, "CWE-829",
                    &format!("{} from {host} loaded without an integrity hash", if is_script { "Script" } else { "Stylesheet" }),
                    if is_script { "If that site is hacked, the attacker's code runs inside your page and can steal what visitors type." }
                    else { "If that site is hacked or changes the file, it can alter your page or track visitors." },
                    "Host the file yourself, or add an integrity=\"sha384-...\" hash with crossorigin=\"anonymous\".",
                    rel, line_of(text, whole.start()), &tag.replace('\n', " "), if is_script { None } else { Some(vec![WAY_OUT]) }));
            }
        }
        for (i0, l) in ls.iter().enumerate() {
            let i = i0 + 1;
            let s = l.trim();
            if s.starts_with('#') || s.starts_with("//") {
                continue;
            }
            if is_match(&MULTER, l) && !is_match(&MULTER_OK, &window(&ls, i0 as isize, i0 + 7)) {
                out.push(tf("TH-UPLOAD", "high", "CWE-434", "File upload with no type or size check",
                    "An attacker can upload a script or malware and, if it is served or run, take over the server.",
                    "Set limits.fileSize and a fileFilter allow-list, store uploads outside the web root (for example a private S3 bucket) and give them random names.",
                    rel, i, l, None));
            }
            if (is_match(&REQ_FILES, l) || (is_match(&SAVE, l) && text.contains("request.files") && !text.contains("secure_filename")))
                && is_match(&SAVE, l) && !text.contains("secure_filename")
            {
                out.push(tf("TH-UPLOAD", "high", "CWE-434", "Uploaded file saved with its original name",
                    "A name like ../../app.py can overwrite your code, and uploaded scripts may be run.",
                    "Use secure_filename, check the type and size, and save outside the code folder.", rel, i, l, None));
            }
            if is_match(&PHP_UPLOAD, l) {
                out.push(tf("TH-UPLOAD", "high", "CWE-434", "PHP file upload",
                    "Uploaded .php files in a web folder can be run by visiting them.",
                    "Check the type, rename with a random name and extension allow-list, and store outside the web root.", rel, i, l, None));
            }
            if is_match(&PIPE_SHELL, l) {
                out.push(tf("TH-PIPE-SHELL", "high", "CWE-494", "Script downloaded and run straight from the internet",
                    "Whoever controls that URL controls your server or build machine.",
                    "Download the file, check its hash or signature, then run it.", rel, i, l, None));
            }
            if is_match(&LOG_SECRET, l) {
                out.push(tf("TH-LOG-SECRET", "medium", "CWE-532", "Password, token or key written to the logs",
                    "Logs are copied to many places and read by many people; secrets in them leak.",
                    "Log the event, never the value.", rel, i, l, None));
            }
        }
        if basename(rel) == "package.json" {
            let scripts = serde_json::from_str::<serde_json::Value>(text).ok().and_then(|v| v.get("scripts").cloned());
            for k in ["preinstall", "install", "postinstall"] {
                if let Some(v) = scripts.as_ref().and_then(|s| s.get(k)) {
                    let needle = format!("\"{k}\"");
                    let line = ls.iter().position(|l| l.contains(&needle)).map(|i| i + 1).unwrap_or(0);
                    let val = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
                    out.push(tf("TH-INSTALL-SCRIPT", "low", "CWE-829", &format!("Code runs automatically on npm install ({k})"),
                        "Install scripts run with your user's rights on every machine that installs the project.",
                        "Make sure the script is yours and needed; run installs in CI with --ignore-scripts where possible.",
                        rel, line, &format!("\"{k}\": \"{val}\""), None));
                }
            }
        }
        if x == ".py" && is_match(&DOT_RUN, text) && text.contains("Flask(") && !is_match(&PROD_SERVER, &alltext) {
            if let Some(p) = ls.iter().position(|l| is_match(&APP_RUN, l)) {
                out.push(tf("TH-DEV-SERVER", "low", "CWE-497", "Flask development server used to serve the app",
                    "Flask's built-in server is for development: it reveals its version and is not hardened for public traffic.",
                    "Run with gunicorn or waitress when the app is shared or deployed.", rel, p + 1, "", None));
            }
        }
        if x == ".py" && text.contains("BaseHTTPRequestHandler") && !text.contains("sys_version") {
            let line = ls.iter().position(|l| l.contains("BaseHTTPRequestHandler)")).map(|i| i + 1).unwrap_or(0);
            out.push(tf("TH-VERSION", "low", "CWE-497", "Server header reveals the Python version",
                "Attackers use exact versions to pick known exploits.",
                "Set sys_version = \"\" and a plain server_version on the handler class.", rel, line, "", None));
        }
    }
    if let Some(v) = files.iter().find(|f| basename(f) == "vercel.json") {
        if !texts[v].contains("\"headers\"") {
            out.push(tf("TH-DEPLOY-HEADERS", "low", "CWE-693", "Deployed pages have no security headers",
                "Without Content-Security-Policy and frame-ancestors, other sites can frame your pages (clickjacking) and injected scripts are not limited.",
                "Add a headers block to vercel.json: Content-Security-Policy, X-Frame-Options or frame-ancestors, Referrer-Policy, Permissions-Policy.",
                v, 1, "", None));
        }
    }
    out
}

static CWE_RX: LazyLock<Regex> = LazyLock::new(|| rx(r"CWE-(\d+|draft)"));

pub fn classify(f: &Finding) -> Vec<String> {
    if let Some(g) = &f.preset_groups {
        if !g.is_empty() {
            let mut g = g.clone();
            g.sort();
            return g;
        }
    }
    if ["PRJ-NO-README", "PRJ-NO-CI", "PRJ-NO-TESTS"].contains(&f.rule.as_str()) {
        return vec![];
    }
    let mut groups: BTreeSet<&str> = BTreeSet::new();
    for c in CWE_RX.find_iter(&f.cwe).flatten() {
        // only numeric CWEs are matched by the original rule, plus the explicit "CWE-draft" group
        groups.extend(cwe_groups(c.as_str()));
    }
    if groups.is_empty() && (f.rule.starts_with("SEC-") || f.rule.starts_with("GITLEAKS")) {
        groups.extend([WAY_IN, WAY_OUT]);
    }
    if groups.is_empty() && (f.rule.starts_with("DEP-") || f.rule.starts_with("NPM-")) {
        groups.extend([RUN_CODE, WAY_IN, WAY_OUT]);
    }
    if groups.is_empty() {
        return vec![WAY_OUT.into()];
    }
    groups.into_iter().map(String::from).collect()
}

#[derive(Debug, Serialize)]
pub struct Analysis {
    pub root: String,
    pub files_scanned: usize,
    pub tools_used: Vec<String>,
    pub tools_skipped: Vec<String>,
    pub entry_points: Vec<EntryPoint>,
    pub groups: BTreeMap<String, Vec<Finding>>,
    pub hygiene: Vec<Finding>,
    pub vulnerabilities: Vec<Finding>,
    pub counts: serde_json::Map<String, serde_json::Value>,
    pub score: i64,
}

pub fn analyse(root: &Path, use_external: bool) -> Analysis {
    let base: ScanResult = scan::scan(root, use_external);
    let rootp = Path::new(&base.root);
    let files = scan::iter_files(rootp);
    let texts = scan::read_all(rootp, &files);
    let eps = find_entry_points(&files, &texts);
    let mut all = base.findings;
    all.extend(extra_checks(&files, &texts, &eps));
    let mut findings = scan::dedupe(all);
    scan::sort_findings(&mut findings);
    let mut groups: BTreeMap<String, Vec<Finding>> =
        [WAY_IN, WAY_OUT, RUN_CODE].iter().map(|g| (g.to_string(), Vec::new())).collect();
    let mut hygiene = Vec::new();
    let mut vulns = Vec::new();
    for mut f in findings {
        f.groups = classify(&f);
        if f.groups.is_empty() {
            hygiene.push(f);
            continue;
        }
        for g in &f.groups {
            groups.get_mut(g).unwrap().push(f.clone());
        }
        vulns.push(f);
    }
    let refs: Vec<&Finding> = vulns.iter().collect();
    Analysis {
        root: base.root.clone(),
        files_scanned: base.files_scanned,
        tools_used: base.tools_used,
        tools_skipped: base.tools_skipped,
        entry_points: eps,
        counts: counts(&refs),
        score: score(&refs),
        groups,
        hygiene,
        vulnerabilities: vulns,
    }
}

pub fn to_markdown(res: &Analysis) -> String {
    let name = Path::new(&res.root).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let eps = &res.entry_points;
    let counts = res.counts.iter().filter(|(_, v)| v.as_u64().unwrap_or(0) > 0)
        .map(|(k, v)| format!("{v} {k}")).collect::<Vec<_>>();
    let mut out = vec![
        format!("# Vulnerability report: {name}"), String::new(),
        "A vulnerability is (1) a way in for an attacker, (2) a way for data to leak out, or (3) a way for malware or a virus to run code on the server.".into(),
        String::new(),
        format!("**Score {}/100** · {} vulnerabilities · {}", res.score, res.vulnerabilities.len(), counts.join(" · ")),
        String::new(),
        format!("## Attack surface: {} entry points", eps.len()), String::new(),
        "| Method | Path | Kind | Login check | Takes input | Where |".into(), "| --- | --- | --- | --- | --- | --- |".into(),
    ];
    for e in eps {
        out.push(format!("| {} | `{}` | {} | {} | {} | `{}:{}` |", e.method, e.path, e.kind,
            if e.auth { "yes" } else { "no" }, if e.takes_input { "yes" } else { "no" }, e.file, e.line));
    }
    for g in [WAY_IN, WAY_OUT, RUN_CODE] {
        let items = &res.groups[g];
        out.extend([String::new(), format!("## {} ({})", group_title(g), items.len()), String::new()]);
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
        out.extend([String::new(), "## Good practice (not vulnerabilities)".into(), String::new()]);
        out.extend(res.hygiene.iter().map(|f| format!("- {}: {}", f.title, f.fix)));
    }
    let skipped = if res.tools_skipped.is_empty() { String::new() } else { format!(". Skipped: {}", res.tools_skipped.join("; ")) };
    out.extend([String::new(), format!("_Tools: {}{}._", res.tools_used.join(", "), skipped)]);
    out.join("\n") + "\n"
}

// ---------------- exit points: everywhere data leaves the app ----------------

#[derive(Debug, Clone, Serialize)]
pub struct ExitPoint {
    pub kind: String,
    pub target: String,
    pub what: String,
    pub file: String,
    pub line: usize,
    pub external: bool,
}

struct ExitRule {
    kind: &'static str,
    re: Regex,
    what: &'static str,
    exts: Option<&'static [&'static str]>,
}

static EXIT_RULES: LazyLock<Vec<ExitRule>> = LazyLock::new(|| {
    vec![
        ExitRule { kind: "outbound network call", re: rx(r#"(?m)\b(fetch|axios\.\w+|axios)\(\s*[`'"]?(https?://[^'"`\s)]+)?|requests\.(get|post|put|delete|patch)\(|urllib\.request\.urlopen\(|http\.request\(|https\.request\(|httpx\.\w+\("#),
            what: "data sent to another server", exts: Some(&[".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".py", ".html"]) },
        ExitRule { kind: "email or message sent", re: rx(r"(?m)smtplib|sendmail\(|nodemailer|sgMail\.send|twilio|\.send_message\("),
            what: "data sent by email or SMS", exts: None },
        ExitRule { kind: "file written", re: rx(r#"(?m)open\([^)]*['"][wa]b?\+?['"]|fs\.(writeFile|appendFile|createWriteStream)|\.to_csv\(|\.to_json\(|(?<!ctx)(?<!context)\.save\((?!\))|json\.dump\(|pickle\.dump\("#),
            what: "data written to disk", exts: Some(&[".js", ".ts", ".mjs", ".cjs", ".py"]) },
        ExitRule { kind: "log output", re: rx(r"(?m)\bconsole\.(log|info|warn|error|debug)\(|\blogging\.\w+\(|\blogger\.\w+\(|^\s*print\("),
            what: "data written to logs or the terminal", exts: Some(&[".js", ".ts", ".mjs", ".cjs", ".py"]) },
        ExitRule { kind: "browser download", re: rx(r"(?m)URL\.createObjectURL|\.download\s*=|Content-Disposition"),
            what: "data handed to the user as a file", exts: None },
        ExitRule { kind: "browser storage", re: rx(r"(?m)localStorage\.setItem|sessionStorage\.setItem|document\.cookie\s*=|indexedDB"),
            what: "data kept in the visitor's browser", exts: Some(&[".js", ".ts", ".jsx", ".tsx", ".html"]) },
        ExitRule { kind: "database write", re: rx(r"(?m)\b(INSERT|UPDATE|DELETE)\s+(INTO|FROM|\w+\s+SET)\b|\.(insert_one|insert_many|update_one|create|save)\(|\.commit\(\)"),
            what: "data stored in a database", exts: Some(&[".js", ".ts", ".py", ".php"]) },
    ]
});
static TEST_PATH: LazyLock<Regex> = LazyLock::new(|| rx(r"(^|/)(tests?|__tests__|spec)/|\.(test|spec)\."));
static URL_HOST: LazyLock<Regex> = LazyLock::new(|| rx(r"https?://[\w.-]+"));
static THIRD_PARTY: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"(?i)<(script|link|img|iframe|video|source)\b[^>]*(?:src|href)=["'](https?://[^/"']+)"#));

pub fn find_exit_points(files: &[String], texts: &BTreeMap<String, String>, eps: &[EntryPoint]) -> Vec<ExitPoint> {
    let mut exits = Vec::new();
    for e in eps {
        if e.kind != "html form" && !e.kind.contains("reuses") {
            exits.push(ExitPoint { kind: "API / page response".into(), target: format!("{} {}", e.method, e.path),
                what: format!("response sent to whoever calls it{}", if e.auth { "" } else { " (no login required)" }),
                file: e.file.clone(), line: e.line, external: !e.auth });
        }
    }
    for rel in files {
        let text = &texts[rel];
        let x = ext(rel);
        if [".md", ".txt", ".csv", ".json"].contains(&x.as_str()) && basename(rel) != "vercel.json" {
            continue;
        }
        if is_match(&TEST_PATH, rel) {
            continue;
        }
        for (i0, l) in lines(text).iter().enumerate() {
            let s = l.trim();
            if s.starts_with('#') || s.starts_with("//") || s.starts_with('*') {
                continue;
            }
            for r in EXIT_RULES.iter() {
                if let Some(ex) = r.exts {
                    if !ex.contains(&x.as_str()) {
                        continue;
                    }
                }
                if is_match(&r.re, l) {
                    let host = URL_HOST.find(l).ok().flatten().map(|m| m.as_str().split("//").nth(1).unwrap_or("").to_string()).unwrap_or_default();
                    let external = !host.is_empty() && !host.starts_with("localhost") && !host.starts_with("127.0.0.1");
                    exits.push(ExitPoint { kind: r.kind.into(), target: if host.is_empty() { take(s, 60) } else { host },
                        what: r.what.into(), file: rel.clone(), line: i0 + 1, external });
                    break;
                }
            }
        }
        if x == ".html" || x == ".htm" {
            for m in THIRD_PARTY.captures_iter(text).flatten() {
                let start = m.get(0).unwrap().start();
                exits.push(ExitPoint { kind: "third-party request from the browser".into(),
                    target: m[2].split("//").nth(1).unwrap_or("").to_string(),
                    what: "each visitor's IP address and browser details go to this site".into(),
                    file: rel.clone(), line: line_of(text, start), external: true });
            }
        }
    }
    let mut seen = HashSet::new();
    exits.into_iter().filter(|x| seen.insert((x.kind.clone(), x.target.clone(), x.file.clone()))).collect()
}
