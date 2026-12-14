//! Scanner: built-in rules plus Semgrep, Gitleaks and npm audit when they are installed.

use crate::finding::*;
use crate::infra;
use crate::rules::*;
use fancy_regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

pub const SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".next", "vendor", "helperbot-out",
    "coverage",
];
const SKIP_FILES: &[&str] = &["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock"];
const TEXT_EXT: &[&str] = &[
    ".md", ".sh", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".php", ".html", ".htm", ".json", ".yml",
    ".yaml", ".env", ".txt", ".cfg", ".ini", ".toml", ".conf", ".rb", ".go", ".java", ".tf", ".hcl",
];
pub const MAX_BYTES: u64 = 1_000_000;

struct Compiled {
    rx: Regex,
    unless: Option<Regex>,
}

static CODE_RX: LazyLock<Vec<Compiled>> = LazyLock::new(|| {
    CODE_RULES
        .iter()
        .map(|r| Compiled { rx: rx(&format!("(?m){}", r.pattern)), unless: r.unless.map(rx) })
        .collect()
});
static SECRET_RX: LazyLock<Vec<Regex>> =
    LazyLock::new(|| SECRET_RULES.iter().map(|r| rx(&format!("(?m){}", r.pattern))).collect());
static PLACEHOLDER_RX: LazyLock<Regex> = LazyLock::new(|| rx(PLACEHOLDER));
static ENV_SECRET_RX: LazyLock<Regex> =
    LazyLock::new(|| rx(r"^\s*([A-Z0-9_]*(KEY|SECRET|PASSWORD|PASS|TOKEN)[A-Z0-9_]*)\s*=\s*(\S{4,})"));

pub fn is_dockerfile(name: &str) -> bool {
    let low = name.to_lowercase();
    low == "dockerfile" || low.starts_with("dockerfile.") || low.ends_with(".dockerfile")
}

pub fn is_env_file(name: &str) -> bool {
    name == ".env" || (name.starts_with(".env.") && ![".env.example", ".env.sample", ".env.template"].contains(&name))
}

pub fn skip_dir(name: &str) -> bool {
    SKIP_DIRS.contains(&name)
}

/// Every text file worth scanning, relative to root with "/" separators, sorted. Symlinks are never followed.
pub fn iter_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let walker = walkdir::WalkDir::new(root).follow_links(false).sort_by_file_name().into_iter();
    for e in walker.filter_entry(|e| !(e.depth() > 0 && e.file_type().is_dir() && skip_dir(&e.file_name().to_string_lossy()))) {
        let Ok(e) = e else { continue };
        if !e.file_type().is_file() {
            continue; // directories, and symlinks (which could point outside the project)
        }
        let name = e.file_name().to_string_lossy().to_string();
        if SKIP_FILES.contains(&name.as_str()) || name.ends_with(".min.js") {
            continue;
        }
        let x = ext(&name);
        if !TEXT_EXT.contains(&x.as_str()) && !is_env_file(&name) && name != ".gitignore" && !is_dockerfile(&name) {
            continue;
        }
        match e.metadata() {
            Ok(m) if m.len() <= MAX_BYTES => {}
            _ => continue,
        }
        if let Ok(rel) = e.path().strip_prefix(root) {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    out.sort();
    out
}

pub fn read_all(root: &Path, files: &[String]) -> BTreeMap<String, String> {
    files.iter().map(|f| (f.clone(), read_text(root, f))).collect()
}

/// Replace text[start..end] (byte offsets) with its first 4 characters (1 if short) and ****.
pub fn mask(text: &str, start: usize, end: usize) -> String {
    let secret = &text[start..end];
    let keep: String = if secret.chars().count() > 8 { take(secret, 4) } else { take(secret, 1) };
    format!("{}{}****{}", &text[..start], keep, &text[end..])
}

pub fn gitignored_env(root: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(root.join(".gitignore")) else { return false };
    text.lines()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty() && !p.starts_with('#') && !p.starts_with('!'))
        .map(|p| p.trim_start_matches('/'))
        .any(|p| glob::Pattern::new(p).map(|g| g.matches(".env")).unwrap_or(false))
}

fn strip_py(s: &str) -> &str {
    s.trim()
}

pub fn scan_file(rel: &str, text: &str, env_ignored: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let x = ext(rel);
    let name = basename(rel);
    let ls = lines(text);
    let js_like = [".js", ".ts", ".mjs", ".cjs"].contains(&x.as_str());
    for (idx, line) in ls.iter().enumerate() {
        let i = idx + 1;
        if line.contains("helperbot-ignore") {
            continue;
        }
        let stripped = strip_py(line);
        let is_comment = ["//", "#", "*", "/*", "<!--"].iter().any(|p| stripped.starts_with(p));
        if !is_comment {
            for (r, c) in CODE_RULES.iter().zip(CODE_RX.iter()) {
                if !r.exts.contains(&x.as_str()) {
                    continue;
                }
                let Some(m) = find(&c.rx, line) else { continue };
                if let Some(u) = &c.unless {
                    if is_match(u, line) {
                        continue;
                    }
                }
                let snip = match r.mask_group.and_then(|g| m.get(g)) {
                    Some(g) => mask(line, g.start(), g.end()).trim().to_string(),
                    None => line.trim().to_string(),
                };
                let info = RuleInfo {
                    id: r.id, title: r.title, severity: r.severity, cwe: r.cwe, owasp: r.owasp,
                    explain: r.explain, fix: r.fix, fixer: r.fixer, mode: r.mode,
                };
                out.push(Finding::make(&info, rel, i, &snip, "builtin"));
            }
        }
        if is_env_file(name) {
            continue;
        }
        for (r, re) in SECRET_RULES.iter().zip(SECRET_RX.iter()) {
            let Some(m) = find(re, line) else { continue };
            if r.id == "SEC-GENERIC" {
                if let Some(v) = m.get(5) {
                    if is_match(&PLACEHOLDER_RX, v.as_str()) {
                        continue;
                    }
                }
            }
            let snip = match r.mask_group.and_then(|g| m.get(g)) {
                Some(g) => mask(line, g.start(), g.end()).trim().to_string(),
                None => format!("{} ...", take(stripped, 40)),
            };
            let fixer = if r.id != "SEC-PRIVKEY" && js_like { Some("secret_env") } else { None };
            let info = RuleInfo {
                id: r.id, title: r.title, severity: r.severity, cwe: SECRET_CWE, owasp: SECRET_OWASP,
                explain: SECRET_EXPLAIN, fix: SECRET_FIX, fixer, mode: if fixer.is_some() { "edit" } else { "report" },
            };
            out.push(Finding::make(&info, rel, i, &snip, "builtin"));
        }
    }
    if is_env_file(name) && !env_ignored {
        for (idx, line) in ls.iter().enumerate() {
            if let Some(m) = find(&ENV_SECRET_RX, line) {
                let title = format!("Secret {} in a .env file that git will commit", &m[1]);
                let info = RuleInfo {
                    id: "SEC-ENV-COMMITTED", severity: "high", cwe: "CWE-538", owasp: "A05 Security Misconfiguration",
                    title: &title,
                    explain: ".env is not listed in .gitignore, so this secret will be pushed to GitHub with the code.",
                    fix: "Add .env to .gitignore, and rotate the secret if it was ever pushed.", fixer: None, mode: "auto",
                };
                let g = m.get(3).unwrap();
                out.push(Finding::make(&info, rel, idx + 1, mask(line, g.start(), g.end()).trim(), "builtin"));
            }
        }
    }
    out
}

static EXPRESS_RX: LazyLock<Regex> = LazyLock::new(|| rx(r"=\s*express\(\s*\)"));
static HELMET_RX: LazyLock<Regex> = LazyLock::new(|| rx(r"\bhelmet\b"));
static LOGIN_ROUTE_RX: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"(?i)\.(post|get)\(\s*['"`][^'"`]*(login|signin|auth|register|signup|reset)"#));
static RATE_RX: LazyLock<Regex> = LazyLock::new(|| rx(r"rateLimit|rate-limit|express-slow-down"));
static TESTS_RX: LazyLock<Regex> = LazyLock::new(|| rx(r"(^|/)(tests?|__tests__|spec)/|\.(test|spec)\."));

#[allow(clippy::too_many_arguments)]
fn pf(id: &str, sev: &str, title: &str, explain: &str, fix: &str, file: &str, line: usize, cwe: &str, owasp: &str,
      fixer: Option<&str>, mode: &str) -> Finding {
    let info = RuleInfo { id, severity: sev, title, explain, fix, cwe, owasp, fixer, mode };
    Finding::make(&info, if file.is_empty() { "(project)" } else { file }, line, "", "builtin")
}

pub fn project_checks(files: &[String], texts: &BTreeMap<String, String>, env_ignored: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let js: Vec<&String> = files.iter().filter(|f| [".js", ".mjs", ".cjs", ".ts"].iter().any(|e| f.ends_with(e))).collect();
    let alltext: String = js.iter().map(|f| texts.get(*f).map(String::as_str).unwrap_or("")).collect::<Vec<_>>().join("\n");
    let mut app: Option<(String, usize)> = None;
    'outer: for f in &js {
        for (i, l) in lines(&texts[*f]).iter().enumerate() {
            if is_match(&EXPRESS_RX, l) {
                app = Some(((*f).clone(), i + 1));
                break 'outer;
            }
        }
    }
    if let Some((app_file, app_line)) = &app {
        if !is_match(&HELMET_RX, &alltext) {
            out.push(pf("PRJ-NO-HEADERS", "high", "Security headers are missing",
                "Without headers such as Content-Security-Policy and HSTS, browsers give fewer protections against XSS, clickjacking and sniffing.",
                "Add helmet as middleware.", app_file, *app_line, "CWE-693", "A05 Security Misconfiguration",
                Some("security_middleware"), "auto"));
        }
        let mut login: Option<(String, usize)> = None;
        'o2: for f in &js {
            for (i, l) in lines(&texts[*f]).iter().enumerate() {
                if is_match(&LOGIN_ROUTE_RX, l) {
                    login = Some(((*f).clone(), i + 1));
                    break 'o2;
                }
            }
        }
        if let Some((lf, ll)) = login {
            if !is_match(&RATE_RX, &alltext) {
                out.push(pf("PRJ-NO-RATELIMIT", "high", "Login has no rate limit",
                    "An attacker can try thousands of passwords per minute against this login.",
                    "Limit login, signup and reset attempts per IP.", &lf, ll, "CWE-307",
                    "A07 Identification and Authentication Failures", Some("security_middleware"), "auto"));
            }
        }
    }
    if files.iter().any(|f| is_env_file(basename(f))) && !env_ignored {
        out.push(pf("PRJ-ENV-NOT-IGNORED", "high", ".env is not in .gitignore",
            "Your secrets file will be uploaded to GitHub on the next push.", "Add .env to .gitignore.", ".gitignore", 0,
            "CWE-538", "A05 Security Misconfiguration", Some("gitignore_env"), "auto"));
    }
    let lower: Vec<String> = files.iter().map(|f| f.to_lowercase()).collect();
    if !lower.iter().any(|f| f.starts_with("readme")) {
        out.push(pf("PRJ-NO-README", "low", "No README", "Nobody, including future you, knows how to set up or deploy this.",
            "Add a README covering setup, environment variables and deployment.", "", 0, "", "", None, "report"));
    }
    if !lower.iter().any(|f| f.starts_with(".github/workflows/")) {
        out.push(pf("PRJ-NO-CI", "low", "No CI pipeline", "Nothing checks the code automatically on each push.",
            "Add a GitHub Actions workflow that runs tests and this scanner.", "", 0, "", "", None, "report"));
    }
    if !lower.iter().any(|f| is_match(&TESTS_RX, f)) {
        out.push(pf("PRJ-NO-TESTS", "low", "No automated tests", "Fixes can break things without anyone noticing.",
            "Add tests for login, validation and role checks.", "", 0, "", "", None, "report"));
    }
    out
}

// ---------------- dependencies ----------------

static VER_RX: LazyLock<Regex> = LazyLock::new(|| rx(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?"));
static REQ_RX: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*([A-Za-z0-9_.-]+)\s*(==|>=|~=)\s*([\d.]+)"));

pub fn vtuple(v: &str) -> Option<(u64, u64, u64)> {
    let m = find(&VER_RX, v)?;
    let g = |i| m.get(i).map(|x| x.as_str().parse().unwrap_or(0)).unwrap_or(0);
    Some((g(1), g(2), g(3)))
}

fn dep_check(out: &mut Vec<Finding>, advisories: &[Advisory], name: &str, ver: &str, file: &str, line: usize) {
    let Some(v) = vtuple(ver) else { return };
    for a in advisories {
        if a.name != name.to_lowercase() {
            continue;
        }
        if let (Some(from), Some(below)) = (a.safe_from, a.safe_below) {
            if vtuple(from).map(|f| f <= v).unwrap_or(false) && vtuple(below).map(|b| v < b).unwrap_or(false) {
                continue;
            }
        }
        if a.fixed.is_none() || a.fixed.and_then(vtuple).map(|f| v < f).unwrap_or(false) {
            let fix = match a.fixed {
                None => format!("Remove {name}; no fixed version exists."),
                Some(fx) => format!("Upgrade {name} to {fx} or later, then run your tests."),
            };
            let title = format!("{name} {ver} has a known vulnerability ({})", a.cve);
            let explain = format!("This version is affected by {}.", a.summary);
            let info = RuleInfo {
                id: "DEP-VULN", severity: a.severity, cwe: "CWE-1395", owasp: "A06 Vulnerable and Outdated Components",
                title: &title, explain: &explain, fix: &fix, fixer: None, mode: "report",
            };
            out.push(Finding::make(&info, file, line, &format!("\"{name}\": \"{ver}\""), "builtin"));
        }
    }
}

pub fn dep_checks(root: &Path, files: &[String]) -> Vec<Finding> {
    let mut out = Vec::new();
    for rel in files {
        let base = basename(rel);
        if base == "package.json" {
            let text = read_text(root, rel);
            let Ok(pkg) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
            let lock_path = root.join(dirname(rel)).join("package-lock.json");
            let lock = std::fs::read_to_string(&lock_path)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| v.get("packages").cloned())
                .unwrap_or(serde_json::Value::Null);
            for section in ["dependencies", "devDependencies"] {
                let Some(deps) = pkg.get(section).and_then(|d| d.as_object()) else { continue };
                for (name, spec) in deps {
                    let locked = lock.get(format!("node_modules/{name}")).and_then(|x| x.get("version")).and_then(|x| x.as_str());
                    let ver = locked.map(str::to_string).unwrap_or_else(|| spec.as_str().unwrap_or("").to_string());
                    let needle = format!("\"{name}\"");
                    let line = lines(&text).iter().position(|l| l.contains(&needle)).map(|i| i + 1).unwrap_or(0);
                    dep_check(&mut out, NPM_ADVISORIES, name, &ver, rel, line);
                }
            }
        } else if base == "requirements.txt" {
            for (i, line) in lines(&read_text(root, rel)).iter().enumerate() {
                if let Some(m) = find(&REQ_RX, line) {
                    dep_check(&mut out, PYPI_ADVISORIES, &m[1], &m[3], rel, i + 1);
                }
            }
        }
    }
    out
}

// ---------------- external tools (used when installed) ----------------

fn which(cmd: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
        .unwrap_or(false)
}

pub fn run_external(root: &Path) -> (Vec<Finding>, Vec<String>, Vec<String>) {
    let (mut findings, mut used, mut skipped) = (Vec::new(), Vec::new(), Vec::new());
    let s = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    if which("semgrep") {
        match Command::new("semgrep").args(["scan", "--config", "auto", "--json", "--quiet"]).arg(root).output() {
            Ok(o) => {
                let data: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_default();
                for r in data.get("results").and_then(|x| x.as_array()).into_iter().flatten() {
                    let extra = r.get("extra").cloned().unwrap_or_default();
                    let check = s(r, "check_id");
                    let id = format!("SEMGREP:{}", check.rsplit('.').next().unwrap_or(""));
                    let sev = match s(&extra, "severity").as_str() { "ERROR" => "high", "INFO" => "low", _ => "medium" };
                    let msg = s(&extra, "message");
                    let cwe = extra.get("metadata").and_then(|m| m.get("cwe")).and_then(|c| c.as_array())
                        .map(|a| take(&a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","), 40)).unwrap_or_default();
                    let title = take(&msg, 120);
                    let info = RuleInfo { id: &id, severity: sev, title: &title, explain: &msg,
                        fix: "See the Semgrep rule for the recommended fix.", cwe: &cwe, owasp: "", fixer: None, mode: "report" };
                    let path = PathBuf::from(s(r, "path"));
                    let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().to_string();
                    let line = r.get("start").and_then(|x| x.get("line")).and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                    findings.push(Finding::make(&info, &rel, line, s(&extra, "lines").trim(), "semgrep"));
                }
                used.push("semgrep".to_string());
            }
            Err(e) => skipped.push(format!("semgrep failed: {e}")),
        }
    } else {
        skipped.push("semgrep not installed".into());
    }
    if which("gitleaks") {
        let rp = std::env::temp_dir().join(format!("gitleaks-{}.json", std::process::id()));
        let res = Command::new("gitleaks")
            .args(["detect", "--source"]).arg(root)
            .args(["--redact", "--no-banner", "--report-format", "json", "--report-path"]).arg(&rp)
            .output();
        match res {
            Ok(_) => {
                let data: serde_json::Value = std::fs::read(&rp).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
                for r in data.as_array().into_iter().flatten() {
                    let id = format!("GITLEAKS:{}", s(r, "RuleID"));
                    let title = { let d = s(r, "Description"); if d.is_empty() { "Secret found".into() } else { d } };
                    let explain = format!("Gitleaks found a secret in the code or git history (commit {}).", take(&s(r, "Commit"), 8));
                    let info = RuleInfo { id: &id, severity: "critical", cwe: "CWE-798",
                        owasp: "A07 Identification and Authentication Failures", title: &title, explain: &explain,
                        fix: "Remove it from the code and rotate the credential.", fixer: None, mode: "report" };
                    let line = r.get("StartLine").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                    findings.push(Finding::make(&info, &s(r, "File"), line, &take(&s(r, "Match"), 80), "gitleaks"));
                }
                let _ = std::fs::remove_file(&rp);
                used.push("gitleaks".to_string());
            }
            Err(e) => skipped.push(format!("gitleaks failed: {e}")),
        }
    } else {
        skipped.push("gitleaks not installed (git history not scanned)".into());
    }
    if root.join("package-lock.json").exists() && which("npm") {
        match Command::new("npm").args(["audit", "--json"]).current_dir(root).output() {
            Ok(o) => {
                let data: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_default();
                if let Some(v) = data.get("vulnerabilities").and_then(|x| x.as_object()) {
                    for (name, d) in v {
                        let sev = d.get("severity").and_then(|x| x.as_str()).unwrap_or("medium").to_string();
                        let title = format!("{name} has a known vulnerability (npm audit)");
                        let explain = format!("npm audit reports {sev} issues in {name} {}.", s(d, "range"));
                        let info = RuleInfo { id: "NPM-AUDIT", severity: &sev, cwe: "CWE-1395",
                            owasp: "A06 Vulnerable and Outdated Components", title: &title, explain: &explain,
                            fix: "Run npm audit fix, or upgrade as npm audit suggests.", fixer: None, mode: "report" };
                        findings.push(Finding::make(&info, "package-lock.json", 0, name, "npm-audit"));
                    }
                    used.push("npm audit".into());
                } else {
                    skipped.push("npm audit returned no data (offline?)".into());
                }
            }
            Err(e) => skipped.push(format!("npm audit failed: {e}")),
        }
    }
    (findings, used, skipped)
}

// ---------------- entry point ----------------

pub fn dedupe(findings: Vec<Finding>) -> Vec<Finding> {
    let mut sorted = findings;
    sorted.sort_by_key(|f| severity_rank(&f.severity));
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for f in sorted {
        let key = if f.line > 0 {
            (f.file.clone(), f.line.to_string(), if f.cwe.is_empty() { f.rule.clone() } else { f.cwe.clone() })
        } else {
            (f.rule.clone(), f.file.clone(), f.title.clone())
        };
        if seen.insert(key) {
            out.push(f);
        }
    }
    out
}

pub fn sort_findings(fs: &mut [Finding]) {
    fs.sort_by(|a, b| {
        (severity_rank(&a.severity), &a.file, a.line).cmp(&(severity_rank(&b.severity), &b.file, b.line))
    });
}

#[derive(Debug, Serialize)]
pub struct ScanResult {
    pub root: String,
    pub files_scanned: usize,
    pub tools_used: Vec<String>,
    pub tools_skipped: Vec<String>,
    pub rules: usize,
    pub score: i64,
    pub counts: serde_json::Map<String, serde_json::Value>,
    pub findings: Vec<Finding>,
}

pub fn scan(root: &Path, use_external: bool) -> ScanResult {
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let files = iter_files(&root);
    let texts = read_all(&root, &files);
    let env_ignored = gitignored_env(&root);
    let mut findings = Vec::new();
    for f in &files {
        findings.extend(scan_file(f, &texts[f], env_ignored));
    }
    findings.extend(project_checks(&files, &texts, env_ignored));
    findings.extend(dep_checks(&root, &files));
    findings.extend(infra::infra_checks(&root, &files, &texts));
    let mut used = vec!["helperbot built-in rules".to_string()];
    let mut skipped = Vec::new();
    if use_external {
        let (ext, u, s) = run_external(&root);
        findings.extend(ext);
        used.extend(u);
        skipped.extend(s);
    }
    let mut findings = dedupe(findings);
    sort_findings(&mut findings);
    let refs: Vec<&Finding> = findings.iter().collect();
    ScanResult {
        root: root.to_string_lossy().to_string(),
        files_scanned: files.len(),
        tools_used: used,
        tools_skipped: skipped,
        rules: CODE_RULES.len() + SECRET_RULES.len() + infra::INFRA_RULE_COUNT,
        score: score(&refs),
        counts: counts(&refs),
        findings,
    }
}
