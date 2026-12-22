//! Hardening agent: fixes what it can by ADDING files, and writes up the rest. It never
//! changes, moves or deletes an existing file, and proves it (SHA-256 before/after + rollback).
use crate::fixers;
use crate::guard;
use crate::model::{score, Finding};
use crate::scan;
use crate::util::{basename, dirname, rx};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::path::Path;
use walkdir::WalkDir;

pub const OUT: &str = "helperbot-hardening";
const HYGIENE: [&str; 2] = ["PRJ-NO-README", "PRJ-NO-TESTS"];

// ---------------- safety primitives ----------------

pub fn snapshot(root: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let rp = Path::new(root);
    let walker = WalkDir::new(root).into_iter().filter_entry(|e| {
        if e.depth() > 0 && e.file_type().is_dir() {
            let n = e.file_name().to_string_lossy();
            return n != ".git" && n != "node_modules";
        }
        true
    });
    for entry in walker.flatten() {
        if !entry.file_type().is_file() || entry.path_is_symlink() {
            continue;
        }
        if let Ok(bytes) = fs::read(entry.path()) {
            let mut h = Sha256::new();
            h.update(&bytes);
            if let Ok(rel) = entry.path().strip_prefix(rp) {
                out.insert(rel.to_string_lossy().replace('\\', "/"), format!("{:x}", h.finalize()));
            }
        }
    }
    out
}

pub fn sha_of(root: &str, rel: &str) -> String {
    let bytes = fs::read(Path::new(root).join(rel)).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(&bytes);
    format!("{:x}", h.finalize())
}

/// Create a NEW file; fails if anything is already at that path (exclusive create).
pub fn create_file(root: &str, rel: &str, content: &str, created_dirs: &mut Vec<String>) -> std::io::Result<()> {
    let path = Path::new(root).join(rel);
    let parent = path.parent().unwrap().to_path_buf();
    // record parent dirs we are about to create, for rollback
    let mut missing = Vec::new();
    let mut p = parent.clone();
    while p != Path::new(root) && !p.exists() {
        missing.push(p.clone());
        match p.parent() {
            Some(pp) => p = pp.to_path_buf(),
            None => break,
        }
    }
    fs::create_dir_all(&parent)?;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
    f.write_all(content.as_bytes())?;
    let rpath = Path::new(root);
    for d in missing.into_iter().rev() {
        if let Ok(r) = d.strip_prefix(rpath) {
            created_dirs.push(r.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

pub fn free_name(root: &str, rel: &str) -> String {
    if !Path::new(root).join(rel).exists() {
        return rel.to_string();
    }
    let (stem, ext) = match rel.rfind('.') {
        Some(i) => (&rel[..i], &rel[i..]),
        None => (rel, ""),
    };
    let mut k = 2;
    while Path::new(root).join(format!("{stem}-{k}{ext}")).exists() {
        k += 1;
    }
    format!("{stem}-{k}{ext}")
}

pub fn make_patch(before: &HashMap<String, String>, after: &HashMap<String, String>) -> String {
    let mut rels: Vec<&String> = after.keys().collect();
    rels.sort();
    let mut out = String::new();
    for rel in rels {
        let a = before.get(rel).cloned().unwrap_or_default();
        let b = &after[rel];
        let diff = similar::TextDiff::from_lines(&a, b);
        let ud = diff.unified_diff().header(&format!("a/{rel}"), &format!("b/{rel}")).to_string();
        out.push_str(&ud);
    }
    out
}

fn copy_tree(src: &str, dst: &str) -> std::io::Result<()> {
    let ignore: HashSet<&str> = [".git", "node_modules", "venv", ".venv", "__pycache__", "helperbot-out", "helperbot-harden-out"].into_iter().collect();
    let sp = Path::new(src);
    fs::create_dir_all(dst)?;
    let walker = WalkDir::new(src).into_iter().filter_entry(|e| {
        if e.depth() > 0 && e.file_type().is_dir() {
            let n = e.file_name().to_string_lossy();
            return !ignore.contains(n.as_ref());
        }
        true
    });
    for entry in walker.flatten() {
        if entry.path_is_symlink() {
            continue;
        }
        let rel = match entry.path().strip_prefix(sp) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let target = Path::new(dst).join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(p) = target.parent() {
                fs::create_dir_all(p)?;
            }
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

// ---------------- project shape ----------------

#[derive(Default)]
pub struct App {
    pub express: Option<(String, usize, String)>,
    pub flask: Option<(String, usize, String)>,
    pub ports: BTreeSet<i64>,
    pub server: bool,
    pub dockerfiles: Vec<String>,
    pub manifests: HashSet<String>,
}

pub fn detect_app(texts: &HashMap<String, String>) -> App {
    let mut info = App::default();
    let express = rx(r#"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*express\(\s*\)"#);
    let listen = rx(r#"\.listen\(\s*(?:process\.env\.PORT\s*\|\|\s*)?(\d{2,5})"#);
    let server_js = rx(r#"\b(createServer|express\(\)|fastify\(|new Koa\()"#);
    let flask = rx(r#"^\s*([A-Za-z_]\w*)\s*=\s*Flask\("#);
    let port_py = rx(r#"\bport\s*=\s*(\d{2,5})"#);
    let server_py = rx(r#"Flask\(|FastAPI\(|BaseHTTPRequestHandler|uvicorn\.run|django"#);
    let expose = rx(r#"(?im)^\s*EXPOSE\s+(\d{2,5})"#);

    let mut rels: Vec<&String> = texts.keys().collect();
    rels.sort();
    for rel in rels {
        let text = &texts[rel];
        let name = basename(rel).to_lowercase();
        let ext = crate::util::extension(&name);
        let lines: Vec<&str> = text.lines().collect();
        if [".js", ".cjs", ".mjs", ".ts"].contains(&ext.as_str()) {
            for (i, l) in lines.iter().enumerate() {
                if info.express.is_none() {
                    if let Ok(Some(c)) = express.captures(l) {
                        info.express = Some((rel.clone(), i + 1, c.get(1).map(|m| m.as_str().to_string()).unwrap_or_default()));
                    }
                }
                for c in listen.captures_iter(l).flatten() {
                    if let Some(p) = c.get(1).and_then(|m| m.as_str().parse().ok()) {
                        info.ports.insert(p);
                    }
                }
                if server_js.is_match(l).unwrap_or(false) {
                    info.server = true;
                }
            }
        } else if ext == ".py" {
            for (i, l) in lines.iter().enumerate() {
                if info.flask.is_none() {
                    if let Ok(Some(c)) = flask.captures(l) {
                        info.flask = Some((rel.clone(), i + 1, c.get(1).map(|m| m.as_str().to_string()).unwrap_or_default()));
                    }
                }
                for c in port_py.captures_iter(l).flatten() {
                    if let Some(p) = c.get(1).and_then(|m| m.as_str().parse().ok()) {
                        info.ports.insert(p);
                    }
                }
            }
            if server_py.is_match(text).unwrap_or(false) {
                info.server = true;
            }
        } else if crate::scan::is_dockerfile(&name) {
            info.dockerfiles.push(rel.clone());
            for c in expose.captures_iter(text).flatten() {
                if let Some(p) = c.get(1).and_then(|m| m.as_str().parse().ok()) {
                    info.ports.insert(p);
                }
            }
        }
        if name == "package.json" || name == "requirements.txt" || name == "pyproject.toml" {
            info.manifests.insert(name);
        }
    }
    if info.express.is_some() || info.flask.is_some() {
        info.server = true;
    }
    info
}

// ---------------- templates ----------------

include!("harden_templates.rs");

// ---------------- the additions plan ----------------

#[derive(Clone, Serialize)]
pub struct Addition {
    pub path: String,
    #[serde(skip)]
    pub content: String,
    pub title: String,
    #[serde(skip)]
    pub fixes: Vec<String>,
    #[serde(skip)]
    pub mitigates: Vec<String>,
    pub switch_on: Vec<String>,
    pub fill_in: Vec<String>,
    #[serde(skip)]
    pub executable: bool,
}

#[allow(clippy::too_many_arguments)]
fn addition(path: &str, content: String, title: &str, fixes: &[&str], mitigates: &[&str], switch_on: Vec<String>, fill_in: Vec<String>, executable: bool) -> Addition {
    Addition {
        path: path.to_string(),
        content,
        title: title.to_string(),
        fixes: fixes.iter().map(|s| s.to_string()).collect(),
        mitigates: mitigates.iter().map(|s| s.to_string()).collect(),
        switch_on,
        fill_in,
        executable,
    }
}

fn plan_additions(target: &str, findings: &[Finding], _texts: &HashMap<String, String>, app: &App, fixer_new_files: &[(String, String)], arch: crate::profile::Archetype) -> Vec<Addition> {
    let rules: HashSet<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    let mut adds: Vec<Addition> = Vec::new();

    for (rel, content) in fixer_new_files {
        if rel.ends_with(fixers::SECURITY_FILE) {
            if let Some((app_file, line, var)) = &app.express {
                let req = {
                    // security file sits in the app's dir, so a sibling require
                    let d = dirname(app_file);
                    if d.is_empty() { format!("./{}", fixers::SECURITY_FILE) } else { format!("./{}", fixers::SECURITY_FILE) }
                };
                adds.push(addition(rel, content.clone(),
                    "Security headers (helmet), login rate limiting, and the helper functions the suggested code fixes use",
                    &["PRJ-NO-HEADERS", "PRJ-NO-RATELIMIT"], &[],
                    vec![
                        format!("In `{app_file}`, right after line {line} (`const {var} = express()`), add:\n\n  ```js\n  const helperbot = require('{req}'); helperbot({var});\n  ```"),
                        "Install its two packages: `npm install helmet express-rate-limit`".to_string(),
                    ], vec![], false));
            }
        } else if basename(rel) == ".gitignore" {
            adds.push(addition(rel, content.clone(), "Keeps .env and other secret files out of git",
                &["PRJ-ENV-NOT-IGNORED", "SEC-ENV-COMMITTED"], &[], vec![], vec![], false));
        } else if basename(rel) == ".env.example" {
            adds.push(addition(rel, content.clone(), "Lists the settings your app needs, without their values", &[], &[], vec![], vec![], false));
        }
    }

    if let Some((app_file, line, var)) = &app.flask {
        let rel = if dirname(app_file).is_empty() { "helperbot_security.py".to_string() } else { format!("{}/helperbot_security.py", dirname(app_file)) };
        adds.push(addition(&rel, FLASK_HELPER.to_string(), "Security headers and a login rate limit for the Flask app",
            &[], &[],
            vec![format!("In `{app_file}`, right after line {line} (`{var} = Flask(...)`), add:\n\n  ```python\n  from helperbot_security import harden\n  harden({var})\n  ```")],
            vec![], false));
    }

    // Application-layer (L7) DoS hardening for Express: global rate limit, progressive
    // slow-down, and slow-loris timeouts. Honest about not stopping a volumetric DDoS.
    if let Some((app_file, line, var)) = &app.express {
        let d = dirname(app_file);
        let rel = if d.is_empty() { "helperbot-dos.js".to_string() } else { format!("{d}/helperbot-dos.js") };
        adds.push(addition(&rel, EXPRESS_DOS.to_string(),
            "Application-layer DoS protection: per-IP rate limit, progressive slow-down and slow-loris timeouts (not volumetric DDoS — see the notes)",
            &[], &["TH-PUBLIC-NO-LIMIT"],
            vec![
                format!("In `{app_file}`, right after line {line} (`const {var} = express()`), add:\n\n  ```js\n  const dosProtect = require('./helperbot-dos'); dosProtect({var});\n  ```"),
                format!("Cap request body size on your parsers, e.g. `{var}.use(express.json({{ limit: '100kb' }}));` (and the same `limit` on `express.urlencoded`)."),
                format!("Where you call `{var}.listen(...)`, keep the server and guard it:\n\n  ```js\n  const server = {var}.listen(PORT);\n  dosProtect.guardServer(server);\n  ```"),
                "Install its package: `npm install express-rate-limit` (optional: `express-slow-down` for progressive delays).".to_string(),
            ], vec![], false));
    }

    let firewall_rules: Vec<String> = rules.iter().filter(|r| r.starts_with("INFRA-FIREWALL")).map(|s| s.to_string()).collect();
    if app.server || !firewall_rules.is_empty() || !app.dockerfiles.is_empty() || rules.contains("PY-BIND-ALL") {
        let ports: Vec<String> = app.ports.iter().filter(|p| **p != 80 && **p != 443).map(|p| p.to_string()).collect();
        let ports_str = if ports.is_empty() { "none found".to_string() } else { ports.join(", ") };
        let mut mit = firewall_rules.clone();
        mit.push("PY-BIND-ALL".into());
        mit.push("TH-PUBLIC-NO-LIMIT".into());
        adds.push(addition(&format!("{OUT}/firewall/ufw-setup.sh"), UFW_SCRIPT.replace("__PORTS__", &ports_str),
            "Host firewall: blocks every inbound port except SSH from your address and web traffic",
            &[], &mit.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            vec![format!("On the server: `sudo ADMIN_IP=<your IP> bash {OUT}/firewall/ufw-setup.sh` (read it first)")],
            vec!["ADMIN_IP when you run it".to_string()], true));
        adds.push(addition(&format!("{OUT}/firewall/fail2ban-jail.local"), FAIL2BAN.to_string(),
            "Bans addresses that keep failing to log in over SSH", &[], &[],
            vec!["On the server: `apt-get install fail2ban`, copy the file to `/etc/fail2ban/jail.local`, then `systemctl restart fail2ban`".to_string()],
            vec![], false));
    }

    if app.server {
        let port = app.ports.iter().find(|p| **p != 80 && **p != 443).copied().unwrap_or(3000);
        adds.push(addition(&format!("{OUT}/nginx/helperbot-http.conf"), NGINX_HTTP.to_string(),
            "nginx: hides the server version and sets up rate-limit zones",
            &[], &["TH-VERSION", "TH-DEV-SERVER", "TH-PUBLIC-NO-LIMIT"],
            vec!["Copy to `/etc/nginx/helperbot-http.conf` and add `include /etc/nginx/helperbot-http.conf;` inside `http { }`".to_string()],
            vec![], false));
        adds.push(addition(&format!("{OUT}/nginx/helperbot-server.conf"), NGINX_SERVER.replace("__PORT__", &port.to_string()),
            "nginx: security headers, rate + connection limits, slow-loris timeouts, and blocks requests for .env, .git and backups",
            &[], &["PRJ-NO-HEADERS", "TH-PUBLIC-NO-LIMIT", "SEC-ENV-COMMITTED", "EXPOSED-FILE"],
            vec!["Copy to `/etc/nginx/helperbot-server.conf`, add `include /etc/nginx/helperbot-server.conf;` inside each `server { }`, then `nginx -t && systemctl reload nginx`".to_string()],
            vec![], false));

        // Honest explainer: what the L7 files cover, and why volumetric DDoS needs a CDN/WAF.
        adds.push(addition(&format!("{OUT}/ddos-and-dos.md"), DOS_NOTES.to_string(),
            "How the added files handle application-layer DoS, and why a real volumetric DDoS needs a CDN/WAF in front",
            &[], &[], vec![], vec![], false));
    }

    if !firewall_rules.is_empty() {
        let mut ports: BTreeSet<i64> = BTreeSet::new();
        let num = rx(r#"\b(\d{2,5}) \("#);
        for f in findings {
            if f.rule.starts_with("INFRA-FIREWALL") {
                for c in num.captures_iter(&f.title).flatten() {
                    if let Some(p) = c.get(1).and_then(|m| m.as_str().parse().ok()) {
                        ports.insert(p);
                    }
                }
            }
        }
        if ports.is_empty() {
            ports = [22, 3389, 3306, 5432, 6379, 27017].into_iter().collect();
        }
        let mut body = NACL_HEAD.to_string();
        for (k, p) in ports.iter().enumerate() {
            let name = format!("port {p} ({})", crate::infra::sensitive_port(*p).unwrap_or("admin"));
            body.push_str(&nacl_deny(&name, 10 * (k as i64 + 1), *p));
        }
        body.push_str(NACL_TAIL);
        adds.push(addition(&format!("{OUT}/terraform/helperbot-block-admin-ports.tf.example"), body,
            "Network ACL example that blocks the exposed admin/database ports at the subnet",
            &[], &firewall_rules.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            vec!["Review it, fill in the three variables, then rename it to `.tf` and run `terraform plan`".to_string()],
            vec!["helperbot_vpc_id".into(), "helperbot_subnet_ids".into(), "helperbot_admin_cidr".into()], false));
    }

    for df in &app.dockerfiles {
        let d = dirname(df);
        let rel = if d.is_empty() { ".dockerignore".to_string() } else { format!("{d}/.dockerignore") };
        if !adds.iter().any(|a| a.path == rel) {
            adds.push(addition(&rel, DOCKERIGNORE.to_string(), "Keeps .env, keys and backups out of the Docker image",
                &[], &["DOCKER-SECRET", "SEC-ENV-COMMITTED"], vec![], vec![], false));
        }
    }

    let has_manifest = app.manifests.contains("package.json") || app.manifests.contains("requirements.txt");
    if has_manifest && (rules.contains("PRJ-NO-CI") || rules.contains("DEP-VULN") || rules.contains("NPM-AUDIT")) {
        adds.push(addition(".github/workflows/helperbot-dependency-audit.yml", CI_WORKFLOW.to_string(),
            "Checks dependencies for known vulnerabilities on every push and weekly",
            &["PRJ-NO-CI"], &["DEP-VULN", "NPM-AUDIT"], vec![], vec![], false));
    }

    let have_policy = ["", ".github", "docs"]
        .iter()
        .flat_map(|p| ["SECURITY.md", "security.md", "Security.md"].map(|n| (p.to_string(), n)))
        .any(|(p, n)| {
            let rel = if p.is_empty() { n.to_string() } else { format!("{p}/{n}") };
            Path::new(target).join(rel).exists()
        });
    if !have_policy {
        adds.push(addition("SECURITY.md", SECURITY_MD.to_string(), "Tells people how to report a security problem privately",
            &[], &[], vec![], vec!["the contact address (security-contact@your-domain)".to_string()], false));
    }

    // Tailored blue-team checklist for the detected archetype.
    use crate::profile::Archetype;
    if arch != Archetype::Generic {
        adds.push(addition(&format!("{OUT}/blue-team-measures.md"), crate::profile::measures_markdown(arch),
            &format!("Blue-team checklist tailored to a {} project", arch.label().to_lowercase()),
            &[], &[], vec![], vec![], false));
    }
    // A static site gets few server-side files, so give it edge security headers directly.
    if arch == Archetype::StaticSite {
        adds.push(addition(&format!("{OUT}/static-site/_headers"), STATIC_HEADERS.to_string(),
            "Security headers for a static host (Netlify / Cloudflare Pages _headers format)",
            &[], &["TH-DEPLOY-HEADERS", "TH-NO-SRI"],
            vec!["Copy `_headers` to your site's publish root (Netlify and Cloudflare Pages read it automatically). For Vercel, put the same values in a headers block in vercel.json.".to_string()],
            vec![], false));
    }
    adds
}

fn outside(rule: &str) -> bool {
    rule.starts_with("SEC-") || rule.starts_with("GITLEAKS") || rule == "EXPOSED-FILE" || rule == "DEP-VULN" || rule == "NPM-AUDIT"
}

// ---------------- result types ----------------

#[derive(Clone, Serialize)]
pub struct Scores {
    pub before: i64,
    pub now: i64,
    pub switched_on: i64,
    pub with_patch: i64,
}

pub struct HardenResult {
    pub target: String,
    pub report: String,
    pub report_md: String,
    pub added: Vec<Addition>,
    pub skipped: Vec<(String, String)>,
    pub written: Vec<String>,
    pub findings: Vec<Finding>,
    pub scores: Scores,
    pub introduced: Vec<Finding>,
    pub checked: usize,
    pub changed: Vec<String>,
    pub original_untouched: bool,
    pub patch: Option<String>,
    pub patch_rel: Option<String>,
    pub patch_guard_passed: bool,
    pub edits: Vec<String>,
    pub detection: crate::profile::Detection,
    pub arch_slug: String,
    pub arch_label: String,
    pub measures: Vec<crate::profile::Measure>,
}

fn remove_all(root: &str, written: &[String], created_dirs: &[String]) {
    for rel in written {
        let _ = fs::remove_file(Path::new(root).join(rel));
    }
    let mut dirs: Vec<&String> = created_dirs.iter().collect();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
    for d in dirs {
        let _ = fs::remove_dir(Path::new(root).join(d));
    }
}

pub fn run(project: &str, out: Option<&str>, in_place: bool) -> Result<HardenResult, String> {
    run_full(project, out, in_place, None, &[])
}

/// Like `run`, but with the project archetype chosen by the caller (web confirm / CLI
/// --profile). When `profile_override` is None the archetype is auto-detected.
pub fn run_profiled(project: &str, out: Option<&str>, in_place: bool, profile_override: Option<crate::profile::Archetype>) -> Result<HardenResult, String> {
    run_full(project, out, in_place, profile_override, &[])
}

/// `leaks` are credentials found outside this folder's files, i.e. in its git history.
pub fn run_full(project: &str, out: Option<&str>, in_place: bool, profile_override: Option<crate::profile::Archetype>, leaks: &[crate::secrets::Leak]) -> Result<HardenResult, String> {
    let project = fs::canonicalize(project).map_err(|_| format!("{project} is not a folder"))?.to_string_lossy().into_owned();
    if !Path::new(&project).is_dir() {
        return Err(format!("{project} is not a folder"));
    }
    let original_before = snapshot(&project);

    let target = if in_place {
        project.clone()
    } else {
        let out = out.unwrap_or("helperbot-harden-out");
        let base = Path::new(&project).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "project".into());
        let t = Path::new(out).join(&base).to_string_lossy().into_owned();
        if Path::new(&t).exists() {
            return Err(format!("{t} already exists; pick another output folder"));
        }
        fs::create_dir_all(out).map_err(|e| e.to_string())?;
        copy_tree(&project, &t).map_err(|e| e.to_string())?;
        fs::canonicalize(&t).map(|p| p.to_string_lossy().into_owned()).unwrap_or(t)
    };

    let before = snapshot(&target);
    let res = scan::scan(&target);
    let mut findings = res.findings.clone();
    let files = scan::iter_files(&target);
    let texts: HashMap<String, String> = files.iter().map(|f| (f.clone(), scan::read_text(&target, f))).collect();
    let deps = project_deps(&target);
    let app = detect_app(&texts);

    // Recognise what kind of project this is, then layer archetype-specific measures on top.
    let eps = crate::threats::find_entry_points(&files, &texts);
    let detection = crate::profile::detect(&texts, &app, &deps, &eps);
    let arch = profile_override.unwrap_or_else(|| detection.archetype());
    for f in crate::profile::extra_findings(arch, &texts, &eps) {
        if !findings.iter().any(|g| g.rule == f.rule && g.file == f.file && g.line == f.line) {
            findings.push(f);
        }
    }

    let leaked = crate::secrets::to_findings(leaks, &findings);
    findings.extend(leaked);

    // Deterministic fixers compute every change; split into additions vs suggested edits.
    let fixable: HashSet<String> = findings.iter().filter(|f| f.fixer.is_some()).map(|f| f.id.clone()).collect();
    let (proposed, ctx) = fixers::apply_fixes(&texts, &findings, &fixable, deps.clone());
    let new_file_keys: HashSet<String> = ctx.new_files.iter().map(|(k, _)| k.clone()).collect();
    let mut edits: HashMap<String, String> = HashMap::new();
    for (rel, content) in &proposed {
        if texts.contains_key(rel) && !new_file_keys.contains(rel) && *content != texts[rel] {
            edits.insert(rel.clone(), content.clone());
        }
    }
    let before_edits: HashMap<String, String> = edits.keys().map(|r| (r.clone(), texts[r].clone())).collect();
    let patch = make_patch(&before_edits, &edits);
    let approved_lines: HashSet<(String, usize)> = findings.iter().filter(|f| fixable.contains(&f.id) && f.line > 0).map(|f| (f.file.clone(), f.line)).collect();
    let patch_guard = if patch.is_empty() {
        guard::GuardResult { passed: true, reasons: vec![] }
    } else {
        guard::check(&patch, &approved_lines, &[], 400, 0.7)
    };

    // Per-line suggestions (what to change), computed but never applied.
    let mut per_line: HashMap<String, String> = HashMap::new();
    {
        let mut scratch = fixers::scratch_ctx(deps.clone());
        for f in &findings {
            if let Some(fx) = f.fixer.as_deref().and_then(fixers::line_fixer) {
                if f.line > 0 && texts.contains_key(&f.file) {
                    let current = texts[&f.file].split('\n').nth(f.line - 1).unwrap_or("").to_string();
                    if let Some(new) = fx(&current, f, &mut scratch) {
                        if new != current {
                            per_line.insert(f.id.clone(), new.trim().to_string());
                        }
                    }
                }
            }
        }
    }

    let fixer_new_files: Vec<(String, String)> = ctx.new_files.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let plan = plan_additions(&target, &findings, &texts, &app, &fixer_new_files, arch);
    // The in-memory copy of every file's text isn't needed past this point; free it now so
    // peak memory tracks the plan and findings, not the whole repo, however large the repo is.
    drop(texts);
    drop(proposed);

    let mut written: Vec<String> = Vec::new();
    let mut created_dirs: Vec<String> = Vec::new();
    let mut added: Vec<Addition> = Vec::new();
    let mut skipped: Vec<(String, String)> = Vec::new();
    for a in &plan {
        if Path::new(&target).join(&a.path).exists() {
            skipped.push((a.path.clone(), "a file already exists there; left untouched".into()));
            continue;
        }
        let one: HashMap<String, String> = [(a.path.clone(), a.content.clone())].into_iter().collect();
        let check = guard::check(&make_patch(&HashMap::new(), &one), &HashSet::new(), &[], 5000, 0.7);
        if !check.passed {
            skipped.push((a.path.clone(), format!("failed the safety check: {}", check.reasons.join("; "))));
            continue;
        }
        match create_file(&target, &a.path, &a.content, &mut created_dirs) {
            Ok(()) => {
                #[cfg(unix)]
                if a.executable {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(Path::new(&target).join(&a.path), fs::Permissions::from_mode(0o755));
                }
                written.push(a.path.clone());
                added.push(a.clone());
            }
            Err(_) => skipped.push((a.path.clone(), "a file already exists there; left untouched".into())),
        }
    }

    let finish = (|| -> Result<HardenResult, String> {
        // Re-scan with the new files present: proves what they resolve and that they add nothing.
        let after_res = scan::scan(&target);
        let after_keys: HashSet<(String, String)> = after_res.findings.iter().map(|f| (f.rule.clone(), f.file.clone())).collect();
        let written_set: HashSet<&String> = written.iter().collect();
        let introduced: Vec<Finding> = after_res
            .findings
            .iter()
            .filter(|f| written_set.contains(&f.file) || written.iter().any(|p| p.starts_with(OUT) && p.contains('/') && f.file.starts_with(&format!("{}/", p.rsplit_once('/').map(|(a, _)| a).unwrap_or(p)))))
            .cloned()
            .collect();

        let mut fixes_by: HashMap<String, Addition> = HashMap::new();
        for a in &added {
            for r in &a.fixes {
                fixes_by.entry(r.clone()).or_insert_with(|| a.clone());
            }
        }
        for f in findings.iter_mut() {
            f.mitigated_by = added.iter().filter(|a| a.mitigates.contains(&f.rule)).map(|a| a.path.clone()).collect();
            f.suggested = per_line.get(&f.id).cloned();
            let a = fixes_by.get(&f.rule);
            if let Some(a) = a {
                if a.switch_on.is_empty() && !after_keys.contains(&(f.rule.clone(), f.file.clone())) {
                    f.status = "fixed".into();
                    f.fixed_by = Some(a.path.clone());
                } else if !a.switch_on.is_empty() {
                    f.status = "switch_on".into();
                    f.fixed_by = Some(a.path.clone());
                } else if outside(&f.rule) && f.suggested.is_none() {
                    f.status = "outside".into();
                } else if HYGIENE.contains(&f.rule.as_str()) {
                    f.status = "hygiene".into();
                } else {
                    f.status = "code".into();
                }
            } else if outside(&f.rule) && f.suggested.is_none() {
                f.status = "outside".into();
            } else if HYGIENE.contains(&f.rule.as_str()) {
                f.status = "hygiene".into();
            } else {
                f.status = "code".into();
            }
        }

        let sc = |pred: &dyn Fn(&Finding) -> bool| -> i64 { score(&findings.iter().filter(|f| pred(f)).cloned().collect::<Vec<_>>()) };
        let scores = Scores {
            before: score(&findings),
            now: sc(&|f| f.status != "fixed"),
            switched_on: sc(&|f| f.status != "fixed" && f.status != "switch_on"),
            with_patch: sc(&|f| f.status != "fixed" && f.status != "switch_on" && f.suggested.is_none()),
        };

        let report_rel = free_name(&target, &format!("{OUT}/REPORT.md"));
        let patch_rel = if patch.is_empty() { None } else { Some(free_name(&target, &format!("{OUT}/suggested-changes.patch"))) };
        let mut edit_rels: Vec<String> = edits.keys().cloned().collect();
        edit_rels.sort();

        let report_md = render_report(&ReportCtx {
            project: basename(&project).to_string(),
            in_place,
            checked: before.len(),
            added: &added,
            skipped: &skipped,
            findings: &findings,
            scores: &scores,
            introduced: &introduced,
            patch_rel: patch_rel.clone(),
            patch_guard_passed: patch_guard.passed,
            edits: &edit_rels,
            arch,
            confident: detection.confident,
            ranked: &detection.ranked,
        });

        if let Some(ref pr) = patch_rel {
            create_file(&target, pr, &patch, &mut created_dirs).map_err(|e| e.to_string())?;
            written.push(pr.clone());
        }
        create_file(&target, &report_rel, &report_md, &mut created_dirs).map_err(|e| e.to_string())?;
        written.push(report_rel.clone());

        let manifest_rel = free_name(&target, &format!("{OUT}/manifest.json"));
        let manifest = serde_json::json!({
            "project": project,
            "in_place": in_place,
            "added": written.iter().map(|p| serde_json::json!({"path": p, "sha256": sha_of(&target, p)})).collect::<Vec<_>>(),
            "created_dirs": created_dirs,
            "original_files_checked": before.len(),
            "undo": "helperbot harden --undo <project>  (removes only these files, and only if unchanged)"
        });
        create_file(&target, &manifest_rel, &(serde_json::to_string_pretty(&manifest).unwrap() + "\n"), &mut created_dirs).map_err(|e| e.to_string())?;
        written.push(manifest_rel);

        Ok(HardenResult {
            target: target.clone(),
            report: Path::new(&target).join(&report_rel).to_string_lossy().into_owned(),
            report_md,
            added: added.clone(),
            skipped: skipped.clone(),
            written: written.clone(),
            findings: findings.clone(),
            scores,
            introduced,
            checked: before.len(),
            changed: vec![],
            original_untouched: true,
            patch: patch_rel.as_ref().map(|p| Path::new(&target).join(p).to_string_lossy().into_owned()),
            patch_rel,
            patch_guard_passed: patch_guard.passed,
            edits: edit_rels,
            detection: detection.clone(),
            arch_slug: arch.slug().to_string(),
            arch_label: arch.label().to_string(),
            measures: crate::profile::measures(arch),
        })
    })();

    let mut result = match finish {
        Ok(r) => r,
        Err(e) => {
            remove_all(&target, &written, &created_dirs);
            return Err(e);
        }
    };

    // The proof: every file that existed before is byte-for-byte identical now.
    let after = snapshot(&target);
    let changed: Vec<String> = before.iter().filter(|(k, v)| after.get(*k) != Some(*v)).map(|(k, _)| k.clone()).collect();
    if !changed.is_empty() {
        remove_all(&target, &result.written, &created_dirs);
        return Err(format!("Existing files changed during the run, so everything it added was removed: {}", changed.join(", ")));
    }
    result.changed = changed;
    result.original_untouched = in_place || snapshot(&project) == original_before;
    Ok(result)
}

pub struct UndoResult {
    pub removed: Vec<String>,
    pub kept_because_edited: Vec<String>,
}

pub fn undo(project: &str) -> Result<UndoResult, String> {
    let project = fs::canonicalize(project).map_err(|_| "no such folder".to_string())?.to_string_lossy().into_owned();
    let folder = Path::new(&project).join(OUT);
    if !folder.is_dir() {
        return Err(format!("No {OUT}/manifest.json in {project}: nothing to undo."));
    }
    let mut manifests: Vec<_> = fs::read_dir(&folder)
        .map_err(|e| e.to_string())?
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.starts_with("manifest") && n.ends_with(".json")
        })
        .collect();
    manifests.sort_by_key(|e| e.metadata().and_then(|m| m.modified()).ok());
    let latest = manifests.last().ok_or_else(|| format!("No {OUT}/manifest.json in {project}: nothing to undo."))?;
    let m: serde_json::Value = serde_json::from_str(&fs::read_to_string(latest.path()).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let mut removed = Vec::new();
    let mut kept = Vec::new();
    if let Some(items) = m.get("added").and_then(|a| a.as_array()) {
        for item in items {
            let path = item.get("path").and_then(|p| p.as_str()).unwrap_or("");
            let want = item.get("sha256").and_then(|p| p.as_str()).unwrap_or("");
            let full = Path::new(&project).join(path);
            if full.exists() {
                if sha_of(&project, path) == want {
                    let _ = fs::remove_file(&full);
                    removed.push(path.to_string());
                } else {
                    kept.push(path.to_string());
                }
            }
        }
    }
    let _ = fs::remove_file(latest.path());
    if let Some(dirs) = m.get("created_dirs").and_then(|d| d.as_array()) {
        let mut ds: Vec<&str> = dirs.iter().filter_map(|d| d.as_str()).collect();
        ds.sort_by_key(|d| std::cmp::Reverse(d.len()));
        for d in ds {
            let _ = fs::remove_dir(Path::new(&project).join(d));
        }
    }
    Ok(UndoResult { removed, kept_because_edited: kept })
}

// ---------------- dependencies helper (from pipeline.project_deps) ----------------

pub fn project_deps(root: &str) -> HashSet<String> {
    let mut deps = HashSet::new();
    let walker = WalkDir::new(root).into_iter().filter_entry(|e| {
        if e.depth() > 0 && e.file_type().is_dir() {
            let n = e.file_name().to_string_lossy();
            return !scan::SKIP_DIRS.contains(&n.as_ref());
        }
        true
    });
    for entry in walker.flatten() {
        if entry.file_name() == "package.json" {
            if let Ok(txt) = fs::read_to_string(entry.path()) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                    for key in ["dependencies", "devDependencies"] {
                        if let Some(obj) = v.get(key).and_then(|d| d.as_object()) {
                            for k in obj.keys() {
                                deps.insert(k.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    deps
}

// ---------------- report ----------------

pub fn example(rule: &str) -> Option<&'static str> {
    examples().into_iter().find(|(k, _)| *k == rule).map(|(_, v)| v)
}

struct ReportCtx<'a> {
    project: String,
    in_place: bool,
    checked: usize,
    added: &'a [Addition],
    skipped: &'a [(String, String)],
    findings: &'a [Finding],
    scores: &'a Scores,
    introduced: &'a [Finding],
    patch_rel: Option<String>,
    patch_guard_passed: bool,
    edits: &'a [String],
    arch: crate::profile::Archetype,
    confident: bool,
    ranked: &'a [crate::profile::Candidate],
}

fn render_report(c: &ReportCtx) -> String {
    let by = |s: &str| -> Vec<&Finding> { c.findings.iter().filter(|f| f.status == s).collect() };
    let fixed = by("fixed");
    let code = by("code");
    let out_items = by("outside");
    let hyg = by("hygiene");
    let mut l: Vec<String> = Vec::new();
    l.push(format!("# Helper Bot hardening report: {}", c.project));
    l.push(String::new());
    l.push(format!("{} · {}", crate::nowstamp(), if c.in_place { "added to the project itself" } else { "added to a copy of the project" }));
    l.push(String::new());
    l.push("## Your code was not changed".into());
    l.push(String::new());
    l.push(format!("All {} files that existed before the run were checked with SHA-256 before and after: **0 changed, 0 deleted**. This run only created {} new protection files plus this report.", c.checked, c.added.len()));
    l.push("Every file was written with exclusive-create, which the operating system refuses if a file is already there.".into());
    l.push(String::new());
    l.push("## Security score".into());
    l.push(String::new());
    l.push("| | Score |".into());
    l.push("| --- | --- |".into());
    l.push(format!("| Before | {} |", c.scores.before));
    l.push(format!("| Now, with the added files | {} |", c.scores.now));
    l.push(format!("| After the switch-on steps below | {} |", c.scores.switched_on));
    l.push(format!("| If you also apply the suggested code changes (estimate) | {} |", c.scores.with_patch));
    l.push(String::new());
    l.push("Most real fixes need a change to your code, which this agent does not make. They are listed below for you to do.".into());
    l.push(String::new());

    // Tailored blue-team measures for the detected archetype.
    if c.arch != crate::profile::Archetype::Generic {
        l.push("## Tailored blue-team measures".into());
        l.push(String::new());
        l.push(format!("Detected project type: **{}** — {}", c.arch.label(), if c.confident { "high confidence." } else { "best guess; re-run and choose the type if this is wrong." }));
        l.push(String::new());
        l.push(c.arch.summary().into());
        l.push(String::new());
        if !c.confident {
            let alts: Vec<String> = c.ranked.iter().skip(1).take(2).map(|r| r.label.clone()).collect();
            if !alts.is_empty() {
                l.push(format!("Other possibilities: {}.", alts.join(", ")));
                l.push(String::new());
            }
        }
        l.push("Each measure is tagged `added` (a file here covers it), `code` (change your code), `infra` (host / CDN / WAF) or `check` (confirm a setting):".into());
        l.push(String::new());
        l.push("| | Measure | What to do |".into());
        l.push("| --- | --- | --- |".into());
        for me in crate::profile::measures(c.arch) {
            l.push(format!("| `{}` | **{}** | {} |", me.kind, me.title, me.detail));
        }
        l.push(String::new());
        l.push(format!("This checklist is also saved as `{OUT}/blue-team-measures.md`. The archetype-specific gaps it found are in the code-change list below (rules starting ECOM-, AUTH-, SAAS-, ADMIN-).").to_string());
        l.push(String::new());
    }

    l.push("## What was added (new files only)".into());
    l.push(String::new());
    if !c.added.is_empty() {
        l.push("| File | What it does |".into());
        l.push("| --- | --- |".into());
        for a in c.added {
            l.push(format!("| `{}` | {} |", a.path, a.title));
        }
    } else {
        l.push("Nothing: no protection could be added without changing existing files.".into());
    }
    if !c.skipped.is_empty() {
        l.push(String::new());
        l.push("Not added:".into());
        l.push(String::new());
        for (p, r) in c.skipped {
            l.push(format!("- `{p}`: {r}"));
        }
    }
    l.push(String::new());
    if !c.introduced.is_empty() {
        l.push(format!("Warning: the added files raised {} new findings: {}", c.introduced.len(), c.introduced.iter().map(|f| format!("{} in {}", f.rule, f.file)).collect::<Vec<_>>().join(", ")));
    } else {
        l.push("The added files were re-scanned and raise no new findings.".into());
    }

    let steps: Vec<(&Addition, &String)> = c.added.iter().flat_map(|a| a.switch_on.iter().map(move |s| (a, s))).collect();
    if !steps.is_empty() {
        l.push(String::new());
        l.push("## Switch on the added protections".into());
        l.push(String::new());
        l.push("Added files do nothing until they are connected. These are the only edits needed for that:".into());
        l.push(String::new());
        for (k, (_, s)) in steps.iter().enumerate() {
            l.push(format!("{}. {}", k + 1, s));
        }
        let fills: Vec<(&Addition, &String)> = c.added.iter().flat_map(|a| a.fill_in.iter().map(move |x| (a, x))).collect();
        if !fills.is_empty() {
            l.push(String::new());
            l.push(format!("Fill in before use: {}.", fills.iter().map(|(a, x)| format!("`{}`: {}", a.path, x)).collect::<Vec<_>>().join("; ")));
        }
    }

    if !fixed.is_empty() {
        l.push(String::new());
        l.push("## Already resolved by an added file".into());
        l.push(String::new());
        for f in &fixed {
            l.push(format!("- **{}** ({}): resolved by `{}`", f.title, f.loc(), f.fixed_by.clone().unwrap_or_default()));
        }
    }

    if !code.is_empty() {
        l.push(String::new());
        l.push(format!("## Changes you need to make in your code ({})", code.len()));
        l.push(String::new());
        l.push("These were **not applied**. Each one says where, why and how.".into());
        if let Some(ref pr) = c.patch_rel {
            let ok = if c.patch_guard_passed { "passed" } else { "did NOT pass" };
            l.push(String::new());
            l.push(format!("The exact line changes that can be computed safely are bundled in `{pr}` ({} files). Review it, then apply it yourself with `git apply {pr}`. It {ok} the diff guard (it only edits the flagged lines and adds lines; nothing else is removed).", c.edits.len()));
        }
        let order = |s: &str| match s { "critical" => 0, "high" => 1, "medium" => 2, "low" => 3, _ => 9 };
        let mut codev: Vec<&Finding> = code.clone();
        codev.sort_by(|a, b| order(&a.severity).cmp(&order(&b.severity)).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
        for f in codev {
            l.push(String::new());
            let sev_cap = {
                let mut ch = f.severity.chars();
                ch.next().map(|c| c.to_uppercase().collect::<String>() + ch.as_str()).unwrap_or_default()
            };
            l.push(format!("### {}: {}", sev_cap, f.title));
            l.push(String::new());
            l.push(format!("- **Where:** `{}`{}", f.loc(), if f.cwe.is_empty() { String::new() } else { format!(" · {}", f.cwe) }));
            if !f.snippet.is_empty() {
                l.push(format!("- **Now:** `{}`", f.snippet.chars().take(160).collect::<String>()));
            }
            l.push(format!("- **Why it matters:** {}", f.explain));
            l.push(format!("- **How to fix:** {}", f.fix));
            if let Some(ref sug) = f.suggested {
                l.push(format!("- **Suggested line:** `{}`", sug.chars().take(200).collect::<String>()));
            } else if let Some(ex) = example(&f.rule) {
                l.push("- **Example:**".into());
                l.push(String::new());
                l.push("```".into());
                l.push(ex.to_string());
                l.push("```".into());
            }
            if f.rule.starts_with("SEC-") || f.rule.starts_with("GITLEAKS") {
                l.push("- **Also:** rotate this credential. Moving it out of the code does not un-leak the old value.".into());
            }
            if !f.mitigated_by.is_empty() {
                l.push(format!("- **Meanwhile:** reduced by {}", f.mitigated_by.iter().map(|p| format!("`{p}`")).collect::<Vec<_>>().join(", ")));
            }
        }
    }

    if !out_items.is_empty() {
        l.push(String::new());
        l.push(format!("## Actions outside the code ({})", out_items.len()));
        l.push(String::new());
        for f in &out_items {
            if f.rule == "DEP-VULN" || f.rule == "NPM-AUDIT" {
                l.push(format!("- **Upgrade:** {} → {}, then run your tests.", f.title, f.fix));
            } else if f.rule == "EXPOSED-FILE" {
                l.push(format!("- **Remove from git:** `{}` ({}). `git rm --cached {}` stops tracking it (your copy stays); it is still in old commits, so clean history with git filter-repo and rotate anything it contained.", f.file, f.title.to_lowercase(), f.file));
            } else {
                l.push(format!("- **Rotate:** {} at `{}`. {}", f.title, f.loc(), f.fix));
            }
        }
    }
    if !hyg.is_empty() {
        l.push(String::new());
        l.push("## Good practice".into());
        l.push(String::new());
        for f in &hyg {
            l.push(format!("- {}: {}", f.title, f.fix));
        }
    }

    l.push(String::new());
    l.push("## Undo".into());
    l.push(String::new());
    l.push("To remove everything this run added (only files still exactly as it wrote them):".into());
    l.push(String::new());
    l.push("```".into());
    l.push("helperbot harden --undo <project folder>".into());
    l.push("```".into());
    l.push(String::new());
    l.push("## What this does not cover".into());
    l.push(String::new());
    l.push("Static checks only see what is in the code and config. They cannot see a firewall or setting that exists only on a running server, and they cannot judge business logic.".into());
    l.push(String::new());
    l.push("**Malware:** Helper Bot flags malicious code it can see statically — obfuscated eval, reverse shells, webshells, crypto-miners, remote-payload loaders and known-bad dependencies (rules starting `MAL-`) — and adds a weekly dependency-vulnerability check. It is not a runtime antivirus: for a server that could already be running untrusted code, pair this with host anti-malware / EDR and rebuild from a known-clean source if anything above fired.".into());
    l.join("\n") + "\n"
}
