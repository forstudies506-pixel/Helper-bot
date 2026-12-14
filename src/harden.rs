//! Hardening agent: fixes what can be fixed by ADDING files, and writes up the rest.
//!
//! The one rule it never breaks: an existing file is never changed, moved or deleted.
//!  * Protections that can live in a NEW file are added: security middleware, host firewall and
//!    fail2ban configs, nginx hardening, a network-ACL example, .dockerignore, a dependency-audit
//!    workflow, SECURITY.md, and .gitignore / .env.example when missing.
//!  * Anything that needs a change to existing code is written up for a person: where, why, how,
//!    and a suggested patch to review and apply themselves. Nothing in it is applied.
//! It is rule-based on purpose: no language model writes code here, so every added file comes from a
//! fixed, tested template.
//!
//! The rule is enforced, not promised:
//!  1. every write uses exclusive create (O_EXCL), which the OS refuses if the file exists;
//!  2. every file present before the run is hashed (SHA-256) before and after;
//!  3. if any of them changed, every file this run added is removed again and the run fails.

use crate::finding::*;
use crate::templates::*;
use crate::{diff, fixers, guard, infra, pipeline, scan};
use anyhow::{anyhow, bail, Context, Result};
use fancy_regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const OUT: &str = "helperbot-hardening";
const HYGIENE: [&str; 2] = ["PRJ-NO-README", "PRJ-NO-TESTS"];

// ---------------- safety primitives ----------------

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut h = Sha256::new();
    let mut f = std::fs::File::open(path)?;
    std::io::copy(&mut f, &mut h)?;
    Ok(hex::encode(h.finalize()))
}

/// SHA-256 of every regular file under root (.git and node_modules are never written to, so skipped).
pub fn snapshot(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let walker = walkdir::WalkDir::new(root).follow_links(false).into_iter();
    for e in walker.filter_entry(|e| e.depth() == 0 || !(e.file_type().is_dir() && (e.file_name() == ".git" || e.file_name() == "node_modules"))).flatten() {
        if !e.file_type().is_file() {
            continue;
        }
        if let (Ok(rel), Ok(h)) = (e.path().strip_prefix(root), sha256_file(e.path())) {
            out.insert(rel.to_string_lossy().replace('\\', "/"), h);
        }
    }
    out
}

/// Create a NEW file. Fails if anything already exists at that path; records directories it created.
pub fn create_file(root: &Path, rel: &str, content: &str, created_dirs: &mut Vec<String>) -> std::io::Result<()> {
    let path = root.join(rel);
    let parent = path.parent().unwrap_or(root).to_path_buf();
    let mut missing = Vec::new();
    let mut p = parent.clone();
    while p != root && !p.exists() {
        missing.push(p.clone());
        match p.parent() {
            Some(q) => p = q.to_path_buf(),
            None => break,
        }
    }
    std::fs::create_dir_all(&parent)?;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)?; // never overwrite
    f.write_all(content.as_bytes())?;
    for d in missing.iter().rev() {
        if let Ok(r) = d.strip_prefix(root) {
            created_dirs.push(r.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

/// REPORT.md -> REPORT-2.md if a previous run left one, so reports are never overwritten.
pub fn free_name(root: &Path, rel: &str) -> String {
    if !root.join(rel).exists() {
        return rel.to_string();
    }
    let (stem, ext) = match rel.rfind('.') {
        Some(i) if i > rel.rfind('/').map(|j| j + 1).unwrap_or(0) => (&rel[..i], &rel[i..]),
        _ => (rel, ""),
    };
    let mut k = 2;
    while root.join(format!("{stem}-{k}{ext}")).exists() {
        k += 1;
    }
    format!("{stem}-{k}{ext}")
}

// ---------------- what kind of project is this ----------------

#[derive(Debug, Default)]
pub struct AppInfo {
    pub express: Option<(String, usize, String)>,
    pub flask: Option<(String, usize, String)>,
    pub ports: BTreeSet<u32>,
    pub server: bool,
    pub dockerfiles: Vec<String>,
    pub manifests: BTreeSet<String>,
}

static EXPRESS_APP: LazyLock<Regex> = LazyLock::new(|| rx(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*express\(\s*\)"));
static LISTEN: LazyLock<Regex> = LazyLock::new(|| rx(r"\.listen\(\s*(?:process\.env\.PORT\s*\|\|\s*)?(\d{2,5})"));
static JS_SERVER: LazyLock<Regex> = LazyLock::new(|| rx(r"\b(createServer|express\(\)|fastify\(|new Koa\()"));
static FLASK_APP: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*([A-Za-z_]\w*)\s*=\s*Flask\("));
static PY_PORT: LazyLock<Regex> = LazyLock::new(|| rx(r"\bport\s*=\s*(\d{2,5})"));
static PY_SERVER: LazyLock<Regex> = LazyLock::new(|| rx(r"Flask\(|FastAPI\(|BaseHTTPRequestHandler|uvicorn\.run|django"));
static EXPOSE: LazyLock<Regex> = LazyLock::new(|| rx(r"(?im)^\s*EXPOSE\s+(\d{2,5})"));

pub fn detect_app(texts: &BTreeMap<String, String>) -> AppInfo {
    let mut info = AppInfo::default();
    for (rel, text) in texts {
        let name = basename(rel).to_lowercase();
        let x = ext(&name);
        if ["package.json", "requirements.txt", "pyproject.toml"].contains(&name.as_str()) {
            info.manifests.insert(name.clone());
        }
        if [".js", ".cjs", ".mjs", ".ts"].contains(&x.as_str()) {
            for (i, l) in lines(text).iter().enumerate() {
                if info.express.is_none() {
                    if let Some(m) = find(&EXPRESS_APP, l) {
                        info.express = Some((rel.clone(), i + 1, m[1].to_string()));
                    }
                }
                for m in LISTEN.captures_iter(l).flatten() {
                    info.ports.insert(m[1].parse().unwrap_or(0));
                }
                if is_match(&JS_SERVER, l) {
                    info.server = true;
                }
            }
        } else if x == ".py" {
            for (i, l) in lines(text).iter().enumerate() {
                if info.flask.is_none() {
                    if let Some(m) = find(&FLASK_APP, l) {
                        info.flask = Some((rel.clone(), i + 1, m[1].to_string()));
                    }
                }
                for m in PY_PORT.captures_iter(l).flatten() {
                    info.ports.insert(m[1].parse().unwrap_or(0));
                }
            }
            if is_match(&PY_SERVER, text) {
                info.server = true;
            }
        } else if scan::is_dockerfile(&name) {
            info.dockerfiles.push(rel.clone());
            for m in EXPOSE.captures_iter(text).flatten() {
                info.ports.insert(m[1].parse().unwrap_or(0));
            }
        }
    }
    if info.express.is_some() || info.flask.is_some() {
        info.server = true;
    }
    info
}

// ---------------- the list of additions ----------------

#[derive(Debug, Clone, Serialize)]
pub struct Addition {
    pub path: String,
    #[serde(skip)]
    pub content: String,
    pub title: String,
    pub fixes: Vec<String>,
    pub mitigates: Vec<String>,
    pub switch_on: Vec<String>,
    pub fill_in: Vec<String>,
    pub executable: bool,
}

fn addition(path: &str, content: String, title: &str) -> Addition {
    Addition { path: path.into(), content, title: title.into(), fixes: vec![], mitigates: vec![], switch_on: vec![],
               fill_in: vec![], executable: false }
}

fn sv(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

static PORT_IN_TITLE: LazyLock<Regex> = LazyLock::new(|| rx(r"\b(\d{2,5}) \("));

pub fn plan_additions(target: &Path, findings: &[Finding], app: &AppInfo, fixer_new_files: &[(String, String)]) -> Vec<Addition> {
    let rules: BTreeSet<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    let mut adds: Vec<Addition> = Vec::new();

    for (rel, content) in fixer_new_files {
        if rel.ends_with(fixers::SECURITY_FILE) && app.express.is_some() {
            let (app_file, line, var) = app.express.clone().unwrap();
            let req = fixers::rel_require(&app_file, rel);
            let mut a = addition(rel, content.clone(),
                "Security headers (helmet), login rate limiting, and the helper functions the suggested code fixes use");
            a.fixes = sv(&["PRJ-NO-HEADERS", "PRJ-NO-RATELIMIT"]);
            a.switch_on = vec![
                format!("In `{app_file}`, right after line {line} (`const {var} = express()`), add:\n\n  ```js\n  const helperbot = require('{req}'); helperbot({var});\n  ```"),
                "Install its two packages: `npm install helmet express-rate-limit`".into(),
            ];
            adds.push(a);
        } else if basename(rel) == ".gitignore" {
            let mut a = addition(rel, content.clone(), "Keeps .env and other secret files out of git");
            a.fixes = sv(&["PRJ-ENV-NOT-IGNORED", "SEC-ENV-COMMITTED"]);
            adds.push(a);
        } else if basename(rel) == ".env.example" {
            adds.push(addition(rel, content.clone(), "Lists the settings your app needs, without their values"));
        }
    }

    if let Some((app_file, line, var)) = &app.flask {
        let rel = join(dirname(app_file), "helperbot_security.py");
        let mut a = addition(&rel, FLASK_HELPER.into(), "Security headers and a login rate limit for the Flask app");
        a.switch_on = vec![format!(
            "In `{app_file}`, right after line {line} (`{var} = Flask(...)`), add:\n\n  ```python\n  from helperbot_security import harden\n  harden({var})\n  ```")];
        adds.push(a);
    }

    let firewall: Vec<String> = rules.iter().filter(|r| r.starts_with("INFRA-FIREWALL")).map(|r| r.to_string()).collect();
    if app.server || !firewall.is_empty() || !app.dockerfiles.is_empty() || rules.contains("PY-BIND-ALL") {
        let ports: Vec<String> = app.ports.iter().filter(|p| **p != 80 && **p != 443).map(|p| p.to_string()).collect();
        let ports = if ports.is_empty() { "none found".to_string() } else { ports.join(", ") };
        let mut a = addition(&format!("{OUT}/firewall/ufw-setup.sh"), UFW_SCRIPT.replace("{ports}", &ports),
            "Host firewall: blocks every inbound port except SSH from your address and web traffic");
        a.mitigates = firewall.iter().cloned().chain(sv(&["PY-BIND-ALL", "TH-PUBLIC-NO-LIMIT"])).collect();
        a.switch_on = vec![format!("On the server: `sudo ADMIN_IP=<your IP> bash {OUT}/firewall/ufw-setup.sh` (read it first)")];
        a.fill_in = sv(&["ADMIN_IP when you run it"]);
        a.executable = true;
        adds.push(a);
        let mut b = addition(&format!("{OUT}/firewall/fail2ban-jail.local"), FAIL2BAN.into(),
            "Bans addresses that keep failing to log in over SSH");
        b.switch_on = sv(&["On the server: `apt-get install fail2ban`, copy the file to `/etc/fail2ban/jail.local`, then `systemctl restart fail2ban`"]);
        adds.push(b);
    }

    if app.server {
        let port = app.ports.iter().find(|p| **p != 80 && **p != 443).copied().unwrap_or(3000);
        let mut a = addition(&format!("{OUT}/nginx/helperbot-http.conf"), NGINX_HTTP.into(),
            "nginx: hides the server version and sets up rate-limit zones");
        a.mitigates = sv(&["TH-VERSION", "TH-DEV-SERVER", "TH-PUBLIC-NO-LIMIT"]);
        a.switch_on = sv(&["Copy to `/etc/nginx/helperbot-http.conf` and add `include /etc/nginx/helperbot-http.conf;` inside `http { }`"]);
        adds.push(a);
        let mut b = addition(&format!("{OUT}/nginx/helperbot-server.conf"), NGINX_SERVER.replace("{port}", &port.to_string()),
            "nginx: security headers, rate limiting, and blocks requests for .env, .git and backups");
        b.mitigates = sv(&["PRJ-NO-HEADERS", "TH-PUBLIC-NO-LIMIT", "SEC-ENV-COMMITTED", "EXPOSED-FILE"]);
        b.switch_on = sv(&["Copy to `/etc/nginx/helperbot-server.conf`, add `include /etc/nginx/helperbot-server.conf;` inside each `server { }`, then `nginx -t && systemctl reload nginx`"]);
        adds.push(b);
    }

    if !firewall.is_empty() {
        let mut ports: BTreeSet<i64> = BTreeSet::new();
        for f in findings.iter().filter(|f| f.rule.starts_with("INFRA-FIREWALL")) {
            for m in PORT_IN_TITLE.captures_iter(&f.title).flatten() {
                ports.insert(m[1].parse().unwrap_or(0));
            }
        }
        if ports.is_empty() {
            ports.extend([22, 3389, 3306, 5432, 6379, 27017]);
        }
        let mut body = NACL_HEAD.to_string();
        for (k, p) in ports.iter().enumerate() {
            let name = format!("port {p} ({})", infra::sensitive_port(*p).unwrap_or("admin"));
            body += &NACL_DENY.replace("{name}", &name).replace("{num}", &(10 * (k + 1)).to_string()).replace("{port}", &p.to_string());
        }
        body += NACL_TAIL;
        let mut a = addition(&format!("{OUT}/terraform/helperbot-block-admin-ports.tf.example"), body,
            "Network ACL example that blocks the exposed admin/database ports at the subnet");
        a.mitigates = firewall.clone();
        a.switch_on = sv(&["Review it, fill in the three variables, then rename it to `.tf` and run `terraform plan`"]);
        a.fill_in = sv(&["helperbot_vpc_id", "helperbot_subnet_ids", "helperbot_admin_cidr"]);
        adds.push(a);
    }

    for df in &app.dockerfiles {
        let rel = join(dirname(df), ".dockerignore");
        if !adds.iter().any(|a| a.path == rel) {
            let mut a = addition(&rel, DOCKERIGNORE.into(), "Keeps .env, keys and backups out of the Docker image");
            a.mitigates = sv(&["DOCKER-SECRET", "SEC-ENV-COMMITTED"]);
            adds.push(a);
        }
    }

    let has_manifest = app.manifests.contains("package.json") || app.manifests.contains("requirements.txt");
    if has_manifest && (rules.contains("PRJ-NO-CI") || rules.contains("DEP-VULN") || rules.contains("NPM-AUDIT")) {
        let mut a = addition(".github/workflows/helperbot-dependency-audit.yml", CI_WORKFLOW.into(),
            "Checks dependencies for known vulnerabilities on every push and weekly");
        a.fixes = sv(&["PRJ-NO-CI"]);
        a.mitigates = sv(&["DEP-VULN", "NPM-AUDIT"]);
        adds.push(a);
    }

    let have_policy = ["", ".github", "docs"].iter()
        .any(|d| ["SECURITY.md", "security.md", "Security.md"].iter().any(|n| target.join(d).join(n).exists()));
    if !have_policy {
        let mut a = addition("SECURITY.md", SECURITY_MD.into(), "Tells people how to report a security problem privately");
        a.fill_in = sv(&["the contact address (security-contact@your-domain)"]);
        adds.push(a);
    }
    adds
}

// ---------------- the run ----------------

fn outside(rule: &str) -> bool {
    rule.starts_with("SEC-") || rule.starts_with("GITLEAKS") || ["EXPOSED-FILE", "DEP-VULN", "NPM-AUDIT"].contains(&rule)
}

#[derive(Debug, Clone, Serialize)]
pub struct Skip {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Scores {
    pub before: i64,
    pub now: i64,
    pub switched_on: i64,
    pub with_patch: i64,
}

#[derive(Debug, Serialize)]
pub struct HardenResult {
    pub target: PathBuf,
    pub report: PathBuf,
    pub added: Vec<Addition>,
    pub skipped: Vec<Skip>,
    pub written: Vec<String>,
    pub findings: Vec<Finding>,
    pub scores: Scores,
    pub introduced: Vec<Finding>,
    pub checked: usize,
    pub changed: Vec<String>,
    pub original_untouched: bool,
    pub patch: Option<PathBuf>,
    pub patch_guard: guard::GuardResult,
    pub edited_files: Vec<String>,
}

fn remove_added(root: &Path, written: &[String], created_dirs: &[String]) {
    for rel in written {
        let _ = std::fs::remove_file(root.join(rel));
    }
    let mut dirs = created_dirs.to_vec();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
    for d in dirs {
        let _ = std::fs::remove_dir(root.join(d));
    }
}

pub fn run(project: &Path, out: Option<&Path>, in_place: bool, use_external: bool) -> Result<HardenResult> {
    let project = std::fs::canonicalize(project).with_context(|| format!("{} is not a folder", project.display()))?;
    if !project.is_dir() {
        bail!("{} is not a folder", project.display());
    }
    let original_before = snapshot(&project);
    let target = if in_place {
        project.clone()
    } else {
        let out = out.map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("helperbot-harden-out"));
        std::fs::create_dir_all(&out)?;
        let out = std::fs::canonicalize(&out)?;
        let name = project.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or("project".into());
        let target = out.join(&name);
        if target.exists() {
            bail!("{} already exists; pick another --out folder", target.display());
        }
        let out_name = out.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let ignore = [".git", "node_modules", "helperbot-out", "helperbot-harden-out", out_name.as_str()];
        pipeline::copy_tree(&project, &target, &ignore)?;
        target
    };

    let before = snapshot(&target);
    let res = scan::scan(&target, use_external);
    let mut findings = res.findings;
    let files = scan::iter_files(&target);
    let texts = scan::read_all(&target, &files);
    let deps = pipeline::project_deps(&target);
    let app = detect_app(&texts);

    // Let the deterministic fixers work out every change, then split it:
    // new files may be added; edits to existing files only become suggestions.
    let fixable: HashSet<String> = findings.iter().filter(|f| f.fixer.is_some()).map(|f| f.id.clone()).collect();
    let (proposed, ctx) = fixers::apply_fixes(&texts, &findings, &fixable, deps.clone());
    let edits: Vec<(String, String, String)> = proposed.iter()
        .filter(|(r, v)| texts.get(*r).map(|t| t != *v).unwrap_or(false) && !ctx.is_new(r))
        .map(|(r, v)| (r.clone(), texts[r].clone(), v.clone()))
        .collect();
    let patch = diff::make_patch(&edits);
    let approved: Vec<&Finding> = findings.iter().filter(|f| fixable.contains(&f.id)).collect();
    let patch_guard = if patch.is_empty() { guard::GuardResult::empty() } else { guard::check(&patch, &approved, &[], 400, 0.7) };

    let mut per_line: HashMap<String, String> = HashMap::new();
    let mut scratch = fixers::Ctx::new(BTreeMap::new(), deps);
    for f in &findings {
        let Some(fx) = f.fixer.as_deref().and_then(fixers::line_fixer) else { continue };
        if f.line == 0 {
            continue;
        }
        let Some(text) = texts.get(&f.file) else { continue };
        let Some(current) = text.split('\n').nth(f.line - 1) else { continue };
        if let Some(new) = fx(current, f, &mut scratch) {
            if new != current {
                per_line.insert(f.id.clone(), new.trim().to_string());
            }
        }
    }

    // Plan additions, run each through the same safety check as code patches, then create them.
    let plan = plan_additions(&target, &findings, &app, &ctx.new_files);
    let (mut written, mut created_dirs, mut added, mut skipped) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for a in plan {
        if target.join(&a.path).exists() || std::fs::symlink_metadata(target.join(&a.path)).is_ok() {
            skipped.push(Skip { path: a.path.clone(), reason: "a file already exists there; left untouched".into() });
            continue;
        }
        let check = guard::check(&diff::make_diff(&[(a.path.clone(), None, Some(&a.content))]), &[], &[], 5000, 0.7);
        if !check.passed {
            skipped.push(Skip { path: a.path.clone(), reason: format!("failed the safety check: {}", check.reasons.join("; ")) });
            continue;
        }
        match create_file(&target, &a.path, &a.content, &mut created_dirs) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                skipped.push(Skip { path: a.path.clone(), reason: "a file already exists there; left untouched".into() });
                continue;
            }
            Err(e) => {
                remove_added(&target, &written, &created_dirs);
                return Err(anyhow!("could not create {}: {e}", a.path));
            }
        }
        #[cfg(unix)]
        if a.executable {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(target.join(&a.path), std::fs::Permissions::from_mode(0o755));
        }
        written.push(a.path.clone());
        added.push(a);
    }

    let finish = (|| -> Result<(PathBuf, Option<String>, Scores, Vec<Finding>)> {
        // Re-scan with the new files in place: proves what they resolve, and that they add no problems.
        let after = scan::scan(&target, use_external);
        let after_keys: HashSet<(String, String)> = after.findings.iter().map(|f| (f.rule.clone(), f.file.clone())).collect();
        let introduced: Vec<Finding> = after.findings.iter()
            .filter(|f| written.contains(&f.file) || f.file.starts_with(&format!("{OUT}/"))).cloned().collect();
        let mut fixes_by: HashMap<&str, &Addition> = HashMap::new();
        for a in &added {
            for r in &a.fixes {
                fixes_by.entry(r.as_str()).or_insert(a);
            }
        }
        for f in findings.iter_mut() {
            let a = fixes_by.get(f.rule.as_str()).copied();
            f.mitigated_by = added.iter().filter(|x| x.mitigates.contains(&f.rule)).map(|x| x.path.clone()).collect();
            f.suggested = per_line.get(&f.id).cloned();
            let status = match a {
                Some(a) if a.switch_on.is_empty() && !after_keys.contains(&(f.rule.clone(), f.file.clone())) => {
                    f.fixed_by = Some(a.path.clone());
                    "fixed"
                }
                Some(a) if !a.switch_on.is_empty() => {
                    f.fixed_by = Some(a.path.clone());
                    "switch_on"
                }
                _ if outside(&f.rule) && f.suggested.is_none() => "outside",
                _ if HYGIENE.contains(&f.rule.as_str()) => "hygiene",
                _ => "code",
            };
            f.status = Some(status.into());
        }
        let st = |f: &&Finding| f.status.clone().unwrap_or_default();
        let sel = |keep: &dyn Fn(&&Finding) -> bool| score(&findings.iter().filter(|f| keep(f)).collect::<Vec<_>>());
        let scores = Scores {
            before: res.score,
            now: sel(&|f| st(f) != "fixed"),
            switched_on: sel(&|f| !["fixed", "switch_on"].contains(&st(f).as_str())),
            with_patch: sel(&|f| !["fixed", "switch_on"].contains(&st(f).as_str()) && f.suggested.is_none()),
        };
        let stamp = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
        let report_rel = free_name(&target, &format!("{OUT}/REPORT.md"));
        let patch_rel = (!patch.is_empty()).then(|| free_name(&target, &format!("{OUT}/suggested-changes.patch")));
        let manifest_rel = free_name(&target, &format!("{OUT}/manifest.json"));
        let name = project.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let c = ReportCtx {
            project: &name, stamp: &stamp, in_place, checked: before.len(), added: &added, skipped: &skipped,
            findings: &findings, scores: &scores, introduced: &introduced, patch_rel: patch_rel.as_deref(),
            patch_guard: &patch_guard, edits: edits.len(),
        };
        let report = render_report(&c);
        if let Some(pr) = &patch_rel {
            create_file(&target, pr, &patch, &mut created_dirs)?;
            written.push(pr.clone());
        }
        create_file(&target, &report_rel, &report, &mut created_dirs)?;
        written.push(report_rel.clone());
        let entries: Vec<serde_json::Value> = written.iter()
            .map(|p| serde_json::json!({"path": p, "sha256": sha256_file(&target.join(p)).unwrap_or_default()})).collect();
        let manifest = serde_json::json!({
            "created": stamp, "project": project.to_string_lossy(), "in_place": in_place, "added": entries,
            "created_dirs": created_dirs, "skipped": skipped, "original_files_checked": before.len(),
            "undo": "helperbot harden --undo <project>  (removes only these files, and only if unchanged)",
        });
        create_file(&target, &manifest_rel, &(serde_json::to_string_pretty(&manifest)? + "\n"), &mut created_dirs)?;
        written.push(manifest_rel);
        Ok((target.join(report_rel), patch_rel, scores, introduced))
    })();
    let (report, patch_rel, scores, introduced) = match finish {
        Ok(v) => v,
        Err(e) => {
            remove_added(&target, &written, &created_dirs);
            return Err(e);
        }
    };

    // The proof: every file that existed before is byte-for-byte the same.
    let after = snapshot(&target);
    let changed: Vec<String> = before.iter().filter(|(r, h)| after.get(*r) != Some(h)).map(|(r, _)| r.clone()).collect();
    if !changed.is_empty() {
        remove_added(&target, &written, &created_dirs);
        bail!("Existing files changed during the run, so everything it added was removed: {}", changed.join(", "));
    }
    let original_untouched = in_place || snapshot(&project) == original_before;
    Ok(HardenResult {
        patch: patch_rel.map(|p| target.join(p)),
        target, report, added, skipped, written, findings, scores, introduced, checked: before.len(), changed,
        original_untouched, patch_guard, edited_files: edits.iter().map(|e| e.0.clone()).collect(),
    })
}

#[derive(Debug, Serialize)]
pub struct UndoResult {
    pub removed: Vec<String>,
    pub kept_because_edited: Vec<String>,
}

/// Remove the files the latest run added, but only those still exactly as it wrote them.
pub fn undo(project: &Path) -> Result<UndoResult> {
    let project = std::fs::canonicalize(project)?;
    let folder = project.join(OUT);
    let mut manifests: Vec<PathBuf> = std::fs::read_dir(&folder).map(|rd| rd.flatten().map(|e| e.path())
        .filter(|p| { let n = p.file_name().unwrap().to_string_lossy(); n.starts_with("manifest") && n.ends_with(".json") })
        .collect()).unwrap_or_default();
    manifests.sort_by_key(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
    let Some(mpath) = manifests.last() else { bail!("No {OUT}/manifest.json in {}: nothing to undo.", project.display()) };
    let m: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(mpath)?)?;
    let (mut removed, mut kept) = (Vec::new(), Vec::new());
    for item in m["added"].as_array().into_iter().flatten() {
        let rel = item["path"].as_str().unwrap_or("");
        let p = project.join(rel);
        if rel.is_empty() || !p.exists() || p.ends_with(mpath.file_name().unwrap()) {
            continue;
        }
        if sha256_file(&p).ok().as_deref() == item["sha256"].as_str() {
            std::fs::remove_file(&p)?;
            removed.push(rel.to_string());
        } else {
            kept.push(rel.to_string());
        }
    }
    std::fs::remove_file(mpath)?;
    let mut dirs: Vec<String> = m["created_dirs"].as_array().into_iter().flatten().filter_map(|d| d.as_str().map(String::from)).collect();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
    for d in dirs {
        let _ = std::fs::remove_dir(project.join(d));
    }
    Ok(UndoResult { removed, kept_because_edited: kept })
}

// ---------------- the report ----------------

struct ReportCtx<'a> {
    project: &'a str,
    stamp: &'a str,
    in_place: bool,
    checked: usize,
    added: &'a [Addition],
    skipped: &'a [Skip],
    findings: &'a [Finding],
    scores: &'a Scores,
    introduced: &'a [Finding],
    patch_rel: Option<&'a str>,
    patch_guard: &'a guard::GuardResult,
    edits: usize,
}

static UPGRADE: LazyLock<Regex> = LazyLock::new(|| rx(r"Upgrade (\S+) to (\S+) or later"));

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

fn render_report(c: &ReportCtx) -> String {
    let by = |s: &str| c.findings.iter().filter(|f| f.status.as_deref() == Some(s)).collect::<Vec<_>>();
    let (fixed, code, out, hyg) = (by("fixed"), by("code"), by("outside"), by("hygiene"));
    let sc = c.scores;
    let mut l: Vec<String> = vec![
        format!("# Helper Bot hardening report: {}", c.project), String::new(),
        format!("{} · {}", c.stamp, if c.in_place { "added to the project itself" } else { "added to a copy of the project" }),
        String::new(), "## Your code was not changed".into(), String::new(),
        format!("All {} files that existed before the run were checked with SHA-256 before and after: **0 changed, 0 deleted**. This run only created {} new protection files plus this report.", c.checked, c.added.len()),
        "Every file was written with exclusive-create, which the operating system refuses if a file is already there.".into(),
        String::new(), "## Security score".into(), String::new(), "| | Score |".into(), "| --- | --- |".into(),
        format!("| Before | {} |", sc.before), format!("| Now, with the added files | {} |", sc.now),
        format!("| After the switch-on steps below | {} |", sc.switched_on),
        format!("| If you also apply the suggested code changes (estimate) | {} |", sc.with_patch), String::new(),
        "Most real fixes need a change to your code, which this agent does not make. They are listed below for you to do.".into(),
        String::new(), "## What was added (new files only)".into(), String::new(),
    ];
    if c.added.is_empty() {
        l.push("Nothing: no protection could be added without changing existing files.".into());
    } else {
        l.push("| File | What it does |".into());
        l.push("| --- | --- |".into());
        l.extend(c.added.iter().map(|a| format!("| `{}` | {} |", a.path, a.title)));
    }
    if !c.skipped.is_empty() {
        l.extend([String::new(), "Not added:".into(), String::new()]);
        l.extend(c.skipped.iter().map(|s| format!("- `{}`: {}", s.path, s.reason)));
    }
    l.push(String::new());
    if c.introduced.is_empty() {
        l.push("The added files were re-scanned and raise no new findings.".into());
    } else {
        l.push(format!("Warning: the added files raised {} new findings: {}", c.introduced.len(),
            c.introduced.iter().map(|f| format!("{} in {}", f.rule, f.file)).collect::<Vec<_>>().join(", ")));
    }
    let steps: Vec<&String> = c.added.iter().flat_map(|a| a.switch_on.iter()).collect();
    if !steps.is_empty() {
        l.extend([String::new(), "## Switch on the added protections".into(), String::new(),
            "Added files do nothing until they are connected. These are the only edits needed for that:".into(), String::new()]);
        l.extend(steps.iter().enumerate().map(|(k, s)| format!("{}. {}", k + 1, s)));
        let fills: Vec<String> = c.added.iter().flat_map(|a| a.fill_in.iter().map(move |x| format!("`{}`: {}", a.path, x))).collect();
        if !fills.is_empty() {
            l.extend([String::new(), format!("Fill in before use: {}.", fills.join("; "))]);
        }
    }
    if !fixed.is_empty() {
        l.extend([String::new(), "## Already resolved by an added file".into(), String::new()]);
        l.extend(fixed.iter().map(|f| format!("- **{}** ({}): resolved by `{}`", f.title, f.loc(), f.fixed_by.clone().unwrap_or_default())));
    }
    if !code.is_empty() {
        l.extend([String::new(), format!("## Changes you need to make in your code ({})", code.len()), String::new(),
            "These were **not applied**. Each one says where, why and how.".into()]);
        if let Some(pr) = c.patch_rel {
            let ok = if c.patch_guard.passed { "passed" } else { "did NOT pass" };
            l.extend([String::new(), format!("The exact line changes that can be computed safely are bundled in `{pr}` ({} files). Review it, then apply it yourself with `git apply {pr}`. It {ok} the diff guard (it only edits the flagged lines and adds lines; nothing else is removed).", c.edits)]);
        }
        let mut code = code.clone();
        code.sort_by(|a, b| (severity_rank(&a.severity), &a.file, a.line).cmp(&(severity_rank(&b.severity), &b.file, b.line)));
        for f in code {
            let cwe = if f.cwe.is_empty() { String::new() } else { format!(" · {}", f.cwe) };
            l.extend([String::new(), format!("### {}: {}", capitalize(&f.severity), f.title), String::new(), format!("- **Where:** `{}`{cwe}", f.loc())]);
            if !f.snippet.is_empty() {
                l.push(format!("- **Now:** `{}`", take(&f.snippet, 160)));
            }
            l.push(format!("- **Why it matters:** {}", f.explain));
            l.push(format!("- **How to fix:** {}", f.fix));
            if let Some(s) = &f.suggested {
                l.push(format!("- **Suggested line:** `{}`", take(s, 200)));
            } else if let Some(ex) = example(&f.rule) {
                l.extend(["- **Example:**".into(), String::new(), "```".into(), ex.into(), "```".into()]);
            }
            if f.rule.starts_with("SEC-") || f.rule.starts_with("GITLEAKS") {
                l.push("- **Also:** rotate this credential. Moving it out of the code does not un-leak the old value.".into());
            }
            if !f.mitigated_by.is_empty() {
                l.push(format!("- **Meanwhile:** reduced by {}", f.mitigated_by.iter().map(|p| format!("`{p}`")).collect::<Vec<_>>().join(", ")));
            }
        }
    }
    if !out.is_empty() {
        l.extend([String::new(), format!("## Actions outside the code ({})", out.len()), String::new()]);
        for f in out {
            if f.rule == "DEP-VULN" || f.rule == "NPM-AUDIT" {
                let cmd = match find(&UPGRADE, &f.fix) {
                    Some(m) if f.file.ends_with("package.json") => format!("npm install {}@^{}", &m[1], &m[2]),
                    Some(m) => format!("pip install \"{}>={}\" and update {}", &m[1], &m[2], f.file),
                    None => f.fix.clone(),
                };
                l.push(format!("- **Upgrade:** {} → `{cmd}`, then run your tests.", f.title));
            } else if f.rule == "EXPOSED-FILE" {
                l.push(format!("- **Remove from git:** `{0}` ({1}). `git rm --cached {0}` stops tracking it (your copy stays); it is still in old commits, so clean history with git filter-repo and rotate anything it contained.", f.file, f.title.to_lowercase()));
            } else {
                l.push(format!("- **Rotate:** {} at `{}`. {}", f.title, f.loc(), f.fix));
            }
        }
    }
    if !hyg.is_empty() {
        l.extend([String::new(), "## Good practice".into(), String::new()]);
        l.extend(hyg.iter().map(|f| format!("- {}: {}", f.title, f.fix)));
    }
    l.extend([String::new(), "## Undo".into(), String::new(),
        "To remove everything this run added (only files still exactly as it wrote them):".into(), String::new(),
        "```".into(), "helperbot harden --undo <project folder>".into(), "```".into(), String::new(),
        "## What this does not cover".into(), String::new(),
        "Static checks only see what is in the code and config. They cannot see a firewall or setting that exists only on a running server, and they cannot judge business logic. Run the attack simulator (`helperbot attack`) against a copy you own for a live test.".into()]);
    l.join("\n") + "\n"
}
