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
    let walker = WalkDir::new(root).sort_by_file_name().into_iter().filter_entry(|e| {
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

pub fn copy_tree(src: &str, dst: &str) -> std::io::Result<()> {
    let ignore: HashSet<&str> = [".git", "node_modules", "venv", ".venv", "__pycache__", "helperbot-out", "helperbot-harden-out"].into_iter().collect();
    let sp = Path::new(src);
    fs::create_dir_all(dst)?;
    let walker = WalkDir::new(src).sort_by_file_name().into_iter().filter_entry(|e| {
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
    pub fastapi: Option<(String, usize, String)>,
    /// A handler class on Python's own http.server: (file, line, class name).
    pub pyserver: Option<(String, usize, String)>,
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
    let fastapi = rx(r#"^\s*([A-Za-z_]\w*)\s*(?::\s*FastAPI\s*)?=\s*FastAPI\("#);
    let pyserver = rx(r#"^class\s+([A-Za-z_]\w*)\s*\((?:[\w.]+\s*,\s*)*(?:http\.server\.)?(?:Base|Simple)HTTPRequestHandler\s*\)\s*:"#);
    let port_py = rx(r#"\bport\s*=\s*(\d{2,5})"#);
    let server_py = rx(r#"Flask\(|FastAPI\(|BaseHTTPRequestHandler|uvicorn\.run|django"#);
    let expose = rx(r#"(?im)^\s*EXPOSE\s+(\d{2,5})"#);

    let mut rels: Vec<&String> = texts.keys().collect();
    // The app itself, not one of its tests, demos or examples, unless that is all there is.
    if rels.iter().any(|r| !crate::stack::aside(r)) { rels.retain(|r| !crate::stack::aside(r)); }
    rels.sort_by_key(|r| (r.matches('/').count(), r.as_str()));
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
                if info.fastapi.is_none() {
                    if let Ok(Some(c)) = fastapi.captures(l) {
                        info.fastapi = Some((rel.clone(), i + 1, c[1].to_string()));
                    }
                }
                if info.pyserver.is_none() {
                    if let Ok(Some(c)) = pyserver.captures(l) {
                        info.pyserver = Some((rel.clone(), i + 1, c[1].to_string()));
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
    /// How to connect it, for the copy with the changes applied: the file, the place in it, the code.
    #[serde(skip)]
    pub wire: Vec<(String, Place, String)>,
}

/// Where in a file a connecting line goes.
#[derive(Clone)]
pub enum Place {
    /// After the statement that starts on the first line containing this.
    After(String),
    /// Right above the first line containing this.
    Before(String),
    /// Above everything but a shebang and "use strict".
    Top,
    End,
    /// The code is the whole new file.
    Whole,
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
        wire: vec![],
    }
}

/// Python files in a package need `from .name`, loose scripts need `from name`.
fn py_import(target: &str, file: &str, module: &str) -> String {
    if Path::new(target).join(dirname(file)).join("__init__.py").exists() { format!(".{module}") } else { module.to_string() }
}

fn audit_steps(eco: &BTreeSet<&str>) -> String {
    let step = |name: &str, lock: &str, run: &str| format!("      - name: {name}\n        if: hashFiles('**/{lock}') != ''\n        run: |\n{}\n\n", run.lines().map(|l| format!("          {l}")).collect::<Vec<_>>().join("\n"));
    let mut t = String::new();
    if eco.contains("npm") { t += &step("Audit npm packages", "package-lock.json", "find . -name package-lock.json -not -path \"*/node_modules/*\" -print0 | xargs -0 -n1 dirname | sort -u | while read -r d; do (cd \"$d\" && npm audit --audit-level=high) || exit 1; done"); }
    if eco.contains("pip") { t += &step("Audit Python packages", "requirements*.txt", "python3 -m pip install --quiet pip-audit\nfind . -name 'requirements*.txt' -not -path \"*/node_modules/*\" -print0 | xargs -0 -n1 python3 -m pip_audit -r"); }
    if eco.contains("gomod") { t += &step("Audit Go modules", "go.mod", "go install golang.org/x/vuln/cmd/govulncheck@latest\nfind . -name go.mod -print0 | xargs -0 -n1 dirname | while read -r d; do (cd \"$d\" && \"$(go env GOPATH)/bin/govulncheck\" ./...) || exit 1; done"); }
    if eco.contains("cargo") { t += &step("Audit Rust crates", "Cargo.lock", "cargo install --quiet --locked cargo-audit\nfind . -name Cargo.lock -not -path \"*/target/*\" -print0 | xargs -0 -n1 cargo audit --file"); }
    if eco.contains("composer") { t += &step("Audit PHP packages", "composer.lock", "find . -name composer.lock -not -path \"*/vendor/*\" -print0 | xargs -0 -n1 dirname | while read -r d; do (cd \"$d\" && composer audit --locked) || exit 1; done"); }
    if eco.contains("bundler") { t += &step("Audit Ruby gems", "Gemfile.lock", "gem install --user-install bundler-audit\nfind . -name Gemfile.lock -print0 | xargs -0 -n1 dirname | while read -r d; do (cd \"$d\" && \"$(ruby -e 'puts Gem.user_dir')/bin/bundle-audit\" check --update) || exit 1; done"); }
    t.trim_end().to_string() + "\n"
}

#[allow(clippy::too_many_arguments)]
fn plan_additions(target: &str, findings: &[Finding], texts: &HashMap<String, String>, front: &HashMap<String, String>, app: &App, fixer_new_files: &[(String, String)], arch: crate::profile::Archetype, stack: &crate::stack::Stack, host: crate::stack::Host, notes: &mut Vec<String>) -> Vec<Addition> {
    use crate::profile::Archetype;
    use crate::stack::Host;
    // A library or tool has example servers at most, so server files would only be clutter.
    let runs = !matches!(arch, Archetype::Library | Archetype::CommandLine | Archetype::MobileDesktop | Archetype::Learning | Archetype::StaticSite) || arch == Archetype::MobileDesktop && stack.serves;
    let own = host == Host::Own;
    let rules: HashSet<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    let mut adds: Vec<Addition> = Vec::new();
    let perms = crate::headers::permissions(front);
    // Compressing twice helps nobody.
    let compress = crate::speed::compressed_by(texts, stack).is_none();
    let py = |t: &str| t.replace("__PERMISSIONS__", &perms).replace("__COMPRESS__", if compress { "True" } else { "False" });
    let says = |t: &str| if compress { format!("{t}. Sends text compressed, so pages arrive sooner") } else { t.to_string() };

    for (rel, content) in fixer_new_files {
        if basename(rel).starts_with(fixers::SECURITY_STEM) {
            if let Some((app_file, line, var)) = &app.express {
                let (first, then) = fixers::connect(app_file, texts, "helperbot", rel, &format!("helperbot({var});"));
                adds.push(addition(rel, content.replace("__PERMISSIONS__", &perms),
                    "Security headers, a limit on failed logins, and the helper functions the suggested code fixes use",
                    &["PRJ-NO-HEADERS", "PRJ-NO-RATELIMIT"], &[],
                    vec![format!("In `{app_file}`{}, and right after line {line} (`{var} = express()`), add:\n\n  ```js\n{}  {then}\n  ```", if first.is_empty() { "" } else { " with the other imports" }, if first.is_empty() { String::new() } else { format!("  {first}\n") })], vec![], false));
            }
        } else if basename(rel) == ".gitignore" {
            adds.push(addition(rel, content.clone(), "Keeps .env and other secret files out of git",
                &["PRJ-ENV-NOT-IGNORED", "SEC-ENV-COMMITTED"], &[], vec![], vec![], false));
        } else if basename(rel) == ".env.example" {
            adds.push(addition(rel, content.clone(), "Lists the settings your app needs, without their values", &[], &[], vec![], vec![], false));
        }
    }

    // Nothing keeps a .env or a key file out of the next commit.
    if !Path::new(target).join(".gitignore").exists() && !adds.iter().any(|a| a.path == ".gitignore") {
        let has = |e: &[&str]| texts.keys().any(|f| e.contains(&crate::util::extension(f).as_str()));
        let mut g = String::from("# Added by Helper Bot: keeps secrets and local files out of git\n.env\n.env.*\n!.env.example\n*.key\n*.p12\n*.pfx\nid_rsa*\n.DS_Store\n*.log\n");
        if stack.packages.iter().any(|p| p.ecosystem == "npm") { g += "node_modules/\n"; }
        if has(&[".py", ".ipynb"]) { g += "__pycache__/\n*.pyc\n.venv/\nvenv/\n.ipynb_checkpoints/\n"; }
        if stack.hosting.iter().any(|h| h == "Vercel") { g += ".vercel/\n"; }
        if stack.hosting.iter().any(|h| h == "Netlify") { g += ".netlify/\n"; }
        if has(&[".tf"]) { g += ".terraform/\n*.tfstate\n*.tfstate.*\n"; }
        if stack.packages.iter().any(|p| p.ecosystem == "cargo") { g += "/target/\n"; }
        adds.push(addition(".gitignore", g, "Keeps secrets, caches and local files out of git", &[], &["SEC-ENV-COMMITTED"], vec![], vec![], false));
    }

    if let Some((app_file, line, var)) = app.flask.as_ref().filter(|_| runs) {
        let rel = if dirname(app_file).is_empty() { "helperbot_security.py".to_string() } else { format!("{}/helperbot_security.py", dirname(app_file)) };
        let code = format!("from {} import harden\nharden({var})", py_import(target, app_file, "helperbot_security"));
        adds.push(addition(&rel, py(FLASK_HELPER), &says("Security headers and request limits for the Flask app"), &["PRJ-NO-HEADERS", "TH-PUBLIC-NO-LIMIT", "TH-LOGIN-NO-LIMIT"], &[],
            vec![format!("In `{app_file}`, right after line {line} (`{var} = Flask(...)`), add:\n\n  ```python\n  {}\n  ```", code.replace('\n', "\n  "))], vec![], false));
        if let Some(a) = adds.last_mut() { a.wire.push((app_file.clone(), Place::After(format!("{var} = Flask(")), code)); }
    }
    if let Some((app_file, line, var)) = app.fastapi.as_ref().filter(|_| runs) {
        let rel = if dirname(app_file).is_empty() { "helperbot_security.py".to_string() } else { format!("{}/helperbot_security.py", dirname(app_file)) };
        if !adds.iter().any(|a| a.path == rel) {
            let code = format!("from {} import harden\nharden({var})", py_import(target, app_file, "helperbot_security"));
            adds.push(addition(&rel, py(FASTAPI_HELPER), &says("Security headers and request limits for the FastAPI app"), &["PRJ-NO-HEADERS", "TH-PUBLIC-NO-LIMIT", "TH-LOGIN-NO-LIMIT"], &[],
                vec![format!("In `{app_file}`, after the `{var} = FastAPI(...)` that starts on line {line}, add:\n\n  ```python\n  {}\n  ```", code.replace('\n', "\n  "))], vec![], false));
            if let Some(a) = adds.last_mut() { a.wire.push((app_file.clone(), Place::After("FastAPI(".into()), code)); }
        }
    }
    if runs && stack.uses("Django") {
        let mut files: Vec<&String> = texts.iter().filter(|(k, v)| k.ends_with(".py") && k.contains("settings") && !crate::stack::aside(k) && v.contains("INSTALLED_APPS")).map(|(k, _)| k).collect();
        files.sort_by_key(|k| (k.matches('/').count(), k.as_str()));
        if let Some(f) = files.first() {
            let rel = if dirname(f).is_empty() { "helperbot_security_settings.py".to_string() } else { format!("{}/helperbot_security_settings.py", dirname(f)) };
            let code = format!("from {} import harden\nharden(globals())", py_import(target, f, "helperbot_security_settings"));
            adds.push(addition(&rel, py(DJANGO_HELPER).replace("from .helperbot_security_settings", &format!("from {}", py_import(target, f, "helperbot_security_settings"))), &says("Django's own security settings: safe cookies, headers and HTTPS-only rules when live"), &[], &[],
                vec![format!("At the very end of `{f}`, add:\n\n  ```python\n  {}\n  ```", code.replace('\n', "\n  "))], vec![], false));
            if let Some(a) = adds.last_mut() { a.wire.push(((*f).clone(), Place::End, code)); }
        }
    }
    if stack.uses("Next.js") && arch != Archetype::Library {
        let mut files: Vec<&String> = texts.keys().filter(|k| basename(k).starts_with("next.config.") && !crate::stack::aside(k)).collect();
        files.sort_by_key(|k| (k.matches('/').count(), k.as_str()));
        if let Some(f) = files.first().filter(|f| !texts[**f].contains("headers()") && !texts[**f].contains("headers:")) {
            let rel = if dirname(f).is_empty() { "helperbot-headers.mjs".to_string() } else { format!("{}/helperbot-headers.mjs", dirname(f)) };
            adds.push(addition(&rel, NEXT_HEADERS.replace("__PERMISSIONS__", &perms), "Security headers for every page of the Next.js app", &[], &["TH-DEPLOY-HEADERS"],
                vec![format!("In `{f}`, inside the config object, add:\n\n  ```js\n  async headers() {{ return (await import('./helperbot-headers.mjs')).default; }},\n  ```")], vec![], false));
        }
    }

    // Request limits for Express. The security file above uses the same code to tell visitors apart.
    let needs_limits = adds.iter().any(|a| basename(&a.path).starts_with(fixers::SECURITY_STEM));
    if let Some((app_file, line, var)) = app.express.as_ref().filter(|_| runs || needs_limits) {
        let rel = fixers::beside(app_file, fixers::LIMITS_STEM, fixers::is_module(app_file, texts));
        let (first, then) = fixers::connect(app_file, texts, "dosProtect", &rel, &format!("dosProtect({var});"));
        adds.push(addition(&rel, EXPRESS_DOS.to_string(),
            "Request limits: turns away an address that sends far more requests than a person would",
            &["TH-PUBLIC-NO-LIMIT", "TH-LOGIN-NO-LIMIT"], &[],
            vec![
                format!("In `{app_file}`{}, and right after line {line} (`{var} = express()`), add:\n\n  ```js\n{}  {then}\n  ```", if first.is_empty() { "" } else { " with the other imports" }, if first.is_empty() { String::new() } else { format!("  {first}\n") }),
                format!("Where you call `{var}.listen(...)`, keep the server and guard it against connections that go quiet:\n\n  ```js\n  const server = {var}.listen(PORT);\n  dosProtect.guardServer(server);\n  ```"),
            ], vec![], false));
        if fixers::can_connect(app_file) {
            if let Some(a) = adds.last_mut() {
                if !first.is_empty() { a.wire.push((app_file.clone(), Place::Top, first)); }
                a.wire.push((app_file.clone(), Place::After(format!("{var} = express(")), then));
            }
        }
    }

    if let Some((app_file, line, var)) = app.express.as_ref().filter(|_| runs && compress) {
        let rel = fixers::beside(app_file, fixers::SPEED_STEM, fixers::is_module(app_file, texts));
        let (first, then) = fixers::connect(app_file, texts, "speed", &rel, &format!("speed({var});"));
        adds.push(addition(&rel, EXPRESS_SPEED.to_string(), "Sends text compressed, so pages arrive sooner", &[], &[],
            vec![format!("In `{app_file}` with the other imports, and right after line {line} (`{var} = express()`), add:\n\n  ```js\n  {first}\n  {then}\n  ```")], vec![], false));
        if fixers::can_connect(app_file) { if let Some(a) = adds.last_mut() { a.wire = vec![(app_file.clone(), Place::Top, first), (app_file.clone(), Place::After(format!("{var} = express(")), then)]; } }
    }

    // A server written straight on Python's http.server has nothing in front of it at all.
    if let Some((file, line, class)) = app.pyserver.as_ref().filter(|_| runs && app.flask.is_none() && app.fastapi.is_none()) {
        let rel = if dirname(file).is_empty() { "helperbot_security.py".to_string() } else { format!("{}/helperbot_security.py", dirname(file)) };
        let code = format!("from {} import harden\n\n@harden", py_import(target, file, "helperbot_security"));
        adds.push(addition(&rel, py(PYSERVER_HELPER), &says("Security headers, request limits and time limits for the Python web server"), &["PRJ-NO-HEADERS", "TH-PUBLIC-NO-LIMIT", "TH-LOGIN-NO-LIMIT", "TH-VERSION"], &[],
            vec![format!("In `{file}`, right above line {line} (`class {class}(...)`), add:\n\n  ```python\n  {}\n  ```", code.replace('\n', "\n  "))], vec![], false));
        if let Some(a) = adds.last_mut() { a.wire.push((file.clone(), Place::Before(format!("class {class}(")), code)); }
    }

    let firewall_rules: Vec<String> = rules.iter().filter(|r| r.starts_with("INFRA-FIREWALL")).map(|s| s.to_string()).collect();
    let server = stack.serves && runs;
    if own && (server || !firewall_rules.is_empty()) {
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

    if server && !own {
        notes.push(if host == Host::Managed { format!("No firewall or nginx files: {} runs those for you.", stack.hosting.iter().filter(|h| *h != "Docker Compose" && *h != "nginx").min_by_key(|h| *h == "GitHub Pages").map(String::as_str).unwrap_or("your host")) }
            else { "No firewall or nginx files, because nothing here says where it runs. If you look after the server yourself, scan again and choose \"My own server\".".to_string() });
    }
    // Caddy, or nothing in front at all, has no use for nginx rules.
    if server && own && (stack.nginx || !stack.hosting.iter().any(|h| h == "Caddy")) {
        let port = app.ports.iter().find(|p| **p != 80 && **p != 443).copied().unwrap_or(3000);
        adds.push(addition(&format!("{OUT}/nginx/helperbot-http.conf"), NGINX_HTTP.to_string(),
            "nginx: hides the server version and sets up rate-limit zones",
            &[], &["TH-VERSION", "TH-DEV-SERVER", "TH-PUBLIC-NO-LIMIT"],
            vec!["Copy to `/etc/nginx/helperbot-http.conf` and add `include /etc/nginx/helperbot-http.conf;` inside `http { }`".to_string()],
            vec![], false));
        adds.push(addition(&format!("{OUT}/nginx/helperbot-server.conf"), NGINX_SERVER.replace("__PORT__", &port.to_string()).replace("__PERMISSIONS__", &perms),
            "nginx: security headers, rate + connection limits, slow-loris timeouts, and blocks requests for .env, .git and backups",
            &[], &["PRJ-NO-HEADERS", "TH-PUBLIC-NO-LIMIT", "TH-LOGIN-NO-LIMIT", "SEC-ENV-COMMITTED", "EXPOSED-FILE"],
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

    for df in app.dockerfiles.iter().filter(|d| !crate::stack::aside(d)) {
        let d = dirname(df);
        let rel = if d.is_empty() { ".dockerignore".to_string() } else { format!("{d}/.dockerignore") };
        if !adds.iter().any(|a| a.path == rel) {
            adds.push(addition(&rel, DOCKERIGNORE.to_string(), "Keeps .env, keys and backups out of the Docker image",
                &[], &["DOCKER-SECRET", "SEC-ENV-COMMITTED"], vec![], vec![], false));
        }
    }

    let exists = |p: &str| Path::new(target).join(p).exists();
    let real: Vec<&crate::stack::Package> = stack.packages.iter().filter(|p| !crate::stack::aside(&format!("{}/x", p.dir)) || arch == Archetype::Learning).collect();
    let eco: BTreeSet<&str> = real.iter().map(|p| p.ecosystem).collect();
    let workflows: String = fs::read_dir(Path::new(target).join(".github/workflows")).into_iter().flatten().flatten().filter_map(|e| fs::read_to_string(e.path()).ok()).collect();
    let audited = ["npm audit", "pip-audit", "pip_audit", "govulncheck", "cargo audit", "cargo-audit", "cargo deny", "osv-scanner", "snyk", "trivy", "dependency-review"].iter().any(|w| workflows.contains(w));
    if !audited && eco.iter().any(|e| ["npm", "pip", "gomod", "cargo", "composer", "bundler"].contains(e)) {
        adds.push(addition(".github/workflows/helperbot-dependency-audit.yml", CI_WORKFLOW.replace("__STEPS__", &audit_steps(&eco)),
            "Checks dependencies for known vulnerabilities on every push and weekly",
            &["PRJ-NO-CI"], &["DEP-VULN", "NPM-AUDIT"], vec![], vec![], false));
    }
    if !real.is_empty() && ![".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".github/renovate.json", ".github/renovate.json5", ".renovaterc.json"].iter().any(|p| exists(p)) {
        let mut y = String::from("# Added by Helper Bot: GitHub opens one pull request a week per group when a dependency has a newer\n# version, and right away for known vulnerabilities. Nothing changes until you merge.\nversion: 2\nupdates:\n");
        let block = |e: &str, d: &str| format!("  - package-ecosystem: {e}\n    directory: \"/{d}\"\n    schedule:\n      interval: weekly\n    groups:\n      all:\n        patterns: [\"*\"]\n");
        for p in real.iter().take(20) { y += &block(p.ecosystem, &p.dir); }
        y += &block("github-actions", "");
        adds.push(addition(".github/dependabot.yml", y, &format!("Weekly update requests for your dependencies ({})", eco.iter().map(|e| match *e { "npm" => "npm", "pip" => "Python", "gomod" => "Go", "cargo" => "Rust", "maven" | "gradle" => "Java", "composer" => "PHP", "bundler" => "Ruby", "pub" => "Dart", "nuget" => ".NET", _ => "Docker" }).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", ")),
            &[], &["DEP-VULN", "NPM-AUDIT"], vec![], vec![], false));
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

    // Headers for pages that a host serves as plain files.
    let on = |h: &str| stack.hosting.iter().any(|x| x == h);
    let has_pages = texts.keys().any(|f| [".html", ".htm"].contains(&crate::util::extension(f).as_str()) && !crate::stack::aside(f));
    if has_pages && !matches!(arch, Archetype::Library | Archetype::CommandLine | Archetype::Learning) && !stack.uses("Next.js") {
        let mut done = false;
        let mut configs: Vec<&String> = texts.keys().filter(|f| basename(f) == "vercel.json" && !crate::stack::aside(f)).collect();
        configs.sort_by_key(|f| (f.matches('/').count(), f.as_str()));
        for f in configs.into_iter().take(3) {
            done = true;
            let dir = dirname(f);
            let built = real.iter().any(|p| p.ecosystem == "npm" && p.dir == dir) || texts[f].contains("buildCommand");
            let policy = crate::headers::policy(front, &dir, built);
            match crate::headers::vercel(&texts[f], &crate::headers::wanted(&policy.text, &perms)) {
                crate::headers::Vercel::Fine => notes.push(format!("`{f}` already sends the security headers that matter, so nothing was added.")),
                crate::headers::Vercel::CantAdd => notes.push(format!("`{f}` uses the older `routes` setting, which Vercel doesn't allow together with `headers`. Move to `rewrites` and `redirects` first, then scan again.")),
                crate::headers::Vercel::New { text, added } => {
                    let rel = if dir.is_empty() { format!("{OUT}/vercel.json") } else { format!("{OUT}/{}/vercel.json", dir.replace('/', "-")) };
                    if added.iter().any(|h| h.starts_with("Content")) { if let Some(b) = &policy.because { notes.push(format!("About the Content-Security-Policy for `{f}`: {b}.")); } }
                    adds.push(addition(&rel, text.clone(), &format!("Your `{f}` with {} security header{} added", added.len(), if added.len() == 1 { "" } else { "s" }), &["TH-DEPLOY-HEADERS"], &[],
                        vec![format!("Replace `{f}` with `{rel}`. It is your own file plus: {}. Everything you had is still there.", added.join(", "))], vec![], false));
                    if let Some(a) = adds.last_mut() { a.wire.push((f.clone(), Place::Whole, text)); }
                }
            }
        }
        let own_headers = texts.iter().any(|(f, t)| basename(f) == "_headers" || (basename(f) == "netlify.toml" && t.contains("[[headers]]"))) || exists("_headers");
        if !done && !own_headers && (on("Netlify") || on("Cloudflare")) {
            done = true;
            let dir = crate::headers::publish_dir(texts).unwrap_or_default();
            let built = eco.contains("npm");
            let policy = crate::headers::policy(front, &dir, built);
            let file = crate::headers::static_file(&crate::headers::wanted(&policy.text, &perms));
            if !built && exists(&if dir.is_empty() { "index.html".to_string() } else { format!("{dir}/index.html") }) {
                // The host reads this file by itself, so there is nothing left to do.
                adds.push(addition(&if dir.is_empty() { "_headers".to_string() } else { format!("{dir}/_headers") }, file, "Security headers, read by your host on the next deploy", &["TH-DEPLOY-HEADERS"], &[], vec![], vec![], false));
            } else {
                adds.push(addition(&format!("{OUT}/static-site/_headers"), file, "Security headers for a static host (Netlify / Cloudflare Pages format)", &[], &["TH-DEPLOY-HEADERS"],
                    vec!["Copy `_headers` into the folder your site is published from (with most build tools: `public/`). The host reads it by itself.".to_string()], vec![], false));
            }
        }
        if !done && !own_headers && arch == Archetype::StaticSite {
            if on("GitHub Pages") {
                notes.push("GitHub Pages can't send security headers. If you need them, Netlify and Cloudflare Pages are free and can.".into());
            } else {
                let policy = crate::headers::policy(front, "", eco.contains("npm"));
                adds.push(addition(&format!("{OUT}/static-site/_headers"), crate::headers::static_file(&crate::headers::wanted(&policy.text, &perms)),
                    "Security headers for a static host (Netlify / Cloudflare Pages format)", &[], &["TH-DEPLOY-HEADERS"],
                    vec!["Copy `_headers` into the folder your site is published from. Netlify and Cloudflare Pages read it by themselves.".to_string()], vec![], false));
            }
        }
    }
    // The checklist comes last, so it can say truthfully what the files above already cover.
    if arch != Archetype::Generic {
        let measures = fitting_measures(arch, stack.serves, &adds);
        adds.push(addition(&format!("{OUT}/blue-team-measures.md"), crate::profile::measures_markdown(arch, &measures),
            &format!("Security checklist for this kind of project ({})", arch.label().to_lowercase()), &[], &[], vec![], vec![], false));
    }
    adds
}

/// The checklist for this kind of project, with "a file covers this" only where one does.
fn fitting_measures(arch: crate::profile::Archetype, serves: bool, adds: &[Addition]) -> Vec<crate::profile::Measure> {
    let any = |ws: &[&str]| adds.iter().any(|a| ws.iter().any(|w| a.path.contains(w)));
    let (limits, headers, deps) = (any(&["helperbot-dos.", "helperbot.security.", "helperbot_security.py", "helperbot-server.conf"]), any(&["helperbot.security.", "helperbot_security", "helperbot-server.conf", "_headers", "helperbot-headers", "vercel.json"]), any(&["dependabot", "dependency-audit"]));
    let mut m = crate::profile::measures(arch);
    // A phone app or a data project with a server of its own needs that server guarded too.
    if serves && matches!(arch, crate::profile::Archetype::MobileDesktop | crate::profile::Archetype::DataMl) {
        for mut x in crate::profile::measures(crate::profile::Archetype::WebApp) { if m.iter().any(|y| y.title == x.title) || x.title.starts_with("HTTPS") && m.iter().any(|y| y.title.starts_with("HTTPS")) { continue; } x.title = format!("Its server: {}", x.title[..1].to_lowercase() + &x.title[1..]); m.push(x); }
    }
    for x in m.iter_mut().filter(|x| x.kind == "added") {
        let t = format!("{} {}", x.title, x.detail).to_lowercase();
        let covered = if t.contains("security.md") || arch == crate::profile::Archetype::Generic { true } else if t.contains("rate") || t.contains("throttle") { limits } else if t.contains("header") || t.contains("content-security") { headers } else { deps };
        if !covered { x.kind = "code".into(); }
    }
    for x in m.iter_mut().filter(|x| x.kind != "added") {
        x.detail = rx(r"\s*\([^()]*\badded\b[^()]*\)|[;.] ?[Tt]he added [^.;]*(?:cover|help|flag|watch)[^.;]*").replace_all(&x.detail, "").trim().to_string();
        if !x.detail.ends_with('.') { x.detail.push('.'); }
    }
    m
}

/// Put connecting `code` into a file.
fn wire_in(text: &str, place: &Place, code: &str) -> Option<String> {
    let mut lines: Vec<String> = text.split('\n').map(String::from).collect();
    let comment = |l: &str| l.trim_start().starts_with(['#', '/', '*']);
    let find = |lines: &[String], a: &str| lines.iter().position(|l| l.contains(a) && !comment(l));
    let (at, pad) = match place {
        Place::Whole => return Some(code.to_string()),
        Place::End => return Some(format!("{}\n\n{code}\n", text.trim_end())),
        Place::Top => (lines.iter().take_while(|l| { let t = l.trim(); l.starts_with("#!") || t.starts_with("'use strict'") || t.starts_with("\"use strict\"") }).count(), String::new()),
        Place::Before(a) => { let i = find(&lines, a)?; (i, lines[i].chars().take_while(|c| c.is_whitespace()).collect()) }
        Place::After(a) => {
            let start = find(&lines, a)?;
            let (mut depth, mut end) = (0i32, None);
            for (i, l) in lines.iter().enumerate().skip(start).take(200) {
                depth += l.matches(['(', '[', '{']).count() as i32 - l.matches([')', ']', '}']).count() as i32;
                if depth <= 0 { end = Some(i); break; }
            }
            (end? + 1, lines[start].chars().take_while(|c| c.is_whitespace()).collect())
        }
    };
    let cr = if lines.first().is_some_and(|l| l.ends_with('\r')) { "\r" } else { "" };
    for (k, l) in code.lines().enumerate() { lines.insert(at + k, if l.is_empty() { cr.to_string() } else { format!("{pad}{l}{cr}") }); }
    Some(lines.join("\n"))
}

/// An edited file that no longer reads as what it was is worse than no edit.
pub fn still_reads(rel: &str, old: &str, new: &str) -> bool {
    match crate::util::extension(rel).as_str() {
        ".json" => serde_json::from_str::<serde_json::Value>(new).is_ok() || serde_json::from_str::<serde_json::Value>(old).is_err(),
        e => crate::trace::mistakes(new, e).unwrap_or(0) <= crate::trace::mistakes(old, e).unwrap_or(0),
    }
}

fn outside(rule: &str) -> bool {
    rule.starts_with("SEC-") || rule.starts_with("DATA-") || rule.starts_with("GITLEAKS") || rule == "EXPOSED-FILE" || rule == "DEP-VULN" || rule == "NPM-AUDIT"
}

// ---------------- result types ----------------

#[derive(Clone, Serialize)]
pub struct Scores {
    pub before: i64,
    pub now: i64,
    pub switched_on: i64,
    pub with_patch: i64,
    /// The ready-made copy, with every repair and connection that passed the self-check.
    pub ready: i64,
}

impl HardenResult {
    /// Is this problem gone in the ready-made copy?
    pub fn solved(&self, f: &Finding) -> bool { solved(f, &self.lines, &self.connected) }
}

fn solved(f: &Finding, lines: &[fixers::Line], connected: &[String]) -> bool {
    f.status == "fixed" || lines.iter().any(|l| l.id == f.id) || (f.status == "switch_on" && f.fixed_by.as_ref().is_some_and(|p| connected.contains(p)))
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
    /// Fingerprints of every file at the end: of the original, and of the copy.
    pub prints: (BTreeMap<String, String>, BTreeMap<String, String>),
    pub patch: Option<String>,
    pub patch_rel: Option<String>,
    pub patch_guard_passed: bool,
    pub edits: Vec<String>,
    pub detection: crate::profile::Detection,
    pub arch_slug: String,
    pub arch_label: String,
    pub measures: Vec<crate::profile::Measure>,
    /// What the scan could not judge.
    pub blind: crate::trace::Blind,
    /// What was left out on purpose, and why.
    pub notes: Vec<String>,
    /// Changed versions of existing files, for a copy with everything applied. Never written here.
    pub applied: BTreeMap<String, String>,
    /// What the self-check tested after the repairs, and what it took back.
    pub check: crate::verify::SelfCheck,
    /// What the front page weighs, before and after.
    pub weight: Option<crate::speed::Weight>,
    /// Every line that was repaired in that copy.
    pub lines: Vec<fixers::Line>,
    /// Settings that copy reads and must be given before it starts.
    pub settings: Vec<String>,
    /// Added files that are connected in that copy.
    pub connected: Vec<String>,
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

/// Everything needed to put a repaired copy together, as often as it takes.
struct Maker<'a> {
    target: &'a str,
    texts: &'a HashMap<String, String>,
    /// What a visitor's browser gets to see, styles and bundled libraries included.
    front: &'a HashMap<String, String>,
    findings: &'a [Finding],
    deps: &'a HashSet<String>,
    app: &'a App,
    arch: crate::profile::Archetype,
    stack: &'a crate::stack::Stack,
    host: crate::stack::Host,
}

struct Made {
    edits: BTreeMap<String, String>,
    applied: BTreeMap<String, String>,
    connected: Vec<String>,
    plan: Vec<Addition>,
    refused: Vec<(String, String)>,
    lines: Vec<fixers::Line>,
    /// The same, also when the guard refused them.
    tried_lines: Vec<fixers::Line>,
    patch: String,
    patch_guard: guard::GuardResult,
    notes: Vec<String>,
}

impl Maker<'_> {
    /// Repair everything except what is in `off`: finding ids, and `+path` for added files.
    fn make(&self, off: &BTreeSet<String>, plans: &mut HashMap<String, (Vec<Addition>, Vec<(String, String)>, Vec<String>)>) -> Made {
        let texts = self.texts;
        // These all lean on the security file, so without it they go too.
        let leans = |f: &Finding| matches!(f.fixer.as_deref(), Some("security_middleware" | "escape_html" | "safe_path" | "admin_guard"));
        let alone = off.iter().any(|o| o.starts_with('+') && o.contains(fixers::SECURITY_STEM));
        let fixable: HashSet<String> = self.findings.iter().filter(|f| f.fixer.is_some() && f.counts() && !off.contains(&f.id) && !(alone && leans(f))).map(|f| f.id.clone()).collect();
        let (proposed, ctx) = fixers::apply_fixes(texts, self.findings, &fixable, self.deps.clone(), self.app);
        let new_files: Vec<(String, String)> = ctx.new_files.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let edits: BTreeMap<String, String> = proposed.into_iter().filter(|(rel, t)| texts.get(rel).is_some_and(|old| old != t) && !new_files.iter().any(|n| n.0 == *rel)).collect();
        let before: HashMap<String, String> = edits.keys().map(|r| (r.clone(), texts[r].clone())).collect();
        let patch = make_patch(&before, &edits.clone().into_iter().collect());
        let approved: HashSet<(String, usize)> = self.findings.iter().filter(|f| fixable.contains(&f.id) && f.line > 0).map(|f| (f.file.clone(), f.line)).collect();
        let patch_guard = if patch.is_empty() { guard::GuardResult { passed: true, ..Default::default() } } else { guard::check(&patch, &approved, &[], 2000, 0.7) };

        // The added files only depend on which helpers the repairs need, so most rounds can reuse them.
        let key = new_files.iter().map(|f| format!("{}\n{}\n", f.0, f.1)).collect::<String>();
        let (plan, refused, notes) = plans.entry(key).or_insert_with(|| {
            let mut notes = Vec::new();
            let planned = plan_additions(self.target, self.findings, texts, self.front, self.app, &new_files, self.arch, self.stack, self.host, &mut notes);
            let (plan, refused) = safe_only(planned, self.front);
            (plan, refused, notes)
        }).clone();
        let mut refused = refused;
        let plan: Vec<Addition> = plan.into_iter().filter(|a| { let out = off.contains(&format!("+{}", a.path)) && a.wire.iter().all(|w| matches!(w.1, Place::Whole)); if out { refused.push((a.path.clone(), "taken back by the self-check".into())); } !out }).collect();
        // The same edits, plus the lines that connect the added files, for whoever wants them applied to a copy.
        let mut applied = if patch_guard.passed { edits.clone() } else { BTreeMap::new() };
        let mut connected: Vec<String> = Vec::new();
        for a in &plan {
            // Somebody else's file by that name is left alone. One of ours from an earlier run may still have to be connected.
            let theirs = Path::new(self.target).join(&a.path).exists() && !texts.get(&a.path).is_some_and(|t| t.lines().take(2).any(|l| l.contains("Added by Helper Bot")));
            let stem = basename(&a.path).rsplit_once('.').map(|x| x.0).unwrap_or(&a.path);
            let done = a.wire.iter().any(|w| !matches!(w.1, Place::Whole) && texts.get(&w.0).is_some_and(|t| t.contains(stem)));
            if a.wire.is_empty() || off.contains(&format!("+{}", a.path)) || theirs || done { continue; }
            let mut new: BTreeMap<String, String> = BTreeMap::new();
            let ok = a.wire.iter().all(|(file, place, code)| {
                let now = new.get(file).or_else(|| applied.get(file)).or_else(|| texts.get(file));
                match now.and_then(|t| wire_in(t, place, code)) { Some(t) => { new.insert(file.clone(), t); true } None => false }
            });
            if ok { applied.extend(new); connected.push(a.path.clone()); }
        }
        let tried_lines = ctx.lines;
        let lines = if patch_guard.passed { tried_lines.clone() } else { vec![] };
        // The security file is connected by the edits themselves.
        for a in plan.iter().filter(|a| a.wire.is_empty() && basename(&a.path).starts_with(fixers::SECURITY_STEM)) { if applied.values().any(|t| t.contains("helperbot(")) && !Path::new(self.target).join(&a.path).exists() { connected.push(a.path.clone()); } }
        Made { edits, applied, connected, plan, refused, lines, tried_lines, patch, patch_guard, notes }
    }

    /// Repair, test everything, take back what broke something, and start again until all tests are clean.
    fn until_clean(&self, broke: &BTreeMap<String, String>) -> (Made, crate::verify::SelfCheck) {
        use crate::verify::{self, SelfCheck};
        let mut off: BTreeSet<String> = BTreeSet::new();
        let mut plans = HashMap::new();
        let mut log = SelfCheck::default();
        if !broke.is_empty() {
            let made = self.make(&off, &mut plans);
            for (id, why) in broke { log.undone.push(self.taken_back(&made, id, why)); off.insert(id.clone()); }
        }
        let exists = |p: &str| Path::new(self.target).join(p).exists();
        loop {
            let made = self.make(&off, &mut plans);
            log.rounds += 1;
            let (checks, bad) = verify::check(&verify::Repaired { old: self.texts, front: self.front, new: &made.applied, lines: &made.lines, plan: &made.plan, connected: &made.connected, findings: self.findings, exists: &exists });
            let mut bad = bad;
            // A patch the guard refuses: take out the lines it named, instead of dropping every repair.
            if !made.patch_guard.passed {
                let all = &made.tried_lines;
                let named: Vec<String> = all.iter().filter(|l| made.patch_guard.at.iter().any(|a| a.0 == l.file && a.1 == l.line)).map(|l| l.id.clone()).collect();
                let ids = if named.is_empty() { all.iter().map(|l| l.id.clone()).chain(made.plan.iter().filter(|a| a.path.contains(fixers::SECURITY_STEM)).map(|a| format!("+{}", a.path))).collect() } else { named };
                bad.push(verify::Problem { file: String::new(), why: "it changed more of your line than it should".into(), ids });
            }
            let mut out: BTreeMap<String, String> = BTreeMap::new();
            for p in &bad {
                let mut ids = p.ids.clone();
                if ids.is_empty() {
                    // Nobody owned up, so try each change to that file alone and see which one does it.
                    let here: Vec<String> = made.lines.iter().filter(|l| l.file == p.file).map(|l| l.id.clone()).chain(made.plan.iter().filter(|a| a.wire.iter().any(|w| w.0 == p.file) && made.connected.contains(&a.path)).map(|a| format!("+{}", a.path))).collect();
                    let everything: BTreeSet<String> = made.lines.iter().map(|l| l.id.clone()).chain(made.plan.iter().map(|a| format!("+{}", a.path))).chain(off.iter().cloned()).collect();
                    for one in here.iter().take(40) {
                        let alone = self.make(&everything.iter().filter(|x| *x != one).cloned().collect(), &mut plans);
                        let (_, still) = verify::check(&verify::Repaired { old: self.texts, front: self.front, new: &alone.applied, lines: &alone.lines, plan: &alone.plan, connected: &alone.connected, findings: self.findings, exists: &exists });
                        if still.iter().any(|q| q.file == p.file && q.why == p.why) { ids.push(one.clone()); }
                    }
                    if ids.is_empty() { ids = here; }
                }
                for i in ids { out.entry(i).or_insert_with(|| p.why.clone()); }
            }
            out.retain(|k, _| !off.contains(k));
            if out.is_empty() {
                // Clean, or a fault that no repair of ours explains: then nothing is changed for them at all.
                if bad.is_empty() {
                    log.repaired = made.lines.len();
                    log.connected = made.connected.len();
                    log.files = made.applied.len();
                    log.checks = checks;
                    return (made, log);
                }
                for l in &made.lines { out.insert(l.id.clone(), bad[0].why.clone()); }
                for a in &made.connected { out.insert(format!("+{a}"), bad[0].why.clone()); }
                out.retain(|k, _| !off.contains(k));
                if out.is_empty() { log.checks = vec![]; return (Made { applied: BTreeMap::new(), connected: vec![], ..made }, log); }
            }
            for (id, why) in out {
                log.undone.push(self.taken_back(&made, &id, &why));
                off.insert(id);
            }
        }
    }

    fn taken_back(&self, made: &Made, id: &str, why: &str) -> crate::verify::Undone {
        let line = made.tried_lines.iter().find(|l| l.id == id);
        let what = match (self.findings.iter().find(|f| f.id == id), id.strip_prefix('+')) {
            (Some(f), _) => format!("the repair for \"{}\"", f.title),
            (_, Some(path)) => format!("connecting `{path}`"),
            _ => "a repair".into(),
        };
        let file = line.map(|l| l.file.clone()).or_else(|| made.plan.iter().find(|a| Some(a.path.as_str()) == id.strip_prefix('+')).map(|a| a.wire.first().map(|w| w.0.clone()).or_else(|| self.app.express.as_ref().map(|e| e.0.clone())).unwrap_or(a.path.clone()))).unwrap_or_default();
        crate::verify::Undone { what, file, line: line.map(|l| l.line).unwrap_or(0), why: why.into(), id: id.into() }
    }
}

/// Every file is checked before anything is connected to it. A web address is fine if the project uses that site already.
fn safe_only(planned: Vec<Addition>, texts: &HashMap<String, String>) -> (Vec<Addition>, Vec<(String, String)>) {
    let web = rx(r"https?://[\w.-]+");
    let known: HashSet<String> = if planned.iter().any(|a| a.path.ends_with("vercel.json") || a.path.ends_with("_headers")) { texts.values().flat_map(|t| web.find_iter(t).flatten().map(|m| m.as_str().to_string()).collect::<Vec<_>>()).collect() } else { HashSet::new() };
    let (mut plan, mut refused) = (Vec::new(), Vec::new());
    for a in planned {
        let body = if a.path.ends_with("vercel.json") || a.path.ends_with("_headers") {
            web.replace_all(&a.content, |c: &fancy_regex::Captures| if known.contains(&c[0]) || &c[0] == "https://fonts.gstatic.com" { String::new() } else { c[0].to_string() }).into_owned()
        } else { a.content.clone() };
        let one: HashMap<String, String> = [(a.path.clone(), body)].into_iter().collect();
        let check = guard::check(&make_patch(&HashMap::new(), &one), &HashSet::new(), &[], 5000, 0.7);
        if check.passed { plan.push(a); } else { refused.push((a.path.clone(), format!("failed the safety check: {}", check.reasons.join("; ")))); }
    }
    (plan, refused)
}

pub fn run(project: &str, out: Option<&str>, in_place: bool) -> Result<HardenResult, String> {
    run_full(project, out, in_place, None, None, &[], None)
}

/// Like `run`, but with the project archetype chosen by the caller (web confirm / CLI
/// --profile). When `profile_override` is None the archetype is auto-detected.
pub fn run_profiled(project: &str, out: Option<&str>, in_place: bool, profile_override: Option<crate::profile::Archetype>) -> Result<HardenResult, String> {
    run_full(project, out, in_place, profile_override, None, &[], None)
}

/// `leaks` are credentials found outside this folder's files, i.e. in its git history.
/// `scanned` is a scan of the same files, if there is one already.
pub fn run_full(project: &str, out: Option<&str>, in_place: bool, profile_override: Option<crate::profile::Archetype>, host_override: Option<crate::stack::Host>, leaks: &[crate::secrets::Leak], scanned: Option<&scan::ScanResult>) -> Result<HardenResult, String> {
    run_without(project, out, in_place, profile_override, host_override, leaks, scanned, &BTreeMap::new())
}

/// `off` are repairs that broke something when the project's own tests ran: which, and what happened.
#[allow(clippy::too_many_arguments)]
pub fn run_without(project: &str, out: Option<&str>, in_place: bool, profile_override: Option<crate::profile::Archetype>, host_override: Option<crate::stack::Host>, leaks: &[crate::secrets::Leak], scanned: Option<&scan::ScanResult>, broke: &BTreeMap<String, String>) -> Result<HardenResult, String> {
    let project = crate::util::real(project).map_err(|_| format!("{project} is not a folder"))?.to_string_lossy().into_owned();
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
        crate::util::real(&t).map(|p| p.to_string_lossy().into_owned()).unwrap_or(t)
    };

    // A copy has to be what the original was; what isn't copied on purpose isn't compared.
    let before = if in_place { original_before.clone() } else { original_before.iter().filter(|(f, _)| Path::new(&target).join(f).exists()).map(|(f, p)| (f.clone(), p.clone())).collect() };
    let res = scanned.cloned().unwrap_or_else(|| scan::scan(&target));
    let mut findings = res.findings.clone();
    let files = scan::iter_files(&target);
    let texts: HashMap<String, String> = files.iter().map(|f| (f.clone(), scan::read_text(&target, f))).collect();
    let deps = project_deps(&target);
    let app = detect_app(&texts);
    let stack = crate::stack::read(&target);

    // Recognise what kind of project this is, then layer archetype-specific measures on top.
    let scope = crate::scope::Scope::of(&files);
    let eps: Vec<_> = crate::threats::find_entry_points(&files, &texts).into_iter().filter(|e| !scope.aside(&e.file)).collect();
    let detection = crate::profile::detect(&stack);
    let host = host_override.unwrap_or(stack.host);
    let arch = profile_override.unwrap_or_else(|| detection.archetype());
    for f in crate::profile::extra_findings(arch, &texts, &eps) {
        if !findings.iter().any(|g| g.rule == f.rule && g.file == f.file && g.line == f.line) {
            findings.push(f);
        }
    }

    let leaked = crate::secrets::to_findings(leaks, &findings);
    findings.extend(leaked);
    scope.sort(&mut findings);

    let mut notes: Vec<String> = Vec::new();
    let front = crate::headers::front(&target, &texts);
    let maker = Maker { target: &target, texts: &texts, front: &front, findings: &findings, deps: &deps, app: &app, arch, stack: &stack, host };
    let (made, check) = maker.until_clean(broke);
    let Made { edits, applied, connected, plan, refused, lines, patch, patch_guard, notes: said, .. } = made;
    notes.extend(said);
    let per_line: HashMap<String, String> = lines.iter().map(|l| (l.id.clone(), l.after.trim().to_string())).collect();
    if applied.values().any(|t| t.contains("helperbot.requireAdmin,")) { notes.push("Admin pages in the ready-made copy now open only for a signed-in user whose `role` is `admin`. If your app stores that differently, change `requireAdmin` in the added security file first, or admins are locked out too.".into()); }
    // Only what is connected in the ready-made copy makes anything faster.
    let helped = connected.iter().any(|c| plan.iter().any(|a| a.path == *c && (a.content.contains("compress=True") || basename(c).starts_with(fixers::SPEED_STEM))));
    let weight = crate::speed::weigh(&front, crate::speed::compressed_by(&texts, &stack), helped);
    let env = rx(r#"process\.env\.([A-Z][A-Z0-9_]*)|os\.environ(?:\.get\(|\[)["']([A-Z][A-Z0-9_]*)"#);
    let mut settings: Vec<String> = applied.iter().flat_map(|(f, t)| {
        let old = texts.get(f).cloned().unwrap_or_default();
        env.captures_iter(t).flatten().filter_map(|c| c.get(1).or(c.get(2)).map(|m| m.as_str().to_string())).filter(|n| !old.contains(n.as_str())).collect::<Vec<_>>()
    }).collect();
    settings.sort();
    settings.dedup();
    let again = {
        let mut now = texts;
        let new: HashSet<String> = plan.iter().filter(|a| !Path::new(&target).join(&a.path).exists()).map(|a| a.path.clone()).collect();
        for a in &plan { if new.contains(&a.path) && scan::worth_scanning(&a.path) { now.insert(a.path.clone(), a.content.clone()); } }
        (now, new)
    };

    let mut written: Vec<String> = Vec::new();
    let mut created_dirs: Vec<String> = Vec::new();
    let mut added: Vec<Addition> = Vec::new();
    let mut skipped: Vec<(String, String)> = refused;
    for a in &plan {
        if Path::new(&target).join(&a.path).exists() {
            skipped.push((a.path.clone(), "a file already exists there; left untouched".into()));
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
        let after_res = scan::again(&target, &again.0, &again.1);
        // Rules that only look inside a file say the same as before about a file that is the same as before.
        let same = findings.iter().filter(|f| !scan::looks_around(&f.rule));
        let after_keys: HashSet<(String, String)> = after_res.iter().chain(same).map(|f| (f.rule.clone(), f.file.clone())).collect();
        let written_set: HashSet<&String> = written.iter().collect();
        let introduced: Vec<Finding> = after_res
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
            f.tried = check.undone.iter().find(|u| u.id == f.id).map(|u| u.why.clone());
            if f.aside || f.cleared.is_some() {
                f.status = if f.cleared.is_some() { "cleared" } else { "aside" }.into();
                f.suggested = None;
                continue;
            }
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
            ready: sc(&|f| !solved(f, &lines, &connected)),
        };

        let report_rel = free_name(&target, &format!("{OUT}/REPORT.md"));
        // A patch shows the old lines next to the new ones. For a repair that takes a password out of the code, that would be
        // one more copy of the password, in a file that people put into their project.
        let (mut patch, mut secret) = (patch, vec![]);
        if crate::secrets::carries("suggested-changes.patch", &patch, leaks) {
            let one = |rel: &String| make_patch(&HashMap::from([(rel.clone(), scan::read_text(&target, rel))]), &HashMap::from([(rel.clone(), edits[rel].clone())]));
            let (bad, good): (Vec<_>, Vec<_>) = edits.keys().map(|r| (r.clone(), one(r))).partition(|(_, p)| crate::secrets::carries("suggested-changes.patch", p, leaks));
            patch = good.into_iter().map(|x| x.1).collect();
            secret = bad.into_iter().map(|x| x.0).collect();
            if crate::secrets::carries("suggested-changes.patch", &patch, leaks) { patch.clear(); secret = edits.keys().cloned().collect(); }
        }
        let patch_rel = if patch.is_empty() { None } else { Some(free_name(&target, &format!("{OUT}/suggested-changes.patch"))) };
        let mut edit_rels: Vec<String> = edits.keys().filter(|r| !secret.contains(r)).cloned().collect();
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
            check: &check,
            measures: &fitting_measures(arch, stack.serves, &added),
            patch_rel: patch_rel.clone(),
            patch_guard_passed: patch_guard.passed,
            edits: &edit_rels,
            secret: &secret,
            in_copy: secret.iter().all(|f| applied.contains_key(f)),
            arch,
            confident: detection.confident,
            ranked: &detection.ranked,
            blind: &res.blind,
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
            blind: res.blind.clone(),
            scores,
            introduced,
            checked: before.len(),
            changed: vec![],
            original_untouched: true,
            prints: Default::default(),
            patch: patch_rel.as_ref().map(|p| Path::new(&target).join(p).to_string_lossy().into_owned()),
            patch_rel,
            patch_guard_passed: patch_guard.passed,
            edits: edit_rels,
            detection: detection.clone(),
            arch_slug: arch.slug().to_string(),
            arch_label: arch.label().to_string(),
            measures: fitting_measures(arch, stack.serves, &added),
            notes: notes.clone(),
            applied: applied.clone(),
            check: check.clone(),
            weight: weight.clone(),
            lines: lines.clone(),
            connected: connected.clone(),
            settings: settings.clone(),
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
    let original = if in_place { after.clone() } else { snapshot(&project) };
    result.original_untouched = in_place || original == original_before;
    result.prints = (original, after);
    Ok(result)
}

/// Note files of the report folder that were written after the run, so that undo knows them.
pub fn settle_manifest(target: &str, names: &[&str]) {
    let at = Path::new(target).join(OUT).join("manifest.json");
    let Some(mut m) = fs::read_to_string(&at).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) else { return };
    for n in names {
        let rel = format!("{OUT}/{n}");
        let sha = sha_of(target, &rel);
        let Some(list) = m["added"].as_array_mut() else { return };
        match list.iter_mut().find(|x| x["path"] == rel.as_str()) { Some(x) => x["sha256"] = sha.into(), None => list.push(serde_json::json!({"path": rel, "sha256": sha})) }
    }
    let _ = fs::write(&at, serde_json::to_string_pretty(&m).unwrap_or_default() + "\n");
}

pub struct UndoResult {
    pub removed: Vec<String>,
    pub kept_because_edited: Vec<String>,
}

pub fn undo(project: &str) -> Result<UndoResult, String> {
    let project = crate::util::real(project).map_err(|_| "no such folder".to_string())?.to_string_lossy().into_owned();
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
    let walker = WalkDir::new(root).sort_by_file_name().into_iter().filter_entry(|e| {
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

/// What the fixed line could look like.
pub fn example(f: &Finding) -> Option<String> {
    if f.add.is_some() { return f.add.clone(); }
    // Their own line, with only the address changed.
    if f.rule == "PY-BIND-ALL" && f.snippet.contains("0.0.0.0") { return Some(f.snippet.trim().replace("0.0.0.0", "127.0.0.1")); }
    examples().into_iter().find(|(k, _)| *k == f.rule).map(|(_, v)| v.to_string())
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
    check: &'a crate::verify::SelfCheck,
    measures: &'a [crate::profile::Measure],
    patch_rel: Option<String>,
    patch_guard_passed: bool,
    edits: &'a [String],
    /// Left out of the patch, because it would have held a copy of a key.
    secret: &'a [String],
    in_copy: bool,
    arch: crate::profile::Archetype,
    confident: bool,
    ranked: &'a [crate::profile::Candidate],
    blind: &'a crate::trace::Blind,
}

/// How sure we are of one finding, in a sentence.
pub fn sure_words(f: &Finding) -> String {
    match f.sure.as_str() {
        "confirmed" if !f.route.is_empty() => "Confirmed. We followed the value from the visitor to this line.".into(),
        "confirmed" => "Confirmed.".into(),
        "check" => format!("Check by hand. {}", f.why).trim().to_string(),
        _ => format!("Likely. {}", f.why).trim().to_string(),
    }
}

/// What the scan could not judge, in sentences.
pub fn blind_words(b: &crate::trace::Blind) -> Vec<String> {
    let many = |n: usize, one: &str, more: &str| format!("{n} {}", if n == 1 { one } else { more });
    let mut v = vec![if b.followed > 0 { format!("We followed values through {}.", many(b.followed, "file", "files")) } else { "There was no code here whose values we can follow.".into() }];
    if b.by_line > 0 { v.push(format!("{} could only be read line by line, so a problem spread over several lines may be missed.", many(b.by_line, "file", "files"))); }
    if b.in_pages > 0 { v.push(format!("{} scripts written into {}. There we list only what we can prove.", many(b.in_pages, "page has", "pages have"), if b.in_pages == 1 { "it" } else { "them" })); }
    if b.cut_short { v.push("The project is large, so we stopped following values before the end.".into()); }
    if !b.unread.is_empty() { v.push(format!("There are no rules yet for {}.", b.unread.iter().map(|(l, n)| format!("{l} ({})", many(*n, "file", "files"))).collect::<Vec<_>>().join(", "))); }
    v.extend(b.cover.in_words());
    if b.too_big > 0 { v.push(format!("{} over 1 MB. We searched them for keys, but not for mistakes in the code.", many(b.too_big, "code file is", "code files are"))); }
    if b.open_total > 0 { v.push(format!("{} a value we couldn't trace. Look at {} by hand:", many(b.open_total, "risky call uses", "risky calls use"), if b.open_total == 1 { "it" } else if b.open_total > b.open.len() { "these first" } else { "them" })); }
    v
}

fn counted(n: usize, one: &str, more: &str) -> String { if n == 1 { format!("1 {one}") } else { format!("{n} {more}") } }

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
        for me in c.measures {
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

    let k = c.check;
    if !k.checks.is_empty() || !k.undone.is_empty() {
        l.push(String::new());
        l.push("## After the repair: does everything still work?".into());
        l.push(String::new());
        l.push(format!("The ready-made copy has {} and {}. These tests ran on it{}, and all of them passed:", counted(k.repaired, "repaired line", "repaired lines"), counted(k.connected, "connected file", "connected files"), if k.rounds > 1 { format!(" {} times, from the start each time, until they were clean", k.rounds) } else { String::new() }));
        l.push(String::new());
        for x in &k.checks { l.push(format!("- {}", x.what)); }
        if !k.undone.is_empty() {
            l.push(String::new());
            l.push("Taken back, because something would have stopped working:".into());
            l.push(String::new());
            for u in &k.undone { l.push(format!("- `{}`{}: {}. Reason: {}.", u.file, if u.line > 0 { format!(" line {}", u.line) } else { String::new() }, u.what, u.why)); }
        }
        l.push(String::new());
        l.push("These tests read the code; they don't run it. To run your own tests as well, before and after, use `helperbot harden <project folder> --apply --test` on your computer.".into());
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
        if !c.secret.is_empty() { l.push(String::new()); l.push(format!("Not in that file: the changes to {}. They would have put a copy of a password or key into it.{}", c.secret.iter().map(|f| format!("`{f}`")).collect::<Vec<_>>().join(", "), if c.in_copy { " The repaired copy has these changes." } else { "" })); }
        let order = |s: &str| match s { "critical" => 0, "high" => 1, "medium" => 2, "low" => 3, _ => 9 };
        let mut codev: Vec<&Finding> = code.clone();
        codev.sort_by(|a, b| (a.sure == "check").cmp(&(b.sure == "check")).then(order(&a.severity).cmp(&order(&b.severity))).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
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
            l.push(format!("- **How sure:** {}", sure_words(f)));
            if f.route.len() > 1 { l.push(format!("- **How it gets there:** {}", f.route.iter().map(|s| format!("`{}:{}` {}", s.file, s.line, s.what)).collect::<Vec<_>>().join(" → "))); }
            l.push(format!("- **Why it matters:** {}", f.explain));
            l.push(format!("- **How to fix:** {}", f.fix));
            if let Some(why) = &f.tried { l.push(format!("- **Tried and taken back:** {}{}.", why[..1].to_uppercase(), &why[1..])); }
            if let Some(ref sug) = f.suggested {
                l.push(format!("- **Suggested line:** `{}`", sug.chars().take(200).collect::<String>()));
            } else if let Some(ex) = example(f) {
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
            } else if f.rule.starts_with("DATA-") {
                l.push(format!("- **Take out:** {} at `{}`. {}", f.title, f.loc(), f.fix));
            } else {
                l.push(format!("- **Rotate:** {} at `{}`. {}", f.title, f.loc(), f.fix));
            }
        }
    }
    let cleared = by("cleared");
    if !cleared.is_empty() {
        l.push(String::new());
        l.push(format!("## Ruled out on a second look ({})", cleared.len()));
        l.push(String::new());
        l.push("These lines looked dangerous at first. Following where the values come from showed they aren't, so they don't count. They are listed so you can check that decision.".into());
        l.push(String::new());
        for f in cleared.iter().take(60) { l.push(format!("- {} at `{}`: {}", f.title, f.loc(), f.cleared.as_deref().unwrap_or(""))); }
        if cleared.len() > 60 { l.push(format!("- and {} more", cleared.len() - 60)); }
    }
    let b = c.blind;
    l.push(String::new());
    l.push("## Where something could still hide".into());
    l.push(String::new());
    for x in blind_words(b) { l.push(format!("- {x}")); }
    for (file, line, what) in &b.open { l.push(format!("  - `{file}:{line}` {what}")); }
    let aside = by("aside");
    if !aside.is_empty() {
        l.push(String::new());
        l.push(format!("## In tests, docs, examples and copied libraries ({})", aside.len()));
        l.push(String::new());
        l.push("These files don't run on your site, so nothing here counts towards the score. Look through them if people copy your examples or run your tests against real systems.".into());
        l.push(String::new());
        let mut kinds: std::collections::BTreeMap<&str, Vec<&Finding>> = Default::default();
        for f in &aside { kinds.entry(f.title.as_str()).or_default().push(f); }
        let mut kinds: Vec<_> = kinds.into_iter().collect();
        kinds.sort_by_key(|k| std::cmp::Reverse(k.1.len()));
        for (t, fs) in kinds { l.push(format!("- {} × {t}: {}{}", fs.len(), fs.iter().take(3).map(|f| format!("`{}`", f.loc())).collect::<Vec<_>>().join(", "), if fs.len() > 3 { " and more" } else { "" })); }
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
