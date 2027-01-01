//! Helper Bot website: paste a public GitHub repo link, get a hardened copy back as a zip.
//!
//! One job = clone (shallow, https only, limits) -> map entry points -> harden (adds files only,
//! proves nothing existing changed) -> zip. Jobs live in memory; their files are reaped after a TTL.
use crate::model::Finding;
use crate::util::{program, rx};
use crate::{app, assistant, harden, live, secrets, store, threats};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Response, Server};

const INDEX_HTML: &str = include_str!("../web/static/index.html");
const STYLE_CSS: &str = include_str!("../web/static/style.css");
const GRAPH_CSS: &str = include_str!("../web/static/graph.css");
const SCRIPTS: &[(&str, &str)] = &[
    ("/static/prefs.js", include_str!("../web/static/prefs.js")),
    ("/static/intro.js", include_str!("../web/static/intro.js")),
    ("/static/app.js", include_str!("../web/static/app.js")),
    ("/static/glass.js", include_str!("../web/static/glass.js")),
    ("/static/live.js", include_str!("../web/static/live.js")),
    ("/static/graph.js", include_str!("../web/static/graph.js")),
    ("/static/own.js", include_str!("../web/static/own.js")),
    ("/static/views.js", include_str!("../web/static/views.js")),
    ("/static/device.js", include_str!("../web/static/device.js")),
    ("/static/wllama.js", include_str!("../web/vendor/wllama.js")),
];
const FAVICON: &str = include_str!("../web/static/favicon.svg");
/// Already gzipped, so they cost the server no work and no memory of its own.
const WASM: &[(&str, &[u8])] = &[
    ("/static/device.wasm", include_bytes!("../web/vendor/device.wasm.gz")),
    ("/static/wllama.wasm", include_bytes!("../web/vendor/wllama.wasm.gz")),
    ("/static/wllama-compat.wasm", include_bytes!("../web/vendor/wllama-compat.wasm.gz")),
];

const MISSING_HTML: &str = include_str!("../web/static/missing.html");
const FONTS: &[(&str, &[u8])] = &[
    ("/static/fraunces.woff2", include_bytes!("../web/vendor/fonts/fraunces.woff2")),
    ("/static/fraunces-italic.woff2", include_bytes!("../web/vendor/fonts/fraunces-italic.woff2")),
    ("/static/hanken.woff2", include_bytes!("../web/vendor/fonts/hanken.woff2")),
    ("/static/jetbrains.woff2", include_bytes!("../web/vendor/fonts/jetbrains.woff2")),
];
const SHARE_PNG: &[u8] = include_bytes!("../web/static/share.png");
const SOURCE: &str = "https://github.com/forstudies506-pixel/Helper-bot";

/// Where this site lives, as its host tells us. Links that leave the site, such as a preview in a chat, need it.
fn site() -> Option<String> { std::env::var("RENDER_EXTERNAL_URL").ok().or_else(|| std::env::var("HELPERBOT_SITE").ok()).map(|u| u.trim().trim_end_matches('/').to_string()).filter(|u| u.starts_with("https://") && !u.contains(['"', '<', ' '])) }

/// What a chat or a search engine shows of this site.
fn share() -> String {
    let Some(at) = site() else { return String::new() };
    let (name, text) = ("Helper Bot: finds and repairs the security holes in your project", "Paste a GitHub link. See what is wrong, get a repaired copy, and see before and after.");
    format!("<link rel=\"canonical\" href=\"{at}/\">\n<meta property=\"og:type\" content=\"website\">\n<meta property=\"og:url\" content=\"{at}/\">\n<meta property=\"og:title\" content=\"{name}\">\n<meta property=\"og:description\" content=\"{text}\">\n<meta property=\"og:image\" content=\"{at}/share.png\">\n<meta property=\"og:image:width\" content=\"1200\">\n<meta property=\"og:image:height\" content=\"630\">\n<meta property=\"og:image:alt\" content=\"Helper Bot\">\n<meta name=\"twitter:card\" content=\"summary_large_image\">")
}

/// Changes whenever any part of the page does.
fn version() -> &'static str {
    static V: OnceLock<String> = OnceLock::new();
    V.get_or_init(|| {
        let mut h = Sha256::new();
        for t in [INDEX_HTML, STYLE_CSS, GRAPH_CSS, FAVICON, MISSING_HTML].into_iter().chain(SCRIPTS.iter().map(|s| s.1)) { h.update(t.as_bytes()); }
        for w in WASM { h.update(w.1); }
        h.finalize().iter().take(6).map(|b| format!("{b:02x}")).collect()
    })
}

/// The page names its files by version. Browsers keep those for good, and always ask for the page itself,
/// so a repeat visit loads almost nothing and an update still arrives at once.
fn index() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| rx(r#"((?:src|href)=")(/static/[\w.-]+\.(?:js|css)|/favicon\.svg)""#).replace_all(INDEX_HTML, format!("${{1}}${{2}}?v={}\"", version())).replace("<!--share-->", &share()).replace("<html ", &format!("<html data-version=\"{}\" ", version())))
}

fn asset(req: tiny_http::Request, kind: &str, body: &'static str) {
    let tag = format!("\"{}\"", version());
    let same = req.headers().iter().any(|h| h.field.equiv("If-None-Match") && h.value.as_str().contains(&tag));
    let pinned = req.url().contains(&format!("?v={}", version()));
    let mut r = if same { Response::from_string("").with_status_code(304) } else { Response::from_string(body) };
    for (k, v) in [("Content-Type", kind), ("ETag", &tag), ("Cache-Control", if pinned { "public, max-age=31536000, immutable" } else { "no-cache" })] {
        r.add_header(Header::from_bytes(k.as_bytes(), v.as_bytes()).unwrap());
    }
    let _ = req.respond(security_headers(r));
}

/// The site owner's Google client ID. It is public by design; there is no secret to keep.
/// Sign-in happens between the visitor's browser and Google, and this server never learns who signed in.
fn google_client() -> Option<String> {
    std::env::var("HELPERBOT_GOOGLE_CLIENT_ID").ok().map(|s| s.trim().to_string()).filter(|s| s.ends_with(".apps.googleusercontent.com") && s.len() < 200)
}

/// AI models a visitor can choose to run in their own browser, best first. The address is pinned to
/// one revision and the page checks the SHA-256 before using the file.
fn device_models() -> Value {
    if let Ok(v) = std::env::var("HELPERBOT_DEVICE_MODELS") {
        return serde_json::from_str(&v).unwrap_or_else(|_| json!([]));
    }
    json!([
        {"name": "Qwen3.5 2B", "bytes": 1280835840u64, "memory_gb": 8, "sha256": "aaf42c8b7c3cab2bf3d69c355048d4a0ee9973d48f16c731c0520ee914699223",
         "url": "https://huggingface.co/unsloth/Qwen3.5-2B-GGUF/resolve/802854bfd388ed92748de119df31327962811548/Qwen3.5-2B-Q4_K_M.gguf"},
        {"name": "Qwen3.5 0.8B", "bytes": 533000000u64, "memory_gb": 4, "sha256": "bd258782e35f7f458f8aced1adc053e6e92e89bc735ba3be89d38a06121dc517",
         "url": "https://huggingface.co/unsloth/Qwen3.5-0.8B-GGUF/resolve/ed4bdcdbcce9f095bb49e8759176c64e45fa294b/Qwen3.5-0.8B-Q4_K_M.gguf"}
    ])
}

/// Where the app can be had, once it has been published. The page picks the one for the visitor's computer.
fn downloads() -> Value { json!({"page": format!("{RELEASES}/latest"), "files": RELEASED.map(|(os, file)| json!({"os": os, "url": format!("{RELEASES}/latest/download/{file}")}))}) }
const RELEASES: &str = "https://github.com/forstudies506-pixel/Helper-bot/releases";
const RELEASED: [(&str, &str); 3] = [("windows", "Helper-Bot-Windows.zip"), ("macos", "Helper-Bot-Mac.zip"), ("linux", "Helper-Bot-Linux.tar.gz")];

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

struct Limits {
    max_repo_mb: u64,
    max_files: usize,
    clone_timeout: u64,
    job_ttl: u64,
    per_ip_per_hour: usize,
    max_queue: usize,
}
fn limits() -> Limits {
    // On someone's own computer the only limits are those that catch a wrong folder.
    if app::here().is_some() { return Limits { max_repo_mb: 2000, max_files: 100_000, clone_timeout: 3600, job_ttl: u64::MAX, per_ip_per_hour: usize::MAX, max_queue: 4 }; }
    Limits {
        max_repo_mb: env_usize("HELPERBOT_MAX_REPO_MB", 200) as u64,
        max_files: env_usize("HELPERBOT_MAX_FILES", 20000),
        clone_timeout: env_usize("HELPERBOT_CLONE_TIMEOUT", 600) as u64,
        job_ttl: env_usize("HELPERBOT_JOB_TTL", 3600) as u64,
        per_ip_per_hour: env_usize("HELPERBOT_RATE", 12),
        max_queue: env_usize("HELPERBOT_MAX_QUEUE", 20),
    }
}

const STAGES: &[(&str, &str)] = &[
    ("clone", "Fetch the repository"),
    ("leaks", "Look for exposed keys, in files and git history"),
    ("profile", "Recognise what kind of project it is"),
    ("map", "Map entry points and vulnerabilities"),
    ("harden", "Add protections as new files"),
    ("verify", "Test that everything still works"),
    ("package", "Package the zip"),
];

struct Job {
    repo: String,
    status: String, // running | awaiting_profile | done | error
    stage: String,
    error: Option<String>,
    dir: PathBuf,
    zip: Option<PathBuf>,
    zip_name: String,
    applied: Option<PathBuf>,
    result: Option<Value>,
    updated: Instant,
    // carried between phase 1 (clone + detect) and phase 2 (harden + package)
    repo_name: String,
    url: String,
    sha: String,
    branch: String,
    src: Option<PathBuf>,
    detection: Option<Value>,
    leaks: Vec<secrets::Leak>,
    history: secrets::History,
    /// What the visitor watches, one entry per finished step.
    live: serde_json::Map<String, Value>,
    page: Option<PathBuf>,
    /// Only in the app: the folder this project came from, and what is needed to test the repairs and use them.
    folder: Option<PathBuf>,
    kept: Option<Kept>,
    trial: Option<Value>,
}
struct Kept { hr: harden::HardenResult, th: threats::ThreatResult, arch: crate::profile::Archetype, host: Option<crate::stack::Host> }
type Jobs = Arc<Mutex<HashMap<String, Job>>>;
type Recent = Arc<Mutex<HashMap<String, Vec<Instant>>>>;

#[allow(dead_code)]
struct Spec {
    owner: String,
    repo: String,
    reff: Option<String>,
    url: String,
    display: String,
    folder: Option<PathBuf>,
}

/// A folder on this computer. It is named after itself and the folder it is in, like owner/repo.
fn own_folder(path: PathBuf) -> Spec {
    let word = |p: Option<&std::ffi::OsStr>, or: &str| { let t: String = p.map(|n| n.to_string_lossy().chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '-' }).take(80).collect()).unwrap_or_default(); if t.trim_matches(['.', '-']).is_empty() { or.into() } else { t } };
    let (repo, owner) = (word(path.file_name(), "project"), word(path.parent().and_then(|p| p.file_name()), "computer"));
    Spec { display: format!("{owner}/{repo}"), url: format!("folder:{}", path.display()), owner, repo, reff: None, folder: Some(path) }
}

/// Take a link the way people copy it: with www, from a page deeper in the project, from the clone button, or just owner/project.
fn parse_url(raw: &str) -> Option<Spec> {
    let raw = raw.trim().trim_end_matches(['/', '.', ',']);
    let rest = match rx(r"(?i)^(?:https?://)?(?:www\.)?github\.com/|^(?:ssh://)?git@github\.com[:/]").find(raw).ok()? { Some(m) => &raw[m.end()..], None if raw.matches('/').count() == 1 => raw, None => return None };
    let rest = rest.split(['?', '#']).next()?.trim_end_matches('/');
    let re = rx(r#"^(?<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/(?<repo>[A-Za-z0-9._-]{1,100}?)(?:\.git)?(?:/tree/(?<ref>[A-Za-z0-9._/-]{1,200})|/(?!tree(?:/|$))[^\s]*)?$"#);
    let caps = re.captures(rest).ok()??;
    let owner = caps.name("owner")?.as_str().to_string();
    let repo = caps.name("repo")?.as_str().to_string();
    // github.com/features/copilot and the like are GitHub's own pages.
    if repo == "." || repo == ".." || ["features", "topics", "settings", "orgs", "sponsors", "marketplace", "collections", "apps", "about", "login", "search"].contains(&owner.as_str()) {
        return None;
    }
    let reff = caps.name("ref").map(|m| m.as_str().to_string());
    if let Some(ref r) = reff {
        if r.starts_with('-') || r.starts_with('/') || r.contains("..") || r.ends_with(".lock") || r.ends_with('/') {
            return None;
        }
    }
    Some(Spec {
        display: format!("{owner}/{repo}"),
        url: format!("https://github.com/{owner}/{repo}.git"),
        owner,
        repo,
        reff,
        folder: None,
    })
}

fn du(path: &Path) -> (u64, usize) {
    let mut total = 0u64;
    let mut files = 0usize;
    for e in walkdir::WalkDir::new(path).into_iter().flatten() {
        if e.file_type().is_file() {
            total += e.metadata().map(|m| m.len()).unwrap_or(0);
            files += 1;
        }
    }
    (total, files)
}

/// Fetch recent history too, since that is where deleted keys survive. If that is too big or too
/// slow, fall back to the latest files alone rather than failing.
fn clone(spec: &Spec, dest: &Path, lim: &Limits) -> Result<(String, String), String> {
    // All of the history of every branch if it fits, else of this branch, else the latest part of it, else the files alone.
    let most = env_usize("HELPERBOT_HISTORY", 1_000_000).max(1);
    for (depth, every_branch) in [(most, true), (most, false), (500, false)] {
        if depth <= 1 || depth > most { continue; }
        match clone_at(spec, dest, lim, depth, every_branch) {
            Err(CloneError::TooBig(_)) => { let _ = std::fs::remove_dir_all(dest); }
            Err(CloneError::Other(e)) => return Err(e),
            Ok(v) => return Ok(v),
        }
    }
    clone_at(spec, dest, lim, 1, false).map_err(|e| match e { CloneError::TooBig(m) | CloneError::Other(m) => m })
}

enum CloneError { TooBig(String), Other(String) }
impl From<String> for CloneError { fn from(s: String) -> Self { CloneError::Other(s) } }
impl From<&str> for CloneError { fn from(s: &str) -> Self { CloneError::Other(s.into()) } }

fn clone_at(spec: &Spec, dest: &Path, lim: &Limits, depth: usize, every_branch: bool) -> Result<(String, String), CloneError> {
    use CloneError::TooBig;
    let depth_arg = depth.to_string();
    // The limit is on the project's own files; its history may take as much again.
    let on_disk = lim.max_repo_mb * 1024 * 1024 * if depth > 1 { 2 } else { 1 };
    let mut cmd = program("git");
    cmd.args(["-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", if cfg!(windows) { "core.hooksPath=NUL" } else { "core.hooksPath=/dev/null" }, "-c", "core.autocrlf=false", "-c", "credential.helper=", "clone", "--depth", &depth_arg, if every_branch { "--no-single-branch" } else { "--single-branch" }, "--no-tags", "--quiet"]);
    if let Some(ref r) = spec.reff {
        cmd.args(["--branch", r]);
    }
    cmd.args(["--", &spec.url]).arg(dest);
    cmd.env("GIT_TERMINAL_PROMPT", "0").env("GIT_LFS_SKIP_SMUDGE", "1").env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_ASKPASS", "true").env("SSH_ASKPASS", "true");
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("could not start git: {e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut err = String::new();
                if let Some(mut s) = child.stderr.take() {
                    let _ = s.read_to_string(&mut err);
                }
                if !status.success() {
                    let low = err.to_lowercase();
                    if low.contains("remote branch") && low.contains("not found") {
                        return Err(format!("The branch '{}' doesn't exist in that project.", spec.reff.clone().unwrap_or_default()).into());
                    }
                    if low.contains("not found") || low.contains("could not read username") || low.contains("authentication") {
                        return Err(if app::here().is_some() { "That project couldn't be found. The link may be wrong, or it may be private. If it is yours, choose its folder on this computer instead." } else { "That project couldn't be found. Check the link. If it is private, this website can't read it: use the app, which reads the folder on your own computer." }.into());
                    }
                    return Err("GitHub refused the download. Check the link and try again.".into());
                }
                break;
            }
            Ok(None) => {
                std::thread::sleep(Duration::from_millis(400));
                if start.elapsed().as_secs() > lim.clone_timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(TooBig(format!("This project took longer than {} seconds to download.", lim.clone_timeout)));
                }
                if dest.is_dir() && du(dest).0 > on_disk {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(TooBig(format!("This project is larger than {} MB, which is as much as Helper Bot takes here.", lim.max_repo_mb)));
                }
            }
            Err(e) => return Err(format!("git failed: {e}").into()),
        }
    }
    let (all, all_count) = du(dest);
    let (git, git_count) = du(&dest.join(".git"));
    let (size, count) = (all - git, all_count - git_count);
    if size > lim.max_repo_mb * 1024 * 1024 {
        return Err(format!("This project is larger than {} MB, which is as much as Helper Bot takes here.", lim.max_repo_mb).into());
    }
    if count > lim.max_files {
        return Err(format!("This project has more than {} files, which is as many as Helper Bot takes here.", lim.max_files).into());
    }
    let sha = git_out(dest, &["rev-parse", "HEAD"]);
    let branch = git_out(dest, &["rev-parse", "--abbrev-ref", "HEAD"]);
    Ok((sha, branch))
}

fn git_out(dir: &Path, args: &[&str]) -> String {
    program("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// `changed` replaces the contents of some files on their way into the zip; nothing on disk is edited.
/// `leave_out` names what stays behind.
fn make_zip(src: &str, zpath: &Path, top: &str, changed: &std::collections::BTreeMap<String, String>, leave_out: &dyn Fn(&str) -> bool) -> std::io::Result<()> {
    let file = std::fs::File::create(zpath)?;
    let mut zipw = zip::ZipWriter::new(file);
    let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let sp = Path::new(src);
    let mut entries: Vec<_> = walkdir::WalkDir::new(src).sort_by_file_name().into_iter().flatten().collect();
    entries.sort_by_key(|e| e.path().to_path_buf());
    for e in entries {
        if e.path_is_symlink() || !e.file_type().is_file() {
            continue;
        }
        let rel = match e.path().strip_prefix(sp) {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };
        if leave_out(&rel) { continue; }
        let arc = format!("{top}/{rel}");
        zipw.start_file(arc, opts)?;
        match changed.get(&rel) {
            Some(text) => zipw.write_all(text.as_bytes())?,
            None => zipw.write_all(&std::fs::read(e.path())?)?,
        }
    }
    zipw.finish()?;
    Ok(())
}

fn brief(f: &Finding) -> Value {
    json!({
        "severity": f.severity, "title": f.title, "file": f.file, "line": f.line, "cwe": f.cwe,
        "explain": f.explain, "fix": f.fix, "suggested": f.suggested.as_deref().map(secrets::redact),
        "snippet": f.snippet.chars().take(200).collect::<String>(),
        "mitigated_by": f.mitigated_by, "example": harden::example(f),
        "rotate": f.rule.starts_with("SEC-") || f.rule.starts_with("GITLEAKS"), "tried": f.tried, "open": f.rule.starts_with("OPEN-"),
        "sure": if f.sure == "confirmed" || f.sure == "check" { f.sure.as_str() } else { "likely" }, "why": f.why,
        "route": f.route.iter().take(8).collect::<Vec<_>>(),
    })
}

fn summarise(spec: &Spec, sha: &str, branch: &str, th: &threats::ThreatResult, hr: &harden::HardenResult, zip_bytes: u64, trial: Option<&crate::trial::Trial>) -> Value {
    let order = |s: &str| match s { "critical" => 0, "high" => 1, "medium" => 2, "low" => 3, _ => 9 };
    let mut fs = hr.findings.clone();
    // What needs a look by hand comes after what we are sure or fairly sure of.
    let rank = |s: &str| match s { "confirmed" => 0, "check" => 2, _ => 1 };
    fs.sort_by(|a, b| (a.sure == "check").cmp(&(b.sure == "check")).then(order(&a.severity).cmp(&order(&b.severity))).then(rank(&a.sure).cmp(&rank(&b.sure))).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    let by = |s: &str| -> Vec<Value> { fs.iter().filter(|f| f.status == s).map(brief).collect() };
    let counts = &th.counts;
    // Tests, docs and examples: how many of each kind and where, not a to-do list.
    let mut kinds: HashMap<&str, Vec<&Finding>> = HashMap::new();
    for f in fs.iter().filter(|f| f.status == "aside") { kinds.entry(f.title.as_str()).or_default().push(f); }
    let mut kinds: Vec<_> = kinds.into_iter().collect();
    kinds.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(b.0)));
    let aside = json!({"total": kinds.iter().map(|k| k.1.len()).sum::<usize>(), "kinds": kinds.iter().take(12).map(|(t, v)| json!({"title": t, "count": v.len(), "where": v.iter().take(3).map(|f| f.loc()).collect::<Vec<_>>()})).collect::<Vec<_>>()});
    // One numbered to-do list for the page and the assistant. The id ignores the line number, so a
    // finding keeps its identity when code above it moves.
    let mut seen: HashMap<String, usize> = HashMap::new();
    // What the repaired copy already takes care of comes last, so the list starts with what is left.
    let mut open: Vec<&Finding> = fs.iter().filter(|f| f.status != "fixed" && f.status != "hygiene" && f.status != "aside" && f.status != "cleared" && f.rule != "PRJ-NO-CI").collect();
    open.sort_by_key(|f| hr.solved(f));
    let issues: Vec<Value> = open.into_iter().enumerate().map(|(i, f)| {
        let base = format!("{}|{}|{}", f.rule, f.file, f.snippet);
        let k = seen.entry(base.clone()).or_default();
        *k += 1;
        let id: String = Sha256::digest(format!("{base}|{k}").as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
        let mut v = brief(f);
        v["n"] = json!(i + 1);
        v["id"] = json!(id);
        v["weight"] = json!(crate::model::weight(f));
        v["solved"] = json!(hr.solved(f));
        v
    }).collect();
    let weight = fs.iter().filter(|f| f.counts()).map(crate::model::weight).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    // What the second look decided, including the alarms it dropped, so that decision can be checked.
    let gone: Vec<&Finding> = fs.iter().filter(|f| f.status == "cleared").collect();
    let sure = |s: &str| issues.iter().filter(|i| i["sure"] == s).count();
    let second_look = json!({
        "confirmed": sure("confirmed"), "likely": sure("likely"), "check": sure("check"), "cleared": gone.len(),
        "ruled_out": gone.iter().take(40).map(|f| json!({"title": f.title, "file": f.file, "line": f.line, "why": f.cleared})).collect::<Vec<_>>(),
        "blind": harden::blind_words(&hr.blind),
        "by_hand": hr.blind.open.iter().map(|(f, l, w)| json!({"file": f, "line": l, "what": w})).collect::<Vec<_>>(),
    });
    let mut edited: Vec<&String> = hr.applied.keys().collect();
    edited.sort();
    json!({
        "issues": issues,
        "repo": spec.display,
        "url": spec.url.trim_end_matches(".git"),
        "ref": branch,
        "commit": sha.chars().take(12).collect::<String>(),
        "profile": { "slug": hr.arch_slug, "label": hr.arch_label, "measures": hr.measures, "stack": hr.detection.stack, "hosting": hr.detection.hosting, "why": hr.detection.ranked.iter().find(|c| c.archetype == hr.arch_slug).map(|c| c.signals.clone()).unwrap_or_default() },
        "notes": hr.notes,
        "applied": { "files": edited, "connected": hr.connected, "settings": hr.settings },
        "files_checked": hr.checked,
        "files_changed": hr.changed.len(),
        "entry_points": th.entry_points.len(),
        "buckets": { "way_in": th.groups["way_in"].len(), "way_out": th.groups["way_out"].len(), "run_code": th.groups["run_code"].len() },
        "counts": { "critical": counts.critical, "high": counts.high, "medium": counts.medium, "low": counts.low },
        "total": fs.iter().filter(|f| f.counts()).count(),
        "second_look": second_look,
        "weight": weight,
        "aside": aside,
        "scores": hr.scores,
        "compare": crate::graph::compare(hr, trial),
        "added": hr.added.iter().map(|a| json!({"path": a.path, "title": a.title, "switch_on": a.switch_on, "fill_in": a.fill_in})).collect::<Vec<_>>(),
        "skipped": hr.skipped.iter().map(|(p, r)| json!({"path": p, "reason": r})).collect::<Vec<_>>(),
        "introduced": hr.introduced.len(),
        "fixed": by("fixed"), "switch_on": by("switch_on"), "code": by("code"), "outside": by("outside"), "hygiene": by("hygiene"),
        "patch": hr.patch_rel,
        "patch_guard_passed": hr.patch_guard_passed,
        "report_md": hr.report_md,
        "zip_bytes": zip_bytes,
    })
}

fn fail_job(jobs: &Jobs, id: &str, base: &Path, msg: String) {
    if let Some(j) = lock(jobs).get_mut(id) {
        j.status = "error".into();
        j.error = Some(msg);
        j.updated = Instant::now();
    }
    let _ = std::fs::remove_dir_all(base);
}

/// If anything goes wrong that nobody foresaw, the visitor hears so at once instead of waiting for nothing.
fn guarded(jobs: Jobs, id: String, work: impl FnOnce()) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).is_ok() { return; }
    let base = lock(&jobs).get(&id).map(|j| j.dir.clone());
    if let Some(base) = base { fail_job(&jobs, &id, &base, "Something went wrong on our side while working on this project. Nothing of yours was changed. Please try again; if it happens again, tell us on GitHub which project it was.".into()); }
}

/// A crash in one job must not lock out the others.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> { m.lock().unwrap_or_else(|e| e.into_inner()) }

/// Phase 1: fetch the repo and recognise its archetype, then pause for the user to confirm.
fn run_detect(jobs: Jobs, id: String, spec: Spec) {
    let lim = limits();
    let base = lock(&jobs).get(&id).map(|j| j.dir.clone()).unwrap();
    let set_stage = |s: &str| {
        if let Some(j) = lock(&jobs).get_mut(&id) {
            j.stage = s.to_string();
            j.updated = Instant::now();
        }
    };

    let show = |s: &str, v: Value| {
        if let Some(j) = lock(&jobs).get_mut(&id) { j.live.insert(s.to_string(), v); }
    };
    set_stage("clone");
    let src = base.join("src").join(&spec.repo);
    if let Err(e) = std::fs::create_dir_all(src.parent().unwrap()) {
        return fail_job(&jobs, &id, &base, format!("workspace error: {e}"));
    }
    let git = app::here().is_none() || crate::trial::installed("git");
    let got = match &spec.folder {
        Some(f) => app::copy(f, &src, lim.max_files, lim.max_repo_mb).map(|_| if git && f.join(".git").exists() { (git_out(f, &["rev-parse", "HEAD"]), git_out(f, &["rev-parse", "--abbrev-ref", "HEAD"])) } else { Default::default() }),
        None if !git => app::fetch_zip(&spec.owner, &spec.repo, spec.reff.as_deref(), &src, lim.max_files, lim.max_repo_mb).map(|sha| (sha, spec.reff.clone().unwrap_or_default())),
        None => clone(&spec, &src, &lim),
    };
    let (sha, branch) = match got {
        Ok(v) => v,
        Err(e) => return fail_job(&jobs, &id, &base, e),
    };
    let src_str = src.to_string_lossy().into_owned();

    // The page can be a couple of megabytes, so it waits on disk rather than in memory.
    let page = live::page(&src).map(|h| (base.join("page.html"), h)).filter(|(p, h)| std::fs::write(p, h).is_ok()).map(|x| x.0);
    show("clone", live::fetched(&src, page.is_some()));
    if let Some(j) = lock(&jobs).get_mut(&id) { j.page = page; }

    set_stage("leaks");
    let mut found = secrets::Leaks::default();
    // In a fresh clone any .env was committed, whatever .gitignore says. In someone's own folder it may be private.
    secrets::scan_files(&src_str, spec.folder.is_some() && crate::scan::gitignored_env(&src_str), &mut found);
    let old = spec.folder.as_ref().map(|f| f.to_string_lossy().into_owned()).unwrap_or(src_str.clone());
    let mut history = secrets::scan_history(&old, Duration::from_secs(env_usize("HELPERBOT_HISTORY_SECONDS", 1200) as u64), &mut found);
    if history.commits == 0 {
        history.why = if !git { Some("Git isn’t installed on this computer, so older versions of the files were not read. A key that was deleted later can still be in there.") } else if spec.folder.is_some() { Some("This folder has no git history to read.") } else { None };
    }
    let mut leaks = found.finish();
    if let Some(f) = &spec.folder {
        let private = secrets::ignored(&f.to_string_lossy());
        secrets::without_private(&mut leaks, &private);
        let _ = std::fs::write(src.with_file_name(secrets::PRIVATE_LIST), json!(private).to_string());
    }
    let _ = std::fs::remove_dir_all(src.join(".git"));
    show("leaks", live::leaks(&src, &leaks, history.commits));

    set_stage("profile");
    let det = crate::profile::detect_path(&src_str);
    let det_json = json!({
        "detected": det.chosen,
        "label": det.label,
        "confident": det.confident,
        "options": crate::profile::ALL.iter().map(|a| json!({"slug": a.slug(), "label": a.label(), "summary": a.summary()})).collect::<Vec<_>>(),
        "ranked": det.ranked,
        "stack": det.stack, "hosting": det.hosting, "host": det.host,
    });

    if let Some(j) = lock(&jobs).get_mut(&id) {
        j.sha = sha;
        j.branch = branch;
        j.src = Some(src);
        j.detection = Some(det_json);
        j.leaks = leaks;
        j.history = history;
        j.status = "awaiting_profile".into();
        j.stage = "profile".into();
        j.updated = Instant::now();
    }
}

/// Phase 2: harden with the chosen archetype, verify nothing changed, and package the zip.
fn run_harden(jobs: Jobs, id: String, arch: crate::profile::Archetype, host: Option<crate::stack::Host>) {
    let (base, src, leaks) = {
        let map = lock(&jobs);
        let j = match map.get(&id) {
            Some(j) => j,
            None => return,
        };
        (j.dir.clone(), j.src.clone(), j.leaks.clone())
    };
    let src = match src {
        Some(s) => s,
        None => return fail_job(&jobs, &id, &base, "internal error: the fetched project was lost; please try again.".into()),
    };
    let src_str = src.to_string_lossy().into_owned();
    let set_stage = |s: &str| {
        if let Some(j) = lock(&jobs).get_mut(&id) {
            j.status = "running".into();
            j.stage = s.to_string();
            j.updated = Instant::now();
        }
    };

    let show = |s: &str, v: Value| {
        if let Some(j) = lock(&jobs).get_mut(&id) { j.live.insert(s.to_string(), v); }
    };
    set_stage("map");
    let th = threats::analyse(&src_str);

    show("map", live::map(&src, &th));

    set_stage("harden");
    let out = base.join("out");
    let hr = match harden::run_full(&src_str, Some(&out.to_string_lossy()), false, Some(arch), host, &leaks, Some(&th.scan)) {
        Ok(h) => h,
        Err(e) => return fail_job(&jobs, &id, &base, e),
    };

    show("harden", live::harden(&src, &hr));

    set_stage("verify");
    if !hr.changed.is_empty() || !hr.original_untouched {
        return fail_job(&jobs, &id, &base, "Safety check failed: an existing file changed, so nothing was produced.".into());
    }
    let original = harden::snapshot(&src_str);
    let hardened = harden::snapshot(&hr.target);
    if original.iter().any(|(k, v)| hardened.get(k) != Some(v)) {
        return fail_job(&jobs, &id, &base, "Safety check failed: the hardened copy differs from the original.".into());
    }

    show("verify", live::verified(&original, &hr.check));

    set_stage("package");
    let kept = Kept { hr, th, arch, host };
    if let Err(e) = finish(&jobs, &id, &kept, None) { return fail_job(&jobs, &id, &base, e); }
    // The app keeps both copies, to test them and to put the repairs where they belong.
    let own = app::here().is_some();
    if !own { for d in [base.join("src"), out] { let _ = std::fs::remove_dir_all(d); } }
    if let Some(j) = lock(&jobs).get_mut(&id) {
        if own { j.kept = Some(kept); } else { j.src = None; }
        j.status = "done".into();
        j.updated = Instant::now();
    }
}

/// Pack the downloads and write down the results, after the repairs and again after a test.
fn finish(jobs: &Jobs, id: &str, k: &Kept, trial: Option<&crate::trial::Trial>) -> Result<(), String> {
    let (base, spec, sha, branch, leaks, history) = {
        let map = lock(jobs);
        let j = map.get(id).ok_or("this scan is gone")?;
        (j.dir.clone(), Spec { owner: String::new(), repo: j.repo_name.clone(), reff: None, url: j.url.clone(), display: j.repo.clone(), folder: j.folder.clone() }, j.sha.clone(), j.branch.clone(), j.leaks.clone(), j.history.clone())
    };
    let (hr, repo) = (&k.hr, &spec.repo);
    let zname = format!("{repo}-helperbot.zip");
    let zpath = base.join(&zname);
    // Private settings that git ignores in someone's own folder don't belong in a file that gets passed on.
    let private = spec.folder.is_some() && crate::scan::gitignored_env(&hr.target);
    let leave_out = |f: &str| private && secrets::is_real_env(f);
    make_zip(&hr.target, &zpath, &format!("{repo}-helperbot"), &Default::default(), &leave_out).map_err(|e| format!("could not package the zip: {e}"))?;
    let applied = base.join("applied.zip");
    let applied = (!hr.applied.is_empty() && make_zip(&hr.target, &applied, &format!("{repo}-helperbot-applied"), &hr.applied, &leave_out).is_ok()).then_some(applied);
    let bytes = std::fs::metadata(&zpath).map(|m| m.len()).unwrap_or(0);
    let mut summary = summarise(&spec, &sha, &branch, &k.th, hr, bytes, trial);
    summary["leaks"] = json!(leaks);
    summary["history"] = json!(history);
    if let Some(f) = &spec.folder { summary["folder"] = json!(f.to_string_lossy()); }
    if let Some(j) = lock(jobs).get_mut(id) {
        j.zip = Some(zpath);
        j.zip_name = zname;
        j.applied = applied;
        j.result = Some(summary);
        j.updated = Instant::now();
    }
    Ok(())
}

/* ---- only in the app ---- */

static TESTING: AtomicBool = AtomicBool::new(false);
/// True while a project's own code is running.
pub fn testing() -> bool { TESTING.load(Ordering::SeqCst) }

/// Run the project and its tests, as it was and repaired. A repair that broke something is taken back.
fn try_it(jobs: Jobs, id: String) {
    let took = { let mut map = lock(&jobs); map.get_mut(&id).and_then(|j| Some((j.kept.take()?, j.src.clone()?, j.dir.join("out"), j.folder.clone(), j.leaks.clone()))) };
    let Some((mut k, src, out, folder, leaks)) = took else { return };
    let say = |s: &str| { if let Some(j) = lock(&jobs).get_mut(&id) { if let Some(t) = j.trial.as_mut().and_then(|t| t["steps"].as_array_mut()) { t.push(json!(s)); } j.updated = Instant::now(); } };
    let (src_str, out_str) = (src.to_string_lossy().into_owned(), out.to_string_lossy().into_owned());
    let (arch, host, before) = (k.arch, k.host, k.hr.applied.clone());
    let run = |broke: &std::collections::BTreeMap<String, String>| harden::run_without(&src_str, Some(&out_str), false, Some(arch), host, &leaks, None, broke);
    let work = || crate::trial::until_it_works(&src_str, &mut k.hr, &run, true, folder.as_deref(), &say);
    let said = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or_else(|_| Err("Something went wrong in Helper Bot during the test. Nothing of yours was changed.".into()));
    let mut end = json!({"state": "done"});
    let told = match said {
        Ok(t) => {
            say("Writing down the results");
            let md = crate::trial::to_markdown(&t);
            let cut = k.hr.report_md.find("\n## Your own tests and your app, before and after").unwrap_or(k.hr.report_md.len());
            k.hr.report_md.truncate(cut);
            if t.rounds > 0 {
                k.hr.report_md += &md;
                let _ = std::fs::write(&k.hr.report, &k.hr.report_md);
                let at = Path::new(&k.hr.target).join(harden::OUT).join("before-and-after.html");
                let _ = std::fs::write(at, crate::graph::page(src.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default().as_str(), &crate::graph::compare(&k.hr, Some(&t))));
                harden::settle_manifest(&k.hr.target, &["before-and-after.html", "REPORT.md"]);
            }
            finish(&jobs, &id, &k, Some(&t))
        }
        // A test that was stopped may already have taken a repair back; then the downloads have to follow.
        Err(e) => { if k.hr.applied != before && Path::new(&k.hr.target).exists() { let _ = finish(&jobs, &id, &k, None); } Err(e) }
    };
    if let Err(e) = told { end = json!({"state": "error", "error": e}); }
    if let Some(j) = lock(&jobs).get_mut(&id) {
        end["steps"] = j.trial.as_ref().map(|t| t["steps"].clone()).unwrap_or_default();
        j.trial = Some(end);
        j.kept = Some(k);
        j.updated = Instant::now();
    }
}

fn start_test(req: tiny_http::Request, jobs: &Jobs, id: &str) {
    {
        let mut map = lock(jobs);
        let Some(j) = map.get_mut(id).filter(|j| j.kept.is_some()) else { return respond(req, json_resp(404, json!({"error": "Scan the project again first."}))) };
        if TESTING.swap(true, Ordering::SeqCst) { return respond(req, json_resp(409, json!({"error": "Another project is being tested. Wait for that to finish, or stop it."}))); }
        crate::trial::STOP.store(false, Ordering::Relaxed);
        j.trial = Some(json!({"state": "running", "steps": []}));
    }
    let (jobs2, id2) = (jobs.clone(), id.to_string());
    std::thread::spawn(move || { try_it(jobs2, id2); TESTING.store(false, Ordering::SeqCst); });
    respond(req, json_resp(202, json!({"ok": true})));
}

fn put_back(req: tiny_http::Request, jobs: &Jobs, id: &str, home: &Path) {
    let map = lock(jobs);
    let Some((k, folder, src)) = map.get(id).and_then(|j| Some((j.kept.as_ref()?, j.folder.clone()?, j.src.clone()?))) else { return respond(req, json_resp(404, json!({"error": "Scan the folder again first."}))) };
    let r = app::put(home, &folder, &src, Path::new(&k.hr.target), &k.hr.applied).map(|mut v| { v["settings"] = json!(k.hr.settings); v });
    match r { Ok(v) => respond(req, json_resp(200, v)), Err(e) => respond(req, json_resp(409, json!({"error": e}))) }
}

/* ---- answers the app gives itself ---- */
pub fn json(req: tiny_http::Request, code: u16, body: Value) { respond(req, json_resp(code, body)) }
pub fn plain(req: tiny_http::Request, code: u16, text: &str) { let _ = req.respond(security_headers(Response::from_string(text).with_status_code(code))); }
/// Come in: the cookie, and on to the page itself, so the secret doesn't stay in the address.
pub fn enter(req: tiny_http::Request, cookie: &str) {
    let mut r = Response::from_string("").with_status_code(303);
    for (k, v) in [("Set-Cookie", cookie), ("Location", "/"), ("Cache-Control", "no-store")] { r.add_header(Header::from_bytes(k.as_bytes(), v.as_bytes()).unwrap()); }
    let _ = req.respond(security_headers(r));
}

fn client_ip(req: &tiny_http::Request) -> String {
    let header = |n: &'static str| req.headers().iter().find(|h| h.field.equiv(n)).map(|h| h.value.as_str().to_string());
    // Render sits behind Cloudflare, which writes this one itself. Anyone can add to X-Forwarded-For.
    if let Some(ip) = header("CF-Connecting-IP") { return ip.trim().to_string(); }
    if let Some(list) = header("X-Forwarded-For") { return list.split(',').next().unwrap_or("").trim().to_string(); }
    req.remote_addr().map(|a| a.ip().to_string()).unwrap_or_else(|| "unknown".into())
}

fn json_resp(status: u16, body: Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let data = serde_json::to_vec(&body).unwrap();
    Response::from_data(data).with_status_code(status).with_header(Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap())
}

fn security_headers<R: Read>(mut resp: Response<R>) -> Response<R> {
    let add = |r: &mut Response<R>, k: &[u8], v: &[u8]| {
        if let Ok(h) = Header::from_bytes(k, v) {
            r.add_header(h);
        }
    };
    static CSP: OnceLock<String> = OnceLock::new();
    add(&mut resp, b"Content-Security-Policy", CSP.get_or_init(|| {
        // The page may fetch AI models from where they are published, and from nowhere else.
        let mut from: Vec<String> = device_models().as_array().into_iter().flatten().filter_map(|m| m["url"].as_str())
            .map(|u| u.split('/').take(3).collect::<Vec<_>>().join("/")).filter(|o| !o.contains([' ', ';', ','])).collect();
        from.dedup();
        if from.iter().any(|o| o == "https://huggingface.co") { from.push("https://*.hf.co".into()); }
        format!("default-src 'self'; script-src 'self' 'wasm-unsafe-eval' blob:; worker-src 'self' blob:; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self' blob: {}; frame-ancestors 'none'; base-uri 'none'; form-action 'self'", from.join(" "))
    }).as_bytes());
    add(&mut resp, b"X-Content-Type-Options", b"nosniff");
    add(&mut resp, b"X-Frame-Options", b"DENY");
    // Lets the on-device AI use more than one processor core.
    add(&mut resp, b"Cross-Origin-Opener-Policy", b"same-origin");
    add(&mut resp, b"Cross-Origin-Embedder-Policy", b"credentialless");
    add(&mut resp, b"Referrer-Policy", b"no-referrer");
    add(&mut resp, b"Permissions-Policy", b"camera=(), microphone=(), geolocation=()");
    resp
}

fn handle(req: tiny_http::Request, jobs: &Jobs, recent: &Recent, work: &Path, store: &Option<Arc<store::Store>>) {
    let req = match app::here() {
        None => req,
        Some(a) => match a.gate(req).and_then(|r| a.route(r)) { Some(r) => r, None => return },
    };
    let method = req.method().clone();
    let url = req.url().to_string();
    let path = url.split('?').next().unwrap_or("/").to_string();

    // static + health
    if method == Method::Get {
        if path == "/" { return asset(req, "text/html; charset=utf-8", index()); }
        if path == "/static/style.css" { return asset(req, "text/css; charset=utf-8", STYLE_CSS); }
        if path == "/static/graph.css" { return asset(req, "text/css; charset=utf-8", GRAPH_CSS); }
        if path == "/favicon.svg" { return asset(req, "image/svg+xml", FAVICON); }
        if let Some((_, body)) = SCRIPTS.iter().find(|x| x.0 == path) { return asset(req, "application/javascript; charset=utf-8", body); }
        if let Some((_, body)) = WASM.iter().find(|w| w.0 == path) {
            let mut r = Response::new(tiny_http::StatusCode(200), vec![], *body, Some(body.len()), None);
            for (k, v) in [("Content-Type", "application/wasm"), ("Content-Encoding", "gzip"), ("Cache-Control", "public, max-age=86400")] {
                r.add_header(Header::from_bytes(k.as_bytes(), v.as_bytes()).unwrap());
            }
            let _ = req.respond(security_headers(r));
            return;
        }
        // Named by what they are and never changed, so a browser may keep them for good.
        if let Some((_, body)) = FONTS.iter().find(|f| f.0 == path) { return bytes(req, "font/woff2", "public, max-age=31536000, immutable", body); }
        if path == "/share.png" { return bytes(req, "image/png", "public, max-age=86400", SHARE_PNG); }
        if app::here().is_none() {
            let text = |req: tiny_http::Request, t: String| { let mut r = Response::from_string(t); r.add_header(Header::from_bytes(&b"Cache-Control"[..], &b"public, max-age=3600"[..]).unwrap()); let _ = req.respond(security_headers(r)); };
            let at = site();
            if path == "/robots.txt" { return text(req, format!("User-agent: *\nDisallow: /api/\n{}", at.map(|a| format!("Sitemap: {a}/sitemap.xml\n")).unwrap_or_default())); }
            if let ("/sitemap.xml", Some(a)) = (path.as_str(), &at) { return bytes(req, "application/xml", "public, max-age=3600", format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"><url><loc>{a}/</loc></url></urlset>\n").as_bytes()); }
            if path == "/.well-known/security.txt" { return text(req, format!("Contact: {SOURCE}/security\nExpires: {}T00:00:00Z\nPreferred-Languages: en\n", crate::day(180))); }
        }
        if path == "/api/config" {
            let ai = assistant::Model::from_env().map(|m| m.describe());
            return respond(req, json_resp(200, json!({"ai": ai, "device": device_models(), "storage": if store.is_some() { "server" } else { "browser" }, "google": google_client().filter(|_| app::here().is_none()), "version": version(), "app": app::here().map(|_| json!({"version": env!("CARGO_PKG_VERSION"), "os": std::env::consts::OS})), "download": downloads()})));
        }
        if path == "/healthz" {
            let _ = req.respond(Response::from_string("ok"));
            return;
        }
        if let Some(id) = path.strip_prefix("/api/jobs/").map(|s| s.to_string()) {
            if let Some(jid) = id.strip_suffix("/download") {
                return download(req, jobs, jid, false);
            }
            if let Some(jid) = id.strip_suffix("/download-applied") {
                return download(req, jobs, jid, true);
            }
            if let Some(jid) = id.strip_suffix("/page") {
                return own_page(req, jobs, jid);
            }
            return status(req, jobs, &id, url.split_once("?have=").map_or("", |x| x.1));
        }
    }
    if method == Method::Post && path == "/api/jobs" {
        return create(req, jobs, recent, work);
    }
    if method == Method::Post {
        if let Some(id) = path.strip_prefix("/api/jobs/").and_then(|s| s.strip_suffix("/profile")) {
            return choose_profile(req, jobs, id);
        }
        if let Some(id) = path.strip_prefix("/api/jobs/").and_then(|s| s.strip_suffix("/ask")) {
            return ask(req, jobs, recent, id);
        }
        if let (Some(a), Some(rest)) = (app::here(), path.strip_prefix("/api/jobs/")) {
            if let Some(id) = rest.strip_suffix("/try") { return start_test(req, jobs, id); }
            if let Some(id) = rest.strip_suffix("/put") { return put_back(req, jobs, id, &a.home); }
            if rest.ends_with("/stop") { crate::trial::STOP.store(true, Ordering::Relaxed); return respond(req, json_resp(200, json!({"ok": true}))); }
        }
    }
    // Whoever holds the scan's unguessable address may have our copy deleted at once.
    if method == Method::Delete {
        if let Some(id) = path.strip_prefix("/api/jobs/") {
            let gone = {
                let mut all = lock(&jobs);
                if all.get(id).is_some_and(|j| j.status != "running" && j.trial.as_ref().is_none_or(|t| t["state"] != "running")) { all.remove(id) } else { None }
            };
            if let Some(j) = &gone { let _ = std::fs::remove_dir_all(&j.dir); }
            return respond(req, json_resp(if gone.is_some() { 200 } else { 404 }, json!({"deleted": gone.is_some()})));
        }
    }
    if path == "/api/records" {
        return records(req, method, store);
    }
    if method == Method::Get && !path.starts_with("/api/") && !path.starts_with("/static/") {
        let mut r = Response::from_string(MISSING_HTML).with_status_code(404);
        r.add_header(Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap());
        let _ = req.respond(security_headers(r));
        return;
    }
    plain(req, 404, "not found")
}

fn bytes(req: tiny_http::Request, kind: &str, keep: &str, body: &[u8]) {
    let mut r = Response::from_data(body.to_vec());
    for (k, v) in [("Content-Type", kind), ("Cache-Control", keep)] { r.add_header(Header::from_bytes(k.as_bytes(), v.as_bytes()).unwrap()); }
    let _ = req.respond(security_headers(r));
}

/// What to say about an address that isn't a project on GitHub.
fn wrong_link(raw: &str, own: bool) -> &'static str {
    let t = raw.trim().to_lowercase();
    if ["gitlab.", "bitbucket.", "codeberg.", "sourcehut."].iter().any(|h| t.contains(h)) { return if own { "Only GitHub links work here. Download the project from there and choose its folder instead." } else { "Only GitHub links work here. With the app you can use any project that is in a folder on your computer." }; }
    if t.contains("gist.github.com") { return "That is a gist, a single file. Paste the link of a whole project, like https://github.com/owner/project"; }
    if t.contains("github.com") { return "That link isn't the front page of a project. It should look like https://github.com/owner/project"; }
    if own { "Paste a GitHub link, like https://github.com/owner/project, or choose a folder." } else { "That isn't a GitHub link. Open your project on GitHub and copy its address. It looks like https://github.com/owner/project" }
}

fn create(mut req: tiny_http::Request, jobs: &Jobs, recent: &Recent, work: &Path) {
    let lim = limits();
    let mut body = String::new();
    let _ = req.as_reader().take(16 * 1024).read_to_string(&mut body);
    let url = serde_json::from_str::<Value>(&body).ok().and_then(|v| v.get("url").and_then(|u| u.as_str()).map(|s| s.to_string())).unwrap_or_default();
    let spec = match (parse_url(&url), app::here()) {
        (Some(s), _) => s,
        (None, Some(_)) if !url.trim().is_empty() && !url.contains("://") => match app::folder(url.trim().trim_start_matches("folder:")) { Ok(p) => own_folder(p), Err(e) => return respond(req, json_resp(400, json!({"error": e}))) },
        (None, a) => return respond(req, json_resp(400, json!({"error": wrong_link(&url, a.is_some())}))),
    };
    let ip = client_ip(&req);
    {
        let mut rec = lock(recent);
        let now = Instant::now();
        let q = rec.entry(ip).or_default();
        q.retain(|t| now.duration_since(*t) < Duration::from_secs(3600));
        if q.len() >= lim.per_ip_per_hour {
            return respond(req, json_resp(429, json!({"error": "You have scanned as many projects as this website allows in an hour. Wait a little, or use the app: it has no limit."})));
        }
        let running = lock(&jobs).values().filter(|j| j.status == "running").count();
        if running >= lim.max_queue {
            return respond(req, json_resp(503, json!({"error": "The site is busy right now. Try again in a minute."})));
        }
        q.push(now);
    }
    let id = app::secret();
    let dir = work.join(format!("job-{id}"));
    if std::fs::create_dir_all(&dir).is_err() {
        return respond(req, json_resp(500, json!({"error": "workspace error"})));
    }
    let display = spec.display.clone();
    lock(&jobs).insert(id.clone(), Job {
        repo: display.clone(),
        status: "running".into(),
        stage: "queued".into(),
        error: None,
        dir,
        zip: None,
        zip_name: String::new(),
        applied: None,
        result: None,
        updated: Instant::now(),
        repo_name: spec.repo.clone(),
        url: spec.url.clone(),
        sha: String::new(),
        branch: String::new(),
        src: None,
        detection: None,
        leaks: Vec::new(),
        history: Default::default(),
        live: Default::default(),
        page: None,
        folder: spec.folder.clone(),
        kept: None,
        trial: None,
    });
    let jobs2 = jobs.clone();
    let id2 = id.clone();
    let _ = work;
    std::thread::spawn(move || guarded(jobs2.clone(), id2.clone(), move || run_detect(jobs2, id2, spec)));
    respond(req, json_resp(202, json!({"id": id, "repo": display})));
}

fn choose_profile(mut req: tiny_http::Request, jobs: &Jobs, id: &str) {
    let mut body = String::new();
    let _ = req.as_reader().take(1024).read_to_string(&mut body);
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let slug = v["profile"].as_str().unwrap_or("").to_string();
    let host = v["host"].as_str().and_then(crate::stack::Host::from_slug);
    let arch = match crate::profile::Archetype::from_slug(&slug) {
        Some(a) => a,
        None => return respond(req, json_resp(400, json!({"error": "unknown project type"}))),
    };
    // Only a job that is paused waiting for a profile can be advanced, and only once.
    {
        let mut map = lock(&jobs);
        match map.get_mut(id) {
            Some(j) if j.status == "awaiting_profile" && j.src.is_some() => {
                j.status = "running".into();
                j.stage = "map".into();
                j.updated = Instant::now();
            }
            Some(_) => return respond(req, json_resp(409, json!({"error": "this job is not waiting for a project type"}))),
            None => return respond(req, json_resp(404, json!({"error": "no such job"}))),
        }
    }
    let jobs2 = jobs.clone();
    let id2 = id.to_string();
    std::thread::spawn(move || guarded(jobs2.clone(), id2.clone(), move || run_harden(jobs2, id2, arch, host)));
    respond(req, json_resp(202, json!({"id": id, "profile": slug})));
}

static ASKING: AtomicUsize = AtomicUsize::new(0);

/// A question about one finished job. Answered on its own thread: a model can take a minute.
fn ask(mut req: tiny_http::Request, jobs: &Jobs, recent: &Recent, id: &str) {
    let mut body = String::new();
    let _ = req.as_reader().take(64 * 1024).read_to_string(&mut body);
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let question: String = v["question"].as_str().unwrap_or("").trim().chars().take(2000).collect();
    if question.is_empty() {
        return respond(req, json_resp(400, json!({"error": "Type a question first."})));
    }
    let result = match lock(&jobs).get(id).and_then(|j| j.result.clone()) {
        Some(r) => r,
        None => return respond(req, json_resp(404, json!({"error": "This scan has expired. Scan the repository again to keep asking about it."}))),
    };
    let model = assistant::Model::from_env();
    {
        // The second limit covers everyone together, so a shared model can't run up a surprise bill.
        let mut rec = lock(recent);
        let now = Instant::now();
        let limits = [(format!("ask:{}", client_ip(&req)), env_usize("HELPERBOT_ASK_RATE", 60)), ("ask-model-total".to_string(), env_usize("HELPERBOT_AI_HOURLY", 300))];
        for (key, max) in limits.iter().take(if model.is_some() { 2 } else { 1 }) {
            let q = rec.entry(key.clone()).or_default();
            q.retain(|t| now.duration_since(*t) < Duration::from_secs(3600));
            if q.len() >= *max {
                return respond(req, json_resp(429, json!({"error": "The assistant has reached its hourly limit. Try again later."})));
            }
            q.push(now);
        }
    }
    if ASKING.fetch_add(1, Ordering::SeqCst) >= 16 {
        ASKING.fetch_sub(1, Ordering::SeqCst);
        return respond(req, json_resp(503, json!({"error": "The assistant is busy. Try again in a moment."})));
    }
    std::thread::spawn(move || {
        // Mask before anything else touches it: people do paste the key they are asking about.
        let clean = secrets::redact(&question);
        let history = v["history"].as_array().cloned().unwrap_or_default();
        let a = assistant::ask(model.as_ref(), &result, &history, &clean);
        ASKING.fetch_sub(1, Ordering::SeqCst);
        respond(req, json_resp(200, json!({"question": clean, "masked": clean != question, "text": a.text, "words": a.words, "note": a.note})));
    });
}

fn records(mut req: tiny_http::Request, method: Method, store: &Option<Arc<store::Store>>) {
    let store = match store {
        Some(s) => s,
        None => return respond(req, json_resp(404, json!({"error": "This server doesn't store projects."}))),
    };
    let owner = req.headers().iter().find(|h| h.field.equiv("X-Helperbot-Owner")).and_then(|h| store::owner_hash(h.value.as_str()));
    let owner = match owner {
        Some(o) => o,
        None => return respond(req, json_resp(401, json!({"error": "missing owner key"}))),
    };
    let mut body = String::new();
    if method != Method::Get {
        let _ = req.as_reader().take(store::MAX_BODY as u64 + 1).read_to_string(&mut body);
        if body.len() > store::MAX_BODY {
            return respond(req, json_resp(413, json!({"error": "That project is too large to save."})));
        }
    }
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let repo = v["repo"].as_str().unwrap_or("").to_string();
    if method != Method::Get && (repo.is_empty() || repo.len() > 200) {
        return respond(req, json_resp(400, json!({"error": "missing repo"})));
    }
    let done = match method {
        Method::Get => store.all(&owner).map(|r| json!({"records": r})),
        Method::Put => store.put(&owner, &repo, &body).map(|_| json!({"ok": true})),
        Method::Delete => store.remove(&owner, &repo).map(|_| json!({"ok": true})),
        _ => return respond(req, json_resp(405, json!({"error": "method not allowed"}))),
    };
    match done {
        Ok(b) => respond(req, json_resp(200, b)),
        Err(e) => respond(req, json_resp(507, json!({"error": e}))),
    }
}

/// The visitor's own page, for the small window they watch. It is their code, not ours, so it gets no
/// scripts, no network, no forms and no origin, and it opens in a frame on our page and nowhere else.
fn own_page(req: tiny_http::Request, jobs: &Jobs, id: &str) {
    let framed = req.headers().iter().any(|h| h.field.equiv("Sec-Fetch-Dest") && h.value.as_str() == "iframe");
    let file = lock(&jobs).get(id).and_then(|j| j.page.clone()).filter(|_| framed);
    let mut r = match file.and_then(|p| std::fs::read(p).ok()) {
        Some(b) => Response::from_data(b),
        None => return respond(req, json_resp(404, json!({"error": "no page"}))),
    };
    for (k, v) in [
        ("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "SAMEORIGIN"),
        ("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"),
        ("Cross-Origin-Embedder-Policy", "credentialless"), ("Cross-Origin-Resource-Policy", "same-origin"), ("Referrer-Policy", "no-referrer"),
    ] {
        r.add_header(Header::from_bytes(k.as_bytes(), v.as_bytes()).unwrap());
    }
    let _ = req.respond(r);
}

fn status(req: tiny_http::Request, jobs: &Jobs, id: &str, have: &str) {
    let map = lock(&jobs);
    let job = match map.get(id) {
        Some(j) => j,
        None => return respond(req, json_resp(404, json!({"error": "no such job"}))),
    };
    let mut body = json!({
        "id": id, "repo": job.repo, "status": job.status, "stage": job.stage,
        "stages": STAGES.iter().map(|(i, l)| json!({"id": i, "label": l})).collect::<Vec<_>>(),
        "error": job.error,
        "live": job.live.iter().filter(|(k, _)| !have.split(',').any(|h| h == k.as_str())).collect::<HashMap<_, _>>(),
    });
    if let Some(t) = &job.trial { body["trial"] = t.clone(); }
    if job.status == "awaiting_profile" {
        body["detection"] = job.detection.clone().unwrap_or(Value::Null);
    }
    if job.status == "done" {
        body["result"] = job.result.clone().unwrap_or(Value::Null);
        body["download"] = json!(format!("/api/jobs/{id}/download"));
        if job.applied.is_some() { body["download_applied"] = json!(format!("/api/jobs/{id}/download-applied")); }
    }
    respond(req, json_resp(200, body));
}

fn download(req: tiny_http::Request, jobs: &Jobs, id: &str, applied: bool) {
    let (zpath, zname) = {
        let map = lock(&jobs);
        match map.get(id) {
            Some(j) if j.status == "done" && applied && j.applied.is_some() => (j.applied.clone().unwrap(), j.zip_name.replace("-helperbot.zip", "-helperbot-applied.zip")),
            Some(j) if j.status == "done" && !applied && j.zip.is_some() => (j.zip.clone().unwrap(), j.zip_name.clone()),
            _ => return respond(req, json_resp(404, json!({"error": "not ready"}))),
        }
    };
    let data = match std::fs::read(&zpath) {
        Ok(d) => d,
        Err(_) => return respond(req, json_resp(404, json!({"error": "gone"}))),
    };
    let mut resp = Response::from_data(data)
        .with_header(Header::from_bytes(&b"Content-Type"[..], &b"application/zip"[..]).unwrap())
        .with_header(Header::from_bytes(&b"Content-Disposition"[..], format!("attachment; filename=\"{zname}\"").as_bytes()).unwrap());
    resp = security_headers(resp);
    let _ = req.respond(resp);
}

fn respond(req: tiny_http::Request, resp: Response<std::io::Cursor<Vec<u8>>>) {
    let _ = req.respond(security_headers(resp));
}

pub fn serve(addr: &str) -> std::io::Result<()> {
    let work = std::env::var("HELPERBOT_WORKDIR").map(PathBuf::from).unwrap_or_else(|_| std::env::temp_dir().join("helperbot-jobs"));
    std::fs::create_dir_all(&work)?;
    let store = match std::env::var("HELPERBOT_DATA").ok().filter(|d| !d.is_empty()) {
        Some(dir) => Some(Arc::new(store::Store::open(&dir).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, format!("data folder: {e}")))?)),
        None => None,
    };
    let server = Server::http(addr).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("Helper Bot website on http://{addr}  (workdir: {})", work.display());
    run(server, work, store);
    Ok(())
}

/// Answer whatever comes in, for good.
pub fn run(server: Server, work: PathBuf, store: Option<Arc<store::Store>>) {
    let jobs: Jobs = Arc::new(Mutex::new(HashMap::new()));
    let recent: Recent = Arc::new(Mutex::new(HashMap::new()));

    // reaper
    {
        let jobs = jobs.clone();
        let recent = recent.clone();
        let ttl = limits().job_ttl;
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(60));
            // Who was here is forgotten after an hour, not just ignored.
            lock(&recent).retain(|_, q| { q.retain(|t| t.elapsed() < Duration::from_secs(3600)); !q.is_empty() });
            let mut map = lock(&jobs);
            let old: Vec<String> = map.iter().filter(|(_, j)| j.status != "running" && j.updated.elapsed().as_secs() > ttl).map(|(k, _)| k.clone()).collect();
            for k in old {
                if let Some(j) = map.remove(&k) {
                    let _ = std::fs::remove_dir_all(&j.dir);
                }
            }
        });
    }

    let server = Arc::new(server);
    let mut handles = Vec::new();
    let threads = env_usize("HELPERBOT_HTTP_THREADS", 4).max(1);
    for _ in 0..threads {
        let server = server.clone();
        let jobs = jobs.clone();
        let recent = recent.clone();
        let work = work.clone();
        let store = store.clone();
        handles.push(std::thread::spawn(move || {
            for req in server.incoming_requests() {
                handle(req, &jobs, &recent, &work, &store);
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_are_taken_the_way_people_copy_them() {
        for good in ["https://github.com/a/b", "http://www.github.com/a/b/", "github.com/a/b.git", "git@github.com:a/b.git", "https://github.com/a/b/blob/main/x.js#L3", "https://github.com/a/b?tab=readme", " a/b ", "https://github.com/a/b/issues"] {
            let s = parse_url(good).unwrap_or_else(|| panic!("{good}"));
            assert_eq!((s.url.as_str(), s.reff), ("https://github.com/a/b.git", None), "{good}");
        }
        assert_eq!(parse_url("https://github.com/a/b/tree/new/look").unwrap().reff.as_deref(), Some("new/look"));
        for bad in ["", "a", "https://gitlab.com/a/b", "https://github.com/a", "https://evil.com/github.com/a/b", "https://github.com/a/..", "https://github.com/a/b/tree/-x", "https://github.com/a/b/tree/x..y", "https://github.com/features/copilot", "-a/b", "file:///etc/passwd", "a/b --upload-pack=x"] { assert!(parse_url(bad).is_none(), "{bad}"); }
    }

    #[test]
    fn a_crash_is_told_and_the_next_job_still_works() {
        let jobs: Jobs = Default::default();
        let dir = std::env::temp_dir().join(format!("hb-crash-{}", std::process::id()));
        let job = |dir: &Path| Job { repo: "a/b".into(), status: "running".into(), stage: "map".into(), error: None, dir: dir.into(), zip: None, zip_name: String::new(), applied: None, result: None, updated: Instant::now(), repo_name: "b".into(), url: String::new(), sha: String::new(), branch: String::new(), src: None, detection: None, leaks: vec![], history: Default::default(), live: Default::default(), page: None, folder: None, kept: None, trial: None };
        for id in ["one", "two"] { lock(&jobs).insert(id.into(), job(&dir)); }
        let inside = jobs.clone();
        // The worst case: it crashes while holding the list of jobs.
        guarded(jobs.clone(), "one".into(), move || { let _held = lock(&inside); panic!("on purpose"); });
        assert!(lock(&jobs)["one"].status == "error" && lock(&jobs)["one"].error.as_deref().unwrap().contains("went wrong on our side"));
        let inside = jobs.clone();
        guarded(jobs.clone(), "two".into(), move || lock(&inside).get_mut("two").unwrap().status = "done".into());
        assert_eq!(lock(&jobs)["two"].status, "done");
    }
}
