//! Helper Bot website: paste a public GitHub repo link, get a hardened copy back as a zip.
//!
//! One job = clone (shallow, https only, limits) -> map entry points -> harden (adds files only,
//! proves nothing existing changed) -> zip. Jobs live in memory; their files are reaped after a TTL.
use crate::model::Finding;
use crate::util::rx;
use crate::{assistant, harden, live, secrets, store, threats};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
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

/// Changes whenever any part of the page does.
fn version() -> &'static str {
    static V: OnceLock<String> = OnceLock::new();
    V.get_or_init(|| {
        let mut h = Sha256::new();
        for t in [INDEX_HTML, STYLE_CSS, GRAPH_CSS, FAVICON].into_iter().chain(SCRIPTS.iter().map(|s| s.1)) { h.update(t.as_bytes()); }
        for w in WASM { h.update(w.1); }
        h.finalize().iter().take(6).map(|b| format!("{b:02x}")).collect()
    })
}

/// The page names its files by version. Browsers keep those for good, and always ask for the page itself,
/// so a repeat visit loads almost nothing and an update still arrives at once.
fn index() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| rx(r#"((?:src|href)=")(/static/[\w.]+|/favicon\.svg)""#).replace_all(INDEX_HTML, format!("${{1}}${{2}}?v={}\"", version())).replace("<html ", &format!("<html data-version=\"{}\" ", version())))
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
}
type Jobs = Arc<Mutex<HashMap<String, Job>>>;
type Recent = Arc<Mutex<HashMap<String, Vec<Instant>>>>;

#[allow(dead_code)]
struct Spec {
    owner: String,
    repo: String,
    reff: Option<String>,
    url: String,
    display: String,
}

fn parse_url(raw: &str) -> Option<Spec> {
    let mut raw = raw.trim().to_string();
    if raw.starts_with("github.com/") {
        raw = format!("https://{raw}");
    }
    if let Some(rest) = raw.strip_prefix("http://github.com/") {
        raw = format!("https://github.com/{rest}");
    }
    let re = rx(r#"^https://github\.com/(?<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/(?<repo>[A-Za-z0-9._-]{1,100}?)(?:\.git)?/?(?:/tree/(?<ref>[A-Za-z0-9._/-]{1,200}))?/?$"#);
    let caps = re.captures(&raw).ok()??;
    let owner = caps.name("owner")?.as_str().to_string();
    let repo = caps.name("repo")?.as_str().to_string();
    if repo == "." || repo == ".." {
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
    // All of the history if it fits, else the latest part of it, else the files alone.
    let most = env_usize("HELPERBOT_HISTORY", 1_000_000).max(1);
    for depth in [most, 500] {
        if depth <= 1 || depth > most { continue; }
        match clone_at(spec, dest, lim, depth) {
            Err(CloneError::TooBig(_)) => { let _ = std::fs::remove_dir_all(dest); }
            Err(CloneError::Other(e)) => return Err(e),
            Ok(v) => return Ok(v),
        }
    }
    clone_at(spec, dest, lim, 1).map_err(|e| match e { CloneError::TooBig(m) | CloneError::Other(m) => m })
}

enum CloneError { TooBig(String), Other(String) }
impl From<String> for CloneError { fn from(s: String) -> Self { CloneError::Other(s) } }
impl From<&str> for CloneError { fn from(s: &str) -> Self { CloneError::Other(s.into()) } }

fn clone_at(spec: &Spec, dest: &Path, lim: &Limits, depth: usize) -> Result<(String, String), CloneError> {
    use CloneError::TooBig;
    let depth_arg = depth.to_string();
    // The limit is on the project's own files; its history may take as much again.
    let on_disk = lim.max_repo_mb * 1024 * 1024 * if depth > 1 { 2 } else { 1 };
    let mut cmd = Command::new("git");
    cmd.args(["-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "core.hooksPath=/dev/null", "-c", "credential.helper=", "clone", "--depth", &depth_arg, "--single-branch", "--no-tags", "--quiet"]);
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
                    if low.contains("not found") || low.contains("could not read username") || low.contains("authentication") {
                        return Err("That repository couldn't be found. It may be private, or the link may be wrong. Only public repositories are supported.".into());
                    }
                    if low.contains("remote branch") && low.contains("not found") {
                        return Err(format!("The branch '{}' doesn't exist in that repository.", spec.reff.clone().unwrap_or_default()).into());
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
                    return Err(TooBig(format!("The repository took longer than {} seconds to download.", lim.clone_timeout)));
                }
                if dest.is_dir() && du(dest).0 > on_disk {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(TooBig(format!("The repository is larger than {} MB, the limit for this site.", lim.max_repo_mb)));
                }
            }
            Err(e) => return Err(format!("git failed: {e}").into()),
        }
    }
    let (all, all_count) = du(dest);
    let (git, git_count) = du(&dest.join(".git"));
    let (size, count) = (all - git, all_count - git_count);
    if size > lim.max_repo_mb * 1024 * 1024 {
        return Err(format!("The repository is larger than {} MB, the limit for this site.", lim.max_repo_mb).into());
    }
    if count > lim.max_files {
        return Err(format!("The repository has more than {} files, the limit for this site.", lim.max_files).into());
    }
    let sha = git_out(dest, &["rev-parse", "HEAD"]);
    let branch = git_out(dest, &["rev-parse", "--abbrev-ref", "HEAD"]);
    Ok((sha, branch))
}

fn git_out(dir: &Path, args: &[&str]) -> String {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// `changed` replaces the contents of some files on their way into the zip; nothing on disk is edited.
fn make_zip(src: &str, zpath: &Path, top: &str, changed: &std::collections::BTreeMap<String, String>) -> std::io::Result<()> {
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
        "rotate": f.rule.starts_with("SEC-") || f.rule.starts_with("GITLEAKS"), "tried": f.tried,
        "sure": if f.sure == "confirmed" || f.sure == "check" { f.sure.as_str() } else { "likely" }, "why": f.why,
        "route": f.route.iter().take(8).collect::<Vec<_>>(),
    })
}

fn summarise(spec: &Spec, sha: &str, branch: &str, th: &threats::ThreatResult, hr: &harden::HardenResult, zip_bytes: u64) -> Value {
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
    let issues: Vec<Value> = fs.iter().filter(|f| f.status != "fixed" && f.status != "hygiene" && f.status != "aside" && f.status != "cleared").enumerate().map(|(i, f)| {
        let base = format!("{}|{}|{}", f.rule, f.file, f.snippet);
        let k = seen.entry(base.clone()).or_default();
        *k += 1;
        let id: String = Sha256::digest(format!("{base}|{k}").as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
        let mut v = brief(f);
        v["n"] = json!(i + 1);
        v["id"] = json!(id);
        v["weight"] = json!(crate::model::weight(f));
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
        "compare": crate::graph::compare(hr, None),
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
    let (sha, branch) = match clone(&spec, &src, &lim) {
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
    // This is a fresh clone, so any .env in it was committed, whatever .gitignore says.
    secrets::scan_files(&src_str, false, &mut found);
    let history = secrets::scan_history(&src_str, Duration::from_secs(env_usize("HELPERBOT_HISTORY_SECONDS", 1200) as u64), &mut found);
    let leaks = found.finish();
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
    let (base, src, repo_name, url, sha, branch, leaks, history) = {
        let map = lock(&jobs);
        let j = match map.get(&id) {
            Some(j) => j,
            None => return,
        };
        (j.dir.clone(), j.src.clone(), j.repo_name.clone(), j.url.clone(), j.sha.clone(), j.branch.clone(), j.leaks.clone(), j.history.clone())
    };
    let src = match src {
        Some(s) => s,
        None => return fail_job(&jobs, &id, &base, "internal error: the fetched project was lost; please try again.".into()),
    };
    let src_str = src.to_string_lossy().into_owned();
    let spec = Spec { owner: String::new(), repo: repo_name.clone(), reff: None, url: url.clone(), display: lock(&jobs).get(&id).map(|j| j.repo.clone()).unwrap_or_default() };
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
    let zname = format!("{repo_name}-helperbot.zip");
    let zpath = base.join(&zname);
    if let Err(e) = make_zip(&hr.target, &zpath, &format!("{repo_name}-helperbot"), &Default::default()) {
        return fail_job(&jobs, &id, &base, format!("could not package the zip: {e}"));
    }
    let applied = base.join("applied.zip");
    let applied = (!hr.applied.is_empty() && make_zip(&hr.target, &applied, &format!("{repo_name}-helperbot-applied"), &hr.applied).is_ok()).then_some(applied);
    let _ = std::fs::remove_dir_all(base.join("src"));
    let _ = std::fs::remove_dir_all(&out);
    let bytes = std::fs::metadata(&zpath).map(|m| m.len()).unwrap_or(0);
    let mut summary = summarise(&spec, &sha, &branch, &th, &hr, bytes);
    summary["leaks"] = json!(leaks);
    summary["history"] = json!(history);
    if let Some(j) = lock(&jobs).get_mut(&id) {
        j.zip = Some(zpath);
        j.zip_name = zname;
        j.applied = applied;
        j.result = Some(summary);
        j.src = None;
        j.status = "done".into();
        j.updated = Instant::now();
    }
}

fn token() -> String {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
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
        format!("default-src 'self'; script-src 'self' 'wasm-unsafe-eval' blob:; worker-src 'self' blob:; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' blob: {}; frame-ancestors 'none'; base-uri 'none'; form-action 'self'", from.join(" "))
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
        if path == "/api/config" {
            let ai = assistant::Model::from_env().map(|m| m.describe());
            return respond(req, json_resp(200, json!({"ai": ai, "device": device_models(), "storage": if store.is_some() { "server" } else { "browser" }, "google": google_client(), "version": version()})));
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
    }
    // Whoever holds the scan's unguessable address may have our copy deleted at once.
    if method == Method::Delete {
        if let Some(id) = path.strip_prefix("/api/jobs/") {
            let gone = {
                let mut all = lock(&jobs);
                if all.get(id).is_some_and(|j| j.status != "running") { all.remove(id) } else { None }
            };
            if let Some(j) = &gone { let _ = std::fs::remove_dir_all(&j.dir); }
            return respond(req, json_resp(if gone.is_some() { 200 } else { 404 }, json!({"deleted": gone.is_some()})));
        }
    }
    if path == "/api/records" {
        return records(req, method, store);
    }
    let _ = req.respond(security_headers(Response::from_string("not found").with_status_code(404)));
}

fn create(mut req: tiny_http::Request, jobs: &Jobs, recent: &Recent, work: &Path) {
    let lim = limits();
    let mut body = String::new();
    let _ = req.as_reader().take(16 * 1024).read_to_string(&mut body);
    let url = serde_json::from_str::<Value>(&body).ok().and_then(|v| v.get("url").and_then(|u| u.as_str()).map(|s| s.to_string())).unwrap_or_default();
    let spec = match parse_url(&url) {
        Some(s) => s,
        None => return respond(req, json_resp(400, json!({"error": "Paste a GitHub repository link, like https://github.com/owner/repo"}))),
    };
    let ip = client_ip(&req);
    {
        let mut rec = recent.lock().unwrap();
        let now = Instant::now();
        let q = rec.entry(ip).or_default();
        q.retain(|t| now.duration_since(*t) < Duration::from_secs(3600));
        if q.len() >= lim.per_ip_per_hour {
            return respond(req, json_resp(429, json!({"error": "You've reached the limit of repositories per hour. Try again later."})));
        }
        let running = lock(&jobs).values().filter(|j| j.status == "running").count();
        if running >= lim.max_queue {
            return respond(req, json_resp(503, json!({"error": "The site is busy right now. Try again in a minute."})));
        }
        q.push(now);
    }
    let id = token();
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
        let mut rec = recent.lock().unwrap();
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
    let jobs: Jobs = Arc::new(Mutex::new(HashMap::new()));
    let recent: Recent = Arc::new(Mutex::new(HashMap::new()));

    // reaper
    {
        let jobs = jobs.clone();
        let ttl = limits().job_ttl;
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(60));
            let mut map = lock(&jobs);
            let old: Vec<String> = map.iter().filter(|(_, j)| j.status != "running" && j.updated.elapsed().as_secs() > ttl).map(|(k, _)| k.clone()).collect();
            for k in old {
                if let Some(j) = map.remove(&k) {
                    let _ = std::fs::remove_dir_all(&j.dir);
                }
            }
        });
    }

    let server = Arc::new(Server::http(addr).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?);
    println!("Helper Bot website on http://{addr}  (workdir: {})", work.display());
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crash_is_told_and_the_next_job_still_works() {
        let jobs: Jobs = Default::default();
        let dir = std::env::temp_dir().join(format!("hb-crash-{}", std::process::id()));
        let job = |dir: &Path| Job { repo: "a/b".into(), status: "running".into(), stage: "map".into(), error: None, dir: dir.into(), zip: None, zip_name: String::new(), applied: None, result: None, updated: Instant::now(), repo_name: "b".into(), url: String::new(), sha: String::new(), branch: String::new(), src: None, detection: None, leaks: vec![], history: Default::default(), live: Default::default(), page: None };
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
