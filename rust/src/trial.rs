//! The real thing, on the owner's own computer: `helperbot harden <project> --apply --test`.
//! Two copies of the project are made, one as it was and one repaired. The project's own tests run in both, and
//! the app is started in both and asked for the same pages. Whatever worked before has to work after. This runs
//! the project's code, so the website never does it; only the owner can ask for it, for their own project.
use crate::harden::HardenResult;
use crate::util::{basename, dirname, extension, rx};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Outcome { pub passed: usize, pub failed: usize, pub ok: bool, #[serde(skip)] pub failing: BTreeSet<String>, #[serde(skip)] pub tail: String }

/// One way this project tests itself.
#[derive(Clone, Debug, Serialize)]
pub struct Suite { pub name: String, pub before: Outcome, pub after: Outcome }

/// One page or endpoint, asked for in both copies.
#[derive(Clone, Debug, Serialize)]
pub struct Page {
    pub path: String,
    pub status: (u16, u16),
    /// Bytes that went over the wire, before and after.
    pub bytes: (usize, usize),
    /// How long the server took, in milliseconds: the middle one of several tries.
    pub ms: (f64, f64),
    /// Not the same as before, but on purpose: an admin page that is locked now.
    pub locked: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Trial {
    pub suites: Vec<Suite>,
    pub pages: Vec<Page>,
    /// How many of the browser's protection headers the app sends, out of six.
    pub headers: Option<(usize, usize)>,
    /// What couldn't be tried, and why.
    pub notes: Vec<String>,
    pub rounds: usize,
}

/// Something that worked before and doesn't now.
#[derive(Clone, Debug)]
pub struct Broken { pub why: String, suite: Option<usize>, test: Option<String>, path: Option<String> }

fn seconds() -> u64 { std::env::var("HELPERBOT_TEST_SECONDS").ok().and_then(|v| v.parse().ok()).unwrap_or(900) }

/* ---- running things ---- */

fn kill(mut c: Child) {
    let id = c.id().to_string();
    if cfg!(windows) { let _ = Command::new("taskkill").args(["/T", "/F", "/PID", &id]).stdout(Stdio::null()).stderr(Stdio::null()).status(); }
    else { for s in ["-TERM", "-KILL"] { let _ = Command::new("kill").args([s, "--", &format!("-{id}")]).stdout(Stdio::null()).stderr(Stdio::null()).status(); if s == "-TERM" { std::thread::sleep(Duration::from_millis(300)); } } }
    let _ = c.kill();
    let _ = c.wait();
}

fn command(dir: &Path, line: &[String], env: &BTreeMap<String, String>) -> Command {
    let mut c = if cfg!(windows) { let mut c = Command::new("cmd"); c.arg("/C").arg(&line[0]); c } else { Command::new(&line[0]) };
    c.args(&line[1..]).current_dir(dir).envs(env).env("CI", "1").env("PYTHONDONTWRITEBYTECODE", "1").env("PYTHONUNBUFFERED", "1").env("NO_COLOR", "1").env("FORCE_COLOR", "0").stdin(Stdio::null());
    #[cfg(unix)]
    { use std::os::unix::process::CommandExt; c.process_group(0); }
    c
}

/// Run a command to its end, or until the time is up. Its output goes to a file, so nothing can block on it.
fn run(dir: &Path, line: &[String], env: &BTreeMap<String, String>, limit: Duration) -> Option<(bool, String)> {
    let log = std::env::temp_dir().join(format!("helperbot-{}-{}.log", std::process::id(), Instant::now().elapsed().as_nanos() + rand()));
    let file = std::fs::File::create(&log).ok()?;
    let mut child = command(dir, line, env).stdout(file.try_clone().ok()?).stderr(file).spawn().ok()?;
    let until = Instant::now() + limit;
    let ended = loop {
        match child.try_wait() { Ok(Some(s)) => break Some(s.success()), Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(40)), _ => break None }
    };
    if ended.is_none() { kill(child); }
    let text = std::fs::read(&log).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let _ = std::fs::remove_file(&log);
    Some((ended.unwrap_or(false), if ended.is_none() { format!("{text}\n(stopped: it took too long)") } else { text }))
}

fn rand() -> u128 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0) }

fn have(dir: &Path, line: &[&str]) -> bool { run(dir, &line.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &BTreeMap::new(), Duration::from_secs(30)).is_some_and(|r| r.0) }

/* ---- the project's own tests ---- */

/// Read how it went from what the test program printed.
pub fn read_outcome(ok: bool, text: &str) -> Outcome {
    let clean = rx(r"\x1b\[[0-9;]*m").replace_all(text, "").into_owned();
    let last = |p: &str| rx(p).captures_iter(&clean).flatten().last().and_then(|c| c.get(1).and_then(|m| m.as_str().parse::<usize>().ok()));
    // One command can run several test programs, so what each of them says is added up.
    let (mut passed, mut failed) = (0, 0);
    let mut add = |p: usize, f: usize| { passed += p; failed += f; };
    if let Some(p) = last(r"(?m)^(?:#|ℹ) pass (\d+)") { add(p, last(r"(?m)^(?:#|ℹ) fail (\d+)").unwrap_or(0)); }
    if rx(r"(?m)^\s*Tests:?\s+.*\d+ (?:passed|failed)").is_match(&clean).unwrap_or(false) { add(last(r"(?m)^\s*Tests:?\s.*?(\d+) passed").unwrap_or(0), last(r"(?m)^\s*Tests:?\s.*?(\d+) failed").unwrap_or(0)); }
    if let Some(p) = last(r"(?m)^\s*(\d+) passing\b") { add(p, last(r"(?m)^\s*(\d+) failing\b").unwrap_or(0)); }
    if let Some(n) = last(r"(?m)^Ran (\d+) tests?\b") { let f = last(r"failures=(\d+)").unwrap_or(0) + last(r"errors=(\d+)").unwrap_or(0); add(n.saturating_sub(f), f); }
    // pytest ends with one line that has everything on it.
    if let Some(l) = clean.lines().rev().find(|l| rx(r"\b\d+ (?:passed|failed|errors?)\b.*\bin [\d.]+s").is_match(l).unwrap_or(false)) { let n = |p: &str| rx(p).captures(l).ok().flatten().and_then(|c| c[1].parse::<usize>().ok()).unwrap_or(0); add(n(r"(\d+) passed\b"), n(r"(\d+) failed\b") + n(r"(\d+) errors?\b")); }
    let failing = rx(r"(?m)^(?:FAILED|ERROR) (\S+::\S+)|^(?:FAIL|ERROR): (.+)$|^\s*not ok \d+ - (.+)$|^\s*[✖✕×] (.+?)(?: \(?[\d.]+ ?ms\)?)?$").captures_iter(&clean).flatten()
        .filter_map(|c| (1..=4).find_map(|i| c.get(i)).map(|m| m.as_str().trim().to_string())).filter(|n| n != "failing tests:").collect();
    let lines: Vec<&str> = clean.lines().filter(|l| !l.trim().is_empty()).collect();
    Outcome { passed, failed, ok, failing, tail: lines[lines.len().saturating_sub(12)..].join("\n") }
}

struct Plan { name: String, dir: String, line: Vec<String> }

fn python(root: &Path) -> String {
    for v in [".venv", "venv", "env"] { for b in ["bin/python", "Scripts/python.exe"] { let p = root.join(v).join(b); if p.exists() { return p.to_string_lossy().into_owned(); } } }
    if have(root, &["python3", "--version"]) { "python3".into() } else { "python".into() }
}

fn suites(root: &Path, files: &[String], notes: &mut Vec<String>) -> Vec<Plan> {
    let mut out = Vec::new();
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let inside = |f: &str| !f.split('/').any(|p| ["node_modules", "vendor", "examples", "example", "fixtures"].contains(&p));
    let mut node_dirs: Vec<String> = Vec::new();
    let mut runs_python = false;
    for f in files.iter().filter(|f| basename(f) == "package.json" && inside(f)) {
        let dir = dirname(f).to_string();
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&crate::scan::read_text(&root.to_string_lossy(), f)) else { continue };
        if v["scripts"]["test"].as_str().is_none_or(|t| t.contains("no test specified")) { continue; }
        let needs = ["dependencies", "devDependencies"].iter().any(|k| v[k].as_object().is_some_and(|o| !o.is_empty()));
        // `npm test` often runs the Python tests as well; once is enough.
        let all: String = v["scripts"].as_object().into_iter().flatten().filter_map(|(k, x)| k.starts_with("test").then(|| x.as_str().unwrap_or("")).map(String::from)).collect::<Vec<_>>().join(" ");
        if dir.is_empty() && rx(r"\b(?:pytest|unittest)\b").is_match(&all).unwrap_or(false) && !(needs && !root.join("node_modules").exists()) { runs_python = true; }
        node_dirs.push(dir.clone());
        if needs && !root.join(&dir).join("node_modules").exists() { notes.push(format!("The tests in `{f}` need their packages. Run `npm install` there first, then try again.")); continue; }
        out.push(Plan { name: format!("npm test{}", if dir.is_empty() { String::new() } else { format!(" ({dir})") }), dir, line: s(&["npm", "test", "--silent"]) });
    }
    // Test files for Node's own runner, in a project that doesn't say how to run them.
    let mut by_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for f in files.iter().filter(|f| inside(f) && rx(r"\.(?:test|spec)\.(?:c|m)?js$").is_match(f).unwrap_or(false)) {
        if node_dirs.iter().any(|d| d.is_empty() || f.starts_with(&format!("{d}/"))) || !crate::scan::read_text(&root.to_string_lossy(), f).contains("node:test") { continue; }
        // Run from the folder above "tests", where the paths in them usually start.
        let at = f.split('/').position(|p| ["test", "tests", "__tests__", "spec"].contains(&p));
        let dir = at.map(|i| f.split('/').take(i).collect::<Vec<_>>().join("/")).unwrap_or_else(|| dirname(f).to_string());
        by_dir.entry(dir.clone()).or_default().push(if dir.is_empty() { f.clone() } else { f[dir.len() + 1..].to_string() });
    }
    for (dir, fs) in by_dir { let mut line = s(&["node", "--test"]); line.extend(fs); out.push(Plan { name: format!("node --test{}", if dir.is_empty() { String::new() } else { format!(" ({dir})") }), dir, line }); }
    let py: Vec<&String> = files.iter().filter(|f| inside(f) && rx(r"(?:^|/)(?:test_[^/]*|[^/]*_test)\.py$").is_match(f).unwrap_or(false)).collect();
    if !py.is_empty() && !runs_python {
        // One run for each folder that holds a "tests" folder, or the files themselves.
        let mut dirs: BTreeSet<String> = py.iter().map(|f| { let p: Vec<&str> = f.split('/').collect(); match p.iter().position(|x| ["test", "tests"].contains(x)) { Some(i) => p[..i].join("/"), None => dirname(f).to_string() } }).collect();
        let all: Vec<String> = dirs.iter().cloned().collect();
        dirs.retain(|d| !all.iter().any(|o| o != d && (o.is_empty() || d.starts_with(&format!("{o}/")))));
        let exe = python(root);
        let pytest = have(root, &[&exe, "-c", "import pytest"]);
        for dir in dirs {
            let sub = if dir.is_empty() { "tests".to_string() } else { format!("{dir}/tests") };
            let line = if pytest { s(&[&exe, "-m", "pytest", "-q", "-p", "no:cacheprovider"]) } else if root.join(&sub).is_dir() { s(&[&exe, "-m", "unittest", "discover", "-s", "tests"]) } else { s(&[&exe, "-m", "unittest", "discover"]) };
            out.push(Plan { name: format!("{}{}", if pytest { "pytest" } else { "unittest" }, if dir.is_empty() { String::new() } else { format!(" ({dir})") }), dir, line });
        }
    }
    if out.is_empty() && notes.is_empty() { notes.push("The project has no tests of its own that Helper Bot can run (it knows npm test, node --test, pytest and unittest).".into()); }
    out
}

/* ---- the app itself ---- */

struct Reply { status: u16, headers: HashMap<String, String>, wire: usize, body: Vec<u8>, ms: f64 }

fn get(port: u16, path: &str) -> Option<Reply> {
    let start = Instant::now();
    let mut s = TcpStream::connect_timeout(&format!("127.0.0.1:{port}").parse().ok()?, Duration::from_secs(5)).or_else(|_| TcpStream::connect(("localhost", port))).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
    write!(s, "GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nAccept: */*\r\nAccept-Encoding: gzip\r\nUser-Agent: helperbot-test\r\nConnection: close\r\n\r\n").ok()?;
    let mut all = Vec::new();
    let mut chunk = [0u8; 65536];
    loop { match s.read(&mut chunk) { Ok(0) => break, Ok(n) => { all.extend_from_slice(&chunk[..n]); if all.len() > 60_000_000 { break; } } Err(_) => break } }
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    let cut = all.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&all[..cut]).into_owned();
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    let headers: HashMap<String, String> = head.lines().skip(1).filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string())).collect();
    let mut body = all[cut + 4..].to_vec();
    let wire = all.len();
    if headers.get("transfer-encoding").is_some_and(|t| t.contains("chunked")) {
        let (mut out, mut i) = (Vec::new(), 0);
        while let Some(e) = body[i..].windows(2).position(|w| w == b"\r\n") {
            let n = usize::from_str_radix(String::from_utf8_lossy(&body[i..i + e]).split(';').next().unwrap_or("0").trim(), 16).unwrap_or(0);
            if n == 0 || i + e + 2 + n > body.len() { break; }
            out.extend_from_slice(&body[i + e + 2..i + e + 2 + n]);
            i = (i + e + 2 + n + 2).min(body.len());
        }
        body = out;
    }
    if headers.get("content-encoding").is_some_and(|e| e == "gzip") { let mut out = Vec::new(); if flate2::read::GzDecoder::new(&body[..]).read_to_end(&mut out).is_ok() { body = out; } }
    Some(Reply { status, headers, wire, body, ms })
}

fn open(port: u16) -> bool { TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_millis(300)).is_ok() || TcpStream::connect_timeout(&(std::net::Ipv6Addr::LOCALHOST, port).into(), Duration::from_millis(300)).is_ok() }

struct Start { dir: String, line: Vec<String>, ports: Vec<u16>, paths: Vec<String> }

/// How this app is started, and what to ask it for.
fn starting(root: &Path, files: &[String], notes: &mut Vec<String>) -> Option<Start> {
    let texts: HashMap<String, String> = files.iter().map(|f| (f.clone(), crate::scan::read_text(&root.to_string_lossy(), f))).collect();
    let app = crate::harden::detect_app(&texts);
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let free = TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok()?.port();
    let mut ports: Vec<u16> = vec![free];
    ports.extend(app.ports.iter().filter_map(|p| u16::try_from(*p).ok()));
    ports.extend([3000, 5000, 8000, 8080, 4000]);
    let (dir, line) = if let Some((f, _, _)) = &app.express {
        if [".ts", ".tsx"].contains(&extension(f).as_str()) { notes.push("The app is written in TypeScript, so it has to be built before it can start. Helper Bot didn't start it.".into()); return None; }
        // The folder with the package.json that this file belongs to.
        let mut dir = dirname(f).to_string();
        while !dir.is_empty() && !texts.contains_key(&format!("{dir}/package.json")) { dir = dirname(&dir).to_string(); }
        if !root.join(&dir).join("node_modules").exists() { notes.push(format!("The app needs its packages. Run `npm install`{} first, then try again.", if dir.is_empty() { String::new() } else { format!(" in `{dir}`") })); return None; }
        let pkg: serde_json::Value = texts.get(&if dir.is_empty() { "package.json".to_string() } else { format!("{dir}/package.json") }).and_then(|t| serde_json::from_str(t).ok()).unwrap_or_default();
        let here = |p: &str| if dir.is_empty() { p.to_string() } else { p.strip_prefix(&format!("{dir}/")).unwrap_or(p).to_string() };
        let line = if pkg["scripts"]["start"].is_string() { s(&["npm", "start", "--silent"]) } else {
            let main = if texts[f].contains(".listen(") { here(f) } else { pkg["main"].as_str().map(String::from).unwrap_or_else(|| here(f)) };
            vec!["node".into(), main]
        };
        (dir, line)
    } else if let Some((f, _, var)) = app.flask.as_ref().or(app.fastapi.as_ref()) {
        let exe = python(root);
        let (dir, name) = (dirname(f).to_string(), basename(f).to_string());
        let own = rx(r#"(?m)^if __name__\s*==.*:\s*(?:\n\s+.*)*?\.run\("#).is_match(&texts[f]).unwrap_or(false);
        if own && !root.join(&dir).join("__init__.py").exists() { (dir, vec![exe, name]) }
        else {
            // A package is started from the folder above it.
            let (mut up, mut module) = (dir.clone(), name.trim_end_matches(".py").to_string());
            while !up.is_empty() && root.join(&up).join("__init__.py").exists() { module = format!("{}.{module}", basename(&up)); up = dirname(&up).to_string(); }
            let p = free.to_string();
            if app.flask.is_some() { (up, s(&[&exe, "-m", "flask", "--app", &format!("{module}:{var}"), "run", "--port", &p])) } else { (up, s(&[&exe, "-m", "uvicorn", &format!("{module}:{var}"), "--port", &p])) }
        }
    } else if let Some((f, _, _)) = &app.pyserver { (dirname(f).to_string(), vec![python(root), basename(f).to_string()]) }
    else { return None };
    // Addresses that only read, and need nothing filled in.
    let danger = rx(r"(?i)logout|signout|delete|remove|reset|shutdown|clear|drop|destroy|purge|restart|exit|unsubscribe");
    let mut paths: Vec<String> = vec!["/".into()];
    let scope = crate::scope::Scope::of(files);
    for e in crate::threats::find_entry_points(files, &texts) {
        if scope.aside(&e.file) || !e.method.split(',').any(|m| m.trim() == "GET") || !e.path.starts_with('/') || e.path.contains([':', '<', '{', '*', '(', ' ']) || danger.is_match(&e.path).unwrap_or(true) { continue; }
        if !paths.contains(&e.path) { paths.push(e.path); }
    }
    paths.truncate(20);
    Some(Start { dir, line, ports, paths })
}

/// Start the app in this copy and ask for everything. None if it never answered.
fn visit(root: &Path, st: &Start, env: &BTreeMap<String, String>, times: usize) -> Result<Vec<(String, Reply, bool, f64)>, String> {
    let busy: Vec<u16> = st.ports.iter().copied().filter(|p| open(*p)).collect();
    let ports: Vec<u16> = st.ports.iter().copied().filter(|p| !busy.contains(p)).collect();
    let mut env = env.clone();
    for k in ["PORT", "FLASK_RUN_PORT"] { env.insert(k.into(), st.ports[0].to_string()); }
    env.entry("HOST".into()).or_insert_with(|| "127.0.0.1".into());
    let log = std::env::temp_dir().join(format!("helperbot-app-{}-{}.log", std::process::id(), rand()));
    let file = std::fs::File::create(&log).map_err(|e| e.to_string())?;
    let mut child = command(&root.join(&st.dir), &st.line, &env).stdout(file.try_clone().map_err(|e| e.to_string())?).stderr(file).spawn().map_err(|e| format!("`{}` could not be run: {e}", st.line.join(" ")))?;
    let said = |log: &Path| { let t = std::fs::read(log).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default(); let _ = std::fs::remove_file(log); let l: Vec<&str> = t.lines().filter(|l| !l.trim().is_empty()).collect(); l[l.len().saturating_sub(6)..].join(" | ").chars().take(400).collect::<String>() };
    let until = Instant::now() + Duration::from_secs(60);
    let port = loop {
        if let Some(p) = ports.iter().find(|p| open(**p)) { break *p; }
        // Most apps say where they are.
        let text = std::fs::read(&log).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        let told = rx(r"(?i)(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::\]|\[::1\]|\bport)\D{0,4}(\d{2,5})\b").captures_iter(&text).flatten().filter_map(|c| c[1].parse::<u16>().ok()).find(|p| !busy.contains(p) && open(*p));
        if let Some(p) = told { break p; }
        if child.try_wait().ok().flatten().is_some() { return Err(format!("it stopped while starting: {}", said(&log))); }
        if Instant::now() > until { kill(child); return Err(format!("it didn't open a port within a minute: {}", said(&log))); }
        std::thread::sleep(Duration::from_millis(100));
    };
    std::thread::sleep(Duration::from_millis(300));
    let mut paths = st.paths.clone();
    // The scripts and styles of the front page belong to it.
    if let Some(r) = get(port, "/") { let t = String::from_utf8_lossy(&r.body).into_owned(); for c in rx(r#"(?is)<(?:script\b[^>]*?\bsrc|link\b[^>]*?\bhref)\s*=\s*["'](/?[^"':{}]+\.(?:js|css|mjs|svg)(?:\?[^"']*)?)["']"#).captures_iter(&t).flatten().take(12) { let p = format!("/{}", c[1].trim_start_matches(['.', '/'])); if !paths.contains(&p) { paths.push(p); } } }
    let mut out = Vec::new();
    for p in paths {
        let (Some(a), Some(b)) = (get(port, &p), get(port, &p)) else { out.push((p, Reply { status: 0, headers: HashMap::new(), wire: 0, body: vec![], ms: 0.0 }, false, 0.0)); continue };
        // An answer that changes by itself (a time, a random number) can only be compared by its kind.
        let steady = a.body == b.body;
        let mut ms: Vec<f64> = (0..times).filter_map(|_| get(port, &p).map(|r| r.ms)).chain([b.ms]).collect();
        ms.sort_by(f64::total_cmp);
        let mid = ms[ms.len() / 2];
        out.push((p, b, steady, mid));
    }
    kill(child);
    let _ = std::fs::remove_file(&log);
    Ok(out)
}

const PROTECTION: [&str; 6] = ["content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy"];

fn count(n: usize, one: &str, more: &str) -> String { format!("{n} {}", if n == 1 { one } else { more }) }

/// The same story for the report.
pub fn to_markdown(t: &Trial) -> String {
    let odd = t.notes.iter().any(|n| n.starts_with("Still different"));
    let mut m = format!("\n## Your own tests and your app, before and after\n\nThis ran your code, in two copies in a temporary folder: one as it was, one repaired. It took {}{}.\n", count(t.rounds, "round", "rounds"), if odd { ", and something is still different (see below)" } else { "; in the last one nothing was broken" });
    if !t.suites.is_empty() { m += "\n| Tests | Before | After |\n| --- | --- | --- |\n"; for s in &t.suites { m += &format!("| `{}` | {} passed, {} failed | {} passed, {} failed |\n", s.name, s.before.passed, s.before.failed, s.after.passed, s.after.failed); } }
    if !t.pages.is_empty() { m += "\n| Address | Before | After |\n| --- | --- | --- |\n"; for p in &t.pages { m += &format!("| `{}` | {}, {} bytes, {} ms | {}, {} bytes, {} ms{} |\n", p.path, p.status.0, p.bytes.0, p.ms.0, p.status.1, p.bytes.1, p.ms.1, if p.locked { " (locked now, on purpose)" } else { "" }); } }
    if let Some((a, b)) = t.headers { m += &format!("\nProtection headers your app sends: {a} of 6 before, {b} of 6 after.\n"); }
    if !t.notes.is_empty() { m += "\n"; for n in &t.notes { m += &format!("- {n}\n"); } }
    m
}

/* ---- two copies, side by side ---- */

pub struct Lab { root: PathBuf, project: PathBuf, files: Vec<String> }

impl Drop for Lab { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.root); } }

impl Lab {
    pub fn new(project: &str) -> std::io::Result<Lab> {
        let project = std::fs::canonicalize(project)?;
        let root = std::env::temp_dir().join(format!("helperbot-test-{}-{}", std::process::id(), rand()));
        let lab = Lab { files: crate::scan::iter_files(&project.to_string_lossy()), root, project };
        lab.copy(&lab.project, "before")?;
        Ok(lab)
    }
    /// Installed packages are borrowed, not copied: they are big, and the tests only read them.
    fn copy(&self, from: &Path, name: &str) -> std::io::Result<PathBuf> {
        let to = self.root.join(name);
        let _ = std::fs::remove_dir_all(&to);
        crate::harden::copy_tree(&from.to_string_lossy(), &to.to_string_lossy())?;
        for e in walkdir::WalkDir::new(&self.project).max_depth(5).into_iter().filter_entry(|e| e.depth() == 0 || e.path().parent().is_some_and(|p| !["node_modules", "venv", ".venv", "env"].contains(&basename(&p.to_string_lossy()))) && e.file_name() != ".git").flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if e.path() == self.project || !["node_modules", "venv", ".venv"].contains(&n.as_str()) || !e.path().is_dir() { continue; }
            let Ok(rel) = e.path().strip_prefix(&self.project) else { continue };
            let at = to.join(rel);
            if at.exists() { continue; }
            if let Some(p) = at.parent() { std::fs::create_dir_all(p)?; }
            #[cfg(unix)]
            std::os::unix::fs::symlink(e.path(), &at)?;
            #[cfg(windows)]
            { let _ = std::os::windows::fs::symlink_dir(e.path(), &at); }
        }
        Ok(to)
    }

    /// The repaired copy. `skip` leaves some repairs out, to find a culprit.
    fn repaired(&self, r: &HardenResult, skip: &BTreeSet<String>) -> std::io::Result<PathBuf> {
        let to = self.copy(Path::new(&r.target), "after")?;
        for (f, t) in &r.applied {
            let old = crate::scan::read_text(&self.project.to_string_lossy(), f);
            std::fs::write(to.join(f), skip.iter().fold(t.clone(), |t, id| without(&t, &old, id, r, f)))?;
        }
        Ok(to)
    }

    /// Moved keys get the value they had, so the repaired copy has what it needs.
    fn settings(r: &HardenResult) -> BTreeMap<String, String> {
        let mut env: BTreeMap<String, String> = r.lines.iter().flat_map(|l| crate::verify::moved(&l.before, &l.after)).filter(|(_, v)| !v.contains(['(', '{', '\n'])).collect();
        for n in &r.settings { env.entry(n.clone()).or_insert_with(|| if n == "ALLOWED_ORIGINS" { "*".into() } else { "helperbot-test-value".into() }); }
        env
    }

    /// Everything, in both copies.
    pub fn compare(&self, r: &HardenResult, say: &dyn Fn(&str)) -> (Trial, Vec<Broken>) {
        let mut t = Trial::default();
        let mut broken = Vec::new();
        let before = self.root.join("before");
        let Ok(after) = self.repaired(r, &BTreeSet::new()) else { t.notes.push("There was no room to make a copy to test in.".into()); return (t, broken) };
        let (none, env, limit) = (BTreeMap::new(), Self::settings(r), Duration::from_secs(seconds()));
        for (i, p) in suites(&before, &self.files, &mut t.notes).into_iter().enumerate() {
            say(&format!("Running your tests in both copies: {}", p.name));
            let go = |root: &Path, env: &BTreeMap<String, String>| run(&root.join(&p.dir), &p.line, env, limit).map(|(ok, text)| read_outcome(ok, &text)).unwrap_or_default();
            let mut a = go(&before, &none);
            if a.passed == 0 && !a.ok { t.notes.push(format!("`{}` doesn't work in your project as it is, so it can't tell us anything. It ended with: {}", p.name, why(&a.tail))); continue; }
            let mut b = go(&after, &env);
            // A test that fails now and then isn't the repair's fault, so look twice before saying so.
            if !worse(&a, &b).is_empty() { let (a2, b2) = (go(&before, &none), go(&after, &env)); if worse(&a2, &b2).is_empty() || worse(&a, &b2).is_empty() { (a, b) = (a2, b2); } }
            for (why, test) in worse(&a, &b) { broken.push(Broken { why, suite: Some(i), test, path: None }); }
            t.suites.push(Suite { name: p.name.clone(), before: a, after: b });
        }
        if let Some(st) = starting(&before, &self.files, &mut t.notes) {
            say("Starting your app in both copies and asking for the same pages");
            match visit(&before, &st, &none, 9) {
                Err(e) => t.notes.push(format!("Your app didn't start here even without the repairs, so its pages weren't compared: {e}")),
                Ok(a) if a.iter().all(|x| x.1.status == 0) => t.notes.push("Your app started but didn't answer, so its pages weren't compared.".into()),
                Ok(a) => match visit(&after, &st, &env, 9) {
                    Err(e) => broken.push(Broken { why: format!("your app no longer started with it: {e}"), suite: None, test: None, path: Some("/".into()) }),
                    Ok(b) => {
                        t.headers = a.first().zip(b.first()).map(|(x, y)| { let n = |r: &Reply| PROTECTION.iter().filter(|h| r.headers.contains_key(**h)).count(); (n(&x.1), n(&y.1)) });
                        for (x, y) in a.iter().filter_map(|x| b.iter().find(|y| y.0 == x.0).map(|y| (x, y))) {
                            let locked = [401, 403].contains(&y.1.status) && x.1.status == 200 && r.lines.iter().any(|l| l.fixer == "admin_guard" && l.before.contains(&format!("{}", x.0.trim_end_matches('/'))));
                            if let Some(w) = differs(x, y).filter(|_| !locked) { broken.push(Broken { why: w, suite: None, test: None, path: Some(x.0.clone()) }); }
                            if x.1.status != 0 { t.pages.push(Page { path: x.0.clone(), status: (x.1.status, y.1.status), bytes: (x.1.wire, y.1.wire), ms: ((x.3 * 10.0).round() / 10.0, (y.3 * 10.0).round() / 10.0), locked }); }
                        }
                    }
                },
            }
        }
        (t, broken)
    }

    /// Which repair did it? Leave out one at a time and see when it works again.
    pub fn blame(&self, r: &HardenResult, broken: &[Broken], say: &dyn Fn(&str)) -> BTreeMap<String, String> {
        let mut out: BTreeMap<String, String> = BTreeMap::new();
        let mut all: Vec<String> = r.connected.iter().map(|c| format!("+{c}")).collect();
        all.extend(r.lines.iter().map(|l| l.id.clone()));
        let before = self.root.join("before");
        let (none, env) = (BTreeMap::new(), Self::settings(r));
        let mut quiet = Vec::new();
        let plans = suites(&before, &self.files, &mut quiet);
        let st = starting(&before, &self.files, &mut quiet);
        for x in broken.iter().take(8) {
            let works = |skip: &BTreeSet<String>| -> bool {
                let Ok(root) = self.repaired(r, skip) else { return false };
                if let Some(p) = x.suite.and_then(|i| plans.get(i)) {
                    let go = |root: &Path, env: &BTreeMap<String, String>| run(&root.join(&p.dir), &p.line, env, Duration::from_secs(seconds())).map(|(ok, text)| read_outcome(ok, &text)).unwrap_or_default();
                    let after = go(&root, &env);
                    // Another test may still fail for another reason; this is about one of them.
                    return match &x.test { Some(t) => after.passed > 0 && !after.failing.contains(t), None => worse(&go(&before, &none), &after).is_empty() };
                }
                let (Some(st), Some(path)) = (&st, &x.path) else { return false };
                let one = Start { dir: st.dir.clone(), line: st.line.clone(), ports: st.ports.clone(), paths: vec![path.clone()] };
                let (Ok(a), Ok(b)) = (visit(&before, &one, &none, 1), visit(&root, &one, &env, 1)) else { return false };
                a.first().zip(b.first()).is_some_and(|(a, b)| differs(a, b).is_none())
            };
            let known: BTreeSet<String> = out.keys().cloned().collect();
            if !known.is_empty() && works(&known) { continue; }
            say(&format!("Something stopped working ({}). Looking for the repair that did it", x.why));
            let with = |id: &String| known.iter().cloned().chain([id.clone()]).collect::<BTreeSet<_>>();
            if let Some(id) = all.iter().filter(|a| !known.contains(*a)).take(24).find(|id| works(&with(id))) { out.insert(id.clone(), x.why.clone()); continue; }
            // More than one at the same time. Start from nothing and put them back one by one, as long as it works.
            let mut left: BTreeSet<String> = all.iter().cloned().collect();
            if !works(&left) { continue; }
            for id in &all { if known.contains(id) { continue; } left.remove(id); if !works(&left) { left.insert(id.clone()); } }
            for id in left { out.entry(id).or_insert_with(|| x.why.clone()); }
        }
        out
    }
}

/// The text of a repaired file with one repair left out again.
fn without(new: &str, old: &str, id: &str, r: &HardenResult, file: &str) -> String {
    if let Some(l) = r.lines.iter().find(|l| l.id == id && l.file == file) { return new.replacen(&l.after, &l.before, 1); }
    let Some(path) = id.strip_prefix('+') else { return new.to_string() };
    let Some(a) = r.added.iter().find(|a| a.path == path) else { return new.to_string() };
    if a.wire.iter().any(|w| w.0 == file && matches!(w.1, crate::harden::Place::Whole)) { return old.to_string(); }
    let stem = basename(path).rsplit_once('.').map(|x| x.0).unwrap_or(path);
    let name = if stem.starts_with("helperbot.security") { "helperbot" } else if stem.starts_with("helperbot-dos") { "dosProtect" } else if stem.starts_with("helperbot-speed") { "speed" } else { "harden" };
    // Our lines carry a mark or the file's name; everything else is theirs.
    new.lines().filter(|l| {
        let t = l.trim();
        !(t.contains("added by Helper Bot") && (t.contains(&format!("{stem}.")) || t.starts_with(&format!("{name}("))) || t.starts_with(&format!("from {stem} import")) || t.starts_with(&format!("from .{stem} import")) || (name == "harden" && (t == "@harden" || t.starts_with("harden(")) && !old.contains(t)))
    }).collect::<Vec<_>>().join("\n") + if new.ends_with('\n') { "\n" } else { "" }
}

/// The line that says what went wrong, not the timings under it.
fn why(tail: &str) -> String { let bad = rx(r"(?i)error|cannot|can't|not found|no module|missing"); tail.lines().find(|l| bad.is_match(l).unwrap_or(false)).or_else(|| tail.lines().last()).unwrap_or("").trim().chars().take(160).collect() }

/// What passed before and doesn't now: in words, and the test's name if it has one.
fn worse(a: &Outcome, b: &Outcome) -> Vec<(String, Option<String>)> {
    if b.failed <= a.failed && b.passed >= a.passed && (b.ok || !a.ok) { return vec![]; }
    let new: Vec<_> = b.failing.iter().filter(|n| !a.failing.contains(*n)).map(|n| (format!("your test `{}` failed with it", n.chars().take(100).collect::<String>()), Some(n.clone()))).collect();
    if !new.is_empty() { return new; }
    if b.failed > a.failed || b.passed < a.passed { return vec![(format!("{} of your tests passed before, and {} with it", a.passed, b.passed), None)]; }
    vec![(format!("your tests ended with an error with it: {}", why(&b.tail)), None)]
}

fn differs(a: &(String, Reply, bool, f64), b: &(String, Reply, bool, f64)) -> Option<String> {
    let kind = |r: &Reply| r.headers.get("content-type").map(|t| t.split(';').next().unwrap_or("").trim().to_lowercase()).unwrap_or_default();
    if a.1.status == 0 { return None; }
    if a.1.status != b.1.status { return Some(format!("`{}` answered {} instead of {} with it", a.0, if b.1.status == 0 { "nothing".into() } else { b.1.status.to_string() }, a.1.status)); }
    if kind(&a.1) != kind(&b.1) { return Some(format!("`{}` sent another kind of answer with it", a.0)); }
    // The integrity codes on a page are ours, and they are the only thing on it that may differ.
    let plain = |r: &Reply| rx(r#"\s+(?:integrity|crossorigin)="[^"]*""#).replace_all(&String::from_utf8_lossy(&r.body), "").into_owned();
    if a.2 && b.2 && a.1.body != b.1.body && plain(&a.1) != plain(&b.1) { return Some(format!("`{}` sent a different answer with it", a.0)); }
    None
}
