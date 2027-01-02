//! The app: Helper Bot on the owner's own computer, opened by double-clicking it. It is the same page as the
//! website, served to this computer only, and it can do what the website never will: read a folder here, run the
//! project's own tests before and after the repairs, and put the repairs into that folder.
//!
//! Every page a browser has open can send requests to this computer, so nothing is answered without the secret
//! this run made up. It is handed over once, in the address that opens the page, and then lives in a cookie.
use crate::trial;
use crate::util::{program, real};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const SERVER: &str = "--app-server";
const PORT: u16 = 47813;
/// How long after the last tab closed the app ends. A tab in the background speaks up only once a minute.
const GRACE: Duration = Duration::from_secs(90);

pub struct App {
    pub port: u16,
    pub home: PathBuf,
    /// Proves another start of this app by the same person; kept in a file only they can read.
    key: String,
    cookie: String,
    /// Good for opening the page one time.
    once: Mutex<Vec<String>>,
    /// When a page was last heard from, and whether it said goodbye.
    seen: Mutex<(Instant, bool)>,
}

static APP: OnceLock<App> = OnceLock::new();
/// The app, if this is one. None on the website.
pub fn here() -> Option<&'static App> { APP.get() }

pub fn secret() -> String {
    let mut buf = [0u8; 16];
    // Without real randomness an address could be guessed, so then there is no address at all.
    getrandom::fill(&mut buf).expect("the system gives no random numbers");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn hold<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> { m.lock().unwrap_or_else(|e| e.into_inner()) }

/// Where the app keeps its own things.
pub fn home() -> PathBuf {
    let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(h) = var("HELPERBOT_HOME") { return h; }
    let user = var("HOME").or_else(|| var("USERPROFILE")).unwrap_or_else(std::env::temp_dir);
    if cfg!(windows) { var("LOCALAPPDATA").unwrap_or_else(|| user.join("AppData/Local")).join("Helper Bot") }
    else if cfg!(target_os = "macos") { user.join("Library/Application Support/Helper Bot") }
    else { var("XDG_DATA_HOME").unwrap_or_else(|| user.join(".local/share")).join("helper-bot") }
}

fn private(path: &Path, text: &str) -> std::io::Result<()> {
    let _ = std::fs::remove_file(path);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; o.mode(0o600); }
    std::io::Write::write_all(&mut o.open(path)?, text.as_bytes())
}

/* ---- opening it ---- */

fn call(port: u64, key: &str, what: &str) -> Option<Value> {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(5)).try_proxy_from_env(false).redirects(0).build()
        .post(&format!("http://127.0.0.1:{port}/api/app/{what}")).set("X-Helperbot-Key", key).call().ok()?.into_json().ok()
}

/// The address of an app that is already running, good for one visit.
fn running(home: &Path) -> Option<String> {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(home.join("running.json")).ok()?).ok()?;
    let (port, key) = (v["port"].as_u64()?, v["key"].as_str()?);
    if v["version"] != env!("CARGO_PKG_VERSION") {
        // An older one from before an update: it makes room.
        call(port, key, "quit")?;
        std::thread::sleep(Duration::from_secs(1));
        return None;
    }
    call(port, key, "open")?["url"].as_str().map(String::from)
}

/// Double-clicked: open the page, starting the app first if it isn't running yet.
pub fn launch() -> i32 {
    let home = home();
    let _ = std::fs::create_dir_all(&home);
    let mut url = running(&home);
    if url.is_none() {
        let log = std::fs::File::create(home.join("log.txt")).map(Stdio::from).unwrap_or_else(|_| Stdio::null());
        let me = match std::env::current_exe() { Ok(p) => p, Err(e) => return trouble(&format!("Helper Bot could not find itself: {e}")) };
        let mut c = program(me);
        c.arg(SERVER).stdin(Stdio::null()).stdout(Stdio::null()).stderr(log);
        // On its own, so it stays when this window or terminal goes away.
        #[cfg(unix)]
        { use std::os::unix::process::CommandExt; c.process_group(0); }
        if let Err(e) = c.spawn() { return trouble(&format!("Helper Bot could not start: {e}")); }
        let until = Instant::now() + Duration::from_secs(30);
        while url.is_none() && Instant::now() < until { std::thread::sleep(Duration::from_millis(150)); url = running(&home); }
    }
    let Some(url) = url else { return trouble(&format!("Helper Bot did not start. What went wrong is in {}", home.join("log.txt").display())) };
    if std::env::var_os("HELPERBOT_NO_BROWSER").is_some() { println!("{url}"); return 0; }
    if browse(&url) { println!("Helper Bot is open in your browser."); } else { println!("Open this address in your browser, once: {url}"); }
    0
}

fn browse(url: &str) -> bool {
    let mut c = if cfg!(windows) { let mut c = program("rundll32"); c.arg("url.dll,FileProtocolHandler"); c } else { program(if cfg!(target_os = "macos") { "open" } else { "xdg-open" }) };
    c.arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// Said in a window, because whoever double-clicks an app sees no terminal.
fn trouble(text: &str) -> i32 {
    eprintln!("{text}");
    let mut c = if cfg!(windows) { let mut c = program("powershell"); c.args(["-NoProfile", "-Command", "Add-Type -AssemblyName System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show($env:HB_TEXT, 'Helper Bot')"]); c }
        else if cfg!(target_os = "macos") { let mut c = program("osascript"); c.args(["-e", "display alert \"Helper Bot\" message (system attribute \"HB_TEXT\")"]); c }
        else { let mut c = program("zenity"); c.args(["--error", "--title=Helper Bot"]).arg(format!("--text={text}")); c };
    let _ = c.env("HB_TEXT", text).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    1
}

/* ---- running it ---- */

/// An app started from the desktop doesn't get the PATH that a terminal has, and then finds no Node.js or Python.
#[cfg(unix)]
fn find_programs() {
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || { let _ = tx.send(Command::new(shell).args(["-ilc", "printf '\\n__HB__%s\\n' \"$PATH\""]).stdin(Stdio::null()).stderr(Stdio::null()).output()); });
    let said = rx.recv_timeout(Duration::from_secs(6)).ok().and_then(|o| o.ok()).map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let mut all: Vec<String> = Vec::new();
    let known = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
    for list in [said.lines().find_map(|l| l.strip_prefix("__HB__")).unwrap_or(""), &std::env::var("PATH").unwrap_or_default(), known] {
        for p in list.split(':').filter(|p| p.starts_with('/')) { if !all.iter().any(|a| a == p) { all.push(p.into()); } }
    }
    std::env::set_var("PATH", all.join(":"));
}
#[cfg(not(unix))]
fn find_programs() {}

pub fn serve() -> i32 {
    let home = home();
    if let Err(e) = std::fs::create_dir_all(&home) { eprintln!("{}: {e}", home.display()); return 1; }
    // Two double-clicks in a row must not make two apps.
    let one = match std::fs::File::create(home.join("lock")) { Ok(f) => f, Err(e) => { eprintln!("lock: {e}"); return 1; } };
    if one.try_lock().is_err() { return 0; }
    find_programs();
    let work = home.join("work");
    let _ = std::fs::remove_dir_all(&work);
    if let Err(e) = std::fs::create_dir_all(&work) { eprintln!("{}: {e}", work.display()); return 1; }
    // The same address every time if it is free, because a browser keeps saved projects by address.
    let Some((server, port)) = (PORT..PORT + 20).chain([0]).find_map(|p| tiny_http::Server::http(("127.0.0.1", p)).ok()).and_then(|s| { let p = s.server_addr().to_ip()?.port(); Some((s, p)) }) else { eprintln!("no free port"); return 1 };
    let app = APP.get_or_init(|| App { port, home: home.clone(), key: secret(), cookie: secret(), once: Mutex::new(vec![]), seen: Mutex::new((Instant::now(), false)) });
    if let Err(e) = private(&home.join("running.json"), &json!({"port": port, "key": app.key, "version": env!("CARGO_PKG_VERSION")}).to_string()) { eprintln!("running.json: {e}"); return 1; }
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(2));
        let (at, gone) = *hold(&app.seen);
        if (gone && at.elapsed() > GRACE) || at.elapsed() > Duration::from_secs(24 * 3600) { app.quit(); }
    });
    crate::web::run(server, work, None);
    0
}

impl App {
    fn address(&self) -> String { format!("127.0.0.1:{}", self.port) }

    fn quit(&self) -> ! {
        trial::STOP.store(true, std::sync::atomic::Ordering::Relaxed);
        // Give a test that is running the time to end what it started.
        let until = Instant::now() + Duration::from_secs(8);
        while crate::web::testing() && Instant::now() < until { std::thread::sleep(Duration::from_millis(100)); }
        let _ = std::fs::remove_file(self.home.join("running.json"));
        let _ = std::fs::remove_dir_all(self.home.join("work"));
        std::process::exit(0)
    }

    /// Everything that comes in passes here first. What isn't from our own page is turned away.
    pub fn gate(&self, req: tiny_http::Request) -> Option<tiny_http::Request> {
        let head = |n: &'static str| req.headers().iter().find(|h| h.field.equiv(n)).map(|h| h.value.as_str().to_string()).unwrap_or_default();
        let (url, get) = (req.url().to_string(), *req.method() == tiny_http::Method::Get);
        let no = |req, code: u16, text: &str| { crate::web::plain(req, code, text); None };
        // A website can point its own name at this computer; then the browser sends that name here.
        if head("Host") != self.address() { return no(req, 403, "This is not the address of Helper Bot."); }
        if let Some(what) = url.strip_prefix("/api/app/").filter(|_| !head("X-Helperbot-Key").is_empty()) {
            if head("X-Helperbot-Key") != self.key { return no(req, 403, "no"); }
            match what {
                "open" => { let t = secret(); hold(&self.once).push(t.clone()); crate::web::json(req, 200, json!({"url": format!("http://{}/?open={t}", self.address())})); }
                "quit" => { crate::web::json(req, 200, json!({"ok": true})); self.quit() }
                _ => crate::web::plain(req, 404, "not found"),
            }
            return None;
        }
        if let Some(t) = url.strip_prefix("/?open=") {
            let good = { let mut all = hold(&self.once); let n = all.len(); all.retain(|x| x != t); all.len() < n };
            if good { *hold(&self.seen) = (Instant::now(), false); crate::web::enter(req, &format!("helperbot={}; Path=/; HttpOnly; SameSite=Strict", self.cookie)); return None; }
            // Used before, such as from the browser's history. The cookie decides.
        }
        let known = head("Cookie").split(';').any(|c| c.trim().strip_prefix("helperbot=") == Some(self.cookie.as_str()));
        if !known { return no(req, 403, "Helper Bot is running, but this page wasn't opened by it. Open Helper Bot again from its icon."); }
        // Other local servers share this cookie's address, so their pages are told apart by where the request comes from.
        let from = head("Sec-Fetch-Site");
        if (!get && head("Origin") != format!("http://{}", self.address())) || !["", "same-origin", "none"].contains(&from.as_str()) { return no(req, 403, "This came from another page."); }
        Some(req)
    }

    /// What only the app has. Hands the request back if it isn't one of these.
    pub fn route(&self, mut req: tiny_http::Request) -> Option<tiny_http::Request> {
        let path = req.url().split('?').next().unwrap_or("").to_string();
        let Some(what) = path.strip_prefix("/api/app/").map(String::from) else { return Some(req) };
        let post = *req.method() == tiny_http::Method::Post;
        let mut body = String::new();
        if post { let _ = req.as_reader().take(16 * 1024).read_to_string(&mut body); }
        let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        match (post, what.as_str()) {
            (true, "alive") => { *hold(&self.seen) = (Instant::now(), false); crate::web::json(req, 200, json!({"ok": true})) }
            (true, "bye") => { *hold(&self.seen) = (Instant::now(), true); crate::web::json(req, 200, json!({"ok": true})) }
            (true, "quit") => { crate::web::json(req, 200, json!({"ok": true})); std::thread::sleep(Duration::from_millis(300)); self.quit() }
            // The window waits for the person, so it can't hold up the page.
            (true, "folder") => { std::thread::spawn(move || match pick() { Ok(p) => crate::web::json(req, 200, json!({"path": p})), Err(e) => crate::web::json(req, 501, json!({"error": e})) }); }
            (false, "puts") => crate::web::json(req, 200, json!({"puts": puts(&self.home)})),
            (true, "undo") => match take_back(&self.home, v["id"].as_str().unwrap_or("")) { Ok(x) => crate::web::json(req, 200, x), Err(e) => crate::web::json(req, 409, json!({"error": e})) },
            _ => crate::web::json(req, 404, json!({"error": "not found"})),
        }
        None
    }
}

/// The system's own window for choosing a folder. None if it was closed without choosing.
fn pick() -> Result<Option<String>, String> {
    static ONE: Mutex<()> = Mutex::new(());
    let Ok(_one) = ONE.try_lock() else { return Err("The window for choosing a folder is already open. It may be behind this one.".into()) };
    const ASK: &str = "Choose the folder of your project";
    let mut c = if cfg!(windows) {
        let mut c = program("powershell");
        c.args(["-NoProfile", "-STA", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Add-Type -AssemblyName System.Windows.Forms; $o=New-Object System.Windows.Forms.Form -Property @{TopMost=$true;ShowInTaskbar=$false;Opacity=0;StartPosition='CenterScreen'}; $o.Show(); $o.Activate(); $d=New-Object System.Windows.Forms.FolderBrowserDialog -Property @{Description='Choose the folder of your project';ShowNewFolderButton=$false}; if($d.ShowDialog($o) -eq 'OK'){$d.SelectedPath}; $o.Close()"]);
        c
    } else if cfg!(target_os = "macos") {
        let mut c = program("osascript");
        c.args(["-e", "activate", "-e", &format!("POSIX path of (choose folder with prompt \"{ASK}\")")]);
        c
    } else if trial::installed("zenity") {
        let mut c = program("zenity");
        c.args(["--file-selection", "--directory", &format!("--title={ASK}")]);
        c
    } else if trial::installed("kdialog") {
        let mut c = program("kdialog");
        c.args(["--title", ASK, "--getexistingdirectory", "."]);
        c
    } else { return Err("This system has no window for choosing a folder. Type or paste the folder's path instead.".into()) };
    let o = c.stdin(Stdio::null()).stderr(Stdio::null()).output().map_err(|e| format!("The window for choosing a folder could not open: {e}"))?;
    let path = String::from_utf8_lossy(&o.stdout).trim().to_string();
    Ok((!path.is_empty()).then_some(path))
}

/* ---- a project in a folder on this computer ---- */

/// Made by tools and made again when needed, so not part of the project. Some can be gigabytes.
const MADE: [&str; 18] = [".git", "node_modules", "venv", ".venv", "__pycache__", "helperbot-out", "helperbot-harden-out", ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".parcel-cache", ".gradle", ".terraform", ".tox", ".mypy_cache", ".pytest_cache"];

/// The folder someone gave us, if it can be a project.
pub fn folder(raw: &str) -> Result<PathBuf, String> {
    let raw = raw.trim().trim_matches(['"', '\'']);
    let user = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
    let p = match (raw.strip_prefix("~/"), &user) { (Some(rest), Some(u)) => u.join(rest), _ => PathBuf::from(raw) };
    if !p.is_absolute() { return Err("Give the whole path of the folder, from the start.".into()); }
    let p = real(&p).map_err(|_| "That folder doesn't exist. Check the path.".to_string())?;
    if !p.is_dir() { return Err("That is a file. Choose the folder it is in.".into()); }
    if p.parent().is_none() || user.is_some_and(|u| real(u).is_ok_and(|u| u.starts_with(&p))) { return Err("That folder holds much more than one project. Choose the folder of the project itself.".into()); }
    Ok(p)
}

/// A copy to work on. The folder itself is only read.
pub fn copy(from: &Path, to: &Path, max_files: usize, max_mb: u64) -> Result<(), String> {
    let (mut n, mut size) = (0, 0u64);
    let walk = walkdir::WalkDir::new(from).sort_by_file_name().into_iter().filter_entry(|e| {
        let name = e.file_name().to_string_lossy();
        let build = name == "target" && e.path().parent().is_some_and(|p| p.join("Cargo.toml").exists() || p.join("pom.xml").exists());
        e.depth() == 0 || !(e.file_type().is_dir() && (build || MADE.contains(&name.as_ref())))
    });
    for e in walk.flatten() {
        let Ok(rel) = e.path().strip_prefix(from) else { continue };
        let at = to.join(rel);
        let bad = |x: std::io::Error| format!("{} could not be copied: {x}", rel.display());
        if e.file_type().is_dir() { std::fs::create_dir_all(&at).map_err(bad)?; continue; }
        if !e.file_type().is_file() { continue; }
        n += 1;
        size += e.metadata().map(|m| m.len()).unwrap_or(0);
        if n > max_files { return Err(format!("That folder has more than {max_files} files. Choose the folder of one project.")); }
        if size > max_mb << 20 { return Err(format!("That folder is larger than {max_mb} MB. Choose the folder of one project, or move big files such as videos and data out of it first.")); }
        std::fs::copy(e.path(), &at).map_err(bad)?;
    }
    if n == 0 { return Err("That folder is empty.".into()); }
    Ok(())
}

/// Without git on this computer, GitHub's zip of the project does. It has no history in it.
pub fn fetch_zip(owner: &str, repo: &str, branch: Option<&str>, key: Option<&str>, to: &Path, max_files: usize, max_mb: u64) -> Result<String, String> {
    let gone = "That project couldn't be found. The link may be wrong, or it may be private. If it is yours, download it and choose its folder instead.";
    let ask = ureq::AgentBuilder::new().timeout(Duration::from_secs(600)).try_proxy_from_env(true).redirects(0).build()
        .get(&format!("https://codeload.github.com/{owner}/{repo}/zip/{}", branch.map(|b| format!("refs/heads/{b}")).unwrap_or_else(|| "HEAD".into())));
    let r = match key { Some(k) => ask.set("Authorization", &format!("token {k}")), None => ask }.call()
        .map_err(|e| match e { ureq::Error::Status(404, _) => gone.to_string(), ureq::Error::Status(c, _) => format!("GitHub refused the download (error {c}). Try again in a minute."), _ => "GitHub couldn't be reached. Check your internet connection and try again.".into() })?;
    let mut bytes = Vec::new();
    r.into_reader().take((max_mb << 20) + 1).read_to_end(&mut bytes).map_err(|e| format!("The download broke off: {e}. Try again."))?;
    if bytes.len() as u64 > max_mb << 20 { return Err(format!("That project is larger than {max_mb} MB.")); }
    unpack(&bytes, to, max_files, max_mb)
}

fn unpack(bytes: &[u8], to: &Path, max_files: usize, max_mb: u64) -> Result<String, String> {
    let bad = |e: &dyn std::fmt::Display| format!("The download could not be unpacked: {e}. Try again.");
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| bad(&e))?;
    if z.len() > max_files { return Err(format!("That project has more than {max_files} files.")); }
    let mut left = max_mb << 20;
    for i in 0..z.len() {
        let mut f = z.by_index(i).map_err(|e| bad(&e))?;
        // GitHub puts everything in one folder. Names that lead out of it, and links, are left out.
        let Some(rel) = f.enclosed_name().map(|p| p.components().skip(1).collect::<PathBuf>()).filter(|p| p.components().next().is_some()) else { continue };
        if f.is_symlink() { continue; }
        let at = to.join(rel);
        if f.is_dir() { std::fs::create_dir_all(&at).map_err(|e| bad(&e))?; continue; }
        if let Some(p) = at.parent() { std::fs::create_dir_all(p).map_err(|e| bad(&e))?; }
        let mut text = Vec::new();
        f.by_ref().take(left + 1).read_to_end(&mut text).map_err(|e| bad(&e))?;
        if text.len() as u64 > left { return Err(format!("That project is larger than {max_mb} MB.")); }
        left -= text.len() as u64;
        std::fs::write(&at, text).map_err(|e| bad(&e))?;
    }
    Ok(String::from_utf8_lossy(z.comment()).trim().chars().filter(|c| c.is_ascii_hexdigit()).take(40).collect())
}

/* ---- putting the repairs into that folder, and taking them out again ---- */

fn sha(bytes: &[u8]) -> String { Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect() }

/// Write the repairs into the owner's folder. All of it or nothing: if a file is no longer what was scanned, or
/// something can't be written, the folder is left as it was. `was` is the copy that was scanned.
pub fn put(home: &Path, folder: &Path, was: &Path, repaired: &Path, applied: &BTreeMap<String, String>) -> Result<Value, String> {
    let (old, new) = (crate::harden::snapshot(&was.to_string_lossy()), crate::harden::snapshot(&repaired.to_string_lossy()));
    let added: Vec<&String> = new.keys().filter(|k| !old.contains_key(*k)).collect();
    let mut differ: Vec<String> = applied.keys().filter(|f| std::fs::read(folder.join(f)).map(|b| Some(&sha(&b)) != old.get(*f)).unwrap_or(true)).cloned().collect();
    differ.extend(added.iter().filter(|f| folder.join(f).exists()).map(|f| f.to_string()));
    if !differ.is_empty() { return Err(format!("Nothing was changed. {} {} since the scan. Scan the folder again first.", differ[..differ.len().min(3)].join(", "), if differ.len() == 1 { "has changed" } else { "have changed" })); }
    // A link could lead a file out of the folder.
    if let Some(f) = applied.keys().chain(added.iter().copied()).find(|f| { let at = folder.join(f); let up = at.ancestors().skip(1).find(|p| p.exists()); std::fs::symlink_metadata(&at).is_ok_and(|m| m.is_symlink()) || up.and_then(|p| real(p).ok()).is_none_or(|p| !p.starts_with(folder)) }) { return Err(format!("Nothing was changed. {f} is a link to somewhere else.")); }
    let id = secret();
    let keep = home.join("undo").join(&id);
    let fail = |e: std::io::Error| format!("Nothing was changed. The backup could not be made: {e}");
    for f in applied.keys() {
        let at = keep.join("files").join(f);
        std::fs::create_dir_all(at.parent().unwrap_or(&keep)).map_err(fail)?;
        std::fs::copy(folder.join(f), &at).map_err(fail)?;
    }
    std::fs::create_dir_all(&keep).map_err(fail)?;
    let note = json!({"id": id, "folder": folder.to_string_lossy(), "at": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0),
        "changed": applied.iter().map(|(f, t)| json!([f, sha(t.as_bytes())])).collect::<Vec<_>>(), "added": added.iter().map(|f| json!([f, new[*f]])).collect::<Vec<_>>()});
    // Written before the first change, so that even a power cut in the middle can be undone.
    std::fs::write(keep.join("note.json"), note.to_string()).map_err(fail)?;
    let write = || -> Result<(), String> {
        for f in &added {
            let at = folder.join(f);
            if let Some(p) = at.parent() { std::fs::create_dir_all(p).map_err(|e| format!("{f}: {e}"))?; }
            std::fs::copy(repaired.join(f), &at).map_err(|e| format!("{f}: {e}"))?;
        }
        for (f, t) in applied { std::fs::write(folder.join(f), t).map_err(|e| format!("{f}: {e}"))?; }
        Ok(())
    };
    if let Err(e) = write() {
        // A file that was only half written is not what the note says, so put everything back without asking.
        for f in applied.keys() { let _ = std::fs::copy(keep.join("files").join(f), folder.join(f)); }
        for f in &added { let _ = std::fs::remove_file(folder.join(f)); }
        tidy(folder, added.iter().map(|f| f.as_str()));
        let _ = std::fs::remove_dir_all(&keep);
        return Err(format!("Your folder is as it was. One of the files could not be written: {e}"));
    }
    Ok(json!({"id": id, "folder": folder.to_string_lossy(), "changed": applied.len(), "added": added.len()}))
}

/// Remove the folders that held nothing but added files.
fn tidy<'a>(folder: &Path, files: impl Iterator<Item = &'a str>) {
    for f in files { let mut at = folder.join(f); while at.pop() && at != folder && at.starts_with(folder) { if std::fs::remove_dir(&at).is_err() { break; } } }
}

fn note(home: &Path, id: &str) -> Option<Value> {
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    serde_json::from_str(&std::fs::read_to_string(home.join("undo").join(id).join("note.json")).ok()?).ok()
}

/// Repairs that can still be taken out of a folder, newest first.
pub fn puts(home: &Path) -> Vec<Value> {
    let mut all: Vec<Value> = std::fs::read_dir(home.join("undo")).into_iter().flatten().flatten().filter_map(|e| note(home, &e.file_name().to_string_lossy()))
        .map(|n| json!({"id": n["id"], "folder": n["folder"], "at": n["at"], "changed": n["changed"].as_array().map_or(0, Vec::len), "added": n["added"].as_array().map_or(0, Vec::len)})).collect();
    all.sort_by_key(|n| std::cmp::Reverse(n["at"].as_u64()));
    all
}

/// Put the folder back as it was. What was edited since then stays, and is named.
pub fn take_back(home: &Path, id: &str) -> Result<Value, String> {
    let n = note(home, id).ok_or("There is nothing to take back any more.")?;
    let folder = PathBuf::from(n["folder"].as_str().unwrap_or(""));
    if !folder.is_dir() { return Err("The folder has moved or been deleted.".into()); }
    let list = |k: &str| -> Vec<(String, String)> { n[k].as_array().into_iter().flatten().filter_map(|x| Some((x[0].as_str()?.into(), x[1].as_str()?.into()))).collect() };
    let same = |f: &str, s: &str| std::fs::read(folder.join(f)).is_ok_and(|b| sha(&b) == s);
    let (mut back, mut kept, mut failed) = (0, Vec::new(), Vec::new());
    for (f, s) in list("changed") {
        if !same(&f, &s) { kept.push(f); continue; }
        match std::fs::copy(home.join("undo").join(id).join("files").join(&f), folder.join(&f)) { Ok(_) => back += 1, Err(_) => failed.push(f) }
    }
    let added = list("added");
    for (f, s) in &added {
        if !folder.join(f).exists() { continue; }
        if !same(f, s) { kept.push(f.clone()); continue; }
        match std::fs::remove_file(folder.join(f)) { Ok(_) => back += 1, Err(_) => failed.push(f.clone()) }
    }
    tidy(&folder, added.iter().map(|x| x.0.as_str()));
    if !failed.is_empty() { return Err(format!("These could not be put back: {}. Close the programs that use them and try again.", failed.join(", "))); }
    let dir = home.join("undo").join(id);
    // The backup of a file that was edited since is the only copy of the old version, so that one stays.
    if kept.is_empty() { let _ = std::fs::remove_dir_all(&dir); } else { let _ = std::fs::rename(dir.join("note.json"), dir.join("undone.json")); }
    let files = if kept.is_empty() { None } else { Some(dir.join("files").to_string_lossy().into_owned()) };
    Ok(json!({"back": back, "kept": kept, "folder": folder.to_string_lossy(), "backup": files}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hb-app-{name}-{}-{}", std::process::id(), secret()));
        std::fs::create_dir_all(&d).unwrap();
        real(d).unwrap()
    }
    fn write(root: &Path, files: &[(&str, &str)]) { for (f, t) in files { let p = root.join(f); std::fs::create_dir_all(p.parent().unwrap()).unwrap(); std::fs::write(p, t).unwrap(); } }

    #[test]
    fn repairs_go_into_a_folder_and_come_out_again() {
        let (home, mine, was, new) = (place("home"), place("mine"), place("was"), place("new"));
        write(&mine, &[("app.js", "old\n"), ("lib/a.js", "a\n"), ("node_modules/x/i.js", "x")]);
        copy(&mine, &was, 100, 10).unwrap();
        assert!(!was.join("node_modules").exists());
        copy(&was, &new, 100, 10).unwrap();
        write(&new, &[("helperbot-hardening/REPORT.md", "r"), ("safe.js", "s")]);
        let applied: BTreeMap<String, String> = [("app.js".to_string(), "new\n".to_string())].into();
        let before = crate::harden::snapshot(&mine.to_string_lossy());
        let done = put(&home, &mine, &was, &new, &applied).unwrap();
        assert_eq!((done["changed"].as_u64(), done["added"].as_u64()), (Some(1), Some(2)));
        assert_eq!(std::fs::read_to_string(mine.join("app.js")).unwrap(), "new\n");
        // A second time the files are no longer what was scanned.
        assert!(put(&home, &mine, &was, &new, &applied).unwrap_err().starts_with("Nothing was changed."));
        assert_eq!(puts(&home).len(), 1);
        take_back(&home, done["id"].as_str().unwrap()).unwrap();
        assert_eq!(crate::harden::snapshot(&mine.to_string_lossy()), before);
        assert!(!mine.join("helperbot-hardening").exists() && puts(&home).is_empty());
        // What someone edited afterwards is theirs.
        let done = put(&home, &mine, &was, &new, &applied).unwrap();
        write(&mine, &[("app.js", "mine\n")]);
        let r = take_back(&home, done["id"].as_str().unwrap()).unwrap();
        assert_eq!(r["kept"], json!(["app.js"]));
        assert_eq!(std::fs::read_to_string(mine.join("app.js")).unwrap(), "mine\n");
        assert!(puts(&home).is_empty() && Path::new(r["backup"].as_str().unwrap()).join("app.js").exists());
        assert!(take_back(&home, "../../etc").is_err());
        for d in [home, mine, was, new] { let _ = std::fs::remove_dir_all(d); }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_never_leads_out_of_the_folder() {
        let (home, mine, was, new, out) = (place("lh"), place("lm"), place("lw"), place("ln"), place("lo"));
        write(&mine, &[("a.js", "a")]);
        copy(&mine, &was, 10, 10).unwrap();
        copy(&was, &new, 10, 10).unwrap();
        write(&new, &[("sub/new.js", "n")]);
        std::os::unix::fs::symlink(&out, mine.join("sub")).unwrap();
        assert!(put(&home, &mine, &was, &new, &Default::default()).unwrap_err().contains("link"));
        assert!(!out.join("new.js").exists());
        for d in [home, mine, was, new, out] { let _ = std::fs::remove_dir_all(d); }
    }

    #[test]
    fn a_download_cannot_write_outside_its_place() {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let o: zip::write::FileOptions<()> = Default::default();
        for f in ["repo-HEAD/ok.js", "repo-HEAD/../../evil.js", "/abs/evil.js"] { z.start_file(f, o).unwrap(); std::io::Write::write_all(&mut z, b"x").unwrap(); }
        z.set_comment("2bb0981db904fe9449280a3494f08c069a815c97");
        let bytes = z.finish().unwrap().into_inner();
        let base = place("zip");
        let to = base.join("in/deep");
        assert_eq!(unpack(&bytes, &to, 10, 1).unwrap(), "2bb0981db904fe9449280a3494f08c069a815c97");
        assert!(to.join("ok.js").exists() && !base.join("evil.js").exists() && !base.join("in/evil.js").exists());
        assert!(unpack(&bytes, &to, 2, 1).is_err());
        let _ = std::fs::remove_dir_all(base);
    }

    /// Needs the internet, so only when asked for: cargo test -- --ignored
    #[test]
    #[ignore]
    fn github_without_git() {
        let to = place("net");
        let sha = fetch_zip("forstudies506-pixel", "machine-guard", None, None, &to, 1000, 50).unwrap();
        assert!(sha.len() == 40 && to.join("MachineGuard-main/api.py").exists() && fetch_zip("forstudies506-pixel", "machine-guard", Some("main"), None, &to, 1000, 50).is_ok());
        assert!(fetch_zip("forstudies506-pixel", "no-such-project", None, None, &to, 1000, 50).unwrap_err().contains("couldn't be found"));
        assert!(fetch_zip("forstudies506-pixel", "machine-guard", None, None, &to, 3, 50).unwrap_err().contains("more than 3 files"));
        let _ = std::fs::remove_dir_all(to);
    }

    #[test]
    fn only_a_projects_own_folder_is_taken() {
        assert!(folder("some/where").is_err() && folder("/").is_err() && folder("/no/such/place").is_err());
        if let Ok(h) = std::env::var("HOME") { if Path::new(&h).is_dir() { assert!(folder(&h).is_err()); } }
        let d = place("ok");
        assert_eq!(folder(&format!(" \"{}\" ", d.display())).unwrap(), d);
        let _ = std::fs::remove_dir_all(d);
    }
}
