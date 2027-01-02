//! Small shared helpers: a process-wide regex cache and glob matching.
use fancy_regex::Regex;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

static CACHE: OnceLock<Mutex<HashMap<String, Arc<Rx>>>> = OnceLock::new();

/// Compile a pattern once and reuse it for the rest of the process.
pub fn rx(pattern: &str) -> Arc<Rx> {
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(r) = map.get(pattern) {
        return r.clone();
    }
    let compiled = Arc::new(Rx { real: Regex::new(pattern).unwrap_or_else(|e| panic!("bad pattern {pattern:?}: {e}")), first: OnceLock::new(), seen: Default::default() });
    map.insert(pattern.to_string(), compiled.clone());
    compiled
}

/// A pattern with a quick first look for long texts and for many short ones. Conditions such as "not followed by" and the edges of words make a
/// search many times slower, and most files hold nothing that could match even without them.
pub struct Rx { real: Regex, first: OnceLock<Option<regex::Regex>>, seen: std::sync::atomic::AtomicUsize }

impl std::ops::Deref for Rx { type Target = Regex; fn deref(&self) -> &Regex { &self.real } }

impl Rx {
    /// The text, or nothing at all if it can't hold a match.
    fn worth<'t>(&self, text: &'t str) -> &'t str {
        // Getting the first look ready takes a moment too, so it starts when a pattern has had some work to do.
        if text.len() < 400 && self.seen.fetch_add(text.len(), std::sync::atomic::Ordering::Relaxed) < 20_000 { return text; }
        let first = self.first.get_or_init(|| {
            let p = self.real.as_str();
            if !["\\b", "(?!", "(?=", "(?<!", "(?<="].iter().any(|s| p.contains(s)) && !(1..=9).any(|n| p.contains(&format!("\\{n}"))) { return None; }
            // A pattern that matches nothing at all would match in an empty text too.
            regex::Regex::new(&loose(p, "(?s:.*)")).ok().filter(|r| !r.is_match(""))
        });
        if first.as_ref().is_some_and(|f| !f.is_match(text)) { "" } else { text }
    }
    #[allow(clippy::result_large_err)]
    pub fn is_match(&self, text: &str) -> fancy_regex::Result<bool> { let t = self.worth(text); if t.is_empty() && !text.is_empty() { return Ok(false); } self.real.is_match(t) }
    #[allow(clippy::result_large_err)]
    pub fn captures<'t>(&self, text: &'t str) -> fancy_regex::Result<Option<fancy_regex::Captures<'t>>> { let t = self.worth(text); if t.is_empty() && !text.is_empty() { return Ok(None); } self.real.captures(t) }
    #[allow(clippy::result_large_err)]
    pub fn find<'t>(&self, text: &'t str) -> fancy_regex::Result<Option<fancy_regex::Match<'t>>> { let t = self.worth(text); if t.is_empty() && !text.is_empty() { return Ok(None); } self.real.find(t) }
    pub fn find_iter<'r, 't>(&'r self, text: &'t str) -> fancy_regex::Matches<'r, 't> { self.real.find_iter(self.worth(text)) }
    pub fn captures_iter<'r, 't>(&'r self, text: &'t str) -> fancy_regex::CaptureMatches<'r, 't> { self.real.captures_iter(self.worth(text)) }
}

/// The same pattern without its look-around conditions, word edges and back-references. It matches everything the
/// real one does and a little more, which is all a first look needs. `back` stands for what a back-reference repeats.
pub fn loose(p: &str, back: &str) -> String {
    let b = p.as_bytes();
    let mut out = String::new();
    let (mut i, mut class) = (0, false);
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            // Word edges go too: with them the first pass is many times slower on text that isn't English.
            if !class && b[i + 1].is_ascii_digit() { out += back; } else if !class && b[i + 1] == b'b' {} else { out.push_str(&p[i..i + 2]); }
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

/// Start another program. On Windows each one would flash a black window when the app itself has none.
pub fn program(name: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    #[allow(unused_mut)]
    let mut c = std::process::Command::new(name);
    #[cfg(windows)]
    { use std::os::windows::process::CommandExt; c.creation_flags(0x0800_0000); }
    c
}

/// The full path of something that exists. Windows writes those as `\\?\C:\...`, which most programs can't use.
pub fn real(path: impl AsRef<std::path::Path>) -> std::io::Result<std::path::PathBuf> {
    // A browser has no folders of its own, so every path there is already the whole one.
    #[cfg(target_arch = "wasm32")]
    return std::fs::metadata(&path).map(|_| path.as_ref().to_path_buf());
    #[cfg(not(target_arch = "wasm32"))]
    let p = std::fs::canonicalize(path)?;
    #[cfg(not(target_arch = "wasm32"))]
    Ok(match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) { Some(s) if !s.starts_with("UNC") => s.into(), _ => p })
}

/// True if `pattern` matches `text` somewhere (no anchoring added).
pub fn is_match(pattern: &str, text: &str) -> bool {
    rx(pattern).is_match(text).unwrap_or(false)
}

/// Translate a shell glob (fnmatch) into an anchored regex and test it, case-sensitive.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let mut re = String::from("^");
    for c in pattern.chars() {
        match c {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '[' | ']' | '\\' => {
                re.push('\\');
                re.push(c);
            }
            _ => re.push(c),
        }
    }
    re.push('$');
    is_match(&re, text)
}

/// Mask a secret span, keeping the first few characters. Byte offsets from a regex match.
pub fn mask(text: &str, start: usize, end: usize) -> String {
    if start > text.len() || end > text.len() || !text.is_char_boundary(start) || !text.is_char_boundary(end) {
        return text.to_string();
    }
    let secret = &text[start..end];
    let keep_n = if secret.chars().count() > 8 { 4 } else { 1 };
    let keep: String = secret.chars().take(keep_n).collect();
    format!("{}{}****{}", &text[..start], keep, &text[end..])
}

pub fn basename(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

pub fn extension(name: &str) -> String {
    let base = basename(name);
    match base.rfind('.') {
        Some(i) if i > 0 => base[i..].to_lowercase(),
        _ => String::new(),
    }
}

pub fn dirname(rel: &str) -> &str {
    match rel.rfind('/') {
        Some(i) => &rel[..i],
        None => "",
    }
}

/// Deeply nested code needs a deep stack. It is only used as far as it is touched.
pub const DEEP: usize = 128 << 20;
thread_local! { static HAS_ROOM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
/// For a thread that was started with a stack of that size.
pub fn with_deep_stack<T>(f: impl FnOnce() -> T) -> T { HAS_ROOM.with(|d| d.set(true)); f() }

/// Runs this with a deep stack, and answers nothing if it crashes. A browser gives every program one stack of its own, and
/// there a crash is caught outside.
pub fn with_room<T: Send>(f: impl FnOnce() -> T + Send) -> Option<T> {
    if cfg!(target_arch = "wasm32") { return Some(f()); }
    if HAS_ROOM.with(|d| d.get()) { return std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok(); }
    std::thread::scope(|s| std::thread::Builder::new().stack_size(DEEP).spawn_scoped(s, f).ok().and_then(|h| h.join().ok()))
}
