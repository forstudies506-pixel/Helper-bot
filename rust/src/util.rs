//! Small shared helpers: a process-wide regex cache and glob matching.
use fancy_regex::Regex;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

static CACHE: OnceLock<Mutex<HashMap<String, Arc<Regex>>>> = OnceLock::new();

/// Compile a pattern once and reuse it for the rest of the process.
pub fn rx(pattern: &str) -> Arc<Regex> {
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(r) = map.get(pattern) {
        return r.clone();
    }
    let compiled = Arc::new(Regex::new(pattern).unwrap_or_else(|e| panic!("bad pattern {pattern:?}: {e}")));
    map.insert(pattern.to_string(), compiled.clone());
    compiled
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
