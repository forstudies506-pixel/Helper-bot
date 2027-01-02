//! Integrity hashes for scripts loaded from a public library host. The browser then refuses the file if it
//! ever changes. The hash can only come from the file itself, so that one public file is downloaded; the
//! request says nothing about the project.
use crate::util::rx;
use base64::Engine as _;
use sha2::{Digest, Sha384};
use std::collections::HashMap;
#[cfg(feature = "host")]
use std::io::Read;
use std::sync::Mutex;

pub const HOSTS: &[&str] = &["cdnjs.cloudflare.com", "unpkg.com", "cdn.jsdelivr.net", "code.jquery.com", "ajax.googleapis.com", "maxcdn.bootstrapcdn.com", "stackpath.bootstrapcdn.com"];

/// Only a file with an exact version in its address stays the same for good.
pub fn fits(url: &str) -> bool {
    let Ok(Some(c)) = rx(r"^https://([\w.-]+)/([\w@./+-]+)$").captures(url) else { return false };
    let (host, path) = (&c[1], &c[2]);
    let exact = if host == "code.jquery.com" { rx(r"-\d+\.\d+\.\d+") } else { rx(r"(^|[/@])v?\d+\.\d+\.\d+([\w.-]*)?/") };
    HOSTS.contains(&host) && exact.is_match(path).unwrap_or(false) && !path.contains("..") && !path.contains("/combine/")
        // jsDelivr makes these itself and may make them differently one day.
        && !(host == "cdn.jsdelivr.net" && path.contains(".min."))
}

/// In a browser the page's own way of fetching is put in here.
#[cfg(not(feature = "host"))]
pub static FETCH: std::sync::OnceLock<fn(&str) -> Option<Vec<u8>>> = std::sync::OnceLock::new();
#[cfg(not(feature = "host"))]
fn download(url: &str) -> Option<Vec<u8>> { FETCH.get()?(url).filter(|b| b.len() > 100 && b.len() <= 8_000_000) }

#[cfg(feature = "host")]
fn download(url: &str) -> Option<Vec<u8>> {
    if std::env::var("HELPERBOT_OFFLINE").is_ok_and(|v| v == "1") { return None; }
    let r = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(20)).redirects(0).build().get(url).call().ok()?;
    if r.status() != 200 || !rx(r"(?i)javascript|ecmascript|css").is_match(r.header("content-type").unwrap_or("")).unwrap_or(false) { return None; }
    let mut b = Vec::new();
    r.into_reader().take(8_000_001).read_to_end(&mut b).ok()?;
    (b.len() > 100 && b.len() <= 8_000_000).then_some(b)
}

pub fn hash(bytes: &[u8]) -> String { format!("sha384-{}", base64::engine::general_purpose::STANDARD.encode(Sha384::digest(bytes))) }

/// The tag with its hash added, or None if it can't be worked out.
pub fn add(line: &str) -> Option<String> { add_with(line, &|u| {
    static SEEN: Mutex<Option<HashMap<String, Option<String>>>> = Mutex::new(None);
    if let Some(h) = SEEN.lock().ok()?.get_or_insert_with(HashMap::new).get(u) { return h.clone(); }
    let h = download(u).map(|b| hash(&b));
    SEEN.lock().ok()?.get_or_insert_with(HashMap::new).insert(u.to_string(), h.clone());
    h
}) }

fn add_with(line: &str, get: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let c = rx(r#"(?i)<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)["'][^>]*>"#).captures(line).ok()??;
    let (tag, url) = (c.get(0)?, &c[1]);
    if tag.as_str().contains("integrity") || !fits(url) { return None; }
    let h = get(url)?;
    let cross = if tag.as_str().to_lowercase().contains("crossorigin") { "" } else { " crossorigin=\"anonymous\"" };
    Some(format!("{}{} integrity=\"{h}\"{cross}>{}", &line[..tag.start()], tag.as_str().trim_end_matches('>').trim_end(), &line[tag.end()..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds_a_hash_to_a_fixed_version_only() {
        let get = |_: &str| Some("sha384-X".to_string());
        assert_eq!(add_with("<b><script src=\"https://cdnjs.cloudflare.com/ajax/libs/three.js/0.160.0/three.min.js\"></script>", &get).unwrap(), "<b><script src=\"https://cdnjs.cloudflare.com/ajax/libs/three.js/0.160.0/three.min.js\" integrity=\"sha384-X\" crossorigin=\"anonymous\"></script>");
        assert!(fits("https://code.jquery.com/jquery-3.7.1.min.js") && fits("https://unpkg.com/react@18.2.0/umd/react.production.min.js"));
        for no in ["https://unpkg.com/react", "https://cdn.jsdelivr.net/npm/vue@3", "https://cdn.jsdelivr.net/npm/x@1.2.3/dist/x.min.js", "http://cdnjs.cloudflare.com/ajax/libs/a/1.2.3/a.js", "https://evil.example/a/1.2.3/a.js"] { assert!(!fits(no), "{no}"); }
        assert!(add_with("<script src=\"https://unpkg.com/a@1.2.3/a.js\" integrity=\"sha384-old\"></script>", &get).is_none());
        // Known value, from the W3C's own example of the format.
        assert_eq!(hash(b"alert('Hello, world.');"), "sha384-H8BRh8j48O9oYatfu5AZzq6A9RINhZO5H16dQZngK7T62em8MUt1FLm52t+eX6xO");
    }
}
