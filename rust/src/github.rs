//! Connecting a visitor's own GitHub. GitHub shows them a short code, they type it in there, and their browser gets a
//! key that is good for eight hours. GitHub doesn't answer web pages on these two addresses, so the two questions go
//! through here. Nothing is stored or written down, and everything after that goes from the browser to GitHub directly.
use serde_json::{json, Value};
use std::process::Command;
use std::time::Duration;

/// The GitHub App people connect through: its client id, and its name in addresses. Both are public by design; this way of
/// connecting needs no secret. Another one can be set with HELPERBOT_GITHUB_APP="id:name"; empty turns connecting off.
const APP: &str = "Iv23liMwn0vXJzoKR6OL:helper-bot-companion";

pub fn app() -> Option<(String, String)> {
    let both = std::env::var("HELPERBOT_GITHUB_APP").unwrap_or_else(|_| APP.into());
    let (id, name) = both.trim().split_once(':')?;
    let fine = |s: &str| (3..=100).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    (fine(id) && fine(name)).then(|| (id.into(), name.into()))
}

/// Where GitHub is. Only the tests put something else here.
pub fn site() -> String { std::env::var("HELPERBOT_GITHUB_SITE").ok().filter(|s| s.starts_with("http://127.0.0.1:")).unwrap_or_else(|| "https://github.com".into()) }

fn post(path: &str, form: &[(&str, &str)]) -> Result<Value, String> {
    let gone = || "GitHub can't be reached right now. Try again in a minute.".to_string();
    let r = ureq::AgentBuilder::new().timeout(Duration::from_secs(20)).try_proxy_from_env(site().starts_with("https:")).redirects(0).build()
        .post(&format!("{}{path}", site())).set("Accept", "application/json").send_form(form).map_err(|_| gone())?;
    let mut text = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(r.into_reader(), 64 * 1024), &mut text).map_err(|_| gone())?;
    serde_json::from_str(&text).map_err(|_| gone())
}

/// A new code for the visitor to type in at GitHub.
pub fn code() -> Result<Value, String> {
    let (id, _) = app().ok_or("This copy of Helper Bot isn't set up for connecting GitHub.")?;
    let v = post("/login/device/code", &[("client_id", &id)])?;
    if v["device_code"].as_str().is_none() { return Err("GitHub didn't give out a code. Try again in a minute.".into()); }
    Ok(json!({"device_code": v["device_code"], "user_code": v["user_code"], "verification_uri": v["verification_uri"], "expires_in": v["expires_in"], "interval": v["interval"]}))
}

/// Has the visitor typed it in yet? The long-lived second key that GitHub sends along is dropped here.
pub fn token(device_code: &str) -> Result<Value, String> {
    let (id, _) = app().ok_or("This copy of Helper Bot isn't set up for connecting GitHub.")?;
    if device_code.is_empty() || device_code.len() > 200 || !device_code.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)) { return Err("That isn't a code from GitHub.".into()); }
    let v = post("/login/oauth/access_token", &[("client_id", &id), ("device_code", device_code), ("grant_type", "urn:ietf:params:oauth:grant-type:device_code")])?;
    Ok(match v["access_token"].as_str() { Some(t) => json!({"access_token": t, "expires_in": v["expires_in"]}), None => json!({"error": v["error"]}) })
}

/// The key a page sent along, if it looks like one of GitHub's.
pub fn key(v: &Value) -> Option<String> {
    v["token"].as_str().filter(|t| t.len() >= 8 && t.len() < 300 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')).map(String::from)
}

/// Lets git open a private project with the visitor's key. It goes in through the environment: other programs on the
/// computer can read what a command was started with. Git sends it to GitHub and nowhere else, and doesn't keep it.
pub fn unlock(git: &mut Command, key: &str) {
    let header = format!("Authorization: Basic {}", base64(format!("x-access-token:{key}").as_bytes()));
    git.env("GIT_CONFIG_COUNT", "1").env("GIT_CONFIG_KEY_0", format!("http.{}/.extraHeader", site())).env("GIT_CONFIG_VALUE_0", header);
}

pub fn base64(b: &[u8]) -> String {
    let t = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    b.chunks(3).flat_map(|c| { let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32; (0..4).map(move |i| if i <= c.len() { t[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' }) }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_what_github_gives_out_is_passed_on() {
        assert!(APP.split_once(':').is_some_and(|(id, name)| id.starts_with("Iv") && name == name.to_lowercase() && !name.contains(' ')));
        assert_eq!(base64(b"x-access-token:ab"), "eC1hY2Nlc3MtdG9rZW46YWI=");
        assert!(token("dev code").is_err() && token("").is_err());
        assert_eq!(key(&json!({"token": "ghu_abcDEF123"})).as_deref(), Some("ghu_abcDEF123"));
        for bad in ["short", "ghu_abc\r\nX: y", "ghu_abc def1"] { assert!(key(&json!({"token": bad})).is_none(), "{bad}"); }
        let mut c = Command::new("git");
        unlock(&mut c, "ghu_abcDEF123");
        assert!(c.get_args().next().is_none() && c.get_envs().any(|(_, v)| v.is_some_and(|v| v.to_string_lossy().starts_with("Authorization: Basic "))));
    }
}
