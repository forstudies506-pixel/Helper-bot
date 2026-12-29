//! Leaked-credential detection: current files, committed .env files and git history.
//!
//! Three rules this module never breaks:
//!   1. The secret value itself never leaves this file. A `Leak` carries only a masked preview and
//!      a one-way fingerprint used to tell two leaks apart.
//!   2. A key is never tried against its provider. Whether it still works is for the owner to check.
//!   3. Patterns use the linear-time `regex` engine, because the input is somebody else's repository.
use crate::model::{finding, Finding};
use crate::util::{basename, extension, program};
use aho_corasick::AhoCorasick;
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub struct Detector {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: &'static str,
    /// Group 1 is the secret.
    pattern: &'static str,
    /// Minimum Shannon entropy (bits per character); 0 when the format alone is proof enough.
    entropy: f64,
    pub revoke_url: &'static str,
    pub revoke: &'static str,
}

const fn d(id: &'static str, name: &'static str, severity: &'static str, pattern: &'static str, entropy: f64, revoke_url: &'static str, revoke: &'static str) -> Detector {
    Detector { id, name, severity, pattern, entropy, revoke_url, revoke }
}

// Order matters: where two patterns match the same text, the first one names it.
pub const DETECTORS: &[Detector] = &[
    d("SEC-PRIVKEY", "Private key", "critical", r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)", 0.0, "",
      "Generate a new key pair, install the new public key wherever the old one was trusted, then remove the old one."),
    d("SEC-ANTHROPIC", "Anthropic API key", "critical", r"\b(sk-ant-[a-z0-9]+-[A-Za-z0-9_\-]{40,})", 3.0, "https://console.anthropic.com/settings/keys",
      "Delete the key in the Anthropic Console and create a new one."),
    d("SEC-OPENROUTER", "OpenRouter API key", "critical", r"\b(sk-or-v1-[0-9a-f]{64})\b", 3.0, "https://openrouter.ai/settings/keys",
      "Delete the key in OpenRouter and create a new one."),
    d("SEC-OPENAI", "OpenAI API key", "critical", r"\b(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}))", 3.0, "https://platform.openai.com/api-keys",
      "Revoke the key in the OpenAI dashboard, create a new one, and check usage for calls you didn't make."),
    d("SEC-GROQ", "Groq API key", "high", r"\b(gsk_[A-Za-z0-9]{50,60})\b", 3.0, "https://console.groq.com/keys", "Delete the key in the Groq console and create a new one."),
    d("SEC-HUGGINGFACE", "Hugging Face token", "high", r"\b(hf_[A-Za-z0-9]{34,40})\b", 3.0, "https://huggingface.co/settings/tokens", "Invalidate the token in Hugging Face settings and create a new one."),
    d("SEC-REPLICATE", "Replicate token", "high", r"\b(r8_[A-Za-z0-9]{37,40})\b", 3.0, "https://replicate.com/account/api-tokens", "Disable the token in Replicate and create a new one."),
    d("SEC-AWS", "AWS access key", "critical", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", 0.0, "https://console.aws.amazon.com/iam/home#/security_credentials",
      "Make the key inactive in IAM, create a new one, then delete the old one. Check CloudTrail for use you don't recognise."),
    d("SEC-AWS-SECRET", "AWS secret access key", "critical", r#"(?i)aws[a-z0-9_.\-]{0,20}secret[a-z0-9_.\-]{0,20}["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})(?:["'\s,;]|$)"#, 3.5, "https://console.aws.amazon.com/iam/home#/security_credentials",
      "Make the key pair inactive in IAM, create a new one, then delete the old one."),
    d("SEC-GITHUB", "GitHub token", "critical", r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b", 3.0, "https://github.com/settings/tokens",
      "Delete the token in GitHub settings, create a new one with fewer permissions, and review the security log."),
    d("SEC-GITLAB", "GitLab token", "critical", r"\b(glpat-[A-Za-z0-9_\-]{20,})", 3.0, "https://gitlab.com/-/user_settings/personal_access_tokens", "Revoke the token in GitLab and create a new one."),
    d("SEC-NPM", "npm access token", "critical", r"\b(npm_[A-Za-z0-9]{36})\b", 3.0, "https://www.npmjs.com/settings/~/tokens", "Delete the token on npmjs.com, create a new one, and check no unexpected version was published."),
    d("SEC-PYPI", "PyPI token", "critical", r"\b(pypi-AgE[A-Za-z0-9_\-]{50,})", 3.0, "https://pypi.org/manage/account/", "Remove the token on pypi.org, create a new one, and check no unexpected version was published."),
    d("SEC-STRIPE", "Stripe live key", "critical", r"\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\b", 3.0, "https://dashboard.stripe.com/apikeys", "Roll the key in the Stripe dashboard and review recent payments and payouts."),
    d("SEC-STRIPE-WEBHOOK", "Stripe webhook secret", "high", r"\b(whsec_[A-Za-z0-9+/=]{24,})", 3.0, "https://dashboard.stripe.com/webhooks", "Roll the endpoint's signing secret in the Stripe dashboard."),
    d("SEC-STRIPE-TEST", "Stripe test key", "low", r"\b((?:sk|rk)_test_[0-9a-zA-Z]{20,})\b", 3.0, "https://dashboard.stripe.com/test/apikeys", "Test keys can't move real money. Roll it when convenient and keep it out of the code."),
    d("SEC-RAZORPAY", "Razorpay live key ID", "medium", r"\b(rzp_live_[A-Za-z0-9]{14})\b", 2.5, "https://dashboard.razorpay.com/app/website-app-settings/api-keys", "The ID alone is not secret, but its secret is often nearby. If the secret was exposed too, regenerate the key."),
    d("SEC-GOOGLE-OAUTH", "Google OAuth client secret", "critical", r"\b(GOCSPX-[A-Za-z0-9_\-]{28})", 3.0, "https://console.cloud.google.com/apis/credentials", "Reset the client secret in Google Cloud credentials."),
    d("SEC-GOOGLE", "Google API key", "high", r"\b(AIza[0-9A-Za-z_\-]{35})", 3.0, "https://console.cloud.google.com/apis/credentials",
      "If this is a Firebase or Maps key used in a web page it is meant to be public: restrict it to your domain and APIs. Otherwise, or if it can call Gemini or other paid APIs, delete it and create a new one."),
    d("SEC-SLACK", "Slack token", "high", r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})", 2.5, "https://api.slack.com/apps", "Revoke the token in the Slack app's settings and reinstall the app."),
    d("SEC-SLACK-WEBHOOK", "Slack webhook URL", "medium", r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})", 0.0, "https://api.slack.com/apps", "Remove the webhook in the Slack app's settings and add a new one."),
    d("SEC-DISCORD-WEBHOOK", "Discord webhook URL", "medium", r"(https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d{15,}/[A-Za-z0-9_\-]{50,})", 0.0, "", "Delete the webhook in the Discord channel's Integrations settings and create a new one."),
    d("SEC-DISCORD", "Discord bot token", "critical", r"\b([MNO][A-Za-z\d_\-]{23,27}\.[\w\-]{6}\.[\w\-]{27,40})\b", 3.8, "https://discord.com/developers/applications", "Reset the bot token in the Discord developer portal."),
    d("SEC-TELEGRAM", "Telegram bot token", "high", r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})", 3.0, "https://t.me/BotFather", "Send /revoke to @BotFather to replace the token."),
    d("SEC-SENDGRID", "SendGrid API key", "high", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})", 3.0, "https://app.sendgrid.com/settings/api_keys", "Delete the key in SendGrid and create a new one."),
    d("SEC-RESEND", "Resend API key", "high", r"\b(re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24})\b", 3.0, "https://resend.com/api-keys", "Delete the key in Resend and create a new one."),
    d("SEC-MAILGUN", "Mailgun API key", "high", r"\b(key-[0-9a-f]{32})\b", 3.0, "https://app.mailgun.com/settings/api_security", "Delete the key in Mailgun and create a new one."),
    d("SEC-TWILIO", "Twilio API key", "medium", r"\b(SK[0-9a-f]{32})\b", 3.0, "https://console.twilio.com/", "Delete the API key in the Twilio console and create a new one."),
    d("SEC-DIGITALOCEAN", "DigitalOcean token", "critical", r"\b(do[opr]_v1_[0-9a-f]{64})\b", 3.0, "https://cloud.digitalocean.com/account/api/tokens", "Delete the token in DigitalOcean and create a new one."),
    d("SEC-SHOPIFY", "Shopify token", "critical", r"\b(shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32})\b", 3.0, "https://admin.shopify.com/", "Uninstall or rotate the app's credentials in Shopify."),
    d("SEC-SUPABASE", "Supabase secret key", "critical", r"\b(sb_secret_[A-Za-z0-9_\-]{20,}|sbp_[0-9a-f]{40})\b", 3.0, "https://supabase.com/dashboard", "Revoke the key in the Supabase dashboard and create a new one."),
    d("SEC-DB-URL", "Database URL with password", "critical", r#"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)(?:\+\w+)?://[^\s:/@'"`<>]*:[^\s@/'"`<>]{3,}@[^\s'"`<>/]+)"#, 0.0, "",
      "Change the database user's password and limit which addresses can connect."),
    d("SEC-JWT", "Signed token (JWT)", "medium", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,})", 3.0, "", "If the token can still be used, sign the user out or change the signing secret so it stops working."),
];

const GENERIC_ID: &str = "SEC-GENERIC";
const ENV_ID: &str = "SEC-ENV-COMMITTED";

/// Where to go, and what to do there, for a rule id.
pub fn guidance(rule: &str) -> (&'static str, &'static str) {
    DETECTORS.iter().find(|x| x.id == rule).map(|x| (x.revoke_url, x.revoke)).unwrap_or(("", "Change this password or key where it was issued, then store the new one outside the code."))
}

const GENERIC: &str = r#"(?i)\b[\w-]*(?:api[_-]?key|secret|passw(?:or)?d|pwd|token|access[_-]?key)[\w-]*\b["']?\s*(?::|=|=>)\s*["']([^'"\s]{8,200})["']"#;

/// Text that must be present before a detector's pattern is worth running. Checking all of these
/// at once is far cheaper than any regex, and almost every line of code contains none of them.
const HINTS: &[(&str, &str)] = &[
    ("-----BEGIN", "SEC-PRIVKEY"), ("sk-ant-", "SEC-ANTHROPIC"), ("sk-or-", "SEC-OPENROUTER"), ("sk-proj-", "SEC-OPENAI"), ("sk-svcacct-", "SEC-OPENAI"),
    ("sk-admin-", "SEC-OPENAI"), ("T3BlbkFJ", "SEC-OPENAI"), ("gsk_", "SEC-GROQ"), ("hf_", "SEC-HUGGINGFACE"), ("r8_", "SEC-REPLICATE"), ("AKIA", "SEC-AWS"),
    ("ASIA", "SEC-AWS"), ("aws", "SEC-AWS-SECRET"), ("AWS", "SEC-AWS-SECRET"), ("Aws", "SEC-AWS-SECRET"), ("ghp_", "SEC-GITHUB"), ("gho_", "SEC-GITHUB"), ("ghu_", "SEC-GITHUB"), ("ghs_", "SEC-GITHUB"),
    ("ghr_", "SEC-GITHUB"), ("github_pat_", "SEC-GITHUB"), ("glpat-", "SEC-GITLAB"), ("npm_", "SEC-NPM"), ("pypi-AgE", "SEC-PYPI"), ("k_live_", "SEC-STRIPE"),
    ("whsec_", "SEC-STRIPE-WEBHOOK"), ("k_test_", "SEC-STRIPE-TEST"), ("rzp_live_", "SEC-RAZORPAY"), ("GOCSPX-", "SEC-GOOGLE-OAUTH"), ("AIza", "SEC-GOOGLE"),
    ("xox", "SEC-SLACK"), ("hooks.slack.com", "SEC-SLACK-WEBHOOK"), ("/api/webhooks/", "SEC-DISCORD-WEBHOOK"), (":AA", "SEC-TELEGRAM"), ("SG.", "SEC-SENDGRID"),
    ("re_", "SEC-RESEND"), ("key-", "SEC-MAILGUN"), ("SK", "SEC-TWILIO"), ("_v1_", "SEC-DIGITALOCEAN"), ("shp", "SEC-SHOPIFY"), ("sb_secret_", "SEC-SUPABASE"),
    ("sbp_", "SEC-SUPABASE"), ("eyJ", "SEC-JWT"),
];

struct Engine {
    hints: AhoCorasick,
    hint_to: Vec<usize>,
    words: AhoCorasick,
    db_url: usize,
    discord: usize,
    each: Vec<Regex>,
    generic: Regex,
    env: Regex,
    placeholder: Regex,
}

fn index_of(id: &str) -> usize {
    DETECTORS.iter().position(|x| x.id == id).expect("known detector")
}

fn engine() -> &'static Engine {
    static E: OnceLock<Engine> = OnceLock::new();
    E.get_or_init(|| Engine {
        hints: AhoCorasick::new(HINTS.iter().map(|h| h.0)).unwrap(),
        hint_to: HINTS.iter().map(|h| index_of(h.1)).collect(),
        words: AhoCorasick::builder().ascii_case_insensitive(true).build(["key", "secret", "passw", "pwd", "token"]).unwrap(),
        db_url: index_of("SEC-DB-URL"),
        discord: index_of("SEC-DISCORD"),
        each: DETECTORS.iter().map(|x| Regex::new(x.pattern).expect(x.id)).collect(),
        generic: Regex::new(GENERIC).unwrap(),
        env: Regex::new(r#"^\s*(?:export\s+)?([A-Z0-9_]*(?:KEY|SECRET|PASSWORD|PASS|TOKEN|CREDENTIALS?)[A-Z0-9_]*)\s*=\s*["']?([^\s"'#]{4,400})"#).unwrap(),
        placeholder: Regex::new(r"(?i)example|placeholder|change.?(?:me|this|it)|dummy|x{4,}|\*{3}|\.{3}|your[_\-]|_here\b|<|>|\$\{|\{\{|process\.env|os\.environ|getenv|^(?:test|none|null|true|false|undefined|password|secret|token)$").unwrap(),
    })
}

fn entropy(s: &str) -> f64 {
    let mut counts: HashMap<char, f64> = HashMap::new();
    let mut n = 0.0;
    for c in s.chars() {
        *counts.entry(c).or_default() += 1.0;
        n += 1.0;
    }
    counts.values().map(|c| { let p = c / n; -p * p.log2() }).sum()
}

#[derive(Clone, Copy, PartialEq)]
enum Kind { Known(usize), Generic, Env }

struct Hit { kind: Kind, start: usize, end: usize, name: Option<String>, severity: &'static str }

fn jwt_severity(token: &str) -> Option<&'static str> {
    // Supabase's "anon" JWT is published on purpose; its "service_role" JWT bypasses every rule.
    let payload = b64url(token.split('.').nth(1)?)?;
    if payload.contains("\"service_role\"") { return Some("critical"); }
    if payload.contains("\"anon\"") && payload.contains("\"role\"") { return None; }
    Some("medium")
}

fn b64url(s: &str) -> Option<String> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for b in s.bytes() {
        let v = match b { b'A'..=b'Z' => b - b'A', b'a'..=b'z' => b - b'a' + 26, b'0'..=b'9' => b - b'0' + 52, b'-' | b'+' => 62, b'_' | b'/' => 63, _ => return None };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); acc &= (1 << bits) - 1; }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// The password part of scheme://user:password@host.
fn url_password(url: &str) -> Option<(usize, usize)> {
    let auth = url.find("://")? + 3;
    let at = auth + url[auth..].find('@')?;
    let colon = auth + url[auth..at].find(':')? + 1;
    Some((colon, at))
}

fn hits(line: &str, env_file: bool) -> Vec<Hit> {
    let e = engine();
    let mut out: Vec<Hit> = Vec::new();
    let overlaps = |out: &Vec<Hit>, s: usize, t: usize| out.iter().any(|h| s < h.end && h.start < t);
    let mut run = [false; DETECTORS.len()];
    for m in e.hints.find_overlapping_iter(line) { run[e.hint_to[m.pattern().as_usize()]] = true; }
    run[e.db_url] = line.contains("://") && line.contains('@');
    // Discord tokens have no prefix, only a shape: three dotted parts, 59 characters or more.
    run[e.discord] = line.len() >= 58 && line.contains('.') && line.bytes().any(|b| matches!(b, b'M' | b'N' | b'O'));
    for i in (0..DETECTORS.len()).filter(|i| run[*i]) {
        let det = &DETECTORS[i];
        for caps in e.each[i].captures_iter(line) {
            let m = match caps.get(1) { Some(m) => m, None => continue };
            let v = m.as_str();
            let mut severity = det.severity;
            if det.entropy > 0.0 && entropy(v) < det.entropy { continue; }
            if det.id == "SEC-DB-URL" {
                let pw = url_password(v).map(|(a, b)| &v[a..b]).unwrap_or("");
                let host = v.rsplit('@').next().unwrap_or("");
                if e.placeholder.is_match(pw) || pw.starts_with('$') || pw.starts_with('%') || pw.starts_with('{') { continue; }
                if ["localhost", "127.0.0.1", "0.0.0.0", "db", "postgres", "mysql", "mongo", "redis", "host"].contains(&host.split(':').next().unwrap_or("")) { severity = "low"; }
            } else if det.id == "SEC-JWT" {
                match jwt_severity(v) { Some(s) => severity = s, None => continue }
            } else if det.id == "SEC-PRIVKEY" {
                if only_mentions_a_key(line) { continue; }
            } else if e.placeholder.is_match(v) {
                continue;
            }
            if !overlaps(&out, m.start(), m.end()) {
                out.push(Hit { kind: Kind::Known(i), start: m.start(), end: m.end(), name: None, severity });
            }
        }
    }
    if env_file {
        if let Some(c) = e.env.captures(line) {
            let m = c.get(2).unwrap();
            if !e.placeholder.is_match(m.as_str()) && !m.as_str().starts_with('$') && !overlaps(&out, m.start(), m.end()) {
                out.push(Hit { kind: Kind::Env, start: m.start(), end: m.end(), name: Some(c[1].to_string()), severity: "high" });
            }
        }
    } else if line.contains(['"', '\'']) && e.words.is_match(line) {
        for c in e.generic.captures_iter(line) {
            let m = c.get(1).unwrap();
            let public = ["pk_live_", "pk_test_", "$2a$", "$2b$", "$2y$", "$argon2"].iter().any(|p| m.as_str().starts_with(p)); // publishable keys, and hashes rather than passwords
            let name = c.get(0).map(|w| w.as_str().split([':', '=']).next().unwrap_or("")).unwrap_or("");
            if !public && !a_plain_word(name, m.as_str()) && entropy(m.as_str()) >= 3.0 && !e.placeholder.is_match(m.as_str()) && !not_a_value(m.as_str()) && !overlaps(&out, m.start(), m.end()) {
                out.push(Hit { kind: Kind::Generic, start: m.start(), end: m.end(), name: None, severity: "high" });
            }
        }
    }
    out
}

/// `text.replace("-----BEGIN PRIVATE KEY-----", "")` handles keys; it doesn't contain one.
pub fn only_mentions_a_key(line: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r#"PRIVATE KEY(?: BLOCK)?-{0,5}["'`]\s*(?:[,);\]:]|$)|PRIVATE KEY(?: BLOCK)?-{0,5}["'`]\s*(?:in|not|===?|!==?|and|or|&&|\|\|)\b"#).unwrap());
    r.is_match(line)
}

/// Text that sits where a password would, but can't be one: a shell variable, a file path to a secret,
/// or a validation rule such as `required|min:8`.
pub fn not_a_value(v: &str) -> bool {
    let starts = |p: &[&str]| p.iter().any(|x| v.starts_with(x));
    starts(&["$", "%(", "%{", "{{", "/run/secrets", "/etc/", "/var/", "./", "../", "http://", "https://", "vault:", "ssm:", "arn:", "secrets."])
        || (v.contains('_') && v.chars().all(|c| c.is_ascii_uppercase() || c == '_')) // the name of a setting or header
        || (v.contains('|') && ["required", "min:", "max:", "confirmed", "nullable", "string"].iter().any(|w| v.contains(w)))
        || matches!(v.to_ascii_lowercase().trim_end_matches(['.', '!', ':']), "updated" | "secrets" | "tokens" | "passwords" | "credentials" | "invalid" | "incorrect" | "required" | "missing" | "password" | "username" | "changed" | "success" | "failed" | "string" | "notsupplied" | "not-supplied")
}

/// `token: "comment.doc"` in an editor theme, `'x-token': 'default'` in a benchmark: a token that is only small
/// letters and dots is a word, not a key. A password can well be a word, so this is for tokens alone.
pub fn a_plain_word(name: &str, v: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.trim_matches(['"', '\'', ' ']).ends_with("token") && !["secret", "passw", "pwd", "key"].iter().any(|w| n.contains(w))
        && v.len() < 48 && v.split(['.', '-', '_']).all(|w| !w.is_empty() && w.len() <= 16 && w.bytes().all(|b| b.is_ascii_lowercase()))
}

fn preview(v: &str) -> String {
    if v.starts_with("-----BEGIN") { return "-----BEGIN … PRIVATE KEY-----".into(); }
    if let (true, Some((a, _))) = (v.contains("://"), url_password(v)) {
        let host = v.rsplit('@').next().unwrap_or("");
        return format!("{}****@{host}", &v[..a]);
    }
    if v.starts_with("https://") { return format!("{}/****", v.split('/').take(4).collect::<Vec<_>>().join("/")); }
    let n = v.chars().count();
    let keep = if n >= 20 { 6 } else if n > 8 { 3 } else { 0 };
    format!("{}****", v.chars().take(keep).collect::<String>())
}

/// Replace every credential in a piece of text with its masked form.
pub fn redact(text: &str) -> String {
    text.split('\n').map(|line| {
        let mut hs = hits(line, false);
        // `NAME=value` is how keys get pasted into a chat, so treat it as a credential here too.
        for h in hits(line, true) {
            if !hs.iter().any(|x| h.start < x.end && x.start < h.end) { hs.push(h); }
        }
        hs.sort_by_key(|h| std::cmp::Reverse(h.start));
        let mut s = line.to_string();
        for h in hs { s.replace_range(h.start..h.end, &preview(&line[h.start..h.end])); }
        s
    }).collect::<Vec<_>>().join("\n")
}

#[derive(Clone, Serialize)]
pub struct Place {
    pub file: String,
    pub line: usize,
    pub commit: String,
    pub date: String,
}

#[derive(Clone, Serialize)]
pub struct Leak {
    pub rule: String,
    pub name: String,
    pub severity: String,
    pub preview: String,
    /// One-way fingerprint of the value: identifies a leak without revealing it.
    pub fingerprint: String,
    /// True if it is in today's files; false if it only survives in git history.
    pub in_files: bool,
    /// Every place it was found lives in tests, docs or examples.
    pub sample_only: bool,
    /// Our own model thinks every copy of it is a test value or placeholder.
    pub likely_fake: bool,
    pub places: Vec<Place>,
    pub place_count: usize,
    pub revoke_url: String,
    pub revoke: String,
}

#[derive(Default)]
pub struct Leaks { map: HashMap<String, Leak>, order: Vec<String> }

const MAX_PLACES: usize = 5;
const MAX_LEAKS: usize = 300;

fn sample_path(rel: &str) -> bool {
    let l = rel.to_lowercase();
    l.split('/').any(|p| ["test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture", "testdata", "examples", "example", "docs", "mocks", "__mocks__"].contains(&p))
        || l.contains(".test.") || l.contains(".spec.") || l.contains("_test.") || basename(&l).starts_with("test_") || l.ends_with(".md")
}

pub fn is_real_env(rel: &str) -> bool {
    let n = basename(rel).to_lowercase();
    (n == ".env" || n.starts_with(".env.") || n.ends_with(".env")) && !["example", "sample", "template", "dist", "defaults"].iter().any(|w| n.contains(w))
}

impl Leaks {
    fn line(&mut self, rel: &str, lineno: usize, line: &str, commit: Option<(&str, &str)>) {
        if line.contains("helperbot-ignore") { return; }
        for chunk in chunks(line) {
            for h in hits(chunk, is_real_env(rel)) {
                let rule = match h.kind { Kind::Known(i) => DETECTORS[i].id, Kind::Generic => GENERIC_ID, Kind::Env => ENV_ID };
                let fake = crate::verdict::looks_fake(&candidate(chunk, h.start, h.end, rel, rule));
                self.add(rel, lineno, &chunk[h.start..h.end], h, fake, commit);
            }
        }
    }

    fn add(&mut self, rel: &str, lineno: usize, value: &str, h: Hit, fake: bool, commit: Option<(&str, &str)>) {
        // All private-key headers look alike, so the file tells them apart.
        let seed = if value.starts_with("-----BEGIN") { format!("{value}{rel}") } else { value.to_string() };
        let fp: String = Sha256::digest(seed.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
        let sample = sample_path(rel);
        let place = Place { file: rel.into(), line: lineno, commit: commit.map(|c| c.0.chars().take(10).collect()).unwrap_or_default(), date: commit.map(|c| c.1.into()).unwrap_or_default() };
        if let Some(l) = self.map.get_mut(&fp) {
            if commit.is_none() { l.in_files = true; }
            l.sample_only &= sample;
            l.likely_fake &= fake;
            // The same file seen again in history is the same place, not another one.
            if l.places.iter().any(|p| p.file == rel && (commit.is_some() || p.line == lineno)) { return; }
            l.place_count += 1;
            if l.places.len() < MAX_PLACES { l.places.push(place); }
            return;
        }
        if self.map.len() >= MAX_LEAKS { return; }
        let (rule, name) = match h.kind {
            Kind::Known(i) => (DETECTORS[i].id, DETECTORS[i].name.to_string()),
            Kind::Generic => (GENERIC_ID, "Password, key or token".to_string()),
            Kind::Env => (ENV_ID, format!("{} in a committed .env file", h.name.unwrap_or_default())),
        };
        let (url, how) = guidance(rule);
        self.order.push(fp.clone());
        self.map.insert(fp.clone(), Leak {
            rule: rule.into(), name, severity: h.severity.into(), preview: preview(value), fingerprint: fp, in_files: commit.is_none(),
            sample_only: sample, likely_fake: fake, places: vec![place], place_count: 1, revoke_url: url.into(), revoke: how.into(),
        });
    }

    pub fn finish(mut self) -> Vec<Leak> {
        let mut v: Vec<Leak> = self.order.iter().filter_map(|k| self.map.remove(k)).collect();
        for l in &mut v {
            // A key in a test or a README is usually fake, but not always: keep it, further down.
            // The same goes for one our model doubts: it moves down, it never disappears.
            if (l.sample_only || l.likely_fake) && l.severity != "low" { l.severity = "medium".into(); }
        }
        v.sort_by(|a, b| crate::model::severity_rank(&a.severity).cmp(&crate::model::severity_rank(&b.severity)).then(b.in_files.cmp(&a.in_files)));
        v
    }
}

/// Bundled files put a whole app on one line; look at them in overlapping windows.
fn chunks(line: &str) -> Vec<&str> {
    const SIZE: usize = 16_384;
    const OVERLAP: usize = 512;
    if line.len() <= SIZE { return vec![line]; }
    let floor = |mut i: usize| { while !line.is_char_boundary(i) { i -= 1; } i };
    let (mut out, mut at) = (Vec::new(), 0);
    loop {
        let end = floor((at + SIZE).min(line.len()));
        out.push(&line[at..end]);
        if end == line.len() || out.len() > 400 { return out; }
        at = floor(end - OVERLAP);
    }
}

const SKIP_EXT: &[&str] = &[".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".mp4", ".mp3", ".woff", ".woff2", ".ttf", ".otf", ".svg", ".wasm", ".lock", ".csv"];
const SKIP_NAME: &[&str] = &["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "composer.lock", "go.sum"];

fn worth_reading(rel: &str) -> bool {
    !SKIP_EXT.contains(&extension(rel).as_str()) && !SKIP_NAME.contains(&basename(rel)) && !rel.split('/').any(|p| p == "node_modules" || p == ".git" || p == "venv" || p == ".venv" || crate::scope::VENDORED.contains(&p))
}

/// Look through the files as they are now. Unlike the code scan this includes built bundles, key
/// files and config of any extension, because that is where keys end up.
/// `env_is_private` skips .env files (a working folder whose .gitignore keeps them out of git).
pub fn scan_files(root: &str, env_is_private: bool, leaks: &mut Leaks) {
    each_line(root, env_is_private, |rel, n, line| leaks.line(rel, n, line, None));
}

fn each_line(root: &str, env_is_private: bool, mut f: impl FnMut(&str, usize, &str)) {
    let base = Path::new(root);
    let walk = walkdir::WalkDir::new(root).sort_by_file_name().into_iter()
        .filter_entry(|e| e.depth() == 0 || !["node_modules", ".git", "venv", ".venv", "helperbot-out", "helperbot-hardening"].contains(&e.file_name().to_string_lossy().as_ref()));
    for e in walk.flatten() {
        if !e.file_type().is_file() || e.metadata().map(|m| m.len() > 5_000_000).unwrap_or(true) { continue; }
        let rel = match e.path().strip_prefix(base) { Ok(r) => r.to_string_lossy().replace('\\', "/"), Err(_) => continue };
        if !worth_reading(&rel) || (env_is_private && is_real_env(&rel)) { continue; }
        let bytes = match std::fs::read(e.path()) { Ok(b) => b, Err(_) => continue };
        if bytes[..bytes.len().min(8192)].contains(&0) { continue; }
        for (i, line) in String::from_utf8_lossy(&bytes).lines().enumerate() { f(&rel, i + 1, line); }
    }
}

/// A credential with up to 400 bytes of its line on either side.
fn candidate<'a>(line: &'a str, s: usize, e: usize, file: &'a str, rule: &'a str) -> crate::verdict::Candidate<'a> {
    let from = (0..=s.saturating_sub(400)).rev().find(|i| line.is_char_boundary(*i)).unwrap_or(0);
    let to = (e + 400..line.len()).find(|i| line.is_char_boundary(*i)).unwrap_or(line.len());
    crate::verdict::Candidate { value: &line[s..e], before: &line[from..s], after: &line[e..to], file, rule }
}

/// Ask the model about a value another rule found on this line.
pub fn looks_fake(file: &str, line: &str, start: usize, end: usize) -> bool {
    crate::verdict::looks_fake(&candidate(line, start, end, file, GENERIC_ID))
}

/// Training data for `verdict`: where each candidate is and its numbers, never its value.
#[derive(Serialize)]
pub struct Row { pub file: String, pub line: usize, pub start: usize, pub end: usize, pub rule: &'static str, pub severity: &'static str, pub sample: bool, pub fingerprint: String, pub x: Vec<f32> }

/// The same reading, for files that are in memory.
pub fn scan_texts<'a>(files: impl Iterator<Item = (&'a String, &'a String)>, env_is_private: bool, leaks: &mut Leaks) {
    for (rel, text) in files {
        if !worth_reading(rel) || (env_is_private && is_real_env(rel)) { continue; }
        for (i, line) in text.lines().enumerate() { leaks.line(rel, i + 1, line, None); }
    }
}

pub fn training_rows(root: &str) -> Vec<Row> {
    let mut out = Vec::new();
    each_line(root, false, |rel, n, line| {
        for chunk in chunks(line) {
            let base = line[..chunk.as_ptr() as usize - line.as_ptr() as usize].chars().count();
            for h in hits(chunk, is_real_env(rel)) {
                let v = &chunk[h.start..h.end];
                let rule = match h.kind { Kind::Known(i) => DETECTORS[i].id, Kind::Generic => GENERIC_ID, Kind::Env => ENV_ID };
                let start = base + chunk[..h.start].chars().count();
                let c = candidate(chunk, h.start, h.end, rel, rule);
                out.push(Row { file: rel.into(), line: n, start, end: start + v.chars().count(), rule, severity: h.severity, sample: sample_path(rel),
                    fingerprint: Sha256::digest(v.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect(), x: crate::verdict::features(&c).to_vec() });
            }
        }
    });
    out
}

/// The same numbers for places somebody else labelled: (file, line, start, end), counted in characters.
pub fn training_rows_at(root: &str, places: &[(String, usize, usize, usize)]) -> Vec<Row> {
    let mut want: HashMap<(&str, usize), Vec<(usize, usize)>> = HashMap::new();
    for (f, n, a, b) in places { want.entry((f, *n)).or_default().push((*a, *b)); }
    let mut out = Vec::new();
    each_line(root, false, |rel, n, line| {
        for &(a, b) in want.get(&(rel, n)).into_iter().flatten() {
            let at = |i: usize| line.char_indices().nth(i).map(|x| x.0).unwrap_or(line.len());
            let (s, e) = (at(a), at(b));
            if e.saturating_sub(s) < 4 || e - s > 400 { continue; }
            let c = candidate(line, s, e, rel, GENERIC_ID);
            out.push(Row { file: rel.into(), line: n, start: a, end: b, rule: GENERIC_ID, severity: "high", sample: sample_path(rel),
                fingerprint: Sha256::digest(c.value.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect(), x: crate::verdict::features(&c).to_vec() });
        }
    });
    out
}

#[derive(Clone, Serialize, Default)]
pub struct History {
    /// Commits whose changes were read; 0 when there was no history to read.
    pub commits: usize,
    /// Everything available was read: no time limit, no shortened clone.
    pub complete: bool,
    /// Why there was no history to read, when that needs saying.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<&'static str>,
}

/// Read every line ever added, oldest commit first, so a leak is dated from when it began.
/// The repository is untrusted: external diff drivers, text converters and hooks are all off.
pub fn scan_history(root: &str, budget: Duration, leaks: &mut Leaks) -> History {
    let mut h = History::default();
    if !Path::new(root).join(".git").exists() { return h; }
    let git = |args: &[&str]| {
        let mut c = program("git");
        c.args(["-c", if cfg!(windows) { "core.hooksPath=NUL" } else { "core.hooksPath=/dev/null" }, "-c", "core.fsmonitor=false", "-c", "diff.external=", "-C", root]).args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" }).env("GIT_NO_LAZY_FETCH", "1").env("GIT_TERMINAL_PROMPT", "0").stderr(Stdio::null());
        c
    };
    let shallow = git(&["rev-parse", "--is-shallow-repository"]).output().map(|o| o.stdout.starts_with(b"true")).unwrap_or(false);
    let child = git(&["log", "--reverse", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--diff-merges=off", "--src-prefix=a/", "--dst-prefix=b/", "--format=%x01%H %cs"])
        .stdout(Stdio::piped()).spawn();
    let mut child = match child { Ok(c) => c, Err(_) => return h };
    let mut reader = BufReader::with_capacity(1 << 16, child.stdout.take().unwrap());
    let start = Instant::now();
    let (mut sha, mut date, mut file, mut lineno, mut read, mut in_hunk) = (String::new(), String::new(), None::<String>, 0usize, 0u64, false);
    let mut buf = Vec::new();
    let mut stopped = false;
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) { Ok(0) => break, Ok(n) => read += n as u64, Err(_) => { stopped = true; break; } }
        if start.elapsed() > budget || read > 1_500_000_000 { stopped = true; break; }
        let text = String::from_utf8_lossy(&buf);
        let text = text.trim_end_matches(['\n', '\r']);
        if let Some(head) = text.strip_prefix('\u{1}') {
            let mut p = head.split(' ');
            sha = p.next().unwrap_or("").into();
            date = p.next().unwrap_or("").into();
            h.commits += 1;
            in_hunk = false;
        } else if text.starts_with("diff --git ") {
            in_hunk = false;
            file = None;
        } else if !in_hunk && text.starts_with("+++ ") {
            file = text[4..].trim_matches('"').trim_end_matches('\t').strip_prefix("b/").filter(|f| worth_reading(f)).map(|s| s.to_string());
        } else if text.starts_with("@@ ") {
            in_hunk = true;
            lineno = text.split('+').nth(1).and_then(|s| s.split([',', ' ']).next()).and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if in_hunk && text.starts_with('+') {
            if let Some(f) = &file { leaks.line(f, lineno, &text[1..], Some((&sha, &date))); }
            lineno += 1;
        }
    }
    drop(reader);
    if stopped { let _ = child.kill(); }
    let ok = child.wait().map(|s| s.success()).unwrap_or(false);
    h.complete = !stopped && !shallow && ok;
    h
}

/// Turn leaks into ordinary findings, so they count towards the score and appear in the report.
/// `known` is what the code scan already found; the same key on the same line isn't counted twice.
pub fn to_findings(leaks: &[Leak], known: &[Finding]) -> Vec<Finding> {
    let mut out = Vec::new();
    for l in leaks {
        let covered = l.in_files && l.places.iter().any(|p| known.iter().any(|f| f.file == p.file && f.line == p.line && (f.rule.starts_with("SEC-") || f.cwe == "CWE-798")));
        if covered { continue; }
        let p = &l.places[0];
        let title = if l.in_files { format!("{} exposed in the repository", l.name) } else { format!("{} still readable in git history", l.name) };
        let explain = if l.in_files { "Anyone who can see this repository can copy this credential and use it.".to_string() }
            else { format!("It was deleted from the files, but commit {} still contains it. Anyone who clones the repository can read it.", p.commit) };
        let mut f = finding(&l.rule, &l.severity, "CWE-798", "A07 Identification and Authentication Failures", &title, &explain, &l.revoke, &p.file, p.line, &l.preview, None, "report", "secrets");
        f.id = format!("{}:{}", l.rule, l.fingerprint);
        out.push(f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    // Keys are assembled at run time so this file never contains one.
    fn fake(prefix: &str, n: usize) -> String {
        let abc = b"aB3dE5fG7hJ9kL2mN4pQ6rS8tU1vW0xYzC";
        format!("{prefix}{}", (0..n).map(|i| abc[(i * 7 + i / 5) % abc.len()] as char).collect::<String>())
    }
    fn rules(line: &str, file: &str) -> Vec<String> {
        let mut l = Leaks::default();
        l.line(file, 1, line, None);
        l.finish().into_iter().map(|x| x.rule).collect()
    }

    #[test]
    fn recognises_provider_keys() {
        let hex = |p: &str, n: usize| format!("{p}{}", "0f1e2d3c4b5a69788796a5b4c3d2e1f0".chars().cycle().take(n).collect::<String>());
        for (want, key) in [
            ("SEC-OPENAI", fake("sk-proj-", 60)), ("SEC-ANTHROPIC", fake("sk-ant-api03-", 90)), ("SEC-GITHUB", fake("ghp_", 36)), ("SEC-GITHUB", fake("github_pat_", 82)),
            ("SEC-STRIPE", fake("sk_live_", 24)), ("SEC-NPM", fake("npm_", 36)), ("SEC-GOOGLE", fake("AIza", 35)), ("SEC-GROQ", fake("gsk_", 52)),
            ("SEC-HUGGINGFACE", fake("hf_", 34)), ("SEC-GITLAB", fake("glpat-", 20)), ("SEC-RAZORPAY", fake("rzp_live_", 14)), ("SEC-DIGITALOCEAN", hex("dop_v1_", 64)),
            ("SEC-TELEGRAM", fake("123456789:AA", 33)), ("SEC-SENDGRID", format!("{}{}", fake("SG.", 22), fake(".", 43))), ("SEC-OPENROUTER", hex("sk-or-v1-", 64)),
        ] {
            assert_eq!(rules(&format!("const k = '{key}';"), "src/a.js"), vec![want], "{want}");
        }
        assert_eq!(rules(&format!("DATABASE_URL=postgres://app:{}@db.acme.io:5432/app", "h7Kq92xLm"), "config.txt"), vec!["SEC-DB-URL"]);
    }

    #[test]
    fn every_detector_can_be_reached() {
        for (i, x) in DETECTORS.iter().enumerate() {
            let by_shape = x.id == "SEC-DB-URL" || x.id == "SEC-DISCORD";
            assert!(by_shape || engine().hint_to.contains(&i), "{} has no hint, so it would never run", x.id);
        }
    }

    #[test]
    fn ignores_placeholders_and_ordinary_code() {
        for line in ["apiKey: 'your_api_key_here'", "const token = process.env.API_TOKEN;", "password = 'changeme-now'", "key = 'AKIAIOSFODNN7EXAMPLE'",
                     "postgres://user:${DB_PASS}@host/db", "const secretariat = 'a long ordinary sentence'", "OPENAI_API_KEY=sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                     "<input type='password' placeholder='password'>", "https://github.com/a/b"] {
            assert!(rules(line, "src/a.js").is_empty(), "false alarm: {line}");
        }
        assert!(rules("API_KEY=", ".env").is_empty());
        assert!(rules("API_KEY=h7Kq92xLm4", ".env.example").is_empty());
        assert_eq!(rules("API_KEY=h7Kq92xLm4", ".env"), vec!["SEC-ENV-COMMITTED"]);
    }

    #[test]
    fn redaction_removes_every_secret_on_a_line() {
        let (a, b) = (fake("sk_live_", 30), fake("ghp_", 36));
        let r = redact(&format!("my keys: {a} and {b}\nDB_PASSWORD=h7Kq92xLm4zz"));
        assert!(!r.contains(&a[14..]) && !r.contains(&b[10..]) && !r.contains("h7Kq92xLm4zz"), "{r}");
        assert_eq!(redact("why is my score low?"), "why is my score low?");
    }

    #[test]
    fn finds_a_key_deleted_from_the_files_but_not_from_history() {
        let dir = std::env::temp_dir().join(format!("hb-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |a: &[&str]| assert!(Command::new("git").arg("-C").arg(&dir).args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]).args(a).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success());
        git(&["init", "-q"]);
        let (gone, live) = (fake("ghp_", 36), fake("npm_", 36));
        std::fs::write(dir.join("a.js"), format!("const t = '{gone}';\n")).unwrap();
        std::fs::write(dir.join(".gitignore"), ".env\n").unwrap();
        std::fs::write(dir.join(".env"), "SESSION_SECRET=h7Kq92xLm4zz\n").unwrap();
        git(&["add", "-A", "-f"]);
        git(&["commit", "-qm", "one"]);
        std::fs::write(dir.join("a.js"), format!("const t = '{live}';\n")).unwrap();
        git(&["commit", "-qam", "two"]);
        let root = dir.to_str().unwrap();
        let mut l = Leaks::default();
        scan_files(root, false, &mut l);
        let h = scan_history(root, Duration::from_secs(20), &mut l);
        let v = l.finish();
        assert_eq!((h.commits, h.complete), (2, true));
        let by = |r: &str| v.iter().find(|x| x.rule == r).unwrap_or_else(|| panic!("missing {r}"));
        assert!(!by("SEC-GITHUB").in_files && by("SEC-NPM").in_files);
        // Listed in .gitignore, but committed anyway: this used to be missed.
        assert!(by("SEC-ENV-COMMITTED").in_files);
        let json = serde_json::to_string(&v).unwrap();
        for s in [&gone[10..], &live[10..], "h7Kq92xLm4zz"] { assert!(!json.contains(s), "a secret value escaped"); }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
