//! The finding record every check produces, and small text helpers shared by all modules.

use fancy_regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const SEVERITY_ORDER: [&str; 4] = ["critical", "high", "medium", "low"];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Finding {
    pub id: String,
    pub rule: String,
    pub title: String,
    pub severity: String,
    #[serde(default)]
    pub cwe: String,
    #[serde(default)]
    pub owasp: String,
    pub file: String,
    #[serde(default)]
    pub line: usize,
    #[serde(default)]
    pub snippet: String,
    #[serde(default)]
    pub explain: String,
    #[serde(default)]
    pub fix: String,
    #[serde(default)]
    pub fixer: Option<String>,
    #[serde(default = "report_mode")]
    pub mode: String,
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_groups: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitigated_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested: Option<String>,
}

fn report_mode() -> String {
    "report".into()
}

/// The fixed part of a rule that `make` turns into a finding.
#[derive(Debug, Clone, Default)]
pub struct RuleInfo<'a> {
    pub id: &'a str,
    pub title: &'a str,
    pub severity: &'a str,
    pub cwe: &'a str,
    pub owasp: &'a str,
    pub explain: &'a str,
    pub fix: &'a str,
    pub fixer: Option<&'a str>,
    pub mode: &'a str,
}

impl Finding {
    pub fn make(r: &RuleInfo, file: &str, line: usize, snippet: &str, source: &str) -> Finding {
        Finding {
            id: format!("{}:{}:{}", r.id, file, line),
            rule: r.id.to_string(),
            title: r.title.to_string(),
            severity: r.severity.to_string(),
            cwe: r.cwe.to_string(),
            owasp: r.owasp.to_string(),
            file: file.to_string(),
            line,
            snippet: take(snippet, 200),
            explain: r.explain.to_string(),
            fix: r.fix.to_string(),
            fixer: r.fixer.map(str::to_string),
            mode: if r.mode.is_empty() { "report".into() } else { r.mode.to_string() },
            source: source.to_string(),
            ..Default::default()
        }
    }

    pub fn loc(&self) -> String {
        if self.line > 0 {
            format!("{}:{}", self.file, self.line)
        } else {
            self.file.clone()
        }
    }
}

pub fn severity_rank(s: &str) -> usize {
    SEVERITY_ORDER.iter().position(|x| *x == s).unwrap_or(9)
}

/// First `n` characters (not bytes).
pub fn take(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Compile a pattern that is known to be valid (all patterns in this crate are constants).
pub fn rx(p: &str) -> Regex {
    Regex::new(p).unwrap_or_else(|e| panic!("bad pattern {p}: {e}"))
}

pub fn is_match(re: &Regex, s: &str) -> bool {
    re.is_match(s).unwrap_or(false)
}

pub fn find<'t>(re: &Regex, s: &'t str) -> Option<fancy_regex::Captures<'t>> {
    re.captures(s).ok().flatten()
}

/// Lines as Python's str.splitlines() would give them for ordinary text (\n, \r\n, \r).
pub fn lines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let (mut start, mut i) = (0, 0);
    while i < b.len() {
        if b[i] == b'\n' || b[i] == b'\r' {
            out.push(&text[start..i]);
            if b[i] == b'\r' && i + 1 < b.len() && b[i + 1] == b'\n' {
                i += 1;
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < b.len() {
        out.push(&text[start..]);
    }
    out
}

/// Python's os.path.splitext(...)[1].lower() on the file name.
pub fn ext(rel: &str) -> String {
    let name = basename(rel);
    let trimmed = name.trim_start_matches('.');
    match trimmed.rfind('.') {
        Some(i) => trimmed[i..].to_lowercase(),
        None => String::new(),
    }
}

pub fn basename(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

pub fn dirname(rel: &str) -> &str {
    match rel.rfind('/') {
        Some(i) => &rel[..i],
        None => "",
    }
}

pub fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// Read a file as text, dropping bytes that are not valid UTF-8 (like Python's errors="ignore").
pub fn read_text(root: &Path, rel: &str) -> String {
    match std::fs::read(root.join(rel)) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).replace('\u{FFFD}', ""),
        },
        Err(_) => String::new(),
    }
}

/// Python's round(): halves go to the even neighbour.
pub fn py_round(x: f64) -> i64 {
    x.round_ties_even() as i64
}

pub fn score(findings: &[&Finding]) -> i64 {
    let penalty: i64 = findings
        .iter()
        .map(|f| match f.severity.as_str() {
            "critical" => 10,
            "high" => 6,
            "medium" => 3,
            _ => 1,
        })
        .sum();
    py_round(100.0 * 40.0 / (40.0 + penalty as f64))
}

pub fn counts(findings: &[&Finding]) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    for s in SEVERITY_ORDER {
        m.insert(s.into(), findings.iter().filter(|f| f.severity == s).count().into());
    }
    m
}

pub fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#x27;"),
            _ => o.push(c),
        }
    }
    o
}
