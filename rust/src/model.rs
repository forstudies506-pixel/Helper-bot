//! The one shape every check produces: a Finding.
use serde::{Deserialize, Serialize};

pub const SEVERITY_ORDER: [&str; 4] = ["critical", "high", "medium", "low"];

pub fn severity_weight(sev: &str) -> u32 {
    match sev {
        "critical" => 10,
        "high" => 6,
        "medium" => 3,
        _ => 1,
    }
}

pub fn severity_rank(sev: &str) -> usize {
    SEVERITY_ORDER.iter().position(|s| *s == sev).unwrap_or(9)
}

/// Round half to even, like Python's round(), so scores match the reference tool.
pub fn py_round(x: f64) -> i64 {
    let f = x.floor();
    let diff = x - f;
    if (diff - 0.5).abs() < 1e-9 {
        let fi = f as i64;
        if fi % 2 == 0 {
            fi
        } else {
            fi + 1
        }
    } else {
        x.round() as i64
    }
}

/// What the open findings weigh: (small ones, everything else). The page uses it to leave out what someone marked as harmless.
pub fn weight(f: &Finding) -> (u32, u32) { if f.severity == "low" || f.sure == "check" { (1, 0) } else { (0, severity_weight(&f.severity)) } }

pub fn score(findings: &[Finding]) -> i64 {
    let counted = || findings.iter().filter(|f| f.counts());
    // Fifty small remarks don't add up to a serious hole, so the low ones together count for little.
    // The same goes for what only needs a look by hand.
    let (low, rest) = counted().map(weight).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    let penalty = low.min(10) + rest;
    let score = py_round(100.0 * 40.0 / (40.0 + penalty as f64));
    // One open door is enough: tidy code elsewhere doesn't make a critical hole any safer.
    if counted().any(|f| f.severity == "critical" && f.sure != "check") { score.min(39) } else { score }
}

/// One stop on the way a visitor's value takes through the code.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Step { pub file: String, pub line: usize, pub what: String }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule: String,
    pub title: String,
    pub severity: String,
    pub cwe: String,
    pub owasp: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub explain: String,
    pub fix: String,
    pub fixer: Option<String>,
    pub mode: String,
    pub source: String,

    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_groups: Option<Vec<String>>,

    // Added by the hardening agent.
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested: Option<String>,
    /// Lines written for this very project that its owner can add, such as the rules for an open table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub add: Option<String>,
    #[serde(default)]
    pub mitigated_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_by: Option<String>,
    /// In tests, docs, examples or a copied library: listed apart and not scored (see scope.rs).
    #[serde(default)]
    pub aside: bool,
    /// How sure we are, after a second look (see trace/): "confirmed", "likely", "check" or "cleared".
    #[serde(default)]
    pub sure: String,
    /// Why it isn't certain.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub why: String,
    /// The way a visitor's value takes to get here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route: Vec<Step>,
    /// Ruled out on the second look, and why. Never counted, but still shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared: Option<String>,
    /// The self-check took our repair of this back, and why (see verify.rs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tried: Option<String>,
    /// Where on the line the rule matched.
    #[serde(skip)]
    pub span: (usize, usize),
}

impl Finding {
    /// Part of the main list: not set apart, and not ruled out.
    pub fn counts(&self) -> bool { !self.aside && self.cleared.is_none() }
    pub fn loc(&self) -> String {
        if self.line > 0 {
            format!("{}:{}", self.file, self.line)
        } else {
            self.file.clone()
        }
    }
}

/// Truncate a string to at most `n` bytes without splitting a UTF-8 char.
pub fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut end = n;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// A finding builder shared by the scanner and the infra/threat modules.
#[allow(clippy::too_many_arguments)]
pub fn finding(
    rid: &str,
    severity: &str,
    cwe: &str,
    owasp: &str,
    title: &str,
    explain: &str,
    fix: &str,
    file: &str,
    line: usize,
    snippet: &str,
    fixer: Option<&str>,
    mode: &str,
    source: &str,
) -> Finding {
    Finding {
        id: format!("{}:{}:{}", rid, file, line),
        rule: rid.to_string(),
        title: title.to_string(),
        severity: severity.to_string(),
        cwe: cwe.to_string(),
        owasp: owasp.to_string(),
        file: file.to_string(),
        line,
        snippet: truncate(snippet, 200),
        explain: explain.to_string(),
        fix: fix.to_string(),
        fixer: fixer.map(|s| s.to_string()),
        mode: mode.to_string(),
        source: source.to_string(),
        groups: Vec::new(),
        preset_groups: None,
        status: String::new(),
        suggested: None,
        add: None,
        mitigated_by: Vec::new(),
        fixed_by: None,
        aside: false,
        sure: "likely".into(),
        why: String::new(),
        route: Vec::new(),
        cleared: None,
        span: (0, 0),
        tried: None,
    }
}
