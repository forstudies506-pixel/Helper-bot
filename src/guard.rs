//! Diff guard: a plain, non-AI check that a patch never removes or rewrites the user's code except on
//! lines an approved finding points at.
//!  1. No file may be deleted.  2. Protected paths may not be touched.
//!  3. Every removed line must be on an approved finding's line (and the replacement must keep at least
//!     70% of the original line's code words, in order), or be a comma-only edit (JSON lists).
//!  4. Added lines may not contain dangerous code: eval, process calls, credentials, outside URLs,
//!     exfiltration or destructive commands (stops a poisoned AI suggestion from slipping in a backdoor).
//!  5. The patch must stay small.

use crate::diff;
use crate::finding::*;
use fancy_regex::Regex;
use serde::Serialize;
use std::collections::HashSet;
use std::sync::LazyLock;

static BANNED: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (r"(?<![\w.$])eval\s*\(", "adds eval"),
        (r"new\s+Function\s*\(", "adds new Function"),
        (r"child_process", "adds child_process"),
        (r"\b(exec|execSync|spawn|spawnSync)\s*\(", "adds a shell/process call"),
        (r"\bos\.system\(|subprocess\.", "adds a shell/process call"),
        (r"https?://(?!localhost|127\.0\.0\.1)[\w.-]+", "adds a call to an outside URL"),
        (r"\b(AKIA|ASIA)[0-9A-Z]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY|\bgh[pousr]_[A-Za-z0-9]{36,}", "adds a credential"),
        (r#"(?i)\b(api[_-]?key|secret|passw(or)?d|token)\b\s*[:=]\s*['"][^'"\s]{6,}['"]"#, "adds a hardcoded secret"),
        (r#"\.on\(\s*['"]data['"].*(fetch|request|http)"#, "adds data exfiltration"),
        (r"(?i)rm\s+-rf|DROP\s+TABLE", "adds a destructive command"),
    ]
    .into_iter()
    .map(|(p, w)| (rx(p), w))
    .collect()
});

#[derive(Debug, Clone)]
pub struct Line {
    pub kind: char,
    pub old_no: usize,
    pub new_no: usize,
    pub text: String,
}

#[derive(Debug)]
pub struct FileDiff {
    pub old: String,
    pub new: Option<String>,
    pub hunks: Vec<Vec<Line>>,
}

static HUNK: LazyLock<Regex> = LazyLock::new(|| rx(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@"));

pub fn parse_unified(patch: &str) -> Vec<FileDiff> {
    let mut files: Vec<FileDiff> = Vec::new();
    let (mut old_no, mut new_no) = (0usize, 0usize);
    for raw in lines(patch) {
        if let Some(rest) = raw.strip_prefix("--- ") {
            files.push(FileDiff { old: rest.split('\t').next().unwrap_or("").into(), new: None, hunks: vec![] });
            continue;
        }
        if let Some(rest) = raw.strip_prefix("+++ ") {
            if let Some(cur) = files.last_mut() {
                if cur.new.is_none() {
                    cur.new = Some(rest.split('\t').next().unwrap_or("").into());
                    continue;
                }
            }
        }
        if let Some(m) = find(&HUNK, raw) {
            if let Some(cur) = files.last_mut() {
                old_no = m[1].parse().unwrap_or(0);
                new_no = m[2].parse().unwrap_or(0);
                cur.hunks.push(vec![]);
                continue;
            }
        }
        let Some(cur) = files.last_mut() else { continue };
        let Some(h) = cur.hunks.last_mut() else { continue };
        if let Some(t) = raw.strip_prefix('-') {
            h.push(Line { kind: '-', old_no, new_no: 0, text: t.into() });
            old_no += 1;
        } else if let Some(t) = raw.strip_prefix('+') {
            h.push(Line { kind: '+', old_no: 0, new_no, text: t.into() });
            new_no += 1;
        } else if raw.starts_with('\\') {
            continue;
        } else {
            h.push(Line { kind: ' ', old_no, new_no, text: raw.strip_prefix(' ').unwrap_or(raw).into() });
            old_no += 1;
            new_no += 1;
        }
    }
    files
}

static STRING_LIT: LazyLock<Regex> = LazyLock::new(|| rx(r#"(["'`])(?:\\.|(?!\1).)*\1"#));
static WORD: LazyLock<Regex> = LazyLock::new(|| rx(r"[A-Za-z_$][\w$]*"));
const LITERALS: [&str; 7] = ["true", "false", "null", "undefined", "True", "False", "None"];

fn code_words(s: &str) -> Vec<String> {
    let no_strings = STRING_LIT.replace_all(s, " ").to_string();
    WORD.find_iter(&no_strings).flatten().map(|m| m.as_str().to_string()).filter(|w| !LITERALS.contains(&w.as_str())).collect()
}

/// Share of the original line's code words (outside string literals) still present, in order.
pub fn kept_ratio(old: &str, new: &str) -> f64 {
    let a = code_words(old);
    let b = code_words(new);
    if a.is_empty() {
        return 1.0;
    }
    let ar: Vec<&str> = a.iter().map(String::as_str).collect();
    let br: Vec<&str> = b.iter().map(String::as_str).collect();
    diff::matched(&ar, &br) as f64 / a.len() as f64
}

fn strip(path: &str) -> Option<String> {
    if path == "/dev/null" {
        return None;
    }
    Some(path.strip_prefix("a/").or_else(|| path.strip_prefix("b/")).unwrap_or(path).to_string())
}

#[derive(Debug, Default, Serialize, Clone)]
pub struct Stats {
    pub files: usize,
    pub added: usize,
    pub removed: usize,
    pub approved_edits: usize,
    pub comma_edits: usize,
    pub new_files: usize,
}

#[derive(Debug, Serialize, Clone)]
pub struct GuardResult {
    pub passed: bool,
    pub reasons: Vec<String>,
    pub stats: Stats,
}

impl GuardResult {
    pub fn empty() -> GuardResult {
        GuardResult { passed: true, reasons: vec![], stats: Stats::default() }
    }
}

pub fn check(patch: &str, approved: &[&Finding], protected: &[String], max_added: usize, min_kept: f64) -> GuardResult {
    let approved_lines: HashSet<(String, usize)> =
        approved.iter().filter(|f| f.line > 0).map(|f| (f.file.clone(), f.line)).collect();
    let mut reasons = Vec::new();
    let mut stats = Stats::default();
    for fd in parse_unified(patch) {
        let old = strip(&fd.old);
        let new = fd.new.as_deref().and_then(strip);
        let path = new.clone().or(old.clone()).unwrap_or_default();
        stats.files += 1;
        if new.is_none() {
            reasons.push(format!("{}: deletes a whole file", old.unwrap_or_default()));
            continue;
        }
        if old.is_none() {
            stats.new_files += 1;
        }
        if protected.iter().any(|p| glob::Pattern::new(p).map(|g| g.matches(&path)).unwrap_or(false)) {
            reasons.push(format!("{path}: touches a protected path"));
        }
        for hunk in &fd.hunks {
            let mut i = 0;
            while i < hunk.len() {
                if hunk[i].kind != '-' && hunk[i].kind != '+' {
                    i += 1;
                    continue;
                }
                let (mut removed, mut added) = (Vec::new(), Vec::new());
                while i < hunk.len() && hunk[i].kind == '-' {
                    removed.push(&hunk[i]);
                    i += 1;
                }
                while i < hunk.len() && hunk[i].kind == '+' {
                    added.push(&hunk[i]);
                    i += 1;
                }
                stats.removed += removed.len();
                stats.added += added.len();
                for a in &added {
                    for (re, why) in BANNED.iter() {
                        if is_match(re, &a.text) {
                            reasons.push(format!("{path}:{}: {why}: {}", a.new_no, take(a.text.trim(), 80)));
                        }
                    }
                }
                for (k, r) in removed.iter().enumerate() {
                    let repl = added.get(k).map(|a| a.text.as_str());
                    if let Some(rep) = repl {
                        if rep.trim_end() == format!("{},", r.text.trim_end()) {
                            stats.comma_edits += 1;
                            continue;
                        }
                    }
                    if approved_lines.contains(&(path.clone(), r.old_no)) {
                        let Some(rep) = repl else {
                            reasons.push(format!("{path}:{}: approved line was deleted instead of fixed", r.old_no));
                            continue;
                        };
                        let kept = kept_ratio(&r.text, rep);
                        if kept < min_kept {
                            reasons.push(format!("{path}:{}: approved line was replaced by unrelated code (kept {:.0}% of its code)", r.old_no, kept * 100.0));
                            continue;
                        }
                        stats.approved_edits += 1;
                        continue;
                    }
                    reasons.push(format!("{path}:{}: removes or rewrites user code that no approved finding covers: {}", r.old_no, take(r.text.trim(), 80)));
                }
            }
        }
    }
    if stats.added > max_added {
        reasons.push(format!("patch adds {} lines (limit {max_added})", stats.added));
    }
    GuardResult { passed: reasons.is_empty(), reasons, stats }
}
