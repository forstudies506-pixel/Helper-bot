//! Diff guard: a plain, non-AI check that a patch never removes or rewrites user code
//! except on lines an approved finding points at.
use crate::util::{glob_match, rx};
use similar::{capture_diff_slices, Algorithm, DiffOp};
use std::collections::HashSet;

const BANNED: &[(&str, &str)] = &[
    (r#"(?<![\w.$])eval\s*\("#, "adds eval"),
    (r#"new\s+Function\s*\("#, "adds new Function"),
    (r#"child_process"#, "adds child_process"),
    (r#"\b(exec|execSync|spawn|spawnSync)\s*\("#, "adds a shell/process call"),
    (r#"\bos\.system\(|subprocess\."#, "adds a shell/process call"),
    (r#"https?://(?!localhost|127\.0\.0\.1)[\w.-]+"#, "adds a call to an outside URL"),
    (r#"\b(AKIA|ASIA)[0-9A-Z]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY|\bgh[pousr]_[A-Za-z0-9]{36,}"#, "adds a credential"),
    (r#"(?i)\b(api[_-]?key|secret|passw(or)?d|token)\b\s*[:=]\s*['"][^'"\s]{6,}['"]"#, "adds a hardcoded secret"),
    (r#"\.on\(\s*['"]data['"].*(fetch|request|http)"#, "adds data exfiltration"),
    (r#"(?i)rm\s+-rf|DROP\s+TABLE"#, "adds a destructive command"),
];

#[derive(Clone)]
enum Row {
    Ctx,
    Del(usize, String),
    Add(#[allow(dead_code)] usize, String),
}

struct FileDiff {
    old: Option<String>,
    new: Option<String>,
    hunks: Vec<Vec<Row>>,
}

fn strip(path: &str) -> Option<String> {
    if path == "/dev/null" {
        return None;
    }
    let p = path.split('\t').next().unwrap_or(path);
    if p.starts_with("a/") || p.starts_with("b/") {
        Some(p[2..].to_string())
    } else {
        Some(p.to_string())
    }
}

fn parse_unified(patch: &str) -> Vec<FileDiff> {
    let mut files: Vec<FileDiff> = Vec::new();
    let (mut old_no, mut new_no) = (0usize, 0usize);
    let hunk_re = rx(r#"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@"#);
    for raw in patch.lines() {
        if let Some(rest) = raw.strip_prefix("--- ") {
            files.push(FileDiff { old: Some(rest.split('\t').next().unwrap_or(rest).to_string()), new: None, hunks: vec![] });
            continue;
        }
        if let Some(rest) = raw.strip_prefix("+++ ") {
            if let Some(cur) = files.last_mut() {
                if cur.new.is_none() {
                    cur.new = Some(rest.split('\t').next().unwrap_or(rest).to_string());
                    continue;
                }
            }
        }
        if let Ok(Some(c)) = hunk_re.captures(raw) {
            old_no = c.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
            new_no = c.get(2).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
            if let Some(cur) = files.last_mut() {
                cur.hunks.push(vec![]);
            }
            continue;
        }
        let cur = match files.last_mut() {
            Some(c) if !c.hunks.is_empty() => c,
            _ => continue,
        };
        let hunk = cur.hunks.last_mut().unwrap();
        if let Some(rest) = raw.strip_prefix('-') {
            hunk.push(Row::Del(old_no, rest.to_string()));
            old_no += 1;
        } else if let Some(rest) = raw.strip_prefix('+') {
            hunk.push(Row::Add(new_no, rest.to_string()));
            new_no += 1;
        } else if raw.starts_with('\\') {
            continue;
        } else {
            hunk.push(Row::Ctx);
            old_no += 1;
            new_no += 1;
        }
    }
    files
}

fn words(line: &str) -> Vec<String> {
    let no_str = rx(r#"(["'`])(?:\\.|(?!\1).)*\1"#).replace_all(line, " ");
    let literals: HashSet<&str> = ["true", "false", "null", "undefined", "True", "False", "None"].into_iter().collect();
    rx(r#"[A-Za-z_$][\w$]*"#)
        .find_iter(&no_str)
        .flatten()
        .map(|m| m.as_str().to_string())
        .filter(|w| !literals.contains(w.as_str()))
        .collect()
}

pub fn kept_ratio(old: &str, new: &str) -> f64 {
    let a = words(old);
    let b = words(new);
    if a.is_empty() {
        return 1.0;
    }
    let ops = capture_diff_slices(Algorithm::Myers, &a, &b);
    let equal: usize = ops
        .iter()
        .map(|op| match op {
            DiffOp::Equal { len, .. } => *len,
            _ => 0,
        })
        .sum();
    equal as f64 / a.len() as f64
}

#[derive(Default)]
pub struct GuardResult {
    pub passed: bool,
    pub reasons: Vec<String>,
    /// The lines (as numbered before the patch) that the reasons are about, where known.
    pub at: Vec<(String, usize)>,
}

/// Which added line replaces which removed one. A line that was only added in between must not shift the rest.
fn pair(removed: &[(usize, String)], added: &[String]) -> Vec<Option<usize>> {
    let mut from = 0;
    let mut out = Vec::new();
    for (k, (_, r)) in removed.iter().enumerate() {
        let left = removed.len() - k - 1;
        let to = added.len().saturating_sub(left).max(from);
        let best = (from..to).map(|i| (i, kept_ratio(r, &added[i]) + if added[i].trim_start().get(..8) == r.trim_start().get(..8) { 0.5 } else { 0.0 })).fold(None, |b: Option<(usize, f64)>, x| if b.is_none_or(|b| x.1 > b.1) { Some(x) } else { b });
        if let Some((i, _)) = best { from = i + 1; }
        out.push(best.map(|b| b.0));
    }
    out
}

pub fn check(patch: &str, approved_lines: &HashSet<(String, usize)>, protected: &[String], max_added: usize, min_kept: f64) -> GuardResult {
    let banned: Vec<_> = BANNED.iter().map(|(p, why)| (rx(p), *why)).collect();
    let mut reasons = Vec::new();
    let mut at: Vec<(String, usize)> = Vec::new();
    let mut added_total = 0usize;
    for fd in parse_unified(patch) {
        let old = fd.old.as_deref().and_then(strip);
        let new = fd.new.as_deref().and_then(strip);
        let path = new.clone().or_else(|| old.clone()).unwrap_or_default();
        if fd.new.as_deref() == Some("/dev/null") || (fd.new.is_some() && new.is_none()) {
            reasons.push(format!("{}: deletes a whole file", old.unwrap_or_default()));
            continue;
        }
        if protected.iter().any(|p| glob_match(p, &path)) {
            reasons.push(format!("{path}: touches a protected path"));
        }
        for hunk in &fd.hunks {
            let mut i = 0;
            while i < hunk.len() {
                if !matches!(hunk[i], Row::Del(..) | Row::Add(..)) {
                    i += 1;
                    continue;
                }
                let mut removed: Vec<(usize, String)> = Vec::new();
                let mut added: Vec<String> = Vec::new();
                while i < hunk.len() {
                    if let Row::Del(n, t) = &hunk[i] {
                        removed.push((*n, t.clone()));
                        i += 1;
                    } else {
                        break;
                    }
                }
                while i < hunk.len() {
                    if let Row::Add(_, t) = &hunk[i] {
                        added.push(t.clone());
                        i += 1;
                    } else {
                        break;
                    }
                }
                added_total += added.len();
                let pairs = pair(&removed, &added);
                for (n, a) in added.iter().enumerate() {
                    for (re, why) in &banned {
                        if re.is_match(a).unwrap_or(false) {
                            // The address was on that line already.
                            if why.contains("outside URL") && re.find_iter(a).flatten().all(|m| removed.iter().any(|(_, r)| r.contains(m.as_str()))) { continue; }
                            if let Some(k) = pairs.iter().position(|p| *p == Some(n)) { at.push((path.clone(), removed[k].0)); }
                            reasons.push(format!("{path}: {why}: {}", a.trim().chars().take(80).collect::<String>()));
                        }
                    }
                }
                for (k, (lineno, r)) in removed.iter().enumerate() {
                    let repl = pairs[k].map(|i| &added[i]);
                    let said = reasons.len();
                    if let Some(rep) = repl {
                        if rep.trim_end() == format!("{},", r.trim_end()) {
                            continue;
                        }
                    }
                    if approved_lines.contains(&(path.clone(), *lineno)) {
                        match repl {
                            None => reasons.push(format!("{path}:{lineno}: approved line was deleted instead of fixed")),
                            Some(rep) => {
                                let kept = kept_ratio(r, rep);
                                if kept < min_kept {
                                    reasons.push(format!("{path}:{lineno}: approved line was replaced by unrelated code (kept {:.0}% of its code)", kept * 100.0));
                                }
                            }
                        }
                        if reasons.len() > said { at.push((path.clone(), *lineno)); }
                        continue;
                    }
                    reasons.push(format!("{path}:{lineno}: removes or rewrites user code that no approved finding covers: {}", r.trim().chars().take(80).collect::<String>()));
                }
            }
        }
    }
    if added_total > max_added {
        reasons.push(format!("patch adds {added_total} lines (limit {max_added})"));
    }
    GuardResult { passed: reasons.is_empty(), reasons, at }
}
