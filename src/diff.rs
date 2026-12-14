//! Unified diffs (git-apply compatible) and an in-order similarity ratio for word lists.

use similar::{capture_diff_slices, group_diff_ops, Algorithm, DiffOp};

fn range(start: usize, len: usize) -> String {
    // the same convention as GNU diff and Python's difflib
    let begin = if len == 0 { start } else { start + 1 };
    if len == 1 { format!("{begin}") } else { format!("{begin},{len}") }
}

/// Hunks for two line lists. Each output line is a diff line without its trailing newline;
/// `a` and `b` items are printed as given.
pub fn unified<S: AsRef<str> + PartialEq + std::hash::Hash + Eq + Ord>(a: &[S], b: &[S], from: &str, to: &str) -> Vec<String> {
    let ops = capture_diff_slices(Algorithm::Myers, a, b);
    let groups = group_diff_ops(ops, 3);
    if groups.is_empty() {
        return vec![];
    }
    let mut out = vec![format!("--- {from}"), format!("+++ {to}")];
    for g in groups {
        let (first, last) = (g.first().unwrap(), g.last().unwrap());
        let (o0, n0) = (first.old_range().start, first.new_range().start);
        let (o1, n1) = (last.old_range().end, last.new_range().end);
        out.push(format!("@@ -{} +{} @@", range(o0, o1 - o0), range(n0, n1 - n0)));
        for op in g {
            match op {
                DiffOp::Equal { old_index, len, .. } => {
                    for i in old_index..old_index + len {
                        out.push(format!(" {}", a[i].as_ref()));
                    }
                }
                DiffOp::Delete { old_index, old_len, .. } => {
                    for i in old_index..old_index + old_len {
                        out.push(format!("-{}", a[i].as_ref()));
                    }
                }
                DiffOp::Insert { new_index, new_len, .. } => {
                    for i in new_index..new_index + new_len {
                        out.push(format!("+{}", b[i].as_ref()));
                    }
                }
                DiffOp::Replace { old_index, old_len, new_index, new_len } => {
                    for i in old_index..old_index + old_len {
                        out.push(format!("-{}", a[i].as_ref()));
                    }
                    for i in new_index..new_index + new_len {
                        out.push(format!("+{}", b[i].as_ref()));
                    }
                }
            }
        }
    }
    out
}

/// Sum of the lengths of matching runs between two word lists (in order), as a share of `a`.
pub fn matched(a: &[&str], b: &[&str]) -> usize {
    capture_diff_slices(Algorithm::Lcs, a, b)
        .iter()
        .map(|op| if let DiffOp::Equal { len, .. } = op { *len } else { 0 })
        .sum()
}

/// A patch of whole-text changes: rel -> (before, after); None means the file doesn't exist on that side.
/// Lines are split on "\n" and joined with "\n" (the form the diff guard reads).
pub fn make_diff(changes: &[(String, Option<&str>, Option<&str>)]) -> String {
    let mut chunks: Vec<String> = Vec::new();
    for (rel, a, b) in changes {
        if a == b {
            continue;
        }
        let al: Vec<&str> = a.map(|t| t.split('\n').collect()).unwrap_or_default();
        let bl: Vec<&str> = b.map(|t| t.split('\n').collect()).unwrap_or_default();
        let from = if a.is_none() { "/dev/null".to_string() } else { format!("a/{rel}") };
        let to = if b.is_none() { "/dev/null".to_string() } else { format!("b/{rel}") };
        chunks.extend(unified(&al, &bl, &from, &to));
    }
    if chunks.is_empty() { String::new() } else { chunks.join("\n") + "\n" }
}

/// A git-apply compatible patch of edits to existing files (keeps real line endings).
pub fn make_patch(edits: &[(String, String, String)]) -> String {
    let mut out = String::new();
    for (rel, before, after) in edits {
        let a: Vec<&str> = before.split_inclusive('\n').collect();
        let b: Vec<&str> = after.split_inclusive('\n').collect();
        for line in unified(&a, &b, &format!("a/{rel}"), &format!("b/{rel}")) {
            if line.ends_with('\n') {
                out.push_str(&line);
            } else if line.starts_with("--- ") || line.starts_with("+++ ") || line.starts_with("@@") {
                out.push_str(&line);
                out.push('\n');
            } else {
                out.push_str(&line);
                out.push_str("\n\\ No newline at end of file\n");
            }
        }
    }
    out
}
