//! End-to-end tests for the scanner, the add-only guarantee, the diff guard and undo.
use helperbot::{guard, harden, scan};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

fn demo(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("demo").join(name).to_string_lossy().into_owned()
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("hbtest-{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    p
}

fn copy_dir(src: &str, dst: &Path) {
    for e in walkdir::WalkDir::new(src).into_iter().flatten() {
        let rel = e.path().strip_prefix(src).unwrap();
        let target = dst.join(rel);
        if e.file_type().is_dir() {
            fs::create_dir_all(&target).unwrap();
        } else if e.file_type().is_file() {
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::copy(e.path(), &target).unwrap();
        }
    }
}

#[test]
fn scanner_matches_reference_findings() {
    let r = scan::scan(&demo("vulnerable-shop"));
    let rules: HashSet<&str> = r.findings.iter().map(|f| f.rule.as_str()).collect();
    for want in ["JS-SQLI-CONCAT", "SEC-AWS", "JS-XSS-INNERHTML", "PRJ-NO-HEADERS", "JS-ADMIN-NOAUTH", "DEP-VULN"] {
        assert!(rules.contains(want), "missing rule {want}");
    }
    assert_eq!(r.findings.len(), 33, "shop demo should yield 33 findings");
    assert_eq!(r.score, 18);
}

#[test]
fn infra_firewall_scopes_ports_to_each_block() {
    let r = scan::scan(&demo("vulnerable-infra"));
    let fw: Vec<_> = r.findings.iter().filter(|f| f.rule == "INFRA-FIREWALL-ADMIN").collect();
    let titles: String = fw.iter().map(|f| f.title.clone()).collect::<Vec<_>>().join(" ");
    assert!(titles.contains("22 (SSH)"), "port 22 should be flagged");
    assert!(titles.contains("5432 (PostgreSQL)"), "port 5432 should be flagged");
    // port 443 is web and must NOT be flagged as an admin port
    assert!(!titles.contains("443 ("), "port 443 must not leak into an admin-port finding");
}

#[test]
fn harden_copy_mode_leaves_existing_files_byte_identical() {
    let out = tmp("copy");
    let before = harden::snapshot(&demo("vulnerable-shop"));
    let r = harden::run(&demo("vulnerable-shop"), Some(out.to_str().unwrap()), false).unwrap();
    // original untouched
    assert_eq!(harden::snapshot(&demo("vulnerable-shop")), before);
    assert!(r.original_untouched);
    assert!(r.changed.is_empty());
    // every pre-existing file identical in the hardened copy
    let after = harden::snapshot(&r.target);
    for (rel, h) in &before {
        assert_eq!(after.get(rel), Some(h), "file changed: {rel}");
    }
    // the only new keys are the files it reported writing
    let new_keys: HashSet<_> = after.keys().filter(|k| !before.contains_key(*k)).cloned().collect();
    let written: HashSet<_> = r.written.iter().cloned().collect();
    assert_eq!(new_keys, written);
    assert!(r.introduced.is_empty(), "added files should raise no new findings");
    fs::remove_dir_all(&out).ok();
}

#[test]
fn harden_in_place_only_adds() {
    let dir = tmp("inplace");
    copy_dir(&demo("vulnerable-shop"), &dir);
    let before = harden::snapshot(dir.to_str().unwrap());
    let r = harden::run(dir.to_str().unwrap(), None, true).unwrap();
    let after = harden::snapshot(dir.to_str().unwrap());
    for (rel, h) in &before {
        assert_eq!(after.get(rel), Some(h), "in-place changed {rel}");
    }
    assert!(r.written.contains(&"SECURITY.md".to_string()));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn existing_file_is_skipped_not_overwritten() {
    let dir = tmp("skip");
    copy_dir(&demo("vulnerable-shop"), &dir);
    fs::write(dir.join("SECURITY.md"), "mine\n").unwrap();
    let r = harden::run(dir.to_str().unwrap(), None, true).unwrap();
    assert_eq!(fs::read_to_string(dir.join("SECURITY.md")).unwrap(), "mine\n", "an existing file must never be rewritten");
    assert!(!r.written.contains(&"SECURITY.md".to_string()));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn create_file_refuses_an_existing_path() {
    let dir = tmp("excl");
    copy_dir(&demo("vulnerable-shop"), &dir);
    let mut dirs = Vec::new();
    let res = harden::create_file(dir.to_str().unwrap(), "server.js", "x", &mut dirs);
    assert!(res.is_err(), "exclusive-create must refuse an existing file");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn code_changes_are_reported_and_the_patch_applies_but_is_not_applied() {
    let dir = tmp("code");
    copy_dir(&demo("vulnerable-shop"), &dir);
    let original = fs::read_to_string(dir.join("server.js")).unwrap();
    let r = harden::run(dir.to_str().unwrap(), None, true).unwrap();
    // server.js not modified
    assert_eq!(fs::read_to_string(dir.join("server.js")).unwrap(), original);
    assert!(r.findings.iter().any(|f| f.status == "code" && f.rule == "JS-SQLI-CONCAT"));
    assert!(r.report_md.contains("not applied"));
    // the suggested patch applies cleanly with git
    let patch = r.patch_rel.clone().unwrap();
    std::process::Command::new("git").args(["init", "-q"]).arg(&dir).status().unwrap();
    let ok = std::process::Command::new("git").arg("-C").arg(&dir).args(["apply", "--check", &patch]).output().unwrap();
    assert!(ok.status.success(), "git apply --check failed: {}", String::from_utf8_lossy(&ok.stderr));
    assert!(r.patch_guard_passed);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn undo_removes_only_unedited_additions() {
    let dir = tmp("undo");
    copy_dir(&demo("vulnerable-shop"), &dir);
    let before: HashSet<_> = harden::snapshot(dir.to_str().unwrap()).into_keys().collect();
    harden::run(dir.to_str().unwrap(), None, true).unwrap();
    // the user edits one added file; undo must keep it
    let mut f = fs::OpenOptions::new().append(true).open(dir.join("SECURITY.md")).unwrap();
    use std::io::Write;
    writeln!(f, "my edit").unwrap();
    let u = harden::undo(dir.to_str().unwrap()).unwrap();
    assert_eq!(u.kept_because_edited, vec!["SECURITY.md".to_string()]);
    let left: HashSet<_> = harden::snapshot(dir.to_str().unwrap()).into_keys().collect();
    // everything added is gone except the one the user edited
    assert_eq!(&left - &before, HashSet::from(["SECURITY.md".to_string()]));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn guard_allows_additive_files_and_blocks_unrelated_deletions() {
    let add = "--- /dev/null\n+++ b/new.js\n@@ -0,0 +1,1 @@\n+const x = 1;\n";
    let g = guard::check(add, &HashSet::new(), &[], 400, 0.7);
    assert!(g.passed, "a purely additive new file should pass: {:?}", g.reasons);

    let bad = "--- a/server.js\n+++ b/server.js\n@@ -1,1 +1,1 @@\n-const important = compute();\n+doThing();\n";
    let g = guard::check(bad, &HashSet::new(), &[], 400, 0.7);
    assert!(!g.passed, "rewriting an unapproved line must be blocked");

    // an approved line may be edited if most of its code words are kept
    let approved: HashSet<(String, usize)> = [("server.js".to_string(), 1)].into_iter().collect();
    let edit = "--- a/server.js\n+++ b/server.js\n@@ -1,1 +1,1 @@\n-db.query(\"SELECT * FROM t WHERE id = \" + id);\n+db.query(\"SELECT * FROM t WHERE id = ?\", [id]);\n";
    let g = guard::check(edit, &approved, &[], 400, 0.7);
    assert!(g.passed, "an approved, faithful edit should pass: {:?}", g.reasons);
}

#[test]
fn guard_blocks_banned_additions() {
    let evil = "--- /dev/null\n+++ b/x.js\n@@ -0,0 +1,1 @@\n+eval(userInput);\n";
    let g = guard::check(evil, &HashSet::new(), &[], 400, 0.7);
    assert!(!g.passed, "adding eval() must be blocked");
}
