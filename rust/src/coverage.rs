//! Every file of a project ends up in one of two places: it was read, or it is listed here with the reason it wasn't.
//! And every check between the code that comes in and the zip that goes out is written down with what it looked at.
use crate::secrets::Skip;
use crate::util::extension;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Debug, Default, Serialize)]
pub struct Coverage {
    pub files: usize,
    /// Searched for keys and personal data, and of those also read with the rules for code.
    pub keys: usize,
    pub rules: usize,
    pub not: Vec<Not>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Not { pub why: &'static str, pub count: usize, pub some: Vec<String> }

const LINK: &str = "shortcuts to other places. They are never followed";
const BINARY: &str = "programs and other files that hold no text";
fn words(s: Skip) -> &'static str {
    match s {
        Skip::Library => "libraries that others wrote. Your package manager checks those, for example with npm audit",
        Skip::Private => "settings files that git keeps private. They never leave your computer, and they are not in the zip",
        Skip::Media => "pictures, sounds, videos, fonts and the like",
        Skip::Pdf => "PDF documents",
        Skip::Large => "larger than we can open",
    }
}

pub fn of(root: &str, env_is_private: bool) -> Coverage {
    let mut c = Coverage { rules: crate::scan::iter_files(root).len(), ..Default::default() };
    let mut not: BTreeMap<&'static str, (usize, Vec<String>)> = BTreeMap::new();
    let walk = walkdir::WalkDir::new(root).sort_by_file_name().into_iter().filter_entry(|e| e.depth() == 0 || e.file_name() != ".git");
    for e in walk.flatten().filter(|e| !e.file_type().is_dir()) {
        let Ok(rel) = e.path().strip_prefix(root) else { continue };
        let rel = rel.to_string_lossy().replace('\\', "/");
        c.files += 1;
        let why = if e.path_is_symlink() || !e.file_type().is_file() { Some(LINK) } else { crate::secrets::skip(&rel, e.metadata().map_or(u64::MAX, |m| m.len()), env_is_private).map(words).or_else(|| binary(e.path(), &rel).then_some(BINARY)) };
        let Some(why) = why else { c.keys += 1; continue };
        let n = not.entry(why).or_default();
        n.0 += 1;
        if n.1.len() < 3 { n.1.push(rel); }
    }
    c.not = not.into_iter().map(|(why, (count, some))| Not { why, count, some }).collect();
    c.not.sort_by_key(|n| std::cmp::Reverse(n.count));
    c
}

fn binary(at: &Path, rel: &str) -> bool {
    if crate::scan::TEXT_EXT.contains(&extension(rel).as_str()) { return false; }
    let mut head = Vec::new();
    if std::fs::File::open(at).and_then(|f| std::io::Read::read_to_end(&mut std::io::Read::take(f, 8192), &mut head)).is_err() { return true; }
    !(crate::unpack::can(rel, &head) || head.starts_with(&[0xff, 0xfe]) || !head.contains(&0))
}

impl Coverage {
    /// For the list of places where something could still hide.
    pub fn in_words(&self) -> Vec<String> {
        self.not.iter().map(|n| format!("{} not read: {}.", if n.count == 1 { "1 file was".into() } else { format!("{} files were", n.count) }, n.why)).collect()
    }
}

/// One check and what it found. `state`: passed, or open when it could not be done, with the reason in `what`.
fn gate(name: &str, what: String, passed: bool) -> Value { json!({"name": name, "what": what, "state": if passed { "passed" } else { "open" }}) }

fn many(n: usize, one: &str, more: &str) -> String { if n == 1 { format!("1 {one}") } else { format!("{n} {more}") } }

/// The way of the code through this program, in order. Only what really ran is listed, with the numbers of this run.
pub fn gates(p: &crate::engine::Project, k: &crate::engine::Kept, zip: &crate::engine::Opened, trial: Option<&crate::trial::Trial>) -> Vec<Value> {
    let (hr, c) = (&k.hr, &hr_cover(k).clone());
    let mut v = vec![gate("Coming in", format!("{} came in. Nothing in them was run, and no shortcut to a place outside the project was followed.", many(c.files, "file", "files")), true)];
    let found: Vec<_> = p.leaks.iter().filter(|l| l.kind == "key").collect();
    let (keys, harmless) = (found.len(), found.iter().filter(|l| l.sample_only || l.likely_fake).count());
    v.push(gate("Exposed keys and personal data", format!("{} searched, {}.", many(c.keys, "file", "files"), if keys == 0 { "no key found".into() } else { format!("{} found{}", many(keys, "key", "keys"), if harmless == 0 { String::new() } else { format!(", {} in tests and examples or not real", if harmless == keys { "all".into() } else { harmless.to_string() }) }) }), true));
    let h = &p.history;
    v.push(match (h.commits, h.complete) {
        (0, _) => gate("Older versions", h.why.clone().unwrap_or_else(|| "There were no older versions to search.".into()), h.why.is_none()),
        (n, true) => gate("Older versions", format!("{} searched for keys that were deleted later.", many(n, "older version", "older versions")), true),
        (n, false) => gate("Older versions", format!("{} searched{}. There wasn’t time or access for the rest.", many(n, "version", "versions"), if h.total > n { format!(" of {}", h.total) } else { String::new() }), false),
    });
    v.push(gate("Known mistakes", format!("{} read line by line.", many(c.rules, "code file", "code files")), true));
    let gone = hr.findings.iter().filter(|f| f.status == "cleared").count();
    let b = &hr.blind;
    v.push(gate("Second look", if b.followed > 0 { format!("Values followed through {}.{}", many(b.followed, "file", "files"), if gone > 0 { format!(" {} ruled out.", many(gone, "false alarm", "false alarms")) } else { String::new() }) } else { "There was no code here whose values we can follow.".into() }, !b.cut_short));
    v.push(gate("Ways in", match k.th.entry_points.len() { 0 => "No page, endpoint or form takes anything from visitors.".into(), n => format!("{} take something from visitors. We followed them into your code.", many(n, "place", "places")).replace("1 place take", "1 place takes").replace("followed them", if n == 1 { "followed it" } else { "followed them" }) }, true));
    let s = &hr.check;
    let fixes = hr.applied.len() + hr.added.len();
    v.push(gate("Repairs", if fixes == 0 { "Nothing had to be changed.".into() } else {
        let mut t: Vec<String> = s.checks.iter().map(|c| c.what.clone()).collect();
        if t.is_empty() { t.push(format!("{} added, none of your lines touched", many(hr.added.len(), "file", "files"))); }
        if !s.undone.is_empty() { t.push(format!("{} taken back, because something would have stopped working", many(s.undone.len(), "repair was", "repairs were"))); }
        format!("{}.", t.join(". "))
    }, true));
    v.push(gate("Nothing new broken", if hr.introduced.is_empty() { "The repaired copy was scanned again. The repairs brought no new problem.".into() } else { format!("The repaired copy was scanned again, and {} to look at came with the repairs.", many(hr.introduced.len(), "line", "lines")) }, hr.introduced.is_empty()));
    v.push(gate("Your original", format!("{} compared before and after. None was changed.", many(hr.checked, "file", "files")), true));
    if let Some(t) = trial { v.push(gate("Your own tests", tried(t), true)); }
    v.push(gate("What we wrote", format!("{} searched for the keys of your project. None of them is in there.", many(zip.ours, "file by us", "files by us")), true));
    v.push(gate("The zip", format!("Opened again, and {} compared with what should be inside.", many(zip.files, "file", "files")), true));
    v
}

fn tried(t: &crate::trial::Trial) -> String {
    let n: usize = t.suites.iter().map(|s| s.after.passed).sum();
    match (n, t.pages.len()) {
        (0, 0) => t.notes.first().cloned().unwrap_or_else(|| "There was nothing in the project that could be tried out.".into()),
        (n, p) => format!("Your project ran with and without the repairs: {}.", [(n > 0).then(|| many(n, "test still passes", "tests still pass")), (p > 0).then(|| many(p, "page still answers", "pages still answer"))].into_iter().flatten().collect::<Vec<_>>().join(", ")),
    }
}

fn hr_cover(k: &crate::engine::Kept) -> &Coverage { &k.hr.blind.cover }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_file_is_read_or_listed_with_the_reason() {
        let d = std::env::temp_dir().join(format!("hb-cover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for (f, t) in [("app.js", &b"let a = 1"[..]), (".env", b"A=1"), ("logo.png", b"\x89PNG\0"), ("tool.bin", b"\x7fELF\0\0"), ("notes", b"text"), ("doc.pdf", b"%PDF"), ("node_modules/x/i.js", b"1"), ("package-lock.json", b"{}"), ("a.gz", b"\x1f\x8b"), (".git/HEAD", b"x")] {
            let at = d.join(f);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, t).unwrap();
        }
        let root = d.to_string_lossy();
        let c = of(&root, false);
        assert_eq!((c.files, c.keys, c.rules), (9, 5, 2), "{c:?}");
        assert_eq!(c.files, c.keys + c.not.iter().map(|n| n.count).sum::<usize>());
        let c = of(&root, true);
        assert!(c.keys == 4 && c.not.iter().any(|n| n.some == [".env"]), "{c:?}");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
