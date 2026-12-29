//! Marks our own homework: runs a scan over code whose holes are already known and counts what was
//! found, what was missed and what was a wrong alarm. Reads the answer key of the OWASP Benchmark:
//! `name, type, real (true or false), CWE number`, one test per line.
use crate::scan;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Default, Debug, PartialEq)]
pub struct Tally { pub found: usize, pub missed: usize, pub wrong: usize, pub quiet: usize }

impl Tally {
    /// 100 is perfect, 0 is no better than guessing.
    pub fn score(&self) -> i64 {
        let part = |a: usize, b: usize| if a + b == 0 { 0.0 } else { a as f64 / (a + b) as f64 };
        (100.0 * (part(self.found, self.missed) - part(self.wrong, self.quiet))).round() as i64
    }
}

pub struct Marks { pub kinds: BTreeMap<String, Tally>, pub missed: Vec<String>, pub wrong: Vec<String> }

/// Different numbers for the same kind of hole.
fn family(cwe: &str) -> &str {
    match cwe { "94" | "96" | "1336" => "95", "98" | "23" | "73" => "22", "328" | "326" => "327", "330" => "338", "614" => "1004", "77" => "78", "80" => "79", c => c }
}

pub fn mark(folder: &str, answers: &str) -> Marks {
    let mut got: HashMap<String, HashSet<String>> = HashMap::new();
    for f in scan::scan(folder).findings {
        if f.cleared.is_some() || f.sure == "check" { continue; }
        let file = f.file.rsplit('/').next().unwrap_or("").split('.').next().unwrap_or("").to_string();
        got.entry(file).or_default().insert(family(f.cwe.trim_start_matches("CWE-")).to_string());
    }
    let mut m = Marks { kinds: BTreeMap::new(), missed: vec![], wrong: vec![] };
    for l in answers.lines().filter(|l| !l.trim_start().starts_with('#')) {
        let c: Vec<&str> = l.split(',').map(str::trim).collect();
        let [name, kind, real, cwe, ..] = c[..] else { continue };
        let hit = got.get(name).is_some_and(|g| g.contains(family(cwe)));
        let t = m.kinds.entry(kind.to_string()).or_default();
        match (real.eq_ignore_ascii_case("true"), hit) {
            (true, true) => t.found += 1,
            (true, false) => { t.missed += 1; m.missed.push(format!("{name} ({kind})")); }
            (false, true) => { t.wrong += 1; m.wrong.push(format!("{name} ({kind})")); }
            (false, false) => t.quiet += 1,
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_misses_and_wrong_alarms() {
        let dir = std::env::temp_dir().join(format!("hb-marks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("T1.py"), "from flask import request\ncur.execute('SELECT * FROM t WHERE a = ' + request.args['a'])\n").unwrap();
        std::fs::write(dir.join("T2.py"), "from flask import request\ncur.execute('SELECT * FROM t WHERE a = ?', (request.args['a'],))\n").unwrap();
        let m = mark(&dir.to_string_lossy(), "# name, type, real, cwe\nT1,sqli,true,89\nT2,sqli,false,89\nT3,sqli,true,89\nT1,xss,false,79\n");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(m.kinds["sqli"], Tally { found: 1, missed: 1, wrong: 0, quiet: 1 });
        assert_eq!((m.kinds["sqli"].score(), m.kinds["xss"].quiet), (50, 1));
        assert_eq!(m.missed, ["T3 (sqli)"]);
    }
}
