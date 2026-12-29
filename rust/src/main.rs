//! Helper Bot command line.
//!
//!   helperbot scan    <project> [--json]
//!   helperbot threats <project> [--out FILE]
//!   helperbot harden  <project> [--out DIR] [--in-place] [--apply] [--test]
//!                     (--apply: a copy with the repairs made; --test: also run your own tests and your app in it,
//!                      before and after, and take back any repair that broke something. This runs your code.)
//!   helperbot harden  --undo <project>
//!   helperbot leaks   <project> [--json]      (exposed keys: files, .env and git history)
//!   helperbot accuracy <folder> <answers.csv> [--show]   (how many known holes it finds, misses and gets wrong)
//!   helperbot serve   [--addr 0.0.0.0:8080] [--data DIR]
use helperbot::{accuracy, harden, scan, secrets, threats, web};
use std::process::exit;

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}
fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}
fn positional(args: &[String]) -> Option<String> {
    args.iter().find(|a| !a.starts_with("--")).cloned()
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() < 2 {
        eprintln!("usage: helperbot <scan|leaks|threats|harden|accuracy|serve> ...");
        exit(2);
    }
    let cmd = argv[1].as_str();
    let rest: Vec<String> = argv[2..].to_vec();
    let code = match cmd {
        "scan" => cmd_scan(&rest),
        "leaks" => cmd_leaks(&rest),
        "threats" => cmd_threats(&rest),
        "harden" => cmd_harden(&rest),
        "accuracy" => cmd_accuracy(&rest),
        "serve" => cmd_serve(&rest),
        _ => {
            eprintln!("unknown command: {cmd}");
            2
        }
    };
    exit(code);
}

fn cmd_scan(args: &[String]) -> i32 {
    let project = match positional(args) {
        Some(p) => p,
        None => {
            eprintln!("usage: helperbot scan <project>");
            return 2;
        }
    };
    let res = scan::scan(&project);
    if flag(args, "--json") {
        let findings: Vec<_> = res.findings.iter().collect();
        println!("{}", serde_json::to_string_pretty(&findings).unwrap());
        return 0;
    }
    println!("\nScanned {} files with {} rules.", res.files_scanned, res.rules);
    for f in res.findings.iter().filter(|f| f.cleared.is_none() && !f.aside) {
        println!("[{:8}] {}  ->  {}{}", f.severity.to_uppercase(), f.title, f.loc(), match f.sure.as_str() { "confirmed" => "  (confirmed)", "check" => "  (check by hand)", _ => "" });
    }
    let (out, aside) = (res.findings.iter().filter(|f| f.cleared.is_some()).count(), res.findings.iter().filter(|f| f.aside && f.cleared.is_none()).count());
    if out > 0 { println!("\n{out} more looked dangerous and turned out harmless on a second look."); }
    if aside > 0 { println!("{aside} more in tests, docs, examples and copied libraries. They don't count."); }
    let c = &res.counts;
    println!("\nScore: {}/100   critical: {}  high: {}  medium: {}  low: {}", res.score, c.critical, c.high, c.medium, c.low);
    0
}

fn cmd_accuracy(args: &[String]) -> i32 {
    let given: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let [folder, answers] = given[..] else {
        eprintln!("usage: helperbot accuracy <folder> <answers.csv> [--show]");
        return 2;
    };
    let Ok(key) = std::fs::read_to_string(answers) else {
        eprintln!("cannot read {answers}");
        return 2;
    };
    let m = accuracy::mark(folder, &key);
    println!("{:18} {:>7} {:>7} {:>13} {:>7}", "kind", "found", "missed", "wrong alarms", "score");
    let mut all = accuracy::Tally::default();
    for (k, t) in &m.kinds {
        println!("{k:18} {:>7} {:>7} {:>13} {:>7}", t.found, t.missed, t.wrong, t.score());
        all.found += t.found; all.missed += t.missed; all.wrong += t.wrong; all.quiet += t.quiet;
    }
    println!("{:18} {:>7} {:>7} {:>13} {:>7}", "all", all.found, all.missed, all.wrong, all.score());
    if flag(args, "--show") {
        for (what, list) in [("Missed", &m.missed), ("Wrong alarms", &m.wrong)] { println!("\n{what} ({}):", list.len()); for x in list { println!("  {x}"); } }
    }
    0
}

fn find_leaks(project: &str) -> (Vec<secrets::Leak>, secrets::History) {
    let mut l = secrets::Leaks::default();
    secrets::scan_files(project, scan::gitignored_env(project), &mut l);
    let h = secrets::scan_history(project, std::time::Duration::from_secs(300), &mut l);
    (l.finish(), h)
}

/// Exits 1 when something is exposed, so it can be used as a check before a push.
fn cmd_leaks(args: &[String]) -> i32 {
    let project = match positional(args) {
        Some(p) if std::path::Path::new(&p).is_dir() => p,
        _ => {
            eprintln!("usage: helperbot leaks <project folder> [--json]");
            return 2;
        }
    };
    let (found, h) = find_leaks(&project);
    if flag(args, "--json") {
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({"history": h, "leaks": found})).unwrap());
    } else {
        for l in &found {
            println!("[{:8}] {}  {}", l.severity.to_uppercase(), l.name, l.preview);
            for p in &l.places {
                println!("             {}:{}{}", p.file, p.line, if p.commit.is_empty() { String::new() } else { format!("  (commit {}, {})", p.commit, p.date) });
            }
            println!("             {}", if l.in_files { "In the current files." } else { "Deleted from the files, still in git history." });
            if l.likely_fake { println!("             Probably not a real key, but check."); }
            println!("             {} {}", l.revoke, l.revoke_url);
        }
        println!("\n{} exposed credential(s). Git history: {} commits read{}.", found.len(), h.commits, if h.commits > 0 && !h.complete { ", not all of it" } else { "" });
    }
    i32::from(!found.is_empty())
}

fn cmd_threats(args: &[String]) -> i32 {
    let project = match positional(args) {
        Some(p) => p,
        None => {
            eprintln!("usage: helperbot threats <project>");
            return 2;
        }
    };
    let res = threats::analyse(&project);
    let md = threats::to_markdown(&res);
    if let Some(out) = opt(args, "--out") {
        if std::fs::write(&out, &md).is_err() {
            eprintln!("could not write {out}");
            return 1;
        }
        println!("Report: {out}");
    } else {
        print!("{md}");
    }
    0
}

fn cmd_harden(args: &[String]) -> i32 {
    if flag(args, "--undo") {
        let project = match positional(args) {
            Some(p) => p,
            None => {
                eprintln!("usage: helperbot harden --undo <project>");
                return 2;
            }
        };
        match harden::undo(&project) {
            Ok(r) => {
                println!("Removed {} added files.", r.removed.len());
                for k in r.kept_because_edited {
                    println!("  kept {k}: you edited it after it was added");
                }
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        }
    } else {
        let project = match positional(args) {
            Some(p) => p,
            None => {
                eprintln!("usage: helperbot harden <project> [--out DIR] [--in-place]");
                return 2;
            }
        };
        let out = opt(args, "--out").unwrap_or_else(|| "helperbot-harden-out".to_string());
        let in_place = flag(args, "--in-place");
        let profile = match opt(args, "--profile") {
            Some(p) => match helperbot::profile::Archetype::from_slug(&p) {
                Some(a) => Some(a),
                None => {
                    eprintln!("unknown --profile '{p}'. Options: {}, generic", helperbot::profile::ALL.iter().map(|a| a.slug()).collect::<Vec<_>>().join(", "));
                    return 2;
                }
            },
            None => None,
        };
        let host = match opt(args, "--host") {
            Some(h) => match helperbot::stack::Host::from_slug(&h) {
                Some(h) => Some(h),
                None => {
                    eprintln!("unknown --host '{h}'. Options: managed (Vercel, Render...), own (your own server), unknown");
                    return 2;
                }
            },
            None => None,
        };
        let test = flag(args, "--test");
        let apply = flag(args, "--apply") || test;
        if apply && in_place {
            eprintln!("--apply and --test work on a copy only. Leave out --in-place.");
            return 2;
        }
        let (leaks, _) = find_leaks(&project);
        let mut tried: Option<helperbot::trial::Trial> = None;
        let run = |broke: &std::collections::BTreeMap<String, String>| harden::run_without(&project, Some(&out), in_place, profile, host, &leaks, None, broke);
        let mut result = run(&Default::default());
        if let (true, Ok(r)) = (test, &mut result) {
            if !r.applied.is_empty() { println!("Your own code runs in this test, in two copies in a temporary folder. The project itself is not touched."); }
            match until_it_works(&project, r, &run) { Ok(t) => tried = Some(t), Err(e) => { eprintln!("{e}"); return 1; } }
        }
        match result {
            Ok(r) => {
                let count = |s: &str| r.findings.iter().filter(|f| f.status == s).count();
                println!("\nProject type: {}{}", r.arch_label, if r.detection.confident || profile.is_some() { "" } else { " (best guess — pass --profile to override)" });
                println!("Built with: {}{}", if r.detection.stack.is_empty() { "nothing recognised" } else { &r.detection.stack }, if r.detection.hosting.is_empty() { String::new() } else { format!("   runs on: {}", r.detection.hosting.join(", ")) });
                if let Some(c) = r.detection.ranked.first() { println!("Because: {}", c.signals.join("; ")); }
                println!("Existing files checked: {}   changed: {}   original project untouched: {}", r.checked, r.changed.len(), if r.original_untouched { "yes" } else { "NO" });
                println!("Added {} new files:", r.added.len());
                for a in &r.added {
                    println!("  + {}", a.path);
                }
                for (p, reason) in &r.skipped {
                    println!("  - skipped {p}: {reason}");
                }
                for n in &r.notes {
                    println!("  note: {n}");
                }
                println!("\nFindings: {}  fixed by added files: {}  need a switch-on step: {}  need a code change (NOT applied): {}  outside the code: {}",
                    r.findings.len(), count("fixed"), count("switch_on"), count("code"), count("outside"));
                println!("Score: {} -> {} now -> {} after switch-on -> ~{} with the suggested code changes",
                    r.scores.before, r.scores.now, r.scores.switched_on, r.scores.with_patch);
                if let Some(p) = &r.patch {
                    println!("Suggested patch (not applied): {p}");
                }
                if !r.check.checks.is_empty() || !r.check.undone.is_empty() {
                    println!("\nAfter the repair ({} round{} of tests, the last one clean):", r.check.rounds, if r.check.rounds == 1 { "" } else { "s" });
                    for c in &r.check.checks { println!("  ok  {}", c.what); }
                    for u in &r.check.undone { println!("  taken back: {}{}: {}. {}", u.file, if u.line > 0 { format!(":{}", u.line) } else { String::new() }, u.what, u.why); }
                }
                if apply {
                    for (rel, text) in &r.applied {
                        if let Err(e) = std::fs::write(std::path::Path::new(&r.target).join(rel), text) { eprintln!("could not write {rel}: {e}"); return 1; }
                    }
                    println!("Applied to the copy (your project is untouched): {} file(s) edited, {} added file(s) connected. Run your tests before using it.", r.applied.len(), r.connected.len());
                    if !r.settings.is_empty() { println!("Before it starts, set: {}", r.settings.join(", ")); }
                }
                if let Some(t) = &tried {
                    show_trial(t);
                    if let (true, Ok(old)) = (t.rounds > 0, std::fs::read_to_string(&r.report)) { let _ = std::fs::write(&r.report, old + &helperbot::trial::to_markdown(t)); }
                    let page = helperbot::graph::page(std::path::Path::new(&r.target).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default().as_str(), &helperbot::graph::compare(&r, Some(t)));
                    let at = std::path::Path::new(&r.target).join(harden::OUT).join("before-and-after.html");
                    if std::fs::write(&at, page).is_ok() { println!("Graphs: {}", at.display()); }
                    harden::settle_manifest(&r.target, &["before-and-after.html", "REPORT.md"]);
                }
                println!("Report: {}", r.report);
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        }
    }
}

type Run<'a> = &'a dyn Fn(&std::collections::BTreeMap<String, String>) -> Result<harden::HardenResult, String>;

/// Test the repaired copy for real. While something is broken: find the repair that did it, take it back, start over.
fn until_it_works(project: &str, r: &mut harden::HardenResult, run: Run) -> Result<helperbot::trial::Trial, String> {
    if r.applied.is_empty() {
        println!("Nothing in your code was changed, so there is nothing that could have broken and nothing to test.");
        return Ok(helperbot::trial::Trial { notes: vec!["Nothing in your code was changed, so your tests were not needed.".into()], ..Default::default() });
    }
    let lab = helperbot::trial::Lab::new(project).map_err(|e| format!("could not make a copy to test in: {e}"))?;
    let say = |s: &str| println!("  {s} ...");
    let mut broke = std::collections::BTreeMap::new();
    for round in 1.. {
        println!("Test round {round}:");
        let (mut t, bad) = lab.compare(r, &say);
        t.rounds = round;
        if bad.is_empty() { return Ok(t); }
        let mut guilty = lab.blame(r, &bad, &say);
        guilty.retain(|id, _| !broke.contains_key(id));
        // Nothing left to take back: say what is wrong rather than going round in circles.
        if guilty.is_empty() || round > 12 { t.notes.extend(bad.iter().map(|b| format!("Still different, and no repair explains it: {}", b.why))); return Ok(t); }
        for (id, why) in &guilty { println!("  Taken back: {} ({why})", id.trim_start_matches('+')); }
        broke.extend(guilty);
        std::fs::remove_dir_all(&r.target).map_err(|e| e.to_string())?;
        *r = run(&broke)?;
    }
    unreachable!()
}

fn show_trial(t: &helperbot::trial::Trial) {
    if t.rounds == 0 { return; }
    println!("\nYour own tests and your app, before and after ({} round{}):", t.rounds, if t.rounds == 1 { "" } else { "s" });
    for s in &t.suites { println!("  {:34} {} passed, {} failed  ->  {} passed, {} failed", s.name, s.before.passed, s.before.failed, s.after.passed, s.after.failed); }
    for p in t.pages.iter().take(24) { println!("  {:34} {} {:>9} bytes {:>7.1} ms  ->  {} {:>9} bytes {:>7.1} ms{}", p.path.chars().take(34).collect::<String>(), p.status.0, p.bytes.0, p.ms.0, p.status.1, p.bytes.1, p.ms.1, if p.locked { "  (locked now, on purpose)" } else { "" }); }
    if let Some((a, b)) = t.headers { println!("  Protection headers sent: {a} of 6  ->  {b} of 6"); }
    for n in &t.notes { println!("  note: {n}"); }
}

fn cmd_serve(args: &[String]) -> i32 {
    let addr = opt(args, "--addr").unwrap_or_else(|| "0.0.0.0:8080".to_string());
    if let Some(dir) = opt(args, "--data") {
        std::env::set_var("HELPERBOT_DATA", dir);
    }
    match web::serve(&addr) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("server error: {e}");
            1
        }
    }
}
