//! Helper Bot command line.
//!
//!   helperbot scan    <project> [--json]
//!   helperbot threats <project> [--out FILE]
//!   helperbot harden  <project> [--out DIR] [--in-place]
//!   helperbot harden  --undo <project>
//!   helperbot serve   [--addr 0.0.0.0:8080]
use helperbot::{harden, scan, threats, web};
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
        eprintln!("usage: helperbot <scan|threats|harden|serve> ...");
        exit(2);
    }
    let cmd = argv[1].as_str();
    let rest: Vec<String> = argv[2..].to_vec();
    let code = match cmd {
        "scan" => cmd_scan(&rest),
        "threats" => cmd_threats(&rest),
        "harden" => cmd_harden(&rest),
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
    for f in &res.findings {
        println!("[{:8}] {}  ->  {}", f.severity.to_uppercase(), f.title, f.loc());
    }
    let c = &res.counts;
    println!("\nScore: {}/100   critical: {}  high: {}  medium: {}  low: {}", res.score, c.critical, c.high, c.medium, c.low);
    0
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
                    eprintln!("unknown --profile '{p}'. Options: ecommerce, saas-api, auth-app, file-upload, static-site, internal-admin, cms, generic");
                    return 2;
                }
            },
            None => None,
        };
        match harden::run_profiled(&project, Some(&out), in_place, profile) {
            Ok(r) => {
                let count = |s: &str| r.findings.iter().filter(|f| f.status == s).count();
                println!("\nProject type: {}{}", r.arch_label, if r.detection.confident || profile.is_some() { "" } else { " (best guess — pass --profile to override)" });
                println!("Existing files checked: {}   changed: {}   original project untouched: {}", r.checked, r.changed.len(), if r.original_untouched { "yes" } else { "NO" });
                println!("Added {} new files:", r.added.len());
                for a in &r.added {
                    println!("  + {}", a.path);
                }
                for (p, reason) in &r.skipped {
                    println!("  - skipped {p}: {reason}");
                }
                println!("\nFindings: {}  fixed by added files: {}  need a switch-on step: {}  need a code change (NOT applied): {}  outside the code: {}",
                    r.findings.len(), count("fixed"), count("switch_on"), count("code"), count("outside"));
                println!("Score: {} -> {} now -> {} after switch-on -> ~{} with the suggested code changes",
                    r.scores.before, r.scores.now, r.scores.switched_on, r.scores.with_patch);
                if let Some(p) = &r.patch {
                    println!("Suggested patch (not applied): {p}");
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

fn cmd_serve(args: &[String]) -> i32 {
    let addr = opt(args, "--addr").unwrap_or_else(|| "0.0.0.0:8080".to_string());
    match web::serve(&addr) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("server error: {e}");
            1
        }
    }
}
