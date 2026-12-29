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
    // One fewer than the reference tool, which took hashing a password (`.update(req.body.password)`) for a MongoDB update.
    assert_eq!(r.findings.len(), 33, "shop demo should yield 33 findings");
    // One more than the reference tool: its AWS key is the published sample, so it counts as medium.
    assert_eq!(r.score, 19);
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

/// Small made-up projects: what each one is, and what it must and must not be given.
#[test]
fn recognises_projects_and_gives_only_steps_that_fit() {
    let cases: &[(&str, &[(&str, &str)], &str, &[&str], &[&str])] = &[
        ("flask-shop", &[("requirements.txt", "flask==3.0\nstripe\n"), ("app.py", "from flask import Flask\napp = Flask(__name__)\n"), ("README.md", "graphql fastapi wordpress jekyll")], "ecommerce", &["helperbot_security.py", ".github/dependabot.yml"], &["helperbot-hardening/nginx/helperbot-server.conf", "helperbot-dos.js"]),
        ("tool", &[("Cargo.toml", "[package]\nname = \"tool\"\n[[bin]]\nname = \"tool\"\n"), ("src/main.rs", "fn main() { println!(\"login payment checkout\"); }\n")], "cli", &[".github/dependabot.yml"], &["helperbot-hardening/firewall/ufw-setup.sh"]),
        ("pylib", &[("pyproject.toml", "[build-system]\nrequires = [\"flit_core\"]\n[project]\nname = \"pylib\"\n[dependency-groups]\ntests = [\"pytest\"]\n"), ("src/pylib/core.py", "x = 1\n"), ("examples/app.py", "from flask import Flask\napp = Flask(__name__)\n")], "library", &["SECURITY.md"], &["helperbot_security.py", "examples/helperbot_security.py"]),
        ("site", &[("index.html", "<h1>Hi</h1>"), ("netlify.toml", "[build]\npublish = \".\"\n")], "static-site", &["_headers"], &[".github/dependabot.yml", "helperbot-hardening/firewall/ufw-setup.sh"]),
        ("model", &[("requirements.txt", "torch\nscikit-learn\n"), ("train.py", "import torch\n"), ("a.ipynb", "{}")], "data-ml", &[".github/dependabot.yml"], &["helperbot-hardening/nginx/helperbot-server.conf"]),
        ("api", &[("app/main.py", "from fastapi import FastAPI\napp = FastAPI(\n    title=\"x\",\n)\n"), ("app/__init__.py", ""), ("requirements.txt", "fastapi\n"), ("render.yaml", "services: []\n")], "saas-api", &["app/helperbot_security.py"], &["helperbot-hardening/firewall/ufw-setup.sh"]),
        ("box", &[("package.json", "{\"private\":true,\"dependencies\":{\"express\":\"4\",\"bcrypt\":\"5\"}}"), ("server.js", "const express = require('express');\nconst app = express();\napp.listen(3000);\n"), ("nginx.conf", "server {}\n")], "auth-app", &["helperbot-hardening/firewall/ufw-setup.sh", "helperbot-hardening/nginx/helperbot-server.conf"], &["helperbot_security.py"]),
        ("infra", &[("main.tf", "resource \"aws_vpc\" \"v\" {}\n"), ("variables.tf", "")], "infrastructure", &["SECURITY.md"], &["helperbot-dos.js", "helperbot-hardening/nginx/helperbot-server.conf"]),
        ("dj", &[("requirements.txt", "Django==5\n"), ("mysite/settings.py", "DEBUG = False\nINSTALLED_APPS = []\n"), ("mysite/__init__.py", "")], "web-app", &["mysite/helperbot_security_settings.py"], &["helperbot_security.py"]),
        ("phone", &[("pubspec.yaml", "name: phone\ndependencies:\n  flutter:\n    sdk: flutter\n"), ("lib/main.dart", "void main() {}\n")], "mobile-desktop", &[".github/dependabot.yml"], &["helperbot-hardening/firewall/ufw-setup.sh"]),
    ];
    for (name, files, kind, must, must_not) in cases {
        let root = tmp("kinds").join(name);
        for (rel, text) in *files {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        let out = tmp("kinds-out").join(name);
        let r = helperbot::harden::run(root.to_str().unwrap(), Some(out.to_str().unwrap()), false).unwrap();
        assert_eq!(r.arch_slug, *kind, "{name}: {:?}", r.detection.ranked.iter().map(|c| (&c.archetype, c.score)).collect::<Vec<_>>());
        let added: Vec<&str> = r.added.iter().map(|a| a.path.as_str()).collect();
        for m in *must { assert!(added.contains(m), "{name} should get {m}, got {added:?}"); }
        for m in *must_not { assert!(!added.contains(m), "{name} should not get {m}"); }
        assert!(r.changed.is_empty() && r.introduced.is_empty(), "{name}");
        if *name == "api" {
            assert_eq!(r.applied["app/main.py"], "from fastapi import FastAPI\napp = FastAPI(\n    title=\"x\",\n)\nfrom .helperbot_security import harden\nharden(app)\n");
        }
    }
}

fn project(name: &str, files: &[(&str, &str)]) -> (PathBuf, harden::HardenResult) {
    let root = tmp(&format!("p-{name}")).join(name);
    for (rel, text) in files { let p = root.join(rel); fs::create_dir_all(p.parent().unwrap()).unwrap(); fs::write(p, text).unwrap(); }
    let out = tmp(&format!("o-{name}"));
    let r = harden::run(root.to_str().unwrap(), Some(out.to_str().unwrap()), false).unwrap();
    (root, r)
}
fn added<'a>(r: &'a harden::HardenResult, path: &str) -> &'a str { &r.added.iter().find(|a| a.path == path).unwrap_or_else(|| panic!("no {path} in {:?}", r.added.iter().map(|a| &a.path).collect::<Vec<_>>())).content }

/// A one-line package.json once came out broken, and the ready-made copy could not start.
#[test]
fn an_express_app_needs_no_packages_and_keeps_its_own_style() {
    let pkg = r#"{ "name": "s", "private": true, "main": "server.js", "dependencies": { "express": "^4.21.0" } }"#;
    let (_, r) = project("cjs", &[("package.json", pkg), ("server.js", "'use strict';\nconst express = require('express');\nconst app = express();\napp.post('/login', (req, res) => res.json({}));\napp.listen(3000);\n")]);
    assert!(!r.applied.contains_key("package.json"));
    let js = &r.applied["server.js"];
    let (limits, headers) = (js.find("require('./helperbot-dos.js'); dosProtect(app);").unwrap(), js.find("require('./helperbot.security.js'); helperbot(app);").unwrap());
    assert!(js.find("express();").unwrap() < limits && limits < headers);
    let esm = r#"{ "name": "s", "private": true, "type": "module", "dependencies": { "express": "^4.21.0" } }"#;
    let (_, r) = project("esm", &[("package.json", esm), ("server.js", "import express from 'express';\nexport function make() {\n  const app = express();\n  app.post('/login', (req, res) => res.json({}));\n  return app;\n}\n")]);
    let js = &r.applied["server.js"];
    assert!(js.starts_with("import dosProtect from './helperbot-dos.cjs';") && !js.contains("require("), "{js}");
    assert!(js.contains("\n  dosProtect(app);") && js.contains("\n  helperbot(app);"));
    assert!(added(&r, "helperbot.security.cjs").contains("require('./helperbot-dos.cjs')"));
    // A TypeScript build doesn't carry plain files along, so the owner connects those.
    let (_, r) = project("ts", &[("package.json", pkg), ("src/server.ts", "import express from 'express';\nconst app = express();\napp.post('/login', (req, res) => res.json({}));\n")]);
    assert!(r.applied.is_empty() && r.added.iter().any(|a| a.path == "src/helperbot-dos.cjs" && !a.switch_on.is_empty()));
}

/// Following the old advice replaced the site's own policy with a weaker one.
#[test]
fn headers_are_added_to_what_the_site_has() {
    let own = r#"{ "headers": [{ "source": "/(.*)", "headers": [{ "key": "Content-Security-Policy", "value": "default-src 'self'; frame-ancestors 'none'" }, { "key": "Referrer-Policy", "value": "same-origin" }] }] }"#;
    let (_, r) = project("site", &[("web/index.html", "<h1>Hi</h1><script src=\"a.js\"></script>"), ("web/a.js", "navigator.geolocation.getCurrentPosition(x => x);\n"), ("web/vercel.json", own)]);
    let new = &r.applied["web/vercel.json"];
    assert!(new.contains("default-src 'self'; frame-ancestors 'none'") && new.contains("same-origin") && !new.contains("strict-origin"));
    assert!(new.contains("geolocation=(self)") && new.contains("nosniff") && !new.contains("X-Frame-Options"));
    assert_eq!(added(&r, "helperbot-hardening/web/vercel.json"), new);
    // Scanned again with that file in place, there is nothing left to say about it.
    let (_, r) = project("site2", &[("web/index.html", "<h1>Hi</h1>"), ("web/vercel.json", new)]);
    assert!(r.applied.is_empty() && r.notes.iter().any(|n| n.contains("already sends")));
}

/// What the threat map knows must reach the score and the report.
#[test]
fn a_bare_python_server_gets_limits() {
    let app = "from http.server import BaseHTTPRequestHandler, HTTPServer\n\nclass Api(BaseHTTPRequestHandler):\n    def do_POST(self):\n        n = int(self.headers['Content-Length'])\n        self.rfile.read(n)\n        if self.path == '/run':\n            self.send_response(200)\n            self.end_headers()\n\nHTTPServer(('', 8000), Api).serve_forever()\n";
    let (_, r) = project("bare", &[("server.py", app)]);
    assert!(r.findings.iter().any(|f| f.rule == "TH-PUBLIC-NO-LIMIT" && f.status == "switch_on"), "{:?}", r.findings.iter().map(|f| &f.rule).collect::<Vec<_>>());
    assert!(r.applied["server.py"].contains("from helperbot_security import harden\n\n@harden\nclass Api("));
    assert!(r.scores.before < r.scores.switched_on);
    assert!(!added(&r, "helperbot_security.py").contains("__PERMISSIONS__"));
}

#[test]
fn an_edit_that_no_longer_reads_is_dropped() {
    assert!(helperbot::trace::mistakes("const a = 1;", ".js") == Some(0) && helperbot::trace::mistakes("const a = ;{", ".js").unwrap() > 0);
    // The example keeps the rest of their line.
    let (_, r) = project("bind", &[("app.py", "from flask import Flask\napp = Flask(__name__)\napp.run(host=\"0.0.0.0\", port=5000, debug=False)\n")]);
    let f = r.findings.iter().find(|f| f.rule == "PY-BIND-ALL").unwrap();
    assert_eq!(harden::example(f).unwrap(), "app.run(host=\"127.0.0.1\", port=5000, debug=False)");
    assert!(added(&r, ".gitignore").contains(".env\n"));
}
