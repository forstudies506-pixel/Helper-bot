//! Which part of a project a file belongs to. A test's fake password or a tutorial's unsafe example is
//! not a hole in the running app, so those findings are listed apart and don't count towards the score.
use crate::model::Finding;
use crate::util::{basename, extension, is_match};

/// Other people's code, copied in. Never the project's own to fix line by line.
pub const VENDORED: &[&str] = &["site-packages", "bower_components", "third_party", "third-party", "Pods"];
const TESTS: &[&str] = &["test", "tests", "__tests__", "testing", "testsuite", "spec", "specs", "e2e", "cypress", "playwright", "fixture", "fixtures", "__fixtures__", "testdata", "mocks", "__mocks__", "benchmark", "benchmarks"];
const DOCS: &[&str] = &["doc", "docs", "docs_src", "documentation", "example", "examples", "sample", "samples", "demo", "demos", "tutorial", "tutorials"];
const CODE: &[&str] = &[".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".php", ".rb", ".go", ".java", ".cs", ".rs", ".html", ".vue", ".svelte", ".tf", ".c", ".cpp", ".kt", ".swift", ".sh"];

#[derive(Clone, Default)]
pub struct Scope { docs_are_the_app: bool }

fn in_dir(rel: &str, names: &[&str]) -> bool {
    let l = rel.to_lowercase();
    let mut parts: Vec<&str> = l.split('/').collect();
    parts.pop();
    parts.iter().any(|p| names.contains(p))
}

fn is_test(rel: &str) -> bool {
    let l = rel.to_lowercase();
    let b = basename(&l);
    in_dir(rel, TESTS) || l.contains("src/it/") || b.contains(".test.") || b.contains(".spec.") || b.starts_with("test_") || b.starts_with("conftest")
        || b.rsplit_once('.').is_some_and(|(s, _)| s.ends_with("_test") || s.ends_with("_spec")) || basename(rel).rsplit_once('.').is_some_and(|(s, e)| (e == "java" || e == "kt" || e == "cs") && (s.ends_with("Test") || s.ends_with("Tests")))
}

/// A well-known library copied into the project, such as jquery.js, by its file name.
fn is_library_copy(rel: &str) -> bool {
    extension(rel) == ".js" && is_match(r"(?i)^(jquery|bootstrap|modernizr|html5(shiv)?|respond|lte-ie7|popper|moment|lodash|underscore|backbone|angular|handlebars|mustache|codemirror|tinymce|ckeditor|highlight|prism|raphael|morris|fullcalendar|datatables|select2|three|d3|swagger-ui|materialize|semantic|foundation|uikit)([.\-_]\w+)*\.js$|[.\-]min\.js$", basename(rel))
}

impl Scope {
    pub fn of(files: &[String]) -> Scope {
        // A project that lives entirely in demo/ or examples/ is that demo.
        let app = files.iter().any(|f| CODE.contains(&extension(f).as_str()) && !is_test(f) && !in_dir(f, DOCS));
        Scope { docs_are_the_app: !app }
    }

    pub fn aside(&self, rel: &str) -> bool {
        is_test(rel) || is_library_copy(rel) || (!self.docs_are_the_app && in_dir(rel, DOCS)) || [".md", ".rst", ".mdx"].contains(&extension(rel).as_str())
    }

    /// Set findings apart. A key in a provider's own format stays in the main list even in a test: it may be live.
    pub fn sort(&self, findings: &mut [Finding]) {
        for f in findings.iter_mut() {
            let known_key = f.rule.starts_with("SEC-") && f.rule != "SEC-GENERIC";
            let aside = self.aside(&f.file);
            f.aside = aside && !known_key;
            if aside && known_key && f.severity != "low" { f.severity = "medium".into(); }
        }
    }
}

/// A protection file of ours. On its own it does nothing, so its words must not count as protection.
pub fn ours(rel: &str) -> bool { ["helperbot-dos.", "helperbot.security.", "helperbot_security", "helperbot-headers", "helperbot-speed.", "helperbot_speed"].iter().any(|p| basename(rel).starts_with(p)) || rel.contains("helperbot-hardening/") }

/// Which lines are code, rather than a comment or a Python docstring.
pub fn code_lines(text: &str, ext: &str) -> Vec<bool> {
    let c_like = [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".java", ".go", ".cs", ".vue", ".svelte", ".tf", ".hcl"].contains(&ext);
    let html = [".html", ".htm", ".erb", ".vue", ".svelte", ".php"].contains(&ext);
    let mut end: Option<&'static str> = None;
    let mut value: Option<&'static str> = None; // inside x = """...""", which is a value, not a comment
    text.lines().map(|line| {
        let t = line.trim();
        if let Some(e) = end {
            if let Some(at) = t.find(e) {
                end = None;
                let rest = t[at + e.len()..].trim();
                return e == "*/" && !rest.is_empty() && !rest.starts_with("//");
            }
            return false;
        }
        for (open, close, on) in [("/*", "*/", c_like), ("<!--", "-->", html), ("=begin", "=end", ext == ".rb")] {
            if on && t.starts_with(open) {
                if !t[open.len()..].contains(close) { end = Some(close); }
                return t.split_once(close).is_some_and(|(_, r)| !r.trim().is_empty());
            }
        }
        if ext == ".py" {
            // Only a string that starts a line is a docstring; `x = """..."""` is a value and stays in view.
            if let Some(q) = value { if line.matches(q).count() % 2 == 1 { value = None; } return true; }
            let s = t.trim_start_matches(['r', 'R', 'u', 'U']);
            for q in ["\"\"\"", "'''"] {
                if s.starts_with(q) { if !s[3..].contains(q) { end = Some(q); } return false; }
                if !t.starts_with('#') && line.matches(q).count() % 2 == 1 { value = Some(q); return true; }
            }
        }
        !(t.starts_with("//") || t.starts_with('#') || t.starts_with('*') || t.starts_with("/*") || t.starts_with("<!--"))
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v(x: &[&str]) -> Vec<String> { x.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn tells_the_app_from_its_tests_and_docs() {
        let s = Scope::of(&v(&["lib/app.js", "examples/auth/index.js"]));
        for f in ["test/app.js", "src/a.test.ts", "examples/auth/index.js", "README.md", "docs_src/x.py", "src/test/java/ATest.java", "pkg/db_test.go", "static/js/jquery.snippet.js"] { assert!(s.aside(f), "{f}"); }
        for f in ["lib/app.js", "src/contest.js", "src/latest/index.js", "app/models/test.rb.js/x.js", "src/testimonials.js"] { assert!(!s.aside(f), "{f}"); }
        // Nothing but a demo: then the demo is the project. Its tests are still tests.
        let s = Scope::of(&v(&["demo/server.js", "demo/test/a.js"]));
        assert!(!s.aside("demo/server.js") && s.aside("demo/test/a.js"));
    }

    #[test]
    fn comments_and_docstrings_are_not_code() {
        assert_eq!(code_lines("def f():\n    \"\"\"Run with\n    debug=True\n    \"\"\"\n    q = \"\"\"SELECT\n    x\"\"\"\n    # no\n    run()", ".py"), [true, false, false, false, true, true, false, true]);
        // The end of a long value is not the start of a docstring.
        assert_eq!(code_lines("a = '''<b>\n x\n'''\nyaml.load(y)", ".py"), [true, true, true, true]);
        assert_eq!(code_lines("/* a\n b\n*/\nx();\n/* c */ y();\n// z", ".js"), [false, false, false, true, true, false]);
    }
}
