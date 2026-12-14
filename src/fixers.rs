//! Deterministic fixers. Each one either adds new files/lines or edits the single line a finding points
//! at. Nothing here deletes user code, and the diff guard checks that promise independently.
//! The hardening agent only ever uses their output as a *suggestion*: it never writes these edits.

use crate::finding::*;
use fancy_regex::{Captures, NoExpand, Regex};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

pub const SECURITY_FILE: &str = "helperbot.security.js";
pub const SECURITY_JS: &str = r#"// Added by Helper Bot. Review before deploying.
// To undo: delete this file and the one "helperbot" require line in your app.
const path = require('path');

let helmet = null;
let rateLimit = null;
try { helmet = require('helmet'); } catch (e) { console.warn('[helperbot] security headers off: run npm install helmet'); }
try { rateLimit = require('express-rate-limit'); } catch (e) { console.warn('[helperbot] rate limit off: run npm install express-rate-limit'); }

function helperbot(app) {
  app.disable('x-powered-by');
  if (helmet) app.use(helmet());
  if (rateLimit) {
    const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
    app.use(['/login', '/signup', '/register', '/reset', '/api/login', '/api/auth'], authLimiter);
  }
}

// Allows the request only when the logged-in user has the admin role.
// Adapt the user lookup if your app stores the user somewhere else.
helperbot.requireAdmin = function requireAdmin(req, res, next) {
  const user = (req.session && req.session.user) || req.user;
  if (user && user.role === 'admin') return next();
  return res.status(403).send('Forbidden');
};

helperbot.escapeHtml = function escapeHtml(value) {
  const map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  return String(value).replace(/[&<>"']/g, (c) => map[c]);
};

// Keeps only the file name, so "../../.env" becomes ".env" inside the intended folder.
helperbot.safeFileName = function safeFileName(name) {
  return path.basename(String(name));
};

module.exports = helperbot;
"#;

const ALLOWED_ORIGINS: &str = "(process.env.ALLOWED_ORIGINS || 'http://localhost:3000').split(',')";

pub struct Ctx {
    pub files: BTreeMap<String, Vec<String>>,
    pub deps: HashSet<String>,
    pub need_security: BTreeSet<String>,
    pub need_middleware: bool,
    pub env_vars: Vec<(String, String)>,
    pub applied: Vec<(String, String, String)>, // finding, fixer, note
    pub skipped: Vec<(String, String)>,         // finding, reason
    pub new_files: Vec<(String, String)>,
    pub gitignore: bool,
}

impl Ctx {
    pub fn new(files: BTreeMap<String, Vec<String>>, deps: HashSet<String>) -> Ctx {
        Ctx { files, deps, need_security: BTreeSet::new(), need_middleware: false, env_vars: Vec::new(),
              applied: Vec::new(), skipped: Vec::new(), new_files: Vec::new(), gitignore: false }
    }
    fn set_env(&mut self, k: &str, note: &str) {
        match self.env_vars.iter_mut().find(|(n, _)| n == k) {
            Some(e) => e.1 = note.into(),
            None => self.env_vars.push((k.into(), note.into())),
        }
    }
    pub fn is_new(&self, rel: &str) -> bool {
        self.new_files.iter().any(|(k, _)| k == rel)
    }
}

static REQ_VALUE: LazyLock<Regex> = LazyLock::new(|| rx(r"req\.(?:query|params|body)\.[A-Za-z_$][\w$]*"));
static SQL1: LazyLock<Regex> = LazyLock::new(|| {
    rx(r#"(?P<q>["'])(?P<sql>[^"']*?)(?P<open>'?)(?P=q)\s*\+\s*(?P<expr>[\w$.\[\]]+)(?:\s*\+\s*(?P<q2>["'])'(?P=q2))?(?=\s*[,)])"#)
});
static SQL2: LazyLock<Regex> = LazyLock::new(|| rx(r"`(?P<pre>[^`$]*?)'?\$\{(?P<expr>[^}]+)\}'?(?P<post>[^`$]*)`"));

fn g<'a>(c: &'a Captures, n: &str) -> &'a str {
    c.name(n).map(|m| m.as_str()).unwrap_or("")
}

pub fn fx_sql_param(line: &str, _f: &Finding, ctx: &mut Ctx) -> Option<String> {
    let ph = if ctx.deps.contains("pg") { "$1" } else { "?" };
    if let Some(m) = find(&SQL1, line) {
        let w = m.get(0).unwrap();
        return Some(format!("{}{}{}{}{}, [{}]{}", &line[..w.start()], g(&m, "q"), g(&m, "sql"), ph, g(&m, "q"), g(&m, "expr"), &line[w.end()..]));
    }
    if let Some(m) = find(&SQL2, line) {
        let w = m.get(0).unwrap();
        return Some(format!("{}`{}{}{}`, [{}]{}", &line[..w.start()], g(&m, "pre"), ph, g(&m, "post"), g(&m, "expr").trim(), &line[w.end()..]));
    }
    None
}

static INNER: LazyLock<Regex> = LazyLock::new(|| rx(r"\.(innerHTML|outerHTML)\s*=(?!=)\s*(.*)"));
static LITERAL_HTML: LazyLock<Regex> = LazyLock::new(|| rx(r#"^(["'`])[^"'`]*<"#));
static INNER_SUB: LazyLock<Regex> = LazyLock::new(|| rx(r"\.innerHTML(\s*)=(?!=)"));

pub fn fx_innerhtml(line: &str, _f: &Finding, _ctx: &mut Ctx) -> Option<String> {
    let m = find(&INNER, line)?;
    if &m[1] == "outerHTML" || is_match(&LITERAL_HTML, m[2].trim()) {
        return None; // a literal HTML template needs a person to decide
    }
    Some(INNER_SUB.replacen(line, 1, ".textContent${1}=").to_string())
}

fn wrap_req_values(line: &str, func: &str, limit: usize) -> String {
    REQ_VALUE.replacen(line, limit, |c: &Captures| format!("{func}({})", &c[0])).to_string()
}

pub fn fx_escape_html(line: &str, f: &Finding, ctx: &mut Ctx) -> Option<String> {
    if line.contains("helperbot.escapeHtml") {
        return None;
    }
    let new = wrap_req_values(line, "helperbot.escapeHtml", 0);
    (new != line).then(|| {
        ctx.need_security.insert(f.file.clone());
        new
    })
}

pub fn fx_safe_path(line: &str, f: &Finding, ctx: &mut Ctx) -> Option<String> {
    if line.contains("helperbot.safeFileName") {
        return None;
    }
    let new = wrap_req_values(line, "helperbot.safeFileName", 1);
    (new != line).then(|| {
        ctx.need_security.insert(f.file.clone());
        new
    })
}

static CORS_ANY: LazyLock<Regex> = LazyLock::new(|| rx(r#"origin\s*:\s*(['"])\*\1"#));
static CORS_DEFAULT: LazyLock<Regex> = LazyLock::new(|| rx(r"\bcors\(\s*\)"));

pub fn fx_cors(line: &str, _f: &Finding, ctx: &mut Ctx) -> Option<String> {
    let new = CORS_ANY.replace_all(line, NoExpand(&format!("origin: {ALLOWED_ORIGINS}"))).to_string();
    let new = CORS_DEFAULT.replace_all(&new, NoExpand(&format!("cors({{ origin: {ALLOWED_ORIGINS} }})"))).to_string();
    (new != line).then(|| {
        ctx.set_env("ALLOWED_ORIGINS", "comma-separated list of sites allowed to call the API");
        new
    })
}

static HTTPONLY_OFF: LazyLock<Regex> = LazyLock::new(|| rx(r"httpOnly\s*:\s*false"));
static SECURE_OFF: LazyLock<Regex> = LazyLock::new(|| rx(r"secure\s*:\s*false"));

pub fn fx_cookie(line: &str, _f: &Finding, _ctx: &mut Ctx) -> Option<String> {
    let new = HTTPONLY_OFF.replace_all(line, NoExpand("httpOnly: true")).to_string();
    let new = SECURE_OFF.replace_all(&new, NoExpand("secure: process.env.NODE_ENV === 'production'")).to_string();
    (new != line).then_some(new)
}

static DECL_SECRET: LazyLock<Regex> = LazyLock::new(|| rx(r#"\b(const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"])[^'"]*\3"#));
static PROP_SECRET: LazyLock<Regex> = LazyLock::new(|| rx(r#"\b([A-Za-z_$][\w$]*)\s*:\s*(['"])[^'"]*\2"#));

/// camelCase -> CAMEL_CASE (an underscore before every capital except the first character).
fn snake_upper(s: &str) -> String {
    let mut o = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && c.is_ascii_uppercase() {
            o.push('_');
        }
        o.push(c);
    }
    o.to_uppercase()
}

fn py_isupper(s: &str) -> bool {
    s.chars().any(|c| c.is_alphabetic()) && !s.chars().any(|c| c.is_lowercase())
}

pub fn fx_secret_env(line: &str, f: &Finding, ctx: &mut Ctx) -> Option<String> {
    let note = format!("moved out of {} - rotate the old value", f.file);
    if let Some(m) = find(&DECL_SECRET, line) {
        let var = &m[2];
        let name = if py_isupper(var) { var.to_string() } else { snake_upper(var) };
        ctx.set_env(&name, &note);
        let w = m.get(0).unwrap();
        return Some(format!("{}{} {} = process.env.{}{}", &line[..w.start()], &m[1], var, name, &line[w.end()..]));
    }
    if let Some(m) = find(&PROP_SECRET, line) {
        let key = &m[1];
        let name = if key.to_lowercase() == "secret" { "SESSION_SECRET".to_string() } else { snake_upper(key) };
        ctx.set_env(&name, &note);
        let w = m.get(0).unwrap();
        return Some(format!("{}{}: process.env.{}{}", &line[..w.start()], key, name, &line[w.end()..]));
    }
    None
}

static ADMIN_ROUTE: LazyLock<Regex> = LazyLock::new(|| rx(r#"(\.(?:get|post|put|patch|delete|all)\(\s*(['"`])/(?:api/)?admin[^'"`]*\2\s*,\s*)"#));

pub fn fx_admin_guard(line: &str, f: &Finding, ctx: &mut Ctx) -> Option<String> {
    if line.contains("requireAdmin") {
        return None;
    }
    let new = ADMIN_ROUTE.replacen(line, 1, "${1}helperbot.requireAdmin, ").to_string();
    (new != line).then(|| {
        ctx.need_security.insert(f.file.clone());
        new
    })
}

static STACK: LazyLock<Regex> = LazyLock::new(|| rx(r"\b(err|error|e)\.stack\b"));

pub fn fx_hide_stack(line: &str, _f: &Finding, _ctx: &mut Ctx) -> Option<String> {
    let new = STACK.replace_all(line, NoExpand("'Internal server error'")).to_string();
    (new != line).then_some(new)
}

pub type LineFixer = fn(&str, &Finding, &mut Ctx) -> Option<String>;

pub fn line_fixer(name: &str) -> Option<LineFixer> {
    Some(match name {
        "sql_param" => fx_sql_param,
        "innerhtml" => fx_innerhtml,
        "escape_html" => fx_escape_html,
        "safe_path" => fx_safe_path,
        "cors" => fx_cors,
        "cookie" => fx_cookie,
        "secret_env" => fx_secret_env,
        "admin_guard" => fx_admin_guard,
        "hide_stack" => fx_hide_stack,
        _ => return None,
    })
}

// ---------------- project fixers ----------------

/// Python's os.path.relpath(target, dirname(from_file) or "."), as a require() path.
pub fn rel_require(from_file: &str, target: &str) -> String {
    let from: Vec<&str> = dirname(from_file).split('/').filter(|s| !s.is_empty()).collect();
    let to: Vec<&str> = target.split('/').filter(|s| !s.is_empty()).collect();
    let common = from.iter().zip(to.iter()).take_while(|(a, b)| a == b).count();
    let mut parts: Vec<&str> = vec![".."; from.len() - common];
    parts.extend(&to[common..]);
    let rel = parts.join("/");
    if rel.starts_with('.') { rel } else { format!("./{rel}") }
}

static REQUIRE_OR_IMPORT: LazyLock<Regex> = LazyLock::new(|| rx(r"require\(|^import "));

fn insert_requires(ctx: &mut Ctx, app_file: &str, app_idx: usize, app_var: &str) {
    let sec_path = join(dirname(app_file), SECURITY_FILE);
    ctx.new_files.retain(|(k, _)| k != &sec_path);
    ctx.new_files.insert(0, (sec_path.clone(), SECURITY_JS.to_string()));
    let req = rel_require(app_file, &sec_path);
    ctx.files.get_mut(app_file).unwrap()
        .insert(app_idx + 1, format!("const helperbot = require('{req}'); helperbot({app_var}); // added by Helper Bot"));
    for rel in ctx.need_security.clone() {
        if rel == app_file {
            continue;
        }
        let Some(lines) = ctx.files.get_mut(&rel) else { continue };
        let last = lines.iter().take(40).enumerate().filter(|(_, l)| is_match(&REQUIRE_OR_IMPORT, l)).map(|(i, _)| i as isize).max().unwrap_or(-1);
        lines.insert((last + 1) as usize, format!("const helperbot = require('{}'); // added by Helper Bot", rel_require(&rel, &sec_path)));
    }
}

static DEPS_START: LazyLock<Regex> = LazyLock::new(|| rx(r#"^\s*"dependencies"\s*:\s*\{"#));
static CLOSE_BRACE: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*\}"));

fn add_package_deps(ctx: &mut Ctx, app_file: &str) {
    let pkg_rel = join(dirname(app_file), "package.json");
    let Some(lines) = ctx.files.get_mut(&pkg_rel) else { return };
    let Ok(pkg) = serde_json::from_str::<serde_json::Value>(&lines.join("\n")) else { return };
    let deps = pkg.get("dependencies").and_then(|d| d.as_object()).cloned().unwrap_or_default();
    let add: Vec<(&str, &str)> = [("helmet", "^8.0.0"), ("express-rate-limit", "^7.4.0")]
        .into_iter().filter(|(k, _)| !deps.contains_key(*k)).collect();
    if add.is_empty() {
        return;
    }
    let Some(start) = lines.iter().position(|l| is_match(&DEPS_START, l)) else { return };
    let Some(end) = (start..lines.len()).find(|&i| is_match(&CLOSE_BRACE, &lines[i])) else { return };
    let last = end - 1;
    let indent = if last > start {
        lines[last].chars().take_while(|c| c.is_whitespace()).collect::<String>()
    } else {
        "    ".into()
    };
    if last > start && !lines[last].trim_end().ends_with(',') {
        lines[last] = format!("{},", lines[last].trim_end());
    }
    let n = add.len();
    let new: Vec<String> = add.iter().enumerate()
        .map(|(i, (k, v))| format!("{indent}\"{k}\": \"{v}\"{}", if i < n - 1 { "," } else { "" })).collect();
    for (k, l) in new.into_iter().enumerate() {
        lines.insert(end + k, l);
    }
    let names = add.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(", ");
    ctx.applied.push(("(dependencies)".into(), "package_deps".into(), format!("added {names} to {pkg_rel}; run npm install")));
}

static EXPRESS_APP: LazyLock<Regex> = LazyLock::new(|| rx(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*express\(\s*\)"));
static ENV_NAME: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*([A-Z0-9_]+)\s*="));

/// files: rel -> text. Returns every file's proposed text (existing and new) and the context.
pub fn apply_fixes(files: &BTreeMap<String, String>, findings: &[Finding], approved: &HashSet<String>,
                   deps: HashSet<String>) -> (BTreeMap<String, String>, Ctx) {
    let mut ctx = Ctx::new(files.iter().map(|(k, v)| (k.clone(), v.split('\n').map(String::from).collect())).collect(), deps);
    let mut by_line: BTreeMap<(String, usize), Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        let Some(fixer) = f.fixer.as_deref() else { continue };
        if !approved.contains(&f.id) {
            continue;
        }
        if line_fixer(fixer).is_some() && f.line > 0 && ctx.files.contains_key(&f.file) {
            by_line.entry((f.file.clone(), f.line)).or_default().push(f);
        } else if fixer == "security_middleware" {
            ctx.need_middleware = true;
            ctx.applied.push((f.id.clone(), fixer.into(), format!("added helmet and login rate limiting in {SECURITY_FILE}")));
        } else if fixer == "gitignore_env" {
            ctx.gitignore = true;
            ctx.applied.push((f.id.clone(), fixer.into(), "added .env to .gitignore".into()));
        }
    }
    for ((rel, lineno), fs) in &by_line {
        for f in fs {
            let fixer = line_fixer(f.fixer.as_deref().unwrap()).unwrap();
            let current = ctx.files[rel].get(lineno - 1).cloned().unwrap_or_default();
            match fixer(&current, f, &mut ctx) {
                None => ctx.skipped.push((f.id.clone(), "pattern too complex for an automatic fix; needs a person".into())),
                Some(new) => {
                    if let Some(l) = ctx.files.get_mut(rel).and_then(|v| v.get_mut(lineno - 1)) {
                        *l = new;
                    }
                    ctx.applied.push((f.id.clone(), f.fixer.clone().unwrap(), "edited 1 line".into()));
                }
            }
        }
    }
    if ctx.need_middleware || !ctx.need_security.is_empty() {
        let mut app: Option<(String, usize, String)> = None;
        'o: for (rel, lines) in &ctx.files {
            for (i, l) in lines.iter().enumerate() {
                if let Some(m) = find(&EXPRESS_APP, l) {
                    app = Some((rel.clone(), i, m[1].to_string()));
                    break 'o;
                }
            }
        }
        match app {
            Some((file, idx, var)) => {
                ctx.need_security.insert(file.clone());
                insert_requires(&mut ctx, &file, idx, &var);
                add_package_deps(&mut ctx, &file);
            }
            None => ctx.skipped.push(("(middleware)".into(), "no express() app found to attach middleware to".into())),
        }
    }
    if ctx.gitignore {
        let block = ["", "# added by Helper Bot: keep secrets out of git", ".env", ".env.*", "!.env.example"];
        match ctx.files.get_mut(".gitignore") {
            None => ctx.new_files.push((".gitignore".into(), block[1..].join("\n") + "\n")),
            Some(gi) => {
                while gi.last().map(|l| l.is_empty()).unwrap_or(false) {
                    gi.pop();
                }
                gi.extend(block.iter().map(|s| s.to_string()));
                gi.push(String::new());
            }
        }
    }
    let mut env_names = ctx.env_vars.clone();
    for (rel, lines) in &ctx.files {
        if basename(rel) == ".env" {
            for l in lines {
                if let Some(m) = find(&ENV_NAME, l) {
                    if !env_names.iter().any(|(k, _)| k == &m[1]) {
                        env_names.push((m[1].to_string(), String::new()));
                    }
                }
            }
        }
    }
    if !env_names.is_empty() && !ctx.files.contains_key(".env.example") {
        let mut body = vec!["# Added by Helper Bot. Copy to .env and fill in real values. Never commit .env.".to_string()];
        for (k, note) in &env_names {
            if !note.is_empty() {
                body.push(format!("# {k}: {note}"));
            }
            body.push(format!("{k}="));
        }
        ctx.new_files.push((".env.example".into(), body.join("\n") + "\n"));
    }
    let mut out: BTreeMap<String, String> = ctx.files.iter().map(|(k, v)| (k.clone(), v.join("\n"))).collect();
    for (k, v) in &ctx.new_files {
        out.insert(k.clone(), v.clone());
    }
    (out, ctx)
}
