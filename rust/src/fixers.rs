//! Deterministic fixers: add new files/lines, or suggest a one-line edit. Never delete user code.
use crate::model::Finding;
use crate::util::{basename, dirname, rx};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const SECURITY_STEM: &str = "helperbot.security.";
pub const LIMITS_STEM: &str = "helperbot-dos.";
pub const SECURITY_JS: &str = r#"// Added by Helper Bot: security headers and a login limit for an Express app. Needs no packages.
// Undo: delete this file and the "helperbot" line in your app.
'use strict';
const path = require('path');
const { visitor, counter } = require('./helperbot-dos');

const HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'SAMEORIGIN',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': '__PERMISSIONS__',
  'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',
  'Content-Security-Policy': "frame-ancestors 'self'; base-uri 'self'; object-src 'none'",
};
const LOGIN = /login|signin|sign-in|signup|register|reset|password|auth/i;
const WINDOW_MS = 15 * 60 * 1000;

function helperbot(app) {
  app.disable('x-powered-by');
  const failed = counter(10, WINDOW_MS);
  const failedHere = counter(500, WINDOW_MS); // still holds when someone makes up a new address for every guess
  app.use((req, res, next) => {
    for (const name of Object.keys(HEADERS)) if (!res.getHeader(name)) res.setHeader(name, HEADERS[name]);
    if (req.secure || req.headers['x-forwarded-proto'] === 'https') res.setHeader('Strict-Transport-Security', 'max-age=2592000');
    if (req.method !== 'POST' || !LOGIN.test(req.path)) return next();
    const { who, hop } = visitor(req);
    if (failed.full(who) || failedHere.full(hop)) return res.status(429).set('Retry-After', '900').send('Too many attempts. Please try again in 15 minutes.');
    // Only failed logins count, so people who share an address don't lock each other out.
    res.on('finish', () => {
      const back = res.statusCode >= 300 && res.statusCode < 400 && /login|signin|sign-in|error/i.test(String(res.getHeader('location') || ''));
      const page = res.statusCode === 200 && /text\/html/.test(String(res.getHeader('content-type') || ''));
      if ([400, 401, 403, 422].includes(res.statusCode) || back || page) { failed.add(who); failedHere.add(hop); }
    });
    return next();
  });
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
const REQ_VALUE: &str = r#"req\.(?:query|params|body)\.[A-Za-z_$][\w$]*"#;

/// An ordered key->value map (preserves first-insertion order, like a Python dict).
#[derive(Default)]
pub struct OrderedMap {
    keys: Vec<String>,
    vals: HashMap<String, String>,
}
impl OrderedMap {
    pub fn set(&mut self, k: &str, v: &str) {
        if !self.vals.contains_key(k) {
            self.keys.push(k.to_string());
        }
        self.vals.insert(k.to_string(), v.to_string());
    }
    pub fn contains(&self, k: &str) -> bool {
        self.vals.contains_key(k)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &String)> {
        self.keys.iter().map(move |k| (k, &self.vals[k]))
    }
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

#[derive(Clone)]
pub struct Applied {
    pub finding: String,
    pub fixer: String,
    pub note: String,
}
#[derive(Clone)]
pub struct Skipped {
    pub finding: String,
    pub reason: String,
}

pub struct Ctx {
    pub files: HashMap<String, Vec<String>>,
    pub deps: HashSet<String>,
    pub need_security: BTreeSet<String>,
    pub need_middleware: bool,
    pub env_vars: OrderedMap,
    pub applied: Vec<Applied>,
    pub skipped: Vec<Skipped>,
    pub new_files: OrderedMap,
    pub gitignore: bool,
}

impl Ctx {
    fn new(files: &HashMap<String, String>, deps: HashSet<String>) -> Ctx {
        let split = files.iter().map(|(k, v)| (k.clone(), v.split('\n').map(|s| s.to_string()).collect())).collect();
        Ctx {
            files: split,
            deps,
            need_security: BTreeSet::new(),
            need_middleware: false,
            env_vars: OrderedMap::default(),
            applied: Vec::new(),
            skipped: Vec::new(),
            new_files: OrderedMap::default(),
            gitignore: false,
        }
    }
}

/// A throwaway Ctx with no files, for computing one-line suggestions.
pub fn scratch_ctx(files: &HashMap<String, String>, deps: HashSet<String>) -> Ctx {
    Ctx::new(files, deps)
}

fn to_env_name(name: &str) -> String {
    let is_upper = name.chars().any(|c| c.is_alphabetic()) && name.chars().filter(|c| c.is_alphabetic()).all(|c| c.is_uppercase());
    if is_upper {
        return name.to_string();
    }
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if i > 0 && c.is_uppercase() {
            out.push('_');
        }
        out.push(c);
    }
    out.to_uppercase()
}

// ---------------- line fixers: return Some(new_line) or None ----------------

fn fx_sql_param(line: &str, _f: &Finding, ctx: &mut Ctx) -> Option<String> {
    let ph = if ctx.deps.contains("pg") { "$1" } else { "?" };
    let r1 = rx(r#"(?<q>["'])(?<sql>[^"']*?)(?<open>'?)\k<q>\s*\+\s*(?<expr>[\w$.\[\]]+)(?:\s*\+\s*(?<q2>["'])'\k<q2>)?(?=\s*[,)])"#);
    if let Ok(Some(c)) = r1.captures(line) {
        let m = c.get(0).unwrap();
        let q = c.name("q").map(|x| x.as_str()).unwrap_or("\"");
        let sql = c.name("sql").map(|x| x.as_str()).unwrap_or("");
        let expr = c.name("expr").map(|x| x.as_str()).unwrap_or("");
        return Some(format!("{}{q}{sql}{ph}{q}, [{expr}]{}", &line[..m.start()], &line[m.end()..]));
    }
    let r2 = rx(r#"`(?<pre>[^`$]*?)'?\$\{(?<expr>[^}]+)\}'?(?<post>[^`$]*)`"#);
    if let Ok(Some(c)) = r2.captures(line) {
        let m = c.get(0).unwrap();
        let pre = c.name("pre").map(|x| x.as_str()).unwrap_or("");
        let post = c.name("post").map(|x| x.as_str()).unwrap_or("");
        let expr = c.name("expr").map(|x| x.as_str()).unwrap_or("").trim();
        return Some(format!("{}`{pre}{ph}{post}`, [{expr}]{}", &line[..m.start()], &line[m.end()..]));
    }
    None
}

fn fx_innerhtml(line: &str, _f: &Finding, _ctx: &mut Ctx) -> Option<String> {
    inner_html_to_text(line)
}

fn inner_html_to_text(line: &str) -> Option<String> {
    let c = rx(r#"\.(innerHTML|outerHTML)\s*=(?!=)\s*(.*)"#).captures(line).ok()??;
    if c.get(1).map(|m| m.as_str()) == Some("outerHTML") {
        return None;
    }
    let rhs = c.get(2).map(|m| m.as_str().trim()).unwrap_or("");
    // textContent shows tags as text, so a wrong guess breaks the page. Only offer it when the
    // value is plainly data: field lookups and tag-free text, not markup, a call or a bare variable.
    let plain = r#"^(?:(?:[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*|\[[^\[\]()]+\])+|'[^'<>&]*'|"[^"<>&]*")\s*(?:\+\s*(?=\S)(?!;)|;?\s*$))+$"#;
    let markup = r#"</?[A-Za-z]|(?i:html|markup|template)\b(?!\s*=)"#;
    if !rx(plain).is_match(rhs).unwrap_or(false) || rx(markup).is_match(rhs).unwrap_or(true) {
        return None;
    }
    let replaced = rx(r#"\.innerHTML(\s*)=(?!=)"#).replacen(line, 1, ".textContent${1}=");
    Some(replaced.into_owned())
}

fn wrap_req(line: &str, func: &str, once: bool) -> Option<String> {
    let re = rx(REQ_VALUE);
    let rep = format!("{func}(${{0}})");
    let new = if once { re.replacen(line, 1, rep.as_str()) } else { re.replace_all(line, rep.as_str()) };
    if new != line {
        Some(new.into_owned())
    } else {
        None
    }
}

fn fx_escape_html(line: &str, f: &Finding, ctx: &mut Ctx) -> Option<String> {
    if !can_connect(&f.file) { return None; }
    if line.contains("helperbot.escapeHtml") {
        return None;
    }
    let new = wrap_req(line, "helperbot.escapeHtml", false)?;
    ctx.need_security.insert(f.file.clone());
    Some(new)
}

fn fx_safe_path(line: &str, f: &Finding, ctx: &mut Ctx) -> Option<String> {
    if !can_connect(&f.file) { return None; }
    if line.contains("helperbot.safeFileName") {
        return None;
    }
    let new = wrap_req(line, "helperbot.safeFileName", true)?;
    ctx.need_security.insert(f.file.clone());
    Some(new)
}

fn fx_cors(line: &str, _f: &Finding, ctx: &mut Ctx) -> Option<String> {
    let step1 = rx(r#"origin\s*:\s*(['"])\*\1"#).replace_all(line, format!("origin: {ALLOWED_ORIGINS}").as_str()).into_owned();
    let step2 = rx(r#"\bcors\(\s*\)"#).replace_all(&step1, format!("cors({{ origin: {ALLOWED_ORIGINS} }})").as_str()).into_owned();
    if step2 != line {
        ctx.env_vars.set("ALLOWED_ORIGINS", "comma-separated list of sites allowed to call the API");
        Some(step2)
    } else {
        None
    }
}

fn fx_cookie(line: &str, f: &Finding, ctx: &mut Ctx) -> Option<String> {
    let step1 = rx(r#"httpOnly\s*:\s*false"#).replace_all(line, "httpOnly: true").into_owned();
    // express-session sends no cookie at all when it thinks the connection isn't HTTPS, which is what it thinks
    // behind a host's proxy. "auto" goes by the connection, so nobody is locked out.
    let session = line.contains("session(") || ctx.files.get(&f.file).is_some_and(|l| l[f.line.saturating_sub(15).min(l.len())..f.line.min(l.len())].iter().any(|x| x.contains("session(")));
    let step2 = rx(r#"secure\s*:\s*false"#).replace_all(&step1, if session { "secure: 'auto'" } else { "secure: process.env.NODE_ENV === 'production'" }).into_owned();
    if step2 != line {
        Some(step2)
    } else {
        None
    }
}

fn fx_secret_env(line: &str, f: &Finding, ctx: &mut Ctx) -> Option<String> {
    if let Ok(Some(c)) = rx(r#"\b(const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"])[^'"]*\3"#).captures(line) {
        let m = c.get(0).unwrap();
        let kw = c.get(1).map(|x| x.as_str()).unwrap_or("const");
        let var = c.get(2).map(|x| x.as_str()).unwrap_or("VALUE");
        let name = to_env_name(var);
        ctx.env_vars.set(&name, &format!("moved out of {} - rotate the old value", f.file));
        return Some(format!("{}{kw} {var} = process.env.{name}{}", &line[..m.start()], &line[m.end()..]));
    }
    if let Ok(Some(c)) = rx(r#"\b([A-Za-z_$][\w$]*)\s*:\s*(['"])[^'"]*\2"#).captures(line) {
        let m = c.get(0).unwrap();
        let key = c.get(1).map(|x| x.as_str()).unwrap_or("value");
        let name = if key.to_lowercase() == "secret" { "SESSION_SECRET".to_string() } else { to_env_name(key) };
        ctx.env_vars.set(&name, &format!("moved out of {} - rotate the old value", f.file));
        return Some(format!("{}{key}: process.env.{name}{}", &line[..m.start()], &line[m.end()..]));
    }
    None
}

fn fx_admin_guard(line: &str, f: &Finding, ctx: &mut Ctx) -> Option<String> {
    if line.contains("requireAdmin") || !can_connect(&f.file) {
        return None;
    }
    let new = rx(r#"(\.(?:get|post|put|patch|delete|all)\(\s*(['"`])/(?:api/)?admin[^'"`]*\2\s*,\s*)"#)
        .replacen(line, 1, "${1}helperbot.requireAdmin, ");
    if new != line {
        ctx.need_security.insert(f.file.clone());
        Some(new.into_owned())
    } else {
        None
    }
}

fn fx_hide_stack(line: &str, _f: &Finding, _ctx: &mut Ctx) -> Option<String> {
    let new = rx(r#"\b(err|error|e)\.stack\b"#).replace_all(line, "'Internal server error'");
    if new != line {
        Some(new.into_owned())
    } else {
        None
    }
}

type LineFixer = fn(&str, &Finding, &mut Ctx) -> Option<String>;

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
        "sri" => |line, _, _| crate::sri::add(line),
        _ => return None,
    })
}

// ---------------- project fixers ----------------

fn rel_require(from_file: &str, target: &str) -> String {
    let from_dir = dirname(from_file);
    let rel = rel_path(from_dir, target);
    if rel.starts_with('.') {
        rel
    } else {
        format!("./{rel}")
    }
}

fn rel_path(from_dir: &str, target: &str) -> String {
    let from: Vec<&str> = if from_dir.is_empty() { vec![] } else { from_dir.split('/').collect() };
    let to: Vec<&str> = target.split('/').collect();
    let mut i = 0;
    while i < from.len() && i < to.len() - 1 && from[i] == to[i] {
        i += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    for _ in i..from.len() {
        parts.push("..".to_string());
    }
    for seg in &to[i..] {
        parts.push((*seg).to_string());
    }
    parts.join("/")
}

/// `import x from` files can't call require(), and the other way round.
pub fn is_module(file: &str, texts: &HashMap<String, String>) -> bool {
    let ext = crate::util::extension(file);
    if ext == ".mjs" { return true; }
    if ext == ".cjs" { return false; }
    let mut dir = dirname(file);
    loop {
        let p = if dir.is_empty() { "package.json".to_string() } else { format!("{dir}/package.json") };
        if let Some(t) = texts.get(&p) { if serde_json::from_str::<serde_json::Value>(t).is_ok_and(|v| v["type"] == "module") { return true; } break; }
        if dir.is_empty() { break; }
        dir = dirname(&dir);
    }
    texts.get(file).is_some_and(|t| rx(r#"(?m)^\s*import\s+[^(]*from\s*['"]"#).is_match(t).unwrap_or(false) && !rx(r"(?m)^\s*(const|let|var)\s.*=\s*require\(").is_match(t).unwrap_or(false))
}

/// The path of an added file next to the app: `.cjs` where a plain `.js` would be read as a module.
pub fn beside(app_file: &str, stem: &str, module: bool) -> String {
    let name = format!("{stem}{}", if module { "cjs" } else { "js" });
    if dirname(app_file).is_empty() { name } else { format!("{}/{name}", dirname(app_file)) }
}

/// A TypeScript build doesn't carry plain files along, so there the owner connects it.
pub fn can_connect(file: &str) -> bool { ![".ts", ".tsx", ".mts", ".cts"].contains(&crate::util::extension(file).as_str()) }

/// The lines that load an added file and use it: (what goes with the imports, what goes after the app).
pub fn connect(file: &str, texts: &HashMap<String, String>, name: &str, added: &str, call: &str) -> (String, String) {
    let req = rel_require(file, added);
    if is_module(file, texts) { (format!("import {name} from '{req}'; // added by Helper Bot"), format!("{call} // added by Helper Bot")) }
    else { (String::new(), format!("const {name} = require('{req}'); {call} // added by Helper Bot")) }
}

fn insert_requires(ctx: &mut Ctx, app_file: &str, app_idx: usize, app_var: &str, texts: &HashMap<String, String>) -> String {
    let module = is_module(app_file, texts);
    let sec_path = beside(app_file, SECURITY_STEM, module);
    ctx.new_files.set(&sec_path, &if module { SECURITY_JS.replace("./helperbot-dos", "./helperbot-dos.cjs") } else { SECURITY_JS.to_string() });
    if !can_connect(app_file) { return sec_path; }
    let top = |lines: &[String]| lines.iter().take_while(|l| { let t = l.trim(); l.starts_with("#!") || t.starts_with("'use strict'") || t.starts_with("\"use strict\"") }).count();
    let (first, then) = connect(app_file, texts, "helperbot", &sec_path, &format!("helperbot({app_var});"));
    if let Some(lines) = ctx.files.get_mut(app_file) {
        let pad: String = lines[app_idx].chars().take_while(|c| c.is_whitespace()).collect();
        lines.insert(app_idx + 1, format!("{pad}{then}"));
        if !first.is_empty() { let at = top(lines); lines.insert(at, first); }
    }
    let targets: Vec<String> = ctx.need_security.iter().filter(|r| r.as_str() != app_file).cloned().collect();
    for rel in targets {
        let req = rel_require(&rel, &sec_path);
        let line = if is_module(&rel, texts) { format!("import helperbot from '{req}'; // added by Helper Bot") } else { format!("const helperbot = require('{req}'); // added by Helper Bot") };
        if let Some(lines) = ctx.files.get_mut(&rel) { let at = top(lines); lines.insert(at, line); }
    }
    sec_path
}

/// files: rel -> text. Returns (new_files_map rel->text, ctx).
pub fn apply_fixes(files: &HashMap<String, String>, findings: &[Finding], approved: &HashSet<String>, deps: HashSet<String>) -> (HashMap<String, String>, Ctx) {
    let mut ctx = Ctx::new(files, deps);
    let mut by_line: HashMap<(String, usize), Vec<Finding>> = HashMap::new();
    for f in findings {
        if !approved.contains(&f.id) || f.fixer.is_none() {
            continue;
        }
        let fixer = f.fixer.as_deref().unwrap();
        if line_fixer(fixer).is_some() && f.line > 0 && ctx.files.contains_key(&f.file) {
            by_line.entry((f.file.clone(), f.line)).or_default().push(f.clone());
        } else if fixer == "security_middleware" {
            ctx.need_middleware = true;
            ctx.applied.push(Applied { finding: f.id.clone(), fixer: fixer.into(), note: format!("added security headers and a login limit in {SECURITY_STEM}js") });
        } else if fixer == "gitignore_env" {
            ctx.gitignore = true;
            ctx.applied.push(Applied { finding: f.id.clone(), fixer: fixer.into(), note: "added .env to .gitignore".into() });
        }
    }

    let mut keys: Vec<(String, usize)> = by_line.keys().cloned().collect();
    keys.sort();
    for key in keys {
        let fs = by_line[&key].clone();
        for f in fs {
            let fixer = line_fixer(f.fixer.as_deref().unwrap()).unwrap();
            let current = ctx.files[&key.0][key.1 - 1].clone();
            match fixer(&current, &f, &mut ctx) {
                Some(new) => {
                    ctx.files.get_mut(&key.0).unwrap()[key.1 - 1] = new;
                    ctx.applied.push(Applied { finding: f.id.clone(), fixer: f.fixer.clone().unwrap(), note: "edited 1 line".into() });
                }
                None => ctx.skipped.push(Skipped { finding: f.id.clone(), reason: "pattern too complex for an automatic fix; needs a person".into() }),
            }
        }
    }

    if ctx.need_middleware || !ctx.need_security.is_empty() {
        let found = crate::harden::detect_app(files).express.map(|(f, line, var)| (f, line - 1, var));
        if let Some((af, idx, var)) = found {
            ctx.need_security.insert(af.clone());
            insert_requires(&mut ctx, &af, idx, &var, files);
        } else {
            ctx.skipped.push(Skipped { finding: "(middleware)".into(), reason: "no express() app found to attach middleware to".into() });
        }
    }

    if ctx.gitignore {
        let block = ["", "# added by Helper Bot: keep secrets out of git", ".env", ".env.*", "!.env.example"];
        if let Some(gi) = ctx.files.get_mut(".gitignore") {
            while gi.last().map(|s| s.is_empty()).unwrap_or(false) {
                gi.pop();
            }
            for b in block.iter() {
                gi.push((*b).to_string());
            }
            gi.push(String::new());
        } else {
            ctx.new_files.set(".gitignore", &(block[1..].join("\n") + "\n"));
        }
    }

    // .env.example lists every env var we introduced plus any name already in a .env file.
    let mut env_names: Vec<(String, String)> = ctx.env_vars.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let mut seen: HashSet<String> = env_names.iter().map(|(k, _)| k.clone()).collect();
    let env_keys: Vec<String> = ctx.files.keys().filter(|r| basename(r) == ".env").cloned().collect();
    for rel in env_keys {
        for l in &ctx.files[&rel] {
            if let Ok(Some(c)) = rx(r#"\s*([A-Z0-9_]+)\s*="#).captures(l) {
                if c.get(0).map(|m| m.start()).unwrap_or(1) == 0 {
                    let name = c.get(1).map(|m| m.as_str().to_string()).unwrap_or_default();
                    if seen.insert(name.clone()) {
                        env_names.push((name, String::new()));
                    }
                }
            }
        }
    }
    if !env_names.is_empty() && !ctx.files.contains_key(".env.example") && !ctx.new_files.contains(".env.example") {
        let mut body = vec!["# Added by Helper Bot. Copy to .env and fill in real values. Never commit .env.".to_string()];
        for (k, note) in &env_names {
            if !note.is_empty() {
                body.push(format!("# {k}: {note}"));
            }
            body.push(format!("{k}="));
        }
        ctx.new_files.set(".env.example", &(body.join("\n") + "\n"));
    }

    let mut out: HashMap<String, String> = ctx.files.iter().map(|(k, v)| (k.clone(), v.join("\n"))).collect();
    for (k, v) in ctx.new_files.iter() {
        out.insert(k.clone(), v.clone());
    }
    (out, ctx)
}

#[cfg(test)]
mod innerhtml_tests {
    use super::*;

    #[test]
    fn only_plain_data_becomes_text() {
        assert_eq!(inner_html_to_text("a.innerHTML = obj['answer'];").unwrap(), "a.textContent = obj['answer'];");
        assert_eq!(inner_html_to_text("a.innerHTML = 'Hi ' + user.name;").unwrap(), "a.textContent = 'Hi ' + user.name;");
        for line in [
            "c.innerHTML = user['id'] + '<input value=\"' + user['id'] + '\" />';",
            "w.forEach(function(w){tk+='<b>'+w+'</b>'});$('#t').innerHTML=tk;",
            "t.innerHTML = snarkdown(hint.text)",
            "s.innerHTML =",
            "d.innerHTML = html;",
            "w.el.innerHTML = w.html;",
            "a.innerHTML = other.innerHTML;",
            "a.innerHTML = lines.join('<br>');",
        ] {
            assert_eq!(inner_html_to_text(line), None, "{line}");
        }
    }
}
