//! PHP: follow what a visitor sends. Most PHP holes take two steps, `$id = $_GET['id'];` and then a query
//! that uses `$id` some lines later, which no single-line rule can see. This walks one file from the top,
//! remembers which variables hold visitor input, and reports where they reach something dangerous unescaped.
use crate::model::{finding, Finding};
use crate::util::rx;
use std::collections::HashMap;

/// What a value has been made safe for along the way.
#[derive(Clone, Copy, Default)]
struct Safe { sql: bool, html: bool, shell: bool, path: bool }
impl Safe {
    const ALL: Safe = Safe { sql: true, html: true, shell: true, path: true };
    fn both(self, o: Safe) -> Safe { Safe { sql: self.sql && o.sql, html: self.html && o.html, shell: self.shell && o.shell, path: self.path && o.path } }
    fn any(self, o: Safe) -> Safe { Safe { sql: self.sql || o.sql, html: self.html || o.html, shell: self.shell || o.shell, path: self.path || o.path } }
}

const REQUEST: &str = r"\$_(GET|POST|REQUEST|COOKIE|FILES)\b";

fn cleaned(expr: &str) -> Safe {
    let has = |p: &str| rx(p).is_match(expr).unwrap_or(false);
    if has(r"(?i)\b(intval|floatval|is_numeric|ctype_\w+|md5|sha1|hash|password_hash|password_verify|count|strlen|filter_var|filter_input)\s*\(|\(\s*(int|float|bool)\s*\)") { return Safe::ALL; }
    Safe {
        // Escaping only protects a value that is then put in quotes; `quoted` checks that where it is used.
        sql: has(r"(?i)real_escape_string|->quote\(|addslashes\("),
        html: has(r"(?i)htmlspecialchars|htmlentities|strip_tags|urlencode|json_encode|esc_html|esc_attr"),
        shell: has(r"(?i)escapeshellarg"),
        path: has(r"(?i)\bbasename\s*\(|realpath"),
    }
}

/// Visitor input inside an expression, and what it has been made safe for. None if there is none.
fn input(expr: &str, vars: &HashMap<String, Safe>) -> Option<Safe> {
    // isset() and friends ask whether a value is there; they neither carry it along nor make it safe.
    let expr = rx(r"(?i)\b(isset|empty|in_array|array_key_exists|is_null)\s*\((?:[^()]|\([^()]*\))*\)").replace_all(expr, "").into_owned();
    let expr = expr.as_str();
    let mut found: Option<Safe> = None;
    let mut add = |s: Safe| found = Some(found.map_or(s, |f| f.both(s)));
    if rx(REQUEST).is_match(expr).unwrap_or(false) { add(Safe::default()); }
    for m in rx(r"\$(\w+)").captures_iter(expr).flatten() { if let Some(s) = vars.get(&m[1]) { add(*s); } }
    found.map(|s| s.any(cleaned(expr)))
}

pub fn php(rel: &str, text: &str) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    if !rx(REQUEST).is_match(text).unwrap_or(false) { return out; }
    let code = crate::scope::code_lines(text, ".php");
    let mut vars: HashMap<String, Safe> = HashMap::new();
    let mut seen = std::collections::HashSet::new();
    let assign = rx(r"\$(\w+)\s*(\.?)=(?![=>])\s*(.+)");
    let each = rx(r"foreach\s*\(\s*(.+?)\s+as\s+(?:\$\w+\s*=>\s*)?\$(\w+)");
    let sql = rx(r#"(?i)["'`]\s*(SELECT\b.+\bFROM|INSERT\s+INTO|UPDATE\b.+\bSET|DELETE\s+FROM|DROP\s+TABLE)\b"#);
    let call = rx(r"(?i)(mysqli?_query|sqlite_query|pg_query|->query|->exec|->multi_query)\s*\((.+)");
    let shell = rx(r"(?i)(?<![\w>:$])(system|exec|shell_exec|passthru|popen|proc_open)\s*\((.+)");
    let incl = rx(r"(?i)(?<![\w$])(include|require)(_once)?\s*[( ]\s*(.+)");
    let print = rx(r"(?i)(?:^|[;{}]|\?>|<\?php)\s*(echo|print)\b(.+)|<\?=(.+)");
    let file = rx(r"(?i)(?<![\w>$])(file_get_contents|fopen|readfile|unlink|file_put_contents|highlight_file)\s*\((.+)");
    let go = rx(r#"(?i)header\s*\(\s*["']\s*location:\s*(.+)"#);
    let unser = rx(r"(?i)(?<!\w)unserialize\s*\((.+)");
    let evals = rx(r"(?i)(?<![\w>$])(eval|assert|create_function)\s*\((.+)");
    let html = rx(r#"["'][^"']*<\w"#);
    for (i, line) in text.lines().enumerate() {
        if !code.get(i).copied().unwrap_or(false) || line.contains("helperbot-ignore") { continue; }
        let prepared = line.contains("->prepare(") || line.contains("bindParam") || line.contains("bindValue");
        let mut hit = |rule: &str, sev: &str, cwe: &str, title: &str, explain: &str, fix: &str| {
            if seen.insert((rule.to_string(), i)) { out.push(finding(rule, sev, cwe, "A03 Injection", title, explain, fix, rel, i + 1, line.trim(), None, "report", "builtin")); }
        };
        let used = |e: &str| input(e, &vars);
        // An escaped value that isn't inside quotes can still change the query: WHERE id = $id
        let bare = rx(r"(?i)[=(,]\s*\$\w+\s*(;|\)|\s|$)|\bLIMIT\s+\$\w+").is_match(line).unwrap_or(false);
        if !prepared {
            let whole = if sql.is_match(line).unwrap_or(false) { used(line).filter(|s| !s.sql || (bare && !all_safe(*s))) } else { None };
            let sent = call.captures(line).ok().flatten().and_then(|c| if c[2].contains("$_") { used(&c[2]).filter(|s| !s.sql) } else { None });
            if whole.is_some() || sent.is_some() {
                hit("PHP-SQLI", "critical", "CWE-89", "SQL injection: visitor input joined into a query", "Text from the visitor becomes part of the SQL itself, so it can change what the query does: read other rows, or skip a login.", "Use a prepared statement and pass the value separately: $db->prepare('... WHERE id = ?')->execute([$id]).");
            }
        }
        if shell.captures(line).ok().flatten().and_then(|c| used(&c[2])).is_some_and(|s| !s.shell) {
            hit("PHP-CMDI", "critical", "CWE-78", "Command injection: visitor input in a shell command", "The visitor's text is part of a command. Adding ; or && runs anything else they like on the server.", "Avoid the shell. If you can't, accept only values from a fixed list and wrap them in escapeshellarg().");
        }
        if incl.captures(line).ok().flatten().and_then(|c| used(&c[3])).is_some_and(|s| !s.path) {
            hit("PHP-LFI", "critical", "CWE-98", "The visitor chooses which file is included", "A path like ../../etc/passwd shows any file on the server, and an uploaded one runs as code.", "Look the page name up in a fixed list of allowed files.");
        }
        if evals.captures(line).ok().flatten().and_then(|c| used(&c[2])).is_some_and(|s| !s.sql || !s.html) && !cleaned(line).sql {
            hit("PHP-EVAL", "critical", "CWE-95", "Visitor input run as PHP code", "The visitor can run any code on the server.", "Remove eval and assert; use a lookup table.");
        }
        if unser.captures(line).ok().flatten().and_then(|c| used(&c[1])).is_some() {
            hit("PHP-DESERIAL", "high", "CWE-502", "Visitor input passed to unserialize", "A crafted value can create objects that run code.", "Use json_decode instead.");
        }
        if file.captures(line).ok().flatten().and_then(|c| used(&c[2])).is_some_and(|s| !s.path) {
            hit("PHP-PATH", "high", "CWE-22", "The visitor chooses which file is opened", "A path like ../../config.php reaches files outside the folder you meant.", "Take only basename() of the value and check it against a list, or keep files under random names.");
        }
        if go.captures(line).ok().flatten().and_then(|c| used(&c[1])).is_some_and(|s| !s.path) {
            hit("PHP-REDIRECT", "medium", "CWE-601", "Redirect to an address the visitor supplies", "A link to your site can send people to a fake login page.", "Redirect only to paths on your own site, chosen from a list.");
        }
        let printed = print.captures(line).ok().flatten().and_then(|c| c.get(2).or(c.get(3)).and_then(|m| used(m.as_str()))).is_some_and(|s| !s.html);
        let builds = assign.captures(line).ok().flatten().is_some_and(|c| html.is_match(&c[3]).unwrap_or(false) && used(&c[3]).is_some_and(|s| !s.html));
        if printed || builds {
            hit("PHP-XSS", "high", "CWE-79", "Cross-site scripting: visitor input put in the page unescaped", "A link can carry a script that runs in the victim's browser and takes over their session.", "Wrap the value in htmlspecialchars($value, ENT_QUOTES, 'UTF-8').");
        }
        // Now remember what this line did to the variables.
        if let Ok(Some(c)) = each.captures(line) { if let Some(s) = input(&c[1], &vars) { vars.insert(c[2].to_string(), s); } }
        if let Ok(Some(c)) = assign.captures(line) {
            let (name, value) = (c[1].to_string(), &c[3]);
            // The answer of a query or a command isn't what the visitor typed.
            let answer = call.is_match(value).unwrap_or(false) || shell.is_match(value).unwrap_or(false) || rx(r"(?i)fetch|->prepare\(").is_match(value).unwrap_or(false);
            match input(value, &vars).filter(|_| !answer) {
                Some(s) => { let s = if c[2].is_empty() { s } else { vars.get(&name).map_or(s, |o| o.both(s)) }; vars.insert(name, s); }
                None => if c[2].is_empty() { vars.remove(&name); }
            }
        }
    }
    out
}

fn all_safe(s: Safe) -> bool { s.sql && s.html && s.shell && s.path }

#[cfg(test)]
mod tests {
    use super::*;
    fn rules(t: &str) -> Vec<String> { php("a.php", t).into_iter().map(|f| f.rule).collect() }

    #[test]
    fn follows_input_across_lines() {
        assert_eq!(rules("<?php\n$id = $_REQUEST['id'];\n$q = \"SELECT a FROM users WHERE id = '$id'\";\nmysqli_query($c, $q);"), ["PHP-SQLI"]);
        assert_eq!(rules("$t = $_POST['ip'];\n$t = str_replace(';', '', $t);\n$c = shell_exec('ping ' . $t);"), ["PHP-CMDI"]);
        assert_eq!(rules("$file = $_GET['page'];\ninclude($file);"), ["PHP-LFI"]);
        assert_eq!(rules("$html .= '<pre>Hello ' . $_GET['name'] . '</pre>';"), ["PHP-XSS"]);
        assert_eq!(rules("header(\"location: \" . $_GET['to']);"), ["PHP-REDIRECT"]);
        assert_eq!(rules("$i = isset($_POST['i']) ? $_POST['i'] : '';\n$q = \"select * from t where id = \".$i;"), ["PHP-SQLI"]);
        // Escaped, but not in quotes: still injectable.
        assert_eq!(rules("$id = mysqli_real_escape_string($c, $_POST['id']);\n$q = \"SELECT a FROM users WHERE id = $id;\";"), ["PHP-SQLI"]);
    }

    #[test]
    fn leaves_safe_code_alone() {
        for t in [
            "$id = intval($_GET['id']);\n$q = \"SELECT a FROM users WHERE id = $id\";",
            "$s = $db->prepare('SELECT a FROM users WHERE id = ?');\n$s->execute([$_GET['id']]);",
            "echo htmlspecialchars($_GET['q']);",
            "$t = escapeshellarg($_GET['h']);\nsystem('ping ' . $t);",
            "$u = $_GET['u'];\n$u = 'fixed';\necho '<b>' . $u . '</b>';",
            "/* system($_GET['x']); */",
            "$there = isset($_GET['x']);\necho '<b>' . $there . '</b>';",
            "$n = mysqli_real_escape_string($c, $_POST['n']);\n$q = \"SELECT a FROM users WHERE name = '$n'\";",
        ] { assert!(rules(t).is_empty(), "{t}: {:?}", rules(t)); }
    }
}
