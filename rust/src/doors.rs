//! Data that is exposed without any key leaking: a Supabase table anyone can read, Firebase rules that let everyone
//! in, a secret that is built into the web page. These are the mistakes AI-made projects make most.
//! Nothing here is changed by itself: closing a door can lock out the app's own visitors, so the exact words to add
//! are suggested and the owner decides.
use crate::model::{finding, Finding};
use crate::util::{basename, extension};
use regex::{Captures, Regex};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

pub const RULES: usize = 7;
const ACCESS: &str = "A01 Broken Access Control";
/// From this day on Supabase keeps new tables out of its public API unless they are let in by name.
const SHUT_SINCE: u64 = 20261030;

macro_rules! re { ($p:expr) => {{ static R: OnceLock<Regex> = OnceLock::new(); R.get_or_init(|| Regex::new($p).unwrap()) }} }

pub fn checks(root: &str, files: &[String], texts: &HashMap<String, String>) -> Vec<Finding> {
    let mut out = supabase(root, files, texts);
    for (rel, text) in rule_files(root) {
        if basename(&rel).ends_with(".json") { realtime(&rel, &text, &mut out); } else { firebase(&rel, &text, &mut out); }
    }
    in_the_browser(files, texts, &mut out);
    out
}

fn walk(root: &str, want: impl Fn(&str) -> bool) -> Vec<(String, String)> {
    let base = Path::new(root);
    let mut v: Vec<(String, String)> = walkdir::WalkDir::new(root).sort_by_file_name().into_iter()
        .filter_entry(|e| e.depth() == 0 || !(e.file_type().is_dir() && (crate::scan::SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()) || crate::scope::VENDORED.contains(&e.file_name().to_string_lossy().as_ref()))))
        .flatten().filter(|e| e.file_type().is_file() && want(&e.file_name().to_string_lossy().to_lowercase()) && e.metadata().is_ok_and(|m| m.len() < 1_500_000))
        .filter_map(|e| Some((e.path().strip_prefix(base).ok()?.to_string_lossy().replace('\\', "/"), String::from_utf8_lossy(&std::fs::read(e.path()).ok()?).into_owned()))).collect();
    v.sort();
    v
}

fn rule_files(root: &str) -> Vec<(String, String)> {
    walk(root, |n| n.ends_with(".rules") || matches!(n, "database.rules.json" | "database-rules.json" | "firebase-rules.json" | "firebase.rules.json"))
}

fn line_of(text: &str, at: usize) -> usize { text[..at].matches('\n').count() + 1 }

/// The same text with its comments blanked out, so every position stays the same.
fn without(text: &str, open: &[(&str, &str)]) -> String {
    let mut b = text.as_bytes().to_vec();
    let mut i = 0;
    let mut quote = None;
    while i < b.len() {
        match quote {
            Some(q) => { if b[i] == q || b[i] == b'\n' { quote = None; } }
            None if b[i] == b'\'' || b[i] == b'"' => quote = Some(b[i]),
            None => if let Some((o, c)) = open.iter().find(|(o, _)| b[i..].starts_with(o.as_bytes())) {
                let end = text.as_bytes()[i + o.len()..].windows(c.len()).position(|w| w == c.as_bytes()).map_or(b.len(), |p| i + o.len() + p + if *c == "\n" { 0 } else { c.len() });
                for x in &mut b[i..end] { if *x != b'\n' { *x = b' '; } }
                i = end;
                continue;
            },
        }
        i += 1;
    }
    String::from_utf8_lossy(&b).into_owned()
}

const PRIVATE: &str = r"(?i)\b(e_?mail|phone|mobile|address|street|birth\w*|dob|salary|password\w*|passwd|ssn|passport|card\w*|iban|token|secret|api_?key|medical\w*|diagnosis|message|messages|content|ip_address|first_?name|last_?name|full_?name|customer\w*|location|latitude)\b";

#[derive(Default)]
struct Table { file: String, line: usize, private: bool, owner: Option<String>, shut: bool, granted: bool, dated: u64, policies: BTreeMap<String, (String, usize, String, String)> }

/// Plays every .sql file in order and looks at which tables end up open.
fn supabase(root: &str, files: &[String], texts: &HashMap<String, String>) -> Vec<Finding> {
    let mut sql = walk(root, |n| n.ends_with(".sql"));
    sql.retain(|(f, _)| !crate::secrets::sample_path(f));
    let uses = |t: &str| t.contains("@supabase/") || t.contains("supabase-js") || t.contains("supabase_flutter") || t.contains("from supabase import");
    let whole = sql.iter().any(|(f, _)| f.split('/').any(|p| p == "supabase"))
        || files.iter().any(|f| matches!(basename(f), "package.json" | "requirements.txt" | "pyproject.toml" | "pubspec.yaml") && !crate::secrets::sample_path(f) && texts.get(f).is_some_and(|t| uses(t)));
    if !whole {
        // Without other signs, only a folder whose own files speak of Supabase's users counts.
        let folder = |f: &str| f.rsplit_once('/').map_or(String::new(), |x| x.0.to_string());
        let its: HashSet<String> = sql.iter().filter(|(_, t)| re!(r"(?i)\bauth\.uid\(\)|\bto\s+(?:anon|authenticated)\b").is_match(t)).map(|(f, _)| folder(f)).collect();
        sql.retain(|(f, _)| its.contains(&folder(f)));
    }
    if sql.is_empty() { return vec![]; }
    const NAME: &str = r#"(?:(?:"?(\w+)"?)\s*\.\s*)?"?(\w+)"?"#;
    static R: OnceLock<[Regex; 8]> = OnceLock::new();
    let r = R.get_or_init(|| [
        format!(r"(?is)\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?{NAME}\s*\("), format!(r"(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{NAME}\s+(enable|disable|force)\s+row\s+level\s+security"),
        format!(r"(?i)\bdrop\s+table\s+(?:if\s+exists\s+)?{NAME}"), format!(r#"(?is)\bcreate\s+policy\s+("[^"]+"|\w+)\s+on\s+{NAME}([^;]*);"#), format!(r#"(?i)\bdrop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\w+)\s+on\s+{NAME}"#),
        format!(r"(?is)\bgrant\s+([\w\s,()]+?)\s+on\s+(?:table\s+)?{NAME}\s+to\s+([\w\s,]+);"), format!(r"(?is)\brevoke\s+all(?:\s+privileges)?\s+on\s+(?:table\s+)?{NAME}\s+from\s+([\w\s,]+);"),
        r"(?is)\bgrant\s+[\w\s,]+?\s+on\s+all\s+tables\s+in\s+schema\s+public\s+to\s+([\w\s,]+);".to_string(),
    ].map(|p| Regex::new(&p).unwrap()));
    let mut tables: BTreeMap<String, Table> = BTreeMap::new();
    let outside = |s: Option<regex::Match>| matches!(s.map(|m| m.as_str().to_lowercase()).as_deref(), None | Some("public"));
    let (mut all_shut, mut all_granted) = (false, false);
    let public_role = |s: &str| re!(r"(?i)\b(?:anon|authenticated|public)\b").is_match(s);
    for (file, raw) in &sql {
        let text = without(raw, &[("--", "\n"), ("/*", "*/")]);
        // A trigger or a loop that switches the protection on for every table.
        all_shut |= re!(r#"(?is)rls_auto_enable|ensure_rls|(?:execute|format\s*\()[^;]{0,200}enable\s+row\s+level\s+security"#).is_match(&text);
        all_granted |= r[7].captures(&text).is_some_and(|c| public_role(&c[1]));
        let dated = basename(file).get(..8).and_then(|d| d.parse().ok()).unwrap_or(0);
        // In the order they stand in the file: a table can be dropped and made again.
        let mut steps: Vec<(usize, usize, Captures)> = r[..7].iter().enumerate().flat_map(|(k, x)| x.captures_iter(&text).map(move |c| (c.get(0).unwrap().start(), k, c)).collect::<Vec<_>>()).collect();
        steps.sort_by_key(|s| (s.0, s.1));
        steps.truncate(2000);
        for (at, k, c) in steps {
            let (s, n) = match k { 3 | 4 | 5 => (c.get(2), &c[3]), _ => (c.get(1), &c[2]) };
            if !outside(s) { continue; }
            let n = n.to_lowercase();
            match k {
                0 => {
                    let body = &text[c.get(0).unwrap().end()..];
                    let body = &body[..body.find(';').unwrap_or(body.len())];
                    let owner = re!(r#"(?im)^\s*"?(\w+)"?\s+uuid\b[^,\n]*references\s+auth\.users"#).captures(body).or_else(|| re!(r#"(?im)^\s*"?(user_id|owner_id|owner|created_by|author_id|profile_id)"?\s+uuid\b"#).captures(body)).map(|m| m[1].to_string());
                    tables.entry(n).or_insert_with(|| Table { file: file.clone(), line: line_of(&text, at), private: re!(PRIVATE).is_match(body), owner, dated, ..Default::default() });
                }
                1 => if let Some(t) = tables.get_mut(&n) { t.shut = !c[3].eq_ignore_ascii_case("disable"); },
                2 => { tables.remove(&n); }
                3 => if let Some(t) = tables.get_mut(&n) { t.policies.insert(c[1].trim_matches('"').to_lowercase(), (file.clone(), line_of(&text, at), c[4].split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase(), c[1].to_string())); },
                4 => if let Some(t) = tables.get_mut(&n) { t.policies.remove(&c[1].trim_matches('"').to_lowercase()); },
                5 => if let Some(t) = tables.get_mut(&n) { t.granted |= public_role(&c[4]); },
                _ => if let Some(t) = tables.get_mut(&n) { if c[3].to_lowercase().contains("anon") { t.shut = true; } },
            }
        }
    }
    let mut out = Vec::new();
    let mut open: Vec<(&String, &Table)> = tables.iter().filter(|(_, t)| !t.shut && !all_shut && (t.dated < SHUT_SINCE || t.granted || all_granted)).collect();
    open.sort_by_key(|(_, t)| !t.private);
    if let Some((first, t)) = open.first() {
        // One finding for all of them: it is one thing to put right.
        let names: Vec<&str> = open.iter().map(|(n, _)| n.as_str()).collect();
        let which = match names.len() { 1 => format!("the table {first}"), n @ 2..=4 => format!("{n} tables: {}", names.join(", ")), n => format!("{n} tables: {} and {} more", names[..3].join(", "), n - 3) };
        let granted = open.iter().all(|(_, t)| t.granted) || all_granted;
        let mut add = String::new();
        for (n, t) in open.iter().take(40) {
            add += &format!("alter table public.{n} enable row level security;\n");
            if let Some(o) = &t.owner { add += &format!("create policy \"Only the owner\" on public.{n}\n  for all to authenticated\n  using ((select auth.uid()) = {o})\n  with check ((select auth.uid()) = {o});\n"); }
        }
        let mut f = finding("OPEN-TABLE", if t.private { "critical" } else { "high" }, "CWE-862", ACCESS, &format!("Anyone can read and change {which}"),
            &format!("Row level security is off. The public Supabase key is in every visitor's browser, and with it anyone can read, change and delete every row.{}", if granted { "" } else { " Supabase itself only keeps out tables that were made after 30 October 2026 and never opened with a grant." }),
            "Switch on row level security and say who may see which rows. Without a rule nobody gets in, so add the rules your app needs, run this in Supabase's SQL editor, then try your app.",
            &t.file, t.line, &format!("create table {first} (...), no row level security"), None, "report", "builtin");
        f.add = Some(add.trim_end().to_string());
        out.push(f);
    }
    for (name, t) in &tables {
        if !t.shut && !all_shut { continue; }
        for (file, line, words, title) in t.policies.values() {
            let role = re!(r"\bto ([\w, ]+?)(?: using| with|$)").captures(words).map(|c| c[1].to_string()).unwrap_or_else(|| "public".into());
            if !public_role(&role) { continue; }
            let verb = re!(r"\bfor (all|select|insert|update|delete)\b").captures(words).map(|c| c[1].to_string()).unwrap_or_else(|| "all".into());
            if !re!(r"\b(?:using|with check) ?\( ?\(? ?true ?\)? ?\)").is_match(words) || words.contains("as restrictive") { continue; }
            let signed = !role.contains("anon") && !role.contains("public");
            let who = if signed { "Everyone who signs up" } else { "Anyone" };
            let (severity, what) = match verb.as_str() {
                // Posts and products are meant to be read, and a form is meant to be filled in by strangers.
                "select" if t.private => (if signed { "medium" } else { "high" }, "read every row of"),
                "select" | "insert" => continue,
                "update" => ("high", "change every row of"),
                "delete" => ("high", "delete every row of"),
                _ => (if t.private && !signed { "critical" } else { "high" }, "read, change and delete every row of"),
            };
            let mut f = finding("OPEN-POLICY", severity, "CWE-862", ACCESS, &format!("{who} can {what} the table {name}"), "The rule on this table says \"true\", which lets everybody in. Row level security is on, but this rule switches it off again.",
                "Replace \"true\" with a condition, such as the row belonging to the person who is signed in.", file, *line, &format!("create policy {title} on {name} {words}").chars().take(160).collect::<String>(), None, "report", "builtin");
            if let Some(o) = &t.owner { f.add = Some(format!("drop policy {title} on public.{name};\ncreate policy {title} on public.{name}\n  for {verb} to authenticated\n  using ((select auth.uid()) = {o}){};", if verb == "delete" || verb == "select" { "" } else { &"\n  with check ((select auth.uid()) = OWNER)" }).replace("OWNER", o)); }
            out.push(f);
        }
    }
    out
}

fn firebase(rel: &str, raw: &str, out: &mut Vec<Finding>) {
    if !raw.contains("service cloud.firestore") && !raw.contains("service firebase.storage") { return; }
    let text = without(raw, &[("//", "\n"), ("/*", "*/")]);
    let files = raw.contains("service firebase.storage");
    for c in re!(r"(?s)\ballow\s+([\w\s,]+?)\s*(?::\s*if\s+(.*?))?;").captures_iter(&text).take(300) {
        let at = c.get(0).unwrap().start();
        let to: String = c.get(2).map(|m| m.as_str().split_whitespace().collect::<Vec<_>>().join(" ")).unwrap_or_else(|| "true".into());
        let changes = re!(r"\b(?:write|create|update|delete)\b").is_match(&c[1]);
        let place = re!(r"match\s+(/\S+)\s*\{").captures_iter(&text[..at]).last().map(|m| m[1].to_string()).unwrap_or_default();
        let everything = place.contains("=**");
        let private = everything || re!(r"(?i)/(?:users?|profiles?|orders?|customers?|messages?|chats?|payments?|private|accounts?|patients?|invoices?|documents?|uploads?)/").is_match(&format!("{place}/"));
        // The console's "test mode" opens everything until a date.
        let until = re!(r"request\.time\s*<\s*timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})\s*\)").captures(&to).map(|m| format!("{}-{:0>2}-{:0>2}", &m[1], &m[2], &m[3]));
        let (severity, who) = if let Some(d) = &until { if *d < crate::day(0) || to.contains("request.auth") { continue } ("critical", format!("until {d}, anyone")) }
            else if to == "true" { if changes { ("critical", "anyone".to_string()) } else if private { ("high", "anyone".to_string()) } else { continue } }
            else if re!(r"^\(?request\.auth(?:\.uid)? != null\)?$").is_match(&to) && everything { ("medium", "everyone who signs up".to_string()) } else { continue };
        let what = if files { "the stored files" } else if everything { "the whole database" } else { "this part of the database" };
        let what = format!("{} {what}", match (changes, c[1].contains("read") || c[1].contains("get") || c[1].contains("list")) { (true, true) => "read and change", (true, _) => "change", _ => "read" });
        let title = format!("Firebase: {who} can {what}");
        if out.iter().any(|f| f.file == rel && f.title == title) { continue; }
        let mut f = finding("OPEN-FIREBASE", severity, "CWE-862", ACCESS, &title, "Your Firebase settings are in every visitor's browser, which is normal. These rules are the only thing that protects the data, and they let people in without a check.",
            "Let people reach only what is theirs. This example expects a field or folder with the owner's id; change it to fit your data, then publish the rules.", rel, line_of(&text, at), c[0].trim(), None, "report", "builtin");
        f.add = Some(if files { "match /users/{userId}/{file=**} {\n  allow read, write: if request.auth != null && request.auth.uid == userId;\n}".into() } else { "match /users/{userId} {\n  allow read, write: if request.auth != null && request.auth.uid == userId;\n}".into() });
        out.push(f);
    }
}

/// The older database has its rules in JSON.
fn realtime(rel: &str, text: &str, out: &mut Vec<Finding>) {
    if !text.contains("\"rules\"") { return; }
    let text = without(text, &[("//", "\n"), ("/*", "*/")]);
    let mut seen = HashSet::new();
    for c in re!(r#""\.(read|write)"\s*:\s*"?\s*(true|auth\s*!==?\s*null|now\s*<\s*(\d{13}))\s*"?"#).captures_iter(&text).take(300) {
        let at = c.get(0).unwrap().start();
        let depth = text[..at].matches('{').count() - text[..at].matches('}').count().min(text[..at].matches('{').count());
        let root = depth <= 2;
        let (severity, who) = if c[2].starts_with("auth") { if !root { continue } ("medium", "everyone who signs up") } else if c.get(3).is_some_and(|m| m.as_str()[..10] < *format!("{}", crate::today_seconds())) { continue } else { (if &c[1] == "write" { "critical" } else if root { "high" } else { continue }, "anyone") };
        if !seen.insert(c[1].to_string()) { continue; }
        let mut f = finding("OPEN-FIREBASE", severity, "CWE-862", ACCESS, &format!("Firebase: {who} can {} the database", if &c[1] == "write" { "change" } else { "read" }), "Your Firebase settings are in every visitor's browser, which is normal. These rules are the only thing that protects the data, and they let people in without a check.",
            "Let people reach only what is theirs. This example keeps each person's data under their own id; change it to fit your data, then publish the rules.", rel, line_of(&text, at), &c[0], None, "report", "builtin");
        f.add = Some("{\n  \"rules\": {\n    \"users\": {\n      \"$uid\": {\n        \".read\": \"auth != null && auth.uid === $uid\",\n        \".write\": \"auth != null && auth.uid === $uid\"\n      }\n    }\n  }\n}".into());
        out.push(f);
    }
}

const SHIPPED: &str = r"\b((?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC|GATSBY|VUE_APP)_[A-Z0-9_]+)\b";
const IS_SECRET: &str = r"SERVICE_ROLE|SECRET|PRIVATE_KEY|PASSWORD|PASSWD|DATABASE_URL|DB_URL|MONGO\w*_UR[IL]|ADMIN_(?:KEY|TOKEN)|(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GROQ|MISTRAL|DEEPSEEK|OPENROUTER|PERPLEXITY|COHERE|REPLICATE|ELEVENLABS|ELEVEN_LABS|HUGGINGFACE|HF|TOGETHER|XAI|GROK|RESEND|SENDGRID|TWILIO|TAVILY|PINECONE|GITHUB|NOTION|AIRTABLE|FAL|STABILITY|FIRECRAWL)_?\w*(?:KEY|TOKEN)";
const IS_PUBLIC: &str = r"ANON|PUBLISHABLE|PUBLIC_KEY|SITE_?KEY|CLIENT_ID|FIREBASE|MAPS|POSTHOG|VAPID|_URL_?BASE|PUSHER_KEY|ALGOLIA_SEARCH";

fn in_the_browser(files: &[String], texts: &HashMap<String, String>, out: &mut Vec<Finding>) {
    let code = [".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte", ".astro", ".html"];
    let mut named: HashSet<&str> = HashSet::new();
    for rel in files {
        let Some(text) = texts.get(rel) else { continue };
        let n = basename(rel);
        let ext = extension(n);
        let env = n.starts_with(".env");
        if (!env && !code.contains(&ext.as_str())) || crate::secrets::sample_path(rel) || n.contains("example") { continue; }
        if env || text.contains("_PUBLIC_") || text.contains("import.meta.env") || text.contains("process.env") {
            for m in re!(SHIPPED).find_iter(text).take(500) {
                let name = m.as_str();
                if !re!(IS_SECRET).is_match(name) || re!(IS_PUBLIC).is_match(name) || named.contains(name) || comment(text, m.start()) { continue; }
                // A name in a sentence or in another tool's rules is not a setting that is used.
                if if env { !text[m.end()..].trim_start_matches(' ').starts_with('=') } else { !used(text, m.start()) } { continue; }
                named.insert(name);
                let plain = re!(r"^(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC|GATSBY|VUE_APP)_").replace(name, "").to_string();
                let worst = re!(r"SERVICE_ROLE|DATABASE_URL|DB_URL|MONGO|ADMIN|PRIVATE_KEY").is_match(name);
                let mut f = finding("OPEN-PUBLIC-SECRET", if worst { "critical" } else { "high" }, "CWE-200", ACCESS, &format!("{name} is sent to every visitor"),
                    "A setting whose name starts like this is copied into the web page when the site is built. Anyone can open the page's code and read it, even if the value was never in your repository.",
                    &format!("Rename it to {plain}, use it only in code that runs on your server, and let the page ask your server. Then make a new key, because the old one has been public."), rel, line_of(text, m.start()), name, None, "report", "builtin");
                if env { f.snippet = format!("{name}=..."); }
                out.push(f);
            }
        }
        if env { continue; }
        // People who type in their own key keep it in their own browser; that is a choice, not a leak.
        let their_own = re!(r"(?i)(?:local|session)Storage\.getItem\([^)]*key|userApiKey|user_api_key|byok|setApiKey").is_match(text);
        let real = |m: &regex::Match| !comment(text, m.start()) && !quoted(text, m.start());
        let in_page = re!(r#"(?m)^\s*['"]use client['"]"#).is_match(text) || ([".jsx", ".tsx", ".vue", ".svelte", ".html"].contains(&ext.as_str()) && re!(r"\buseState\(|\bonClick=|\bref\(|document\.").is_match(text));
        if let Some(m) = re!(r"dangerouslyAllowBrowser\s*[:=]\s*\{?\s*true").find_iter(text).find(&real) {
            browser_ai(rel, line_of(text, m.start()), m.as_str(), their_own, out);
        } else if let Some(m) = re!(r"https://(?:api\.openai\.com/v1|api\.anthropic\.com/v1|generativelanguage\.googleapis\.com/v\w+|api\.groq\.com/openai|openrouter\.ai/api|api\.elevenlabs\.io/v1|api\.deepseek\.com|api\.mistral\.ai/v1)").find_iter(text).find(|m| in_page && !comment(text, m.start())) {
            if text.contains("uthorization") || text.contains("x-api-key") || text.contains("xi-api-key") || text.contains("key=") { browser_ai(rel, line_of(text, m.start()), m.as_str(), their_own, out); }
        }
        let maps = (n.starts_with("next.config") && re!(r"productionBrowserSourceMaps\s*:\s*true").is_match(text)) || (n.starts_with("vite.config") && re!(r"\bsourcemap\s*:\s*(?:true|['\x22]inline['\x22])").is_match(text));
        if maps {
            let at = text.find("ourcemap").or_else(|| text.find("SourceMaps")).unwrap_or(0);
            out.push(finding("OPEN-SOURCEMAP", "low", "CWE-540", "A02 Security Misconfiguration", "Your original code is published with the site", "Source maps let anyone see your code the way you wrote it, with its comments and file names.",
                if n.starts_with("vite") { "Use sourcemap: 'hidden' if your error tracker needs them, or switch them off, and keep the .map files off the server." } else { "Remove productionBrowserSourceMaps, or send the maps only to your error tracker." }, rel, line_of(text, at), text[..].lines().nth(line_of(text, at) - 1).unwrap_or("").trim(), None, "report", "builtin"));
        }
    }
}

/// Is this setting read here, by the code itself?
fn used(text: &str, at: usize) -> bool {
    let before = &text[..at];
    (re!(r#"(?:process\.env|import\.meta\.env|\benv)\s*(?:\?\.|\.|\[\s*['"]|!\.)\s*$"#).is_match(&before[before.char_indices().rev().take(40).last().map_or(0, |x| x.0)..])
        || re!(r"(?s)^[^;}]*\}\s*=\s*(?:process\.env|import\.meta\.env)\b").is_match(&text[at..])
        || before[before.rfind([';', '\n']).map_or(0, |i| i + 1)..].contains("import ") && text[at..].contains("$env/static/public"))
        && !quoted(text, at - before.len() + before.rfind("env").unwrap_or(at))
}

/// Inside quotes on its own line, or inside a text between backticks (but not in a `${...}`).
fn quoted(text: &str, at: usize) -> bool {
    let line = &text[text[..at].rfind('\n').map_or(0, |i| i + 1)..at];
    let (mut q, mut skip, mut deep) = (None, false, 0);
    for c in line.chars() {
        if skip { skip = false; continue; }
        match (q, c) { (_, '\\') => skip = true, (None, '"' | '\'' | '`') => q = Some(c), (Some('`'), '{') => { deep += 1; q = None; } (None, '}') if deep > 0 => { deep -= 1; q = Some('`'); } (Some(x), c) if x == c => q = None, _ => {} }
    }
    if q.is_some() { return true; }
    // A text over several lines starts with a backtick that is still open.
    deep == 0 && !line.contains('`') && !line.contains("${") && text[..at].matches('`').count() % 2 == 1
}

fn comment(text: &str, at: usize) -> bool {
    let before = &text[text[..at].rfind('\n').map_or(0, |i| i + 1)..at];
    let t = before.trim_start();
    t.starts_with("//") || t.starts_with('#') || t.starts_with('*') || t.starts_with("/*") || t.starts_with("<!--") || before.contains(" // ")
}

fn browser_ai(rel: &str, line: usize, what: &str, their_own: bool, out: &mut Vec<Finding>) {
    out.push(finding("OPEN-AI-KEY", if their_own { "low" } else { "high" }, "CWE-200", ACCESS, if their_own { "Visitors' own AI keys are used in the browser" } else { "The AI key is used in the visitor's browser" },
        if their_own { "People type in their own key, so yours isn't shared. But any script on the page can read theirs." } else { "To talk to the AI from the page, the page has to contain the key. Anyone can copy it and use it on your bill." },
        if their_own { "Tell people to use a key with a low spending limit, and keep other scripts off this page." } else { "Move this call to your server: the page sends the question to your server, and your server adds the key. Then make a new key." }, rel, line, what, None, "report", "builtin"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(files: &[(&str, &str)]) -> Vec<(String, String, String)> {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("hb-doors-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        for (f, t) in files { let p = dir.join(f); std::fs::create_dir_all(p.parent().unwrap()).unwrap(); std::fs::write(p, t).unwrap(); }
        let texts: HashMap<String, String> = files.iter().map(|(f, t)| (f.to_string(), t.to_string())).collect();
        let mut names: Vec<String> = texts.keys().cloned().collect();
        names.sort();
        let v = checks(dir.to_str().unwrap(), &names, &texts).into_iter().map(|f| (f.rule, f.severity, f.title)).collect();
        let _ = std::fs::remove_dir_all(&dir);
        v
    }
    fn rules(files: &[(&str, &str)]) -> Vec<String> { run(files).into_iter().map(|x| format!("{} {}", x.0, x.1)).collect() }

    #[test]
    fn open_tables_are_found_and_closed_ones_left_alone() {
        let make = "create table if not exists public.profiles (\n id uuid references auth.users,\n email text\n);\n";
        assert_eq!(rules(&[("supabase/migrations/20250101_a.sql", make)]), ["OPEN-TABLE critical"]);
        assert!(rules(&[("supabase/migrations/20250101_a.sql", make), ("supabase/migrations/20250102_b.sql", "ALTER TABLE \"public\".\"profiles\" ENABLE ROW LEVEL SECURITY;\ncreate policy \"own\" on profiles for all using ((select auth.uid()) = id);")]).is_empty());
        assert!(rules(&[("supabase/migrations/20250101_a.sql", make), ("supabase/migrations/20250102_b.sql", "drop table profiles;")]).is_empty());
        assert!(rules(&[("supabase/migrations/20261201_a.sql", make)]).is_empty(), "Supabase keeps this one out by itself");
        assert_eq!(rules(&[("supabase/migrations/20261201_a.sql", &format!("{make}grant select on public.profiles to anon;"))]), ["OPEN-TABLE critical"]);
        assert!(rules(&[("db/schema.sql", make.replace(" references auth.users", "").as_str())]).is_empty(), "an ordinary database has no public key");
        let on = "alter table profiles enable row level security;";
        assert_eq!(rules(&[("supabase/a.sql", &format!("{make}{on}\n-- create policy x on profiles for delete using (true);\ncreate policy \"all\" on public.profiles for all using (true) with check (true);"))]), ["OPEN-POLICY critical"]);
        assert!(rules(&[("supabase/a.sql", &format!("{make}{on}create policy a on profiles for all to service_role using (true);"))]).is_empty());
        assert!(rules(&[("supabase/a.sql", &format!("create table posts (id int, title text);{}create policy a on posts for select using (true);", on.replace("profiles", "posts")))]).is_empty(), "posts are meant to be read");
    }

    #[test]
    fn firebase_rules() {
        let fs = |a: &str| format!("rules_version = '2';\nservice cloud.firestore {{\n match /databases/{{database}}/documents {{\n  match /{{document=**}} {{\n   {a}\n  }}\n }}\n}}");
        assert_eq!(rules(&[("firestore.rules", &fs("allow read, write: if true;"))]), ["OPEN-FIREBASE critical"]);
        assert_eq!(rules(&[("firestore.rules", &fs("allow read, write;"))]), ["OPEN-FIREBASE critical"]);
        assert_eq!(rules(&[("firestore.rules", &fs("allow read, write: if request.time < timestamp.date(2099, 1, 2);"))]), ["OPEN-FIREBASE critical"]);
        assert_eq!(rules(&[("firestore.rules", &fs("allow read, write: if request.auth != null;"))]), ["OPEN-FIREBASE medium"]);
        assert!(rules(&[("firestore.rules", &fs("// allow read, write: if true;\n allow read, write: if request.auth.uid == userId;\n allow write: if false; allow write: if request.time < timestamp.date(2020, 1, 2);"))]).is_empty());
        assert_eq!(rules(&[("database.rules.json", "{\"rules\": {\".read\": true, \".write\": \"true\"}}")]), ["OPEN-FIREBASE high", "OPEN-FIREBASE critical"]);
        assert!(rules(&[("database.rules.json", "{\"rules\": {\"users\": {\"$uid\": {\".read\": \"auth != null && auth.uid === $uid\"}}}}")]).is_empty());
    }

    #[test]
    fn secrets_that_are_built_into_the_page() {
        assert_eq!(rules(&[("src/a.ts", "const a = process.env.NEXT_PUBLIC_OPENAI_API_KEY, b = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;\nconst c = process.env.NEXT_PUBLIC_OPENAI_API_KEY;")]), ["OPEN-PUBLIC-SECRET high"]);
        assert_eq!(rules(&[("src/a.ts", "const a = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;")]), ["OPEN-PUBLIC-SECRET critical"]);
        assert!(rules(&[("src/a.ts", "const a = process.env.OPENAI_API_KEY; // never NEXT_PUBLIC_OPENAI_API_KEY\nconst b = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY, c = process.env.NEXT_PUBLIC_RECAPTCHA_SITE_KEY;")]).is_empty());
        assert_eq!(rules(&[("src/a.tsx", "new OpenAI({ apiKey, dangerouslyAllowBrowser: true })")]), ["OPEN-AI-KEY high"]);
        assert_eq!(rules(&[("src/a.tsx", "const apiKey = localStorage.getItem('openai-key');\nnew OpenAI({ apiKey, dangerouslyAllowBrowser: true })")]), ["OPEN-AI-KEY low"]);
        assert!(rules(&[("src/api/chat.ts", "fetch('https://api.openai.com/v1/chat/completions', { headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY}` } })")]).is_empty(), "a server may do this");
    }
}
