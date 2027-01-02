//! Everything on a line that could be a password, a key or a token, and one question to our own model about each:
//! would a person call this a real credential? The rules in secrets.rs know the formats of services; this is for all
//! the rest, such as `password = "..."` in any language. It runs on this device, needs no network, and only ever sees
//! numbers about a value.
use crate::util::extension;
use std::sync::OnceLock;

/// 300 small decision trees, trained by training/guess_ship.py. A tree is its questions (number, limit, where to go if at
/// most and if more; below zero is an answer) and then its answers.
static MODEL: &[u8] = include_bytes!("guess.bin");

struct Tree { asks: Vec<(u8, f32, i8, i8)>, answers: Vec<f32> }

fn model() -> &'static [Tree] {
    static T: OnceLock<Vec<Tree>> = OnceLock::new();
    T.get_or_init(|| {
        let b = MODEL;
        let num = |i: usize| f32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let mut at = 4;
        (0..u16::from_le_bytes([b[0], b[1]])).map(|_| {
            let (n, l) = (b[at] as usize, b[at + 1] as usize);
            at += 2;
            let asks = (0..n).map(|i| { let a = at + i * 7; (b[a], num(a + 1), b[a + 5] as i8, b[a + 6] as i8) }).collect();
            at += n * 7;
            let answers = (0..l).map(|i| num(at + i * 4)).collect();
            at += l * 4;
            Tree { asks, answers }
        }).collect()
    })
}

/// How likely it is that a person would call this a real credential, 0 to 1.
pub fn chance(x: &[f32]) -> f32 {
    let sum: f32 = model().iter().map(|t| {
        let mut i = 0i8;
        while i >= 0 { let a = &t.asks[i as usize]; i = if x[a.0 as usize] <= a.1 { a.2 } else { a.3 }; }
        t.answers[-(i as i16) as usize - 1]
    }).sum();
    1.0 / (1.0 + (-sum).exp())
}

/// From here on it is worth telling the owner; from SURE on it belongs at the top.
pub const MAYBE: f32 = 0.3;
pub const SURE: f32 = 0.5;
/// Below this, something another rule found is most likely a test value.
pub const UNLIKELY: f32 = 0.15;

/// What people type when they have to type something, or anyone would try first.
pub fn easy(v: &str) -> bool { let l = v.to_ascii_lowercase(); COMMON.contains(&l.as_str()) || (v.len() < 8 && v.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())) }

/// Everything on this line that could be a credential, with how likely that is.
pub fn judge(line: &str, file: &str) -> Vec<(Spot, f32)> {
    let low = line.to_ascii_lowercase();
    spots(line, &low).into_iter().map(|s| (s, chance(&features(&Around { line, low: &low, file }, &s)))).collect()
}

/// A place that another rule found, described the way `spots` does it.
pub fn spot_at(line: &str, start: usize, end: usize) -> Spot {
    let quote = line[..start].bytes().last().filter(|q| b"\"'`".contains(q)).unwrap_or(0);
    let (sep, name) = before(line.as_bytes(), start - usize::from(quote != 0));
    Spot { start, end, name, quote, sep }
}

/// The same question about one place that another rule found.
pub fn about_this(line: &str, file: &str, start: usize, end: usize) -> f32 {
    let low = line.to_ascii_lowercase();
    let s = spots(line, &low).into_iter().filter(|s| s.start < end && start < s.end).max_by_key(|s| s.end.min(end) - s.start.max(start))
        .unwrap_or_else(|| spot_at(line, start, end));
    chance(&features(&Around { line, low: &low, file }, &s))
}

/// A value on a line, with what is around it.
#[derive(Clone, Copy, Debug)]
pub struct Spot { pub start: usize, pub end: usize, /** The name it is given to. Empty if there is none. */ pub name: (usize, usize), pub quote: u8, pub sep: u8 }

/// Words that make a line worth a closer look.
const ABOUT: [&str; 24] = ["phrase", "mnemonic", "hmac", "encrypt", "pass", "pwd", "secret", "token", "key", "auth", "cred", "bearer", "basic", "login", "pin", "api", "private", "cert", "sign", "session", "cookie", "otp", "seed", "pw"];

pub fn about(low: &str) -> bool { ABOUT.iter().any(|w| low.contains(w)) || low.contains("identified by") || low.contains("--user") || low.contains(" -u ") }

fn ident(b: u8) -> bool { b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$' | b'@') }

/// What stands between a name and its value: `=`, `:`, `=>`, `==`, `(`, a space, a comma or `>`.
fn before(b: &[u8], at: usize) -> (u8, (usize, usize)) {
    let mut i = at;
    let mut sep = 0u8;
    let mut steps = 0;
    while i > 0 && steps < 24 {
        let c = b[i - 1];
        sep = match c {
            b' ' | b'\t' => sep.max(1),
            b'"' | b'\'' | b'`' | b'\\' | b'[' | b']' | b'{' | b'&' | b'*' | b'?' | b'|' => sep,
            b'=' => if sep == 3 || sep == 2 { 5 } else { 3 },
            b'!' if sep == 3 || sep == 5 => 5,
            b':' => if sep == 3 { 3 } else { 4 },
            b'>' => if sep == 3 { 6 } else { 2 },
            b'(' => if sep <= 1 { 7 } else { sep },
            b',' => if sep <= 1 { 8 } else { sep },
            _ if ident(c) => break,
            _ => return (sep, (i, i)),
        };
        i -= 1;
        steps += 1;
    }
    let end = i;
    while i > 0 && ident(b[i - 1]) && end - i < 80 { i -= 1; }
    (sep, (i, end))
}

/// Is a value worth asking about? Only if something says what it is: the name it is given to, or the command it is in.
/// Without that, nine of ten are the id of a commit or the hash of a download.
fn said(line: &str, low: &str, at: usize, name: (usize, usize)) -> bool {
    if about(&low[name.0..name.1]) { return true; }
    let t = low[..at].trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'));
    // `IDENTIFIED BY 'password'`, `--user me:password`.
    t.ends_with("identified by") || (line[..at].ends_with(':') && { let u = low[..name.0].trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '=')); u.ends_with(" -u") || u.ends_with("--user") })
}

fn take(line: &str, low: &str, s: usize, e: usize, quote: u8, out: &mut Vec<Spot>) {
    if !(4..=1200).contains(&e.saturating_sub(s)) || !line.is_char_boundary(s) || !line.is_char_boundary(e) { return; }
    let (sep, name) = before(line.as_bytes(), s - usize::from(quote != 0 && s > 0 && line.as_bytes()[s - 1] == quote));
    if said(line, low, s, name) { out.push(Spot { start: s, end: e, name, quote, sep }); }
}

/// Where the value starts in `NAME=value` and `name:value`.
fn behind(v: &str) -> Option<usize> {
    v.find(['=', ':']).filter(|k| *k > 0 && *k + 1 < v.len() && !v[*k..].starts_with("://") && !v[*k + 1..].bytes().all(|x| x == b'=')).map(|k| k + 1)
}

/// Every value on this line that could be a credential. `low` is the line in lower case.
pub fn spots(line: &str, low: &str) -> Vec<Spot> {
    let b = line.as_bytes();
    let mut out: Vec<Spot> = Vec::new();
    if b.len() < 6 || b.len() > 20_000 { return out; }
    if about(low) {
        let mut i = 0;
        while i < b.len() && out.len() < 200 {
            let c = b[i];
            // In quotes.
            if matches!(c, b'"' | b'\'' | b'`') && !(c == b'\'' && i > 0 && b[i - 1].is_ascii_alphanumeric()) {
                let mut j = i + 1;
                while j < b.len() && b[j] != c && j - i <= 2000 { j += if b[j] == b'\\' && j + 1 < b.len() && b[j + 1] != c { 2 } else { 1 }; }
                if j < b.len() && b[j] == c {
                    let (s, e) = (i + 1, if b[j - 1] == b'\\' { j - 1 } else { j });
                    if e > s {
                        let spaces = b[s..e].iter().filter(|x| matches!(x, b' ' | b'\t')).count();
                        if spaces < 6 && (spaces == 0 || e - s < 60) { take(line, low, s, e, c, &mut out); }
                        // `"Bearer abc"`, `"--password=abc"`, `"user:pass"`: look inside as well.
                        if spaces > 0 || b[s..e].iter().any(|x| matches!(x, b'=' | b':' | b'\\' | b'"' | b'\'')) { inside(line, low, s, e, c, &mut out); }
                    }
                    i = j + 1;
                    continue;
                }
            }
            // Without quotes: after `=`, `:`, `>` or a space.
            if !c.is_ascii_whitespace() && (i == 0 || matches!(b[i - 1], b'=' | b':' | b' ' | b'\t' | b'>' | b',' | b'(')) && !matches!(c, b'=' | b':' | b'<' | b'>' | b'(' | b')' | b'{' | b'}' | b'[' | b']' | b',' | b';' | b'|' | b'&') {
                let mut j = i;
                while j < b.len() && !b[j].is_ascii_whitespace() && !matches!(b[j], b'"' | b'\'' | b'`' | b'<' | b'>' | b',' | b';' | b')' | b'(' | b'{' | b'}' | b'[' | b']' | b'&' | b'|') { j += 1; }
                let mut e = j;
                while e > i && matches!(b[e - 1], b'.' | b':' | b'\\') { e -= 1; }
                // `TOKEN=abc` is one word so far: what counts is behind the sign.
                take(line, low, i + line.get(i..e).and_then(behind).unwrap_or(0), e, 0, &mut out);
                i = j.max(i + 1);
                continue;
            }
            i += 1;
        }
    }
    if line.contains("://") { in_address(line, &mut out); }
    out.sort_by_key(|s| (s.start, s.end));
    out.dedup_by_key(|s| (s.start, s.end));
    out
}

/// Words in a longer text in quotes.
fn inside(line: &str, low: &str, s: usize, e: usize, quote: u8, out: &mut Vec<Spot>) {
    let b = line.as_bytes();
    let gap = |c: u8| c.is_ascii_whitespace() || matches!(c, b',' | b';' | b'(' | b')' | b'\\' | b'"' | b'\'' | b'{' | b'}' | b'[' | b']' | b'<' | b'>');
    let mut i = s;
    while i < e && out.len() < 200 {
        while i < e && gap(b[i]) { i += 1; }
        let from = i;
        while i < e && !gap(b[i]) { i += 1; }
        let at = from + line.get(from..i).and_then(behind).unwrap_or(0);
        // "Password strength", "your password must be new": in a sentence, a plain word is a word.
        let word = b[at..i].iter().all(u8::is_ascii_alphabetic) && at == from && !(from > s && matches!(b[from - 1], b'"' | b'\''));
        if !word { take(line, low, at, i, if from > 0 && b[from - 1] == quote { 0 } else { quote }, out); }
    }
}

/// The password in `scheme://user:password@host`.
fn in_address(line: &str, out: &mut Vec<Spot>) {
    let mut from = 0;
    while let Some(k) = line[from..].find("://") {
        let s = from + k + 3;
        let end = line[s..].find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | '/')).map_or(line.len(), |x| s + x);
        if let Some(at) = line[s..end].rfind('@') {
            if let Some(c) = line[s..s + at].find(':') { if at - c - 1 >= 2 { out.push(Spot { start: s + c + 1, end: s + at, name: (s, s + c), quote: 1, sep: 9 }); } }
        }
        from = s;
    }
}

/* ---- what the model is told ---- */

const NAME_WORDS: [&str; 64] = [
    "password", "passwd", "pwd", "passphrase", "pass", "secret", "token", "key", "apikey", "api", "auth", "access", "private", "public", "client", "consumer", "user", "email", "login", "session", "cookie", "csrf", "nonce", "salt",
    "hash", "uuid", "guid", "id", "name", "url", "uri", "path", "file", "type", "bearer", "basic", "cert", "sign", "iv", "seed", "otp", "pin", "code", "cred", "db", "database", "admin", "root", "aws", "azure", "google", "github", "slack",
    "encrypt", "ssh", "sha", "md5", "regex", "pattern", "label", "field", "header", "param", "expect",
];
const LINE_WORDS: [&str; 34] = [
    "test", "example", "sample", "fake", "dummy", "mock", "placeholder", "assert", "expect", "should", "import ", "require(", "return", "def ", "func", "class ", "if ", "getenv", "process.env", "environ", "config", "http", "curl", "sha256", "integrity",
    "description", "user", "host", "authorization", "bearer", "basic ", "encrypted", "invalid", "docker",
];
const ENDINGS: [&str; 26] = [".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".yml", ".yaml", ".json", ".xml", ".properties", ".md", ".txt", ".sh", ".html", ".env", ".conf", ".cs", ".c", ".tf", ".sql", ".rst", ".scala", ".kt", ".toml"];
const PLACES: [&str; 12] = ["test", "spec", "example", "sample", "demo", "doc", "fixture", "mock", "locale", "vendor", "config", "deploy"];
/// What people type when they have to type something.
const COMMON: [&str; 72] = [
    "password", "passw0rd", "p@ssw0rd", "p@ssword", "123456", "12345678", "123456789", "1234", "12345", "admin", "admin123", "administrator", "root", "toor", "test", "test123", "testing", "test1234", "secret", "changeme", "changeit", "change_me", "guest", "letmein",
    "qwerty", "pass", "pass123", "password1", "password123", "demo", "user", "postgres", "mysql", "redis", "foobar", "foo", "bar", "hello", "hunter2", "welcome", "welcome1", "abc123", "abcd1234", "default", "master", "oracle", "sonar", "jenkins", "vagrant", "ubuntu",
    "raspberry", "alpine", "minio123", "minioadmin", "rabbitmq", "elastic", "kibana", "grafana", "nexus", "artifactory", "tomcat", "manager", "pw", "pwd", "passwd", "mypassword", "mysecret", "supersecret", "topsecret", "s3cr3t", "s3cret", "secret123",
];

pub const N: usize = 58 + 64 + 34 + 26 + 12 + 31;

pub struct Around<'a> { pub line: &'a str, pub low: &'a str, pub file: &'a str }

pub fn features(a: &Around, s: &Spot) -> Vec<f32> {
    let v = &a.line[s.start..s.end];
    let c = crate::verdict::Candidate { value: v, before: &a.line[floor(a.line, s.start.saturating_sub(400))..s.start], after: &a.line[s.end..ceil(a.line, (s.end + 400).min(a.line.len()))], file: a.file, rule: "SEC-GENERIC" };
    let mut x: Vec<f32> = crate::verdict::features(&c).to_vec();
    let yes = |b: bool| b as u8 as f32;
    let name = &a.low[s.name.0..s.name.1];
    x.extend(NAME_WORDS.iter().map(|w| yes(if w.len() <= 2 { name.split(['_', '-', '.']).any(|p| p == *w) || name.ends_with(w) } else { name.contains(w) })));
    let (from, to) = (floor(a.low, s.start.saturating_sub(160)), ceil(a.low, (s.end + 160).min(a.low.len())));
    let around = (&a.low[from..s.start], &a.low[s.end..to]);
    x.extend(LINE_WORDS.iter().map(|w| yes(around.0.contains(w) || around.1.contains(w))));
    let (ext, path) = (extension(a.file), a.file.to_lowercase());
    x.extend(ENDINGS.iter().map(|e| yes(ext == *e)));
    x.extend(PLACES.iter().map(|p| yes(path.contains(p))));
    let (b, low) = (v.as_bytes(), v.to_ascii_lowercase());
    let first = b[0];
    let next = a.line.as_bytes().get(s.end).copied().unwrap_or(b'\n');
    let prev = if s.start > 0 { a.line.as_bytes()[s.start - 1] } else { b'\n' };
    let count = |t: &str, c: char| t.matches(c).count() as f32;
    let words = low.split(|c: char| !c.is_ascii_alphabetic()).filter(|w| w.len() > 2).count() as f32;
    let same_case = b.iter().filter(|c| c.is_ascii_alphabetic()).count().max(1);
    x.extend([
        s.quote as f32, s.sep as f32, yes(s.name.1 == s.name.0), yes(COMMON.contains(&low.as_str())), yes(COMMON.iter().any(|w| w.len() > 4 && low.contains(w))),
        yes(first == b'$' || first == b'%' || first == b'{' || first == b'<' || first == b'@' || first == b'#'), yes(first == b'/' || first == b'.' || first == b'~'), yes(low.contains("://") || low.starts_with("www.")), yes(low.contains('@')),
        yes(b.contains(&b'(') || b.contains(&b'[')), yes(low.contains("::") || low.contains("->") || low.contains("${") || low.contains("{{") || low.contains("%(")), count(&low, '.'), count(&low, '_'), count(&low, '-'), count(&low, '/'), words,
        yes(next == b'('), yes(next == b'"' || next == b'\'' || next == b'`'), yes(next == b'.' || next == b'['), yes(prev == b'"' || prev == b'\'' || prev == b'`'),
        count(a.line, '"') + count(a.line, '\''), count(a.line, ','), yes(a.line.trim_start().len() == s.end - s.start), yes(around.0.trim_end().ends_with("==") || around.0.trim_end().ends_with("!=")),
        yes(low.bytes().all(|c| c.is_ascii_digit() || b".-:/".contains(&c))), b.iter().filter(|c| c.is_ascii_uppercase()).count() as f32 / same_case as f32,
        yes([".js", ".py", ".json", ".yml", ".html", ".com", ".org", ".txt", ".pem", ".key", ".crt", ".java", ".go", ".md", ".xml", ".sh", ".png"].iter().any(|e| low.ends_with(e))), (b.len() % 4) as f32, yes(b.len() == 32 || b.len() == 40 || b.len() == 64 || b.len() == 36), path.matches('/').count() as f32, count(&low, ' '),
    ]);
    debug_assert_eq!(x.len(), N);
    x
}

fn floor(t: &str, mut i: usize) -> usize { while !t.is_char_boundary(i) { i -= 1; } i }
fn ceil(t: &str, mut i: usize) -> usize { while !t.is_char_boundary(i) { i += 1; } i }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gives_the_same_answers_as_the_trained_model() {
        let rows: Vec<(Vec<f32>, f64)> = serde_json::from_str(include_str!("../tests/guess_parity.json")).unwrap();
        for (x, want) in rows { assert_eq!(x.len(), N); let got = chance(&x) as f64; assert!((got - want).abs() < 1e-4, "{got} is not {want}"); }
    }
    #[test]
    fn tells_a_password_from_words_about_one() {
        let best = |line: &str, file: &str| judge(line, file).iter().map(|s| s.1).fold(0.0, f32::max);
        for (line, file) in [(r#"const dbPassword = "h7Kq92xLmP4vRt8Z";"#, "src/app.js"), (r#"    password: "Winter2024!","#, "src/db.js"), ("DB_PASS=kq83hs92ms", "deploy.sh"), (r#"  "client_secret": "a8f5f167f44f4964e6c998dee827110c","#, "config.json")] { assert!(best(line, file) >= SURE, "{line}: {}", best(line, file)); }
        for (line, file) in [(r#"const passwordLabel = "user.password.reset";"#, "src/app.js"), (r#"<label for="password">Enter your password</label>"#, "a.html"), (r#"if (!password) throw new Error("password is missing");"#, "src/app.js"), ("password = os.environ[\"DB_PASSWORD\"]", "app.py"), (r#"import { token } from "./token-store";"#, "a.ts"), (r#"  "integrity": "sha512-9fa8sd7f98as7df98a7sdf98a7sdf9a8sdf7a9s8df7==","#, "a.json")] { assert!(best(line, file) < MAYBE, "{line}: {}", best(line, file)); }
    }
    /// Files hold anything. Whatever a line looks like, the search must come through it, and every place must be a real one.
    #[test]
    fn no_line_is_too_strange() {
        let bits = ["password", "api_key", " ", "=", ":", "\"", "'", "`", "\\", "é", "密码", "🔑", "://", "@", "--user", " -u ", "Bearer ", "identified by", "{", "}", "(", ")", "<", ">", ",", ";", "a1B2c3D4e5", "0x", "\t", "=>", "==", "&", "|", "$", "%", "\u{200d}", "TOKEN", "x"];
        let mut n = 12345u64;
        let mut next = |m: usize| { n = n.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (n >> 33) as usize % m };
        for _ in 0..30_000 {
            let line: String = (0..next(24)).map(|_| bits[next(bits.len())]).collect();
            for (s, p) in judge(&line, ["a.py", "b.yml", "", "é/ü.json"][next(4)]) { assert!(line.is_char_boundary(s.start) && line.is_char_boundary(s.end) && s.start < s.end && (0.0..=1.0).contains(&p), "{line:?}"); }
            crate::secrets::redact(&line);
            if !line.is_empty() { let (mut a, mut b) = (next(line.len()), line.len()); while !line.is_char_boundary(a) { a -= 1; } while b <= a || !line.is_char_boundary(b) { b += 1; } about_this(&line, "a.js", a, b); }
        }
    }
    #[test]
    fn values_are_found_wherever_they_stand() {
        for (line, want) in [
            (r#"password = "abcd1234""#, "abcd1234"), ("PASSWORD=abcd1234", "abcd1234"), ("export API_KEY=abcd1234 # x", "abcd1234"), ("  password: abcd1234", "abcd1234"), (r#"{"password": "abcd1234"}"#, "abcd1234"),
            ("'password' => 'abcd1234',", "abcd1234"), ("<password>abcd1234</password>", "abcd1234"), ("mysql --password=abcd1234 -h db", "abcd1234"), ("login --password abcd1234", "abcd1234"), (r#"setPassword("abcd1234")"#, "abcd1234"),
            (r#"headers["Authorization"] = "Bearer abcd1234efgh""#, "abcd1234efgh"), ("postgres://me:abcd1234@db/x", "abcd1234"), ("ENV DB_PASSWORD abcd1234", "abcd1234"), (r#"x = '{\"token\":\"abcd1234\"}'"#, "abcd1234"), (r#"run("--token=abcd1234 --x")"#, "abcd1234"),
            (r#"curl --user "me:abcd1234" https://x"#, "abcd1234"), (r#"q("CREATE USER x IDENTIFIED BY 'abcd1234'")"#, "abcd1234"), ("curl -u me:abcd1234 https://x", "abcd1234"),
        ] { let low = line.to_ascii_lowercase(); let got: Vec<&str> = spots(line, &low).iter().map(|s| &line[s.start..s.end]).collect(); assert!(got.contains(&want), "{line}: {got:?}"); }
        for odd in ["", "é", "ключ = \"значение\"", "'''''", "password = '", "://:@", "a://b:@c", "token\\\"", "пароль: éé"] { let low = odd.to_ascii_lowercase(); for s in spots(odd, &low) { features(&Around { line: odd, low: &low, file: "a.py" }, &s); } }
    }
}
