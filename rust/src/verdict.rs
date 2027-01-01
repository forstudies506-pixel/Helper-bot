//! Real key or look-alike? A small model we trained ourselves, run on this machine.
//!
//! It sees one credential the scanner already found, turned into plain numbers (length, how random it
//! looks, what the variable is called), and answers how likely it is to be real. It can only move a
//! finding down the list. It never hides one, and it never sees the network.
use crate::util::{basename, extension};

/// Letter-pair frequencies in ordinary prose: tenths of a bit above or below chance.
const PAIRS: [i8; 676] = include!("pairs.in");

pub struct Candidate<'a> {
    pub value: &'a str,
    pub before: &'a str,
    pub after: &'a str,
    pub file: &'a str,
    pub rule: &'a str,
}

pub const NAMES: &[&str] = &[
    "len", "entropy", "entropy_ratio", "upper", "lower", "digit", "symbol", "distinct", "switches", "same_run", "letter_run", "digit_run", "sequence",
    "wordlike", "word_cover", "fake_word", "hex", "uuid", "all_letters", "all_lower", "all_digits", "snake", "kebab", "camel", "dots", "slashes", "ends_eq", "brackets", "odd_symbols",
    "name_len", "n_password", "n_secret", "n_token", "n_key", "n_api", "n_private", "n_public", "n_id", "n_text", "n_hash", "n_test", "value_in_name", "name_overlap",
    "comment", "compare", "call", "line_len", "fake_line", "x_json", "x_yaml", "x_code", "x_doc", "x_config", "p_locale", "k_generic", "k_env", "k_dburl", "k_jwt",
];
pub const N: usize = 58;

const WORDS: &[&str] = &[
    "password", "passwd", "secret", "token", "access", "client", "private", "public", "user", "name", "admin", "login", "email", "account", "service", "server", "session", "cookie", "header", "config",
    "value", "string", "field", "input", "label", "title", "message", "error", "invalid", "required", "missing", "enter", "reset", "forgot", "change", "confirm", "create", "update", "delete", "refresh",
    "auth", "oauth", "api", "key", "app", "web", "data", "base", "database", "default", "type", "file", "path", "url", "http", "https", "host", "port", "root", "super", "hello", "world", "welcome",
    "google", "github", "facebook", "twitter", "amazon", "azure", "aws", "slack", "stripe", "bearer", "basic", "certificate", "credential", "encrypt", "signature", "signing", "random", "generate",
    "company", "letmein", "master", "manager", "system", "local", "remote", "docker", "kubernetes", "postgres", "mysql", "mongo", "redis", "rabbit", "elastic", "spring", "laravel", "django",
];
const FAKE: &[&str] = &["test", "example", "sample", "demo", "fake", "dummy", "mock", "foo", "bar", "baz", "1234", "abcd", "qwerty", "asdf", "lorem", "todo", "fixme", "insert", "replace", "your", "some", "default", "secret", "password", "xxx", "000000"];

fn has(s: &str, any: &[&str]) -> f32 { any.iter().any(|w| s.contains(w)) as u8 as f32 }

/// The variable or field the value is assigned to: the last identifier before it.
fn field(before: &str) -> &str {
    let b = before.as_bytes();
    let ok = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.';
    let mut end = b.len();
    while end > 0 && !b[end - 1].is_ascii_alphanumeric() { end -= 1; }
    let mut start = end;
    while start > 0 && ok(b[start - 1]) { start -= 1; }
    before.get(start..end).unwrap_or("")
}

pub fn features(c: &Candidate) -> [f32; N] {
    // For a URL, only the password inside it is in question.
    let v = match (c.value.find("://"), c.value.rfind('@')) {
        (Some(s), Some(at)) if at > s => c.value[s + 3..at].split_once(':').map(|p| p.1).unwrap_or(c.value),
        _ => c.value,
    };
    let b = v.as_bytes();
    let n = b.len().max(1) as f32;
    let low = v.to_ascii_lowercase();
    let share = |f: &dyn Fn(u8) -> bool| b.iter().filter(|x| f(**x)).count() as f32 / n;
    let mut count = [0u32; 256];
    for x in b { count[*x as usize] += 1; }
    let entropy: f32 = count.iter().filter(|k| **k > 0).map(|k| { let p = *k as f32 / n; -p * p.log2() }).sum();
    let class = |x: u8| if x.is_ascii_lowercase() { 0 } else if x.is_ascii_uppercase() { 1 } else if x.is_ascii_digit() { 2 } else { 3 };
    let longest = |f: &dyn Fn(usize) -> bool, base: f32| { let (mut best, mut run) = (0.0f32, 0.0f32); for i in 0..b.len() { run = if f(i) { run + 1.0 } else { base }; best = best.max(run); } best };
    let switches = b.windows(2).filter(|w| class(w[0]) != class(w[1])).count() as f32 / n;
    let (mut pairs, mut score) = (0.0f32, 0.0f32);
    for w in low.as_bytes().windows(2) {
        if w[0].is_ascii_lowercase() && w[1].is_ascii_lowercase() { pairs += 1.0; score += PAIRS[(w[0] - b'a') as usize * 26 + (w[1] - b'a') as usize] as f32 / 10.0; }
    }
    let mut covered = vec![false; b.len()];
    for w in WORDS { for (i, _) in low.match_indices(w) { covered[i..i + w.len()].fill(true); } }
    let hex = b.iter().all(|x| x.is_ascii_hexdigit());
    let uuid = b.len() == 36 && [8, 13, 18, 23].iter().all(|i| b[*i] == b'-') && b.iter().all(|x| x.is_ascii_hexdigit() || *x == b'-');
    let plain = |sep: u8| b.contains(&sep) && b.iter().all(|x| x.is_ascii_alphabetic() || *x == sep);
    let name = field(c.before);
    let nl = name.to_lowercase();
    let flat = |s: &str| s.chars().filter(|x| x.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    let (fv, fname) = (flat(v), flat(name));
    let overlap = nl.split(['_', '-', '.']).filter(|w| w.len() > 3 && low.contains(w)).count() as f32;
    let line = format!("{}{}", c.before, c.after).to_lowercase();
    let lead = c.before.trim_start();
    let (ext, path) = (extension(c.file).to_lowercase(), c.file.to_lowercase());
    let is = |list: &[&str]| list.contains(&ext.as_str()) as u8 as f32;
    let yes = |x: bool| x as u8 as f32;
    [
        n.ln(), entropy, entropy / n.min(64.0).log2().max(1.0), share(&|x| x.is_ascii_uppercase()), share(&|x| x.is_ascii_lowercase()), share(&|x| x.is_ascii_digit()), share(&|x| !x.is_ascii_alphanumeric()),
        count.iter().filter(|k| **k > 0).count() as f32 / n, switches, longest(&|i| i > 0 && b[i] == b[i - 1], 1.0), longest(&|i| b[i].is_ascii_alphabetic(), 0.0) / n, longest(&|i| b[i].is_ascii_digit(), 0.0) / n,
        longest(&|i| i > 0 && b[i].is_ascii_alphanumeric() && b[i] == b[i - 1].wrapping_add(1), 1.0),
        if pairs > 0.0 { score / pairs } else { -3.0 }, covered.iter().filter(|x| **x).count() as f32 / n, has(&low, FAKE), yes(hex), yes(uuid), yes(b.iter().all(|x| x.is_ascii_alphabetic())), yes(b.iter().all(|x| x.is_ascii_lowercase())),
        yes(b.iter().all(|x| x.is_ascii_digit())), yes(plain(b'_')), yes(plain(b'-')), yes(b.iter().all(|x| x.is_ascii_alphabetic()) && b.windows(2).any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())),
        share(&|x| x == b'.'), share(&|x| x == b'/' || x == b'\\'), yes(v.ends_with('=')), share(&|x| b"()[]{}<>".contains(&x)), share(&|x| b"!@#$%^&*?~;,|".contains(&x)),
        name.len() as f32, has(&nl, &["passw", "pwd", "pass"]), has(&nl, &["secret"]), has(&nl, &["token"]), has(&nl, &["key"]), has(&nl, &["api"]), has(&nl, &["priv", "sign", "encrypt", "jwt"]), has(&nl, &["public", "pub_", "publishable", "site", "anon"]),
        yes(nl.ends_with("id") || nl.contains("_id") || nl.contains("identifier")), has(&nl, &["label", "title", "text", "message", "msg", "placeholder", "error", "hint", "desc", "name", "type", "field", "url", "uri", "path", "header", "param", "prefix"]),
        has(&nl, &["hash", "digest", "checksum", "sha", "md5", "integrity", "salt", "nonce", "iv"]), has(&nl, &["test", "fake", "mock", "dummy", "example", "invalid", "wrong", "bad", "expected"]),
        yes(!fname.is_empty() && (fv.contains(&fname) || (fv.len() > 3 && fname.contains(&fv)))), overlap,
        yes(["//", "#", "*", "/*", "--", "<!--", ";"].iter().any(|p| lead.starts_with(p))), yes(line.contains("==") || line.contains("!=")), yes(c.after.trim_start_matches(['"', '\'']).starts_with(')')), ((c.before.len() + c.after.len()) as f32 + n).ln(),
        has(&line, &["test", "example", "sample", "fake", "dummy", "mock", "placeholder"]),
        is(&[".json"]), is(&[".yml", ".yaml"]), is(&[".js", ".jsx", ".ts", ".tsx", ".py", ".rb", ".go", ".java", ".php", ".cs", ".rs", ".swift", ".kt", ".c", ".cpp", ".h", ".scala", ".m", ".vue"]), is(&[".md", ".rst", ".txt", ".adoc", ".html"]),
        is(&[".properties", ".ini", ".conf", ".cfg", ".toml", ".env", ".config", ".xml"]), has(&path, &["locale", "i18n", "lang/", "translations", "/l10n"]).max(yes(basename(&path).starts_with("messages"))),
        yes(c.rule == "SEC-GENERIC"), yes(c.rule == "SEC-ENV-COMMITTED"), yes(c.rule == "SEC-DB-URL"), yes(c.rule == "SEC-JWT"),
    ]
}

struct Model { base: f64, cut: f64, roots: &'static [u16], nodes: &'static [(u8, f64, u16, u16)] }

/// 200 small decision trees. A node is (question, threshold or answer, if at most, if more); 255 marks an answer.
static MODEL: Model = include!("verdict_model.in");

/// How likely it is that a person would call this a real credential, 0 to 1.
pub fn probability(x: &[f32; N]) -> f64 {
    let mut sum = MODEL.base;
    for root in MODEL.roots {
        let mut n = &MODEL.nodes[*root as usize];
        while n.0 != 255 { n = &MODEL.nodes[if x[n.0 as usize] as f64 <= n.1 { n.2 } else { n.3 } as usize]; }
        sum += n.1;
    }
    1.0 / (1.0 + (-sum).exp())
}

/// True when the value looks like a test value or placeholder. Only asked about loosely matched
/// passwords and database addresses: a provider's own key format is better evidence than any guess.
pub fn looks_fake(c: &Candidate) -> bool {
    matches!(c.rule, "SEC-GENERIC" | "SEC-DB-URL" | "SEC-URL-LOGIN") && probability(&features(c)) < MODEL.cut
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gives_the_same_answers_as_the_trained_model() {
        assert_eq!(NAMES.len(), N);
        let rows: Vec<(Vec<f32>, f64)> = serde_json::from_str(include_str!("../tests/verdict_parity.json")).unwrap();
        for (x, want) in rows {
            let got = probability(&x.try_into().unwrap());
            assert!((got - want).abs() < 1e-9, "{got} is not {want}");
        }
    }

    #[test]
    fn tells_a_random_password_from_a_test_value() {
        let judge = |value: &str, before: &str| looks_fake(&Candidate { value, before, after: "\";", file: "src/app.js", rule: "SEC-GENERIC" });
        assert!(!judge("h7Kq92xLmP4vRt8Z", "const dbPassword = \""));
        assert!(judge("user.password.reset", "const passwordLabel = \""));
        // A key format we recognise is never second-guessed.
        assert!(!looks_fake(&Candidate { value: "test_test_test_test", before: "key = ", after: "", file: "a.js", rule: "SEC-STRIPE" }));
    }

    #[test]
    fn survives_odd_input() {
        for v in ["", "é", "日本語パスワード", "://@", "a://b@", "@://:"] {
            for b in ["", "密码 = \"", "="] { assert!(probability(&features(&Candidate { value: v, before: b, after: "é", file: "", rule: "SEC-DB-URL" })).is_finite()); }
        }
    }
}
