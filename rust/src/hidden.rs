//! Keys that were made hard to see: written in base64 or as numbers, turned backwards, cut into pieces.
//! It fools the eye and GitHub's own alarm, but not anyone who runs the code. Each way is undone here, and
//! the result is then checked like any other text.

pub struct Plain { pub text: String, pub start: usize, pub end: usize, pub how: &'static str }

pub const BASE64: &str = "written in base64, which anyone can undo";
const HEX: &str = "written as hex, which anyone can undo";
const NUMBERS: &str = "written as numbers, which anyone can undo";
const ESCAPES: &str = "written with escape codes, which anyone can undo";
const BACKWARDS: &str = "written backwards";
pub const PIECES: &str = "cut into pieces that the code puts together again";

fn printable(b: u8) -> bool { (32..127).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t') }

/// Base64, either alphabet, or nothing if the result isn't text.
pub fn from_base64(s: &[u8]) -> Option<String> {
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(s.len() * 3 / 4), 0u32, 0);
    for &b in s {
        let v = match b { b'A'..=b'Z' => b - b'A', b'a'..=b'z' => b - b'a' + 26, b'0'..=b'9' => b - b'0' + 52, b'-' | b'+' => 62, b'_' | b'/' => 63, b'=' => break, _ => return None };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let c = (acc >> bits) as u8;
            if !printable(c) { return None; }
            out.push(c);
            acc &= (1 << bits) - 1;
        }
    }
    String::from_utf8(out).ok()
}

fn from_hex(s: &[u8]) -> Option<String> {
    let v = |b: u8| (b as char).to_digit(16).map(|x| x as u8);
    let mut out = Vec::with_capacity(s.len() / 2);
    for p in s.chunks_exact(2) { let c = v(p[0])? << 4 | v(p[1])?; if !printable(c) { return None; } out.push(c); }
    String::from_utf8(out).ok()
}

/// Every hidden text on one line.
pub fn on_line(line: &str) -> Vec<Plain> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    if b.len() < 24 { return out; }
    // Long runs of letters and digits: base64 or hex.
    let mut i = 0;
    while i < b.len() {
        let from = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'+' | b'/' | b'_' | b'-')) { i += 1; }
        let n = i - from;
        if (24..=4000).contains(&n) {
            let run = &b[from..i];
            // A picture, or the fingerprint of a file.
            let other = line[..from].ends_with("base64,") || [&b"sha256-"[..], b"sha384-", b"sha512-"].iter().any(|p| run.starts_with(p));
            if !other {
                if n >= 40 && n % 2 == 0 && run.iter().all(u8::is_ascii_hexdigit) { if let Some(text) = from_hex(run) { out.push(Plain { text, start: from, end: i, how: HEX }); } }
                else if let Some(text) = from_base64(run) { out.push(Plain { text, start: from, end: i, how: BASE64 }); }
            }
        }
        i += 1;
    }
    let whole = |text: String, how| Plain { text, start: 0, end: line.len(), how };
    if line.matches("\\x").count() + line.matches("\\u00").count() >= 8 { out.push(whole(unescape(line), ESCAPES)); }
    if ["fromCharCode", "fromCodePoint", "bytes(", "bytearray(", "chr", "Uint8Array", "[]byte"].iter().any(|w| line.contains(w)) { if let Some(t) = from_numbers(line) { out.push(whole(t, NUMBERS)); } }
    if ["reverse(", "[::-1]", "reversed("].iter().any(|w| line.contains(w)) { out.push(whole(line.chars().rev().collect(), BACKWARDS)); }
    out
}

fn unescape(line: &str) -> String {
    let b = line.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        let (skip, digits) = match b.get(i..i + 2) { Some(b"\\x") => (2, 2), Some(b"\\u") => (2, 4), _ => (0, 0) };
        let code = (digits > 0).then(|| line.get(i + skip..i + skip + digits)).flatten().and_then(|h| u32::from_str_radix(h, 16).ok()).filter(|c| *c < 128);
        match code { Some(c) => { out.push(c as u8); i += skip + digits; } None => { out.push(b[i]); i += 1; } }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Sixteen or more numbers in a row that are all letters, digits or signs.
fn from_numbers(line: &str) -> Option<String> {
    let (mut best, mut run) = (String::new(), String::new());
    for part in line.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| !p.is_empty()) {
        let n = part.strip_prefix("0x").map(|h| u32::from_str_radix(h, 16).ok()).unwrap_or_else(|| part.parse().ok());
        match n.filter(|n| (32..127).contains(n)).and_then(char::from_u32) {
            Some(c) => run.push(c),
            None if part == "chr" => {}
            None => { if run.len() > best.len() { best = std::mem::take(&mut run); } run.clear(); }
        }
    }
    if run.len() > best.len() { best = run; }
    (best.len() >= 16).then_some(best)
}

pub struct Joined { pub text: String, pub line: usize, /** Where one piece ends and the next begins. */ pub seams: Vec<usize> }

/// Strings that the code puts together: with a plus or only a new line between them, or a list that is joined.
pub fn pieces(text: &str) -> Vec<Joined> {
    if text.len() > 2_000_000 { return vec![]; }
    let mut out = side_by_side(text, false);
    if text.contains("join") || text.contains("concat") { out.extend(side_by_side(text, true)); }
    out
}

fn side_by_side(text: &str, lists: bool) -> Vec<Joined> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut now = Joined { text: String::new(), line: 0, seams: vec![] };
    let (mut i, mut line, mut gap) = (0, 1usize, usize::MAX);
    let (mut first, mut last) = (0, 0);
    // A list of words is just a list, unless something nearby joins it.
    let joined = |first: usize, last: usize| !lists || { let (a, z) = (first.saturating_sub(40), (last + 40).min(b.len())); b[a..first].windows(4).chain(b[last..z].windows(4)).any(|w| w == b"join" || w == b"conc") };
    let mut close = |now: &mut Joined, first: usize, last: usize| { if !now.seams.is_empty() && now.text.len() >= 20 && joined(first, last) { out.push(std::mem::replace(now, Joined { text: String::new(), line: 0, seams: vec![] })); } else { now.text.clear(); now.seams.clear(); } };
    while i < b.len() {
        match b[i] {
            q @ (b'"' | b'\'' | b'`') => {
                let mut j = i + 1;
                while j < b.len() && b[j] != q && b[j] != b'\n' && j - i < 400 { j += if b[j] == b'\\' { 2 } else { 1 }; }
                if j < b.len() && b[j] == q {
                    if gap > 160 || now.text.len() > 4000 { close(&mut now, first, last); }
                    if now.text.is_empty() && now.seams.is_empty() { now.line = line; first = i; } else { now.seams.push(now.text.len()); }
                    now.text.push_str(text.get(i + 1..j).unwrap_or(""));
                    i = j + 1;
                    last = i;
                    gap = 0;
                    continue;
                }
                gap = usize::MAX;
            }
            b'\n' => { line += 1; gap = gap.saturating_add(1); }
            b',' | b'(' | b')' if !lists => gap = usize::MAX,
            b' ' | b'\t' | b'\r' | b'+' | b',' | b'.' | b'&' | b'(' | b')' | b'\\' => gap = gap.saturating_add(1),
            _ => gap = usize::MAX,
        }
        i += 1;
    }
    close(&mut now, first, last);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_text_becomes_readable() {
        let has = |line: &str, want: &str| assert!(on_line(line).iter().any(|p| p.text.contains(want)), "{line}");
        has(r#"atob("dGhpcyBpcyBhIGhpZGRlbiB0ZXh0IGhlcmU=")"#, "this is a hidden text here");
        has(r#"bytes.fromhex("746869732069732061206869646465 6e2074657874")"#.replace(' ', "").as_str(), "this is a hidden text");
        has("String.fromCharCode(116,104,105,115,32,105,115,32,104,105,100,100,101,110,33,33,33)", "this is hidden!!!");
        has(r#"x = "\x74\x68\x69\x73\x20\x69\x73\x20\x69\x74""#, "this is it");
        has(r#"k = "neddih si siht"[::-1]"#, "this is hidden");
        assert!(on_line("const sha = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';").is_empty());
        let p = pieces("KEY = (\n  'abcdefghij'\n  'klmnopqrst'\n)\nx = ['one', 2, 'two']; it's fine; y = \"12345678901\" + \"2345678901\"; z = [(\"AQ.\", \"one-two-three-four\"), (\"sk-\", \"five\")]");
        assert_eq!(p.iter().map(|x| (x.text.as_str(), x.line)).collect::<Vec<_>>(), [("abcdefghijklmnopqrst", 2), ("123456789012345678901", 5)]);
    }
}
