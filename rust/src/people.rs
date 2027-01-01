//! Other people's data in a project: customer lists, card numbers, identity numbers, in files that are meant to hold
//! data. Only counts ever leave this file, never a name, an address or a number.
use crate::util::{basename, extension};
use regex::Regex;
use std::collections::HashSet;
use std::hash::{BuildHasher, BuildHasherDefault};
use std::sync::OnceLock;

const DATA: &[&str] = &[".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".sql", ".txt", ".log", ".xml", ".yaml", ".yml", ".dump", ".bak", ".vcf", ".xlsx", ".docx", ".ods", ".odt", ".db", ".sqlite", ".sqlite3", ".ipynb", ".har"];
/// Lists of people that are public on purpose, and lists of packages with their makers.
const PUBLIC: &[&str] = &["authors", "contributors", "maintainers", "credits", "thanks", "sponsors", "owners", "codeowners", "license", "licence", "notice", "changelog", "changes", "history", "package", "composer", "manifest", "lock", "mailmap", "humans", "security", "copying", "readme", "requirements"];

/// Could this file hold data about people?
pub fn worth_it(rel: &str) -> bool {
    let n = basename(rel).to_lowercase();
    DATA.contains(&extension(&n).as_str()) && !PUBLIC.iter().any(|p| n.split(['.', '-', '_']).any(|w| w == *p)) && !["node_modules", "vendor", "bower_components", "site-packages", "locales", "i18n", "translations", "schemas"].iter().any(|d| rel.split('/').any(|p| p == *d))
}

struct Rx { email: Regex, phone: Regex, digits: Regex, ssn: Regex, pan: Regex, iban: Regex, hash: Regex }
fn rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| { let r = |p: &str| Regex::new(p).unwrap(); Rx {
        email: r(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63})*\.[A-Za-z]{2,12}"),
        phone: r(r"\+\d{1,3}[ .\-]?\(?\d{2,5}\)?[ .\-]?\d{2,5}[ .\-]?\d{2,5}(?:[ .\-]?\d{1,4})?"),
        digits: r(r"\d(?:[ \-]?\d){11,18}"),
        ssn: r(r"\b\d{3}-\d{2}-\d{4}\b"),
        pan: r(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b"),
        iban: r(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"),
        hash: r(r"\$2[aby]\$\d\d\$[./A-Za-z0-9]{50,}|\$argon2i?d?\$[^\s'\x22,]{20,}"),
    } })
}

/// Counting needs only a number for each value, so the value itself isn't kept.
type Seen = HashSet<u64>;
fn mark(s: &str) -> u64 { BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default().hash_one(s) }

#[derive(Default)]
pub struct People {
    emails: Seen, made_up: Seen, phones: Seen, cards: Seen, card_like: usize, aadhaar: Seen, twelve: usize, ssn: Seen, pan: Seen, iban: Seen, hashes: Seen,
    says_card: bool, says_aadhaar: bool, says_pan: bool, says_ssn: bool,
    /// Columns of a table that are about a person.
    columns: Vec<&'static str>, rows: usize, first: usize,
}

pub struct Data { pub rule: &'static str, pub name: String, pub what: String, pub severity: &'static str, pub line: usize }

const MADE_UP: &[&str] = &["example", "test", "invalid", "localhost", "fake", "dummy", "sample", "mail", "email", "domain", "company", "acme", "foo", "bar", "yourdomain", "mailinator", "demo"];
const CARDS_FOR_TESTS: &[&str] = &["4242424242424242", "4111111111111111", "4000056655665556", "5555555555554444", "2223003122003222", "5200828282828210", "5105105105105100", "378282246310005", "371449635398431", "6011111111111117", "6011000990139424", "30569309025904", "38520000023237", "3530111333300000", "4012888888881881", "4000000000000002", "5454545454545454", "4444333322221111", "4917610000000000"];

fn luhn(d: &str) -> bool { d.bytes().rev().enumerate().map(|(i, c)| { let n = (c - b'0') as u32; if i % 2 == 1 { if n > 4 { n * 2 - 9 } else { n * 2 } } else { n } }).sum::<u32>() % 10 == 0 }
fn card(d: &str) -> bool {
    let two: u32 = d[..2].parse().unwrap_or(0);
    let known = match d.len() { 15 => two == 34 || two == 37, 16 => d.starts_with('4') || (51..=55).contains(&two) || (22..=27).contains(&two) || matches!(two, 60 | 65 | 81 | 82) || d.starts_with("508"), 13 | 19 => d.starts_with('4'), _ => false };
    known && luhn(d) && !CARDS_FOR_TESTS.contains(&d) && !d.as_bytes().windows(8).any(|w| w.iter().all(|c| *c == w[0]))
}
/// India's identity number ends in a Verhoeff check digit.
fn aadhaar(d: &str) -> bool {
    const P: [u8; 10] = [1, 5, 7, 6, 2, 8, 3, 0, 9, 4];
    let times = |a: u8, b: u8| match (a < 5, b < 5) { (true, true) => (a + b) % 5, (true, false) => 5 + (a + b) % 5, (false, true) => 5 + (a + 5 - b) % 5, _ => (a + 5 - b) % 5 };
    let mut c = 0;
    for (i, x) in d.bytes().rev().enumerate() { let mut n = x - b'0'; for _ in 0..i % 8 { n = P[n as usize]; } c = times(c, n); }
    d.len() == 12 && d.as_bytes()[0] >= b'2' && c == 0
}
fn iban(s: &str) -> bool {
    let s: String = s.chars().filter(|c| *c != ' ').collect();
    if !(15..=34).contains(&s.len()) { return false; }
    format!("{}{}", &s[4..], &s[..4]).chars().try_fold(0u32, |r, c| c.to_digit(36).map(|v| if v > 9 { (r * 100 + v) % 97 } else { (r * 10 + v) % 97 })) == Some(1)
}

const COLUMNS: &[(&str, &[&str])] = &[("name", &["name", "fullname", "firstname", "lastname", "surname", "customername"]), ("email", &["email", "emailaddress", "mail"]), ("phone", &["phone", "mobile", "phonenumber", "mobilenumber", "contactnumber", "telephone"]),
    ("address", &["address", "street", "homeaddress", "streetaddress", "addressline1"]), ("date of birth", &["dob", "birthdate", "dateofbirth", "birthday"]), ("salary", &["salary", "ctc"]), ("diagnosis", &["diagnosis", "bloodgroup", "medicalhistory"]), ("passport", &["passport", "passportnumber"]), ("password", &["password", "passwordhash"])];

impl People {
    pub fn line(&mut self, n: usize, line: &str) {
        let (r, b) = (rx(), line.as_bytes());
        if n == 1 || self.rows == 0 {
            // The first row of a table says what is in it.
            let cells: Vec<String> = line.split([',', ';', '\t', '|']).map(|c| c.chars().filter(|x| x.is_ascii_alphanumeric()).collect::<String>().to_lowercase()).collect();
            if cells.len() > 1 { self.columns = COLUMNS.iter().filter(|(_, w)| cells.iter().any(|c| w.contains(&c.as_str()))).map(|(n, _)| *n).collect(); }
        }
        self.rows += 1;
        // The most digits in a row, where a space or a dash between two of them doesn't count as a break.
        let (mut digits, mut run) = (0, 0);
        for (i, c) in b.iter().enumerate() { if c.is_ascii_digit() { run += 1; digits = digits.max(run); } else if !(matches!(c, b' ' | b'-' | b'(' | b')') && i > 0 && (b[i - 1].is_ascii_digit() || b[i - 1] == b')')) { run = 0; } }
        let low = if digits >= 9 || self.rows == 1 { line.to_lowercase() } else { String::new() };
        self.says_card |= ["card", "cc_num", "ccnumber"].iter().any(|w| low.contains(w));
        self.says_aadhaar |= low.contains("aadha");
        self.says_ssn |= low.contains("ssn") || low.contains("social_sec") || low.contains("social sec");
        self.says_pan |= low.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == "pan" || w == "pancard");
        let before = self.total();
        if b.contains(&b'@') {
            for m in r.email.find_iter(line).take(500) {
                let e = m.as_str().to_lowercase();
                let (who, at) = e.split_once('@').unwrap_or(("", ""));
                let place = at.split('.').rev().nth(1).unwrap_or("");
                if ["png", "jpg", "svg", "webp", "gif"].iter().any(|x| at.ends_with(x)) || ["noreply", "no-reply", "git"].contains(&who) || at.ends_with("noreply.github.com") { continue; }
                if MADE_UP.contains(&place) || ["test", "example", "invalid", "local", "localhost"].iter().any(|t| at.ends_with(&format!(".{t}"))) { self.made_up.insert(mark(&e)); } else { self.emails.insert(mark(&e)); }
            }
        }
        if digits >= 9 {
            if b.contains(&b'+') { for m in r.phone.find_iter(line).take(200) { if m.as_str().bytes().filter(u8::is_ascii_digit).count() >= 10 && !m.as_str().contains("555") { self.phones.insert(mark(m.as_str())); } } }
            for m in r.digits.find_iter(line).take(200) {
                // Part of a longer number, or of a fraction.
                if b.get(m.end()).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'.') || (m.start() > 0 && (b[m.start() - 1].is_ascii_alphanumeric() || matches!(b[m.start() - 1], b'.' | b'-' | b'+'))) { continue; }
                let d: String = m.as_str().chars().filter(char::is_ascii_digit).collect();
                if d.len() >= 13 { self.card_like += 1; if card(&d) { self.cards.insert(mark(&d)); } }
                if d.len() == 12 { self.twelve += 1; if aadhaar(&d) { self.aadhaar.insert(mark(&d)); } }
            }
            if b.contains(&b'-') { for m in r.ssn.find_iter(line) { let d = m.as_str(); if !["000", "666"].contains(&&d[..3]) && !d.starts_with('9') && &d[4..6] != "00" && d != "123-45-6789" && d != "078-05-1120" { self.ssn.insert(mark(d)); } } }
            if b.iter().any(u8::is_ascii_uppercase) { for m in r.iban.find_iter(line) { if iban(m.as_str()) { self.iban.insert(mark(m.as_str())); } } }
        }
        if digits >= 4 && b.iter().filter(|c| c.is_ascii_uppercase()).count() >= 6 { for m in r.pan.find_iter(line) { self.pan.insert(mark(m.as_str())); } }
        if b.contains(&b'$') { for m in r.hash.find_iter(line) { self.hashes.insert(mark(m.as_str())); } }
        if self.first == 0 && self.total() > before { self.first = n; }
    }

    fn total(&self) -> usize { self.emails.len() + self.phones.len() + self.cards.len() + self.aadhaar.len() + self.ssn.len() + self.pan.len() + self.iban.len() }

    /// What this file holds, if it is enough to matter. Nobody can tell a well-made invented person from a real one,
    /// so the words stay careful.
    pub fn sum_up(&self) -> Vec<Data> {
        let mut out = Vec::new();
        let line = self.first.max(1);
        let sure = |n: usize, like: usize, said: bool| n >= 2 && (said || (n >= 5 && n * 10 >= like * 6));
        let mut add = |rule, name: String, what: String, severity| out.push(Data { rule, name, what, severity, line });
        if sure(self.cards.len(), self.card_like, self.says_card) { add("DATA-CARDS", "Card numbers".into(), format!("{} card numbers", self.cards.len()), "critical"); }
        let mut ids = Vec::new();
        if sure(self.aadhaar.len(), self.twelve, self.says_aadhaar) { ids.push(format!("{} Aadhaar numbers", self.aadhaar.len())); }
        if self.pan.len() >= if self.says_pan { 2 } else { 8 } { ids.push(format!("{} PAN numbers", self.pan.len())); }
        if self.ssn.len() >= if self.says_ssn { 2 } else { 8 } { ids.push(format!("{} social security numbers", self.ssn.len())); }
        if self.iban.len() >= 3 { ids.push(format!("{} bank account numbers", self.iban.len())); }
        if !ids.is_empty() { add("DATA-IDS", "Identity or bank numbers".into(), ids.join(", "), "critical"); }
        let about = self.emails.len().max(self.phones.len());
        // Mostly invented addresses means the whole list is invented.
        let invented = self.made_up.len() > self.emails.len();
        let private = self.columns.iter().filter(|c| !["name"].contains(c)).count();
        let table = self.columns.contains(&"name") && private >= 1 && self.rows > 10;
        if !invented && (about >= 10 || (table && (private >= 2 || about >= 5))) {
            let mut what = Vec::new();
            for (n, w) in [(self.emails.len(), "email addresses"), (self.phones.len(), "phone numbers"), (self.hashes.len(), "password hashes")] { if n > 1 { what.push(format!("{n} {w}")); } }
            if table { what.push(format!("columns: {}", self.columns.join(", "))); }
            let n = if about >= 5 { about } else { self.rows - 1 };
            add("DATA-PEOPLE", format!("Personal data of about {n} people"), what.join(", "), "high");
        }
        out
    }
}

pub fn what_to_do(rule: &str) -> &'static str {
    match rule {
        "DATA-CARDS" => "Take the file out of the project and out of its history, and delete what you don't need: card numbers should only ever be with your payment provider. If they are real, tell your payment provider.",
        "DATA-IDS" => "Take the file out of the project and out of its history, and keep it somewhere private. If these are real people, check whether the law where you are asks you to report it.",
        "DATA-OLD-FILE" => "Anyone can still download it from an older version. Take it out of the history, and replace any password or key that was in it.",
        _ => "Take the file out of the project and out of its history, and keep it somewhere private. If these are real people, check whether the law where you are asks you to report it. If they are invented, mark it as not a problem.",
    }
}

/// A file nobody can read as text, whose name says it holds data or keys.
pub fn old_file(rel: &str) -> Option<&'static str> {
    let n = basename(rel).to_lowercase();
    Some(match extension(&n).as_str() { ".db" | ".sqlite" | ".sqlite3" | ".mdb" if n != "thumbs.db" => "Database file", ".p12" | ".pfx" | ".jks" | ".keystore" | ".ppk" => "Key file", ".zip" | ".tar" | ".gz" | ".rar" | ".7z" if ["backup", "export", "dump", "database"].iter().any(|w| n.contains(w)) => "Backup", _ => return None })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn read(text: &str) -> Vec<(&'static str, String)> { let mut p = People::default(); for (i, l) in text.lines().enumerate() { p.line(i + 1, l); } p.sum_up().into_iter().map(|d| (d.rule, d.what)).collect() }

    #[test]
    fn check_digits_are_right() {
        assert!(luhn("4539578763621486") && !luhn("4539578763621487"));
        assert!(iban("GB82 WEST 1234 5698 7654 32") && !iban("GB83 WEST 1234 5698 7654 32"));
        assert!(aadhaar("234123412346") && !aadhaar("234123412347"));
        assert!(!card("4242424242424242"));
    }

    #[test]
    fn people_are_counted_and_never_repeated() {
        let list: String = (0..30).map(|i| format!("{i},Person {i},someone{i}@gmail.com\n")).collect();
        assert_eq!(read(&format!("id,name,email\n{list}")), [("DATA-PEOPLE", "30 email addresses, columns: name, email".to_string())]);
        assert!(read(&format!("id,name,email\n{}", list.replace("gmail.com", "example.com"))).is_empty());
        assert!(read("write to hello@acme.io or sales@acme.io\n").is_empty());
        let numbers: String = (0..200u64).map(|i| format!("{},{}\n", 1_700_000_000 + i, 4_000_000_000_000_000 + i * 7_919_993_331)).collect();
        assert!(read(&format!("time,value\n{numbers}")).is_empty(), "measurements are not cards");
        assert!(worth_it("data/users.json") && !worth_it("AUTHORS") && !worth_it("package.json") && !worth_it("src/users.ts") && !worth_it("CONTRIBUTORS.txt"));
    }
}
