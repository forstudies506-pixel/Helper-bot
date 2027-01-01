//! Looks inside files that are not text themselves: zips, spreadsheets, documents and SQLite databases.
//! They come from strangers, so nothing is written to disk and everything has a limit.
use crate::util::extension;
use std::io::{Cursor, Read};

const ZIPS: &[&str] = &[".zip", ".xlsx", ".docx", ".ods", ".odt", ".pptx"];
pub const MOST: u64 = 40 << 20;

/// By its name, a file to look inside.
pub fn might(rel: &str) -> bool { let e = extension(&rel.to_lowercase()); ZIPS.contains(&e.as_str()) || matches!(e.as_str(), ".db" | ".sqlite" | ".sqlite3" | ".db3") }

pub fn can(rel: &str, head: &[u8]) -> bool { head.starts_with(b"SQLite format 3\0") || (ZIPS.contains(&extension(rel).as_str()) && head.starts_with(b"PK")) }

/// The texts inside, each with the name it has in there.
pub fn texts(rel: &str, bytes: &[u8]) -> Vec<(String, String)> {
    if bytes.starts_with(b"SQLite format 3\0") { return vec![(String::new(), strings(bytes))]; }
    let Ok(mut z) = zip::ZipArchive::new(Cursor::new(bytes)) else { return vec![] };
    let office = extension(rel) != ".zip";
    let (mut out, mut left) = (Vec::new(), MOST);
    for i in 0..z.len().min(3000) {
        let Ok(f) = z.by_index(i) else { continue };
        let name = f.name().replace('\\', "/");
        if f.is_dir() || name.split('/').any(|p| p == "node_modules" || p == ".git") || (office && !name.ends_with(".xml")) { continue; }
        let mut b = Vec::new();
        if f.take(left.min(8 << 20) + 1).read_to_end(&mut b).is_err() || b.len() as u64 > left.min(8 << 20) { continue; }
        left -= b.len() as u64;
        if b.starts_with(b"SQLite format 3\0") { out.push((name, strings(&b))); continue; }
        if b[..b.len().min(8192)].contains(&0) { continue; }
        let t = String::from_utf8_lossy(&b).into_owned();
        // A spreadsheet keeps everything on one line.
        out.push((if office { String::new() } else { name }, if office { t.replace("</t>", "</t>\n").replace("</row>", "</row>\n") } else { t }));
        if left == 0 { break; }
    }
    out
}

/// Every readable piece of a database file, one per line.
fn strings(b: &[u8]) -> String {
    let (mut out, mut run) = (String::new(), 0);
    for (i, c) in b.iter().chain([&0]).enumerate() {
        if (32..127).contains(c) || *c >= 0xc2 { continue; }
        if *c >= 0x80 && i > run { continue; }
        if i - run >= 6 { out.push_str(&String::from_utf8_lossy(&b[run..i])); out.push('\n'); }
        run = i + 1;
    }
    out
}
