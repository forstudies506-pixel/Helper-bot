//! Looks inside files that are not text themselves: zips, spreadsheets, documents and SQLite databases.
//! They come from strangers, so nothing is written to disk and everything has a limit.
use crate::util::extension;
use std::io::{Cursor, Read};

const ZIPS: &[&str] = &[".zip", ".xlsx", ".docx", ".ods", ".odt", ".pptx"];
const GZIPS: &[&str] = &[".gz", ".tgz", ".tar"];
pub const MOST: u64 = 40 << 20;

/// By its name, a file to look inside.
pub fn might(rel: &str) -> bool { let e = extension(&rel.to_lowercase()); ZIPS.contains(&e.as_str()) || GZIPS.contains(&e.as_str()) || matches!(e.as_str(), ".db" | ".sqlite" | ".sqlite3" | ".db3") }

fn is_tar(b: &[u8]) -> bool { b.get(257..262) == Some(b"ustar") }

pub fn can(rel: &str, head: &[u8]) -> bool { (GZIPS.contains(&extension(rel).as_str()) && (head.starts_with(&[0x1f, 0x8b]) || is_tar(head))) || head.starts_with(b"SQLite format 3\0") || (ZIPS.contains(&extension(rel).as_str()) && head.starts_with(b"PK")) }

/// The texts inside, each with the name it has in there.
pub fn texts(rel: &str, bytes: &[u8]) -> Vec<(String, String)> {
    if bytes.starts_with(b"SQLite format 3\0") { return vec![(String::new(), strings(bytes))]; }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut b = Vec::new();
        // A few kilobytes can unpack to gigabytes, so it stops at the limit and looks at what came out until then.
        let _ = flate2::read::MultiGzDecoder::new(bytes).take(MOST).read_to_end(&mut b);
        if is_tar(&b) { return tar(&b); }
        let base = crate::util::basename(rel);
        return readable(base.strip_suffix(".gz").unwrap_or(base).to_string(), &b).into_iter().collect();
    }
    if is_tar(bytes) { return tar(bytes); }
    let Ok(mut z) = zip::ZipArchive::new(Cursor::new(bytes)) else { return vec![] };
    let office = extension(rel) != ".zip";
    let (mut out, mut left) = (Vec::new(), MOST);
    for i in 0..z.len().min(3000) {
        let Ok(f) = z.by_index(i) else { continue };
        let Ok(name) = f.name().map(|n| n.replace('\\', "/")) else { continue };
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

fn readable(name: String, b: &[u8]) -> Option<(String, String)> {
    if b.starts_with(b"SQLite format 3\0") { return Some((name, strings(b))); }
    (!b[..b.len().min(8192)].contains(&0)).then(|| (name, String::from_utf8_lossy(b).into_owned()))
}

/// The files in a tar: a page of 512 bytes with name and size, then the file, filled up to the next page.
fn tar(b: &[u8]) -> Vec<(String, String)> {
    let (mut out, mut at) = (Vec::new(), 0);
    let text = |f: &[u8]| String::from_utf8_lossy(f.split(|c| *c == 0).next().unwrap_or(&[])).into_owned();
    while let Some(h) = b.get(at..at + 512).filter(|h| &h[257..262] == b"ustar") {
        let Ok(size) = usize::from_str_radix(text(&h[124..136]).trim(), 8) else { break };
        let (folder, name) = (text(&h[345..500]), text(&h[..100]));
        let name = if folder.is_empty() || &h[257..265] == b"ustar  \0" { name } else { format!("{folder}/{name}") };
        let end = (at + 512).saturating_add(size).min(b.len());
        if matches!(h[156], b'0' | 0) && !name.split('/').any(|p| p == "node_modules" || p == ".git") && size <= 8 << 20 { out.extend(readable(name, &b[at + 512..end])); }
        if out.len() >= 3000 { break; }
        at = match (at + 512).checked_add(size.div_ceil(512).saturating_mul(512)) { Some(n) => n, None => break };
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
