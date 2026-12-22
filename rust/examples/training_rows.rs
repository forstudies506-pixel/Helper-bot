//! Writes one JSON line per candidate credential: position and numbers, never the value.
//!   training_rows <folder>                what the scanner finds
//!   training_rows <folder> <places.json>  given places instead: [[file, line, start, end], ...]
use helperbot::secrets::{training_rows, training_rows_at};
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let rows = match a.get(1) {
        Some(p) => training_rows_at(&a[0], &serde_json::from_str::<Vec<(String, usize, usize, usize)>>(&std::fs::read_to_string(p).unwrap()).unwrap()),
        None => training_rows(&a[0]),
    };
    for r in rows { println!("{}", serde_json::to_string(&r).unwrap()); }
}
