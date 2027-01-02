//! Writes the candidates of guess.rs for training, as numbers: never a value. `guess_rows <folder> <file>`
//! One record: file id, line, start, end (u32), fingerprint (u64), what the rules say (u32), then the numbers (f32).
use sha2::{Digest, Sha256};
use std::io::Write;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mut out = std::io::BufWriter::new(std::fs::File::create(&a[2]).unwrap());
    helperbot::secrets::guess_rows(&a[1], |file, line, start, end, print, said, x| {
        let id = u32::from_be_bytes(Sha256::digest(file.as_bytes())[..4].try_into().unwrap());
        for v in [id, line as u32, start as u32, end as u32] { out.write_all(&v.to_le_bytes()).unwrap(); }
        out.write_all(&print.to_le_bytes()).unwrap();
        out.write_all(&(said as u32).to_le_bytes()).unwrap();
        for v in x { out.write_all(&v.to_le_bytes()).unwrap(); }
    });
}
