//! Every place the finder reports, as JSON lines without values: `found_rows <folder>`. For measuring against labelled projects.
fn main() {
    let root = std::env::args().nth(1).expect("a folder");
    for r in helperbot::secrets::found_rows(&root) { println!("{}", serde_json::to_string(&r).unwrap()); }
}
