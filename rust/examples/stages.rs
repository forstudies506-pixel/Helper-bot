//! One whole run over a folder, as JSON: to compare the engine here with the one built for browsers.
use helperbot::{engine, profile::Archetype, secrets, stack::Host};
use serde_json::json;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (from, base) = (std::path::PathBuf::from(&a[1]), std::path::PathBuf::from(&a[2]));
    let name = from.file_name().unwrap().to_string_lossy().into_owned();
    let src = base.join("src").join(&name);
    for e in walkdir::WalkDir::new(&from).into_iter().filter_entry(|e| e.file_name() != ".git").flatten().filter(|e| e.file_type().is_file()) {
        let to = src.join(e.path().strip_prefix(&from).unwrap());
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(e.path(), to).unwrap();
    }
    let start = std::time::Instant::now();
    let mut p = engine::Project { display: name.clone(), url: format!("https://github.com/a/{name}"), branch: "main".into(), sha: "abc".into(), name, base, src, ..Default::default() };
    let mut leaks = secrets::Leaks::default();
    secrets::scan_files(&p.src.to_string_lossy(), false, &mut leaks);
    p.today = Some(leaks.clone().finish());
    p.history.branches = 1; p.history.complete = true;
    p.leaks = leaks.finish(); eprintln!("leaks {:.2}", start.elapsed().as_secs_f64());
    let det = engine::recognise(&p);
    let host = det["host"].as_str().and_then(Host::from_slug);
    let k = engine::repair(&p, Archetype::from_slug(det["detected"].as_str().unwrap()).unwrap(), host, &|s| eprintln!("{s} {:.2}", start.elapsed().as_secs_f64()), &|_, _| {}).unwrap();
    eprintln!("pack {:.2}", start.elapsed().as_secs_f64()); let done = engine::pack(&p, &k, None).unwrap();
    eprintln!("{:.1}s", start.elapsed().as_secs_f64());
    println!("{}", json!({"det": det["detected"], "host": det["host"], "res": done.summary, "changes": engine::changes(&k)}));
}
