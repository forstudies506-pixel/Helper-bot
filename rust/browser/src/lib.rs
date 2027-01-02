//! The engine inside a browser. The page's worker (web/static/engine.js) puts the project's files into a small file
//! system in its own memory, and calls one step after another. Questions and answers go through two files in there,
//! `/w/ask.json` and `/w/answer.json`. Nothing here can reach the network; the worker fetches what is needed.
use helperbot::engine::{self, Kept, Project};
use helperbot::{live, profile::Archetype, secrets, stack::Host, sri};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::path::PathBuf;

#[link(wasm_import_module = "page")]
extern "C" {
    /// Something to show while the work goes on: a step's name, then what it found.
    fn show(ptr: *const u8, len: usize);
    /// Fetches a public library file into `/w/fetched`. 1 if it is there.
    fn fetch(ptr: *const u8, len: usize) -> i32;
}

fn tell(what: &str, v: Value) { let s = json!([what, v]).to_string(); unsafe { show(s.as_ptr(), s.len()) } }

fn get(url: &str) -> Option<Vec<u8>> { if unsafe { fetch(url.as_ptr(), url.len()) } == 1 { std::fs::read("/w/fetched").ok() } else { None } }

#[derive(Default)]
struct State { p: Project, leaks: secrets::Leaks, log: secrets::Log, kept: Option<Kept> }
thread_local! { static NOW: RefCell<State> = RefCell::default(); }

fn ask() -> Value { std::fs::read("/w/ask.json").ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null) }
fn answer(v: Value) -> i32 { std::fs::write("/w/answer.json", v.to_string()).map_or(1, |_| 0) }
fn word(v: &Value, k: &str) -> String { v[k].as_str().unwrap_or("").to_string() }

/// One step. 0 if it went well; otherwise the answer says what went wrong.
#[no_mangle]
pub extern "C" fn step(which: i32) -> i32 {
    let said = NOW.with(|s| run(which, &mut s.borrow_mut()));
    match said { Ok(v) => answer(v), Err(e) => { answer(json!({"error": e})); 2 } }
}

fn run(which: i32, s: &mut State) -> Result<Value, String> {
    let q = ask();
    match which {
        // The files are in place: look at them.
        1 => {
            let _ = sri::FETCH.set(get);
            let base = PathBuf::from("/w");
            let name = word(&q, "name");
            s.p = Project { src: base.join("src").join(&name), base, display: word(&q, "display"), url: word(&q, "url"), branch: word(&q, "branch"), sha: word(&q, "sha"), name, ..Default::default() };
            let page = engine::own_page(&s.p);
            Ok(json!({"page": page.is_some(), "clone": live::fetched(&s.p.src, page.is_some())}))
        }
        // Read every file for keys and personal data.
        8 => { secrets::scan_files(&s.p.src.to_string_lossy(), false, &mut s.leaks); s.p.today = Some(s.leaks.clone().finish()); Ok(Value::Null) }
        // A piece of the history, in the words of `git log -p`, with the branches of commits that only live on another one.
        2 => {
            for (c, b) in q["branches"].as_object().into_iter().flatten() { secrets::on_branch(&mut s.leaks, c, b.as_str().unwrap_or("")); }
            let text = std::fs::read("/w/log").unwrap_or_default();
            for l in String::from_utf8_lossy(&text).split('\n') { s.log.read(&mut s.leaks, l.trim_end_matches('\r')); }
            Ok(json!({"closed": std::mem::take(&mut s.log.closed)}))
        }
        // A packed file from an older version.
        3 => {
            let bytes = std::fs::read("/w/old").ok().filter(|_| q["had"] == true);
            secrets::old_packed(&mut s.leaks, &word(&q, "file"), bytes.as_deref(), (&word(&q, "sha"), &word(&q, "date")));
            Ok(Value::Null)
        }
        // No more history: say what leaked, and what kind of project this is.
        4 => {
            let (mut log, mut leaks) = (std::mem::take(&mut s.log), std::mem::take(&mut s.leaks));
            log.end_file(&mut leaks);
            s.p.history = serde_json::from_value(q["history"].clone()).unwrap_or_default();
            s.p.history.commits = log.commits;
            s.p.leaks = leaks.finish();
            tell("leaks", live::leaks(&s.p.src, &s.p.leaks, s.p.history.commits));
            // With this, a new engine can go on from here. It holds no key, only masked ones.
            Ok(json!({"detection": engine::recognise(&s.p), "kept": {"project": {"name": s.p.name, "display": s.p.display, "url": s.p.url, "branch": s.p.branch, "sha": s.p.sha}, "leaks": s.p.leaks, "today": s.p.today, "history": s.p.history}}))
        }
        // Go on from what an earlier engine found out.
        7 => {
            let _ = sri::FETCH.set(get);
            let (p, base) = (&q["project"], PathBuf::from("/w"));
            let name = word(p, "name");
            s.p = Project { src: base.join("src").join(&name), base, display: word(p, "display"), url: word(p, "url"), branch: word(p, "branch"), sha: word(p, "sha"), name,
                leaks: secrets::reread(&q["leaks"]), today: q["today"].is_array().then(|| secrets::reread(&q["today"])), history: serde_json::from_value(q["history"].clone()).unwrap_or_default(), ..Default::default() };
            Ok(Value::Null)
        }
        5 => {
            let kind = Archetype::from_slug(&word(&q, "profile")).ok_or("unknown project type")?;
            s.kept = Some(engine::repair(&s.p, kind, q["host"].as_str().and_then(Host::from_slug), &|step| tell("stage", json!(step)), &|step, v| tell(step, v))?);
            Ok(Value::Null)
        }
        6 => {
            let k = s.kept.as_ref().ok_or("nothing was repaired yet")?;
            let done = engine::pack(&s.p, k, None)?;
            Ok(json!({"result": done.summary, "zip": done.zip, "name": done.zip_name, "applied": done.applied, "changes": engine::changes(k)}))
        }
        _ => Err("no such step".into()),
    }
}

/// Rust's own library asks the C library for this one, and the small one for browsers doesn't have it. Nothing calls it.
#[no_mangle]
pub extern "C" fn realpath(_: *const u8, _: *mut u8) -> *mut u8 { std::ptr::null_mut() }
