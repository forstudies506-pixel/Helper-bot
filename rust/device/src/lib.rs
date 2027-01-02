//! Helper Bot in the browser. Built from the very same source files as the server, so both mask,
//! answer and check in exactly the same way. JSON in, JSON out; no network, no storage.
#![allow(dead_code, unused_imports)]
#[path = "../../src/assistant.rs"] mod assistant;
#[path = "../../src/ground.rs"] mod ground;
#[path = "../../src/guess.rs"] mod guess;
#[path = "../../src/hidden.rs"] mod hidden;
#[path = "../../src/people.rs"] mod people;
#[path = "../../src/scope.rs"] mod scope;
#[path = "../../src/model.rs"] mod model;
#[path = "../../src/secrets.rs"] mod secrets;
#[path = "../../src/util.rs"] mod util;
#[path = "../../src/verdict.rs"] mod verdict;
/// A browser is never handed a packed file, so the code that opens them stays out.
mod unpack {
    pub const MOST: u64 = 0;
    pub fn might(_: &str) -> bool { false }
    pub fn can(_: &str, _: &[u8]) -> bool { false }
    pub fn texts(_: &str, _: &[u8]) -> Vec<(String, String)> { vec![] }
}
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

/// # Safety
/// `ptr` and `len` must come from `alloc` or from a reply of `call`.
#[no_mangle]
pub unsafe extern "C" fn free(ptr: *mut u8, len: usize) {
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
}

/// Takes ownership of the input. Returns length in the high 32 bits and address in the low 32.
///
/// # Safety
/// `ptr` and `len` must come from `alloc`.
#[no_mangle]
pub unsafe extern "C" fn call(ptr: *mut u8, len: usize) -> u64 {
    let input = Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len));
    let out = serde_json::to_vec(&run(&serde_json::from_slice(&input).unwrap_or(Value::Null))).unwrap_or_default().into_boxed_slice();
    let n = out.len() as u64;
    (n << 32) | (Box::into_raw(out) as *mut u8 as usize as u64)
}

fn run(v: &Value) -> Value {
    let (result, asked) = (&v["result"], v["question"].as_str().unwrap_or("").trim());
    let history = v["history"].as_array().cloned().unwrap_or_default();
    let question = secrets::redact(&asked.chars().take(2000).collect::<String>());
    let topic = ground::pick(result, &question, &history);
    match v["op"].as_str() {
        Some("prepare") => json!({
            "question": question, "masked": question != asked, "text": assistant::from_scan(result, &question, &history),
            "messages": topic.as_ref().filter(|_| ground::may_explain(&question)).map(|t| ground::messages(t, &question)),
        }),
        Some("check") => {
            let reply = v["reply"].as_str().unwrap_or("");
            json!({"bad": topic.map(|t| ground::check(&t, &question, reply)).unwrap_or_else(|| vec!["no topic".into()]), "text": secrets::redact(reply.trim())})
        }
        _ => Value::Null,
    }
}

#[no_mangle]
pub extern "C" fn sha_new() -> *mut Sha256 { Box::into_raw(Box::new(Sha256::new())) }

/// # Safety
/// `h` must come from `sha_new`; `ptr` and `len` from `alloc`.
#[no_mangle]
pub unsafe extern "C" fn sha_add(h: *mut Sha256, ptr: *const u8, len: usize) { (*h).update(std::slice::from_raw_parts(ptr, len)); }

/// Writes 32 bytes to `out` and frees the hasher.
///
/// # Safety
/// `h` must come from `sha_new`; `out` must have room for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn sha_end(h: *mut Sha256, out: *mut u8) { std::slice::from_raw_parts_mut(out, 32).copy_from_slice(&Box::from_raw(h).finalize()); }
