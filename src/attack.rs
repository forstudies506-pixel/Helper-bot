//! Attack simulator: sends what attackers and malware really send to a RUNNING copy of your app, then
//! checks whether the server crashed, errored, slowed down, leaked information or ran the payload.
//!
//! Only for servers you own. By default it refuses any host that is not localhost.
//! Phases (the server is health-checked after each one; a dead server = CRASH):
//!   1. payloads  - injection, XSS, command, template, traversal, oversized and malformed values, plus
//!                  the harmless EICAR antivirus test string
//!   2. malformed - broken HTTP: garbage request lines, huge headers, lying Content-Length, bad JSON
//!   3. flood     - many requests at once (denial of service)
//!   4. slowloris - many half-open connections that never finish (thread exhaustion)

use crate::finding::*;
use crate::{scan, threats};
use anyhow::{bail, Result};
use fancy_regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// The EICAR file is a standard, harmless string that antivirus products detect on purpose.
pub const EICAR: &str = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

fn payloads() -> Vec<(&'static str, String)> {
    let mut p: Vec<(&str, String)> = [
        ("sql", "' OR '1'='1' -- "), ("sql", "1; DROP TABLE users; --"), ("sql", "1 UNION SELECT NULL,version()--"),
        ("xss", "<script>alert('sk1')</script>"), ("xss", "<script>alert(1)</script>"), ("xss", "<svg onload=alert(1)>"),
        ("xss", "\"><img src=x onerror=alert('sk1')>"), ("cmd", "; cat /etc/passwd"), ("cmd", "| id"), ("cmd", "$(id)"),
        ("cmd", "`id`"), ("template", "{{'sk7x'*3}}"), ("template", "${'sk7x'.repeat(3)}"), ("template", "<%= 'sk7x'*3 %>"),
        ("template", "#{'sk7x'*3}"), ("traversal", "../../../../../../etc/passwd"),
        ("traversal", "..%2f..%2f..%2f..%2fetc%2fpasswd"), ("traversal", "....//....//....//etc/passwd"),
        ("nullbyte", "abc%00.txt"), ("format", "%s%s%s%s%n%n"), ("number", "-1"),
        ("number", "99999999999999999999999999"), ("number", "1e309"), ("number", "NaN"),
    ].into_iter().map(|(k, v)| (k, v.to_string())).collect();
    p.push(("unicode", format!("\u{202e}\u{0000}\u{1F600}{}", "\u{0301}".repeat(50))));
    p.push(("oversize", "A".repeat(8000)));
    p.push(("eicar", EICAR.into()));
    p.push(("proto", "__proto__".into()));
    p.push(("ldap", "*)(uid=*))(|(uid=*".into()));
    p
}

fn json_bodies() -> Vec<(&'static str, String)> {
    let wide = format!("{{{}}}", (0..20000).map(|i| format!("\"k{i}\": {i}")).collect::<Vec<_>>().join(", "));
    vec![
        ("eicar-json", serde_json::json!({"file": EICAR, "name": "eicar.com"}).to_string()),
        ("proto-pollution", r#"{"__proto__": {"isAdmin": true},