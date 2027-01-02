//! Helper Bot: find security problems in a project and harden it by adding files only.
pub mod accuracy;
#[cfg(feature = "host")]
pub mod app;
pub mod assistant;
pub mod doors;
pub mod coverage;
pub mod engine;
pub mod fixers;
pub mod graph;
pub mod guard;
pub mod guess;
pub mod harden;
pub mod live;
pub mod headers;
pub mod hidden;
pub mod infra;
pub mod malware;
pub mod model;
pub mod people;
pub mod profile;
pub mod pysql;
pub mod rules;
pub mod trace;
pub mod unpack;
pub mod trial;
pub mod scan;
pub mod scope;
#[cfg(feature = "host")]
pub mod gate;
#[cfg(feature = "host")]
pub mod github;
pub mod ground;
pub mod secrets;
pub mod sri;
pub mod speed;
pub mod stack;
pub mod verdict;
pub mod verify;
#[cfg(feature = "host")]
pub mod store;
pub mod threats;
pub mod util;
#[cfg(feature = "host")]
pub mod web;

use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64 }

/// Seconds since 1970.
pub fn today_seconds() -> i64 { now() }

/// The date as many days from now, as "YYYY-MM-DD" (UTC).
pub fn day(ahead: i64) -> String { date(now().div_euclid(86400) + ahead) }

/// Current UTC timestamp as "YYYY-MM-DD HH:MM", with no external date crate.
pub fn nowstamp() -> String {
    let secs = now();
    let rem = secs.rem_euclid(86400);
    format!("{} {:02}:{:02}", date(secs.div_euclid(86400)), rem / 3600, (rem % 3600) / 60)
}

fn date(days: i64) -> String {
    // civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}
