//! What stands in front of every address of the website: who is asking, how often, and how much at once.
//! The limits on connections, slow visitors and oversized requests are one layer below, in vendor/tiny_http (`limits`).
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};
use tiny_http::Request;

const MINUTE: Duration = Duration::from_secs(60);
/// Visitors remembered at the same time. It takes about 4 MB, and a flood of made-up addresses can't make it more.
const REMEMBERED: usize = 40_000;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind { /** Pages and files. */ Look, /** Questions about a scan. */ Ask, /** Anything that starts or changes something. */ Change }

/// Per visitor and minute. Opening the page takes about 20, and watching a scan about 120 questions. A school or an
/// office can share one address, so there is room for a class.
fn most(k: Kind) -> u32 { match k { Kind::Look => 1500, Kind::Ask => 900, Kind::Change => 120 } }

struct Seen { since: Instant, n: [u32; 3] }
#[derive(Default)]
pub struct Gate { seen: Mutex<HashMap<IpAddr, Seen>> }

impl Gate {
    /// Seconds to wait, if this visitor has asked too often.
    pub fn stop(&self, who: IpAddr, k: Kind) -> Option<u64> { self.stop_at(who, k, Instant::now()) }

    fn stop_at(&self, who: IpAddr, k: Kind, now: Instant) -> Option<u64> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() >= REMEMBERED && !seen.contains_key(&who) {
            seen.retain(|_, s| now.duration_since(s.since) < MINUTE);
            // Still full: nobody is turned away for that, they are just not counted until there is room.
            if seen.len() >= REMEMBERED { return None; }
        }
        let s = seen.entry(who).or_insert(Seen { since: now, n: [0; 3] });
        if now.duration_since(s.since) >= MINUTE { *s = Seen { since: now, n: [0; 3] }; }
        let n = &mut s.n[k as usize];
        *n = n.saturating_add(1);
        (*n > most(k)).then(|| (MINUTE - now.duration_since(s.since)).as_secs() + 1)
    }

    pub fn forget(&self) { let now = Instant::now(); let mut s = self.seen.lock().unwrap_or_else(|e| e.into_inner()); s.retain(|_, s| now.duration_since(s.since) < MINUTE); s.shrink_to(1024); }
}

/// Is Cloudflare in front of this server? It always is at Render.
pub fn cloudflare() -> bool { std::env::var("RENDER").is_ok() || std::env::var("HELPERBOT_CLOUDFLARE").is_ok() }

/// Who is asking. Behind a host's own servers the address comes in a header, and anyone can write headers, so one is only
/// believed if the connection itself comes from inside such a network, and only the one that this host fills in.
pub fn who(req: &Request) -> IpAddr {
    let header = |n: &'static str| req.headers().iter().find(|h| h.field.equiv(n)).map(|h| h.value.as_str().to_string());
    let peer = req.remote_addr().map(|a| a.ip()).unwrap_or(IpAddr::from([0, 0, 0, 0]));
    address(peer, cloudflare(), header("CF-Connecting-IP"), header("X-Forwarded-For"))
}

fn address(peer: IpAddr, cloudflare: bool, cf: Option<String>, forwarded: Option<String>) -> IpAddr {
    let inside = match peer { IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local() || (a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64), IpAddr::V6(a) => a.is_loopback() || a.segments()[0] & 0xfe00 == 0xfc00 || a.to_ipv4_mapped().is_some_and(|a| a.is_private() || a.is_loopback()) };
    let told = if !inside { None } else if cloudflare {
        // Should it ever be missing, the first of the others: easy to make up, but then only whoever does that gets past the
        // limit, and nobody else is locked out.
        cf.or(forwarded.and_then(|l| l.split(',').next().map(String::from)))
    } else { forwarded.and_then(|l| l.rsplit(',').next().map(String::from)) };
    let ip = told.and_then(|t| t.trim().parse().ok()).unwrap_or(peer);
    // One household gets 18 quintillion IPv6 addresses, so the first half of the address is who they are.
    match ip { IpAddr::V6(a) => match a.to_ipv4_mapped() { Some(v4) => v4.into(), None => { let s = a.segments(); IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0]) } }, v4 => v4 }
}

/// What a visitor sends, up to `most` bytes, and without waiting for someone who never finishes.
pub fn read(req: &mut Request, most: usize) -> String {
    let (mut all, mut part, end) = (Vec::new(), [0; 8192], Instant::now() + Duration::from_secs(15));
    let from = req.as_reader();
    while all.len() <= most && Instant::now() < end { match from.read(&mut part) { Ok(0) | Err(_) => break, Ok(n) => all.extend_from_slice(&part[..n]) } }
    all.truncate(most);
    String::from_utf8_lossy(&all).into_owned()
}

/// Places to work in: so many scans at once, and the next ones wait their turn. Each needs memory, and a small server
/// that does twenty at a time finishes none of them.
pub struct Places { free: Mutex<usize>, freed: Condvar }
pub struct Place<'a>(&'a Places);
impl Places {
    pub const fn new() -> Places { Places { free: Mutex::new(usize::MAX), freed: Condvar::new() } }
    pub fn take(&self, all: usize) -> Place<'_> {
        let mut n = self.free.lock().unwrap_or_else(|e| e.into_inner());
        if *n == usize::MAX { *n = all.max(1); }
        while *n == 0 { n = self.freed.wait(n).unwrap_or_else(|e| e.into_inner()); }
        *n -= 1;
        Place(self)
    }
}
impl Drop for Place<'_> { fn drop(&mut self) { *self.0.free.lock().unwrap_or_else(|e| e.into_inner()) += 1; self.0.freed.notify_one(); } }

#[cfg(test)]
mod tests {
    use super::*;
    fn ip(s: &str) -> IpAddr { s.parse().unwrap() }

    #[test]
    fn a_greedy_visitor_waits_and_the_others_dont() {
        let (g, t) = (Gate::default(), Instant::now());
        for _ in 0..most(Kind::Change) { assert!(g.stop_at(ip("1.1.1.1"), Kind::Change, t).is_none()); }
        assert!((1..=61).contains(&g.stop_at(ip("1.1.1.1"), Kind::Change, t).unwrap()));
        assert!(g.stop_at(ip("1.1.1.1"), Kind::Look, t).is_none() && g.stop_at(ip("2.2.2.2"), Kind::Change, t).is_none());
        assert!(g.stop_at(ip("1.1.1.1"), Kind::Change, t + MINUTE).is_none(), "after a minute it starts again");
    }

    #[test]
    fn made_up_addresses_dont_fill_the_memory() {
        let (g, t) = (Gate::default(), Instant::now());
        for i in 0..REMEMBERED as u32 + 5000 { assert!(g.stop_at(IpAddr::from(i.to_be_bytes()), Kind::Look, t).is_none()); }
        assert_eq!(g.seen.lock().unwrap().len(), REMEMBERED);
        g.stop_at(ip("9.9.9.9"), Kind::Look, t + MINUTE);
        assert_eq!(g.seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn nobody_can_pretend_to_be_someone_else() {
        let s = |t: &str| Some(t.to_string());
        assert_eq!(address(ip("10.1.2.3"), true, s("7.7.7.7"), s("6.6.6.6")), ip("7.7.7.7"));
        assert_eq!(address(ip("10.1.2.3"), true, None, s("6.6.6.6, 5.5.5.5")), ip("6.6.6.6"));
        // Without Cloudflare its header is just something the visitor wrote, and only the last entry was added by the host.
        assert_eq!(address(ip("10.1.2.3"), false, s("7.7.7.7"), s("6.6.6.6, 5.5.5.5")), ip("5.5.5.5"));
        // Straight from the internet: no header counts.
        assert_eq!(address(ip("8.8.8.8"), true, s("7.7.7.7"), s("6.6.6.6")), ip("8.8.8.8"));
        assert_eq!(address(ip("127.0.0.1"), true, s("nonsense"), None), ip("127.0.0.1"));
        assert_eq!(address(ip("10.0.0.1"), true, s("2001:db8:1:2:3:4:5:6"), None), address(ip("10.0.0.1"), true, s("2001:db8:1:2:ffff::1"), None));
    }

    #[test]
    fn only_so_many_work_at_once() {
        static P: Places = Places::new();
        static NOW: Mutex<(usize, usize)> = Mutex::new((0, 0));
        let all: Vec<_> = (0..12).map(|_| std::thread::spawn(|| { let _p = P.take(3); { let mut n = NOW.lock().unwrap(); n.0 += 1; n.1 = n.1.max(n.0); } std::thread::sleep(Duration::from_millis(15)); NOW.lock().unwrap().0 -= 1; })).collect();
        for t in all { t.join().unwrap(); }
        assert_eq!(*NOW.lock().unwrap(), (0, 3));
    }
}
