//! Follows visitor input through a whole project: across lines, functions and files.
//!
//! Each function is read once with its parameters left open, giving a summary ("whatever is passed as the
//! second argument ends up in a query"). Calls then fill that in, so a value read in one file and used in
//! another is found, with every step of the way recorded.
use super::ir::*;
use super::know::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use std::time::Instant;

/// Which file and which function in it.
pub type At = (u32, u32);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Step { pub file: u32, pub line: u32, pub what: String }

#[derive(Debug)]
struct Trail { server: bool, steps: Vec<Step> }

#[derive(Clone, Debug, PartialEq)]
enum Fact { S(Rc<str>), N(f64), B(bool) }

type Field = Option<Rc<str>>;

#[derive(Clone, Debug)]
struct Val {
    /// Set when this came from a visitor.
    src: Option<Rc<Trail>>,
    /// Which of the function's own parameters it came from, and what those were made safe for since.
    par: Vec<(u8, Field, u16)>,
    safe: u16,
    /// Made only of values written in the code, or a number.
    fixed: bool,
    weak: bool,
    fact: Option<Fact>,
    sql: bool,
    tag: bool,
    /// Where it was joined into SQL.
    sql_at: Option<(u32, u32)>,
    fields: Option<Rc<BTreeMap<String, Val>>>,
    class: Option<Rc<str>>,
    func: Option<At>,
    /// A whole form or body, not one field of it.
    whole: bool,
    /// The fields are all there are.
    closed: bool,
    /// Where it was joined into HTML (PHP).
    tag_at: Option<(u32, u32)>,
    /// What it was cleaned for, wherever it came from.
    washed: u16,
    /// Text that starts with "redirect:", which Spring acts on.
    redirect: bool,
    /// Parts of a piece of HTML nobody could trace, by name.
    raw: Option<Rc<Raw>>,
}

/// What went into a page unescaped, and whether the code escapes the rest.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Raw { pub names: Vec<String>, pub unclear: bool, pub escapes: bool }

fn both(a: &Option<Rc<Raw>>, b: &Option<Rc<Raw>>) -> Option<Rc<Raw>> {
    match (a, b) {
        (None, x) | (x, None) => x.clone(),
        (Some(a), Some(b)) => { if Rc::ptr_eq(a, b) { return Some(a.clone()); } let mut r = (**a).clone(); for n in &b.names { if r.names.len() < 12 && !r.names.contains(n) { r.names.push(n.clone()); } } r.unclear |= b.unclear; r.escapes |= b.escapes; Some(Rc::new(r)) }
    }
}

impl Val {
    fn new() -> Val { Val { src: None, par: vec![], safe: ALL, fixed: false, weak: false, fact: None, sql: false, tag: false, sql_at: None, fields: None, class: None, func: None, whole: false, closed: false, redirect: false, washed: 0, tag_at: None, raw: None } }
    fn fixed() -> Val { Val { fixed: true, ..Val::new() } }
    fn of(f: Fact) -> Val { let (sql, tag) = match &f { Fact::S(s) => (is_sql(s), re!(r"<[a-zA-Z!/]").is_match(s)), _ => (false, false) }; Val { fact: Some(f), sql, tag, ..Val::fixed() } }
    fn text(s: &str) -> Val { Val::of(Fact::S(s.into())) }
    fn open(&self) -> bool { self.src.is_some() || !self.par.is_empty() }
    fn str(&self) -> Option<&str> { match &self.fact { Some(Fact::S(s)) => Some(s), _ => None } }

    /// Either of the two.
    fn or(&self, o: &Val) -> Val {
        let mut par = self.par.clone();
        for p in &o.par { match par.iter_mut().find(|q| q.0 == p.0 && q.1 == p.1) { Some(q) => q.2 &= p.2, None => par.push(p.clone()) } }
        par.truncate(24);
        let safe = match (self.src.is_some(), o.src.is_some()) { (true, true) => self.safe & o.safe | ((self.safe | o.safe) & DOUBT), (true, false) => self.safe, (false, true) => o.safe, _ => self.safe & o.safe | ((self.safe | o.safe) & DOUBT) };
        let fields = match (&self.fields, &o.fields) {
            (None, None) => None,
            (Some(a), None) | (None, Some(a)) => Some(a.clone()),
            (Some(a), Some(b)) => { if Rc::ptr_eq(a, b) { Some(a.clone()) } else { let mut m = (**a).clone(); for (k, v) in b.iter() { let j = match m.get(k) { Some(x) => x.or(v), None => v.clone() }; m.insert(k.clone(), j); } Some(Rc::new(m)) } }
        };
        Val {
            src: self.src.clone().or(o.src.clone()), par, safe, fixed: self.fixed && o.fixed,
            weak: match (self.src.is_some(), o.src.is_some()) { (true, true) => self.weak && o.weak, (true, false) => self.weak, (false, true) => o.weak, _ => self.weak || o.weak },
            fact: if self.fact == o.fact { self.fact.clone() } else { None },
            sql: self.sql || o.sql, tag: self.tag || o.tag, sql_at: self.sql_at.or(o.sql_at), fields,
            class: self.class.clone().or(o.class.clone()), func: self.func.or(o.func), whole: self.whole || o.whole,
            closed: self.closed && o.closed, redirect: self.redirect || o.redirect,
            tag_at: self.tag_at.or(o.tag_at), raw: both(&self.raw, &o.raw),
            washed: if self.fixed { o.washed } else if o.fixed { self.washed } else { self.washed & o.washed },
        }
    }
    /// The value with everything inside it, seen as one thing.
    fn flat(&self) -> Val {
        let Some(f) = &self.fields else { return self.clone() };
        let mut v = Val { fields: None, ..self.clone() };
        for x in f.values() { let x = x.flat(); let fixed = v.fixed && x.fixed; let c = v.class.clone(); v = v.or(&Val { class: None, func: None, ..x }); v.fixed = fixed; v.class = c; }
        v.fact = None;
        v
    }
    fn clean(mut self, bits: u16) -> Val { self.safe |= bits; self.washed |= bits; for p in &mut self.par { p.2 |= bits; } if let Some(f) = &self.fields { let m = f.iter().map(|(k, v)| (k.clone(), v.clone().clean(bits))).collect(); self.fields = Some(Rc::new(m)); } self }
    fn number() -> Val { Val { class: Some("number".into()), ..Val::fixed() } }
    fn plain(mut self) -> Val { self.fact = None; self.class = None; self.func = None; self.whole = false; self }
}

#[derive(Clone, Default, Debug)]
struct Env { vars: HashMap<Rc<str>, Val>, ok: HashMap<String, u16>, from: HashMap<String, String> }

impl Env {
    fn or(&mut self, o: Env) {
        for (k, v) in o.vars { match self.vars.get_mut(&k) { Some(x) => *x = x.or(&v), None => { self.vars.insert(k, v); } } }
        self.ok.retain(|k, b| match o.ok.get(k) { Some(x) => { *b &= *x; *b != 0 } None => false });
    }
}

#[derive(Clone, Debug)]
struct Open { par: u8, field: Field, safe: u16, bad: Bad, file: u32, line: u32, steps: Vec<Step>, weak: bool }

#[derive(Clone, Debug)]
pub struct Hit { pub bad: Bad, pub file: u32, pub line: u32, pub steps: Vec<Step>, pub weak: bool }

#[derive(Debug, Default)]
struct Summary { ret: Option<Val>, open: Vec<Open> }

/// What was seen arriving at a dangerous spot.
pub const VISITOR: u8 = 1;
pub const CLEANED: u8 = 2;
pub const PARAM: u8 = 4;
pub const UNKNOWN: u8 = 8;
pub const FIXED: u8 = 16;

struct Frame { m: u32, f: Option<At>, class: Rc<str>, env: Env, ret: Option<Val>, open: Vec<Open>, page: bool, data: bool, depth: u8, loops: u8, breaks: Vec<Env> }

pub struct Engine<'a> {
    pub mods: &'a [Module],
    texts: &'a HashMap<String, String>,
    names: HashMap<&'a str, Vec<At>>,
    files: HashMap<&'a str, u32>,
    classes: HashSet<&'a str>,
    /// Interface or parent class -> the classes built on it.
    kinds: HashMap<&'a str, Vec<&'a str>>,
    memo: HashMap<At, Rc<Summary>>,
    busy: HashSet<At>,
    seen: HashSet<At>,
    tops: HashMap<u32, Rc<Env>>,
    class_fields: HashMap<(Rc<str>, String), Val>,
    pub hits: Vec<Hit>,
    pub spots: HashMap<(u32, u32, Bad), u8>,
    pub raws: HashMap<(u32, u32), Rc<Raw>>,
    /// Which parameter a dangerous spot depends on, and what callers were seen passing there.
    pub needs: HashMap<(u32, u32, Bad), Vec<(At, u8)>>,
    pub given: HashMap<(At, u8), u8>,
    until: Instant,
    pub late: bool,
    work: u64,
}

const THIS: u8 = 63;

fn state(v: &Val, bit: u16) -> u8 {
    let mut s = 0;
    if v.src.is_some() { s |= if v.safe & bit == 0 { VISITOR } else { CLEANED }; }
    for p in &v.par { s |= if p.2 & bit == 0 { PARAM } else { CLEANED }; }
    if s == 0 { s = if v.fixed { FIXED } else if v.washed & bit != 0 { CLEANED } else { UNKNOWN }; }
    s
}

fn last(p: &str) -> &str { p.trim_end_matches("()").rsplit(['.', ':']).next().unwrap_or(p) }

impl<'a> Engine<'a> {
    pub fn new(mods: &'a [Module], texts: &'a HashMap<String, String>, until: Instant) -> Engine<'a> {
        let mut names: HashMap<&str, Vec<At>> = HashMap::new();
        let mut files = HashMap::new();
        let mut classes = HashSet::new();
        let mut kinds: HashMap<&str, Vec<&str>> = HashMap::new();
        for (i, m) in mods.iter().enumerate() {
            files.insert(m.rel.as_str(), i as u32);
            for (j, f) in m.funcs.iter().enumerate() { if !f.name.is_empty() { names.entry(f.name.as_str()).or_default().push((i as u32, j as u32)); } }
            for (c, base) in &m.classes { classes.insert(c.as_str()); for b in base.split(|x: char| !x.is_alphanumeric() && x != '_').filter(|b| b.len() > 2) { kinds.entry(b).or_default().push(c.as_str()); } }
        }
        Engine { raws: HashMap::new(), mods, texts, names, files, classes, kinds, memo: HashMap::new(), busy: HashSet::new(), seen: HashSet::new(), tops: HashMap::new(), class_fields: HashMap::new(), hits: vec![], spots: HashMap::new(), needs: HashMap::new(), given: HashMap::new(), until, late: false, work: 0 }
    }

    pub fn run(&mut self) {
        for i in 0..self.mods.len() { self.top(i as u32); }
        for i in 0..self.mods.len() {
            for j in 0..self.mods[i].funcs.len() {
                let at = (i as u32, j as u32);
                let f = &self.mods[i].funcs[j];
                if !f.inner && !self.seen.contains(&at) { self.summary(at); }
            }
        }
    }

    fn f(&self, at: At) -> &'a Func { &self.mods[at.0 as usize].funcs[at.1 as usize] }
    fn lang(&self, m: u32) -> Lang { self.mods[m as usize].lang }

    fn stop(&mut self) -> bool {
        self.work += 1;
        if self.work % 4096 == 0 && Instant::now() > self.until { self.late = true; }
        self.late
    }

    fn top(&mut self, m: u32) -> Rc<Env> {
        if let Some(e) = self.tops.get(&m) { return e.clone(); }
        self.tops.insert(m, Rc::new(Env::default()));
        let mut fr = Frame { m, f: None, class: "".into(), env: Env::default(), ret: None, open: vec![], page: false, data: false, depth: 0, loops: 0, breaks: vec![] };
        let md = &self.mods[m as usize];
        self.run_all(&md.body, &mut fr);
        let e = Rc::new(fr.env);
        self.tops.insert(m, e.clone());
        e
    }

    // ---------------------------------------------------------------- functions

    fn params(&mut self, at: At, own: bool) -> Vec<(Rc<str>, Val)> {
        let f = self.f(at);
        let m = &self.mods[at.0 as usize];
        let l = m.lang;
        let base = m.classes.iter().find(|c| c.0 == f.class).map(|c| c.1.as_str()).unwrap_or("");
        let uses = |x: &str| m.imports.iter().any(|i| i.from == x || i.from.starts_with(&format!("{x}.")));
        let mut out = Vec::new();
        for (i, p) in f.params.iter().enumerate() {
            let from = |what: String| Some(Rc::new(Trail { server: true, steps: vec![Step { file: at.0, line: f.line, what }] }));
            let number = super::lower::is_number(&p.ty);
            let mut v = if own { Val { par: vec![(i as u8, None, 0)], ..Val::new() } } else { Val::new() };
            if !p.ty.is_empty() { v.class = Some(p.ty.split(['<', '|']).next().unwrap_or("").trim_start_matches(['*', '?', '&', '[', ']']).trim().into()); }
            let named_by_route = match l {
                Lang::Java => re!(r"@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|MatrixVariable|QueryParam|PathParam|FormParam|HeaderParam|CookieParam|ModelAttribute|RequestPart)\b").is_match(&p.notes) || (re!(r"@(Request|Get|Post|Put|Delete|Patch)Mapping\b").is_match(&f.notes) && p.notes.is_empty() && matches!(p.ty.as_str(), "String" | "MultipartFile" | "String[]")),
                Lang::Js => re!(r"@(Body|Query|Param|Headers|UploadedFile|Req)\(").is_match(&p.notes),
                Lang::Cs => re!(r"From(Query|Body|Route|Form|Header)").is_match(&p.notes) || ((f.class.ends_with("Controller") || base.contains("Controller") || re!(r"Http(Get|Post|Put|Delete|Patch)").is_match(&f.notes)) && f.notes.contains("public") && matches!(p.ty.trim_end_matches('?'), "string" | "IFormFile")),
                Lang::Py => {
                    let route = re!(r"\.(route|get|post|put|delete|patch|websocket|api_route|head)\(").is_match(&f.notes);
                    let fast = uses("fastapi") || uses("litestar") || uses("starlette");
                    let in_path = re!(r"[<{](\w+):?\w*[>}]").captures_iter(&f.notes).any(|c| c[1] == *p.name || c[0].contains(&format!(":{}>", p.name)));
                    let int = f.notes.contains(&format!("<int:{}>", p.name)) || f.notes.contains(&format!("<uuid:{}>", p.name)) || f.notes.contains(&format!("<float:{}>", p.name)) || f.notes.contains(&format!("{{{}:int}}", p.name));
                    route && !int && !p.notes.contains("Depends") && !p.notes.contains("Security(") && ((in_path && !p.name.is_empty()) || (fast && !re!(r"(?i)\b(Depends|Session\w*|Request|Response|BackgroundTasks|WebSocket|\w*Dep|CurrentUser|Redis|Connection|AsyncSession|\w*Service|User)\b").is_match(&p.ty) && !p.name.is_empty() && p.name != "db" && p.name != "session"))
                }
                _ => false,
            };
            if number { v = Val::number(); } else if named_by_route { v.src = from(format!("reads {} from the visitor", p.name)); v.safe = 0; v.par.clear(); v.whole = p.notes.contains("Body") || p.notes.contains("ModelAttribute"); }
            let cloud = i == 0 && re!(r"(?i)^(event|input|request|apiGatewayProxyRequest|evt)$").is_match(&p.name) && match l {
                Lang::Js => re!(r"(?i)handler$|^main$").is_match(&f.name) && p.name.starts_with("ev"),
                Lang::Py => p.name == "event" && f.params.get(1).is_some_and(|q| q.name.contains("context")),
                Lang::Ruby => p.name == "event" && f.params.get(1).is_some_and(|q| q.name.contains("context")),
                Lang::Go => p.ty.contains("events.") || p.ty.contains("APIGateway"),
                Lang::Java => p.ty.contains("APIGateway"),
                _ => false,
            };
            if cloud { v.src = from(format!("reads {} sent by the visitor", p.name)); v.safe = 0; v.par.clear(); }
            // (fields of an unpacked parameter)
            let handler = l == Lang::Js && i == 0 && f.params.get(1).is_some_and(|q| re!(r"^(_?res|response|reply|_)$").is_match(&q.name) || !q.fields.is_empty());
            for (k, local) in &p.fields {
                let mut x = v.clone();
                for q in &mut x.par { q.1 = Some(k.as_str().into()); }
                if handler && matches!(k.as_str(), "query" | "params" | "body" | "headers" | "cookies" | "files" | "file") { x.src = from(format!("reads {k} from the visitor")); x.safe = 0; x.par.clear(); }
                out.push((local.as_str().into(), x));
            }
            if !p.name.is_empty() { out.push((p.name.as_str().into(), v)); }
        }
        out
    }

    fn is_page(&self, at: At) -> bool {
        let f = self.f(at);
        let m = &self.mods[at.0 as usize];
        match m.lang {
            Lang::Py => re!(r"\.(route|get|post|put|delete|patch)\(").is_match(&f.notes) && (!m.imports.iter().any(|i| i.from.starts_with("fastapi") || i.from.starts_with("aiohttp") || i.from.starts_with("rest_framework")) || f.notes.contains("HTMLResponse")),
            Lang::Java => re!(r"@(Request|Get|Post)Mapping\b").is_match(&f.notes) && (f.notes.contains("ResponseBody") || m.classes.iter().any(|c| c.0 == f.class && c.1.contains("RestController"))) && !f.notes.contains("json"),
            _ => false,
        }
    }

    fn summary(&mut self, at: At) -> Rc<Summary> {
        if let Some(s) = self.memo.get(&at) { return s.clone(); }
        if self.busy.contains(&at) || self.busy.len() > 40 { return Rc::new(Summary::default()); }
        self.busy.insert(at);
        self.seen.insert(at);
        let f = self.f(at);
        let top = self.top(at.0);
        let mut env = Env { vars: top.vars.clone(), ..Env::default() };
        if !f.class.is_empty() {
            let mut me = env.vars.get("this").cloned().unwrap_or(Val::new());
            me.par.push((THIS, None, 0));
            me.class = Some(f.class.as_str().into());
            env.vars.insert("this".into(), me.clone());
            if let Ok(Some(c)) = crate::util::rx(r"recv=(\w+)").captures(&f.notes) { env.vars.insert(c[1].into(), me); }
        }
        for (k, v) in self.params(at, true) { env.vars.insert(k, v); }
        let mut fr = Frame { m: at.0, f: Some(at), class: f.class.as_str().into(), env, ret: None, open: vec![], page: self.is_page(at), data: false, depth: 0, loops: 0, breaks: vec![] };
        self.run_all(&f.body, &mut fr);
        if !f.class.is_empty() { if let Some(Val { fields: Some(fs), .. }) = fr.env.vars.get("this") { for (k, v) in fs.iter() { if v.src.is_some() { self.class_fields.entry((f.class.as_str().into(), k.clone())).or_insert_with(|| v.clone()); } } } }
        let s = Rc::new(Summary { ret: fr.ret, open: fr.open });
        self.busy.remove(&at);
        self.memo.insert(at, s.clone());
        s
    }

    /// A function written in place: it sees the variables around it.
    fn inline(&mut self, id: At, fr: &mut Frame, args: Vec<Val>) -> Val {
        if fr.depth > 5 || self.stop() { return Val::new(); }
        self.seen.insert(id);
        let f = self.f(id);
        let mut env = fr.env.clone();
        for (i, (k, v)) in self.params(id, false).into_iter().enumerate() {
            let given = if f.params.get(i).is_some_and(|p| p.fields.is_empty()) || f.params.len() == 1 { args.get(i.min(f.params.len() - 1)) } else { None };
            let x = match given { Some(a) if a.open() || a.fixed || a.fields.is_some() || a.class.is_some() => { if v.src.is_some() { v } else if !f.params[i.min(f.params.len() - 1)].fields.is_empty() { self.get(a, &k) } else { a.clone() } } _ => v };
            env.ok.retain(|p, _| p.split('.').next() != Some(&k));
            env.vars.insert(k, x);
        }
        let before: Vec<Rc<str>> = f.params.iter().map(|p| p.name.as_str().into()).chain(f.params.iter().flat_map(|p| p.fields.iter().map(|x| x.1.as_str().into()))).collect();
        let mut sub = Frame { m: id.0, f: fr.f, class: fr.class.clone(), env, ret: None, open: std::mem::take(&mut fr.open), page: self.is_page(id), data: fr.data, depth: fr.depth + 1, loops: fr.loops, breaks: vec![] };
        self.run_all(&f.body, &mut sub);
        fr.open = sub.open;
        for k in before { match fr.env.vars.get(&k) { Some(v) => { sub.env.vars.insert(k, v.clone()); } None => { sub.env.vars.remove(&k); } } }
        // What it changed outside itself may have happened.
        fr.env.or(Env { vars: sub.env.vars, ok: fr.env.ok.clone(), from: HashMap::new() });
        sub.ret.unwrap_or(Val::new())
    }

    // ---------------------------------------------------------------- statements

    /// Runs the statements; true if nothing after them can run.
    fn run_all(&mut self, v: &'a [S], fr: &mut Frame) -> bool {
        for s in v { if self.run_one(s, fr) { return true; } if self.late { return true; } }
        false
    }

    fn run_one(&mut self, s: &'a S, fr: &mut Frame) -> bool {
        match s {
            S::Do(x) => { self.x(x, fr); matches!(x.k, K::Stop(_)) || self.ends(x) }
            S::Block(v) => self.run_all(v, fr),
            S::If(c, a, b) => {
                let v = self.x(c, fr);
                if let Some(Fact::B(t)) = v.fact { return if t { self.run_all(a, fr) } else { self.run_all(b, fr) }; }
                let mut no = fr.env.clone();
                self.learn(c, true, fr);
                let da = self.run_all(a, fr);
                std::mem::swap(&mut fr.env, &mut no);
                self.learn(c, false, fr);
                let db = self.run_all(b, fr);
                match (da, db) { (true, true) => return true, (true, false) => {} (false, true) => fr.env = no, _ => fr.env.or(no) }
                false
            }
            S::Each(t, over, body) => {
                let o = self.x(over, fr);
                let item = self.element(&o, None);
                let before = fr.env.clone();
                let had = std::mem::take(&mut fr.breaks);
                fr.loops += 1;
                for _ in 0..if fr.loops > 2 { 1 } else { 2 } { self.put(t, item.clone(), fr); self.run_all(body, fr); for b in std::mem::take(&mut fr.breaks) { fr.env.or(b); } }
                fr.loops -= 1;
                fr.breaks = had;
                fr.env.or(before);
                false
            }
            S::While(c, body) => {
                self.x(c, fr);
                let before = fr.env.clone();
                let had = std::mem::take(&mut fr.breaks);
                fr.loops += 1;
                for _ in 0..if fr.loops > 2 { 1 } else { 2 } { self.learn(c, true, fr); self.run_all(body, fr); for b in std::mem::take(&mut fr.breaks) { fr.env.or(b); } }
                fr.loops -= 1;
                fr.breaks = had;
                fr.env.or(before);
                false
            }
            S::Return(x, ln) => {
                if let Some(x) = x {
                    let v = self.x(x, fr);
                    if fr.page && !fr.data {
                        let shown = if let K::List(_) = x.k { v.fields.as_ref().and_then(|f| f.get("0").cloned()).unwrap_or(Val::new()) } else { v.clone() };
                        if shown.fields.is_none() && shown.str().is_none_or(|s| !s.starts_with("redirect:")) && (self.lang(fr.m) != Lang::Java || shown.tag) { self.check(Bad::Html, &shown, x.line.max(*ln), fr); }
                    }
                    if self.lang(fr.m) == Lang::Java && matches!(&x.k, K::Join(p) if matches!(p.first().map(|e| &e.k), Some(K::Str(s)) if s == "redirect:")) { let w = v.clone(); self.check(Bad::Redirect, &Val { safe: w.safe & !REDIR, ..w }, *ln, fr); }
                    fr.ret = Some(match &fr.ret { Some(r) => r.or(&v), None => v });
                }
                true
            }
            S::Stop(x) => { if let Some(x) = x { self.x(x, fr); } true }
            S::Break => { if fr.breaks.len() < 40 { let e = fr.env.clone(); fr.breaks.push(e); } true }
            S::Echo(v, ln) => { for x in v { let r = self.x(x, fr); if !fr.data { self.check(Bad::Html, &r, x.line.max(*ln), fr); } } false }
            S::Try(a, others, fin) => {
                let start = fr.env.clone();
                let da = self.run_all(a, fr);
                let after = fr.env.clone();
                let mut out: Option<Env> = if da { None } else { Some(after.clone()) };
                for o in others {
                    fr.env = start.clone();
                    fr.env.or(after.clone());
                    if !self.run_all(o, fr) { let e = std::mem::take(&mut fr.env); match &mut out { Some(x) => x.or(e), None => out = Some(e) } }
                }
                let dead = out.is_none();
                fr.env = out.unwrap_or(after);
                self.run_all(fin, fr) || dead
            }
            S::Switch(c, cases) => {
                let v = self.x(c, fr);
                let start = fr.env.clone();
                let mut out: Option<Env> = None;
                let mut any = false;
                let had = std::mem::take(&mut fr.breaks);
                let known = v.fact.clone();
                let hit = known.as_ref().and_then(|k| cases.iter().position(|(l, _)| l.iter().any(|x| same(k, x))));
                for (i, (labels, body)) in cases.iter().enumerate() {
                    if labels.is_empty() { any = true; }
                    if known.is_some() && match hit { Some(h) => i < h, None => !labels.is_empty() } { continue; }
                    fr.env = start.clone();
                    if !labels.is_empty() { if let Some(p) = path(c) { fr.env.ok.insert(p, ALL); } }
                    let ends = self.run_all(body, fr);
                    for b in std::mem::take(&mut fr.breaks) { match &mut out { Some(x) => x.or(b), None => out = Some(b) } }
                    if !ends { let e = std::mem::take(&mut fr.env); match &mut out { Some(x) => x.or(e), None => out = Some(e) } }
                    if hit == Some(i) && !body.is_empty() { any = true; break; }
                }
                fr.breaks = had;
                match (out, any) { (Some(mut e), false) => { e.or(start); fr.env = e; false } (Some(e), true) => { fr.env = e; false } (None, true) => true, (None, false) => { fr.env = start; false } }
            }
            S::Func(id) => {
                let at = (fr.m, *id as u32);
                let f = self.f(at);
                if f.inner {
                    self.inline(at, fr, vec![]);
                    fr.env.vars.insert(f.name.as_str().into(), Val { func: Some(at), ..Val::new() });
                }
                false
            }
        }
    }

    /// abort(), die(), process.exit(): nothing after this runs.
    fn ends(&self, x: &Expr) -> bool {
        let K::Call(c, _) = &x.k else { return false };
        let Some(p) = path(c) else { return false };
        matches!(p.as_str(), "abort" | "die" | "exit" | "process.exit" | "sys.exit" | "os.Exit" | "os._exit" | "panic" | "log.Fatal" | "log.Fatalf" | "System.exit" | "abort_if" | "wp_die" | "c.AbortWithStatus" | "flask.abort")
    }

    // ---------------------------------------------------------------- what a condition tells us

    fn learn(&mut self, c: &'a Expr, truth: bool, fr: &mut Frame) {
        let mut out = Vec::new();
        self.facts(c, truth, fr, &mut out);
        // url = urlparse(x); if url.netloc in ALLOWED: that says x is fine too.
        for (p, b) in out.clone() { if b == ALL { if let Some((root, part)) = p.rsplit_once('.') { if matches!(part, "netloc" | "hostname" | "host" | "origin" | "Host" | "getHost") { if let Some(x) = fr.env.from.get(root) { out.push((x.clone(), URL | REDIR)); } } } } }
        for (p, b) in out {
            // The file type was checked: whatever else was read from the same place is less likely to be bad.
            if b == ALL { if let Some(t) = fr.env.vars.get(p.as_str()).and_then(|v| v.src.clone()) { for (k, v) in fr.env.vars.iter_mut() { if **k != *p && v.src.as_ref().is_some_and(|s| Rc::ptr_eq(s, &t)) { v.safe |= DOUBT; } } } }
            *fr.env.ok.entry(p).or_insert(0) |= b;
        }
    }

    fn quiet(&mut self, x: &'a Expr, fr: &mut Frame) -> Val {
        let (h, o) = (self.hits.len(), fr.open.len());
        let v = self.x(x, fr);
        self.hits.truncate(h);
        fr.open.truncate(o);
        v
    }

    fn facts(&mut self, c: &'a Expr, truth: bool, fr: &mut Frame, out: &mut Vec<(String, u16)>) {
        match &c.k {
            K::Not(x) => self.facts(x, !truth, fr, out),
            K::And(a, b) if truth => { self.facts(a, true, fr, out); self.facts(b, true, fr, out); }
            K::Or(a, b) | K::And(a, b) if truth == matches!(c.k, K::Or(..)) => {
                let (mut p, mut q) = (Vec::new(), Vec::new());
                self.facts(a, truth, fr, &mut p);
                self.facts(b, truth, fr, &mut q);
                for (n, x) in p { if let Some((_, y)) = q.iter().find(|y| y.0 == n) { if x & y != 0 { out.push((n, x & y)); } } }
            }
            K::Or(a, b) if !truth => { self.facts(a, false, fr, out); self.facts(b, false, fr, out); }
            K::ToNum(x) | K::Typed(_, x) => self.facts(x, truth, fr, out),
            K::Cmp(op, a, b) => {
                let eq = matches!((op, truth), (Op::Eq, true) | (Op::Ne, false));
                let has = matches!((op, truth), (Op::In, true) | (Op::NotIn, false));
                let hasnt = matches!((op, truth), (Op::In, false) | (Op::NotIn, true));
                if truth && matches!(op, Op::Lt | Op::Gt | Op::Le | Op::Ge) && self.lang(fr.m) == Lang::Js {
                    for (x, y) in [(a, b), (b, a)] { if matches!(y.k, K::Num(_)) && matches!(x.k, K::Var(_) | K::Member(..) | K::Index(..)) { note(out, x, ALL); } }
                }
                if eq {
                    for (x, y) in [(a, b), (b, a)] {
                        let v = self.quiet(y, fr);
                        if v.fixed && !v.open() { if !matches!(v.fact, Some(Fact::B(_))) && !matches!(y.k, K::Null) && v.str() != Some("") { note(out, x, ALL); } else if let (Some(Fact::B(t)), K::Call(..)) = (&v.fact, &x.k) { let t = *t; self.facts(x, t, fr, out); return; } else if v.fact.is_none() && !matches!(y.k, K::Null) { note(out, x, ALL); } }
                    }
                } else if has {
                    let v = self.quiet(b, fr);
                    if v.src.is_none() { note(out, a, ALL); }
                } else if hasnt {
                    if let K::Str(s) = &a.k { if s.contains("..") || s == "/" { note(out, b, PATH); } if s == "'" || s == "\"" || s == "\\'" { note(out, b, SQL | XPATH); } if s == "<" { note(out, b, HTML); } }
                } else if let (K::Call(..), K::Num(_)) = (&a.k, &b.k) {
                    // list.indexOf(x) !== -1, preg_match(..) === 1, strpos($p, $root) === 0
                    let K::Num(n) = b.k else { return };
                    let yes = match op { Op::Ne if n == -1.0 => truth, Op::Eq if n == -1.0 => !truth, Op::Gt if n == -1.0 => truth, Op::Ge if n == 0.0 => truth, Op::Lt if n == 0.0 => !truth, Op::Gt if n == 0.0 => truth, _ => return };
                    self.facts(a, yes, fr, out);
                }
                if let (K::Call(cal, args), K::Num(n)) = (&a.k, &b.k) {
                    let nm = path(cal).unwrap_or_default();
                    if eq && *n == 0.0 && matches!(last(&nm), "strpos" | "indexOf" | "stripos" | "strncmp") { if let Some(x) = if let K::Member(o, _) = &cal.k { Some(&**o) } else { args.first().map(|a| &a.e) } { note(out, x, PATH | URL | REDIR); } }
                    if eq && *n == 1.0 { self.facts(a, true, fr, out); }
                }
            }
            K::Call(cal, args) => {
                let p = path(cal).unwrap_or_default();
                let nm = match &cal.k { K::Member(_, m) => m.as_str(), _ => last(&p) };
                let recv = if let K::Member(o, _) = &cal.k { Some(&**o) } else { None };
                let arg = |i: usize| args.get(i).map(|a| &a.e);
                match nm {
                    "includes" | "contains" | "Contains" | "has" | "containsKey" | "ContainsKey" | "hasOwnProperty" | "include?" | "member?" | "key?" | "has_key?" | "indexOf" | "containsValue" | "hasOwn" | "exists" | "exist" | "issuperset" => {
                        let (list, item) = match recv { Some(r) if !matches!(r.k, K::Var(ref v) if matches!(v.as_str(), "strings" | "slices" | "Object" | "StringUtils" | "ArrayUtils" | "_")) => (Some(r), arg(0)), _ => (arg(0), arg(1)) };
                        let (Some(list), Some(item)) = (list, item) else { return };
                        let v = self.quiet(list, fr);
                        if truth { if v.src.is_none() && !v.fact.is_some() { note(out, item, ALL); } }
                        else if let K::Str(s) = &item.k { if s.contains("..") || s == "/" || s == "\\" { note(out, list, PATH); } if s == "'" || s == "\\'" { note(out, list, SQL | XPATH); } if s == ";" || s == "&" { note(out, list, DOUBT); } if s == "<" { note(out, list, HTML); } if s == "://" || s == "//" { note(out, list, REDIR | URL); } }
                    }
                    "in_array" | "array_key_exists" | "array_search" if truth => if let Some(x) = arg(0) { note(out, x, ALL) },
                    "isset" if truth => if let Some(K::Index(o, i)) = arg(0).map(|a| &a.k) { let v = self.quiet(o, fr); if v.src.is_none() { note(out, i, ALL); } },
                    "startsWith" | "startswith" | "StartsWith" | "HasPrefix" | "start_with?" | "str_starts_with" if truth => {
                        let (x, y) = match recv { Some(r) if !matches!(&r.k, K::Var(v) if v == "strings") => (Some(r), arg(0)), _ => (arg(0), arg(1)) };
                        let (Some(x), Some(y)) = (x, y) else { return };
                        let known = match &y.k { K::Str(s) => s.matches('/').count() >= 3 || (s.starts_with('/') && s.len() > 1 && !s.starts_with("//")), _ => { let v = self.quiet(y, fr); v.src.is_none() } };
                        if known { note(out, x, PATH | URL | REDIR); }
                    }
                    "is_numeric" | "ctype_digit" | "ctype_alnum" | "ctype_alpha" | "ctype_xdigit" | "is_int" | "isInteger" | "isSafeInteger" | "isFinite" | "isInt" | "isNumeric" | "isAlphanumeric" | "isAlpha" | "isUUID" | "isMongoId" | "isValidObjectId" | "TryParse" | "isNumber" | "isHexadecimal" | "isIP" | "filter_var" | "url_has_allowed_host_and_scheme" | "is_safe_url" | "IsLocalUrl" | "isNumericSpace" if truth => if let Some(x) = arg(0) { note(out, x, ALL) },
                    "isdigit" | "isnumeric" | "isalnum" | "isalpha" | "isdecimal" | "isidentifier" if truth => if let Some(x) = recv { note(out, x, ALL) },
                    "isNaN" if !truth => if let Some(x) = arg(0) { note(out, x, ALL) },
                    "test" | "match" | "fullmatch" | "matches" | "preg_match" | "MatchString" | "IsMatch" | "match?" | "exec" if truth => {
                        let of = |e: Option<&Expr>| match e.map(|e| &e.k) { Some(K::Regex(s) | K::Str(s)) => Some(s.clone()), _ => None };
                        let (pat, x) = match (recv.map(|r| &r.k), nm) {
                            (_, "matches") if args.len() == 1 => (of(arg(0)).map(|s| format!("^{s}$")), recv),
                            (Some(K::Regex(_)), _) => (of(recv), arg(0)),
                            (_, "fullmatch") => (of(arg(0)).map(|s| format!("^{s}$")), arg(1)),
                            (_, "preg_match" | "match" | "IsMatch" | "match?") if args.len() >= 2 => (if of(arg(0)).is_some() { of(arg(0)) } else { of(arg(1)) }, if of(arg(0)).is_some() { arg(1) } else { arg(0) }),
                            (_, "match" | "match?") => (of(arg(0)), recv),
                            _ => { let r = recv.map(|r| self.quiet(r, fr)); (r.and_then(|v| v.str().map(String::from)), arg(0)) }
                        };
                        let Some(x) = x else { return };
                        match pat { Some(t) => if strict(&t) { note(out, x, ALL) } else { note(out, x, DOUBT) }, None => note(out, x, DOUBT) }
                    }
                    // Code that turns away "//" has thought about other people's addresses.
                    "startsWith" | "startswith" | "StartsWith" | "HasPrefix" | "start_with?" | "str_starts_with" => {
                        let (x, y) = match recv { Some(r) if !matches!(&r.k, K::Var(v) if v == "strings") => (Some(r), arg(0)), _ => (arg(0), arg(1)) };
                        if let (Some(x), Some(Expr { k: K::Str(s), .. })) = (x, y) { if s == "//" || s == "/\\" || s.starts_with("http") { note(out, x, REDIR | URL); } }
                    }
                    _ if re!(r"(?i)^(is_?valid|valid|is_?safe|is_?allowed|validate|check|verify|allowed|is_?whitelisted|is_?permitted)").is_match(nm) && truth => for a in args { note(out, &a.e, DOUBT) },
                    _ => {}
                }
            }
            _ => {}
        }
    }

    // ---------------------------------------------------------------- values

    fn get(&mut self, v: &Val, m: &str) -> Val {
        if let Some(f) = &v.fields {
            if let Some(x) = f.get(m) { return x.clone(); }
            if v.closed && v.src.is_none() && v.par.is_empty() { return Val { fixed: v.fixed, ..Val::new() }; }
        }
        let mut x = Val { fields: None, whole: false, fact: None, class: None, func: None, closed: false, sql: false, tag: false, sql_at: None, fixed: v.fixed && v.fields.is_none(), ..v.clone() };
        for p in &mut x.par { if p.1.is_none() { p.1 = Some(m.into()); } }
        // "reads req.query" becomes "reads req.query.id"
        if let (true, Some(t)) = (v.whole, &v.src) { if t.steps.len() == 1 && t.steps[0].what.starts_with("reads ") && m.len() < 40 { let mut st = t.steps.clone(); st[0].what = format!("{}.{m}", st[0].what); x.src = Some(Rc::new(Trail { server: t.server, steps: st })); } }
        x
    }

    fn element(&mut self, v: &Val, i: Option<&Val>) -> Val {
        if let (Some(f), Some(i)) = (&v.fields, i) {
            let key = match &i.fact { Some(Fact::S(s)) => Some(s.to_string()), Some(Fact::N(n)) => Some(if *n < 0.0 { (f.len() as f64 + n).to_string() } else { n.to_string() }), _ => None };
            if let Some(k) = key { return self.get(v, &k); }
        }
        if let (Some(s), Some(Val { fact: Some(Fact::N(n)), .. })) = (v.str(), i) { return s.chars().nth(*n as usize).map(|c| Val::text(&c.to_string())).unwrap_or(Val::fixed()); }
        let mut x = v.flat();
        x.class = None; x.whole = false; x.fact = None; x.sql = false; x.func = None;
        x
    }

    /// Text made of pieces.
    fn join(&mut self, parts: Vec<(Val, u32)>, ln: u32, fr: &mut Frame) -> Val {
        if parts.iter().all(|p| p.0.fact.is_some()) {
            if let [(Val { fact: Some(Fact::N(a)), .. }, _), (Val { fact: Some(Fact::N(b)), .. }, _)] = &parts[..] { return Val::of(Fact::N(a + b)); }
            let mut s = String::new();
            for p in &parts { match &p.0.fact { Some(Fact::S(x)) => s += x, Some(Fact::N(n)) => s += &n.to_string(), Some(Fact::B(b)) => s += &b.to_string(), None => {} } }
            if is_sql(&s) { *self.spots.entry((fr.m, ln, Bad::Sql)).or_insert(0) |= FIXED; }
            if s.len() < 4000 { return Val::text(&s); }
            return Val::fixed();
        }
        let mut out = Val { fixed: true, ..Val::new() };
        let mut before = String::new();
        let mut lead: Option<bool> = None; // does it start with something we chose?
        let mut sql_new = false;
        let mut words = String::new();
        for (p, _) in &parts { if let Some(s) = p.str() { if words.len() < 1500 { words += s; words.push('\u{1}'); } } }
        let sql = parts.iter().any(|p| p.0.sql) || is_sql(&words);
        let mut at = ln;
        for (p, pl) in &parts {
            let mut v = p.flat();
            if let Some(s) = p.str() {
                if lead.is_none() && !s.is_empty() { lead = Some(re!(r"^(?i)(https?:)?//[^/?#]+[/?#]|^(https?:)?//[^/?#]+$|^/([^/]|$)|^[?#]|^[\w.-]+/|^redirect:/\w").is_match(s) || !re!(r"(?i)^(https?:)?/{0,2}$").is_match(s)); }
                before = s.to_string();
                out.tag |= p.tag;
                continue;
            }
            if lead.is_none() { lead = Some(!p.open() || v.safe & REDIR != 0 && v.src.is_some()); }
            if v.open() {
                if lead == Some(true) { v = v.clean(URL | REDIR); }
                // Escaped, and between quotes: that works.
                let between = before.ends_with(['\'', '"', '%', '`']) || (before.is_empty() && p.sql);
                if between { if v.safe & QUOTED != 0 { v.safe |= SQL; } for q in &mut v.par { if q.2 & QUOTED != 0 { q.2 |= SQL; } } }
                if sql && p.sql_at.is_none() && state(&v, SQL) & (VISITOR | PARAM) != 0 { sql_new = true; at = (*pl).max(1); }
            }
            before.clear();
            let c = out.sql_at.or(v.sql_at); let h = out.tag_at.or(v.tag_at);
            let fixed = out.fixed && v.fixed;
            let tag = out.tag || v.tag;
            let had = out.open();
            let mut j = if had || !v.open() { out.or(&v) } else { let mut j = v.clone(); j.sql = v.sql; j };
            j.fixed = fixed; j.tag = tag; j.sql_at = c; j.tag_at = h;
            out = j;
        }
        out.redirect = parts.first().and_then(|p| p.0.str()).is_some_and(|s| s == "redirect:"); out.sql = sql; out.fact = None; out.class = None; out.func = None; out.whole = false; out.fields = None; out.closed = false;
        if self.lang(fr.m) == Lang::Php && out.tag && !sql && out.tag_at.is_none() && out.open() && state(&out, HTML) & (VISITOR | PARAM) != 0 {
            out.tag_at = Some((fr.m, ln));
            if out.src.is_some() && out.safe & HTML == 0 && !fr.data { self.hit(Bad::Html, &out, ln, true, fr); }
        }
        if sql {
            let s = state(&out, SQL);
            *self.spots.entry((fr.m, ln, Bad::Sql)).or_insert(0) |= s;
            if at != ln { *self.spots.entry((fr.m, at, Bad::Sql)).or_insert(0) |= s; }
            self.need(fr, ln, Bad::Sql, &out);
            if sql_new {
                out.sql_at = Some((fr.m, at));
                // It reads as SQL, but nothing has run it yet: worth showing only if that is all we learn.
                if is_sql(&words) && out.src.is_some() && out.safe & SQL == 0 { self.hit(Bad::Sql, &out, at, true, fr); }
            }
        }
        out
    }

    fn need(&mut self, fr: &Frame, ln: u32, bad: Bad, v: &Val) {
        let Some(f) = fr.f else { return };
        let bit = bad.about().bit;
        for p in &v.par { if p.2 & bit == 0 && p.0 != THIS { let e = self.needs.entry((fr.m, ln, bad)).or_default(); if !e.contains(&(f, p.0)) && e.len() < 8 { e.push((f, p.0)); } } }
    }

    fn hit(&mut self, bad: Bad, v: &Val, ln: u32, weak: bool, fr: &Frame) {
        let Some(t) = &v.src else { return };
        if bad == Bad::Url && !t.server { return; }
        let mut steps = t.steps.clone();
        steps.push(Step { file: fr.m, line: ln, what: bad.about().does.into() });
        self.hits.push(Hit { bad, file: fr.m, line: ln, steps, weak: weak || v.weak || v.safe & DOUBT != 0 });
    }

    /// A value has reached a dangerous spot.
    fn check(&mut self, bad: Bad, v: &Val, ln: u32, fr: &mut Frame) {
        let v = v.flat();
        let bit = bad.about().bit;
        let s = state(&v, bit);
        let (file, line) = match bad { Bad::Sql => v.sql_at, Bad::Html => v.tag_at, _ => None }.unwrap_or((fr.m, ln));
        *self.spots.entry((file, line, bad)).or_insert(0) |= s;
        if let (Bad::Html, true, Some(r)) = (bad, s & UNKNOWN != 0, &v.raw) { let r = match self.raws.get(&(file, line)) { Some(o) => both(&Some(o.clone()), &Some(r.clone())).unwrap(), None => r.clone() }; self.raws.insert((file, line), r); }
        if file == fr.m { self.need(fr, line, bad, &v); }
        if s & VISITOR != 0 {
            if let Some(t) = &v.src { if !(bad == Bad::Url && !t.server) {
                let mut steps = t.steps.clone();
                steps.push(Step { file, line, what: bad.about().does.into() });
                self.hits.push(Hit { bad, file, line, steps, weak: v.weak || v.safe & DOUBT != 0 });
            } }
        }
        for p in &v.par {
            if p.2 & bit != 0 || fr.open.len() > 60 { continue; }
            if fr.open.iter().any(|o| o.par == p.0 && o.field == p.1 && o.bad == bad && o.line == line && o.file == file) { continue; }
            fr.open.push(Open { par: p.0, field: p.1.clone(), safe: p.2, bad, file, line, steps: vec![Step { file, line, what: bad.about().does.into() }], weak: v.weak });
        }
    }

    fn put(&mut self, t: &'a Expr, v: Val, fr: &mut Frame) {
        match &t.k {
            K::Var(n) if !n.contains('.') => {
                fr.env.ok.retain(|k, _| !(k == n || (k.starts_with(n.as_str()) && k[n.len()..].starts_with('.'))));
                fr.env.vars.insert(n.as_str().into(), v);
            }
            K::Typed(_, x) => self.put(x, v, fr),
            K::Many(l) if l.len() == 1 => self.put(&l[0], v, fr),
            K::List(l) => { for (i, x) in l.iter().enumerate() { let y = self.element(&v, Some(&Val::of(Fact::N(i as f64)))); self.put(x, y, fr); } }
            K::Dict(l) => { for (k, x) in l { let y = match k { Some(k) => { self.get(&v, k) } None => v.clone() }; self.put(x, y, fr); } }
            _ => {
                // a.b.c = v, a['k'] = v
                let mut keys: Vec<Option<String>> = Vec::new();
                let mut at = t;
                let dotted;
                let root: &str = loop {
                    match &at.k {
                        K::Member(o, m) => { keys.push(Some(m.clone())); at = o; }
                        K::Index(o, i) => { let k = self.x(i, fr); keys.push(match &k.fact { Some(Fact::S(s)) => Some(s.to_string()), Some(Fact::N(n)) => Some(n.to_string()), _ => None }); at = o; }
                        K::Var(n) => { match n.split_once('.') { Some((a, b)) => { keys.push(Some(b.to_string())); dotted = a.to_string(); break &dotted; } None => break n } }
                        _ => return,
                    }
                };
                let p = path(t).unwrap_or_default();
                fr.env.ok.remove(&p);
                keys.reverse();
                let old = fr.env.vars.get(root).cloned().unwrap_or(Val::new());
                let new = store(&old, &keys, v);
                fr.env.vars.insert(root.into(), new);
            }
        }
    }

    fn var(&mut self, n: &str, fr: &mut Frame) -> Val {
        if let Some((a, b)) = n.split_once('.') { let o = self.var(a, fr); return self.field(&o, a, b, fr); }
        if let Some(v) = fr.env.vars.get(n) { return v.clone(); }
        // Java, C#, Ruby: a field used by its bare name.
        if !fr.class.is_empty() { if let Some(me) = fr.env.vars.get("this") { if let Some(x) = me.fields.as_ref().and_then(|f| f.get(n)) { return x.clone(); } } }
        if let Some(c) = self.class_fields.get(&(fr.class.clone(), n.to_string())) { return c.clone(); }
        // SOME_NAME from another file: a constant.
        if n.len() > 2 && n.chars().any(|c| c.is_ascii_uppercase()) && !n.chars().any(|c| c.is_lowercase()) { return Val::fixed(); }
        if self.classes.contains(n) { return Val { class: Some(n.into()), ..Val::new() }; }
        let i = self.mods[fr.m as usize].imports.iter().find(|i| i.local == n);
        if let Some(i) = i { if let Some(m) = self.module(fr.m, &i.from) { if m != fr.m { let e = self.top(m); if let Some(v) = e.vars.get(i.name.as_str()) { return v.clone(); } } } }
        Val::new()
    }

    fn field(&mut self, o: &Val, on: &str, m: &str, fr: &Frame) -> Val {
        let known = o.fields.as_ref().is_some_and(|f| f.contains_key(m));
        if !known && on == "this" { if let Some(v) = self.class_fields.get(&(fr.class.clone(), m.to_string())) { return v.clone(); } }
        self.get(o, m)
    }

    fn x(&mut self, x: &'a Expr, fr: &mut Frame) -> Val {
        if self.stop() { return Val::new(); }
        let l = self.lang(fr.m);
        if matches!(x.k, K::Var(_) | K::Member(..) | K::Index(..) | K::Call(..)) {
            if let Some(p) = path(x) {
                if let Some((whole, server)) = source(l, &p) {
                    if self.may_be_request(&p, fr) {
                        if let K::Call(_, a) = &x.k { for y in a { self.x(&y.e, fr); } }
                        let mut safe = fr.env.ok.get(&p).copied().unwrap_or(0);
                        if own_address(&p) || first_text(x).is_some_and(|k| k.eq_ignore_ascii_case("referer") || k.eq_ignore_ascii_case("referrer")) { safe |= REDIR | URL; }
                        let what = if let Some(k) = first_text(x) { format!("reads {}", show(&p, l, Some(k))) } else { format!("reads {}", show(&p, l, None)) };
                        return Val { src: Some(Rc::new(Trail { server, steps: vec![Step { file: fr.m, line: x.line, what }] })), safe, whole, fixed: false, ..Val::new() };
                    }
                }
                if !fr.env.ok.is_empty() && !matches!(x.k, K::Call(..)) {
                    if let Some(b) = fr.env.ok.get(&p).copied() { let v = self.x2(x, fr); return v.clean(b); }
                }
            }
        }
        self.x2(x, fr)
    }

    /// `request` is sometimes a library that sends requests, or some object of the project's own.
    fn may_be_request(&mut self, p: &str, fr: &Frame) -> bool {
        let root = p.split(['.', '(']).next().unwrap_or("");
        let l = self.lang(fr.m);
        if l == Lang::Php && root.starts_with('_') { return true; }
        if let Some(v) = fr.env.vars.get(root) {
            if v.fixed || v.fields.is_some() && l != Lang::Php { return false; }
            if l == Lang::Go { if let Some(c) = &v.class { return re!(r"Request|Context|Ctx").is_match(c); } }
            if matches!(l, Lang::Java) { if let Some(c) = &v.class { return re!(r"(?i)request|context|exchange").is_match(c); } }
            return true;
        }
        if l == Lang::Js { return !self.mods[fr.m as usize].imports.iter().any(|i| i.local == root); }
        true
    }

    fn x2(&mut self, x: &'a Expr, fr: &mut Frame) -> Val {
        let ln = x.line;
        match &x.k {
            K::Str(s) => Val::text(s),
            K::Num(n) => Val::of(Fact::N(*n)),
            K::Bool(b) => Val::of(Fact::B(*b)),
            K::Regex(s) => Val { class: Some("regex".into()), ..Val::text(s) },
            K::Null | K::Const(_) => Val::fixed(),
            K::Unknown => Val::new(),
            K::Var(n) => {
                let known = fr.env.vars.contains_key(n.as_str());
                let v = self.var(n, fr);
                // Ruby: a bare word may be a method of this class.
                if !known && !v.open() && self.lang(fr.m) == Lang::Ruby { if let Some(at) = self.method(&fr.class, n, fr.m) { return self.apply(at, vec![], None, ln, n, fr); } }
                v
            }
            K::Member(o, m) => { let ov = self.x(o, fr); if harmless(m) && !ov.fields.as_ref().is_some_and(|f| f.contains_key(m)) && matches!(m.as_str(), "length" | "size" | "Length" | "Count") { return Val::number(); } let on = path(o).unwrap_or_default(); self.field(&ov, &on, m, fr) }
            K::Index(o, i) => {
                let ov = self.x(o, fr);
                let iv = self.x(i, fr);
                // _FILES['x']['tmp_name'] is chosen by PHP, not by the visitor.
                if iv.str() == Some("tmp_name") { return Val::new(); }
                if ov.str().is_none() && iv.str().is_some() { let k = iv.str().unwrap().to_string(); return self.get(&ov, &k); }
                // globals()[x], window[x](): the visitor picks what is called
                if iv.src.is_some() && path(o).is_some_and(|p| matches!(p.as_str(), "globals()" | "locals()" | "vars()") || p.ends_with("__globals__")) { self.check(Bad::Code, &iv, ln, fr); }
                self.element(&ov, Some(&iv))
            }
            K::Join(v) => {
                // What was joined into some other text earlier is not a part of this page.
                let parts: Vec<(Val, u32)> = v.iter().map(|p| { let mut x = self.x(p, fr); if !x.tag { x.raw = None; } (x, p.line) }).collect();
                let mut raw = Raw::default();
                for (x, (p, _)) in v.iter().zip(&parts) {
                    if p.fact.is_some() || p.open() { continue; }
                    if p.washed & HTML != 0 { raw.escapes = true; continue; }
                    if p.fixed || p.raw.is_some() { continue; }
                    match path(x) { Some(n) if !n.ends_with(')') && n.len() < 60 => if !raw.names.contains(&n) { raw.names.push(n) }, _ => raw.unclear = true }
                }
                let mut j = self.join(parts, ln, fr);
                if raw != Raw::default() { j.raw = both(&j.raw, &Some(Rc::new(raw))); }
                j
            }
            K::Math(op, a, b) => { let (p, q) = (self.x(a, fr), self.x(b, fr)); if let (Some(Fact::N(p)), Some(Fact::N(q))) = (&p.fact, &q.fact) { let r = match op { '-' => p - q, '*' => p * q, '/' => (p / q).trunc(), '%' => p % q, _ => return Val::number() }; return Val::of(Fact::N(r)); } if *op == '?' && (p.str().is_some() || q.str().is_some()) { return p.or(&q); } if *op == '/' && (q.str().is_some() || p.open() || q.open() || p.class.as_deref() == Some("Path")) { let c = p.class.clone(); return Val { class: c, ..p.or(&q).plain() }; } Val::number() }
            K::Cmp(op, a, b) => {
                let (p, q) = (self.x(a, fr), self.x(b, fr));
                let r = match (&p.fact, &q.fact) {
                    (Some(Fact::N(p)), Some(Fact::N(q))) => match op { Op::Eq => Some(p == q), Op::Ne => Some(p != q), Op::Lt => Some(p < q), Op::Gt => Some(p > q), Op::Le => Some(p <= q), Op::Ge => Some(p >= q), _ => None },
                    (Some(Fact::S(p)), Some(Fact::S(q))) if fr.loops == 0 => match op { Op::Eq => Some(p == q), Op::Ne => Some(p != q), Op::In => Some(q.contains(&**p)), Op::NotIn => Some(!q.contains(&**p)), _ => None },
                    _ => None,
                };
                match r { Some(b) if fr.loops == 0 => Val::of(Fact::B(b)), _ => Val::number() }
            }
            K::Not(a) => { let v = self.x(a, fr); match v.fact { Some(Fact::B(b)) => Val::of(Fact::B(!b)), _ => Val::number() } }
            K::And(a, b) => {
                let p = self.x(a, fr);
                if let Some(Fact::B(false)) = p.fact { return p; }
                let keep = fr.env.clone();
                self.learn(a, true, fr);
                let q = self.x(b, fr);
                fr.env.ok = keep.ok;
                if matches!((&p.fact, &q.fact), (Some(Fact::B(true)), Some(Fact::B(_)))) { return q; }
                let mut r = q; r.fact = None; r
            }
            K::Or(a, b) => { let p = self.x(a, fr); if let Some(Fact::B(true)) = p.fact { return p; } let keep = fr.env.ok.clone(); self.learn(a, false, fr); let q = self.x(b, fr); fr.env.ok = keep; let mut r = p.or(&q); if p.fact != q.fact { r.fact = None; } r }
            K::If(c, a, b) => {
                let v = self.x(c, fr);
                match v.fact { Some(Fact::B(true)) => return self.x(a, fr), Some(Fact::B(false)) => return self.x(b, fr), _ => {} }
                let keep = fr.env.ok.clone();
                self.learn(c, true, fr);
                let p = self.x(a, fr);
                fr.env.ok = keep.clone();
                self.learn(c, false, fr);
                let q = self.x(b, fr);
                fr.env.ok = keep;
                p.or(&q)
            }
            K::List(v) => {
                let mut m = BTreeMap::new();
                let mut fixed = true;
                for (i, y) in v.iter().enumerate() { let r = self.x(y, fr); fixed &= r.fixed; if i < 200 { m.insert(i.to_string(), r); } }
                Val { fixed, fields: Some(Rc::new(m)), class: Some("list".into()), closed: true, ..Val::new() }
            }
            K::Dict(v) => {
                let mut m = BTreeMap::new();
                let mut rest = Val { fixed: true, ..Val::new() };
                let mut open = false;
                let mut fixed = true;
                for (k, y) in v { let r = self.x(y, fr); fixed &= r.fixed; match k { Some(k) => { m.insert(k.clone(), r); } None => { open = true; rest = rest.or(&r.flat()); } } }
                rest.fixed = fixed; rest.fact = None; rest.func = None; rest.sql = false;
                Val { fields: Some(Rc::new(m)), class: Some("dict".into()), closed: !open, ..rest }
            }
            K::Func(id) => {
                let at = (fr.m, *id as u32);
                let f = self.f(at);
                if (f.name.is_empty() || f.inner) && !self.busy.contains(&at) { self.busy.insert(at); self.inline(at, fr, vec![]); self.busy.remove(&at); }
                Val { func: Some(at), ..Val::new() }
            }
            K::ToNum(a) => { let v = self.x(a, fr); if let Some(Fact::N(_)) = v.fact { return v; } Val::number() }
            K::Typed(t, a) => { let mut v = self.x(a, fr); if super::lower::is_number(t) { return if v.fact.is_some() { v } else { Val::number() }; } if v.class.is_none() || !matches!(a.k, K::New(..)) { v.class = Some(t.split(['<', '|']).next().unwrap_or("").trim_start_matches(['*', '?', '&', '[', ']']).trim().into()); } v }
            K::Set(t, val, add) => {
                let v = self.x(val, fr);
                // const { query, body } = req
                if let (K::Dict(d), Some(p)) = (&t.k, path(val)) {
                    let mut left = Vec::new();
                    for (k, y) in d { match k.as_ref().and_then(|k| source(self.lang(fr.m), &format!("{p}.{k}")).filter(|_| self.may_be_request(&p, fr)).map(|s| (k, s))) { Some((k, (whole, server))) => { let src = Some(Rc::new(Trail { server, steps: vec![Step { file: fr.m, line: ln, what: format!("reads {p}.{k}") }] })); self.put(y, Val { src, safe: 0, whole, ..Val::new() }, fr); } None => left.push((k, y)) } }
                    if left.len() < d.len() { for (k, y) in left { let w = match k { Some(k) => self.get(&v, k), None => v.clone() }; self.put(y, w, fr); } return v; }
                }
                self.assign(t, &v, ln, fr);
                if let (K::Var(n), K::Call(c, a) ) = (&t.k, &val.k) { if a.len() == 1 && path(c).is_some_and(|p| matches!(last(&p), "urlparse" | "urlsplit" | "parse" | "parse_url" | "URI")) { if let Some(x) = path(&a[0].e) { fr.env.from.insert(n.clone(), x); } } }
                if let (K::Var(n), K::New(c, a)) = (&t.k, &strip(val).k) { if a.len() == 1 && matches!(c.as_str(), "URL" | "URI" | "Uri" | "java.net.URL" | "java.net.URI") { if let Some(x) = path(&a[0].e) { fr.env.from.insert(n.clone(), x); } } }
                let v = if *add { let old = self.x(t, fr); if old.class.as_deref() == Some("list") || v.class.as_deref() == Some("list") { grow(&old, &v) } else { self.join(vec![(old, t.line), (v, val.line)], ln, fr) } } else { v };
                self.put(t, v.clone(), fr);
                v
            }
            K::Shell(a) => { let v = self.x(a, fr); self.check(Bad::Cmd, &v, ln, fr); Val::new() }
            K::Include(a) => { let v = self.x(a, fr); self.check(Bad::Include, &v, ln, fr); self.include(a, fr); Val::new() }
            K::Stop(v) => { for y in v { let r = self.x(y, fr); if self.lang(fr.m) == Lang::Php && !fr.data { self.check(Bad::Html, &r, ln, fr); } } Val::new() }
            K::Many(v) => { let mut r: Option<Val> = None; for y in v { let q = self.x(y, fr); r = Some(match r { Some(p) => p.or(&q), None => q }); } let mut r = r.unwrap_or(Val::new()); if v.len() > 1 { r.fact = None; } r }
            K::New(c, args) => self.make(c, args, ln, fr),
            K::Call(c, args) => self.call(c, args, ln, fr),
        }
    }

    // ---------------------------------------------------------------- calls

    /// The file an import points at.
    fn module(&self, m: u32, from: &str) -> Option<u32> {
        let here = &self.mods[m as usize];
        let dir = crate::util::dirname(&here.rel);
        match here.lang {
            Lang::Js => {
                let base = if from.starts_with('.') { tidy(&format!("{dir}/{from}")) } else if let Some(r) = from.strip_prefix("@/").or(from.strip_prefix("~/")).or(from.strip_prefix("src/")) { r.to_string() } else { return None };
                let ends = ["", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", "/index.js", "/index.ts", "/index.tsx"];
                let base = base.trim_end_matches(".js");
                for x in ends { if let Some(i) = self.files.get(format!("{base}{x}").as_str()) { return Some(*i); } }
                if !from.starts_with('.') { for (f, i) in &self.files { for x in &ends[1..] { if f.ends_with(&format!("/{base}{x}")) { return Some(*i); } } } }
                None
            }
            Lang::Py => {
                let dots = from.chars().take_while(|c| *c == '.').count();
                let name = from[dots..].replace('.', "/");
                if dots > 0 { let mut d = dir.to_string(); for _ in 1..dots { d = crate::util::dirname(&d).to_string(); } let b = tidy(&format!("{d}/{name}")); return self.files.get(format!("{b}.py").as_str()).or(self.files.get(format!("{b}/__init__.py").as_str())).copied(); }
                let mut d = dir.to_string();
                loop {
                    let b = if d.is_empty() || d == "." { name.clone() } else { format!("{d}/{name}") };
                    if let Some(i) = self.files.get(format!("{b}.py").as_str()).or(self.files.get(format!("{b}/__init__.py").as_str())) { return Some(*i); }
                    if d.is_empty() || d == "." { return None; }
                    d = crate::util::dirname(&d).to_string();
                }
            }
            _ => None,
        }
    }

    fn method(&self, class: &str, name: &str, m: u32) -> Option<At> {
        if class.is_empty() { return None; }
        let v = self.names.get(name)?;
        let mut fit = v.iter().filter(|a| self.f(**a).class == class);
        let first = *fit.next()?;
        Some(v.iter().find(|a| a.0 == m && self.f(**a).class == class).copied().unwrap_or(first))
    }

    /// Which of the project's own functions is being called?
    fn find(&mut self, c: &Expr, recv: Option<&Val>, args: usize, fr: &Frame) -> Option<(At, bool)> {
        let l = self.lang(fr.m);
        match &c.k {
            K::Var(n) => {
                if let Some(at) = fr.env.vars.get(n.as_str()).and_then(|v| v.func) { return Some((at, true)); }
                let v = self.names.get(n.as_str());
                if let Some(at) = v.and_then(|v| v.iter().find(|a| a.0 == fr.m && (self.f(**a).class.is_empty() || matches!(l, Lang::Java | Lang::Cs | Lang::Ruby) && *self.f(**a).class == *fr.class) && !self.f(**a).inner)) { return Some((*at, true)); }
                // Older browser code wraps everything in one function, so its helpers are all "inside" it.
                if matches!(l, Lang::Js | Lang::Py) && !fr.env.vars.get(n.as_str()).is_some_and(|v| v.open()) {
                    let mut here = v.into_iter().flatten().filter(|a| a.0 == fr.m && self.f(**a).class.is_empty());
                    if let (Some(at), None) = (here.next(), here.next()) { return Some((*at, true)); }
                }
                if let Some(i) = self.mods[fr.m as usize].imports.iter().find(|i| i.local == *n) {
                    let to = self.module(fr.m, &i.from)?;
                    let want = if matches!(i.name.as_str(), "default" | "*") { None } else { Some(i.name.as_str()) };
                    let f = &self.mods[to as usize].funcs;
                    let j = match want { Some(w) => f.iter().position(|f| f.name == w && !f.inner), None => f.iter().position(|f| f.name == "exports" || f.name == "default").or_else(|| f.iter().position(|f| f.name == *n && !f.inner)).or_else(|| if f.iter().filter(|f| !f.inner && !f.name.is_empty()).count() == 1 { f.iter().position(|f| !f.inner && !f.name.is_empty()) } else { None }) };
                    if let Some(j) = j { return Some(((to, j as u32), true)); }
                    // re-exported from an index file
                    return want.and_then(|w| self.only(w, args)).map(|a| (a, false));
                }
                if matches!(l, Lang::Php | Lang::Go | Lang::Ruby) || !fr.class.is_empty() {
                    let v = v?;
                    if l == Lang::Go { let d = crate::util::dirname(&self.mods[fr.m as usize].rel); return v.iter().find(|a| crate::util::dirname(&self.mods[a.0 as usize].rel) == d && self.f(**a).class.is_empty()).map(|a| (*a, true)); }
                    if l == Lang::Php { return v.iter().find(|a| self.f(**a).class.is_empty() && self.lang(a.0) == l).map(|a| (*a, true)); }
                    if l == Lang::Ruby { return self.only(n, args).map(|a| (a, false)); }
                }
                None
            }
            K::Member(o, n) => {
                if let Some(at) = recv.and_then(|r| r.fields.as_ref()).and_then(|f| f.get(n)).and_then(|v| v.func) { return Some((at, true)); }
                if let Some(c) = recv.and_then(|r| r.class.clone()) { if let Some(at) = self.method(&c, n, fr.m) { return Some((at, true)); } }
                if let K::Var(r) = &o.k {
                    if r == "this" { if let Some(at) = self.method(&fr.class, n, fr.m) { return Some((at, true)); } }
                    if let Some(at) = self.method(r, n, fr.m) { return Some((at, true)); }
                }
                if let Some(p) = path(o) {
                    if let Some(i) = self.mods[fr.m as usize].imports.iter().find(|i| i.local == p) {
                        let from = if i.name == "*" || i.name == "default" || l == Lang::Js { i.from.clone() } else { format!("{}.{}", i.from, i.name) };
                        if let Some(to) = self.module(fr.m, &from) { if let Some(j) = self.mods[to as usize].funcs.iter().position(|f| f.name == *n && !f.inner) { return Some(((to, j as u32), true)); } }
                        else if l == Lang::Py { if let Some(at) = self.method(&i.name, n, fr.m) { return Some((at, true)); } }
                        // Somebody else's library.
                        if !i.from.starts_with(['.', '@', '~']) && l != Lang::Py { return None; }
                    }
                    if l == Lang::Go { if let Some(i) = self.mods[fr.m as usize].imports.iter().find(|i| i.local == p) { let d = i.from.rsplit('/').next().unwrap_or("").to_string(); return self.names.get(n.as_str()).and_then(|v| v.iter().find(|a| self.f(**a).class.is_empty() && crate::util::dirname(&self.mods[a.0 as usize].rel).ends_with(d.as_str()))).map(|a| (*a, true)); } }
                }
                // Only one thing in the whole project has this name.
                if n.len() < 4 || common(n) { return None; }
                self.only(n, args).map(|a| (a, false))
            }
            _ => None,
        }
    }

    fn only(&self, n: &str, args: usize) -> Option<At> {
        let v = self.names.get(n)?;
        let fit: Vec<At> = v.iter().filter(|a| !self.f(**a).inner && (self.f(**a).params.len() >= args || self.f(**a).params.iter().any(|p| p.rest))).copied().collect();
        if fit.len() == 1 && !common(n) { Some(fit[0]) } else { None }
    }

    /// Use a function's summary at one of its calls.
    fn apply(&mut self, at: At, args: Vec<(Option<String>, Val)>, me: Option<Val>, ln: u32, name: &str, fr: &mut Frame) -> Val {
        let f = self.f(at);
        let s = self.summary(at);
        let mut slot: HashMap<u8, Val> = HashMap::new();
        if let Some(m) = me { slot.insert(THIS, m); }
        let mut i = 0;
        for (n, v) in args {
            let k = match &n { Some(n) => f.params.iter().position(|p| p.name == *n), None => { let k = i; i += 1; if k < f.params.len() { Some(k) } else { f.params.iter().position(|p| p.rest) } } };
            let Some(k) = k else { continue };
            if f.params[k].rest { let old = slot.remove(&(k as u8)); let v = v.flat(); slot.insert(k as u8, match old { Some(o) => o.or(&v), None => v }); } else { slot.insert(k as u8, v); }
        }
        for (k, v) in &slot { if *k != THIS { let st = state(&v.flat(), 0xffff & !DOUBT & !QUOTED); let st = if v.src.is_some() && v.safe & ALL != ALL { VISITOR } else { st }; *self.given.entry((at, *k)).or_insert(0) |= st; } }
        let pick = |p: u8, field: &Field| -> Option<Val> {
            let v = slot.get(&p)?;
            // Still only that one field when the object is itself something we were handed.
            let only = |mut x: Val, k: &Rc<str>| { for p in &mut x.par { if p.1.is_none() { p.1 = Some(k.clone()); } } x };
            Some(match (field, &v.fields) { (Some(k), Some(f)) => match f.get(&**k) { Some(x) => x.flat(), None if v.closed => Val::fixed(), None => only(Val { fields: None, ..v.clone() }, k) }, (Some(k), None) => only(v.flat(), k), _ => v.flat() })
        };
        for o in &s.open {
            let Some(v) = pick(o.par, &o.field) else { continue };
            let v = v.clean(o.safe);
            let bit = o.bad.about().bit;
            let step = Step { file: fr.m, line: ln, what: format!("passes it to {name}()") };
            if let (Some(t), true) = (&v.src, v.safe & bit == 0) {
                if !(o.bad == Bad::Url && !t.server) {
                    let mut steps = t.steps.clone();
                    steps.push(step.clone());
                    steps.extend(o.steps.iter().cloned());
                    steps.dedup();
                    self.hits.push(Hit { bad: o.bad, file: o.file, line: o.line, steps, weak: o.weak || v.weak || v.safe & DOUBT != 0 });
                }
            }
            for p in &v.par {
                if p.2 & bit != 0 || fr.open.len() > 60 || o.steps.len() > 7 { continue; }
                if fr.open.iter().any(|q| q.par == p.0 && q.field == p.1 && q.bad == o.bad && q.line == o.line && q.file == o.file) { continue; }
                let mut steps = vec![step.clone()];
                steps.extend(o.steps.iter().cloned());
                fr.open.push(Open { par: p.0, field: p.1.clone(), safe: p.2, bad: o.bad, file: o.file, line: o.line, steps, weak: o.weak || v.weak });
            }
        }
        match &s.ret { Some(r) => subst(r, &pick, 0), None => Val::new() }
    }

    fn make(&mut self, c: &'a str, args: &'a [Arg], ln: u32, fr: &mut Frame) -> Val {
        let l = self.lang(fr.m);
        let vals: Vec<(Option<String>, Val)> = args.iter().map(|a| (a.name.clone(), self.x(&a.e, fr))).collect();
        let short = c.rsplit(['.', '\\']).next().unwrap_or(c);
        let first = vals.first().map(|v| v.1.clone());
        let mut all = Val { fixed: true, ..Val::new() };
        for (_, v) in &vals { all = all.or(&v.flat()); }
        if let Some(v) = &first {
            match (l, short) {
                (Lang::Js, "Function") => self.check(Bad::Code, &all, ln, fr),
                (Lang::Js, "RegExp") => self.check(Bad::Regex, v, ln, fr),
                (Lang::Java, "ProcessBuilder") => self.check(Bad::Cmd, &all, ln, fr),
                (Lang::Java, "File" | "FileInputStream" | "FileOutputStream" | "FileReader" | "FileWriter" | "RandomAccessFile" | "PrintWriter" | "ZipFile" | "FileSystemResource" | "UrlResource") => { let w = vals.last().map(|x| x.1.clone()).filter(|w| w.open()).unwrap_or(v.clone()); if !(short == "PrintWriter" && v.class.is_some()) { self.check(Bad::Path, &w, ln, fr) } }
                (Lang::Java, "ObjectInputStream" | "XMLDecoder") => self.check(Bad::Load, v, ln, fr),
                (Lang::Java, "HttpGet" | "HttpPost" | "HttpPut" | "HttpDelete" | "HttpHead") => self.check(Bad::Url, v, ln, fr),
                (Lang::Java, "RedirectView" | "ModelAndView") => { let mut w = v.clone(); if short == "ModelAndView" { w.safe |= if v.redirect { 0 } else { ALL }; if v.redirect { w.safe &= !REDIR; } } self.check(Bad::Redirect, &w, ln, fr) }
                (Lang::Java, "SearchControls") => {}
                (Lang::Cs, "SqlCommand" | "MySqlCommand" | "SqliteCommand" | "SQLiteCommand" | "NpgsqlCommand" | "OracleCommand" | "OleDbCommand" | "OdbcCommand" | "SqlDataAdapter" | "OracleDataAdapter" | "MySqlDataAdapter" | "SqliteDataAdapter" | "SQLiteDataAdapter" | "CommandDefinition") => self.check(Bad::Sql, v, ln, fr),
                (Lang::Cs, "ProcessStartInfo") => self.check(Bad::Cmd, &all, ln, fr),
                (Lang::Cs, "FileStream" | "StreamReader" | "StreamWriter" | "FileInfo" | "DirectoryInfo") if !matches!(v.class.as_deref(), Some("Stream")) => self.check(Bad::Path, v, ln, fr),
                (Lang::Cs, "RedirectResult") => self.check(Bad::Redirect, v, ln, fr),
                (Lang::Java, "ResponseEntity") if v.tag => self.check(Bad::Html, v, ln, fr),
                (Lang::Cs, "Uri") => {}
                (Lang::Cs, "HtmlString") => self.check(Bad::Html, v, ln, fr),
                (Lang::Cs, "DirectorySearcher") => self.check(Bad::Ldap, &all, ln, fr),
                (Lang::Cs, "Regex") => self.check(Bad::Regex, v, ln, fr),
                (Lang::Php, "SplFileObject" | "ZipArchive") => self.check(Bad::Path, v, ln, fr),
                (Lang::Php, "SoapClient") => self.check(Bad::Url, v, ln, fr),
                (Lang::Php, "RedirectResponse") => self.check(Bad::Redirect, v, ln, fr),
                (Lang::Php, "Response") if v.tag => self.check(Bad::Html, v, ln, fr),
                _ => {}
            }
        }
        // One of the project's own classes: what its constructor does with the values.
        let ctor = match l { Lang::Js => "constructor", Lang::Php => "__construct", _ => short };
        if self.classes.contains(short) {
            let mut fields = BTreeMap::new();
            if let Some(at) = self.method(short, ctor, fr.m) {
                self.apply(at, vals.clone(), None, ln, short, fr);
                let f = self.f(at);
                for s in &f.body { if let S::Do(Expr { k: K::Set(t, v, false), .. }) = s { if let (Some(p), K::Var(from)) = (path(t), &v.k) { if let Some(name) = p.strip_prefix("this.").or(if p.contains('.') { None } else { Some(p.as_str()) }) { if let Some(i) = f.params.iter().position(|p| p.name == *from) { if let Some((_, x)) = vals.get(i) { fields.insert(name.to_string(), x.clone()); } } } } } }
            }
            return Val { class: Some(short.into()), fields: if fields.is_empty() { None } else { Some(Rc::new(fields)) }, ..Val::new() };
        }
        let gentle = short == "Yaml" && args.iter().any(|a| matches!(&a.e.k, K::New(c, _) if c.ends_with("SafeConstructor")));
        let mut v = all.plain();
        v.class = Some(if gentle { "SafeYaml" } else { short }.into());
        v.fields = None;
        if let (Some(f), true) = (&first, matches!(short, "String" | "StringBuilder" | "StringBuffer" | "URL" | "Uri" | "URI" | "File")) { v.fact = f.fact.clone(); v.sql = f.sql; v.tag = f.tag; v.sql_at = f.sql_at; }
        if matches!(short, "ArrayList" | "LinkedList" | "Array" | "HashMap" | "Map" | "Object" | "List" | "Dictionary" | "Vector" | "TreeMap" | "LinkedHashMap" | "ArrayDeque" | "Set" | "HashSet") && args.is_empty() { v.fields = Some(Rc::new(BTreeMap::new())); v.closed = true; v.class = Some(if short.contains("Map") || short == "Dictionary" || short == "Object" { "dict" } else { "list" }.into()); v.fixed = true; }
        v
    }

    fn call(&mut self, c: &'a Expr, args: &'a [Arg], ln: u32, fr: &mut Frame) -> Val {
        let l = self.lang(fr.m);
        let p = path(c).unwrap_or_default();
        if p == "last of" { let mut r = Val::new(); for a in args { r = self.x(&a.e, fr); } return r; }
        let (recv, name): (Option<Val>, &str) = match &c.k { K::Member(o, m) => (Some(self.x(o, fr)), m.as_str()), K::Var(n) => (None, n.rsplit(['.', ':']).next().unwrap_or(n)), _ => { self.x(c, fr); (None, "") } };
        let on = if let K::Member(o, _) = &c.k { path(o).unwrap_or_default() } else { String::new() };
        // Values first; functions passed along are run with what this call hands them.
        let mut vals: Vec<(Option<String>, Val)> = Vec::with_capacity(args.len());
        let mut fns: Vec<(usize, At)> = Vec::new();
        for (i, a) in args.iter().enumerate() {
            if let K::Func(id) = &a.e.k { let at = (fr.m, *id as u32); fns.push((i, at)); vals.push((a.name.clone(), Val { func: Some(at), ..Val::new() })); } else { let v = self.x(&a.e, fr); vals.push((a.name.clone(), v)); }
        }
        let mut from_fn = None;
        for (_, at) in &fns {
            let mut given: Vec<Val> = Vec::new();
            let r = recv.clone().unwrap_or(Val::new());
            if re!(r"^(then|map|forEach|filter|reduce|each|flatMap|find|some|every|tap|each_with_index|collect|select|sort|for_each|subscribe|ifPresent|transform|catch|finally|inject|each_with_object|reject|sortBy|array_map|array_walk|array_filter|usort)$").is_match(name) { let mut v = if r.open() || r.fields.is_some() { r.flat() } else { vals.iter().map(|v| v.1.flat()).fold(Val::new(), |a, b| a.or(&b)) }; v.fact = None; v.class = None; v.func = None; if name == "reduce" { given.push(v.clone()); } given.push(v); }
            else if matches!(name, "addEventListener" | "on" | "once") && vals.first().and_then(|v| v.1.str()).is_some_and(|s| s == "message" && matches!(on.as_str(), "" | "window" | "self" | "globalThis" | "top") || re!(r"(?i)(^|\.)(socket|ws|sock|client|connection|conn|io|wss)$").is_match(&on)) && !matches!(vals[0].1.str(), Some("connection" | "connect" | "close" | "disconnect" | "error" | "open" | "listening" | "end")) {
                given.push(Val { src: Some(Rc::new(Trail { server: name != "addEventListener", steps: vec![Step { file: fr.m, line: ln, what: "receives a message someone else can send".into() }] })), safe: 0, ..Val::new() });
            }
            else if name == "on" && recv.as_ref().is_some_and(|r| r.src.is_some()) || re!(r"^_?req(uest)?$").is_match(&on) && name == "on" { given.push(Val { src: Some(Rc::new(Trail { server: true, steps: vec![Step { file: fr.m, line: ln, what: "reads the request body".into() }] })), safe: 0, ..Val::new() }); }
            if l == Lang::Php && (on == "Route" || on == "app" || on == "this.app") && matches!(name, "get" | "post" | "put" | "delete" | "patch" | "any" | "match") { if let Some(r) = vals.first().and_then(|v| v.1.str()).map(String::from) { for p in &self.f(*at).params { given.push(if r.contains(&format!("{{{}", p.name)) && p.ty != "int" { Val { src: Some(Rc::new(Trail { server: true, steps: vec![Step { file: fr.m, line: ln, what: format!("reads {} from the address", p.name) }] })), safe: 0, ..Val::new() } } else { Val { class: Some(p.ty.as_str().into()), ..Val::new() } }); } } }
            // list.map((x, i) => ...): the second one counts.
            if l == Lang::Js && given.len() <= 1 && matches!(name, "map" | "forEach" | "filter" | "flatMap" | "some" | "every" | "find") { if given.is_empty() { given.push(Val::new()); } given.push(Val::number()); }
            if self.busy.insert(*at) { from_fn = Some(self.inline(*at, fr, given)); self.busy.remove(at); }
        }
        let arg = |i: usize| -> Val { vals.iter().filter(|v| v.0.is_none() || matches!(l, Lang::Cs)).nth(i).map(|v| v.1.clone()).unwrap_or(Val::fixed()) };
        let kw = |k: &str| -> Option<Val> { vals.iter().find(|v| v.0.as_deref() == Some(k)).map(|v| v.1.clone()) };

        // sprintf(text, values) where the text is in a variable
        if matches!((l, name), (Lang::Go, "Sprintf") | (Lang::Php, "sprintf" | "vsprintf") | (Lang::Java, "format") if on.ends_with("String") || on.ends_with("MessageFormat")) || matches!((l, name), (Lang::Js, "format") | (Lang::Cs, "Format")) && recv.as_ref().is_none_or(|r| !r.open()) {
            let v: Vec<(Val, u32)> = vals.iter().map(|v| (v.1.clone(), ln)).collect();
            return self.join(v, ln, fr);
        }
        if name == "format" && l == Lang::Py { let mut v = vec![(recv.clone().unwrap_or(Val::new()), ln)]; v.extend(vals.iter().map(|v| (v.1.clone(), ln))); return self.join(v, ln, fr); }
        if name == "concat" && recv.is_some() && l != Lang::Php { let r = recv.clone().unwrap(); if r.class.as_deref() != Some("list") { let mut v = vec![(r, ln)]; v.extend(vals.iter().map(|v| (v.1.clone(), ln))); return self.join(v, ln, fr); } }

        let found = self.find(c, recv.as_ref(), args.len(), fr);
        let strict = matches!(found, Some((_, true)));
        if !strict {
            if matches!(name, "setHeader" | "header" | "set" | "type" | "setContentType" | "contentType" | "Header" | "writeHead" | "Set") && (l == Lang::Php || re!(r"(?i)res|w|reply|header|ctx|c$").is_match(&on)) && vals.iter().any(|v| { let f = v.1.flat(); v.1.str().or(f.str()).is_some_and(|s| re!(r"(?i)(application/|text/plain|image/|^json$|text/csv|octet-stream)").is_match(s)) || v.1.fields.as_ref().is_some_and(|m| m.values().any(|x| x.str().is_some_and(|s| re!(r"(?i)(application/|text/plain|image/)").is_match(s)))) }) { fr.data = true; }
            if self.sinks(l, &p, &on, name, recv.as_ref(), &vals, args, ln, fr) { return if matches!(name, "prepareStatement" | "prepare" | "createQuery") { Val { class: Some("stmt".into()), ..Val::new() } } else { Val::new() }; }
        }
        if fills(l, name) || (l == Lang::Go && matches!(name, "Decode" | "Unmarshal") && (recv.as_ref().is_some_and(|r| r.src.is_some()) || arg(0).src.is_some())) {
            if let Some(t) = args.last() {
                let from = recv.clone().filter(|r| r.src.is_some()).or(Some(arg(0)).filter(|a| a.src.is_some())).unwrap_or(Val { src: Some(Rc::new(Trail { server: true, steps: vec![Step { file: fr.m, line: ln, what: "reads the request body".into() }] })), safe: 0, ..Val::new() });
                self.put(&t.e, from.plain(), fr);
            }
            return Val::new();
        }
        // Only the interface is known: try every class that implements it.
        if found.is_none() && recv.is_some() && !common(name) {
            let several = self.names.get(name).filter(|v| (2..=4).contains(&v.len()) && v.iter().all(|a| !self.f(*a).class.is_empty() && !self.f(*a).inner && self.f(*a).params.len() >= args.len() && self.lang(a.0) == l)).cloned();
            if let (Some(all), true) = (several, recv.as_ref().is_some_and(|r| r.class.is_none())) {
                let mut r: Option<Val> = None;
                for at in all { if self.busy.contains(&at) { continue; } let v = self.apply(at, vals.clone(), recv.clone(), ln, name, fr); r = Some(match r { Some(p) => p.or(&v), None => v }); }
                if let Some(r) = r { return r; }
            }
            if let Some(k) = recv.as_ref().and_then(|r| r.class.as_ref()).and_then(|c| self.kinds.get(c.rsplit('.').next().unwrap_or(""))).cloned() {
                let all: Vec<At> = k.iter().take(6).filter_map(|c| self.method(c, name, fr.m)).filter(|at| !self.busy.contains(at)).collect();
                let mut r: Option<Val> = None;
                for at in all { let v = self.apply(at, vals.clone(), recv.clone(), ln, name, fr); r = Some(match r { Some(p) => p.or(&v), None => v }); }
                if let Some(r) = r { return r; }
            }
        }
        if let Some((at, _)) = found {
            // Deep down, what a helper does in general is good enough, and it is worked out only once.
            if self.f(at).inner && (fr.depth < 4 || self.busy.contains(&at) && !self.memo.contains_key(&at)) { let v = vals.into_iter().map(|v| v.1).collect(); return self.inline(at, fr, v); }
            if !self.busy.contains(&at) || self.memo.contains_key(&at) {
                let shown = if on.is_empty() || on == "this" { name.to_string() } else { format!("{}.{name}", on.rsplit('.').next().unwrap_or("")) };
                return self.apply(at, vals, recv, ln, &shown, fr);
            }
        }
        // A check that stops the request: assertSafe(x)
        if re!(r"(?i)^(validate|assert|ensure|check|verify|require)[A-Z_]").is_match(name) { for a in args { if let Some(p) = path(&a.e) { *fr.env.ok.entry(p).or_insert(0) |= DOUBT; } } }

        let bits = cleans(l, &p, name);
        let mut all = Val { fixed: true, ..Val::new() };
        for (_, v) in &vals { all = all.or(&Val { func: None, ..v.flat() }); }
        if bits == ALL { return if vals.iter().any(|v| v.1.src.is_some()) || recv.as_ref().is_some_and(|r| r.src.is_some()) || harmless(name) { Val::number() } else { Val::new() }; }
        if bits != 0 {
            let mut v = if recv.as_ref().is_some_and(|r| r.open()) && !all.open() { recv.clone().unwrap() } else { all };
            v = v.clean(bits); v.class = None; v.fact = None; v.func = None;
            return v;
        }
        // Adding to a list, a map or a string builder changes the thing itself.
        if let (Some(r), K::Member(o, _)) = (&recv, &c.k) {
            if collects(name) && !vals.is_empty() {
                let mut done = None;
                if r.class.as_deref() == Some("dict") || matches!(name, "put" | "set" | "setdefault" | "setProperty") {
                    if vals.len() == 3 && name == "set" { let k = |i: usize| vals[i].1.str().map(String::from); done = Some(store(r, &[k(0), k(1)], vals[2].1.clone())); }
                    else if vals.len() == 2 { let v = vals[1].1.clone(); done = Some(match vals[0].1.str() { Some(k) => store(r, &[Some(k.to_string())], v), None => store(r, &[None], v) }); }
                    else if name == "update" { done = Some(r.or(&vals[0].1)); }
                } else if r.class.as_deref() == Some("list") || r.fields.is_some() {
                    done = Some(if matches!(name, "insert" | "unshift" | "addFirst") || name == "add" && vals.len() == 2 { let mut x = r.or(&all); x.fields = None; x.closed = false; x } else { let mut x = r.clone(); for (_, v) in &vals { x = if matches!(name, "extend" | "addAll" | "update") { grow(&x, v) } else { grow(&x, &one(v.clone())) }; } x });
                } else if name == "write" && matches!(r.class.as_deref(), Some("StringIO" | "BytesIO" | "StringWriter" | "ByteArrayOutputStream" | "PrintWriter")) && !matches!(r.class.as_deref(), Some("PrintWriter")) || matches!(name, "append" | "Append" | "AppendLine" | "AppendFormat" | "WriteString" | "insert" | "concat") {
                    let mut parts = vec![(r.clone(), ln)]; parts.extend(vals.iter().map(|v| (v.1.clone(), ln)));
                    let mut j = self.join(parts, ln, fr); j.class = r.class.clone(); done = Some(j);
                } else if all.open() && !matches!(name, "write" | "update" | "store" | "set") { done = Some(r.or(&all)); }
                if let Some(v) = done { let mut root = &**o; while let K::Call(c, _) = &root.k { match &c.k { K::Member(o2, _) => root = o2, _ => break } } if matches!(root.k, K::Var(_) | K::Member(..) | K::Index(..)) { self.put(root, v.clone(), fr); } if !matches!(name, "add" | "push" | "put") { return v; } return Val::new(); }
            }
            // list.remove(0), list.pop(0), arr.shift()
            if r.class.as_deref() == Some("list") && r.closed && (matches!(name, "remove" | "pop") && matches!(arg(0).fact, Some(Fact::N(_))) && !vals.is_empty() || name == "shift") {
                let n = if name == "shift" { 0 } else if let Some(Fact::N(n)) = arg(0).fact { n as usize } else { 0 };
                let f = r.fields.as_ref().unwrap();
                let v: Vec<Val> = (0..f.len()).filter_map(|i| f.get(&i.to_string()).cloned()).collect();
                if n < v.len() { let gone = v[n].clone(); let m: BTreeMap<String, Val> = v.into_iter().enumerate().filter(|(i, _)| *i != n).enumerate().map(|(i, (_, v))| (i.to_string(), v)).collect(); self.put(o, Val { fields: Some(Rc::new(m)), ..r.clone() }, fr); return gone; }
            }
        }
        if l == Lang::Php && name == "array_push" && args.len() > 1 { let old = arg(0); self.put(&args[0].e, grow(&old, &one(arg(1))), fr); return Val::number(); }
        if l == Lang::Php && matches!(name, "extract" | "parse_str") && arg(0).src.is_some() { return Val::new(); }

        if let Some(r) = &recv {
            // map.get(k), dict.get(k, default), list.get(0)
            if matches!(name, "get" | "getOrDefault" | "at" | "GetValueOrDefault" | "fetch" | "dig" | "getProperty") && r.fields.is_some() { let i = arg(0); let mut v = match i.str() { Some(k) => { let k = k.to_string(); self.get(r, &k) } None => self.element(r, Some(&i)) }; if vals.len() > 1 { let j = arg(1); if let (Some(_), Some(k)) = (&v.fields, j.str()) { let k = k.to_string(); return self.get(&v, &k); } v = v.or(&j); } return v; }
            if let (Some(s), "charAt" | "substring" | "slice", Some(Fact::N(n))) = (r.str(), name, arg(0).fact) { if name == "charAt" { return s.chars().nth(n as usize).map(|c| Val::text(&c.to_string())).unwrap_or(Val::fixed()); } }
            if r.open() {
                // Reading further into it, or changing it a little: still the visitor's.
                if passes(name) || r.src.is_some() && !matches!(name, "save" | "send" | "json" | "render" | "status" | "next" | "commit" | "close" | "write" | "query" | "execute" | "run") {
                    let mut v = r.flat().or(&if all.open() { all.clone() } else { Val { fixed: true, ..Val::new() } }).plain();
                    if name == "replace" || name == "replaceAll" || name == "gsub" { v = narrow(v, args); }
                    v.sql = r.sql; v.tag = r.tag; v.sql_at = r.sql_at; v.fixed = false;
                    if l == Lang::Ruby && r.whole && matches!(name, "slice" | "permit" | "except" | "merge" | "require" | "to_unsafe_h" | "to_h" | "symbolize_keys") { v.whole = true; if name == "merge" && vals.iter().any(|v| matches!(v.0.as_deref(), Some("only_path" | "host"))) { v = v.clean(REDIR); } }
                    if name == "getValue" || name == "get" { v.whole = false; }
                    if arg(0).str().is_some_and(|k| k.eq_ignore_ascii_case("referer") || k.eq_ignore_ascii_case("referrer")) { v = v.clean(REDIR | URL); }
                    // A part of the address is not the address.
                    if r.src.as_ref().is_some_and(|t| !t.server) && matches!(name, "get" | "getAll" | "slice" | "substring" | "substr" | "match" | "exec" | "pop") { v.safe &= !(REDIR | URL); }
                    return v;
                }
            }
            if passes(name) && all.open() && !database(&on) { let mut v = all.plain(); if !re!(r"(?i)^(path|os|url|urllib|json|querystring|qs|util|buffer|string|strings|files|paths|file|base64|_|lodash|array|object|arrays|list|collections|optional|uri|filepath|bytes|io|ioutil|encoding|html|cgi|urlparse|six|codecs|re|posixpath|copy|itertools|stringutils|decoder|encoder|parser|mapper|cookie|yaml|iconv|integer|response|new|\w*\(\))").is_match(on.rsplit('.').next().unwrap_or("")) { v.weak = true; } if name == "sub" && args.len() >= 3 { v = narrow(v, args); } if name == "join" || name == "Join" || name == "resolve" || name == "Combine" { if !arg(0).open() { v = v.clean(URL | REDIR); } } return v; }
            // An escaping function is one whatever it is given.
            if !r.open() && r.fact.is_none() && !r.fixed && matches!(name, "replace" | "replaceAll" | "gsub") && matches!(l, Lang::Js | Lang::Ruby) { let mut v = narrow(r.clone().plain(), args); if v.washed & HTML != 0 { v.raw = None; } return v; }
            // Putting a list back together, or tidying a text, adds nothing of a visitor's.
            if !r.open() && !all.open() && (r.fixed || r.washed != 0 || r.raw.is_some()) && r.fact.is_none() && matches!(name, "join" | "trim" | "toString" | "reverse" | "slice" | "sort" | "filter" | "flat" | "concat" | "strip") { let mut v = r.clone().plain(); if name == "join" && !vals.is_empty() { v = v.or(&all).plain(); } return v; }
            if let Some(v) = from_fn { if matches!(name, "map" | "then" | "flatMap" | "collect" | "reduce") { return v.plain(); } }
            if passes(name) && all.fixed && !vals.is_empty() && (r.fixed || self.mods[fr.m as usize].imports.iter().any(|i| i.local == on.split('.').next().unwrap_or("")) && !database(&on)) { return Val { class: if name == "Path" { Some("Path".into()) } else { None }, ..Val::fixed() }; }
            if l == Lang::Py && name.starts_with(|c: char| c.is_ascii_uppercase()) { return Val { class: Some(name.into()), fixed: all.fixed, weak: false, ..all.plain() }; }
            return Val { class: match name { "getWriter" | "getOutputStream" => Some("page".into()), "getRuntime" => Some("Runtime".into()), "createStatement" | "cursor" | "createCommand" | "CreateCommand" => Some("stmt".into()), "compile" if l == Lang::Java => Some("Pattern".into()), _ => None }, ..Val::new() };
        }
        if passes(name) || matches!(name, "preg_replace" | "Path" | "PurePath" | "wrap" | "mark") {
            let mut v = all.clone().plain();
            if vals.len() == 1 { v.sql = vals[0].1.sql; v.tag = vals[0].1.tag; v.sql_at = vals[0].1.sql_at; if let Some(x) = &vals[0].1.fields { if matches!(name, "list" | "dict" | "tuple" | "copy") { v.fields = Some(x.clone()); v.class = vals[0].1.class.clone(); } } }
            if matches!(name, "str_replace" | "preg_replace" | "str_ireplace") { v = narrow(v, args); }
            if name == "Path" { v.class = Some("Path".into()); }
            return v;
        }
        if l == Lang::Py && name.starts_with(|c: char| c.is_ascii_uppercase()) && !all.open() { return Val { class: Some(name.into()), ..Val::new() }; }
        let s = sounds_clean(name);
        if s != 0 { return all.clean(s).plain(); }
        let _ = kw;
        if name.is_empty() || harmless(name) { return Val::new(); }
        // A function we can't see into. It may hand the value back, so keep an eye on it, but don't swear by it.
        if all.src.is_some() && !matches!(name, "print" | "require" | "log" | "error" | "super") { let mut v = all.plain(); v.weak = true; v.whole = false; return v; }
        Val::new()
    }

    // ---------------------------------------------------------------- where it does harm

    fn assign(&mut self, t: &'a Expr, v: &Val, ln: u32, fr: &mut Frame) {
        let l = self.lang(fr.m);
        let p = path(t).unwrap_or_default();
        let m = p.rsplit('.').next().unwrap_or("");
        if l == Lang::Js {
            if matches!(m, "innerHTML" | "outerHTML" | "srcdoc") && matches!(t.k, K::Member(..)) || matches!(&t.k, K::Member(_, m) if matches!(m.as_str(), "innerHTML" | "outerHTML" | "srcdoc")) { self.check(Bad::Html, v, ln, fr); }
            if re!(r"^(window\.|document\.|self\.|top\.|parent\.)*location(\.href)?$").is_match(&p) && !fr.env.vars.contains_key("location") { self.check(Bad::Redirect, v, ln, fr); }
            if matches!(p.as_str(), "ctx.body" | "ctx.response.body") && !fr.data && v.fields.is_none() && v.tag { self.check(Bad::Html, v, ln, fr); }
        }
        if l == Lang::Cs { match m { "CommandText" => self.check(Bad::Sql, v, ln, fr), "Arguments" | "FileName" if on_process(&p) => self.check(Bad::Cmd, v, ln, fr), "Filter" => self.check(Bad::Ldap, v, ln, fr), _ => {} } }
        if l == Lang::Py && (p.ends_with(".Location") || p.ends_with(".location")) && p.contains("header") { self.check(Bad::Redirect, v, ln, fr); }
        if l == Lang::Go && matches!(&t.k, K::Index(..)) {}
    }

    #[allow(clippy::too_many_arguments)]
    fn sinks(&mut self, l: Lang, p: &str, on: &str, name: &str, recv: Option<&Val>, vals: &[(Option<String>, Val)], args: &'a [Arg], ln: u32, fr: &mut Frame) -> bool {
        let pos: Vec<&Val> = vals.iter().filter(|v| v.0.is_none()).map(|v| &v.1).collect();
        let none = Val::fixed();
        let a = |i: usize| -> &Val { pos.get(i).copied().unwrap_or(&none) };
        let kw = |k: &str| vals.iter().find(|v| v.0.as_deref() == Some(k)).map(|v| &v.1);
        let n = pos.len();
        let class = recv.and_then(|r| r.class.clone()).unwrap_or("".into());
        let imp = |x: &str| self.mods[fr.m as usize].imports.iter().any(|i| i.local == x || i.name == x);
        let from = |x: &str, m: &str| self.mods[fr.m as usize].imports.iter().any(|i| i.local == x && i.from.contains(m));
        let bare = recv.is_none();
        let mut todo: Vec<(Bad, Val)> = Vec::new();
        let mut done = false;
        let sqlish = |v: &Val| v.sql || v.sql_at.is_some() || v.str().is_some_and(is_sql_piece);
        let is_db = !bare && (database(on) || matches!(&*class, "stmt" | "Statement" | "Connection" | "PreparedStatement" | "JdbcTemplate" | "EntityManager" | "Session" | "PDO" | "mysqli" | "*sql.DB" | "sql.DB" | "sql.Tx" | "gorm.DB" | "SqlConnection" | "DbContext" | "QueryRunner" | "DataSource"));

        // ---- databases
        let i = match (l, name) {
            (Lang::Js, "query" | "execute" | "raw" | "all" | "each" | "prepare" | "exec" | "whereRaw" | "orderByRaw" | "havingRaw" | "joinRaw" | "fromRaw" | "selectRaw" | "groupByRaw" | "literal" | "$queryRawUnsafe" | "$executeRawUnsafe" | "unsafe" | "run" | "get" | "one" | "any" | "many" | "none" | "oneOrNone" | "manyOrNone" | "createQuery" | "where" | "andWhere" | "orWhere" | "having" | "orderBy" | "sql" | "queryRaw") => Some(0),
            (Lang::Py, "execute" | "executemany" | "executescript" | "raw" | "RawSQL" | "text" | "read_sql" | "read_sql_query" | "extra" | "query" | "mogrify" | "fetch" | "fetchrow" | "fetchval" | "filter" | "order_by" | "execute_sql" | "exec_driver_sql") => Some(0),
            (Lang::Java, "executeQuery" | "executeUpdate" | "execute" | "executeLargeUpdate" | "addBatch" | "prepareStatement" | "prepareCall" | "createQuery" | "createNativeQuery" | "createSQLQuery" | "queryForObject" | "queryForList" | "queryForMap" | "queryForRowSet" | "query" | "update" | "batchUpdate" | "queryForInt" | "queryForLong" | "nativeQuery" | "createStatement" | "rawQuery" | "execSQL") => Some(0),
            (Lang::Php, "query" | "exec" | "multi_query" | "real_query" | "prepare" | "statement" | "unprepared" | "raw" | "whereRaw" | "orWhereRaw" | "orderByRaw" | "havingRaw" | "selectRaw" | "groupByRaw" | "get_results" | "get_row" | "get_var" | "get_col" | "select" | "mysql_query" | "mysql_unbuffered_query" | "sqlite_query" | "createQuery" | "createNativeQuery" | "executeQuery" | "executeStatement" | "fetchAll" | "fetchAssoc" | "insert" | "update" | "delete" | "sqlite_exec" | "querySingle") => Some(0),
            (Lang::Php, "mysqli_query" | "mysqli_multi_query" | "mysqli_real_query" | "mysqli_prepare" | "sqlsrv_query" | "odbc_exec" | "oci_parse" | "db2_exec" | "sqlsrv_prepare") => Some(1),
            (Lang::Php, "pg_query" | "pg_send_query" | "mssql_query") => Some(if n > 1 { usize::from(name != "mssql_query") } else { 0 }),
            (Lang::Go, "Query" | "QueryRow" | "Exec" | "Raw" | "Prepare" | "Queryx" | "QueryRowx" | "MustExec" | "Where" | "Order" | "Having" | "Joins" | "Group" | "NamedExec" | "NamedQuery") => Some(0),
            (Lang::Js, "batch") => None,
            (Lang::Go, "QueryContext" | "QueryRowContext" | "ExecContext" | "PrepareContext" | "Get" | "Select") => Some(1),
            (Lang::Ruby, "where" | "find_by_sql" | "order" | "group" | "having" | "joins" | "select" | "pluck" | "execute" | "exists?" | "update_all" | "delete_all" | "count_by_sql" | "select_all" | "exec_query" | "from" | "reorder" | "query" | "select_value" | "select_rows" | "destroy_all" | "delete_by" | "calculate" | "find_by" | "exec" | "lock") => Some(0),
            (Lang::Cs, "FromSqlRaw" | "ExecuteSqlRaw" | "ExecuteSqlCommand" | "SqlQuery" | "Query" | "Execute" | "ExecuteScalar" | "QueryFirst" | "QueryFirstOrDefault" | "QuerySingle" | "QueryAsync" | "ExecuteAsync" | "ExecuteSqlRawAsync" | "FromSql" | "QueryFirstOrDefaultAsync" | "ExecuteQuery" | "SqlQueryRaw") => Some(0),
            _ => None,
        };
        if let Some(i) = i {
            let mut v = a(i).clone();
            if l == Lang::Py && name == "extra" { v = kw("where").cloned().unwrap_or(v).flat(); }
            if l == Lang::Py && n == 0 { v = kw("sql").or(kw("query")).or(kw("statement")).cloned().unwrap_or(v); }
            // db.query({ text: '…' })
            if l == Lang::Js { if let Some(f) = &v.fields { v = ["text", "sql", "query"].iter().find_map(|k| f.get(*k).cloned()).unwrap_or(Val::fixed()); } }
            let boxed = v.fields.is_some();
            // (values in a hash or a list are sent separately)
            if boxed && matches!(v.class.as_deref(), Some("list")) && l == Lang::Ruby { v = v.fields.as_ref().and_then(|f| f.get("0").cloned()).unwrap_or(Val::new()); }
            let boxed = v.fields.is_some();
            let gate = match (l, name) {
                (Lang::Go, "Order" | "Having" | "Where" | "Raw" | "Joins" | "Group" | "Select" | "Exec") if self.mods[fr.m as usize].imports.iter().any(|i| i.from.contains("gorm")) => v.fields.is_none() && (sqlish(&v) || v.open()),
                (Lang::Js, "all" | "each" | "exec" | "run" | "get" | "one" | "any" | "many" | "none" | "where" | "andWhere" | "orWhere" | "having" | "orderBy" | "sql" | "unsafe" | "literal") | (Lang::Py, "text" | "query" | "fetch" | "filter" | "order_by" | "raw") | (Lang::Go, "Get" | "Select" | "Joins") => sqlish(&v),
                (Lang::Js, "$queryRawUnsafe" | "$executeRawUnsafe" | "whereRaw" | "orderByRaw" | "havingRaw" | "joinRaw" | "fromRaw" | "selectRaw") | (Lang::Py, "RawSQL" | "executescript" | "executemany") | (Lang::Php, "whereRaw" | "orWhereRaw" | "orderByRaw" | "selectRaw" | "havingRaw" | "unprepared" | "mysql_query" | "mysqli_query" | "pg_query" | "multi_query" | "mysqli_multi_query" | "real_query" | "sqlsrv_query" | "mysqli_real_query" | "mysqli_prepare" | "sqlite_query") | (Lang::Cs, "FromSqlRaw" | "ExecuteSqlRaw" | "ExecuteSqlCommand" | "ExecuteSqlRawAsync" | "SqlQueryRaw") => true,
                (Lang::Php, "select" | "insert" | "update" | "delete" | "statement" | "raw") => (on == "DB" || on.ends_with(".DB")) || sqlish(&v),
                (Lang::Java, "update" | "query" | "execute" | "createStatement") => is_db || sqlish(&v),
                (Lang::Ruby, "find_by_sql" | "count_by_sql" | "select_all" | "exec_query" | "update_all" | "delete_all" | "select_value" | "select_rows") => !boxed,
                (Lang::Ruby, "where" | "order" | "group" | "having" | "joins" | "pluck" | "reorder" | "exists?" | "destroy_all" | "lock") => !boxed && (v.sql || matches!(&args.first().map(|a| &a.e.k), Some(K::Join(_))) || name == "order" || name == "reorder" || v.str().is_some() || (v.open() && v.src.is_some() && !v.whole && name != "exists?")),
                (Lang::Ruby, _) => !boxed && (sqlish(&v) || on.contains("connection") || on == "db" && name == "execute"),
                (Lang::Cs, _) => sqlish(&v) || is_db && v.str().is_none() && v.src.is_some(),
                (Lang::Py, "execute" | "mogrify") => !boxed && (is_db || sqlish(&v)),
                _ => is_db || sqlish(&v),
            } && !(name == "prepare" && on == "wpdb") && !bare_ok(bare, l, name);
            if gate && !boxed && n + usize::from(l == Lang::Py) > 0 { todo.push((Bad::Sql, v)); done = !matches!((l, name), (Lang::Js, "where" | "andWhere" | "orWhere" | "literal") | (Lang::Go, "Where") | (Lang::Py, "text" | "filter")); }
            else if is_db && !matches!(name, "get" | "select" | "text" | "raw" | "from" | "update" | "query") { done = true; }
        }
        // Product.find(:all, :conditions => "…", :order => params[:order])
        if l == Lang::Ruby && matches!(name, "find" | "first" | "last" | "all" | "count" | "paginate" | "find_each" | "calculate") && !bare { for k in ["conditions", "order", "group", "select", "joins", "from", "having", "limit"] { if let Some(v) = kw(k) { if v.fields.is_none() { todo.push((Bad::Sql, v.clone())); } else if let (Some("list"), Some(f)) = (v.class.as_deref(), &v.fields) { if let Some(x) = f.get("0") { todo.push((Bad::Sql, x.clone())); } } } } }
        if l == Lang::Py && matches!(name, "having" | "group_by" | "order_by" | "distinct" | "where") && !bare && a(0).src.is_some() && a(0).fields.is_none() && matches!(args.first().map(|a| &a.e.k), Some(K::Join(_))) { todo.push((Bad::Sql, a(0).clone())); }
        // Column names can't be sent separately, so these are joined into the query as they are.
        if l == Lang::Php && matches!(name, "orderBy" | "groupBy" | "pluck" | "select" | "max" | "min" | "sum" | "avg" | "orderByDesc") && on.contains("DB.table") && a(0).src.is_some() { let mut v = a(0).clone(); v.weak = true; todo.push((Bad::Sql, v)); }
        // ---- NoSQL
        if l == Lang::Js && matches!(name, "find" | "findOne" | "findOneAndUpdate" | "findOneAndDelete" | "findOneAndRemove" | "updateOne" | "updateMany" | "deleteOne" | "deleteMany" | "remove" | "count" | "countDocuments" | "aggregate" | "update" | "findAndModify" | "exists") && !matches!(&class[..], "list") && !bare {
            let v = a(0);
            if let Some(f) = &v.fields {
                if let Some(w) = f.get("$where") { todo.push((Bad::Code, w.clone())); }
                let mut any = Val::new();
                for x in f.values() { if x.src.as_ref().is_some_and(|t| t.server) && x.fields.is_none() && direct(args.first().map(|a| &a.e)) { any = any.or(x); } }
                if any.src.is_some() { any.weak |= !(re!(r"collection\(\)|^[A-Z]|\.[A-Z]\w+$|(?i)collection|mongo").is_match(on) || self.mods[fr.m as usize].imports.iter().any(|i| re!(r"mongo").is_match(&i.from))); todo.push((Bad::Nosql, any)); }
            } else if v.whole && v.src.is_some() { let mut v = v.clone(); v.weak = false; todo.push((Bad::Nosql, v)); }
            done = true;
        }
        if l == Lang::Js && matches!(name, "create" | "insertMany" | "insertOne" | "insert" | "findByIdAndUpdate" | "build" | "update" | "updateOne" | "findOneAndUpdate" | "bulkCreate") && !bare || l == Lang::Php && matches!(name, "create" | "update" | "fill" | "insert" | "forceFill") && !bare {
            for v in &pos { let w = if let Some(f) = &v.fields { f.get("$set").cloned().unwrap_or(Val::new()) } else { (*v).clone() }; if w.whole && w.src.is_some() { let mut w = w; w.weak = true; todo.push((Bad::Fields, w)); } }
        }
        // ---- commands
        let cmd = match l {
            Lang::Js => matches!(name, "exec" | "execSync" | "execAsync" | "execPromise") && (bare && (imp(name) || name != "exec") || bare && name == "exec" || re!(r"(^|\.)(child_process|childProcess|cp|shell|shelljs|ssh|proc|child|exec|require\(\))$").is_match(on)) || name == "command" && on == "execa",
            Lang::Py => matches!(p, "os.system" | "os.popen" | "commands.getoutput" | "commands.getstatusoutput" | "subprocess.getoutput" | "subprocess.getstatusoutput" | "asyncio.create_subprocess_shell" | "asyncio.subprocess.create_subprocess_shell" | "popen2.popen3" | "os.popen2" | "os.popen3" | "os.popen4") || matches!(name, "exec_command" | "create_subprocess_shell") || bare && matches!(name, "system" | "popen") && (from(name, "os")),
            Lang::Php => bare && matches!(name, "system" | "exec" | "shell_exec" | "passthru" | "popen" | "proc_open" | "pcntl_exec" | "expect_popen"),
            Lang::Java => name == "exec" && (on.contains("getRuntime()") || &*class == "Runtime" || re!(r"(?i)^(r|rt|runtime)$").is_match(on)) || name == "command" && &*class == "ProcessBuilder",
            Lang::Ruby => (bare || on == "Kernel") && matches!(name, "system" | "exec" | "spawn") && n == 1 || matches!(p, "IO.popen" | "Open3.capture2" | "Open3.capture2e" | "Open3.capture3" | "Open3.popen3" | "Open3.pipeline" | "PTY.spawn") && n == 1 || bare && name == "open" && n >= 1,
            Lang::Go => false,
            Lang::Cs => p.ends_with("Process.Start") || p == "Start" && on_process(on),
        };
        if cmd { let v = match (l, &a(0).fields) {
                // A list of arguments: only the program itself matters, unless that program is a shell.
                (Lang::Java | Lang::Php, Some(f)) if f.get("0").and_then(|x| x.str()).is_some_and(|s| !is_shell(s)) => f["0"].clone(),
                (Lang::Java, _) => pos.iter().fold(Val { fixed: true, ..Val::new() }, |x, y| x.or(&y.flat())),
                _ => a(0).flat(),
            }; todo.push((Bad::Cmd, v)); done = true; }
        if l == Lang::Js && matches!(name, "spawn" | "spawnSync" | "execFile" | "execFileSync" | "execa" | "fork") {
            let shell = vals.iter().any(|v| v.1.fields.as_ref().is_some_and(|f| f.get("shell").is_some_and(|s| !matches!(s.fact, Some(Fact::B(false))))));
            let sh = a(0).str().is_some_and(is_shell) && a(1).fields.as_ref().is_some_and(|f| f.values().any(|x| matches!(x.str(), Some("-c" | "/c" | "/C" | "-lc"))));
            todo.push((Bad::Cmd, if shell || sh { a(0).flat().or(&a(1).flat()) } else { a(0).flat() }));
            done = true;
        }
        if l == Lang::Py && (on == "subprocess" || on == "sp" || bare && from(name, "subprocess")) && matches!(name, "run" | "call" | "Popen" | "check_output" | "check_call") {
            let shell = kw("shell").is_some_and(|s| !matches!(s.fact, Some(Fact::B(false))));
            let v = if n > 0 { a(0).clone() } else { kw("args").cloned().unwrap_or(Val::new()) };
            let w = match &v.fields { Some(f) if !shell => { let sh = f.get("0").is_some_and(|x| x.str().is_some_and(is_shell) || x.fixed && x.fact.is_none()) && f.values().any(|x| matches!(x.str(), Some("-c" | "/c" | "-lc"))); if sh { v.flat() } else { f.get("0").cloned().unwrap_or(Val::new()) } } _ => v.flat() };
            todo.push((Bad::Cmd, w));
            done = true;
        }
        if l == Lang::Py && matches!(name, "create_subprocess_exec" | "subprocess_exec" | "subprocess_shell") { let v = pos.iter().fold(Val { fixed: true, ..Val::new() }, |x, y| x.or(&Val { func: None, ..y.flat() })); todo.push((Bad::Cmd, v)); done = true; }
        if l == Lang::Js && p == "Deno.run" { todo.push((Bad::Cmd, a(0).fields.as_ref().and_then(|f| f.get("cmd").cloned()).unwrap_or(Val::fixed()).flat())); done = true; }
        if l == Lang::Py && on == "os" && (name.starts_with("exec") || name.starts_with("spawn")) { todo.push((Bad::Cmd, pos.iter().fold(Val { fixed: true, ..Val::new() }, |x, y| x.or(&y.flat())))); done = true; }
        if l == Lang::Go && matches!(p, "exec.Command" | "exec.CommandContext") {
            let k = usize::from(name == "CommandContext");
            let sh = a(k).str().is_some_and(is_shell);
            let v = if sh { pos.iter().skip(k).fold(Val { fixed: true, ..Val::new() }, |x, y| x.or(&y.flat())) } else { a(k).clone() };
            todo.push((Bad::Cmd, v));
            done = true;
        }
        // ---- code
        let code = match l {
            Lang::Js => bare && name == "eval" && n > 0 || matches!(p, "vm.runInNewContext" | "vm.runInThisContext" | "vm.runInContext" | "vm.compileFunction") || bare && matches!(name, "setTimeout" | "setInterval") && a(0).func.is_none() && a(0).open() && !a(0).par.iter().any(|_| a(0).src.is_none()) || bare && name == "Function",
            Lang::Py => bare && matches!(name, "eval" | "exec") || p == "builtins.eval" || p == "__builtins__.eval" || matches!(name, "runcode" | "runsource") || name == "push" && on.contains("onsole") || name == "get" && matches!(on, "globals()" | "locals()" | "vars()"),
            Lang::Php => bare && matches!(name, "eval" | "assert" | "create_function") || bare && matches!(name, "call_user_func" | "call_user_func_array"),
            Lang::Java => name == "eval" && re!(r"(?i)engine|script|groovy|shell").is_match(on) || matches!(name, "parseExpression" | "evaluate") && re!(r"(?i)parser|shell|groovy|ognl|mvel|interpreter").is_match(on) || p.starts_with("Ognl."),
            Lang::Ruby => bare && matches!(name, "eval" | "instance_eval" | "class_eval") || matches!(name, "instance_eval" | "class_eval" | "constantize" | "module_eval" | "safe_constantize"),
            Lang::Cs => on.ends_with("CSharpScript"),
            Lang::Go => false,
        };
        if code { let v = if name == "constantize" || name == "safe_constantize" { recv.cloned().unwrap_or(Val::new()) } else if name == "create_function" { a(1).clone() } else { a(0).flat() }; if !(name.starts_with("call_user_func") && (v.weak || v.safe & DOUBT != 0)) { todo.push((Bad::Code, v)); } done = true; }
        if l == Lang::Ruby && matches!(name, "send" | "public_send" | "__send__" | "const_get") && !bare { todo.push((Bad::Code, a(0).clone())); }
        // $f(): the visitor picks the function
        if l == Lang::Php && bare && !name.is_empty() { if let Some(v) = fr.env.vars.get(name).cloned() { if matches!(&args.first(), _) && v.src.is_some() && !self.names.contains_key(name) { todo.push((Bad::Code, v)); } } }
        if l == Lang::Js && bare && name == "require" && n > 0 { todo.push((Bad::Include, a(0).clone())); }
        // ---- files
        let file: Option<usize> = match l {
            Lang::Js => if re!(r"(^|\.)(fs|fsp|fse|promises|fsPromises|fs-extra)$").is_match(on) || bare && imp(name) && re!(r"^(readFile|writeFile|createReadStream|createWriteStream|unlink|appendFile|readdir|readFileSync|writeFileSync|unlinkSync)").is_match(name) { if matches!(name, "exists" | "existsSync" | "stat" | "statSync" | "access" | "accessSync" | "lstat" | "watch" | "close" | "write" | "read" | "fstat") { None } else { Some(0) } } else if matches!(name, "sendFile" | "sendfile" | "download") && re!(r"^(_?res|response|reply|h|ctx|c)$").is_match(on) && !pos.iter().any(|v| v.fields.as_ref().is_some_and(|f| f.contains_key("root"))) { Some(0) } else { None },
            Lang::Py => if bare && matches!(name, "open" | "send_file" | "FileResponse" | "file" | "static_file") && !(name == "static_file") || matches!(p, "codecs.open" | "io.open" | "os.open" | "os.remove" | "os.unlink" | "os.rename" | "os.rmdir" | "os.listdir" | "os.makedirs" | "os.mkdir" | "shutil.rmtree" | "shutil.copy" | "shutil.copyfile" | "shutil.move" | "flask.send_file" | "aiofiles.open" | "tarfile.open" | "os.scandir" | "os.walk" | "zipfile.ZipFile" | "np.load" | "pd.read_csv") { Some(0) } else { None },
            Lang::Php => if bare && matches!(name, "file_get_contents" | "fopen" | "readfile" | "unlink" | "file_put_contents" | "highlight_file" | "show_source" | "file" | "copy" | "rename" | "rmdir" | "mkdir" | "opendir" | "scandir" | "simplexml_load_file" | "parse_ini_file" | "glob" | "php_strip_whitespace" | "hash_file" | "md5_file" | "sha1_file" | "fsockopen") { Some(0) } else if name == "download" && on.contains("response") { Some(0) } else { None },
            Lang::Java => if matches!(p, "Paths.get" | "Path.of" | "java.nio.file.Paths.get" | "Files.readAllBytes" | "Files.newInputStream" | "Files.newOutputStream" | "Files.delete" | "Files.copy" | "Files.write" | "Files.readString" | "Files.lines") { Some(n.saturating_sub(1).min(if p.contains("aths") || p.ends_with("Path.of") { 9 } else { 0 })) } else if matches!(name, "getResourceAsStream" | "getResource") && !bare { Some(0) } else { None },
            Lang::Go => if matches!(p, "os.Open" | "os.OpenFile" | "os.Create" | "os.ReadFile" | "os.WriteFile" | "os.Remove" | "os.RemoveAll" | "os.Mkdir" | "os.MkdirAll" | "ioutil.ReadFile" | "ioutil.WriteFile" | "ioutil.ReadDir" | "os.ReadDir" | "os.Rename") { Some(0) } else if p == "http.ServeFile" { Some(2) } else if matches!(name, "File" | "SendFile" | "FileAttachment") && re!(r"^(c|ctx|context)$").is_match(on) { Some(0) } else { None },
            Lang::Ruby => if matches!(on, "File" | "IO" | "FileUtils" | "Dir" | "CSV") && !matches!(name, "join" | "basename" | "extname" | "exist?" | "exists?" | "expand_path" | "dirname" | "file?" | "directory?" | "popen" | "parse") || bare && name == "send_file" { Some(0) } else { None },
            Lang::Cs => if matches!(on.rsplit('.').next().unwrap_or(""), "File" | "Directory") && !matches!(name, "Exists") || matches!(name, "PhysicalFile" | "MapPath" | "TransmitFile" | "WriteFile") { Some(0) } else { None },
        };
        if let Some(i) = file {
            let mut v = a(i).clone();
            if matches!(p, "Paths.get" | "Path.of" | "java.nio.file.Paths.get") { v = pos.iter().fold(Val { fixed: true, ..Val::new() }, |x, y| x.or(&y.flat())); }
            let addr = l == Lang::Php && matches!(name, "file_get_contents" | "fopen" | "copy" | "readfile");
            todo.push((Bad::Path, v.clone()));
            if addr && v.str().is_none() && v.src.is_some() && v.safe & PATH != 0 { todo.push((Bad::Url, v)); }
            done = !matches!(p, "Paths.get" | "Path.of" | "java.nio.file.Paths.get" | "io.open" | "open" | "codecs.open");
            if name == "open" { done = true; }
        }
        if l == Lang::Py && matches!(name, "open" | "read_text" | "read_bytes" | "write_text" | "write_bytes" | "unlink" | "rmdir" | "mkdir") && class.ends_with("Path") { if let Some(r) = recv { todo.push((Bad::Path, r.clone())); done = true; } }
        if l == Lang::Php && bare && name == "move_uploaded_file" { let mut v = a(1).flat(); v.weak = true; todo.push((Bad::Upload, v)); done = true; }
        // ---- pages
        let page: Option<Val> = match l {
            Lang::Js => {
                let res = re!(r"^(this\.)?(_?res|response|reply|resp)(\.(status|code|type|set|header|contentType)\(\))*$").is_match(on) && !on.contains("type()");
                if res && matches!(name, "send" | "write" | "end") && !fr.data && a(0).fields.is_none() { Some(a(0).clone()) }
                else if matches!(name, "insertAdjacentHTML") { Some(a(1).clone()) }
                else if matches!(p, "document.write" | "document.writeln" | "window.document.write") { Some(a(0).clone()) }
                else if matches!(name, "html" | "append" | "prepend" | "after" | "before" | "replaceWith" | "appendTo") && n > 0 && re!(r"^(\$|jQuery|angular\.element)\(\)|^\$\w+").is_match(on) && (name == "html" || a(0).tag) { Some(a(0).clone()) }
                else if bare && name == "dangerouslySetInnerHTML" { Some(a(0).fields.as_ref().and_then(|f| f.get("__html").cloned()).unwrap_or(a(0).clone())) }
                else if name.starts_with("bypassSecurityTrust") || matches!(name, "createContextualFragment" | "trustAsHtml" | "trustAsJs" | "trustAsResourceUrl" | "trustAsUrl" | "trustAsCss") { Some(a(0).clone()) }
                else if on == "c" && name == "html" { Some(a(0).clone()) }
                else { None }
            }
            Lang::Py => if bare && matches!(name, "Markup" | "mark_safe" | "HttpResponse" | "HttpResponseBadRequest" | "HttpResponseNotFound" | "HttpResponseForbidden" | "HttpResponseServerError" | "HttpResponseNotAllowed" | "HTMLResponse" | "make_response" | "Response" | "SafeString" | "SafeText") || matches!(p, "flask.make_response" | "flask.Response" | "markupsafe.Markup" | "flask.Markup") {
                    let kind = kw("mimetype").or(kw("content_type")).or(kw("media_type")).and_then(|v| v.str().map(String::from));
                    let fast = self.mods[fr.m as usize].imports.iter().any(|i| i.from.starts_with("fastapi") || i.from.starts_with("starlette"));
                    if matches!(a(0).class.as_deref(), Some("list")) { a(0).fields.as_ref().and_then(|f| f.get("0").cloned()) } else if kind.is_some_and(|k| !k.contains("html")) || fast && name == "Response" || a(0).fields.is_some() { None } else { Some(if n > 0 { a(0).clone() } else { kw("content").cloned().unwrap_or(Val::fixed()) }) }
                } else if p == "self.write" && a(0).fields.is_none() { Some(a(0).clone()) } else if p == "web.Response" && kw("content_type").is_some_and(|v| v.str() == Some("text/html")) { kw("text").or(kw("body")).cloned() } else { None },
            Lang::Php => if bare && matches!(name, "print" | "printf" | "print_r" | "vprintf" | "die" | "exit" | "wp_die") && !fr.data && !(name == "print_r" && n > 1) { Some(pos.iter().fold(Val { fixed: true, ..Val::new() }, |x, y| x.or(&y.flat()))) } else { None },
            Lang::Java => if matches!(name, "write" | "print" | "println" | "printf" | "format" | "append" | "getBytes") && (&*class == "page" || &*class == "PrintWriter" || &*class == "ServletOutputStream" || on.ends_with("getWriter()") || on.ends_with("getOutputStream()") || on == "out" && self.mods[fr.m as usize].imports.iter().any(|i| i.from.contains("servlet"))) && !fr.data || matches!(name, "ok" | "body") && on.starts_with("ResponseEntity") && a(0).tag { Some(pos.iter().fold(Val { fixed: true, ..Val::new() }, |x, y| x.or(&y.flat()))) } else { None },
            Lang::Go => {
                let w = |s: &str| re!(r"^(w|rw|writer|res|resp|c\.Writer|ctx\.Writer|response)$").is_match(s);
                if fr.data { None }
                else if matches!(p, "fmt.Fprintf" | "fmt.Fprint" | "fmt.Fprintln" | "io.WriteString") && args.first().and_then(|a| path(&a.e)).is_some_and(|s| w(&s)) { Some(pos.iter().skip(1).fold(Val { fixed: true, ..Val::new() }, |x, y| x.or(&y.flat()))) }
                else if matches!(name, "Write" | "WriteString") && w(on) { Some(a(0).flat()) }
                else if matches!(p, "template.HTML" | "template.JS" | "template.URL" | "template.HTMLAttr") { Some(a(0).clone()) }
                else { None }
            }
            Lang::Ruby => if name == "html_safe" { recv.cloned() } else if bare && name == "raw" { Some(a(0).clone()) } else if bare && name == "render" { kw("html").cloned() } else { None },
            Lang::Cs => if p.ends_with("Html.Raw") || p.ends_with("Response.Write") || p.ends_with("Response.WriteAsync") && !fr.data || name == "Content" && bare && a(1).str().is_some_and(|s| s.contains("html")) { Some(a(0).clone()) } else { None },
        };
        if let Some(v) = page { todo.push((Bad::Html, v)); done = !matches!(name, "Markup" | "mark_safe" | "html_safe" | "make_response" | "raw" | "HTML" | "append" | "Response"); }
        // ---- addresses
        let url: Option<Val> = match l {
            Lang::Js => if matches!(name, "goto" | "setContent" | "openUrl" | "navigate" | "evaluateOnNewDocument") && re!(r"(?i)(page|browser|driver|tab|phantom)$").is_match(on) || name == "property" && on == "page" { Some(a(n.saturating_sub(1).min(1)).or(a(0))) } else if bare && matches!(name, "fetch" | "axios" | "got" | "needle" | "request" | "nodeFetch") || re!(r"^(axios|got|request|needle|superagent|rp|http|https|urllib|\$http|this\.http|this\.httpService|httpService|undici|ky)$").is_match(on) && matches!(name, "get" | "post" | "put" | "delete" | "head" | "patch" | "request" | "stream" | "fetch") { Some(match &a(0).fields { Some(f) => f.get("url").or(f.get("uri")).or(f.get("host")).or(f.get("hostname")).or(f.get("baseURL")).cloned().unwrap_or(Val::fixed()), None => a(0).clone() }) } else { None },
            Lang::Py => if matches!(on, "requests" | "httpx" | "urllib2" | "session" | "client" | "http" | "aiohttp" | "self.session" | "s") && matches!(name, "get" | "post" | "put" | "delete" | "head" | "patch" | "request" | "options" | "urlopen" | "stream") || matches!(name, "urlopen" | "urlretrieve") { Some(if name == "request" { a(1).clone() } else if n > 0 { a(0).clone() } else { kw("url").cloned().unwrap_or(Val::fixed()) }) } else { None },
            Lang::Php => if bare && name == "curl_init" { Some(a(0).clone()) } else if bare && name == "curl_setopt" && args.get(1).and_then(|a| path(&a.e)).is_some_and(|s| s == "CURLOPT_URL") { Some(a(2).clone()) } else if matches!(on, "Http" | "client" | "this.client" | "guzzle") && matches!(name, "get" | "post" | "request") { Some(if name == "request" { a(1).clone() } else { a(0).clone() }) } else { None },
            Lang::Java => if matches!(name, "openStream" | "openConnection" | "getContent") && (&*class == "URL" || on.contains("URL")) { recv.cloned() } else if matches!(name, "getForObject" | "getForEntity" | "exchange" | "postForObject" | "postForEntity") { Some(a(0).clone()) } else if p.ends_with("Jsoup.connect") { Some(a(0).clone()) } else { None },
            Lang::Go => if matches!(p, "http.Get" | "http.Post" | "http.Head" | "http.PostForm") || re!(r"(?i)client$").is_match(on) && matches!(name, "Get" | "Post" | "Head") { Some(a(0).clone()) } else if p == "http.NewRequest" { Some(a(1).clone()) } else if p == "http.NewRequestWithContext" { Some(a(2).clone()) } else { None },
            Lang::Ruby => if matches!(on, "Net.HTTP" | "HTTParty" | "RestClient" | "Faraday" | "URI" | "Net::HTTP" | "Excon" | "Typhoeus" | "OpenURI") && matches!(name, "get" | "post" | "get_response" | "open" | "post_form" | "start" | "put" | "delete") { Some(a(0).clone()) } else { None },
            Lang::Cs => if matches!(name, "GetAsync" | "GetStringAsync" | "PostAsync" | "GetStreamAsync" | "GetByteArrayAsync" | "DownloadString" | "DownloadData" | "DownloadFile" | "OpenRead" | "DownloadStringTaskAsync") || p == "WebRequest.Create" || p == "HttpWebRequest.Create" { Some(a(0).clone()) } else { None },
        };
        if let Some(v) = url { todo.push((Bad::Url, v)); done = true; }
        // ---- redirects
        let go: Option<Val> = match l {
            Lang::Js => if matches!(name, "redirect") && (re!(r"^(_?res|response|reply|ctx|c|Response|NextResponse)(\.\w+\(\))*$").is_match(on) || bare) || matches!(p, "location.assign" | "location.replace" | "window.location.assign" | "window.location.replace") || matches!(p, "window.open") { pos.iter().rev().find(|v| v.open()).map(|v| (*v).clone()).or(Some(a(n.saturating_sub(1)).clone())) } else { None },
            Lang::Py => if bare && matches!(name, "redirect" | "HttpResponseRedirect" | "RedirectResponse" | "HttpResponsePermanentRedirect" | "HTTPFound" | "HTTPSeeOther") || p == "flask.redirect" || p == "self.redirect" || p == "web.HTTPFound" { Some(if n > 0 { a(0).clone() } else { kw("url").or(kw("location")).cloned().unwrap_or(Val::fixed()) }) } else { None },
            Lang::Php => if bare && name == "header" { let v = a(0).clone(); let loc = match args.first().map(|a| &a.e.k) { Some(K::Join(p)) => matches!(p.first().map(|e| &e.k), Some(K::Str(s)) if re!(r"(?i)^\s*(location|refresh)\s*:").is_match(s)), _ => false }; if loc { let tail = if let Some(K::Join(p)) = args.first().map(|a| &a.e.k) { match (p.first().map(|e| &e.k), p.get(1)) { (Some(K::Str(s)), Some(_)) if re!(r"(?i)^\s*(location|refresh)\s*:\s*(\d+;\s*url=)?$").is_match(s) => true, _ => false } } else { true }; if tail { Some(Val { safe: v.safe & !REDIR, ..v }) } else { None } } else { None } } else if matches!(name, "redirect" | "wp_redirect" | "away" | "to") && (bare || on.contains("redirect") || on == "Redirect" || on == "this") { Some(a(0).clone()) } else { None },
            Lang::Java => if name == "sendRedirect" { Some(a(0).clone()) } else if matches!(name, "setHeader" | "addHeader") && a(0).str().is_some_and(|s| s.eq_ignore_ascii_case("location")) { Some(a(1).clone()) } else { None },
            Lang::Go => if p == "http.Redirect" { Some(a(2).clone()) } else if name == "Redirect" && !bare { Some(a(n.saturating_sub(1)).clone()) } else { None },
            Lang::Ruby => if bare && name == "redirect_to" || bare && name == "redirect" { if a(0).fields.is_some() { None } else { Some(a(0).clone()) } } else { None },
            Lang::Cs => if matches!(name, "Redirect" | "RedirectPermanent") { Some(a(0).clone()) } else { None },
        };
        if let Some(v) = go { todo.push((Bad::Redirect, v)); done = true; }
        // ---- turning text into objects
        let load = match l {
            Lang::Py => matches!(p, "pickle.loads" | "pickle.load" | "cPickle.loads" | "cPickle.load" | "_pickle.loads" | "dill.loads" | "marshal.loads" | "jsonpickle.decode" | "yaml.unsafe_load" | "yaml.full_load" | "yaml.unsafe_load_all" | "shelve.open" | "cloudpickle.loads" | "pickle.Unpickler") || matches!(p, "yaml.load" | "yaml.load_all") && !vals.iter().skip(1).any(|_| args.iter().any(|a| path(&a.e).is_some_and(|s| s.contains("Safe") || s.contains("BaseLoader")))),
            Lang::Js => name == "unserialize" || matches!(p, "serialize.unserialize" | "funcster.deepDeserialize" | "cryo.parse"),
            Lang::Php => bare && name == "unserialize",
            Lang::Java => name == "fromXML" || matches!(name, "readObject" | "readUnshared") || name == "load" && re!(r"(?i)yaml").is_match(on) && &*class != "SafeYaml",
            Lang::Ruby => matches!(p, "Marshal.load" | "Marshal.restore" | "YAML.load" | "YAML.unsafe_load" | "CSV.load" | "Oj.object_load" | "Oj.load" | "Psych.load" | "Psych.unsafe_load"),
            Lang::Cs => name == "Deserialize" && re!(r"(?i)formatter|binary|soap|netdata|losformatter").is_match(on),
            Lang::Go => false,
        };
        if load { todo.push((Bad::Load, if name == "readObject" || name == "readUnshared" { recv.cloned().unwrap_or(Val::new()) } else { a(0).flat() })); done = true; }
        if l == Lang::Js && matches!(name, "parse" | "write" | "parseXml" | "parseXmlString") && re!(r"(?i)^(parser|libxml(js)?|expat|xml\w*)$").is_match(on) && self.mods[fr.m as usize].imports.iter().any(|i| re!(r"expat|libxml").is_match(&i.from)) { todo.push((Bad::Xml, a(0).flat())); done = true; }
        if l == Lang::Py && matches!(name, "parse" | "fromstring" | "XML" | "iterparse") && on.contains("etree") && self.mods[fr.m as usize].imports.iter().any(|i| i.from.starts_with("lxml")) { let mut v = a(0).flat(); v.weak = true; todo.push((Bad::Xml, v)); }
        // ---- directory, XML, templates, patterns
        let ldap = |v: &Val| v.open();
        if matches!((l, name), (Lang::Java, "search")) && (re!(r"(?i)ctx|context|ldap").is_match(on) || matches!(&*class, "DirContext" | "InitialDirContext" | "LdapContext" | "LdapTemplate" | "javax.naming.directory.DirContext" | "javax.naming.directory.InitialDirContext")) || l == Lang::Py && matches!(name, "search" | "search_s" | "search_ext" | "search_st" | "search_ext_s" | "paged_search") && re!(r"(?i)ldap|conn|^l$|server").is_match(on) || l == Lang::Php && matches!(name, "ldap_search" | "ldap_list" | "ldap_read") || l == Lang::Js && name == "search" && re!(r"(?i)ldap|client").is_match(on) || l == Lang::Go && name == "NewSearchRequest" {
            let v = vals.iter().fold(Val { fixed: true, ..Val::new() }, |x, y| x.or(&Val { func: None, ..y.1.flat() }));
            if ldap(&v) || l != Lang::Js { todo.push((Bad::Ldap, v)); done = true; }
        }
        let xp = match l { Lang::Java => matches!(name, "evaluate" | "compile" | "selectNodes" | "selectSingleNode") && (&*class == "XPath" || class.ends_with(".XPath") || re!(r"(?i)xp|doc").is_match(on)), Lang::Py => name == "xpath" && !bare || matches!(p, "etree.XPath" | "lxml.etree.XPath") || matches!(name, "XPath") || on.contains("elementpath") && name == "select" || bare && name == "select" && from("select", "elementpath"), Lang::Js => on == "xpath" && matches!(name, "select" | "select1" | "parse" | "evaluate") || p == "document.evaluate", Lang::Php => name == "xpath" && !bare || matches!(name, "query" | "evaluate") && re!(r"(?i)xpath|^xp$").is_match(on), Lang::Ruby => matches!(name, "xpath" | "at_xpath") && !bare, Lang::Go => matches!(p, "xmlquery.Find" | "htmlquery.Find" | "xpath.Compile"), Lang::Cs => matches!(name, "SelectNodes" | "SelectSingleNode" | "XPathSelectElement") || name == "Compile" && re!(r"(?i)nav").is_match(on) || &*class == "XPathNavigator" };
        if xp { let v = pos.iter().fold(Val { fixed: true, ..Val::new() }, |x, y| x.or(&y.flat())); todo.push((Bad::Xpath, v)); done = true; }
        let tpl = match l {
            Lang::Py => matches!(name, "render_template_string" | "from_string") || bare && matches!(name, "Template") && (from("Template", "jinja2") || from("Template", "mako") || from("Template", "django")) || matches!(p, "jinja2.Template" | "mako.template.Template" | "Environment().from_string"),
            Lang::Js => matches!(p, "ejs.render" | "pug.render" | "pug.compile" | "jade.compile" | "jade.render" | "handlebars.compile" | "Handlebars.compile" | "nunjucks.renderString" | "_.template" | "lodash.template" | "mustache.render" | "Mustache.render" | "Hogan.compile" | "hogan.compile" | "Eta.render" | "eta.render" | "Sqrl.render" | "sqrl.render" | "dot.template" | "dot.compile" | "doT.compile" | "nunjucks.compile" | "velocity.render" | "liquid.parse" | "engine.parseAndRender" | "doT.template" | "ejs.compile" | "dust.compile" | "swig.render" | "hbs.compile" | "Handlebars.precompile"),
            Lang::Php => matches!(name, "createTemplate" | "renderString" | "render_inline"),
            Lang::Java => p == "Velocity.evaluate" || name == "evaluate" && on.contains("elocity"),
            Lang::Ruby => p == "ERB.new" || p == "Liquid::Template.parse" || bare && name == "render" && kw("inline").is_some(),
            Lang::Go => name == "Parse" && re!(r"(?i)template|tmpl|\bt$").is_match(on),
            Lang::Cs => false,
        };
        if tpl { let v = if let Some(v) = kw("inline") { v.clone() } else if l == Lang::Java { pos.last().map(|v| (*v).clone()).unwrap_or(Val::new()) } else if n > 0 { a(0).clone() } else { kw("source").cloned().unwrap_or(Val::fixed()) }; todo.push((Bad::Template, v)); done = true; }
        if l == Lang::Py && on == "re" && matches!(name, "compile" | "match" | "search" | "findall" | "sub" | "fullmatch") { todo.push((Bad::Regex, a(0).clone())); }
        // A template that switches escaping off for a value the visitor sent.
        if l == Lang::Py && matches!(name, "render_template" | "render" | "TemplateResponse" | "template" | "render_to_response" | "render_to_string") || l == Lang::Js && name == "render" && !bare { self.template(vals, l, ln, fr); }

        for (b, v) in todo { self.check(b, &v, ln, fr); }
        done
    }

    /// render('page.html', name=…) and {{ name|safe }} in page.html
    fn template(&mut self, vals: &[(Option<String>, Val)], l: Lang, ln: u32, fr: &mut Frame) {
        let Some(file) = vals.iter().find_map(|v| v.1.str().filter(|s| !s.contains(' ') && s.len() < 120 && s.len() > 1).map(String::from)) else { return };
        let mut given: Vec<(String, Val)> = Vec::new();
        for (k, v) in vals { if let Some(k) = k { given.push((k.clone(), v.clone())); } if let Some(f) = &v.fields { for (k, x) in f.iter() { given.push((k.clone(), x.clone())); } } }
        given.retain(|g| g.1.flat().src.is_some());
        if given.is_empty() { return; }
        let texts = self.texts;
        for (rel, t) in texts.iter() {
            let ends = if l == Lang::Py { rel.ends_with(&format!("/{file}")) || *rel == file } else { [".ejs", ".hbs", ".handlebars", ".pug", ".html", ".mustache", ".njk"].iter().any(|x| rel.ends_with(&format!("/{file}{x}")) || rel.ends_with(&format!("/{file}")) && rel.ends_with(x)) };
            if !ends { continue; }
            for (k, v) in &given {
                let k2 = regex::escape(k);
                let pat = if l == Lang::Py { format!(r"\{{\{{[^}}]*\b{k2}\b[^}}]*\|\s*safe\b") } else { format!(r"<%-\s*{k2}\b|\{{\{{\{{\s*{k2}\b|!\{{\s*{k2}\b|^\s*[\w.#-]*!=\s*{k2}\b") };
                let Ok(r) = regex::Regex::new(&pat) else { continue };
                for (i, line) in t.lines().enumerate() {
                    if !r.is_match(line) { continue; }
                    let v = v.flat();
                    if v.safe & HTML != 0 { continue; }
                    let Some(m) = self.files.get(rel.as_str()).copied() else { self.extra(rel, i as u32 + 1, &v, ln, fr); break };
                    let mut steps = v.src.as_ref().unwrap().steps.clone();
                    steps.push(Step { file: fr.m, line: ln, what: format!("passes it to the page {file}") });
                    steps.push(Step { file: m, line: i as u32 + 1, what: Bad::Html.about().does.into() });
                    self.hits.push(Hit { bad: Bad::Html, file: m, line: i as u32 + 1, steps, weak: v.weak });
                    break;
                }
            }
        }
    }

    /// The page has no script of its own, so it isn't one of our modules: report where it is rendered.
    fn extra(&mut self, rel: &str, line: u32, v: &Val, ln: u32, fr: &Frame) {
        let mut steps = v.src.as_ref().unwrap().steps.clone();
        steps.push(Step { file: fr.m, line: ln, what: format!("is put in the page unescaped, by {rel}:{line}") });
        self.hits.push(Hit { bad: Bad::Html, file: fr.m, line: ln, steps, weak: v.weak });
    }

    /// PHP: an included file runs right here, with these variables, and hands its own back.
    fn include(&mut self, a: &'a Expr, fr: &mut Frame) {
        if fr.depth > 2 { return; }
        let mut parts: Vec<&Expr> = vec![a];
        while let Some(i) = parts.iter().position(|p| matches!(p.k, K::Join(_))) { if let K::Join(v) = &parts[i].k { let v: Vec<&Expr> = v.iter().collect(); parts.splice(i..=i, v); } }
        let mut pat = String::new();
        for p in parts { match &p.k { K::Str(s) => pat += &regex::escape(s), _ => { let v = match &p.k { K::Var(n) => fr.env.vars.get(n.as_str()).and_then(|v| v.str().map(String::from)), _ => None }; match v { Some(s) => pat += &regex::escape(&s), None if pat.is_empty() => {} None => pat += r"[^/]*" } } } }
        let pat = pat.replace(r"\.\./", "").replace(r"\./", "");
        let pat = pat.trim_start_matches('/');
        if pat.len() < 5 || !pat.contains("php") && !pat.contains("[^/]*") || pat.starts_with("[^/]*") { return; }
        let Ok(r) = regex::Regex::new(&format!("(^|/){pat}$")) else { return };
        let dir = crate::util::dirname(&self.mods[fr.m as usize].rel).to_string();
        let mut fit: Vec<u32> = (0..self.mods.len() as u32).filter(|i| *i != fr.m && self.lang(*i) == Lang::Php && r.is_match(&self.mods[*i as usize].rel)).collect();
        if fit.iter().any(|i| self.mods[*i as usize].rel.starts_with(&dir)) { fit.retain(|i| self.mods[*i as usize].rel.starts_with(&dir)); }
        if fit.is_empty() || fit.len() > 8 { return; }
        let start = fr.env.clone();
        let mut out: Option<Env> = None;
        for m in fit {
            let mut sub = Frame { m, f: fr.f, class: fr.class.clone(), env: start.clone(), ret: None, open: std::mem::take(&mut fr.open), page: false, data: fr.data, depth: fr.depth + 1, loops: fr.loops, breaks: vec![] };
            let md = &self.mods[m as usize];
            self.run_all(&md.body, &mut sub);
            fr.open = sub.open;
            match &mut out { Some(o) => o.or(sub.env), None => out = Some(sub.env) }
        }
        if let Some(o) = out { fr.env = o; }
    }
}

// -------------------------------------------------------------------- small helpers

fn strip(x: &Expr) -> &Expr { match &x.k { K::Typed(_, v) => strip(v), _ => x } }

fn note(out: &mut Vec<(String, u16)>, x: &Expr, bits: u16) {
    // strtolower($x) == 'jpg' is about $x.
    if let K::Call(c, a) = &x.k { match &c.k { K::Var(n) if passes(n) && !a.is_empty() => return note(out, &a[0].e, bits), K::Member(o, m) if passes(m) && matches!(m.as_str(), "toLowerCase" | "toUpperCase" | "lower" | "upper" | "trim" | "strip" | "ToLower" | "toString" | "downcase") => return note(out, o, bits), _ => {} } }
    // Part of it was checked, not all.
    if let K::Many(v) = &x.k { if let [y] = &v[..] { return note(out, y, DOUBT); } }
    // is_numeric($parts[0]) says something about $parts as a whole, near enough.
    let Some(mut p) = path(x) else { return };
    while p.ends_with(".[]") || p.rsplit('.').next().is_some_and(|l| l.parse::<u32>().is_ok()) || p.ends_with("()") { match p.rfind('.') { Some(i) => p.truncate(i), None => return } }
    out.push((p, bits));
}

fn on_process(p: &str) -> bool { re!(r"(?i)process|proc|psi|startinfo|\bp\b|info").is_match(p) }
fn is_shell(s: &str) -> bool { matches!(s.rsplit(['/', '\\']).next().unwrap_or(""), "sh" | "bash" | "cmd" | "cmd.exe" | "powershell" | "powershell.exe" | "zsh") }
fn bare_ok(bare: bool, l: Lang, name: &str) -> bool { bare && match l { Lang::Js => !matches!(name, "query" | "literal" | "raw" | "execute"), Lang::Py => !matches!(name, "RawSQL" | "text" | "execute"), Lang::Php => !matches!(name, "mysql_query" | "mysqli_query" | "pg_query" | "sqlite_query" | "mysqli_multi_query" | "sqlsrv_query" | "odbc_exec" | "oci_parse" | "mysqli_real_query" | "mysqli_prepare" | "mysql_unbuffered_query" | "sqlite_exec" | "pg_send_query" | "mssql_query" | "db2_exec" | "sqlsrv_prepare"), Lang::Ruby => !matches!(name, "find_by_sql" | "where" | "order" | "execute" | "joins"), _ => true } }

/// Is a filter's value taken straight from the request, with nothing in between that makes it text?
fn direct(x: Option<&Expr>) -> bool {
    let Some(Expr { k: K::Dict(d), .. }) = x else { return false };
    d.iter().any(|(_, v)| match &v.k { K::Var(_) => true, K::Member(..) => path(v).is_some_and(|p| re!(r"\b(body|query)\.").is_match(&p)), _ => false })
}

fn same(k: &Fact, x: &Expr) -> bool { match (k, &x.k) { (Fact::S(a), K::Str(b)) => **a == **b, (Fact::N(a), K::Num(b)) => a == b, (Fact::B(a), K::Bool(b)) => a == b, _ => false } }

/// An anchored pattern with no wildcard only lets through what it lists.
fn strict(p: &str) -> bool {
    let t = p.trim_matches(['/', '#', '~', '@']).trim_end_matches(['i', 'u', 'D', 'g', 'm']).trim_end_matches(['/', '#', '~']);
    (t.starts_with('^') || t.starts_with(r"\A")) && (t.ends_with('$') || t.ends_with(r"\z") || t.ends_with(r"\Z") || t.ends_with("$)")) && !re!(r"(^|[^\\])\.[*+{]|\\S[*+]|\[\^").is_match(t)
}

/// Replacing everything except a short list of characters is a real clean-up.
fn narrow(v: Val, args: &[Arg]) -> Val {
    let pat = args.iter().find_map(|a| match &a.e.k { K::Regex(s) | K::Str(s) => Some(s.as_str()), _ => None }).unwrap_or("");
    if re!(r"^[/#~]?\(?\[\^[\w\\\-. ]*\][+*]?\)?[/#~]?[a-z]*$").is_match(pat) || re!(r"^[/#~]?\\(W|D)[+*]?[/#~]?[a-z]*$").is_match(pat) { v.clean(ALL) }
    else if pat.contains("..") || pat == "/" || pat.contains(r"[/\\]") || pat.contains(r"\.\.") { v.clean(DOUBT) }
    else if re!(r#"^[/#~]?[\[(]?[<>&"'\\/|]+[\])]?\+?[/#~]?[gimu]*$"#).is_match(pat) && pat.contains(['<', '&']) { v.clean(HTML) }
    else if pat == "'" || pat.contains("'") && pat.len() < 8 { v.clean(QUOTED | XPATH | DOUBT) }
    else { v }
}

fn one(v: Val) -> Val { let mut m = BTreeMap::new(); let fixed = v.fixed; m.insert("0".to_string(), v); Val { fields: Some(Rc::new(m)), class: Some("list".into()), closed: true, fixed, ..Val::new() } }

/// A list with more at the end.
fn grow(a: &Val, b: &Val) -> Val {
    let (Some(x), Some(y)) = (&a.fields, &b.fields) else { let mut v = a.flat().or(&b.flat()); v.class = Some("list".into()); return v; };
    if x.len() + y.len() > 300 { return a.clone(); }
    let mut m = (**x).clone();
    let at = m.len();
    for (i, v) in y.values().enumerate() { m.insert((at + i).to_string(), v.clone()); }
    Val { fields: Some(Rc::new(m)), fixed: a.fixed && b.fixed, class: Some("list".into()), closed: a.closed && b.closed, ..a.clone() }
}

fn store(old: &Val, keys: &[Option<String>], v: Val) -> Val {
    let Some((k, rest)) = keys.split_first() else { return v };
    let mut o = old.clone();
    let mut m = o.fields.as_ref().map(|f| (**f).clone()).unwrap_or_default();
    match k {
        Some(k) => { let inner = if rest.is_empty() { v } else { let cur = m.get(k).cloned().unwrap_or(Val::new()); store(&cur, rest, v) }; o.fixed &= inner.fixed; m.insert(k.clone(), inner); }
        None => { let f = o.flat(); let x = if rest.is_empty() { v } else { store(&Val::new(), rest, v) }; let j = f.or(&x.flat()); o.src = j.src; o.par = j.par; o.safe = j.safe; o.weak = j.weak; o.fixed &= x.fixed; o.closed = false; }
    }
    o.fact = None;
    o.fields = Some(Rc::new(m));
    if o.class.is_none() { o.class = Some("dict".into()); }
    o
}

fn subst(r: &Val, pick: &dyn Fn(u8, &Field) -> Option<Val>, deep: u8) -> Val {
    let mut v = Val { par: vec![], ..r.clone() };
    if r.src.is_none() { v.safe = ALL; }
    for p in &r.par {
        let Some(mut a) = pick(p.0, &p.1) else { continue };
        a = Val { func: None, class: None, whole: false, fact: None, ..a }.clean(p.2);
        a.weak |= r.weak;
        let (fixed, sql, tag, at, class) = (v.fixed, r.sql, r.tag, r.sql_at, v.class.clone());
        let tat = r.tag_at.or(a.tag_at);
        let (af, asql, atag, aat) = (a.fixed, a.sql, a.tag, a.sql_at);
        v = if v.open() || !a.open() { v.or(&a) } else { Val { fields: v.fields.clone(), ..a } };
        v.fixed = (fixed || r.src.is_none()) && af && r.par.len() == 1;
        v.sql = sql || asql; v.tag = tag || atag; v.sql_at = at.or(aat); v.tag_at = tat; v.class = class; v.fact = None;
    }
    if deep < 3 { if let Some(f) = &r.fields { v.fields = Some(Rc::new(f.iter().map(|(k, x)| (k.clone(), subst(x, pick, deep + 1))).collect())); } }
    v
}

fn first_text(x: &Expr) -> Option<&str> {
    match &x.k { K::Call(_, a) => a.first().and_then(|a| match &a.e.k { K::Str(s) if s.len() < 40 => Some(s.as_str()), _ => None }), _ => None }
}

/// How a person would write it.
fn show(p: &str, l: Lang, k: Option<&str>) -> String {
    match (l, k) {
        (Lang::Php, _) if p.starts_with('_') => { let mut it = p.splitn(2, '.'); let a = it.next().unwrap_or(""); match it.next() { Some(b) => format!("${a}['{b}']"), None => format!("${a}") } }
        (_, Some(k)) if p.ends_with("()") => format!("{}(\"{k}\")", p.trim_end_matches("()")),
        _ => p.to_string(),
    }
}

/// Names so ordinary that one match in the project proves nothing.
fn common(n: &str) -> bool {
    passes(n) || harmless(n) || collects(n) || matches!(n, "query" | "execute" | "exec" | "send" | "save" | "find" | "findOne" | "create" | "delete" | "remove" | "open" | "close" | "read" | "write" | "render" | "redirect" | "start" | "stop" | "init" | "main" | "index" | "show" | "edit" | "login" | "handle" | "process" | "call" | "apply" | "bind" | "emit" | "listen" | "connect" | "load" | "search" | "log" | "error" | "info" | "debug" | "warn" | "json" | "html" | "status" | "next" | "done" | "setup" | "reload" | "refresh" | "select" | "where" | "order" | "insert" | "print" | "echo" | "header" | "download" | "upload" | "sendFile" | "require" | "include" | "constructor" | "default" | "exports" | "callback" | "handler" | "Query" | "Exec" | "Redirect" | "Write" | "Error" | "createElement" | "getElementById")
}

fn tidy(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for x in p.split('/') { match x { "" | "." => {} ".." => { out.pop(); } _ => out.push(x) } }
    out.join("/")
}

