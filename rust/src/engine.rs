//! One project from start to finish: what was found in it, its repaired copy, and the downloads. It is the same on a
//! computer and inside a browser. Whoever calls this brings the files and the history, and shows what comes out.
use crate::model::Finding;
use crate::{harden, live, secrets, threats};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const STAGES: &[(&str, &str)] = &[
    ("clone", "Fetch the repository"),
    ("leaks", "Look for exposed keys, in files and git history"),
    ("profile", "Recognise what kind of project it is"),
    ("map", "Map entry points and vulnerabilities"),
    ("harden", "Add protections as new files"),
    ("verify", "Test that everything still works"),
    ("package", "Package the zip"),
];

#[derive(Clone, Default)]
pub struct Project {
    /// The name alone, and as people write it: `shop` and `ann/shop`.
    pub name: String,
    pub display: String,
    pub url: String,
    pub branch: String,
    pub sha: String,
    /// The folder for this scan, and in it the project as it was.
    pub base: PathBuf,
    pub src: PathBuf,
    /// In the app: the folder of the person's own that this is a copy of.
    pub folder: Option<PathBuf>,
    pub leaks: Vec<secrets::Leak>,
    pub history: secrets::History,
    /// The keys in today's files alone, as they were found before the older versions were read.
    pub today: Option<Vec<secrets::Leak>>,
}

/// What is needed to test the repairs later, or to put them somewhere.
pub struct Kept { pub hr: harden::HardenResult, pub th: threats::ThreatResult, pub arch: crate::profile::Archetype, pub host: Option<crate::stack::Host> }

impl Project {
    fn at(&self) -> String { self.src.to_string_lossy().into_owned() }
    pub fn out(&self) -> PathBuf { self.base.join("out") }
}

/// The page this project shows its visitors, ready for the small window. It can be a couple of megabytes, so it waits on disk.
pub fn own_page(p: &Project) -> Option<PathBuf> {
    let (at, page) = (p.base.join("page.html"), live::page(&p.src)?);
    std::fs::write(&at, page).ok().map(|_| at)
}

/// What kind of project it is, with the other kinds to choose from.
pub fn recognise(p: &Project) -> Value {
    let det = crate::profile::detect_path(&p.at());
    json!({
        "detected": det.chosen,
        "label": det.label,
        "confident": det.confident,
        "options": crate::profile::ALL.iter().map(|a| json!({"slug": a.slug(), "label": a.label(), "summary": a.summary()})).collect::<Vec<_>>(),
        "ranked": det.ranked,
        "stack": det.stack, "hosting": det.hosting, "host": det.host,
    })
}

/// Find what is wrong, repair a copy, and make sure the original is as it was. `show` hears about each step as it ends.
pub fn repair(p: &Project, arch: crate::profile::Archetype, host: Option<crate::stack::Host>, stage: &dyn Fn(&str), show: &dyn Fn(&str, Value)) -> Result<Kept, String> {
    let src = p.at();
    stage("map");
    let ignored = crate::scan::gitignored_env(&src);
    // The scan leaves settings out that git ignores. Did the search for keys do the same?
    let same = ignored == (ignored && p.folder.is_some());
    let mut th = threats::analyse_with(&src, p.today.clone().filter(|_| same));
    th.scan.blind.cover = crate::coverage::of(&src, p.folder.is_some() && ignored);
    show("map", live::map(&p.src, &th));

    stage("harden");
    let hr = harden::run_full(&src, Some(&p.out().to_string_lossy()), false, Some(arch), host, &p.leaks, Some(&th.scan))?;
    show("harden", live::harden(&p.src, &hr));

    stage("verify");
    if !hr.changed.is_empty() || !hr.original_untouched { return Err("Safety check failed: an existing file changed, so nothing was produced.".into()); }
    let (original, hardened) = &hr.prints;
    if original.iter().any(|(k, v)| hardened.get(k) != Some(v)) { return Err("Safety check failed: the hardened copy differs from the original.".into()); }
    show("verify", live::verified(original, &hr.check));
    Ok(Kept { hr, th, arch, host })
}

pub struct Packed { pub zip: PathBuf, pub zip_name: String, pub applied: Option<PathBuf>, pub summary: Value }

/// What was found when a finished zip was opened again.
#[derive(Default)]
pub struct Opened { pub files: usize, pub ours: usize }

/// Pack the downloads and write down the results, after the repairs and again after a test.
pub fn pack(p: &Project, k: &Kept, trial: Option<&crate::trial::Trial>) -> Result<Packed, String> {
    let (hr, name) = (&k.hr, &p.name);
    let zip_name = format!("{name}-helperbot.zip");
    let (zip, applied) = (p.base.join(&zip_name), p.base.join("applied.zip"));
    // Private settings that git ignores in someone's own folder don't belong in a file that gets passed on.
    let private = p.folder.is_some() && crate::scan::gitignored_env(&hr.target);
    let whole: Vec<String> = inside(&hr.target).into_iter().filter(|f| !(private && secrets::is_real_env(f))).collect();
    let ours: Vec<String> = whole.iter().filter(|f| !p.src.join(f).exists()).cloned().collect();
    only_clean(p, hr, &ours)?;
    let none = Default::default();
    // With a repaired copy, the other download is for people who want nothing of theirs touched. It holds only what was
    // added: the rest would be their own project a second time.
    let some = !hr.applied.is_empty();
    let first = zipped(&hr.target, &zip, &format!("{name}-helperbot"), &none, &hr.prints.0, if some { &ours } else { &whole })?;
    let all = if some { zipped(&hr.target, &applied, &format!("{name}-helperbot-applied"), &hr.applied, &hr.prints.0, &whole)? } else { first };
    let size = |z: &Path| std::fs::metadata(z).map_or(0, |m| m.len());
    let opened = Opened { files: all, ours: ours.len() };
    let mut summary = summarise(p, k, size(if some { &applied } else { &zip }), trial);
    summary["gates"] = json!(crate::coverage::gates(p, k, &opened, trial));
    summary["coverage"] = json!(hr.blind.cover);
    summary["leaks"] = json!(p.leaks);
    summary["history"] = json!(p.history);
    if let Some(f) = &p.folder { summary["folder"] = json!(f.to_string_lossy()); }
    Ok(Packed { zip, zip_name, applied: some.then_some(applied), summary })
}

/// The last look at what we wrote ourselves: none of the keys we found may be in there, not even in the report.
fn only_clean(p: &Project, hr: &harden::HardenResult, ours: &[String]) -> Result<(), String> {
    if p.leaks.is_empty() { return Ok(()); }
    let holds = |f: &&String| std::fs::read_to_string(Path::new(&hr.target).join(f)).is_ok_and(|t| secrets::carries(crate::util::basename(f), &t, &p.leaks));
    match ours.iter().find(holds) { Some(f) => Err(format!("Safety check failed: a file we wrote ({f}) would have held one of your keys, so nothing was produced.")), None => Ok(()) }
}

/// Every file the repaired copy changes or adds, with its whole new text: what a pull request is made of.
pub fn changes(k: &Kept) -> std::collections::BTreeMap<String, String> {
    let mut all: std::collections::BTreeMap<String, String> = k.hr.added.iter().filter_map(|a| Some((a.path.clone(), std::fs::read_to_string(Path::new(&k.hr.target).join(&a.path)).ok()?))).collect();
    all.extend(k.hr.applied.iter().map(|(f, t)| (f.clone(), t.clone())));
    all
}

/// The files of a folder, with their names in it. Shortcuts to other places are left out.
fn inside(root: &str) -> Vec<String> {
    let mut all: Vec<String> = walkdir::WalkDir::new(root).into_iter().flatten().filter(|e| e.file_type().is_file()).filter_map(|e| Some(e.path().strip_prefix(root).ok()?.to_string_lossy().replace('\\', "/"))).collect();
    all.sort();
    all
}

/// Would packing make this smaller? Photos and videos are packed already, so that would only take time. A piece of it tells.
fn shrinks(at: &Path) -> bool {
    let mut head = Vec::new();
    if std::fs::File::open(at).and_then(|f| std::io::Read::read_to_end(&mut std::io::Read::take(f, 128 * 1024), &mut head)).is_err() { return true; }
    let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
    z.write_all(&head).is_ok() && z.finish().is_ok_and(|s| s.len() < head.len() - head.len() / 100)
}

/// Pack `files`, then open the zip again and compare every single one before anyone gets it. `changed` replaces the
/// contents of some files on their way in; nothing on disk is edited. `original` are the fingerprints of the person's own
/// files from before anything was done with them, so the two ends of the whole way are compared.
fn zipped(from: &str, to: &Path, top: &str, changed: &BTreeMap<String, String>, original: &BTreeMap<String, String>, files: &[String]) -> Result<usize, String> {
    let broke = |e: &dyn std::fmt::Display| format!("could not package the zip: {e}");
    let mut z = zip::ZipWriter::new(std::io::BufWriter::new(std::fs::File::create(to).map_err(|e| broke(&e))?));
    let mut prints: HashMap<String, String> = HashMap::new();
    for f in files {
        let packed = !changed.contains_key(f) && !shrinks(&Path::new(from).join(f));
        let how: zip::write::FileOptions<()> = zip::write::FileOptions::default().compression_method(if packed { zip::CompressionMethod::Stored } else { zip::CompressionMethod::Deflated }).compression_level((!packed).then_some(9));
        let name = format!("{top}/{f}");
        z.start_file(name.clone(), how).map_err(|e| broke(&e))?;
        let print = match (changed.get(f), original.get(f)) {
            (Some(text), _) => { z.write_all(text.as_bytes()).map_err(|e| broke(&e))?; format!("{:x}", Sha256::digest(text)) }
            (None, known) => {
                let mut own = known.is_none().then(Sha256::new);
                copied(&mut std::fs::File::open(Path::new(from).join(f)).map_err(|e| broke(&e))?, &mut z, own.as_mut()).map_err(|e| broke(&e))?;
                known.cloned().or(own.map(|h| format!("{:x}", h.finalize()))).unwrap_or_default()
            }
        };
        prints.insert(name, print);
    }
    std::io::Write::flush(&mut z.finish().map_err(|e| broke(&e))?).map_err(|e| broke(&e))?;
    let n = same_inside(to, &prints);
    if n.is_err() { let _ = std::fs::remove_file(to); }
    n
}

fn copied(from: &mut dyn std::io::Read, to: &mut dyn std::io::Write, mut print: Option<&mut Sha256>) -> std::io::Result<()> {
    let mut part = vec![0; 64 * 1024];
    loop { match from.read(&mut part)? { 0 => return Ok(()), n => { if let Some(p) = print.as_mut() { p.update(&part[..n]); } to.write_all(&part[..n])?; } } }
}

/// The last gate: what is in the zip is exactly what should be in it, and every name stays inside the folder it is unpacked to.
fn same_inside(at: &Path, prints: &HashMap<String, String>) -> Result<usize, String> {
    let wrong = |what: &str| format!("Safety check failed: the finished zip {what}, so nothing was produced.");
    let mut z = zip::ZipArchive::new(std::io::BufReader::new(std::fs::File::open(at).map_err(|_| wrong("can’t be opened"))?)).map_err(|_| wrong("can’t be opened"))?;
    if z.len() != prints.len() { return Err(wrong("has files too many or too few")); }
    for i in 0..z.len() {
        let mut f = z.by_index(i).map_err(|_| wrong("can’t be read"))?;
        if f.enclosed_name().is_none() || f.is_symlink() { return Err(wrong("has a file that leads out of its folder")); }
        let (name, mut print) = (f.name().map(|n| n.into_owned()).map_err(|_| wrong("has a file without a proper name"))?, Sha256::new());
        copied(&mut f, &mut std::io::sink(), Some(&mut print)).map_err(|_| wrong("has a damaged file"))?;
        if prints.get(&name) != Some(&format!("{:x}", print.finalize())) { return Err(wrong("has a file that differs from yours")); }
    }
    Ok(z.len())
}

fn brief(f: &Finding) -> Value {
    json!({
        "severity": f.severity, "title": f.title, "file": f.file, "line": f.line, "cwe": f.cwe,
        "explain": f.explain, "fix": f.fix, "suggested": f.suggested.as_deref().map(secrets::redact),
        "snippet": f.snippet.chars().take(200).collect::<String>(),
        "mitigated_by": f.mitigated_by, "example": harden::example(f),
        "rotate": f.rule.starts_with("SEC-") || f.rule.starts_with("GITLEAKS"), "tried": f.tried, "open": f.rule.starts_with("OPEN-"),
        "sure": if f.sure == "confirmed" || f.sure == "check" { f.sure.as_str() } else { "likely" }, "why": f.why,
        "route": f.route.iter().take(8).collect::<Vec<_>>(),
    })
}

fn summarise(p: &Project, k: &Kept, zip_bytes: u64, trial: Option<&crate::trial::Trial>) -> Value {
    let (th, hr) = (&k.th, &k.hr);
    let order = |s: &str| match s { "critical" => 0, "high" => 1, "medium" => 2, "low" => 3, _ => 9 };
    let mut fs = hr.findings.clone();
    // What needs a look by hand comes after what we are sure or fairly sure of.
    let rank = |s: &str| match s { "confirmed" => 0, "check" => 2, _ => 1 };
    fs.sort_by(|a, b| (a.sure == "check").cmp(&(b.sure == "check")).then(order(&a.severity).cmp(&order(&b.severity))).then(rank(&a.sure).cmp(&rank(&b.sure))).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    let by = |s: &str| -> Vec<Value> { fs.iter().filter(|f| f.status == s).map(brief).collect() };
    let counts = &th.counts;
    // Tests, docs and examples: how many of each kind and where, not a to-do list.
    let mut kinds: HashMap<&str, Vec<&Finding>> = HashMap::new();
    for f in fs.iter().filter(|f| f.status == "aside") { kinds.entry(f.title.as_str()).or_default().push(f); }
    let mut kinds: Vec<_> = kinds.into_iter().collect();
    kinds.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(b.0)));
    let aside = json!({"total": kinds.iter().map(|k| k.1.len()).sum::<usize>(), "kinds": kinds.iter().take(12).map(|(t, v)| json!({"title": t, "count": v.len(), "where": v.iter().take(3).map(|f| f.loc()).collect::<Vec<_>>()})).collect::<Vec<_>>()});
    // One numbered to-do list for the page and the assistant. The id ignores the line number, so a
    // finding keeps its identity when code above it moves.
    let mut seen: HashMap<String, usize> = HashMap::new();
    // What the repaired copy already takes care of comes last, so the list starts with what is left.
    let mut open: Vec<&Finding> = fs.iter().filter(|f| f.status != "fixed" && f.status != "hygiene" && f.status != "aside" && f.status != "cleared" && f.rule != "PRJ-NO-CI").collect();
    open.sort_by_key(|f| hr.solved(f));
    let issues: Vec<Value> = open.into_iter().enumerate().map(|(i, f)| {
        let base = format!("{}|{}|{}", f.rule, f.file, f.snippet);
        let k = seen.entry(base.clone()).or_default();
        *k += 1;
        let id: String = Sha256::digest(format!("{base}|{k}").as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
        let mut v = brief(f);
        v["n"] = json!(i + 1);
        v["id"] = json!(id);
        v["weight"] = json!(crate::model::weight(f));
        v["solved"] = json!(hr.solved(f));
        v
    }).collect();
    let weight = fs.iter().filter(|f| f.counts()).map(crate::model::weight).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    // What the second look decided, including the alarms it dropped, so that decision can be checked.
    let gone: Vec<&Finding> = fs.iter().filter(|f| f.status == "cleared").collect();
    let sure = |s: &str| issues.iter().filter(|i| i["sure"] == s).count();
    let second_look = json!({
        "confirmed": sure("confirmed"), "likely": sure("likely"), "check": sure("check"), "cleared": gone.len(),
        "ruled_out": gone.iter().take(40).map(|f| json!({"title": f.title, "file": f.file, "line": f.line, "why": f.cleared})).collect::<Vec<_>>(),
        "blind": harden::blind_words(&hr.blind),
        "by_hand": hr.blind.open.iter().map(|(f, l, w)| json!({"file": f, "line": l, "what": w})).collect::<Vec<_>>(),
    });
    let mut edited: Vec<&String> = hr.applied.keys().collect();
    edited.sort();
    json!({
        "issues": issues,
        "repo": p.display,
        "url": p.url.trim_end_matches(".git"),
        "ref": p.branch,
        "commit": p.sha.chars().take(12).collect::<String>(),
        "profile": { "slug": hr.arch_slug, "label": hr.arch_label, "measures": hr.measures, "stack": hr.detection.stack, "hosting": hr.detection.hosting, "why": hr.detection.ranked.iter().find(|c| c.archetype == hr.arch_slug).map(|c| c.signals.clone()).unwrap_or_default() },
        "notes": hr.notes,
        "applied": { "files": edited, "connected": hr.connected, "settings": hr.settings },
        "files_checked": hr.checked,
        "files_changed": hr.changed.len(),
        "entry_points": th.entry_points.len(),
        "buckets": { "way_in": th.groups["way_in"].len(), "way_out": th.groups["way_out"].len(), "run_code": th.groups["run_code"].len() },
        "counts": { "critical": counts.critical, "high": counts.high, "medium": counts.medium, "low": counts.low },
        "total": fs.iter().filter(|f| f.counts()).count(),
        "second_look": second_look,
        "weight": weight,
        "aside": aside,
        "scores": hr.scores,
        "compare": crate::graph::compare(hr, trial),
        "added": hr.added.iter().map(|a| json!({"path": a.path, "title": a.title, "switch_on": a.switch_on, "fill_in": a.fill_in})).collect::<Vec<_>>(),
        "skipped": hr.skipped.iter().map(|(p, r)| json!({"path": p, "reason": r})).collect::<Vec<_>>(),
        "introduced": hr.introduced.len(),
        "fixed": by("fixed"), "switch_on": by("switch_on"), "code": by("code"), "outside": by("outside"), "hygiene": by("hygiene"),
        "patch": hr.patch_rel,
        "patch_guard_passed": hr.patch_guard_passed,
        "report_md": hr.report_md,
        "zip_bytes": zip_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(name: &str) -> PathBuf { let d = std::env::temp_dir().join(format!("hb-{name}-{}", std::process::id())); let _ = std::fs::remove_dir_all(&d); std::fs::create_dir_all(&d).unwrap(); d }
    fn print(t: &str) -> String { format!("{:x}", Sha256::digest(t)) }

    #[test]
    fn a_zip_is_only_handed_over_if_it_holds_exactly_what_it_should() {
        let d = place("gate");
        let pack = |files: &[(&str, &str)]| {
            let at = d.join("a.zip");
            let mut z = zip::ZipWriter::new(std::fs::File::create(&at).unwrap());
            for (n, t) in files { z.start_file(*n, zip::write::FileOptions::<()>::default()).unwrap(); z.write_all(t.as_bytes()).unwrap(); }
            z.finish().unwrap();
            at
        };
        let want: HashMap<String, String> = [("a/x.js".to_string(), print("1")), ("a/y.js".to_string(), print("2"))].into();
        assert_eq!(same_inside(&pack(&[("a/x.js", "1"), ("a/y.js", "2")]), &want), Ok(2));
        assert!(same_inside(&pack(&[("a/x.js", "1"), ("a/y.js", "changed")]), &want).unwrap_err().contains("differs"));
        assert!(same_inside(&pack(&[("a/x.js", "1")]), &want).unwrap_err().contains("too many or too few"));
        assert!(same_inside(&pack(&[("a/x.js", "1"), ("a/z.js", "2")]), &want).is_err());
        let out: HashMap<String, String> = [("../x.js".to_string(), print("1"))].into();
        assert!(same_inside(&pack(&[("../x.js", "1")]), &out).unwrap_err().contains("leads out"));
        // Cut off in the middle, as on a full disk.
        let at = pack(&[("a/x.js", "1"), ("a/y.js", "2")]);
        let b = std::fs::read(&at).unwrap();
        std::fs::write(&at, &b[..b.len() / 2]).unwrap();
        assert!(same_inside(&at, &want).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_second_download_holds_only_what_was_added() {
        let d = place("pack");
        let src = d.join("src/shop");
        std::fs::create_dir_all(src.join("public")).unwrap();
        for (f, t) in [("package.json", r#"{"name":"shop","dependencies":{"express":"4"}}"#), ("server.js", "const express = require('express');\nconst app = express();\napp.get('/', (q, r) => r.send('hi'));\napp.listen(3000);\n"), ("public/a.txt", &"the same line again and again\n".repeat(5000))] { std::fs::write(src.join(f), t).unwrap(); }
        let p = Project { name: "shop".into(), base: d.clone(), src, ..Default::default() };
        let k = repair(&p, crate::profile::Archetype::from_slug("website").unwrap_or(crate::profile::ALL[0]), None, &|_| {}, &|_, _| {}).unwrap();
        let done = pack(&p, &k, None).unwrap();
        let names = |z: &Path| zip::ZipArchive::new(std::fs::File::open(z).unwrap()).unwrap().file_names().map(|n| n.unwrap().into_owned()).collect::<Vec<_>>();
        let (added, whole) = (names(&done.zip), names(done.applied.as_ref().unwrap()));
        assert!(!added.is_empty() && added.iter().all(|f| !["server.js", "package.json", "a.txt"].iter().any(|o| f.ends_with(&format!("/{o}")))), "{added:?}");
        assert_eq!(whole.len(), added.len() + 3);
        assert!(std::fs::metadata(done.applied.unwrap()).unwrap().len() < 60_000, "150 KB of the same line");
        assert!(done.summary["gates"].as_array().unwrap().iter().all(|g| g["state"] == "passed"), "{}", done.summary["gates"]);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
