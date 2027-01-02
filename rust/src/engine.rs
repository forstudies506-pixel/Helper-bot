//! One project from start to finish: what was found in it, its repaired copy, and the downloads. It is the same on a
//! computer and inside a browser. Whoever calls this brings the files and the history, and shows what comes out.
use crate::model::Finding;
use crate::{harden, live, secrets, threats};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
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
    let th = threats::analyse(&src);
    show("map", live::map(&p.src, &th));

    stage("harden");
    let hr = harden::run_full(&src, Some(&p.out().to_string_lossy()), false, Some(arch), host, &p.leaks, Some(&th.scan))?;
    show("harden", live::harden(&p.src, &hr));

    stage("verify");
    if !hr.changed.is_empty() || !hr.original_untouched { return Err("Safety check failed: an existing file changed, so nothing was produced.".into()); }
    let (original, hardened) = (harden::snapshot(&src), harden::snapshot(&hr.target));
    if original.iter().any(|(k, v)| hardened.get(k) != Some(v)) { return Err("Safety check failed: the hardened copy differs from the original.".into()); }
    show("verify", live::verified(&original, &hr.check));
    Ok(Kept { hr, th, arch, host })
}

pub struct Packed { pub zip: PathBuf, pub zip_name: String, pub applied: Option<PathBuf>, pub summary: Value }

/// Pack the downloads and write down the results, after the repairs and again after a test.
pub fn pack(p: &Project, k: &Kept, trial: Option<&crate::trial::Trial>) -> Result<Packed, String> {
    let (hr, name) = (&k.hr, &p.name);
    let zip_name = format!("{name}-helperbot.zip");
    let zip = p.base.join(&zip_name);
    // Private settings that git ignores in someone's own folder don't belong in a file that gets passed on.
    let private = p.folder.is_some() && crate::scan::gitignored_env(&hr.target);
    let leave_out = |f: &str| private && secrets::is_real_env(f);
    make_zip(&hr.target, &zip, &format!("{name}-helperbot"), &Default::default(), &leave_out).map_err(|e| format!("could not package the zip: {e}"))?;
    let applied = p.base.join("applied.zip");
    let applied = (!hr.applied.is_empty() && make_zip(&hr.target, &applied, &format!("{name}-helperbot-applied"), &hr.applied, &leave_out).is_ok()).then_some(applied);
    let mut summary = summarise(p, k, std::fs::metadata(&zip).map(|m| m.len()).unwrap_or(0), trial);
    summary["leaks"] = json!(p.leaks);
    summary["history"] = json!(p.history);
    if let Some(f) = &p.folder { summary["folder"] = json!(f.to_string_lossy()); }
    Ok(Packed { zip, zip_name, applied, summary })
}

/// Every file the repaired copy changes or adds, with its whole new text: what a pull request is made of.
pub fn changes(k: &Kept) -> std::collections::BTreeMap<String, String> {
    let mut all: std::collections::BTreeMap<String, String> = k.hr.added.iter().filter_map(|a| Some((a.path.clone(), std::fs::read_to_string(Path::new(&k.hr.target).join(&a.path)).ok()?))).collect();
    all.extend(k.hr.applied.iter().map(|(f, t)| (f.clone(), t.clone())));
    all
}

/// `changed` replaces the contents of some files on their way into the zip; nothing on disk is edited.
/// `leave_out` names what stays behind.
fn make_zip(src: &str, zpath: &Path, top: &str, changed: &std::collections::BTreeMap<String, String>, leave_out: &dyn Fn(&str) -> bool) -> std::io::Result<()> {
    let file = std::fs::File::create(zpath)?;
    let mut zipw = zip::ZipWriter::new(file);
    let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let sp = Path::new(src);
    let mut entries: Vec<_> = walkdir::WalkDir::new(src).sort_by_file_name().into_iter().flatten().collect();
    entries.sort_by_key(|e| e.path().to_path_buf());
    for e in entries {
        if e.path_is_symlink() || !e.file_type().is_file() {
            continue;
        }
        let rel = match e.path().strip_prefix(sp) {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };
        if leave_out(&rel) { continue; }
        let arc = format!("{top}/{rel}");
        zipw.start_file(arc, opts)?;
        match changed.get(&rel) {
            Some(text) => zipw.write_all(text.as_bytes())?,
            None => zipw.write_all(&std::fs::read(e.path())?)?,
        }
    }
    zipw.finish()?;
    Ok(())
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
