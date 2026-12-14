//! fix command: scan -> fix -> guard -> apply on a copy -> verify -> re-scan.
//! The original project is never modified.

use crate::finding::*;
use crate::scan::{self, ScanResult};
use crate::{diff, fixers, guard};
use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::process::Command;

pub const COPY_IGNORE: &[&str] = &[".git", "node_modules", "venv", ".venv", "__pycache__", "helperbot-out"];

/// Copy a folder, skipping the named directories/files anywhere. Symlinks are copied as links.
pub fn copy_tree(src: &Path, dst: &Path, ignore: &[&str]) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    let walker = walkdir::WalkDir::new(src).follow_links(false).into_iter();
    for e in walker.filter_entry(|e| e.depth() == 0 || !ignore.contains(&e.file_name().to_string_lossy().as_ref())) {
        let e = e?;
        let rel = e.path().strip_prefix(src)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dst.join(rel);
        let ft = e.file_type();
        if ft.is_dir() {
            std::fs::create_dir_all(&target)?;
        } else if ft.is_symlink() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(std::fs::read_link(e.path())?, &target)?;
        } else if ft.is_file() {
            std::fs::copy(e.path(), &target)?;
        }
    }
    Ok(())
}

pub fn project_deps(root: &Path) -> HashSet<String> {
    let mut deps = HashSet::new();
    let walker = walkdir::WalkDir::new(root).follow_links(false).into_iter();
    for e in walker.filter_entry(|e| !(e.depth() > 0 && e.file_type().is_dir() && scan::skip_dir(&e.file_name().to_string_lossy()))).flatten() {
        if e.file_type().is_file() && e.file_name() == "package.json" {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(e.path()).unwrap_or_default()) {
                for s in ["dependencies", "devDependencies"] {
                    if let Some(o) = v.get(s).and_then(|x| x.as_object()) {
                        deps.extend(o.keys().cloned());
                    }
                }
            }
        }
    }
    deps
}

#[derive(Debug, Serialize, Clone)]
pub struct Verification {
    pub file: String,
    pub check: String,
    pub ok: bool,
    pub detail: String,
}

fn has(cmd: &str) -> bool {
    Command::new(cmd).arg("--version").output().is_ok()
}

pub fn verify(root: &Path, changed: &[String]) -> Vec<Verification> {
    let mut out = Vec::new();
    for rel in changed {
        let path = root.join(rel);
        let run = |cmd: &str, args: &[&str], check: &str| {
            let o = Command::new(cmd).args(args).arg(&path).output();
            let (ok, detail) = match o {
                Ok(o) => (o.status.success(), take(String::from_utf8_lossy(&o.stderr).trim(), 300)),
                Err(e) => (false, e.to_string()),
            };
            Verification { file: rel.clone(), check: check.into(), ok, detail }
        };
        if (rel.ends_with(".js") || rel.ends_with(".cjs")) && has("node") {
            out.push(run("node", &["--check"], "node --check"));
        } else if rel.ends_with(".py") && has("python3") {
            out.push(run("python3", &["-m", "py_compile"], "py_compile"));
        } else if rel.ends_with(".json") {
            let r = serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&path).unwrap_or_default());
            out.push(Verification { file: rel.clone(), check: "valid JSON".into(), ok: r.is_ok(),
                detail: r.err().map(|e| e.to_string()).unwrap_or_default() });
        }
    }
    out
}

#[derive(Debug, Serialize)]
pub struct FixResult {
    pub project: String,
    pub before: ScanResult,
    pub after: ScanResult,
    pub applied: Vec<serde_json::Value>,
    pub skipped: Vec<serde_json::Value>,
    pub guard: guard::GuardResult,
    pub verification: Vec<Verification>,
    pub rolled_back: bool,
    #[serde(skip)]
    pub patch: String,
    pub changed_files: Vec<String>,
    pub patched_dir: String,
}

pub fn run(project: &Path, out_dir: &Path, approve: Option<HashSet<String>>, use_external: bool) -> Result<FixResult> {
    let project = std::fs::canonicalize(project)?;
    std::fs::create_dir_all(out_dir)?;
    let out_dir = std::fs::canonicalize(out_dir)?;
    let patched = out_dir.join("patched");
    if patched.exists() {
        std::fs::remove_dir_all(&patched)?;
    }
    let mut before = scan::scan(&project, use_external);
    let fixable: Vec<&Finding> = before.findings.iter().filter(|f| f.fixer.is_some()).collect();
    let approved_ids: HashSet<String> = match approve {
        None => fixable.iter().map(|f| f.id.clone()).collect(),
        Some(ids) => ids,
    };
    let approved: Vec<&Finding> = fixable.iter().copied().filter(|f| approved_ids.contains(&f.id)).collect();

    copy_tree(&project, &patched, COPY_IGNORE)?;
    let files = scan::iter_files(&patched);
    let originals = scan::read_all(&patched, &files);
    let (new_files, ctx) = fixers::apply_fixes(&originals, &before.findings, &approved_ids, project_deps(&project));
    let changes: Vec<(String, Option<&str>, Option<&str>)> = {
        let mut keys: Vec<&String> = originals.keys().chain(new_files.keys()).collect();
        keys.sort();
        keys.dedup();
        keys.into_iter().map(|k| (k.clone(), originals.get(k).map(String::as_str), new_files.get(k).map(String::as_str))).collect()
    };
    let patch = diff::make_diff(&changes);
    let gres = guard::check(&patch, &approved, &[], 400, 0.7);
    let changed: Vec<String> = new_files.iter().filter(|(k, v)| originals.get(*k) != Some(v)).map(|(k, _)| k.clone()).collect();
    let (mut verification, mut rolled_back) = (Vec::new(), false);
    if gres.passed {
        for rel in &changed {
            let dest = patched.join(rel);
            if let Some(p) = dest.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&dest, &new_files[rel])?;
        }
        verification = verify(&patched, &changed);
        if !verification.iter().all(|v| v.ok) {
            rolled_back = true;
            std::fs::remove_dir_all(&patched)?;
            copy_tree(&project, &patched, COPY_IGNORE)?;
        }
    }
    let after = scan::scan(&patched, use_external);
    let applied_ids: HashSet<&String> = ctx.applied.iter().map(|a| &a.0).collect();
    for f in before.findings.iter_mut() {
        let status = if approved_ids.contains(&f.id) && applied_ids.contains(&f.id) && !rolled_back {
            "fixed"
        } else if f.fixer.is_some() && f.mode != "report" {
            "needs review"
        } else {
            "your action"
        };
        f.status = Some(status.into());
    }
    let res = FixResult {
        project: project.to_string_lossy().into(),
        applied: ctx.applied.iter().map(|(a, b, c)| serde_json::json!({"finding": a, "fixer": b, "note": c})).collect(),
        skipped: ctx.skipped.iter().map(|(a, b)| serde_json::json!({"finding": a, "reason": b})).collect(),
        before, after, guard: gres, verification, rolled_back, patch, changed_files: changed,
        patched_dir: patched.to_string_lossy().into(),
    };
    std::fs::write(out_dir.join("helperbot.patch"), &res.patch)?;
    std::fs::write(out_dir.join("results.json"), serde_json::to_string_pretty(&res)?)?;
    Ok(res)
}

pub fn originals_map(root: &Path) -> BTreeMap<String, String> {
    scan::read_all(root, &scan::iter_files(root))
}
