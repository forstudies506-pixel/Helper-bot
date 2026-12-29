//! What the before-and-after graphs show. Every number here was counted or measured; where one had to be worked
//! out instead, the graph says so. The drawing is in web/static/graph.js, for the site and the saved page alike.
use crate::harden::HardenResult;
use crate::model::Finding;
use crate::trial::Trial;
use serde_json::{json, Value};

/// What an attacker could do with a problem, in plain words. The order is the order in the graph.
const KINDS: &[(&str, &[&str])] = &[
    ("Read or change your database", &["CWE-89", "CWE-943", "CWE-90", "CWE-643"]),
    ("Run code on your server", &["CWE-78", "CWE-94", "CWE-95", "CWE-98", "CWE-434", "CWE-502", "CWE-506", "CWE-507", "CWE-494", "CWE-1336", "CWE-470", "CWE-1321"]),
    ("Attack your visitors", &["CWE-79", "CWE-601", "CWE-829", "CWE-345", "CWE-693", "CWE-1004", "CWE-942", "CWE-352", "CWE-319"]),
    ("Get in without permission", &["CWE-306", "CWE-307", "CWE-287", "CWE-284", "CWE-347", "CWE-915", "CWE-269", "CWE-250", "CWE-732", "CWE-1327", "CWE-1392"]),
    ("Read your files and keys", &["CWE-798", "CWE-22", "CWE-538", "CWE-532", "CWE-312", "CWE-918", "CWE-611", "CWE-209", "CWE-497", "CWE-200", "CWE-530", "CWE-527", "CWE-311", "CWE-922", "CWE-489", "CWE-draft"]),
    ("Break your encryption", &["CWE-295", "CWE-326", "CWE-327", "CWE-328", "CWE-338"]),
    ("Overload your site", &["CWE-770", "CWE-1333", "CWE-400"]),
    ("Use a known hole in a package", &["CWE-1395"]),
];

fn kind(f: &Finding) -> &'static str {
    if f.rule == "DEP-VULN" || f.rule == "NPM-AUDIT" { return "Use a known hole in a package"; }
    KINDS.iter().find(|k| k.1.contains(&f.cwe.as_str())).map(|k| k.0).unwrap_or("Something else")
}

/// Everything the graphs need, before and after the repairs in the ready-made copy.
pub fn compare(r: &HardenResult, trial: Option<&Trial>) -> Value {
    // Tidiness, such as having no README, is nothing an attacker can use.
    let open = |f: &&Finding| f.counts() && f.status != "hygiene" && f.rule != "PRJ-NO-CI";
    let mut kinds: Vec<(&str, usize, usize)> = Vec::new();
    for name in KINDS.iter().map(|k| k.0).chain(["Something else"]) {
        let all: Vec<&Finding> = r.findings.iter().filter(open).filter(|f| kind(f) == name).collect();
        if !all.is_empty() { kinds.push((name, all.len(), all.iter().filter(|f| !r.solved(f)).count())); }
    }
    let total = |i: usize| kinds.iter().map(|k| if i == 0 { k.1 } else { k.2 }).sum::<usize>();
    json!({
        "safety": { "before": r.scores.before, "after": r.scores.ready, "problems": [total(0), total(1)], "kinds": kinds.iter().map(|k| json!({"name": k.0, "before": k.1, "after": k.2})).collect::<Vec<_>>() },
        "weight": r.weight, "phone": crate::speed::PHONE_BYTES_A_SECOND,
        "check": r.check, "trial": trial,
    })
}

/// The graphs as a page of their own, to open in any browser. It loads nothing from anywhere.
pub fn page(project: &str, data: &Value) -> String {
    let safe = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;");
    format!(r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{0}: before and after</title>
<style>{1}
{2}</style>
</head>
<body>
<main class="ba-page"><h1>{0}</h1><p class="ba-lede">Before and after Helper Bot. {3} UTC.</p><section id="ba" class="ba"></section></main>
<script type="application/json" id="data">{4}</script>
<script>{5}
drawCompare(document.getElementById('ba'), JSON.parse(document.getElementById('data').textContent));</script>
</body>
</html>
"##, safe(project), include_str!("../web/static/graph.css"), PAGE_CSS, crate::nowstamp(), serde_json::to_string(data).unwrap_or_default().replace("</", "<\\/"), include_str!("../web/static/graph.js"))
}

const PAGE_CSS: &str = ":root{color-scheme:light dark;--ink:#1b1613;--ink-2:#5b524c;--paper:#fbfaf8;--rule:#e4dfd9;--ba-before:#8d857e;--ba-after:#c2410c;--ba-ok:#15803d}\
@media (prefers-color-scheme:dark){:root{--ink:#f6f2ee;--ink-2:#b9afa7;--paper:#141110;--rule:#38312d;--ba-before:#958c85;--ba-after:#f97316;--ba-ok:#4ade80}}\
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif}.ba-page{max-width:60rem;margin:0 auto;padding:2.5rem 1.25rem 4rem}.ba-page h1{margin:0;font-size:1.9rem;line-height:1.2}.ba-lede{margin:.4rem 0 2rem;color:var(--ink-2)}";
