//! Self-contained HTML report for the fix command.

use crate::finding::*;
use crate::pipeline::FixResult;
use std::path::Path;

fn sev_color(s: &str) -> &'static str {
    match s {
        "critical" => "#b42318",
        "high" => "#c4320a",
        "medium" => "#b54708",
        _ => "#475467",
    }
}
fn status_color(s: &str) -> &'static str {
    match s {
        "fixed" => "#067647",
        "needs review" => "#b54708",
        _ => "#475467",
    }
}

fn rows(findings: &[&Finding]) -> String {
    findings.iter().map(|f| {
        let status = f.status.clone().unwrap_or_default();
        let snip = if f.snippet.is_empty() { String::new() } else { format!("<pre>{}</pre>", html_escape(&f.snippet)) };
        let st = if status.is_empty() { String::new() } else {
            format!("<span class=\"pill\" style=\"background:{}\">{}</span>", status_color(&status), html_escape(&status))
        };
        format!("<tr>\n<td><span class=\"pill\" style=\"background:{}\">{}</span></td>\n<td><b>{}</b><div class=\"muted\">{} · {} · {}</div>\n<div class=\"why\">{}</div><div class=\"fix\"><b>Fix:</b> {}</div></td>\n<td><code>{}</code>{}</td>\n<td>{}</td>\n</tr>",
            sev_color(&f.severity), html_escape(&f.severity), html_escape(&f.title), html_escape(&f.cwe), html_escape(&f.owasp),
            html_escape(&f.rule), html_escape(&f.explain), html_escape(&f.fix), html_escape(&f.loc()), snip, st)
    }).collect::<Vec<_>>().join("\n")
}

fn diff_html(patch: &str) -> String {
    lines(patch).iter().map(|l| {
        let cls = if l.starts_with('+') && !l.starts_with("+++") { "add" }
            else if l.starts_with('-') && !l.starts_with("---") { "del" }
            else if l.starts_with("@@") || l.starts_with("---") || l.starts_with("+++") { "hdr" } else { "" };
        format!("<span class=\"{cls}\">{}</span>", html_escape(l))
    }).collect::<Vec<_>>().join("\n")
}

fn count_text(c: &serde_json::Map<String, serde_json::Value>) -> String {
    let parts: Vec<String> = c.iter().filter(|(_, v)| v.as_u64().unwrap_or(0) > 0).map(|(k, v)| format!("{v} {k}")).collect();
    if parts.is_empty() { "none".into() } else { parts.join(" · ") }
}

pub fn render(r: &FixResult) -> String {
    let title = "Helper Bot security report";
    let (b, a, g) = (&r.before, &r.after, &r.guard);
    let fixed: Vec<&Finding> = b.findings.iter().filter(|f| f.status.as_deref() == Some("fixed")).collect();
    let left: Vec<&Finding> = b.findings.iter().filter(|f| f.status.as_deref() != Some("fixed")).collect();
    let ver = if r.verification.is_empty() { "<li>No files changed.</li>".to_string() } else {
        r.verification.iter().map(|v| format!("<li>{} - {}: <code>{}</code> {}</li>", if v.ok { "PASS" } else { "FAIL" },
            html_escape(&v.check), html_escape(&v.file), html_escape(&v.detail))).collect()
    };
    let guard_html = if g.passed {
        "<p class='ok'>PASSED: the patch only adds code, or edits lines that approved findings point at.</p>".to_string()
    } else {
        format!("<p class='bad'>REJECTED - nothing was applied:</p><ul>{}</ul>",
            g.reasons.iter().map(|x| format!("<li>{}</li>", html_escape(x))).collect::<String>())
    };
    let s = &g.stats;
    let skipped: String = r.skipped.iter().map(|x| format!("<li>{}: {}</li>",
        html_escape(x["finding"].as_str().unwrap_or("")), html_escape(x["reason"].as_str().unwrap_or("")))).collect();
    let project = Path::new(&r.project).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let skipped_tools = if b.tools_skipped.is_empty() { String::new() } else { format!(" · skipped: {}", html_escape(&b.tools_skipped.join("; "))) };
    let none_row = "<tr><td colspan=4>None</td></tr>";
    let fixed_rows = if fixed.is_empty() { none_row.to_string() } else { rows(&fixed) };
    let left_rows = if left.is_empty() { none_row.to_string() } else { rows(&left) };
    let diff = if r.patch.is_empty() { "No changes.".to_string() } else { diff_html(&r.patch) };
    format!(r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>
body{{font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;margin:0;background:#f7f7f5;color:#1d2939}}
main{{max-width:1100px;margin:0 auto;padding:28px 20px 60px}}h1{{font-size:24px;margin:0 0 4px}}h2{{font-size:18px;margin:32px 0 10px}}
.muted{{color:#667085;font-size:12.5px}}.cards{{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0}}
.card{{background:#fff;border:1px solid #e4e7ec;border-radius:10px;padding:14px 18px;min-width:200px;flex:1}}
.big{{font-size:38px;font-weight:700}}.arrow{{font-size:28px;align-self:center;color:#98a2b3}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e4e7ec;border-radius:10px;overflow:hidden}}
td,th{{text-align:left;vertical-align:top;padding:10px 12px;border-bottom:1px solid #eaecf0}}th{{background:#f2f4f7;font-size:13px}}
.pill{{color:#fff;border-radius:999px;padding:2px 9px;font-size:12px;white-space:nowrap}}
.why{{margin-top:4px}}.fix{{margin-top:4px;color:#344054}}pre{{margin:6px 0 0;white-space:pre-wrap;word-break:break-all;font-size:12px;background:#f2f4f7;padding:6px 8px;border-radius:6px}}
code{{font-size:12.5px}}.diff{{background:#0c111d;color:#d0d5dd;padding:14px;border-radius:10px;overflow:auto;font:12.5px/1.45 ui-monospace,Menlo,monospace;white-space:pre}}
.add{{color:#75e0a7}}.del{{color:#fda29b}}.hdr{{color:#84adff}}.ok{{color:#067647;font-weight:600}}.bad{{color:#b42318;font-weight:600}}
</style></head><body><main>
<h1>{title}</h1>
<div class="muted">Project: <code>{project}</code> · {files} files · {rules} built-in rules · tools used: {tools}{skipped_tools}</div>
<div class="cards">
<div class="card"><div class="muted">Security score before</div><div class="big" style="color:#b42318">{bs}</div><div class="muted">{bn} findings: {bc}</div></div>
<div class="arrow">&rarr;</div>
<div class="card"><div class="muted">Security score after automatic fixes</div><div class="big" style="color:#067647">{as_}</div><div class="muted">{an} findings: {ac}</div></div>
<div class="card"><div class="muted">Fixed automatically</div><div class="big">{nf}</div><div class="muted">{nl} still need you</div></div>
</div>
<p class="muted">Score = 100 × 40 / (40 + penalty), where each finding costs critical 10, high 6, medium 3, low 1. It never claims 100% safety; it shows progress.</p>

<h2>Diff guard (your code is protected)</h2>{guard_html}
<p class="muted">{sf} files in patch · {sa} lines added · {sr} lines changed ({se} on approved findings, {sc} comma-only) · {sn} new files</p>
<h2>Verification</h2><ul>{ver}</ul>{rb}

<h2>Fixed automatically ({nf})</h2>
<table><tr><th>Severity</th><th>Problem</th><th>Where</th><th>Status</th></tr>{fixed_rows}</table>

<h2>Still needs you ({nl})</h2>
<p class="muted">These need a decision by a person (for example password re-hashing, key rotation or library upgrades), or the pattern was too complex to change safely.</p>
<table><tr><th>Severity</th><th>Problem</th><th>Where</th><th>Status</th></tr>{left_rows}</table>
{skipped_html}

<h2>The exact patch ({nchanged} files)</h2>
<div class="diff">{diff}</div>
<p class="muted">Rotate any key or password listed above even after it is moved to .env: once code is shared, the old value must be treated as leaked.</p>
</main></body></html>"#,
        project = html_escape(&project), files = b.files_scanned, rules = b.rules, tools = html_escape(&b.tools_used.join(", ")),
        bs = b.score, bn = b.findings.len(), bc = html_escape(&count_text(&b.counts)),
        as_ = a.score, an = a.findings.len(), ac = html_escape(&count_text(&a.counts)),
        nf = fixed.len(), nl = left.len(), sf = s.files, sa = s.added, sr = s.removed, se = s.approved_edits, sc = s.comma_edits,
        sn = s.new_files, rb = if r.rolled_back { "<p class=\"bad\">A check failed, so every change was rolled back.</p>" } else { "" },
        skipped_html = if skipped.is_empty() { String::new() } else { format!("<h2>Not fixed automatically</h2><ul>{skipped}</ul>") },
        nchanged = r.changed_files.len())
}
