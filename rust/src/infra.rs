//! Infrastructure, configuration and exposure checks (read-only; nothing is run or contacted).
use crate::model::{finding, Finding};
use crate::scan::SKIP_DIRS;
use crate::util::{basename, extension, rx};
use std::collections::BTreeSet;
use std::path::Path;
use walkdir::WalkDir;

pub const INFRA_RULE_COUNT: usize = 27;

pub fn sensitive_port(p: i64) -> Option<&'static str> {
    Some(match p {
        22 => "SSH",
        23 => "Telnet",
        3389 => "RDP",
        3306 => "MySQL",
        5432 => "PostgreSQL",
        1433 => "SQL Server",
        1521 => "Oracle",
        6379 => "Redis",
        27017 => "MongoDB",
        9200 => "Elasticsearch",
        5984 => "CouchDB",
        11211 => "Memcached",
        2375 | 2376 => "Docker API",
        9000 => "admin",
        8086 => "InfluxDB",
        _ => return None,
    })
}
const WEB_PORTS: [i64; 4] = [80, 443, 8080, 8443];
const OPEN_CIDR: &str = r#"['"]?(?:0\.0\.0\.0/0|::/0)['"]?"#;
const PORT_NUM: &str = r#"(?:from_port|to_port|FromPort|ToPort|\bport|\bports?)\b\s*[:=]\s*['"]?(\d{1,5})"#;
const PROTO_ALL: &str = r#"protocol\s*[:=]\s*['"]?-1['"]?|IpProtocol:\s*['"]?-1['"]?"#;

#[allow(clippy::too_many_arguments)]
fn f(rid: &str, sev: &str, cwe: &str, owasp: &str, title: &str, explain: &str, fix: &str, file: &str, line: usize, snippet: &str) -> Finding {
    finding(rid, sev, cwe, owasp, title, explain, fix, file, line, snippet, None, "report", "infra")
}

fn ports_in(block: &str) -> BTreeSet<i64> {
    let mut ports = BTreeSet::new();
    let pn = rx(PORT_NUM);
    for caps in pn.captures_iter(block).flatten() {
        if let Some(m) = caps.get(1) {
            if let Ok(p) = m.as_str().parse::<i64>() {
                ports.insert(p);
            }
        }
    }
    if rx(PROTO_ALL).is_match(block).unwrap_or(false) {
        ports.insert(-1);
    }
    ports
}

fn firewall_findings(rel: &str, text: &str, is_cfn: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let open = rx(OPEN_CIDR);
    let mut blocks: Vec<(usize, String)> = Vec::new();
    if is_cfn {
        for (idx, raw) in lines.iter().enumerate() {
            let i = idx + 1;
            if open.is_match(raw).unwrap_or(false) {
                let lo = i.saturating_sub(7);
                let hi = (i + 7).min(lines.len());
                blocks.push((i, lines[lo..hi].join("\n")));
            }
        }
    } else {
        let opener = rx(r#"\b(ingress|egress)\b\s*\{|resource\s+["']aws_security_group_rule["']"#);
        let n = lines.len();
        let mut i = 0;
        while i < n {
            if opener.is_match(lines[i]).unwrap_or(false) {
                let mut depth = lines[i].matches('{').count() as i64 - lines[i].matches('}').count() as i64;
                if depth == 0 {
                    depth = 1;
                }
                let start = i;
                let mut j = i;
                while j + 1 < n && depth > 0 {
                    j += 1;
                    depth += lines[j].matches('{').count() as i64 - lines[j].matches('}').count() as i64;
                }
                blocks.push((start + 1, lines[start..=j].join("\n")));
                i = j + 1;
            } else {
                i += 1;
            }
        }
    }
    for (start, block) in blocks {
        if !open.is_match(&block).unwrap_or(false) {
            continue;
        }
        let ports = ports_in(&block);
        let block_lines: Vec<&str> = block.lines().collect();
        let k = block_lines.iter().position(|bl| open.is_match(bl).unwrap_or(false)).unwrap_or(0);
        let cidr_line = start + k;
        let snip = block_lines
            .iter()
            .find(|bl| open.is_match(bl).unwrap_or(false))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "0.0.0.0/0".to_string());
        let sens: Vec<i64> = ports.iter().copied().filter(|p| sensitive_port(*p).is_some()).collect();
        if ports.contains(&-1) || (ports.contains(&0) && ports.contains(&65535)) {
            out.push(f("INFRA-FIREWALL-ALL", "critical", "CWE-284", "A02 Security Misconfiguration",
                "Firewall rule opens every port to the whole internet",
                "This security group lets any address on the internet reach every port. There is effectively no firewall in front of the host.",
                "Allow only the ports you need, each from a specific address range or security group, not 0.0.0.0/0.",
                rel, cidr_line, &snip));
        } else if !sens.is_empty() {
            let names = sens.iter().map(|p| format!("{p} ({})", sensitive_port(*p).unwrap())).collect::<Vec<_>>().join(", ");
            out.push(f("INFRA-FIREWALL-ADMIN", "critical", "CWE-284", "A02 Security Misconfiguration",
                &format!("Admin/database port open to the whole internet: {names}"),
                "Anyone on the internet can reach this port. Exposed admin and database ports are one of the most common ways attackers get in.",
                "Restrict the rule to a known address range or the app's own security group; never 0.0.0.0/0 on these ports.",
                rel, cidr_line, &snip));
        } else if !ports.iter().any(|p| WEB_PORTS.contains(p)) {
            out.push(f("INFRA-FIREWALL-OPEN", "high", "CWE-284", "A02 Security Misconfiguration",
                "Firewall rule allows traffic from the whole internet",
                "This rule accepts connections from any address. Open it only to the addresses that actually need it.",
                "Replace 0.0.0.0/0 with specific CIDR ranges; leave only 80/443 public if it is a public web server.",
                rel, cidr_line, &snip));
        }
    }
    out
}

fn cloud_checks(rel: &str, text: &str, is_cfn: bool) -> Vec<Finding> {
    let mut out = firewall_findings(rel, text, is_cfn);
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let l = raw.trim();
        if l.starts_with('#') || l.starts_with("//") || l.starts_with('*') {
            continue;
        }
        if rx(r#"publicly_accessible\s*=\s*true|PubliclyAccessible:\s*true"#).is_match(l).unwrap_or(false) {
            out.push(f("INFRA-PUBLIC-DB", "high", "CWE-284", "A02 Security Misconfiguration",
                "Database is reachable from the internet",
                "A managed database set to publicly accessible can be reached from outside your network, so only its password stands between an attacker and your data.",
                "Set publicly_accessible to false and reach the database from inside the private network.", rel, line, l));
        }
        if raw.to_lowercase().contains("acl")
            && rx(r#"acl\s*=\s*['"]public-read(-write)?['"]|['"]public-read(-write)?['"]"#).is_match(l).unwrap_or(false)
        {
            out.push(f("INFRA-PUBLIC-BUCKET", "high", "CWE-732", "A02 Security Misconfiguration",
                "Storage bucket is public",
                "A public-read (or public-read-write) bucket lets anyone on the internet list and download its contents. Unsecured buckets are a classic source of data leaks.",
                "Remove the public ACL and turn on block-public-access; serve files through signed URLs or a CDN.", rel, line, l));
        }
        if rx(r#"(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false"#).is_match(l).unwrap_or(false) {
            out.push(f("INFRA-BUCKET-UNBLOCKED", "medium", "CWE-732", "A02 Security Misconfiguration",
                "S3 public-access block is switched off",
                "Turning any of these off re-opens the door to a public bucket, even if the ACL looks private.",
                "Set all four block-public-access settings to true unless you have a specific, reviewed reason not to.", rel, line, l));
        }
        if rx(r#"['"]?(Action|Resource)['"]?\s*[:=]\s*['"]\*['"]"#).is_match(l).unwrap_or(false) && !denied(text, i) {
            out.push(f("INFRA-IAM-WILDCARD", "high", "CWE-269", "A02 Security Misconfiguration",
                "IAM policy grants every action or every resource (*)",
                "A wildcard policy gives far more power than any one service needs, so a single stolen key can do anything. Attackers rely on this to move through cloud accounts.",
                "List only the specific actions and resources the role needs (least privilege).", rel, line, l));
        }
        if rx(r#"['"]?Principal['"]?\s*[:=]\s*['"]\*['"]|principals\s*=\s*\[\s*['"]\*['"]"#).is_match(l).unwrap_or(false) && !denied(text, i) {
            out.push(f("INFRA-IAM-PUBLIC", "high", "CWE-284", "A02 Security Misconfiguration",
                "Resource policy is open to everyone (Principal *)",
                "A wildcard principal means any AWS account, not just yours, can use this resource.",
                "Name the exact accounts or roles allowed, never '*'.", rel, line, l));
        }
        if rx(r#"(storage_encrypted|encrypted)\s*=\s*false"#).is_match(l).unwrap_or(false) {
            out.push(f("INFRA-NO-ENCRYPTION", "medium", "CWE-311", "A04 Cryptographic Failures",
                "Storage is left unencrypted",
                "Encryption at rest is a cheap, standard protection; turning it off exposes the data if a disk or snapshot leaks.",
                "Set encryption to true (enable KMS/at-rest encryption).", rel, line, l));
        }
    }
    out
}

/// Is this line part of a policy statement that says Deny? There a "*" blocks everyone, which is good.
fn denied(text: &str, at: usize) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    let deny = |l: &str| rx(r#"['"]?Effect['"]?\s*[:=]\s*['"]?Deny\b"#).is_match(l).unwrap_or(false);
    // Where the key starts, looking past a YAML list dash; and whether there was one.
    let key = |l: &str| {
        let t = l.trim_start();
        let lead = l.len() - t.len();
        let rest = t.strip_prefix('-').map(str::trim_start);
        (lead, rest.map_or(lead, |r| l.len() - r.len()), rest.is_some())
    };
    let (_, col, first) = key(lines[at]);
    // A whole policy on one line: only trust it if nothing there says Allow.
    if deny(lines[at]) {
        return !lines[at].contains("Allow");
    }
    if !first {
        for l in lines[..at].iter().rev().filter(|l| !l.trim().is_empty()) {
            let (_, k, dash) = key(l);
            if k < col {
                break;
            }
            if k == col && deny(l) {
                return true;
            }
            if k == col && dash {
                break;
            }
        }
    }
    for l in lines[at + 1..].iter().filter(|l| !l.trim().is_empty()) {
        let (lead, k, _) = key(l);
        if lead < col {
            break;
        }
        if k == col && deny(l) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod deny_tests {
    use super::denied;

    #[test]
    fn a_star_in_a_deny_statement_is_not_an_opening() {
        let y = "Statement:\n  - Sid: TlsOnly\n    Effect: Deny\n    Principal: \"*\"\n    Action: s3:*\n  - Effect: Allow\n    Principal: \"*\"\n  - Principal: \"*\"\n    Effect: Deny\n";
        let got: Vec<bool> = [3, 6, 7].iter().map(|i| denied(y, *i)).collect();
        assert_eq!(got, [true, false, true]);
        let j = "[\n  {\n    \"Principal\": \"*\",\n    \"Effect\": \"Allow\"\n  },\n  {\n    \"Effect\": \"Deny\",\n    \"Principal\": \"*\"\n  }\n]\n";
        assert_eq!([denied(j, 2), denied(j, 7)], [false, true]);
        assert!(denied(r#"{"Effect":"Deny","Principal":"*"}"#, 0));
        assert!(!denied(r#"[{"Effect":"Deny"},{"Effect":"Allow","Principal":"*"}]"#, 0));
    }
}

fn trunc(s: &str, n: usize) -> String {
    crate::model::truncate(s.trim(), n)
}

fn actions_checks(rel: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let low = text.to_lowercase();
    if low.contains("pull_request_target") && low.contains("actions/checkout") {
        let ln = lines.iter().position(|l| l.contains("pull_request_target")).map(|i| i + 1).unwrap_or(1);
        out.push(f("CI-PR-TARGET", "high", "CWE-draft", "A03 Software Supply Chain Failures",
            "Workflow runs untrusted PR code with secrets (pull_request_target)",
            "pull_request_target runs with your repository secrets and a write token, and this workflow also checks out the pull request's code. A fork can open a PR that steals your secrets or takes over the repo (a 'pwn request').",
            "Use the plain pull_request trigger for fork PRs, or never check out and run the PR's code under pull_request_target.",
            rel, ln, "on: pull_request_target + actions/checkout"));
    }
    let uses = rx(r#"uses:\s*([\w.-]+/[\w.-]+)@([^\s#]+)"#);
    let sha = rx(r#"^[0-9a-f]{40}$"#);
    for (i, raw) in lines.iter().enumerate() {
        let line = i + 1;
        if let Ok(Some(caps)) = uses.captures(raw) {
            let action = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let ver = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if !sha.is_match(ver).unwrap_or(false) {
                out.push(f("CI-UNPINNED-ACTION", "low", "CWE-829", "A03 Software Supply Chain Failures",
                    &format!("Action {action} is pinned to a tag, not a commit"),
                    "A tag like @v3 can be moved by whoever owns the action, so a later compromise of that action runs in your pipeline. Recent supply-chain attacks worked exactly this way.",
                    "Pin third-party actions to a full commit SHA.", rel, line, &trunc(raw, 120)));
            }
        }
        if rx(r#"curl\b[^|]*\|\s*(sudo\s+)?(sh|bash)\b|wget\b[^|]*\|\s*(sudo\s+)?(sh|bash)\b"#).is_match(raw).unwrap_or(false) {
            out.push(f("CI-CURL-SHELL", "high", "CWE-494", "A03 Software Supply Chain Failures",
                "Pipeline downloads a script and runs it straight away",
                "Whoever controls that URL can run code in your pipeline, with its secrets.",
                "Download the file, check its hash or signature, then run it.", rel, line, &trunc(raw, 120)));
        }
        if rx(r#"permissions:\s*write-all"#).is_match(raw).unwrap_or(false) {
            out.push(f("CI-BROAD-PERMS", "medium", "CWE-269", "A03 Software Supply Chain Failures",
                "Workflow token has write-all permissions",
                "A broad token lets a compromised step change code, releases or other parts of the repo.",
                "Set permissions to read-all by default and grant only the specific write scopes a job needs.", rel, line, &trunc(raw, 120)));
        }
    }
    out
}

fn compose_k8s_checks(rel: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let l = raw.trim();
        if l.starts_with('#') {
            continue;
        }
        if rx(r#"privileged:\s*true"#).is_match(l).unwrap_or(false) {
            out.push(f("CONTAINER-PRIVILEGED", "high", "CWE-250", "A02 Security Misconfiguration",
                "Container runs in privileged mode",
                "A privileged container can reach the host's devices and kernel, so breaking out of it means owning the whole machine.",
                "Remove privileged: true; add only the specific Linux capabilities the container needs.", rel, line, l));
        }
        if l.contains("/var/run/docker.sock") {
            out.push(f("CONTAINER-DOCKER-SOCK", "high", "CWE-250", "A02 Security Misconfiguration",
                "The Docker socket is mounted into a container",
                "Access to docker.sock is control of the Docker daemon, which is effectively root on the host.",
                "Do not mount /var/run/docker.sock; use a scoped API or a rootless alternative.", rel, line, l));
        }
        if rx(r#"network_mode:\s*['"]?host['"]?|hostNetwork:\s*true"#).is_match(l).unwrap_or(false) {
            out.push(f("CONTAINER-HOST-NET", "medium", "CWE-250", "A02 Security Misconfiguration",
                "Container shares the host network",
                "Host networking removes the network isolation between the container and the machine.",
                "Use a normal bridged network and publish only the ports you need.", rel, line, l));
        }
        if l.contains("hostPath:") {
            out.push(f("CONTAINER-HOSTPATH", "medium", "CWE-250", "A02 Security Misconfiguration",
                "Pod mounts a path from the host filesystem",
                "A hostPath mount can read or write files on the node, a common container-escape step.",
                "Use a proper volume type instead of hostPath where you can.", rel, line, l));
        }
        if rx(r#"runAsNonRoot:\s*false"#).is_match(l).unwrap_or(false) {
            out.push(f("CONTAINER-ROOT", "medium", "CWE-250", "A02 Security Misconfiguration",
                "Pod is allowed to run as root",
                "A container running as root makes any escape far more damaging.",
                "Set runAsNonRoot: true and a non-zero runAsUser.", rel, line, l));
        }
    }
    out
}

fn dockerfile_checks(rel: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut has_user_nonroot = false;
    let mut last_from_line = 0usize;
    let from = rx(r#"(?i)^FROM\s+(\S+)"#);
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let l = raw.trim();
        if rx(r#"(?i)^FROM\s"#).is_match(l).unwrap_or(false) {
            last_from_line = line;
            let img = from.captures(l).ok().flatten().and_then(|c| c.get(1).map(|m| m.as_str().to_string())).unwrap_or_default();
            let last_seg = img.rsplit('/').next().unwrap_or(&img);
            if img.contains('$') {
                // build-arg image, skip
            } else if !last_seg.contains(':') || img.trim_end().ends_with(":latest") {
                out.push(f("DOCKER-LATEST", "low", "CWE-1395", "A03 Software Supply Chain Failures",
                    "Base image is not pinned to a version",
                    "Without a fixed tag (or digest) the base image can change under you, pulling in new and possibly vulnerable code.",
                    "Pin the base image to a specific version, ideally a digest (image@sha256:...).", rel, line, l));
            }
        }
        if rx(r#"(?i)^USER\s"#).is_match(l).unwrap_or(false) && !rx(r#"(?i)^USER\s+(root|0)\b"#).is_match(l).unwrap_or(false) {
            has_user_nonroot = true;
        }
        if rx(r#"(?i)^USER\s+(root|0)\b"#).is_match(l).unwrap_or(false) {
            has_user_nonroot = false;
        }
        if rx(r#"(?i)^(ENV|ARG)\s"#).is_match(l).unwrap_or(false)
            && rx(r#"(?i)(password|passwd|secret|api[_-]?key|token|access[_-]?key)\b\s*[=\s]\s*\S{4,}"#).is_match(l).unwrap_or(false)
            && !rx(r#"(?i)=\s*(\$|<|changeme|example|your)"#).is_match(l).unwrap_or(false)
        {
            out.push(f("DOCKER-SECRET", "high", "CWE-798", "A04 Cryptographic Failures",
                "Secret baked into the image",
                "ENV and ARG values stay in the image layers, so anyone who pulls the image can read this secret.",
                "Pass secrets at run time or with build secrets; never bake them into the image.", rel, line, l));
        }
        if rx(r#"curl\b[^|]*\|\s*(sudo\s+)?(sh|bash)\b|wget\b[^|]*\|\s*(sudo\s+)?(sh|bash)\b"#).is_match(l).unwrap_or(false) {
            out.push(f("DOCKER-CURL-SHELL", "high", "CWE-494", "A03 Software Supply Chain Failures",
                "Image build downloads a script and runs it straight away",
                "Whoever controls that URL can run code during your build.",
                "Download, verify a checksum, then run.", rel, line, l));
        }
        if rx(r#"(?i)^ADD\s+https?://"#).is_match(l).unwrap_or(false) {
            out.push(f("DOCKER-ADD-URL", "low", "CWE-494", "A03 Software Supply Chain Failures",
                "ADD fetches a file over the network",
                "ADD with a URL pulls in a remote file with no integrity check.",
                "Download with a verified checksum, or use COPY for local files.", rel, line, l));
        }
    }
    if last_from_line > 0 && !has_user_nonroot {
        out.push(f("DOCKER-ROOT", "medium", "CWE-250", "A02 Security Misconfiguration",
            "Container runs as root (no non-root USER set)",
            "By default the image runs as root, so any flaw in the app runs with full rights inside the container and makes an escape worse.",
            "Add a non-root user and a USER line before the app starts.", rel, last_from_line, "no USER instruction"));
    }
    out
}

pub const KEY_FILE: &str = "Private key or certificate committed to the repo";

struct Exposed {
    rx: &'static str,
    sev: &'static str,
    cwe: &'static str,
    title: &'static str,
    explain: &'static str,
    fix: &'static str,
}

fn exposed_patterns() -> Vec<Exposed> {
    vec![
        Exposed { rx: r#"(?i)(^|[._-])id_rsa$|\.(pem|key|p12|pfx|keystore|jks|ppk)$"#, sev: "critical", cwe: "CWE-312",
            title: KEY_FILE,
            explain: "A committed private key can be used to impersonate the server or decrypt traffic, and it stays in git history forever.",
            fix: "Remove it, rotate the key, and keep keys out of the repo (use a secrets manager)." },
        Exposed { rx: r#"(?i)\.(sql|dump|bak|backup|rdb)$|\.sqlite3?$|\.mdb$"#, sev: "high", cwe: "CWE-530",
            title: "Backup or database dump committed to the repo",
            explain: "Backups and dumps often hold real data and credentials; in the repo they are an easy data leak.",
            fix: "Remove it and add the pattern to .gitignore." },
        Exposed { rx: r#"(?i)^\.htpasswd$|(^|/)\.netrc$|(^|/)\.pgpass$"#, sev: "high", cwe: "CWE-312",
            title: "Credentials file committed to the repo",
            explain: "This file type stores login details in plain text.",
            fix: "Remove it, rotate the credentials, and ignore the file." },
        Exposed { rx: r#"(?i)(^|/)\.DS_Store$|(^|/)Thumbs\.db$"#, sev: "low", cwe: "CWE-527",
            title: "OS metadata file committed to the repo",
            explain: "These files leak folder and file names and shouldn't be shipped.",
            fix: "Remove it and add it to .gitignore." },
    ]
}

/// The name alone isn't proof. A .pem is often a public certificate, and a .sql is usually the script that
/// creates the tables, which belongs in the repository. Look inside before raising an alarm.
fn harmless(path: &Path, name: &str, title: &str) -> bool {
    use std::io::Read;
    let low = name.to_lowercase();
    let mut buf = Vec::new();
    if std::fs::File::open(path).and_then(|f| f.take(400_000).read_to_end(&mut buf)).is_err() { return true; }
    let text = String::from_utf8_lossy(&buf);
    let readable = !buf.iter().take(4096).any(|b| *b == 0);
    if title == KEY_FILE { return readable && !low.ends_with(".ppk") && !text.contains("PRIVATE KEY"); }
    // An old copy of a stylesheet or a page holds no data.
    if title.starts_with("Backup") && rx(r"\.(css|js|html?|md|txt|png|jpe?g|svg)\.(bak|backup)$").is_match(&low).unwrap_or(false) { return true; }
    if title.starts_with("Backup") && low.ends_with(".sql") {
        let made_by_a_tool = rx(r"(?i)-- (MySQL|MariaDB) dump|PostgreSQL database dump|phpMyAdmin SQL Dump|-- Dump completed|-- Host: .+Database:|SQLite dump|pg_dump").is_match(&text).unwrap_or(false);
        return !made_by_a_tool && !rx(r"(backup|dump|export|prod)").is_match(&low).unwrap_or(false);
    }
    false
}

fn exposed_files(root: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let patterns = exposed_patterns();
    let root_path = Path::new(root);
    let walker = WalkDir::new(root).sort_by_file_name().into_iter().filter_entry(|e| {
        if e.depth() > 0 && e.file_type().is_dir() {
            let n = e.file_name().to_string_lossy();
            return !SKIP_DIRS.contains(&n.as_ref()) && !crate::scope::VENDORED.contains(&n.as_ref());
        }
        true
    });
    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = match entry.path().strip_prefix(root_path) {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };
        for p in &patterns {
            let re = rx(p.rx);
            if re.is_match(&name).unwrap_or(false) || re.is_match(&rel).unwrap_or(false) {
                if harmless(entry.path(), &name, p.title) { break; }
                out.push(f("EXPOSED-FILE", p.sev, p.cwe, "A02 Security Misconfiguration", p.title, p.explain, p.fix, &rel, 0, &name));
                break;
            }
        }
    }
    out
}

pub fn is_iac_or_container(name: &str) -> bool {
    let low = name.to_lowercase();
    low.ends_with(".tf") || low.ends_with(".hcl") || crate::scan::is_dockerfile(&low)
}

pub fn infra_checks(root: &str, files: &[String], texts: &std::collections::HashMap<String, String>) -> Vec<Finding> {
    let mut out = Vec::new();
    for rel in files {
        let text = texts.get(rel).cloned().unwrap_or_default();
        let name = basename(rel).to_lowercase();
        let ext = extension(&name);
        if ext == ".tf" || ext == ".hcl" {
            out.extend(cloud_checks(rel, &text, false));
        } else if name == "dockerfile" || name.starts_with("dockerfile.") || name.ends_with(".dockerfile") {
            out.extend(dockerfile_checks(rel, &text));
        } else if ext == ".yml" || ext == ".yaml" {
            let path_marker = format!("/{rel}");
            if path_marker.contains("/.github/workflows/") {
                out.extend(actions_checks(rel, &text));
            } else if rx(r#"AWSTemplateFormatVersion|Type:\s*['"]?AWS::"#).is_match(&text).unwrap_or(false) {
                out.extend(cloud_checks(rel, &text, true));
            } else if rx(r#"^services:|(^|\n)\s*image:|docker-compose"#).is_match(&text).unwrap_or(false) || name.contains("docker-compose") {
                out.extend(compose_k8s_checks(rel, &text));
            } else if rx(r#"(^|\n)kind:\s|\napiVersion:\s"#).is_match(&text).unwrap_or(false) {
                out.extend(compose_k8s_checks(rel, &text));
            }
        }
    }
    out.extend(exposed_files(root));
    out
}
