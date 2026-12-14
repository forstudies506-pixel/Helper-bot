//! Infrastructure, configuration and exposure checks.
//!
//! These cover how professional attackers usually get their first foothold: not a clever exploit but a
//! weak setup (OWASP 2025 A02 Security Misconfiguration and A03 Software Supply Chain Failures):
//! firewall rules open to 0.0.0.0/0, public buckets, wildcard IAM, containers run as root or privileged,
//! "pwn request" CI workflows, unpinned actions, and keys or backups committed to the repo.
//! Everything here is a read-only static check. Nothing is run and no host is contacted.

use crate::finding::*;
use crate::scan::{is_dockerfile, skip_dir};
use fancy_regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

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

static OPEN_CIDR: LazyLock<Regex> = LazyLock::new(|| rx(r#"['"]?(?:0\.0\.0\.0/0|::/0)['"]?"#));
static PORT_NUM: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"(?:from_port|to_port|FromPort|ToPort|\bport|\bports?)\b\s*[:=]\s*['"]?(\d{1,5})"#));
static ALL_PROTO: LazyLock<Regex> = LazyLock::new(|| rx(r#"protocol\s*[:=]\s*['"]?-1['"]?|IpProtocol:\s*['"]?-1['"]?"#));
static RULE_BLOCK: LazyLock<Regex> = LazyLock::new(|| rx(r#"\b(ingress|egress)\b\s*\{|resource\s+["']aws_security_group_rule["']"#));

const MISCONF: &str = "A02 Security Misconfiguration";
const SUPPLY: &str = "A03 Software Supply Chain Failures";

#[allow(clippy::too_many_arguments)]
pub fn f(rid: &str, sev: &str, cwe: &str, owasp: &str, title: &str, explain: &str, fix: &str, file: &str, line: usize,
         snippet: &str) -> Finding {
    let info = RuleInfo { id: rid, severity: sev, cwe, owasp, title, explain, fix, fixer: None, mode: "report" };
    Finding::make(&info, file, line, snippet, "infra")
}

fn count(s: &str, c: char) -> i64 {
    s.matches(c).count() as i64
}

fn firewall_findings(rel: &str, text: &str, is_cfn: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let ls = lines(text);
    let n = ls.len();
    let mut blocks: Vec<(usize, String)> = Vec::new();
    if is_cfn {
        for (i0, raw) in ls.iter().enumerate() {
            let i = i0 + 1;
            if is_match(&OPEN_CIDR, raw) {
                let lo = i.saturating_sub(7);
                let hi = (i + 7).min(n);
                blocks.push((i, ls[lo..hi].join("\n")));
            }
        }
    } else {
        let mut i = 0;
        while i < n {
            if is_match(&RULE_BLOCK, ls[i]) {
                let mut depth = count(ls[i], '{') - count(ls[i], '}');
                if depth == 0 {
                    depth = 1;
                }
                let (start, mut j) = (i, i);
                while j + 1 < n && depth > 0 {
                    j += 1;
                    depth += count(ls[j], '{') - count(ls[j], '}');
                }
                blocks.push((start + 1, ls[start..=j].join("\n")));
                i = j + 1;
            } else {
                i += 1;
            }
        }
    }
    for (start, block) in blocks {
        if !is_match(&OPEN_CIDR, &block) {
            continue;
        }
        let mut ports = BTreeSet::new();
        for m in PORT_NUM.captures_iter(&block).flatten() {
            if let Ok(p) = m[1].parse::<i64>() {
                ports.insert(p);
            }
        }
        if is_match(&ALL_PROTO, &block) {
            ports.insert(-1);
        }
        let bl = lines(&block);
        let k = bl.iter().position(|l| is_match(&OPEN_CIDR, l)).unwrap_or(0);
        let cidr_line = start + k;
        let snip = bl.iter().find(|l| is_match(&OPEN_CIDR, l)).map(|l| l.trim().to_string()).unwrap_or("0.0.0.0/0".into());
        let sens: Vec<i64> = ports.iter().copied().filter(|p| sensitive_port(*p).is_some()).collect();
        if ports.contains(&-1) || (ports.contains(&0) && ports.contains(&65535)) {
            out.push(f("INFRA-FIREWALL-ALL", "critical", "CWE-284", MISCONF,
                "Firewall rule opens every port to the whole internet",
                "This security group lets any address on the internet reach every port. There is effectively no firewall in front of the host.",
                "Allow only the ports you need, each from a specific address range or security group, not 0.0.0.0/0.",
                rel, cidr_line, &snip));
        } else if !sens.is_empty() {
            let names = sens.iter().map(|p| format!("{p} ({})", sensitive_port(*p).unwrap())).collect::<Vec<_>>().join(", ");
            out.push(f("INFRA-FIREWALL-ADMIN", "critical", "CWE-284", MISCONF,
                &format!("Admin/database port open to the whole internet: {names}"),
                "Anyone on the internet can reach this port. Exposed admin and database ports are one of the most common ways attackers get in.",
                "Restrict the rule to a known address range or the app's own security group; never 0.0.0.0/0 on these ports.",
                rel, cidr_line, &snip));
        } else if !ports.iter().any(|p| WEB_PORTS.contains(p)) {
            out.push(f("INFRA-FIREWALL-OPEN", "high", "CWE-284", MISCONF,
                "Firewall rule allows traffic from the whole internet",
                "This rule accepts connections from any address. Open it only to the addresses that actually need it.",
                "Replace 0.0.0.0/0 with specific CIDR ranges; leave only 80/443 public if it is a public web server.",
                rel, cidr_line, &snip));
        }
    }
    out
}

static PUBLIC_DB: LazyLock<Regex> = LazyLock::new(|| rx(r"publicly_accessible\s*=\s*true|PubliclyAccessible:\s*true"));
static PUBLIC_ACL: LazyLock<Regex> = LazyLock::new(|| rx(r#"acl\s*=\s*['"]public-read(-write)?['"]|['"]public-read(-write)?['"]"#));
static UNBLOCKED: LazyLock<Regex> =
    LazyLock::new(|| rx(r"(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false"));
static IAM_WILD: LazyLock<Regex> = LazyLock::new(|| rx(r#"['"]?(Action|Resource)['"]?\s*[:=]\s*['"]\*['"]"#));
static IAM_PUBLIC: LazyLock<Regex> = LazyLock::new(|| rx(r#"['"]?Principal['"]?\s*[:=]\s*['"]\*['"]|principals\s*=\s*\[\s*['"]\*['"]"#));
static NO_ENC: LazyLock<Regex> = LazyLock::new(|| rx(r"(storage_encrypted|encrypted)\s*=\s*false"));

fn cloud_checks(rel: &str, text: &str, is_cfn: bool) -> Vec<Finding> {
    let mut out = firewall_findings(rel, text, is_cfn);
    for (i0, raw) in lines(text).iter().enumerate() {
        let i = i0 + 1;
        let l = raw.trim();
        if l.starts_with('#') || l.starts_with("//") || l.starts_with('*') {
            continue;
        }
        if is_match(&PUBLIC_DB, l) {
            out.push(f("INFRA-PUBLIC-DB", "high", "CWE-284", MISCONF, "Database is reachable from the internet",
                "A managed database set to publicly accessible can be reached from outside your network, so only its password stands between an attacker and your data.",
                "Set publicly_accessible to false and reach the database from inside the private network.", rel, i, l));
        }
        if is_match(&PUBLIC_ACL, l) && raw.to_lowercase().contains("acl") {
            out.push(f("INFRA-PUBLIC-BUCKET", "high", "CWE-732", MISCONF, "Storage bucket is public",
                "A public-read (or public-read-write) bucket lets anyone on the internet list and download its contents. Unsecured buckets are a classic source of data leaks.",
                "Remove the public ACL and turn on block-public-access; serve files through signed URLs or a CDN.", rel, i, l));
        }
        if is_match(&UNBLOCKED, l) {
            out.push(f("INFRA-BUCKET-UNBLOCKED", "medium", "CWE-732", MISCONF, "S3 public-access block is switched off",
                "Turning any of these off re-opens the door to a public bucket, even if the ACL looks private.",
                "Set all four block-public-access settings to true unless you have a specific, reviewed reason not to.", rel, i, l));
        }
        if is_match(&IAM_WILD, l) {
            out.push(f("INFRA-IAM-WILDCARD", "high", "CWE-269", MISCONF, "IAM policy grants every action or every resource (*)",
                "A wildcard policy gives far more power than any one service needs, so a single stolen key can do anything. Attackers rely on this to move through cloud accounts.",
                "List only the specific actions and resources the role needs (least privilege).", rel, i, l));
        }
        if is_match(&IAM_PUBLIC, l) {
            out.push(f("INFRA-IAM-PUBLIC", "high", "CWE-284", MISCONF, "Resource policy is open to everyone (Principal *)",
                "A wildcard principal means any AWS account, not just yours, can use this resource.",
                "Name the exact accounts or roles allowed, never '*'.", rel, i, l));
        }
        if is_match(&NO_ENC, l) {
            out.push(f("INFRA-NO-ENCRYPTION", "medium", "CWE-311", "A04 Cryptographic Failures", "Storage is left unencrypted",
                "Encryption at rest is a cheap, standard protection; turning it off exposes the data if a disk or snapshot leaks.",
                "Set encryption to true (enable KMS/at-rest encryption).", rel, i, l));
        }
    }
    out
}

static USES: LazyLock<Regex> = LazyLock::new(|| rx(r"uses:\s*([\w.-]+/[\w.-]+)@([^\s#]+)"));
static SHA40: LazyLock<Regex> = LazyLock::new(|| rx(r"^[0-9a-f]{40}$"));
pub static CURL_SHELL: LazyLock<Regex> =
    LazyLock::new(|| rx(r"curl\b[^|]*\|\s*(sudo\s+)?(sh|bash)\b|wget\b[^|]*\|\s*(sudo\s+)?(sh|bash)\b"));
static WRITE_ALL: LazyLock<Regex> = LazyLock::new(|| rx(r"permissions:\s*write-all"));

fn actions_checks(rel: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let ls = lines(text);
    let low = text.to_lowercase();
    if low.contains("pull_request_target") && low.contains("actions/checkout") {
        let ln = ls.iter().position(|l| l.contains("pull_request_target")).map(|i| i + 1).unwrap_or(1);
        out.push(f("CI-PR-TARGET", "high", "CWE-draft", SUPPLY, "Workflow runs untrusted PR code with secrets (pull_request_target)",
            "pull_request_target runs with your repository secrets and a write token, and this workflow also checks out the pull request's code. A fork can open a PR that steals your secrets or takes over the repo (a 'pwn request').",
            "Use the plain pull_request trigger for fork PRs, or never check out and run the PR's code under pull_request_target.",
            rel, ln, "on: pull_request_target + actions/checkout"));
    }
    for (i0, raw) in ls.iter().enumerate() {
        let i = i0 + 1;
        let short = take(raw.trim(), 120);
        if let Some(m) = find(&USES, raw) {
            if !is_match(&SHA40, &m[2]) {
                out.push(f("CI-UNPINNED-ACTION", "low", "CWE-829", SUPPLY,
                    &format!("Action {} is pinned to a tag, not a commit", &m[1]),
                    "A tag like @v3 can be moved by whoever owns the action, so a later compromise of that action runs in your pipeline. Recent supply-chain attacks worked exactly this way.",
                    "Pin third-party actions to a full commit SHA.", rel, i, &short));
            }
        }
        if is_match(&CURL_SHELL, raw) {
            out.push(f("CI-CURL-SHELL", "high", "CWE-494", SUPPLY, "Pipeline downloads a script and runs it straight away",
                "Whoever controls that URL can run code in your pipeline, with its secrets.",
                "Download the file, check its hash or signature, then run it.", rel, i, &short));
        }
        if is_match(&WRITE_ALL, raw) {
            out.push(f("CI-BROAD-PERMS", "medium", "CWE-269", SUPPLY, "Workflow token has write-all permissions",
                "A broad token lets a compromised step change code, releases or other parts of the repo.",
                "Set permissions to read-all by default and grant only the specific write scopes a job needs.", rel, i, &short));
        }
    }
    out
}

static PRIVILEGED: LazyLock<Regex> = LazyLock::new(|| rx(r"privileged:\s*true"));
static HOST_NET: LazyLock<Regex> = LazyLock::new(|| rx(r#"network_mode:\s*['"]?host['"]?|hostNetwork:\s*true"#));
static HOST_PATH: LazyLock<Regex> = LazyLock::new(|| rx(r"hostPath:"));
static RUN_ROOT: LazyLock<Regex> = LazyLock::new(|| rx(r"runAsNonRoot:\s*false"));

fn compose_k8s_checks(rel: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i0, raw) in lines(text).iter().enumerate() {
        let i = i0 + 1;
        let l = raw.trim();
        if l.starts_with('#') {
            continue;
        }
        if is_match(&PRIVILEGED, l) {
            out.push(f("CONTAINER-PRIVILEGED", "high", "CWE-250", MISCONF, "Container runs in privileged mode",
                "A privileged container can reach the host's devices and kernel, so breaking out of it means owning the whole machine.",
                "Remove privileged: true; add only the specific Linux capabilities the container needs.", rel, i, l));
        }
        if l.contains("/var/run/docker.sock") {
            out.push(f("CONTAINER-DOCKER-SOCK", "high", "CWE-250", MISCONF, "The Docker socket is mounted into a container",
                "Access to docker.sock is control of the Docker daemon, which is effectively root on the host.",
                "Do not mount /var/run/docker.sock; use a scoped API or a rootless alternative.", rel, i, l));
        }
        if is_match(&HOST_NET, l) {
            out.push(f("CONTAINER-HOST-NET", "medium", "CWE-250", MISCONF, "Container shares the host network",
                "Host networking removes the network isolation between the container and the machine.",
                "Use a normal bridged network and publish only the ports you need.", rel, i, l));
        }
        if is_match(&HOST_PATH, l) {
            out.push(f("CONTAINER-HOSTPATH", "medium", "CWE-250", MISCONF, "Pod mounts a path from the host filesystem",
                "A hostPath mount can read or write files on the node, a common container-escape step.",
                "Use a proper volume type instead of hostPath where you can.", rel, i, l));
        }
        if is_match(&RUN_ROOT, l) {
            out.push(f("CONTAINER-ROOT", "medium", "CWE-250", MISCONF, "Pod is allowed to run as root",
                "A container running as root makes any escape far more damaging.",
                "Set runAsNonRoot: true and a non-zero runAsUser.", rel, i, l));
        }
    }
    out
}

static FROM: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)^FROM\s+(\S+)"));
static FROM_ANY: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)^FROM\s"));
static USER_ANY: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)^USER\s"));
static USER_ROOT: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)^USER\s+(root|0)\b"));
static ENV_ARG: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)^(ENV|ARG)\s"));
static ENV_SECRET: LazyLock<Regex> =
    LazyLock::new(|| rx(r"(?i)(password|passwd|secret|api[_-]?key|token|access[_-]?key)\b\s*[=\s]\s*\S{4,}"));
static ENV_PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)=\s*(\$|<|changeme|example|your)"));
static ADD_URL: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)^ADD\s+https?://"));

fn dockerfile_checks(rel: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let (mut nonroot, mut last_from) = (false, 0usize);
    for (i0, raw) in lines(text).iter().enumerate() {
        let i = i0 + 1;
        let l = raw.trim();
        if is_match(&FROM_ANY, l) {
            last_from = i;
            let img = find(&FROM, l).map(|m| m[1].to_string()).unwrap_or_default();
            let last = img.rsplit('/').next().unwrap_or("");
            if !img.contains('$') && (!last.contains(':') || img.trim_end().ends_with(":latest")) {
                out.push(f("DOCKER-LATEST", "low", "CWE-1395", SUPPLY, "Base image is not pinned to a version",
                    "Without a fixed tag (or digest) the base image can change under you, pulling in new and possibly vulnerable code.",
                    "Pin the base image to a specific version, ideally a digest (image@sha256:...).", rel, i, l));
            }
        }
        if is_match(&USER_ANY, l) && !is_match(&USER_ROOT, l) {
            nonroot = true;
        }
        if is_match(&USER_ROOT, l) {
            nonroot = false;
        }
        if is_match(&ENV_ARG, l) && is_match(&ENV_SECRET, l) && !is_match(&ENV_PLACEHOLDER, l) {
            out.push(f("DOCKER-SECRET", "high", "CWE-798", "A04 Cryptographic Failures", "Secret baked into the image",
                "ENV and ARG values stay in the image layers, so anyone who pulls the image can read this secret.",
                "Pass secrets at run time or with build secrets; never bake them into the image.", rel, i, l));
        }
        if is_match(&CURL_SHELL, l) {
            out.push(f("DOCKER-CURL-SHELL", "high", "CWE-494", SUPPLY, "Image build downloads a script and runs it straight away",
                "Whoever controls that URL can run code during your build.", "Download, verify a checksum, then run.", rel, i, l));
        }
        if is_match(&ADD_URL, l) {
            out.push(f("DOCKER-ADD-URL", "low", "CWE-494", SUPPLY, "ADD fetches a file over the network",
                "ADD with a URL pulls in a remote file with no integrity check.",
                "Download with a verified checksum, or use COPY for local files.", rel, i, l));
        }
    }
    if last_from > 0 && !nonroot {
        out.push(f("DOCKER-ROOT", "medium", "CWE-250", MISCONF, "Container runs as root (no non-root USER set)",
            "By default the image runs as root, so any flaw in the app runs with full rights inside the container and makes an escape worse.",
            "Add a non-root user and a USER line before the app starts.", rel, last_from, "no USER instruction"));
    }
    out
}

struct Exposed {
    re: Regex,
    sev: &'static str,
    cwe: &'static str,
    title: &'static str,
    explain: &'static str,
    fix: &'static str,
}

static EXPOSED: LazyLock<Vec<Exposed>> = LazyLock::new(|| {
    vec![
        Exposed { re: rx(r"(?i)(^|[._-])id_rsa$|\.(pem|key|p12|pfx|keystore|jks|ppk)$"), sev: "critical", cwe: "CWE-312",
            title: "Private key or certificate committed to the repo",
            explain: "A committed private key can be used to impersonate the server or decrypt traffic, and it stays in git history forever.",
            fix: "Remove it, rotate the key, and keep keys out of the repo (use a secrets manager)." },
        Exposed { re: rx(r"(?i)\.(sql|dump|bak|backup|old|orig|rdb)$|\.sqlite3?$|\.mdb$"), sev: "high", cwe: "CWE-530",
            title: "Backup or database dump committed to the repo",
            explain: "Backups and dumps often hold real data and credentials; in the repo they are an easy data leak.",
            fix: "Remove it and add the pattern to .gitignore." },
        Exposed { re: rx(r"(?i)^\.htpasswd$|(^|/)\.netrc$|(^|/)\.pgpass$"), sev: "high", cwe: "CWE-312",
            title: "Credentials file committed to the repo", explain: "This file type stores login details in plain text.",
            fix: "Remove it, rotate the credentials, and ignore the file." },
        Exposed { re: rx(r"(?i)(^|/)\.DS_Store$|(^|/)Thumbs\.db$"), sev: "low", cwe: "CWE-527",
            title: "OS metadata file committed to the repo",
            explain: "These files leak folder and file names and shouldn't be shipped.", fix: "Remove it and add it to .gitignore." },
    ]
});

pub fn exposed_files(root: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    let walker = walkdir::WalkDir::new(root).follow_links(false).sort_by_file_name().into_iter();
    for e in walker.filter_entry(|e| !(e.depth() > 0 && e.file_type().is_dir() && skip_dir(&e.file_name().to_string_lossy()))) {
        let Ok(e) = e else { continue };
        if e.file_type().is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        let Ok(relp) = e.path().strip_prefix(root) else { continue };
        let rel = relp.to_string_lossy().replace('\\', "/");
        for x in EXPOSED.iter() {
            if is_match(&x.re, &name) || is_match(&x.re, &rel) {
                out.push(f("EXPOSED-FILE", x.sev, x.cwe, MISCONF, x.title, x.explain, x.fix, &rel, 0, &name));
                break;
            }
        }
    }
    out
}

static CFN: LazyLock<Regex> = LazyLock::new(|| rx(r#"AWSTemplateFormatVersion|Type:\s*['"]?AWS::"#));
static COMPOSE: LazyLock<Regex> = LazyLock::new(|| rx(r"^services:|(^|\n)\s*image:|docker-compose"));
static K8S: LazyLock<Regex> = LazyLock::new(|| rx(r"(^|\n)kind:\s|\napiVersion:\s"));

pub fn infra_checks(root: &Path, files: &[String], texts: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut out = Vec::new();
    for rel in files {
        let text = texts.get(rel).map(String::as_str).unwrap_or("");
        let name = basename(rel).to_lowercase();
        let x = ext(&name);
        if x == ".tf" || x == ".hcl" {
            out.extend(cloud_checks(rel, text, false));
        } else if is_dockerfile(&name) {
            out.extend(dockerfile_checks(rel, text));
        } else if x == ".yml" || x == ".yaml" {
            if format!("/{rel}").contains("/.github/workflows/") {
                out.extend(actions_checks(rel, text));
            } else if is_match(&CFN, text) {
                out.extend(cloud_checks(rel, text, true));
            } else if is_match(&COMPOSE, text) || name.contains("docker-compose") || is_match(&K8S, text) {
                out.extend(compose_k8s_checks(rel, text));
            }
        }
    }
    out.extend(exposed_files(root));
    out
}
