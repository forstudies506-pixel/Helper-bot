"""Infrastructure, configuration and exposure checks.

These cover how professional attackers get their first foothold, which is usually not a
clever exploit but a weak setup (OWASP 2025 A02 Security Misconfiguration and A03 Software
Supply Chain Failures, and the CISA / IBM X-Force / Verizon finding that exposed services,
open ports, public buckets and stolen-or-default access start most breaches):

  * firewall gaps   - security groups / firewall rules open to the whole internet (0.0.0.0/0),
                      databases reachable from the internet, all-ports-open rules
  * cloud posture   - public storage buckets, wildcard IAM, storage left unencrypted
  * containers      - images run as root, unpinned base images, secrets baked in, docker.sock
  * CI/CD supply chain - pull_request_target "pwn requests", actions pinned to a tag not a
                      commit, pipelines that pipe a downloaded script straight into a shell
  * exposure        - private keys, backups, database dumps and the like committed to the repo

Everything here is a read-only static check. Nothing is run and no host is contacted.
"""
import os
import re

# Ports an attacker probes first; open to 0.0.0.0/0 these are a direct way in.
SENSITIVE_PORTS = {
    22: "SSH", 23: "Telnet", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server",
    1521: "Oracle", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 5984: "CouchDB",
    11211: "Memcached", 2375: "Docker API", 2376: "Docker API", 9000: "admin", 8086: "InfluxDB",
}
WEB_PORTS = {80, 443, 8080, 8443}
OPEN_CIDR = re.compile(r"""['"]?(?:0\.0\.0\.0/0|::/0)['"]?""")
PORT_NUM = re.compile(r"""(?:from_port|to_port|FromPort|ToPort|\bport|\bports?)\b\s*[:=]\s*['"]?(\d{1,5})""")
IAC_EXT = (".tf", ".hcl")
INFRA_RULE_COUNT = 27  # distinct infra/cloud/container/CI/exposure checks below


def _f(rid, sev, cwe, owasp, title, explain, fix, file, line=0, snippet=""):
    return dict(id=f"{rid}:{file}:{line}", rule=rid, title=title, severity=sev, cwe=cwe, owasp=owasp,
                file=file, line=line, snippet=snippet[:200], explain=explain, fix=fix,
                fixer=None, mode="report", source="infra")


def _ports_near(lines, i, radius=10):
    ports = set()
    for l in lines[max(0, i - radius):i + radius]:
        for m in PORT_NUM.finditer(l):
            try:
                ports.add(int(m.group(1)))
            except ValueError:
                pass
        if re.search(r"""protocol\s*[:=]\s*['"]?-1['"]?|IpProtocol:\s*['"]?-1['"]?""", l):
            ports.add(-1)  # -1 means every protocol and port
    return ports


# ---------------- cloud infrastructure (Terraform, CloudFormation) ----------------

def _firewall_findings(rel, text, is_cfn):
    """Flag ingress rules open to the whole internet, scoping ports to each rule block so
    an adjacent block's port can't leak in."""
    out = []
    lines = text.splitlines()
    if is_cfn:
        # YAML: look at a small window around each open-cidr line.
        blocks = [(i, "\n".join(lines[max(0, i - 7):i + 7])) for i, raw in enumerate(lines, 1) if OPEN_CIDR.search(raw)]
    else:
        # HCL: brace-match each ingress / egress / aws_security_group_rule block.
        blocks, i, n = [], 0, len(lines)
        while i < n:
            if re.search(r"""\b(ingress|egress)\b\s*\{|resource\s+["']aws_security_group_rule["']""", lines[i]):
                depth = lines[i].count("{") - lines[i].count("}") or 1
                start, j = i, i
                while j + 1 < n and depth > 0:
                    j += 1
                    depth += lines[j].count("{") - lines[j].count("}")
                blocks.append((start + 1, "\n".join(lines[start:j + 1])))
                i = j + 1
            else:
                i += 1
    for start, block in blocks:
        if not OPEN_CIDR.search(block):
            continue
        ports = set()
        for m in PORT_NUM.finditer(block):
            try:
                ports.add(int(m.group(1)))
            except ValueError:
                pass
        if re.search(r"""protocol\s*[:=]\s*['"]?-1['"]?|IpProtocol:\s*['"]?-1['"]?""", block):
            ports.add(-1)
        cidr_line = start + next((k for k, bl in enumerate(block.splitlines()) if OPEN_CIDR.search(bl)), 0)
        snip = next((bl.strip() for bl in block.splitlines() if OPEN_CIDR.search(bl)), "0.0.0.0/0")
        sens = sorted(p for p in ports if p in SENSITIVE_PORTS)
        if -1 in ports or (0 in ports and 65535 in ports):
            out.append(_f("INFRA-FIREWALL-ALL", "critical", "CWE-284", "A02 Security Misconfiguration",
                          "Firewall rule opens every port to the whole internet",
                          "This security group lets any address on the internet reach every port. There is effectively no firewall in front of the host.",
                          "Allow only the ports you need, each from a specific address range or security group, not 0.0.0.0/0.",
                          rel, cidr_line, snip))
        elif sens:
            names = ", ".join(f"{p} ({SENSITIVE_PORTS[p]})" for p in sens)
            out.append(_f("INFRA-FIREWALL-ADMIN", "critical", "CWE-284", "A02 Security Misconfiguration",
                          f"Admin/database port open to the whole internet: {names}",
                          "Anyone on the internet can reach this port. Exposed admin and database ports are one of the most common ways attackers get in.",
                          "Restrict the rule to a known address range or the app's own security group; never 0.0.0.0/0 on these ports.",
                          rel, cidr_line, snip))
        elif not (ports & WEB_PORTS):
            out.append(_f("INFRA-FIREWALL-OPEN", "high", "CWE-284", "A02 Security Misconfiguration",
                          "Firewall rule allows traffic from the whole internet",
                          "This rule accepts connections from any address. Open it only to the addresses that actually need it.",
                          "Replace 0.0.0.0/0 with specific CIDR ranges; leave only 80/443 public if it is a public web server.",
                          rel, cidr_line, snip))
    return out


def _cloud_checks(rel, text, is_cfn):
    out = _firewall_findings(rel, text, is_cfn)
    lines = text.splitlines()
    for i, raw in enumerate(lines, 1):
        l = raw.strip()
        if l.startswith(("#", "//", "*")):
            continue

        # Database reachable from the internet
        if re.search(r"""publicly_accessible\s*=\s*true|PubliclyAccessible:\s*true""", l):
            out.append(_f("INFRA-PUBLIC-DB", "high", "CWE-284", "A02 Security Misconfiguration",
                          "Database is reachable from the internet",
                          "A managed database set to publicly accessible can be reached from outside your network, so only its password stands between an attacker and your data.",
                          "Set publicly_accessible to false and reach the database from inside the private network.", rel, i, l))

        # Public storage bucket
        if re.search(r"""acl\s*=\s*['"]public-read(-write)?['"]|['"]public-read(-write)?['"]""", l) and "acl" in raw.lower():
            out.append(_f("INFRA-PUBLIC-BUCKET", "high", "CWE-732", "A02 Security Misconfiguration",
                          "Storage bucket is public",
                          "A public-read (or public-read-write) bucket lets anyone on the internet list and download its contents. Unsecured buckets are a classic source of data leaks.",
                          "Remove the public ACL and turn on block-public-access; serve files through signed URLs or a CDN.", rel, i, l))
        if re.search(r"""(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false""", l):
            out.append(_f("INFRA-BUCKET-UNBLOCKED", "medium", "CWE-732", "A02 Security Misconfiguration",
                          "S3 public-access block is switched off",
                          "Turning any of these off re-opens the door to a public bucket, even if the ACL looks private.",
                          "Set all four block-public-access settings to true unless you have a specific, reviewed reason not to.", rel, i, l))

        # Wildcard IAM
        if re.search(r"""['"]?(Action|Resource)['"]?\s*[:=]\s*['"]\*['"]""", l):
            out.append(_f("INFRA-IAM-WILDCARD", "high", "CWE-269", "A02 Security Misconfiguration",
                          "IAM policy grants every action or every resource (*)",
                          "A wildcard policy gives far more power than any one service needs, so a single stolen key can do anything. Attackers rely on this to move through cloud accounts.",
                          "List only the specific actions and resources the role needs (least privilege).", rel, i, l))
        if re.search(r"""['"]?Principal['"]?\s*[:=]\s*['"]\*['"]|principals\s*=\s*\[\s*['"]\*['"]""", l):
            out.append(_f("INFRA-IAM-PUBLIC", "high", "CWE-284", "A02 Security Misconfiguration",
                          "Resource policy is open to everyone (Principal *)",
                          "A wildcard principal means any AWS account, not just yours, can use this resource.",
                          "Name the exact accounts or roles allowed, never '*'.", rel, i, l))

        # Encryption off
        if re.search(r"""(storage_encrypted|encrypted)\s*=\s*false""", l):
            out.append(_f("INFRA-NO-ENCRYPTION", "medium", "CWE-311", "A04 Cryptographic Failures",
                          "Storage is left unencrypted",
                          "Encryption at rest is a cheap, standard protection; turning it off exposes the data if a disk or snapshot leaks.",
                          "Set encryption to true (enable KMS/at-rest encryption).", rel, i, l))
    return out


# ---------------- GitHub Actions ----------------

def _actions_checks(rel, text):
    out = []
    lines = text.splitlines()
    low = text.lower()
    if "pull_request_target" in low and "actions/checkout" in low:
        ln = next((i for i, l in enumerate(lines, 1) if "pull_request_target" in l), 1)
        out.append(_f("CI-PR-TARGET", "high", "CWE-draft", "A03 Software Supply Chain Failures",
                      "Workflow runs untrusted PR code with secrets (pull_request_target)",
                      "pull_request_target runs with your repository secrets and a write token, and this workflow also checks out the pull request's code. A fork can open a PR that steals your secrets or takes over the repo (a 'pwn request').",
                      "Use the plain pull_request trigger for fork PRs, or never check out and run the PR's code under pull_request_target.",
                      rel, ln, "on: pull_request_target + actions/checkout"))
    for i, raw in enumerate(lines, 1):
        m = re.search(r"""uses:\s*([\w.-]+/[\w.-]+)@([^\s#]+)""", raw)
        if m and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
            out.append(_f("CI-UNPINNED-ACTION", "low", "CWE-829", "A03 Software Supply Chain Failures",
                          f"Action {m.group(1)} is pinned to a tag, not a commit",
                          "A tag like @v3 can be moved by whoever owns the action, so a later compromise of that action runs in your pipeline. Recent supply-chain attacks worked exactly this way.",
                          "Pin third-party actions to a full commit SHA.", rel, i, raw.strip()[:120]))
        if re.search(r"""curl\b[^|]*\|\s*(sudo\s+)?(sh|bash)\b|wget\b[^|]*\|\s*(sudo\s+)?(sh|bash)\b""", raw):
            out.append(_f("CI-CURL-SHELL", "high", "CWE-494", "A03 Software Supply Chain Failures",
                          "Pipeline downloads a script and runs it straight away",
                          "Whoever controls that URL can run code in your pipeline, with its secrets.",
                          "Download the file, check its hash or signature, then run it.", rel, i, raw.strip()[:120]))
        if re.search(r"""permissions:\s*write-all""", raw):
            out.append(_f("CI-BROAD-PERMS", "medium", "CWE-269", "A03 Software Supply Chain Failures",
                          "Workflow token has write-all permissions",
                          "A broad token lets a compromised step change code, releases or other parts of the repo.",
                          "Set permissions to read-all by default and grant only the specific write scopes a job needs.", rel, i, raw.strip()[:120]))
    return out


# ---------------- docker-compose / Kubernetes ----------------

def _compose_k8s_checks(rel, text):
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        l = raw.strip()
        if l.startswith("#"):
            continue
        if re.search(r"""privileged:\s*true""", l):
            out.append(_f("CONTAINER-PRIVILEGED", "high", "CWE-250", "A02 Security Misconfiguration",
                          "Container runs in privileged mode",
                          "A privileged container can reach the host's devices and kernel, so breaking out of it means owning the whole machine.",
                          "Remove privileged: true; add only the specific Linux capabilities the container needs.", rel, i, l))
        if "/var/run/docker.sock" in l:
            out.append(_f("CONTAINER-DOCKER-SOCK", "high", "CWE-250", "A02 Security Misconfiguration",
                          "The Docker socket is mounted into a container",
                          "Access to docker.sock is control of the Docker daemon, which is effectively root on the host.",
                          "Do not mount /var/run/docker.sock; use a scoped API or a rootless alternative.", rel, i, l))
        if re.search(r"""network_mode:\s*['"]?host['"]?|hostNetwork:\s*true""", l):
            out.append(_f("CONTAINER-HOST-NET", "medium", "CWE-250", "A02 Security Misconfiguration",
                          "Container shares the host network",
                          "Host networking removes the network isolation between the container and the machine.",
                          "Use a normal bridged network and publish only the ports you need.", rel, i, l))
        if re.search(r"""hostPath:""", l):
            out.append(_f("CONTAINER-HOSTPATH", "medium", "CWE-250", "A02 Security Misconfiguration",
                          "Pod mounts a path from the host filesystem",
                          "A hostPath mount can read or write files on the node, a common container-escape step.",
                          "Use a proper volume type instead of hostPath where you can.", rel, i, l))
        if re.search(r"""runAsNonRoot:\s*false""", l):
            out.append(_f("CONTAINER-ROOT", "medium", "CWE-250", "A02 Security Misconfiguration",
                          "Pod is allowed to run as root",
                          "A container running as root makes any escape far more damaging.",
                          "Set runAsNonRoot: true and a non-zero runAsUser.", rel, i, l))
    return out


# ---------------- Dockerfile ----------------

def _dockerfile_checks(rel, text):
    out = []
    lines = text.splitlines()
    has_user_nonroot = False
    last_from_line = 0
    for i, raw in enumerate(lines, 1):
        l = raw.strip()
        if re.match(r"(?i)^FROM\s", l):
            last_from_line = i
            m = re.match(r"""(?i)^FROM\s+(\S+)""", l)
            img = m.group(1) if m else ""
            if "$" in img:
                pass
            elif ":" not in img.split("/")[-1] or img.rstrip().endswith(":latest"):
                out.append(_f("DOCKER-LATEST", "low", "CWE-1395", "A03 Software Supply Chain Failures",
                              "Base image is not pinned to a version",
                              "Without a fixed tag (or digest) the base image can change under you, pulling in new and possibly vulnerable code.",
                              "Pin the base image to a specific version, ideally a digest (image@sha256:...).", rel, i, l))
        if re.match(r"(?i)^USER\s", l) and not re.match(r"(?i)^USER\s+(root|0)\b", l):
            has_user_nonroot = True
        if re.match(r"(?i)^USER\s+(root|0)\b", l):
            has_user_nonroot = False
        if re.match(r"(?i)^(ENV|ARG)\s", l) and re.search(r"""(?i)(password|passwd|secret|api[_-]?key|token|access[_-]?key)\b\s*[=\s]\s*\S{4,}""", l) and not re.search(r"""(?i)=\s*(\$|<|changeme|example|your)""", l):
            out.append(_f("DOCKER-SECRET", "high", "CWE-798", "A04 Cryptographic Failures",
                          "Secret baked into the image",
                          "ENV and ARG values stay in the image layers, so anyone who pulls the image can read this secret.",
                          "Pass secrets at run time or with build secrets; never bake them into the image.", rel, i, l))
        if re.search(r"""curl\b[^|]*\|\s*(sudo\s+)?(sh|bash)\b|wget\b[^|]*\|\s*(sudo\s+)?(sh|bash)\b""", l):
            out.append(_f("DOCKER-CURL-SHELL", "high", "CWE-494", "A03 Software Supply Chain Failures",
                          "Image build downloads a script and runs it straight away",
                          "Whoever controls that URL can run code during your build.",
                          "Download, verify a checksum, then run.", rel, i, l))
        if re.match(r"(?i)^ADD\s+https?://", l):
            out.append(_f("DOCKER-ADD-URL", "low", "CWE-494", "A03 Software Supply Chain Failures",
                          "ADD fetches a file over the network",
                          "ADD with a URL pulls in a remote file with no integrity check.",
                          "Download with a verified checksum, or use COPY for local files.", rel, i, l))
    if last_from_line and not has_user_nonroot:
        out.append(_f("DOCKER-ROOT", "medium", "CWE-250", "A02 Security Misconfiguration",
                      "Container runs as root (no non-root USER set)",
                      "By default the image runs as root, so any flaw in the app runs with full rights inside the container and makes an escape worse.",
                      "Add a non-root user and a USER line before the app starts.", rel, last_from_line, "no USER instruction"))
    return out


# ---------------- exposed / sensitive files committed to the repo ----------------

EXPOSED = [
    (re.compile(r"(?i)(^|[._-])id_rsa$|\.(pem|key|p12|pfx|keystore|jks|ppk)$"), "critical", "CWE-312",
     "Private key or certificate committed to the repo",
     "A committed private key can be used to impersonate the server or decrypt traffic, and it stays in git history forever.",
     "Remove it, rotate the key, and keep keys out of the repo (use a secrets manager)."),
    (re.compile(r"(?i)\.(sql|dump|bak|backup|old|orig|rdb)$|\.sqlite3?$|\.mdb$"), "high", "CWE-530",
     "Backup or database dump committed to the repo",
     "Backups and dumps often hold real data and credentials; in the repo they are an easy data leak.",
     "Remove it and add the pattern to .gitignore."),
    (re.compile(r"(?i)^\.htpasswd$|(^|/)\.netrc$|(^|/)\.pgpass$"), "high", "CWE-312",
     "Credentials file committed to the repo",
     "This file type stores login details in plain text.",
     "Remove it, rotate the credentials, and ignore the file."),
    (re.compile(r"(?i)(^|/)\.DS_Store$|(^|/)Thumbs\.db$"), "low", "CWE-527",
     "OS metadata file committed to the repo",
     "These files leak folder and file names and shouldn't be shipped.",
     "Remove it and add it to .gitignore."),
]


def _exposed_files(root):
    out = []
    from .scan import SKIP_DIRS
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/")
            for rx, sev, cwe, title, explain, fix in EXPOSED:
                if rx.search(name) or rx.search(rel):
                    out.append(_f("EXPOSED-FILE", sev, cwe,
                                  "A02 Security Misconfiguration", title, explain, fix, rel, 0, name))
                    break
    return out


# ---------------- entry point ----------------

def is_iac_or_container(name):
    low = name.lower()
    return (low.endswith(IAC_EXT) or low == "dockerfile" or low.startswith("dockerfile.")
            or low.endswith(".dockerfile"))


def infra_checks(root, files, texts):
    out = []
    for rel in files:
        text = texts.get(rel, "")
        name = os.path.basename(rel).lower()
        ext = os.path.splitext(name)[1]
        if ext in IAC_EXT:
            out += _cloud_checks(rel, text, is_cfn=False)
        elif name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
            out += _dockerfile_checks(rel, text)
        elif ext in (".yml", ".yaml"):
            if "/.github/workflows/" in "/" + rel:
                out += _actions_checks(rel, text)
            elif re.search(r"""AWSTemplateFormatVersion|Type:\s*['"]?AWS::""", text):
                out += _cloud_checks(rel, text, is_cfn=True)
            elif re.search(r"""^services:|(^|\n)\s*image:|docker-compose""", text) or "docker-compose" in name:
                out += _compose_k8s_checks(rel, text)
            elif re.search(r"""(^|\n)kind:\s|\napiVersion:\s""", text):
                out += _compose_k8s_checks(rel, text)
    out += _exposed_files(root)
    return out
