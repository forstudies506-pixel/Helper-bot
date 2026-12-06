"""Hardening agent: fixes what can be fixed by ADDING files, and writes up the rest.

The one rule it never breaks: an existing file is never changed, moved or deleted.

  * Protections that can live in a NEW file are added: security middleware, host firewall
    and fail2ban configs, an nginx hardening snippet, a network-ACL example, .dockerignore,
    a dependency-audit workflow, SECURITY.md, and .gitignore / .env.example when missing.
  * Anything that needs a change to existing code or config is written up for a person:
    where it is, why it matters, how to fix it, and a suggested patch to review and apply
    themselves. Nothing in it is applied.

It is rule-based on purpose: no language model writes code here, so every added file comes
from a fixed, tested template and nothing is invented on the fly.

The rule is enforced, not promised:
  1. every write uses exclusive-create (open(path, "x")), which the operating system refuses
     when the file already exists, so overwriting is impossible;
  2. every file present before the run is hashed (SHA-256) before and after;
  3. if any of them changed, every file this run added is removed again and the run fails.
"""
import datetime
import difflib
import hashlib
import json
import os
import re
import shutil

from . import fixers, guard, infra, pipeline
from . import scan as scanner

OUT = "siidekick-hardening"
HYGIENE = {"PRJ-NO-README", "PRJ-NO-TESTS"}


# ---------------- safety primitives ----------------

def snapshot(root):
    """SHA-256 of every file under root (.git and node_modules are never written to, so skipped)."""
    hashes = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules")]
        for name in filenames:
            path = os.path.join(dirpath, name)
            if os.path.islink(path):
                continue
            h = hashlib.sha256()
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            hashes[os.path.relpath(path, root).replace(os.sep, "/")] = h.hexdigest()
    return hashes


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def create_file(root, rel, content, created_dirs):
    """Create a NEW file. Raises FileExistsError if anything is already at that path."""
    path = os.path.join(root, rel)
    parent = os.path.dirname(path)
    missing, p = [], parent
    while p and p != root and not os.path.exists(p):
        missing.append(p)
        p = os.path.dirname(p)
    os.makedirs(parent, exist_ok=True)
    with open(path, "x", encoding="utf-8", newline="\n") as fh:  # "x": never overwrite
        fh.write(content)
    for d in reversed(missing):
        created_dirs.append(os.path.relpath(d, root).replace(os.sep, "/"))


def free_name(root, rel):
    """REPORT.md -> REPORT-2.md if a previous run left one, so reports are never overwritten."""
    if not os.path.exists(os.path.join(root, rel)):
        return rel
    stem, ext = os.path.splitext(rel)
    k = 2
    while os.path.exists(os.path.join(root, f"{stem}-{k}{ext}")):
        k += 1
    return f"{stem}-{k}{ext}"


def make_patch(before, after):
    """git-apply compatible unified diff of edits to existing files."""
    out = []
    for rel in sorted(after):
        a = before[rel].splitlines(keepends=True)
        b = after[rel].splitlines(keepends=True)
        for line in difflib.unified_diff(a, b, f"a/{rel}", f"b/{rel}"):
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


# ---------------- what kind of project is this ----------------

def detect_app(texts):
    info = dict(express=None, flask=None, ports=set(), server=False, dockerfiles=[], manifests=set())
    for rel, text in texts.items():
        name = os.path.basename(rel).lower()
        ext = os.path.splitext(name)[1]
        lines = text.splitlines()
        if name in ("package.json", "requirements.txt", "pyproject.toml"):
            info["manifests"].add(name)
        if ext in (".js", ".cjs", ".mjs", ".ts"):
            for i, l in enumerate(lines, 1):
                m = re.search(r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*express\(\s*\)""", l)
                if m and not info["express"]:
                    info["express"] = (rel, i, m.group(1))
                for pm in re.finditer(r"""\.listen\(\s*(?:process\.env\.PORT\s*\|\|\s*)?(\d{2,5})""", l):
                    info["ports"].add(int(pm.group(1)))
                if re.search(r"""\b(createServer|express\(\)|fastify\(|new Koa\()""", l):
                    info["server"] = True
        elif ext == ".py":
            for i, l in enumerate(lines, 1):
                m = re.match(r"""\s*([A-Za-z_]\w*)\s*=\s*Flask\(""", l)
                if m and not info["flask"]:
                    info["flask"] = (rel, i, m.group(1))
                for pm in re.finditer(r"""\bport\s*=\s*(\d{2,5})""", l):
                    info["ports"].add(int(pm.group(1)))
            if re.search(r"""Flask\(|FastAPI\(|BaseHTTPRequestHandler|uvicorn\.run|django""", text):
                info["server"] = True
        elif scanner.is_dockerfile(name):
            info["dockerfiles"].append(rel)
            for pm in re.finditer(r"""(?im)^\s*EXPOSE\s+(\d{2,5})""", text):
                info["ports"].add(int(pm.group(1)))
    if info["express"] or info["flask"]:
        info["server"] = True
    return info


# ---------------- templates for protections that live in a NEW file ----------------

FLASK_HELPER = '''"""Added by Siidekick. Security headers and a small login rate limit for a Flask app.

Switch it on with two lines right after you create your app:

    from siidekick_security import harden
    harden(app)

Undo: delete this file and those two lines.
The rate limit is counted per process; behind several workers, use Flask-Limiter with Redis.
"""
import time
from collections import defaultdict, deque

from flask import abort, request

LOGIN_PATHS = ("/login", "/signin", "/signup", "/register", "/reset", "/api/login", "/api/auth")
_attempts = defaultdict(deque)


def harden(app, login_limit=10, window_seconds=900):
    @app.before_request
    def _siidekick_login_limit():
        if request.method != "POST" or not request.path.startswith(LOGIN_PATHS):
            return None
        if len(_attempts) > 10000:  # keep memory bounded
            _attempts.clear()
        now = time.monotonic()
        seen = _attempts[request.remote_addr or "unknown"]
        while seen and now - seen[0] > window_seconds:
            seen.popleft()
        if len(seen) >= login_limit:
            abort(429)
        seen.append(now)
        return None

    @app.after_request
    def _siidekick_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        return response

    return app
'''

UFW_SCRIPT = '''#!/usr/bin/env bash
# Added by Siidekick: host firewall for the server this app runs on (ufw).
# Nothing here has been run. Review it, then run it ON THE SERVER:
#
#     sudo ADMIN_IP=203.0.113.7 bash ufw-setup.sh
#
# ADMIN_IP is the address you connect over SSH from. Get it wrong and you lock yourself out,
# so keep your current session open until you have tested a new one.
#
# Result: everything inbound is blocked except SSH from ADMIN_IP and web traffic (80, 443).
# App port(s) found in your code: {ports}. They stay closed to the internet; put the app
# behind a reverse proxy (see ../nginx). If the app must be reached directly on its port,
# add: ufw allow <port>/tcp
set -euo pipefail

if [ -z "${{ADMIN_IP:-}}" ]; then
  echo "Set ADMIN_IP to the address you SSH from, for example: sudo ADMIN_IP=203.0.113.7 bash $0" >&2
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "Run this as root (sudo)." >&2
  exit 1
fi
if ! command -v ufw >/dev/null 2>&1; then
  echo "ufw is not installed. On Debian or Ubuntu: apt-get install ufw" >&2
  exit 1
fi

ufw default deny incoming
ufw default allow outgoing
ufw allow from "$ADMIN_IP" to any port 22 proto tcp comment 'SSH from admin only'
ufw allow 80/tcp comment 'HTTP'
ufw allow 443/tcp comment 'HTTPS'
ufw --force enable
ufw status verbose
'''

FAIL2BAN = '''# Added by Siidekick: bans addresses that keep failing to log in over SSH.
# Install on the server: apt-get install fail2ban
# Then copy this file to /etc/fail2ban/jail.local and run: systemctl restart fail2ban
[DEFAULT]
bantime = 1h
findtime = 10m
maxretry = 5

[sshd]
enabled = true

# If you use the nginx snippets in ../nginx, this bans clients that keep hitting the rate limit:
# [nginx-limit-req]
# enabled = true
'''

NGINX_HTTP = '''# Added by Siidekick. Put this inside the http { } block of your nginx config:
#     include /etc/nginx/siidekick-http.conf;
server_tokens off;
limit_req_zone $binary_remote_addr zone=siidekick_general:10m rate=20r/s;
limit_req_zone $binary_remote_addr zone=siidekick_login:10m rate=5r/m;
limit_req_status 429;
'''

NGINX_SERVER = '''# Added by Siidekick. Put this inside each server { } block:
#     include /etc/nginx/siidekick-server.conf;
# Check with: nginx -t   then reload: systemctl reload nginx
# nginx gotcha: a location { } with its own add_header drops these headers; repeat the include there.

client_max_body_size 10m;
limit_req zone=siidekick_general burst=40 nodelay;

add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
# Turn on once the whole site works over HTTPS:
# add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

# Hide files attackers look for first: .env, .git and other dotfiles (certificates in .well-known stay reachable)
location ~ /\\.(?!well-known) {
    return 404;
}
# ...and backups or database dumps
location ~* \\.(sql|bak|backup|old|orig|dump|swp)$ {
    return 404;
}

# Slower limit for logins. Copy this into your server block and match your proxy_pass:
# location ~ ^/(login|signin|api/login|api/auth) {
#     limit_req zone=siidekick_login burst=5 nodelay;
#     proxy_pass http://127.0.0.1:{port};
# }
'''

NACL_HEAD = '''# Added by Siidekick: a network ACL that blocks admin and database ports from the internet,
# even while a security group still allows them.
#
# This is an EXAMPLE. Terraform ignores files that do not end in .tf, so nothing changes until
# you review it, fill in the variables and rename it to .tf. Before you do:
#   * associating a new network ACL with a subnet replaces that subnet's current ACL;
#   * network ACLs are stateless, which is why the final rules allow everything else;
#   * the real fix is still to tighten the security group (see the report).

variable "siidekick_vpc_id" {{
  type = string
}}

variable "siidekick_subnet_ids" {{
  type = list(string)
}}

variable "siidekick_admin_cidr" {{
  type        = string
  description = "The address range you administer from, for example 203.0.113.7/32"
}}

resource "aws_network_acl" "siidekick_block_admin_ports" {{
  vpc_id     = var.siidekick_vpc_id
  subnet_ids = var.siidekick_subnet_ids

  # SSH from your admin range is allowed first (lower rule numbers are checked first)
  ingress {{
    rule_no    = 5
    protocol   = "tcp"
    action     = "allow"
    cidr_block = var.siidekick_admin_cidr
    from_port  = 22
    to_port    = 22
  }}
'''

NACL_DENY = '''
  # Block {name} from everywhere else
  ingress {{
    rule_no    = {num}
    protocol   = "tcp"
    action     = "deny"
    cidr_block = "0.0.0.0/0"
    from_port  = {port}
    to_port    = {port}
  }}
'''

NACL_TAIL = '''
  # Everything else behaves like the default network ACL
  ingress {
    rule_no    = 100
    protocol   = "-1"
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }

  egress {
    rule_no    = 100
    protocol   = "-1"
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }
}
'''

DOCKERIGNORE = '''# Added by Siidekick: keeps secrets and backups out of the Docker build context,
# so they can't end up inside the image. If your build really needs one of these, delete its line.
.env
.env.*
!.env.example
.git
*.pem
*.key
id_rsa*
*.sql
*.bak
*.dump
siidekick-out
siidekick-hardening
'''

SECURITY_MD = '''# Security policy

<!-- Added by Siidekick. Replace the placeholder below with a real address you read. -->

## Reporting a vulnerability

Please report security problems privately to **security-contact@your-domain** rather than in a
public issue. Include what you found, how to reproduce it, and what it affects.

We aim to reply within 3 working days and to fix confirmed issues as quickly as their severity
needs. We will credit you when the fix is released, if you would like.

Please don't run tests that harm other users, their data, or the service's availability.
'''

CI_WORKFLOW = '''# Added by Siidekick: checks your dependencies for known vulnerabilities on every push,
# every pull request and once a week. It reads code only (contents: read) and uses no
# third-party actions, so nothing outside this file can change what it runs.
name: Siidekick dependency audit

on:
  push:
  pull_request:
  schedule:
    - cron: "17 3 * * 1"

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Check out the code
        env:
          REPO_TOKEN: ${{ github.token }}
        run: |
          git init -q .
          AUTH=$(printf 'x-access-token:%s' "$REPO_TOKEN" | base64 -w0)
          git -c http.extraheader="AUTHORIZATION: basic $AUTH" fetch -q --depth 1 "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" "$GITHUB_SHA"
          git checkout -q FETCH_HEAD

      - name: Audit npm packages
        if: hashFiles('**/package-lock.json') != ''
        run: npm audit --audit-level=high

      - name: Audit Python packages
        if: hashFiles('**/requirements.txt') != ''
        run: |
          python3 -m pip install --quiet pip-audit
          find . -name requirements.txt -not -path "*/node_modules/*" -print0 | xargs -0 -n1 python3 -m pip_audit -r
'''

EXAMPLES = {
    "INFRA-FIREWALL-ADMIN": 'cidr_blocks = [var.admin_cidr]   # for example "203.0.113.7/32", not "0.0.0.0/0"',
    "INFRA-FIREWALL-ALL": '# allow only the ports you need, each from a known range:\nfrom_port   = 443\nto_port     = 443\ncidr_blocks = ["0.0.0.0/0"]   # public web only',
    "INFRA-FIREWALL-OPEN": 'cidr_blocks = [var.allowed_cidr]',
    "INFRA-PUBLIC-BUCKET": 'resource "aws_s3_bucket_public_access_block" "this" {\n  bucket                  = aws_s3_bucket.YOUR_BUCKET.id\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}',
    "INFRA-IAM-WILDCARD": 'Action   = ["s3:GetObject", "s3:PutObject"]\nResource = ["arn:aws:s3:::YOUR_BUCKET/*"]',
    "INFRA-PUBLIC-DB": "publicly_accessible = false",
    "INFRA-NO-ENCRYPTION": "storage_encrypted = true",
    "DOCKER-ROOT": "# Debian or Ubuntu base image:\nRUN groupadd --system app && useradd --system --gid app app\n# Alpine base image instead:\n# RUN addgroup -S app && adduser -S app -G app\nUSER app",
    "DOCKER-LATEST": "FROM node:20-slim   # pin an exact version you have tested, or a digest: image@sha256:...",
    "DOCKER-SECRET": "# remove the ENV/ARG line and pass the value when the container starts:\ndocker run -e API_KEY=... your-image",
    "CI-PR-TARGET": "on: pull_request   # instead of pull_request_target",
    "CI-UNPINNED-ACTION": "uses: actions/checkout@<full 40-character commit SHA>   # v4",
    "CI-BROAD-PERMS": "permissions:\n  contents: read",
    "CONTAINER-PRIVILEGED": "# delete `privileged: true`; if the container needs one capability, add only that:\ncap_add:\n  - NET_ADMIN",
    "CONTAINER-DOCKER-SOCK": "# delete the /var/run/docker.sock volume line",
    "PY-DEBUG": 'app.run(debug=os.environ.get("FLASK_DEBUG") == "1")',
    "PY-BIND-ALL": 'app.run(host="127.0.0.1")',
    "PY-SQLI": 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
    "PY-CMDI": 'subprocess.run(["zip", "export.zip", name], check=True)   # a list, no shell',
    "JS-WEAKHASH": "const hash = await bcrypt.hash(password, 12);   // npm install bcrypt",
    "JS-EVAL": "const value = JSON.parse(text);   // data, not code",
    "JS-JWT-DECODE": "const claims = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });",
    "GEN-DEFAULT-CREDS": "password: process.env.ADMIN_PASSWORD   // set a strong one at deploy time",
}


# ---------------- build the list of additions ----------------

def _addition(path, content, title, fixes=(), mitigates=(), switch_on=(), fill_in=(), executable=False):
    return dict(path=path, content=content, title=title, fixes=list(fixes), mitigates=list(mitigates),
                switch_on=list(switch_on), fill_in=list(fill_in), executable=executable)


def plan_additions(target, findings, texts, app, fixer_new_files):
    rules = {f["rule"] for f in findings}
    adds = []

    for rel, content in fixer_new_files.items():
        if rel.endswith(fixers.SECURITY_FILE) and app["express"]:
            app_file, line, var = app["express"]
            req = fixers._rel_require(app_file, rel)
            adds.append(_addition(rel, content,
                "Security headers (helmet), login rate limiting, and the helper functions the suggested code fixes use",
                fixes=["PRJ-NO-HEADERS", "PRJ-NO-RATELIMIT"],
                switch_on=[f"In `{app_file}`, right after line {line} (`const {var} = express()`), add:\n\n"
                           f"  ```js\n  const siidekick = require('{req}'); siidekick({var});\n  ```",
                           "Install its two packages: `npm install helmet express-rate-limit`"]))
        elif os.path.basename(rel) == ".gitignore":
            adds.append(_addition(rel, content, "Keeps .env and other secret files out of git",
                                  fixes=["PRJ-ENV-NOT-IGNORED", "SEC-ENV-COMMITTED"]))
        elif os.path.basename(rel) == ".env.example":
            adds.append(_addition(rel, content, "Lists the settings your app needs, without their values"))

    if app["flask"]:
        app_file, line, var = app["flask"]
        rel = os.path.join(os.path.dirname(app_file), "siidekick_security.py").replace(os.sep, "/")
        adds.append(_addition(rel, FLASK_HELPER, "Security headers and a login rate limit for the Flask app",
            switch_on=[f"In `{app_file}`, right after line {line} (`{var} = Flask(...)`), add:\n\n"
                       f"  ```python\n  from siidekick_security import harden\n  harden({var})\n  ```"]))

    firewall_rules = sorted(r for r in rules if r.startswith("INFRA-FIREWALL"))
    if app["server"] or firewall_rules or app["dockerfiles"] or "PY-BIND-ALL" in rules:
        ports = ", ".join(str(p) for p in sorted(p for p in app["ports"] if p not in (80, 443))) or "none found"
        adds.append(_addition(f"{OUT}/firewall/ufw-setup.sh", UFW_SCRIPT.format(ports=ports),
            "Host firewall: blocks every inbound port except SSH from your address and web traffic",
            mitigates=firewall_rules + ["PY-BIND-ALL", "TH-PUBLIC-NO-LIMIT"],
            switch_on=[f"On the server: `sudo ADMIN_IP=<your IP> bash {OUT}/firewall/ufw-setup.sh` (read it first)"],
            fill_in=["ADMIN_IP when you run it"], executable=True))
        adds.append(_addition(f"{OUT}/firewall/fail2ban-jail.local", FAIL2BAN,
            "Bans addresses that keep failing to log in over SSH",
            switch_on=["On the server: `apt-get install fail2ban`, copy the file to `/etc/fail2ban/jail.local`, then `systemctl restart fail2ban`"]))

    if app["server"]:
        port = next((p for p in sorted(app["ports"]) if p not in (80, 443)), 3000)
        adds.append(_addition(f"{OUT}/nginx/siidekick-http.conf", NGINX_HTTP,
            "nginx: hides the server version and sets up rate-limit zones",
            mitigates=["TH-VERSION", "TH-DEV-SERVER", "TH-PUBLIC-NO-LIMIT"],
            switch_on=["Copy to `/etc/nginx/siidekick-http.conf` and add `include /etc/nginx/siidekick-http.conf;` inside `http { }`"]))
        adds.append(_addition(f"{OUT}/nginx/siidekick-server.conf", NGINX_SERVER.replace("{port}", str(port)),
            "nginx: security headers, rate limiting, and blocks requests for .env, .git and backups",
            mitigates=["PRJ-NO-HEADERS", "TH-PUBLIC-NO-LIMIT", "SEC-ENV-COMMITTED", "EXPOSED-FILE"],
            switch_on=["Copy to `/etc/nginx/siidekick-server.conf`, add `include /etc/nginx/siidekick-server.conf;` inside each `server { }`, then `nginx -t && systemctl reload nginx`"]))

    if firewall_rules:
        ports = set()
        for f in findings:
            if f["rule"].startswith("INFRA-FIREWALL"):
                ports |= {int(p) for p in re.findall(r"\b(\d{2,5}) \(", f["title"])}
        if not ports:
            ports = {22, 3389, 3306, 5432, 6379, 27017}
        body = NACL_HEAD.format()
        for k, p in enumerate(sorted(ports)):
            body += NACL_DENY.format(name=f"port {p} ({infra.SENSITIVE_PORTS.get(p, 'admin')})", num=10 * (k + 1), port=p)
        body += NACL_TAIL
        adds.append(_addition(f"{OUT}/terraform/siidekick-block-admin-ports.tf.example", body,
            "Network ACL example that blocks the exposed admin/database ports at the subnet",
            mitigates=firewall_rules,
            switch_on=["Review it, fill in the three variables, then rename it to `.tf` and run `terraform plan`"],
            fill_in=["siidekick_vpc_id", "siidekick_subnet_ids", "siidekick_admin_cidr"]))

    for df in app["dockerfiles"]:
        rel = os.path.join(os.path.dirname(df), ".dockerignore").replace(os.sep, "/").lstrip("/")
        if rel not in [a["path"] for a in adds]:
            adds.append(_addition(rel, DOCKERIGNORE, "Keeps .env, keys and backups out of the Docker image",
                                  mitigates=["DOCKER-SECRET", "SEC-ENV-COMMITTED"]))

    if app["manifests"] & {"package.json", "requirements.txt"} and (
            "PRJ-NO-CI" in rules or rules & {"DEP-VULN", "NPM-AUDIT"}):
        adds.append(_addition(".github/workflows/siidekick-dependency-audit.yml", CI_WORKFLOW,
            "Checks dependencies for known vulnerabilities on every push and weekly",
            fixes=["PRJ-NO-CI"], mitigates=["DEP-VULN", "NPM-AUDIT"]))

    have_policy = any(os.path.exists(os.path.join(target, p, n))
                      for p in ("", ".github", "docs") for n in ("SECURITY.md", "security.md", "Security.md"))
    if not have_policy:
        adds.append(_addition("SECURITY.md", SECURITY_MD, "Tells people how to report a security problem privately",
                              fill_in=["the contact address (security-contact@your-domain)"]))
    return adds


# ---------------- the run ----------------

def outside(rule):
    return rule.startswith(("SEC-", "GITLEAKS")) or rule in ("EXPOSED-FILE", "DEP-VULN", "NPM-AUDIT")


def run(project, out=None, in_place=False, use_external=True, log=print):
    project = os.path.abspath(project)
    if not os.path.isdir(project):
        raise SystemExit(f"{project} is not a folder")
    original_before = snapshot(project)

    if in_place:
        target = project
    else:
        out = os.path.abspath(out or "siidekick-harden-out")
        target = os.path.join(out, os.path.basename(project.rstrip(os.sep)) or "project")
        if os.path.exists(target):
            raise SystemExit(f"{target} already exists; pick another --out folder")
        os.makedirs(out, exist_ok=True)
        shutil.copytree(project, target, symlinks=True, ignore=shutil.ignore_patterns(
            ".git", "node_modules", "siidekick-out", "siidekick-harden-out", os.path.basename(out)))

    before = snapshot(target)
    res = scanner.scan(target, use_external)
    findings = res["findings"]
    files = sorted(scanner.iter_files(target))
    texts = {f: scanner.read_text(target, f) for f in files}
    deps = pipeline.project_deps(target)
    app = detect_app(texts)

    # Let the deterministic fixers work out every change, then split it:
    # new files may be added; edits to existing files only become suggestions.
    fixable = {f["id"] for f in findings if f.get("fixer")}
    proposed, ctx = fixers.apply_fixes(texts, findings, fixable, deps)
    edits = {r: proposed[r] for r in proposed
             if r in texts and r not in ctx.new_files and proposed[r] != texts[r]}
    patch = make_patch({r: texts[r] for r in edits}, edits)
    approved = [f for f in findings if f["id"] in fixable]
    patch_guard = guard.check(patch, approved) if patch else dict(passed=True, reasons=[], stats={})

    per_line = {}
    scratch = fixers.Ctx({}, deps)
    for f in findings:
        fx = fixers.LINE_FIXERS.get(f.get("fixer") or "")
        if fx and f["line"] and f["file"] in texts:
            current = texts[f["file"]].split("\n")[f["line"] - 1]
            new = fx(current, f, scratch)
            if new and new != current:
                per_line[f["id"]] = new.strip()

    # Plan additions, run each through the same safety check as code patches, then create them.
    plan = plan_additions(target, findings, texts, app, dict(ctx.new_files))
    written, created_dirs, added, skipped = [], [], [], []
    for a in plan:
        if os.path.exists(os.path.join(target, a["path"])):
            skipped.append(dict(path=a["path"], reason="a file already exists there; left untouched"))
            continue
        check = guard.check(pipeline.make_diff({}, {a["path"]: a["content"]}), [], max_added=5000)
        if not check["passed"]:
            skipped.append(dict(path=a["path"], reason="failed the safety check: " + "; ".join(check["reasons"])))
            continue
        try:
            create_file(target, a["path"], a["content"], created_dirs)
        except FileExistsError:
            skipped.append(dict(path=a["path"], reason="a file already exists there; left untouched"))
            continue
        if a["executable"]:
            os.chmod(os.path.join(target, a["path"]), 0o755)
        written.append(a["path"])
        added.append(a)

    try:
        # Re-scan with the new files in place: proves what they resolve, and that they add no problems.
        after_res = scanner.scan(target, use_external)
        after_keys = {(f["rule"], f["file"]) for f in after_res["findings"]}
        introduced = [f for f in after_res["findings"]
                      if f["file"] in written or any(f["file"].startswith(p.rsplit("/", 1)[0] + "/") for p in written if "/" in p and p.startswith(OUT))]
        fixes_by = {}
        for a in added:
            for r in a["fixes"]:
                fixes_by.setdefault(r, a)
        for f in findings:
            a = fixes_by.get(f["rule"])
            f["mitigated_by"] = [x["path"] for x in added if f["rule"] in x["mitigates"]]
            f["suggested"] = per_line.get(f["id"])
            if a and not a["switch_on"] and (f["rule"], f["file"]) not in after_keys:
                f["status"] = "fixed"
                f["fixed_by"] = a["path"]
            elif a and a["switch_on"]:
                f["status"] = "switch_on"
                f["fixed_by"] = a["path"]
            elif outside(f["rule"]) and not f["suggested"]:
                f["status"] = "outside"
            elif f["rule"] in HYGIENE:
                f["status"] = "hygiene"
            else:
                f["status"] = "code"

        score = scanner.score
        scores = dict(
            before=res["score"],
            now=score([f for f in findings if f["status"] != "fixed"]),
            switched_on=score([f for f in findings if f["status"] not in ("fixed", "switch_on")]),
            with_patch=score([f for f in findings if f["status"] not in ("fixed", "switch_on") and not f["suggested"]]),
        )

        stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        report_rel = free_name(target, f"{OUT}/REPORT.md")
        patch_rel = free_name(target, f"{OUT}/suggested-changes.patch") if patch else None
        manifest_rel = free_name(target, f"{OUT}/manifest.json")
        context = dict(project=os.path.basename(project), stamp=stamp, in_place=in_place, checked=len(before),
                       added=added, skipped=skipped, findings=findings, scores=scores, introduced=introduced,
                       patch_rel=patch_rel, patch_guard=patch_guard, edits=sorted(edits), report_rel=report_rel)
        if patch:
            create_file(target, patch_rel, patch, created_dirs)
            written.append(patch_rel)
        create_file(target, report_rel, render_report(context), created_dirs)
        written.append(report_rel)
        manifest = dict(created=stamp, project=project, in_place=in_place,
                        added=[dict(path=p, sha256=snapshot_one(target, p)) for p in written],
                        created_dirs=created_dirs, skipped=skipped,
                        original_files_checked=len(before),
                        undo="python3 -m siidekick harden --undo <project>  (removes only these files, and only if unchanged)")
        create_file(target, manifest_rel, json.dumps(manifest, indent=2) + "\n", created_dirs)
        written.append(manifest_rel)
    except Exception:
        _remove(target, written, created_dirs)
        raise

    # The proof: every file that existed before is byte-for-byte the same.
    after = snapshot(target)
    changed = sorted(r for r, h in before.items() if after.get(r) != h)
    if changed:
        _remove(target, written, created_dirs)
        raise RuntimeError("Existing files changed during the run, so everything it added was removed: " + ", ".join(changed))
    original_ok = in_place or snapshot(project) == original_before

    return dict(target=target, report=os.path.join(target, report_rel), added=added, skipped=skipped,
                written=written, findings=findings, scores=scores, introduced=introduced,
                checked=len(before), changed=changed, original_untouched=original_ok,
                patch=os.path.join(target, patch_rel) if patch_rel else None, patch_guard=patch_guard)


def snapshot_one(root, rel):
    with open(os.path.join(root, rel), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _remove(root, written, created_dirs):
    for rel in written:
        try:
            os.remove(os.path.join(root, rel))
        except OSError:
            pass
    for d in sorted(created_dirs, key=len, reverse=True):
        try:
            os.rmdir(os.path.join(root, d))
        except OSError:
            pass


def undo(project, log=print):
    """Remove the files the latest run added, but only those still exactly as it wrote them."""
    project = os.path.abspath(project)
    folder = os.path.join(project, OUT)
    manifests = sorted((f for f in os.listdir(folder) if f.startswith("manifest") and f.endswith(".json")),
                       key=lambda n: os.path.getmtime(os.path.join(folder, n))) if os.path.isdir(folder) else []
    if not manifests:
        raise SystemExit(f"No {OUT}/manifest.json in {project}: nothing to undo.")
    mpath = os.path.join(folder, manifests[-1])
    with open(mpath) as fh:
        m = json.load(fh)
    removed, kept = [], []
    for item in m["added"]:
        p = os.path.join(project, item["path"])
        if os.path.exists(p) and snapshot_one(project, item["path"]) == item["sha256"]:
            os.remove(p)
            removed.append(item["path"])
        elif os.path.exists(p):
            kept.append(item["path"])
    os.remove(mpath)
    for d in sorted(m.get("created_dirs", []), key=len, reverse=True):
        try:
            os.rmdir(os.path.join(project, d))
        except OSError:
            pass
    return dict(removed=removed, kept_because_edited=kept)


# ---------------- the report ----------------

def _loc(f):
    return f["file"] + (f":{f['line']}" if f["line"] else "")


def render_report(c):
    fs, sc = c["findings"], c["scores"]
    by = lambda s: [f for f in fs if f["status"] == s]  # noqa: E731
    fixed, switch, code, out, hyg = by("fixed"), by("switch_on"), by("code"), by("outside"), by("hygiene")
    L = [f"# Siidekick hardening report: {c['project']}", "",
         f"{c['stamp']} · {'added to the project itself' if c['in_place'] else 'added to a copy of the project'}", "",
         "## Your code was not changed", "",
         f"All {c['checked']} files that existed before the run were checked with SHA-256 before and after: "
         f"**0 changed, 0 deleted**. This run only created {len(c['added'])} new protection files plus this report.",
         "Every file was written with exclusive-create, which the operating system refuses if a file is already there.", "",
         "## Security score", "",
         "| | Score |", "| --- | --- |",
         f"| Before | {sc['before']} |",
         f"| Now, with the added files | {sc['now']} |",
         f"| After the switch-on steps below | {sc['switched_on']} |",
         f"| If you also apply the suggested code changes (estimate) | {sc['with_patch']} |", "",
         "Most real fixes need a change to your code, which this agent does not make. They are listed below for you to do.", ""]

    L += ["## What was added (new files only)", ""]
    if c["added"]:
        L += ["| File | What it does |", "| --- | --- |"]
        L += [f"| `{a['path']}` | {a['title']} |" for a in c["added"]]
    else:
        L += ["Nothing: no protection could be added without changing existing files."]
    if c["skipped"]:
        L += ["", "Not added:", ""] + [f"- `{s['path']}`: {s['reason']}" for s in c["skipped"]]
    if c["introduced"]:
        L += ["", f"Warning: the added files raised {len(c['introduced'])} new findings: "
              + ", ".join(f"{f['rule']} in {f['file']}" for f in c["introduced"])]
    else:
        L += ["", "The added files were re-scanned and raise no new findings."]

    steps = [(a, s) for a in c["added"] for s in a["switch_on"]]
    if steps:
        L += ["", "## Switch on the added protections", "",
              "Added files do nothing until they are connected. These are the only edits needed for that:", ""]
        for k, (a, s) in enumerate(steps, 1):
            L += [f"{k}. {s}"]
        fills = [(a, x) for a in c["added"] for x in a["fill_in"]]
        if fills:
            L += ["", "Fill in before use: " + "; ".join(f"`{a['path']}`: {x}" for a, x in fills) + "."]

    if fixed:
        L += ["", "## Already resolved by an added file", ""]
        L += [f"- **{f['title']}** ({_loc(f)}): resolved by `{f['fixed_by']}`" for f in fixed]

    if code:
        L += ["", f"## Changes you need to make in your code ({len(code)})", "",
              "These were **not applied**. Each one says where, why and how."]
        if c["patch_rel"]:
            ok = "passed" if c["patch_guard"]["passed"] else "did NOT pass"
            L += ["", f"The exact line changes that can be computed safely are bundled in `{c['patch_rel']}` "
                  f"({len(c['edits'])} files). Review it, then apply it yourself with `git apply {c['patch_rel']}`. "
                  f"It {ok} the diff guard (it only edits the flagged lines and adds lines; nothing else is removed)."]
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for f in sorted(code, key=lambda x: (order.get(x["severity"], 9), x["file"], x["line"])):
            L += ["", f"### {f['severity'].capitalize()}: {f['title']}", "",
                  f"- **Where:** `{_loc(f)}`" + (f" · {f['cwe']}" if f.get("cwe") else "")]
            if f.get("snippet"):
                L += [f"- **Now:** `{f['snippet'][:160]}`"]
            L += [f"- **Why it matters:** {f['explain']}", f"- **How to fix:** {f['fix']}"]
            if f["suggested"]:
                L += [f"- **Suggested line:** `{f['suggested'][:200]}`"]
            elif f["rule"] in EXAMPLES:
                L += ["- **Example:**", "", "```", EXAMPLES[f["rule"]], "```"]
            if f["rule"].startswith(("SEC-", "GITLEAKS")):
                L += ["- **Also:** rotate this credential. Moving it out of the code does not un-leak the old value."]
            if f["mitigated_by"]:
                L += ["- **Meanwhile:** reduced by " + ", ".join(f"`{p}`" for p in f["mitigated_by"])]

    if out:
        L += ["", f"## Actions outside the code ({len(out)})", ""]
        for f in out:
            if f["rule"] in ("DEP-VULN", "NPM-AUDIT"):
                m = re.search(r"Upgrade (\S+) to (\S+) or later", f["fix"])
                if m and f["file"].endswith("package.json"):
                    cmd = f"npm install {m.group(1)}@^{m.group(2)}"
                elif m:
                    cmd = f"pip install \"{m.group(1)}>={m.group(2)}\" and update {f['file']}"
                else:
                    cmd = f["fix"]
                L += [f"- **Upgrade:** {f['title']} → `{cmd}`, then run your tests."]
            elif f["rule"] == "EXPOSED-FILE":
                L += [f"- **Remove from git:** `{f['file']}` ({f['title'].lower()}). "
                      f"`git rm --cached {f['file']}` stops tracking it (your copy stays); it is still in old commits, "
                      "so clean history with git filter-repo and rotate anything it contained."]
            else:
                L += [f"- **Rotate:** {f['title']} at `{_loc(f)}`. {f['fix']}"]
    if hyg:
        L += ["", "## Good practice", ""] + [f"- {f['title']}: {f['fix']}" for f in hyg]

    L += ["", "## Undo", "", "To remove everything this run added (only files still exactly as it wrote them):", "",
          "```", "python3 -m siidekick harden --undo <project folder>", "```", "",
          "## What this does not cover", "",
          "Static checks only see what is in the code and config. They cannot see a firewall or setting that exists only "
          "on a running server, and they cannot judge business logic. Run the attack simulator (`attack`) against a copy "
          "you own for a live test."]
    return "\n".join(L) + "\n"
