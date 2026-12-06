// Templates for the files the hardening agent adds. Included into harden.rs.
// Plain raw strings: braces are literal. Variable slots use __TOKEN__ replaced at build time.

pub const FLASK_HELPER: &str = r#""""Added by Helper Bot. Security headers and a small login rate limit for a Flask app.

Switch it on with two lines right after you create your app:

    from helperbot_security import harden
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
    def _helperbot_login_limit():
        if request.method != "POST" or not request.path.startswith(LOGIN_PATHS):
            return None
        if len(_attempts) > 10000:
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
    def _helperbot_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        return response

    return app
"#;

pub const UFW_SCRIPT: &str = r#"#!/usr/bin/env bash
# Added by Helper Bot: host firewall for the server this app runs on (ufw).
# Nothing here has been run. Review it, then run it ON THE SERVER:
#
#     sudo ADMIN_IP=203.0.113.7 bash ufw-setup.sh
#
# ADMIN_IP is the address you connect over SSH from. Get it wrong and you lock yourself out,
# so keep your current session open until you have tested a new one.
#
# Result: everything inbound is blocked except SSH from ADMIN_IP and web traffic (80, 443).
# App port(s) found in your code: __PORTS__. They stay closed to the internet; put the app
# behind a reverse proxy. If the app must be reached directly on its port, add: ufw allow <port>/tcp
set -euo pipefail

if [ -z "${ADMIN_IP:-}" ]; then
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
"#;

pub const FAIL2BAN: &str = r#"# Added by Helper Bot: bans addresses that keep failing to log in over SSH.
# Install on the server: apt-get install fail2ban
# Then copy this file to /etc/fail2ban/jail.local and run: systemctl restart fail2ban
[DEFAULT]
bantime = 1h
findtime = 10m
maxretry = 5

[sshd]
enabled = true
"#;

pub const NGINX_HTTP: &str = r#"# Added by Helper Bot. Put this inside the http { } block of your nginx config:
#     include /etc/nginx/helperbot-http.conf;
server_tokens off;
limit_req_zone $binary_remote_addr zone=helperbot_general:10m rate=20r/s;
limit_req_zone $binary_remote_addr zone=helperbot_login:10m rate=5r/m;
limit_req_status 429;
"#;

pub const NGINX_SERVER: &str = r#"# Added by Helper Bot. Put this inside each server { } block:
#     include /etc/nginx/helperbot-server.conf;
# Check with: nginx -t   then reload: systemctl reload nginx

client_max_body_size 10m;
limit_req zone=helperbot_general burst=40 nodelay;

add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
# Turn on once the whole site works over HTTPS:
# add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

# Hide files attackers look for first: .env, .git and other dotfiles
location ~ /\.(?!well-known) {
    return 404;
}
# ...and backups or database dumps
location ~* \.(sql|bak|backup|old|orig|dump|swp)$ {
    return 404;
}

# Slower limit for logins. Copy this into your server block and match your proxy_pass:
# location ~ ^/(login|signin|api/login|api/auth) {
#     limit_req zone=helperbot_login burst=5 nodelay;
#     proxy_pass http://127.0.0.1:__PORT__;
# }
"#;

pub const NACL_HEAD: &str = r#"# Added by Helper Bot: a network ACL that blocks admin and database ports from the internet,
# even while a security group still allows them.
#
# This is an EXAMPLE. Terraform ignores files that do not end in .tf, so nothing changes until
# you review it, fill in the variables and rename it to .tf. Before you do:
#   * associating a new network ACL with a subnet replaces that subnet's current ACL;
#   * network ACLs are stateless, which is why the final rules allow everything else;
#   * the real fix is still to tighten the security group (see the report).

variable "helperbot_vpc_id" {
  type = string
}

variable "helperbot_subnet_ids" {
  type = list(string)
}

variable "helperbot_admin_cidr" {
  type        = string
  description = "The address range you administer from, for example 203.0.113.7/32"
}

resource "aws_network_acl" "helperbot_block_admin_ports" {
  vpc_id     = var.helperbot_vpc_id
  subnet_ids = var.helperbot_subnet_ids

  # SSH from your admin range is allowed first (lower rule numbers are checked first)
  ingress {
    rule_no    = 5
    protocol   = "tcp"
    action     = "allow"
    cidr_block = var.helperbot_admin_cidr
    from_port  = 22
    to_port    = 22
  }
"#;

pub const NACL_TAIL: &str = r#"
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
"#;

pub fn nacl_deny(name: &str, num: i64, port: i64) -> String {
    format!(
        "\n  # Block {name} from everywhere else\n  ingress {{\n    rule_no    = {num}\n    protocol   = \"tcp\"\n    action     = \"deny\"\n    cidr_block = \"0.0.0.0/0\"\n    from_port  = {port}\n    to_port    = {port}\n  }}\n"
    )
}

pub const DOCKERIGNORE: &str = r#"# Added by Helper Bot: keeps secrets and backups out of the Docker build context,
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
helperbot-out
helperbot-hardening
"#;

pub const SECURITY_MD: &str = r#"# Security policy

<!-- Added by Helper Bot. Replace the placeholder below with a real address you read. -->

## Reporting a vulnerability

Please report security problems privately to **security-contact@your-domain** rather than in a
public issue. Include what you found, how to reproduce it, and what it affects.

We aim to reply within 3 working days and to fix confirmed issues as quickly as their severity
needs. We will credit you when the fix is released, if you would like.

Please don't run tests that harm other users, their data, or the service's availability.
"#;

pub const CI_WORKFLOW: &str = r#"# Added by Helper Bot: checks your dependencies for known vulnerabilities on every push,
# every pull request and once a week. It reads code only (contents: read) and uses no
# third-party actions, so nothing outside this file can change what it runs.
name: Helper Bot dependency audit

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
"#;

pub fn examples() -> Vec<(&'static str, &'static str)> {
    vec![
        ("INFRA-FIREWALL-ADMIN", "cidr_blocks = [var.admin_cidr]   # for example \"203.0.113.7/32\", not \"0.0.0.0/0\""),
        ("INFRA-FIREWALL-ALL", "# allow only the ports you need, each from a known range:\nfrom_port   = 443\nto_port     = 443\ncidr_blocks = [\"0.0.0.0/0\"]   # public web only"),
        ("INFRA-FIREWALL-OPEN", "cidr_blocks = [var.allowed_cidr]"),
        ("INFRA-PUBLIC-BUCKET", "resource \"aws_s3_bucket_public_access_block\" \"this\" {\n  bucket                  = aws_s3_bucket.YOUR_BUCKET.id\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}"),
        ("INFRA-IAM-WILDCARD", "Action   = [\"s3:GetObject\", \"s3:PutObject\"]\nResource = [\"arn:aws:s3:::YOUR_BUCKET/*\"]"),
        ("INFRA-PUBLIC-DB", "publicly_accessible = false"),
        ("INFRA-NO-ENCRYPTION", "storage_encrypted = true"),
        ("DOCKER-ROOT", "# Debian or Ubuntu base image:\nRUN groupadd --system app && useradd --system --gid app app\nUSER app"),
        ("DOCKER-LATEST", "FROM node:20-slim   # pin an exact version you have tested, or a digest: image@sha256:..."),
        ("DOCKER-SECRET", "# remove the ENV/ARG line and pass the value when the container starts:\ndocker run -e API_KEY=... your-image"),
        ("CI-PR-TARGET", "on: pull_request   # instead of pull_request_target"),
        ("CI-UNPINNED-ACTION", "uses: actions/checkout@<full 40-character commit SHA>   # v4"),
        ("CI-BROAD-PERMS", "permissions:\n  contents: read"),
        ("CONTAINER-PRIVILEGED", "# delete `privileged: true`; if the container needs one capability, add only that:\ncap_add:\n  - NET_ADMIN"),
        ("CONTAINER-DOCKER-SOCK", "# delete the /var/run/docker.sock volume line"),
        ("PY-DEBUG", "app.run(debug=os.environ.get(\"FLASK_DEBUG\") == \"1\")"),
        ("PY-BIND-ALL", "app.run(host=\"127.0.0.1\")"),
        ("PY-SQLI", "cursor.execute(\"SELECT * FROM orders WHERE user = %s\", (user_id,))"),
        ("PY-CMDI", "subprocess.run([\"zip\", \"export.zip\", name], check=True)   # a list, no shell"),
        ("JS-WEAKHASH", "const hash = await bcrypt.hash(password, 12);   // npm install bcrypt"),
        ("JS-EVAL", "const value = JSON.parse(text);   // data, not code"),
        ("JS-JWT-DECODE", "const claims = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });"),
        ("GEN-DEFAULT-CREDS", "password: process.env.ADMIN_PASSWORD   // set a strong one at deploy time"),
    ]
}
