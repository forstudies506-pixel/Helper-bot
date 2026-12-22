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

pub const EXPRESS_DOS: &str = r#"// Added by Helper Bot — application-layer (L7) DoS hardening for an Express app.
//
// What this does: caps how fast any one address can hit your routes, slows abusive
// clients down as they approach the limit, and drops connections that open and then
// stall (slow-loris). It raises the cost of abuse and stops a single misbehaving
// client from taking you down.
//
// What this does NOT do: stop a large volumetric DDoS. A flood big enough to saturate
// your bandwidth has to be absorbed upstream by a CDN / WAF (Cloudflare, AWS Shield +
// WAF, Vercel Firewall). See helperbot-hardening/ddos-and-dos.md for that side.
//
// Switch on: see the report. Undo: delete this file and the lines that use it.

let rateLimit = null, slowDown = null;
try { rateLimit = require('express-rate-limit'); }
catch (e) { console.warn('[helperbot] global rate limit OFF — run: npm install express-rate-limit'); }
try { slowDown = require('express-slow-down'); }
catch (e) { /* optional: npm install express-slow-down to enable progressive delays */ }

const WINDOW_MS = 60 * 1000;
const MAX_PER_MIN = Number(process.env.HELPERBOT_RATE_MAX || 120); // requests per address per minute

// Mount global rate limiting (and progressive slow-down, if installed) on every route.
function dosProtect(app) {
  if (rateLimit) {
    app.use(rateLimit({
      windowMs: WINDOW_MS,
      limit: MAX_PER_MIN,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      message: { error: 'Too many requests — slow down.' },
    }));
  }
  if (slowDown) {
    const softAt = Math.max(1, Math.floor(MAX_PER_MIN / 2));
    app.use(slowDown({
      windowMs: WINDOW_MS,
      delayAfter: softAt,
      delayMs: (used) => (used - softAt) * 50, // +50ms per request over the soft limit
      maxDelayMs: 2000,
    }));
  }
  return app;
}

// Apply to the http.Server that app.listen() returns, so connections that open and
// then send their request slowly (slow-loris) are dropped instead of tying up a worker.
dosProtect.guardServer = function guardServer(server) {
  server.headersTimeout = 15 * 1000;   // headers must arrive within 15s
  server.requestTimeout = 30 * 1000;   // the whole request must arrive within 30s
  server.keepAliveTimeout = 10 * 1000; // close idle keep-alive sockets after 10s
  return server;
};

module.exports = dosProtect;
"#;

pub const DOS_NOTES: &str = r#"# Blocking and handling DoS / DDoS

Helper Bot can harden the **application layer** of your app against abuse, but it
cannot, on its own, stop a large **volumetric** DDoS. This note explains the
difference and what to do about each — honestly, so the score and the files don't
imply a shield that isn't there.

## Two different attacks

**Application-layer (L7) DoS** — someone hammers an expensive endpoint, or opens
many slow connections to exhaust your workers. This is the part Helper Bot reduces
**in your code**, with the files it added:

- Per-address request rate limiting on every route (`helperbot-dos.js` for an
  Express app; the `limit_req` zones under `helperbot-hardening/nginx/` for nginx).
- Progressive slow-down and a per-address cap on simultaneous connections.
- Request body-size caps, so one request can't exhaust memory.
- Short header / request / keep-alive timeouts, which drop slow-loris connections.

These are real protection: they raise the cost of abuse and stop a single
misbehaving client from taking you down.

**Volumetric / network-layer (L3–L4) DDoS** — a flood from many machines, large
enough to saturate your bandwidth or your load balancer before a request ever
reaches your code. **No file in your repository can absorb this.** It can only be
handled *upstream*, by infrastructure in front of your app that has the capacity to
soak up or scrub the flood.

## For the volumetric side (outside the code)

Put your app behind a network that does DDoS mitigation for you:

- **Cloudflare** — proxy your DNS through it; its network absorbs L3/L4 floods, and
  you can turn on "Under Attack" mode and WAF rate rules.
- **AWS** — AWS Shield (Standard is automatic; Advanced for larger targets) plus
  AWS WAF in front of CloudFront / ALB / API Gateway.
- **Vercel / Netlify / Fastly** — if you deploy there, enable their edge firewall /
  DDoS protection and rate rules.

Also help yourself absorb spikes: turn on autoscaling, cache aggressively at the
CDN so most requests never reach your origin, and keep the origin's real IP hidden
so an attacker can't bypass the proxy.

## Honest summary

- Added files + the switch-on steps → good L7 protection against abuse and small floods.
- A CDN / WAF in front → the only thing that handles a real volumetric DDoS.

Helper Bot does the first and points you at the second. It does not pretend to block
a DDoS it cannot see.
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
# Cap how many connections one address can hold open at once (slow-loris / socket exhaustion).
limit_conn_zone $binary_remote_addr zone=helperbot_conn:10m;
limit_req_status 429;
limit_conn_status 429;
"#;

pub const NGINX_SERVER: &str = r#"# Added by Helper Bot. Put this inside each server { } block:
#     include /etc/nginx/helperbot-server.conf;
# Check with: nginx -t   then reload: systemctl reload nginx

client_max_body_size 10m;
limit_req zone=helperbot_general burst=40 nodelay;
limit_conn helperbot_conn 20;            # at most 20 simultaneous connections per address
# Drop clients that open a connection and then send their request slowly (slow-loris DoS):
client_body_timeout 10s;
client_header_timeout 10s;
send_timeout 10s;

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

pub const STATIC_HEADERS: &str = r#"# Added by Helper Bot — security headers for a static site.
# Netlify and Cloudflare Pages read a file named "_headers" at the publish root.
# Copy this file there (next to your built index.html). For Vercel, put the same
# values in a "headers" block in vercel.json instead.
#
# Tighten the Content-Security-Policy to the hosts your site actually uses before
# relying on it — a too-strict CSP will block your own scripts/styles.
/*
  Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  X-Frame-Options: DENY
  # Turn on once the whole site is served over HTTPS:
  # Strict-Transport-Security: max-age=31536000; includeSubDomains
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

__STEPS__"#;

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

pub const FASTAPI_HELPER: &str = r#""""Added by Helper Bot. Security headers and a small login rate limit for a FastAPI app.

Switch it on right after you create your app:

    harden(app)

Undo: delete this file and the lines that use it.
The rate limit is counted per process; behind several workers, use a shared store such as Redis.
"""
import time
from collections import defaultdict, deque

from starlette.responses import JSONResponse

LOGIN_WORDS = ("login", "signin", "signup", "register", "reset", "token", "auth")
_attempts = defaultdict(deque)


def harden(app, login_limit=10, window_seconds=900):
    @app.middleware("http")
    async def _helperbot(request, call_next):
        if request.method == "POST" and any(w in request.url.path.lower() for w in LOGIN_WORDS):
            if len(_attempts) > 10000:
                _attempts.clear()
            now = time.monotonic()
            seen = _attempts[request.client.host if request.client else "unknown"]
            while seen and now - seen[0] > window_seconds:
                seen.popleft()
            if len(seen) >= login_limit:
                return JSONResponse({"detail": "Too many attempts. Try again later."}, status_code=429)
            seen.append(now)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        return response

    return app
"#;

pub const DJANGO_HELPER: &str = r#""""Added by Helper Bot. Django's own security settings, switched on.

At the very end of your settings file, add:

    from .helperbot_security_settings import harden
    harden(globals())

A setting you have already chosen is kept. Undo: delete this file and those two lines.
"""

ALWAYS = {
    "SECURE_CONTENT_TYPE_NOSNIFF": True,
    "SECURE_REFERRER_POLICY": "strict-origin-when-cross-origin",
    "X_FRAME_OPTIONS": "DENY",
    "SESSION_COOKIE_HTTPONLY": True,
    "SESSION_COOKIE_SAMESITE": "Lax",
}

# These need HTTPS, so they stay off while DEBUG is on.
LIVE_ONLY = {
    "SESSION_COOKIE_SECURE": True,
    "CSRF_COOKIE_SECURE": True,
    "SECURE_HSTS_SECONDS": 3600,  # raise to 31536000 once every page works over HTTPS
}


def harden(settings):
    for name, value in ALWAYS.items():
        settings.setdefault(name, value)
    if not settings.get("DEBUG", False):
        for name, value in LIVE_ONLY.items():
            settings.setdefault(name, value)
"#;

pub const NEXT_HEADERS: &str = r#"// Added by Helper Bot. Security headers for every page of a Next.js app.
// Switch it on inside your Next.js config object:
//
//   async headers() { return (await import('./helperbot-headers.mjs')).default; }
//
// Undo: delete this file and that line.
export default [
  {
    source: '/:path*',
    headers: [
      { key: 'X-Content-Type-Options', value: 'nosniff' },
      { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
      { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
      { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
      { key: 'Strict-Transport-Security', value: 'max-age=31536000' },
    ],
  },
];
"#;

pub const VERCEL_HEADERS: &str = r#"{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
        { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }
      ]
    }
  ]
}
"#;
