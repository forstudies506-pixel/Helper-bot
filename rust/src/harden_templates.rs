// Templates for the files the hardening agent adds. Included into harden.rs.
// Plain raw strings: braces are literal. Variable slots use __TOKEN__ replaced at build time.

pub const FLASK_HELPER: &str = r##""""Added by Helper Bot. Security headers and request limits for a Flask app. Needs no packages.

Switch it on with two lines right after you create your app:

    from helperbot_security import harden
    harden(app)

What it does: sends the headers browsers need to protect your visitors, makes someone who keeps
failing to log in wait, turns away an address that sends far more requests than a person would, and
sends text compressed so it arrives sooner (switch that off with compress=False).
Limits are counted inside each process. Undo: delete this file and the lines that use it.
"""
import gzip
import ipaddress
import threading
import time
from collections import deque

from flask import request

HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "__PERMISSIONS__",
    "Content-Security-Policy": "frame-ancestors 'self'; base-uri 'self'; object-src 'none'",
}

LOGIN_WORDS = ("login", "signin", "sign-in", "signup", "register", "reset", "token", "auth", "password")
FILES = (".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".mp4", ".webm")
_seen = {}
_lock = threading.Lock()


def visitor(peer, get_header):
    """Who is asking, and the proxy that says so.

    Behind a host such as Render or Heroku every request arrives from the host's own private address.
    Counting by that address would treat all visitors as one person, so the address the host wrote
    down is used instead. A request straight from the internet can't claim to be someone else.
    """
    try:
        private = ipaddress.ip_address(peer).is_private
    except ValueError:
        private = True
    if not private:
        return _group(peer), peer
    hops = [h.strip() for h in (get_header("X-Forwarded-For") or "").split(",") if h.strip()]
    who = get_header("CF-Connecting-IP") or get_header("X-Real-IP") or (hops[0] if hops else peer)
    return _group(who.strip()), hops[-1] if hops else peer


def _group(address):
    """One home has a whole block of IPv6 addresses, so count the block."""
    try:
        ip = ipaddress.ip_address(address)
        return str(ipaddress.ip_network((address, 64), strict=False)) if ip.version == 6 else address
    except ValueError:
        return address[:60]


def _count(key, window):
    now = time.monotonic()
    times = _seen.get(key)
    if times is None:
        if len(_seen) > 20000:
            for old in list(_seen)[:5000]:
                del _seen[old]
        times = _seen[key] = deque()
    while times and now - times[0] > window:
        times.popleft()
    return times


def _full(key, limit, window):
    with _lock:
        return len(_count(key, window)) >= limit


def _add(key, window):
    with _lock:
        _count(key, window).append(time.monotonic())


# Text is three to five times smaller compressed, so it arrives sooner. Pictures and videos are compressed already.
PUBLIC_TEXT = ("text/css", "text/javascript", "application/javascript", "text/plain", "image/svg+xml", "application/xml", "text/xml", "application/wasm", "application/manifest+json", "font/ttf", "font/otf")
PAGES_AND_DATA = ("text/html", "application/json", "application/problem+json", "application/geo+json", "text/csv")


def squeezable(kind, size, get_header, sent_header):
    """May this answer be compressed? Pages and data for someone who is signed in are left alone: compressing a
    secret together with text a visitor chose can give the secret away (the BREACH attack)."""
    if "gzip" not in (get_header("Accept-Encoding") or "").lower() or not 1024 <= size <= 40_000_000:
        return False
    if sent_header("Content-Encoding") or sent_header("Content-Range") or "no-transform" in (sent_header("Cache-Control") or ""):
        return False
    kind = (kind or "").split(";")[0].strip().lower()
    signed_in = get_header("Cookie") or get_header("Authorization") or sent_header("Set-Cookie")
    return kind in PUBLIC_TEXT or (kind in PAGES_AND_DATA and not signed_in)


def _too_many(who, hop, path, method, per_minute, login_limit, login_window):
    """True when this request should wait."""
    if path.lower().endswith(FILES):
        return False
    if _full(("all", who), per_minute, 60):
        return True
    _add(("all", who), 60)
    if method == "POST" and any(w in path.lower() for w in LOGIN_WORDS):
        # The second limit still holds when someone makes up a new address for every guess.
        return _full(("login", who), login_limit, login_window) or _full(("logins", hop), login_limit * 50, login_window)
    return False


def _failed_login(who, hop, path, method, status, went_to, is_page, login_window):
    """Only failed logins count, so people who share an address don't lock each other out."""
    if method != "POST" or not any(w in path.lower() for w in LOGIN_WORDS):
        return
    back = 300 <= status < 400 and any(w in (went_to or "").lower() for w in ("login", "signin", "sign-in", "error"))
    if status in (400, 401, 403, 422) or back or (status == 200 and is_page):
        _add(("login", who), login_window)
        _add(("logins", hop), login_window)


def _squeeze(response):
    size = response.content_length
    if size is None and not response.is_streamed:
        size = len(response.get_data())
    if request.method == "HEAD" or response.status_code != 200 or not squeezable(response.mimetype, size or 0, request.headers.get, response.headers.get):
        return
    response.direct_passthrough = False
    etag, weak = response.get_etag()
    response.set_data(gzip.compress(response.get_data(), 5))
    response.headers["Content-Encoding"] = "gzip"
    response.headers.pop("Accept-Ranges", None)
    response.vary.add("Accept-Encoding")
    if etag and not weak:
        response.set_etag(etag, weak=True)


def harden(app, per_minute=600, login_limit=10, login_window=900, compress=__COMPRESS__):
    @app.before_request
    def _helperbot_limit():
        if request.endpoint == "static":
            return None
        who, hop = visitor(request.remote_addr or "", request.headers.get)
        if _too_many(who, hop, request.path, request.method, per_minute, login_limit, login_window):
            return {"error": "Too many requests. Please wait a little."}, 429, {"Retry-After": "60"}
        return None

    @app.after_request
    def _helperbot_headers(response):
        if response.status_code != 429:
            who, hop = visitor(request.remote_addr or "", request.headers.get)
            _failed_login(who, hop, request.path, request.method, response.status_code, response.headers.get("Location"), response.mimetype == "text/html", login_window)
        for name, value in HEADERS.items():
            response.headers.setdefault(name, value)
        if compress:
            _squeeze(response)
        return response

    return app
"##;

pub const EXPRESS_SPEED: &str = r##"// Added by Helper Bot: sends text compressed, so your pages arrive sooner. Needs no packages.
//
// What it does: scripts, styles, pages and data are three to five times smaller compressed. Pictures and
// videos are compressed already, so they are left alone. So are pages and data for someone who is signed in:
// compressing a secret together with text a visitor chose can give the secret away (the BREACH attack).
//
// Undo: delete this file and the lines that use it.
'use strict';
const zlib = require('zlib');

const PUBLIC_TEXT = /^(text\/(css|javascript|plain|xml)|application\/(javascript|x-javascript|xml|wasm|manifest\+json)|image\/svg\+xml|font\/(ttf|otf))\b/i;
const PAGES_AND_DATA = /^(text\/(html|csv)|application\/([\w.-]+\+)?json)\b/i;
const SMALL = 1024; // below this it isn't worth it

function speed(app) {
  app.use((req, res, next) => {
    if (req.method === 'HEAD' || !/\bgzip\b/i.test(String(req.headers['accept-encoding'] || ''))) return next();
    const { writeHead, write, end } = res;
    let zip = null;
    let decided = false;

    // Called once, right before the headers go out.
    const decide = (whole) => {
      if (decided) return;
      decided = true;
      const kind = String(res.getHeader('content-type') || '');
      const signedIn = req.headers.cookie || req.headers.authorization || res.getHeader('set-cookie');
      if (!PUBLIC_TEXT.test(kind) && !(PAGES_AND_DATA.test(kind) && !signedIn)) return;
      if (res.statusCode < 200 || [204, 206, 304].includes(res.statusCode)) return;
      if (res.getHeader('content-encoding') || res.getHeader('content-range') || /no-transform/.test(String(res.getHeader('cache-control') || ''))) return;
      const size = res.getHeader('content-length') === undefined ? whole : Number(res.getHeader('content-length'));
      if (size !== undefined && size < SMALL) return;
      const vary = String(res.getHeader('vary') || '');
      if (!/accept-encoding|\*/i.test(vary)) res.setHeader('Vary', vary ? `${vary}, Accept-Encoding` : 'Accept-Encoding');
      const etag = res.getHeader('etag');
      if (typeof etag === 'string' && !etag.startsWith('W/')) res.setHeader('ETag', `W/${etag}`);
      res.setHeader('Content-Encoding', 'gzip');
      res.removeHeader('Content-Length');
      res.removeHeader('Accept-Ranges');
      zip = zlib.createGzip({ level: 6 });
      zip.on('data', (piece) => { if (write.call(res, piece) === false) { zip.pause(); res.once('drain', () => zip.resume()); } });
      zip.on('drain', () => res.emit('drain'));
      zip.on('end', () => end.call(res));
      zip.on('error', () => res.destroy());
      res.on('close', () => zip.destroy());
    };

    res.writeHead = function (status, ...rest) {
      const extra = rest.find((x) => x && typeof x === 'object');
      if (typeof status === 'number') res.statusCode = status;
      if (extra && !Array.isArray(extra)) {
        for (const name of Object.keys(extra)) if (extra[name] !== undefined) res.setHeader(name, extra[name]);
        rest = rest.filter((x) => x !== extra);
      } else if (extra) decided = true; // an unusual form: leave this answer as it is
      decide();
      return writeHead.call(res, status, ...rest);
    };
    res.write = function (piece, encoding, done) {
      if (!res.headersSent) decide();
      return zip ? zip.write(piece, encoding, done) : write.apply(res, arguments);
    };
    res.end = function (piece, encoding, done) {
      const last = typeof piece === 'function' ? undefined : piece;
      if (!res.headersSent) decide(last ? Buffer.byteLength(last, typeof encoding === 'string' ? encoding : undefined) : 0);
      if (!zip) return end.apply(res, arguments);
      const after = [piece, encoding, done].find((x) => typeof x === 'function');
      if (after) res.once('finish', after);
      if (last) zip.end(last, typeof encoding === 'string' ? encoding : undefined); else zip.end();
      return res;
    };
    // For code that sends a page in parts.
    if (typeof res.flush !== 'function') res.flush = () => { if (zip) zip.flush(); };
    return next();
  });
  return app;
}

module.exports = speed;
"##;

pub const EXPRESS_DOS: &str = r##"// Added by Helper Bot: request limits for an Express app. Needs no packages.
//
// What it does: turns away an address that sends far more requests than a person would, and hangs up on
// connections that open and then go quiet. That stops one misbehaving visitor from taking the site down.
// What it can't do: stop a flood big enough to fill your connection. A CDN or firewall in front has to
// take that (Cloudflare, AWS Shield, Vercel Firewall). See helperbot-hardening/ddos-and-dos.md.
//
// Limits are counted inside each process. Undo: delete this file and the lines that use it.
'use strict';
const net = require('net');

const MAX_PER_MIN = Number(process.env.HELPERBOT_RATE_MAX || 600); // requests per visitor per minute
const FILES = /\.(css|m?js|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|mp4|webm)$/i;
const PRIVATE = /^(::ffff:)?(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)|^::1$|^f[cd]|^fe80:/i;

// Who is asking. Behind a host such as Render or Heroku every request arrives from the host's own
// private address. Counting by that would treat all visitors as one person, so the address the host
// wrote down is used instead. A request straight from the internet can't claim to be someone else.
function visitor(req) {
  const peer = (req.socket && req.socket.remoteAddress) || '';
  if (peer && !PRIVATE.test(peer)) return { who: group(peer), hop: peer };
  const hops = String(req.headers['x-forwarded-for'] || '').split(',').map((h) => h.trim()).filter(Boolean);
  const who = req.headers['cf-connecting-ip'] || req.headers['x-real-ip'] || hops[0] || peer;
  return { who: group(String(who).trim()), hop: hops[hops.length - 1] || peer };
}

// One home has a whole block of IPv6 addresses, so count the block.
function group(address) {
  if (net.isIPv6(address) && !/^::ffff:/i.test(address)) return address.split(':').slice(0, 4).join(':');
  return address.replace(/^::ffff:/i, '').slice(0, 60);
}

// A counter that forgets: add() notes one, full() says whether the limit has been reached.
function counter(limit, windowMs) {
  const seen = new Map();
  const recent = (key) => {
    const now = Date.now();
    let c = seen.get(key);
    if (!c || now - c.since > windowMs) {
      c = { since: now, n: 0 };
      if (seen.size > 20000) seen.delete(seen.keys().next().value); // a flood of addresses can't fill the memory
      seen.set(key, c);
    }
    return c;
  };
  return { add: (key) => { recent(key).n += 1; }, full: (key) => recent(key).n >= limit };
}

function dosProtect(app) {
  const all = counter(MAX_PER_MIN, 60 * 1000);
  app.use((req, res, next) => {
    if (FILES.test(req.path)) return next();
    const { who } = visitor(req);
    if (all.full(who)) return res.status(429).set('Retry-After', '60').json({ error: 'Too many requests. Please wait a little.' });
    all.add(who);
    return next();
  });
  return app;
}

// Give this the server that app.listen() returns.
dosProtect.guardServer = function guardServer(server) {
  server.headersTimeout = 15 * 1000; // the headers must arrive within 15 seconds
  server.requestTimeout = 60 * 1000; // the whole request within a minute
  return server;
};

dosProtect.visitor = visitor;
dosProtect.counter = counter;
module.exports = dosProtect;
"##;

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
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "__PERMISSIONS__" always;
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

pub const FASTAPI_HELPER: &str = r##""""Added by Helper Bot. Security headers and request limits for a FastAPI app. Needs no packages.

Switch it on right after you create your app:

    harden(app)

What it does: sends the headers browsers need to protect your visitors, makes someone who keeps
failing to log in wait, turns away an address that sends far more requests than a person would, and
sends text compressed so it arrives sooner (switch that off with compress=False).
Limits are counted inside each process. Undo: delete this file and the lines that use it.
"""
import gzip
import ipaddress
import threading
import time
from collections import deque

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "__PERMISSIONS__",
    "Content-Security-Policy": "frame-ancestors 'self'; base-uri 'self'; object-src 'none'",
}

LOGIN_WORDS = ("login", "signin", "sign-in", "signup", "register", "reset", "token", "auth", "password")
FILES = (".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".mp4", ".webm")
_seen = {}
_lock = threading.Lock()


def visitor(peer, get_header):
    """Who is asking, and the proxy that says so.

    Behind a host such as Render or Heroku every request arrives from the host's own private address.
    Counting by that address would treat all visitors as one person, so the address the host wrote
    down is used instead. A request straight from the internet can't claim to be someone else.
    """
    try:
        private = ipaddress.ip_address(peer).is_private
    except ValueError:
        private = True
    if not private:
        return _group(peer), peer
    hops = [h.strip() for h in (get_header("X-Forwarded-For") or "").split(",") if h.strip()]
    who = get_header("CF-Connecting-IP") or get_header("X-Real-IP") or (hops[0] if hops else peer)
    return _group(who.strip()), hops[-1] if hops else peer


def _group(address):
    """One home has a whole block of IPv6 addresses, so count the block."""
    try:
        ip = ipaddress.ip_address(address)
        return str(ipaddress.ip_network((address, 64), strict=False)) if ip.version == 6 else address
    except ValueError:
        return address[:60]


def _count(key, window):
    now = time.monotonic()
    times = _seen.get(key)
    if times is None:
        if len(_seen) > 20000:
            for old in list(_seen)[:5000]:
                del _seen[old]
        times = _seen[key] = deque()
    while times and now - times[0] > window:
        times.popleft()
    return times


def _full(key, limit, window):
    with _lock:
        return len(_count(key, window)) >= limit


def _add(key, window):
    with _lock:
        _count(key, window).append(time.monotonic())


# Text is three to five times smaller compressed, so it arrives sooner. Pictures and videos are compressed already.
PUBLIC_TEXT = ("text/css", "text/javascript", "application/javascript", "text/plain", "image/svg+xml", "application/xml", "text/xml", "application/wasm", "application/manifest+json", "font/ttf", "font/otf")
PAGES_AND_DATA = ("text/html", "application/json", "application/problem+json", "application/geo+json", "text/csv")


def squeezable(kind, size, get_header, sent_header):
    """May this answer be compressed? Pages and data for someone who is signed in are left alone: compressing a
    secret together with text a visitor chose can give the secret away (the BREACH attack)."""
    if "gzip" not in (get_header("Accept-Encoding") or "").lower() or not 1024 <= size <= 40_000_000:
        return False
    if sent_header("Content-Encoding") or sent_header("Content-Range") or "no-transform" in (sent_header("Cache-Control") or ""):
        return False
    kind = (kind or "").split(";")[0].strip().lower()
    signed_in = get_header("Cookie") or get_header("Authorization") or sent_header("Set-Cookie")
    return kind in PUBLIC_TEXT or (kind in PAGES_AND_DATA and not signed_in)


def _too_many(who, hop, path, method, per_minute, login_limit, login_window):
    """True when this request should wait."""
    if path.lower().endswith(FILES):
        return False
    if _full(("all", who), per_minute, 60):
        return True
    _add(("all", who), 60)
    if method == "POST" and any(w in path.lower() for w in LOGIN_WORDS):
        # The second limit still holds when someone makes up a new address for every guess.
        return _full(("login", who), login_limit, login_window) or _full(("logins", hop), login_limit * 50, login_window)
    return False


def _failed_login(who, hop, path, method, status, went_to, is_page, login_window):
    """Only failed logins count, so people who share an address don't lock each other out."""
    if method != "POST" or not any(w in path.lower() for w in LOGIN_WORDS):
        return
    back = 300 <= status < 400 and any(w in (went_to or "").lower() for w in ("login", "signin", "sign-in", "error"))
    if status in (400, 401, 403, 422) or back or (status == 200 and is_page):
        _add(("login", who), login_window)
        _add(("logins", hop), login_window)


async def _squeeze(request, response):
    size = int(response.headers.get("content-length") or 0)
    if request.method == "HEAD" or response.status_code != 200 or not squeezable(response.headers.get("content-type"), size, request.headers.get, response.headers.get):
        return
    parts = [part async for part in response.body_iterator]
    small = await run_in_threadpool(gzip.compress, b"".join(p.encode() if isinstance(p, str) else p for p in parts), 5)

    async def send():
        yield small

    response.body_iterator = send()
    response.headers["content-length"] = str(len(small))
    response.headers["content-encoding"] = "gzip"
    response.headers.add_vary_header("Accept-Encoding")
    etag = response.headers.get("etag", "")
    if etag and not etag.startswith("W/"):
        response.headers["etag"] = "W/" + etag
    if "accept-ranges" in response.headers:
        del response.headers["accept-ranges"]


def harden(app, per_minute=600, login_limit=10, login_window=900, compress=__COMPRESS__):
    @app.middleware("http")
    async def _helperbot(request, call_next):
        path, method = request.url.path, request.method
        who, hop = visitor(request.client.host if request.client else "", request.headers.get)
        if _too_many(who, hop, path, method, per_minute, login_limit, login_window):
            response = JSONResponse({"detail": "Too many requests. Please wait a little."}, status_code=429, headers={"Retry-After": "60"})
        else:
            response = await call_next(request)
            kind = response.headers.get("content-type", "")
            _failed_login(who, hop, path, method, response.status_code, response.headers.get("location"), kind.startswith("text/html"), login_window)
            if compress:
                await _squeeze(request, response)
        for name, value in HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    return app
"##;

pub const DJANGO_HELPER: &str = r#""""Added by Helper Bot. Django's own security settings, switched on.

At the very end of your settings file, add:

    from .helperbot_security_settings import harden
    harden(globals())

A setting you have already chosen is kept. Undo: delete this file and those two lines.
"""
import django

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


def harden(settings, compress=__COMPRESS__):
    # Text is three to five times smaller compressed. Django does it itself, and since 4.2 without the risk
    # of giving away a secret on the page (the BREACH attack).
    chain, squeeze = settings.get("MIDDLEWARE"), "django.middleware.gzip.GZipMiddleware"
    if compress and chain is not None and squeeze not in chain and django.VERSION >= (4, 2):
        settings["MIDDLEWARE"] = [squeeze, *chain]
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
      { key: 'Permissions-Policy', value: '__PERMISSIONS__' },
      { key: 'Strict-Transport-Security', value: 'max-age=31536000' },
    ],
  },
];
"#;

/// For servers built straight on Python's http.server.
pub const PYSERVER_HELPER: &str = r##""""Added by Helper Bot. Security headers and request limits for a server built on Python's http.server. Needs no packages.

Switch it on by putting two lines above your handler class:

    from helperbot_security import harden

    @harden
    class YourHandler(BaseHTTPRequestHandler):

What it does: sends the headers browsers need to protect your visitors, makes someone who keeps
failing to log in wait, turns away an address that sends far more requests than a person would, and
sends text compressed so it arrives sooner (switch that off with compress=False).
Limits are counted inside each process. Undo: delete this file and the lines that use it.
"""
import gzip
import ipaddress
import threading
import time
from collections import deque

HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "__PERMISSIONS__",
    "Content-Security-Policy": "frame-ancestors 'self'; base-uri 'self'; object-src 'none'",
}

LOGIN_WORDS = ("login", "signin", "sign-in", "signup", "register", "reset", "token", "auth", "password")
FILES = (".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".mp4", ".webm")
_seen = {}
_lock = threading.Lock()


def visitor(peer, get_header):
    """Who is asking, and the proxy that says so.

    Behind a host such as Render or Heroku every request arrives from the host's own private address.
    Counting by that address would treat all visitors as one person, so the address the host wrote
    down is used instead. A request straight from the internet can't claim to be someone else.
    """
    try:
        private = ipaddress.ip_address(peer).is_private
    except ValueError:
        private = True
    if not private:
        return _group(peer), peer
    hops = [h.strip() for h in (get_header("X-Forwarded-For") or "").split(",") if h.strip()]
    who = get_header("CF-Connecting-IP") or get_header("X-Real-IP") or (hops[0] if hops else peer)
    return _group(who.strip()), hops[-1] if hops else peer


def _group(address):
    """One home has a whole block of IPv6 addresses, so count the block."""
    try:
        ip = ipaddress.ip_address(address)
        return str(ipaddress.ip_network((address, 64), strict=False)) if ip.version == 6 else address
    except ValueError:
        return address[:60]


def _count(key, window):
    now = time.monotonic()
    times = _seen.get(key)
    if times is None:
        if len(_seen) > 20000:
            for old in list(_seen)[:5000]:
                del _seen[old]
        times = _seen[key] = deque()
    while times and now - times[0] > window:
        times.popleft()
    return times


def _full(key, limit, window):
    with _lock:
        return len(_count(key, window)) >= limit


def _add(key, window):
    with _lock:
        _count(key, window).append(time.monotonic())


# Text is three to five times smaller compressed, so it arrives sooner. Pictures and videos are compressed already.
PUBLIC_TEXT = ("text/css", "text/javascript", "application/javascript", "text/plain", "image/svg+xml", "application/xml", "text/xml", "application/wasm", "application/manifest+json", "font/ttf", "font/otf")
PAGES_AND_DATA = ("text/html", "application/json", "application/problem+json", "application/geo+json", "text/csv")


def squeezable(kind, size, get_header, sent_header):
    """May this answer be compressed? Pages and data for someone who is signed in are left alone: compressing a
    secret together with text a visitor chose can give the secret away (the BREACH attack)."""
    if "gzip" not in (get_header("Accept-Encoding") or "").lower() or not 1024 <= size <= 40_000_000:
        return False
    if sent_header("Content-Encoding") or sent_header("Content-Range") or "no-transform" in (sent_header("Cache-Control") or ""):
        return False
    kind = (kind or "").split(";")[0].strip().lower()
    signed_in = get_header("Cookie") or get_header("Authorization") or sent_header("Set-Cookie")
    return kind in PUBLIC_TEXT or (kind in PAGES_AND_DATA and not signed_in)


def _too_many(who, hop, path, method, per_minute, login_limit, login_window):
    """True when this request should wait."""
    if path.lower().endswith(FILES):
        return False
    if _full(("all", who), per_minute, 60):
        return True
    _add(("all", who), 60)
    if method == "POST" and any(w in path.lower() for w in LOGIN_WORDS):
        # The second limit still holds when someone makes up a new address for every guess.
        return _full(("login", who), login_limit, login_window) or _full(("logins", hop), login_limit * 50, login_window)
    return False


def _failed_login(who, hop, path, method, status, went_to, is_page, login_window):
    """Only failed logins count, so people who share an address don't lock each other out."""
    if method != "POST" or not any(w in path.lower() for w in LOGIN_WORDS):
        return
    back = 300 <= status < 400 and any(w in (went_to or "").lower() for w in ("login", "signin", "sign-in", "error"))
    if status in (400, 401, 403, 422) or back or (status == 200 and is_page):
        _add(("login", who), login_window)
        _add(("logins", hop), login_window)


class _Out:
    """Stands in for the connection. Holds one answer back until it is complete, then sends it compressed."""

    def __init__(self, handler, wire):
        self.handler, self.wire, self.want, self.parts, self.have = handler, wire, None, [], 0

    def write(self, data):
        if self.want is None:
            return self.wire.write(data)
        self.parts.append(bytes(data))
        self.have += len(data)
        if self.have >= self.want:
            self.release()
        return len(data)

    def release(self):
        """Send what was held back: compressed if it is all there, otherwise exactly as it came."""
        if self.want is None:
            return
        body, whole, self.parts = b"".join(self.parts), self.have == self.want, []
        want, self.want, self.have = self.want, None, 0
        if whole:
            body = gzip.compress(body, 5)
            self.handler._helperbot_put("Content-Encoding", "gzip")
            self.handler._helperbot_put("Vary", "Accept-Encoding")
        self.handler._helperbot_put("Content-Length", str(len(body) if whole else want))
        self.handler._helperbot_go()
        self.wire.write(body)

    def flush(self):
        if self.want is None:
            self.wire.flush()

    def __getattr__(self, name):
        return getattr(self.wire, name)


def harden(handler, per_minute=600, writes_per_minute=60, busy_limit=6, busy_each=2, login_limit=10, login_window=900, timeout=20, compress=__COMPRESS__):
    """busy_limit: how many POST requests may be worked on at once; busy_each: how many of those for one visitor."""
    room, working = threading.BoundedSemaphore(busy_limit), {}
    handler.timeout = timeout  # hang up on a request that starts and then goes quiet
    handler.sys_version = ""   # don't tell visitors which Python this is
    end_headers, send_header, send_response = handler.end_headers, handler.send_header, handler.send_response

    def note_status(self, code, message=None):
        self._helperbot_sent, self._helperbot_status = {}, int(code)
        send_response(self, code, message)

    def note_header(self, name, value):
        self.__dict__.setdefault("_helperbot_sent", {})[name.lower()] = str(value)
        send_header(self, name, value)

    def add_headers(self):
        sent = self.__dict__.setdefault("_helperbot_sent", {})
        for name, value in HEADERS.items():
            if name.lower() not in sent:
                send_header(self, name, value)
        size, held = sent.get("content-length", ""), getattr(self, "_headers_buffer", [])
        line = f"Content-Length: {size}\r\n".encode("latin-1", "replace")
        if compress and isinstance(self.wfile, _Out) and self.command == "GET" and getattr(self, "_helperbot_status", 0) == 200 and size.isdigit() \
                and squeezable(sent.get("content-type"), int(size), self.headers.get, lambda name: sent.get(name.lower())) and held.count(line) == 1:
            held.remove(line)
            self.wfile.want = int(size)  # the headers go out with the body, once its new size is known
            return
        end_headers(self)

    def refuse(self, code):
        body = b'{"error": "Too many requests. Please wait a little."}'
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Retry-After", "5" if code == 503 else "60")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def guard(work, method):
        def run(self):
            who, hop = visitor(self.client_address[0], self.headers.get)
            path = self.path.split("?")[0]
            if _too_many(who, hop, path, method, per_minute, login_limit, login_window):
                return refuse(self, 429)
            if method == "GET" or method == "HEAD":
                wire, self.wfile = self.wfile, _Out(self, self.wfile)
                try:
                    return work(self)
                finally:
                    self.wfile.release()
                    self.wfile = wire
            if _full(("write", who), writes_per_minute, 60):
                return refuse(self, 429)
            _add(("write", who), 60)
            # Heavy work is what takes a small server down, so only so much of it happens at once.
            with _lock:
                mine = working.get(who, 0)
                if mine < busy_each:
                    working[who] = mine + 1
            if mine >= busy_each:
                return refuse(self, 429)
            got = room.acquire(timeout=2)
            try:
                return work(self) if got else refuse(self, 503)
            finally:
                if got:
                    room.release()
                with _lock:
                    working[who] -= 1
                    if not working[who]:
                        del working[who]
                _failed_login(who, hop, path, method, getattr(self, "_helperbot_status", 200), "", False, login_window)
        run.__name__ = work.__name__
        run.__doc__ = work.__doc__
        return run

    handler.send_response, handler.send_header, handler.end_headers = note_status, note_header, add_headers
    handler._helperbot_put, handler._helperbot_go = send_header, end_headers
    for name in [n for n in dir(handler) if n.startswith("do_") and n != "do_OPTIONS"]:
        setattr(handler, name, guard(getattr(handler, name), name[3:]))
    return handler
"##;
