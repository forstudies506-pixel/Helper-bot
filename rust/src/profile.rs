//! Project archetype detection and the tailored blue-team measures for each kind.
//!
//! Helper Bot recognises what a repo *is* (an e-commerce app, an API, a static site, ...)
//! from signals it already collects — dependencies, frameworks, entry points, keywords —
//! and then layers measures specific to that archetype on top of the baseline hardening.
//! Detection is best-effort and shown to the user to confirm or override; it never guesses
//! silently about anything that would change existing code.
use crate::model::{finding, Finding};
use crate::scan;
use crate::threats::EntryPoint;
use crate::util::rx;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub enum Archetype {
    Ecommerce,
    SaasApi,
    AuthApp,
    FileUpload,
    StaticSite,
    InternalAdmin,
    Cms,
    Generic,
}

use Archetype::*;

pub const ALL: [Archetype; 7] = [Ecommerce, SaasApi, AuthApp, FileUpload, StaticSite, InternalAdmin, Cms];

impl Archetype {
    pub fn slug(self) -> &'static str {
        match self {
            Ecommerce => "ecommerce",
            SaasApi => "saas-api",
            AuthApp => "auth-app",
            FileUpload => "file-upload",
            StaticSite => "static-site",
            InternalAdmin => "internal-admin",
            Cms => "cms",
            Generic => "generic",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Ecommerce => "E-commerce / payments",
            SaasApi => "SaaS / API backend",
            AuthApp => "Auth / login-heavy app",
            FileUpload => "File-upload / media",
            StaticSite => "Static / marketing site",
            InternalAdmin => "Internal / admin tool",
            Cms => "CMS / blog",
            Generic => "General web project",
        }
    }
    pub fn from_slug(s: &str) -> Option<Archetype> {
        let s = s.trim().to_lowercase();
        ALL.into_iter().chain([Generic]).find(|a| a.slug() == s)
    }
    /// One line on what extra guarding this archetype pulls in.
    pub fn summary(self) -> &'static str {
        match self {
            Ecommerce => "Payments and checkout: protect the money path, the webhooks and the customer data.",
            SaasApi => "An API others call: lock every endpoint to an authenticated, rate-limited, validated caller.",
            AuthApp => "Accounts and sessions: harden login, password storage and the session cookie.",
            FileUpload => "User uploads: treat every file as hostile — type, size, name and where it lands.",
            StaticSite => "A static site: small attack surface, so spend it on headers, CSP and third-party integrity.",
            InternalAdmin => "Internal tool: keep it off the public internet and behind strong auth.",
            Cms => "A CMS/blog: harden the admin, keep plugins and dependencies current, and throttle abuse.",
            Generic => "No single archetype stood out; the baseline hardening applies.",
        }
    }
}

// ---------------- detection ----------------

#[derive(Clone, Serialize)]
pub struct Candidate {
    pub archetype: String,
    pub label: String,
    pub score: u32,
    pub signals: Vec<String>,
}

#[derive(Clone, Serialize)]
pub struct Detection {
    pub chosen: String,       // slug of the top archetype (or "generic")
    pub label: String,        // label of the top
    pub confident: bool,      // true when the top clearly won; false => ask the user
    pub ranked: Vec<Candidate>,
}

impl Detection {
    pub fn archetype(&self) -> Archetype {
        Archetype::from_slug(&self.chosen).unwrap_or(Generic)
    }
}

struct Sig {
    // a literal substring (already lowercase) to look for in the combined source text
    needle: &'static str,
    weight: u32,
    note: &'static str,
}
const fn s(needle: &'static str, weight: u32, note: &'static str) -> Sig {
    Sig { needle, weight, note }
}

/// Keyword signals per archetype. Dependency names are the strongest single signals, so
/// they carry the most weight; generic keywords are capped by only counting once each.
const SIG_ECOMMERCE: &[Sig] = &[
    s("stripe", 3, "uses Stripe"),
    s("braintree", 3, "uses Braintree"),
    s("paypal", 3, "uses PayPal"),
    s("razorpay", 3, "uses Razorpay"),
    s("squareup", 3, "uses Square"),
    s("checkout", 1, "has a checkout flow"),
    s("add to cart", 1, "has a cart"),
    s("addtocart", 1, "has a cart"),
    s("payment", 1, "handles payments"),
    s("webhook", 1, "receives webhooks"),
];
const SIG_SAAS: &[Sig] = &[
    s("graphql", 3, "exposes a GraphQL API"),
    s("apollo-server", 3, "Apollo GraphQL server"),
    s("@nestjs", 3, "NestJS API"),
    s("fastapi", 3, "FastAPI service"),
    s("swagger", 2, "documents an API (Swagger/OpenAPI)"),
    s("openapi", 2, "documents an API (OpenAPI)"),
    s("x-api-key", 2, "uses API keys"),
    s("apikey", 1, "uses API keys"),
    s("rest api", 1, "a REST API"),
];
const SIG_AUTH: &[Sig] = &[
    s("passport", 3, "Passport auth"),
    s("next-auth", 3, "NextAuth"),
    s("bcrypt", 3, "hashes passwords (bcrypt)"),
    s("argon2", 3, "hashes passwords (argon2)"),
    s("jsonwebtoken", 2, "issues JWTs"),
    s("express-session", 2, "uses sessions"),
    s("flask_login", 3, "Flask-Login"),
    s("flask_jwt", 2, "Flask-JWT"),
    s("django.contrib.auth", 3, "Django auth"),
    s("login", 1, "has a login"),
    s("signup", 1, "has signup"),
];
const SIG_UPLOAD: &[Sig] = &[
    s("multer", 3, "accepts uploads (multer)"),
    s("formidable", 3, "accepts uploads (formidable)"),
    s("busboy", 3, "accepts uploads (busboy)"),
    s("request.files", 3, "accepts uploads (Flask)"),
    s("move_uploaded_file", 3, "accepts uploads (PHP)"),
    s("multipart/form-data", 1, "multipart forms"),
    s("putobject", 1, "writes to object storage"),
    s("filefield", 2, "a file field (Django)"),
];
const SIG_STATIC: &[Sig] = &[
    s("gatsby", 3, "Gatsby static site"),
    s("jekyll", 3, "Jekyll static site"),
    s("eleventy", 3, "Eleventy static site"),
    s("@11ty", 3, "Eleventy static site"),
    s("hugo", 2, "Hugo static site"),
    s("astro", 2, "Astro site"),
    s("hexo", 2, "Hexo static site"),
    s("vitepress", 2, "VitePress site"),
];
const SIG_ADMIN: &[Sig] = &[
    s("intranet", 3, "an intranet tool"),
    s("express-basic-auth", 3, "basic-auth gated"),
    s("basic-auth", 2, "basic-auth gated"),
    s("requireadmin", 2, "admin-only routes"),
    s("admin dashboard", 2, "an admin dashboard"),
    s("allowed_ips", 2, "IP allow-list"),
    s("ip_allowlist", 2, "IP allow-list"),
    s("internal tool", 2, "an internal tool"),
];
const SIG_CMS: &[Sig] = &[
    s("strapi", 3, "Strapi CMS"),
    s("@sanity", 3, "Sanity CMS"),
    s("contentful", 3, "Contentful CMS"),
    s("keystonejs", 3, "KeystoneJS CMS"),
    s("@payloadcms", 3, "Payload CMS"),
    s("ghost", 2, "Ghost CMS"),
    s("wordpress", 3, "WordPress"),
    s("wp-content", 3, "WordPress"),
    s("netlify-cms", 2, "Netlify CMS"),
    s("decap-cms", 2, "Decap CMS"),
];
fn signals(a: Archetype) -> &'static [Sig] {
    match a {
        Ecommerce => SIG_ECOMMERCE,
        SaasApi => SIG_SAAS,
        AuthApp => SIG_AUTH,
        FileUpload => SIG_UPLOAD,
        StaticSite => SIG_STATIC,
        InternalAdmin => SIG_ADMIN,
        Cms => SIG_CMS,
        Generic => &[],
    }
}

/// Build a bounded, lowercased haystack from the project's text files plus its dependency
/// names, so a `contains` scan stays cheap on large repos.
fn haystack(texts: &HashMap<String, String>, deps: &HashSet<String>) -> String {
    const CAP: usize = 4 * 1024 * 1024;
    let mut buf = String::with_capacity(64 * 1024);
    for d in deps {
        buf.push_str(&d.to_lowercase());
        buf.push(' ');
    }
    let mut rels: Vec<&String> = texts.keys().collect();
    rels.sort();
    for rel in rels {
        buf.push_str(&rel.to_lowercase());
        buf.push('\n');
        if buf.len() < CAP {
            // cap each file's contribution so one huge file can't crowd out the rest
            let t = &texts[rel];
            let take = t.len().min(64 * 1024);
            buf.push_str(&t[..t.char_indices().take_while(|(i, _)| *i < take).last().map(|(i, c)| i + c.len_utf8()).unwrap_or(0)].to_lowercase());
            buf.push('\n');
        }
        if buf.len() >= CAP {
            break;
        }
    }
    buf
}

pub fn detect(texts: &HashMap<String, String>, app: &crate::harden::App, deps: &HashSet<String>, eps: &[EntryPoint]) -> Detection {
    let hay = haystack(texts, deps);
    let has_html = texts.keys().any(|k| {
        let e = crate::util::extension(k);
        e == ".html" || e == ".htm"
    });

    let api_eps = eps.iter().filter(|e| e.path.starts_with("/api") || e.file.starts_with("api/")).count();
    let write_eps = eps.iter().filter(|e| ["POST", "PUT", "PATCH", "DELETE"].contains(&e.method.as_str())).count();
    let admin_eps = eps.iter().filter(|e| e.path.to_lowercase().contains("admin")).count();

    let mut ranked: Vec<Candidate> = Vec::new();
    for a in ALL {
        let mut score = 0u32;
        let mut notes: Vec<String> = Vec::new();
        for sig in signals(a) {
            if hay.contains(sig.needle) {
                score += sig.weight;
                if !notes.iter().any(|n| n == sig.note) {
                    notes.push(sig.note.to_string());
                }
            }
        }
        // structural signals
        match a {
            SaasApi => {
                if api_eps >= 2 {
                    score += 3;
                    notes.push(format!("{api_eps} API endpoints"));
                } else if api_eps == 1 {
                    score += 1;
                }
            }
            StaticSite => {
                if !app.server && eps.is_empty() && has_html {
                    score += 5;
                    notes.push("no server code, just pages".to_string());
                } else if app.server {
                    // a real server is evidence against "static"
                    score = score.saturating_sub(2);
                }
            }
            InternalAdmin => {
                if admin_eps >= 1 {
                    score += 2;
                    notes.push(format!("{admin_eps} admin route(s)"));
                }
            }
            AuthApp => {
                if write_eps >= 1 && hay.contains("password") {
                    score += 1;
                }
            }
            _ => {}
        }
        if score > 0 {
            ranked.push(Candidate { archetype: a.slug().to_string(), label: a.label().to_string(), score, signals: notes });
        }
    }
    ranked.sort_by(|x, y| y.score.cmp(&x.score));

    let (chosen, label, confident) = match ranked.first() {
        Some(top) => {
            let second = ranked.get(1).map(|c| c.score).unwrap_or(0);
            // confident when the leader is strong and clearly ahead of the runner-up
            let confident = top.score >= 3 && top.score >= second + 2;
            (top.archetype.clone(), top.label.clone(), confident)
        }
        None => (Generic.slug().to_string(), Generic.label().to_string(), false),
    };
    Detection { chosen, label, confident, ranked }
}

/// Convenience for the web two-phase flow: read a cloned repo from disk and detect.
pub fn detect_path(root: &str) -> Detection {
    let files = scan::iter_files(root);
    let texts: HashMap<String, String> = files.iter().map(|f| (f.clone(), scan::read_text(root, f))).collect();
    let app = crate::harden::detect_app(&texts);
    let deps = crate::harden::project_deps(root);
    let eps = crate::threats::find_entry_points(&files, &texts);
    detect(&texts, &app, &deps, &eps)
}

// ---------------- tailored measures (the blue-team checklist) ----------------

#[derive(Clone, Copy, Serialize)]
pub enum Kind {
    Added, // a file this run adds (or can add) covers it
    Code,  // needs a change in your code
    Infra, // outside the code: host, CDN, WAF, DNS
    Check, // a setting or practice to verify
}
impl Kind {
    fn tag(self) -> &'static str {
        match self {
            Kind::Added => "added",
            Kind::Code => "code",
            Kind::Infra => "infra",
            Kind::Check => "check",
        }
    }
}

#[derive(Clone, Serialize)]
pub struct Measure {
    pub title: String,
    pub detail: String,
    pub kind: String,
}
fn m(title: &str, kind: Kind, detail: &str) -> Measure {
    Measure { title: title.to_string(), kind: kind.tag().to_string(), detail: detail.to_string() }
}

pub fn measures(a: Archetype) -> Vec<Measure> {
    match a {
        Ecommerce => vec![
            m("Verify payment webhooks", Kind::Code, "Check the provider's signature on every webhook (e.g. stripe.webhooks.constructEvent) before trusting it — otherwise anyone can POST a fake 'payment succeeded'."),
            m("Never log card data", Kind::Code, "Keep PANs, CVVs and full card objects out of logs and error reports; log an order id, not the payment details."),
            m("Force HTTPS everywhere", Kind::Infra, "Serve the whole site over TLS and send HSTS, so checkout and session cookies can't be read in transit."),
            m("Rate-limit checkout & coupons", Kind::Added, "Throttle checkout, coupon and gift-card endpoints to blunt card-testing and coupon-brute-forcing (the added rate-limit files cover this once switched on)."),
            m("Idempotency on payment calls", Kind::Code, "Use idempotency keys so a retried request can't double-charge or double-ship."),
            m("Bot protection on the money path", Kind::Infra, "Put a CDN/WAF or CAPTCHA in front of login, checkout and account creation to stop automated abuse."),
            m("Keep secrets server-side", Kind::Check, "Only the publishable key belongs in the browser; the secret key stays on the server in an env var."),
        ],
        SaasApi => vec![
            m("Auth on every endpoint", Kind::Code, "Require an authenticated principal on every route that reads or writes data; default-deny, not default-allow."),
            m("Authorize, don't just authenticate", Kind::Code, "Check the caller owns the object (no IDOR): scope every query to the caller's tenant/user id."),
            m("Pin the JWT algorithm", Kind::Code, "Verify tokens with an explicit algorithm allow-list (e.g. HS256/RS256) so 'alg: none' and key-confusion attacks fail."),
            m("Per-key / per-IP rate limits", Kind::Added, "Rate-limit by API key and by IP (the added rate-limit + DoS files cover this) so one caller can't exhaust the service."),
            m("Validate and bound input", Kind::Code, "Validate request bodies against a schema and cap sizes; reject unknown fields."),
            m("Lock CORS to known origins", Kind::Code, "Set an explicit origin allow-list rather than reflecting the request origin or using '*'."),
            m("Audit log sensitive actions", Kind::Code, "Record who did what and when for auth, permission and data-export events."),
        ],
        AuthApp => vec![
            m("Hash passwords properly", Kind::Code, "Store passwords with bcrypt or argon2 (never plain, MD5 or SHA-1); use a per-user salt (the library handles it)."),
            m("Lock down the session cookie", Kind::Code, "Set HttpOnly, Secure and SameSite on session cookies so they can't be stolen by script or sent cross-site."),
            m("Throttle & lock out login", Kind::Added, "Rate-limit and lock repeated failed logins (the added login rate-limit covers this) to stop password guessing."),
            m("CSRF protection on state changes", Kind::Code, "Protect form POSTs/cookie-authenticated writes with CSRF tokens or SameSite=strict."),
            m("Safe password reset", Kind::Code, "Use single-use, expiring reset tokens; don't reveal whether an email exists."),
            m("Offer MFA", Kind::Code, "Support a second factor (TOTP or WebAuthn) for accounts, at least for admins."),
            m("Invalidate sessions on logout & change", Kind::Check, "Rotate the session on login and destroy it on logout and password change."),
        ],
        FileUpload => vec![
            m("Allow-list type and cap size", Kind::Code, "Accept only expected content types and set a max size; reject everything else before writing to disk."),
            m("Rename on save", Kind::Code, "Store uploads under random server-generated names, never the user's filename, to stop path traversal and overwrites."),
            m("Store outside the web root", Kind::Code, "Keep uploads off the executable path (a private bucket or a non-served folder) so an uploaded script can't be run."),
            m("Scan uploads for malware", Kind::Infra, "Run uploaded files through an AV/malware scan before they're served or processed."),
            m("Serve with safe headers", Kind::Code, "Serve downloads with Content-Disposition: attachment and a fixed Content-Type so browsers don't execute them."),
            m("Rate-limit the upload route", Kind::Added, "Throttle uploads (the added rate-limit covers this) so the endpoint can't be used to fill the disk."),
        ],
        StaticSite => vec![
            m("Add a Content-Security-Policy", Kind::Added, "Ship a CSP that limits where scripts, styles and connections can come from (the added headers file / vercel.json example covers this)."),
            m("Security headers at the edge", Kind::Added, "Send X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy and Permissions-Policy from your host."),
            m("Subresource Integrity on third-party scripts", Kind::Code, "Add integrity + crossorigin to any <script>/<link> loaded from a CDN, so a hacked CDN can't inject code."),
            m("HTTPS + HSTS", Kind::Infra, "Serve over TLS and enable HSTS at the host (most static hosts do this with one toggle)."),
            m("No secrets in the bundle", Kind::Check, "Anything shipped to the browser is public — keep API keys and tokens out of the built JS."),
            m("DDoS absorption at the CDN", Kind::Infra, "A static host/CDN (Netlify, Cloudflare Pages, Vercel) already absorbs most volumetric floods; keep it in front."),
        ],
        InternalAdmin => vec![
            m("Don't expose it publicly", Kind::Infra, "Keep the tool on a VPN or private network, or behind an IP allow-list — not open to the whole internet."),
            m("Strong auth, ideally SSO + MFA", Kind::Code, "Require real accounts with MFA (or SSO); never a shared password or a 'hidden' URL as the only gate."),
            m("Least-privilege roles", Kind::Code, "Give each user only the actions they need; separate read from destructive admin actions."),
            m("Lock down admin routes", Kind::Code, "Every /admin route checks an admin role server-side, not just a hidden link in the UI."),
            m("No debug endpoints in production", Kind::Check, "Turn off debug consoles, DB admins and verbose errors on anything reachable off your machine."),
            m("Audit every admin action", Kind::Code, "Log who changed what, so a compromised account leaves a trail."),
        ],
        Cms => vec![
            m("Harden the admin login", Kind::Added, "Rate-limit and, ideally, MFA the CMS admin; the added login rate-limit and firewall files help throttle brute force."),
            m("Keep core, plugins & themes updated", Kind::Infra, "Most CMS breaches are known holes in out-of-date plugins; the added dependency-audit CI flags vulnerable packages."),
            m("Remove unused plugins & default accounts", Kind::Check, "Every extra plugin and leftover demo account is attack surface — delete what you don't use."),
            m("Lock down file writes & uploads", Kind::Code, "Restrict where the CMS can write, and allow-list upload types, so it can't be turned into a web shell."),
            m("Throttle comments & forms", Kind::Added, "Rate-limit comment and contact forms (the added rate-limit covers this) to cut spam and abuse."),
            m("Security headers + CSP", Kind::Added, "Send CSP and the standard security headers (the added nginx/headers files cover this)."),
        ],
        Generic => vec![
            m("Baseline hardening applies", Kind::Added, "No single archetype stood out, so the standard added files (headers, rate limiting, firewall, DoS, dependency CI) are your starting point."),
        ],
    }
}

/// Render the tailored checklist as a standalone markdown file added to the output.
pub fn measures_markdown(a: Archetype) -> String {
    let mut l: Vec<String> = Vec::new();
    l.push(format!("# Blue-team measures for a {} project", a.label().to_lowercase()));
    l.push(String::new());
    l.push(a.summary().to_string());
    l.push(String::new());
    l.push("Each item is tagged by who acts on it:".to_string());
    l.push(String::new());
    l.push("- **added** — a file this run added covers it (switch it on; see the report).".to_string());
    l.push("- **code** — a change you make in your own code (Helper Bot never edits your code).".to_string());
    l.push("- **infra** — outside the code: your host, CDN, WAF or DNS.".to_string());
    l.push("- **check** — a setting or practice to confirm.".to_string());
    l.push(String::new());
    l.push("| | Measure | What to do |".to_string());
    l.push("| --- | --- | --- |".to_string());
    for me in measures(a) {
        l.push(format!("| `{}` | **{}** | {} |", me.kind, me.title, me.detail));
    }
    l.push(String::new());
    l.push("This checklist is tailored to what Helper Bot detected this project to be. If that's wrong, re-run and choose the right type — the measures change with it.".to_string());
    l.join("\n") + "\n"
}

// ---------------- archetype-specific findings ----------------

/// Extra checks that only make sense once we know the archetype. They become ordinary
/// findings, so they affect the score and show up in the report's "code change" section.
pub fn extra_findings(a: Archetype, texts: &HashMap<String, String>, eps: &[EntryPoint]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut rels: Vec<&String> = texts.keys().collect();
    rels.sort();

    match a {
        Ecommerce => {
            // A webhook route that never verifies the provider signature.
            let webhook_route = rx(r#"(?i)['"`][^'"`]*webhook[^'"`]*['"`]"#);
            let verifies = rx(r#"(?i)constructEvent|verifyHeader|verify_signature|checkWebhookSignature|Webhook\.constructEvent|stripe-signature"#);
            for rel in &rels {
                let text = &texts[*rel];
                let low = text.to_lowercase();
                if (low.contains("stripe") || low.contains("webhook"))
                    && webhook_route.is_match(text).unwrap_or(false)
                    && !verifies.is_match(text).unwrap_or(false)
                {
                    let line = text.lines().position(|l| l.to_lowercase().contains("webhook")).map(|i| i + 1).unwrap_or(1);
                    out.push(finding("ECOM-WEBHOOK-UNVERIFIED", "high", "CWE-345", "",
                        "Payment webhook handled without verifying the provider's signature",
                        "Anyone who knows the URL can POST a fake 'payment succeeded' and get goods for free. The signature is the only thing that proves the event really came from the payment provider.",
                        "Verify the signature before trusting the body — e.g. `stripe.webhooks.constructEvent(rawBody, sig, endpointSecret)` — and reject anything that fails.",
                        rel, line, "", None, "report", "profile"));
                    break; // one is enough to make the point
                }
            }
        }
        AuthApp => {
            // Session/cookie set without the protective flags.
            let sets_cookie = rx(r#"(?i)res\.cookie\(|set_cookie|session\(\{|cookie\s*:\s*\{"#);
            let flagged = rx(r#"(?i)httponly|samesite|secure\s*:\s*true"#);
            for rel in &rels {
                let text = &texts[*rel];
                if sets_cookie.is_match(text).unwrap_or(false) && !flagged.is_match(text).unwrap_or(false) {
                    let line = text.lines().position(|l| rx(r#"(?i)cookie|session"#).is_match(l).unwrap_or(false)).map(|i| i + 1).unwrap_or(1);
                    out.push(finding("AUTH-COOKIE-FLAGS", "medium", "CWE-1004", "",
                        "Session cookie set without HttpOnly / Secure / SameSite",
                        "Without these flags a session cookie can be read by injected JavaScript, sent over plain HTTP, or replayed from another site — any of which hands over the logged-in session.",
                        "Set the cookie with `{ httpOnly: true, secure: true, sameSite: 'lax' }` (or your framework's equivalent).",
                        rel, line, "", None, "report", "profile"));
                    break;
                }
            }
        }
        SaasApi => {
            // Mutating /api endpoints with no login check.
            let mut n = 0;
            for ep in eps {
                if n >= 3 {
                    break;
                }
                let is_api = ep.path.starts_with("/api") || ep.file.starts_with("api/");
                if is_api && !ep.auth && ["POST", "PUT", "PATCH", "DELETE", "ANY", "ALL"].contains(&ep.method.as_str()) {
                    out.push(finding("SAAS-UNAUTH-WRITE", "high", "CWE-306", "",
                        &format!("API endpoint {} {} changes data with no authentication check", ep.method, ep.path),
                        "A write endpoint anyone can call lets attackers create, change or delete data without an account. APIs should default-deny: every route proves who the caller is first.",
                        "Require an authenticated principal (middleware or a dependency) and check they're allowed to touch this object before acting.",
                        &ep.file, ep.line, "", None, "report", "profile"));
                    n += 1;
                }
            }
        }
        InternalAdmin | Cms => {
            // Admin routes reachable without a login check.
            let mut n = 0;
            for ep in eps {
                if n >= 2 {
                    break;
                }
                if ep.path.to_lowercase().contains("admin") && !ep.auth {
                    out.push(finding("ADMIN-PUBLIC", "high", "CWE-306", "",
                        &format!("Admin route {} is reachable with no authentication check", ep.path),
                        "An admin route that doesn't verify an admin on the server is open to anyone who guesses the URL — a hidden link in the UI is not access control.",
                        "Gate every admin route with a server-side check that the caller is an authenticated admin; keep the tool off the public internet where you can.",
                        &ep.file, ep.line, "", None, "report", "profile"));
                    n += 1;
                }
            }
        }
        _ => {}
    }
    out
}
