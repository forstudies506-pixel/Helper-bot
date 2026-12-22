//! Project archetype detection and the tailored blue-team measures for each kind.
//!
//! Helper Bot recognises what a repo *is* (an e-commerce app, an API, a static site, ...)
//! from what it is built from — dependencies, frameworks, entry points, hosting files —
//! and then layers measures specific to that archetype on top of the baseline hardening.
//! Detection is best-effort and shown to the user to confirm or override; it never guesses
//! silently about anything that would change existing code.
use crate::model::{finding, Finding};
use crate::threats::EntryPoint;
use crate::util::rx;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub enum Archetype {
    Ecommerce,
    SaasApi,
    AuthApp,
    FileUpload,
    StaticSite,
    InternalAdmin,
    Cms,
    WebApp,
    DataMl,
    CommandLine,
    Library,
    MobileDesktop,
    Infra,
    Learning,
    Generic,
}

use Archetype::*;

pub const ALL: [Archetype; 14] = [WebApp, SaasApi, AuthApp, Ecommerce, FileUpload, InternalAdmin, Cms, StaticSite, DataMl, CommandLine, Library, MobileDesktop, Infra, Learning];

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
            WebApp => "web-app",
            DataMl => "data-ml",
            CommandLine => "cli",
            Library => "library",
            MobileDesktop => "mobile-desktop",
            Infra => "infrastructure",
            Learning => "examples",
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
            WebApp => "Web app",
            DataMl => "Data / machine learning",
            CommandLine => "Command-line tool",
            Library => "Library / package",
            MobileDesktop => "Mobile / desktop app",
            Infra => "Infrastructure code",
            Learning => "Examples / learning",
            Generic => "General project",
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
            WebApp => "A website with its own server: headers, input checks and rate limits come first.",
            DataMl => "Data and models: guard the data, the model files and the notebook outputs.",
            CommandLine => "Runs on your users' machines: protect what it reads, runs and how it is released.",
            Library => "Other people build on it: protect the release process and its dependencies.",
            MobileDesktop => "Ships to people's devices: nothing inside it is secret, and updates must be genuine.",
            Infra => "Describes servers and networks: one open port or loose permission affects everything on it.",
            Learning => "A set of small examples: keep keys out, and warn people not to deploy them as they are.",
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
    /// Languages and frameworks, in words.
    pub stack: String,
    pub hosting: Vec<String>,
    pub host: crate::stack::Host,
}

impl Detection {
    pub fn archetype(&self) -> Archetype {
        Archetype::from_slug(&self.chosen).unwrap_or(Generic)
    }
}

/// Rank what the project could be, from the evidence in `stack`.
pub fn detect(stack: &crate::stack::Stack) -> Detection {
    let ranked: Vec<Candidate> = stack.ranked.iter().map(|(a, score, why)| Candidate { archetype: a.slug().into(), label: a.label().into(), score: *score, signals: why.clone() }).collect();
    let (top, second) = (ranked.first(), ranked.get(1).map(|c| c.score).unwrap_or(0));
    let chosen = top.and_then(|t| Archetype::from_slug(&t.archetype)).unwrap_or(Generic);
    // "Web app" is the plain version of the kinds that need a server, so it never contradicts one.
    let rival = if ranked.get(1).is_some_and(|c| c.archetype == WebApp.slug()) { ranked.get(2).map(|c| c.score).unwrap_or(0) } else { second };
    Detection { chosen: chosen.slug().into(), label: chosen.label().into(), confident: top.is_some_and(|t| t.score >= 6 && t.score >= rival + 2), stack: stack.line(), hosting: stack.hosting.clone(), host: stack.host, ranked }
}

pub fn detect_path(root: &str) -> Detection { detect(&crate::stack::read(root)) }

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
        WebApp => vec![
            m("Security headers", Kind::Code, "Send Content-Security-Policy, X-Content-Type-Options and frame protection on every page."),
            m("Check every input on the server", Kind::Code, "Validate type, length and format before using anything a visitor sends. Checks in the browser can be skipped."),
            m("Limit request rates", Kind::Code, "Slow down anyone who sends far more requests than a person would, above all on forms."),
            m("Hide error details", Kind::Check, "Show visitors a plain error page. Stack traces and debug mode tell an attacker how the app works."),
            m("HTTPS only", Kind::Infra, "Redirect HTTP to HTTPS and turn on HSTS at your host."),
        ],
        DataMl => vec![
            m("Load only model files you trust", Kind::Code, "Pickle, joblib and .pt files can run code when opened. Use safetensors where you can, and never load one a user uploaded."),
            m("Clear notebook outputs before committing", Kind::Check, "Saved outputs often hold real rows, tokens or file paths. Clear them, or strip them with nbstripout."),
            m("Keep the data out of git", Kind::Check, "Personal or licensed data belongs in storage with access control. Git keeps every version for good."),
            m("Pin package versions", Kind::Check, "Record exact versions, so the same code gives the same result and a hijacked release can't slip in."),
            m("Limit what a demo accepts", Kind::Code, "If the app is public, cap upload size and how often one visitor can run the model: each run costs memory and money."),
            m("Don't publish a debug server", Kind::Check, "Turn debug mode off and put a login in front of anything that shows private data."),
        ],
        CommandLine => vec![
            m("Never build shell commands from input", Kind::Code, "Pass arguments as a list, not one string, so a file name can't turn into a command."),
            m("Stay inside the folder you were given", Kind::Code, "Resolve paths and symlinks before writing or deleting, and refuse anything outside."),
            m("Keep secrets off the command line", Kind::Code, "Arguments show up in process lists and shell history. Read them from an environment variable or a prompt."),
            m("Protect releases", Kind::Infra, "Use two-factor login on the package registry and publish from CI, with checksums."),
            m("Update dependencies", Kind::Added, "Your users inherit every weakness in them. The added update and audit files watch for these."),
        ],
        Library => vec![
            m("Two-factor login on the registry", Kind::Infra, "A stolen npm, PyPI or crates.io account lets someone ship malware to all of your users."),
            m("Publish from CI, not a laptop", Kind::Infra, "Use trusted publishing, so no long-lived publishing token exists to steal."),
            m("Protect the main branch", Kind::Infra, "Require a review before merging, and turn on GitHub's secret scanning and push protection."),
            m("Few dependencies, kept current", Kind::Added, "Each one becomes your users' problem too. The added update and audit files watch them."),
            m("Say how to report a problem", Kind::Added, "SECURITY.md tells people where to send a report privately."),
        ],
        MobileDesktop => vec![
            m("No secrets inside the app", Kind::Check, "Anyone can unpack an app and read every key in it. Keep them on a server and give the app short-lived tokens."),
            m("Use the system's secure storage", Kind::Code, "Keep login tokens in Keychain or Keystore, not in preferences or plain files."),
            m("HTTPS for every request", Kind::Code, "Don't allow plain HTTP exceptions, and never switch off certificate checks."),
            m("Ask for few permissions", Kind::Check, "Each one is something a bug could misuse. Drop those you don't need."),
            m("Sign releases and updates", Kind::Infra, "Keep the signing key out of the repository and in your CI's secret store."),
        ],
        Infra => vec![
            m("Close admin ports to the internet", Kind::Code, "SSH, RDP and databases should accept your own addresses only."),
            m("Keep state files out of git", Kind::Check, "Terraform state holds passwords in plain text. Use a locked, encrypted remote backend."),
            m("Give each role only what it needs", Kind::Code, "Replace '*' in permissions with the exact actions and resources."),
            m("Encrypt storage and turn on logs", Kind::Code, "Set encryption and access logs for buckets, disks and databases."),
            m("Review every plan", Kind::Infra, "Run `terraform plan` in CI and have someone read it before it is applied."),
        ],
        Learning => vec![
            m("Say it isn't for production", Kind::Check, "People copy examples as they are. Put a clear line at the top of the README."),
            m("Use obvious fake keys", Kind::Check, "Write YOUR_KEY_HERE rather than something that looks real."),
            m("Keep old examples from rotting", Kind::Added, "Out-of-date packages in an example spread to everyone who copies it. The added files watch for them."),
        ],
        Generic => vec![
            m("Baseline hardening applies", Kind::Added, "No single archetype stood out, so the standard added files (headers, rate limiting, firewall, DoS, dependency CI) are your starting point."),
        ],
    }
}

/// Render the tailored checklist as a standalone markdown file added to the output.
pub fn measures_markdown(a: Archetype, list: &[Measure]) -> String {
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
    for me in list {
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
        AuthApp | WebApp => {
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
