//! What a repository is built from, read from what it declares and contains, never from prose.
//!
//! A README that mentions "login" says nothing; a `flask-login` line in requirements.txt does.
//! Tests, examples and docs are left out, unless they are all there is.
use crate::profile::Archetype::{self, *};
use crate::util::{basename, extension, rx};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Host {
    /// Vercel, Netlify, Render...: they run the web server and the firewall.
    Managed,
    /// A machine the owner looks after.
    Own,
    Unknown,
}

impl Host {
    pub fn from_slug(s: &str) -> Option<Host> { match s { "managed" => Some(Host::Managed), "own" => Some(Host::Own), "unknown" => Some(Host::Unknown), _ => None } }
}

/// A package manager and the folder its manifest is in.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize)]
pub struct Package { pub ecosystem: &'static str, pub dir: String }

#[derive(Clone, Serialize)]
pub struct Stack {
    pub languages: Vec<String>,
    pub frameworks: Vec<String>,
    pub packages: Vec<Package>,
    pub hosting: Vec<String>,
    pub host: Host,
    /// Answers web requests with code of its own.
    pub serves: bool,
    #[serde(skip)]
    pub ranked: Vec<(Archetype, u32, Vec<String>)>,
    #[serde(skip)]
    pub nginx: bool,
}

impl Stack {
    /// "Python, Flask, scikit-learn"
    pub fn line(&self) -> String {
        let mut v: Vec<&str> = self.languages.iter().take(2).map(String::as_str).collect();
        v.extend(self.frameworks.iter().take(5).map(String::as_str));
        v.join(", ")
    }
    pub fn uses(&self, name: &str) -> bool { self.frameworks.iter().any(|f| f == name) }
}

#[derive(Clone, Copy, PartialEq)]
enum Role { Server, ApiServer, Front, StaticGen, Cms, Pay, Auth, Upload, Admin, DataApp, Ml, Mobile, Cli }
use Role::*;

/// Dependency name, what to call it, what it tells us.
const KNOWN: &[(&str, &str, Role)] = &[
    ("express", "Express", Server), ("fastify", "Fastify", ApiServer), ("koa", "Koa", Server), ("@hapi/hapi", "hapi", Server), ("@nestjs/core", "NestJS", ApiServer), ("hono", "Hono", ApiServer),
    ("next", "Next.js", Server), ("nuxt", "Nuxt", Server), ("@remix-run/node", "Remix", Server), ("@sveltejs/kit", "SvelteKit", Server), ("apollo-server", "Apollo GraphQL", ApiServer), ("@apollo/server", "Apollo GraphQL", ApiServer), ("graphql-yoga", "GraphQL Yoga", ApiServer),
    ("flask", "Flask", Server), ("django", "Django", Server), ("djangorestframework", "Django REST", ApiServer), ("fastapi", "FastAPI", ApiServer), ("starlette", "Starlette", Server), ("tornado", "Tornado", Server), ("sanic", "Sanic", Server), ("bottle", "Bottle", Server), ("aiohttp", "", Server),
    ("github.com/gin-gonic/gin", "Gin", ApiServer), ("github.com/labstack/echo", "Echo", ApiServer), ("github.com/gofiber/fiber", "Fiber", ApiServer), ("github.com/gorilla/mux", "Gorilla", Server), ("github.com/go-chi/chi", "chi", Server),
    ("axum", "Axum", ApiServer), ("actix-web", "Actix Web", ApiServer), ("rocket", "Rocket", Server), ("warp", "warp", ApiServer), ("tiny_http", "tiny_http", Server),
    ("spring-boot-starter-web", "Spring Boot", Server), ("spring-boot-starter-webmvc", "Spring Boot", Server), ("spring-boot-starter-webflux", "Spring Boot", ApiServer), ("laravel/framework", "Laravel", Server), ("symfony/framework-bundle", "Symfony", Server), ("microsoft.net.sdk.web", "ASP.NET Core", Server), ("microsoft.aspnetcore.authentication.jwtbearer", "JWT", Auth), ("microsoft.aspnetcore.identity.entityframeworkcore", "ASP.NET Identity", Auth), ("stripe.net", "Stripe", Pay), ("rails", "Ruby on Rails", Server), ("sinatra", "Sinatra", Server),
    ("react", "React", Front), ("vue", "Vue", Front), ("svelte", "Svelte", Front), ("@angular/core", "Angular", Front), ("solid-js", "Solid", Front),
    ("gatsby", "Gatsby", StaticGen), ("@11ty/eleventy", "Eleventy", StaticGen), ("astro", "Astro", StaticGen), ("hexo", "Hexo", StaticGen), ("vitepress", "VitePress", StaticGen), ("@docusaurus/core", "Docusaurus", StaticGen), ("jekyll", "Jekyll", StaticGen), ("mkdocs", "MkDocs", StaticGen),
    ("@strapi/strapi", "Strapi", Cms_), ("payload", "Payload CMS", Cms_), ("@keystone-6/core", "Keystone", Cms_), ("ghost", "Ghost", Cms_), ("wagtail", "Wagtail", Cms_), ("django-cms", "django CMS", Cms_), ("sanity", "Sanity", Cms_), ("contentful", "Contentful", Cms_),
    ("stripe", "Stripe", Pay), ("@stripe/stripe-js", "Stripe", Pay), ("dj-stripe", "Stripe", Pay), ("stripe/stripe-php", "Stripe", Pay), ("laravel/cashier", "Stripe", Pay), ("braintree", "Braintree", Pay), ("@paypal/checkout-server-sdk", "PayPal", Pay), ("@paypal/react-paypal-js", "PayPal", Pay), ("paypalrestsdk", "PayPal", Pay), ("razorpay", "Razorpay", Pay), ("square", "Square", Pay), ("squareup", "Square", Pay), ("@shopify/hydrogen", "Shopify", Pay), ("@medusajs/medusa", "Medusa", Pay),
    ("passport", "Passport", Auth), ("next-auth", "NextAuth", Auth), ("@auth/core", "Auth.js", Auth), ("better-auth", "Better Auth", Auth), ("bcrypt", "bcrypt", Auth), ("bcryptjs", "bcrypt", Auth), ("bcrypt-nodejs", "bcrypt", Auth), ("argon2", "argon2", Auth), ("argon2-cffi", "argon2", Auth), ("jsonwebtoken", "JWT", Auth), ("express-jwt", "JWT", Auth), ("express-session", "sessions", Auth), ("flask-login", "Flask-Login", Auth), ("flask-jwt-extended", "JWT", Auth), ("django-allauth", "allauth", Auth), ("pyjwt", "JWT", Auth), ("python-jose", "JWT", Auth), ("passlib", "Passlib", Auth), ("pwdlib", "pwdlib", Auth), ("spring-boot-starter-security", "Spring Security", Auth), ("laravel/sanctum", "Sanctum", Auth), ("devise", "Devise", Auth),
    ("multer", "Multer", Upload), ("formidable", "Formidable", Upload), ("busboy", "Busboy", Upload), ("express-fileupload", "express-fileupload", Upload), ("uploadthing", "UploadThing", Upload),
    ("express-basic-auth", "basic auth", Admin), ("react-admin", "React Admin", Admin), ("@refinedev/core", "Refine", Admin), ("flask-admin", "Flask-Admin", Admin), ("adminjs", "AdminJS", Admin), ("activeadmin", "ActiveAdmin", Admin),
    ("streamlit", "Streamlit", DataApp), ("gradio", "Gradio", DataApp), ("dash", "Dash", DataApp), ("panel", "Panel", DataApp),
    ("scikit-learn", "scikit-learn", Ml), ("sklearn", "scikit-learn", Ml), ("torch", "PyTorch", Ml), ("tensorflow", "TensorFlow", Ml), ("keras", "Keras", Ml), ("xgboost", "XGBoost", Ml), ("lightgbm", "LightGBM", Ml), ("transformers", "Transformers", Ml), ("jupyter", "Jupyter", Ml), ("jupyterlab", "Jupyter", Ml), ("notebook", "Jupyter", Ml), ("pandas", "pandas", Ml),
    ("react-native", "React Native", Mobile), ("expo", "Expo", Mobile), ("electron", "Electron", Mobile), ("flutter", "Flutter", Mobile), ("tauri", "Tauri", Mobile), ("@tauri-apps/api", "Tauri", Mobile), ("com.android.application", "Android", Mobile),
    ("commander", "", Cli), ("yargs", "", Cli), ("click", "", Cli), ("typer", "Typer", Cli), ("clap", "", Cli), ("lexopt", "", Cli), ("github.com/spf13/cobra", "Cobra", Cli),
];
#[allow(non_upper_case_globals)]
const Cms_: Role = Role::Cms;

const LANGS: &[(&str, &str)] = &[(".py", "Python"), (".ipynb", "Python"), (".js", "JavaScript"), (".jsx", "JavaScript"), (".mjs", "JavaScript"), (".cjs", "JavaScript"), (".ts", "TypeScript"), (".tsx", "TypeScript"), (".vue", "JavaScript"), (".go", "Go"), (".rs", "Rust"), (".java", "Java"), (".kt", "Kotlin"), (".php", "PHP"), (".rb", "Ruby"), (".cs", "C#"), (".cshtml", "C#"), (".swift", "Swift"), (".dart", "Dart"), (".c", "C"), (".cpp", "C++"), (".tf", "Terraform"), (".sh", "Shell"), (".html", "HTML")];

/// Not part of what the project itself is.
pub fn aside(rel: &str) -> bool {
    let l = rel.to_lowercase();
    let dirs: Vec<&str> = l.split('/').rev().skip(1).collect();
    dirs.iter().any(|p| ["test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "fixtures", "mocks", "vendor", "third_party", "node_modules", ".devcontainer", ".github"].contains(p))
        // Deeper down these words are usually part of a package name, like org/springframework/samples.
        || dirs.iter().rev().take(3).any(|p| ["examples", "example", "samples", "docs", "doc", "docs_src", "demo", "demos", "benchmark", "benchmarks"].contains(p))
        || l.contains(".test.") || l.contains(".spec.") || basename(&l).starts_with("test_") || l.ends_with("_test.go") || l.ends_with("_test.py")
}

fn norm(name: &str) -> String { name.trim().trim_matches(['"', '\'']).to_lowercase().replace('_', "-") }

/// Dependency names declared in one manifest.
fn deps_in(name: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let grab = |p: &str, out: &mut Vec<String>| for c in rx(p).captures_iter(text).flatten() { if let Some(m) = c.get(1) { out.push(m.as_str().to_string()); } };
    match name {
        "package.json" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                // What a published package needs for its own tests says nothing about what it is.
                let kinds: &[&str] = if v["private"] != true && !v["files"].is_null() { &["dependencies", "peerDependencies"] } else { &["dependencies", "devDependencies"] };
                for k in kinds.iter() { if let Some(o) = v[k].as_object() { out.extend(o.keys().cloned()); } }
            }
            return out; // npm names keep their case and underscores
        }
        "pyproject.toml" | "Pipfile" | "setup.py" | "setup.cfg" => {
            // Only what is declared as a dependency, not the project's own name.
            let mut on = name == "setup.py";
            for l in text.lines() {
                let t = l.trim();
                if name != "setup.py" && t.starts_with('[') && !t.starts_with("[\"") { on = t.contains("dependencies") || t.contains("packages") || t.contains("dependency-groups") || t.contains("options") || t.contains("optional"); }
                if name == "pyproject.toml" && rx(r"^\s*(?:dependencies|requires)\s*=\s*\[").is_match(l).unwrap_or(false) { on = !t.starts_with("requires"); }
                if !on { continue; }
                for c in rx(r#"["']([A-Za-z][\w.-]*)(?:\[[^\]]*\])?\s*(?:[<>=!~;@ ][^"']*)?["']"#).captures_iter(l).flatten() { out.push(c[1].to_string()); }
                if let Ok(Some(c)) = rx(r"^\s*([A-Za-z][\w.-]*)\s*(?:=|[<>~]=)").captures(l) { out.push(c[1].to_string()); }
                if name == "pyproject.toml" && t == "]" { on = false; }
            }
        }
        "go.mod" => grab(r"(?m)^\s*(?:require\s+)?([\w.-]+\.[\w.]+/[\w./-]+?)(?:/v\d+)?\s+v\d", &mut out),
        "Cargo.toml" => { let mut on = false; for l in text.lines() { let t = l.trim(); if t.starts_with('[') { on = t.contains("dependencies"); if let Ok(Some(c)) = rx(r"dependencies\.([\w-]+)\]").captures(t) { out.push(c[1].to_string()); } } else if on { if let Ok(Some(c)) = rx(r"^([\w-]+)\s*[.=]").captures(t) { out.push(c[1].to_string()); } } } }
        "pom.xml" => grab(r"<artifactId>\s*([\w.-]+)\s*</artifactId>", &mut out),
        "build.gradle" | "build.gradle.kts" => { grab(r#"["'][\w.-]+:([\w.-]+)(?::[^"']*)?["']"#, &mut out); grab(r#"id\s*\(?\s*["']([\w.-]+)["']"#, &mut out); }
        "composer.json" => { if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) { for k in ["require", "require-dev"] { if let Some(o) = v[k].as_object() { out.extend(o.keys().cloned()); } } } }
        "Gemfile" => grab(r#"(?m)^\s*gem\s+["']([\w-]+)["']"#, &mut out),
        n if n.ends_with("proj") => { grab(r#"(?i)<PackageReference\s+Include="([\w.-]+)""#, &mut out); grab(r#"(?i)<Project\s+Sdk="([\w.-]+)""#, &mut out); }
        "pubspec.yaml" => grab(r"(?m)^\s{2}([a-z_]+):", &mut out),
        _ => grab(r"(?m)^\s*([A-Za-z][\w.-]*)", &mut out), // requirements*.txt
    }
    out.iter().map(|d| norm(d)).collect()
}

fn ecosystem(name: &str) -> Option<&'static str> {
    Some(match name {
        "package.json" => "npm", "pyproject.toml" | "Pipfile" | "setup.py" => "pip", "go.mod" => "gomod", "Cargo.toml" => "cargo", "pom.xml" => "maven", "build.gradle" | "build.gradle.kts" => "gradle", "composer.json" => "composer", "Gemfile" => "bundler", "pubspec.yaml" => "pub",
        n if n.starts_with("requirements") && n.ends_with(".txt") => "pip",
        n if n.ends_with(".csproj") || n.ends_with(".fsproj") => "nuget",
        n if n == "Dockerfile" || n.starts_with("Dockerfile.") => "docker",
        _ => return None,
    })
}

const HOSTS: &[(&str, &str, Host)] = &[
    ("vercel.json", "Vercel", Host::Managed), ("netlify.toml", "Netlify", Host::Managed), ("render.yaml", "Render", Host::Managed), ("fly.toml", "Fly.io", Host::Managed), ("Procfile", "Heroku", Host::Managed), ("railway.json", "Railway", Host::Managed), ("railway.toml", "Railway", Host::Managed),
    ("wrangler.toml", "Cloudflare", Host::Managed), ("wrangler.jsonc", "Cloudflare", Host::Managed), ("firebase.json", "Firebase", Host::Managed), ("app.yaml", "Google App Engine", Host::Managed), ("amplify.yml", "AWS Amplify", Host::Managed), ("CNAME", "GitHub Pages", Host::Managed),
    ("nginx.conf", "nginx", Host::Own), ("Caddyfile", "Caddy", Host::Own), ("docker-compose.yml", "Docker Compose", Host::Own), ("docker-compose.yaml", "Docker Compose", Host::Own), ("compose.yml", "Docker Compose", Host::Own), ("compose.yaml", "Docker Compose", Host::Own),
];

pub fn read(root: &str) -> Stack {
    let base = Path::new(root);
    let walk = walkdir::WalkDir::new(root).sort_by_file_name().into_iter().filter_entry(|e| e.depth() == 0 || !(e.file_type().is_dir() && (crate::scan::SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()) || e.file_name() == "helperbot-hardening")));
    let files: Vec<(String, u64)> = walk.flatten().filter(|e| e.file_type().is_file()).take(60_000)
        .filter_map(|e| Some((e.path().strip_prefix(base).ok()?.to_string_lossy().replace('\\', "/"), e.metadata().map(|m| m.len()).unwrap_or(0)))).collect();
    let text = |rel: &str| std::fs::read(base.join(rel)).map(|b| String::from_utf8_lossy(&b[..b.len().min(1_000_000)]).into_owned()).unwrap_or_default();
    // If everything is an example, then the examples are the project.
    let core = files.iter().filter(|f| !aside(&f.0) && LANGS.iter().any(|l| l.0 == extension(&f.0))).count();
    let skip = |rel: &str| core > 0 && aside(rel);

    let mut lang: BTreeMap<&str, u64> = BTreeMap::new();
    let mut packages: BTreeSet<Package> = BTreeSet::new();
    let mut deps: BTreeMap<String, String> = BTreeMap::new();
    let (mut hosting, mut own, mut managed, mut nginx) = (Vec::<String>::new(), false, false, false);
    let (mut notebooks, mut pages, mut terraform, mut code) = (0u64, 0u64, 0u64, 0u64);
    let mut names_itself: Option<String> = None;
    let (mut binary, mut published, mut wordpress, mut mobile) = (None::<String>, None::<String>, false, None::<&str>);
    let (mut gem, mut generator, mut own_name) = (false, None::<&str>, None::<String>);
    let mut projects: BTreeSet<String> = BTreeSet::new();
    for (rel, bytes) in &files {
        let (name, ext) = (basename(rel), extension(rel));
        let dir = rel.rsplit_once('/').map(|x| x.0.to_string()).unwrap_or_default();
        if let Some(e) = ecosystem(name) { if !rel.to_lowercase().split('/').any(|p| p == "fixtures" || p == "testdata") { packages.insert(Package { ecosystem: e, dir: dir.clone() }); } }
        if !dir.is_empty() && (ecosystem(name).is_some() || name == "index.html" || ext == ".tf") { projects.insert(dir.clone()); }
        if rel.starts_with(".github/workflows/") && text(rel).contains("actions/deploy-pages") { hosting.push("GitHub Pages".into()); managed = true; }
        if skip(rel) { continue; }
        if let Some(l) = LANGS.iter().find(|l| l.0 == ext) {
            // Notebooks carry their output, so count one as a modest script.
            *lang.entry(l.1).or_default() += if ext == ".ipynb" { 8_000 } else { (*bytes).min(200_000) };
            match ext.as_str() { ".ipynb" => notebooks += 1, ".html" => pages += 1, ".tf" => terraform += 1, ".sh" => {}, _ => code += 1 }
        }
        if let Some((_, h, k)) = HOSTS.iter().find(|h| h.0 == name) { hosting.push(h.to_string()); match k { Host::Managed => managed = true, Host::Own => own = true, _ => {} } if *h == "nginx" { nginx = true; } }
        if ext == ".service" && text(rel).contains("[Service]") { hosting.push("systemd".into()); own = true; }
        if rel.contains("nginx") && ext == ".conf" { nginx = true; own = true; hosting.push("nginx".into()); }
        if name == "wp-config.php" || name == "wp-config-sample.php" || (name == "style.css" && dir.contains("wp-content")) { wordpress = true; }
        if name.ends_with(".gemspec") && dir.is_empty() { published.get_or_insert_with(|| rel.clone()); gem = true; }
        if ["hugo.toml", "hugo.yaml", "_config.yml", "docusaurus.config.js"].contains(&name) || (dir.is_empty() && ["config.toml", "config.yaml", "config.yml"].contains(&name) && text(rel).to_lowercase().contains("baseurl")) { generator = Some(if name == "_config.yml" { "Jekyll" } else if name.starts_with("docu") { "Docusaurus" } else { "Hugo" }); }
        if name == "AndroidManifest.xml" { mobile = Some("Android"); }
        if rel.contains(".xcodeproj/") { mobile = mobile.or(Some("iOS or Mac app")); }
        if rel.ends_with("cmd/main.go") || (rel.starts_with("cmd/") && name == "main.go") { binary.get_or_insert_with(|| rel.clone()); }
        if ecosystem(name).is_some_and(|e| e != "docker") {
            let t = text(rel);
            for d in deps_in(name, &t) { deps.entry(d).or_insert_with(|| rel.clone()); }
            match name {
                "package.json" => if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
                    if let Some(n) = v["name"].as_str().filter(|n| *n == "ghost" || n.starts_with("@strapi/") || *n == "payload") { own_name = Some(n.to_string()); }
                    if dir.is_empty() { if let Some(n) = v["name"].as_str() { names_itself.get_or_insert_with(|| norm(n)); } }
                    if !v["bin"].is_null() { binary.get_or_insert_with(|| rel.clone()); }
                    if v["private"] != true && v["version"].is_string() && v["name"].is_string() && (v["repository"].is_object() || v["repository"].is_string() || !v["files"].is_null() || !v["exports"].is_null()) { published.get_or_insert_with(|| rel.clone()); }
                },
                "Cargo.toml" => { if t.contains("[[bin]]") || base.join(&dir).join("src/main.rs").exists() { binary.get_or_insert_with(|| rel.clone()); } else if t.contains("[package]") { published.get_or_insert_with(|| rel.clone()); } }
                "pyproject.toml" | "setup.py" => {
                    if dir.is_empty() { if let Ok(Some(c)) = rx(r#"(?m)^\s*name\s*=\s*["']([\w.-]+)["']"#).captures(&t) { names_itself.get_or_insert_with(|| norm(&c[1])); } }
                    if t.contains("project.scripts") || t.contains("poetry.scripts") || t.contains("console_scripts") { binary.get_or_insert_with(|| rel.clone()); } if t.contains("build-system") || t.contains("setup(") { published.get_or_insert_with(|| rel.clone()); } }
                "composer.json" if t.contains("\"type\": \"library\"") => { published.get_or_insert_with(|| rel.clone()); }
                _ => {}
            }
        }
    }
    hosting.sort();
    hosting.dedup();

    // Python projects often declare nothing, so their imports count as well.
    let imports = rx(r"(?m)^\s*(?:from|import)\s+([A-Za-z_]\w*)");
    for (rel, bytes) in files.iter().filter(|f| extension(&f.0) == ".py" && !skip(&f.0) && f.1 < 400_000).take(400) {
        let _ = bytes;
        for c in imports.captures_iter(&text(rel)).flatten() { let d = norm(&c[1]); if ["flask", "django", "fastapi", "streamlit", "gradio", "dash", "sklearn", "torch", "tensorflow", "keras", "xgboost", "lightgbm", "transformers", "pandas", "flask-login", "stripe", "wagtail"].contains(&d.as_str()) { deps.entry(d).or_insert_with(|| rel.clone()); } }
    }
    let plain_server = rx(r"\bhttp2?\.createServer\(|\bhttps\.createServer\(|BaseHTTPRequestHandler|http\.ListenAndServe\(|Bun\.serve\(|Deno\.serve\(");
    let served = files.iter().filter(|f| [".js", ".ts", ".mjs", ".cjs", ".py", ".go"].contains(&extension(&f.0).as_str()) && !skip(&f.0) && f.1 < 300_000).take(1500).find(|f| plain_server.is_match(&text(&f.0)).unwrap_or(false)).map(|f| f.0.clone());

    // PHP has no server to start: a page that reads a form is the server side.
    let php: Vec<String> = files.iter().filter(|f| extension(&f.0) == ".php" && !skip(&f.0) && f.1 < 300_000).take(800).filter(|f| rx(r"\$_(GET|POST|REQUEST)\b").is_match(&text(&f.0)).unwrap_or(false)).map(|f| f.0.clone()).collect();
    let php_login = php.iter().find(|f| { let t = text(f); t.contains("$_SESSION") && rx(r"(?i)\$_POST\[.{0,2}\w*pass").is_match(&t).unwrap_or(false) }).cloned();

    let mut found: Vec<(&'static str, Role, String)> = Vec::new();
    for (dep, call, role) in KNOWN { if let Some(at) = deps.get(*dep) { if !found.iter().any(|f| !call.is_empty() && f.0 == *call) { found.push((if call.is_empty() { dep } else { call }, *role, at.clone())); } } }
    let has = |r: Role| found.iter().filter(|f| f.1 == r).collect::<Vec<_>>();
    let names = |r: Role| has(r).iter().map(|f| f.0).collect::<Vec<_>>().join(", ");
    // A tool that has a test server among its dependencies doesn't serve anything itself.
    let frameworks_serve = !has(Server).is_empty() || !has(ApiServer).is_empty();
    let serves = frameworks_serve || served.is_some() || wordpress || (!php.is_empty() && published.is_none());

    let repo = basename(root.trim_end_matches('/')).to_lowercase();
    let mut r: Vec<(Archetype, u32, Vec<String>)> = Vec::new();
    let mut add = |a: Archetype, score: u32, why: String| match r.iter_mut().find(|x| x.0 == a) { Some(x) => { x.1 += score; if !x.2.contains(&why) { x.2.push(why); } } None => r.push((a, score, vec![why])) };

    let teaching = ["example", "sample", "tutorial", "guide", "handson", "hands-on", "course", "exercise", "50projects", "projects-in", "challenge", "cookbook", "learn"].iter().any(|w| repo.contains(w));
    if teaching && projects.len() >= 5 { add(Learning, 14, format!("{} separate small projects side by side", projects.len())); }
    if terraform > 0 && !serves && terraform * 2 >= code { add(Infra, 10, format!("{terraform} Terraform files")); }
    if let Some(m) = has(Mobile).first() { add(MobileDesktop, 11, format!("built with {}", m.0)); } else if let Some(m) = mobile { add(MobileDesktop, 11, format!("a {m} project")); }
    if !has(DataApp).is_empty() { add(DataMl, 10, format!("a {} app", names(DataApp))); }
    let ml = has(Ml);
    let (python, total) = (lang.get("Python").copied().unwrap_or(0), lang.iter().filter(|l| *l.0 != "HTML").map(|l| l.1).sum::<u64>());
    // A few training scripts beside a big program in another language don't make it a data project.
    let mostly_python = python * 5 >= total * 2;
    if ml.iter().any(|m| m.0 != "pandas") { add(DataMl, if !mostly_python { 3 } else if frameworks_serve { 7 } else { 8 }, format!("uses {}", names(Ml))); } else if !ml.is_empty() { add(DataMl, 3, "uses pandas".into()); }
    if notebooks > 0 && !serves { add(DataMl, if notebooks * 3 >= code { 8 } else { 3 }, format!("{notebooks} notebook{}", if notebooks == 1 { "" } else { "s" })); }
    if wordpress { add(Archetype::Cms, 12, "WordPress files".into()); }
    if serves {
        let on = if frameworks_serve { found.iter().filter(|f| f.1 == Server || f.1 == ApiServer).map(|f| f.0).collect::<Vec<_>>().join(", ") } else { served.clone().unwrap_or_else(|| if wordpress { "WordPress".into() } else { format!("{} PHP pages that read forms", php.len()) }) };
        add(WebApp, 6, format!("web server: {on}"));
        if !has(ApiServer).is_empty() && has(Front).is_empty() && pages < 3 { add(SaasApi, 7, format!("API framework: {}", names(ApiServer))); }
    }
    if let Some(n) = &own_name { add(Archetype::Cms, 16, format!("this is {n} itself")); }
    if !has(Role::Cms).is_empty() { add(Archetype::Cms, 11, format!("uses {}", names(Role::Cms))); }
    if !has(Pay).is_empty() { add(Ecommerce, if serves { 10 } else { 5 }, format!("takes payments: {}", names(Pay))); }
    if serves && !has(Auth).is_empty() { add(AuthApp, 7 + has(Auth).len().min(3) as u32 - 1, format!("accounts and logins: {}", names(Auth))); }
    if let Some(f) = php_login.filter(|_| serves && !wordpress) { add(AuthApp, 9, format!("accounts and logins ({f})")); }
    if serves && !has(Upload).is_empty() { add(FileUpload, 6, format!("accepts uploads: {}", names(Upload))); }
    if !has(Admin).is_empty() { add(InternalAdmin, 8, format!("uses {}", names(Admin))); }
    if let Some(g) = generator.filter(|_| !serves && published.is_none()) { add(StaticSite, 10, format!("built with {g}")); }
    // Many libraries build their documentation with one of these.
    if !serves && !has(StaticGen).is_empty() && published.is_none() { add(StaticSite, 10, format!("built with {}", names(StaticGen))); }
    else if !serves && !has(Front).is_empty() { add(StaticSite, 7, format!("a {} front end with no server of its own", names(Front))); }
    else if !serves && pages > 0 && (deps.is_empty() || pages * 4 >= code) { add(StaticSite, if pages * 2 >= code { 7 } else { 3 }, format!("{pages} HTML page{} and no server", if pages == 1 { "" } else { "s" })); }
    if let Some(b) = &binary { add(CommandLine, if serves { 3 } else if published.is_some() { 8 } else { 9 }, format!("installs a command ({b})")); }
    // A framework or library that serves its own users' requests is still a library.
    if let Some(p) = &published {
        // Flask's own repository uses Flask all over, but it is the library, not a site built with it.
        let itself = names_itself.as_deref().is_some_and(|n| KNOWN.iter().any(|k| k.0 == n && matches!(k.2, Server | ApiServer)));
        add(Library, if itself { 20 } else if gem { 12 } else if !frameworks_serve { if binary.is_some() { 7 } else { 9 } } else { 2 }, format!("published as a package ({p})"));
    }
    r.sort_by_key(|x| std::cmp::Reverse(x.1));

    let mut languages: Vec<(&str, u64)> = lang.into_iter().filter(|l| l.0 != "HTML" || code == 0).collect();
    languages.sort_by_key(|l| std::cmp::Reverse(l.1));
    let most = languages.first().map(|l| l.1).unwrap_or(0);
    let mut frameworks: Vec<String> = Vec::new();
    for f in found.iter().filter(|f| f.1 != Cli || f.0 == "Typer" || f.0 == "Cobra") { if !frameworks.iter().any(|x| x == f.0) { frameworks.push(f.0.to_string()); } }
    Stack {
        languages: languages.into_iter().filter(|l| l.1 * 8 >= most).map(|l| l.0.to_string()).collect(),
        frameworks, packages: packages.into_iter().collect(), hosting,
        host: if managed { Host::Managed } else if own { Host::Own } else { Host::Unknown },
        serves, ranked: r, nginx,
    }
}
