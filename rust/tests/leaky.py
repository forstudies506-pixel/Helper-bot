"""Make a project the way many AI-built ones look on GitHub, leak something in every place we know of, and see
what Helper Bot finds.

    python3 leaky.py PROGRAM [--show]

Every key and every person in it is invented when this runs. Nothing here works anywhere, and no key is written in
this file, so nobody's scanner (GitHub's included) mistakes it for a leak.
"""
import base64, gzip, io, json, os, pathlib, random, shutil, sqlite3, string, subprocess, sys, tarfile, tempfile, zipfile

R = random.Random(7)
AN, HEX, LOW = string.ascii_letters + string.digits, "0123456789abcdef", string.ascii_lowercase + string.digits
r = lambda n, abc=AN: "".join(R.choice(abc) for _ in range(n))
b64 = lambda s: base64.b64encode(s.encode()).decode()
url = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
jwt = lambda d: url({"alg": "HS256", "typ": "JWT"}) + "." + url(d) + "." + r(43)
openai = lambda: "sk-" + "proj-" + r(58) + "T3Blbk" + "FJ" + r(58)
password = lambda: r(5) + R.choice("!$%&*") + r(7)

FILES, LEAKS, FINE = {}, [], []


def put(path, text):
    FILES[path] = FILES.get(path, "") + text


def leak(what, path, text):
    """Something that must be found in this file."""
    put(path, text + "\n")
    LEAKS.append((what, path, FILES[path].count("\n") if isinstance(FILES[path], str) else 0))


def fine(what, path, text):
    """Something that looks like a leak and isn't one."""
    put(path, text + "\n")
    FINE.append((what, path, FILES[path].count("\n")))


# ---- keys of the services AI-made projects use
for name, key in {
    "OpenAI": openai(), "Anthropic": "sk-ant-" + "api03-" + r(93) + "AA", "Gemini, old": "AIza" + "Sy" + r(33), "Gemini, new": "AQ." + "Ab8R" + r(46), "xAI": "xai-" + r(80),
    "Perplexity": "pplx-" + r(48), "Groq": "gsk_" + r(52), "Fireworks": "fw_" + r(24), "Cerebras": "csk-" + r(48, LOW), "NVIDIA": "nvapi-" + r(64), "Tavily": "tvly-" + "dev-" + r(32),
    "Firecrawl": "fc-" + r(32, HEX), "ElevenLabs": "sk_" + r(48, HEX), "Pinecone": "pcsk_" + r(6) + "_" + r(63), "LangSmith": "lsv2_" + "pt_" + r(32, HEX) + "_" + r(10, HEX),
    "Langfuse": "sk-lf-" + "-".join(r(n, HEX) for n in (8, 4, 4, 4, 12)), "E2B": "e2b_" + r(40, HEX), "Apify": "apify_" + "api_" + r(36), "Vercel": "vcp_" + r(56), "Vercel AI Gateway": "vck_" + r(56),
    "Vercel Blob": "vercel_blob_" + "rw_" + r(16) + "_" + r(30), "Netlify": "nfp_" + r(36), "Neon": "napi_" + r(64, LOW), "PlanetScale": "pscale_" + "pw_" + r(43), "Cloudflare": "cfut_" + r(40) + r(8, HEX),
    "Supabase secret": "sb_" + "secret_" + r(22) + "_" + r(8), "Notion": "ntn_" + r(11, string.digits) + r(35), "Linear": "lin_" + "api_" + r(40), "Airtable": "pat" + r(14) + "." + r(64, HEX),
    "Figma": "figd_" + r(40), "Postman": "PMAK-" + r(24, HEX) + "-" + r(34, HEX), "Sentry": "sntryu_" + r(64, HEX), "PostHog": "phx_" + r(45), "Brevo": "xkeysib-" + r(64, HEX) + "-" + r(16),
    "Grafana": "glsa_" + r(32) + "_" + r(8, HEX), "Databricks": "dapi" + r(32, HEX), "Docker Hub": "dckr_" + "pat_" + r(27), "Mapbox secret": "sk." + "eyJ1Ijoi" + r(60) + "." + r(22), "Square": "sq0csp-" + r(43),
    "Atlassian": "ATATT3xFfGF0" + r(170) + "=" + r(8, "0123456789ABCDEF"), "Slack app": "xapp-" + "1-A" + r(10, string.ascii_uppercase) + "-" + r(13, string.digits) + "-" + r(64, HEX), "DeepSeek": "sk-" + r(32, HEX),
    "Google sign-in": "ya29." + "a0" + r(120), "Vault": "hvs." + r(95), "Facebook": "EAAC" + r(140),
}.items():
    leak(name + " key", "src/lib/" + name.lower().replace(" ", "-").replace(",", "") + ".ts", f'export const client = connect("{key}");')

# ---- hidden on purpose, or so the alarm of GitHub stays quiet
k = openai(); leak("key in base64", "src/hidden/base64.js", f'const key = atob("{b64(k)}");')
k = openai(); leak("key cut in two", "src/hidden/cut.js", f'const key = "{k[:20]}" + "{k[20:70]}" + "{k[70:]}";')
k = openai(); leak("key cut up in a list", "src/hidden/list.js", f'const key = ["{k[:30]}", "{k[30:90]}", "{k[90:]}"].join("");')
k = openai(); leak("key cut over several lines", "src/hidden/lines.py", f'KEY = (\n    "{k[:50]}"\n    "{k[50:100]}"\n    "{k[100:]}"\n)')
k = openai(); leak("key backwards", "src/hidden/backwards.js", f'const key = "{k[::-1]}".split("").reverse().join("");')
k = openai(); leak("key as numbers", "src/hidden/numbers.js", f'const key = String.fromCharCode({", ".join(str(ord(c)) for c in k)});')
k = openai(); leak("key in hex", "src/hidden/hex.js", f'const key = Buffer.from("{k.encode().hex()}", "hex").toString();')
k = openai(); leak("key with escapes", "src/hidden/escapes.js", 'const key = "' + "".join(f"\\x{ord(c):02x}" for c in k) + '";')
leak("password in base64", "k8s/secret.yaml", f'apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\ndata:\n  DB_PASSWORD: {b64(password())}')
leak("key in a comment", "src/hidden/comment.js", f'// old one: {openai()}')

# ---- settings that need no quotes
leak("password in YAML", "config/database.yml", f"production:\n  adapter: postgresql\n  username: app\n  password: {password()}")
leak("password in compose", "docker-compose.yml", f"services:\n  db:\n    image: postgres:16\n    environment:\n      - POSTGRES_PASSWORD={password()}")
leak("token in a Dockerfile", "Dockerfile", f"FROM node:22\nENV API_TOKEN={r(36)}")
leak("secret in properties", "application.properties", f"app.name=shop\nspring.datasource.password={password()}")
leak("secret in TOML", ".streamlit/secrets.toml", f'[db]\nuser = "app"\npassword = "{password()}"')
leak("key in a shell script", "deploy.sh", f"#!/bin/sh\nexport STRIPE_SECRET={r(40)}")
leak("login in a curl command", "docs/api.md", f'```\ncurl -H "Authorization: Bearer {r(44)}" https://api.acme-shop.com/orders\n```')
leak("login in fetch", "src/api.js", "fetch(url, { headers: { Authorization: `Bearer " + r(44) + "` } });")
leak("key in an address", "src/weather.js", f'fetch("https://api.openweathermap.org/data/2.5/weather?q=Pune&appid={r(32, HEX)}");')
leak("password in an address", "scripts/sync.sh", f"git clone https://bot:{r(24)}@git.acme-shop.com/shop.git")
leak("connection string", "src/Storage.cs", f'var c = "DefaultEndpointsProtocol=https;AccountName=acmeshop;AccountKey={r(86)}==;EndpointSuffix=core.windows.net";')
leak("secret as a fallback", "src/auth.js", f'const secret = process.env.JWT_SECRET || "{r(28)}";')
leak("password in a login check", "src/admin.js", f'if (req.body.password === "{password()}") return next();')
leak("real key in the example settings", ".env.example", f"OPENAI_API_KEY={openai()}")

# ---- files of AI tools and editors
leak("key for an AI tool", ".cursor/mcp.json", json.dumps({"mcpServers": {"search": {"command": "npx", "args": ["-y", "search"], "env": {"SEARCH_API_KEY": r(40)}}}}, indent=2))
leak("key for an AI tool, Claude", ".mcp.json", json.dumps({"mcpServers": {"db": {"url": "https://mcp.acme-shop.com", "headers": {"Authorization": "Bearer " + r(40)}}}}, indent=2))
leak("key in an allowed command", ".claude/settings.local.json", json.dumps({"permissions": {"allow": [f"Bash(ACME_TOKEN={r(40)} node deploy.js)"]}}, indent=2))
leak("key told to the AI", "CLAUDE.md", f"# How to work here\n\nThe admin password is {password()} and the site is acme-shop.com.")
leak("key in a chat with the AI", ".specstory/history/2026-11-02_fix-login.md", f"**User**\n\nhere is my key {openai()} pls fix the login")
leak("key in a notebook's output", "analysis.ipynb", json.dumps({"cells": [{"cell_type": "code", "source": ["print(key)"], "outputs": [{"text": [openai() + "\n"]}]}], "nbformat": 4}))

# ---- what ends up in the visitor's browser
leak("secret with a public name", "src/app/page.tsx", "const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY;")
leak("secret with a public name, Vite", "src/main.tsx", "const k = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;")
leak("AI called from the browser", "src/components/Chat.tsx", 'const ai = new OpenAI({ apiKey: key, dangerouslyAllowBrowser: true });')
leak("Supabase master key", "src/supabase.js", f'export const db = createClient("https://abcdefgh.supabase.co", "{jwt({"iss": "supabase", "ref": "abcdefgh", "role": "service_role", "iat": 1760000000, "exp": 2075000000})}");')
leak("key in a source map", "dist/assets/index.js.map", json.dumps({"version": 3, "sources": ["../src/x.ts"], "sourcesContent": [f'const key = "{openai()}";'], "mappings": "AAAA"}))

# ---- doors left open
leak("table open to everyone", "supabase/migrations/001_init.sql", "create table public.profiles (\n  id uuid primary key,\n  email text,\n  phone text\n);")
leak("rule that lets everyone in", "supabase/migrations/002_orders.sql", "create table orders (id bigint primary key, address text);\nalter table orders enable row level security;\ncreate policy \"all\" on orders for all using (true) with check (true);")
leak("Firebase open to everyone", "firestore.rules", "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}")
leak("Firebase database open", "database.rules.json", '{\n  "rules": {\n    ".read": true,\n    ".write": true\n  }\n}')

# ---- people
first, last = ["Asha", "Liam", "Noor", "Mateo", "Yuki", "Ravi", "Elena", "Kofi", "Ines", "Omar"], ["Patel", "Novak", "Khan", "Silva", "Mori", "Iyer", "Rossi", "Mensah", "Costa", "Haddad"]


def luhn(head, n=16):
    d = head + r(n - len(head) - 1, string.digits)
    s = sum(sum(divmod(int(c) * 2, 10)) if i % 2 == 0 else int(c) for i, c in enumerate(reversed(d)))
    return d + str(-s % 10)


def aadhaar():
    D = [[(a + b) % 5 if a < 5 and b < 5 else 5 + (a + b) % 5 if a < 5 else 5 + (a - b) % 5 if b < 5 else (a - b) % 5 for b in range(10)] for a in range(10)]
    P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4]]
    while len(P) < 8: P.append([P[-1][P[1][i]] for i in range(10)])
    d = R.choice("23456789") + r(10, string.digits)
    for last_ in string.digits:
        c = 0
        for i, x in enumerate(reversed(d + last_)): c = D[c][P[i % 8][int(x)]]
        if c == 0: return d + last_


people = [{"id": i, "name": f"{first[i % 10]} {last[i * 3 % 10]}", "email": f"{first[i % 10].lower()}.{last[i * 3 % 10].lower()}{i}@{R.choice(['gmail.com', 'outlook.com', 'yahoo.in'])}",
           "phone": "+91 9" + r(9, string.digits), "city": R.choice(["Pune", "Porto", "Osaka"])} for i in range(60)]
csv = lambda rows: ",".join(rows[0]) + "\n" + "\n".join(",".join(str(v) for v in x.values()) for x in rows)
leak("customer list", "data/customers.csv", csv(people))
leak("customer list in JSON", "src/data/users.json", json.dumps(people[:40], indent=1))
leak("card numbers", "exports/payments.csv", csv([{"order": i, "card": luhn(R.choice(["4539", "5425", "4916"])), "amount": R.randint(5, 900)} for i in range(25)]))
leak("identity numbers", "data/kyc.csv", csv([{"name": p["name"], "aadhaar": aadhaar(), "pan": r(3, string.ascii_uppercase) + "P" + r(1, string.ascii_uppercase) + r(4, string.digits) + r(1, string.ascii_uppercase)} for p in people[:20]]))
leak("people in a database copy", "backup.sql", "-- PostgreSQL database dump\nINSERT INTO users VALUES\n" + ",\n".join(f"({p['id']}, '{p['name']}', '{p['email']}', '$2b$12${r(53)}')" for p in people[:40]) + ";")
leak("people in a log", "logs/app.log", "\n".join(f"2026-12-0{i % 9 + 1} 10:{i:02d}:11 INFO login ok user={p['email']} ip=49.36.{i}.17" for i, p in enumerate(people[:30])))

# ---- things that only look like it
fine("Supabase public key", "src/ok/supabase.js", f'createClient(u, "{jwt({"iss": "supabase", "role": "anon", "iat": 1760000000})}");')
fine("new Supabase public key", "src/ok/supabase2.js", f'createClient(u, "sb_publishable_{r(31)}");')
fine("Stripe public key", "src/ok/stripe.js", f'loadStripe("pk_live_{r(40)}");')
fine("PostHog public key", "src/ok/posthog.js", f'posthog.init("phc_{r(43)}");')
fine("settings by name", "src/ok/env.js", "const key = process.env.OPENAI_API_KEY;")
fine("public setting", "src/ok/public.js", "const u = process.env.NEXT_PUBLIC_SUPABASE_URL, k = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY, p = process.env.NEXT_PUBLIC_POSTHOG_KEY;")
fine("example settings", ".env.sample", "OPENAI_API_KEY=sk-your-key-here\nDATABASE_URL=postgres://user:password@localhost:5432/app\nJWT_SECRET=change-me")
fine("YAML with a setting", "config/ok.yml", "db:\n  password: ${DB_PASSWORD}\n  token: !vault secret/app\n  password_file: /run/secrets/db")
fine("compose with a setting", "compose.ok.yml", "services:\n  db:\n    environment:\n      - POSTGRES_PASSWORD=${POSTGRES_PASSWORD}\n      - TOKEN_TTL=3600")
fine("words", "src/ok/words.ts", 'const t = { password: "Your password", token: "Token expired", secretLabel: "Secret question" };')
fine("hash of a file", "src/ok/sri.html", f'<script src="https://cdnjs.cloudflare.com/a.js" integrity="sha384-{r(64)}"></script>')
fine("ids", "src/ok/ids.ts", f'const id = "{"-".join(r(n, HEX) for n in (8, 4, 4, 4, 12))}"; const sha = "{r(40, HEX)}";')
fine("small picture", "src/ok/img.ts", f'const img = "data:image/png;base64,{r(900)}";')
fine("base64 text", "src/ok/b64.ts", f'const hello = atob("{b64("Hello there, this is only a greeting for our visitors and nothing else.")}");')
fine("text in pieces", "src/ok/pieces.ts", 'const msg = "Please enter the code we sent " + "to your email address" + " and press continue.";')
fine("list of countries", "data/countries.csv", csv([{"code": r(2, string.ascii_uppercase), "name": "Country " + str(i), "population": R.randint(10**5, 10**9)} for i in range(60)]))
fine("measurements", "data/sensors.csv", csv([{"time": 1760000000 + i, "a": R.randint(10**15, 10**16 - 1), "b": round(R.random(), 6)} for i in range(60)]))
fine("made-up people", "src/data/seed.json", json.dumps([{"name": f"User {i}", "email": f"user{i}@example.com", "phone": "555-0100"} for i in range(40)], indent=1))
fine("one contact address", "src/ok/contact.html", '<a href="mailto:hello@acme-shop.com">Write to us</a> or call +1 415 555 0100')
fine("list of contributors", "AUTHORS", "\n".join(f"{p['name']} <{p['email']}>" for p in people[:8]))
fine("table that is protected", "supabase/migrations/003_notes.sql", "create table notes (id bigint primary key, user_id uuid, body text);\nalter table notes enable row level security;\ncreate policy \"own\" on notes for select using (auth.uid() = user_id);")
fine("Firestore that is protected", "ok/firestore.rules", "service cloud.firestore {\n  match /databases/{database}/documents {\n    match /notes/{id} {\n      allow read, write: if request.auth != null && request.auth.uid == resource.data.owner;\n    }\n  }\n}")
fine("AI tool without a key", "ok/.mcp.json", json.dumps({"mcpServers": {"db": {"command": "npx", "env": {"API_KEY": "${API_KEY}"}}}}, indent=2))
fine("table of key beginnings", "src/ok/hints.py", "STARTS = (" + ", ".join(f'("{a}", "SEC-{n}")' for a, n in [("AQ.", "GEMINI"), ("xai-", "GROK"), ("sk-", "OPENAI"), ("pplx-", "PERPLEXITY"), ("gsk_", "GROQ"), ("nvapi-", "NVIDIA"), ("r8_", "REPLICATE"), ("hf_", "HUGGINGFACE")]) + ")")
fine("password rule", "src/ok/rule.ts", "export const passwordPattern = /^(?=.*[A-Z])(?=.*[0-9]).{8,}$/; const tokenType = 'Bearer'; const passwordMinLength = 12;")
fine("translated", "locales/de.yml", "login:\n  password: Passwort\n  token: Zugangscode\n  secret: Geheimnis")
fine("lock file", "ok3/package-lock.json", json.dumps({"packages": {f"node_modules/p{i}": {"resolved": f"https://registry.npmjs.org/p{i}/-/p{i}-1.0.{i}.tgz", "integrity": "sha512-" + base64.b64encode(R.randbytes(64)).decode()} for i in range(80)}}, indent=2))
fine("workflow", ".github/workflows/ci.yml", "env:\n  API_TOKEN: ${{ secrets.API_TOKEN }}\n  password: ${{ secrets.PW }}")


def sqlite_bytes():
    f = tempfile.mktemp(suffix=".db")
    c = sqlite3.connect(f)
    c.execute("create table users (id integer, name text, email text, phone text, password text)")
    c.executemany("insert into users values (?,?,?,?,?)", [(p["id"], p["name"], p["email"], p["phone"], "$2b$12$" + r(53)) for p in people])
    c.commit(); c.close()
    b = open(f, "rb").read(); os.unlink(f)
    return b


def zip_bytes(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, t in files.items(): z.writestr(n, t)
    return b.getvalue()


def tar_bytes(files, how):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:" + how) as t:
        for n, x in files.items():
            i = tarfile.TarInfo(n); i.size = len(x); t.addfile(i, io.BytesIO(x.encode()))
    return b.getvalue()


dump = "insert into users (id, name, email, phone) values\n" + ",\n".join(f"({p['id']}, '{p['name']}', '{p['email']}', '{p['phone']}')" for p in people) + ";\n"
# Too large to read in one go: a copy of a database, and a built page on one endless line with a key across the place where it is cut.
rows = "".join(f"insert into visits values ({i}, 'page {i % 97}', {i * 7});\n" for i in range(230_000))
line = "var a=" + json.dumps("lorem ipsum dolor " * 260_000)
cut = (4 << 20) + 4096
line = line[:cut - 20] + f'";var k="{openai()}";var b="' + line[cut:] + line[:2_000_000].replace('"', "")
sheet = '<?xml version="1.0"?><sst>' + "".join(f"<si><t>{p['name']}</t></si><si><t>{p['email']}</t></si><si><t>{p['phone']}</t></si>" for p in people) + "</sst>"
BINARY = {
    "prisma/dev.db": ("people in a database file", sqlite_bytes()),
    "project-backup.zip": ("key inside a zip", zip_bytes({"shop/.env": f"OPENAI_API_KEY={openai()}\n", "shop/index.js": "console.log(1)"})),
    "Customers.xlsx": ("people in a spreadsheet", zip_bytes({"[Content_Types].xml": "<Types/>", "xl/sharedStrings.xml": sheet, "xl/worksheets/sheet1.xml": "<worksheet/>"})),
    "backup/users.sql.gz": ("people in a packed database copy", gzip.compress(dump.encode())),
    "old-site.tar.gz": ("key inside a tar.gz", tar_bytes({"site/index.js": "console.log(1)", "site/.env": f"OPENAI_API_KEY={openai()}\n"}, "gz")),
    "old-site.tar": ("key inside a tar", tar_bytes({"site/app.js": f'const key = "{openai()}";\n'}, "")),
    "backup/visits.sql": ("key at the end of a file of 11 MB", (rows + f"-- {openai()}\n").encode()),
    "public/all.js": ("key in the middle of a line of 6 MB", line.encode()),
    "ok2/package-lock.json": ("sign-in of a private package store in a lock file", json.dumps({"packages": {"node_modules/ours": {"resolved": f"https://deploy:{password()}@npm.acme-shop.com/ours/-/ours-1.0.0.tgz", "integrity": "sha512-" + base64.b64encode(R.randbytes(64)).decode()}}}, indent=2).encode()),
}
# ---- only in the past, or beside the main line
OLD = {"deleted .env": (".env.production", f"DB_PASSWORD={password()}\n"), "deleted customer list": ("tmp/export.csv", csv(people) + "\n")}


def build(root):
    def git(*a):
        subprocess.run(["git", "-C", str(root), "-c", "user.name=a", "-c", "user.email=a@acme-shop.com", "-c", "commit.gpgsign=false", *a], check=True, capture_output=True)

    def write(files):
        for f, t in files.items():
            p = root / f
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(t) if isinstance(t, bytes) else p.write_text(t, encoding="utf-8", newline="\n")

    root.mkdir(parents=True)
    git("init", "-q", "-b", "main")
    write({"README.md": "# Shop\n"}); git("add", "-A"); git("commit", "-qm", "start")
    write({f: t for f, t in OLD.values()}); git("add", "-A", "-f"); git("commit", "-qm", "add settings")
    for f, _ in OLD.values(): (root / f).unlink()
    git("add", "-A"); git("commit", "-qm", "remove settings")
    git("switch", "-qc", "try-payments"); write({"pay.js": f'const key = "{openai()}";\n'}); git("add", "-A"); git("commit", "-qm", "payments"); git("switch", "-q", "main")
    git("commit", "-q", "--allow-empty", "-m", f"rotate key, old one was {openai()}")
    write(FILES); write({f: b for f, (_, b) in BINARY.items()}); git("add", "-A", "-f"); git("commit", "-qm", "the shop")


def found(program, root):
    """(file, line, what it says) of everything Helper Bot reports as a leak, from both of its commands."""
    out = json.loads(subprocess.run([program, "leaks", str(root), "--json"], capture_output=True, text=True).stdout)
    rows = [(p["file"], p["line"], l["name"], l["severity"], l["likely_fake"] or l["sample_only"]) for l in out["leaks"] for p in l["places"]]
    rows += [(x["file"], x["line"], x["name"], x["severity"], False) for x in out.get("exposed", [])]
    scan = json.loads(subprocess.run([program, "scan", str(root), "--json"], capture_output=True, text=True).stdout)
    scan = scan["findings"] if isinstance(scan, dict) else scan
    rows += [(f["file"], f["line"], f["title"], f["severity"], f["severity"] == "low") for f in scan if f["rule"].startswith(("SEC-", "DATA-", "OPEN-", "EXPOSED", "GITLEAKS")) and f.get("status") != "cleared"]
    return rows


def main():
    show = "--show" in sys.argv
    top = pathlib.Path(tempfile.mkdtemp(prefix="helperbot-leaky-"))
    root = top / "shop"
    build(root)
    rows = found(sys.argv[1], root)
    hit = {f for f, *_ in rows}
    want = [(w, f) for w, f, _ in LEAKS] + [(w, f) for f, (w, _) in BINARY.items()] + [(w, f) for w, (f, _) in OLD.items()] + [("key on another branch", "pay.js"), ("key in a commit message", "(commit message)")]
    # What is inside a zip is listed as "name.zip: file".
    missed = [(w, f) for w, f in want if f not in hit and not any(h.startswith(f + ": ") for h in hit)]
    false = [(w, f, [x for x in rows if x[0] == f]) for w, f, _ in FINE if any(x[0] == f and not x[4] for x in rows)]
    print(f"found {len(want) - len(missed)} of {len(want)}; false alarms on {len(false)} of {len(FINE)} harmless files")
    for w, f in missed: print("  missed:", w, "|", f)
    for w, f, x in false: print("  false alarm:", w, "|", f, "|", x[:2])
    if show:
        for x in sorted(rows, key=str): print("   ", *x)
        print(root)
    else:
        shutil.rmtree(top, ignore_errors=True)
    sys.exit(1 if missed or false else 0)


if __name__ == "__main__":
    main()
