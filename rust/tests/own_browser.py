"""The website in Firefox, Safari's engine and Chrome: a scan that runs in the browser itself, connecting GitHub,
picking a private project, sending the repairs as a pull request, and finding it all again after a reload.
GitHub is played by fake_github.py, so no account is needed.

    python3 own_browser.py PROGRAM
"""
import json, os, pathlib, socket, subprocess, sys, tempfile, time, urllib.request, zipfile

from playwright.sync_api import sync_playwright

HERE, PROGRAM = pathlib.Path(__file__).parent, os.path.abspath(sys.argv[1])
GH, WEB = 8378, 8379
SHOP = {
    "package.json": '{\n  "name": "brew",\n  "dependencies": { "express": "^4.21.0", "mysql2": "^3.0.0" }\n}\n',
    "db.js": "module.exports = require('mysql2').createPool({});\n",
    "server.js": "const express = require('express');\nconst db = require('./db');\nconst app = express();\napp.use(express.json());\napp.use(express.static('public'));\n"
                 "app.get('/u', (req, res) => db.query('SELECT * FROM users WHERE id = ' + req.query.id, (e, rows) => res.json(rows)));\napp.listen(3000);\n",
    "public/index.html": "<!doctype html><title>Brew</title><style>body{margin:0;font:18px/1.6 Georgia,serif;background:#fff8ef;color:#3a2413}header{padding:60px 80px;background:linear-gradient(120deg,#6b3b17,#c98a4b);color:#fff}"
                         "h1{font-size:72px;margin:0}main{display:grid;grid-template-columns:repeat(3,1fr);gap:28px;padding:50px 80px}article{background:#fff;border-radius:16px;padding:26px;box-shadow:0 8px 30px rgba(90,50,20,.14)}"
                         "button{background:#6b3b17;color:#fff;border:0;border-radius:99px;padding:12px 26px;font:inherit}</style><header><h1>Brew shop</h1><p>Fresh beans, roasted every morning in our own small kitchen.</p></header>"
                         "<main><article><h2>House blend</h2><p>Dark chocolate and nuts, good with milk.</p><button>Add to basket</button></article><article><h2>Yirgacheffe</h2><p>Light, floral, a little lemon.</p><button>Add to basket</button></article>"
                         "<article><h2>Decaf</h2><p>For the evening. Nobody will notice.</p><button>Add to basket</button></article></main><script>document.title='ran'</script>\n",
    "public/ads.js": "console.log('basket');\n",
    "deploy.sh": "#!/bin/sh\nexport DB_PASSWORD=" + "kq83" + "Hs92mXw\nnode server.js\n",
}


def project(root, extra):
    def git(*a): subprocess.run(["git", "-C", str(root), "-c", "user.name=a", "-c", "user.email=a@acme-shop.com", "-c", "commit.gpgsign=false", *a], check=True, capture_output=True)
    for f, t in {**SHOP, **extra}.items():
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        (root / f).write_text(t, newline="\n")
    (root / "deploy.sh").chmod(0o755)
    git("init", "-q", "-b", "main"); git("add", "-A"); git("commit", "-qm", "first")
    (root / "old.env").write_text("STRIPE_KEY=" + "sk_" + "live_" + "h7Kq92xLm4zPw81cAbTy\n"); git("add", "-A", "-f"); git("commit", "-qm", "settings")
    (root / "old.env").unlink(); git("add", "-A"); git("commit", "-qm", "remove settings")


def up(port):
    for _ in range(100):
        try: socket.create_connection(("127.0.0.1", port), 1).close(); return
        except OSError: time.sleep(0.1)
    raise SystemExit(f"nothing answers on port {port}")


def state(v=None):
    r = urllib.request.Request(f"http://127.0.0.1:{GH}/_state", json.dumps(v).encode() if v else None)
    return json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r))


top = pathlib.Path(tempfile.mkdtemp(prefix="helperbot-web-"))
project(top / "sam" / "brew", {}); project(top / "sam" / "secret-brew", {"note.txt": "private\n"}); project(top / "acme" / "brew", {})
(top / "private.txt").write_text("sam/secret-brew\n")
env = {**os.environ, "HELPERBOT_GITHUB_APP": "Iv23liTest:helper-bot-test", "HELPERBOT_GITHUB_SITE": f"http://127.0.0.1:{GH}", "NO_PROXY": "127.0.0.1"}
running = [subprocess.Popen([sys.executable, str(HERE / "fake_github.py"), str(GH), str(top)]), subprocess.Popen([PROGRAM, "serve", "--addr", f"127.0.0.1:{WEB}"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
failed = False
SHOTS = os.environ.get("SHOTS")
try:
    up(GH); up(WEB)
    with sync_playwright() as p:
        for name in os.environ.get("BROWSERS", "firefox,webkit,chromium").split(","):
            for size in ({"width": 1280, "height": 860}, {"width": 390, "height": 844}):
                state({"left": 60, "polls": 0, "pulls": [], "installed": True})
                chrome = {"executable_path": os.environ["CHROME"], "args": ["--no-sandbox"]} if name == "chromium" and os.environ.get("CHROME") else {}
                browser = p[name].launch(**chrome)
                ctx = browser.new_context(viewport=size)
                # Everything for GitHub goes to the stand-in. The page itself doesn't know.
                def on(route, base):
                    u = route.request.url.split("/", 3)[3]
                    r = route.fetch(url=f"http://127.0.0.1:{GH}{base}/{u}", timeout=60000)
                    route.fulfill(response=r)
                ctx.route("https://api.github.com/**", lambda r: on(r, ""))
                # An ad blocker stops files with such names. They have to arrive all the same.
                ctx.route("https://raw.githubusercontent.com/**", lambda r: r.abort() if r.request.url.endswith("/ads.js") else on(r, "/raw"))
                ctx.route("https://github.com/**", lambda r: r.fulfill(body="GitHub", content_type="text/html"))
                ctx.add_init_script("try{const p=JSON.parse(localStorage.getItem('helperbot-prefs')||'{}');p.opening='never';localStorage.setItem('helperbot-prefs',JSON.stringify(p))}catch{}")
                page = ctx.new_page()
                errors, seen, ours = [], [], []
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
                page.on("request", lambda r: ours.append(r.url) if f":{WEB}/api/jobs" in r.url else None)
                shot = lambda n: page.screenshot(path=f"{SHOTS}/{name}-{size['width']}-{n}.png", full_page=True) if SHOTS else None
                def results():
                    page.click(".pc-go", timeout=90000)
                    page.click("#skip:not(.hidden)", timeout=90000)
                    page.wait_for_selector("#result:not(.hidden)", timeout=90000)
                    page.wait_for_timeout(600)
                try:
                    page.goto(f"http://127.0.0.1:{WEB}/")
                    page.fill("#url", "https://github.com/acme/brew")
                    page.click("#go")
                    page.wait_for_selector(".own-page.in", timeout=60000)
                    frame = page.frames[-1]
                    if frame.locator("h1").inner_text(timeout=5000) != "Brew shop" or frame.title() == "ran": errors.append("the page preview is wrong: " + frame.title())
                    shot("working")
                    results()
                    page.wait_for_timeout(1500); shot("results")
                    if not page.locator("#next-keys .next-t").inner_text().startswith("Replace"): errors.append("the first step isn't about the keys")
                    if page.locator("#send:not(.hidden)").count() == 0: errors.append("no offer to send the repairs before connecting")
                    with page.expect_download() as d: page.click("#download")
                    with zipfile.ZipFile(d.value.path()) as z:
                        if not any(n.endswith("public/ads.js") and z.read(n) == SHOP["public/ads.js"].encode() for n in z.namelist()): errors.append("a file with an unlucky name is missing from the repaired copy")
                    if not d.value.suggested_filename.endswith("-helperbot-applied.zip"): errors.append("the download is called " + d.value.suggested_filename)
                    seen.append("own scan: " + page.locator("#verdict").inner_text())
                    page.reload(); page.wait_for_selector("#result:not(.hidden)", timeout=20000)
                    with page.expect_download() as d: page.click("#download")
                    seen.append("still there after a reload")
                    # Connect, pick a private project, send the repairs.
                    page.goto(f"http://127.0.0.1:{WEB}/#scan"); page.evaluate("sessionStorage.clear()"); page.reload()
                    page.wait_for_timeout(500); shot("home")
                    page.click("#git .primary")
                    page.wait_for_selector("#connect[open]")
                    page.locator("#connect-code", has_text="WDJB-MJHT").wait_for(timeout=10000)
                    shot("code")
                    page.wait_for_selector("#connect:not([open])", state="attached", timeout=20000)
                    page.locator("#git li", has_text="secret-brew").locator("button").wait_for(timeout=10000)
                    shot("connected")
                    page.locator("#git li", has_text="secret-brew").locator("button").click()
                    results()
                    page.click("#send"); page.click("#get-note button:has-text('Yes')")
                    page.locator("#get-note", has_text="pull request #1").wait_for(timeout=15000)
                    shot("sent")
                    pulls = state()["pulls"]
                    git = lambda *a: subprocess.run(["git", "-C", str(top / "sam" / "secret-brew"), *a], capture_output=True, text=True).stdout
                    branch = pulls[0]["head"]
                    if "process.env" not in git("show", branch + ":server.js") + git("show", branch + ":db.js") and "?" not in git("show", branch + ":server.js"): errors.append("the repair isn't in the branch")
                    if "100755" not in git("ls-tree", branch, "deploy.sh"): errors.append("a script lost its right to run")
                    if git("rev-list", "--count", f"main..{branch}").strip() != "1": errors.append("the branch isn't one commit ahead")
                    seen.append(f"private project, sent as {branch}")
                    page.click(".tabs [data-view=settings]")
                    page.locator("#settings-list button", has_text="Disconnect").click()
                    page.click(".tabs [data-view=scan]")
                    page.locator("#git .primary", has_text="Connect").wait_for(timeout=5000)
                    if page.evaluate("localStorage.getItem('helperbot-github')"): errors.append("the key is still here after disconnecting")
                    # What can go wrong.
                    state({"left": 0})
                    page.fill("#url", "acme/brew"); page.click("#go")
                    page.locator("#run-error", has_text="Use our server instead").wait_for(timeout=15000)
                    state({"left": 60})
                    page.fill("#url", "sam/secret-brew"); page.click("#go")
                    page.locator("#run-error", has_text="Connect GitHub").wait_for(timeout=15000)
                    seen.append("says what to do when something is in the way")
                    if ours: errors.append("our server was asked about a project: " + ours[0])
                    over = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                    if over > 0: errors.append(f"the page is {over} px too wide")
                except Exception as e:
                    errors.append(str(e)[:500]); shot("failed")
                    try: errors.append("what the page knew: " + str(page.evaluate("async () => ({ screen: sessionStorage.getItem('helperbot-screen'), saved: await Promise.race([Saved.all().then((a) => a.map((r) => r.repo), String), new Promise((ok) => setTimeout(() => ok('no answer'), 3000))]), said: document.getElementById('run-error').innerText })")))
                    except Exception: pass
                expected = ("403", "404", "422", "401")  # answers of GitHub that the page handles; browsers still print them
                errors = [e for e in errors if not ("Failed to load resource" in e and any(c in e for c in expected))]
                failed |= bool(errors)
                print(name, size["width"], "; ".join(seen), "| errors:", errors or "none", flush=True)
                browser.close()
finally:
    for r in running: r.terminate()
sys.exit(1 if failed else 0)
