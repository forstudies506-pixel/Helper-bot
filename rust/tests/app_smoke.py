"""Use the finished app the way a person does, on a real Windows, Mac or Linux computer.

    python3 app_smoke.py PROGRAM [ARGS...]

It starts the app, opens the page's address, scans two small projects from folders, runs the real test on both,
puts the repairs into the folder, takes them out again and quits. Needs git, Node.js and Python 3.9 or newer.
"""
import hashlib, json, os, pathlib, platform, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

START = sys.argv[1:]
TOP = pathlib.Path(tempfile.mkdtemp(prefix="helperbot smoke "))  # a space, because people's folders have them
HOME = TOP / "home"
ENV = dict(os.environ, HELPERBOT_HOME=str(HOME), HELPERBOT_NO_BROWSER="1")

SHOP = {
    "package.json": json.dumps({"name": "shop", "version": "1.0.0", "main": "server.js", "scripts": {"test": "node --test", "start": "node server.js"}, "dependencies": {"express": "^4.21.0"}}),
    "server.js": """const express = require('express');
const { exec } = require('child_process');
const { price } = require('./price');
const app = express();
app.get('/', (req, res) => res.sendFile(__dirname + '/index.html'));
app.get('/api/price', (req, res) => res.json({ price: price(3) }));
app.get('/api/ping', (req, res) => exec('ping -c 1 ' + req.query.host, (e, out) => res.send(String(out))));
app.get('/hello', (req, res) => res.send('<h1>Hello ' + req.query.name + '</h1>'));
if (require.main === module) app.listen(process.env.PORT || 3000, () => console.log('listening'));
module.exports = app;
""",
    "price.js": "exports.price = (n) => n * 2;\n",
    "index.html": "<!doctype html><title>Shop</title>" + "<p>One of our many fine things.</p>\n" * 300,
    "test/price.test.js": "const test = require('node:test'); const assert = require('assert'); const { price } = require('../price');\ntest('price doubles', () => assert.strictEqual(price(2), 4));\ntest('zero is free', () => assert.strictEqual(price(0), 0));\n",
}
NOTES = {
    "requirements.txt": "flask>=3\n",
    "app.py": """import os, sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/")
def home():
    return "<title>Notes</title>" + "<p>A note about something.</p>" * 200

@app.route("/note")
def note():
    db = sqlite3.connect(":memory:")
    db.execute("create table notes (id integer, body text)")
    return str(db.execute("select body from notes where id = '%s'" % request.args.get("id", "1")).fetchall())

if __name__ == "__main__":
    app.run(port=int(os.environ.get("PORT", 5000)), debug=True)
""",
    "tests/test_app.py": "import os, sys\nsys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))\nimport pytest\nfrom app import app\n\n\ndef test_home():\n    assert b'Notes' in app.test_client().get('/').data\n\n\ndef test_note():\n    assert app.test_client().get('/note?id=1').data == b'[]'\n",
}


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


WEB = urllib.request.build_opener(Stay, urllib.request.ProxyHandler({}))


def go(method, url, body=None, wait=60, **head):
    q = urllib.request.Request(url, method=method, data=None if body is None else json.dumps(body).encode(), headers={k.replace("_", "-"): v for k, v in head.items()})
    try:
        r = WEB.open(q, timeout=wait)
    except urllib.error.HTTPError as e:
        r = e
    return r.status, dict(r.headers), r.read()


def start():
    # Not captured: on Windows the app would hold on to the pipe and this would wait for it.
    subprocess.run(START, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)
    until = time.time() + 40
    while time.time() < until:
        try:
            v = json.loads((HOME / "running.json").read_text())
            s, _, b = go("POST", f"http://127.0.0.1:{v['port']}/api/app/open", {}, X_Helperbot_Key=v["key"])
            if s == 200:
                return json.loads(b)["url"], v["port"]
        except (OSError, ValueError):
            pass
        time.sleep(0.3)
    log = HOME / "log.txt"
    raise SystemExit(f"::error::The app did not start. {log.read_text() if log.exists() else 'no log'}")


def prints(folder):
    return {p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.rglob("*") if p.is_file()}


def check(name, ok, more=""):
    print(("ok    " if ok else "FAIL  ") + name, more)
    if not ok:
        print(f"::error::{platform.system()}: {name} {more}")
        FAILED.append(name)


FAILED = []
began = time.time()
url, port = start()
BASE = f"http://127.0.0.1:{port}"
print("started in", round(time.time() - began, 1), "s")
check("a stranger gets nothing", go("GET", BASE + "/")[0] == 403)
s, h, _ = go("GET", url)
COOKIE = {"Cookie": h.get("Set-Cookie", "").split(";")[0]}
OURS = dict(COOKIE, Origin=BASE)
check("the address opens it once", s == 303 and go("GET", url)[0] == 403)
check("the page is there", b"Helper Bot" in go("GET", BASE + "/", **COOKIE)[2])
check("another page can't use it", go("POST", BASE + "/api/app/quit", {}, **dict(COOKIE, Origin="http://127.0.0.1:3000"))[0] == 403)

for name, files in (("My shop", SHOP), ("notes", NOTES)):
    root = TOP / "projects" / name
    for f, t in files.items():
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        (root / f).write_text(t, encoding="utf-8", newline="\n")
    before = prints(root)
    s, _, b = go("POST", BASE + "/api/jobs", {"url": str(root)}, **OURS)
    check(f"{name}: the folder is taken", s == 202, b.decode()[:200])
    job = f"{BASE}/api/jobs/{json.loads(b)['id']}"

    def wait(while_):
        while while_(j := json.loads(go("GET", job, **COOKIE)[2])):
            time.sleep(0.3)
        return j

    j = wait(lambda j: j["status"] == "running")
    check(f"{name}: it was read", j["status"] == "awaiting_profile", str(j.get("error")))
    go("POST", job + "/profile", {"profile": j["detection"]["detected"], "host": "unknown"}, **OURS)
    j = wait(lambda j: j["status"] == "running")
    check(f"{name}: it was repaired", j["status"] == "done", str(j.get("error")))
    was, now = j["result"]["compare"]["safety"]["problems"]
    check(f"{name}: there are fewer problems", now < was, f"{was} -> {now}")
    began = time.time()
    go("POST", job + "/try", {}, **OURS)
    j = wait(lambda j: j["trial"]["state"] == "running")
    t = j["result"]["compare"]["trial"] or {}
    short = json.dumps({"steps": j["trial"]["steps"], "error": j["trial"].get("error"), "trial": t})[:1500]
    check(f"{name}: the real test ran", j["trial"]["state"] == "done" and len(t.get("suites", [])) == 1 and len(t.get("pages", [])) >= 1, "" if t.get("pages") else short)
    check(f"{name}: the same tests pass", all(x["before"]["passed"] == 2 == x["after"]["passed"] for x in t.get("suites", [])))
    check(f"{name}: it sends the protections now", bool(t.get("headers")) and t["headers"][1] > t["headers"][0], str(t.get("headers")))
    check(f"{name}: nothing had to be taken back", not j["result"]["compare"]["check"]["undone"], str(j["result"]["compare"]["check"]["undone"]))
    print("      tested in", round(time.time() - began, 1), "s")
    check(f"{name}: the folder was only read", prints(root) == before)
    s, _, b = go("POST", job + "/put", {}, **OURS)
    put = json.loads(b)
    check(f"{name}: the repairs go into the folder", s == 200 and prints(root) != before, b.decode()[:200])
    s, _, b = go("POST", BASE + "/api/app/undo", {"id": put.get("id")}, **OURS)
    check(f"{name}: and come out again", s == 200 and prints(root) == before, b.decode()[:200])

# The window for choosing a folder can't be clicked from here, but it has to open and wait.
try:
    s, _, b = go("POST", BASE + "/api/app/folder", {}, wait=8, **OURS)
    print(f"::notice::{platform.system()}: the window for choosing a folder answered at once: {s} {b.decode()[:200]}")
except OSError:
    print(f"::notice::{platform.system()}: the window for choosing a folder opens")

again, port2 = start()
check("a second start finds the first", port2 == port and again != url)
quit_said = go("POST", BASE + "/api/app/quit", {}, **OURS)[0]
# A slow computer needs a moment to tidy up.
for _ in range(60):
    if not (HOME / "running.json").exists() and not (HOME / "work").exists(): break
    time.sleep(0.5)
check("quit leaves nothing running", not (HOME / "running.json").exists() and not (HOME / "work").exists(), f"{quit_said} {[p.name for p in HOME.iterdir()]}")
shutil.rmtree(TOP, ignore_errors=True)
if not FAILED:
    print(f"::notice::{platform.system()} {platform.machine()}: the app works from start to quit")
sys.exit(1 if FAILED else 0)
