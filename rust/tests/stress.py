"""Treat the website badly and see whether it still serves everyone else. Only ever aimed at a server this file starts itself.

    python3 stress.py PROGRAM
"""
import json, os, pathlib, resource, socket, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request

PROGRAM, PORT = os.path.abspath(sys.argv[1]), 8393
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
failed = []


def start():
    top = tempfile.mkdtemp(prefix="helperbot-stress-")
    env = {**os.environ, "HELPERBOT_WORKDIR": top, "HELPERBOT_MAX_CONNECTIONS": "300", "RENDER": "true"}
    p = subprocess.Popen([PROGRAM, "serve", "--addr", f"127.0.0.1:{PORT}"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024)))
    for _ in range(100):
        try: socket.create_connection(("127.0.0.1", PORT), 1).close(); return p
        except OSError: time.sleep(0.1)
    raise SystemExit("the server didn't start")


# The attacker has another address than the visitors who still want to be served.
def conn(who="127.0.0.2"): s = socket.create_connection(("127.0.0.1", PORT), 3, source_address=(who, 0)); s.settimeout(3); return s
def get(path="/healthz", ip="9.9.9.9", timeout=4, **k):
    t = time.time()
    try:
        r = op.open(urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", headers={"CF-Connecting-IP": ip, **k.pop("headers", {})}, **k), timeout=timeout); return r.status, r.read(), time.time() - t
    except urllib.error.HTTPError as e: return e.code, e.read(), time.time() - t
    except Exception as e: return 0, str(e).encode(), time.time() - t
def memory(p): return int([l for l in open(f"/proc/{p.pid}/status") if l.startswith("VmRSS")][0].split()[1]) / 1024 if os.path.exists(f"/proc/{p.pid}/status") else 0


def test(name, run):
    p = start()
    held = []
    try:
        say = run(p, held) or ""
        alive = p.poll() is None
        code, _, took = get()
        ok = alive and code == 200 and took < 2 and not say.startswith("NO")
        print(("ok   " if ok else "FAIL ") + f"{name}: {'others are served in %.0f ms' % (took * 1000) if code == 200 else 'NOBODY IS SERVED ANY MORE' if alive else 'THE SERVER CRASHED'}, {memory(p):.0f} MB. {say}", flush=True)
        if not ok: failed.append(name)
    finally:
        for s in held:
            try: s.close()
            except OSError: pass
        p.kill(); p.wait()


def huge(p, held):
    for n in (10**11, 10**15, 2**64 - 1, 10**30):
        try: s = conn()
        except OSError: return
        s.sendall(f"POST /api/jobs HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {n}\r\n\r\n{{}}".encode())
        try: s.recv(200)
        except OSError: pass
        s.close()
    time.sleep(1)
def endless(p, held):
    s, sent = conn(), 0
    s.sendall(b"GET / HTTP/1.1\r\nX-A: ")
    try:
        for _ in range(600): s.sendall(b"a" * 200_000); sent += 200_000
    except OSError: pass
    s.close()
    return f"took in {sent / 1e6:.0f} MB of one header" if sent < 20e6 else f"NO LIMIT: took in {sent / 1e6:.0f} MB of one header"
def idle(p, held):
    for i in range(900):
        try: s = conn(); s.sendall(b"GET / HTTP/1.1\r\nX-Slow: "); held.append(s)
        except OSError: break
    time.sleep(2)
    return f"{len(held)} visitors held a line open without asking anything"
def slow_body(p, held):
    for i in range(40): s = conn(); s.sendall(b"POST /api/jobs HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 5000\r\n\r\n{"); held.append(s)
    time.sleep(1)
def slow_reader(p, held):
    for i in range(100):
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096); s.bind(("127.0.0.2", 0)); s.connect(("127.0.0.1", PORT)); s.sendall(b"GET /static/engine.wasm HTTP/1.1\r\nHost: x\r\n\r\n"); held.append(s)
    time.sleep(1)
def flood(p, held):
    codes, lock = {}, threading.Lock()
    def one():
        for _ in range(250):
            c = get("/api/config", ip="6.6.6.6")[0]
            with lock: codes[c] = codes.get(c, 0) + 1
    ts = [threading.Thread(target=one) for _ in range(12)]; [t.start() for t in ts]; [t.join() for t in ts]
    return ("" if codes.get(429) else "NO LIMIT for one visitor: ") + f"3000 questions from one visitor, answers: {codes}"
def many_visitors(p, held):
    for i in range(30000 // 50): threading.Thread(target=lambda i=i: [get("/healthz", ip=f"10.{i % 250}.{j}.{i // 250}", timeout=10) for j in range(50)]).start() if i % 20 else [get("/healthz", ip=f"10.{i % 250}.{j}.{i // 250}") for j in range(50)]
    time.sleep(2)
    return "30,000 different visitors"
def lined_up(p, held):
    s = conn(); n = 0
    try:
        for _ in range(400): s.sendall(b"GET /static/app.js HTTP/1.1\r\nHost: x\r\n\r\n" * 500); n += 500
    except OSError: pass
    held.append(s); time.sleep(1)
    return f"{n} questions lined up on one connection without reading an answer"
def no_handles(p, held):
    """Connections from many addresses until the system gives out no more file handles."""
    for i in range(1200):
        try: s = conn(f"127.0.1.{i % 200 + 1}"); s.sendall(b"GET"); held.append(s)
        except OSError: break
    time.sleep(1)
    for s in held: s.close()
    held.clear(); time.sleep(1)
def two_lengths(p, held):
    answers = []
    for head in ("Content-Length: 5\r\nContent-Length: 6", "Content-Length: 5\r\nTransfer-Encoding: chunked", "Content-Length: -1", "Content-Length: 5x"):
        s = conn(); s.sendall(f"POST /api/jobs HTTP/1.1\r\nHost: x\r\n{head}\r\n\r\nhelloGET /api/config HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        try: got = s.recv(4000)
        except OSError: got = b""
        answers.append(b"device" in got); s.close()
    return "NO: a second request was smuggled in" if any(answers) else "unclear requests are refused"
def nested(p, held):
    """Brackets in brackets in brackets: programs that read them without a limit run out of room and stop."""
    answers = []
    for text in ("[" * 15000, '{"a":' * 3000, '{"url":' + "[" * 15000 + "]" * 15000 + "}"):
        for path in ("/api/jobs", "/api/github/token"):
            s = conn(); s.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {len(text)}\r\n\r\n{text}".encode())
            try: answers.append(s.recv(4000).split(b" ")[1].decode())
            except (OSError, IndexError): answers.append("no answer")
            s.close()
    return f"answers: {answers}"
def big_question(p, held):
    c = get("/api/jobs", data=b'{"url":"' + b"a" * 3_000_000 + b'"}', method="POST", headers={"Content-Type": "application/json"})
    return f"a question of 3 MB is answered with {c[0]}"


for name, run in {"a length that can't be true": huge, "a header without an end": endless, "hundreds of silent lines": idle, "questions that never finish": slow_body, "downloads that never finish": slow_reader, "one visitor asking all the time": flood, "a huge question": big_question, "thirty thousand visitors": many_visitors, "a long line of questions": lined_up, "no file handles left": no_handles, "two lengths in one request": two_lengths, "brackets without end": nested}.items():
    if len(sys.argv) < 3 or sys.argv[2] in name: test(name, run)
sys.exit(1 if failed else 0)
