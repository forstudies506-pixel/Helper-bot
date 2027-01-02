"""A small stand-in for GitHub, made from real git repositories on this computer, so the tests need neither GitHub nor an account.

    fake_github.py PORT FOLDER      FOLDER holds bare or ordinary repositories as owner/name

It answers what web/static/engine.js and github.js ask. `private.txt` in FOLDER lists the private ones, one owner/name per line.
The person "sam" signs in with the code WDJB-MJHT; their token is "ghu_test". Pull requests are really made, as branches."""
import base64, http.server, json, os, re, subprocess, sys, time, urllib.parse
ROOT = sys.argv[2] if len(sys.argv) > 2 else '.'
TOKEN, HEADS = 'ghu_test', {}
STATE = {'left': 60, 'asked': 0, 'pulls': [], 'hits': {}, 'installed': True, 'slow': 0.0}

def git(repo, *args, data=None, text=True, env=None):
    r = subprocess.run(['git', '-C', os.path.join(ROOT, repo), *args], input=data, capture_output=True, env={**os.environ, **(env or {})})
    if r.returncode: raise KeyError(r.stderr.decode()[:200])
    return r.stdout.decode('utf-8', 'replace') if text else r.stdout

def private(): 
    try: return set(open(os.path.join(ROOT, 'private.txt')).read().split())
    except OSError: return set()
def repos(): return sorted(f'{o}/{n}' for o in os.listdir(ROOT) if os.path.isdir(os.path.join(ROOT, o)) for n in os.listdir(os.path.join(ROOT, o)))
def main_branch(r): return git(r, 'symbolic-ref', '--short', 'HEAD').strip()
def about(r, who): return {'name': r.split('/')[1], 'full_name': r, 'owner': {'login': r.split('/')[0]}, 'private': r in private(), 'default_branch': main_branch(r), 'description': 'A test project', 'pushed_at': git(r, 'log', '-1', '--format=%cI').strip(),
    **({'permissions': {'push': r.startswith('sam/'), 'pull': True}} if who else {})}
def commit(r, sha):
    s, when, parents, message = git(r, 'show', '-s', '--format=%H%x00%cI%x00%P%x00%B', sha).rstrip('\n').split('\0')
    return {'sha': s, 'parents': [{'sha': p} for p in parents.split()], 'commit': {'message': message.rstrip('\n'), 'committer': {'date': when}, 'tree': {'sha': git(r, 'rev-parse', s + '^{tree}').strip()}}}

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def send(self, code, body, kind='application/json', more=None):
        if not isinstance(body, bytes): body = json.dumps(body).encode()
        self.send_response(code)
        for k, v in {'Content-Type': kind, 'Content-Length': str(len(body)), 'Access-Control-Allow-Origin': '*', 'Access-Control-Expose-Headers': 'x-ratelimit-remaining, x-ratelimit-reset, retry-after', 'Access-Control-Allow-Headers': 'Authorization, Accept, Content-Type', 'Access-Control-Allow-Methods': 'GET, POST, PATCH', 'X-RateLimit-Remaining': str(max(0, STATE['left'] if not self.who() else 5000 - STATE['asked'])), 'X-RateLimit-Reset': str(int(time.time()) + 1800), **(more or {})}.items(): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
    def who(self): return self.headers.get('Authorization', '') in (f'Bearer {TOKEN}', f'token {TOKEN}', 'Basic ' + base64.b64encode(f'x-access-token:{TOKEN}'.encode()).decode())
    def do_OPTIONS(self): self.send(204, b'')
    def do_POST(self): self.go(self.rfile.read(int(self.headers.get('Content-Length') or 0)))
    def do_GET(self): self.go(None)
    def go(self, body):
        try: self.answer(body)
        except KeyError as e: self.send(404, {'message': 'Not Found', 'why': str(e)[:200]})
        except BrokenPipeError: pass
    def answer(self, body):
        u = urllib.parse.urlsplit(self.path); q = dict(urllib.parse.parse_qsl(u.query)); path = urllib.parse.unquote(u.path); who = self.who(); accept = self.headers.get('Accept', '')
        kind = re.sub(r'[0-9a-f]{40}', 'SHA', path); STATE['hits'][kind] = STATE['hits'].get(kind, 0) + 1
        if STATE['slow']: time.sleep(STATE['slow'])
        if path == '/_state':
            if body: STATE.update(json.loads(body))
            return self.send(200, STATE)
        # Signing in.
        if path == '/login/device/code': return self.send(200, {'device_code': 'dev-1', 'user_code': 'WDJB-MJHT', 'verification_uri': 'https://github.com/login/device', 'expires_in': 900, 'interval': 1})
        if path == '/login/oauth/access_token':
            STATE['polls'] = STATE.get('polls', 0) + 1
            if STATE.get('polls', 0) < STATE.get('approve_after', 2): return self.send(200, {'error': 'authorization_pending'})
            return self.send(200, {'access_token': TOKEN, 'token_type': 'bearer', 'expires_in': 28800, 'refresh_token': 'ghr_test', 'refresh_token_expires_in': 15811200})
        # raw.githubusercontent.com
        m = re.match(r'^/raw/([^/]+/[^/]+)/([0-9a-f]{40})/(.+)$', path)
        if m:
            if m[1] in private() or m[1] not in repos(): return self.send(404, b'404: Not Found', 'text/plain')
            # The newest version is also an ordinary file, which is quicker to read.
            key = (m[1], m[2]); HEADS.setdefault(key, None) or HEADS.update({key: git(m[1], 'rev-parse', 'HEAD').strip() == m[2] and 'yes' or 'no'})
            f = os.path.join(ROOT, m[1], m[3])
            return self.send(200, open(f, 'rb').read() if HEADS[key] == 'yes' and os.path.isfile(f) else git(m[1], 'cat-file', 'blob', f'{m[2]}:{m[3]}', text=False), 'text/plain; charset=utf-8')
        # git itself, for the app
        m = re.match(r'^/([^/]+/[^/]+)\.git(/info/refs|/git-upload-pack)$', path)
        if m:
            if m[1] not in repos(): return self.send(404, b'')
            if m[1] in private() and not who: return self.send(401, b'', more={'WWW-Authenticate': 'Basic realm="GitHub"'})
            e = {**os.environ, 'GIT_PROJECT_ROOT': ROOT, 'GIT_HTTP_EXPORT_ALL': '1', 'PATH_INFO': f'/{m[1]}{m[2]}', 'QUERY_STRING': u.query, 'REQUEST_METHOD': self.command, 'CONTENT_TYPE': self.headers.get('Content-Type', ''), 'CONTENT_LENGTH': str(len(body or b'')), 'HTTP_CONTENT_ENCODING': self.headers.get('Content-Encoding', ''), 'GIT_PROTOCOL': self.headers.get('Git-Protocol', ''), 'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'safe.directory', 'GIT_CONFIG_VALUE_0': '*'}
            out = subprocess.run(['git', 'http-backend'], input=body or b'', capture_output=True, env=e).stdout
            head, data = out.split(b'\r\n\r\n', 1); heads = dict(l.split(': ', 1) for l in head.decode().split('\r\n'))
            return self.send(int(heads.pop('Status', '200').split()[0]), data, heads.pop('Content-Type', 'text/plain'), heads)
        # api.github.com
        if who: STATE['asked'] += 1
        elif self.headers.get('Authorization'): return self.send(401, {'message': 'Bad credentials'})
        else:
            if STATE['left'] <= 0: return self.send(403, {'message': 'API rate limit exceeded'})
            STATE['left'] -= 1
        if path == '/user': return self.send(200, {'login': 'sam', 'name': 'Sam Tester', 'avatar_url': ''}) if who else self.send(401, {})
        if path == '/user/repos': return self.send(200, [about(r, True) for r in repos() if r.startswith('sam/') and r not in private()] if q.get('page', '1') == '1' else [])
        if path == '/user/installations': return self.send(200, {'total_count': int(STATE['installed']), 'installations': [{'id': 7, 'account': {'login': 'sam'}}] if STATE['installed'] else []})
        if path == '/user/installations/7/repositories': return self.send(200, {'repositories': [about(r, True) for r in repos() if r.startswith('sam/')] if q.get('page', '1') == '1' else []})
        if path == '/graphql':
            v = json.loads(body); r = f"{v['variables']['o']}/{v['variables']['n']}"; out = {}
            if r not in repos(): return self.send(200, {'data': {'repository': None}})
            for name, sha in re.findall(r'(f\d+):object\(oid:"([0-9a-f]{40})"\)', v['query']):
                b = git(r, 'cat-file', 'blob', sha, text=False); binary = b'\0' in b[:8000]
                out[name] = {'text': None if binary else b.decode('utf-8', 'replace'), 'isBinary': binary, 'isTruncated': False}
            return self.send(200, {'data': {'repository': out}})
        m = re.match(r'^/repos/([^/]+/[^/]+)(/.*)?$', path)
        if not m or m[1] not in repos() or (m[1] in private() and not (who and STATE['installed'])): return self.send(404, {'message': 'Not Found'})
        r, rest = m[1], m[2] or ''
        page = lambda all: all[(int(q.get('page', 1)) - 1) * int(q.get('per_page', 30)):][:int(q.get('per_page', 30))]
        if not rest: return self.send(200, about(r, who))
        if rest == '/commits': return self.send(200, [commit(r, s) for s in page(git(r, 'rev-list', q.get('sha', 'HEAD')).split())])
        if rest == '/branches': return self.send(200, page([{'name': b.split()[1], 'commit': {'sha': b.split()[0]}} for b in git(r, 'for-each-ref', '--format=%(objectname) %(refname:short)', 'refs/heads').splitlines()]))
        x = re.match(r'^/commits/(.+)$', rest)
        if x:
            try: sha = git(r, 'rev-parse', '--verify', x[1] + '^{commit}').strip()
            except KeyError: return self.send(422, {'message': 'No commit found for SHA: ' + x[1]})
            if accept.endswith('.sha'): return self.send(200, sha.encode(), 'text/plain')
            if accept.endswith('.diff'): return self.send(200, git(r, 'show', '--format=', '--no-color', '-M', sha, text=False), 'text/plain')
            return self.send(200, commit(r, sha))
        x = re.match(r'^/git/trees/(.+)$', rest)
        if x and body is None:
            out = []
            for l in git(r, 'ls-tree', '-r', '-l', '-t', '-z', x[1]).split('\0'):
                if l: head, name = l.split('\t'); mode, t, sha, size = head.split(); out.append({'path': name, 'mode': mode, 'type': t, 'sha': sha, **({'size': int(size)} if size != '-' else {})})
            return self.send(200, {'sha': x[1], 'tree': out, 'truncated': False})
        x = re.match(r'^/git/blobs/([0-9a-f]{40})$', rest)
        if x and body is None: return self.send(200, git(r, 'cat-file', 'blob', x[1], text=False), 'application/octet-stream')
        x = re.match(r'^/git/commits/([0-9a-f]{40})$', rest)
        if x: return self.send(200, {'sha': x[1], 'tree': {'sha': git(r, 'rev-parse', x[1] + '^{tree}').strip()}})
        x = re.match(r'^/contents/(.+)$', rest)
        if x: return self.send(200, git(r, 'cat-file', 'blob', f"{q.get('ref', 'HEAD')}:{x[1]}", text=False), 'application/octet-stream')
        # Writing: what a pull request needs.
        if body is not None:
            if not (who and r.startswith('sam/')): return self.send(403, {'message': 'Resource not accessible by integration'})
            v = json.loads(body)
            if rest == '/git/trees':
                if STATE.get('no_workflows') and any(t['path'].startswith('.github/workflows/') for t in v['tree']): return self.send(403, {'message': 'Resource not accessible by integration'})
                env = {'GIT_INDEX_FILE': f'/tmp/fake-index-{os.getpid()}-{time.time_ns()}'}
                git(r, 'read-tree', v['base_tree'], env=env)
                for t in v['tree']: sha = git(r, 'hash-object', '-w', '--stdin', data=t['content'].encode()).strip(); git(r, 'update-index', '--add', '--cacheinfo', f"{t['mode']},{sha},{t['path']}", env=env)
                return self.send(201, {'sha': git(r, 'write-tree', env=env).strip()})
            me = {'GIT_AUTHOR_NAME': 'sam', 'GIT_AUTHOR_EMAIL': 'sam@example.com', 'GIT_COMMITTER_NAME': 'sam', 'GIT_COMMITTER_EMAIL': 'sam@example.com'}
            if rest == '/git/commits': return self.send(201, {'sha': git(r, 'commit-tree', v['tree'], '-p', v['parents'][0], '-m', v['message'], env=me).strip()})
            if rest == '/git/refs':
                try: git(r, 'rev-parse', '--verify', v['ref']); return self.send(422, {'message': 'Reference already exists'})
                except KeyError: git(r, 'update-ref', v['ref'], v['sha']); return self.send(201, {'ref': v['ref']})
            if rest == '/pulls': STATE['pulls'].append({'repo': r, **v}); return self.send(201, {'number': len(STATE['pulls']), 'html_url': f'https://github.com/{r}/pull/{len(STATE["pulls"])}'})
        self.send(404, {'message': 'Not Found'})

if __name__ == '__main__': http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
