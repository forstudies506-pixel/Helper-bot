import os; M=os.environ.get('HB_DATA','data').rstrip('/')+'/'; RUST=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
# Fetch only the labelled files, at the labelled commit. Nothing from the repos is run.
import json,csv,subprocess,hashlib,binascii,os,shutil,sys
from concurrent.futures import ThreadPoolExecutor
R=M+'creddata/'; O=M+'orig/'; T=M+'tmp/'
snap=json.load(open(R+'snapshot.json'))
env=dict(os.environ,GIT_CONFIG_GLOBAL='/dev/null',GIT_TERMINAL_PROMPT='0',GIT_LFS_SKIP_SMUDGE='1')
def git(d,*a,**k): return subprocess.run(['git','-c','core.hooksPath=/dev/null','-C',d,*a],env=env,capture_output=True,timeout=400,**k)
def one(kv):
    rid,url=kv; new=f"{binascii.crc32(binascii.unhexlify(rid)):08x}"; dst=O+new
    if os.path.exists(dst+'/.done'): return 'ok'
    want={r['FileID'] for r in csv.DictReader(open(R+f'meta/{new}.csv'))}
    if not want: return 'empty'
    d=T+new; shutil.rmtree(d,ignore_errors=True); os.makedirs(d)
    try:
        git(d,'init','-q'); git(d,'remote','add','origin',url); git(d,'config','remote.origin.promisor','true'); git(d,'config','remote.origin.partialclonefilter','blob:none')
        r=git(d,'fetch','-q','--depth','1','--filter=blob:none','origin',rid[:40])
        if r.returncode: return 'fetch:'+r.stderr.decode()[-120:]
        paths=[]
        for l in git(d,'ls-tree','-r','-z','FETCH_HEAD').stdout.split(b'\0'):
            if not l: continue
            m,p=l.split(b'\t',1)
            if m.startswith(b'100') and hashlib.sha256(p).hexdigest()[:8] in want: paths.append(p)
        r=git(d,'--literal-pathspecs','checkout','-q','FETCH_HEAD','--pathspec-from-file=-','--pathspec-file-nul',input=b'\0'.join(paths))
        if r.returncode: return 'checkout:'+r.stderr.decode()[-120:]
        shutil.rmtree(d+'/.git'); shutil.rmtree(dst,ignore_errors=True); shutil.move(d,dst); open(dst+'/.done','w').write(f'{len(paths)}/{len(want)}'); return 'ok'
    except Exception as e: return 'err:'+type(e).__name__
    finally: shutil.rmtree(d,ignore_errors=True)
os.makedirs(O,exist_ok=True); os.makedirs(T,exist_ok=True)
import collections
with ThreadPoolExecutor(8) as p: res=list(p.map(one,snap.items()))
print(collections.Counter(x.split(':')[0] for x in res)); print([ (u,x) for u,x in zip(snap.values(),res) if x not in('ok','empty')][:12])
