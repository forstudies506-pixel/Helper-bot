import os; M=os.environ.get('HB_DATA','data').rstrip('/')+'/'; RUST=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import csv,glob,json,os,hashlib,subprocess,collections,pickle
B=RUST+'target/release/examples/training_rows'
test=set(json.load(open(M+'test_repos.json'))); out=[]
SKIP=('PEM','UUID','Multi','Private Key','JWK','Salt','Nonce','Bucket','Domain')
for m in sorted(glob.glob(M+'creddata/meta/*.csv')):
    repo=os.path.basename(m)[:-4]
    if repo in test: continue
    names={}
    for d,_,fs in os.walk(M+'orig/'+repo):
        for f in fs:
            r=os.path.relpath(os.path.join(d,f),M+'orig/'+repo); names[hashlib.sha256(r.encode()).hexdigest()[:8]]=r
    y={}
    for r in csv.DictReader(open(m)):
        a=int(r['ValueStart'] or -1);b=int(r['ValueEnd'] or -1)
        if a<0 or b<=a or r['LineStart']!=r['LineEnd'] or r['FileID'] not in names or any(k in r['Category'] for k in SKIP): continue
        y[names[r['FileID']],int(r['LineStart']),a,b]=r['GroundTruth']
    if not y: continue
    json.dump([list(k) for k in y],open(M+'places.json','w'))
    for l in subprocess.run([B,M+'orig/'+repo,M+'places.json'],capture_output=True,text=True,check=True).stdout.splitlines():
        c=json.loads(l); c['y']=y[c['file'],c['line'],c['start'],c['end']]; c['repo']=repo; out.append(c)
pickle.dump(out,open(M+'wide.pkl','wb'))
print(len(out),len({(c['repo'],c['fingerprint']) for c in out}),collections.Counter(c['y'] for c in out),len({c['repo'] for c in out}))
