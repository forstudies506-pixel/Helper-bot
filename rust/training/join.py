import os; M=os.environ.get('HB_DATA','data').rstrip('/')+'/'; RUST=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
# Attach the human label to each candidate our scanner finds.
import json,csv,glob,os,hashlib,collections,pickle
test=set(json.load(open(M+'test_repos.json')))
# What the scanner itself finds, in every repository.
import subprocess
os.makedirs(M+'rows',exist_ok=True)
for r in sorted(os.listdir(M+'orig')): subprocess.run([RUST+'target/release/examples/training_rows',M+'orig/'+r],stdout=open(M+f'rows/{r}.jsonl','w'),check=True)
out=[];un=collections.Counter()
for f in sorted(glob.glob(M+'rows/*.jsonl')):
    repo=os.path.basename(f)[:-6]
    lab=collections.defaultdict(list)
    for r in csv.DictReader(open(M+f'creddata/meta/{repo}.csv')):
        a=int(r['ValueStart'] or -1); b=int(r['ValueEnd'] or -1)
        for ln in range(int(r['LineStart']),int(r['LineEnd'])+1): lab[r['FileID'],ln].append((r['GroundTruth'],a,b,r['LineStart']==r['LineEnd']))
    for line in open(f):
        c=json.loads(line); fid=hashlib.sha256(c['file'].encode()).hexdigest()[:8]
        ls=lab.get((fid,c['line']),[])
        hit={g for g,a,b,one in ls if (a<0 or not one or (a<c['end'] and (b<0 or c['start']<b)))}
        if not ls: un[c['rule']]+=1; continue
        if not hit: un['no overlap']+=1; continue
        c['y']='T' if 'T' in hit else ('X' if 'X' in hit else 'F'); c['repo']=repo; c['test']=repo in test; out.append(c)
pickle.dump(out,open(M+'data.pkl','wb'))
print('labelled',len(out),'unlabelled',sum(un.values()),un.most_common(8))
seen=set();d=[]
for c in out:
    k=(c['repo'],c['fingerprint'],c['rule'])
    if k not in seen: seen.add(k); d.append(c)
t=collections.defaultdict(collections.Counter)
for c in d: t[c['rule']][('test ' if c['test'] else 'train ')+c['y']]+=1
print('distinct',len(d)); [print(k,dict(v)) for k,v in sorted(t.items(),key=lambda a:-sum(a[1].values()))]
