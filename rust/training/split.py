import os; M=os.environ.get('HB_DATA','data').rstrip('/')+'/'; RUST=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
# Fixed split by repository: 20% of repos are locked away for one final test.
import csv,glob,hashlib,json,re,math,os
repos=sorted(os.path.basename(f)[:-4] for f in glob.glob(M+'creddata/meta/*.csv'))
test=[r for r in repos if int(hashlib.sha256(('hb1'+r).encode()).hexdigest(),16)%5==0]
json.dump(test,open(M+'test_repos.json','w')); print(len(repos),len(test))
# How ordinary words are spelled: letter pairs from prose in the training repos only.
n=[[1]*26 for _ in range(26)]
for r in repos:
    if r in test: continue
    for d,_,fs in os.walk(M+'orig/'+r):
        for f in fs:
            if f.lower().endswith(('.md','.rst','.txt','.adoc')):
                for w in re.findall(r'\b[a-zA-Z][a-z]{2,14}\b',open(os.path.join(d,f),errors='ignore').read()):
                    w=w.lower()
                    for a,b in zip(w,w[1:]): n[ord(a)-97][ord(b)-97]+=1
flat=[]
for row in n:
    t=sum(row); flat+=[max(-127,round(10*math.log2(26*c/t))) for c in row]
open(RUST+'src/pairs.in','w').write('['+','.join(map(str,flat))+']')
