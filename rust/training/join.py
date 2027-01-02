import os; M=os.environ.get('HB_DATA','data').rstrip('/')+'/'; RUST=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
# The wide search (src/guess.rs): which labelled places does it reach, and what does a person say about each candidate?
import csv,glob,json,collections,numpy as np,sys
test=set(json.load(open(M+'test_repos.json')))
SKIP=('PEM','Multi','JWK','UUID','Salt','Nonce','Bucket','Domain','Identifier','IPv','Grafana Provisioned')
MULTI=('PEM','Multi','JWK')
def load(repo):
    f=M+f'guess/{repo}.bin'; n=os.path.getsize(f)
    D=int(os.environ['FEATURES']) if 'FEATURES' in os.environ else 225
    t=np.dtype([('file','<u4'),('line','<u4'),('start','<u4'),('end','<u4'),('print','<u8'),('said','<u4'),('x','<f4',D)])
    return np.memmap(f,t,'r') if n else np.zeros(0,t)
def labels(repo):
    for r in csv.DictReader(open(M+f'creddata/meta/{repo}.csv')):
        yield int(r['FileID'],16),int(r['LineStart']),int(r['LineEnd']),int(r['ValueStart'] or -1),int(r['ValueEnd'] or -1),r['GroundTruth'],r['Category']
if __name__=='__main__':
    X=[];meta=[];reach=collections.defaultdict(lambda:[0,0,0]); rng=np.random.default_rng(0)
    for repo in sorted(os.path.basename(f)[:-4] for f in glob.glob(M+'guess/*.bin')):
        if repo in test: continue
        a=load(repo)
        at=collections.defaultdict(list)
        for i,(f,l) in enumerate(zip(a['file'].tolist(),a['line'].tolist())): at[f,l].append(i)
        y=np.full(len(a),-1,np.int8); cover=np.zeros(len(a),np.float32); cat=[None]*len(a)   # -1 nobody looked, 0 not real, 1 real, 2 unclear
        st,en,said=a["start"],a["end"],a["said"]&3
        for f,l0,l1,s,e,g,c in labels(repo):
            got=False; known=False
            for l in range(l0,min(l1,l0+80)+1):
                for i in at.get((f,l),()):
                    p,q=int(st[i]),int(en[i]); S=s if s>=0 and l0==l1 else p; E=e if e>=0 and l0==l1 else q
                    o=min(q,E)-max(p,S)
                    if o<=0: continue
                    iou=o/max(1,max(q,E)-min(p,S)); v={'T':1,'F':0}.get(g,2)
                    if said[i]: known=True
                    if iou>.45 or said[i]:
                        got=True
                        if iou>cover[i] or (v==1 and y[i]!=1): y[i]=v if not (y[i]==1 and v!=1) else 1; cover[i]=iou; cat[i]=c
            if g=='T': k=reach[c]; k[0]+=1; k[1]+=got; k[2]+=known
        keep=(y>=0)|(rng.random(len(a))<min(1,2500/max(1,(y<0).sum())))
        ix=np.where(keep)[0]
        if len(ix): X.append(np.array(a['x'][ix])); meta+= [(repo,int(y[i]),int(a['said'][i]),int(a['print'][i]),cat[i] or '',int((y<0).sum())/max(1,int((keep&(y<0)).sum())) if y[i]<0 else 1.0) for i in ix]
    X=np.concatenate(X); np.save(M+'guess_x.npy',X)
    import pickle; pickle.dump(meta,open(M+'guess_meta.pkl','wb'))
    t=[sum(v[i] for v in reach.values()) for i in range(3)]
    print('real labels',t[0],'reached',t[1],'already seen by the rules',t[2]); 
    for c,v in sorted(reach.items(),key=lambda x:-(x[1][0]-x[1][1]))[:22]: print(f'{c:28s} {v}')
    print(X.shape,collections.Counter(m[1] for m in meta))
