import os; M=os.environ.get('HB_DATA','data').rstrip('/')+'/'; RUST=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
# Train on every training project and write the model the way src/guess.rs reads it. The set-aside projects are not touched here.
from cv import *
import struct,json
def low32(t):
    v=np.float32(t); return float(v if float(v)<=t else np.nextafter(v,np.float32(-np.inf)))  # the same answer for every 32-bit number
X,repo,y,said,pr,cat,w=data(); X=np.array(X); y=np.where(np.isin(cat,NOT_HERE),2,y); k=y!=2; W=weights(repo,y,pr,w)
m=lgb.train(P,lgb.Dataset(X[k],(y[k]==1).astype(int),weight=W[k]),300); d=m.dump_model()['tree_info']
out=struct.pack('<HH',len(d),X.shape[1]); nodes=0
for t in d:
    N=[];L=[]
    def walk(n):
        if 'leaf_value' in n: L.append(n['leaf_value']); return -len(L)
        assert n['decision_type']=='<=' ; i=len(N); N.append(None); a=walk(n['left_child']); b=walk(n['right_child']); N[i]=(n['split_feature'],n['threshold'],a,b); return i
    walk(t['tree_structure']); out+=struct.pack('<BB',len(N),len(L)); nodes+=len(N)
    for f,h,a,b in N: out+=struct.pack('<Bfbb',f,low32(h),a,b)
    out+=struct.pack(f'<{len(L)}f',*L)
open(RUST+'src/guess.bin','wb').write(out)
i=np.random.default_rng(1).choice(len(X),60,replace=False); json.dump([[[float(v) for v in X[j]],float(p)] for j,p in zip(i,m.predict(X[i]))],open(RUST+'tests/guess_parity.json','w'))
print('trees',len(d),'nodes',nodes,'bytes',len(out)); print(sorted(zip(m.feature_importance('gain').round().tolist(),range(X.shape[1])),reverse=True)[:12])
