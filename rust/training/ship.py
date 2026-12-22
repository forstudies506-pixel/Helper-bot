import os; M=os.environ.get('HB_DATA','data').rstrip('/')+'/'; RUST=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
from cv import *
import json,re
CUT=.15
m=mk(0).fit(np.r_[X,XW],np.r_[y,yW],sample_weight=np.r_[wt(g)*3,wt(gW)])
A=ded([c for c in pickle.load(open(M+'data.pkl','rb')) if c['rule'] in J and c['test']]); XT,yT,gT=arr(A)
s=m.predict_proba(XT)[:,1]
print('LOCKED TEST',len(yT),'candidates',len(set(gT)),'repos, real',int(yT.sum()))
rep('model',s,yT,gT); base=np.array([0 if c['sample'] or c['severity']=='low' else 1 for c in A]); rep('rules',base+XT[:,1]*1e-3,yT,gT)
def line(n,up):
    tp=(up&(yT==1)).sum(); print(f"{n:22s} real kept on top {tp}/{yT.sum()} = {tp/yT.sum():.3f} | false alarms pushed down {(~up&(yT==0)).sum()}/{(yT==0).sum()} = {(~up)[yT==0].mean():.3f} | of those on top, real {tp/up.sum():.3f}")
line('no filter',np.ones(len(yT),bool)); line('rules now',base==1); line('model',s>=CUT); 
r=np.random.default_rng(0);u=sorted(set(gT));ix={q:np.where(gT==q)[0] for q in u};B=[]
for _ in range(2000):
    i=np.concatenate([ix[q] for q in r.choice(u,len(u))]); a,b=yT[i],s[i]>=CUT; B.append((b[a==1].mean(),(~b)[a==0].mean(),auc(a,s[i])))
print('95% range, resampling repos: kept, pushed, AUC',np.percentile(B,[2.5,97.5],axis=0).T.round(3).tolist())
big=collections.Counter(gT[yT==0]).most_common(3); print('false alarms per repo',big)
k=~np.isin(gT,[q for q,_ in big[:1]]); yT0,s0=yT[k],s[k]; print('without the largest repo: kept %.3f pushed %.3f'%((s0[yT0==1]>=CUT).mean(),(s0[yT0==0]<CUT).mean()))
# export
out=[];roots=[]
for p in m._predictors:
    n=p[0].nodes; o=len(out); roots.append(o)
    for q in n:
        out.append(f"({q['feature_idx'] if not q['is_leaf'] else 255},{float(q['value'] if q['is_leaf'] else q['num_threshold'])!r}f64,{o+int(q['left'])},{o+int(q['right'])})")
R=RUST+'src/'
open(R+'verdict_model.in','w').write(f"Model {{ base: {float(np.ravel(m._baseline_prediction)[0])!r}, cut: {CUT}, roots: &{roots}, nodes: &[{','.join(out)}] }}")
pick=np.random.default_rng(1).choice(len(XW),40,replace=False); q=m.predict_proba(XW[pick])[:,1]
json.dump([[XW[i].tolist(),float(v)] for i,v in zip(pick,q)],open(R+'../tests/verdict_parity.json','w'))
print('trees',len(roots),'nodes',len(out))
from sklearn.inspection import permutation_importance
P=permutation_importance(m,X,y,n_repeats=3,scoring='roc_auc',random_state=0).importances_mean
names=re.findall(r'"([^"]+)"',re.search(r'NAMES: &\[&str\] = &\[(.*?)\];',open(R+'verdict.rs').read(),re.S)[1]); assert len(names)==X.shape[1]
print([(names[i],round(P[i],3)) for i in np.argsort(-P)[:12]])
