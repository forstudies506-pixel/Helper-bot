import os; M=os.environ.get('HB_DATA','data').rstrip('/')+'/'; RUST=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import pickle,numpy as np,collections,warnings; warnings.filterwarnings('ignore')
from sklearn.ensemble import HistGradientBoostingClassifier as H,RandomForestClassifier as RF,GradientBoostingClassifier as GB
from sklearn.linear_model import LogisticRegression as LR
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import roc_auc_score as auc
from sklearn.model_selection import GroupKFold
def ded(d):
    s=set();o=[]
    for c in d:
        k=(c['repo'],c['fingerprint'])
        if k not in s: s.add(k);o.append(c)
    return o
J={'SEC-GENERIC','SEC-ENV-COMMITTED','SEC-DB-URL','SEC-URL-LOGIN'}
D=ded([c for c in pickle.load(open(M+'data.pkl','rb')) if c['rule'] in J and not c['test']]); W=ded(pickle.load(open(M+'wide.pkl','rb')))
arr=lambda d:(np.array([c['x'] for c in d],np.float32),np.array([c['y']=='T' for c in d]).astype(int),np.array([c['repo'] for c in d]))
def wt(r,p=.5):
    n=collections.Counter(r); w=np.array([n[k]**-p for k in r]); return w/w.mean()
X,y,g=arr(D);XW,yW,gW=arr(W)
def fp(y,s,rec): # share of not-real ones pushed down while keeping `rec` of the real ones up
    t=np.quantile(s[y==1],1-rec,method='lower'); return (s[y==0]<t).mean()
def rep(n,s,yy=y,gg=g):
    print(f"{n:28s} AUC {auc(yy,s):.3f}  repo-weighted {auc(yy,s,sample_weight=wt(gg,1)):.3f}  pushed down @99% {fp(yy,s,.99):.2f} @97% {fp(yy,s,.97):.2f} @95% {fp(yy,s,.95):.2f}")
models={'logistic':lambda:make_pipeline(StandardScaler(),LR(C=.1,max_iter=3000)),
'forest':lambda:RF(400,min_samples_leaf=3,max_features=.3,n_jobs=2,random_state=0),
'boosted trees':lambda:H(max_iter=200,learning_rate=.05,max_leaf_nodes=12,min_samples_leaf=20,l2_regularization=5,max_features=.3,random_state=0),
'small neural net':lambda:make_pipeline(StandardScaler(),MLPClassifier((32,),alpha=3,early_stopping=False,max_iter=60,random_state=0))}
def fit(m,X,y,w):
    if hasattr(m,'steps'):
        k=m.steps[-1][0]
        if 'mlp' in k:
            i=np.random.default_rng(0).choice(len(y),len(y),p=w/w.sum()); return m.fit(X[i],y[i])
        return m.fit(X,y,**{k+'__sample_weight':w})
    return m.fit(X,y,sample_weight=w)
mk=lambda seed=0:H(max_iter=200,learning_rate=.05,max_leaf_nodes=12,min_samples_leaf=20,l2_regularization=5,max_features=.3,random_state=seed) # the one we ship
if __name__=='__main__':
    print(len(y),'scanner hits, real',y.mean().round(2),'repos',len(set(g)),'| wide',len(yW),yW.mean().round(2))
    rep('randomness only',X[:,1]); rep('today: path rule+severity',np.array([0 if c['sample'] or c['severity']=='low' else 1 for c in D])+X[:,1]*1e-3)
    for use in ('scanner hits','+ wider set'):
        for n,mk in models.items():
            s=np.zeros(len(y))
            for tr,te in GroupKFold(8).split(X,y,g):
                bad=set(g[te]); A,b,r=X[tr],y[tr],g[tr]; w=wt(r)
                if use!='scanner hits':
                    k=np.array([q not in bad for q in gW]); A=np.r_[A,XW[k]];b=np.r_[b,yW[k]];w=np.r_[w*3,wt(gW[k])]
                s[te]=fit(mk(),A,b,w).predict_proba(X[te])[:,1]
            rep(n+' '+use,s)
