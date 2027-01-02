import os; M=os.environ.get('HB_DATA','data').rstrip('/')+'/'
# How well can a model tell real credentials from the rest, on projects it has not seen?
import numpy as np,pickle,collections,lightgbm as lgb,sys
from sklearn.model_selection import GroupKFold
from sklearn.metrics import roc_auc_score,average_precision_score
def data():
    X=np.load(M+'guess_x.npy',mmap_mode='r'); m=pickle.load(open(M+'guess_meta.pkl','rb'))
    repo=np.array([a[0] for a in m]); y=np.array([a[1] for a in m]); said=np.array([a[2] & 3 for a in m]); pr=np.array([a[3] for a in m],np.uint64); cat=np.array([a[4] for a in m]); w=np.array([a[5] for a in m])
    return X,repo,y,said,pr,cat,w
# Groups that other rules look after (whole key blocks), or that are no secret by themselves.
NOT_HERE=('PEM Private Key','PuTTY Private Key','AWS Multi','BASE64 Private Key','Google Multi','JWK','Firebase Domain','AWS S3 Bucket','AWS Identifier','UUID')
ODD=('UUID','PEM Private Key','Nonce','Salt','AWS S3 Bucket','AWS Identifier','Firebase Domain','BASE64 Private Key')
def weights(repo,y,pr,w):
    # A value written a hundred times counts once, and a project with thousands of values does not drown the others.
    n=collections.Counter(zip(repo,pr.tolist(),y)); a=np.array([1/n[k] for k in zip(repo,pr.tolist(),y)])*np.where(y<0,w*.5,1)
    t=collections.defaultdict(float)
    for r,v in zip(repo,a): t[r]+=v
    a=a*np.array([t[r]**-.5 for r in repo]); return a/a.mean()
P=dict(objective='binary',learning_rate=.06,num_leaves=31,min_data_in_leaf=40,feature_fraction=.35,bagging_fraction=.8,bagging_freq=1,lambda_l2=5,verbose=-1,num_threads=2,max_bin=63)
def report(s,repo,y,said,pr,cat,w,name):
    # one line per distinct value in a project, as a person sees it
    k=collections.defaultdict(lambda:[-1,-9,0,'',0.])
    for r,p,a,v,q,c,x in zip(repo,pr.tolist(),y,s,said,cat,w):
        e=k[r,p]; e[1]=max(e[1],v); e[0]=max(e[0],1 if a==1 else 2 if a==2 else a) if a!=2 or e[0]<1 else e[0]; e[2]=max(e[2],q); e[3]=e[3] or c; e[4]=max(e[4],x)
    v=list(k.values()); Y=np.array([a[0] for a in v]); S=np.array([a[1] for a in v]); Q=np.array([a[2] for a in v]); W=np.array([a[4] for a in v]); C=np.array([a[3] for a in v])
    R=[a[0] for a in k]; n=collections.Counter(zip(R,Y.tolist())); F=np.array([min(1,40/n[r,a]) for r,a in zip(R,Y.tolist())]) # no project counts for more than 40 of a kind
    lab=(Y==0)|(Y==1); print(f'{name}, at most 40 per project: AUC {roc_auc_score(Y[lab],S[lab],sample_weight=F[lab]):.4f} AP {average_precision_score(Y[lab],S[lab],sample_weight=F[lab]):.4f}; rules: found {F[(Y==1)&(Q>0)].sum()/F[Y==1].sum():.3f} right {F[(Y==1)&(Q>0)].sum()/F[lab&(Q>0)].sum():.3f}'); print(f'{name}: AUC {roc_auc_score(Y[lab],S[lab]):.4f} AP {average_precision_score(Y[lab],S[lab]):.4f} | distinct real {(Y==1).sum()} not {(Y==0).sum()} unlabelled ~{W[Y<0].sum():.0f}; rules alone: real {((Y==1)&(Q>0)).sum()} wrong {((Y==0)&(Q>0)).sum()} unl {W[(Y<0)&(Q>0)].sum():.0f}')
    for t in (.1,.2,.3,.4,.5,.6,.7,.8,.9):
        u=S>=t; tp=(u&(Y==1)).sum(); fp=(u&(Y==0)).sum(); nn=W[u&(Y<0)].sum()
        ft,ff,fu=F[u&(Y==1)].sum(),F[u&(Y==0)].sum(),(F*W)[u&(Y<0)].sum(); print(f'  >= {t:.1f}  capped: found {ft/F[Y==1].sum():.3f} right {ft/(ft+ff):.3f} with unlabelled as wrong {ft/(ft+ff+fu):.3f}',end='  | all:')
        print(f'  found {tp/(Y==1).sum():.3f}  right among labelled {tp/max(1,tp+fp):.3f}  unlabelled shown {nn:.0f}')
    return Y,S,C
if __name__=='__main__':
    X,repo,y,said,pr,cat,w=data(); X=np.array(X)
    y=np.where(np.isin(cat,NOT_HERE),2,y)
    use=(y!=2); W=weights(repo,y,pr,w); t=(y==1).astype(int); s=np.zeros(len(y)); N=int(sys.argv[1]) if len(sys.argv)>1 else 300
    for tr,te in GroupKFold(5).split(X,y,repo):
        tr=tr[use[tr]]; m=lgb.train(P,lgb.Dataset(X[tr],t[tr],weight=W[tr]),N); s[te]=m.predict(X[te])
    np.save(M+'guess_s.npy',s); Y,S,C=report(s,repo,y,said,pr,cat,w,'all')
    for c,n in collections.Counter(C[Y==1]).most_common(int(os.environ.get('CATS',0))): k=(C==c)&(Y==1); print(f'  {c:28s} {n:5d} found at .5 {(S[k]>=.5).mean():.2f} at .3 {(S[k]>=.3).mean():.2f}')
