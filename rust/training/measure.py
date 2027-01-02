"""measure.py train|locked PROGRAM... : what each build of examples/found_rows finds in the labelled projects. Numbers only, never a value.
`train` is for looking around. `locked` opens the set-aside projects: once, at the very end."""
import json,csv,os,hashlib,collections,subprocess,sys
M=os.environ.get('HB_DATA','data').rstrip('/')+'/'; test=set(json.load(open(M+'test_repos.json'))); lock=sys.argv[1]=='locked'
NO=('UUID','Nonce','Salt','AWS S3 Bucket','AWS Identifier','Firebase Domain')
repos=[r for r in sorted(os.listdir(M+'orig')) if (r in test)==lock]; print(len(repos),'projects')
for name in sys.argv[2:]:
    B=name
    tot=collections.Counter();hit=collections.Counter();wrong=collections.Counter();right=0;cats=collections.defaultdict(lambda:[0,0]);top=collections.Counter()
    for repo in repos:
        at=collections.defaultdict(list)
        for l in subprocess.run([B,M+'orig/'+repo],capture_output=True,text=True).stdout.splitlines():
            c=json.loads(l); at[hashlib.sha256(c['file'].encode()).hexdigest()[:8],c['line']].append(c)
        lab=collections.defaultdict(list)
        for r in csv.DictReader(open(M+f'creddata/meta/{repo}.csv')):
            a=int(r['ValueStart'] or -1);b=int(r['ValueEnd'] or -1);one=r['LineStart']==r['LineEnd'];g=r['GroundTruth'];cat=r['Category']
            got=any(a<0 or not one or (a<c['end'] and (b<0 or c['start']<b)) for n in range(int(r['LineStart']),int(r['LineEnd'])+1) for c in at.get((r['FileID'],n),[]))
            for k in ('all',)+(() if cat in NO else ('secrets',)):
                tot[k,g]+=1; hit[k,g]+=got
            if g=='T': cats[cat][0]+=1; cats[cat][1]+=got
            for n in range(int(r['LineStart']),int(r['LineEnd'])+1): lab[r['FileID'],n].append((g,a,b,one,cat))
        best={}
        for k,cs in at.items():
            for c in cs:
                h={g for g,a,b,one,_ in lab.get(k,[]) if a<0 or not one or (a<c['end'] and (b<0 or c['start']<b))}
                y='T' if 'T' in h else 'X' if 'X' in h else 'F' if h else 'none'
                low=c['severity']=='low' or c.get('fake',False)
                e=best.setdefault((c['fingerprint']),[y,low]); e[1]&=low
                if y=='T' or e[0]!='T' and y=='X': e[0]=y
        for y,low in best.values(): wrong[y]+=1; top[y]+=not low
    print(name,'| all labelled real',hit['all','T'],'of',tot['all','T'],f"= {hit['all','T']/tot['all','T']:.3f}",'| passwords, keys, tokens',hit['secrets','T'],'of',tot['secrets','T'],f"= {hit['secrets','T']/tot['secrets','T']:.3f}")
    print('    distinct values reported:',dict(wrong),'| of those not marked as unlikely:',dict(top),f"| right among judged {wrong['T']/(wrong['T']+wrong['F']):.3f}, top {top['T']/(top['T']+top['F']):.3f}, counting unlabelled as wrong {wrong['T']/(wrong['T']+wrong['F']+wrong['none']):.3f}")
    print('   ',[(c[:22],v) for c,v in sorted(cats.items(),key=lambda x:-x[1][0])[:22]])
