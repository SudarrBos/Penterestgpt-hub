import json,re
S='/tmp/claude-0/s/971302904775/scratchpad/stmt/'
W=json.load(open(S+'words.json'))
FIX=[(r'\bKot Dev\b|\bCode Dev\b','kot.dev'),(r'Артем Кару|Артемка Ру','ArtemkaRU'),(r'Breeze Interactive','Breathe Interactive'),
     (r'проекту?','\\g<0>'),(r'несеться','несе ця'),(r'\bпроект','проєкт'),(r'Кокосом Breathe','Кокосом, Breathe'),(r'над і\.','над «і».')]
def sec(name,start,shift=0.0,sel=None):
    ws=W[name]; out=[]; first=ws[0]['start_ms']/1000; prev=0
    for w in ws:
        s=w['start_ms']/1000; e=w['end_ms']/1000
        if sel and not sel(s): continue
        if s<prev: s=prev
        prev=s
        out.append([w['text'],start+0.025+s-first+shift,start+0.025+e-first+shift])
    return out
def full():
    st=[0.6,26.19,80.38,168.95,217.79]
    return sum([sec(n,t) for n,t in zip(['f1','f2','f3b','f4','f5'],st)],[])
def short():
    a=sec('k1',0.6)
    b=sec('k2old',50.82,sel=lambda s:s<12.3)
    first=W['k2old'][0]['start_ms']/1000
    c=[[w['text'],50.82+0.025-first+w['start_ms']/1000-0.9,50.82+0.025-first+w['end_ms']/1000-0.9] for w in W['k2raw'] if w['start_ms']>=13250]
    return a+b+c
def chunks(words,maxc=58):
    import math
    sents=[];cur=[]
    for w in words:
        cur.append(w)
        if re.search(r'[.!?]$',w[0]): sents.append(cur); cur=[]
    if cur: sents.append(cur)
    res=[]
    for s in sents:
        n=len(s); best=[0]+[1e9]*n; prv=[0]*(n+1)
        for j in range(1,n+1):
            for i in range(j):
                t=' '.join(x[0] for x in s[i:j]); L=len(t)
                if L>maxc and j-i>1: continue
                c=(maxc-L)**2/100+10
                if j<n and not re.search(r'[,:—-]$',s[j-1][0]): c+=25
                if j-i==1 and n>1: c+=60
                if best[i]+c<best[j]: best[j]=best[i]+c; prv[j]=i
        cuts=[];j=n
        while j>0: cuts.append((prv[j],j)); j=prv[j]
        for i,j in reversed(cuts): res.append(s[i:j])
    out=[]
    for c in res:
        t=' '.join(x[0] for x in c)
        for a,b in FIX: t=re.sub(a,b,t)
        t=t.replace(' - ',' — ')
        out.append([c[0][1],c[-1][2],t])
    for i in range(len(out)-1):
        out[i][1]=min(max(out[i][1]+0.25,out[i][0]+0.8),out[i+1][0]-0.02)
    return out
def srt(cs,path):
    f=lambda t:'%02d:%02d:%02d,%03d'%(t//3600,t%3600//60,t%60,round(t%1*1000)%1000)
    open(path,'w').write('\n'.join(f'{i+1}\n{f(a)} --> {f(b)}\n{t}\n' for i,(a,b,t) in enumerate(cs)))
if __name__=='__main__':
    for n,fn in [('full',full),('short',short)]:
        cs=chunks(fn()); srt(cs,S+f'render/AZOVSTAL_Official_Statement_{n.upper()}_UA.srt'); json.dump(cs,open(S+f'render/subs_{n}.json','w'),ensure_ascii=False)
        print(n,len(cs)); print('\n'.join(f'{a:7.2f} {t}' for a,b,t in cs[::7]))
