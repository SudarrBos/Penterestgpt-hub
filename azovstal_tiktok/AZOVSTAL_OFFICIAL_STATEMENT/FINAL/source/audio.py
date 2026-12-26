import sys, json, subprocess, numpy as np
from scipy.io import wavfile
from scipy.signal import fftconvolve, butter, sosfilt
sys.path.insert(0,'/tmp/claude-0/s/971302904775/scratchpad/stmt/src')
from timeline import build
S='/tmp/claude-0/s/971302904775/scratchpad/stmt/'
SR=48000; VER=sys.argv[1]
nf=lambda *a,**k: None
SHOTS,OVER,TOTAL=build(VER,'V',S+'kling/B/',{'lt':nf,'stamp':nf,'tag':nf,'chips':nf})
N=int(TOTAL*SR)+SR
rng=np.random.default_rng(3)
def hz(m): return 440*2**((m-69)/12)
def lp(x,f,o=2): return sosfilt(butter(o,f,'low',fs=SR,output='sos'),x)
def hp(x,f,o=2): return sosfilt(butter(o,f,'high',fs=SR,output='sos'),x)
def bp(x,a,b,o=2): return sosfilt(butter(o,[a,b],'band',fs=SR,output='sos'),x)
L=np.zeros(N); R=np.zeros(N)
def add(sig,t,gain=1.0,pan=0.0):
    i=int(t*SR); j=min(N,i+len(sig)); s=sig[:j-i]*gain
    L[i:j]+=s*np.sqrt(0.5*(1-pan)); R[i:j]+=s*np.sqrt(0.5*(1+pan))
# ---- sections ----
if VER=='full': SEC=[(0,80.2,'tense'),(80.2,168.6,'reflect'),(168.6,217.4,'solemn'),(217.4,TOTAL,'resolve')]
else: SEC=[(0,49.6,'tense'),(49.6,92.3,'reflect'),(92.3,115.6,'solemn'),(115.6,TOTAL,'resolve')]
PROG={'tense':[(50,[50,53,57]),(46,[46,50,53]),(43,[43,46,50]),(45,[45,49,52])],
      'reflect':[(50,[50,53,57]),(41,[53,57,60]),(48,[48,52,55]),(46,[46,50,53])],
      'solemn':[(50,[50,53,57,62]),(46,[46,50,53,58]),(41,[41,45,48,53]),(48,[48,52,55,60])],
      'resolve':[(46,[46,50,53,58]),(41,[45,48,53,57]),(48,[48,52,55,60]),(50,[50,53,57,62])]}
CL={'tense':8.0,'reflect':8.0,'solemn':10.0,'resolve':8.0}
def pad_note(f,dur,bright=1.0):
    t=np.arange(int(dur*SR))/SR; s=np.zeros_like(t)
    for det in (-0.12,0.0,0.13):
        ff=f*2**(det/12)
        for n in range(1,7): s+=np.sin(2*np.pi*ff*n*t+rng.random()*6)*(1/n**1.6)*(bright if n>2 else 1)
    a=np.minimum(1,t/2.2)*np.minimum(1,(dur-t)/2.2); return s*a*(1+0.15*np.sin(2*np.pi*0.13*t))
for a,b,kind in SEC:
    cl=CL[kind]; t=a; k=0
    while t<b-0.5:
        root,notes=PROG[kind][k%4]; dur=min(cl+2.4,b-t+2.0)
        br={'tense':0.6,'reflect':0.8,'solemn':0.7,'resolve':1.0}[kind]
        for m in notes: add(lp(pad_note(hz(m),dur,br),2400),t,0.018,pan=rng.uniform(-0.5,0.5))
        add(np.sin(2*np.pi*hz(root-12)*np.arange(int(dur*SR))/SR)*np.minimum(1,np.arange(int(dur*SR))/SR/2)*np.minimum(1,(dur-np.arange(int(dur*SR))/SR)/2),t,0.05)
        t+=cl; k+=1
    # pulse in tense
    if kind=='tense':
        bt=60/70; tt=a+2.0
        while tt<b-1:
            n=int(0.5*SR); x=np.arange(n)/SR; f=55*np.exp(-x*6)+38
            th=np.sin(2*np.pi*np.cumsum(f)/SR)*np.exp(-x*9); add(th,tt,0.22); add(th*0.5,tt+0.28,0.12); tt+=bt*2
    # plucks
    if kind in ('reflect','resolve','solemn'):
        scale=[62,65,67,69,72,74,77] if kind!='solemn' else [62,65,69,74]
        tt=a+1.5
        while tt<b-2:
            m=rng.choice(scale); n=int(2.5*SR); x=np.arange(n)/SR; f=hz(m)
            s=sum(np.sin(2*np.pi*f*h*x)*np.exp(-x*(2.2+h*1.3))/h**1.2 for h in range(1,6))*np.minimum(1,x/0.004)
            add(s,tt,0.05 if kind!='resolve' else 0.06,pan=rng.uniform(-0.6,0.6)); tt+=rng.choice([1.5,2.0,2.5,3.0]) if kind!='solemn' else rng.choice([2.5,3.5])
# low drone whole piece
x=np.arange(N)/SR; dr=(np.sin(2*np.pi*hz(38)*x)+0.5*np.sin(2*np.pi*hz(45)*x))*(0.7+0.3*np.sin(2*np.pi*0.05*x))
L+=dr*0.03; R+=dr*0.03
# reverb
ir_n=int(2.8*SR); ir=rng.normal(0,1,ir_n)*np.exp(-np.arange(ir_n)/SR*2.4); ir=lp(ir,5000); ir/=np.sqrt((ir**2).sum())
L=L*0.7+fftconvolve(L,ir)[:N]*0.5; R=R*0.7+fftconvolve(R,np.roll(ir,1200))[:N]*0.5
# end fade
fe=np.ones(N); e0=int((TOTAL-3.5)*SR); fe[e0:]=np.clip(1-np.arange(N-e0)/(3.5*SR),0,1); L*=fe; R*=fe
fi=np.minimum(1,x/1.5); L*=fi; R*=fi
MUS=np.stack([L,R],1)
# ---- SFX ----
L=np.zeros(N); R=np.zeros(N)
def whoosh(dur=0.7):
    n=int(dur*SR); x=np.arange(n)/SR; nz=rng.normal(0,1,n); out=np.zeros(n)
    for i,(a,b) in enumerate([(300,900),(700,2000),(1500,4000)]):
        out+=bp(nz,a,b)*np.sin(np.pi*x/dur)**2*(1-i*0.3)
    return out*np.linspace(0.6,1,n)
def impact():
    n=int(1.6*SR); x=np.arange(n)/SR; f=60*np.exp(-x*4)+32
    s=np.sin(2*np.pi*np.cumsum(f)/SR)*np.exp(-x*2.6)+lp(rng.normal(0,1,n),900)*np.exp(-x*12)*0.5
    return s
def riser(dur=1.6):
    n=int(dur*SR); x=np.arange(n)/SR; nz=rng.normal(0,1,n); out=np.zeros(n)
    for k in range(8):
        seg=slice(k*n//8,(k+1)*n//8); out[seg]=bp(nz[seg],400+k*400,900+k*700)
    return out*(x/dur)**2
def tick():
    n=int(0.04*SR); x=np.arange(n)/SR; return hp(rng.normal(0,1,n),2500)*np.exp(-x*160)
for i,s in enumerate(SHOTS[1:],1):
    t=s['t0']
    if s['type']=='chapter': add(riser(1.4),t-1.4,0.05); add(impact(),t,0.35)
    elif s.get('tr')=='flash': add(impact(),t,0.40); add(whoosh(0.5),t-0.35,0.05)
    else: add(whoosh(0.7),t-0.35,0.035,pan=rng.uniform(-0.4,0.4))
    if s['type']=='typo':
        for ln in s['lines']:
            if ln[1]>0.2: add(whoosh(0.35)*0.6,t+ln[1]-0.15,0.03)
    if s['type']=='info':
        for st in s['steps']: add(tick(),t+st[1],0.25); add(tick(),t+st[1]+0.05,0.15)
    if s['type']=='evid':
        add(whoosh(0.5),t,0.03)
        for hl in s.get('hl',[]): add(tick(),t+hl[5],0.2)
        if s.get('plaque'): add(impact(),t+s['plaque'][1],0.42)
    if s['type']=='logo': add(impact(),t+s['t1_'],0.3); add(riser(2.0),t+s['t1_']-2.0,0.04)
STAMPS={'full':[74.6],'short':[45.8]}[VER]
for t in STAMPS: add(impact(),t,0.45)
SFX=np.stack([L,R],1)
# ---- VO + ducking ----
sr,vo=wavfile.read(S+f'VO_{VER}.wav'); vo=vo.astype(np.float64)/(2**31 if vo.dtype==np.int32 else 32768)
if vo.ndim>1: vo=vo.mean(1)
V=np.zeros(N); V[:min(N,len(vo))]=vo[:N]
env=np.sqrt(np.abs(lp(V**2,8))); env=np.clip(env/0.05,0,1)
# attack/release smoothing
sm=np.zeros(N); a=np.exp(-1/(0.05*SR)); r=np.exp(-1/(0.5*SR)); c=0.0
step=48
for i in range(0,N,step):
    v=env[i]; c=a*c+(1-a)*v if v>c else r*c+(1-r)*v; sm[i:i+step]=c
duck=10**(-7.0*sm/20)
MUS*=duck[:,None]; SFX*=(10**(-3.0*sm/20))[:,None]
mix=MUS*1.6+SFX*0.9+np.stack([V,V],1)*1.0
mix=mix[:int(TOTAL*SR)]
wavfile.write(S+f'render/mix_{VER}_pre.wav',SR,(np.clip(mix,-1,1)*32767).astype(np.int16))
wavfile.write(S+f'render/music_{VER}.wav',SR,(np.clip(MUS*1.6,-1,1)[:int(TOTAL*SR)]*32767).astype(np.int16))
wavfile.write(S+f'render/sfx_{VER}.wav',SR,(np.clip(SFX*0.9,-1,1)[:int(TOTAL*SR)]*32767).astype(np.int16))
print('ok',VER,TOTAL)
