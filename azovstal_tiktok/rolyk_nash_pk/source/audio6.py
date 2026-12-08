import numpy as np, subprocess, sys, os
from scipy import signal
sys.path.insert(0, os.path.dirname(__file__))
from timeline6 import *
ERRT=[0.25,1.2,2.2,2.9,3.4,3.8]
W = "/tmp/claude-0/s/971302904775/scratchpad"
SR = 48000
N = int(DUR*SR)
rng = np.random.default_rng(7)
t = np.arange(N)/SR
def env(a,b,fi=0.5,fo=0.5,shape=None):
    e = np.zeros(N); i0,i1=int(a*SR),int(b*SR)
    seg = np.ones(i1-i0)
    nfi,nfo=int(fi*SR),int(fo*SR)
    if nfi: seg[:nfi]=np.linspace(0,1,nfi)**2
    if nfo: seg[-nfo:]*=np.linspace(1,0,nfo)**2
    e[i0:i1]=seg; return e
def lp(x,f,o=2): b,a=signal.butter(o,f/(SR/2)); return signal.lfilter(b,a,x)
def hp(x,f,o=2): b,a=signal.butter(o,f/(SR/2),'high'); return signal.lfilter(b,a,x)
def bp(x,f1,f2,o=2): b,a=signal.butter(o,[f1/(SR/2),f2/(SR/2)],'band'); return signal.lfilter(b,a,x)
def noise(n=N): return rng.standard_normal(n)
def place(buf, x, at, gain=1.0):
    i=int(at*SR); j=min(N,i+x.shape[-1])
    if i<N: buf[...,i:j]+=gain*x[...,:j-i]
def reverb_ir(sec=3.0, damp=3.0, seed=1):
    r=np.random.default_rng(seed); n=int(sec*SR); tt=np.arange(n)/SR
    ir=np.stack([r.standard_normal(n),r.standard_normal(n)])*np.exp(-damp*tt)
    ir=lp(ir,6000); ir[:, :int(0.02*SR)]*=np.linspace(0,1,int(0.02*SR))
    return ir/np.sqrt((ir**2).sum(axis=1,keepdims=True))
def conv(x, ir):  # x stereo
    return np.stack([signal.fftconvolve(x[c], ir[c])[:N] for c in range(2)])
def st(x, pan=0.0): return np.stack([x*(1-pan)*0.5*2**.5/1.414*1.414, x*(1+pan)*0.5*2**.5/1.414*1.414])*0.5**.5*1.414


def saw(f, ph=0.0): return 2*((f*t+ph)%1.0)-1
def kick(d=0.6):
    n=int(d*SR); tt=np.arange(n)/SR
    f=45+110*np.exp(-tt*30); ph=2*np.pi*np.cumsum(f)/SR
    return np.sin(ph)*np.exp(-tt*6) + 0.25*lp(noise(n),900)*np.exp(-tt*40)
def clap(seed):
    r=np.random.default_rng(seed); n=int(0.3*SR); tt=np.arange(n)/SR
    e=sum(np.exp(-np.clip(tt-k*0.011,0,None)*60)*(tt>=k*0.011) for k in range(3))
    return bp(r.standard_normal(n),900,6000)*e
def hat(seed, d=0.05):
    r=np.random.default_rng(seed); n=int(d*SR); tt=np.arange(n)/SR
    return hp(r.standard_normal(n),7000)*np.exp(-tt*80)
def metal(d=1.6, base=200, seed=0):
    r=np.random.default_rng(seed); n=int(d*SR); tt=np.arange(n)/SR
    x=sum(r.uniform(.3,1)*np.sin(2*np.pi*base*q*tt+r.uniform(0,6))*np.exp(-tt*r.uniform(2,6)*q**.5) for q in [1,1.47,2.09,2.56,3.17,4.08])
    return x/np.max(np.abs(x))
mus=np.zeros((2,N))
TS=T_RESOLVE+0.15
# --- tense part: low pulse + dissonant pad
f0=36.71
drone=(0.55*np.sin(2*np.pi*f0*t)+0.3*np.sin(2*np.pi*f0*2*t))*env(0,TS,0.05,0.4)
mus+=st(drone)*0.22
tpad=sum(saw(n0*dd,r_) for n0 in [146.83,155.56,220.0] for dd,r_ in [(1,0),(1.006,.3)])
mus+=st(lp(tpad,700))*env(0,TS,0.3,0.5)*0.035
B1=60/120
tb=0.0;k=0
while tb<TS-0.2:
    if k%4==0 and tb>T_DEV-0.1: place(mus,st(kick()),tb,0.7)
    place(mus,st(hat(k),0.3*(1 if k%2 else -1)),tb,0.10 if tb<T_LOAD else 0.16)
    tb+=B1/2 if tb>T_LOAD else B1; k+=1
# --- motivational part: 100 BPM, major progression C G Am F
B2=60/100
prog=[[130.81,164.81,196.0,261.63],[123.47,146.83,196.0,246.94],[110.0,130.81,164.81,220.0],[87.31,130.81,174.61,220.0]]
pad=np.zeros(N); bass=np.zeros(N)
for c in range(16):
    a=TS+c*B2*4; b=a+B2*4
    if a>DUR: break
    g=env(a,min(b+0.05,DUR),0.03,0.08)
    for n0 in prog[c%4]: pad+=sum(saw(n0*dd,r_) for dd,r_ in [(1,0),(1.004,.3),(0.996,.6)])*g
    bass+=np.sin(2*np.pi*prog[c%4][0]/2*t)*g
mot=env(TS,DUR,0.6,2.0)
mus+=np.stack([lp(pad,2200),np.roll(lp(pad,2200),200)])*mot*0.03 + st(bass)*mot*0.18
# arpeggio pluck
for k in range(int((DUR-TS)/(B2/2))):
    ta=TS+k*B2/2; c=int((ta-TS)/(B2*4))%4
    n0=prog[c][[0,2,1,3,2,1,3,2][k%8]]*2
    n_=int(0.35*SR); tt_=np.arange(n_)/SR
    pl=np.sin(2*np.pi*n0*tt_)*np.exp(-tt_*9)+0.3*np.sin(2*np.pi*n0*2*tt_)*np.exp(-tt_*14)
    place(mus,st(pl,0.4*(1 if k%2 else -1)),ta,0.09*min(1,(ta-TS)/3))
k=0;tb=TS
while tb<DUR-1.0:
    place(mus,st(kick()),tb,0.8 if tb>T_UI else 0.5)
    if k%2==1 and tb>T_UI-0.1: place(mus,st(clap(k),0.1),tb,0.35)
    place(mus,st(hat(k+99),0.3),tb+B2/2,0.12)
    tb+=B2;k+=1
# riser into resolve + into title
for at,dur in [(TS-2.0,2.0),(T_TITLE-1.6,1.6)]:
    rn=int(dur*SR); rt=np.arange(rn)/SR
    place(mus,st(bp(noise(rn),800,6000)*(rt/dur)**3),at,0.2)
for th,g in [(T_RESOLVE+0.15,0.5),(T_TITLE,0.6),(T_UI,0.25),(T_WINTER,0.25),(27.9,0.25),(T_BACK,0.25)]:
    place(mus,st(kick(1.2)),th,g); place(mus,st(metal(2.0,180,int(th*10))),th,g*0.2)
mus = mus*0.8 + conv(mus, reverb_ir(2.5,2.0))*0.3

sfx=np.zeros((2,N))
# PC fan whine, rising until boom
fan_env=env(0,T_BOOM,0.3,0.05)*(0.4+0.6*np.clip(t/T_BOOM,0,1)**1.5) + 0.35*env(T_BACK,DUR,0.5,1.0)
fpitch=np.cumsum(900+700*np.clip(t/T_BOOM,0,1)**2)/SR
whine=np.sin(2*np.pi*fpitch)*0.3+bp(noise(),300,3000)
sfx+=st(whine*fan_env)*0.10
# freeze: error ding
def ding(f1=880,f2=660):
    n_=int(0.5*SR); tt_=np.arange(n_)/SR
    return (np.sin(2*np.pi*f1*tt_)*(tt_<0.12)+np.sin(2*np.pi*f2*tt_)*(tt_>=0.12))*np.exp(-tt_*6)
place(sfx,st(ding()),T_FREEZE+0.2,0.6)
for k,e in enumerate(ERRT): place(sfx,st(ding(1000+80*k,750),0.4*(1 if k%2 else -1)),T_LOAD+e,0.45)
# keyboard typing in dev & back
def keys(a,b,seed):
    r=np.random.default_rng(seed); tt_=a
    while tt_<b:
        n_=int(0.03*SR); place(sfx,st(hp(r.standard_normal(n_),2500)*np.exp(-np.arange(n_)/SR*150),r.uniform(-.3,.3)),tt_,0.25)
        tt_+=r.uniform(0.07,0.18)
keys(T_DEV+0.3,T_LOAD-0.2,1); keys(T_BACK+0.2,T_TITLE-0.3,2)
# hiss of smoke
sfx+=st(hp(noise(),2000)*env(2.5,T_DEV,0.5,0.3)*0.04)+st(hp(noise(),1500)*env(T_LOAD+0.6,T_BOOM+2,0.5,1.5)*0.06)
# BOOM
n=int(4*SR); tt=np.arange(n)/SR
boom=np.sin(2*np.pi*np.cumsum(28+90*np.exp(-tt*7))/SR)*np.exp(-tt*1.1)+0.9*lp(noise(n),500)*np.exp(-tt*2.2)+0.5*hp(noise(n),2000)*np.exp(-tt*12)
place(sfx,st(boom),T_BOOM,2.4)
# debris tinkle
for k in range(14):
    place(sfx,st(metal(0.4,rng.uniform(1500,3500),k)*0.5,rng.uniform(-.7,.7)),T_BOOM+0.2+rng.uniform(0,1.2),0.12)
# whooshes
def whoosh(d=1.0,seed=0):
    r=np.random.default_rng(seed); n_=int(d*SR); tt_=np.arange(n_)/SR
    return bp(r.standard_normal(n_),200,2500)*np.sin(np.pi*tt_/d)**3
for th in [T_DEV-0.5,T_LOAD-0.5,T_UI-0.5,T_WINTER-0.5,27.4,T_BACK-0.5]:
    place(sfx,st(whoosh(seed=int(th))),th,0.25)
# wind in winter / fire crackle at people
sfx+=st(bp(noise(),150,900)*env(T_WINTER,27.9,0.4,0.4)*0.25)
n_=int((T_BACK-27.9)*SR); cr=np.zeros(n_)
for _ in range(110):
    i=rng.integers(0,n_-2000); L=rng.integers(80,700); cr[i:i+L]+=rng.uniform(.2,1)*hp(noise(L),1500)*np.exp(-np.arange(L)/L*6)
place(sfx,st(cr+lp(noise(n_),900)*0.2),27.9,0.35)
# pop on chips / like
for th in [wt('Виправляємо'),wt('оптимізуємо'),wt('тестуємо'),36.8]:
    n_=int(0.08*SR); tt_=np.arange(n_)/SR
    place(sfx,st(np.sin(2*np.pi*1300*tt_*(1+2*np.exp(-tt_*60)))*np.exp(-tt_*45)),th,0.5)
sfx = sfx*0.85 + conv(sfx, reverb_ir(2.0,2.5,5))*0.2

# ---------------- VOICE ----------------
vo = np.zeros((2,N)); vmono=np.zeros(N)
for name, at in VOICE:
    src = f"{W}/tts6/{name}.wav"; out=f"{W}/audio6/{name}_p.wav"
    subprocess.run(["ffmpeg","-y","-v","error","-i",src,"-af",
      "aresample=48000,rubberband=pitch=0.95:formant=shifted,highpass=f=65,equalizer=f=140:t=q:w=1.0:g=2.5,equalizer=f=3200:t=q:w=1.2:g=1.5,acompressor=threshold=-22dB:ratio=3:attack=4:release=90:makeup=2",
      "-ac","1","-ar","48000","-f","f32le",out.replace('.wav','.raw')],check=True)
    x=np.fromfile(out.replace('.wav','.raw'),dtype=np.float32).astype(np.float64)
    i=int(at*SR); j=min(N,i+x.shape[-1]); vmono[i:j]+=x[:j-i]
vo = np.stack([vmono,vmono])
vrev = conv(vo, reverb_ir(1.2,5.0,9))*0.07
vo = vo + vrev
# normalize voice RMS (active)
act = np.abs(vmono)>1e-3
vo *= 0.12/np.sqrt((vmono[act]**2).mean())
# duck music+sfx under voice
venv = lp(np.abs(vmono)>0.003, 3.0, 1).clip(0,1)
venv = np.clip(signal.lfilter([1-0.9995],[1,-0.9995], (np.abs(vmono)>0.004).astype(float))*4,0,1)
def rms(x): return np.sqrt((x**2).mean())
vr = rms(vo[0][act])
print("voice rms", vr, "mus rms", rms(mus), "sfx rms", rms(sfx))
mus *= (vr*10**(-8/20))/rms(mus)      # music bed ~9 dB under voice (before ducking)
sfx *= (vr*10**(-10/20))/rms(sfx)
duck = 1 - 0.5*venv                   # ~ -6 dB more under narration
bed = (mus + sfx)*duck
mix = bed + vo
print("bed rms during voice", rms(bed[0][act]), "voice", vr)
mix = np.tanh(mix*1.4)/1.4
mix /= np.max(np.abs(mix))*1.12
def wr(x,p):
    raw=p+'.raw'; x.T.astype(np.float32).tofile(raw)
    subprocess.run(["ffmpeg","-y","-v","error","-f","f32le","-ar",str(SR),"-ac","2","-i",raw,p],check=True); os.remove(raw)
wr(mix, f"{W}/audio6/mix.wav")
wr(vo/np.max(np.abs(vo))*0.9, f"{W}/audio6/voice.wav")
wr((mus+sfx)/np.max(np.abs(mus+sfx))*0.85, f"{W}/audio6/music_sfx.wav")
print("ok")
