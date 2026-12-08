import numpy as np, subprocess, sys, os
from scipy import signal
sys.path.insert(0, os.path.dirname(__file__))
from timeline5 import *
T_FINAL=T_LOGO; T_IMPACT=T_LOGO; T_VANILLA=T_DISCORD; T_NOTRADER=T_WINTER; T_PVP=T_WINTER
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

BEAT = 60/78
# ---------------- MUSIC ----------------
mus = np.zeros((2,N))
# sub drone: D1/D2 with slow movement
f0 = 36.71
drone = 0.55*np.sin(2*np.pi*f0*t) + 0.30*np.sin(2*np.pi*f0*2*t+0.3) + 0.10*np.sin(2*np.pi*f0*3.003*t)
drone *= 0.75+0.25*np.sin(2*np.pi*0.07*t)
dr_env = env(0.0,DUR,0.1,3.0)*(0.75+0.25*np.clip((t-11)/8,0,1)) * (1-0.75*env(T_IMPACT-0.9,T_IMPACT-0.05,0.3,0.05))
mus += st(drone*dr_env)*0.22
# analog pad: detuned saws, D minor -> Bb -> F -> C progression (i - VI - III - VII)
def saw(f, ph=0.0): return 2*((f*t+ph)%1.0)-1
chords = [(0,[146.83,174.61,220.0]),(BEAT*8,[116.54,146.83,174.61]),(BEAT*16,[130.81,174.61,220.0]),(BEAT*24,[130.81,164.81,196.0])]
pad = np.zeros(N)
cyc = BEAT*32
for k,(off,notes) in enumerate(chords):
    for n0 in notes:
        sig = sum(saw(n0*d, r) for d,r in [(1,0),(1.004,.3),(0.996,.6),(0.5,.1)])
        gate = (((t-off)%cyc) < BEAT*8).astype(float)
        gate = signal.lfilter([1-0.9997],[1,-0.9997],gate)  # smooth
        pad += sig*gate
cut = 500+1700*np.clip((t-2)/20,0,1)**1.2   # filter opens over time
# time-varying LP via block processing
padf = np.zeros(N); blk=2400; zi=None
for i in range(0,N,blk):
    b,a = signal.butter(2, cut[i]/(SR/2)); 
    if zi is None: zi = signal.lfilter_zi(b,a)*0
    padf[i:i+blk], zi = signal.lfilter(b,a,pad[i:i+blk],zi=zi)
pad_env = env(0.0,T_FINAL,0.3,0.5) + 0.9*env(T_IMPACT+0.6,DUR,0.5,2.5)
mus += np.stack([padf*0.9, np.roll(padf,240)*0.9])*pad_env*0.045
# high cold texture: filtered noise shimmer
shim = bp(noise(),3000,7000)*(0.5+0.5*np.sin(2*np.pi*0.13*t))
mus += st(shim*env(2,T_FINAL,3,1)*0.010)
# percussion
def kick(d=0.9):
    n=int(d*SR); tt=np.arange(n)/SR
    f=45+90*np.exp(-tt*28); ph=2*np.pi*np.cumsum(f)/SR
    return np.sin(ph)*np.exp(-tt*4.5) + 0.25*lp(noise(n),900)*np.exp(-tt*40)
def metal(d=1.6, base=None, seed=0):
    r=np.random.default_rng(seed); n=int(d*SR); tt=np.arange(n)/SR
    base = base or r.uniform(180,260)
    ratios=[1,1.47,2.09,2.56,3.17,4.08,5.31]
    x=sum(r.uniform(.3,1)*np.sin(2*np.pi*base*q*tt+r.uniform(0,6))*np.exp(-tt*r.uniform(2,6)*q**.5) for q in ratios)
    x+=0.6*hp(r.standard_normal(n),2000)*np.exp(-tt*30)
    return x/np.max(np.abs(x))
def snare_ind(d=0.6,seed=0):
    r=np.random.default_rng(seed); n=int(d*SR); tt=np.arange(n)/SR
    return bp(r.standard_normal(n),400,5000)*np.exp(-tt*14) + 0.4*np.sin(2*np.pi*180*tt)*np.exp(-tt*25)
perc = np.zeros((2,N))
t0 = T_TOMORROW
nb = 0
tb = t0
while tb < T_FINAL-0.3:
    sect = 'A' if tb<T_VANILLA-0.3 else ('B' if tb<T_FINAL else 'C')
    pos = nb % 8
    g = 1.0
    if sect=='A':
        if pos in (0,): place(perc, st(kick()), tb, 0.85)
        if pos==4: place(perc, st(metal(seed=nb),-0.3), tb, 0.16)
    elif sect=='B':
        if pos in (0,3,5): place(perc, st(kick()), tb, 0.85 if pos==0 else 0.55)
        if pos in (2,6): place(perc, st(snare_ind(seed=nb),0.2), tb, 0.30)
        if pos==7: place(perc, st(metal(seed=nb),0.4), tb+BEAT/2, 0.12)
        # ticking hats on 8ths, very quiet
        place(perc, st(hp(noise(int(.05*SR)),6000)*np.exp(-np.arange(int(.05*SR))/SR*90), 0.5), tb, 0.06)
        place(perc, st(hp(noise(int(.05*SR)),6000)*np.exp(-np.arange(int(.05*SR))/SR*90), -0.5), tb+BEAT/2, 0.04)
    else:
        if pos==0: place(perc, st(kick()), tb, 0.6)
        if pos==4: place(perc, st(metal(seed=nb+50),-0.2), tb, 0.10)
    tb += BEAT; nb += 1
# ramp in 40.5->48: rising tom roll before finale
for k in range(12):
    tt_ = 46.9 + k*(1.55/12)**1.0* (1)
    place(perc, st(kick(0.4)), T_IMPACT-1.6+k*0.13, 0.12+0.04*k)
mus += perc*1.6
# riser before impact
rn = int(2.6*SR); rt = np.arange(rn)/SR
riser = bp(noise(rn), 800, 6000)*(rt/2.6)**3
place(mus, st(riser), T_IMPACT-2.6, 0.18)
# reverse cymbal-ish suck in
# FINAL IMPACT
n=int(6*SR); tt=np.arange(n)/SR
boom = np.sin(2*np.pi*np.cumsum(30+70*np.exp(-tt*6))/SR)*np.exp(-tt*0.9)
boom += 0.5*lp(noise(n),300)*np.exp(-tt*2.5)
boom += 0.35*metal(6, base=73, seed=99)*np.exp(-tt*0.6)
braam = sum(saw_ for saw_ in [])
place(mus, st(boom), T_IMPACT, 2.6)
# low brass-like braam: filtered saw stack D1
bn=int(5*SR); bt=np.arange(bn)/SR
br = sum(2*((f*bt)%1)-1 for f in [36.71,36.9,73.42,73.1,110.0])
br = lp(br, 400)*np.minimum(1,bt/0.05)*np.exp(-bt*0.7)
place(mus, st(br), T_IMPACT, 0.35)
# title hits (soft impacts)
for th, g in [(T_TOMORROW,0.6),(T_TOMORROW+0.4,0.5),(T_DISCORD,0.25),(T_WINTER,0.3)]:
    place(mus, st(kick(1.2)), th, g)
    place(mus, st(metal(2.0, seed=int(th*10)), 0.1), th, g*0.25)
# reverb on music
ir = reverb_ir(3.5, 1.6)
mus = mus*0.8 + conv(mus, ir)*0.35

# ---------------- SFX ----------------
sfx = np.zeros((2,N))
# wind: two decorrelated bands with gusts
_gx = np.arange(0,DUR+3,1.5); gust = np.interp(t, _gx, rng.uniform(0.3,1.0,len(_gx)))
gust = lp(gust, 1.0)
wl = bp(noise(),150,900)*gust; wr = bp(noise(),150,900)*np.roll(gust,SR//2)
whi = bp(noise(),1200,3200)*gust**2
wind_env = 0.6*env(0,4.8,0.05,0.4)+0.15*env(4.6,T_WINTER,0.4,0.4)+0.7*env(T_WINTER,T_LOGO+0.3,0.4,0.6)+0.3*env(T_LOGO,DUR,1,1.5)
sfx += np.stack([wl,wr])*wind_env*0.10 + st(whi*wind_env*0.04)
# thunder
def thunder(d=6,seed=0):
    r=np.random.default_rng(seed); n=int(d*SR); tt=np.arange(n)/SR
    x=lp(r.standard_normal(n),180)*(np.exp(-tt*0.9))
    crack=hp(r.standard_normal(n),300)*np.exp(-tt*9)*0.4
    rumb = 1+0.6*np.sin(2*np.pi*r.uniform(1,3)*tt)
    x=(x*rumb+crack)*np.minimum(1,tt/0.08)
    return x/np.max(np.abs(x))
for th,g,s in [(T_WINTER+0.2,0.25,3)]:
    place(sfx, st(thunder(seed=s), 0.2*(s%2*2-1)), th, g)
# clock ticks (time motif) in the intro
for k in range(6):
    n_=int(0.06*SR); tt_=np.arange(n_)/SR
    tick=(np.sin(2*np.pi*2600*tt_)+0.6*hp(noise(n_),3000))*np.exp(-tt_*120)
    pass
# metallic groan in industrial scene
gn=int(5*SR); gt=np.arange(gn)/SR
groan = sum(np.sin(2*np.pi*(f*(1+0.03*np.sin(2*np.pi*0.3*gt)))*gt) for f in [97,143,211,388])
groan = bp(groan+0.3*noise(gn),80,1200)*np.sin(np.pi*gt/5)**2


# footsteps in snow
def step(seed):
    r=np.random.default_rng(seed); n=int(0.22*SR); tt=np.arange(n)/SR
    x=bp(r.standard_normal(n),500,4000)*np.exp(-tt*22)*(1+0.5*r.standard_normal(n).clip(0,3)*0.3)
    return x
for a,b,g in [(0.1,3.0,0.10)]:
    k=0; tt_=a
    while tt_<b:
        place(sfx, st(step(k+int(a*10)), 0.15*(1 if k%2 else -1)), tt_, g); tt_+=0.52; k+=1
# fire crackle
def fire(a,b,g):
    n=int((b-a)*SR); tt=np.arange(n)/SR
    hiss = lp(noise(n),900)*0.25
    cr = np.zeros(n)
    for _ in range(int((b-a)*28)):
        i=rng.integers(0,n-2000); L=rng.integers(80,700)
        cr[i:i+L]+=rng.uniform(.2,1)*hp(noise(L),1500)*np.exp(-np.arange(L)/L*6)
    x=(hiss+cr)*np.minimum(1,tt/0.5)*np.minimum(1,(b-a-tt)/0.6)
    place(sfx, st(x,0.1), a, g)
pass
# distant gunshots (PvP): muffled
def shot(seed):
    r=np.random.default_rng(seed); n=int(1.5*SR); tt=np.arange(n)/SR
    x=lp(r.standard_normal(n),700)*np.exp(-tt*7)+0.6*np.sin(2*np.pi*60*tt)*np.exp(-tt*12)
    return x
for th,s in []:
    place(sfx, st(shot(s), 0.4*(s%2*2-1)), th, 0.30)
# low whoosh transitions
def whoosh(d=1.2,seed=0):
    r=np.random.default_rng(seed); n=int(d*SR); tt=np.arange(n)/SR
    x=bp(r.standard_normal(n),200,2500)*np.sin(np.pi*tt/d)**3
    return x
for th in [T_TOMORROW-0.5,T_DISCORD-0.4,T_WINTER-0.4]:
    place(sfx, st(whoosh(seed=int(th))), th, 0.12)
def pop(f0=1400, d=0.09, seed=0):
    n_=int(d*SR); tt_=np.arange(n_)/SR
    return (np.sin(2*np.pi*f0*tt_*(1+2*np.exp(-tt_*60)))*np.exp(-tt_*45) + 0.3*hp(noise(n_),3000)*np.exp(-tt_*90))
for th,fq in [(0.35,1200),(1.15,1350),(2.85,1500)]:
    place(sfx, st(pop(fq)), th, 0.55)
for ts,_ in CH_SW:
    place(sfx, st(pop(900,0.06),-0.3), ts, 0.35)
    for k in range(3): place(sfx, st(pop(1700,0.05),0.3), ts+0.15+k*0.45, 0.22)
place(sfx, st(pop(700,0.12)), 23.75, 0.7)
place(sfx, st(pop(1900,0.1)), 23.9, 0.45)
sfx = sfx*0.85 + conv(sfx, reverb_ir(2.5,2.2,5))*0.25

# ---------------- VOICE ----------------
vo = np.zeros((2,N)); vmono=np.zeros(N)
for name, at in VOICE:
    src = f"{W}/tts5/{name}.wav"; out=f"{W}/audio5/{name}_p.wav"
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
sfx *= (vr*10**(-13/20))/rms(sfx)
duck = 1 - 0.5*venv                   # ~ -6 dB more under narration
bed = (mus + sfx)*duck
mix = bed + vo
print("bed rms during voice", rms(bed[0][act]), "voice", vr)
mix = np.tanh(mix*1.4)/1.4
mix /= np.max(np.abs(mix))*1.12
def wr(x,p):
    raw=p+'.raw'; x.T.astype(np.float32).tofile(raw)
    subprocess.run(["ffmpeg","-y","-v","error","-f","f32le","-ar",str(SR),"-ac","2","-i",raw,p],check=True); os.remove(raw)
wr(mix, f"{W}/audio5/mix.wav")
wr(vo/np.max(np.abs(vo))*0.9, f"{W}/audio5/voice.wav")
wr((mus+sfx)/np.max(np.abs(mus+sfx))*0.85, f"{W}/audio5/music_sfx.wav")
print("ok")
