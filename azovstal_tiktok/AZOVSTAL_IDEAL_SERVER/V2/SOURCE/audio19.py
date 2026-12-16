import numpy as np, subprocess, sys, os
from scipy import signal
sys.path.insert(0, os.path.dirname(__file__))
from timeline18 import *

W = "/tmp/claude-0/s/971302904775/scratchpad"
SR = 48000
N = int(DUR*SR)
rng = np.random.default_rng(7)
t = np.arange(N)/SR
def env(a,b,fi=0.5,fo=0.5,shape=None):
    e = np.zeros(N); i0,i1=int(a*SR),int(b*SR)
    seg = np.ones(i1-i0)
    nfi,nfo=min(int(fi*SR),len(seg)//2),min(int(fo*SR),len(seg)//2)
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


import render19 as RR
ACC = RR.ACCENTS
SECTS = [('hook', 0, T_LIST), ('list', T_LIST, T_NOISE), ('noise', T_NOISE, T_QUIET), ('quiet', T_QUIET, T_Q1), ('q', T_Q1, T_ATM),
         ('atm', T_ATM, T_PHIL), ('phil', T_PHIL, T_AZ), ('az', T_AZ, T_PIL), ('pil', T_PIL, T_CAND), ('cand', T_CAND, T_FIN), ('fin', T_FIN, DUR)]
def sect(x):
    for nm, a, b in SECTS:
        if a <= x < b: return nm
    return 'fin'
sec_arr = np.array([sect(x) for x in np.arange(0, DUR, 0.01)])
def sect_gain(d, sm=4):
    g = np.array([d.get(s_, 0) for s_ in sec_arr], float)
    g = np.repeat(g, int(SR * 0.01))[:N]
    g = np.pad(g, (0, N - len(g)), 'edge')
    return lp(g, sm, 1)
def sine(f0, ph=0.0): return np.sin(2 * np.pi * f0 * t + ph)
mus = np.zeros((2, N))
# drone (D minor), breathing
lfo = 0.5 + 0.5 * np.sin(2 * np.pi * 0.07 * t)
drone = 0.8 * sine(36.71) + 0.35 * sine(73.42, 1.0) + lp(saw(36.71) + saw(36.85, .4) + saw(55.0, .7) * 0.6, 150)
drone = drone * (0.8 + 0.2 * lfo)
mus += np.stack([drone, np.roll(drone, 240)]) * sect_gain({'hook': 0.15, 'list': 0.15, 'noise': 0.2, 'quiet': 0.05, 'q': 0.13, 'atm': 0.16,
                                                          'phil': 0.15, 'az': 0.19, 'pil': 0.18, 'cand': 0.2, 'fin': 0.17}, 1)
Dm = [146.83, 174.61, 220.0]; Bb = [116.54, 146.83, 174.61]; F = [174.61, 220.0, 261.63]; C = [130.81, 164.81, 196.0]; Gm = [98.0, 146.83, 196.0]
CHD = {'hook': Dm, 'list': Dm, 'noise': [146.83, 155.56, 220.0], 'quiet': Dm, 'q': Bb, 'atm': Gm, 'phil': Bb, 'az': F, 'pil': C, 'cand': Bb, 'fin': Dm + [293.66]}
pad = np.zeros(N)
for nm, a_, b_ in SECTS:
    g = env(max(0, a_ - 0.3), min(DUR, b_ + 0.5), 0.9, 0.8)
    for n0 in CHD[nm]:
        pad += sum(saw(n0 * dd, r_) for dd, r_ in [(1, 0), (1.005, .3), (0.995, .6)]) * g
padL = lp(lp(bp(pad, 80, 2600), 900), 1300)
mus += np.stack([padL, np.roll(padL, 520)]) * sect_gain({'hook': 0.008, 'list': 0.01, 'noise': 0.012, 'quiet': 0.004, 'q': 0.012, 'atm': 0.018,
                                                        'phil': 0.02, 'az': 0.026, 'pil': 0.026, 'cand': 0.03, 'fin': 0.03}, 1)
def pno(fq, d=2.6):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    x = sum((0.55 ** (k - 1)) * np.sin(2 * np.pi * fq * k * (1 + 0.0007 * k * k) * tt_) * np.exp(-tt_ * (1.2 + 1.1 * k)) for k in range(1, 6))
    return x * (1 - np.exp(-tt_ * 300))
pn = np.zeros(N)
for a_, notes in [(0.9, [293.66, 220.0]), (T_QUIET + 0.4, [293.66, 261.63, 220.0]), (T_ATM + 0.3, [196.0, 233.08]), (T_PHIL + 0.3, [233.08, 220.0, 174.61]),
                  (T_FIN + 0.4, [293.66, 220.0, 146.83])]:
    for k, fq in enumerate(notes):
        place(pn, pno(fq), a_ + k * 0.95, 0.9 - 0.15 * k)
mus += np.stack([pn, np.roll(pn, int(0.015 * SR))]) * 0.05
def kick2(f0=46, d=1.0):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return np.sin(2 * np.pi * np.cumsum(f0 + 80 * np.exp(-tt_ * 28)) / SR) * np.exp(-tt_ * 3.5) + 0.12 * lp(noise(n_), 800) * np.exp(-tt_ * 40)
def tom(f0, d=0.9):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return np.sin(2 * np.pi * np.cumsum(f0 + 35 * np.exp(-tt_ * 10)) / SR) * np.exp(-tt_ * 4.5) + 0.15 * bp(noise(n_), 150, 1200) * np.exp(-tt_ * 18)
BEAT = 60 / 78
drums = np.zeros((2, N))
# noise: fast nervous pulse growing to the drop
seq = np.zeros(N); x = T_LIST; k = 0
while x < T_QUIET:
    u = cl01 = min(1, max(0, (x - T_LIST) / (T_QUIET - T_LIST)))
    fq = 146.83 * (2 if k % 4 == 2 else 1) * (1.5 if k % 8 == 5 else 1) * (1.06 if (k % 16 > 11 and x > T_NOISE) else 1)
    n_ = int(0.14 * SR); tt_ = np.arange(n_) / SR
    place(seq, (2 * ((fq * tt_) % 1.0) - 1) * np.exp(-tt_ * 22), x, (1.0 if k % 4 == 0 else 0.6) * (0.4 + 0.6 * u))
    if x > T_NOISE and k % 4 == 0: place(drums, st(kick2()), x, 0.25 + 0.25 * u)
    if x > T_NOISE and k % 2 == 1: place(drums, st(hat(k), 0.3), x, 0.05 + 0.05 * u)
    x += BEAT / 4 * (1 - 0.25 * u); k += 1
seq = lp(lp(seq, 1500), 2400)
mus += np.stack([np.roll(seq, 300), seq]) * 0.05
# questions / atmosphere: slow heartbeat
x = T_Q1 + 0.2
while x < T_PHIL - 0.4:
    place(drums, st(kick2()), x, 0.22); place(drums, st(kick2(44)), x + 0.24, 0.12)
    x += BEAT * 1.6
# az → pil → cand: steady build
x = T_AZ; k = 0
while x < T_FIN - 0.3:
    u = (x - T_AZ) / (T_FIN - T_AZ)
    place(drums, st(kick2()), x, 0.3 + 0.32 * u)
    if k % 2: place(drums, st(tom(100), 0.2), x + BEAT / 2, 0.12 + 0.16 * u)
    if x > T_PIL and k % 4 == 2: place(drums, st(clap(k), -0.1), x, 0.06 + 0.06 * u)
    x += BEAT; k += 1
mus += drums
for a_, b_ in [(T_NOISE - 1.0, T_NOISE + 0.1), (T_QUIET - 2.2, T_QUIET), (T_AZ - 1.2, T_AZ + 0.1), (T_FIN - 1.4, T_FIN + 0.3)]:
    rn = int((b_ - a_) * SR); rt = np.arange(rn) / SR
    place(mus, st(bp(noise(rn), 300, 6000) * (rt / rt[-1]) ** 2.6 * 0.08), a_)
# hard silence at the drop
mus *= 1 - 0.85 * env(T_QUIET, T_Q1 - 0.6, 0.02, 1.2)
mus = mus * 0.85 + conv(mus, reverb_ir(3.4, 1.4)) * 0.32
mus *= env(0, DUR, 1.0, 1.8)
wind = lp(bp(noise(), 140, 2200), 1000)
wl = 0.5 + 0.5 * np.sin(2 * np.pi * 0.11 * t) * np.sin(2 * np.pi * 0.047 * t + 1)
wind = wind * (0.4 + 0.6 * wl)
amb = np.stack([wind, np.roll(wind, 3000)]) * sect_gain({'hook': 0.06, 'list': 0.03, 'noise': 0.02, 'quiet': 0.08, 'q': 0.04, 'atm': 0.06,
                                                        'phil': 0.05, 'az': 0.03, 'pil': 0.03, 'cand': 0.04, 'fin': 0.045}, 1)
# distant footsteps on gravel during quiet / atmosphere
stp = np.zeros(N); x = T_QUIET + 0.6
while x < T_PHIL:
    if not (T_Q1 < x < T_ATM):
        n_ = int(0.18 * SR); tt_ = np.arange(n_) / SR
        place(stp, bp(noise(n_), 300, 3000) * np.exp(-tt_ * 30) * (0.8 + 0.4 * rng.random()), x)
    x += 0.62 + 0.06 * rng.random()
amb += np.stack([stp, np.roll(stp, 200)]) * 0.012
def hitx(d=2.0, f0=34):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    x = np.sin(2 * np.pi * np.cumsum(f0 + 90 * np.exp(-tt_ * 8)) / SR) * np.exp(-tt_ * 1.4)
    x += 0.45 * lp(noise(n_), 600) * np.exp(-tt_ * 4) + 0.15 * hp(noise(n_), 3500) * np.exp(-tt_ * 16)
    return np.tanh(x * 1.6)
def whoosh(d=0.7, seed=0, f1=200, f2=2800):
    r = np.random.default_rng(seed); n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return bp(r.standard_normal(n_), f1, f2) * np.sin(np.pi * tt_ / d) ** 3
def tick(f0=1800, d=0.12):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return (np.sin(2 * np.pi * f0 * tt_) * 0.5 + hp(noise(n_), 3000) * 0.3) * np.exp(-tt_ * 40)
def bolt(seed):  # mechanical click-clack (rifle bolt style)
    r = np.random.default_rng(seed); out = np.zeros(int(0.5 * SR))
    for k_, (dt, f0) in enumerate([(0.0, 2400), (0.13, 1700), (0.27, 2900)]):
        n_ = int(0.06 * SR); tt_ = np.arange(n_) / SR
        z = bp(r.standard_normal(n_), f0 * 0.6, min(f0 * 2.2, 20000)) * np.exp(-tt_ * 90)
        i = int(dt * SR); out[i:i + n_] += z
    return out
sfx = np.zeros((2, N))
for at, kind in ACC:
    if kind == 'boom':
        place(sfx, st(hitx(3.0, 30)), at, 0.5)
    elif kind in ('impact', 'impact2'):
        place(sfx, st(hitx(2.2, 36)), at, 0.6 if kind == 'impact' else 0.35); place(sfx, st(metal(1.6, 140, 5)), at, 0.04)
    elif kind == 'logo':
        place(sfx, st(hitx(3.0, 28)), at + 0.02, 0.8)
        n_ = int(2.0 * SR); tt_ = np.arange(n_) / SR
        sh = sum(np.sin(2 * np.pi * fq * tt_ + k) * np.exp(-tt_ * (2.2 + k)) for k, fq in enumerate([587.3, 880.0, 1174.7]))
        place(sfx, st(sh, 0.15), at + 0.4, 0.05)
    elif kind == 'soft':
        place(sfx, st(tick(1400)), at, 0.12)
    elif kind == 'title':
        place(sfx, st(whoosh(0.5, int(at * 13), 300, 3500), 0.2 * (1 if int(at * 10) % 2 else -1)), at - 0.25, 0.18)
        place(sfx, st(hitx(1.0, 52)), at, 0.22)
    elif kind == 'stick':
        place(sfx, st(hitx(0.6, 70)), at, 0.25); place(sfx, st(tick(900, 0.08), 0.3), at, 0.25)
    elif kind == 'tick':
        place(sfx, st(tick(2200, 0.06), 0.4 * (1 if int(at * 10) % 2 else -1)), at, 0.12)
    elif kind == 'ok':
        place(sfx, st(bolt(int(at * 10)), 0.15), at - 0.05, 0.35)
    elif kind == 'strike':
        place(sfx, st(whoosh(0.3, int(at * 17), 1200, 6000)), at - 0.05, 0.25)
    elif kind == 'drop':
        n_ = int(1.2 * SR); tt_ = np.arange(n_) / SR
        place(sfx, st(np.sin(2 * np.pi * np.cumsum(90 * np.exp(-tt_ * 2.5) + 30) / SR) * np.exp(-tt_ * 2.0)), at, 0.5)
        place(sfx, st(hitx(2.5, 30)), at, 0.4)
    elif kind == 'cut':
        place(sfx, st(tick(2600, 0.05), 0.15), at, 0.08); place(sfx, st(whoosh(0.25, int(at * 31), 1500, 7000)), at - 0.12, 0.05)
    elif kind == 'radio':
        n_ = int(0.45 * SR); tt_ = np.arange(n_) / SR
        r_ = np.random.default_rng(int(at * 100))
        z = bp(r_.standard_normal(n_), 900, 6000) * (r_.random(n_) > 0.3) * np.sin(np.pi * tt_ / 0.45) ** 2
        place(sfx, st(z, 0.1), at - 0.12, 0.16)
        place(sfx, st(whoosh(0.8, int(at * 7))), at - 0.4, 0.22)
    elif kind == 'whoosh':
        place(sfx, st(whoosh(0.55, int(at * 13), 250, 4000), 0.3 * (1 if int(at * 10) % 2 else -1)), at - 0.18, 0.22)
    elif kind == 'swell':
        n_ = int(0.9 * SR); tt_ = np.arange(n_) / SR
        z = bp(np.random.default_rng(int(at * 9)).standard_normal(n_), 400, 5000) * np.sin(np.pi * tt_ / 0.9) ** 3
        place(sfx, st(z), at - 0.3, 0.1)
    elif kind == 'pop':
        place(sfx, st(tick(700, 0.12)), at, 0.3); place(sfx, st(hitx(0.5, 80)), at + 0.25, 0.2)
    elif kind == 'final':
        place(sfx, st(hitx(4.0, 26)), at, 1.0); place(sfx, st(metal(3.0, 110, 9)), at, 0.07)
# radio-static texture under the overload
stat = bp(noise(), 1500, 7000) * (np.abs(lp(noise(), 20)) > 0.05)
sfx += np.stack([stat, np.roll(stat, 700)]) * sect_gain({'noise': 0.02}, 3)
sfx = sfx * 0.85 + conv(sfx, reverb_ir(2.2, 2.0, 5)) * 0.25
# ---------------- VOICE
from scipy.io import wavfile
os.makedirs(f"{W}/audio19", exist_ok=True)
subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", f"{W}/ep04/voice.wav", "-ac", "1", "-ar", "48000", "-f", "f32le", f"{W}/audio19/v.raw"], check=True)
x = np.fromfile(f"{W}/audio19/v.raw", dtype=np.float32).astype(np.float64)
vmono = np.zeros(N); vmono[:min(N, len(x))] = x[:N]
vo = np.stack([vmono, vmono])
vo = vo + conv(vo, reverb_ir(1.0, 6.0, 9)) * 0.05
act = np.abs(vmono) > 1e-3
vo *= 0.12 / np.sqrt((vmono[act] ** 2).mean())
venv = np.clip(signal.lfilter([1 - 0.9995], [1, -0.9995], (np.abs(vmono) > 0.004).astype(float)) * 4, 0, 1)
def rms(x): return np.sqrt((x ** 2).mean())
vr = rms(vo[0][act])
mus *= (vr * 10 ** (-10 / 20)) / rms(mus)
amb *= (vr * 10 ** (-20 / 20)) / rms(amb)
sfx *= (vr * 10 ** (-11 / 20)) / rms(sfx)
duck = 1 - 0.5 * venv
bed = (mus + amb) * duck + sfx * (1 - 0.3 * venv)
mix = bed + vo
print("bed rms during voice", rms(bed[0][act]), "voice", vr, "ratio dB", 20 * np.log10(rms(bed[0][act]) / vr))
mix = np.tanh(mix * 1.2) / 1.2
mix /= np.max(np.abs(mix)) * 1.12
def wr(x, p):
    raw = p + '.raw'; x.T.astype(np.float32).tofile(raw)
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "f32le", "-ar", str(SR), "-ac", "2", "-i", raw, p], check=True); os.remove(raw)
wr(mix, f"{W}/audio19/mix.wav")
wr((mus + amb + sfx) / np.max(np.abs(mus + amb + sfx)) * 0.85, f"{W}/audio19/music_sfx.wav")
print("ok")
