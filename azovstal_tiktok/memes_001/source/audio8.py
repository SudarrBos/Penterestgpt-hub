import numpy as np, subprocess, sys, os
from scipy import signal
sys.path.insert(0, os.path.dirname(__file__))
DUR = 30.2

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
from render8 import MASCOT, T_CAR, car_pos, CAM0
mix = np.zeros((2, N))
amb = np.zeros((2, N))
def lin(at, tt):  # piecewise-linear envelope
    return np.interp(t, [a for a, _ in at], [b for _, b in at])
# ---- wind
wn = np.stack([bp(noise(), 120, 1400), bp(noise(), 120, 1400)])
gust = lp(noise(), 0.4, 1); gust = 0.6 + 0.4 * gust / np.max(np.abs(gust))
wlev = lin([(0, .5), (4.7, .5), (4.9, .9), (5.8, 1.0), (5.88, 0), (6.2, 0), (6.25, .45), (12, .45), (12.2, .6), (16.4, .6), (20.4, .55), (21, .8), (26.1, .8), (27.9, .5), (30.2, .5)], t)
amb += wn * gust * wlev * 0.5
# comedic whistling wind in the 'look around' + empty base pause
for a, b, f0 in [(4.85, 5.88, 900), (21.2, 23.6, 760)]:
    m = (t >= a) & (t < b)
    fr = f0 + 220 * np.sin(2 * np.pi * 0.9 * (t - a)) + 40 * np.sin(2 * np.pi * 5.5 * t)
    ph = np.cumsum(fr) / SR
    wh = np.sin(2 * np.pi * ph) * env(a, b, 0.35, 0.3) * m
    wh = bp(wh + 0.3 * noise() * m, f0 * 0.6, f0 * 1.8)
    amb += st(wh, 0.2) * 0.11
# ---- snow footsteps while running
r = np.random.default_rng(3)
def crunch(seed):
    rr = np.random.default_rng(seed); n_ = int(0.16 * SR); tt_ = np.arange(n_) / SR
    x = bp(rr.standard_normal(n_), 500, 5000) * np.exp(-tt_ * 22)
    cr = np.zeros(n_)
    for _ in range(25):
        i = rr.integers(0, n_ - 200); cr[i:i + 60] += rr.uniform(-1, 1) * np.exp(-np.arange(60) / 12)
    return x + 0.8 * hp(cr, 2000)
k = 0; ts = 0.05
while ts < 4.85:
    sp_ = 1.0 if ts < 2.8 else 1 / 0.9
    place(amb, st(crunch(k), 0.25 * (1 if k % 2 else -1)), ts, 0.55)
    k += 1; ts += 1 / (2.7 * (0.9 if ts >= 2.8 else 1.0))
place(amb, st(crunch(99)), 5.0, 0.4)
# ---- shuffle steps at turns
for ts in (10.4, 19.35, 19.7, 27.1):
    place(amb, st(crunch(int(ts * 10))), ts, 0.35)

sfx = np.zeros((2, N))
def whoosh(d=1.0, seed=0, f1=200, f2=2500):
    rr = np.random.default_rng(seed); n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return bp(rr.standard_normal(n_), f1, f2) * np.sin(np.pi * tt_ / d) ** 3
def pop(f0=900):
    n_ = int(0.12 * SR); tt_ = np.arange(n_) / SR
    return np.sin(2 * np.pi * f0 * tt_ * (1 + 1.5 * np.exp(-tt_ * 40))) * np.exp(-tt_ * 30)
def slide(f1, f2, d):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    fr = f1 * (f2 / f1) ** (tt_ / d) * (1 + 0.02 * np.sin(2 * np.pi * 7 * tt_))
    return np.sin(2 * np.pi * np.cumsum(fr) / SR) * np.sin(np.pi * tt_ / d) ** 0.5
def boing(f0=220, d=0.45):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    fr = f0 * (1 + 0.5 * np.sin(2 * np.pi * 14 * tt_) * np.exp(-tt_ * 6))
    return np.sin(2 * np.pi * np.cumsum(fr) / SR) * np.exp(-tt_ * 6)
def sting(freqs, d, cut=1800):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    x = sum(2 * ((fq * tt_ * dd) % 1) - 1 for fq in freqs for dd in (1, 1.005))
    x = lp(x, cut) * np.minimum(1, tt_ / 0.01) * np.exp(-tt_ * (1.2 / d))
    return x / np.max(np.abs(x))
def hit(d=2.0):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    x = np.sin(2 * np.pi * np.cumsum(35 + 120 * np.exp(-tt_ * 9)) / SR) * np.exp(-tt_ * 1.6)
    x += 0.6 * lp(noise(n_), 900) * np.exp(-tt_ * 5) + 0.4 * hp(noise(n_), 3000) * np.exp(-tt_ * 18)
    return np.tanh(x * 2.2)
# cuts
for th in (1.40, 2.80):
    place(sfx, st(whoosh(0.35, int(th * 10), 400, 4000)), th - 0.17, 0.25)
# mascot pops
for t0, t1, fo, pose, side in MASCOT:
    if pose == 'facepalm':
        n_ = int(0.15 * SR); place(sfx, st(lp(noise(n_), 1500) * np.exp(-np.arange(n_) / SR * 35)), t0 + 0.05, 0.9)
        continue
    if pose == 'scared':
        continue
    place(sfx, st(pop(700 if pose in ('offended', 'skeptic') else 1000), 0.3), t0, 0.45)
place(sfx, st(slide(500, 900, 0.35)), 3.8, 0.22)              # "і де всі?"
place(sfx, st(slide(700, 380, 0.5)), 5.05, 0.22)              # sulky
# 60 -> 5 sting
place(sfx, st(hit(1.4)), 6.2, 0.45)
place(sfx, st(sting([220, 277.2, 329.6], 0.7, 2500)), 6.2, 0.35)
n_ = int(0.9 * SR); tt_ = np.arange(n_) / SR
spark = sum(np.sin(2 * np.pi * fq * tt_) * np.exp(-(tt_ - k * 0.07).clip(0) * 9) * (tt_ >= k * 0.07) for k, fq in enumerate([1568, 1976, 2349, 3136]))
place(sfx, st(spark, 0.3), 6.6, 0.18)                          # smug sparkle
# car pass with doppler
ca = np.zeros((2, N))
m = (t > 8.3) & (t < 12.8)
xs, zs = car_pos(t)
dx, dz = xs - CAM0[0], zs - CAM0[1]
dist = np.sqrt(dx ** 2 + dz ** 2 + 0.5)
vr = np.gradient(dist) * SR
dop = 340 / (340 + vr)
eng = np.zeros(N); ph = np.cumsum(62 * dop) / SR
for hmn, g in [(1, 1), (2, .6), (3, .45), (4, .3), (6, .15)]:
    eng += g * np.sin(2 * np.pi * hmn * ph)
eng = lp(eng, 1400) + 0.6 * bp(noise(), 300, 3000) * (0.5 + 0.5 * np.sin(2 * np.pi * ph * 0.5))
gain = (6 / dist) ** 1.1 * m * env(8.3, 12.8, 0.6, 0.8)
pan = np.clip(dx / (np.abs(dx) + 6), -1, 1)
ca += np.stack([eng * gain * (1 - pan) * 0.7, eng * gain * (1 + pan) * 0.7])
sfx += ca * 0.35
place(sfx, st(slide(400, 1300, 0.28)), 10.45, 0.25)            # surprise
# spotted: tiny ping + suspense rising tone during zoom
place(sfx, st(pop(1500)), 12.05, 0.25)
mz = (t >= 13.6) & (t < 16.5)
fr = 110 * 2 ** ((t - 13.6).clip(0) / 2.9 * 1.0)
sus = np.sin(2 * np.pi * np.cumsum(fr) / SR) * mz * env(13.6, 16.5, 1.2, 0.05)
sfx += st(lp(sus + 0.4 * np.sin(2 * np.pi * np.cumsum(fr * 1.5) / SR) * mz, 800)) * 0.18
place(sfx, st(whoosh(0.3, 5, 600, 6000)), 16.35, 0.3)          # zoom cut
place(sfx, st(boing(180, 0.5)), 17.65, 0.45)                   # СЕРЙОЗНО?
place(sfx, st(slide(900, 300, 0.6)), 17.8, 0.16)
# whip to base, metal creaks in the pause
place(sfx, st(whoosh(0.7, 9, 150, 3000)), 19.25, 0.6)
for ts in (21.6, 23.2, 24.4):
    n_ = int(0.7 * SR); tt_ = np.arange(n_) / SR
    cr = bp(noise(n_), 300, 1500) * (0.5 + 0.5 * np.sin(2 * np.pi * 23 * tt_)) * np.sin(np.pi * tt_ / 0.7) ** 2
    place(sfx, st(cr, 0.4), ts, 0.12)
place(sfx, st(slide(300, 200, 0.6)), 24.9, 0.18)               # confused
place(sfx, st(whoosh(0.5, 11)), 26.2, 0.35); place(sfx, st(whoosh(0.5, 12, 150, 3000)), 26.95, 0.6)
# FINAL: hit + dramatic sting
place(sfx, st(hit(2.4)), 27.95, 0.8)
place(sfx, st(hp(noise(int(0.12 * SR)), 1500) * np.exp(-np.arange(int(0.12 * SR)) / SR * 30)), 27.95, 0.5)
place(sfx, st(sting([146.8, 174.6, 220.0], 0.22, 2200)), 28.35, 0.32)
place(sfx, st(sting([138.6, 164.8, 207.7], 0.22, 2200)), 28.62, 0.32)
place(sfx, st(sting([130.8, 155.6, 196.0, 261.6], 1.6, 3000)), 28.9, 0.42)
# silence beat before the cut to 5
duck = 1 - 0.97 * env(5.86, 6.2, 0.03, 0.01)
amb *= duck
sfx = sfx * 0.85 + conv(sfx, reverb_ir(1.6, 3.0, 5)) * 0.18
def rms(x): return np.sqrt((x ** 2).mean())
amb *= 0.06 / rms(amb)
sfx *= 0.10 / rms(sfx)
mix = amb + sfx
e = signal.lfilter([1 - 0.9995], [1, -0.9995], np.abs(mix).max(0))
thr = np.sqrt((mix ** 2).mean()) * 2.2
g = np.minimum(1, (thr / np.maximum(e, 1e-6)) ** 0.6)
g = signal.filtfilt([1 - 0.999], [1, -0.999], g)
mix = mix * g
mix = np.tanh(mix * 1.5) / 1.5
mix /= np.max(np.abs(mix)) * 1.05
fade = np.ones(N); fade[-int(0.012 * SR):] = np.linspace(1, 0, int(0.012 * SR))
mix *= fade
os.makedirs(f"{W}/audio8", exist_ok=True)
raw = f"{W}/audio8/mix.raw"; mix.T.astype(np.float32).tofile(raw)
subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "f32le", "-ar", str(SR), "-ac", "2", "-i", raw, f"{W}/audio8/mix.wav"], check=True); os.remove(raw)
print('ok')
