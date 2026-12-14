import numpy as np, subprocess, sys, os
from scipy import signal
sys.path.insert(0, os.path.dirname(__file__))
from timeline16 import *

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


import render16 as RR
ACC = RR.ACCENTS
SECTS = [('hook', 0, T_MENU), ('pres', T_MENU, T_SET), ('dir', T_SET, T_PZ), ('phil', T_PZ, T_FUT), ('int', T_FUT, T_FIN)]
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
# --- deep drone (D minor world): sub + detuned low saws, slowly breathing filter
lfo = 0.5 + 0.5 * np.sin(2 * np.pi * 0.07 * t)
drone = 0.8 * sine(36.71) + 0.35 * sine(73.42, 1.0) + lp(saw(36.71) + saw(36.85, .4) + saw(55.0, .7) * 0.6, 160)
drone = drone * (0.8 + 0.2 * lfo)
mus += np.stack([drone, np.roll(drone, 240)]) * sect_gain({'hook': 0.16, 'pres': 0.15, 'dir': 0.15, 'phil': 0.16, 'int': 0.18, 'fin': 0.15}, 1)
# --- slow minor pad, one chord per section
CHD = {'hook': [146.83, 174.61, 220.0], 'pres': [116.54, 146.83, 174.61], 'dir': [130.81, 155.56, 196.0],
       'phil': [146.83, 174.61, 220.0], 'int': [116.54, 146.83, 174.61], 'fin': [146.83, 174.61, 220.0, 293.66]}
pad = np.zeros(N)
for nm, a, b in SECTS + [('fin', T_FIN, DUR)]:
    g = env(max(0, a - 0.4), min(DUR, b + 0.6), 1.2, 1.0)
    for n0 in CHD[nm]:
        pad += sum(saw(n0 * dd, r_) for dd, r_ in [(1, 0), (1.005, .3), (0.995, .6)]) * g
padL = lp(lp(bp(pad, 90, 3000), 900), 1400)
mus += np.stack([padL, np.roll(padL, 520)]) * sect_gain({'hook': 0.010, 'pres': 0.016, 'dir': 0.018, 'phil': 0.02, 'int': 0.024, 'fin': 0.026}, 1)
# --- sparse low piano motif (only in calm sections)
def pno(fq, d=2.4):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    x = sum((0.55 ** (k - 1)) * np.sin(2 * np.pi * fq * k * (1 + 0.0007 * k * k) * tt_) * np.exp(-tt_ * (1.2 + 1.1 * k)) for k in range(1, 6))
    return x * (1 - np.exp(-tt_ * 300))
pn = np.zeros(N)
for a, notes in [(T_MENU + 0.3, [293.66, 220.0]), (T_PZ + 0.2, [293.66, 261.63, 220.0]),
                 (T_FIN + 0.35, [293.66, 220.0, 146.83])]:
    for k, fq in enumerate(notes):
        place(pn, pno(fq), a + k * 0.9, 0.9 - 0.15 * k)
mus += np.stack([pn, np.roll(pn, int(0.015 * SR))]) * 0.05
# --- cinematic pulse: low toms / soft kick, growing in 'dir' and 'int'
def kick(f0=48, d=1.0):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return np.sin(2 * np.pi * np.cumsum(f0 + 80 * np.exp(-tt_ * 28)) / SR) * np.exp(-tt_ * 3.5) + 0.12 * lp(noise(n_), 800) * np.exp(-tt_ * 40)
def tom(f0, d=0.9):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return np.sin(2 * np.pi * np.cumsum(f0 + 35 * np.exp(-tt_ * 10)) / SR) * np.exp(-tt_ * 4.5) + 0.15 * bp(noise(n_), 150, 1200) * np.exp(-tt_ * 18)
BEAT = 60 / 76
drums = np.zeros((2, N)); x = T_SET; k = 0
while x < T_PZ - 0.2:
    u = (x - T_SET) / (T_PZ - T_SET)
    if k % 2 == 0: place(drums, st(kick()), x, 0.35 + 0.25 * u)
    else: place(drums, st(tom(95), -0.2), x, 0.12 + 0.15 * u)
    x += BEAT; k += 1
x = T_FUT; k = 0
while x < T_FIN - 0.3:
    u = (x - T_FUT) / (T_FIN - T_FUT)
    place(drums, st(kick()), x, 0.45 + 0.3 * u)
    if k % 2: place(drums, st(tom(110), 0.2), x + BEAT / 2, 0.18 + 0.15 * u)
    x += BEAT; k += 1
mus += drums
# --- 'technology' texture: soft filtered 16th pulse (follows the pad root), only in settings / PROJECT ZERO
seq = np.zeros(N); x = T_SET; k = 0; S16_ = 60 / 76 / 4
ROOTS = {'dir': 130.81, 'phil': 146.83}
while x < T_FUT:
    nm = sect(x); fq = ROOTS.get(nm, 130.81) * (2 if k % 4 == 2 else 1) * (1.5 if k % 8 == 5 else 1)
    n_ = int(0.16 * SR); tt_ = np.arange(n_) / SR
    place(seq, (2 * ((fq * tt_) % 1.0) - 1) * np.exp(-tt_ * 22), x, 1.0 if k % 4 == 0 else 0.6)
    x += S16_; k += 1
seq = lp(lp(seq, 1400), 2200)
mus += np.stack([np.roll(seq, 300), seq]) * sect_gain({'dir': 0.05, 'phil': 0.06}, 2)
# --- risers into the logo, the title card and the final
for a, b_ in [(T_PZ - 1.2, T_PZ + 0.3), (T_FIN - 1.0, T_FIN + 0.3)]:
    rn = int((b_ - a) * SR); rt = np.arange(rn) / SR
    rise = bp(noise(rn), 300, 6000) * (rt / rt[-1]) ** 2.6
    place(mus, st(rise * 0.08), a)
mus = mus * 0.85 + conv(mus, reverb_ir(3.2, 1.5)) * 0.3
mus *= env(0, DUR, 0.8, 1.6)
# --- ambience: wind (always), stronger in hook / phil / fin
wind = lp(bp(noise(), 150, 2200), 1100)
wl = 0.5 + 0.5 * np.sin(2 * np.pi * 0.11 * t) * np.sin(2 * np.pi * 0.047 * t + 1)
wind = wind * (0.4 + 0.6 * wl)
amb = np.stack([wind, np.roll(wind, 3000)]) * sect_gain({'hook': 0.05, 'pres': 0.03, 'dir': 0.02, 'phil': 0.05, 'int': 0.02, 'fin': 0.035}, 1)
# distant metallic creak / industrial resonance in the hook
for k_, tm in enumerate([0.9, 2.6]):
    place(amb, st(metal(2.4, 85 + 25 * k_, 40 + k_), 0.3 if k_ else -0.3), tm, 0.03)
# ---------------- SFX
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
sfx = np.zeros((2, N))
for at, kind in ACC:
    if kind == 'boom':
        place(sfx, st(hitx(3.0, 30)), at, 0.5)
    elif kind == 'impact':
        place(sfx, st(hitx(2.2, 36)), at, 0.6); place(sfx, st(metal(1.6, 140, 5)), at, 0.04)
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
    elif kind == 'whoosh':
        place(sfx, st(whoosh(0.8, int(at * 7)), 0.2), at - 0.35, 0.3)
    elif kind == 'cut':
        place(sfx, st(tick(2600, 0.05), 0.15), at, 0.10); place(sfx, st(whoosh(0.25, int(at * 31), 1500, 7000)), at - 0.12, 0.06)
    elif kind == 'final':
        place(sfx, st(hitx(4.0, 26)), at, 1.0); place(sfx, st(metal(3.0, 110, 9)), at, 0.07)
        n_ = int(3.0 * SR); tt_ = np.arange(n_) / SR
        place(sfx, st(np.sin(2 * np.pi * np.cumsum(36 + 50 * np.exp(-tt_ * 14)) / SR) * np.exp(-tt_ * 1.2)), at, 0.7)
sfx = sfx * 0.85 + conv(sfx, reverb_ir(2.2, 2.0, 5)) * 0.25
# ---------------- VOICE
vmono = np.zeros(N)
os.makedirs(f"{W}/audio16", exist_ok=True)
for name, at in VOICE:
    src = f"{W}/{TTS}/{name}.wav"; out = f"{W}/audio16/{name}_p.raw"
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", src, "-af",
                    f"aresample=48000,rubberband=pitch=0.95:tempo={TEMPO}:formant=shifted,highpass=f=65,equalizer=f=140:t=q:w=1.0:g=2.5,equalizer=f=3200:t=q:w=1.2:g=1.8,acompressor=threshold=-22dB:ratio=3:attack=4:release=90:makeup=2",
                    "-ac", "1", "-ar", "48000", "-f", "f32le", out], check=True)
    x = np.fromfile(out, dtype=np.float32).astype(np.float64)
    i = int(max(0, at) * SR); j = min(N, i + x.shape[-1]); vmono[i:j] += x[:j - i]
vo = np.stack([vmono, vmono])
vo = vo + conv(vo, reverb_ir(1.0, 6.0, 9)) * 0.06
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
wr(mix, f"{W}/audio16/mix.wav")
wr(vo / np.max(np.abs(vo)) * 0.9, f"{W}/audio16/voice.wav")
wr((mus + amb + sfx) / np.max(np.abs(mus + amb + sfx)) * 0.85, f"{W}/audio16/music_sfx.wav")
print("ok")
