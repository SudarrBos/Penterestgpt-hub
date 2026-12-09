import numpy as np, subprocess, sys, os
from scipy import signal
sys.path.insert(0, os.path.dirname(__file__))
from timeline11 import *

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
import render11 as R11
ACC = R11.ACCENTS
BPM = 140; BEAT = 60 / BPM; BAR = BEAT * 4; S16 = BEAT / 4
G0 = T_OPEN % BAR            # grid origin so the drop lands on a downbeat
mus = np.zeros((2, N))
prog = [73.42, 58.27, 87.31, 65.41]      # Dm Bb F C roots
chords = [[146.83, 174.61, 220.0, 293.66], [116.54, 146.83, 174.61, 233.08], [174.61, 220.0, 261.63, 349.23], [130.81, 164.81, 196.0, 261.63]]
T_REV = T_OPEN0
def sect(tt):
    if tt < T_OPEN0 - 0.3: return 'intro'
    if tt < T_OPEN: return 'build'
    if tt < T_ROLE: return 'drop'
    if tt < T_SUP: return 'role'
    if tt < T_ATM: return 'calm'
    if tt < T_CTA - 0.1: return 'break'
    if tt < VO_END + 0.45: return 'cta'
    return 'out'
# ---- pads (dark, wide) everywhere except the comic gap
pad = np.zeros(N)
nb = int(DUR / BAR) + 2
for b in range(-1, nb):
    a = G0 + b * BAR
    if a > DUR: break
    a0, b0 = max(0, a), min(DUR, a + BAR + 0.05)
    if b0 <= a0: continue
    g = env(a0, b0, 0.1, 0.15)
    for n0 in chords[b % 4]:
        pad += sum(saw(n0 * dd, r_) for dd, r_ in [(1, 0), (1.005, .3), (0.995, .6)]) * g
padL = lp(pad, 1100)
padlev = np.array([0.0]) 
lvl = np.zeros(N)
for s_, g_ in [('intro', 0.018), ('build', 0.022), ('drop', 0.03), ('break', 0.04), ('cta', 0.03), ('out', 0.035)]:
    pass
sec_arr = np.array([sect(x) for x in np.arange(0, DUR, 0.01)])
def sect_gain(d):
    g = np.array([d.get(s, 0) for s in sec_arr], float)
    g = np.repeat(g, int(SR * 0.01))[:N]
    g = np.pad(g, (0, N - len(g)), 'edge')
    return lp(g, 8, 1)
mus += np.stack([padL, np.roll(padL, 300)]) * sect_gain({'intro': 0.018, 'build': 0.02, 'drop': 0.026, 'role': 0.04, 'calm': 0.04, 'break': 0.04, 'cta': 0.028, 'out': 0.034})
# shimmering pluck arp (break + cta)
arp = np.zeros(N)
k = 0; tb = G0 - BAR
while tb < DUR:
    if tb >= 0:
        bi = int(round((tb - G0) / BAR - 0.5)) % 4 if True else 0
        bi = int(np.floor((tb - G0) / BAR)) % 4
        fq = chords[bi][[0, 2, 1, 3, 2, 1, 3, 2][k % 8]] * 2
        n_ = int(0.5 * SR); tt_ = np.arange(n_) / SR
        x = (np.sin(2 * np.pi * fq * tt_) + 0.3 * np.sin(4 * np.pi * fq * tt_)) * np.exp(-tt_ * 7)
        i = int(tb * SR); j = min(N, i + n_)
        arp[i:j] += x[:j - i]
    tb += BEAT / 2; k += 1
arpS = np.stack([arp, np.roll(arp, int(0.18 * SR))])
mus += arpS * sect_gain({'intro': 0.04, 'role': 0.08, 'calm': 0.10, 'break': 0.11, 'cta': 0.07, 'out': 0.06})
# ---- drums & 808
def kick808(f0, d=1.2):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    f = f0 + 140 * np.exp(-tt_ * 35)
    x = np.sin(2 * np.pi * np.cumsum(f) / SR) * np.exp(-tt_ * 2.2)
    return np.tanh(x * 2.2) * 0.8 + 0.2 * lp(noise(n_), 1200) * np.exp(-tt_ * 50)
def snare(seed):
    seed = abs(seed); r = np.random.default_rng(seed); n_ = int(0.35 * SR); tt_ = np.arange(n_) / SR
    body = np.sin(2 * np.pi * 190 * tt_) * np.exp(-tt_ * 25)
    return 0.6 * body + bp(r.standard_normal(n_), 1200, 8000) * np.exp(-tt_ * 14) + 0.5 * np.pad(clap(seed), (0, n_ - int(0.3 * SR)))
KP = [0, 7, 10]            # kick steps in 16 grid
HATROLL = {3: [12, 13, 14, 15], 1: [14, 15]}
drums = np.zeros((2, N))
step = int(np.floor(-G0 / S16))
while True:
    tb = G0 + step * S16
    if tb >= DUR: break
    if tb >= 0:
        s = sect(tb); sp = step % 16; bar_i = int(np.floor((tb - G0) / BAR))
        root = prog[bar_i % 4]
        heh_gap = False
        if heh_gap or s == 'out':
            step += 1; continue
        if s == 'role':
            if sp in (0, 10): place(drums, st(kick808(root)), tb, 0.6)
            if sp == 8: place(drums, st(snare(step), 0.05), tb, 0.3)
            if sp % 4 == 2: place(drums, st(hat(abs(step), 0.03), 0.3), tb, 0.06)
        elif s in ('drop', 'cta'):
            if sp in KP: place(drums, st(kick808(root * 0.75 if root > 70 else root)), tb, 0.85)
            if sp in (4, 12) and s == 'drop' or sp == 8 and s == 'cta' or sp in (4, 12) and s == 'cta': place(drums, st(snare(step), 0.05), tb, 0.38 if sp != 8 else 0.4)
            roll = HATROLL.get(bar_i % 4, [])
            if sp % 2 == 0: place(drums, st(hat(abs(step), 0.035), 0.25), tb, 0.10)
            if sp in roll:
                for q in range(2): place(drums, st(hat(abs(step) * 3 + q, 0.025), -0.25), tb + q * S16 / 2, 0.08)
        elif s == 'intro' and tb > 0.15:
            if sp == 0: place(drums, st(kick808(root)), tb, 0.45)
            if sp == 8: place(drums, st(snare(step), 0.05), tb, 0.18)
            if sp % 4 == 2: place(drums, st(hat(abs(step), 0.03), 0.3), tb, 0.06)
        elif s == 'build':
            u = (tb - (T_REV - 0.3)) / (T_OPEN - T_REV + 0.3)
            div = 4 if u < 0.4 else (2 if u < 0.75 else 1)
            if sp % div == 0: place(drums, st(snare(step), 0.0), tb, 0.08 + 0.25 * u)
        elif s == 'break':
            if sp == 0 and tb > T_ATM + 0.8: place(drums, st(kick808(root)), tb, 0.35)
            if sp % 4 == 2 and tb > T_ATM + 0.8: place(drums, st(hat(abs(step), 0.03)), tb, 0.05)
    step += 1
mus += drums
# build riser into the drop + reverse swell
rn = int((T_OPEN - T_REV) * SR); rt = np.arange(rn) / SR
rise = bp(noise(rn), 300, 7000) * (rt / rt[-1]) ** 2.6
sw = np.sin(2 * np.pi * np.cumsum(80 + 500 * (rt / rt[-1]) ** 2) / SR) * (rt / rt[-1]) ** 2
place(mus, st(rise * 0.14 + sw * 0.05), T_REV)
# pre-drop silence (0.18 s) for impact
i0, i1 = int((T_OPEN - 0.2) * SR), int((T_OPEN - 0.01) * SR)
mus[:, i0:i1] *= np.linspace(1, 0, i1 - i0) ** 2
mus = mus * 0.85 + conv(mus, reverb_ir(2.4, 2.2)) * 0.2
# outro tail fade
mus *= env(0, DUR, 0.05, 1.2) + 0 * 1
# ---------------- SFX
def hitx(d=2.0, f0=34):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    x = np.sin(2 * np.pi * np.cumsum(f0 + 90 * np.exp(-tt_ * 8)) / SR) * np.exp(-tt_ * 1.4)
    x += 0.5 * lp(noise(n_), 700) * np.exp(-tt_ * 4) + 0.25 * hp(noise(n_), 3500) * np.exp(-tt_ * 14)
    return np.tanh(x * 1.8)
def whoosh(d=0.6, seed=0, f1=250, f2=3500):
    r = np.random.default_rng(seed); n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return bp(r.standard_normal(n_), f1, f2) * np.sin(np.pi * tt_ / d) ** 3
def tick(f0=2200, d=0.09):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return (np.sin(2 * np.pi * f0 * tt_) * 0.6 + hp(noise(n_), 3000) * 0.4) * np.exp(-tt_ * 55)
def low_thump():
    n_ = int(0.35 * SR); tt_ = np.arange(n_) / SR
    return np.sin(2 * np.pi * np.cumsum(60 + 80 * np.exp(-tt_ * 25)) / SR) * np.exp(-tt_ * 12)
def clickx():
    n_ = int(0.04 * SR); tt_ = np.arange(n_) / SR
    return (hp(noise(n_), 2500) * 0.6 + np.sin(2 * np.pi * 3200 * tt_) * 0.4) * np.exp(-tt_ * 160)
sfx = np.zeros((2, N))
for at, kind in ACC:
    if kind == 'tick':
        place(sfx, st(tick()), at, 0.28); place(sfx, st(low_thump()), at, 0.35)
    elif kind == 'soft':
        place(sfx, st(tick(1600, 0.06)), at, 0.2); place(sfx, st(metal(1.2, 520, 3)), at, 0.05)
    elif kind in ('whoosh', 'swipe'):
        place(sfx, st(whoosh(0.45 if kind == 'swipe' else 0.6, int(at * 13), 400 if kind == 'swipe' else 250), 0.3 * (1 if int(at * 10) % 2 else -1)), at - 0.18, 0.32 if kind == 'swipe' else 0.38)
    elif kind == 'click':
        place(sfx, st(clickx()), at, 0.35)
    elif kind == 'hit':
        place(sfx, st(hitx(1.2, 40)), at, 0.45)
    elif kind == 'stamp':
        place(sfx, st(hitx(0.9, 55)), at, 0.55); place(sfx, st(metal(0.8, 300, 4)), at, 0.08)
    elif kind == 'heh':
        # light comic accent: woodblock + soft bell
        n_ = int(0.25 * SR); tt_ = np.arange(n_) / SR
        wb = (np.sin(2 * np.pi * 980 * tt_) + 0.5 * np.sin(2 * np.pi * 1530 * tt_)) * np.exp(-tt_ * 40)
        place(sfx, st(wb), at, 0.3)
        n_ = int(0.9 * SR); tt_ = np.arange(n_) / SR
        place(sfx, st(np.sin(2 * np.pi * 1568 * tt_) * np.exp(-tt_ * 5), 0.2), at + 0.08, 0.06)
    elif kind == 'riser':
        pass
    elif kind == 'hookhit':
        place(sfx, st(hitx(1.4, 42)), at + 0.02, 0.5)
        place(sfx, st(whoosh(0.5, 3, 300, 5000)), at, 0.2)
    elif kind == 'notif':
        n_ = int(0.35 * SR); tt_ = np.arange(n_) / SR
        x = np.sin(2 * np.pi * 1318.5 * tt_) * np.exp(-tt_ * 14) * (tt_ < 0.09) + np.sin(2 * np.pi * 1975.5 * (tt_ - 0.09)) * np.exp(-np.clip(tt_ - 0.09, 0, None) * 10) * (tt_ >= 0.09)
        place(sfx, st(x, 0.2), at, 0.16)
    elif kind == 'reward':
        n_ = int(2.4 * SR); tt_ = np.arange(n_) / SR
        arpg = sum(np.sin(2 * np.pi * fq * (tt_ - k * 0.07)) * np.exp(-np.clip(tt_ - k * 0.07, 0, None) * 2.2) * (tt_ >= k * 0.07) for k, fq in enumerate([587.3, 740.0, 880.0, 1174.7, 1480.0, 1760.0]))
        place(sfx, st(arpg, 0.15), at, 0.10)
        place(sfx, st(hitx(2.2, 34)), at, 0.55)
        rn = int(0.8 * SR); rt = np.arange(rn) / SR
        place(sfx, st(bp(noise(rn), 2000, 9000) * (rt / rt[-1]) ** 2), at - 0.8, 0.10)
    elif kind == 'shimmer':
        n_ = int(1.6 * SR); tt_ = np.arange(n_) / SR
        sh = sum(np.sin(2 * np.pi * fq * tt_ + k) * np.exp(-tt_ * (2.0 + k)) for k, fq in enumerate([1760.0, 2217.5, 2637.0, 3520.0]))
        place(sfx, st(sh, -0.2), at, 0.06)
    elif kind == 'drop':
        place(sfx, st(hitx(3.0, 28)), at, 1.0); place(sfx, st(metal(2.4, 140, 9)), at, 0.12)
        place(sfx, st(kick808(36, 2.5)), at, 0.8)
    elif kind == 'boom':
        place(sfx, st(hitx(2.6, 30)), at, 0.7)
        n_ = int(4.0 * SR); tt_ = np.arange(n_) / SR
        wind = lp(bp(noise(n_), 200, 1800), 900) * np.sin(np.pi * tt_ / 4.0) ** 2
        place(sfx, st(wind, -0.2), at, 0.12)
    elif kind == 'impact':
        place(sfx, st(hitx(1.6, 40)), at, 0.6)
    elif kind == 'logo':
        place(sfx, st(hitx(2.8, 28)), at + 0.02, 0.8)
        n_ = int(1.8 * SR); tt_ = np.arange(n_) / SR
        sh = sum(np.sin(2 * np.pi * fq * tt_ + k) * np.exp(-tt_ * (2.5 + k)) for k, fq in enumerate([1174.7, 1760.0, 2349.3, 2793.8]))
        place(sfx, st(sh, 0.2), at + 0.45, 0.10)
# clock ticking (mechanical) while the hands race
tb = 0.3
while tb < T_HEAR - 0.2:
    place(sfx, st(tick(3400, 0.03), 0.4 if int(tb * 4) % 2 else -0.4), tb, 0.10)
    tb += 0.5
sfx = sfx * 0.85 + conv(sfx, reverb_ir(1.6, 2.5, 5)) * 0.18
# ---------------- VOICE
vmono = np.zeros(N)
for name, at in VOICE:
    src = f"{W}/tts11/{name}.wav"; out = f"{W}/audio11/{name}_p.raw"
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
mus *= (vr * 10 ** (-7 / 20)) / rms(mus)
sfx *= (vr * 10 ** (-9 / 20)) / rms(sfx)
duck = 1 - 0.55 * venv
bed = (mus + sfx) * duck
mix = bed + vo
print("bed rms during voice", rms(bed[0][act]), "voice", vr)
mix = np.tanh(mix * 1.3) / 1.3
mix /= np.max(np.abs(mix)) * 1.12
def wr(x, p):
    raw = p + '.raw'; x.T.astype(np.float32).tofile(raw)
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "f32le", "-ar", str(SR), "-ac", "2", "-i", raw, p], check=True); os.remove(raw)
wr(mix, f"{W}/audio11/mix.wav")
wr(vo / np.max(np.abs(vo)) * 0.9, f"{W}/audio11/voice.wav")
wr((mus + sfx) / np.max(np.abs(mus + sfx)) * 0.85, f"{W}/audio11/music_sfx.wav")
print("ok")
