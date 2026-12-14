import numpy as np, subprocess, sys, os
from scipy import signal
sys.path.insert(0, os.path.dirname(__file__))
from timeline14 import *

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

import render14 as R12
ACC = R12.ACCENTS
BPM = 84; BEAT = 60 / BPM; BAR = BEAT * 4
G0 = T_PZ % BAR - BAR
CH = [[146.83, 174.61, 220.0, 293.66], [116.54, 174.61, 233.08, 293.66], [130.81, 174.61, 220.0, 261.63], [130.81, 164.81, 196.0, 261.63]]
ROOT = [73.42, 58.27, 87.31, 65.41]
SECTS = [('intro', 0, T_BLK), ('blk', T_BLK, T_STOP), ('stop', T_STOP, T_PZ), ('pz', T_PZ, T_QUAL), ('qual', T_QUAL, T_FIN)]
def sect(x):
    for nm, a, b in SECTS:
        if a <= x < b: return nm
    return 'fin'
sec_arr = np.array([sect(x) for x in np.arange(0, DUR, 0.01)])
def sect_gain(d, sm=6):
    g = np.array([d.get(s_, 0) for s_ in sec_arr], float)
    g = np.repeat(g, int(SR * 0.01))[:N]
    g = np.pad(g, (0, N - len(g)), 'edge')
    return lp(g, sm, 1)
def chord_at(x): return int(np.floor((x - G0) / BAR)) % 4
mus = np.zeros((2, N))
# warm pad (detuned saws, lowpassed) — follows the progression
pad = np.zeros(N)
b = 0
while G0 + b * BAR < DUR:
    a0 = G0 + b * BAR
    lo, hi = max(0, a0), min(DUR, a0 + BAR + 0.08)
    if hi > lo:
        g = env(lo, hi, 0.25, 0.3)
        for n0 in CH[b % 4]:
            pad += sum(saw(n0 * dd, r_) for dd, r_ in [(1, 0), (1.004, .3), (0.996, .6), (2.002, .1)]) * g * 0.5
    b += 1
padL = lp(lp(pad, 1500), 2400)
mus += np.stack([padL, np.roll(padL, 420)]) * sect_gain({'intro': 0.012, 'blk': 0.016, 'stop': 0.022, 'pz': 0.03, 'qual': 0.038, 'fin': 0.045})
# piano-like arpeggio (eighths)
def pno(fq, d=1.4):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    x = sum((0.6 ** (k - 1)) * np.sin(2 * np.pi * fq * k * (1 + 0.0008 * k * k) * tt_) * np.exp(-tt_ * (2.2 + 1.3 * k)) for k in range(1, 6))
    return x * (1 - np.exp(-tt_ * 400))
arp = np.zeros(N); k = 0; tb = G0
PAT = [0, 2, 3, 1, 2, 3, 1, 2]
while tb < DUR:
    if tb >= 0:
        ci = chord_at(tb); fq = CH[ci][PAT[k % 8]] * 2
        place(arp, pno(fq) * (1.0 if k % 2 == 0 else 0.75), tb)
    tb += BEAT / 2; k += 1
mus += np.stack([arp, np.roll(arp, int(0.012 * SR))]) * sect_gain({'intro': 0.0, 'blk': 0.0, 'stop': 0.03, 'pz': 0.065, 'qual': 0.075, 'fin': 0.08})
# strings swell (slow attack saw ensemble, one octave up)
strn = np.zeros(N); b = 0
while G0 + b * BAR < DUR:
    a0 = G0 + b * BAR; lo, hi = max(0, a0), min(DUR, a0 + BAR + 0.1)
    if hi > lo:
        g = env(lo, hi, 1.0, 0.6)
        for n0 in CH[b % 4][1:]:
            strn += sum(saw(n0 * 2 * dd, r_) for dd, r_ in [(1, 0.2), (1.006, .5), (0.994, .8)]) * g
    b += 1
strn = lp(bp(strn, 200, 4000), 2600)
mus += np.stack([strn, np.roll(strn, 600)]) * sect_gain({'stop': 0.004, 'pz': 0.008, 'qual': 0.014, 'fin': 0.016}, 2)
# bass
bass = np.zeros(N); b = 0
while G0 + b * BAR < DUR:
    a0 = G0 + b * BAR; lo, hi = max(0, a0), min(DUR, a0 + BAR)
    if hi > lo:
        f0 = ROOT[b % 4]
        bass += (np.sin(2 * np.pi * f0 * t) + 0.3 * np.sin(4 * np.pi * f0 * t)) * env(lo, hi, 0.05, 0.2)
    b += 1
mus += np.stack([bass, bass]) * sect_gain({'intro': 0.07, 'blk': 0.07, 'stop': 0.06, 'pz': 0.10, 'qual': 0.11, 'fin': 0.12})
# drums: soft cinematic kick + toms, no aggressive snare
def kick(f0=50, d=0.9):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return np.sin(2 * np.pi * np.cumsum(f0 + 90 * np.exp(-tt_ * 30)) / SR) * np.exp(-tt_ * 4) + 0.15 * lp(noise(n_), 900) * np.exp(-tt_ * 40)
def tom(f0, d=0.8):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return np.sin(2 * np.pi * np.cumsum(f0 + 40 * np.exp(-tt_ * 12)) / SR) * np.exp(-tt_ * 5) + 0.2 * bp(noise(n_), 200, 1500) * np.exp(-tt_ * 20)
def shaker(seed):
    r = np.random.default_rng(seed); n_ = int(0.08 * SR); tt_ = np.arange(n_) / SR
    return hp(r.standard_normal(n_), 6000) * np.exp(-tt_ * 45)
drums = np.zeros((2, N)); step = 0
S8 = BEAT / 2
while True:
    tb = G0 + step * S8
    if tb >= DUR: break
    if tb >= 0:
        s_ = sect(tb); sp = step % 8
        if s_ in ('intro', 'blk') and sp == 0 and tb > 0.5:
            place(drums, st(kick(44)), tb, 0.3)
        elif s_ == 'stop' and tb > T_STOP + 1.4 and sp in (0, 4):
            place(drums, st(kick(46)), tb, 0.35)
        elif s_ == 'pz':
            u = (tb - T_PZ) / (T_QUAL - T_PZ)
            if sp in (0, 4) or (u > 0.5 and sp == 3): place(drums, st(kick(46)), tb, 0.45 + 0.2 * u)
            if sp in (2, 6): place(drums, st(tom(130), -0.15), tb, 0.12 + 0.12 * u)
            place(drums, st(shaker(step), 0.3), tb, 0.04)
        elif s_ == 'qual':
            if sp in (0, 3, 4): place(drums, st(kick(46)), tb, 0.6)
            if sp in (2, 6): place(drums, st(tom(140), -0.15), tb, 0.22)
            place(drums, st(shaker(step), 0.3), tb, 0.05)
        elif s_ == 'fin' and tb > T_FIN + 0.6 and tb < VO_END:
            if sp in (0, 4): place(drums, st(kick(46)), tb, 0.5)
            place(drums, st(shaker(step), 0.3), tb, 0.04)
    step += 1
mus += drums
# riser into 57 lock + into the role reveal
for a, b_ in [(T_STOP + 0.2, wt('зупинить') - 0.1), (T_PZ - 1.4, T_PZ + 0.05), (wt('azovstal', T_FIN) - 1.4, wt('azovstal', T_FIN) - 0.1)]:
    rn = int((b_ - a) * SR); rt = np.arange(rn) / SR
    rise = bp(noise(rn), 400, 7000) * (rt / rt[-1]) ** 2.4
    place(mus, st(rise * 0.10), a)
# industrial drone: low detuned saw + filtered noise rumble + metallic hits, strongest in the opening, gone by the final
dr = lp(saw(36.71) + saw(36.9, .3) + 0.5 * saw(55.0, .6), 220) + 0.6 * lp(bp(noise(), 40, 400), 160)
mus += np.stack([dr, np.roll(dr, 300)]) * sect_gain({'intro': 0.09, 'blk': 0.08, 'stop': 0.05, 'pz': 0.03, 'qual': 0.015, 'fin': 0.0}, 1)
for k_, tm in enumerate(np.arange(1.2, T_STOP, 2.2)):
    place(mus, st(metal(2.0, 95 + 20 * (k_ % 3), 30 + k_), 0.3 if k_ % 2 else -0.3), tm, 0.05)
mus = mus * 0.85 + conv(mus, reverb_ir(2.8, 1.8)) * 0.25
mus *= env(0, DUR, 0.05, 1.4)
mus *= 1 - 0.75 * np.clip(env(T_STOP, seg_start('e3') - 0.1, 0.15, 0.1), 0, 1)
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
    elif kind == 'lock':
        place(sfx, st(hitx(3.0, 30)), at, 1.0); place(sfx, st(metal(2.0, 160, 9)), at, 0.08)
        n_ = int(2.0 * SR); tt_ = np.arange(n_) / SR
        place(sfx, st(np.sin(2 * np.pi * np.cumsum(38 + 60 * np.exp(-tt_ * 18)) / SR) * np.exp(-tt_ * 1.6)), at, 0.8)
    elif kind == 'drop':
        place(sfx, st(hitx(3.0, 28)), at, 1.0); place(sfx, st(metal(2.4, 140, 9)), at, 0.12)
        place(sfx, st(kick(36, 2.5)), at, 0.8)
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
sfx = sfx * 0.85 + conv(sfx, reverb_ir(1.6, 2.5, 5)) * 0.18
# ---------------- VOICE
vmono = np.zeros(N)
for name, at in VOICE:
    src = f"{W}/{TTS}/{name}.wav"; out = f"{W}/audio14/{name}_p.raw"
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
wr(mix, f"{W}/audio14/mix.wav")
wr(vo / np.max(np.abs(vo)) * 0.9, f"{W}/audio14/voice.wav")
wr((mus + sfx) / np.max(np.abs(mus + sfx)) * 0.85, f"{W}/audio14/music_sfx.wav")
print("ok")
