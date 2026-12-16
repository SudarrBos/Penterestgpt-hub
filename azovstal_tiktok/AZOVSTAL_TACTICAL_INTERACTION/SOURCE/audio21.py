import numpy as np, subprocess, sys, os
from scipy import signal
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import render21 as RR
DUR = RR.DUR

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
# ---------------- GAME AUDIO (original door / footsteps / ambience)
# voices removed with Demucs (vocals stem discarded); then only door moments are kept
raw = subprocess.run(["ffmpeg", "-v", "error", "-i", f"{W}/sep/out/htdemucs/src/no_vocals.wav", "-ac", "2", "-ar", str(SR), "-f", "f32le", "-"], capture_output=True, check=True).stdout
G = np.frombuffer(raw, np.float32).reshape(-1, 2).T.astype(np.float64)
DOORS = [(15.6, 16.9), (20.5, 21.4), (21.7, 22.9), (27.3, 28.4), (32.2, 33.6), (38.3, 39.9), (43.2, 43.8), (45.2, 46.0), (47.1, 48.0),
         (50.6, 51.4), (66.3, 67.0), (68.5, 69.0), (69.3, 70.0), (71.1, 71.6), (81.5, 82.2), (83.9, 84.5), (86.9, 88.1)]
gate = np.zeros(G.shape[1])
for a_, b_ in DOORS:
    i0, i1 = int(a_ * SR), min(G.shape[1], int(b_ * SR))
    g_ = np.ones(i1 - i0); fi_, fo_ = int(0.04 * SR), int(0.18 * SR)
    g_[:fi_] = np.linspace(0, 1, fi_); g_[-fo_:] = np.minimum(g_[-fo_:], np.linspace(1, 0, fo_))
    gate[i0:i1] = np.maximum(gate[i0:i1], g_)
G = G * gate
game = np.zeros((2, N))
SH = RR.SHOTS
for k, s in enumerate(SH):
    if s[3] == 'fin':
        continue
    a = s[0]; b = SH[k + 1][0] if k + 1 < len(SH) else DUR
    a0 = max(0, a - RR.XF); b0 = b + RR.XF
    i0 = int(round((s[1] - (a - a0)) * SR)); n = int((b0 - a0) * SR)
    seg = G[:, max(0, i0):max(0, i0) + n].copy()
    fi = int(RR.XF * SR) if k > 0 else int(0.01 * SR)
    seg[:, :fi] *= np.linspace(0, 1, fi)
    seg[:, -int(RR.XF * SR):] *= np.linspace(1, 0, int(RR.XF * SR))
    place(game, seg, a0)
# final: the last bit of real ambience fades under the logo
fin = G[:, int(86.0 * SR):int(88.2 * SR)].copy(); fin *= np.linspace(1, 0, fin.shape[1]) ** 1.5
place(game, fin, RR.T_FIN - RR.XF)
# ---------------- MUSIC: dark tactical cinematic
T_PROB, T_SOL, T_RES, T_UNI, T_FIN = RR.T_PROB, RR.T_SOL, RR.T_RES, RR.T_UNI, RR.T_FIN
def sine(f0, ph=0.0): return np.sin(2 * np.pi * f0 * t + ph)
mus = np.zeros((2, N))
build = np.clip((t - T_PROB) / (T_FIN - T_PROB), 0, 1)
drone = lp(saw(36.71) * 0.6 + saw(36.9) * 0.5 + saw(73.42) * 0.25, 220) * (0.8 + 0.2 * np.sin(2 * np.pi * 0.07 * t))
drone += sine(36.71) * 0.7
mus += np.stack([drone, np.roll(drone, 300)]) * (0.10 + 0.06 * build)
padf = [146.83, 174.61, 220.0, 293.66]
pad = sum(lp(saw(f * (1 + 0.003 * j)) , 900) for j, f in enumerate(padf)) * (0.5 + 0.5 * np.sin(2 * np.pi * 0.05 * t + 1)) * 0.015
mus += np.stack([pad, np.roll(pad, 700)]) * (0.4 + 0.6 * build)
BPM = 96; beat = 60 / BPM
bass = np.zeros(N)
for bt in np.arange(T_SOL, T_FIN, beat / 2):
    n = int(0.22 * SR); tt = np.arange(n) / SR
    x = lp(np.sign(np.sin(2 * np.pi * 73.42 * tt)), 300) * np.exp(-tt * 14)
    i = int(bt * SR); bass[i:i + n] += x[:N - i] * (0.5 + 0.5 * ((bt - T_SOL) / (T_FIN - T_SOL)))
mus += np.stack([bass, bass]) * 0.05
dr = np.zeros(N)
for j, bt in enumerate(np.arange(T_RES, T_FIN, beat)):
    if j % 4 in (0, 2):
        place_k = kick(0.6); i = int(bt * SR); dr[i:i + len(place_k)] += place_k[:N - i] * 0.6
    if j % 4 == 3:
        c = clap(j); i = int(bt * SR); dr[i:i + len(c)] += c[:N - i] * 0.12
for bt in np.arange(T_UNI, T_FIN, beat / 2):
    h = hat(int(bt * 100)); i = int(bt * SR); dr[i:i + len(h)] += h[:N - i] * 0.05
mus += np.stack([dr, dr]) * 0.5
rn = int((T_FIN - (T_FIN - 2.2)) * SR); rt = np.arange(rn) / SR
place(mus, st(bp(noise(rn), 300, 6000) * (rt / rt[-1]) ** 2.6 * 0.07), T_FIN - 2.2)
mus = mus * 0.85 + conv(mus, reverb_ir(3.0, 1.6)) * 0.3
mus *= env(0, DUR, 0.6, 1.6)
# ---------------- SFX
sfx = np.zeros((2, N))
for at, kind in RR.ACCENTS:
    if kind == 'hit':
        place(sfx, st(hitx(2.0, 34)), at, 0.5)
    elif kind == 'cut':
        place(sfx, st(whoosh(0.4, int(at * 13), 300, 3500), 0.2 * (1 if int(at * 10) % 2 else -1)), at - 0.2, 0.10)
    elif kind == 'tick':
        place(sfx, st(tick(1900, 0.08)), at, 0.18)
    elif kind == 'logo':
        place(sfx, st(hitx(3.0, 28)), at, 0.9)
        n_ = int(2.4 * SR); tt_ = np.arange(n_) / SR
        sh = sum(np.sin(2 * np.pi * fq * tt_ + k) * np.exp(-tt_ * (1.8 + k)) for k, fq in enumerate([587.3, 880.0, 1174.7]))
        place(sfx, st(sh, 0.15), at + 0.35, 0.05)
sfx = sfx * 0.85 + conv(sfx, reverb_ir(2.0, 2.2, 5)) * 0.25
# ---------------- VOICE + MIX
x = np.frombuffer(subprocess.run(["ffmpeg", "-v", "error", "-i", f"{W}/ep06/voice.wav", "-ac", "1", "-ar", str(SR), "-f", "f32le", "-"], capture_output=True, check=True).stdout, np.float32).astype(np.float64)
vm = np.zeros(N); vm[:min(N, len(x))] = x[:N]
vo = np.stack([vm, vm]); vo = vo + conv(vo, reverb_ir(0.8, 7.0, 9)) * 0.04
act = np.abs(vm) > 1e-3
def rms(z): return np.sqrt((z ** 2).mean())
vo *= 0.12 / rms(vm[act]); vr = rms(vo[0][act])
venv = np.clip(signal.lfilter([1 - 0.9995], [1, -0.9995], (np.abs(vm) > 0.004).astype(float)) * 4, 0, 1)
mus *= (vr * 10 ** (-14 / 20)) / rms(mus)
ga = np.abs(game[0]) > 1e-4
game *= (vr * 10 ** (-8 / 20)) / rms(game[0][ga])
sfx *= (vr * 10 ** (-13 / 20)) / rms(sfx)
mix = mus * (1 - 0.45 * venv) + game * (1 - 0.15 * venv) + sfx + vo
print("music vs voice dB", 20 * np.log10(rms((mus * (1 - 0.45 * venv))[0][act]) / vr), "game vs voice dB", 20 * np.log10(rms((game * (1 - 0.15 * venv))[0][act]) / vr))
mix = np.tanh(mix * 1.15) / 1.15
mix /= np.max(np.abs(mix)) * 1.12
os.makedirs(f"{W}/audio21", exist_ok=True)
raw_p = f"{W}/audio21/mix.raw"; mix.T.astype(np.float32).tofile(raw_p)
subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "f32le", "-ar", str(SR), "-ac", "2", "-i", raw_p, f"{W}/audio21/mix.wav"], check=True); os.remove(raw_p)
print("ok")
