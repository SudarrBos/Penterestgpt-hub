# Audio for AZOVSTAL | DEV UPDATE 01. Original synthesized music/accents + the real door sound from the owner's playtest
# (voices removed earlier with Demucs). Writes ep09/mix.wav (with voice) and ep09/mix_novo.wav (no voice).
import numpy as np, os, subprocess
from scipy import signal
from scipy.io import wavfile
W = "/tmp/claude-0/s/971302904775/scratchpad"
os.environ['VAR'] = 'A'
src = open(f"{W}/src/audio22.py").read().split("# ---------------------------------------------------------------- build")[0]
G = {}; exec(compile(src, 'audio22_lib', 'exec'), G)
DUR = 35.0; SR = 48000; N = int(DUR * SR)
G['N'] = N; G['DUR'] = DUR; G['T'] = np.arange(N) / SR
lp, hp, bp, noise, tt, fade, norm, Bus = G['lp'], G['hp'], G['bp'], G['noise'], G['tt'], G['fade'], G['norm'], G['Bus']
whoosh, boom, bell, pad, note_f, pop = G['whoosh'], G['boom'], G['bell'], G['pad'], G['note_f'], G['pop']
T_DOOR, T_PEEK, T_HUD, T_FIN = 6.2, 10.6, 17.6, 26.0
mus, sfx, game = Bus(), Bus(), Bus()

# ---------------- music: dark atmospheric electronic, deep bass (original), 100 bpm, D minor
bpm = 100; beat = 60 / bpm
def kick():
    x = tt(0.5); return np.sin(2 * np.pi * np.cumsum(42 + 110 * np.exp(-x * 30)) / SR) * np.exp(-x * 7) + 0.15 * lp(noise(len(x)), 1200) * np.exp(-x * 60)
def hat(o=0.06):
    x = tt(o); return hp(noise(len(x)), 7500) * np.exp(-x * 70)
def sub(m, d):
    x = tt(d); f = note_f(m)
    y = np.sin(2 * np.pi * f * x) + 0.3 * np.tanh(3 * np.sin(2 * np.pi * f * x))
    env = np.minimum(1, x / 0.01) * np.exp(-x * 1.2) * np.minimum(1, (d - x) / 0.05)
    return lp(y, 400) * env
prog = [(38, (50, 53, 57)), (34, (46, 50, 53)), (36, (48, 52, 55)), (33, (45, 49, 52))]   # Dm Bb C A
t = 0.0; bar = 0
while t < DUR - 0.1:
    root, ch = prog[bar % 4]
    intensity = 0.35 if t < T_DOOR else (0.8 if t < T_FIN else 0.55)
    mus.add(pad(ch, 4 * beat + 0.5, 0.35), t)
    for b in range(4):
        tb = t + b * beat
        if tb >= DUR - 0.2: break
        if t >= 1.2 and tb < T_FIN + 0.1:
            mus.add(kick() * 0.8 * intensity * (1 if b % 2 == 0 else 0.6), tb)
        mus.add(sub(root, beat * 0.95) * 0.6 * intensity, tb)
        if t >= T_DOOR and tb < T_FIN:
            mus.add(hat() * 0.12, tb + beat / 2, pan=0.3)
            mus.add(hat(0.03) * 0.06, tb + beat / 4, pan=-0.3)
    # arpeggio sparkle
    if T_DOOR <= t < T_FIN:
        for k_ in range(8):
            m = ch[k_ % 3] + 24
            mus.add(bell(m, 0.5, 0.05), t + k_ * beat / 2, pan=(-0.4 if k_ % 2 else 0.4))
    t += 4 * beat; bar += 1
# end: slow resolve
mus.add(boom(3.5) * 0.4, 30.25)
mus.add(pad((50, 57, 62, 69), DUR - 30.3, 0.3), 30.3)
for k_, m in enumerate((74, 81, 77, 86)):
    mus.add(bell(m, 2.6, 0.06), 30.4 + k_ * 0.18, pan=-0.3 + 0.2 * k_)

# ---------------- transitions & accents
for tc in (T_DOOR, T_PEEK, T_HUD, T_FIN):
    sfx.add(whoosh(0.6, 250, 3500, int(tc * 10)) * 0.35, tc - 0.4)
    x = tt(1.2); sfx.add(np.sin(2 * np.pi * 52 * x) * np.exp(-x * 4) * 0.22, tc)
# intro: logo sweep shimmer
x = tt(1.6); sfx.add(bp(noise(len(x)), 3000, 9000) * np.sin(np.pi * x / 1.6) ** 2 * 0.25, 0.4)
sfx.add(boom(2.5) * 0.35, 0.25)
# peek accent: soft door creak on each schematic swing + key click on F
def creak(d=0.9, f0=180, seed=0):
    r = np.random.default_rng(seed); x = tt(d)
    f = f0 * (1 + 0.25 * np.sin(2 * np.pi * 1.3 * x))
    ph = np.cumsum(f) / SR
    pulses = (np.sin(2 * np.pi * ph) > 0.97).astype(float) * r.uniform(0.5, 1, len(x))
    y = bp(pulses, 400, 3200) + 0.3 * bp(r.standard_normal(len(x)), 900, 2400) * 0.2
    return norm(y * np.sin(np.pi * x / d), 0.6)
sfx.add(creak(1.0, 160, 1) * 0.5, 11.5)                       # full open (schematic)
sfx.add(creak(0.9, 210, 2) * 0.55, 12.9)                      # peek (schematic)
x = tt(0.08); sfx.add(norm(hp(noise(len(x)), 2000) * np.exp(-x * 90) + np.sin(2 * np.pi * 1800 * x) * np.exp(-x * 80), 0.6) * 0.6, 12.9)
x = tt(0.9); sfx.add(np.sin(2 * np.pi * 70 * x) * np.exp(-x * 5) * 0.45, 16.45)   # ambush marker thump
# location HUD accent: cinematic rise + tick
sfx.add(whoosh(1.2, 120, 6000, 33) * 0.3, 17.3)
for k_, tt_ in enumerate((22.9, 24.4, 25.6)):
    sfx.add(pop(1400 + 200 * k_) * 0.3, tt_)
# final: words hits
for tt_ in (26.45, 27.95):
    x = tt(0.8); sfx.add(np.sin(2 * np.pi * 48 * x) * np.exp(-x * 6) * 0.5 + 0.15 * lp(noise(len(x)), 800) * np.exp(-x * 20), tt_)

# ---------------- real door sound from the playtest (Demucs no_vocals), scene 2 footage 13.05 + u*0.98
raw = subprocess.run(["ffmpeg", "-v", "error", "-i", f"{W}/sep/out/htdemucs/src/no_vocals.wav", "-ac", "2", "-ar", str(SR), "-f", "f32le", "-"], capture_output=True, check=True).stdout
nv = np.frombuffer(raw, np.float32).reshape(-1, 2).T.astype(np.float64)
s0 = int(13.05 * SR); s1 = int(17.40 * SR)
seg = nv[:, s0:s1]
seg = signal.resample(seg, int(seg.shape[1] / 0.98), axis=1)
gate = np.zeros(seg.shape[1])
gi, gj = int((15.6 - 13.05) / 0.98 * SR), int((16.9 - 13.05) / 0.98 * SR)
gate[gi:gj] = 1
gate = np.convolve(gate, np.hanning(int(0.08 * SR)) / (np.hanning(int(0.08 * SR)).sum()), 'same')
seg = seg * (0.15 + 0.85 * gate)
seg[:, :int(0.3 * SR)] *= np.linspace(0, 1, int(0.3 * SR)); seg[:, -int(0.3 * SR):] *= np.linspace(1, 0, int(0.3 * SR))
game.add(norm(seg, 0.8), T_DOOR)

# ---------------- mix
def rv(x, sec=2.0, wet=0.2, seed=1):
    r = np.random.default_rng(seed); n = int(sec * SR); t_ = np.arange(n) / SR
    ir = np.stack([r.standard_normal(n), r.standard_normal(n)]) * np.exp(-3.2 * t_)
    ir = lp(ir, 6000); ir /= np.sqrt((ir ** 2).sum(axis=1, keepdims=True))
    return x + wet * np.stack([signal.fftconvolve(x[c], ir[c])[:N] for c in range(2)])
music = rv(mus.b, 2.5, 0.25, 2); fx = rv(sfx.b, 1.2, 0.2, 3); gm = game.b
sr_, v = wavfile.read(f"{W}/ep09/voice.wav")
v = v.astype(np.float32) / (32768 if v.dtype == np.int16 else 1)
if sr_ != SR: v = signal.resample_poly(v, SR, sr_)
vv = np.zeros(N); L = min(N, len(v)); vv[:L] = v[:L]
if os.environ.get('PARTIAL') == '1':
    # partial voiceover: keep intro, Peek Door and finale; door scene and Location HUD without voice
    m_ = np.ones(N)
    for a_, b_ in ((6.3, 10.7), (17.7, 26.1)):
        i_, j_ = int(a_ * SR), int(b_ * SR); m_[i_:j_] = 0
    m_ = np.convolve(m_, np.ones(int(0.05 * SR)) / int(0.05 * SR), 'same')
    vv = vv * m_
venv = np.convolve(lp(np.abs(vv), 6), np.ones(int(0.25 * SR)) / int(0.25 * SR), 'same')
duck = np.clip(venv / (np.max(venv) * 0.25), 0, 1)
for name, withv in ((('mix_partial', True),) if os.environ.get('PARTIAL') == '1' else (('mix', True), ('mix_novo', False))):
    d = duck if withv else np.zeros(N)
    bed = music * 0.20 * (1 - 0.72 * d) + fx * 0.42 * (1 - 0.4 * d) + gm * 0.55
    out = (np.stack([vv, vv]) if withv else 0) + bed
    out[:, -int(0.7 * SR):] *= np.linspace(1, 0, int(0.7 * SR)) ** 1.5
    out = np.tanh(out * 0.9) / 0.9
    print(name, 'pre', np.max(np.abs(out)))
    out = out * 0.89 / np.max(np.abs(out))
    wavfile.write(f"{W}/ep09/{name}.wav", SR, (out.T * 32767).astype(np.int16))
    if withv and name == 'mix':
        bedn = bed * 0.89 / np.max(np.abs(np.tanh((np.stack([vv, vv]) + bed) * 0.9) / 0.9))
        wavfile.write(f"{W}/ep09/bed_ref.wav", SR, (np.clip(bedn, -1, 1).T * 32767).astype(np.int16))
