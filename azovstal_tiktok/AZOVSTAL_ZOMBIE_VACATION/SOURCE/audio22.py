# Audio for video 22 «Зомбі у відпустці» — all sounds synthesized here (original, no samples).
import numpy as np, subprocess, sys, os, json
from scipy import signal
from scipy.io import wavfile

VAR = os.environ.get('VAR', 'A')
W = "/tmp/claude-0/s/971302904775/scratchpad"
if VAR == 'B':
    SH = dict(village=0.0, camp=3.3, sip=6.6, horizon=8.9, phone=12.1, walk=14.9, hand=16.7, screen=18.3, eye=21.7, panic=22.7, final=25.1)
    DUR = 29.0; T_RING = 13.6
else:
    SH = dict(village=0.0, camp=3.0, sip=5.6, phone=7.4, walk=9.8, hand=11.8, screen=13.4, eye=15.9, panic=16.9, final=19.3)
    DUR = 23.0; T_RING = 8.3
SR = 48000
N = int(DUR * SR)
rng = np.random.default_rng(22)
T = np.arange(N) / SR


def lp(x, f, o=2): b, a = signal.butter(o, f / (SR / 2)); return signal.lfilter(b, a, x)
def hp(x, f, o=2): b, a = signal.butter(o, f / (SR / 2), 'high'); return signal.lfilter(b, a, x)
def bp(x, f1, f2, o=2): b, a = signal.butter(o, [f1 / (SR / 2), f2 / (SR / 2)], 'band'); return signal.lfilter(b, a, x)
def noise(n): return rng.standard_normal(n)
def tt(d): return np.arange(int(d * SR)) / SR
def fade(x, fi=0.01, fo=0.05):
    x = x.copy(); n1, n2 = min(len(x) // 2, int(fi * SR)), min(len(x) // 2, int(fo * SR))
    if n1: x[:n1] *= np.linspace(0, 1, n1)
    if n2: x[-n2:] *= np.linspace(1, 0, n2)
    return x
def norm(x, p=1.0): m = np.max(np.abs(x)); return x * (p / m) if m > 0 else x


class Bus:
    def __init__(self): self.b = np.zeros((2, N))
    def add(self, x, at, g=1.0, pan=0.0):
        if x.ndim == 1:
            x = np.stack([x * np.sqrt((1 - pan) / 2), x * np.sqrt((1 + pan) / 2)]) * 1.414
        i = int(at * SR)
        if i >= N or i + x.shape[1] <= 0: return
        s = max(0, -i); j = min(N, i + x.shape[1])
        self.b[:, max(i, 0):j] += g * x[:, s:s + j - max(i, 0)]


# ---------------------------------------------------------------- zombie voice
FORM = {'a': [(700, 1.0), (1150, 0.6), (2600, 0.25)], 'u': [(360, 1.0), (800, 0.5), (2300, 0.15)],
        'o': [(500, 1.0), (900, 0.6), (2500, 0.2)], 'e': [(450, 1.0), (1900, 0.5), (2600, 0.25)],
        'r': [(300, 1.0), (1000, 0.4), (2200, 0.2)]}


def zvoice(d, f0a, f0b, vowel='a', rasp=0.6, trem=9.0, seed=0, wob=0.08):
    """growly zombie vocal: jittery glottal pulses + formants + rasp noise."""
    r = np.random.default_rng(seed)
    t_ = tt(d); n = len(t_)
    jitter = lp(r.standard_normal(n), 12) * 40 * wob
    f0 = np.geomspace(f0a, f0b, n) * (1 + jitter)
    ph = np.cumsum(f0) / SR
    src = (2 * (ph % 1) - 1)                       # saw
    src = src + 0.6 * np.sign(np.sin(2 * np.pi * ph * 0.5)) * 0.3  # subharmonic grit
    nz = r.standard_normal(n) * (0.5 + 0.5 * np.sin(2 * np.pi * ph)) * rasp
    x = src + nz
    y = sum(g * bp(x, f * 0.85, f * 1.18) for f, g in FORM[vowel])
    am = 1 - 0.35 * (0.5 + 0.5 * np.sin(2 * np.pi * trem * t_ + r.uniform(0, 6)))
    env = np.minimum(1, t_ / 0.06) * np.minimum(1, (d - t_) / 0.18)
    y = np.tanh(2.2 * y * am * env)
    return fade(norm(lp(hp(y, 90), 5000), 0.9))


def growl_line(parts, seed=0):
    """sequence of (dur, f0a, f0b, vowel) syllables with tiny gaps."""
    out = []
    for k, (d, a, b, v) in enumerate(parts):
        out.append(zvoice(d, a, b, v, seed=seed + k))
        out.append(np.zeros(int(0.04 * SR)))
    return np.concatenate(out)


def shriek(d, f0a, f0b, seed=0):
    x = zvoice(d, f0a, f0b, 'a', rasp=1.0, trem=14, seed=seed, wob=0.25)
    return norm(x + 0.4 * hp(x, 1500), 0.9)


# ---------------------------------------------------------------- foley
def crackle(d, dens=24, seed=0):
    r = np.random.default_rng(seed); n = int(d * SR); x = np.zeros(n)
    for _ in range(int(d * dens)):
        i = r.integers(0, n - 2000); L = r.integers(80, 900)
        x[i:i + L] += r.standard_normal(L) * np.exp(-np.arange(L) / (L / 5)) * r.uniform(0.2, 1)
    roar = lp(r.standard_normal(n), 300) * 0.5 * (1 + 0.3 * lp(r.standard_normal(n), 3))
    return hp(x, 900) * 0.8 + roar * 0.6


def wind(d, seed=0):
    r = np.random.default_rng(seed); n = int(d * SR)
    x = r.standard_normal(n); m = 0.5 + 0.5 * lp(r.standard_normal(n), 0.4) * 8
    y = bp(x, 250, 900) * np.clip(m, 0.15, 1.5) + 0.3 * bp(x, 1200, 2600) * np.clip(m - 0.4, 0, 1)
    return norm(y, 0.6)


def crunch(seed=0, g=1.0):
    r = np.random.default_rng(seed); d = 0.22; t_ = tt(d)
    grains = np.zeros(len(t_))
    for _ in range(40):
        i = r.integers(0, int(0.12 * SR)); L = r.integers(40, 300)
        grains[i:i + L] += r.standard_normal(L) * r.uniform(0.3, 1)
    y = bp(grains, 500, 5000) * np.exp(-t_ * 14) + 0.5 * lp(r.standard_normal(len(t_)), 200) * np.exp(-t_ * 30)
    return norm(y, g)


def slurp(d=0.7, seed=0):
    r = np.random.default_rng(seed); t_ = tt(d)
    x = r.standard_normal(len(t_))
    fc = 800 + 1800 * (t_ / d) + 400 * np.sin(2 * np.pi * 7 * t_)
    y = np.zeros(len(t_))
    blk = 512
    for i in range(0, len(t_), blk):
        f = fc[i]; y[i:i + blk] = bp(x[i:i + blk + 1][:blk], f * 0.8, min(f * 1.3, 20000))
    bubbles = np.zeros(len(t_))
    for _ in range(14):
        i = r.integers(0, len(t_) - 1500); bt = np.arange(1200) / SR
        bubbles[i:i + 1200] += np.sin(2 * np.pi * r.uniform(500, 1400) * (1 + 3 * bt) * bt) * np.exp(-bt * 40)
    return fade(norm(y * 0.7 + bubbles * 0.5, 0.8), 0.05, 0.1)


def ding():
    t_ = tt(1.4)
    y = sum(a * np.sin(2 * np.pi * f * t_) * np.exp(-t_ * k) for f, a, k in ((1568, 1, 4), (2349, 0.6, 5), (3136, 0.3, 7), (4699, 0.12, 9)))
    t2 = tt(1.4)
    y2 = sum(a * np.sin(2 * np.pi * f * t2) * np.exp(-t2 * k) for f, a, k in ((2093, 1, 4), (3136, 0.5, 6)))
    out = np.zeros(int(1.6 * SR)); out[:len(y)] += y; out[int(0.14 * SR):int(0.14 * SR) + len(y2)] += y2 * 0.9
    return norm(out, 0.8)


def buzz(d=0.45):
    t_ = tt(d)
    y = np.sign(np.sin(2 * np.pi * 150 * t_)) * (0.5 + 0.5 * np.sign(np.sin(2 * np.pi * 18 * t_)))
    y = lp(y, 1200) + 0.3 * lp(noise(len(t_)), 400)
    return fade(norm(y, 0.6), 0.005, 0.03)


def whoosh(d=0.6, f1=300, f2=3000, seed=0):
    r = np.random.default_rng(seed); t_ = tt(d); x = r.standard_normal(len(t_)); y = np.zeros(len(t_)); blk = 256
    fc = np.geomspace(f1, f2, len(t_))
    for i in range(0, len(t_), blk):
        y[i:i + blk] = bp(x[i:i + blk], fc[i] * 0.7, min(fc[i] * 1.4, 20000))
    env = np.sin(np.pi * t_ / d) ** 2
    return norm(y * env, 0.7)


def pop(f=900):
    t_ = tt(0.18); return norm(np.sin(2 * np.pi * f * (1 + 2 * np.exp(-t_ * 40)) * t_) * np.exp(-t_ * 30), 0.7)


def clank(seed=0):
    r = np.random.default_rng(seed); t_ = tt(0.6)
    y = sum(r.uniform(.3, 1) * np.sin(2 * np.pi * 820 * q * t_ + r.uniform(0, 6)) * np.exp(-t_ * 9 * q ** .5) for q in (1, 1.6, 2.3, 3.1))
    return norm(y + 0.3 * hp(r.standard_normal(len(t_)), 3000) * np.exp(-t_ * 50), 0.7)


def splash(seed=0):
    r = np.random.default_rng(seed); t_ = tt(0.5)
    return norm(bp(r.standard_normal(len(t_)), 600, 6000) * np.exp(-t_ * 9) * (1 - np.exp(-t_ * 200)), 0.6)


def boom(d=3.0):
    t_ = tt(d)
    x = np.sin(2 * np.pi * np.cumsum(32 + 80 * np.exp(-t_ * 7)) / SR) * np.exp(-t_ * 1.3)
    x += 0.4 * lp(noise(len(t_)), 500) * np.exp(-t_ * 3)
    return norm(np.tanh(x * 1.8), 0.95)


def scratch():
    t_ = tt(0.45)
    f = 900 * (1 - t_ / 0.45) ** 2 + 60
    x = lp(noise(len(t_)), 3000) * (0.5 + 0.5 * np.sign(np.sin(2 * np.pi * np.cumsum(f) / SR)))
    return fade(norm(bp(x, 200, 4000), 0.8), 0.005, 0.05)


def heartbeat():
    t_ = tt(0.25)
    b = np.sin(2 * np.pi * 50 * t_) * np.exp(-t_ * 25)
    out = np.zeros(int(0.8 * SR)); out[:len(b)] += b; out[int(0.22 * SR):int(0.22 * SR) + len(b)] += 0.7 * b
    return norm(out, 0.9)


# ---------------------------------------------------------------- music (original)
def note_f(m): return 440 * 2 ** ((m - 69) / 12)


def bell(m, d=1.2, a=1.0):
    t_ = tt(d); f = note_f(m)
    y = (np.sin(2 * np.pi * f * t_) + 0.35 * np.sin(2 * np.pi * f * 2.0 * t_) * np.exp(-t_ * 3) +
         0.18 * np.sin(2 * np.pi * f * 3.01 * t_) * np.exp(-t_ * 6)) * np.exp(-t_ * 3.2)
    return fade(y * a, 0.003, 0.1)


def pluck(m, d=0.5, a=1.0):
    t_ = tt(d); f = note_f(m)
    y = (2 * ((f * t_) % 1) - 1)
    y = lp(y, 900) * np.exp(-t_ * 6)
    return fade(y * a, 0.003, 0.05)


def pad(ms, d, a=1.0):
    t_ = tt(d)
    y = sum(sum(np.sin(2 * np.pi * note_f(m) * (1 + det) * t_) for det in (-0.003, 0, 0.003)) for m in ms)
    env = np.minimum(1, t_ / 0.6) * np.minimum(1, (d - t_) / 0.8)
    return lp(y, 2000) * env * a / len(ms)


def music_cozy(bus, t0, t1):
    bpm = 96; beat = 60 / bpm
    prog = [(60, 64, 67), (57, 60, 64), (53, 57, 60), (55, 59, 62)]  # C Am F G
    bass = [48, 45, 41, 43]
    mel = [  # (beat offset in bar, midi, len beats) — original simple tune
        [(0, 76, 1), (1, 79, 1), (2, 76, 0.5), (2.5, 74, 0.5), (3, 72, 1)],
        [(0, 72, 1), (1, 76, 1), (2, 74, 2)],
        [(0, 72, 1), (1, 69, 0.5), (1.5, 72, 0.5), (2, 77, 1), (3, 76, 1)],
        [(0, 74, 1.5), (1.5, 71, 0.5), (2, 74, 1), (3, 79, 1)],
    ]
    bar = 0; tb = t0
    while tb < t1:
        k = bar % 4
        if tb + 4 * beat > t1 + 4 * beat: break
        bus.add(pad(prog[k], 4 * beat + 0.6, 0.5), tb)
        for b_ in range(4):
            tb_ = tb + b_ * beat
            if tb_ < t1:
                bus.add(pluck(bass[k] if b_ % 2 == 0 else bass[k] + 7, 0.5, 0.55), tb_, pan=-0.1)
        for off, m, l in mel[k]:
            tn = tb + off * beat
            if tn < t1 - 0.05:
                bus.add(bell(m, 1.4, 0.32), tn, pan=0.2)
                bus.add(bell(m + 12, 0.8, 0.06), tn + 0.01, pan=0.4)
        # soft shaker on off-beats
        for b_ in range(8):
            tn = tb + b_ * beat / 2
            if tn < t1:
                tsh = tt(0.06); bus.add(hp(noise(len(tsh)), 6000) * np.exp(-tsh * 60) * (0.05 if b_ % 2 else 0.025), tn, pan=0.3)
        tb += 4 * beat; bar += 1


def music_tension(bus, t0, t1):
    d = t1 - t0
    t_ = tt(d)
    y = sum(np.sin(2 * np.pi * f * t_ + 0.002 * np.sin(2 * np.pi * 0.3 * t_)) for f in (55, 58.3, 110.0, 116.5))
    y = y * np.minimum(1, t_ / 0.8) * (0.5 + 0.5 * t_ / d) * np.minimum(1, (d - t_) / 0.05)
    hi = bp(noise(len(t_)), 3000, 7000) * 0.15 * (t_ / d) ** 2
    bus.add((y / 4 + hi) * 0.55, t0)


def music_panic(bus, t0, t1):
    bpm = 172; beat = 60 / bpm
    n = 0; tb = t0
    riff = [45, 45, 48, 45, 50, 45, 51, 50]
    while tb < t1 - 0.02:
        k = n % 8
        tk = tt(0.25); kick = np.sin(2 * np.pi * np.cumsum(50 + 120 * np.exp(-tk * 35)) / SR) * np.exp(-tk * 12)
        if k % 2 == 0: bus.add(kick * 0.9, tb)
        if k % 4 == 2:
            ts_ = tt(0.18); bus.add(bp(noise(len(ts_)), 1200, 7000) * np.exp(-ts_ * 22) * 0.5 + np.sin(2 * np.pi * 190 * ts_) * np.exp(-ts_ * 30) * 0.4, tb)
        th = tt(0.04); bus.add(hp(noise(len(th)), 7000) * np.exp(-th * 90) * 0.18, tb + beat / 2, pan=0.4)
        tp = tt(beat * 0.9); f = note_f(riff[k])
        sq = np.tanh(3 * np.sin(2 * np.pi * f * tp)) * np.exp(-tp * 4)
        bus.add(lp(sq, 1500) * 0.32, tb, pan=-0.2)
        # stab high
        if k in (0, 3, 6):
            bus.add(lp(np.sign(np.sin(2 * np.pi * note_f(riff[k] + 24) * tp)), 3000) * np.exp(-tp * 9) * 0.10, tb, pan=0.3)
        tb += beat; n += 1


def music_final(bus, t0):
    bus.add(boom(3.5) * (0.5 if VAR == 'B' else 0.9), t0)
    d = DUR - t0
    bus.add(pad((60, 64, 67, 72), d + 0.2, 0.55 if VAR == 'B' else 0.9), t0 + 0.05)
    for k, m in enumerate((72, 76, 79, 84)):
        bus.add(bell(m, 2.0, 0.22), t0 + 0.55 + k * 0.12, pan=-0.3 + 0.2 * k)


# ---------------------------------------------------------------- build
mus, sfx, zom, amb = Bus(), Bus(), Bus(), Bus()

# ambience: wind throughout, fire near camp shots
amb.add(wind(DUR, 1) * 0.55, 0)
fire_shots = ['camp', 'sip', 'walk', 'panic'] + (['horizon'] if VAR == 'B' else [])
order = sorted(SH.items(), key=lambda kv: kv[1])
ends = {n: (order[i + 1][1] if i + 1 < len(order) else DUR) for i, (n, _) in enumerate(order)}
amb.add(crackle(SH['camp'] - 0.0, 10, 3) * 0.12, 0)  # distant fire in village shot
for n in fire_shots:
    d = ends[n] - SH[n]
    g = 0.5 if n in ('camp', 'walk', 'panic') else 0.3
    amb.add(fade(crackle(d, 26, sum(map(ord, n)) % 100), 0.08, 0.08) * g, SH[n])

# music
music_cozy(mus, 0.0, T_RING - 0.05)
sfx.add(scratch() * 0.55, T_RING - 0.12)
music_tension(mus, T_RING + 0.5, SH['eye'])
music_panic(mus, SH['panic'], SH['final'] - 0.02)
music_final(mus, SH['final'])

# zombie chat at camp + sips
c = SH['camp']
zom.add(growl_line([(0.35, 95, 85, 'r'), (0.45, 90, 110, 'a'), (0.5, 120, 90, 'u')], 1), c + 0.45, 0.9, pan=-0.35)
zom.add(growl_line([(0.4, 80, 72, 'o'), (0.6, 75, 95, 'a')], 11), c + 1.9, 0.85, pan=0.35)
sfx.add(slurp(0.6, 2) * 0.55, c + 0.75, pan=-0.3)
s = SH['sip']
GB = 0.35 if VAR == 'B' else 1.0
sfx.add(slurp(0.8, 3) * 0.8 * GB, s + 0.25)
zom.add(zvoice(1.2, 130, 80, 'a', rasp=0.35, trem=5, seed=21) * 0.9 * (0.0 if VAR == 'B' else 1.0), s + 0.95)   # «Ааах…»
if VAR == 'B':
    h = SH['horizon']
    zom.add(growl_line([(0.5, 85, 78, 'u'), (0.4, 80, 92, 'o')], 31), h + 1.2, 0.6, pan=0.4)

# phone
sfx.add(ding() * 0.85, T_RING)
sfx.add(buzz() * 0.5, T_RING + 0.02)
sfx.add(buzz() * 0.5, T_RING + 0.75)
sfx.add(buzz() * 0.45, T_RING + 1.5)

# walk: santa zombie footsteps + grumble
wd = SH['hand'] - SH['walk']
k = 0
while k * np.pi / 7 < wd * 0.7:
    sfx.add(crunch(40 + k, 0.6), SH['walk'] + k * np.pi / 7 + 0.05, pan=0.3 - 0.06 * k)
    k += 1
zom.add(growl_line([(0.4, 100, 120, 'e'), (0.55, 125, 105, 'u')], 51), SH['walk'] + 0.5, 0.75, pan=0.3)
zom.add(zvoice(0.5, 110, 150, 'u', seed=55) * 0.7, SH['walk'] + wd * 0.8, pan=0.1)   # curious «хм?»

# hand: grab and lift
hd = SH['screen'] - SH['hand']
sfx.add(crunch(70, 0.8), SH['hand'] + hd * 0.47)
sfx.add(whoosh(0.5, 200, 1800, 3) * 0.5, SH['hand'] + hd * 0.62)

# screen: notification slides in
sc = SH['screen']
sfx.add(whoosh(0.35, 800, 5000, 4) * 0.4, sc + 0.1)
sfx.add(pop(1100) * 0.5, sc + 0.45)
zom.add(zvoice(0.9, 90, 140, 'o', seed=61) * 0.6, sc + 1.0)   # reading, puzzled

# eye: stinger
sfx.add(heartbeat() * 0.9, SH['eye'] - 0.05)
sfx.add(whoosh(0.3, 3000, 300, 5) * 0.5, SH['eye'] - 0.25)

# panic: shrieks, mugs, running
p = SH['panic']
zom.add(shriek(1.0, 380, 520, 71) * 0.85, p + 0.02, pan=-0.4)
zom.add(shriek(1.1, 300, 430, 72) * 0.8, p + 0.12, pan=0.4)
zom.add(shriek(0.9, 450, 600, 73) * 0.7, p + 0.25, pan=0.15)
sfx.add(clank(81) * 0.5, p + 0.85, pan=-0.6)
sfx.add(clank(82) * 0.45, p + 0.95, pan=0.6)
sfx.add(splash(83) * 0.5, p + 0.9)
pd = SH['final'] - p
tr = p + 0.7
k = 0
while tr < SH['final'] - 0.1:
    sfx.add(crunch(90 + k, 0.5), tr, pan=(-0.6 if k % 2 else 0.6))
    tr += 0.14; k += 1
zom.add(shriek(0.8, 420, 300, 74) * 0.45, p + 1.4, pan=-0.8)
zom.add(shriek(0.8, 350, 250, 75) * 0.4, p + 1.6, pan=0.8)

# transitions: soft whooshes at cuts
for n, t0 in SH.items():
    if t0 > 0.5 and n not in ('eye', 'panic', 'final'):
        sfx.add(whoosh(0.4, 400, 2500, int(t0 * 10)) * (0.08 if VAR == 'B' else 0.18), t0 - 0.25)

# ---------------------------------------------------------------- mix
def rv(x, sec=1.6, wet=0.18, seed=1):
    r = np.random.default_rng(seed); n = int(sec * SR); t_ = np.arange(n) / SR
    ir = np.stack([r.standard_normal(n), r.standard_normal(n)]) * np.exp(-3.5 * t_)
    ir = lp(ir, 5000); ir /= np.sqrt((ir ** 2).sum(axis=1, keepdims=True))
    w = np.stack([signal.fftconvolve(x[c], ir[c])[:N] for c in range(2)])
    return x + wet * w


music = rv(mus.b, 2.0, 0.25, 2)
mix_z = rv(zom.b, 1.2, 0.15, 3)
mix_s = rv(sfx.b, 1.0, 0.12, 4)
ambb = amb.b

if VAR == 'B':
    sr_, v = wavfile.read(f"{W}/ep07/voice.wav")
    v = v.astype(np.float32) / (32768 if v.dtype == np.int16 else 1)
    if v.ndim == 1: v = np.stack([v, v])
    else: v = v.T
    if sr_ != SR:
        v = signal.resample_poly(v, SR, sr_, axis=1)
    vv = np.zeros((2, N)); L = min(N, v.shape[1]); vv[:, :L] = v[:, :L]
    venv = lp(np.abs(vv[0]), 6); venv = np.convolve(venv, np.ones(int(0.25 * SR)) / int(0.25 * SR), 'same')
    duck = np.clip(venv / (np.max(venv) * 0.25), 0, 1)
    music = music * (1 - 0.75 * duck)
    mix_z = mix_z * (1 - 0.75 * duck)
    mix_s = mix_s * (1 - 0.65 * duck)
    ambb = ambb * (1 - 0.6 * duck)
    vgain = 0.0 if os.environ.get('BED') else 1.0
    out = vv * vgain * 1.0 + music * 0.13 + mix_z * 0.30 + mix_s * 0.30 + ambb * 0.25
else:
    out = music * 0.30 + mix_z * 0.55 + mix_s * 0.45 + ambb * 0.32

out[:, -int(0.6 * SR):] *= np.linspace(1, 0, int(0.6 * SR)) ** 1.5
out = np.tanh(out * 0.9) / 0.9
print('pre', np.max(np.abs(out)))
out = out * 0.89 / float(os.environ.get('PEAKREF', '0')) if os.environ.get('PEAKREF') else norm(out, 0.89)
print('peak', np.max(np.abs(out)))
os.makedirs(f"{W}/ep07", exist_ok=True)
wavfile.write(f"{W}/ep07/mix{VAR}{os.environ.get("BED","")}.wav", SR, (out.T * 32767).astype(np.int16))
print('ok', VAR, DUR)
