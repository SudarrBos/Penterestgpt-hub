"""AZOVSTAL — COVID-26: ОСТАННЯ ЗИМА (V2). Original synthesized score + SFX around the narrator track.
Outputs (ep10/): voice_st.wav, music.wav, sfx.wav, mix.wav (all 48 kHz float, stems sum to the mix)."""
import numpy as np, json, subprocess
from scipy import signal
from scipy.io import wavfile
W = "/tmp/claude-0/s/971302904775/scratchpad"
SR = 48000
EV = json.load(open(f"{W}/ep10/timeline.json"))
DUR = EV['dur']; N = int(DUR * SR)
rng = np.random.default_rng(26)


# ------------------------------------------------------------------ dsp helpers
def sos(kind, f, o=2):
    return signal.butter(o, f, kind, fs=SR, output='sos')
def lp(x, f, o=2): return signal.sosfilt(sos('low', f, o), x, axis=-1)
def hp(x, f, o=2): return signal.sosfilt(sos('high', f, o), x, axis=-1)
def bp(x, a, b, o=2): return signal.sosfilt(sos('band', [a, b], o), x, axis=-1)
def noise(n): return rng.standard_normal(n)
def tt(d): return np.arange(int(d * SR)) / SR
def mtof(m): return 440.0 * 2 ** ((m - 69) / 12)
def env_adsr(n, a, r, d=None):
    t = np.arange(n) / SR; D = n / SR
    e = np.minimum(1, t / max(a, 1e-3)) * np.minimum(1, (D - t) / max(r, 1e-3))
    return np.clip(e, 0, 1)
def norm(x, p=1.0):
    m = np.max(np.abs(x)); return x * (p / m) if m > 0 else x


class Bus:
    def __init__(s): s.b = np.zeros((2, N))
    def add(s, x, t, g=1.0, pan=0.0):
        i = int(t * SR)
        if i >= N: return
        if x.ndim == 1:
            l, r = np.cos((pan + 1) * np.pi / 4), np.sin((pan + 1) * np.pi / 4)
            x = np.stack([x * l * 1.414, x * r * 1.414])
        if i < 0: x = x[:, -i:]; i = 0
        n = min(x.shape[1], N - i)
        s.b[:, i:i + n] += x[:, :n] * g


def reverb(x, sec=3.0, wet=0.3, seed=1, bright=5000):
    r = np.random.default_rng(seed); n = int(sec * SR); t = np.arange(n) / SR
    ir = np.stack([r.standard_normal(n), r.standard_normal(n)]) * np.exp(-6.9 * t / sec)
    ir = lp(ir, bright); ir /= np.sqrt((ir ** 2).sum(axis=1, keepdims=True))
    if x.ndim == 1: x = np.stack([x, x])
    y = np.stack([signal.fftconvolve(x[c], ir[c])[:x.shape[1]] for c in range(2)])
    return x * (1 - wet * 0.5) + y * wet


def ramp(points):
    """piecewise-linear gain curve over the whole timeline: [(t, g), ...]"""
    ts = np.array([p[0] for p in points]); gs = np.array([p[1] for p in points])
    return np.interp(np.arange(N) / SR, ts, gs)


# ------------------------------------------------------------------ instruments
def piano(m, d=4.0, v=0.7):
    f = mtof(m); t = tt(d); y = np.zeros_like(t)
    B = 0.0004
    for k in range(1, 12):
        fk = f * k * np.sqrt(1 + B * k * k)
        if fk > 12000: break
        dec = 0.6 + 2.2 * k ** 0.9 * (f / 260) ** 0.4
        y += (1 / k ** 1.15) * np.sin(2 * np.pi * fk * t + rng.uniform(0, 6)) * np.exp(-t * dec)
    y += 0.25 * np.sin(2 * np.pi * f * 1.002 * t) * np.exp(-t * 0.7)
    ham = lp(noise(len(t)), 2500) * np.exp(-t * 90) * 0.15
    y = (y + ham) * np.minimum(1, t / 0.004)
    y *= np.minimum(1, (d - t) / 0.3)
    return lp(y, 1500 + 3000 * v) * v


def strings(ms, d, a=1.5, r=2.0, bright=2600, vib=5.2, voices=5):
    t = tt(d); y = np.zeros_like(t)
    for m in ms:
        f = mtof(m)
        for v in range(voices):
            det = 1 + (v - (voices - 1) / 2) * 0.0035
            ph = 2 * np.pi * np.cumsum(f * det * (1 + 0.003 * np.sin(2 * np.pi * vib * t + v))) / SR
            saw = 2 * ((ph / (2 * np.pi) + rng.uniform()) % 1) - 1
            y += saw / voices
    y = lp(lp(y, bright), bright * 1.3)
    return y * env_adsr(len(t), a, r) / max(1, len(ms)) ** 0.6


def pad(ms, d, a=3.0, r=3.0, bright=1400):
    t = tt(d); y = np.zeros_like(t)
    for m in ms:
        f = mtof(m)
        for det in (0.997, 1.0, 1.004):
            y += np.sin(2 * np.pi * f * det * t + rng.uniform(0, 6)) + 0.35 * np.sin(4 * np.pi * f * det * t)
    y = lp(y, bright) / (len(ms) * 3)
    return y * env_adsr(len(t), a, r) * (1 + 0.08 * np.sin(2 * np.pi * 0.13 * t))


def drone(f, d, rough=0.3):
    t = tt(d)
    y = np.sin(2 * np.pi * f * t) + 0.5 * np.sin(2 * np.pi * f * 1.5 * t + 1) + rough * np.tanh(2 * np.sin(2 * np.pi * f * 1.007 * t))
    y += 0.4 * lp(noise(len(t)), f * 3) * 8
    return lp(y, 600) * env_adsr(len(t), 4, 4)


def sub_hit(d=4.0, f0=55, f1=32):
    t = tt(d); f = f1 + (f0 - f1) * np.exp(-t * 3)
    y = np.sin(2 * np.pi * np.cumsum(f) / SR) * np.exp(-t * 1.1)
    y += 0.5 * lp(noise(len(t)), 300) * np.exp(-t * 8)
    return y * np.minimum(1, t / 0.005)


def timpani(m=40, d=3.0, v=1.0):
    t = tt(d); f = mtof(m)
    y = sum((1 / k) * np.sin(2 * np.pi * f * r * t) * np.exp(-t * (1.6 + k)) for k, r in enumerate((1, 1.5, 1.98, 2.44), 1))
    y += 0.4 * lp(noise(len(t)), 700) * np.exp(-t * 25)
    return y * v


def tom(f=90, v=1.0):
    t = tt(0.7); ff = f * (1 + 0.5 * np.exp(-t * 30))
    return (np.sin(2 * np.pi * np.cumsum(ff) / SR) * np.exp(-t * 7) + 0.2 * lp(noise(len(t)), 1500) * np.exp(-t * 40)) * v


def brass(ms, d, a=0.8, r=1.5):
    t = tt(d); y = np.zeros_like(t)
    for m in ms:
        f = mtof(m)
        for det in (0.998, 1.0, 1.003):
            ph = np.cumsum(np.full(len(t), f * det)) / SR
            y += (2 * (ph % 1) - 1)
    e = env_adsr(len(t), a, r)
    y = (lp(y, 500) * (1 - e) + lp(y, 2300) * e) / (3 * len(ms))
    return y * e


# ------------------------------------------------------------------ sfx
def wind(d, seed=0, lo=250, hi=1100):
    r = np.random.default_rng(seed); t = tt(d)
    x = bp(r.standard_normal(len(t)), lo, hi)
    gust = 0.55 + 0.45 * np.sin(2 * np.pi * 0.07 * t + seed) * np.sin(2 * np.pi * 0.031 * t + 2 * seed)
    howl = bp(r.standard_normal(len(t)), 500, 560, 2) * 6 * np.clip(gust - 0.6, 0, 1)
    return (x * gust + howl) * env_adsr(len(t), 3, 3)


def city(d):
    t = tt(d)
    x = lp(noise(len(t)), 380) * 1.3 + 0.25 * lp(noise(len(t)), 1500)
    x *= 0.8 + 0.2 * np.sin(2 * np.pi * 0.05 * t)
    return x * env_adsr(len(t), 3, 3)


def horn(d=0.8, f=392):
    t = tt(d)
    y = np.sign(np.sin(2 * np.pi * f * t)) * 0.5 + np.sign(np.sin(2 * np.pi * f * 1.26 * t)) * 0.5
    return lp(y, 1200) * env_adsr(len(t), 0.03, 0.1)


def alarm(d, f1=880, f2=660, rate=1.6):
    t = tt(d)
    f = np.where((t * rate) % 1 < 0.5, f1, f2)
    y = np.sign(np.sin(2 * np.pi * np.cumsum(f) / SR)) * 0.4 + np.sin(2 * np.pi * np.cumsum(f) / SR)
    gate = ((t * rate * 2) % 1 < 0.8).astype(float)
    return bp(y * gate, 400, 3000) * env_adsr(len(t), 0.5, 1.5)


def siren(d, f0=600, f1=1250, rate=0.22, seed=0):
    t = tt(d)
    f = f0 + (f1 - f0) * (0.5 - 0.5 * np.cos(2 * np.pi * rate * t + seed))
    y = np.sin(2 * np.pi * np.cumsum(f) / SR) + 0.3 * np.sin(4 * np.pi * np.cumsum(f) / SR)
    return lp(y, 2200) * env_adsr(len(t), 3, 3)


def static(d, dens=1.0, seed=0):
    r = np.random.default_rng(seed); t = tt(d)
    x = bp(r.standard_normal(len(t)), 1200, 7000)
    flick = lp((r.uniform(size=len(t)) < 0.0015 * dens).astype(float), 60) * 30
    return x * (0.25 + np.clip(flick, 0, 1)) * env_adsr(len(t), 0.05, 0.2)


def scream(d=1.6, f0=520, seed=0):
    r = np.random.default_rng(seed); t = tt(d)
    f = f0 * (1 + 0.25 * np.sin(np.pi * t / d)) * (1 + 0.02 * np.sin(2 * np.pi * 6 * t))
    src = signal.sawtooth(2 * np.pi * np.cumsum(f) / SR) + 0.3 * r.standard_normal(len(t))
    y = bp(src, 800, 1300) + 0.6 * bp(src, 2300, 2900)
    return lp(y, 2500) * np.sin(np.pi * t / d) ** 1.5


def click(): t = tt(0.04); return hp(noise(len(t)), 1500) * np.exp(-t * 200)


def ring(d=2.4):
    t = tt(d); y = np.sin(2 * np.pi * 425 * t) * ((t % 4) < 1.0)
    return bp(y, 300, 3000) * env_adsr(len(t), 0.01, 0.05)


def hum(d):
    t = tt(d)
    return (np.sin(2 * np.pi * 50 * t) + 0.4 * np.sin(2 * np.pi * 100 * t) + 0.2 * np.sin(2 * np.pi * 150 * t)) * env_adsr(len(t), 1.0, 0.02)


# radio/tv fragments (fictional lines, separate voice) — split by silence
sr0, rad = wavfile.read(f"{W}/tts25/radio.wav")
rad = signal.resample_poly(rad.astype(np.float64) / 32768, 2, 1)
def split_lines(x, min_gap=0.3, thr=-28):
    hop = int(0.01 * SR)
    e = np.sqrt(np.convolve(x ** 2, np.ones(hop * 3) / (hop * 3), 'same')[::hop] + 1e-12)
    on = 20 * np.log10(e / e.max()) > thr
    runs = []; i = 0
    while i < len(on):
        if on[i]:
            j = i
            while j < len(on) and on[j]: j += 1
            if runs and (i - runs[-1][1]) * 0.01 < min_gap: runs[-1][1] = j
            else: runs.append([i, j])
            i = j
        else: i += 1
    return [x[max(0, a_ * hop - 2000):b_ * hop + 4000] for a_, b_ in runs if (b_ - a_) > 25]
RANGES = [(0.0, 2.75), (2.95, 6.3), (6.55, 8.95), (9.15, 10.9), (10.95, 12.35), (12.35, 15.8), (15.85, 18.15), (18.2, 19.9)]   # from word timestamps
def _cut(a, b):
    x = rad[int(a * SR):int(b * SR)].copy(); n = len(x); r = np.arange(n)
    return x * np.minimum(1, np.minimum(r, n - 1 - r) / 480)
RL = [_cut(a, b) for a, b in RANGES]
print('radio lines', len(RL), [round(len(s) / SR, 1) for s in RL])
def as_radio(x, seed=0):
    y = bp(x, 350, 2800, 3); y = np.tanh(y * 6) / 3
    y = y + 0.08 * static(len(y) / SR, 0.5, seed)[:len(y)]
    sq = static(0.12, 3, seed + 9)
    return np.concatenate([sq * 0.6, y, sq * 0.8])
def as_tv_far(x):
    y = bp(x, 300, 3200, 2); y = lp(y, 1800)
    return y


# ------------------------------------------------------------------ build
music, sfx = Bus(), Bus()
E = EV
A2, B2, C3, D3, E3, F3, G3, A3 = 45, 47, 48, 50, 52, 53, 55, 57

# ---- I. Початок: calm ambient -> melancholic piano -> "вистояло" warmth -> darkening
music.add(pad((A2, E3, A3 + 2, A3 + 7), E['s1_survived'] + 2, a=5, r=4, bright=1100), 0.0, 0.55)
mot = [(76, 1.0), (74, 1.0), (72, 2.0), (71, 1.0), (72, 1.0), (69, 3.0)]
tp = 11.0
for rep in range(3):
    for m, d in mot:
        if tp > E['s1_survived'] - 1: break
        music.add(piano(m, 4.5, 0.42), tp, 1.0, pan=0.15); tp += d * 1.05
for t0, ch in ((E['s1_survived'] - 0.3, (F3 - 12, C3, A3, C3 + 12 + 4)), (E['s1_survived'] + 7.0, (C3 - 12, G3, C3 + 12, E3 + 12)),
               (E['s1_years'] - 0.5, (G3 - 24, D3, G3, B2 + 24))):
    music.add(pad(ch, 9.5, a=2.5, r=3.5, bright=1500), t0, 0.6)
for k, m in enumerate((72, 76, 79, 77, 76, 72, 74, 71)):
    music.add(piano(m, 4.0, 0.38), E['s1_survived'] + 0.6 + k * 1.6, 1.0, pan=-0.1)
# darkening on "Але ця історія..."
music.add(pad((A2 - 12, A2, C3 + 3, A3 - 1), 7.0, a=1.5, r=3.0, bright=900), E['s1_but'] - 0.3, 0.7)
music.add(piano(45, 6, 0.6), E['s1_but'], 1.0)
music.add(piano(44, 6, 0.5), E['s1_but'] + 1.6, 1.0)
# sfx: muffled city + distant tv news
sfx.add(city(E['s1_survived'] + 6), 0.0, 0.09)
sfx.add(horn(0.6, 392) * 0.5, 17.0, 0.025, pan=0.6)
sfx.add(horn(0.9, 349) * 0.5, 31.5, 0.02, pan=-0.5)
sfx.add(reverb(as_tv_far(RL[0]), 1.8, 0.5, 3), 24.0, 0.045, pan=-0.4)
sfx.add(reverb(as_tv_far(RL[1]), 1.8, 0.5, 4), 27.6, 0.04, pan=-0.4)

# ---- II. Інцидент: low drone, alarm, radio chatter, rising tension
s2, s3 = E['s2_start'], E['s3_start']
music.add(drone(mtof(33), s3 - s2 + 2.5), s2 - 1.5, 0.30)
music.add(drone(mtof(34), s3 - E['nexus'] + 1.0, 0.6), E['nexus'], 0.10)
# pulse: low heartbeat-like synth, accelerating 60 -> 84 bpm
t = s2 + 0.5; bpm = 60
while t < s3 - 0.4:
    x = sub_hit(0.9, 70, 40) * 0.9
    music.add(x, t, 0.32 * min(1, (t - s2) / 8)); music.add(x * 0.6, t + 60 / bpm * 0.28, 0.2 * min(1, (t - s2) / 8))
    bpm = 60 + 24 * (t - s2) / (s3 - s2); t += 60 / bpm
# tremolo strings rising
d2 = s3 - E['virus'] + 0.5
st = strings((A2, A2 + 1, E3 + 12), d2, a=6, r=0.6, bright=1800)
st *= (0.6 + 0.4 * np.sign(np.sin(2 * np.pi * 9 * tt(d2))) * 0.5 + 0.2)
music.add(st, E['virus'] - 2.0, 0.22)
music.add(sub_hit(4.5, 60, 30), E['covid26'] - 0.05, 0.55)
music.add(timpani(33, 3, 1), E['covid26'] - 0.05, 0.35)
music.add(strings((A3 + 1, A3 + 13), 2.5, a=0.05, r=2.2, bright=3500), E['covid26'], 0.10)
# sfx: lab alarm + radio chatter
sfx.add(reverb(alarm(13.0), 2.0, 0.6, 5, 3500), E['incident_end'] - 0.6, 0.040, pan=0.35)
for k, (li, tt0) in enumerate(((2, E['incident_end'] + 3.0), (3, E['incident_end'] + 7.5), (4, E['virus'] - 2.4))):
    sfx.add(as_radio(RL[li], k), tt0, 0.07, pan=-0.3 + 0.3 * k)
sfx.add(static(1.2, 2, 11), E['incident_end'] + 2.6, 0.05)
sfx.add(static(0.8, 2, 12), E['virus'] - 2.8, 0.05)

# ---- III. Падіння: sirens, screams (distant), static, ostinato build, HARD CUT to silence after "допомогу"
cut = E['s3_end'] + 0.05
d3 = cut - s3 + 1.5
music.add(drone(mtof(33), d3, 0.8), s3 - 1.0, 0.30)
osti = [45, 45, 52, 45, 48, 45, 52, 53]
t = s3; k = 0
while t < cut:
    prog = (t - s3) / (cut - s3)
    step = 60 / (96 + 30 * prog) / 2
    music.add(strings((osti[k % 8] - 12, osti[k % 8]), step * 0.9, a=0.01, r=0.05, bright=1400 + 2000 * prog, voices=3), t, 0.10 + 0.14 * prog)
    if k % 4 == 0: music.add(tom(70, 1), t, 0.18 + 0.30 * prog)
    if k % 8 == 6 and prog > 0.35: music.add(tom(110, 0.8), t, 0.15 + 0.2 * prog, pan=0.3)
    t += step; k += 1
for t0, ch, d in ((s3, (A2, E3, A3), 10.5), (s3 + 10.5, (F3 - 12, C3, A3), 10), (s3 + 20.5, (D3 - 12, F3, A3 + 2), 9),
                  (s3 + 29.5, (E3 - 12, B2 + 12, E3 + 12, G3 + 12 + 1), cut - s3 - 29.5 + 0.2)):
    music.add(strings(ch, d, a=1.5, r=0.5, bright=2400), t0, 0.16)
music.add(brass((A2, E3), cut - E['resist'] + 0.2, a=2.5, r=0.05), E['resist'] - 0.3, 0.16)
music.add(sub_hit(3, 55, 30), E['phones'] - 0.05, 0.35)
music.add(sub_hit(3, 55, 30), E['light'] - 0.05, 0.40)
music.add(sub_hit(3, 55, 30), E['radio'] - 0.05, 0.45)
sfx.add(reverb(siren(cut - s3 - 3, seed=0), 2.5, 0.6, 6, 3000), s3 + 3.0, 0.035, pan=-0.5)
sfx.add(reverb(siren(cut - E['hospitals'], 700, 1400, 0.3, seed=1.7), 2.5, 0.6, 7, 3000), E['hospitals'], 0.03, pan=0.55)
for k, t0 in enumerate((E['hospitals'] + 3.5, E['tv'] + 5.5, E['resist'] + 1.5)):
    sfx.add(reverb(lp(scream(1.4 + 0.3 * k, 480 + 60 * k, k), 1600), 3.0, 0.85, 8 + k, 2200), t0, 0.022, pan=(-0.6, 0.5, -0.2)[k])
for k, (li, t0) in enumerate(((5, E['tv'] - 2.3), (6, E['tv'] + 4.2), (7, E['resist'] - 2.0))):
    sfx.add(as_radio(RL[li], 20 + k), t0, 0.06, pan=0.25)
sfx.add(static(2.5, 2, 30), E['tv'] + 6.6, 0.04)
sfx.add(ring(2.6), E['phones'] - 2.4, 0.035, pan=0.4)          # a phone rings... then goes silent
sfx.add(hum(E['light'] - s3 + 0.02), s3, 0.012)                    # mains hum until the light goes out
sfx.add(click(), E['light'] + 0.02, 0.3)
st_end = static(E['radio'] + 1.3 - (E['tv'] + 9.5), 1.5, 31)
st_end *= np.linspace(0.3, 1, len(st_end)) ** 2
sfx.add(st_end, E['tv'] + 9.5, 0.05)
# hard cut
def hard_cut(bus, tcut, f=0.03, back=None):
    i = int(tcut * SR); n = int(f * SR)
    bus.b[:, i:i + n] *= np.linspace(1, 0, n)
    j = int(back * SR) if back else N
    bus.b[:, i + n:j] = 0

# ---- IV. Остання зима: wind, minimal piano, deep textures
s4, s5 = E['s4_start'], E['s5_start']
sfx.add(wind(s5 - s4 + 14, 4), s4 - 1.8, 0.10)
sfx.add(wind(s5 - s4 + 10, 5, 900, 3200), s4 + 2, 0.03, pan=0.4)
music.add(drone(mtof(28), s5 - s4 + 4, 0.1), s4 - 0.5, 0.18)
music.add(pad((A2 - 12, E3 - 12, A2 + 12 + 2), s5 - s4 + 4, a=6, r=5, bright=500), s4, 0.5)
notes4 = [(E['winter'] + 0.6, 81), (E['winter'] + 2.4, 76), (E['cities'] + 1.5, 84), (E['cities'] + 4.0, 79), (E['cities'] + 8.0, 81),
          (E['cities'] + 11.5, 77), (E['cities'] + 14.0, 76), (E['former'] - 0.3, 72), (E['former'] + 2.4, 74), (E['withoutus_end'] + 0.1, 69),
          (E['people'] + 2.0, 76), (E['people'] + 5.2, 79), (E['people'] + 8.6, 81), (E['people'] + 11.5, 76), (E['s4_end'] - 0.6, 72)]
for t0, m in notes4:
    music.add(reverb(piano(m, 5, 0.35), 4.0, 0.55, 40 + m, 4000), t0, 0.9, pan=rng.uniform(-0.3, 0.3))
sfx.add(reverb(hp(noise(int(0.25 * SR)), 2000) * np.exp(-tt(0.25) * 20) * 0.3, 3, 0.8, 50), E['cities'] + 9.5, 0.05, pan=0.6)

# ---- V. Твоя історія: orchestral build -> hope -> AZOVSTAL accent -> fade
prog5 = [((A2 - 12, A2, E3, A3, C3 + 12), 0), ((F3 - 24, F3 - 12, C3, A3, F3 + 12), 1), ((C3 - 12, C3, G3, C3 + 12, E3 + 12), 2), ((G3 - 24, G3 - 12, D3, B2 + 12, G3 + 12), 3)]
t = s5 - 0.5; k = 0
seg = 5.0
while t < E['azovstal'] - 0.3:
    ch = prog5[k % 4][0]
    pr = (t - s5) / (E['azovstal'] - s5)
    bright = 1600 + 2600 * pr
    d = min(seg + 1.5, E['azovstal'] - t + 0.2)
    music.add(strings(ch, d, a=1.2, r=1.3, bright=bright), t, 0.10 + 0.16 * pr)
    if t > E['hope'] - 1:
        music.add(strings((ch[-1] + 12,), d, a=1.5, r=1.2, bright=bright * 1.4), t, 0.06 + 0.08 * pr, pan=0.2)
    if t > E['past'] - 1:
        music.add(brass(ch[1:3], d, a=1.6, r=1.0), t, 0.05 + 0.13 * pr)
        music.add(timpani(ch[0] + 12, 2.5, 1), t, 0.10 + 0.16 * pr)
    t += seg; k += 1
mel = [(E['hope'] + 0.2, 76), (E['hope'] + 2.0, 79), (E['hope'] + 3.4, 81), (E['hope'] + 6.2, 84), (E['hope'] + 8.0, 83), (E['past'] - 0.3, 81)]
for t0, m in mel:
    music.add(piano(m, 4, 0.4), t0, 0.9, pan=-0.2)
az = E['azovstal']
music.add(sub_hit(5, 60, 28), az - 0.08, 0.7)
music.add(timpani(33, 4, 1), az - 0.08, 0.6)
music.add(brass((A2 - 12, A2, E3, A3), 7.0, a=0.12, r=4.5), az - 0.08, 0.30)
music.add(strings((A2 - 12, A2, E3, A3, C3 + 12, E3 + 12), DUR - az + 0.5, a=0.25, r=DUR - az - 2.0, bright=3600), az - 0.08, 0.30)
music.add(reverb(piano(69, 6, 0.5), 4, 0.6, 77), E['last_winter'] + 0.05, 0.9)
music.add(reverb(piano(81, 6, 0.35), 4, 0.6, 78), E['last_winter'] + 0.8, 0.9)
sfx.add(wind(DUR - E['life'], 9), E['life'], 0.05)

# ------------------------------------------------------------------ space + automation
music.b = reverb(music.b, 3.2, 0.30, 2, 6000)
sfx.b = reverb(sfx.b, 1.4, 0.18, 3, 7000)
hard_cut(music, cut, 0.03, back=s4 - 1.9)
hard_cut(sfx, cut, 0.03, back=s4 - 1.9)
# overall music dynamics: calm -> tension -> climax -> sparse -> build
# level-match the score to a target curve (dBFS-ish, voice speech sits ~-28): slow correction keeps internal dynamics
def slow_level(x, win=6.0):
    m = x.mean(0) if x.ndim == 2 else x
    k = int(win * SR); e = np.convolve(m ** 2, np.ones(k) / k, 'same')
    return 10 * np.log10(e + 1e-12)
TGT = [(0, -41), (6, -38), (E['s1_but'], -37), (s2, -38), (E['covid26'], -35), (s3, -36), (cut - 3, -33), (cut, -33),
       (s4, -40), (s5, -40), (E['hope'], -37), (az - 2, -34), (az + 1, -30), (DUR - 4, -35), (DUR, -40)]
lvl = slow_level(music.b)
corr = np.interp(np.arange(N) / SR, [p_[0] for p_ in TGT], [p_[1] for p_ in TGT]) - lvl
corr = np.clip(corr, -30, 12)
corr[lvl < -80] = 0
g_ = 10 ** (corr / 20)
k_ = int(2 * SR); g_ = np.convolve(g_, np.ones(k_) / k_, 'same')
music.b *= g_
music.b *= ramp([(0, 0), (2.0, 1), (DUR - 6, 1), (DUR, 0.0)])
sfx.b *= ramp([(0, 1), (s2, 1), (s2 + 2, 0.55), (cut, 0.55), (s4 - 2, 1), (DUR, 1)])
sfx.b *= ramp([(0, 0), (1.5, 1), (DUR - 5, 1), (DUR, 0)])

# voice + ducking
sr_, v = wavfile.read(f"{W}/ep10/voice.wav"); v = v.astype(np.float64)
vv = np.zeros(N); L = min(N, len(v)); vv[:L] = v[:L]
voice = np.stack([vv, vv])
venv = np.convolve(np.abs(vv), np.ones(int(0.3 * SR)) / int(0.3 * SR), 'same')
duck = np.clip(venv / (np.percentile(venv[venv > 1e-4], 60)), 0, 1)
duck = np.convolve(duck, np.ones(int(0.2 * SR)) / int(0.2 * SR), 'same')
music.b *= (1 - 0.5 * duck)
sfx.b *= (1 - 0.40 * duck)

VG, MG, SG = 1.0, 1.35, 1.1
mix = voice * VG + music.b * MG + sfx.b * SG
pk = np.max(np.abs(mix)); g = 0.85 / pk
for name, x in (('voice_st', voice * VG * g), ('music', music.b * MG * g), ('sfx', sfx.b * SG * g), ('mix', mix * g)):
    wavfile.write(f"{W}/ep10/{name}.wav", SR, x.T.astype(np.float32))
print('peak pre', round(pk, 3), 'gain', round(g, 3), 'dur', round(DUR, 2))
