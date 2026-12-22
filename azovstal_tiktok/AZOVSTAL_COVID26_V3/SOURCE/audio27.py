"""AZOVSTAL — COVID-26: ОСТАННЯ ЗИМА (V3, voice Alex).
Teaser-trailer score built on ONE theme (D minor, 60 bpm) + realistic, smoothly faded sound design:
mechanical air-raid siren that winds down when the power dies, distant emergency sirens, gunfire,
radio scene ("Заражені прорвали периметр!") and a dispatcher calling a unit that never answers.
Reuses the synthesis helpers of audio25 (everything before its '# ---- build' marker).
Outputs (EPD): voice_st.wav, music.wav, sfx.wav, mix.wav"""
import os, json, subprocess
import numpy as np
from scipy import signal
from scipy.io import wavfile
W = "/tmp/claude-0/s/971302904775/scratchpad"
EPD = os.environ.get('EPD', f"{W}/ep13")
src = open(f"{W}/src/audio25.py").read().split("# ------------------------------------------------------------------ build")[0]
src = src.replace('EV = json.load(open(f"{W}/ep10/timeline.json"))', f'EV = json.load(open("{EPD}/timeline.json"))')
G = {}; exec(compile(src, 'audio25_lib', 'exec'), G)
globals().update({k: v for k, v in G.items() if not k.startswith('__')})
E = EV; LS = E['lines']
def ls(i): return LS[i][0]
def le(i): return LS[i][1]
s2, s3, s4, s5 = ls('b01'), ls('c01'), ls('d01'), ls('e01')
az, days, lw = E['azovstal'], E['days'], E['last_winter']
cut = le('c11')                                   # "...не прийшов на допомогу."
RS = le('c06') + 0.15                             # radio scene window start
RD = le('c10') + 0.10                             # dispatcher window start
power_off = ls('c09')                             # "Згасло світло."

# ================================================================== instruments
def soft(x, fi=1.5, fo_=2.0):
    n = x.shape[-1]; e = np.ones(n)
    a = min(n // 2, int(fi * SR)); b = min(n // 2, int(fo_ * SR))
    if a: e[:a] = np.sin(np.linspace(0, np.pi / 2, a)) ** 2
    if b: e[n - b:] = np.cos(np.linspace(0, np.pi / 2, b)) ** 2
    return x * e

def saw(f, t, det=(0.996, 1.0, 1.004)):
    y = 0
    for d in det:
        ph = np.cumsum(np.broadcast_to(f * d, t.shape)) / SR
        y = y + 2 * (ph % 1) - 1
    return y / len(det)

def braam(d=6.0, root=26, bright=1.0):
    """low brass cluster with a filter that opens and closes — the trailer 'BRAAAM'"""
    t = tt(d)
    y = sum(saw(mtof(m), t) * g for m, g in ((root, 1.0), (root + 12, 0.9), (root + 19, 0.6), (root + 24, 0.5)))
    y = np.tanh(y * 1.8)
    env = np.minimum(1, t / 0.35) ** 1.5 * np.exp(-np.maximum(0, t - 0.6) * 0.55)
    cf = 180 + 1700 * bright * np.minimum(1, t / 0.5) * np.exp(-np.maximum(0, t - 0.5) * 0.9)
    lo, hi = lp(y, 220), lp(y, 2400)
    mixk = np.clip((cf - 180) / 2200, 0, 1)
    y = lo * (1 - mixk) + hi * mixk
    sub = np.sin(2 * np.pi * mtof(root) * t) * np.minimum(1, t / 0.08) * np.exp(-t * 0.35)
    return (y * 0.8 + sub * 0.6) * env * soft(np.ones(len(t)), 0.0, 1.5)

def riser(d=3.0, seed=0):
    """reverse-swell noise + rising tone; reaches the hit smoothly (no click at the end)"""
    r = np.random.default_rng(seed); t = tt(d); n = len(t)
    nz = r.standard_normal(n); y = np.zeros(n); k = 8
    for j in range(k):                             # sweep a band upward
        a_, b_ = int(j * n / k), int((j + 1) * n / k)
        f = 300 * (12 ** ((j + 0.5) / k))
        y[a_:b_] = bp(nz, f * 0.7, min(f * 1.4, 20000))[a_:b_]
    y = lp(y, 9000)
    tone = np.sin(2 * np.pi * np.cumsum(110 * 2 ** (2 * t / d)) / SR) * 0.35
    env = (t / d) ** 2.6
    out = (y + tone) * env
    f = int(0.06 * SR); out[-f:] *= np.linspace(1, 0.3, f)
    return out

def tick(v=1.0):
    t = tt(0.08)
    y = hp(noise(len(t)), 2500) * np.exp(-t * 160) + 0.4 * np.sin(2 * np.pi * 1900 * t) * np.exp(-t * 90)
    return lp(y, 7000) * v

def heartbeat():
    t = tt(0.9)
    def thump(t0, g):
        tt_ = np.maximum(0, t - t0)
        return g * np.sin(2 * np.pi * (48 + 20 * np.exp(-tt_ * 30)) * tt_) * np.exp(-tt_ * 14) * (t >= t0)
    return lp(thump(0, 1.0) + thump(0.28, 0.7), 180)

def taiko(v=1.0, f=62):
    t = tt(2.0); ff = f * (1 + 0.6 * np.exp(-t * 25))
    y = np.sin(2 * np.pi * np.cumsum(ff) / SR) * np.exp(-t * 3.2) + 0.35 * lp(noise(len(t)), 900) * np.exp(-t * 22)
    return y * np.minimum(1, t / 0.002) * v

def choir(ms, d, a=2.0, r=2.5):
    t_ = tt(d); y = np.zeros_like(t_)
    for m in ms:
        f = mtof(m)
        for v in range(4):
            ph = np.cumsum(np.full(len(t_), f * (1 + (v - 1.5) * 0.004)) * (1 + 0.004 * np.sin(2 * np.pi * 5.3 * t_ + v))) / SR
            y += 2 * (ph % 1) - 1
    y = bp(y, 650, 950) * 1.0 + bp(y, 1050, 1300) * 0.6 + bp(y, 2600, 3000) * 0.25   # "ah" formants
    return lp(y, 3500) * env_adsr(len(t_), a, r) / (len(ms) * 4) ** 0.7

def tremolo(ms, d, rate=11.0, a=1.0, r=1.5):
    t = tt(d); return strings(ms, d, a=a, r=r, bright=2200, voices=6) * (0.65 + 0.35 * np.sin(2 * np.pi * rate * t))

# ================================================================== the ONE theme (D minor, 60 bpm, 8 bars)
BPM = 60.0; BEAT = 60 / BPM; BAR = 4 * BEAT
CH = {'Dm': (38, 50, 53, 57), 'Bb': (34, 46, 50, 53), 'Gm': (31, 43, 50, 55), 'A': (33, 45, 49, 52),
      'F': (29, 41, 48, 53), 'Asus': (33, 45, 50, 52)}
THEME = [('Dm', [(62, 1.5), (65, 0.5), (69, 2)]), ('Bb', [(67, 1.5), (65, 0.5), (62, 2)]),
         ('Gm', [(62, 1.5), (65, 0.5), (70, 1), (69, 1)]), ('Asus', [(69, 4)]),
         ('Dm', [(62, 1.5), (65, 0.5), (69, 2)]), ('F', [(72, 1.5), (70, 0.5), (69, 2)]),
         ('Bb', [(67, 2), (65, 1), (64, 1)]), ('A', [(61, 4)])]
FINALE = [('Dm', [(69, 4)]), ('Bb', [(70, 2), (69, 2)]), ('Dm', [(62, 8)])]
n_back = int(np.ceil(az / (8 * BAR))); g0 = az - n_back * 8 * BAR
bars = []; t = g0
while t < az - 1e-6:
    k = int(round((t - g0) / BAR)) % 8; bars.append((t, THEME[k][0], THEME[k][1], False)); t += BAR
for ch, mel in FINALE:
    bars.append((t, ch, mel, True)); t += BAR
bars = [b for b in bars if b[0] > -BAR]
print('grid start %.2f, %d bars, dur %.1f' % (g0, len(bars), DUR))

L = {k: Bus() for k in ('pmel', 'pbox', 'pad', 'cello', 'vln', 'trem', 'brass', 'choir', 'osti', 'taiko', 'tick', 'heart', 'sub')}
for i, (tb, ch, mel, fin) in enumerate(bars):
    c = CH[ch]; dbar = BAR * (2 if fin and mel[0][1] == 8 else 1)
    tm = tb
    for m, beats in mel:
        d = beats * BEAT
        L['pmel'].add(piano(m, d + 3.0, 0.5), tm, 1.0, pan=0.12)                      # solo piano (I, finale)
        L['pbox'].add(piano(m + 12, d + 3.5, 0.32), tm, 1.0, pan=-0.15)               # fragile high octave (IV)
        L['cello'].add(strings((m - 12,), d + 0.6, a=0.3, r=0.6, bright=1400, voices=6), tm - 0.05, 1.0, pan=-0.25)
        L['vln'].add(strings((m, m + 12), d + 0.6, a=0.25, r=0.6, bright=3000, voices=7), tm - 0.05, 1.0, pan=0.25)
        L['brass'].add(brass((m - 24, m - 12), d + 0.4, a=0.3, r=0.5), tm - 0.03, 1.0)
        tm += d
    L['pad'].add(strings(c[1:], dbar + 1.4, a=1.2, r=1.4, bright=1500, voices=5), tb - 0.3, 1.0)
    L['trem'].add(tremolo(c[1:], dbar + 1.0, a=0.8, r=1.0), tb - 0.2, 1.0)
    L['choir'].add(choir(c[1:], dbar + 1.2, a=1.4, r=1.4), tb - 0.2, 1.0)
    L['sub'].add(drone(mtof(c[0]), dbar + 2.0, 0.25) * 0.6, tb - 0.6, 1.0)
    if not fin:
        for q in range(8):                                                             # low string pulse (8ths)
            L['osti'].add(strings((c[0] + 12, c[0] + 24), BEAT / 2 * 0.8, a=0.01, r=0.08, bright=1200, voices=3), tb + q * BEAT / 2, 1.0 if q % 2 == 0 else 0.65)
        for q in range(4): L['tick'].add(tick(1.0 if q == 0 else 0.7), tb + q * BEAT, 1.0)
        L['heart'].add(heartbeat(), tb, 1.0); L['heart'].add(heartbeat(), tb + 2 * BEAT, 0.8)
        for q, v in ((0, 1.0), (1.5, 0.5), (2, 0.8), (3, 0.45), (3.5, 0.6)):          # epic drum pattern
            L['taiko'].add(taiko(v), tb + q * BEAT, 1.0)

# ------------------------------------------------------------------ arrangement: smooth gain curves (no hard cuts anywhere)
def R(pts):
    pts = sorted(pts, key=lambda q: q[0])
    return ramp([(min(0, pts[0][0]) - 1, pts[0][1])] + pts + [(max(DUR, pts[-1][0]) + 1, pts[-1][1])])
fo = cut + 3.0
A = {
 # I: solo piano with the theme; II/III: cellos and violins take it; IV: fragile high piano; V: everything
 'pmel':  R([(0, 0), (3, 0.85), (s2 - 4, 0.8), (s2 + 2, 0.15), (s3, 0.0), (az - 1, 0.0), (az, 0.6), (DUR, 0.6)]),
 'pbox':  R([(0, 0), (s4 - 1, 0), (s4 + 3, 0.75), (s5 - 2, 0.7), (s5 + 6, 0.25), (ls('e11'), 0.0)]),
 'pad':   R([(0, 0), (5, 0.25), (ls('a09') - 2, 0.3), (ls('a09'), 0.55), (s2, 0.6), (s3, 0.65), (RS, 0.5), (RS + 2, 0.15), (ls('c07') - 1, 0.15),
             (ls('c07') + 1, 0.6), (power_off, 0.45), (RD, 0.15), (cut, 0.2), (fo, 0.05), (s4 + 2, 0.25), (s5, 0.35), (ls('e11'), 0.7), (az, 0.9), (DUR - 2, 0.5)]),
 'cello': R([(0, 0), (ls('a09') - 3, 0), (ls('a09') + 1, 0.45), (s2, 0.55), (s3, 0.65), (RS, 0.5), (RS + 2, 0.0), (ls('c07') - 0.5, 0.0), (ls('c07') + 1.5, 0.55),
             (ls('c08'), 0.4), (power_off, 0.0), (ls('d10') - 2, 0.0), (ls('d10') + 2, 0.4), (s5, 0.45), (az, 0.8), (DUR, 0.5)]),
 'vln':   R([(0, 0), (s3 - 4, 0), (s3 + 6, 0.35), (le('c06') - 3, 0.75), (RS, 0.6), (RS + 2, 0.0), (ls('c07'), 0.0), (ls('c07') + 2, 0.35), (ls('c10'), 0.0),
             (ls('e07') - 2, 0.0), (ls('e07') + 6, 0.35), (ls('e11'), 0.55), (az - 2, 0.8), (az, 0.9), (DUR, 0.6)]),
 # a single high violin "thread" bridges the breath after "допомогу" into the winter
 'trem':  R([(0, 0), (s2 + 3, 0), (s2 + 9, 0.3), (s3, 0.35), (RS - 1, 0.45), (RS + 1.5, 0.7), (ls('c07'), 0.55), (ls('c07') + 3, 0.2), (RD, 0.25), (cut, 0.35),
             (fo + 2, 0.2), (s4 + 6, 0.0), (ls('e11') - 2, 0.0), (ls('e11') + 4, 0.35), (az - 1, 0.5), (az, 0.0)]),
 'brass': R([(0, 0), (le('c05'), 0), (le('c06') - 1, 0.45), (RS, 0.35), (RS + 2, 0.0), (az - 8, 0.0), (az, 0.5), (az + 2 * BAR, 0.35), (DUR, 0.0)]),
 'choir': R([(0, 0), (ls('b10') - 2, 0), (le('b11'), 0.35), (s3, 0.0), (ls('e07') - 2, 0.0), (ls('e07') + 4, 0.3), (az, 0.65), (DUR - 2, 0.45)]),
 'osti':  R([(0, 0), (s2 + 4, 0), (ls('b06'), 0.25), (le('b11'), 0.35), (s3, 0.45), (le('c06') - 2, 0.75), (RS, 0.5), (RS + 2, 0.1), (ls('c07'), 0.1), (ls('c07') + 2, 0.4),
             (ls('c08'), 0.3), (ls('c10'), 0.0), (ls('e11') - 3, 0.0), (ls('e11') + 2, 0.45), (le('e15') - 1, 0.7), (le('e15') + 0.6, 0.0)]),
 'taiko': R([(0, 0), (ls('c03'), 0), (ls('c05'), 0.35), (le('c06') - 0.5, 0.75), (RS + 0.5, 0.25), (RS + 13, 0.25), (ls('c07') + 1, 0.3), (ls('c08'), 0.15), (power_off, 0.0),
             (ls('e11'), 0.0), (ls('e13'), 0.45), (le('e15') - 0.5, 0.85), (le('e15') + 0.5, 0.0)]),
 'tick':  R([(0, 0), (s2 - 1, 0), (s2 + 3, 0.35), (ls('b06'), 0.45), (le('b11'), 0.35), (s3, 0.0), (s5, 0.0), (s5 + 4, 0.3), (ls('e11'), 0.4), (le('e15'), 0.0)]),
 'heart': R([(0, 0), (ls('b09') - 1, 0), (ls('b09') + 2, 0.5), (le('b11') + 1, 0.4), (s3, 0.0), (RS, 0.0), (RS + 1, 0.55), (RS + 13, 0.45), (ls('c07') + 1, 0.0),
             (RD, 0.0), (RD + 1, 0.45), (cut + 1, 0.3), (fo + 1, 0.0)]),
 'sub':   R([(0, 0), (2, 0.35), (s2, 0.6), (cut, 0.7), (fo + 3, 0.25), (s4 + 6, 0.3), (s5, 0.4), (az, 0.7), (DUR, 0.0)]),
}
MIXG = {'pmel': 1.0, 'pbox': 0.75, 'pad': 0.55, 'cello': 0.5, 'vln': 0.35, 'trem': 0.3, 'brass': 0.32, 'choir': 0.5,
        'osti': 0.28, 'taiko': 0.55, 'tick': 0.16, 'heart': 0.7, 'sub': 0.6}
music = Bus()
for k, b in L.items():
    music.b += b.b * A[k] * MIXG[k]
music.b = reverb(music.b, 4.5, 0.42, 2, 6000)
# ---- trailer hits: each BRAAAM is prepared by a riser, so nothing jumps in
hits = Bus()
for th, g, rd, root in ((s2 - 0.05, 0.55, 3.0, 26), (ls('b08') + 1.5, 0.45, 2.5, 25), (le('b11') + 0.3, 0.5, 2.5, 26),
                        (le('c06') + 0.05, 0.5, 2.5, 26), (az - 0.03, 0.85, 3.6, 26)):
    hits.add(riser(rd, int(th)), th - rd, 0.16 * g / 0.55)
    hits.add(braam(7.0, root), th, g)
    hits.add(sub_hit(6, 55, 28), th, 0.45 * g)
    hits.add(taiko(1.0, 55), th, 0.5 * g)
music.b += reverb(hits.b, 5.0, 0.45, 5, 3500)

# ================================================================== sound design (all with long fades)
sfx = Bus(); rvo = Bus()            # rvo = radio voices (part of the SFX stem, levelled separately)
def echoes(x, taps=((0.21, 0.45, 2500), (0.55, 0.3, 1800), (1.1, 0.18, 1200))):
    if x.ndim == 1: x = np.stack([x, x])
    y = x.copy()
    for k, (d, g, f) in enumerate(taps):
        i = int(d * SR); e = lp(x, f) * g
        y[k % 2, i:] += e[k % 2, :-i]; y[(k + 1) % 2, i + 240:] += 0.6 * e[(k + 1) % 2, :-i - 240]
    return y
def gunshot(dist=0.3, seed=0):
    r = np.random.default_rng(seed); t = tt(1.0)
    crack = hp(r.standard_normal(len(t)), 2500) * np.exp(-t * 900)
    blast = lp(r.standard_normal(len(t)), 1800) * np.exp(-t * 45)
    boom = np.sin(2 * np.pi * np.cumsum(55 * (1 + 0.6 * np.exp(-t * 30))) / SR) * np.exp(-t * 16)
    y = crack * 1.3 * (1 - dist) + blast * 0.9 + boom * 0.9
    y = lp(y, 900 + 7000 * (1 - dist)) * np.minimum(1, t / 0.0004)
    return y
def burst(n, dist, seed, rate=0.095):
    r = np.random.default_rng(seed); out = np.zeros(int((n * rate + 1.2) * SR)); t = 0.0
    for k in range(n):
        g = gunshot(dist, seed * 31 + k) * (0.8 + 0.3 * r.random())
        i = int(t * SR); out[i:i + len(g)] += g[:len(out) - i]; t += rate * (0.9 + 0.2 * r.random())
    return out
def world(x, dist):          # outdoor: slap echoes between buildings + long city tail
    return reverb(echoes(x), 3.0, 0.35 + 0.4 * dist, 11, 2600)
def radio_fx(x, drive=5.0, seed=0, lo=320, hi=3000):
    y = bp(x, lo, hi, 3); y = np.tanh(y * drive) / np.tanh(drive)
    y = y + 0.04 * bp(np.random.default_rng(seed).standard_normal(len(y)), 1500, 6000)
    return y
def hiss(d, seed=0, g=1.0):
    r = np.random.default_rng(seed); n = int(d * SR)
    y = bp(r.standard_normal(n), 1200, 6500) * (0.8 + 0.2 * np.sin(2 * np.pi * 0.7 * tt(d)))
    cr = (r.random(n) > 0.9993) * r.standard_normal(n) * 6                     # crackles
    return (y + bp(cr, 800, 5000)) * g
def squelch(seed=0):         # soft squelch tail (no click: 15 ms fades)
    return soft(hiss(0.22, seed, 1.6), 0.015, 0.12)
def load(name):
    raw = subprocess.run(['ffmpeg', '-v', 'error', '-i', f"{W}/tts25/{name}.wav", '-af', 'aresample=48000', '-ac', '1', '-f', 'f64le', '-'],
                         capture_output=True, check=True).stdout
    x = np.frombuffer(raw, np.float64).copy(); return x / np.max(np.abs(x))

def airraid(d, wind_down_at=None, seed=0):
    """mechanical air-raid siren: rotor spin-up, slow 'breathing' as the horn turns, and wind-down when power is cut"""
    t = tt(d); spin = 1 - np.exp(-t / 2.2)
    if wind_down_at is not None:
        td = np.maximum(0, t - wind_down_at); spin = spin * np.exp(-td / 3.5)
    f = 470 * spin + 6 * np.sin(2 * np.pi * 0.31 * t + seed)
    ph = np.cumsum(f) / SR; y = 0
    for h, g in ((1, 1.0), (2, 0.55), (3, 0.35), (4, 0.2), (5, 0.12), (6, 0.08)):
        y = y + g * np.sin(2 * np.pi * h * ph)
    turn = 0.55 + 0.45 * np.sin(2 * np.pi * 0.075 * t + seed) ** 2           # horn rotating towards / away
    y = (lp(y, 900) * (1 - turn) + lp(y, 2600) * turn) * turn
    y = y * np.clip(spin * 1.6, 0, 1)
    return lp(hp(y, 150), 2400)
def wail(d, seed=0, f0=650, f1=1350, per=4.2):
    t = tt(d); f = f0 + (f1 - f0) * (0.5 - 0.5 * np.cos(2 * np.pi * t / per + seed)) * (1 + 0.01 * np.sin(2 * np.pi * 0.05 * t))
    ph = np.cumsum(f) / SR; y = np.sin(2 * np.pi * ph) + 0.35 * np.sin(4 * np.pi * ph) + 0.15 * np.sin(6 * np.pi * ph)
    return lp(y, 1600)
def growl(d=1.4, seed=0):    # distant infected scream, rough and low
    r = np.random.default_rng(seed); t = tt(d)
    f = 160 * (1 + 0.35 * np.sin(np.pi * t / d)) * (1 + 0.04 * r.standard_normal(len(t)).cumsum() / np.sqrt(len(t)))
    src = signal.sawtooth(2 * np.pi * np.cumsum(f) / SR) * (1 + 0.5 * lp(r.standard_normal(len(t)), 40))
    y = bp(src, 500, 900) + 0.7 * bp(src, 1100, 1700) + 0.4 * bp(r.standard_normal(len(t)), 1500, 3500)
    return y * np.sin(np.pi * t / d) ** 1.2

SAMPLE = os.environ.get('SAMPLE') == '1'
# ---- I. city life -> morning news through a wall
sfx.add(soft(city(s2 + 4), 3, 6), 0.0, 0.10)
sfx.add(soft(reverb(as_tv_far(RL[0]), 1.8, 0.5, 3), 0.3, 0.6), ls('a03') + 1.0, 0.05, pan=-0.4)
sfx.add(soft(reverb(as_tv_far(RL[1]), 1.8, 0.5, 4), 0.3, 0.6), ls('a06') - 0.5, 0.045, pan=-0.4)
# ---- II. lab: ventilation, distant alarm, radio chatter, first ambulances
lab = lp(noise(int((s3 - s2 + 6) * SR)), 220) * 1.2 + bp(noise(int((s3 - s2 + 6) * SR)), 900, 1400) * 0.08
sfx.add(soft(lab, 5, 5), s2 - 2, 0.08)
sfx.add(soft(reverb(alarm(14.0), 2.5, 0.7, 5, 3000), 4, 5), le('b03') - 1, 0.026, pan=0.35)
for k, (li, t0) in enumerate(((2, le('b03') + 3.0), (3, ls('b05') + 0.5), (4, ls('b07')))):
    sfx.add(soft(reverb(radio_fx(RL[li], 4, k), 1.2, 0.3, 4), 0.3, 0.4), t0, 0.05, pan=-0.3 + 0.3 * k)
amb = world(wail(s3 - ls('b06') + 6, 0.3), 0.9)
sfx.add(soft(lp(amb, 1500), 6, 4), ls('b06'), 0.035, pan=-0.5)
# ---- III. the fall: air-raid siren (winds down at "Згасло світло"), ambulances, crowd, the radio scene
sir_d = power_off - ls('c01') + 14
ar = world(airraid(sir_d, wind_down_at=power_off - ls('c01') + 0.3), 0.8)
sfx.add(soft(ar, 4, 3), ls('c01') - 1.0, 0.05, pan=-0.2)
ar2 = world(airraid(sir_d - 3, wind_down_at=power_off - ls('c01') - 2.7, seed=1.9), 1.0)
sfx.add(soft(lp(ar2, 1300), 5, 3), ls('c01') + 2.0, 0.03, pan=0.6)
sfx.add(soft(world(wail(RS - ls('c02') + 4, 1.1, 700, 1450, 3.6), 0.9), 4, 3), ls('c02'), 0.025, pan=0.5)
crowd = bp(noise(int((RS - s3 + 6) * SR)), 300, 1200) * (0.7 + 0.3 * np.sin(2 * np.pi * 0.11 * tt(RS - s3 + 6)))
sfx.add(soft(reverb(crowd, 2.5, 0.7, 12, 2000), 5, 4), s3, 0.05)
for k, (li, t0) in enumerate(((5, ls('c05') - 0.3), (6, ls('c05') + 3.0))):        # "зберігайте спокій" broadcasts, far
    sfx.add(soft(reverb(as_tv_far(RL[li]), 1.8, 0.5, 6 + k), 0.3, 0.6), t0, 0.04, pan=0.3)
# distant gunfire starts before the radio scene, so the scene grows out of it
for k, (t0, n, dist, pan) in enumerate(((ls('c06') + 0.5, 3, 0.95, 0.6), (le('c06') - 0.8, 5, 0.9, -0.5))):
    sfx.add(world(burst(n, dist, 100 + k), dist), t0, 0.06, pan=pan)
# RADIO SCENE: "База! ... Заражені прорвали периметр! ... Відходимо!"  (+ gunfire through the radio and out in the city)
sc = load('r_scream'); sc_t = RS + 0.9
bed = soft(hiss(len(sc) / SR + 2.6, 3, 1.0), 0.7, 1.2)
rvo.add(bed * 0.05, RS + 0.2, 1.0)
rvo.add(squelch(1) * 0.06, sc_t - 0.2, 1.0)
radio_in = np.zeros(len(sc) + int(1.5 * SR)); radio_in[:len(sc)] += sc
for k, (tt0, n, g) in enumerate(((1.65, 4, 0.9), (3.0, 2, 0.7), (5.4, 6, 1.0), (7.0, 3, 0.8), (8.9, 9, 1.0), (10.5, 4, 0.9), (12.1, 7, 0.9))):
    b_ = burst(n, 0.15, 200 + k) * g * 0.9; i = int(tt0 * SR); m = min(len(b_), len(radio_in) - i); radio_in[i:i + m] += b_[:m]
for k, tt0 in enumerate((4.4, 8.6, 11.5)):
    gr = growl(1.3, 300 + k) * 0.35; i = int(tt0 * SR); radio_in[i:i + len(gr)] += gr[:len(radio_in) - i]
rv = radio_fx(radio_in, 6.0, 7)
rvo.add(soft(rv, 0.03, 0.5), sc_t, 1.0, pan=0.05)
rvo.add(squelch(2) * 0.06, sc_t + len(rv) / SR - 0.4, 1.0)
for k, (tt0, n, dist, pan) in enumerate(((2.4, 5, 0.85, -0.6), (6.1, 7, 0.8, 0.5), (9.4, 4, 0.9, -0.3), (12.6, 6, 0.85, 0.65))):
    sfx.add(world(burst(n, dist, 400 + k), dist), sc_t + tt0, 0.07, pan=pan)
for k, (tt0, pan) in enumerate(((5.0, 0.7), (10.0, -0.7))):
    sfx.add(reverb(lp(growl(1.6, 500 + k), 1600), 3.0, 0.8, 13 + k, 1800), sc_t + tt0, 0.02, pan=pan)
# "замовкли телефони": a phone keeps ringing in an empty flat and fades away
sfx.add(soft(reverb(ring(9.0), 1.5, 0.5, 21), 0.5, 4.0), ls('c08') - 1.5, 0.02, pan=-0.35)
# "зникли сигнали радіостанцій": a receiver drifting through dead stations
tun = hiss(RD - ls('c10') + 2, 31, 1.0) * (0.5 + 0.5 * np.sin(2 * np.pi * 0.6 * tt(RD - ls('c10') + 2)) ** 2)
sfx.add(soft(tun, 1.5, 1.5), ls('c10') - 0.5, 0.02)
# DISPATCHER: "Сьомий, доповідай ... ти мене чуєш? ... відповідай." — nobody answers
dp = load('r_disp'); dp_t = RD + 0.5
rvo.add(soft(hiss(len(dp) / SR + 3.5, 41, 1.0), 0.6, 2.5) * 0.045, RD, 1.0)
for (a, b) in ((0.0, 1.95), (2.25, 4.35), (4.55, 6.3)):
    seg = soft(radio_fx(dp[int(a * SR):int(b * SR)], 3.0, 9, 280, 3400), 0.02, 0.06)
    rvo.add(seg, dp_t + a, 0.95)
    rvo.add(squelch(int(a * 10)) * 0.05, dp_t + b - 0.05, 1.0)
# ---- IV–V. winter wind (continuous, crossfaded in during the breath after the fall)
sfx.add(soft(wind(DUR - cut + 3, 4), 5, 6), cut - 1.0, 0.09)
sfx.add(soft(wind(DUR - s4, 5, 900, 3200), 6, 6), s4, 0.025, pan=0.4)
sfx.add(soft(world(airraid(30, wind_down_at=8, seed=3.3), 1.0), 8, 10), s4 + 14, 0.012, pan=0.7)   # a lonely siren far away in the winter
sfx.b *= ramp([(0, 0), (2.0, 1), (az - 6, 1), (az + 4, 0.45), (DUR, 0.2)])
music.b *= ramp([(0, 0), (1.0, 1), (DUR - 3, 1), (DUR, 0)])

# ================================================================== voice + ducking + balance
_, v = wavfile.read(f"{EPD}/voice.wav"); v = v.astype(np.float64)
vv = np.zeros(N); n_ = min(N, len(v)); vv[:n_] = v[:n_]
voice = np.stack([vv, vv])
def db(x): return 10 * np.log10(np.mean(x ** 2) + 1e-12)
venv = np.convolve(np.abs(vv), np.ones(int(0.4 * SR)) / int(0.4 * SR), 'same')
act = venv > np.percentile(venv[venv > 1e-4], 40)
# radio voices: about 3 dB under the narrator
ract = np.abs(rvo.b.mean(0)) > 0
renv = np.convolve(np.abs(rvo.b.mean(0)), np.ones(int(0.4 * SR)) / int(0.4 * SR), 'same')
ra = renv > np.percentile(renv[renv > 1e-5], 55)
rvo.b *= 10 ** ((db(vv[act]) - 3.0 - db(rvo.b.mean(0)[ra])) / 20)
# ducking: under the narrator and the radio voices, slow and musical
sp = venv / np.percentile(venv[venv > 1e-4], 60) + renv / np.percentile(renv[renv > 1e-5], 60) * 0.8
duck = np.convolve(np.clip(sp, 0, 1), np.ones(int(0.5 * SR)) / int(0.5 * SR), 'same')
MG = float(os.environ.get('MG', '1.0')); SG = float(os.environ.get('SG', '1.0'))
gm = 10 ** ((db(vv[act]) - 13.5 - db(music.b.mean(0)[act])) / 20) * MG
music.b *= gm * (1 - 0.42 * duck)
gs = 10 ** ((db(vv[act]) - 20 - db(sfx.b.mean(0)[act])) / 20) * SG
sfx.b *= gs * (1 - 0.35 * duck)
sfx.b += rvo.b
# gentle bus limiter on music+sfx so hits never jump out (10 ms attack, 400 ms release)
bed = music.b + sfx.b
pk = np.max(np.abs(bed), 0); thr = 10 ** (-6 / 20) * np.max(np.abs(voice))
gr = np.minimum(1, thr / np.maximum(pk, 1e-9))
def smooth(x, tc):
    a = np.exp(-1 / (tc * SR)); return signal.lfilter([1 - a], [1, -a], x, zi=[x[0] * a])[0]
gr = np.minimum(gr, smooth(gr[::-1], 0.4)[::-1])          # look-ahead release
gr = np.minimum(gr, smooth(gr, 0.01))
print('limiter: %.1f%% of time below -1 dB, min %.1f dB' % (100 * np.mean(gr < 0.89), 20 * np.log10(gr.min())))
music.b *= gr; sfx.b *= gr
mix = voice + music.b + sfx.b
pk = np.max(np.abs(mix)); g = 0.85 / pk
for name, x in (('voice_st', voice * g), ('music', music.b * g), ('sfx', sfx.b * g), ('mix', mix * g)):
    wavfile.write(f"{EPD}/{name}.wav", SR, x.T.astype(np.float32))
print('peak pre', round(pk, 3), 'gain', round(g, 3), 'music gain', round(gm, 3), 'sfx gain', round(gs, 3), 'limiter min %.2f' % gr.min())
