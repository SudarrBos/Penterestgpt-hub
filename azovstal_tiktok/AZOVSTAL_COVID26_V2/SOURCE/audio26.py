"""AZOVSTAL — COVID-26: ОСТАННЯ ЗИМА (V3). One continuous theme for the whole trailer, smooth SFX.
Reuses the synthesis helpers of audio25 (everything before its '# ---- build' marker).
Outputs (ep11/): voice_st.wav, music.wav, sfx.wav, mix.wav"""
import os, sys, json
import numpy as np
W = "/tmp/claude-0/s/971302904775/scratchpad"
EPD = os.environ.get('EPD', f"{W}/ep11")
src = open(f"{W}/src/audio25.py").read().split("# ------------------------------------------------------------------ build")[0]
src = src.replace('EV = json.load(open(f"{W}/ep10/timeline.json"))', f'EV = json.load(open("{EPD}/timeline.json"))')
G = {}; exec(compile(src, 'audio25_lib', 'exec'), G)
globals().update({k: v for k, v in G.items() if not k.startswith('__')})
E = EV
s1, s2, s3, s4, s5 = E['s1_start'], E['s2_start'], E['s3_start'], E['s4_start'], E['s5_start']
az = E['azovstal']; cut = E['s3_end'] + 0.1

# ------------------------------------------------------------------ the theme (D minor, 62 bpm, 8 bars)
BPM = 62.0; BEAT = 60 / BPM; BAR = 4 * BEAT
CH = {'Dm': (38, 50, 53, 57), 'Bb': (34, 46, 50, 53), 'F': (41, 48, 53, 57), 'C': (36, 48, 52, 55), 'Gm': (43, 50, 55, 58),
      'A': (33, 45, 49, 52), 'D': (38, 50, 54, 57), 'Bbm': (34, 46, 49, 53)}
THEME = [('Dm', [(69, 2), (74, 1), (77, 1)]), ('Bb', [(76, 3), (74, 1)]), ('F', [(72, 2), (69, 2)]), ('C', [(67, 4)]),
         ('Dm', [(69, 2), (74, 1), (77, 1)]), ('Bb', [(79, 2), (77, 1), (76, 1)]), ('Gm', [(74, 2), (70, 2)]), ('A', [(73, 4)])]
FINALE = [('D', [(74, 2), (78, 2)]), ('Bb', [(77, 2), (74, 2)]), ('D', [(78, 4)]), ('D', [(74, 4)])]
# anchor the grid so a theme downbeat (bar 1) lands exactly on "Азовсталь"
n_back = int(np.ceil(az / (8 * BAR)))
g0 = az - n_back * 8 * BAR
bars = []          # (t, chord, melody)
t = g0
while t < az - 1e-6:
    k = int(round((t - g0) / BAR)) % 8
    bars.append((t, THEME[k][0], THEME[k][1])); t += BAR
for ch, mel in FINALE:
    bars.append((t, ch, mel)); t += BAR
bars = [b for b in bars if b[0] > -BAR]
END_MUSIC = bars[-1][0] + BAR
print('grid start %.2f, %d bars, music ends %.1f / dur %.1f' % (g0, len(bars), END_MUSIC, DUR))


def layer(): return Bus()
L = {k: layer() for k in ('pmel', 'parp', 'pad', 'cello', 'vln', 'brass', 'choir', 'osti', 'timp', 'sub')}

def choir(ms, d, a=2.0, r=2.5):
    t_ = tt(d); y = np.zeros_like(t_)
    for m in ms:
        f = mtof(m)
        for v in range(4):
            ph = np.cumsum(np.full(len(t_), f * (1 + (v - 1.5) * 0.004)) * (1 + 0.004 * np.sin(2 * np.pi * 5.3 * t_ + v))) / SR
            y += 2 * (ph % 1) - 1
    y = bp(y, 650, 950) * 1.0 + bp(y, 1050, 1300) * 0.6 + bp(y, 2600, 3000) * 0.25
    return lp(y, 3500) * env_adsr(len(t_), a, r) / (len(ms) * 4) ** 0.7

for i, (tb, ch, mel) in enumerate(bars):
    c = CH[ch]
    # piano: melody + soft broken chord
    tm = tb
    for m, beats in mel:
        L['pmel'].add(piano(m, beats * BEAT + 2.5, 0.45), tm, 1.0, pan=0.1); tm += beats * BEAT
    for j, m in enumerate((c[0] + 12, c[1] + 12, c[2] + 12, c[3] + 12, c[2] + 12, c[1] + 12)):
        L['parp'].add(piano(m, 2.5, 0.25), tb + j * BEAT * 2 / 3, 1.0, pan=-0.2)
    # sustained strings pad (overlapping for legato)
    L['pad'].add(strings(c[1:], BAR + 1.2, a=1.0, r=1.2, bright=1700, voices=5), tb - 0.3, 1.0)
    # melody doubled: cellos (octave down) and violins (octave up), legato with overlap
    tm = tb
    for m, beats in mel:
        d = beats * BEAT
        L['cello'].add(strings((m - 12,), d + 0.5, a=0.25, r=0.5, bright=1500, voices=6), tm - 0.05, 1.0, pan=-0.25)
        L['vln'].add(strings((m, m + 12), d + 0.5, a=0.2, r=0.5, bright=3200, voices=7), tm - 0.05, 1.0, pan=0.25)
        L['brass'].add(brass((m - 12, m), d + 0.3, a=0.25, r=0.4), tm - 0.03, 1.0)
        tm += d
    L['choir'].add(choir(c[1:], BAR + 1.0, a=1.2, r=1.2), tb - 0.2, 1.0)
    # pulse: low strings 8ths on the root
    for q in range(8):
        L['osti'].add(strings((c[0] + 12, c[0] + 24), BEAT / 2 * 0.85, a=0.01, r=0.08, bright=1300, voices=3), tb + q * BEAT / 2, 1.0 if q % 2 == 0 else 0.7)
    L['timp'].add(timpani(c[0] + 12 if c[0] + 12 < 46 else c[0], 3.0, 1.0), tb, 1.0)
    if i % 2 == 0: L['timp'].add(timpani(c[0] + 12 if c[0] + 12 < 46 else c[0], 2.0, 0.6), tb + 2 * BEAT, 1.0)
    L['sub'].add(drone(mtof(c[0]) , BAR + 2.0, 0.2) * 0.6, tb - 0.5, 1.0)

# ------------------------------------------------------------------ arrangement: smooth gain curves per layer (no hard cuts)
fo = cut + 2.8            # after "допомогу": everything breathes out over ~2.8 s
def R(pts):
    pts = sorted(pts, key=lambda q: q[0])
    return ramp([(min(0, pts[0][0]) - 1, pts[0][1])] + pts + [(max(DUR, pts[-1][0]) + 1, pts[-1][1])])
A = {
 'pmel':  R([(0, 0.0), (1.5, 0.9), (E['s1_survived'], 0.9), (s2 - 2, 0.6), (s2 + 4, 0.25), (s3, 0.15), (cut, 0.15), (fo, 0.0), (s4 - 1, 0.0), (s4 + 1.5, 1.0), (s5, 0.9), (az - 4, 0.6), (az, 0.5), (END_MUSIC - 4, 0.8)]),
 'parp':  R([(0, 0.0), (6, 0.0), (14, 0.5), (s2, 0.4), (s2 + 4, 0.0), (s4 + 4, 0.0), (s4 + 10, 0.45), (s5 + 4, 0.35), (az - 6, 0.0)]),
 'pad':   R([(0, 0.0), (4, 0.25), (E['s1_survived'] - 4, 0.45), (s2, 0.55), (s3, 0.7), (cut, 0.8), (fo, 0.0), (s4 + 2, 0.0), (s4 + 8, 0.3), (s5, 0.4), (az, 0.9), (END_MUSIC - 1, 0.5)]),
 'cello': R([(0, 0.0), (E['s1_survived'] - 6, 0.0), (E['s1_survived'] + 2, 0.55), (s2, 0.6), (s3, 0.7), (cut, 0.8), (fo, 0.0), (s5 + 4, 0.0), (E['hope'], 0.55), (az, 0.8), (END_MUSIC, 0.5)]),
 'vln':   R([(0, 0.0), (s3 - 6, 0.0), (s3 + 4, 0.35), (cut - 3, 0.75), (cut, 0.8), (fo, 0.0), (E['hope'] - 2, 0.0), (E['hope'] + 6, 0.35), (az - 2, 0.7), (az, 0.85), (END_MUSIC, 0.6)]),
 'brass': R([(0, 0.0), (E['resist'] - 3, 0.0), (E['resist'] + 2, 0.35), (cut, 0.5), (fo, 0.0), (az - 8, 0.0), (az, 0.45), (az + 3 * BAR, 0.35), (END_MUSIC, 0.0)]),
 'choir': R([(0, 0.0), (E['past'] - 2, 0.0), (E['past'] + 6, 0.3), (az, 0.6), (END_MUSIC - 2, 0.4)]),
 'osti':  R([(0, 0.0), (s2 - 1, 0.0), (E['nexus'], 0.25), (s3, 0.45), (cut - 2, 0.75), (cut, 0.75), (fo, 0.0), (E['past'], 0.0), (az - 4, 0.45), (az, 0.0)]),
 'timp':  R([(0, 0.0), (E['covid26'] - 1, 0.0), (E['covid26'] + 1, 0.35), (s3, 0.4), (cut, 0.8), (fo, 0.0), (E['past'], 0.0), (az - 3, 0.55), (az + 1, 0.7), (az + 2 * BAR, 0.2), (END_MUSIC, 0.0)]),
 'sub':   R([(0, 0.0), (s2 - 3, 0.0), (s2 + 3, 0.6), (cut, 0.8), (fo, 0.0), (s4 + 3, 0.0), (s4 + 8, 0.35), (s5, 0.3), (az, 0.6), (END_MUSIC, 0.0)]),
}
MIXG = {'pmel': 1.0, 'parp': 0.8, 'pad': 0.55, 'cello': 0.45, 'vln': 0.35, 'brass': 0.30, 'choir': 0.5, 'osti': 0.25, 'timp': 0.35, 'sub': 0.6}
music = Bus()
for k, b in L.items():
    music.b += b.b * A[k] * MIXG[k]
music.b = reverb(music.b, 3.8, 0.38, 2, 6500)
# boom on "Азовсталь" (merged into the score)
hit = Bus(); hit.add(sub_hit(6, 55, 28), az - 0.05, 0.6); hit.add(timpani(38, 4, 1), az - 0.05, 0.4)
music.b += reverb(hit.b, 3.5, 0.3, 5, 3000)

# ------------------------------------------------------------------ sound design: everything with long fades
sfx = Bus()
def soft(x, fi=1.5, fo_=2.0):
    n = x.shape[-1]; e = np.ones(n)
    a = min(n // 2, int(fi * SR)); b = min(n // 2, int(fo_ * SR))
    e[:a] = np.sin(np.linspace(0, np.pi / 2, a)) ** 2; e[n - b:] = np.cos(np.linspace(0, np.pi / 2, b)) ** 2
    return x * e
def radio_soft(x, seed=0):
    y = bp(x, 350, 2800, 3); y = np.tanh(y * 4) / 3
    bed = bp(np.random.default_rng(seed).standard_normal(len(y) + int(1.6 * SR)), 1500, 6000) * 0.05
    out = bed.copy(); i = int(0.8 * SR); out[i:i + len(y)] += y
    return soft(out, 0.6, 0.6)
SAMPLE = os.environ.get('SAMPLE') == '1'
# I. city -> morning news through a wall
if not SAMPLE:
  sfx.add(soft(city(s2 + 6), 3, 6), 0.0, 0.10)
  sfx.add(soft(reverb(as_tv_far(RL[0]), 1.8, 0.5, 3), 0.3, 0.6), 22.0, 0.05, pan=-0.4)
  sfx.add(soft(reverb(as_tv_far(RL[1]), 1.8, 0.5, 4), 0.3, 0.6), 26.0, 0.045, pan=-0.4)
  # II. lab: ventilation rumble, distant alarm swelling in and out, radio chatter
  lab = lp(noise(int((s3 - s2 + 6) * SR)), 220) * 1.2 + bp(noise(int((s3 - s2 + 6) * SR)), 900, 1400) * 0.08
  sfx.add(soft(lab, 5, 5), s2 - 2, 0.08)
  sfx.add(soft(reverb(alarm(16.0), 2.5, 0.7, 5, 3000), 4, 5), E['incident_end'] - 1.5, 0.030, pan=0.35)
  for k, (li, t0) in enumerate(((2, E['incident_end'] + 4.0), (3, E['incident_end'] + 9.5), (4, E['virus'] - 2.6))):
      sfx.add(radio_soft(RL[li], k), t0, 0.06, pan=-0.3 + 0.3 * k)
# III. fall: distant sirens + crowd murmur + emergency broadcast; breathes out after "допомогу"
crowd = bp(noise(int((cut - s3 + 4) * SR)), 300, 1200) * (0.7 + 0.3 * np.sin(2 * np.pi * 0.11 * tt(cut - s3 + 4)))
sfx.add(soft(reverb(crowd, 2.5, 0.7, 12, 2000), 4, 3), s3 - 1, 0.05)
sfx.add(soft(reverb(siren(cut - s3 + 2, seed=0), 3.0, 0.7, 6, 2600), 5, 3), s3 + 1.0, 0.030, pan=-0.5)
sfx.add(soft(reverb(siren(cut - E['hospitals'] + 2, 700, 1400, 0.3, seed=1.7), 3.0, 0.7, 7, 2600), 5, 3), E['hospitals'], 0.025, pan=0.55)
sfx.add(soft(reverb(lp(scream(1.8, 480, 3), 1400), 3.5, 0.9, 9, 1800), 0.5, 1.0), E['hospitals'] + 3.5, 0.012, pan=-0.6)
for k, (li, t0) in enumerate(((5, E['tv'] - 2.6), (6, E['tv'] + 4.0), (7, E['resist'] - 2.2))):
    sfx.add(radio_soft(RL[li], 20 + k), t0, 0.055, pan=0.25)
stat = bp(noise(int((cut - E['tv'] - 6) * SR)), 1500, 6500) * np.linspace(0, 1, int((cut - E['tv'] - 6) * SR)) ** 2
sfx.add(soft(stat, 3, 2.5), E['tv'] + 8.5, 0.025)
# IV–V. winter wind (continuous, crossfaded in during the breath after the fall)
sfx.add(soft(wind(DUR - cut + 2, 4), 4, 6), cut - 0.5, 0.09)
sfx.add(soft(wind(DUR - s4, 5, 900, 3200), 6, 6), s4, 0.025, pan=0.4)
sfx.b *= ramp([(0, 0), (2.0, 1), (az - 6, 1), (az + 4, 0.45), (DUR, 0.2)])
music.b *= ramp([(0, 0), (1.0, 1), (DUR - 3, 1), (DUR, 0)])

# ------------------------------------------------------------------ voice + gentle ducking + balance
from scipy.io import wavfile
_, v = wavfile.read(f"{EPD}/voice.wav"); v = v.astype(np.float64)
vv = np.zeros(N); n_ = min(N, len(v)); vv[:n_] = v[:n_]
voice = np.stack([vv, vv])
venv = np.convolve(np.abs(vv), np.ones(int(0.4 * SR)) / int(0.4 * SR), 'same')
duck = np.clip(venv / np.percentile(venv[venv > 1e-4], 60), 0, 1)
duck = np.convolve(duck, np.ones(int(0.5 * SR)) / int(0.5 * SR), 'same')       # slow, musical ducking
MG = float(os.environ.get('MG', '1.0')); SG = float(os.environ.get('SG', '1.0'))
# level the score so that under speech it sits ~13-16 dB below the voice, rising freely in the gaps
def lvl(x, win=6.0):
    m = x.mean(0); k = int(win * SR); return 10 * np.log10(np.convolve(m ** 2, np.ones(k) / k, 'same') + 1e-12)
vl = lvl(voice); ml = lvl(music.b)
target = np.where(vl > -60, vl - 14.0, -200)
music.b *= 1.0  # keep internal dynamics; global gain set below from speech-weighted stats
act = venv > np.percentile(venv[venv > 1e-4], 40)
def db(x): return 10 * np.log10(np.mean(x ** 2) + 1e-12)
gm = 10 ** ((db(vv[act]) - 13.5 - db(music.b.mean(0)[act])) / 20) * MG
music.b *= gm * (1 - 0.40 * duck)
gs = 10 ** ((db(vv[act]) - 20 - db(sfx.b.mean(0)[act])) / 20) * SG
sfx.b *= gs * (1 - 0.35 * duck)
mix = voice + music.b + sfx.b
pk = np.max(np.abs(mix)); g = 0.85 / pk
for name, x in (('voice_st', voice * g), ('music', music.b * g), ('sfx', sfx.b * g), ('mix', mix * g)):
    wavfile.write(f"{EPD}/{name}.wav", SR, x.T.astype(np.float32))
print('peak pre', round(pk, 3), 'gain', round(g, 3), 'music gain', round(gm, 3), 'sfx gain', round(gs, 3))
