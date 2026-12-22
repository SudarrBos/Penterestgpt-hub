"""COVID-26 V2 — assemble the narrator track (Speko / ElevenLabs v3, voice Mykola) with shaped pauses.
Writes ep10/voice.wav (48 kHz float) and ep10/timeline.json (section starts + event times)."""
import numpy as np, json, sys
from scipy import signal
from scipy.io import wavfile
W = "/tmp/claude-0/s/971302904775/scratchpad"
T = f"{W}/tts25"
SR = 48000

import subprocess, os
TEMPO = float(os.environ.get('TEMPO', '1.07'))
def S(t): return t / TEMPO
def load(n):
    raw = subprocess.run(['ffmpeg', '-v', 'error', '-i', f"{T}/{n}.wav", '-af',
                          f'aresample=48000:resampler=soxr,rubberband=tempo={TEMPO}:pitchq=quality:formant=preserved:window=standard:transients=mixed',
                          '-ac', '1', '-f', 'f64le', '-'], capture_output=True, check=True).stdout
    return np.frombuffer(raw, np.float64).copy()

def utterances(x, min_gap=0.25, thr_db=-42):
    hop = int(0.01 * SR)
    fr = np.sqrt(np.convolve(x ** 2, np.ones(hop * 3) / (hop * 3), 'same')[::hop] + 1e-12)
    db = 20 * np.log10(fr / fr.max())
    on = db > thr_db
    runs = []; i = 0; n = len(on)
    while i < n:
        if on[i]:
            j = i
            while j < n and on[j]: j += 1
            runs.append([i, j]); i = j
        else:
            i += 1
    merged = []
    for a, b in runs:
        if merged and (a - merged[-1][1]) * 0.01 < min_gap:
            merged[-1][1] = b
        else:
            merged.append([a, b])
    out = []
    for a, b in merged:
        if (b - a) * 0.01 < 0.08: continue
        s = max(0, a * hop - int(0.04 * SR)); e = min(len(x), b * hop + int(0.09 * SR))
        out.append((s / SR, e / SR))
    return out

def rms_speech(x, ut):
    return np.sqrt(np.mean(np.concatenate([x[int(a * SR):int(b * SR)] for a, b in ut]) ** 2))

secs = {k: load(k) for k in ('s1', 's2', 's3', 's4', 's5')}
fixA, fixB = load('fixA'), load('fixB')
U = {k: utterances(v) for k, v in secs.items()}
ref = np.mean([rms_speech(secs[k], U[k]) for k in secs])

# section items: (orig_time or None, audio)
def items_of(k):
    x = secs[k]
    return [(a, x[int(a * SR):int(b * SR)]) for a, b in U[k]]

def quiet_point(x, a, b):
    hop = int(0.01 * SR); seg = x[int(a * SR):int(b * SR)]
    e = np.convolve(seg ** 2, np.ones(hop * 4), 'same')[::hop]
    return a + np.argmin(e) * 0.01

def fix_items(x, lo, hi, cut=None):
    if cut is not None:
        ut = [(0.0, quiet_point(x, *cut))]
    else:
        ut = [u for u in utterances(x) if lo <= (u[0] + u[1]) / 2 < hi]
    g = ref / rms_speech(x, ut)
    return [(None, x[int(a * SR):int(b * SR)] * g) for a, b in ut]

I = {k: items_of(k) for k in secs}
# s1: replace "З'являється ... людства" (6.3–16.9) with fixA (first sentence) + fixB ("Світ іще ...")
s1 = I['s1']
pre = [it for it in s1 if it[0] + len(it[1]) / SR / 2 < S(6.3)]
post = [it for it in s1 if it[0] + len(it[1]) / SR / 2 > S(16.9)]
I['s1'] = pre + fix_items(fixA, 0, S(4.9), cut=(S(4.65), S(5.35))) + fix_items(fixB, 0, S(6.2)) + post
# s5: replace "Незнайомець ..." (13.7–16.5) with fixB second sentence
s5 = I['s5']
I['s5'] = [it for it in s5 if it[0] + len(it[1]) / SR / 2 < S(13.7)] + fix_items(fixB, S(6.2), 99) + [it for it in s5 if it[0] + len(it[1]) / SR / 2 > S(16.5)]

# dramatic pauses: (section, orig start of the next utterance ~, gap seconds)
SPECIAL = {('s3', 37.8): 1.1, ('s4', 8.4): 1.0, ('s4', 30.3): 1.2, ('s4', 24.6): 0.9,
           ('s5', 20.8): 1.0, ('s5', 40.2): 1.0, ('s5', 45.5): 1.4, ('s5', 47.9): 0.9, ('s5', 49.8): 0.9,
           ('s1', 35.9): 0.8, ('s1', 57.6): 0.9, ('s2', 43.9): 0.7}
GAPS = {'intro': 2.4, 's1': 1.9, 's2': 1.7, 's3': 3.0, 's4': 1.8, 'outro': 5.2}
K = float(sys.argv[1]) if len(sys.argv) > 1 else 0.6

def special(k, it_next, prev_end_orig):
    if it_next[0] is None: return None
    for (kk, t), g in SPECIAL.items():
        if kk == k and abs(it_next[0] - S(t)) < 0.45: return g
    return None

# measure orig gaps between consecutive items (orig times known for both, else 0.6)
out = []; t = GAPS['intro']; starts = {}; events = []
for k in ('s1', 's2', 's3', 's4', 's5'):
    starts[k] = t
    its = I[k]
    for n, it in enumerate(its):
        if n > 0:
            p = its[n - 1]
            if p[0] is not None and it[0] is not None:
                g0 = it[0] - (p[0] + len(p[1]) / SR)
            else:
                g0 = 0.75
            g = g0 if g0 < 0.32 else 0.32 + (g0 - 0.32) * K
            sp = special(k, it, None)
            if sp is not None: g = max(g, sp)
            t += max(0.05, g)
        out.append((t, it[1])); events.append((k, it[0], t, len(it[1]) / SR))
        t += len(it[1]) / SR
    if k != 's5': t += GAPS[k]
end_voice = t
DUR = t + GAPS['outro']
v = np.zeros(int(DUR * SR) + SR)
for t0, x in out:
    i = int(t0 * SR); v[i:i + len(x)] += x
v = v[:int(DUR * SR)]
# gentle broadcast chain: HPF 70, presence, light compression
b, a = signal.butter(2, 70 / (SR / 2), 'high'); v = signal.lfilter(b, a, v)
env = np.sqrt(np.convolve(v ** 2, np.ones(480) / 480, 'same')) + 1e-9
gr = np.minimum(1, (env / (np.percentile(env[env > 1e-3], 90))) ** -0.3)
v = v * np.where(env > np.percentile(env[env > 1e-3], 90), gr, 1)
v = v / np.max(np.abs(v)) * 0.7

def at(k, orig):
    best = None
    for kk, o, t0, d in events:
        if kk == k and o is not None and o - 0.3 <= S(orig) <= o + d + 0.3:
            return t0 + (S(orig) - o)
    raise KeyError((k, orig))
EV = {
 's1_start': starts['s1'], 's1_survived': at('s1', 36.0), 's1_years': at('s1', 49.1), 's1_but': at('s1', 57.7), 's1_end': at('s1', 60.7),
 's2_start': starts['s2'], 'chornorus': at('s2', 3.4), 'nexus': at('s2', 7.7), 'incident_end': at('s2', 10.7), 'virus': at('s2', 29.1), 'covid26': at('s2', 31.1),
 'infected': at('s2', 33.4), 'humanity': at('s2', 44.0), 's2_end': at('s2', 46.2),
 's3_start': starts['s3'], 'hospitals': at('s3', 11.3), 'tv': at('s3', 18.7), 'resist': at('s3', 27.8), 'phones': at('s3', 31.9), 'light': at('s3', 33.6),
 'radio': at('s3', 35.1), 'nobody': at('s3', 37.9), 's3_end': at('s3', 40.15),
 's4_start': starts['s4'], 'winter': at('s4', 6.4), 'cities': at('s4', 8.5), 'former': at('s4', 24.7), 'withoutus_end': at('s4', 29.55), 'people': at('s4', 30.4), 's4_end': at('s4', 46.7),
 's5_start': starts['s5'], 'hope': at('s5', 20.9), 'past': at('s5', 32.8), 'life': at('s5', 40.3), 'survival': at('s5', 43.2), 'azovstal': at('s5', 45.6),
 'covid_title': at('s5', 48.0), 'last_winter': at('s5', 49.9), 'voice_end': end_voice, 'dur': DUR}
wavfile.write(f"{W}/ep10/voice.wav", SR, v.astype(np.float32))
json.dump(EV, open(f"{W}/ep10/timeline.json", 'w'), indent=1)
print('DUR %.1f  (%d:%04.1f)  voice_end %.1f' % (DUR, DUR // 60, DUR % 60, end_voice))
print({k: round(x, 1) for k, x in EV.items()})
