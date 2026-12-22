"""Cinematic sample (Oleh / Cartesia): climax of part III -> breath -> finale. Builds ep12/voice.wav + timeline.json."""
import numpy as np, json, subprocess
from scipy.io import wavfile
from scipy import signal
W = "/tmp/claude-0/s/971302904775/scratchpad"; SR = 48000
def load(n):
    raw = subprocess.run(['ffmpeg', '-v', 'error', '-i', f"{W}/tts25/{n}.wav", '-af',
        # exact AZOVSTAL series voice chain (audio12/audio14): pitch 0.95 formant-shifted, tempo 1.12, EQ, 3:1 compression
        'aresample=48000,rubberband=pitch=0.95:tempo=1.12:formant=shifted,highpass=f=65,equalizer=f=140:t=q:w=1.0:g=2.5,equalizer=f=3200:t=q:w=1.2:g=1.8,acompressor=threshold=-22dB:ratio=3:attack=4:release=90:makeup=2',
        '-ac', '1', '-f', 'f64le', '-'], capture_output=True, check=True).stdout
    return np.frombuffer(raw, np.float64).copy()
# word boundaries (s) from transcription: cut points in the middle of gaps; extra pause after each phrase
A = load('oleh2_A'); Bc = load('oleh2_B')
def phrases(x, n_expected, thr=-38, min_gap=0.12):
    hop = int(0.01 * SR); e = np.sqrt(np.convolve(x ** 2, np.ones(hop * 2) / (hop * 2), 'same')[::hop] + 1e-12)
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
    runs = [r for r in runs if r[1] - r[0] > 8]
    # merge the shortest gaps until we have the expected number of phrases
    while len(runs) > n_expected:
        g = [runs[k + 1][0] - runs[k][1] for k in range(len(runs) - 1)]; k = int(np.argmin(g))
        runs[k][1] = runs[k + 1][1]; del runs[k + 1]
    return [(max(0, a * 0.01 - 0.04), b * 0.01 + 0.08) for a, b in runs]
PA = phrases(A, 5)
PB = [(0.0, 1.32), (1.36, 2.6), (2.6, 4.25), (4.7, 6.2), (6.6, 8.95), (9.4, 10.2), (10.8, 11.4), (11.9, 12.85)]   # checked on the energy map
print('A', [(round(a, 2), round(b, 2)) for a, b in PA]); print('B', [(round(a, 2), round(b, 2)) for a, b in PB])
cutsA = [(a, b, p) for (a, b), p in zip(PA, (0.9, 0.7, 0.8, 0.9, 0.0))]
cutsB = [(a, b, p) for (a, b), p in zip(PB, (0.6, 0.7, 1.0, 0.7, 1.7, 0.55, 0.7, 0.0))]
def build(x, cuts, t0, out, marks):
    t = t0
    for k, (a, b, p) in enumerate(cuts):
        seg = x[int(a * SR):int(b * SR)].copy(); n = len(seg); f = int(0.012 * SR)
        seg[:f] *= np.linspace(0, 1, f); seg[-f:] *= np.linspace(1, 0, f)
        marks.append(t)
        i = int(t * SR); out[i:i + n] += seg; t += n / SR + p
    return t
DUR = 58.0
v = np.zeros(int(DUR * SR))
mA, mB = [], []
tA0 = 5.0
endA = build(A, cutsA, tA0, v, mA)
endA_words = mA[-1] + (PA[-1][1] - PA[-1][0])
tB0 = endA_words + 7.5
endB = build(Bc, cutsB, tB0, v, mB)
az = mB[5] + 0.04
ir = np.random.default_rng(9).standard_normal(int(1.0 * SR)) * np.exp(-6.0 * np.arange(int(1.0 * SR)) / SR)
ir = signal.lfilter(*signal.butter(2, 5000 / (SR / 2)), ir); ir /= np.sqrt((ir ** 2).sum())
v = v + signal.fftconvolve(v, ir)[:len(v)] * 0.06     # same light room as the series
v = v / np.max(np.abs(v)) * 0.7
DUR = az + 17.5
v = v[:int(DUR * SR)]
wavfile.write(f"{W}/ep12/voice.wav", SR, v.astype(np.float32))
s3 = 1.2
EV = {'s1_start': 0.0, 's1_survived': 0.1, 's2_start': 0.2, 'nexus': 0.3, 'incident_end': 0.35, 'virus': 0.4, 'covid26': 0.5,
      's3_start': s3, 'hospitals': s3 + 0.2, 'tv': s3 + 0.3, 'resist': tA0 + 0.2, 'phones': mA[1], 'light': mA[2], 'radio': mA[3], 'nobody': mA[4],
      's3_end': endA_words, 's4_start': endA_words + 4.5, 'winter': endA_words + 5, 's5_start': tB0 - 1.0, 'hope': tB0 - 0.5, 'past': tB0,
      'life': mB[3], 'survival': mB[4], 'azovstal': az, 'covid_title': az + 1.0, 'last_winter': mB[7], 'voice_end': endB, 'dur': DUR}
json.dump(EV, open(f"{W}/ep12/timeline.json", 'w'), indent=1)
print({k: round(x, 2) for k, x in EV.items()})
