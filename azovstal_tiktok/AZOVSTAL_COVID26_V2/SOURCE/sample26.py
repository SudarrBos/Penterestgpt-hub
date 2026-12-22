"""Cinematic sample (Oleh / Cartesia): climax of part III -> breath -> finale. Builds ep12/voice.wav + timeline.json."""
import numpy as np, json, subprocess
from scipy.io import wavfile
from scipy import signal
W = "/tmp/claude-0/s/971302904775/scratchpad"; SR = 48000
def load(n):
    raw = subprocess.run(['ffmpeg', '-v', 'error', '-i', f"{W}/tts25/{n}.wav", '-af',
        'aresample=48000:resampler=soxr,highpass=f=60,equalizer=f=160:t=q:w=1:g=2.5,equalizer=f=3200:t=q:w=1.5:g=1.5,acompressor=threshold=-22dB:ratio=2.2:attack=10:release=150',
        '-ac', '1', '-f', 'f64le', '-'], capture_output=True, check=True).stdout
    return np.frombuffer(raw, np.float64).copy()
# word boundaries (s) from transcription: cut points in the middle of gaps; extra pause after each phrase
A = load('oleh_A'); Bc = load('oleh_B')
cutsA = [(0.0, 2.15, 0.7), (2.15, 5.0, 0.5), (5.0, 6.75, 0.6), (6.75, 9.45, 0.7), (9.45, 11.6, 0.0)]
cutsB = [(0.0, 1.55, 0.45), (1.55, 3.45, 0.45), (3.45, 5.5, 0.8), (5.5, 7.55, 0.5), (7.55, 10.25, 1.6), (10.25, 11.6, 0.35), (11.6, 12.7, 0.45), (12.7, 13.9, 0.0)]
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
endA_words = mA[-1] + (11.5 - 9.45)
tB0 = endA_words + 7.5
endB = build(Bc, cutsB, tB0, v, mB)
az = mB[5] + (10.7 - 10.25)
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
