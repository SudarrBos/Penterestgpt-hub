"""Cinematic samples for 4 ElevenLabs voices with the AZOVSTAL series voice chain. Writes ep12_<voice>/voice.wav + timeline.json."""
import numpy as np, json, subprocess, os, sys
from scipy import signal
W = "/tmp/claude-0/s/971302904775/scratchpad"; SR = 48000
from scipy.io import wavfile
# word timestamps (ms) from Speko transcription — phrase boundaries per clip: list of (start_of_first_word, end_of_last_word)
WORDS = {
 'nazar_A': [(100, 2400), (2800, 5900), (5900, 7100), (7600, 10200), (10600, 12900)],
 'nazar_B': [(100, 2100), (2600, 4600), (5200, 7300), (7800, 10100), (10600, 12600), (13200, 14000), (14400, 15000), (15400, 16300)],
 'vasyl_A': [(100, 2300), (2800, 5000), (5000, 6500), (6700, 9400), (9700, 11800)],
 'vasyl_B': [(100, 1800), (2200, 3900), (4200, 6000), (6800, 9100), (9700, 11100), (11800, 12500), (12900, 13400), (13900, 14800)],
 'eugene_A': [(100, 2300), (2600, 5000), (5500, 6700), (7200, 9700), (10200, 12700)],
 'eugene_B': [(100, 2100), (2300, 4000), (4500, 6500), (7100, 9000), (9600, 11400), (11800, 12500), (12900, 13500), (14200, 15000)],
 'alex_A': [(100, 2300), (2600, 5000), (5100, 6400), (6700, 9000), (9500, 11600)],
 'alex_B': [(200, 1900), (2300, 4300), (4600, 6600), (7100, 8700), (8700, 11100), (11600, 12300), (12700, 13200), (13700, 14700)],
}
OLEH_SPEECH = 9.29   # Oleh phrase-A speech after the series chain (s)
def chain(name, tempo):
    af = (f"aresample=48000,rubberband=pitch=0.95:tempo={tempo:.3f}:formant=shifted,highpass=f=65,equalizer=f=140:t=q:w=1.0:g=2.5,"
          "equalizer=f=3200:t=q:w=1.2:g=1.8,acompressor=threshold=-22dB:ratio=3:attack=4:release=90:makeup=2")
    raw = subprocess.run(['ffmpeg', '-v', 'error', '-i', f"{W}/tts25/{name}.wav", '-af', af, '-ac', '1', '-f', 'f64le', '-'], capture_output=True, check=True).stdout
    return np.frombuffer(raw, np.float64).copy()
def bounds(ph, total_ms):
    """cut points at the middle of the gaps between phrases (ms -> s)"""
    out = []
    for k, (a, b) in enumerate(ph):
        lo = 0 if k == 0 else (ph[k - 1][1] + a) / 2
        hi = total_ms if k == len(ph) - 1 else (b + ph[k + 1][0]) / 2
        out.append((lo / 1000, hi / 1000))
    return out
def build_voice(v):
    rawA = sum(b - a for a, b in WORDS[f'{v}_A']) / 1000
    tempo = float(np.clip(rawA / (OLEH_SPEECH - 0.6) , 1.0, 1.15))
    A, Bc = chain(f'{v}_A', tempo), chain(f'{v}_B', tempo)
    PA = [(a / tempo, b / tempo) for a, b in bounds(WORDS[f'{v}_A'], len(A) / SR * tempo * 1000)]
    PB = [(a / tempo, b / tempo) for a, b in bounds(WORDS[f'{v}_B'], len(Bc) / SR * tempo * 1000)]
    def build(x, cuts, pauses, t0, out, marks):
        t = t0
        for (a, b), p in zip(cuts, pauses):
            seg = x[int(a * SR):int(b * SR)].copy()
            # trim leading/trailing near-silence so our own pauses define the rhythm
            e = np.abs(seg); thr = 0.02 * e.max(); nz = np.where(e > thr)[0]
            if len(nz): seg = seg[max(0, nz[0] - int(0.03 * SR)):nz[-1] + int(0.12 * SR)]
            n = len(seg); f = int(0.012 * SR); seg[:f] *= np.linspace(0, 1, f); seg[-f:] *= np.linspace(1, 0, f)
            marks.append(t); i = int(t * SR); out[i:i + n] += seg; t += n / SR + p
        return t, n / SR
    v_ = np.zeros(int(90 * SR)); mA, mB = [], []
    tA0 = 5.0
    _, lastA = build(A, PA, (0.9, 0.7, 0.8, 0.9, 0.0), tA0, v_, mA)
    endA = mA[-1] + lastA
    tB0 = endA + 7.5
    endB, lastB = build(Bc, PB, (0.6, 0.7, 1.0, 0.7, 1.7, 0.55, 0.7, 0.0), tB0, v_, mB)
    az = mB[5] + 0.04
    DUR = az + 17.5
    v_ = v_[:int(DUR * SR)]
    ir = np.random.default_rng(9).standard_normal(int(1.0 * SR)) * np.exp(-6.0 * np.arange(int(1.0 * SR)) / SR)
    ir = signal.lfilter(*signal.butter(2, 5000 / (SR / 2)), ir); ir /= np.sqrt((ir ** 2).sum())
    v_ = v_ + signal.fftconvolve(v_, ir)[:len(v_)] * 0.06
    v_ = v_ / np.max(np.abs(v_)) * 0.7
    d = f"{W}/ep12_{v}"; os.makedirs(d, exist_ok=True)
    wavfile.write(f"{d}/voice.wav", SR, v_.astype(np.float32))
    s3 = 1.2
    EV = {'s1_start': 0.0, 's1_survived': 0.1, 's2_start': 0.2, 'nexus': 0.3, 'incident_end': 0.35, 'virus': 0.4, 'covid26': 0.5,
          's3_start': s3, 'hospitals': s3 + 0.2, 'tv': s3 + 0.3, 'resist': tA0 + 0.2, 'phones': mA[1], 'light': mA[2], 'radio': mA[3], 'nobody': mA[4],
          's3_end': endA, 's4_start': endA + 4.5, 'winter': endA + 5, 's5_start': tB0 - 1.0, 'hope': tB0 - 0.5, 'past': tB0,
          'life': mB[3], 'survival': mB[4], 'azovstal': az, 'covid_title': az + 1.0, 'last_winter': mB[7], 'voice_end': endB, 'dur': DUR}
    json.dump(EV, open(f"{d}/timeline.json", 'w'), indent=1)
    print(v, 'tempo %.3f' % tempo, 'az %.1f dur %.1f' % (az, DUR))
for v in sys.argv[1:]:
    build_voice(v)
