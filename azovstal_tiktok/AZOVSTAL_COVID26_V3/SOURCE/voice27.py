"""COVID-26 V3: full narration, voice Alex (ElevenLabs v3) with the AZOVSTAL series voice chain.
Writes ep13/voice.wav + ep13/timeline.json"""
import numpy as np, json, subprocess
from scipy import signal
from scipy.io import wavfile
W = "/tmp/claude-0/s/971302904775/scratchpad"; SR = 48000; TEMPO = 1.15
exec(open(f"{W}/tts25/lines.py").read())          # L: (id, section, text, pause)
P = {i: p for i, s, t, p in L}
# (line id, clip, start_ms, end_ms) — from Speko word timestamps of each clip
SEG = [
 ('a01','alexF_s1',100,2300),('a02','alexF_s1',2800,5100),('a03','alexF_s1',5100,9100),('a04','alexF_s1',9100,13400),
 ('a05','alexF_s1',13700,19000),('a06','alexF_s1',19300,22200),('a07','alexF_s1',22800,26400),('a08','alexF_s1',26800,28600),
 ('a09','alexF_s1',29200,30400),('a10','alexF_s1',30900,38700),('a11','alexF_s1',39200,40400),('a12','alexF_s1',40800,43200),
 ('a13','alexF_s1',43600,45700),('a14','alexF_s1',46200,49100),
 ('b01','alexF_s2',200,2700),('b02','alexF_s2',3300,4100),('b03','alexF_s2',4800,9600),('b04','alexF_s2',9800,13100),
 ('b05','alexF_s2',13200,16500),('b06','alexF_s2',17000,20400),('b07','alexF_s2',20900,24800),('b08','alexF_s2',25300,28400),
 ('b09','alexF_s2',28800,34600),('b10','alexF_s2',35200,37600),('b11','alexF_s2',38100,40200),
 ('c01','alexF_s3',100,1900),('c02','alexF_s3',2400,5000),('c03','alexF_s3',5300,9400),('c04','alexF_s3',10000,16400),
 ('c05','alexF_s3',16800,20400),('c06','alexF_s3',20700,24900),('c07','alexF_s3',25400,27200),('c08','alexF_s3',27500,30000),
 ('c09','alexF_s3',30400,31300),('c10','alexF_s3',31800,34000),('c11','alexF_s3',34300,36600),
 ('d01','alexF_s4',100,2300),('d02','alexF_s4',3000,5000),('d03','alexF_s4',5200,6000),('d04','alexF_s4',6600,9900),
 ('d05','alexF_s4',10400,13000),('d06','alexF_s4',13200,15600),('d07','alexF_s4',16000,19400),('d08','alexF_s4',19900,21700),
 ('d09','alexF_s4',22200,24200),('d10','alexF_s4',24700,29700),('d11','alexF_s4',30100,31600),('d12','alexF_s4',32100,34400),
 ('d13','alexF_s4',34700,37500),
 ('e01','alexF_s5',100,2400),('e02','alexF_s5',2800,5100),('e03','alexF_s5',5400,7400),('e04','alexF_s5',7700,9600),
 ('e05','alexF_s5',10100,12400),('e06','alexF_s5',12800,14700),('e07','alexF_s5',15300,19300),
 ('e08','alexF_fix',100,1900),('e09','alexF_fix',2500,4400),('e10','alexF_fix',4900,6300),
 ('e11','alex_B',200,1900),('e12','alex_B',2300,4300),('e13','alex_B',4600,6600),('e14','alex_B',7100,8700),('e15','alex_B',8700,11100),
 ('e16','alex_B',11600,12300),('e16b','alex_B',12700,13200),('e18','alex_B',13700,14700),
]
P['e16'] = 0.6; P['e16b'] = 0.75; P['e15'] = 1.9
def chain(name):
    af = (f"aresample=48000,rubberband=pitch=0.95:tempo={TEMPO}:formant=shifted,highpass=f=65,equalizer=f=140:t=q:w=1.0:g=2.5,"
          "equalizer=f=3200:t=q:w=1.2:g=1.8,acompressor=threshold=-22dB:ratio=3:attack=4:release=90:makeup=2")
    raw = subprocess.run(['ffmpeg','-v','error','-i',f"{W}/tts25/{name}.wav",'-af',af,'-ac','1','-f','f64le','-'],capture_output=True,check=True).stdout
    return np.frombuffer(raw, np.float64).copy()
CL = {c: chain(c) for c in sorted({s[1] for s in SEG})}
def env(x):
    h = int(0.005 * SR); return np.sqrt(np.convolve(x ** 2, np.ones(h * 4) / (h * 4), 'same'))
# cut points: energy minimum around each boundary inside a clip
cuts = {}
for k, (i, c, a, b) in enumerate(SEG):
    x = CL[c]; e = env(x); n = len(x)
    def best(t0, t1):
        lo, hi = int(max(0, t0) / 1000 / TEMPO * SR), int(min(n / SR * TEMPO * 1000, t1) / 1000 / TEMPO * SR)
        if hi <= lo: return lo
        return lo + int(np.argmin(e[lo:hi]))
    prev = SEG[k - 1] if k and SEG[k - 1][1] == c else None
    nxt = SEG[k + 1] if k + 1 < len(SEG) and SEG[k + 1][1] == c else None
    s = best(prev[3] - 120, a + 120) if prev else best(0, a)
    t = best(b - 120, nxt[2] + 120) if nxt else min(n, best(b + 60, b + 650))
    cuts[i] = (s, t)
def segment(i, c):
    s, t = cuts[i]; seg = CL[c][s:t].copy(); e = env(seg); thr = 0.03 * e.max()
    nz = np.where(e > thr)[0]
    if len(nz): seg = seg[max(0, nz[0] - int(0.04 * SR)):nz[-1] + int(0.15 * SR)]
    seg = squeeze(seg)
    f = int(0.015 * SR); seg[:f] *= np.linspace(0, 1, f); seg[-f:] *= np.linspace(1, 0, f) ** 2
    return seg
def squeeze(x, maxgap=0.24, keep=0.20):
    """shorten silent runs inside a line (commas) to `keep` seconds, with 20 ms crossfades"""
    e = env(x); q = e < 0.035 * e.max(); out = []; i = 0; n = len(x); cf = int(0.02 * SR)
    runs = []; k = 0
    while k < n:
        if q[k]:
            j = k
            while j < n and q[j]: j += 1
            if (j - k) / SR > maxgap and k > 0 and j < n: runs.append((k, j))
            k = j
        else: k += 1
    if not runs: return x
    y = x[:0]; last = 0
    for a, b in runs:
        h = int(keep * SR / 2)
        A_ = x[last:a + h]; B_ = x[b - h:b]
        if len(y) >= cf and len(A_) >= cf:
            A_ = A_.copy(); A_[:cf] = A_[:cf] * np.linspace(0, 1, cf) + y[-cf:] * np.linspace(1, 0, cf); y = y[:-cf]
        y = np.concatenate([y, A_]); last = b - h
    A_ = x[last:].copy()
    if len(y) >= cf and len(A_) >= cf:
        A_[:cf] = A_[:cf] * np.linspace(0, 1, cf) + y[-cf:] * np.linspace(1, 0, cf); y = y[:-cf]
    return np.concatenate([y, A_])
PF = float(__import__('os').environ.get('PF', '1.0'))
GAP = {'a14': 3.0, 'b11': 2.8, 'c11': 3.6, 'd13': 2.4}          # breaths between sections (s)
INSERT = {'c06': ('radio_scream', 14.0), 'c10': ('radio_disp', 8.2)}   # windows for the radio scenes
t = 4.0; out = np.zeros(int(300 * SR)); EV = {'s1_start': 0.0}; LS = {}
for i, c, a, b in SEG:
    seg = segment(i, c)
    if i[0] != 'a' and i.endswith('01'): EV[f"s{'abcde'.index(i[0]) + 1}_start"] = t - 1.0
    LS[i] = (round(t, 3), round(t + len(seg) / SR, 3))
    j = int(t * SR); out[j:j + len(seg)] += seg; t += len(seg) / SR
    if i in INSERT:
        EV[INSERT[i][0]] = t + 1.0; t += INSERT[i][1]
    elif i in GAP: t += GAP[i]
    else: t += P[i] * PF
voice_end = t; DUR = LS['e18'][1] + 11.0
out = out[:int(DUR * SR)]
ir = np.random.default_rng(9).standard_normal(SR) * np.exp(-6.0 * np.arange(SR) / SR)
ir = signal.lfilter(*signal.butter(2, 5000 / (SR / 2)), ir); ir /= np.sqrt((ir ** 2).sum())
out = out + signal.fftconvolve(out, ir)[:len(out)] * 0.06
out = out / np.max(np.abs(out)) * 0.7
wavfile.write(f"{W}/ep13/voice.wav", SR, out.astype(np.float32))
EV.update({'lines': LS, 'azovstal': LS['e16'][0], 'days': LS['e16b'][0], 'last_winter': LS['e18'][0], 'voice_end': LS['e18'][1], 'dur': DUR})
json.dump(EV, open(f"{W}/ep13/timeline.json", 'w'), indent=1)
print({k: (round(v, 1) if isinstance(v, float) else '') for k, v in EV.items() if k != 'lines'})
print('total %.1f s = %d:%04.1f' % (DUR, DUR // 60, DUR % 60))
