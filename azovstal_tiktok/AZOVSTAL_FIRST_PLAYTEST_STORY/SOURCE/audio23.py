# Audio for video 23 (playtest re-edit, story style). All sounds synthesized here; voice = Mykola (ElevenLabs via Speko).
import numpy as np, os
from scipy import signal
from scipy.io import wavfile
W = "/tmp/claude-0/s/971302904775/scratchpad"
os.environ['VAR'] = 'A'
src = open(f"{W}/src/audio22.py").read().split("# ---------------------------------------------------------------- build")[0]
G = {}; exec(compile(src, 'audio22_lib', 'exec'), G)
DUR = 45.5; SR = 48000; N = int(DUR * SR)
G['N'] = N; G['DUR'] = DUR; G['T'] = np.arange(N) / SR
lp, hp, bp, noise, tt, fade, norm, Bus = G['lp'], G['hp'], G['bp'], G['noise'], G['tt'], G['fade'], G['norm'], G['Bus']
zvoice, shriek, crunch, whoosh, boom, bell, pad, wind, note_f = G['zvoice'], G['shriek'], G['crunch'], G['whoosh'], G['boom'], G['bell'], G['pad'], G['wind'], G['note_f']
rng = np.random.default_rng(23)

SHOT = dict(A=0.0, B=3.2, C=6.5, D=9.9, E=11.7, F=13.6, G=17.2, J=20.5, H=22.8, I=25.2, K=27.4, L=30.1, M=32.1, FREEZE=35.1, END=38.6)

mus, sfx, zom, amb = Bus(), Bus(), Bus(), Bus()

# ---- ambience: wind all the way, stronger on open snow / bridge
w = wind(DUR, 5)
env = np.ones(N) * 0.5
def seg(a, b, g):
    i, j = int(a * SR), int(b * SR); env[i:j] = g
seg(0, 9.9, 0.8); seg(30.1, 38.6, 0.55); seg(38.6, DUR, 0.35)
env = np.convolve(env, np.ones(int(0.4 * SR)) / int(0.4 * SR), 'same')
amb.add(w * env * 0.6, 0)

# ---- footsteps on snow while walking (A–C), metal steps on the walkway (D)
t = 0.35
while t < 9.8:
    sfx.add(crunch(int(t * 100), 0.45), t, pan=0.15 if int(t * 2) % 2 else -0.15); t += 0.52
def metal_step(seed):
    r = np.random.default_rng(seed); x = tt(0.35)
    y = sum(r.uniform(.3, 1) * np.sin(2 * np.pi * f * x + r.uniform(0, 6)) * np.exp(-x * r.uniform(12, 25)) for f in (310, 470, 820, 1290))
    return norm(y + 0.4 * lp(noise(len(x)), 300) * np.exp(-x * 40), 0.5)
t = 10.0
while t < 11.6:
    sfx.add(metal_step(int(t * 100)), t); t += 0.5

# ---- infected: distant at F, then closer through G/J/H/I/K
def growl(at, d, f0a, f0b, v, g, pan, seed):
    x = zvoice(d, f0a, f0b, v, seed=seed)
    zom.add(lp(x, 2500 if g < 0.4 else 5000) * g, at, pan=pan)
growl(14.6, 1.1, 85, 70, 'o', 0.25, 0.4, 1)
growl(16.0, 0.9, 95, 80, 'u', 0.3, -0.3, 2)
growl(17.6, 1.2, 80, 95, 'a', 0.45, 0.5, 3)
growl(19.2, 0.8, 100, 85, 'r', 0.4, -0.5, 4)
growl(20.9, 1.0, 90, 75, 'o', 0.5, 0.3, 5)
growl(22.9, 1.3, 75, 110, 'a', 0.65, -0.2, 6)       # charging at the camera (H)
zom.add(shriek(0.7, 330, 260, 7) * 0.45, 24.2, pan=0.1)
growl(25.4, 0.9, 110, 80, 'u', 0.6, 0.4, 8)
growl(27.6, 1.2, 85, 70, 'o', 0.55, -0.4, 9)
growl(28.6, 1.0, 95, 90, 'a', 0.5, 0.45, 10)
growl(29.4, 0.9, 80, 70, 'r', 0.45, -0.1, 11)

# ---- melee: swing + impact on the hit (slow motion -> low, heavy)
sfx.add(whoosh(0.55, 150, 900, 12) * 0.6, 23.85)
x = tt(0.9)
thud = np.sin(2 * np.pi * np.cumsum(70 + 60 * np.exp(-x * 20)) / SR) * np.exp(-x * 7) + 0.5 * lp(noise(len(x)), 900) * np.exp(-x * 14)
sfx.add(norm(np.tanh(thud * 2), 0.6), 24.38)
sfx.add(crunch(77, 0.5), 24.6)

# ---- bridge: metal creak under wind
x = tt(1.6)
creak = bp(noise(len(x)), 300, 900) * (0.5 + 0.5 * np.sin(2 * np.pi * 7 * x)) * np.exp(-((x - 0.8) / 0.5) ** 2)
sfx.add(norm(creak, 0.35), 30.4)

# ---- music: dark minimal score (original)
D_ = 38.6
dr = tt(DUR)
drone = sum(np.sin(2 * np.pi * f * dr + p) for f, p in ((36.7, 0), (55.0, 1.0), (73.4, 2.0)))
drone_env = np.clip(dr / 3, 0, 1) * (1 - 0.5 * np.clip((dr - 38.6) / 1.0, 0, 1))
mus.add(lp(drone, 300) * drone_env * 0.07, 0)
# sparse piano-like motif (D minor), slower at the start
motif = [(1.2, 62), (2.6, 65), (4.0, 69), (5.4, 67), (8.0, 62), (9.4, 65), (10.8, 70), (12.2, 69),
         (17.4, 62), (18.6, 60), (19.8, 58), (21.0, 57),
         (30.3, 62), (31.5, 65), (32.7, 69), (33.9, 74), (35.8, 72), (37.2, 69)]
for at, m in motif:
    mus.add(bell(m, 2.6, 0.30), at, pan=-0.2)
    mus.add(bell(m - 12, 2.0, 0.12), at + 0.01, pan=0.2)
# heartbeat pulse building from the first infected to the railway
def beat():
    x = tt(0.3); b = np.sin(2 * np.pi * 48 * x) * np.exp(-x * 22)
    o = np.zeros(int(0.6 * SR)); o[:len(b)] += b; o[int(0.2 * SR):int(0.2 * SR) + len(b)] += 0.65 * b
    return o
t = 13.6; k = 0
while t < 30.0:
    g = 0.35 + 0.5 * (t - 13.6) / 16.4
    mus.add(beat() * g * 0.6, t); t += max(0.62, 1.05 - 0.025 * k); k += 1
# tension string pad under the fight, released at the bridge
mus.add(pad((50, 53, 57, 62), 16.6, 0.22) * np.linspace(0.4, 1.0, int(16.6 * SR)), 13.6)
mus.add(pad((50, 57, 62, 65), 8.8, 0.2), 30.1)
# end: boom + resolve
mus.add(boom(3.5) * 0.3, 39.2)
mus.add(pad((50, 57, 62, 69), DUR - 39.4, 0.3), 39.5)
for k_, m in enumerate((74, 69, 77, 74)):
    mus.add(bell(m, 2.4, 0.22), 42.55 + k_ * 0.4, pan=-0.3 + 0.2 * k_)

# ---- mix with the voice on top
def rv(x, sec=2.2, wet=0.25, seed=1):
    r = np.random.default_rng(seed); n = int(sec * SR); t_ = np.arange(n) / SR
    ir = np.stack([r.standard_normal(n), r.standard_normal(n)]) * np.exp(-3.0 * t_)
    ir = lp(ir, 5000); ir /= np.sqrt((ir ** 2).sum(axis=1, keepdims=True))
    return x + wet * np.stack([signal.fftconvolve(x[c], ir[c])[:N] for c in range(2)])
music = rv(mus.b, 3.0, 0.35, 2); z = rv(zom.b, 1.4, 0.2, 3); s = rv(sfx.b, 1.0, 0.12, 4); a = amb.b
sr_, v = wavfile.read(f"{W}/ep08/voice.wav")
v = v.astype(np.float32) / (32768 if v.dtype == np.int16 else 1)
if sr_ != SR: v = signal.resample_poly(v, SR, sr_)
vv = np.zeros(N); L = min(N, len(v)); vv[:L] = v[:L]
venv = np.convolve(lp(np.abs(vv), 6), np.ones(int(0.25 * SR)) / int(0.25 * SR), 'same')
duck = np.clip(venv / (np.max(venv) * 0.25), 0, 1)
bed = music * 0.21 * (1 - 0.7 * duck) + z * 0.42 * (1 - 0.6 * duck) + s * 0.55 * (1 - 0.45 * duck) + a * 0.30 * (1 - 0.4 * duck)
if os.environ.get('BED'): vv = vv * 0
out = np.stack([vv, vv]) + bed
out[:, -int(0.6 * SR):] *= np.linspace(1, 0, int(0.6 * SR)) ** 1.5
out = np.tanh(out * 0.9) / 0.9
pk = float(os.environ.get('PEAKREF', np.max(np.abs(out))))
print('pre', np.max(np.abs(out)))
out = out * 0.89 / pk
wavfile.write(f"{W}/ep08/mix{'_bed' if os.environ.get('BED') else ''}.wav", SR, (np.clip(out, -1, 1).T * 32767).astype(np.int16))
