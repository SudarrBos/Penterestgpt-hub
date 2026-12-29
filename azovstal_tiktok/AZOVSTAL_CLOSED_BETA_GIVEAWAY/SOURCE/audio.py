import numpy as np
from scipy.io import wavfile
from scipy.signal import butter, sosfilt, fftconvolve
B = '/tmp/claude-0/s/971302904775/scratchpad/beta'
SR = 48000; BEAT = 60/90; T = 44*BEAT; N = int(T*SR)
t = np.arange(N)/SR; rng = np.random.default_rng(11)
def lp(x, f, o=4): return sosfilt(butter(o, f, 'low', fs=SR, output='sos'), x, axis=0)
def hp(x, f, o=2): return sosfilt(butter(o, f, 'high', fs=SR, output='sos'), x, axis=0)
def bp(x, a, b, o=2): return sosfilt(butter(o, [a, b], 'band', fs=SR, output='sos'), x, axis=0)
def env(pts): xs, ys = zip(*pts); return np.interp(t, xs, ys)
db = lambda d: 10**(d/20)
def st(m, w=0.0): return np.stack([m*(1-w), m*(1+w)], 1)
def place(buf, sig, t0, g=1.0):
    k = int(t0*SR); m = min(len(sig), N-k)
    if m > 0: buf[k:k+m] += sig[:m]*g
def ir(dur=2.8, damp=2.2):
    n = int(dur*SR); x = rng.standard_normal((n, 2))*np.exp(-np.arange(n)[:, None]/SR*damp)
    return lp(x, 5000)/np.sqrt(n)*18
IR = ir()
def verb(x, wet): return x + wet*np.stack([fftconvolve(x[:, i], IR[:, i])[:N] for i in range(2)], 1)
HITS = {'T1': 2, 'T2': 5, 'T3a': 11, 'T3b': 13, 'T4': 16, 'T5': 21, 'T6': 26, 'T7': 31, 'T8a': 35, 'T8b': 36, 'T8c': 37, 'FIN': 39}
H = {k: v*BEAT for k, v in HITS.items()}
DROP0 = 30*BEAT  # silence before T7

# wind
w = bp(rng.standard_normal((N, 2)), 180, 1400)
gust = 0.55+0.45*np.sin(2*np.pi*0.11*t+0.7)*np.sin(2*np.pi*0.047*t+2)
wind = w/np.abs(w).max()*gust[:, None]*env([(0, db(-26)), (2, db(-30)), (T-3, db(-30)), (T, db(-40))])[:, None]

# drone D
f0 = 36.71
ph = 2*np.pi*f0*t
dr = np.sin(ph)+0.5*np.sin(2*ph+0.2)+0.25*np.sin(3*ph)
saw = sum(np.sin(k*2*np.pi*73.42*t*(1+0.002*np.sin(t*0.3+k)))/k for k in range(1, 14))
drone = lp(dr*0.8+lp(saw, 400)*0.35, 500)*env([(0, 0), (1.3, db(-22)), (20, db(-13)), (DROP0, db(-12)), (DROP0+0.05, db(-40)),
                                                (H['T7'], db(-40)), (H['T7']+0.02, db(-11)), (H['FIN'], db(-12)), (T, db(-60))])
drone = st(drone)

# pad chords (filtered saws)
def chord(freqs, a, b, lvl, cut):
    n = int((b-a)*SR); tt = np.arange(n)/SR; s = np.zeros(n)
    for f in freqs:
        for det in (-0.004, 0, 0.004):
            s += sum(np.sin(2*np.pi*f*(1+det)*k*tt+rng.uniform(0, 6))/k for k in range(1, 8))
    s = lp(s, cut); e = np.minimum(1, tt/1.2)*np.minimum(1, (b-a-tt)/0.6)
    out = np.zeros((N, 2)); k = int(a*SR); out[k:k+n] = st(s*e*lvl, 0.15)[:N-k]; return out
pad = (chord([146.8, 174.6, 220.0], 0.6, H['T3a'], db(-36), 900) + chord([116.5, 146.8, 174.6], H['T3a'], H['T5'], db(-34), 1100) +
       chord([98.0, 146.8, 233.1], H['T5'], H['T6'], db(-33), 1300) + chord([110.0, 138.6, 164.8, 220.0], H['T6'], DROP0, db(-32), 1700) +
       chord([146.8, 174.6, 220.0, 293.7], H['T7'], H['FIN'], db(-30), 2400) + chord([73.4, 110.0, 146.8, 220.0], H['FIN'], T, db(-30), 1500))
pad = pad/np.abs(pad).max()*db(-14)

# low boom hit
def boom(size=1.0, dur=2.6):
    n = int(dur*SR); tt = np.arange(n)/SR
    f = 32+60*np.exp(-tt*9)*size
    s = np.sin(2*np.pi*np.cumsum(f)/SR)*np.exp(-tt*(1.6/size))
    cl = lp(rng.standard_normal(n), 2200)*np.exp(-tt*28)*0.5
    body = bp(rng.standard_normal(n), 60, 300)*np.exp(-tt*5)*0.6
    return st(np.tanh((s+cl+body)*1.6))
hits = np.zeros((N, 2))
for k, sz in [('T1', 0.8), ('T2', 1.0), ('T3a', 0.9), ('T3b', 0.9), ('T4', 0.9), ('T5', 1.0), ('T6', 1.1), ('T7', 1.6), ('FIN', 1.5)]:
    place(hits, boom(sz), H[k], db(-6) if sz < 1.2 else db(-3))
for k in ('T8a', 'T8b', 'T8c'): place(hits, boom(0.7, 1.4), H[k], db(-9))

# sub pulse (heartbeat) on beats
pulse = np.zeros((N, 2))
def thump():
    n = int(0.35*SR); tt = np.arange(n)/SR
    return st(np.sin(2*np.pi*np.cumsum(48+30*np.exp(-tt*25))/SR)*np.exp(-tt*11))
for b in range(11, 44):
    tb = b*BEAT
    if DROP0-0.01 <= tb < H['T7'] or tb >= H['FIN']: continue
    lv = -16 if b < 21 else -13
    place(pulse, thump(), tb, db(lv))
    if 21 <= b < 30 or 31 <= b < 39: place(pulse, thump(), tb+BEAT/2, db(lv-7))

# metallic ticks (8ths) for "time"
tick = np.zeros((N, 2))
def tk():
    n = int(0.08*SR); tt = np.arange(n)/SR
    return st(hp(rng.standard_normal(n), 5000)*np.exp(-tt*70)+np.sin(2*np.pi*3150*tt)*np.exp(-tt*60)*0.3, rng.uniform(-0.3, 0.3))
for i in range(int(H['T4']/(BEAT/2)), int(DROP0/(BEAT/2))):
    tb = i*BEAT/2; place(tick, tk(), tb, db(-30 if i % 2 else -26))
for i in range(int(H['T7']/(BEAT/2)), int(H['FIN']/(BEAT/2))):
    place(tick, tk(), i*BEAT/2, db(-28 if i % 2 else -24))

# riser into the drop, reverse swell into T7
rz = np.zeros((N, 2)); a, b = H['T6'], DROP0; n = int((b-a)*SR); tt = np.arange(n)/SR; pr = tt/(b-a)
nz = rng.standard_normal(n); sw = np.zeros(n)
for i0 in range(0, n, 2048):
    seg = nz[i0:i0+2048]; fc = 300+5000*pr[i0]**2
    sw[i0:i0+2048] = bp(seg, fc*0.7, fc*1.3, 1)
ton = np.sin(2*np.pi*np.cumsum(110+330*pr**2)/SR)*0.35
rz[int(a*SR):int(a*SR)+n] = st((sw*2+ton)*pr**2.2*db(-14))
rv = rng.standard_normal(int(0.62*SR)); rv = bp(rv, 400, 6000)*np.linspace(0, 1, len(rv))**3
place(rz, st(rv*db(-16)), H['T7']-0.62)

mix = wind + drone + pad + hits + pulse + tick + rz
mix = verb(mix, 0.22)
fin = env([(0, 0), (0.25, 1), (T-0.8, 1), (T, 0)])[:, None]
mix = mix*fin
mix /= np.abs(mix).max()/0.92
wavfile.write(B+'/music_pre.wav', SR, (mix*32767).astype(np.int16))
print('T=', T, 'hits', {k: round(v, 3) for k, v in H.items()})
