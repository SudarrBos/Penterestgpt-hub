import numpy as np
from scipy.io import wavfile
from scipy.signal import butter, sosfilt
K = '/tmp/claude-0/s/971302904775/scratchpad/kolyada'
SR = 48000; T = 25.0; N = int(T*SR)
rng = np.random.default_rng(7)
def lp(x, f, o=4): return sosfilt(butter(o, f, 'low', fs=SR, output='sos'), x, axis=0)
def hp(x, f, o=2): return sosfilt(butter(o, f, 'high', fs=SR, output='sos'), x, axis=0)
def bp(x, a, b, o=2): return sosfilt(butter(o, [a, b], 'band', fs=SR, output='sos'), x, axis=0)
def env(pts):
    t = np.arange(N)/SR; xs, ys = zip(*pts); return np.interp(t, xs, ys)
db = lambda d: 10**(d/20)
t = np.arange(N)/SR

# ---- carol (owner's file) 37.7-59.1 placed at 3.6 s
sr, x = wavfile.read(K+'/song.wav'); x = x.astype(float)/32768
seg = x[int(37.7*SR):int(59.1*SR)]
car = np.zeros((N, 2)); a = int(3.6*SR); car[a:a+len(seg)] = seg[:N-a]
muff = lp(car, 1700)  # through closed glass / distance
w = env([(0, 0), (9.7, 0), (10.15, 1), (25, 1)])[:, None]   # window open from ~10 s
g = env([(0, 0), (3.6, db(-20)), (6.0, db(-15)), (9.7, db(-10)), (10.15, db(-3)), (17.6, db(-3)),
         (18.2, db(-8)), (21.4, db(-8)), (22.0, db(-6)), (25.0, 0)])[:, None]
carol = (muff*(1-w) + car*w)*g
carol[a:a+int(0.25*SR)] *= np.linspace(0, 1, int(0.25*SR))[:, None]

# ---- ambience: wind + engine idle
pink = np.cumsum(rng.standard_normal((N, 2)), 0); pink = hp(pink, 40); pink /= np.abs(pink).max()
gust = 0.6+0.4*np.sin(2*np.pi*0.13*t+1)*np.sin(2*np.pi*0.07*t)
wind = bp(rng.standard_normal((N, 2)), 250, 1800)*gust[:, None]
wind = wind/np.abs(wind).max()*env([(0, db(-34)), (9.8, db(-34)), (10.3, db(-27)), (22, db(-27)), (25, db(-40))])[:, None]
wob = 1+0.03*np.sin(2*np.pi*1.7*t)
ph = 2*np.pi*np.cumsum(32*wob)/SR
eng = (np.sin(ph)+0.5*np.sin(2*ph)+0.25*np.sin(3*ph+0.3)+0.15*lp(rng.standard_normal(N), 200)*6)
eng = lp(eng, 300)*env([(0, db(-26)), (5, db(-29)), (22, db(-29)), (25, db(-45))])
eng = np.stack([eng, eng], 1)/1.6

# ---- small bells (synth): jingle bursts when goat moves
def bell(dur=0.35, f0=None):
    n = int(dur*SR); tt = np.arange(n)/SR; f0 = f0 or rng.uniform(2600, 4200)
    s = sum(np.sin(2*np.pi*f0*r*tt+rng.uniform(0, 6))*np.exp(-tt*(9+4*i))/(i+1) for i, r in enumerate([1, 1.51, 2.12, 2.76]))
    return s*np.minimum(1, tt/0.002)
bells = np.zeros((N, 2))
def jingle(t0, t1, rate, lvl):
    tc = t0
    while tc < t1:
        k = int(tc*SR); b = bell()*lvl*rng.uniform(0.5, 1); pan = rng.uniform(0.3, 0.7)
        m = min(len(b), N-k); bells[k:k+m, 0] += b[:m]*(1-pan); bells[k:k+m, 1] += b[:m]*pan
        tc += rng.exponential(1/rate)
jingle(5.6, 9.6, 9, db(-30))    # waving at windshield (muffled later)
jingle(10.2, 17.2, 7, db(-26))  # swaying at window
jingle(18.6, 19.6, 6, db(-30))
bells[:int(10*SR)] = lp(bells[:int(10*SR)], 2500)*1.4

# ---- foley: tin can tap when taken (~18.3 s), glove rustle
fol = np.zeros((N, 2))
def put(sig, t0, pan=0.5):
    k = int(t0*SR); m = min(len(sig), N-k); fol[k:k+m, 0] += sig[:m]*(1-pan); fol[k:k+m, 1] += sig[:m]*pan
n = int(0.5*SR); tt = np.arange(n)/SR
tink = sum(np.sin(2*np.pi*f*tt)*np.exp(-tt*d) for f, d in [(1870, 18), (3120, 25), (4410, 30)])*db(-24)
put(tink, 18.35, 0.6)
rus = bp(rng.standard_normal(int(0.6*SR)), 1500, 6000)*np.hanning(int(0.6*SR))*db(-34)
put(rus, 17.2, 0.6); put(rus, 21.0, 0.6)
# end chime with greeting
n = int(3.0*SR); tt = np.arange(n)/SR
chime = sum(np.sin(2*np.pi*f*tt)*np.exp(-tt*1.6)/(i+1) for i, f in enumerate([1046.5, 1568, 2093, 2637]))*db(-24)
put(chime, 22.35, 0.45); put(chime*0.6, 22.75, 0.55)

mix = carol + wind + eng + bells + fol
mix /= max(1e-9, np.abs(mix).max())/0.9
wavfile.write(K+'/mix_pre.wav', SR, (mix*32767).astype(np.int16))
print('ok', np.abs(mix).max())
