import sys, numpy as np
from scipy.io import wavfile
def iv(p, th=-38, gap=0.18):
    sr, x = wavfile.read(p); x = x.astype(np.float32) / 32768
    if x.ndim > 1: x = x.mean(1)
    h = int(sr * 0.01); n = len(x) // h
    r = np.array([np.sqrt((x[i*h:(i+1)*h]**2).mean()) + 1e-9 for i in range(n)])
    db = 20 * np.log10(r); on = db > th
    out = []; i = 0
    while i < n:
        if on[i]:
            j = i
            while j < n and on[j]: j += 1
            out.append([i*0.01, j*0.01]); i = j
        else: i += 1
    m = []
    for a, b in out:
        if m and a - m[-1][1] < gap: m[-1][1] = b
        else: m.append([a, b])
    return [(round(a,2), round(b,2)) for a, b in m if b - a > 0.05]
if __name__ == '__main__':
    tot = 0
    for p in sys.argv[1:]:
        v = iv(p); tot += v[-1][1] - v[0][0]; print(p.split('/')[-1], v)
    print('speech span total', round(tot,2), 'at 1.12:', round(tot/1.12,2))
