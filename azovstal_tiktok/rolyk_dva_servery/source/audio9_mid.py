import render9 as R9
ACC = R9.ACCENTS
mus = np.zeros((2, N))
B = 60 / 96
# minor progression Dm Bb F C (low, dark)
prog = [[73.42, 110.0, 146.83, 174.61], [58.27, 87.31, 116.54, 174.61], [87.31, 130.81, 174.61, 220.0], [65.41, 98.0, 130.81, 196.0]]
pad = np.zeros(N); sub = np.zeros(N)
c = 0
while c * B * 4 < DUR:
    a = c * B * 4; b = a + B * 4
    g = env(a, min(b + 0.05, DUR), 0.08, 0.12)
    for n0 in prog[c % 4]:
        pad += sum(saw(n0 * dd, r_) for dd, r_ in [(1, 0), (1.004, .3), (0.996, .6)]) * g
    sub += np.sin(2 * np.pi * prog[c % 4][0] * t) * g
    c += 1
partA = env(0, T_DIFF, 0.3, 0.05)
partB = env(T_ANN, DUR, 0.25, 1.5)
mus += np.stack([lp(pad, 900), np.roll(lp(pad, 900), 240)]) * (partA * 0.022 + partB * 0.03)
# pulsing sub bass (8ths), stronger in part B
pulse = np.zeros(N)
k = 0; tb = 0.0
while tb < DUR:
    n_ = int(B / 2 * SR); tt_ = np.arange(n_) / SR
    place_m = np.exp(-tt_ * 7)
    i = int(tb * SR); j = min(N, i + n_); pulse[i:j] += place_m[:j - i]
    tb += B / 2; k += 1
mus += st(sub * pulse) * (partA * 0.20 + partB * 0.34)
# percussion: restrained
k = 0; tb = 0.0
while tb < DUR - 0.5:
    inA = tb < T_DIFF - 0.3 and tb > 0.2
    inB = T_ANN + 0.4 < tb < T_LOGO
    if inA or inB:
        if k % 4 == 0 or (inB and k % 4 == 2):
            place(mus, st(kick()), tb, 0.55 if inA else 0.85)
        if k % 4 == 2 and inA and tb > T_1PP:
            place(mus, st(clap(k), 0.1), tb, 0.18)
        if inB and k % 4 == 2:
            place(mus, st(clap(k), 0.1), tb, 0.26)
        place(mus, st(hat(k + 7, 0.04), 0.3 * (1 if k % 2 else -1)), tb + B / 2, 0.06 if inA else 0.09)
    tb += B; k += 1
# tension build in VS: toms + riser
for kk in range(6):
    tt0 = T_VS + kk * B / 2
    n_ = int(0.4 * SR); tt_ = np.arange(n_) / SR
    tom = np.sin(2 * np.pi * np.cumsum(90 + 60 * np.exp(-tt_ * 20)) / SR) * np.exp(-tt_ * 8)
    place(mus, st(tom, 0.3 * (-1) ** kk), tt0, 0.35 + 0.05 * kk)
rn = int((T_DIFF - T_VS) * SR); rt = np.arange(rn) / SR
place(mus, st(bp(noise(rn), 600, 5000) * (rt / rt[-1]) ** 2.5), T_VS, 0.12)
mus = mus * 0.85 + conv(mus, reverb_ir(2.8, 2.0)) * 0.25
# ---- TAPE STOP at the joke: music pitches down to silence
i0, i1 = int((T_DIFF - 0.02) * SR), int((T_DIFF + 0.45) * SR)
L = i1 - i0
spd = np.linspace(1, 0, L) ** 1.3
pos = i0 + np.cumsum(spd)
for ch in range(2):
    seg = np.interp(pos, np.arange(N), mus[ch])
    mus[ch, i0:i1] = seg * np.linspace(1, 0.3, L)
mus[:, i1:int(T_ANN * SR)] = 0
# stinger hits for the announcement section
def hit(d=2.0, f0=34):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    x = np.sin(2 * np.pi * np.cumsum(f0 + 90 * np.exp(-tt_ * 8)) / SR) * np.exp(-tt_ * 1.4)
    x += 0.5 * lp(noise(n_), 700) * np.exp(-tt_ * 4) + 0.25 * hp(noise(n_), 3500) * np.exp(-tt_ * 14)
    return np.tanh(x * 1.8)

sfx = np.zeros((2, N))
def whoosh(d=0.6, seed=0, f1=250, f2=3500):
    r = np.random.default_rng(seed); n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return bp(r.standard_normal(n_), f1, f2) * np.sin(np.pi * tt_ / d) ** 3
def tick(f0=2200, d=0.09):
    n_ = int(d * SR); tt_ = np.arange(n_) / SR
    return (np.sin(2 * np.pi * f0 * tt_) * 0.6 + hp(noise(n_), 3000) * 0.4) * np.exp(-tt_ * 55)
def low_thump():
    n_ = int(0.35 * SR); tt_ = np.arange(n_) / SR
    return np.sin(2 * np.pi * np.cumsum(60 + 80 * np.exp(-tt_ * 25)) / SR) * np.exp(-tt_ * 12)
for at, kind in ACC:
    if kind == 'tick':
        place(sfx, st(tick()), at, 0.3); place(sfx, st(low_thump()), at, 0.4)
    elif kind == 'soft':
        place(sfx, st(tick(1600, 0.06)), at, 0.22)
    elif kind == 'whoosh':
        place(sfx, st(whoosh(0.55, int(at * 13))), at, 0.35)
    elif kind == 'impact':
        place(sfx, st(hit(1.6, 40)), at, 0.75)
    elif kind == 'sting':
        n_ = int(0.5 * SR); tt_ = np.arange(n_) / SR
        x = sum(2 * ((fq * tt_) % 1) - 1 for fq in (146.8, 155.6, 220.0))
        place(sfx, st(lp(x, 2000) * np.exp(-tt_ * 6)), at, 0.18)
    elif kind == 'stop':
        n_ = int(0.5 * SR); tt_ = np.arange(n_) / SR
        place(sfx, st(np.sin(2 * np.pi * np.cumsum(420 * np.exp(-tt_ * 4)) / SR) * np.exp(-tt_ * 4) * 0.4), at, 0.35)
    elif kind == 'boom':
        place(sfx, st(hit(2.6, 30)), at, 1.0)
    elif kind == 'hit':
        place(sfx, st(hit(1.4, 38)), at, 0.55)
    elif kind == 'logo':
        # AZOVSTAL sound logo: sub boom + metallic shimmer + resolved chord swell
        place(sfx, st(hit(2.8, 28)), at + 0.02, 0.9)
        n_ = int(1.8 * SR); tt_ = np.arange(n_) / SR
        sh = sum(np.sin(2 * np.pi * fq * tt_ + k) * np.exp(-tt_ * (2.5 + k)) for k, fq in enumerate([1174.7, 1760.0, 2349.3, 2793.8]))
        place(sfx, st(sh, 0.2), at + 0.45, 0.10)
        ch = sum(2 * ((fq * tt_ * dd) % 1) - 1 for fq in (146.83, 220.0, 293.66, 349.23) for dd in (1, 1.004))
        place(sfx, st(lp(ch, 1600) * np.minimum(1, tt_ / 0.4) * np.exp(-tt_ * 1.2)), at + 0.3, 0.06)
# cinematic swell into the announcement + flash
rn = int(0.9 * SR); rt = np.arange(rn) / SR
place(sfx, st(bp(noise(rn), 400, 6000) * (rt / rt[-1]) ** 3), T_ANN - 0.9, 0.18)
place(sfx, st(hit(2.2, 36)), T_ANN, 0.7)
sfx = sfx * 0.85 + conv(sfx, reverb_ir(1.8, 2.5, 5)) * 0.2
