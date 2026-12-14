"""AZOVSTAL ROADMAP cover template. Usage: python3 cover15.py [EP] [SUBTITLE] [out.png]
Everything sits inside the TikTok safe zone and the 3:4 profile-grid crop (y 240..1680)."""
import sys
from render15 import *
EP = sys.argv[1] if len(sys.argv) > 1 else '01'
SUB = sys.argv[2] if len(sys.argv) > 2 else 'НАШЕ БАЧЕННЯ DAYZ'
DST = sys.argv[3] if len(sys.argv) > 3 else f"{OUT}/AZOVSTAL_ROADMAP_EP{EP}_COVER.png"
f = land('C', 3.0, -0.05, rise=-40, fog_k=1.3)
f = dark(f, 0.30)
yy = np.arange(H, dtype=np.float32)[:, None, None]
f = f * (1 - 0.30 * np.exp(-((yy - 900) / 420) ** 2))          # calm dark field behind the type
f = glow_disc(f, 540, 470, 240, np.array([0.78, 0.82, 0.9], np.float32), 0.10)
f = over(f, logo_frame(210), 540, 470, shadow=0.6)
f = over(f, fit(T('AZOVSTAL ROADMAP', 66, COLD, 'oswald', 'Light', 22), 540, 700), 540, 700, shadow=0.7)
f = over(f, metal_text(EP, 430, 'oswald', 'SemiBold', 10), 540, 965, shadow=0.85)
f = hline(f, 540, 1195, 150, 1.0, ACC_RED, 4)
f = over(f, fit(T(SUB, 74, COLD, 'oswald', 'Medium', 10), 540, 1290), 540, 1290, shadow=0.8)
r = np.random.default_rng(5)
f = f + r.standard_normal((H, W, 1)).astype(np.float32) * 0.012
Image.fromarray((np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)).save(DST)
print(DST)
