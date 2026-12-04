import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from render import *
A = get('A')
f = A.render(5.0)
f = grade(f, **GRADES['A'])
f = f * vignette(0.65) + GRAPHITE * (1 - vignette(0.65)) * 0.6
yy = np.arange(H, dtype=np.float32)[:, None, None]
f *= 1 - 0.55 * np.exp(-((yy - 560) / 420) ** 2)
f = f + GRAIN_ if False else f
f = over(f, logo_frame(420, None), 540, 410, 1.0)
f = over(f, text_img('AZOVSTAL DAYZ', 'oswald', 120, 'SemiBold', 14), 540, 700, 1.0, shadow=0.7)
f = over(f, text_img('НОВА ЕРА ВИЖИВАННЯ', 'interd', 48, 'SemiBold', 12, (200, 205, 210)), 540, 808, 1.0, shadow=0.7)
f[858:863, 505:575] = CRIMSON
f = over(f, text_img('VANILLA+  ·  PVP  ·  NO TRADER', 'oswald', 46, 'Medium', 8, (200, 205, 210)), 540, 905, 1.0, shadow=0.7)
f = over(f, text_img('СКОРО', 'oswald', 64, 'Medium', 30, CRIMSON_T), 540, 975, 1.0, shadow=0.7)
f = over(f, text_img('Художня візуалізація · не є ігровим процесом', 'inter', 24, 'Regular', 1, (200, 205, 210)), 540, 1800, 0.5)
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{WD}/out/cover.jpg", quality=95)
print('cover ok')
