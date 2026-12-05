import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from render4 import *
f = grade(render_scene('hook', 1.0, 1.0), **GRADES['hook'])
v = vignette(0.65); f = f * v + GRAPHITE * (1 - v) * 0.6
yy = np.arange(H, dtype=np.float32)[:, None, None]
f *= 1 - 0.5 * np.exp(-((yy - 640) / 420) ** 2)
f = over(f, text_img('DAYZ.', 'oswald', 240, 'Bold', 10), 540, 520, 1.0, shadow=0.7)
f = over(f, text_img('НОВИЙ ПОГЛЯД', 'oswald', 130, 'Bold', 6, CRIMSON_T), 540, 720, 1.0, shadow=0.7)
f[812:818, 420:660] = CRIMSON
f = over(f, text_img('VANILLA+  ·  PVP  ·  NO TRADER', 'inter', 34, 'SemiBold', 8, (210, 214, 218)), 540, 870, 1.0, shadow=0.7)
f = over(f, logo_frame(110, None), 540, 300, 1.0)
a, hx, sm = hero_img('point')
s = 1.25
im = Image.fromarray((a * 255).astype(np.uint8), 'RGBA'); im = im.resize((int(im.width * s), int(im.height * s)), Image.LANCZOS)
aa = np.asarray(im, np.float32) / 255
h, w = aa.shape[:2]; x0 = int(560 - hx * s); y0 = H + 20 - h
xa, xb = max(0, x0), min(W, x0 + w); ya = max(0, y0)
sub = aa[ya - y0:H - y0, xa - x0:xb - x0]
f[ya:H, xa:xb] = f[ya:H, xa:xb] * (1 - sub[..., 3:]) + sub[..., :3] * sub[..., 3:]
f = over(f, text_img('Художня візуалізація · не є ігровим процесом', 'inter', 24, 'Regular', 1, (200, 205, 210)), 540, 150, 0.45)
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{WD}/out4/cover.jpg", quality=95)
print('ok')
