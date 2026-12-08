import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from render5 import *
f = tomorrow_bg(5.0, 0.0) * 0.9
f = f * vignette(0.65) + GRAPHITE * (1 - vignette(0.65)) * 0.6
f = over(f, logo_frame(130, None), 540, 230, 1.0)
f = over(f, text_img('DISCORD', 'oswald', 200, 'Bold', 10), 540, 470, 1.0, shadow=0.7)
f = over(f, text_img('ВЖЕ ЗАВТРА', 'oswald', 150, 'Bold', 6, CRIMSON_T), 540, 650, 1.0, shadow=0.7)
f[745:751, 400:680] = CRIMSON
f = over(f, text_img('СПІЛЬНОТА AZOVSTAL DAYZ', 'inter', 36, 'SemiBold', 8, (210, 214, 218)), 540, 800, 1.0)
f = over(f, comment_card(0), 330, 990, 1.0, scale=0.85)
f = over(f, comment_card(1), 760, 1150, 1.0, scale=0.85)
a, hx, sm = R4.hero_img('celebrate')
s = 1.2
im = Image.fromarray((a * 255).astype(np.uint8), 'RGBA'); im = im.resize((int(im.width * s), int(im.height * s)), Image.LANCZOS)
aa = np.asarray(im, np.float32) / 255
h, w = aa.shape[:2]; x0 = int(540 - hx * s); y0 = H + 20 - h
xa, xb = max(0, x0), min(W, x0 + w); ya = max(0, y0)
sub = aa[ya - y0:H - y0, xa - x0:xb - x0]
f[ya:H, xa:xb] = f[ya:H, xa:xb] * (1 - sub[..., 3:]) + sub[..., :3] * sub[..., 3:]
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{WD}/out5/cover.jpg", quality=95)
print('ok')
