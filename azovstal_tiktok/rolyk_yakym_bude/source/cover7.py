import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from render7 import *
f = split_bg(2.0).copy()
# a few real comments, blurred-back layer
cards = [(LEFT[0], 260, 1010, -4), (RIGHT[0], 790, 960, 3), (LEFT[1], 250, 1180, 3), (RIGHT[1], 820, 1150, -3),
         (LEFT[2], 230, 1330, -2), (RIGHT[2], 850, 1320, 2)]
for (n, c), x, y, ang in cards:
    im = card(n, c, 430, 28, (120, 150, 190) if x < 540 else CRIMSON_T).rotate(ang, expand=True, resample=Image.BICUBIC)
    f = over(f, im, x, y, 0.92, shadow=0.6)
f = f * 0.85
f = over(f, text_img('AZOVSTAL DAYZ  ·  COMMUNITY VOICE', 'inter', 34, 'SemiBold', 8, (210, 214, 218)), 540, 140, 1.0, shadow=0.7)
f[185:191, 400:680] = CRIMSON
f = over(f, text_img('ОДИН СЕРВЕР.', 'oswald', 150, 'Bold', 6), 540, 330, 1.0, shadow=0.85)
f = over(f, text_img('ТИСЯЧІ', 'oswald', 230, 'Bold', 8, CRIMSON_T), 540, 560, 1.0, shadow=0.85)
f = over(f, text_img('ПОГЛЯДІВ.', 'oswald', 170, 'Bold', 8, CRIMSON_T), 540, 760, 1.0, shadow=0.85)
a, hx, sm = R6.hero_img('think')
s = 1.15
im = Image.fromarray((a * 255).astype(np.uint8), 'RGBA'); im = im.resize((int(im.width * s), int(im.height * s)), Image.LANCZOS)
aa = np.asarray(im, np.float32) / 255
h, w = aa.shape[:2]; x0 = int(540 - hx * s); y0 = H + 20 - h
xa, xb = max(0, x0), min(W, x0 + w); ya = max(0, y0)
sub = aa[ya - y0:H - y0, xa - x0:xb - x0]
f[ya:H, xa:xb] = f[ya:H, xa:xb] * (1 - sub[..., 3:]) + sub[..., :3] * sub[..., 3:]
f = f * vignette(0.5) + f * (1 - vignette(0.5)) * 0.6
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{WD}/out7/cover.jpg", quality=95)
print('ok')
