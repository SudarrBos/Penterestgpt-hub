import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from render6 import *
t = 13.6
f = load_scene(t, t - T_LOAD)
f = f * vignette(0.65) + GRAPHITE * (1 - vignette(0.65)) * 0.6
f = np.asarray(Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(14)), np.float32) / 255 * 0.5
f = over(f, text_img('НАШ ПК', 'oswald', 230, 'Bold', 8, CRIMSON_T), 540, 330, 1.0, shadow=0.8)
f = over(f, text_img('У РЕЖИМІ', 'oswald', 120, 'Bold', 6), 540, 520, 1.0, shadow=0.8)
f = over(f, text_img('ВИЖИВАННЯ', 'oswald', 120, 'Bold', 6), 540, 650, 1.0, shadow=0.8)
f[735:741, 400:680] = CRIMSON
f = over(f, text_img('AZOVSTAL DAYZ  ·  ЯК ЙДЕ РОЗРОБКА', 'inter', 32, 'SemiBold', 6, (210, 214, 218)), 540, 790, 1.0, shadow=0.7)
a, hx, sm = hero_img('scream')
s = 1.25
im = Image.fromarray((a * 255).astype(np.uint8), 'RGBA'); im = im.resize((int(im.width * s), int(im.height * s)), Image.LANCZOS)
aa = np.asarray(im, np.float32) / 255
h, w = aa.shape[:2]; x0 = int(540 - hx * s); y0 = H + 20 - h
xa, xb = max(0, x0), min(W, x0 + w); ya = max(0, y0)
sub = aa[ya - y0:H - y0, xa - x0:xb - x0]
f[ya:H, xa:xb] = f[ya:H, xa:xb] * (1 - sub[..., 3:]) + sub[..., :3] * sub[..., 3:]
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{WD}/out6/cover.jpg", quality=95)
print('ok')
