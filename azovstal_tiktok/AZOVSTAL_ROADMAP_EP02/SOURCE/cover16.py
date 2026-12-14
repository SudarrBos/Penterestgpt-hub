"""AZOVSTAL ROADMAP EP02 cover: built on a real frame of the new AZOVSTAL main menu (v_b0a9, 7.6 s).
Same typography / numbering / palette as EP01; everything inside the safe zone and the 3:4 crop (y 240..1680)."""
import sys
from render16 import *
from PIL import ImageEnhance
DST = f"{OUT}/AZOVSTAL_ROADMAP_EP02_COVER.png"
src = Image.open(f"{WD}/ep02/shots/S03/0032.jpg").convert('RGB')      # main menu: ГРАТИ / НАЛАШТУВАННЯ / ВИЙТИ
# background: same frame, blurred and dark
bg = src.resize((96, 48), Image.BILINEAR).filter(ImageFilter.GaussianBlur(3)).resize((H * 2, H), Image.BILINEAR).crop((H - W // 2, 0, H + W // 2, H))
f = dark(grade(np.asarray(bg, np.float32) / 255, 0.4, 1.0) * 0.55 + BLACK * 0.6, 0.55)
yy = np.arange(H, dtype=np.float32)[:, None, None]
f = f * (1 - 0.35 * np.exp(-((yy - 560) / 380) ** 2))
# real menu panel
PW2, PH2 = 860, 542
cx, cy, w = 300, 172, 430
h = w * PH2 / PW2
v = src.resize((PW2, PH2), Image.LANCZOS, box=(cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2)).filter(ImageFilter.UnsharpMask(1.6, 70, 2))
a = grade(np.asarray(v, np.float32) / 255, 0.85, 1.12, (0.97, 1.0, 1.03))
f = over(f, panel(a, PW2, PH2, 16), 540, 1095, shadow=0.9)
f = over(f, label('РЕАЛЬНИЙ КАДР  ·  ГОЛОВНЕ МЕНЮ AZOVSTAL'), 540, 1400, shadow=0.4)
f = glow_disc(f, 540, 330, 200, np.array([0.78, 0.82, 0.9], np.float32), 0.08)
f = over(f, logo_frame(150), 540, 330, shadow=0.6)
f = over(f, fit(T('AZOVSTAL ROADMAP', 56, COLD, 'oswald', 'Light', 22), 540, 470), 540, 470, shadow=0.7)
f = over(f, metal_text('02', 300, 'oswald', 'SemiBold', 10), 540, 640, shadow=0.85)
f = hline(f, 540, 800, 150, 1.0, ACC_RED, 4)
f = over(f, fit(T('DAYZ.  НОВИЙ ПОГЛЯД.', 76, COLD, 'oswald', 'Medium', 10), 540, 1515), 540, 1515, shadow=0.8)
r = np.random.default_rng(5)
f = f + r.standard_normal((H, W, 1)).astype(np.float32) * 0.012
Image.fromarray((np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)).save(DST)
print(DST)
