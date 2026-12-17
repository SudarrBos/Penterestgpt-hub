import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ['VAR'] = 'A'
from render22 import *
from render22 import _stroke_text
t = SH[4][1] + 1.2  # walk shot: santa zombie approaching campfire
n, u, D = shot_at(t)
im = camp_scene(t, chat=0)
d = ImageDraw.Draw(im)
p = dict(flip=True, hat=True, eyes=1.0, th_b=100, sh_b=95, th_f=80, sh_f=95, ua_f=60, fa_f=10, ua_b=95, fa_b=100, lean=-4, phone=(120, 170, 255))
zrig.zombie(d, 900, 1400, 1.25, p, LC, warm=0.25)
f = cam(im, 600, 1150, 1.22)
f = warm_glow(f, 540, 1330, 340, 0.25)
f = snowfall(f, 3.0, 120, 0.7)
f = vignette(f)
f = title(f, 'ЗОМБІ', 'У ВІДПУСТЦІ', 10, 0, 99, 360, AMB, 120)
tx = _stroke_text('БЕТА-ТЕСТ 25.12.2026', 72, (250, 250, 250), 7)
f = over(f, fit(tx, 540, 1640), 540, 1640, 1.0)
Image.fromarray(f if f.dtype == np.uint8 else (np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{WD}/out22A/cover.png")
