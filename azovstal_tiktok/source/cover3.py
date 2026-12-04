import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from render3 import *
f = render_scene('soldier', 10.5, 0.7)
f = grade(f, **GRADES['soldier'])
v = vignette(0.65); f = f * v + GRAPHITE * (1 - v) * 0.6
yy = np.arange(H, dtype=np.float32)[:, None, None]
f *= 1 - 0.55 * np.exp(-((yy - 520) / 420) ** 2)
f = over(f, text_img('ЧОМУ', 'oswald', 170, 'Bold', 12), 540, 380, 1.0, shadow=0.7)
f = over(f, text_img('ТАК ДОВГО?', 'oswald', 150, 'Bold', 8, CRIMSON_T), 540, 560, 1.0, shadow=0.7)
f[668:673, 480:600] = CRIMSON
f = over(f, logo_frame(110, None), 540, 760, 1.0)
f = over(f, text_img('AZOVSTAL DAYZ  ·  ВІДПОВІДЬ КОМАНДИ', 'inter', 30, 'Medium', 6, (200, 205, 210)), 540, 880, 1.0, shadow=0.7)
f = over(f, text_img('Художня візуалізація · не є ігровим процесом', 'inter', 24, 'Regular', 1, (200, 205, 210)), 540, 1800, 0.5)
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{WD}/out3/cover.jpg", quality=95)
print('ok')
