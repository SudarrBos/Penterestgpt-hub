import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from render8 import *

_, c1 = camera(0.7)
A = world('field').render(c1, W, H, 0.7)
_, c2 = camera(29.6)
c2.roll = 0; c2.yaw = -15; c2.pitch = 2; c2.hfov = 50
B = world('road').render(c2, W, H, 29.6, extras(29.6))
yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
m = (xx > 540 + (yy - 1100) * 0.18).astype(np.float32)[..., None]
f = A * (1 - m) + B * m
edge = np.abs(xx - (540 + (yy - 1100) * 0.18)) < 5
f[edge] = REDF
vig, _, _ = post_bank(W, H)
f = f * vig + DARK * (1 - vig) * 0.5
top = np.clip(1 - yy / 900, 0, 1)[..., None]
f = f * (1 - 0.55 * top)
f = over(f, text_img('ЛОГІКА', 'oswald', 190, 'Bold', 8, WHITE), 540, 250, 1.0, shadow=0.9)
f = over(f, text_img('DAYZ', 'oswald', 230, 'Bold', 10, RED), 540, 470, 1.0, shadow=0.9)
f = over(f, text_img('60 ГРАВЦІВ', 'oswald', 76, 'Bold', 3, WHITE), 260, 700, 1.0, shadow=0.9)
f = over(f, text_img('VS', 'oswald', 76, 'Bold', 3, RED), 540, 700, 1.0, shadow=0.9)
f = over(f, text_img('5 ГРАВЦІВ', 'oswald', 76, 'Bold', 3, WHITE), 815, 700, 1.0, shadow=0.9)
im = mascot_img('hero3', 'surprise', 900)
f = over(f, im, 330, H + 20 - im.height / 2, 1.0, shadow=0.6)
f = over(f, text_img('AZOVSTAL DAYZ  ·  MEMES #001', 'inter', 30, 'Bold', 6, WHITE), 540, 800, 0.9, shadow=0.7)
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{OUT}/AZOVSTAL_MEMES_001_COVER.png")
print('ok')
