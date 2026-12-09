import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from render9 import *
f = grad_bg(COLD, np.array([150, 160, 175], np.float32) / 255, 0.22).copy()
f = bar(f, 538, 980, 4, 940, WHITE, 0.2)
f = f * 0.9
f = over(f, char_img('hero2', 'crossed', 900), 285, H + 30 - 450, 1.0, shadow=0.6)
f = over(f, char_img('hero3', 'smug', 900), 805, H + 30 - 450, 1.0, shadow=0.6)
yy = np.linspace(0, 1, H, dtype=np.float32)[:, None, None]
f = f * (1 - 0.5 * np.clip(1 - yy / 0.5, 0, 1))
f = over(f, logo_frame(150), 540, 170, 1.0)
f = over(f, text_img('ДВА', 'oswald', 230, 'Bold', 8, WHITE), 540, 380, 1.0, shadow=0.9)
f = over(f, text_img('СЕРВЕРИ', 'oswald', 190, 'Bold', 8, WHITE), 540, 580, 1.0, shadow=0.9)
f = bar(f, 420, 690, 240, 8, RED)
f = over(f, badge_img('1PP', 110), 360, 810, 1.0)
f = over(f, text_img('|', 'oswald', 120, 'Bold', 0, RED), 540, 806, 1.0)
f = over(f, badge_img('3PP', 110), 720, 810, 1.0)
f = over(f, text_img('AZOVSTAL DAYZ  ·  АНОНС', 'inter', 32, 'Bold', 8, STEEL), 540, 930, 1.0, shadow=0.7)
f = f * VIG0 + DARK * (1 - VIG0) * 0.5 if 'VIG0' in globals() else f
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{OUT}/cover.png")
print('ok')
