import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from render21 import *
SHOTS.insert(0, (0.0, 66.55, 640, 'hook'))
f = footage(0.0)
f = over(f, ovl('AZOVSTAL DAYZ  ·  ВЛАСНА РОЗРОБКА'), 540, 290, 1.0)
f = over(f, big('ТАКТИЧНА ВЗАЄМОДІЯ', 92, 'SemiBold', 10), 540, 370, 1.0, shadow=0.8)
f = over(f, light('НОВИЙ РІВЕНЬ DAYZ', 44, LRED, 16), 540, 440, 1.0)
f = over(f, big('ДВЕРІ БЕЗ', 104, 'SemiBold', 12), 540, 1360, 1.0, shadow=0.8)
f = over(f, big('ОПУСКАННЯ ЗБРОЇ', 104, 'SemiBold', 12, (1.0, 0.62, 0.58)), 540, 1470, 1.0, shadow=0.8)
f = over(f, mouse_img(1.0), 400, 1590, 1.0, shadow=0.5)
f = over(f, text_img('+', 'oswald', 54, 'Light', 0, (168, 174, 183), pad=12), 490, 1590, 1.0)
f = over(f, key_img('F', 0.0), 580, 1590, 1.0, shadow=0.5)
f = over(f, card_tag('ПЛЕЙТЕСТ ПРОЙДЕНО'), 300, CARD_Y - CARD_H // 2 + 40, 1.0)
yy = np.arange(H, dtype=np.float32)[:, None, None]
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{OUT}/COVER.png")
print('ok')
