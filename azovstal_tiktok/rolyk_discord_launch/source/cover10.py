import numpy as np
from PIL import Image
from render10 import *
f = grad_bg(REDF, 1650, 0.34, BLUF, 520, 0.22).copy()
f = dust(f, 3.0, 90, 8, 0.35)
f = glow_disc(f, 380, 230, 150, REDF, 0.2); f = glow_disc(f, 700, 230, 150, BLUF, 0.35)
f = over(f, a_logo(180), 380, 230, shadow=0.7); f = over(f, dc_badge(180), 700, 230, shadow=0.7)
f = over(f, T('×', 70, SILVER, 'inter', 'Bold', 0), 540, 226, 0.8)
f = over(f, metal_text('DISCORD', 250, tracking=10), 540, 480, shadow=0.85)
f = over(f, T('ВІДКРИТО', 210, RED, tracking=10), 540, 700, shadow=0.85)
f = bar(f, 540 - 300, 830, 600, 6, WHITE, 0.5)
f = over(f, T('ОФІЦІЙНА СПІЛЬНОТА AZOVSTAL DAYZ', 32, SILVER, 'inter', 'Bold', 6), 540, 885, shadow=0.4)
f = over(f, char_img('laugh', 860), 540, H + 30 - 430, shadow=0.5)
f = f * frame.__globals__.get('VIG', 1) if False else f
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{OUT}/oblozhka.png")
print('ok')
