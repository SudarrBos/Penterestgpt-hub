from render14 import *
# TikTok cover: no character faces; everything inside the safe zone and the 3:4 profile-grid crop (y 240..1680)
big, bg = vid('B', 4.0)
f = grad_bg(REDF, 1600, 0.22).copy()
f = f * 0.55 + bg * 0.45 * 0.5
f = dust(f, 3.0, 60, 8, 0.25)
f = over(f, a_logo(150), 540, 345, shadow=0.8)
f = over(f, fit(T('НАШІ ВІДЕО', 118, WHITE, tracking=8), 540, 520), 540, 520, shadow=0.8)
f = over(f, fit(T('БЛОКУЮТЬ', 160, RED, tracking=10), 540, 665), 540, 665, shadow=0.8)
f = glow_disc(f, 540, 960, 420, REDF, 0.10)
f = over(f, vid_panel(big), 540, 965, scale=0.98, shadow=0.9)
f = over(f, pill('РЕАЛЬНИЙ ЗАПИС  ·  PROJECT ZERO В DAYZ', 24, (16, 18, 22, 230), (220, 223, 228), RED + (255,), 'inter', 'Bold', 3), 540, 1218, shadow=0.5)
f = over(f, fit(metal_text('PROJECT ZERO', 104, tracking=10), 540, 1340), 540, 1340, shadow=0.8)
f = over(f, pill('БІЛЬШЕ НЕ КОНЦЕПТ', 46, RED + (255,), WHITE, None, 'oswald', 'Bold', 4, 34), 540, 1465, shadow=0.7)
f = f * VIG_C if 'VIG_C' in globals() else f
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{OUT}/AZOVSTAL_DEVELOPMENT_UPDATE_14122026_COVER.png")
print('ok')
