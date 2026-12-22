import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from render23 import *
a = night_grade(src_at(39.6))     # rail zombies shot
f = compose(a, 1.08, 0, 0)
f = vignette(f)
f = over(f, tag_img(), 80 + tag_img().width / 2, 330, 0.95)
words1 = [['Перший', 0, 0, False], ['день', 0, 0, False], ['на', 0, 0, False], ['AZOVSTAL', 0, 0, True]]
im = caption_img(words1, 9)
f = over(f, im.resize((int(im.width * 1.32), int(im.height * 1.32)), Image.LANCZOS), W / 2, 1420, 1.0, shadow=0.5)
im2 = caption_img([['Я', 0, 0, False], ['вижив.', 0, 0, True], ['Цього', 0, 0, False], ['разу.', 0, 0, False]], 9)
f = over(f, im2.resize((int(im2.width * 1.1), int(im2.height * 1.1)), Image.LANCZOS), W / 2, 1560, 1.0, shadow=0.5)
f = grain(f, 7, 0.015)
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{OUT}/cover.png")
