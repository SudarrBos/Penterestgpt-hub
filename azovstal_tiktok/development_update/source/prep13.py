"""Crops of the real Discord / TikTok screenshots for video 13. Avatars with real faces are blurred."""
from PIL import Image, ImageDraw, ImageFilter
D = "/tmp/claude-0/s/971302904775/scratchpad/assets/c13"
K = 1320 / 921  # screenshot px per displayed px


def blur_circle(im, cx, cy, r, sigma=14):
    cx, cy, r = cx * K, cy * K, r * K
    box = (int(cx - r - 4), int(cy - r - 4), int(cx + r + 4), int(cy + r + 4))
    reg = im.crop(box).filter(ImageFilter.GaussianBlur(sigma))
    m = Image.new('L', reg.size, 0)
    ImageDraw.Draw(m).ellipse([4, 4, reg.width - 4, reg.height - 4], fill=255)
    im.paste(reg, box[:2], m.filter(ImageFilter.GaussianBlur(1.5)))


def crop(src, box, out, blurs=()):
    im = Image.open(f"{D}/src/{src}").convert('RGB')
    for b in blurs:
        blur_circle(im, *b)
    x0, y0, x1, y1 = box
    im.crop((int(x0 * K), int(y0 * K), int(x1 * K), int(y1 * K))).save(f"{D}/cards/{out}.png")


# Discord chat
crop('chat_b.png', (18, 1360, 900, 1505), 'dc_dixen')
crop('chat_c.png', (18, 950, 600, 1110), 'dc_voretti')
# welcome bot: "Нас уже 109!"
crop('wel109.png', (145, 930, 890, 1745), 'wel109_card')
crop('wel109.png', (160, 1425, 420, 1485), 'wel109_txt')
# proposals forum (real posts, reactions as they are)
crop('prop_b.png', (25, 706, 896, 1050), 'prop_niko')
crop('prop_b.png', (25, 380, 896, 678), 'prop_events')
crop('prop_b.png', (25, 1078, 896, 1460), 'prop_build')
crop('prop_a.png', (25, 690, 896, 1074), 'prop_car')
# TikTok comments (only text parts, no meme pictures with real people)
crop('tt3.png', (10, 750, 600, 845), 'tt_top')
crop('tt1.png', (10, 1062, 600, 1150), 'tt_kosher', [(62, 1107, 40)])
crop('tt1.png', (10, 1232, 900, 1500), 'tt_wait')
crop('tt6.png', (10, 1285, 600, 1375), 'tt_mars')
crop('tt6.png', (10, 1510, 600, 1600), 'tt_tush')
crop('tt6.png', (100, 755, 905, 1150), 'tt_concept')
print('ok')
