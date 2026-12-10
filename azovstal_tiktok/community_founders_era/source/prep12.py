"""Crops of the real Discord screenshots for video 12. Avatars with real faces are blurred (owner's request)."""
from PIL import Image, ImageDraw, ImageFilter
D = "/tmp/claude-0/s/971302904775/scratchpad/assets/c12"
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


# chat 1: FLIP FLAP question, role announcement header
crop('chat1.png', (18, 592, 600, 692), 'msg_flip', [(75, 640, 44)])
crop('chat1.png', (18, 1585, 905, 1772), 'ann_a')
# chat 2: announcement body, Doogle, Roy, Stas
crop('chat2.png', (18, 262, 905, 745), 'ann_b')
crop('chat2.png', (18, 772, 800, 888), 'msg_doogle', [(75, 827, 44)])
crop('chat2.png', (18, 900, 600, 1012), 'msg_roy')
crop('chat2.png', (18, 1250, 470, 1400), 'msg_stas', [(75, 1295, 44)])
# chat 3: Sprite4660
crop('chat3.png', (18, 905, 875, 1052), 'msg_sprite', [(75, 953, 44), (161, 1105, 20)])
# welcome: "Нас уже 57!" (thumbnail of the new member blurred)
crop('wel57.png', (145, 930, 890, 1745), 'wel57_card', [(780, 1050, 80)])
crop('wel57.png', (160, 1428, 520, 1482), 'wel57_txt', [(780, 1050, 80)])
# roles
crop('roles.png', (25, 1765, 896, 1893), 'role_row')
# devlog
crop('dev1.png', (18, 255, 905, 1482), 'devlog')
im = Image.open(f"{D}/src/chips.jpg").convert('RGB'); im.save(f"{D}/cards/chips.png")
# blurred welcome wall for the counter background
ws = []
for n in ['wel53', 'wel54', 'wel55', 'wel56', 'wel57']:
    w = Image.open(f"{D}/src/{n}.png").convert('RGB').crop((150, 340, 1290, 2560)).filter(ImageFilter.GaussianBlur(9))
    ws.append(w)
wall = Image.new('RGB', (ws[0].width, sum(w.height for w in ws)))
y = 0
for w in ws:
    wall.paste(w, (0, y)); y += w.height
wall.save(f"{D}/cards/wall.jpg", quality=90)
print('ok')
