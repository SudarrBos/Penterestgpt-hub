import numpy as np, subprocess, sys, json
from PIL import Image, ImageDraw, ImageFont, ImageFilter
B = '/tmp/claude-0/s/971302904775/scratchpad/beta'
W, H, FPS = 1080, 1920, 60
BEAT = 60/90; T = 44*BEAT
CX = int(0.46*W); SW = int(0.80*W)          # TikTok safe zone (text centre / max width)
WIN = (0, 300, 1080, 1215)                   # gameplay window y0..y1
WY0, WY1 = 300, 1215; WH = WY1-WY0
UNB = '/tmp/claude-0/s/971302904775/scratchpad/fonts2/Unbounded-800.ttf'
UNB7 = '/tmp/claude-0/s/971302904775/scratchpad/fonts2/Unbounded-700.ttf'
INT = '/usr/share/fonts/opentype/inter/Inter-SemiBold.otf'
INTM = '/usr/share/fonts/opentype/inter/Inter-Medium.otf'
ease = lambda x: 0.0 if x <= 0 else 1.0 if x >= 1 else 1-(1-x)**3          # easeOutCubic
eio = lambda x: 0.0 if x <= 0 else 1.0 if x >= 1 else x*x*(3-2*x)
h = lambda b: b*BEAT

RAW = {k: np.load(f'{B}/raw_{k}.npy', mmap_mode='r') for k in json.load(open(f'{B}/raw_meta.json'))}
# shots: (v0, v1, key)
SHOTS = [(0, h(5), 'S1'), (h(5), h(11), 'S2'), (h(11), h(16), 'S3'), (h(16), h(21), 'S4'), (h(21), h(26), 'S5'),
         (h(26), h(30), 'S6'), (h(31), h(32), 'S7a'), (h(32), h(33), 'S7b'), (h(33), h(34), 'S7c'), (h(34), h(35), 'S7d'),
         (h(35), h(39)+0.5, 'S8')]

NEAREST = {'S3', 'S4', 'S5', 'S7a', 'S7b', 'S7c', 'S7d'}
def shot_img(key, p):
    a = RAW[key]; f = p*(len(a)-1); i = int(f); j = min(i+1, len(a)-1); k = f-i
    if key in NEAREST: k = 0.0
    fr = a[i].astype(np.float32)*(1-k)+a[j].astype(np.float32)*k
    return fr

def window(t):
    """returns (img float HxW of window region, alpha)"""
    act = [s for s in SHOTS if s[0] <= t < s[1]]
    if not act: return None
    v0, v1, key = act[0]; p = (t-v0)/(v1-v0)
    fr = shot_img(key, p)
    im = Image.fromarray(fr.astype(np.uint8))
    # slow push-in per shot + punch on the cut
    sc = 1.0+0.055*p+0.035*(1-ease((t-v0)/0.35))
    cw, ch = 720/sc, 610/sc; x0 = (720-cw)/2; y0 = (610-ch)/2+ (4 if key == 'S6' else 0)
    x0 = max(0.0, x0); y0 = max(0.0, min(y0, 610-ch))
    im = im.resize((W, WH), Image.LANCZOS, box=(x0, y0, min(720.0, x0+cw), min(610.0, y0+ch)))
    im = im.filter(ImageFilter.UnsharpMask(radius=1.6, percent=45, threshold=2))
    a = np.asarray(im, np.float32)
    # exposure dip on cuts
    dip = 1-0.55*(1-eio((t-v0)/0.12)) if v0 > 0 else 1
    return a*dip

# ------------- backdrop, vignette, snow, grain
yy = np.linspace(0, 1, H)[:, None, None]
BG = (np.array([18, 20, 23], np.float32)*(1-yy)+np.array([10, 11, 13], np.float32)*yy)*np.ones((1, W, 1), np.float32)
wy = np.arange(WH)[:, None]; wx = np.arange(W)[None, :]
edge = np.minimum(np.minimum(wy, WH-1-wy)/70, 1.0)**1.4      # soft top/bottom edges of the window
WMASK = edge[..., None].astype(np.float32)
Y, X = np.mgrid[0:H, 0:W]
VIG = (1-0.35*np.clip(np.sqrt(((X-W/2)/(W*0.62))**2+((Y-H/2)/(H*0.62))**2)-0.45, 0, 1)**1.6)[..., None].astype(np.float32)
rng = np.random.default_rng(3)
NS = 150; SX = rng.uniform(0, W, NS); SY = rng.uniform(0, H, NS); SV = rng.uniform(40, 120, NS); SR = rng.uniform(1.0, 3.2, NS); SD = rng.uniform(-25, 25, NS)
def snow(im, t, amt):
    if amt <= 0: return
    d = ImageDraw.Draw(im)
    x = (SX+SD*t+18*np.sin(t*0.7+SY))%W; y = (SY+SV*t)%H
    for i in range(NS):
        r = SR[i]; inwin = WY0 < y[i] < WY1
        al = int(amt*((60+45*(r/3.2)) if inwin else (10+22*(r/3.2))))
        d.ellipse((x[i]-r, y[i]-r, x[i]+r, y[i]+r), fill=(235, 240, 245, al))

# ------------- typography
_cache = {}
def text_img(txt, path, size, track=0.0, col=(245, 246, 248, 255)):
    key = (txt, path, size, round(track, 1), col)
    if key in _cache: return _cache[key]
    f = ImageFont.truetype(path, size)
    ws = [f.getlength(c) for c in txt]; tr = size*track
    tw = int(sum(ws)+tr*(len(txt)-1)); asc, desc = f.getmetrics()
    im = Image.new('RGBA', (tw+40, asc+desc+30), (0, 0, 0, 0)); d = ImageDraw.Draw(im); x = 20
    for c, w_ in zip(txt, ws): d.text((x, 12), c, font=f, fill=col); x += w_+tr
    _cache[key] = im; return im
def fit_size(txt, path, size, maxw=SW, track=0.02):
    f = ImageFont.truetype(path, size)
    w_ = sum(f.getlength(c) for c in txt)+size*track*(len(txt)-1)
    return size if w_ <= maxw else int(size*maxw/w_)
def paste(im, lay, cx, cy, alpha):
    if alpha <= 0.003: return
    if alpha < 1:
        lay = lay.copy(); a = np.asarray(lay.split()[3], np.float32)*alpha; lay.putalpha(Image.fromarray(a.astype(np.uint8)))
    im.alpha_composite(lay, (int(cx-lay.width/2), int(cy-lay.height/2)))
def line_anim(im, txt, path, size, cx, cy, t0, t1, col=(245, 246, 248, 255), rise=46):
    """mask-rise reveal with tracking settle; quick exit."""
    pin = ease((cy and (0)) or 0) if False else None
    p = ease((im_t-t0)/0.45); q = 1-eio((im_t-(t1-0.22))/0.22)
    if p <= 0 or q <= 0: return
    tr = 0.02+0.16*(1-p)
    lay = text_img(txt, path, size, tr, col)
    # clip mask: text rises from a baseline (revealed bottom->top)
    dy = (1-p)*rise - (1-q)*24
    a = p*q
    lw, lh = lay.size; y = int(cy-lh/2+dy)
    top = int(cy-lh/2); bottom = top+lh       # mask box at final position
    crop_top = max(0, top-y); crop_bot = min(lh, bottom-y)
    if crop_bot <= crop_top: return
    part = lay.crop((0, crop_top, lw, crop_bot))
    if a < 1:
        al = np.asarray(part.split()[3], np.float32)*a; part = part.copy(); part.putalpha(Image.fromarray(al.astype(np.uint8)))
    im.alpha_composite(part, (int(cx-lw/2), y+crop_top))

im_t = 0.0
WHITE = (245, 246, 248, 255); GREY = (150, 156, 164, 255); RED = (200, 30, 50, 255)
HEAD_Y = 1385   # centre of headline block (below the window, above TikTok UI)
def block(im, lines, t0, t1, size=70, gap=1.18, path=UNB, stagger=0.09, cy=HEAD_Y, cols=None):
    sizes = [fit_size(l, path, size) for l in lines]; s = min(sizes)
    n = len(lines); tot = (n-1)*s*gap
    for i, l in enumerate(lines):
        c = cols[i] if cols else WHITE
        line_anim(im, l, path, s, CX, cy-tot/2+i*s*gap, t0+i*stagger, t1, c)

def accent(im, t0, t1, cy):
    p = ease((im_t-t0-0.15)/0.5); q = 1-eio((im_t-(t1-0.22))/0.22)
    if p*q <= 0: return
    w_ = int(90*p); d = ImageDraw.Draw(im)
    d.rectangle((CX-w_/2, cy, CX+w_/2, cy+5), fill=(200, 30, 50, int(255*q)))

LOGO = Image.open('/home/user/Penterestgpt-hub/azovstal_tiktok/AZOVSTAL_CHRISTMAS_2026/REMOTION_PROJECT/public/logo.png').convert('RGBA')
def logo(w_):
    k = ('logo', w_)
    if k not in _cache: _cache[k] = LOGO.resize((w_, int(LOGO.height*w_/LOGO.width)), Image.LANCZOS)
    return _cache[k]
CLY = Image.open('/tmp/claude-0/s/971302904775/scratchpad/assets/discord_white.png').convert('RGBA')
def clyde(w_):
    k = ('cly', w_)
    if k not in _cache: _cache[k] = CLY.resize((w_, int(CLY.height*w_/CLY.width)), Image.LANCZOS)
    return _cache[k]
def numeral(im, txt, t0, t1, cy=WY0+WH*0.47):
    p = ease((im_t-t0)/0.5); q = 1-eio((im_t-(t1-0.2))/0.2)
    if p*q <= 0: return
    lay = text_img(txt, UNB, 380, 0.0)
    sc = 1.12-0.12*p
    lay = lay.resize((int(lay.width*sc), int(lay.height*sc)), Image.LANCZOS)
    paste(im, lay, CX, cy, 0.92*p*q)

def render(t):
    global im_t; im_t = t
    a = BG.copy()
    win = window(t)
    fin = eio((t-h(39))/0.6)
    if win is not None:
        wa = WMASK*(1-fin)
        if t < 0.9: wa = wa*eio(t/0.9)
        a[WY0:WY1] = a[WY0:WY1]*(1-wa)+win*wa
    a *= VIG
    a += np.random.default_rng(int(t*600)).normal(0, 3.2, (H, W, 1)).astype(np.float32)
    im = Image.fromarray(np.clip(a, 0, 255).astype(np.uint8)).convert('RGBA')
    snow(im, t, 0.55 if t < h(39) else 0.75)
    # small honest tag above the window
    tg = text_img('РЕАЛЬНИЙ ГЕЙМПЛЕЙ · ПЛЕЙТЕСТ AZOVSTAL', INT, 26, 0.12, GREY)
    paste(im, tg, CX, 252, eio((t-0.6)/0.6)*(1-eio((t-h(30))/0.25)) + eio((t-h(31))/0.2)*(1-eio((t-h(39))/0.3)))
    # titles
    block(im, ['НАСТАВ ЧАС', 'ВИПРОБУВАНЬ'], h(2), h(5), 78)
    block(im, ['AZOVSTAL —', 'ЗАКРИТЕ', 'БЕТА-ТЕСТУВАННЯ'], h(5), h(11), 64, cols=[GREY, WHITE, WHITE]); accent(im, h(5), h(11), 1530)
    numeral(im, '10', h(11), h(13)); numeral(im, '1', h(13), h(16))
    line_anim(im, '10 УЧАСНИКІВ.', UNB, fit_size('10 УЧАСНИКІВ.', UNB, 72), CX, HEAD_Y-48, h(11), h(16))
    line_anim(im, '1 ДЕНЬ.', UNB, fit_size('10 УЧАСНИКІВ.', UNB, 72), CX, HEAD_Y+48, h(13), h(16))
    block(im, ['ПОШУК ДЕФЕКТІВ'], h(16), h(21), 74)
    block(im, ['ПЕРЕВІРКА', 'ОПТИМІЗАЦІЇ', 'ТА СТАБІЛЬНОСТІ'], h(21), h(26), 66)
    block(im, ['ОСТАННІЙ ЕТАП', 'ПЕРЕД ПУБЛІЧНОЮ', 'БЕТОЮ'], h(26), h(30)+0.05, 66)
    block(im, ['РОЗІГРАШ', 'ВЖЕ ЗАПУЩЕНО', 'В DISCORD'], h(31), h(35), 70, stagger=0.06)
    s8 = fit_size('СТАНЬ ЧАСТИНОЮ', UNB, 66)
    for i, (l, b) in enumerate([('ПРИЄДНУЙСЯ.', 35), ('ВИПРОБУЙ.', 36), ('СТАНЬ ЧАСТИНОЮ', 37), ('AZOVSTAL.', 37.15)]):
        line_anim(im, l, UNB, s8, CX, HEAD_Y-s8*1.18*1.5+i*s8*1.18, h(b), h(39))
    # final card
    if t >= h(39)-0.05:
        out = 1-eio((t-(T-0.55))/0.55)
        pl = ease((t-h(39))/0.7)
        lg = logo(int(300*(0.94+0.06*pl))); paste(im, lg, CX, 700, pl*out)
        line_anim(im, 'AZOVSTAL DAYZ', UNB7, 40, CX, 935, h(39)+0.25, T+1, GREY)
        pc = ease((t-h(39)-0.45)/0.5)
        c = clyde(128); paste(im, c, CX, 1115+(1-pc)*20, pc*out)
        bs = fit_size('У РОЗІГРАШІ', UNB, 68)
        line_anim(im, 'БЕРИ УЧАСТЬ', UNB, bs, CX, 1265, h(39)+0.6, T+1)
        line_anim(im, 'У РОЗІГРАШІ', UNB, bs, CX, 1265+bs*1.18, h(39)+0.68, T+1)
        line_anim(im, 'ПОСИЛАННЯ В ПРОФІЛІ', INT, 42, CX, 1470, h(39)+1.0, T+1, GREY)
        if out < 1:
            ov = Image.new('RGBA', (W, H), (0, 0, 0, int(255*(1-out)))); im.alpha_composite(ov)
    return np.asarray(im.convert('RGB'))

if __name__ == '__main__':
    if sys.argv[1] == 'test':
        for tt in map(float, sys.argv[2:]):
            Image.fromarray(render(tt)).save(f'{B}/test_{tt:05.2f}.jpg', quality=90)
    else:
        k, n = int(sys.argv[2]), int(sys.argv[3]); nf = int(round(T*FPS)); a_, b_ = nf*k//n, nf*(k+1)//n
        p = subprocess.Popen(['ffmpeg', '-v', 'error', '-y', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{W}x{H}', '-r', str(FPS), '-i', '-',
                              '-c:v', 'libx264', '-preset', 'slow', '-crf', '15', '-pix_fmt', 'yuv420p', '-g', '120', f'{B}/seg{k}.mp4'], stdin=subprocess.PIPE)
        for i in range(a_, b_): p.stdin.write(render(i/FPS).tobytes())
        p.stdin.close(); p.wait()
