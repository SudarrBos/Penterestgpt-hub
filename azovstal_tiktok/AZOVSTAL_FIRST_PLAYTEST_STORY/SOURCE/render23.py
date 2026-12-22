"""AZOVSTAL — FIRST PLAYTEST, re-edit in the dark «story» style (video 23).
Real playtest gameplay only (cut from the owner's FIRST PLAYTEST video), first-person narration, boxed captions.
python3 render23.py still 1.0 5.0 | full 4"""
import numpy as np, math, sys, os, subprocess, json
from PIL import Image, ImageDraw, ImageFilter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gfx import font, W, H, text_width
from render3 import over, logo_frame

WD = "/tmp/claude-0/s/971302904775/scratchpad"
OUT = f"{WD}/out23"
FR = f"{WD}/ep08/fr"          # 720x600 crops of the gameplay strip, 30 fps, frame 1 = 14.5 s
FPS = 30
AMB = (245, 184, 28)
DIM = (112, 114, 120)

# (out_start, src_in, src_out, tag)
SHOTS = [(0.0, 15.55, 17.40, 'A'), (3.2, 17.55, 20.35, 'B'), (6.5, 20.55, 23.35, 'C'), (9.9, 23.50, 25.15, 'D'),
         (11.7, 25.30, 26.95, 'E'), (13.6, 27.10, 30.35, 'F'), (17.2, 31.30, 34.15, 'G'), (20.5, 37.30, 38.95, 'J'),
         (22.8, 34.23, 35.40, 'H'), (25.2, 35.45, 37.15, 'I'), (27.4, 39.10, 40.95, 'K'), (30.1, 41.10, 41.95, 'L'),
         (32.1, 42.10, 43.95, 'M'), (35.1, 43.95, 43.95, 'FREEZE'), (38.6, None, None, 'END')]
DUR = 45.5
VO = json.load(open(f"{WD}/ep08/vo.json"))
GROUPS = VO['groups']           # [[ [word, a, b, accent], ... ], ...]
T_END = 38.6


def cl(x, a=0.0, b=1.0): return max(a, min(b, x))
def ease(u): u = cl(u); return u * u * (3 - 2 * u)
def eo(u): u = cl(u); return 1 - (1 - u) ** 3


def shot_at(t):
    k = 0
    for i, s in enumerate(SHOTS):
        if t >= s[0]: k = i
    s = SHOTS[k]
    end = SHOTS[k + 1][0] if k + 1 < len(SHOTS) else DUR
    return k, s, t - s[0], end - s[0]


_FC = {}
def src_frame(idx):
    idx = int(max(1, min(900, idx)))
    if idx not in _FC:
        if len(_FC) > 24: _FC.pop(next(iter(_FC)))
        a = np.asarray(Image.open(f"{FR}/{idx:04d}.jpg").convert('RGB'), np.float32) / 255
        _FC[idx] = a[15:585]       # drop the source's dark strip edges -> 720x570
    return _FC[idx]


def src_at(ts):
    x = (ts - 14.5) * FPS + 1
    i0 = math.floor(x); w = x - i0
    a = src_frame(i0)
    if w > 0.02:
        a = a * (1 - w) + src_frame(i0 + 1) * w
    return a


def night_grade(a):
    a = np.clip(a, 0, 1)
    lum = a.mean(-1, keepdims=True)
    a = lum + (a - lum) * 0.62
    a = a * 1.42 / (1 + 0.42 * a)                  # highlight roll-off (overcast sky)
    a = np.clip((a - 0.5) * 1.14 + 0.5, 0, 1)
    a = a * 0.84
    a = a * np.array([0.88, 0.96, 1.08], np.float32) + np.array([0.012, 0.02, 0.04], np.float32)
    return np.clip(a, 0, 1)


VIG = None
def vignette(f, k=0.55):
    global VIG
    if VIG is None:
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        d = ((xx - W / 2) / (W * 0.62)) ** 2 + ((yy - H * 0.47) / (H * 0.52)) ** 2
        VIG = np.clip(1 - d * 0.75, 0, 1)[..., None] ** 1.3
    return f * (1 - k + k * VIG)


PX0, PY0, PW, PH = 0, 393, 1080, 934      # footage panel on screen
FEATH = None
def feather():
    global FEATH
    if FEATH is None:
        y = np.arange(PH, dtype=np.float32)
        m = np.minimum(np.clip(y / 130, 0, 1), np.clip((PH - 1 - y) / 150, 0, 1))
        FEATH = (m * m * (3 - 2 * m))[:, None, None]
    return FEATH


def compose(a, z=1.0, dx=0.0, dy=0.0):
    """a: graded 570x720 source -> full 1080x1920 frame (blurred backdrop + feathered panel)."""
    im = Image.fromarray((a * 255).astype(np.uint8))
    sw = 1180 * z
    sh = sw * a.shape[0] / a.shape[1]
    big = im.resize((int(sw), int(sh)), Image.LANCZOS)
    x0 = int((big.width - PW) / 2 + dx); y0 = int((big.height - PH) / 2 + dy)
    x0 = max(0, min(big.width - PW, x0)); y0 = max(0, min(big.height - PH, y0))
    panel = np.asarray(big.crop((x0, y0, x0 + PW, y0 + PH)), np.float32) / 255
    bg = im.resize((90, 72), Image.BILINEAR).filter(ImageFilter.GaussianBlur(5)).resize((int(H * 1.25), int(H * 1.0)), Image.BILINEAR)
    bx = (bg.width - W) // 2
    f = np.asarray(bg.crop((bx, 0, bx + W, H)), np.float32) / 255 * 0.26
    m = feather()
    f[PY0:PY0 + PH] = f[PY0:PY0 + PH] * (1 - m) + panel * m
    return f


def grain(f, i, k=0.022):
    r = np.random.default_rng(i)
    n = r.standard_normal((H // 2, W // 2, 1)).astype(np.float32)
    n = np.repeat(np.repeat(n, 2, 0), 2, 1)
    return f + n * k


# ------------------------------------------------------------------ captions (dark boxes, amber accents, dim upcoming words)
CAP_Y = 1430
def caption_img(words, t):
    f_ = font('inter', 46, 'Bold')
    sp = f_.getlength(' ')
    maxw = 840
    lines, cur, cw = [], [], 0
    for w in words:
        lw = f_.getlength(w[0])
        if cur and cw + sp + lw > maxw:
            lines.append((cur, cw)); cur, cw = [], 0
        cur.append(w); cw += (sp if cw else 0) + lw
    lines.append((cur, cw))
    lh = 60
    bw = int(max(c for _, c in lines) + 56); bh = int(lh * len(lines) + 34)
    im = Image.new('RGBA', (bw, bh), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, bw - 1, bh - 1], 14, fill=(10, 10, 12, 222))
    for li, (ws, cw_) in enumerate(lines):
        x = (bw - cw_) / 2; y = 15 + li * lh
        for w, a, b, accent in ws:
            if t >= a - 0.04:
                col = AMB if accent else (246, 246, 248)
            else:
                col = DIM
            d.text((x, y), w, font=f_, fill=col + (255,))
            x += f_.getlength(w) + sp
    return im


def captions(f, t):
    for g in GROUPS:
        a, b = g[0][1] - 0.12, g[-1][2] + 0.4
        if a <= t <= b:
            op = ease((t - a) / 0.14) * (1 - ease((t - (b - 0.18)) / 0.18))
            rise = (1 - eo((t - a) / 0.25)) * 14
            f = over(f, caption_img(g, t), W / 2, CAP_Y + rise, op, shadow=0.5)
    return f


_TAG = None
def tag_img():
    global _TAG
    if _TAG is None:
        f_ = font('inter', 24, 'SemiBold')
        txt = 'ПЕРШИЙ ПЛЕЙТЕСТ  ·  РЕАЛЬНИЙ ГЕЙМПЛЕЙ'
        w = int(f_.getlength(txt)) + 60
        im = Image.new('RGBA', (w, 44), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        d.rounded_rectangle([0, 0, w - 1, 43], 10, fill=(10, 10, 12, 190))
        d.ellipse([16, 15, 30, 29], fill=(220, 44, 40, 255))
        d.text((42, 8), txt, font=f_, fill=(206, 208, 214, 255))
        _TAG = im
    return _TAG


def end_card(t, base):
    u = t - T_END
    f = base * (1 - 0.75 * ease(u / 0.8))
    # tiny ember glow
    yy, xx = np.ogrid[0:H, 0:W]
    g = np.exp(-(((xx - W / 2) / 420.0) ** 2 + ((yy - 760) / 300.0) ** 2)).astype(np.float32)[..., None]
    f = f + g * np.array([0.25, 0.06, 0.05], np.float32) * 0.35 * ease((u - 0.8) / 1.0)
    wt = {w: (a, b) for grp in VO['end'] for w, a, b, _ in grp}
    t_az = wt['Азовсталь.'][0]; t_pt = wt['Перший'][0]; t_tl = wt['Це'][0]
    al = ease((t - t_az + 0.15) / 0.6)
    if al > 0:
        lg = logo_frame(250, cl((t - t_az) / 1.2) if t - t_az < 1.4 else None)
        f = over(f, lg, W / 2, 700 + (1 - al) * 18, al, blur=(1 - al) * 6, shadow=0.6)
        f_ = font('oswald', 92, 'Bold')
        tx = Image.new('RGBA', (900, 130), (0, 0, 0, 0)); d = ImageDraw.Draw(tx)
        s = 'AZOVSTAL DAYZ'; tw = f_.getlength(s) + 6 * (len(s) - 1)
        x = (900 - tw) / 2
        for ch in s:
            d.text((x, 10), ch, font=f_, fill=(236, 238, 240, 255)); x += f_.getlength(ch) + 6
        f = over(f, tx, W / 2, 940 + (1 - al) * 14, al, shadow=0.6)
    a2 = ease((t - t_pt + 0.05) / 0.4)
    if a2 > 0:
        f_ = font('inter', 30, 'SemiBold')
        s = 'П Е Р Ш И Й   П Л Е Й Т Е С Т'
        tx = Image.new('RGBA', (900, 50), (0, 0, 0, 0)); ImageDraw.Draw(tx).text(((900 - f_.getlength(s)) / 2, 6), s, font=f_, fill=(170, 172, 178, 255))
        f = over(f, tx, W / 2, 1030, a2)
        f[1068:1071, W // 2 - 40:W // 2 + 40] = f[1068:1071, W // 2 - 40:W // 2 + 40] * (1 - a2) + np.array([0.86, 0.17, 0.16], np.float32) * a2
    a3 = cl((t - t_tl + 0.08) / 0.3)
    if a3 > 0:
        words = [[w, a, b, True] for w, a, b, _ in VO['end'][-1]]
        im = caption_img(words, t)
        f = over(f, im.resize((int(im.width * 1.12), int(im.height * 1.12)), Image.LANCZOS), W / 2, 1160 + (1 - eo(a3)) * 14, ease(a3), shadow=0.5)
    a4 = ease((t - (t_tl + 1.3)) / 0.5)
    if a4 > 0:
        f_ = font('inter', 26, 'SemiBold')
        for k, s in enumerate(('Сервер у розробці', 'Discord — посилання в профілі')):
            tx = Image.new('RGBA', (900, 44), (0, 0, 0, 0)); ImageDraw.Draw(tx).text(((900 - f_.getlength(s)) / 2, 6), s, font=f_, fill=(150, 152, 158, 255))
            f = over(f, tx, W / 2, 1290 + k * 44, a4)
    return f


_BASE = {}
def frame(i):
    t = i / FPS
    k, s, u, D = shot_at(t)
    o0, si, so, tag = s
    if tag == 'END':
        if 'freeze' not in _BASE:
            _BASE['freeze'] = compose(night_grade(src_at(43.95)), 1.12, 0, -10)
        f = end_card(t, _BASE['freeze'].copy())
    else:
        if tag == 'FREEZE':
            st = 43.95
            z = 1.0 + 0.12 * (0.5 + 0.5 * ease(u / D))
            # continue the push from the M shot
        else:
            st = si + (so - si) * (u / D)
            z = 1.0 + 0.06 * (u / D) if tag != 'M' else 1.0 + 0.06 * (u / D)
        a = night_grade(src_at(st))
        dx = 18 * math.sin(k * 1.7) * (u / max(D, 0.1))
        f = compose(a, z if tag != 'FREEZE' else z, dx, 0)
        if tag == 'FREEZE':
            f = f * (1 - 0.18 * ease(u / D))
        f = over(f, tag_img(), 80 + tag_img().width / 2, 330, 0.95 * ease(t / 0.8))
    f = vignette(f)
    if not (s[3] == 'END'):
        f = captions(f, t)
    f = grain(f, i)
    if t < 0.4:
        f = f * ease(t / 0.4)
    if t > DUR - 0.6:
        f = f * (1 - ease((t - (DUR - 0.6)) / 0.6))
    return (np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)


def worker(args):
    k, i0, i1 = args
    out = f"{OUT}/chunk_{k:02d}.mp4"
    p = subprocess.Popen(['ffmpeg', '-y', '-v', 'error', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{W}x{H}', '-r', str(FPS), '-i', '-',
                          '-c:v', 'libx264', '-preset', 'medium', '-crf', '15', '-pix_fmt', 'yuv420p', out], stdin=subprocess.PIPE)
    for i in range(i0, i1):
        p.stdin.write(frame(i).tobytes())
    p.stdin.close(); p.wait()
    return out


if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    if sys.argv[1] == 'still':
        for ts in sys.argv[2:]:
            tt = float(ts)
            Image.fromarray(frame(int(round(tt * FPS)))).save(f"{OUT}/still_{tt:05.2f}.jpg", quality=88)
    elif sys.argv[1] == 'full':
        from multiprocessing import Pool
        NF = int(round(DUR * FPS))
        nw = int(sys.argv[2]) if len(sys.argv) > 2 else 4
        nch = nw * 3
        bounds = [(k, NF * k // nch, NF * (k + 1) // nch) for k in range(nch)]
        with Pool(nw) as pool:
            outs = pool.map(worker, bounds, chunksize=1)
        with open(f"{OUT}/list.txt", 'w') as fh:
            for o in outs:
                fh.write(f"file '{o}'\n")
        print('done', NF)
