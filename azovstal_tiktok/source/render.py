import numpy as np, math, sys, os, subprocess, time
from PIL import Image, ImageDraw, ImageFilter
sys.path.insert(0, os.path.dirname(__file__))
from gfx import *
from scenes import *
from timeline import *

WD = "/tmp/claude-0/s/971302904775/scratchpad"
XF = 0.3

SCHED = [
    ('A', 0.0, 6.0), ('B', 6.0, 11.2), ('forest', 11.2, 13.3), ('town', 13.3, 15.15), ('pvp', 15.15, 17.1),
    ('field', 17.1, 19.0),
    ('dev_ui', 19.0, 21.4), ('dev_mods', 21.4, 23.3), ('dev_build', 23.3, 24.6), ('dev_lock', 24.6, 25.9), ('dev_econ', 25.9, 27.6),
    ('fire', 27.6, 32.6), ('dawn', 32.6, 36.6), ('indusk', 36.6, 40.5), ('community', 40.5, 45.8), ('away', 45.8, 48.6),
    ('final', 48.6, DUR + 0.1),
]
HARD = {'dev_ui', 'dev_mods', 'dev_build', 'dev_lock', 'dev_econ'}  # hard cuts *between* dev cards

_C = {}


def get(name):
    if name not in _C:
        _C[name] = {
            'A': SceneA, 'B': lambda: SceneB(5), 'forest': lambda: SceneForest(8), 'town': lambda: SceneTown(13),
            'pvp': lambda: SceneTown(19, night=True), 'field': lambda: SceneForest(23), 'dev': SceneDev,
            'fire': SceneFire, 'dawn': lambda: SceneForest(29), 'indusk': lambda: SceneB(37, dusk=True),
            'community': SceneCommunity,
        }[name]()
    return _C[name]


GRADES = {
    'A': dict(sat=0.6, contrast=0.22, exposure=1.0),
    'B': dict(sat=0.65, contrast=0.2, exposure=1.0),
    'forest': dict(sat=0.6, contrast=0.18, exposure=1.05),
    'town': dict(sat=0.6, contrast=0.2, exposure=1.0),
    'pvp': dict(sat=0.85, contrast=0.25, exposure=0.95),
    'field': dict(sat=0.55, contrast=0.18, exposure=1.08),
    'fire': dict(sat=0.95, contrast=0.22, exposure=1.0, sh=(-0.005, 0.0, 0.02), hi=(0.02, 0.005, -0.01)),
    'dawn': dict(sat=0.55, contrast=0.16, exposure=1.12),
    'indusk': dict(sat=0.7, contrast=0.22, exposure=1.0),
    'community': dict(sat=0.6, contrast=0.15, exposure=1.0),
    'away': dict(sat=0.6, contrast=0.22, exposure=1.0),
}


def render_scene(name, t, lt):
    if name == 'A':
        return get('A').render(lt)
    if name == 'B':
        return get('B').render(lt)
    if name == 'forest':
        return get('forest').render(lt, walk=True, pan=-40, fig_x0=220, fig_speed=120, fig_h=360, fig_y=1600)
    if name == 'town':
        return get('town').render(lt, pan=-36, zoom=1.04)
    if name == 'pvp':
        return get('pvp').render(lt, pan=-12, zoom=1.12, pvp=True)
    if name == 'field':
        return get('field').render(lt, walk=True, pan=22, fig_x0=820, fig_speed=-70, fig_h=240, fig_y=1520)
    if name.startswith('dev_'):
        return get('dev').render(t, name[4:], lt)
    if name == 'fire':
        return get('fire').render(lt)
    if name == 'dawn':
        return get('dawn').render(lt + 2, walk=False, pan=-18)
    if name == 'indusk':
        return get('indusk').render(lt + 1, pan_speed=18, zoom0=1.0)
    if name == 'community':
        return get('community').render(lt)
    if name == 'away':
        return render_away(lt)
    if name == 'final':
        return np.broadcast_to(GRAPHITE, (H, W, 3)).copy()


def render_away(lt):
    A = get('A')
    f = compose([A.sky, A.far, A.mid, A.ground], 1.18 - 0.03 * lt, 0, -40)
    f = f + 0.18 * A.skymask[..., None] * HOR
    f = apply_fog(f, A.fog, lt + 10, 18, vprofile(1150, 200, 0.45, 0.03))
    f = god_rays(f, W / 2, 1080, 0.45, 0.28)
    sc = 1.0 - 0.13 * lt
    m, foot = figure_mask(int(360 * sc), 'walk', phase=lt * 0.8)
    M = paste_mask((H, W), m, int(W / 2 - foot[0]), int(1440 - 18 * lt - foot[1]))
    f = f * (1 - M[..., None]) + hexf('#0b0c0f') * M[..., None]
    f = f + rim_light(M, STEEL, 0.35, dy=5)
    f = add_snow(f, A.snow_f, A.snow_n, lt + 10, 1.0, 0.75, 0.5)
    return f


# ------------------------------------------------------------------ overlays
_TI = {}


def text_img(txt, fnt, size, var=None, tracking=0, col=STEEL_T, pad=30):
    key = (txt, fnt, size, var, tracking, col)
    if key not in _TI:
        f = font(fnt, size, var)
        tw = int(text_width(txt, f, tracking)) + pad * 2
        asc, desc = f.getmetrics()
        im = Image.new('RGBA', (tw, asc + desc + pad * 2), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        draw_tracked(d, (pad, pad), txt, f, col + (255,), tracking, anchor_center=False)
        _TI[key] = im
    return _TI[key]


def over(f, im, cx, cy, op=1.0, blur=0.0, scale=1.0, shadow=0.0, add=False):
    if op <= 0.001:
        return f
    if scale != 1.0:
        im = im.resize((max(1, int(im.width * scale)), max(1, int(im.height * scale))), Image.BICUBIC)
    if blur > 0.3:
        im = im.filter(ImageFilter.GaussianBlur(blur))
    a = np.asarray(im, np.float32) / 255
    h, w = a.shape[:2]
    x0, y0 = int(cx - w / 2), int(cy - h / 2)
    xa, ya, xb, yb = max(0, x0), max(0, y0), min(W, x0 + w), min(H, y0 + h)
    if xb <= xa or yb <= ya:
        return f
    sub = a[ya - y0:yb - y0, xa - x0:xb - x0]
    al = sub[..., 3:4] * op
    if shadow > 0:
        sm = np.asarray(Image.fromarray((a[..., 3] * 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(10)), np.float32)[ya - y0:yb - y0, xa - x0:xb - x0, None] / 255
        f[ya:yb, xa:xb] *= (1 - sm * shadow * op)
    if add:
        f[ya:yb, xa:xb] += sub[..., :3] * al
    else:
        f[ya:yb, xa:xb] = f[ya:yb, xa:xb] * (1 - al) + sub[..., :3] * al
    return f


LOGO = Image.open(f"{WD}/assets/logo_rgba.png"); LOGO.load()


def logo_frame(width, sweep_u=None):
    sc = width / LOGO.width
    im = LOGO.resize((width, int(LOGO.height * sc)), Image.Resampling.LANCZOS)
    if sweep_u is None:
        return im
    a = np.asarray(im, np.float32)
    h, w = a.shape[:2]
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    pos = (xx + 0.45 * yy) / (w + 0.45 * h)
    band = np.exp(-((pos - (sweep_u * 1.4 - 0.2)) / 0.06) ** 2)
    a[..., :3] = np.clip(a[..., :3] + band[..., None] * 90, 0, 255)
    return Image.fromarray(a.astype(np.uint8), 'RGBA')


def appear(t, t0, dur=0.45, t1=None, out=0.35):
    a = ease_out((t - t0) / dur)
    if t1 is not None:
        a *= 1 - ss(t1 - out, t1, t)
    return a


def overlays(f, t):
    # -------- monogram over industrial scene
    if 6.2 <= t <= 11.2:
        a = appear(t, 6.3, 1.0, 11.0, 0.5)
        yy = np.arange(H, dtype=np.float32)[:, None, None]
        f *= 1 - 0.35 * a * np.exp(-((yy - 760) / 380) ** 2)
        su = (t - 7.2) / 1.0 if 7.2 <= t <= 8.2 else None
        lg = logo_frame(400, su)
        f = over(f, lg, 540, 760, a, blur=(1 - a) * 6, scale=1.0 + 0.05 * (1 - ease_out((t - 6.3) / 4.5)))
        f = over(f, text_img('AZOVSTAL', 'oswald', 54, 'SemiBold', 26), 540, 1040, appear(t, 7.0, 0.8, 11.0, 0.5) * 0.95)
    # -------- VANILLA+ / PVP / NO TRADER
    for txt, t0, y in (('VANILLA+', T_VANILLA, 620), ('PVP', T_PVP, 770), ('NO TRADER', T_NOTRADER, 920)):
        if t0 - 0.05 <= t <= 19.05:
            a = appear(t, t0, 0.35, 19.0, 0.3)
            img = text_img(txt, 'oswald', 138, 'Bold', 10)
            f = over(f, img, 540, y + 24 * (1 - a), a, blur=(1 - a) * 8, shadow=0.6)
    if T_NOTRADER <= t <= 19.05:
        a = appear(t, T_NOTRADER + 0.2, 0.5, 19.0, 0.3)
        w = int(220 * a)
        if w > 1:
            f[1010:1018, 540 - w // 2:540 + w // 2] = CRIMSON
    # -------- dev cards titles
    cards = [('dev_ui', 19.0, 21.4, ['ВЛАСНИЙ УКРАЇНСЬКИЙ', 'ІНТЕРФЕЙС']), ('dev_mods', 21.4, 23.3, ['УНІКАЛЬНІ', 'МОДИФІКАЦІЇ']),
             ('dev_build', 23.3, 24.6, ['СИСТЕМА', 'БУДІВНИЦТВА']), ('dev_lock', 24.6, 25.9, ['КОДОВИЙ', 'ЗАМОК']),
             ('dev_econ', 25.9, 27.6, ['ЗБАЛАНСОВАНА', 'ЕКОНОМІКА'])]
    for name, a0, a1, lines in cards:
        if a0 <= t < a1:
            lt = t - a0
            f = over(f, text_img('AZOVSTAL  ·  ВЛАСНІ РОЗРОБКИ', 'inter', 28, 'SemiBold', 6, CRIMSON_T), 540, 330, 1.0)
            for i, ln in enumerate(lines):
                a = appear(lt, 0.05 + i * 0.12, 0.35)
                f = over(f, text_img(ln, 'oswald', 92, 'Bold', 4), 540, 440 + i * 118 + 16 * (1 - a), a, blur=(1 - a) * 6)
            tag = text_img('КОНЦЕПТ  ·  У РОЗРОБЦІ', 'inter', 26, 'Medium', 5, (170, 176, 182))
            f = over(f, tag, 540, 1330, appear(lt, 0.3, 0.4))
            # tag frame
            aw = tag.width - 20
            a = appear(lt, 0.3, 0.4)
            f[1306:1308, 540 - aw // 2:540 + aw // 2] = f[1306:1308, 540 - aw // 2:540 + aw // 2] * (1 - a) + CRIMSON * a
            f[1352:1354, 540 - aw // 2:540 + aw // 2] = f[1352:1354, 540 - aw // 2:540 + aw // 2] * (1 - a) + CRIMSON * a
    # -------- active development
    if 34.9 <= t <= 36.7:
        a = appear(t, 34.95, 0.5, 36.6, 0.3)
        f = over(f, text_img('АКТИВНА', 'oswald', 120, 'Bold', 8), 540, 640 + 20 * (1 - a), a, blur=(1 - a) * 6, shadow=0.6)
        f = over(f, text_img('РОЗРОБКА', 'oswald', 120, 'Bold', 8), 540, 790 + 20 * (1 - a), appear(t, 35.1, 0.5, 36.6, 0.3), shadow=0.6)
        w = int(200 * a)
        if w > 1:
            f[890:897, 540 - w // 2:540 + w // 2] = CRIMSON
    # -------- community
    if 40.6 <= t <= 45.9:
        a = appear(t, 40.9, 0.6, 45.8, 0.4)
        f = over(f, text_img('ПІДПИСУЙСЯ', 'inter', 36, 'SemiBold', 12, CRIMSON_T), 540, 640, a)
        b = appear(t, 41.1, 0.6, 45.8, 0.4)
        f = over(f, text_img('@azovstal_dayz', 'oswald', 112, 'SemiBold', 2), 540, 780 + 18 * (1 - b), b, blur=(1 - b) * 6, shadow=0.5)
        w = int(260 * b)
        if w > 1:
            f[880:886, 540 - w // 2:540 + w // 2] = CRIMSON
        c = appear(t, 42.9, 0.6, 45.8, 0.4)
        f = over(f, text_img('СТЕЖ ЗА РОЗРОБКОЮ', 'inter', 34, 'Medium', 8, (190, 195, 200)), 540, 960, c)
        f = over(f, text_img('ПРИЄДНУЙСЯ ДО СПІЛЬНОТИ', 'inter', 34, 'Medium', 8, (190, 195, 200)), 540, 1015, appear(t, 43.2, 0.6, 45.8, 0.4))
    # -------- final logo
    if t >= T_IMPACT - 0.05:
        a = appear(t, T_IMPACT, 0.9)
        su = (t - 49.9) / 1.1 if 49.9 <= t <= 51.0 else None
        # subtle glow behind
        yy, xx = np.mgrid[0:H:4, 0:W:4]
        g = np.exp(-(((xx - 540) / 420.0) ** 2 + ((yy - 700) / 420.0) ** 2)).astype(np.float32)
        g = np.asarray(Image.fromarray(g, 'F').resize((W, H), Image.BILINEAR), np.float32)
        fl = 0.06 * a + 0.12 * math.exp(-max(0, t - T_IMPACT) * 3)
        f = f + g[..., None] * STEEL * fl
        lg = logo_frame(520, su)
        f = over(f, lg, 540, 700, a, blur=(1 - a) * 10, scale=1.0 + 0.04 * (1 - ease_out((t - T_IMPACT) / 5)))
        b = appear(t, 50.2, 0.7)
        f = over(f, text_img('AZOVSTAL DAYZ', 'oswald', 104, 'SemiBold', 14), 540, 1060, b, blur=(1 - b) * 6)
        c = appear(t, 51.05, 0.7)
        f = over(f, text_img('НОВА ЕРА ВИЖИВАННЯ', 'interd', 44, 'SemiBold', 12, (190, 195, 200)), 540, 1170, c)
        dd = appear(t, 52.3, 0.6)
        w = int(70 * dd)
        if w > 1:
            f[1236:1240, 540 - w // 2:540 + w // 2] = CRIMSON
        f = over(f, text_img('СКОРО', 'oswald', 64, 'Medium', 30, CRIMSON_T), 540, 1300, dd)
    return f


def subtitles(f, t):
    for a0, a1, txt in SUBS_G:
        if a0 - 0.12 <= t <= a1 + 0.12:
            a = min(ss(a0 - 0.12, a0 + 0.05, t), 1 - ss(a1, a1 + 0.12, t))
            lines = txt.split('\n')
            y = 1470 - (len(lines) - 1) * 33
            for i, ln in enumerate(lines):
                f = over(f, text_img(ln, 'inter', 50, 'SemiBold', 0, (236, 238, 240)), 540, y + i * 66, a, shadow=0.85)
    return f


def disclaimer(f, t):
    if t < 48.5:
        a = 0.55 * min(ss(0.8, 1.6, t), 1 - ss(48.0, 48.5, t))
        f = over(f, text_img('Художня візуалізація · не є ігровим процесом', 'inter', 24, 'Regular', 1, (200, 205, 210)), 540, 232, a)
    return f


VIG = None
GRAIN = None


def frame(i):
    global VIG, GRAIN
    if VIG is None:
        VIG = vignette(0.6)
        GRAIN = grain_bank()
    t = i / FPS
    active = [(n, a, b) for n, a, b in SCHED if a - (0 if n in HARD else XF) <= t < b]
    # pick current scene and maybe previous (crossfade)
    cur = [s for s in SCHED if s[1] <= t < s[2]][0]
    f = None
    name, a, b = cur
    fcur = render_scene(name, t, t - a)
    if name != 'final':
        fcur = grade(fcur, **GRADES.get(name, {}))
    idx = SCHED.index(cur)
    if idx > 0 and t < a + XF and not (name in HARD and SCHED[idx - 1][0] in HARD) and name not in HARD:
        pn, pa, pb = SCHED[idx - 1]
        fprev = render_scene(pn, t, t - pa)
        if pn != 'final':
            fprev = grade(fprev, **GRADES.get(pn, {}))
        k = ss(a, a + XF, t)
        fcur = fprev * (1 - k) + fcur * k
    f = fcur
    f = f * VIG + GRAPHITE * (1 - VIG) * 0.6
    f = f + GRAIN[i % len(GRAIN)][..., None] * 0.018
    # global fades
    if t < 1.2:
        f = GRAPHITE * 0 + f * ss(0.0, 1.2, t)
    if 48.3 <= t < 48.6:
        k = ss(48.3, 48.6, t)
        f = f * (1 - k) + GRAPHITE * k
    f = overlays(f, t)
    f = subtitles(f, t)
    f = disclaimer(f, t)
    return (np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)


def worker(args):
    k, i0, i1 = args
    out = f"{WD}/out/chunk_{k:02d}.mp4"
    p = subprocess.Popen(["ffmpeg", "-y", "-v", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-",
                          "-c:v", "libx264", "-preset", "medium", "-crf", "15", "-pix_fmt", "yuv420p", "-profile:v", "high", out], stdin=subprocess.PIPE)
    t0 = time.time()
    for i in range(i0, i1):
        p.stdin.write(frame(i).tobytes())
        if (i - i0) % 60 == 0:
            print(f"[{k}] {i - i0}/{i1 - i0} {time.time() - t0:.0f}s", flush=True)
    p.stdin.close()
    p.wait()
    return out


if __name__ == '__main__':
    os.makedirs(f"{WD}/out", exist_ok=True)
    if sys.argv[1] == 'still':
        for ts in sys.argv[2:]:
            tt = float(ts)
            Image.fromarray(frame(int(round(tt * FPS)))).save(f"{WD}/out/still_{tt:05.2f}.jpg", quality=90)
            print('saved', tt, flush=True)
    else:
        from multiprocessing import Pool
        NF = int(DUR * FPS)
        nw = int(sys.argv[2]) if len(sys.argv) > 2 else 4
        nchunks = nw * 3
        bounds = [(k, NF * k // nchunks, NF * (k + 1) // nchunks) for k in range(nchunks)]
        with Pool(nw) as pool:
            outs = pool.map(worker, bounds, chunksize=1)
        with open(f"{WD}/out/list.txt", 'w') as fh:
            for o in outs:
                fh.write(f"file '{o}'\n")
        print('done')
