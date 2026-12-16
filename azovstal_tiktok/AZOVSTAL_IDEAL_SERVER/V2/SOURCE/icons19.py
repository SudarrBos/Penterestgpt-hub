"""Vector line/silhouette icons for video 19 (drawn, supersampled). Illustrations, not game UI."""
import math
from PIL import Image, ImageDraw, ImageFont

WH = (236, 238, 240, 255)
OR = (222, 90, 14, 255)
AM = (255, 184, 40, 255)
DK = (22, 24, 28, 255)
SS = 4
_C = {}


def _cache(key, fn):
    if key not in _C:
        _C[key] = fn()
    return _C[key]


def _canvas(w, h):
    return Image.new('RGBA', (int(w * SS), int(h * SS)), (0, 0, 0, 0))


def _down(im, w, h):
    return im.resize((int(w), int(h)), Image.LANCZOS)


def _P(pts, w, h):
    return [(x * w * SS, y * h * SS) for x, y in pts]


def rifle(w, col=WH):
    def mk():
        h = w * 0.38
        im = _canvas(w, h); d = ImageDraw.Draw(im)
        sx = lambda pts: [(x * w * SS, y / 0.38 * h * SS) for x, y in pts]
        shapes = [
            [(0.00, 0.10), (0.22, 0.12), (0.22, 0.22), (0.05, 0.29), (0.00, 0.27)],
            [(0.20, 0.10), (0.62, 0.10), (0.62, 0.205), (0.20, 0.205)],
            [(0.30, 0.065), (0.55, 0.065), (0.55, 0.10), (0.30, 0.10)],
            [(0.60, 0.11), (0.80, 0.11), (0.80, 0.19), (0.60, 0.19)],
            [(0.80, 0.135), (1.00, 0.135), (1.00, 0.158), (0.80, 0.158)],
            [(0.865, 0.085), (0.885, 0.085), (0.885, 0.135), (0.865, 0.135)],
            [(0.42, 0.20), (0.50, 0.20), (0.535, 0.345), (0.455, 0.365)],
            [(0.30, 0.20), (0.365, 0.20), (0.345, 0.315), (0.28, 0.305)],
        ]
        for s in shapes:
            d.polygon(sx(s), fill=col)
        return _down(im, w, h)
    return _cache(('rifle', w, col), mk)


def people(w, col=WH):
    def mk():
        h = w * 0.62
        im = _canvas(w, h); d = ImageDraw.Draw(im)
        for cx, sc, c in [(0.25, 0.8, (150, 156, 164, 255)), (0.75, 0.8, (150, 156, 164, 255)), (0.5, 1.0, col)]:
            r = 0.13 * sc * w * SS
            X = cx * w * SS; Y = 0.30 * h * SS + (1 - sc) * h * SS * 0.25
            d.ellipse([X - r, Y - r, X + r, Y + r], fill=c, outline=DK, width=int(SS * 3))
            bw = 0.26 * sc * w * SS
            d.rounded_rectangle([X - bw, Y + r * 1.25, X + bw, h * SS], int(bw * 0.7), fill=c, outline=DK, width=int(SS * 3))
        return _down(im, w, h)
    return _cache(('people', w, col), mk)


def pin(w, col=OR, txt=None):
    def mk():
        h = w * 1.35
        im = _canvas(w, h); d = ImageDraw.Draw(im)
        r = w * SS * 0.5
        d.ellipse([0, 0, 2 * r, 2 * r], fill=col)
        d.polygon([(r * 0.22, r * 1.45), (r * 1.78, r * 1.45), (r, h * SS)], fill=col)
        ri = r * 0.42
        if txt:
            f = ImageFont.truetype('/usr/share/fonts/opentype/inter/Inter-ExtraBold.otf', int(r * 0.62))
            d.text((r, r), txt, font=f, fill=WH, anchor='mm')
        else:
            d.ellipse([r - ri, r - ri, r + ri, r + ri], fill=DK)
        return _down(im, w, h)
    return _cache(('pin', w, col, txt), mk)


def mapfold(w, col=WH):
    def mk():
        h = w * 0.72
        im = _canvas(w, h); d = ImageDraw.Draw(im)
        lw = int(w * SS * 0.035)
        pts = [(0.0, 0.08), (0.33, 0.0), (0.66, 0.08), (1.0, 0.0), (1.0, 0.92), (0.66, 1.0), (0.33, 0.92), (0.0, 1.0)]
        d.polygon(_P(pts, w, h), fill=(40, 44, 50, 255))
        d.line(_P(pts + [pts[0]], w, h), fill=col, width=lw, joint='curve')
        d.line(_P([(0.33, 0.0), (0.33, 0.92)], w, h), fill=col, width=lw)
        d.line(_P([(0.66, 0.08), (0.66, 1.0)], w, h), fill=col, width=lw)
        d.line(_P([(0.08, 0.6), (0.22, 0.42), (0.45, 0.55), (0.58, 0.35), (0.85, 0.45)], w, h), fill=OR, width=lw, joint='curve')
        return _down(im, w, h)
    return _cache(('map', w, col), mk)


def compass(w, ang=0.0):
    """compass rose; ang in degrees (needle rotation)."""
    ang = round(ang, 1)
    def mk():
        im = _canvas(w, w); d = ImageDraw.Draw(im)
        R = w * SS / 2; c = (R, R)
        lw = int(w * SS * 0.018)
        d.ellipse([lw, lw, 2 * R - lw, 2 * R - lw], fill=(18, 20, 24, 215), outline=WH, width=lw)
        d.ellipse([R * 0.18, R * 0.18, R * 1.82, R * 1.82], outline=(120, 126, 134, 255), width=max(1, lw // 2))
        for k in range(72):
            a = math.radians(k * 5)
            r0 = R * (0.80 if k % 18 == 0 else (0.86 if k % 2 == 0 else 0.89))
            d.line([(R + math.sin(a) * r0, R - math.cos(a) * r0), (R + math.sin(a) * R * 0.93, R - math.cos(a) * R * 0.93)],
                   fill=WH if k % 18 == 0 else (170, 176, 184, 255), width=max(1, lw if k % 18 == 0 else lw // 2))
        f = ImageFont.truetype('/usr/share/fonts/opentype/inter/Inter-Bold.otf', int(R * 0.17))
        for lab, a in [('N', 0), ('E', 90), ('S', 180), ('W', 270)]:
            ar = math.radians(a)
            d.text((R + math.sin(ar) * R * 0.64, R - math.cos(ar) * R * 0.64), lab, font=f, fill=OR if lab == 'N' else WH, anchor='mm')
        a = math.radians(ang)
        def rp(x, y):
            return (R + x * math.cos(a) - y * math.sin(a), R + x * math.sin(a) + y * math.cos(a))
        L = R * 0.52; Wd = R * 0.09
        d.polygon([rp(0, -L), rp(Wd, 0), rp(-Wd, 0)], fill=OR)
        d.polygon([rp(0, L), rp(Wd, 0), rp(-Wd, 0)], fill=WH)
        d.ellipse([R - Wd * 0.6, R - Wd * 0.6, R + Wd * 0.6, R + Wd * 0.6], fill=DK, outline=WH, width=max(1, lw // 2))
        return _down(im, w, w)
    return _cache(('compass', w, ang), mk)


def person(h, cloth=(150, 156, 164), band=0.0, flip=False):
    """stylised standing figure; cloth = jacket colour; band = armband opacity 0..1"""
    band = round(band, 2)
    def mk():
        w = h * 0.5
        im = _canvas(w, h); d = ImageDraw.Draw(im)
        X = w * SS / 2; S = h * SS
        sk = (206, 210, 216, 255)
        cl = tuple(cloth) + (255,)
        r = S * 0.075
        d.ellipse([X - r, S * 0.02, X + r, S * 0.02 + 2 * r], fill=sk)
        # torso
        d.rounded_rectangle([X - S * 0.13, S * 0.19, X + S * 0.13, S * 0.56], int(S * 0.05), fill=cl)
        # arms
        for sgn in (-1, 1):
            x0 = X + sgn * S * 0.13
            d.rounded_rectangle([min(x0, x0 + sgn * S * 0.075), S * 0.20, max(x0, x0 + sgn * S * 0.075), S * 0.52], int(S * 0.035), fill=cl)
        # legs
        lg = (70, 76, 84, 255)
        d.rounded_rectangle([X - S * 0.12, S * 0.55, X - S * 0.015, S * 0.98], int(S * 0.03), fill=lg)
        d.rounded_rectangle([X + S * 0.015, S * 0.55, X + S * 0.12, S * 0.98], int(S * 0.03), fill=lg)
        if band > 0:
            sgn = 1 if flip else -1
            x0 = X + sgn * S * 0.13
            bx = [min(x0, x0 + sgn * S * 0.075) - S * 0.006, S * 0.29, max(x0, x0 + sgn * S * 0.075) + S * 0.006, S * 0.33]
            ov = Image.new('RGBA', im.size, (0, 0, 0, 0))
            ImageDraw.Draw(ov).rectangle(bx, fill=(222, 90, 14, int(255 * band)))
            im.alpha_composite(ov)
        return _down(im, w, h)
    return _cache(('person', h, tuple(cloth), band, flip), mk)


def coins(w):
    def mk():
        h = w * 0.85
        im = _canvas(w, h); d = ImageDraw.Draw(im)
        lw = int(w * SS * 0.03)
        for k in range(3):
            y = h * SS * (0.78 - k * 0.14)
            d.ellipse([w * SS * 0.05, y - h * SS * 0.1, w * SS * 0.55, y + h * SS * 0.1], fill=(40, 44, 50, 255), outline=WH, width=lw)
        P = lambda pts: [(x * w * SS, y * h * SS) for x, y in pts]
        d.line(P([(0.55, 0.85), (0.68, 0.6), (0.80, 0.68), (0.96, 0.18)]), fill=OR, width=lw * 2, joint='curve')
        d.polygon(P([(0.96, 0.08), (0.99, 0.3), (0.84, 0.22)]), fill=OR)
        return _down(im, w, h)
    return _cache(('coins', w), mk)


def fire(w):
    def mk():
        h = w
        im = _canvas(w, h); d = ImageDraw.Draw(im)
        P = lambda pts: [(x * w * SS, y * h * SS) for x, y in pts]
        outer = [(0.5, 0.02), (0.62, 0.22), (0.74, 0.30), (0.80, 0.50), (0.76, 0.68), (0.62, 0.80), (0.38, 0.80), (0.24, 0.68), (0.20, 0.50), (0.28, 0.36), (0.36, 0.42), (0.40, 0.22)]
        inner = [(0.5, 0.38), (0.60, 0.55), (0.60, 0.70), (0.5, 0.78), (0.40, 0.70), (0.40, 0.56)]
        d.polygon(P(outer), fill=OR)
        d.polygon(P(inner), fill=AM)
        lw = int(w * SS * 0.07)
        d.line(P([(0.15, 0.95), (0.85, 0.82)]), fill=WH, width=lw)
        d.line(P([(0.15, 0.82), (0.85, 0.95)]), fill=(170, 176, 184, 255), width=lw)
        return _down(im, w, h)
    return _cache(('fire', w), mk)


def crosshair(w, col=WH, k=1.0):
    k = round(k, 2)
    def mk():
        im = _canvas(w, w); d = ImageDraw.Draw(im)
        R = w * SS / 2; lw = int(w * SS * 0.04)
        rr = R * (0.62 + 0.3 * (1 - k))
        d.ellipse([R - rr, R - rr, R + rr, R + rr], outline=col, width=lw)
        g = R * 0.18
        for dx, dy in [(0, -1), (0, 1), (-1, 0), (1, 0)]:
            d.line([(R + dx * g, R + dy * g), (R + dx * R * 0.98, R + dy * R * 0.98)], fill=col, width=lw)
        d.ellipse([R - lw, R - lw, R + lw, R + lw], fill=OR)
        return _down(im, w, w)
    return _cache(('xh', w, col, k), mk)


def bag(w):
    def mk():
        h = w
        im = _canvas(w, h); d = ImageDraw.Draw(im)
        S = w * SS; lw = int(S * 0.04)
        d.rounded_rectangle([S * 0.12, S * 0.32, S * 0.88, S * 0.95], int(S * 0.12), fill=(40, 44, 50, 255), outline=WH, width=lw)
        d.arc([S * 0.32, S * 0.08, S * 0.68, S * 0.48], 180, 360, fill=WH, width=lw)
        f = ImageFont.truetype('/usr/share/fonts/opentype/inter/Inter-ExtraBold.otf', int(S * 0.42))
        d.text((S * 0.5, S * 0.64), '$', font=f, fill=WH, anchor='mm')
        return _down(im, w, h)
    return _cache(('bag', w), mk)


def cross(w, col=OR):
    def mk():
        im = _canvas(w, w); d = ImageDraw.Draw(im)
        S = w * SS; lw = int(S * 0.09)
        d.line([(S * 0.12, S * 0.12), (S * 0.88, S * 0.88)], fill=col, width=lw)
        d.line([(S * 0.12, S * 0.88), (S * 0.88, S * 0.12)], fill=col, width=lw)
        return _down(im, w, w)
    return _cache(('cross', w, col), mk)


def check(w):
    def mk():
        im = _canvas(w, w); d = ImageDraw.Draw(im)
        S = w * SS
        d.ellipse([0, 0, S - 1, S - 1], fill=OR)
        d.line([(S * 0.27, S * 0.52), (S * 0.43, S * 0.68), (S * 0.74, S * 0.34)], fill=WH, width=int(S * 0.11), joint='curve')
        return _down(im, w, w)
    return _cache(('check', w), mk)


def tag(txt, size=30):
    def mk():
        f = ImageFont.truetype('/usr/share/fonts/opentype/inter/Inter-Bold.otf', int(size * SS))
        bb = f.getbbox(txt)
        tw, th = bb[2] - bb[0], size * SS
        im = Image.new('RGBA', (int(tw + size * SS * 1.4), int(th * 1.9)), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        d.rounded_rectangle([0, 0, im.width - 1, im.height - 1], int(th * 0.35), fill=(10, 11, 14, 200), outline=(255, 255, 255, 90), width=int(SS * 2))
        d.text((im.width / 2, im.height / 2), txt, font=f, fill=WH, anchor='mm')
        return im.resize((im.width // SS, im.height // SS), Image.LANCZOS)
    return _cache(('tag', txt, size), mk)
