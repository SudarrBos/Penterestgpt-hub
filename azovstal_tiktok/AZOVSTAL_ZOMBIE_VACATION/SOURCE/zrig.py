"""Stylised cartoon infected — a small 2D rig drawn with PIL (original drawings, no game assets)."""
import math
from PIL import Image, ImageDraw

S = 2  # supersample factor of the canvas the rig draws on
OW = 0.7  # outline weight


def P(x, y):
    return (x * S, y * S)


class _N:
    """ImageDraw proxy that sorts bounding boxes (mirrored rigs flip x0/x1)."""
    def __init__(self, d):
        self.d = d

    def __getattr__(self, n):
        f = getattr(self.d, n)
        if n in ('ellipse', 'rectangle', 'rounded_rectangle', 'chord', 'arc', 'pieslice'):
            def g(xy, *a, **kw):
                (x0, y0), (x1, y1) = xy
                return f([(min(x0, x1), min(y0, y1)), (max(x0, x1), max(y0, y1))], *a, **kw)
            return g
        return f


def _mix(a, b, k):
    return tuple(int(a[i] + (b[i] - a[i]) * k) for i in range(3))


def _lit(c, warm):
    return _mix(c, (min(255, c[0] + 80), min(255, c[1] + 40), max(0, c[2] - 8)), warm)


def _shade(c, k=0.72):
    return tuple(int(v * k) for v in c[:3])


def _pt(a, ang, l):
    r = math.radians(ang)
    return (a[0] + l * math.cos(r), a[1] + l * math.sin(r))


def _seg(d, p, q, w, O):
    d.line([P(*p), P(*q)], fill=O, width=int((w + 6 * OW) * S))
    for c in (p, q):
        r = (w + 6 * OW) / 2
        d.ellipse([P(c[0] - r, c[1] - r), P(c[0] + r, c[1] + r)], fill=O)


def _segc(d, p, q, w, col):
    d.line([P(*p), P(*q)], fill=col, width=int(w * S))
    for c in (p, q):
        d.ellipse([P(c[0] - w / 2, c[1] - w / 2), P(c[0] + w / 2, c[1] + w / 2)], fill=col)


def limb(d, a, ang1, l1, ang2, l2, w1, w2, col, O):
    b = _pt(a, ang1, l1); c = _pt(b, ang2, l2)
    _seg(d, a, b, w1, O); _seg(d, b, c, w2, O)
    _segc(d, a, b, w1, col); _segc(d, b, c, w2, col)
    return b, c


def boot(d, c, shin_ang, sx, k, col, O):
    toe = _pt(c, shin_ang - 90 * sx, 26 * k)
    heel = _pt(c, shin_ang + 90 * sx, 8 * k)
    _seg(d, heel, toe, 18 * k, O)
    _segc(d, heel, toe, 18 * k, col)


def zombie(d0, x, y, k=1.0, pose=None, look=None, warm=0.0):
    """x,y = hip point. Angles are absolute degrees for a right-facing figure (0 = forward, 90 = down);
    flip mirrors the figure to face left."""
    d = _N(d0)
    p = dict(lean=0.0, jaw=0.0, eyes=0.8, brow=0.0, bob=0.0,
             ua_b=95, fa_b=60, ua_f=70, fa_f=-40,
             th_b=0, sh_b=95, th_f=-6, sh_f=88,
             mug=None, mug_tilt=0.0, hat=False, phone=None, flip=False)
    if pose:
        p.update(pose)
    L = dict(skin=(132, 150, 118), coat=(78, 86, 66), pants=(52, 58, 70), boot=(36, 32, 28), hair=(40, 36, 32),
             scarf=None, out=(14, 15, 18))
    if look:
        L.update(look)
    O = L['out']
    sx = -1 if p['flip'] else 1
    skin, coat, pants = _lit(L['skin'], warm), _lit(L['coat'], warm), _lit(L['pants'], warm)
    bootc = _lit(L['boot'], warm * 0.6)

    def A(a):
        return a if sx > 0 else 180 - a

    y = y + p['bob']
    tl = 112 * k
    lean = math.radians(p['lean'])
    ux, uy = math.sin(lean) * sx, -math.cos(lean)
    sh = (x + ux * tl, y + uy * tl)
    nx, ny = -uy, ux

    # back leg + back arm
    hipb = (x - sx * 4 * k, y)
    b1, b2 = limb(d, hipb, A(p['th_b']), 60 * k, A(p['sh_b']), 62 * k, 30 * k, 26 * k, _shade(pants, 0.8), O)
    boot(d, b2, A(p['sh_b']), sx, k, _shade(bootc, 0.8), O)
    shb = (sh[0] - sx * 22 * k, sh[1] + 6 * k)
    eb, hb = limb(d, shb, A(p['ua_b']), 50 * k, A(p['fa_b']), 48 * k, 24 * k, 20 * k, _shade(coat, 0.78), O)
    d.ellipse([P(hb[0] - 12 * k, hb[1] - 12 * k), P(hb[0] + 12 * k, hb[1] + 12 * k)], fill=_shade(skin, 0.8), outline=O, width=int(OW * 3 * S))

    # torso
    wt, wb = 92 * k, 70 * k
    q = [(x - nx * wb / 2, y - ny * wb / 2 + 10 * k), (x + nx * wb / 2, y + ny * wb / 2 + 10 * k),
         (sh[0] + nx * wt / 2, sh[1] + ny * wt / 2), (sh[0] - nx * wt / 2, sh[1] - ny * wt / 2)]
    d.polygon([P(*v) for v in q], fill=coat)
    back = [q[0], q[3]] if sx > 0 else [q[1], q[2]]
    mid_b = ((q[0][0] + q[1][0]) / 2, (q[0][1] + q[1][1]) / 2)
    mid_t = ((q[2][0] + q[3][0]) / 2, (q[2][1] + q[3][1]) / 2)
    d.polygon([P(*back[0]), P(mid_b[0] - sx * 10 * k, mid_b[1]), P(mid_t[0] - sx * 14 * k, mid_t[1]), P(*back[1])], fill=_shade(coat, 0.82))
    d.polygon([P(*v) for v in q], outline=O, width=int(OW * 5 * S))
    d.line([P(mid_t[0] + sx * 10 * k, mid_t[1] + 4 * k), P(mid_b[0] + sx * 8 * k, mid_b[1] + 8 * k)], fill=_shade(coat, 0.58), width=int(OW * 3 * S))
    for f in (0.3, 0.6):
        a_ = (mid_b[0] + (mid_t[0] - mid_b[0]) * f - sx * 18 * k, mid_b[1] + (mid_t[1] - mid_b[1]) * f)
        d.line([P(*a_), P(a_[0] - sx * 12 * k, a_[1] - 10 * k)], fill=_shade(coat, 0.6), width=int(OW * 3 * S))
    if L['scarf']:
        sc = _lit(L['scarf'], warm)
        d.rounded_rectangle([P(sh[0] - 40 * k, sh[1] - 12 * k), P(sh[0] + 40 * k, sh[1] + 12 * k)], int(12 * k * S), fill=sc, outline=O, width=int(OW * 4 * S))
        tail = (sh[0] - sx * 26 * k, sh[1] + 8 * k)
        d.polygon([P(*tail), P(tail[0] + sx * 18 * k, tail[1]), P(tail[0] + sx * 10 * k, tail[1] + 52 * k), P(tail[0] - sx * 6 * k, tail[1] + 48 * k)], fill=sc, outline=O, width=int(OW * 3 * S))

    # front leg
    f1, f2 = limb(d, (x + sx * 8 * k, y + 4 * k), A(p['th_f']), 62 * k, A(p['sh_f']), 64 * k, 32 * k, 27 * k, pants, O)
    boot(d, f2, A(p['sh_f']), sx, k, bootc, O)

    # head
    hr = 42 * k
    hc = (sh[0] + sx * 10 * k + ux * 30 * k, sh[1] + uy * 34 * k)
    d.line([P(*sh), P(*hc)], fill=O, width=int((22 + 6 * OW) * k * S))
    d.line([P(*sh), P(*hc)], fill=_shade(skin, 0.8), width=int(22 * k * S))
    box = [P(hc[0] - hr * 0.92, hc[1] - hr * 1.02), P(hc[0] + hr * 0.92, hc[1] + hr * 0.9)]
    d.ellipse(box, fill=skin)
    d.chord([P(hc[0] - sx * hr * 0.92, hc[1] - hr * 1.0), P(hc[0] - sx * hr * 0.02 + sx * 0, hc[1] + hr * 0.88)],
            90 if sx > 0 else 270, 270 if sx > 0 else 450, fill=_shade(skin, 0.85))
    d.ellipse(box, outline=O, width=int(OW * 5 * S))
    ex_ = hc[0] - sx * hr * 0.5
    d.ellipse([P(ex_ - 10 * k, hc[1] - 6 * k), P(ex_ + 10 * k, hc[1] + 16 * k)], fill=_shade(skin, 0.8), outline=O, width=int(OW * 3 * S))
    jo = p['jaw']
    mx = hc[0] + sx * hr * 0.42; my = hc[1] + hr * 0.5
    mw, mh = 22 * k, 6 * k + jo * 20 * k
    d.ellipse([P(mx - mw / 2, my - mh / 2), P(mx + mw / 2, my + mh / 2)], fill=(52, 18, 20), outline=O, width=int(OW * 3 * S))
    if jo > 0.25:
        d.rectangle([P(mx - mw / 2 + 4 * k, my - mh / 2 + 2 * k), P(mx + mw / 2 - 4 * k, my - mh / 2 + 6 * k)], fill=(226, 220, 196))
    if not p['hat']:
        for i in range(6):
            a = -160 + i * 20
            r = math.radians(a)
            q0 = (hc[0] + math.cos(r) * hr * 0.86, hc[1] - hr * 0.06 + math.sin(r) * hr * 0.96)
            q1 = (hc[0] + math.cos(r) * hr * 1.16, hc[1] - hr * 0.06 + math.sin(r) * hr * 1.22)
            d.line([P(*q0), P(*q1)], fill=L['hair'], width=int(OW * 6 * S))
    es = p['eyes']
    for ex in (0.02, 0.5):
        ecx = hc[0] + sx * ex * hr; ecy = hc[1] - hr * 0.08
        rr = 12 * k * (1 + 0.45 * max(0, es - 1))
        d.ellipse([P(ecx - rr * 1.2, ecy - rr * 1.05), P(ecx + rr * 1.2, ecy + rr * 1.05)], fill=(34, 38, 32))
        ir = rr * (0.62 if es <= 1 else 0.8)
        d.ellipse([P(ecx - ir, ecy - ir), P(ecx + ir, ecy + ir)], fill=(236, 240, 206))
        pr = ir * (0.42 if es <= 1 else 0.3)
        d.ellipse([P(ecx + sx * ir * 0.25 - pr, ecy - pr), P(ecx + sx * ir * 0.25 + pr, ecy + pr)], fill=(22, 22, 22))
        if es < 1:
            lid = (1 - es)
            yl = ecy - rr * 1.2 + rr * 2.2 * lid
            d.rectangle([P(ecx - rr * 1.3, ecy - rr * 1.3), P(ecx + rr * 1.3, yl)], fill=skin)
            d.line([P(ecx - rr * 1.2, yl), P(ecx + rr * 1.2, yl)], fill=O, width=int(OW * 3 * S))
        bw = p['brow']
        d.line([P(ecx - rr * 1.25, ecy - rr * 1.35 - bw * 10 * k), P(ecx + rr * 1.25, ecy - rr * 1.5 - bw * 12 * k)], fill=O, width=int(OW * 6 * S))
    d.line([P(hc[0] - sx * hr * 0.15, hc[1] - hr * 0.78), P(hc[0] + sx * hr * 0.25, hc[1] - hr * 0.52)], fill=(110, 46, 46), width=int(OW * 3 * S))
    for f in (0.3, 0.6):
        a_ = (hc[0] - sx * hr * 0.15 + sx * hr * 0.4 * f, hc[1] - hr * 0.78 + hr * 0.26 * f)
        d.line([P(a_[0] - 5 * k, a_[1] + 5 * k), P(a_[0] + 5 * k, a_[1] - 5 * k)], fill=(110, 46, 46), width=int(OW * 2 * S))
    nxp = hc[0] + sx * hr * 0.86; nyp = hc[1] + hr * 0.16
    d.polygon([P(nxp - sx * 12 * k, nyp - 12 * k), P(nxp + sx * 4 * k, nyp + 6 * k), P(nxp - sx * 12 * k, nyp + 8 * k)], fill=_shade(skin, 0.88), outline=O, width=int(OW * 3 * S))
    if p['hat']:
        by = hc[1] - hr * 0.7
        tip = (hc[0] - sx * hr * 1.45, hc[1] - hr * 1.05)
        top = (hc[0] - sx * hr * 0.15, hc[1] - hr * 1.85)
        d.polygon([P(hc[0] - hr * 0.98, by), P(hc[0] + hr * 0.98, by), P(hc[0] + sx * hr * 0.4, hc[1] - hr * 1.5), P(*top),
                   P(tip[0] + sx * 6 * k, tip[1] - 4 * k), P(tip[0] + sx * 16 * k, tip[1] + 10 * k), P(hc[0] - sx * hr * 0.6, hc[1] - hr * 1.2)],
                  fill=_lit((176, 26, 34), warm), outline=O, width=int(OW * 4 * S))
        d.rounded_rectangle([P(hc[0] - hr * 1.08, by - 12 * k), P(hc[0] + hr * 1.08, by + 14 * k)], int(12 * k * S), fill=(240, 240, 236), outline=O, width=int(OW * 4 * S))
        d.ellipse([P(tip[0] - 15 * k, tip[1] - 15 * k), P(tip[0] + 15 * k, tip[1] + 15 * k)], fill=(240, 240, 236), outline=O, width=int(OW * 4 * S))

    # front arm + props
    shf = (sh[0] + sx * 20 * k, sh[1] + 6 * k)
    ef, hf = limb(d, shf, A(p['ua_f']), 52 * k, A(p['fa_f']), 50 * k, 26 * k, 22 * k, coat, O)
    out = dict(head=hc, hand=hf, hand_b=hb, sh=sh)
    if p['mug'] is not None:
        mxc, myc = hf[0] + sx * 8 * k, hf[1] - 14 * k
        t = math.radians(p['mug_tilt'] * sx)

        def R(u, v):
            return (mxc + u * math.cos(t) - v * math.sin(t), myc + u * math.sin(t) + v * math.cos(t))
        hcx = R(sx * 22 * k, 0)
        d.ellipse([P(hcx[0] - 11 * k, hcx[1] - 12 * k), P(hcx[0] + 11 * k, hcx[1] + 12 * k)], outline=O, width=int(OW * 7 * S))
        body = [R(-18 * k, -24 * k), R(18 * k, -24 * k), R(16 * k, 22 * k), R(-16 * k, 22 * k)]
        d.polygon([P(*v) for v in body], fill=p['mug'], outline=O, width=int(OW * 4 * S))
        top_ = [R(-15 * k, -23 * k), R(15 * k, -23 * k), R(15 * k, -17 * k), R(-15 * k, -17 * k)]
        d.polygon([P(*v) for v in top_], fill=(122, 66, 28))
        out['mug_top'] = R(0, -30 * k)
    d.ellipse([P(hf[0] - 13 * k, hf[1] - 13 * k), P(hf[0] + 13 * k, hf[1] + 13 * k)], fill=skin, outline=O, width=int(OW * 3 * S))
    if p['phone'] is not None:
        px_, py_ = hf[0] + sx * 2 * k, hf[1] - 30 * k
        d.rounded_rectangle([P(px_ - 17 * k, py_ - 30 * k), P(px_ + 17 * k, py_ + 30 * k)], int(6 * k * S), fill=(18, 20, 24), outline=O, width=int(OW * 3 * S))
        d.rounded_rectangle([P(px_ - 13 * k, py_ - 25 * k), P(px_ + 13 * k, py_ + 25 * k)], int(3 * k * S), fill=p['phone'])
        out['phone'] = (px_, py_)
        d.ellipse([P(hf[0] - 13 * k, hf[1] - 13 * k), P(hf[0] + 13 * k, hf[1] + 13 * k)], fill=skin, outline=O, width=int(OW * 3 * S))
    return out
