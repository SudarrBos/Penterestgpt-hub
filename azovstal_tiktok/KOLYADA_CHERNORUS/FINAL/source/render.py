import numpy as np, subprocess, sys
from PIL import Image, ImageDraw, ImageFont, ImageFilter
K = '/tmp/claude-0/s/971302904775/scratchpad/kolyada'
W, H, FPS, T = 1080, 1920, 30, 25.0
CX = int(0.46*W); SW = int(0.80*W)
UNB = '/tmp/claude-0/s/971302904775/scratchpad/fonts2/Unbounded-800.ttf'
OSW = '/tmp/claude-0/s/971302904775/scratchpad/fonts/Oswald.ttf'
DJ = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'
F = lambda p, s: ImageFont.truetype(p, int(s))
ease = lambda x: 0 if x <= 0 else 1 if x >= 1 else x*x*(3-2*x)

def load(name):
    w, h = 480, 848
    raw = subprocess.run(['ffmpeg', '-v', 'error', '-i', f'{K}/C/{name}.mp4', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-'],
                         capture_output=True, check=True).stdout
    return np.frombuffer(raw, np.uint8).reshape(-1, h, w, 3)
CL = {n: load(n) for n in ['C1', 'C2', 'C3', 'C4']}
SRC_FPS = 24.0

def frame(name, s):
    a = CL[name]; f = np.clip(s*SRC_FPS, 0, len(a)-1); i = int(f); j = min(i+1, len(a)-1); k = f-i
    fr = a[i].astype(np.float32)*(1-k)+a[j].astype(np.float32)*k
    im = Image.fromarray(fr.astype(np.uint8)).resize((W, int(W*848/480)), Image.LANCZOS)
    im = im.filter(ImageFilter.UnsharpMask(radius=2, percent=60, threshold=2))
    y0 = (im.height-H)//2
    return np.asarray(im.crop((0, y0, W, y0+H)), np.float32)

# segments: (v0, v1, clip, s0, s1)
SEG = [(0.0, 5.2, 'C1', 0.0, 5.0), (4.8, 10.2, 'C2', 0.0, 5.0), (9.8, 17.2, 'C3', 0.0, 5.0), (16.8, 25.0, 'C4', 0.0, 5.0)]
def seg_frame(sg, t):
    v0, v1, n, s0, s1 = sg
    if n == 'C4':  # 16.8-22.4 plays clip, then hold last frame
        s = s0+(t-v0)*(s1-s0)/(22.4-v0)
    else:
        s = s0+(t-v0)*(s1-s0)/(v1-v0)
    return frame(n, s)
def shift(a, dx):
    dx = int(dx)
    if dx == 0: return a
    b = np.roll(a, dx, axis=1)
    if dx > 0: b[:, :dx] = a[:, :1]
    else: b[:, dx:] = a[:, -1:]
    return b
def hblur(a, r):
    r = int(r)
    if r < 2: return a
    c = np.cumsum(np.pad(a, ((0, 0), (r, r), (0, 0)), mode='edge'), axis=1)
    return (c[:, 2*r:]-c[:, :-2*r])[:, :W]/(2*r)

def base(t):
    act = [sg for sg in SEG if sg[0] <= t < sg[1]]
    if len(act) == 1: return seg_frame(act[0], t)
    A, B = act; p = ease((t-B[0])/(A[1]-B[0]))
    fa, fb = seg_frame(A, t), seg_frame(B, t)
    if B[2] == 'C2':  # POV blink hides the jump
        f = fa if p < 0.5 else fb
        c = abs(p-0.5)*2  # 0 closed .. 1 open
        yy = np.arange(H, dtype=np.float32)[:, None, None]
        lid = (H/2)*(1-c)**0.8; soft = 140
        mtop = np.clip((yy-lid+soft)/soft, 0, 1); mbot = np.clip((H-lid-yy+soft)/soft, 0, 1)
        return f*mtop*mbot*(0.35+0.65*c)
    if B[2] == 'C3':  # head turn to the right window: whip pan
        m = np.sin(np.pi*p)
        fa = hblur(shift(fa, -p*W*0.35), 60*m); fb = hblur(shift(fb, (1-p)*W*0.35), 60*m)
    return fa*(1-p)+fb*p

VIG = None
def finish(a, t):
    global VIG
    if VIG is None:
        yy, xx = np.mgrid[0:H, 0:W]; r = np.sqrt(((xx-W/2)/(W/2))**2+((yy-H/2)/(H/2))**2)
        VIG = (1-0.22*np.clip(r-0.55, 0, 1)**1.5)[..., None].astype(np.float32)
    a = a*VIG
    a += np.random.default_rng(int(t*1000)).normal(0, 3.0, (H, W, 1)).astype(np.float32)
    return np.clip(a, 0, 255)

def tlayer(txt, font, col, stroke=0, shadow=True):
    d0 = ImageDraw.Draw(Image.new('RGBA', (1, 1)))
    bb = d0.multiline_textbbox((0, 0), txt, font=font, align='center', spacing=int(font.size*0.18), stroke_width=stroke)
    w, h = bb[2]-bb[0]+80, bb[3]-bb[1]+80
    im = Image.new('RGBA', (w, h)); d = ImageDraw.Draw(im)
    if shadow:
        sh = Image.new('RGBA', (w, h)); ds = ImageDraw.Draw(sh)
        ds.multiline_text((40-bb[0], 44-bb[1]), txt, font=font, fill=(0, 0, 0, 200), align='center', spacing=int(font.size*0.18), stroke_width=stroke+2)
        im = Image.alpha_composite(im, sh.filter(ImageFilter.GaussianBlur(10))); d = ImageDraw.Draw(im)
    d.multiline_text((40-bb[0], 40-bb[1]), txt, font=font, fill=col, align='center', spacing=int(font.size*0.18), stroke_width=stroke, stroke_fill=(0, 0, 0, 255))
    return im
def fit(lay, maxw=SW):
    if lay.width-80 <= maxw: return lay
    s = maxw/(lay.width-80); return lay.resize((int(lay.width*s), int(lay.height*s)), Image.LANCZOS)
def paste(im, lay, cx, cy, alpha=1.0, scale=1.0):
    if alpha <= 0: return
    if scale != 1.0: lay = lay.resize((max(1, int(lay.width*scale)), max(1, int(lay.height*scale))), Image.LANCZOS)
    if alpha < 1:
        a = lay.split()[3].point(lambda v: int(v*alpha)); lay = lay.copy(); lay.putalpha(a)
    im.alpha_composite(lay, (int(cx-lay.width/2), int(cy-lay.height/2)))

WHITE = (245, 245, 245, 255); RED = (200, 30, 50, 255); GOLD = (255, 214, 120, 255)
L_POV = fit(tlayer('POV:', F(UNB, 60), GOLD))
L_TITLE = fit(tlayer('Різдво в Чорнорусі', F(UNB, 78), WHITE))
L_G1 = fit(tlayer('Христос народився!', F(UNB, 82), WHITE))
L_G2 = fit(tlayer('Славімо Його!', F(UNB, 82), GOLD))
L_H = fit(tlayer('AZOVSTAL DAYZ', F(OSW, 58), WHITE))
L_S = fit(tlayer('TikTok @azovstal_dayz  ·  YouTube @azovdayz', F(DJ, 32), (205, 205, 205, 255), shadow=True))
logo = Image.open('/home/user/Penterestgpt-hub/azovstal_tiktok/AZOVSTAL_CHRISTMAS_2026/REMOTION_PROJECT/public/logo.png').convert('RGBA')
logo = logo.resize((300, int(300*logo.height/logo.width)), Image.LANCZOS)

def render(t):
    a = base(t)
    if t > 22.0:  # darken for greeting
        a = a*(1-0.72*ease((t-22.0)/1.0))
    if t < 0.5: a = a*ease(t/0.5)
    if t > 24.4: a = a*(1-ease((t-24.4)/0.6))
    im = Image.fromarray(finish(a, t).astype(np.uint8)).convert('RGBA')
    # title 0.4-4.3, upper area over dark roof, inside safe zone
    pa = ease((t-0.4)/0.5)*(1-ease((t-3.8)/0.5)); pb = ease((t-0.8)/0.5)*(1-ease((t-3.8)/0.5))
    paste(im, L_POV, CX, 330, pa); paste(im, L_TITLE, CX, 425+(1-pb)*20, pb)
    # greeting 22.3-25
    out = 1-ease((t-24.4)/0.6)
    pl = ease((t-22.2)/0.7)*out; paste(im, logo, CX, 610, pl, 0.9+0.1*pl)
    p1 = ease((t-22.5)/0.6)*out; p2 = ease((t-23.0)/0.6)*out; p3 = ease((t-23.4)/0.6)*out
    paste(im, L_G1, CX, 900+(1-p1)*24, p1); paste(im, L_G2, CX, 1010+(1-p2)*24, p2)
    paste(im, L_H, CX, 1180, p3); paste(im, L_S, CX, 1255, p3*0.9)
    return np.asarray(im.convert('RGB'))

if __name__ == '__main__':
    if sys.argv[1] == 'test':
        for tt in map(float, sys.argv[2:]):
            Image.fromarray(render(tt)).save(f'{K}/test_{tt:05.2f}.jpg', quality=90)
    else:
        k, n = int(sys.argv[2]), int(sys.argv[3]); nf = int(T*FPS); a, b = nf*k//n, nf*(k+1)//n
        p = subprocess.Popen(['ffmpeg', '-v', 'error', '-y', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{W}x{H}', '-r', str(FPS), '-i', '-',
                              '-c:v', 'libx264', '-preset', 'slow', '-crf', '17', '-pix_fmt', 'yuv420p', f'{K}/seg{k}.mp4'], stdin=subprocess.PIPE)
        for i in range(a, b): p.stdin.write(render(i/FPS).tobytes())
        p.stdin.close(); p.wait()
