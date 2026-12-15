import sys; sys.argv = ['x', 'none']
exec(open('render18.py').read().split("if __name__ == '__main__':")[0])
s = SHOTS[0]
t = 2.0
a, bg = _view(s, t)
big_ = Image.fromarray((a * 255).astype(np.uint8)).resize((int(H * PW / PH), H), Image.LANCZOS)
x0 = (big_.width - W) // 2 - 60
f = np.asarray(big_.crop((x0, 0, x0 + W, H)).filter(ImageFilter.GaussianBlur(3)), np.float32) / 255
f = grade(f, 0.7, 1.12)
yy = np.arange(H, dtype=np.float32)[:, None, None]
f = f * (1 - 0.72 * np.clip((yy - 700) / 600, 0, 1)) * (1 - 0.35 * np.clip((600 - yy) / 500, 0, 1))
f = f * 0.62 + BLACK * 0.12
f = glow_disc(f, 540, 1200, 420, np.array([0.9, 0.45, 0.15], np.float32), 0.07)
f = over(f, logo_frame(170, None), 540, 380, 1.0, shadow=0.6)
f = over(f, T('AZOVSTAL DAYZ  ·  UKRAINIAN VANILLA+', 30, AMBER, 'inter', 'Bold', 8), 540, 520, 1.0, shadow=0.8)
f = over(f, big('ІДЕАЛЬНИЙ', 150, 'SemiBold', 10), 540, 1120, 1.0, shadow=0.85)
f = over(f, big('СЕРВЕР DAYZ?', 128, 'SemiBold', 10), 540, 1270, 1.0, shadow=0.85)
f = hline(f, 540, 1360, 180, 1.0, ORANGE, 5)
f = over(f, T('ЧИ ПОТРІБНІ СОТНІ МОДІВ?', 46, WHITE, 'oswald', 'Light', 10), 540, 1430, 1.0, shadow=0.8)
f = over(f, cache('stbadge', lambda: _status_img('СЕРВЕР У РОЗРОБЦІ', (240, 150, 70))), 540, 1540, 1.0, shadow=0.5)
im = Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8))
im.save(f"{OUT}/COVER.png")
print('ok')
