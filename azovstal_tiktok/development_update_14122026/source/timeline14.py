"""AZOVSTAL DAYZ — DEVELOPMENT UPDATE 14.12 (video 14). Voice timeline (Cartesia Oleh, same chain as before)."""
FPS = 30
TEMPO = 1.12
TTS = 'tts14'
CLIPS = {
    'e1': [(0.14, 2.54, "Наші відео | почали блокувати | та видаляти.")],
    'e2': [(0.12, 0.77, "Можливо,"), (1.02, 3.67, "це скарги | конкурентів | або недоброзичливців.")],
    'e3': [(0.14, 1.45, "Але нас це | не зупинить.")],
    'e4': [(0.14, 2.14, "Поки хтось намагається | нам завадити,"), (2.55, 4.42, "ми продовжуємо | створювати AZOVSTAL.")],
    'e5': [(0.15, 1.64, "І зараз ви бачите | вже не концепт."), (2.24, 4.79, "Це фрагмент нашого | власного екрана | завантаження,"), (5.14, 6.67, "інтегрованого | безпосередньо в гру.")],
    'e6': [(0.12, 0.82, "Ми знаємо,"), (1.02, 2.62, "як сильно ви | чекаєте відкриття."), (3.13, 3.68, "Повірте,"), (3.93, 5.43, "ми чекаємо | не менше за вас.")],
    'e7': [(0.12, 2.14, "Але масштабні | та якісні проєкти"), (2.38, 3.87, "не створюються | за кілька днів.")],
    'e8': [(0.14, 1.31, "Дякуємо кожному,"), (1.52, 2.38, "хто вірить у нас"), (2.58, 3.25, "і підтримує.")],
    'e9': [(0.16, 2.44, "Приєднуйтеся до нашої | Discord-спільноти.")],
    'e10': [(0.1, 0.67, "AZOVSTAL."), (1.0, 2.08, "Ми тільки | починаємо.")],
}
ORDER = [f'e{i}' for i in range(1, 11)]
GAP_BEFORE = {'e1': 0.85, 'e2': 1.2, 'e3': 1.3, 'e4': 0.5, 'e5': 1.1, 'e6': 0.7, 'e7': 1.3, 'e8': 2.0, 'e9': 0.55, 'e10': 0.8}
WEIGHT = {'AZOVSTAL.': 8, 'Discord-спільноти.': 17}

VOICE = []
_prev_end = 0.0
for c in ORDER:
    lead = CLIPS[c][0][0] / TEMPO
    st = _prev_end + GAP_BEFORE[c] - lead
    VOICE.append((c, round(st, 3)))
    _prev_end = st + CLIPS[c][-1][1] / TEMPO
VS = dict(VOICE)
VO_END = _prev_end
DUR = round(VO_END + 2.8, 2)
SEGS = [(c, a, b, txt) for c in ORDER for a, b, txt in CLIPS[c]]


def _words():
    out = []
    for c, a, b, txt in SEGS:
        a, b = a / TEMPO, b / TEMPO
        ws = txt.replace('|', ' ').split()
        wts = [WEIGHT.get(w, len(w.strip(',.!?—:«»')) + 2.2) for w in ws]
        tot = sum(wts); t = VS[c] + a; span = b - a
        for w, k in zip(ws, wts):
            d = span * k / tot
            out.append((t, t + d, w)); t += d
    return out


WORDS = _words()


def _chunks():
    ch, i = [], 0
    for c, a, b, txt in SEGS:
        for part in txt.split('|'):
            n = len(part.split())
            if n:
                ch.append(WORDS[i:i + n]); i += n
    return ch


CHUNKS = _chunks()
SUBS_G = [(VS[c] + a / TEMPO, VS[c] + b / TEMPO, ' '.join(t.replace('|', ' ').split())) for c, a, b, t in SEGS]
HOT = {"блокувати", "видаляти.", "зупинить.", "AZOVSTAL.", "концепт.", "гру.", "відкриття.", "днів.", "Дякуємо", "Discord-спільноти.", "починаємо."}


def _norm(w):
    return w.strip(',.!?—:«»').lower()


def wt(word, after=0.0):
    for a, b, w in WORDS:
        if a >= after and _norm(w) == word.lower():
            return a
    raise KeyError(word)


def wend(word, after=0.0):
    for a, b, w in WORDS:
        if a >= after and _norm(w) == word.lower():
            return b
    raise KeyError(word)


def seg_start(c, i=0):
    return VS[c] + CLIPS[c][i][0] / TEMPO


def seg_end(c, i=-1):
    return VS[c] + CLIPS[c][i][1] / TEMPO


T_BLK = seg_start('e2') - 0.45    # scene 2: blocked posts screenshot
T_STOP = seg_start('e3') - 0.55   # scene 3: blackout + "НАС ЦЕ НЕ ЗУПИНИТЬ"
T_PZ = seg_start('e5') - 0.6      # scene 4: real PROJECT ZERO recording
T_QUAL = seg_start('e7') - 0.5    # scene 5: quality needs time
T_FIN = seg_start('e8') - 0.6     # scene 6: final

if __name__ == '__main__':
    print('VO_END', round(VO_END, 2), 'DUR', DUR)
    for k in ['T_BLK', 'T_STOP', 'T_PZ', 'T_QUAL', 'T_FIN']:
        print(k, round(globals()[k], 2))
