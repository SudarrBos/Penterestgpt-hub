"""AZOVSTAL DAYZ — COMMUNITY / FOUNDERS ERA. Voice timeline (Cartesia Oleh, same chain as before)."""
FPS = 60
TEMPO = 1.12
TTS = 'tts12'
# (start, end, text) inside each raw TTS clip, from speech-interval detection; '|' = caption chunk break
CLIPS = {
    'c1': [(0.14, 2.02, "Ми ще навіть | не відкрили | ігровий сервер,"), (2.21, 3.57, "а нас уже | понад п’ятдесят!")],
    'c2': [(0.14, 1.18, "Ви підтримуєте нас,"), (1.61, 3.05, "ділитеся | своїми ідеями"), (3.42, 5.17, "та з нетерпінням | чекаєте відкриття.")],
    'c3': [(0.16, 5.89, "Саме ваша підтримка | дає нам натхнення | та наснагу | продовжувати розробку | й рухатися | до нашої мети.")],
    'c4': [(0.12, 1.77, "Ми докладемо | максимум зусиль,"), (2.12, 3.85, "щоб ваші надії | на наш проєкт"), (4.16, 5.07, "не були марними.")],
    'c5': [(0.14, 3.28, "Як і обіцяли, | ексклюзивну роль | «Епоха засновників»"), (3.78, 5.88, "уже видано | учасникам | нашої спільноти.")],
    'c6': [(0.11, 0.83, "А можливо,"), (1.01, 3.08, "ви хотіли б | отримати ще | щось унікальне?")],
    'c7': [(0.14, 0.41, "Те,"), (0.8, 2.6, "що назавжди | залишиться | лише у тих,"), (3.07, 5.85, "хто приєднався | до нас | ще до офіційного | відкриття.")],
    'c8': [(0.14, 1.63, "Пишіть свої ідеї | в коментарях.")],
    'c9': [(0.12, 1.45, "Дякуємо кожному | з вас!")],
    'c10': [(0.12, 0.69, "AZOVSTAL."), (1.13, 2.2, "Ми тільки | починаємо!")],
}
ORDER = ['c1', 'c2', 'c3', 'c4', 'c5', 'c6', 'c7', 'c8', 'c9', 'c10']
GAP_BEFORE = {'c1': 0.35, 'c2': 1.1, 'c3': 0.6, 'c4': 0.5, 'c5': 1.25, 'c6': 1.35, 'c7': 0.35, 'c8': 0.45, 'c9': 0.75, 'c10': 1.05}
WEIGHT = {'AZOVSTAL.': 8}

VOICE = []
_prev_end = 0.0
for c in ORDER:
    lead = CLIPS[c][0][0] / TEMPO
    st = _prev_end + GAP_BEFORE[c] - lead
    VOICE.append((c, round(st, 3)))
    _prev_end = st + CLIPS[c][-1][1] / TEMPO
VS = dict(VOICE)
VO_END = _prev_end
DUR = round(VO_END + 2.6, 2)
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
            n = len(part.split()); ch.append(WORDS[i:i + n]); i += n
    return ch


CHUNKS = _chunks()
SUBS_G = [(VS[c] + a / TEMPO, VS[c] + b / TEMPO, ' '.join(t.replace('|', ' ').split())) for c, a, b, t in SEGS]
HOT = {"п’ятдесят!", "підтримуєте", "ідеями", "відкриття.", "підтримка", "натхнення", "наснагу", "мети.", "максимум", "марними.",
       "обіцяли,", "«Епоха", "засновників»", "видано", "унікальне?", "назавжди", "офіційного", "ідеї", "коментарях.", "Дякуємо", "AZOVSTAL.", "починаємо!"}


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


T_MSG = seg_start('c2') - 0.35
T_MOT = seg_start('c3') - 0.3
T_DEV = seg_start('c4') - 0.25
T_ROLE = seg_start('c5') - 1.0
T_ISSUED = wt('уже', seg_start('c5')) - 0.15
T_ASK = seg_start('c6') - 0.45
T_FIN = seg_start('c9') - 0.35

if __name__ == '__main__':
    print(VOICE, 'VO_END', round(VO_END, 2), 'DUR', DUR)
    for k in ['T_MSG', 'T_MOT', 'T_DEV', 'T_ROLE', 'T_ISSUED', 'T_ASK', 'T_FIN']:
        print(k, round(globals()[k], 2))
    print(' | '.join(f"{a:.2f} {w}" for a, b, w in WORDS))
