FPS = 30
TEMPO = 1.15
CLIPS = {
    'v1': [(0.11, 1.78, "Хочеш отримати | ексклюзивну роль,"), (2.25, 5.58, "яку після відкриття | нашого сервера | більше ніхто | не зможе отримати?")],
    'v2': [(0.13, 1.61, "Тоді слухай уважно!")],
    'v3': [(0.13, 0.98, "Виживальники,"), (1.29, 2.06, "ви просили"), (2.38, 3.05, "ми почули.")],
    'v4': [(0.13, 3.0, "Офіційний Discord | AZOVSTAL DAYZ | вже відкрито!")],
    'v5': [(0.15, 1.68, "Тут ви можете | спілкуватися,"), (1.89, 3.17, "знаходити однодумців,"), (3.7, 8.18, "стежити за розробкою | та пропонувати | власні ідеї | для майбутнього сервера.")],
    'v6': [(0.11, 3.01, "А всі, хто приєднається | до відкриття | ігрового сервера,"), (3.36, 4.8, "отримають | ексклюзивну роль"), (5.59, 6.54, "на згадку про те,"), (6.92, 8.82, "що були з нами | із самого початку.")],
    'v7a': [(0.15, 3.17, "Також у Discord є | окремий розділ | підтримки проєкту.")],
    'v7b': [(0.14, 2.54, "Якщо маєте бажання | допомогти нашій розробці"), (3.12, 3.98, "будемо вдячні."), (4.62, 5.93, "Це виключно | добровільно.")],
    'v8': [(0.1, 1.98, "Попереду ще | багато цікавого.")],
    'v9': [(0.18, 2.16, "Посилання вже | в описі профілю.")],
    'v10': [(0.17, 0.93, "Побачимось,"), (1.09, 1.89, "виживальнику!")],
}
ORDER = ['v1', 'v2', 'v3', 'v4', 'v5', 'v6', 'v7a', 'v7b', 'v8', 'v9', 'v10']
GAP_BEFORE = {'v1': 0.2, 'v2': 0.3, 'v3': 0.45, 'v4': 0.4, 'v5': 0.55, 'v6': 0.6, 'v7a': 0.75, 'v7b': 0.3, 'v8': 0.6, 'v9': 1.45, 'v10': 0.3}
WEIGHT = {'Discord': 7, 'AZOVSTAL': 9, 'DAYZ': 5}

VOICE = []
_prev_end = 0.0
for c in ORDER:
    lead = CLIPS[c][0][0] / TEMPO
    st = _prev_end + GAP_BEFORE[c] - lead
    VOICE.append((c, round(st, 3)))
    _prev_end = st + CLIPS[c][-1][1] / TEMPO
VS = dict(VOICE)
VO_END = _prev_end
DUR = round(VO_END + 2.4, 2)
SEGS = [(c, a, b, txt) for c in ORDER for a, b, txt in CLIPS[c]]


def _words():
    out = []
    for c, a, b, txt in SEGS:
        a, b = a / TEMPO, b / TEMPO
        ws = txt.replace('|', ' ').split()
        wts = [WEIGHT.get(w, len(w.strip(',.!?—:')) + 2.2) for w in ws]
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
HOT = {"ексклюзивну", "роль,", "роль", "уважно!", "просили", "почули.", "Discord", "відкрито!", "спілкуватися,", "однодумців,", "розробкою",
       "ідеї", "початку.", "підтримки", "вдячні.", "добровільно.", "цікавого.", "профілю.", "виживальнику!"}


def wt(word, after=0.0):
    for a, b, w in WORDS:
        if a >= after and w.strip(',.!?—:').lower() == word.lower():
            return a
    raise KeyError(word)


def seg_start(c, i=0):
    return VS[c] + CLIPS[c][i][0] / TEMPO


def seg_end(c, i=-1):
    return VS[c] + CLIPS[c][i][1] / TEMPO


T_ASK = seg_start('v2') - 0.1
T_HEAR = seg_start('v3') - 0.25
T_OPEN0 = seg_start('v4') - 0.3
T_OPEN = wt('відкрито')
T_UI = seg_start('v5') - 0.3
T_ROLE = seg_start('v6') - 0.35
T_SUP = seg_start('v7a') - 0.4
T_ATM = seg_start('v8') - 0.35
T_CTA = seg_start('v9') - 0.3

if __name__ == '__main__':
    print(VOICE, 'VO_END', round(VO_END, 2), 'DUR', DUR)
    for k in ['T_ASK', 'T_HEAR', 'T_OPEN0', 'T_OPEN', 'T_UI', 'T_ROLE', 'T_SUP', 'T_ATM', 'T_CTA']:
        print(k, round(globals()[k], 2))
    print(' | '.join(f"{a:.2f} {w}" for a, b, w in WORDS))
