FPS = 60
TEMPO = 1.03
CLIPS = {
    's1': [(0.13, 0.62, "Друзі,"), (0.77, 1.30, "сорі,"), (1.39, 2.28, "що так довго.")],
    's2': [(0.09, 2.65, "Але ми ж казали, | що Discord буде сьогодні?")],
    's3a': [(0.14, 1.16, "По часу вклалися.")],
    's3b': [(0.11, 0.53, "Хех!")],
    's4': [(0.13, 0.61, "Ну що,"), (0.78, 2.68, "офіційний Discord | AZOVSTAL DAYZ"), (2.89, 3.44, "відкрито!")],
    's5': [(0.15, 2.29, "Тепер ви можете | стежити за розробкою,"), (2.64, 4.53, "першими дізнаватися | про оновлення,")],
    's6': [(0.13, 1.69, "ділитися своїми ідеями,"), (2.07, 4.57, "спілкуватися | та знаходити | майбутніх напарників.")],
    's7': [(0.14, 1.76, "Попереду ще | багато цікавого,"), (1.85, 4.25, "але тепер ми будемо | проходити цей шлях | разом.")],
    's8': [(0.17, 2.71, "Посилання на Discord | уже в шапці профілю.")],
    's9': [(0.12, 0.89, "Залітайте,"), (1.09, 1.59, "друзі!"), (1.77, 2.81, "Чекаємо | на кожного!")],
}
ORDER = ['s1', 's2', 's3a', 's3b', 's4', 's5', 's6', 's7', 's8', 's9']
GAP_BEFORE = {'s1': 0.2, 's2': 0.32, 's3a': 0.25, 's3b': 0.6, 's4': 0.65, 's5': 0.8, 's6': 0.3, 's7': 1.3, 's8': 0.95, 's9': 0.3}
WEIGHT = {'Discord': 7, 'AZOVSTAL': 9, 'DAYZ': 5, 'Хех!': 4}

VOICE = []
_prev_end = 0.0
for c in ORDER:
    lead = CLIPS[c][0][0] / TEMPO
    st = _prev_end + GAP_BEFORE[c] - lead
    VOICE.append((c, round(st, 3)))
    _prev_end = st + CLIPS[c][-1][1] / TEMPO
VS = dict(VOICE)
VO_END = _prev_end
DUR = round(VO_END + 3.6, 2)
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
HOT = {"сорі,", "довго.", "Discord", "сьогодні?", "вклалися.", "Хех!", "відкрито!", "розробкою,", "оновлення,", "ідеями,",
       "спілкуватися", "напарників.", "цікавого,", "разом.", "профілю.", "кожного!"}


def wt(word, after=0.0):
    for a, b, w in WORDS:
        if a >= after and w.strip(',.!?—:').lower() == word.lower():
            return a
    raise KeyError(word)


def seg_start(c, i=0):
    return VS[c] + CLIPS[c][i][0] / TEMPO


def seg_end(c, i=-1):
    return VS[c] + CLIPS[c][i][1] / TEMPO


T_CLOCK = seg_start('s2') - 0.12
T_SMUG = seg_start('s3a') - 0.1
T_HEH = seg_start('s3b') - 0.05
T_REV = seg_start('s4') - 0.45          # riser/ build into reveal
T_OPEN = wt('відкрито')                  # bass drop
T_UI = seg_end('s4') + 0.35              # discord demo
T_ATM = seg_start('s7') - 0.55
T_LIM = wt('разом') + 0.1                # "ЦЕ ЛИШЕ ПОЧАТОК"
T_CTA = seg_start('s8') - 0.4
T_END = DUR

if __name__ == '__main__':
    print(VOICE, 'VO_END', round(VO_END, 2), 'DUR', DUR)
    for k in ['T_CLOCK', 'T_SMUG', 'T_HEH', 'T_REV', 'T_OPEN', 'T_UI', 'T_ATM', 'T_LIM', 'T_CTA']:
        print(k, round(globals()[k], 2))
    for w in WORDS: print(round(w[0], 2), w[2], end=' | ')
