"""AZOVSTAL ROADMAP — EPISODE 02 (video 16). Voice timeline (same Cartesia voice + chain as the series)."""
FPS = 30
TEMPO = 1.04
TTS = 'tts16'
CLIPS = {
    'q1': [(0.14, 3.36, "А що, якби DayZ | отримала абсолютно | новий інтерфейс?")],
    'q2': [(0.12, 3.23, "В AZOVSTAL ми поступово | переосмислюємо | весь інтерфейс гри.")],
    'q3': [(0.13, 1.7, "Починаючи | із самого запуску.")],
    'q4': [(0.13, 1.2, "Нове головне меню,"), (1.58, 2.44, "налаштування,"), (2.79, 4.79, "меню паузи | та діалогові вікна.")],
    'q5': [(0.15, 0.97, "Єдиний стиль,"), (1.16, 3.73, "українська локалізація | та увага до деталей.")],
    'q6': [(0.14, 4.88, "Навіть звичайне | завантаження гри | ми перетворюємо | на частину історії | постапокаліптичного світу.")],
    'qb': [(0.14, 3.57, "Це наш перший | повноцінний бета-запуск | з оновленим дизайном.")],
    'q7': [(0.15, 0.68, "Попереду —"), (1.22, 2.26, "власний інвентар,"), (2.6, 3.4, "ігрова карта,"), (3.67, 5.62, "інтерфейс виживання | та екран смерті.")],
    'q8': [(0.13, 1.72, "Ми змінюємо | вигляд DayZ,"), (1.95, 3.48, "але зберігаємо | її сутність.")],
    'q9': [(0.16, 1.76, "Приєднуйся | до AZOVSTAL.")],
}
ORDER = ['q1', 'q2', 'q3', 'q4', 'q5', 'q6', 'qb', 'q7', 'q8', 'q9']
GAP_BEFORE = {'q1': 0.45, 'q2': 0.55, 'q3': 0.3, 'q4': 0.75, 'q5': 0.3, 'q6': 0.65, 'qb': 0.45, 'q7': 0.55, 'q8': 0.6, 'q9': 0.4}
WEIGHT = {'AZOVSTAL': 9, 'AZOVSTAL.': 9, 'DayZ': 6, 'DayZ,': 6}
VOICE = []
_prev_end = 0.0
for c in ORDER:
    lead = CLIPS[c][0][0] / TEMPO
    st = _prev_end + GAP_BEFORE[c] - lead
    VOICE.append((c, round(st, 3)))
    _prev_end = st + CLIPS[c][-1][1] / TEMPO
VS = dict(VOICE)
VO_END = _prev_end
DUR = round(VO_END + 1.4, 2)
SEGS = [(c, a, b, txt) for c in ORDER for a, b, txt in CLIPS[c]]


def _words():
    out = []
    for c, a, b, txt in SEGS:
        a, b = a / TEMPO, b / TEMPO
        ws = txt.replace('|', ' ').split()
        wts = [WEIGHT.get(w, len(w.strip(',.!?—:«»')) + 2.2) if w != '—' else 0.5 for w in ws]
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
HOT = {"DayZ", "інтерфейс?", "AZOVSTAL", "запуску.", "меню,", "налаштування,", "паузи", "вікна.", "стиль,", "локалізація",
       "деталей.", "завантаження", "історії", "інвентар,", "карта,", "виживання", "смерті.", "бета-запуск", "сутність.", "AZOVSTAL."}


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


T_MENU = seg_start('q2') - 0.45     # launch, intro, main menu
T_SET = seg_start('q4') - 0.45      # settings, tabs, dialogs, in-game settings
T_PZ = seg_start('q6') - 0.45       # PROJECT ZERO loading screen -> first full beta launch (spawn)
T_FUT = seg_start('q7') - 0.4       # planned: inventory, map, survival UI, death screen
T_FIN = seg_start('q8') - 0.45      # final

if __name__ == '__main__':
    print('VO_END', round(VO_END, 2), 'DUR', DUR)
    for k in ['T_MENU', 'T_SET', 'T_PZ', 'T_FUT', 'T_FIN']:
        print(k, round(globals()[k], 2))
    for c in ORDER:
        print(c, round(seg_start(c), 2), round(seg_end(c), 2))
