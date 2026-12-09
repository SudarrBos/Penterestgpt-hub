FPS = 30
TEMPO = 1.15
# speech intervals inside each raw clip (seconds, measured) and caption text per interval ('|' = chunk split)
CLIPS = {
    's1': [(0.09, 2.34, "Гравці DayZ | діляться на два типи.")],
    's2': [(0.11, 2.05, "Одні визнають | тільки першу особу,"), (2.44, 3.76, "максимальне занурення,"),
           (4.22, 7.01, "реалістичні перестрілки | та тактичний PvP.")],
    's3': [(0.14, 4.99, "Інші люблять | класичний DayZ | із можливістю перемикатися | між першою та третьою особою.")],
    's4': [(0.13, 1.35, "І хто ж із них правий?")],
    's5': [(0.10, 0.61, "Та яка,"), (0.83, 1.41, "в біса,"), (1.67, 2.21, "різниця?")],
    's6': [(0.12, 2.08, "Ми вирішили | не обмежувати ваш вибір."),
           (2.78, 6.30, "Саме тому плануємо | запуск одразу двох серверів | нашого проєкту.")],
    's7': [(0.11, 1.27, "AZOVSTAL №1 —"), (1.87, 3.18, "виключно перша особа.")],
    's8': [(0.11, 1.25, "AZOVSTAL №2 —"), (1.63, 3.02, "перша та третя особа.")],
    's9': [(0.06, 0.79, "Два сервери."), (1.25, 2.60, "Однаковий Vanilla+."), (3.00, 3.94, "Одна концепція."), (4.59, 5.47, "Дві перспективи.")],
    's10': [(0.12, 0.98, "А тепер цікаво,"), (1.09, 2.31, "кого серед вас більше?"), (2.71, 3.63, "Пиши в коментарях:"), (3.90, 5.75, "1PP чи 3PP?")],
}
ORDER = ['s1', 's2', 's3', 's4', 's5', 's6', 's7', 's8', 's9', 's10']
GAP_BEFORE = {'s1': 0.30, 's2': 0.30, 's3': 0.35, 's4': 0.35, 's5': 0.30, 's6': 1.15, 's7': 0.55, 's8': 0.45, 's9': 0.45, 's10': 0.55}
# spoken weight override (word drawn short but spoken long)
WEIGHT = {'DayZ': 6, 'PvP.': 8, '№1': 5, '№2': 4, 'AZOVSTAL': 9, 'Vanilla+.': 11, '1PP': 7, '3PP?': 7}

VOICE = []
_t = 0.0
_prev_end = 0.0
for c in ORDER:
    lead = CLIPS[c][0][0] / TEMPO
    st = _prev_end + GAP_BEFORE[c] - lead
    VOICE.append((c, round(st, 3)))
    _prev_end = st + CLIPS[c][-1][1] / TEMPO
VS = dict(VOICE)
VO_END = _prev_end
DUR = round(VO_END + 1.9, 2)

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
HOT = {"DayZ", "типи.", "першу", "занурення,", "перестрілки", "PvP.", "класичний", "перемикатися", "правий?", "біса,", "різниця?",
       "вибір.", "двох", "серверів", "№1", "№2", "перша", "третя", "Vanilla+.", "концепція.", "перспективи.", "більше?", "1PP", "3PP?"}


def wt(word, after=0.0):
    for a, b, w in WORDS:
        if a >= after and w.strip(',.!?—:').lower() == word.lower():
            return a
    raise KeyError(word)


def seg_start(c, i=0):
    return VS[c] + CLIPS[c][i][0] / TEMPO


def seg_end(c, i=-1):
    return VS[c] + CLIPS[c][i][1] / TEMPO


T_HOOK = 0.0
T_1PP = seg_start('s2') - 0.15
T_3PP = seg_start('s3') - 0.2
T_VS = seg_start('s4') - 0.2
T_DIFF = seg_start('s5') - 0.08
T_ANN = seg_start('s6') - 0.35
T_C1 = seg_start('s7') - 0.3
T_C2 = seg_start('s8') - 0.3
T_BOTH = seg_start('s9') - 0.3
T_FIN = seg_start('s10') - 0.3
T_LOGO = VO_END + 0.35

if __name__ == '__main__':
    print(VOICE, 'VO_END', round(VO_END, 2), 'DUR', DUR)
    for k in ['T_1PP', 'T_3PP', 'T_VS', 'T_DIFF', 'T_ANN', 'T_C1', 'T_C2', 'T_BOTH', 'T_FIN', 'T_LOGO']:
        print(k, round(globals()[k], 2))
