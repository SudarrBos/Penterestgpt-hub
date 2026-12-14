"""AZOVSTAL ROADMAP — EPISODE 01 (video 15). Voice timeline (same Cartesia voice + chain as the series)."""
FPS = 30
TEMPO = 1.04
TTS = 'tts15'
CLIPS = {
    'r1': [(0.14, 1.79, "Яким ми бачимо | майбутнє DayZ?")],
    'r2': [(0.11, 0.71, "AZOVSTAL —"), (1.34, 2.81, "це не просто | черговий сервер.")],
    'r3': [(0.15, 2.02, "Ми створюємо власне | бачення гри,"), (2.2, 4.07, "зберігаючи її | справжню сутність.")],
    'r4': [(0.12, 1.2, "Власний інтерфейс,"), (1.49, 2.63, "продумана економіка,"), (2.97, 4.4, "унікальні модифікації"), (4.68, 5.99, "та тактичний PvP.")],
    'r5': [(0.07, 2.27, "Усе це заради | нового досвіду виживання.")],
    'r6': [(0.11, 0.87, "Без трейдерів"), (1.11, 2.37, "і зайвих | модифікацій.")],
    'r7': [(0.12, 0.9, "Наш пріоритет —"), (1.44, 2.18, "атмосфера,"), (2.38, 4.16, "баланс і | справжнє виживання.")],
    'r8': [(0.13, 1.25, "І це лише початок.")],
    'r9': [(0.1, 3.26, "У наступних випусках | ми розкриємо | наші плани детальніше.")],
    'r10': [(0.13, 2.97, "Підписуйся та приєднуйся | до нашої | Discord-спільноти.")],
}
ORDER = [f'r{i}' for i in range(1, 11)]
GAP_BEFORE = {'r1': 1.15, 'r2': 1.3, 'r3': 0.45, 'r4': 0.7, 'r5': 0.35, 'r6': 1.05, 'r7': 0.5, 'r8': 1.35, 'r9': 0.45, 'r10': 1.45}
WEIGHT = {'AZOVSTAL': 9, 'DayZ?': 6, 'PvP.': 7, 'Discord-спільноти.': 17}

VOICE = []
_prev_end = 0.0
for c in ORDER:
    lead = CLIPS[c][0][0] / TEMPO
    st = _prev_end + GAP_BEFORE[c] - lead
    VOICE.append((c, round(st, 3)))
    _prev_end = st + CLIPS[c][-1][1] / TEMPO
VS = dict(VOICE)
VO_END = _prev_end
DUR = round(VO_END + 2.25, 2)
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
HOT = {"DayZ?", "AZOVSTAL", "сутність.", "інтерфейс,", "економіка,", "модифікації", "PvP.", "виживання.", "трейдерів",
       "атмосфера,", "баланс", "початок.", "Discord-спільноти."}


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


T_PRES = seg_start('r2') - 0.55     # logo + UKRAINIAN VANILLA+ PROJECT
T_DIR = seg_start('r4') - 0.5       # development directions
T_PHIL = seg_start('r6') - 0.55     # vanilla+ philosophy
T_INT = seg_start('r8') - 0.6       # intrigue / ROADMAP EPISODE 01
T_FIN = seg_start('r10') - 0.75     # final / Discord

if __name__ == '__main__':
    print('VO_END', round(VO_END, 2), 'DUR', DUR)
    for k in ['T_PRES', 'T_DIR', 'T_PHIL', 'T_INT', 'T_FIN']:
        print(k, round(globals()[k], 2))
    for c in ORDER:
        print(c, round(seg_start(c), 2), round(seg_end(c), 2))
