"""AZOVSTAL ROADMAP — EPISODE 03 (video 17) «PROJECT ZERO — Початок зараження». Same Cartesia voice + chain as the series."""
FPS = 30
TEMPO = 1.04
TTS = 'tts17'
CLIPS = {
    'r1': [(0.15, 2.05, "Кожна катастрофа | має свій початок."), (2.76, 4.33, "Але що сталося | з Чорноруссю?")],
    'r2': [(0.15, 2.11, "Саме тому ми створюємо | PROJECT ZERO —"), (2.54, 4.98, "власний кінематографічний | екран завантаження.")],
    'r3': [(0.13, 1.86, "Поширення | невідомої інфекції."), (2.26, 3.52, "Падіння цивілізації."),
           (4.08, 7.0, "Світ, у якому залишилися | лише заражені та ті,"), (7.3, 8.47, "хто намагається вижити.")],
    'r4': [(0.15, 1.4, "Це вже не | просто концепт."), (2.0, 3.7, "Ми інтегрували | розробку в гру"),
           (4.1, 6.73, "та продовжуємо | її тестування й удосконалення.")],
    'r5': [(0.13, 2.63, "Ми хочемо, щоб занурення | у світ AZOVSTAL"), (3.09, 5.79, "починалося ще до | першого кроку | твого персонажа.")],
}
ORDER = ['r1', 'r2', 'r3', 'r4', 'r5']
GAP_BEFORE = {'r1': 0.9, 'r2': 0.7, 'r3': 0.75, 'r4': 0.75, 'r5': 0.7}
WEIGHT = {'AZOVSTAL': 9, 'PROJECT': 7, 'ZERO': 5, '—': 0.5}
VOICE = []
_prev_end = 0.0
for c in ORDER:
    lead = CLIPS[c][0][0] / TEMPO
    st = _prev_end + GAP_BEFORE[c] - lead
    VOICE.append((c, round(st, 3)))
    _prev_end = st + CLIPS[c][-1][1] / TEMPO
VS = dict(VOICE)
VO_END = _prev_end
DUR = round(VO_END + 5.0, 2)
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
HOT = {"катастрофа", "початок.", "Чорноруссю?", "PROJECT", "ZERO", "кінематографічний", "інфекції.", "цивілізації.",
       "заражені", "вижити.", "концепт.", "гру", "тестування", "AZOVSTAL", "першого", "кроку"}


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


T_PZ = seg_start('r2') - 0.4      # PROJECT ZERO: launch, header, satellite map
T_SPR = seg_start('r3') - 0.4     # spread of the infection, map <-> world
T_DEV = seg_start('r4') - 0.4     # real development: details of the integrated screen
T_SURV = seg_start('r5') - 0.4    # survival: PZ -> spawn -> world
T_FIN = VO_END + 0.45             # final card

if __name__ == '__main__':
    print('VO_END', round(VO_END, 2), 'DUR', DUR)
    for k in ['T_PZ', 'T_SPR', 'T_DEV', 'T_SURV', 'T_FIN']:
        print(k, round(globals()[k], 2))
    for c in ORDER:
        print(c, round(seg_start(c), 2), round(seg_end(c), 2))
