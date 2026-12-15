"""AZOVSTAL DAYZ — «Ідеальний сервер DayZ» (video 18). ElevenLabs Mykola, real word timings from Speko transcribe."""
import json
FPS = 30
_d = json.load(open('/tmp/claude-0/s/971302904775/scratchpad/ep04/vo.json'))
WORDS = [(a, b, w) for w, a, b in _d['words']]
SEGV = _d['segs']
VO_END = WORDS[-1][1]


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


# ---- caption chunks: sentence / comma groups, <= 2 lines
def _chunks():
    out, cur = [], []
    L = lambda c: len(' '.join(w for _, _, w in c))
    for x in WORDS:
        cur.append(x)
        w = x[2]
        if w[-1] in '.?!' or (w[-1] in ',—' and L(cur) >= 22):
            out.append(cur); cur = []
    if cur:
        out.append(cur)
    fin = []
    for c in out:
        if L(c) <= 44:
            fin.append(c); continue
        PREF = {'для', 'та', 'якщо', 'за', 'і', 'ми'}
        best = min(range(1, len(c)), key=lambda i: abs(L(c[:i]) - L(c[i:])) - (9 if _norm(c[i][2]) in PREF else 0))
        fin += [c[:best], c[best:]]
    return fin


CHUNKS = _chunks()
HOT = {"ідеальний", "DayZ?", "DayZ.", "DayZ,", "зброї,", "трейдери,", "мітки", "карти.", "ванільний", "арсенал", "карту,", "компас",
       "GPS,", "пов'язками,", "нікнейм?", "атмосферу", "цінність,", "небезпечною,", "наслідки.", "сенс.", "AZOVSTAL.",
       "Vanilla+", "трейдерів,", "економікою,", "PvP.", "ідеальним", "спільноти"}

S1 = SEGV[0][1]
T_LIST = wt('відкриваєш') - 0.35          # server list sameness
T_NOISE = wt('сотні') - 0.3               # overload of mods
T_QUIET = wt('але') - 0.35                # silence: do we need it?
T_Q1 = SEGV[1][1] - 0.3                   # questions
T_Q2 = wt('навіщо', T_Q1 + 2) - 0.3
T_Q3 = wt('навіщо', T_Q2 + 2) - 0.3
T_ATM = SEGV[2][1] - 0.3                  # atmosphere
T_PHIL = SEGV[3][1] - 0.3                 # philosophy
T_AZ = wt('саме', T_PHIL + 3) - 0.3       # AZOVSTAL reveal
T_PIL = SEGV[4][1] - 0.3                  # pillars (concept)
T_CAND = wt('і', T_PIL + 3) - 0.3         # ideal candidate
T_FIN = wt('приєднуйся') - 0.35           # final card
DUR = round(VO_END + 3.9, 2)

if __name__ == '__main__':
    print('VO_END', VO_END, 'DUR', DUR)
    for k in ['T_LIST', 'T_NOISE', 'T_QUIET', 'T_Q1', 'T_Q2', 'T_Q3', 'T_ATM', 'T_PHIL', 'T_AZ', 'T_PIL', 'T_CAND', 'T_FIN']:
        print(k, round(globals()[k], 2))
    for c in CHUNKS:
        print(round(c[0][0], 2), ' '.join(w for _, _, w in c))
