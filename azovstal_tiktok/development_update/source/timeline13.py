"""AZOVSTAL DAYZ — DEVELOPMENT UPDATE (video 13). Voice timeline (Cartesia Oleh, same chain as before)."""
import os
FPS = 60
TEMPO = float(os.environ.get('TEMPO13', 1.18))
TTS = 'tts13t'
CLIPS = {
    'd1': [(0.1, 3.01, "Виживальники, | маємо для вас | декілька | важливих новин!")],
    'd2': [(0.1, 4.29, "Почнемо з нашого | екрана завантаження. | Ми дещо поспішили | з його презентацією.")],
    'd3': [(0.1, 5.74, "Те, що ви побачили | в попередньому ролику, — | це робочий концепт, | який ще не повністю | інтегровано в DayZ.")],
    'd4': [(0.1, 0.98, "Перепрошуємо,"), (1.21, 2.6, "якщо створили | враження,"), (2.78, 3.81, "що він уже готовий.")],
    'd5': [(0.1, 3.96, "Ми провели перші | технічні випробування, | отримали певні результати"), (4.15, 5.64, "та продовжуємо розробку.")],
    'd6': [(0.1, 4.44, "Робимо все можливе, | щоб фінальний | екран завантаження | справді вас здивував.")],
    'd7': [(0.1, 2.77, "Окремо хочемо | подякувати | кожному з вас"), (2.95, 5.2, "за підтримку, | активність | та інтерес | до нашого проєкту.")],
    'd8': [(0.1, 3.57, "Ви навіть не уявляєте, | наскільки це | мотивує нас | рухатися далі.")],
    'd9': [(0.1, 6.72, "Наразі ми вкладаємося | в заплановані терміни | та вже незабаром | сподіваємося оголосити | дату першого | бета-тестування | AZOVSTAL.")],
    'd10': [(0.1, 2.51, "Також не забувайте | про нашу | Discord-спільноту.")],
    'd11': [(0.1, 0.87, "Приєднуйтесь,"), (1.12, 5.22, "знайомтеся, | знаходьте майбутніх | напарників | та діліться | своїми ідеями.")],
    'd12': [(0.1, 2.68, "Ми розглядаємо | кожну пропозицію,"), (2.89, 6.41, "і, можливо, | саме ваша ідея | стане частиною | нашого сервера.")],
    'd13': [(0.1, 6.66, "А коли наша | Discord-спільнота | досягне позначки | у 200 виживальників, | ми проведемо | невеликий, | але цікавий | розіграш!")],
    'd14': [(0.1, 0.81, "Дякуємо,"), (1.0, 1.76, "що ви з нами.")],
    'd15': [(0.11, 0.67, "AZOVSTAL."), (1.21, 2.05, "Це лише | початок.")],
}
ORDER = [f'd{i}' for i in range(1, 16)]
GAP_BEFORE = {'d1': 0.3, 'd2': 0.6, 'd3': 0.22, 'd4': 0.38, 'd5': 0.65, 'd6': 0.22, 'd7': 0.7, 'd8': 0.25, 'd9': 0.6,
              'd10': 0.6, 'd11': 0.18, 'd12': 0.3, 'd13': 0.55, 'd14': 0.65, 'd15': 0.5}
WEIGHT = {'AZOVSTAL.': 8, '200': 7, 'DayZ.': 6, 'Discord-спільноту.': 17, 'Discord-спільнота': 16}

VOICE = []
_prev_end = 0.0
for c in ORDER:
    lead = CLIPS[c][0][0] / TEMPO
    st = _prev_end + GAP_BEFORE[c] - lead
    VOICE.append((c, round(st, 3)))
    _prev_end = st + CLIPS[c][-1][1] / TEMPO
VS = dict(VOICE)
VO_END = _prev_end
DUR = round(VO_END + 2.1, 2)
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


CHUNKS = [c for c in _chunks() if c]
SUBS_G = [(VS[c] + a / TEMPO, VS[c] + b / TEMPO, ' '.join(t.replace('|', ' ').split())) for c, a, b, t in SEGS]
HOT = {"новин!", "концепт,", "Перепрошуємо,", "випробування,", "розробку.", "здивував.", "подякувати", "підтримку,", "мотивує",
       "бета-тестування", "AZOVSTAL.", "Discord-спільноту.", "напарників", "ідеями.", "ідея", "200", "розіграш!", "Дякуємо,", "початок."}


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


T_PZ = seg_start('d2') - 0.4       # scene 2: PROJECT ZERO concept
T_SORRY = seg_start('d4') - 0.2
T_TEST = seg_start('d5') - 0.45    # scene 3: technical tests
T_THX = seg_start('d7') - 0.45     # scene 4: thanks
T_BETA = seg_start('d9') - 0.4     # scene 5: beta
T_DC = seg_start('d10') - 0.4      # scene 6: discord
T_IDEA = seg_start('d12') - 0.1
T_GIVE = seg_start('d13') - 0.35   # scene 7: giveaway
T_FIN = seg_start('d14') - 0.4     # scene 8

if __name__ == '__main__':
    print('VO_END', round(VO_END, 2), 'DUR', DUR)
    for k in ['T_PZ', 'T_SORRY', 'T_TEST', 'T_THX', 'T_BETA', 'T_DC', 'T_IDEA', 'T_GIVE', 'T_FIN']:
        print(k, round(globals()[k], 2))
