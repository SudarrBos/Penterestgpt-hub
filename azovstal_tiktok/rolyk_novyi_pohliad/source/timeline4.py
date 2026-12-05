FPS = 30
DUR = 40.5
VOICE = [("s1",0.45),("s2",4.9),("s3",13.4),("s4",17.9),("s5",24.3),("s6",29.1),("s7",32.0)]
VS = dict(VOICE)
# speech segments (clip, start, end, text) from silencedetect
SEGS = [
 ("s1",0.12,2.12,"Ми хочемо змінити | твій погляд | на Дейзі."),
 ("s1",2.69,4.03,"Але не змінювати | саму гру."),
 ("s2",0.17,2.06,"Повністю новий | дизайн інтерфейсу,"),
 ("s2",2.27,4.71,"власні механіки | та ексклюзивні | рішення,"),
 ("s2",5.14,7.90,"яких нам ще | не доводилося | зустрічати | на інших серверах."),
 ("s3",0.16,3.30,"При цьому Азовсталь | залишатиметься | сервером | Ваніла Плюс."),
 ("s4",0.15,0.85,"Без трейдерів,"),
 ("s4",1.18,3.49,"без сотень | зайвих модифікацій"),
 ("s4",3.96,5.87,"та механік, | які руйнують | атмосферу виживання."),
 ("s5",0.16,2.31,"Кожне нововведення | повинно мати сенс"),
 ("s5",2.58,4.11,"і покращувати | ігровий досвід."),
 ("s6",0.13,1.63,"Ми не створюємо | іншу гру."),
 ("s7",0.12,2.55,"Ми хочемо зробити | знайомий тобі | Дейзі кращим."),
]
# words that get crimson emphasis
HOT = {"погляд","Дейзі.","гру.","новий","дизайн","ексклюзивні","Ваніла","Плюс.","Без","трейдерів,","сенс","кращим.","інтерфейсу,","виживання.","іншу"}

def _words():
    out = []
    for c, a, b, txt in SEGS:
        ws = txt.replace('|', ' ').split()
        wts = [len(w.strip(',.')) + 2.2 for w in ws]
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
            ch.append(WORDS[i:i + n]); i += n
    return ch
CHUNKS = _chunks()
# subtitles for SRT (sentence segments)
SUBS_G = [(VS[c]+a, VS[c]+b, ' '.join(t.replace('|',' ').split())) for c,a,b,t in SEGS]

T_VANILLA = 15.95; T_NOTRADER = 18.05; T_PVP = 20.4
T_FINAL = 31.2; T_IMPACT = 31.45; T_CTA = 35.4
# hero pose schedule (start time, pose); None = hidden
POSES = [(0.0,'point'),(3.05,'up'),(4.75,'palm'),(7.15,'surprise'),(9.9,'think'),(13.3,'neutral'),
         (T_VANILLA,'celebrate'),(17.85,'shrug'),(21.6,'neutral'),(24.2,'up'),(28.9,'palm'),(31.0,None),(T_CTA,'wink')]
HERO_IN = 0.25
