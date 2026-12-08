FPS = 30
DUR = 31.0
VOICE = [("s1",0.5),("s2",4.6),("s3",8.3),("s4",16.9),("s5",22.6),("s6",26.3)]
VS = dict(VOICE)
SEGS = [
 ("s1",0.02,2.06,"Ви постійно запитуєте | нас про Discord."),
 ("s1",2.41,3.80,"І нарешті | маємо відповідь!"),
 ("s2",0.02,3.15,"Вже завтра | відкриваємо нашу спільноту | AZOVSTAL DAYZ."),
 ("s3",0.14,1.66,"Там ви зможете | спілкуватися,"),
 ("s3",1.91,3.80,"знайомитися з іншими | виживальниками,"),
 ("s3",4.33,8.10,"стежити за розробкою | та першими дізнаватися | про новини проєкту."),
 ("s4",0.12,2.29,"Ми хочемо створити | не просто ігровий сервер,"),
 ("s4",2.74,4.90,"а справжню українську | DayZ-спільноту."),
 ("s5",0.16,2.80,"Тож підписуйся, | щоб не пропустити | відкриття."),
 ("s6",0.16,1.38,"Побачимось у Discord,"),
 ("s6",1.65,2.45,"виживальнику!"),
]
HOT = {"Discord.","Discord,","відповідь!","завтра","AZOVSTAL","DAYZ.","спілкуватися,","виживальниками,","розробкою","новини","українську","DayZ-спільноту.","підписуйся,","відкриття.","виживальнику!"}

def _words():
    out = []
    for c, a, b, txt in SEGS:
        ws = txt.replace('|', ' ').split()
        wts = [len(w.strip(',.!')) + 2.2 for w in ws]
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
SUBS_G = [(VS[c]+a, VS[c]+b, ' '.join(t.replace('|',' ').split())) for c,a,b,t in SEGS]

T_TOMORROW = 4.6
T_DISCORD = 8.0
T_WINTER = 16.6
T_LOGO = 22.4
# channel switches in the chat mock (global time, channel index)
CH_SW = [(8.3,3),(10.2,4),(12.6,2),(14.2,0)]
POSES = [(0.0,'neutral'),(2.85,'up'),(T_TOMORROW,'celebrate'),(8.3,'palm'),(10.2,'point'),(12.6,'think'),(14.2,'palm'),
         (16.9,'neutral'),(19.5,'up'),(22.6,'point'),(26.3,'wink')]
HERO_IN = 0.0
