import numpy as np
from PIL import Image, ImageDraw, ImageFont, ImageFilter
S='/tmp/claude-0/s/971302904775/scratchpad/stmt/'; B=S+'kling/B/'; O=S+'sb/'
OSW='/tmp/claude-0/s/971302904775/scratchpad/fonts/Oswald.ttf'; DJ='/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'; DJB='/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'
PW,PH=360,640
RED=(176,52,52); GRN=(70,170,100); GREY=(160,165,172); BLUE=(70,120,190); YEL=(225,190,70); BG=(14,14,16)
def F(p,s): return ImageFont.truetype(p,s)
def cover(im,w=PW,h=PH):
    im=im.convert('RGB'); r=max(w/im.width,h/im.height); im=im.resize((int(im.width*r)+1,int(im.height*r)+1),Image.LANCZOS)
    x=(im.width-w)//2; y=(im.height-h)//2; return im.crop((x,y,x+w,y+h))
def ctext(d,y,t,f,fill,W=PW):
    for line in t.split('\n'):
        bb=d.textbbox((0,0),line,font=f); d.text(((W-bb[2])//2,y),line,font=f,fill=fill); y+=bb[3]+10
    return y
def ill(name,over=None,col=(240,240,240),y=0.12,size=34):
    im=cover(Image.open(B+name))
    if over:
        d=ImageDraw.Draw(im,'RGBA'); d.rectangle((0,int(PH*y)-16,PW,int(PH*y)+len(over.split('\n'))*(size+12)+8),fill=(0,0,0,120))
        ctext(d,int(PH*y),over,F(OSW,size),col)
    return im
def typo(t,col,size=40,sub=None):
    im=Image.new('RGB',(PW,PH),BG); d=ImageDraw.Draw(im)
    n=len(t.split('\n')); y=PH//2-n*(size+10)//2
    y=ctext(d,y,t,F(OSW,size),col)
    if sub: ctext(d,y+20,sub,F(DJ,16),GREY)
    return im
def evid(path,blur=False,hl=None,note=None,trans=None,crop=None):
    im=Image.new('RGB',(PW,PH),(22,23,26)); s=Image.open(path).convert('RGB')
    if crop: s=s.crop(crop)
    if blur: s=s.filter(ImageFilter.GaussianBlur(6))
    r=(PW-30)/s.width; s=s.resize((PW-30,int(s.height*r)),Image.LANCZOS)
    if s.height>PH-200: s=s.crop((0,0,s.width,PH-200))
    y=(PH-s.height)//2-30; im.paste(s,(15,y)); d=ImageDraw.Draw(im,'RGBA')
    d.rectangle((15,y,15+s.width,y+s.height),outline=(200,200,200,90),width=2)
    if hl: d.rectangle((15+hl[0]*s.width,y+hl[1]*s.height,15+hl[2]*s.width,y+hl[3]*s.height),outline=hl[4],width=4)
    yy=y+s.height+18
    if trans: yy=ctext(d,yy,trans,F(DJ,15),(225,225,225))
    if note: ctext(d,yy+6,note,F(DJ,14),GREY)
    return im
def info(title,steps,col=GREY,hi=None):
    im=Image.new('RGB',(PW,PH),BG); d=ImageDraw.Draw(im)
    ctext(d,90,title,F(OSW,28),(235,235,235)); y=190
    for i,s in enumerate(steps):
        c=hi.get(i,col) if hi else col
        d.rounded_rectangle((40,y,PW-40,y+64),12,outline=c,width=3); ctext(d,y+20,s,F(DJB,14),c)
        if i<len(steps)-1: d.line((PW//2,y+64,PW//2,y+96),fill=GREY,width=3); d.polygon([(PW//2-8,y+88),(PW//2+8,y+88),(PW//2,y+98)],fill=GREY)
        y+=100
    return im
def dev(path,label):
    im=cover(Image.open(path)); d=ImageDraw.Draw(im,'RGBA')
    d.rounded_rectangle((20,PH-110,PW-20,PH-50),10,fill=(0,0,0,170),outline=YEL,width=2)
    ctext(d,PH-92,label,F(DJB,13),YEL); return im

P=[ # (time, type, img, desc, kling_anim)
('0:00','ТИПОГРАФІКА',typo('ЧУЖІ МОДИФІКАЦІЇ?\nСПІВПРАЦЯ З RU?\nСПЕКУЛЯЦІЯ\nНА НАЗВІ?',RED,42),'Звинувачення наростають кінетичним текстом',0),
('0:04','ДОКАЗ',evid(S+'shots/10.png',blur=True,note='справжні фрагменти обговорення\nніки й аватари розмиті'),'Справжні скриншоти, стос, швидкий наїзд',0),
('0:08','ІЛЮСТРАЦІЯ',ill('s1_a.png'),'Нічна кімната, червоне світло сповіщень',1),
('0:13','ТИПОГРАФІКА',typo('ЧАС\nРОЗСТАВИТИ\nКРАПКИ НАД «І»',(240,240,240),46),'Пауза, чорний кадр',0),
('0:16','ІЛЮСТРАЦІЯ',ill('s2_a_fix.png','ДМИТРО\nзасновник AZOVSTAL',y=0.80,size=30),'Крупний план, представлення',1),
('0:26','ТИПОГРАФІКА',typo('10 ГРУДНЯ',(240,240,240),64,'лічильник дати'),'Дата друкується',0),
('0:29','ІЛЮСТРАЦІЯ',ill('s3_b.png'),'На порожній монітор вмонтовується справжнє листування',1),
('0:38','ДОКАЗ',evid(S+'shots/27.png',hl=(0.01,0.752,1.0,0.842,YEL),note='справжнє повідомлення kot.dev\nпідсвічування фрази про RU / EU'),'Скриншот 27, поява по рядках',0),
('0:50','ТИПОГРАФІКА',typo('НЕДОСТАТНЯ\nПЕРЕВІРКА —\nНАША ПОМИЛКА',(240,240,240),42),'Визнання помилки, стримано',0),
('0:57','ІЛЮСТРАЦІЯ',ill('s4_a.png'),'Усвідомлення, холодне світло',0),
('1:05','ІНФОГРАФІКА',info('ХРОНОЛОГІЯ',['ПРОПОЗИЦІЯ ДОПОМОГИ','СПІВПРАЦЯ','НОВА ІНФОРМАЦІЯ','ПРИПИНЕННЯ'],hi={3:RED}),'Анімована хронологія',0),
('1:13','ІЛЮСТРАЦІЯ',ill('s4b_a.png','СПІВПРАЦЮ\nПРИПИНЕНО',col=(235,235,235),y=0.42,size=40),'Порожня кімната + штамп',0),
('1:20','ІЛЮСТРАЦІЯ',ill('s5_a.png','16 СЕРПНЯ',col=(250,230,180),y=0.10,size=44),'Флешбек: перемотування хронології',1),
('1:30','ДОКАЗ',evid(S+'shots/29.png',crop=(560,100,974,262),hl=(0.27,0.57,0.85,0.73,YEL),note='справжня сторінка Steam Workshop\nзнімок до видалення\nплашка: «МОД ВИДАЛЕНО З WORKSHOP»'),'Workshop: дата 16.08, далі плашка про видалення',0),
('1:52','ІНФОГРАФІКА',info('BUILDING BACKPACK',['BREATHE INTERACTIVE · KOKOS','ОДИН З АВТОРІВ ОРИГІНАЛУ','ArtemkaRU — НА ПЕРЕВІРЦІ'],hi={0:(235,235,235),1:(235,235,235),2:GREY}),'Без висновків щодо прав',0),
('2:02','ІЛЮСТРАЦІЯ',ill('s6_a.png','26 ГРУДНЯ',y=0.08,size=44),'Лист із вибаченням',0),
('2:06','ДОКАЗ',evid(S+'shots/30_reflow.png',hl=(0.0,0.495,1.0,0.615,(150,150,155)),trans='Уточнення: модифікація була завантажена\nдо Steam Workshop 16 серпня. Наразі її\nвидалено особисто засновником проєкту.',note='лист без змін, повністю'),'Повний лист без змін + чесне уточнення до неточного абзацу',0),
('2:12','ДОКАЗ',evid(S+'shots/28.png',hl=(0.0,0.0,1.0,1.0,GRN),trans='«Все гаразд... можете\nвикористовувати мод далі!»',note='відповідь Kokos + переклад'),'Наш лист → відповідь автора',0),
('2:22','ТИПОГРАФІКА',typo('ДОЗВІЛ\nВІД АВТОРА\nОТРИМАНО',GRN,48),'Зелений, підтверджений факт',0),
('2:48','ІЛЮСТРАЦІЯ',ill('s7_a.png','ПОВАГА\nВІДПОВІДАЛЬНІСТЬ\nУКРАЇНСЬКА СПІЛЬНОТА',y=0.06,size=28),'Узагальнений пейзаж, без руїн і людей',1),
('3:05','ІЛЮСТРАЦІЯ',ill('s8_a.png'),'Робота над власним інтерфейсом',0),
('3:10','ТИПОГРАФІКА',typo('ПРАЦЮЄМО НАД:\nВЛАСНИМ\nІНТЕРФЕЙСОМ\nНОВИМИ\nМЕХАНІКАМИ',(240,240,240),40),'Кінетичний список, без геймплею й обіцянок',0),
('3:16','ІЛЮСТРАЦІЯ',ill('s8b_a.png'),'Деталь: ескізи інтерфейсу',0),
('3:24','ТИПОГРАФІКА',typo('НЕ ЧЕРГОВИЙ\nСЕРВЕР DAYZ.\nЩОСЬ СВОЄ.',(240,240,240),44),'Акцент перед фіналом',0),
('3:37','ТИПОГРАФІКА',typo('МИ НЕ ПРОСИМО\nВІРИТИ НАМ\nНА СЛОВО',(240,240,240),42),'Тиша, повільна поява',0),
('3:43','ІЛЮСТРАЦІЯ',ill('s9_b_fix.png','СУДІТЬ НАС ЗА ДІЯМИ\nЗА РЕЗУЛЬТАТОМ',y=0.06,size=28),'Погляд у вікно, зимовий світ',0),
('3:58','ІЛЮСТРАЦІЯ',ill('s9b_a.png','AZOVSTAL\nРОЗРОБКА ТРИВАЄ',col=(240,240,240),y=0.40,size=40),'Логотип; «Побачимося в Чорнорусі»',1),
]
TC={'ІЛЮСТРАЦІЯ':(235,235,235),'ДОКАЗ':GRN,'ІНФОГРАФІКА':BLUE,'ТИПОГРАФІКА':(200,200,200),'РОЗРОБКА':YEL}
CW,CH=PW+24,PH+150; per=9; sheets=[P[i:i+per] for i in range(0,len(P),per)]
for si,sh in enumerate(sheets):
    cols=3; rows=(len(sh)+cols-1)//cols
    I=Image.new('RGB',(cols*CW+24,rows*CH+110),(8,8,10)); d=ImageDraw.Draw(I)
    d.text((24,30),f'AZOVSTAL · ОФІЦІЙНЕ ЗВЕРНЕННЯ · РОЗКАДРОВКА · повна версія 4:17 · аркуш {si+1}/{len(sheets)}',font=F(DJB,21),fill=(230,230,230))
    for k,(t,ty,im,desc,an) in enumerate(sh):
        x=24+(k%cols)*CW; y=90+(k//cols)*CH; I.paste(im,(x,y))
        d.rectangle((x,y,x+PW-1,y+PH-1),outline=(60,60,66),width=2)
        d.text((x,y+PH+10),f'{t}  ·  ',font=F(DJB,20),fill=(150,150,150)); w=d.textlength(f'{t}  ·  ',font=F(DJB,20))
        d.text((x+w,y+PH+10),ty,font=F(DJB,20),fill=TC[ty])
        import textwrap
        yy=y+PH+44
        for ln in textwrap.wrap(desc,34): d.text((x,yy),ln,font=F(DJ,17),fill=(200,200,200)); yy+=24
        if an: d.rounded_rectangle((x+PW-142,y+12,x+PW-12,y+46),8,fill=(30,30,34),outline=(230,200,90),width=2); d.text((x+PW-132,y+17),'кандидат C',font=F(DJB,16),fill=(230,200,90))
    I.save(O+f'STORYBOARD_{si+1}.jpg',quality=88); print(I.size)
