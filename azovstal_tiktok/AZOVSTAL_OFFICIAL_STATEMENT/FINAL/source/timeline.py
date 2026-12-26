WHITE=(238,238,236); RED=(196,58,58); GRN=(86,184,112); GREY=(150,154,160); YEL=(226,192,84)
SH='/tmp/claude-0/s/971302904775/scratchpad/stmt/shots/'
HMAP={'s1_a.png':'s1h_a.png','s1_b.png':'s1h_a.png','s2_a_fix.png':'s2h_a.png','s3_a.png':'s3h_a.png','s3_b.png':'s3h_a.png','s4_a.png':'s4h_a.png',
      's4b_a.png':'s4bh_a.png','s5_a.png':'s5h_a.png','s5_b.png':'s5h_a.png','s6_a.png':'s6h_a.png','s7_a.png':'s7h_a.png','s8_a.png':'s8h_a.png',
      's8_b.png':'s8h_a.png','s8b_a.png':'s8h_a.png','s9_b_fix.png':'s9h_a.png','s9b_a.png':'s9bh_a.png'}

def build(VER,LAY,B,FN):
    I=lambda n: B+(n if LAY=='V' else HMAP[n])
    lt,stamp,tag,chips=FN['lt'],FN['stamp'],FN['tag'],FN['chips']
    ACC=lambda a: [('ЧУЖІ МОДИФІКАЦІЇ?',a[0],WHITE),('СПІВПРАЦЯ З RU?',a[1],RED),('ОБМАН СПІЛЬНОТИ?',a[2],WHITE),('СПЕКУЛЯЦІЯ НА НАЗВІ?',a[3],RED)]
    WS=dict(type='evid',img='29.png',label='СПРАВЖНІЙ СКРИНШОТ · STEAM WORKSHOP',scale=1.0)
    AP=dict(type='evid',img='30_reflow.png',label='НАШ ЛИСТ АВТОРУ МОДА · БЕЗ ЗМІН',cy=0.33 if LAY=='V' else 0.45)
    KR=dict(type='evid',img='28.png',blurbox=[(14,36,66,84)],label='ВІДПОВІДЬ АВТОРА (KOKOS)',cy=0.33 if LAY=='V' else 0.45)
    KTR='«Все окей, просто на майбутнє: якби спитали,\nя б дав дозвіл аж до зміни моделей.\nДобре, що вибачилися, я це поважаю.\nМожете використовувати мод далі!»'
    CLAR='Уточнення: модифікація була завантажена\nдо Steam Workshop 16 серпня. Наразі її\nвидалено особисто засновником проєкту.'
    if VER=='full':
        T=[
        dict(type='clip',clip='C1_room',t0=0.0,t1=3.0,speed=0.95),
        dict(type='typo',t0=3.0,t1=14.6,bgimg=SH+'10.png',blur=22,dim=0.30,size=74,lines=ACC([5.1-3,6.6-3,8.9-3,12.0-3]),tr='flash'),
        dict(type='typo',t0=14.6,t1=18.6,lines=[('ЧАС РОЗСТАВИТИ',0.9),('КРАПКИ НАД «І»',1.6)],size=88,bar=True,barcol=YEL),
        dict(type='clip',clip='C2_face',t0=18.6,t1=25.9,speed=0.69),
        dict(type='chapter',t0=25.9,t1=28.0,num='01',title='KOT.DEV',col=RED),
        dict(type='typo',t0=28.0,t1=30.8,lines=[('10 ГРУДНЯ',0.25)],size=130,bar=True,barcol=RED,tr='flash'),
        dict(type='clip',clip='C3_shoulder',t0=30.8,t1=38.0,speed=0.70),
        dict(type='still',img=I('s3_a.png'),t0=38.0,t1=42.3,z0=1.04,z1=1.12,px=0.3),
        dict(type='evid',img='27.png',t0=42.3,t1=50.6,label='СПРАВЖНЄ ПОВІДОМЛЕННЯ KOT.DEV',cy=0.35 if LAY=='V' else 0.47,scale=1.0,
             hl=[(0.01,0.752,1.0,0.842,YEL,4.4)],notes=[('Він сам згадав про зв\'язки\nз RU та EU спільнотами модмейкерів',4.8,WHITE,38)]),
        dict(type='still',img=I('s4_a.png'),t0=50.6,t1=58.0,z0=1.0,z1=1.10,py=-0.3),
        dict(type='typo',t0=58.0,t1=68.6,lines=[('НЕДОСТАТНЯ',0.3),('ПЕРЕВІРКА',0.6),('— НАША ПОМИЛКА',5.5,RED)],size=86,barcol=WHITE),
        dict(type='info',t0=68.6,t1=74.0,title='ХРОНОЛОГІЯ',steps=[('ПРОПОЗИЦІЯ ДОПОМОГИ',0.2,WHITE,'10 грудня'),('СПІВПРАЦЯ',1.0,WHITE,None),('НОВА ІНФОРМАЦІЯ',2.0,YEL,None),('ПРИПИНЕННЯ',3.9,RED,'напрацювання не використовуються')]),
        dict(type='still',img=I('s4b_a.png'),t0=74.0,t1=80.2,z0=1.08,z1=1.0),
        dict(type='chapter',t0=80.2,t1=83.4,num='02',title='ЧУЖІ МОДИФІКАЦІЇ',col=YEL),
        dict(type='clip',clip='C5_august',t0=83.4,t1=92.6,speed=0.54,part='dust',pamt=0.7),
        dict(type='still',img=I('s5_b.png'),t0=92.6,t1=98.0,z0=1.0,z1=1.09,part='dust',pamt=0.8),
        dict(type='still',img=I('s8b_a.png'),t0=98.0,t1=103.9,z0=1.12,z1=1.02,px=-0.3),
        dict(WS,t0=103.9,t1=116.6,cy=0.33 if LAY=='V' else 0.45,hl=[(0.69,0.363,0.936,0.412,YEL,0.9)],
             notes=[('Знімок зроблено до видалення',0.6,GREY,34),('Опубліковано мною 16 серпня.',5.4,WHITE,40)],plaque=('ЗАРАЗ ВИДАЛЕНО З WORKSHOP',11.6,RED)),
        dict(type='typo',t0=116.6,t1=121.6,lines=[('ДО АВТОРА',0.2),('ТРЕБА БУЛО',0.5),('ЗВЕРНУТИСЯ',0.8),('ЗАЗДАЛЕГІДЬ',1.5,YEL)],size=84,barcol=YEL),
        dict(type='still',img=I('s6_a.png'),t0=121.6,t1=125.0,z0=1.0,z1=1.08),
        dict(type='info',t0=125.0,t1=130.6,title='BUILDING BACKPACK',steps=[('KOKOS · BREATHE INTERACTIVE',0.2,WHITE,'один з авторів оригінального мода'),('26 ГРУДНЯ — ВИБАЧЕННЯ',2.0,YEL,'особисте звернення до автора'),('ДОЗВІЛ НА ВИКОРИСТАННЯ',3.6,GRN,'відповідь автора — далі на екрані')]),
        dict(AP,t0=130.6,t1=137.0,hl=[(0.0,0.495,1.0,0.615,GREY,1.2)],notes=[(CLAR,1.4,YEL,36)]),
        dict(KR,t0=137.0,t1=143.4,hl=[(0.0,0.0,1.0,1.0,GRN,0.6)],notes=[(KTR,0.9,WHITE,36),('переклад з російської, мова оригіналу автора',1.3,GREY,28)]),
        dict(type='typo',t0=143.4,t1=146.0,lines=[('ДОЗВІЛ',0.15,GRN),('ВІД АВТОРА',0.4,GRN),('ОТРИМАНО',0.7,GRN)],size=96,barcol=GRN,tr='flash'),
        dict(type='info',t0=146.0,t1=161.6,title='ПЕРЕВІРКА ТРИВАЄ',steps=[('ArtemkaRU',0.4,GREY,'згадка в описі та конфігурації'),('ПОХОДЖЕННЯ КОМПОНЕНТІВ',6.4,GREY,'на перевірці'),('АВТОРСТВО ТА УМОВИ',10.0,GREY,'на перевірці'),('ІНШІ СТОРОННІ МОДИФІКАЦІЇ',12.6,GREY,'на перевірці')]),
        dict(type='still',img=I('s8_a.png'),t0=161.6,t1=168.6,z0=1.0,z1=1.10,px=0.2),
        dict(type='chapter',t0=168.6,t1=173.6,num='03',title='НАЗВА',col=WHITE),
        dict(type='clip',clip='C7_plant',t0=173.6,t1=182.0,speed=0.60),
        dict(type='still',img=I('s7_a.png'),t0=182.0,t1=190.4,z0=1.10,z1=1.0),
        dict(type='typo',t0=190.4,t1=194.6,lines=[('МИ НЕ',0.2),('СПЕКУЛЮЄМО',0.5),('НА ЦИХ ПОДІЯХ',0.9)],size=86),
        dict(type='still',img=I('s8_b.png'),t0=194.6,t1=201.6,z0=1.0,z1=1.09,py=0.2),
        dict(type='typo',t0=201.6,t1=210.2,bgimg=I('s8b_a.png'),dim=0.30,blur=4,lines=[('ПРАЦЮЄМО НАД:',0.2,GREY,'s'),('ВЛАСНИМ',1.5),('ІНТЕРФЕЙСОМ',1.8),('НОВИМИ',3.0),('МЕХАНІКАМИ',3.3)],size=84,sub='у розробці',subt=4.5,barcol=YEL),
        dict(type='typo',t0=210.2,t1=217.4,lines=[('НЕ ЧЕРГОВИЙ',0.3),('СЕРВЕР DAYZ.',1.4),('ЩОСЬ СВОЄ.',5.0,YEL)],size=92,barcol=YEL),
        dict(type='still',img=I('s9_b_fix.png'),t0=217.4,t1=226.7,z0=1.0,z1=1.10,part='snow',pamt=0.35),
        dict(type='typo',t0=226.7,t1=231.2,lines=[('ВИЗНАВАТИ',0.2),('ВИПРАВЛЯТИ',2.2),('РОБИТИ ВИСНОВКИ',3.3)],size=84),
        dict(type='typo',t0=231.2,t1=240.0,bgimg=I('s1_b.png'),dim=0.25,blur=6,lines=[('КРИТИКА —',0.3),('ТАК.',1.0,GRN),('ОБРАЗИ Й ПОГРОЗИ —',4.0),('НІ.',5.0,RED)],size=80),
        dict(type='clip',clip='C6_village',t0=240.0,t1=244.4,speed=0.54,part='snow',pamt=0.4),
        dict(type='typo',t0=244.4,t1=247.2,lines=[('МИ НЕ ПРОСИМО',0.1),('ВІРИТИ НАМ',0.4),('НА СЛОВО',0.7)],size=86),
        dict(type='typo',t0=247.2,t1=252.2,bgimg=I('s9_b_fix.png'),dim=0.30,blur=5,lines=[('СУДІТЬ НАС',0.1),('ЗА ДІЯМИ',0.4,YEL),('ЗА РЕЗУЛЬТАТОМ',2.5,YEL)],size=92,barcol=YEL),
        dict(type='logo',clip='C6_village',t0=252.2,t1=257.2,speed=0.55,off=2.5,t1_=0,t2=1.9),
        ]
        T[-1]['t1']=257.2; T[-1]['t1_']=0.2; TOTAL=257.2
        O=[(lambda im,t: lt(im,t,19.1,'ДМИТРО','засновник AZOVSTAL'),19.1,25.0),
           (lambda im,t: tag(im,t,33.4,38.0,'KOT.DEV',WHITE,0.12),33.4,38.0),
           (lambda im,t: stamp(im,t,74.6,'СПІВПРАЦЮ ПРИПИНЕНО'),74.6,80.2),
           (lambda im,t: tag(im,t,89.9,92.6,'16 СЕРПНЯ',YEL,0.12,96),89.9,92.6),
           (lambda im,t: tag(im,t,122.2,125.0,'26 ГРУДНЯ',WHITE,0.12,96),122.2,125.0),
           (lambda im,t: tag(im,t,183.0,190.4,'ПОВАГА · ПАМ\'ЯТЬ',WHITE,0.12,64),183.0,190.4),
           (lambda im,t: tag(im,t,185.5,190.4,'ВІДПОВІДАЛЬНІСТЬ',YEL,0.17,64),185.5,190.4),
           (lambda im,t: chips(im,t,[('УКРАЇНСЬКА СПІЛЬНОТА',195.6,WHITE),('ВЛАСНИЙ СЕРВЕР',197.4,WHITE)],0.13),195.6,201.6),
           (lambda im,t: tag(im,t,240.3,244.4,'ДЯКУЄМО, ЩО ВИ З НАМИ',WHITE,0.13,60),240.3,244.4)]
    else:
        T=[
        dict(type='clip',clip='C1_room',t0=0.0,t1=3.0,speed=0.95),
        dict(type='typo',t0=3.0,t1=13.0,bgimg=SH+'10.png',blur=22,dim=0.30,size=74,lines=[('ЧУЖІ МОДИФІКАЦІЇ?',5.6-3,WHITE),('СПІВПРАЦЯ З RU?',7.1-3,RED),('СПЕКУЛЯЦІЯ НА НАЗВІ?',10.4-3,RED)],tr='flash'),
        dict(type='typo',t0=13.0,t1=16.9,lines=[('ЧАС РОЗСТАВИТИ',1.0),('КРАПКИ НАД «І»',1.7)],size=88,barcol=YEL),
        dict(type='clip',clip='C2_face',t0=16.9,t1=22.6,speed=0.85),
        dict(type='typo',t0=22.6,t1=25.0,lines=[('10 ГРУДНЯ',0.15)],size=130,barcol=RED,tr='flash'),
        dict(type='clip',clip='C3_shoulder',t0=25.0,t1=29.3,speed=1.0),
        dict(type='evid',img='27.png',t0=29.3,t1=35.5,label='СПРАВЖНЄ ПОВІДОМЛЕННЯ KOT.DEV',cy=0.35 if LAY=='V' else 0.47,hl=[(0.01,0.752,1.0,0.842,YEL,2.4)],notes=[('Він сам згадав про зв\'язки\nз RU та EU спільнотами модмейкерів',2.8,WHITE,38)]),
        dict(type='still',img=I('s4_a.png'),t0=35.5,t1=38.3,z0=1.0,z1=1.07),
        dict(type='typo',t0=38.3,t1=42.6,lines=[('НЕДОСТАТНЯ',0.1),('ПЕРЕВІРКА',0.3),('— НАША ПОМИЛКА',2.4,RED)],size=86,barcol=WHITE),
        dict(type='still',img=I('s4b_a.png'),t0=42.6,t1=49.6,z0=1.08,z1=1.0),
        dict(type='typo',t0=49.6,t1=53.8,lines=[('БУДІВЕЛЬНИЙ',0.4),('РЮКЗАК',0.8,YEL)],size=96,barcol=YEL),
        dict(type='clip',clip='C5_august',t0=53.8,t1=62.6,speed=0.57,part='dust',pamt=0.7),
        dict(WS,t0=62.6,t1=71.0,cy=0.33 if LAY=='V' else 0.45,hl=[(0.69,0.363,0.936,0.412,YEL,0.6)],
             notes=[('Знімок зроблено до видалення',0.4,GREY,34),('Опубліковано мною 16 серпня.',1.2,WHITE,40)],plaque=('ЗАРАЗ ВИДАЛЕНО З WORKSHOP',7.0,RED)),
        dict(type='typo',t0=71.0,t1=74.3,lines=[('ДО АВТОРА',0.1),('ТРЕБА БУЛО',0.3),('ЗВЕРНУТИСЯ',0.5),('ЗАЗДАЛЕГІДЬ',0.9,YEL)],size=84,barcol=YEL),
        dict(type='still',img=I('s6_a.png'),t0=74.3,t1=76.6,z0=1.0,z1=1.06),
        dict(AP,t0=76.6,t1=82.4,hl=[(0.0,0.495,1.0,0.615,GREY,0.8)],notes=[(CLAR,1.0,YEL,36)]),
        dict(KR,t0=82.4,t1=86.6,hl=[(0.0,0.0,1.0,1.0,GRN,0.4)],notes=[(KTR,0.6,WHITE,36),('переклад з російської, мова оригіналу автора',0.9,GREY,28)]),
        dict(type='info',t0=86.6,t1=92.3,title='ПЕРЕВІРКА ТРИВАЄ',steps=[('ArtemkaRU',0.3,GREY,'на перевірці'),('ІНШІ СТОРОННІ КОМПОНЕНТИ',2.0,GREY,'на перевірці')]),
        dict(type='clip',clip='C7_plant',t0=92.3,t1=100.5,speed=0.61),
        dict(type='still',img=I('s7_a.png'),t0=100.5,t1=106.6,z0=1.10,z1=1.0),
        dict(type='typo',t0=106.6,t1=109.4,lines=[('МИ НЕ',0.1),('СПЕКУЛЮЄМО',0.3),('НА ЦИХ ПОДІЯХ',0.6)],size=86),
        dict(type='still',img=I('s8_a.png'),t0=109.4,t1=115.6,z0=1.0,z1=1.09),
        dict(type='still',img=I('s9_b_fix.png'),t0=115.6,t1=118.8,z0=1.0,z1=1.06,part='snow',pamt=0.35),
        dict(type='typo',t0=118.8,t1=122.8,bgimg=I('s1_b.png'),dim=0.25,blur=6,lines=[('КРИТИКА —',0.2),('ТАК.',0.8,GRN),('ОБРАЗИ Й ПОГРОЗИ —',2.0),('НІ.',2.9,RED)],size=80),
        dict(type='typo',t0=122.8,t1=125.4,lines=[('МИ НЕ ПРОСИМО',0.1),('ВІРИТИ НАМ',0.3),('НА СЛОВО',0.6)],size=86),
        dict(type='clip',clip='C6_village',t0=125.4,t1=129.5,speed=0.58,part='snow',pamt=0.4),
        dict(type='logo',clip='C6_village',t0=129.5,t1=135.0,speed=0.5,off=2.5,t1_=0.1,t2=2.0),
        ]
        TOTAL=135.0
        O=[(lambda im,t: lt(im,t,17.8,'ДМИТРО','засновник AZOVSTAL'),17.8,22.6),
           (lambda im,t: tag(im,t,25.4,29.3,'KOT.DEV',WHITE,0.12),25.4,29.3),
           (lambda im,t: stamp(im,t,45.8,'СПІВПРАЦЮ ПРИПИНЕНО'),45.8,49.6),
           (lambda im,t: tag(im,t,58.2,62.6,'16 СЕРПНЯ',YEL,0.12,96),58.2,62.6),
           (lambda im,t: tag(im,t,74.5,76.6,'26 ГРУДНЯ',WHITE,0.12,96),74.5,76.6),
           (lambda im,t: tag(im,t,92.4,96.0,'НАЗВА',WHITE,0.12,96),92.4,96.0),
           (lambda im,t: tag(im,t,102.9,106.6,'ПОВАГА · ПАМ\'ЯТЬ',WHITE,0.12,64),102.9,106.6),
           (lambda im,t: chips(im,t,[('ВЛАСНИЙ ІНТЕРФЕЙС',111.5,WHITE),('НОВІ МЕХАНІКИ',112.8,WHITE),('У РОЗРОБЦІ',113.8,YEL)],0.12),111.5,115.6),
           (lambda im,t: tag(im,t,125.6,129.5,'СУДІТЬ НАС ЗА ДІЯМИ',YEL,0.13,64),125.6,129.5),
           (lambda im,t: tag(im,t,127.6,129.5,'ЗА РЕЗУЛЬТАТОМ',YEL,0.18,64),127.6,129.5)]
    for s in T:
        if s['type']=='logo': s['t1']=s.get('t1',TOTAL); s['t1x']=s['t1']
    return T,O,TOTAL
