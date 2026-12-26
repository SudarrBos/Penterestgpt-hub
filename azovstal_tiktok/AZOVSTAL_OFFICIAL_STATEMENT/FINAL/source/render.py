import sys, os, json, math, subprocess, numpy as np
from PIL import Image, ImageDraw, ImageFont, ImageFilter
S='/tmp/claude-0/s/971302904775/scratchpad/stmt/'; B=S+'kling/B/'; RAW=S+'kling/C/raw/'; SH=S+'shots/'
OSW='/tmp/claude-0/s/971302904775/scratchpad/fonts/Oswald.ttf'
UNB='/tmp/claude-0/s/971302904775/scratchpad/fonts2/Unbounded-800.ttf'
DJ='/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'; DJB='/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'
FPS=30
VER=sys.argv[1]      # full / short
LAY=sys.argv[2]      # V / H
W,H=(1080,1920) if LAY=='V' else (1920,1080)
K=1.0 if LAY=='V' else 0.85
SW=W*0.80 if LAY=='V' else W*0.90   # TikTok safe width
CX=W*0.46 if LAY=='V' else W/2       # shifted left of TikTok right rail   # text scale for H
WHITE=(238,238,236); RED=(196,58,58); GRN=(86,184,112); GREY=(150,154,160); YEL=(226,192,84); BG=(13,13,15)
_F={}
def F(p,s):
    s=int(s*K)
    if (p,s) not in _F: _F[(p,s)]=ImageFont.truetype(p,s)
    return _F[(p,s)]
def ease(x): x=min(max(x,0),1); return 1-(1-x)**3
def ease2(x): x=min(max(x,0),1); return x*x*(3-2*x)

# ---------- text layers ----------
_T={}
def tlayer(text,font,fill,shadow=True,stroke=0,spacing=1.18,align='c'):
    key=(text,font.path,font.size,fill,shadow,stroke,align)
    if key in _T: return _T[key]
    lines=text.split('\n'); d=ImageDraw.Draw(Image.new('L',(1,1)))
    bbs=[d.textbbox((0,0),l,font=font,stroke_width=stroke) for l in lines]
    lh=int(font.size*spacing); w=max(b[2] for b in bbs)+40; h=lh*len(lines)+40
    im=Image.new('RGBA',(w,h),(0,0,0,0)); dr=ImageDraw.Draw(im)
    for i,(l,b) in enumerate(zip(lines,bbs)):
        x=20+((w-40-b[2])//2 if align=='c' else 0); y=20+i*lh
        dr.text((x,y),l,font=font,fill=fill+(255,),stroke_width=stroke,stroke_fill=(0,0,0,255))
    if shadow:
        sh=Image.new('RGBA',(w,h),(0,0,0,0)); a=im.getchannel('A').filter(ImageFilter.GaussianBlur(10))
        sh.putalpha(a.point(lambda v:int(v*0.8))); sh=Image.alpha_composite(sh,im); im=sh
    _T[key]=im; return im
def fw(lay,m=None):
    m=m or SW
    if lay.width>m: r=m/lay.width; lay=lay.resize((int(lay.width*r),int(lay.height*r)),Image.LANCZOS)
    return lay
def paste(base,layer,x,y,a=1.0,anchor='c'):
    if a<=0.003: return
    if anchor=='c': x=int(x-layer.width/2); y=int(y-layer.height/2)
    elif anchor=='l': x=int(x-20); y=int(y-layer.height/2)
    if a<0.997:
        layer=layer.copy(); al=layer.getchannel('A').point(lambda v,a=a:int(v*a)); layer.putalpha(al)
    base.alpha_composite(layer,(int(x),int(y)))

# ---------- sources ----------
_I={}
def load_cover(path,w,h,over=1.18):
    key=(path,w,h,over)
    if key in _I: return _I[key]
    im=Image.open(path).convert('RGB'); tw,th=int(w*over),int(h*over)
    r=max(tw/im.width,th/im.height); im=im.resize((int(im.width*r)+2,int(im.height*r)+2),Image.LANCZOS)
    x=(im.width-tw)//2; y=(im.height-th)//2; im=im.crop((x,y,x+tw,y+th)); _I[key]=im; return im
def kb(path,u,z0=1.0,z1=1.12,px=0.0,py=0.0,dim=1.0,blur=0):
    src=load_cover(path,W,H); sw,sh=src.size
    z=z0+(z1-z0)*ease2(u); ww=sw/(z*1.0); hh=sh/(z*1.0)
    ww=min(ww,sw); hh=min(hh,sh)
    cx=sw/2+px*(sw-ww)/2*(2*ease2(u)-1); cy=sh/2+py*(sh-hh)/2*(2*ease2(u)-1)
    box=(cx-ww/2,cy-hh/2,cx+ww/2,cy+hh/2)
    im=src.transform((W,H),Image.EXTENT,box,Image.BILINEAR)
    if blur: im=im.filter(ImageFilter.GaussianBlur(blur))
    if dim<1: im=Image.eval(im,lambda v,d=dim:int(v*d))
    return im.convert('RGBA')
_M={}
def clipframe(name,tsec,speed=1.0,off=0.0):
    p=RAW+name+'_'+LAY+'.rgb'
    if p not in _M: _M[p]=np.memmap(p,np.uint8,'r').reshape(-1,H,W,3)
    m=_M[p]; n=len(m); f=(off+tsec*speed)*24.0; f=min(max(f,0),n-1.001)
    i=int(f); a=f-i
    fr=m[i].astype(np.float32)*(1-a)+m[min(i+1,n-1)].astype(np.float32)*a if a>0.02 else m[i]
    return Image.fromarray(np.asarray(fr,np.uint8)).convert('RGBA')

# ---------- particles (parallax layer) ----------
rng=np.random.default_rng(7)
PART={k:rng.random((140,4)) for k in ('snow','dust')}
def particles(base,kind,t,amt=1.0):
    d=ImageDraw.Draw(base,'RGBA'); P=PART[kind]
    for x0,y0,z,ph in P:
        if kind=='snow':
            sp=0.04+0.10*z; x=(x0+0.02*math.sin(t*0.7+ph*6))%1; y=(y0+t*sp)%1; r=1+3.5*z*K; al=int((70+150*z)*amt)
        else:
            x=(x0+t*0.006*(z-0.5)+0.01*math.sin(t*0.3+ph*6))%1; y=(y0-t*0.008*z)%1; r=0.8+2.2*z*K; al=int((40+110*z)*amt*(0.5+0.5*math.sin(t*1.3+ph*9)))
        X=x*W; Y=y*H; d.ellipse((X-r,Y-r,X+r,Y+r),fill=(255,244,220,max(al,0)) if kind=='dust' else (235,240,248,max(al,0)))

# ---------- shot renderers ----------
def S_still(sp,t,dur):
    im=kb(sp['img'],t/dur,sp.get('z0',1.0),sp.get('z1',1.10),sp.get('px',0.0),sp.get('py',0.0),sp.get('dim',1.0))
    if sp.get('part'): particles(im,sp['part'],t,sp.get('pamt',1.0))
    return im
def S_clip(sp,t,dur):
    im=clipframe(sp['clip'],t,sp.get('speed',1.0),sp.get('off',0.0))
    if sp.get('part'): particles(im,sp['part'],t,sp.get('pamt',0.6))
    return im
def bgtex(t,tint=(0,0,0)):
    im=Image.new('RGBA',(W,H),BG+(255,)); d=ImageDraw.Draw(im,'RGBA')
    for i in range(0,max(W,H)*2,int(46*K)):
        o=(t*14)%int(46*K); d.line((i-H+o,0,i+o,H),fill=(255,255,255,7),width=1)
    return im
def S_typo(sp,t,dur):
    if sp.get('bgimg'): im=kb(sp['bgimg'],t/dur,1.04,1.12,0,0,sp.get('dim',0.28),sp.get('blur',6))
    else: im=bgtex(t)
    lines=sp['lines']; size=sp.get('size',92); col=sp.get('col',WHITE)
    lh=int(size*K*1.25); n=len(lines); y0=sp.get('cy',0.42)*H-(n-1)*lh/2
    for i,ln in enumerate(lines):
        txt,ta=ln[0],ln[1]; c=ln[2] if len(ln)>2 else col; fnt=F(UNB if ln[3:4]!=['s'] else OSW,size if ln[3:4]!=['s'] else size*0.55)
        a=ease((t-ta)/0.45); lay=tlayer(txt,fnt,c)
        if lay.width>SW:
            r=SW/lay.width; lay=lay.resize((int(lay.width*r),int(lay.height*r)),Image.LANCZOS)
        paste(im,fw(lay),CX,y0+i*lh+(1-a)*50*K,a)
    # accent bar
    if sp.get('bar',True):
        a=ease((t-lines[0][1]+0.1)/0.6); bw=int(W*0.18*a); d=ImageDraw.Draw(im)
        by=int(y0-lh*0.85); d.rectangle((int(CX)-bw,by,int(CX)+bw,by+int(6*K)),fill=sp.get('barcol',col))
    if sp.get('sub'):
        paste(im,fw(tlayer(sp['sub'],F(DJ,34),GREY)),CX,y0+n*lh+30*K,ease((t-sp.get('subt',0.6))/0.5))
    return im
def S_chapter(sp,t,dur):
    im=bgtex(t); a=ease(t/0.6)
    num=tlayer(sp['num'],F(UNB,300),(60,60,64),shadow=False); paste(im,fw(num),CX,H*0.36,a)
    ttl=tlayer(sp['title'],F(UNB,78),WHITE); paste(im,fw(ttl),CX,H*0.36+40*K+(1-ease((t-0.25)/0.5))*40,ease((t-0.25)/0.5))
    d=ImageDraw.Draw(im); bw=int(W*0.30*ease((t-0.1)/0.8)); y=int(H*0.36+170*K); d.rectangle((int(CX)-bw,y,int(CX)+bw,y+int(5*K)),fill=sp.get('col',RED))
    return im
def card(img,maxw,maxh):
    r=min(maxw/img.width,maxh/img.height); img=img.resize((int(img.width*r),int(img.height*r)),Image.LANCZOS)
    c=Image.new('RGBA',(img.width+24,img.height+24),(0,0,0,0)); d=ImageDraw.Draw(c)
    sh=Image.new('RGBA',(img.width+120,img.height+120),(0,0,0,0)); ImageDraw.Draw(sh).rectangle((60,70,img.width+60,img.height+70),fill=(0,0,0,200))
    sh=sh.filter(ImageFilter.GaussianBlur(24))
    out=Image.new('RGBA',sh.size,(0,0,0,0)); out.alpha_composite(sh); out.paste(img,(60,60)); ImageDraw.Draw(out).rectangle((59,59,60+img.width,60+img.height),outline=(200,200,200,120),width=2)
    return out,r
_E={}
def S_evid(sp,t,dur):
    if sp.get('bgimg'): im=kb(sp['bgimg'],t/dur,1.05,1.12,0,0,0.22,10)
    else: im=bgtex(t)
    key=(sp['img'],sp.get('crop'),sp.get('blur'))
    if key not in _E:
        s=Image.open(SH+sp['img']).convert('RGB')
        if sp.get('crop'): s=s.crop(sp['crop'])
        if sp.get('blur'): s=s.filter(ImageFilter.GaussianBlur(sp['blur']))
        for bb in sp.get('blurbox',[]): s.paste(s.crop(bb).filter(ImageFilter.GaussianBlur(8)),bb[:2])
        mw=W*(0.78 if LAY=='V' else 0.56); mh=H*(0.46 if LAY=='V' else 0.62)
        _E[key]=card(s,mw*sp.get('scale',1.0),mh)
    cd,r=_E[key]; z=1.0+0.035*ease2(t/dur); a=ease(t/0.45)
    cz=cd.resize((int(cd.width*z),int(cd.height*z)),Image.BILINEAR)
    cy=sp.get('cy',0.36)*H; cx=CX if LAY=='V' else W*0.355
    paste(im,cz,cx,cy+(1-a)*60*K,a)
    x0=cx-cz.width/2+60*z; y0=cy-cz.height/2+60*z+(1-a)*60*K; iw=(cd.width-120)*z; ih=(cd.height-120)*z
    d=ImageDraw.Draw(im,'RGBA')
    for hl in sp.get('hl',[]):
        bx=(x0+hl[0]*iw-8,y0+hl[1]*ih-6,x0+hl[2]*iw+8,y0+hl[3]*ih+6); p=ease((t-hl[5])/0.7)
        if p>0:
            col=hl[4]+(255,); L=2*(bx[2]-bx[0])+2*(bx[3]-bx[1]); q=p*L
            segs=[((bx[0],bx[1]),(bx[2],bx[1])),((bx[2],bx[1]),(bx[2],bx[3])),((bx[2],bx[3]),(bx[0],bx[3])),((bx[0],bx[3]),(bx[0],bx[1]))]
            for (ax,ay),(bx2,by2) in segs:
                sl=abs(bx2-ax)+abs(by2-ay); f=min(max(q/sl,0),1)
                if f>0: d.line((ax,ay,ax+(bx2-ax)*f,ay+(by2-ay)*f),fill=col,width=int(6*K))
                q-=sl
            if hl[6:7]==['fill']: d.rectangle(bx,fill=hl[4]+(int(40*p),))
    # label
    lab=tlayer(sp.get('label','СПРАВЖНІЙ СКРИНШОТ'),F(OSW,34),YEL,shadow=False)
    ly=cy-cd.height/2+20 if LAY=='V' else cy-cd.height/2+20
    paste(im,lab,cx-cz.width/2+60+lab.width/2-20,ly-10*K,a*0.9)
    ny=cy+cz.height/2-20
    for i,(txt,ta,col,fs) in enumerate(sp.get('notes',[])):
        lay=tlayer(txt,F(DJ if fs<44 else DJB,fs),col)
        if lay.width>SW: rr=SW/lay.width; lay=lay.resize((int(lay.width*rr),int(lay.height*rr)),Image.LANCZOS)
        if LAY=='V': paste(im,fw(lay),CX,ny+lay.height/2+(1-ease((t-ta)/0.5))*30,ease((t-ta)/0.5)); ny+=lay.height+6
        else:
            if lay.width>W*0.30: rr=W*0.30/lay.width; lay=lay.resize((int(lay.width*rr),int(lay.height*rr)),Image.LANCZOS)
            if i==0: ny=H*0.28
            paste(im,lay,W*0.825,ny+lay.height/2+(1-ease((t-ta)/0.5))*30,ease((t-ta)/0.5)); ny+=lay.height+10
    if sp.get('plaque'):
        txt,ta,col=sp['plaque']; p=ease((t-ta)/0.35)
        if p>0:
            lay=tlayer(txt,F(UNB,46),col,shadow=False); pw,ph=lay.width+40,lay.height+16
            pl=Image.new('RGBA',(pw,ph),(0,0,0,0)); dd=ImageDraw.Draw(pl); dd.rounded_rectangle((0,0,pw-1,ph-1),14,fill=(10,10,12,235),outline=col+(255,),width=5); pl.alpha_composite(lay,(20,8))
            pl=pl.rotate(-4,expand=True,resample=Image.BICUBIC); sc=(1.25-0.25*p)*min(1,SW/pl.width); pl=pl.resize((int(pl.width*sc),int(pl.height*sc)),Image.BILINEAR)
            paste(im,pl,cx,cy+cz.height*0.18,p)
    return im
def S_info(sp,t,dur):
    if sp.get('bgimg'): im=kb(sp['bgimg'],t/dur,1.04,1.10,0,0,0.20,8)
    else: im=bgtex(t)
    paste(im,fw(tlayer(sp['title'],F(UNB,62),WHITE)),CX,H*(0.17 if LAY=='V' else 0.14),ease(t/0.5))
    steps=sp['steps']; n=len(steps)
    if LAY=='V': bw,bh,gap=int(W*0.78),int(150),int(70); x0=int(CX-bw/2); y0=int(H*0.25)
    else: bw,bh,gap=int(W*0.62),int(100),int(36); x0=(W-bw)//2; y0=int(H*0.25)
    d=ImageDraw.Draw(im,'RGBA')
    for i,(txt,ta,col,sub) in enumerate(steps):
        p=ease((t-ta)/0.5)
        if p<=0: continue
        y=y0+i*(bh+gap)+(1-p)*30
        d.rounded_rectangle((x0,y,x0+bw,y+bh),18,fill=(20,20,24,int(220*p)),outline=col+(int(255*p),),width=int(5*K) if LAY=='V' else 4)
        d.rectangle((x0,y,x0+int(12*K),y+bh),fill=col+(int(255*p),))
        lay=tlayer(txt,F(DJB,44),col,shadow=False); paste(im,lay,x0+50*K,y+bh*(0.38 if sub else 0.5),p,anchor='l')
        if sub: paste(im,tlayer(sub,F(DJ,32),GREY,shadow=False),x0+50*K,y+bh*0.72,p,anchor='l')
        if i<n-1:
            q=ease((steps[i+1][1]-0.35-t)*-1/0.35) if t>steps[i+1][1]-0.35 else 0
            if q>0: d.line((x0+bw//2,y+bh,x0+bw//2,y+bh+gap*q),fill=GREY+(255,),width=int(4*K) if LAY=='V' else 3)
    return im
def S_logo(sp,t,dur):
    im=clipframe(sp['clip'],t,sp.get('speed',1.0),sp.get('off',0.0)); particles(im,'snow',t,0.5)
    ov=Image.new('RGBA',(W,H),(0,0,0,int(110*ease((t-0.3)/1.2)))); im.alpha_composite(ov)
    lg=fw(tlayer('AZOVSTAL',F(UNB,128),WHITE)); p=ease((t-sp['t1_'])/1.2)
    if p>0:
        lw=int(lg.width*p); crop=lg.crop((0,0,max(lw,1),lg.height)); paste(im,crop,CX-lg.width/2+crop.width/2,H*0.40,1)
    paste(im,fw(tlayer('РОЗРОБКА ТРИВАЄ',F(OSW,64),YEL)),CX,H*0.40+120*K,ease((t-sp['t1_']-0.9)/0.6))
    paste(im,fw(tlayer('ПОБАЧИМОСЯ В ЧОРНОРУСІ',F(OSW,46),WHITE)),CX,H*0.40+200*K,ease((t-sp['t2'])/0.6))
    paste(im,fw(tlayer('TikTok @azovstal_dayz  ·  YouTube @azovdayz',F(DJ,30),GREY,shadow=False)),CX,H*0.40+290*K,ease((t-sp['t2']-0.4)/0.6))
    paste(im,fw(tlayer('Ілюстрації та анімація створені за допомогою ШІ (Kling AI).\nСкриншоти листувань і Steam Workshop — справжні.',F(DJ,24),(170,170,170),shadow=False)),CX,H*(0.66 if LAY=='V' else 0.86),ease((t-sp['t2']-0.8)/0.6)*0.85)
    return im
R={'still':S_still,'clip':S_clip,'typo':S_typo,'chapter':S_chapter,'evid':S_evid,'info':S_info,'logo':S_logo}

# ---------- overlays ----------
def lower_third(im,t,ta,name,role):
    p=ease((t-ta)/0.6); q=1-ease((t-ta-5.2)/0.5); a=p*q
    if a<=0: return
    x=int(70*K) if LAY=='V' else 120; y=int(H*(0.575 if LAY=='V' else 0.66))
    d=ImageDraw.Draw(im,'RGBA'); d.rectangle((x,y,x+int(8*K),y+int(150*K)),fill=YEL+(int(255*a),))
    paste(im,tlayer(name,F(UNB,72),WHITE,align='l'),x+30*K+(1-p)*-40,y+48*K,a,anchor='l')
    paste(im,tlayer(role,F(OSW,46),GREY,align='l'),x+30*K+(1-p)*-40,y+118*K,a,anchor='l')
def stamp(im,t,ta,txt,col=RED,cy=0.42):
    p=ease((t-ta)/0.3)
    if p<=0: return
    lay=tlayer(txt,F(UNB,80),col,shadow=False); pw,ph=lay.width+50,lay.height+30
    pl=Image.new('RGBA',(pw,ph),(0,0,0,0)); dd=ImageDraw.Draw(pl); dd.rectangle((0,0,pw-1,ph-1),fill=(8,8,10,170),outline=col+(255,),width=int(8*K)); pl.alpha_composite(lay,(25,15))
    pl=pl.rotate(-6,expand=True,resample=Image.BICUBIC); fit=min(1,SW/pl.width); sc=(1.5-0.5*p)*fit; pl=pl.resize((int(pl.width*sc),int(pl.height*sc)),Image.BILINEAR)
    paste(im,fw(pl),CX,H*cy,p)
def tag(im,t,ta,te,txt,col=WHITE,y=0.10,size=56):
    a=ease((t-ta)/0.5)*(1-ease((t-te)/0.4))
    if a<=0: return
    lay=tlayer(txt,F(UNB,size),col)
    if lay.width>SW: r=SW/lay.width; lay=lay.resize((int(lay.width*r),int(lay.height*r)),Image.LANCZOS)
    band=Image.new('RGBA',(W,lay.height+60),(0,0,0,0)); bd=ImageDraw.Draw(band)
    for j in range(band.height): bd.line((0,j,W,j),fill=(0,0,0,int(120*math.sin(math.pi*j/band.height))))
    paste(im,band,W/2,H*y,a)
    paste(im,fw(lay),CX,H*y+(1-ease((t-ta)/0.5))*30,a)
def chips(im,t,items,y=0.16):
    for i,(txt,ta,col) in enumerate(items):
        a=ease((t-ta)/0.45)
        if a<=0: continue
        lay=tlayer(txt,F(OSW,52),col,shadow=False); pw,ph=lay.width+20,lay.height-4
        pl=Image.new('RGBA',(pw,ph),(0,0,0,0)); ImageDraw.Draw(pl).rounded_rectangle((0,0,pw-1,ph-1),16,fill=(8,8,10,200),outline=col+(255,),width=3); pl.alpha_composite(lay,(10,-12))
        paste(im,fw(pl),CX,H*y+i*(ph+18)+(1-a)*30,a)
SUBS=json.load(open(S+f'render/subs_{VER}.json'))
def subtitle(im,t):
    for a,b,txt in SUBS:
        if a-0.05<=t<=b:
            al=min(ease((t-a+0.05)/0.12),ease((b-t)/0.12))
            fs=50 if LAY=='V' else 44; fnt=ImageFont.truetype(DJB,fs)
            maxw=W*0.74 if LAY=='V' else W*0.70
            words=txt.split(); d=ImageDraw.Draw(Image.new('L',(1,1)))
            if d.textlength(txt,font=fnt)<=maxw: lines=[txt]
            else:
                best=None
                for k in range(1,len(words)):
                    a1=' '.join(words[:k]); a2=' '.join(words[k:]); m=max(d.textlength(a1,font=fnt),d.textlength(a2,font=fnt))
                    if best is None or m<best[0]: best=(m,[a1,a2])
                lines=best[1]
                while best[0]>maxw*1.02 and fs>34:
                    fs-=2; fnt=ImageFont.truetype(DJB,fs)
                    best=min(((max(d.textlength(' '.join(words[:k]),font=fnt),d.textlength(' '.join(words[k:]),font=fnt)),[' '.join(words[:k]),' '.join(words[k:])]) for k in range(1,len(words))),key=lambda z:z[0])
                    lines=best[1]
            key=('\n'.join(lines),fs)
            if key not in _T:
                lh=int(fs*1.28); ww=int(max(d.textlength(l,font=fnt) for l in lines))+56; hh=lh*len(lines)+30
                L=Image.new('RGBA',(ww,hh),(0,0,0,0)); dd=ImageDraw.Draw(L); dd.rounded_rectangle((0,0,ww-1,hh-1),18,fill=(0,0,0,150))
                for i,l in enumerate(lines):
                    lw=d.textlength(l,font=fnt); dd.text(((ww-lw)/2,14+i*lh),l,font=fnt,fill=(255,255,255,255))
                _T[key]=L
            L=_T[key]; cx=CX if LAY=='V' else W/2; cy=H*0.705 if LAY=='V' else H*0.885
            paste(im,L,cx,cy-L.height/2+L.height/2,al); return

# ---------- finishing ----------
yy,xx=np.mgrid[0:H,0:W]; rr=np.sqrt(((xx-W/2)/(W/2))**2+((yy-H/2)/(H/2))**2)
VIG=np.clip(1.0-0.42*np.clip(rr-0.55,0,1)**1.6,0,1).astype(np.float32)[...,None]
GR=[(np.random.default_rng(i).normal(0,7,(H//2,W//2)).astype(np.float32)) for i in range(6)]
GR=[np.kron(g,np.ones((2,2),np.float32))[...,None] for g in GR]
def finish(im,fi):
    a=np.asarray(im.convert('RGB'),np.float32)
    a=a*VIG+GR[fi%6]
    return np.clip(a,0,255).astype(np.uint8)

# ---------- timeline ----------
from timeline import build
SHOTS,OVER,TOTAL=build(VER,LAY,B,{'lt':lower_third,'stamp':stamp,'tag':tag,'chips':chips})
XF=0.30
def shot_at(t):
    for i,s in enumerate(SHOTS):
        if s['t0']<=t<s['t1']: return i
    return len(SHOTS)-1
def render_shot(i,t):
    s=SHOTS[i]; return R[s['type']](s,t-s['t0'],s['t1']-s['t0'])
def frame(fi):
    t=fi/FPS; i=shot_at(t); s=SHOTS[i]
    im=render_shot(i,t)
    tr=s.get('tr','x')
    if i+1<len(SHOTS) and t>s['t1']-XF/2 and SHOTS[i+1].get('tr','x')=='x':
        b=render_shot(i+1,t); a=ease2((t-(s['t1']-XF/2))/XF); im=Image.blend(im,b,a)
    if i>0 and t<s['t0']+XF/2 and tr=='x':
        p=SHOTS[i-1]; b=R[p['type']](p,t-p['t0'],p['t1']-p['t0']); a=ease2((t-(s['t0']-XF/2))/XF); im=Image.blend(b,im,a)
    for o in OVER:
        if o[1]-0.1<=t<=o[2]+0.6: o[0](im,t)
    if tr=='flash' and t-s['t0']<0.25:
        f=1-(t-s['t0'])/0.25; im.alpha_composite(Image.new('RGBA',(W,H),(255,255,255,int(120*f))))
    subtitle(im,t)
    # fades in/out
    fo=min(ease2(t/0.6),ease2((TOTAL-t)/1.2))
    if fo<1: im=Image.blend(Image.new('RGBA',(W,H),(0,0,0,255)),im,fo)
    return finish(im,fi)

if __name__=='__main__':
    mode=sys.argv[3]
    if mode=='test':
        for tt in sys.argv[4:]:
            Image.fromarray(frame(int(float(tt)*FPS))).save(S+f'render/t_{VER}_{LAY}_{tt}.jpg',quality=88)
    else:
        k,nk=int(sys.argv[4]),int(sys.argv[5]); N=int(TOTAL*FPS)
        a=N*k//nk; b=N*(k+1)//nk
        out=S+f'render/seg_{VER}_{LAY}_{k}.mp4'
        p=subprocess.Popen(['ffmpeg','-v','error','-y','-f','rawvideo','-pix_fmt','rgb24','-s',f'{W}x{H}','-r',str(FPS),'-i','-','-c:v','libx264','-preset','medium','-crf','17','-pix_fmt','yuv420p','-color_primaries','bt709','-color_trc','bt709','-colorspace','bt709',out],stdin=subprocess.PIPE)
        for fi in range(a,b):
            p.stdin.write(frame(fi).tobytes())
            if fi%300==0: print(VER,LAY,k,fi,b,flush=True)
        p.stdin.close(); p.wait()
