import numpy as np, subprocess, json
SR = 48000
W = {
1: [("Ми",.1,.6),("реалізували",.6,1.5),("в",1.5,1.6),("DayZ",1.6,2.2),("механіку,",2.2,3.0),("якої",3.0,3.4),("нам",3.4,3.6),("завжди",3.6,4.0),("не",4.0,4.1),("вистачало.",4.1,4.7)],
2: [("У",.1,.2),("стандартному",.2,1.2),("DayZ",1.2,1.8),("для",2.1,2.3),("взаємодії",2.3,3.1),("з",3.1,3.2),("дверима",3.2,3.6),("доводиться",3.6,4.4),("опускати",4.4,5.1),("зброю,",5.1,5.6),("втрачаючи",6.1,7.0),("бойову",7.0,7.5),("готовність.",7.5,8.1)],
3: [("Тепер",.2,.8),("достатньо",.8,1.4),("утримувати",1.4,2.2),("праву",2.2,2.8),("кнопку",2.8,3.3),("миші",3.3,3.9),("та",3.9,4.2),("натиснути",4.2,5.1),("F.",5.1,5.4),("Відчиняйте",6.2,7.1),("і",7.1,7.2),("зачиняйте",7.2,7.8),("двері,",7.8,8.2),("не",8.2,8.4),("опускаючи",8.4,9.2),("зброю.",9.2,9.6)],
4: [("Механіка",.2,.8),("вже",.8,1.1),("працює,",1.1,1.8),("пройшла",2.2,2.6),("плейтест",2.6,3.4),("на",3.4,3.5),("різних",3.5,4.0),("типах",4.0,4.4),("будівель",4.4,5.0),("і",5.2,5.3),("розроблена",5.3,6.1),("спеціально",6.1,7.0),("для",7.0,7.2),("нашого",7.2,7.7),("сервера.",7.7,8.1)],
5: [("За",.1,.3),("нашими",.3,.8),("даними,",.8,1.4),("AZOVSTAL",1.8,2.6),("—",2.6,2.9),("перший",2.9,3.6),("DayZ-сервер,",3.8,5.0),("який",5.0,5.4),("реалізував",5.4,6.3),("саме",6.3,6.9),("таку",6.9,7.3),("механіку",7.3,7.9),("тактичної",7.9,8.6),("взаємодії",8.6,9.4),("з",9.4,9.5),("дверима.",9.5,10.0)],
6: [("AZOVSTAL.",.1,1.0),("Зберігаємо",1.7,2.5),("атмосферу",2.5,3.2),("DayZ.",3.2,3.7),("Вдосконалюємо",4.5,5.8),("його",5.8,6.2),("можливості.",6.2,7.0)],
}
TEMPO = 1.08
CAP = 0.26
def rd(p):
    r = subprocess.run(["ffmpeg","-v","error","-i",p,"-ac","1","-ar",str(SR),"-f","f32le","-"],capture_output=True,check=True)
    return np.frombuffer(r.stdout,np.float32).copy()
out=[]; words=[]; segs=[]; pos=0.30
for k in range(1,7):
    x = rd(f"s{k}.wav")
    hop=int(0.01*SR); n=len(x)//hop
    rms=np.sqrt((x[:n*hop].reshape(n,hop)**2).mean(1)); thr=10**(-42/20)
    sil=rms<thr
    # trim lead/trail
    nz=np.where(~sil)[0]; a0,a1=nz[0],nz[-1]+1
    keep=[]; i=a0; tmap=[]  # list of (orig_t, new_t)
    newt=0.0; pieces=[]
    while i<a1:
        j=i
        while j<a1 and sil[j]==sil[i]: j+=1
        dur=(j-i)*0.01
        if sil[i] and dur>CAP:
            c=(i+j)//2; h=int(CAP/2/0.01)
            pieces.append((i,c-h)); tmap.append((i*0.01,newt)); newt+=(c-h-i)*0.01
            tmap.append(((c+h)*0.01,newt)); pieces.append((c+h,j)); newt+=(j-c-h)*0.01
        else:
            tmap.append((i*0.01,newt)); pieces.append((i,j)); newt+=dur
        i=j
    tmap.append((a1*0.01,newt))
    y=np.concatenate([x[p*hop:q*hop] for p,q in pieces])
    ot=np.array([a for a,b in tmap]); nt=np.array([b for a,b in tmap])
    f=lambda t: np.interp(t,ot,nt)/TEMPO
    for w,a,b in W[k]:
        words.append((w, round(pos+f(a),3), round(pos+f(b),3)))
    out.append((pos,y)); segs.append([k,round(pos,3),round(pos+len(y)/SR/TEMPO,3)])
    pos += len(y)/SR/TEMPO + 0.34
total=pos+0.1
buf=np.zeros(int(total*SR*TEMPO)+SR)
# assemble at tempo-scaled positions, then atempo whole
for p,y in out:
    i=int(p*TEMPO*SR); buf[i:i+len(y)]+=y
buf.astype(np.float32).tofile("raw.f32")
subprocess.run(["ffmpeg","-y","-v","error","-f","f32le","-ar",str(SR),"-ac","1","-i","raw.f32","-af",
 f"atempo={TEMPO},highpass=f=70,equalizer=f=160:t=q:w=1.0:g=1.5,equalizer=f=3000:t=q:w=1.2:g=2.0,acompressor=threshold=-22dB:ratio=2.5:attack=5:release=100:makeup=1.5",
 "../ep06/voice.wav"],check=True)
json.dump({"words":words,"segs":segs},open("../ep06/vo.json","w"),ensure_ascii=False,indent=0)
print(segs, words[-1])
