import json,numpy as np,subprocess,sys
sys.path.insert(0,'.'); from words import W
SR=48000; TEMPO=1.05
def rd(p):
    b=subprocess.run(['ffmpeg','-v','error','-i',p,'-f','f32le','-ac','1','-ar',str(SR),'-'],capture_output=True).stdout
    return np.frombuffer(b,np.float32).astype(np.float64)
files={1:'s1.wav',2:'s2b.wav',3:'s3.wav',4:'s4.wav',5:'s5.wav'}
out=[];words=[];t=0.45;segs=[]
for k in range(1,6):
    a=rd(files[k]); ws=[]
    for w in W[k].split('|'):
        x,s,e=w.rsplit(' ',2); ws.append([x,int(s)/1000,int(e)/1000])
    # energy-based true onset/offset of speech around transcript times
    env=np.sqrt(np.convolve(a**2,np.ones(480)/480,'same')); thr=env.max()*0.03
    act=np.where(env>thr)[0]; s0=max(0,act[0]/SR-0.05); s1=min(len(a)/SR,act[-1]/SR+0.12)
    # build cut list: keep [s0,s1] but compress pauses between words
    pieces=[]; cur=s0
    for i in range(len(ws)-1):
        g0,g1=ws[i][2],ws[i+1][1]
        sent=ws[i][0][-1] in '.?!'
        mx=0.62 if sent else 0.30
        if g1-g0>mx:
            c0=g0+0.12; c1=g1-(mx-0.12)
            # snap cut points to quietest sample nearby
            pieces.append((cur,c0)); cur=c1
    pieces.append((cur,s1))
    seg=[];shift=[]; pos=0.0
    for p0,p1 in pieces:
        i0,i1=int(p0*SR),int(p1*SR); x=a[i0:i1].copy()
        f=int(0.012*SR); x[:f]*=np.linspace(0,1,f); x[-f:]*=np.linspace(1,0,f)
        shift.append((p0,p1,pos)); seg.append(x); pos+=len(x)/SR
    seg=np.concatenate(seg)
    def mp(tt):
        for p0,p1,ps in shift:
            if tt<=p1+1e-6: return ps+max(0,tt-p0)
        return pos
    sf=f'/tmp/claude-0/s/971302904775/scratchpad/tts20/c{k}.wav'
    subprocess.run(['ffmpeg','-v','error','-y','-f','f64le','-ar',str(SR),'-ac','1','-i','-',
      '-af',f'atempo={TEMPO},highpass=f=70,equalizer=f=160:t=q:w=1.0:g=1.5,equalizer=f=3000:t=q:w=1.2:g=2.0,acompressor=threshold=-22dB:ratio=2.5:attack=5:release=100:makeup=1.5',
      '-c:a','pcm_f32le',sf],input=seg.tobytes())
    b=rd(sf)
    segs.append((k,round(t,3),round(t+len(b)/SR,3)))
    for x,s,e in ws: words.append([x,round(t+mp(s)/TEMPO,3),round(t+mp(e)/TEMPO,3)])
    out.append((t,b)); t+=len(b)/SR+0.5
N=int((t+0.1)*SR); y=np.zeros(N)
for st,b in out: i=int(st*SR); y[i:i+len(b)]+=b
r=np.sqrt(np.mean(y[np.abs(y)>1e-4]**2)); y*=0.12/r; y=np.clip(y,-0.98,0.98)
subprocess.run(['ffmpeg','-v','error','-y','-f','f64le','-ar',str(SR),'-ac','1','-i','-','-c:a','pcm_s24le','/tmp/claude-0/s/971302904775/scratchpad/ep04/voice.wav'],input=y.tobytes())
json.dump({'segs':segs,'words':words},open('/tmp/claude-0/s/971302904775/scratchpad/ep04/vo.json','w'),ensure_ascii=False)
print(segs, 'VO_END',words[-1][2],'len',N/SR)
