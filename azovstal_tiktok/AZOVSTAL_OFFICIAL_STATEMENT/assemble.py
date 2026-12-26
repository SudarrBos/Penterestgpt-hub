import numpy as np, sys, json
from scipy.io import wavfile
from scipy.signal import resample_poly
S='/tmp/claude-0/s/971302904775/scratchpad/stmt/tts/'
def build(names,gaps,out):
    parts=[np.zeros(int(48000*0.6))]; t=0.6; starts=[]
    for n,g in zip(names,gaps):
        sr,x=wavfile.read(S+n+'.wav'); x=x.astype(float)/32768
        if x.ndim>1: x=x.mean(1)
        x=resample_poly(x,48000,sr); e=np.abs(x)>0.01; a=np.argmax(e); b=len(x)-np.argmax(e[::-1])
        x=x[max(0,a-1200):min(len(x),b+3000)]
        starts.append(round(t,2)); parts+= [x,np.zeros(int(48000*g))]; t+=len(x)/48000+g
    y=np.concatenate(parts+[np.zeros(int(48000*1.0))])
    wavfile.write(S+out,48000,(y*32767).astype(np.int16)); print(out,starts,round(len(y)/48000,1))
build(['f1','f2','f3b','f4','f5'],[1.6,1.8,1.8,1.6,0],'full_raw.wav')
build(['k1','k2b'],[1.4,0],'short_raw.wav')
