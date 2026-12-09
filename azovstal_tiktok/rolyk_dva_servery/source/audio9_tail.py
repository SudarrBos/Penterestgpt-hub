# ---------------- VOICE ----------------
vo = np.zeros((2,N)); vmono=np.zeros(N)
for name, at in VOICE:
    src = f"{W}/tts9/{name}.wav"; out=f"{W}/audio9/{name}_p.wav"
    subprocess.run(["ffmpeg","-y","-v","error","-i",src,"-af",
      "aresample=48000,rubberband=pitch=0.95:tempo=1.15:formant=shifted,highpass=f=65,equalizer=f=140:t=q:w=1.0:g=2.5,equalizer=f=3200:t=q:w=1.2:g=1.5,acompressor=threshold=-22dB:ratio=3:attack=4:release=90:makeup=2",
      "-ac","1","-ar","48000","-f","f32le",out.replace('.wav','.raw')],check=True)
    x=np.fromfile(out.replace('.wav','.raw'),dtype=np.float32).astype(np.float64)
    i=int(at*SR); j=min(N,i+x.shape[-1]); vmono[i:j]+=x[:j-i]
vo = np.stack([vmono,vmono])
vrev = conv(vo, reverb_ir(1.2,5.0,9))*0.07
vo = vo + vrev
# normalize voice RMS (active)
act = np.abs(vmono)>1e-3
vo *= 0.12/np.sqrt((vmono[act]**2).mean())
# duck music+sfx under voice
venv = lp(np.abs(vmono)>0.003, 3.0, 1).clip(0,1)
venv = np.clip(signal.lfilter([1-0.9995],[1,-0.9995], (np.abs(vmono)>0.004).astype(float))*4,0,1)
def rms(x): return np.sqrt((x**2).mean())
vr = rms(vo[0][act])
print("voice rms", vr, "mus rms", rms(mus), "sfx rms", rms(sfx))
mus *= (vr*10**(-8/20))/rms(mus)      # music bed ~9 dB under voice (before ducking)
sfx *= (vr*10**(-10/20))/rms(sfx)
duck = 1 - 0.5*venv                   # ~ -6 dB more under narration
bed = (mus + sfx)*duck
mix = bed + vo
print("bed rms during voice", rms(bed[0][act]), "voice", vr)
mix = np.tanh(mix*1.4)/1.4
mix /= np.max(np.abs(mix))*1.12
def wr(x,p):
    raw=p+'.raw'; x.T.astype(np.float32).tofile(raw)
    subprocess.run(["ffmpeg","-y","-v","error","-f","f32le","-ar",str(SR),"-ac","2","-i",raw,p],check=True); os.remove(raw)
wr(mix, f"{W}/audio9/mix.wav")
wr(vo/np.max(np.abs(vo))*0.9, f"{W}/audio9/voice.wav")
wr((mus+sfx)/np.max(np.abs(mus+sfx))*0.85, f"{W}/audio9/music_sfx.wav")
print("ok")
