import numpy as np, subprocess, json
SR = 48000
AT = [0.45, 5.55, 12.25, 18.35, 25.3]
W = {1: [("Поки", .1, .4), ("розробники", .4, 1.0), ("AZOVSTAL", 1.0, 1.7), ("готують", 1.7, 2.2), ("сервер,", 2.2, 2.7), ("зомбі", 3.0, 3.7), ("у", 3.8, 3.9), ("відпустці.", 3.9, 4.6)],
     2: [("Багаття,", .2, 1.0), ("гарячий", 1.6, 2.2), ("чай", 2.2, 2.7), ("і", 3.3, 3.4), ("жодного", 3.4, 4.4), ("вижившого", 4.4, 5.2), ("на", 5.2, 5.4), ("горизонті.", 5.4, 6.2)],
     3: [("Аж", .1, .3), ("раптом", .3, 1.0), ("—", 1.0, 1.4), ("сповіщення.", 1.4, 2.4)],
     4: [("Бета-тест.", .1, 1.0), ("25", 1.6, 2.4), ("грудня.", 2.4, 2.9)],
     5: [("Відпустка", .1, 1.0), ("закінчується.", 1.0, 2.0)]}
DUR = 29.0
buf = np.zeros(int(DUR * SR))
words = []
for k, at in enumerate(AT, 1):
    x = np.frombuffer(subprocess.run(["ffmpeg", "-v", "error", "-i", f"s{k}.wav", "-ac", "1", "-ar", str(SR), "-f", "f32le", "-"], capture_output=True).stdout, np.float32)
    i = int(at * SR); buf[i:i + len(x)] += x[:len(buf) - i]
    words += [(w, round(at + a, 3), round(at + b, 3)) for w, a, b in W[k]]
buf.astype(np.float32).tofile("raw.f32")
subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "f32le", "-ar", str(SR), "-ac", "1", "-i", "raw.f32", "-af",
                "highpass=f=70,equalizer=f=160:t=q:w=1.0:g=1.5,equalizer=f=3000:t=q:w=1.2:g=2.0,acompressor=threshold=-22dB:ratio=2.5:attack=5:release=100:makeup=1.5",
                "../ep07/voice.wav"], check=True)
json.dump({"words": words, "at": AT, "dur": DUR}, open("../ep07/vo.json", "w"), ensure_ascii=False)
print(words[-1])
