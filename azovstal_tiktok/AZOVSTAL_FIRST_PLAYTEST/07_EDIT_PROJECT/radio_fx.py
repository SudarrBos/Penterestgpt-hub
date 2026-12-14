"""Radio-transmission FX for a dry voice clip: python3 radio_fx.py in.wav out.wav
band 320-3200 Hz, saturation, mid boost, radio hiss, PTT clicks, end-of-transmission beep (all synthesized)."""
import sys, subprocess, numpy as np
from scipy import signal
SR = 48000
src, dst = sys.argv[1], sys.argv[2]
raw = subprocess.run(["ffmpeg", "-v", "error", "-i", src, "-ar", "48000", "-ac", "1", "-f", "f32le", "-"], capture_output=True).stdout
v = np.frombuffer(raw, np.float32).astype(float); v /= np.abs(v).max()
b, a = signal.butter(4, [320 / (SR / 2), 3200 / (SR / 2)], 'band'); v = signal.lfilter(b, a, v)
v = np.tanh(v * 3.0) / np.tanh(3.0)
b, a = signal.butter(2, [500 / (SR / 2), 2600 / (SR / 2)], 'band'); v = 0.75 * v + 0.5 * signal.lfilter(b, a, v)
r = np.random.default_rng(3); pre = int(0.22 * SR); post = int(0.35 * SR); n = len(v) + pre + post
out = np.zeros(n); out[pre:pre + len(v)] = v * 0.8
b, a = signal.butter(2, [800 / (SR / 2), 5000 / (SR / 2)], 'band'); hiss = signal.lfilter(b, a, r.standard_normal(n))
g = np.zeros(n); g[int(0.05 * SR):n - int(0.12 * SR)] = 1; g = signal.lfilter([0.002], [1, -0.998], g)
out += hiss * 0.035 * g
def click(at, f=1800):
    k = int(0.03 * SR); tt = np.arange(k) / SR; i = int(at * SR)
    out[i:i + k] += (np.sin(2 * np.pi * f * tt) * 0.4 + r.standard_normal(k) * 0.5) * np.exp(-tt * 180)
click(0.05); click(n / SR - 0.3, 1400)
k = int(0.16 * SR); tt = np.arange(k) / SR; i = n - int(0.25 * SR); out[i:i + k] += 0.18 * np.sin(2 * np.pi * 1250 * tt) * (tt < 0.15)
out = out / np.abs(out).max() * 0.85
subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "f64le", "-ar", "48000", "-ac", "1", "-i", "-", dst], input=out.tobytes(), check=True)
