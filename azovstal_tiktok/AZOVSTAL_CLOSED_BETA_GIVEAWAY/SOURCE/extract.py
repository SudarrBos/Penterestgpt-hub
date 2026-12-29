import subprocess, numpy as np, json
B = '/tmp/claude-0/s/971302904775/scratchpad/beta'
U = '/root/.claude/uploads/f28a8eb4-31ef-5a05-8ea7-6bfd7baec125'
PT = f'{U}/a3a88569-v14044g50000dcg35k7og65inc1kkn60.mp4'   # AZOVSTAL first playtest (owner)
TI = f'{U}/2e098b80-copy_F9F375DD-6239-4B9B-9E92-2E99ED4EAE6D.mp4'  # AZOVSTAL tactical interaction playtest (owner)
SH = {  # name: (file, s0, s1)
    'S1': (PT, 15.4, 17.35), 'S2': (PT, 21.0, 23.35), 'S3': (PT, 28.5, 30.95), 'S4': (TI, 44.6, 47.9),
    'S5': (TI, 48.0, 51.34), 'S6': (PT, 42.0, 43.9), 'S7a': (PT, 34.0, 34.68), 'S7b': (PT, 31.0, 31.68),
    'S7c': (PT, 37.0, 37.68), 'S7d': (PT, 35.5, 35.95), 'S8': (PT, 25.0, 26.95)}
W, H = 720, 610
GRADE = 'eq=contrast=1.08:brightness=-0.015:saturation=0.30,colorbalance=rs=-0.04:bs=0.05:rm=-0.02:bm=0.03:rh=-0.01:bh=0.02'
meta = {}
for k, (f, a, b) in SH.items():
    crop = 'crop=720:610:0:335' if f == PT else 'crop=850:720:215:0,scale=720:610'
    raw = subprocess.run(['ffmpeg', '-v', 'error', '-ss', str(a), '-t', str(b-a), '-i', f, '-vf', f'{crop},{GRADE}',
                          '-r', '30', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-'], capture_output=True, check=True).stdout
    arr = np.frombuffer(raw, np.uint8).reshape(-1, H, W, 3)
    np.save(f'{B}/raw_{k}.npy', arr); meta[k] = len(arr); print(k, arr.shape)
json.dump(meta, open(f'{B}/raw_meta.json', 'w'))
