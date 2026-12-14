import os, subprocess, shutil
from shots17 import SHOTS, SRC
WD = "/tmp/claude-0/s/971302904775/scratchpad"
for s in SHOTS:
    d = f"{WD}/ep03/shots/{s['id']}"; shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
    dur = (s['t1'] - s['t0']) * s['sp'] + 0.25
    subprocess.run(['ffmpeg', '-v', 'error', '-ss', f"{s['sin']:.3f}", '-i', f"{WD}/ep02/src/{SRC[s['src']][0]}", '-t', f"{dur:.3f}",
                    '-vf', 'fps=30', '-q:v', '2', f"{d}/%04d.jpg"], check=True)
    print(s['id'], len(os.listdir(d)))
