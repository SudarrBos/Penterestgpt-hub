#!/bin/bash
# usage: check.sh t1 t2 ... -> chk/c_T.jpg + chk/sheet.jpg
cd /tmp/claude-0/s/971302904775/scratchpad/xmas
BLOOM="scale=1080:1920:flags=lanczos,format=gbrp,split[a][b];[b]curves=all='0/0 0.6/0 0.85/0.5 1/1',gblur=sigma=30,colorchannelmixer=rr=1:gg=0.82:bb=0.55[bl];[a][bl]blend=all_mode=screen:all_opacity=0.26"
rm -f chk/c_*.jpg
for T in "$@"; do
  F=$(python3 -c "print(round($T*30))")
  ( cd remotion && npx remotion still src/index.ts Overlay ../chk/ov.png --frame=$F --image-format=png --log=error >/dev/null 2>&1 ) 
  ffmpeg -v error -y -ss $T -i in/AZOVSTAL_Christmas_2026_9x16_no_text.mp4 -i chk/ov.png -filter_complex "[0:v]$BLOOM,format=rgb24[bg];[bg][1:v]overlay=0:0,scale=540:960,drawtext=fontfile=/usr/share/fonts/opentype/inter/Inter-Bold.otf:text='$T':x=6:y=6:fontsize=22:fontcolor=yellow" -frames:v 1 -q:v 3 chk/c_$(printf %05.1f $T).jpg
done
python3 - <<'P'
from PIL import Image; import glob
fs=sorted(glob.glob('chk/c_*.jpg')); n=len(fs); cols=min(6,n); rows=(n+cols-1)//cols
S=Image.new('RGB',(cols*540,rows*960))
for i,f in enumerate(fs): S.paste(Image.open(f),((i%cols)*540,(i//cols)*960))
S.save('chk/sheet.jpg',quality=85)
P
