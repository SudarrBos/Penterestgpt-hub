#!/bin/bash
# Фінальне складання: оригінал -> 1080x1920 (lanczos) + теплий bloom -> шар Remotion (overlay.mov) -> легке зерно -> H.264 18 Мбіт/с + AAC 48 кГц
cd "$(dirname "$0")/.."
IN=in/AZOVSTAL_Christmas_2026_9x16_no_text.mp4
FC="[0:v]scale=1080:1920:flags=lanczos,unsharp=5:5:0.25:5:5:0,format=gbrp,split[a][b];\
[b]curves=all='0/0 0.6/0 0.85/0.5 1/1',gblur=sigma=30,colorchannelmixer=rr=1:gg=0.82:bb=0.55[bl];\
[a][bl]blend=all_mode=screen:all_opacity=0.26,format=yuv420p[bg];\
[bg][1:v]overlay=0:0:format=yuv420,noise=c0s=4:c0f=t,format=yuv420p[v]"
ffmpeg -v error -y -i $IN -i overlay.mov -filter_complex "$FC" \
 -map "[v]" -map 0:a -c:v libx264 -preset slow -profile:v high -b:v 18M -maxrate 24M -bufsize 36M -r 30 \
 -colorspace bt709 -color_primaries bt709 -color_trc bt709 -c:a aac -b:a 320k -ar 48000 -movflags +faststart \
 out/AZOVSTAL_Christmas_2026_FINAL_9x16.mp4
