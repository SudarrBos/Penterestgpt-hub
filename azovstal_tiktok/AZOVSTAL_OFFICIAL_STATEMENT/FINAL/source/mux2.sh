cd /tmp/claude-0/s/971302904775/scratchpad/stmt/render
v=$1; lay=$2; name=$3
if [ ! -f final_$v.wav ]; then
J=$(ffmpeg -hide_banner -i mix_${v}_pre.wav -af loudnorm=I=-14:TP=-1.5:LRA=11:print_format=json -f null - 2>&1 | sed -n '/{/,/}/p')
gi(){ echo "$J" | python3 -c "import sys,json;print(json.load(sys.stdin)['$1'])"; }
ffmpeg -v error -y -i mix_${v}_pre.wav -af "loudnorm=I=-14:TP=-1.5:LRA=11:measured_I=$(gi input_i):measured_TP=$(gi input_tp):measured_LRA=$(gi input_lra):measured_thresh=$(gi input_thresh):offset=$(gi target_offset):linear=true,aresample=48000" -c:a pcm_s16le final_$v.wav
fi
ffmpeg -v error -y -i video_${v}_${lay}.mp4 -i final_$v.wav -map 0:v -map 1:a -c:v libx264 -preset medium -crf 20 -maxrate 16M -bufsize 32M -pix_fmt yuv420p -colorspace bt709 -color_primaries bt709 -color_trc bt709 -c:a aac -b:a 320k -ar 48000 -movflags +faststart -shortest $name
echo muxed $name
