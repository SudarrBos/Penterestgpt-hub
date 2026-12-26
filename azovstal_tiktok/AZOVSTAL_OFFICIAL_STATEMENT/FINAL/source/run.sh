cd /tmp/claude-0/s/971302904775/scratchpad/stmt/src
for v in "full V" "short V" "full H" "short H"; do
  set -- $v
  for k in 0 1 2 3; do python3 render.py $1 $2 seg $k 4 & done; wait
  ls ../render/seg_$1_$2_*.mp4 | sort | sed "s/^/file '/;s/$/'/" > ../render/list_$1_$2.txt
  ffmpeg -v error -y -f concat -safe 0 -i ../render/list_$1_$2.txt -c copy ../render/video_$1_$2.mp4 && echo DONE $1 $2
done
