#!/bin/bash
cd /tmp/claude-0/s/971302904775/scratchpad
for F in 169 916; do
  for k in 0 1 2 3; do FMT=$F python3 src/render27.py part $k 4 > out27_$F/log$k.txt 2>&1 & done; wait
  ( for k in 0 1 2 3; do echo "file 'part$k.mp4'"; done ) > out27_$F/list.txt
  ffmpeg -y -v error -f concat -safe 0 -i out27_$F/list.txt -i ep13/mix.wav -map 0:v -map 1:a -c:v copy -c:a aac -b:a 320k -af "loudnorm=I=-14:TP=-1.5:LRA=11" -shortest out27_$F/final.mp4
  echo "done $F"
done
