#!/bin/bash
# Builds the release film: frames from index.html, sound from audio.mjs.
#
#   ./build.sh                 render every scene, the soundtrack, then mux
#   ./build.sh render s4 s5    render only these scenes again
#   ./build.sh mux             concat the scenes, (re)make the sound, mux
#   ./build.sh small           a copy under 10 MB (AV1, two passes), for upload
#                              tools that cap the file size
#
# Needs Node 22+, ffmpeg and Google Chrome (CHROME=/path/to/chrome to override).
set -euo pipefail
cd "$(dirname "$0")"
JOBS=${JOBS:-3}
OUT=out/andromeda-beta-v0.2.2.mp4
SMALL=out/andromeda-beta-v0.2.2-small.mp4
SMALL_VIDEO_KBPS=${SMALL_VIDEO_KBPS:-352}
mkdir -p out/seg
node --input-type=module -e 'await import("./timeline.js"); for (const s of TL.scenes) console.log(s.id, s.start, s.start + s.dur)' > out/scenes.txt

step=${1:-all}; [ $# -gt 0 ] && shift
want="$*"

if [ "$step" = all ] || [ "$step" = render ]; then
  while read -r id a b; do
    if [ -z "$want" ] || [[ " $want " == *" $id "* ]]; then echo "$a $b out/seg/$id.mp4"; fi
  done < out/scenes.txt | xargs -P "$JOBS" -L 1 node render.mjs --range
fi

if [ "$step" = all ] || [ "$step" = mux ]; then
  : > out/concat.txt
  while read -r id a b; do echo "file 'seg/$id.mp4'" >> out/concat.txt; done < out/scenes.txt
  ffmpeg -y -loglevel error -f concat -safe 0 -i out/concat.txt -c copy out/video.mp4
  node audio.mjs out/music.wav
  ffmpeg -y -loglevel error -i out/video.mp4 -i out/music.wav -map 0:v -map 1:a -c:v copy -af "treble=g=2.5:f=4000:t=s,alimiter=limit=0.86:level=false" -t 165 -c:a aac -b:a 256k \
    -movflags +faststart -metadata title="Andromeda beta (v0.2.2)" "$OUT"
  ffprobe -v error -show_entries format=duration,size -of default=nw=1 "$OUT"
fi

if [ "$step" = small ]; then
  # 10-bit AV1 keeps the dark gradients free of banding at this bitrate
  enc=(-c:v libsvtav1 -preset "${SMALL_PRESET:-4}" -b:v "${SMALL_VIDEO_KBPS}k" -pix_fmt yuv420p10le -g 240
       -svtav1-params tune=0:film-grain=0
       -colorspace bt709 -color_primaries bt709 -color_trc bt709 -color_range tv)
  ffmpeg -y -loglevel error -i "$OUT" -map 0:v "${enc[@]}" -pass 1 -passlogfile out/small-pass -an -f null /dev/null
  ffmpeg -y -loglevel error -i "$OUT" -map 0:v -map 0:a "${enc[@]}" -pass 2 -passlogfile out/small-pass \
    -c:a aac_at -b:a 96k -movflags +faststart -metadata title="Andromeda beta (v0.2.2)" "$SMALL"
  ffprobe -v error -show_entries format=duration,size -of default=nw=1 "$SMALL"
fi
