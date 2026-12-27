#!/bin/bash
# sheet.sh <name> t1,t2,t3,t4 — renders four stills and tiles them 2x2 (for a quick look).
set -e; cd "$(dirname "$0")"
name=$1; times=$2; dir=out/stills/$name; rm -rf "$dir"; mkdir -p "$dir"
node render.mjs --stills "$times" "$dir"
ffmpeg -y -loglevel error -pattern_type glob -i "$dir/t-*.png" -vf "scale=960:540,tile=2x2" -frames:v 1 "out/stills/$name.png"
echo "out/stills/$name.png"
