#!/bin/zsh
# Records the README showcase (docs/screenshots/showcase.gif): plays ShowcaseTests in a real window against the
# disposable server while ffmpeg records the screen, then cuts the recording to that window.
#
# Needs: ffmpeg, Screen Recording permission for the terminal, and the seeded server with the test
# environment from CONTRIBUTING.md › Tests (TEST_RUNNER_BW_TEST_SERVER, …_EMAIL, …_PASSWORD,
# …_DATA_DIR, …_NAMESPACE). Quits the installed Keywarden first; close browsers that use the
# Bitwarden extension while recording, or they relaunch it. Keep the Mac unlocked and hands off.
set -euo pipefail
zmodload zsh/datetime
cd "${0:A:h}/.."

for name in SERVER EMAIL PASSWORD DATA_DIR NAMESPACE; do
  [[ -n ${(P)${:-TEST_RUNNER_BW_TEST_$name}:-} ]] || { print -u2 "TEST_RUNNER_BW_TEST_$name is not set"; exit 1; }
done
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p .build
movie=.build/showcase.mov

# Listing devices always "fails" (there is no input), so its status is ignored.
screen=$({ ffmpeg -hide_banner -f avfoundation -list_devices true -i "" 2>&1 || true; } \
  | sed -n 's/.*\[\([0-9]*\)\] Capture screen 0.*/\1/p' | head -1)
[[ -n $screen ]] || { print -u2 "No screen capture device"; exit 1; }
points=$(osascript -e 'tell application "Finder" to get item 3 of (get bounds of window of desktop)')

/Applications/Keywarden.app/Contents/MacOS/keywarden --quit 2>/dev/null || true
xcodegen generate >/dev/null
xcodebuild -project Keywarden.xcodeproj -scheme Keywarden -configuration Debug -derivedDataPath .build/xcode \
  -allowProvisioningUpdates build-for-testing -quiet

recorded=$EPOCHREALTIME
ffmpeg -hide_banner -loglevel error -y -f avfoundation -capture_cursor 0 -framerate 30 -i "$screen:none" \
  -c:v libx264 -preset ultrafast -crf 12 -pix_fmt yuv420p "$movie" </dev/null &
recorder=$!
TEST_RUNNER_BW_SHOWCASE=1 xcodebuild -project Keywarden.xcodeproj -scheme Keywarden -configuration Debug \
  -derivedDataPath .build/xcode -allowProvisioningUpdates test-without-building \
  -only-testing:KeywardenTests/ShowcaseTests >"$work/test.log" 2>&1 \
  || { kill -INT $recorder; wait $recorder || true; tail -20 "$work/test.log" >&2; exit 1; }
kill -INT $recorder
wait $recorder || true

# The test prints "SHOWCASE <epoch seconds> <what>"; keep "<epoch> <what>".
marks=$work/marks.txt
sed -n 's/^SHOWCASE //p' "$work/test.log" >"$marks"
start=$(awk '$2 == "start" { print $1 }' "$marks")
end=$(awk '$2 == "end" { print $1 }' "$marks")
read -r x y w h <<<"$(awk '$2 == "window" { print $3, $4, $5, $6 }' "$marks")"
[[ -n $start && -n $end && -n $w ]] || { print -u2 "The showcase run left no marks"; exit 1; }
pixels=$(ffprobe -v error -select_streams v:0 -show_entries stream=width -of csv=p=0 "$movie")
scale=$(( pixels / points ))
offset=$(( start - recorded ))
length=$(( end - start ))

crop="crop=$(( w * scale )):$(( h * scale )):$(( x * scale )):$(( y * scale ))"
ffmpeg -hide_banner -loglevel error -y -ss "$offset" -t "$length" -i "$movie" \
  -vf "$crop,fps=12,scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4" \
  docs/screenshots/showcase.gif
print "Wrote docs/screenshots/showcase.gif ($(du -h docs/screenshots/showcase.gif | cut -f1))"
