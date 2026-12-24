#!/bin/sh
# Draw every bitmap of the application icon from the three SVG drawings.
# To change the icon, replace the SVG files, run this script and update the
# hashes of the bitmaps in .gitpublic/manifest.json.
# Needs rsvg-convert (librsvg), convert (ImageMagick) and the Inter font.
set -eu
cd "$(dirname "$0")"

draw() { rsvg-convert --width "$2" --height "$2" "$1" --output "$3"; }

# A detailed drawing turns into noise below 48 pixels, so the small sizes have
# drawings of their own.
source_for() {
  if [ "$1" -lt 24 ]; then echo app-tiny.svg
  elif [ "$1" -lt 48 ]; then echo app-small.svg
  else echo app.svg; fi
}

# macOS makes its .icns from these sizes with iconutil.
for size in 16 32 64 128 256 512 1024; do
  draw "$(source_for "$size")" "$size" "app-$size.png"
done

# Windows and the installer read one .ico.
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
set --
for size in 16 20 24 32 40 48 64 256; do
  draw "$(source_for "$size")" "$size" "$work/$size.png"
  set -- "$@" "$work/$size.png"
done
convert "$@" app.ico

# The Windows tray shows this one while Bez is off.
convert "$@" -modulate 100,0 app-off.ico

# The macOS menu bar takes only the shape and colours it itself.
for state in off smart full; do
  draw "tray-$state.svg" 36 "tray-$state.png"
done
