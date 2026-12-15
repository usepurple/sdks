#!/bin/sh
set -eu
out="$1"
here=$(cd "$(dirname "$0")" && pwd)
case "$out" in /*) ;; *) out="$(pwd)/$out" ;; esac
work=$(mktemp -d)
mkdir "$work/licensing-by-purple"
cp "$here/plugin/licensing-by-purple.php" "$here/LICENSE" "$work/licensing-by-purple/"
cp -R "$here/purple" "$work/licensing-by-purple/"
rm -f "$out"
(cd "$work" && zip -qr "$out" licensing-by-purple)
rm -rf "$work"
