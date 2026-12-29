#!/bin/sh
# Keep only actual Maven plugin/classpath coordinates, never raw debug settings or environment values.
set -eu
tmp=$(mktemp)
trap 'rm -f -- "$tmp"' EXIT HUP INT TERM
awk '
  /^\[DEBUG\] Populating class realm / {
    realm=$NF; if(realm !~ /^plugin>[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+$/) realm=""
    next
  }
  /^\[DEBUG\]   Included: / && realm!="" {
    if ($NF !~ /^[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+(:[A-Za-z0-9_.+-]+)?$/) exit 2
    print realm "|" $NF
  }
' "$1" > "$tmp"
LC_ALL=C sort -u "$tmp"
