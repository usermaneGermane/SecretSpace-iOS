#!/usr/bin/env bash
# The iPhone app for a FREE Apple ID (a "Personal Team"): no AutoFill
# extension, no App Group (see xtool-free.yml and the README).
#
#   tools/build_free.sh                 # unsigned: xtool/SecretSpace.app
#   tools/build_free.sh run --usb       # signed with the Apple ID of `xtool auth`, installed over USB
#   tools/build_free.sh <xtool dev arguments>
#
# xtool reads only ./xtool.yml, so for this one run xtool-free.yml takes its
# place; the full xtool.yml is put back when xtool ends, however it ends.
# Plain `xtool dev ...` stays the full build (AutoFill, App Group).
set -euo pipefail

cd "$(dirname "$0")/.."
[ -f xtool-free.yml ] || { echo "xtool-free.yml not found" >&2; exit 1; }

backup=.xtool.yml.full
# A run that was killed (kill -9, power) left the full config here: put it back first.
if [ -f "$backup" ]; then
    mv -f "$backup" xtool.yml
fi

cp -p xtool.yml "$backup"
restore() { [ -f "$backup" ] && mv -f "$backup" xtool.yml; }
trap restore EXIT
trap 'exit 130' INT TERM HUP

cp xtool-free.yml xtool.yml
# xtool replaces xtool/SecretSpace.app as a whole: a full build's PlugIns/ does not stay.

if [ $# -eq 0 ]; then
    set -- build
fi
xtool dev "$@"
