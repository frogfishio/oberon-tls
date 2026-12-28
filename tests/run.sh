#!/bin/sh
# run.sh NAME [ARGUMENT...]: build the test tests/NAME/Main.ob together with the modules in tests/src, and run it.
# This happens in a copy of this folder below $TMPDIR, which is removed afterwards. Run `gritpack sync` first.
# Three tests put a module of their own in the place of one: stream the files of the system, random and traces the random numbers.
set -eu
top=$(cd "$(dirname "$0")/.." && pwd -P); name=${1:?which test? One of the folders here}; shift
[ -f "$top/tests/$name/Main.ob" ] || { echo "there is no tests/$name/Main.ob" >&2; exit 2; }
copy=$(mktemp -d); trap 'rm -rf "$copy"' EXIT
(cd "$top" && tar cf - --exclude ./.git --exclude ./build .) | (cd "$copy" && tar xf -)
cp "$top/tests/$name/Main.ob" "$copy/tests/src/Main.ob"
cd "$copy"; gritpack sync >/dev/null
heap=
case $name in
stream) cp -R tests/host/places/. src/;;
random|traces)
  [ "$name" = random ] || heap="--heap arena --heap-size 16M"   # the test looks through all of it
  if [ -d packages/@oberon/crypto ]; then
    # An installed package must stay as it is, so a copy of it becomes a member of this workspace. dns needs crypto too, and an installed dns
    # does not find a crypto that is a member: it becomes one as well.
    mkdir replaced
    for p in crypto dns; do
      [ -d "packages/@oberon/$p" ] || continue
      cp -R "packages/@oberon/$p" "replaced/$p"; chmod -R u+w "replaced/$p"
      printf '\n[[members]]\npath = "replaced/%s"\nadapter = "native"\nrole = "publishable"\n' "$p" >> gritpack-workspace.toml
    done
    gritpack sync >/dev/null
  fi
  found=$(find . -path './packages' -prune -o -path './tests' -prune -o -path '*/src/Crypto/Internal/Entropy.ob' -print)
  [ -f "$found" ] || { echo "cannot find the sources of @oberon/crypto" >&2; exit 2; }
  cp tests/host/entropy/Crypto/Internal/Entropy.ob "$found";;
esac
if [ "$(uname -s)" = Linux ]; then libc="--crt -l c"; else libc="-l System"; fi   # random numbers and memory come from there
oberon build --member tests --release $heap $libc -o program >/dev/null
./program "$@"
