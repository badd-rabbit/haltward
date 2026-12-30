#!/bin/bash
# Installs, updates, breaks and removes a finished release for real. Only for computers that are thrown away
# afterwards, such as the ones on GitHub: it changes the internet settings and deletes Haltward's data.
#
# usage: try.sh FOLDER, with the files of this system in FOLDER
if [ "${CI:-}" != true ]; then
  echo "This changes the whole computer, so it only runs on GitHub." >&2
  exit 1
fi
. "$(dirname "$0")/common.sh"
# Also when an earlier step failed, so nothing here depends on the threat list or the window being right.
export HALTWARD_TEST_LINK=http://127.0.0.1:8787/

exe=
admin=sudo
case $(uname -s) in
Darwin)
  system=macos
  home="/Library/Application Support/Haltward"
  installed=$home/Haltward.app/Contents/MacOS/haltward
  guard="$home/Haltward Guard.app/Contents/MacOS/haltwardd"
  inside="Parts/Haltward Guard.app/Contents/MacOS/haltwardd"
  look() { dscacheutil -q host -a name "$1" | grep -q address; }
  ;;
Linux)
  system=linux-x64
  home=/usr/lib/haltward
  installed=$home/haltward
  guard=$home/haltwardd
  inside=haltwardd
  look() { getent ahosts "$1" >/dev/null; }
  ;;
*)
  system=windows-x64
  exe=.exe
  # Everything on GitHub's Windows computers already runs as an administrator.
  admin=
  home="/c/Program Files/Haltward"
  installed=$home/haltward.exe
  guard=$home/haltwardd.exe
  inside=haltwardd.exe
  look() { powershell -NoProfile -Command "Resolve-DnsName $1 -ErrorAction Stop" >/dev/null 2>&1; }
  ;;
esac
archive=haltward-$system.tar.gz

step() { printf '\n== %s\n' "$1"; }
fail() {
  echo "FAILED: $1" >&2
  status || true
  exit 1
}
status() { $admin "$installed" status; }
# It ends with an error when a guard is off, which is fine here.
says() {
  local said
  said=$(status 2>&1) || true
  grep -q "$1" <<<"$said"
}
is_on() {
  local said
  said=$(status 2>&1) || true
  for name in Commands Links Updates; do
    grep -q "$name: $1" <<<"$said" || return 1
  done
}
wait_for() {
  local what=$1
  shift
  for _ in $(seq 60); do
    if "$@"; then return 0; fi
    sleep 2
  done
  fail "$what"
}
sum() { $admin openssl dgst -sha256 -r "$1" | cut -d' ' -f1; }
unpack() {
  mkdir -p "$1"
  tar -C "$1" -xzf "$out/$archive"
}
# macOS does not start a program that was changed after it was signed.
replace_guard() {
  cp "$1" "$2/$inside"
  if [ "$system" = macos ]; then codesign --force --deep --sign - "$2/Parts/Haltward Guard.app"; fi
}
gone() { [ ! -e "$guard" ]; }

step "Prepare a guard that looks for updates on this computer"
printf '05%.0s' $(seq 32) > "$work/test.key"
HALTWARD_TEST_KEY=6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1 \
  cargo build --release --locked -p haltwardd -p haltward-pack
unpack "$work/old"
replace_guard "target/release/haltwardd$exe" "$work/old"

step "Install"
$admin "$work/old/haltward$exe" --install
wait_for "it is on" is_on on
wait_for "ordinary websites open" look example.com
if look blocked.haltward.test; then fail "the practice website was not blocked"; fi
says "Dangerous websites blocked: [1-9]" || fail "the blocked website was not counted"

step "Update, the way the guard does it by itself"
$admin "$installed" guard files off
mkdir "$work/web"
cp "$out/$archive" "$work/web"
(cd "$work" && "$root/target/release/haltward-pack$exe" release --key test.key --version 99.0.0 --out web/release.signed "web/$archive")
python=$(command -v python3 || command -v python)
"$python" -m http.server 8787 --bind 127.0.0.1 --directory "$work/web" >/dev/null 2>&1 &
web=$!
sleep 2
unpack "$work/new"
want=$(sum "$work/new/$inside")
[ "$(sum "$guard")" != "$want" ] || fail "both guards are the same, so this would prove nothing"
"$installed" update
arrived() { [ "$(sum "$guard" 2>/dev/null)" = "$want" ]; }
wait_for "the new version is in place" arrived
wait_for "it is on again" is_on on
kill $web
says "Files: off" || fail "the settings were lost"
says "Dangerous websites blocked: [1-9]" || fail "the history was lost"
$admin "$installed" guard files on

step "A new version that does not work"
unpack "$work/broken"
if [ "$system" = windows-x64 ]; then replace_guard /c/Windows/System32/where.exe "$work/broken"; else replace_guard "$(type -P false)" "$work/broken"; fi
if [ "$system" = linux-x64 ]; then
  # As when the system is installing its own updates. Haltward has to wait for its turn.
  sudo python3 -c '
import fcntl, time
with open("/var/lib/dpkg/lock-frontend", "w") as lock:
    fcntl.lockf(lock, fcntl.LOCK_EX)
    print("busy", flush=True)
    time.sleep(20)' > "$work/busy" &
  until grep -q busy "$work/busy"; do sleep 1; done
fi
if said=$($admin "$work/broken/haltward$exe" --install --update new 2>&1); then fail "a broken guard was accepted"; fi
echo "$said"
grep -q "the one before is back" <<<"$said" || fail "the version before did not come back"
arrived || fail "the version before is not the right one"
wait_for "it is on after going back" is_on on
wait_for "ordinary websites open after going back" look example.com

step "Remove"
if [ "$system" = macos ]; then
  codesign --verify --strict --deep "$home/Haltward.app"
  codesign --verify --strict --deep /Applications/Haltward.app
fi
if [ "$system" = windows-x64 ]; then
  # What Settings > Apps runs. It keeps quarantined files, but there are none.
  powershell -NoProfile -Command '& cmd /c (Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Haltward).QuietUninstallString'
else
  $admin "$installed" --uninstall --quarantine delete
fi
wait_for "the guard is gone" gone
case $system in
macos) left=("$home" /Applications/Haltward.app "/Applications/Uninstall Haltward.app" /usr/local/bin/haltward) ;;
linux-x64) left=("$home" /var/lib/haltward /usr/bin/haltward) ;;
*)
  left=("$home/data/updates" "$home/data/history.jsonl")
  if sc query Haltward >/dev/null; then fail "its service was left behind"; fi
  ;;
esac
for file in "${left[@]}"; do
  [ ! -e "$file" ] || fail "$file was left behind"
done
wait_for "ordinary websites open without it" look example.com
echo "Everything worked."
