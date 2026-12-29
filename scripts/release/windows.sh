#!/bin/bash
# Makes the Windows archive of a release, in Git Bash, for the download script and updates.
. "$(dirname "$0")/common.sh"
cargo build --release --locked -p haltward-cli -p haltwardd
window --no-bundle
programs=$work/programs
mkdir "$programs"
for program in haltward haltwardd haltward-notifier haltward-window; do
  cp "target/release/$program.exe" "$programs"
done
cp LICENSE "$programs"
threat_list "$programs/threats.pack"
archive=haltward-windows-x64.tar.gz
(cd "$programs" && tar -czf "../$archive" ./*)
cp "$work/$archive" "$out"
