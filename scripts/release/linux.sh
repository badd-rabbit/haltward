#!/bin/bash
# Makes the Linux archive of a release, for the download script and updates.
. "$(dirname "$0")/common.sh"
cargo build --release --locked -p haltward-cli -p haltwardd
window --no-bundle
programs=$work/programs
mkdir "$programs"
cp target/release/haltward target/release/haltwardd target/release/haltward-window LICENSE "$programs"
threat_list "$programs/threats.pack"
tar -C "$programs" --owner=0 --group=0 -czf "$out/haltward-linux-x64.tar.gz" .
