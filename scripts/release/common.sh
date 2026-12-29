# Shared by the scripts here. Read with `.`, not run.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
out=${1:?Give the folder for the finished files}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$root"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The guard checks the signature of the list itself, and gets a newer one within a day.
threat_list() {
  curl --proto '=https' -fsSL --retry 3 -o "$1" "$(cat rules/threat-pack.url)"
}

window() {
  (cd app && npm ci --no-audit --no-fund && npm run tauri build -- "$@")
}
