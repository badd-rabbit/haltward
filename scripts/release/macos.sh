#!/bin/bash
# Makes the Mac archive of a release, for the download script and updates.
#
# Needs HALTWARD_MAC_P12, the certificate and its key as base64, and HALTWARD_MAC_PASSWORD. Without them the apps get
# throwaway signatures, which is fine for trying things out but never for a release: macOS would ask everyone again.
. "$(dirname "$0")/common.sh"
# Tools that come with the window's many packages have no business seeing these.
p12=${HALTWARD_MAC_P12:-} password=${HALTWARD_MAC_PASSWORD:-}
unset HALTWARD_MAC_P12 HALTWARD_MAC_PASSWORD
arches=${HALTWARD_ARCHES:-aarch64 x86_64}

built=$work/built
mkdir "$built"
for arch in $arches; do
  cargo build --release --locked --target "$arch-apple-darwin" -p haltward-cli -p haltwardd
done
for program in haltward haltwardd; do
  parts=()
  for arch in $arches; do parts+=("target/$arch-apple-darwin/release/$program"); done
  lipo -create -output "$built/$program" "${parts[@]}"
done
case $arches in *" "*) target=universal ;; *) target=$arches ;; esac
window --target "$target-apple-darwin" --bundles app
cp -R "target/$target-apple-darwin/release/bundle/macos/Haltward.app" "$built"
threat_list "$built/threats.pack"

# The installer knows how the apps are put together. Then they get their lasting signature.
"$built/haltward" --install --stage "$work/root"
base="$work/root/Library/Application Support/Haltward"
programs=$work/programs
mkdir -p "$programs/Parts"
mv "$base/Haltward Guard.app" "$base/Haltward.app" "$programs/Parts"
mv "$work/root/Applications/Haltward.app" "$programs"
if [ -n "$p12" ]; then
  keychain=$work/sign.keychain-db
  pass=$(uuidgen)
  security create-keychain -p "$pass" "$keychain"
  trap 'security delete-keychain "$keychain"; rm -rf "$work"' EXIT
  security unlock-keychain -p "$pass" "$keychain"
  (umask 077 && printf %s "$p12" | base64 -D > "$work/sign.p12")
  security import "$work/sign.p12" -k "$keychain" -P "$password" -T /usr/bin/codesign >/dev/null
  security set-key-partition-list -S apple-tool:,apple: -s -k "$pass" "$keychain" >/dev/null
  # macOS 26 only finds a certificate in keychains it searches. Deleting the keychain takes it off this list again.
  searched=()
  while IFS= read -r line; do
    line=${line#*\"}
    searched+=("${line%\"}")
  done < <(security list-keychains -d user)
  security list-keychains -d user -s ${searched[@]+"${searched[@]}"} "$keychain"
  for app in "$programs/Parts/Haltward Guard.app" "$programs/Parts/Haltward.app" "$programs/Haltward.app"; do
    codesign --force --deep --keychain "$keychain" --sign Haltward "$app"
    codesign --verify --strict --deep "$app"
  done
elif [ "${HALTWARD_MUST_SIGN:-}" = true ]; then
  echo "The certificate is missing, so this must not be released." >&2
  exit 1
fi
ln -s Parts/Haltward.app/Contents/MacOS/haltward "$programs/haltward"
cp LICENSE "$programs"
# Marks that only this computer needs would travel as extra files.
xattr -cr "$programs"
COPYFILE_DISABLE=1 tar -C "$programs" --no-xattrs --uid 0 --gid 0 -czf "$out/haltward-macos.tar.gz" .
