#!/bin/bash
# Signs the finished files of all systems, and checks the result with the public keys that people have.
#
# Needs HALTWARD_RELEASE_KEY, HALTWARD_MAC_P12 as base64, and HALTWARD_MAC_PASSWORD.
. "$(dirname "$0")/common.sh"
archives=()
for system in linux-x64 macos windows-x64; do archives+=("$out/haltward-$system.tar.gz"); done
target/release/haltward-pack release --version "$version" --out "$out/release.signed" "${archives[@]}"

cd "$out"
rm -f checksums.txt checksums.txt.sig
openssl dgst -sha256 -r haltward-* | sed 's/ \*/  /' > "$work/checksums.txt"
mv "$work/checksums.txt" .
(
  umask 077
  printf %s "$HALTWARD_MAC_P12" | openssl base64 -d -A > "$work/sign.p12"
  # The certificate was packed with an older method, which newer versions of openssl only read when told to.
  legacy=
  if openssl pkcs12 -help 2>&1 | grep -q -- -legacy; then legacy=-legacy; fi
  openssl pkcs12 $legacy -in "$work/sign.p12" -nocerts -nodes -passin env:HALTWARD_MAC_PASSWORD -out "$work/sign.key"
  openssl dgst -sha256 -sign "$work/sign.key" -out checksums.txt.sig checksums.txt
)
chmod 644 checksums.txt.sig
openssl x509 -in "$root/rules/macos.crt" -pubkey -noout > "$work/public.pem"
openssl dgst -sha256 -verify "$work/public.pem" -signature checksums.txt.sig checksums.txt
