#!/bin/bash
# Compare code identity across two builds: ad-hoc vs one self-signed certificate.
# Uses a temporary keychain file only; the user's keychains and search list are untouched.
set -euo pipefail
W=$(mktemp -d); KC="$W/t.keychain-db"; trap 'security delete-keychain "$KC" 2>/dev/null || true; rm -rf "$W"' EXIT
cat > "$W/c.cnf" <<C
[req]
distinguished_name=dn
x509_extensions=e
prompt=no
[dn]
CN=Haltward Spike
[e]
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
basicConstraints=critical,CA:false
C
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -config "$W/c.cnf" -keyout "$W/k.pem" -out "$W/c.pem" 2>/dev/null
/usr/bin/openssl pkcs12 -export -inkey "$W/k.pem" -in "$W/c.pem" -out "$W/i.p12" -passout pass:spike
security create-keychain -p spike "$KC"; security unlock-keychain -p spike "$KC"
security import "$W/i.p12" -k "$KC" -P spike -T /usr/bin/codesign >/dev/null
security set-key-partition-list -S apple-tool:,apple: -s -k spike "$KC" >/dev/null 2>&1
H=$(/usr/bin/openssl x509 -in "$W/c.pem" -noout -fingerprint -sha1 | sed 's/.*=//;s/://g')
for v in 1 2; do echo "int main(){return $v;}" > "$W/m.c"; for k in adhoc cert; do
  A="$W/$k$v.app/Contents"; mkdir -p "$A/MacOS"; cc "$W/m.c" -o "$A/MacOS/t"
  printf '<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>org.haltward.spike</string><key>CFBundleExecutable</key><string>t</string></dict></plist>' > "$A/Info.plist"
  if [ $k = adhoc ]; then codesign -s - "$W/$k$v.app"; else codesign --keychain "$KC" -s "$H" "$W/$k$v.app"; fi
  echo "$k v$v: $(codesign -d -r- "$W/$k$v.app" 2>/dev/null)"
done; done
codesign -d -r- "$W/cert1.app" 2>/dev/null | sed 's/^.*=> //' > "$W/dr"
codesign --verify -R="$(cat "$W/dr")" "$W/cert2.app" && echo "RESULT: build 2 satisfies build 1's certificate identity"
