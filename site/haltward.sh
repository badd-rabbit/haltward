#!/bin/sh
# Downloads Haltward for this Mac or Linux computer, checks its signature, and runs it.
#
#   sh haltward.sh --try        see what it would do, without changing anything
#   sh haltward.sh --install    install it
#
# Anything else is passed on too, such as `--help`.
set -eu

link=https://github.com/badd-rabbit/haltward/releases/latest/download

# Everything is inside a function, so half a download of this script does nothing.
main() {
  if [ $# -eq 0 ]; then
    echo "Say what to do: --try to look around first, or --install."
    exit 2
  fi
  case "$(uname -s) $(uname -m)" in
  Darwin*) archive=haltward-macos.tar.gz ;;
  "Linux x86_64") archive=haltward-linux-x64.tar.gz ;;
  *)
    echo "There is no ready-made Haltward for this computer yet. You can build it: https://github.com/badd-rabbit/haltward" >&2
    exit 1
    ;;
  esac
  for tool in curl openssl tar; do
    command -v "$tool" >/dev/null || { echo "This needs $tool. Install it and try again." >&2; exit 1; }
  done

  folder=$(mktemp -d)
  trap 'rm -rf "$folder"' EXIT
  trap 'exit 130' INT TERM
  cat > "$folder/public.pem" <<'END'
-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAvG8PZaj0r6q34voVQfZ8
22HkArKeOz1CjyL2fp21/pFUmz9cC8/TDv9pBMFX5G4Gyc9onM0pxwtjyNJmdjtK
W38PLLlQ7CzZprj7fI1Fx9F+gw2pqpujChBB/O6UEKzW80sqiyRig8BE02qoOPBd
zz1J3HeflmGISdUf+EqhMJGpKnqzizZMB4NN9qaJjkhcKcc5GdQ1bQQPsSIn1Oy2
qHdXKgC58oXFnf89vaSdkPIahn9ZRW2sZBgqJdK1XNG6nuyUqjl+BW1rS5HDr5fM
9y+MzHc95Y0e/qT0AOaF0i7H5gtGA5AD6TKLqIq4ZudFu1dtkAkeHxKuhZ6GpDrX
B4SE050E9fzXLxoz7q4jlVQlsKgNBMKoG3Rb9rZJpOeSGfPZdEeRByyBvs7QOuAy
GefXuIaKkQcBbeJeuVZ9jT8TEmgA40qiwpufCFbrLQWoWIdg1/ujgkwcwB103K7v
7fkS1BoJxczC/npZGk9a6DDwfMfhx5z3piSB8T7MpqYPAgMBAAE=
-----END PUBLIC KEY-----
END

  echo "Downloading Haltward."
  for file in checksums.txt checksums.txt.sig "$archive"; do
    curl --proto '=https' -fsSL --retry 2 -o "$folder/$file" "$link/$file" || {
      echo "The download did not work. Check your internet connection and try again." >&2
      exit 1
    }
  done
  openssl dgst -sha256 -verify "$folder/public.pem" -signature "$folder/checksums.txt.sig" "$folder/checksums.txt" >/dev/null 2>&1 ||
    stop "The signature is wrong"
  wanted=$(awk -v name="$archive" '$2 == name { print $1 }' "$folder/checksums.txt")
  found=$(openssl dgst -sha256 -r "$folder/$archive" | cut -d ' ' -f 1)
  if [ -z "$wanted" ] || [ "$wanted" != "$found" ]; then
    stop "The download is damaged or was changed"
  fi

  mkdir "$folder/haltward"
  tar -xzf "$folder/$archive" -C "$folder/haltward"
  # When this script itself comes through a pipe, questions still have to reach the person.
  if [ ! -t 0 ] && (: </dev/tty) 2>/dev/null; then
    "$folder/haltward/haltward" "$@" </dev/tty
  else
    "$folder/haltward/haltward" "$@"
  fi
}

stop() {
  echo "$1, so nothing was run. Please tell us: https://github.com/badd-rabbit/haltward/issues" >&2
  exit 1
}

main "$@"
