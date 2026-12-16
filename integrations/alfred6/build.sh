#!/bin/bash
# Packs the Alfred 6 workflow into OUT, stamped with VERSION so Alfred shows which release is installed
set -euo pipefail
version=${1:?usage: build.sh VERSION OUT}
out=${2:?usage: build.sh VERSION OUT}
[ "${out:0:1}" = / ] || out="$PWD/$out"
here=$(cd "$(dirname "$0")" && pwd)

work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
cp -R "$here/info.plist" "$here/passbox.alfredui" "$here/../alfred/icon.png" "$work/"

python3 - "$work/info.plist" "${version#v}" <<'PY'
import plistlib, sys
path, version = sys.argv[1], sys.argv[2]
with open(path, "rb") as f:
    plist = plistlib.load(f)
plist["version"] = version
with open(path, "wb") as f:
    plistlib.dump(plist, f)
PY

(cd "$work" && zip -qrX "$out" info.plist icon.png passbox.alfredui)
echo "built $out, version ${version#v}"
