#!/usr/bin/env bash
# Build the two Windows console helpers on Fedora or Debian. No Wine needed.
set -euo pipefail
cd "$(dirname "$0")/../probe"
case "${1:-}" in
    ""|--update-hashes) ;;
    *) echo "Usage: tools/build-probe.sh [--update-hashes]" >&2; exit 2 ;;
esac
out="$(mktemp -d)"
trap 'rm -rf -- "$out"' EXIT
build_probe() {
    local cc="$1-w64-mingw32-gcc" name=$2
    if ! command -v "$cc" >/dev/null; then cc="$cc-posix"; fi
    "$cc" -std=c11 -Wall -Wextra -Werror -Os -s -Wl,--no-insert-timestamp \
        -D__USE_MINGW_ANSI_STDIO=0 -o "$out/$name" wine-probe.c -lsetupapi -lhid
}
build_probe x86_64 wine-probe.exe
build_probe i686 wine-probe32.exe
(cd "$out" && sha256sum wine-probe.exe wine-probe32.exe)
python3 - "$out" "${1:-}" <<'PY'
import hashlib, re, sys
from pathlib import Path
app = Path("../wine-devices-gnome.py")
original = code = app.read_text()
for name in ("wine-probe.exe","wine-probe32.exe"):
    digest = hashlib.sha256((Path(sys.argv[1])/name).read_bytes()).hexdigest()
    pattern = r'(?<="' + re.escape(name) + r'",")[0-9a-f]{64}(?="\))'
    code,count = re.subn(pattern,digest,code)
    if count!=1:
        sys.exit("Unable to locate the checksum for "+name)
if code!=original:
    if sys.argv[2]!="--update-hashes":
        sys.exit("Build differs. Check the compiler and source. To accept a trusted build, use --update-hashes.")
    app.write_text(code)
PY
install -m 0644 "$out"/*.exe .
