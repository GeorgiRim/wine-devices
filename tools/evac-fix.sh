#!/usr/bin/bash
# By default, inspect only. Registry settings are applied exclusively to a copy.
set -euo pipefail
p="${WINEPREFIX:-$HOME/.wine-presta-native}"
exe="$p/drive_c/Program Files (x86)/LPA/LPA-Presta-ST/LPA-Presta-ST/ITC.EVAC.exe"
script="$(dirname "$(realpath "$0")")/../wine-devices-gnome.py"
if [[ -f "$script" ]]; then
    manager=(/usr/bin/python3 "$script")
else
    manager=(wine-devices-gnome)
fi
if [[ $# -eq 0 ]]; then
    exec "${manager[@]}" --prefix "$p" --dependencies "$exe"
elif [[ $# -eq 1 && "$1" == "--apply-copy" ]]; then
    exec "${manager[@]}" --prefix "$p" --evac-copy
else
    echo "Использование: WINEPREFIX=... $0 [--apply-copy]" >&2
    exit 2
fi
