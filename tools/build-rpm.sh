#!/usr/bin/bash
# Run as a regular user on Fedora with rpm-build, python3 and desktop-file-utils.
set -euo pipefail
cd "$(dirname "$0")/.."
dest="$PWD/dist"
mkdir -p "$dest"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work"/{SOURCES,SPECS,BUILD,BUILDROOT,RPMS,SRPMS}
cp wine-devices-gnome.py README.md data/*.svg data/*.desktop probe/wine-probe{,32}.exe probe/wine-probe.c "$work/SOURCES/"
rpmbuild -bb --define 'dist %{nil}' --define "_topdir $work" --define "_buildhost localhost" wine-devices-gnome.spec
cp -v "$work"/RPMS/noarch/*.rpm "$dest/"
