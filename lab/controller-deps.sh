#!/bin/sh
# Optional unprivileged Debian 13 x86-64 setup. Unpack into this checkout only.
set -eu
umask 077
test "$(uname -m)" = x86_64
base=build/cloud-deps
list=lab/controller-debs.sha256
if [ "${1:-}" = managed ]; then
    base=build/provider
    list=lab/managed/debian.sha256
fi
mkdir -p "$base"
while read -r hash file; do
    archive=$base/${file##*/}
    if [ ! -f "$archive" ]; then
        curl -fsSL --retry 2 --max-time 60 "https://deb.debian.org/debian/$file" -o "$archive.part"
        printf '%s  %s\n' "$hash" "$archive.part" | sha256sum --check --status
        mv "$archive.part" "$archive"
    fi
    printf '%s  %s\n' "$hash" "$archive" | sha256sum --check
    dpkg-deb -x "$archive" "$base/root"
done < "$list"
