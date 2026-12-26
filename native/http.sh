#!/bin/sh
# Debian's cpp-httplib -dev packages can split the header and shared library.
# Use the full MIT-licensed header so the viewer can ship without that library.
set -eu
version=0.72.0+ds
archive=build/deps/cpp-httplib_${version}.orig.tar.xz
mkdir -p build/deps
if [ ! -f "$archive" ]; then
    curl -fLsS --retry 2 -o "$archive.part" "https://deb.debian.org/debian/pool/main/c/cpp-httplib/${archive##*/}"
    mv "$archive.part" "$archive"
fi
echo "bcb4f30309d1045bf6f2c23fc80f14e362008f306a3cc8fe422531f75cbe35db  $archive" | sha256sum -c -
tar -xOf "$archive" --wildcards '*/httplib.h' > build/deps/httplib.h
