#!/bin/sh
# Reproducibility is tested from the committed inputs with one pinned toolchain.
set -eu
src=$(realpath "${FTLC_DIR:-../ftlc}")
export FTLC_DIR="$src"
revision=$(git rev-parse HEAD)
temp=$(mktemp -d "$PWD/build/rebuild.XXXXXXXX")
trap 'rm -rf -- "$temp"' EXIT
git archive "$revision" > "$temp/source.tar"
echo "Comparing two clean builds of $revision"
for tag in first second; do
    tree="$temp/$tag"
    mkdir -p "$tree/build/deps"
    tar -xf "$temp/source.tar" -C "$tree"
    # Share the verified source download if cached. Each build checks its digest.
    for file in build/deps/cpp-httplib_*.orig.tar.xz; do
        if [ -f "$file" ]; then cp "$file" "$tree/build/deps/"; fi
    done
    make -C "$tree" dist-native dist-deb
done
for package in "$temp/first/Censorate-Linux-x86_64.zip" "$temp/first"/censorate_*_amd64.deb; do
    name=${package##*/}
    cmp "$temp/first/$name" "$temp/second/$name"
    (cd "$temp/first" && sha256sum "$name")
done
echo "Both clean builds produced identical ZIP and Debian packages."
