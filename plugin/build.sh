#!/bin/sh
# Build a plugin-enabled FTLC compiler in the product build directory.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
src=$(CDPATH= cd -- "${1:?set FTLC_DIR to the pinned FTLC source checkout}" && pwd)
revision=$(cat "$root/plugin/ftlc.rev")
if [ "$(git -C "$src" rev-parse HEAD)" != "$revision" ]; then
    echo "Use the reviewed FTLC revision $revision from plugin/ftlc.rev" >&2
    exit 2
fi
case ${2:-native} in
    native) target=; flags=; name=ftlc-censorate ;;
    wasm) target=wasm32-wasi; flags="-DFTL_ARCH_WASM32 -DFTL_OS_WASI"; name=ftlc-censorate-wasm ;;
    *) echo 'Expected native or wasm' >&2; exit 2 ;;
esac
compiler=${BOOTSTRAP:-g++}
if [ "$name" = ftlc-censorate-wasm ]; then compiler="$root/build/ftlc-censorate"; fi
gen="$root/build/$name-gen"
mkdir -p "$gen"
cd "$src"
# FTLC stage 1, using the same source layout as src/unity.cpp.
"$compiler" -std=c++23 -O0 src/tools/mkembed.cpp -o "$gen/mkembed"
"$gen/mkembed" src "$gen" $target
"$compiler" -std=c++23 -O0 $flags -Isrc -I"$gen" src/tools/mkimage.cpp -o "$gen/mkimage"
"$gen/mkimage" "$gen/libimage.bin" "$gen/libimage_embed.cpp"
"$compiler" -std=c++23 -O0 -w $flags -DFTLC_PLUGINS -Isrc -I"$root/plugin" -Iplugins -I"$gen" src/unity.cpp -static -o "$root/build/$name"
"$root/build/$name" --plugins
