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
    x64-windows) target=$2; flags="-DFTL_ARCH_X64 -DFTL_OS_WINDOWS"; name=ftlc-censorate-$2 ;;
    a64-linux) target=$2; flags="-DFTL_ARCH_A64 -DFTL_OS_LINUX"; name=ftlc-censorate-$2 ;;
    a64-macos) target=$2; flags="-DFTL_ARCH_A64 -DFTL_OS_MACOS"; name=ftlc-censorate-$2 ;;
    *) echo 'Expected native, wasm, x64-windows, a64-linux or a64-macos' >&2; exit 2 ;;
esac
compiler=${BOOTSTRAP:-g++}
if [ -n "$target" ]; then compiler="$root/build/ftlc-censorate"; fi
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
