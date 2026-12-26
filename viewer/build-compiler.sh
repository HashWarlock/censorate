#!/bin/sh
# A local FTLC source checkout with build/mkembed already bootstrapped.
set -eu
cd "${1:?supply FTLC source directory}"
gen=build/gen/wasm32-wasi
mkdir -p "$gen"
build/mkembed src "$gen" wasm32-wasi
g++ -O0 -std=c++23 -DFTL_ARCH_WASM32 -DFTL_OS_WASI -Isrc -I"$gen" src/tools/mkimage.cpp -o build/mkimage-browser
build/mkimage-browser "$gen/libimage.bin" "$gen/libimage_embed.cpp"
./ftlc-plugins -std=c++23 -O0 -DFTL_ARCH_WASM32 -DFTL_OS_WASI -DFTLC_PLUGINS -Isrc -Iplugins -I"$gen" src/unity.cpp -static -o build/ftlc-browser
