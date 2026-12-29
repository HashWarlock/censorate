#!/bin/sh
# Cross-build the C++ host and helper on Linux. FTLC builds the target decoder.
set -eu
zig=${ZIG:-zig}
dir="build/$1"
case "$1" in
    x64-windows) target=x86_64-windows-gnu; ext=.exe; libs="-lws2_32 -liphlpapi -lbcrypt -lshell32" ;;
    a64-macos) target=aarch64-macos.13.0; ext=; libs= ;;
    *) echo "Expected x64-windows or a64-macos" >&2; exit 2 ;;
esac
mkdir -p "$dir/include"
# Include only these two portable header trees, never Linux runtime headers.
inc=${CROSS_INCLUDE:-/usr/include}
for name in nlohmann pcap; do
    test -d "$inc/$name" || { echo "Missing $inc/$name" >&2; exit 2; }
    ln -sfn "$(realpath "$inc/$name")" "$dir/include/$name"
done
compile() {
    "$zig" c++ -target "$target" -std=c++23 -O2 -g0 -isystem "$dir/include" -isystem build/deps "$@"
}
"build/ftlc-censorate-$1" -std=c++23 -O3 analyzer.cpp -o "$dir/analyze$ext"
compile native/capture.cpp $libs -o "$dir/censorate-capture$ext"
compile native/main.cpp native/ui.cpp native/mcp.cpp native/controllers.cpp $libs -o "$dir/censorate$ext"
file "$dir/analyze$ext" "$dir/censorate$ext" "$dir/censorate-capture$ext"
