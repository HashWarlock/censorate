#!/bin/sh
# Explicit allowlist. Keep local captures, developer tools and test helpers out.
set -eu
case ${1:-linux} in
    linux) test "$(uname -sm)" = "Linux x86_64"; target=Linux-x86_64; src=build; ext= ;;
    x64-windows) target=Windows-x64-preview; src=build/$1; ext=.exe ;;
    a64-macos) target=macOS-arm64-preview; src=build/$1; ext= ;;
    *) echo 'Unknown package target' >&2; exit 2 ;;
esac
dest=$(mktemp -d "$PWD/build/dist.XXXXXX")
app=$dest/censorate
mkdir "$app"
install -Dm755 -t "$app/bin" "$src/censorate$ext" "$src/censorate-capture$ext" "$src/analyze$ext"
install -Dm644 -t "$app/local" local/controls.html local/capture.css local/capture.js local/stream.js
install -Dm644 -t "$app/viewer" viewer/index.html viewer/analyze.wasm viewer/view.js viewer/decode.js viewer/snapshot.js viewer/timeline.js
install -Dm644 -t "$app/sample" sample/traffic.pcap sample/streams.pcap sample/events.jsonl
install -Dm644 -t "$app/docs" docs/mcp-tools.json docs/mcp.md docs/snapshot-v1.json docs/flow-rules.json docs/timelines.md docs/snapshots.md
install -m644 native/README.md native/NOTICE "$app"
if [ "$src" != build ]; then
    zigbin=$(command -v "${ZIG:-zig}")
    zigroot=${ZIG_HOME:-$(dirname "$(realpath "$zigbin")")}
    for part in libcxx libcxxabi libunwind; do
        install -Dm644 "$zigroot/lib/$part/LICENSE.TXT" "$app/notices/$part.txt"
    done
    install -m644 "$zigroot/LICENSE" "$app/notices/zig.txt"
    if [ "$ext" = .exe ]; then
        install -m644 "$zigroot/lib/libc/mingw/COPYING" "$app/notices/mingw.txt"
    fi
fi
(cd "$dest" && zip -q -r package.zip censorate && unzip -tq package.zip)
mv "$dest/package.zip" "Censorate-$target.zip"
sha256sum "Censorate-$target.zip"
