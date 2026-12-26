#!/bin/sh
# Explicit allowlist. Keep local captures, development tools and test helpers out.
set -eu
test "$(uname -sm)" = "Linux x86_64"
dest=$(mktemp -d "$PWD/build/dist.XXXXXX")
app=$dest/censorate
mkdir "$app"
install -Dm755 -t "$app/bin" build/censorate build/censorate-capture build/analyze
install -Dm644 -t "$app/local" local/controls.html local/capture.css local/capture.js local/stream.js
install -Dm644 -t "$app/viewer" viewer/index.html viewer/analyze.wasm viewer/view.js viewer/decode.js
install -Dm644 -t "$app/sample" sample/traffic.pcap sample/events.jsonl
install -Dm644 -t "$app/docs" docs/mcp-tools.json docs/mcp.md
install -m644 native/README.md native/NOTICE "$app"
(cd "$dest" && zip -q -r package.zip censorate && unzip -tq package.zip)
mv "$dest/package.zip" Censorate-Linux-x86_64.zip
sha256sum Censorate-Linux-x86_64.zip
