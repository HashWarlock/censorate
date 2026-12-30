#!/bin/sh
# Explicit allowlist. Keep local captures, developer tools and test helpers out.
set -eu
umask 022
# Use a fixed ZIP-compatible epoch even when checkout times differ.
export TZ=UTC LC_ALL=C SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1767225600}
case ${1:-linux} in
    linux|deb) test "$(uname -sm)" = "Linux x86_64"; target=Linux-x86_64; src=build; ext= ;;
    x64-windows) target=Windows-x64-preview; src=build/$1; ext=.exe ;;
    a64-macos) target=macOS-arm64-preview; src=build/$1; ext= ;;
    *) echo 'Unknown package target' >&2; exit 2 ;;
esac
dest=$(mktemp -d "$PWD/build/dist.XXXXXX")
trap 'rm -rf -- "$dest"' EXIT
app=$dest/censorate
mkdir "$app"
install -Dm755 -t "$app/bin" "$src/censorate$ext" "$src/censorate-capture$ext" "$src/analyze$ext"
install -Dm644 -t "$app/local" local/controls.html local/capture.css local/capture.js local/stream.js
install -Dm644 -t "$app/viewer" viewer/index.html viewer/analyze.wasm viewer/nac.wasm viewer/nac.js viewer/admission.js viewer/controllers.js viewer/view.js viewer/decode.js viewer/snapshot.js viewer/timeline.js viewer/incidents.js viewer/failures.js
install -Dm644 -t "$app/profiles" profiles/catalog.json profiles/filter-id.v1.json profiles/aruba-cx-6200.v1.json profiles/example-32473.v1.json
install -Dm644 -t "$app/profiles/targets" profiles/targets/filter-id.json profiles/targets/aruba-cx-6200.json profiles/targets/example-32473.json
install -Dm644 -t "$app/sample" sample/traffic.pcap sample/traffic.endpoint.json sample/example-workstation.json sample/streams.pcap sample/printer.pcap sample/quarantine.pcap sample/admission.pcap sample/admission-example.json sample/recovery-rejected.json sample/recovery-restored.json sample/printer.nac.json sample/events.jsonl
install -Dm644 -t "$app/docs" docs/controllers.md docs/endpoint.md docs/endpoint-v1.json docs/managed-endpoint.md docs/endpoint-report-v1.json docs/endpoint-trust-v1.json docs/pilot.md docs/approvals.md docs/recovery.md docs/segmentation.md docs/controller-v1.json docs/nac.md docs/identity.md docs/admission.md docs/roadmap.md docs/mcp-tools.json docs/mcp.md docs/snapshot-v1.json docs/flow-rules.json docs/timelines.md docs/snapshots.md docs/failures.md
install -m644 native/README.md native/NOTICE "$app"
if [ "$src" = build ]; then
    install -Dm644 -t "$app/docs" docs/linux.md docs/exporters.md
    install -Dm755 -t "$app/bin" "$src/censorate-export"
fi
if [ "$src" != build ]; then
    zigbin=$(command -v "${ZIG:-zig}")
    zigroot=${ZIG_HOME:-$(dirname "$(realpath "$zigbin")")}
    for part in libcxx libcxxabi libunwind; do
        install -Dm644 "$zigroot/lib/$part/LICENSE.TXT" "$app/notices/$part.txt"
    done
    install -m644 "$zigroot/LICENSE" "$app/notices/zig.txt"
    if [ "$ext" = .exe ]; then
        install -m644 Start.cmd "$app"
        install -m644 "$zigroot/lib/libc/mingw/COPYING" "$app/notices/mingw.txt"
    fi
fi
if [ "${1:-linux}" = deb ]; then
    # One payload, no maintainer scripts, services, groups or file capabilities.
    pkg=$dest/pkg
    mkdir -p "$pkg/usr/lib" "$pkg/usr/bin" "$pkg/DEBIAN"
    install -m644 native/debian.control "$pkg/DEBIAN/control"
    mv "$app" "$pkg/usr/lib/"
    ln -s ../lib/censorate/bin/censorate "$pkg/usr/bin/censorate"
    (cd "$pkg" && find usr -type f -print | sort | xargs md5sum > DEBIAN/md5sums)
    version=$(sed -n 's/^Version: //p' native/debian.control)
    out="censorate_${version}_amd64.deb"
    find "$pkg" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    dpkg-deb --root-owner-group --threads-max=1 -Zxz --build "$pkg" "$dest/package.deb"
    dpkg-deb --info "$dest/package.deb" >/dev/null
    mv "$dest/package.deb" "$out"
else
    out="Censorate-$target.zip"
    find "$app" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    (cd "$dest" && find censorate -type f -print | sort | zip -Xq package.zip -@ && unzip -tq package.zip)
    mv "$dest/package.zip" "$out"
fi
sha256sum "$out"
