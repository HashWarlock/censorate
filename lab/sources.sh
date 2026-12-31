#!/bin/sh
# Never switch or reset a developer's checkout. Missing trees are cloned
# only when this explicit setup task runs.
set -eu
prepare() {
    path=$1
    if [ ! -e "$path" ]; then
        git clone --depth 1 --branch "$2" "$3" "$path"
    fi
    expected=$(cat "$4")
    if [ "$(git -C "$path" rev-parse HEAD)" != "$expected" ]; then
        echo "Expected $expected in $path. Set $5 to a compatible checkout." >&2
        exit 1
    fi
    printf '%s  %s\n' "$path" "$expected"
}
prepare "${FTLC_DIR:-../ftlc}" 0.5.9 https://github.com/rysana-os/ftlc.git plugin/ftlc.rev FTLC_DIR
prepare "${LWIP_DIR:-../lwip}" STABLE-2_2_1_RELEASE https://github.com/lwip-tcpip/lwip.git lab/lwip.rev LWIP_DIR
