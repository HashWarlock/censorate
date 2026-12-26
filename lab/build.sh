#!/bin/sh
# Usage: from project root, sh lab/build.sh /path/to/lwip
set -eu
L=${1:?Supply path to lwIP STABLE-2_2_1_RELEASE}
P=$L/contrib/ports/unix/port
mkdir -p build
cc -shared -fPIC -O1 -pthread -Ilab -I"$L/src/include" -I"$P/include" \
    lab/endpoint.c "$P/sys_arch.c" "$L"/src/core/*.c "$L"/src/core/ipv4/*.c \
    "$L"/src/api/*.c "$L/src/netif/ethernet.c" -o build/host.so
