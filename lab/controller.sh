#!/bin/sh
# Private per-run switches only. Accept a local installation prefix for
# unpacked Debian binaries so the lab requires no system service or root.
set -eu
umask 077
if [ -d build/cloud-deps/root/usr ]; then
    prefix=$PWD/build/cloud-deps/root/usr
    export PATH="$prefix/lib/openvswitch-switch:$prefix/sbin:$prefix/bin:$PATH"
    export LD_LIBRARY_PATH="$prefix/lib/x86_64-linux-gnu:$prefix/lib/freeradius${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export PYTHONPATH="$prefix/lib/python3/dist-packages${PYTHONPATH:+:$PYTHONPATH}"
    export OVS_PKGDATADIR="$prefix/share/openvswitch"
    export RAD_DICTIONARY="$prefix/share/freeradius"
    export RAD_LIB="$prefix/lib/freeradius"
fi
for binary in ovs-vswitchd ovsdb-server ovs-vsctl ovs-ofctl ovsdb-tool freeradius radclient; do
    command -v "$binary" >/dev/null || { echo "Missing $binary. See docs/controllers.md" >&2; exit 1; }
done
ovs-vswitchd --version
freeradius -v 2>&1 | head -n 1
if [ "${1:-}" = managed ]; then
    shift
    exec node lab/managed/run.mjs "$@"
fi
if [ "${1:-}" = approval ]; then
    shift
    exec node lab/approval.mjs "$@"
fi
if [ "${1:-}" = segmentation ]; then
    shift
    exec python3 lab/segmentation.py "$@"
fi
if [ "${1:-}" = recovery ]; then
    exec python3 lab/recovery.py
fi
python3 lab/controller.py
python3 -m lab.report
