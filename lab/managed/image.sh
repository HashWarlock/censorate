#!/bin/sh
# Build a fresh RAM disk in a private per-boot directory. Never persist keys
# in the evidence directory. The scanner uses one benign test marker.
set -eu
umask 077
d=$1
test -d "$d"
r=$d/ram
out=$d/initrd
if [ "$3" = wazuh-manager ]; then
    r=$d/manager
    out=$d/manager.img
fi
base=$PWD/build/provider/root
mkdir "$r"
mkdir "$r"/bin "$r"/dev "$r"/sys "$r"/proc "$r"/lib "$r"/lib64 "$r"/app "$r"/tmp
chmod 755 "$r" "$r"/app "$r"/proc "$r"/sys "$r"/lib "$r"/lib64 "$r"/dev "$r"/bin
install -m 755 "$base/usr/bin/busybox" "$r/bin/busybox"
case "$3:$4" in
    clamav:marker.ndb|yara:marker.yar)
        install -m 755 lab/managed/init.sh "$r/init"
        install -m 600 "lab/managed/$4" "$r/policy.${4##*.}"
        install -m 600 "$d/key.pem" "$r/key.pem"
        install -m 600 "$d/trust.json" "$r/trust.json"
        ;;
    wazuh:rules.xml)
        sh lab/managed/wazuh/install.sh "$d" agent "$r"
        install -m 600 "$d/witness.pem" "$r/key.pem"
        install -m 600 "$d/witness.json" "$r/trust.json"
        ;;
    wazuh-manager:rules.xml)
        sh lab/managed/wazuh/install.sh "$d" manager "$r"
        install -m 600 "$d/manager.pem" "$r/key.pem"
        ;;
    *) exit 1 ;;
esac
if [ "$3" = wazuh-manager ]; then
    agent=build/wazuh-manager-export
else
    agent=build/managed-agent-$3
    for name in QueueHelper replacement ServiceCheck; do
        install -m 755 build/managed-client "$r/app/$name"
    done
    marker=Censorate-Managed-Endpoint-Test-Only-A7231
    printf '%s' "$marker" >> "$r/app/QueueHelper"
    if [ "$2" = hold ]; then touch "$r/hold"; fi
fi
install -m 755 "$agent" "$r/agent"
for f in "$base"/usr/lib/modules/*/kernel/net/core/failover.ko.xz "$base"/usr/lib/modules/*/kernel/drivers/net/net_failover.ko.xz "$base"/usr/lib/modules/*/kernel/drivers/net/virtio_net.ko.xz; do
    xz -dc "$f" > "$r/$(basename "$f" .xz)"
done
export LD_LIBRARY_PATH="$base/usr/lib/x86_64-linux-gnu"
set -- "$agent" build/managed-client
if [ -f "$d/printer.conf" ]; then
    install -m 755 lab/identity/login.sh "$r/login"
    if [ -f "$d/rejoin" ]; then touch "$r/rejoin"; fi
    for file in printer.conf visitor.conf ca.crt printer.crt printer.key visitor.crt visitor.key secret; do
        install -m 600 "$d/$file" "$r/$file"
    done
    install -m 755 "$(command -v eapol_test)" "$r/bin/eapol_test"
    install -m 755 /usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so "$r/lib/legacy.so"
    install -m 755 build/guest-radius "$r/bin/guest-radius"
    set -- "$@" "$r/bin/eapol_test" "$r/bin/guest-radius"
fi
ldd "$@" > "$d/libraries"
if grep -q 'not found' "$d/libraries"; then exit 1; fi
awk '$2=="=>" && $3~/^\// {print $3}' "$d/libraries" | sort -u | while read -r f; do
    install -m 755 "$f" "$r/lib/"
done
install -m 755 /lib64/ld-linux-x86-64.so.2 "$r/lib64/"
(cd "$r" && find . -print0 | "$base/usr/bin/cpio" --null --owner=0:0 -o -H newc --quiet) > "$out"
