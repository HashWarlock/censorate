#!/bin/busybox sh
# Runs as init inside the RAM-only guest. No shell console or default route.
set -eu
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
insmod /failover.ko
insmod /net_failover.ko
insmod /virtio_net.ko
ip addr add 192.0.2.41/24 dev eth0
ip link set eth0 up
if [ -x /login ]; then /login; fi
# The hypervisor owns this dedicated management channel.
exec 3<>/dev/hvc0
stty raw -echo <&3
exec /agent <&3 >&3 3>&- 2>/dev/console
