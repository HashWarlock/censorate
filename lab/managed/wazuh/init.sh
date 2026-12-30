#!/bin/busybox sh
set -eu
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
insmod /failover.ko
insmod /net_failover.ko
insmod /virtio_net.ko
ip link set lo up
ip link set eth0 up
ulimit -c 0
exec 3<>/dev/hvc0
stty raw -echo <&3
cd /var/ossec
chown -R 990:990 logs queue var etc/shared
chown 0:990 etc/client.keys
chmod 640 etc/client.keys
touch logs/ossec.log
chown 990:990 logs/ossec.log

if [ -x bin/wazuh-db ]; then
    hostname cs-manager
    ip addr add 198.51.100.1/30 dev eth0
    chown -R 990:990 stats backup
    bin/wazuh-db -f &
    sleep 1
    bin/wazuh-analysisd -f &
    sleep 1
    bin/wazuh-remoted -f &
    /agent /key.pem >&3 3>&- || true
    poweroff -f
fi
hostname PR-01
ip addr add 192.0.2.41/24 dev eth0
ip link set eth1 up
ip addr add 198.51.100.2/30 dev eth1
bin/wazuh-agentd -f &
sleep 2
bin/wazuh-logcollector -f &
for n in $(seq 1 12); do
    if grep -q 'Connected to the server' logs/ossec.log && grep -q 'Analyzing file' logs/ossec.log; then
        exec /agent <&3 >&3 3>&-
    fi
    sleep 1
done
echo "No authenticated Wazuh service" >&2
poweroff -f
