#!/bin/busybox sh
# Only the fixed, private authentication fixture runs in this guest.
set -eu
ulimit -c 0
ip link set lo up
exec 4<>/dev/hvc1
stty raw -echo <&4
export OPENSSL_MODULES=/lib OPENSSL_CONF=/dev/null
login_test(){
    rm -f /tmp/ready
    guest-radius <&4 >&4 4>&- &
    relay=$!
    until [ -f /tmp/ready ]; do kill -0 "$relay"; sleep 0.1; done
    # Keep all TLS messages and credentials in RAM.
    if eapol_test -t12 -c"/$1.conf" -a127.0.0.1 -p1812 -s"$(cat /secret)" \
        -M"$(cat /sys/class/net/eth0/address)" -N5:d:8 -N32:s:Lab-SW -N44:s:"$2" \
        >/tmp/authlog 2>&1; then
        test "$1" = printer
    else
        test "$1" = visitor
        grep -q 'code=3 (Access-Reject)' /tmp/authlog
    fi
    wait "$relay"
    rm /tmp/authlog
}
login_test visitor LAB-01
rm /visitor.key
login_test printer LAB-01
if [ -e /rejoin ]; then
    # A single fixed reauthentication after the supervisor observes Stop.
    (
        test "$(dd bs=1 count=1 <&4 2>/dev/null)" = R
        login_test printer LAB-02
        rm /secret /printer.key
        printf S >&4
    ) &
else
    rm /secret /printer.key
fi
