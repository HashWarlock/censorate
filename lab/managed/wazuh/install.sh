#!/bin/sh
# Install just the isolated Wazuh processes and their data into a guest RAM disk.
set -eu
umask 022
d=$1
role=$2
lab=lab/managed/wazuh
base=build/wz/4.14.12-1/$role/var/ossec
r=$3
install -m 755 "$lab/init.sh" "$r/init"
w=$r/var/ossec
mkdir -p "$r/etc" "$r/var/log" "$w/bin" "$w/lib"
printf 'root:x:0:0:root:/root:/bin/sh\nwazuh:x:990:990:wazuh:/var/ossec:/bin/false\n' > "$r/etc/passwd"
printf 'root:x:0:\nwazuh:x:990:\n' > "$r/etc/group"
printf '127.0.0.1 localhost\n' > "$r/etc/hosts"
cp -r "$base/queue" "$base/logs" "$base/var" "$base/etc" "$w/"
cp "$base/VERSION.json" "$w/"
install -m 644 "$lab/$role.conf" "$w/etc/ossec.conf"
install -m 600 "$d/client.keys" "$w/etc/client.keys"
case "$role" in
  manager)
    programs='wazuh-db wazuh-analysisd wazuh-remoted'
    mkdir -p "$w/ruleset/decoders" "$w/stats" "$w/backup/db"
    cp "$base"/ruleset/decoders/*.xml "$w/ruleset/decoders/"
    cp "$base/ruleset/rules/0010-rules_config.xml" "$w/etc/rules/"
    mv "$w/etc/rules/local_rules.xml" "$w/etc/local_rules.xml"
    install -m 644 "$d/policy.xml" "$w/etc/rules/censorate.xml"
    printf 'remoted.worker_pool=1\nremoted.verify_msg_id=1\nremoted.merge_shared=0\n' >> "$w/etc/local_internal_options.conf"
    ;;
  agent)
    programs='wazuh-agentd wazuh-logcollector'
    printf 'logcollector.loop_timeout=1\n' >> "$w/etc/local_internal_options.conf"
    install -m 600 /dev/null "$r/var/log/censorate.json"
    ;;
  *) exit 1 ;;
esac
for program in $programs; do
    install -m 755 "$base/bin/$program" "$w/bin/"
    ldd "$base/bin/$program" > "$d/ldd"
    if grep -q 'not found' "$d/ldd"; then exit 1; fi
    awk '$2=="=>" && $3~/^\// {print $3}' "$d/ldd" | while read -r f; do
        case "$f" in
            */var/ossec/*) install -m 755 "$f" "$w/lib/" ;;
            *) install -m 755 "$f" "$r/lib/" ;;
        esac
    done
done
