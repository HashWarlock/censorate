#!/bin/bash
# Wazuh 4.14.12-1 amd64. SHA-256 from Wazuh's signed stable Packages index.
# No service installation or package maintainer scripts.
set -euo pipefail
umask 077
test "$(uname -m)" = x86_64
base=build/wz
mkdir -p "$base"
fetch() {
    name=$1
    hash=$2
    file=wazuh-${name}_4.14.12-1_amd64.deb
    if [ ! -f "$base/$file" ]; then
        curl -fsSL --max-time 300 --retry 2 "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-$name/$file" -o "$base/$file.part"
        printf '%s  %s\n' "$hash" "$base/$file.part" | sha256sum -c -
        mv "$base/$file.part" "$base/$file"
    fi
    printf '%s  %s\n' "$hash" "$base/$file" | sha256sum -c -
    # Extract only inputs for the guest. The full manager archive includes
    # unrelated index templates in a directory with no owner search bit.
    local target=$base/4.14.12-1/$name
    local -a files=(./var/ossec/{VERSION.json,etc,queue,logs,var,bin,lib})
    if [ "$name" = manager ]; then
        files+=(./var/ossec/ruleset/decoders ./var/ossec/ruleset/rules/0010-rules_config.xml)
    fi
    mkdir -p "$target"
    dpkg-deb --fsys-tarfile "$base/$file" |
        tar -xpf - --no-same-owner -C "$target" "${files[@]}"
}
fetch agent 10400dd31d93939bf2720bf4d93db5818d067b23dc6cbe90d936b414ab020f6b
fetch manager 119c2fdba1bd4f7618f61cee1e6ee4681c9527a5c52016a03d23b84b8440d3fd
