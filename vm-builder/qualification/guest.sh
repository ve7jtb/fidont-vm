#!/bin/bash
# Run only in a fresh disposable QEMU guest with the payload disk attached.
set -euo pipefail
cd "$(dirname "$0")"
test "$(ls /sys/class/net)" = lo
test "$(findmnt -n -o LABEL -T "$PWD")" = FIDONT-TEST
systemctl stop systemd-networkd-wait-online.service || :
for n in {1..100};do
    if [[ -s /var/lib/fidont/scp_keys.bin && ! -f /var/lib/fidont/store.initialize ]]; then break;fi
    sleep 1
done
test -s /var/lib/fidont/scp_keys.bin
systemctl stop fidont-pi fidont-usb-gadget virtualhere
exec ./fixture.sh "${1:-regression}"
