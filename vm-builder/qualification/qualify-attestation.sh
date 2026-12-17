#!/bin/bash
# Run in a fresh private qualification directory on the build host.
set -euo pipefail
umask 077
q=$(cd "$(dirname "$0")" && pwd)
run=$(realpath "${1:?build directory}")
# Hold the run against retirement from first read through final restoration.
exec 7<"$run"
flock -s 7
test ! -e "$run/.retiring-vm" && test ! -e "$run/.retired-vm" || exit 1
suite=$(realpath "${2:?reference directory}")
a=${3:?architecture}
case "$a" in arm64) node=arm64;; amd64) node=x64;; *) exit 2;; esac
export LD_LIBRARY_PATH=$PWD/tools/usr/lib/aarch64-linux-gnu QEMU_MODULE_DIR=$PWD/tools/usr/lib/aarch64-linux-gnu/qemu
base="$run/out/fidont-ctap23-$a.qcow2"
for suffix in qcow2 vars pid ext4 evidence ga;do [[ ! -e $a.$suffix && ! -L $a.$suffix ]];done
guest(){ python3 -B "$q/agent.py" "$a"; }
qemu-img check "$base"
qemu-img convert -f qcow2 -O raw "$base" "$a.raw"
dd if="$a.raw" of="$a.rootvol" bs=1M skip=129 count=1024 status=none
debugfs -R "dump /var/lib/fidont/store.bin $a.factory.bin" "$a.rootvol"
rm "$a.raw" "$a.rootvol"
bash "$q/payload.sh" "$a" "$run/qualification/fidont-test-$a" "node-v24.22.0-linux-$node/bin/node" "$suite" "$a.ext4" "$a.factory.bin" "$run/out/fidont-provision-store-linux-arm64" "$run/out/fidont-pi-$a"
reference=$(mktemp "$run/.overlay-XXXXXXXX")
printf "%s\n" "$(pwd -P)/$a.qcow2" > "$reference"
qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$a.qcow2"
bash "$q/offline.sh" "$a"
poweroff(){
    if [[ -e $a.pid ]];then
        guest <<<'systemd-run --on-active=1s /usr/bin/systemctl poweroff' || :
        for i in {1..150};do [[ -e $a.pid ]] || break;sleep 1;done
    fi
    test ! -e "$a.pid"
}
trap poweroff EXIT
for i in {1..160};do
    if guest <<<'cat /proc/sys/kernel/random/boot_id' 2>/dev/null;then break;fi
    sleep 3
done
guest <<'BOOT'
set -e
systemctl stop systemd-networkd-wait-online.service || :
mkdir -p /mnt/test
mount -o ro LABEL=FIDONT-TEST /mnt/test
BOOT
{ echo "cat > /run/attestation.sh <<'SCRIPT'";cat "$q/attestation.sh";echo SCRIPT;echo "systemd-run --unit=attestation /bin/bash -c 'bash /run/attestation.sh >/run/attestation.log 2>&1;echo \$? >/run/attestation.exit'"; } | guest
for i in {1..1100};do
    rc=$(guest <<<'if test -s /run/attestation.exit;then cat /run/attestation.exit;fi')
    if [[ -n $rc ]];then break;fi
    sleep 5
done
if [[ $rc != 0 ]];then guest <<<'tail -12 /run/attestation.log' >&2;exit 1;fi
mkdir "$a.evidence"
guest <<<'cd /run/fidont-qualification && tar -cf - *.ndjson *.json session status' |tar -xf - -C "$a.evidence"
poweroff
trap - EXIT
qemu-img check "$a.qcow2"
rm "$a.qcow2" "$a.vars"
rm "$reference"
wc -l "$a.evidence/"*.ndjson
