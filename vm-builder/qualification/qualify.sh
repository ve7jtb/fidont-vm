#!/bin/bash
# Run from a fresh private directory containing tools and the two Node trees.
set -euo pipefail
umask 077
q=$(cd "$(dirname "$0")" && pwd)
run=$(realpath "$1")
# Hold the run against retirement from first read through final restoration.
exec 7<"$run"
flock -s 7
test ! -e "$run/.retiring-vm" && test ! -e "$run/.retired-vm" || exit 1
input=$(realpath "$2")
out=$run/out
export LD_LIBRARY_PATH="$PWD/tools/usr/lib/aarch64-linux-gnu" QEMU_MODULE_DIR="$PWD/tools/usr/lib/aarch64-linux-gnu/qemu"
for a in arm64 amd64;do
    for suffix in pid qcow2 vars session ext4 evidence;do test ! -e "$a.$suffix";done
    test ! -e "$a-evidence"
    for suffix in raw rootvol public first second factory.bin; do
        test ! -e "$a.$suffix" && test ! -L "$a.$suffix" || exit 1
    done
done
cp "$out/BUILD_PROVENANCE.json" "$input/reference-build.json" .
guest(){ python3 -B "$q/agent.py" "$a" <<<"set -eo pipefail
$1"; }
wait_boot(){
    local boot
    for i in {1..150};do
        if boot=$(guest 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null) && [[ -n $boot && $boot != "$1" ]];then
            echo "$boot" > "$a.$2"
            guest 'systemctl stop systemd-networkd-wait-online.service || :
                mkdir -p /mnt/test
                mount -o ro LABEL=FIDONT-TEST /mnt/test
                cd /mnt/test
                sha256sum --check --status SHA256SUMS'
            return
        fi
        sleep 3
    done
    return 1
}
poweroff(){
    if [[ -e $a.pid ]];then
        guest 'systemd-run --on-active=1s /usr/bin/systemctl poweroff' || :
        for i in {1..150};do [[ -e $a.pid ]] || break;sleep 1;done
    fi
    test ! -e "$a.pid"
}
execute(){
    local phase=$1 code
    echo "$phase started"
    guest "systemd-run --unit=$phase-$id /bin/bash -c 'cd /mnt/test && bash guest.sh $phase $id >/root/$phase.log 2>&1; echo \$? >/run/$phase.done'"
    for i in {1..600};do
        code=$(guest "if test -s /run/$phase.done;then cat /run/$phase.done;fi")
        if [[ -n $code ]];then
            guest 'cat /run/fidont-qualification/{usb.log,cleanup.log}' > "$a.$phase.log" || :
            if [[ $code != 0 ]];then
                guest 'cat /run/fidont-qualification/failure.txt' || :
                guest "tail -18 /root/$phase.log | grep -E '^([[:space:]]+at |AssertionError|Error|TypeError|ReferenceError|thread |USB fixture|readiness|Failed)' | cut -c1-180" || :
                return 1
            fi
            test "$(guest 'cat /run/fidont-qualification/status')" = passed
            echo "$phase passed"
            return
        fi
        sleep 5
    done
    return 1
}
qualify(){
    local a=$1 node=$2 base="$out/fidont-ctap23-$1.qcow2" id
    id=$(cat /proc/sys/kernel/random/uuid)
    echo "$id" > "$a.session"
    qemu-img check "$base"
    reference=$(mktemp "$run/.overlay-XXXXXXXX")
    printf "%s\n" "$(pwd -P)/$a.qcow2" > "$reference"
    qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$a.qcow2"
    qemu-img convert -f qcow2 -O raw "$base" "$a.raw"
    dd if="$a.raw" of="$a.rootvol" bs=1M skip=129 count=1024 status=none
    debugfs -R "dump /var/lib/fidont/store.bin $a.factory.bin" "$a.rootvol"
    rm "$a.raw" "$a.rootvol"
    bash "$q/payload.sh" "$a" "$run/qualification/fidont-test-$a" "node-v24.22.0-linux-$node/bin/node" "$input" "$a.ext4" "$a.factory.bin" "$out/fidont-provision-store-linux-arm64" "$out/fidont-pi-$a"
    cp "$a.ext4.json" "$a.json"
    bash "$q/offline.sh" "$a"
    trap "a=$a;poweroff" EXIT
    wait_boot '' first
    execute boot-save
    guest 'cat /run/fidont-qualification/boot-save.json' > "$a.public"
    guest 'systemd-run --on-active=1s /usr/bin/systemctl reboot'
    wait_boot "$(cat "$a.first")" second
    guest "echo $(base64 -w0 "$a.public") |base64 -d >/run/fidont-public.json"
    execute boot-check
    mkdir "$a-evidence"
    cp "$a.public" "$a-evidence/boot-save.json"
    guest 'cd /run/fidont-qualification; tar -cf - status session *.json *.log report.html' | tar -xf - -C "$a-evidence"
    poweroff
    trap - EXIT
    qemu-img check "$a.qcow2"
    qemu-img check "$base"
    rm "$a.vars" "$a.qcow2"
    rm "$reference"
    python3 -B "$q/replay.py" "$a-evidence" "$a" "$a.json" "$id" > "$a-replay.json"
}
qualify arm64 arm64 >arm64.launch 2>&1 & arm=$!
qualify amd64 x64 >amd64.launch 2>&1 & amd=$!
rc=0
wait "$arm" || rc=1
wait "$amd" || rc=1
test "$rc" = 0
python3 -B "$q/gate.py" "$PWD" --provenance "$out/BUILD_PROVENANCE.json" "${@:3}" | tee summary.json
