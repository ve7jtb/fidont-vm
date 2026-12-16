#!/bin/bash
set -eu
a=$1
case $a in
arm64) cpu=host; accel=kvm; q=aarch64; mach=virt; fw=AAVMF/AAVMF; suffix=;;
amd64) cpu=max; accel=tcg; q=x86_64; mach=q35; fw=OVMF/OVMF; suffix=_4M;;
*) exit 2;;
esac
[ -e "$a.vars" ] || cp -L "tools/usr/share/${fw}_VARS${suffix}.fd" "$a.vars"
tools/usr/bin/qemu-system-$q -name fidont-test-$a -machine "$mach" -accel "$accel" -cpu "$cpu" -m 512 -smp 2 -L tools/usr/share/qemu -L tools/usr/share/seabios -nodefaults -display none -daemonize -pidfile $a.pid -monitor unix:$a.mon,server=on,wait=off  -drive "if=pflash,format=raw,readonly=on,file=tools/usr/share/${fw}_CODE${suffix}.fd" -drive if=pflash,format=raw,file=$a.vars  -drive if=virtio,file=$a.qcow2,format=qcow2 -device virtio-rng-pci  -chardev socket,id=ser,path=$a.ser,server=on,wait=off,logfile=$a.log -serial chardev:ser  -device virtio-serial-pci -chardev socket,id=ga,path=$a.ga,server=on,wait=off -device virtserialport,chardev=ga,name=org.qemu.guest_agent.0  -nic none -drive if=none,id=tests,file=$a.ext4,format=raw,readonly=on -device virtio-blk-pci,drive=tests,serial=FIDONT-TEST
