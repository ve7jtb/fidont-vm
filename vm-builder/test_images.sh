#!/usr/bin/env bash
# Run on ARM64 Linux against a trusted, completed build directory.
set -euo pipefail
cd "${1:?Usage: test_images.sh BUILD_RUN}"
test -s out/BUILD_PROVENANCE.json
umask 077
work=$(mktemp -d "$PWD/guest-check-XXXXXXXX")
mkdir "$work/mnt"
loop=
cleanup() {
 if mountpoint -q "$work/mnt";then sudo umount "$work/mnt";fi
 if [[ -n "$loop" ]];then sudo losetup -d "$loop";fi
}
trap cleanup EXIT
for arch in arm64 amd64; do
 test -s "out/FIDOnt-CTAP23-$arch.qcow2.xz"
 qemu-img convert -f qcow2 -O raw out/fidont-ctap23-$arch.qcow2 "$work/disk.raw"
 # Check the full reconstructed disk, including free blocks and partition gaps.
 if LC_ALL=C grep -aFq 'fidont-deleted-' "$work/disk.raw"; then
   echo "Deleted canary present in $arch image" >&2
   exit 1
 else
   test "$?" = 1
 fi
 for name in /vmlinuz /initrd.img /loader/entries/fidont.conf /EFI/BOOT; do
   mdir -i "$work/disk.raw@@1048576" "::$name" >/dev/null
 done
 loop=$(sudo losetup --read-only --show -fP "$work/disk.raw")
 sudo mount -o ro,noload "${loop}p2" "$work/mnt"
 for dir in home root tmp run var/tmp var/backups var/log; do
   test -z "$(sudo find "$work/mnt/$dir" -mindepth 1 -print -quit)"
 done
 test "$(sudo grep -E '^[[:space:]]*FIDONT_CREDENTIAL_MANAGEMENT[[:space:]]*=' "$work/mnt/etc/default/fidont-pi")" = FIDONT_CREDENTIAL_MANAGEMENT=full
 sudo test ! -s "$work/mnt/etc/machine-id"
 sudo test ! -e "$work/mnt/var/lib/systemd/random-seed"
 private=$(sudo find "$work/mnt" -xdev \( -name 'ssh_host_*' -o -name 'scp_keys.bin' -o -name 'store.bin' \) -print)
 test "$private" = "$work/mnt/var/lib/fidont/store.bin"
 state="$work/mnt/var/lib/fidont"
 sudo cmp "$work/mnt/usr/local/bin/fidont-pi" "out/fidont-pi-$arch"
 sudo cmp "$work/mnt/usr/local/bin/fidont-provision-store" "out/fidont-provision-store-linux-$arch"
 test "$(sudo stat -c %a "$state")" = 700
 sudo test ! -L "$state/scp_keys.bin"
 sudo test ! -e "$state/scp_keys.bin"
 test "$(sudo stat -c %a "$state/store.bin")" = 600
 test "$(sudo cat "$state/store.initialize")" = seeded
 mkdir "$work/$arch"
 for name in store.bin store.initialize;do sudo cat "$state/$name" > "$work/$arch/$name";done
 cleanup;loop=
 out/fidont-provision-store-linux-arm64 --validate-release-store "$work/$arch/store.bin"
 echo "$arch guest store, marker and binaries verified"
done
python3 - "$work" <<'PY'
import sys,subprocess,urllib.request,json,time,shutil
from pathlib import Path
root=Path(sys.argv[1])
bad = root / 'invalid'
shutil.copytree(root / 'arm64', bad)
image = bad / 'store.bin'
data = bytearray(image.read_bytes())
# Damage the active seal in a disposable copy without changing the flash geometry.
offset = data.rindex(b'FIDONT01')
data[offset + 12] ^= 1
image.write_bytes(data)
failed = subprocess.run(['out/fidont-pi-arm64', '--store', image, '--http-addr', 'none',
                         '--gpio-pin', 'none', '--gadget-script', '/usr/bin/false',
                         '--hid-device', bad/'nohid', '--ccid-ffs-dir', 'none'],
                        capture_output=True, timeout=10)
assert failed.returncode != 0 and b'checksum' in failed.stderr, failed.stderr
assert (bad / 'store.initialize').exists() and not (bad / 'scp_keys.bin').exists()
assert image.read_bytes() == data
print('Invalid seal preserved marker and store without creating an SCP identity')
shutil.copytree(root/'arm64',root/'second')
identities = set()
metadata = []
for arch in ('arm64','amd64','second'):
 d=root/arch
 for i in range(2):
    with (d/'startup.log').open('ab') as log:
        app=subprocess.Popen(['out/fidont-pi-arm64','--store',d/'store.bin','--http-addr','127.0.0.1:19089','--gpio-pin','none','--gadget-script','/usr/bin/false','--hid-device',d/'nohid','--ccid-ffs-dir','none'],stdout=log,stderr=log)
        try:
            for _ in range(50):
                assert app.poll() is None,log.name
                try:
                    with urllib.request.urlopen('http://127.0.0.1:19089/api/status',timeout=2) as f: st=json.load(f)
                    break
                except OSError:time.sleep(.2)
            else:raise RuntimeError(log.name)
            with urllib.request.urlopen('http://127.0.0.1:19089/api/metadata',timeout=3) as f:
                info=json.load(f)['authenticatorGetInfo']
                metadata.append([info[k] for k in ('aaguid','algorithms','versions','options','firmwareVersion')])
            assert st['authenticator']['resident_keys']==0
            assert not (d/'store.initialize').exists()
            if i==0:seed=(d/'scp_keys.bin').read_bytes()
            else:assert seed==(d/'scp_keys.bin').read_bytes()
        finally:
            app.terminate();app.wait(timeout=10)
 identities.add(seed)
 print(arch,'seed first startup and restart with ARM64 runner OK')
assert len(identities)==3
assert all(m==metadata[0] for m in metadata)
print('Distinct identities confirmed')
PY
# Only this invocation's disposable copies, after all mounts have closed.
python3 - "$work" <<'PYTHON'
from pathlib import Path
import shutil, sys
work = Path(sys.argv[1])
if work.parent == Path.cwd() and work.name.startswith("guest-check-") and not (work / "mnt").is_mount():
    shutil.rmtree(work)
PYTHON
