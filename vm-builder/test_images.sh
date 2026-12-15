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
 loop=$(sudo losetup --read-only --show -fP "$work/disk.raw")
 sudo mount -o ro,noload "${loop}p2" "$work/mnt"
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
