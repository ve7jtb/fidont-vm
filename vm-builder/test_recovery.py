import json
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pi-runner/scripts"))
import deploy_state as state


class Recovery(unittest.TestCase):
    def stage(self, plan, backup, content):
        folder = backup / "executables"
        folder.mkdir()
        plan["executables"] = {}
        for name in state.BIN:
            path = folder / name
            path.write_bytes(content)
            plan["executables"]["usr/local/bin/" + name] = state.digest(path)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.backup = self.root / "backup"
        self.store = self.root / state.STORE
        self.binary = self.root / "usr/local/bin/fidont-pi"
        for name in state.FILES:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
        plan = state.snapshot(self.root, self.backup, "old", "new")
        self.stage(plan, self.backup, b"new")
        candidate = self.backup / "candidate.bin"
        candidate.write_bytes(b"migrated")
        plan["migration"] = state.digest(candidate)
        (self.backup / "plan.json").write_text(json.dumps(plan))
        state.apply(self.root, self.backup, False)
        self.assertEqual(self.binary.read_bytes(), b"new")
        self.assertEqual(self.store.read_bytes(), b"migrated")

    def test_shared_deploy_lock(self):
        import fcntl
        root = Path(__file__).resolve().parents[1]
        for path in ("pi-runner/install-pi5.sh", "vm-builder/build-touchly2.sh"):
            text = (root / path).read_text()
            self.assertLess(text.index("lock_deployment"), text.index("deploy_candidate "))
        with tempfile.NamedTemporaryFile() as lock:
            script = (root / "pi-runner/scripts/deploy.sh").read_text().replace(
                "/run/fidont-install.lock", lock.name)
            # macOS has no flock CLI. Exercise the inherited fd through fcntl.
            script += """
flock() { python3 -c 'import fcntl; fcntl.flock(8, fcntl.LOCK_EX | fcntl.LOCK_NB)'; }
lock_deployment
"""
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertNotEqual(subprocess.run(["bash", "-c", script], capture_output=True).returncode, 0)
            fcntl.flock(lock, fcntl.LOCK_UN)
            subprocess.run(["bash", "-c", script], check=True)

    def test_reboot_journal_precedes_overlay_and_survives_retry(self):
        text = (Path(__file__).resolve().parents[1] / "pi-runner/install-pi5.sh").read_text()
        overlay = text[text.index('if [[ "$GADGET_CAPABLE" == "true" && -f "$BOOT_CFG"'):text.index("# Ensure usbip userland")]
        resume = text[text.index('  if [[ -e "$pending/phase"'):text.index('  elif systemctl is-active')]
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.txt"
            cfg.write_text("# Enable Pi 5 USB-C gadget/peripheral mode for FIDOnt\n")
            script = """
set -eu
pending=$1
BOOT_CFG=$pending/config.txt
GADGET_CAPABLE=true
phase() { test "$(grep -c ^dtoverlay "$BOOT_CFG")" = 0; echo "$1" > "$pending/phase"; }
sync() { :; }
""" + overlay + "unset NEEDS_REBOOT\n" + resume + "  fi\n" + overlay + 'test "$NEEDS_REBOOT" = true'
            subprocess.run(["bash", "-c", script.replace("/proc/sys/kernel/random/boot_id", "/dev/null"), "test", tmp], check=True)
            self.assertEqual(cfg.read_text().count("dtoverlay="), 1)

    def test_recovery_requires_controller_without_toolchain(self):
        from unittest.mock import patch
        text = (Path(__file__).resolve().parents[1] / "pi-runner/scripts/deploy.sh").read_text()
        gate = text[text.index("profile = st.get"):text.index('if profile in ("composite", "hid")')]
        with patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "verify-mode")) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                exec(gate, dict(Path=Path, expected_tc="", st=dict(usb_mode="gadget", usb_profile="composite")))
            self.assertEqual(run.call_args.args[0][-3:], ["verify-mode", "gadget", "composite"])

    def test_restore_fails_closed(self):
        text = (Path(__file__).resolve().parent / "qualify-touchly2.sh").read_text()
        runtime = text[text.index("check_runtime(){"):text.index("check_runtime before")]
        restore = text[text.index("restore(){"):text.index("trap restore EXIT")]
        with tempfile.TemporaryDirectory() as tmp:
            state = dict(version="1", build={}, up_mode="interactive", gpio_button="17",
                         usb_mode="gadget", usb_profile="composite", usb_udc="usb",
                         waiting_for_up=False, hid_connected=True, ccid_connected=True)
            script = """
state=$1
run=$1
echo "$state" > "$run/active-test"
unit=demo
started=true
sleep(){ :; }
systemctl(){ [[ "$*" != *demo* ]]; }
sudo(){ [[ "$*" != "$fail" ]]; }
curl(){ cat "$state/status"; }
""" + runtime + restore + """
fail=$2
cp "$state/original" "$state/status"
check_runtime before || exit 2
cp "$state/after" "$state/status"
restore
"""
            (Path(tmp)/"original").write_text(json.dumps(state))
            for failure, change in [("", {}), ("systemctl stop demo", {}), ("", {"build":{"id":"B"}}),
                                    ("", {"hid_connected":False}), ("", {"up_mode":"auto"})]:
                (Path(tmp)/"after").write_text(json.dumps(state | change))
                proc = subprocess.run(["bash", "-c", script, "test", tmp, failure], capture_output=True)
                self.assertEqual(proc.returncode, int(bool(change or failure)), proc.stderr)
                self.assertEqual((Path(tmp) / "active-test").exists(), bool(change or failure))

    def test_pi4_overlay_does_not_satisfy_pi5(self):
        text = (Path(__file__).resolve().parents[1] / "pi-runner/install-pi5.sh").read_text()
        overlay = text[text.index('if [[ "$GADGET_CAPABLE" == "true" && -f "$BOOT_CFG"'):text.index("# Ensure usbip userland")]
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.txt"
            cfg.write_text("[pi4]\ndtoverlay=dwc2,dr_mode=peripheral\n")
            script = """
set -eu
pending=$1
BOOT_CFG=$pending/config.txt
GADGET_CAPABLE=true
phase() { echo "$1" >> "$pending/journal"; }
sync() { :; }
""" + overlay + overlay
            subprocess.run(["bash", "-c", script.replace("/proc/sys/kernel/random/boot_id", "/dev/null"), "test", tmp], check=True)
            self.assertEqual(cfg.read_text().count("[all]"), 1)
            self.assertEqual((Path(tmp) / "journal").read_text().splitlines(), ["reboot-"])

    def test_interrupted_upgrade_checks_previous_identity_first(self):
        text = (Path(__file__).resolve().parents[1] / "pi-runner/install-pi5.sh").read_text()
        recovery = text[text.index("    installed=/usr/local/bin/fidont-pi"):text.index("    exit 0", text.index("    installed=/usr/local/bin/fidont-pi"))]
        with tempfile.TemporaryDirectory() as tmp:
            previous = Path(tmp) / "previous"
            record = {"version": "A", "build": {"fidont_commit": "old", "opensk_commit": "dep"}}
            previous.write_text("#!/bin/sh\necho '" + json.dumps(record) + "'\n")
            previous.chmod(0o700)
            (Path(tmp) / "identity").write_text(json.dumps(record))
            (Path(tmp) / "api").mkdir()
            status = Path(tmp) / "api/status"
            status.write_text(json.dumps(record))
            script = """
set -eu
pending=$1
runner=$1/new
helper=$1/helper
resolve_http_base() { echo "file://$pending"; }
verify_service_health() { test "$1-$3-$4" = A-old-dep; echo checked; }
finish_install() { echo done; }
deploy_candidate() { echo upgraded; }
install_virtualhere() { :; }
""" + recovery.replace("/usr/local/bin/fidont-pi", str(previous))
            command = ["bash", "-c", script, "test", tmp]
            self.assertEqual(subprocess.check_output(command, text=True).split(), ["checked", "done", "upgraded"])
            status.write_text(json.dumps(dict(record, version="B")))
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)

    def test_every_replacement_recovers_twice(self):
        from unittest.mock import patch
        state.apply(self.root, self.backup, True)
        unit = self.root / state.VH
        unit.write_text("[Unit]\nAfter=network.target fidont-usb-gadget.service\n[Service]\nExecStart=/custom\n")
        backup = self.root / "interrupt"
        plan = state.snapshot(self.root, backup, "old", "new")
        self.stage(plan, backup, b"new")
        state.stage_units(backup, plan)
        candidate = backup / "candidate.bin"
        candidate.write_bytes(b"migrated")
        plan["migration"] = state.digest(candidate)
        (backup / "plan.json").write_text(json.dumps(plan))
        original = {name: (self.root / name).read_bytes() for name in state.FILES}
        replace = state.replace
        for rollback in (False, True):
            for target in (state.STORE, state.VH, *plan["executables"]):
                with self.subTest(rollback=rollback, target=target):
                    if rollback:
                        state.apply(self.root, backup, False)

                    def interrupt(src, dst, mode, expected):
                        replace(src, dst, mode, expected)
                        if dst == self.root / target:
                            raise InterruptedError(target)

                    with patch.object(state, "replace", interrupt), self.assertRaises(InterruptedError):
                        state.apply(self.root, backup, rollback)
                    for _ in range(2):
                        state.apply(self.root, backup, True)
                        for name, data in original.items():
                            self.assertEqual((self.root / name).read_bytes(), data)

    def test_previous_journal_leaves_untracked_units_alone(self):
        journal = self.backup / "plan.json"
        plan = json.loads(journal.read_text())
        plan["format"] = 3
        for unit in state.UNITS:
            del plan["files"][unit]
            (self.root / unit).write_bytes(b"custom unit")
        journal.write_text(json.dumps(plan))
        state.apply(self.root, self.backup, True)
        for unit in state.UNITS:
            self.assertEqual((self.root / unit).read_bytes(), b"custom unit")
        self.assertEqual(self.store.read_bytes(), state.STORE.encode())
        self.assertEqual(self.binary.read_bytes(), b"usr/local/bin/fidont-pi")

    def test_preflight_checks_every_staged_file_before_installing(self):
        state.apply(self.root, self.backup, True)
        for path in [self.backup / "candidate.bin", *(self.backup / "executables" / n for n in state.BIN)]:
            with self.subTest(path=path):
                data = path.read_bytes()
                path.write_bytes(b"truncated")
                with self.assertRaisesRegex(ValueError, "damaged staged"):
                    state.apply(self.root, self.backup, False)
                for name in state.FILES:
                    self.assertEqual((self.root / name).read_bytes(), name.encode())
                path.write_bytes(data)

    def test_interrupted_upgrade(self):
        for _ in range(2):
            state.apply(self.root, self.backup, True)
            for name in state.FILES:
                self.assertEqual((self.root / name).read_bytes(), name.encode())

    def test_vm_credential_defaults(self):
        root = Path(__file__).resolve().parents[1]
        setting = "FIDONT_CREDENTIAL_MANAGEMENT="
        for script, expected in (("vm-builder/build-vm-image.sh", "full"),
                                 ("pi-runner/install-pi5.sh", "off")):
            lines = (root / script).read_text().splitlines()
            self.assertEqual([s for s in lines if s.startswith(setting)], [setting + expected])
        config = self.root / "etc/default/fidont-pi"
        for previous in ("", setting + "off", setting + "read-only\n " + setting + "off"):
            config.write_text("FIDONT_UP_MODE=interactive\n" + previous)
            for _ in range(2):
                state.guest_credential_defaults(self.root)
                self.assertEqual(config.read_text(), "FIDONT_UP_MODE=interactive\n" + setting + "full\n")
        config.unlink()
        config.symlink_to(self.store)
        with self.assertRaisesRegex(ValueError, "guest configuration"):
            state.guest_credential_defaults(self.root)

    def test_unit_migration(self):
        unit = self.root / state.VH
        old = "[Unit]\nAfter=network-online.target fidont-usb-gadget.service\n[Service]\nExecStart=/custom\n"
        unit.write_text(old)
        backup = self.root / "units"
        plan = state.snapshot(self.root, backup, "old", "new")
        self.stage(plan, backup, b"new")
        state.stage_units(backup, plan)
        (backup / "plan.json").write_text(json.dumps(plan))
        state.apply(self.root, backup, False)
        self.assertEqual(unit.read_text(), old.replace(" fidont-usb-gadget.service", ""))
        state.apply(self.root, backup, True)
        self.assertEqual(unit.read_text(), old)
        state.guest_units(self.root)
        self.assertNotIn("fidont-usb-gadget.service", unit.read_text())

    def test_repeated_and_continued_ordering(self):
        unit = self.root / state.VH
        unit.write_text("[Unit]\n After = local-fs.target \\\n"
                        "# comment\n fidont-usb-gadget.service network.target\n"
                        "After= fidont-usb-gadget.service fidont-usb-gadget.service\n"
                        "After=other.service\n[Service]\nExecStart=/custom\n")
        state.guest_units(self.root)
        self.assertEqual(unit.read_text(), "[Unit]\n# comment\nAfter=local-fs.target network.target\n"
                         "After=other.service\n[Service]\nExecStart=/custom\n")
        self.assertEqual(state.updated_unit(unit), unit.read_bytes())

    def test_guest_cycle_diagnostics(self):
        from unittest.mock import patch
        with patch.object(state.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stderr = "Found ordering cycle on fidont-usb-gadget.service"
            with self.assertRaisesRegex(ValueError, "ordering cycle"):
                state.verify_guest_units(self.root)
            self.assertIn("--root=" + str(self.root), run.call_args.args[0])

    def test_custom_state_paths_refused_before_snapshot(self):
        cfg = self.root / "etc/default/fidont-pi"
        for arg in ("--store /srv/other", "--scp-keys /mnt/other"):
            cfg.write_text(f'FIDONT_EXTRA_ARGS="{arg}"')
            with self.assertRaisesRegex(ValueError, "custom"):
                state.snapshot(self.root, self.root / "unused", "previous", "new")
            self.assertFalse((self.root / "unused").exists())
        state.check_paths("--store /var/lib/fidont/store.bin --scp-keys /var/lib/fidont/scp_keys.bin")

    def test_missing_config(self):
        config = self.root / "etc/default/fidont-pi"
        config.unlink()
        backup = self.root / "second"
        plan = state.snapshot(self.root, backup, "old", "new")
        self.stage(plan, backup, b"replacement")
        (backup / "plan.json").write_text(json.dumps(plan))
        state.apply(self.root, backup, False)
        self.binary.write_bytes(b"replacement")
        state.apply(self.root, backup, True)
        self.assertFalse(config.exists())
        self.assertEqual(self.binary.read_bytes(), b"new")

    def test_upgrade_never_recreates_missing_identity(self):
        for name in (state.STORE, state.SCP):
            path = self.root / name
            original = path.read_bytes()
            path.unlink()
            with self.assertRaisesRegex(ValueError, "restore"):
                state.prepare(self.root, self.root / "missing", "old", "new", None, None, None)
            self.assertFalse(path.exists())
            self.assertFalse((self.root / "missing").exists())
            path.write_bytes(original)

    def test_first_boot(self):
        scp = self.root / state.SCP
        self.store.unlink()
        scp.unlink()
        backup = self.root / "fresh"
        plan = state.snapshot(self.root, backup, "old", "new")
        self.stage(plan, backup, b"upgrade")
        for key, name in (("migration", "candidate.bin"), ("initial_scp", "candidate.scp")):
            (backup / name).write_bytes(name.encode())
            plan[key] = state.digest(backup / name)
        (backup / "plan.json").write_text(json.dumps(plan))
        state.apply(self.root, backup, False)
        self.assertEqual(scp.read_bytes(), b"candidate.scp")
        for name in ("candidate.scp", "candidate.bin"):
            staged = backup / name
            for damage in (None, b"corrupt"):
                if damage is None:
                    staged.unlink()
                else:
                    staged.write_bytes(damage)
                with self.assertRaisesRegex(ValueError, "Cannot remove"):
                    state.apply(self.root, backup, True)
                self.assertEqual(scp.read_bytes(), b"candidate.scp")
                self.assertEqual(self.store.read_bytes(), b"candidate.bin")
                staged.write_bytes(name.encode())
        scp.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            state.apply(self.root, backup, True)
        self.assertEqual(scp.read_bytes(), b"changed")
        scp.write_bytes(b"candidate.scp")
        state.apply(self.root, backup, True)
        self.assertFalse(scp.exists() or self.store.exists())
        self.assertTrue((backup / "candidate.scp").exists())

    def test_later_binary_survives(self):
        self.binary.write_bytes(b"later")
        with self.assertRaisesRegex(ValueError, "changed independently"):
            state.apply(self.root, self.backup, True)
        self.assertEqual(self.binary.read_bytes(), b"later")
        self.assertEqual(self.store.read_bytes(), b"migrated")

    def test_new_state_survives(self):
        self.store.write_bytes(b"new state")
        with self.assertRaises(ValueError):
            state.apply(self.root, self.backup, True)
        self.assertEqual(self.store.read_bytes(), b"new state")
        self.assertEqual(self.binary.read_bytes(), b"new")

    def test_corrupt_snapshot(self):
        (self.backup / state.STORE).write_bytes(b"bad")
        with self.assertRaises(ValueError):
            state.apply(self.root, self.backup, True)
        self.assertEqual(self.store.read_bytes(), b"migrated")


if __name__ == "__main__":
    unittest.main()
