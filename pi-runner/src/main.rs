//! Standalone FIDOn't (OpenSK CTAP 2.3) authenticator daemon with Composite USB CTAPHID + CCID (`SCP11b` + Experimental `EXP-GP-KEM`).

#[cfg(test)]
extern crate alloc;
use fidont_pi::attestation::{PackedAttestationConfig, generate_packed_attestation};
use fidont_pi::ccid::fido_applet::CtapSmartCardDispatcher;
use fidont_pi::ccid::usb_ffs::spawn_ccid_ffs_worker;
use fidont_pi::control::{
    CcidSecurityPolicy, ControlState, CredentialRequestError, PresenceOwner, UpDecision, UpMode,
    build_info_json,
};
use fidont_pi::env::PiEnv;
use fidont_pi::gpio::{self, GpioConfig};
use fidont_pi::hid::{LinuxHidGadget, SharedHid};
use fidont_pi::scp::certs::{ScpKeySeeds, ScpProvisionedMaterial};
use opensk::api::connection::{HidConnection, RecvStatus, UsbEndpoint};
use opensk::api::persist::Persist;
use opensk::env::Env;
use opensk::{Ctap, Transport};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// Only installation and VM packaging issue this single-use authorization.
// Create the image first so a crash before seed creation can be resumed.
fn initialize_state(store: &std::path::Path, seeds: &std::path::Path) -> std::io::Result<()> {
    use std::fs;
    let marker = store.with_extension("initialize");
    if !marker.try_exists()? {
        return Ok(());
    }
    if !marker.symlink_metadata()?.is_file() || seeds != store.with_file_name("scp_keys.bin") {
        return Err(std::io::Error::other("Unexpected initialization paths"));
    }
    let _lock = fidont_pi::lock_store(store)?;
    match fs::read_to_string(&marker)?.trim() {
        "fresh" if !seeds.try_exists()? && !store.try_exists()? => {
            fidont_pi::publish_private(store, true, |out| {
                use std::io::Write;
                out.write_all(&vec![0xff; 64 * 4096])
                    .map_err(|e| e.to_string())
            })
            .map_err(std::io::Error::other)?;
        }
        "fresh" | "seeded" if store.symlink_metadata()?.is_file() => {}
        _ => {
            return Err(std::io::Error::other(
                "Invalid first boot state, restore original files",
            ));
        }
    }
    fidont_pi::env::validate_first_boot(store)?;
    match seeds.symlink_metadata() {
        Ok(_) => { ScpKeySeeds::load_existing(seeds)?; }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ScpKeySeeds::load_or_create(Some(seeds))?;
        }
        Err(e) => return Err(e),
    }
    fs::remove_file(marker)?;
    fs::File::open(store.parent().unwrap())?.sync_all()
}

struct Args {
    hid_device: PathBuf,
    ccid_ffs_dir: Option<PathBuf>,
    store_path: PathBuf,
    scp_keys_path: Option<PathBuf>,
    ccid_security: CcidSecurityPolicy,
    ccid_allow_admin: bool,
    up_mode: UpMode,
    auto_delay_ms: u64,
    http_addr: Option<String>,
    gpio_chip: Option<String>,
    gpio_pin: Option<u32>,
    led_pin: Option<u32>,
    gpio_active_low: bool,
    gadget_script: PathBuf,
    touchly_dir: Option<PathBuf>,
    debug_ctap: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            hid_device: PathBuf::from("/dev/hidg0"),
            ccid_ffs_dir: Some(PathBuf::from("/dev/ffs-ccid")),
            store_path: PathBuf::from("/var/lib/fidont/store.bin"),
            scp_keys_path: None,
            ccid_security: CcidSecurityPolicy::Optional,
            ccid_allow_admin: false,
            up_mode: UpMode::Interactive,
            auto_delay_ms: 50,
            http_addr: Some("0.0.0.0:8080".to_string()),
            gpio_chip: None,
            gpio_pin: Some(17), // Raspberry Pi 5 physical header pin 11 (BCM GPIO 17)
            led_pin: None,
            gpio_active_low: true,
            gadget_script: PathBuf::from("/usr/local/bin/fidont-usb-gadget.sh"),
            touchly_dir: None,
            debug_ctap: false,
        }
    }
}

fn parse_args() -> Args {
    let mut args = Args::default();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "--build-info" | "--version" | "-V" => {
                println!("{}", build_info_json());
                std::process::exit(0);
            }
            "--hid-device" => args.hid_device = PathBuf::from(next_val(&mut it, "--hid-device")),
            "--ccid-ffs-dir" => {
                let v = next_val(&mut it, "--ccid-ffs-dir");
                args.ccid_ffs_dir = if v == "none" || v.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(v))
                };
            }
            "--store" => args.store_path = PathBuf::from(next_val(&mut it, "--store")),
            "--scp-keys" => {
                args.scp_keys_path = Some(PathBuf::from(next_val(&mut it, "--scp-keys")))
            }
            "--ccid-security" => {
                let v = next_val(&mut it, "--ccid-security");
                args.ccid_security = CcidSecurityPolicy::parse(&v).unwrap_or_else(|| {
                    eprintln!(
                        "Invalid --ccid-security '{v}'. Expected 'optional', 'require-scp', 'require-scp11b', or 'require-exp-pqc'."
                    );
                    std::process::exit(2);
                });
            }
            "--ccid-allow-admin" => args.ccid_allow_admin = true,
            "--up-mode" => {
                let v = next_val(&mut it, "--up-mode");
                args.up_mode = UpMode::parse(&v).unwrap_or_else(|| {
                    eprintln!("Invalid --up-mode '{v}'. Expected 'interactive' or 'auto'.");
                    std::process::exit(2);
                });
            }
            "--auto-delay-ms" => {
                args.auto_delay_ms = next_val(&mut it, "--auto-delay-ms").parse().unwrap_or(0);
            }
            "--http-addr" => {
                let v = next_val(&mut it, "--http-addr");
                args.http_addr = if v == "none" || v.is_empty() {
                    None
                } else {
                    Some(v)
                };
            }
            "--gpio-chip" => args.gpio_chip = Some(next_val(&mut it, "--gpio-chip")),
            "--gpio-pin" => {
                let v = next_val(&mut it, "--gpio-pin");
                args.gpio_pin = if v == "none" {
                    None
                } else {
                    Some(v.parse().expect("invalid --gpio-pin"))
                };
            }
            "--led-pin" => {
                let v = next_val(&mut it, "--led-pin");
                args.led_pin = if v == "none" {
                    None
                } else {
                    Some(v.parse().expect("invalid --led-pin"))
                };
            }
            "--gpio-active-high" => args.gpio_active_low = false,
            "--gadget-script" => {
                args.gadget_script = PathBuf::from(next_val(&mut it, "--gadget-script"))
            }
            "--touchly-dir" => {
                let v = next_val(&mut it, "--touchly-dir");
                args.touchly_dir = if v == "none" || v.is_empty() {
                    Some(PathBuf::from("/nonexistent-touchly"))
                } else {
                    Some(PathBuf::from(v))
                };
            }
            "--debug" => args.debug_ctap = true,
            other => {
                eprintln!("Unknown argument: {other}");
                print_usage();
                std::process::exit(2);
            }
        }
    }
    args
}

fn next_val(it: &mut impl Iterator<Item = String>, flag: &str) -> String {
    it.next().unwrap_or_else(|| {
        eprintln!("Missing value for {flag}");
        std::process::exit(2);
    })
}

fn print_usage() {
    println!(
        "FIDOn't (OpenSK CTAP 2.3) standalone authenticator with USB CTAPHID + CCID (SCP11b + EXP-GP-KEM)\n\
         \n\
         USAGE:\n\
           fidont-pi [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --hid-device <PATH>       HID gadget device (default: /dev/hidg0)\n\
           --ccid-ffs-dir <DIR|none> FunctionFS CCID mount directory (default: /dev/ffs-ccid; 'none' to disable)\n\
           --ccid-security <POLICY>  'optional', 'require-scp', 'require-scp11b', or 'require-exp-pqc' (default: optional)\n\
           --ccid-allow-admin        Permit administrative CTAP commands (Reset, CredMgmt, setPIN, 0x40) over CCID\n\
           --store <PATH>            Persistent flash store file (default: /var/lib/fidont/store.bin)\n\
           --scp-keys <PATH>         Persistent SCP11b/EXP-GP-KEM key seed file (default: <store_dir>/scp_keys.bin)\n\
           --up-mode <MODE>          'interactive' (Web UI + GPIO button) or 'auto' (default: interactive)\n\
           --auto-delay-ms <MS>      Delay before auto-approving UP in auto mode (default: 50)\n\
           --http-addr <ADDR|none>   Control Web UI / HTTP API bind address (default: 0.0.0.0:8080)\n\
           --gpio-pin <BCM|none>     Pi 5 BCM GPIO pin for touch button (default: 17 / Pin 11; 'none' to disable)\n\
           --gpio-chip <PATH>        Override GPIO chip path (default: auto-detect pinctrl-rp1)\n\
           --led-pin <BCM|none>      Optional BCM GPIO pin for status/wink LED (default: none)\n\
           --gpio-active-high        Treat GPIO button as active-high (default: active-low to GND with pull-up)\n\
           --gadget-script <PATH>    Path to fidont-usb-gadget.sh (default: /usr/local/bin/fidont-usb-gadget.sh)\n\
           --touchly-dir <DIR|none>  Path to Touchly physical authenticator scripts (default: auto-detect ~/touchly)\n\
           --debug                   Enable verbose OpenSK CTAP debug logging at startup\n\
           --build-info, --version   Print compiled build identity JSON (version, commits, toolchain, target) and exit"
    );
}

fn ctap2_cmd_name(cmd: u8) -> &'static str {
    match cmd {
        0x01 => "MakeCredential",
        0x02 => "GetAssertion",
        0x04 => "GetInfo",
        0x06 => "ClientPIN",
        0x07 => "Reset",
        0x08 => "GetNextAssertion",
        0x09 => "BioEnrollment",
        0x0A => "CredentialManagement",
        0x0B => "Selection",
        0x0C => "LargeBlobs",
        0x0D => "AuthenticatorConfig",
        0x40 => "VendorConfigure(0x40)",
        0x41 => "CredMgmtPreview",
        _ => "CTAP2_CBOR",
    }
}

fn describe_ctaphid_init_frame(pkt: &[u8; 64]) -> Option<String> {
    if pkt[4] & 0x80 == 0 {
        return None;
    }
    let cid = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    let bcnt = ((pkt[5] as usize) << 8) | (pkt[6] as usize);
    match pkt[4] {
        0x86 => Some(format!("CTAPHID_INIT (cid={cid:08x})")),
        0x81 => Some(format!("CTAPHID_PING (cid={cid:08x}, {bcnt}B)")),
        0x83 => Some(format!("CTAPHID_MSG/U2F (cid={cid:08x}, {bcnt}B)")),
        0x84 => Some(format!("CTAPHID_LOCK (cid={cid:08x})")),
        0x88 => Some(format!("CTAPHID_WINK (cid={cid:08x})")),
        0x91 => Some(format!("CTAPHID_CANCEL (cid={cid:08x})")),
        0x90 => {
            let ctap_cmd = if bcnt > 0 { pkt[7] } else { 0 };
            Some(format!(
                "CTAP2 {} (0x{ctap_cmd:02x}, cid={cid:08x}, req={bcnt}B)",
                ctap2_cmd_name(ctap_cmd)
            ))
        }
        other => Some(format!("CTAPHID 0x{other:02x} (cid={cid:08x}, {bcnt}B)")),
    }
}

/// Publish the dashboard request only after the complete store image is committed.
fn persist_pending_algorithms(
    ctap: &mut Ctap<PiEnv>,
    control: &ControlState,
) -> Result<(), String> {
    let Some((revision, cred, ps)) =
        control.take_algorithms(ctap.env().read_persisted_algorithms())
    else {
        return Ok(());
    };
    let res = ctap
        .env()
        .update_algorithms(Some(&cred), Some(&ps))
        .map_err(|e| format!("Failed to persist algorithm configuration: {e:?}"))
        .and_then(|_| {
            if ctap.env().read_persisted_algorithms() == (cred, ps) {
                Ok(())
            } else {
                Err("Algorithm configuration readback mismatch".into())
            }
        });

    match &res {
        Ok(()) => control.publish_authenticator(ctap, None),
        Err(err) => control.push_log(format!("[algorithms] {err}")),
    }
    control.finish_algorithms(revision, res.is_ok());
    control.push_log(format!("[algorithms] revision {revision}: {res:?}"));
    res
}

/// Single authoritative provisioning & persistence path for non-PQ packed attestation.
/// Only promotes `cfg` to `applied_packed_attestation` (used by `/api/metadata` and `/api/attestation`)
/// after the key, certificate and authoritative profile commit together.
fn apply_pending_packed_attestation(
    ctap: &mut Ctap<PiEnv>,
    control: &ControlState,
    store_path: &std::path::Path,
) -> Result<(), String> {
    let Some((revision, cfg)) = control.take_attestation() else {
        return Ok(());
    };

    let result = (|| -> Result<_, String> {
        let aaguid = ctap
            .env()
            .persist()
            .aaguid()
            .map_err(|err| format!("Failed to read AAGUID from store: {err:?}"))?;
        let generated = generate_packed_attestation(cfg, &aaguid)
            .map_err(|err| format!("Failed to generate packed attestation: {err}"))?;
        ctap.env()
            .install_packed(&generated)
            .map_err(|err| format!("Failed to persist packed attestation: {err:?}"))?;
        if let Err(err) = cfg.save(store_path) {
            control.push_log(format!(
                "[attestation] Committed to store, compatibility export failed: {err}"
            ));
        }
        Ok(generated)
    })();

    let outcome = match result {
        Ok(generated) => {
            control.publish_authenticator(ctap, Some(cfg));
            control.push_log(format!(
                "[attestation] Applied non-PQ packed attestation: batch={} / root+leaf={} (leaf={}B, root={}B)",
                cfg.batch_key.label(),
                cfg.cert_sig.label(),
                generated.leaf_cert_der.len(),
                generated.root_cert_der.len(),
            ));
            Ok(())
        }
        Err(err) => {
            control.push_log(format!("[attestation] {err}"));
            Err(err)
        }
    };
    control.finish_attestation(revision, outcome.is_ok());
    outcome
}

// Linux can report POLLHUP on the old HID fd after configfs has already
// rebound the controller. Several successive fds may hang up during
// enumeration. Stop coalescing on the first host packet or at the deadline.
#[derive(Default)]
struct HidRebind {
    pending_until: Option<Instant>,
}

impl HidRebind {
    fn reset_completed(&mut self, now: Instant) {
        self.pending_until = Some(now + Duration::from_secs(2));
    }

    fn received(&mut self) {
        self.pending_until = None;
    }

    fn already_reset(&self, now: Instant) -> bool {
        self.pending_until.is_some_and(|deadline| now < deadline)
    }
}

#[test]
fn delayed_hid_hangup_belongs_to_only_one_reset() {
    let mut rebind = HidRebind::default();
    let now = Instant::now();
    let delayed = now + Duration::from_millis(202);
    assert!(!rebind.already_reset(now));
    rebind.reset_completed(now);
    assert!(rebind.already_reset(delayed));
    assert!(rebind.already_reset(now + Duration::from_millis(404)));
    assert!(rebind.already_reset(now + Duration::from_millis(606)));
    rebind.reset_completed(now);
    rebind.received();
    assert!(!rebind.already_reset(delayed));
    rebind.reset_completed(now);
    assert!(!rebind.already_reset(now + Duration::from_secs(3)));
}
/// Dashboard credential management. Wait briefly for CTAP, then fail rather
/// than queue: a request waiting for touch can hold the lock for 30 s, and the
/// HTTP server is single-threaded.
fn install_credential_management(
    ctap_shared: &Arc<Mutex<Ctap<PiEnv>>>,
    control: &Arc<ControlState>,
) {
    // Weak handles: CTAP's environment already owns the control state.
    let ctap_weak = Arc::downgrade(ctap_shared);
    let ctrl = Arc::downgrade(control);
    control.set_manage_credential_fn(move |id, action, revision| {
        let ctap_shared = ctap_weak
            .upgrade()
            .ok_or(CredentialRequestError::Unavailable)?;
        let deadline = Instant::now() + Duration::from_millis(750);
        let mut ctap = loop {
            match ctap_shared.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    return Err(CredentialRequestError::Busy);
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(CredentialRequestError::Unavailable);
                }
            }
        };
        if ctap.env().credential_revision() != revision {
            return Err(CredentialRequestError::Refused(
                fidont_pi::credentials::CredentialError::Stale,
            ));
        }
        if ctap.has_channel_lock() {
            return Err(CredentialRequestError::Busy);
        }
        // Plan, commit and retire cursors under one CTAP guard. A refused,
        // failed or idempotent request must leave the host session untouched.
        let changed = ctap
            .env()
            .manage_credential(id, action)
            .map_err(CredentialRequestError::Refused)?;
        if !changed {
            return Ok(false);
        }
        ctap.state().invalidate_credential_cursors();
        if let Some(ctrl) = ctrl.upgrade() {
            ctrl.publish_authenticator(&mut ctap, None);
        }
        Ok(changed)
    });
}

// A deferred installation is complete only after a different boot, a
// published GetInfo and a working controller with the selected endpoints.
fn finish_deferred_install(control: &ControlState) -> std::io::Result<bool> {
    use std::{fs, path::Path};
    let pending = Path::new("/var/lib/fidont/.install-pending");
    let phase = fs::read_to_string(pending.join("phase"))?;
    let Some(previous) = phase.trim().strip_prefix("reboot-") else {
        return Ok(true);
    };
    if fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim() == previous {
        return Ok(true);
    }
    let mode = fs::read_to_string("/run/fidont-usb-mode")?;
    let profile = fs::read_to_string("/run/fidont-usb-profile")?;
    if !matches!(mode.trim(), "gadget" | "usbip" | "virtualhere")
        || (profile.trim() != "ccid" && !control.hid_connected.load(Ordering::Relaxed))
        || (profile.trim() != "hid" && !control.ccid_connected.load(Ordering::Relaxed))
        || control.committed_state().get_info.is_none()
        || !std::process::Command::new("/usr/local/bin/fidont-usb-gadget.sh")
            .args(["verify-mode", mode.trim(), profile.trim()])
            .status()?
            .success()
    {
        return Ok(false);
    }
    if fs::read_to_string(pending.join("phase"))? != phase {
        return Ok(true);
    }
    fs::remove_file(pending.join("phase"))?;
    fs::remove_dir(pending)?;
    control.push_log("First boot verified".to_string());
    Ok(true)
}

fn cold_boot_failed(control: &ControlState, err: std::io::Error) -> ! {
    // Stop both transports before releasing the CTAP guard. systemd retries
    // startup with strict existing-state checks instead of serving old RAM.
    let reason = format!("Cold boot failed, suspending authenticator: {err}");
    eprintln!("{reason}");
    control.push_log(reason);
    std::process::exit(1)
}

// hidraw can queue 63 unread reports. Only the disposable simulated
// authenticator paces long replies, leaving room for a 90 ms reader stall.
// Sleeping between sends avoids catch-up bursts when the VM is descheduled.
fn pace_hid(fixture: bool, reports: usize, index: usize) -> bool {
    fixture && reports > 63 && index > 0
}

fn main() {
    let mut args = parse_args();
    let control = Arc::new(ControlState::new(
        args.up_mode,
        args.auto_delay_ms,
        args.debug_ctap,
        args.gadget_script.clone(),
    ).with_credential_access(fidont_pi::credentials::Access::configured()));
    fidont_pi::negative::external_startup(&mut args.store_path,&mut args.scp_keys_path,&control.negative);
    if let Some(ref td) = args.touchly_dir {
        control.set_touchly_dir(Some(td.clone()));
    }
    control.set_ccid_policy(args.ccid_security);
    control
        .ccid_allow_admin
        .store(args.ccid_allow_admin, Ordering::Relaxed);

    // Load or provision persistent SCP11b (P-256) & Experimental EXP-GP-KEM (ML-KEM-768/1024 + Hybrid) keys + X.509v3 certs
    let scp_keys_path = args.scp_keys_path.clone().unwrap_or_else(|| {
        args.store_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("/var/lib/fidont"))
            .join("scp_keys.bin")
    });
    let scp_seeds = initialize_state(&args.store_path, &scp_keys_path)
        .and_then(|_| ScpKeySeeds::load_existing(&scp_keys_path)).unwrap_or_else(|e| {
        eprintln!(
            "Cannot open persistent SCP identity at {}: {e}. Check the mount and restore the original state before restarting.",
            scp_keys_path.display()
        );
        std::process::exit(1)
    });
    let scp_material = Arc::new(ScpProvisionedMaterial::from_seeds(&scp_seeds));
    control.set_scp_trust_anchors_json(scp_material.trust_anchors_json());

    let _gpio_handles = gpio::spawn_gpio_threads(
        GpioConfig {
            chip: args.gpio_chip.clone(),
            button_pin: args.gpio_pin,
            led_pin: args.led_pin,
            active_low: args.gpio_active_low,
        },
        control.clone(),
    );

    let gadget = LinuxHidGadget::open(&args.hid_device).expect("failed to initialize HID transport");
    let hid = SharedHid::new(gadget);

    let store_path = args.store_path.clone();
    let hid_for_build = hid.clone();
    let ctrl_for_build = control.clone();
    let build_ctap = move |previous: Option<&PiEnv>| -> std::io::Result<Ctap<PiEnv>> {
        let env = if let Some(previous) = previous {
            previous.reopen()?
        } else {
            PiEnv::open_existing(
                store_path.clone(),
                hid_for_build.clone(),
                ctrl_for_build.clone(),
            )?
        };
        ctrl_for_build.clear_legacy_decisions();
        let mut ctap = Ctap::new(env);
        let applied = PackedAttestationConfig::load_or_default(&store_path);
        ctrl_for_build.publish_authenticator(&mut ctap, Some(applied));
        Ok(ctap)
    };

    let initial = build_ctap(None).unwrap_or_else(|err| {
        eprintln!(
            "Cannot open authenticator store {}: {err}. Check the mount and restore the original state before restarting.",
            args.store_path.display()
        );
        std::process::exit(1)
    });
    let ctap_shared = Arc::new(Mutex::new(initial));

    // Immediate non-blocking persistence hook for POST /api/algorithms: if CTAP is idle,
    // writes to flash synchronously and propagates any storage error to the HTTP caller.
    // If CTAP is busy (e.g. waiting for touch), leaves the pending revision for the main loop.
    {
        let ctap_for_persist = ctap_shared.clone();
        let ctrl_for_persist = control.clone();
        control.set_persist_algorithms_fn(move || {
            if let Ok(mut ctap) = ctap_for_persist.try_lock() {
                persist_pending_algorithms(&mut ctap, &ctrl_for_persist)
            } else {
                Ok(())
            }
        });
    }

    // Immediate non-blocking provisioning hook for POST /api/attestation: applies and persists
    // synchronously when CTAP is idle so errors propagate to HTTP 500 and applied metadata stays
    // consistent; if CTAP is busy, leaves pending for the main loop while metadata keeps the
    // currently applied configuration.
    {
        let ctap_for_att = ctap_shared.clone();
        let ctrl_for_att = control.clone();
        let store_path_for_att = args.store_path.clone();
        control.set_apply_packed_attestation_fn(move || {
            if let Ok(mut ctap) = ctap_for_att.try_lock() {
                apply_pending_packed_attestation(&mut ctap, &ctrl_for_att, &store_path_for_att)
            } else {
                Ok(())
            }
        });
    }

    control.bind_attestation(&ctap_shared);
    install_credential_management(&ctap_shared, &control);

    let fixture_hid = std::env::var("FIDONT_FIXTURE").as_deref() == Ok("1")
        && args.store_path == std::path::Path::new("/run/fidont-test/store.bin");
    let _http_handle = if let Some(addr) = args.http_addr.clone() {
        match fidont_pi::control::spawn_http_server(addr, control.clone(), fixture_hid) {
            Ok(h) => Some(h),
            Err(e) => {
                control.push_log(format!("[http] Warning: failed to start HTTP server: {e}"));
                None
            }
        }
    } else {
        None
    };

    // Spawn USB FunctionFS CCID smart-card worker (SCP11b + EXP-GP-KEM + FIDO2 AID A0000006472F0001)
    let _ccid_handle = args.ccid_ffs_dir.clone().map(|ffs_dir| {
        let dispatcher = CtapSmartCardDispatcher::new(
            ctap_shared.clone(),
            control.clone(),
            scp_material.clone(),
        );
        spawn_ccid_ffs_worker(
            ffs_dir,
            args.gadget_script.clone(),
            control.clone(),
            dispatcher,
        )
    });

    if args.store_path == std::path::Path::new("/var/lib/fidont/store.bin")
        && std::path::Path::new("/var/lib/fidont/.install-pending/phase").is_file()
        && _http_handle.is_some()
    {
        let monitor = control.clone();
        thread::spawn(move || {
            for _ in 0..60 {
                if matches!(finish_deferred_install(&monitor), Ok(true)) {
                    return;
                }
                thread::sleep(Duration::from_secs(1));
            }
            monitor.push_log("First boot health check pending. Rerun the installer.".to_string());
        });
    }
    let mut qualification = LegacyFrame::default();
    let mut negative_frame=LegacyFrame::default();
    let mut negative_opcode=0;
    let mut legacy = LegacyFrame::default();
    let mut had_connected = hid.is_connected();
    let mut rebind = HidRebind::default();
    control.push_log(format!(
        "[fidont-pi] Ready (hid={}, ccid={}, store={}, up_mode={}, ccid_policy={})",
        args.hid_device.display(),
        args.ccid_ffs_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "disabled".to_string()),
        args.store_path.display(),
        args.up_mode.as_str(),
        args.ccid_security.as_str()
    ));

    let mut active_req_desc: Option<(String, Instant)> = None;

    loop {
        if control.has_pending_algorithms() {
            let mut ctap = ctap_shared.lock().unwrap();
            let _ = persist_pending_algorithms(&mut ctap, &control);
        }

        if control.pending_packed_attestation().is_some() {
            let mut ctap = ctap_shared.lock().unwrap();
            let _ = apply_pending_packed_attestation(&mut ctap, &control, &args.store_path);
        }

        let reset_requested = {
            let mut state = control.factory_reset.lock().unwrap();
            let requested = *state == "requested";
            if requested {
                *state = "running";
            }
            requested
        };
        if reset_requested {
            let mut ctap = ctap_shared.lock().unwrap();
            let result = ctap
                .env()
                .persist()
                .reset()
                .map_err(|e| format!("{e:?}"))
                .map(|_| build_ctap(Some(ctap.env())).unwrap_or_else(|e| cold_boot_failed(&control, e)))
                .and_then(|fresh| {
                    *ctap = fresh;
                    let store = ctap.env().persist();
                    match (store.pin_hash(), store.iter_credentials()) {
                        (Ok(None), Ok(mut iter)) => iter
                            .next()
                            .is_none()
                            .then_some(())
                            .ok_or_else(|| "credentials remain".to_owned()),
                        _ => Err("reset verification failed".into()),
                    }
                });
            *control.factory_reset.lock().unwrap() = if result.is_ok() {
                "completed"
            } else {
                "failed"
            };
            control.record_event(&format!("Credential & PIN reset result: {result:?}"));
        }

        // Consume disconnects from activation and rollback together. A replacement
        // HID node discovered here belongs to the same transition.
        let transition = control.usb_transition.lock().unwrap();
        if control.cold_boot_requested.swap(false, Ordering::SeqCst) {
            control.push_log("[fidont-pi] Cold-booting OpenSK CTAP state (preserving flash store)");
            {
                let mut ctap = ctap_shared.lock().unwrap();
                match build_ctap(Some(ctap.env())) {
                    Ok(fresh) => {
                        *ctap = fresh;
                        rebind.reset_completed(Instant::now());
                    }
                    Err(e) => cold_boot_failed(&control, e),
                }
            }
            active_req_desc = None;
        }

        if let Some(owner) = control.u2f_wait()
            && let Ok(mut ctap) = ctap_shared.try_lock()
            && (!ctap.u2f_needs_user_presence()
                || (matches!(owner, PresenceOwner::HidU2f(_)) && !hid.is_connected()))
        {
            control.finish_prompt(owner);
        }

        if !hid.is_connected() {
            if had_connected && control.hid_connected.load(Ordering::Relaxed) {
                ctap_shared.lock().unwrap().env().discard_upload();
            }
            control.disconnect_legacy_hid();
            qualification = LegacyFrame::default();
            negative_frame=LegacyFrame::default();
            legacy = LegacyFrame::default();
            control.hid_connected.store(false, Ordering::Relaxed);
            match hid.reconnect() {
                Ok(()) => {
                    if !rebind.already_reset(Instant::now()) && had_connected {
                        control.push_log(format!(
                            "[fidont-pi] Reconnected to {} -> cold-booting OpenSK CTAP state",
                            args.hid_device.display()
                        ));
                        let mut ctap = ctap_shared.lock().unwrap();
                        match build_ctap(Some(ctap.env())) {
                            Ok(fresh) => *ctap = fresh,
                            Err(e) => cold_boot_failed(&control, e),
                        }
                    } else {
                        control.push_log(format!(
                            "[fidont-pi] Connected to {}",
                            args.hid_device.display()
                        ));
                    }
                    active_req_desc = None;
                    had_connected = true;
                    control.hid_connected.store(true, Ordering::Relaxed);
                }
                Err(_) => {
                    drop(transition);
                    // The CCID dispatcher owns its own U2F retries and touch decisions.
                    thread::sleep(Duration::from_millis(250));
                    continue;
                }
            }
        } else {
            had_connected = true;
            control.hid_connected.store(true, Ordering::Relaxed);
        }

        drop(transition);
        {
            let mut ctap = ctap_shared.lock().unwrap();
            control
                .winking
                .store(ctap.should_wink(), Ordering::Relaxed);
        }

        let mut packet = [0u8; 64];
        match hid.recv(&mut packet, 100) {
            Ok(RecvStatus::Timeout) => {}
            Ok(RecvStatus::Received(UsbEndpoint::MainHid)) => {
                rebind.received();
                if let Some(desc) = describe_ctaphid_init_frame(&packet) {
                    active_req_desc = Some((desc, Instant::now()));
                }
                let mut first_resp: Option<[u8; 64]> = None;
                {
                    let mut ctap = ctap_shared.lock().unwrap();
                    let owner = PresenceOwner::HidU2f(packet[..4].try_into().unwrap());
                    if matches!(packet[4], 0x91 | 0x86) {
                        control.end_up_wait(owner);
                    }
                    let request = legacy.complete(&packet).then(|| legacy.digest());
                    let decision = request
                        .and_then(|r| control.poll_u2f(owner, r, ctap.u2f_needs_user_presence()));
                    if decision == Some(UpDecision::Approve) {
                        ctap.u2f_grant_user_presence();
                    }
                    if control.qualifying() && qualification.complete_for(&packet, true) {
                        control.bind_qualification(Some((PresenceOwner::Hid, qualification.digest())));
                    }
                    let negative=&control.negative;
                    let before=negative.count();
                    if packet[4]&0x80!=0 {negative_opcode=packet[7];}
                    let cbor_complete = negative_frame.complete_for(&packet, true);
                    let complete = negative.enabled() && cbor_complete;
                    let assertion=complete && negative_opcode==2;
                    let mut out_packets: Vec<[u8; 64]> =
                        hid.with_processing(&packet, &control.waiting_for_up, || {
                            fidont_pi::negative::on_bus(if assertion{"hid"}else{""}, || ctap.process_hid_packet(&packet, Transport::MainHid).collect())
                        });
                    if complete && (negative_opcode!=4 || packet[4..8]==[0x90,0,1,4]) {
                        negative.hid_response(&packet,negative_opcode,&mut out_packets);
                    }
                    if cbor_complete
                        && negative_opcode == 1
                        && control
                            .signature_test
                            .hid_make_credential_response(&packet, &mut out_packets)
                    {
                        control.record_event(
                            "ATTESTATION ALG MISMATCH (Negative Test): MakeCredential attStmt.alg mutated (mode=packed_self_alg_mismatch)",
                        );
                    }
                    negative.associate(before,"hid",u32::from_be_bytes(packet[..4].try_into().unwrap()) as u64);
                    let mut sent=false;
                    control.bind_qualification(None);
                    if out_packets.first().is_some_and(|p| p[4] == 0x83) {
                        if matches!(decision, Some(UpDecision::Decline | UpDecision::Cancel)) {
                            out_packets.truncate(1);
                            out_packets[0][5..].fill(0);
                            out_packets[0][6..9].copy_from_slice(&[2, 0x69, 0x86]);
                        } else if ctap.u2f_needs_user_presence()
                            && out_packets[0][5..9] == [0, 2, 0x69, 0x85]
                        {
                            if request.is_some() {
                                control.begin_request(owner, request);
                            }
                        } else if request.is_some() {
                            control.finish_prompt(owner);
                        }
                    }
                    // A transport write failure cannot undo an already executed command.
                    if !out_packets.is_empty() {
                        control.publish_authenticator(&mut ctap, None);
                    }
                    let report_count = out_packets.len();
                    for (index, send_packet) in out_packets.into_iter().enumerate() {
                        if pace_hid(fixture_hid, report_count, index) {
                            thread::sleep(Duration::from_millis(2));
                        }
                        if first_resp.is_none() {
                            first_resp = Some(send_packet);
                        }
                        if ctap
                            .env()
                            .hid_connection()
                            .send(&send_packet, UsbEndpoint::MainHid)
                            .is_err()
                        {
                            control.push_log("[fidont-pi] HID send error; will reconnect");
                            sent=false;
                            break;
                        }
                        sent=true;
                    }
                    negative.written("hid",sent);
                }

                if let Some(resp0) = first_resp {
                    let elapsed_ms = active_req_desc
                        .as_ref()
                        .map(|(_, t)| t.elapsed().as_secs_f64() * 1000.0)
                        .unwrap_or(0.0);
                    let req_label = active_req_desc
                        .take()
                        .map(|(d, _)| d)
                        .unwrap_or_else(|| "CTAPHID".to_string());
                    let resp_len = ((resp0[5] as usize) << 8) | (resp0[6] as usize);
                    if resp0[4] == 0x90 && resp_len > 0 {
                        let status = resp0[7];
                        control.push_log(format!(
                            "[ctap] {req_label} -> status=0x{status:02x} (resp={resp_len}B, {elapsed_ms:.1}ms)"
                        ));
                    } else if resp0[4] == 0xbf {
                        control.push_log(format!(
                            "[ctap] {req_label} -> CTAPHID_ERROR=0x{:02x} ({elapsed_ms:.1}ms)",
                            resp0[7]
                        ));
                    } else if control.debug_enabled.load(Ordering::Relaxed) {
                        control.push_log(format!(
                            "[ctap] {req_label} -> cmd=0x{:02x} ({resp_len}B, {elapsed_ms:.1}ms)",
                            resp0[4]
                        ));
                    }
                }
            }
            Err(_) => {
                control.hid_connected.store(false, Ordering::Relaxed);
                ctap_shared.lock().unwrap().env().discard_upload();
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

#[cfg(test)]
mod algorithm_tests {
    use super::*;
    use fidont_pi::hid::MemoryHidTransport;
    use opensk::ctap::preview_sign::SUPPORTED_PREVIEW_SIGN_ALGS;
    use std::fs;

    fn open(path: &std::path::Path) -> (Ctap<PiEnv>, Arc<ControlState>) {
        let control = Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new()));
        let hid = SharedHid::new(MemoryHidTransport::default());
        let env = PiEnv::new(Some(path.to_owned()), hid, control.clone()).unwrap();
        let mut ctap = Ctap::new(env);
        control.publish_authenticator(&mut ctap, None);
        (ctap, control)
    }

    fn advertised(ctap: &mut Ctap<PiEnv>) -> Vec<i64> {
        ctap.get_info()
            .unwrap()
            .algorithms
            .unwrap()
            .iter()
            .map(|p| p.alg as i64)
            .collect()
    }

    #[test]
    fn algorithm_pair_failure_preserves_file_dashboard_and_get_info() {
        let dir = std::env::temp_dir().join(format!("fidont-alg-fail-{}", std::process::id()));
        let path = dir.join("store.bin");
        let (mut ctap, control) = open(&path);
        let ps = SUPPORTED_PREVIEW_SIGN_ALGS[0];
        control.set_disabled_algorithms("ps", vec![ps]).unwrap();
        persist_pending_algorithms(&mut ctap, &control).unwrap();
        let initial = advertised(&mut ctap);
        assert!(initial.contains(&-7));
        let dashboard = control.algorithms_json();
        let metadata = control.mds3_metadata_json().unwrap();
        let bytes = fs::read(&path).unwrap();

        for block_flush in [false, true] {
            // Reject an oversized second entry, then fail a valid pair at file write.
            let blocker = path.with_extension("saved");
            if block_flush {
                fs::rename(&path, &blocker).unwrap();
                fs::create_dir(&path).unwrap();
                control
                    .set_disabled_algorithms("credential", vec![-7])
                    .unwrap();
                control.set_disabled_algorithms("ps", vec![]).unwrap();
                assert!(persist_pending_algorithms(&mut ctap, &control).is_err());
                fs::remove_dir(&path).unwrap();
                fs::rename(blocker, &path).unwrap();
                assert_eq!(control.revision("algorithms", None).unwrap().1, "failed");
            } else {
                // Exercise the storage boundary directly, since the API deduplicates requests.
                assert!(
                    ctap.env()
                        .update_algorithms(Some(&[-7]), Some(&[ps; 1024]))
                        .is_err()
                );
            }
            assert!(!control.has_pending_algorithms());
            assert_eq!(control.algorithms_json(), dashboard);
            assert_eq!(control.mds3_metadata_json().unwrap(), metadata);
            assert_eq!(
                ctap.env().read_persisted_algorithms(),
                (opensk::ctap::DEFAULT_DISABLED_CRED_ALGS.to_vec(), vec![ps])
            );
            assert_eq!(advertised(&mut ctap), initial);
            assert!(
                fs::read(&path).unwrap() == bytes,
                "failed request rewrote store.bin"
            );
        }
        drop(ctap);
        let (mut reopened, restored) = open(&path);
        assert_eq!(restored.algorithms_json(), dashboard);
        assert_eq!(advertised(&mut reopened), initial);
        assert_eq!(
            reopened.env().read_persisted_algorithms(),
            (opensk::ctap::DEFAULT_DISABLED_CRED_ALGS.to_vec(), vec![ps])
        );
        fs::remove_file(path).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn algorithm_pair_commit_restart_and_partial_updates() {
        let dir = std::env::temp_dir().join(format!("fidont-alg-pair-{}", std::process::id()));
        let path = dir.join("store.bin");
        let (mut ctap, control) = open(&path);
        let ps = SUPPORTED_PREVIEW_SIGN_ALGS[0];
        control
            .set_disabled_algorithms("credential", vec![-7])
            .unwrap();
        control.set_disabled_algorithms("ps", vec![ps]).unwrap();
        persist_pending_algorithms(&mut ctap, &control).unwrap();
        assert!(!advertised(&mut ctap).contains(&-7));
        assert_eq!(control.disabled_cred_algs(), [-7]);
        assert_eq!(control.disabled_ps_algs(), [ps]);
        drop(ctap);

        let (mut reopened, restored) = open(&path);
        assert_eq!(restored.algorithms_json(), control.algorithms_json());
        assert!(!advertised(&mut reopened).contains(&-7));
        // VendorConfigure may omit either field or explicitly clear it.
        reopened.env().update_algorithms(None, Some(&[])).unwrap();
        assert_eq!(
            reopened.env().read_persisted_algorithms(),
            (vec![-7], vec![])
        );
        reopened.env().update_algorithms(Some(&[]), None).unwrap();
        drop(reopened);
        let (mut cleared, _) = open(&path);
        assert_eq!(cleared.env().read_persisted_algorithms(), (vec![], vec![]));
        assert!(advertised(&mut cleared).contains(&-7));
        fs::remove_file(path).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dashboard_presets_publish_exact_wire_algorithms() {
        use opensk::ctap::data_formats::{extract_array, extract_integer, extract_map};
        use sk_cbor::{cbor_int, cbor_text};
        let control = Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new()));
        let hid = SharedHid::new(MemoryHidTransport::default());
        let mut ctap = Ctap::new(PiEnv::new(None, hid, control.clone()).unwrap());
        control.publish_authenticator(&mut ctap, None);
        for preset in [
            "pq",
            "classical",
            "experimental",
            "fido",
            "es256",
            "composite",
            "all",
        ] {
            let previous = control.mds3_metadata_json().unwrap();
            control
                .apply_algorithm_preset("credential", preset)
                .unwrap();
            assert_eq!(control.mds3_metadata_json().unwrap(), previous);
            persist_pending_algorithms(&mut ctap, &control).unwrap();

            // Compare the published list directly with CBOR key 0x0A, including order.
            let raw = ctap.process_apdu_cbor(&[0x04]);
            assert_eq!(raw[0], 0);
            let map = extract_map(opensk::ctap::cbor_read(&raw[1..]).unwrap()).unwrap();
            let (_, algorithms) = map.into_iter().find(|(k, _)| *k == cbor_int!(10)).unwrap();
            let wire: Vec<_> = extract_array(algorithms)
                .unwrap()
                .into_iter()
                .map(|entry| {
                    let (_, id) = extract_map(entry)
                        .unwrap()
                        .into_iter()
                        .find(|(k, _)| *k == cbor_text!("alg"))
                        .unwrap();
                    extract_integer(id).unwrap()
                })
                .collect();
            let json = control.mds3_metadata_json().unwrap();
            let (_, embedded) = json.split_once("\"authenticatorGetInfo\":").unwrap();
            let (_, list) = embedded.split_once("\"algorithms\": [").unwrap();
            let (list, _) = list.split_once(']').unwrap();
            let published: Vec<i64> = list
                .lines()
                .filter_map(|line| line.trim().strip_prefix("\"alg\": "))
                .map(|id| id.parse().unwrap())
                .collect();
            assert_eq!(published, wire, "{preset}");
            assert_eq!(published, advertised(&mut ctap));
            assert_eq!(control.mds3_metadata_json().unwrap(), json);
        }
    }

    #[test]
    fn failed_get_info_invalidates_metadata_until_next_successful_publication() {
        use opensk::api::persist::keys;
        let control = Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new()));
        let hid = SharedHid::new(MemoryHidTransport::default());
        let mut ctap = Ctap::new(PiEnv::new(None, hid, control.clone()).unwrap());
        assert!(control.mds3_metadata_json().is_none());
        control.publish_authenticator(&mut ctap, None);
        assert!(control.mds3_metadata_json().is_some());
        // A malformed AAGUID causes OpenSK GetInfo to fail.
        ctap.env().persist().insert(keys::AAGUID, &[1]).unwrap();
        assert!(ctap.get_info().is_err());
        control.publish_authenticator(&mut ctap, None);
        assert!(control.committed_state().get_info.is_none());
        assert!(control.mds3_metadata_json().is_none());
        ctap.env().persist().set_aaguid(&[0x42; 16]).unwrap();
        control.publish_authenticator(&mut ctap, None);
        let state = control.committed_state();
        assert_eq!(state.get_info.unwrap().aaguid, [0x42; 16]);
        assert_eq!(
            state.snapshot.aaguid,
            "42424242-4242-4242-4242-424242424242"
        );
        assert!(
            control
                .mds3_metadata_json()
                .unwrap()
                .contains(&"42".repeat(16))
        );
    }
}

#[cfg(test)]
mod persistence_regressions {
    use super::*;
    use fidont_pi::attestation::{BatchKeyAlg, CertSigAlg};
    use fidont_pi::hid::MemoryHidTransport;
    use opensk::api::persist::AttestationId;
    use std::fs;
    fn open(p: &std::path::Path) -> (Ctap<PiEnv>, Arc<ControlState>) {
        let control = Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new()));
        let env = PiEnv::new(
            Some(p.to_path_buf()),
            SharedHid::new(MemoryHidTransport::default()),
            control.clone(),
        )
        .unwrap();
        let mut ctap = Ctap::new(env);
        control.publish_authenticator(&mut ctap, Some(PackedAttestationConfig::load_or_default(p)));
        (ctap, control)
    }
    #[test]
    fn sidecar_failure_preserves_committed_profile() {
        let dir = std::env::temp_dir().join(format!("review-a{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let p = dir.join("store.bin");
        let (mut ct, ctrl) = open(&p);
        let old = PackedAttestationConfig {
            batch_key: BatchKeyAlg::P256,
            cert_sig: CertSigAlg::P256,
        };
        let new = PackedAttestationConfig {
            batch_key: BatchKeyAlg::P521,
            cert_sig: CertSigAlg::P384,
        };
        ctrl.request_packed_attestation(old);
        apply_pending_packed_attestation(&mut ct, &ctrl, &p).unwrap();
        let cert = ct
            .env()
            .persist()
            .get_attestation(AttestationId::Batch)
            .unwrap()
            .unwrap()
            .certificate;
        fs::remove_file(dir.join("packed_attestation.json")).unwrap();
        fs::create_dir(dir.join("packed_attestation.json")).unwrap();
        ctrl.request_packed_attestation(new);
        apply_pending_packed_attestation(&mut ct, &ctrl, &p).unwrap();
        let now = ct
            .env()
            .persist()
            .get_attestation(AttestationId::Batch)
            .unwrap()
            .unwrap()
            .certificate;
        let meta = ctrl.mds3_metadata_json().unwrap();
        assert_eq!(ct.process_apdu_cbor(&[0x40, 0xa1, 0x03, 0x40])[0], 0);
        ctrl.publish_authenticator(&mut ct, None);
        assert_eq!(ctrl.packed_attestation(), new);
        assert_eq!(ctrl.committed_state().profile.name(), "generated");
        assert!(meta.contains("basic_full"));
        drop(ct);
        let (mut restarted, c) = open(&p);
        let after = restarted
            .env()
            .persist()
            .get_attestation(AttestationId::Batch)
            .unwrap()
            .unwrap()
            .certificate;
        assert!(cert != after && now == after && c.packed_attestation() == new);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn failed_reset_preserves_state_and_reopen_rejects_truncation() {
        let dir = std::env::temp_dir().join(format!("review-b{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let p = dir.join("store.bin");
        let (mut ct, _) = open(&p);
        ct.env().update_algorithms(Some(&[-7]), None).unwrap();
        drop(ct);
        let (mut ct, _) = open(&p);
        let bytes = fs::read(&p).unwrap();
        fs::rename(&p, p.with_extension("saved")).unwrap();
        fs::create_dir(&p).unwrap();
        assert!(ct.env().persist().reset().is_err());
        assert_eq!(fs::read(p.with_extension("saved")).unwrap(), bytes);
        assert_eq!(ct.env().read_persisted_algorithms().0, vec![-7]);
        fs::remove_dir(&p).unwrap();
        fs::rename(p.with_extension("saved"), &p).unwrap();
        ct.env().persist().reset().unwrap();
        for pages in [63, 32] {
            let truncated = &bytes[..pages * 4096];
            fs::write(&p, truncated).unwrap();
            let ctrl = Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new()));
            assert!(
                PiEnv::new(
                    Some(p.clone()),
                    SharedHid::new(MemoryHidTransport::default()),
                    ctrl
                )
                .is_err()
            );
            assert_eq!(fs::read(&p).unwrap(), truncated);
        }
        fs::write(&p, &bytes[..4096]).unwrap();
        let control = Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new()));
        assert!(
            PiEnv::new(
                Some(p.clone()),
                SharedHid::new(MemoryHidTransport::default()),
                control
            )
            .is_err()
        );
        assert_eq!(fs::read(&p).unwrap(), &bytes[..4096]);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn vendor_update_survives_pending_toggle() {
        let dir = std::env::temp_dir().join(format!("review-c{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let p = dir.join("store.bin");
        let (mut ct, ctrl) = open(&p);
        ctrl.set_algorithm_enabled("credential", -7, false).unwrap();
        let ps = opensk::ctap::preview_sign::SUPPORTED_PREVIEW_SIGN_ALGS[0];
        let resp = ct.process_apdu_cbor(&[0x40, 0xa1, 0x06, 0x81, 0x28]);
        assert_eq!(resp[0], 0);
        ctrl.publish_authenticator(&mut ct, None);
        assert_eq!(ctrl.disabled_ps_algs(), vec![ps]);
        persist_pending_algorithms(&mut ct, &ctrl).unwrap();
        assert_eq!(ctrl.disabled_ps_algs(), vec![ps]);
        let mut expected_cred = opensk::ctap::DEFAULT_DISABLED_CRED_ALGS.to_vec();
        expected_cred.push(-7);
        assert_eq!(ct.env().read_persisted_algorithms().0, expected_cred);
        fs::remove_dir_all(dir).unwrap();
    }
}

// Defer user presence until the last CTAPHID_MSG fragment. OpenSK still
// owns packet assembly, sequencing errors and the actual APDU response.
#[derive(Default)]
struct LegacyFrame(Option<([u8; 4], usize, u8)>, sha2::Sha256);
impl LegacyFrame {
    fn digest(&self) -> [u8; 32] {
        use sha2::Digest;
        self.1.clone().finalize().into()
    }
    fn complete(&mut self, p: &[u8; 64]) -> bool {
        self.complete_for(p, false)
    }
    fn complete_for(&mut self, p: &[u8; 64], cbor: bool) -> bool {
        use sha2::Digest;
        let cid = p[..4].try_into().unwrap();
        if p[4] & 0x80 != 0 {
            self.0 = None;
            if p[4] != (if cbor { 0x90 } else { 0x83 }) {
                return false;
            }
            if !cbor && (p[7] != 0 || !(p[8] == 1 || (p[8] == 2 && p[9] == 3))) {
                return false;
            }
            let len = u16::from_be_bytes([p[5], p[6]]) as usize;
            self.1 = sha2::Sha256::new();
            if cbor {
                self.1.update(&p[..4]);
            }
            self.1.update(&p[7..7 + len.min(57)]);
            if len <= 57 {
                return true;
            }
            self.0 = Some((cid, len - 57, 0));
        } else if let Some((channel, left, seq)) = self.0 {
            if channel != cid {
                return false;
            }
            self.0 = None;
            if p[4] != seq {
                return false;
            }
            self.1.update(&p[5..5 + left.min(59)]);
            if left <= 59 {
                return true;
            }
            self.0 = Some((cid, left - 59, seq + 1));
        }
        false
    }
}
#[test]
fn legacy_presence_only_on_complete_message() {
    let mut f = LegacyFrame::default();
    let mut p = [0; 64];
    p[4] = 0x83;
    p[6] = 120;
    p[8] = 1;
    assert!(!f.complete(&p));
    p[4] = 0;
    assert!(!f.complete(&p));
    p[4] = 1;
    assert!(f.complete(&p));
    p[4] = 0x83;
    assert!(!f.complete(&p));
    p[4] = 0x91;
    assert!(!f.complete(&p));
    p[4] = 0;
    assert!(!f.complete(&p));
}

#[test]
fn first_boot_is_one_shot() {
    use std::fs;
    let root = std::env::temp_dir().join(format!("fidont-first-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let store = root.join("store.bin");
    let marker = store.with_extension("initialize");
    let scp = root.join("scp_keys.bin");
    fs::write(&marker, "seeded").unwrap();
    assert!(initialize_state(&store, &scp).is_err());
    assert!(!scp.exists());
    fs::write(&store, b"bad").unwrap();
    assert!(initialize_state(&store, &scp).is_err());
    assert!(marker.exists() && !scp.exists());
    fs::remove_file(&store).unwrap();
    fs::write(&marker, "fresh").unwrap();
    {
        let _held = fidont_pi::lock_store(&store).unwrap();
        assert!(initialize_state(&store, &scp).is_err());
        assert!(marker.exists() && !scp.exists() && !store.exists());
    }
    initialize_state(&store, &scp).unwrap();
    assert!(store.exists() && !marker.exists());
    assert!(ScpKeySeeds::load_existing(&scp).is_ok());
    fs::rename(&scp, root.join("saved")).unwrap();
    initialize_state(&store, &scp).unwrap();
    assert!(ScpKeySeeds::load_existing(&scp).is_err());
    assert!(!scp.exists());
    let original = fs::read(&store).unwrap();
    fs::write(&marker, "seeded").unwrap();
    initialize_state(&store, &scp).unwrap();
    assert!(!marker.exists());
    ScpKeySeeds::load_existing(&scp).unwrap();
    assert_eq!(fs::read(&store).unwrap(), original);
    assert_ne!(fs::read(&scp).unwrap(), fs::read(root.join("saved")).unwrap());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(test)]
mod credential_management_tests {
    use super::*;
    use fidont_pi::control::CredentialRequestError;
    use fidont_pi::credentials::{CredentialAction, CredentialError};
    use fidont_pi::hid::MemoryHidTransport;
    use opensk::ctap::data_formats::{PublicKeyCredentialSource, PublicKeyCredentialType};
    use std::fs;

    fn open(path: &std::path::Path) -> (Arc<Mutex<Ctap<PiEnv>>>, Arc<ControlState>) {
        open_access(path, fidont_pi::credentials::Access::Full)
    }

    fn open_access(
        path: &std::path::Path,
        access: fidont_pi::credentials::Access,
    ) -> (Arc<Mutex<Ctap<PiEnv>>>, Arc<ControlState>) {
        let control = Arc::new(
            ControlState::new(UpMode::Auto, 0, false, PathBuf::new())
                .with_credential_access(access),
        );
        let hid = SharedHid::new(MemoryHidTransport::default());
        let env = PiEnv::new(Some(path.to_owned()), hid, control.clone()).unwrap();
        let mut ctap = Ctap::new(env);
        control.publish_authenticator(&mut ctap, None);
        let shared = Arc::new(Mutex::new(ctap));
        install_credential_management(&shared, &control);
        (shared, control)
    }

    fn stored(id: u8, rp: &str) -> Vec<u8> {
        let source = PublicKeyCredentialSource {
            key_type: PublicKeyCredentialType::PublicKey,
            credential_id: vec![id; 32],
            wrapped_private_key: sk_cbor::cbor_array![
                sk_cbor::cbor_int!(-49),
                sk_cbor::cbor_bytes!(vec![7; 32])
            ],
            rp_id: rp.into(),
            user_handle: vec![id],
            user_display_name: Some("Alice".into()),
            cred_protect_policy: None,
            creation_order: u64::from(id),
            user_name: Some("alice@example.com".into()),
            user_icon: None,
            cred_blob: None,
            large_blob_key: Some(vec![0; 32]),
            third_party_payment: false,
        };
        let mut out = Vec::new();
        opensk::ctap::cbor_write(source.into(), &mut out).unwrap();
        out
    }

    #[test]
    fn credential_http_access_concurrency_and_recovery() {
        use fidont_pi::credentials::Access;
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        let dir = std::env::temp_dir().join(format!("fidont-http-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("store.bin");
        let id = "01".repeat(32);
        let detail = format!("?id={id}");
        let (shared, control) = open(&path);
        {
            let mut ctap = shared.lock().unwrap();
            ctap.env().insert(1700, &stored(1, "a.example")).unwrap();
            control.publish_authenticator(&mut ctap, None);
        }
        drop((shared, control));
        for access in [Access::Off, Access::ReadOnly, Access::Full] {
            let (shared, control) = open_access(&path, access);
            // Keep the test isolated from the daemon sampler and its child processes.
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = fidont_pi::control::serve_dashboard(listener, control.clone()).unwrap();
            let mut split = TcpStream::connect(addr).unwrap();
            split.write_all(b"GET /api/sta").unwrap();
            thread::sleep(Duration::from_millis(40));
            split.write_all(b"tus HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            let mut response = String::new();
            split.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 200 OK") && response.contains("waiting_for_up"), "{response}");
            let request = |method: &str, suffix: &str, status: u16| {
                let mut socket = TcpStream::connect(addr).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                write!(socket, "{method} /api/credentials").unwrap();
                thread::sleep(Duration::from_millis(35));
                write!(socket, "{suffix} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r").unwrap();
                socket.write_all(b"\n").unwrap();
                let mut response = String::new();
                socket.read_to_string(&mut response).unwrap();
                let (headers, body) = response.split_once("\r\n\r\n").unwrap();
                assert!(
                    headers.starts_with(&format!("HTTP/1.1 {status} ")),
                    "{response}"
                );
                assert!(headers.contains("Cache-Control: no-store"));
                body.to_owned()
            };
            let revision = || format!("{:032x}", control.committed_state().credential_revision);
            let action = |name: &str| format!("{detail}&action={name}&revision={}", revision());
            let first = action("disable");
            if access == Access::Off {
                for suffix in ["", &detail] {
                    assert!(!request("GET", suffix, 403).contains(&id));
                }
            } else {
                assert!(request("GET", "", 200).contains(&id));
                assert!(request("GET", &detail, 200).contains("a.example"));
                assert!(request("GET", &format!("?revision={}", revision()), 204).is_empty());
                request("GET", "?id=ab", 404);
            }
            if access != Access::Full {
                request("POST", &first, 403);
            } else {
                for bad in [
                    "?id=xx",
                    "?id=01&action=delete",
                    "?id=01&action=delete&revision=bad",
                ] {
                    request("POST", bad, 400);
                }
                request("POST", &action("unknown"), 400);
                request("POST", &first.replace(&id, &"ff".repeat(32)), 404);
                let held = shared.lock().unwrap();
                request("POST", &first, 503);
                drop(held);
                let saved = dir.join("saved");
                fs::rename(&path, &saved).unwrap();
                request("POST", &first, 500);
                fs::rename(saved, &path).unwrap();
                assert_eq!(first, action("disable"));
                assert!(request("POST", &first, 200).contains("\"changed\":true"));
                request("POST", &first.replace("disable", "delete"), 409);
                assert!(request("POST", &action("disable"), 200).contains("\"changed\":false"));
                assert!(request("GET", &detail, 200).contains("\"enabled\":false"));
                request("POST", &action("enable"), 200);
                request("POST", &action("delete"), 200);
                request("GET", &detail, 404);
            }
            control.shutdown.store(true, Ordering::Relaxed);
            server.join().unwrap();
        }
        let (_shared, control) = open(&path);
        assert!(control.credentials_json().contains("\"total\":0"));
        fs::remove_dir_all(dir).unwrap();
    }

    fn resident_keys(control: &ControlState) -> usize {
        control.committed_state().snapshot.resident_keys
    }

    #[test]
    fn dashboard_attestation_policy_survives_restart_and_respects_client_selection() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use sk_cbor::{cbor_array, cbor_bytes, cbor_int, cbor_map, cbor_text, Value};

        let dir = std::env::temp_dir().join(format!("fidont-pq-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("store.bin");
        let (shared, control) = open(&path);
        control.bind_attestation(&shared);
        let existing = stored(1, "preserve.invalid");
        {
            let mut ctap = shared.lock().unwrap();
            ctap.env().insert(1700, &existing).unwrap();
            control.publish_authenticator(&mut ctap, None);
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = fidont_pi::control::serve_dashboard(listener, control.clone()).unwrap();
        let post = |action: &str, code: u16| {
            let mut socket = TcpStream::connect(addr).unwrap();
            write!(socket, "POST /api/attestation/{action} HTTP/1.1\r\nHost: localhost\r\nX-Fidont-Attestation: update\r\nContent-Length: 0\r\n\r\n").unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            assert!(response.starts_with(&format!("HTTP/1.1 {code} ")), "{response}");
        };
        let check = |enterprise: bool, alg: i64, pref: Option<&str>, expected: &str| {
            let mut map = cbor_map! {
                1 => cbor_bytes!(vec![0x33;32]),
                2 => cbor_map!{"id"=>"pq.invalid"},
                3 => cbor_map!{"id"=>cbor_bytes!(vec![1])},
                4 => cbor_array![cbor_map!{"alg"=>cbor_int!(alg),"type"=>"public-key"}],
            }.extract_map().unwrap();
            if enterprise {
                map.push((cbor_int!(10), cbor_int!(2)));
            }
            if let Some(fmt) = pref {
                map.push((cbor_int!(11), cbor_array![cbor_text!(fmt)]));
            }
            let mut req = vec![1];
            sk_cbor::write(Value::map(map), &mut req).unwrap();
            let response = shared.lock().unwrap().process_apdu_cbor(&req);
            assert_eq!(response[0], 0, "COSE {alg}");
            let fields = opensk::ctap::cbor_read(&response[1..]).unwrap().extract_map().unwrap();
            assert!(fields.contains(&(cbor_int!(1), cbor_text!(expected))), "COSE {alg}");
            assert_eq!(fields.iter().any(|(k, v)| *k == cbor_int!(4) && v.clone().extract_bool() == Some(true)),
                       enterprise && expected != "none");
            if expected == "none" {
                assert!(fields.contains(&(cbor_int!(3), Value::map(vec![]))));
            }
        };
        assert!(control.status_json().contains(r#""pq_default":"packed""#));
        check(false, -48, None, "packed");
        let before = control.committed_state().credential_revision;
        post("pq-default?format=auto", 400);
        post("pq-default?format=mtc", 409);
        post("pq-default?format=none", 200);
        assert_eq!(control.committed_state().credential_revision, before);
        for alg in [-48, -49, -50, -56, -57, -59, -60] {
            check(false, alg, None, "none");
        }
        check(false, -7, None, "packed");
        check(false, -48, Some("packed"), "packed");
        post("enterprise?enabled=true", 409);
        {
            use opensk::api::persist::{Persist, AttestationId, Attestation};
            use fidont_pi::attestation::{BatchKeyAlg, CertSigAlg};
            let mut ctap = shared.lock().unwrap();
            let env = ctap.env();
            let cfg = PackedAttestationConfig { batch_key: BatchKeyAlg::P256, cert_sig: CertSigAlg::P256 };
            let pair = generate_packed_attestation(cfg, &env.aaguid().unwrap()).unwrap();
            env.set_attestation(AttestationId::Enterprise, Some(&Attestation {
                wrapped_private_key: pair.ckey_bytes,
                certificate: pair.leaf_cert_der,
            })).unwrap();
            control.publish_authenticator(&mut ctap, None);
        }
        let verify_ep = |enabled: bool| {
            let response = shared.lock().unwrap().process_apdu_cbor(&[4]);
            assert_eq!(response[0], 0);
            let fields = opensk::ctap::cbor_read(&response[1..]).unwrap().extract_map().unwrap();
            let options = fields.into_iter().find(|(k, _)| *k == cbor_int!(4)).unwrap().1.extract_map().unwrap();
            assert!(options.contains(&(cbor_text!("ep"), Value::bool_value(enabled))));
            assert_eq!(control.committed_state().snapshot.enterprise_enabled, enabled);
            assert!(control.mds3_metadata_json().unwrap().contains(&format!(r#""ep": {enabled}"#)));
        };
        verify_ep(false);
        post("enterprise-default?format=none", 409);
        // Exercise contention and a failed file commit before enabling.
        {
            let _guard = shared.lock().unwrap();
            post("enterprise?enabled=true", 409);
        }
        let saved = dir.join("previous.bin");
        fs::rename(&path, &saved).unwrap();
        post("enterprise?enabled=true", 500);
        fs::rename(saved, &path).unwrap();
        verify_ep(false);
        post("enterprise?enabled=true", 200);
        verify_ep(true);
        check(true, -48, None, "packed");
        post("enterprise-default?format=mtc", 409);
        post("enterprise-default?format=packed-self", 400);
        post("enterprise-default?format=none", 200);
        check(true, -7, None, "none");
        check(true, -48, Some("packed"), "packed");
        check(false, -7, None, "packed");
        post("enterprise?enabled=false", 200);
        verify_ep(false);
        check(false, -48, None, "none");

        // Explicit packed self-attestation applies across both classical and PQ algorithms,
        // omits x5c, zeroes authData.aaguid (WebAuthn §8.2), updates MDS3 to basic_surrogate,
        // and survives restart.
        post("pq-default?format=packed-self", 200);
        assert!(control.status_json().contains(r#""pq_default":"packed-self""#));
        assert!(control.mds3_metadata_json().unwrap().contains(r#""basic_surrogate""#));
        for alg in [-7i64, -37, -48] {
            let mut req = vec![1];
            opensk::ctap::cbor_write(
                cbor_map! {
                    1 => cbor_bytes!(vec![0x55; 32]),
                    2 => cbor_map! { "id" => cbor_text!("self.example") },
                    3 => cbor_map! { "id" => cbor_bytes!(vec![9, 8, 7]) },
                    4 => cbor_array![cbor_map! { "alg" => cbor_int!(alg), "type" => cbor_text!("public-key") }],
                },
                &mut req,
            )
            .unwrap();
            let resp = shared.lock().unwrap().process_apdu_cbor(&req);
            assert_eq!(resp[0], 0, "packed-self MakeCredential failed for alg {alg}");
            let fields = opensk::ctap::cbor_read(&resp[1..]).unwrap().extract_map().unwrap();
            let fmt = fields.iter().find(|(k, _)| *k == cbor_int!(1)).unwrap().1.clone().extract_text_string().unwrap();
            let auth_data = fields.iter().find(|(k, _)| *k == cbor_int!(2)).unwrap().1.clone().extract_byte_string().unwrap();
            let stmt = fields.iter().find(|(k, _)| *k == cbor_int!(3)).unwrap().1.clone().extract_map().unwrap();
            assert_eq!(fmt, "packed");
            assert_eq!(&auth_data[37..53], &[0u8; 16], "packed-self must zero AAGUID for alg {alg}");
            assert!(stmt.iter().all(|(k, _)| *k != cbor_text!("x5c")), "packed-self must omit x5c");
            assert!(stmt.contains(&(cbor_text!("alg"), cbor_int!(alg))), "packed-self alg mismatch");
        }
        // TPM 2.0 attestation (ES256 P-256 AIK and RS256 RSA-2048 AIK), with fallback to packed for Ed25519.
        post("enterprise-default?format=tpm-es256", 409);
        let tpm_mc = |alg: i64| -> Vec<u8> {
            let mut req = vec![1];
            opensk::ctap::cbor_write(
                cbor_map! {
                    1 => cbor_bytes!(vec![0x66; 32]),
                    2 => cbor_map! { "id" => cbor_text!("tpm.example") },
                    3 => cbor_map! { "id" => cbor_bytes!(vec![4, 5, 6]) },
                    4 => cbor_array![cbor_map! { "alg" => cbor_int!(alg), "type" => cbor_text!("public-key") }],
                },
                &mut req,
            )
            .unwrap();
            shared.lock().unwrap().process_apdu_cbor(&req)
        };
        for (mode, expected_aik_alg) in [("tpm-es256", -7i64), ("tpm-rs256", -257i64)] {
            post(&format!("pq-default?format={mode}"), 200);
            assert!(control.status_json().contains(&format!(r#""pq_default":"{mode}""#)));
            assert!(control.mds3_metadata_json().unwrap().contains(r#""attca""#));
            for alg in [-7i64, -257] {
                let resp = tpm_mc(alg);
                assert_eq!(resp[0], 0, "{mode} MakeCredential failed for alg {alg}");
                let fields = opensk::ctap::cbor_read(&resp[1..]).unwrap().extract_map().unwrap();
                let fmt = fields.iter().find(|(k, _)| *k == cbor_int!(1)).unwrap().1.clone().extract_text_string().unwrap();
                let stmt = fields.iter().find(|(k, _)| *k == cbor_int!(3)).unwrap().1.clone().extract_map().unwrap();
                assert_eq!(fmt, "tpm", "{mode} expected fmt=tpm for alg {alg}");
                assert!(stmt.contains(&(cbor_text!("ver"), cbor_text!("2.0"))));
                assert!(stmt.contains(&(cbor_text!("alg"), cbor_int!(expected_aik_alg))));
                let cert_info = stmt.iter().find(|(k, _)| *k == cbor_text!("certInfo")).unwrap().1.clone().extract_byte_string().unwrap();
                assert_eq!(&cert_info[0..6], &[0xFF, 0x54, 0x43, 0x47, 0x80, 0x17]);
                assert!(stmt.iter().any(|(k, _)| *k == cbor_text!("pubArea")));
                assert!(stmt.iter().any(|(k, _)| *k == cbor_text!("x5c")));
            }
            // Non-TPM algorithm (Ed25519) cleanly falls back to packed.
            let resp_ed = tpm_mc(-8);
            assert_eq!(resp_ed[0], 0);
            let fields_ed = opensk::ctap::cbor_read(&resp_ed[1..]).unwrap().extract_map().unwrap();
            let fmt_ed = fields_ed.iter().find(|(k, _)| *k == cbor_int!(1)).unwrap().1.clone().extract_text_string().unwrap();
            assert_eq!(fmt_ed, "packed", "{mode} should fall back to packed for Ed25519");
        }
        post("pq-default?format=packed-self", 200);
        control.shutdown.store(true, Ordering::Relaxed);
        server.join().unwrap();
        drop((shared, control));
        let (reopened, restored) = open(&path);
        assert_eq!(reopened.lock().unwrap().env().find(1700).unwrap(), Some(existing));
        assert!(!restored.committed_state().snapshot.enterprise_enabled);
        assert!(restored.status_json().contains(r#""enterprise_default":"none""#));
        assert!(restored.status_json().contains(r#""pq_default":"packed-self""#));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dashboard_invalidates_assertion_cursors_on_both_transports() {
        use opensk::ctap::status_code::Ctap2StatusCode;
        use sk_cbor::{cbor_bytes, cbor_map, cbor_text};
        let dir = std::env::temp_dir().join(format!("fidont-cursors-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let (shared, control) = open(&dir.join("store.bin"));
        let rp = "a.test";
        let mut assertion = vec![2];
        opensk::ctap::cbor_write(
            cbor_map! {
                1 => cbor_text!(rp),
                2 => cbor_bytes!(vec![1;32])
            },
            &mut assertion,
        )
        .unwrap();
        {
            let mut ctap = shared.lock().unwrap();
            for id in [1, 2] {
                let mut src = PublicKeyCredentialSource::try_from(
                    opensk::ctap::cbor_read(&stored(id, rp)).unwrap(),
                )
                .unwrap();
                src.wrapped_private_key =
                    sk_cbor::cbor_array![sk_cbor::cbor_int!(-7), cbor_bytes!(vec![id; 32])];
                let mut bytes = vec![];
                opensk::ctap::cbor_write(src.into(), &mut bytes).unwrap();
                ctap.env().insert(1699 + id as usize, &bytes).unwrap();
            }
            control.publish_authenticator(&mut ctap, None);
            let first = control.committed_state().credentials.unwrap();
            control.publish_authenticator(&mut ctap, None);
            assert!(Arc::ptr_eq(
                &first,
                &control.committed_state().credentials.unwrap()
            ));
        }
        for hid in [false, true] {
            let mut init = [0u8; 64];
            init[..4].fill(0xff);
            init[4] = 0x86;
            init[6] = 8;
            let response = shared
                .lock()
                .unwrap()
                .process_hid_packet(&init, Transport::MainHid)
                .next()
                .unwrap();
            let send = |data: &[u8]| {
                let mut ctap = shared.lock().unwrap();
                if !hid {
                    return ctap.process_apdu_cbor(data)[0];
                }
                let mut packet = [0u8; 64];
                packet[..4].copy_from_slice(&response[15..19]);
                packet[4] = 0x90;
                packet[6] = data.len() as u8;
                packet[7..7 + data.len()].copy_from_slice(data);
                ctap.process_hid_packet(&packet, Transport::MainHid)
                    .next()
                    .unwrap()[7]
            };
            assert_eq!(send(&assertion), 0);
            assert_eq!(send(&[8]), 0);
            assert_eq!(send(&assertion), 0);
            let version = control.committed_state().credential_revision;
            let id = [1; 32];
            assert!(!control.manage_credential(&id, CredentialAction::Enable, version).unwrap());
            assert_eq!(send(&[8]), 0);
            assert_eq!(send(&assertion), 0);
            assert!(matches!(
                control.manage_credential(&[9; 32], CredentialAction::Delete, version),
                Err(CredentialRequestError::Refused(CredentialError::NotFound))
            ));
            assert_eq!(send(&[8]), 0);
            assert_eq!(send(&assertion), 0);
            control
                .manage_credential(&id, CredentialAction::Disable, version)
                .unwrap();
            assert!(matches!(
                control.manage_credential(&id, CredentialAction::Delete, version),
                Err(CredentialRequestError::Refused(CredentialError::Stale))
            ));
            let updated = control.committed_state().credential_revision;
            control
                .manage_credential(&id, CredentialAction::Enable, updated)
                .unwrap();
            assert_eq!(send(&[8]), Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED as u8);
        }
        drop(shared);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reenabled_account_keeps_original_priority() {
        use opensk::ctap::data_formats::{extract_byte_string, extract_map};
        use sk_cbor::{cbor_array, cbor_bytes, cbor_int, cbor_map, cbor_text};
        fn build_rk_make_cred(user: u8, rp_id: &str, alg: i64) -> Vec<u8> {
            let mut req = vec![0x01]; // authenticatorMakeCredential
            opensk::ctap::cbor_write(
        cbor_map! {
            1 => cbor_bytes!(vec![0x33; 32]),
            2 => cbor_map! { "id" => cbor_text!(rp_id) },
            3 => cbor_map! { "id" => cbor_bytes!(vec![user]), "name" => cbor_text!("cancel") },
            4 => cbor_array![ cbor_map! { "alg" => cbor_int!(alg), "type" => cbor_text!("public-key") } ],
            7 => cbor_map! { "rk" => sk_cbor::cbor_true!() },
        },
        &mut req,
    )
    .unwrap();
            req
        }

        let dir = std::env::temp_dir().join(format!("fidont-order-review-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let (shared, control) = open(&dir.join("store.bin"));
        let rp = "ordering.example";
        let register = |user| {
            let mut ctap = shared.lock().unwrap();
            let result = ctap.process_apdu_cbor(&build_rk_make_cred(user, rp, -7));
            assert_eq!(result[0], 0);
            control.publish_authenticator(&mut ctap, None);
            control
                .committed_state()
                .credentials
                .unwrap()
                .iter()
                .find(|c| c.user_handle == [user])
                .unwrap()
                .credential_id
                .clone()
        };
        let change = |id: &[u8], action| {
            let rev = control.committed_state().credential_revision;
            assert!(control.manage_credential(id, action, rev).unwrap());
        };
        let first = register(1);
        change(&first, CredentialAction::Disable);
        let second = register(2);
        change(&first, CredentialAction::Enable);
        let entries = control.committed_state().credentials.unwrap();
        assert_eq!(entries[0].creation_order, 1);
        assert_eq!(entries[1].creation_order, 2);
        let mut req = vec![2];
        opensk::ctap::cbor_write(
            cbor_map! {1=>cbor_text!(rp),2=>cbor_bytes!(vec![2;32])},
            &mut req,
        )
        .unwrap();
        let res = shared.lock().unwrap().process_apdu_cbor(&req);
        assert_eq!(res[0], 0);
        let map = extract_map(opensk::ctap::cbor_read(&res[1..]).unwrap()).unwrap();
        let desc =
            extract_map(map.into_iter().find(|(k, _)| *k == cbor_int!(1)).unwrap().1).unwrap();
        let chosen = extract_byte_string(
            desc.into_iter()
                .find(|(k, _)| *k == cbor_text!("id"))
                .unwrap()
                .1,
        )
        .unwrap();
        assert_eq!(chosen, second);
        change(&second, CredentialAction::Delete);
        drop(shared);
        let (shared, _) = open(&dir.join("store.bin"));
        assert_eq!(
            shared
                .lock()
                .unwrap()
                .env()
                .credential_order_floor()
                .unwrap(),
            2
        );
        drop(shared);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn credential_change_preserves_large_blob_transfer() {
        use sk_cbor::{cbor_bytes, cbor_map};
        let dir = std::env::temp_dir().join(format!("fidont-blob-review-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let (shared, ctrl) = open(&dir.join("store.bin"));
        {
            let mut ctap = shared.lock().unwrap();
            ctap.env().insert(1700, &stored(1, "a.example")).unwrap();
            ctrl.publish_authenticator(&mut ctap, None);
        }
        let mut first = vec![0x0c];
        let mut second = vec![0x0c];
        opensk::ctap::cbor_write(cbor_map! {2=>cbor_bytes!(vec![1;4]),3=>0,4=>20}, &mut first)
            .unwrap();
        opensk::ctap::cbor_write(cbor_map! {2=>cbor_bytes!(vec![2;4]),3=>4}, &mut second).unwrap();
        let send = |data: &[u8]| shared.lock().unwrap().process_apdu_cbor(data)[0];
        for edit in [false, true] {
            assert_eq!(send(&first), 0);
            if edit {
                assert!(
                    ctrl.manage_credential(
                        &[1; 32],
                        CredentialAction::Disable,
                        ctrl.committed_state().credential_revision
                    )
                    .unwrap()
                );
            }
            assert_eq!(send(&second), 0);
        }
        drop(shared);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn physical_capacity_limits_get_info_before_slots_run_out() {
        let dir = std::env::temp_dir().join(format!("fidont-space-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("store.bin");
        fs::write(&path, vec![255u8; 16 * 4096]).unwrap();
        let (shared, ctrl) = open(&path);
        let mut ctap = shared.lock().unwrap();
        let initial = ctap.env().credential_capacity().unwrap();
        assert!(initial > 0 && initial < 150);
        ctap.env().insert(1700, &stored(1, "a.example")).unwrap();
        ctap.env()
            .manage_credential(&[1; 32], CredentialAction::Disable)
            .unwrap();
        // Fill unrelated storage while the active range remains empty.
        for k in 1000..1100 {
            if ctap.env().credential_capacity().unwrap() == 0 {
                break;
            }
            ctap.env().insert(k, &[42; 768]).unwrap();
        }
        ctrl.publish_authenticator(&mut ctap, None);
        let state = ctrl.committed_state();
        assert_eq!(state.snapshot.resident_keys, 0);
        assert_eq!(state.snapshot.remaining_credentials, 0);
        assert_eq!(
            state.get_info.unwrap().remaining_discoverable_credentials,
            Some(0)
        );
        assert!(state.snapshot.store_free_bytes >= 4096);
        assert!(
            ctap.env()
                .manage_credential(&[1; 32], CredentialAction::Enable)
                .unwrap()
        );
        drop(ctap);
        drop(shared);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dashboard_actions_persist_across_restart_and_reset() {
        let dir = std::env::temp_dir().join(format!("fidont-creds-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.bin");
        let (a, b) = (vec![1u8; 32], vec![2u8; 32]);
        {
            let (ctap, control) = open(&path);
            {
                let mut ctap = ctap.lock().unwrap();
                ctap.env().insert(1700, &stored(1, "a.example")).unwrap();
                ctap.env().insert(1701, &stored(2, "b.example")).unwrap();
                control.publish_authenticator(&mut ctap, None);
            }
            let json = control.credentials_json();
            assert!(
                json.starts_with("{\"total\":2,\"enabled\":2,\"disabled\":0,"),
                "{json}"
            );
            assert!(json.contains("\"alg_name\":\"ML-DSA-65\""));
            assert!(
                control
                    .credential_json(&a)
                    .unwrap()
                    .contains("alice@example.com")
            );

            assert!(
                control
                    .manage_credential(
                        &a,
                        CredentialAction::Disable,
                        control.committed_state().credential_revision
                    )
                    .unwrap()
            );
            assert!(
                !control
                    .manage_credential(
                        &a,
                        CredentialAction::Disable,
                        control.committed_state().credential_revision
                    )
                    .unwrap()
            );
            assert_eq!(resident_keys(&control), 1);
            assert!(
                control
                    .credential_json(&a)
                    .unwrap()
                    .contains("\"enabled\":false")
            );

            // A CTAP request holding the lock makes the action fail, not queue.
            let held = ctap.lock().unwrap();
            assert!(matches!(
                control.manage_credential(
                    &b,
                    CredentialAction::Delete,
                    control.committed_state().credential_revision
                ),
                Err(CredentialRequestError::Busy)
            ));
            drop(held);
            assert!(matches!(
                control.manage_credential(
                    &[9; 32],
                    CredentialAction::Delete,
                    control.committed_state().credential_revision
                ),
                Err(CredentialRequestError::Refused(CredentialError::NotFound))
            ));
        }
        {
            // Sealed image reopens with the disabled credential intact.
            let (ctap, control) = open(&path);
            assert!(control.credentials_json().contains("\"disabled\":1,"));
            assert_eq!(resident_keys(&control), 1);
            assert!(
                control
                    .manage_credential(
                        &a,
                        CredentialAction::Enable,
                        control.committed_state().credential_revision
                    )
                    .unwrap()
            );
            assert_eq!(resident_keys(&control), 2);
            assert!(
                control
                    .manage_credential(
                        &b,
                        CredentialAction::Delete,
                        control.committed_state().credential_revision
                    )
                    .unwrap()
            );
            assert!(control.credential_json(&b).is_none());
            assert!(
                control
                    .manage_credential(
                        &a,
                        CredentialAction::Disable,
                        control.committed_state().credential_revision
                    )
                    .unwrap()
            );

            let mut ctap = ctap.lock().unwrap();
            ctap.env().persist().reset().unwrap();
            control.publish_authenticator(&mut ctap, None);
            assert!(control.credentials_json().starts_with("{\"total\":0,"));
        }
        let (_ctap, control) = open(&path);
        assert!(control.credentials_json().starts_with("{\"total\":0,"));
        assert!(control.credential_json(&a).is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn interrupted_initialization_reuses_identity_and_preserves_failed_marker() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("fidont-resume-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("store.bin");
    let marker = path.with_extension("initialize");
    let seeds = dir.join("scp_keys.bin");
    let image = vec![0xff; 64 * 4096];
    fs::write(&path, &image).unwrap();
    fs::write(&marker, "fresh").unwrap();
    fs::write(&seeds, b"truncated").unwrap();
    assert!(initialize_state(&path, &seeds).is_err());
    assert_eq!(fs::read(&seeds).unwrap(), b"truncated");
    assert!(marker.exists());
    fs::remove_file(&seeds).unwrap();
    initialize_state(&path, &seeds).unwrap();
    let identity = fs::read(&seeds).unwrap();
    for mode in ["fresh", "seeded"] {
        fs::write(&marker, mode).unwrap();
        initialize_state(&path, &seeds).unwrap();
        assert!(!marker.exists());
        assert_eq!(fs::read(&seeds).unwrap(), identity);
        assert_eq!(fs::read(&path).unwrap(), image);
    }
    fs::write(&marker, "invalid").unwrap();
    assert!(initialize_state(&path, &seeds).is_err());
    assert!(marker.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_large_simulated_hid_transfers_are_paced() {
    assert!(!pace_hid(false, 1111, 1));
    assert!(!pace_hid(true, 63, 1));
    assert!(!pace_hid(true, 158, 0));
    assert!(pace_hid(true, 64, 1));
    assert!(pace_hid(true, 158, 157));
}
