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
        // The pinned OpenSK command dispatcher clears pending assertion
        // and enumeration cursors on GetInfo, preserving reset permission.
        // Direct ctap.get_info() skips dispatch and would leave slot references.
        if ctap.process_apdu_cbor(&[0x04]).first() != Some(&0) {
            return Err(CredentialRequestError::Busy);
        }
        let changed = ctap
            .env()
            .manage_credential(id, action)
            .map_err(CredentialRequestError::Refused)?;
        if changed && let Some(ctrl) = ctrl.upgrade() {
            ctrl.publish_authenticator(&mut ctap, None);
        }
        Ok(changed)
    });
}

fn main() {
    let args = parse_args();
    let control = Arc::new(ControlState::new(
        args.up_mode,
        args.auto_delay_ms,
        args.debug_ctap,
        args.gadget_script.clone(),
    ).with_credential_access(fidont_pi::credentials::Access::configured()));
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
    let scp_seeds = ScpKeySeeds::load_or_create(Some(&scp_keys_path)).unwrap_or_else(|e| {
        eprintln!(
            "Cannot initialize persistent SCP identity at {}: {e}",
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
            PiEnv::new(
                Some(store_path.clone()),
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

    let ctap_shared = Arc::new(Mutex::new(
        build_ctap(None).expect("failed to initialize persistent store"),
    ));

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

    install_credential_management(&ctap_shared, &control);

    let _http_handle = if let Some(addr) = args.http_addr.clone() {
        match fidont_pi::control::spawn_http_server(addr, control.clone()) {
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

    let mut legacy = LegacyFrame::default();
    let mut had_connected = hid.is_connected();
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
                .and_then(|_| build_ctap(Some(ctap.env())).map_err(|e| e.to_string()))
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

        if control.cold_boot_requested.swap(false, Ordering::SeqCst) {
            control.push_log("[fidont-pi] Cold-booting OpenSK CTAP state (preserving flash store)");
            {
                let mut ctap = ctap_shared.lock().unwrap();
                match build_ctap(Some(ctap.env())) {
                    Ok(fresh) => *ctap = fresh,
                    Err(e) => control.push_log(format!("Cold boot failed: {e}")),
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
            control.disconnect_legacy_hid();
            legacy = LegacyFrame::default();
            control.hid_connected.store(false, Ordering::Relaxed);
            match hid.reconnect() {
                Ok(()) => {
                    if had_connected {
                        control.push_log(format!(
                            "[fidont-pi] Reconnected to {} -> cold-booting OpenSK CTAP state",
                            args.hid_device.display()
                        ));
                        control.cold_boot_requested.store(false, Ordering::SeqCst);
                        let mut ctap = ctap_shared.lock().unwrap();
                        match build_ctap(Some(ctap.env())) {
                            Ok(fresh) => *ctap = fresh,
                            Err(e) => control.push_log(format!("Cold boot failed: {e}")),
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
                    // The CCID dispatcher owns its own U2F retries and touch decisions.
                    thread::sleep(Duration::from_millis(250));
                    continue;
                }
            }
        } else {
            had_connected = true;
            control.hid_connected.store(true, Ordering::Relaxed);
        }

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
                    let mut out_packets: Vec<[u8; 64]> =
                        hid.with_processing(&packet, &control.waiting_for_up, || {
                            ctap.process_hid_packet(&packet, Transport::MainHid)
                                .collect()
                        });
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
                    for send_packet in out_packets {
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
                            break;
                        }
                    }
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
            assert_eq!(ctap.env().read_persisted_algorithms(), (vec![], vec![ps]));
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
            (vec![], vec![ps])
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
        assert_eq!(ct.env().read_persisted_algorithms().0, vec![-7]);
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
        use sha2::Digest;
        let cid = p[..4].try_into().unwrap();
        if p[4] & 0x80 != 0 {
            self.0 = None;
            if p[4] != 0x83 {
                return false;
            }
            if p[7] != 0 || !(p[8] == 1 || (p[8] == 2 && p[9] == 3)) {
                return false;
            }
            let len = u16::from_be_bytes([p[5], p[6]]) as usize;
            self.1 = sha2::Sha256::new();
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

#[cfg(test)]
mod credential_management_tests {
    use super::*;
    use fidont_pi::control::CredentialRequestError;
    use fidont_pi::credentials::{CredentialAction, CredentialError};
    use fidont_pi::hid::MemoryHidTransport;
    use opensk::ctap::data_formats::{PublicKeyCredentialSource, PublicKeyCredentialType};
    use std::fs;

    fn open(path: &std::path::Path) -> (Arc<Mutex<Ctap<PiEnv>>>, Arc<ControlState>) {
        let control = Arc::new(
            ControlState::new(UpMode::Auto, 0, false, PathBuf::new())
                .with_credential_access(fidont_pi::credentials::Access::Full),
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

    fn resident_keys(control: &ControlState) -> usize {
        control.committed_state().snapshot.resident_keys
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
