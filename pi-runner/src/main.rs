//! Standalone FIDOn't (OpenSK CTAP 2.3) authenticator daemon with Composite USB CTAPHID + CCID (`SCP11b` + Experimental `EXP-GP-KEM`).

use fidont_pi::ccid::fido_applet::CtapSmartCardDispatcher;
use fidont_pi::ccid::usb_ffs::spawn_ccid_ffs_worker;
use fidont_pi::control::{CcidSecurityPolicy, ControlState, UpDecision, UpMode};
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
            auto_delay_ms: 0,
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
           --auto-delay-ms <MS>      Delay before auto-approving UP in auto mode (default: 0)\n\
           --http-addr <ADDR|none>   Control Web UI / HTTP API bind address (default: 0.0.0.0:8080)\n\
           --gpio-pin <BCM|none>     Pi 5 BCM GPIO pin for touch button (default: 17 / Pin 11; 'none' to disable)\n\
           --gpio-chip <PATH>        Override GPIO chip path (default: auto-detect pinctrl-rp1)\n\
           --led-pin <BCM|none>      Optional BCM GPIO pin for status/wink LED (default: none)\n\
           --gpio-active-high        Treat GPIO button as active-high (default: active-low to GND with pull-up)\n\
           --gadget-script <PATH>    Path to fidont-usb-gadget.sh (default: /usr/local/bin/fidont-usb-gadget.sh)\n\
           --touchly-dir <DIR|none>  Path to Touchly physical authenticator scripts (default: auto-detect ~/touchly)\n\
           --debug                   Enable verbose OpenSK CTAP debug logging at startup"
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

fn main() {
    let args = parse_args();
    let control = Arc::new(ControlState::new(
        args.up_mode,
        args.auto_delay_ms,
        args.debug_ctap,
        args.gadget_script.clone(),
    ));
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
        control.push_log(format!(
            "[scp] Warning: could not persist {}: {e}; using ephemeral SCP keys",
            scp_keys_path.display()
        ));
        ScpKeySeeds::random()
    });
    let scp_material = Arc::new(ScpProvisionedMaterial::from_seeds(&scp_seeds));
    control.set_scp_trust_anchors_json(scp_material.trust_anchors_json());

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
    let build_ctap = move || {
        let env = PiEnv::new(
            Some(store_path.clone()),
            hid_for_build.clone(),
            ctrl_for_build.clone(),
        )
        .expect("failed to initialize PiEnv / persistent store");
        ctrl_for_build.update_snapshot(env.snapshot());
        Ctap::new(env)
    };

    let ctap_shared = Arc::new(Mutex::new(build_ctap()));

    // Spawn USB FunctionFS CCID smart-card worker (SCP11b + EXP-GP-KEM + FIDO2 AID A0000006472F0001)
    let _ccid_handle = args.ccid_ffs_dir.clone().map(|ffs_dir| {
        let dispatcher =
            CtapSmartCardDispatcher::new(ctap_shared.clone(), control.clone(), scp_material.clone());
        spawn_ccid_ffs_worker(
            ffs_dir,
            args.gadget_script.clone(),
            control.clone(),
            dispatcher,
        )
    });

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
        if control.factory_reset_requested.swap(false, Ordering::SeqCst) {
            let mut ctap = ctap_shared.lock().unwrap();
            let _ = ctap.env().persist().reset();
            *ctap = build_ctap();
            control.push_log(
                "[fidont-pi] Completed credential & PIN factory reset (certs & SCP keys preserved)",
            );
        }

        if control.cold_boot_requested.swap(false, Ordering::SeqCst) {
            control.push_log("[fidont-pi] Cold-booting OpenSK CTAP state (preserving flash store)");
            *ctap_shared.lock().unwrap() = build_ctap();
            active_req_desc = None;
        }

        if !hid.is_connected() {
            control.hid_connected.store(false, Ordering::Relaxed);
            match hid.reconnect() {
                Ok(()) => {
                    if had_connected {
                        control.push_log(format!(
                            "[fidont-pi] Reconnected to {} -> cold-booting OpenSK CTAP state",
                            args.hid_device.display()
                        ));
                        control.cold_boot_requested.store(false, Ordering::SeqCst);
                        *ctap_shared.lock().unwrap() = build_ctap();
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
                    // In CCID-only USB profile, /dev/hidg0 does not exist; still service U2F UP grants if needed.
                    if let Ok(mut ctap) = ctap_shared.try_lock() {
                        if ctap.u2f_needs_user_presence()
                            && (control.up_mode() == UpMode::Auto
                                || matches!(control.take_up_decision(), Some(UpDecision::Approve)))
                        {
                            ctap.u2f_grant_user_presence();
                            control.end_up_wait();
                        }
                    }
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
            Ok(RecvStatus::Timeout) => {
                let mut ctap = ctap_shared.lock().unwrap();
                if ctap.u2f_needs_user_presence()
                    && (control.up_mode() == UpMode::Auto
                        || matches!(control.take_up_decision(), Some(UpDecision::Approve)))
                {
                    ctap.u2f_grant_user_presence();
                }
            }
            Ok(RecvStatus::Received(UsbEndpoint::MainHid)) => {
                if let Some(desc) = describe_ctaphid_init_frame(&packet) {
                    active_req_desc = Some((desc, Instant::now()));
                }
                let mut first_resp: Option<[u8; 64]> = None;
                let mut send_failed = false;

                let snap_opt = {
                    let mut ctap = ctap_shared.lock().unwrap();
                    let out_packets: Vec<[u8; 64]> = ctap
                        .process_hid_packet(&packet, Transport::MainHid)
                        .collect();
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
                            send_failed = true;
                            break;
                        }
                    }
                    if !send_failed && first_resp.is_some() {
                        Some(ctap.env().snapshot())
                    } else {
                        None
                    }
                };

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
                    if let Some(snap) = snap_opt {
                        control.update_snapshot(snap);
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
