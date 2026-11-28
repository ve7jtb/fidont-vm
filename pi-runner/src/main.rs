//! Standalone FIDOn't (OpenSK CTAP 2.3) authenticator daemon for Raspberry Pi 5.

extern crate alloc;

mod control;
mod env;
mod gpio;
mod hid;
mod vendor;

use control::{ControlState, UpMode};
use env::PiEnv;
use gpio::GpioConfig;
use hid::{LinuxHidGadget, SharedHid};
use opensk::api::connection::{HidConnection, RecvStatus, UsbEndpoint};
use opensk::api::persist::Persist;
use opensk::env::Env;
use opensk::{Ctap, Transport};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct Args {
    hid_device: PathBuf,
    store_path: PathBuf,
    up_mode: UpMode,
    auto_delay_ms: u64,
    http_addr: Option<String>,
    gpio_chip: Option<String>,
    gpio_pin: Option<u32>,
    led_pin: Option<u32>,
    gpio_active_low: bool,
    gadget_script: PathBuf,
    debug_ctap: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            hid_device: PathBuf::from("/dev/hidg0"),
            store_path: PathBuf::from("/var/lib/fidont/store.bin"),
            up_mode: UpMode::Interactive,
            auto_delay_ms: 0,
            http_addr: Some("0.0.0.0:8080".to_string()),
            gpio_chip: None,
            gpio_pin: Some(17), // Raspberry Pi 5 physical header pin 11 (BCM GPIO 17)
            led_pin: None,
            gpio_active_low: true,
            gadget_script: PathBuf::from("/usr/local/bin/fidont-usb-gadget.sh"),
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
            "--store" => args.store_path = PathBuf::from(next_val(&mut it, "--store")),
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
        "FIDOn't (OpenSK CTAP 2.3) standalone authenticator for Raspberry Pi 5\n\
         \n\
         USAGE:\n\
           fidont-pi [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --hid-device <PATH>       HID gadget device (default: /dev/hidg0)\n\
           --store <PATH>            Persistent flash store file (default: /var/lib/fidont/store.bin)\n\
           --up-mode <MODE>          'interactive' (Web UI + GPIO button) or 'auto' (default: interactive)\n\
           --auto-delay-ms <MS>      Delay before auto-approving UP in auto mode (default: 0)\n\
           --http-addr <ADDR|none>   Control Web UI / HTTP API bind address (default: 0.0.0.0:8080)\n\
           --gpio-pin <BCM|none>     Pi 5 BCM GPIO pin for touch button (default: 17 / Pin 11; 'none' to disable)\n\
           --gpio-chip <PATH>        Override GPIO chip path (default: auto-detect pinctrl-rp1)\n\
           --led-pin <BCM|none>      Optional BCM GPIO pin for status/wink LED (default: none)\n\
           --gpio-active-high        Treat GPIO button as active-high (default: active-low to GND with pull-up)\n\
           --gadget-script <PATH>    Path to fidont-usb-gadget.sh for power-cycle (default: /usr/local/bin/fidont-usb-gadget.sh)\n\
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
        return None; // Continuation frame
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

    let _http_handle = if let Some(addr) = args.http_addr.clone() {
        match control::spawn_http_server(addr, control.clone()) {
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

    let build_ctap = || {
        let env = PiEnv::new(Some(args.store_path.clone()), hid.clone(), control.clone())
            .expect("failed to initialize PiEnv / persistent store");
        control.update_snapshot(env.snapshot());
        Ctap::new(env)
    };

    let mut ctap = build_ctap();
    let mut had_connected = hid.is_connected();
    control.push_log(format!(
        "[fidont-pi] Ready (hid={}, store={}, up_mode={})",
        args.hid_device.display(),
        args.store_path.display(),
        args.up_mode.as_str()
    ));

    let mut active_req_desc: Option<(String, Instant)> = None;

    loop {
        if control.factory_reset_requested.swap(false, Ordering::SeqCst) {
            let _ = ctap.env().persist().reset();
            ctap = build_ctap();
            control.push_log("[fidont-pi] Completed credential & PIN factory reset (certs preserved)");
        }

        if control.cold_boot_requested.swap(false, Ordering::SeqCst) {
            control.push_log("[fidont-pi] Cold-booting OpenSK CTAP state (preserving flash store)");
            ctap = build_ctap();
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
                        ctap = build_ctap();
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
                    thread::sleep(Duration::from_millis(250));
                    continue;
                }
            }
        } else {
            had_connected = true;
            control.hid_connected.store(true, Ordering::Relaxed);
        }

        control
            .winking
            .store(ctap.should_wink(), Ordering::Relaxed);

        let mut packet = [0u8; 64];
        match hid.recv(&mut packet, 100) {
            Ok(RecvStatus::Timeout) => {
                if ctap.u2f_needs_user_presence() {
                    if control.up_mode() == UpMode::Auto
                        || matches!(
                            control.take_up_decision(),
                            Some(control::UpDecision::Approve)
                        )
                    {
                        ctap.u2f_grant_user_presence();
                    }
                }
            }
            Ok(RecvStatus::Received(UsbEndpoint::MainHid)) => {
                if let Some(desc) = describe_ctaphid_init_frame(&packet) {
                    active_req_desc = Some((desc, Instant::now()));
                }
                let mut first_resp: Option<[u8; 64]> = None;
                let mut send_failed = false;

                for send_packet in ctap.process_hid_packet(&packet, Transport::MainHid) {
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
                    if !send_failed {
                        control.update_snapshot(ctap.env().snapshot());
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
mod tests {
    use super::*;
    use crate::hid::MemoryHidTransport;

    fn make_init_packet(nonce: [u8; 8]) -> [u8; 64] {
        let mut pkt = [0u8; 64];
        pkt[0..4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        pkt[4] = 0x86; // CTAPHID_INIT
        pkt[5] = 0x00;
        pkt[6] = 0x08;
        pkt[7..15].copy_from_slice(&nonce);
        pkt
    }

    fn make_cbor_packet(cid: [u8; 4], payload: &[u8]) -> [u8; 64] {
        let mut pkt = [0u8; 64];
        pkt[0..4].copy_from_slice(&cid);
        pkt[4] = 0x90; // CTAPHID_CBOR
        pkt[5] = ((payload.len() >> 8) & 0xFF) as u8;
        pkt[6] = (payload.len() & 0xFF) as u8;
        pkt[7..7 + payload.len()].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn test_ctaphid_init_getinfo_and_snapshot() {
        let tmp_dir = std::env::temp_dir().join(format!("fidont_pi_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let store_path = tmp_dir.join("store.bin");

        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            0,
            true,
            PathBuf::from("/bin/true"),
        ));
        let hid = SharedHid::new(MemoryHidTransport::default());
        let env = PiEnv::new(Some(store_path.clone()), hid, control.clone()).unwrap();
        let snap = env.snapshot();
        assert_eq!(snap.firmware_version, 256);
        assert_eq!(snap.resident_keys, 0);
        assert!(!snap.pin_set);

        let mut ctap = Ctap::new(env);

        // 1. CTAPHID_INIT
        let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
        let resp: Vec<[u8; 64]> = ctap
            .process_hid_packet(&make_init_packet(nonce), Transport::MainHid)
            .collect();
        assert_eq!(resp.len(), 1);
        assert_eq!(resp[0][4], 0x86);
        let cid: [u8; 4] = resp[0][15..19].try_into().unwrap();

        // 2. CTAP2 authenticatorGetInfo (0x04)
        let get_info_resp: Vec<[u8; 64]> = ctap
            .process_hid_packet(&make_cbor_packet(cid, &[0x04]), Transport::MainHid)
            .collect();
        assert!(!get_info_resp.is_empty());
        assert_eq!(get_info_resp[0][7], 0x00);

        // 3. Verify debug log captured [opensk] output into ControlState ring buffer
        let logs = control.logs_json(0);
        assert!(logs.contains("[opensk]"));
        assert!(store_path.exists());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_interactive_up_approve() {
        let control = Arc::new(ControlState::new(
            UpMode::Interactive,
            0,
            false,
            PathBuf::from("/bin/true"),
        ));
        let hid = SharedHid::new(MemoryHidTransport::default());
        let env = PiEnv::new(None, hid, control.clone()).unwrap();
        let mut ctap = Ctap::new(env);

        let resp: Vec<[u8; 64]> = ctap
            .process_hid_packet(&make_init_packet([9; 8]), Transport::MainHid)
            .collect();
        let cid: [u8; 4] = resp[0][15..19].try_into().unwrap();

        let ctrl_bg = control.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            ctrl_bg.approve_up("test-gpio");
        });

        let reset_resp: Vec<[u8; 64]> = ctap
            .process_hid_packet(&make_cbor_packet(cid, &[0x07]), Transport::MainHid)
            .collect();
        assert_eq!(reset_resp.len(), 1);
        assert_eq!(reset_resp[0][7], 0x00);
    }
}
