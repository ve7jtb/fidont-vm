//! Linux host side only. Use the composite device on dummy_hcd, never a physical token.
use rand::RngCore;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

fn text(p: PathBuf) -> String {
    fs::read_to_string(p).unwrap_or_default().trim().to_owned()
}
fn one(dir: &str, check: impl Fn(&Path) -> bool) -> PathBuf {
    let found: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.path().canonicalize().ok())
        .filter(|p| check(p))
        .collect();
    assert_eq!(
        found.len(),
        1,
        "need one local simulated FIDOnt endpoint in {dir}"
    );
    found.into_iter().next().unwrap()
}
fn rw(p: impl AsRef<Path>) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(p)
        .expect("open simulated USB")
}
fn endpoint(hid: bool) -> File {
    let dev = one("/sys/bus/usb/devices", |p| {
        p.components()
            .any(|s| s.as_os_str().to_string_lossy().starts_with("dummy_hcd."))
            && text(p.join("idVendor")) == "18d1"
            && text(p.join("idProduct")) == "0239"
            && text(p.join("serial")) == "FIDONT-VM-0001"
    });
    if hid {
        let iface = dev.join(format!(
            "{}:1.0",
            dev.file_name().unwrap().to_str().unwrap()
        ));
        assert_eq!(text(iface.join("bInterfaceClass")), "03");
        let h = one("/sys/class/hidraw", |p| p.starts_with(&dev));
        rw(Path::new("/dev").join(h.file_name().unwrap()))
    } else {
        let iface = dev.join(format!(
            "{}:1.1",
            dev.file_name().unwrap().to_str().unwrap()
        ));
        assert_eq!(text(iface.join("bInterfaceClass")), "0b");
        assert!(iface.join("ep_85").is_dir());
        assert!(iface.join("ep_07").is_dir() && iface.join("ep_86").is_dir());
        let num = |s: &str| text(dev.join(s)).parse::<u16>().unwrap();
        let f = rw(format!(
            "/dev/bus/usb/{:03}/{:03}",
            num("busnum"),
            num("devnum")
        ));
        // USBDEVFS_CLAIMINTERFACE, Linux arm64 and x86_64.
        let i = 1u32;
        assert_eq!(
            unsafe { libc::ioctl(f.as_raw_fd(), 0x8004550f as libc::c_ulong, &i) },
            0,
            "CCID in use"
        );
        f
    }
}
fn next_sequence(seq: u8) -> u8 {
    (seq + 1) & 0x7f
}

#[test]
fn large_attestation_sequence_wraps() {
    let mut seq = 0;
    for index in 0..1110 {
        assert_eq!(seq as usize, index % 128);
        seq = next_sequence(seq);
    }
}

fn hid_msg(f: &mut File, cid: &[u8], cmd: u8, data: &[u8]) -> Vec<u8> {
    assert!(data.len() <= 7609);
    let mut packet = [0u8; 65];
    packet[1..5].copy_from_slice(cid);
    packet[5] = cmd;
    packet[6..8].copy_from_slice(&(data.len() as u16).to_be_bytes());
    let n = 57.min(data.len());
    packet[8..8 + n].copy_from_slice(&data[..n]);
    assert_eq!(f.write(&packet).unwrap(), 65);
    for (i, part) in data[n..].chunks(59).enumerate() {
        packet[5] = i as u8;
        packet[6..].fill(0);
        packet[6..6 + part.len()].copy_from_slice(part);
        assert_eq!(f.write(&packet).unwrap(), 65);
    }
    let end = Instant::now() + Duration::from_secs(45);
    let mut frame = || {
        let mut p = libc::pollfd {
            fd: f.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = end.saturating_duration_since(Instant::now()).as_millis() as i32;
        assert!(
            ms > 0 && unsafe { libc::poll(&mut p, 1, ms) } == 1,
            "HID deadline"
        );
        let mut r = [0u8; 64];
        assert_eq!(f.read(&mut r).unwrap(), 64);
        assert!(r.starts_with(cid));
        r
    };
    let first = loop {
        let r = frame();
        if r[4] != 0xbb {
            break r;
        }
        assert!(
            r[5..7] == [0, 1] && matches!(r[7], 1 | 2),
            "invalid keepalive"
        );
    };
    assert_eq!(first[4], cmd, "HID command");
    let length = u16::from_be_bytes([first[5], first[6]]) as usize;
    // The two-byte response length is authoritative. The FIDOnt sender
    // wraps continuation numbers at 128, including for large PQ certificates.
    let mut result = first[7..].to_vec();
    let mut seq = 0;
    while result.len() < length {
        let r = frame();
        assert_eq!(r[4], seq);
        seq = next_sequence(seq);
        result.extend_from_slice(&r[5..]);
    }
    result.truncate(length);
    result
}
// Record only transport metadata. No APDU, CBOR, credential or PIN bytes.
fn trace_command(bus: &str, data: &[u8], send: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    use fidont_pi::control::test_console;
    if std::env::var_os("FIDONT_DASHBOARD_JOB").is_none() {
        return send();
    }
    let command = data[0];
    test_console(&format!("{bus} tx {command} {}", data.len()));
    let start = Instant::now();
    let reply = send();
    let status = reply.first().copied().map(u16::from).unwrap_or(256);
    test_console(&format!("{bus} rx {command} {status} {} {}", reply.len(), start.elapsed().as_millis()));
    reply
}

fn hid(data: &[u8], pair: bool) -> Vec<u8> {
    let mut f = endpoint(true);
    let mut nonce = [0; 8];
    rand::thread_rng().fill_bytes(&mut nonce);
    let init = hid_msg(&mut f, &[255; 4], 0x86, &nonce);
    assert!(init.len() == 17 && init.starts_with(&nonce));
    let cid = &init[8..12];
    assert!(
        cid != [0; 4] && cid != [255; 4] && init[16] & 4 != 0,
        "invalid INIT"
    );
    if data == [4] {
        for n in [1, 57, 58, 64, 512, 1024] {
            let mut ping = vec![0; n];
            rand::thread_rng().fill_bytes(&mut ping);
            assert!(hid_msg(&mut f, cid, 0x81, &ping) == ping, "ping mismatch");
        }
    }
    let mut command = |req: &[u8]| trace_command("HID", req, || hid_msg(&mut f, cid, 0x90, req));
    let first = command(data);
    if pair {
        frame_pair(first, command(&[8]))
    } else {
        first
    }
}
fn frame_pair(first: Vec<u8>, next: Vec<u8>) -> Vec<u8> {
    [(first.len() as u32).to_be_bytes().to_vec(), first, next].concat()
}
#[repr(C)]
struct Bulk {
    ep: u32,
    len: u32,
    timeout: u32,
    buf: *mut u8,
}
fn bulk(f: &File, ep: u32, b: &mut [u8], end: Instant) -> usize {
    let mut req = Bulk {
        ep,
        len: b.len() as u32,
        timeout: end
            .saturating_duration_since(Instant::now())
            .as_millis()
            .clamp(1, 45000) as u32,
        buf: b.as_mut_ptr(),
    };
    // USBDEVFS_BULK. The slice remains live for the synchronous ioctl.
    let n = unsafe { libc::ioctl(f.as_raw_fd(), 0xc0185502 as libc::c_ulong, &mut req) };
    assert!(
        n >= 0,
        "CCID bulk ep {ep:#x}: {}",
        std::io::Error::last_os_error()
    );
    n as usize
}
fn ccid(data: &[u8], pair: bool, apdus: bool) -> Vec<u8> {
    let f = endpoint(false);
    std::thread::scope(|scope| {
        let (stop, done) = std::sync::mpsc::channel::<()>();
        scope.spawn(|| drain_notifications(&f, done));
        let result = ccid_exchange(&f, data, pair, apdus);
        drop(stop);
        result
    })
}
fn drain_notifications(f: &File, done: std::sync::mpsc::Receiver<()>) {
    while matches!(done.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)) {
        // FunctionFS may block the gadget's event loop on NotifySlotChange
        // until a host reader polls the interrupt endpoint. Drain every enable event.
        let mut notification = [0u8; 8];
        let mut poll = Bulk {
            ep: 0x85,
            len: 8,
            timeout: 250,
            buf: notification.as_mut_ptr(),
        };
        let count = unsafe { libc::ioctl(f.as_raw_fd(), 0xc0185502 as libc::c_ulong, &mut poll) };
        if count < 0 {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ETIMEDOUT),
                "CCID interrupt poll"
            );
        } else {
            assert!(
                count == 2 && notification[0] == 0x50,
                "unexpected CCID notification"
            );
        }
    }
}
fn complete(b: &[u8], seq: u8) -> bool {
    if b.len() < 10 {
        return false;
    }
    assert!(b[0] == 0x80 && b[5] == 0 && b[6] == seq);
    let size = u32::from_le_bytes(b[1..5].try_into().unwrap()) as usize + 10;
    assert!(
        size <= 65548 && b.len() <= size,
        "invalid CCID frame length"
    );
    b.len() == size
}
#[test]
fn fragments() {
    let mut b = [0x80, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0x90, 0];
    for n in 0..b.len() {
        assert!(!complete(&b[..n], 1));
    }
    assert!(complete(&b, 1));
    b[4] = 1;
    assert!(std::panic::catch_unwind(|| complete(&b, 1)).is_err());
}
fn ccid_exchange(f: &File, data: &[u8], pair: bool, apdus: bool) -> Vec<u8> {
    let mut seq = 0u8;
    let end = Instant::now() + Duration::from_secs(45);
    let mut transfer = |cmd: u8, data: &[u8]| {
        assert!(Instant::now() < end, "CCID exchange deadline");
        seq = seq.wrapping_add(1);
        let mut b = vec![cmd];
        b.extend_from_slice(&(data.len() as u32).to_le_bytes());
        b.extend_from_slice(&[0, seq, 0, 0, 0]);
        b.extend_from_slice(data);
        let start = Instant::now();

        assert_eq!(bulk(f, 7, &mut b, end), b.len());
        b.resize(65548, 0);
        loop {
            let mut n = 0;
            loop {
                assert!(Instant::now() < end, "CCID deadline seq={seq} read={n}");
                let received = bulk(f, 0x86, &mut b[n..], end);
                assert!(received > 0, "empty CCID fragment");
                n += received;
                if complete(&b[..n], seq) {
                    break;
                }
            }
            if b[7] == 0x80 {
                assert!(n == 10 && b[8] != 0 && b[9] == 0);
                continue;
            }
            eprintln!("CCID seq={seq} elapsed_ms={}", start.elapsed().as_millis());
            assert_eq!(&b[7..10], &[0, 0, 0], "CCID error or unexpected chaining");
            if cmd == 0x62 {
                let atr = &b[10..n];
                assert!(
                    atr.len() == 16
                        && atr.starts_with(b"\x3b\x89\x80\x31\xfe\x45FIDOntPQC")
                        && atr[1..].iter().fold(0, |a, b| a ^ b) == 0,
                    "invalid ATR"
                );
                return Vec::new();
            }
            return b[10..n].to_vec();
        }
    };
    transfer(0x62, &[]);
    let selected = transfer(
        0x6f,
        &[0, 164, 4, 0, 0, 0, 8, 0xa0, 0, 0, 6, 0x47, 0x2f, 0, 1, 0, 0],
    );
    assert_eq!(
        super::ccid_payload(&selected, false).unwrap().unwrap(),
        b"U2F_V2"
    );
    if apdus {
        // One length-prefixed APDU chain with a single card activation.
        let mut remaining = data;
        let mut result = Vec::new();
        while !remaining.is_empty() {
            let size = u16::from_be_bytes(remaining[..2].try_into().unwrap()) as usize;
            assert!(size >= 4 && size + 2 <= remaining.len());
            let reply = transfer(0x6f, &remaining[2..2 + size]);
            let reply = super::apdu_reply(reply, |cmd| transfer(0x6f, cmd));
            result.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            result.extend_from_slice(&reply);
            if !reply.ends_with(&[0x90, 0]) { break; }
            remaining = &remaining[2 + size..];
        }
        return result;
    }
    let mut command = |data: &[u8]| trace_command("CCID", data, || {
        let pollable = matches!(data[0], 1 | 2 | 8);
        let mut apdu = vec![128, 16, if pollable { 128 } else { 0 }, 0, 0];
        apdu.extend_from_slice(&(data.len() as u16).to_be_bytes());
        apdu.extend_from_slice(data);
        apdu.extend_from_slice(&[0, 0]);
        let mut reply = transfer(0x6f, &apdu);
        loop {
            if let Some(payload) = super::ccid_payload(&reply, pollable).expect("APDU status") {
                break payload.to_vec();
            }
            std::thread::sleep(Duration::from_millis(60));
            reply = transfer(0x6f, &[0x80, 0x11, 0, 0, 0, 0, 0]);
        }
    });
    let first = command(data);
    if pair {
        frame_pair(first, command(&[8]))
    } else {
        first
    }
}
pub fn exchange(bus: &str, request: &[u8]) -> Vec<u8> {
    exchange_inner(bus, request, false)
}
pub fn assertion_pair(bus: &str, request: &[u8]) -> Vec<u8> {
    assert_eq!(request.first(), Some(&2));
    exchange_inner(bus, request, true)
}
fn exchange_inner(bus: &str, request: &[u8], pair: bool) -> Vec<u8> {
    assert!(!request.is_empty() && request.len() <= 7609);
    let full = std::env::var("FIDONT_FULL_SUITE").as_deref() == Ok("1");
    let apdus = bus == "apdu";
    assert!(!apdus || full);
    if request != [4] || apdus {
        assert!(matches!(request[0], 1 | 2 | 6 | 7 | 10)
            || (full && (apdus || matches!(request[0], 4 | 8 | 9 | 11 | 12 | 13 | 65))));
        if full {
            assert_eq!(text("/run/fidont-dashboard-job".into()),
                format!("full {} both {}{}", match std::env::var("FIDONT_TEST_RUNNER").as_deref() {
                        Ok("reference")=>"reference", Ok("both")=>"both", Ok("rust")=>"rust", _=>panic!("invalid dashboard runner"),
                    },std::env::var("FIDONT_SESSION").unwrap(),
                    if super::settings::current() { " current" } else { "" }));
        }
        assert_eq!(std::env::var("FIDONT_FIXTURE").as_deref(), Ok("1"));
        let session = text("/run/fidont-qualification/session".into());
        assert!(session.len() == 36 && std::env::var("FIDONT_SESSION").unwrap() == session);
        assert_eq!(text("/run/fidont-qualification/status".into()), "running");
        let pid = text("/run/fidont-test/pid".into())
            .parse::<u32>()
            .expect("disposable fixture required");
        assert_eq!(
            fs::read_link(format!("/proc/{pid}/exe")).unwrap(),
            Path::new("./fidont-pi").canonicalize().unwrap()
        );
        let args = fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        let argv = args.split(|&b| b == 0).collect::<Vec<_>>();
        assert!(
            argv.windows(2)
                .any(|w| w[0] == b"--store" && w[1] == b"/run/fidont-test/store.bin")
        );
    }
    match bus {
        "hid" => hid(request, pair),
        "ccid" | "apdu" => ccid(request, pair, apdus),
        _ => panic!("unknown transport"),
    }
}
