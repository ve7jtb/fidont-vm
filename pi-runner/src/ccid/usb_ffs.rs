//! Linux `FunctionFS` (`usb_f_fs`) CCID v1.10 USB gadget endpoint driver (`/dev/ffs-ccid/{ep0..ep3}`).
//! Writes Full-Speed + High-Speed USB descriptors (including the 54-byte CCID class descriptor),
//! binds the UDC via `fidont-usb-gadget.sh bind-udc`, and pumps bulk CCID frames.

use crate::ccid::ccid_proto::{
    CcidEngine, MAX_CCID_MESSAGE_LEN, PC_TO_RDR_ABORT, PC_TO_RDR_ICC_POWER_OFF,
    PC_TO_RDR_XFR_BLOCK, RDR_TO_PC_NOTIFY_SLOT_CHANGE, SmartCardCardHandler,
    build_ccid_time_extension,
};
use crate::control::ControlState;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const FUNCTIONFS_DESCRIPTORS_MAGIC_V2: u32 = 3;
const FUNCTIONFS_STRINGS_MAGIC: u32 = 2;
const FUNCTIONFS_HAS_FS_DESC: u32 = 1;
const FUNCTIONFS_HAS_HS_DESC: u32 = 2;
const FUNCTIONFS_HAS_SS_DESC: u32 = 4;

// Linux `enum usb_functionfs_event_type` (`<linux/usb/functionfs.h>`)
const FFS_EVENT_BIND: u8 = 0;
const FFS_EVENT_UNBIND: u8 = 1;
const FFS_EVENT_ENABLE: u8 = 2;
const FFS_EVENT_DISABLE: u8 = 3;
const FFS_EVENT_SETUP: u8 = 4;
const FFS_EVENT_SIZE: usize = 12;

/// Build the 54-byte USB Smart Card CCID Rev 1.10 class-specific descriptor (`bDescriptorType = 0x21`).
pub fn build_ccid_class_descriptor() -> [u8; 54] {
    let mut d = [0u8; 54];
    d[0] = 54; // bLength
    d[1] = 0x21; // bDescriptorType = CCID Smart Card Device Class
    d[2..4].copy_from_slice(&0x0110u16.to_le_bytes()); // bcdCCID = 1.10
    d[4] = 0x00; // bMaxSlotIndex = 0 (1 slot)
    d[5] = 0x07; // bVoltageSupport = 5.0V | 3.0V | 1.8V
    d[6..10].copy_from_slice(&0x0000_0002u32.to_le_bytes()); // dwProtocols = T=1
    d[10..14].copy_from_slice(&4000u32.to_le_bytes()); // dwDefaultClock = 4.0 MHz
    d[14..18].copy_from_slice(&4000u32.to_le_bytes()); // dwMaximumClock = 4.0 MHz
    d[18] = 0x00; // bNumClockSupported
    d[19..23].copy_from_slice(&307_200u32.to_le_bytes()); // dwDataRate = 307200 bps
    d[23..27].copy_from_slice(&307_200u32.to_le_bytes()); // dwMaxDataRate = 307200 bps
    d[27] = 0x00; // bNumDataRatesSupported
    d[28..32].copy_from_slice(&254u32.to_le_bytes()); // dwMaxIFSD = 254
    d[32..36].copy_from_slice(&0u32.to_le_bytes()); // dwSynchProtocols = none
    d[36..40].copy_from_slice(&0u32.to_le_bytes()); // dwMechanical = none
    // dwFeatures = 0x0004007E:
    //   0x02 auto param config from ATR | 0x04 auto activate | 0x08 auto voltage
    //   | 0x10 auto clock | 0x20 auto baud | 0x40 auto param negotiation
    //   | 0x00040000 Short and Extended APDU level exchange with CCID
    d[40..44].copy_from_slice(&0x0004_007Eu32.to_le_bytes());
    // dwMaxCCIDMessageLength = 10-byte header + 65536-byte Extended APDU = 65546
    d[44..48].copy_from_slice(&(MAX_CCID_MESSAGE_LEN as u32).to_le_bytes());
    d[48] = 0xFF; // bClassGetResponse = echo command class
    d[49] = 0xFF; // bClassEnvelope = echo command class
    d[50..52].copy_from_slice(&0u16.to_le_bytes()); // wLcdLayout = none
    d[52] = 0x00; // bPINSupport = none
    d[53] = 0x01; // bMaxCCIDBusySlots = 1
    d
}

fn build_speed_descriptors(bulk_max_pkt: u16, intr_interval: u8, with_ss_companion: bool) -> (u32, Vec<u8>) {
    let mut out = Vec::with_capacity(112);

    // 1. Interface Descriptor (9 bytes): bInterfaceClass = 0x0B (Chip/Smart Card)
    out.extend_from_slice(&[
        9,    // bLength
        0x04, // USB_DT_INTERFACE
        0,    // bInterfaceNumber (remapped by composite framework)
        0,    // bAlternateSetting
        3,    // bNumEndpoints (Bulk OUT, Bulk IN, Interrupt IN)
        0x0B, // bInterfaceClass = Smart Card (CCID)
        0x00, // bInterfaceSubClass
        0x00, // bInterfaceProtocol
        1,    // iInterface (FunctionFS string index 1)
    ]);

    // 2. CCID Class Descriptor (54 bytes)
    out.extend_from_slice(&build_ccid_class_descriptor());

    // 3. Endpoint 1: Bulk OUT (Host -> Authenticator, PC_to_RDR)
    out.push(7);
    out.push(0x05); // USB_DT_ENDPOINT
    out.push(0x01); // EP 1 OUT
    out.push(0x02); // Bulk
    out.extend_from_slice(&bulk_max_pkt.to_le_bytes());
    out.push(0x00);
    if with_ss_companion {
        out.extend_from_slice(&[6, 0x30, 0, 0, 0, 0]); // USB_DT_SS_ENDPOINT_COMP
    }

    // 4. Endpoint 2: Bulk IN (Authenticator -> Host, RDR_to_PC)
    out.push(7);
    out.push(0x05);
    out.push(0x82); // EP 2 IN
    out.push(0x02); // Bulk
    out.extend_from_slice(&bulk_max_pkt.to_le_bytes());
    out.push(0x00);
    if with_ss_companion {
        out.extend_from_slice(&[6, 0x30, 0, 0, 0, 0]);
    }

    // 5. Endpoint 3: Interrupt IN (Slot change notifications)
    out.push(7);
    out.push(0x05);
    out.push(0x83); // EP 3 IN
    out.push(0x03); // Interrupt
    out.extend_from_slice(&8u16.to_le_bytes());
    out.push(intr_interval);
    if with_ss_companion {
        out.extend_from_slice(&[6, 0x30, 0, 0, 8, 0]);
    }

    let desc_count = if with_ss_companion { 8 } else { 5 };
    (desc_count, out)
}

/// Build the complete `FUNCTIONFS_DESCRIPTORS_MAGIC_V2` payload (FS + HS + SS).
pub fn build_ffs_descriptors_v2() -> Vec<u8> {
    let (fs_count, fs_bytes) = build_speed_descriptors(64, 16, false);
    let (hs_count, hs_bytes) = build_speed_descriptors(512, 8, false);
    let (ss_count, ss_bytes) = build_speed_descriptors(1024, 8, true);

    let total_len = 24 + fs_bytes.len() + hs_bytes.len() + ss_bytes.len();
    let flags = FUNCTIONFS_HAS_FS_DESC | FUNCTIONFS_HAS_HS_DESC | FUNCTIONFS_HAS_SS_DESC;

    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(&FUNCTIONFS_DESCRIPTORS_MAGIC_V2.to_le_bytes());
    buf.extend_from_slice(&(total_len as u32).to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&fs_count.to_le_bytes());
    buf.extend_from_slice(&hs_count.to_le_bytes());
    buf.extend_from_slice(&ss_count.to_le_bytes());
    buf.extend_from_slice(&fs_bytes);
    buf.extend_from_slice(&hs_bytes);
    buf.extend_from_slice(&ss_bytes);
    debug_assert_eq!(buf.len(), total_len);
    buf
}

/// Build the `FUNCTIONFS_STRINGS_MAGIC` payload (`"FIDOnt CCID Smart Card"` for `en-US` `0x0409`).
pub fn build_ffs_strings() -> Vec<u8> {
    let iface_str = b"FIDOnt CCID Smart Card\0";
    let total_len = 16 + 2 + iface_str.len();
    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(&FUNCTIONFS_STRINGS_MAGIC.to_le_bytes());
    buf.extend_from_slice(&(total_len as u32).to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes()); // str_count = 1
    buf.extend_from_slice(&1u32.to_le_bytes()); // lang_count = 1
    buf.extend_from_slice(&0x0409u16.to_le_bytes()); // en-US
    buf.extend_from_slice(iface_str);
    debug_assert_eq!(buf.len(), total_len);
    buf
}

// FunctionFS synchronous writes wait for the host even with O_NONBLOCK.
// One native AIO context per enable keeps the bulk reader independent of
// interrupt polling. Dropping the context cancels/drains its single request
// before the next enable or before closing the FunctionFS descriptors.
struct SlotInterrupt {
    file: File,
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    context: libc::c_ulong,
}

impl SlotInterrupt {
    fn new(file: File) -> Self {
        Self {
            file,
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            context: 0,
        }
    }

    fn cancel(&mut self) {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        if self.context != 0 {
            // SAFETY: this object uniquely owns the kernel-created context.
            if unsafe { libc::syscall(libc::SYS_io_destroy, self.context) } == 0 {
                self.context = 0;
            } else {
                eprintln!("CCID interrupt teardown failed: {}", io::Error::last_os_error());
            }
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn notify(&mut self) -> io::Result<()> {
        self.cancel();
        if self.context != 0 {
            return Err(io::Error::other("previous slot notification still active"));
        }
        static MESSAGE: [u8; 2] = RDR_TO_PC_NOTIFY_SLOT_CHANGE;
        // SAFETY: io_setup takes a zeroed context; io_submit copies the
        // iocb synchronously. The payload has static lifetime and the file
        // stays open until io_destroy completes. No user callback is used.
        unsafe {
            if libc::syscall(libc::SYS_io_setup, 1usize, &mut self.context) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut cb: libc::iocb = std::mem::zeroed();
            cb.aio_lio_opcode = 1; // IOCB_CMD_PWRITE
            cb.aio_fildes = self.file.as_raw_fd() as u32;
            cb.aio_buf = MESSAGE.as_ptr() as u64;
            cb.aio_nbytes = MESSAGE.len() as u64;
            let list = [&mut cb as *mut libc::iocb];
            let n = libc::syscall(libc::SYS_io_submit, self.context, 1usize, list.as_ptr());
            if n != 1 {
                let err = if n < 0 { io::Error::last_os_error() } else { io::ErrorKind::WouldBlock.into() };
                self.cancel();
                return Err(err);
            }
        }
        Ok(())
    }

    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    fn notify(&mut self) -> io::Result<()> {
        let _ = (&self.file, RDR_TO_PC_NOTIFY_SLOT_CHANGE);
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl Drop for SlotInterrupt {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
#[test]
fn slot_interrupt_reenable_and_cancel() {
    use std::os::fd::FromRawFd;
    // SAFETY: a valid C string, and ownership of the new fd passes to File.
    let fd = unsafe { libc::memfd_create(c"slot-test".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0);
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut slot = SlotInterrupt::new(file.try_clone().unwrap());
    for _ in 0..2 {
        slot.notify().unwrap();
        assert_ne!(slot.context, 0);
        slot.cancel();
        slot.cancel();
        assert_eq!(slot.context, 0);
        let mut buf = [0; 2];
        std::io::Seek::rewind(&mut file).unwrap();
        file.read_exact(&mut buf).unwrap();
        assert_eq!(buf, RDR_TO_PC_NOTIFY_SLOT_CHANGE);
    }
}

struct FfsEndpoints {
    ep_int: SlotInterrupt, // drain before closing ep0
    _ep0: File,
    ep_out: File, // ep1: Host -> Device
    ep_in: File,  // ep2: Device -> Host
}

impl FfsEndpoints {
    fn open_and_init(ffs_dir: &Path, gadget_script: &Path, control: &ControlState) -> io::Result<Self> {
        let ep0_path = ffs_dir.join("ep0");
        let mut ep0 = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&ep0_path)?;

        let desc = build_ffs_descriptors_v2();
        ep0.write_all(&desc)?;
        let strings = build_ffs_strings();
        ep0.write_all(&strings)?;

        // Bind UDC now that ep0 descriptors are active and ep1..ep3 exist
        let out = Command::new(gadget_script).arg("bind-udc").output()?;
        if !out.status.success() {
            return Err(io::Error::other(format!("bind-udc failed ({}): {}", out.status,
                String::from_utf8_lossy(&out.stderr).trim())));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !stdout.trim().is_empty() {
            control.push_log(format!("[ccid] {}", stdout.trim()));
        }

        let ep_out = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(ffs_dir.join("ep1"))?;
        let ep_in = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(ffs_dir.join("ep2"))?;
        let ep_int = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(ffs_dir.join("ep3"))?;

        Ok(Self {
            _ep0: ep0,
            ep_out,
            ep_in,
            ep_int: SlotInterrupt::new(ep_int),
        })
    }
}

/// Spawn the background USB `FunctionFS` CCID daemon thread.
pub fn spawn_ccid_ffs_worker<H>(
    ffs_dir: PathBuf,
    gadget_script: PathBuf,
    control: Arc<ControlState>,
    mut card_handler: H,
) -> thread::JoinHandle<()>
where
    H: SmartCardCardHandler + Send + 'static,
{
    thread::spawn(move || {
        let mut engine = CcidEngine::default();
        let mut rx_buf = vec![0u8; MAX_CCID_MESSAGE_LEN];
        let mut accum: Vec<u8> = Vec::new();
        let mut last_init_err: Option<String> = None;

        loop {
            if control.shutdown.load(Ordering::Relaxed) {
                break;
            }
            if control.ccid_release_requested.load(Ordering::SeqCst) {
                control.ccid_connected.store(false, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(25));
                continue;
            }
            if !ffs_dir.join("ep0").exists() {
                control.ccid_connected.store(false, Ordering::Relaxed);
                last_init_err = None;
                thread::sleep(Duration::from_millis(250));
                continue;
            }

            // Reserve the endpoints before opening ep0. A concurrent mode
            // change must wait for initialization as well as active transfers.
            control.ccid_fds_open.store(true, Ordering::SeqCst);
            if control.ccid_release_requested.load(Ordering::SeqCst) {
                control.ccid_fds_open.store(false, Ordering::SeqCst);
                continue;
            }
            let mut eps = match FfsEndpoints::open_and_init(&ffs_dir, &gadget_script, &control) {
                Ok(e) => {
                    last_init_err = None;
                    control.ccid_connected.store(true, Ordering::Relaxed);
                    control.push_log(format!(
                        "[ccid] FunctionFS CCID interface active at {}",
                        ffs_dir.display()
                    ));
                    e
                }
                Err(err) => {
                    control.ccid_fds_open.store(false, Ordering::SeqCst);
                    control.ccid_connected.store(false, Ordering::Relaxed);
                    let msg = format!("{err}");
                    if last_init_err.as_deref() != Some(msg.as_str()) {
                        control.push_log(format!(
                            "[ccid] FunctionFS init failed at {}: {msg}",
                            ffs_dir.display()
                        ));
                        last_init_err = Some(msg);
                    }
                    thread::sleep(Duration::from_millis(400));
                    continue;
                }
            };

            accum.clear();
            engine.reset();
            let mut ep_enabled = false;
            control.ccid_host_enabled.store(false, Ordering::Relaxed);
            let mut abort_setup = None;

            loop {
                control.ccid_host_enabled.store(ep_enabled, Ordering::Relaxed);
                if control.shutdown.load(Ordering::Relaxed) {
                    reset_usb_session(&mut ep_enabled, &mut accum, &mut engine, &mut card_handler);
                    drop(eps);
                    control.ccid_host_enabled.store(false, Ordering::Relaxed);
                    control.ccid_connected.store(false, Ordering::Relaxed);
                    control.ccid_fds_open.store(false, Ordering::SeqCst);
                    return;
                }
                if control.ccid_release_requested.load(Ordering::SeqCst)
                    || !ffs_dir.join("ep1").exists()
                {
                    break;
                }
                // Handle FunctionFS ep0 events (ENABLE/DISABLE/SETUP) without ever closing ep0
                // on transient USB bus resets or host re-enumeration.
                match process_ep0_events(&control, &mut eps._ep0, &mut eps.ep_int, &mut abort_setup) {
                    Ep0Transition::Enabled => {
                        reset_usb_session(&mut ep_enabled, &mut accum, &mut engine, &mut card_handler);
                        ep_enabled = true;
                    }
                    Ep0Transition::Disabled => {
                        if ep_enabled || engine.is_powered() || !accum.is_empty() {
                            reset_usb_session(&mut ep_enabled, &mut accum, &mut engine, &mut card_handler);
                        }
                    }
                    Ep0Transition::None => {}
                }

                control.ccid_host_enabled.store(ep_enabled, Ordering::Relaxed);
                let fd = eps.ep_out.as_raw_fd();
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if rc == 0 {
                    continue;
                }
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    // Transient USB reset/disable: keep ep0 open so UDC does not disconnect!
                    reset_usb_session(&mut ep_enabled, &mut accum, &mut engine, &mut card_handler);
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                if (pfd.revents & libc::POLLNVAL) != 0 {
                    break;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP)) != 0 {
                    // USB endpoint temporarily disabled (e.g. during host enumeration/reset).
                    // Never drop ep0 here or Linux f_fs will tear down the whole gadget.
                    reset_usb_session(&mut ep_enabled, &mut accum, &mut engine, &mut card_handler);
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }

                if control.ccid_release_requested.load(Ordering::SeqCst) {
                    break;
                }
                match eps.ep_out.read(&mut rx_buf) {
                    Ok(0) => {
                        // Zero-length packet or temporary endpoint disable; keep ep0 open.
                        thread::sleep(Duration::from_millis(20));
                        continue;
                    }
                    Ok(n) => {
                        ep_enabled = true;
                        record_bus_event(&control, FFS_EVENT_ENABLE);
                        accum.extend_from_slice(&rx_buf[..n]);
                        // Check if full CCID frame (10 + dwLength) has arrived
                        while accum.len() >= 10 {
                            let dw_len = u32::from_le_bytes([
                                accum[1], accum[2], accum[3], accum[4],
                            ]) as usize;
                            let frame_len = 10usize.saturating_add(dw_len);
                            if frame_len > MAX_CCID_MESSAGE_LEN {
                                accum.clear();
                                break;
                            }
                            if accum.len() < frame_len {
                                break; // Wait for next bulk OUT transfer
                            }
                            let frame: Vec<u8> = accum.drain(..frame_len).collect();
                            let msg_type = frame[0];
                            let slot = frame[5];
                            let seq = frame[6];

                            let mut link_broken = false;
                            let mut re_enabled_during_xfer = false;
                            let reply = if msg_type == PC_TO_RDR_XFR_BLOCK && slot == 0 {
                                abort_setup = None;
                                // Run XfrBlock on a scoped worker so synchronous (P1=0x00) CTAP2/CTAP1
                                // operations waiting up to 30s for a physical GPIO / Web UI touch emit
                                // periodic CCID Time Extension (bStatus=0x80) packets, drain ep0, and
                                // react immediately to PC_to_RDR_Abort / PC_to_RDR_IccPowerOff / USB resets.
                                thread::scope(|s| {
                                    let (tx, rx) = mpsc::channel();
                                    let eng_ref = &mut engine;
                                    let card_ref = &mut card_handler;
                                    let frame_ref = &frame;
                                    s.spawn(move || {
                                        let r = eng_ref.handle_ccid_message(frame_ref, card_ref);
                                        let _ = tx.send(r);
                                    });
                                    loop {
                                        match rx.recv_timeout(Duration::from_millis(800)) {
                                            Ok(r) => break r,
                                            Err(RecvTimeoutError::Timeout) => {
                                                match process_ep0_events(
                                                    &control,
                                                    &mut eps._ep0,
                                                    &mut eps.ep_int,
                                                    &mut abort_setup,
                                                ) {
                                                    Ep0Transition::Disabled => {
                                                        link_broken = true;
                                                        re_enabled_during_xfer = false;
                                                        control.cancel_ccid("CCID USB disabled/reset");
                                                    }
                                                    Ep0Transition::Enabled => {
                                                        link_broken = true;
                                                        re_enabled_during_xfer = true;
                                                        control.cancel_ccid("CCID USB re-enabled");
                                                    }
                                                    Ep0Transition::None => {}
                                                }
                                                if link_broken {
                                                    continue;
                                                }
                                                if let Ok(extra) = eps.ep_out.read(&mut rx_buf) {
                                                    if extra > 0 {
                                                        accum.extend_from_slice(&rx_buf[..extra]);
                                                    }
                                                }
                                                if interrupts_transfer(
                                                    &accum,
                                                    slot,
                                                    seq,
                                                    abort_setup,
                                                ) {
                                                    control.cancel_ccid("CCID Abort/IccPowerOff");
                                                }
                                                let wtx = build_ccid_time_extension(slot, seq, 1);
                                                if write_bulk_in(&mut eps.ep_in, &wtx).is_err() {
                                                    link_broken = true;
                                                    control.cancel_ccid("CCID USB disconnect");
                                                }
                                            }
                                            Err(RecvTimeoutError::Disconnected) => {
                                                link_broken = true;
                                                break Vec::new();
                                            }
                                        }
                                    }
                                })
                            } else if msg_type == PC_TO_RDR_ABORT
                                && abort_setup.take() != Some((slot, seq))
                            {
                                engine.reject_abort(slot, seq)
                            } else {
                                engine.handle_ccid_message(&frame, &mut card_handler)
                            };

                            let failed=link_broken || write_bulk_in(&mut eps.ep_in, &reply).is_err();
                            let final_block=msg_type==PC_TO_RDR_XFR_BLOCK && matches!(reply.get(9),Some(0|2));
                            if failed || (final_block && !reply.get(reply.len().saturating_sub(2)).is_some_and(|&sw|sw==0x61)){
                                control.negative.written("ccid",!failed && reply.ends_with(&[0x90,0]));
                            }
                            if failed {
                                // USB reset/disable or Bulk IN failure: clear all transaction & session state
                                // while keeping ep0 (FunctionFS descriptors) open.
                                reset_usb_session(&mut ep_enabled, &mut accum, &mut engine, &mut card_handler);
                                if re_enabled_during_xfer {
                                    ep_enabled = true;
                                }
                                break;
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) if matches!(e.raw_os_error(), Some(libc::ESHUTDOWN | libc::EPIPE | libc::ENODEV | libc::EINTR)) => {
                        // Endpoint disabled during USB reset/re-enumeration: keep ep0 open.
                        reset_usb_session(&mut ep_enabled, &mut accum, &mut engine, &mut card_handler);
                        thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                    Err(_) => {
                        reset_usb_session(&mut ep_enabled, &mut accum, &mut engine, &mut card_handler);
                        thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                }
            }

            // Explicitly close ep0..ep3 BEFORE clearing `ccid_fds_open` so `umount` + `rmdir ffs.ccid0`
            // in `fidont-usb-gadget.sh` succeed synchronously without EBUSY.
            reset_usb_session(&mut ep_enabled, &mut accum, &mut engine, &mut card_handler);
            drop(eps);
            control.ccid_host_enabled.store(false, Ordering::Relaxed);
            control.ccid_connected.store(false, Ordering::Relaxed);
            control.ccid_fds_open.store(false, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(100));
        }
    })
}

/// Centralized USB disconnect / reset handler: clears partial bulk-OUT bytes,
/// resets `CcidEngine` power + chaining state, and powers off the smart-card session
/// while keeping FunctionFS `ep0` descriptors open.
fn reset_usb_session<H: SmartCardCardHandler>(
    ep_enabled: &mut bool,
    accum: &mut Vec<u8>,
    engine: &mut CcidEngine,
    card_handler: &mut H,
) {
    *ep_enabled = false;
    accum.clear();
    engine.reset();
    card_handler.power_off();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ep0Transition {
    None,
    Enabled,
    Disabled,
}

/// Reads all pending 12-byte `usb_functionfs_event` records from `ep0`, notifies `ep_int`
/// on `ENABLE`, and responds to CCID class `SETUP` control requests so macOS/Windows PC/SC
/// drivers never stall or reset the USB device.
fn interrupts_transfer(frame: &[u8], slot: u8, seq: u8, setup: Option<(u8, u8)>) -> bool {
    frame.len() >= 10
        && frame[1..5] == [0; 4]
        && frame[5] == slot
        && (frame[0] == PC_TO_RDR_ICC_POWER_OFF
            || (frame[0] == PC_TO_RDR_ABORT && frame[6] == seq && setup == Some((slot, seq))))
}

// A disabled interface can remain bound during host re-enumeration.
fn record_bus_event(control: &ControlState, event: u8) {
    match event {
        FFS_EVENT_BIND | FFS_EVENT_ENABLE => {
            control.ccid_connected.store(true, Ordering::Relaxed);
            control.ccid_host_enabled.store(event == FFS_EVENT_ENABLE, Ordering::Relaxed);
        }
        FFS_EVENT_UNBIND | FFS_EVENT_DISABLE => {
            control.ccid_host_enabled.store(false, Ordering::Relaxed);
            if event == FFS_EVENT_UNBIND {
                control.ccid_connected.store(false, Ordering::Relaxed);
            }
        }
        _ => {}
    }
}

fn process_ep0_events(
    control: &ControlState,
    ep0: &mut File,
    ep_int: &mut SlotInterrupt,
    abort_setup: &mut Option<(u8, u8)>,
) -> Ep0Transition {
    let mut ev_buf = [0u8; FFS_EVENT_SIZE * 4];
    let mut transition = Ep0Transition::None;
    while let Ok(n) = ep0.read(&mut ev_buf) {
        if n < FFS_EVENT_SIZE {
            break;
        }
        for chunk in ev_buf[..n].chunks_exact(FFS_EVENT_SIZE) {
            let ev_type = chunk[8];
            record_bus_event(control, ev_type);
            match ev_type {
                FFS_EVENT_ENABLE => {
                    *abort_setup = None;
                    transition = Ep0Transition::Enabled;
                    if let Err(err) = ep_int.notify() {
                        control.push_log(format!("[ccid] slot notification failed: {err}"));
                    }
                }
                FFS_EVENT_DISABLE | FFS_EVENT_UNBIND => {
                    *abort_setup = None;
                    ep_int.cancel();
                    transition = Ep0Transition::Disabled;
                }
                FFS_EVENT_SETUP => {
                    let bm_req_type = chunk[0];
                    let b_request = chunk[1];
                    let w_length = u16::from_le_bytes([chunk[6], chunk[7]]) as usize;
                    if bm_req_type == 0x21 && b_request == 1 && w_length == 0 {
                        *abort_setup = Some((chunk[2], chunk[3]));
                    }
                    let is_in = (bm_req_type & 0x80) != 0;
                    if is_in {
                        // CCID class-specific IN requests:
                        // 0x02 = GET_CLOCK_FREQUENCIES (4000 kHz), 0x03 = GET_DATA_RATES (307200 bps)
                        match b_request {
                            0x02 => {
                                let data = 4000u32.to_le_bytes();
                                let _ = ep0.write(&data[..w_length.min(data.len())]);
                            }
                            0x03 => {
                                let data = 307_200u32.to_le_bytes();
                                let _ = ep0.write(&data[..w_length.min(data.len())]);
                            }
                            _ => {
                                // In FunctionFS, read() on an IN SETUP halts/stalls EP0 cleanly.
                                let _ = ep0.read(&mut []);
                            }
                        }
                    } else if w_length == 0 {
                        // Zero-length OUT request (e.g. CCID ABORT 0x01): ACK status stage via 0-byte read.
                        let _ = ep0.read(&mut []);
                    } else {
                        let mut sink = vec![0u8; w_length.min(1024)];
                        let _ = ep0.read(&mut sink);
                    }
                }
                _ => {}
            }
        }
    }
    transition
}

fn write_bulk_in(ep_in: &mut File, mut data: &[u8]) -> io::Result<()> {
    let fd = ep_in.as_raw_fd();
    while !data.is_empty() {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 3000) };
        if rc <= 0 || (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "CCID bulk IN poll failed"));
        }
        match ep_in.write(data) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "CCID bulk IN write 0")),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_disable_preserves_binding_until_unbind() {
        let state = ControlState::new(crate::control::UpMode::Interactive, 0, false, PathBuf::new());
        for (event, bound, enabled) in [
            (FFS_EVENT_BIND, true, false), (FFS_EVENT_ENABLE, true, true),
            (FFS_EVENT_DISABLE, true, false), (FFS_EVENT_UNBIND, false, false),
            (FFS_EVENT_DISABLE, false, false), (FFS_EVENT_BIND, true, false),
            (FFS_EVENT_ENABLE, true, true),
        ] {
            record_bus_event(&state, event);
            assert_eq!(state.ccid_connected.load(Ordering::Relaxed), bound);
            assert_eq!(state.ccid_host_enabled.load(Ordering::Relaxed), enabled);
        }
    }

    #[test]
    fn failed_bind_cannot_initialize_endpoints() {
        let dir = std::env::temp_dir().join(format!("ffs-test-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        for n in 0..4 { File::create(dir.join(format!("ep{n}"))).unwrap(); }
        let state = ControlState::new(crate::control::UpMode::Interactive, 0, false, PathBuf::new());
        assert!(FfsEndpoints::open_and_init(&dir, Path::new("/usr/bin/false"), &state).is_err());
        assert!(FfsEndpoints::open_and_init(&dir, &dir.join("missing"), &state).is_err());
        assert!(FfsEndpoints::open_and_init(&dir, Path::new("/usr/bin/true"), &state).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_ccid_descriptor_and_ffs_v2_layout() {
        let ccid = build_ccid_class_descriptor();
        assert_eq!(ccid.len(), 54);
        assert_eq!(ccid[0], 54);
        assert_eq!(ccid[1], 0x21);

        let desc = build_ffs_descriptors_v2();
        let magic = u32::from_le_bytes(desc[0..4].try_into().unwrap());
        let len = u32::from_le_bytes(desc[4..8].try_into().unwrap()) as usize;
        assert_eq!(magic, FUNCTIONFS_DESCRIPTORS_MAGIC_V2);
        assert_eq!(len, desc.len());

        let strings = build_ffs_strings();
        let s_magic = u32::from_le_bytes(strings[0..4].try_into().unwrap());
        let s_len = u32::from_le_bytes(strings[4..8].try_into().unwrap()) as usize;
        assert_eq!(s_magic, FUNCTIONFS_STRINGS_MAGIC);
        assert_eq!(s_len, strings.len());
    }

    #[test]
    fn abort_requires_matching_setup_slot_and_sequence() {
        let frame = [PC_TO_RDR_ABORT, 0, 0, 0, 0, 0, 7, 0, 0, 0];
        assert!(!interrupts_transfer(&frame, 0, 7, None));
        assert!(!interrupts_transfer(&frame, 0, 7, Some((1, 7))));
        assert!(!interrupts_transfer(&frame, 0, 8, Some((0, 7))));
        assert!(!interrupts_transfer(&frame, 0, 7, Some((0, 8))));
        assert!(interrupts_transfer(&frame, 0, 7, Some((0, 7))));
    }

    #[test]
    fn test_reset_usb_session_clears_engine_chaining_and_powers_off_card() {
        struct MockCard {
            power_offs: usize,
        }
        impl SmartCardCardHandler for MockCard {
            fn power_on(&mut self) {}
            fn power_off(&mut self) {
                self.power_offs += 1;
            }
            fn transceive_apdu(&mut self, _capdu: &[u8]) -> Vec<u8> {
                vec![0x90, 0x00]
            }
        }

        let mut engine = CcidEngine::default();
        let mut card = MockCard { power_offs: 0 };
        // Power on slot 0 and start a chained XfrBlock (wLevelParameter = 0x0001)
        let pwr = [0x62, 0, 0, 0, 0, 0, 1, 0, 0, 0];
        let _ = engine.handle_ccid_message(&pwr, &mut card);
        assert!(engine.is_powered());
        let mut partial_xfr = vec![0x6F, 4, 0, 0, 0, 0, 2, 0, 0x01, 0x00];
        partial_xfr.extend_from_slice(&[0x00, 0xA4, 0x04, 0x00]);
        let _ = engine.handle_ccid_message(&partial_xfr, &mut card);

        let mut ep_enabled = true;
        let mut accum = vec![0x6F, 0x01, 0x02];
        reset_usb_session(&mut ep_enabled, &mut accum, &mut engine, &mut card);

        assert!(!ep_enabled);
        assert!(accum.is_empty());
        assert!(!engine.is_powered());
        assert_eq!(card.power_offs, 1);
    }
}
