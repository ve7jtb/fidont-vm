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

struct FfsEndpoints {
    _ep0: File,
    ep_out: File, // ep1: Host -> Device
    ep_in: File,  // ep2: Device -> Host
    ep_int: File, // ep3: Interrupt IN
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
        if gadget_script.exists() {
            match Command::new(gadget_script).arg("bind-udc").output() {
                Ok(out) if !out.status.success() => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    control.push_log(format!("[ccid] bind-udc warning: {}", stderr.trim()));
                }
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    if !stdout.trim().is_empty() {
                        control.push_log(format!("[ccid] {}", stdout.trim()));
                    }
                }
                Err(e) => {
                    control.push_log(format!("[ccid] Failed to invoke {}: {e}", gadget_script.display()));
                }
            }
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
            ep_int,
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

        loop {
            if control.shutdown.load(Ordering::Relaxed) {
                break;
            }
            if !ffs_dir.join("ep0").exists() {
                control.ccid_connected.store(false, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(400));
                continue;
            }

            let mut eps = match FfsEndpoints::open_and_init(&ffs_dir, &gadget_script, &control) {
                Ok(e) => {
                    control.ccid_connected.store(true, Ordering::Relaxed);
                    control.push_log(format!(
                        "[ccid] FunctionFS CCID interface active at {}",
                        ffs_dir.display()
                    ));
                    // Best-effort notify slot 0 card present
                    let _ = e.ep_int.try_clone().and_then(|mut f| f.write_all(&RDR_TO_PC_NOTIFY_SLOT_CHANGE));
                    e
                }
                Err(_) => {
                    control.ccid_connected.store(false, Ordering::Relaxed);
                    thread::sleep(Duration::from_millis(500));
                    continue;
                }
            };

            accum.clear();

            loop {
                if control.shutdown.load(Ordering::Relaxed) {
                    return;
                }
                // Drain FunctionFS ep0 events (ENABLE/DISABLE/SUSPEND) so ep0 never stalls
                drain_ep0_events(&mut eps._ep0);

                let fd = eps.ep_out.as_raw_fd();
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, 200) };
                if rc == 0 {
                    continue;
                }
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    break;
                }

                match eps.ep_out.read(&mut rx_buf) {
                    Ok(0) => break,
                    Ok(n) => {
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
                            let reply = if msg_type == PC_TO_RDR_XFR_BLOCK && slot == 0 {
                                // Run XfrBlock on a scoped worker so synchronous (P1=0x00) CTAP2/CTAP1
                                // operations waiting up to 30s for a physical GPIO / Web UI touch emit
                                // periodic CCID Time Extension (bStatus=0x80) packets, drain ep0, and
                                // react immediately to PC_to_RDR_Abort / PC_to_RDR_IccPowerOff.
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
                                                drain_ep0_events(&mut eps._ep0);
                                                if let Ok(extra) = eps.ep_out.read(&mut rx_buf) {
                                                    if extra > 0 {
                                                        accum.extend_from_slice(&rx_buf[..extra]);
                                                        if accum.len() >= 10
                                                            && matches!(
                                                                accum[0],
                                                                PC_TO_RDR_ABORT
                                                                    | PC_TO_RDR_ICC_POWER_OFF
                                                            )
                                                            && control
                                                                .waiting_for_up
                                                                .load(Ordering::Relaxed)
                                                        {
                                                            control.cancel_up(
                                                                "CCID Abort/IccPowerOff",
                                                            );
                                                        }
                                                    }
                                                }
                                                let wtx = build_ccid_time_extension(slot, seq, 1);
                                                if write_bulk_in(&mut eps.ep_in, &wtx).is_err() {
                                                    link_broken = true;
                                                    if control
                                                        .waiting_for_up
                                                        .load(Ordering::Relaxed)
                                                    {
                                                        control.cancel_up("CCID USB disconnect");
                                                    }
                                                }
                                            }
                                            Err(RecvTimeoutError::Disconnected) => {
                                                link_broken = true;
                                                break Vec::new();
                                            }
                                        }
                                    }
                                })
                            } else {
                                engine.handle_ccid_message(&frame, &mut card_handler)
                            };

                            if link_broken || write_bulk_in(&mut eps.ep_in, &reply).is_err() {
                                accum.clear();
                                break;
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => break,
                }
            }

            control.ccid_connected.store(false, Ordering::Relaxed);
            card_handler.power_off();
            thread::sleep(Duration::from_millis(250));
        }
    })
}

fn drain_ep0_events(ep0: &mut File) {
    let mut ev_buf = [0u8; 48];
    while let Ok(n) = ep0.read(&mut ev_buf) {
        if n == 0 {
            break;
        }
    }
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
}
