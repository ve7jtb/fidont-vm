//! Persistent file-backed `wasefire_store::Storage` and `opensk::env::Env` for Raspberry Pi 5.

use crate::control::{AuthenticatorSnapshot, ControlState, UpDecision, UpMode};
use crate::hid::SharedHid;
use crate::vendor;
use opensk::api::clock::Clock;
use opensk::api::connection::{HidConnection, RecvStatus, UsbEndpoint};
use opensk::api::crypto::software_crypto::SoftwareCrypto;
use opensk::api::customization::{Customization, CustomizationImpl, DEFAULT_CUSTOMIZATION};
use opensk::api::key_store;
use opensk::api::persist::{keys, AttestationId, Persist, PersistIter};
use opensk::api::rng::Rng;
use opensk::api::user_presence::{UserPresence, UserPresenceError, UserPresenceWaitResult};
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use opensk::ctap::Channel;
use opensk::env::Env;
use rand::rngs::OsRng;
use rand_core::{CryptoRng, Error as RandError, RngCore};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use wasefire_store::{BufferOptions, BufferStorage, Storage, StorageIndex, Store};

/// Matches `src/env.rs` (`OPENSK_FIRMWARE_VERSION`).
pub const OPENSK_FIRMWARE_VERSION: u64 = 256;

const PAGE_SIZE: usize = 0x1000;
const NUM_PAGES: usize = 64; // 256 KiB persistent flash image (plenty for PQ certs + 150 RKs)
const STORE_BYTES: usize = PAGE_SIZE * NUM_PAGES;

pub struct SystemRng;

impl RngCore for SystemRng {
    fn next_u32(&mut self) -> u32 {
        OsRng.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        OsRng.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        OsRng.fill_bytes(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        OsRng.try_fill_bytes(dest)
    }
}

impl CryptoRng for SystemRng {}
impl Rng for SystemRng {}

#[derive(Clone, Debug)]
pub struct MonotonicTimer {
    deadline: Option<Instant>,
}

impl Default for MonotonicTimer {
    /// Per `opensk::api::clock::Clock`, a default Timer must return `true` for `is_elapsed`.
    fn default() -> Self {
        Self { deadline: None }
    }
}

#[derive(Clone, Debug)]
pub struct MonotonicClock {
    boot: Instant,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self {
            boot: Instant::now(),
        }
    }
}

impl Clock for MonotonicClock {
    type Timer = MonotonicTimer;

    fn make_timer(&mut self, milliseconds: usize) -> Self::Timer {
        MonotonicTimer {
            deadline: Some(Instant::now() + Duration::from_millis(milliseconds as u64)),
        }
    }

    fn is_elapsed(&mut self, timer: &Self::Timer) -> bool {
        match timer.deadline {
            None => true,
            Some(d) => Instant::now() >= d,
        }
    }

    fn timestamp_us(&mut self) -> usize {
        self.boot.elapsed().as_micros() as usize
    }
}

pub struct DebugWrite {
    enabled: bool,
    control: Arc<ControlState>,
    buf: String,
}

impl core::fmt::Write for DebugWrite {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.enabled {
            self.buf.push_str(s);
        }
        Ok(())
    }
}

impl Drop for DebugWrite {
    fn drop(&mut self) {
        if self.enabled && !self.buf.is_empty() {
            let trimmed = self.buf.trim_end();
            if !trimmed.is_empty() {
                for line in trimmed.lines() {
                    self.control.push_log(format!("[opensk] {line}"));
                }
            }
        }
    }
}

pub struct PiUserPresence {
    control: Arc<ControlState>,
    hid: SharedHid,
}

impl PiUserPresence {
    pub fn new(control: Arc<ControlState>, hid: SharedHid) -> Self {
        Self { control, hid }
    }
}

impl UserPresence for PiUserPresence {
    fn check_init(&mut self) {
        self.control.begin_up_wait();
    }

    fn wait_with_timeout(
        &mut self,
        packet: &mut [u8; 64],
        timeout_ms: usize,
    ) -> UserPresenceWaitResult {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);

        if self.control.up_mode() == UpMode::Auto {
            let auto_delay = Duration::from_millis(self.control.auto_delay_ms.load(Ordering::Relaxed));
            if !auto_delay.is_zero() {
                let target = Instant::now() + auto_delay;
                let wait_until = target.min(deadline);
                while Instant::now() < wait_until {
                    let rem_ms = wait_until
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .min(25) as usize;
                    if self.hid.is_connected() {
                        if let Ok(RecvStatus::Received(ep)) = self.hid.recv(packet, rem_ms.max(1)) {
                            return Ok((Err(UserPresenceError::Timeout), RecvStatus::Received(ep)));
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(rem_ms.max(1) as u64));
                    }
                }
            }
            if Instant::now() >= deadline && !auto_delay.is_zero() {
                return Ok((Err(UserPresenceError::Timeout), RecvStatus::Timeout));
            }
            self.control.record_event("UP auto-approved");
            return Ok((Ok(()), RecvStatus::Timeout));
        }

        // Interactive mode: poll both HID (for CTAPHID_CANCEL when connected) and ControlState (Web UI + GPIO).
        loop {
            match self.control.take_up_decision() {
                Some(UpDecision::Approve) => {
                    self.control.record_event("UP approved");
                    return Ok((Ok(()), RecvStatus::Timeout));
                }
                Some(UpDecision::Decline) => {
                    self.control.record_event("UP declined");
                    return Ok((Err(UserPresenceError::Declined), RecvStatus::Timeout));
                }
                Some(UpDecision::Cancel) => {
                    self.control.record_event("UP cancelled");
                    return Ok((Err(UserPresenceError::Canceled), RecvStatus::Timeout));
                }
                None => {}
            }

            let now = Instant::now();
            if now >= deadline {
                return Ok((Err(UserPresenceError::Timeout), RecvStatus::Timeout));
            }

            let slice_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .min(25) as usize;
            if self.hid.is_connected() {
                match self.hid.recv(packet, slice_ms.max(1)) {
                    Ok(RecvStatus::Received(ep)) => {
                        return Ok((Err(UserPresenceError::Timeout), RecvStatus::Received(ep)));
                    }
                    Ok(RecvStatus::Timeout) => {}
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(slice_ms.max(1) as u64));
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(slice_ms.max(1) as u64));
            }
        }
    }

    fn check_complete(&mut self) {
        self.control.end_up_wait();
    }
}

pub struct PiEnv {
    rng: SystemRng,
    user_presence: PiUserPresence,
    store: Store<BufferStorage>,
    store_path: Option<PathBuf>,
    customization: CustomizationImpl,
    clock: MonotonicClock,
    hid: SharedHid,
    control: Arc<ControlState>,
    soft_reset: bool,
}

impl PiEnv {
    pub fn new(
        store_path: Option<PathBuf>,
        hid: SharedHid,
        control: Arc<ControlState>,
    ) -> std::io::Result<Self> {
        let storage = load_buffer_storage(store_path.as_deref())?;
        let store = Store::new(storage).map_err(|(err, _)| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("wasefire-store init failed: {err:?}"),
            )
        })?;

        let customization = DEFAULT_CUSTOMIZATION; // max_msg_size = 16,384 B (matches MDS3 statement & fits ML-DSA-87 + CTAP2_ERR_REQUEST_TOO_LARGE tests)

        let mut env = Self {
            rng: SystemRng,
            user_presence: PiUserPresence::new(control.clone(), hid.clone()),
            store,
            store_path,
            customization,
            clock: MonotonicClock::default(),
            hid,
            control,
            soft_reset: false,
        };
        env.flush_store()?;
        Ok(env)
    }

    fn flush_store(&mut self) -> std::io::Result<()> {
        let Some(path) = &self.store_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp_path = path.with_extension("bin.tmp");
        {
            let mut file = fs::File::create(&tmp_path)?;
            let storage = self.store.storage();
            let total_pages = storage.num_pages();
            for page in 0..total_pages {
                let slice = storage
                    .read_slice(StorageIndex { page, byte: 0 }, PAGE_SIZE)
                    .map_err(|e| {
                        std::io::Error::new(
                            std::io::ErrorKind::Other,
                            format!("storage read_slice page {page} failed: {e:?}"),
                        )
                    })?;
                file.write_all(&slice)?;
            }
            file.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub fn snapshot(&self) -> AuthenticatorSnapshot {
        let aaguid = match self.find(keys::AAGUID) {
            Ok(Some(b)) if b.len() == 16 => format_uuid(&b),
            _ => "00000000-0000-0000-0000-000000000000".to_string(),
        };
        let resident_keys = self
            .iter_credentials()
            .map(|it| it.filter_map(Result::ok).count())
            .unwrap_or(0);
        let max_resident_keys = self.customization.max_supported_resident_keys();
        let pin_set = self.pin_hash().ok().flatten().is_some();
        let pin_fails = self.pin_fails().unwrap_or(0);
        let max_pin_retries = self.customization.max_pin_retries();
        let pin_retries_remaining = max_pin_retries.saturating_sub(pin_fails);
        let min_pin_length = self
            .min_pin_length()
            .ok()
            .flatten()
            .unwrap_or_else(|| self.customization.default_min_pin_length());
        let batch_cert_bytes = self
            .get_attestation(AttestationId::Batch)
            .ok()
            .flatten()
            .map(|a| a.certificate.len())
            .unwrap_or(0);
        let enterprise_cert_bytes = self
            .get_attestation(AttestationId::Enterprise)
            .ok()
            .flatten()
            .map(|a| a.certificate.len())
            .unwrap_or(0);
        let enterprise_enabled = self.enterprise_attestation().unwrap_or(false);
        let signature_counter = self.global_signature_counter().unwrap_or(1);

        AuthenticatorSnapshot {
            aaguid,
            firmware_version: OPENSK_FIRMWARE_VERSION,
            resident_keys,
            max_resident_keys,
            pin_set,
            pin_retries_remaining,
            max_pin_retries,
            min_pin_length,
            batch_cert_bytes,
            enterprise_cert_bytes,
            enterprise_enabled,
            signature_counter,
        }
    }

    #[allow(dead_code)]
    pub fn set_boots_after_soft_reset(&mut self, value: bool) {
        self.soft_reset = value;
    }
}

fn format_uuid(b: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn buffer_options() -> BufferOptions {
    BufferOptions {
        word_size: 4,
        page_size: PAGE_SIZE,
        max_word_writes: 2,
        max_page_erases: 10_000,
        strict_mode: false,
    }
}

fn load_buffer_storage(path: Option<&Path>) -> std::io::Result<BufferStorage> {
    let bytes = match path {
        Some(p) if p.exists() => {
            let mut data = fs::read(p)?;
            // Preserve valid existing store page counts (e.g. 32-page 128 KiB pre-provisioned stores)
            // so wasefire-store's circular page headers remain intact.
            if data.len() < 16 * PAGE_SIZE || data.len() % PAGE_SIZE != 0 {
                eprintln!(
                    "[fidont-pi] Store {} has invalid size {}; resizing to {}",
                    p.display(),
                    data.len(),
                    STORE_BYTES
                );
                data.resize(STORE_BYTES, 0xff);
            }
            data.into_boxed_slice()
        }
        _ => vec![0xff; STORE_BYTES].into_boxed_slice(),
    };
    Ok(BufferStorage::new(bytes, buffer_options()))
}

impl Persist for PiEnv {
    fn find(&self, key: usize) -> CtapResult<Option<Vec<u8>>> {
        Ok(self.store.find(key)?)
    }

    fn insert(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
        self.store.insert(key, value)?;
        self.flush_store()
            .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        Ok(())
    }

    fn remove(&mut self, key: usize) -> CtapResult<()> {
        self.store.remove(key)?;
        self.flush_store()
            .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        Ok(())
    }

    fn iter(&self) -> CtapResult<PersistIter<'_>> {
        Ok(Box::new(self.store.iter()?.map(|handle| match handle {
            Ok(handle) => Ok(handle.get_key()),
            Err(error) => Err(error.into()),
        })))
    }
}

impl HidConnection for PiEnv {
    fn send(&mut self, buf: &[u8; 64], endpoint: UsbEndpoint) -> CtapResult<()> {
        self.hid.send(buf, endpoint)
    }

    fn recv(&mut self, buf: &mut [u8; 64], timeout_ms: usize) -> CtapResult<RecvStatus> {
        self.hid.recv(buf, timeout_ms)
    }
}

impl key_store::Helper for PiEnv {}

impl Env for PiEnv {
    type Rng = SystemRng;
    type UserPresence = PiUserPresence;
    type Persist = Self;
    type KeyStore = Self;
    type Write = DebugWrite;
    type Customization = CustomizationImpl;
    type HidConnection = Self;
    type Clock = MonotonicClock;
    type Crypto = SoftwareCrypto;

    fn rng(&mut self) -> &mut Self::Rng {
        &mut self.rng
    }

    fn user_presence(&mut self) -> &mut Self::UserPresence {
        &mut self.user_presence
    }

    fn persist(&mut self) -> &mut Self::Persist {
        self
    }

    fn key_store(&mut self) -> &mut Self::KeyStore {
        self
    }

    fn clock(&mut self) -> &mut Self::Clock {
        &mut self.clock
    }

    fn write(&mut self) -> Self::Write {
        DebugWrite {
            enabled: self.control.debug_enabled.load(Ordering::Relaxed),
            control: self.control.clone(),
            buf: String::new(),
        }
    }

    fn customization(&self) -> &Self::Customization {
        &self.customization
    }

    fn hid_connection(&mut self) -> &mut Self::HidConnection {
        self
    }

    fn boots_after_soft_reset(&self) -> bool {
        self.soft_reset
    }

    fn firmware_version(&self) -> Option<u64> {
        Some(OPENSK_FIRMWARE_VERSION)
    }

    fn process_vendor_command(&mut self, bytes: &[u8], channel: Channel) -> Option<Vec<u8>> {
        vendor::process_vendor_command(self, bytes, channel)
    }
}
