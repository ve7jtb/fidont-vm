//! Persistent file-backed `wasefire_store::Storage` and `opensk::env::Env` for Raspberry Pi 5.

use crate::control::{AuthenticatorSnapshot, ControlState, PresenceOwner, UpDecision, UpMode};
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
use wasefire_store::{BufferOptions, BufferStorage, Storage, StorageIndex, Store, StoreUpdate};

/// Matches `src/env.rs` (`OPENSK_FIRMWARE_VERSION`).
pub const OPENSK_FIRMWARE_VERSION: u64 = 260;

const PAGE_SIZE: usize = 0x1000;
const NUM_PAGES: usize = 64; // 256 KiB persistent flash image (plenty for PQ certs + 150 RKs)
// Reserve a page for state changes, counters and sealing. Wasefire counts
// four-byte words. The estimate includes the record header and alignment.
const STORE_RESERVE: usize = PAGE_SIZE;
const ESTIMATED_RECORD_BYTES: usize = 768;
const STORE_BYTES: usize = PAGE_SIZE * NUM_PAGES;

// Reserved in the pinned Pi layout. Hash logical records, independent of
// compaction order. This detects damage, not intentional modification.
pub const IMAGE_RECORD: usize = 38;

// Resettable FIDOnt preferences, outside OpenSK credential and provisioning records.
pub(crate) const PQ_FORMAT: usize = 597;
pub(crate) const ENTERPRISE_FORMAT: usize = 598;
const _: () = assert!(keys::RESET_COMPLETION < PQ_FORMAT && ENTERPRISE_FORMAT < crate::credentials::ORDER_KEY);

fn image_record(store: &Store<BufferStorage>) -> std::io::Result<Vec<u8>> {
    use sha2::{Digest, Sha256};
    let mut header = b"FIDONT01".to_vec();
    header.extend_from_slice(&(store.storage().num_pages() as u32).to_le_bytes());
    let mut keys = Vec::new();
    for handle in store.iter().map_err(image_error)? {
        let key = handle.map_err(image_error)?.get_key();
        if key != IMAGE_RECORD {
            keys.push(key);
        }
    }
    keys.sort_unstable();
    let mut digest = Sha256::new();
    digest.update(&header);
    for key in keys {
        let bytes = store
            .find(key)
            .map_err(image_error)?
            .ok_or_else(|| image_error("missing record"))?;
        digest.update((key as u32).to_le_bytes());
        digest.update((bytes.len() as u32).to_le_bytes());
        digest.update(bytes);
    }
    header.extend_from_slice(&digest.finalize());
    Ok(header)
}
fn image_error(e: impl std::fmt::Debug) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("Pi image validation failed: {e:?}"),
    )
}
pub fn validate_image(store: &Store<BufferStorage>) -> std::io::Result<()> {
    if let Some(bytes) = store
        .find(keys::DISABLED_CREDENTIAL_ALGORITHMS)
        .map_err(image_error)?
    {
        if bytes.len() % 8 != 0 {
            return Err(image_error(
                "malformed disabled credential list; restore a valid store backup",
            ));
        }
        let disabled: Vec<_> = bytes
            .chunks_exact(8)
            .map(|v| i64::from_le_bytes(v.try_into().unwrap()))
            .collect();
        validate_credentials(&disabled).map_err(|_|image_error("no enabled credential algorithm; restore a store with at least one enabled algorithm"))?;
    }
    if let Some(bytes) = store
        .find(keys::DISABLED_PREVIEW_SIGN_ALGORITHMS)
        .map_err(image_error)?
        && bytes.len() % 8 != 0
    {
        return Err(image_error(
            "malformed disabled previewSign list; restore a valid store backup",
        ));
    }
    if let Some(bytes) = store
        .find(keys::RSA_PUBLIC_EXPONENT)
        .map_err(image_error)?
    {
        let valid = match bytes.len() {
            4 => matches!(
                u32::from_be_bytes(bytes[..4].try_into().unwrap()),
                3 | 17 | 65537 | 65539 | 65540
            ),
            6 => {
                matches!(
                    u32::from_be_bytes(bytes[..4].try_into().unwrap()),
                    3 | 17 | 65537 | 65539 | 65540
                ) && matches!(
                    u16::from_be_bytes(bytes[4..6].try_into().unwrap()),
                    0 | 2048 | 3072 | 4096
                )
            }
            _ => false,
        };
        if !valid {
            return Err(image_error("invalid RSA parameters"));
        }
    }
    for key in [PQ_FORMAT, ENTERPRISE_FORMAT] {
        if let Some(value) = store.find(key).map_err(image_error)? {
            let valid = match value.as_slice() {
                b"none" | b"mtc" | b"packed" => true,
                b"packed-self" | b"tpm" | b"tpm-es256" | b"tpm-rs256" => key == PQ_FORMAT,
                _ => false,
            };
            if !valid {
                return Err(image_error("invalid attestation default"));
            }
        }
    }
    match store.find(IMAGE_RECORD).map_err(image_error)? {
        Some(record) if record == image_record(store)? => Ok(()),
        None if matches!(store.storage().num_pages(), 16 | 32 | 64) => Ok(()),
        _ => Err(image_error(
            "unsupported version, geometry or checksum mismatch",
        )),
    }
}
pub fn seal_image(store: &mut Store<BufferStorage>) -> std::io::Result<()> {
    let record = image_record(store)?;
    if store.find(IMAGE_RECORD).map_err(image_error)?.as_ref() != Some(&record) {
        store.insert(IMAGE_RECORD, &record).map_err(image_error)?;
    }
    Ok(())
}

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

/// Minimum settle delay after `CTAPHID_KEEPALIVE(UPNEEDED)` when auto-approving over USB HID,
/// preventing back-to-back `KEEPALIVE` + `CBOR` writes from racing Chrome/VirtualHere HID readers.
const MIN_HID_AUTO_UP_DELAY_MS: u64 = 50;

pub struct PiUserPresence {
    control: Arc<ControlState>,
    hid: SharedHid,
    up_started: Option<Instant>,
    pub(crate) owner: PresenceOwner,
}

impl PiUserPresence {
    pub fn new(control: Arc<ControlState>, hid: SharedHid) -> Self {
        Self {
            control,
            hid,
            up_started: None,
            owner: PresenceOwner::Hid,
        }
    }
}

impl UserPresence for PiUserPresence {
    fn check_init(&mut self) {
        self.up_started = Some(Instant::now());
        self.control.begin_up_wait(self.owner);
    }

    fn wait_with_timeout(
        &mut self,
        packet: &mut [u8; 64],
        timeout_ms: usize,
    ) -> UserPresenceWaitResult {
        // Return control to OpenSK early enough to send UP_NEEDED with
        // headroom for Linux scheduling, USB polling and the next phase.
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.min(50) as u64);

        if self.control.up_mode() == UpMode::Auto {
            let check_decision = || match self.control.take_up_decision(self.owner) {
                Some(UpDecision::Approve) => {
                    self.control.record_event("UP approved");
                    Some(Ok((Ok(()), RecvStatus::Timeout)))
                }
                Some(UpDecision::Decline) => {
                    self.control.record_event("UP declined");
                    Some(Ok((Err(UserPresenceError::Declined), RecvStatus::Timeout)))
                }
                Some(UpDecision::Cancel) => {
                    self.control.record_event("UP cancelled");
                    Some(Ok((Err(UserPresenceError::Canceled), RecvStatus::Timeout)))
                }
                None => None,
            };
            if let Some(res) = check_decision() {
                return res;
            }
            let configured_ms = self.control.auto_delay_ms.load(Ordering::Relaxed);
            let effective_ms = if self.hid.is_connected() {
                configured_ms.max(MIN_HID_AUTO_UP_DELAY_MS)
            } else {
                configured_ms
            };
            let auto_delay = Duration::from_millis(effective_ms);
            let started = *self.up_started.get_or_insert_with(Instant::now);
            let target = started + auto_delay;
            if Instant::now() < target {
                let wait_until = target.min(deadline);
                while Instant::now() < wait_until {
                    if let Some(res) = check_decision() {
                        return res;
                    }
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
            if let Some(res) = check_decision() {
                return res;
            }
            if Instant::now() < target {
                return Ok((Err(UserPresenceError::Timeout), RecvStatus::Timeout));
            }
            self.control.record_event("UP auto-approved");
            return Ok((Ok(()), RecvStatus::Timeout));
        }

        // Interactive mode: poll both HID (for CTAPHID_CANCEL when connected) and ControlState (Web UI + GPIO).
        loop {
            match self.control.take_up_decision(self.owner) {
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
        self.up_started = None;
        self.control.end_up_wait(self.owner);
    }
}

struct StoreLock(fs::File);

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

pub struct PiEnv {
    store_lock: Option<Arc<StoreLock>>,
    disk_digest: std::cell::Cell<Option<[u8; 32]>>,
    rng: SystemRng,
    user_presence: PiUserPresence,
    store: Store<BufferStorage>,
    store_path: Option<PathBuf>,
    customization: CustomizationImpl,
    consumer: bool,
    factory_min_pin_length: u8,
    factory_always_uv: bool,
    clock: MonotonicClock,
    hid: SharedHid,
    control: Arc<ControlState>,
    credential_revision: u128,
    pub(crate) pending_provision: Option<vendor::PendingProvision>,
    soft_reset: bool,
}

impl PiEnv {
    pub fn new(
        store_path: Option<PathBuf>,
        hid: SharedHid,
        control: Arc<ControlState>,
    ) -> std::io::Result<Self> {
        let lock = store_path
            .as_deref()
            .map(crate::lock_store)
            .transpose()?
            .map(|f| Arc::new(StoreLock(f)));
        Self::load(store_path, hid, control, lock, true)
    }

    /// Normal daemon launches never initialize a missing image.
    pub fn open_existing(path: PathBuf, hid: SharedHid, control: Arc<ControlState>) -> std::io::Result<Self> {
        let lock = Arc::new(StoreLock(crate::lock_store(&path)?));
        Self::load(Some(path), hid, control, Some(lock), false)
    }

    pub(crate) fn ccid_session(&self) -> u64 {
        self.control.ccid_session.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn credential_revision(&self) -> u128 {
        self.credential_revision
    }

    pub fn discard_upload(&mut self) {
        self.pending_provision = None;
    }

    /// Reconstruct CTAP while retaining ownership across the handoff.
    pub fn reopen(&self) -> std::io::Result<Self> {
        if let Some(path) = &self.store_path {
            self.check_disk(path)?;
        }
        Self::load(self.store_path.clone(), self.hid.clone(), self.control.clone(), self.store_lock.clone(), false)
    }

    fn check_disk(&self, path: &Path) -> std::io::Result<()> {
        use sha2::{Digest, Sha256};
        if path.is_symlink() || self.disk_digest.get() != Some(Sha256::digest(fs::read(path)?).into()) {
            return Err(std::io::Error::other("store changed independently"));
        }
        Ok(())
    }

    fn load(store_path: Option<PathBuf>, hid: SharedHid, control: Arc<ControlState>,
            store_lock: Option<Arc<StoreLock>>, initialize: bool) -> std::io::Result<Self> {
        let (storage, digest) = load_buffer_storage(store_path.as_deref(), initialize)?;
        let store = Store::new(storage).map_err(|(err, _)| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("wasefire-store init failed: {err:?}"),
            )
        })?;

        validate_image(&store)?;
        let customization = DEFAULT_CUSTOMIZATION; // max_msg_size = 16,384 B (matches MDS3 statement & fits ML-DSA-87 + CTAP2_ERR_REQUEST_TOO_LARGE tests)

        let mut env = Self {
            store_lock,
            disk_digest: std::cell::Cell::new(digest),
            rng: SystemRng,
            user_presence: PiUserPresence::new(control.clone(), hid.clone()),
            store,
            store_path,
            customization,
            factory_min_pin_length: match std::env::var("FIDONT_FACTORY_MIN_PIN_LENGTH") {
                Err(std::env::VarError::NotPresent) => 4,
                value => value.ok().and_then(|s| s.parse::<u8>().ok())
                    .filter(|n| (4..=63).contains(n))
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput,
                        "FIDONT_FACTORY_MIN_PIN_LENGTH must be 4..63"))?,
            },
            factory_always_uv: match std::env::var("FIDONT_FACTORY_ALWAYS_UV") {
                Err(std::env::VarError::NotPresent) => false,
                Ok(v) if v == "false" => false,
                Ok(v) if v == "true" => true,
                _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,
                    "FIDONT_FACTORY_ALWAYS_UV must be true or false")),
            },
            consumer: match std::env::var("FIDONT_FACTORY_PROFILE") {
                Err(std::env::VarError::NotPresent) => false,
                Ok(value) if value == "enterprise" => false,
                Ok(value) if value == "consumer" => true,
                _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,
                    "FIDONT_FACTORY_PROFILE must be consumer or enterprise")),
            },
            clock: MonotonicClock::default(),
            hid,
            control,
            credential_revision: rand::random(),
            pending_provision: None,
            soft_reset: false,
        };
        if env.store_path.is_some() && digest.is_none() {
                seal_image(&mut env.store)?;
                env.flush_image(&env.store)?;
        }
        Ok(env)
    }

    /// Read the VM profile without persisting any startup changes to the image.
    pub fn offline_metadata(
        conformance: bool,
        store: Store<BufferStorage>,
        verified_issuer: Option<Vec<u8>>,
    ) -> std::io::Result<String> {
        validate_image(&store)?;
        let control = Arc::new(ControlState::new(
            UpMode::Interactive,
            0,
            false,
            PathBuf::new(),
        ));
        let mut env = Self::new(
            None,
            SharedHid::new(crate::hid::MemoryHidTransport::default()),
            control.clone(),
        )?;
        env.store = store;
        control.publish_authenticator(&mut opensk::Ctap::new(env), None);
        let state = control.committed_state();
        let info = state.get_info.ok_or_else(|| image_error("GetInfo unavailable"))?;
        let profile = verified_issuer
            .map(crate::attestation::BatchProfile::External)
            .unwrap_or(state.profile);
        if conformance {
            Ok(crate::metadata::conformance_metadata(info, &profile, &state.mtc))
        } else {
            Ok(crate::metadata::verified_metadata(&info, &profile, &state.mtc))
        }
    }

    /// OpenSK may perform several inserts and deletes per logical update. Only
    /// the completed image is made visible, and only after a successful rename.
    pub(crate) fn edit_image<T>(
        &mut self,
        edit: impl FnOnce(&mut StagedStore) -> CtapResult<T>,
    ) -> CtapResult<T> {
        self.pending_provision = None;
        let mut staged = StagedStore(self.store.clone(), false);
        let value = edit(&mut staged)?;
        if self.store_path.is_some() {
            seal_image(&mut staged.0)
                .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        }
        self.flush_image(&staged.0)
            .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        if staged.1 {
            // New token on each committed mutation, including delete/recreate.
            self.credential_revision = rand::random();
        }
        self.store = staged.0;
        Ok(value)
    }

    pub fn install_packed(
        &mut self,
        material: &crate::attestation::GeneratedPackedAttestation,
    ) -> CtapResult<()> {
        self.edit_image(|image| {
            crate::attestation::apply_packed_attestation_to_persist(image, material)
                .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
            crate::attestation::write_profile(image, material.config)
        })
    }

    /// Delete, disable or enable one stored credential in a single image
    /// transaction. Returns whether the store changed.
    pub fn manage_credential(
        &mut self,
        credential_id: &[u8],
        action: crate::credentials::CredentialAction,
    ) -> Result<bool, crate::credentials::CredentialError> {
        let max = self.customization.max_supported_resident_keys();
        let plan = crate::credentials::plan(&*self, credential_id, action, max)?;
        if plan.is_noop() {
            return Ok(false);
        }
        self.edit_image(|image| plan.apply(image))?;
        Ok(true)
    }

    fn decode_alg_list(&self, key: usize) -> CtapResult<Vec<i64>> {
        match self.store.find(key)? {
            Some(bytes) if bytes.len() % 8 != 0 => {
                Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)
            }
            Some(bytes) => Ok(bytes
                .chunks_exact(8)
                .map(|chunk| i64::from_le_bytes(chunk.try_into().unwrap()))
                .collect()),
            None if key == keys::DISABLED_CREDENTIAL_ALGORITHMS => {
                Ok(opensk::ctap::DEFAULT_DISABLED_CRED_ALGS.to_vec())
            }
            None => Ok(Vec::new()),
        }
    }

    /// Reads the currently persisted `(disabled_cred_algs, disabled_ps_algs)` directly from `store.bin`.
    pub fn read_persisted_algorithms(&self) -> (Vec<i64>, Vec<i64>) {
        let cred = self
            .decode_alg_list(keys::DISABLED_CREDENTIAL_ALGORITHMS)
            .unwrap_or_default();
        let ps = self
            .decode_alg_list(keys::DISABLED_PREVIEW_SIGN_ALGORITHMS)
            .unwrap_or_default();
        (cred, ps)
    }

    /// Stage both lists in one transaction. None preserves a key, Some(&[]) removes it.
    /// The live store remains untouched until the complete image has been installed.
    pub fn update_algorithms(
        &mut self,
        credential: Option<&[i64]>,
        preview_sign: Option<&[i64]>,
    ) -> CtapResult<()> {
        if let Some(algs) = credential {
            validate_credentials(algs)?;
        }
        let mut updates = Vec::with_capacity(2);
        for (key, list) in [
            (keys::DISABLED_CREDENTIAL_ALGORITHMS, credential),
            (keys::DISABLED_PREVIEW_SIGN_ALGORITHMS, preview_sign),
        ] {
            let Some(algs) = list else { continue };
            updates.push(if algs.is_empty() && key != keys::DISABLED_CREDENTIAL_ALGORITHMS {
                StoreUpdate::Remove { key }
            } else {
                let value: Vec<u8> = algs.iter().flat_map(|alg| alg.to_le_bytes()).collect();
                StoreUpdate::Insert { key, value }
            });
        }
        if updates.is_empty() {
            return Ok(());
        }
        let mut candidate = self.store.clone();
        candidate.transaction(&updates)?;
        if self.store_path.is_some() {
            seal_image(&mut candidate)
                .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        }
        self.flush_image(&candidate)
            .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        self.store = candidate;
        Ok(())
    }

    fn flush_image(&self, image: &Store<BufferStorage>) -> std::io::Result<()> {
        let Some(path) = &self.store_path else {
            return Ok(());
        };
        use sha2::{Digest, Sha256};
        let initial = self.disk_digest.get().is_none();
        let mut hash = Sha256::new();
        crate::publish_private(path, initial, |file| {
            let storage = image.storage();
            let total_pages = storage.num_pages();
            for page in 0..total_pages {
                let slice = storage
                    .read_slice(StorageIndex { page, byte: 0 }, PAGE_SIZE)
                    .map_err(|e| format!("storage read_slice page {page} failed: {e:?}"))?;
                hash.update(&slice);
                file.write_all(&slice).map_err(|e| e.to_string())?;
            }
            if !initial {
                self.check_disk(path).map_err(|e| e.to_string())?;
            }
            Ok(())
        })
        .map_err(std::io::Error::other)?;
        self.disk_digest.set(Some(hash.finalize().into()));
        Ok(())
    }

    fn free_store_bytes(&self) -> CtapResult<usize> {
        Ok(self.store.capacity()?.remaining() * 4)
    }

    fn tpm_aik_rsa(&self) -> Option<bool> {
        match self.find(PQ_FORMAT).ok().flatten().as_deref() {
            Some(b"tpm" | b"tpm-es256") => Some(false),
            Some(b"tpm-rs256") => Some(true),
            _ => None,
        }
    }

    fn format_policy(&self, enterprise: bool) -> opensk::ctap::preview_sign::SelectedAttestationFormat {
        use opensk::ctap::preview_sign::SelectedAttestationFormat::*;
        let key = if enterprise { ENTERPRISE_FORMAT } else { PQ_FORMAT };
        match self.find(key).ok().flatten().as_deref() {
            Some(b"mtc") => Mtc,
            Some(b"none") => NoneFormat,
            Some(b"packed-self") if !enterprise => PackedSelf,
            Some(b"tpm" | b"tpm-es256" | b"tpm-rs256") if !enterprise => Tpm,
            _ => Packed,
        }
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
            store_free_bytes: self.free_store_bytes().unwrap_or(0),
            remaining_credentials: max_resident_keys.saturating_sub(resident_keys)
                .min(self.credential_capacity().unwrap_or(0)),
            pin_set,
            pin_retries_remaining,
            max_pin_retries,
            min_pin_length,
            batch_cert_bytes,
            enterprise_cert_bytes,
            enterprise_enabled,
            consumer: self.consumer,
            factory_min_pin_length: self.factory_min_pin_length,
            factory_always_uv: self.factory_always_uv,
            pq_default: self.format_policy(false),
            tpm_aik_rsa: self.tpm_aik_rsa(),
            enterprise_default: self.format_policy(true),
            rsa_public_exponent: self.rsa_public_exponent().unwrap_or(65537),
            rsa_modulus_mode: self.rsa_modulus_mode().unwrap_or(0),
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

/// Check the on-disk image under the first-boot lock before creating an identity.
pub fn validate_first_boot(path: &Path) -> std::io::Result<()> {
    let (storage, _) = load_buffer_storage(Some(path), false)?;
    let store = Store::new(storage).map_err(|(err, _)| image_error(err))?;
    validate_image(&store)
}

fn load_buffer_storage(path: Option<&Path>, initialize: bool) -> std::io::Result<(BufferStorage, Option<[u8; 32]>)> {
    use sha2::{Digest, Sha256};
    let mut digest = None;
    let bytes = match path.map(fs::read).transpose() {
        Ok(Some(data)) => {
            if !(16 * PAGE_SIZE..=STORE_BYTES).contains(&data.len()) || data.len() % PAGE_SIZE != 0
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "invalid flash image length {} (original preserved)",
                        data.len()
                    ),
                ));
            }
            digest = Some(Sha256::digest(&data).into());
            data.into_boxed_slice()
        }
        Err(e) if !initialize || e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => vec![0xff; STORE_BYTES].into_boxed_slice(),
    };
    Ok((BufferStorage::new(bytes, buffer_options()), digest))
}

pub(crate) struct StagedStore(Store<BufferStorage>, bool);

impl Persist for StagedStore {
    fn find(&self, key: usize) -> CtapResult<Option<Vec<u8>>> {
        Ok(self.0.find(key)?)
    }
    fn insert(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
        self.1 |= crate::credentials::managed_slot(key);
        Ok(self.0.insert(key, value)?)
    }
    fn remove(&mut self, key: usize) -> CtapResult<()> {
        self.1 |= crate::credentials::managed_slot(key);
        Ok(self.0.remove(key)?)
    }
    fn iter(&self) -> CtapResult<PersistIter<'_>> {
        Ok(Box::new(self.0.iter()?.map(|handle| Ok(handle?.get_key()))))
    }
}

impl Persist for PiEnv {
    fn credential_order_floor(&self) -> CtapResult<u64> {
        if let Some(bytes) = self.find(crate::credentials::ORDER_KEY)? {
            return Ok(u64::from_le_bytes(bytes.try_into()
                .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?));
        }
        // Imported images predate the counter. Include hidden registrations
        // when seeding it, without changing any stored credential.
        Ok(crate::credentials::list(self)?.iter()
            .map(|c| c.creation_order).max().unwrap_or(0))
    }

    fn write_credential_bytes(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
        self.commit_credential_change(key, Some(value), None)
    }

    fn commit_credential_change(
        &mut self,
        key: usize,
        value: Option<&[u8]>,
        state: Option<[u8; 16]>,
    ) -> CtapResult<()> {
        if !keys::CREDENTIALS.contains(&key) {
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR);
        }
        let floor = self.credential_order_floor()?;
        self.edit_image(|image| {
            if let Some(bytes) = value {
                let order = crate::credentials::decode(bytes)
                    .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?
                    .creation_order;
                image.insert(key, bytes)?;
                image.insert(crate::credentials::ORDER_KEY, &floor.max(order).to_le_bytes())?;
            } else {
                image.remove_credential(key)?;
            }
            if let Some(state) = state {
                image.insert(keys::ENC_CRED_STORE_STATE, &state)?;
            }
            if value.is_some() && image.0.capacity()?.remaining() * 4 < STORE_RESERVE {
                return Err(Ctap2StatusCode::CTAP2_ERR_KEY_STORE_FULL);
            }
            Ok(())
        })
    }

    fn credential_capacity(&self) -> CtapResult<usize> {
        Ok(self.free_store_bytes()?.saturating_sub(STORE_RESERVE) / ESTIMATED_RECORD_BYTES)
    }

    fn reset(&mut self) -> CtapResult<()> {
        let minimum = self.factory_min_pin_length;
        let always_uv = self.factory_always_uv;
        self.edit_image(|image| {
            image.reset()?;
            image.set_min_pin_length(minimum)?;
            if always_uv {
                image.insert(keys::ALWAYS_UV, &[])?;
            }
            if image.iter_credentials()?.next().is_some() || image.pin_hash()?.is_some() {
                return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
            }
            Ok(())
        })
    }

    fn find(&self, key: usize) -> CtapResult<Option<Vec<u8>>> {
        // OpenSK discovers enterprise support through the provisioning ID.
        // Mask that ID and the active bit together without deleting key material.
        if self.consumer && matches!(key, keys::ENTERPRISE_ATTESTATION_ID | keys::ENTERPRISE_ATTESTATION) {
            return Ok(None);
        }
        Ok(self.store.find(key)?)
    }

    fn insert(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
        if keys::CREDENTIALS.contains(&key) {
            let old = self.store.find(key)?;
            let cost = |len: usize| 4 + len.next_multiple_of(4);
            let reclaimed = old.as_ref().map_or(0, |bytes| cost(bytes.len()));
            if cost(value.len()) > reclaimed
                && self.free_store_bytes()? < STORE_RESERVE + cost(value.len()) - reclaimed
            {
                return Err(Ctap2StatusCode::CTAP2_ERR_KEY_STORE_FULL);
            }
        }
        self.edit_image(|image| image.insert(key, value))
    }

    fn remove(&mut self, key: usize) -> CtapResult<()> {
        self.edit_image(|image| image.remove(key))
    }

    fn iter(&self) -> CtapResult<PersistIter<'_>> {
        Ok(Box::new(self.store.iter()?.map(|handle| match handle {
            Ok(handle) => Ok(handle.get_key()),
            Err(error) => Err(error.into()),
        })))
    }

    fn disabled_credential_algorithms(&self) -> CtapResult<Vec<i64>> {
        self.decode_alg_list(keys::DISABLED_CREDENTIAL_ALGORITHMS)
    }

    fn set_disabled_credential_algorithms(&mut self, algs: &[i64]) -> CtapResult<()> {
        self.update_algorithms(Some(algs), None)
    }

    fn disabled_preview_sign_algorithms(&self) -> CtapResult<Vec<i64>> {
        self.decode_alg_list(keys::DISABLED_PREVIEW_SIGN_ALGORITHMS)
    }

    fn set_disabled_preview_sign_algorithms(&mut self, algs: &[i64]) -> CtapResult<()> {
        self.update_algorithms(None, Some(algs))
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
    #[cfg(feature = "pq-batch-lab")]
    fn pq_packed_batch(&self) -> Option<opensk::api::persist::Attestation> {
        self.control.pq_batch.lock().unwrap().as_ref().map(|m| opensk::api::persist::Attestation {
            wrapped_private_key: m.ckey_bytes.clone(),
            certificate: m.leaf_cert_der.clone(),
        })
    }

    fn response_signature(&self, algorithm: i64, assertion_rp: Option<&[u8]>, signature: Vec<u8>) -> Vec<u8> {
        let mut signature=signature;
        self.control.negative.signature(algorithm,assertion_rp,&mut signature);
        self.control.signature_test.encode(algorithm, assertion_rp, signature)
    }

    fn response_auth_data_flags(
        &self,
        is_assertion: bool,
        rp_id_hash: Option<&[u8]>,
        flags: u8,
    ) -> u8 {
        let before_status = self.control.signature_test.status();
        let next = self
            .control
            .signature_test
            .auth_data_flags(is_assertion, rp_id_hash, flags);
        if next != flags {
            let stage = if is_assertion {
                "GetAssertion"
            } else {
                "MakeCredential"
            };
            let be = usize::from((next & 0x08) != 0);
            let bs = usize::from((next & 0x10) != 0);
            if before_status.starts_with("assert_be") || before_status.starts_with("reg_be") {
                self.control.record_event(&format!(
                    "BACKUP FLAG MUTATION (Negative Test): {stage} authData flags 0x{flags:02x} -> 0x{next:02x} (BE={be}, BS={bs}, mode={before_status})"
                ));
            } else {
                self.control.record_event(&format!(
                    "AUTH DATA FLAG MUTATION (Negative Test): {stage} authData flags 0x{flags:02x} -> 0x{next:02x} (mode={before_status})"
                ));
            }
        }
        next
    }

    fn response_sign_count(
        &self,
        is_assertion: bool,
        rp_id_hash: Option<&[u8]>,
        sign_count: u32,
    ) -> u32 {
        let before_status = self.control.signature_test.status();
        let next = self
            .control
            .signature_test
            .sign_count(is_assertion, rp_id_hash, sign_count);
        if next != sign_count || before_status.contains("counter_") {
            let stage = if is_assertion {
                "GetAssertion"
            } else {
                "MakeCredential"
            };
            if before_status.contains("counter_") {
                self.control.record_event(&format!(
                    "SIGN COUNT OVERRIDE (Negative Test): {stage} signCount {sign_count} -> {next} (mode={before_status})"
                ));
            }
        }
        next
    }

    fn response_auth_data(
        &self,
        is_assertion: bool,
        rp_id_hash: Option<&[u8]>,
        auth_data: Vec<u8>,
    ) -> Vec<u8> {
        let before_status = self.control.signature_test.status();
        let before_len = auth_data.len();
        let before_b0 = auth_data.first().copied();
        let next = self
            .control
            .signature_test
            .auth_data(is_assertion, rp_id_hash, auth_data);
        if next.len() != before_len || next.first().copied() != before_b0 {
            let stage = if is_assertion {
                "GetAssertion"
            } else {
                "MakeCredential"
            };
            self.control.record_event(&format!(
                "AUTH DATA MUTATION (Negative Test): {stage} authData {before_len} B -> {} B (mode={before_status})",
                next.len()
            ));
        }
        next
    }

    fn negative_packed_attestation(
        &self,
        rp_id_hash: &[u8],
    ) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
        let before_status = self.control.signature_test.status();
        let kind = self.control.signature_test.negative_x509(rp_id_hash)?;
        let aaguid = self.aaguid().ok()?;
        self.control.record_event(&format!(
            "NEGATIVE X.509 ATTESTATION (Negative Test): MakeCredential fmt=packed profile={kind:?} (mode={before_status})"
        ));
        Some(crate::attestation::generate_negative_packed_attestation(
            kind, &aaguid,
        ))
    }

    fn compress_ec_credential_public_key(&self, algorithm: i64, rp_id_hash: &[u8]) -> bool {
        let active = self.control.signature_test.compress_ec_public_key(rp_id_hash);
        if active {
            self.control.record_event(&format!(
                "WEBAUTHN VIOLATION (Negative Test): MakeCredential returning compressed EC2 public key (alg={algorithm}, y:bool) — violates WebAuthn §6.5.1.1 / CTAP2"
            ));
        }
        active
    }

    fn attestation_default(
        &self,
        enterprise: bool,
    ) -> Option<opensk::ctap::preview_sign::SelectedAttestationFormat> {
        Some(self.format_policy(enterprise))
    }

    fn tpm_attestation(&self) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
        let use_rsa = self.tpm_aik_rsa()?;
        let (key, x5c, _) = crate::attestation::tpm_aik_attestation(use_rsa);
        Some((key, x5c))
    }

    fn u2f_attestation(&self) -> Option<opensk::api::persist::Attestation> {
        let aaguid = self.aaguid().ok()?;
        crate::attestation::u2f_p256_attestation(&aaguid)
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_auto_up_approves_across_multiple_keepalive_slices() {
        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            220,
            false,
            PathBuf::from("/bin/false"),
        ));
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let mut up = PiUserPresence::new(control, hid);

        up.check_init();
        let mut pkt = [0u8; 64];
        let mut approved = false;
        let mut slices = 0;
        for _ in 0..8 {
            slices += 1;
            let (status, _) = up.wait_with_timeout(&mut pkt, 100).unwrap();
            if status.is_ok() {
                approved = true;
                break;
            }
        }
        up.check_complete();

        assert!(approved, "Auto-UP with 220ms delay must approve across shortened keepalive slices");
        assert!((2..=6).contains(&slices), "expected 2-6 slices, got {slices}");
    }

    #[cfg(unix)]
    #[test]
    fn test_persistent_store_and_scp_keys_preserve_0600_and_0700_dir() {
        use crate::scp::certs::ScpKeySeeds;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("fidont_perm_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store_path = dir.join("store.bin");
        let scp_path = dir.join("scp_keys.bin");

        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            50,
            false,
            PathBuf::from("/bin/false"),
        ));
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());

        // Create and reopen store — permissions must remain 0600 and dir 0700.
        let _env1 = PiEnv::new(Some(store_path.clone()), hid.clone(), control.clone()).unwrap();
        drop(_env1);
        let _env2 = PiEnv::new(Some(store_path.clone()), hid, control).unwrap();

        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        let store_mode = fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "state directory must be 0700");
        assert_eq!(store_mode, 0o600, "store.bin must remain 0600 after reopen");

        // Create and reload SCP keys — permissions must remain 0600.
        let _seeds1 = ScpKeySeeds::load_or_create(Some(&scp_path)).unwrap();
        let _seeds2 = ScpKeySeeds::load_or_create(Some(&scp_path)).unwrap();
        let scp_mode = fs::metadata(&scp_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(scp_mode, 0o600, "scp_keys.bin must be 0600");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reset_restores_always_uv_default_independently_of_enterprise() {
        let control = Arc::new(ControlState::new(UpMode::Auto, 50, false, PathBuf::from("/bin/false")));
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let mut ctap = opensk::Ctap::new(PiEnv::new(None, hid, control).unwrap());
        for consumer in [false, true] {
            ctap.env().consumer = consumer;
            for default in [true,false] {
                ctap.env().factory_always_uv = default;
                for _ in 0..2 {
                    ctap.env().reset().unwrap();
                    let info = ctap.get_info().unwrap();
                    let options = info.options.unwrap();
                    assert!(options.contains(&("alwaysUv".into(),default)));
                    assert!(options.contains(&("makeCredUvNotRqd".into(),!default)));
                    assert_eq!(info.versions.iter().any(|v|v == "U2F_V2"),!default);
                    ctap.env().toggle_always_uv().unwrap();
                    assert_eq!(ctap.env().has_always_uv().unwrap(),!default);
                }
            }
        }
    }

    #[test]
    fn raised_pin_minimum_survives_reopen_until_reset() {
        let dir = std::env::temp_dir().join(format!("fidont_minimum_{}", std::process::id()));
        let path = dir.join("store.bin");
        let open = || {
            let control = Arc::new(ControlState::new(UpMode::Auto, 50, false, PathBuf::from("/bin/false")));
            let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
            let mut env = PiEnv::new(Some(path.clone()), hid, control).unwrap();
            env.factory_min_pin_length = 8;
            env
        };
        {
            let mut env = open();
            env.reset().unwrap();
            assert_eq!(env.min_pin_length().unwrap(), Some(8));
            env.set_min_pin_length(14).unwrap();
        }
        let mut env = open();
        assert_eq!(env.min_pin_length().unwrap(), Some(14));
        env.reset().unwrap();
        drop(env);
        assert_eq!(open().min_pin_length().unwrap(), Some(8));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn factory_profile_controls_enterprise_support_across_reset() {
        use opensk::api::persist::Attestation;
        let control = Arc::new(ControlState::new(UpMode::Auto, 50, false, PathBuf::from("/bin/false")));
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let mut ctap = opensk::Ctap::new(PiEnv::new(None, hid, control).unwrap());
        ctap.env().consumer = false;
        ctap.env().set_attestation(AttestationId::Enterprise, Some(&Attestation {
            wrapped_private_key: vec![1;32], certificate: vec![1;64],
        })).unwrap();
        let check = |ctap: &mut opensk::Ctap<PiEnv>, expected: Option<bool>| {
            let info = ctap.get_info().unwrap();
            assert_eq!(info.options.unwrap().into_iter().find(|x| x.0 == "ep").map(|x|x.1),expected);
            assert_eq!(info.authenticator_config_commands.unwrap().contains(&1),expected.is_some());
        };
        check(&mut ctap,Some(false));
        ctap.env().enable_enterprise_attestation().unwrap();
        check(&mut ctap,Some(true));
        ctap.env().consumer = true;
        check(&mut ctap,None);
        assert!(ctap.env().enable_enterprise_attestation().is_err());
        ctap.env().consumer = false;
        check(&mut ctap,Some(true));
        ctap.env().reset().unwrap();
        check(&mut ctap,Some(false));
        ctap.env().enable_enterprise_attestation().unwrap();
        check(&mut ctap,Some(true));
    }

    #[test]
    fn test_requested_packed_attestation_does_not_alter_applied_metadata_before_commit() {
        use crate::attestation::{BatchKeyAlg, CertSigAlg, PackedAttestationConfig};

        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            50,
            false,
            PathBuf::from("/bin/false"),
        ));
        let initial = PackedAttestationConfig {
            batch_key: BatchKeyAlg::P521,
            cert_sig: CertSigAlg::Rsa4096,
        };
        let requested = PackedAttestationConfig {
            batch_key: BatchKeyAlg::MlDsa87,
            cert_sig: CertSigAlg::P256,
        };
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let mut ctap = opensk::Ctap::new(PiEnv::new(None, hid, control.clone()).unwrap());
        control.publish_authenticator(&mut ctap, Some(initial));
        let before_meta = control.mds3_metadata_json().unwrap();
        control.request_packed_attestation(requested);

        // Before provisioning succeeds, applied config and metadata must stay on `initial`.
        assert_eq!(control.packed_attestation(), initial);
        assert_eq!(control.pending_packed_attestation(), Some(requested));
        assert_eq!(control.mds3_metadata_json().unwrap(), before_meta);

        // After provisioning succeeds, promoting applied config updates metadata.
        let generated =
            crate::attestation::generate_packed_attestation(requested, &[0; 16]).unwrap();
        ctap.env().install_packed(&generated).unwrap();
        control.publish_authenticator(&mut ctap, Some(requested));
        let (id, _) = control.take_attestation().unwrap();
        control.finish_attestation(id, true);
        assert_eq!(control.packed_attestation(), requested);
        assert_eq!(control.pending_packed_attestation(), None);
        let after = control.mds3_metadata_json().unwrap();
        assert!(before_meta.contains("Self-attestation"));
        assert!(!before_meta.contains("basic_full"));
        assert!(!before_meta.contains(initial.cert_sig.label()));
        assert!(after.contains(requested.cert_sig.label()));
        assert!(after.contains(requested.batch_key.label()));
    }

    #[test]
    fn test_committed_snapshot_isolates_pending_algorithm_changes_until_commit() {
        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            50,
            false,
            PathBuf::from("/bin/false"),
        ));
        let before_algs_json = control.algorithms_json();

        // Request disabling ES256 (-7) without committing yet.
        control.set_algorithm_enabled("credential", -7, false).unwrap();
        assert!(control.has_pending_algorithms());
        assert_eq!(
            control.disabled_cred_algs(),
            opensk::ctap::DEFAULT_DISABLED_CRED_ALGS.to_vec()
        );
        assert_eq!(control.algorithms_json(), before_algs_json);

        // Commit the pending algorithm change atomically with snapshot + GetInfo.
        let (id, cred, ps) = control.take_algorithms((vec![], vec![])).unwrap();
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let mut ctap = opensk::Ctap::new(PiEnv::new(None, hid, control.clone()).unwrap());
        ctap.env()
            .update_algorithms(Some(&cred), Some(&ps))
            .unwrap();
        control.publish_authenticator(&mut ctap, None);

        assert_eq!(
            control.revision("algorithms", Some(id)).unwrap().1,
            "applying"
        );
        control.finish_algorithms(id, true);
        assert!(!control.has_pending_algorithms());
        assert_eq!(control.disabled_cred_algs(), vec![-7]);
        assert_ne!(control.algorithms_json(), before_algs_json);
    }

    #[test]
    fn test_failed_store_write_rolls_back_in_memory_store_and_get_info() {
        let dir = std::env::temp_dir().join(format!("fidont_tx_rollback_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store_path = dir.join("store.bin");

        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            50,
            false,
            PathBuf::from("/bin/false"),
        ));
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let env = PiEnv::new(Some(store_path.clone()), hid, control).unwrap();
        let mut ctap = opensk::Ctap::new(env);

        // Confirm ES256 (-7) is initially advertised in GetInfo
        let initial_algs: Vec<i64> = ctap
            .get_info()
            .unwrap()
            .algorithms
            .unwrap()
            .iter()
            .map(|p| p.alg as i64)
            .collect();
        assert!(initial_algs.contains(&-7));

        // Block the final atomic rename independently of the temporary name.
        let saved = store_path.with_extension("saved");
        fs::rename(&store_path, &saved).unwrap();
        fs::create_dir(&store_path).unwrap();
        let write_res = ctap
            .env()
            .persist()
            .set_disabled_credential_algorithms(&[-7]);
        fs::remove_dir(&store_path).unwrap();
        fs::rename(saved, &store_path).unwrap();

        assert!(write_res.is_err(), "write to read-only dir must fail");
        assert_eq!(
            ctap.env()
                .persist()
                .disabled_credential_algorithms()
                .unwrap(),
            opensk::ctap::DEFAULT_DISABLED_CRED_ALGS.to_vec(),
            "in-memory store must roll back on failed flush"
        );
        let after_algs: Vec<i64> = ctap
            .get_info()
            .unwrap()
            .algorithms
            .unwrap()
            .iter()
            .map(|p| p.alg as i64)
            .collect();
        assert!(
            after_algs.contains(&-7),
            "failed algorithm write must not affect live GetInfo"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rs1_disabled_by_default_and_toggleable_persists() {
        let dir = std::env::temp_dir().join(format!("fidont_rs1_default_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store_path = dir.join("store.bin");

        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            50,
            false,
            PathBuf::from("/bin/false"),
        ));
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let env = PiEnv::new(Some(store_path.clone()), hid, control.clone()).unwrap();
        let mut ctap = opensk::Ctap::new(env);

        // Fresh store: RS1 (-65535) is OFF by default, while PS256/PS384/PS512/RS384/RS512 are ON.
        let initial_algs: Vec<i64> = ctap
            .get_info()
            .unwrap()
            .algorithms
            .unwrap()
            .iter()
            .map(|p| p.alg as i64)
            .collect();
        assert!(!initial_algs.contains(&-65535), "RS1 must be off by default");
        for alg in [-37, -38, -39, -257, -258, -259] {
            assert!(
                initial_algs.contains(&alg),
                "RSA alg {alg} must be enabled by default"
            );
        }

        // Explicitly enable RS1 (empty disabled list) and verify it persists across reopen.
        ctap.env().update_algorithms(Some(&[]), None).unwrap();
        drop(ctap);

        let hid2 = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let env2 = PiEnv::new(Some(store_path), hid2, control).unwrap();
        let mut ctap2 = opensk::Ctap::new(env2);
        let reopened_algs: Vec<i64> = ctap2
            .get_info()
            .unwrap()
            .algorithms
            .unwrap()
            .iter()
            .map(|p| p.alg as i64)
            .collect();
        assert!(
            reopened_algs.contains(&-65535),
            "Explicitly enabled RS1 must stay enabled after reopening store"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rsa_public_exponent_65539_persists_and_generates_matching_cose_key() {
        use opensk::api::private_key::PrivateKey;
        use opensk::ctap::data_formats::SignatureAlgorithm;

        let dir = std::env::temp_dir().join(format!("fidont_rsa_exp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store_path = dir.join("store.bin");

        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            50,
            false,
            PathBuf::from("/bin/false"),
        ));
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let mut env = PiEnv::new(Some(store_path.clone()), hid, control.clone()).unwrap();

        assert_eq!(env.rsa_public_exponent().unwrap(), 65537);
        assert_eq!(env.snapshot().rsa_public_exponent, 65537);
        assert!(env.set_rsa_public_exponent(5).is_err());

        // Negative-test exponents 3, 17, and 65540 are accepted and persist.
        for neg_exp in [3u32, 17, 65540] {
            env.set_rsa_public_exponent(neg_exp).unwrap();
            assert_eq!(env.rsa_public_exponent().unwrap(), neg_exp);
            assert_eq!(env.snapshot().rsa_public_exponent, neg_exp);
        }

        env.set_rsa_public_exponent(65539).unwrap();
        assert_eq!(env.rsa_public_exponent().unwrap(), 65539);
        assert_eq!(env.snapshot().rsa_public_exponent, 65539);
        drop(env);

        let hid2 = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let mut env2 = PiEnv::new(Some(store_path), hid2, control.clone()).unwrap();
        assert_eq!(env2.rsa_public_exponent().unwrap(), 65539);

        let sk = PrivateKey::try_new(&mut env2, SignatureAlgorithm::Ps256).unwrap();
        let cbor_pk = sk_cbor::Value::from(sk.get_pub_key().unwrap())
            .extract_map()
            .unwrap();
        let e_val = cbor_pk
            .iter()
            .find(|(k, _)| *k == sk_cbor::cbor_int!(-2))
            .unwrap()
            .1
            .clone()
            .extract_byte_string()
            .unwrap();
        assert_eq!(e_val, vec![0x01, 0x00, 0x03]);

        // Export & re-import retains e=65539 even after switching config back to 65537.
        let exported = sk.to_cbor();
        env2.set_rsa_public_exponent(65537).unwrap();
        assert_eq!(env2.rsa_public_exponent().unwrap(), 65537);
        let sk_re = PrivateKey::<PiEnv>::from_cbor(exported).unwrap();
        let cbor_pk2 = sk_cbor::Value::from(sk_re.get_pub_key().unwrap())
            .extract_map()
            .unwrap();
        let e_val2 = cbor_pk2
            .iter()
            .find(|(k, _)| *k == sk_cbor::cbor_int!(-2))
            .unwrap()
            .1
            .clone()
            .extract_byte_string()
            .unwrap();
        assert_eq!(e_val2, vec![0x01, 0x00, 0x03]);

        // Verify RSA modulus mode defaults to paired (0) and persists across reopen.
        assert_eq!(env2.rsa_modulus_mode().unwrap(), 0);
        assert_eq!(env2.snapshot().rsa_modulus_mode, 0);
        assert!(env2.set_rsa_modulus_mode(1024).is_err());
        env2.set_rsa_modulus_mode(3072).unwrap();
        assert_eq!(env2.rsa_modulus_mode().unwrap(), 3072);
        drop(env2);

        let hid3 = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let env3 = PiEnv::new(Some(dir.join("store.bin")), hid3, control).unwrap();
        assert_eq!(env3.rsa_modulus_mode().unwrap(), 3072);
        assert_eq!(env3.rsa_public_exponent().unwrap(), 65537);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_corrupted_scp_key_file_returns_error_without_overwriting() {
        use crate::scp::certs::ScpKeySeeds;

        let dir = std::env::temp_dir().join(format!("fidont_corrupt_scp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let scp_path = dir.join("scp_keys.bin");
        let corrupt = b"corrupted-key-data";
        fs::write(&scp_path, corrupt).unwrap();

        let res = ScpKeySeeds::load_or_create(Some(&scp_path));
        assert!(res.is_err(), "corrupted SCP key file must return Err");
        assert_eq!(
            fs::read(&scp_path).unwrap(),
            corrupt,
            "corrupted SCP key file must not be silently overwritten"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_u2f_register_never_uses_mtc_and_verifies_p256_der_signature() {
        use opensk::api::persist::{Attestation, AttestationId, Persist};
        use opensk::ctap::mtc::{
            MtcAttestationFormat, MtcCertDescriptor, ProvisionedMtcAttestation,
        };
        use p256::ecdsa::{DerSignature, VerifyingKey, signature::Verifier};

        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            0,
            false,
            PathBuf::from("/bin/false"),
        ));
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let mut ctap = opensk::Ctap::new(PiEnv::new(None, hid, control).unwrap());
        let aaguid = ctap.env().aaguid().unwrap();

        // Provision an MTC container with a P-521 key (matching real Touchly2/VM store.bin).
        let mtc_cbor = ProvisionedMtcAttestation {
            format: MtcAttestationFormat::Mtc,
            cert: MtcCertDescriptor {
                ca_id: vec![0x01, 0x02, 0x03],
                serial: 42,
                not_before: 0,
                not_after: 253_402_300_799,
                firmware_version: None,
                mtc_proof: vec![],
            },
            x5c: None,
            classical_key: Some(vec![0x33; 66]),
            classical_x5c: Some(vec![0x30, 0x03, 0x01, 0x01, 0x00]),
            key_ref: false,
        }
        .to_bytes()
        .unwrap();
        ctap.env()
            .set_attestation(
                AttestationId::Batch,
                Some(&Attestation {
                    wrapped_private_key: vec![0x55; 32],
                    certificate: mtc_cbor,
                }),
            )
            .unwrap();

        // Also switch attestation mode to MTC / TPM / packed-self / none — U2F must ignore all of them.
        let expected_u2f = crate::attestation::u2f_p256_attestation(&aaguid).unwrap();

        for profile in ["mtc", "tpm-es256", "tpm-rs256", "packed-self", "none"] {
            ctap.env().insert(PQ_FORMAT, profile.as_bytes()).unwrap();

            let challenge = [0x11u8; 32];
            let application = [0x22u8; 32];
            let mut apdu = vec![0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x40];
            apdu.extend_from_slice(&challenge);
            apdu.extend_from_slice(&application);

            assert_eq!(
                ctap.process_ctap1_apdu(&apdu),
                Err(opensk::ctap::apdu::ApduStatusCode::SW_COND_USE_NOT_SATISFIED)
            );
            ctap.u2f_grant_user_presence();
            let resp = ctap
                .process_ctap1_apdu(&apdu)
                .unwrap_or_else(|e| panic!("U2F_REGISTER failed for profile {profile}: {e:?}"));

            assert_eq!(resp[0], 0x05, "missing U2F legacy byte for {profile}");
            let user_pk = &resp[1..66];
            assert_eq!(user_pk[0], 0x04);
            let kh_len = resp[66] as usize;
            let kh = &resp[67..67 + kh_len];
            let cert_start = 67 + kh_len;
            let cert = &resp[cert_start..cert_start + expected_u2f.certificate.len()];
            assert_eq!(cert[0], 0x30, "U2F cert must be X.509 DER for {profile}");
            assert_eq!(
                cert,
                expected_u2f.certificate.as_slice(),
                "U2F cert must match P-256 fallback for {profile}"
            );

            // Verify ECDSA P-256 SHA-256 signature over 0x00 || app || challenge || kh || user_pk
            let sig_der = &resp[cert_start + expected_u2f.certificate.len()..];
            let sig = DerSignature::from_bytes(sig_der)
                .expect("U2F signature must be valid DER ECDSA-P256");
            let sk = p256::ecdsa::SigningKey::from_slice(&expected_u2f.wrapped_private_key)
                .expect("valid P-256 key");
            let vk = VerifyingKey::from(&sk);
            let mut signed_data = Vec::with_capacity(1 + 32 + 32 + kh_len + 65);
            signed_data.push(0x00);
            signed_data.extend_from_slice(&application);
            signed_data.extend_from_slice(&challenge);
            signed_data.extend_from_slice(kh);
            signed_data.extend_from_slice(user_pk);
            vk.verify(&signed_data, &sig)
                .unwrap_or_else(|e| panic!("U2F ECDSA-P256 signature verify failed for {profile}: {e}"));
        }
    }
}

pub(crate) fn validate_credentials(disabled: &[i64]) -> CtapResult<()> {
    if opensk::ctap::SUPPORTED_CRED_PARAMS
        .iter()
        .all(|p| disabled.contains(&(p.alg as i64)))
    {
        return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
    }
    Ok(())
}

pub(crate) fn normalize_disabled(mut values: Vec<i64>, preview: bool) -> Result<Vec<i64>, String> {
    for &alg in &values {
        let known = if preview {
            opensk::ctap::preview_sign::SUPPORTED_PREVIEW_SIGN_ALGS.contains(&alg)
        } else {
            opensk::ctap::SUPPORTED_CRED_PARAMS
                .iter()
                .any(|p| p.alg as i64 == alg)
        };
        if !known {
            return Err(format!("Unsupported algorithm identifier {alg}"));
        }
    }
    values.sort_unstable();
    values.dedup();
    Ok(values)
}
