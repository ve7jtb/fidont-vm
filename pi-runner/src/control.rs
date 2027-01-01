//! Shared authenticator control state + built-in HTTP dashboard, CTAP debug console,
//! and VirtualHere (:7575) + USB/IP (:3240) + Gadget transport controls.

use crate::attestation::{BatchKeyAlg, CertSigAlg, PackedAttestationConfig};
use crate::metadata::{cred_alg_meta, verified_metadata, MtcTrust};
use crate::credentials::{Access, CredentialAction, CredentialError, ManagedCredential};
use crate::touchly::TouchlyManager;
use opensk::ctap::response::AuthenticatorGetInfoResponse;
use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_LOG_LINES: usize = 500;

/// A single append keeps records from the fixture and USB clients separate.
pub fn test_console(event: &str) {
    if std::env::var_os("FIDONT_DASHBOARD_JOB").is_none() {
        return;
    }
    if let Ok(mut file) = fs::OpenOptions::new().append(true)
        .open("/run/fidont-qualification/console")
    {
        let line = format!("{} {event}\n", format_hms_ms());
        let _ = file.write_all(line.as_bytes());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UpMode {
    Interactive = 0,
    Auto = 1,
}

impl UpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            UpMode::Interactive => "interactive",
            UpMode::Auto => "auto",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "interactive" | "web" | "gpio" | "manual" => Some(UpMode::Interactive),
            "auto" => Some(UpMode::Auto),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CcidSecurityPolicy {
    Optional = 0,
    RequireScp = 1,
    RequireScp11b = 2,
    RequireExpPqc = 3,
}

impl CcidSecurityPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            CcidSecurityPolicy::Optional => "optional",
            CcidSecurityPolicy::RequireScp => "require-scp",
            CcidSecurityPolicy::RequireScp11b => "require-scp11b",
            CcidSecurityPolicy::RequireExpPqc => "require-exp-pqc",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "optional" | "allow-clear" | "any" => Some(CcidSecurityPolicy::Optional),
            "require-scp" | "scp" => Some(CcidSecurityPolicy::RequireScp),
            "require-scp11b" | "scp11b" | "scp11" => Some(CcidSecurityPolicy::RequireScp11b),
            "require-exp-pqc" | "exp-pqc" | "pqc" => Some(CcidSecurityPolicy::RequireExpPqc),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpDecision {
    Approve,
    Decline,
    Cancel,
}

/// CTAP2 waits are serialized by the CTAP mutex. CCID requests can be
/// cancelled before they own that mutex, so give them an ID at submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresenceOwner {
    Hid,
    Ccid(u64),
    HidU2f([u8; 4]),
    CcidU2f,
}

#[derive(Default)]
struct PresenceState {
    qualified_request: Option<(PresenceOwner, [u8; 32])>,
    next_id: u64,
    // Single smart-card slot. Removing an ID permanently cancels that request.
    ccid: Option<u64>,
    waiting: Option<PresenceOwner>,
    decision: Option<UpDecision>,
    request: Option<[u8; 32]>,
    legacy_decisions: VecDeque<(PresenceOwner, [u8; 32], Instant, UpDecision)>,
}

#[derive(Clone, Debug)]
pub struct AuthenticatorSnapshot {
    pub aaguid: String,
    pub firmware_version: u64,
    pub resident_keys: usize,
    pub max_resident_keys: usize,
    pub store_free_bytes: usize,
    pub remaining_credentials: usize,
    pub pin_set: bool,
    pub pin_retries_remaining: u8,
    pub max_pin_retries: u8,
    pub min_pin_length: u8,
    pub batch_cert_bytes: usize,
    pub enterprise_cert_bytes: usize,
    pub enterprise_enabled: bool,
    pub consumer: bool,
    pub factory_min_pin_length: u8,
    pub factory_always_uv: bool,
    pub pq_default: AttestationFormat,
    pub tpm_aik_rsa: Option<bool>,
    pub enterprise_default: AttestationFormat,
    pub rsa_public_exponent: u32,
    pub rsa_modulus_mode: u16,
    pub signature_counter: u32,
}

impl Default for AuthenticatorSnapshot {
    fn default() -> Self {
        Self {
            aaguid: "00000000-0000-0000-0000-000000000000".to_string(),
            firmware_version: crate::env::OPENSK_FIRMWARE_VERSION,
            resident_keys: 0,
            max_resident_keys: 150,
            store_free_bytes: 0,
            remaining_credentials: 0,
            pin_set: false,
            pin_retries_remaining: 8,
            max_pin_retries: 8,
            min_pin_length: 4,
            batch_cert_bytes: 0,
            enterprise_cert_bytes: 0,
            enterprise_enabled: false,
            consumer: false,
            factory_min_pin_length: 4,
            factory_always_uv: false,
            pq_default: AttestationFormat::Packed,
            tpm_aik_rsa: None,
            enterprise_default: AttestationFormat::Packed,
            rsa_public_exponent: 65537,
            rsa_modulus_mode: 0,
            signature_counter: 1,
        }
    }
}

pub struct LogRing {
    stream: u64,
    next_seq: u64,
    entries: VecDeque<(u64, String)>,
}

impl Default for LogRing {
    fn default() -> Self {
        Self {
            stream: rand::random(),
            next_seq: 1,
            entries: VecDeque::with_capacity(MAX_LOG_LINES),
        }
    }
}

struct CcidReleaseGuard<'a> {
    control: &'a ControlState,
}

impl Drop for CcidReleaseGuard<'_> {
    fn drop(&mut self) {
        self.control
            .ccid_release_requested
            .store(false, Ordering::SeqCst);
    }
}

type PersistAlgorithmsFn = Box<dyn Fn() -> Result<(), String> + Send + Sync>;
type ApplyPackedAttestationFn = Box<dyn Fn() -> Result<(), String> + Send + Sync>;
type ManageCredentialFn =
    Box<dyn Fn(&[u8], CredentialAction, u128) -> Result<bool, CredentialRequestError> + Send + Sync>;

/// Outcome of a dashboard credential action that did not change the store.
#[derive(Debug)]
pub enum CredentialRequestError {
    /// CTAP is processing a request, for example waiting for user presence.
    Busy,
    Unavailable,
    Refused(CredentialError),
}

/// One published view for dashboard and metadata readers. Only the CTAP owner writes it.
#[derive(Clone, Debug)]
pub struct CommittedAuthenticatorState {
    pub snapshot: AuthenticatorSnapshot,
    pub get_info: Option<AuthenticatorGetInfoResponse>,
    pub packed_attestation: PackedAttestationConfig,
    pub profile: crate::attestation::BatchProfile,
    pub(crate) mtc: MtcTrust,
    pub disabled_cred_algs: Vec<i64>,
    pub disabled_ps_algs: Vec<i64>,
    pub credential_revision: u128,
    pub credentials: Option<Arc<[ManagedCredential]>>,
}

impl Default for CommittedAuthenticatorState {
    fn default() -> Self {
        Self {
            snapshot: AuthenticatorSnapshot::default(),
            get_info: None,
            packed_attestation: PackedAttestationConfig::default(),
            profile: Default::default(),
            mtc: Default::default(),
            disabled_cred_algs: opensk::ctap::DEFAULT_DISABLED_CRED_ALGS.to_vec(),
            disabled_ps_algs: Vec::new(),
            credential_revision: 0,
            credentials: None,
        }
    }
}

/// Coalesce changes per field, never cache an untouched list from an earlier revision.
#[derive(Default, Clone, PartialEq)]
struct AlgorithmPatch {
    replace: Option<Vec<i64>>,
    toggles: std::collections::BTreeMap<i64, bool>,
}

impl AlgorithmPatch {
    fn apply(self, values: &mut Vec<i64>) {
        if let Some(new) = self.replace {
            *values = new;
        }
        for (alg, enabled) in self.toggles {
            if enabled {
                values.retain(|a| *a != alg);
            } else if !values.contains(&alg) {
                values.push(alg);
            }
        }
    }
}

/// One applying revision and one coalesced successor per setting.
/// Retain terminal outcomes so a polling client can distinguish failure from success.
#[derive(Default)]
struct Revisions {
    latest: u64,
    outcomes: std::collections::BTreeMap<u64, &'static str>,
}
impl Revisions {
    fn enqueue(&mut self) -> u64 {
        if self.outcomes.get(&self.latest) == Some(&"queued") {
            self.outcomes.insert(self.latest, "superseded");
        }
        self.append()
    }
    fn append(&mut self) -> u64 {
        // Randomize the initial counter so polling across restarts cannot
        // silently follow a recycled small ID. Keep it exact in JavaScript.
        if self.latest == 0 {
            self.latest = rand::random::<u64>() & ((1 << 52) - 1);
        }
        self.latest += 1;
        self.outcomes.insert(self.latest, "queued");
        if self.outcomes.len() > 64 {
            if let Some((&old, _)) = self
                .outcomes
                .iter()
                .find(|(_, v)| !matches!(**v, "applying" | "queued"))
            {
                self.outcomes.remove(&old);
            }
        }
        self.latest
    }
    fn applying(&mut self) -> u64 {
        self.outcomes.insert(self.latest, "applying");
        self.latest
    }
    fn finish(&mut self, id: u64, ok: bool) {
        self.outcomes
            .insert(id, if ok { "committed" } else { "failed" });
    }
}
#[derive(Default)]
struct AlgorithmQueue {
    revisions: Revisions,
    pending: Option<[AlgorithmPatch; 2]>,
    fields: std::collections::BTreeMap<(usize, Option<i64>), u64>,
    applying: Vec<u64>,
}
#[derive(Default)]
struct AttestationQueue {
    revisions: Revisions,
    pending: Option<PackedAttestationConfig>,
    applying: Option<PackedAttestationConfig>,
}

use opensk::ctap::preview_sign::SelectedAttestationFormat as AttestationFormat;

fn rsa_modulus_mode_name(mode: u16) -> &'static str {
    match mode {
        2048 => "2048",
        3072 => "3072",
        4096 => "4096",
        _ => "paired",
    }
}

fn parse_rsa_modulus_mode(value: &str) -> Option<u16> {
    match value.trim().to_ascii_lowercase().as_str() {
        "paired" | "0" => Some(0),
        "2048" => Some(2048),
        "3072" => Some(3072),
        "4096" => Some(4096),
        _ => None,
    }
}

fn parse_format(name: &str) -> Option<(AttestationFormat, &'static str)> {
    match name {
        "packed" => Some((AttestationFormat::Packed, "packed")),
        "packed-self" | "self" => Some((AttestationFormat::PackedSelf, "packed-self")),
        "tpm" | "tpm-es256" => Some((AttestationFormat::Tpm, "tpm-es256")),
        "tpm-rs256" => Some((AttestationFormat::Tpm, "tpm-rs256")),
        "none" => Some((AttestationFormat::NoneFormat, "none")),
        "mtc" => Some((AttestationFormat::Mtc, "mtc")),
        _ => None,
    }
}

fn format_name(value: AttestationFormat, tpm_aik_rsa: Option<bool>) -> &'static str {
    match value {
        AttestationFormat::Packed => "packed",
        AttestationFormat::PackedSelf => "packed-self",
        AttestationFormat::Tpm => {
            if tpm_aik_rsa == Some(true) {
                "tpm-rs256"
            } else {
                "tpm-es256"
            }
        }
        AttestationFormat::NoneFormat => "none",
        AttestationFormat::Mtc => "mtc",
    }
}

fn effective_batch_profile(
    state: &CommittedAuthenticatorState,
) -> &crate::attestation::BatchProfile {
    if state.snapshot.pq_default == AttestationFormat::PackedSelf {
        &crate::attestation::BatchProfile::Surrogate
    } else if state.snapshot.pq_default == AttestationFormat::Tpm {
        if state.snapshot.tpm_aik_rsa == Some(true) {
            &crate::attestation::BatchProfile::TpmRs256
        } else {
            &crate::attestation::BatchProfile::TpmEs256
        }
    } else {
        &state.profile
    }
}

pub struct ControlState {
    #[cfg(feature = "pq-batch-lab")]
    pub(crate) pq_batch: Mutex<Option<crate::attestation::GeneratedPackedAttestation>>,
    attestation_owner: Mutex<std::sync::Weak<Mutex<opensk::Ctap<crate::env::PiEnv>>>>,
    up_mode: AtomicU8,
    ccid_policy: AtomicU8,
    saved_ccid_policy: AtomicU8,
    pub ccid_allow_admin: AtomicBool,
    pub auto_delay_ms: AtomicU64,
    pub negative: crate::negative::Negative,
    pub signature_test: crate::signature_test::SignatureTest,
    pub debug_enabled: AtomicBool,
    pub waiting_for_up: AtomicBool,
    pub winking: AtomicBool,
    pub shutdown: AtomicBool,
    pub hid_connected: AtomicBool,
    pub ccid_connected: AtomicBool,
    pub ccid_host_enabled: AtomicBool,
    credential_access: Access,
    pub ccid_session: AtomicU64,
    pub ccid_release_requested: AtomicBool,
    pub ccid_fds_open: AtomicBool,
    pub usb_transition: Mutex<()>,
    pub cold_boot_requested: AtomicBool,
    pub factory_reset: Mutex<&'static str>,
    committed: Mutex<CommittedAuthenticatorState>,
    pending_algorithms: Mutex<AlgorithmQueue>,
    pending_packed_attestation: Mutex<AttestationQueue>,
    apply_packed_attestation_fn: Mutex<Option<ApplyPackedAttestationFn>>,
    manage_credential_fn: Mutex<Option<ManageCredentialFn>>,
    qualification: Option<String>,
    presence: Mutex<PresenceState>,
    last_event: Mutex<String>,
    active_scp: Mutex<String>,
    scp_trust_anchors_json: Mutex<String>,
    gpio_button_info: Mutex<Option<String>>,
    persist_algorithms_fn: Mutex<Option<PersistAlgorithmsFn>>,
    logs: Mutex<LogRing>,
    boot_instant: Instant,
    daemon_status: Mutex<Option<String>>,
    primary_ip: Mutex<String>,
    gadget_script: PathBuf,
    touchly: Mutex<Arc<TouchlyManager>>,
}

impl ControlState {
    pub fn new(up_mode: UpMode, auto_delay_ms: u64, debug_enabled: bool, gadget_script: PathBuf) -> Self {
        let touchly_mgr = Arc::new(TouchlyManager::new(None, gadget_script.clone()));
        Self {
            attestation_owner: Mutex::default(),
            up_mode: AtomicU8::new(up_mode as u8),
            ccid_policy: AtomicU8::new(CcidSecurityPolicy::Optional as u8),
            saved_ccid_policy: AtomicU8::new(CcidSecurityPolicy::Optional as u8),
            ccid_allow_admin: AtomicBool::new(false),
            auto_delay_ms: AtomicU64::new(auto_delay_ms),
            negative: Default::default(),
            signature_test: Default::default(),
            debug_enabled: AtomicBool::new(debug_enabled),
            waiting_for_up: AtomicBool::new(false),
            winking: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            hid_connected: AtomicBool::new(false),
            ccid_connected: AtomicBool::new(false),
            ccid_host_enabled: AtomicBool::new(false),
            credential_access: Access::Off,
            ccid_session: AtomicU64::new(0),
            ccid_release_requested: AtomicBool::new(false),
            ccid_fds_open: AtomicBool::new(false),
            usb_transition: Mutex::new(()),
            cold_boot_requested: AtomicBool::new(false),
            factory_reset: Mutex::new("idle"),
            committed: Mutex::new(CommittedAuthenticatorState::default()),
            pending_algorithms: Mutex::new(AlgorithmQueue::default()),
            #[cfg(feature = "pq-batch-lab")]
            pq_batch: Mutex::new(None),
            pending_packed_attestation: Mutex::new(AttestationQueue::default()),
            apply_packed_attestation_fn: Mutex::new(None),
            manage_credential_fn: Mutex::new(None),
            qualification: std::env::var("FIDONT_QUALIFICATION").ok()
                .filter(|v| v.len() == 32 && v.bytes().all(|c| c.is_ascii_hexdigit())),
            presence: Mutex::default(),
            last_event: Mutex::new("Started".to_string()),
            active_scp: Mutex::new("none".to_string()),
            scp_trust_anchors_json: Mutex::new("{}".to_string()),
            gpio_button_info: Mutex::new(None),
            persist_algorithms_fn: Mutex::new(None),
            logs: Mutex::new(LogRing::default()),
            boot_instant: Instant::now(),
            daemon_status: Mutex::new(None),
            primary_ip: Mutex::new("127.0.0.1".into()),
            gadget_script,
            touchly: Mutex::new(touchly_mgr),
        }
    }

    pub fn touchly(&self) -> Arc<TouchlyManager> {
        Arc::clone(&self.touchly.lock().unwrap())
    }

    pub fn set_touchly_dir(&self, dir: Option<PathBuf>) {
        *self.touchly.lock().unwrap() = Arc::new(TouchlyManager::new(dir, self.gadget_script.clone()));
    }

    pub fn committed_state(&self) -> CommittedAuthenticatorState {
        self.committed.lock().unwrap().clone()
    }

    /// Capture and publish before releasing the CTAP lock. Never accept a detached
    /// snapshot that could be applied after a newer operation has completed.
    pub fn publish_authenticator(
        &self,
        ctap: &mut opensk::Ctap<crate::env::PiEnv>,
        applied: Option<PackedAttestationConfig>,
    ) {
        let get_info = match ctap.get_info() {
            Ok(info) => Some(info),
            Err(err) => {
                self.push_log(format!("[metadata] GetInfo unavailable: {err:?}"));
                None
            }
        };
        let (disabled_cred_algs, disabled_ps_algs) = ctap.env().read_persisted_algorithms();
        let snapshot = ctap.env().snapshot();
        let profile = crate::attestation::read_profile(ctap.env());
        let mut mtc = self.committed.lock().unwrap().mtc.clone();
        mtc.refresh(ctap.env());
        let credential_revision = ctap.env().credential_revision();
        let credentials = if self.credential_access == Access::Off {
            None
        } else {
            let cached = {
                let state = self.committed.lock().unwrap();
                (credential_revision == state.credential_revision)
                    .then(|| state.credentials.clone()).flatten()
            };
            cached.or_else(|| match crate::credentials::list(ctap.env()) {
                Ok(entries) => Some(Arc::from(entries)),
                Err(err) => {
                    self.push_log(format!("[credentials] Cannot decode inventory: {err:?}"));
                    None
                }
            })
        };
        let mut state = self.committed.lock().unwrap();
        *state = CommittedAuthenticatorState {
            snapshot,
            get_info,
            packed_attestation: match &profile {
                crate::attestation::BatchProfile::Generated(cfg) => *cfg,
                _ => applied.unwrap_or(state.packed_attestation),
            },
            profile,
            mtc,
            disabled_cred_algs,
            disabled_ps_algs,
            credential_revision,
            credentials,
        };
    }

    fn edit_algorithms(
        &self,
        scope: usize,
        field: Option<i64>,
        edit: impl FnOnce(&mut AlgorithmPatch),
    ) -> Result<u64, String> {
        let mut queue = self.pending_algorithms.lock().unwrap();
        let mut patch = queue
            .pending
            .as_ref()
            .map(|p| p[scope].clone())
            .unwrap_or_default();
        edit(&mut patch);
        if scope == 0 {
            let mut disabled = self.disabled_cred_algs();
            patch.clone().apply(&mut disabled);
            crate::env::validate_credentials(&disabled)
                .map_err(|_| "Keep at least one credential algorithm enabled".to_string())?;
        }
        if let Some(current) = &queue.pending
            && current[scope] == patch
            && let Some(id) = queue.fields.get(&(scope, field))
        {
            return Ok(*id);
        }
        // A list/preset revision promises every field in its scope. Retain
        // it only if the toggle agrees with that exact replacement.
        let conflicts = field.is_some_and(|alg| {
            patch.replace.as_ref().is_some_and(|list| list.contains(&alg) == patch.toggles[&alg])
        });
        queue.pending.get_or_insert_with(Default::default)[scope] = patch;
        let AlgorithmQueue {
            fields, revisions, ..
        } = &mut *queue;
        fields.retain(|&(s, key), old| {
            if s == scope && (field.is_none() || field == key || (key.is_none() && conflicts)) {
                revisions.outcomes.insert(*old, "superseded");
                false
            } else {
                true
            }
        });
        let id = revisions.append();
        fields.insert((scope, field), id);
        Ok(id)
    }

    pub fn has_pending_algorithms(&self) -> bool {
        self.pending_algorithms.lock().unwrap().pending.is_some()
    }

    /// Only the CTAP owner may drain the queue. A later request starts a new
    /// batch, even when it has the same values as the one being committed.
    pub fn take_algorithms(
        &self,
        (mut cred, mut ps): (Vec<i64>, Vec<i64>),
    ) -> Option<(u64, Vec<i64>, Vec<i64>)> {
        let mut queue = self.pending_algorithms.lock().unwrap();
        let [credential, preview] = queue.pending.take()?;
        credential.apply(&mut cred);
        preview.apply(&mut ps);
        queue.applying = std::mem::take(&mut queue.fields).into_values().collect();
        let AlgorithmQueue {
            applying,
            revisions,
            ..
        } = &mut *queue;
        for &id in applying.iter() {
            revisions.outcomes.insert(id, "applying");
        }
        Some((revisions.latest, cred, ps))
    }

    pub fn finish_algorithms(&self, id: u64, ok: bool) {
        let mut queue = self.pending_algorithms.lock().unwrap();
        if queue.applying.contains(&id) {
            for revision in std::mem::take(&mut queue.applying) {
                queue.revisions.finish(revision, ok);
            }
        }
    }

    pub fn revision(&self, kind: &str, id: Option<u64>) -> Option<(u64, &'static str)> {
        let lookup = |r: &Revisions| {
            let id = id.unwrap_or(r.latest);
            r.outcomes.get(&id).map(|v| (id, *v))
        };
        match kind {
            "algorithms" => lookup(&self.pending_algorithms.lock().unwrap().revisions),
            "attestation" => lookup(&self.pending_packed_attestation.lock().unwrap().revisions),
            _ => None,
        }
    }

    fn update_reply(
        &self,
        kind: &str,
        id: u64,
        body: impl FnOnce() -> String,
    ) -> (&'static str, &'static str, String) {
        let status = self
            .revision(kind, Some(id))
            .map(|r| r.1)
            .unwrap_or("expired");
        let code = match status {
            "committed" => "200 OK",
            "failed" => "500 Internal Server Error",
            "queued" | "applying" => "202 Accepted",
            _ => "409 Conflict",
        };
        let json = if status == "committed" {
            body()
        } else {
            format!(
                r#"{{"kind":"{kind}","revision":{id},"state":"{status}","pending":{}}}"#,
                matches!(status, "queued" | "applying")
            )
        };
        (code, "application/json", json)
    }

    pub fn set_persist_algorithms_fn<F>(&self, f: F)
    where
        F: Fn() -> Result<(), String> + Send + Sync + 'static,
    {
        *self.persist_algorithms_fn.lock().unwrap() = Some(Box::new(f));
    }

    pub fn try_persist_algorithms(&self) -> Result<(), String> {
        if let Some(f) = self.persist_algorithms_fn.lock().unwrap().as_ref() {
            f()
        } else {
            Ok(())
        }
    }

    pub fn disabled_cred_algs(&self) -> Vec<i64> {
        self.committed.lock().unwrap().disabled_cred_algs.clone()
    }

    pub fn disabled_ps_algs(&self) -> Vec<i64> {
        self.committed.lock().unwrap().disabled_ps_algs.clone()
    }

    pub fn set_algorithm_enabled(
        &self,
        scope: &str,
        alg: i64,
        enabled: bool,
    ) -> Result<u64, String> {
        match scope {
            "credential" | "cred" => {
                let valid = opensk::ctap::SUPPORTED_CRED_PARAMS
                    .iter()
                    .any(|p| p.alg as i64 == alg);
                if !valid {
                    return Err(format!("Unknown credential COSE algorithm: {alg}"));
                }
                let id = self.edit_algorithms(0, Some(alg), |patch| {
                    patch.toggles.insert(alg, enabled);
                })?;
                self.record_event(&format!(
                    "Credential algorithm {} ({alg}) {}",
                    cred_alg_meta(alg).0,
                    if enabled { "ENABLED" } else { "DISABLED" }
                ));
                Ok(id)
            }
            "preview_sign" | "previewSign" | "ps" => {
                if !opensk::ctap::preview_sign::SUPPORTED_PREVIEW_SIGN_ALGS.contains(&alg) {
                    return Err(format!("Unknown previewSign COSE algorithm: {alg}"));
                }
                let id = self.edit_algorithms(1, Some(alg), |patch| {
                    patch.toggles.insert(alg, enabled);
                })?;
                self.record_event(&format!(
                    "previewSign algorithm {} ({alg}) {}",
                    preview_sign_alg_meta(alg).0,
                    if enabled { "ENABLED" } else { "DISABLED" }
                ));
                Ok(id)
            }
            _ => Err(format!(
                "Invalid scope '{scope}' (expected 'credential' or 'preview_sign')"
            )),
        }
    }

    pub fn set_disabled_algorithms(&self, scope: &str, disabled: Vec<i64>) -> Result<u64, String> {
        match scope {
            "credential" | "cred" => {
                let filtered = crate::env::normalize_disabled(disabled, false)?;
                let id = self.edit_algorithms(0, None, |patch| {
                    patch.replace = Some(filtered);
                    patch.toggles.clear();
                })?;
                self.record_event("Updated enabled credential algorithms");
                Ok(id)
            }
            "preview_sign" | "previewSign" | "ps" => {
                let filtered = crate::env::normalize_disabled(disabled, true)?;
                let id = self.edit_algorithms(1, None, |patch| {
                    patch.replace = Some(filtered);
                    patch.toggles.clear();
                })?;
                self.record_event("Updated enabled previewSign algorithms");
                Ok(id)
            }
            _ => Err(format!(
                "Invalid scope '{scope}' (expected 'credential' or 'preview_sign')"
            )),
        }
    }

    pub fn apply_algorithm_preset(&self, scope: &str, preset: &str) -> Result<u64, String> {
        match scope {
            "credential" | "cred" => {
                let (disabled, _) = crate::metadata::preset_disabled_algorithms(preset)
                    .ok_or_else(|| format!("Unknown credential preset '{preset}'"))?;
                let id = self.edit_algorithms(0, None, |patch| {
                    patch.replace = Some(disabled);
                    patch.toggles.clear();
                })?;
                self.record_event(&format!("Applied credential algorithm preset: {preset}"));
                Ok(id)
            }
            "preview_sign" | "previewSign" | "ps" => {
                let all = opensk::ctap::preview_sign::SUPPORTED_PREVIEW_SIGN_ALGS;
                let keep: Box<dyn Fn(i64) -> bool> = match preset {
                    "all" => Box::new(|_| true),
                    "non-arkg" => Box::new(|a| !opensk::ctap::preview_sign::is_arkg_alg(a)),
                    "arkg" => Box::new(opensk::ctap::preview_sign::is_arkg_alg),
                    "p256" => Box::new(|a| matches!(a, -9 | -7 | -300 | -70009 | -65539)),
                    "none" => Box::new(|_| false),
                    _ => return Err(format!("Unknown previewSign preset '{preset}'")),
                };
                let disabled: Vec<i64> = all.iter().copied().filter(|&a| !keep(a)).collect();
                let id = self.edit_algorithms(1, None, |patch| {
                    patch.replace = Some(disabled);
                    patch.toggles.clear();
                })?;
                self.record_event(&format!("Applied previewSign algorithm preset: {preset}"));
                Ok(id)
            }
            _ => Err(format!(
                "Invalid scope '{scope}' (expected 'credential' or 'preview_sign')"
            )),
        }
    }

    pub fn algorithms_json(&self) -> String {
        let state = self.committed_state();
        Self::algorithms_json_from(
            &state.disabled_cred_algs,
            &state.disabled_ps_algs,
            state.snapshot.rsa_public_exponent,
            state.snapshot.rsa_modulus_mode,
        )
    }

    fn algorithms_json_from(
        disabled_cred: &[i64],
        disabled_ps: &[i64],
        rsa_public_exponent: u32,
        rsa_modulus_mode: u16,
    ) -> String {

        let cred_items: Vec<String> = opensk::ctap::SUPPORTED_CRED_PARAMS
            .iter()
            .map(|p| {
                let alg = p.alg as i64;
                let (name, tier, family, group) = cred_alg_meta(alg);
                let enabled = !disabled_cred.contains(&alg);
                format!(
                    "{{\"alg\":{alg},\"name\":\"{}\",\"tier\":\"{}\",\"family\":\"{}\",\"group\":\"{}\",\"enabled\":{enabled}}}",
                    json_escape(name),
                    json_escape(tier),
                    json_escape(family),
                    json_escape(group)
                )
            })
            .collect();

        let ps_items: Vec<String> = opensk::ctap::preview_sign::SUPPORTED_PREVIEW_SIGN_ALGS
            .iter()
            .map(|&alg| {
                let (name, group) = preview_sign_alg_meta(alg);
                let is_arkg = opensk::ctap::preview_sign::is_arkg_alg(alg);
                let enabled = !disabled_ps.contains(&alg);
                format!(
                    "{{\"alg\":{alg},\"name\":\"{}\",\"group\":\"{}\",\"is_arkg\":{is_arkg},\"enabled\":{enabled}}}",
                    json_escape(name),
                    json_escape(group)
                )
            })
            .collect();

        format!(
            "{{\"credential\":[{}],\"preview_sign\":[{}],\"rsa_public_exponent\":{},\"rsa_modulus_mode\":\"{}\"}}",
            cred_items.join(","),
            ps_items.join(","),
            rsa_public_exponent,
            rsa_modulus_mode_name(rsa_modulus_mode)
        )
    }

    pub fn ccid_policy(&self) -> CcidSecurityPolicy {
        match self.ccid_policy.load(Ordering::Relaxed) {
            1 => CcidSecurityPolicy::RequireScp,
            2 => CcidSecurityPolicy::RequireScp11b,
            3 => CcidSecurityPolicy::RequireExpPqc,
            _ => CcidSecurityPolicy::Optional,
        }
    }

    pub fn set_ccid_policy(&self, policy: CcidSecurityPolicy) {
        self.ccid_policy.store(policy as u8, Ordering::Relaxed);
        if !self.ccid_allow_admin.load(Ordering::Relaxed) {
            self.saved_ccid_policy.store(policy as u8, Ordering::Relaxed);
        }
        self.record_event(&format!("CCID security policy set to {}", policy.as_str()));
    }

    pub fn is_conformance_mode(&self) -> bool {
        self.up_mode() == UpMode::Auto
            && self.ccid_allow_admin.load(Ordering::Relaxed)
            && self.ccid_policy() == CcidSecurityPolicy::Optional
    }

    pub fn set_conformance_mode(&self, enable: bool) {
        if enable {
            if !self.is_conformance_mode() {
                self.saved_ccid_policy
                    .store(self.ccid_policy.load(Ordering::Relaxed), Ordering::Relaxed);
            }
            self.up_mode.store(UpMode::Auto as u8, Ordering::Relaxed);
            self.auto_delay_ms.store(50, Ordering::Relaxed);
            self.ccid_allow_admin.store(true, Ordering::Relaxed);
            self.ccid_policy
                .store(CcidSecurityPolicy::Optional as u8, Ordering::Relaxed);
            self.record_event(
                "Conformance Test Mode ENABLED (Auto-UP=50ms, CCID admin=allowed, CCID policy=optional)",
            );
        } else {
            let restored = self.saved_ccid_policy.load(Ordering::Relaxed);
            self.ccid_policy.store(restored, Ordering::Relaxed);
            self.ccid_allow_admin.store(false, Ordering::Relaxed);
            self.up_mode
                .store(UpMode::Interactive as u8, Ordering::Relaxed);
            self.record_event(&format!(
                "Conformance Test Mode DISABLED (Interactive UP, CCID ceremony-only, policy={})",
                self.ccid_policy().as_str()
            ));
        }
    }

    pub fn set_active_scp(&self, label: &str) {
        *self.active_scp.lock().unwrap() = label.to_string();
    }

    pub fn set_scp_trust_anchors_json(&self, json: String) {
        *self.scp_trust_anchors_json.lock().unwrap() = json;
    }

    pub fn scp_trust_anchors_json(&self) -> String {
        self.scp_trust_anchors_json.lock().unwrap().clone()
    }

    pub fn up_mode(&self) -> UpMode {
        match self.up_mode.load(Ordering::Relaxed) {
            1 => UpMode::Auto,
            _ => UpMode::Interactive,
        }
    }

    pub fn set_up_mode(&self, mode: UpMode) {
        self.up_mode.store(mode as u8, Ordering::Relaxed);
        self.record_event(&format!("UP mode switched to {}", mode.as_str()));
    }

    pub fn set_debug_enabled(&self, enabled: bool) {
        self.debug_enabled.store(enabled, Ordering::Relaxed);
        self.record_event(&format!(
            "Verbose OpenSK debug {}",
            if enabled { "enabled" } else { "disabled" }
        ));
    }

    #[allow(dead_code)]
    pub fn set_gpio_button_info(&self, info: Option<String>) {
        *self.gpio_button_info.lock().unwrap() = info;
    }

    pub fn push_log(&self, line: impl Into<String>) {
        let raw = line.into();
        // Only fixed, payload-free daemon milestones may leave a test fixture.
        if std::env::var_os("FIDONT_DASHBOARD_JOB").is_some() {
            let event = match raw.as_str() {
                "[event] UP auto-approved" => Some("presence"),
                "[event] UP declined" => Some("declined"),
                "[event] UP cancelled" => Some("cancelled"),
                "[fidont-pi] HID send error; will reconnect" => Some("hid-error"),
                s if s.starts_with("[fidont-pi] Ready (") => Some("ready"),
                s if s.starts_with("[fidont-pi] Reconnected to ") => Some("reconnected"),
                _ => None,
            };
            if let Some(event) = event {
                test_console(&format!("daemon {event}"));
            }
        }
        let ts = format_hms_ms();
        let formatted = format!("{ts} {raw}");
        eprintln!("{formatted}");
        let mut ring = self.logs.lock().unwrap();
        let seq = ring.next_seq;
        ring.next_seq += 1;
        if ring.entries.len() >= MAX_LOG_LINES {
            ring.entries.pop_front();
        }
        ring.entries.push_back((seq, formatted));
    }

    pub fn clear_logs(&self) {
        let mut ring = self.logs.lock().unwrap();
        ring.entries.clear();
    }

    pub fn logs_json(&self, since_seq: u64) -> String {
        let ring = self.logs.lock().unwrap();
        let mut items = String::new();
        let mut first = true;
        for (seq, text) in ring.entries.iter() {
            if *seq > since_seq {
                if !first {
                    items.push(',');
                }
                first = false;
                items.push_str(&format!("{{\"seq\":{},\"text\":\"{}\"}}", seq, json_escape(text)));
            }
        }
        format!("{{\"stream\":\"{:016x}\",\"next_seq\":{},\"lines\":[{}]}}", ring.stream, ring.next_seq, items)
    }

    pub(crate) fn register_ccid(&self) -> u64 {
        let mut state = self.presence.lock().unwrap();
        state.next_id += 1;
        let id = state.next_id;
        state.ccid = Some(id);
        id
    }

    pub(crate) fn ccid_active(&self, id: u64) -> bool {
        self.presence.lock().unwrap().ccid == Some(id)
    }

    pub(crate) fn finish_ccid(&self, id: u64) {
        let mut state = self.presence.lock().unwrap();
        if state.ccid == Some(id) {
            state.ccid = None;
        }
    }

    // USB events apply to the current card slot, never to the HID owner.
    pub(crate) fn cancel_ccid(&self, source: &str) {
        if self.presence.lock().unwrap().ccid.take().is_some() {
            self.record_event(&format!("CCID cancellation requested via {source}"));
        }
    }

    pub fn waiting_for(&self, owner: PresenceOwner) -> bool {
        self.presence.lock().unwrap().waiting == Some(owner)
    }

    pub fn u2f_wait(&self) -> Option<PresenceOwner> {
        let state = self.presence.lock().unwrap();
        state
            .waiting
            .filter(|owner| matches!(owner, PresenceOwner::HidU2f(_) | PresenceOwner::CcidU2f))
    }

    pub fn qualifying(&self) -> bool {
        self.qualification.is_some()
    }

    // Only the CTAP mutex holder may set the request being processed.
    pub fn bind_qualification(&self, request: Option<(PresenceOwner, [u8; 32])>) {
        if self.qualifying() {
            self.presence.lock().unwrap().qualified_request = request;
        }
    }

    fn qualify_touch(&self, session: &str, transport: &str, digest: &str) -> bool {
        if self.qualification.as_deref() != Some(session) {
            return false;
        }
        let mut state = self.presence.lock().unwrap();
        let Some((owner, expected)) = state.qualified_request else { return false };
        let matches = match owner {
            PresenceOwner::Hid => transport == "HID",
            PresenceOwner::Ccid(id) => transport == "CCID" && state.ccid == Some(id),
            _ => false,
        };
        if !matches || state.waiting != Some(owner) || state.decision.is_some()
            || crate::credentials::hex(&expected) != digest {
            return false;
        }
        state.qualified_request = None;
        state.decision = Some(UpDecision::Approve);
        true
    }

    pub fn begin_up_wait(&self, owner: PresenceOwner) {
        self.begin_request(owner, None)
    }

    pub fn begin_request(&self, owner: PresenceOwner, request: Option<[u8; 32]>) {
        let mut state = self.presence.lock().unwrap();
        if state.waiting == Some(owner) && state.request == request {
            return;
        }
        // A renewed prompt supersedes only this request's old decision.
        if let Some(digest) = request {
            state.legacy_decisions.retain(|(o, r, _, _)| *o != owner || *r != digest);
        }
        state.request = request;
        state.waiting = Some(owner);
        state.decision = None;
        self.waiting_for_up.store(true, Ordering::Relaxed);
        drop(state);
        self.record_event("Waiting for user presence (Web Touch or GPIO)");
    }

    pub fn finish_prompt(&self, owner: PresenceOwner) {
        self.close_prompt(owner, false);
    }

    pub fn end_up_wait(&self, owner: PresenceOwner) {
        self.close_prompt(owner, true);
    }

    fn close_prompt(&self, owner: PresenceOwner, cancelled: bool) {
        let mut state = self.presence.lock().unwrap();
        if cancelled {
            state.legacy_decisions.retain(|(o, _, _, _)| *o != owner);
        }
        if state.waiting == Some(owner) {
            state.waiting = None;
            state.decision = None;
            self.waiting_for_up.store(false, Ordering::Relaxed);
        }
    }

    fn decide_up(&self, decision: UpDecision, source: &str) {
        let mut state = self.presence.lock().unwrap();
        if state.waiting.is_none() {
            return;
        }
        if matches!(
            state.waiting,
            Some(PresenceOwner::HidU2f(_) | PresenceOwner::CcidU2f)
        ) {
            let owner = state.waiting.take().unwrap();
            let request = state.request.take().unwrap_or_default();
            if state.legacy_decisions.len() >= 64 {
                state.legacy_decisions.pop_front();
            }
            state
                .legacy_decisions
                .push_back((owner, request, Instant::now(), decision));
            state.decision = None;
            self.waiting_for_up.store(false, Ordering::Relaxed);
        } else {
            state.decision = Some(decision);
        }
        drop(state);
        self.record_event(&format!("User presence {decision:?} via {source}"));
    }

    pub fn clear_legacy_decisions(&self) {
        let mut state = self.presence.lock().unwrap();
        state.legacy_decisions.clear();
        if matches!(
            state.waiting,
            Some(PresenceOwner::HidU2f(_) | PresenceOwner::CcidU2f)
        ) {
            state.waiting = None;
            state.decision = None;
            self.waiting_for_up.store(false, Ordering::Relaxed);
        }
    }

    pub fn disconnect_legacy_hid(&self) {
        self.presence
            .lock()
            .unwrap()
            .legacy_decisions
            .retain(|(owner, _, _, _)| !matches!(owner, PresenceOwner::HidU2f(_)));
    }

    pub fn poll_u2f(
        &self,
        owner: PresenceOwner,
        request: [u8; 32],
        needs_up: bool,
    ) -> Option<UpDecision> {
        let mut state = self.presence.lock().unwrap();
        // Same lifetime as the pinned OpenSK U2F prompt. A new wait on
        // another interface must not erase a terminal response.
        state
            .legacy_decisions
            .retain(|(_, _, at, _)| at.elapsed() < Duration::from_secs(10));
        if let Some(i) = state
            .legacy_decisions
            .iter()
            .position(|(o, r, _, _)| *o == owner && *r == request)
        {
            // An approval cannot outlive OpenSK's shared presence timer.
            let result = state.legacy_decisions.remove(i).unwrap().3;
            if result == UpDecision::Approve && !needs_up {
                return None;
            }
            if state.waiting == Some(owner) && state.request == Some(request) {
                state.waiting = None;
                state.decision = None;
                self.waiting_for_up.store(false, Ordering::Relaxed);
            }
            return Some(result);
        }
        if !needs_up || state.waiting != Some(owner) || state.request != Some(request) {
            return None;
        }
        let decision = state
            .decision
            .take()
            .or_else(|| (self.up_mode() == UpMode::Auto).then_some(UpDecision::Approve));
        if decision.is_some() {
            state.waiting = None;
            self.waiting_for_up.store(false, Ordering::Relaxed);
        }
        decision
    }

    pub fn approve_up(&self, source: &str) {
        self.decide_up(UpDecision::Approve, source);
    }

    pub fn decline_up(&self, source: &str) {
        self.decide_up(UpDecision::Decline, source);
    }

    pub fn take_up_decision(&self, owner: PresenceOwner) -> Option<UpDecision> {
        let mut state = self.presence.lock().unwrap();
        if let PresenceOwner::Ccid(id) = owner
            && state.ccid != Some(id)
        {
            return Some(UpDecision::Cancel);
        }
        if state.waiting == Some(owner) {
            state.decision.take()
        } else {
            None
        }
    }

    pub fn record_event(&self, msg: &str) {
        *self.last_event.lock().unwrap() = msg.to_string();
        self.push_log(format!("[event] {msg}"));
    }

    // Run only in the sampler. A hung USB/IP utility must never hold up
    // the HTTP thread or leave descendants holding the output pipe.
    fn probe_daemons(&self, timeout: Duration) -> std::io::Result<String> {
        let mut command = Command::new(&self.gadget_script);
        command.arg("daemon-status");
        Self::sample_command(command, timeout)
    }

    fn sample_command(mut command: Command, timeout: Duration) -> std::io::Result<String> {
        use std::os::fd::OwnedFd;
        use std::os::unix::{net::UnixStream, process::CommandExt};
        use std::process::Stdio;
        let (reader, writer) = UnixStream::pair()?;
        reader.set_read_timeout(Some(Duration::from_millis(100)))?;
        let mut child = command
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(OwnedFd::from(writer))
            .stderr(Stdio::null())
            .spawn()?;
        // Command retains the parent's writer for reuse until dropped.
        // Close it now so a successful child exit delivers EOF.
        drop(command);
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err(std::io::Error::other("status probe failed"));
                }
                let mut lines = String::new();
                reader.take(1024).read_to_string(&mut lines)?;
                return Ok(lines);
            }
            if Instant::now() >= deadline {
                // SAFETY: the unreaped child leads its own process group.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL); }
                child.wait()?;
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn run_gadget_subcmd(&self, subcmd: &str) -> Result<String, String> {
        self.run_gadget_args(&[subcmd])
    }

    fn run_gadget_args(&self, args: &[&str]) -> Result<String, String> {
        let output = Command::new(&self.gadget_script)
            .args(args)
            .output()
            .map_err(|e| format!("Failed to run {}: {e}", self.gadget_script.display()))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        if (args == ["power-cycle"] && output.status.success())
            || stdout.lines().any(|line| line == "FIDONT_UDC_DISCONNECTED")
        {
            self.cold_boot_requested.store(true, Ordering::SeqCst);
        }
        if output.status.success() {
            let msg = stdout.trim_start_matches("FIDONT_UDC_DISCONNECTED").trim().to_string();
            Ok(if msg.is_empty() { "ok".to_string() } else { msg })
        } else {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
            Err(if !err.is_empty() { err } else { out })
        }
    }

    pub fn trigger_usb_power_cycle(&self) -> Result<String, String> {
        let _transition = self.usb_transition.lock().unwrap();
        self.record_event("Triggering USB gadget power-cycle & cold boot...");
        match self.run_gadget_subcmd("power-cycle") {
            Ok(msg) => {
                self.record_event("USB gadget power-cycle complete");
                Ok(msg)
            }
            Err(err) => {
                self.push_log(format!("[usb] power-cycle failed: {err}"));
                Err(format!("power-cycle failed: {err}"))
            }
        }
    }

    /// Asks `spawn_ccid_ffs_worker` to close `/dev/ffs-ccid/ep0..ep3` before `fidont-usb-gadget.sh`
    /// tears down and recreates FunctionFS, returning an RAII guard that re-enables CCID on drop.
    fn pause_ccid_for_gadget_reconfig(&self) -> Result<CcidReleaseGuard<'_>, String> {
        self.ccid_release_requested.store(true, Ordering::SeqCst);
        let guard = CcidReleaseGuard { control: self };
        // FunctionFS can block inside an endpoint transfer despite O_NONBLOCK.
        // Disconnect the controller first so the kernel completes pending I/O.
        if self.ccid_fds_open.load(Ordering::SeqCst) {
            self.run_gadget_subcmd("unbind-udc")?;
        }
        let deadline = Instant::now() + Duration::from_millis(1500);
        while self.ccid_fds_open.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        if self.ccid_fds_open.load(Ordering::SeqCst) {
            return Err("CCID endpoints still open".into());
        }
        Ok(guard)
    }

    fn current_usb_mode(&self) -> Result<String, String> {
        let previous = match fs::read_to_string("/run/fidont-usb-mode") {
            Ok(mode) => mode,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.run_gadget_subcmd("recover-mode")?
            }
            Err(e) => return Err(format!("Cannot read current USB mode: {e}")),
        };
        Ok(previous.trim().to_string())
    }

    pub fn switch_usb_mode(&self, mode: &str) -> Result<String, String> {
        let _transition = self.usb_transition.lock().unwrap();
        if !matches!(mode, "gadget" | "virtualhere" | "usbip" | "stop") {
            return Err("mode must be 'virtualhere', 'usbip', 'gadget', or 'stop'".to_string());
        }
        let previous = self.current_usb_mode()?;
        let previous = match previous.trim() {
            "stopped" => "stop",
            m => m,
        };
        if mode != "stop" && previous != mode {
            self.run_gadget_args(&["preflight-mode", mode])?;
        }
        let result = usb_transaction(
            std::path::Path::new("/etc/default/fidont-pi"),
            "FIDONT_USB_MODE",
            previous,
            mode,
            |target| {
                // Also avoid a second disconnect when rollback finds a healthy transport.
                if self.run_gadget_args(&["verify-mode", target]).is_ok() {
                    return Ok(());
                }
                if previous == mode && mode != "stop" {
                    self.run_gadget_args(&["preflight-mode", mode])?;
                }
                {
                    let _guard = self.pause_ccid_for_gadget_reconfig()?;
                    self.run_gadget_subcmd(target)?;
                }
                for _ in 0..40 {
                    if Command::new(&self.gadget_script)
                        .args(["verify-mode", target])
                        .output()
                        .map_err(|e| e.to_string())?
                        .status
                        .success()
                    {
                        return Ok(());
                    }
                    thread::sleep(Duration::from_millis(150));
                }
                Err(format!("USB transport {target} did not become ready"))
            },
        );
        match result {
            Ok(()) => {
                let msg = format!("USB transport mode active: {mode}");
                self.record_event(&msg);
                Ok(msg)
            }
            Err(err) => {
                self.push_log(format!("[usb] {err}"));
                Err(err)
            }
        }
    }

    pub fn control_daemon_service(&self, target: &str, action: &str) -> Result<String, String> {
        let subcmd = match (target, action) {
            ("virtualhere", "start") => "vh-start",
            ("virtualhere", "stop") => "vh-stop",
            ("virtualhere", "restart") => "vh-restart",
            ("usbip", "start") => "usbip-start",
            ("usbip", "stop") => "usbip-stop",
            ("usbip", "restart") => "usbip-restart",
            _ => return Err("invalid service target or action".to_string()),
        };
        self.record_event(&format!("Service {target}: {action}..."));
        match self.run_gadget_subcmd(subcmd) {
            Ok(msg) => {
                self.record_event(&format!("{msg}"));
                Ok(msg)
            }
            Err(err) => {
                self.push_log(format!("[service] {target} {action} failed: {err}"));
                Err(err)
            }
        }
    }

    pub fn switch_usb_profile(&self, profile: &str) -> Result<String, String> {
        let _transition = self.usb_transition.lock().unwrap();
        if !matches!(profile, "composite" | "ccid" | "hid") {
            return Err("profile must be 'composite', 'ccid', or 'hid'".to_string());
        }
        // Capture once, before unbinding. Rollback must use this transport too.
        let mode = self.current_usb_mode()?;
        if !matches!(mode.as_str(), "gadget" | "virtualhere" | "usbip") {
            return Err("Select an active USB transport before changing profile".into());
        }
        let previous = fs::read_to_string("/run/fidont-usb-profile")
            .map_err(|e| format!("Cannot read current USB profile: {e}"))?;
        if previous.trim() != profile {
            self.run_gadget_args(&["preflight-mode", &mode, profile])?;
        }
        let result = profile_transaction(
            std::path::Path::new("/etc/default/fidont-pi"),
            previous.trim(),
            profile,
            |target| {
                // Also avoid a second disconnect when rollback finds a healthy transport.
                if self.run_gadget_args(&["verify-mode", &mode, target]).is_ok() {
                    return Ok(());
                }
                if previous.trim() == profile {
                    self.run_gadget_args(&["preflight-mode", &mode, profile])?;
                }
                {
                    let _guard = self.pause_ccid_for_gadget_reconfig()?;
                    self.run_gadget_args(&["set-profile", target, &mode])?;
                }
                // FunctionFS descriptors can only be supplied once the guard drops.
                for _ in 0..40 {
                    if Command::new(&self.gadget_script)
                        .args(["verify-mode", &mode, target])
                        .output()
                        .map_err(|e| e.to_string())?
                        .status
                        .success()
                    {
                        return Ok(());
                    }
                    thread::sleep(Duration::from_millis(150));
                }
                Err(format!("USB interfaces did not become ready for {target}"))
            },
        );
        match result {
            Ok(()) => {
                let msg = format!("USB profile active: {profile}");
                self.record_event(&msg);
                Ok(msg)
            }
            Err(err) => {
                self.push_log(format!("[usb] {err}"));
                Err(err)
            }
        }
    }

    pub fn bind_attestation(&self, ctap: &Arc<Mutex<opensk::Ctap<crate::env::PiEnv>>>) {
        *self.attestation_owner.lock().unwrap() = Arc::downgrade(ctap);
    }

    fn configure_rsa_modulus(&self, mode: u16) -> Result<(), (u16, &'static str)> {
        use opensk::api::persist::Persist;
        if !matches!(mode, 0 | 2048 | 3072 | 4096) {
            return Err((400, "Choose RSA modulus paired, 2048, 3072 or 4096"));
        }
        let owner = self
            .attestation_owner
            .lock()
            .unwrap()
            .upgrade()
            .ok_or((503, "Authenticator unavailable"))?;
        let mut ctap = owner.try_lock().map_err(|_| (409, "Authenticator busy"))?;
        if ctap.has_channel_lock() {
            return Err((409, "Authenticator busy"));
        }
        ctap.env()
            .set_rsa_modulus_mode(mode)
            .map_err(|_| (500, "Could not persist RSA modulus mode"))?;
        self.publish_authenticator(&mut ctap, None);
        self.record_event(&format!(
            "RSA modulus size set to {}",
            rsa_modulus_mode_name(mode)
        ));
        Ok(())
    }

    fn configure_rsa_exponent(&self, exp: u32) -> Result<(), (u16, &'static str)> {
        use opensk::api::persist::Persist;
        if !matches!(exp, 3 | 17 | 65537 | 65539 | 65540) {
            return Err((400, "Choose RSA public exponent 65537, 65539, or negative-test 3, 17, 65540"));
        }
        let owner = self
            .attestation_owner
            .lock()
            .unwrap()
            .upgrade()
            .ok_or((503, "Authenticator unavailable"))?;
        let mut ctap = owner.try_lock().map_err(|_| (409, "Authenticator busy"))?;
        if ctap.has_channel_lock() {
            return Err((409, "Authenticator busy"));
        }
        ctap.env()
            .set_rsa_public_exponent(exp)
            .map_err(|_| (500, "Could not persist RSA public exponent"))?;
        self.publish_authenticator(&mut ctap, None);
        if matches!(exp, 3 | 17 | 65540) {
            self.record_event(&format!(
                "RSA public exponent set to {exp} (INVALID — negative testing)"
            ));
        } else {
            self.record_event(&format!("RSA public exponent set to {exp}"));
        }
        Ok(())
    }

    fn configure_attestation(&self, path: &str, target: &str) -> Result<(), (u16, &'static str)> {
        use opensk::api::persist::{keys, Persist};
        let owner = self.attestation_owner.lock().unwrap().upgrade()
            .ok_or((503, "Authenticator unavailable"))?;
        let mut ctap = owner.try_lock().map_err(|_| (409, "Authenticator busy"))?;
        if ctap.has_channel_lock() {
            return Err((409, "Authenticator busy"));
        }
        let state = self.committed_state();
        let env = ctap.env();
        if state.snapshot.consumer && path.starts_with("/api/attestation/enterprise") {
            return Err((403, "Consumer factory profile"));
        }
        #[cfg(feature = "pq-batch-lab")]
        if path == "/api/attestation/pq-batch" {
            let material = if target == "/api/attestation/pq-batch?mode=factory" {
                None
            } else {
                let cfg = PackedAttestationConfig {
                    batch_key: query_param(target, "batch_key").and_then(BatchKeyAlg::parse)
                        .ok_or((400, "Invalid PQ batch key"))?,
                    cert_sig: query_param(target, "cert_sig").and_then(CertSigAlg::parse)
                        .ok_or((400, "Invalid PQ certificate signer"))?,
                };
                let guid = env.aaguid().map_err(|_| (503, "AAGUID unavailable"))?;
                Some(crate::attestation::generate_packed_attestation(cfg, &guid)
                    .map_err(|_| (503, "PQ material unavailable"))?)
            };
            *self.pq_batch.lock().unwrap() = material;
            return Ok(());
        }
        let result = if path == "/api/attestation/enterprise" {
            match query_param(target, "enabled") {
                Some("true") if state.snapshot.enterprise_cert_bytes == 0 =>
                    return Err((409, "Provision enterprise attestation first")),
                Some("true") => env.enable_enterprise_attestation(),
                Some("false") => env.remove(keys::ENTERPRISE_ATTESTATION),
                _ => return Err((400, "Choose true or false")),
            }
        } else {
            let enterprise = path == "/api/attestation/enterprise-default";
            if enterprise && (!state.snapshot.enterprise_enabled || state.snapshot.enterprise_cert_bytes == 0) {
                return Err((409, "Enable enterprise attestation first"));
            }
            let (value, stored_name) = query_param(target, "format").and_then(parse_format)
                .ok_or((400, "Choose packed, packed-self, tpm-es256, tpm-rs256, none or mtc"))?;
            if enterprise && matches!(value, AttestationFormat::PackedSelf | AttestationFormat::Tpm) {
                return Err((400, "Enterprise attestation cannot use self-attestation or TPM"));
            }
            if value == AttestationFormat::Mtc && !state.mtc.validated(usize::from(enterprise)) {
                return Err((409, "MTC requires a verified anchor for this role"));
            }
            let key = if enterprise { crate::env::ENTERPRISE_FORMAT } else { crate::env::PQ_FORMAT };
            if value == AttestationFormat::Packed {
                env.remove(key)
            } else {
                env.insert(key, stored_name.as_bytes())
            }
        };
        result.map_err(|_| (500, "Could not persist attestation settings"))?;
        self.publish_authenticator(&mut ctap, None);
        Ok(())
    }

    /// Returns the currently applied packed attestation configuration.
    pub fn packed_attestation(&self) -> PackedAttestationConfig {
        self.committed.lock().unwrap().packed_attestation
    }

    /// Records a requested packed attestation change without modifying the applied/published
    /// configuration until provisioning and persistence succeed.
    pub fn request_packed_attestation(&self, cfg: PackedAttestationConfig) -> u64 {
        let mut q = self.pending_packed_attestation.lock().unwrap();
        let id = q.revisions.enqueue();
        q.pending = Some(cfg);
        drop(q);
        self.record_event(&format!(
            "Packed attestation change requested: batch={} / root+leaf={}",
            cfg.batch_key.label(),
            cfg.cert_sig.label()
        ));
        id
    }
    pub fn pending_packed_attestation(&self) -> Option<PackedAttestationConfig> {
        let q = self.pending_packed_attestation.lock().unwrap();
        q.pending.or(q.applying)
    }
    pub fn take_attestation(&self) -> Option<(u64, PackedAttestationConfig)> {
        let mut q = self.pending_packed_attestation.lock().unwrap();
        let cfg = q.pending.take()?;
        q.applying = Some(cfg);
        Some((q.revisions.applying(), cfg))
    }
    pub fn finish_attestation(&self, id: u64, ok: bool) {
        let mut q = self.pending_packed_attestation.lock().unwrap();
        q.applying = None;
        q.revisions.finish(id, ok);
    }

    pub fn set_apply_packed_attestation_fn<F>(&self, f: F)
    where
        F: Fn() -> Result<(), String> + Send + Sync + 'static,
    {
        *self.apply_packed_attestation_fn.lock().unwrap() = Some(Box::new(f));
    }

    pub fn try_apply_packed_attestation(&self) -> Result<(), String> {
        if let Some(f) = self.apply_packed_attestation_fn.lock().unwrap().as_ref() {
            f()
        } else {
            Ok(())
        }
    }

    pub fn with_credential_access(mut self, access: Access) -> Self {
        self.credential_access = access;
        self
    }

    pub fn set_manage_credential_fn<F>(&self, f: F)
    where
        F: Fn(&[u8], CredentialAction, u128) -> Result<bool, CredentialRequestError>
            + Send
            + Sync
            + 'static,
    {
        *self.manage_credential_fn.lock().unwrap() = Some(Box::new(f));
    }

    /// Committed credential list. A GET never acquires CTAP.
    pub fn credentials_json(&self) -> String {
        let state = self.committed_state();
        match state.credentials {
            Some(entries) => crate::credentials::list_json(&entries, state.credential_revision,
                state.snapshot.max_resident_keys, self.credential_access),
            None => r#"{"error":"Credential inventory unavailable. Check storage and service logs."}"#.into(),
        }
    }

    pub fn credential_json(&self, credential_id: &[u8]) -> Option<String> {
        self.committed_state().credentials?.iter()
            .find(|c| c.credential_id == credential_id)
            .map(ManagedCredential::to_json)
    }

    /// Applies a dashboard action immediately, or fails without queueing it
    /// so a stale click can never delete a credential later.
    pub fn manage_credential(
        &self,
        credential_id: &[u8],
        action: CredentialAction,
        revision: u128,
    ) -> Result<bool, CredentialRequestError> {
        if self.credential_access != Access::Full {
            return Err(CredentialRequestError::Unavailable);
        }
        let hook = self.manage_credential_fn.lock().unwrap();
        let Some(apply) = hook.as_ref() else {
            return Err(CredentialRequestError::Unavailable);
        };
        let result = apply(credential_id, action, revision);
        drop(hook);
        let id = crate::credentials::hex(credential_id);
        let short = &id[..id.len().min(16)];
        match &result {
            Ok(true) => self.record_event(&format!("Credential {short}… {}d via Web UI", action.as_str())),
            Ok(false) => {}
            Err(err) => self.push_log(format!(
                "[credentials] {} {short}… refused: {err:?}",
                action.as_str()
            )),
        }
        result
    }

    pub fn packed_attestation_json(&self) -> String {
        let state = self.committed_state();
        Self::profile_json(&state)
    }

    fn profile_json(state: &CommittedAuthenticatorState) -> String {
        match &state.profile {
            crate::attestation::BatchProfile::Generated(cfg) => {
                Self::packed_attestation_json_from(*cfg)
            }
            other => format!(r#"{{"mode":"{}"}}"#, other.name()),
        }
    }

    fn packed_attestation_json_from(cfg: PackedAttestationConfig) -> String {
        format!(
            "{{\"batch_key\":\"{}\",\"batch_key_label\":\"{}\",\"batch_key_cose_alg\":{},\"cert_sig\":\"{}\",\"cert_sig_label\":\"{}\"}}",
            cfg.batch_key.as_str(),
            json_escape(cfg.batch_key.label()),
            cfg.batch_key.cose_alg(),
            cfg.cert_sig.as_str(),
            json_escape(cfg.cert_sig.label()),
        )
    }

    /// A GET never acquires CTAP or writes back to the committed state.
    pub fn mds3_metadata_json(&self) -> Option<String> {
        let state = self.committed_state();
        Some(verified_metadata(
            state.get_info.as_ref()?,
            effective_batch_profile(&state),
            &state.mtc,
        ))
    }

    fn conformance_metadata_json(&self) -> Option<String> {
        let state = self.committed_state();
        let profile = effective_batch_profile(&state).clone();
        Some(crate::metadata::conformance_metadata(
            state.get_info?,
            &profile,
            &state.mtc,
        ))
    }

    pub fn status_json(&self) -> String {
        let last_event = json_escape(&self.last_event.lock().unwrap());
        let active_scp = json_escape(&self.active_scp.lock().unwrap());
        let gpio = json_escape(
            &self
                .gpio_button_info
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "none".to_string()),
        );
        let hostname = fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "fidont".to_string());
        let ip_addr = self.primary_ip.lock().unwrap().clone();
        let usb_mode = fs::read_to_string("/run/fidont-usb-mode")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let usb_profile = fs::read_to_string("/run/fidont-usb-profile")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "composite".to_string());
        let usb_udc = fs::read_to_string("/sys/kernel/config/usb_gadget/fidont/UDC")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "none".to_string());
        let gadget_capable = detect_hardware_gadget_capable();
        let cached = self.daemon_status.lock().unwrap().clone();
        let known = cached.is_some();
        let daemons = cached.unwrap_or_default();
        let vh_running = daemons.lines().any(|s| s == "virtualhere");
        let usbipd_running = daemons.lines().any(|s| s == "usbip");
        let vhci_loopback = daemons.lines().any(|s| s == "loopback");
        let state = self.committed_state();
        let packed_att_json = Self::profile_json(&state);
        let eff_profile = effective_batch_profile(&state);
        let trust_json = format!(r#"{{"profile":"{}","leaf_sha256":"{}","batch_mtc":{},"enterprise_mtc":{},"pq_default":"{}","enterprise_default":"{}","types":[{}]}}"#,
            eff_profile.name(), state.mtc.leaf_sha256(), state.mtc.validated(0),
            state.mtc.validated(1), format_name(state.snapshot.pq_default, state.snapshot.tpm_aik_rsa),
            format_name(state.snapshot.enterprise_default, None), state.mtc.types(eff_profile));
        let snap = state.snapshot;
        let uptime_sec = self.boot_instant.elapsed().as_secs();
        let touchly_json = self.touchly().status_json();
        let algs_json =
            Self::algorithms_json_from(
                &state.disabled_cred_algs,
                &state.disabled_ps_algs,
                snap.rsa_public_exponent,
                snap.rsa_modulus_mode,
            );
        let build_json = build_info_object_json();

        format!(
            "{{\"version\":\"{}\",\"build\":{},\"credential_management\":\"{}\",\"factory_reset\":\"{}\",\"fndsa_backend\":\"{}\",\"fndsa_keygen_version\":{},\"fndsa_validation\":\"{}\",\"fndsa_float_profile\":\"{}\",\"fndsa_self_check\":{},\"hostname\":\"{}\",\"ip_addr\":\"{}\",\"gadget_capable\":{},\"daemon_status_known\":{},\"vh_running\":{},\"usbipd_running\":{},\"vhci_loopback\":{},\"signature_test\":\"{}\",\"conformance_mode\":{},\"up_mode\":\"{}\",\"auto_delay_ms\":{},\"debug_enabled\":{},\"waiting_for_up\":{},\"winking\":{},\"hid_connected\":{},\"ccid_connected\":{},\"ccid_host_enabled\":{},\"ccid_policy\":\"{}\",\"ccid_allow_admin\":{},\"active_scp\":\"{}\",\"usb_mode\":\"{}\",\"usb_profile\":\"{}\",\"usb_udc\":\"{}\",\"gpio_button\":\"{}\",\"uptime_sec\":{},\"last_event\":\"{}\",\"touchly\":{},\"algorithms\":{},\"packed_attestation\":{},\"attestation_trust\":{},\"authenticator\":{{\"aaguid\":\"{}\",\"firmware_version\":{},\"resident_keys\":{},\"max_resident_keys\":{},\"store_free_bytes\":{},\"remaining_credentials\":{},\"pin_set\":{},\"pin_retries_remaining\":{},\"max_pin_retries\":{},\"min_pin_length\":{},\"batch_cert_bytes\":{},\"enterprise_cert_bytes\":{},\"enterprise_enabled\":{},\"factory_profile\":\"{}\",\"factory_min_pin_length\":{},\"factory_always_uv\":{},\"signature_counter\":{}}}}}",
            BUILD_VERSION,
            build_json,
            self.credential_access.label(),
            *self.factory_reset.lock().unwrap(),
            opensk::api::crypto::fndsa::BACKEND,
            opensk::api::crypto::fndsa::KEYGEN_VERSION,
            if opensk::api::crypto::fndsa::SELF_CHECK { "verify-before-return" } else { "unchecked" },
            opensk::api::crypto::fndsa::FLOAT_PROFILE,
            opensk::api::crypto::fndsa::SELF_CHECK,
            json_escape(&hostname),
            json_escape(&ip_addr),
            gadget_capable,
            known,
            vh_running,
            usbipd_running,
            vhci_loopback,
            self.signature_test.status(),
            self.is_conformance_mode(),
            self.up_mode().as_str(),
            self.auto_delay_ms.load(Ordering::Relaxed),
            self.debug_enabled.load(Ordering::Relaxed),
            self.waiting_for_up.load(Ordering::Relaxed),
            self.winking.load(Ordering::Relaxed),
            self.hid_connected.load(Ordering::Relaxed),
            self.ccid_connected.load(Ordering::Relaxed),
            self.ccid_host_enabled.load(Ordering::Relaxed),
            self.ccid_policy().as_str(),
            self.ccid_allow_admin.load(Ordering::Relaxed),
            active_scp,
            json_escape(&usb_mode),
            json_escape(&usb_profile),
            json_escape(&usb_udc),
            gpio,
            uptime_sec,
            last_event,
            touchly_json,
            algs_json,
            packed_att_json, trust_json,
            json_escape(&snap.aaguid),
            snap.firmware_version,
            snap.resident_keys,
            snap.max_resident_keys,
            snap.store_free_bytes,
            snap.remaining_credentials,
            snap.pin_set,
            snap.pin_retries_remaining,
            snap.max_pin_retries,
            snap.min_pin_length,
            snap.batch_cert_bytes,
            snap.enterprise_cert_bytes,
            snap.enterprise_enabled,
            if snap.consumer { "consumer" } else { "enterprise" },
            snap.factory_min_pin_length,
            snap.factory_always_uv,
            snap.signature_counter
        )
    }
}

pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD_FIDONT_COMMIT: &str = env!("FIDONT_BUILD_COMMIT");
pub const BUILD_OPENSK_COMMIT: &str = env!("FIDONT_BUILD_OPENSK_COMMIT");
pub const BUILD_RUST_TOOLCHAIN: &str = env!("FIDONT_BUILD_RUST_TOOLCHAIN");
pub const BUILD_TARGET: &str = env!("FIDONT_BUILD_TARGET");

// Assemble the marker directly from OpenSK's selected backend, including feature
// unification. Both the CLI and cross-platform packager read these same bytes.
use opensk::api::crypto::fndsa;

const IDENTITY_PARTS: &[&str] = &[
    "FIDONT_BUILD_IDENTITY={\"version\":\"",
    BUILD_VERSION,
    "\",\"build\":{\"fidont_commit\":\"",
    BUILD_FIDONT_COMMIT,
    "\",\"source_sha256\":\"",
    env!("FIDONT_SOURCE_SHA256"),
    "\",\"vendor_sha256\":\"",
    env!("FIDONT_VENDOR_SHA256"),
    "\",\"opensk_commit\":\"",
    BUILD_OPENSK_COMMIT,
    "\",\"rust_toolchain\":\"",
    BUILD_RUST_TOOLCHAIN,
    "\",\"target\":\"",
    BUILD_TARGET,
    "\",\"fndsa_backend\":\"",
    fndsa::BACKEND,
    "\",\"fndsa_float_profile\":\"",
    fndsa::FLOAT_PROFILE,
    "\",\"fndsa_keygen_version\":",
    match fndsa::KEYGEN_VERSION {
        1 => "1",
        _ => panic!("update release keygen version"),
    },
    ",\"fndsa_self_check\":",
    if fndsa::SELF_CHECK { "true" } else { "false" },
    "}}\0",
];

const IDENTITY_LEN: usize = {
    let (mut n, mut i) = (0, 0);
    while i < IDENTITY_PARTS.len() {
        n += IDENTITY_PARTS[i].len();
        i += 1;
    }
    n
};

#[used]
static IDENTITY_BYTES: [u8; IDENTITY_LEN] = {
    let mut bytes = [0; IDENTITY_LEN];
    let (mut i, mut offset) = (0, 0);
    while i < IDENTITY_PARTS.len() {
        let part = IDENTITY_PARTS[i].as_bytes();
        let (_, rest) = bytes.split_at_mut(offset);
        rest.split_at_mut(part.len()).0.copy_from_slice(part);
        offset += part.len();
        i += 1;
    }
    bytes
};

pub static BUILD_IDENTITY_MARKER: &str = match std::str::from_utf8(&IDENTITY_BYTES) {
    Ok(marker) => marker,
    Err(_) => panic!("invalid build identity"),
};

pub fn build_info_object_json() -> String {
    format!(
        concat!(
            "{{\"fidont_commit\":\"{}\",\"source_sha256\":\"{}\",\"vendor_sha256\":\"{}\",\"opensk_commit\":\"{}\",\"rust_toolchain\":\"{}\",",
            "\"target\":\"{}\",\"fndsa_backend\":\"{}\",\"fndsa_float_profile\":\"{}\",",
            "\"fndsa_keygen_version\":{},\"fndsa_self_check\":{}}}"
        ),
        json_escape(BUILD_FIDONT_COMMIT),
        env!("FIDONT_SOURCE_SHA256"),
        env!("FIDONT_VENDOR_SHA256"),
        json_escape(BUILD_OPENSK_COMMIT),
        json_escape(BUILD_RUST_TOOLCHAIN),
        json_escape(BUILD_TARGET),
        fndsa::BACKEND,
        fndsa::FLOAT_PROFILE,
        fndsa::KEYGEN_VERSION,
        fndsa::SELF_CHECK,
    )
}

/// Top-level JSON payload emitted by `fidont-pi --build-info`.
pub fn build_info_json() -> String {
    const PREFIX_LEN: usize = "FIDONT_BUILD_IDENTITY=".len();
    BUILD_IDENTITY_MARKER[PREFIX_LEN..]
        .trim_end_matches('\0')
        .to_string()
}

fn preview_sign_alg_meta(alg: i64) -> (&'static str, &'static str) {
    match alg {
        -9 => ("ESP256", "full"),
        -7 => ("ES256", "full"),
        -51 => ("ESP384", "full"),
        -35 => ("ES384", "full"),
        -52 => ("ESP512", "full"),
        -36 => ("ES512", "full"),
        -300 => ("ESP256-split", "split"),
        -70009 => ("ESP256-split*", "split"),
        -301 => ("ESP384-split", "split"),
        -302 => ("ESP512-split", "split"),
        -65539 => ("ARKG-P256", "arkg"),
        -65540 => ("ARKG-P384", "arkg"),
        -65541 => ("ARKG-P521", "arkg"),
        _ => ("Unknown", "other"),
    }
}

fn detect_hardware_gadget_capable() -> bool {
    if let Ok(entries) = fs::read_dir("/sys/class/udc") {
        for e in entries.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if !n.starts_with("dummy_udc") && !n.starts_with("usbip-vudc") {
                return true;
            }
        }
    }
    if let Ok(model_bytes) = fs::read("/proc/device-tree/model") {
        let m = String::from_utf8_lossy(&model_bytes).to_ascii_lowercase();
        if m.contains("raspberry pi 5")
            || m.contains("raspberry pi 4")
            || m.contains("raspberry pi zero")
            || m.contains("model a")
            || m.contains("compute module")
        {
            return true;
        }
    }
    false
}

fn detect_primary_ipv4() -> Option<String> {
    let mut command = Command::new("ip");
    command.args(["-4", "-o", "addr", "show", "scope", "global"]);
    if let Ok(text) = ControlState::sample_command(command, Duration::from_millis(500)) {
        for line in text.lines() {
            if let Some(ip) = line.split_once("inet ")
                .and_then(|(_, address)| address.split_once('/'))
                .and_then(|(ip, _)| ip.parse::<std::net::Ipv4Addr>().ok())
                && !ip.is_loopback()
            {
                return Some(ip.to_string());
            }
        }
    }
    // Fallback UDP route probe (no packets sent)
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("10.255.255.255:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                return Some(local.ip().to_string());
            }
        }
    }
    None
}

fn format_hms_ms() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let secs = total_secs % 60;
    let mins = (total_secs / 60) % 60;
    let hours = (total_secs / 3600) % 24;
    format!("{hours:02}:{mins:02}:{secs:02}.{millis:03}Z")
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn query_param<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let q = target.split_once('?')?.1;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

fn url_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex, 16) {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_pairs(target: &str) -> Vec<(String, String)> {
    let Some((_, q)) = target.split_once('?') else {
        return Vec::new();
    };
    q.split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((url_decode(k), url_decode(v)))
        })
        .collect()
}

pub fn spawn_http_server(
    bind_addr: String,
    control: Arc<ControlState>,
    fixture: bool,
) -> std::io::Result<thread::JoinHandle<()>> {
    let listener = TcpListener::bind(&bind_addr)?;
    let sampler = Arc::downgrade(&control);
    thread::Builder::new().name("daemon-status".into()).spawn(move || {
        while let Some(state) = sampler.upgrade() {
            if state.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let ip = detect_primary_ipv4().unwrap_or_else(|| "127.0.0.1".into());
            *state.primary_ip.lock().unwrap() = ip;
            let result = state.probe_daemons(Duration::from_secs(2)).ok();
            *state.daemon_status.lock().unwrap() = result;
            drop(state);
            thread::sleep(Duration::from_secs(1));
        }
    })?;
    control.push_log(format!("[http] Dashboard & CTAP console listening on http://{bind_addr}/"));

    serve_listener(listener, control, fixture && bind_addr == "127.0.0.1:18088")
}

/// Serve a pre-bound socket without spawning system status probes. Callers
/// using port zero can keep the socket bound while discovering its address.
pub fn serve_dashboard(
    listener: TcpListener,
    control: Arc<ControlState>,
) -> std::io::Result<thread::JoinHandle<()>> {
    serve_listener(listener, control, false)
}

fn serve_listener(
    listener: TcpListener,
    control: Arc<ControlState>,
    fixture: bool,
) -> std::io::Result<thread::JoinHandle<()>> {
    let live = fixture && listener.local_addr()?.ip().is_loopback();
    listener.set_nonblocking(true)?;
    Ok(thread::spawn(move || {
        while !control.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // Accepted sockets inherit O_NONBLOCK on BSD systems.
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    handle_client(&mut stream, &control, live);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }))
}

const TEST_JOB: &str = "/run/fidont-dashboard-job";
const TEST_RESULT: &str = "/run/fidont-dashboard-result";
const TEST_UNIT: &str = "fidont-dashboard-tests.service";

fn dashboard_intent(headers: &str, expected: &str) -> Option<()> {
    // A browser must be on this dashboard origin to send a non-simple header.
    let mut host = None;
    let mut origin = None;
    let mut intent = false;
    for line in headers.lines().skip(1).take_while(|l| !l.is_empty()) {
        let (key, value) = line.split_once(':')?;
        match key.to_ascii_lowercase().as_str() {
            "host" if host.is_none() => host = Some(value.trim()),
            "origin" if origin.is_none() => origin = Some(value.trim()),
            "x-fidont-test" if !intent && value.trim() == expected => intent = true,
            "x-fidont-test" => return None,
            "host" | "origin" => return None,
            _ => {}
        }
    }
    if !intent || origin? != format!("http://{}", host?) { return None; }
    Some(())
}

fn test_request(target: &str, headers: &str) -> Option<String> {
    dashboard_intent(headers, "start")?;
    let target = target.strip_suffix("&profile=current")
        .or_else(|| target.strip_suffix("&profile=factory")).unwrap_or(target);
    let mode = query_param(target,"mode")?;
    let runner = query_param(target,"runner")?;
    let bus = query_param(target,"bus")?;
    if !matches!(mode,"integrity"|"regression"|"full"|"negative"|"negraw"|"negversions"|"negaaguid") || (mode=="full" && bus!="both") || !matches!(runner,"both"|"rust"|"reference")
        || !matches!(bus,"both"|"hid"|"ccid")
        || target != format!("/api/conformance?mode={mode}&runner={runner}&bus={bus}") {
        return None;
    }
    Some(format!("{mode} {runner} {bus}\n"))
}

fn rust_tests_only() -> bool {
    !std::path::Path::new("/usr/local/lib/fidont-tests/reference.cjs").is_file()
}

fn supported_test_job(job: &str, rust_only: bool) -> bool {
    !rust_only || matches!(job.split_whitespace().collect::<Vec<_>>().as_slice(),
        ["integrity" | "regression" | "negative" | "negraw" | "negversions" | "negaaguid", "rust", "both" | "hid" | "ccid"])
}

fn vm_tests_enabled() -> bool {
    cfg!(target_os="linux")
        && std::path::Path::new("/etc/systemd/system/fidont-dashboard-tests.service").is_file()
        && std::env::current_exe().is_ok_and(|p| p == std::path::Path::new("/usr/local/bin/fidont-pi"))
        && std::env::var("FIDONT_GPIO_PIN").as_deref() == Ok("none")
        && std::env::var("FIDONT_HTTP_ADDR").as_deref() == Ok("0.0.0.0:8080")
}

fn test_session(headers: &str) -> Option<String> {
    let mut values = headers.lines().skip(1).take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .filter(|(k,_)| k.eq_ignore_ascii_case("x-fidont-session"));
    let id = match values.next() {
        Some((_,v)) => v.trim().to_string(),
        None => std::fs::read_to_string("/proc/sys/kernel/random/uuid").ok()?.trim().to_string(),
    };
    if values.next().is_some() || id.len()!=36 || !id.bytes().enumerate().all(|(i,b)| {
        if matches!(i,8|13|18|23) {b==b'-'} else {b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()}
    }) {return None;}
    Some(id)
}

#[test]
fn dashboard_requires_one_well_formed_session() {
    let valid = "50000000-0000-4000-8000-000000000001";
    let header = format!("POST / HTTP/1.1\r\nX-FIDOnt-Session: {valid}\r\n");
    assert_eq!(test_session(&header).as_deref(),Some(valid));
    assert!(test_session(&header.repeat(2)).is_none());
    assert!(test_session(&header.replace(valid,"invalid")).is_none());
}

fn start_tests(request: &str) -> std::io::Result<()> {
    use std::fs::{OpenOptions, remove_file};
    let mut file = OpenOptions::new().write(true).create_new(true).open(TEST_JOB)?;
    let start = || std::process::Command::new("/usr/bin/systemctl")
        .args(["start","--no-block",TEST_UNIT]).status();
    if file.write_all(request.as_bytes()).is_ok() && start().is_ok_and(|s| s.success()) {
        return Ok(());
    }
    let _ = remove_file(TEST_JOB);
    Err(std::io::Error::other("Unable to start test service"))
}

#[test]
fn dashboard_test_request_validation() {
    assert!(supported_test_job("regression rust both", true));
    assert!(supported_test_job("integrity rust ccid", true));
    for job in ["regression both hid", "full reference both", "integrity reference hid", "full rust both"] {
        assert!(!supported_test_job(job,true));
    }
    assert!(supported_test_job("full reference both", false));
    let h="POST / HTTP/1.1\r\nHost: vm:8080\r\nOrigin: http://vm:8080\r\nX-FIDOnt-Test: start\r\n\r\n";
    let full="/api/conformance?mode=full&runner=reference&bus=both";
    assert_eq!(test_request(full,h).as_deref(),Some("full reference both\n"));
    for profile in ["factory", "current"] {
        assert!(test_request(&format!("{full}&profile={profile}"),h).is_some());
    }
    for suffix in ["&profile=unknown", "&profile=current&profile=factory", "&profile="] {
        assert!(test_request(&format!("{full}{suffix}"),h).is_none());
    }
    assert!(test_request(&full.replace("reference","rust"),h).is_some());
    assert!(test_request(&full.replace("reference","both"),h).is_some());
    for invalid in [full.replace("reference","unknown"),full.replace("both","ccid")] {
        assert!(test_request(&invalid,h).is_none());
    }
    let url="/api/conformance?mode=regression&runner=both&bus=hid";
    assert_eq!(test_request(url,h).as_deref(),Some("regression both hid\n"));
    assert!(test_request(url,&h.replace("http://vm","http://elsewhere")).is_none());
    assert!(test_request(url,&h.replace("start","")).is_none());
    for v in ["hid&bus=ccid","hid%20ccid","hid;echo","usbip"] {
        assert!(test_request(&url.replace("hid",v),h).is_none());
    }
}

fn handle_client(stream: &mut std::net::TcpStream, control: &Arc<ControlState>, live: bool) {
    let mut buf = [0u8; 16384];
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut n = 0;
    let error = |socket: &mut std::net::TcpStream, status: &str| {
        let _ = write!(socket, "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    };
    loop {
        if n == buf.len() {
            return error(stream, "431 Request Header Fields Too Large");
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return error(stream, "408 Request Timeout");
        }
        let start = n.saturating_sub(3);
        match stream.read(&mut buf[n..]) {
            Ok(0) => return error(stream, "400 Bad Request"),
            Ok(count) => n += count,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return error(stream, "408 Request Timeout"),
        }
        if buf[start..n].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut parts = req.lines().next().unwrap_or("").split_whitespace();
    let (Some(method), Some(target), Some("HTTP/1.0" | "HTTP/1.1"), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return error(stream, "400 Bad Request");
    };
    let path = target.split('?').next().unwrap_or("/");

    if method == "GET" && (path == "/api/touchly/capture.csv" || path == "/api/touchly/capture.pcap") {
        let ext = if path.ends_with(".pcap") { "pcap" } else { "csv" };
        let ctype = if ext == "pcap" {
            "application/vnd.tcpdump.pcap"
        } else {
            "text/csv; charset=utf-8"
        };
        match control.touchly().read_capture_file(ext) {
            Ok((fname, data)) => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Disposition: attachment; filename=\"{fname}\"\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
                    data.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&data);
            }
            Err(err) => {
                let body = format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err));
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        }
        return;
    }

    let _transition = (method=="POST" && matches!(path,"/api/negative"|"/api/conformance"|"/api/signature-test"))
        .then(||control.negative.transition.lock().unwrap());
    // The job marker is created exclusively before the profile is sampled.
    // The isolated daemon runs from a different path and must accept setup.
    if method == "POST" && vm_tests_enabled() && std::path::Path::new(TEST_JOB).exists() {
        return error(stream, "409 Conflict");
    }
    let (status, content_type, body) = match (method, path) {
        ("GET","/api/negative") => ("200 OK","application/json",control.negative.status()),
        ("POST","/api/negative") => {
            if dashboard_intent(&req,"negative").is_none(){return error(stream,"403 Forbidden")}
            if !control.negative.fixture.load(Ordering::Relaxed) {
                let mut tokens=req.lines().skip(1).take_while(|l|!l.is_empty()).filter_map(|l|l.split_once(':')).filter(|(k,_)|k.eq_ignore_ascii_case("X-FIDOnt-Session")).map(|(_,v)|v.trim());
                if tokens.next()!=Some(control.negative.session())||tokens.next().is_some(){return error(stream,"409 Conflict")}
            }
            let start=target=="/api/negative?start";
            if start || target=="/api/negative?stop" {
                let Ok(_usb)=control.usb_transition.try_lock() else{return error(stream,"409 Conflict")};
                let Some(owner)=control.attestation_owner.lock().unwrap().upgrade() else{return error(stream,"409 Conflict")};
                let Ok(_ctap)=owner.try_lock() else{return error(stream,"409 Conflict")};
                if control.negative.busy() || control.presence.lock().unwrap().ccid.is_some() || control.negative.external()==start || control.qualifying() || control.waiting_for_up.load(Ordering::Relaxed)
                    || (start && control.signature_test.status()!="der") || crate::negative::switch(start).is_err(){
                    return error(stream,"409 Conflict")
                }
                let _=stream.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _=stream.flush();
                std::process::exit(0)
            } else {
                let mut rps=req.lines().skip(1).take_while(|l|!l.is_empty()).filter_map(|l|l.split_once(':')).filter(|(k,_)|k.eq_ignore_ascii_case("X-FIDOnt-RP"));
                let rp=rps.next().map_or("",|(_,v)|v.trim());
                if rps.next().is_some() || control.signature_test.status()!="der" || !control.negative.arm(target,rp){return error(stream,"400 Bad Request")}
            }
            ("200 OK","application/json",control.negative.status())
        }
        ("POST", "/api/signature-test") => {
            if control.negative.enabled() && target!="/api/signature-test?mode=der" && target!="/api/signature-test?mode=off"{return error(stream,"409 Conflict")}
            if dashboard_intent(&req, "signature").is_none() {
                return error(stream, "403 Forbidden");
            }
            let mut rp = req.lines().skip(1).take_while(|l| !l.is_empty()).filter_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("X-FIDOnt-RP").then(|| value.trim())
            });
            let name = rp.next();
            if rp.next().is_some() || !control.signature_test.set(target, name) {
                return error(stream, "400 Bad Request");
            }
            let st = control.signature_test.status();
            if st == "der" {
                control.record_event("Negative test fault cleared (WebAuthn-compliant defaults)");
            } else if st.starts_with("compressed_ec_key_") {
                control.record_event(&format!(
                    "WEBAUTHN VIOLATION (Negative Test): Compressed EC2 public key (y:bool) armed ({st}) — violates WebAuthn §6.5.1.1 / CTAP2"
                ));
            } else if st.starts_with("cose_") {
                control.record_event(&format!(
                    "WEAK/INVALID COSE KEY (Negative Test): Credential public key fault armed ({st})"
                ));
            } else if st.starts_with("packed_self_alg_mismatch_") {
                control.record_event(&format!(
                    "ATTESTATION ALG MISMATCH (Negative Test): Packed-self attStmt.alg mismatch armed ({st})"
                ));
            } else if st.starts_with("reg_cred_id_")
                || st.starts_with("reg_nonzero_aaguid_self_")
            {
                control.record_event(&format!(
                    "AUTH DATA MUTATION (Negative Test): Credential ID / self-attestation fault armed ({st})"
                ));
            } else if st.starts_with("assert_be") || st.starts_with("reg_be") {
                control.record_event(&format!(
                    "BACKUP FLAG MUTATION (Negative Test): BE/BS authData flag override armed ({st})"
                ));
            } else if st.starts_with("x509_") {
                control.record_event(&format!(
                    "NEGATIVE X.509 ATTESTATION (Negative Test): Packed certificate profile armed ({st})"
                ));
            } else if st.contains("counter_") {
                control.record_event(&format!(
                    "SIGN COUNT OVERRIDE (Negative Test): Counter fault armed ({st})"
                ));
            } else if st.contains("uv_false")
                || st.starts_with("reg_at0_")
                || st.contains("ed1_missing_ext")
                || st.contains("trailing_authdata")
                || st.starts_with("assert_oversized_ed1")
                || st.contains("bad_rpid_hash")
            {
                control.record_event(&format!(
                    "AUTH DATA MUTATION (Negative Test): authData/flag fault armed ({st})"
                ));
            } else {
                control.record_event(&format!("Assertion signature fault armed: {st} (INVALID — negative testing)"));
            }
            ("200 OK", "application/json", "{}".into())
        }
        ("GET", "/") | ("GET", "/index.html") => {
            let page = if rust_tests_only() {
                INDEX_HTML.replace("const rustOnly=false;", "const rustOnly=true;")
            } else { INDEX_HTML.to_string() };
            ("200 OK", "text/html; charset=utf-8", page)
        }
        ("GET", "/api/conformance") => {
            let body = if !vm_tests_enabled() {
                r#"{"state":"unavailable"}"#.into()
            } else if std::path::Path::new(TEST_JOB).exists() {
                let job = std::fs::read_to_string(TEST_JOB).unwrap_or_default();
                let id = job.split_whitespace().nth(3).unwrap_or("");
                format!(r#"{{"state":"running","phase":"Preparing or restoring USB","session":"{}"}}"#,json_escape(id))
            } else {
                std::fs::read_to_string(TEST_RESULT).unwrap_or_else(|_| r#"{"state":"idle"}"#.into())
            };
            ("200 OK","application/json",body)
        }
        ("POST", "/api/conformance") => {
            let Some(job) = test_request(target,&req) else { return error(stream,"400 Bad Request"); };
            if control.negative.enabled() || control.signature_test.status()!="der"{return error(stream,"409 Conflict")}
            if !vm_tests_enabled() || !supported_test_job(&job, rust_tests_only()) {
                return error(stream,"403 Forbidden");
            }
            let Some(session) = test_session(&req) else {return error(stream,"400 Bad Request");};
            let profile = if target.ends_with("&profile=current") { " current" } else { "" };
            let job = format!("{} {session}{profile}\n",job.trim());
            if control.waiting_for_up.load(Ordering::Relaxed) || start_tests(&job).is_err() {
                return error(stream,"409 Conflict");
            }
            ("202 Accepted","application/json",format!(r#"{{"state":"running","session":"{session}"}}"#))
        }
        ("GET", "/api/qualification") => {
            let status = std::fs::read_to_string("/run/fidont-qualification/status")
                .unwrap_or_default();
            let state = match status.trim() {
                "running" | "passed" | "failed" => status.trim(),
                _ => "unavailable",
            };
            ("200 OK", "application/json", format!(r#"{{"state":"{state}"}}"#))
        }
        ("GET", "/api/status") => ("200 OK", "application/json", control.status_json()),
        ("GET", "/api/scp-trust-anchor") => (
            "200 OK",
            "application/json",
            control.scp_trust_anchors_json(),
        ),
        ("GET", "/api/logs") => {
            let since = query_param(target, "since")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            ("200 OK", "application/json", control.logs_json(since))
        }
        ("POST", "/api/logs/clear") => {
            control.clear_logs();
            ("200 OK", "application/json", "{\"ok\":true}".to_string())
        }
        ("POST", "/api/qualification/touch") => {
            let param = |key| query_param(target, key).unwrap_or("");
            if control.qualify_touch(param("session"), param("transport"), param("digest")) {
                ("200 OK", "application/json", "{}".to_string())
            } else {
                ("409 Conflict", "application/json", "{}".to_string())
            }
        }
        ("POST", "/api/touch") => {
            control.approve_up("Web/HTTP");
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/deny") => {
            control.decline_up("Web/HTTP");
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/mode") => {
            if let Some(val) = query_param(target, "up") {
                if let Some(mode) = UpMode::parse(val) {
                    control.set_up_mode(mode);
                    if let Some(delay) = query_param(target, "auto_delay_ms").and_then(|v| v.parse::<u64>().ok()) {
                        control.auto_delay_ms.store(delay, Ordering::Relaxed);
                    }
                    ("200 OK", "application/json", control.status_json())
                } else {
                    ("400 Bad Request", "application/json", "{\"error\":\"invalid up mode\"}".to_string())
                }
            } else {
                ("400 Bad Request", "application/json", "{\"error\":\"missing up=auto|interactive\"}".to_string())
            }
        }
        ("POST", "/api/config") => {
            if let Some(delay) = query_param(target, "auto_delay_ms").and_then(|v| v.parse::<u64>().ok()) {
                control.auto_delay_ms.store(delay.min(10_000), Ordering::Relaxed);
                control.record_event(&format!("Auto-UP delay set to {delay} ms"));
            }
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/debug") => {
            let enable = match query_param(target, "enable") {
                Some("true" | "1" | "on") => true,
                Some("false" | "0" | "off") => false,
                _ => !control.debug_enabled.load(Ordering::Relaxed),
            };
            control.set_debug_enabled(enable);
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/soft-reboot") => {
            control.record_event("Soft cold-boot requested via Web UI");
            control.cold_boot_requested.store(true, Ordering::SeqCst);
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/factory-reset") => {
            let mut state = control.factory_reset.lock().unwrap();
            if matches!(*state, "requested" | "running") {
                (
                    "409 Conflict",
                    "application/json",
                    r#"{"error":"reset pending"}"#.into(),
                )
            } else {
                *state = "requested";
                drop(state);
                control.record_event("Credential & PIN factory reset requested via Web UI");
                ("202 Accepted", "application/json", control.status_json())
            }
        }
        ("POST", "/api/usb-mode") => {
            let mode = query_param(target, "mode").unwrap_or("");
            match control.switch_usb_mode(mode) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/usb-profile") => {
            let profile = query_param(target, "profile").unwrap_or("");
            match control.switch_usb_profile(profile) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/ccid-security") => {
            let pol = query_param(target, "policy").unwrap_or("");
            if let Some(p) = CcidSecurityPolicy::parse(pol) {
                control.set_ccid_policy(p);
                ("200 OK", "application/json", control.status_json())
            } else {
                (
                    "400 Bad Request",
                    "application/json",
                    "{\"error\":\"expected policy=optional|require-scp|require-scp11b|require-exp-pqc\"}".to_string(),
                )
            }
        }
        ("POST", "/api/conformance-mode") => {
            let enable = match query_param(target, "enable") {
                Some("true" | "1" | "on") => true,
                Some("false" | "0" | "off") => false,
                _ => !control.is_conformance_mode(),
            };
            control.set_conformance_mode(enable);
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/ccid-admin") => {
            let allow = match query_param(target, "allow") {
                Some("true" | "1" | "on") => true,
                Some("false" | "0" | "off") => false,
                _ => !control.ccid_allow_admin.load(Ordering::Relaxed),
            };
            control.ccid_allow_admin.store(allow, Ordering::Relaxed);
            control.record_event(&format!(
                "CCID admin/conformance commands {}",
                if allow { "enabled" } else { "disabled (ceremony-only)" }
            ));
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/service") => {
            let svc = query_param(target, "target").unwrap_or("");
            let act = query_param(target, "action").unwrap_or("");
            match control.control_daemon_service(svc, act) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/power-cycle") => match control.trigger_usb_power_cycle() {
            Ok(msg) => (
                "200 OK",
                "application/json",
                format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&msg)),
            ),
            Err(err) => (
                "500 Internal Server Error",
                "application/json",
                format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
            ),
        },
        ("GET", "/api/touchly/status") => (
            "200 OK",
            "application/json",
            control.touchly().status_json(),
        ),
        ("POST", "/api/touchly/config") => {
            let pairs = query_pairs(target);
            match control.touchly().update_config(&pairs, control) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/touchly/vh-devices") => {
            let vids = query_param(target, "vids").map(url_decode).unwrap_or_default();
            match control.touchly().set_vh_allowed_devices(&vids, control) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/touchly/action") => {
            let cmd = query_param(target, "cmd").unwrap_or("");
            match control.touchly().run_touch_action(cmd, control) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/touchly/daemon") => {
            let cmd = query_param(target, "cmd").unwrap_or("");
            let filter = query_param(target, "filter").map(url_decode);
            let res = match cmd {
                "start" => control.touchly().start_daemon(control),
                "stop" => control.touchly().stop_daemon(control),
                "arm" => control.touchly().send_daemon_cmd("arm", filter.as_deref(), control),
                "trigger" => control.touchly().send_daemon_cmd("start", filter.as_deref(), control),
                "cancel" => control.touchly().send_daemon_cmd("stop", None, control),
                _ => Err("Expected cmd=start|stop|arm|trigger|cancel".to_string()),
            };
            match res {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/touchly/usbmon") => {
            let act = query_param(target, "action").unwrap_or("");
            match control.touchly().control_usbmon(act, control) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/touchly/power") => {
            let act = query_param(target, "action").unwrap_or("");
            match control.touchly().control_usb_power(act, control) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/attestation/pq-default" | "/api/attestation/enterprise-default"
            | "/api/attestation/enterprise") => {
            let intent = req.lines().skip(1).take_while(|line| !line.is_empty())
                .any(|line| line.eq_ignore_ascii_case("X-Fidont-Attestation: update"));
            if !intent {
                ("403 Forbidden", "application/json", r#"{"error":"Missing dashboard intent"}"#.into())
            } else {
                match control.configure_attestation(path, target) {
                    Ok(()) => ("200 OK", "application/json", control.status_json()),
                    Err((code, msg)) => {
                        let status = match code {
                            400 => "400 Bad Request",
                            403 => "403 Forbidden",
                            409 => "409 Conflict",
                            503 => "503 Service Unavailable",
                            _ => "500 Internal Server Error",
                        };
                        (status, "application/json", format!(r#"{{"error":"{msg}"}}"#))
                    }
                }
            }
        }
        #[cfg(feature = "pq-batch-lab")]
        ("GET", "/api/attestation/pq-batch") if live => {
            let guard = control.pq_batch.lock().unwrap();
            let body = match guard.as_ref() {
                None => r#"{"mode":"factory"}"#.to_string(),
                Some(m) => format!("{{\"profile\":{},\"root\":\"{}\",\"leaf\":\"{}\"}}",
                    ControlState::packed_attestation_json_from(m.config),
                    crate::metadata::base64_encode(&m.root_cert_der),
                    crate::metadata::base64_encode(&m.leaf_cert_der)),
            };
            ("200 OK", "application/json", body)
        }
        #[cfg(feature = "pq-batch-lab")]
        ("POST", "/api/attestation/pq-batch") if live => {
            if !req.lines().skip(1).take_while(|line| !line.is_empty())
                .any(|line| line.eq_ignore_ascii_case("X-Fidont-Attestation: update")) {
                ("403 Forbidden", "application/json", r#"{"error":"Missing dashboard intent"}"#.into())
            } else {
                match control.configure_attestation(path, target) {
                    Ok(()) => ("200 OK", "application/json", "{}".to_string()),
                    Err((code, msg)) => (match code {
                        400 => "400 Bad Request", 409 => "409 Conflict", _ => "503 Service Unavailable",
                    }, "application/json", format!(r#"{{"error":"{msg}"}}"#)),
                }
            }
        }
        ("GET", "/api/attestation") => (
            "200 OK",
            "application/json",
            control.packed_attestation_json(),
        ),
        ("POST", "/api/attestation") => {
            let cur = control
                .pending_packed_attestation()
                .unwrap_or_else(|| control.packed_attestation());
            let batch_res = match query_param(target, "batch_key") {
                Some(v) => BatchKeyAlg::parse(v).ok_or_else(|| {
                    format!(
                        "Invalid batch_key '{v}' (expected p256, p384, p521, mldsa65, mldsa87)"
                    )
                }),
                None => Ok(cur.batch_key),
            };
            let sig_res = match query_param(target, "cert_sig") {
                Some(v) => CertSigAlg::parse(v).ok_or_else(|| {
                    format!(
                        "Invalid cert_sig '{v}' (expected p256, p384, p521, rsa4096, mldsa65, mldsa87)"
                    )
                }),
                None => Ok(cur.cert_sig),
            };
            match (batch_res, sig_res) {
                (Ok(batch_key), Ok(cert_sig)) => {
                    let revision = control.request_packed_attestation(PackedAttestationConfig {
                        batch_key,
                        cert_sig,
                    });
                    let _ = control.try_apply_packed_attestation();
                    control.update_reply("attestation", revision, || {
                        control.packed_attestation_json()
                    })
                }
                (Err(e), _) | (_, Err(e)) => (
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                ),
            }
        }
        // Separate, static CTAP1 fixture, not the current FIDO2 GetInfo projection.
        ("GET", "/api/metadata/u2f") => (
            "200 OK",
            "application/json",
            include_str!("../../metadata/metadata_u2f.json").to_owned(),
        ),
        // The isolated runner uses the bare metadata URL as its live snapshot.
        // Downloads and the public dashboard always use MDS placeholders.
        ("GET", "/api/metadata" | "/api/fixture/live-info")
            if path == "/api/metadata" || (live && target == path) =>
        {
            let snapshot = if live && target == path {
                control.mds3_metadata_json()
            } else {
                control.conformance_metadata_json()
            };
            match snapshot {
                Some(body) => ("200 OK", "application/json", body),
                None => (
                    "503 Service Unavailable",
                    "application/json",
                    r#"{"error":"authenticator GetInfo unavailable"}"#.to_string(),
                ),
            }
        }
        ("GET", "/api/revision") => {
            let kind = query_param(target, "kind").unwrap_or("");
            let id = query_param(target, "revision").and_then(|v| v.parse().ok());
            match id.and_then(|v| control.revision(kind, Some(v))) {
                Some((id, status)) => (
                    "200 OK",
                    "application/json",
                    format!(r#"{{"kind":"{kind}","revision":{id},"state":"{status}"}}"#),
                ),
                None => (
                    "404 Not Found",
                    "application/json",
                    r#"{"error":"unknown or expired revision"}"#.into(),
                ),
            }
        }
        (_, "/api/credentials") if control.credential_access == Access::Off
            || (method != "GET" && control.credential_access != Access::Full) =>
            ("403 Forbidden", "application/json", r#"{"error":"Credential access is restricted"}"#.into()),
        (_, "/api/credentials") if control.committed_state().credentials.is_none() =>
            ("503 Service Unavailable", "application/json", control.credentials_json()),
        ("GET", "/api/credentials") if query_param(target, "id").is_none()
            && query_param(target, "revision")
                .and_then(|s| u128::from_str_radix(s, 16).ok())
                == Some(control.committed_state().credential_revision) =>
            ("204 No Content", "application/json", String::new()),
        ("GET", "/api/credentials") => match query_param(target, "id") {
            None => ("200 OK", "application/json", control.credentials_json()),
            Some(raw) => match crate::credentials::parse_hex(&url_decode(raw))
                .and_then(|id| control.credential_json(&id))
            {
                Some(json) => ("200 OK", "application/json", json),
                None => (
                    "404 Not Found",
                    "application/json",
                    r#"{"ok":false,"error":"Credential not found"}"#.to_string(),
                ),
            },
        },
        ("POST", "/api/credentials") => {
            let id = query_param(target, "id").and_then(|v| crate::credentials::parse_hex(&url_decode(v)));
            let action = query_param(target, "action").and_then(CredentialAction::parse);
            let error = |status, msg: &str| {
                (status, "application/json", format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(msg)))
            };
            let revision = query_param(target, "revision")
                .filter(|s| s.len() == 32)
                .and_then(|s| u128::from_str_radix(s, 16).ok());
            match (id, action, revision) {
                (Some(id), Some(action), Some(revision)) => match control.manage_credential(&id, action, revision) {
                    Ok(changed) => (
                        "200 OK",
                        "application/json",
                        format!(
                            "{{\"ok\":true,\"changed\":{changed},\"list\":{}}}",
                            control.credentials_json()
                        ),
                    ),
                    Err(CredentialRequestError::Busy) => error(
                        "503 Service Unavailable",
                        "Authenticator is busy with a CTAP request (touch pending?). Try again.",
                    ),
                    Err(CredentialRequestError::Unavailable) => {
                        error("503 Service Unavailable", "Credential management is unavailable")
                    }
                    Err(CredentialRequestError::Refused(err)) => error(err.http_status(), &err.to_string()),
                },
                _ => error(
                    "400 Bad Request",
                    "Provide id, current revision and action=delete|disable|enable",
                ),
            }
        }
        ("GET", "/api/algorithms") => ("200 OK", "application/json", control.algorithms_json()),
        ("POST", "/api/algorithms") => {
            if let Some(mod_str) = query_param(target, "rsa_modulus") {
                match parse_rsa_modulus_mode(mod_str) {
                    Some(mode) => match control.configure_rsa_modulus(mode) {
                        Ok(()) => ("200 OK", "application/json", control.algorithms_json()),
                        Err((code, msg)) => (
                            match code {
                                400 => "400 Bad Request",
                                409 => "409 Conflict",
                                503 => "503 Service Unavailable",
                                _ => "500 Internal Server Error",
                            },
                            "application/json",
                            format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(msg)),
                        ),
                    },
                    None => (
                        "400 Bad Request",
                        "application/json",
                        "{\"ok\":false,\"error\":\"Choose RSA modulus paired, 2048, 3072 or 4096\"}"
                            .to_string(),
                    ),
                }
            } else if let Some(exp_str) = query_param(target, "rsa_exponent") {
                match exp_str.parse::<u32>() {
                    Ok(exp) => match control.configure_rsa_exponent(exp) {
                        Ok(()) => ("200 OK", "application/json", control.algorithms_json()),
                        Err((code, msg)) => (
                            match code {
                                400 => "400 Bad Request",
                                409 => "409 Conflict",
                                503 => "503 Service Unavailable",
                                _ => "500 Internal Server Error",
                            },
                            "application/json",
                            format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(msg)),
                        ),
                    },
                    Err(_) => (
                        "400 Bad Request",
                        "application/json",
                        "{\"ok\":false,\"error\":\"Choose RSA public exponent 65537 or 65539\"}"
                            .to_string(),
                    ),
                }
            } else {
            let scope = query_param(target, "scope").unwrap_or("credential");
            let res = if let Some(preset) = query_param(target, "preset") {
                control.apply_algorithm_preset(scope, preset)
            } else if let Some(disabled_csv) = query_param(target, "disabled") {
                let mut parsed = Vec::new();
                let mut parse_err = None;
                for tok in disabled_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|_| !disabled_csv.is_empty())
                {
                    match tok.parse::<i64>() {
                        Ok(v) => parsed.push(v),
                        Err(_) => {
                            parse_err = Some(format!("Invalid COSE algorithm integer: '{tok}'"));
                            break;
                        }
                    }
                }
                if let Some(e) = parse_err {
                    Err(e)
                } else {
                    control.set_disabled_algorithms(scope, parsed)
                }
            } else if let Some(alg_str) = query_param(target, "alg") {
                match alg_str.parse::<i64>() {
                    Ok(alg) => match query_param(target, "enable").unwrap_or("true") {
                        "1" | "true" | "on" | "yes" => {
                            control.set_algorithm_enabled(scope, alg, true)
                        }
                        "0" | "false" | "off" | "no" => {
                            control.set_algorithm_enabled(scope, alg, false)
                        }
                        _ => Err("Invalid enable flag".into()),
                    },
                    Err(_) => Err(format!("Invalid COSE algorithm integer: '{alg_str}'")),
                }
            } else {
                Err("Provide alg & enable, preset, or disabled query parameter".to_string())
            };
            match res {
                Ok(id) => {
                    let _ = control.try_persist_algorithms();
                    control.update_reply("algorithms", id, || control.algorithms_json())
                }
                Err(err) => (
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
            }
        }
        _ => (
            "404 Not Found",
            "application/json",
            "{\"error\":\"not found\"}".to_string(),
        ),
    };

    let extra_hdr = if path == "/api/metadata/u2f"
        && status == "200 OK"
        && matches!(query_param(target, "download"), Some("1" | "true"))
    {
        "Content-Disposition: attachment; filename=\"metadata_u2f.json\"\r\n"
    } else if path == "/api/metadata"
        && status == "200 OK"
        && matches!(query_param(target, "download"), Some("1" | "true"))
    {
        "Content-Disposition: attachment; filename=\"fidont_mds3_metadata.json\"\r\n"
    } else {
        ""
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
        body.len()
    );
    // A large inventory must not stall the single dashboard thread on a blocked write.
    if path == "/api/credentials"
        && stream.set_write_timeout(Some(Duration::from_secs(2))).is_err()
    {
        return;
    }
    let _ = stream.write_all(response.as_bytes());
}

const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FIDOn't Authenticator — Console, VirtualHere &amp; USB/IP</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 18px; }
  .header { max-width: 1320px; margin: 0 auto 14px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
  .header h1 { margin: 0; font-size: 1.3rem; letter-spacing: -0.01em; }
  .badges { display: flex; flex-wrap: wrap; gap: 8px; }
  .badge { padding: 5px 11px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; background: #1e293b; border: 1px solid #334155; }
  .badge.wait { background: #f59e0b; color: #0f172a; border-color: #fbbf24; animation: pulse 0.9s infinite; }
  .badge.ok { background: #064e3b; color: #6ee7b7; border-color: #059669; }
  .badge.warn { background: #451a03; color: #fcd34d; border-color: #b45309; }
  @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.5} }
  .grid { max-width: 1320px; margin: 0 auto; display: grid; grid-template-columns: 450px 1fr; gap: 16px; align-items: start; }
  @media (max-width: 980px) { .grid { grid-template-columns: 1fr; } }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 14px; padding: 16px; box-shadow: 0 8px 24px rgba(0,0,0,0.35); margin-bottom: 14px; }
  .card h2 { margin: 0 0 11px; font-size: 0.9rem; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; }
  .row { display: flex; gap: 8px; margin-top: 8px; }
  button { flex: 1; padding: 10px 12px; border: 1px solid transparent; border-radius: 9px; font-size: 0.88rem; font-weight: 600; cursor: pointer; transition: opacity .15s, transform .05s; }
  button:hover { opacity: 0.93; }
  button:active { transform: translateY(1px); }
  .btn-touch { background: #10b981; color: #052e16; font-size: 1rem; padding: 13px; }
  .btn-deny { background: #ef4444; color: #fff; font-size: 1rem; padding: 13px; }
  .btn-sec { background: #1e293b; color: #e2e8f0; border-color: #334155; }
  .btn-sec.active { background: #2563eb; color: #fff; border-color: #3b82f6; }
  .btn-conf { background: #1e293b; color: #fcd34d; border-color: #b45309; padding: 11px 14px; font-size: 0.92rem; }
  .btn-conf.active { background: #d97706; color: #0b1120; border-color: #fbbf24; font-weight: 700; }
  .btn-sm { flex: initial; padding: 5px 10px; font-size: 0.76rem; border-radius: 7px; }
  .btn-danger { background: #3f151b; color: #fca5a5; border-color: #7f1d1d; }
  .svc-box { margin-top: 10px; padding: 10px 12px; background: #0b1120; border: 1px solid #1e293b; border-radius: 10px; }
  .svc-line { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 7px; font-size: 0.83rem; }
  .svc-line:last-child { margin-bottom: 0; }
  .svc-btns { display: flex; gap: 5px; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; margin-left: 6px; }
  .pill.on { background: #064e3b; color: #6ee7b7; }
  .pill.off { background: #334155; color: #94a3b8; }
  .hint-box { margin-top: 9px; padding: 8px 10px; background: #070b14; border: 1px dashed #334155; border-radius: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.75rem; color: #93c5fd; word-break: break-all; cursor: pointer; }
  .kv { display: grid; grid-template-columns: 130px 1fr; row-gap: 6px; column-gap: 8px; font-size: 0.83rem; }
  .kv .k { color: #94a3b8; }
  .kv .v { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #f1f5f9; word-break: break-all; }
  .field-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-top: 9px; font-size: 0.85rem; color: #cbd5e1; }
  input[type="number"], input[type="text"], select { padding: 5px 8px; border-radius: 8px; border: 1px solid #334155; background: #0b1120; color: #f8fafc; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; }
  input[type="number"] { width: 82px; }
  .usb-dev-list { margin-top: 6px; display: flex; flex-direction: column; gap: 6px; }
  .usb-dev-row { display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 7px 9px; background: #0b1120; border: 1px solid #1e293b; border-radius: 8px; font-size: 0.77rem; }
  .usb-dev-meta { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #e2e8f0; word-break: break-word; }
  .sub-hdr { margin-top: 12px; padding-top: 10px; border-top: 1px solid #1f2937; font-size: 0.78rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: #93c5fd; }
  .alg-tier-box { margin-top: 8px; padding: 9px 10px; border-radius: 10px; background: #0b1120; border: 1px solid #1e293b; }
  .alg-tier-box.exp { border-color: rgba(180, 83, 9, 0.55); background: rgba(69, 26, 3, 0.18); }
  .alg-tier-hdr { display: flex; align-items: center; justify-content: space-between; font-size: 0.76rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #6ee7b7; }
  .alg-tier-box.exp .alg-tier-hdr { color: #fcd34d; }
  .alg-group-lbl { margin-top: 7px; margin-bottom: 4px; font-size: 0.71rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: #94a3b8; }
  .alg-grid { display: flex; flex-wrap: wrap; gap: 5px; }
  .alg-pill { flex: initial; padding: 4px 8px; font-size: 0.73rem; font-weight: 600; border-radius: 7px; border: 1px solid #334155; background: #0b1120; color: #64748b; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .alg-pill.on { background: #064e3b; color: #6ee7b7; border-color: #059669; }
  .alg-pill.arkg.on { background: #1e3a8a; color: #93c5fd; border-color: #3b82f6; }
  .alg-pill.exp.on { background: #451a03; color: #fcd34d; border-color: #b45309; }
  #credCard { scroll-margin-top: 16px; }
  #credCard input, #credCard select { min-width: 0; border: 1px solid #334155; color: #e2e8f0; background: #0b1120; border-radius: 7px; padding: 8px; }
  #credCard select { flex: 1; font-size: 12px; }
  .cred-group { font-size: 0.82rem; color: #93c5fd; margin: 8px 0 0; overflow-wrap: anywhere; }
  .cred-list { margin-top: 8px; display: flex; flex-direction: column; gap: 6px; max-height: 520px; overflow-y: auto; }
  .cred-row { padding: 8px 10px; background: #0b1120; border: 1px solid #1e293b; border-radius: 9px; font-size: 0.8rem; }
  .cred-row.disabled { opacity: 0.72; border-style: dashed; }
  .cred-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }
  .cred-rp { font-weight: 700; color: #f1f5f9; word-break: break-all; }
  .cred-user { margin-top: 2px; color: #94a3b8; font-size: 0.76rem; word-break: break-all; }
  .cred-alg { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.7rem; color: #93c5fd; white-space: nowrap; }
  .cred-btns { display: flex; gap: 5px; margin-top: 7px; }
  .cred-btns button { flex: 1; }
  .cred-detail { margin-top: 8px; padding-top: 8px; border-top: 1px solid #1f2937; }
  .cred-detail .kv { overflow-wrap: anywhere; grid-template-columns: 112px minmax(0,1fr); font-size: 0.74rem; }
  .cred-empty { color: #64748b; font-size: 0.8rem; padding: 6px 2px; }
  .preset-row { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 6px; }
  .console-wrap { display: flex; flex-direction: column; height: calc(100vh - 96px); min-height: 540px; }
  .console-toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 10px; }
  .console-toolbar .controls { display: flex; align-items: center; gap: 10px; font-size: 0.83rem; }
  .console-toolbar button { flex: initial; padding: 6px 12px; font-size: 0.8rem; }
  pre#logBox,pre#testLog { flex: 1; margin: 0; padding: 13px; background: #050811; border: 1px solid #1e293b; border-radius: 10px; overflow-y: auto; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem; line-height: 1.46; color: #cbd5e1; white-space: pre-wrap; word-break: break-word; }
  #testLog {height:clamp(260px, 50vh, 670px);overflow:auto}
  #testPanel:not([hidden]) {display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:14px;align-items:start}
  #testPanel>.card:first-child {grid-column:1/-1}
  #testPanel>.card {min-width:0}
  #testPanel .test-console {position:sticky;top:12px}
  @media(max-width:900px){
    #testPanel:not([hidden]) {grid-template-columns:minmax(0,1fr)}
    #testPanel .test-console {grid-row:2;position:static}
  }
  .l-ctap { color: #38bdf8; }
  .l-opensk { color: #a78bfa; }
  .l-touchly { color: #fbbf24; }
  .l-event { color: #34d399; }
  .l-err { color: #f87171; }
.test-nav,#testPanel { max-width:1320px;margin:0 auto 16px }
  .att-group {min-width:0;margin:14px 0 0;padding:12px;border:1px solid #334155;border-radius:10px;font-size:.84rem}
  .att-group legend {padding:0 6px;font-weight:600;color:#7dd3fc}
  #enterpriseSettings legend {color:#c4b5fd}
  .att-group p {font-size:.78rem;color:#a9bad1;line-height:1.5}
  .att-group .row {align-items:center;flex-wrap:wrap}
  .att-group select {padding:6px 8px;border:1px solid #475569;border-radius:7px;background:#0f172a;color:#e2e8f0}
  .att-group select:disabled {opacity:.6}
  .att-group [role=status] {overflow-wrap:anywhere;color:#cbd5e1}
  .test-nav {display:flex;gap:6px;border-bottom:1px solid #334155}
  .test-nav button {flex:none;background:transparent;color:#94a3b8;border-radius:0}
  .test-nav button[aria-pressed=true] {color:#7dd3fc;border-bottom:3px solid #38bdf8}
  #authPanel[hidden],#testPanel [hidden] {display:none}
  #testOptions {display:flex;align-items:end;flex-wrap:wrap;gap:14px;padding:0;border:0}
  #testOptions label,#testOptions button {flex:1 1 190px}
  #testOptions select {display:block;width:100%;margin-top:6px;padding:9px;background:#0b1120;color:#f8fafc;border:1px solid #475569;border-radius:8px}
  #testPanel p,#testSummary,#testOptions label {font-size:.86rem;line-height:1.6;color:#a9bad1}
  #testPanel button:disabled {cursor:default;opacity:.5}
  #testSummary {overflow-wrap:anywhere}
  #testProgress {width:100%;accent-color:#38bdf8;margin:14px 0}
  #testDownloads {margin-top:14px}
  .btn-test {background:#7dd3fc;color:#082f49}
  #testRows {font-size:.85rem;width:100%;text-align:left;border-collapse:collapse;margin-top:16px;overflow-wrap:anywhere}
  #testRows td,#testRows th {padding:10px 5px;border-top:1px solid #27354b}
  #testPanel [data-state=passed] {color:#6ee7b7}
  #testPanel [data-state=failed] {color:#fda4af}
  #negativePanel select {padding:9px;background:#0b1120;color:#f8fafc;border:1px solid #475569;border-radius:8px}
  #negativePanel fieldset {border:0;padding:0;min-width:0}
  #negativePanel p {font-size:.9rem;line-height:1.6;color:#cbd5e1}
  #negativePanel [hidden],#negativePanel[hidden],#authPanel[hidden] {display:none!important}
</style>
</head>
<body>
<div id="sigBanner" hidden role="alert" style="position:sticky;top:0;z-index:999;background:#842b14;padding:12px;color:white">
  <strong id="sigWarning"></strong> <button onclick="setSignatureTest('der')">Restore Valid</button>
</div>
<div class="header">
  <h1 id="hdrTitle">FIDOn't Authenticator</h1>
  <div class="badges">
    <span id="qualificationBadge" class="badge" hidden></span>
    <span id="verBadge" class="badge">v-</span>
    <span id="confBadge" class="badge warn" style="display:none">EXTERNAL TEST MODE</span>
    <span id="upBadge" class="badge">Idle</span>
    <span id="ipBadge" class="badge">IP: -</span>
    <span id="hidBadge" class="badge">HID: ?</span>
    <span id="ccidBadge" class="badge">CCID: ?</span>
    <span id="scpBadge" class="badge">SCP: none</span>
    <span id="usbBadge" class="badge">USB: ?</span>
    <span id="gpioBadge" class="badge" style="display:none">GPIO: none</span>
  </div>
</div>

<nav class="test-nav" aria-label="Dashboard">
  <button class="btn-sec" id="authTab" aria-pressed="true" onclick="showTests(false)">Authenticator</button>
  <button class="btn-sec" id="testTab" aria-pressed="false" onclick="showTests(true)">Conformance Tests</button>
  <button class="btn-sec" id="negTab" aria-pressed="false" onclick="showNegative()">Negative Tests</button>
</nav>
<div id="negBanner" role="alert" hidden style="background:#842b14;padding:12px"></div>
<section id="negativePanel" hidden>
  <div class="card">
    <h2>Negative Tests</h2>
    <p>Check that a client detects an invalid response. These results are separate from conformance qualification.</p>
    <div class="row">
      <label>Fault <select id="negFault" onchange="negFields()">
        <option value="versions">GetInfo · omit versions</option><option value="aaguid">GetInfo · omit AAGUID</option>
        <option value="raw">GetAssertion · raw ECDSA</option>
        <optgroup label="External USB only">
          <option value="option">GetInfo · rk as text</option>
          <option value="duplicate">GetInfo · duplicate algorithm</option>
          <option value="descriptor">GetAssertion · credential ID as text</option>
          <option value="authdata">MakeCredential · authData as text</option>
        </optgroup>
      </select></label>
      <label>Transport <select id="negBus"><option value="both">HID + CCID</option><option value="hid">HID</option><option value="ccid">CCID</option></select></label>
    </div>
  </div>
  <div class="grid">
    <div class="card">
      <h2>External USB client</h2>
      <p>Disconnect clients before switching. Starting restarts the authenticator with a temporary store and fresh test keys. Reconnect using physical USB, VirtualHere or USB/IP. Register new test credentials here. Stop discards temporary data and restores the original store. Reboot also restores the original store.</p>
      <button hidden id="negStart" onclick="negPost('start')">Start disposable session</button>
      <fieldset id="negLive" hidden>
        <div id="negRaw" hidden>
          <label>Algorithm <select id="negAlg"><option value="any">All supported ECDSA including composites</option><option value="es256">ES256</option><option value="es384">ES384</option><option value="es512">ES512</option></select></label>
          <input id="negRP" aria-label="RP filter" placeholder="Optional RP ID" maxlength="253">
        </div>
        <div class="row">
          <button onclick="negPost('once')">Next match · 2 min</button>
          <button onclick="negPost('repeat')">Repeat until cleared</button>
          <button class="btn-sec" onclick="negPost('clear')">Clear fault</button>
        </div>
        <p>Response changes are recorded before USB delivery. The external client must confirm rejection.</p>
        <pre id="negHistory"></pre>
        <button class="btn-sec" onclick="negPost('stop')">Stop and restore original store</button>
      </fieldset>
      <p id="negMessage" role="status"></p>
    </div>
    <div class="card">
      <h2>Verify the runners</h2>
      <p>VM only. USB sharing pauses. Each runner checks the baseline, one-shot and repeat faults, clearing and recovery before and after restart on disposable stores. Raw assertions use ES256.</p>
      <label>Profile <select id="negProfile"><option value="factory">Factory</option><option value="current">Current configuration</option></select></label>
      <label>Runner <select id="negRunner"><option value="both">Both runners</option><option value="rust">Rust</option><option value="reference">ECMAScript</option></select></label>
      <div class="row">
        <button disabled id="negOne" onclick="runNegative('neg'+testEl('negFault').value)">Verify selected fault</button>
        <button disabled id="negAll" onclick="runNegative('negative')">Verify all three</button>
      </div>
      <p>Built-in verification covers only versions, AAGUID and raw ECDSA. Results appear in Conformance Tests.</p>
    </div>
    <div class="card">
      <h2>External metadata</h2>
      <p>Prepare a pair from the current MDS3 statement. Import the clean file, the changed file, then the clean file again in your tool. No USB session or server changes required.</p>
      <label>Profile <select id="negMeta" onchange="resetMeta()">
        <option value="schema">schema · string instead of number</option>
        <option value="upv">upv · empty list</option>
        <option value="protocolFamily">protocolFamily · uaf instead of fido2</option>
      </select></label>
      <button onclick="prepareMeta()">Prepare pair</button>
      <div id="negFiles" hidden>
        <button onclick="saveMeta('clean')">Download clean</button>
        <button onclick="saveMeta('changed')">Download changed</button>
      </div>
      <p id="negMetaStatus" role="status"></p>
    </div>
    <div class="card">
      <h2>External client verdict</h2>
      <p>Record the tool’s own result, not the USB write status. Export before stopping the session. This manual record does not count toward qualification.</p>
      <label>Sample <select id="negSample" onchange="resetVerdict()"></select></label>
      <label>Client result <select id="negVerdict">
        <option value="unconfirmed">Unconfirmed</option>
        <option value="rejected">Rejected for expected reason</option>
        <option value="accepted">Accepted invalid input</option>
        <option value="other">Other failure or blocked</option>
      </select></label>
      <p><input id="negEvidence" maxlength="256" placeholder="Tool, case and report reference (no secrets)" aria-label="Evidence reference"></p>
      <label><input id="negBaseline" type="checkbox"> Clean baseline accepted</label>
      <label><input id="negRecovery" type="checkbox"> Clean recovery accepted</label>
      <button id="negExport" disabled onclick="saveVerdict()">Export observation</button>
      <p id="negReportStatus" role="status"></p>
    </div>
  </div>
      <div class="card" id="sigCard" hidden>
      <h2>Live server testing · Original store</h2>
      <p>Default DER. Raw r || s intentionally breaks WebAuthn encoding. Use only with a test server. Restarting the authenticator restores DER.</p>
      <div class="row">
        <input id="sigRP" aria-label="Test RP ID" placeholder="RP ID (example.org)" maxlength="253" autocomplete="off">
        <button onclick="setSignatureTest('once')">Raw for next assertion (2 min)</button>
      </div>
      <p>Continuous mode affects every RP, including assertions, attestations and the ECDSA part of composite signatures.</p>
      <button onclick="setSignatureTest('all')">All ECDSA raw until disabled</button>
    </div>

</section>
<section id="testPanel" hidden>
  <div class="card">
    <h2>Simulated USB</h2>
    <p>Leave external test mode off for built-in tests. USB sharing pauses while each runner uses a temporary authenticator. Your original credentials stay isolated.</p>
    <fieldset id="testOptions" disabled>
      <label>Configuration<select id="testProfile" onchange="describeTests()">
        <option value="factory">Factory conformance</option><option value="current">Current configuration</option>
      </select></label>
      <label>Runner<select id="testRunner">
        <option value="both">Both runners</option><option value="rust">Rust</option><option value="reference">ECMAScript</option>
      </select></label>
      <label>Transport<select id="testBus" onchange="describeTests()">
        <option value="both">HID + CCID</option><option value="hid">HID</option><option value="ccid">CCID</option>
      </select></label>
      <button class="btn-sec" onclick="runTests('integrity')">Run Integrity Tests</button>
      <button class="btn-test" onclick="runTests('regression')">Run Regression Tests</button>
      <button id="testFull" class="btn-test" onclick="runTests('full')">Run Full Authenticator Suite</button>
      <p id="testFullHelp">Full suite uses the selected runner on simulated HID and CCID. Select both to compare results. Allow up to two hours. Unsupported features and interactive cases are reported separately. This is a local test, not certification.</p>
    </fieldset>
    <p id="testScope"></p>
  </div>
  <div class="card">
    <h2>Test results</h2>
    <div role="status" id="testState">Checking availability…</div>
    <button id="testCancel" class="btn-danger" hidden onclick="cancelTests()">Cancel Tests</button>
    <progress id="testProgress" hidden></progress>
    <div id="testSummary"></div>
    <div id="testDownloads" hidden>
      <button class="btn-sec" onclick="downloadTests('html')">Download HTML</button>
      <button class="btn-sec" onclick="downloadTests('json')">Download JSON</button>
      <button class="btn-sec" onclick="downloadTests('txt')">Download log</button>
    </div>
    <table id="testRows" hidden><thead><tr><th>Runner</th><th>Test</th><th>Result</th><th>Time</th></tr></thead><tbody></tbody></table>
  </div>
  <div class="card test-console">
    <div class="console-toolbar">
      <h2 style="margin:0">Live test console</h2>
      <div class="controls">
        <label><input id="testScroll" type="checkbox" checked> Auto-scroll</label>
      </div>
    </div>
    <pre id="testLog" tabindex="0" aria-label="Test activity">Waiting for a test run</pre>
    <p>UTC · Simulated USB · Command and response summaries only</p>
  </div>
</section>
<div class="grid" id="authPanel">
  <div>
    <div class="card">
      <h2>FIDO Conformance Test Mode · External tools</h2>
      <p style="font-size:.84rem;color:#cbd5e1;line-height:1.5">Use only with external HID or CCID tools on a dedicated test device. They can change the live PIN and credentials. Leave this off for the built-in tests.</p>
      <div class="row" style="margin-top:0">
        <button id="btnConfMode" class="btn-conf" onclick="toggleConformanceMode()">Enable external test mode</button>
      </div>
      <div style="margin-top:8px;font-size:0.78rem;color:#94a3b8;line-height:1.4">
        Auto-approves touch after 50 ms, permits CCID administration and makes secure messaging optional. Turning it off restores interactive touch, ceremony-only CCID and the previous CCID policy.
      </div>
    </div>

    <div class="card">
      <h2>User Presence (Touch)</h2>
      <div class="row" style="margin-top:0">
        <button class="btn-touch" onclick="post('/api/touch')">Touch (Approve UP)</button>
        <button class="btn-deny" onclick="post('/api/deny')">Deny</button>
      </div>
      <div class="row">
        <button id="modeInteractive" class="btn-sec" onclick="setUpMode('interactive')">Interactive (Web/GPIO)</button>
        <button id="modeAuto" class="btn-sec" onclick="setUpMode('auto')">Auto-Approve UP</button>
      </div>
      <div class="field-row">
        <span>Auto-UP delay (ms):</span>
        <div>
          <input id="autoDelay" type="number" min="0" max="10000" step="50" value="50">
          <button class="btn-sec btn-sm" onclick="saveDelay()">Set</button>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>VirtualHere &amp; USB/IP Transport Controls</h2>
      <div class="row" style="margin-top:0">
        <button id="usbVh" class="btn-sec" onclick="switchUsb('virtualhere')">VirtualHere (:7575)</button>
        <button id="usbIp" class="btn-sec" onclick="switchUsb('usbip')">Direct USB/IP (:3240)</button>
        <button id="usbGadget" class="btn-sec" style="display:none" onclick="switchUsb('gadget')">USB-C Gadget</button>
      </div>
      <div class="field-row" style="margin-top:10px;margin-bottom:2px"><span>USB Interface Profile:</span></div>
      <div class="row" style="margin-top:4px">
        <button id="profComposite" class="btn-sec btn-sm" style="flex:1" onclick="switchProfile('composite')">Composite (HID+CCID)</button>
        <button id="profCcid" class="btn-sec btn-sm" style="flex:1" onclick="switchProfile('ccid')">CCID Only</button>
        <button id="profHid" class="btn-sec btn-sm" style="flex:1" onclick="switchProfile('hid')">HID Only</button>
      </div>
      <div class="field-row" style="margin-top:10px;margin-bottom:2px"><span>CCID Secure Channel Policy:</span></div>
      <div class="row" style="margin-top:4px">
        <button id="polOptional" class="btn-sec btn-sm" style="flex:1" onclick="setCcidPolicy('optional')">Optional</button>
        <button id="polScp" class="btn-sec btn-sm" style="flex:1" onclick="setCcidPolicy('require-scp')">Any SCP</button>
        <button id="polScp11b" class="btn-sec btn-sm" style="flex:1" onclick="setCcidPolicy('require-scp11b')">SCP11b Only</button>
        <button id="polExpPqc" class="btn-sec btn-sm" style="flex:1" onclick="setCcidPolicy('require-exp-pqc')">Exp PQC Only</button>
      </div>
      <div class="field-row" style="margin-top:10px;margin-bottom:2px"><span>CCID Command Scope:</span></div>
      <div class="row" style="margin-top:4px">
        <button id="ccidCeremonyOnly" class="btn-sec btn-sm" style="flex:1" onclick="setCcidAdmin(false)">Ceremony-Only (Default)</button>
        <button id="ccidAllowAdmin" class="btn-sec btn-sm" style="flex:1" onclick="setCcidAdmin(true)">Allow Admin (Reset/PIN/Config)</button>
      </div>
      <div class="svc-box">
        <div class="svc-line">
          <span>VirtualHere <span id="vhPill" class="pill off">OFF</span></span>
          <div class="svc-btns">
            <button class="btn-sec btn-sm" onclick="svc('virtualhere','start')">Start</button>
            <button class="btn-sec btn-sm" onclick="svc('virtualhere','restart')">Restart</button>
            <button class="btn-sec btn-sm" onclick="svc('virtualhere','stop')">Stop</button>
          </div>
        </div>
        <div class="svc-line">
          <span>USB/IP Daemon <span id="usbipPill" class="pill off">OFF</span></span>
          <div class="svc-btns">
            <button class="btn-sec btn-sm" onclick="svc('usbip','start')">Start</button>
            <button class="btn-sec btn-sm" onclick="svc('usbip','restart')">Restart</button>
            <button class="btn-sec btn-sm" onclick="svc('usbip','stop')">Stop</button>
          </div>
        </div>
      </div>
      <div id="connHint" class="hint-box" title="Click to copy connection command" onclick="copyHint()">Connecting...</div>
      <div class="row">
        <button class="btn-sec" onclick="post('/api/power-cycle')">Rebind USB</button>
        <button class="btn-sec" onclick="post('/api/soft-reboot')">Soft Cold-Boot</button>
      </div>
      <div class="row">
        <button class="btn-danger" onclick="confirmReset()">Reset Credentials &amp; PIN (Keep Certs)</button>
      </div>
    </div>

    <div class="card" id="touchlyCard" style="display:none">
      <h2>Physical Authenticator &amp; Touchly Scripts</h2>
      <div style="font-size:0.77rem;color:#94a3b8;line-height:1.4;margin-bottom:8px">
        Configure &amp; drive physical USB authenticators plugged into this Pi (<code id="tlDir">~/touchly</code>): VirtualHere device filter, <code>touch.py</code> capacitive touch waveform, <code>pi_usbmon_capture.py</code>, and <code>uhubctl</code> port power.
      </div>

      <div class="sub-hdr" style="margin-top:6px;padding-top:0;border-top:none">Attached Physical USB Devices</div>
      <div id="tlUsbList" class="usb-dev-list">
        <div class="usb-dev-row"><span class="usb-dev-meta" style="color:#64748b">Scanning USB buses...</span></div>
      </div>

      <div class="sub-hdr">VirtualHere AllowedDevices Filter (<span id="tlVhBadge">18d1</span>)</div>
      <div class="row" style="margin-top:6px">
        <button id="vhAllow1050" class="btn-sec btn-sm" style="flex:1" onclick="setVhAllowed('1050')">YubiKey (1050)</button>
        <button id="vhAllow18d1" class="btn-sec btn-sm" style="flex:1" onclick="setVhAllowed('18d1')">FIDOn't (18d1)</button>
        <button id="vhAllowBoth" class="btn-sec btn-sm" style="flex:1" onclick="setVhAllowed('1050,18d1')">Both</button>
        <button id="vhAllowAll" class="btn-sec btn-sm" style="flex:1" onclick="setVhAllowed('all')">All (*)</button>
      </div>
      <div class="field-row" style="margin-top:6px">
        <span>Custom VID(s):</span>
        <div style="display:flex;gap:6px">
          <input id="tlCustomVid" type="text" style="width:128px" placeholder="e.g. 1050,096e">
          <button class="btn-sec btn-sm" onclick="applyCustomVid()">Apply &amp; Restart VH</button>
        </div>
      </div>

      <div class="sub-hdr">Capacitive Touch Script (<code>touch.py</code>)</div>
      <div class="field-row">
        <span>BCM GPIO Pin (<code>--pin</code>):</span>
        <input id="tlPin" class="tl-inp" type="number" min="0" max="31" step="1" value="21">
      </div>
      <div class="field-row">
        <span>Waveform (<code>--mode</code>):</span>
        <select id="tlMode" class="tl-inp">
          <option value="legacy-chirp">legacy-chirp (Core Band v2)</option>
          <option value="chirp">chirp (Pulse-Matched 4.5-250us)</option>
          <option value="virtual-finger">virtual-finger (OUTPUT LOW Pass 0)</option>
        </select>
      </div>
      <div class="field-row">
        <span>Hold / Interval / Max (s):</span>
        <div style="display:flex;gap:5px">
          <input id="tlHold" class="tl-inp" type="number" min="0.05" max="15" step="0.05" value="1.70" style="width:66px" title="Hold duration (s)">
          <input id="tlInterval" class="tl-inp" type="number" min="0.25" max="15" step="0.05" value="0.45" style="width:66px" title="High-Z release interval (s)">
          <input id="tlMaxDur" class="tl-inp" type="number" min="1" max="120" step="1" value="25.0" style="width:66px" title="Max session duration (s)">
        </div>
      </div>
      <div class="row">
        <button class="btn-sec btn-sm" style="flex:1" onclick="saveTouchlyCfg()">Save Script Config</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/action?cmd=status')">Check GPIO Backend</button>
      </div>
      <div class="row">
        <button class="btn-touch btn-sm" style="flex:1;padding:9px" onclick="post('/api/touchly/action?cmd=touch')">Touch Once</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/action?cmd=repeat')">Repeat Touch</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/action?cmd=release')">Release (High-Z)</button>
      </div>
      <div class="svc-box">
        <div class="svc-line">
          <span><code>touch.py daemon</code> <span id="tlDaemonPill" class="pill off">STOPPED</span></span>
          <div class="svc-btns">
            <button class="btn-sec btn-sm" onclick="post('/api/touchly/daemon?cmd=start')">Start</button>
            <button class="btn-sec btn-sm" onclick="post('/api/touchly/daemon?cmd=arm')" title="Wait in High-Z until usbmon sees UP_NEEDED">ARM</button>
            <button class="btn-sec btn-sm" onclick="post('/api/touchly/daemon?cmd=stop')">Stop</button>
          </div>
        </div>
      </div>

      <div class="sub-hdr">USB Monitor &amp; Capture (<code>pi_usbmon_capture.py</code>)</div>
      <div class="field-row">
        <span>Bus / Min Dev#:</span>
        <div style="display:flex;gap:6px;align-items:center">
          <input id="tlBus" class="tl-inp" type="number" min="0" max="16" step="1" value="0" style="width:60px" title="0 = all buses (/dev/usbmon0)">
          <input id="tlMinDev" class="tl-inp" type="number" min="1" max="127" step="1" value="2" style="width:60px" title="Minimum USB device number">
          <label style="font-size:0.76rem"><input id="tlAllUsb" class="tl-inp" type="checkbox"> All USB</label>
          <label style="font-size:0.76rem"><input id="tlPcap" class="tl-inp" type="checkbox"> .pcap</label>
        </div>
      </div>
      <div class="svc-box">
        <div class="svc-line">
          <span><code>usbmon</code> <span id="tlUsbmonPill" class="pill off">STOPPED</span></span>
          <div class="svc-btns">
            <button class="btn-sec btn-sm" onclick="startUsbmon()">Start</button>
            <button class="btn-sec btn-sm" onclick="post('/api/touchly/usbmon?action=stop')">Stop</button>
            <button id="btnDlCsv" class="btn-sec btn-sm" style="display:none" onclick="window.location='/api/touchly/capture.csv'">CSV</button>
            <button id="btnDlPcap" class="btn-sec btn-sm" style="display:none" onclick="window.location='/api/touchly/capture.pcap'">PCAP</button>
          </div>
        </div>
      </div>

      <div class="sub-hdr">Physical Pi USB Port Power (<code>uhubctl</code>)</div>
      <div class="row">
        <button class="btn-sec btn-sm" style="flex:1.3" onclick="post('/api/touchly/power?action=cycle')">Cycle Ports (2s)</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/power?action=off')">Power Off</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/power?action=on')">Power On</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/power?action=status')">Status</button>
      </div>
    </div>

    <div class="card" id="credCard" hidden>
      <h2>Stored Credentials <span id="credCount" class="pill off">-</span></h2>
      <div class="field-row" style="margin-top:0">
        <input id="credFilter" type="text" aria-label="Search credentials" placeholder="Search site, user or credential ID" style="flex:1" oninput="renderCredentials(true)">
        <button class="btn-sec btn-sm" onclick="pollCredentials(true)">Refresh</button>
      </div>
      <div class="field-row">
        <select id="credAlg" aria-label="Algorithm" onchange="renderCredentials()"><option value="">All algorithms</option></select>
        <select id="credPolicy" aria-label="Credential protection" onchange="renderCredentials()">
          <option value="">All protection</option><option value="0">Default</option><option value="1">UV optional</option><option value="2">UV or ID list</option><option value="3">UV required</option>
        </select>
        <select id="credState" aria-label="Credential status" onchange="renderCredentials()">
          <option value="">All states</option><option value="active">Active</option><option value="disabled">Disabled</option>
        </select>
      </div>
      <div id="credSpace" style="font-size:.8rem;color:#94a3b8"></div>
      <div id="credNotice" role="status" style="margin-top:8px;font-size:.78rem;color:#fbbf24"></div>
      <div id="credList" class="cred-list"><div class="cred-empty">Loading...</div></div>
      <div style="margin-top:8px;font-size:0.73rem;color:#94a3b8;line-height:1.4">
        Discoverable credentials stored on this authenticator. Non-discoverable credentials live inside their credential ID and are not listed.
        Disabling is a FIDOnt testing feature. Disabled credentials stay in the store but are invisible to <code>GetAssertion</code>, <code>CredentialManagement</code> and <code>excludeList</code> checks. A credential reset also removes disabled credentials.
      </div>
    </div>

    <div class="card">
      <h2>Credential Algorithms (<code>getInfo</code>) <span id="credAlgCount" class="pill on">-</span></h2>
      <div class="preset-row">
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('credential','all')">All</button>
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('credential','fido')">FIDO Supported</button>
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('credential','experimental')">Experimental Only</button>
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('credential','classical')">Classical</button>
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('credential','pq')">PQ</button>
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('credential','composite')">Composite</button>
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('credential','es256')">ES256 Only</button>
      </div>
      <div id="credAlgContainer"></div>
      <div class="row" style="margin-top:10px;align-items:center;flex-wrap:wrap;gap:10px">
        <label for="selRsaExp" style="font-size:0.78rem;color:#cbd5e1">RSA Public Exponent</label>
        <select id="selRsaExp" onchange="setRsaExponent(this.value)" style="padding:5px 8px;border-radius:7px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:0.8rem">
          <optgroup label="Valid">
            <option value="65537">65537 (0x10001, standard)</option>
            <option value="65539">65539 (0x10003, non-standard)</option>
          </optgroup>
          <optgroup label="Invalid (Negative Testing)">
            <option value="3">3 (0x03 — INVALID, too small)</option>
            <option value="17">17 (0x11 — INVALID, too small)</option>
            <option value="65540">65540 (0x10004 — INVALID, even)</option>
          </optgroup>
        </select>
        <span id="rsaExpWarn" style="display:none;padding:2px 8px;border-radius:999px;font-size:0.72rem;font-weight:700;background:#7f1d1d;color:#fecaca;border:1px solid #ef4444">INVALID (Negative Test)</span>
        <label for="selRsaMod" style="font-size:0.78rem;color:#cbd5e1">RSA Modulus</label>
        <select id="selRsaMod" onchange="setRsaModulus(this.value)" style="padding:5px 8px;border-radius:7px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:0.8rem">
          <option value="paired">Paired (2048/3072/4096 by hash)</option>
          <option value="2048">2048-bit (all RSA)</option>
          <option value="3072">3072-bit (all RSA)</option>
          <option value="4096">4096-bit (all RSA)</option>
        </select>
      </div>
      <div class="row" style="margin-top:8px;align-items:center;flex-wrap:wrap;gap:10px">
        <label for="selSigFault" style="font-size:0.78rem;color:#cbd5e1">Server Negative Test</label>
        <select id="selSigFault" onchange="setAssertionSigFault(this.value)" style="padding:5px 8px;border-radius:7px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:0.8rem">
          <option value="der">Valid (normal)</option>
          <optgroup label="Invalid Assertion Signatures (Negative Testing)">
            <option value="invalid_once">Invalid signature — next assertion (INVALID)</option>
            <option value="invalid_all">Invalid signature — all assertions (INVALID)</option>
            <option value="invalid_pq_once">Composite PQ-only corrupt — next assertion (INVALID)</option>
            <option value="invalid_pq_all">Composite PQ-only corrupt — all assertions (INVALID)</option>
            <option value="invalid_classical_once">Composite classical-only corrupt — next assertion (INVALID)</option>
            <option value="invalid_classical_all">Composite classical-only corrupt — all assertions (INVALID)</option>
            <option value="malformed_once">Malformed / truncated — next assertion (INVALID)</option>
            <option value="malformed_all">Malformed / truncated — all assertions (INVALID)</option>
          </optgroup>
          <optgroup label="Invalid AuthData Flags (Negative Testing)">
            <option value="up_false_once">UP = false — next ceremony (INVALID)</option>
            <option value="up_false_all">UP = false — all ceremonies (INVALID)</option>
            <option value="uv_false_once">UV = false — next ceremony (INVALID)</option>
            <option value="uv_false_all">UV = false — all ceremonies (INVALID)</option>
            <option value="reg_uv_false_once">UV = false — next MakeCredential (INVALID)</option>
            <option value="reg_uv_false_all">UV = false — all MakeCredentials (INVALID)</option>
            <option value="assert_uv_false_once">UV = false — next GetAssertion (INVALID)</option>
            <option value="assert_uv_false_all">UV = false — all GetAssertions (INVALID)</option>
            <option value="reg_at0_with_cred_data_once">AT = 0 with credData — next MakeCredential (INVALID)</option>
            <option value="reg_at0_with_cred_data_all">AT = 0 with credData — all MakeCredentials (INVALID)</option>
            <option value="reg_ed1_missing_ext_once">ED = 1 missing ext — next MakeCredential (INVALID)</option>
            <option value="reg_ed1_missing_ext_all">ED = 1 missing ext — all MakeCredentials (INVALID)</option>
            <option value="assert_ed1_missing_ext_once">ED = 1 missing ext — next GetAssertion (INVALID)</option>
            <option value="assert_ed1_missing_ext_all">ED = 1 missing ext — all GetAssertions (INVALID)</option>
          </optgroup>
          <optgroup label="AuthData Framing &amp; rpIdHash (Negative / Interop)">
            <option value="reg_trailing_authdata_once">Trailing authData bytes — next MakeCredential (INVALID)</option>
            <option value="reg_trailing_authdata_all">Trailing authData bytes — all MakeCredentials (INVALID)</option>
            <option value="assert_trailing_authdata_once">Trailing authData bytes — next GetAssertion (INVALID)</option>
            <option value="assert_trailing_authdata_all">Trailing authData bytes — all GetAssertions (INVALID)</option>
            <option value="assert_oversized_ed1_once">Oversized ED=1 ext (200 B) — next GetAssertion (INTEROP)</option>
            <option value="assert_oversized_ed1_all">Oversized ED=1 ext (200 B) — all GetAssertions (INTEROP)</option>
            <option value="reg_bad_rpid_hash_once">Bad rpIdHash — next MakeCredential (INVALID)</option>
            <option value="reg_bad_rpid_hash_all">Bad rpIdHash — all MakeCredentials (INVALID)</option>
            <option value="assert_bad_rpid_hash_once">Bad rpIdHash — next GetAssertion (INVALID)</option>
            <option value="assert_bad_rpid_hash_all">Bad rpIdHash — all GetAssertions (INVALID)</option>
          </optgroup>
          <optgroup label="Signature Counter Overrides (Negative / Clone Testing)">
            <option value="reg_counter_high_once">Reg signCount +100 — next MakeCredential</option>
            <option value="reg_counter_high_all">Reg signCount +100 — all MakeCredentials</option>
            <option value="reg_counter_zero_once">Reg signCount = 0 — next MakeCredential</option>
            <option value="reg_counter_zero_all">Reg signCount = 0 — all MakeCredentials</option>
            <option value="counter_rollback_once">Assert signCount rollback — next GetAssertion (INVALID)</option>
            <option value="counter_rollback_all">Assert signCount rollback — all GetAssertions (INVALID)</option>
            <option value="counter_equal_once">Assert signCount equal non-zero — next GetAssertion (INVALID)</option>
            <option value="counter_equal_all">Assert signCount equal non-zero — all GetAssertions (INVALID)</option>
            <option value="counter_zero_once">Assert signCount = 0 — next GetAssertion</option>
            <option value="counter_zero_all">Assert signCount = 0 — all GetAssertions</option>
          </optgroup>
          <optgroup label="Negative X.509 &amp; Enterprise Attestation (MakeCredential)">
            <option value="x509_expired_leaf_once">X.509 expired leaf — next reg (INVALID)</option>
            <option value="x509_expired_leaf_all">X.509 expired leaf — all regs (INVALID)</option>
            <option value="x509_future_leaf_once">X.509 not-yet-valid leaf — next reg (INVALID)</option>
            <option value="x509_future_leaf_all">X.509 not-yet-valid leaf — all regs (INVALID)</option>
            <option value="x509_expired_inter_once">X.509 expired intermediate — next reg (INVALID)</option>
            <option value="x509_expired_inter_all">X.509 expired intermediate — all regs (INVALID)</option>
            <option value="x509_misordered_chain_once">X.509 reversed [inter, leaf] — next reg (INVALID)</option>
            <option value="x509_misordered_chain_all">X.509 reversed [inter, leaf] — all regs (INVALID)</option>
            <option value="x509_root_in_x5c_once">X.509 root in x5c [leaf, root] — next reg (INFO)</option>
            <option value="x509_root_in_x5c_all">X.509 root in x5c [leaf, root] — all regs (INFO)</option>
            <option value="x509_untrusted_root_once">X.509 untrusted rogue root — next reg (INVALID)</option>
            <option value="x509_untrusted_root_all">X.509 untrusted rogue root — all regs (INVALID)</option>
            <option value="x509_leaf_ca_true_once">X.509 leaf CA=TRUE — next reg (INVALID)</option>
            <option value="x509_leaf_ca_true_all">X.509 leaf CA=TRUE — all regs (INVALID)</option>
            <option value="x509_leaf_missing_bc_once">X.509 leaf missing BasicConstraints — next reg (INVALID)</option>
            <option value="x509_leaf_missing_bc_all">X.509 leaf missing BasicConstraints — all regs (INVALID)</option>
            <option value="x509_inter_ca_false_once">X.509 intermediate CA=FALSE — next reg (INVALID)</option>
            <option value="x509_inter_ca_false_all">X.509 intermediate CA=FALSE — all regs (INVALID)</option>
            <option value="x509_inter_no_keycertsign_once">X.509 intermediate no keyCertSign — next reg (INVALID)</option>
            <option value="x509_inter_no_keycertsign_all">X.509 intermediate no keyCertSign — all regs (INVALID)</option>
            <option value="x509_pathlen_exceeded_once">X.509 pathLen=0 exceeded — next reg (INVALID)</option>
            <option value="x509_pathlen_exceeded_all">X.509 pathLen=0 exceeded — all regs (INVALID)</option>
            <option value="x509_leaf_bad_ou_once">X.509 bad packed OU — next reg (INVALID)</option>
            <option value="x509_leaf_bad_ou_all">X.509 bad packed OU — all regs (INVALID)</option>
            <option value="x509_leaf_aaguid_mismatch_once">X.509 AAGUID OID mismatch — next reg (INVALID)</option>
            <option value="x509_leaf_aaguid_mismatch_all">X.509 AAGUID OID mismatch — all regs (INVALID)</option>
            <option value="x509_spoofed_issuer_dn_once">X.509 spoofed Issuer DN — next reg (INVALID)</option>
            <option value="x509_spoofed_issuer_dn_all">X.509 spoofed Issuer DN — all regs (INVALID)</option>
            <option value="x509_duplicated_cert_once">X.509 duplicated [rogue, rogue] — next reg (INVALID)</option>
            <option value="x509_duplicated_cert_all">X.509 duplicated [rogue, rogue] — all regs (INVALID)</option>
            <option value="x509_ssrf_canary_once">X.509 loopback CDP/AIA SSRF canary — next reg (INVALID)</option>
            <option value="x509_ssrf_canary_all">X.509 loopback CDP/AIA SSRF canary — all regs (INVALID)</option>
            <option value="x509_sernum_direct_once">Enterprise serial (.2) on direct — next reg (INVALID)</option>
            <option value="x509_sernum_direct_all">Enterprise serial (.2) on direct — all regs (INVALID)</option>
            <option value="x509_sernum_enterprise_ou_once">Enterprise serial (.2) OU=Enterprise — next reg (STRICT)</option>
            <option value="x509_sernum_enterprise_ou_all">Enterprise serial (.2) OU=Enterprise — all regs (STRICT)</option>
            <option value="x509_sernum_critical_once">Enterprise serial (.2) critical=true — next reg (INVALID)</option>
            <option value="x509_sernum_critical_all">Enterprise serial (.2) critical=true — all regs (INVALID)</option>
            <option value="x509_sernum_empty_once">Enterprise serial (.2) empty OCTET — next reg (INVALID)</option>
            <option value="x509_sernum_empty_all">Enterprise serial (.2) empty OCTET — all regs (INVALID)</option>
            <option value="x509_sernum_bad_type_once">Enterprise serial (.2) INTEGER type — next reg (INVALID)</option>
            <option value="x509_sernum_bad_type_all">Enterprise serial (.2) INTEGER type — all regs (INVALID)</option>
            <option value="x509_aaguid_ext_empty_once">AAGUID ext (.4) empty OCTET — next reg (INVALID)</option>
            <option value="x509_aaguid_ext_empty_all">AAGUID ext (.4) empty OCTET — all regs (INVALID)</option>
            <option value="x509_aaguid_ext_trailing_once">AAGUID ext (.4) trailing byte — next reg (INVALID)</option>
            <option value="x509_aaguid_ext_trailing_all">AAGUID ext (.4) trailing byte — all regs (INVALID)</option>
            <option value="x509_aaguid_ext_wrong_len_once">AAGUID ext (.4) 8-byte len — next reg (INVALID)</option>
            <option value="x509_aaguid_ext_wrong_len_all">AAGUID ext (.4) 8-byte len — all regs (INVALID)</option>
            <option value="x509_aaguid_ext_critical_once">AAGUID ext (.4) critical=true — next reg (INVALID)</option>
            <option value="x509_aaguid_ext_critical_all">AAGUID ext (.4) critical=true — all regs (INVALID)</option>
            <option value="x509_full_alg_mismatch_once">Packed full attStmt.alg (-35) vs P-256 leaf — next reg (INVALID)</option>
            <option value="x509_full_alg_mismatch_all">Packed full attStmt.alg (-35) vs P-256 leaf — all regs (INVALID)</option>
          </optgroup>
          <optgroup label="Invalid Credential Public Key (WebAuthn Violation)">
            <option value="compressed_ec_key_once">Compressed EC2 public key (y:bool) — next MakeCredential (WEBAUTHN VIOLATION)</option>
            <option value="compressed_ec_key_all">Compressed EC2 public key (y:bool) — all MakeCredentials (WEBAUTHN VIOLATION)</option>
            <option value="cose_ed25519_small_order_once">Ed25519 small-order key — next MakeCredential (INVALID)</option>
            <option value="cose_ed25519_small_order_all">Ed25519 small-order key — all MakeCredentials (INVALID)</option>
            <option value="cose_okp_x25519_once">OKP X25519 with EdDSA alg — next MakeCredential (INVALID)</option>
            <option value="cose_okp_x25519_all">OKP X25519 with EdDSA alg — all MakeCredentials (INVALID)</option>
            <option value="cose_rsa_1024_once">RSA-1024 modulus (&lt;2048b) — next MakeCredential (INVALID)</option>
            <option value="cose_rsa_1024_all">RSA-1024 modulus (&lt;2048b) — all MakeCredentials (INVALID)</option>
            <option value="cose_rsa_16392_once">RSA-16392 modulus (&gt;16384b) — next MakeCredential (INVALID)</option>
            <option value="cose_rsa_16392_all">RSA-16392 modulus (&gt;16384b) — all MakeCredentials (INVALID)</option>
            <option value="cose_rsa_even_modulus_once">RSA even modulus — next MakeCredential (INVALID)</option>
            <option value="cose_rsa_even_modulus_all">RSA even modulus — all MakeCredentials (INVALID)</option>
            <option value="cose_rsa_exp_1_once">RSA exponent e=1 — next MakeCredential (INVALID)</option>
            <option value="cose_rsa_exp_1_all">RSA exponent e=1 — all MakeCredentials (INVALID)</option>
            <option value="cose_rsa_exp_over_max_once">RSA exponent e=2^31+1 — next MakeCredential (INVALID)</option>
            <option value="cose_rsa_exp_over_max_all">RSA exponent e=2^31+1 — all MakeCredentials (INVALID)</option>
            <option value="cose_ec2_p384_alg_es256_once">EC2 P-384 claiming alg=-7 (ES256) — next MakeCredential (INVALID)</option>
            <option value="cose_ec2_p384_alg_es256_all">EC2 P-384 claiming alg=-7 (ES256) — all MakeCredentials (INVALID)</option>
            <option value="cose_ec2_off_curve_once">EC2 P-256 point not on curve — next MakeCredential (INVALID)</option>
            <option value="cose_ec2_off_curve_all">EC2 P-256 point not on curve — all MakeCredentials (INVALID)</option>
          </optgroup>
          <optgroup label="Credential ID &amp; Packed Self Faults (MakeCredential)">
            <option value="reg_cred_id_over_1023_once">Credential ID 1024 B (&gt;1023 B) — next MakeCredential (INVALID)</option>
            <option value="reg_cred_id_over_1023_all">Credential ID 1024 B (&gt;1023 B) — all MakeCredentials (INVALID)</option>
            <option value="reg_cred_id_zero_len_once">Credential ID 0 B (empty) — next MakeCredential (INVALID)</option>
            <option value="reg_cred_id_zero_len_all">Credential ID 0 B (empty) — all MakeCredentials (INVALID)</option>
            <option value="reg_nonzero_aaguid_self_once">Non-zero AAGUID on packed-self — next MakeCredential (INVALID)</option>
            <option value="reg_nonzero_aaguid_self_all">Non-zero AAGUID on packed-self — all MakeCredentials (INVALID)</option>
            <option value="packed_self_alg_mismatch_once">Packed-self attStmt.alg mismatch (-35 vs -7) — next MakeCredential (INVALID)</option>
            <option value="packed_self_alg_mismatch_all">Packed-self attStmt.alg mismatch (-35 vs -7) — all MakeCredentials (INVALID)</option>
          </optgroup>
          <optgroup label="Assertion BE/BS Backup-Flag Transitions (Negative Testing)">
            <option value="assert_be0_bs1_once">Assert BE=0, BS=1 (illegal BS without BE) — next assertion (INVALID)</option>
            <option value="assert_be0_bs1_all">Assert BE=0, BS=1 (illegal BS without BE) — all assertions (INVALID)</option>
            <option value="assert_be1_bs0_once">Assert BE=1, BS=0 (BE 0→1 flip) — next assertion (INVALID)</option>
            <option value="assert_be1_bs0_all">Assert BE=1, BS=0 (BE 0→1 flip) — all assertions (INVALID)</option>
            <option value="assert_be1_bs1_once">Assert BE=1, BS=1 (BE 0→1, BS 0→1) — next assertion (INVALID)</option>
            <option value="assert_be1_bs1_all">Assert BE=1, BS=1 (BE 0→1, BS 0→1) — all assertions (INVALID)</option>
            <option value="assert_be0_bs0_once">Assert BE=0, BS=0 (force single-device / BE 1→0) — next assertion</option>
            <option value="assert_be0_bs0_all">Assert BE=0, BS=0 (force single-device / BE 1→0) — all assertions</option>
          </optgroup>
          <optgroup label="Registration BE/BS Backup Flags (Transition Setup / Negative)">
            <option value="reg_be1_bs0_once">Register BE=1, BS=0 (backup-eligible) — next MakeCredential</option>
            <option value="reg_be1_bs0_all">Register BE=1, BS=0 (backup-eligible) — all MakeCredentials</option>
            <option value="reg_be1_bs1_once">Register BE=1, BS=1 (backed up) — next MakeCredential</option>
            <option value="reg_be1_bs1_all">Register BE=1, BS=1 (backed up) — all MakeCredentials</option>
            <option value="reg_be0_bs1_once">Register BE=0, BS=1 (illegal BS without BE) — next MakeCredential (INVALID)</option>
            <option value="reg_be0_bs1_all">Register BE=0, BS=1 (illegal BS without BE) — all MakeCredentials (INVALID)</option>
          </optgroup>
        </select>
        <span id="sigFaultWarn" style="display:none;padding:2px 8px;border-radius:999px;font-size:0.72rem;font-weight:700;background:#7f1d1d;color:#fecaca;border:1px solid #ef4444">INVALID (Negative Test)</span>
      </div>
      <div style="margin-top:8px;font-size:0.73rem;color:#94a3b8">
        Disabled algorithms are omitted from <code>getInfo.algorithms</code> and rejected in <code>MakeCredential</code> with <code>CTAP2_ERR_UNSUPPORTED_ALGORITHM</code> (<code>0x26</code>).
        RSA Public Exponent and Modulus apply to newly created RSA credentials (existing keys retain their original parameters).
      </div>
    </div>

    <div class="card">
      <h2><code>previewSign</code> / <code>previewSign7</code> Algorithms <span id="psAlgCount" class="pill on">-</span></h2>
      <div class="preset-row">
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('preview_sign','all')">All</button>
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('preview_sign','non-arkg')">Non-ARKG Only</button>
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('preview_sign','arkg')">ARKG Only</button>
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('preview_sign','p256')">P-256 Only</button>
        <button class="btn-sec btn-sm" onclick="applyAlgPreset('preview_sign','none')">Disable All</button>
      </div>
      <div id="psAlgContainer"></div>
      <div style="margin-top:8px;font-size:0.73rem;color:#94a3b8">
        ARKG algorithms (<code>-65539</code>/<code>-65540</code>/<code>-65541</code>) can be toggled independently of non-ARKG full-message and split ECDSA algorithms.
      </div>
    </div>

    <div class="card">
      <h2>Attestation and MDS3 metadata</h2>
      <fieldset class="att-group" id="batchSettings">
        <legend>Batch attestation</legend>
        <div class="row">
          <label for="pqDefault">Default format</label>
          <select id="pqDefault" disabled onchange="saveAttestation(this)">
            <option value="packed">Packed (Batch x5c)</option>
            <option value="packed-self">Packed (Self-Attestation — all algorithms)</option>
            <option value="tpm-es256">TPM 2.0 (ES256 P-256 AIK)</option>
            <option value="tpm-rs256">TPM 2.0 (RS256 RSA-2048 AIK)</option>
            <option value="none">None</option>
            <option value="mtc" id="pqMtc">MTC</option>
          </select>
          <span id="pqSave" role="status"></span>
        </div>
        <p>Saves immediately. Packed, None and MTC apply to non-enterprise PQ credentials when the client gives no format preference; Packed (Self-Attestation) applies across all supported classical and PQ credential algorithms (zero AAGUID, no x5c).</p>
        <p id="pqWarning" hidden></p>
        <div class="kv">
          <div class="k">Certificate</div><div class="v" id="stBatch">—</div>
          <div class="k">Issuer binding</div><div class="v" id="issuerBinding">—</div>
          <div class="k">SHA-256</div><code id="leafHash" style="overflow-wrap:anywhere">—</code>
          <div class="k">MTC anchor</div><div class="v" id="batchTrust">—</div>
          <div class="k">Active packed</div><div class="v" id="stPackedAtt">—</div>
        </div>
      <div class="row" style="margin-bottom:8px">
        <div style="flex:1">
          <div style="font-size:0.72rem;color:#94a3b8;margin-bottom:3px">Batch Key</div>
          <select id="selBatchKey" style="width:100%;padding:6px 8px;border-radius:7px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:0.8rem">
            <option value="p256">P-256 (ES256, -7)</option>
            <option value="p384">P-384 (ES384, -35)</option>
            <option value="p521" selected>P-521 (ES512, -36)</option>
            <option value="mldsa65">ML-DSA-65 (-49)</option>
            <option value="mldsa87">ML-DSA-87 (-50)</option>
          </select>
        </div>
        <div style="flex:1">
          <div style="font-size:0.72rem;color:#94a3b8;margin-bottom:3px">Root &amp; Leaf Cert Signer</div>
          <select id="selCertSig" style="width:100%;padding:6px 8px;border-radius:7px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:0.8rem">
            <option value="p256">P-256 (ECDSA-SHA256)</option>
            <option value="p384">P-384 (ECDSA-SHA384)</option>
            <option value="p521">P-521 (ECDSA-SHA512)</option>
            <option value="rsa4096" selected>RSA-4096 (SHA-512)</option>
            <option value="mldsa65">ML-DSA-65</option>
            <option value="mldsa87">ML-DSA-87</option>
          </select>
        </div>
      </div>
        <button class="btn-ok" onclick="applyPackedAttestation()">Apply packed batch settings</button>
      </fieldset>
      <fieldset class="att-group" id="enterpriseSettings">
        <legend>Enterprise attestation</legend>
        <p id="factoryDefaults"></p>
        <label><input type="checkbox" id="enterpriseEnabled" disabled onchange="saveAttestation(this)"> Enable enterprise attestation</label>
        <div class="row">
          <label for="enterpriseDefault">Default format</label>
          <select id="enterpriseDefault" disabled onchange="saveAttestation(this)">
            <option value="packed">Packed</option>
            <option value="none">None</option>
            <option value="mtc" id="enterpriseMtc">MTC</option>
          </select>
          <span id="enterpriseSave" role="status"></span>
        </div>
        <p id="enterpriseNote"></p>
        <div class="kv">
          <div class="k">Certificate</div><div class="v" id="stEnt">—</div>
          <div class="k">MTC anchor</div><div class="v" id="enterpriseTrust">—</div>
        </div>
      </fieldset>
      <fieldset class="att-group" id="metadataSettings">
        <legend>MDS3 metadata</legend>
        <div class="kv"><div class="k">Attestation types</div><div class="v" id="attTypes">—</div></div>
        <p>Generated from the active algorithms, AAGUID, firmware and attestation roots.</p>
        <div class="row">
        <a class="btn-sec" style="flex:1;text-align:center;text-decoration:none;display:inline-flex;align-items:center;justify-content:center" href="/api/metadata?download=1" download="fidont_mds3_metadata.json">Download MDS3 JSON</a>
        <a class="btn-sec" style="flex:0.6;text-align:center;text-decoration:none;display:inline-flex;align-items:center;justify-content:center" href="/api/metadata" target="_blank">View</a>
        </div>
        <p>U2F test profile: default P-256 key and issuer only.</p>
        <a class="btn-sec" href="/api/metadata/u2f?download=1" download="metadata_u2f.json">Download U2F MDS3 JSON</a>
      </fieldset>
    </div>

    <div class="card" style="margin-bottom:0">
      <h2>Authenticator State Inspector</h2>
      <div class="kv">
        <div class="k">AAGUID</div><div class="v" id="stAaguid">-</div>
        <div class="k">FN-DSA binary64</div><div class="v" id="stFnDsa">-</div>
        <div class="k">Firmware</div><div class="v" id="stFw">-</div>
        <div class="k">Resident Keys</div><div class="v"><span id="stRk">-</span> <a id="credLink" hidden href='#credCard' style="color:#93c5fd">Manage credentials</a></div>
        <div class="k">Client PIN</div><div class="v" id="stPin">-</div>
        <div class="k">Sig Counter</div><div class="v" id="stCnt">-</div>
        <div class="k">Last Event</div><div class="v" id="stEvent">-</div>
      </div>
      <div style="margin-top:10px;padding:7px 9px;border-radius:8px;background:rgba(245,158,11,0.10);border:1px solid rgba(245,158,11,0.32);color:#fcd34d;font-size:0.73rem;line-height:1.35">
        <strong>Experimental Crypto Notice:</strong> <code>ESB384</code>/<code>ESB512</code> Brainpool signing (hedged RFC 6979 &sect;3.6 + projective/scalar blinding) and <code>EXP-GP-KEM</code> are experimental and pending formal side-channel review.
      </div>
    </div>
  </div>

  <div class="card console-wrap" style="margin-bottom:0">
    <div class="console-toolbar">
      <h2 style="margin:0">Live CTAP &amp; Debug Console</h2>
      <div class="controls">
        <label><input type="checkbox" id="chkDebug" onchange="toggleDebug(this.checked)"> Verbose OpenSK CBOR Debug</label>
        <label><input type="checkbox" id="chkScroll" checked> Auto-scroll</label>
        <button class="btn-sec" onclick="copyLogs()">Copy</button>
        <button class="btn-sec" onclick="clearLogs()">Clear</button>
      </div>
    </div>
    <pre id="logBox"></pre>
  </div>
</div>

<script>
const testEl=id=>document.getElementById(id);
const rustOnly=false;
function configureRustTests(){
  const runner=testEl('testRunner');
  runner.replaceChildren(new Option('Rust','rust',true,true));
  runner.disabled=true;
  testEl('testFull').remove();
  testEl('testFullHelp').textContent='Local Rust checks only. The full FIDO suite is available in the private image.';
}
if(rustOnly)configureRustTests();
let testTimer, testEpoch=0, testResult;
let negPair=null, metaEpoch=0, negSamples=new Map(), negUsb=[];
function negFields(){
  const fault=testEl('negFault').value;
  testEl('negRaw').hidden=fault!=='raw';
  testEl('negOne').disabled=!negSession||testEl('negStart').hidden||!['versions','aaguid','raw'].includes(fault);
}
function saveNegative(name,data){
  const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
  const a=document.createElement('a');
  a.href=url;a.download='fidont-negative-'+name+'.json';a.click();
  setTimeout(()=>URL.revokeObjectURL(url),30000);
}
function resetVerdict(){
  testEl('negEvidence').value='';
  testEl('negVerdict').value='unconfirmed';
  testEl('negBaseline').checked=testEl('negRecovery').checked=false;
  testEl('negReportStatus').textContent='';
}
function updateSamples(){
  const el=testEl('negSample'), old=el.value;
  const rows=negPair?[negPair.sample,...negUsb]:negUsb;
  negSamples=new Map(rows.map(r=>[r.id,r]));
  if(rows.map(r=>r.id+':'+r.label).join('|')!==el.dataset.list){
    el.dataset.list=rows.map(r=>r.id+':'+r.label).join('|');
    el.replaceChildren(new Option('Choose a sample',''),...rows.map(r=>new Option(r.label,r.id)));
    if(negSamples.has(old))el.value=old;
    else resetVerdict();
  }
  testEl('negExport').disabled=!rows.length;
}
function saveVerdict(){
  const sample=negSamples.get(testEl('negSample').value);
  const evidence=testEl('negEvidence').value.trim(), verdict=testEl('negVerdict').value;
  const status=testEl('negReportStatus');
  if(!sample||(!evidence&&verdict!=='unconfirmed')){
    status.textContent='Select a sample and cite the external result for a verdict.';return;
  }
  saveNegative('observation',{type:'external-manual',at:new Date().toISOString(),sample,
    verdict,evidence,baselineAccepted:testEl('negBaseline').checked,recoveryAccepted:testEl('negRecovery').checked});
  status.textContent='Observation exported. Not a qualification result.';
}
function resetMeta(){
  ++metaEpoch;negPair=null;testEl('negFiles').hidden=true;
  testEl('negMetaStatus').textContent='';updateSamples();
}
async function prepareMeta(){
  resetMeta();
  const epoch=metaEpoch, field=testEl('negMeta').value;
  const status=testEl('negMetaStatus');
  try{
    const res=await fetch('/api/metadata',{cache:'no-store',signal:AbortSignal.timeout(5000)});
    if(!res.ok)throw Error();
    const clean=await res.json();
    if(epoch!==metaEpoch)return;
    if(clean.schema!==3||clean.protocolFamily!=='fido2'||!Array.isArray(clean.upv)||!clean.upv.length)throw Error();
    const id=field+'-'+Date.now();
    const changed={...clean,[field]:({schema:'3',upv:[],protocolFamily:'uaf'})[field]};
    negPair={clean,changed,sample:{id,label:'Metadata · '+id,field}};
    testEl('negFiles').hidden=false;status.textContent='Pair ready: '+id;
    updateSamples();
  }catch{if(epoch===metaEpoch)status.textContent='No compatible clean metadata available.'}
}
function saveMeta(which){
  if(negPair)saveNegative(negPair.sample.id+'-'+which,negPair[which]);
}
function showNegative(){
  showTests(false);
  testEl('authPanel').hidden=true;
  testEl('authTab').setAttribute('aria-pressed','false');
  testEl('negTab').setAttribute('aria-pressed','true');
  testEl('negativePanel').hidden=false;
  if(rustOnly){testEl('negRunner').value='rust';testEl('negRunner').disabled=true}
  negFields();negRefresh();
}
function runNegative(mode){
  testEl('testBus').value=testEl('negBus').value;
  testEl('testRunner').value=testEl('negRunner').value;
  testEl('testProfile').value=testEl('negProfile').value;
  showTests(true);
  runTests(mode);
}
let negEpoch=0,negSession='',negBusy=false;
function negUnknown(){
  negSession='';negUsb=[];updateSamples();
  for(const id of ['negStart','negLive','sigCard'])testEl(id).hidden=true;
  testEl('negOne').disabled=testEl('negAll').disabled=true;
  testEl('negBanner').hidden=false;
  testEl('negBanner').textContent='Session unknown. Keep clients disconnected.';
  testEl('negHistory').textContent='';
}
async function negRefresh(force=false){
  if(negBusy&&!force)return;
  const epoch=++negEpoch;
  try{
    const res=await fetch('/api/negative',{cache:'no-store',signal:AbortSignal.timeout(4000)});
    const d=await res.json();
    if(epoch!==negEpoch)return;
    if(!res.ok||!/^([a-f0-9]{32})$/.test(d.session)||typeof d.external!=='boolean'||!Array.isArray(d.history))throw Error();
    if(negSession!==d.session)resetVerdict();
    negSession=d.session;
    testEl('negBanner').hidden=!d.external;
    testEl('negBanner').textContent='Disposable USB session · '+(d.armed||'no fault armed')+' · '+d.count+' responses modified';
    testEl('negHistory').textContent=d.history.map((h,i)=>h+' · '+(d.events?.[i]?.state||'unknown')).join('\n');
    testEl('negStart').hidden=d.external;
    testEl('negLive').hidden=!d.external;
    testEl('negAll').disabled=d.external;negFields();
    negUsb=d.external?(d.events||[]).map((e,i)=>({
      id:'usb-'+e.id,label:d.history[i]+' · '+e.state,
      event:e,fault:d.history[i]
    })):[];
    updateSamples();
    testEl('sigCard').hidden=d.external;
    return d;
  }catch{if(epoch===negEpoch)negUnknown()}
}
async function negPost(action){
  if(negBusy||!negSession)return;
  const session=negSession;
  negBusy=true;++negEpoch;negUnknown();
  try{await negSubmit(action,session)}finally{negBusy=false}
}
async function negSubmit(action,session){
  const switching=['start','stop'].includes(action);
  const msg=testEl('negMessage');
  const headers={'X-FIDOnt-Test':'negative','X-FIDOnt-Session':session};
  const fault=testEl('negFault').value;
  let query=action;
  if(['once','repeat'].includes(action)){
    query=[fault,testEl('negBus').value,action,fault==='raw'?testEl('negAlg').value:'any'].join('&');
    if(fault==='raw'&&testEl('negRP').value.trim())headers['X-FIDOnt-RP']=testEl('negRP').value.trim();
  }
  msg.textContent=switching?'Switching stores. Keep clients disconnected.':'Applying…';
  try{
    const res=await fetch('/api/negative?'+query,{method:'POST',headers,signal:AbortSignal.timeout(5000)});
    if(!res.ok){msg.textContent='Request refused. Check session, DER mode and RP ID.';return}
  }catch{if(!switching){msg.textContent='Connection lost. Verify the fault status.';return}}
  for(let i=0;i<(switching?30:1);i++){
    if(switching)await new Promise(r=>setTimeout(r,1000));
    const d=await negRefresh(true);
    if(d&&(switching?d.session!==session&&d.external===(action==='start'):d.session===session)){msg.textContent=d.external?'Disposable session active':'Original store active';return}
  }
  negUnknown();msg.textContent='Unable to confirm state. Keep clients disconnected.';
}
function showTests(open){
  testEl('negativePanel').hidden=true;
  testEl('negTab').setAttribute('aria-pressed','false');
  testEl('authPanel').hidden=open;
  testEl('testPanel').hidden=!open;
  testEl('authTab').setAttribute('aria-pressed',String(!open));
  testEl('testTab').setAttribute('aria-pressed',String(open));
  clearTimeout(testTimer);
  ++testEpoch;
  if(open){describeTests();pollTests()}
}
function describeTests(){
  if(rustOnly){
    testEl('testScope').textContent=(testEl('testProfile').value==='current'?
      'Use the current configuration with isolated test keys and credentials. ':
      'Use the factory reset settings. ')+
      'Integrity checks GetInfo. Regression adds ES256 and FN-DSA registration and signature checks. '+
      (testEl('testBus').value==='both'?'Signatures are checked across HID and CCID.':'Only the selected transport is exercised.');
    return;
  }
  testEl('testScope').textContent=(testEl('testProfile').value==='current'?
    'Use selected algorithms, enterprise and attestation settings, Always UV and minimum PIN length. Each full-suite group starts fresh. PIN, forced PIN changes, keys and credentials stay isolated. Tests requiring disabled algorithms or different UV settings can fail. ':
    'Use the reproducible factory settings. ')+
    'Integrity checks GetInfo. Regression adds ES256 and FN-DSA signature checks. '+
    (testEl('testBus').value==='both'?'Both transports enable cross-transport signatures and credential management.':'Only the selected transport is exercised. Choose HID + CCID for credential management.');
}
const testName=r=>({reference:'ECMAScript',rust:'Rust',both:'Both runners'})[r]||r;
function renderTests(data){
  const {state,rows=[],phase}=data;
  const log=testEl('testLog');
  if(data.session && log.dataset.session!==data.session){
    log.dataset.session=data.session;
    log.textContent='';
  }
  if(Array.isArray(data.console)){
    const text=data.console.join('\n');
    if(text!==log.textContent){
      const top=log.scrollTop;
      log.textContent=text;
      log.scrollTop=testEl('testScroll').checked?log.scrollHeight:top;
    }
  }else if(!data.session && state!=='interrupted'){
    log.textContent=state==='running'?'Starting tests…':'Waiting for a test run';
  }
  const done=['passed','failed','cancelled'].includes(state);
  testEl('testCancel').hidden=state!=='running'||!data.session||!data.rows;
  testEl('testCancel').disabled=false;
  const badge=testEl('qualificationBadge');
  badge.hidden=!done&&state!=='running';
  badge.className='badge '+(state==='passed'?'ok':'warn');
  badge.textContent='Simulated USB tests '+state;
  testResult=done?data:null;
  testEl('testOptions').disabled=!done&&state!=='idle'&&state!=='interrupted';
  testEl('testDownloads').hidden=!done;
  const label=testEl('testState');
  label.dataset.state=state;
  label.textContent=({unavailable:'Requires a VM image with the test tools installed.',cancelled:'Cancelled',interrupted:'Interrupted',idle:'Ready to test',running:'Running',passed:'Passed',failed:'Failed'})[state]||'Checking availability';
  if(data.negative&&state==='passed')label.textContent='Negative checks passed';
  if(phase) label.textContent+=' · '+phase;
  const completed=rows.filter(r=>['passed','failed','skipped'].includes(r.status)).length;
  const bar=testEl('testProgress');
  bar.hidden=state!=='running';
  if(rows.length){bar.max=rows.length;bar.value=completed}else bar.removeAttribute('value');
  const text=[];
  if(data.mode)text.push(data.mode,testName(data.runner),data.bus==='both'?'HID + CCID':data.bus.toUpperCase(),completed+' of '+rows.length+' complete');
  if(data.profile)text.push(data.profile==='current'?'Current configuration':'Factory conformance');
  const cfg=data.configuration;
  if(cfg)text.push('Enterprise '+(cfg.ep?'enabled ('+cfg.enterprise+')':'disabled'),'PQ '+cfg.pq,
    'Batch '+(cfg.batch?.join(' / ')||'test issuer'),'Always UV '+(cfg.alwaysUv?'on':'off'),
    'Minimum PIN length '+cfg.minPINLength,'Disabled credential algorithms '+(cfg.credential.join(', ')||'none'),
    'Disabled previewSign algorithms '+(cfg.preview_sign.join(', ')||'none'),...cfg.omitted);
  if(data.factoryProfile)text.push('Factory capability '+data.factoryProfile);
  if(data.configurationDigest)text.push('Configuration SHA-256 '+data.configurationDigest);
  if(data.credentialCleanup)text.push(data.credentialCleanup.length+' clean groups');
  if(data.unverified?.length)text.push('No independent regression verifier for COSE '+data.unverified.join(', '));
  if(data.attestation)text.push(data.attestation.length+' attestation checks');
  if(data.session)text.push('Session '+data.session);
  if(data.arch)text.push(data.arch,data.development?'Development build':'Clean build','VM '+data.vm,'OpenSK '+data.opensk,'Source '+data.source,'Native SHA-256 '+data.nativeHash,...(data.reference?['Reference '+data.reference,'Reference SHA-256 '+data.referenceHash]:[]),data.sharedDriver);
  if(data.elapsed!=null)text.push(data.elapsed+' s');
  if(done&&data.fixture)text.push('Fixture '+data.fixture,'Cleanup '+(data.cleanup?'verified':'incomplete'),'Restoration '+(data.restored?'verified':'failed'),'Unexpected USB events '+data.usb,...data.diagnostics);
  if(data.mode==='full')text.push(...['passed','failed'].map(status=>rows.filter(r=>r.status===status).length+' '+status));
  if(done)text.push(rows.filter(r=>r.status==='skipped').length+' skipped');
  if(data.metadata)text.push('Metadata '+data.metadata.passed+' passed, '+data.metadata.pending.length+' pending');
  if(data.completed)text.push(new Date(data.completed).toLocaleString());
  testEl('testSummary').textContent=text.join(' · ');
  const table=testEl('testRows');
  table.hidden=!rows.length;
  const body=table.tBodies[0];
  body.replaceChildren();
  const add=(runner,id,status,ms)=>{
    const tr=body.insertRow();
    for(const value of [testName(runner),id,status,Number.isFinite(ms)?ms+' ms':'—'])tr.insertCell().textContent=value;
    tr.cells[2].dataset.state=status;
  };
  for(const r of rows)add(r.runner,r.id+(r.reason?' · '+r.reason:''),r.status,r.ms);
  for(const g of data.groups||[])for(const id of g.results)add('reference',g.name+' '+id,'passed');
  if(data.metadata)for(const kind of ['ids','pending','failed'])for(const id of data.metadata[kind])add('reference','Metadata '+id,kind==='ids'?'passed':kind);
}
let expectedSession='', retryUntil=0;
function newTestSession(){
  const bytes=crypto.getRandomValues(new Uint8Array(16));
  bytes[6]=(bytes[6]&15)|64;
  bytes[8]=(bytes[8]&63)|128;
  return Array.from(bytes,(b,i)=>([4,6,8,10].includes(i)?'-':'')+b.toString(16).padStart(2,'0')).join('');
}
async function pollTests(){
  const epoch=++testEpoch;
  clearTimeout(testTimer);
  try{
    const res=await fetch('/api/conformance',{cache:'no-store',signal:AbortSignal.timeout(8000)});
    if(!res.ok)throw Error();
    const data=await res.json();
    if(epoch!==testEpoch)return;
    if(expectedSession&&data.session!==expectedSession)throw Error();
    renderTests(data);
    if(data.state!=='running'){expectedSession='';retryUntil=0;return}
    expectedSession=data.session;
    retryUntil=Date.now()+180000;
  }catch{
    if(epoch!==testEpoch)return;
    if(!retryUntil)retryUntil=Date.now()+30000;
    if(Date.now()>=retryUntil){
      renderTests({state:'interrupted',phase:'No matching session. Check VM services before retrying.'});
      expectedSession='';retryUntil=0;
      return;
    }
    testEl('testOptions').disabled=true;
    testEl('testState').textContent='Reconnecting to the dashboard…';
  }
  testTimer=setTimeout(pollTests,1200);
}
async function runTests(mode){
  if(rustOnly&&mode==='full')return;
  if(!mode.startsWith('neg')&&!confirm('Pause VM USB sharing and run '+mode+' tests with temporary credentials?'))return;
  const epoch=++testEpoch;
  clearTimeout(testTimer);
  expectedSession=newTestSession();
  retryUntil=Date.now()+30000;
  renderTests({state:'running',phase:'Starting'});
  const params=new URLSearchParams({mode,runner:testEl('testRunner').value,bus:mode==='full'?'both':testEl('testBus').value});
  try{
    params.set('profile',testEl('testProfile').value);
    const response=await fetch('/api/conformance?'+params,{method:'POST',signal:AbortSignal.timeout(8000),
      headers:{'X-FIDOnt-Test':'start','X-FIDOnt-Session':expectedSession}});
    if(epoch!==testEpoch)return;
    if(!response.ok){
      expectedSession='';retryUntil=0;
      renderTests({state:'interrupted',phase:'Start refused. Check for maintenance or a pending touch.'});
      return;
    }
    if((await response.json()).session!==expectedSession)throw Error();
  }catch{} // Only a matching session can now complete this launch.
  if(epoch===testEpoch)await pollTests();
}
async function cancelTests(){
  const session=expectedSession;
  if(!session||!confirm('Cancel this test session and restore USB?'))return;
  testEl('testCancel').disabled=true;
  try{
    const res=await fetch('/api/conformance/cancel',{method:'POST',headers:{'X-FIDOnt-Test':'cancel','X-FIDOnt-Session':session},signal:AbortSignal.timeout(8000)});
    if(!res.ok)throw Error();
  }catch{testEl('testState').textContent='Cancellation unconfirmed. Checking session…'}
  pollTests();
}
function downloadTests(format){
  if(!testResult)return;
  const html=format==='html';
  const content=format==='txt'?[testResult.session,testResult.phase,...(testResult.console||[])].join('\n')+'\n':html?'<!doctype html><meta charset="utf-8"><title>FIDOnt conformance</title><h1>FIDOnt conformance</h1>'+
    ['testState','testSummary','testRows','testLog'].map(id=>testEl(id).outerHTML).join(''):JSON.stringify(testResult,null,2);
  const url=URL.createObjectURL(new Blob([content],{type:html?'text/html;charset=utf-8':format==='txt'?'text/plain;charset=utf-8':'application/json'}));
  const link=document.createElement('a');
  link.href=url;
  link.download='fidont-'+(testResult.session||'test')+'.'+format;
  link.click();
  setTimeout(()=>URL.revokeObjectURL(url),5000);
}

let lastSeq = 0;
let logStream = '', pollingLogs = false;
let delayEdited = false;
let tlEdited = false;
let lastUsbSig = '';
let lastAlgSig = '';
document.getElementById('autoDelay').addEventListener('focus', () => { delayEdited = true; });
document.getElementById('autoDelay').addEventListener('blur', () => { delayEdited = false; });
for (const el of document.querySelectorAll('.tl-inp')) {
  el.addEventListener('focus', () => { tlEdited = true; });
  el.addEventListener('blur', () => { tlEdited = false; });
}

function colorizeLine(text) {
  const span = document.createElement('div');
  if (text.includes('[ctap]')) span.className = 'l-ctap';
  else if (text.includes('[opensk]')) span.className = 'l-opensk';
  else if (text.includes('[touchly')) span.className = 'l-touchly';
  else if (text.includes('ERR') || text.includes('failed') || text.includes('Error')) span.className = 'l-err';
  else if (text.includes('[event]')) span.className = 'l-event';
  span.textContent = text;
  return span;
}

const SIG_FAULT_LABELS = {
  once: 'Raw ECDSA armed for the next matching assertion',
  all: 'Raw ECDSA active for all RPs',
  invalid_once: 'INVALID assertion signature armed for next assertion (2 min)',
  invalid_all: 'INVALID assertion signatures active for all assertions',
  invalid_pq_once: 'INVALID PQ-only composite signature armed for next assertion (2 min)',
  invalid_pq_all: 'INVALID PQ-only composite signatures active for all assertions',
  invalid_classical_once: 'INVALID classical-only composite signature armed for next assertion (2 min)',
  invalid_classical_all: 'INVALID classical-only composite signatures active for all assertions',
  malformed_once: 'MALFORMED / truncated assertion signature armed for next assertion (2 min)',
  malformed_all: 'MALFORMED / truncated assertion signatures active for all assertions',
  up_false_once: 'INVALID UP = false flag armed for next ceremony (2 min)',
  up_false_all: 'INVALID UP = false flag active for all ceremonies',
  uv_false_once: 'INVALID UV = false flag armed for next ceremony (2 min)',
  uv_false_all: 'INVALID UV = false flag active for all ceremonies',
  reg_uv_false_once: 'INVALID UV = false flag armed for next MakeCredential (2 min)',
  reg_uv_false_all: 'INVALID UV = false flag active for all MakeCredentials',
  assert_uv_false_once: 'INVALID UV = false flag armed for next GetAssertion (2 min)',
  assert_uv_false_all: 'INVALID UV = false flag active for all GetAssertions',
  reg_at0_with_cred_data_once: 'INVALID AT = 0 with credData armed for next MakeCredential (2 min)',
  reg_at0_with_cred_data_all: 'INVALID AT = 0 with credData active for all MakeCredentials',
  reg_ed1_missing_ext_once: 'INVALID ED = 1 missing extension CBOR armed for next MakeCredential (2 min)',
  reg_ed1_missing_ext_all: 'INVALID ED = 1 missing extension CBOR active for all MakeCredentials',
  assert_ed1_missing_ext_once: 'INVALID ED = 1 missing extension CBOR armed for next GetAssertion (2 min)',
  assert_ed1_missing_ext_all: 'INVALID ED = 1 missing extension CBOR active for all GetAssertions',
  reg_trailing_authdata_once: 'INVALID trailing authData bytes armed for next MakeCredential (2 min)',
  reg_trailing_authdata_all: 'INVALID trailing authData bytes active for all MakeCredentials',
  assert_trailing_authdata_once: 'INVALID trailing authData bytes armed for next GetAssertion (2 min)',
  assert_trailing_authdata_all: 'INVALID trailing authData bytes active for all GetAssertions',
  assert_oversized_ed1_once: 'INTEROP oversized ED=1 (200 B) armed for next GetAssertion (2 min)',
  assert_oversized_ed1_all: 'INTEROP oversized ED=1 (200 B) active for all GetAssertions',
  reg_bad_rpid_hash_once: 'INVALID bad rpIdHash armed for next MakeCredential (2 min)',
  reg_bad_rpid_hash_all: 'INVALID bad rpIdHash active for all MakeCredentials',
  assert_bad_rpid_hash_once: 'INVALID bad rpIdHash armed for next GetAssertion (2 min)',
  assert_bad_rpid_hash_all: 'INVALID bad rpIdHash active for all GetAssertions',
  reg_counter_high_once: 'SIGN COUNT: Register signCount +100 armed for next MakeCredential (2 min)',
  reg_counter_high_all: 'SIGN COUNT: Register signCount +100 active for all MakeCredentials',
  reg_counter_zero_once: 'SIGN COUNT: Register signCount = 0 armed for next MakeCredential (2 min)',
  reg_counter_zero_all: 'SIGN COUNT: Register signCount = 0 active for all MakeCredentials',
  counter_rollback_once: 'SIGN COUNT (INVALID): Rollback armed for next GetAssertion (2 min)',
  counter_rollback_all: 'SIGN COUNT (INVALID): Rollback active for all GetAssertions',
  counter_equal_once: 'SIGN COUNT (INVALID): Equal non-zero armed for next GetAssertion (2 min)',
  counter_equal_all: 'SIGN COUNT (INVALID): Equal non-zero active for all GetAssertions',
  counter_zero_once: 'SIGN COUNT: Zero counter armed for next GetAssertion (2 min)',
  counter_zero_all: 'SIGN COUNT: Zero counter active for all GetAssertions',
  x509_expired_leaf_once: 'NEGATIVE X.509: Expired leaf cert armed for next MakeCredential (2 min)',
  x509_expired_leaf_all: 'NEGATIVE X.509: Expired leaf cert active for all MakeCredentials',
  x509_future_leaf_once: 'NEGATIVE X.509: Not-yet-valid leaf cert armed for next MakeCredential (2 min)',
  x509_future_leaf_all: 'NEGATIVE X.509: Not-yet-valid leaf cert active for all MakeCredentials',
  x509_expired_inter_once: 'NEGATIVE X.509: Expired intermediate cert armed for next MakeCredential (2 min)',
  x509_expired_inter_all: 'NEGATIVE X.509: Expired intermediate cert active for all MakeCredentials',
  x509_misordered_chain_once: 'NEGATIVE X.509: Reversed [inter, leaf] chain armed for next MakeCredential (2 min)',
  x509_misordered_chain_all: 'NEGATIVE X.509: Reversed [inter, leaf] chain active for all MakeCredentials',
  x509_root_in_x5c_once: 'X.509 INFO: Root included in x5c [leaf, root] armed for next MakeCredential (2 min)',
  x509_root_in_x5c_all: 'X.509 INFO: Root included in x5c [leaf, root] active for all MakeCredentials',
  x509_untrusted_root_once: 'NEGATIVE X.509: Untrusted rogue root armed for next MakeCredential (2 min)',
  x509_untrusted_root_all: 'NEGATIVE X.509: Untrusted rogue root active for all MakeCredentials',
  x509_leaf_ca_true_once: 'NEGATIVE X.509: Leaf BasicConstraints CA=TRUE armed for next MakeCredential (2 min)',
  x509_leaf_ca_true_all: 'NEGATIVE X.509: Leaf BasicConstraints CA=TRUE active for all MakeCredentials',
  x509_leaf_missing_bc_once: 'NEGATIVE X.509: Leaf missing BasicConstraints armed for next MakeCredential (2 min)',
  x509_leaf_missing_bc_all: 'NEGATIVE X.509: Leaf missing BasicConstraints active for all MakeCredentials',
  x509_inter_ca_false_once: 'NEGATIVE X.509: Intermediate CA=FALSE armed for next MakeCredential (2 min)',
  x509_inter_ca_false_all: 'NEGATIVE X.509: Intermediate CA=FALSE active for all MakeCredentials',
  x509_inter_no_keycertsign_once: 'NEGATIVE X.509: Intermediate missing keyCertSign armed for next MakeCredential (2 min)',
  x509_inter_no_keycertsign_all: 'NEGATIVE X.509: Intermediate missing keyCertSign active for all MakeCredentials',
  x509_pathlen_exceeded_once: 'NEGATIVE X.509: Intermediate pathLen=0 exceeded armed for next MakeCredential (2 min)',
  x509_pathlen_exceeded_all: 'NEGATIVE X.509: Intermediate pathLen=0 exceeded active for all MakeCredentials',
  x509_leaf_bad_ou_once: 'NEGATIVE X.509: Bad packed Subject-OU armed for next MakeCredential (2 min)',
  x509_leaf_bad_ou_all: 'NEGATIVE X.509: Bad packed Subject-OU active for all MakeCredentials',
  x509_leaf_aaguid_mismatch_once: 'NEGATIVE X.509: AAGUID OID mismatch armed for next MakeCredential (2 min)',
  x509_leaf_aaguid_mismatch_all: 'NEGATIVE X.509: AAGUID OID mismatch active for all MakeCredentials',
  x509_spoofed_issuer_dn_once: 'NEGATIVE X.509: Spoofed Issuer DN armed for next MakeCredential (2 min)',
  x509_spoofed_issuer_dn_all: 'NEGATIVE X.509: Spoofed Issuer DN active for all MakeCredentials',
  x509_duplicated_cert_once: 'NEGATIVE X.509: Duplicated [rogue, rogue] x5c armed for next MakeCredential (2 min)',
  x509_duplicated_cert_all: 'NEGATIVE X.509: Duplicated [rogue, rogue] x5c active for all MakeCredentials',
  x509_ssrf_canary_once: 'NEGATIVE X.509: Loopback CDP/AIA SSRF canary armed for next MakeCredential (2 min)',
  x509_ssrf_canary_all: 'NEGATIVE X.509: Loopback CDP/AIA SSRF canary active for all MakeCredentials',
  x509_sernum_direct_once: 'NEGATIVE X.509: Enterprise serial (.2) on direct armed for next MakeCredential (2 min)',
  x509_sernum_direct_all: 'NEGATIVE X.509: Enterprise serial (.2) on direct active for all MakeCredentials',
  x509_sernum_enterprise_ou_once: 'X.509 STRICT: Enterprise serial (.2) OU=Enterprise armed for next MakeCredential (2 min)',
  x509_sernum_enterprise_ou_all: 'X.509 STRICT: Enterprise serial (.2) OU=Enterprise active for all MakeCredentials',
  x509_sernum_critical_once: 'NEGATIVE X.509: Critical enterprise serial (.2) armed for next MakeCredential (2 min)',
  x509_sernum_critical_all: 'NEGATIVE X.509: Critical enterprise serial (.2) active for all MakeCredentials',
  x509_sernum_empty_once: 'NEGATIVE X.509: Empty enterprise serial (.2) armed for next MakeCredential (2 min)',
  x509_sernum_empty_all: 'NEGATIVE X.509: Empty enterprise serial (.2) active for all MakeCredentials',
  x509_sernum_bad_type_once: 'NEGATIVE X.509: INTEGER enterprise serial (.2) armed for next MakeCredential (2 min)',
  x509_sernum_bad_type_all: 'NEGATIVE X.509: INTEGER enterprise serial (.2) active for all MakeCredentials',
  x509_aaguid_ext_empty_once: 'NEGATIVE X.509: Empty AAGUID extension (.4) armed for next MakeCredential (2 min)',
  x509_aaguid_ext_empty_all: 'NEGATIVE X.509: Empty AAGUID extension (.4) active for all MakeCredentials',
  x509_aaguid_ext_trailing_once: 'NEGATIVE X.509: Trailing byte in AAGUID extension (.4) armed for next MakeCredential (2 min)',
  x509_aaguid_ext_trailing_all: 'NEGATIVE X.509: Trailing byte in AAGUID extension (.4) active for all MakeCredentials',
  x509_aaguid_ext_wrong_len_once: 'NEGATIVE X.509: 8-byte AAGUID extension (.4) armed for next MakeCredential (2 min)',
  x509_aaguid_ext_wrong_len_all: 'NEGATIVE X.509: 8-byte AAGUID extension (.4) active for all MakeCredentials',
  x509_aaguid_ext_critical_once: 'NEGATIVE X.509: Critical AAGUID extension (.4) armed for next MakeCredential (2 min)',
  x509_aaguid_ext_critical_all: 'NEGATIVE X.509: Critical AAGUID extension (.4) active for all MakeCredentials',
  x509_full_alg_mismatch_once: 'NEGATIVE X.509: Packed full attStmt.alg (-35) vs P-256 leaf armed for next MakeCredential (2 min)',
  x509_full_alg_mismatch_all: 'NEGATIVE X.509: Packed full attStmt.alg (-35) vs P-256 leaf active for all MakeCredentials',
  compressed_ec_key_once: 'WEBAUTHN VIOLATION: Compressed EC2 public key (y:bool) armed for next ECDSA MakeCredential (2 min)',
  compressed_ec_key_all: 'WEBAUTHN VIOLATION: Compressed EC2 public key (y:bool) active for all ECDSA MakeCredentials',
  cose_ed25519_small_order_once: 'WEAK/INVALID COSE KEY: Ed25519 small-order point armed for next MakeCredential (2 min)',
  cose_ed25519_small_order_all: 'WEAK/INVALID COSE KEY: Ed25519 small-order point active for all MakeCredentials',
  cose_okp_x25519_once: 'WEAK/INVALID COSE KEY: OKP X25519 with EdDSA alg armed for next MakeCredential (2 min)',
  cose_okp_x25519_all: 'WEAK/INVALID COSE KEY: OKP X25519 with EdDSA alg active for all MakeCredentials',
  cose_rsa_1024_once: 'WEAK/INVALID COSE KEY: RSA-1024 modulus (<2048b) armed for next MakeCredential (2 min)',
  cose_rsa_1024_all: 'WEAK/INVALID COSE KEY: RSA-1024 modulus (<2048b) active for all MakeCredentials',
  cose_rsa_16392_once: 'WEAK/INVALID COSE KEY: RSA-16392 modulus (>16384b) armed for next MakeCredential (2 min)',
  cose_rsa_16392_all: 'WEAK/INVALID COSE KEY: RSA-16392 modulus (>16384b) active for all MakeCredentials',
  cose_rsa_even_modulus_once: 'WEAK/INVALID COSE KEY: RSA even modulus armed for next MakeCredential (2 min)',
  cose_rsa_even_modulus_all: 'WEAK/INVALID COSE KEY: RSA even modulus active for all MakeCredentials',
  cose_rsa_exp_1_once: 'WEAK/INVALID COSE KEY: RSA exponent e=1 armed for next MakeCredential (2 min)',
  cose_rsa_exp_1_all: 'WEAK/INVALID COSE KEY: RSA exponent e=1 active for all MakeCredentials',
  cose_rsa_exp_over_max_once: 'WEAK/INVALID COSE KEY: RSA exponent e=2^31+1 armed for next MakeCredential (2 min)',
  cose_rsa_exp_over_max_all: 'WEAK/INVALID COSE KEY: RSA exponent e=2^31+1 active for all MakeCredentials',
  cose_ec2_p384_alg_es256_once: 'WEAK/INVALID COSE KEY: EC2 P-384 claiming alg=-7 (ES256) armed for next MakeCredential (2 min)',
  cose_ec2_p384_alg_es256_all: 'WEAK/INVALID COSE KEY: EC2 P-384 claiming alg=-7 (ES256) active for all MakeCredentials',
  cose_ec2_off_curve_once: 'WEAK/INVALID COSE KEY: Off-curve EC2 P-256 point armed for next MakeCredential (2 min)',
  cose_ec2_off_curve_all: 'WEAK/INVALID COSE KEY: Off-curve EC2 P-256 point active for all MakeCredentials',
  reg_cred_id_over_1023_once: 'INVALID: 1024-byte credential ID (>1023 B) armed for next MakeCredential (2 min)',
  reg_cred_id_over_1023_all: 'INVALID: 1024-byte credential ID (>1023 B) active for all MakeCredentials',
  reg_cred_id_zero_len_once: 'INVALID: Empty 0-byte credential ID armed for next MakeCredential (2 min)',
  reg_cred_id_zero_len_all: 'INVALID: Empty 0-byte credential ID active for all MakeCredentials',
  reg_nonzero_aaguid_self_once: 'INVALID: Non-zero AAGUID on packed-self armed for next MakeCredential (2 min)',
  reg_nonzero_aaguid_self_all: 'INVALID: Non-zero AAGUID on packed-self active for all MakeCredentials',
  packed_self_alg_mismatch_once: 'INVALID: Packed-self attStmt.alg mismatch (-35 vs -7) armed for next MakeCredential (2 min)',
  packed_self_alg_mismatch_all: 'INVALID: Packed-self attStmt.alg mismatch (-35 vs -7) active for all MakeCredentials',
  assert_be0_bs1_once: 'BACKUP FLAG TEST (INVALID): Assert BE=0, BS=1 armed for next GetAssertion (2 min)',
  assert_be0_bs1_all: 'BACKUP FLAG TEST (INVALID): Assert BE=0, BS=1 active for all GetAssertions',
  assert_be1_bs0_once: 'BACKUP FLAG TEST (INVALID): Assert BE=1, BS=0 armed for next GetAssertion (2 min)',
  assert_be1_bs0_all: 'BACKUP FLAG TEST (INVALID): Assert BE=1, BS=0 active for all GetAssertions',
  assert_be1_bs1_once: 'BACKUP FLAG TEST (INVALID): Assert BE=1, BS=1 armed for next GetAssertion (2 min)',
  assert_be1_bs1_all: 'BACKUP FLAG TEST (INVALID): Assert BE=1, BS=1 active for all GetAssertions',
  assert_be0_bs0_once: 'BACKUP FLAG TEST: Assert BE=0, BS=0 armed for next GetAssertion (2 min)',
  assert_be0_bs0_all: 'BACKUP FLAG TEST: Assert BE=0, BS=0 active for all GetAssertions',
  reg_be1_bs0_once: 'BACKUP FLAG TEST: Register BE=1, BS=0 armed for next MakeCredential (2 min)',
  reg_be1_bs0_all: 'BACKUP FLAG TEST: Register BE=1, BS=0 active for all MakeCredentials',
  reg_be1_bs1_once: 'BACKUP FLAG TEST: Register BE=1, BS=1 armed for next MakeCredential (2 min)',
  reg_be1_bs1_all: 'BACKUP FLAG TEST: Register BE=1, BS=1 active for all MakeCredentials',
  reg_be0_bs1_once: 'BACKUP FLAG TEST (INVALID): Register BE=0, BS=1 armed for next MakeCredential (2 min)',
  reg_be0_bs1_all: 'BACKUP FLAG TEST (INVALID): Register BE=0, BS=1 active for all MakeCredentials',
};
function showSignatureTest(mode) {
  const active = Boolean(mode && mode !== 'der');
  if(!negSession)document.getElementById('sigCard').hidden=true;
  document.getElementById('sigBanner').hidden = !active;
  document.getElementById('sigWarning').textContent = SIG_FAULT_LABELS[mode] || ('Signature fault active: ' + mode);
  const sel = document.getElementById('selSigFault');
  if (sel) {
    if (document.activeElement !== sel) {
      sel.value = sel.querySelector('option[value="' + mode + '"]') ? mode : 'der';
    }
    const isFault = mode && mode !== 'der' && mode !== 'once' && mode !== 'all';
    sel.style.borderColor = isFault ? '#ef4444' : '#334155';
    const warn = document.getElementById('sigFaultWarn');
    if (warn) {
      warn.style.display = isFault ? 'inline-block' : 'none';
      if (mode && mode.startsWith('compressed_ec_key_')) {
        warn.textContent = 'WEBAUTHN VIOLATION (Negative Test)';
      } else if (mode && mode.startsWith('cose_')) {
        warn.textContent = 'WEAK/INVALID COSE KEY';
      } else if (mode && (mode.startsWith('assert_be0_bs1_') || mode.startsWith('reg_be0_bs1_') || mode.startsWith('reg_cred_id_') || mode.startsWith('reg_nonzero_aaguid_self_') || mode.startsWith('packed_self_alg_mismatch_'))) {
        warn.textContent = 'INVALID (Negative Test)';
      } else if (mode && (mode.startsWith('assert_be') || mode.startsWith('reg_be'))) {
        warn.textContent = 'BACKUP FLAG TEST';
      } else if (mode && mode.startsWith('x509_')) {
        warn.textContent = 'NEGATIVE X.509 (Negative Test)';
      } else if (mode && mode.includes('counter_')) {
        warn.textContent = 'SIGN COUNT TEST';
      } else if (mode && mode.startsWith('assert_oversized_ed1_')) {
        warn.textContent = 'INTEROP TEST';
      } else {
        warn.textContent = 'INVALID (Negative Test)';
      }
    }
  }
}
async function setAssertionSigFault(val) {
  const headers = {'X-FIDOnt-Test':'signature'};
  let url = '/api/signature-test?mode=der';
  if (val && val !== 'der') {
    const idx = val.lastIndexOf('_');
    const fault = val.slice(0, idx);
    const scope = val.slice(idx + 1);
    url = '/api/signature-test?mode=' + encodeURIComponent(scope) + '&fault=' + encodeURIComponent(fault);
  }
  try {
    const response = await fetch(url, {method:'POST', headers});
    if (!response.ok) throw Error('Request failed (' + response.status + ').');
    showSignatureTest(val);
  } catch (e) { alert(e.message); }
  pollStatus();
}
async function setSignatureTest(mode) {
  const headers = {'X-FIDOnt-Test':'signature'};
  if (mode === 'once') {
    const rp = document.getElementById('sigRP').value.trim();
    if (!rp) return alert('Enter the test RP ID without a URL scheme or path.');
    headers['X-FIDOnt-RP'] = rp;
  }
  if (mode === 'all' && !confirm('Send raw ECDSA for every RP until disabled or restarted?')) return;
  try {
    const response = await fetch('/api/signature-test?mode='+mode, {method:'POST', headers});
    if (!response.ok) throw Error(response.status === 400 ? 'Check the test RP ID.' : 'Request failed ('+response.status+').');
    showSignatureTest(mode);
  } catch (e) { alert(e.message); }
  pollStatus();
}

async function pollStatus() {
  try {
    const r = await fetch('/api/status');
    if (!window.qualificationDue || Date.now() >= window.qualificationDue) {
      window.qualificationDue = Date.now() + 10000;
      fetch('/api/conformance', {cache:'no-store'}).then(res => res.json()).then(({state}) => {
        if(!testEl('testPanel').hidden)return;
        const badge = document.getElementById('qualificationBadge');
        badge.hidden = !['running','passed','failed','cancelled'].includes(state);
        badge.className = 'badge ' + (state === 'passed' ? 'ok' : 'warn');
        badge.textContent = 'Simulated USB tests ' + state;
      }).catch(() => {});
    }
    const s = await r.json();
    showSignatureTest(s.signature_test);
    negRefresh();
    const access = s.credential_management || 'off';
    const snapshot = s.authenticator;
    credSpace = snapshot ? snapshot.remaining_credentials + ' estimated new · ' +
      (snapshot.store_free_bytes / 1024).toFixed(1) + ' KiB free' : '';
    document.getElementById('credSpace').textContent = credSpace;
    if (access !== credAccess) {
      credAccess = access;
      credEpoch++;
      credRequest?.abort();
      credRefreshQueued = false;
      clearCredentials();
      document.getElementById('credLink').hidden = document.getElementById('credCard').hidden = access === 'off';
      if (access !== 'off') pollCredentials(true);
    }
    const isPortFwd = (location.port === '18080' || s.ip_addr === '10.0.2.15');
    const clientHost = isPortFwd
      ? (location.hostname || '127.0.0.1')
      : ((s.ip_addr && s.ip_addr !== '127.0.0.1') ? s.ip_addr : (location.hostname || '127.0.0.1'));
    const vhPort = '7575';

    const ver = s.version ? `v${s.version}` : '';
    document.getElementById('hdrTitle').textContent = `FIDOn't Authenticator${ver ? ' ' + ver : ''} — ${s.hostname || 'VM'}`;
    const verEl = document.getElementById('verBadge');
    verEl.textContent = ver || 'v-';
    if (s.build) {
      const fc = (s.build.fidont_commit || 'unknown').slice(0, 12);
      const oc = (s.build.opensk_commit || 'unknown').slice(0, 12);
      verEl.title = `fidont: ${fc} | OpenSK: ${oc} | rust: ${s.build.rust_toolchain || '?'} | ${s.build.target || '?'}`;
    }
    document.getElementById('ipBadge').textContent = isPortFwd
      ? `Host: ${clientHost} (NAT ${s.ip_addr || '10.0.2.15'})`
      : `Host: ${clientHost}`;

    const up = document.getElementById('upBadge');
    up.textContent = s.waiting_for_up ? 'TOUCH REQUIRED' : (s.winking ? 'WINKING' : 'Idle');
    up.className = 'badge' + (s.waiting_for_up ? ' wait' : '');

    const hid = document.getElementById('hidBadge');
    hid.textContent = s.hid_connected ? 'HID: Ready' : 'HID: Disconnected';
    hid.className = 'badge ' + (s.hid_connected ? 'ok' : 'warn');

    const ccid = document.getElementById('ccidBadge');
    ccid.textContent = s.ccid_connected ? (s.ccid_host_enabled ? 'CCID: Ready' : 'CCID: Bound') : 'CCID: Inactive';
    ccid.className = 'badge ' + (s.ccid_connected ? 'ok' : '');

    const scp = document.getElementById('scpBadge');
    scp.textContent = `SCP: ${s.active_scp || 'none'}`;
    scp.className = 'badge ' + ((s.active_scp && s.active_scp !== 'none') ? 'ok' : '');

    document.getElementById('usbBadge').textContent = `Mode: ${s.usb_mode}/${s.usb_profile || 'composite'} (${s.usb_udc || 'none'})`;
    const gBadge = document.getElementById('gpioBadge');
    if (s.gpio_button && s.gpio_button !== 'none') {
      gBadge.style.display = '';
      gBadge.textContent = `GPIO: ${s.gpio_button}`;
    } else {
      gBadge.style.display = 'none';
    }

    document.getElementById('usbGadget').style.display = s.gadget_capable ? '' : 'none';
    document.getElementById('modeInteractive').className = 'btn-sec' + (s.up_mode === 'interactive' ? ' active' : '');
    document.getElementById('modeAuto').className = 'btn-sec' + (s.up_mode === 'auto' ? ' active' : '');
    document.getElementById('usbVh').className = 'btn-sec' + (s.usb_mode === 'virtualhere' ? ' active' : '');
    document.getElementById('usbIp').className = 'btn-sec' + (s.usb_mode === 'usbip' ? ' active' : '');
    document.getElementById('usbGadget').className = 'btn-sec' + (s.usb_mode === 'gadget' ? ' active' : '');

    document.getElementById('profComposite').className = 'btn-sec btn-sm' + (s.usb_profile === 'composite' ? ' active' : '');
    document.getElementById('profCcid').className = 'btn-sec btn-sm' + (s.usb_profile === 'ccid' ? ' active' : '');
    document.getElementById('profHid').className = 'btn-sec btn-sm' + (s.usb_profile === 'hid' ? ' active' : '');

    document.getElementById('polOptional').className = 'btn-sec btn-sm' + (s.ccid_policy === 'optional' ? ' active' : '');
    document.getElementById('polScp').className = 'btn-sec btn-sm' + (s.ccid_policy === 'require-scp' ? ' active' : '');
    document.getElementById('polScp11b').className = 'btn-sec btn-sm' + (s.ccid_policy === 'require-scp11b' ? ' active' : '');
    document.getElementById('polExpPqc').className = 'btn-sec btn-sm' + (s.ccid_policy === 'require-exp-pqc' ? ' active' : '');

    document.getElementById('ccidCeremonyOnly').className = 'btn-sec btn-sm' + (!s.ccid_allow_admin ? ' active' : '');
    document.getElementById('ccidAllowAdmin').className = 'btn-sec btn-sm' + (s.ccid_allow_admin ? ' active' : '');

    const confOn = Boolean(s.conformance_mode);
    window.__conformanceMode = confOn;
    document.getElementById('confBadge').style.display = confOn ? '' : 'none';
    const btnConf = document.getElementById('btnConfMode');
    btnConf.className = 'btn-conf' + (confOn ? ' active' : '');
    btnConf.textContent = confOn
      ? 'Disable external test mode'
      : 'Enable external test mode';

    document.getElementById('usbVh').textContent = 'VirtualHere (:7575)';
    const vhPill = document.getElementById('vhPill');
    vhPill.textContent = !s.daemon_status_known ? 'UNKNOWN' : s.vh_running ? 'RUNNING :7575' : 'STOPPED';
    vhPill.className = 'pill ' + (s.vh_running ? 'on' : 'off');

    const usbipPill = document.getElementById('usbipPill');
    usbipPill.textContent = !s.daemon_status_known ? 'UNKNOWN' : s.usbipd_running
      ? (s.vhci_loopback ? 'LOOPBACK :3240' : 'EXPORTING :3240')
      : 'STOPPED';
    usbipPill.className = 'pill ' + (s.usbipd_running ? 'on' : 'off');

    const udcName = (s.usb_udc && s.usb_udc !== 'none') ? s.usb_udc : 'usbip-vudc.0';
    const hint = document.getElementById('connHint');
    if (s.usb_mode === 'usbip') {
      hint.textContent = `usbip attach -r ${clientHost} -d ${udcName}`;
    } else if (s.usb_mode === 'virtualhere') {
      hint.textContent = `VirtualHere Server: ${clientHost}:${vhPort} (Right-click USB Servers -> Specify USB Server... -> Add ${clientHost}:${vhPort})`;
    } else {
      hint.textContent = `Direct USB-C Gadget bound to ${udcName}`;
    }

    if (!delayEdited) document.getElementById('autoDelay').value = s.auto_delay_ms;
    document.getElementById('chkDebug').checked = s.debug_enabled;

    const a = s.authenticator;
    document.getElementById('stAaguid').textContent = a.aaguid;
    const credList = (s.algorithms && s.algorithms.credential) || [];
    const psList = (s.algorithms && s.algorithms.preview_sign) || [];
    const credOn = credList.filter(x => x.enabled).length;
    const psOn = psList.filter(x => x.enabled).length;
    document.getElementById('stFnDsa').textContent = `${s.fndsa_backend} · keygen v${s.fndsa_keygen_version} · ${s.fndsa_validation}`;
    document.getElementById('stFw').textContent = `v${a.firmware_version} (CTAP 2.3 · ${credOn}/${credList.length} cred · ${psOn}/${psList.length} ps7)`;
    const trust = s.attestation_trust || {};
    renderAttestation(trust, a);
    const anchorLabel = valid => valid ? 'Verified' : 'Missing or unverified';
    document.getElementById('issuerBinding').textContent = ({generated:'Project test issuer',external:'External issuer',self:'Self-attestation'})[trust.profile] || 'Unknown — check provisioning';
    document.getElementById('leafHash').textContent = trust.leaf_sha256 || 'Unavailable';
    document.getElementById('batchTrust').textContent = anchorLabel(trust.batch_mtc);
    document.getElementById('enterpriseTrust').textContent = anchorLabel(trust.enterprise_mtc) + (a.enterprise_enabled ? ' (enabled)' : ' (disabled)');
    document.getElementById('attTypes').textContent = trust.types?.join(', ') || 'Unverified';
    if (s.packed_attestation?.batch_key) {
      const pa = s.packed_attestation;
      document.getElementById('stPackedAtt').textContent = `${pa.batch_key_label} / ${pa.cert_sig_label}`;
      const selB = document.getElementById('selBatchKey');
      const selS = document.getElementById('selCertSig');
      if (document.activeElement !== selB && selB.value !== pa.batch_key) selB.value = pa.batch_key;
      if (document.activeElement !== selS && selS.value !== pa.cert_sig) selS.value = pa.cert_sig;
    } else {
      document.getElementById('stPackedAtt').textContent = s.packed_attestation?.mode || 'Unavailable';
    }

    renderAlgorithms(credList, psList);
    const rsaExpEl = document.getElementById('selRsaExp');
    if (rsaExpEl && s.algorithms && s.algorithms.rsa_public_exponent) {
      const expVal = Number(s.algorithms.rsa_public_exponent);
      if (document.activeElement !== rsaExpEl) {
        rsaExpEl.value = String(expVal);
      }
      const isNegExp = expVal === 3 || expVal === 17 || expVal === 65540;
      rsaExpEl.style.borderColor = isNegExp ? '#ef4444' : '#334155';
      const warnEl = document.getElementById('rsaExpWarn');
      if (warnEl) warnEl.style.display = isNegExp ? 'inline-block' : 'none';
    }
    const rsaModEl = document.getElementById('selRsaMod');
    if (rsaModEl && s.algorithms && s.algorithms.rsa_modulus_mode && document.activeElement !== rsaModEl) {
      rsaModEl.value = String(s.algorithms.rsa_modulus_mode);
    }
    document.getElementById('stRk').textContent = `${a.resident_keys} / ${a.max_resident_keys}`;
    document.getElementById('stPin').textContent = a.pin_set
      ? `Set (retries: ${a.pin_retries_remaining}/${a.max_pin_retries}, minLen: ${a.min_pin_length})`
      : `Not set (minLen: ${a.min_pin_length})`;
    document.getElementById('stBatch').textContent = a.batch_cert_bytes > 0 ? `Provisioned (${a.batch_cert_bytes} B)` : 'Missing';
    document.getElementById('stEnt').textContent = a.enterprise_cert_bytes > 0
      ? `Provisioned (${a.enterprise_cert_bytes} B, ${a.enterprise_enabled ? 'enabled' : 'disabled'})`
      : 'Missing';
    document.getElementById('stCnt').textContent = a.signature_counter;
    document.getElementById('stEvent').textContent = s.last_event;

    const tl = s.touchly;
    const tlCard = document.getElementById('touchlyCard');
    if (tl && tl.available) {
      tlCard.style.display = '';
      document.getElementById('tlDir').textContent = tl.dir || '~/touchly';
      const vhAll = tl.vh_allowed || 'all';
      document.getElementById('tlVhBadge').textContent = vhAll;
      document.getElementById('vhAllow1050').className = 'btn-sec btn-sm' + (vhAll === '1050' ? ' active' : '');
      document.getElementById('vhAllow18d1').className = 'btn-sec btn-sm' + (vhAll === '18d1' ? ' active' : '');
      document.getElementById('vhAllowBoth').className = 'btn-sec btn-sm' + (vhAll === '1050,18d1' || vhAll === '18d1,1050' ? ' active' : '');
      document.getElementById('vhAllowAll').className = 'btn-sec btn-sm' + (vhAll === 'all' ? ' active' : '');

      if (!tlEdited && tl.config) {
        document.getElementById('tlPin').value = tl.config.pin;
        document.getElementById('tlMode').value = tl.config.mode;
        document.getElementById('tlHold').value = Number(tl.config.hold_sec).toFixed(2);
        document.getElementById('tlInterval').value = Number(tl.config.interval_sec).toFixed(2);
        document.getElementById('tlMaxDur').value = Number(tl.config.max_duration_sec).toFixed(1);
        document.getElementById('tlBus').value = tl.config.usbmon_bus;
        document.getElementById('tlMinDev').value = tl.config.usbmon_min_devnum;
        document.getElementById('tlAllUsb').checked = Boolean(tl.config.usbmon_all_usb);
        document.getElementById('tlPcap').checked = Boolean(tl.config.usbmon_pcap);
      }

      const dPill = document.getElementById('tlDaemonPill');
      if (tl.daemon_running) {
        dPill.textContent = tl.daemon_ready ? `READY (${tl.daemon_backend})` : 'STARTING';
        dPill.className = 'pill on';
      } else if (tl.external_daemon) {
        dPill.textContent = 'EXTERNAL (SSH)';
        dPill.className = 'pill on';
      } else {
        dPill.textContent = 'STOPPED';
        dPill.className = 'pill off';
      }

      const uPill = document.getElementById('tlUsbmonPill');
      uPill.textContent = tl.usbmon_running ? 'CAPTURING' : 'STOPPED';
      uPill.className = 'pill ' + (tl.usbmon_running ? 'on' : 'off');

      const btnCsv = document.getElementById('btnDlCsv');
      if (tl.csv_bytes > 0) {
        btnCsv.style.display = '';
        btnCsv.textContent = `CSV (${Math.max(1, Math.round(tl.csv_bytes / 1024))}K)`;
      } else {
        btnCsv.style.display = 'none';
      }
      const btnPcap = document.getElementById('btnDlPcap');
      if (tl.pcap_bytes > 0) {
        btnPcap.style.display = '';
        btnPcap.textContent = `PCAP (${Math.max(1, Math.round(tl.pcap_bytes / 1024))}K)`;
      } else {
        btnPcap.style.display = 'none';
      }

      const devs = tl.usb_devices || [];
      const sig = JSON.stringify(devs);
      if (sig !== lastUsbSig) {
        lastUsbSig = sig;
        const listEl = document.getElementById('tlUsbList');
        listEl.innerHTML = '';
        if (devs.length === 0) {
          const empty = document.createElement('div');
          empty.className = 'usb-dev-row';
          empty.innerHTML = '<span class="usb-dev-meta" style="color:#64748b">No external physical USB devices plugged in</span>';
          listEl.appendChild(empty);
        } else {
          for (const d of devs) {
            const row = document.createElement('div');
            row.className = 'usb-dev-row';
            const meta = document.createElement('span');
            meta.className = 'usb-dev-meta';
            const label = [d.manufacturer, d.product].filter(Boolean).join(' ') || 'USB Device';
            meta.textContent = `Bus ${d.bus} Dev ${d.dev} • ${d.vid}:${d.pid} • ${label}`;
            const btns = document.createElement('div');
            btns.className = 'svc-btns';
            const bVh = document.createElement('button');
            bVh.className = 'btn-sec btn-sm';
            bVh.textContent = 'Share VH';
            bVh.title = `Set VirtualHere AllowedDevices=${d.vid}`;
            bVh.onclick = () => setVhAllowed(d.vid);
            const bMon = document.createElement('button');
            bMon.className = 'btn-sec btn-sm';
            bMon.textContent = 'Use Bus';
            bMon.title = `Target Bus ${d.bus}, Dev >= ${d.dev} in usbmon`;
            bMon.onclick = () => selectUsbmonTarget(d.bus, d.dev);
            btns.appendChild(bVh);
            btns.appendChild(bMon);
            row.appendChild(meta);
            row.appendChild(btns);
            listEl.appendChild(row);
          }
        }
      }
    } else {
      tlCard.style.display = 'none';
    }
  } catch (_) {}
}

async function pollLogs() {
  if (pollingLogs || !testEl('testPanel').hidden) return;
  pollingLogs = true;
  try {
    const r = await fetch('/api/logs?since=' + lastSeq, {cache:'no-store',signal:AbortSignal.timeout(5000)});
    if (!r.ok) return;
    const data = await r.json();
    if ((logStream && data.stream !== logStream) || data.next_seq <= lastSeq) {
      lastSeq = 0;
      logStream = data.stream;
      document.getElementById('logBox').replaceChildren();
      return;
    }
    logStream = data.stream;
    if (data.lines && data.lines.length > 0) {
      const box = document.getElementById('logBox');
      for (const item of data.lines) {
        box.appendChild(colorizeLine(item.text));
        lastSeq = item.seq;
      }
      while (box.childNodes.length > 500) box.removeChild(box.firstChild);
      if (document.getElementById('chkScroll').checked) {
        box.scrollTop = box.scrollHeight;
      }
    }
  } catch (_) {
    // The dashboard switches processes while USB is restored.
  } finally { pollingLogs = false; }
}

async function post(url) {
  const r = await fetch(url, { method: 'POST' });
  if (r.status === 202 && /^\/api\/(algorithms|attestation)\?/.test(url)) {
    const {kind, revision} = await r.json();
    for (let i = 0; i < 180; i++) {
      await new Promise(resolve => setTimeout(resolve, 500));
      const response = await fetch(`/api/revision?kind=${kind}&revision=${revision}`, {cache: 'no-store'});
      const {state} = await response.json();
      if (state === 'queued' || state === 'applying') {
        if (i === 179) alert(`Update ${revision} is still pending. Refresh to check its status.`);
        continue;
      }
      if (state !== 'committed') alert(`Update ${revision} ${state || 'expired'}`);
      break;
    }
  }
  if (!r.ok) {
    try {
      const j = await r.json();
      if (j.error || j.state) alert(j.error || j.state);
    } catch (_) {}
  }
  pollStatus();
  pollLogs();
}
function setUpMode(m) { post('/api/mode?up=' + m); }
function saveDelay() {
  const v = document.getElementById('autoDelay').value || '0';
  post('/api/config?auto_delay_ms=' + encodeURIComponent(v));
}
function toggleDebug(on) { post('/api/debug?enable=' + (on ? 'true' : 'false')); }
async function switchUsb(mode) {
  await post('/api/usb-mode?mode=' + mode);
}
async function switchProfile(profile) {
  await post('/api/usb-profile?profile=' + encodeURIComponent(profile));
}
async function setCcidPolicy(policy) {
  await post('/api/ccid-security?policy=' + encodeURIComponent(policy));
}
async function setCcidAdmin(allow) {
  await post('/api/ccid-admin?allow=' + (allow ? 'true' : 'false'));
}
async function toggleConformanceMode() {
  const next = !Boolean(window.__conformanceMode);
  await post('/api/conformance-mode?enable=' + (next ? 'true' : 'false'));
}
async function svc(target, action) {
  await post(`/api/service?target=${encodeURIComponent(target)}&action=${encodeURIComponent(action)}`);
}
async function confirmReset() {
  if (!confirm('Reset all stored credentials, PIN, and largeBlobs (provisioned AAGUID & certificates are preserved)?')) return;
  await post('/api/factory-reset');
}
async function clearLogs() {
  await fetch('/api/logs/clear', { method: 'POST' });
  document.getElementById('logBox').innerHTML = '';
}
function copyLogs() {
  navigator.clipboard.writeText(document.getElementById('logBox').innerText);
}
function copyHint() {
  navigator.clipboard.writeText(document.getElementById('connHint').textContent);
}
function buildTouchlyQuery() {
  const q = new URLSearchParams({
    pin: document.getElementById('tlPin').value || '21',
    mode: document.getElementById('tlMode').value || 'legacy-chirp',
    hold_sec: document.getElementById('tlHold').value || '1.70',
    interval_sec: document.getElementById('tlInterval').value || '0.45',
    max_duration_sec: document.getElementById('tlMaxDur').value || '25.0',
    usbmon_bus: document.getElementById('tlBus').value || '0',
    usbmon_min_devnum: document.getElementById('tlMinDev').value || '2',
    usbmon_all_usb: document.getElementById('tlAllUsb').checked ? '1' : '0',
    usbmon_pcap: document.getElementById('tlPcap').checked ? '1' : '0',
  });
  return q.toString();
}
async function saveTouchlyCfg() {
  await post('/api/touchly/config?' + buildTouchlyQuery());
}
async function startUsbmon() {
  await fetch('/api/touchly/config?' + buildTouchlyQuery(), { method: 'POST' });
  await post('/api/touchly/usbmon?action=start');
}
async function selectUsbmonTarget(bus, dev) {
  document.getElementById('tlBus').value = String(bus);
  document.getElementById('tlMinDev').value = String(dev);
  await saveTouchlyCfg();
}
async function setVhAllowed(vids) {
  await post('/api/touchly/vh-devices?vids=' + encodeURIComponent(vids));
}
async function applyCustomVid() {
  const v = document.getElementById('tlCustomVid').value.trim();
  if (!v) return;
  await setVhAllowed(v);
}

function renderAlgorithms(credList, psList) {
  const sig = JSON.stringify([credList, psList]);
  if (sig === lastAlgSig) return;
  lastAlgSig = sig;

  const credOn = credList.filter(x => x.enabled).length;
  const credPill = document.getElementById('credAlgCount');
  credPill.textContent = `${credOn} / ${credList.length}`;
  credPill.className = 'pill ' + (credOn > 0 ? 'on' : 'off');

  const credTiers = [
    {
      key: 'fido',
      title: 'FIDO Supported',
      exp: false,
      subgroups: [
        ['fido_classical', 'Classical'],
        ['fido_pq', 'Post-Quantum (ML-DSA)'],
      ],
    },
    {
      key: 'experimental',
      title: 'Experimental',
      exp: true,
      subgroups: [
        ['exp_classical', 'Classical (Brainpool)'],
        ['exp_pq', 'Post-Quantum (FN-DSA & Composite)'],
      ],
    },
  ];
  const credBox = document.getElementById('credAlgContainer');
  credBox.innerHTML = '';
  for (const tier of credTiers) {
    const tierItems = credList.filter(x => x.tier === tier.key);
    if (!tierItems.length) continue;
    const tierOn = tierItems.filter(x => x.enabled).length;
    const box = document.createElement('div');
    box.className = 'alg-tier-box' + (tier.exp ? ' exp' : '');
    const hdr = document.createElement('div');
    hdr.className = 'alg-tier-hdr';
    hdr.innerHTML = `<span>${tier.title}</span><span>${tierOn} / ${tierItems.length}</span>`;
    box.appendChild(hdr);
    for (const [gKey, gTitle] of tier.subgroups) {
      const items = tierItems.filter(x => x.group === gKey);
      if (!items.length) continue;
      const lbl = document.createElement('div');
      lbl.className = 'alg-group-lbl';
      lbl.textContent = gTitle;
      box.appendChild(lbl);
      const grid = document.createElement('div');
      grid.className = 'alg-grid';
      for (const item of items) {
        const btn = document.createElement('button');
        btn.className = 'alg-pill' + (tier.exp ? ' exp' : '') + (item.enabled ? ' on' : '');
        btn.textContent = `${item.name} (${item.alg})`;
        btn.title = item.enabled ? 'Click to disable' : 'Click to enable';
        btn.onclick = () => toggleAlg('credential', item.alg, !item.enabled);
        grid.appendChild(btn);
      }
      box.appendChild(grid);
    }
    credBox.appendChild(box);
  }

  const psOn = psList.filter(x => x.enabled).length;
  const psPill = document.getElementById('psAlgCount');
  psPill.textContent = `${psOn} / ${psList.length}`;
  psPill.className = 'pill ' + (psOn > 0 ? 'on' : 'off');

  const psGroups = [
    [x => !x.is_arkg && x.group === 'full', 'Non-ARKG — Full-Message ECDSA'],
    [x => !x.is_arkg && x.group === 'split', 'Non-ARKG — Split ECDSA'],
    [x => x.is_arkg, 'ARKG — Derived Split ECDSA'],
  ];
  const psBox = document.getElementById('psAlgContainer');
  psBox.innerHTML = '';
  for (const [pred, gTitle] of psGroups) {
    const items = psList.filter(pred);
    if (!items.length) continue;
    const lbl = document.createElement('div');
    lbl.className = 'alg-group-lbl';
    lbl.textContent = gTitle;
    psBox.appendChild(lbl);
    const grid = document.createElement('div');
    grid.className = 'alg-grid';
    for (const item of items) {
      const btn = document.createElement('button');
      btn.className = 'alg-pill' + (item.is_arkg ? ' arkg' : '') + (item.enabled ? ' on' : '');
      btn.textContent = `${item.name} (${item.alg})`;
      btn.title = item.enabled ? 'Click to disable' : 'Click to enable';
      btn.onclick = () => toggleAlg('preview_sign', item.alg, !item.enabled);
      grid.appendChild(btn);
    }
    psBox.appendChild(grid);
  }
}

async function toggleAlg(scope, alg, enable) {
  await post(`/api/algorithms?scope=${encodeURIComponent(scope)}&alg=${encodeURIComponent(alg)}&enable=${enable ? 'true' : 'false'}`);
}

async function applyAlgPreset(scope, preset) {
  await post(`/api/algorithms?scope=${encodeURIComponent(scope)}&preset=${encodeURIComponent(preset)}`);
}

async function setRsaExponent(exp) {
  await post(`/api/algorithms?rsa_exponent=${encodeURIComponent(exp)}`);
}

async function setRsaModulus(mode) {
  await post(`/api/algorithms?rsa_modulus=${encodeURIComponent(mode)}`);
}

async function applyPackedAttestation() {
  const b = document.getElementById('selBatchKey').value;
  const c = document.getElementById('selCertSig').value;
  await post(`/api/attestation?batch_key=${encodeURIComponent(b)}&cert_sig=${encodeURIComponent(c)}`);
}

let credData = null;
let savingAttestation = false;
function renderAttestation(trust, a) {
  if (savingAttestation) return;
  const el = id => document.getElementById(id);
  const pq = el('pqDefault'), enabled = el('enterpriseEnabled'), enterprise = el('enterpriseDefault');
  pq.disabled = !trust.pq_default;
  pq.value = trust.pq_default || 'packed';
  el('pqMtc').disabled = !trust.batch_mtc;
  el('pqWarning').hidden = !!trust.batch_mtc;
  el('pqWarning').textContent = 'MTC requires a verified batch MTC anchor.';
  if(el('factoryDefaults'))el('factoryDefaults').textContent='Factory profile '+(a.factory_profile||'enterprise')+
    ' · Minimum PIN length after reset '+a.factory_min_pin_length+' · Always UV after reset '+(a.factory_always_uv?'on':'off');
  enabled.checked = !!a.enterprise_enabled;
  enabled.disabled = a.factory_profile==='consumer' || !trust.enterprise_default || (!enabled.checked && !a.enterprise_cert_bytes);
  enterprise.value = trust.enterprise_default || 'packed';
  enterprise.disabled = !enabled.checked || !a.enterprise_cert_bytes || !trust.enterprise_default;
  el('enterpriseMtc').disabled = !trust.enterprise_mtc;
  el('enterpriseNote').textContent = a.factory_profile==='consumer' ? 'Consumer factory profile. Enterprise attestation is unavailable.' :
    !a.enterprise_cert_bytes ? 'No enterprise attestation material provisioned.' :
    !enabled.checked ? 'Disabled. Enabling permits identifying attestation for eligible enterprise requests.' :
    'Applies to eligible enterprise requests without a format preference, including classical and PQ credentials. None omits the enterprise attestation statement.' +
    (trust.enterprise_mtc ? '' : ' MTC requires a verified enterprise anchor.');
}
async function saveAttestation(input) {
  if (savingAttestation) return;
  const pq = input.id === 'pqDefault';
  const toggle = input.id === 'enterpriseEnabled';
  const action = toggle ? 'enterprise?enabled=' + input.checked :
    (pq ? 'pq-default' : 'enterprise-default') + '?format=' + encodeURIComponent(input.value);
  const status = document.getElementById(pq ? 'pqSave' : 'enterpriseSave');
  savingAttestation = true;
  for (const id of ['pqDefault','enterpriseEnabled','enterpriseDefault']) document.getElementById(id).disabled = true;
  status.textContent = 'Saving…';
  try {
    const res = await fetch('/api/attestation/' + action, {method:'POST',headers:{'X-Fidont-Attestation':'update'}});
    const data = await res.json();
    if (!res.ok) throw Error(data.error || 'Save failed');
    savingAttestation = false;
    renderAttestation(data.attestation_trust, data.authenticator);
    status.textContent = 'Saved';
  } catch (err) {
    status.textContent = err.message;
  } finally {
    savingAttestation = false;
    pollStatus();
  }
}
let credSpace = '';
let credAccess = 'off', credEpoch = 0;
let credRequest = null, credTimer = null, credRefreshQueued = false;
const credOpen = new Set();

function clearCredentials() {
  credData = null;
  credOpen.clear();
  document.getElementById('credCount').textContent = '—';
  document.getElementById('credList').replaceChildren();
  document.getElementById('credNotice').textContent = '';
  document.getElementById('credAlg').replaceChildren(new Option('All algorithms', ''));
}

function applyCredentialList(data) {
  credData = data;
  const select = document.getElementById('credAlg');
  const previous = select.value;
  select.replaceChildren(new Option('All algorithms', ''));
  const algorithms = new Map(data.credentials.map(c => [String(c.alg), c.alg_name]));
  for (const [id, name] of algorithms) select.add(new Option(name, id));
  if (algorithms.has(previous)) select.value = previous;
  document.getElementById('credNotice').textContent = data.access === 'read-only' ? 'Read-only access' : '';
  renderCredentials();
}

async function pollCredentials(force = false) {
  if (credAccess === 'off' || (document.hidden && !force)) return;
  if (credRequest) {
    credRefreshQueued ||= force;
    return;
  }
  clearTimeout(credTimer);
  const epoch = credEpoch;
  const request = new AbortController();
  credRequest = request;
  const timeout = setTimeout(() => request.abort(), 15000);
  try {
    const suffix = !force && credData ? '?revision=' + credData.revision : '';
    const r = await fetch('/api/credentials' + suffix, {cache: 'no-store', signal: request.signal});
    if (r.status === 204) return;
    const data = await r.json();
    if (epoch !== credEpoch) return;
    if (!r.ok || !Array.isArray(data.credentials)) throw new Error(data.error || 'Credential inventory unavailable');
    applyCredentialList(data);
  } catch (err) {
    if (epoch !== credEpoch) return;
    clearCredentials();
    document.getElementById('credNotice').textContent = err.message;
  } finally {
    clearTimeout(timeout);
    credRequest = null;
    const refresh = credRefreshQueued;
    credRefreshQueued = false;
    if (credAccess !== 'off') {
      credTimer = setTimeout(() => pollCredentials(refresh), refresh ? 0 : 2000);
    }
  }
}

function credLabel(c) {
  const user = c.user_name || c.user_display_name || (c.user_handle ? `handle ${c.user_handle.slice(0, 16)}` : 'unknown user');
  return `${user} @ ${c.rp_id}`;
}

function credKv(pairs) {
  const kv = document.createElement('div');
  kv.className = 'kv';
  for (const [k, v] of pairs) {
    const kEl = document.createElement('div');
    kEl.className = 'k';
    kEl.textContent = k;
    const vEl = document.createElement('div');
    vEl.className = 'v';
    vEl.textContent = v;
    kv.appendChild(kEl);
    kv.appendChild(vEl);
  }
  return kv;
}

function renderCredentials() {
  if (!credData) return;
  const list = credData.credentials || [];
  const pill = document.getElementById('credCount');
  const revision = credData.revision;
  pill.textContent = [credData.enabled + ' active', credData.disabled + ' disabled',
    Math.max(0, credData.capacity - credData.enabled) + ' vacant slots'].join(' · ');
  pill.className = 'pill ' + (credData.total > 0 ? 'on' : 'off');
  const q = document.getElementById('credFilter').value.trim().toLowerCase();
  const alg = document.getElementById('credAlg').value;
  const policy = document.getElementById('credPolicy').value;
  const state = document.getElementById('credState').value;
  const shown = list.filter(c => (!alg || String(c.alg) === alg)
    && (!policy || String(c.cred_protect ?? 0) === policy)
    && (!state || c.enabled === (state === 'active'))
    && (!q || [c.rp_id, c.user_name, c.user_display_name, c.id, c.id_b64url, c.user_handle]
      .some(v => v && String(v).toLowerCase().includes(q))));

  const box = document.getElementById('credList');
  box.innerHTML = '';
  if (!shown.length) {
    const empty = document.createElement('div');
    empty.className = 'cred-empty';
    empty.textContent = list.length ? 'No credentials match the filter.' : 'No discoverable credentials stored.';
    box.appendChild(empty);
    return;
  }
  let group;
  for (const c of shown) {
    if (group !== c.rp_id) {
      group = c.rp_id;
      const title = document.createElement('h3');
      title.className = 'cred-group';
      title.textContent = group;
      box.appendChild(title);
    }
    const row = document.createElement('div');
    row.className = 'cred-row' + (c.enabled ? '' : ' disabled');

    const head = document.createElement('div');
    head.className = 'cred-head';
    const rp = document.createElement('span');
    rp.className = 'cred-rp';
    rp.textContent = c.user_display_name || c.user_name || 'Unnamed account';
    const tags = document.createElement('span');
    tags.style.whiteSpace = 'nowrap';
    const alg = document.createElement('span');
    alg.className = 'cred-alg';
    alg.textContent = c.alg !== null ? `${c.alg_name} (${c.alg})` : 'alg ?';
    const st = document.createElement('span');
    st.className = 'pill ' + (c.enabled ? 'on' : 'off');
    st.textContent = c.enabled ? 'ENABLED' : 'DISABLED';
    tags.appendChild(alg);
    tags.appendChild(st);
    head.appendChild(rp);
    head.appendChild(tags);
    row.appendChild(head);

    const user = document.createElement('div');
    user.className = 'cred-user';
    const names = [c.user_name !== rp.textContent && c.user_name, c.id.slice(0,16) + "…"].filter(Boolean);
    user.textContent = names.length ? [...new Set(names)].join(' · ') : '(no user name)';
    row.appendChild(user);

    const btns = document.createElement('div');
    btns.className = 'cred-btns';
    const bDetail = document.createElement('button');
    bDetail.className = 'btn-sec btn-sm' + (credOpen.has(c.id) ? ' active' : '');
    bDetail.textContent = credOpen.has(c.id) ? 'Hide Details' : 'Details';
    bDetail.onclick = () => {
      if (credOpen.has(c.id)) credOpen.delete(c.id); else credOpen.add(c.id);
      renderCredentials();
    };
    const bToggle = document.createElement('button');
    bToggle.className = 'btn-sec btn-sm';
    bToggle.textContent = c.enabled ? 'Disable' : 'Enable';
    bToggle.onclick = () => credAction(c, c.enabled ? 'disable' : 'enable', bToggle, revision);
    const bDel = document.createElement('button');
    bDel.className = 'btn-danger btn-sm';
    bDel.textContent = 'Delete';
    bDel.onclick = () => credAction(c, 'delete', bDel, revision);
    btns.appendChild(bDetail);
    if (credData.access === 'full') btns.append(bToggle, bDel);
    row.appendChild(btns);

    if (credOpen.has(c.id)) {
      const det = document.createElement('div');
      det.className = 'cred-detail';
      det.appendChild(credKv([
        ['Status', c.enabled ? 'Enabled' : 'Disabled (hidden from CTAP)'],
        ['RP ID', c.rp_id],
        ['User name', c.user_name ?? '—'],
        ['Display name', c.user_display_name ?? '—'],
        ['User handle', `${c.user_handle || '(empty)'} (hex)`],
        ['User handle b64u', c.user_handle_b64url || '(empty)'],
        ['Credential ID', `${c.id} (hex, ${c.id.length / 2} B)`],
        ['Credential ID b64u', c.id_b64url],
        ['Algorithm', c.alg !== null ? `${c.alg_name} (COSE ${c.alg})` : 'Unknown'],
        ['credProtect', c.cred_protect !== null ? `${c.cred_protect} — ${c.cred_protect_label}` : c.cred_protect_label],
        ['credBlob', c.cred_blob_len !== null ? `${c.cred_blob_len} B` : 'None'],
        ['largeBlobKey', c.large_blob_key ? 'Present' : 'None'],
        ['thirdPartyPayment', c.third_party_payment ? 'Yes' : 'No'],
        ['User icon', c.user_icon ?? '—'],
        ['Creation order', String(c.creation_order)],
        ['Store slot', String(c.slot)],
      ]));
      const copyRow = document.createElement('div');
      copyRow.className = 'cred-btns';
      for (const [label, value] of [['Copy ID (b64url)', c.id_b64url], ['Copy ID (hex)', c.id]]) {
        const b = document.createElement('button');
        b.className = 'btn-sec btn-sm';
        b.textContent = label;
        b.onclick = async () => {
          try { await navigator.clipboard.writeText(value); b.textContent = 'Copied'; }
          catch (_) { window.prompt('Copy credential ID', value); }
        };
        copyRow.appendChild(b);
      }
      det.appendChild(copyRow);
      row.appendChild(det);
    }
    box.appendChild(row);
  }
}

async function credAction(c, action, btn, revision) {
  if (action === 'delete' && !confirm(`Permanently delete the credential for ${credLabel(c)}?\n\nThe relying party will no longer be able to sign in with it. This cannot be undone.`)) return;
  if (action === 'disable' && !confirm(`Disable the credential for ${credLabel(c)}?\n\nIt will be hidden from all hosts until you enable it again.`)) return;
  const epoch = credEpoch;
  btn.disabled = true;
  const old = btn.textContent;
  btn.textContent = '...';
  try {
    const r = await fetch(`/api/credentials?id=${encodeURIComponent(c.id)}&action=${action}&revision=${revision}`, {method: 'POST'});
    let j = {};
    try { j = await r.json(); } catch (_) {}
    if (!r.ok) alert(j.error || `Request failed (HTTP ${r.status})`);
    if (r.ok && epoch === credEpoch && credAccess === 'full') {
      ++credEpoch;
      credRequest?.abort();
      if (action === 'delete') credOpen.delete(c.id);
      if (Array.isArray(j.list?.credentials)) applyCredentialList(j.list);
      else clearCredentials();
    }
  } catch (e) {
    alert(`Request failed: ${e}`);
  } finally {
    btn.disabled = false;
    btn.textContent = old;
  }
  await pollCredentials(true);
  pollStatus();
  pollLogs();
}

pollStatus();
pollLogs();
pollCredentials();
setInterval(pollStatus, 600);
setInterval(pollLogs, 400);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) pollCredentials(true);
});
</script>
</body>
</html>
"#;

#[test]
fn fixture_live_info_is_separate_from_metadata_exports() {
    use crate::env::PiEnv;
    use crate::hid::{MemoryHidTransport, SharedHid};
    use std::net::TcpStream;

    let control = Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new()));
    let hid = SharedHid::new(MemoryHidTransport::default());
    let env = PiEnv::new(None, hid, control.clone()).unwrap();
    control.publish_authenticator(&mut opensk::Ctap::new(env), None);
    let raw = control.mds3_metadata_json().unwrap();
    let export = control.conformance_metadata_json().unwrap();
    assert_ne!(raw, export);
    for fixture in [false, true] {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        control.shutdown.store(false, Ordering::Relaxed);
        let server = serve_listener(socket, control.clone(), fixture).unwrap();
        let get = |path: &str| {
            let mut stream = TcpStream::connect(addr).unwrap();
            write!(stream, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        };
        let live = get("/api/fixture/live-info");
        if fixture {
            assert!(live.ends_with(&raw));
        } else {
            assert!(live.starts_with("HTTP/1.1 404"));
        }
        assert!(get("/api/metadata").ends_with(if fixture { &raw } else { &export }));
        assert!(get("/api/metadata?download=1").ends_with(&export));
        let u2f = include_str!("../../metadata/metadata_u2f.json");
        assert!(get("/api/metadata/u2f").ends_with(u2f));
        let attachment = get("/api/metadata/u2f?download=1");
        assert!(attachment.contains("filename=\"metadata_u2f.json\""));
        assert!(attachment.ends_with(u2f));
        control.shutdown.store(true, Ordering::Relaxed);
        server.join().unwrap();
    }
    assert_eq!(control.mds3_metadata_json().unwrap(), raw);
}

#[cfg(test)]
mod build_info_tests {
    use super::*;

    #[test]
    fn equal_attestation_requests_keep_distinct_outcomes() {
        let state = ControlState::new(UpMode::Auto, 0, false, PathBuf::new());
        let first = state.request_packed_attestation(Default::default());
        assert_eq!(state.take_attestation().unwrap().0, first);
        let next = state.request_packed_attestation(Default::default());
        state.finish_attestation(first, false);
        assert_eq!(
            state.revision("attestation", Some(first)),
            Some((first, "failed"))
        );
        assert_eq!(state.revision("attestation", None), Some((next, "queued")));
        assert_eq!(state.take_attestation().unwrap().0, next);
        state.finish_attestation(next, true);
        assert_eq!(
            state.revision("attestation", None),
            Some((next, "committed"))
        );
    }

    #[test]
    fn cold_boot_follows_actual_disconnect() {
        use std::os::unix::fs::PermissionsExt;
        let file = std::env::temp_dir().join(format!("cycle-{}", rand::random::<u64>()));
        for (script, success, reboot) in [
            ("exit 1", false, false),
            ("echo FIDONT_UDC_DISCONNECTED; exit 1", false, true),
            ("exit 0", true, true),
        ] {
            fs::write(&file, format!("#!/bin/sh\n{script}\n")).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
            let state = ControlState::new(UpMode::Interactive, 0, false, file.clone());
            assert_eq!(state.trigger_usb_power_cycle().is_ok(), success);
            assert_eq!(state.cold_boot_requested.swap(false, Ordering::SeqCst), reboot);
            for args in [&["set-profile", "hid"][..], &["gadget"], &["unbind-udc"]] {
                assert_eq!(state.run_gadget_args(args).is_ok(), success);
                assert_eq!(state.cold_boot_requested.swap(false, Ordering::SeqCst),
                           script.contains("FIDONT_UDC_DISCONNECTED"));
            }
        }
        fs::remove_file(file).unwrap();
    }

    #[test]
    fn successful_probes_deliver_output_and_eof() {
        for expected in ["", "virtualhere\nusbip\n"] {
            let mut command = Command::new("printf");
            command.arg("%s").arg(expected);
            assert_eq!(ControlState::sample_command(command, Duration::from_secs(2)).unwrap(), expected);
        }
    }

    #[test]
    fn daemon_probe_is_bounded_and_status_uses_cache() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("fidont-probe-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("probe");
        fs::write(&path, "#!/bin/sh\nsleep 10\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let state = ControlState::new(UpMode::Interactive, 0, false, path);
        let start = Instant::now();
        assert_eq!(state.probe_daemons(Duration::from_millis(100)).unwrap_err().kind(),
                   std::io::ErrorKind::TimedOut);
        *state.primary_ip.lock().unwrap() = "192.0.2.17".into();
        assert!(state.status_json().contains("192.0.2.17"));
        *state.daemon_status.lock().unwrap() = Some("virtualhere".into());
        assert!(state.status_json().contains(r#""vh_running":true"#));
        assert!(start.elapsed() < Duration::from_secs(3));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_build_info_json_and_status_embed_compiled_identity() {
        assert_eq!(BUILD_VERSION, env!("CARGO_PKG_VERSION"));
        assert_eq!(BUILD_VERSION, "0.2.24");
        assert!(!BUILD_FIDONT_COMMIT.is_empty() && BUILD_FIDONT_COMMIT != "unknown");
        assert!(
            BUILD_OPENSK_COMMIT.len() == 40
                && BUILD_OPENSK_COMMIT.chars().all(|c| c.is_ascii_hexdigit()),
            "unexpected opensk_commit: {BUILD_OPENSK_COMMIT}"
        );
        assert!(!BUILD_RUST_TOOLCHAIN.is_empty() && BUILD_RUST_TOOLCHAIN != "unknown");
        assert!(!BUILD_TARGET.is_empty() && BUILD_TARGET != "unknown");

        let info = build_info_json();
        let expected_info = format!(
            "{{\"version\":\"{}\",\"build\":{}}}",
            BUILD_VERSION,
            build_info_object_json()
        );
        assert_eq!(info, expected_info);
        assert!(BUILD_IDENTITY_MARKER.starts_with("FIDONT_BUILD_IDENTITY="));
        assert!(BUILD_IDENTITY_MARKER.ends_with('\0'));

        let state = ControlState::new(
            UpMode::Interactive,
            50,
            false,
            PathBuf::from("/usr/local/bin/fidont-usb-gadget.sh"),
        );
        let status = state.status_json();
        assert!(
            status.contains(&format!("\"version\":\"{BUILD_VERSION}\",\"build\":{}", build_info_object_json())),
            "status_json missing compiled build info: {status}"
        );
    }
}

#[cfg(test)]
mod presence_tests {
    use super::*;

    #[test]
    fn qualified_touch_requires_the_exact_active_request() {
        let mut c = ControlState::new(UpMode::Interactive, 0, false, "/bin/false".into());
        c.qualification = Some("test".into());
        c.begin_up_wait(PresenceOwner::Hid);
        c.bind_qualification(Some((PresenceOwner::Hid, [1; 32])));
        let digest = "01".repeat(32);
        assert!(!c.qualify_touch("old", "HID", &digest));
        assert!(!c.qualify_touch("test", "CCID", &digest));
        assert!(!c.qualify_touch("test", "HID", "wrong"));
        assert!(c.qualify_touch("test", "HID", &digest));
        assert!(!c.qualify_touch("test", "HID", &digest));
    }

    #[test]
    fn decisions_belong_to_one_wait_and_cancellation_survives_queueing() {
        let control = ControlState::new(UpMode::Interactive, 0, false, "/bin/false".into());
        control.approve_up("idle");
        control.begin_up_wait(PresenceOwner::Hid);
        assert_eq!(control.take_up_decision(PresenceOwner::Hid), None);
        let first = control.register_ccid();
        control.approve_up("HID");
        control.cancel_ccid("USB reset");
        assert_eq!(
            control.take_up_decision(PresenceOwner::Hid),
            Some(UpDecision::Approve)
        );
        control.decline_up("late HID decision");
        control.end_up_wait(PresenceOwner::Hid);

        let next = control.register_ccid();
        control.finish_ccid(first);
        control.begin_up_wait(PresenceOwner::Ccid(next));
        assert_eq!(
            control.take_up_decision(PresenceOwner::Ccid(first)),
            Some(UpDecision::Cancel)
        );
        assert_eq!(control.take_up_decision(PresenceOwner::Ccid(next)), None);
        control.cancel_ccid("USB disconnect");
        control.approve_up("late GPIO touch");
        assert_eq!(
            control.take_up_decision(PresenceOwner::Ccid(next)),
            Some(UpDecision::Cancel)
        );
        control.end_up_wait(PresenceOwner::Ccid(next));
        assert!(!control.waiting_for_up.load(Ordering::Relaxed));
    }
}

fn profile_transaction(
    path: &std::path::Path,
    previous: &str,
    profile: &str,
    activate: impl FnMut(&str) -> Result<(), String>,
) -> Result<(), String> {
    usb_transaction(path, "FIDONT_USB_PROFILE", previous, profile, activate)
}

fn usb_transaction(
    path: &std::path::Path,
    key: &str,
    previous: &str,
    profile: &str,
    mut activate: impl FnMut(&str) -> Result<(), String>,
) -> Result<(), String> {
    if ![previous, profile].iter().all(|v| match key {
        "FIDONT_USB_PROFILE" => matches!(*v, "hid" | "ccid" | "composite"),
        "FIDONT_USB_MODE" => matches!(*v, "virtualhere" | "usbip" | "gadget" | "stop"),
        _ => false,
    }) {
        return Err("Invalid USB profile".into());
    }
    let original = fs::read_to_string(path).map_err(|e| format!("Read USB settings: {e}"))?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o777
    };
    #[cfg(not(unix))]
    let mode = 0o600;
    let mut next = String::new();
    for line in original.split_inclusive('\n') {
        let assignment = line
            .trim_start()
            .strip_prefix("export ")
            .unwrap_or(line.trim_start());
        if !assignment.starts_with(&format!("{key}=")) {
            next.push_str(line);
        }
    }
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    next.push_str(&format!("{key}={profile}\n"));
    let change = activate(profile).and_then(|_| {
        // Stop is transient. Keep the configured startup transport.
        if profile == "stop" {
            return Ok(());
        }
        if fs::read_to_string(path).map_err(|e| e.to_string())? != original {
            return Err("USB settings changed concurrently".into());
        }
        crate::publish_file(path, false, mode, |file| {
            file.write_all(next.as_bytes()).map_err(|e| e.to_string())
        })
    });
    if let Err(err) = change {
        return match activate(previous) {
            Ok(()) => Err(format!("{err}. Restored {previous}")),
            Err(rollback) => Err(format!("{err}. Failed to restore {previous}: {rollback}")),
        };
    }
    Ok(())
}

#[test]
fn usb_profile_transaction_preserves_settings_on_failure() {
    let path = std::env::temp_dir().join(format!("fidont-profile-{}", rand::random::<u64>()));
    let original = "OTHER=keep\nFIDONT_USB_PROFILE=hid\n";
    fs::write(&path, original).unwrap();
    let mut calls = Vec::new();
    assert!(
        profile_transaction(&path, "hid", "ccid", |p| {
            calls.push(p.to_owned());
            if p == "ccid" {
                Err("offline".into())
            } else {
                Ok(())
            }
        })
        .is_err()
    );
    assert_eq!(calls, ["ccid", "hid"]);
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    assert!(
        profile_transaction(&path, "hid", "ccid", |p| {
            if p == "ccid" {
                fs::write(&path, "edited").unwrap();
            }
            Ok(())
        })
        .is_err()
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), "edited");
    fs::write(&path, original).unwrap();
    profile_transaction(&path, "hid", "composite", |_| Ok(())).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "OTHER=keep\nFIDONT_USB_PROFILE=composite\n"
    );
    fs::remove_file(path).unwrap();
}

#[test]
fn transport_rollback_and_stop_preserve_boot_mode() {
    let path = std::env::temp_dir().join(format!("fidont-mode-{}", rand::random::<u64>()));
    let original = "FIDONT_USB_MODE=gadget\nFIDONT_USB_PROFILE=hid\n";
    fs::write(&path, original).unwrap();
    let mut calls = Vec::new();
    let key = "FIDONT_USB_MODE";
    assert!(
        usb_transaction(&path, key, "gadget", "virtualhere", |v| {
            calls.push(v.to_string());
            if v == "virtualhere" {
                Err("not ready".into())
            } else {
                Ok(())
            }
        })
        .is_err()
    );
    assert_eq!(calls, ["virtualhere", "gadget"]);
    usb_transaction(&path, key, "gadget", "stop", |_| Ok(())).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    usb_transaction(&path, key, "stop", "usbip", |_| Ok(())).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "FIDONT_USB_PROFILE=hid\nFIDONT_USB_MODE=usbip\n"
    );
    fs::remove_file(path).unwrap();
}

#[test]
fn failed_unbind_releases_ccid_guard() {
    let control = ControlState::new(UpMode::Interactive, 0, false, PathBuf::new());
    control.ccid_fds_open.store(true, Ordering::SeqCst);
    assert!(control.pause_ccid_for_gadget_reconfig().is_err());
    assert!(!control.ccid_release_requested.load(Ordering::SeqCst));
    control.ccid_fds_open.store(false, Ordering::SeqCst);
    let guard = control.pause_ccid_for_gadget_reconfig().unwrap();
    assert!(control.ccid_release_requested.load(Ordering::SeqCst));
    drop(guard);
    assert!(!control.ccid_release_requested.load(Ordering::SeqCst));
}
