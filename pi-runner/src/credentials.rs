//! Based on Tim Cappalli’s fidont-vm PR #1 (92405c1a2f33ba90f4b6eab3959a2d3ffb461df5).
//! Dashboard management of discoverable credentials stored in the OpenSK image:
//! list, inspect, delete, disable and re-enable.
//!
//! Active credentials live in `keys::CREDENTIALS`. A disabled credential is moved
//! unchanged into [`DISABLED_CREDENTIALS`], outside every range OpenSK reads, so
//! GetAssertion, CredentialManagement, excludeList matching and the resident key
//! count all ignore it. The range is above `NUM_PERSISTENT_KEYS`, so a CTAP
//! reset removes disabled credentials together with active ones.
//!
//! Non-discoverable credentials are not stored on the authenticator and cannot
//! be listed.

use crate::control::json_escape;
use opensk::api::persist::{Persist, keys};
use opensk::ctap::data_formats::{PublicKeyCredentialSource, extract_array, extract_integer};
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use std::ops::Range;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Access {
    #[default]
    Off,
    ReadOnly,
    Full,
}

impl Access {
    pub fn configured() -> Self {
        match std::env::var("FIDONT_CREDENTIAL_MANAGEMENT").as_deref() {
            Ok("full") => Self::Full,
            Ok("read-only") => Self::ReadOnly,
            _ => Self::Off,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::ReadOnly => "read-only",
            Self::Full => "full",
        }
    }
}

/// Resettable Pi high-water mark, committed alongside each new registration.
pub(crate) const ORDER_KEY: usize = 599;
const _: () = assert!(ORDER_KEY > keys::RESET_COMPLETION && ORDER_KEY < DISABLED_CREDENTIALS.start);

/// Store keys that hold disabled credentials. Unused by OpenSK and the Pi layout.
pub const DISABLED_CREDENTIALS: Range<usize> = 600..900;

const _: () = assert!(
    DISABLED_CREDENTIALS.start >= keys::NUM_PERSISTENT_KEYS
        && DISABLED_CREDENTIALS.start > keys::RESET_COMPLETION
        && DISABLED_CREDENTIALS.end <= keys::_RESERVED_CREDENTIALS.start
        && DISABLED_CREDENTIALS.end - DISABLED_CREDENTIALS.start
            >= keys::CREDENTIALS.end - keys::CREDENTIALS.start
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialAction {
    Delete,
    Disable,
    Enable,
}

impl CredentialAction {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "delete" | "remove" => Some(Self::Delete),
            "disable" => Some(Self::Disable),
            "enable" => Some(Self::Enable),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delete => "delete",
            Self::Disable => "disable",
            Self::Enable => "enable",
        }
    }
}

/// Everything the dashboard shows about one stored credential. Private key
/// material is never copied out of the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedCredential {
    pub slot: usize,
    pub enabled: bool,
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub user_handle: Vec<u8>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub user_icon: Option<String>,
    pub creation_order: u64,
    pub cred_protect: Option<u8>,
    pub algorithm: Option<i64>,
    pub cred_blob_len: Option<usize>,
    pub large_blob_key: bool,
    pub third_party_payment: bool,
}

impl ManagedCredential {
    fn from_source(slot: usize, source: &PublicKeyCredentialSource) -> Self {
        Self {
            slot,
            enabled: keys::CREDENTIALS.contains(&slot),
            credential_id: source.credential_id.clone(),
            rp_id: source.rp_id.clone(),
            user_handle: source.user_handle.clone(),
            user_name: source.user_name.clone(),
            user_display_name: source.user_display_name.clone(),
            user_icon: source.user_icon.clone(),
            creation_order: source.creation_order,
            cred_protect: source.cred_protect_policy.map(|p| p as u8),
            algorithm: stored_algorithm(source),
            cred_blob_len: source.cred_blob.as_ref().map(Vec::len),
            large_blob_key: source.large_blob_key.is_some(),
            third_party_payment: source.third_party_payment,
        }
    }

    pub fn to_json(&self) -> String {
        let opt_str = |v: &Option<String>| match v {
            Some(s) => format!("\"{}\"", json_escape(s)),
            None => "null".into(),
        };
        let opt_num = |v: Option<String>| v.unwrap_or_else(|| "null".into());
        let (alg_name, ..) = self
            .algorithm
            .map(crate::metadata::cred_alg_meta)
            .unwrap_or(("Unknown", "", "", ""));
        format!(
            concat!(
                "{{\"id\":\"{}\",\"id_b64url\":\"{}\",\"enabled\":{},\"slot\":{},",
                "\"rp_id\":\"{}\",\"user_handle\":\"{}\",\"user_handle_b64url\":\"{}\",",
                "\"user_name\":{},\"user_display_name\":{},\"user_icon\":{},",
                "\"creation_order\":{},\"cred_protect\":{},\"cred_protect_label\":\"{}\",",
                "\"alg\":{},\"alg_name\":\"{}\",\"cred_blob_len\":{},",
                "\"large_blob_key\":{},\"third_party_payment\":{}}}"
            ),
            hex(&self.credential_id),
            base64url(&self.credential_id),
            self.enabled,
            self.slot,
            json_escape(&self.rp_id),
            hex(&self.user_handle),
            base64url(&self.user_handle),
            opt_str(&self.user_name),
            opt_str(&self.user_display_name),
            opt_str(&self.user_icon),
            self.creation_order,
            opt_num(self.cred_protect.map(|p| p.to_string())),
            cred_protect_label(self.cred_protect),
            opt_num(self.algorithm.map(|a| a.to_string())),
            json_escape(alg_name),
            opt_num(self.cred_blob_len.map(|n| n.to_string())),
            self.large_blob_key,
            self.third_party_payment,
        )
    }
}

/// The private key is stored as `[alg, bytes]`. Read the algorithm without
/// importing the key.
fn stored_algorithm(source: &PublicKeyCredentialSource) -> Option<i64> {
    let mut array = extract_array(source.wrapped_private_key.clone()).ok()?;
    if array.len() != 2 {
        return None;
    }
    array.truncate(1);
    extract_integer(array.pop()?).ok()
}

fn cred_protect_label(policy: Option<u8>) -> &'static str {
    match policy {
        None => "Not set (authenticator default)",
        Some(1) => "userVerificationOptional",
        Some(2) => "userVerificationOptionalWithCredentialIDList",
        Some(3) => "userVerificationRequired",
        Some(_) => "Unknown",
    }
}

pub(crate) fn decode(bytes: &[u8]) -> Option<PublicKeyCredentialSource> {
    let value = opensk::ctap::cbor_read(bytes).ok()?;
    PublicKeyCredentialSource::try_from(value).ok()
}

pub(crate) fn managed_slot(key: usize) -> bool {
    keys::CREDENTIALS.contains(&key) || DISABLED_CREDENTIALS.contains(&key)
}

/// Lists active and disabled credentials, grouped by RP, oldest first.
/// Reject incomplete views. A missing record must never look like an empty slot.
pub fn list(store: &impl Persist) -> CtapResult<Vec<ManagedCredential>> {
    let mut out = Vec::new();
    for key in store.iter()? {
        let key = key?;
        if !managed_slot(key) {
            continue;
        }
        let source = store
            .find(key)?
            .as_deref()
            .and_then(decode)
            .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        out.push(ManagedCredential::from_source(key, &source));
    }
    // Both details and mutations address an entry by ID alone.
    let mut ids = std::collections::BTreeSet::new();
    for entry in &out {
        if entry.credential_id.is_empty() || !ids.insert(entry.credential_id.as_slice()) {
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
        }
    }
    out.sort_by(|a, b| {
        (a.rp_id.as_str(), a.creation_order, a.slot).cmp(&(
            b.rp_id.as_str(),
            b.creation_order,
            b.slot,
        ))
    });
    Ok(out)
}

/// Why a management action was refused. Storage failures are reported separately.
#[derive(Debug, PartialEq, Eq)]
pub enum CredentialError {
    NotFound,
    Stale,
    Duplicate,
    ActiveAccountExists,
    StoreFull,
    DisabledStoreFull,
    Storage(Ctap2StatusCode),
}

impl CredentialError {
    pub fn http_status(&self) -> &'static str {
        match self {
            Self::NotFound => "404 Not Found",
            Self::Storage(_) | Self::Duplicate => "500 Internal Server Error",
            _ => "409 Conflict",
        }
    }
}

impl std::fmt::Display for CredentialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "Credential not found"),
            Self::Stale => write!(
                f,
                "Credentials changed. Refresh the list and review your selection."
            ),
            Self::Duplicate => write!(f, "Credential ID is stored more than once"),
            Self::ActiveAccountExists => write!(
                f,
                "An enabled credential for the same RP and user handle exists. Delete it first."
            ),
            Self::StoreFull => write!(f, "Resident credential storage is full"),
            Self::DisabledStoreFull => write!(f, "No space left for disabled credentials"),
            Self::Storage(code) => write!(f, "Store update failed: {code:?}"),
        }
    }
}

impl From<Ctap2StatusCode> for CredentialError {
    fn from(code: Ctap2StatusCode) -> Self {
        Self::Storage(code)
    }
}

/// Store changes for one action, computed from a consistent read and applied
/// as one image transaction.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CredentialPlan {
    pub insert: Option<(usize, Vec<u8>)>,
    pub remove: Option<usize>,
    /// The set of credentials visible to CTAP changes, so rotate encCredStoreState.
    pub rotate_store_state: bool,
}

impl CredentialPlan {
    pub fn is_noop(&self) -> bool {
        self.insert.is_none() && self.remove.is_none()
    }

    pub fn apply(&self, store: &mut impl Persist) -> CtapResult<()> {
        // The caller owns a disposable staged image. Free the old slot first
        // so moving a record does not require space for two full copies.
        if let Some(key) = self.remove {
            store.remove(key)?;
        }
        if let Some((key, value)) = &self.insert {
            store.insert(*key, value)?;
        }
        if self.rotate_store_state && store.find(keys::ENC_CRED_STORE_STATE)?.is_some() {
            store.insert(keys::ENC_CRED_STORE_STATE, &rand::random::<[u8; 16]>())?;
        }
        Ok(())
    }
}

fn locate(
    store: &impl Persist,
    id: &[u8],
) -> Result<(usize, Vec<u8>, PublicKeyCredentialSource), CredentialError> {
    let mut found = None;
    for key in store.iter()? {
        let key = key?;
        if !managed_slot(key) {
            continue;
        }
        let bytes = store
            .find(key)?
            .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        let source = decode(&bytes).ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        if source.credential_id == id {
            if found.is_some() {
                return Err(CredentialError::Duplicate);
            }
            found = Some((key, bytes, source));
        }
    }
    found.ok_or(CredentialError::NotFound)
}

fn free_key(store: &impl Persist, range: Range<usize>) -> CtapResult<Option<usize>> {
    for key in range {
        if store.find(key)?.is_none() {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

/// Computes the store changes for `action` on the credential with ID `id`.
/// Disabling a disabled credential or enabling an enabled one is a no-op.
pub fn plan(
    store: &impl Persist,
    id: &[u8],
    action: CredentialAction,
    max_resident_keys: usize,
) -> Result<CredentialPlan, CredentialError> {
    let (key, bytes, source) = locate(store, id)?;
    let active = keys::CREDENTIALS.contains(&key);
    match action {
        CredentialAction::Delete => Ok(CredentialPlan {
            insert: None,
            remove: Some(key),
            rotate_store_state: active,
        }),
        CredentialAction::Disable if !active => Ok(CredentialPlan::default()),
        CredentialAction::Enable if active => Ok(CredentialPlan::default()),
        CredentialAction::Disable => {
            let target =
                free_key(store, DISABLED_CREDENTIALS)?.ok_or(CredentialError::DisabledStoreFull)?;
            Ok(CredentialPlan {
                insert: Some((target, bytes)),
                remove: Some(key),
                rotate_store_state: true,
            })
        }
        CredentialAction::Enable => {
            // OpenSK keeps one credential per (RP, user handle). Re-enabling next
            // to a newer registration would make it pick either one.
            let mut active_count = 0;
            for entry in store.iter_credentials()? {
                let other =
                    decode(&entry?.1).ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
                active_count += 1;
                if other.rp_id == source.rp_id && other.user_handle == source.user_handle {
                    return Err(CredentialError::ActiveAccountExists);
                }
            }
            if active_count >= max_resident_keys {
                return Err(CredentialError::StoreFull);
            }
            let target = free_key(store, keys::CREDENTIALS)?.ok_or(CredentialError::StoreFull)?;
            Ok(CredentialPlan {
                insert: Some((target, bytes)),
                remove: Some(key),
                rotate_store_state: true,
            })
        }
    }
}

pub fn list_json(
    credentials: &[ManagedCredential],
    revision: u128,
    capacity: usize,
    access: Access,
) -> String {
    let items: Vec<String> = credentials.iter().map(ManagedCredential::to_json).collect();
    let enabled = credentials.iter().filter(|c| c.enabled).count();
    format!(
        "{{\"total\":{},\"enabled\":{},\"disabled\":{},\"revision\":\"{revision:032x}\",\"capacity\":{capacity},\"access\":\"{}\",\"credentials\":[{}]}}",
        credentials.len(),
        enabled,
        credentials.len() - enabled,
        access.label(),
        items.join(",")
    )
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use opensk::ctap::data_formats::PublicKeyCredentialType;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MemStore(BTreeMap<usize, Vec<u8>>);

    impl Persist for MemStore {
        fn find(&self, key: usize) -> CtapResult<Option<Vec<u8>>> {
            Ok(self.0.get(&key).cloned())
        }
        fn insert(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
            self.0.insert(key, value.to_vec());
            Ok(())
        }
        fn remove(&mut self, key: usize) -> CtapResult<()> {
            self.0.remove(&key);
            Ok(())
        }
        fn iter(&self) -> CtapResult<opensk::api::persist::PersistIter<'_>> {
            Ok(Box::new(self.0.keys().copied().map(Ok)))
        }
    }

    fn credential(id: u8, rp: &str, user: u8, order: u64) -> Vec<u8> {
        let source = PublicKeyCredentialSource {
            key_type: PublicKeyCredentialType::PublicKey,
            credential_id: vec![id; 16],
            wrapped_private_key: sk_cbor::cbor_array![
                sk_cbor::cbor_int!(-7),
                sk_cbor::cbor_bytes!(vec![0x11; 32])
            ],
            rp_id: rp.into(),
            user_handle: vec![user],
            user_display_name: Some("Display \"quoted\"".into()),
            cred_protect_policy: None,
            creation_order: order,
            user_name: Some(format!("user{user}")),
            user_icon: None,
            cred_blob: Some(vec![1, 2, 3]),
            large_blob_key: None,
            third_party_payment: false,
        };
        let mut out = Vec::new();
        opensk::ctap::cbor_write(source.into(), &mut out).unwrap();
        out
    }

    fn store_with(creds: &[(usize, Vec<u8>)]) -> MemStore {
        let mut store = MemStore::default();
        for (k, v) in creds {
            store.insert(*k, v).unwrap();
        }
        store.insert(keys::ENC_CRED_STORE_STATE, &[0; 16]).unwrap();
        store
    }

    fn run(
        store: &mut MemStore,
        id: u8,
        action: CredentialAction,
        max: usize,
    ) -> Result<(), CredentialError> {
        let plan = plan(store, &[id; 16], action, max)?;
        plan.apply(store)?;
        Ok(())
    }

    #[test]
    fn unreadable_slot_is_not_an_empty_inventory() {
        let store = store_with(&[(600, vec![0xff])]);
        assert!(list(&store).is_err());
    }

    #[test]
    fn duplicate_ids_are_ambiguous_across_active_and_disabled_slots() {
        let store = store_with(&[
            (1700, credential(1, "a.test", 1, 1)),
            (600, credential(1, "b.test", 2, 2)),
        ]);
        assert!(list(&store).is_err());
        assert_eq!(
            plan(&store, &[1; 16], CredentialAction::Delete, 2),
            Err(CredentialError::Duplicate)
        );
    }

    #[test]
    fn lists_active_and_disabled_with_details() {
        let store = store_with(&[
            (1701, credential(2, "b.example", 1, 2)),
            (1700, credential(1, "a.example", 1, 1)),
            (600, credential(3, "a.example", 2, 3)),
        ]);
        let list = list(&store).unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(
            list.iter()
                .map(|c| (c.rp_id.as_str(), c.enabled))
                .collect::<Vec<_>>(),
            [
                ("a.example", true),
                ("a.example", false),
                ("b.example", true)
            ]
        );
        assert_eq!(list[0].algorithm, Some(-7));
        assert_eq!(list[0].cred_blob_len, Some(3));
        let json = list_json(&list, 1, 150, Access::Full);
        assert!(json.starts_with("{\"total\":3,\"enabled\":2,\"disabled\":1,"));
        assert!(json.contains("\"alg_name\":\"ES256\""));
        assert!(json.contains("Display \\\"quoted\\\""));
        assert!(
            !json.contains("1111111111"),
            "private key bytes must not leak"
        );
    }

    #[test]
    fn disable_hides_from_ctap_and_enable_restores() {
        let mut store = store_with(&[(1700, credential(1, "a.example", 1, 1))]);
        run(&mut store, 1, CredentialAction::Disable, 150).unwrap();
        assert_eq!(store.iter_credentials().unwrap().count(), 0);
        assert!(store.find(600).unwrap().is_some());
        assert_ne!(
            store.find(keys::ENC_CRED_STORE_STATE).unwrap().unwrap(),
            [0; 16]
        );
        // Idempotent.
        assert!(
            plan(&store, &[1; 16], CredentialAction::Disable, 150)
                .unwrap()
                .is_noop()
        );

        run(&mut store, 1, CredentialAction::Enable, 150).unwrap();
        let active: Vec<_> = store
            .iter_credentials()
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].1, credential(1, "a.example", 1, 1));
        assert!(store.find(600).unwrap().is_none());
        assert!(
            plan(&store, &[1; 16], CredentialAction::Enable, 150)
                .unwrap()
                .is_noop()
        );
    }

    #[test]
    fn enable_refuses_conflicts_and_full_store() {
        let mut store = store_with(&[
            (600, credential(1, "a.example", 1, 1)),
            (1700, credential(2, "a.example", 1, 2)),
            (1701, credential(3, "b.example", 1, 3)),
        ]);
        assert_eq!(
            run(&mut store, 1, CredentialAction::Enable, 150),
            Err(CredentialError::ActiveAccountExists)
        );
        run(&mut store, 2, CredentialAction::Delete, 150).unwrap();
        assert_eq!(
            run(&mut store, 1, CredentialAction::Enable, 1),
            Err(CredentialError::StoreFull)
        );
        run(&mut store, 1, CredentialAction::Enable, 2).unwrap();
        assert_eq!(store.iter_credentials().unwrap().count(), 2);
    }

    #[test]
    fn delete_removes_active_or_disabled() {
        let mut store = store_with(&[
            (1700, credential(1, "a.example", 1, 1)),
            (601, credential(2, "a.example", 2, 2)),
        ]);
        run(&mut store, 2, CredentialAction::Delete, 150).unwrap();
        assert_eq!(
            store.find(keys::ENC_CRED_STORE_STATE).unwrap().unwrap(),
            [0; 16]
        );
        run(&mut store, 1, CredentialAction::Delete, 150).unwrap();
        assert!(list(&store).unwrap().is_empty());
        assert_eq!(
            run(&mut store, 1, CredentialAction::Delete, 150),
            Err(CredentialError::NotFound)
        );
    }

    #[test]
    fn reset_removes_disabled_credentials() {
        let mut store = store_with(&[(1700, credential(1, "a.example", 1, 1))]);
        run(&mut store, 1, CredentialAction::Disable, 150).unwrap();
        store.reset().unwrap();
        assert!(list(&store).unwrap().is_empty());
    }

    #[test]
    fn encodings() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
        assert_eq!(parse_hex("00aBff"), Some(vec![0, 0xab, 0xff]));
        assert_eq!(parse_hex("abc"), None);
        assert_eq!(parse_hex("zz"), None);
        assert_eq!(parse_hex("+1"), None);
        assert_eq!(parse_hex(" 01 "), None);
        assert_eq!(parse_hex(""), None);
    }
}
