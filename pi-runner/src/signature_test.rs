//! Volatile negative testing of relying-party signature decoders and verifiers.
use crate::attestation::NegativeX509Kind;
use der::{Decode, Reader, SliceReader, asn1::UintRef};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_TRACKED_RPS: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FaultKind {
    #[default]
    Raw,
    Invalid,
    InvalidPq,
    InvalidClassical,
    Malformed,
    UpFalse,
    UvFalse,
    RegUvFalse,
    AssertUvFalse,
    RegAt0WithCredData,
    RegEd1MissingExt,
    AssertEd1MissingExt,
    RegTrailingAuthData,
    AssertTrailingAuthData,
    AssertOversizedEd1,
    RegBadRpIdHash,
    AssertBadRpIdHash,
    CounterRollback,
    CounterEqual,
    CounterZero,
    RegCounterHigh,
    RegCounterZero,
    CompressedEcKey,
    AssertBe0Bs1,
    AssertBe1Bs0,
    AssertBe1Bs1,
    AssertBe0Bs0,
    RegBe1Bs0,
    RegBe1Bs1,
    RegBe0Bs1,
    X509(NegativeX509Kind),
}

#[derive(Default)]
enum Mode {
    #[default]
    Der,
    Once(FaultKind, Option<[u8; 32]>, Instant),
    All(FaultKind),
}

#[derive(Default)]
struct SigTestState {
    mode: Mode,
    last_sign_count: Vec<([u8; 32], u32)>,
}

#[derive(Default)]
pub struct SignatureTest(Mutex<SigTestState>);

fn valid_rp_id(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn parse_fault(s: &str) -> Option<FaultKind> {
    use NegativeX509Kind::*;
    match s {
        "raw" => Some(FaultKind::Raw),
        "invalid" => Some(FaultKind::Invalid),
        "invalid_pq" => Some(FaultKind::InvalidPq),
        "invalid_classical" => Some(FaultKind::InvalidClassical),
        "malformed" => Some(FaultKind::Malformed),
        "up_false" => Some(FaultKind::UpFalse),
        "uv_false" => Some(FaultKind::UvFalse),
        "reg_uv_false" => Some(FaultKind::RegUvFalse),
        "assert_uv_false" => Some(FaultKind::AssertUvFalse),
        "reg_at0_with_cred_data" => Some(FaultKind::RegAt0WithCredData),
        "reg_ed1_missing_ext" => Some(FaultKind::RegEd1MissingExt),
        "assert_ed1_missing_ext" => Some(FaultKind::AssertEd1MissingExt),
        "reg_trailing_authdata" => Some(FaultKind::RegTrailingAuthData),
        "assert_trailing_authdata" => Some(FaultKind::AssertTrailingAuthData),
        "assert_oversized_ed1" => Some(FaultKind::AssertOversizedEd1),
        "reg_bad_rpid_hash" => Some(FaultKind::RegBadRpIdHash),
        "assert_bad_rpid_hash" => Some(FaultKind::AssertBadRpIdHash),
        "counter_rollback" => Some(FaultKind::CounterRollback),
        "counter_equal" => Some(FaultKind::CounterEqual),
        "counter_zero" => Some(FaultKind::CounterZero),
        "reg_counter_high" => Some(FaultKind::RegCounterHigh),
        "reg_counter_zero" => Some(FaultKind::RegCounterZero),
        "compressed_ec_key" => Some(FaultKind::CompressedEcKey),
        "assert_be0_bs1" | "be0_bs1" => Some(FaultKind::AssertBe0Bs1),
        "assert_be1_bs0" | "be1_bs0" => Some(FaultKind::AssertBe1Bs0),
        "assert_be1_bs1" | "be1_bs1" => Some(FaultKind::AssertBe1Bs1),
        "assert_be0_bs0" | "be0_bs0" => Some(FaultKind::AssertBe0Bs0),
        "reg_be1_bs0" => Some(FaultKind::RegBe1Bs0),
        "reg_be1_bs1" => Some(FaultKind::RegBe1Bs1),
        "reg_be0_bs1" => Some(FaultKind::RegBe0Bs1),
        "x509_expired_leaf" => Some(FaultKind::X509(ExpiredLeaf)),
        "x509_future_leaf" => Some(FaultKind::X509(FutureLeaf)),
        "x509_expired_inter" => Some(FaultKind::X509(ExpiredInter)),
        "x509_misordered_chain" => Some(FaultKind::X509(MisorderedChain)),
        "x509_root_in_x5c" => Some(FaultKind::X509(RootInX5c)),
        "x509_untrusted_root" => Some(FaultKind::X509(UntrustedRoot)),
        "x509_leaf_ca_true" => Some(FaultKind::X509(LeafCaTrue)),
        "x509_leaf_missing_bc" => Some(FaultKind::X509(LeafMissingBc)),
        "x509_inter_ca_false" => Some(FaultKind::X509(InterCaFalse)),
        "x509_inter_no_keycertsign" => Some(FaultKind::X509(InterNoKeyCertSign)),
        "x509_pathlen_exceeded" => Some(FaultKind::X509(PathLenExceeded)),
        "x509_leaf_bad_ou" => Some(FaultKind::X509(LeafBadOu)),
        "x509_leaf_aaguid_mismatch" => Some(FaultKind::X509(LeafAaguidMismatch)),
        "x509_spoofed_issuer_dn" => Some(FaultKind::X509(SpoofedIssuerDn)),
        "x509_duplicated_cert" => Some(FaultKind::X509(DuplicatedCert)),
        "x509_ssrf_canary" => Some(FaultKind::X509(SsrfCanary)),
        "x509_sernum_direct" => Some(FaultKind::X509(SernumDirect)),
        "x509_sernum_enterprise_ou" => Some(FaultKind::X509(SernumEnterpriseOu)),
        "x509_sernum_critical" => Some(FaultKind::X509(SernumCritical)),
        "x509_sernum_empty" => Some(FaultKind::X509(SernumEmpty)),
        "x509_sernum_bad_type" => Some(FaultKind::X509(SernumBadType)),
        _ => None,
    }
}

fn status_name(fault: FaultKind, once: bool) -> &'static str {
    use NegativeX509Kind::*;
    match (fault, once) {
        (FaultKind::Raw, true) => "once",
        (FaultKind::Raw, false) => "all",
        (FaultKind::Invalid, true) => "invalid_once",
        (FaultKind::Invalid, false) => "invalid_all",
        (FaultKind::InvalidPq, true) => "invalid_pq_once",
        (FaultKind::InvalidPq, false) => "invalid_pq_all",
        (FaultKind::InvalidClassical, true) => "invalid_classical_once",
        (FaultKind::InvalidClassical, false) => "invalid_classical_all",
        (FaultKind::Malformed, true) => "malformed_once",
        (FaultKind::Malformed, false) => "malformed_all",
        (FaultKind::UpFalse, true) => "up_false_once",
        (FaultKind::UpFalse, false) => "up_false_all",
        (FaultKind::UvFalse, true) => "uv_false_once",
        (FaultKind::UvFalse, false) => "uv_false_all",
        (FaultKind::RegUvFalse, true) => "reg_uv_false_once",
        (FaultKind::RegUvFalse, false) => "reg_uv_false_all",
        (FaultKind::AssertUvFalse, true) => "assert_uv_false_once",
        (FaultKind::AssertUvFalse, false) => "assert_uv_false_all",
        (FaultKind::RegAt0WithCredData, true) => "reg_at0_with_cred_data_once",
        (FaultKind::RegAt0WithCredData, false) => "reg_at0_with_cred_data_all",
        (FaultKind::RegEd1MissingExt, true) => "reg_ed1_missing_ext_once",
        (FaultKind::RegEd1MissingExt, false) => "reg_ed1_missing_ext_all",
        (FaultKind::AssertEd1MissingExt, true) => "assert_ed1_missing_ext_once",
        (FaultKind::AssertEd1MissingExt, false) => "assert_ed1_missing_ext_all",
        (FaultKind::RegTrailingAuthData, true) => "reg_trailing_authdata_once",
        (FaultKind::RegTrailingAuthData, false) => "reg_trailing_authdata_all",
        (FaultKind::AssertTrailingAuthData, true) => "assert_trailing_authdata_once",
        (FaultKind::AssertTrailingAuthData, false) => "assert_trailing_authdata_all",
        (FaultKind::AssertOversizedEd1, true) => "assert_oversized_ed1_once",
        (FaultKind::AssertOversizedEd1, false) => "assert_oversized_ed1_all",
        (FaultKind::RegBadRpIdHash, true) => "reg_bad_rpid_hash_once",
        (FaultKind::RegBadRpIdHash, false) => "reg_bad_rpid_hash_all",
        (FaultKind::AssertBadRpIdHash, true) => "assert_bad_rpid_hash_once",
        (FaultKind::AssertBadRpIdHash, false) => "assert_bad_rpid_hash_all",
        (FaultKind::CounterRollback, true) => "counter_rollback_once",
        (FaultKind::CounterRollback, false) => "counter_rollback_all",
        (FaultKind::CounterEqual, true) => "counter_equal_once",
        (FaultKind::CounterEqual, false) => "counter_equal_all",
        (FaultKind::CounterZero, true) => "counter_zero_once",
        (FaultKind::CounterZero, false) => "counter_zero_all",
        (FaultKind::RegCounterHigh, true) => "reg_counter_high_once",
        (FaultKind::RegCounterHigh, false) => "reg_counter_high_all",
        (FaultKind::RegCounterZero, true) => "reg_counter_zero_once",
        (FaultKind::RegCounterZero, false) => "reg_counter_zero_all",
        (FaultKind::CompressedEcKey, true) => "compressed_ec_key_once",
        (FaultKind::CompressedEcKey, false) => "compressed_ec_key_all",
        (FaultKind::AssertBe0Bs1, true) => "assert_be0_bs1_once",
        (FaultKind::AssertBe0Bs1, false) => "assert_be0_bs1_all",
        (FaultKind::AssertBe1Bs0, true) => "assert_be1_bs0_once",
        (FaultKind::AssertBe1Bs0, false) => "assert_be1_bs0_all",
        (FaultKind::AssertBe1Bs1, true) => "assert_be1_bs1_once",
        (FaultKind::AssertBe1Bs1, false) => "assert_be1_bs1_all",
        (FaultKind::AssertBe0Bs0, true) => "assert_be0_bs0_once",
        (FaultKind::AssertBe0Bs0, false) => "assert_be0_bs0_all",
        (FaultKind::RegBe1Bs0, true) => "reg_be1_bs0_once",
        (FaultKind::RegBe1Bs0, false) => "reg_be1_bs0_all",
        (FaultKind::RegBe1Bs1, true) => "reg_be1_bs1_once",
        (FaultKind::RegBe1Bs1, false) => "reg_be1_bs1_all",
        (FaultKind::RegBe0Bs1, true) => "reg_be0_bs1_once",
        (FaultKind::RegBe0Bs1, false) => "reg_be0_bs1_all",
        (FaultKind::X509(ExpiredLeaf), true) => "x509_expired_leaf_once",
        (FaultKind::X509(ExpiredLeaf), false) => "x509_expired_leaf_all",
        (FaultKind::X509(FutureLeaf), true) => "x509_future_leaf_once",
        (FaultKind::X509(FutureLeaf), false) => "x509_future_leaf_all",
        (FaultKind::X509(ExpiredInter), true) => "x509_expired_inter_once",
        (FaultKind::X509(ExpiredInter), false) => "x509_expired_inter_all",
        (FaultKind::X509(MisorderedChain), true) => "x509_misordered_chain_once",
        (FaultKind::X509(MisorderedChain), false) => "x509_misordered_chain_all",
        (FaultKind::X509(RootInX5c), true) => "x509_root_in_x5c_once",
        (FaultKind::X509(RootInX5c), false) => "x509_root_in_x5c_all",
        (FaultKind::X509(UntrustedRoot), true) => "x509_untrusted_root_once",
        (FaultKind::X509(UntrustedRoot), false) => "x509_untrusted_root_all",
        (FaultKind::X509(LeafCaTrue), true) => "x509_leaf_ca_true_once",
        (FaultKind::X509(LeafCaTrue), false) => "x509_leaf_ca_true_all",
        (FaultKind::X509(LeafMissingBc), true) => "x509_leaf_missing_bc_once",
        (FaultKind::X509(LeafMissingBc), false) => "x509_leaf_missing_bc_all",
        (FaultKind::X509(InterCaFalse), true) => "x509_inter_ca_false_once",
        (FaultKind::X509(InterCaFalse), false) => "x509_inter_ca_false_all",
        (FaultKind::X509(InterNoKeyCertSign), true) => "x509_inter_no_keycertsign_once",
        (FaultKind::X509(InterNoKeyCertSign), false) => "x509_inter_no_keycertsign_all",
        (FaultKind::X509(PathLenExceeded), true) => "x509_pathlen_exceeded_once",
        (FaultKind::X509(PathLenExceeded), false) => "x509_pathlen_exceeded_all",
        (FaultKind::X509(LeafBadOu), true) => "x509_leaf_bad_ou_once",
        (FaultKind::X509(LeafBadOu), false) => "x509_leaf_bad_ou_all",
        (FaultKind::X509(LeafAaguidMismatch), true) => "x509_leaf_aaguid_mismatch_once",
        (FaultKind::X509(LeafAaguidMismatch), false) => "x509_leaf_aaguid_mismatch_all",
        (FaultKind::X509(SpoofedIssuerDn), true) => "x509_spoofed_issuer_dn_once",
        (FaultKind::X509(SpoofedIssuerDn), false) => "x509_spoofed_issuer_dn_all",
        (FaultKind::X509(DuplicatedCert), true) => "x509_duplicated_cert_once",
        (FaultKind::X509(DuplicatedCert), false) => "x509_duplicated_cert_all",
        (FaultKind::X509(SsrfCanary), true) => "x509_ssrf_canary_once",
        (FaultKind::X509(SsrfCanary), false) => "x509_ssrf_canary_all",
        (FaultKind::X509(SernumDirect), true) => "x509_sernum_direct_once",
        (FaultKind::X509(SernumDirect), false) => "x509_sernum_direct_all",
        (FaultKind::X509(SernumEnterpriseOu), true) => "x509_sernum_enterprise_ou_once",
        (FaultKind::X509(SernumEnterpriseOu), false) => "x509_sernum_enterprise_ou_all",
        (FaultKind::X509(SernumCritical), true) => "x509_sernum_critical_once",
        (FaultKind::X509(SernumCritical), false) => "x509_sernum_critical_all",
        (FaultKind::X509(SernumEmpty), true) => "x509_sernum_empty_once",
        (FaultKind::X509(SernumEmpty), false) => "x509_sernum_empty_all",
        (FaultKind::X509(SernumBadType), true) => "x509_sernum_bad_type_once",
        (FaultKind::X509(SernumBadType), false) => "x509_sernum_bad_type_all",
    }
}

fn record_rp_sign_count(list: &mut Vec<([u8; 32], u32)>, rp_hash: [u8; 32], count: u32) {
    if let Some(pos) = list.iter().position(|(h, _)| *h == rp_hash) {
        list.remove(pos);
    } else if list.len() >= MAX_TRACKED_RPS {
        list.remove(0);
    }
    list.push((rp_hash, count));
}

fn lookup_rp_sign_count(list: &[([u8; 32], u32)], rp_hash: &[u8; 32]) -> Option<u32> {
    list.iter().find(|(h, _)| h == rp_hash).map(|(_, c)| *c)
}

impl SignatureTest {
    fn current(&self) -> std::sync::MutexGuard<'_, SigTestState> {
        let mut st = self.0.lock().unwrap();
        if matches!(st.mode, Mode::Once(_, _, deadline) if Instant::now() >= deadline) {
            st.mode = Mode::Der;
        }
        st
    }

    pub fn status(&self) -> &'static str {
        match self.current().mode {
            Mode::Der => "der",
            Mode::Once(fault, ..) => status_name(fault, true),
            Mode::All(fault) => status_name(fault, false),
        }
    }

    pub(crate) fn set(&self, target: &str, rp: Option<&str>) -> bool {
        let Some(query) = target.strip_prefix("/api/signature-test?") else {
            return false;
        };
        let mut mode_param: Option<&str> = None;
        let mut fault_param: Option<&str> = None;
        for part in query.split('&') {
            let Some((k, v)) = part.split_once('=') else {
                return false;
            };
            match k {
                "mode" if mode_param.is_none() => mode_param = Some(v),
                "fault" if fault_param.is_none() => fault_param = Some(v),
                _ => return false,
            }
        }
        let next = match (mode_param, fault_param, rp) {
            (Some("der" | "off"), None, None) => Mode::Der,
            (Some("all"), None, None) => Mode::All(FaultKind::Raw),
            (Some("all"), Some(f), None) => {
                let Some(fault) = parse_fault(f) else {
                    return false;
                };
                Mode::All(fault)
            }
            (Some("once"), None, Some(name)) if valid_rp_id(name) => Mode::Once(
                FaultKind::Raw,
                Some(Sha256::digest(name.to_ascii_lowercase()).into()),
                Instant::now() + Duration::from_secs(120),
            ),
            (Some("once"), Some(f), rp_opt) => {
                let Some(fault) = parse_fault(f) else {
                    return false;
                };
                let rp_hash = match (fault, rp_opt) {
                    (FaultKind::Raw, None) => return false,
                    (_, None) => None,
                    (_, Some(name)) if valid_rp_id(name) => {
                        Some(Sha256::digest(name.to_ascii_lowercase()).into())
                    }
                    _ => return false,
                };
                Mode::Once(fault, rp_hash, Instant::now() + Duration::from_secs(120))
            }
            _ => return false,
        };
        self.current().mode = next;
        true
    }

    /// Adjusts `authData[32]` flags before signing for `UP = false`, `UV = false`, `AT = 0`,
    /// `ED = 1` (missing extensions), and stage-scoped `BE`/`BS` backup-flag transitions while
    /// leaving signatures cryptographically valid. Wrong-stage calls never consume `Once`.
    pub fn auth_data_flags(
        &self,
        is_assertion: bool,
        rp_id_hash: Option<&[u8]>,
        flags: u8,
    ) -> u8 {
        let mut st = self.current();
        match &st.mode {
            Mode::Once(fault, rp_filter, _) => {
                if let Some(hash) = rp_filter
                    && rp_id_hash != Some(hash.as_slice())
                {
                    return flags;
                }
                let Some(next) = apply_auth_data_flags(*fault, is_assertion, flags) else {
                    return flags;
                };
                st.mode = Mode::Der;
                next
            }
            Mode::All(fault) => apply_auth_data_flags(*fault, is_assertion, flags).unwrap_or(flags),
            Mode::Der => flags,
        }
    }

    /// Overrides `authData[33..37]` (`signCount`) before signing while tracking the last
    /// non-faulted / registration-override count per RP so `counter_rollback` and
    /// `counter_equal` work cleanly in live multi-ceremony sequences.
    pub fn sign_count(
        &self,
        is_assertion: bool,
        rp_id_hash: Option<&[u8]>,
        current: u32,
    ) -> u32 {
        let rp_arr = rp_id_hash.and_then(|s| <[u8; 32]>::try_from(s).ok());
        let mut st = self.current();
        let prev = rp_arr
            .as_ref()
            .and_then(|h| lookup_rp_sign_count(&st.last_sign_count, h));

        let applied = match &st.mode {
            Mode::Once(fault, rp_filter, _) => {
                let rp_ok = match rp_filter {
                    Some(hash) => rp_id_hash == Some(hash.as_slice()),
                    None => true,
                };
                if rp_ok {
                    apply_sign_count(*fault, is_assertion, prev, current).map(|(v, save)| {
                        st.mode = Mode::Der;
                        (v, save)
                    })
                } else {
                    None
                }
            }
            Mode::All(fault) => apply_sign_count(*fault, is_assertion, prev, current),
            Mode::Der => None,
        };

        if let Some((next_sc, save)) = applied {
            if save
                && let Some(h) = rp_arr
            {
                record_rp_sign_count(&mut st.last_sign_count, h, next_sc);
            }
            return next_sc;
        }
        if let Some(h) = rp_arr {
            record_rp_sign_count(&mut st.last_sign_count, h, current);
        }
        current
    }

    /// Mutates the assembled `authData` buffer immediately before signing for trailing-byte,
    /// oversized `ED=1` extension, and bad `rpIdHash` negative/interop tests.
    pub fn auth_data(
        &self,
        is_assertion: bool,
        rp_id_hash: Option<&[u8]>,
        mut auth_data: Vec<u8>,
    ) -> Vec<u8> {
        let mut st = self.current();
        match &st.mode {
            Mode::Once(fault, rp_filter, _) => {
                if let Some(hash) = rp_filter
                    && rp_id_hash != Some(hash.as_slice())
                {
                    return auth_data;
                }
                if apply_auth_data_mutation(*fault, is_assertion, &mut auth_data) {
                    st.mode = Mode::Der;
                }
                auth_data
            }
            Mode::All(fault) => {
                apply_auth_data_mutation(*fault, is_assertion, &mut auth_data);
                auth_data
            }
            Mode::Der => auth_data,
        }
    }

    /// Returns the armed volatile negative X.509 / enterprise packed attestation profile
    /// for `MakeCredential`, consuming `Once` mode on match.
    pub fn negative_x509(&self, rp_id_hash: &[u8]) -> Option<NegativeX509Kind> {
        let mut st = self.current();
        match &st.mode {
            Mode::Once(FaultKind::X509(kind), rp_filter, _) => {
                if let Some(hash) = rp_filter
                    && rp_id_hash != hash.as_slice()
                {
                    return None;
                }
                let kind = *kind;
                st.mode = Mode::Der;
                Some(kind)
            }
            Mode::All(FaultKind::X509(kind)) => Some(*kind),
            _ => None,
        }
    }

    /// Returns `true` when `FaultKind::CompressedEcKey` is armed for this `MakeCredential`,
    /// causing EC2 (ECDSA) public keys to be encoded with RFC 9053 point compression (`-3: bool`).
    /// This intentionally violates WebAuthn §6.5.1.1 / CTAP2 for negative testing.
    pub fn compress_ec_public_key(&self, rp_id_hash: &[u8]) -> bool {
        let mut st = self.current();
        match &st.mode {
            Mode::Once(FaultKind::CompressedEcKey, Some(hash), _) => {
                if rp_id_hash != hash.as_slice() {
                    return false;
                }
                st.mode = Mode::Der;
                true
            }
            Mode::Once(FaultKind::CompressedEcKey, None, _) => {
                st.mode = Mode::Der;
                true
            }
            Mode::All(FaultKind::CompressedEcKey) => true,
            _ => false,
        }
    }

    pub fn encode(&self, alg: i64, assertion_rp: Option<&[u8]>, mut sig: Vec<u8>) -> Vec<u8> {
        let mut st = self.current();
        let fault = match &st.mode {
            Mode::Der => return sig,
            Mode::Once(fault, Some(hash), _) => {
                if assertion_rp != Some(hash.as_slice()) {
                    return sig;
                }
                *fault
            }
            Mode::Once(fault, None, _) => {
                if assertion_rp.is_none() {
                    return sig;
                }
                *fault
            }
            Mode::All(fault) => {
                // Non-Raw invalid-signature faults apply only to assertions, never attestation.
                if *fault != FaultKind::Raw && assertion_rp.is_none() {
                    return sig;
                }
                *fault
            }
        };
        let Some(out) = apply_fault(fault, alg, &sig) else {
            return sig;
        };
        sig = out;
        if matches!(st.mode, Mode::Once(..)) {
            st.mode = Mode::Der;
        }
        sig
    }
}

fn composite_pq_len(alg: i64) -> Option<usize> {
    match alg {
        -56 => Some(3309), // ML-DSA-65 + ES384
        -57 => Some(4627), // ML-DSA-87 + ES384
        _ => None,
    }
}

fn is_standalone_pq(alg: i64) -> bool {
    matches!(alg, -48 | -49 | -50 | -59 | -60)
}

fn is_ecdsa_der(alg: i64) -> bool {
    matches!(
        alg,
        -7 | -9
            | -35
            | -36
            | -47
            | -51
            | -52
            | -267
            | -268
            | -300
            | -301
            | -302
            | -70009
            | -65539
            | -65540
            | -65541
    )
}

fn flip_last_byte(bytes: &mut [u8]) -> bool {
    if let Some(last) = bytes.last_mut() {
        *last ^= 0x01;
        true
    } else {
        false
    }
}

fn push_der_integer(out: &mut Vec<u8>, raw: &[u8]) {
    let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let trimmed = if first_nz == raw.len() {
        &[0u8][..]
    } else {
        &raw[first_nz..]
    };
    let need_pad = (trimmed[0] & 0x80) != 0;
    let len = trimmed.len() + usize::from(need_pad);
    out.push(0x02);
    push_der_len(out, len);
    if need_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

/// Flips a bit in `s` while preserving canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` framing.
pub(crate) fn corrupt_der(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut reader = SliceReader::new(bytes).ok()?;
    let [r, s] = reader
        .sequence(|r| -> der::Result<_> { Ok([UintRef::decode(r)?, UintRef::decode(r)?]) })
        .ok()?;
    reader.finish().ok()?;
    let mut s_bytes = s.as_bytes().to_vec();
    if s_bytes.is_empty() {
        return None;
    }
    let last = s_bytes.last_mut().unwrap();
    *last ^= 0x01;
    if s_bytes.iter().all(|&b| b == 0) {
        *s_bytes.last_mut().unwrap() = 0x02;
    }
    let mut body = Vec::with_capacity(bytes.len() + 2);
    push_der_integer(&mut body, r.as_bytes());
    push_der_integer(&mut body, &s_bytes);
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(0x30);
    push_der_len(&mut out, body.len());
    out.extend_from_slice(&body);
    Some(out)
}

pub(crate) fn apply_fault(fault: FaultKind, alg: i64, bytes: &[u8]) -> Option<Vec<u8>> {
    match fault {
        FaultKind::Raw => raw(alg, bytes),
        FaultKind::Invalid => {
            if let Some(pq_len) = composite_pq_len(alg) {
                if bytes.len() <= pq_len {
                    return None;
                }
                let mut out = bytes[..pq_len].to_vec();
                flip_last_byte(&mut out);
                let bad_der = corrupt_der(&bytes[pq_len..])?;
                out.extend_from_slice(&bad_der);
                Some(out)
            } else if is_ecdsa_der(alg) {
                corrupt_der(bytes)
            } else {
                let mut out = bytes.to_vec();
                flip_last_byte(&mut out).then_some(out)
            }
        }
        FaultKind::InvalidPq => {
            if let Some(pq_len) = composite_pq_len(alg) {
                if bytes.len() <= pq_len {
                    return None;
                }
                let mut out = bytes.to_vec();
                out[pq_len - 1] ^= 0x01;
                Some(out)
            } else if is_standalone_pq(alg) {
                let mut out = bytes.to_vec();
                flip_last_byte(&mut out).then_some(out)
            } else {
                None
            }
        }
        FaultKind::InvalidClassical => {
            if let Some(pq_len) = composite_pq_len(alg) {
                if bytes.len() <= pq_len {
                    return None;
                }
                let mut out = bytes[..pq_len].to_vec();
                let bad_der = corrupt_der(&bytes[pq_len..])?;
                out.extend_from_slice(&bad_der);
                Some(out)
            } else if is_standalone_pq(alg) {
                None
            } else if is_ecdsa_der(alg) {
                corrupt_der(bytes)
            } else {
                let mut out = bytes.to_vec();
                flip_last_byte(&mut out).then_some(out)
            }
        }
        FaultKind::Malformed => {
            if bytes.len() >= 8 {
                Some(bytes[..bytes.len() - 4].to_vec())
            } else if bytes.len() > 1 {
                Some(bytes[..bytes.len() / 2].to_vec())
            } else {
                Some(vec![0x00])
            }
        }
        _ => None,
    }
}

fn apply_auth_data_flags(fault: FaultKind, is_assertion: bool, flags: u8) -> Option<u8> {
    match fault {
        FaultKind::UpFalse => Some(flags & !0x01),
        FaultKind::UvFalse => Some(flags & !0x04),
        FaultKind::RegUvFalse if !is_assertion => Some(flags & !0x04),
        FaultKind::AssertUvFalse if is_assertion => Some(flags & !0x04),
        FaultKind::RegAt0WithCredData if !is_assertion => Some(flags & !0x40),
        FaultKind::RegEd1MissingExt if !is_assertion => Some(flags | 0x80),
        FaultKind::AssertEd1MissingExt if is_assertion => Some(flags | 0x80),
        FaultKind::AssertBe0Bs1 if is_assertion => Some((flags & !0x18) | 0x10),
        FaultKind::AssertBe1Bs0 if is_assertion => Some((flags & !0x18) | 0x08),
        FaultKind::AssertBe1Bs1 if is_assertion => Some((flags & !0x18) | 0x18),
        FaultKind::AssertBe0Bs0 if is_assertion => Some(flags & !0x18),
        FaultKind::RegBe1Bs0 if !is_assertion => Some((flags & !0x18) | 0x08),
        FaultKind::RegBe1Bs1 if !is_assertion => Some((flags & !0x18) | 0x18),
        FaultKind::RegBe0Bs1 if !is_assertion => Some((flags & !0x18) | 0x10),
        _ => None,
    }
}

fn apply_sign_count(
    fault: FaultKind,
    is_assertion: bool,
    prev: Option<u32>,
    current: u32,
) -> Option<(u32, bool)> {
    match fault {
        FaultKind::CounterRollback if is_assertion => {
            let v = prev
                .map(|p| if p > 1 { p - 1 } else { 0 })
                .unwrap_or_else(|| current.saturating_sub(5).max(1));
            Some((v, false))
        }
        FaultKind::CounterEqual if is_assertion => {
            let v = prev
                .filter(|&p| p > 0)
                .unwrap_or_else(|| current.saturating_sub(1).max(1));
            Some((v, false))
        }
        FaultKind::CounterZero if is_assertion => Some((0, false)),
        FaultKind::RegCounterHigh if !is_assertion => {
            let v = if current < 100 {
                100
            } else {
                current.saturating_add(100)
            };
            Some((v, true))
        }
        FaultKind::RegCounterZero if !is_assertion => Some((0, true)),
        _ => None,
    }
}

fn apply_auth_data_mutation(
    fault: FaultKind,
    is_assertion: bool,
    auth_data: &mut Vec<u8>,
) -> bool {
    match fault {
        FaultKind::RegTrailingAuthData if !is_assertion => {
            auth_data.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
            true
        }
        FaultKind::AssertTrailingAuthData if is_assertion => {
            auth_data.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
            true
        }
        FaultKind::AssertOversizedEd1 if is_assertion => {
            if auth_data.len() >= 37 && (auth_data[32] & 0x80) == 0 {
                auth_data[32] |= 0x80;
                let mut ext = Vec::new();
                let map = sk_cbor::Value::map(vec![(
                    sk_cbor::Value::text_string("pad".to_owned()),
                    sk_cbor::Value::byte_string(vec![0x41; 200]),
                )]);
                if sk_cbor::write(map, &mut ext).is_ok() {
                    auth_data.extend_from_slice(&ext);
                    return true;
                }
            }
            false
        }
        FaultKind::RegBadRpIdHash if !is_assertion => {
            if let Some(first) = auth_data.first_mut() {
                *first ^= 0x01;
                true
            } else {
                false
            }
        }
        FaultKind::AssertBadRpIdHash if is_assertion => {
            if let Some(first) = auth_data.first_mut() {
                *first ^= 0x01;
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

pub(crate) fn raw(alg: i64, bytes: &[u8]) -> Option<Vec<u8>> {
    let mut sig = bytes.to_vec();
    // ML-DSA prefixes have fixed lengths. Only the trailing ES384 is DER.
    let (offset, width) = match alg {
        -7 | -9 | -47 | -300 | -70009 | -65539 => (0, 32),
        -35 | -51 | -267 | -301 | -65540 => (0, 48),
        -36 | -52 | -302 | -65541 => (0, 66),
        -268 => (0, 64),
        -56 => (3309, 48),
        -57 => (4627, 48),
        _ => return None,
    };
    let raw = p1363(sig.get(offset..)?, width)?;
    sig.truncate(offset);
    sig.extend(raw);
    Some(sig)
}

fn p1363(bytes: &[u8], width: usize) -> Option<Vec<u8>> {
    let mut reader = SliceReader::new(bytes).ok()?;
    let pair = reader
        .sequence(|r| -> der::Result<_> { Ok([UintRef::decode(r)?, UintRef::decode(r)?]) })
        .ok()?;
    reader.finish().ok()?;
    let mut out = vec![0; width * 2];
    for (part, value) in out.chunks_mut(width).zip(pair) {
        let n = value.as_bytes();
        if n.iter().all(|&b| b == 0) {
            return None;
        }
        part[width.checked_sub(n.len())?..].copy_from_slice(n);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    const DER: &[u8] = &[48, 7, 2, 2, 0, 128, 2, 1, 1];

    #[test]
    fn scoped_once() {
        let test = SignatureTest::default();
        let rp = Sha256::digest("example.org");
        let arm = "/api/signature-test?mode=once";
        for name in [None, Some(""), Some("https://example.org"), Some("a..b")] {
            assert!(!test.set(arm, name));
        }
        assert!(test.set(arm, Some("Example.org")));
        assert_eq!(test.encode(-7, None, DER.to_vec()), DER);
        assert_eq!(test.encode(-7, Some(&[1; 32]), DER.to_vec()), DER);
        assert_eq!(test.encode(-8, Some(&rp), DER.to_vec()), DER);
        assert_eq!(test.encode(-7, Some(&rp), vec![1]), vec![1]);
        std::thread::scope(|s| {
            let jobs: Vec<_> = (0..8)
                .map(|_| s.spawn(|| test.encode(-7, Some(&rp), DER.to_vec())))
                .collect();
            assert_eq!(
                jobs.into_iter()
                    .map(|j| j.join().unwrap())
                    .filter(|v| v.len() == 64)
                    .count(),
                1
            );
        });
        assert_eq!(test.status(), "der");
        *test.current() = SigTestState {
            mode: Mode::Once(FaultKind::Raw, Some(rp.into()), Instant::now()),
            last_sign_count: Vec::new(),
        };
        assert_eq!(test.encode(-7, Some(&rp), DER.to_vec()), DER);
        assert_eq!(test.status(), "der");
    }

    #[test]
    fn continuous() {
        let test = SignatureTest::default();
        assert_eq!(test.encode(-7, None, DER.to_vec()), DER);
        assert!(test.set("/api/signature-test?mode=all", None));
        for (alg, width) in [
            (-7, 32),
            (-47, 32),
            (-35, 48),
            (-267, 48),
            (-268, 64),
            (-36, 66),
            (-302, 66),
        ] {
            let raw = test.encode(alg, None, DER.to_vec());
            assert_eq!(raw.len(), width * 2);
            assert_eq!(raw[width - 1], 128);
            assert_eq!(raw[width * 2 - 1], 1);
        }
        let mut comp = vec![7; 3309];
        comp.extend(DER);
        let raw = test.encode(-56, None, comp);
        assert_eq!(raw.len(), 3309 + 96);
        assert!(raw[..3309].iter().all(|&b| b == 7));
        assert!(test.set("/api/signature-test?mode=der", None));
        assert_eq!(test.status(), "der");
    }

    #[test]
    fn invalid_assertion_modes_preserve_attestation_and_framing() {
        let test = SignatureTest::default();
        let rp = Sha256::digest("rp.example");

        // 1. Cryptographically invalid (valid DER framing, assertions only, once)
        assert!(test.set("/api/signature-test?mode=once&fault=invalid", None));
        assert_eq!(test.status(), "invalid_once");
        // Attestation (assertion_rp = None) is untouched and does NOT consume once.
        assert_eq!(test.encode(-7, None, DER.to_vec()), DER);
        assert_eq!(test.status(), "invalid_once");
        // Assertion is corrupted while remaining valid ASN.1 DER (s changed from 1 -> 2).
        let bad = test.encode(-7, Some(&rp), DER.to_vec());
        assert_ne!(bad, DER);
        let mut reader = SliceReader::new(&bad).unwrap();
        let [r, s] = reader
            .sequence(|r| -> der::Result<_> { Ok([UintRef::decode(r)?, UintRef::decode(r)?]) })
            .unwrap();
        reader.finish().unwrap();
        assert_eq!(r.as_bytes(), &[128]);
        assert_eq!(s.as_bytes(), &[2]);
        assert_eq!(test.status(), "der");

        // 2. Composite PQ-only vs Classical-only corruption
        let mut comp = vec![0xaa; 3309];
        comp.extend(DER);
        assert!(test.set("/api/signature-test?mode=all&fault=invalid_pq", None));
        assert_eq!(test.status(), "invalid_pq_all");
        let pq_bad = test.encode(-56, Some(&rp), comp.clone());
        assert_eq!(pq_bad[3308], 0xab);
        assert_eq!(&pq_bad[3309..], DER); // classical half untouched
        // Classical standalone ES256 untouched in invalid_pq mode.
        assert_eq!(test.encode(-7, Some(&rp), DER.to_vec()), DER);

        assert!(test.set(
            "/api/signature-test?mode=all&fault=invalid_classical",
            None
        ));
        assert_eq!(test.status(), "invalid_classical_all");
        let cl_bad = test.encode(-56, Some(&rp), comp.clone());
        assert_eq!(&cl_bad[..3309], &comp[..3309]); // PQ half untouched
        assert_ne!(&cl_bad[3309..], DER); // classical half corrupted
        assert!(SliceReader::new(&cl_bad[3309..]).is_ok());
        // Standalone ML-DSA-65 untouched in invalid_classical mode.
        let mldsa = vec![0x55; 3309];
        assert_eq!(test.encode(-49, Some(&rp), mldsa.clone()), mldsa);

        // 3. Malformed / truncated
        assert!(test.set("/api/signature-test?mode=once&fault=malformed", None));
        assert_eq!(test.status(), "malformed_once");
        let trunc = test.encode(-257, Some(&rp), vec![0x42; 256]);
        assert_eq!(trunc.len(), 252);
        assert_eq!(test.status(), "der");

        // 4. ML-DSA-44 (-48), ML-DSA-65 (-49), ML-DSA-87 (-50)
        for (alg, len) in [(-48, 2420usize), (-49, 3309), (-50, 4627)] {
            let sig = vec![0x5a; len];
            // invalid_classical leaves standalone ML-DSA untouched and does not consume once
            assert!(test.set("/api/signature-test?mode=once&fault=invalid_classical", None));
            assert_eq!(test.encode(alg, Some(&rp), sig.clone()), sig);
            assert_eq!(test.status(), "invalid_classical_once");

            // invalid & invalid_pq flip the last byte, preserving length
            for fault in ["invalid", "invalid_pq"] {
                assert!(test.set(&format!("/api/signature-test?mode=once&fault={fault}"), None));
                let bad = test.encode(alg, Some(&rp), sig.clone());
                assert_eq!(bad.len(), len);
                assert_eq!(bad[len - 1], 0x5b);
                assert_eq!(&bad[..len - 1], &sig[..len - 1]);
                assert_eq!(test.status(), "der");
            }

            // malformed truncates by 4 bytes
            assert!(test.set("/api/signature-test?mode=once&fault=malformed", None));
            let trunc = test.encode(alg, Some(&rp), sig);
            assert_eq!(trunc.len(), len - 4);
            assert_eq!(test.status(), "der");
        }

        // 5. P-384 (-35), P-521 (-36), Brainpool ESB384 (-267), ESB512 (-268)
        for alg in [-35, -36, -267, -268] {
            // invalid_pq leaves standalone classical curves untouched and does not consume once
            assert!(test.set("/api/signature-test?mode=once&fault=invalid_pq", None));
            assert_eq!(test.encode(alg, Some(&rp), DER.to_vec()), DER);
            assert_eq!(test.status(), "invalid_pq_once");

            // invalid & invalid_classical produce valid DER with flipped s
            for fault in ["invalid", "invalid_classical"] {
                assert!(test.set(&format!("/api/signature-test?mode=once&fault={fault}"), None));
                let bad = test.encode(alg, Some(&rp), DER.to_vec());
                assert_ne!(bad, DER);
                let mut reader = SliceReader::new(&bad).unwrap();
                let [r, s] = reader
                    .sequence(|r| -> der::Result<_> { Ok([UintRef::decode(r)?, UintRef::decode(r)?]) })
                    .unwrap();
                reader.finish().unwrap();
                assert_eq!(r.as_bytes(), &[128]);
                assert_eq!(s.as_bytes(), &[2]);
                assert_eq!(test.status(), "der");
            }

            // malformed truncates by 4 bytes
            assert!(test.set("/api/signature-test?mode=once&fault=malformed", None));
            let trunc = test.encode(alg, Some(&rp), DER.to_vec());
            assert_eq!(trunc.len(), DER.len() - 4);
            assert_eq!(test.status(), "der");
        }

        // 6. UP = false (clears bit 0x01 in authData[32] while keeping signature untouched)
        assert!(test.set("/api/signature-test?mode=once&fault=up_false", None));
        assert_eq!(test.status(), "up_false_once");
        assert_eq!(test.encode(-7, Some(&rp), DER.to_vec()), DER);
        assert_eq!(test.auth_data_flags(false, Some(&rp), 0x41), 0x40);
        assert_eq!(test.status(), "der");
        assert_eq!(test.auth_data_flags(true, Some(&rp), 0x05), 0x05);

        assert!(test.set("/api/signature-test?mode=all&fault=up_false", None));
        assert_eq!(test.status(), "up_false_all");
        assert_eq!(test.auth_data_flags(false, Some(&rp), 0x45), 0x44);
        assert_eq!(test.auth_data_flags(true, Some(&rp), 0x01), 0x00);

        // 7. Compressed EC2 public key (WebAuthn violation negative test; signatures untouched)
        assert!(test.set("/api/signature-test?mode=once&fault=compressed_ec_key", None));
        assert_eq!(test.status(), "compressed_ec_key_once");
        assert_eq!(test.encode(-7, Some(&rp), DER.to_vec()), DER);
        assert!(test.compress_ec_public_key(&rp));
        assert_eq!(test.status(), "der");
        assert!(!test.compress_ec_public_key(&rp));

        assert!(test.set("/api/signature-test?mode=all&fault=compressed_ec_key", None));
        assert_eq!(test.status(), "compressed_ec_key_all");
        assert!(test.compress_ec_public_key(&rp));
        assert!(test.compress_ec_public_key(&rp));
        assert_eq!(test.status(), "compressed_ec_key_all");

        // 8. Assertion BE/BS backup-flag transitions (stage-scoped, signatures untouched)
        for (fault, alias, expected_bits) in [
            ("assert_be0_bs1", "be0_bs1", 0x10u8),
            ("assert_be1_bs0", "be1_bs0", 0x08),
            ("assert_be1_bs1", "be1_bs1", 0x18),
            ("assert_be0_bs0", "be0_bs0", 0x00),
        ] {
            for name in [fault, alias] {
                assert!(test.set(&format!("/api/signature-test?mode=once&fault={name}"), None));
                assert_eq!(test.status(), format!("{fault}_once"));
                assert_eq!(test.encode(-7, Some(&rp), DER.to_vec()), DER);
                // Registration stage must NOT mutate or consume assertion-only once mode
                assert_eq!(test.auth_data_flags(false, Some(&rp), 0x45), 0x45);
                assert_eq!(test.status(), format!("{fault}_once"));
                // Assertion stage mutates only BE/BS (0x18), preserving UP/UV/AT/ED bits (0xC5)
                assert_eq!(
                    test.auth_data_flags(true, Some(&rp), 0xC5 | 0x08),
                    0xC5 | expected_bits
                );
                assert_eq!(test.status(), "der");
            }
            assert!(test.set(&format!("/api/signature-test?mode=all&fault={fault}"), None));
            assert_eq!(test.status(), format!("{fault}_all"));
            assert_eq!(test.auth_data_flags(false, Some(&rp), 0x41), 0x41);
            assert_eq!(test.auth_data_flags(true, Some(&rp), 0x05), 0x05 | expected_bits);
            assert_eq!(test.auth_data_flags(true, Some(&rp), 0x19), 0x01 | expected_bits);
            assert_eq!(test.status(), format!("{fault}_all"));
        }

        // 9. Registration BE/BS backup flags (stage-scoped to MakeCredential)
        for (fault, expected_bits) in [
            ("reg_be1_bs0", 0x08u8),
            ("reg_be1_bs1", 0x18),
            ("reg_be0_bs1", 0x10),
        ] {
            assert!(test.set(&format!("/api/signature-test?mode=once&fault={fault}"), None));
            assert_eq!(test.status(), format!("{fault}_once"));
            // Assertion stage must NOT mutate or consume registration-only once mode
            assert_eq!(test.auth_data_flags(true, Some(&rp), 0x05), 0x05);
            assert_eq!(test.status(), format!("{fault}_once"));
            assert_eq!(test.auth_data_flags(false, Some(&rp), 0x45), 0x45 | expected_bits);
            assert_eq!(test.status(), "der");

            assert!(test.set(&format!("/api/signature-test?mode=all&fault={fault}"), None));
            assert_eq!(test.status(), format!("{fault}_all"));
            assert_eq!(test.auth_data_flags(true, Some(&rp), 0x01), 0x01);
            assert_eq!(test.auth_data_flags(false, Some(&rp), 0x41), 0x41 | expected_bits);
            assert_eq!(test.status(), format!("{fault}_all"));
        }

        assert!(test.set("/api/signature-test?mode=der", None));
        assert_eq!(test.status(), "der");
    }

    #[test]
    fn flags_sign_count_auth_data_and_negative_x509_modes() {
        let test = SignatureTest::default();
        let rp: [u8; 32] = Sha256::digest("batch1.example").into();
        let other_rp: [u8; 32] = Sha256::digest("other.example").into();

        // UV / AT / ED flag faults (stage-scoped)
        assert!(test.set("/api/signature-test?mode=once&fault=uv_false", None));
        assert_eq!(test.auth_data_flags(true, Some(&rp), 0x05), 0x01);
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=reg_uv_false", None));
        assert_eq!(test.auth_data_flags(true, Some(&rp), 0x05), 0x05);
        assert_eq!(test.status(), "reg_uv_false_once");
        assert_eq!(test.auth_data_flags(false, Some(&rp), 0x45), 0x41);
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=assert_uv_false", None));
        assert_eq!(test.auth_data_flags(false, Some(&rp), 0x45), 0x45);
        assert_eq!(test.status(), "assert_uv_false_once");
        assert_eq!(test.auth_data_flags(true, Some(&rp), 0x05), 0x01);
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=reg_at0_with_cred_data", None));
        assert_eq!(test.auth_data_flags(true, Some(&rp), 0x45), 0x45);
        assert_eq!(test.auth_data_flags(false, Some(&rp), 0x45), 0x05);
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=reg_ed1_missing_ext", None));
        assert_eq!(test.auth_data_flags(true, Some(&rp), 0x05), 0x05);
        assert_eq!(test.auth_data_flags(false, Some(&rp), 0x45), 0xC5);
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=assert_ed1_missing_ext", None));
        assert_eq!(test.auth_data_flags(false, Some(&rp), 0x45), 0x45);
        assert_eq!(test.auth_data_flags(true, Some(&rp), 0x05), 0x85);
        assert_eq!(test.status(), "der");

        // authData mutations
        let base_ad = vec![0x11; 37];
        assert!(test.set("/api/signature-test?mode=once&fault=reg_trailing_authdata", None));
        assert_eq!(test.auth_data(true, Some(&rp), base_ad.clone()).len(), 37);
        let mut reg_t = test.auth_data(false, Some(&rp), base_ad.clone());
        assert_eq!(reg_t.len(), 41);
        assert_eq!(&reg_t[37..], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=assert_trailing_authdata", None));
        assert_eq!(test.auth_data(false, Some(&rp), base_ad.clone()).len(), 37);
        reg_t = test.auth_data(true, Some(&rp), base_ad.clone());
        assert_eq!(&reg_t[37..], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=assert_oversized_ed1", None));
        let mut ed_ad = vec![0x22; 32];
        ed_ad.push(0x05);
        ed_ad.extend_from_slice(&[0, 0, 0, 1]);
        let mut_ed = test.auth_data(true, Some(&rp), ed_ad);
        assert_eq!(mut_ed[32] & 0x80, 0x80);
        assert!(mut_ed.len() > 240);
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=reg_bad_rpid_hash", None));
        assert_eq!(test.auth_data(true, Some(&rp), base_ad.clone())[0], 0x11);
        assert_eq!(test.auth_data(false, Some(&rp), base_ad.clone())[0], 0x10);
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=assert_bad_rpid_hash", None));
        assert_eq!(test.auth_data(false, Some(&rp), base_ad.clone())[0], 0x11);
        assert_eq!(test.auth_data(true, Some(&rp), base_ad.clone())[0], 0x10);
        assert_eq!(test.status(), "der");

        // signCount overrides with per-RP tracking
        assert!(test.set("/api/signature-test?mode=once&fault=reg_counter_high", None));
        assert_eq!(test.sign_count(true, Some(&rp), 5), 5);
        assert_eq!(test.status(), "reg_counter_high_once");
        assert_eq!(test.sign_count(false, Some(&rp), 5), 100);
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=counter_rollback", None));
        assert_eq!(test.sign_count(false, Some(&rp), 10), 10);
        assert_eq!(test.sign_count(true, Some(&rp), 10), 9); // prev=10 -> 9
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=counter_equal", None));
        assert_eq!(test.sign_count(true, Some(&rp), 12), 10); // prev=10 preserved
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=counter_zero", None));
        assert_eq!(test.sign_count(true, Some(&rp), 15), 0);
        assert_eq!(test.status(), "der");

        assert!(test.set("/api/signature-test?mode=once&fault=reg_counter_zero", None));
        assert_eq!(test.sign_count(false, Some(&rp), 20), 0);
        assert_eq!(test.status(), "der");

        // Negative X.509 / enterprise cert profiles (all 21 parse, RP-scope, Once consume)
        for name in [
            "x509_expired_leaf",
            "x509_future_leaf",
            "x509_expired_inter",
            "x509_misordered_chain",
            "x509_root_in_x5c",
            "x509_untrusted_root",
            "x509_leaf_ca_true",
            "x509_leaf_missing_bc",
            "x509_inter_ca_false",
            "x509_inter_no_keycertsign",
            "x509_pathlen_exceeded",
            "x509_leaf_bad_ou",
            "x509_leaf_aaguid_mismatch",
            "x509_spoofed_issuer_dn",
            "x509_duplicated_cert",
            "x509_ssrf_canary",
            "x509_sernum_direct",
            "x509_sernum_enterprise_ou",
            "x509_sernum_critical",
            "x509_sernum_empty",
            "x509_sernum_bad_type",
        ] {
            assert!(
                test.set(&format!("/api/signature-test?mode=once&fault={name}"), Some("batch1.example")),
                "failed to arm {name}"
            );
            assert_eq!(test.status(), format!("{name}_once"));
            assert!(test.negative_x509(&other_rp).is_none());
            assert_eq!(test.status(), format!("{name}_once"));
            assert!(test.negative_x509(&rp).is_some());
            assert_eq!(test.status(), "der");

            assert!(test.set(&format!("/api/signature-test?mode=all&fault={name}"), None));
            assert_eq!(test.status(), format!("{name}_all"));
            assert!(test.negative_x509(&rp).is_some());
            assert!(test.negative_x509(&other_rp).is_some());
        }

        assert!(test.set("/api/signature-test?mode=der", None));
        assert_eq!(test.status(), "der");
    }
}
