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
    CoseEd25519SmallOrder,
    CoseOkpX25519,
    CoseRsa1024,
    CoseRsa16392,
    CoseRsaEvenModulus,
    CoseRsaExp1,
    CoseRsaExpOverMax,
    CoseEc2P384AlgEs256,
    CoseEc2OffCurve,
    RegCredIdOver1023,
    RegCredIdZeroLen,
    RegNonzeroAaguidSelf,
    PackedSelfAlgMismatch,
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
        "x509_aaguid_ext_empty" => Some(FaultKind::X509(AaguidExtEmpty)),
        "x509_aaguid_ext_trailing" => Some(FaultKind::X509(AaguidExtTrailing)),
        "x509_aaguid_ext_wrong_len" => Some(FaultKind::X509(AaguidExtWrongLen)),
        "x509_aaguid_ext_critical" => Some(FaultKind::X509(AaguidExtCritical)),
        "x509_full_alg_mismatch" => Some(FaultKind::X509(FullAlgMismatch)),
        "cose_ed25519_small_order" => Some(FaultKind::CoseEd25519SmallOrder),
        "cose_okp_x25519" => Some(FaultKind::CoseOkpX25519),
        "cose_rsa_1024" => Some(FaultKind::CoseRsa1024),
        "cose_rsa_16392" => Some(FaultKind::CoseRsa16392),
        "cose_rsa_even_modulus" => Some(FaultKind::CoseRsaEvenModulus),
        "cose_rsa_exp_1" => Some(FaultKind::CoseRsaExp1),
        "cose_rsa_exp_over_max" => Some(FaultKind::CoseRsaExpOverMax),
        "cose_ec2_p384_alg_es256" => Some(FaultKind::CoseEc2P384AlgEs256),
        "cose_ec2_off_curve" => Some(FaultKind::CoseEc2OffCurve),
        "reg_cred_id_over_1023" => Some(FaultKind::RegCredIdOver1023),
        "reg_cred_id_zero_len" => Some(FaultKind::RegCredIdZeroLen),
        "reg_nonzero_aaguid_self" => Some(FaultKind::RegNonzeroAaguidSelf),
        "packed_self_alg_mismatch" => Some(FaultKind::PackedSelfAlgMismatch),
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
        (FaultKind::X509(AaguidExtEmpty), true) => "x509_aaguid_ext_empty_once",
        (FaultKind::X509(AaguidExtEmpty), false) => "x509_aaguid_ext_empty_all",
        (FaultKind::X509(AaguidExtTrailing), true) => "x509_aaguid_ext_trailing_once",
        (FaultKind::X509(AaguidExtTrailing), false) => "x509_aaguid_ext_trailing_all",
        (FaultKind::X509(AaguidExtWrongLen), true) => "x509_aaguid_ext_wrong_len_once",
        (FaultKind::X509(AaguidExtWrongLen), false) => "x509_aaguid_ext_wrong_len_all",
        (FaultKind::X509(AaguidExtCritical), true) => "x509_aaguid_ext_critical_once",
        (FaultKind::X509(AaguidExtCritical), false) => "x509_aaguid_ext_critical_all",
        (FaultKind::X509(FullAlgMismatch), true) => "x509_full_alg_mismatch_once",
        (FaultKind::X509(FullAlgMismatch), false) => "x509_full_alg_mismatch_all",
        (FaultKind::CoseEd25519SmallOrder, true) => "cose_ed25519_small_order_once",
        (FaultKind::CoseEd25519SmallOrder, false) => "cose_ed25519_small_order_all",
        (FaultKind::CoseOkpX25519, true) => "cose_okp_x25519_once",
        (FaultKind::CoseOkpX25519, false) => "cose_okp_x25519_all",
        (FaultKind::CoseRsa1024, true) => "cose_rsa_1024_once",
        (FaultKind::CoseRsa1024, false) => "cose_rsa_1024_all",
        (FaultKind::CoseRsa16392, true) => "cose_rsa_16392_once",
        (FaultKind::CoseRsa16392, false) => "cose_rsa_16392_all",
        (FaultKind::CoseRsaEvenModulus, true) => "cose_rsa_even_modulus_once",
        (FaultKind::CoseRsaEvenModulus, false) => "cose_rsa_even_modulus_all",
        (FaultKind::CoseRsaExp1, true) => "cose_rsa_exp_1_once",
        (FaultKind::CoseRsaExp1, false) => "cose_rsa_exp_1_all",
        (FaultKind::CoseRsaExpOverMax, true) => "cose_rsa_exp_over_max_once",
        (FaultKind::CoseRsaExpOverMax, false) => "cose_rsa_exp_over_max_all",
        (FaultKind::CoseEc2P384AlgEs256, true) => "cose_ec2_p384_alg_es256_once",
        (FaultKind::CoseEc2P384AlgEs256, false) => "cose_ec2_p384_alg_es256_all",
        (FaultKind::CoseEc2OffCurve, true) => "cose_ec2_off_curve_once",
        (FaultKind::CoseEc2OffCurve, false) => "cose_ec2_off_curve_all",
        (FaultKind::RegCredIdOver1023, true) => "reg_cred_id_over_1023_once",
        (FaultKind::RegCredIdOver1023, false) => "reg_cred_id_over_1023_all",
        (FaultKind::RegCredIdZeroLen, true) => "reg_cred_id_zero_len_once",
        (FaultKind::RegCredIdZeroLen, false) => "reg_cred_id_zero_len_all",
        (FaultKind::RegNonzeroAaguidSelf, true) => "reg_nonzero_aaguid_self_once",
        (FaultKind::RegNonzeroAaguidSelf, false) => "reg_nonzero_aaguid_self_all",
        (FaultKind::PackedSelfAlgMismatch, true) => "packed_self_alg_mismatch_once",
        (FaultKind::PackedSelfAlgMismatch, false) => "packed_self_alg_mismatch_all",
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

    /// Returns `true` when a response-level `MakeCredential` rewrite fault
    /// (`FaultKind::PackedSelfAlgMismatch`) is currently armed.
    pub fn wants_make_credential_response(&self) -> bool {
        matches!(
            self.current().mode,
            Mode::Once(FaultKind::PackedSelfAlgMismatch, _, _)
                | Mode::All(FaultKind::PackedSelfAlgMismatch)
        )
    }

    fn rewrite_make_credential_response(
        &self,
        reply: &mut Vec<u8>,
        max_len: Option<usize>,
    ) -> bool {
        use sk_cbor::Value;
        if reply.first() != Some(&0) {
            return false;
        }
        let mut st = self.current();
        let (is_once, rp_filter) = match &st.mode {
            Mode::Once(FaultKind::PackedSelfAlgMismatch, rp, _) => (true, rp.as_ref()),
            Mode::All(FaultKind::PackedSelfAlgMismatch) => (false, None),
            _ => return false,
        };
        let Some(mut fields) = sk_cbor::read(&reply[1..])
            .ok()
            .and_then(|v| v.extract_map())
        else {
            return false;
        };
        let is_packed = fields
            .iter()
            .find(|(k, _)| k.clone().extract_unsigned() == Some(1))
            .and_then(|(_, v)| v.clone().extract_text_string())
            .is_some_and(|fmt| fmt == "packed");
        if !is_packed {
            return false;
        }
        let Some(auth_data) = fields
            .iter()
            .find(|(k, _)| k.clone().extract_unsigned() == Some(2))
            .and_then(|(_, v)| v.clone().extract_byte_string())
        else {
            return false;
        };
        if auth_data.len() < 32 {
            return false;
        }
        if let Some(hash) = rp_filter
            && auth_data.get(..32) != Some(hash.as_slice())
        {
            return false;
        }
        let Some(att_idx) = fields
            .iter()
            .position(|(k, _)| k.clone().extract_unsigned() == Some(3))
        else {
            return false;
        };
        let Some(mut att_entries) = fields[att_idx].1.clone().extract_map() else {
            return false;
        };
        let alg_key = Value::text_string("alg".to_string());
        let Some((_, alg_val)) = att_entries.iter_mut().find(|(k, _)| *k == alg_key) else {
            return false;
        };
        let Some(cur) = alg_val.clone().extract_integer() else {
            return false;
        };
        *alg_val = Value::integer(if cur == -35 { -36 } else { -35 });
        fields[att_idx].1 = Value::map(att_entries);
        let mut altered = vec![0u8];
        if sk_cbor::write(Value::map(fields), &mut altered).is_err() {
            return false;
        }
        if max_len.is_some_and(|m| altered.len() > m) {
            return false;
        }
        if is_once {
            st.mode = Mode::Der;
        }
        *reply = altered;
        true
    }

    /// Rewrites `attStmt["alg"]` on an outgoing raw CTAP2 `MakeCredential` response
    /// (`status || CBOR`) when `FaultKind::PackedSelfAlgMismatch` is armed.
    pub fn make_credential_response(&self, reply: &mut Vec<u8>) -> bool {
        self.rewrite_make_credential_response(reply, None)
    }

    /// Rewrites `attStmt["alg"]` on an outgoing CTAPHID `0x90` `MakeCredential` response
    /// frame sequence when `FaultKind::PackedSelfAlgMismatch` is armed, re-framing if needed.
    pub fn hid_make_credential_response(
        &self,
        request: &[u8; 64],
        frames: &mut Vec<[u8; 64]>,
    ) -> bool {
        if !self.wants_make_credential_response() || frames.is_empty() {
            return false;
        }
        let first = frames[0];
        let n = u16::from_be_bytes([first[5], first[6]]) as usize;
        if first[..4] != request[..4]
            || first[4] != 0x90
            || frames.len() != 1 + n.saturating_sub(57).div_ceil(59)
        {
            return false;
        }
        let mut data = first[7..].to_vec();
        for (i, frame) in frames.iter().skip(1).enumerate() {
            if frame[..4] != first[..4] || frame[4] != (i & 127) as u8 {
                return false;
            }
            data.extend(&frame[5..]);
        }
        data.truncate(n);
        if !self.rewrite_make_credential_response(&mut data, Some(57 + 128 * 59)) {
            return false;
        }
        frames.resize(1 + data.len().saturating_sub(57).div_ceil(59), [0; 64]);
        frames[0][5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
        let mut remaining = data.as_slice();
        for (i, frame) in frames.iter_mut().enumerate() {
            if i > 0 {
                frame[..4].copy_from_slice(&first[..4]);
                frame[4] = (i - 1) as u8;
            }
            let payload = &mut frame[if i == 0 { 7 } else { 5 }..];
            payload.fill(0);
            let len = remaining.len().min(payload.len());
            payload[..len].copy_from_slice(&remaining[..len]);
            remaining = &remaining[len..];
        }
        true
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

fn cbor_item_len_depth(data: &[u8], depth: u8) -> Option<usize> {
    if depth == 0 {
        return None;
    }
    let first = *data.first()?;
    let major = first >> 5;
    let info = first & 0x1f;
    let (hdr_len, arg) = match info {
        0..=23 => (1usize, info as u64),
        24 => (2, *data.get(1)? as u64),
        25 => {
            let b: [u8; 2] = data.get(1..3)?.try_into().ok()?;
            (3, u16::from_be_bytes(b) as u64)
        }
        26 => {
            let b: [u8; 4] = data.get(1..5)?.try_into().ok()?;
            (5, u32::from_be_bytes(b) as u64)
        }
        27 => {
            let b: [u8; 8] = data.get(1..9)?.try_into().ok()?;
            (9, u64::from_be_bytes(b))
        }
        _ => return None,
    };
    let mut pos = hdr_len;
    match major {
        0 | 1 | 7 => Some(pos),
        2 | 3 => {
            let n = usize::try_from(arg).ok()?;
            let end = pos.checked_add(n)?;
            (end <= data.len()).then_some(end)
        }
        4 => {
            let count = usize::try_from(arg).ok()?;
            for _ in 0..count {
                pos = pos.checked_add(cbor_item_len_depth(data.get(pos..)?, depth - 1)?)?;
            }
            Some(pos)
        }
        5 => {
            let pairs = usize::try_from(arg).ok()?.checked_mul(2)?;
            for _ in 0..pairs {
                pos = pos.checked_add(cbor_item_len_depth(data.get(pos..)?, depth - 1)?)?;
            }
            Some(pos)
        }
        6 => {
            pos = pos.checked_add(cbor_item_len_depth(data.get(pos..)?, depth - 1)?)?;
            Some(pos)
        }
        _ => None,
    }
}

pub(crate) fn cbor_item_len(data: &[u8]) -> Option<usize> {
    cbor_item_len_depth(data, 16)
}

fn replace_cose_public_key(auth_data: &mut Vec<u8>, new_key: sk_cbor::Value) -> bool {
    if auth_data.len() < 55 || (auth_data[32] & 0x40) == 0 {
        return false;
    }
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let pk_start = match 55usize.checked_add(cred_id_len) {
        Some(v) if v < auth_data.len() => v,
        _ => return false,
    };
    let Some(pk_len) = cbor_item_len(&auth_data[pk_start..]) else {
        return false;
    };
    let mut encoded = Vec::new();
    if sk_cbor::write(new_key, &mut encoded).is_err() {
        return false;
    }
    auth_data.splice(pk_start..pk_start + pk_len, encoded);
    true
}

fn fake_rsa_modulus(len: usize, even: bool) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    for (i, byte) in buf.iter_mut().enumerate() {
        *byte = (i.wrapping_mul(7).wrapping_add(3) & 0xff) as u8;
    }
    if len > 0 {
        buf[0] |= 0x80;
        if even {
            buf[len - 1] &= 0xfe;
        } else {
            buf[len - 1] |= 0x01;
        }
    }
    buf
}

fn apply_auth_data_mutation(
    fault: FaultKind,
    is_assertion: bool,
    auth_data: &mut Vec<u8>,
) -> bool {
    use sk_cbor::Value;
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
        FaultKind::CoseEd25519SmallOrder if !is_assertion => {
            let key = Value::map(vec![
                (Value::integer(1), Value::integer(1)),
                (Value::integer(3), Value::integer(-8)),
                (Value::integer(-1), Value::integer(6)),
                (Value::integer(-2), Value::byte_string(vec![0x00u8; 32])),
            ]);
            replace_cose_public_key(auth_data, key)
        }
        FaultKind::CoseOkpX25519 if !is_assertion => {
            let key = Value::map(vec![
                (Value::integer(1), Value::integer(1)),
                (Value::integer(3), Value::integer(-8)),
                (Value::integer(-1), Value::integer(4)),
                (Value::integer(-2), Value::byte_string(vec![0x11u8; 32])),
            ]);
            replace_cose_public_key(auth_data, key)
        }
        FaultKind::CoseRsa1024 if !is_assertion => {
            let key = Value::map(vec![
                (Value::integer(1), Value::integer(3)),
                (Value::integer(3), Value::integer(-257)),
                (Value::integer(-1), Value::byte_string(fake_rsa_modulus(128, false))),
                (Value::integer(-2), Value::byte_string(vec![0x01, 0x00, 0x01])),
            ]);
            replace_cose_public_key(auth_data, key)
        }
        FaultKind::CoseRsa16392 if !is_assertion => {
            let key = Value::map(vec![
                (Value::integer(1), Value::integer(3)),
                (Value::integer(3), Value::integer(-257)),
                (Value::integer(-1), Value::byte_string(fake_rsa_modulus(2049, false))),
                (Value::integer(-2), Value::byte_string(vec![0x01, 0x00, 0x01])),
            ]);
            replace_cose_public_key(auth_data, key)
        }
        FaultKind::CoseRsaEvenModulus if !is_assertion => {
            let key = Value::map(vec![
                (Value::integer(1), Value::integer(3)),
                (Value::integer(3), Value::integer(-257)),
                (Value::integer(-1), Value::byte_string(fake_rsa_modulus(256, true))),
                (Value::integer(-2), Value::byte_string(vec![0x01, 0x00, 0x01])),
            ]);
            replace_cose_public_key(auth_data, key)
        }
        FaultKind::CoseRsaExp1 if !is_assertion => {
            let key = Value::map(vec![
                (Value::integer(1), Value::integer(3)),
                (Value::integer(3), Value::integer(-257)),
                (Value::integer(-1), Value::byte_string(fake_rsa_modulus(256, false))),
                (Value::integer(-2), Value::byte_string(vec![0x01])),
            ]);
            replace_cose_public_key(auth_data, key)
        }
        FaultKind::CoseRsaExpOverMax if !is_assertion => {
            let key = Value::map(vec![
                (Value::integer(1), Value::integer(3)),
                (Value::integer(3), Value::integer(-257)),
                (Value::integer(-1), Value::byte_string(fake_rsa_modulus(256, false))),
                (Value::integer(-2), Value::byte_string(vec![0x80, 0x00, 0x00, 0x01])),
            ]);
            replace_cose_public_key(auth_data, key)
        }
        FaultKind::CoseEc2P384AlgEs256 if !is_assertion => {
            let (x, y) = crate::attestation::negative_p384_xy();
            let key = Value::map(vec![
                (Value::integer(1), Value::integer(2)),
                (Value::integer(3), Value::integer(-7)),
                (Value::integer(-1), Value::integer(2)),
                (Value::integer(-2), Value::byte_string(x.to_vec())),
                (Value::integer(-3), Value::byte_string(y.to_vec())),
            ]);
            replace_cose_public_key(auth_data, key)
        }
        FaultKind::CoseEc2OffCurve if !is_assertion => {
            let key = Value::map(vec![
                (Value::integer(1), Value::integer(2)),
                (Value::integer(3), Value::integer(-7)),
                (Value::integer(-1), Value::integer(1)),
                (Value::integer(-2), Value::byte_string(vec![0x01u8; 32])),
                (Value::integer(-3), Value::byte_string(vec![0x01u8; 32])),
            ]);
            replace_cose_public_key(auth_data, key)
        }
        FaultKind::RegCredIdOver1023 if !is_assertion => {
            if auth_data.len() < 55 || (auth_data[32] & 0x40) == 0 {
                return false;
            }
            let old_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
            if 55 + old_len > auth_data.len() {
                return false;
            }
            let new_len: u16 = 1024;
            auth_data[53..55].copy_from_slice(&new_len.to_be_bytes());
            auth_data.splice(55..55 + old_len, vec![0x42u8; new_len as usize]);
            true
        }
        FaultKind::RegCredIdZeroLen if !is_assertion => {
            if auth_data.len() < 55 || (auth_data[32] & 0x40) == 0 {
                return false;
            }
            let old_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
            if 55 + old_len > auth_data.len() {
                return false;
            }
            auth_data[53..55].copy_from_slice(&[0u8, 0u8]);
            auth_data.splice(55..55 + old_len, Vec::new());
            true
        }
        FaultKind::RegNonzeroAaguidSelf if !is_assertion => {
            if auth_data.len() < 55 || (auth_data[32] & 0x40) == 0 {
                return false;
            }
            auth_data[37..53].copy_from_slice(&[
                0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01,
            ]);
            true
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
            "x509_aaguid_ext_empty",
            "x509_aaguid_ext_trailing",
            "x509_aaguid_ext_wrong_len",
            "x509_aaguid_ext_critical",
            "x509_full_alg_mismatch",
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

    #[test]
    fn batch2_cose_credid_aaguid_and_self_alg_mismatch_modes() {
        use sk_cbor::Value;
        let test = SignatureTest::default();
        let rp: [u8; 32] = Sha256::digest("batch2.example").into();

        // Build synthetic authData with trailing extension bytes to confirm splicing preserves them.
        let mut pk_bytes = Vec::new();
        sk_cbor::write(
            Value::map(vec![
                (Value::integer(1), Value::integer(2)),
                (Value::integer(3), Value::integer(-7)),
                (Value::integer(-1), Value::integer(1)),
                (Value::integer(-2), Value::byte_string(vec![0xaa; 32])),
                (Value::integer(-3), Value::byte_string(vec![0xbb; 32])),
            ]),
            &mut pk_bytes,
        )
        .unwrap();
        let mut ext_bytes = Vec::new();
        sk_cbor::write(
            Value::map(vec![(
                Value::text_string("k".to_string()),
                Value::integer(9),
            )]),
            &mut ext_bytes,
        )
        .unwrap();
        assert_eq!(cbor_item_len(&pk_bytes), Some(pk_bytes.len()));
        let mut with_ext = pk_bytes.clone();
        with_ext.extend_from_slice(&ext_bytes);
        assert_eq!(cbor_item_len(&with_ext), Some(pk_bytes.len()));

        let make_reg_ad = || {
            let mut ad = vec![0x00u8; 32];
            ad.push(0xC5); // AT=1, ED=1, UP=1, UV=1
            ad.extend_from_slice(&[0, 0, 0, 1]);
            ad.extend_from_slice(&[0u8; 16]);
            ad.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
            ad.extend_from_slice(&pk_bytes);
            ad.extend_from_slice(&ext_bytes);
            ad
        };

        for name in [
            "cose_ed25519_small_order",
            "cose_okp_x25519",
            "cose_rsa_1024",
            "cose_rsa_16392",
            "cose_rsa_even_modulus",
            "cose_rsa_exp_1",
            "cose_rsa_exp_over_max",
            "cose_ec2_p384_alg_es256",
            "cose_ec2_off_curve",
            "reg_cred_id_over_1023",
            "reg_cred_id_zero_len",
            "reg_nonzero_aaguid_self",
        ] {
            assert!(test.set(&format!("/api/signature-test?mode=once&fault={name}"), None));
            assert_eq!(test.status(), format!("{name}_once"));
            // Assertion stage must NOT mutate or consume registration-only Once mode.
            let unchanged = test.auth_data(true, Some(&rp), make_reg_ad());
            assert_eq!(unchanged, make_reg_ad());
            assert_eq!(test.status(), format!("{name}_once"));

            let mutated = test.auth_data(false, Some(&rp), make_reg_ad());
            assert_eq!(test.status(), "der");
            assert_ne!(mutated, make_reg_ad(), "{name} did not mutate authData");
            assert!(
                mutated.ends_with(&ext_bytes),
                "{name} did not preserve trailing extension bytes"
            );
            if name == "reg_cred_id_over_1023" {
                assert_eq!(u16::from_be_bytes([mutated[53], mutated[54]]), 1024);
            } else if name == "reg_cred_id_zero_len" {
                assert_eq!(u16::from_be_bytes([mutated[53], mutated[54]]), 0);
            } else if name == "reg_nonzero_aaguid_self" {
                assert!(mutated[37..53].iter().any(|&b| b != 0));
            }
        }

        // packed_self_alg_mismatch must NOT mutate authData or consume Once at auth_data stage.
        assert!(test.set("/api/signature-test?mode=once&fault=packed_self_alg_mismatch", None));
        assert_eq!(test.auth_data(false, Some(&rp), make_reg_ad()), make_reg_ad());
        assert_eq!(test.status(), "packed_self_alg_mismatch_once");
    }

    #[test]
    fn packed_self_alg_mismatch_rewrites_att_stmt_alg() {
        use sk_cbor::Value;
        let test = SignatureTest::default();
        let rp: [u8; 32] = Sha256::digest("batch2.example").into();
        let other_rp: [u8; 32] = Sha256::digest("other.example").into();

        let make_reply = |fmt: &str, rp_hash: &[u8; 32], att_alg: i64, pad_len: usize| -> Vec<u8> {
            let mut ad = rp_hash.to_vec();
            ad.extend_from_slice(&[0x41, 0, 0, 0, 1]);
            ad.extend_from_slice(&[0u8; 16]);
            ad.extend_from_slice(&[0, 0]);
            let mut out = vec![0u8];
            sk_cbor::write(
                Value::map(vec![
                    (Value::unsigned(1), Value::text_string(fmt.to_string())),
                    (Value::unsigned(2), Value::byte_string(ad)),
                    (
                        Value::unsigned(3),
                        Value::map(vec![
                            (Value::text_string("alg".to_string()), Value::integer(att_alg)),
                            (Value::text_string("sig".to_string()), Value::byte_string(vec![0x5a; pad_len])),
                        ]),
                    ),
                ]),
                &mut out,
            )
            .unwrap();
            out
        };
        let read_att_alg = |reply: &[u8]| -> i64 {
            let fields = sk_cbor::read(&reply[1..]).unwrap().extract_map().unwrap();
            let att = fields
                .into_iter()
                .find(|(k, _)| k.clone().extract_unsigned() == Some(3))
                .unwrap()
                .1
                .extract_map()
                .unwrap();
            att.into_iter()
                .find(|(k, _)| *k == Value::text_string("alg".to_string()))
                .unwrap()
                .1
                .extract_integer()
                .unwrap()
        };
        let read_ad = |reply: &[u8]| -> Vec<u8> {
            let fields = sk_cbor::read(&reply[1..]).unwrap().extract_map().unwrap();
            fields
                .into_iter()
                .find(|(k, _)| k.clone().extract_unsigned() == Some(2))
                .unwrap()
                .1
                .extract_byte_string()
                .unwrap()
        };

        // 1. RP filter miss and fmt="none" must neither mutate nor consume Once.
        assert!(test.set("/api/signature-test?mode=once&fault=packed_self_alg_mismatch", Some("batch2.example")));
        assert!(test.wants_make_credential_response());
        let mut wrong_rp = make_reply("packed", &other_rp, -7, 8);
        let wrong_rp_orig = wrong_rp.clone();
        assert!(!test.make_credential_response(&mut wrong_rp));
        assert_eq!(wrong_rp, wrong_rp_orig);
        assert_eq!(test.status(), "packed_self_alg_mismatch_once");

        let mut none_fmt = make_reply("none", &rp, -7, 8);
        let none_fmt_orig = none_fmt.clone();
        assert!(!test.make_credential_response(&mut none_fmt));
        assert_eq!(none_fmt, none_fmt_orig);
        assert_eq!(test.status(), "packed_self_alg_mismatch_once");

        // 2. Matching packed response rewrites attStmt.alg -7 -> -35, preserves authData & sig, and disarms Once.
        let mut packed = make_reply("packed", &rp, -7, 8);
        let orig_ad = read_ad(&packed);
        assert!(test.make_credential_response(&mut packed));
        assert_eq!(read_att_alg(&packed), -35);
        assert_eq!(read_ad(&packed), orig_ad);
        assert_eq!(test.status(), "der");
        assert!(!test.wants_make_credential_response());

        // 3. All mode stays armed and flips -35 -> -36.
        assert!(test.set("/api/signature-test?mode=all&fault=packed_self_alg_mismatch", None));
        let mut packed35 = make_reply("packed", &rp, -35, 8);
        assert!(test.make_credential_response(&mut packed35));
        assert_eq!(read_att_alg(&packed35), -36);
        assert_eq!(test.status(), "packed_self_alg_mismatch_all");

        // 4. HID re-framing across 116 -> 117 byte boundary (2 frames -> 3 frames) when -7 (1 B) -> -35 (2 B).
        let mut reply_116 = Vec::new();
        for pad in 0..80 {
            let r = make_reply("packed", &rp, -7, pad);
            if r.len() == 116 {
                reply_116 = r;
                break;
            }
        }
        assert_eq!(reply_116.len(), 116, "failed to construct 116-byte packed reply");
        let cid = [0x11, 0x22, 0x33, 0x44];
        let mut req = [0u8; 64];
        req[..4].copy_from_slice(&cid);
        req[4] = 0x90;
        req[7] = 1;
        let mut first = [0u8; 64];
        first[..4].copy_from_slice(&cid);
        first[4] = 0x90;
        first[5..7].copy_from_slice(&(116u16).to_be_bytes());
        first[7..64].copy_from_slice(&reply_116[..57]);
        let mut cont = [0u8; 64];
        cont[..4].copy_from_slice(&cid);
        cont[4] = 0;
        cont[5..64].copy_from_slice(&reply_116[57..116]);
        let mut frames = vec![first, cont];

        assert!(test.hid_make_credential_response(&req, &mut frames));
        assert_eq!(frames.len(), 3, "116->117 byte expansion must split into 3 CTAPHID frames");
        assert_eq!(u16::from_be_bytes([frames[0][5], frames[0][6]]), 117);
        assert_eq!(&frames[1][..5], &[0x11, 0x22, 0x33, 0x44, 0x00]);
        assert_eq!(&frames[2][..5], &[0x11, 0x22, 0x33, 0x44, 0x01]);
        let mut reassembled = frames[0][7..].to_vec();
        reassembled.extend_from_slice(&frames[1][5..]);
        reassembled.extend_from_slice(&frames[2][5..6]);
        assert_eq!(reassembled.len(), 117);
        assert_eq!(read_att_alg(&reassembled), -35);
    }
}
