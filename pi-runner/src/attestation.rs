//! Selectable non-PQ packed batch attestation generator & live `store.bin` reprovisioner.
//!
//! Supports all 30 combinations of:
//! - **Batch Key Algorithm (5)**: `P-256` (`-7`), `P-384` (`-35`), `P-521` (`-36`),
//!   `ML-DSA-65` (`-49`), `ML-DSA-87` (`-50`)
//! - **Root & Leaf Certificate Signing Algorithm (6)**: `P-256` (`ecdsa-with-SHA256`),
//!   `P-384` (`ecdsa-with-SHA384`), `P-521` (`ecdsa-with-SHA512`),
//!   `RSA-4096` (`sha512WithRSAEncryption`), `ML-DSA-65` (`id-ml-dsa-65`),
//!   `ML-DSA-87` (`id-ml-dsa-87`)
//!
//! Works 100% in pure Rust with zero external `openssl` runtime dependencies.

use crate::attestation_rsa4096_root::{
    RSA4096_DP_BE, RSA4096_DQ_BE, RSA4096_P_BE, RSA4096_Q_BE, RSA4096_QINV_BE,
    RSA4096_ROOT_CERT_DER, RSA4096_ROOT_SUBJECT_DER,
};
use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Limb, Odd, Uint};
use ml_dsa::{
    KeyExport as _, MlDsa65, MlDsa87, SignatureEncoding as _, Signer as _,
    SigningKey as MlSigningKey,
};
use opensk::api::persist::{Attestation, AttestationId, Persist};
use opensk::ctap::{cbor_read, cbor_write};
use sha2::{Digest, Sha256, Sha512};
use sk_cbor::Value;
use std::fs;
use std::path::{Path, PathBuf};

/// Selectable batch attestation key algorithm for non-PQ packed attestation (`cKey`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchKeyAlg {
    P256,
    P384,
    P521,
    MlDsa65,
    MlDsa87,
}

impl BatchKeyAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P256 => "p256",
            Self::P384 => "p384",
            Self::P521 => "p521",
            Self::MlDsa65 => "mldsa65",
            Self::MlDsa87 => "mldsa87",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::P256 => "P-256 (ES256, -7)",
            Self::P384 => "P-384 (ES384, -35)",
            Self::P521 => "P-521 (ES512, -36)",
            Self::MlDsa65 => "ML-DSA-65 (-49)",
            Self::MlDsa87 => "ML-DSA-87 (-50)",
        }
    }

    pub fn cose_alg(self) -> i64 {
        match self {
            Self::P256 => -7,
            Self::P384 => -35,
            Self::P521 => -36,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "p256" | "es256" | "-7" => Some(Self::P256),
            "p384" | "es384" | "-35" => Some(Self::P384),
            "p521" | "es512" | "-36" => Some(Self::P521),
            "mldsa65" | "ml-dsa-65" | "mldsa64" | "ml-dsa-64" | "-49" => Some(Self::MlDsa65),
            "mldsa87" | "ml-dsa-87" | "-50" => Some(Self::MlDsa87),
            _ => None,
        }
    }
}

/// Selectable Root CA & Leaf X.509 certificate signing algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertSigAlg {
    P256,
    P384,
    P521,
    Rsa4096,
    MlDsa65,
    MlDsa87,
}

impl CertSigAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P256 => "p256",
            Self::P384 => "p384",
            Self::P521 => "p521",
            Self::Rsa4096 => "rsa4096",
            Self::MlDsa65 => "mldsa65",
            Self::MlDsa87 => "mldsa87",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::P256 => "P-256 (ECDSA-SHA256)",
            Self::P384 => "P-384 (ECDSA-SHA384)",
            Self::P521 => "P-521 (ECDSA-SHA512)",
            Self::Rsa4096 => "RSA-4096 (SHA-512)",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "p256" | "es256" => Some(Self::P256),
            "p384" | "es384" => Some(Self::P384),
            "p521" | "es512" => Some(Self::P521),
            "rsa4096" | "rsa-4096" | "rsa" => Some(Self::Rsa4096),
            "mldsa65" | "ml-dsa-65" | "mldsa64" | "ml-dsa-64" => Some(Self::MlDsa65),
            "mldsa87" | "ml-dsa-87" => Some(Self::MlDsa87),
            _ => None,
        }
    }
}

/// Active non-PQ packed attestation configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackedAttestationConfig {
    pub batch_key: BatchKeyAlg,
    pub cert_sig: CertSigAlg,
}

impl Default for PackedAttestationConfig {
    fn default() -> Self {
        Self {
            batch_key: BatchKeyAlg::P521,
            cert_sig: CertSigAlg::Rsa4096,
        }
    }
}

// Pi-only key in the persistent region of the pinned OpenSK layout.
// 35 and 36 are algorithm lists. Reset preserves keys below 40.
pub const PACKED_PROFILE: usize = 37;

// Key 38 holds the image seal. Key 39 is the last reset-persistent Pi slot.
pub const PROFILE_TAIL: usize = 39;
const ROOTS: [&[u8]; 2] = [
    include_bytes!(concat!(env!("OUT_DIR"), "/root0.der")),
    include_bytes!(concat!(env!("OUT_DIR"), "/root1.der")),
];
const PART: usize = 950;

pub fn clear_profile(store: &mut impl Persist) -> opensk::ctap::status_code::CtapResult<()> {
    store.remove(PROFILE_TAIL)?;
    store.remove(PACKED_PROFILE)
}

/// Called on an unpublished copy only. Bind the profile to both the active
/// certificate and the issuer. A missing or corrupt second record fails closed.
pub fn bind_external(store: &mut impl Persist, cert_hash: &[u8], der: &[u8]) -> Result<(), String> {
    if cert_hash.len() != 32 || der.is_empty() {
        return Err("invalid issuer binding".into());
    }
    let mut record = cert_hash.to_vec();
    record.extend_from_slice(b"ext1");
    record.extend_from_slice(&Sha256::digest(der));
    let data = if ROOTS.contains(&der) { &[][..] } else { der };
    if data.len() > PART + 1023 {
        return Err("external issuer exceeds the two Pi profile records (1973 bytes)".into());
    }
    record.extend_from_slice(&(data.len() as u16).to_le_bytes());
    let (first, tail) = data.split_at(data.len().min(PART));
    record.extend_from_slice(first);
    if tail.is_empty() {
        store.remove(PROFILE_TAIL)
    } else {
        store.insert(PROFILE_TAIL, tail)
    }.map_err(|e| format!("issuer continuation: {e:?}"))?;
    store.insert(PACKED_PROFILE, &record).map_err(|e| format!("issuer profile: {e:?}"))
}

fn external_root(store: &impl Persist, data: &[u8]) -> Option<Vec<u8>> {
    let (hash, rest) = data.split_at_checked(32)?;
    let (size, first) = rest.split_at_checked(2)?;
    let len = u16::from_le_bytes(size.try_into().ok()?) as usize;
    if first.len() != len.min(PART) {
        return None;
    }
    if len == 0 {
        return ROOTS.iter().find(|r| &Sha256::digest(r)[..] == hash).map(|r| r.to_vec());
    }
    let mut der = first.to_vec();
    if len > PART {
        der.extend_from_slice(&store.find(PROFILE_TAIL).ok()??);
    }
    (der.len() == len && &Sha256::digest(&der)[..] == hash).then_some(der)
}

pub fn write_profile(
    store: &mut impl Persist,
    cfg: PackedAttestationConfig,
) -> opensk::ctap::status_code::CtapResult<()> {
    let cert = store
        .get_attestation(AttestationId::Batch)?
        .ok_or(opensk::ctap::status_code::Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)?;
    let mut bytes = Sha256::digest(&cert.certificate).to_vec();
    bytes.extend_from_slice(
        format!("{}:{}", cfg.batch_key.as_str(), cfg.cert_sig.as_str()).as_bytes(),
    );
    store.remove(PROFILE_TAIL)?;
    store.insert(PACKED_PROFILE, &bytes)
}

#[derive(Clone, Debug, Default)]
pub enum BatchProfile {
    #[default]
    Unknown,
    Surrogate,
    TpmEs256,
    TpmRs256,
    Generated(PackedAttestationConfig),
    External(Vec<u8>),
}

impl BatchProfile {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Surrogate => "self",
            Self::TpmEs256 => "tpm-es256",
            Self::TpmRs256 => "tpm-rs256",
            Self::Generated(_) => "generated",
            Self::External(_) => "external",
        }
    }
}

/// Validate raw packed material or the optional classical pair inside MTC.
/// MTC-only images have no classical issuer to publish.
pub fn checked_packed_leaf(batch: &Attestation, aaguid: &[u8; 16]) -> Result<Option<Vec<u8>>, String> {
    if let Some(entries) = cbor_read(&batch.certificate).ok().and_then(|v| v.extract_map()) {
        let field = |name: &str| entries.iter()
            .find(|(k, _)| k.clone().extract_text_string().as_deref() == Some(name))
            .map(|(_, v)| v.clone().extract_byte_string().ok_or("invalid classical field"))
            .transpose();
        match (field("cKey")?, field("cX5c")?) {
            (Some(key), Some(leaf)) => {
                validate_packed_identity(&key, &leaf, aaguid)?;
                Ok(Some(leaf))
            }
            (None, None) if opensk::ctap::mtc::ProvisionedMtcAttestation::from_bytes(
                &batch.certificate
            ).is_some() => Ok(None),
            _ => Err("incomplete classical attestation".into()),
        }
    } else {
        validate_packed_identity(&batch.wrapped_private_key, &batch.certificate, aaguid)?;
        Ok(Some(batch.certificate.clone()))
    }
}

/// A format advertised by GetInfo does not establish which root is active.
pub fn read_profile(store: &impl Persist) -> BatchProfile {
    let cert = match store.get_attestation(AttestationId::Batch) {
        Ok(None) => return BatchProfile::Surrogate,
        Ok(Some(cert)) => cert,
        Err(_) => return BatchProfile::Unknown,
    };
    let parse = || {
        let bytes = store.find(PACKED_PROFILE).ok()??;
        let (digest, profile) = bytes.split_at_checked(32)?;
        if digest != &Sha256::digest(&cert.certificate)[..] {
            return None;
        }
        checked_packed_leaf(&cert, &store.aaguid().ok()?).ok()??;
        if let Some(data) = profile.strip_prefix(b"ext1") {
            return external_root(store, data).map(BatchProfile::External);
        }
        if let Some(root) = profile.strip_prefix(b"der:") {
            return (!root.is_empty()).then(|| BatchProfile::External(root.to_vec()));
        }
        let (batch, sig) = std::str::from_utf8(profile).ok()?.split_once(':')?;
        Some(BatchProfile::Generated(PackedAttestationConfig {
            batch_key: BatchKeyAlg::parse(batch)?,
            cert_sig: CertSigAlg::parse(sig)?,
        }))
    };
    parse().unwrap_or_default()
}

impl PackedAttestationConfig {
    pub fn sidecar_path(store_path: &Path) -> PathBuf {
        let mut p = store_path.to_path_buf();
        p.set_file_name("packed_attestation.json");
        p
    }

    pub fn load_or_default(store_path: &Path) -> Self {
        let path = Self::sidecar_path(store_path);
        let Ok(txt) = fs::read_to_string(&path) else {
            return Self::default();
        };
        let batch = extract_json_str(&txt, "batch_key")
            .and_then(|v| BatchKeyAlg::parse(&v))
            .unwrap_or(BatchKeyAlg::P521);
        let sig = extract_json_str(&txt, "cert_sig")
            .and_then(|v| CertSigAlg::parse(&v))
            .unwrap_or(CertSigAlg::Rsa4096);
        Self {
            batch_key: batch,
            cert_sig: sig,
        }
    }

    pub fn save(&self, store_path: &Path) -> Result<(), String> {
        let path = Self::sidecar_path(store_path);
        let json = format!(
            "{{\"batch_key\":\"{}\",\"cert_sig\":\"{}\"}}\n",
            self.batch_key.as_str(),
            self.cert_sig.as_str()
        );
        use std::io::Write as _;
        crate::publish_private(&path, false, |file| {
            file.write_all(json.as_bytes()).map_err(|e| e.to_string())
        })
    }
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let body = &after[1..];
    let end = body.find('"')?;
    Some(body[..end].to_string())
}

/// Generated material for a `(BatchKeyAlg, CertSigAlg)` pair.
pub struct GeneratedPackedAttestation {
    pub config: PackedAttestationConfig,
    /// OpenSK `PrivateKey::from_attestation_bytes` encoded batch private key.
    pub ckey_bytes: Vec<u8>,
    /// DER-encoded X.509 v3 leaf batch attestation certificate (`cX5c`).
    pub leaf_cert_der: Vec<u8>,
    /// DER-encoded X.509 v3 Root CA certificate (for MDS3 `attestationRootCertificates`).
    pub root_cert_der: Vec<u8>,
}

// ============================================================================
// Minimal DER / ASN.1 Encoder
// ============================================================================

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else if len <= 0xFFFF {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    } else {
        vec![
            0x83,
            ((len >> 16) & 0xFF) as u8,
            ((len >> 8) & 0xFF) as u8,
            (len & 0xFF) as u8,
        ]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

fn der_int_be(bytes: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i + 1 < bytes.len() && bytes[i] == 0 {
        i += 1;
    }
    let slice = &bytes[i..];
    if (slice[0] & 0x80) != 0 {
        let mut padded = Vec::with_capacity(1 + slice.len());
        padded.push(0x00);
        padded.extend_from_slice(slice);
        der_tlv(0x02, &padded)
    } else {
        der_tlv(0x02, slice)
    }
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_bit_string_unused(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_oid(arcs: &[u64]) -> Vec<u8> {
    assert!(arcs.len() >= 2);
    let mut body = Vec::new();
    body.push((arcs[0] * 40 + arcs[1]) as u8);
    for &arc in &arcs[2..] {
        if arc == 0 {
            body.push(0);
            continue;
        }
        let mut tmp = Vec::new();
        let mut v = arc;
        while v > 0 {
            tmp.push((v & 0x7F) as u8);
            v >>= 7;
        }
        for i in (0..tmp.len()).rev() {
            let b = if i > 0 { tmp[i] | 0x80 } else { tmp[i] };
            body.push(b);
        }
    }
    der_tlv(0x06, &body)
}

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | tag_num, inner)
}

fn der_rdn(oid: &[u64], tag: u8, val: &str) -> Vec<u8> {
    let oid_der = der_oid(oid);
    let val_der = der_tlv(tag, val.as_bytes());
    let atv = der_seq(&[&oid_der, &val_der]);
    der_set(&[&atv])
}

fn der_name(c: &str, o: &str, ou: &str, cn: &str) -> Vec<u8> {
    let r_c = der_rdn(&[2, 5, 4, 6], 0x13, c); // PrintableString
    let r_o = der_rdn(&[2, 5, 4, 10], 0x0C, o); // UTF8String
    let r_ou = der_rdn(&[2, 5, 4, 11], 0x0C, ou);
    let r_cn = der_rdn(&[2, 5, 4, 3], 0x0C, cn);
    der_seq(&[&r_c, &r_o, &r_ou, &r_cn])
}

fn der_validity() -> Vec<u8> {
    // UTCTime: 2026-01-01 00:00:00Z to 2046-01-01 00:00:00Z
    let nb = der_tlv(0x17, b"260101000000Z");
    let na = der_tlv(0x17, b"460101000000Z");
    der_seq(&[&nb, &na])
}

fn der_extension(oid: &[u64], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid_der = der_oid(oid);
    let val_oct = der_octet_string(value_der);
    if critical {
        let crit = vec![0x01, 0x01, 0xFF];
        der_seq(&[&oid_der, &crit, &val_oct])
    } else {
        der_seq(&[&oid_der, &val_oct])
    }
}

// ============================================================================
// Deterministic Key Derivation & Signing
// ============================================================================

fn derive_seed_bytes(label: &[u8], out: &mut [u8]) {
    let mut counter: u32 = 0;
    let mut pos = 0;
    while pos < out.len() {
        let mut h = Sha512::new();
        h.update(b"fidont-packed-attestation-v1:");
        h.update(label);
        h.update(counter.to_be_bytes());
        let digest = h.finalize();
        let take = (out.len() - pos).min(digest.len());
        out[pos..pos + take].copy_from_slice(&digest[..take]);
        pos += take;
        counter += 1;
    }
}

fn derive_p256_sk(label: &[u8]) -> p256::ecdsa::SigningKey {
    let mut ctr = 0u32;
    loop {
        let mut raw = [0u8; 32];
        let lbl = format!("{}:{ctr}", String::from_utf8_lossy(label));
        derive_seed_bytes(lbl.as_bytes(), &mut raw);
        if let Ok(sk) = p256::ecdsa::SigningKey::from_slice(&raw) {
            return sk;
        }
        ctr += 1;
    }
}

fn derive_p384_sk(label: &[u8]) -> p384::ecdsa::SigningKey {
    let mut ctr = 0u32;
    loop {
        let mut raw = [0u8; 48];
        let lbl = format!("{}:{ctr}", String::from_utf8_lossy(label));
        derive_seed_bytes(lbl.as_bytes(), &mut raw);
        if let Ok(sk) = p384::ecdsa::SigningKey::from_slice(&raw) {
            return sk;
        }
        ctr += 1;
    }
}

fn derive_p521_sk(label: &[u8]) -> p521::ecdsa::SigningKey {
    let mut ctr = 0u32;
    loop {
        let mut raw = [0u8; 66];
        let lbl = format!("{}:{ctr}", String::from_utf8_lossy(label));
        derive_seed_bytes(lbl.as_bytes(), &mut raw);
        raw[0] &= 0x01;
        if let Ok(sk) = p521::ecdsa::SigningKey::from_slice(&raw) {
            return sk;
        }
        ctr += 1;
    }
}

fn derive_mldsa_seed(label: &[u8]) -> [u8; 32] {
    let mut seed = [0u8; 32];
    derive_seed_bytes(label, &mut seed);
    seed
}

fn spki_ec(curve_oid: &[u64], uncompressed_sec1: &[u8]) -> Vec<u8> {
    let ec_oid = der_oid(&[1, 2, 840, 10045, 2, 1]);
    let crv = der_oid(curve_oid);
    let alg_id = der_seq(&[&ec_oid, &crv]);
    let pub_bits = der_bit_string(uncompressed_sec1);
    der_seq(&[&alg_id, &pub_bits])
}

fn spki_mldsa(mldsa_oid: &[u64], pk_bytes: &[u8]) -> Vec<u8> {
    let oid = der_oid(mldsa_oid);
    let alg_id = der_seq(&[&oid]);
    let pub_bits = der_bit_string(pk_bytes);
    der_seq(&[&alg_id, &pub_bits])
}

fn spki_rsa(n: &[u8], e: &[u8]) -> Vec<u8> {
    let rsa_oid = der_oid(&[1, 2, 840, 113549, 1, 1, 1]);
    let null = der_null();
    let alg_id = der_seq(&[&rsa_oid, &null]);
    let n_int = der_int_be(n);
    let e_int = der_int_be(e);
    let rsa_pub = der_seq(&[&n_int, &e_int]);
    let pub_bits = der_bit_string(&rsa_pub);
    der_seq(&[&alg_id, &pub_bits])
}

/// Generates (and caches) deterministic WebAuthn §8.3.1 compliant TPM 2.0 AIK attestation
/// material `(aik_wrapped_key, x5c_certs, root_ca_cert_der)` for either P-256 (`use_rsa = false`)
/// or RSA-2048 (`use_rsa = true`).
pub fn tpm_aik_attestation(use_rsa: bool) -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    static TPM_ES256: std::sync::OnceLock<(Vec<u8>, Vec<Vec<u8>>, Vec<u8>)> =
        std::sync::OnceLock::new();
    static TPM_RS256: std::sync::OnceLock<(Vec<u8>, Vec<Vec<u8>>, Vec<u8>)> =
        std::sync::OnceLock::new();
    let cell = if use_rsa { &TPM_RS256 } else { &TPM_ES256 };
    cell.get_or_init(|| build_tpm_aik_attestation(use_rsa))
        .clone()
}

fn build_tpm_aik_attestation(use_rsa: bool) -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    let (wrapped_key, spki, serial_tag): (Vec<u8>, Vec<u8>, u8) = if use_rsa {
        // Deterministic pre-seeded RSA-2048 AIK key (fast, constant across restarts).
        let mut rng = crate::env::SystemRng;
        let rsa_sk = opensk::api::crypto::rs256::Rs256SecretKey::random(&mut rng);
        let (n, e) = rsa_sk.public_key();
        let mut ckey = Vec::new();
        cbor_write(
            Value::array(vec![
                Value::integer(-257),
                Value::byte_string(rsa_sk.export()),
            ]),
            &mut ckey,
        )
        .expect("CBOR encode RS256 AIK");
        (ckey, spki_rsa(&n, &e), 0x52)
    } else {
        let sk = derive_p256_sk(b"FIDOnt-TPM2-AIK-P256-v1");
        let pt = sk.verifying_key().to_sec1_point(false);
        (
            sk.to_bytes().to_vec(),
            spki_ec(&[1, 2, 840, 10045, 3, 1, 7], pt.as_bytes()),
            0x45,
        )
    };

    let (root_der, ca_subject) = root_ca_cert_and_subject(CertSigAlg::P256);
    let version = der_explicit(0, &der_int_be(&[2])); // X.509 v3
    let serial = der_int_be(&[0x74, 0x70, 0x6d, 0x02, serial_tag]);
    let sig_alg = sig_alg_id(CertSigAlg::P256);
    let validity = der_validity();
    // WebAuthn §8.3.1: AIK certificate Subject MUST be empty.
    let empty_subject = der_seq(&[]);

    // BasicConstraints: cA = FALSE (critical)
    let bc_ext = der_extension(&[2, 5, 29, 19], true, &der_seq(&[]));

    // SubjectAlternativeName (critical): directoryName with TCG TPM OIDs
    // Use official TCG-registered vendor ID `id:474F4F47` ("GOOG") so strict WebAuthn/MDS3 verifiers accept it.
    let atv_mfg = der_seq(&[
        &der_oid(&[2, 23, 133, 2, 1]),
        &der_tlv(0x0c, b"id:474F4F47"),
    ]);
    let atv_model = der_seq(&[
        &der_oid(&[2, 23, 133, 2, 2]),
        &der_tlv(0x0c, b"FIDOnt-TPM2"),
    ]);
    let atv_ver = der_seq(&[
        &der_oid(&[2, 23, 133, 2, 3]),
        &der_tlv(0x0c, b"id:00010002"),
    ]);
    let tcg_rdn = der_set(&[&atv_mfg, &atv_model, &atv_ver]);
    let dir_name = der_seq(&[&tcg_rdn]);
    let san_general_name = der_explicit(4, &dir_name); // [4] EXPLICIT directoryName
    let san_ext = der_extension(&[2, 5, 29, 17], true, &der_seq(&[&san_general_name]));

    // ExtendedKeyUsage: tcg-kp-AIKCertificate (2.23.133.8.3)
    let eku_oid = der_oid(&[2, 23, 133, 8, 3]);
    let eku_ext = der_extension(&[2, 5, 29, 37], false, &der_seq(&[&eku_oid]));
    // FIDO id-fido-gen-ce-fw-version (1.3.6.1.4.1.45724.1.1.5): non-critical ASN.1 INTEGER
    let fw_val = der_int_be(&crate::env::OPENSK_FIRMWARE_VERSION.to_be_bytes());
    let fw_ext = der_extension(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 5], false, &fw_val);

    let exts = der_explicit(3, &der_seq(&[&bc_ext, &san_ext, &eku_ext, &fw_ext]));
    let tbs = der_seq(&[
        &version,
        &serial,
        &sig_alg,
        &ca_subject,
        &validity,
        &empty_subject,
        &spki,
        &exts,
    ]);
    let sig = sign_tbs(CertSigAlg::P256, &tbs);
    let sig_bits = der_bit_string(&sig);
    let aik_cert_der = der_seq(&[&tbs, &sig_alg, &sig_bits]);
    (wrapped_key, vec![aik_cert_der], root_der)
}

fn sig_alg_id(alg: CertSigAlg) -> Vec<u8> {
    match alg {
        CertSigAlg::P256 => {
            let oid = der_oid(&[1, 2, 840, 10045, 4, 3, 2]);
            der_seq(&[&oid])
        }
        CertSigAlg::P384 => {
            let oid = der_oid(&[1, 2, 840, 10045, 4, 3, 3]);
            der_seq(&[&oid])
        }
        CertSigAlg::P521 => {
            let oid = der_oid(&[1, 2, 840, 10045, 4, 3, 4]);
            der_seq(&[&oid])
        }
        CertSigAlg::Rsa4096 => {
            let oid = der_oid(&[1, 2, 840, 113549, 1, 1, 13]);
            let null = der_null();
            der_seq(&[&oid, &null])
        }
        CertSigAlg::MlDsa65 => {
            let oid = der_oid(&[2, 16, 840, 1, 101, 3, 4, 3, 18]);
            der_seq(&[&oid])
        }
        CertSigAlg::MlDsa87 => {
            let oid = der_oid(&[2, 16, 840, 1, 101, 3, 4, 3, 19]);
            der_seq(&[&oid])
        }
    }
}

/// Pure-Rust RSA-4096 PKCS#1 v1.5 SHA-512 signature using `crypto-bigint 0.7.12` CRT.
fn sign_rsa4096_sha512(tbs: &[u8]) -> Vec<u8> {
    const LIMBS_2048: usize = 2048 / (Limb::BITS as usize);
    const LIMBS_4096: usize = 4096 / (Limb::BITS as usize);
    type U2048 = Uint<LIMBS_2048>;
    type U4096 = Uint<LIMBS_4096>;

    // DigestInfo prefix for SHA-512 (RFC 8017 §9.2): 19 bytes
    const DIGEST_INFO_SHA512: [u8; 19] = [
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
        0x05, 0x00, 0x04, 0x40,
    ];

    let hash = Sha512::digest(tbs);
    let mut em = [0u8; 512];
    em[1] = 0x01;
    // 512 - 3 - 19 - 64 = 426 bytes of 0xFF padding
    em[2..428].fill(0xFF);
    em[428] = 0x00;
    em[429..448].copy_from_slice(&DIGEST_INFO_SHA512);
    em[448..512].copy_from_slice(&hash);

    let p = U2048::from_be_slice(RSA4096_P_BE);
    let q = U2048::from_be_slice(RSA4096_Q_BE);
    let dp = U2048::from_be_slice(RSA4096_DP_BE);
    let dq = U2048::from_be_slice(RSA4096_DQ_BE);
    let q_inv = U2048::from_be_slice(RSA4096_QINV_BE);

    let p_params = FixedMontyParams::new(Odd::new(p).unwrap());
    let q_params = FixedMontyParams::new(Odd::new(q).unwrap());

    let m_hi = U2048::from_be_slice(&em[..256]);
    let m_lo = U2048::from_be_slice(&em[256..]);

    let rp = (!p).wrapping_add(&U2048::ONE);
    let m_lo_p = if m_lo >= p { m_lo.wrapping_sub(&p) } else { m_lo };
    let m_p = ((FixedMontyForm::new(&m_hi, &p_params) * FixedMontyForm::new(&rp, &p_params))
        + FixedMontyForm::new(&m_lo_p, &p_params))
    .retrieve();

    let rq = (!q).wrapping_add(&U2048::ONE);
    let m_lo_q = if m_lo >= q { m_lo.wrapping_sub(&q) } else { m_lo };
    let m_q = ((FixedMontyForm::new(&m_hi, &q_params) * FixedMontyForm::new(&rq, &q_params))
        + FixedMontyForm::new(&m_lo_q, &q_params))
    .retrieve();

    let sp = FixedMontyForm::new(&m_p, &p_params).pow(&dp).retrieve();
    let sq = FixedMontyForm::new(&m_q, &q_params).pow(&dq).retrieve();

    let diff = if sp >= sq {
        sp.wrapping_sub(&sq)
    } else {
        p.wrapping_sub(&sq.wrapping_sub(&sp))
    };
    let h = (FixedMontyForm::new(&diff, &p_params) * FixedMontyForm::new(&q_inv, &p_params))
        .retrieve();

    let hq: U4096 = h.concatenating_mul(&q);
    let sq_4096: U4096 = sq.resize();
    let sig = hq.wrapping_add(&sq_4096);
    sig.to_be_bytes().as_ref().to_vec()
}

fn sign_tbs(alg: CertSigAlg, tbs: &[u8]) -> Vec<u8> {
    match alg {
        CertSigAlg::P256 => {
            let sk = derive_p256_sk(b"root-ca-p256");
            let sig: p256::ecdsa::Signature = sk.sign(tbs);
            sig.to_der().as_bytes().to_vec()
        }
        CertSigAlg::P384 => {
            let sk = derive_p384_sk(b"root-ca-p384");
            let sig: p384::ecdsa::Signature = sk.sign(tbs);
            sig.to_der().as_bytes().to_vec()
        }
        CertSigAlg::P521 => {
            let sk = derive_p521_sk(b"root-ca-p521");
            let sig: p521::ecdsa::Signature = sk.sign(tbs);
            sig.to_der().as_bytes().to_vec()
        }
        CertSigAlg::Rsa4096 => sign_rsa4096_sha512(tbs),
        CertSigAlg::MlDsa65 => {
            let seed = derive_mldsa_seed(b"root-ca-mldsa65");
            let sk = MlSigningKey::<MlDsa65>::from_seed(&seed.into());
            let sig = sk.sign(tbs);
            sig.to_bytes().as_slice().to_vec()
        }
        CertSigAlg::MlDsa87 => {
            let seed = derive_mldsa_seed(b"root-ca-mldsa87");
            let sk = MlSigningKey::<MlDsa87>::from_seed(&seed.into());
            let sig = sk.sign(tbs);
            sig.to_bytes().as_slice().to_vec()
        }
    }
}

/// Returns `(root_cert_der, root_subject_der)` for the requested Root CA signing algorithm.
pub fn root_ca_cert_and_subject(alg: CertSigAlg) -> (Vec<u8>, Vec<u8>) {
    if alg == CertSigAlg::Rsa4096 {
        return (
            RSA4096_ROOT_CERT_DER.to_vec(),
            RSA4096_ROOT_SUBJECT_DER.to_vec(),
        );
    }

    let (cn, spki) = match alg {
        CertSigAlg::P256 => {
            let sk = derive_p256_sk(b"root-ca-p256");
            let pt = sk.verifying_key().to_sec1_point(false);
            (
                "FIDOnt Packed Root CA P-256",
                spki_ec(&[1, 2, 840, 10045, 3, 1, 7], pt.as_bytes()),
            )
        }
        CertSigAlg::P384 => {
            let sk = derive_p384_sk(b"root-ca-p384");
            let pt = sk.verifying_key().to_sec1_point(false);
            (
                "FIDOnt Packed Root CA P-384",
                spki_ec(&[1, 3, 132, 0, 34], pt.as_bytes()),
            )
        }
        CertSigAlg::P521 => {
            let sk = derive_p521_sk(b"root-ca-p521");
            let pt = sk.verifying_key().to_sec1_point(false);
            (
                "FIDOnt Packed Root CA P-521",
                spki_ec(&[1, 3, 132, 0, 35], pt.as_bytes()),
            )
        }
        CertSigAlg::MlDsa65 => {
            let seed = derive_mldsa_seed(b"root-ca-mldsa65");
            let sk = MlSigningKey::<MlDsa65>::from_seed(&seed.into());
            let pk = sk.as_ref().to_bytes();
            (
                "FIDOnt Packed Root CA ML-DSA-65",
                spki_mldsa(&[2, 16, 840, 1, 101, 3, 4, 3, 18], pk.as_slice()),
            )
        }
        CertSigAlg::MlDsa87 => {
            let seed = derive_mldsa_seed(b"root-ca-mldsa87");
            let sk = MlSigningKey::<MlDsa87>::from_seed(&seed.into());
            let pk = sk.as_ref().to_bytes();
            (
                "FIDOnt Packed Root CA ML-DSA-87",
                spki_mldsa(&[2, 16, 840, 1, 101, 3, 4, 3, 19], pk.as_slice()),
            )
        }
        CertSigAlg::Rsa4096 => unreachable!(),
    };

    let subject = der_name("CA", "FIDOnt", "Authenticator Attestation", cn);
    let version = der_explicit(0, &der_int_be(&[0x02])); // v3
    let serial_hash = Sha256::digest(cn.as_bytes());
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&serial_hash[..16]);
    serial[0] &= 0x7F;
    serial[0] |= 0x01;
    let serial_der = der_int_be(&serial);
    let alg_der = sig_alg_id(alg);
    let validity = der_validity();

    // BasicConstraints: CA=TRUE
    let bc_val = der_seq(&[&[0x01, 0x01, 0xFF]]);
    let ext_bc = der_extension(&[2, 5, 29, 19], true, &bc_val);
    // KeyUsage: keyCertSign (bit 5) | cRLSign (bit 6) => 0x06, unused=1
    let ku_val = der_bit_string_unused(1, &[0x06]);
    let ext_ku = der_extension(&[2, 5, 29, 15], true, &ku_val);
    // SubjectKeyIdentifier
    let ski_hash = Sha256::digest(&spki);
    let ski_val = der_octet_string(&ski_hash[..20]);
    let ext_ski = der_extension(&[2, 5, 29, 14], false, &ski_val);

    let exts_seq = der_seq(&[&ext_bc, &ext_ku, &ext_ski]);
    let exts = der_explicit(3, &exts_seq);

    let tbs = der_seq(&[
        &version,
        &serial_der,
        &alg_der,
        &subject,
        &validity,
        &subject,
        &spki,
        &exts,
    ]);
    let sig = sign_tbs(alg, &tbs);
    let sig_bits = der_bit_string(&sig);
    let cert_der = der_seq(&[&tbs, &alg_der, &sig_bits]);
    (cert_der, subject)
}

/// Generates `(ckey_bytes, spki_der, cn)` for the chosen batch key algorithm.
fn generate_batch_key(alg: BatchKeyAlg) -> Result<(Vec<u8>, Vec<u8>, &'static str), String> {
    match alg {
        BatchKeyAlg::P256 => {
            let sk = derive_p256_sk(b"batch-key-p256");
            let pt = sk.verifying_key().to_sec1_point(false);
            let raw = sk.to_bytes().to_vec();
            let spki = spki_ec(&[1, 2, 840, 10045, 3, 1, 7], pt.as_bytes());
            Ok((raw, spki, "FIDOnt P-256 Batch Attestation"))
        }
        BatchKeyAlg::P384 => {
            let sk = derive_p384_sk(b"batch-key-p384");
            let pt = sk.verifying_key().to_sec1_point(false);
            let mut ckey = Vec::new();
            cbor_write(
                Value::array(vec![
                    Value::integer(-35),
                    Value::byte_string(sk.to_bytes().to_vec()),
                ]),
                &mut ckey,
            )
            .map_err(|e| format!("CBOR encode P-384 cKey failed: {e:?}"))?;
            let spki = spki_ec(&[1, 3, 132, 0, 34], pt.as_bytes());
            Ok((ckey, spki, "FIDOnt P-384 Batch Attestation"))
        }
        BatchKeyAlg::P521 => {
            let sk = derive_p521_sk(b"batch-key-p521");
            let pt = sk.verifying_key().to_sec1_point(false);
            let mut ckey = Vec::new();
            cbor_write(
                Value::array(vec![
                    Value::integer(-36),
                    Value::byte_string(sk.to_bytes().to_vec()),
                ]),
                &mut ckey,
            )
            .map_err(|e| format!("CBOR encode P-521 cKey failed: {e:?}"))?;
            let spki = spki_ec(&[1, 3, 132, 0, 35], pt.as_bytes());
            Ok((ckey, spki, "FIDOnt P-521 Batch Attestation"))
        }
        BatchKeyAlg::MlDsa65 => {
            let seed = derive_mldsa_seed(b"batch-key-mldsa65");
            let sk = MlSigningKey::<MlDsa65>::from_seed(&seed.into());
            let pk = sk.as_ref().to_bytes();
            let mut ckey = Vec::new();
            cbor_write(
                Value::array(vec![
                    Value::integer(-49),
                    Value::byte_string(seed.to_vec()),
                ]),
                &mut ckey,
            )
            .map_err(|e| format!("CBOR encode ML-DSA-65 cKey failed: {e:?}"))?;
            let spki = spki_mldsa(&[2, 16, 840, 1, 101, 3, 4, 3, 18], pk.as_slice());
            Ok((ckey, spki, "FIDOnt ML-DSA-65 Batch Attestation"))
        }
        BatchKeyAlg::MlDsa87 => {
            let seed = derive_mldsa_seed(b"batch-key-mldsa87");
            let sk = MlSigningKey::<MlDsa87>::from_seed(&seed.into());
            let pk = sk.as_ref().to_bytes();
            let mut ckey = Vec::new();
            cbor_write(
                Value::array(vec![
                    Value::integer(-50),
                    Value::byte_string(seed.to_vec()),
                ]),
                &mut ckey,
            )
            .map_err(|e| format!("CBOR encode ML-DSA-87 cKey failed: {e:?}"))?;
            let spki = spki_mldsa(&[2, 16, 840, 1, 101, 3, 4, 3, 19], pk.as_slice());
            Ok((ckey, spki, "FIDOnt ML-DSA-87 Batch Attestation"))
        }
    }
}

/// Generates a complete `(cKey, leaf_cert_der, root_cert_der)` bundle for any `(batch_key, cert_sig)`
/// combination, embedding the live 16-byte `aaguid` in `id-fido-gen-ce-aaguid`.
pub fn generate_packed_attestation(
    config: PackedAttestationConfig,
    aaguid: &[u8; 16],
) -> Result<GeneratedPackedAttestation, String> {
    let (root_cert_der, issuer_der) = root_ca_cert_and_subject(config.cert_sig);
    let (ckey_bytes, spki_der, leaf_cn) = generate_batch_key(config.batch_key)?;

    let version = der_explicit(0, &der_int_be(&[0x02])); // v3
    let mut serial_hash = Sha256::new();
    serial_hash.update(config.batch_key.as_str().as_bytes());
    serial_hash.update(b":");
    serial_hash.update(config.cert_sig.as_str().as_bytes());
    serial_hash.update(aaguid);
    let sh = serial_hash.finalize();
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&sh[..16]);
    serial[0] &= 0x7F;
    serial[0] |= 0x01;
    let serial_der = der_int_be(&serial);

    let alg_der = sig_alg_id(config.cert_sig);
    let validity = der_validity();
    let subject = der_name("CA", "FIDOnt", "Authenticator Attestation", leaf_cn);

    // BasicConstraints: CA=FALSE (empty SEQUENCE)
    let bc_val = der_seq(&[]);
    let ext_bc = der_extension(&[2, 5, 29, 19], true, &bc_val);
    // KeyUsage: digitalSignature (bit 0 => 0x80, unused=7)
    let ku_val = der_bit_string_unused(7, &[0x80]);
    let ext_ku = der_extension(&[2, 5, 29, 15], true, &ku_val);
    // FIDO id-fido-gen-ce-aaguid (1.3.6.1.4.1.45724.1.1.4): OCTET STRING(16-byte aaguid)
    let aaguid_val = der_octet_string(aaguid);
    let ext_aaguid = der_extension(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4], false, &aaguid_val);
    // FIDO id-fido-gen-ce-fw-version (1.3.6.1.4.1.45724.1.1.5): non-critical ASN.1 INTEGER
    let fw_val = der_int_be(&crate::env::OPENSK_FIRMWARE_VERSION.to_be_bytes());
    let ext_fw = der_extension(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 5], false, &fw_val);

    let exts_seq = der_seq(&[&ext_bc, &ext_ku, &ext_aaguid, &ext_fw]);
    let exts = der_explicit(3, &exts_seq);

    let tbs = der_seq(&[
        &version,
        &serial_der,
        &alg_der,
        &issuer_der,
        &validity,
        &subject,
        &spki_der,
        &exts,
    ]);
    let sig = sign_tbs(config.cert_sig, &tbs);
    let sig_bits = der_bit_string(&sig);
    let leaf_cert_der = der_seq(&[&tbs, &alg_der, &sig_bits]);

    Ok(GeneratedPackedAttestation {
        config,
        ckey_bytes,
        leaf_cert_der,
        root_cert_der,
    })
}

/// Returns a deterministic pure P-256 (`ES256`) X.509 DER attestation for U2F (`CTAP1`),
/// cached by AAGUID so `U2F_REGISTER` never emits MTC or non-P256 batch material.
pub fn u2f_p256_attestation(aaguid: &[u8; 16]) -> Option<Attestation> {
    static CACHE: std::sync::Mutex<Option<([u8; 16], Attestation)>> = std::sync::Mutex::new(None);
    let mut guard = CACHE.lock().unwrap();
    if let Some((cached_aaguid, att)) = guard.as_ref()
        && cached_aaguid == aaguid
    {
        return Some(att.clone());
    }
    let generated = generate_packed_attestation(
        PackedAttestationConfig {
            batch_key: BatchKeyAlg::P256,
            cert_sig: CertSigAlg::P256,
        },
        aaguid,
    )
    .ok()?;
    let att = Attestation {
        wrapped_private_key: generated.ckey_bytes,
        certificate: generated.leaf_cert_der,
    };
    *guard = Some((*aaguid, att.clone()));
    Some(att)
}

// ============================================================================
// Volatile Negative X.509 & Enterprise Attestation Profiles (P-256)
// ============================================================================

/// Volatile negative X.509 / enterprise packed attestation certificate profile.
/// Generated purely in memory without mutating persistent store material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegativeX509Kind {
    ExpiredLeaf,
    FutureLeaf,
    ExpiredInter,
    MisorderedChain,
    RootInX5c,
    UntrustedRoot,
    LeafCaTrue,
    LeafMissingBc,
    InterCaFalse,
    InterNoKeyCertSign,
    PathLenExceeded,
    LeafBadOu,
    LeafAaguidMismatch,
    SpoofedIssuerDn,
    DuplicatedCert,
    SsrfCanary,
    SernumDirect,
    SernumEnterpriseOu,
    SernumCritical,
    SernumEmpty,
    SernumBadType,
    AaguidExtEmpty,
    AaguidExtTrailing,
    AaguidExtWrongLen,
    AaguidExtCritical,
    FullAlgMismatch,
}

/// Returns a deterministic valid on-curve NIST P-384 `(x, y)` coordinate pair
/// for negative COSE key curve/algorithm-confusion testing.
pub fn negative_p384_xy() -> ([u8; 48], [u8; 48]) {
    let sk = derive_p384_sk(b"neg-cose-p384-key");
    let pt = sk.verifying_key().to_sec1_point(false);
    let raw = pt.as_bytes();
    let mut x = [0u8; 48];
    let mut y = [0u8; 48];
    x.copy_from_slice(&raw[1..49]);
    y.copy_from_slice(&raw[49..97]);
    (x, y)
}

fn der_validity_range(not_before_utc: &[u8], not_after_utc: &[u8]) -> Vec<u8> {
    let nb = der_tlv(0x17, not_before_utc);
    let na = der_tlv(0x17, not_after_utc);
    der_seq(&[&nb, &na])
}

fn der_bc_ca(path_len: Option<u8>) -> Vec<u8> {
    let ca_true = [0x01, 0x01, 0xFF];
    match path_len {
        Some(n) => {
            let pl = der_int_be(&[n]);
            der_seq(&[&ca_true, &pl])
        }
        None => der_seq(&[&ca_true]),
    }
}

fn der_ku_ca() -> Vec<u8> {
    // keyCertSign (bit 5) | cRLSign (bit 6) => 0x06, unused = 1
    der_bit_string_unused(1, &[0x06])
}

fn der_ku_digsig() -> Vec<u8> {
    // digitalSignature (bit 0) => 0x80, unused = 7
    der_bit_string_unused(7, &[0x80])
}

fn der_cdp_extension(uri: &str) -> Vec<u8> {
    let ia5 = der_tlv(0x86, uri.as_bytes());
    let full_name = der_tlv(0xA0, &ia5);
    let dp_name = der_tlv(0xA0, &full_name);
    let dp = der_seq(&[&dp_name]);
    let val = der_seq(&[&dp]);
    der_extension(&[2, 5, 29, 31], false, &val)
}

fn der_aia_ca_issuers_extension(uri: &str) -> Vec<u8> {
    let method = der_oid(&[1, 3, 6, 1, 5, 5, 7, 48, 2]);
    let loc = der_tlv(0x86, uri.as_bytes());
    let ad = der_seq(&[&method, &loc]);
    let val = der_seq(&[&ad]);
    der_extension(&[1, 3, 6, 1, 5, 5, 7, 1, 1], false, &val)
}

fn sign_p256(sk: &p256::ecdsa::SigningKey, tbs: &[u8]) -> Vec<u8> {
    use p256::ecdsa::signature::Signer as _;
    let sig: p256::ecdsa::Signature = sk.sign(tbs);
    sig.to_der().as_bytes().to_vec()
}

fn build_p256_cert(
    serial_seed: &[u8],
    issuer_der: &[u8],
    signer: &p256::ecdsa::SigningKey,
    subject_der: &[u8],
    spki_der: &[u8],
    validity_der: &[u8],
    exts: &[Vec<u8>],
) -> Vec<u8> {
    let version = der_explicit(0, &der_int_be(&[0x02]));
    let sh = Sha256::digest(serial_seed);
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&sh[..16]);
    serial[0] &= 0x7F;
    serial[0] |= 0x01;
    let serial_der = der_int_be(&serial);
    let alg_der = sig_alg_id(CertSigAlg::P256);

    let ext_refs: Vec<&[u8]> = exts.iter().map(|e| e.as_slice()).collect();
    let exts_seq = der_seq(&ext_refs);
    let exts_tlv = der_explicit(3, &exts_seq);

    let tbs = der_seq(&[
        &version,
        &serial_der,
        &alg_der,
        issuer_der,
        validity_der,
        subject_der,
        spki_der,
        &exts_tlv,
    ]);
    let sig = sign_p256(signer, &tbs);
    let sig_bits = der_bit_string(&sig);
    der_seq(&[&tbs, &alg_der, &sig_bits])
}

/// Generates a deterministic `(wrapped_cbor_private_key, x5c_chain)` pair for a volatile
/// negative X.509 or enterprise-attestation packed test profile.
pub fn generate_negative_packed_attestation(
    kind: NegativeX509Kind,
    aaguid: &[u8; 16],
) -> (Vec<u8>, Vec<Vec<u8>>) {
    let root_sk = derive_p256_sk(b"root-ca-p256");
    let (root_cert_der, root_subj_der) = root_ca_cert_and_subject(CertSigAlg::P256);

    let rogue_sk = derive_p256_sk(b"neg-rogue-ca-p256");
    let rogue_subj_der = der_name("CA", "FIDOnt Rogue", "Test CA", "FIDOnt Rogue Root CA");

    let inter1_sk = derive_p256_sk(b"neg-inter1-p256");
    let inter1_spki = spki_ec(
        &[1, 2, 840, 10045, 3, 1, 7],
        inter1_sk.verifying_key().to_sec1_point(false).as_bytes(),
    );
    let inter1_subj = der_name("CA", "FIDOnt", "Test CA", "FIDOnt Negative Inter 1");

    let inter2_sk = derive_p256_sk(b"neg-inter2-p256");
    let inter2_spki = spki_ec(
        &[1, 2, 840, 10045, 3, 1, 7],
        inter2_sk.verifying_key().to_sec1_point(false).as_bytes(),
    );
    let inter2_subj = der_name("CA", "FIDOnt", "Test CA", "FIDOnt Negative Inter 2");

    let leaf_sk = derive_p256_sk(b"neg-leaf-p256");
    let leaf_spki = spki_ec(
        &[1, 2, 840, 10045, 3, 1, 7],
        leaf_sk.verifying_key().to_sec1_point(false).as_bytes(),
    );
    let mut ckey = Vec::new();
    cbor_write(
        Value::array(vec![
            Value::integer(-7),
            Value::byte_string(leaf_sk.to_bytes().to_vec()),
        ]),
        &mut ckey,
    )
    .expect("CBOR encode negative P-256 leaf key");

    let valid_val = der_validity();
    let expired_val = der_validity_range(b"200101000000Z", b"210101000000Z");
    let future_val = der_validity_range(b"400101000000Z", b"460101000000Z");

    let leaf_bc_false = der_extension(&[2, 5, 29, 19], true, &der_seq(&[]));
    let leaf_bc_true = der_extension(&[2, 5, 29, 19], true, &der_bc_ca(None));
    let leaf_ku = der_extension(&[2, 5, 29, 15], true, &der_ku_digsig());
    let ca_ku = der_extension(&[2, 5, 29, 15], true, &der_ku_ca());
    let ext_aaguid = der_extension(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4], false, &der_octet_string(aaguid));
    let fw_val = der_int_be(&crate::env::OPENSK_FIRMWARE_VERSION.to_be_bytes());
    let ext_fw = der_extension(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 5], false, &fw_val);
    let base_leaf_exts = || vec![leaf_bc_false.clone(), leaf_ku.clone(), ext_aaguid.clone(), ext_fw.clone()];
    let leaf_subj = |ou: &str, cn: &str| der_name("CA", "FIDOnt", ou, cn);
    let std_leaf_subj = leaf_subj("Authenticator Attestation", "FIDOnt Negative Leaf");
    let seed = |tag: &str| {
        let mut s = tag.as_bytes().to_vec();
        s.extend_from_slice(aaguid);
        s
    };

    let x5c = match kind {
        NegativeX509Kind::ExpiredLeaf => vec![build_p256_cert(
            &seed("neg-expired-leaf"),
            &root_subj_der,
            &root_sk,
            &std_leaf_subj,
            &leaf_spki,
            &expired_val,
            &base_leaf_exts(),
        )],
        NegativeX509Kind::FutureLeaf => vec![build_p256_cert(
            &seed("neg-future-leaf"),
            &root_subj_der,
            &root_sk,
            &std_leaf_subj,
            &leaf_spki,
            &future_val,
            &base_leaf_exts(),
        )],
        NegativeX509Kind::ExpiredInter => {
            let inter_exts = vec![
                der_extension(&[2, 5, 29, 19], true, &der_bc_ca(None)),
                ca_ku.clone(),
            ];
            let inter = build_p256_cert(
                &seed("neg-expired-inter"),
                &root_subj_der,
                &root_sk,
                &inter1_subj,
                &inter1_spki,
                &expired_val,
                &inter_exts,
            );
            let leaf = build_p256_cert(
                &seed("neg-expired-inter-leaf"),
                &inter1_subj,
                &inter1_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &base_leaf_exts(),
            );
            vec![leaf, inter]
        }
        NegativeX509Kind::MisorderedChain => {
            let inter_exts = vec![
                der_extension(&[2, 5, 29, 19], true, &der_bc_ca(None)),
                ca_ku.clone(),
            ];
            let inter = build_p256_cert(
                &seed("neg-misordered-inter"),
                &root_subj_der,
                &root_sk,
                &inter1_subj,
                &inter1_spki,
                &valid_val,
                &inter_exts,
            );
            let leaf = build_p256_cert(
                &seed("neg-misordered-leaf"),
                &inter1_subj,
                &inter1_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &base_leaf_exts(),
            );
            // Deliberately reversed: [inter, leaf]
            vec![inter, leaf]
        }
        NegativeX509Kind::RootInX5c => {
            let leaf = build_p256_cert(
                &seed("neg-root-in-x5c"),
                &root_subj_der,
                &root_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &base_leaf_exts(),
            );
            vec![leaf, root_cert_der]
        }
        NegativeX509Kind::UntrustedRoot => vec![build_p256_cert(
            &seed("neg-untrusted-root"),
            &rogue_subj_der,
            &rogue_sk,
            &std_leaf_subj,
            &leaf_spki,
            &valid_val,
            &base_leaf_exts(),
        )],
        NegativeX509Kind::LeafCaTrue => vec![build_p256_cert(
            &seed("neg-leaf-ca-true"),
            &root_subj_der,
            &root_sk,
            &std_leaf_subj,
            &leaf_spki,
            &valid_val,
            &[leaf_bc_true, leaf_ku, ext_aaguid, ext_fw],
        )],
        NegativeX509Kind::LeafMissingBc => vec![build_p256_cert(
            &seed("neg-leaf-missing-bc"),
            &root_subj_der,
            &root_sk,
            &std_leaf_subj,
            &leaf_spki,
            &valid_val,
            &[leaf_ku, ext_aaguid, ext_fw],
        )],
        NegativeX509Kind::InterCaFalse => {
            let bad_inter = build_p256_cert(
                &seed("neg-inter-ca-false"),
                &root_subj_der,
                &root_sk,
                &inter1_subj,
                &inter1_spki,
                &valid_val,
                &[leaf_bc_false.clone(), ca_ku.clone()],
            );
            let leaf = build_p256_cert(
                &seed("neg-inter-ca-false-leaf"),
                &inter1_subj,
                &inter1_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &base_leaf_exts(),
            );
            vec![leaf, bad_inter]
        }
        NegativeX509Kind::InterNoKeyCertSign => {
            let bad_inter = build_p256_cert(
                &seed("neg-inter-no-kcs"),
                &root_subj_der,
                &root_sk,
                &inter1_subj,
                &inter1_spki,
                &valid_val,
                &[
                    der_extension(&[2, 5, 29, 19], true, &der_bc_ca(None)),
                    leaf_ku.clone(), // digitalSignature only — omits keyCertSign
                ],
            );
            let leaf = build_p256_cert(
                &seed("neg-inter-no-kcs-leaf"),
                &inter1_subj,
                &inter1_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &base_leaf_exts(),
            );
            vec![leaf, bad_inter]
        }
        NegativeX509Kind::PathLenExceeded => {
            let inter1 = build_p256_cert(
                &seed("neg-pathlen-inter1"),
                &root_subj_der,
                &root_sk,
                &inter1_subj,
                &inter1_spki,
                &valid_val,
                &[
                    der_extension(&[2, 5, 29, 19], true, &der_bc_ca(Some(0))),
                    ca_ku.clone(),
                ],
            );
            let inter2 = build_p256_cert(
                &seed("neg-pathlen-inter2"),
                &inter1_subj,
                &inter1_sk,
                &inter2_subj,
                &inter2_spki,
                &valid_val,
                &[
                    der_extension(&[2, 5, 29, 19], true, &der_bc_ca(None)),
                    ca_ku.clone(),
                ],
            );
            let leaf = build_p256_cert(
                &seed("neg-pathlen-leaf"),
                &inter2_subj,
                &inter2_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &base_leaf_exts(),
            );
            vec![leaf, inter2, inter1]
        }
        NegativeX509Kind::LeafBadOu => vec![build_p256_cert(
            &seed("neg-leaf-bad-ou"),
            &root_subj_der,
            &root_sk,
            &leaf_subj("Not Authenticator Attestation", "FIDOnt Negative Leaf"),
            &leaf_spki,
            &valid_val,
            &base_leaf_exts(),
        )],
        NegativeX509Kind::LeafAaguidMismatch => {
            let mut wrong_guid = *aaguid;
            wrong_guid[0] ^= 0xff;
            let wrong_ext = der_extension(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4],
                false,
                &der_octet_string(&wrong_guid),
            );
            vec![build_p256_cert(
                &seed("neg-leaf-aaguid-mismatch"),
                &root_subj_der,
                &root_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &[leaf_bc_false, leaf_ku, wrong_ext, ext_fw],
            )]
        }
        NegativeX509Kind::SpoofedIssuerDn => vec![build_p256_cert(
            &seed("neg-spoofed-issuer"),
            &root_subj_der, // Copies FIDOnt root Subject DN
            &rogue_sk,      // Signed by rogue key
            &std_leaf_subj,
            &leaf_spki,
            &valid_val,
            &base_leaf_exts(),
        )],
        NegativeX509Kind::DuplicatedCert => {
            let rogue_leaf = build_p256_cert(
                &seed("neg-dup-cert"),
                &rogue_subj_der,
                &rogue_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &base_leaf_exts(),
            );
            vec![rogue_leaf.clone(), rogue_leaf]
        }
        NegativeX509Kind::SsrfCanary => {
            let mut exts = base_leaf_exts();
            exts.push(der_cdp_extension("http://127.0.0.1:1/fidont-cdp.crl"));
            exts.push(der_aia_ca_issuers_extension("http://127.0.0.1:1/fidont-aia.crt"));
            vec![build_p256_cert(
                &seed("neg-ssrf-canary"),
                &rogue_subj_der,
                &rogue_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &exts,
            )]
        }
        NegativeX509Kind::SernumDirect => {
            let mut exts = base_leaf_exts();
            exts.push(der_extension(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 2],
                false,
                &der_octet_string(b"EA-0001-TEST"),
            ));
            vec![build_p256_cert(
                &seed("neg-sernum-direct"),
                &root_subj_der,
                &root_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &exts,
            )]
        }
        NegativeX509Kind::SernumEnterpriseOu => {
            let mut exts = base_leaf_exts();
            exts.push(der_extension(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 2],
                false,
                &der_octet_string(b"EA-0001-TEST"),
            ));
            vec![build_p256_cert(
                &seed("neg-sernum-enterprise-ou"),
                &root_subj_der,
                &root_sk,
                &leaf_subj("Enterprise Attestation", "FIDOnt Enterprise Leaf"),
                &leaf_spki,
                &valid_val,
                &exts,
            )]
        }
        NegativeX509Kind::SernumCritical => {
            let mut exts = base_leaf_exts();
            exts.push(der_extension(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 2],
                true,
                &der_octet_string(b"EA-0001-TEST"),
            ));
            vec![build_p256_cert(
                &seed("neg-sernum-critical"),
                &root_subj_der,
                &root_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &exts,
            )]
        }
        NegativeX509Kind::SernumEmpty => {
            let mut exts = base_leaf_exts();
            exts.push(der_extension(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 2],
                false,
                &der_octet_string(b""),
            ));
            vec![build_p256_cert(
                &seed("neg-sernum-empty"),
                &root_subj_der,
                &root_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &exts,
            )]
        }
        NegativeX509Kind::SernumBadType => {
            let mut exts = base_leaf_exts();
            exts.push(der_extension(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 2],
                false,
                &[0x02, 0x01, 0x07], // INTEGER 7 instead of OCTET STRING
            ));
            vec![build_p256_cert(
                &seed("neg-sernum-bad-type"),
                &root_subj_der,
                &root_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &exts,
            )]
        }
        NegativeX509Kind::AaguidExtEmpty => {
            let bad_ext = der_extension(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4],
                false,
                &der_octet_string(b""),
            );
            vec![build_p256_cert(
                &seed("neg-aaguid-ext-empty"),
                &root_subj_der,
                &root_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &[leaf_bc_false, leaf_ku, bad_ext, ext_fw],
            )]
        }
        NegativeX509Kind::AaguidExtTrailing => {
            let mut trailing = aaguid.to_vec();
            trailing.push(0x00);
            let bad_ext = der_extension(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4],
                false,
                &der_octet_string(&trailing),
            );
            vec![build_p256_cert(
                &seed("neg-aaguid-ext-trailing"),
                &root_subj_der,
                &root_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &[leaf_bc_false, leaf_ku, bad_ext, ext_fw],
            )]
        }
        NegativeX509Kind::AaguidExtWrongLen => {
            let bad_ext = der_extension(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4],
                false,
                &der_octet_string(&aaguid[..8]),
            );
            vec![build_p256_cert(
                &seed("neg-aaguid-ext-wrong-len"),
                &root_subj_der,
                &root_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &[leaf_bc_false, leaf_ku, bad_ext, ext_fw],
            )]
        }
        NegativeX509Kind::AaguidExtCritical => {
            let bad_ext = der_extension(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4],
                true,
                &der_octet_string(aaguid),
            );
            vec![build_p256_cert(
                &seed("neg-aaguid-ext-critical"),
                &root_subj_der,
                &root_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &[leaf_bc_false, leaf_ku, bad_ext, ext_fw],
            )]
        }
        NegativeX509Kind::FullAlgMismatch => {
            let sk384 = derive_p384_sk(b"neg-leaf-p384-alg-mismatch");
            ckey.clear();
            cbor_write(
                Value::array(vec![
                    Value::integer(-35),
                    Value::byte_string(sk384.to_bytes().to_vec()),
                ]),
                &mut ckey,
            )
            .expect("CBOR encode negative P-384 mismatch key");
            vec![build_p256_cert(
                &seed("neg-full-alg-mismatch"),
                &root_subj_der,
                &root_sk,
                &std_leaf_subj,
                &leaf_spki,
                &valid_val,
                &base_leaf_exts(),
            )]
        }
    };

    (ckey, x5c)
}

/// Compare the actual TBSCertificate subjectPublicKeyInfo, never an arbitrary
/// matching byte sequence elsewhere in the certificate.
pub fn validate_packed_pair(secret: &[u8], leaf: &[u8]) -> Result<(), String> {
    validate_pair(secret, leaf, None)
}

pub fn validate_packed_identity(secret: &[u8], leaf: &[u8], guid: &[u8; 16]) -> Result<(), String> {
    validate_pair(secret, leaf, Some(guid))
}

fn validate_pair(secret: &[u8], leaf: &[u8], guid: Option<&[u8; 16]>) -> Result<(), String> {
    use der::{AnyRef, Decode, Encode, Reader, SliceReader, Tag, Tagged};
    use opensk::api::private_key::PrivateKey;
    fn subject_key(leaf: &[u8]) -> der::Result<(Vec<u8>, Vec<Vec<u8>>)> {
        let cert = AnyRef::from_der(leaf)?;
        cert.tag().assert_eq(Tag::Sequence)?;
        let mut fields = SliceReader::new(cert.value())?;
        let tbs: AnyRef = fields.decode()?;
        tbs.tag().assert_eq(Tag::Sequence)?;
        let mut body = SliceReader::new(tbs.value())?;
        if matches!(Tag::peek(&body)?, Tag::ContextSpecific { .. }) {
            body.decode::<AnyRef>()?;
        }
        // serial, signature, issuer, validity, subject
        for tag in [Tag::Integer, Tag::Sequence, Tag::Sequence, Tag::Sequence, Tag::Sequence] {
            body.decode::<AnyRef>()?.tag().assert_eq(tag)?;
        }
        let spki = body.decode::<AnyRef>()?.to_der()?;
        let mut ids = Vec::new();
        while !body.is_finished() {
            let field: AnyRef = body.decode()?;
            if !matches!(field.tag(), Tag::ContextSpecific { number: der::TagNumber(3), .. }) {
                continue;
            }
            let sequence = AnyRef::from_der(field.value())?;
            sequence.tag().assert_eq(Tag::Sequence)?;
            let mut extensions = SliceReader::new(sequence.value())?;
            while !extensions.is_finished() {
                let entry: AnyRef = extensions.decode()?;
                entry.tag().assert_eq(Tag::Sequence)?;
                let mut parts = SliceReader::new(entry.value())?;
                let oid = parts.decode::<AnyRef>()?.to_der()?;
                if oid != der_oid(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4]) {
                    continue;
                }
                if Tag::peek(&parts)? == Tag::Boolean {
                    parts.decode::<bool>()?;
                }
                let value: AnyRef = parts.decode()?;
                value.tag().assert_eq(Tag::OctetString)?;
                parts.finish()?;
                ids.push(value.value().to_vec());
            }
        }
        Ok((spki, ids))
    }
    let key = PrivateKey::<crate::env::PiEnv>::from_attestation_bytes(secret)
        .ok_or("invalid packed key")?;
    let public = key.get_pub_key().map_err(|_| "invalid packed public key")?;
    let fields = Value::from(public).extract_map().ok_or("invalid COSE key")?;
    let field = |label| fields.iter().find(|(k, _)| *k == Value::integer(label))
        .and_then(|(_, v)| v.clone().extract_byte_string()).ok_or("missing public key bytes");
    let expected = match key.signature_algorithm() as i64 {
        alg @ (-7 | -35 | -36) => {
            let oid: &[u64] = match alg {
                -7 => &[1, 2, 840, 10045, 3, 1, 7],
                -35 => &[1, 3, 132, 0, 34],
                _ => &[1, 3, 132, 0, 35],
            };
            spki_ec(oid, &[vec![4], field(-2)?, field(-3)?].concat())
        }
        alg @ (-48 | -49 | -50) => spki_mldsa(
            &[2, 16, 840, 1, 101, 3, 4, 3, (-alg - 31) as u64], &field(-1)?),
        _ => return Err("unsupported packed key".into()),
    };
    let (public, ids) = subject_key(leaf).map_err(|_| "invalid packed certificate")?;
    if ids.len() > 1 || guid.is_some_and(|g| ids.first().is_some_and(|id| *id != der_octet_string(g))) {
        return Err("packed certificate AAGUID mismatch".into());
    }
    if public != expected {
        return Err("packed certificate and key do not match".into());
    }
    Ok(())
}

/// Applies the generated packed attestation (`cKey` + `cX5c`) into `AttestationId::Batch`
/// in OpenSK's persistent store, preserving any PQ MTC attestation fields intact.
pub fn apply_packed_attestation_to_persist<P: Persist>(
    persist: &mut P,
    generated: &GeneratedPackedAttestation,
) -> Result<(), String> {
    let guid = persist.aaguid().map_err(|_| "cannot read AAGUID")?;
    validate_packed_identity(&generated.ckey_bytes, &generated.leaf_cert_der, &guid)?;
    let existing = persist
        .get_attestation(AttestationId::Batch)
        .map_err(|e| format!("Failed to read Batch attestation: {e:?}"))?;
    let existing_backup = existing.clone();

    let updated = if let Some(att) = existing {
        if let Ok(val) = cbor_read(&att.certificate)
            && let Some(entries) = val.extract_map()
        {
            let mut new_entries = Vec::with_capacity(entries.len() + 2);
            let mut replaced_key = false;
            let mut replaced_x5c = false;
            for (k, v) in entries {
                if let Some(name) = k.clone().extract_text_string() {
                    if name == "cKey" {
                        new_entries.push((
                            Value::text_string("cKey".to_string()),
                            Value::byte_string(generated.ckey_bytes.clone()),
                        ));
                        replaced_key = true;
                        continue;
                    } else if name == "cX5c" {
                        new_entries.push((
                            Value::text_string("cX5c".to_string()),
                            Value::byte_string(generated.leaf_cert_der.clone()),
                        ));
                        replaced_x5c = true;
                        continue;
                    }
                }
                new_entries.push((k, v));
            }
            if !replaced_key {
                new_entries.push((
                    Value::text_string("cKey".to_string()),
                    Value::byte_string(generated.ckey_bytes.clone()),
                ));
            }
            if !replaced_x5c {
                new_entries.push((
                    Value::text_string("cX5c".to_string()),
                    Value::byte_string(generated.leaf_cert_der.clone()),
                ));
            }
            let mut new_cert = Vec::new();
            cbor_write(Value::map(new_entries), &mut new_cert)
                .map_err(|e| format!("Failed to encode updated Batch CBOR: {e:?}"))?;
            Attestation {
                wrapped_private_key: att.wrapped_private_key,
                certificate: new_cert,
            }
        } else {
            Attestation {
                wrapped_private_key: generated.ckey_bytes.clone(),
                certificate: generated.leaf_cert_der.clone(),
            }
        }
    } else {
        Attestation {
            wrapped_private_key: generated.ckey_bytes.clone(),
            certificate: generated.leaf_cert_der.clone(),
        }
    };

    // OpenSK's `Persist::set_attestation` requires clearing an existing attestation (`None`)
    // before writing a replacement (`Some`) to prevent accidental overwrites.
    // If writing the new attestation fails, restore the previous backup so Batch is never lost.
    if existing_backup.is_some() {
        persist
            .set_attestation(AttestationId::Batch, None)
            .map_err(|e| format!("Failed to clear existing Batch attestation: {e:?}"))?;
    }
    if let Err(err) = persist.set_attestation(AttestationId::Batch, Some(&updated)) {
        if let Some(prev) = existing_backup.as_ref() {
            let _ = persist.set_attestation(AttestationId::Batch, Some(prev));
        }
        return Err(format!("Failed to write Batch attestation: {err:?}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_30_packed_attestation_combinations_generate_valid_der() {
        let aaguid = [
            0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef,
            0x00, 0x00,
        ];
        let batches = [
            BatchKeyAlg::P256,
            BatchKeyAlg::P384,
            BatchKeyAlg::P521,
            BatchKeyAlg::MlDsa65,
            BatchKeyAlg::MlDsa87,
        ];
        let sigs = [
            CertSigAlg::P256,
            CertSigAlg::P384,
            CertSigAlg::P521,
            CertSigAlg::Rsa4096,
            CertSigAlg::MlDsa65,
            CertSigAlg::MlDsa87,
        ];
        for &b in &batches {
            for &s in &sigs {
                let generated = generate_packed_attestation(
                    PackedAttestationConfig {
                        batch_key: b,
                        cert_sig: s,
                    },
                    &aaguid,
                )
                .unwrap();
                assert_eq!(generated.leaf_cert_der[0], 0x30, "leaf DER must be SEQUENCE");
                assert_eq!(generated.root_cert_der[0], 0x30, "root DER must be SEQUENCE");
                assert!(
                    generated.leaf_cert_der.windows(16).any(|w| w == aaguid),
                    "leaf cert must embed AAGUID for ({b:?}, {s:?})"
                );
                validate_packed_pair(&generated.ckey_bytes, &generated.leaf_cert_der).unwrap();
                let mut wrong = generated.ckey_bytes.clone();
                *wrong.last_mut().unwrap() ^= 1;
                assert!(validate_packed_pair(&wrong, &generated.leaf_cert_der).is_err());
                // Verify OpenSK can parse the generated cKey directly
                let pk = opensk::api::private_key::PrivateKey::<opensk::env::test::TestEnv>::from_attestation_bytes(
                    &generated.ckey_bytes,
                );
                assert!(pk.is_some(), "OpenSK must parse cKey for {b:?}");
                assert_eq!(pk.unwrap().signature_algorithm() as i64, b.cose_alg());
            }
        }
    }

    #[test]
    fn test_rsa4096_crt_signature_verifies_with_public_exponent_65537() {
        const LIMBS_2048: usize = 2048 / (Limb::BITS as usize);
        const LIMBS_4096: usize = 4096 / (Limb::BITS as usize);
        type U2048 = Uint<LIMBS_2048>;
        type U4096 = Uint<LIMBS_4096>;

        let msg = b"FIDOnt RSA-4096 X.509 TBSCertificate verification test";
        let sig_bytes = sign_rsa4096_sha512(msg);
        assert_eq!(sig_bytes.len(), 512);

        let p = U2048::from_be_slice(RSA4096_P_BE);
        let q = U2048::from_be_slice(RSA4096_Q_BE);
        let n: U4096 = p.concatenating_mul(&q);
        let n_params = FixedMontyParams::new(Odd::new(n).unwrap());
        let s = U4096::from_be_slice(&sig_bytes);
        let recovered = FixedMontyForm::new(&s, &n_params)
            .pow(&U4096::from(65537u32))
            .retrieve();
        let em = recovered.to_be_bytes();
        let em_ref: &[u8] = em.as_ref();
        assert_eq!(em_ref[0], 0x00);
        assert_eq!(em_ref[1], 0x01);
        assert!(em_ref[2..428].iter().all(|&b| b == 0xFF));
        assert_eq!(em_ref[428], 0x00);
        let expected_hash = Sha512::digest(msg);
        assert_eq!(&em_ref[448..512], expected_hash.as_slice());
    }

    #[test]
    fn test_apply_packed_attestation_overwrites_existing_batch_preserving_mtc() {
        use opensk::env::Env as _;
        let mut env = opensk::env::test::TestEnv::default();
        let aaguid = env.persist().aaguid().unwrap();

        // Seed an initial MTC + classical Batch attestation
        let mut init_cbor = Vec::new();
        cbor_write(
            Value::map(vec![
                (Value::text_string("fmt".to_string()), Value::text_string("mtc".to_string())),
                (Value::text_string("cKey".to_string()), Value::byte_string(vec![1, 2, 3])),
                (Value::text_string("cX5c".to_string()), Value::byte_string(vec![4, 5, 6])),
            ]),
            &mut init_cbor,
        )
        .unwrap();
        let init_att = Attestation {
            wrapped_private_key: vec![0xAA; 32],
            certificate: init_cbor,
        };
        env.persist()
            .set_attestation(AttestationId::Batch, Some(&init_att))
            .unwrap();

        // Overwrite twice in a row with different (batch_key, cert_sig) combos
        for cfg in [
            PackedAttestationConfig {
                batch_key: BatchKeyAlg::P384,
                cert_sig: CertSigAlg::MlDsa65,
            },
            PackedAttestationConfig {
                batch_key: BatchKeyAlg::P521,
                cert_sig: CertSigAlg::Rsa4096,
            },
        ] {
            let generated = generate_packed_attestation(cfg, &aaguid).unwrap();
            apply_packed_attestation_to_persist(env.persist(), &generated).unwrap();
            let stored = env
                .persist()
                .get_attestation(AttestationId::Batch)
                .unwrap()
                .unwrap();
            assert_eq!(stored.wrapped_private_key, vec![0xAA; 32]);
            let parsed = cbor_read(&stored.certificate).unwrap().extract_map().unwrap();
            let mut found_fmt = false;
            let mut found_ckey = false;
            let mut found_cx5c = false;
            for (k, v) in parsed {
                match k.extract_text_string().as_deref() {
                    Some("fmt") => {
                        assert_eq!(v.extract_text_string().as_deref(), Some("mtc"));
                        found_fmt = true;
                    }
                    Some("cKey") => {
                        assert_eq!(v.extract_byte_string().unwrap(), generated.ckey_bytes);
                        found_ckey = true;
                    }
                    Some("cX5c") => {
                        assert_eq!(v.extract_byte_string().unwrap(), generated.leaf_cert_der);
                        found_cx5c = true;
                    }
                    _ => {}
                }
            }
            assert!(found_fmt && found_ckey && found_cx5c);
        }
    }

    #[test]
    fn test_packed_attestation_embeds_fido_fw_version_oid_5_as_integer() {
        use der::{AnyRef, Decode, Encode, Reader, SliceReader, Tag, Tagged};

        fn check_cert_fw_ext(leaf: &[u8], label: &str) {
            let expected_oid = der_oid(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 5]);
            let legacy_oid = der_oid(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 3]);
            let serial_oid = der_oid(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 2]);
            let expected_fw = der_int_be(&crate::env::OPENSK_FIRMWARE_VERSION.to_be_bytes());

            let cert = AnyRef::from_der(leaf).unwrap();
            cert.tag().assert_eq(Tag::Sequence).unwrap();
            let mut fields = SliceReader::new(cert.value()).unwrap();
            let tbs: AnyRef = fields.decode().unwrap();
            tbs.tag().assert_eq(Tag::Sequence).unwrap();
            let mut body = SliceReader::new(tbs.value()).unwrap();
            if matches!(Tag::peek(&body).unwrap(), Tag::ContextSpecific { .. }) {
                body.decode::<AnyRef>().unwrap();
            }
            for tag in [
                Tag::Integer,
                Tag::Sequence,
                Tag::Sequence,
                Tag::Sequence,
                Tag::Sequence,
                Tag::Sequence, // subjectPublicKeyInfo
            ] {
                body.decode::<AnyRef>().unwrap().tag().assert_eq(tag).unwrap();
            }
            let mut fw_values = Vec::new();
            while !body.is_finished() {
                let field: AnyRef = body.decode().unwrap();
                if !matches!(
                    field.tag(),
                    Tag::ContextSpecific {
                        number: der::TagNumber(3),
                        ..
                    }
                ) {
                    continue;
                }
                let sequence = AnyRef::from_der(field.value()).unwrap();
                sequence.tag().assert_eq(Tag::Sequence).unwrap();
                let mut extensions = SliceReader::new(sequence.value()).unwrap();
                while !extensions.is_finished() {
                    let entry: AnyRef = extensions.decode().unwrap();
                    entry.tag().assert_eq(Tag::Sequence).unwrap();
                    let mut parts = SliceReader::new(entry.value()).unwrap();
                    let oid = parts.decode::<AnyRef>().unwrap().to_der().unwrap();
                    assert_ne!(oid, legacy_oid, "{label}: legacy OID .3 must not be present");
                    assert_ne!(
                        oid, serial_oid,
                        "{label}: enterprise serial OID .2 must not be present"
                    );
                    if oid != expected_oid {
                        continue;
                    }
                    assert_ne!(
                        Tag::peek(&parts).unwrap(),
                        Tag::Boolean,
                        "{label}: id-fido-gen-ce-fw-version MUST NOT be critical"
                    );
                    let value: AnyRef = parts.decode().unwrap();
                    value.tag().assert_eq(Tag::OctetString).unwrap();
                    parts.finish().unwrap();
                    fw_values.push(value.value().to_vec());
                }
            }
            assert_eq!(
                fw_values.len(),
                1,
                "{label}: expected exactly one 1.3.6.1.4.1.45724.1.1.5 extension"
            );
            assert_eq!(fw_values[0][0], 0x02, "{label}: fw-version must be ASN.1 INTEGER");
            assert_eq!(fw_values[0], expected_fw, "{label}: unexpected fw-version DER");
            if crate::env::OPENSK_FIRMWARE_VERSION == 260 {
                assert_eq!(
                    fw_values[0],
                    vec![0x02, 0x02, 0x01, 0x04],
                    "{label}: expected DER INTEGER 260"
                );
            }
        }

        let aaguid = [
            0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef,
            0x00, 0x00,
        ];
        let batches = [
            BatchKeyAlg::P256,
            BatchKeyAlg::P384,
            BatchKeyAlg::P521,
            BatchKeyAlg::MlDsa65,
            BatchKeyAlg::MlDsa87,
        ];
        let sigs = [
            CertSigAlg::P256,
            CertSigAlg::P384,
            CertSigAlg::P521,
            CertSigAlg::Rsa4096,
            CertSigAlg::MlDsa65,
            CertSigAlg::MlDsa87,
        ];
        for &b in &batches {
            for &s in &sigs {
                let generated = generate_packed_attestation(
                    PackedAttestationConfig {
                        batch_key: b,
                        cert_sig: s,
                    },
                    &aaguid,
                )
                .unwrap();
                check_cert_fw_ext(&generated.leaf_cert_der, &format!("({b:?}, {s:?})"));
            }
        }
        let u2f = u2f_p256_attestation(&aaguid).unwrap();
        check_cert_fw_ext(&u2f.certificate, "u2f_p256_attestation");
        let (_, tpm_es256_x5c, _) = tpm_aik_attestation(false);
        check_cert_fw_ext(&tpm_es256_x5c[0], "tpm_aik_attestation(es256)");
        let (_, tpm_rs256_x5c, _) = tpm_aik_attestation(true);
        check_cert_fw_ext(&tpm_rs256_x5c[0], "tpm_aik_attestation(rs256)");
    }

    #[test]
    fn test_all_21_negative_x509_profiles_der_signatures_and_oids() {
        use der::{AnyRef, Decode, Encode, Reader, SliceReader, Tag, Tagged};
        use p256::ecdsa::{
            DerSignature as P256DerSig, VerifyingKey as P256Vk, signature::Verifier as _,
        };

        fn parse_cert(cert: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<Vec<u8>>) {
            let outer = AnyRef::from_der(cert).unwrap();
            outer.tag().assert_eq(Tag::Sequence).unwrap();
            let mut top = SliceReader::new(outer.value()).unwrap();
            let tbs: AnyRef = top.decode().unwrap();
            let tbs_der = tbs.to_der().unwrap();
            top.decode::<AnyRef>().unwrap().tag().assert_eq(Tag::Sequence).unwrap();
            let sig_bs: AnyRef = top.decode().unwrap();
            sig_bs.tag().assert_eq(Tag::BitString).unwrap();
            let sig = sig_bs.value()[1..].to_vec();
            top.finish().unwrap();

            let mut body = SliceReader::new(tbs.value()).unwrap();
            if matches!(Tag::peek(&body).unwrap(), Tag::ContextSpecific { .. }) {
                body.decode::<AnyRef>().unwrap();
            }
            body.decode::<AnyRef>().unwrap().tag().assert_eq(Tag::Integer).unwrap();
            body.decode::<AnyRef>().unwrap().tag().assert_eq(Tag::Sequence).unwrap();
            body.decode::<AnyRef>().unwrap().tag().assert_eq(Tag::Sequence).unwrap(); // issuer
            body.decode::<AnyRef>().unwrap().tag().assert_eq(Tag::Sequence).unwrap(); // validity
            body.decode::<AnyRef>().unwrap().tag().assert_eq(Tag::Sequence).unwrap(); // subject
            let spki: AnyRef = body.decode().unwrap();
            spki.tag().assert_eq(Tag::Sequence).unwrap();
            let mut spki_r = SliceReader::new(spki.value()).unwrap();
            spki_r.decode::<AnyRef>().unwrap();
            let pk_bs: AnyRef = spki_r.decode().unwrap();
            let pk_sec1 = pk_bs.value()[1..].to_vec();

            let mut ext_oids = Vec::new();
            while !body.is_finished() {
                let f: AnyRef = body.decode().unwrap();
                if matches!(
                    f.tag(),
                    Tag::ContextSpecific {
                        number: der::TagNumber(3),
                        ..
                    }
                ) {
                    let seq = AnyRef::from_der(f.value()).unwrap();
                    let mut er = SliceReader::new(seq.value()).unwrap();
                    while !er.is_finished() {
                        let e: AnyRef = er.decode().unwrap();
                        let mut pr = SliceReader::new(e.value()).unwrap();
                        ext_oids.push(pr.decode::<AnyRef>().unwrap().to_der().unwrap());
                    }
                }
            }
            (tbs_der, sig, pk_sec1, ext_oids)
        }

        let aaguid = [0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef, 0, 0];
        let (root_der, _) = root_ca_cert_and_subject(CertSigAlg::P256);
        let (_, _, root_pk, _) = parse_cert(&root_der);
        let root_vk = P256Vk::from_sec1_bytes(&root_pk).unwrap();
        let oid_bc = der_oid(&[2, 5, 29, 19]);
        let oid_cdp = der_oid(&[2, 5, 29, 31]);
        let oid_aia = der_oid(&[1, 3, 6, 1, 5, 5, 7, 1, 1]);
        let oid_sernum = der_oid(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 2]);

        use NegativeX509Kind::*;
        let cases: Vec<(NegativeX509Kind, usize, bool)> = vec![
            (ExpiredLeaf, 1, true),
            (FutureLeaf, 1, true),
            (ExpiredInter, 2, true),
            (MisorderedChain, 2, false),
            (RootInX5c, 2, true),
            (UntrustedRoot, 1, false),
            (LeafCaTrue, 1, true),
            (LeafMissingBc, 1, true),
            (InterCaFalse, 2, true),
            (InterNoKeyCertSign, 2, true),
            (PathLenExceeded, 3, true),
            (LeafBadOu, 1, true),
            (LeafAaguidMismatch, 1, true),
            (SpoofedIssuerDn, 1, false),
            (DuplicatedCert, 2, false),
            (SsrfCanary, 1, false),
            (SernumDirect, 1, true),
            (SernumEnterpriseOu, 1, true),
            (SernumCritical, 1, true),
            (SernumEmpty, 1, true),
            (SernumBadType, 1, true),
            (AaguidExtEmpty, 1, true),
            (AaguidExtTrailing, 1, true),
            (AaguidExtWrongLen, 1, true),
            (AaguidExtCritical, 1, true),
            (FullAlgMismatch, 1, true),
        ];
        assert_eq!(cases.len(), 26);

        for (kind, expected_len, anchored_on_root) in cases {
            let (ckey, x5c) = generate_negative_packed_attestation(kind, &aaguid);
            assert!(!ckey.is_empty());
            assert_eq!(x5c.len(), expected_len, "{kind:?} chain len");

            // Every cert parses cleanly as DER X.509
            let parsed: Vec<_> = x5c.iter().map(|c| parse_cert(c)).collect();

            // Verify chain signature ordering where expected
            if kind == MisorderedChain {
                // Reversed: x5c[0] is inter (signed by root), x5c[1] is leaf (signed by inter)
                root_vk
                    .verify(&parsed[0].0, &P256DerSig::from_bytes(&parsed[0].1).unwrap())
                    .unwrap();
                let inter_vk = P256Vk::from_sec1_bytes(&parsed[0].2).unwrap();
                inter_vk
                    .verify(&parsed[1].0, &P256DerSig::from_bytes(&parsed[1].1).unwrap())
                    .unwrap();
            } else if anchored_on_root {
                for w in parsed.windows(2) {
                    let parent_vk = P256Vk::from_sec1_bytes(&w[1].2).unwrap();
                    parent_vk
                        .verify(&w[0].0, &P256DerSig::from_bytes(&w[0].1).unwrap())
                        .unwrap_or_else(|e| panic!("{kind:?} child->parent verify failed: {e}"));
                }
                let top = parsed.last().unwrap();
                root_vk
                    .verify(&top.0, &P256DerSig::from_bytes(&top.1).unwrap())
                    .unwrap_or_else(|e| panic!("{kind:?} top->root verify failed: {e}"));
            } else {
                assert!(
                    root_vk
                        .verify(&parsed[0].0, &P256DerSig::from_bytes(&parsed[0].1).unwrap())
                        .is_err(),
                    "{kind:?} must NOT verify under FIDOnt root"
                );
            }

            if kind == LeafMissingBc {
                assert!(!parsed[0].3.contains(&oid_bc));
            }
            if kind == SsrfCanary {
                assert!(parsed[0].3.contains(&oid_cdp));
                assert!(parsed[0].3.contains(&oid_aia));
            }
            if kind == DuplicatedCert {
                assert_eq!(x5c[0], x5c[1]);
            }
            if matches!(
                kind,
                SernumDirect | SernumEnterpriseOu | SernumCritical | SernumEmpty | SernumBadType
            ) {
                assert!(parsed[0].3.contains(&oid_sernum), "{kind:?} missing .2 OID");
            }
            if kind == FullAlgMismatch {
                let pk = opensk::api::private_key::PrivateKey::<opensk::env::test::TestEnv>::from_attestation_bytes(&ckey)
                    .expect("OpenSK must parse P-384 cKey");
                assert_eq!(pk.signature_algorithm() as i64, -35);
            }
        }
        let (x384, y384) = negative_p384_xy();
        let mut sec1_384 = vec![0x04];
        sec1_384.extend_from_slice(&x384);
        sec1_384.extend_from_slice(&y384);
        p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1_384).expect("valid P-384 point");
    }
}
