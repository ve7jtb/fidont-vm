//! Classical (`SCP11b` `ECDSA-P256`) and Experimental Post-Quantum / Hybrid (`EXP-GP-KEM`
//! `ML-DSA-65`/`87` & Composite `ML-DSA-65 + ECDSA-P256`) X.509v3 DER certificate generation,
//! verification (supporting both direct `0x30` DER and `7F21`-wrapped `BF21` stores),
//! and persistent Security Domain key material management.

use crate::scp::constants::{kvn, oid};
use ml_dsa::{
    EncodedVerifyingKey, KeyExport as _, MlDsa65, MlDsa87, Signature as MlSignature, Signer as _,
    SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem1024, MlKem768, Seed as KemSeed};
use p256::SecretKey as P256SecretKey;
use p256::ecdsa::{
    Signature as EcdsaSig, SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey,
    signature::Verifier as _,
};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use rand::rngs::OsRng;
use rand_core::RngCore;
use std::fs;
use std::io;
use std::path::Path;

const SCP_KEY_MAGIC: &[u8; 8] = b"FSCPKEY1";
const SCP_KEY_BLOB_LEN: usize = 8 + 32 + 32 + 32 + 64 + 32 + 32 + 32 + 64 + 32;

/// Identifies an active or requested Secure Channel cryptographic suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScpSuite {
    /// Normative GlobalPlatform `SCP11b` (`P-256` `ECKA` + `ECDSA-P256` X.509v3 cert).
    Scp11bP256,
    /// Experimental GP-style Pure PQC Level 3 (`ML-KEM-768` + `ML-DSA-65` X.509v3 cert).
    ExpGpKem768,
    /// Experimental GP-style Hybrid `PQ/T` (`P-256` + `ML-KEM-768` + Composite `ML-DSA-65 + ES256` cert).
    ExpGpKemHybridP256MlKem768,
    /// Experimental GP-style Pure PQC Level 5 (`ML-KEM-1024` + `ML-DSA-87` X.509v3 cert).
    ExpGpKem1024,
}

impl ScpSuite {
    pub fn kvn(self) -> u8 {
        match self {
            ScpSuite::Scp11bP256 => kvn::SCP11B_P256,
            ScpSuite::ExpGpKem768 => kvn::EXP_GP_KEM_MLKEM768,
            ScpSuite::ExpGpKemHybridP256MlKem768 => kvn::EXP_GP_KEM_HYBRID_P256_MLKEM768,
            ScpSuite::ExpGpKem1024 => kvn::EXP_GP_KEM_MLKEM1024,
        }
    }

    pub fn kid(self) -> u8 {
        match self {
            ScpSuite::Scp11bP256 => kvn::KID_SCP11B_ECKA,
            _ => kvn::KID_EXP_GP_KEM,
        }
    }

    pub fn from_kid_kvn(kid: Option<u8>, kvn_val: u8) -> Option<Self> {
        match (kid, kvn_val) {
            (_, kvn::EXP_GP_KEM_MLKEM768) => Some(ScpSuite::ExpGpKem768),
            (_, kvn::EXP_GP_KEM_HYBRID_P256_MLKEM768) => {
                Some(ScpSuite::ExpGpKemHybridP256MlKem768)
            }
            (_, kvn::EXP_GP_KEM_MLKEM1024) => Some(ScpSuite::ExpGpKem1024),
            (_, kvn::SCP11B_P256) => Some(ScpSuite::Scp11bP256),
            // Standard SCP11b clients (e.g. yubikit) pass KID=0x13 with KVN=0x00 (default) or 0x01/0x03
            (Some(kvn::KID_SCP11B_ECKA), 0x00 | 0x01 | 0x03) => Some(ScpSuite::Scp11bP256),
            (None, 0x00) => Some(ScpSuite::Scp11bP256),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ScpSuite::Scp11bP256 => "SCP11b (P-256)",
            ScpSuite::ExpGpKem768 => "EXP-GP-KEM (ML-KEM-768 + ML-DSA-65)",
            ScpSuite::ExpGpKemHybridP256MlKem768 => "EXP-GP-KEM-Hybrid (P-256 + ML-KEM-768)",
            ScpSuite::ExpGpKem1024 => "EXP-GP-KEM (ML-KEM-1024 + ML-DSA-87)",
        }
    }

    pub fn is_pqc(self) -> bool {
        !matches!(self, ScpSuite::Scp11bP256)
    }
}

/// Compact deterministic seeds persisted to `/var/lib/fidont/scp_keys.bin` (separate from FIDO attestation).
#[derive(Clone)]
pub struct ScpKeySeeds {
    pub ca_p256: [u8; 32],
    pub sd_p256_scp11: [u8; 32],
    pub ca_mldsa65: [u8; 32],
    pub sd_mlkem768: [u8; 64],
    pub ca_hybrid_p256: [u8; 32],
    pub sd_hybrid_p256: [u8; 32],
    pub ca_mldsa87: [u8; 32],
    pub sd_mlkem1024: [u8; 64],
    pub sd_hybrid_kem_xor: [u8; 32],
}

impl ScpKeySeeds {
    pub fn random() -> Self {
        let mut s = Self {
            ca_p256: sample_valid_p256_scalar(),
            sd_p256_scp11: sample_valid_p256_scalar(),
            ca_mldsa65: [0; 32],
            sd_mlkem768: [0; 64],
            ca_hybrid_p256: sample_valid_p256_scalar(),
            sd_hybrid_p256: sample_valid_p256_scalar(),
            ca_mldsa87: [0; 32],
            sd_mlkem1024: [0; 64],
            sd_hybrid_kem_xor: [0; 32],
        };
        OsRng.fill_bytes(&mut s.ca_mldsa65);
        OsRng.fill_bytes(&mut s.sd_mlkem768);
        OsRng.fill_bytes(&mut s.ca_mldsa87);
        OsRng.fill_bytes(&mut s.sd_mlkem1024);
        OsRng.fill_bytes(&mut s.sd_hybrid_kem_xor);
        s
    }

    pub fn load_existing(path: &Path) -> io::Result<Self> {
        if !path.symlink_metadata()?.is_file() {
            return Err(io::Error::other("Expected a regular SCP identity file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if path.metadata()?.permissions().mode() & 0o077 != 0 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            }
        }
        Self::from_bytes(&fs::read(path)?)
            .ok_or_else(|| io::Error::other("Invalid SCP identity, restore the original file"))
    }

    pub fn load_or_create(path: Option<&Path>) -> io::Result<Self> {
        if let Some(p) = path
            && p.try_exists()?
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
            }
            let bytes = fs::read(p)?;
            return Self::from_bytes(&bytes).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Corrupted SCP key file at {} ({} bytes); refusing to silently replace",
                        p.display(),
                        bytes.len()
                    ),
                )
            });
        }
        let generated = Self::random();
        if let Some(p) = path {
            use std::io::Write as _;
            crate::publish_private(p, true, |file| {
                file.write_all(&generated.to_bytes())
                    .map_err(|e| e.to_string())
            })
            .map_err(io::Error::other)?;
        }
        Ok(generated)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SCP_KEY_BLOB_LEN);
        out.extend_from_slice(SCP_KEY_MAGIC);
        out.extend_from_slice(&self.ca_p256);
        out.extend_from_slice(&self.sd_p256_scp11);
        out.extend_from_slice(&self.ca_mldsa65);
        out.extend_from_slice(&self.sd_mlkem768);
        out.extend_from_slice(&self.ca_hybrid_p256);
        out.extend_from_slice(&self.sd_hybrid_p256);
        out.extend_from_slice(&self.ca_mldsa87);
        out.extend_from_slice(&self.sd_mlkem1024);
        out.extend_from_slice(&self.sd_hybrid_kem_xor);
        debug_assert_eq!(out.len(), SCP_KEY_BLOB_LEN);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != SCP_KEY_BLOB_LEN || &b[0..8] != SCP_KEY_MAGIC {
            return None;
        }
        let ca_p256: [u8; 32] = b[8..40].try_into().unwrap();
        let sd_p256_scp11: [u8; 32] = b[40..72].try_into().unwrap();
        let ca_mldsa65: [u8; 32] = b[72..104].try_into().unwrap();
        let sd_mlkem768: [u8; 64] = b[104..168].try_into().unwrap();
        let ca_hybrid_p256: [u8; 32] = b[168..200].try_into().unwrap();
        let sd_hybrid_p256: [u8; 32] = b[200..232].try_into().unwrap();
        let ca_mldsa87: [u8; 32] = b[232..264].try_into().unwrap();
        let sd_mlkem1024: [u8; 64] = b[264..328].try_into().unwrap();
        let sd_hybrid_kem_xor: [u8; 32] = b[328..360].try_into().unwrap();

        P256SecretKey::from_slice(&ca_p256).ok()?;
        P256SecretKey::from_slice(&sd_p256_scp11).ok()?;
        P256SecretKey::from_slice(&ca_hybrid_p256).ok()?;
        P256SecretKey::from_slice(&sd_hybrid_p256).ok()?;
        Some(Self {
            ca_p256,
            sd_p256_scp11,
            ca_mldsa65,
            sd_mlkem768,
            ca_hybrid_p256,
            sd_hybrid_p256,
            ca_mldsa87,
            sd_mlkem1024,
            sd_hybrid_kem_xor,
        })
    }
}

fn sample_valid_p256_scalar() -> [u8; 32] {
    loop {
        let mut buf = [0u8; 32];
        OsRng.fill_bytes(&mut buf);
        if P256SecretKey::from_slice(&buf).is_ok() {
            return buf;
        }
    }
}

/// Expanded Security Domain static keypairs and X.509v3 DER certificate chains (`CA || Leaf`).
pub struct ScpProvisionedMaterial {
    pub sd_p256_scp11: P256SecretKey,
    pub sd_mlkem768: DecapsulationKey<MlKem768>,
    pub sd_hybrid_p256: P256SecretKey,
    pub sd_hybrid_mlkem768: DecapsulationKey<MlKem768>,
    pub sd_mlkem1024: DecapsulationKey<MlKem1024>,

    pub ca_cert_scp11b: Vec<u8>,
    pub leaf_cert_scp11b: Vec<u8>,

    pub ca_cert_exp_kem768: Vec<u8>,
    pub leaf_cert_exp_kem768: Vec<u8>,

    pub ca_cert_exp_hybrid: Vec<u8>,
    pub leaf_cert_exp_hybrid: Vec<u8>,

    pub ca_cert_exp_kem1024: Vec<u8>,
    pub leaf_cert_exp_kem1024: Vec<u8>,
}

impl ScpProvisionedMaterial {
    pub fn from_seeds(seeds: &ScpKeySeeds) -> Self {
        // 1. Normative SCP11b (P-256 ECKA signed by ECDSA-P256 CA)
        let ca_ecdsa = EcdsaSigningKey::from_slice(&seeds.ca_p256).expect("valid ca_p256");
        let ca_ecdsa_pub = ca_ecdsa.verifying_key().to_sec1_point(false);
        let sd_p256_scp11 = P256SecretKey::from_slice(&seeds.sd_p256_scp11).expect("valid sd_p256");
        let sd_p256_pub = sd_p256_scp11.public_key().to_sec1_point(false);

        let ca_spki_11b = encode_spki_ec_p256(ca_ecdsa_pub.as_bytes());
        let leaf_spki_11b = encode_spki_ec_p256(sd_p256_pub.as_bytes());
        let ca_cert_scp11b = build_x509_der(
            1,
            "FIDOnt Lab SCP11b Root CA",
            "FIDOnt Lab SCP11b Root CA",
            oid::ECDSA_SHA256,
            &ca_spki_11b,
            true,
            |tbs| {
                let sig: EcdsaSig = ca_ecdsa.sign(tbs);
                sig.to_der().as_bytes().to_vec()
            },
        );
        let leaf_cert_scp11b = build_x509_der(
            2,
            "FIDOnt Lab SCP11b Root CA",
            "FIDOnt SE Static ECKA (SCP11b)",
            oid::ECDSA_SHA256,
            &leaf_spki_11b,
            false,
            |tbs| {
                let sig: EcdsaSig = ca_ecdsa.sign(tbs);
                sig.to_der().as_bytes().to_vec()
            },
        );

        // 2. Experimental EXP-GP-KEM Level 3 (ML-KEM-768 signed by ML-DSA-65 CA)
        let ca_mldsa65 = MlSigningKey::<MlDsa65>::from_seed(&seeds.ca_mldsa65.into());
        let ca_mldsa65_vk = ca_mldsa65.as_ref().to_bytes();
        let kem768_seed: KemSeed = seeds.sd_mlkem768.into();
        let sd_mlkem768 = DecapsulationKey::<MlKem768>::from_seed(kem768_seed);
        let sd_mlkem768_ek = sd_mlkem768.encapsulation_key().to_bytes();

        let ca_spki_768 = encode_spki_oid_only(oid::ML_DSA_65, ca_mldsa65_vk.as_slice());
        let leaf_spki_768 = encode_spki_oid_only(oid::ML_KEM_768, sd_mlkem768_ek.as_slice());
        let ca_cert_exp_kem768 = build_x509_der(
            10,
            "FIDOnt EXP-GP-KEM ML-DSA-65 Root CA",
            "FIDOnt EXP-GP-KEM ML-DSA-65 Root CA",
            oid::ML_DSA_65,
            &ca_spki_768,
            true,
            |tbs| ca_mldsa65.sign(tbs).encode().to_vec(),
        );
        let leaf_cert_exp_kem768 = build_x509_der(
            11,
            "FIDOnt EXP-GP-KEM ML-DSA-65 Root CA",
            "FIDOnt SE ML-KEM-768 (EXP-GP-KEM)",
            oid::ML_DSA_65,
            &leaf_spki_768,
            false,
            |tbs| ca_mldsa65.sign(tbs).encode().to_vec(),
        );

        // 3. Experimental EXP-GP-KEM Hybrid PQ/T (P-256 + ML-KEM-768 signed by Composite CA)
        let ca_hyb_ecdsa = EcdsaSigningKey::from_slice(&seeds.ca_hybrid_p256).expect("valid");
        let ca_hyb_ecdsa_pub = ca_hyb_ecdsa.verifying_key().to_sec1_point(false);
        let sd_hybrid_p256 = P256SecretKey::from_slice(&seeds.sd_hybrid_p256).expect("valid");
        let sd_hyb_p256_pub = sd_hybrid_p256.public_key().to_sec1_point(false);

        let mut hyb_kem_seed_bytes = seeds.sd_mlkem768;
        for i in 0..32 {
            hyb_kem_seed_bytes[i] ^= seeds.sd_hybrid_kem_xor[i];
            hyb_kem_seed_bytes[i + 32] ^= seeds.sd_hybrid_kem_xor[31 - i];
        }
        let sd_hybrid_mlkem768 = DecapsulationKey::<MlKem768>::from_seed(hyb_kem_seed_bytes.into());
        let sd_hyb_kem_ek = sd_hybrid_mlkem768.encapsulation_key().to_bytes();

        let mut ca_hyb_pk = Vec::with_capacity(ca_mldsa65_vk.len() + 65);
        ca_hyb_pk.extend_from_slice(ca_mldsa65_vk.as_slice());
        ca_hyb_pk.extend_from_slice(ca_hyb_ecdsa_pub.as_bytes());
        let ca_spki_hyb = encode_spki_oid_only(oid::COMPOSITE_MLDSA65_ECDSA_P256, &ca_hyb_pk);

        let mut leaf_hyb_pk = Vec::with_capacity(65 + sd_hyb_kem_ek.len());
        leaf_hyb_pk.extend_from_slice(sd_hyb_p256_pub.as_bytes());
        leaf_hyb_pk.extend_from_slice(sd_hyb_kem_ek.as_slice());
        let leaf_spki_hyb = encode_spki_oid_only(oid::HYBRID_P256_MLKEM768, &leaf_hyb_pk);

        let sign_composite = |tbs: &[u8]| -> Vec<u8> {
            let pq_sig = ca_mldsa65.sign(tbs).encode();
            let ec_sig: EcdsaSig = ca_hyb_ecdsa.sign(tbs);
            let ec_der = ec_sig.to_der();
            let mut comp = Vec::with_capacity(pq_sig.len() + ec_der.as_bytes().len());
            comp.extend_from_slice(pq_sig.as_slice());
            comp.extend_from_slice(ec_der.as_bytes());
            comp
        };

        let ca_cert_exp_hybrid = build_x509_der(
            20,
            "FIDOnt EXP-GP-KEM Composite Root CA",
            "FIDOnt EXP-GP-KEM Composite Root CA",
            oid::COMPOSITE_MLDSA65_ECDSA_P256,
            &ca_spki_hyb,
            true,
            sign_composite,
        );
        let leaf_cert_exp_hybrid = build_x509_der(
            21,
            "FIDOnt EXP-GP-KEM Composite Root CA",
            "FIDOnt SE Hybrid P-256+ML-KEM-768 (EXP-GP-KEM)",
            oid::COMPOSITE_MLDSA65_ECDSA_P256,
            &leaf_spki_hyb,
            false,
            sign_composite,
        );

        // 4. Experimental EXP-GP-KEM Level 5 (ML-KEM-1024 signed by ML-DSA-87 CA)
        let ca_mldsa87 = MlSigningKey::<MlDsa87>::from_seed(&seeds.ca_mldsa87.into());
        let ca_mldsa87_vk = ca_mldsa87.as_ref().to_bytes();
        let kem1024_seed: KemSeed = seeds.sd_mlkem1024.into();
        let sd_mlkem1024 = DecapsulationKey::<MlKem1024>::from_seed(kem1024_seed);
        let sd_mlkem1024_ek = sd_mlkem1024.encapsulation_key().to_bytes();

        let ca_spki_1024 = encode_spki_oid_only(oid::ML_DSA_87, ca_mldsa87_vk.as_slice());
        let leaf_spki_1024 = encode_spki_oid_only(oid::ML_KEM_1024, sd_mlkem1024_ek.as_slice());
        let ca_cert_exp_kem1024 = build_x509_der(
            30,
            "FIDOnt EXP-GP-KEM ML-DSA-87 Root CA",
            "FIDOnt EXP-GP-KEM ML-DSA-87 Root CA",
            oid::ML_DSA_87,
            &ca_spki_1024,
            true,
            |tbs| ca_mldsa87.sign(tbs).encode().to_vec(),
        );
        let leaf_cert_exp_kem1024 = build_x509_der(
            31,
            "FIDOnt EXP-GP-KEM ML-DSA-87 Root CA",
            "FIDOnt SE ML-KEM-1024 (EXP-GP-KEM)",
            oid::ML_DSA_87,
            &leaf_spki_1024,
            false,
            |tbs| ca_mldsa87.sign(tbs).encode().to_vec(),
        );

        Self {
            sd_p256_scp11,
            sd_mlkem768,
            sd_hybrid_p256,
            sd_hybrid_mlkem768,
            sd_mlkem1024,
            ca_cert_scp11b,
            leaf_cert_scp11b,
            ca_cert_exp_kem768,
            leaf_cert_exp_kem768,
            ca_cert_exp_hybrid,
            leaf_cert_exp_hybrid,
            ca_cert_exp_kem1024,
            leaf_cert_exp_kem1024,
        }
    }

    /// Encode GlobalPlatform `BF21` Certificate Store BER-TLV (`BF 21 <len> <CA_DER || Leaf_DER>`).
    pub fn encode_bf21_cert_store(&self, suite: ScpSuite) -> Vec<u8> {
        let (ca, leaf) = match suite {
            ScpSuite::Scp11bP256 => (&self.ca_cert_scp11b, &self.leaf_cert_scp11b),
            ScpSuite::ExpGpKem768 => (&self.ca_cert_exp_kem768, &self.leaf_cert_exp_kem768),
            ScpSuite::ExpGpKemHybridP256MlKem768 => {
                (&self.ca_cert_exp_hybrid, &self.leaf_cert_exp_hybrid)
            }
            ScpSuite::ExpGpKem1024 => (&self.ca_cert_exp_kem1024, &self.leaf_cert_exp_kem1024),
        };
        let mut inner = Vec::with_capacity(ca.len() + leaf.len());
        inner.extend_from_slice(ca);
        inner.extend_from_slice(leaf);
        wrap_tlv_u16(0xBF21, &inner)
    }

    /// Export CA trust anchors as JSON (with explicit provenance labels) for `/api/scp-trust-anchor`.
    pub fn trust_anchors_json(&self) -> String {
        format!(
            "{{\"scp11b_p256_ca_der_hex\":\"{}\",\
              \"exp_gp_kem768_mldsa65_ca_der_hex\":\"{}\",\
              \"exp_gp_kem_hybrid_composite_ca_der_hex\":\"{}\",\
              \"exp_gp_kem1024_mldsa87_ca_der_hex\":\"{}\"}}",
            hex_encode(&self.ca_cert_scp11b),
            hex_encode(&self.ca_cert_exp_kem768),
            hex_encode(&self.ca_cert_exp_hybrid),
            hex_encode(&self.ca_cert_exp_kem1024),
        )
    }
}

/// Parsed fields extracted from a DER X.509v3 certificate.
#[derive(Clone, Debug)]
pub struct ParsedX509Cert {
    pub tbs_der: Vec<u8>,
    pub sig_alg_oid: Vec<u8>,
    pub spki_alg_oid: Vec<u8>,
    pub subject_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Parse `[CA_Cert || Leaf_Cert]` (or a single self-validated/pinned Leaf cert if only 1 cert is
/// present when `pinned_ca_der` is supplied) inside a `BF21` BER-TLV response, tolerating both
/// direct `0x30` X.509 DER and `7F21`-wrapped X.509 DER certificates.
pub fn verify_bf21_cert_chain(
    bf21_tlv: &[u8],
    expected_suite: ScpSuite,
    pinned_ca_der: Option<&[u8]>,
) -> Result<Vec<u8>, &'static str> {
    if bf21_tlv.len() < 4 || bf21_tlv[0] != 0xBF || bf21_tlv[1] != 0x21 {
        return Err("missing BF21 certificate store tag");
    }
    let (inner_len, hdr_len) = parse_ber_len(&bf21_tlv[2..]).ok_or("invalid BF21 BER length")?;
    let body_start = 2 + hdr_len;
    if bf21_tlv.len() < body_start + inner_len {
        return Err("truncated BF21 certificate store");
    }
    let mut cursor = &bf21_tlv[body_start..body_start + inner_len];

    let mut certs_der: Vec<&[u8]> = Vec::new();
    while !cursor.is_empty() {
        let (cert_der, next) = split_next_x509_or_7f21(cursor).ok_or("malformed certificate in BF21")?;
        certs_der.push(cert_der);
        cursor = next;
    }
    if certs_der.is_empty() {
        return Err("empty BF21 certificate store");
    }

    let leaf_raw = *certs_der.last().unwrap();
    if certs_der.len() >= 2 {
        let root_raw = certs_der[0];
        if let Some(pinned) = pinned_ca_der
            && root_raw != pinned
        {
            return Err("Root CA certificate does not match pinned trust anchor");
        }
        let root = parse_x509_der(root_raw)?;
        verify_cert_signature(
            &root.sig_alg_oid,
            &root.subject_public_key,
            &root.tbs_der,
            &root.signature,
        )?;
        let mut issuer_pk = root.subject_public_key;
        for &next_raw in &certs_der[1..] {
            let next_cert = parse_x509_der(next_raw)?;
            verify_cert_signature(
                &next_cert.sig_alg_oid,
                &issuer_pk,
                &next_cert.tbs_der,
                &next_cert.signature,
            )?;
            issuer_pk = next_cert.subject_public_key;
        }
    } else if let Some(pinned) = pinned_ca_der {
        let ca = parse_x509_der(pinned)?;
        let leaf = parse_x509_der(leaf_raw)?;
        verify_cert_signature(&leaf.sig_alg_oid, &ca.subject_public_key, &leaf.tbs_der, &leaf.signature)?;
    } else {
        return Err("single-certificate BF21 store requires a pinned CA certificate");
    }

    let leaf = parse_x509_der(leaf_raw)?;

    match expected_suite {
        ScpSuite::Scp11bP256 => {
            if leaf.spki_alg_oid != oid::EC_PUBLIC_KEY || leaf.subject_public_key.len() != 65 {
                return Err("unexpected SCP11b leaf SPKI OID or key length");
            }
        }
        ScpSuite::ExpGpKem768 => {
            if leaf.spki_alg_oid != oid::ML_KEM_768
                || EncapsulationKey::<MlKem768>::new(
                    leaf.subject_public_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| "invalid ML-KEM-768 EK length")?,
                )
                .is_err()
            {
                return Err("invalid ML-KEM-768 encapsulation key in leaf certificate");
            }
        }
        ScpSuite::ExpGpKemHybridP256MlKem768 => {
            if leaf.spki_alg_oid != oid::HYBRID_P256_MLKEM768
                || leaf.subject_public_key.len() != 65 + 1184
            {
                return Err("invalid Hybrid P-256 + ML-KEM-768 key in leaf certificate");
            }
            p256::PublicKey::from_sec1_bytes(&leaf.subject_public_key[..65])
                .map_err(|_| "invalid P-256 point in hybrid leaf certificate")?;
            EncapsulationKey::<MlKem768>::new(
                leaf.subject_public_key[65..]
                    .try_into()
                    .map_err(|_| "invalid ML-KEM-768 EK in hybrid leaf")?,
            )
            .map_err(|_| "ML-KEM-768 modulus check failed in hybrid leaf")?;
        }
        ScpSuite::ExpGpKem1024 => {
            if leaf.spki_alg_oid != oid::ML_KEM_1024
                || EncapsulationKey::<MlKem1024>::new(
                    leaf.subject_public_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| "invalid ML-KEM-1024 EK length")?,
                )
                .is_err()
            {
                return Err("invalid ML-KEM-1024 encapsulation key in leaf certificate");
            }
        }
    }

    Ok(leaf.subject_public_key)
}

/// Extract the next X.509 DER certificate (`0x30 ...`), unwrapping an outer `7F21` tag if present.
fn split_next_x509_or_7f21(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    if buf.len() >= 3 && buf[0] == 0x7F && buf[1] == 0x21 {
        let (len, hdr) = parse_ber_len(&buf[2..])?;
        let total = 2 + hdr + len;
        if buf.len() < total {
            return None;
        }
        let inner = &buf[2 + hdr..total];
        if inner.first().copied() == Some(0x30) {
            return Some((inner, &buf[total..]));
        }
        return None;
    }
    split_next_der_elem(buf)
}

fn verify_cert_signature(
    sig_alg_oid: &[u8],
    issuer_pk: &[u8],
    tbs_der: &[u8],
    sig_bytes: &[u8],
) -> Result<(), &'static str> {
    if sig_alg_oid == oid::ECDSA_SHA256 {
        let vk = EcdsaVerifyingKey::from_sec1_bytes(issuer_pk)
            .map_err(|_| "invalid ECDSA P-256 issuer public key")?;
        let sig = EcdsaSig::from_der(sig_bytes).map_err(|_| "invalid ECDSA DER signature")?;
        vk.verify(tbs_der, &sig)
            .map_err(|_| "ECDSA certificate signature verification failed")
    } else if sig_alg_oid == oid::ML_DSA_65 {
        let enc_vk = EncodedVerifyingKey::<MlDsa65>::try_from(issuer_pk)
            .map_err(|_| "invalid ML-DSA-65 issuer public key length")?;
        let vk = MlVerifyingKey::<MlDsa65>::decode(&enc_vk);
        let sig = MlSignature::<MlDsa65>::try_from(sig_bytes)
            .map_err(|_| "invalid ML-DSA-65 signature encoding")?;
        if vk.verify_with_context(tbs_der, &[], &sig) {
            Ok(())
        } else {
            Err("ML-DSA-65 certificate signature verification failed")
        }
    } else if sig_alg_oid == oid::ML_DSA_87 {
        let enc_vk = EncodedVerifyingKey::<MlDsa87>::try_from(issuer_pk)
            .map_err(|_| "invalid ML-DSA-87 issuer public key length")?;
        let vk = MlVerifyingKey::<MlDsa87>::decode(&enc_vk);
        let sig = MlSignature::<MlDsa87>::try_from(sig_bytes)
            .map_err(|_| "invalid ML-DSA-87 signature encoding")?;
        if vk.verify_with_context(tbs_der, &[], &sig) {
            Ok(())
        } else {
            Err("ML-DSA-87 certificate signature verification failed")
        }
    } else if sig_alg_oid == oid::COMPOSITE_MLDSA65_ECDSA_P256 {
        if issuer_pk.len() != 1952 + 65 || sig_bytes.len() <= 3309 {
            return Err("invalid Composite ML-DSA-65 + ECDSA-P256 key or signature length");
        }
        let enc_vk = EncodedVerifyingKey::<MlDsa65>::try_from(&issuer_pk[..1952])
            .map_err(|_| "invalid composite ML-DSA-65 VK")?;
        let pq_vk = MlVerifyingKey::<MlDsa65>::decode(&enc_vk);
        let pq_sig = MlSignature::<MlDsa65>::try_from(&sig_bytes[..3309])
            .map_err(|_| "invalid composite ML-DSA-65 signature")?;
        if !pq_vk.verify_with_context(tbs_der, &[], &pq_sig) {
            return Err("Composite ML-DSA-65 signature component failed");
        }
        let ec_vk = EcdsaVerifyingKey::from_sec1_bytes(&issuer_pk[1952..])
            .map_err(|_| "invalid composite P-256 VK")?;
        let ec_sig = EcdsaSig::from_der(&sig_bytes[3309..])
            .map_err(|_| "invalid composite ECDSA DER signature")?;
        ec_vk
            .verify(tbs_der, &ec_sig)
            .map_err(|_| "Composite ECDSA-P256 signature component failed")
    } else {
        Err("unsupported X.509 signature algorithm OID")
    }
}

pub fn encode_ber_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else if len <= 0xFFFF {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    } else {
        vec![
            0x83,
            (len >> 16) as u8,
            ((len >> 8) & 0xFF) as u8,
            (len & 0xFF) as u8,
        ]
    }
}

pub fn parse_ber_len(buf: &[u8]) -> Option<(usize, usize)> {
    let b0 = *buf.first()?;
    if b0 < 0x80 {
        Some((b0 as usize, 1))
    } else {
        let n = (b0 & 0x7F) as usize;
        if n == 0 || n > 3 || buf.len() < 1 + n {
            return None;
        }
        let mut val = 0usize;
        for &b in &buf[1..1 + n] {
            val = (val << 8) | (b as usize);
        }
        Some((val, 1 + n))
    }
}

pub fn wrap_tlv_u8(tag: u8, body: &[u8]) -> Vec<u8> {
    let len_bytes = encode_ber_len(body.len());
    let mut out = Vec::with_capacity(1 + len_bytes.len() + body.len());
    out.push(tag);
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(body);
    out
}

pub fn wrap_tlv_u16(tag: u16, body: &[u8]) -> Vec<u8> {
    let len_bytes = encode_ber_len(body.len());
    let mut out = Vec::with_capacity(2 + len_bytes.len() + body.len());
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(body);
    out
}

fn der_seq(body: &[u8]) -> Vec<u8> {
    wrap_tlv_u8(0x30, body)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    wrap_tlv_u8(0x06, oid_bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(1 + bytes.len());
    inner.push(0x00);
    inner.extend_from_slice(bytes);
    wrap_tlv_u8(0x03, &inner)
}

fn der_name(cn: &str) -> Vec<u8> {
    let mut org_atv = der_oid(oid::AT_ORG_NAME);
    org_atv.extend_from_slice(&wrap_tlv_u8(0x0C, b"FIDOnt Lab Security Domain"));
    let org_rdn = wrap_tlv_u8(0x31, &der_seq(&org_atv));

    let mut cn_atv = der_oid(oid::AT_COMMON_NAME);
    cn_atv.extend_from_slice(&wrap_tlv_u8(0x0C, cn.as_bytes()));
    let cn_rdn = wrap_tlv_u8(0x31, &der_seq(&cn_atv));

    let mut seq = org_rdn;
    seq.extend_from_slice(&cn_rdn);
    der_seq(&seq)
}

fn encode_spki_ec_p256(uncompressed_point: &[u8]) -> Vec<u8> {
    let mut alg_id = der_oid(oid::EC_PUBLIC_KEY);
    alg_id.extend_from_slice(&der_oid(oid::SECP256R1));
    let mut spki = der_seq(&alg_id);
    spki.extend_from_slice(&der_bit_string(uncompressed_point));
    der_seq(&spki)
}

fn encode_spki_oid_only(alg_oid: &[u8], pk_bytes: &[u8]) -> Vec<u8> {
    let alg_seq = der_seq(&der_oid(alg_oid));
    let mut spki = alg_seq;
    spki.extend_from_slice(&der_bit_string(pk_bytes));
    der_seq(&spki)
}

fn build_x509_der(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    sig_alg_oid: &[u8],
    spki_der: &[u8],
    is_ca: bool,
    sign_fn: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let version = wrap_tlv_u8(0xA0, &[0x02, 0x01, 0x02]);
    let serial_der = vec![0x02, 0x01, serial];
    let sig_alg = der_seq(&der_oid(sig_alg_oid));
    let issuer = der_name(issuer_cn);
    let mut validity_inner = wrap_tlv_u8(0x18, b"20260101000000Z");
    validity_inner.extend_from_slice(&wrap_tlv_u8(0x18, b"20361231235959Z"));
    let validity = der_seq(&validity_inner);
    let subject = der_name(subject_cn);

    let bc_val = if is_ca {
        der_seq(&[0x01, 0x01, 0xFF])
    } else {
        der_seq(&[])
    };
    let mut bc_ext = der_oid(oid::EXT_BASIC_CONSTRAINTS);
    bc_ext.extend_from_slice(&[0x01, 0x01, 0xFF]);
    bc_ext.extend_from_slice(&wrap_tlv_u8(0x04, &bc_val));
    let bc_ext = der_seq(&bc_ext);

    let ku_bits: &[u8] = if is_ca { &[0x03, 0x02, 0x02, 0x04] } else { &[0x03, 0x02, 0x03, 0x18] };
    let mut ku_ext = der_oid(oid::EXT_KEY_USAGE);
    ku_ext.extend_from_slice(&wrap_tlv_u8(0x04, ku_bits));
    let ku_ext = der_seq(&ku_ext);

    let mut exts = bc_ext;
    exts.extend_from_slice(&ku_ext);
    let extensions = wrap_tlv_u8(0xA3, &der_seq(&exts));

    let mut tbs_body = Vec::with_capacity(256 + spki_der.len());
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial_der);
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&issuer);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&subject);
    tbs_body.extend_from_slice(spki_der);
    tbs_body.extend_from_slice(&extensions);
    let tbs_der = der_seq(&tbs_body);

    let sig_bytes = sign_fn(&tbs_der);
    let mut cert_body = Vec::with_capacity(tbs_der.len() + sig_alg.len() + sig_bytes.len() + 8);
    cert_body.extend_from_slice(&tbs_der);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&der_bit_string(&sig_bytes));
    der_seq(&cert_body)
}

fn split_next_der_elem(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    if buf.len() < 2 {
        return None;
    }
    let (len, hdr_len) = parse_ber_len(&buf[1..])?;
    let total = 1 + hdr_len + len;
    if buf.len() < total {
        return None;
    }
    Some((&buf[..total], &buf[total..]))
}

fn unwrap_der_tag(buf: &[u8], expected_tag: u8) -> Option<&[u8]> {
    if *buf.first()? != expected_tag {
        return None;
    }
    let (len, hdr_len) = parse_ber_len(&buf[1..])?;
    if buf.len() != 1 + hdr_len + len {
        return None;
    }
    Some(&buf[1 + hdr_len..])
}

pub fn parse_x509_der(cert_der: &[u8]) -> Result<ParsedX509Cert, &'static str> {
    let cert_inner = unwrap_der_tag(cert_der, 0x30).ok_or("X.509 outer SEQUENCE invalid")?;
    let (tbs_raw, rem) = split_next_der_elem(cert_inner).ok_or("missing TBSCertificate")?;
    let (sig_alg_raw, rem) = split_next_der_elem(rem).ok_or("missing signatureAlgorithm")?;
    let (sig_bitstr_raw, _) = split_next_der_elem(rem).ok_or("missing signatureValue")?;

    let sig_alg_seq = unwrap_der_tag(sig_alg_raw, 0x30).ok_or("invalid sigAlg SEQUENCE")?;
    let (sig_oid_elem, _) = split_next_der_elem(sig_alg_seq).ok_or("missing sigAlg OID")?;
    let sig_alg_oid = unwrap_der_tag(sig_oid_elem, 0x06)
        .ok_or("invalid sigAlg OID")?
        .to_vec();

    let sig_bs = unwrap_der_tag(sig_bitstr_raw, 0x03).ok_or("invalid signature BIT STRING")?;
    if sig_bs.first().copied() != Some(0x00) {
        return Err("unexpected unused bits in signature BIT STRING");
    }
    let signature = sig_bs[1..].to_vec();

    let tbs_inner = unwrap_der_tag(tbs_raw, 0x30).ok_or("invalid TBS SEQUENCE")?;
    let (_, mut r) = split_next_der_elem(tbs_inner).ok_or("missing TBS field 0")?;
    if tbs_inner.first().copied() == Some(0xA0) {
        for _ in 0..5 {
            let (_, next_r) = split_next_der_elem(r).ok_or("truncated TBSCertificate")?;
            r = next_r;
        }
    } else {
        for _ in 0..4 {
            let (_, next_r) = split_next_der_elem(r).ok_or("truncated TBSCertificate")?;
            r = next_r;
        }
    }
    let (spki_raw, _) = split_next_der_elem(r).ok_or("missing SubjectPublicKeyInfo")?;
    let spki_inner = unwrap_der_tag(spki_raw, 0x30).ok_or("invalid SPKI SEQUENCE")?;
    let (spki_alg_raw, spki_rem) = split_next_der_elem(spki_inner).ok_or("missing SPKI alg")?;
    let (spki_bs_raw, _) = split_next_der_elem(spki_rem).ok_or("missing SPKI BIT STRING")?;

    let spki_alg_seq = unwrap_der_tag(spki_alg_raw, 0x30).ok_or("invalid SPKI alg SEQUENCE")?;
    let (spki_oid_elem, _) = split_next_der_elem(spki_alg_seq).ok_or("missing SPKI OID")?;
    let spki_alg_oid = unwrap_der_tag(spki_oid_elem, 0x06)
        .ok_or("invalid SPKI OID")?
        .to_vec();

    let spki_bs = unwrap_der_tag(spki_bs_raw, 0x03).ok_or("invalid SPKI BIT STRING")?;
    if spki_bs.first().copied() != Some(0x00) {
        return Err("unexpected unused bits in SPKI BIT STRING");
    }

    Ok(ParsedX509Cert {
        tbs_der: tbs_raw.to_vec(),
        sig_alg_oid,
        spki_alg_oid,
        subject_public_key: spki_bs[1..].to_vec(),
        signature,
    })
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_four_cert_chains_and_7f21_wrapping_verify() {
        let seeds = ScpKeySeeds::random();
        let mat = ScpProvisionedMaterial::from_seeds(&seeds);

        for (suite, ca) in [
            (ScpSuite::Scp11bP256, &mat.ca_cert_scp11b),
            (ScpSuite::ExpGpKem768, &mat.ca_cert_exp_kem768),
            (ScpSuite::ExpGpKemHybridP256MlKem768, &mat.ca_cert_exp_hybrid),
            (ScpSuite::ExpGpKem1024, &mat.ca_cert_exp_kem1024),
        ] {
            let bf21 = mat.encode_bf21_cert_store(suite);
            let pk = verify_bf21_cert_chain(&bf21, suite, Some(ca)).expect("valid cert chain");
            assert!(!pk.is_empty());

            let mut tampered = bf21.clone();
            let last = tampered.len() - 5;
            tampered[last] ^= 0x01;
            assert!(verify_bf21_cert_chain(&tampered, suite, Some(ca)).is_err());
        }

        // Also verify GP 7F21-wrapped X.509 certificates inside BF21 parse identically
        let mut inner_7f21 = wrap_tlv_u16(0x7F21, &mat.ca_cert_scp11b);
        inner_7f21.extend_from_slice(&wrap_tlv_u16(0x7F21, &mat.leaf_cert_scp11b));
        let bf21_wrapped = wrap_tlv_u16(0xBF21, &inner_7f21);
        let pk2 = verify_bf21_cert_chain(
            &bf21_wrapped,
            ScpSuite::Scp11bP256,
            Some(&mat.ca_cert_scp11b),
        )
        .expect("7F21-wrapped BF21 verified");
        assert_eq!(pk2.len(), 65);
    }
}

#[test]
fn persistent_seeds_survive_restart_and_corruption() {
    let path = std::env::temp_dir().join(format!("fidont-seeds-{}", rand::random::<u64>()));
    let load = || ScpKeySeeds::load_or_create(Some(&path));
    let seeds = load().unwrap().to_bytes();
    assert_eq!(load().unwrap().to_bytes(), seeds);
    fs::write(&path, b"broken").unwrap();
    assert!(load().is_err());
    assert_eq!(fs::read(&path).unwrap(), b"broken");
    fs::remove_file(path).unwrap();
}
