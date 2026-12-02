//! GlobalPlatform Security Domain (`SCP11b` & Experimental `EXP-GP-KEM`) handshake state machine
//! for both the Authenticator (`ScpSecurityDomain`) and the Host / Off-Card Entity (`PendingHostHandshake`).

pub mod certs;
pub mod channel;
pub mod constants;

use crate::ccid::apdu::{build_extended_capdu, sw};
use crate::scp::certs::{
    ScpProvisionedMaterial, ScpSuite, parse_ber_len, verify_bf21_cert_chain, wrap_tlv_u8,
    wrap_tlv_u16,
};
use crate::scp::channel::{ScpActiveChannel, ScpSessionKeys, compute_cmac};
use crate::scp::constants::{exp_kem_param, ins, kdf, kvn, scp_id, tlv};
use hkdf::Hkdf;
use ml_kem::{
    B32 as KemB32, Ciphertext as KemCiphertext, Decapsulate as _, EncapsulationKey,
    KeyExport as _, MlKem1024, MlKem768,
};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use rand::rngs::OsRng;
use rand_core::RngCore;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// Parsed Control Reference Template (`Tag 0xA6`) from `INTERNAL AUTHENTICATE`.
#[derive(Clone, Debug)]
struct ParsedCrt {
    raw_a6_tlv: Vec<u8>,
    scp_proto: u8,
    scp_param: u8,
    key_usage: u8,
    key_type: u8,
    key_len: u8,
    host_context: Vec<u8>,
}

/// Server-side Security Domain handling `GET DATA (BF21)`, `INTERNAL AUTHENTICATE (80 88)`
/// for normative `SCP11b` (`AES-128` / `AES-256`) and experimental `EXP-GP-KEM` (`AES-256`),
/// plus `CLA=0x84` Secure Messaging.
pub struct ScpSecurityDomain {
    material: Arc<ScpProvisionedMaterial>,
    active_channel: Option<ScpActiveChannel>,
}

impl ScpSecurityDomain {
    pub fn new(material: Arc<ScpProvisionedMaterial>) -> Self {
        Self {
            material,
            active_channel: None,
        }
    }

    pub fn reset_session(&mut self) {
        self.active_channel = None;
    }

    pub fn active_suite(&self) -> Option<ScpSuite> {
        self.active_channel.as_ref().map(|c| c.suite)
    }

    pub fn active_channel_mut(&mut self) -> Option<&mut ScpActiveChannel> {
        self.active_channel.as_mut()
    }

    pub fn material(&self) -> &Arc<ScpProvisionedMaterial> {
        &self.material
    }

    /// Handle `GET DATA` (`80 CA BF 21` or `00 CA BF 21`), parsing GP's `A6 -> 83 02 <KID> <KVN>`
    /// (or 1-byte `83 01 <KVN>`) selector, and defaulting to `SCP11b (P-256)` when unspecified.
    pub fn handle_get_data(&self, p1: u8, p2: u8, data: &[u8]) -> Result<Vec<u8>, u16> {
        let tag = ((p1 as u16) << 8) | (p2 as u16);
        if tag != tlv::CERT_STORE_BF21 {
            return Err(sw::REFERENCED_DATA_NOT_FOUND);
        }
        let suite = match extract_kid_kvn_from_get_data(data) {
            Some((kid, kvn_val)) => {
                ScpSuite::from_kid_kvn(kid, kvn_val).ok_or(sw::REFERENCED_DATA_NOT_FOUND)?
            }
            None => ScpSuite::Scp11bP256,
        };
        Ok(self.material.encode_bf21_cert_store(suite))
    }

    /// Handle `INTERNAL AUTHENTICATE` (`80 88 <P1=KVN> <P2=KID>`) to establish either
    /// a normative `SCP11b` (`AES-128` or `AES-256`) session or an experimental `EXP-GP-KEM` (`AES-256`) session.
    pub fn handle_internal_authenticate(
        &mut self,
        p1_kvn: u8,
        p2_kid: u8,
        data: &[u8],
    ) -> Result<(ScpSuite, Vec<u8>), u16> {
        let (crt, rem) = parse_crt_a6(data).ok_or(sw::WRONG_DATA)?;
        if crt.key_usage != tlv::KEY_USAGE_ENC_MAC_RMAC || crt.key_type != tlv::KEY_TYPE_AES {
            return Err(sw::WRONG_DATA);
        }

        let (raw_5f49_tlv, share_bytes) = parse_tag_5f49(rem).ok_or(sw::WRONG_DATA)?;

        match crt.scp_proto {
            scp_id::SCP11 => {
                if !matches!(crt.key_len, tlv::KEY_LEN_AES128 | tlv::KEY_LEN_AES256) {
                    return Err(sw::WRONG_DATA);
                }
                if !matches!(p1_kvn, 0x00 | 0x01 | 0x03 | kvn::SCP11B_P256) {
                    return Err(sw::REFERENCED_DATA_NOT_FOUND);
                }
                if p2_kid != 0x00 && p2_kid != kvn::KID_SCP11B_ECKA {
                    return Err(sw::REFERENCED_DATA_NOT_FOUND);
                }
                self.establish_scp11b(&crt, &raw_5f49_tlv, share_bytes)
            }
            scp_id::EXP_GP_KEM => {
                // Enforce 256-bit AES session keys strictly on all PQC / Hybrid channels
                if crt.key_len != tlv::KEY_LEN_AES256 {
                    return Err(sw::WRONG_DATA);
                }
                if p2_kid != 0x00 && p2_kid != kvn::KID_EXP_GP_KEM && p2_kid != kvn::KID_SCP11B_ECKA
                {
                    return Err(sw::REFERENCED_DATA_NOT_FOUND);
                }
                let suite = match (p1_kvn, crt.scp_param) {
                    (0x00 | kvn::EXP_GP_KEM_MLKEM768, exp_kem_param::UNILATERAL_MLKEM768) => {
                        ScpSuite::ExpGpKem768
                    }
                    (
                        0x00 | kvn::EXP_GP_KEM_HYBRID_P256_MLKEM768,
                        exp_kem_param::UNILATERAL_HYBRID_P256_MLKEM768,
                    ) => ScpSuite::ExpGpKemHybridP256MlKem768,
                    (0x00 | kvn::EXP_GP_KEM_MLKEM1024, exp_kem_param::UNILATERAL_MLKEM1024) => {
                        ScpSuite::ExpGpKem1024
                    }
                    _ => return Err(sw::INCORRECT_P1P2),
                };
                self.establish_exp_gp_kem(suite, &crt, &raw_5f49_tlv, share_bytes)
            }
            _ => Err(sw::WRONG_DATA),
        }
    }

    fn establish_scp11b(
        &mut self,
        crt: &ParsedCrt,
        raw_oce_5f49: &[u8],
        oce_epk_bytes: &[u8],
    ) -> Result<(ScpSuite, Vec<u8>), u16> {
        let oce_pk =
            P256PublicKey::from_sec1_bytes(oce_epk_bytes).map_err(|_| sw::WRONG_DATA)?;

        let esk_sd = random_p256_secret_key();
        let epk_sd_bytes = esk_sd.public_key().to_encoded_point(false);

        // GlobalPlatform Amendment F Section 6.2 (SCP11b): ShS = ShSee || ShSss
        let sh_see = diffie_hellman(esk_sd.to_nonzero_scalar(), oce_pk.as_affine());
        let sh_sss = diffie_hellman(
            self.material.sd_p256_scp11.to_nonzero_scalar(),
            oce_pk.as_affine(),
        );

        let mut z = [0u8; 64];
        z[..32].copy_from_slice(sh_see.raw_secret_bytes());
        z[32..].copy_from_slice(sh_sss.raw_secret_bytes());

        let keys = derive_scp11b_x963_keys(&z, crt).ok_or(sw::WRONG_DATA)?;
        let sd_epk_tlv = wrap_tlv_u16(tlv::PUBLIC_KEY_OR_KEM_CT, epk_sd_bytes.as_bytes());

        // Receipt = AES-CMAC(ReceiptKey, CRT_A6 || ePK.OCE_5F49 || ePK.SD_5F49)
        let receipt = compute_cmac(
            &keys.receipt_key,
            &[&crt.raw_a6_tlv, raw_oce_5f49, &sd_epk_tlv],
        );

        let mut resp = Vec::with_capacity(sd_epk_tlv.len() + 18);
        resp.extend_from_slice(&sd_epk_tlv);
        resp.extend_from_slice(&wrap_tlv_u8(tlv::RECEIPT, &receipt));

        self.active_channel = Some(ScpActiveChannel::new(
            ScpSuite::Scp11bP256,
            keys,
            receipt,
        ));
        Ok((ScpSuite::Scp11bP256, resp))
    }

    fn establish_exp_gp_kem(
        &mut self,
        suite: ScpSuite,
        crt: &ParsedCrt,
        raw_oce_5f49: &[u8],
        share_bytes: &[u8],
    ) -> Result<(ScpSuite, Vec<u8>), u16> {
        let mut card_random = [0u8; 32];
        OsRng.fill_bytes(&mut card_random);
        let card_ctx_tlv = wrap_tlv_u8(tlv::CARD_CONTEXT, &card_random);

        let (ikm, sd_static_pk, opt_sd_epk_tlv) = match suite {
            ScpSuite::ExpGpKem768 => {
                let ct: &KemCiphertext<MlKem768> =
                    share_bytes.try_into().map_err(|_| sw::WRONG_LENGTH)?;
                let ss = self.material.sd_mlkem768.decapsulate(ct);
                let ek_bytes = self.material.sd_mlkem768.encapsulation_key().to_bytes();
                (ss.to_vec(), ek_bytes.to_vec(), Vec::new())
            }
            ScpSuite::ExpGpKem1024 => {
                let ct: &KemCiphertext<MlKem1024> =
                    share_bytes.try_into().map_err(|_| sw::WRONG_LENGTH)?;
                let ss = self.material.sd_mlkem1024.decapsulate(ct);
                let ek_bytes = self.material.sd_mlkem1024.encapsulation_key().to_bytes();
                (ss.to_vec(), ek_bytes.to_vec(), Vec::new())
            }
            ScpSuite::ExpGpKemHybridP256MlKem768 => {
                if share_bytes.len() != 65 + 1088 {
                    return Err(sw::WRONG_LENGTH);
                }
                let oce_pk = P256PublicKey::from_sec1_bytes(&share_bytes[..65])
                    .map_err(|_| sw::WRONG_DATA)?;
                let ct: &KemCiphertext<MlKem768> =
                    share_bytes[65..].try_into().map_err(|_| sw::WRONG_LENGTH)?;
                let ss_kem = self.material.sd_hybrid_mlkem768.decapsulate(ct);

                let esk_sd = random_p256_secret_key();
                let epk_sd_bytes = esk_sd.public_key().to_encoded_point(false);
                let sh_see = diffie_hellman(esk_sd.to_nonzero_scalar(), oce_pk.as_affine());
                let sh_sss = diffie_hellman(
                    self.material.sd_hybrid_p256.to_nonzero_scalar(),
                    oce_pk.as_affine(),
                );

                let mut combined = Vec::with_capacity(96);
                combined.extend_from_slice(ss_kem.as_slice());
                combined.extend_from_slice(sh_see.raw_secret_bytes());
                combined.extend_from_slice(sh_sss.raw_secret_bytes());

                let mut static_pk = Vec::with_capacity(65 + 1184);
                static_pk.extend_from_slice(
                    self.material
                        .sd_hybrid_p256
                        .public_key()
                        .to_encoded_point(false)
                        .as_bytes(),
                );
                static_pk.extend_from_slice(
                    self.material
                        .sd_hybrid_mlkem768
                        .encapsulation_key()
                        .to_bytes()
                        .as_slice(),
                );

                let sd_epk_tlv = wrap_tlv_u16(tlv::PUBLIC_KEY_OR_KEM_CT, epk_sd_bytes.as_bytes());
                (combined, static_pk, sd_epk_tlv)
            }
            ScpSuite::Scp11bP256 => unreachable!(),
        };

        let transcript_hash = compute_exp_kem_transcript_hash(
            &crt.raw_a6_tlv,
            raw_oce_5f49,
            &opt_sd_epk_tlv,
            &card_ctx_tlv,
            &sd_static_pk,
        );
        let keys = derive_exp_kem_keys(&ikm, &transcript_hash, crt);
        let receipt = compute_cmac(
            &keys.receipt_key,
            &[kdf::EXP_KEM_RECEIPT_LABEL, &transcript_hash],
        );

        let mut resp = Vec::with_capacity(opt_sd_epk_tlv.len() + card_ctx_tlv.len() + 18);
        resp.extend_from_slice(&opt_sd_epk_tlv);
        resp.extend_from_slice(&card_ctx_tlv);
        resp.extend_from_slice(&wrap_tlv_u8(tlv::RECEIPT, &receipt));

        self.active_channel = Some(ScpActiveChannel::new(suite, keys, receipt));
        Ok((suite, resp))
    }
}

// ============================================================================
// Off-Card Entity (Host) Handshake Builder (`PendingHostHandshake`)
// ============================================================================

pub struct PendingHostHandshake {
    suite: ScpSuite,
    raw_a6_tlv: Vec<u8>,
    raw_oce_5f49: Vec<u8>,
    crt: ParsedCrt,
    sd_static_pk: Vec<u8>,
    oce_ephem_p256: Option<P256SecretKey>,
    kem_shared_secret: Option<[u8; 32]>,
}

impl PendingHostHandshake {
    /// Build `GET DATA (BF21)` C-APDU using GP's standard 2-byte `A6 -> 83 02 <KID> <KVN>` selector.
    pub fn build_get_data_bf21_apdu(suite: ScpSuite) -> Vec<u8> {
        let key_ref = wrap_tlv_u8(tlv::KEY_REF_83, &[suite.kid(), suite.kvn()]);
        let crit = wrap_tlv_u8(tlv::CRT_KEY_AGREEMENT, &key_ref);
        build_extended_capdu(0x80, ins::GET_DATA, 0xBF, 0x21, &crit, true)
    }

    /// Begin handshake with default session key length (`AES-128` `0x10` or `AES-256` `0x20` for `SCP11b`;
    /// `AES-256` `0x20` for `EXP-GP-KEM`). Defaults to `AES-256` (`0x20`).
    pub fn begin(
        suite: ScpSuite,
        bf21_rapdu_payload: &[u8],
        pinned_ca_der: Option<&[u8]>,
    ) -> Result<(Self, Vec<u8>), &'static str> {
        Self::begin_with_key_len(suite, tlv::KEY_LEN_AES256, bf21_rapdu_payload, pinned_ca_der)
    }

    /// Begin handshake with an explicit AES key length (`0x10` = AES-128 for `SCP11b`, `0x20` = AES-256).
    pub fn begin_with_key_len(
        suite: ScpSuite,
        aes_key_len: u8,
        bf21_rapdu_payload: &[u8],
        pinned_ca_der: Option<&[u8]>,
    ) -> Result<(Self, Vec<u8>), &'static str> {
        if suite.is_pqc() && aes_key_len != tlv::KEY_LEN_AES256 {
            return Err("EXP-GP-KEM suites require 32-byte AES-256 session keys");
        }
        if !matches!(aes_key_len, tlv::KEY_LEN_AES128 | tlv::KEY_LEN_AES256) {
            return Err("invalid AES session key length");
        }

        let sd_static_pk = verify_bf21_cert_chain(bf21_rapdu_payload, suite, pinned_ca_der)?;

        let (scp_proto, scp_param) = match suite {
            ScpSuite::Scp11bP256 => (scp_id::SCP11, 0x00),
            ScpSuite::ExpGpKem768 => (scp_id::EXP_GP_KEM, exp_kem_param::UNILATERAL_MLKEM768),
            ScpSuite::ExpGpKemHybridP256MlKem768 => (
                scp_id::EXP_GP_KEM,
                exp_kem_param::UNILATERAL_HYBRID_P256_MLKEM768,
            ),
            ScpSuite::ExpGpKem1024 => (scp_id::EXP_GP_KEM, exp_kem_param::UNILATERAL_MLKEM1024),
        };

        let mut a6_inner = Vec::with_capacity(64);
        a6_inner.extend_from_slice(&wrap_tlv_u8(tlv::SCP_ID_PARAM, &[scp_proto, scp_param]));
        a6_inner.extend_from_slice(&wrap_tlv_u8(
            tlv::KEY_USAGE_QUALIFIER,
            &[tlv::KEY_USAGE_ENC_MAC_RMAC],
        ));
        a6_inner.extend_from_slice(&wrap_tlv_u8(tlv::KEY_TYPE, &[tlv::KEY_TYPE_AES]));
        a6_inner.extend_from_slice(&wrap_tlv_u8(tlv::KEY_LEN, &[aes_key_len]));

        // Per GP Amendment F, SCP11b with i=0x00 omits HostID so SharedInfo is strictly [3C, 88, KeyLen].
        // EXP-GP-KEM includes a fresh 32-byte HostRandom (0x84) bound into the transcript hash.
        let host_context = if suite.is_pqc() {
            let mut r = vec![0u8; 32];
            OsRng.fill_bytes(&mut r);
            a6_inner.extend_from_slice(&wrap_tlv_u8(tlv::HOST_CONTEXT, &r));
            r
        } else {
            Vec::new()
        };

        let raw_a6_tlv = wrap_tlv_u8(tlv::CRT_KEY_AGREEMENT, &a6_inner);
        let crt = ParsedCrt {
            raw_a6_tlv: raw_a6_tlv.clone(),
            scp_proto,
            scp_param,
            key_usage: tlv::KEY_USAGE_ENC_MAC_RMAC,
            key_type: tlv::KEY_TYPE_AES,
            key_len: aes_key_len,
            host_context,
        };

        let (oce_ephem_p256, kem_shared_secret, share_payload) = match suite {
            ScpSuite::Scp11bP256 => {
                let esk_oce = random_p256_secret_key();
                let epk_oce = esk_oce.public_key().to_encoded_point(false);
                (Some(esk_oce), None, epk_oce.as_bytes().to_vec())
            }
            ScpSuite::ExpGpKem768 => {
                let ek = EncapsulationKey::<MlKem768>::new(
                    sd_static_pk.as_slice().try_into().map_err(|_| "bad EK768")?,
                )
                .map_err(|_| "invalid ML-KEM-768 EK")?;
                let mut m = KemB32::default();
                OsRng.fill_bytes(m.as_mut_slice());
                let (ct, ss) = ek.encapsulate_deterministic(&m);
                let ss_arr: [u8; 32] = ss.as_slice().try_into().unwrap();
                (None, Some(ss_arr), ct.to_vec())
            }
            ScpSuite::ExpGpKem1024 => {
                let ek = EncapsulationKey::<MlKem1024>::new(
                    sd_static_pk
                        .as_slice()
                        .try_into()
                        .map_err(|_| "bad EK1024")?,
                )
                .map_err(|_| "invalid ML-KEM-1024 EK")?;
                let mut m = KemB32::default();
                OsRng.fill_bytes(m.as_mut_slice());
                let (ct, ss) = ek.encapsulate_deterministic(&m);
                let ss_arr: [u8; 32] = ss.as_slice().try_into().unwrap();
                (None, Some(ss_arr), ct.to_vec())
            }
            ScpSuite::ExpGpKemHybridP256MlKem768 => {
                let esk_oce = random_p256_secret_key();
                let epk_oce = esk_oce.public_key().to_encoded_point(false);
                let ek = EncapsulationKey::<MlKem768>::new(
                    sd_static_pk[65..].try_into().map_err(|_| "bad hybrid EK")?,
                )
                .map_err(|_| "invalid hybrid ML-KEM-768 EK")?;
                let mut m = KemB32::default();
                OsRng.fill_bytes(m.as_mut_slice());
                let (ct, ss) = ek.encapsulate_deterministic(&m);
                let ss_arr: [u8; 32] = ss.as_slice().try_into().unwrap();

                let mut combined_share = Vec::with_capacity(65 + ct.len());
                combined_share.extend_from_slice(epk_oce.as_bytes());
                combined_share.extend_from_slice(ct.as_slice());
                (Some(esk_oce), Some(ss_arr), combined_share)
            }
        };

        let raw_oce_5f49 = wrap_tlv_u16(tlv::PUBLIC_KEY_OR_KEM_CT, &share_payload);
        let mut cmd_data = Vec::with_capacity(raw_a6_tlv.len() + raw_oce_5f49.len());
        cmd_data.extend_from_slice(&raw_a6_tlv);
        cmd_data.extend_from_slice(&raw_oce_5f49);

        let capdu = build_extended_capdu(
            0x80,
            ins::INTERNAL_AUTHENTICATE,
            suite.kvn(),
            suite.kid(),
            &cmd_data,
            true,
        );

        Ok((
            Self {
                suite,
                raw_a6_tlv,
                raw_oce_5f49,
                crt,
                sd_static_pk,
                oce_ephem_p256,
                kem_shared_secret,
            },
            capdu,
        ))
    }

    pub fn finish(self, resp_payload: &[u8]) -> Result<ScpActiveChannel, &'static str> {
        match self.suite {
            ScpSuite::Scp11bP256 => {
                let (sd_5f49_tlv, sd_epk_bytes) =
                    parse_tag_5f49(resp_payload).ok_or("missing SD ePK 5F49 in SCP11b response")?;
                let rem = &resp_payload[sd_5f49_tlv.len()..];
                let receipt = parse_single_u8_tlv(rem, tlv::RECEIPT)
                    .ok_or("missing Receipt 0x86 in SCP11b response")?;
                let receipt_arr: [u8; 16] = receipt
                    .try_into()
                    .map_err(|_| "invalid SCP11b Receipt length")?;

                let sd_epk = P256PublicKey::from_sec1_bytes(sd_epk_bytes)
                    .map_err(|_| "invalid SD ephemeral P-256 point")?;
                let sd_static = P256PublicKey::from_sec1_bytes(&self.sd_static_pk)
                    .map_err(|_| "invalid SD static P-256 point")?;
                let esk_oce = self.oce_ephem_p256.as_ref().unwrap();

                let sh_see = diffie_hellman(esk_oce.to_nonzero_scalar(), sd_epk.as_affine());
                let sh_sss = diffie_hellman(esk_oce.to_nonzero_scalar(), sd_static.as_affine());
                let mut z = [0u8; 64];
                z[..32].copy_from_slice(sh_see.raw_secret_bytes());
                z[32..].copy_from_slice(sh_sss.raw_secret_bytes());

                let keys = derive_scp11b_x963_keys(&z, &self.crt)
                    .ok_or("SCP11b X9.63 KDF invalid key length")?;
                let expected_receipt = compute_cmac(
                    &keys.receipt_key,
                    &[&self.raw_a6_tlv, &self.raw_oce_5f49, &sd_5f49_tlv],
                );
                if !bool::from(expected_receipt.ct_eq(&receipt_arr)) {
                    return Err("SCP11b SE Receipt verification failed");
                }
                Ok(ScpActiveChannel::new(self.suite, keys, receipt_arr))
            }
            ScpSuite::ExpGpKem768 | ScpSuite::ExpGpKem1024 => {
                let (card_ctx_tlv, rem) = split_u8_tlv(resp_payload, tlv::CARD_CONTEXT)
                    .ok_or("missing CardContext 0x85 in EXP-GP-KEM response")?;
                let receipt = parse_single_u8_tlv(rem, tlv::RECEIPT)
                    .ok_or("missing Receipt 0x86 in EXP-GP-KEM response")?;
                let receipt_arr: [u8; 16] = receipt
                    .try_into()
                    .map_err(|_| "invalid EXP-GP-KEM Receipt length")?;

                let ss_kem = self.kem_shared_secret.ok_or("missing KEM shared secret")?;
                let transcript_hash = compute_exp_kem_transcript_hash(
                    &self.raw_a6_tlv,
                    &self.raw_oce_5f49,
                    &[],
                    card_ctx_tlv,
                    &self.sd_static_pk,
                );
                let keys = derive_exp_kem_keys(&ss_kem, &transcript_hash, &self.crt);
                let expected_receipt = compute_cmac(
                    &keys.receipt_key,
                    &[kdf::EXP_KEM_RECEIPT_LABEL, &transcript_hash],
                );
                if !bool::from(expected_receipt.ct_eq(&receipt_arr)) {
                    return Err("EXP-GP-KEM SE Receipt verification failed");
                }
                Ok(ScpActiveChannel::new(self.suite, keys, receipt_arr))
            }
            ScpSuite::ExpGpKemHybridP256MlKem768 => {
                let (sd_5f49_tlv, sd_epk_bytes) = parse_tag_5f49(resp_payload)
                    .ok_or("missing SD ePK 5F49 in EXP-GP-KEM-Hybrid response")?;
                let after_5f49 = &resp_payload[sd_5f49_tlv.len()..];
                let (card_ctx_tlv, rem) = split_u8_tlv(after_5f49, tlv::CARD_CONTEXT)
                    .ok_or("missing CardContext 0x85 in EXP-GP-KEM-Hybrid response")?;
                let receipt = parse_single_u8_tlv(rem, tlv::RECEIPT)
                    .ok_or("missing Receipt 0x86 in EXP-GP-KEM-Hybrid response")?;
                let receipt_arr: [u8; 16] = receipt
                    .try_into()
                    .map_err(|_| "invalid EXP-GP-KEM-Hybrid Receipt length")?;

                let sd_epk = P256PublicKey::from_sec1_bytes(sd_epk_bytes)
                    .map_err(|_| "invalid SD ephemeral P-256 point")?;
                let sd_static_ec = P256PublicKey::from_sec1_bytes(&self.sd_static_pk[..65])
                    .map_err(|_| "invalid SD static P-256 point")?;
                let esk_oce = self.oce_ephem_p256.as_ref().unwrap();
                let ss_kem = self.kem_shared_secret.ok_or("missing KEM shared secret")?;

                let sh_see = diffie_hellman(esk_oce.to_nonzero_scalar(), sd_epk.as_affine());
                let sh_sss = diffie_hellman(esk_oce.to_nonzero_scalar(), sd_static_ec.as_affine());

                let mut combined = Vec::with_capacity(96);
                combined.extend_from_slice(&ss_kem);
                combined.extend_from_slice(sh_see.raw_secret_bytes());
                combined.extend_from_slice(sh_sss.raw_secret_bytes());

                let transcript_hash = compute_exp_kem_transcript_hash(
                    &self.raw_a6_tlv,
                    &self.raw_oce_5f49,
                    &sd_5f49_tlv,
                    card_ctx_tlv,
                    &self.sd_static_pk,
                );
                let keys = derive_exp_kem_keys(&combined, &transcript_hash, &self.crt);
                let expected_receipt = compute_cmac(
                    &keys.receipt_key,
                    &[kdf::EXP_KEM_RECEIPT_LABEL, &transcript_hash],
                );
                if !bool::from(expected_receipt.ct_eq(&receipt_arr)) {
                    return Err("EXP-GP-KEM-Hybrid SE Receipt verification failed");
                }
                Ok(ScpActiveChannel::new(self.suite, keys, receipt_arr))
            }
        }
    }
}

// ============================================================================
// KDF & BER-TLV Helpers
// ============================================================================

fn random_p256_secret_key() -> P256SecretKey {
    loop {
        let mut b = [0u8; 32];
        OsRng.fill_bytes(&mut b);
        if let Ok(sk) = P256SecretKey::from_slice(&b) {
            return sk;
        }
    }
}

/// Normative GlobalPlatform Amendment F ANSI X9.63 SHA-256 KDF:
/// - `SharedInfo = [KeyUsage, KeyType, KeyLen]` (`3 bytes` when `i == 0x00` and no `HostID` is set).
/// - If `i` bit `b3` (`0x04`) is set or `HostID` (`0x84`) is non-empty, appends `HostID_LV`.
/// - Derives `5 * key_len` bytes (`80 B` for AES-128 or `160 B` for AES-256).
fn derive_scp11b_x963_keys(z: &[u8], crt: &ParsedCrt) -> Option<ScpSessionKeys> {
    let key_len = crt.key_len as usize;
    if key_len != 16 && key_len != 32 {
        return None;
    }
    let mut shared_info = Vec::with_capacity(4 + crt.host_context.len());
    shared_info.push(crt.key_usage);
    shared_info.push(crt.key_type);
    shared_info.push(crt.key_len);
    if (crt.scp_param & 0x04) != 0 || !crt.host_context.is_empty() {
        shared_info.push(crt.host_context.len() as u8);
        shared_info.extend_from_slice(&crt.host_context);
    }

    let needed = 5 * key_len;
    let blocks = needed.div_ceil(32);
    let mut okm = Vec::with_capacity(blocks * 32);
    for counter in 1u32..=(blocks as u32) {
        let mut h = Sha256::new();
        h.update(z);
        h.update(counter.to_be_bytes());
        h.update(&shared_info);
        okm.extend_from_slice(&h.finalize());
    }
    ScpSessionKeys::from_kdf_output(&okm[..needed], key_len)
}

fn compute_exp_kem_transcript_hash(
    raw_a6_tlv: &[u8],
    raw_oce_5f49: &[u8],
    opt_sd_epk_tlv: &[u8],
    card_ctx_tlv: &[u8],
    sd_static_pk: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(raw_a6_tlv);
    h.update(raw_oce_5f49);
    h.update(opt_sd_epk_tlv);
    h.update(card_ctx_tlv);
    h.update(sd_static_pk);
    h.finalize().into()
}

fn derive_exp_kem_keys(
    ikm: &[u8],
    transcript_hash: &[u8; 32],
    crt: &ParsedCrt,
) -> ScpSessionKeys {
    let hk = Hkdf::<Sha256>::new(Some(kdf::EXP_KEM_SALT_PREFIX), ikm);
    let mut info = Vec::with_capacity(kdf::EXP_KEM_INFO_LABEL.len() + 40);
    info.extend_from_slice(kdf::EXP_KEM_INFO_LABEL);
    info.push(crt.scp_param);
    info.push(crt.key_usage);
    info.push(crt.key_type);
    info.push(crt.key_len);
    info.extend_from_slice(transcript_hash);

    let mut okm = [0u8; 160];
    hk.expand(&info, &mut okm).expect("160B <= 255 * 32B HKDF limit");
    ScpSessionKeys::from_kdf_output(&okm, 32).expect("32-byte AES-256 keys")
}

/// Parse `GET DATA (BF21)` command payload: supports GP's `A6 -> 83 02 <KID> <KVN>`
/// as well as 1-byte `83 01 <KVN>`.
fn extract_kid_kvn_from_get_data(mut data: &[u8]) -> Option<(Option<u8>, u8)> {
    if data.is_empty() {
        return None;
    }
    if data[0] == tlv::CRT_KEY_AGREEMENT {
        let (len, hdr) = parse_ber_len(&data[1..])?;
        if data.len() < 1 + hdr + len {
            return None;
        }
        data = &data[1 + hdr..1 + hdr + len];
    }
    while !data.is_empty() {
        let tag = data[0];
        let (len, hdr) = parse_ber_len(&data[1..])?;
        if data.len() < 1 + hdr + len {
            return None;
        }
        let val = &data[1 + hdr..1 + hdr + len];
        if tag == tlv::KEY_REF_83 {
            return match val.len() {
                1 => Some((None, val[0])),
                2.. => Some((Some(val[0]), val[1])),
                _ => None,
            };
        }
        data = &data[1 + hdr + len..];
    }
    None
}

fn parse_crt_a6(buf: &[u8]) -> Option<(ParsedCrt, &[u8])> {
    if *buf.first()? != tlv::CRT_KEY_AGREEMENT {
        return None;
    }
    let (len, hdr) = parse_ber_len(&buf[1..])?;
    let total = 1 + hdr + len;
    if buf.len() < total {
        return None;
    }
    let raw_a6_tlv = buf[..total].to_vec();
    let mut inner = &buf[1 + hdr..total];

    let mut scp_proto = None;
    let mut scp_param = 0u8;
    let mut key_usage = None;
    let mut key_type = None;
    let mut key_len = None;
    let mut host_context = Vec::new();

    while !inner.is_empty() {
        let tag = inner[0];
        let (vlen, vhdr) = parse_ber_len(&inner[1..])?;
        if inner.len() < 1 + vhdr + vlen {
            return None;
        }
        let val = &inner[1 + vhdr..1 + vhdr + vlen];
        match tag {
            tlv::SCP_ID_PARAM if val.len() >= 2 => {
                scp_proto = Some(val[0]);
                scp_param = val[1];
            }
            tlv::KEY_USAGE_QUALIFIER if val.len() == 1 => key_usage = Some(val[0]),
            tlv::KEY_TYPE if val.len() == 1 => key_type = Some(val[0]),
            tlv::KEY_LEN if val.len() == 1 => key_len = Some(val[0]),
            tlv::HOST_CONTEXT => host_context = val.to_vec(),
            _ => {}
        }
        inner = &inner[1 + vhdr + vlen..];
    }

    Some((
        ParsedCrt {
            raw_a6_tlv,
            scp_proto: scp_proto?,
            scp_param,
            key_usage: key_usage?,
            key_type: key_type?,
            key_len: key_len?,
            host_context,
        },
        &buf[total..],
    ))
}

fn parse_tag_5f49(buf: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    if buf.len() < 3 || buf[0] != 0x5F || buf[1] != 0x49 {
        return None;
    }
    let (len, hdr) = parse_ber_len(&buf[2..])?;
    let total = 2 + hdr + len;
    if buf.len() < total {
        return None;
    }
    Some((buf[..total].to_vec(), &buf[2 + hdr..total]))
}

fn split_u8_tlv(buf: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if *buf.first()? != expected_tag {
        return None;
    }
    let (len, hdr) = parse_ber_len(&buf[1..])?;
    let total = 1 + hdr + len;
    if buf.len() < total {
        return None;
    }
    Some((&buf[..total], &buf[total..]))
}

fn parse_single_u8_tlv(buf: &[u8], expected_tag: u8) -> Option<&[u8]> {
    if *buf.first()? != expected_tag {
        return None;
    }
    let (len, hdr) = parse_ber_len(&buf[1..])?;
    if buf.len() < 1 + hdr + len {
        return None;
    }
    Some(&buf[1 + hdr..1 + hdr + len])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ccid::apdu::{ApduAssembler, AssembledApdu};
    use crate::scp::certs::ScpKeySeeds;
    use crate::scp::channel::AesSessionKey;

    #[test]
    fn test_scp11b_x963_kdf_known_answer_vector_3byte_shared_info() {
        // Verify exact GP Amendment F 3-byte SharedInfo = [0x3C, 0x88, 0x10] (no extra 0x00 HostID byte!)
        let z = [0xA5u8; 64];
        let crt = ParsedCrt {
            raw_a6_tlv: Vec::new(),
            scp_proto: scp_id::SCP11,
            scp_param: 0x00,
            key_usage: 0x3C,
            key_type: 0x88,
            key_len: 0x10, // AES-128 (yubikit default)
            host_context: Vec::new(),
        };
        let keys = derive_scp11b_x963_keys(&z, &crt).unwrap();

        // Reference calculation: SHA256(Z || 0x00000001 || 3C 88 10) || SHA256(Z || 0x00000002 || 3C 88 10)
        let mut h1 = Sha256::new();
        h1.update(z);
        h1.update([0x00, 0x00, 0x00, 0x01]);
        h1.update([0x3C, 0x88, 0x10]);
        let b1 = h1.finalize();

        match (&keys.receipt_key, &keys.s_enc) {
            (AesSessionKey::Aes128(rk), AesSessionKey::Aes128(se)) => {
                assert_eq!(rk, &b1[0..16]);
                assert_eq!(se, &b1[16..32]);
            }
            _ => panic!("expected AES-128 keys"),
        }
    }

    #[test]
    fn test_scp11b_aes128_and_aes256_plus_exp_gp_kem_suites() {
        let seeds = ScpKeySeeds::random();
        let mat = Arc::new(ScpProvisionedMaterial::from_seeds(&seeds));
        let mut sd = ScpSecurityDomain::new(mat.clone());
        let mut asm = ApduAssembler::default();

        // Test SCP11b with both AES-128 (0x10) and AES-256 (0x20), plus all 3 EXP-GP-KEM suites (AES-256)
        for (suite, key_len, ca) in [
            (ScpSuite::Scp11bP256, 0x10, &mat.ca_cert_scp11b),
            (ScpSuite::Scp11bP256, 0x20, &mat.ca_cert_scp11b),
            (ScpSuite::ExpGpKem768, 0x20, &mat.ca_cert_exp_kem768),
            (
                ScpSuite::ExpGpKemHybridP256MlKem768,
                0x20,
                &mat.ca_cert_exp_hybrid,
            ),
            (ScpSuite::ExpGpKem1024, 0x20, &mat.ca_cert_exp_kem1024),
        ] {
            sd.reset_session();

            let gd_capdu = PendingHostHandshake::build_get_data_bf21_apdu(suite);
            let bf21 = match asm.feed(&gd_capdu) {
                AssembledApdu::Complete { p1, p2, data, .. } => {
                    sd.handle_get_data(p1, p2, &data).expect("GET DATA ok")
                }
                other => panic!("unexpected {other:?}"),
            };

            // Verify PQC suites reject AES-128 downgrade
            if suite.is_pqc() {
                assert!(
                    PendingHostHandshake::begin_with_key_len(suite, 0x10, &bf21, Some(ca)).is_err()
                );
            }

            let (pending, auth_capdu) =
                PendingHostHandshake::begin_with_key_len(suite, key_len, &bf21, Some(ca))
                    .expect("begin ok");
            let auth_resp = match asm.feed(&auth_capdu) {
                AssembledApdu::Complete { p1, p2, data, .. } => {
                    let (est_suite, r) = sd
                        .handle_internal_authenticate(p1, p2, &data)
                        .expect("INTERNAL AUTHENTICATE ok");
                    assert_eq!(est_suite, suite);
                    r
                }
                other => panic!("unexpected {other:?}"),
            };

            let mut host_chan = pending.finish(&auth_resp).expect("finish receipt ok");
            assert_eq!(host_chan.key_bits(), (key_len as u16) * 8);

            // Test both Short APDU (1-byte Lcc) and Extended APDU (3-byte 00 LccHi LccLo)
            for use_ext in [false, true] {
                let payload = if use_ext { vec![0x42; 5000] } else { vec![0x04] };
                let sec_capdu =
                    host_chan.wrap_command_apdu_mode(0x80, ins::NFCCTAP_MSG, 0, 0, &payload, use_ext);
                let rapdu = match asm.feed(&sec_capdu) {
                    AssembledApdu::Complete {
                        cla,
                        ins,
                        p1,
                        p2,
                        data,
                        is_extended,
                        ..
                    } => {
                        let se_chan = sd.active_channel_mut().unwrap();
                        let (_, _, _, _, plain) = se_chan
                            .unwrap_command(cla, ins, p1, p2, &data, is_extended)
                            .expect("SE unwrap ok");
                        assert_eq!(plain, payload);
                        let reply = if use_ext { vec![0x99; 9000] } else { vec![0x00, 0xA1] };
                        se_chan.wrap_response(&reply, sw::SUCCESS)
                    }
                    other => panic!("unexpected {other:?}"),
                };
                let (dec_reply, status) =
                    host_chan.unwrap_response_apdu(&rapdu).expect("Host unwrap ok");
                assert_eq!(status, sw::SUCCESS);
                assert_eq!(dec_reply.len(), if use_ext { 9000 } else { 2 });
            }
        }
    }
}
