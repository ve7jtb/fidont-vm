//! Dynamic FIDO MDS3 MetadataStatement generator & algorithm profile presets.
//!
//! OpenSK's `Ctap::get_info()` / `AuthenticatorGetInfoResponse` is the single source of truth
//! for the entire `authenticatorGetInfo` object as well as the derived top-level MDS3 fields
//! (`aaguid`, `authenticatorVersion`, `authenticationAlgorithms`, `attestationFormats`,
//! `userVerificationDetails`, and MTC vs. Packed attestation roots).

use crate::attestation::{PackedAttestationConfig, root_ca_cert_and_subject};
use opensk::ctap::data_formats::{AuthenticatorTransport, PublicKeyCredentialType};
use opensk::ctap::response::AuthenticatorGetInfoResponse;



/// All 22 supported credential COSE algorithms with their FIDO MDS3 `authenticationAlgorithms` name.
pub const ALL_CRED_ALGS: &[(i64, &str)] = &[
    (-7, "secp256r1_ecdsa_sha256_raw"),
    (-35, "secp384r1_ecdsa_sha384_raw"),
    (-36, "secp521r1_ecdsa_sha512_raw"),
    (-47, "secp256k1_ecdsa_sha256_raw"),
    (-267, "brainpoolp384r1_ecdsa_sha384_raw"),
    (-268, "brainpoolp512r1_ecdsa_sha512_raw"),
    (-8, "ed25519_eddsa_sha512_raw"),
    (-53, "ed448_eddsa_shake256_raw"),
    (-48, "mldsa44_mldsa_raw"),
    (-49, "mldsa65_mldsa_raw"),
    (-50, "mldsa87_mldsa_raw"),
    (-56, "mldsa65_es384_raw"),
    (-57, "mldsa87_es384_raw"),
    (-59, "fndsa512_fndsa_raw"),
    (-60, "fndsa1024_fndsa_raw"),
    (-37, "rsassa_pss_sha256_raw"),
    (-38, "rsassa_pss_sha384_raw"),
    (-39, "rsassa_pss_sha512_raw"),
    (-257, "rsassa_pkcsv15_sha256_raw"),
    (-258, "rsassa_pkcsv15_sha384_raw"),
    (-259, "rsassa_pkcsv15_sha512_raw"),
    (-65535, "rsassa_pkcsv15_sha1_raw"),
];

pub use opensk::ctap::preview_sign::SUPPORTED_PREVIEW_SIGN_ALGS as ALL_PREVIEW_SIGN_ALGS;

/// Returns `(display_name, tier, family, group)` for a CTAP2 credential COSE algorithm.
/// - `tier`: `"fido"` (FIDO Supported) vs `"experimental"` (FN-DSA, PQ/T Composite, Brainpool)
/// - `family`: `"classical"` vs `"pq"`
pub(crate) fn cred_alg_meta(alg: i64) -> (&'static str, &'static str, &'static str, &'static str) {
    match alg {
        -7 => ("ES256", "fido", "classical", "fido_classical"),
        -35 => ("ES384", "fido", "classical", "fido_classical"),
        -36 => ("ES512", "fido", "classical", "fido_classical"),
        -47 => ("ES256K", "fido", "classical", "fido_classical"),
        -8 => ("EdDSA (Ed25519)", "fido", "classical", "fido_classical"),
        -53 => ("Ed448", "fido", "classical", "fido_classical"),
        -37 => ("PS256", "fido", "classical", "fido_classical"),
        -38 => ("PS384", "fido", "classical", "fido_classical"),
        -39 => ("PS512", "fido", "classical", "fido_classical"),
        -257 => ("RS256", "fido", "classical", "fido_classical"),
        -258 => ("RS384", "fido", "classical", "fido_classical"),
        -259 => ("RS512", "fido", "classical", "fido_classical"),
        -48 => ("ML-DSA-44", "fido", "pq", "fido_pq"),
        -49 => ("ML-DSA-65", "fido", "pq", "fido_pq"),
        -50 => ("ML-DSA-87", "fido", "pq", "fido_pq"),
        -267 => ("ESB384 (Brainpool)", "experimental", "classical", "exp_classical"),
        -268 => ("ESB512 (Brainpool)", "experimental", "classical", "exp_classical"),
        -65535 => ("RS1 (Legacy SHA-1)", "experimental", "classical", "exp_classical"),
        -59 => ("FN-DSA-512", "experimental", "pq", "exp_pq"),
        -60 => ("FN-DSA-1024", "experimental", "pq", "exp_pq"),
        -56 => ("ML-DSA-65-ES384", "experimental", "pq", "exp_pq"),
        -57 => ("ML-DSA-87-ES384", "experimental", "pq", "exp_pq"),
        _ => ("Unknown", "experimental", "other", "other"),
    }
}

/// Use the dashboard's classifications and OpenSK's actual supported algorithms.
pub fn preset_disabled_algorithms(preset: &str) -> Option<(Vec<i64>, Vec<i64>)> {
    let keep: fn(i64) -> bool = match preset.trim().to_ascii_lowercase().as_str() {
        "all" => |_| true,
        "classical" => |a| cred_alg_meta(a).2 == "classical" && a != -65535,
        "pq" => |a| cred_alg_meta(a).2 == "pq",
        "mldsa" => |a| matches!(a, -48 | -49 | -50),
        "fido" | "standard" | "fido_supported" => |a| cred_alg_meta(a).1 == "fido",
        "experimental" => |a| cred_alg_meta(a).1 == "experimental",
        "composite" => |a| matches!(a, -56 | -57),
        "es256" => |a| a == -7,
        _ => return None,
    };
    let disabled = opensk::ctap::SUPPORTED_CRED_PARAMS
        .iter()
        .map(|p| p.alg as i64)
        .filter(|&a| !keep(a))
        .collect();
    Some((disabled, Vec::new()))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

include!(concat!(env!("OUT_DIR"), "/mtc.rs"));

#[derive(Clone, Debug, Default)]
pub(crate) struct MtcTrust([Option<([u8; 32], bool)>; 2], bool, Option<String>);

impl MtcTrust {
    pub(crate) fn refresh(&mut self, store: &impl opensk::api::persist::Persist) {
        use opensk::api::persist::AttestationId::{Batch, Enterprise};
        use sha2::{Digest, Sha256};
        let Ok(guid) = store.aaguid() else {
            *self = Self::default();
            return;
        };
        for (index, role) in [Batch, Enterprise].into_iter().enumerate() {
            let slot = &mut self.0[index];
            let Ok(Some(att)) = store.get_attestation(role) else {
                if index == 0 { self.1 = false; self.2 = None; }
                *slot = None;
                continue;
            };
            let hash: [u8; 32] = Sha256::new().chain_update(guid)
                .chain_update(Sha256::digest(&att.certificate))
                .chain_update(Sha256::digest(&att.wrapped_private_key)).finalize().into();
            if slot.is_none_or(|(old, _)| old != hash) {
                if index == 0 {
                    self.1 = opensk::ctap::mtc::ProvisionedMtcAttestation::from_bytes(&att.certificate)
                        .is_some_and(|bundle| bundle.x5c.is_none());
                    self.2 = crate::attestation::checked_packed_leaf(&att, &guid).ok().flatten()
                        .map(|der| format!("{:x}", Sha256::digest(der)));
                }
                *slot = Some((hash, matches_anchor(&att, &guid, index).is_some()));
            }
        }
    }

    pub(crate) fn leaf_sha256(&self) -> &str {
        self.2.as_deref().unwrap_or("")
    }

    pub(crate) fn validated(&self, role: usize) -> bool {
        self.0[role].is_some_and(|(_, valid)| valid)
    }

    pub(crate) fn types(&self, profile: &crate::attestation::BatchProfile) -> &'static str {
        use crate::attestation::BatchProfile::*;
        match profile {
            Surrogate => r#""basic_surrogate""#,
            TpmEs256 | TpmRs256 => r#""attca", "basic_full""#,
            Unknown if !self.validated(0) => "",
            _ if self.validated(0) && self.1 => r#""basic_full", "basic_surrogate""#,
            _ => r#""basic_full""#,
        }
    }

    fn anchors(&self) -> Option<String> {
        let entries = [include_str!("../../metadata/mtc_batch_trust_anchor.json"),
                       include_str!("../../metadata/enterprise_mtc_trust_anchor.json")];
        let valid: Vec<_> = entries.into_iter().zip(self.0)
            .filter_map(|(entry, status)| status?.1.then_some(entry.trim())).collect();
        (!valid.is_empty()).then(|| format!("[{}]", valid.join(",")))
    }
}

/// Check the batch proof and signer against the pinned inventory before importing it.
pub fn valid_batch_mtc(att: &opensk::api::persist::Attestation, guid: &[u8;16]) -> bool {
    matches_anchor(att, guid, 0).is_some()
}

fn matches_anchor(att: &opensk::api::persist::Attestation, guid: &[u8; 16], index: usize) -> Option<()> {
    use crate::env::PiEnv;
    use opensk::api::private_key::PrivateKey;
    use opensk::ctap::mtc::{MtcProof, ProvisionedMtcAttestation, compute_mtc_root_hash};
    use sha2::{Digest, Sha256};
    let cert = ProvisionedMtcAttestation::from_bytes(&att.certificate)?.cert;
    let proof = MtcProof::from_tls_bytes(&cert.mtc_proof)?;
    let (ca, log, start, end, root, keys) = TRUST[index];
    if cert.ca_id.as_slice() != ca || cert.serial >> 48 != log
        || !(start..end).contains(&(cert.serial & ((1 << 48) - 1)))
        || (proof.start, proof.end) != (start, end) {
        return None;
    }
    let key = PrivateKey::<PiEnv>::from_attestation_bytes(&att.wrapped_private_key)?;
    let mut public = Vec::new();
    opensk::ctap::cbor_write(sk_cbor::Value::from(key.get_pub_key().ok()?), &mut public).ok()?;
    if index == 0 && !keys.iter().any(|(serial, hash)| {
        *serial == cert.serial && hash[..] == Sha256::digest(&public)[..]
    }) {
        return None;
    }
    let computed = compute_mtc_root_hash::<opensk::env::Sha<PiEnv>>(&cert, &public, guid)?;
    (computed[..] == root[..]).then_some(())
}

fn format_aaguid_uuid(aaguid: &[u8; 16]) -> (String, String) {
    let hex32 = hex_encode(aaguid);
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &hex32[0..8],
        &hex32[8..12],
        &hex32[12..16],
        &hex32[16..20],
        &hex32[20..32]
    );
    (uuid, hex32)
}

fn transport_str(t: &AuthenticatorTransport) -> &'static str {
    match t {
        AuthenticatorTransport::Usb => "usb",
        AuthenticatorTransport::Nfc => "nfc",
        AuthenticatorTransport::Ble => "ble",
        AuthenticatorTransport::Hybrid => "hybrid",
        AuthenticatorTransport::Internal => "internal",
    }
}

fn cred_type_str(t: &PublicKeyCredentialType) -> &'static str {
    match t {
        PublicKeyCredentialType::PublicKey => "public-key",
        PublicKeyCredentialType::Unknown => "unknown",
    }
}

fn mds3_alg_name(cose_alg: i64) -> Option<&'static str> {
    ALL_CRED_ALGS
        .iter()
        .find(|(id, _)| *id == cose_alg)
        .map(|(_, name)| *name)
}

fn format_string_array_inline(items: &[String]) -> String {
    let inner = items
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[ {inner} ]")
}

fn format_u64_array_inline(items: &[u64]) -> String {
    let inner = items
        .iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!("[ {inner} ]")
}

/// Converts OpenSK's authoritative `AuthenticatorGetInfoResponse` directly into the
/// FIDO MDS3 `authenticatorGetInfo` JSON object (indented for embedding at 2-space root indent).
pub fn get_info_to_json(info: &AuthenticatorGetInfoResponse) -> String {
    let mut fields: Vec<String> = Vec::new();

    // 0x01: versions
    fields.push(format!(
        "    \"versions\": {}",
        format_string_array_inline(&info.versions)
    ));

    // 0x02: extensions
    if let Some(exts) = &info.extensions {
        if exts.is_empty() {
            fields.push("    \"extensions\": []".to_string());
        } else {
            let body = exts
                .iter()
                .map(|e| format!("      \"{}\"", json_escape(e)))
                .collect::<Vec<_>>()
                .join(",\n");
            fields.push(format!("    \"extensions\": [\n{body}\n    ]"));
        }
    }

    // 0x03: aaguid (16 bytes -> 32 lowercase hex chars)
    fields.push(format!("    \"aaguid\": \"{}\"", hex_encode(&info.aaguid)));

    // 0x04: options
    if let Some(opts) = &info.options {
        if opts.is_empty() {
            fields.push("    \"options\": {}".to_string());
        } else {
            let body = opts
                .iter()
                .map(|(k, v)| format!("      \"{}\": {v}", json_escape(k)))
                .collect::<Vec<_>>()
                .join(",\n");
            fields.push(format!("    \"options\": {{\n{body}\n    }}"));
        }
    }

    // 0x05: maxMsgSize
    if let Some(v) = info.max_msg_size {
        fields.push(format!("    \"maxMsgSize\": {v}"));
    }

    // 0x06: pinUvAuthProtocols
    if let Some(protos) = &info.pin_protocols {
        fields.push(format!(
            "    \"pinUvAuthProtocols\": {}",
            format_u64_array_inline(protos)
        ));
    }

    // 0x07: maxCredentialCountInList
    if let Some(v) = info.max_credential_count_in_list {
        fields.push(format!("    \"maxCredentialCountInList\": {v}"));
    }

    // 0x08: maxCredentialIdLength
    if let Some(v) = info.max_credential_id_length {
        fields.push(format!("    \"maxCredentialIdLength\": {v}"));
    }

    // 0x09: transports
    if let Some(transports) = &info.transports {
        let names: Vec<String> = transports
            .iter()
            .map(|t| transport_str(t).to_string())
            .collect();
        fields.push(format!(
            "    \"transports\": {}",
            format_string_array_inline(&names)
        ));
    }

    // 0x0A: algorithms
    if let Some(algs) = &info.algorithms {
        if algs.is_empty() {
            fields.push("    \"algorithms\": []".to_string());
        } else {
            let body = algs
                .iter()
                .map(|p| {
                    format!(
                        "      {{\n        \"type\": \"{}\",\n        \"alg\": {}\n      }}",
                        cred_type_str(&p.cred_type),
                        p.alg as i64
                    )
                })
                .collect::<Vec<_>>()
                .join(",\n");
            fields.push(format!("    \"algorithms\": [\n{body}\n    ]"));
        }
    }

    // 0x0B: maxSerializedLargeBlobArray
    if let Some(v) = info.max_serialized_large_blob_array {
        fields.push(format!("    \"maxSerializedLargeBlobArray\": {v}"));
    }

    // 0x0C: forcePINChange
    if let Some(v) = info.force_pin_change {
        fields.push(format!("    \"forcePINChange\": {v}"));
    }

    // 0x0D: minPINLength
    fields.push(format!("    \"minPINLength\": {}", info.min_pin_length));

    // 0x0E: firmwareVersion
    if let Some(v) = info.firmware_version {
        fields.push(format!("    \"firmwareVersion\": {v}"));
    }

    // 0x0F: maxCredBlobLength
    if let Some(v) = info.max_cred_blob_length {
        fields.push(format!("    \"maxCredBlobLength\": {v}"));
    }

    // 0x10: maxRPIDsForSetMinPINLength
    if let Some(v) = info.max_rp_ids_for_set_min_pin_length {
        fields.push(format!("    \"maxRPIDsForSetMinPINLength\": {v}"));
    }

    // 0x11: preferredPlatformUvAttempts
    if let Some(v) = info.preferred_platform_uv_attempts {
        fields.push(format!("    \"preferredPlatformUvAttempts\": {v}"));
    }

    // 0x12: uvModality
    if let Some(v) = info.uv_modality {
        fields.push(format!("    \"uvModality\": {v}"));
    }

    // 0x13: certifications
    if let Some(certs) = &info.certifications {
        if certs.is_empty() {
            fields.push("    \"certifications\": {}".to_string());
        } else {
            let body = certs
                .iter()
                .map(|(k, v)| format!("      \"{}\": {v}", json_escape(k)))
                .collect::<Vec<_>>()
                .join(",\n");
            fields.push(format!("    \"certifications\": {{\n{body}\n    }}"));
        }
    }

    // 0x14: remainingDiscoverableCredentials
    if let Some(v) = info.remaining_discoverable_credentials {
        fields.push(format!("    \"remainingDiscoverableCredentials\": {v}"));
    }

    // 0x16: attestationFormats
    if let Some(fmts) = &info.attestation_formats {
        fields.push(format!(
            "    \"attestationFormats\": {}",
            format_string_array_inline(fmts)
        ));
    }

    // 0x19: encIdentifier (32-byte bstr -> 64 lowercase hex chars)
    if let Some(bytes) = &info.enc_identifier {
        fields.push(format!("    \"encIdentifier\": \"{}\"", hex_encode(bytes)));
    }

    // 0x1E: encCredStoreState (32-byte bstr -> 64 lowercase hex chars)
    if let Some(bytes) = &info.enc_cred_store_state {
        fields.push(format!(
            "    \"encCredStoreState\": \"{}\"",
            hex_encode(bytes)
        ));
    }

    // 0x1F: authenticatorConfigCommands
    if let Some(cmds) = &info.authenticator_config_commands {
        fields.push(format!(
            "    \"authenticatorConfigCommands\": {}",
            format_u64_array_inline(cmds)
        ));
    }

    format!("{{\n{}\n  }}", fields.join(",\n"))
}

/// Generates a complete FIDO MDS3 MetadataStatement JSON string derived directly from
/// OpenSK's authoritative `AuthenticatorGetInfoResponse` and active attestation config.
pub fn generate_mds3_metadata_json(
    info: &AuthenticatorGetInfoResponse,
    packed_cfg: PackedAttestationConfig,
) -> String {
    metadata_for_profile(
        info,
        &crate::attestation::BatchProfile::Generated(packed_cfg),
    )
}

pub fn metadata_for_profile(
    info: &AuthenticatorGetInfoResponse,
    profile: &crate::attestation::BatchProfile,
) -> String {
    verified_metadata(info, profile, &MtcTrust::default())
}

/// MDS statements preserve feature presence, not per-request ciphertext.
/// Consume an owned snapshot so the CTAP response is never modified.
pub(crate) fn conformance_metadata(
    mut info: AuthenticatorGetInfoResponse,
    profile: &crate::attestation::BatchProfile,
    trust: &MtcTrust,
) -> String {
    for bytes in [&mut info.enc_identifier, &mut info.enc_cred_store_state]
        .into_iter()
        .flatten()
    {
        bytes.clear();
    }
    verified_metadata(&info, profile, trust)
}

pub(crate) fn verified_metadata(
    info: &AuthenticatorGetInfoResponse,
    profile: &crate::attestation::BatchProfile,
    trust: &MtcTrust,
) -> String {
    use crate::attestation::BatchProfile;
    let (aaguid_uuid, _) = format_aaguid_uuid(&info.aaguid);
    let fw_version = info.firmware_version.unwrap_or(0);

    let auth_alg_names: Vec<&str> = info
        .algorithms
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|p| mds3_alg_name(p.alg as i64))
        .collect();
    let auth_algs_json = auth_alg_names
        .iter()
        .map(|name| format!("    \"{name}\""))
        .collect::<Vec<_>>()
        .join(",\n");

    let att_formats: Vec<String> = info
        .attestation_formats
        .clone()
        .unwrap_or_else(|| vec!["packed".to_string()]);
    let supports_mtc = att_formats.iter().any(|f| f == "mtc");
    let supports_packed = att_formats.iter().any(|f| f == "packed");
    let top_att_formats_json = att_formats
        .iter()
        .map(|f| format!("    \"{}\"", json_escape(f)))
        .collect::<Vec<_>>()
        .join(",\n");

    // Attestation Root Certificates: include MTC Root CA + mtcTrustAnchors only when MTC is provisioned,
    // plus the active non-PQ Packed Root CA when packed attestation is supported.
    let (mtc_root_opt, mtc_anchors_opt) = if supports_mtc && let Some(anchors) = trust.anchors() {
        (Some(base64_encode(include_bytes!(concat!(env!("OUT_DIR"), "/root0.der")))), Some(anchors))
    } else {
        (None, None)
    };
    let mut roots: Vec<String> = Vec::new();
    if let Some(mtc_root) = mtc_root_opt {
        roots.push(mtc_root);
    }
    let packed_root = match profile {
        BatchProfile::Generated(cfg) => Some(root_ca_cert_and_subject(cfg.cert_sig).0),
        BatchProfile::TpmEs256 => Some(crate::attestation::tpm_aik_attestation(false).2),
        BatchProfile::TpmRs256 => Some(crate::attestation::tpm_aik_attestation(true).2),
        BatchProfile::External(root) => Some(root.clone()),
        _ => None,
    };
    if supports_packed && let Some(packed_root_der) = packed_root {
        let packed_root_b64 = base64_encode(&packed_root_der);
        if !roots.contains(&packed_root_b64) {
            roots.push(packed_root_b64);
        }
    }
    let roots_json = roots
        .iter()
        .map(|r| format!("    \"{r}\""))
        .collect::<Vec<_>>()
        .join(",\n");

    let mtc_anchors_section = match mtc_anchors_opt {
        Some(anchors) => format!("  \"mtcTrustAnchors\": {anchors},\n"),
        None => String::new(),
    };

    let min_pin = info.min_pin_length.max(4);
    let always_uv = info
        .options
        .as_deref()
        .and_then(|opts| opts.iter().find(|(k, _)| k == "alwaysUv").map(|(_, v)| *v))
        .unwrap_or(false);

    let uv_details_json = if always_uv {
        format!(
            r#"    [
      {{ "userVerificationMethod": "presence_internal" }},
      {{
        "userVerificationMethod": "passcode_external",
        "caDesc": {{ "base": 10, "minLength": {min_pin}, "maxRetries": 8, "blockSlowdown": 0 }}
      }}
    ],
    [
      {{
        "userVerificationMethod": "passcode_external",
        "caDesc": {{ "base": 10, "minLength": {min_pin}, "maxRetries": 8, "blockSlowdown": 0 }}
      }}
    ]"#
        )
    } else {
        format!(
            r#"    [
      {{ "userVerificationMethod": "presence_internal" }},
      {{
        "userVerificationMethod": "passcode_external",
        "caDesc": {{ "base": 10, "minLength": {min_pin}, "maxRetries": 8, "blockSlowdown": 0 }}
      }}
    ],
    [ {{ "userVerificationMethod": "presence_internal" }} ],
    [ {{ "userVerificationMethod": "none" }} ],
    [
      {{
        "userVerificationMethod": "passcode_external",
        "caDesc": {{ "base": 10, "minLength": {min_pin}, "maxRetries": 8, "blockSlowdown": 0 }}
      }}
    ]"#
        )
    };

    let label = match profile {
        BatchProfile::Generated(cfg) => format!(
            "Packed Batch: {} / Root+Leaf: {}",
            cfg.batch_key.label(),
            cfg.cert_sig.label()
        ),
        BatchProfile::Surrogate => "Self-attestation".into(),
        BatchProfile::TpmEs256 => "TPM 2.0 (ES256 AIK)".into(),
        BatchProfile::TpmRs256 => "TPM 2.0 (RS256 AIK)".into(),
        BatchProfile::External(_) => "External batch".into(),
        BatchProfile::Unknown => "Batch issuer unavailable".into(),
    };
    let types = trust.types(profile);
    let desc = format!(
        "Fidont Post-Quantum Authenticator ({label}, {} algorithms enabled)",
        auth_alg_names.len()
    );
    // Both Pi and VM run the software authenticator via a USB gadget.
    // MDS reserves FIDO2 1.2. Do not infer CTAP versions from U2F.
    let upv = [("FIDO_2_0", 0), ("FIDO_2_1", 1), ("FIDO_2_3", 3)]
        .into_iter()
        .filter(|(v, _)| info.versions.iter().any(|s| s == v))
        .map(|(_, minor)| format!(r#"{{ "major": 1, "minor": {minor} }}"#))
        .collect::<Vec<_>>()
        .join(", ");
    let attachment = if info
        .transports
        .as_ref()
        .is_some_and(|v| v.iter().any(|t| matches!(t, AuthenticatorTransport::Usb)))
    {
        r#""external", "wired""#
    } else {
        r#""external""#
    };
    let key_protection = match profile {
        BatchProfile::TpmEs256 | BatchProfile::TpmRs256 => r#""software", "tpm""#,
        _ => r#""software""#,
    };
    // Overall cryptoStrength is unknown for the mixed experimental profiles.
    let get_info_json = get_info_to_json(info);

    format!(
        r#"{{
  "legalHeader": "Submission of this statement and retrieval and use of this statement indicates acceptance of the appropriate agreement located at https://fidoalliance.org/metadata/metadata-legal-terms/.",
  "aaguid": "{aaguid_uuid}",
  "description": "{desc}",
  "authenticatorVersion": {fw_version},
  "protocolFamily": "fido2",
  "schema": 3,
  "upv": [{upv}],
  "authenticationAlgorithms": [
{auth_algs_json}
  ],
  "publicKeyAlgAndEncodings": [
    "ecc_x962_raw",
    "cose"
  ],
  "attestationTypes": [
    {types}
  ],
  "attestationFormats": [
{top_att_formats_json}
  ],
  "userVerificationDetails": [
{uv_details_json}
  ],
  "keyProtection": [ {key_protection} ],
  "matcherProtection": [ "software" ],
  "attachmentHint": [ {attachment} ],
  "tcDisplay": [],
  "attestationRootCertificates": [
{roots_json}
  ],
{mtc_anchors_section}  "authenticatorGetInfo": {get_info_json}
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::{BatchKeyAlg, CertSigAlg};
    use opensk::Ctap;
    use opensk::api::persist::{Attestation, AttestationId, Persist};
    use opensk::ctap::data_formats::{
        extract_array, extract_bool, extract_byte_string, extract_map, extract_text_string,
        extract_unsigned,
    };
    use opensk::ctap::{cbor_read, cbor_write};
    use opensk::env::Env;
    use opensk::env::test::TestEnv;
    use sk_cbor::Value as CborValue;

    /// Calls OpenSK's real CTAP `authenticatorGetInfo` (`0x04`) and decodes the CBOR map.
    fn cbor_get_info_map(ctap: &mut Ctap<TestEnv>) -> Vec<(u64, CborValue)> {
        let raw = ctap.process_apdu_cbor(&[0x04]);
        assert_eq!(raw[0], 0x00, "CTAP authenticatorGetInfo must succeed");
        let val = cbor_read(&raw[1..]).expect("valid CBOR in GetInfo response");
        extract_map(val)
            .expect("expected CBOR map")
            .into_iter()
            .map(|(k, v)| (extract_unsigned(k).expect("unsigned map key"), v))
            .collect()
    }

    fn cbor_take(map: &mut Vec<(u64, CborValue)>, key: u64) -> Option<CborValue> {
        map.iter()
            .position(|(k, _)| *k == key)
            .map(|idx| map.remove(idx).1)
    }

    fn cbor_text_vec(val: CborValue) -> Vec<String> {
        extract_array(val)
            .expect("expected CBOR array")
            .into_iter()
            .map(|v| extract_text_string(v).expect("expected text string"))
            .collect()
    }

    fn cbor_u64_vec(val: CborValue) -> Vec<u64> {
        extract_array(val)
            .expect("expected CBOR array")
            .into_iter()
            .map(|v| extract_unsigned(v).expect("expected unsigned int"))
            .collect()
    }

    fn cbor_options_map(val: CborValue) -> Vec<(String, bool)> {
        extract_map(val)
            .expect("expected options map")
            .into_iter()
            .map(|(k, v)| {
                (
                    extract_text_string(k).expect("option key"),
                    extract_bool(v).expect("option bool"),
                )
            })
            .collect()
    }

    fn assert_cbor_matches_metadata(ctap: &mut Ctap<TestEnv>, cfg: PackedAttestationConfig) {
        let mut cbor_map = cbor_get_info_map(ctap);
        let info = ctap.get_info().expect("get_info must succeed");
        let json = generate_mds3_metadata_json(&info, cfg);
        let get_info_start = json
            .find("\"authenticatorGetInfo\":")
            .expect("authenticatorGetInfo present");
        let get_info_section = &json[get_info_start..];

        // 0x01 versions
        let versions = cbor_text_vec(cbor_take(&mut cbor_map, 0x01).unwrap());
        assert_eq!(info.versions, versions);
        for v in &versions {
            assert!(get_info_section.contains(&format!("\"{v}\"")));
        }
        if !versions.iter().any(|v| v == "U2F_V2") {
            assert!(!get_info_section.contains("\"U2F_V2\""));
        }

        // 0x02 extensions
        let exts = cbor_text_vec(cbor_take(&mut cbor_map, 0x02).unwrap());
        assert_eq!(info.extensions.as_deref().unwrap(), exts.as_slice());
        assert_eq!(
            get_info_section.contains("\"mtc-debug\""),
            exts.iter().any(|e| e == "mtc-debug")
        );
        assert_eq!(
            get_info_section.contains("\"previewSign\""),
            exts.iter().any(|e| e == "previewSign")
        );
        assert_eq!(
            get_info_section.contains("\"previewSign7\""),
            exts.iter().any(|e| e == "previewSign7")
        );

        // 0x04 options (every key/value and absence of "ep" when absent in CBOR)
        let opts = cbor_options_map(cbor_take(&mut cbor_map, 0x04).unwrap());
        for (k, v) in &opts {
            assert!(
                get_info_section.contains(&format!("\"{k}\": {v}")),
                "missing option {k}: {v} in {get_info_section}"
            );
        }
        if !opts.iter().any(|(k, _)| k == "ep") {
            assert!(
                !get_info_section.contains("\"ep\":"),
                "ep must be absent when absent from CBOR GetInfo"
            );
        }

        // 0x0C forcePINChange
        if let Some(val) = cbor_take(&mut cbor_map, 0x0C) {
            let expected = extract_bool(val).expect("bool forcePINChange");
            assert!(get_info_section.contains(&format!("\"forcePINChange\": {expected}")));
        }

        // 0x16 attestationFormats
        let fmts = cbor_text_vec(cbor_take(&mut cbor_map, 0x16).unwrap());
        assert_eq!(info.attestation_formats.as_deref().unwrap(), fmts.as_slice());
        assert_eq!(
            get_info_section.contains("\"mtc\""),
            fmts.iter().any(|f| f == "mtc")
        );

        // 0x19 encIdentifier & 0x1E encCredStoreState: 32 bytes -> 64 hex chars (non-empty)
        let enc_id_bytes = extract_byte_string(cbor_take(&mut cbor_map, 0x19).unwrap()).unwrap();
        assert_eq!(enc_id_bytes.len(), 32);
        assert!(!get_info_section.contains("\"encIdentifier\": \"\""));
        let expected_hex = hex_encode(info.enc_identifier.as_ref().unwrap());
        assert_eq!(expected_hex.len(), 64);
        assert!(get_info_section.contains(&format!("\"encIdentifier\": \"{expected_hex}\"")));

        let enc_state_bytes =
            extract_byte_string(cbor_take(&mut cbor_map, 0x1E).unwrap()).unwrap();
        assert_eq!(enc_state_bytes.len(), 32);
        assert!(!get_info_section.contains("\"encCredStoreState\": \"\""));
        let expected_state_hex = hex_encode(info.enc_cred_store_state.as_ref().unwrap());
        assert_eq!(expected_state_hex.len(), 64);
        assert!(
            get_info_section.contains(&format!("\"encCredStoreState\": \"{expected_state_hex}\""))
        );

        // 0x1F authenticatorConfigCommands
        let cmds = cbor_u64_vec(cbor_take(&mut cbor_map, 0x1F).unwrap());
        assert_eq!(
            info.authenticator_config_commands.as_deref().unwrap(),
            cmds.as_slice()
        );
        assert!(get_info_section.contains(&format!(
            "\"authenticatorConfigCommands\": {}",
            format_u64_array_inline(&cmds)
        )));
    }

    #[test]
    fn conformance_export_preserves_presence_without_ciphertext() {
        let mut info = Ctap::new(TestEnv::default()).get_info().unwrap();
        let profile = crate::attestation::BatchProfile::Generated(PackedAttestationConfig::default());
        let trust = MtcTrust::default();
        let json = conformance_metadata(info.clone(), &profile, &trust);
        for (key, bytes) in [
            ("encIdentifier", info.enc_identifier.take().unwrap()),
            ("encCredStoreState", info.enc_cred_store_state.take().unwrap()),
        ] {
            assert_eq!(bytes.len(), 32);
            assert!(json.contains(&format!(r#""{key}": """#)));
            assert!(!json.contains(&hex_encode(&bytes)));
        }
        let absent = conformance_metadata(info, &profile, &trust);
        assert!(!absent.contains("encIdentifier"));
        assert!(!absent.contains("encCredStoreState"));
    }

    #[test]
    fn test_mds3_get_info_parity_default_unprovisioned() {
        let mut ctap = Ctap::new(TestEnv::default());
        let cfg = PackedAttestationConfig::default();
        assert_cbor_matches_metadata(&mut ctap, cfg);

        let info = ctap.get_info().unwrap();
        let json = generate_mds3_metadata_json(&info, cfg);
        assert!(json.contains(r#""keyProtection": [ "software" ]"#));
        assert!(json.contains(r#""matcherProtection": [ "software" ]"#));
        assert!(!json.contains("cryptoStrength"));
        assert!(!json.contains(r#""minor": 2"#));
        for (v, m) in [("FIDO_2_0", 0), ("FIDO_2_1", 1), ("FIDO_2_3", 3)] {
            assert_eq!(
                json.contains(&format!(r#""major": 1, "minor": {m}"#)),
                info.versions.iter().any(|x| x == v)
            );
        }
        // Without MTC or enterprise provisioning:
        assert!(!json.contains("\"ep\":"));
        assert!(json.contains("\"authenticatorConfigCommands\": [ 2, 3 ]"));
        assert!(json.contains("\"attestationFormats\": [ \"packed\" ]"));
        assert!(!json.contains("\"mtc-debug\""));
        assert!(!json.contains("\"mtcTrustAnchors\""));
    }

    #[test]
    fn test_mds3_get_info_parity_always_uv_and_force_pin_change() {
        let mut ctap = Ctap::new(TestEnv::default());
        ctap.env().persist().toggle_always_uv().unwrap();
        ctap.env().persist().force_pin_change().unwrap();

        let cfg = PackedAttestationConfig::default();
        assert_cbor_matches_metadata(&mut ctap, cfg);

        let info = ctap.get_info().unwrap();
        let json = generate_mds3_metadata_json(&info, cfg);
        assert!(json.contains("\"alwaysUv\": true"));
        assert!(json.contains("\"makeCredUvNotRqd\": false"));
        assert!(json.contains("\"forcePINChange\": true"));
        assert!(!json.contains("\"U2F_V2\""));
        assert!(!json.contains("\"userVerificationMethod\": \"none\""));
    }

    #[test]
    fn test_mds3_get_info_parity_enterprise_and_disabled_preview_sign() {
        let mut ctap = Ctap::new(TestEnv::default());
        // Provision an enterprise attestation cert so `ep` and config command 1 appear.
        ctap.env()
            .persist()
            .set_attestation(
                AttestationId::Enterprise,
                Some(&Attestation {
                    wrapped_private_key: vec![0x11; 32],
                    certificate: vec![0x30, 0x82, 0x00, 0x04, 0x05, 0x00],
                }),
            )
            .unwrap();
        // Disable all previewSign algorithms.
        ctap.env()
            .persist()
            .set_disabled_preview_sign_algorithms(ALL_PREVIEW_SIGN_ALGS)
            .unwrap();

        let cfg = PackedAttestationConfig::default();
        assert_cbor_matches_metadata(&mut ctap, cfg);

        let info = ctap.get_info().unwrap();
        let json = generate_mds3_metadata_json(&info, cfg);
        assert!(json.contains("\"ep\": false"));
        assert!(json.contains("\"authenticatorConfigCommands\": [ 1, 2, 3 ]"));
        assert!(json.contains("\"previewSign\""));
        assert!(json.contains("\"previewSign7\""));
    }

    #[test]
    fn types_follow_provisioning() {
        use crate::attestation::BatchProfile::*;
        let mut trust = MtcTrust::default();
        assert_eq!(trust.types(&Unknown), "");
        assert_eq!(trust.types(&Surrogate), r#""basic_surrogate""#);
        assert_eq!(trust.types(&Generated(Default::default())), r#""basic_full""#);
        trust.0[1] = Some(([0;32], true));
        assert_eq!(trust.types(&Unknown), "");
        trust.0[0] = Some(([0;32], true));
        assert_eq!(trust.types(&Unknown), r#""basic_full""#);
        trust.1 = true;
        assert_eq!(trust.types(&Unknown), r#""basic_full", "basic_surrogate""#);
    }

    #[test]
    fn mtc_roles_are_independent() {
        let mut trust = MtcTrust::default();
        assert!(trust.anchors().is_none());
        for index in 0..2 {
            trust.0[index] = Some(([0; 32], true));
            let anchors = trust.anchors().unwrap();
            assert_eq!(anchors.contains("g5k_AQE"), index == 0);
            assert_eq!(anchors.contains("g5k_AQI"), index == 1);
            trust.0[index] = Some(([0; 32], false));
            assert!(trust.anchors().is_none());
        }
    }

    #[test]
    fn test_mds3_get_info_parity_mtc_provisioned() {
        let mut ctap = Ctap::new(TestEnv::default());
        let mut mtc_cbor = Vec::new();
        cbor_write(
            CborValue::map(vec![
                (
                    CborValue::text_string("fmt".to_string()),
                    CborValue::text_string("mtc".to_string()),
                ),
                (
                    CborValue::text_string("mtcCert".to_string()),
                    CborValue::map(vec![
                        (
                            CborValue::text_string("caId".to_string()),
                            CborValue::byte_string(vec![0xAA; 16]),
                        ),
                        (
                            CborValue::text_string("serial".to_string()),
                            CborValue::unsigned(1),
                        ),
                    ]),
                ),
            ]),
            &mut mtc_cbor,
        )
        .unwrap();
        ctap.env()
            .persist()
            .set_attestation(
                AttestationId::Batch,
                Some(&Attestation {
                    wrapped_private_key: vec![0x22; 32],
                    certificate: mtc_cbor,
                }),
            )
            .unwrap();

        let cfg = PackedAttestationConfig::default();
        assert_cbor_matches_metadata(&mut ctap, cfg);

        let info = ctap.get_info().unwrap();
        let json = generate_mds3_metadata_json(&info, cfg);
        assert!(json.contains("\"attestationFormats\": [ \"mtc\", \"packed\" ]"));
        assert!(json.contains("\"mtc-debug\""));
        let mut trust = MtcTrust::default();
        trust.refresh(ctap.env().persist());
        assert!(trust.anchors().is_none());
        assert!(!json.contains("\"mtcTrustAnchors\""));
    }

    #[test]
    fn test_dynamic_mds3_metadata_filters_algorithms_and_updates_roots() {
        let mut ctap = Ctap::new(TestEnv::default());
        let (disabled_c, disabled_ps) = preset_disabled_algorithms("pq").unwrap();
        ctap.env()
            .persist()
            .set_disabled_credential_algorithms(&disabled_c)
            .unwrap();
        ctap.env()
            .persist()
            .set_disabled_preview_sign_algorithms(&disabled_ps)
            .unwrap();

        let cfg = PackedAttestationConfig {
            batch_key: BatchKeyAlg::MlDsa65,
            cert_sig: CertSigAlg::P384,
        };
        assert_cbor_matches_metadata(&mut ctap, cfg);

        let info = ctap.get_info().unwrap();
        let json = generate_mds3_metadata_json(&info, cfg);
        assert!(json.contains("\"mldsa44_mldsa_raw\""));
        assert!(json.contains("\"mldsa65_mldsa_raw\""));
        assert!(json.contains("\"mldsa87_mldsa_raw\""));
        assert!(!json.contains("\"secp256r1_ecdsa_sha256_raw\""));
        assert!(json.contains("\"fndsa512_fndsa_raw\""));
        assert!(json.contains("\"fndsa1024_fndsa_raw\""));
        assert!(json.contains("\"mldsa65_es384_raw\""));
        assert!(json.contains("\"mldsa87_es384_raw\""));
        assert!(json.contains("\"attestationRootCertificates\""));
    }

    #[test]
    fn test_tpm_mds3_metadata_fields_and_aik_manufacturer() {
        use crate::attestation::BatchProfile;
        let mut ctap = Ctap::new(TestEnv::default());
        let mut info = ctap.get_info().unwrap();
        info.attestation_formats = Some(vec!["packed".into(), "tpm".into()]);
        for (profile, use_rsa) in [
            (BatchProfile::TpmEs256, false),
            (BatchProfile::TpmRs256, true),
        ] {
            let json = metadata_for_profile(&info, &profile);
            assert!(json.contains(r#""attca", "basic_full""#));
            assert!(json.contains(r#""keyProtection": [ "software", "tpm" ]"#));
            assert!(json.contains(r#""tpm""#));
            let (_, x5c, root_der) = crate::attestation::tpm_aik_attestation(use_rsa);
            assert!(
                json.contains(&base64_encode(&root_der)),
                "TPM MDS3 metadata must include the AIK Root CA"
            );
            assert!(
                x5c[0].windows(11).any(|w| w == b"id:474F4F47"),
                "TPM AIK cert must carry official TCG vendor ID id:474F4F47"
            );
        }
    }
}
