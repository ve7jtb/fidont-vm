//! Isolated GlobalPlatform `SCP11b` (`Amendment F v1.4`) wire constants and
//! clearly separated **Experimental GP-Styled PQC KEM (`EXP-GP-KEM`)** constants.
//!
//! IMPORTANT PROVENANCE NOTE:
//! - `SCP11` (`0x11`) constants follow GlobalPlatform Card Specification Amendment F v1.4
//!   and SCP03 (Amendment D) secure messaging (`AES-128` / `AES-256` CBC + CMAC).
//! - `EXP_GP_KEM` (`0xF2`, KVN `0x71..0x73`) is an **experimental local PQC/Hybrid GP-style
//!   extension**, NOT normative GlobalPlatform Amendment O (`SCP12`) or Amendment P.

/// Standard ISO 7816 Application Identifiers (`AID`).
pub mod aid {
    /// GlobalPlatform Issuer Security Domain (`A0 00 00 01 51 00 00 00`).
    pub const GP_ISD: &[u8] = &[0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00];
    /// Yubico Security Domain AID (`A0 00 00 05 27 47 11 17`) accepted as an alias for convenience.
    pub const YUBICO_SD: &[u8] = &[0xA0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17];
    /// Official FIDO Alliance U2F / FIDO2 ISO 7816 Applet AID (`A0 00 00 06 47 2F 00 01`).
    pub const FIDO2: &[u8] = &[0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01];
}

/// ISO 7816 / GlobalPlatform INS bytes.
pub mod ins {
    pub const SELECT: u8 = 0xA4;
    pub const PERFORM_SECURITY_OPERATION: u8 = 0x2A;
    pub const INTERNAL_AUTHENTICATE: u8 = 0x88;
    pub const GET_RESPONSE: u8 = 0xC0;
    pub const GET_DATA: u8 = 0xCA;

    /// FIDO NFC / Smart Card CTAP2 CBOR encapsulation (`80 10` cleartext, `84 10` over SCP).
    pub const NFCCTAP_MSG: u8 = 0x10;
    /// FIDO NFC / Smart Card async keepalive / response polling (`80 11` / `84 11`).
    pub const NFCCTAP_GETRESPONSE: u8 = 0x11;
}

/// Protocol Identifiers (`Tag 0x90` first byte).
pub mod scp_id {
    /// Normative GlobalPlatform `SCP11` (`Amendment F v1.4`).
    pub const SCP11: u8 = 0x11;
    /// Private/experimental GP-style KEM identifier (`0xF2` in proprietary range; NOT normative `0x12`).
    pub const EXP_GP_KEM: u8 = 0xF2;
}

/// Key Identifiers (`KID`) and Key Version Numbers (`KVN`).
pub mod kvn {
    /// Standard GlobalPlatform `SCP11b` Key Identifier (`SK.SD.ECKA` = `0x13`).
    pub const KID_SCP11B_ECKA: u8 = 0x13;
    /// Experimental `EXP-GP-KEM` Key Identifier (`0x73`).
    pub const KID_EXP_GP_KEM: u8 = 0x73;

    /// Classical `SCP11b` (`P-256` `ECKA` + `ECDSA-P256` X.509v3 cert chain).
    /// Also accepts `0x00` (default), `0x01`, and `0x03` (common YubiKey KVN) when `KID == 0x13`.
    pub const SCP11B_P256: u8 = 0x11;

    /// Experimental Pure PQC (NIST Level 3): `ML-KEM-768` (FIPS 203) + `ML-DSA-65` (FIPS 204) cert chain.
    pub const EXP_GP_KEM_MLKEM768: u8 = 0x71;
    /// Experimental Hybrid `PQ/T`: `P-256` + `ML-KEM-768` + Composite (`ML-DSA-65 + ES256`) cert chain.
    pub const EXP_GP_KEM_HYBRID_P256_MLKEM768: u8 = 0x72;
    /// Experimental Pure PQC (NIST Level 5): `ML-KEM-1024` (FIPS 203) + `ML-DSA-87` (FIPS 204) cert chain.
    pub const EXP_GP_KEM_MLKEM1024: u8 = 0x73;
}

/// Experimental `EXP-GP-KEM` parameter `i` values (`Tag 0x90` second byte: `[0xF2, param_i]`).
pub mod exp_kem_param {
    /// Unilateral SE-to-OCE with `ML-KEM-768` + `ML-DSA-65`.
    pub const UNILATERAL_MLKEM768: u8 = 0x01;
    /// Unilateral SE-to-OCE Hybrid `PQ/T` (`P-256` + `ML-KEM-768`).
    pub const UNILATERAL_HYBRID_P256_MLKEM768: u8 = 0x02;
    /// Unilateral SE-to-OCE with `ML-KEM-1024` + `ML-DSA-87`.
    pub const UNILATERAL_MLKEM1024: u8 = 0x03;
}

/// BER-TLV tags used in `GET DATA (BF21)` and `INTERNAL AUTHENTICATE (80 88)`.
pub mod tlv {
    /// GlobalPlatform Certificate Store data object (`GET DATA P1=0xBF, P2=0x21`).
    pub const CERT_STORE_BF21: u16 = 0xBF21;
    /// Optional GlobalPlatform Card-Verifiable / Certificate wrapper tag (`7F21`).
    pub const CERT_TAG_7F21: u16 = 0x7F21;
    /// Control Reference Template for Key Agreement (`CRT`).
    pub const CRT_KEY_AGREEMENT: u8 = 0xA6;
    /// Key Identifier / Key Version Number reference (`[KID, KVN]`) inside `GET DATA (BF21)`.
    pub const KEY_REF_83: u8 = 0x83;
    /// SCP identifier and parameter `[scp_id, param_i]`.
    pub const SCP_ID_PARAM: u8 = 0x90;
    /// Key Usage Qualifier (`0x3C` = `C-MAC | C-DEC | R-MAC | R-ENC`).
    pub const KEY_USAGE_QUALIFIER: u8 = 0x95;
    /// Session Key Type (`0x88` = AES).
    pub const KEY_TYPE: u8 = 0x80;
    /// Session Key Length in bytes (`0x10` = AES-128; `0x20` = AES-256).
    pub const KEY_LEN: u8 = 0x81;
    /// Optional HostID / HostRandom context (`0x84`).
    pub const HOST_CONTEXT: u8 = 0x84;
    /// Experimental SE CardRandom context (`0x85`, used only in `EXP-GP-KEM`).
    pub const CARD_CONTEXT: u8 = 0x85;
    /// Ephemeral public key (`SCP11b` `ePK`) or KEM Ciphertext / Hybrid share (`EXP-GP-KEM`) (`5F49`).
    pub const PUBLIC_KEY_OR_KEM_CT: u16 = 0x5F49;
    /// Authentication Receipt (`16`-byte AES-CMAC tag).
    pub const RECEIPT: u8 = 0x86;

    /// Standard Key Usage value: `C-MAC (0x04) | C-DEC (0x08) | R-MAC (0x10) | R-ENC (0x20)` = `0x3C`.
    pub const KEY_USAGE_ENC_MAC_RMAC: u8 = 0x3C;
    /// GlobalPlatform AES key type identifier.
    pub const KEY_TYPE_AES: u8 = 0x88;
    /// AES-128 session key length (`16` bytes — supported for `SCP11b`).
    pub const KEY_LEN_AES128: u8 = 0x10;
    /// AES-256 session key length (`32` bytes — supported for `SCP11b`, required for `EXP-GP-KEM`).
    pub const KEY_LEN_AES256: u8 = 0x20;
}

/// Experimental KDF domain-separation labels for `EXP-GP-KEM` (NIST SP 800-227 / HKDF-SHA256).
pub mod kdf {
    pub const EXP_KEM_SALT_PREFIX: &[u8] = b"FIDOnt-EXP-GP-KEM-v1";
    pub const EXP_KEM_INFO_LABEL: &[u8] = b"EXP-GP-KEM-SessionKeys";
    pub const EXP_KEM_RECEIPT_LABEL: &[u8] = b"EXP-GP-KEM-SE-Receipt";
}

/// Standard ASN.1 DER Object Identifiers (`OID` content bytes) for X.509v3 certificates.
pub mod oid {
    /// `ecPublicKey` (`1.2.840.10045.2.1`)
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    /// `prime256v1` / `secp256r1` (`1.2.840.10045.3.1.7`)
    pub const SECP256R1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    /// `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`)
    pub const ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

    /// NIST `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`)
    pub const ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
    /// NIST `id-ml-dsa-87` (`2.16.840.1.101.3.4.3.19`)
    pub const ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

    /// NIST `id-alg-ml-kem-768` (`2.16.840.1.101.3.4.4.2`)
    pub const ML_KEM_768: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
    /// NIST `id-alg-ml-kem-1024` (`2.16.840.1.101.3.4.4.3`)
    pub const ML_KEM_1024: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];

    /// Experimental Composite Signature `ML-DSA-65 + ECDSA-P256` OID (`1.3.6.1.5.5.7.6.45`)
    pub const COMPOSITE_MLDSA65_ECDSA_P256: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2D];
    /// Experimental Hybrid KEM `P-256 + ML-KEM-768` SPKI OID (`1.3.6.1.5.5.7.6.56`)
    pub const HYBRID_P256_MLKEM768: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x38];

    /// X.500 `commonName` (`2.5.4.3`)
    pub const AT_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    /// X.500 `organizationName` (`2.5.4.10`)
    pub const AT_ORG_NAME: &[u8] = &[0x55, 0x04, 0x0A];
    /// X.509v3 `basicConstraints` (`2.5.29.19`)
    pub const EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
    /// X.509v3 `keyUsage` (`2.5.29.15`)
    pub const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
}
