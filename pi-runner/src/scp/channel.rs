//! GlobalPlatform Secure Messaging (`CLA = 0x84`) session channel (`C-ENC + C-MAC + R-ENC + R-MAC`)
//! conforming to GlobalPlatform SCP03 (Amendment D) and SCP11 (Amendment F):
//! - Supports both `AES-128` (`0x10`) and `AES-256` (`0x20`) session keys.
//! - Uses exact ISO 7816-4 `Lc` wire encoding (`1`-byte Short vs `3`-byte `00 LcHi LcLo` Extended) in `C-MAC`.
//! - Uses exact GlobalPlatform `R-MAC` layout: `CMAC(S-RMAC, MCV || encrypted_resp || SW1 || SW2)`.

use crate::ccid::apdu::{build_extended_capdu, build_short_capdu, sw};
use crate::scp::certs::ScpSuite;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit};
use aes::{Aes128, Aes256};
use cmac::{Cmac, Mac};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const CMAC_TAG_LEN: usize = 8;

/// AES-128 (`16 B`) or AES-256 (`32 B`) session key with automatic zeroization on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub enum AesSessionKey {
    Aes128([u8; 16]),
    Aes256([u8; 32]),
}

impl AesSessionKey {
    pub fn from_slice(b: &[u8]) -> Option<Self> {
        match b.len() {
            16 => Some(Self::Aes128(b.try_into().unwrap())),
            32 => Some(Self::Aes256(b.try_into().unwrap())),
            _ => None,
        }
    }

    pub fn key_len(&self) -> u8 {
        match self {
            Self::Aes128(_) => 16,
            Self::Aes256(_) => 32,
        }
    }
}

/// Derived session keyset (`ReceiptKey`, `S-ENC`, `S-MAC`, `S-RMAC`, `DEK`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ScpSessionKeys {
    pub receipt_key: AesSessionKey,
    pub s_enc: AesSessionKey,
    pub s_mac: AesSessionKey,
    pub s_rmac: AesSessionKey,
    pub dek: AesSessionKey,
}

impl ScpSessionKeys {
    /// Slice `5 * key_len` KDF output bytes (`80 B` for AES-128 or `160 B` for AES-256)
    /// into `(ReceiptKey, S-ENC, S-MAC, S-RMAC, DEK)` per GlobalPlatform Amendment F.
    pub fn from_kdf_output(okm: &[u8], key_len: usize) -> Option<Self> {
        if (key_len != 16 && key_len != 32) || okm.len() < 5 * key_len {
            return None;
        }
        Some(Self {
            receipt_key: AesSessionKey::from_slice(&okm[0..key_len])?,
            s_enc: AesSessionKey::from_slice(&okm[key_len..2 * key_len])?,
            s_mac: AesSessionKey::from_slice(&okm[2 * key_len..3 * key_len])?,
            s_rmac: AesSessionKey::from_slice(&okm[3 * key_len..4 * key_len])?,
            dek: AesSessionKey::from_slice(&okm[4 * key_len..5 * key_len])?,
        })
    }

    pub fn key_bits(&self) -> u16 {
        (self.s_enc.key_len() as u16) * 8
    }
}

/// Active Secure Channel state shared by both the Authenticator (SE) and Host (OCE).
#[derive(Clone)]
pub struct ScpActiveChannel {
    pub suite: ScpSuite,
    keys: ScpSessionKeys,
    mac_chaining: [u8; 16],
    enc_counter: u32,
}

impl ScpActiveChannel {
    pub fn new(suite: ScpSuite, keys: ScpSessionKeys, initial_mcv_receipt: [u8; 16]) -> Self {
        Self {
            suite,
            keys,
            mac_chaining: initial_mcv_receipt,
            enc_counter: 1,
        }
    }

    pub fn counter(&self) -> u32 {
        self.enc_counter
    }

    pub fn key_bits(&self) -> u16 {
        self.keys.key_bits()
    }

    // ========================================================================
    // Server (Secure Element) Side: unwrap C-APDU & wrap R-APDU
    // ========================================================================

    /// Unwrap an incoming `CLA = 0x84` (or `0x04`) Secure Messaging C-APDU,
    /// verifying `C-MAC` with exact ISO 7816-4 Short (`1B`) vs Extended (`3B`) `Lc` encoding
    /// and decrypting `C-ENC`, returning `(cleartext_cla, ins, p1, p2, decrypted_payload)`.
    pub fn unwrap_command(
        &mut self,
        cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        sec_data: &[u8],
        is_extended: bool,
    ) -> Result<(u8, u8, u8, u8, Vec<u8>), u16> {
        if (cla & 0x0C) == 0 {
            return Err(sw::SECURITY_STATUS_NOT_SATISFIED);
        }
        if sec_data.len() < CMAC_TAG_LEN || sec_data.len() > u16::MAX as usize {
            return Err(sw::WRONG_LENGTH);
        }

        let (enc_payload, rx_cmac) = sec_data.split_at(sec_data.len() - CMAC_TAG_LEN);
        let lcc_wire = encode_iso7816_lc(sec_data.len(), is_extended);

        // GlobalPlatform SCP03 / Amendment F C-MAC input:
        // MCV (16B) || [CLA, INS, P1, P2] || Lcc_wire (1B or 3B) || enc_payload
        let full_cmac = compute_cmac(
            &self.keys.s_mac,
            &[
                &self.mac_chaining,
                &[cla, ins, p1, p2],
                &lcc_wire,
                enc_payload,
            ],
        );

        if !bool::from(full_cmac[..CMAC_TAG_LEN].ct_eq(rx_cmac)) {
            return Err(sw::SECURITY_STATUS_NOT_SATISFIED);
        }

        // Advance MCV to full 16-byte C-MAC per GlobalPlatform Amendment D / F
        self.mac_chaining = full_cmac;

        let plaintext = if enc_payload.is_empty() {
            Vec::new()
        } else {
            let icv = compute_icv(&self.keys.s_enc, self.enc_counter, false);
            aes_cbc_decrypt_iso9797(&self.keys.s_enc, &icv, enc_payload)
                .ok_or(sw::INCORRECT_SM_DATA_OBJECTS)?
        };

        let clear_cla = cla & !0x0C;
        Ok((clear_cla, ins, p1, p2, plaintext))
    }

    /// Encrypt an outgoing response payload (`R-ENC`) and append GlobalPlatform `R-MAC` + `SW1 || SW2`,
    /// then increment the session encryption counter.
    pub fn wrap_response(&mut self, plain_resp: &[u8], status_sw: u16) -> Vec<u8> {
        let is_success_or_warn = status_sw == sw::SUCCESS
            || status_sw == sw::FIDO_KEEPALIVE_UP_NEEDED
            || (status_sw & 0xFF00) == 0x6200
            || (status_sw & 0xFF00) == 0x6300;

        if !is_success_or_warn && plain_resp.is_empty() {
            self.enc_counter = self.enc_counter.wrapping_add(1);
            return status_sw.to_be_bytes().to_vec();
        }

        let enc_resp = if plain_resp.is_empty() {
            Vec::new()
        } else {
            let icv = compute_icv(&self.keys.s_enc, self.enc_counter, true);
            aes_cbc_encrypt_iso9797(&self.keys.s_enc, &icv, plain_resp)
        };

        let sw_bytes = status_sw.to_be_bytes();
        // GlobalPlatform SCP03 / Amendment F R-MAC input:
        // MCV (16B) || encrypted_response_data || SW1 || SW2 (NO length prefix!)
        let full_rmac = compute_cmac(
            &self.keys.s_rmac,
            &[&self.mac_chaining, &enc_resp, &sw_bytes],
        );

        self.enc_counter = self.enc_counter.wrapping_add(1);

        let mut out = Vec::with_capacity(enc_resp.len() + CMAC_TAG_LEN + 2);
        out.extend_from_slice(&enc_resp);
        out.extend_from_slice(&full_rmac[..CMAC_TAG_LEN]);
        out.extend_from_slice(&sw_bytes);
        out
    }

    // ========================================================================
    // Client (Off-Card Entity / Host) Side: wrap C-APDU & unwrap R-APDU
    // ========================================================================

    /// Wrap a cleartext command into an Extended-Length `CLA | 0x04` (`0x84`) Secure Messaging C-APDU.
    pub fn wrap_command_apdu(
        &mut self,
        clear_cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        plain_data: &[u8],
    ) -> Vec<u8> {
        self.wrap_command_apdu_mode(clear_cla, ins, p1, p2, plain_data, true)
    }

    /// Wrap a cleartext command into either a Short (`!use_extended`, `Lcc <= 255`) or
    /// Extended (`use_extended`) `CLA | 0x04` Secure Messaging C-APDU.
    pub fn wrap_command_apdu_mode(
        &mut self,
        clear_cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        plain_data: &[u8],
        use_extended: bool,
    ) -> Vec<u8> {
        let sec_cla = (clear_cla & !0x0C) | 0x04;
        let enc_payload = if plain_data.is_empty() {
            Vec::new()
        } else {
            let icv = compute_icv(&self.keys.s_enc, self.enc_counter, false);
            aes_cbc_encrypt_iso9797(&self.keys.s_enc, &icv, plain_data)
        };

        let sec_len = enc_payload.len() + CMAC_TAG_LEN;
        let is_ext = use_extended || sec_len > 255;
        let lcc_wire = encode_iso7816_lc(sec_len, is_ext);

        let full_cmac = compute_cmac(
            &self.keys.s_mac,
            &[
                &self.mac_chaining,
                &[sec_cla, ins, p1, p2],
                &lcc_wire,
                &enc_payload,
            ],
        );
        self.mac_chaining = full_cmac;

        let mut sec_data = Vec::with_capacity(sec_len);
        sec_data.extend_from_slice(&enc_payload);
        sec_data.extend_from_slice(&full_cmac[..CMAC_TAG_LEN]);

        if is_ext {
            build_extended_capdu(sec_cla, ins, p1, p2, &sec_data, true)
        } else {
            build_short_capdu(sec_cla, ins, p1, p2, &sec_data, Some(0x00))
        }
    }

    /// Verify `R-MAC` and decrypt `R-ENC` on a received R-APDU (`[enc_resp || r_mac || sw1 || sw2]`),
    /// returning `(plain_resp, status_sw)`.
    pub fn unwrap_response_apdu(&mut self, rapdu: &[u8]) -> Result<(Vec<u8>, u16), &'static str> {
        if rapdu.len() < 2 {
            return Err("R-APDU shorter than 2 status bytes");
        }
        let sw_pos = rapdu.len() - 2;
        let status_sw = u16::from_be_bytes([rapdu[sw_pos], rapdu[sw_pos + 1]]);
        let body = &rapdu[..sw_pos];

        let is_success_or_warn = status_sw == sw::SUCCESS
            || status_sw == sw::FIDO_KEEPALIVE_UP_NEEDED
            || (status_sw & 0xFF00) == 0x6200
            || (status_sw & 0xFF00) == 0x6300;

        if !is_success_or_warn && body.is_empty() {
            self.enc_counter = self.enc_counter.wrapping_add(1);
            return Ok((Vec::new(), status_sw));
        }

        if body.len() < CMAC_TAG_LEN {
            return Err("R-APDU missing R-MAC");
        }
        let (enc_resp, rx_rmac) = body.split_at(body.len() - CMAC_TAG_LEN);
        let full_rmac = compute_cmac(
            &self.keys.s_rmac,
            &[&self.mac_chaining, enc_resp, &rapdu[sw_pos..]],
        );
        if !bool::from(full_rmac[..CMAC_TAG_LEN].ct_eq(rx_rmac)) {
            return Err("R-MAC verification failed");
        }

        let plain = if enc_resp.is_empty() {
            Vec::new()
        } else {
            let icv = compute_icv(&self.keys.s_enc, self.enc_counter, true);
            aes_cbc_decrypt_iso9797(&self.keys.s_enc, &icv, enc_resp)
                .ok_or("R-ENC padding / decryption failed")?
        };
        self.enc_counter = self.enc_counter.wrapping_add(1);
        Ok((plain, status_sw))
    }
}

/// Encode ISO 7816-4 `Lc` wire bytes (`[lcc]` for Short APDUs, `[0x00, hi, lo]` for Extended APDUs).
pub fn encode_iso7816_lc(lcc: usize, is_extended: bool) -> Vec<u8> {
    if !is_extended && lcc <= 255 {
        vec![lcc as u8]
    } else {
        let u = lcc as u16;
        vec![0x00, (u >> 8) as u8, (u & 0xFF) as u8]
    }
}

/// Compute 16-byte `AES-128-CMAC` or `AES-256-CMAC` over a slice of byte chunks.
pub fn compute_cmac(key: &AesSessionKey, chunks: &[&[u8]]) -> [u8; 16] {
    match key {
        AesSessionKey::Aes128(k) => {
            let mut mac = <Cmac<Aes128> as Mac>::new_from_slice(k).expect("16-byte AES-128 key");
            for c in chunks {
                mac.update(c);
            }
            mac.finalize().into_bytes().into()
        }
        AesSessionKey::Aes256(k) => {
            let mut mac = <Cmac<Aes256> as Mac>::new_from_slice(k).expect("32-byte AES-256 key");
            for c in chunks {
                mac.update(c);
            }
            mac.finalize().into_bytes().into()
        }
    }
}

/// GlobalPlatform ICV derivation: `AES-ECB(S-ENC, [is_resp ? 0x80 : 0x00, 0..0, counter_be32])`.
pub fn compute_icv(s_enc: &AesSessionKey, counter: u32, is_response: bool) -> [u8; 16] {
    let mut block = [0u8; 16];
    if is_response {
        block[0] = 0x80;
    }
    block[12..16].copy_from_slice(&counter.to_be_bytes());
    match s_enc {
        AesSessionKey::Aes128(k) => {
            let cipher = Aes128::new_from_slice(k).expect("16-byte key");
            cipher.encrypt_block(GenericArray::from_mut_slice(&mut block));
        }
        AesSessionKey::Aes256(k) => {
            let cipher = Aes256::new_from_slice(k).expect("32-byte key");
            cipher.encrypt_block(GenericArray::from_mut_slice(&mut block));
        }
    }
    block
}

/// Encrypt with ISO/IEC 9797-1 Padding Method 2 (`0x80 0x00...`) under `AES-128-CBC` or `AES-256-CBC`.
pub fn aes_cbc_encrypt_iso9797(key: &AesSessionKey, iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let pad_rem = 16 - ((plain.len() + 1) % 16);
    let total_len = plain.len() + 1 + (pad_rem % 16);
    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(plain);
    buf.push(0x80);
    buf.resize(total_len, 0x00);

    match key {
        AesSessionKey::Aes128(k) => {
            let mut enc = cbc::Encryptor::<Aes128>::new_from_slices(k, iv).expect("valid key/iv");
            for chunk in buf.chunks_exact_mut(16) {
                enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
            }
        }
        AesSessionKey::Aes256(k) => {
            let mut enc = cbc::Encryptor::<Aes256>::new_from_slices(k, iv).expect("valid key/iv");
            for chunk in buf.chunks_exact_mut(16) {
                enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
            }
        }
    }
    buf
}

/// Decrypt `AES-128-CBC` or `AES-256-CBC` and strip ISO/IEC 9797-1 Padding Method 2 (`0x80 0x00...`).
pub fn aes_cbc_decrypt_iso9797(key: &AesSessionKey, iv: &[u8; 16], ct: &[u8]) -> Option<Vec<u8>> {
    if ct.is_empty() || ct.len() % 16 != 0 {
        return None;
    }
    let mut buf = ct.to_vec();
    match key {
        AesSessionKey::Aes128(k) => {
            let mut dec = cbc::Decryptor::<Aes128>::new_from_slices(k, iv).expect("valid key/iv");
            for chunk in buf.chunks_exact_mut(16) {
                dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
            }
        }
        AesSessionKey::Aes256(k) => {
            let mut dec = cbc::Decryptor::<Aes256>::new_from_slices(k, iv).expect("valid key/iv");
            for chunk in buf.chunks_exact_mut(16) {
                dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
            }
        }
    }
    let mut pad_idx = None;
    for i in (buf.len().saturating_sub(16)..buf.len()).rev() {
        if buf[i] == 0x80 {
            pad_idx = Some(i);
            break;
        } else if buf[i] != 0x00 {
            return None;
        }
    }
    let idx = pad_idx?;
    buf.truncate(idx);
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gp_scp03_scp11_cmac_short_vs_extended_lc_and_rmac_vector() {
        // Independent step-by-step verification of GlobalPlatform SCP03/SCP11 framing:
        // AES-128 keys (0x10), MCV = 00..0F, counter = 1
        let k_enc = [0x11u8; 16];
        let k_mac = [0x22u8; 16];
        let k_rmac = [0x33u8; 16];
        let mcv0 = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F,
        ];
        let keys = ScpSessionKeys {
            receipt_key: AesSessionKey::Aes128([0x44; 16]),
            s_enc: AesSessionKey::Aes128(k_enc),
            s_mac: AesSessionKey::Aes128(k_mac),
            s_rmac: AesSessionKey::Aes128(k_rmac),
            dek: AesSessionKey::Aes128([0x55; 16]),
        };

        let mut host = ScpActiveChannel::new(ScpSuite::Scp11bP256, keys.clone(), mcv0);
        let mut card = ScpActiveChannel::new(ScpSuite::Scp11bP256, keys, mcv0);

        // 1. Short C-APDU (use_extended = false): 1-byte Lcc = 16 (enc) + 8 (mac) = 24 (0x18)
        let short_capdu = host.wrap_command_apdu_mode(0x80, 0x10, 0x00, 0x00, &[0x04], false);
        assert_eq!(&short_capdu[0..5], &[0x84, 0x10, 0x00, 0x00, 24]);

        // Independently compute expected C-MAC over MCV0 || 84 10 00 00 || 18 || enc_payload
        let enc_part = &short_capdu[5..21];
        let expected_mcv1 = compute_cmac(
            &AesSessionKey::Aes128(k_mac),
            &[&mcv0, &[0x84, 0x10, 0x00, 0x00], &[24u8], enc_part],
        );
        assert_eq!(&short_capdu[21..29], &expected_mcv1[..8]);

        // Unwrap on card with is_extended = false (must succeed) vs is_extended = true (must fail!)
        let mut wrong_mode_card = card.clone();
        assert_eq!(
            wrong_mode_card.unwrap_command(0x84, 0x10, 0x00, 0x00, &short_capdu[5..29], true),
            Err(sw::SECURITY_STATUS_NOT_SATISFIED)
        );
        let (_, _, _, _, plain) = card
            .unwrap_command(0x84, 0x10, 0x00, 0x00, &short_capdu[5..29], false)
            .expect("Short Lcc C-MAC verified");
        assert_eq!(plain, vec![0x04]);

        // 2. Verify R-MAC is strictly CMAC(S-RMAC, MCV1 || enc_resp || 90 00) with NO length prefix
        let rapdu = card.wrap_response(&[0x00, 0xA1], sw::SUCCESS);
        let r_enc_part = &rapdu[..16];
        let expected_rmac = compute_cmac(
            &AesSessionKey::Aes128(k_rmac),
            &[&expected_mcv1, r_enc_part, &[0x90, 0x00]],
        );
        assert_eq!(&rapdu[16..24], &expected_rmac[..8]);
        assert_eq!(&rapdu[24..26], &[0x90, 0x00]);

        let (dec_resp, status) = host.unwrap_response_apdu(&rapdu).unwrap();
        assert_eq!(status, sw::SUCCESS);
        assert_eq!(dec_resp, vec![0x00, 0xA1]);
    }
}
