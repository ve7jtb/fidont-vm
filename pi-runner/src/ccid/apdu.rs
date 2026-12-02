//! ISO 7816-4 Short & Extended APDU framing, Command Chaining (`CLA & 0x10`),
//! and `GET RESPONSE` (`00 C0`) output slicing for USB CCID.

use opensk::ctap::apdu::{Apdu, ApduStatusCode, ApduType};

/// Additional ISO 7816-4 & GlobalPlatform status words used by CCID, SCP11b / EXP-GP-KEM, and FIDO NFC/CCID.
pub mod sw {
    pub const SUCCESS: u16 = 0x9000;
    /// FIDO NFC/CCID keepalive status word: User Presence required / processing in progress.
    pub const FIDO_KEEPALIVE_UP_NEEDED: u16 = 0x9100;
    pub const BYTES_REMAINING_00: u16 = 0x6100;
    pub const WRONG_LENGTH: u16 = 0x6700;
    pub const LOGICAL_CHANNEL_NOT_SUPPORTED: u16 = 0x6881;
    pub const SECURE_MESSAGING_NOT_SUPPORTED: u16 = 0x6882;
    pub const LAST_COMMAND_EXPECTED: u16 = 0x6883;
    pub const SECURITY_STATUS_NOT_SATISFIED: u16 = 0x6982;
    pub const AUTHENTICATION_METHOD_BLOCKED: u16 = 0x6983;
    pub const REFERENCE_DATA_NOT_USABLE: u16 = 0x6984;
    pub const CONDITIONS_NOT_SATISFIED: u16 = 0x6985;
    pub const COMMAND_NOT_ALLOWED: u16 = 0x6986;
    pub const INCORRECT_SM_DATA_OBJECTS: u16 = 0x6988;
    pub const WRONG_DATA: u16 = 0x6A80;
    pub const FILE_NOT_FOUND: u16 = 0x6A82;
    pub const RECORD_NOT_FOUND: u16 = 0x6A83;
    pub const INCORRECT_P1P2: u16 = 0x6A86;
    pub const REFERENCED_DATA_NOT_FOUND: u16 = 0x6A88;
    pub const INS_NOT_SUPPORTED: u16 = 0x6D00;
    pub const CLA_NOT_SUPPORTED: u16 = 0x6E00;
    pub const INTERNAL_ERROR: u16 = 0x6F00;
}

/// CTAP 2.3 Section 11.3.2 ISO 7816 / NFC `NFCCTAP_MSG` (`0x10`) & `NFCCTAP_GETRESPONSE` (`0x11`)
/// parameter flags and 1-byte `0x9100` keepalive status payload codes.
pub mod ctap_iso7816 {
    /// `NFCCTAP_MSG` `P1` bit 7 (`0x80`): client supports `NFCCTAP_GETRESPONSE` (`0x9100`) keepalive polling.
    pub const P1_GETRESPONSE_SUPPORTED: u8 = 0x80;
    /// `NFCCTAP_GETRESPONSE` `P1 = 0x00`: poll ongoing operation / retrieve response.
    pub const P1_POLL: u8 = 0x00;
    /// `NFCCTAP_GETRESPONSE` `P1 = 0x11`: cancel ongoing operation (`CTAP2_ERR_KEEPALIVE_CANCEL` = `0x2D`).
    pub const P1_CANCEL: u8 = 0x11;
    /// 1-byte payload returned alongside `SW = 0x9100`: authenticator is actively computing.
    pub const KEEPALIVE_STATUS_PROCESSING: u8 = 0x01;
    /// 1-byte payload returned alongside `SW = 0x9100`: authenticator requires touch / User Presence.
    pub const KEEPALIVE_STATUS_UPNEEDED: u8 = 0x02;
}

pub const MAX_EXTENDED_APDU_DATA: usize = 65_536;

/// Format a response payload + 2-byte status word (`SW1 || SW2`).
pub fn encode_rapdu(payload: &[u8], status: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 2);
    out.extend_from_slice(payload);
    out.extend_from_slice(&status.to_be_bytes());
    out
}

/// Format a status-only response APDU (`SW1 || SW2`).
pub fn status_rapdu(status: u16) -> Vec<u8> {
    status.to_be_bytes().to_vec()
}

/// Build an ISO 7816-4 Extended Length Command APDU (`CLA INS P1 P2 00 LcHi LcLo Data [LeHi LeLo]`).
pub fn build_extended_capdu(
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &[u8],
    expect_response: bool,
) -> Vec<u8> {
    assert!(data.len() <= u16::MAX as usize);
    if data.is_empty() {
        if expect_response {
            // Case 2E: 00 00 00 -> Ne = 65536
            vec![cla, ins, p1, p2, 0x00, 0x00, 0x00]
        } else {
            // Case 1
            vec![cla, ins, p1, p2]
        }
    } else {
        let lc = data.len() as u16;
        let extra = if expect_response { 9 } else { 7 };
        let mut out = Vec::with_capacity(data.len() + extra);
        out.extend_from_slice(&[cla, ins, p1, p2, 0x00]);
        out.extend_from_slice(&lc.to_be_bytes());
        out.extend_from_slice(data);
        if expect_response {
            // Case 4E: Le = 0x0000 -> Ne = 65536
            out.extend_from_slice(&[0x00, 0x00]);
        }
        out
    }
}

/// Build an ISO 7816-4 Short Command APDU (`Lc <= 255`).
pub fn build_short_capdu(
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &[u8],
    le: Option<u8>,
) -> Vec<u8> {
    assert!(data.len() <= 255);
    let mut out = Vec::with_capacity(6 + data.len());
    out.extend_from_slice(&[cla, ins, p1, p2]);
    if !data.is_empty() {
        out.push(data.len() as u8);
        out.extend_from_slice(data);
    }
    if let Some(le_byte) = le {
        out.push(le_byte);
    }
    out
}

/// Handles ISO 7816-4 command chaining (`CLA & 0x10`) and `GET RESPONSE` (`INS = 0xC0`)
/// so both Short-APDU and Extended-APDU PC/SC hosts interoperate seamlessly.
#[derive(Default)]
pub struct ApduAssembler {
    chain_header: Option<(u8, u8, u8, u8)>,
    chain_buf: Vec<u8>,
    pending_response: Vec<u8>,
    pending_offset: usize,
    pending_final_sw: u16,
}

/// Result of feeding a raw C-APDU frame into [`ApduAssembler`].
#[derive(Debug)]
pub enum AssembledApdu {
    /// Intermediate chained block acknowledged (`90 00`), or `GET RESPONSE` slice served, or parse error.
    ImmediateResponse(Vec<u8>),
    /// Complete reassembled C-APDU ready for Secure Channel / Applet dispatch.
    Complete {
        cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        data: Vec<u8>,
        le: u32,
        is_extended: bool,
    },
}

impl ApduAssembler {
    pub fn reset(&mut self) {
        self.chain_header = None;
        self.chain_buf.clear();
        self.pending_response.clear();
        self.pending_offset = 0;
        self.pending_final_sw = sw::SUCCESS;
    }

    pub fn feed(&mut self, raw_capdu: &[u8]) -> AssembledApdu {
        let apdu = match Apdu::try_from(raw_capdu) {
            Ok(a) => a,
            Err(code) => {
                self.chain_header = None;
                self.chain_buf.clear();
                return AssembledApdu::ImmediateResponse(status_rapdu(u16::from(code)));
            }
        };

        let cla = apdu.header.cla;
        let ins = apdu.header.ins;
        let p1 = apdu.header.p1;
        let p2 = apdu.header.p2;

        // Handle ISO 7816-4 GET RESPONSE (INS = 0xC0 on CLA 0x00 or 0x80)
        if ins == 0xC0 && (cla & 0x10) == 0 && self.chain_header.is_none() {
            if p1 != 0x00 || p2 != 0x00 {
                return AssembledApdu::ImmediateResponse(status_rapdu(sw::INCORRECT_P1P2));
            }
            if self.pending_offset >= self.pending_response.len() {
                return AssembledApdu::ImmediateResponse(status_rapdu(sw::CONDITIONS_NOT_SATISFIED));
            }
            let max_len = if apdu.le == 0 {
                256usize
            } else {
                apdu.le as usize
            };
            return AssembledApdu::ImmediateResponse(self.next_response_chunk(max_len));
        }

        // Any new command discards unread GET RESPONSE remainder
        self.pending_response.clear();
        self.pending_offset = 0;

        let is_chained = (cla & 0x10) != 0;
        let base_cla = cla & !0x10;
        let is_extended = matches!(apdu.case_type, ApduType::Extended(_));

        if let Some((exp_cla, exp_ins, exp_p1, exp_p2)) = self.chain_header {
            if (base_cla, ins, p1, p2) != (exp_cla, exp_ins, exp_p1, exp_p2) {
                self.chain_header = None;
                self.chain_buf.clear();
                return AssembledApdu::ImmediateResponse(status_rapdu(sw::LAST_COMMAND_EXPECTED));
            }
            if self.chain_buf.len() + apdu.data.len() > MAX_EXTENDED_APDU_DATA {
                self.chain_header = None;
                self.chain_buf.clear();
                return AssembledApdu::ImmediateResponse(status_rapdu(sw::WRONG_LENGTH));
            }
            self.chain_buf.extend_from_slice(&apdu.data);
            if is_chained {
                return AssembledApdu::ImmediateResponse(status_rapdu(sw::SUCCESS));
            }
            let full_data = std::mem::take(&mut self.chain_buf);
            self.chain_header = None;
            return AssembledApdu::Complete {
                cla: base_cla,
                ins,
                p1,
                p2,
                data: full_data,
                le: if is_extended || apdu.le > 256 {
                    apdu.le.max(MAX_EXTENDED_APDU_DATA as u32)
                } else if apdu.le == 0 {
                    256
                } else {
                    apdu.le
                },
                is_extended,
            };
        }

        if is_chained {
            if apdu.data.len() > MAX_EXTENDED_APDU_DATA {
                return AssembledApdu::ImmediateResponse(status_rapdu(sw::WRONG_LENGTH));
            }
            self.chain_header = Some((base_cla, ins, p1, p2));
            self.chain_buf.clear();
            self.chain_buf.extend_from_slice(&apdu.data);
            return AssembledApdu::ImmediateResponse(status_rapdu(sw::SUCCESS));
        }

        AssembledApdu::Complete {
            cla: base_cla,
            ins,
            p1,
            p2,
            data: apdu.data,
            le: if is_extended {
                if apdu.le == 0 {
                    MAX_EXTENDED_APDU_DATA as u32
                } else {
                    apdu.le
                }
            } else if apdu.le == 0 {
                256
            } else {
                apdu.le
            },
            is_extended,
        }
    }

    /// Formats an outgoing response payload + status word, slicing into `61 XX` (`GET RESPONSE`)
    /// chunks when the caller sent a Short APDU (`!is_extended && payload.len() > max_le`), or
    /// returning a single Extended R-APDU when `is_extended` is true.
    pub fn format_response(&mut self, payload: Vec<u8>, final_sw: u16, is_extended: bool, le: u32) -> Vec<u8> {
        if payload.is_empty() {
            return status_rapdu(final_sw);
        }
        let max_chunk = if is_extended {
            (le as usize).max(MAX_EXTENDED_APDU_DATA)
        } else {
            (le as usize).clamp(1, 256)
        };
        if payload.len() <= max_chunk {
            return encode_rapdu(&payload, final_sw);
        }
        self.pending_response = payload;
        self.pending_offset = 0;
        self.pending_final_sw = final_sw;
        self.next_response_chunk(max_chunk)
    }

    fn next_response_chunk(&mut self, max_len: usize) -> Vec<u8> {
        let rem = self.pending_response.len().saturating_sub(self.pending_offset);
        let take = rem.min(max_len);
        let slice = &self.pending_response[self.pending_offset..self.pending_offset + take];
        self.pending_offset += take;
        let left = self.pending_response.len().saturating_sub(self.pending_offset);
        if left == 0 {
            let sw = self.pending_final_sw;
            let out = encode_rapdu(slice, sw);
            self.pending_response.clear();
            self.pending_offset = 0;
            out
        } else {
            let hint = if left >= 256 { 0x00 } else { left as u16 };
            encode_rapdu(slice, sw::BYTES_REMAINING_00 | hint)
        }
    }
}

impl From<ApduStatusCode> for AssembledApdu {
    fn from(code: ApduStatusCode) -> Self {
        AssembledApdu::ImmediateResponse(status_rapdu(u16::from(code)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_command_chaining_and_short_get_response() {
        let mut asm = ApduAssembler::default();

        // Send 300 bytes across two chained Short APDUs (CLA 0x90 -> 0x80)
        let part1 = vec![0xAA; 200];
        let part2 = vec![0xBB; 100];
        let f1 = build_short_capdu(0x90, 0x10, 0x00, 0x00, &part1, None);
        match asm.feed(&f1) {
            AssembledApdu::ImmediateResponse(r) => assert_eq!(r, vec![0x90, 0x00]),
            other => panic!("unexpected {other:?}"),
        }

        let f2 = build_short_capdu(0x80, 0x10, 0x00, 0x00, &part2, Some(0x00));
        let (is_ext, le) = match asm.feed(&f2) {
            AssembledApdu::Complete {
                cla,
                ins,
                data,
                is_extended,
                le,
                ..
            } => {
                assert_eq!(cla, 0x80);
                assert_eq!(ins, 0x10);
                assert_eq!(data.len(), 300);
                assert_eq!(&data[..200], &part1[..]);
                assert_eq!(&data[200..], &part2[..]);
                (is_extended, le)
            }
            other => panic!("unexpected {other:?}"),
        };

        // Format a 600-byte response over Short APDU -> 256 + 256 + 88 bytes via GET RESPONSE
        let big_resp: Vec<u8> = (0..600).map(|i| (i & 0xFF) as u8).collect();
        let r1 = asm.format_response(big_resp.clone(), sw::SUCCESS, is_ext, le);
        assert_eq!(r1.len(), 256 + 2);
        assert_eq!(&r1[256..], &[0x61, 0x00]); // >= 256 remaining

        let gr = build_short_capdu(0x00, 0xC0, 0x00, 0x00, &[], Some(0x00));
        let r2 = match asm.feed(&gr) {
            AssembledApdu::ImmediateResponse(r) => r,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(r2.len(), 256 + 2);
        assert_eq!(&r2[256..], &[0x61, 88]); // 88 bytes remaining

        let r3 = match asm.feed(&gr) {
            AssembledApdu::ImmediateResponse(r) => r,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(r3.len(), 88 + 2);
        assert_eq!(&r3[88..], &[0x90, 0x00]);

        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&r1[..256]);
        reassembled.extend_from_slice(&r2[..256]);
        reassembled.extend_from_slice(&r3[..88]);
        assert_eq!(reassembled, big_resp);
    }

    #[test]
    fn test_extended_apdu_large_pqc_payload() {
        let mut asm = ApduAssembler::default();
        let pqc_req = vec![0x5A; 4096];
        let capdu = build_extended_capdu(0x84, 0x10, 0x00, 0x00, &pqc_req, true);
        let (is_ext, le) = match asm.feed(&capdu) {
            AssembledApdu::Complete {
                cla,
                ins,
                data,
                is_extended,
                le,
                ..
            } => {
                assert_eq!(cla, 0x84);
                assert_eq!(ins, 0x10);
                assert!(is_extended);
                assert_eq!(data, pqc_req);
                (is_extended, le)
            }
            other => panic!("unexpected {other:?}"),
        };

        // Return 12,000-byte response (larger than CTAPHID's 7,609B max!) in one Extended R-APDU
        let pqc_resp = vec![0xC3; 12_000];
        let rapdu = asm.format_response(pqc_resp.clone(), sw::SUCCESS, is_ext, le);
        assert_eq!(rapdu.len(), 12_002);
        assert_eq!(&rapdu[..12_000], &pqc_resp[..]);
        assert_eq!(&rapdu[12_000..], &[0x90, 0x00]);
    }
}
