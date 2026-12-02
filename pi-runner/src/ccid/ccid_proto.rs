//! USB Smart Card CCID Rev 1.1 (`DWG_Smart-Card_CCID_Rev110`) bulk message protocol engine.
//! Supports Extended APDU level exchange (`dwFeatures = 0x0004007E`) up to 64 KiB.

pub const CCID_HEADER_LEN: usize = 10;
pub const MAX_CCID_MESSAGE_LEN: usize = CCID_HEADER_LEN + 65_536;

// PC_to_RDR bulk-OUT message types
pub const PC_TO_RDR_SET_PARAMETERS: u8 = 0x61;
pub const PC_TO_RDR_ICC_POWER_ON: u8 = 0x62;
pub const PC_TO_RDR_ICC_POWER_OFF: u8 = 0x63;
pub const PC_TO_RDR_GET_SLOT_STATUS: u8 = 0x65;
pub const PC_TO_RDR_ESCAPE: u8 = 0x6B;
pub const PC_TO_RDR_GET_PARAMETERS: u8 = 0x6C;
pub const PC_TO_RDR_RESET_PARAMETERS: u8 = 0x6D;
pub const PC_TO_RDR_XFR_BLOCK: u8 = 0x6F;
pub const PC_TO_RDR_ABORT: u8 = 0x72;

// RDR_to_PC bulk-IN message types
pub const RDR_TO_PC_DATA_BLOCK: u8 = 0x80;
pub const RDR_TO_PC_SLOT_STATUS: u8 = 0x81;
pub const RDR_TO_PC_PARAMETERS: u8 = 0x82;
pub const RDR_TO_PC_ESCAPE: u8 = 0x83;

// RDR_to_PC interrupt-IN message
pub const RDR_TO_PC_NOTIFY_SLOT_CHANGE: [u8; 2] = [0x50, 0x03]; // Slot 0 card present + changed

// bStatus: bmICCStatus (bits 0..1) | bmCommandStatus (bits 6..7)
const ICC_ACTIVE: u8 = 0x00;
const ICC_INACTIVE: u8 = 0x01;
const CMD_STATUS_FAILED: u8 = 0x40;
/// `bmCommandStatus = 2` (`0x80`): CCID Time Extension (`WTX`) requested while waiting on user touch / crypto.
pub const CMD_STATUS_TIME_EXTENSION: u8 = 0x80;

// Common CCID bError codes
const ERR_CMD_NOT_SUPPORTED: u8 = 0x00;
const ERR_BAD_SLOT: u8 = 0x05;

/// Default T=1 protocol parameters (`Fi/Di=0x11`, `TCCKST1=0x10`, `GuardTime=0`, `BWI/CWI=0x45`, `IFSC=254`).
const T1_PROTOCOL_PARAMS: [u8; 7] = [0x11, 0x10, 0x00, 0x45, 0x00, 0xFE, 0x00];

/// Builds a valid ISO 7816-3 `T=1` Answer-To-Reset (`ATR`) with historical bytes `"FIDOntPQC"`
/// and an exact XOR check byte (`TCK`).
pub fn build_atr() -> Vec<u8> {
    // TS=0x3B (direct), T0=0x89 (TD1 present + 9 historical bytes),
    // TD1=0x80 (TD2 present, T=0 absent), TD2=0x31 (TA3 & TB3 present, T=1),
    // TA3=0xFE (IFSC=254), TB3=0x45 (BWI=4, CWI=5), Historical="FIDOntPQC"
    let mut atr = vec![0x3B, 0x89, 0x80, 0x31, 0xFE, 0x45];
    atr.extend_from_slice(b"FIDOntPQC");
    let tck = atr[1..].iter().fold(0u8, |acc, &b| acc ^ b);
    atr.push(tck);
    atr
}

/// Trait implemented by the smart-card APDU dispatcher (Security Domain + FIDO2 applet).
pub trait SmartCardCardHandler {
    fn power_on(&mut self);
    fn power_off(&mut self);
    fn transceive_apdu(&mut self, capdu: &[u8]) -> Vec<u8>;
}

/// Stateful USB CCID slot 0 protocol engine supporting Extended APDU level exchange
/// (including multi-packet CCID `wLevelParameter` chaining for payloads > USB buffer).
pub struct CcidEngine {
    powered: bool,
    t1_params: [u8; 7],
    rx_chain: Vec<u8>,
    tx_chain: Vec<u8>,
    tx_offset: usize,
}

impl Default for CcidEngine {
    fn default() -> Self {
        Self {
            powered: false,
            t1_params: T1_PROTOCOL_PARAMS,
            rx_chain: Vec::new(),
            tx_chain: Vec::new(),
            tx_offset: 0,
        }
    }
}

impl CcidEngine {
    pub fn is_powered(&self) -> bool {
        self.powered
    }

    fn icc_status(&self) -> u8 {
        if self.powered {
            ICC_ACTIVE
        } else {
            ICC_INACTIVE
        }
    }

    /// Process one complete bulk-OUT CCID frame (`[msg_type, dwLength(4 LE), bSlot, bSeq, ...]`)
    /// and return the corresponding bulk-IN CCID response frame.
    pub fn handle_ccid_message(
        &mut self,
        msg: &[u8],
        card: &mut impl SmartCardCardHandler,
    ) -> Vec<u8> {
        if msg.len() < CCID_HEADER_LEN {
            return build_ccid_reply(RDR_TO_PC_SLOT_STATUS, 0, 0, CMD_STATUS_FAILED | ICC_INACTIVE, 0x01, 0, &[]);
        }

        let msg_type = msg[0];
        let dw_len = u32::from_le_bytes([msg[1], msg[2], msg[3], msg[4]]) as usize;
        let slot = msg[5];
        let seq = msg[6];
        let param_b7 = msg[7];
        let w_level = u16::from_le_bytes([msg[8], msg[9]]);

        if slot != 0 {
            return build_ccid_reply(
                RDR_TO_PC_SLOT_STATUS,
                slot,
                seq,
                CMD_STATUS_FAILED | ICC_INACTIVE,
                ERR_BAD_SLOT,
                0,
                &[],
            );
        }

        let payload_end = CCID_HEADER_LEN.saturating_add(dw_len).min(msg.len());
        let data = &msg[CCID_HEADER_LEN..payload_end];

        match msg_type {
            PC_TO_RDR_ICC_POWER_ON => {
                self.powered = true;
                self.rx_chain.clear();
                self.tx_chain.clear();
                self.tx_offset = 0;
                card.power_on();
                let atr = build_atr();
                build_ccid_reply(RDR_TO_PC_DATA_BLOCK, slot, seq, ICC_ACTIVE, 0, 0, &atr)
            }
            PC_TO_RDR_ICC_POWER_OFF => {
                self.powered = false;
                self.rx_chain.clear();
                self.tx_chain.clear();
                self.tx_offset = 0;
                card.power_off();
                build_ccid_reply(RDR_TO_PC_SLOT_STATUS, slot, seq, ICC_INACTIVE, 0, 0, &[])
            }
            PC_TO_RDR_GET_SLOT_STATUS => {
                build_ccid_reply(RDR_TO_PC_SLOT_STATUS, slot, seq, self.icc_status(), 0, 0, &[])
            }
            PC_TO_RDR_GET_PARAMETERS => build_ccid_reply(
                RDR_TO_PC_PARAMETERS,
                slot,
                seq,
                self.icc_status(),
                0,
                0x01, // bProtocolNum = T=1
                &self.t1_params,
            ),
            PC_TO_RDR_RESET_PARAMETERS => {
                self.t1_params = T1_PROTOCOL_PARAMS;
                build_ccid_reply(
                    RDR_TO_PC_PARAMETERS,
                    slot,
                    seq,
                    self.icc_status(),
                    0,
                    0x01,
                    &self.t1_params,
                )
            }
            PC_TO_RDR_SET_PARAMETERS => {
                if param_b7 == 0x01 && data.len() >= 7 {
                    self.t1_params.copy_from_slice(&data[..7]);
                }
                build_ccid_reply(
                    RDR_TO_PC_PARAMETERS,
                    slot,
                    seq,
                    self.icc_status(),
                    0,
                    0x01,
                    &self.t1_params,
                )
            }
            PC_TO_RDR_ABORT => {
                self.rx_chain.clear();
                self.tx_chain.clear();
                self.tx_offset = 0;
                build_ccid_reply(RDR_TO_PC_SLOT_STATUS, slot, seq, self.icc_status(), 0, 0, &[])
            }
            PC_TO_RDR_ESCAPE => {
                build_ccid_reply(RDR_TO_PC_ESCAPE, slot, seq, self.icc_status(), 0, 0, &[])
            }
            PC_TO_RDR_XFR_BLOCK => {
                if !self.powered {
                    // Auto-activate if host skips explicit PowerOn
                    self.powered = true;
                    card.power_on();
                }
                self.handle_xfr_block(slot, seq, w_level, data, card)
            }
            _ => build_ccid_reply(
                RDR_TO_PC_SLOT_STATUS,
                slot,
                seq,
                CMD_STATUS_FAILED | self.icc_status(),
                ERR_CMD_NOT_SUPPORTED,
                0,
                &[],
            ),
        }
    }

    fn handle_xfr_block(
        &mut self,
        slot: u8,
        seq: u8,
        w_level: u16,
        data: &[u8],
        card: &mut impl SmartCardCardHandler,
    ) -> Vec<u8> {
        // CCID Extended APDU wLevelParameter values (Section 6.1.4):
        //   0x0000: Command APDU begins and ends in this command
        //   0x0001: Command APDU begins here, continues in next PC_to_RDR_XfrBlock
        //   0x0002: Command APDU finishes here
        //   0x0003: Command APDU continues (middle block)
        //   0x0010: Empty abData -> host requests next RDR_to_PC_DataBlock chunk
        match w_level {
            0x0010 => {
                return self.next_tx_chunk(slot, seq);
            }
            0x0001 => {
                self.rx_chain.clear();
                self.rx_chain.extend_from_slice(data);
                // Request next command block (bChainParameter = 0x10)
                return build_ccid_reply(RDR_TO_PC_DATA_BLOCK, slot, seq, ICC_ACTIVE, 0, 0x10, &[]);
            }
            0x0003 => {
                self.rx_chain.extend_from_slice(data);
                return build_ccid_reply(RDR_TO_PC_DATA_BLOCK, slot, seq, ICC_ACTIVE, 0, 0x10, &[]);
            }
            0x0002 => {
                self.rx_chain.extend_from_slice(data);
                let full_apdu = std::mem::take(&mut self.rx_chain);
                let rapdu = card.transceive_apdu(&full_apdu);
                return self.start_tx_response(slot, seq, rapdu);
            }
            _ => {
                self.rx_chain.clear();
                let rapdu = card.transceive_apdu(data);
                return self.start_tx_response(slot, seq, rapdu);
            }
        }
    }

    fn start_tx_response(&mut self, slot: u8, seq: u8, rapdu: Vec<u8>) -> Vec<u8> {
        const MAX_SINGLE_DATA: usize = 65_536;
        if rapdu.len() <= MAX_SINGLE_DATA {
            self.tx_chain.clear();
            self.tx_offset = 0;
            return build_ccid_reply(RDR_TO_PC_DATA_BLOCK, slot, seq, ICC_ACTIVE, 0, 0x00, &rapdu);
        }
        self.tx_chain = rapdu;
        self.tx_offset = 0;
        self.next_tx_chunk(slot, seq)
    }

    fn next_tx_chunk(&mut self, slot: u8, seq: u8) -> Vec<u8> {
        const CHUNK_MAX: usize = 32_768;
        let total = self.tx_chain.len();
        let start = self.tx_offset;
        let end = (start + CHUNK_MAX).min(total);
        let first = start == 0;
        let last = end >= total;
        let chain_param = match (first, last) {
            (true, true) => 0x00,
            (true, false) => 0x01,
            (false, true) => 0x02,
            (false, false) => 0x03,
        };
        let out = build_ccid_reply(
            RDR_TO_PC_DATA_BLOCK,
            slot,
            seq,
            ICC_ACTIVE,
            0,
            chain_param,
            &self.tx_chain[start..end],
        );
        if last {
            self.tx_chain.clear();
            self.tx_offset = 0;
        } else {
            self.tx_offset = end;
        }
        out
    }
}

/// Build a 10-byte CCID bulk-IN header + payload.
pub fn build_ccid_reply(
    msg_type: u8,
    slot: u8,
    seq: u8,
    status: u8,
    error: u8,
    chain_or_proto: u8,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CCID_HEADER_LEN + data.len());
    out.push(msg_type);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.push(slot);
    out.push(seq);
    out.push(status);
    out.push(error);
    out.push(chain_or_proto);
    out.extend_from_slice(data);
    out
}

/// Build a 10-byte CCID `RDR_to_PC_DataBlock` (`0x80`) Time Extension (`bStatus = 0x80`)
/// packet (`DWG_Smart-Card_CCID_Rev110` Section 6.2.1) so OS PC/SC drivers (`libccid`, `WinSCard`)
/// extend Block Waiting Time (`BWT`) while the authenticator waits for a physical user touch.
pub fn build_ccid_time_extension(slot: u8, seq: u8, wtx_multiplier: u8) -> [u8; CCID_HEADER_LEN] {
    [
        RDR_TO_PC_DATA_BLOCK,
        0x00,
        0x00,
        0x00,
        0x00, // dwLength = 0
        slot,
        seq,
        CMD_STATUS_TIME_EXTENSION | ICC_ACTIVE,
        wtx_multiplier.max(1),
        0x00,
    ]
}

/// Build a `PC_to_RDR` CCID message (for unit tests and direct CCID clients).
pub fn build_pc_to_rdr(msg_type: u8, slot: u8, seq: u8, level_param: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CCID_HEADER_LEN + data.len());
    out.push(msg_type);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.push(slot);
    out.push(seq);
    out.push(0x00);
    out.extend_from_slice(&level_param.to_le_bytes());
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct EchoCard;
    impl SmartCardCardHandler for EchoCard {
        fn power_on(&mut self) {}
        fn power_off(&mut self) {}
        fn transceive_apdu(&mut self, capdu: &[u8]) -> Vec<u8> {
            let mut v = capdu.to_vec();
            v.extend_from_slice(&[0x90, 0x00]);
            v
        }
    }

    #[test]
    fn test_atr_valid_tck_checksum() {
        let atr = build_atr();
        assert_eq!(atr[0], 0x3B);
        // Per ISO 7816-3, XOR of T0 through TCK inclusive must equal 0x00 for T=1 ATRs
        let xor_sum = atr[1..].iter().fold(0u8, |acc, &b| acc ^ b);
        assert_eq!(xor_sum, 0x00);
    }

    #[test]
    fn test_ccid_power_on_and_extended_xfr() {
        let mut engine = CcidEngine::default();
        let mut card = EchoCard;

        let pwr = build_pc_to_rdr(PC_TO_RDR_ICC_POWER_ON, 0, 1, 0, &[]);
        let pwr_resp = engine.handle_ccid_message(&pwr, &mut card);
        assert_eq!(pwr_resp[0], RDR_TO_PC_DATA_BLOCK);
        assert_eq!(pwr_resp[6], 1); // bSeq echoed
        assert_eq!(pwr_resp[7], 0x00); // active, ok
        assert_eq!(&pwr_resp[10..], &build_atr()[..]);

        let payload = vec![0xAB; 2048];
        let xfr = build_pc_to_rdr(PC_TO_RDR_XFR_BLOCK, 0, 2, 0x0000, &payload);
        let xfr_resp = engine.handle_ccid_message(&xfr, &mut card);
        assert_eq!(xfr_resp[0], RDR_TO_PC_DATA_BLOCK);
        let resp_len = u32::from_le_bytes(xfr_resp[1..5].try_into().unwrap()) as usize;
        assert_eq!(resp_len, 2050);
        assert_eq!(&xfr_resp[10..2058], &payload[..]);
        assert_eq!(&xfr_resp[2058..2060], &[0x90, 0x00]);

        let wtx = build_ccid_time_extension(0, 7, 1);
        assert_eq!(wtx[0], RDR_TO_PC_DATA_BLOCK);
        assert_eq!(&wtx[1..5], &[0, 0, 0, 0]);
        assert_eq!(wtx[5], 0);
        assert_eq!(wtx[6], 7);
        assert_eq!(wtx[7], CMD_STATUS_TIME_EXTENSION);
        assert_eq!(wtx[8], 1);
    }
}
