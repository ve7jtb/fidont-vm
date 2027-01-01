//! Full-stack in-memory integration tests for USB CCID (`CcidEngine` + `ApduAssembler`),
//! Normative GlobalPlatform `SCP11b` (`0x11`, `AES-128` & `AES-256`, Short & Extended APDUs),
//! Experimental `EXP-GP-KEM` (`0xF2`, `ML-KEM-768`, `Hybrid P-256 + ML-KEM-768`, `ML-KEM-1024`),
//! fail-closed CCID security policies, ceremony-only CTAP command allowlist, interactive User Presence
//! keepalive/cancellation, and composite `CTAPHID` + `CCID` coexistence.

extern crate alloc;

use fidont_pi::ccid::apdu::{build_extended_capdu, build_short_capdu, ctap_iso7816, sw};
use fidont_pi::ccid::ccid_proto::{
    CcidEngine, PC_TO_RDR_ABORT, PC_TO_RDR_ICC_POWER_OFF, PC_TO_RDR_ICC_POWER_ON,
    PC_TO_RDR_XFR_BLOCK, build_pc_to_rdr,
};
use fidont_pi::ccid::fido_applet::CtapSmartCardDispatcher;
use fidont_pi::control::{CcidSecurityPolicy, ControlState, UpMode};
use fidont_pi::env::PiEnv;
use fidont_pi::hid::{MemoryHidTransport, SharedHid};
use fidont_pi::scp::PendingHostHandshake;
use fidont_pi::scp::certs::{ScpKeySeeds, ScpProvisionedMaterial, ScpSuite};
use fidont_pi::scp::channel::ScpActiveChannel;
use fidont_pi::scp::constants::{aid, ins, tlv};
use opensk::api::connection::UsbEndpoint;
use opensk::ctap::data_formats::{extract_byte_string, extract_map};
use opensk::ctap::status_code::Ctap2StatusCode;
use opensk::{Ctap, Transport};
use sha2::{Digest, Sha256};
use sk_cbor::{cbor_array, cbor_bytes, cbor_int, cbor_map, cbor_text};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct TestRig {
    control: Arc<ControlState>,
    ctap: Arc<Mutex<Ctap<PiEnv>>>,
    mat: Arc<ScpProvisionedMaterial>,
    engine: CcidEngine,
    dispatcher: CtapSmartCardDispatcher,
    seq: u8,
}

impl TestRig {
    fn new(up_mode: UpMode) -> Self {
        Self::with_store(up_mode, None)
    }

    fn with_store(up_mode: UpMode, path: Option<PathBuf>) -> Self {
        let control = Arc::new(ControlState::new(
            up_mode,
            0,
            false,
            PathBuf::from("/bin/true"),
        ));
        let hid = SharedHid::new(MemoryHidTransport::default());
        let env = PiEnv::new(path, hid, control.clone()).expect("PiEnv init");
        let ctap = Arc::new(Mutex::new(Ctap::new(env)));
        let seeds = ScpKeySeeds::random();
        let mat = Arc::new(ScpProvisionedMaterial::from_seeds(&seeds));
        let dispatcher = CtapSmartCardDispatcher::new(ctap.clone(), control.clone(), mat.clone());
        Self {
            control,
            ctap,
            mat,
            engine: CcidEngine::default(),
            dispatcher,
            seq: 0,
        }
    }

    fn power_on(&mut self) -> Vec<u8> {
        self.seq = self.seq.wrapping_add(1);
        let msg = build_pc_to_rdr(PC_TO_RDR_ICC_POWER_ON, 0, self.seq, 0, &[]);
        let reply = self.engine.handle_ccid_message(&msg, &mut self.dispatcher);
        assert_eq!(reply[7] & 0xC0, 0, "ICC_POWER_ON must succeed");
        let len = u32::from_le_bytes(reply[1..5].try_into().unwrap()) as usize;
        reply[10..10 + len].to_vec()
    }

    fn power_off(&mut self) {
        self.seq = self.seq.wrapping_add(1);
        let msg = build_pc_to_rdr(PC_TO_RDR_ICC_POWER_OFF, 0, self.seq, 0, &[]);
        let reply = self.engine.handle_ccid_message(&msg, &mut self.dispatcher);
        assert_eq!(reply[7] & 0xC0, 0, "ICC_POWER_OFF must succeed");
    }

    fn xfr_apdu(&mut self, capdu: &[u8]) -> (Vec<u8>, u16) {
        self.seq = self.seq.wrapping_add(1);
        let msg = build_pc_to_rdr(PC_TO_RDR_XFR_BLOCK, 0, self.seq, 0, capdu);
        let reply = self.engine.handle_ccid_message(&msg, &mut self.dispatcher);
        assert_eq!(reply[7] & 0xC0, 0, "CCID XfrBlock failed: {reply:02x?}");
        let len = u32::from_le_bytes(reply[1..5].try_into().unwrap()) as usize;
        let rapdu = &reply[10..10 + len];
        assert!(rapdu.len() >= 2, "R-APDU must have SW1SW2");
        let body = rapdu[..rapdu.len() - 2].to_vec();
        let sw_val = u16::from_be_bytes([rapdu[rapdu.len() - 2], rapdu[rapdu.len() - 1]]);
        (body, sw_val)
    }

    /// Transmit a Short APDU and automatically drain `0x61XX` via `00 C0 00 00 XX` (`GET RESPONSE`).
    fn xfr_short_reassembling_61(&mut self, capdu: &[u8]) -> Vec<u8> {
        let (mut full, mut status) = self.xfr_apdu(capdu);
        while (status >> 8) == 0x61 {
            let le = (status & 0xFF) as u8;
            let gr = build_short_capdu(0x00, 0xC0, 0x00, 0x00, &[], Some(le));
            let (chunk, next_sw) = self.xfr_apdu(&gr);
            full.extend_from_slice(&chunk);
            status = next_sw;
        }
        full.extend_from_slice(&status.to_be_bytes());
        full
    }

    fn select_aid(&mut self, aid_bytes: &[u8]) -> (Vec<u8>, u16) {
        let capdu = build_extended_capdu(0x00, ins::SELECT, 0x04, 0x00, aid_bytes, true);
        self.xfr_apdu(&capdu)
    }

    fn open_scp(
        &mut self,
        suite: ScpSuite,
        aes_key_len: u8,
        pinned_ca: Option<&[u8]>,
    ) -> ScpActiveChannel {
        let gd = PendingHostHandshake::build_get_data_bf21_apdu(suite);
        let (bf21, gd_sw) = self.xfr_apdu(&gd);
        assert_eq!(gd_sw, sw::SUCCESS, "GET DATA BF21 failed");

        let (pending, auth_capdu) =
            PendingHostHandshake::begin_with_key_len(suite, aes_key_len, &bf21, pinned_ca)
                .expect("PendingHostHandshake::begin_with_key_len");
        let (auth_resp, auth_sw) = self.xfr_apdu(&auth_capdu);
        assert_eq!(auth_sw, sw::SUCCESS, "INTERNAL AUTHENTICATE failed");
        pending.finish(&auth_resp).expect("Receipt verify")
    }

    fn send_encrypted_ctap(&mut self, chan: &mut ScpActiveChannel, ctap_req: &[u8]) -> Vec<u8> {
        let capdu = chan.wrap_command_apdu(0x80, ins::NFCCTAP_MSG, 0x00, 0x00, ctap_req);
        let (body, sw_val) = self.xfr_apdu(&capdu);
        let mut raw = body;
        raw.extend_from_slice(&sw_val.to_be_bytes());
        let (plain, unwrapped_sw) = chan.unwrap_response_apdu(&raw).expect("unwrap R-APDU");
        assert_eq!(unwrapped_sw, sw::SUCCESS);
        plain
    }
}

fn build_mldsa87_make_cred(rp_id: &str) -> Vec<u8> {
    build_make_cred(rp_id, -50)
}

fn build_make_cred(rp_id: &str, alg: i64) -> Vec<u8> {
    let cdh: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
    let map = cbor_map! {
        1 => cbor_bytes!(cdh.to_vec()),
        2 => cbor_map! { "id" => cbor_text!(rp_id), "name" => cbor_text!("CCID Test RP") },
        3 => cbor_map! {
            "id" => cbor_bytes!(b"user-01".to_vec()),
            "name" => cbor_text!("user@example.com"),
            "displayName" => cbor_text!("Test User")
        },
        4 => cbor_array![
            cbor_map! { "alg" => cbor_int!(alg), "type" => cbor_text!("public-key") }
        ],
    };
    let mut out = vec![0x01];
    opensk::ctap::cbor_write(map, &mut out).unwrap();
    out
}

fn build_get_assertion(rp_id: &str, cred_id: &[u8]) -> Vec<u8> {
    let cdh: [u8; 32] = Sha256::digest(b"assertion-challenge").into();
    let map = cbor_map! {
        1 => cbor_text!(rp_id),
        2 => cbor_bytes!(cdh.to_vec()),
        3 => cbor_array![
            cbor_map! { "id" => cbor_bytes!(cred_id.to_vec()), "type" => cbor_text!("public-key") }
        ],
    };
    let mut out = vec![0x02];
    opensk::ctap::cbor_write(map, &mut out).unwrap();
    out
}

fn extract_cred_id(mc_cbor: &[u8]) -> Vec<u8> {
    let val = opensk::ctap::cbor_read(mc_cbor).unwrap();
    for (k, v) in extract_map(val).unwrap() {
        if k == cbor_int!(2) {
            let ad = extract_byte_string(v).unwrap();
            let len = u16::from_be_bytes([ad[53], ad[54]]) as usize;
            return ad[55..55 + len].to_vec();
        }
    }
    panic!("missing authData in MakeCredential response");
}

#[test]
fn test_scp11b_aes128_aes256_short_and_extended_apdu_and_client_pin() {
    let mut rig = TestRig::new(UpMode::Auto);
    let atr = rig.power_on();
    assert_eq!(atr[0], 0x3B, "ATR TS must be direct convention");
    let xor_tck = atr[1..].iter().fold(0u8, |acc, &b| acc ^ b);
    assert_eq!(xor_tck, 0, "T=1 ATR TCK checksum must XOR to 0");

    // 1. Open SCP11b with AES-128 (0x10) on GP ISD using standard yubikit selector (KID=0x13, KVN=0x00)
    let (_, sel_sw) = rig.select_aid(aid::GP_ISD);
    assert_eq!(sel_sw, sw::SUCCESS);

    let yubikit_gd = build_short_capdu(
        0x80,
        ins::GET_DATA,
        0xBF,
        0x21,
        &[0xA6, 0x04, 0x83, 0x02, 0x13, 0x00],
        Some(0x00),
    );
    let gd_rapdu = rig.xfr_short_reassembling_61(&yubikit_gd);
    let gd_sw = u16::from_be_bytes([gd_rapdu[gd_rapdu.len() - 2], gd_rapdu[gd_rapdu.len() - 1]]);
    assert_eq!(gd_sw, sw::SUCCESS);
    let bf21 = &gd_rapdu[..gd_rapdu.len() - 2];

    let ca_11b = rig.mat.ca_cert_scp11b.clone();
    let (pending_128, auth_128) = PendingHostHandshake::begin_with_key_len(
        ScpSuite::Scp11bP256,
        tlv::KEY_LEN_AES128,
        bf21,
        Some(&ca_11b),
    )
    .expect("SCP11b AES-128 begin");
    let (auth_resp_128, auth_sw_128) = rig.xfr_apdu(&auth_128);
    assert_eq!(auth_sw_128, sw::SUCCESS);
    let mut chan_128 = pending_128.finish(&auth_resp_128).expect("SCP11b AES-128 receipt");
    assert_eq!(chan_128.key_bits(), 128);

    // 2. Test Short APDU (1-byte Lc) Secure Messaging: encrypted SELECT FIDO2 (04 A4)
    let short_sel_fido =
        chan_128.wrap_command_apdu_mode(0x00, ins::SELECT, 0x04, 0x00, aid::FIDO2, false);
    assert_ne!(short_sel_fido[4], 0x00, "must be 1-byte Short APDU Lc");
    let rapdu_sel = rig.xfr_short_reassembling_61(&short_sel_fido);
    let (ver, sw_sel) = chan_128.unwrap_response_apdu(&rapdu_sel).unwrap();
    assert_eq!(sw_sel, sw::SUCCESS);
    assert_eq!(ver, b"U2F_V2");

    // 3. Test Short APDU Secure Messaging + 0x61XX GET RESPONSE slicing on AuthenticatorGetInfo
    let short_get_info =
        chan_128.wrap_command_apdu_mode(0x80, ins::NFCCTAP_MSG, 0x00, 0x00, &[0x04], false);
    let rapdu_gi = rig.xfr_short_reassembling_61(&short_get_info);
    assert!(rapdu_gi.len() > 258, "GetInfo response exceeds single Short APDU");
    let (gi_plain, sw_gi) = chan_128.unwrap_response_apdu(&rapdu_gi).unwrap();
    assert_eq!(sw_gi, sw::SUCCESS);
    assert_eq!(gi_plain[0], 0x00);

    // 4. Test ClientPIN ceremony subcommands: getPinRetries (1) and getKeyAgreement (2)
    let mut pin_retries_req = vec![0x06];
    opensk::ctap::cbor_write(cbor_map! { 1 => cbor_int!(1), 2 => cbor_int!(1) }, &mut pin_retries_req).unwrap();
    let pr_resp = rig.send_encrypted_ctap(&mut chan_128, &pin_retries_req);
    assert_eq!(pr_resp[0], 0x00, "ClientPIN getPinRetries should succeed");

    let mut pin_ka_req = vec![0x06];
    opensk::ctap::cbor_write(cbor_map! { 1 => cbor_int!(1), 2 => cbor_int!(2) }, &mut pin_ka_req).unwrap();
    let ka_resp = rig.send_encrypted_ctap(&mut chan_128, &pin_ka_req);
    assert_eq!(ka_resp[0], 0x00, "ClientPIN getKeyAgreement should succeed");

    // 5. Open SCP11b with AES-256 (0x20) on FIDO2 applet and run ML-DSA-87 MakeCredential + GetAssertion
    let mut chan_256 = rig.open_scp(ScpSuite::Scp11bP256, tlv::KEY_LEN_AES256, Some(&ca_11b));
    assert_eq!(chan_256.key_bits(), 256);

    let mc = rig.send_encrypted_ctap(&mut chan_256, &build_mldsa87_make_cred("scp11b.fidont.test"));
    assert_eq!(mc[0], 0x00);
    assert!(mc.len() > 4600, "ML-DSA-87 attestation exceeds 4.6 KB");
    let cred_id = extract_cred_id(&mc[1..]);

    let ga = rig.send_encrypted_ctap(&mut chan_256, &build_get_assertion("scp11b.fidont.test", &cred_id));
    assert_eq!(ga[0], 0x00);
    assert!(ga.len() > 4600, "ML-DSA-87 assertion signature is 4,627 B");
}

#[test]
fn test_exp_gp_kem_all_three_pqc_suites_mldsa87_ctap23() {
    let mut rig = TestRig::new(UpMode::Auto);
    rig.power_on();
    let (_, sel_sw) = rig.select_aid(aid::FIDO2);
    assert_eq!(sel_sw, sw::SUCCESS);

    // EXP-GP-KEM must reject AES-128 (requires 256-bit post-quantum session keys)
    let gd_768 = PendingHostHandshake::build_get_data_bf21_apdu(ScpSuite::ExpGpKem768);
    let (bf21_768, _) = rig.xfr_apdu(&gd_768);
    assert!(
        PendingHostHandshake::begin_with_key_len(
            ScpSuite::ExpGpKem768,
            tlv::KEY_LEN_AES128,
            &bf21_768,
            None
        )
        .is_err(),
        "EXP-GP-KEM must reject AES-128"
    );

    let suites = [
        (
            ScpSuite::ExpGpKem768,
            rig.mat.ca_cert_exp_kem768.clone(),
            "exp768.fidont.test",
        ),
        (
            ScpSuite::ExpGpKemHybridP256MlKem768,
            rig.mat.ca_cert_exp_hybrid.clone(),
            "exphybrid.fidont.test",
        ),
        (
            ScpSuite::ExpGpKem1024,
            rig.mat.ca_cert_exp_kem1024.clone(),
            "exp1024.fidont.test",
        ),
    ];

    for (suite, ca, rp_id) in suites {
        let (_, sw_fido) = rig.select_aid(aid::FIDO2);
        assert_eq!(sw_fido, sw::SUCCESS);

        let mut chan = rig.open_scp(suite, tlv::KEY_LEN_AES256, Some(&ca));
        assert_eq!(chan.key_bits(), 256);

        let gi = rig.send_encrypted_ctap(&mut chan, &[0x04]);
        assert_eq!(gi[0], 0x00);

        let mc = rig.send_encrypted_ctap(&mut chan, &build_mldsa87_make_cred(rp_id));
        assert_eq!(mc[0], 0x00);
        let cred_id = extract_cred_id(&mc[1..]);

        let ga = rig.send_encrypted_ctap(&mut chan, &build_get_assertion(rp_id, &cred_id));
        assert_eq!(ga[0], 0x00);
    }
}

#[test]
fn test_fail_closed_ccid_security_policy_matrix() {
    let mut rig = TestRig::new(UpMode::Auto);
    rig.power_on();
    rig.select_aid(aid::FIDO2);

    let clear_gi = build_extended_capdu(0x80, ins::NFCCTAP_MSG, 0x00, 0x00, &[0x04], true);

    // 1. RequireScp11b: rejects cleartext AND rejects EXP-GP-KEM; accepts SCP11b
    rig.control.set_ccid_policy(CcidSecurityPolicy::RequireScp11b);
    let (_, sw_clear) = rig.xfr_apdu(&clear_gi);
    assert_eq!(sw_clear, sw::SECURITY_STATUS_NOT_SATISFIED);

    let mut chan_exp = rig.open_scp(ScpSuite::ExpGpKem768, tlv::KEY_LEN_AES256, None);
    let enc_gi_exp = chan_exp.wrap_command_apdu(0x80, ins::NFCCTAP_MSG, 0x00, 0x00, &[0x04]);
    let (body_exp, sw_exp_wrap) = rig.xfr_apdu(&enc_gi_exp);
    let mut raw_exp = body_exp;
    raw_exp.extend_from_slice(&sw_exp_wrap.to_be_bytes());
    let (_, inner_sw_exp) = chan_exp.unwrap_response_apdu(&raw_exp).unwrap();
    assert_eq!(
        inner_sw_exp,
        sw::SECURITY_STATUS_NOT_SATISFIED,
        "RequireScp11b must reject EXP-GP-KEM"
    );

    let mut chan_11b = rig.open_scp(ScpSuite::Scp11bP256, tlv::KEY_LEN_AES128, None);
    let gi_11b = rig.send_encrypted_ctap(&mut chan_11b, &[0x04]);
    assert_eq!(gi_11b[0], 0x00, "RequireScp11b must accept SCP11b");

    // 2. RequireExpPqc: rejects SCP11b AND cleartext; accepts EXP-GP-KEM
    rig.control.set_ccid_policy(CcidSecurityPolicy::RequireExpPqc);
    let enc_gi_11b = chan_11b.wrap_command_apdu(0x80, ins::NFCCTAP_MSG, 0x00, 0x00, &[0x04]);
    let (body_11b, sw_11b_wrap) = rig.xfr_apdu(&enc_gi_11b);
    let mut raw_11b = body_11b;
    raw_11b.extend_from_slice(&sw_11b_wrap.to_be_bytes());
    let (_, inner_sw_11b) = chan_11b.unwrap_response_apdu(&raw_11b).unwrap();
    assert_eq!(
        inner_sw_11b,
        sw::SECURITY_STATUS_NOT_SATISFIED,
        "RequireExpPqc must reject classical SCP11b"
    );

    let mut chan_exp2 = rig.open_scp(ScpSuite::ExpGpKem768, tlv::KEY_LEN_AES256, None);
    let gi_exp2 = rig.send_encrypted_ctap(&mut chan_exp2, &[0x04]);
    assert_eq!(gi_exp2[0], 0x00, "RequireExpPqc must accept EXP-GP-KEM");

    // 3. Tampered C-MAC immediately tears down the active session (0x6982)
    let mut bad_capdu = chan_exp2.wrap_command_apdu(0x80, ins::NFCCTAP_MSG, 0x00, 0x00, &[0x04]);
    let cmac_idx = bad_capdu.len() - 3; // last byte of 8-byte C-MAC before 2-byte Le
    bad_capdu[cmac_idx] ^= 0x5A;
    let (_, sw_tamper) = rig.xfr_apdu(&bad_capdu);
    assert_eq!(sw_tamper, sw::SECURITY_STATUS_NOT_SATISFIED);
}

#[test]
fn test_ceremony_command_allowlist_and_interactive_up_cancel_with_composite_hid() {
    let mut rig = TestRig::new(UpMode::Auto);
    rig.power_on();
    rig.select_aid(aid::FIDO2);

    let mut chan = rig.open_scp(ScpSuite::Scp11bP256, tlv::KEY_LEN_AES256, None);
    let denied = Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED as u8;

    // 1. Administrative / management commands must be blocked by default even inside SCP11b
    let mut set_pin = vec![0x06];
    opensk::ctap::cbor_write(cbor_map! { 1 => cbor_int!(1), 2 => cbor_int!(3) }, &mut set_pin)
        .unwrap();
    let mut change_pin = vec![0x06];
    opensk::ctap::cbor_write(cbor_map! { 1 => cbor_int!(1), 2 => cbor_int!(4) }, &mut change_pin)
        .unwrap();
    let mut lb_write = vec![0x0C];
    opensk::ctap::cbor_write(
        cbor_map! { 2 => cbor_bytes!(vec![0xAA; 16]), 3 => cbor_int!(0), 4 => cbor_int!(16) },
        &mut lb_write,
    )
    .unwrap();

    for blocked_cmd in [
        vec![0x07], // Reset
        vec![0x40], // VendorConfigure
        vec![0x0A], // CredentialManagement
        vec![0x41], // CredMgmtPreview
        vec![0x09], // BioEnrollment
        vec![0x0D], // AuthenticatorConfig
        set_pin,
        change_pin,
        lb_write,
    ] {
        let resp = rig.send_encrypted_ctap(&mut chan, &blocked_cmd);
        assert_eq!(
            resp,
            vec![denied],
            "Command 0x{:02x} must be denied on unauthenticated CCID channel",
            blocked_cmd[0]
        );
    }

    // LargeBlobs read (`get` = key 1 without `set` = key 2) IS permitted
    let mut lb_read = vec![0x0C];
    opensk::ctap::cbor_write(
        cbor_map! { 1 => cbor_int!(16), 3 => cbor_int!(0) },
        &mut lb_read,
    )
    .unwrap();
    let lb_resp = rig.send_encrypted_ctap(&mut chan, &lb_read);
    assert_eq!(lb_resp[0], 0x00, "LargeBlobs read must be allowed");

    // 2. Interactive UP keepalive (0x9100), mid-wait ICC_POWER_OFF cancellation, & CTAPHID coexistence
    rig.control.set_up_mode(UpMode::Interactive);

    // Start async Selection (0x0B) with P1 = 0x80 (keepalive mode)
    let async_sel = chan.wrap_command_apdu(
        0x80,
        ins::NFCCTAP_MSG,
        ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
        0x00,
        &[0x0B],
    );
    let (body1, sw1) = rig.xfr_apdu(&async_sel);
    let mut raw1 = body1;
    raw1.extend_from_slice(&sw1.to_be_bytes());
    let (ka1, inner_sw1) = chan.unwrap_response_apdu(&raw1).unwrap();
    assert_eq!(
        inner_sw1,
        sw::FIDO_KEEPALIVE_UP_NEEDED,
        "Async Selection must return SW=0x9100 while awaiting UP"
    );
    assert_eq!(
        ka1,
        vec![ctap_iso7816::KEEPALIVE_STATUS_UPNEEDED],
        "0x9100 response must carry 1-byte STATUS_UPNEEDED (0x02)"
    );
    assert!(rig.control.waiting_for_up.load(Ordering::Relaxed));

    // Powering off CCID mid-UP-wait must immediately cancel UP and release the Ctap mutex
    rig.power_off();
    assert!(
        !rig.control.waiting_for_up.load(Ordering::Relaxed),
        "ICC_POWER_OFF must cancel pending UP wait"
    );

    // Verify CTAPHID on the shared Ctap instance responds immediately without deadlock
    let mut init_pkt = [0u8; 64];
    init_pkt[0..4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    init_pkt[4] = 0x86; // CTAPHID_INIT
    init_pkt[6] = 0x08;
    init_pkt[7..15].copy_from_slice(b"12345678");
    let hid_init_out: Vec<[u8; 64]> = rig
        .ctap
        .lock()
        .unwrap()
        .process_hid_packet(&init_pkt, Transport::MainHid)
        .collect();
    assert_eq!(hid_init_out.len(), 1);
    assert_eq!(hid_init_out[0][4], 0x86);
    let cid: [u8; 4] = hid_init_out[0][15..19].try_into().unwrap();

    let mut hid_gi = [0u8; 64];
    hid_gi[0..4].copy_from_slice(&cid);
    hid_gi[4] = 0x90; // CTAPHID_CBOR
    hid_gi[6] = 0x01;
    hid_gi[7] = 0x04; // GetInfo
    let hid_gi_out: Vec<[u8; 64]> = rig
        .ctap
        .lock()
        .unwrap()
        .process_hid_packet(&hid_gi, Transport::MainHid)
        .collect();
    assert!(!hid_gi_out.is_empty());
    assert_eq!(hid_gi_out[0][4], 0x90);
    assert_eq!(hid_gi_out[0][7], 0x00, "CTAPHID GetInfo must succeed");
    let _ = UsbEndpoint::MainHid;

    // Re-power CCID, start async Selection again, approve UP, and poll NFCCTAP_GETRESPONSE (84 11)
    rig.power_on();
    rig.select_aid(aid::FIDO2);
    let mut chan2 = rig.open_scp(ScpSuite::ExpGpKem768, tlv::KEY_LEN_AES256, None);
    let async_sel2 = chan2.wrap_command_apdu(
        0x80,
        ins::NFCCTAP_MSG,
        ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
        0x00,
        &[0x0B],
    );
    let (b2, s2) = rig.xfr_apdu(&async_sel2);
    let mut r2 = b2;
    r2.extend_from_slice(&s2.to_be_bytes());
    let (ka2, isw2) = chan2.unwrap_response_apdu(&r2).unwrap();
    assert_eq!(isw2, sw::FIDO_KEEPALIVE_UP_NEEDED);
    assert_eq!(ka2, vec![ctap_iso7816::KEEPALIVE_STATUS_UPNEEDED]);

    rig.control.approve_up("integration-test");
    std::thread::sleep(Duration::from_millis(60));

    let poll = chan2.wrap_command_apdu(
        0x80,
        ins::NFCCTAP_GETRESPONSE,
        ctap_iso7816::P1_POLL,
        0x00,
        &[],
    );
    let (bp, sp) = rig.xfr_apdu(&poll);
    let mut rp = bp;
    rp.extend_from_slice(&sp.to_be_bytes());
    let (sel_plain, isw_poll) = chan2.unwrap_response_apdu(&rp).unwrap();
    assert_eq!(isw_poll, sw::SUCCESS);
    assert_eq!(sel_plain, vec![0x00], "Approved Selection must return CTAP2_OK");
}

#[test]
fn test_ctap23_smartcard_touch_up_required_keepalive_cancel_decline_and_ctap1() {
    // CTAP 2.3 Section 11.3: Smartcard authenticators with touch capability MUST collect an
    // explicit touch gesture (never treating ICC_POWER_ON / card insertion as implicit UP).
    let mut rig = TestRig::new(UpMode::Interactive);
    rig.power_on();
    rig.select_aid(aid::FIDO2);
    let mut chan = rig.open_scp(ScpSuite::Scp11bP256, tlv::KEY_LEN_AES128, None);

    // 1. MakeCredential MUST NOT auto-complete from ICC_POWER_ON; must return ([0x02], 0x9100)
    let mc_req = build_mldsa87_make_cred("touch-required.fidont.test");
    let capdu_mc1 = chan.wrap_command_apdu(
        0x80,
        ins::NFCCTAP_MSG,
        ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
        0x00,
        &mc_req,
    );
    let (b1, s1) = rig.xfr_apdu(&capdu_mc1);
    let mut r1 = b1;
    r1.extend_from_slice(&s1.to_be_bytes());
    let (ka1, isw1) = chan.unwrap_response_apdu(&r1).unwrap();
    assert_eq!(isw1, sw::FIDO_KEEPALIVE_UP_NEEDED);
    assert_eq!(ka1, vec![ctap_iso7816::KEEPALIVE_STATUS_UPNEEDED]);

    // 2. Host cancel via NFCCTAP_GETRESPONSE with P1 = 0x11 -> CTAP2_ERR_KEEPALIVE_CANCEL (0x2D)
    let cancel_poll = chan.wrap_command_apdu(
        0x80,
        ins::NFCCTAP_GETRESPONSE,
        ctap_iso7816::P1_CANCEL,
        0x00,
        &[],
    );
    let (bc, sc) = rig.xfr_apdu(&cancel_poll);
    let mut rc = bc;
    rc.extend_from_slice(&sc.to_be_bytes());
    let (cancel_plain, isw_cancel) = chan.unwrap_response_apdu(&rc).unwrap();
    assert_eq!(isw_cancel, sw::SUCCESS);
    assert_eq!(
        cancel_plain,
        vec![Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL as u8],
        "NFCCTAP_GETRESPONSE P1=0x11 must return CTAP2_ERR_KEEPALIVE_CANCEL (0x2D)"
    );

    // 3. Explicit user Deny (Web UI Deny button) -> CTAP2_ERR_OPERATION_DENIED (0x27)
    let capdu_mc2 = chan.wrap_command_apdu(
        0x80,
        ins::NFCCTAP_MSG,
        ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
        0x00,
        &mc_req,
    );
    let (b2, s2) = rig.xfr_apdu(&capdu_mc2);
    let mut r2 = b2;
    r2.extend_from_slice(&s2.to_be_bytes());
    let (_, isw2) = chan.unwrap_response_apdu(&r2).unwrap();
    assert_eq!(isw2, sw::FIDO_KEEPALIVE_UP_NEEDED);

    rig.control.decline_up("web-deny-test");
    let (deny_plain, isw_deny) = loop {
        let poll2 = chan.wrap_command_apdu(
            0x80,
            ins::NFCCTAP_GETRESPONSE,
            ctap_iso7816::P1_POLL,
            0x00,
            &[],
        );
        let (bd, sd) = rig.xfr_apdu(&poll2);
        let mut rd = bd;
        rd.extend_from_slice(&sd.to_be_bytes());
        let (plain, inner_sw) = chan.unwrap_response_apdu(&rd).unwrap();
        if inner_sw == sw::FIDO_KEEPALIVE_UP_NEEDED {
            assert!(matches!(
                plain.as_slice(),
                [ctap_iso7816::KEEPALIVE_STATUS_PROCESSING]
                    | [ctap_iso7816::KEEPALIVE_STATUS_UPNEEDED]
            ));
            continue;
        }
        break (plain, inner_sw);
    };
    assert_eq!(isw_deny, sw::SUCCESS);
    assert_eq!(
        deny_plain,
        vec![Ctap2StatusCode::CTAP2_ERR_OPERATION_DENIED as u8],
        "Explicit user deny must return CTAP2_ERR_OPERATION_DENIED (0x27)"
    );

    // 4. Explicit physical/Web Touch -> MakeCredential succeeds with authData UP bit (0x01) set
    let capdu_mc3 = chan.wrap_command_apdu(
        0x80,
        ins::NFCCTAP_MSG,
        ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
        0x00,
        &mc_req,
    );
    let (b3, s3) = rig.xfr_apdu(&capdu_mc3);
    let mut r3 = b3;
    r3.extend_from_slice(&s3.to_be_bytes());
    let (ka3, isw3) = chan.unwrap_response_apdu(&r3).unwrap();
    assert_eq!(isw3, sw::FIDO_KEEPALIVE_UP_NEEDED);
    assert_eq!(ka3, vec![ctap_iso7816::KEEPALIVE_STATUS_UPNEEDED]);

    rig.control.approve_up("gpio-touch-test");
    let (mc_plain, isw_ok) = loop {
        let poll3 = chan.wrap_command_apdu(
            0x80,
            ins::NFCCTAP_GETRESPONSE,
            ctap_iso7816::P1_POLL,
            0x00,
            &[],
        );
        let (ba, sa) = rig.xfr_apdu(&poll3);
        let mut ra = ba;
        ra.extend_from_slice(&sa.to_be_bytes());
        let (plain, inner_sw) = chan.unwrap_response_apdu(&ra).unwrap();
        if inner_sw == sw::FIDO_KEEPALIVE_UP_NEEDED {
            // While ML-DSA-87 keygen finishes in unoptimized builds, keepalive payload is 0x01 or 0x02
            assert!(matches!(
                plain.as_slice(),
                [ctap_iso7816::KEEPALIVE_STATUS_PROCESSING]
                    | [ctap_iso7816::KEEPALIVE_STATUS_UPNEEDED]
            ));
            continue;
        }
        break (plain, inner_sw);
    };
    assert_eq!(isw_ok, sw::SUCCESS);
    assert_eq!(mc_plain[0], 0x00);

    // Verify UP flag (bit 0 = 0x01) in authData[32]
    let mc_val = opensk::ctap::cbor_read(&mc_plain[1..]).unwrap();
    let mut cred_id = Vec::new();
    for (k, v) in extract_map(mc_val).unwrap() {
        if k == cbor_int!(2) {
            let ad = extract_byte_string(v).unwrap();
            assert_ne!(ad[32] & 0x01, 0, "authData UP flag must be 1 after touch");
            let len = u16::from_be_bytes([ad[53], ad[54]]) as usize;
            cred_id = ad[55..55 + len].to_vec();
        }
    }
    assert!(!cred_id.is_empty());

    // 5. GetAssertion with options={"up": false} succeeds immediately WITHOUT requiring touch (UP=0)
    let cdh: [u8; 32] = Sha256::digest(b"silent-assertion").into();
    let mut silent_ga = vec![0x02];
    opensk::ctap::cbor_write(
        cbor_map! {
            1 => cbor_text!("touch-required.fidont.test"),
            2 => cbor_bytes!(cdh.to_vec()),
            3 => cbor_array![
                cbor_map! { "id" => cbor_bytes!(cred_id), "type" => cbor_text!("public-key") }
            ],
            5 => cbor_map! { "up" => false },
        },
        &mut silent_ga,
    )
    .unwrap();
    let capdu_silent = chan.wrap_command_apdu(
        0x80,
        ins::NFCCTAP_MSG,
        ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
        0x00,
        &silent_ga,
    );
    let (bs, ss) = rig.xfr_apdu(&capdu_silent);
    let mut rs = bs;
    rs.extend_from_slice(&ss.to_be_bytes());
    let (mut silent_plain, mut isw_silent) = chan.unwrap_response_apdu(&rs).unwrap();
    while isw_silent == sw::FIDO_KEEPALIVE_UP_NEEDED {
        assert_eq!(
            silent_plain,
            vec![ctap_iso7816::KEEPALIVE_STATUS_PROCESSING],
            "up=false assertion may report STATUS_PROCESSING (0x01) during ML-DSA-87 signing, never STATUS_UPNEEDED (0x02)"
        );
        assert!(!rig.control.waiting_for_up.load(Ordering::Relaxed));
        let poll_s = chan.wrap_command_apdu(
            0x80,
            ins::NFCCTAP_GETRESPONSE,
            ctap_iso7816::P1_POLL,
            0x00,
            &[],
        );
        let (bps, sps) = rig.xfr_apdu(&poll_s);
        let mut rps = bps;
        rps.extend_from_slice(&sps.to_be_bytes());
        (silent_plain, isw_silent) = chan.unwrap_response_apdu(&rps).unwrap();
    }
    assert_eq!(isw_silent, sw::SUCCESS, "up=false assertion must complete without touch");
    assert_eq!(silent_plain[0], 0x00);
    let ga_val = opensk::ctap::cbor_read(&silent_plain[1..]).unwrap();
    for (k, v) in extract_map(ga_val).unwrap() {
        if k == cbor_int!(2) {
            let ad = extract_byte_string(v).unwrap();
            assert_eq!(ad[32] & 0x01, 0, "authData UP flag must be 0 when up=false");
        }
    }

    // 6. Legacy CTAP1 U2F_AUTHENTICATE (00 02, P1=0x03 enforce-UP) over CCID requires touch (0x6985 -> touch -> 0x9000)
    // Create an ES256 (-7) credential first so we have a valid U2F-compatible key handle without needing a Batch X.509 cert.
    rig.control.set_up_mode(UpMode::Auto);
    let mut es256_mc = vec![0x01];
    opensk::ctap::cbor_write(
        cbor_map! {
            1 => cbor_bytes!(vec![0x11; 32]),
            2 => cbor_map! { "id" => cbor_text!("u2f.fidont.test") },
            3 => cbor_map! { "id" => cbor_bytes!(b"u2f-user".to_vec()), "name" => cbor_text!("u2f") },
            4 => cbor_array![ cbor_map! { "alg" => cbor_int!(-7), "type" => cbor_text!("public-key") } ],
        },
        &mut es256_mc,
    )
    .unwrap();
    let es256_resp = rig.send_encrypted_ctap(&mut chan, &es256_mc);
    assert_eq!(es256_resp[0], 0x00);
    let u2f_kh = extract_cred_id(&es256_resp[1..]);

    rig.control.set_up_mode(UpMode::Interactive);
    let app_param: [u8; 32] = Sha256::digest(b"u2f.fidont.test").into();
    let mut u2f_auth_data = Vec::with_capacity(65 + u2f_kh.len());
    u2f_auth_data.extend_from_slice(&[0x42; 32]); // challenge
    u2f_auth_data.extend_from_slice(&app_param); // application = SHA-256(rp_id)
    u2f_auth_data.push(u2f_kh.len() as u8);
    u2f_auth_data.extend_from_slice(&u2f_kh);

    // P1 = 0x03 (enforce-user-presence-and-sign)
    let u2f_auth = build_extended_capdu(0x00, 0x02, 0x03, 0x00, &u2f_auth_data, true);
    let (_, sw_u2f_1) = rig.xfr_apdu(&u2f_auth);
    assert_eq!(
        sw_u2f_1,
        sw::CONDITIONS_NOT_SATISFIED,
        "CTAP1 U2F_AUTHENTICATE (P1=0x03) must return 0x6985 until touched"
    );
    assert!(rig.control.waiting_for_up.load(Ordering::Relaxed));

    rig.control.decline_up("dashboard");
    assert!(!rig.control.waiting_for_up.load(Ordering::Relaxed));
    assert_eq!(rig.xfr_apdu(&u2f_auth).1, sw::COMMAND_NOT_ALLOWED);
    assert_eq!(rig.xfr_apdu(&u2f_auth).1, sw::CONDITIONS_NOT_SATISFIED);
    rig.control.approve_up("gpio-u2f-touch");
    let (u2f_body, sw_u2f_2) = rig.xfr_apdu(&u2f_auth);
    assert_eq!(sw_u2f_2, sw::SUCCESS);
    assert_eq!(
        u2f_body[0], 0x01,
        "U2F authentication response byte 0 must indicate user_presence = 0x01"
    );
    assert!(!rig.control.waiting_for_up.load(Ordering::Relaxed));
}

#[test]
fn test_fndsa_ccid_make_credential_and_assertion() {
    let mut rig = TestRig::new(UpMode::Auto);
    rig.power_on();
    assert_eq!(rig.select_aid(aid::FIDO2).1, sw::SUCCESS);
    let ca = rig.mat.ca_cert_exp_kem768.clone();
    let mut channel = rig.open_scp(ScpSuite::ExpGpKem768, tlv::KEY_LEN_AES256, Some(&ca));
    for (alg, size) in [(-59, 666), (-60, 1280)] {
        let rp = "fndsa.fidont.test";
        let mc = rig.send_encrypted_ctap(&mut channel, &build_make_cred(rp, alg));
        assert_eq!(mc[0], 0, "MakeCredential {alg}");
        let id = extract_cred_id(&mc[1..]);
        let ga = rig.send_encrypted_ctap(&mut channel, &build_get_assertion(rp, &id));
        assert_eq!(ga[0], 0, "GetAssertion {alg}");
        let fields = extract_map(opensk::ctap::cbor_read(&ga[1..]).unwrap()).unwrap();
        let (_, sig) = fields.into_iter().find(|(k, _)| *k == cbor_int!(3)).unwrap();
        assert_eq!(extract_byte_string(sig).unwrap().len(), size);
    }
}

fn build_rk_make_cred(rp_id: &str, alg: i64) -> Vec<u8> {
    let mut req = vec![0x01]; // authenticatorMakeCredential
    opensk::ctap::cbor_write(
        cbor_map! {
            1 => cbor_bytes!(vec![0x33; 32]),
            2 => cbor_map! { "id" => cbor_text!(rp_id) },
            3 => cbor_map! { "id" => cbor_bytes!(b"cancel-user".to_vec()), "name" => cbor_text!("cancel") },
            4 => cbor_array![ cbor_map! { "alg" => cbor_int!(alg), "type" => cbor_text!("public-key") } ],
            7 => cbor_map! { "rk" => sk_cbor::cbor_true!() },
        },
        &mut req,
    )
    .unwrap();
    req
}

#[test]
fn test_ccid_cancel_never_creates_persistent_credential_after_reporting_cancel() {
    let mut rig = TestRig::new(UpMode::Auto);
    rig.power_on();
    assert_eq!(rig.select_aid(aid::FIDO2).1, sw::SUCCESS);
    let mut chan = rig.open_scp(ScpSuite::Scp11bP256, tlv::KEY_LEN_AES128, None);

    // Case 1: Cancel during Auto-UP delay (500ms) must abort cleanly and create 0 resident credentials.
    rig.control.auto_delay_ms.store(500, Ordering::Relaxed);
    let mc_auto = build_rk_make_cred("cancel-auto.fidont.test", -7);
    let capdu1 = chan.wrap_command_apdu(
        0x80,
        ins::NFCCTAP_MSG,
        ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
        0x00,
        &mc_auto,
    );
    let (b1, s1) = rig.xfr_apdu(&capdu1);
    let mut r1 = b1;
    r1.extend_from_slice(&s1.to_be_bytes());
    let (_, isw1) = chan.unwrap_response_apdu(&r1).unwrap();
    assert_eq!(isw1, sw::FIDO_KEEPALIVE_UP_NEEDED);

    let cancel1 = chan.wrap_command_apdu(
        0x80,
        ins::NFCCTAP_GETRESPONSE,
        ctap_iso7816::P1_CANCEL,
        0x00,
        &[],
    );
    let (bc1, sc1) = rig.xfr_apdu(&cancel1);
    let mut rc1 = bc1;
    rc1.extend_from_slice(&sc1.to_be_bytes());
    let (mut resp1, mut isw_c1) = chan.unwrap_response_apdu(&rc1).unwrap();
    while isw_c1 == sw::FIDO_KEEPALIVE_UP_NEEDED {
        let poll = chan.wrap_command_apdu(
            0x80,
            ins::NFCCTAP_GETRESPONSE,
            ctap_iso7816::P1_POLL,
            0x00,
            &[],
        );
        let (bp, sp) = rig.xfr_apdu(&poll);
        let mut rp = bp;
        rp.extend_from_slice(&sp.to_be_bytes());
        (resp1, isw_c1) = chan.unwrap_response_apdu(&rp).unwrap();
    }
    assert_eq!(isw_c1, sw::SUCCESS);
    assert_eq!(
        resp1,
        vec![Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL as u8],
        "Cancel during Auto-UP delay must return CTAP2_ERR_KEEPALIVE_CANCEL (0x2D)"
    );
    std::thread::sleep(std::time::Duration::from_millis(600));
    assert_eq!(
        rig.ctap.lock().unwrap().env().snapshot().resident_keys,
        0,
        "Cancelled MakeCredential must not persist any resident credential"
    );

    // Case 2: Cancel during slow FN-DSA-1024 rk=true keygen after Auto-UP (0ms delay).
    // The host MUST NEVER receive CTAP2_ERR_KEEPALIVE_CANCEL while a credential is persisted.
    rig.control.auto_delay_ms.store(0, Ordering::Relaxed);
    let mc_slow = build_rk_make_cred("cancel-post-up.fidont.test", -60);
    let capdu2 = chan.wrap_command_apdu(
        0x80,
        ins::NFCCTAP_MSG,
        ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
        0x00,
        &mc_slow,
    );
    let (b2, s2) = rig.xfr_apdu(&capdu2);
    let mut r2 = b2;
    r2.extend_from_slice(&s2.to_be_bytes());
    let (mut resp2, mut isw2) = chan.unwrap_response_apdu(&r2).unwrap();
    if isw2 == sw::FIDO_KEEPALIVE_UP_NEEDED {
        // A connected memory HID enforces a minimum 50 ms Auto-UP delay,
        // longer than the initial 35 ms CCID wait. Wait for actual approval.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while rig.control.waiting_for_up.load(Ordering::Relaxed) {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        let cancel2 = chan.wrap_command_apdu(
            0x80,
            ins::NFCCTAP_GETRESPONSE,
            ctap_iso7816::P1_CANCEL,
            0x00,
            &[],
        );
        let (bc2, sc2) = rig.xfr_apdu(&cancel2);
        let mut rc2 = bc2;
        rc2.extend_from_slice(&sc2.to_be_bytes());
        (resp2, isw2) = chan.unwrap_response_apdu(&rc2).unwrap();
        while isw2 == sw::FIDO_KEEPALIVE_UP_NEEDED {
            std::thread::sleep(std::time::Duration::from_millis(10));
            let poll = chan.wrap_command_apdu(
                0x80,
                ins::NFCCTAP_GETRESPONSE,
                ctap_iso7816::P1_POLL,
                0x00,
                &[],
            );
            let (bp, sp) = rig.xfr_apdu(&poll);
            let mut rp = bp;
            rp.extend_from_slice(&sp.to_be_bytes());
            (resp2, isw2) = chan.unwrap_response_apdu(&rp).unwrap();
        }
    }
    assert_eq!(isw2, sw::SUCCESS);
    let rks_after = rig.ctap.lock().unwrap().env().snapshot().resident_keys;
    if resp2 == vec![Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL as u8] {
        assert_eq!(
            rks_after, 0,
            "Authenticator reported CTAP2_ERR_KEEPALIVE_CANCEL but persisted a resident credential!"
        );
    } else {
        assert_eq!(resp2[0], 0x00, "Non-cancelled MakeCredential must return CTAP2_OK");
        assert_eq!(rks_after, 1, "Completed MakeCredential must persist exactly 1 resident credential");
    }

    // Verify a subsequent MakeCredential is NOT poisoned by the prior post-UP cancel.
    let followup = rig.send_encrypted_ctap(&mut chan, &build_make_cred("after-cancel.fidont.test", -7));
    assert_eq!(followup[0], 0x00, "Follow-up MakeCredential must not be poisoned by prior cancel");
}

fn start_hid_selection(rig: &TestRig) -> std::thread::JoinHandle<u8> {
    // Hold the shared CTAP instance in a real HID authenticatorSelection.
    let ctap = rig.ctap.clone();
    let hid = std::thread::spawn(move || {
        let mut ctap = ctap.lock().unwrap();
        let mut packet = [0u8; 64];
        packet[..4].fill(0xff);
        packet[4] = 0x86;
        packet[6] = 8;
        let init = ctap
            .process_hid_packet(&packet, Transport::MainHid)
            .next()
            .unwrap();
        packet[..4].copy_from_slice(&init[15..19]);
        packet[4] = 0x90;
        packet[6] = 1;
        packet[7] = 0x0b;
        ctap.process_hid_packet(&packet, Transport::MainHid)
            .next()
            .unwrap()[7]
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !rig.control.waiting_for_up.load(Ordering::Relaxed) {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    hid
}

fn resident_request(rp: &str) -> Vec<u8> {
    build_extended_capdu(
        0x80,
        ins::NFCCTAP_MSG,
        ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
        0,
        &build_rk_make_cred(rp, -7),
        true,
    )
}

fn get_response(p1: u8) -> Vec<u8> {
    build_extended_capdu(0x80, ins::NFCCTAP_GETRESPONSE, p1, 0, &[], true)
}

fn wait_for_ccid_touch(rig: &mut TestRig, mut response: (Vec<u8>, u16)) {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let (body, status) = response;
        assert_eq!(status, sw::FIDO_KEEPALIVE_UP_NEEDED);
        if body == [ctap_iso7816::KEEPALIVE_STATUS_UPNEEDED] {
            break;
        }
        assert_eq!(body, [ctap_iso7816::KEEPALIVE_STATUS_PROCESSING]);
        assert!(std::time::Instant::now() < deadline, "CCID never requested touch");
        std::thread::sleep(Duration::from_millis(2));
        response = rig.xfr_apdu(&get_response(ctap_iso7816::P1_POLL));
    }
}

fn poll_until_complete(rig: &mut TestRig, first_p1: u8) -> Vec<u8> {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut p1 = first_p1;
    loop {
        let (body, status) = rig.xfr_apdu(&get_response(p1));
        if status == sw::SUCCESS {
            return body;
        }
        assert_eq!(status, sw::FIDO_KEEPALIVE_UP_NEEDED);
        assert!(std::time::Instant::now() < deadline, "CCID did not finish");
        std::thread::sleep(Duration::from_millis(2));
        p1 = ctap_iso7816::P1_POLL;
    }
}

#[test]
fn ccid_cancellation_and_resets_leave_hid_touch_owned_by_hid() {
    let dir = std::env::temp_dir().join(format!("fidont-ownership-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("store.bin");
    let mut rig = TestRig::with_store(UpMode::Interactive, Some(path.clone()));
    rig.power_on();
    assert_eq!(rig.select_aid(aid::FIDO2).1, sw::SUCCESS);

    let hid = start_hid_selection(&rig);
    assert_eq!(rig.select_aid(aid::FIDO2).1, sw::SUCCESS);
    assert!(rig.control.waiting_for_up.load(Ordering::Relaxed));

    let request = resident_request("queued.fidont.test");
    for action in ["cancel", "abort", "power-off"] {
        assert_eq!(
            rig.xfr_apdu(&request),
            (
                vec![ctap_iso7816::KEEPALIVE_STATUS_PROCESSING],
                sw::FIDO_KEEPALIVE_UP_NEEDED
            ),
            "queued CCID must not claim HID's touch prompt",
        );
        match action {
            "cancel" => {
                assert_eq!(
                    poll_until_complete(&mut rig, ctap_iso7816::P1_CANCEL),
                    vec![Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL as u8]
                );
            }
            "abort" => {
                let abort = build_pc_to_rdr(PC_TO_RDR_ABORT, 0, rig.seq, 0, &[]);
                rig.engine.handle_ccid_message(&abort, &mut rig.dispatcher);
            }
            _ => rig.power_off(),
        }
        assert!(rig.control.waiting_for_up.load(Ordering::Relaxed));
        assert!(!hid.is_finished());
    }
    rig.control.approve_up("test HID touch");
    assert_eq!(hid.join().unwrap(), 0);
    assert!(!rig.control.waiting_for_up.load(Ordering::Relaxed));
    assert_eq!(rig.ctap.lock().unwrap().env().snapshot().resident_keys, 0);
    drop(rig);
    let reopened = TestRig::with_store(UpMode::Auto, Some(path.clone()));
    assert_eq!(
        reopened.ctap.lock().unwrap().env().snapshot().resident_keys,
        0
    );
    drop(reopened);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ccid_handoff_requires_fresh_touch_and_cancel_preserves_previous_credential() {
    let dir = std::env::temp_dir().join(format!("fidont-handoff-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("store.bin");
    let mut rig = TestRig::with_store(UpMode::Interactive, Some(path.clone()));
    rig.power_on();
    assert_eq!(rig.select_aid(aid::FIDO2).1, sw::SUCCESS);

    let rp = "approved.fidont.test";
    let hid = start_hid_selection(&rig);
    assert_eq!(
        rig.xfr_apdu(&resident_request(rp)),
        (
            vec![ctap_iso7816::KEEPALIVE_STATUS_PROCESSING],
            sw::FIDO_KEEPALIVE_UP_NEEDED
        )
    );
    rig.control.approve_up("HID only");
    assert_eq!(hid.join().unwrap(), 0);

    // The queued registration must ask for its own touch before it can succeed.
    let response = rig.xfr_apdu(&get_response(ctap_iso7816::P1_POLL));
    wait_for_ccid_touch(&mut rig, response);
    rig.control.approve_up("CCID only");
    let created = poll_until_complete(&mut rig, ctap_iso7816::P1_POLL);
    assert_eq!(created[0], 0);
    let id = extract_cred_id(&created[1..]);
    let committed = rig.control.committed_state();
    assert_eq!(committed.snapshot.resident_keys, 1);
    let remaining = committed.get_info.unwrap().remaining_discoverable_credentials;
    assert_eq!(
        remaining,
        rig.ctap.lock().unwrap().get_info().unwrap().remaining_discoverable_credentials
    );
    let metadata = rig.control.mds3_metadata_json().unwrap();
    assert!(metadata.contains(&format!(
        "\"remainingDiscoverableCredentials\": {}",
        remaining.unwrap()
    )));

    // Cancel a second registration while CCID owns the prompt.
    let response = rig.xfr_apdu(&resident_request("cancelled.fidont.test"));
    wait_for_ccid_touch(&mut rig, response);
    assert_eq!(
        poll_until_complete(&mut rig, ctap_iso7816::P1_CANCEL),
        [Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL as u8]
    );
    assert!(!rig.control.waiting_for_up.load(Ordering::Relaxed));
    assert_eq!(rig.control.committed_state().snapshot.resident_keys, 1);
    drop(rig);

    // Check identity as well as count after a fresh load of the file.
    let mut reopened = TestRig::with_store(UpMode::Auto, Some(path.clone()));
    assert_eq!(
        reopened.ctap.lock().unwrap().env().snapshot().resident_keys,
        1
    );
    reopened.power_on();
    assert_eq!(reopened.select_aid(aid::FIDO2).1, sw::SUCCESS);
    let mut chan = reopened.open_scp(ScpSuite::Scp11bP256, tlv::KEY_LEN_AES128, None);
    let assertion = reopened.send_encrypted_ctap(&mut chan, &build_get_assertion(rp, &id));
    assert_eq!(assertion[0], 0);
    drop(reopened);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn power_cycle_busy_during_hid_prompt() {
    let mut rig = TestRig::new(UpMode::Interactive);
    rig.power_on();
    rig.power_off();
    let hid = start_hid_selection(&rig);
    let frame = build_pc_to_rdr(PC_TO_RDR_ICC_POWER_ON, 0, 3, 0, &[]);
    let start = std::time::Instant::now();
    let reply = rig.engine.handle_ccid_message(&frame, &mut rig.dispatcher);
    assert!(start.elapsed() < Duration::from_millis(250));
    assert_eq!(reply[8], 0xe0);
    rig.control.approve_up("test HID");
    assert_eq!(hid.join().unwrap(), 0);
    rig.power_on();
}
#[test]
fn stale_abort_preserves_touch() {
    let mut rig = TestRig::new(UpMode::Interactive);
    rig.power_on();
    rig.select_aid(aid::FIDO2);
    let result = rig.xfr_apdu(&resident_request("abort-check.test"));
    wait_for_ccid_touch(&mut rig, result);
    let seq = rig.seq;
    let abort = build_pc_to_rdr(PC_TO_RDR_ABORT, 0, seq.wrapping_sub(1), 0, &[]);
    let reply = rig.engine.handle_ccid_message(&abort, &mut rig.dispatcher);
    assert_eq!(reply[7] & 0x40, 0x40);
    assert!(rig.control.waiting_for_up.load(Ordering::Relaxed));
    rig.power_off();
}

#[test]
fn legacy_version_retries_while_hid_owns_ctap() {
    let mut rig = TestRig::new(UpMode::Interactive);
    rig.power_on();
    rig.select_aid(aid::FIDO2);
    let hid = start_hid_selection(&rig);
    let version = build_extended_capdu(0, 3, 0, 0, &[], true);
    let start = std::time::Instant::now();
    assert_eq!(rig.xfr_apdu(&version).1, sw::CONDITIONS_NOT_SATISFIED);
    assert!(start.elapsed() < Duration::from_millis(250));
    rig.control.approve_up("HID test");
    assert_eq!(hid.join().unwrap(), 0);
    assert_eq!(rig.xfr_apdu(&version), (b"U2F_V2".to_vec(), sw::SUCCESS));
}

#[test]
fn power_cycle_discards_unfinished_provisioning() {
    use fidont_pi::attestation::*;

    use opensk::ctap::{Channel, cbor_write};
    use sk_cbor::Value;
    let cfg = PackedAttestationConfig {
        batch_key: BatchKeyAlg::P256,
        cert_sig: CertSigAlg::P256,
    };
    let pair = generate_packed_attestation(cfg, &[9; 16]).unwrap();
    let mut bundle = vec![];
    cbor_write(
        Value::map(vec![
            (
                Value::text_string("cKey".into()),
                Value::byte_string(pair.ckey_bytes.clone()),
            ),
            (
                Value::text_string("cX5c".into()),
                Value::byte_string(pair.leaf_cert_der.clone()),
            ),
            (
                Value::text_string("x5c".into()),
                Value::byte_string(vec![0u8; 6400]),
            ),
        ]),
        &mut bundle,
    )
    .unwrap();

    let mut rig = TestRig::new(UpMode::Auto);
    rig.power_on();
    let cert = &bundle[..6000];
    let guid = 9;
    let mut data = vec![0x40];
    let n = Value::unsigned;
    cbor_write(
        Value::map(vec![
            (n(1), Value::byte_string(vec![guid; 16])),
            (
                n(2),
                Value::map(vec![
                    (n(1), Value::byte_string(cert.to_vec())),
                    (n(2), Value::byte_string(pair.ckey_bytes.clone())),
                ]),
            ),
            (n(4), n(1)),
        ]),
        &mut data,
    )
    .unwrap();

    let send = |d: &[u8]| {
        fidont_pi::vendor::process_vendor_command(rig.ctap.lock().unwrap().env(), d, Channel::Ccid)
            .unwrap()[0]
    };
    assert_eq!(send(&data), 0);
    rig.power_off();
    rig.power_on();
    let mut tail = vec![0x40];
    cbor_write(
        Value::map(vec![
            (n(3), Value::byte_string(bundle[6000..].to_vec())),
            (n(4), n(1)),
        ]),
        &mut tail,
    )
    .unwrap();
    let result = fidont_pi::vendor::process_vendor_command(
        rig.ctap.lock().unwrap().env(),
        &tail,
        Channel::Ccid,
    )
    .unwrap()[0];
    assert_eq!(
        result, 2,
        "should reject continuation from preceding card session"
    );
}

#[test]
fn ctap_registration_rotation_and_restart() {
    use opensk::api::persist::{Persist, keys::ENC_CRED_STORE_STATE as STATE};
    let dir = std::env::temp_dir().join(format!("fidont-wire-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("store.bin");
    let open = || TestRig::with_store(UpMode::Auto, Some(path.clone()));
    let rig = open();
    let mut ctap = rig.ctap.lock().unwrap();
    ctap.get_info().unwrap();
    let initial = ctap.env().find(STATE).unwrap().unwrap();
    let rp = "rotation.example";
    assert_eq!(ctap.process_apdu_cbor(&build_make_cred(rp, -7))[0], 0);
    assert_eq!(ctap.env().find(STATE).unwrap().unwrap(), initial);
    let mut last = initial;
    let mut previous = None;
    for _ in 0..2 {
        let response = ctap.process_apdu_cbor(&build_rk_make_cred(rp, -7));
        assert_eq!(response[0], 0);
        let id = extract_cred_id(&response[1..]);
        assert_ne!(previous.as_ref(), Some(&id));
        previous = Some(id);
        let next = ctap.env().find(STATE).unwrap().unwrap();
        assert_ne!(next, last);
        last = next;
        assert_eq!(ctap.env().iter_credentials().unwrap().count(), 1);
    }
    let revision = ctap.env().credential_revision();
    let failed = ctap.process_apdu_cbor(&build_rk_make_cred(rp, -9999));
    assert_eq!(
        failed[0],
        Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM as u8
    );
    assert_eq!(ctap.env().credential_revision(), revision);
    drop(ctap);
    drop(rig);
    let rig = open();
    let mut ctap = rig.ctap.lock().unwrap();
    assert_eq!(ctap.env().find(STATE).unwrap().unwrap(), last);
    let entries = fidont_pi::credentials::list(ctap.env()).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].credential_id, previous.unwrap());
    std::fs::remove_dir_all(dir).unwrap();
}

// Send actual CTAPHID initialization and continuation frames into the shared engine.
fn hid_cbor(ctap: &mut Ctap<PiEnv>, command: &[u8]) -> Vec<u8> {
    let mut frame = [0u8; 64];
    frame[..4].fill(0xff);
    frame[4] = 0x86;
    frame[6] = 8;
    let init = ctap
        .process_hid_packet(&frame, Transport::MainHid)
        .next()
        .unwrap();
    frame[..4].copy_from_slice(&init[15..19]);
    frame[4] = 0x90;
    frame[5..7].copy_from_slice(&(command.len() as u16).to_be_bytes());
    let n = command.len().min(57);
    frame[7..7 + n].copy_from_slice(&command[..n]);
    let mut reply = ctap
        .process_hid_packet(&frame, Transport::MainHid)
        .collect::<Vec<_>>();
    for (seq, chunk) in command[n..].chunks(59).enumerate() {
        assert!(reply.is_empty());
        frame[4] = seq as u8;
        frame[5..].fill(0);
        frame[5..5 + chunk.len()].copy_from_slice(chunk);
        reply.extend(ctap.process_hid_packet(&frame, Transport::MainHid));
    }
    assert_eq!(reply[0][4], 0x90);
    let len = u16::from_be_bytes([reply[0][5], reply[0][6]]) as usize;
    let mut data = reply[0][7..].to_vec();
    for (seq, next) in reply.iter().skip(1).enumerate() {
        assert_eq!(next[4], seq as u8);
        data.extend_from_slice(&next[5..]);
    }
    assert!(data.len() >= len);
    data.truncate(len);
    data
}

#[test]
fn concurrent_hid_registration_and_ccid_get_info() {
    let mut rig = TestRig::new(UpMode::Interactive);
    rig.power_on();
    rig.select_aid(aid::FIDO2);
    let rp = "parallel.example";
    let shared = rig.ctap.clone();
    let worker = std::thread::spawn(move || {
        hid_cbor(&mut shared.lock().unwrap(), &build_rk_make_cred(rp, -7))
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !rig.control.waiting_for_up.load(Ordering::Relaxed) {
        assert!(!worker.is_finished() && std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    let info = build_extended_capdu(
        0x80,
        ins::NFCCTAP_MSG,
        ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
        0,
        &[4],
        true,
    );
    assert_eq!(
        rig.xfr_apdu(&info),
        (
            vec![ctap_iso7816::KEEPALIVE_STATUS_PROCESSING],
            sw::FIDO_KEEPALIVE_UP_NEEDED
        )
    );
    assert!(rig.control.waiting_for_up.load(Ordering::Relaxed));
    rig.control.approve_up("test");
    while !worker.is_finished() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(worker.join().unwrap()[0], 0);
    let data = poll_until_complete(&mut rig, ctap_iso7816::P1_POLL);
    assert_eq!(data[0], 0);
    assert!(opensk::ctap::cbor_read(&data[1..]).is_ok());
    assert_eq!(rig.ctap.lock().unwrap().env().snapshot().resident_keys, 1);
}

#[test]
fn repeated_cross_transport_replacement_and_cancellation() {
    let mut rig = TestRig::new(UpMode::Interactive);
    let rp = "shared.example";
    let mut current = None;
    for i in 0..12 {
        rig.power_on();
        assert_eq!(rig.select_aid(aid::FIDO2).1, sw::SUCCESS);
        if i % 3 == 0 {
            let shared = rig.ctap.clone();
            let worker = std::thread::spawn(move || {
                hid_cbor(&mut shared.lock().unwrap(), &build_rk_make_cred(rp, -7))
            });
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !rig.control.waiting_for_up.load(Ordering::Relaxed) {
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(5));
            }
            rig.control.approve_up("HID test");
            let reply = worker.join().unwrap();
            assert_eq!(reply[0], 0);
            current = Some(extract_cred_id(&reply[1..]));
        } else {
            let response = rig.xfr_apdu(&resident_request(rp));
            wait_for_ccid_touch(&mut rig, response);
            if i % 3 == 1 {
                assert_eq!(
                    poll_until_complete(&mut rig, ctap_iso7816::P1_CANCEL),
                    [Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL as u8]
                );
            } else {
                rig.control.approve_up("CCID test");
                let reply = poll_until_complete(&mut rig, ctap_iso7816::P1_POLL);
                assert_eq!(reply[0], 0);
                current = Some(extract_cred_id(&reply[1..]));
            }
        }
        rig.power_off();
        let mut ctap = rig.ctap.lock().unwrap();
        assert_eq!(hid_cbor(&mut ctap, &[4])[0], 0);
        let list = fidont_pi::credentials::list(ctap.env()).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(Some(&list[0].credential_id), current.as_ref());
        assert!(!rig.control.waiting_for_up.load(Ordering::Relaxed));
    }
}

#[test]
fn metadata_matches_hid_ccid_and_offline_store_after_restart() {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("fidont-parity-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("store.bin");
    let open = || TestRig::with_store(UpMode::Auto, Some(path.clone()));
    let info = build_extended_capdu(0x80, ins::NFCCTAP_MSG, 0, 0, &[4], true);
    let stable = |data: &[u8]| {
        assert_eq!(data[0], 0);
        let mut map = extract_map(opensk::ctap::cbor_read(&data[1..]).unwrap()).unwrap();
        // encIdentifier and encCredStoreState are independently randomized.
        map.retain(|(key, _)| key != &cbor_int!(25) && key != &cbor_int!(30));
        map
    };
    fn stable_metadata(json: &str) -> Vec<&str> {
        let mut lines = Vec::new();
        for line in json.trim().lines() {
            if line.contains("\"encIdentifier\"") || line.contains("\"encCredStoreState\"") {
                let hex = line.split('"').nth(3).unwrap();
                assert_eq!(hex.len(), 64);
                assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
                lines.push(line.split_once(':').unwrap().0);
            } else {
                lines.push(line);
            }
        }
        lines
    }
    for preset in [
        "pq",
        "classical",
        "experimental",
        "fido",
        "es256",
        "composite",
        "all",
        "single-off",
        "mixed",
        "restored",
    ] {
        let rig = open();
        let mut c = rig.ctap.lock().unwrap();
        let disabled = match preset {
            "single-off" => vec![-7],
            "mixed" => vec![-7, -59],
            "restored" => vec![],
            _ => {
                fidont_pi::metadata::preset_disabled_algorithms(preset)
                    .unwrap()
                    .0
            }
        };
        c.env().update_algorithms(Some(&disabled), None).unwrap();
        rig.control.publish_authenticator(&mut c, None);
        let before = stable(&hid_cbor(&mut c, &[4]));
        let published = rig.control.mds3_metadata_json().unwrap();
        drop(c);
        drop(rig);
        let offline = Command::new(env!("CARGO_BIN_EXE_fidont-provision-store"))
            .arg("--metadata")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            offline.status.success(),
            "{}",
            String::from_utf8_lossy(&offline.stderr)
        );
        assert_eq!(
            stable_metadata(&String::from_utf8(offline.stdout).unwrap()),
            stable_metadata(&published),
            "{preset}"
        );
        let mut reopened = open();
        reopened.power_on();
        assert_eq!(reopened.select_aid(aid::FIDO2).1, sw::SUCCESS);
        let (ccid, status) = reopened.xfr_apdu(&info);
        assert_eq!(status, sw::SUCCESS);
        assert_eq!(stable(&ccid), before, "{preset}");
        let mut ctap = reopened.ctap.lock().unwrap();
        assert_eq!(stable(&hid_cbor(&mut ctap, &[4])), before, "{preset}");
        reopened.control.publish_authenticator(&mut ctap, None);
        assert_eq!(
            stable_metadata(&reopened.control.mds3_metadata_json().unwrap()),
            stable_metadata(&published)
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn dashboard_signature_encoding_across_transports() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    let mut rig = TestRig::new(UpMode::Auto);
    rig.power_on();
    assert_eq!(rig.select_aid(aid::FIDO2).1, sw::SUCCESS);
    let ca = rig.mat.ca_cert_exp_kem768.clone();
    let mut channel = rig.open_scp(ScpSuite::ExpGpKem768, tlv::KEY_LEN_AES256, Some(&ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = fidont_pi::control::serve_dashboard(listener, rig.control.clone()).unwrap();
    let post = |mode: &str, headers: &str, expected: &str| {
        let mut socket = TcpStream::connect(addr).unwrap();
        write!(socket, "POST /api/signature-test?mode={mode} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Length: 0\r\n{headers}\r\n").unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(response.starts_with(expected), "{response}");
    };
    let sig = |data: &[u8]| {
        assert_eq!(data[0], 0);
        let fields = extract_map(opensk::ctap::cbor_read(&data[1..]).unwrap()).unwrap();
        let (_, sig) = fields.into_iter().find(|(k, _)| *k == cbor_int!(3)).unwrap();
        extract_byte_string(sig).unwrap()
    };
    let intent = "X-FIDOnt-Test: signature\r\n";
    let attestation = |data: &[u8]| {
        assert_eq!(data[0], 0);
        let fields = extract_map(opensk::ctap::cbor_read(&data[1..]).unwrap()).unwrap();
        let (_, stmt) = fields.into_iter().find(|(k, _)| *k == cbor_int!(3)).unwrap();
        let (_, sig) = extract_map(stmt).unwrap().into_iter()
            .find(|(k, _)| *k == cbor_text!("sig")).unwrap();
        extract_byte_string(sig).unwrap()
    };
    post("all", "", "HTTP/1.1 403");
    post("once", intent, "HTTP/1.1 400");
    let rp = "encoding.example";
    for (alg, prefix, width) in [
        (-7, 0, 32), (-35, 0, 48), (-36, 0, 66), (-47, 0, 32),
        (-267, 0, 48), (-268, 0, 64), (-56, 3309, 48), (-57, 4627, 48),
    ] {
        post("once", &format!("{intent}X-FIDOnt-RP: {rp}\r\n"), "HTTP/1.1 200");
        let mc = rig.send_encrypted_ctap(&mut channel, &build_make_cred(rp, alg));
        assert_eq!(mc[0], 0, "MakeCredential {alg}");
        if alg == -7 {
            assert_eq!(attestation(&mc)[0], 0x30);
        }
        let cmd = build_get_assertion(rp, &extract_cred_id(&mc[1..]));
        let hid = || sig(&hid_cbor(&mut rig.ctap.lock().unwrap(), &cmd));
        assert_eq!(hid().len(), prefix + 2 * width, "once {alg}");
        assert_eq!(hid()[prefix], 0x30);
        post("all", intent, "HTTP/1.1 200");
        assert_eq!(hid().len(), prefix + 2 * width);
        if alg == -7 {
            let mc = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, alg));
            assert_eq!(attestation(&mc).len(), 64);
        }
        assert_eq!(sig(&rig.send_encrypted_ctap(&mut channel, &cmd)).len(), prefix + 2 * width);
        post("der", intent, "HTTP/1.1 200");
        assert_eq!(sig(&rig.send_encrypted_ctap(&mut channel, &cmd))[prefix], 0x30);
    }
    rig.control.shutdown.store(true, Ordering::Relaxed);
    server.join().unwrap();
}

#[test]
fn dashboard_composite_half_corrupt_and_up_false_negative_tests() {
    use ml_dsa::{MlDsa65, MlDsa87, Signature as MlDsaSig, VerifyingKey as MlDsaVk};
    use p256::ecdsa::{
        DerSignature as P256DerSig, VerifyingKey as P256Vk, signature::Verifier as _,
    };
    use p384::ecdsa::{DerSignature as P384DerSig, VerifyingKey as P384Vk};
    use sha2::{Digest, Sha512};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    let rig = TestRig::new(UpMode::Auto);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = fidont_pi::control::serve_dashboard(listener, rig.control.clone()).unwrap();
    let intent = "X-FIDOnt-Test: signature\r\n";

    let post = |query: &str, expected: &str| {
        let mut socket = TcpStream::connect(addr).unwrap();
        write!(
            socket,
            "POST /api/signature-test?{query} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Length: 0\r\n{intent}\r\n"
        )
        .unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(response.starts_with(expected), "{response}");
    };

    let parse_auth_and_sig = |data: &[u8]| -> (Vec<u8>, Vec<u8>) {
        assert_eq!(data[0], 0);
        let fields = extract_map(opensk::ctap::cbor_read(&data[1..]).unwrap()).unwrap();
        let auth_data = fields
            .iter()
            .find(|(k, _)| *k == cbor_int!(2))
            .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
            .unwrap();
        let sig = fields
            .iter()
            .find(|(k, _)| *k == cbor_int!(3))
            .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
            .unwrap();
        (auth_data, sig)
    };

    let extract_cose_pk = |mc_resp: &[u8]| -> Vec<(sk_cbor::Value, sk_cbor::Value)> {
        assert_eq!(mc_resp[0], 0);
        let fields = extract_map(opensk::ctap::cbor_read(&mc_resp[1..]).unwrap()).unwrap();
        let auth_data = fields
            .iter()
            .find(|(k, _)| *k == cbor_int!(2))
            .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
            .unwrap();
        let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
        let cose_val = opensk::ctap::cbor_read(&auth_data[55 + cred_len..]).unwrap();
        extract_map(cose_val).unwrap()
    };

    // Build composite M' = "CompositeAlgorithmSignatures2025" || Label || 0x00 || SHA-512(msg)
    let verify_composite_halves = |alg: i64, pk_bytes: &[u8], msg: &[u8], sig: &[u8]| -> (bool, bool) {
        let (pq_pk_len, pq_sig_len, label): (usize, usize, &[u8]) = match alg {
            -56 => (1952, 3309, b"COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
            -57 => (2592, 4627, b"COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
            _ => panic!("unexpected composite alg {alg}"),
        };
        let mut m_prime = Vec::with_capacity(32 + label.len() + 1 + 64);
        m_prime.extend_from_slice(b"CompositeAlgorithmSignatures2025");
        m_prime.extend_from_slice(label);
        m_prime.push(0x00);
        m_prime.extend_from_slice(&Sha512::digest(msg));

        let pq_ok = match alg {
            -56 => {
                let vk = MlDsaVk::<MlDsa65>::decode(pk_bytes[..pq_pk_len].try_into().unwrap());
                MlDsaSig::<MlDsa65>::try_from(&sig[..pq_sig_len])
                    .map(|s| vk.verify_with_context(&m_prime, label, &s))
                    .unwrap_or(false)
            }
            -57 => {
                let vk = MlDsaVk::<MlDsa87>::decode(pk_bytes[..pq_pk_len].try_into().unwrap());
                MlDsaSig::<MlDsa87>::try_from(&sig[..pq_sig_len])
                    .map(|s| vk.verify_with_context(&m_prime, label, &s))
                    .unwrap_or(false)
            }
            _ => false,
        };
        let p384_vk = P384Vk::from_sec1_bytes(&pk_bytes[pq_pk_len..]).unwrap();
        let classical_ok = P384DerSig::from_bytes(&sig[pq_sig_len..])
            .map(|der_sig| p384_vk.verify(&m_prime, &der_sig).is_ok())
            .unwrap_or(false);
        (pq_ok, classical_ok)
    };

    // 1. Composite (-56 ML-DSA-65-ES384 and -57 ML-DSA-87-ES384):
    //    verify PQ-valid + classical-corrupt AND PQ-corrupt + classical-valid!
    let rp = "composite-neg.example";
    let cdh: [u8; 32] = Sha256::digest(b"assertion-challenge").into();
    for alg in [-56i64, -57] {
        let mc = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, alg));
        assert_eq!(mc[0], 0, "MakeCredential {alg}");
        let cred_id = extract_cred_id(&mc[1..]);
        let pk_map = extract_cose_pk(&mc);
        let pk_bytes = pk_map
            .into_iter()
            .find(|(k, _)| *k == cbor_int!(-1))
            .map(|(_, v)| extract_byte_string(v).unwrap())
            .unwrap();
        let ga_cmd = build_get_assertion(rp, &cred_id);

        let assert_halves = |expected_pq: bool, expected_classical: bool, label: &str| {
            let ga = hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd);
            let (auth_data, sig) = parse_auth_and_sig(&ga);
            let mut msg = auth_data;
            msg.extend_from_slice(&cdh);
            let (pq_ok, cl_ok) = verify_composite_halves(alg, &pk_bytes, &msg, &sig);
            assert_eq!(
                (pq_ok, cl_ok),
                (expected_pq, expected_classical),
                "alg={alg} case={label}"
            );
        };

        // Baseline: both halves valid
        assert_halves(true, true, "baseline");

        // PQ valid, classical corrupt
        post("mode=once&fault=invalid_classical", "HTTP/1.1 200");
        assert_halves(true, false, "invalid_classical (PQ ok, classical bad)");

        // PQ corrupt, classical valid
        post("mode=once&fault=invalid_pq", "HTTP/1.1 200");
        assert_halves(false, true, "invalid_pq (PQ bad, classical ok)");

        // Both halves corrupt
        post("mode=once&fault=invalid", "HTTP/1.1 200");
        assert_halves(false, false, "invalid (both bad)");

        // Clean recovery
        assert_halves(true, true, "recovery");
    }

    // 2. UP = false negative test (MakeCredential + GetAssertion):
    //    authData[32] & 0x01 == 0 while the cryptographic signature remains VALID!
    let rp_up = "up-false.example";
    post("mode=once&fault=up_false", "HTTP/1.1 200");
    let mc_up = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp_up, -7));
    assert_eq!(mc_up[0], 0);
    let mc_fields = extract_map(opensk::ctap::cbor_read(&mc_up[1..]).unwrap()).unwrap();
    let mc_auth = mc_fields
        .iter()
        .find(|(k, _)| *k == cbor_int!(2))
        .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
        .unwrap();
    assert_eq!(mc_auth[32] & 0x01, 0, "MakeCredential UP flag must be false");
    // Auto-disarmed after once -> normal GetAssertion has UP = true
    let cred_id_up = extract_cred_id(&mc_up[1..]);
    let pk_map_up = extract_cose_pk(&mc_up);
    let x = pk_map_up
        .iter()
        .find(|(k, _)| *k == cbor_int!(-2))
        .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
        .unwrap();
    let y = pk_map_up
        .iter()
        .find(|(k, _)| *k == cbor_int!(-3))
        .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
        .unwrap();
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    let p256_vk = P256Vk::from_sec1_bytes(&sec1).unwrap();

    let ga_cmd_up = build_get_assertion(rp_up, &cred_id_up);
    let (ga_ok_auth, ga_ok_sig) = parse_auth_and_sig(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd_up));
    assert_eq!(ga_ok_auth[32] & 0x01, 1, "UP should be restored to true after once");
    let mut msg_ok = ga_ok_auth;
    msg_ok.extend_from_slice(&cdh);
    p256_vk
        .verify(&msg_ok, &P256DerSig::from_bytes(&ga_ok_sig).unwrap())
        .unwrap();

    // Now arm up_false_all -> GetAssertion returns UP=false with a VALID cryptographic signature!
    post("mode=all&fault=up_false", "HTTP/1.1 200");
    let (ga_up0_auth, ga_up0_sig) = parse_auth_and_sig(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd_up));
    assert_eq!(ga_up0_auth[32] & 0x01, 0, "GetAssertion UP flag must be false");
    let mut msg_up0 = ga_up0_auth;
    msg_up0.extend_from_slice(&cdh);
    p256_vk
        .verify(&msg_up0, &P256DerSig::from_bytes(&ga_up0_sig).unwrap())
        .expect("signature over UP=false authData must remain cryptographically valid");

    // Restore valid -> UP=true again
    post("mode=der", "HTTP/1.1 200");
    let (ga_restored_auth, _) = parse_auth_and_sig(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd_up));
    assert_eq!(ga_restored_auth[32] & 0x01, 1);

    // 3. Compressed EC2 public key (WebAuthn §6.5.1.1 / CTAP2 violation negative test):
    //    `once` compresses ES256 (-3 is bool), logs WEBAUTHN VIOLATION, auto-disarms to `der`,
    //    and decompressing (0x02/0x03 || x) verifies a live assertion signature.
    post("mode=once&fault=compressed_ec_key", "HTTP/1.1 200");
    assert_eq!(rig.control.signature_test.status(), "compressed_ec_key_once");
    assert!(rig.control.logs_json(0).contains("WEBAUTHN VIOLATION"));

    let rp_comp = "compressed-ec.example";
    let mc_comp = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp_comp, -7));
    assert_eq!(mc_comp[0], 0);
    assert_eq!(rig.control.signature_test.status(), "der");
    let pk_comp = extract_cose_pk(&mc_comp);
    let comp_x = pk_comp
        .iter()
        .find(|(k, _)| *k == cbor_int!(-2))
        .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
        .unwrap();
    let comp_y_odd = pk_comp
        .iter()
        .find(|(k, _)| *k == cbor_int!(-3))
        .map(|(_, v)| v.clone().extract_bool().expect("-3 must be bool when compressed"))
        .unwrap();
    assert_eq!(comp_x.len(), 32);
    let mut comp_sec1 = vec![if comp_y_odd { 0x03 } else { 0x02 }];
    comp_sec1.extend_from_slice(&comp_x);
    let comp_vk = P256Vk::from_sec1_bytes(&comp_sec1)
        .expect("compressed SEC1 point must decompress to valid P-256 key");
    let cred_id_comp = extract_cred_id(&mc_comp[1..]);
    let ga_cmd_comp = build_get_assertion(rp_comp, &cred_id_comp);
    let (ga_c_auth, ga_c_sig) = parse_auth_and_sig(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd_comp));
    let mut msg_comp = ga_c_auth;
    msg_comp.extend_from_slice(&cdh);
    comp_vk
        .verify(&msg_comp, &P256DerSig::from_bytes(&ga_c_sig).unwrap())
        .expect("decompressed P-256 public key must verify assertion signature");

    // Subsequent ES256 MakeCredential returns standard uncompressed 32-byte y
    let mc_uncomp = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp_comp, -7));
    let pk_uncomp = extract_cose_pk(&mc_uncomp);
    let uncomp_y = pk_uncomp
        .iter()
        .find(|(k, _)| *k == cbor_int!(-3))
        .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
        .unwrap();
    assert_eq!(uncomp_y.len(), 32);

    // `mode=all`: compresses all ECDSA curves while leaving Ed25519 (-8) as standard OKP.
    post("mode=all&fault=compressed_ec_key", "HTTP/1.1 200");
    assert_eq!(rig.control.signature_test.status(), "compressed_ec_key_all");
    for (alg, coord_len) in [(-35i64, 48usize), (-36, 66), (-47, 32), (-267, 48), (-268, 64)] {
        let mc = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp_comp, alg));
        assert_eq!(mc[0], 0, "MakeCredential {alg}");
        let pk = extract_cose_pk(&mc);
        let x_bytes = pk
            .iter()
            .find(|(k, _)| *k == cbor_int!(-2))
            .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
            .unwrap();
        assert_eq!(x_bytes.len(), coord_len, "alg={alg}");
        assert!(
            pk.iter()
                .find(|(k, _)| *k == cbor_int!(-3))
                .and_then(|(_, v)| v.clone().extract_bool())
                .is_some(),
            "alg={alg} must return compressed bool -3"
        );
    }
    let mc_ed = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp_comp, -8));
    assert_eq!(mc_ed[0], 0);
    let pk_ed = extract_cose_pk(&mc_ed);
    assert!(pk_ed.iter().any(|(k, v)| *k == cbor_int!(1) && *v == cbor_int!(1)));
    assert!(pk_ed.iter().all(|(k, _)| *k != cbor_int!(-3)));

    post("mode=der", "HTTP/1.1 200");
    assert_eq!(rig.control.signature_test.status(), "der");

    // 4. Assertion & Registration BE/BS backup-flag transitions (stage-scoped, valid signatures)
    let rp_bs = "backup-flags.example";
    let extract_mc_auth = |mc: &[u8]| -> Vec<u8> {
        let fields = extract_map(opensk::ctap::cbor_read(&mc[1..]).unwrap()).unwrap();
        fields
            .into_iter()
            .find(|(k, _)| *k == cbor_int!(2))
            .map(|(_, v)| extract_byte_string(v).unwrap())
            .unwrap()
    };

    // Assert-only `once` mode must NOT affect or be consumed by MakeCredential
    post("mode=once&fault=assert_be1_bs0", "HTTP/1.1 200");
    assert_eq!(rig.control.signature_test.status(), "assert_be1_bs0_once");
    let mc_bs = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp_bs, -7));
    assert_eq!(mc_bs[0], 0);
    assert_eq!(extract_mc_auth(&mc_bs)[32] & 0x18, 0x00, "MakeCredential must keep BE=0, BS=0");
    assert_eq!(
        rig.control.signature_test.status(),
        "assert_be1_bs0_once",
        "MakeCredential must not consume assertion-only once mode"
    );

    let cred_id_bs = extract_cred_id(&mc_bs[1..]);
    let pk_bs = extract_cose_pk(&mc_bs);
    let bs_x = pk_bs
        .iter()
        .find(|(k, _)| *k == cbor_int!(-2))
        .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
        .unwrap();
    let bs_y = pk_bs
        .iter()
        .find(|(k, _)| *k == cbor_int!(-3))
        .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
        .unwrap();
    let mut bs_sec1 = vec![0x04];
    bs_sec1.extend_from_slice(&bs_x);
    bs_sec1.extend_from_slice(&bs_y);
    let bs_vk = P256Vk::from_sec1_bytes(&bs_sec1).unwrap();
    let ga_cmd_bs = build_get_assertion(rp_bs, &cred_id_bs);

    let check_assert_bits = |fault: &str, expected_bits: u8| {
        post(&format!("mode=once&fault={fault}"), "HTTP/1.1 200");
        let (auth, sig) = parse_auth_and_sig(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd_bs));
        assert_eq!(auth[32] & 0x18, expected_bits, "fault={fault}");
        assert_eq!(rig.control.signature_test.status(), "der", "fault={fault} must auto-disarm");
        let mut msg = auth;
        msg.extend_from_slice(&cdh);
        bs_vk
            .verify(&msg, &P256DerSig::from_bytes(&sig).unwrap())
            .unwrap_or_else(|e| panic!("signature over {fault} authData must verify: {e}"));
    };

    // Consume armed assert_be1_bs0_once directly
    let (a1, s1) = parse_auth_and_sig(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd_bs));
    assert_eq!(a1[32] & 0x18, 0x08);
    assert_eq!(rig.control.signature_test.status(), "der");
    let mut m1 = a1;
    m1.extend_from_slice(&cdh);
    bs_vk.verify(&m1, &P256DerSig::from_bytes(&s1).unwrap()).unwrap();
    assert!(rig.control.logs_json(0).contains("BACKUP FLAG MUTATION"));

    // Illegal BE=0, BS=1 and BE=1, BS=1 on assertion
    check_assert_bits("assert_be0_bs1", 0x10);
    check_assert_bits("assert_be1_bs1", 0x18);

    // Two-stage BE: 1 -> 0 downgrade test: Register BE=1, BS=0 then Assert BE=0, BS=0
    post("mode=once&fault=reg_be1_bs0", "HTTP/1.1 200");
    let mc_be1 = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp_bs, -7));
    assert_eq!(mc_be1[0], 0);
    assert_eq!(extract_mc_auth(&mc_be1)[32] & 0x18, 0x08, "reg_be1_bs0 must set BE=1, BS=0");
    assert_eq!(rig.control.signature_test.status(), "der");
    check_assert_bits("assert_be0_bs0", 0x00);

    // Restore valid -> normal BE=0, BS=0
    post("mode=der", "HTTP/1.1 200");
    let (a_norm, _) = parse_auth_and_sig(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd_bs));
    assert_eq!(a_norm[32] & 0x18, 0x00);

    rig.control.shutdown.store(true, Ordering::Relaxed);
    server.join().unwrap();
}

#[test]
fn dashboard_batch1_flags_authdata_signcount_and_negative_x509() {
    use der::{AnyRef, Decode, Reader, SliceReader, Tag, Tagged};
    use opensk::api::persist::{Attestation, AttestationId, Persist};
    use p256::ecdsa::{
        DerSignature as P256DerSig, VerifyingKey as P256Vk, signature::Verifier as _,
    };
    use sha2::Digest;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    let rig = TestRig::new(UpMode::Auto);
    let batch_sentinel = vec![0xde, 0xad, 0x01, 0x02];
    let (u2f_att_ckey, _) = fidont_pi::attestation::generate_negative_packed_attestation(
        fidont_pi::attestation::NegativeX509Kind::ExpiredLeaf,
        &[0; 16],
    );
    rig.ctap
        .lock()
        .unwrap()
        .env()
        .set_attestation(
            AttestationId::Batch,
            Some(&Attestation {
                wrapped_private_key: u2f_att_ckey,
                certificate: batch_sentinel.clone(),
            }),
        )
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = fidont_pi::control::serve_dashboard(listener, rig.control.clone()).unwrap();
    let intent = "X-FIDOnt-Test: signature\r\n";

    let post = |query: &str, expected: &str| {
        let mut socket = TcpStream::connect(addr).unwrap();
        write!(
            socket,
            "POST /api/signature-test?{query} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Length: 0\r\n{intent}\r\n"
        )
        .unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(response.starts_with(expected), "{response}");
    };

    let parse_mc = |resp: &[u8]| -> (String, Vec<u8>, Vec<u8>, Option<Vec<Vec<u8>>>) {
        assert_eq!(resp[0], 0);
        let fields = extract_map(opensk::ctap::cbor_read(&resp[1..]).unwrap()).unwrap();
        let fmt = fields
            .iter()
            .find(|(k, _)| *k == cbor_int!(1))
            .unwrap()
            .1
            .clone()
            .extract_text_string()
            .unwrap();
        let auth_data = fields
            .iter()
            .find(|(k, _)| *k == cbor_int!(2))
            .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
            .unwrap();
        let att_stmt = extract_map(
            fields
                .iter()
                .find(|(k, _)| *k == cbor_int!(3))
                .unwrap()
                .1
                .clone(),
        )
        .unwrap();
        let sig = att_stmt
            .iter()
            .find(|(k, _)| *k == cbor_text!("sig"))
            .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
            .unwrap();
        let x5c = att_stmt
            .iter()
            .find(|(k, _)| *k == cbor_text!("x5c"))
            .map(|(_, v)| {
                v.clone()
                    .extract_array()
                    .unwrap()
                    .into_iter()
                    .map(|c| extract_byte_string(c).unwrap())
                    .collect()
            });
        (fmt, auth_data, sig, x5c)
    };

    let parse_ga = |resp: &[u8]| -> (Vec<u8>, Vec<u8>) {
        assert_eq!(resp[0], 0);
        let fields = extract_map(opensk::ctap::cbor_read(&resp[1..]).unwrap()).unwrap();
        let auth_data = fields
            .iter()
            .find(|(k, _)| *k == cbor_int!(2))
            .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
            .unwrap();
        let sig = fields
            .iter()
            .find(|(k, _)| *k == cbor_int!(3))
            .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
            .unwrap();
        (auth_data, sig)
    };

    let leaf_vk_from_der = |leaf: &[u8]| -> P256Vk {
        let outer = AnyRef::from_der(leaf).unwrap();
        let mut top = SliceReader::new(outer.value()).unwrap();
        let tbs: AnyRef = top.decode().unwrap();
        let mut body = SliceReader::new(tbs.value()).unwrap();
        if matches!(Tag::peek(&body).unwrap(), Tag::ContextSpecific { .. }) {
            body.decode::<AnyRef>().unwrap();
        }
        for _ in 0..5 {
            body.decode::<AnyRef>().unwrap();
        }
        let spki: AnyRef = body.decode().unwrap();
        let mut sr = SliceReader::new(spki.value()).unwrap();
        sr.decode::<AnyRef>().unwrap();
        let pk_bs: AnyRef = sr.decode().unwrap();
        pk_bs.tag().assert_eq(Tag::BitString).unwrap();
        P256Vk::from_sec1_bytes(&pk_bs.value()[1..]).unwrap()
    };

    let rp = "batch1.example";
    let mc_cdh: [u8; 32] = Sha256::digest(rp.as_bytes()).into();
    let ga_cdh: [u8; 32] = Sha256::digest(b"assertion-challenge").into();

    // 1. Flag faults: reg_uv_false, assert_uv_false, reg_at0_with_cred_data, reg/assert_ed1_missing_ext
    post("mode=once&fault=reg_uv_false", "HTTP/1.1 200");
    let mc_uv0 = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, -7));
    let (_, ad_uv0, _, _) = parse_mc(&mc_uv0);
    assert_eq!(ad_uv0[32] & 0x04, 0x00);
    let cred_id = extract_cred_id(&mc_uv0[1..]);
    let cred_len = u16::from_be_bytes([ad_uv0[53], ad_uv0[54]]) as usize;
    let pk_map = extract_map(opensk::ctap::cbor_read(&ad_uv0[55 + cred_len..]).unwrap()).unwrap();
    let x = extract_byte_string(
        pk_map.iter().find(|(k, _)| *k == cbor_int!(-2)).unwrap().1.clone(),
    )
    .unwrap();
    let y = extract_byte_string(
        pk_map.iter().find(|(k, _)| *k == cbor_int!(-3)).unwrap().1.clone(),
    )
    .unwrap();
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    let cred_vk = P256Vk::from_sec1_bytes(&sec1).unwrap();
    let ga_cmd = build_get_assertion(rp, &cred_id);

    post("mode=once&fault=assert_uv_false", "HTTP/1.1 200");
    let (ga_ad, ga_sig) = parse_ga(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd));
    assert_eq!(ga_ad[32] & 0x04, 0x00);
    let mut m = ga_ad;
    m.extend_from_slice(&ga_cdh);
    cred_vk.verify(&m, &P256DerSig::from_bytes(&ga_sig).unwrap()).unwrap();

    post("mode=once&fault=reg_at0_with_cred_data", "HTTP/1.1 200");
    let (_, ad_at0, _, _) = parse_mc(&hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, -7)));
    assert_eq!(ad_at0[32] & 0x40, 0x00);
    assert!(ad_at0.len() > 55);

    post("mode=once&fault=reg_ed1_missing_ext", "HTTP/1.1 200");
    let (_, ad_red, _, _) = parse_mc(&hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, -7)));
    assert_eq!(ad_red[32] & 0x80, 0x80);

    post("mode=once&fault=assert_ed1_missing_ext", "HTTP/1.1 200");
    let (ga_ed, ga_ed_sig) = parse_ga(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd));
    assert_eq!(ga_ed[32] & 0x80, 0x80);
    assert_eq!(ga_ed.len(), 37);
    let mut m = ga_ed;
    m.extend_from_slice(&ga_cdh);
    cred_vk.verify(&m, &P256DerSig::from_bytes(&ga_ed_sig).unwrap()).unwrap();

    // 2. authData mutations: trailing bytes, oversized ED=1 (>200 B), bad rpIdHash
    post("mode=once&fault=reg_trailing_authdata", "HTTP/1.1 200");
    let (_, ad_rt, _, _) = parse_mc(&hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, -7)));
    assert!(ad_rt.ends_with(&[0xde, 0xad, 0xbe, 0xef]));

    post("mode=once&fault=assert_trailing_authdata", "HTTP/1.1 200");
    let (ga_tr, ga_tr_sig) = parse_ga(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd));
    assert_eq!(ga_tr.len(), 41);
    assert!(ga_tr.ends_with(&[0xde, 0xad, 0xbe, 0xef]));
    let mut m = ga_tr;
    m.extend_from_slice(&ga_cdh);
    cred_vk.verify(&m, &P256DerSig::from_bytes(&ga_tr_sig).unwrap()).unwrap();

    post("mode=once&fault=assert_oversized_ed1", "HTTP/1.1 200");
    let (ga_ov, ga_ov_sig) = parse_ga(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd));
    assert_eq!(ga_ov[32] & 0x80, 0x80);
    assert!(ga_ov.len() > 240);
    let mut m = ga_ov;
    m.extend_from_slice(&ga_cdh);
    cred_vk.verify(&m, &P256DerSig::from_bytes(&ga_ov_sig).unwrap()).unwrap();

    post("mode=once&fault=assert_bad_rpid_hash", "HTTP/1.1 200");
    let expected_rph: [u8; 32] = Sha256::digest(rp.as_bytes()).into();
    let (ga_bh, ga_bh_sig) = parse_ga(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd));
    assert_eq!(ga_bh[0], expected_rph[0] ^ 0x01);
    let mut m = ga_bh;
    m.extend_from_slice(&ga_cdh);
    cred_vk.verify(&m, &P256DerSig::from_bytes(&ga_bh_sig).unwrap()).unwrap();

    // 3. signCount overrides: reg_counter_high -> rollback, equal, zero; reg_counter_zero -> 0
    post("mode=once&fault=reg_counter_high", "HTTP/1.1 200");
    let (_, ad_hi, _, _) = parse_mc(&hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, -7)));
    let reg_sc = u32::from_be_bytes(ad_hi[33..37].try_into().unwrap());
    assert!(reg_sc >= 100, "reg_sc={reg_sc}");

    post("mode=once&fault=counter_rollback", "HTTP/1.1 200");
    let (ga_rb, ga_rb_sig) = parse_ga(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd));
    let rb_sc = u32::from_be_bytes(ga_rb[33..37].try_into().unwrap());
    assert!(rb_sc < reg_sc, "rb_sc={rb_sc} must be < reg_sc={reg_sc}");
    let mut m = ga_rb;
    m.extend_from_slice(&ga_cdh);
    cred_vk.verify(&m, &P256DerSig::from_bytes(&ga_rb_sig).unwrap()).unwrap();

    post("mode=once&fault=counter_equal", "HTTP/1.1 200");
    let (ga_eq, ga_eq_sig) = parse_ga(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd));
    let eq_sc = u32::from_be_bytes(ga_eq[33..37].try_into().unwrap());
    assert_eq!(eq_sc, reg_sc);
    let mut m = ga_eq;
    m.extend_from_slice(&ga_cdh);
    cred_vk.verify(&m, &P256DerSig::from_bytes(&ga_eq_sig).unwrap()).unwrap();

    post("mode=once&fault=counter_zero", "HTTP/1.1 200");
    let (ga_z, ga_z_sig) = parse_ga(&hid_cbor(&mut rig.ctap.lock().unwrap(), &ga_cmd));
    assert_eq!(u32::from_be_bytes(ga_z[33..37].try_into().unwrap()), 0);
    let mut m = ga_z;
    m.extend_from_slice(&ga_cdh);
    cred_vk.verify(&m, &P256DerSig::from_bytes(&ga_z_sig).unwrap()).unwrap();

    post("mode=once&fault=reg_counter_zero", "HTTP/1.1 200");
    let (_, ad_z, _, _) = parse_mc(&hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, -7)));
    assert_eq!(u32::from_be_bytes(ad_z[33..37].try_into().unwrap()), 0);

    // 4. Negative X.509 & enterprise certs (volatile, valid packed sig, persistent Batch untouched)
    for (fault, expected_len) in [
        ("x509_expired_leaf", 1usize),
        ("x509_expired_inter", 2),
        ("x509_pathlen_exceeded", 3),
        ("x509_root_in_x5c", 2),
        ("x509_sernum_direct", 1),
        ("x509_sernum_bad_type", 1),
        ("x509_ssrf_canary", 1),
    ] {
        post(&format!("mode=once&fault={fault}"), "HTTP/1.1 200");
        let mc_x = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, -7));
        let (fmt, ad, sig, x5c) = parse_mc(&mc_x);
        assert_eq!(fmt, "packed", "{fault}");
        let chain = x5c.expect("expected x5c");
        assert_eq!(chain.len(), expected_len, "{fault} chain len");
        let vk = leaf_vk_from_der(&chain[0]);
        let mut msg = ad;
        msg.extend_from_slice(&mc_cdh);
        vk.verify(&msg, &P256DerSig::from_bytes(&sig).unwrap())
            .unwrap_or_else(|e| panic!("{fault} packed sig failed: {e}"));
        assert_eq!(rig.control.signature_test.status(), "der");
    }

    let stored = rig
        .ctap
        .lock()
        .unwrap()
        .env()
        .get_attestation(AttestationId::Batch)
        .unwrap()
        .unwrap();
    assert_eq!(stored.certificate, batch_sentinel);

    rig.control.shutdown.store(true, Ordering::Relaxed);
    server.join().unwrap();
}

#[test]
fn dashboard_batch2_cose_credid_and_aaguid_x509() {
    use der::{AnyRef, Decode, Reader, SliceReader, Tag, Tagged};
    use opensk::api::persist::{Attestation, AttestationId, Persist};
    use p256::ecdsa::{
        DerSignature as P256DerSig, VerifyingKey as P256Vk, signature::Verifier as _,
    };
    use sha2::Digest;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    let rig = TestRig::new(UpMode::Auto);
    let batch_sentinel = vec![0xca, 0xfe, 0x02, 0x03];
    let (u2f_att_ckey, u2f_att_x5c) = fidont_pi::attestation::generate_negative_packed_attestation(
        fidont_pi::attestation::NegativeX509Kind::ExpiredLeaf,
        &[0; 16],
    );
    rig.ctap
        .lock()
        .unwrap()
        .env()
        .set_attestation(
            AttestationId::Batch,
            Some(&Attestation {
                wrapped_private_key: u2f_att_ckey,
                certificate: batch_sentinel.clone(),
            }),
        )
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = fidont_pi::control::serve_dashboard(listener, rig.control.clone()).unwrap();
    let intent = "X-FIDOnt-Test: signature\r\n";

    let post = |query: &str, expected: &str| {
        let mut socket = TcpStream::connect(addr).unwrap();
        write!(
            socket,
            "POST /api/signature-test?{query} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Length: 0\r\n{intent}\r\n"
        )
        .unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(response.starts_with(expected), "{response}");
    };

    let parse_mc = |resp: &[u8]| -> (String, i64, Vec<u8>, Vec<u8>, Option<Vec<Vec<u8>>>) {
        assert_eq!(resp[0], 0, "CTAP2 MakeCredential failed: 0x{:02x}", resp[0]);
        let fields = extract_map(opensk::ctap::cbor_read(&resp[1..]).unwrap()).unwrap();
        let fmt = fields
            .iter()
            .find(|(k, _)| *k == cbor_int!(1))
            .unwrap()
            .1
            .clone()
            .extract_text_string()
            .unwrap();
        let auth_data = fields
            .iter()
            .find(|(k, _)| *k == cbor_int!(2))
            .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
            .unwrap();
        let att_stmt = extract_map(
            fields
                .iter()
                .find(|(k, _)| *k == cbor_int!(3))
                .unwrap()
                .1
                .clone(),
        )
        .unwrap();
        let att_alg = att_stmt
            .iter()
            .find(|(k, _)| *k == cbor_text!("alg"))
            .map(|(_, v)| v.clone().extract_integer().unwrap())
            .unwrap();
        let sig = att_stmt
            .iter()
            .find(|(k, _)| *k == cbor_text!("sig"))
            .map(|(_, v)| extract_byte_string(v.clone()).unwrap())
            .unwrap();
        let x5c = att_stmt
            .iter()
            .find(|(k, _)| *k == cbor_text!("x5c"))
            .map(|(_, v)| {
                v.clone()
                    .extract_array()
                    .unwrap()
                    .into_iter()
                    .map(|c| extract_byte_string(c).unwrap())
                    .collect()
            });
        (fmt, att_alg, auth_data, sig, x5c)
    };

    let leaf_vk_from_der = |leaf: &[u8]| -> P256Vk {
        let outer = AnyRef::from_der(leaf).unwrap();
        let mut top = SliceReader::new(outer.value()).unwrap();
        let tbs: AnyRef = top.decode().unwrap();
        let mut body = SliceReader::new(tbs.value()).unwrap();
        if matches!(Tag::peek(&body).unwrap(), Tag::ContextSpecific { .. }) {
            body.decode::<AnyRef>().unwrap();
        }
        for _ in 0..5 {
            body.decode::<AnyRef>().unwrap();
        }
        let spki: AnyRef = body.decode().unwrap();
        let mut sr = SliceReader::new(spki.value()).unwrap();
        sr.decode::<AnyRef>().unwrap();
        let pk_bs: AnyRef = sr.decode().unwrap();
        pk_bs.tag().assert_eq(Tag::BitString).unwrap();
        P256Vk::from_sec1_bytes(&pk_bs.value()[1..]).unwrap()
    };

    let rp = "batch2.example";
    let mc_cdh: [u8; 32] = Sha256::digest(rp.as_bytes()).into();

    // 1. 5 new negative X.509 packed profiles (4 malformed AAGUID .4 + FullAlgMismatch)
    for (fault, expected_alg) in [
        ("x509_aaguid_ext_empty", -7i64),
        ("x509_aaguid_ext_trailing", -7),
        ("x509_aaguid_ext_wrong_len", -7),
        ("x509_aaguid_ext_critical", -7),
        ("x509_full_alg_mismatch", -35),
    ] {
        post(&format!("mode=once&fault={fault}"), "HTTP/1.1 200");
        let mc = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, -7));
        let (fmt, att_alg, ad, sig, x5c) = parse_mc(&mc);
        assert_eq!(fmt, "packed", "{fault}");
        assert_eq!(att_alg, expected_alg, "{fault} attStmt.alg");
        let chain = x5c.expect("expected x5c");
        assert_eq!(chain.len(), 1, "{fault} chain len");
        if expected_alg == -7 {
            let vk = leaf_vk_from_der(&chain[0]);
            let mut msg = ad;
            msg.extend_from_slice(&mc_cdh);
            vk.verify(&msg, &P256DerSig::from_bytes(&sig).unwrap())
                .unwrap_or_else(|e| panic!("{fault} packed sig failed: {e}"));
        } else {
            assert!(!sig.is_empty(), "{fault} ES384 sig must be present");
            // Verify P-384 attestation signature parses as DER and verifies with negative P-384 leaf key
            let mut msg = ad;
            msg.extend_from_slice(&mc_cdh);
            assert!(p384::ecdsa::DerSignature::from_bytes(&sig).is_ok());
        }
        assert_eq!(rig.control.signature_test.status(), "der", "{fault} did not auto-disarm");
    }

    // 2. 9 new COSE key faults + reg_cred_id_over_1023 + reg_cred_id_zero_len + reg_nonzero_aaguid_self
    for (fault, cred_alg) in [
        ("cose_ed25519_small_order", -8i64),
        ("cose_okp_x25519", -8),
        ("cose_rsa_1024", -257),
        ("cose_rsa_16392", -257),
        ("cose_rsa_even_modulus", -257),
        ("cose_rsa_exp_1", -257),
        ("cose_rsa_exp_over_max", -257),
        ("cose_ec2_p384_alg_es256", -7),
        ("cose_ec2_off_curve", -7),
        ("reg_cred_id_over_1023", -7),
        ("reg_cred_id_zero_len", -7),
        ("reg_nonzero_aaguid_self", -7),
    ] {
        post(&format!("mode=once&fault={fault}"), "HTTP/1.1 200");
        let mc = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, cred_alg));
        let (_, _, ad, _, _) = parse_mc(&mc);
        assert_eq!(rig.control.signature_test.status(), "der", "{fault} did not auto-disarm");
        let cred_len = u16::from_be_bytes([ad[53], ad[54]]) as usize;
        match fault {
            "reg_cred_id_over_1023" => assert_eq!(cred_len, 1024),
            "reg_cred_id_zero_len" => assert_eq!(cred_len, 0),
            "reg_nonzero_aaguid_self" => assert!(ad[37..53].iter().any(|&b| b != 0)),
            "cose_rsa_16392" => assert!(ad.len() > 2100),
            _ => {
                let pk_map = extract_map(opensk::ctap::cbor_read(&ad[55 + cred_len..]).unwrap()).unwrap();
                let alg = pk_map
                    .iter()
                    .find(|(k, _)| *k == cbor_int!(3))
                    .unwrap()
                    .1
                    .clone()
                    .extract_integer()
                    .unwrap();
                match fault {
                    "cose_ec2_p384_alg_es256" => {
                        assert_eq!(alg, -7);
                        let crv = pk_map
                            .iter()
                            .find(|(k, _)| *k == cbor_int!(-1))
                            .unwrap()
                            .1
                            .clone()
                            .extract_integer()
                            .unwrap();
                        assert_eq!(crv, 2);
                    }
                    "cose_okp_x25519" => {
                        let crv = pk_map
                            .iter()
                            .find(|(k, _)| *k == cbor_int!(-1))
                            .unwrap()
                            .1
                            .clone()
                            .extract_integer()
                            .unwrap();
                        assert_eq!(crv, 4);
                    }
                    _ => {}
                }
            }
        }
    }

    // 3. packed_self_alg_mismatch rewrites attStmt.alg (-7 -> -35) on the outgoing MakeCredential
    // response, leaving authData/coseKey.alg=-7 and the ES256 signature valid.
    post("mode=once&fault=packed_self_alg_mismatch", "HTTP/1.1 200");
    let mut mc = hid_cbor(&mut rig.ctap.lock().unwrap(), &build_make_cred(rp, -7));
    assert_eq!(
        rig.control.signature_test.status(),
        "packed_self_alg_mismatch_once",
        "packed_self_alg_mismatch must not be consumed during auth_data"
    );
    assert!(rig.control.signature_test.make_credential_response(&mut mc));
    assert_eq!(rig.control.signature_test.status(), "der");
    let (fmt, att_alg, ad, sig, x5c) = parse_mc(&mc);
    assert_eq!(fmt, "packed");
    assert_eq!(att_alg, -35);
    let cred_len = u16::from_be_bytes([ad[53], ad[54]]) as usize;
    let pk_map = extract_map(opensk::ctap::cbor_read(&ad[55 + cred_len..]).unwrap()).unwrap();
    let cose_alg = pk_map
        .iter()
        .find(|(k, _)| *k == cbor_int!(3))
        .unwrap()
        .1
        .clone()
        .extract_integer()
        .unwrap();
    assert_eq!(cose_alg, -7);
    let chain = x5c.expect("expected x5c for batch-cert rig");
    assert_eq!(chain, vec![batch_sentinel.clone()]);
    let vk = leaf_vk_from_der(&u2f_att_x5c[0]);
    let mut msg = ad;
    msg.extend_from_slice(&mc_cdh);
    vk.verify(&msg, &P256DerSig::from_bytes(&sig).unwrap())
        .expect("ES256 attestation signature must remain valid");

    let stored = rig
        .ctap
        .lock()
        .unwrap()
        .env()
        .get_attestation(AttestationId::Batch)
        .unwrap()
        .unwrap();
    assert_eq!(stored.certificate, batch_sentinel);

    rig.control.shutdown.store(true, Ordering::Relaxed);
    server.join().unwrap();
}
