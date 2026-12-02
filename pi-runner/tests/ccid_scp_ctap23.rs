//! Full-stack in-memory integration tests for USB CCID (`CcidEngine` + `ApduAssembler`),
//! Normative GlobalPlatform `SCP11b` (`0x11`, `AES-128` & `AES-256`, Short & Extended APDUs),
//! Experimental `EXP-GP-KEM` (`0xF2`, `ML-KEM-768`, `Hybrid P-256 + ML-KEM-768`, `ML-KEM-1024`),
//! fail-closed CCID security policies, ceremony-only CTAP command allowlist, interactive User Presence
//! keepalive/cancellation, and composite `CTAPHID` + `CCID` coexistence.

extern crate alloc;

use fidont_pi::ccid::apdu::{build_extended_capdu, build_short_capdu, ctap_iso7816, sw};
use fidont_pi::ccid::ccid_proto::{
    CcidEngine, PC_TO_RDR_ICC_POWER_OFF, PC_TO_RDR_ICC_POWER_ON, PC_TO_RDR_XFR_BLOCK,
    build_pc_to_rdr,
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
        let control = Arc::new(ControlState::new(
            up_mode,
            0,
            false,
            PathBuf::from("/bin/true"),
        ));
        let hid = SharedHid::new(MemoryHidTransport::default());
        let env = PiEnv::new(None, hid, control.clone()).expect("PiEnv init");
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
            cbor_map! { "alg" => cbor_int!(-50), "type" => cbor_text!("public-key") }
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
    let (deny_plain, isw_deny) = chan.unwrap_response_apdu(&rd).unwrap();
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

    rig.control.approve_up("gpio-u2f-touch");
    let (u2f_body, sw_u2f_2) = rig.xfr_apdu(&u2f_auth);
    assert_eq!(sw_u2f_2, sw::SUCCESS);
    assert_eq!(
        u2f_body[0], 0x01,
        "U2F authentication response byte 0 must indicate user_presence = 0x01"
    );
    assert!(!rig.control.waiting_for_up.load(Ordering::Relaxed));
}
