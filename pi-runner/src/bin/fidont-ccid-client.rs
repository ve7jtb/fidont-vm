//! Cross-platform PC/SC (`PCSC.framework` on macOS, `libpcsclite` on Linux, `winscard` on Windows)
//! reference client for FIDOn't CTAP 2.3 over USB CCID with GlobalPlatform `SCP11b` & Experimental `EXP-GP-KEM`.
//!
//! Examples:
//!   # Run built-in in-memory CCID + SCP11b (AES-128/256) + EXP-GP-KEM + ML-DSA-87 CTAP 2.3 self-test:
//!   fidont-ccid-client --self-test
//!
//!   # List attached PC/SC smart-card readers (e.g. via VirtualHere :7575 or USB/IP :3240):
//!   fidont-ccid-client --list-readers
//!
//!   # Run normative SCP11b (P-256 ECKA, AES-128 or AES-256) CTAP 2.3 GetInfo + ML-DSA-87 MakeCredential/GetAssertion:
//!   fidont-ccid-client --suite scp11b --aes-128 --cmd full-demo
//!
//!   # Run experimental EXP-GP-KEM (ML-KEM-768 + ML-DSA-65 or Hybrid P-256 + ML-KEM-768):
//!   fidont-ccid-client --suite exp-kem-768 --cmd full-demo
//!   fidont-ccid-client --suite exp-kem-hybrid --via-isd --cmd full-demo

extern crate alloc;

use fidont_pi::ccid::apdu::{build_extended_capdu, ctap_iso7816, sw};
use fidont_pi::ccid::ccid_proto::{
    CcidEngine, PC_TO_RDR_ICC_POWER_ON, PC_TO_RDR_XFR_BLOCK, build_pc_to_rdr,
};
use fidont_pi::ccid::fido_applet::CtapSmartCardDispatcher;
use fidont_pi::control::{ControlState, UpMode};
use fidont_pi::env::PiEnv;
use fidont_pi::hid::{MemoryHidTransport, SharedHid};
use fidont_pi::scp::PendingHostHandshake;
use fidont_pi::scp::certs::{ScpKeySeeds, ScpProvisionedMaterial, ScpSuite};
use fidont_pi::scp::channel::ScpActiveChannel;
use fidont_pi::scp::constants::{aid, ins, tlv};
use opensk::Ctap;
use opensk::ctap::data_formats::{extract_byte_string, extract_map};
use sha2::{Digest, Sha256};
use sk_cbor::{cbor_array, cbor_bytes, cbor_int, cbor_map, cbor_text};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

trait ApduTransport {
    fn transmit(&mut self, capdu: &[u8]) -> Result<Vec<u8>, String>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientCommand {
    GetInfo,
    FullDemo,
}

fn parse_suite(s: &str) -> Result<Option<ScpSuite>, String> {
    match s.to_ascii_lowercase().as_str() {
        "scp11b" | "p256" => Ok(Some(ScpSuite::Scp11bP256)),
        "exp-kem-768" | "exp-gp-kem-768" | "mlkem768" => Ok(Some(ScpSuite::ExpGpKem768)),
        "exp-kem-hybrid" | "exp-gp-kem-hybrid" | "hybrid" => {
            Ok(Some(ScpSuite::ExpGpKemHybridP256MlKem768))
        }
        "exp-kem-1024" | "exp-gp-kem-1024" | "mlkem1024" => Ok(Some(ScpSuite::ExpGpKem1024)),
        "cleartext" | "none" | "plain" => Ok(None),
        other => Err(format!(
            "Unknown --suite '{other}' (expected scp11b, exp-kem-768, exp-kem-hybrid, exp-kem-1024, or cleartext)"
        )),
    }
}

fn print_help() {
    println!(
        "FIDOn't PC/SC CCID + GlobalPlatform SCP11b & Experimental EXP-GP-KEM Reference Client\n\
         \n\
         USAGE:\n\
           fidont-ccid-client [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --self-test               Run full in-memory CCID + SCP11b (AES-128/256) + EXP-GP-KEM + ML-DSA-87 self-test\n\
           --list-readers            List connected PC/SC smart card readers and exit\n\
           --reader <SUBSTR>         Match PC/SC reader name substring (default: 'FIDOnt' or first reader)\n\
           --suite <SUITE>           scp11b (default) | exp-kem-768 | exp-kem-hybrid | exp-kem-1024 | cleartext\n\
           --aes-128                 Use 16-byte AES-128 session keys (supported for normative scp11b)\n\
           --aes-256                 Use 32-byte AES-256 session keys (default for scp11b; required for exp-kem-*)\n\
           --via-isd                 Open SCP channel on GP ISD (A000000151000000) before SELECT FIDO2\n\
           --ca-der-hex <HEX>        Optional pinned Root CA DER certificate hex for strict trust-anchor check\n\
           --cmd <get-info|full-demo> Run GetInfo or full GetInfo + ML-DSA-87 MakeCredential + GetAssertion"
    );
}

fn main() {
    let mut self_test = false;
    let mut list_readers = false;
    let mut reader_filter: Option<String> = None;
    let mut suite_opt: Option<ScpSuite> = Some(ScpSuite::Scp11bP256);
    let mut aes_key_len: u8 = tlv::KEY_LEN_AES256;
    let mut via_isd = false;
    let mut ca_hex: Option<String> = None;
    let mut cmd = ClientCommand::FullDemo;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "--self-test" => self_test = true,
            "--list-readers" => list_readers = true,
            "--via-isd" => via_isd = true,
            "--aes-128" => aes_key_len = tlv::KEY_LEN_AES128,
            "--aes-256" => aes_key_len = tlv::KEY_LEN_AES256,
            "--reader" => reader_filter = it.next(),
            "--ca-der-hex" => ca_hex = it.next(),
            "--suite" => {
                let val = it.next().unwrap_or_default();
                suite_opt = parse_suite(&val).unwrap_or_else(|e| {
                    eprintln!("Error: {e}");
                    std::process::exit(2);
                });
            }
            "--cmd" => {
                let val = it.next().unwrap_or_default();
                cmd = match val.as_str() {
                    "get-info" => ClientCommand::GetInfo,
                    "full-demo" => ClientCommand::FullDemo,
                    other => {
                        eprintln!("Unknown --cmd '{other}' (expected 'get-info' or 'full-demo')");
                        std::process::exit(2);
                    }
                };
            }
            other => {
                eprintln!("Unknown argument: {other}");
                print_help();
                std::process::exit(2);
            }
        }
    }

    if self_test {
        run_in_memory_self_test();
        return;
    }

    let readers = match pcsc_ffi::list_readers() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("PC/SC error: {e}");
            std::process::exit(1);
        }
    };

    if list_readers {
        if readers.is_empty() {
            println!("No PC/SC smart card readers detected.");
        } else {
            println!("Detected PC/SC readers ({}):", readers.len());
            for (i, r) in readers.iter().enumerate() {
                println!("  [{i}] {r}");
            }
        }
        return;
    }

    if readers.is_empty() {
        eprintln!(
            "No PC/SC readers found. Attach FIDOnt via VirtualHere (:7575) or USB/IP (:3240), or pass --self-test."
        );
        std::process::exit(1);
    }

    let chosen = if let Some(sub) = &reader_filter {
        let sub_lc = sub.to_ascii_lowercase();
        readers
            .iter()
            .find(|r| r.to_ascii_lowercase().contains(&sub_lc))
            .cloned()
            .unwrap_or_else(|| {
                eprintln!("No PC/SC reader matching '{sub}'. Available: {readers:?}");
                std::process::exit(1);
            })
    } else {
        readers
            .iter()
            .find(|r| r.to_ascii_lowercase().contains("fidont"))
            .unwrap_or(&readers[0])
            .clone()
    };

    println!("==> Connecting to PC/SC reader: {chosen}");
    let mut card = pcsc_ffi::PcscCard::connect(&chosen).unwrap_or_else(|e| {
        eprintln!("Failed to connect to '{chosen}': {e}");
        std::process::exit(1);
    });

    let pinned_ca = ca_hex.as_deref().map(|h| {
        hex_decode(h).unwrap_or_else(|| {
            eprintln!("Invalid hex in --ca-der-hex");
            std::process::exit(2);
        })
    });

    if let Err(e) = execute_ceremony(
        &mut card,
        suite_opt,
        aes_key_len,
        via_isd,
        pinned_ca.as_deref(),
        cmd,
    ) {
        eprintln!("Ceremony failed: {e}");
        std::process::exit(1);
    }
}

fn execute_ceremony(
    transport: &mut impl ApduTransport,
    suite_opt: Option<ScpSuite>,
    aes_key_len: u8,
    via_isd: bool,
    pinned_ca: Option<&[u8]>,
    cmd: ClientCommand,
) -> Result<(), String> {
    let mut scp_chan: Option<ScpActiveChannel> = None;

    if via_isd && let Some(suite) = suite_opt {
        let sel_isd = build_extended_capdu(0x00, ins::SELECT, 0x04, 0x00, aid::GP_ISD, true);
        let (_, sw_code) = split_rapdu(&transport.transmit(&sel_isd)?)?;
        if sw_code != sw::SUCCESS {
            return Err(format!("SELECT ISD failed: SW=0x{sw_code:04x}"));
        }
        scp_chan = Some(run_scp_handshake(transport, suite, aes_key_len, pinned_ca)?);

        // Select FIDO2 applet over the newly established SCP channel (04 A4)
        let chan = scp_chan.as_mut().unwrap();
        let sel_fido_sec = chan.wrap_command_apdu(0x00, ins::SELECT, 0x04, 0x00, aid::FIDO2);
        let rapdu = transport.transmit(&sel_fido_sec)?;
        let (ver, sw_code) = chan.unwrap_response_apdu(&rapdu)?;
        if sw_code != sw::SUCCESS {
            return Err(format!("Encrypted SELECT FIDO2 failed: SW=0x{sw_code:04x}"));
        }
        println!(
            "==> Selected FIDO2 applet over encrypted channel (version='{}')",
            String::from_utf8_lossy(&ver)
        );
    } else {
        let sel_fido = build_extended_capdu(0x00, ins::SELECT, 0x04, 0x00, aid::FIDO2, true);
        let sel_raw = transport.transmit(&sel_fido)?;
        let (ver, sw_code) = split_rapdu(&sel_raw)?;
        if sw_code != sw::SUCCESS {
            return Err(format!("SELECT FIDO2 failed: SW=0x{sw_code:04x}"));
        }
        println!(
            "==> Selected FIDO2 applet (AID A0000006472F0001 -> '{}')",
            String::from_utf8_lossy(ver)
        );
        if let Some(suite) = suite_opt {
            scp_chan = Some(run_scp_handshake(transport, suite, aes_key_len, pinned_ca)?);
        }
    }

    // 1. AuthenticatorGetInfo (0x04)
    let t0 = Instant::now();
    let get_info_resp = send_ctap_cbor(transport, scp_chan.as_mut(), &[0x04])?;
    if get_info_resp.first().copied() != Some(0x00) {
        return Err(format!(
            "AuthenticatorGetInfo returned CTAP error 0x{:02x}",
            get_info_resp.first().copied().unwrap_or(0xFF)
        ));
    }
    println!(
        "==> CTAP 2.3 AuthenticatorGetInfo OK ({} bytes CBOR in {:.1} ms)",
        get_info_resp.len() - 1,
        t0.elapsed().as_secs_f64() * 1000.0
    );

    if cmd == ClientCommand::GetInfo {
        return Ok(());
    }

    // 2. Post-Quantum ML-DSA-87 (COSE alg -50) MakeCredential (0x01)
    let mc_cbor = build_mldsa87_make_credential_req("ccid-scp.fidont.example");
    let t_mc = Instant::now();
    println!("==> Sending encrypted CTAP 2.3 MakeCredential (ML-DSA-87, alg=-50; touch if interactive)...");
    let mc_resp = send_ctap_cbor(transport, scp_chan.as_mut(), &mc_cbor)?;
    if mc_resp.first().copied() != Some(0x00) {
        return Err(format!(
            "MakeCredential failed with CTAP status 0x{:02x}",
            mc_resp.first().copied().unwrap_or(0xFF)
        ));
    }
    let cred_id = extract_cred_id_from_make_credential(&mc_resp[1..])
        .ok_or("Failed to parse credential_id from MakeCredential authData")?;
    println!(
        "==> ML-DSA-87 MakeCredential OK! (decrypted CTAP resp={} B, cred_id={} B, {:.1} ms)",
        mc_resp.len(),
        cred_id.len(),
        t_mc.elapsed().as_secs_f64() * 1000.0
    );

    // 3. Post-Quantum ML-DSA-87 GetAssertion (0x02)
    let ga_cbor = build_get_assertion_req("ccid-scp.fidont.example", &cred_id);
    let t_ga = Instant::now();
    let ga_resp = send_ctap_cbor(transport, scp_chan.as_mut(), &ga_cbor)?;
    if ga_resp.first().copied() != Some(0x00) {
        return Err(format!(
            "GetAssertion failed with CTAP status 0x{:02x}",
            ga_resp.first().copied().unwrap_or(0xFF)
        ));
    }
    println!(
        "==> ML-DSA-87 GetAssertion OK! (decrypted CTAP resp={} B, {:.1} ms)",
        ga_resp.len(),
        t_ga.elapsed().as_secs_f64() * 1000.0
    );
    Ok(())
}

fn run_scp_handshake(
    transport: &mut impl ApduTransport,
    suite: ScpSuite,
    aes_key_len: u8,
    pinned_ca: Option<&[u8]>,
) -> Result<ScpActiveChannel, String> {
    let t0 = Instant::now();
    let gd = PendingHostHandshake::build_get_data_bf21_apdu(suite);
    let gd_raw = transport.transmit(&gd)?;
    let (bf21, gd_sw) = split_rapdu(&gd_raw)?;
    if gd_sw != sw::SUCCESS {
        return Err(format!("GET DATA (BF21) failed: SW=0x{gd_sw:04x}"));
    }

    let (pending, auth_capdu) =
        PendingHostHandshake::begin_with_key_len(suite, aes_key_len, bf21, pinned_ca)
            .map_err(|e| format!("Cert chain / handshake setup failed for {}: {e}", suite.as_str()))?;
    let auth_raw = transport.transmit(&auth_capdu)?;
    let (auth_resp, auth_sw) = split_rapdu(&auth_raw)?;
    if auth_sw != sw::SUCCESS {
        return Err(format!(
            "INTERNAL AUTHENTICATE failed for {}: SW=0x{auth_sw:04x}",
            suite.as_str()
        ));
    }
    let chan = pending
        .finish(auth_resp)
        .map_err(|e| format!("Handshake Receipt check failed: {e}"))?;
    println!(
        "==> Established {} [AES-{}] (BF21={} B, C-APDU={} B, R-APDU={} B, {:.1} ms)",
        suite.as_str(),
        (aes_key_len as usize) * 8,
        bf21.len(),
        auth_capdu.len(),
        auth_resp.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    Ok(chan)
}

fn send_ctap_cbor(
    transport: &mut impl ApduTransport,
    mut scp_chan: Option<&mut ScpActiveChannel>,
    cbor_cmd: &[u8],
) -> Result<Vec<u8>, String> {
    let mut prompted_touch = false;
    if let Some(chan) = scp_chan.as_deref_mut() {
        let capdu = chan.wrap_command_apdu(
            0x80,
            ins::NFCCTAP_MSG,
            ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
            0x00,
            cbor_cmd,
        );
        let mut rapdu = transport.transmit(&capdu)?;
        let (mut payload, mut status_sw) = chan.unwrap_response_apdu(&rapdu)?;
        while status_sw == sw::FIDO_KEEPALIVE_UP_NEEDED {
            if payload.first().copied() == Some(ctap_iso7816::KEEPALIVE_STATUS_UPNEEDED)
                && !prompted_touch
            {
                println!(
                    "    [keepalive 0x9100] Touch required (STATUS_UPNEEDED=0x02) — touch GPIO button or Web UI..."
                );
                prompted_touch = true;
            }
            std::thread::sleep(std::time::Duration::from_millis(80));
            let poll = chan.wrap_command_apdu(
                0x80,
                ins::NFCCTAP_GETRESPONSE,
                ctap_iso7816::P1_POLL,
                0x00,
                &[],
            );
            rapdu = transport.transmit(&poll)?;
            (payload, status_sw) = chan.unwrap_response_apdu(&rapdu)?;
        }
        if status_sw != sw::SUCCESS {
            return Err(format!("Encrypted NFCCTAP_MSG failed: SW=0x{status_sw:04x}"));
        }
        Ok(payload)
    } else {
        let capdu = build_extended_capdu(
            0x80,
            ins::NFCCTAP_MSG,
            ctap_iso7816::P1_GETRESPONSE_SUPPORTED,
            0x00,
            cbor_cmd,
            true,
        );
        let mut rapdu = transport.transmit(&capdu)?;
        let (mut payload_slice, mut status_sw) = split_rapdu(&rapdu)?;
        let mut out = payload_slice.to_vec();
        while status_sw == sw::FIDO_KEEPALIVE_UP_NEEDED {
            if out.first().copied() == Some(ctap_iso7816::KEEPALIVE_STATUS_UPNEEDED)
                && !prompted_touch
            {
                println!(
                    "    [keepalive 0x9100] Touch required (STATUS_UPNEEDED=0x02) — touch GPIO button or Web UI..."
                );
                prompted_touch = true;
            }
            std::thread::sleep(std::time::Duration::from_millis(80));
            let poll = build_extended_capdu(
                0x80,
                ins::NFCCTAP_GETRESPONSE,
                ctap_iso7816::P1_POLL,
                0x00,
                &[],
                true,
            );
            rapdu = transport.transmit(&poll)?;
            (payload_slice, status_sw) = split_rapdu(&rapdu)?;
            out = payload_slice.to_vec();
        }
        if status_sw != sw::SUCCESS {
            return Err(format!("Cleartext NFCCTAP_MSG failed: SW=0x{status_sw:04x}"));
        }
        Ok(out)
    }
}

fn split_rapdu(rapdu: &[u8]) -> Result<(&[u8], u16), String> {
    if rapdu.len() < 2 {
        return Err("R-APDU shorter than 2 bytes".to_string());
    }
    let n = rapdu.len() - 2;
    Ok((&rapdu[..n], u16::from_be_bytes([rapdu[n], rapdu[n + 1]])))
}

fn build_mldsa87_make_credential_req(rp_id: &str) -> Vec<u8> {
    let cdh: [u8; 32] = Sha256::digest(b"fidont-ccid-scp-challenge").into();
    let map = cbor_map! {
        1 => cbor_bytes!(cdh.to_vec()),
        2 => cbor_map! { "id" => cbor_text!(rp_id), "name" => cbor_text!("FIDOnt CCID SCP Demo") },
        3 => cbor_map! {
            "id" => cbor_bytes!(b"user-pq-01".to_vec()),
            "name" => cbor_text!("alice@example.com"),
            "displayName" => cbor_text!("Alice (PQC)")
        },
        4 => cbor_array![
            cbor_map! { "alg" => cbor_int!(-50), "type" => cbor_text!("public-key") }
        ],
    };
    let mut out = vec![0x01]; // AuthenticatorMakeCredential
    opensk::ctap::cbor_write(map, &mut out).expect("encode MakeCredential CBOR");
    out
}

fn build_get_assertion_req(rp_id: &str, cred_id: &[u8]) -> Vec<u8> {
    let cdh: [u8; 32] = Sha256::digest(b"fidont-ccid-scp-assertion").into();
    let map = cbor_map! {
        1 => cbor_text!(rp_id),
        2 => cbor_bytes!(cdh.to_vec()),
        3 => cbor_array![
            cbor_map! { "id" => cbor_bytes!(cred_id.to_vec()), "type" => cbor_text!("public-key") }
        ],
    };
    let mut out = vec![0x02]; // AuthenticatorGetAssertion
    opensk::ctap::cbor_write(map, &mut out).expect("encode GetAssertion CBOR");
    out
}

fn extract_cred_id_from_make_credential(cbor_bytes: &[u8]) -> Option<Vec<u8>> {
    let val = opensk::ctap::cbor_read(cbor_bytes).ok()?;
    let entries = extract_map(val).ok()?;
    for (k, v) in entries {
        if k == cbor_int!(2) {
            let auth_data = extract_byte_string(v).ok()?;
            // authData: rpIdHash(32) || flags(1) || signCount(4) || aaguid(16) || credIdLen(2 BE) || credId
            if auth_data.len() < 55 {
                return None;
            }
            let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
            if auth_data.len() < 55 + cred_len {
                return None;
            }
            return Some(auth_data[55..55 + cred_len].to_vec());
        }
    }
    None
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

// ============================================================================
// In-Memory Full-Stack CCID + SCP11b & EXP-GP-KEM + OpenSK CTAP 2.3 Self-Test
// ============================================================================

struct InMemoryCcidLoopback {
    engine: CcidEngine,
    dispatcher: CtapSmartCardDispatcher,
    seq: u8,
}

impl ApduTransport for InMemoryCcidLoopback {
    fn transmit(&mut self, capdu: &[u8]) -> Result<Vec<u8>, String> {
        self.seq = self.seq.wrapping_add(1);
        let xfr = build_pc_to_rdr(PC_TO_RDR_XFR_BLOCK, 0, self.seq, 0x0000, capdu);
        let reply = self.engine.handle_ccid_message(&xfr, &mut self.dispatcher);
        if reply.len() < 10 || (reply[7] & 0xC0) != 0 {
            return Err(format!("CCID transport error: {:?}", &reply[..reply.len().min(10)]));
        }
        let dw_len = u32::from_le_bytes(reply[1..5].try_into().unwrap()) as usize;
        Ok(reply[10..10 + dw_len].to_vec())
    }
}

fn run_in_memory_self_test() {
    println!("=== FIDOn't CCID + SCP11b & EXP-GP-KEM Full-Stack Self-Test (In-Memory Loopback) ===");
    let control = Arc::new(ControlState::new(
        UpMode::Auto,
        0,
        false,
        PathBuf::from("/bin/true"),
    ));
    let hid = SharedHid::new(MemoryHidTransport::default());
    let env = PiEnv::new(None, hid, control.clone()).expect("PiEnv init");
    let ctap = Arc::new(Mutex::new(Ctap::new(env)));

    let seeds = ScpKeySeeds::random();
    let mat = Arc::new(ScpProvisionedMaterial::from_seeds(&seeds));

    let mut lo = InMemoryCcidLoopback {
        engine: CcidEngine::default(),
        dispatcher: CtapSmartCardDispatcher::new(ctap, control.clone(), mat.clone()),
        seq: 0,
    };

    let pwr = build_pc_to_rdr(PC_TO_RDR_ICC_POWER_ON, 0, 0, 0, &[]);
    let atr_reply = lo.engine.handle_ccid_message(&pwr, &mut lo.dispatcher);
    println!("ATR ({} B): {:02x?}", atr_reply.len() - 10, &atr_reply[10..]);

    for (suite, aes_len, via_isd, ca) in [
        (
            ScpSuite::Scp11bP256,
            tlv::KEY_LEN_AES128,
            false,
            &mat.ca_cert_scp11b,
        ),
        (
            ScpSuite::Scp11bP256,
            tlv::KEY_LEN_AES256,
            true,
            &mat.ca_cert_scp11b,
        ),
        (
            ScpSuite::ExpGpKem768,
            tlv::KEY_LEN_AES256,
            false,
            &mat.ca_cert_exp_kem768,
        ),
        (
            ScpSuite::ExpGpKemHybridP256MlKem768,
            tlv::KEY_LEN_AES256,
            true,
            &mat.ca_cert_exp_hybrid,
        ),
        (
            ScpSuite::ExpGpKem1024,
            tlv::KEY_LEN_AES256,
            false,
            &mat.ca_cert_exp_kem1024,
        ),
    ] {
        println!(
            "\n--- Suite: {} [AES-{}] (via_isd={via_isd}) ---",
            suite.as_str(),
            (aes_len as usize) * 8
        );
        execute_ceremony(
            &mut lo,
            Some(suite),
            aes_len,
            via_isd,
            Some(ca),
            ClientCommand::FullDemo,
        )
        .expect("ceremony succeeded");
    }

    println!("\n--- CTAP 2.3 Interactive Touch UP Check (UpMode::Interactive over CCID + SCP11b) ---");
    control.set_up_mode(UpMode::Interactive);
    let ctrl_toucher = control.clone();
    let toucher = std::thread::spawn(move || {
        // Approve two interactive touch prompts (1 for MakeCredential, 1 for GetAssertion)
        for _ in 0..2 {
            while !ctrl_toucher
                .waiting_for_up
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            std::thread::sleep(std::time::Duration::from_millis(110));
            ctrl_toucher.approve_up("Simulated-GPIO-Touch");
            while ctrl_toucher
                .waiting_for_up
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        }
    });
    execute_ceremony(
        &mut lo,
        Some(ScpSuite::Scp11bP256),
        tlv::KEY_LEN_AES128,
        false,
        Some(&mat.ca_cert_scp11b),
        ClientCommand::FullDemo,
    )
    .expect("interactive touch ceremony succeeded");
    toucher.join().expect("toucher thread");

    println!("\nAll 5 Secure Channel profiles + CTAP 2.3 Interactive Touch UP + ML-DSA-87 over in-memory CCID passed!");
}

// ============================================================================
// Minimal Native FFI Bindings to macOS `PCSC.framework` & Linux `libpcsclite`
// ============================================================================

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod pcsc_ffi {
    use super::ApduTransport;
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;

    #[cfg(target_os = "macos")]
    type Dword = u32;
    #[cfg(target_os = "macos")]
    type Long = i32;
    #[cfg(target_os = "macos")]
    type ScardContext = i32;
    #[cfg(target_os = "macos")]
    type ScardHandle = i32;

    #[cfg(target_os = "linux")]
    type Dword = std::os::raw::c_ulong;
    #[cfg(target_os = "linux")]
    type Long = std::os::raw::c_long;
    #[cfg(target_os = "linux")]
    type ScardContext = std::os::raw::c_long;
    #[cfg(target_os = "linux")]
    type ScardHandle = std::os::raw::c_long;

    const SCARD_S_SUCCESS: Long = 0;
    const SCARD_SCOPE_SYSTEM: Dword = 2;
    const SCARD_SHARE_SHARED: Dword = 2;
    const SCARD_PROTOCOL_T0: Dword = 1;
    const SCARD_PROTOCOL_T1: Dword = 2;
    const SCARD_LEAVE_CARD: Dword = 0;

    #[repr(C)]
    struct ScardIoRequest {
        dw_protocol: Dword,
        cb_pci_length: Dword,
    }

    #[cfg_attr(target_os = "macos", link(name = "PCSC", kind = "framework"))]
    #[cfg_attr(target_os = "linux", link(name = "pcsclite"))]
    unsafe extern "C" {
        fn SCardEstablishContext(
            dw_scope: Dword,
            pv_reserved1: *const core::ffi::c_void,
            pv_reserved2: *const core::ffi::c_void,
            ph_context: *mut ScardContext,
        ) -> Long;
        fn SCardReleaseContext(h_context: ScardContext) -> Long;
        fn SCardListReaders(
            h_context: ScardContext,
            msz_groups: *const c_char,
            msz_readers: *mut c_char,
            pcch_readers: *mut Dword,
        ) -> Long;
        fn SCardConnect(
            h_context: ScardContext,
            sz_reader: *const c_char,
            dw_share_mode: Dword,
            dw_preferred_protocols: Dword,
            ph_card: *mut ScardHandle,
            pdw_active_protocol: *mut Dword,
        ) -> Long;
        fn SCardDisconnect(h_card: ScardHandle, dw_disposition: Dword) -> Long;
        fn SCardTransmit(
            h_card: ScardHandle,
            pio_send_pci: *const ScardIoRequest,
            pb_send_buffer: *const u8,
            cb_send_length: Dword,
            pio_recv_pci: *mut ScardIoRequest,
            pb_recv_buffer: *mut u8,
            pcb_recv_length: *mut Dword,
        ) -> Long;
    }

    pub fn list_readers() -> Result<Vec<String>, String> {
        unsafe {
            let mut ctx: ScardContext = 0;
            let rc = SCardEstablishContext(
                SCARD_SCOPE_SYSTEM,
                core::ptr::null(),
                core::ptr::null(),
                &mut ctx,
            );
            if rc != SCARD_S_SUCCESS {
                return Err(format!("SCardEstablishContext failed (0x{:08x})", rc as u32));
            }
            let mut len: Dword = 0;
            let rc = SCardListReaders(ctx, core::ptr::null(), core::ptr::null_mut(), &mut len);
            if rc != SCARD_S_SUCCESS || len == 0 {
                let _ = SCardReleaseContext(ctx);
                return Ok(Vec::new());
            }
            let mut buf = vec![0 as c_char; len as usize];
            let rc = SCardListReaders(ctx, core::ptr::null(), buf.as_mut_ptr(), &mut len);
            let _ = SCardReleaseContext(ctx);
            if rc != SCARD_S_SUCCESS {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            let mut idx = 0usize;
            while idx < buf.len() && buf[idx] != 0 {
                let cstr = CStr::from_ptr(buf[idx..].as_ptr());
                let bytes = cstr.to_bytes();
                if bytes.is_empty() {
                    break;
                }
                out.push(String::from_utf8_lossy(bytes).into_owned());
                idx += bytes.len() + 1;
            }
            Ok(out)
        }
    }

    pub struct PcscCard {
        ctx: ScardContext,
        card: ScardHandle,
        proto: Dword,
    }

    impl PcscCard {
        pub fn connect(reader: &str) -> Result<Self, String> {
            let c_reader = CString::new(reader).map_err(|_| "invalid reader name")?;
            unsafe {
                let mut ctx: ScardContext = 0;
                let rc = SCardEstablishContext(
                    SCARD_SCOPE_SYSTEM,
                    core::ptr::null(),
                    core::ptr::null(),
                    &mut ctx,
                );
                if rc != SCARD_S_SUCCESS {
                    return Err(format!("SCardEstablishContext failed (0x{:08x})", rc as u32));
                }
                let mut card: ScardHandle = 0;
                let mut proto: Dword = 0;
                let rc = SCardConnect(
                    ctx,
                    c_reader.as_ptr(),
                    SCARD_SHARE_SHARED,
                    SCARD_PROTOCOL_T1 | SCARD_PROTOCOL_T0,
                    &mut card,
                    &mut proto,
                );
                if rc != SCARD_S_SUCCESS {
                    let _ = SCardReleaseContext(ctx);
                    return Err(format!("SCardConnect failed (0x{:08x})", rc as u32));
                }
                Ok(Self { ctx, card, proto })
            }
        }
    }

    impl ApduTransport for PcscCard {
        fn transmit(&mut self, capdu: &[u8]) -> Result<Vec<u8>, String> {
            let pci = ScardIoRequest {
                dw_protocol: self.proto,
                cb_pci_length: core::mem::size_of::<ScardIoRequest>() as Dword,
            };
            let mut rx_buf = vec![0u8; 65_548];
            let mut rx_len = rx_buf.len() as Dword;
            let rc = unsafe {
                SCardTransmit(
                    self.card,
                    &pci,
                    capdu.as_ptr(),
                    capdu.len() as Dword,
                    core::ptr::null_mut(),
                    rx_buf.as_mut_ptr(),
                    &mut rx_len,
                )
            };
            if rc != SCARD_S_SUCCESS {
                return Err(format!("SCardTransmit failed (0x{:08x})", rc as u32));
            }
            rx_buf.truncate(rx_len as usize);
            Ok(rx_buf)
        }
    }

    impl Drop for PcscCard {
        fn drop(&mut self) {
            unsafe {
                let _ = SCardDisconnect(self.card, SCARD_LEAVE_CARD);
                let _ = SCardReleaseContext(self.ctx);
            }
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod pcsc_ffi {
    use super::ApduTransport;
    pub fn list_readers() -> Result<Vec<String>, String> {
        Err("Native PC/SC FFI only enabled on macOS and Linux in this build; use --self-test".to_string())
    }
    pub struct PcscCard;
    impl PcscCard {
        pub fn connect(_: &str) -> Result<Self, String> {
            Err("Unsupported OS".to_string())
        }
    }
    impl ApduTransport for PcscCard {
        fn transmit(&mut self, _: &[u8]) -> Result<Vec<u8>, String> {
            Err("Unsupported OS".to_string())
        }
    }
}
