//! ISO 7816-4 FIDO2 / CTAP 2.3 & GlobalPlatform `SCP11b` + Experimental `EXP-GP-KEM` Smart Card Dispatcher.
//! Supports:
//! - GlobalPlatform ISD (`A000000151000000`) & Yubico SD (`A000000527471117`)
//! - Official FIDO2 / U2F Applet (`A0000006472F0001`)
//! - `GET DATA (BF21)` & `INTERNAL AUTHENTICATE (80 88)` on both Security Domain and FIDO2 Applet
//! - `NFCCTAP_MSG` (`80 10` cleartext / `84 10` encrypted) & `NFCCTAP_GETRESPONSE` (`80 11` / `84 11`)
//! - Legacy CTAP1 / U2F raw APDUs (`00 01`, `00 02`, `00 03`)
//! - Configurable CCID Security Policy (`optional`, `require-scp`, `require-scp11b`, `require-exp-pqc`)
//! - Explicit ceremony-only CTAP command allowlist over unauthenticated CCID/SCP channels

use crate::ccid::apdu::{ApduAssembler, AssembledApdu, build_extended_capdu, ctap_iso7816, sw};
use crate::ccid::ccid_proto::SmartCardCardHandler;
use crate::control::{CcidSecurityPolicy, ControlState, PresenceOwner, UpDecision};
use crate::env::PiEnv;
use crate::scp::ScpSecurityDomain;
use crate::scp::certs::{ScpProvisionedMaterial, ScpSuite};
use crate::scp::constants::{aid, ins};
use opensk::Ctap;
use opensk::ctap::data_formats::extract_map;
use opensk::ctap::status_code::Ctap2StatusCode;
use opensk::env::Env;
use sk_cbor::cbor_int;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelectedApplet {
    None,
    SecurityDomain,
    Fido2,
}

struct PendingRequest {
    id: u64,
    label: String,
    started: Instant,
    response: Receiver<Vec<u8>>,
}

pub struct CtapSmartCardDispatcher {
    ctap: Arc<Mutex<Ctap<PiEnv>>>,
    control: Arc<ControlState>,
    scp_sd: ScpSecurityDomain,
    assembler: ApduAssembler,
    selected: SelectedApplet,
    fido_cmds_in_session: u32,
    was_powered_off: bool,
    pending_async: Option<PendingRequest>,
}

impl CtapSmartCardDispatcher {
    pub fn new(
        ctap: Arc<Mutex<Ctap<PiEnv>>>,
        control: Arc<ControlState>,
        scp_material: Arc<ScpProvisionedMaterial>,
    ) -> Self {
        Self {
            ctap,
            control,
            scp_sd: ScpSecurityDomain::new(scp_material),
            assembler: ApduAssembler::default(),
            selected: SelectedApplet::None,
            fido_cmds_in_session: 0,
            was_powered_off: false,
            pending_async: None,
        }
    }

    fn run_cbor(
        ctap: &Mutex<Ctap<PiEnv>>,
        control: &ControlState,
        id: u64,
        data: &[u8],
    ) -> Vec<u8> {
        // A queued CCID operation must be cancellable while HID owns CTAP.
        let mut guard = loop {
            if !control.ccid_active(id) {
                return vec![Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL as u8];
            }
            match ctap.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(5)),
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    control.finish_ccid(id);
                    return vec![Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE as u8];
                }
            }
        };
        if !control.ccid_active(id) {
            return vec![Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL as u8];
        }
        guard.env().user_presence().owner = PresenceOwner::Ccid(id);
        if control.qualifying() {
            use sha2::Digest;
            control.bind_qualification(Some((PresenceOwner::Ccid(id), sha2::Sha256::digest(&data).into())));
        }
        let before=control.negative.count();
        let mut response = crate::negative::on_bus(if data.first()==Some(&2){"ccid"}else{""}, || guard.process_apdu_cbor(data));
        crate::ccid_trace::trace("opensk", data, &response);
        if let [op @ (1 | 2), ..] | [op @ 4] = data {
            control.negative.response("ccid", *op, &mut response);
        }
        if data.first() == Some(&1) && control.signature_test.make_credential_response(&mut response)
        {
            control.record_event(
                "ATTESTATION ALG MISMATCH (Negative Test): MakeCredential attStmt.alg mutated (ccid)",
            );
        }
        control.negative.associate(before,"ccid",id);
        crate::ccid_trace::trace("applet", data, &response);
        control.bind_qualification(None);
        guard.env().user_presence().owner = PresenceOwner::Hid;
        control.finish_ccid(id);
        // Publish before releasing CTAP even if the host has stopped polling.
        control.publish_authenticator(&mut guard, None);
        response
    }

    fn poll_request(&mut self, request: PendingRequest, timeout: Duration) -> (Vec<u8>, u16) {
        match request.response.recv_timeout(timeout) {
            Ok(resp) => {
                self.control.negative.ccid_result(request.id,true);
                self.finish_ctap_log(
                    &request.label,
                    &resp,
                    request.started.elapsed().as_secs_f64() * 1000.0,
                );
                (resp, sw::SUCCESS)
            }
            Err(RecvTimeoutError::Timeout) => {
                let status = if self.control.waiting_for(PresenceOwner::Ccid(request.id)) {
                    ctap_iso7816::KEEPALIVE_STATUS_UPNEEDED
                } else {
                    ctap_iso7816::KEEPALIVE_STATUS_PROCESSING
                };
                self.pending_async = Some(request);
                (vec![status], sw::FIDO_KEEPALIVE_UP_NEEDED)
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.control.finish_ccid(request.id);
                (Vec::new(), sw::INTERNAL_ERROR)
            }
        }
    }

    fn cancel_pending_async(&mut self) {
        self.control.negative.written("ccid",false);
        if let Some(request) = self.pending_async.take() {
            self.control.finish_ccid(request.id);
            // The session is gone. Allow a touch wait to unwind, but never
            // hold USB reset indefinitely for work already past approval.
            let _ = request.response.recv_timeout(Duration::from_millis(150));
            self.control.negative.ccid_result(request.id,false);
        }
        self.control.end_up_wait(PresenceOwner::CcidU2f);
    }

    fn end_upload_session(&self) {
        self.control.ccid_session.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.ctap.try_lock() {
            guard.env().discard_upload();
        }
    }

    fn reset_card_state(&mut self) {
        self.end_upload_session();
        self.cancel_pending_async();
        self.scp_sd.reset_session();
        self.assembler.reset();
        self.selected = SelectedApplet::None;
        self.fido_cmds_in_session = 0;
        self.control.set_active_scp("none");
    }

    fn enforce_fido_policy(&self, was_secured: bool, active_suite: Option<ScpSuite>) -> Result<(), u16> {
        match self.control.ccid_policy() {
            CcidSecurityPolicy::Optional => Ok(()),
            CcidSecurityPolicy::RequireScp => {
                if was_secured && active_suite.is_some() {
                    Ok(())
                } else {
                    Err(sw::SECURITY_STATUS_NOT_SATISFIED)
                }
            }
            CcidSecurityPolicy::RequireScp11b => {
                if was_secured && active_suite == Some(ScpSuite::Scp11bP256) {
                    Ok(())
                } else {
                    Err(sw::SECURITY_STATUS_NOT_SATISFIED)
                }
            }
            CcidSecurityPolicy::RequireExpPqc => {
                if was_secured && active_suite.is_some_and(|s| s.is_pqc()) {
                    Ok(())
                } else {
                    Err(sw::SECURITY_STATUS_NOT_SATISFIED)
                }
            }
        }
    }

    fn dispatch_inner(
        &mut self,
        was_secured: bool,
        active_suite: Option<ScpSuite>,
        cla: u8,
        ins_byte: u8,
        p1: u8,
        p2: u8,
        data: Vec<u8>,
    ) -> (Vec<u8>, u16) {
        // 1. ISO 7816 SELECT by AID (00 A4 04 00)
        if ins_byte == ins::SELECT && p1 == 0x04 {
            self.end_upload_session();
            self.cancel_pending_async();
            if data == aid::GP_ISD || data == aid::YUBICO_SD {
                self.selected = SelectedApplet::SecurityDomain;
                if !was_secured {
                    self.scp_sd.reset_session();
                    self.fido_cmds_in_session = 0;
                    self.control.set_active_scp("none");
                }
                return (vec![0x6F, 0x00], sw::SUCCESS);
            }
            if data == aid::FIDO2 {
                // Preserve an SCP11b/EXP-GP-KEM channel just opened on ISD before any FIDO commands ran,
                // or when SELECT itself was sent over Secure Messaging (04 A4).
                let preserve_isd_scp = was_secured
                    || (self.selected == SelectedApplet::SecurityDomain
                        && self.scp_sd.active_suite().is_some()
                        && self.fido_cmds_in_session == 0);
                self.selected = SelectedApplet::Fido2;
                if !preserve_isd_scp {
                    self.scp_sd.reset_session();
                    self.fido_cmds_in_session = 0;
                    self.control.set_active_scp("none");
                }
                return (b"U2F_V2".to_vec(), sw::SUCCESS);
            }
            return (Vec::new(), sw::FILE_NOT_FOUND);
        }

        // 2. GlobalPlatform GET DATA (BF21 Certificate Store)
        if ins_byte == ins::GET_DATA && (cla == 0x80 || cla == 0x00) {
            if self.selected == SelectedApplet::None {
                return (Vec::new(), sw::CONDITIONS_NOT_SATISFIED);
            }
            return match self.scp_sd.handle_get_data(p1, p2, &data) {
                Ok(bf21) => {
                    self.control.push_log(format!(
                        "[scp] Served BF21 certificate chain ({} B)",
                        bf21.len()
                    ));
                    (bf21, sw::SUCCESS)
                }
                Err(err_sw) => (Vec::new(), err_sw),
            };
        }

        // 3. GlobalPlatform INTERNAL AUTHENTICATE (80 88 — SCP11b & EXP-GP-KEM Handshake)
        if ins_byte == ins::INTERNAL_AUTHENTICATE && (cla == 0x80 || cla == 0x00) {
            if self.selected == SelectedApplet::None {
                return (Vec::new(), sw::CONDITIONS_NOT_SATISFIED);
            }
            self.end_upload_session();
            return match self.scp_sd.handle_internal_authenticate(p1, p2, &data) {
                Ok((suite, resp)) => {
                    self.fido_cmds_in_session = 0;
                    self.control.set_active_scp(suite.as_str());
                    self.control.push_log(format!(
                        "[scp] Established secure channel: {}",
                        suite.as_str()
                    ));
                    (resp, sw::SUCCESS)
                }
                Err(err_sw) => {
                    self.scp_sd.reset_session();
                    self.control.set_active_scp("none");
                    self.control.push_log(format!(
                        "[scp] INTERNAL AUTHENTICATE failed -> SW=0x{err_sw:04x}"
                    ));
                    (Vec::new(), err_sw)
                }
            };
        }

        // 4. FIDO2 Applet Commands (requires FIDO2 AID selected)
        if self.selected != SelectedApplet::Fido2 {
            return (Vec::new(), sw::COMMAND_NOT_ALLOWED);
        }

        // 4a. FIDO2 NFCCTAP_MSG (80 10 cleartext or unwrapped from 84 10)
        if cla == 0x80 && ins_byte == ins::NFCCTAP_MSG {
            if let Err(policy_sw) = self.enforce_fido_policy(was_secured, active_suite) {
                self.control.push_log(format!(
                    "[ctap-ccid] Rejected NFCCTAP_MSG under policy '{}' (secured={was_secured})",
                    self.control.ccid_policy().as_str()
                ));
                return (Vec::new(), policy_sw);
            }
            if data.is_empty() {
                return (Vec::new(), sw::WRONG_LENGTH);
            }
            self.fido_cmds_in_session = self.fido_cmds_in_session.saturating_add(1);
            let cmd_byte = data[0];
            let allow_admin = self.control.ccid_allow_admin.load(Ordering::Relaxed);
            if !is_ctap_command_permitted_on_ccid(&data, allow_admin) {
                self.control.push_log(format!(
                    "[ctap-ccid] Blocked administrative/management CTAP command {} (0x{cmd_byte:02x}) on CCID",
                    ctap2_cmd_label(cmd_byte)
                ));
                return (vec![Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED as u8], sw::SUCCESS);
            }
            let chan_tag = active_suite.map(|s| s.as_str()).unwrap_or("cleartext");
            let label = format!(
                "CCID {} (0x{cmd_byte:02x}, req={}B, {chan_tag})",
                ctap2_cmd_label(cmd_byte),
                data.len()
            );

            self.cancel_pending_async();
            let id = self.control.register_ccid();
            let started = Instant::now();
            if (p1 & ctap_iso7816::P1_GETRESPONSE_SUPPORTED) != 0 {
                let ctap = self.ctap.clone();
                let control = self.control.clone();
                let (tx, response) = mpsc::channel();
                thread::spawn(move || {
                    let result = Self::run_cbor(&ctap, &control, id, &data);
                    // Completion permits an immediate drop and reopen of the store.
                    drop(ctap);
                    if tx.send(result).is_err(){control.negative.ccid_result(id,false);}
                });
                return self.poll_request(
                    PendingRequest {
                        id,
                        label,
                        started,
                        response,
                    },
                    Duration::from_millis(35),
                );
            }

            let resp = Self::run_cbor(&self.ctap, &self.control, id, &data);
            self.control.negative.ccid_result(id,true);
            self.finish_ctap_log(&label, &resp, started.elapsed().as_secs_f64() * 1000.0);
            return (resp, sw::SUCCESS);
        }

        // 4b. FIDO2 NFCCTAP_GETRESPONSE (80 11: P1=0x00 poll, P1=0x11 cancel)
        if cla == 0x80 && ins_byte == ins::NFCCTAP_GETRESPONSE {
            if let Err(policy_sw) = self.enforce_fido_policy(was_secured, active_suite) {
                return (Vec::new(), policy_sw);
            }
            if p1 != ctap_iso7816::P1_POLL && p1 != ctap_iso7816::P1_CANCEL {
                return (Vec::new(), sw::INCORRECT_P1P2);
            }
            let Some(request) = self.pending_async.take() else {
                return (Vec::new(), sw::CONDITIONS_NOT_SATISFIED);
            };
            // Cancellation after approval may be too late. Always report the
            // worker's actual outcome, retaining the receiver across keepalives.
            let timeout = if p1 == ctap_iso7816::P1_CANCEL {
                self.control.finish_ccid(request.id);
                Duration::from_millis(250)
            } else {
                Duration::ZERO
            };
            return self.poll_request(request, timeout);
        }

        // 4c. Legacy CTAP1 / U2F Raw APDUs (CLA=0x00, INS=0x01|0x02|0x03)
        // CTAP 2.3 requires touch-based UP on smartcard authenticators that support a touch gesture.
        if cla == 0x00 && matches!(ins_byte, 0x01..=0x03) {
            if let Err(policy_sw) = self.enforce_fido_policy(was_secured, active_suite) {
                return (Vec::new(), policy_sw);
            }
            if self.pending_async.is_some() {
                self.cancel_pending_async();
            }
            let owner = PresenceOwner::CcidU2f;
            let canonical_ext = build_extended_capdu(0x00, ins_byte, p1, p2, &data, true);
            // CTAP1 has no CTAP2 polling channel. Return a retryable status while HID owns CTAP.
            let mut guard = match self.ctap.try_lock() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::WouldBlock) => {
                    return (Vec::new(), sw::CONDITIONS_NOT_SATISFIED);
                }
                Err(_) => return (Vec::new(), sw::INTERNAL_ERROR),
            };
            let requires_touch = ins_byte == 1 || (ins_byte == 2 && p1 == 3);
            use sha2::Digest as _;
            let request = sha2::Sha256::digest(&canonical_ext).into();
            if requires_touch {
                match self
                    .control
                    .poll_u2f(owner, request, guard.u2f_needs_user_presence())
                {
                    Some(UpDecision::Approve) => guard.u2f_grant_user_presence(),
                    Some(_) => return (Vec::new(), sw::COMMAND_NOT_ALLOWED),
                    None => {}
                }
            }
            let res = guard.process_ctap1_apdu(&canonical_ext);
            if requires_touch
                && matches!(&res,Err(code) if u16::from(code.clone())==sw::CONDITIONS_NOT_SATISFIED)
                && guard.u2f_needs_user_presence()
            {
                self.control.begin_request(owner, Some(request));
            } else if requires_touch {
                self.control.finish_prompt(owner);
            }
            self.control.publish_authenticator(&mut guard, None);
            return match res {
                Ok(payload) => (payload, sw::SUCCESS),
                Err(err_code) => (Vec::new(), u16::from(err_code)),
            };
        }

        (Vec::new(), sw::INS_NOT_SUPPORTED)
    }

    fn finish_ctap_log(&self, label: &str, resp: &[u8], elapsed_ms: f64) {
        let status = resp.first().copied().unwrap_or(0xFF);
        self.control.push_log(format!(
            "[ctap-ccid] {label} -> status=0x{status:02x} (resp={}B, {elapsed_ms:.1}ms)",
            resp.len()
        ));
    }
}

impl SmartCardCardHandler for CtapSmartCardDispatcher {
    fn power_on(&mut self) {
        let _ = self.try_power_on();
    }

    fn try_power_on(&mut self) -> bool {
        if self.was_powered_off {
            // Return SLOT_BUSY instead of waiting behind an HID presence prompt.
            let Ok(mut guard) = self.ctap.try_lock() else {
                return false;
            };
            guard.rearm_reset_permission();
            self.was_powered_off = false;
        }
        self.reset_card_state();
        true
    }

    fn abort(&mut self) {
        self.end_upload_session();
        self.cancel_pending_async();
    }

    fn power_off(&mut self) {
        // Removing VCC (`PC_to_RDR_IccPowerOff` / `SCARD_UNPOWER_CARD`) cold-resets volatile
        // smartcard RAM state on the subsequent `power_on()` (`rearm_reset_permission` +
        // clearing per-boot `consecutive_pin_mismatches`).
        self.was_powered_off = true;
        self.reset_card_state();
    }

    fn transceive_apdu(&mut self, capdu: &[u8]) -> Vec<u8> {
        match self.assembler.feed(capdu) {
            AssembledApdu::ImmediateResponse(rapdu) => rapdu,
            AssembledApdu::Complete {
                cla,
                ins,
                p1,
                p2,
                data,
                le,
                is_extended,
            } => {
                if (cla & 0x0C) != 0 {
                    // Secure Messaging (CLA = 0x84 / 0x04)
                    let active_suite = self.scp_sd.active_suite();
                    let unwrapped = match self.scp_sd.active_channel_mut() {
                        Some(chan) => chan.unwrap_command(cla, ins, p1, p2, &data, is_extended),
                        None => Err(sw::SECURITY_STATUS_NOT_SATISFIED),
                    };
                    let (clear_cla, c_ins, c_p1, c_p2, plain_data) = match unwrapped {
                        Ok(t) => t,
                        Err(err_sw) => {
                            self.end_upload_session();
                            self.scp_sd.reset_session();
                            self.control.set_active_scp("none");
                            self.control.push_log(format!(
                                "[scp] Secure messaging unwrap failed -> SW=0x{err_sw:04x}"
                            ));
                            return err_sw.to_be_bytes().to_vec();
                        }
                    };

                    let (resp_payload, status_sw) = self.dispatch_inner(
                        true,
                        active_suite,
                        clear_cla,
                        c_ins,
                        c_p1,
                        c_p2,
                        plain_data,
                    );

                    // Wrap response under S-ENC + S-RMAC if channel wasn't torn down by command
                    if let Some(chan) = self.scp_sd.active_channel_mut() {
                        let wrapped = chan.wrap_response(&resp_payload, status_sw);
                        let wrapped_sw = u16::from_be_bytes([
                            wrapped[wrapped.len() - 2],
                            wrapped[wrapped.len() - 1],
                        ]);
                        let wrapped_body = wrapped[..wrapped.len() - 2].to_vec();
                        self.assembler
                            .format_response(wrapped_body, wrapped_sw, is_extended, le)
                    } else {
                        self.assembler
                            .format_response(resp_payload, status_sw, is_extended, le)
                    }
                } else {
                    let (resp_payload, status_sw) =
                        self.dispatch_inner(false, None, cla, ins, p1, p2, data);
                    self.assembler
                        .format_response(resp_payload, status_sw, is_extended, le)
                }
            }
        }
    }
}

fn ctap2_cmd_label(cmd: u8) -> &'static str {
    match cmd {
        0x01 => "MakeCredential",
        0x02 => "GetAssertion",
        0x04 => "GetInfo",
        0x06 => "ClientPIN",
        0x07 => "Reset",
        0x08 => "GetNextAssertion",
        0x09 => "BioEnrollment",
        0x0A => "CredentialManagement",
        0x0B => "Selection",
        0x0C => "LargeBlobs",
        0x0D => "AuthenticatorConfig",
        0x40 => "VendorConfigure(0x40)",
        0x41 => "CredMgmtPreview",
        _ => "CTAP2_CBOR",
    }
}

/// Enforces explicit ceremony-only command permissions over CCID unless `--ccid-allow-admin` is enabled.
/// Neither `SCP11b` (`0x11`) nor unilateral `EXP-GP-KEM` (`0xF2`) authenticates the host (`host_authenticated = false`),
/// so administrative/provisioning commands (`Reset`, `VendorConfigure`, `CredentialManagement`, `BioEnrollment`,
/// `AuthenticatorConfig`, `LargeBlobs` write, `ClientPIN` `setPIN`/`changePIN`) are denied by default.
pub fn is_ctap_command_permitted_on_ccid(data: &[u8], allow_admin: bool) -> bool {
    if allow_admin {
        return true;
    }
    let Some(&cmd) = data.first() else {
        return false;
    };
    match cmd {
        // Core WebAuthn ceremonies & discovery
        0x01 | 0x02 | 0x04 | 0x08 | 0x0B => true,
        // ClientPIN: allow ceremony PUAT/PIN token acquisition & retry queries; block setPIN(3) & changePIN(4)
        0x06 => {
            let Ok(val) = opensk::ctap::cbor_read(&data[1..]) else {
                return false;
            };
            let Ok(entries) = extract_map(val) else {
                return false;
            };
            for (k, v) in entries {
                if k == cbor_int!(2) {
                    return v == cbor_int!(1)
                        || v == cbor_int!(2)
                        || v == cbor_int!(5)
                        || v == cbor_int!(6)
                        || v == cbor_int!(7)
                        || v == cbor_int!(9);
                }
            }
            false
        }
        // LargeBlobs: allow read (`get` = key 1) only when `set` (key 2) is absent
        0x0C => {
            let Ok(val) = opensk::ctap::cbor_read(&data[1..]) else {
                return false;
            };
            let Ok(entries) = extract_map(val) else {
                return false;
            };
            let mut has_get = false;
            for (k, _) in entries {
                if k == cbor_int!(2) {
                    return false;
                }
                if k == cbor_int!(1) {
                    has_get = true;
                }
            }
            has_get
        }
        // Deny Reset (0x07), BioEnrollment (0x09), CredentialManagement (0x0A/0x41),
        // AuthenticatorConfig (0x0D), VendorConfigure (0x40), and unknown commands.
        _ => false,
    }
}
