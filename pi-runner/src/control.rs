//! Shared authenticator control state + built-in HTTP dashboard, CTAP debug console,
//! and VirtualHere (:7575) + USB/IP (:3240) + Gadget transport controls.

use crate::touchly::TouchlyManager;
use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_LOG_LINES: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UpMode {
    Interactive = 0,
    Auto = 1,
}

impl UpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            UpMode::Interactive => "interactive",
            UpMode::Auto => "auto",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "interactive" | "web" | "gpio" | "manual" => Some(UpMode::Interactive),
            "auto" => Some(UpMode::Auto),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CcidSecurityPolicy {
    Optional = 0,
    RequireScp = 1,
    RequireScp11b = 2,
    RequireExpPqc = 3,
}

impl CcidSecurityPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            CcidSecurityPolicy::Optional => "optional",
            CcidSecurityPolicy::RequireScp => "require-scp",
            CcidSecurityPolicy::RequireScp11b => "require-scp11b",
            CcidSecurityPolicy::RequireExpPqc => "require-exp-pqc",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "optional" | "allow-clear" | "any" => Some(CcidSecurityPolicy::Optional),
            "require-scp" | "scp" => Some(CcidSecurityPolicy::RequireScp),
            "require-scp11b" | "scp11b" | "scp11" => Some(CcidSecurityPolicy::RequireScp11b),
            "require-exp-pqc" | "exp-pqc" | "pqc" => Some(CcidSecurityPolicy::RequireExpPqc),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpDecision {
    Approve,
    Decline,
    Cancel,
}

#[derive(Clone, Debug)]
pub struct AuthenticatorSnapshot {
    pub aaguid: String,
    pub firmware_version: u64,
    pub resident_keys: usize,
    pub max_resident_keys: usize,
    pub pin_set: bool,
    pub pin_retries_remaining: u8,
    pub max_pin_retries: u8,
    pub min_pin_length: u8,
    pub batch_cert_bytes: usize,
    pub enterprise_cert_bytes: usize,
    pub enterprise_enabled: bool,
    pub signature_counter: u32,
}

impl Default for AuthenticatorSnapshot {
    fn default() -> Self {
        Self {
            aaguid: "00000000-0000-0000-0000-000000000000".to_string(),
            firmware_version: 256,
            resident_keys: 0,
            max_resident_keys: 150,
            pin_set: false,
            pin_retries_remaining: 8,
            max_pin_retries: 8,
            min_pin_length: 4,
            batch_cert_bytes: 0,
            enterprise_cert_bytes: 0,
            enterprise_enabled: false,
            signature_counter: 1,
        }
    }
}

pub struct LogRing {
    next_seq: u64,
    entries: VecDeque<(u64, String)>,
}

impl Default for LogRing {
    fn default() -> Self {
        Self {
            next_seq: 1,
            entries: VecDeque::with_capacity(MAX_LOG_LINES),
        }
    }
}

pub struct ControlState {
    up_mode: AtomicU8,
    ccid_policy: AtomicU8,
    saved_ccid_policy: AtomicU8,
    pub ccid_allow_admin: AtomicBool,
    pub auto_delay_ms: AtomicU64,
    pub debug_enabled: AtomicBool,
    pub waiting_for_up: AtomicBool,
    pub winking: AtomicBool,
    pub shutdown: AtomicBool,
    pub hid_connected: AtomicBool,
    pub ccid_connected: AtomicBool,
    pub cold_boot_requested: AtomicBool,
    pub factory_reset_requested: AtomicBool,
    pending_decision: Mutex<Option<(UpDecision, Instant)>>,
    last_event: Mutex<String>,
    active_scp: Mutex<String>,
    scp_trust_anchors_json: Mutex<String>,
    gpio_button_info: Mutex<Option<String>>,
    snapshot: Mutex<AuthenticatorSnapshot>,
    logs: Mutex<LogRing>,
    boot_instant: Instant,
    gadget_script: PathBuf,
    touchly: Mutex<Arc<TouchlyManager>>,
}

impl ControlState {
    pub fn new(up_mode: UpMode, auto_delay_ms: u64, debug_enabled: bool, gadget_script: PathBuf) -> Self {
        let touchly_mgr = Arc::new(TouchlyManager::new(None, gadget_script.clone()));
        Self {
            up_mode: AtomicU8::new(up_mode as u8),
            ccid_policy: AtomicU8::new(CcidSecurityPolicy::Optional as u8),
            saved_ccid_policy: AtomicU8::new(CcidSecurityPolicy::Optional as u8),
            ccid_allow_admin: AtomicBool::new(false),
            auto_delay_ms: AtomicU64::new(auto_delay_ms),
            debug_enabled: AtomicBool::new(debug_enabled),
            waiting_for_up: AtomicBool::new(false),
            winking: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            hid_connected: AtomicBool::new(false),
            ccid_connected: AtomicBool::new(false),
            cold_boot_requested: AtomicBool::new(false),
            factory_reset_requested: AtomicBool::new(false),
            pending_decision: Mutex::new(None),
            last_event: Mutex::new("Started".to_string()),
            active_scp: Mutex::new("none".to_string()),
            scp_trust_anchors_json: Mutex::new("{}".to_string()),
            gpio_button_info: Mutex::new(None),
            snapshot: Mutex::new(AuthenticatorSnapshot::default()),
            logs: Mutex::new(LogRing::default()),
            boot_instant: Instant::now(),
            gadget_script,
            touchly: Mutex::new(touchly_mgr),
        }
    }

    pub fn touchly(&self) -> Arc<TouchlyManager> {
        Arc::clone(&self.touchly.lock().unwrap())
    }

    pub fn set_touchly_dir(&self, dir: Option<PathBuf>) {
        *self.touchly.lock().unwrap() = Arc::new(TouchlyManager::new(dir, self.gadget_script.clone()));
    }

    pub fn ccid_policy(&self) -> CcidSecurityPolicy {
        match self.ccid_policy.load(Ordering::Relaxed) {
            1 => CcidSecurityPolicy::RequireScp,
            2 => CcidSecurityPolicy::RequireScp11b,
            3 => CcidSecurityPolicy::RequireExpPqc,
            _ => CcidSecurityPolicy::Optional,
        }
    }

    pub fn set_ccid_policy(&self, policy: CcidSecurityPolicy) {
        self.ccid_policy.store(policy as u8, Ordering::Relaxed);
        if !self.ccid_allow_admin.load(Ordering::Relaxed) {
            self.saved_ccid_policy.store(policy as u8, Ordering::Relaxed);
        }
        self.record_event(&format!("CCID security policy set to {}", policy.as_str()));
    }

    pub fn is_conformance_mode(&self) -> bool {
        self.up_mode() == UpMode::Auto
            && self.ccid_allow_admin.load(Ordering::Relaxed)
            && self.ccid_policy() == CcidSecurityPolicy::Optional
    }

    pub fn set_conformance_mode(&self, enable: bool) {
        if enable {
            if !self.is_conformance_mode() {
                self.saved_ccid_policy
                    .store(self.ccid_policy.load(Ordering::Relaxed), Ordering::Relaxed);
            }
            self.up_mode.store(UpMode::Auto as u8, Ordering::Relaxed);
            self.auto_delay_ms.store(0, Ordering::Relaxed);
            self.ccid_allow_admin.store(true, Ordering::Relaxed);
            self.ccid_policy
                .store(CcidSecurityPolicy::Optional as u8, Ordering::Relaxed);
            self.record_event(
                "Conformance Test Mode ENABLED (Auto-UP=0ms, CCID admin=allowed, CCID policy=optional)",
            );
        } else {
            let restored = self.saved_ccid_policy.load(Ordering::Relaxed);
            self.ccid_policy.store(restored, Ordering::Relaxed);
            self.ccid_allow_admin.store(false, Ordering::Relaxed);
            self.up_mode
                .store(UpMode::Interactive as u8, Ordering::Relaxed);
            self.record_event(&format!(
                "Conformance Test Mode DISABLED (Interactive UP, CCID ceremony-only, policy={})",
                self.ccid_policy().as_str()
            ));
        }
    }

    pub fn set_active_scp(&self, label: &str) {
        *self.active_scp.lock().unwrap() = label.to_string();
    }

    pub fn set_scp_trust_anchors_json(&self, json: String) {
        *self.scp_trust_anchors_json.lock().unwrap() = json;
    }

    pub fn scp_trust_anchors_json(&self) -> String {
        self.scp_trust_anchors_json.lock().unwrap().clone()
    }

    pub fn up_mode(&self) -> UpMode {
        match self.up_mode.load(Ordering::Relaxed) {
            1 => UpMode::Auto,
            _ => UpMode::Interactive,
        }
    }

    pub fn set_up_mode(&self, mode: UpMode) {
        self.up_mode.store(mode as u8, Ordering::Relaxed);
        self.record_event(&format!("UP mode switched to {}", mode.as_str()));
    }

    pub fn set_debug_enabled(&self, enabled: bool) {
        self.debug_enabled.store(enabled, Ordering::Relaxed);
        self.record_event(&format!(
            "Verbose OpenSK debug {}",
            if enabled { "enabled" } else { "disabled" }
        ));
    }

    #[allow(dead_code)]
    pub fn set_gpio_button_info(&self, info: Option<String>) {
        *self.gpio_button_info.lock().unwrap() = info;
    }

    pub fn update_snapshot(&self, snap: AuthenticatorSnapshot) {
        *self.snapshot.lock().unwrap() = snap;
    }

    pub fn push_log(&self, line: impl Into<String>) {
        let raw = line.into();
        let ts = format_hms_ms();
        let formatted = format!("{ts} {raw}");
        eprintln!("{formatted}");
        let mut ring = self.logs.lock().unwrap();
        let seq = ring.next_seq;
        ring.next_seq += 1;
        if ring.entries.len() >= MAX_LOG_LINES {
            ring.entries.pop_front();
        }
        ring.entries.push_back((seq, formatted));
    }

    pub fn clear_logs(&self) {
        let mut ring = self.logs.lock().unwrap();
        ring.entries.clear();
    }

    pub fn logs_json(&self, since_seq: u64) -> String {
        let ring = self.logs.lock().unwrap();
        let mut items = String::new();
        let mut first = true;
        for (seq, text) in ring.entries.iter() {
            if *seq > since_seq {
                if !first {
                    items.push(',');
                }
                first = false;
                items.push_str(&format!("{{\"seq\":{},\"text\":\"{}\"}}", seq, json_escape(text)));
            }
        }
        format!("{{\"next_seq\":{},\"lines\":[{}]}}", ring.next_seq, items)
    }

    pub fn begin_up_wait(&self) {
        let mut guard = self.pending_decision.lock().unwrap();
        if let Some((_, ts)) = *guard {
            if ts.elapsed() > Duration::from_millis(1500) {
                *guard = None;
            }
        }
        drop(guard);
        self.waiting_for_up.store(true, Ordering::Relaxed);
        self.record_event("Waiting for user presence (Web Touch or GPIO)");
    }

    pub fn end_up_wait(&self) {
        self.waiting_for_up.store(false, Ordering::Relaxed);
    }

    pub fn approve_up(&self, source: &str) {
        *self.pending_decision.lock().unwrap() = Some((UpDecision::Approve, Instant::now()));
        self.record_event(&format!("Touch triggered via {source}"));
    }

    pub fn decline_up(&self, source: &str) {
        *self.pending_decision.lock().unwrap() = Some((UpDecision::Decline, Instant::now()));
        self.record_event(&format!("Decline triggered via {source}"));
    }

    pub fn cancel_up(&self, source: &str) {
        *self.pending_decision.lock().unwrap() = Some((UpDecision::Cancel, Instant::now()));
        self.record_event(&format!("UP check cancelled via {source}"));
    }

    pub fn take_up_decision(&self) -> Option<UpDecision> {
        let mut guard = self.pending_decision.lock().unwrap();
        guard.take().map(|(d, _)| d)
    }

    pub fn record_event(&self, msg: &str) {
        *self.last_event.lock().unwrap() = msg.to_string();
        self.push_log(format!("[event] {msg}"));
    }

    fn run_gadget_subcmd(&self, subcmd: &str) -> Result<String, String> {
        let output = Command::new(&self.gadget_script)
            .arg(subcmd)
            .output()
            .map_err(|e| format!("Failed to run {}: {e}", self.gadget_script.display()))?;
        if output.status.success() {
            let msg = String::from_utf8_lossy(&output.stdout).trim().to_string();
            Ok(if msg.is_empty() { "ok".to_string() } else { msg })
        } else {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
            Err(if !err.is_empty() { err } else { out })
        }
    }

    pub fn trigger_usb_power_cycle(&self) -> Result<String, String> {
        self.record_event("Triggering USB gadget power-cycle & cold boot...");
        self.cold_boot_requested.store(true, Ordering::SeqCst);
        match self.run_gadget_subcmd("power-cycle") {
            Ok(msg) => {
                self.record_event("USB gadget power-cycle complete");
                Ok(msg)
            }
            Err(err) => {
                self.push_log(format!("[usb] power-cycle failed: {err}"));
                Err(format!("power-cycle failed: {err}"))
            }
        }
    }

    pub fn switch_usb_mode(&self, mode: &str) -> Result<String, String> {
        if !matches!(mode, "gadget" | "virtualhere" | "usbip" | "stop") {
            return Err("mode must be 'virtualhere', 'usbip', 'gadget', or 'stop'".to_string());
        }
        self.record_event(&format!("Switching USB transport mode to '{mode}'..."));
        self.cold_boot_requested.store(true, Ordering::SeqCst);

        if mode != "stop" {
            if let Ok(existing) = fs::read_to_string("/etc/default/fidont-pi") {
                let mut found = false;
                let mut updated: Vec<String> = existing
                    .lines()
                    .map(|l| {
                        if l.starts_with("FIDONT_USB_MODE=") {
                            found = true;
                            format!("FIDONT_USB_MODE={mode}")
                        } else {
                            l.to_string()
                        }
                    })
                    .collect();
                if !found {
                    updated.push(format!("FIDONT_USB_MODE={mode}"));
                }
                let _ = fs::write("/etc/default/fidont-pi", updated.join("\n") + "\n");
            }
        }

        match self.run_gadget_subcmd(mode) {
            Ok(msg) => {
                self.record_event(&format!("USB transport mode active: {mode}"));
                Ok(msg)
            }
            Err(err) => {
                self.push_log(format!("[usb] Mode switch failed: {err}"));
                Err(err)
            }
        }
    }

    pub fn control_daemon_service(&self, target: &str, action: &str) -> Result<String, String> {
        let subcmd = match (target, action) {
            ("virtualhere", "start") => "vh-start",
            ("virtualhere", "stop") => "vh-stop",
            ("virtualhere", "restart") => "vh-restart",
            ("usbip", "start") => "usbip-start",
            ("usbip", "stop") => "usbip-stop",
            ("usbip", "restart") => "usbip-restart",
            _ => return Err("invalid service target or action".to_string()),
        };
        self.record_event(&format!("Service {target}: {action}..."));
        match self.run_gadget_subcmd(subcmd) {
            Ok(msg) => {
                self.record_event(&format!("{msg}"));
                Ok(msg)
            }
            Err(err) => {
                self.push_log(format!("[service] {target} {action} failed: {err}"));
                Err(err)
            }
        }
    }

    pub fn switch_usb_profile(&self, profile: &str) -> Result<String, String> {
        if !matches!(profile, "composite" | "ccid" | "hid") {
            return Err("profile must be 'composite', 'ccid', or 'hid'".to_string());
        }
        self.record_event(&format!("Switching USB interface profile to '{profile}'..."));
        self.cold_boot_requested.store(true, Ordering::SeqCst);

        if let Ok(existing) = fs::read_to_string("/etc/default/fidont-pi") {
            let mut found = false;
            let mut updated: Vec<String> = existing
                .lines()
                .map(|l| {
                    if l.starts_with("FIDONT_USB_PROFILE=") {
                        found = true;
                        format!("FIDONT_USB_PROFILE={profile}")
                    } else {
                        l.to_string()
                    }
                })
                .collect();
            if !found {
                updated.push(format!("FIDONT_USB_PROFILE={profile}"));
            }
            let _ = fs::write("/etc/default/fidont-pi", updated.join("\n") + "\n");
        }

        let output = Command::new(&self.gadget_script)
            .args(["set-profile", profile])
            .output()
            .map_err(|e| format!("Failed to run {}: {e}", self.gadget_script.display()))?;
        if output.status.success() {
            let msg = String::from_utf8_lossy(&output.stdout).trim().to_string();
            self.record_event(&format!("USB profile active: {profile}"));
            Ok(if msg.is_empty() { "ok".to_string() } else { msg })
        } else {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if !err.is_empty() { err } else { out };
            self.push_log(format!("[usb] Profile switch failed: {detail}"));
            Err(detail)
        }
    }

    pub fn status_json(&self) -> String {
        let last_event = json_escape(&self.last_event.lock().unwrap());
        let active_scp = json_escape(&self.active_scp.lock().unwrap());
        let gpio = json_escape(
            &self
                .gpio_button_info
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "none".to_string()),
        );
        let hostname = fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "fidont".to_string());
        let ip_addr = detect_primary_ipv4().unwrap_or_else(|| "127.0.0.1".to_string());
        let usb_mode = fs::read_to_string("/run/fidont-usb-mode")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let usb_profile = fs::read_to_string("/run/fidont-usb-profile")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "composite".to_string());
        let usb_udc = fs::read_to_string("/sys/kernel/config/usb_gadget/fidont/UDC")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "none".to_string());
        let gadget_capable = detect_hardware_gadget_capable();
        let (vh_running, usbipd_running) = detect_daemons_running();
        let vhci_loopback = detect_vhci_attached();
        let snap = self.snapshot.lock().unwrap().clone();
        let uptime_sec = self.boot_instant.elapsed().as_secs();
        let touchly_json = self.touchly().status_json();

        format!(
            "{{\"hostname\":\"{}\",\"ip_addr\":\"{}\",\"gadget_capable\":{},\"vh_running\":{},\"usbipd_running\":{},\"vhci_loopback\":{},\"conformance_mode\":{},\"up_mode\":\"{}\",\"auto_delay_ms\":{},\"debug_enabled\":{},\"waiting_for_up\":{},\"winking\":{},\"hid_connected\":{},\"ccid_connected\":{},\"ccid_policy\":\"{}\",\"ccid_allow_admin\":{},\"active_scp\":\"{}\",\"usb_mode\":\"{}\",\"usb_profile\":\"{}\",\"usb_udc\":\"{}\",\"gpio_button\":\"{}\",\"uptime_sec\":{},\"last_event\":\"{}\",\"touchly\":{},\"authenticator\":{{\"aaguid\":\"{}\",\"firmware_version\":{},\"resident_keys\":{},\"max_resident_keys\":{},\"pin_set\":{},\"pin_retries_remaining\":{},\"max_pin_retries\":{},\"min_pin_length\":{},\"batch_cert_bytes\":{},\"enterprise_cert_bytes\":{},\"enterprise_enabled\":{},\"signature_counter\":{}}}}}",
            json_escape(&hostname),
            json_escape(&ip_addr),
            gadget_capable,
            vh_running,
            usbipd_running,
            vhci_loopback,
            self.is_conformance_mode(),
            self.up_mode().as_str(),
            self.auto_delay_ms.load(Ordering::Relaxed),
            self.debug_enabled.load(Ordering::Relaxed),
            self.waiting_for_up.load(Ordering::Relaxed),
            self.winking.load(Ordering::Relaxed),
            self.hid_connected.load(Ordering::Relaxed),
            self.ccid_connected.load(Ordering::Relaxed),
            self.ccid_policy().as_str(),
            self.ccid_allow_admin.load(Ordering::Relaxed),
            active_scp,
            json_escape(&usb_mode),
            json_escape(&usb_profile),
            json_escape(&usb_udc),
            gpio,
            uptime_sec,
            last_event,
            touchly_json,
            json_escape(&snap.aaguid),
            snap.firmware_version,
            snap.resident_keys,
            snap.max_resident_keys,
            snap.pin_set,
            snap.pin_retries_remaining,
            snap.max_pin_retries,
            snap.min_pin_length,
            snap.batch_cert_bytes,
            snap.enterprise_cert_bytes,
            snap.enterprise_enabled,
            snap.signature_counter
        )
    }
}

fn detect_daemons_running() -> (bool, bool) {
    let mut vh = false;
    let mut usbipd = false;
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
                let c = comm.trim();
                if c.starts_with("vhusbd") {
                    vh = true;
                } else if c.starts_with("usbipd") {
                    usbipd = true;
                }
                if vh && usbipd {
                    break;
                }
            }
        }
    }
    (vh, usbipd)
}

fn detect_vhci_attached() -> bool {
    for candidate in [
        "/sys/devices/platform/vhci_hcd.0/status",
        "/sys/devices/platform/vhci_hcd/status",
    ] {
        if let Ok(txt) = fs::read_to_string(candidate) {
            // Port status 0006 = VDEV_ST_USED (attached)
            for line in txt.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 3 && cols[2] != "0004" && cols[2] != "0000" {
                    return true;
                }
            }
        }
    }
    false
}

fn detect_hardware_gadget_capable() -> bool {
    if let Ok(entries) = fs::read_dir("/sys/class/udc") {
        for e in entries.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if !n.starts_with("dummy_udc") && !n.starts_with("usbip-vudc") {
                return true;
            }
        }
    }
    if let Ok(model_bytes) = fs::read("/proc/device-tree/model") {
        let m = String::from_utf8_lossy(&model_bytes).to_ascii_lowercase();
        if m.contains("raspberry pi 5")
            || m.contains("raspberry pi 4")
            || m.contains("raspberry pi zero")
            || m.contains("model a")
            || m.contains("compute module")
        {
            return true;
        }
    }
    false
}

fn detect_primary_ipv4() -> Option<String> {
    if let Ok(out) = Command::new("ip").args(["-4", "-o", "addr", "show", "scope", "global"]).output() {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                if let Some(pos) = line.find("inet ") {
                    let rest = &line[pos + 5..];
                    if let Some(cidr) = rest.split_whitespace().next() {
                        if let Some(ip) = cidr.split('/').next() {
                            if !ip.starts_with("127.") {
                                return Some(ip.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    // Fallback UDP route probe (no packets sent)
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("10.255.255.255:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                return Some(local.ip().to_string());
            }
        }
    }
    None
}

fn format_hms_ms() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let secs = total_secs % 60;
    let mins = (total_secs / 60) % 60;
    let hours = (total_secs / 3600) % 24;
    format!("{hours:02}:{mins:02}:{secs:02}.{millis:03}Z")
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn query_param<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let q = target.split_once('?')?.1;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

fn url_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex, 16) {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_pairs(target: &str) -> Vec<(String, String)> {
    let Some((_, q)) = target.split_once('?') else {
        return Vec::new();
    };
    q.split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((url_decode(k), url_decode(v)))
        })
        .collect()
}

pub fn spawn_http_server(
    bind_addr: String,
    control: Arc<ControlState>,
) -> std::io::Result<thread::JoinHandle<()>> {
    let listener = TcpListener::bind(&bind_addr)?;
    listener.set_nonblocking(true)?;
    control.push_log(format!("[http] Dashboard & CTAP console listening on http://{bind_addr}/"));

    Ok(thread::spawn(move || {
        while !control.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    handle_client(&mut stream, &control);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }))
}

fn handle_client(stream: &mut std::net::TcpStream, control: &Arc<ControlState>) {
    let mut buf = [0u8; 4096];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");

    if method == "GET" && (path == "/api/touchly/capture.csv" || path == "/api/touchly/capture.pcap") {
        let ext = if path.ends_with(".pcap") { "pcap" } else { "csv" };
        let ctype = if ext == "pcap" {
            "application/vnd.tcpdump.pcap"
        } else {
            "text/csv; charset=utf-8"
        };
        match control.touchly().read_capture_file(ext) {
            Ok((fname, data)) => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Disposition: attachment; filename=\"{fname}\"\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
                    data.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&data);
            }
            Err(err) => {
                let body = format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err));
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        }
        return;
    }

    let (status, content_type, body) = match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            ("200 OK", "text/html; charset=utf-8", INDEX_HTML.to_string())
        }
        ("GET", "/api/status") => ("200 OK", "application/json", control.status_json()),
        ("GET", "/api/scp-trust-anchor") => (
            "200 OK",
            "application/json",
            control.scp_trust_anchors_json(),
        ),
        ("GET", "/api/logs") => {
            let since = query_param(target, "since")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            ("200 OK", "application/json", control.logs_json(since))
        }
        ("POST", "/api/logs/clear") => {
            control.clear_logs();
            ("200 OK", "application/json", "{\"ok\":true}".to_string())
        }
        ("POST", "/api/touch") => {
            control.approve_up("Web/HTTP");
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/deny") => {
            control.decline_up("Web/HTTP");
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/mode") => {
            if let Some(val) = query_param(target, "up") {
                if let Some(mode) = UpMode::parse(val) {
                    control.set_up_mode(mode);
                    if let Some(delay) = query_param(target, "auto_delay_ms").and_then(|v| v.parse::<u64>().ok()) {
                        control.auto_delay_ms.store(delay, Ordering::Relaxed);
                    }
                    ("200 OK", "application/json", control.status_json())
                } else {
                    ("400 Bad Request", "application/json", "{\"error\":\"invalid up mode\"}".to_string())
                }
            } else {
                ("400 Bad Request", "application/json", "{\"error\":\"missing up=auto|interactive\"}".to_string())
            }
        }
        ("POST", "/api/config") => {
            if let Some(delay) = query_param(target, "auto_delay_ms").and_then(|v| v.parse::<u64>().ok()) {
                control.auto_delay_ms.store(delay.min(10_000), Ordering::Relaxed);
                control.record_event(&format!("Auto-UP delay set to {delay} ms"));
            }
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/debug") => {
            let enable = match query_param(target, "enable") {
                Some("true" | "1" | "on") => true,
                Some("false" | "0" | "off") => false,
                _ => !control.debug_enabled.load(Ordering::Relaxed),
            };
            control.set_debug_enabled(enable);
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/soft-reboot") => {
            control.record_event("Soft cold-boot requested via Web UI");
            control.cold_boot_requested.store(true, Ordering::SeqCst);
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/factory-reset") => {
            control.record_event("Credential & PIN factory reset requested via Web UI");
            control.factory_reset_requested.store(true, Ordering::SeqCst);
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/usb-mode") => {
            let mode = query_param(target, "mode").unwrap_or("");
            match control.switch_usb_mode(mode) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/usb-profile") => {
            let profile = query_param(target, "profile").unwrap_or("");
            match control.switch_usb_profile(profile) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/ccid-security") => {
            let pol = query_param(target, "policy").unwrap_or("");
            if let Some(p) = CcidSecurityPolicy::parse(pol) {
                control.set_ccid_policy(p);
                ("200 OK", "application/json", control.status_json())
            } else {
                (
                    "400 Bad Request",
                    "application/json",
                    "{\"error\":\"expected policy=optional|require-scp|require-scp11b|require-exp-pqc\"}".to_string(),
                )
            }
        }
        ("POST", "/api/conformance-mode") => {
            let enable = match query_param(target, "enable") {
                Some("true" | "1" | "on") => true,
                Some("false" | "0" | "off") => false,
                _ => !control.is_conformance_mode(),
            };
            control.set_conformance_mode(enable);
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/ccid-admin") => {
            let allow = match query_param(target, "allow") {
                Some("true" | "1" | "on") => true,
                Some("false" | "0" | "off") => false,
                _ => !control.ccid_allow_admin.load(Ordering::Relaxed),
            };
            control.ccid_allow_admin.store(allow, Ordering::Relaxed);
            control.record_event(&format!(
                "CCID admin/conformance commands {}",
                if allow { "enabled" } else { "disabled (ceremony-only)" }
            ));
            ("200 OK", "application/json", control.status_json())
        }
        ("POST", "/api/service") => {
            let svc = query_param(target, "target").unwrap_or("");
            let act = query_param(target, "action").unwrap_or("");
            match control.control_daemon_service(svc, act) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/power-cycle") => match control.trigger_usb_power_cycle() {
            Ok(msg) => (
                "200 OK",
                "application/json",
                format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&msg)),
            ),
            Err(err) => (
                "500 Internal Server Error",
                "application/json",
                format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
            ),
        },
        ("GET", "/api/touchly/status") => (
            "200 OK",
            "application/json",
            control.touchly().status_json(),
        ),
        ("POST", "/api/touchly/config") => {
            let pairs = query_pairs(target);
            match control.touchly().update_config(&pairs, control) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/touchly/vh-devices") => {
            let vids = query_param(target, "vids").map(url_decode).unwrap_or_default();
            match control.touchly().set_vh_allowed_devices(&vids, control) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/touchly/action") => {
            let cmd = query_param(target, "cmd").unwrap_or("");
            match control.touchly().run_touch_action(cmd, control) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/touchly/daemon") => {
            let cmd = query_param(target, "cmd").unwrap_or("");
            let filter = query_param(target, "filter").map(url_decode);
            let res = match cmd {
                "start" => control.touchly().start_daemon(control),
                "stop" => control.touchly().stop_daemon(control),
                "arm" => control.touchly().send_daemon_cmd("arm", filter.as_deref(), control),
                "trigger" => control.touchly().send_daemon_cmd("start", filter.as_deref(), control),
                "cancel" => control.touchly().send_daemon_cmd("stop", None, control),
                _ => Err("Expected cmd=start|stop|arm|trigger|cancel".to_string()),
            };
            match res {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/touchly/usbmon") => {
            let act = query_param(target, "action").unwrap_or("");
            match control.touchly().control_usbmon(act, control) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        ("POST", "/api/touchly/power") => {
            let act = query_param(target, "action").unwrap_or("");
            match control.touchly().control_usb_power(act, control) {
                Ok(detail) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"detail\":\"{}\"}}", json_escape(&detail)),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                ),
            }
        }
        _ => ("404 Not Found", "application/json", "{\"error\":\"not found\"}".to_string()),
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
}

const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FIDOn't Authenticator — Console, VirtualHere &amp; USB/IP</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 18px; }
  .header { max-width: 1320px; margin: 0 auto 14px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
  .header h1 { margin: 0; font-size: 1.3rem; letter-spacing: -0.01em; }
  .badges { display: flex; flex-wrap: wrap; gap: 8px; }
  .badge { padding: 5px 11px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; background: #1e293b; border: 1px solid #334155; }
  .badge.wait { background: #f59e0b; color: #0f172a; border-color: #fbbf24; animation: pulse 0.9s infinite; }
  .badge.ok { background: #064e3b; color: #6ee7b7; border-color: #059669; }
  .badge.warn { background: #451a03; color: #fcd34d; border-color: #b45309; }
  @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.5} }
  .grid { max-width: 1320px; margin: 0 auto; display: grid; grid-template-columns: 450px 1fr; gap: 16px; align-items: start; }
  @media (max-width: 980px) { .grid { grid-template-columns: 1fr; } }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 14px; padding: 16px; box-shadow: 0 8px 24px rgba(0,0,0,0.35); margin-bottom: 14px; }
  .card h2 { margin: 0 0 11px; font-size: 0.9rem; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; }
  .row { display: flex; gap: 8px; margin-top: 8px; }
  button { flex: 1; padding: 10px 12px; border: 1px solid transparent; border-radius: 9px; font-size: 0.88rem; font-weight: 600; cursor: pointer; transition: opacity .15s, transform .05s; }
  button:hover { opacity: 0.93; }
  button:active { transform: translateY(1px); }
  .btn-touch { background: #10b981; color: #052e16; font-size: 1rem; padding: 13px; }
  .btn-deny { background: #ef4444; color: #fff; font-size: 1rem; padding: 13px; }
  .btn-sec { background: #1e293b; color: #e2e8f0; border-color: #334155; }
  .btn-sec.active { background: #2563eb; color: #fff; border-color: #3b82f6; }
  .btn-conf { background: #1e293b; color: #fcd34d; border-color: #b45309; padding: 11px 14px; font-size: 0.92rem; }
  .btn-conf.active { background: #d97706; color: #0b1120; border-color: #fbbf24; font-weight: 700; }
  .btn-sm { flex: initial; padding: 5px 10px; font-size: 0.76rem; border-radius: 7px; }
  .btn-danger { background: #3f151b; color: #fca5a5; border-color: #7f1d1d; }
  .svc-box { margin-top: 10px; padding: 10px 12px; background: #0b1120; border: 1px solid #1e293b; border-radius: 10px; }
  .svc-line { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 7px; font-size: 0.83rem; }
  .svc-line:last-child { margin-bottom: 0; }
  .svc-btns { display: flex; gap: 5px; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; margin-left: 6px; }
  .pill.on { background: #064e3b; color: #6ee7b7; }
  .pill.off { background: #334155; color: #94a3b8; }
  .hint-box { margin-top: 9px; padding: 8px 10px; background: #070b14; border: 1px dashed #334155; border-radius: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.75rem; color: #93c5fd; word-break: break-all; cursor: pointer; }
  .kv { display: grid; grid-template-columns: 130px 1fr; row-gap: 6px; column-gap: 8px; font-size: 0.83rem; }
  .kv .k { color: #94a3b8; }
  .kv .v { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #f1f5f9; word-break: break-all; }
  .field-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-top: 9px; font-size: 0.85rem; color: #cbd5e1; }
  input[type="number"], input[type="text"], select { padding: 5px 8px; border-radius: 8px; border: 1px solid #334155; background: #0b1120; color: #f8fafc; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; }
  input[type="number"] { width: 82px; }
  .usb-dev-list { margin-top: 6px; display: flex; flex-direction: column; gap: 6px; }
  .usb-dev-row { display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 7px 9px; background: #0b1120; border: 1px solid #1e293b; border-radius: 8px; font-size: 0.77rem; }
  .usb-dev-meta { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #e2e8f0; word-break: break-word; }
  .sub-hdr { margin-top: 12px; padding-top: 10px; border-top: 1px solid #1f2937; font-size: 0.78rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: #93c5fd; }
  .console-wrap { display: flex; flex-direction: column; height: calc(100vh - 96px); min-height: 540px; }
  .console-toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 10px; }
  .console-toolbar .controls { display: flex; align-items: center; gap: 10px; font-size: 0.83rem; }
  .console-toolbar button { flex: initial; padding: 6px 12px; font-size: 0.8rem; }
  pre#logBox { flex: 1; margin: 0; padding: 13px; background: #050811; border: 1px solid #1e293b; border-radius: 10px; overflow-y: auto; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem; line-height: 1.46; color: #cbd5e1; white-space: pre-wrap; word-break: break-word; }
  .l-ctap { color: #38bdf8; }
  .l-opensk { color: #a78bfa; }
  .l-touchly { color: #fbbf24; }
  .l-event { color: #34d399; }
  .l-err { color: #f87171; }
</style>
</head>
<body>
<div class="header">
  <h1 id="hdrTitle">FIDOn't Authenticator</h1>
  <div class="badges">
    <span id="confBadge" class="badge warn" style="display:none">CONFORMANCE TEST MODE</span>
    <span id="upBadge" class="badge">Idle</span>
    <span id="ipBadge" class="badge">IP: -</span>
    <span id="hidBadge" class="badge">HID: ?</span>
    <span id="ccidBadge" class="badge">CCID: ?</span>
    <span id="scpBadge" class="badge">SCP: none</span>
    <span id="usbBadge" class="badge">USB: ?</span>
    <span id="gpioBadge" class="badge" style="display:none">GPIO: none</span>
  </div>
</div>

<div class="grid">
  <div>
    <div class="card">
      <h2>FIDO Conformance Test Mode</h2>
      <div class="row" style="margin-top:0">
        <button id="btnConfMode" class="btn-conf" onclick="toggleConformanceMode()">Enable Conformance Test Mode</button>
      </div>
      <div style="margin-top:8px;font-size:0.78rem;color:#94a3b8;line-height:1.4">
        One-click preset for FIDO Conformance Tools over HID &amp; CCID: sets <code>Auto-Approve UP (0ms)</code>, <code>CCID Admin = Allowed</code>, and <code>CCID Policy = Optional</code>. Turning off restores Interactive Touch &amp; CCID Ceremony-Only mode.
      </div>
    </div>

    <div class="card">
      <h2>User Presence (Touch)</h2>
      <div class="row" style="margin-top:0">
        <button class="btn-touch" onclick="post('/api/touch')">Touch (Approve UP)</button>
        <button class="btn-deny" onclick="post('/api/deny')">Deny</button>
      </div>
      <div class="row">
        <button id="modeInteractive" class="btn-sec" onclick="setUpMode('interactive')">Interactive (Web/GPIO)</button>
        <button id="modeAuto" class="btn-sec" onclick="setUpMode('auto')">Auto-Approve UP</button>
      </div>
      <div class="field-row">
        <span>Auto-UP delay (ms):</span>
        <div>
          <input id="autoDelay" type="number" min="0" max="10000" step="50" value="0">
          <button class="btn-sec btn-sm" onclick="saveDelay()">Set</button>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>VirtualHere &amp; USB/IP Transport Controls</h2>
      <div class="row" style="margin-top:0">
        <button id="usbVh" class="btn-sec" onclick="switchUsb('virtualhere')">VirtualHere (:7575)</button>
        <button id="usbIp" class="btn-sec" onclick="switchUsb('usbip')">Direct USB/IP (:3240)</button>
        <button id="usbGadget" class="btn-sec" style="display:none" onclick="switchUsb('gadget')">USB-C Gadget</button>
      </div>
      <div class="field-row" style="margin-top:10px;margin-bottom:2px"><span>USB Interface Profile:</span></div>
      <div class="row" style="margin-top:4px">
        <button id="profComposite" class="btn-sec btn-sm" style="flex:1" onclick="switchProfile('composite')">Composite (HID+CCID)</button>
        <button id="profCcid" class="btn-sec btn-sm" style="flex:1" onclick="switchProfile('ccid')">CCID Only</button>
        <button id="profHid" class="btn-sec btn-sm" style="flex:1" onclick="switchProfile('hid')">HID Only</button>
      </div>
      <div class="field-row" style="margin-top:10px;margin-bottom:2px"><span>CCID Secure Channel Policy:</span></div>
      <div class="row" style="margin-top:4px">
        <button id="polOptional" class="btn-sec btn-sm" style="flex:1" onclick="setCcidPolicy('optional')">Optional</button>
        <button id="polScp" class="btn-sec btn-sm" style="flex:1" onclick="setCcidPolicy('require-scp')">Any SCP</button>
        <button id="polScp11b" class="btn-sec btn-sm" style="flex:1" onclick="setCcidPolicy('require-scp11b')">SCP11b Only</button>
        <button id="polExpPqc" class="btn-sec btn-sm" style="flex:1" onclick="setCcidPolicy('require-exp-pqc')">Exp PQC Only</button>
      </div>
      <div class="field-row" style="margin-top:10px;margin-bottom:2px"><span>CCID Command Scope:</span></div>
      <div class="row" style="margin-top:4px">
        <button id="ccidCeremonyOnly" class="btn-sec btn-sm" style="flex:1" onclick="setCcidAdmin(false)">Ceremony-Only (Default)</button>
        <button id="ccidAllowAdmin" class="btn-sec btn-sm" style="flex:1" onclick="setCcidAdmin(true)">Allow Admin (Reset/PIN/Config)</button>
      </div>
      <div class="svc-box">
        <div class="svc-line">
          <span>VirtualHere <span id="vhPill" class="pill off">OFF</span></span>
          <div class="svc-btns">
            <button class="btn-sec btn-sm" onclick="svc('virtualhere','start')">Start</button>
            <button class="btn-sec btn-sm" onclick="svc('virtualhere','restart')">Restart</button>
            <button class="btn-sec btn-sm" onclick="svc('virtualhere','stop')">Stop</button>
          </div>
        </div>
        <div class="svc-line">
          <span>USB/IP Daemon <span id="usbipPill" class="pill off">OFF</span></span>
          <div class="svc-btns">
            <button class="btn-sec btn-sm" onclick="svc('usbip','start')">Start</button>
            <button class="btn-sec btn-sm" onclick="svc('usbip','restart')">Restart</button>
            <button class="btn-sec btn-sm" onclick="svc('usbip','stop')">Stop</button>
          </div>
        </div>
      </div>
      <div id="connHint" class="hint-box" title="Click to copy connection command" onclick="copyHint()">Connecting...</div>
      <div class="row">
        <button class="btn-sec" onclick="post('/api/power-cycle')">Rebind USB</button>
        <button class="btn-sec" onclick="post('/api/soft-reboot')">Soft Cold-Boot</button>
      </div>
      <div class="row">
        <button class="btn-danger" onclick="confirmReset()">Reset Credentials &amp; PIN (Keep Certs)</button>
      </div>
    </div>

    <div class="card" id="touchlyCard" style="display:none">
      <h2>Physical Authenticator &amp; Touchly Scripts</h2>
      <div style="font-size:0.77rem;color:#94a3b8;line-height:1.4;margin-bottom:8px">
        Configure &amp; drive physical USB authenticators plugged into this Pi (<code id="tlDir">~/touchly</code>): VirtualHere device filter, <code>touch.py</code> capacitive touch waveform, <code>pi_usbmon_capture.py</code>, and <code>uhubctl</code> port power.
      </div>

      <div class="sub-hdr" style="margin-top:6px;padding-top:0;border-top:none">Attached Physical USB Devices</div>
      <div id="tlUsbList" class="usb-dev-list">
        <div class="usb-dev-row"><span class="usb-dev-meta" style="color:#64748b">Scanning USB buses...</span></div>
      </div>

      <div class="sub-hdr">VirtualHere AllowedDevices Filter (<span id="tlVhBadge">18d1</span>)</div>
      <div class="row" style="margin-top:6px">
        <button id="vhAllow1050" class="btn-sec btn-sm" style="flex:1" onclick="setVhAllowed('1050')">YubiKey (1050)</button>
        <button id="vhAllow18d1" class="btn-sec btn-sm" style="flex:1" onclick="setVhAllowed('18d1')">FIDOn't (18d1)</button>
        <button id="vhAllowBoth" class="btn-sec btn-sm" style="flex:1" onclick="setVhAllowed('1050,18d1')">Both</button>
        <button id="vhAllowAll" class="btn-sec btn-sm" style="flex:1" onclick="setVhAllowed('all')">All (*)</button>
      </div>
      <div class="field-row" style="margin-top:6px">
        <span>Custom VID(s):</span>
        <div style="display:flex;gap:6px">
          <input id="tlCustomVid" type="text" style="width:128px" placeholder="e.g. 1050,096e">
          <button class="btn-sec btn-sm" onclick="applyCustomVid()">Apply &amp; Restart VH</button>
        </div>
      </div>

      <div class="sub-hdr">Capacitive Touch Script (<code>touch.py</code>)</div>
      <div class="field-row">
        <span>BCM GPIO Pin (<code>--pin</code>):</span>
        <input id="tlPin" class="tl-inp" type="number" min="0" max="31" step="1" value="21">
      </div>
      <div class="field-row">
        <span>Waveform (<code>--mode</code>):</span>
        <select id="tlMode" class="tl-inp">
          <option value="legacy-chirp">legacy-chirp (Core Band v2)</option>
          <option value="chirp">chirp (Pulse-Matched 4.5-250us)</option>
          <option value="virtual-finger">virtual-finger (OUTPUT LOW Pass 0)</option>
        </select>
      </div>
      <div class="field-row">
        <span>Hold / Interval / Max (s):</span>
        <div style="display:flex;gap:5px">
          <input id="tlHold" class="tl-inp" type="number" min="0.05" max="15" step="0.05" value="1.70" style="width:66px" title="Hold duration (s)">
          <input id="tlInterval" class="tl-inp" type="number" min="0.25" max="15" step="0.05" value="0.45" style="width:66px" title="High-Z release interval (s)">
          <input id="tlMaxDur" class="tl-inp" type="number" min="1" max="120" step="1" value="25.0" style="width:66px" title="Max session duration (s)">
        </div>
      </div>
      <div class="row">
        <button class="btn-sec btn-sm" style="flex:1" onclick="saveTouchlyCfg()">Save Script Config</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/action?cmd=status')">Check GPIO Backend</button>
      </div>
      <div class="row">
        <button class="btn-touch btn-sm" style="flex:1;padding:9px" onclick="post('/api/touchly/action?cmd=touch')">Touch Once</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/action?cmd=repeat')">Repeat Touch</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/action?cmd=release')">Release (High-Z)</button>
      </div>
      <div class="svc-box">
        <div class="svc-line">
          <span><code>touch.py daemon</code> <span id="tlDaemonPill" class="pill off">STOPPED</span></span>
          <div class="svc-btns">
            <button class="btn-sec btn-sm" onclick="post('/api/touchly/daemon?cmd=start')">Start</button>
            <button class="btn-sec btn-sm" onclick="post('/api/touchly/daemon?cmd=arm')" title="Wait in High-Z until usbmon sees UP_NEEDED">ARM</button>
            <button class="btn-sec btn-sm" onclick="post('/api/touchly/daemon?cmd=stop')">Stop</button>
          </div>
        </div>
      </div>

      <div class="sub-hdr">USB Monitor &amp; Capture (<code>pi_usbmon_capture.py</code>)</div>
      <div class="field-row">
        <span>Bus / Min Dev#:</span>
        <div style="display:flex;gap:6px;align-items:center">
          <input id="tlBus" class="tl-inp" type="number" min="0" max="16" step="1" value="0" style="width:60px" title="0 = all buses (/dev/usbmon0)">
          <input id="tlMinDev" class="tl-inp" type="number" min="1" max="127" step="1" value="2" style="width:60px" title="Minimum USB device number">
          <label style="font-size:0.76rem"><input id="tlAllUsb" class="tl-inp" type="checkbox"> All USB</label>
          <label style="font-size:0.76rem"><input id="tlPcap" class="tl-inp" type="checkbox"> .pcap</label>
        </div>
      </div>
      <div class="svc-box">
        <div class="svc-line">
          <span><code>usbmon</code> <span id="tlUsbmonPill" class="pill off">STOPPED</span></span>
          <div class="svc-btns">
            <button class="btn-sec btn-sm" onclick="startUsbmon()">Start</button>
            <button class="btn-sec btn-sm" onclick="post('/api/touchly/usbmon?action=stop')">Stop</button>
            <button id="btnDlCsv" class="btn-sec btn-sm" style="display:none" onclick="window.location='/api/touchly/capture.csv'">CSV</button>
            <button id="btnDlPcap" class="btn-sec btn-sm" style="display:none" onclick="window.location='/api/touchly/capture.pcap'">PCAP</button>
          </div>
        </div>
      </div>

      <div class="sub-hdr">Physical Pi USB Port Power (<code>uhubctl</code>)</div>
      <div class="row">
        <button class="btn-sec btn-sm" style="flex:1.3" onclick="post('/api/touchly/power?action=cycle')">Cycle Ports (2s)</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/power?action=off')">Power Off</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/power?action=on')">Power On</button>
        <button class="btn-sec btn-sm" style="flex:1" onclick="post('/api/touchly/power?action=status')">Status</button>
      </div>
    </div>

    <div class="card" style="margin-bottom:0">
      <h2>Authenticator State Inspector</h2>
      <div class="kv">
        <div class="k">AAGUID</div><div class="v" id="stAaguid">-</div>
        <div class="k">Firmware</div><div class="v" id="stFw">-</div>
        <div class="k">Resident Keys</div><div class="v" id="stRk">-</div>
        <div class="k">Client PIN</div><div class="v" id="stPin">-</div>
        <div class="k">Batch / MTC Cert</div><div class="v" id="stBatch">-</div>
        <div class="k">Enterprise Cert</div><div class="v" id="stEnt">-</div>
        <div class="k">Sig Counter</div><div class="v" id="stCnt">-</div>
        <div class="k">Last Event</div><div class="v" id="stEvent">-</div>
      </div>
      <div style="margin-top:10px;padding:7px 9px;border-radius:8px;background:rgba(245,158,11,0.10);border:1px solid rgba(245,158,11,0.32);color:#fcd34d;font-size:0.73rem;line-height:1.35">
        <strong>Experimental Crypto Notice:</strong> <code>ESB384</code>/<code>ESB512</code> Brainpool signing (hedged RFC 6979 &sect;3.6 + projective/scalar blinding) and <code>EXP-GP-KEM</code> are experimental and pending formal side-channel review.
      </div>
    </div>
  </div>

  <div class="card console-wrap" style="margin-bottom:0">
    <div class="console-toolbar">
      <h2 style="margin:0">Live CTAP &amp; Debug Console</h2>
      <div class="controls">
        <label><input type="checkbox" id="chkDebug" onchange="toggleDebug(this.checked)"> Verbose OpenSK CBOR Debug</label>
        <label><input type="checkbox" id="chkScroll" checked> Auto-scroll</label>
        <button class="btn-sec" onclick="copyLogs()">Copy</button>
        <button class="btn-sec" onclick="clearLogs()">Clear</button>
      </div>
    </div>
    <pre id="logBox"></pre>
  </div>
</div>

<script>
let lastSeq = 0;
let delayEdited = false;
let tlEdited = false;
let lastUsbSig = '';
document.getElementById('autoDelay').addEventListener('focus', () => { delayEdited = true; });
document.getElementById('autoDelay').addEventListener('blur', () => { delayEdited = false; });
for (const el of document.querySelectorAll('.tl-inp')) {
  el.addEventListener('focus', () => { tlEdited = true; });
  el.addEventListener('blur', () => { tlEdited = false; });
}

function colorizeLine(text) {
  const span = document.createElement('div');
  if (text.includes('[ctap]')) span.className = 'l-ctap';
  else if (text.includes('[opensk]')) span.className = 'l-opensk';
  else if (text.includes('[touchly')) span.className = 'l-touchly';
  else if (text.includes('ERR') || text.includes('failed') || text.includes('Error')) span.className = 'l-err';
  else if (text.includes('[event]')) span.className = 'l-event';
  span.textContent = text;
  return span;
}

async function pollStatus() {
  try {
    const r = await fetch('/api/status');
    const s = await r.json();
    const isPortFwd = (location.port === '18080' || s.ip_addr === '10.0.2.15');
    const clientHost = isPortFwd
      ? (location.hostname || '127.0.0.1')
      : ((s.ip_addr && s.ip_addr !== '127.0.0.1') ? s.ip_addr : (location.hostname || '127.0.0.1'));
    const vhPort = '7575';

    document.getElementById('hdrTitle').textContent = `FIDOn't Authenticator — ${s.hostname || 'VM'}`;
    document.getElementById('ipBadge').textContent = isPortFwd
      ? `Host: ${clientHost} (NAT ${s.ip_addr || '10.0.2.15'})`
      : `Host: ${clientHost}`;

    const up = document.getElementById('upBadge');
    up.textContent = s.waiting_for_up ? 'TOUCH REQUIRED' : (s.winking ? 'WINKING' : 'Idle');
    up.className = 'badge' + (s.waiting_for_up ? ' wait' : '');

    const hid = document.getElementById('hidBadge');
    hid.textContent = s.hid_connected ? 'HID: Ready' : 'HID: Disconnected';
    hid.className = 'badge ' + (s.hid_connected ? 'ok' : 'warn');

    const ccid = document.getElementById('ccidBadge');
    ccid.textContent = s.ccid_connected ? 'CCID: Ready' : 'CCID: Inactive';
    ccid.className = 'badge ' + (s.ccid_connected ? 'ok' : '');

    const scp = document.getElementById('scpBadge');
    scp.textContent = `SCP: ${s.active_scp || 'none'}`;
    scp.className = 'badge ' + ((s.active_scp && s.active_scp !== 'none') ? 'ok' : '');

    document.getElementById('usbBadge').textContent = `Mode: ${s.usb_mode}/${s.usb_profile || 'composite'} (${s.usb_udc || 'none'})`;
    const gBadge = document.getElementById('gpioBadge');
    if (s.gpio_button && s.gpio_button !== 'none') {
      gBadge.style.display = '';
      gBadge.textContent = `GPIO: ${s.gpio_button}`;
    } else {
      gBadge.style.display = 'none';
    }

    document.getElementById('usbGadget').style.display = s.gadget_capable ? '' : 'none';
    document.getElementById('modeInteractive').className = 'btn-sec' + (s.up_mode === 'interactive' ? ' active' : '');
    document.getElementById('modeAuto').className = 'btn-sec' + (s.up_mode === 'auto' ? ' active' : '');
    document.getElementById('usbVh').className = 'btn-sec' + (s.usb_mode === 'virtualhere' ? ' active' : '');
    document.getElementById('usbIp').className = 'btn-sec' + (s.usb_mode === 'usbip' ? ' active' : '');
    document.getElementById('usbGadget').className = 'btn-sec' + (s.usb_mode === 'gadget' ? ' active' : '');

    document.getElementById('profComposite').className = 'btn-sec btn-sm' + (s.usb_profile === 'composite' ? ' active' : '');
    document.getElementById('profCcid').className = 'btn-sec btn-sm' + (s.usb_profile === 'ccid' ? ' active' : '');
    document.getElementById('profHid').className = 'btn-sec btn-sm' + (s.usb_profile === 'hid' ? ' active' : '');

    document.getElementById('polOptional').className = 'btn-sec btn-sm' + (s.ccid_policy === 'optional' ? ' active' : '');
    document.getElementById('polScp').className = 'btn-sec btn-sm' + (s.ccid_policy === 'require-scp' ? ' active' : '');
    document.getElementById('polScp11b').className = 'btn-sec btn-sm' + (s.ccid_policy === 'require-scp11b' ? ' active' : '');
    document.getElementById('polExpPqc').className = 'btn-sec btn-sm' + (s.ccid_policy === 'require-exp-pqc' ? ' active' : '');

    document.getElementById('ccidCeremonyOnly').className = 'btn-sec btn-sm' + (!s.ccid_allow_admin ? ' active' : '');
    document.getElementById('ccidAllowAdmin').className = 'btn-sec btn-sm' + (s.ccid_allow_admin ? ' active' : '');

    const confOn = Boolean(s.conformance_mode);
    window.__conformanceMode = confOn;
    document.getElementById('confBadge').style.display = confOn ? '' : 'none';
    const btnConf = document.getElementById('btnConfMode');
    btnConf.className = 'btn-conf' + (confOn ? ' active' : '');
    btnConf.textContent = confOn
      ? 'Conformance Test Mode: ON (Click to Restore Secure Mode)'
      : 'Enable Conformance Test Mode';

    document.getElementById('usbVh').textContent = 'VirtualHere (:7575)';
    const vhPill = document.getElementById('vhPill');
    vhPill.textContent = s.vh_running ? 'RUNNING :7575' : 'STOPPED';
    vhPill.className = 'pill ' + (s.vh_running ? 'on' : 'off');

    const usbipPill = document.getElementById('usbipPill');
    usbipPill.textContent = s.usbipd_running
      ? (s.vhci_loopback ? 'LOOPBACK :3240' : 'EXPORTING :3240')
      : 'STOPPED';
    usbipPill.className = 'pill ' + (s.usbipd_running ? 'on' : 'off');

    const udcName = (s.usb_udc && s.usb_udc !== 'none') ? s.usb_udc : 'usbip-vudc.0';
    const hint = document.getElementById('connHint');
    if (s.usb_mode === 'usbip') {
      hint.textContent = `usbip attach -r ${clientHost} -d ${udcName}`;
    } else if (s.usb_mode === 'virtualhere') {
      hint.textContent = `VirtualHere Server: ${clientHost}:${vhPort} (Right-click USB Servers -> Specify USB Server... -> Add ${clientHost}:${vhPort})`;
    } else {
      hint.textContent = `Direct USB-C Gadget bound to ${udcName}`;
    }

    if (!delayEdited) document.getElementById('autoDelay').value = s.auto_delay_ms;
    document.getElementById('chkDebug').checked = s.debug_enabled;

    const a = s.authenticator;
    document.getElementById('stAaguid').textContent = a.aaguid;
    document.getElementById('stFw').textContent = `v${a.firmware_version} (CTAP 2.3 / 20 algs · ESB exp)`;
    document.getElementById('stRk').textContent = `${a.resident_keys} / ${a.max_resident_keys}`;
    document.getElementById('stPin').textContent = a.pin_set
      ? `Set (retries: ${a.pin_retries_remaining}/${a.max_pin_retries}, minLen: ${a.min_pin_length})`
      : `Not set (minLen: ${a.min_pin_length})`;
    document.getElementById('stBatch').textContent = a.batch_cert_bytes > 0 ? `Provisioned (${a.batch_cert_bytes} B)` : 'Missing';
    document.getElementById('stEnt').textContent = a.enterprise_cert_bytes > 0
      ? `Provisioned (${a.enterprise_cert_bytes} B, ${a.enterprise_enabled ? 'enabled' : 'disabled'})`
      : 'Missing';
    document.getElementById('stCnt').textContent = a.signature_counter;
    document.getElementById('stEvent').textContent = s.last_event;

    const tl = s.touchly;
    const tlCard = document.getElementById('touchlyCard');
    if (tl && tl.available) {
      tlCard.style.display = '';
      document.getElementById('tlDir').textContent = tl.dir || '~/touchly';
      const vhAll = tl.vh_allowed || 'all';
      document.getElementById('tlVhBadge').textContent = vhAll;
      document.getElementById('vhAllow1050').className = 'btn-sec btn-sm' + (vhAll === '1050' ? ' active' : '');
      document.getElementById('vhAllow18d1').className = 'btn-sec btn-sm' + (vhAll === '18d1' ? ' active' : '');
      document.getElementById('vhAllowBoth').className = 'btn-sec btn-sm' + (vhAll === '1050,18d1' || vhAll === '18d1,1050' ? ' active' : '');
      document.getElementById('vhAllowAll').className = 'btn-sec btn-sm' + (vhAll === 'all' ? ' active' : '');

      if (!tlEdited && tl.config) {
        document.getElementById('tlPin').value = tl.config.pin;
        document.getElementById('tlMode').value = tl.config.mode;
        document.getElementById('tlHold').value = Number(tl.config.hold_sec).toFixed(2);
        document.getElementById('tlInterval').value = Number(tl.config.interval_sec).toFixed(2);
        document.getElementById('tlMaxDur').value = Number(tl.config.max_duration_sec).toFixed(1);
        document.getElementById('tlBus').value = tl.config.usbmon_bus;
        document.getElementById('tlMinDev').value = tl.config.usbmon_min_devnum;
        document.getElementById('tlAllUsb').checked = Boolean(tl.config.usbmon_all_usb);
        document.getElementById('tlPcap').checked = Boolean(tl.config.usbmon_pcap);
      }

      const dPill = document.getElementById('tlDaemonPill');
      if (tl.daemon_running) {
        dPill.textContent = tl.daemon_ready ? `READY (${tl.daemon_backend})` : 'STARTING';
        dPill.className = 'pill on';
      } else if (tl.external_daemon) {
        dPill.textContent = 'EXTERNAL (SSH)';
        dPill.className = 'pill on';
      } else {
        dPill.textContent = 'STOPPED';
        dPill.className = 'pill off';
      }

      const uPill = document.getElementById('tlUsbmonPill');
      uPill.textContent = tl.usbmon_running ? 'CAPTURING' : 'STOPPED';
      uPill.className = 'pill ' + (tl.usbmon_running ? 'on' : 'off');

      const btnCsv = document.getElementById('btnDlCsv');
      if (tl.csv_bytes > 0) {
        btnCsv.style.display = '';
        btnCsv.textContent = `CSV (${Math.max(1, Math.round(tl.csv_bytes / 1024))}K)`;
      } else {
        btnCsv.style.display = 'none';
      }
      const btnPcap = document.getElementById('btnDlPcap');
      if (tl.pcap_bytes > 0) {
        btnPcap.style.display = '';
        btnPcap.textContent = `PCAP (${Math.max(1, Math.round(tl.pcap_bytes / 1024))}K)`;
      } else {
        btnPcap.style.display = 'none';
      }

      const devs = tl.usb_devices || [];
      const sig = JSON.stringify(devs);
      if (sig !== lastUsbSig) {
        lastUsbSig = sig;
        const listEl = document.getElementById('tlUsbList');
        listEl.innerHTML = '';
        if (devs.length === 0) {
          const empty = document.createElement('div');
          empty.className = 'usb-dev-row';
          empty.innerHTML = '<span class="usb-dev-meta" style="color:#64748b">No external physical USB devices plugged in</span>';
          listEl.appendChild(empty);
        } else {
          for (const d of devs) {
            const row = document.createElement('div');
            row.className = 'usb-dev-row';
            const meta = document.createElement('span');
            meta.className = 'usb-dev-meta';
            const label = [d.manufacturer, d.product].filter(Boolean).join(' ') || 'USB Device';
            meta.textContent = `Bus ${d.bus} Dev ${d.dev} • ${d.vid}:${d.pid} • ${label}`;
            const btns = document.createElement('div');
            btns.className = 'svc-btns';
            const bVh = document.createElement('button');
            bVh.className = 'btn-sec btn-sm';
            bVh.textContent = 'Share VH';
            bVh.title = `Set VirtualHere AllowedDevices=${d.vid}`;
            bVh.onclick = () => setVhAllowed(d.vid);
            const bMon = document.createElement('button');
            bMon.className = 'btn-sec btn-sm';
            bMon.textContent = 'Use Bus';
            bMon.title = `Target Bus ${d.bus}, Dev >= ${d.dev} in usbmon`;
            bMon.onclick = () => selectUsbmonTarget(d.bus, d.dev);
            btns.appendChild(bVh);
            btns.appendChild(bMon);
            row.appendChild(meta);
            row.appendChild(btns);
            listEl.appendChild(row);
          }
        }
      }
    } else {
      tlCard.style.display = 'none';
    }
  } catch (_) {}
}

async function pollLogs() {
  try {
    const r = await fetch('/api/logs?since=' + lastSeq);
    const data = await r.json();
    if (data.lines && data.lines.length > 0) {
      const box = document.getElementById('logBox');
      for (const item of data.lines) {
        box.appendChild(colorizeLine(item.text));
        lastSeq = item.seq;
      }
      while (box.childNodes.length > 500) box.removeChild(box.firstChild);
      if (document.getElementById('chkScroll').checked) {
        box.scrollTop = box.scrollHeight;
      }
    }
  } catch (_) {}
}

async function post(url) {
  const r = await fetch(url, { method: 'POST' });
  if (!r.ok) {
    try {
      const j = await r.json();
      if (j.error) alert(j.error);
    } catch (_) {}
  }
  pollStatus();
  pollLogs();
}
function setUpMode(m) { post('/api/mode?up=' + m); }
function saveDelay() {
  const v = document.getElementById('autoDelay').value || '0';
  post('/api/config?auto_delay_ms=' + encodeURIComponent(v));
}
function toggleDebug(on) { post('/api/debug?enable=' + (on ? 'true' : 'false')); }
async function switchUsb(mode) {
  await post('/api/usb-mode?mode=' + mode);
}
async function switchProfile(profile) {
  await post('/api/usb-profile?profile=' + encodeURIComponent(profile));
}
async function setCcidPolicy(policy) {
  await post('/api/ccid-security?policy=' + encodeURIComponent(policy));
}
async function setCcidAdmin(allow) {
  await post('/api/ccid-admin?allow=' + (allow ? 'true' : 'false'));
}
async function toggleConformanceMode() {
  const next = !Boolean(window.__conformanceMode);
  await post('/api/conformance-mode?enable=' + (next ? 'true' : 'false'));
}
async function svc(target, action) {
  await post(`/api/service?target=${encodeURIComponent(target)}&action=${encodeURIComponent(action)}`);
}
async function confirmReset() {
  if (!confirm('Reset all stored credentials, PIN, and largeBlobs (provisioned AAGUID & certificates are preserved)?')) return;
  await post('/api/factory-reset');
}
async function clearLogs() {
  await fetch('/api/logs/clear', { method: 'POST' });
  document.getElementById('logBox').innerHTML = '';
}
function copyLogs() {
  navigator.clipboard.writeText(document.getElementById('logBox').innerText);
}
function copyHint() {
  navigator.clipboard.writeText(document.getElementById('connHint').textContent);
}
function buildTouchlyQuery() {
  const q = new URLSearchParams({
    pin: document.getElementById('tlPin').value || '21',
    mode: document.getElementById('tlMode').value || 'legacy-chirp',
    hold_sec: document.getElementById('tlHold').value || '1.70',
    interval_sec: document.getElementById('tlInterval').value || '0.45',
    max_duration_sec: document.getElementById('tlMaxDur').value || '25.0',
    usbmon_bus: document.getElementById('tlBus').value || '0',
    usbmon_min_devnum: document.getElementById('tlMinDev').value || '2',
    usbmon_all_usb: document.getElementById('tlAllUsb').checked ? '1' : '0',
    usbmon_pcap: document.getElementById('tlPcap').checked ? '1' : '0',
  });
  return q.toString();
}
async function saveTouchlyCfg() {
  await post('/api/touchly/config?' + buildTouchlyQuery());
}
async function startUsbmon() {
  await fetch('/api/touchly/config?' + buildTouchlyQuery(), { method: 'POST' });
  await post('/api/touchly/usbmon?action=start');
}
async function selectUsbmonTarget(bus, dev) {
  document.getElementById('tlBus').value = String(bus);
  document.getElementById('tlMinDev').value = String(dev);
  await saveTouchlyCfg();
}
async function setVhAllowed(vids) {
  await post('/api/touchly/vh-devices?vids=' + encodeURIComponent(vids));
}
async function applyCustomVid() {
  const v = document.getElementById('tlCustomVid').value.trim();
  if (!v) return;
  await setVhAllowed(v);
}

pollStatus();
pollLogs();
setInterval(pollStatus, 600);
setInterval(pollLogs, 400);
</script>
</body>
</html>
"#;
