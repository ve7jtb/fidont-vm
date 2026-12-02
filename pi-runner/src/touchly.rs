//! Physical Authenticator & Touchly (`touch.py`, `pi_usbmon_capture.py`, `power` / `uhubctl`,
//! `lsusb` discovery, and VirtualHere `AllowedDevices`) management for Raspberry Pi test rigs.

use crate::control::{json_escape, ControlState};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SYSTEM_ENV_PATH: &str = "/etc/default/touchly";
const USBMON_PIDFILE: &str = "/run/touchly_web_usbmon.pid";
const CAPTURE_DIR: &str = "/tmp/touchly_captures";
const VH_DEFAULT_CFG: &str = "/usr/local/etc/virtualhere/config.ini";

#[derive(Clone, Debug)]
pub struct TouchlyConfig {
    pub pin: u8,
    pub mode: String,
    pub hold_sec: f64,
    pub interval_sec: f64,
    pub max_duration_sec: f64,
    pub usbmon_bus: u16,
    pub usbmon_min_devnum: u16,
    pub usbmon_all_usb: bool,
    pub usbmon_pcap: bool,
}

impl Default for TouchlyConfig {
    fn default() -> Self {
        Self {
            pin: 21,
            mode: "chirp".to_string(),
            hold_sec: 1.70,
            interval_sec: 0.45,
            max_duration_sec: 25.0,
            usbmon_bus: 0,
            usbmon_min_devnum: 2,
            usbmon_all_usb: false,
            usbmon_pcap: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PhysicalUsbDevice {
    pub bus: u16,
    pub dev: u16,
    pub vid: String,
    pub pid: String,
    pub manufacturer: String,
    pub product: String,
    pub serial: String,
}

struct DaemonHandle {
    child: Child,
    stdin: ChildStdin,
    active_session: Option<String>,
}

struct DaemonStatus {
    running: bool,
    ready: bool,
    backend: String,
    profile: String,
    last_result: String,
}

impl Default for DaemonStatus {
    fn default() -> Self {
        Self {
            running: false,
            ready: false,
            backend: "idle".to_string(),
            profile: "-".to_string(),
            last_result: "none".to_string(),
        }
    }
}

pub struct TouchlyManager {
    touchly_dir: Option<PathBuf>,
    vh_cfg_path: PathBuf,
    gadget_script: PathBuf,
    config: Mutex<TouchlyConfig>,
    daemon: Mutex<Option<DaemonHandle>>,
    daemon_status: Arc<Mutex<DaemonStatus>>,
    active_oneshot_pid: Mutex<Option<u32>>,
    last_capture_prefix: Mutex<Option<PathBuf>>,
    last_diag: Mutex<String>,
    session_seq: AtomicU64,
}

impl TouchlyManager {
    pub fn new(explicit_dir: Option<PathBuf>, gadget_script: PathBuf) -> Self {
        let touchly_dir = detect_touchly_dir(explicit_dir);
        let vh_cfg_path = PathBuf::from(
            std::env::var("FIDONT_VH_CFG").unwrap_or_else(|_| VH_DEFAULT_CFG.to_string()),
        );
        let mut cfg = TouchlyConfig::default();
        if let Some(ref dir) = touchly_dir {
            load_config_file(&dir.join("touchly.env"), &mut cfg);
        }
        load_config_file(Path::new(SYSTEM_ENV_PATH), &mut cfg);

        Self {
            touchly_dir,
            vh_cfg_path,
            gadget_script,
            config: Mutex::new(cfg),
            daemon: Mutex::new(None),
            daemon_status: Arc::new(Mutex::new(DaemonStatus::default())),
            active_oneshot_pid: Mutex::new(None),
            last_capture_prefix: Mutex::new(find_latest_capture_prefix()),
            last_diag: Mutex::new(String::new()),
            session_seq: AtomicU64::new(1),
        }
    }

    pub fn is_available(&self) -> bool {
        self.touchly_dir
            .as_ref()
            .is_some_and(|d| d.join("touch.py").is_file())
    }

    fn require_dir(&self) -> Result<PathBuf, String> {
        match &self.touchly_dir {
            Some(d) if d.join("touch.py").is_file() => Ok(d.clone()),
            Some(d) => Err(format!("touch.py not found in {}", d.display())),
            None => Err("Touchly scripts directory not found on this host".to_string()),
        }
    }

    pub fn update_config(
        &self,
        params: &[(String, String)],
        control: &Arc<ControlState>,
    ) -> Result<String, String> {
        let mut cfg = self.config.lock().unwrap().clone();
        for (k, v) in params {
            match k.as_str() {
                "pin" => {
                    let p: u8 = v.parse().map_err(|_| "pin must be 0..31".to_string())?;
                    if p > 31 {
                        return Err("BCM GPIO pin must be between 0 and 31".to_string());
                    }
                    cfg.pin = p;
                }
                "mode" => {
                    if !matches!(v.as_str(), "chirp" | "virtual-finger" | "legacy-chirp") {
                        return Err(
                            "mode must be 'chirp', 'virtual-finger', or 'legacy-chirp'".to_string()
                        );
                    }
                    cfg.mode = v.clone();
                }
                "hold_sec" => {
                    let h: f64 = v.parse().map_err(|_| "invalid hold_sec".to_string())?;
                    if !(0.05..=15.0).contains(&h) {
                        return Err("hold_sec must be between 0.05 and 15.0".to_string());
                    }
                    cfg.hold_sec = h;
                }
                "interval_sec" => {
                    let iv: f64 = v.parse().map_err(|_| "invalid interval_sec".to_string())?;
                    if !(0.25..=15.0).contains(&iv) {
                        return Err("interval_sec must be between 0.25 and 15.0".to_string());
                    }
                    cfg.interval_sec = iv;
                }
                "max_duration_sec" => {
                    let md: f64 = v
                        .parse()
                        .map_err(|_| "invalid max_duration_sec".to_string())?;
                    if !(1.0..=120.0).contains(&md) {
                        return Err("max_duration_sec must be between 1.0 and 120.0".to_string());
                    }
                    cfg.max_duration_sec = md;
                }
                "usbmon_bus" => {
                    let b: u16 = v.parse().map_err(|_| "invalid usbmon_bus".to_string())?;
                    if b > 16 {
                        return Err("usbmon_bus must be 0..16".to_string());
                    }
                    cfg.usbmon_bus = b;
                }
                "usbmon_min_devnum" => {
                    let d: u16 = v
                        .parse()
                        .map_err(|_| "invalid usbmon_min_devnum".to_string())?;
                    if !(1..=127).contains(&d) {
                        return Err("usbmon_min_devnum must be 1..127".to_string());
                    }
                    cfg.usbmon_min_devnum = d;
                }
                "usbmon_all_usb" => {
                    cfg.usbmon_all_usb = matches!(v.as_str(), "1" | "true" | "on" | "yes");
                }
                "usbmon_pcap" => {
                    cfg.usbmon_pcap = matches!(v.as_str(), "1" | "true" | "on" | "yes");
                }
                _ => {}
            }
        }

        let content = format!(
            "# Touchly Physical Authenticator Test Configuration (managed via FIDOn't Web Console)\n\
             YUBIKEY_TOUCH_PIN={}\n\
             YUBIKEY_TOUCH_MODE={}\n\
             YUBIKEY_TOUCH_HOLD={:.2}\n\
             YUBIKEY_TOUCH_INTERVAL={:.2}\n\
             YUBIKEY_TOUCH_MAX_DURATION={:.1}\n\
             TOUCHLY_USBMON_BUS={}\n\
             TOUCHLY_USBMON_MIN_DEVNUM={}\n\
             TOUCHLY_USBMON_ALL_USB={}\n\
             TOUCHLY_USBMON_PCAP={}\n",
            cfg.pin,
            cfg.mode,
            cfg.hold_sec,
            cfg.interval_sec,
            cfg.max_duration_sec,
            cfg.usbmon_bus,
            cfg.usbmon_min_devnum,
            if cfg.usbmon_all_usb { 1 } else { 0 },
            if cfg.usbmon_pcap { 1 } else { 0 },
        );

        let _ = write_world_readable(Path::new(SYSTEM_ENV_PATH), &content);
        if let Some(ref dir) = self.touchly_dir {
            let _ = write_world_readable(&dir.join("touchly.env"), &content);
        }

        let summary = format!(
            "Saved Touchly config: pin=BCM{}, mode={}, hold={:.2}s, interval={:.2}s, max={:.1}s, usbmon=bus{}/dev>={}",
            cfg.pin,
            cfg.mode,
            cfg.hold_sec,
            cfg.interval_sec,
            cfg.max_duration_sec,
            cfg.usbmon_bus,
            cfg.usbmon_min_devnum
        );
        *self.config.lock().unwrap() = cfg;
        control.record_event(&summary);

        // If the managed touch.py daemon is currently running, restart it so new flags take effect immediately
        let was_running = self.is_daemon_alive();
        if was_running {
            let _ = self.stop_daemon(control);
            let _ = self.start_daemon(control);
        }
        Ok(summary)
    }

    pub fn set_vh_allowed_devices(
        &self,
        raw_vids: &str,
        control: &ControlState,
    ) -> Result<String, String> {
        let cleaned = raw_vids.trim().to_ascii_lowercase();
        let allow_all = cleaned == "*" || cleaned == "all" || cleaned.is_empty();
        let mut normalized_vids: Vec<String> = Vec::new();
        if !allow_all {
            for part in cleaned.split(',') {
                let p = part.trim().trim_start_matches("0x");
                if p.is_empty() {
                    continue;
                }
                if p.len() != 4 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "Invalid USB Vendor ID '{p}' (expected 4 hex digits like '1050' or '18d1', comma-separated, or 'all')"
                    ));
                }
                if !normalized_vids.iter().any(|x| x == p) {
                    normalized_vids.push(p.to_string());
                }
            }
            if normalized_vids.is_empty() {
                return Err("Specify at least one 4-digit hex Vendor ID or 'all'".to_string());
            }
        }
        let vids_str = normalized_vids.join(",");

        // VirtualHere overwrites config.ini on shutdown if modified while running; stop first.
        let _ = Command::new(&self.gadget_script).arg("vh-stop").output();

        let existing = fs::read_to_string(&self.vh_cfg_path).unwrap_or_else(|_| {
            let host = fs::read_to_string("/etc/hostname")
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "pi".to_string());
            format!("ServerName=FIDOnt ({host})\nUseAVAHI=1\n")
        });

        let mut kept: Vec<String> = existing
            .lines()
            .filter(|l| !l.trim_start().starts_with("AllowedDevices="))
            .map(|l| l.to_string())
            .collect();

        if !allow_all {
            // Insert right after ServerName= if present, else append
            if let Some(idx) = kept.iter().position(|l| l.starts_with("ServerName=")) {
                kept.insert(idx + 1, format!("AllowedDevices={vids_str}"));
            } else {
                kept.insert(0, format!("AllowedDevices={vids_str}"));
            }
        }

        if let Some(parent) = self.vh_cfg_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&self.vh_cfg_path, kept.join("\n") + "\n")
            .map_err(|e| format!("Failed writing {}: {e}", self.vh_cfg_path.display()))?;

        // If switching VirtualHere exclusively to a physical key (not 18d1), detach vhci loopback if active
        // so VirtualHere's 1-device unlicensed slot is never contended, and restart vhusbd.
        let start_out = Command::new(&self.gadget_script)
            .arg("vh-start")
            .output()
            .map_err(|e| format!("Failed restarting VirtualHere: {e}"))?;
        if !start_out.status.success() {
            let err = String::from_utf8_lossy(&start_out.stderr).trim().to_string();
            return Err(format!("VirtualHere restart failed: {err}"));
        }

        let label = if allow_all {
            "all".to_string()
        } else {
            vids_str
        };
        let msg = format!("VirtualHere AllowedDevices set to '{label}' and server restarted");
        control.record_event(&msg);
        Ok(msg)
    }

    fn is_daemon_alive(&self) -> bool {
        let mut guard = self.daemon.lock().unwrap();
        if let Some(ref mut h) = *guard {
            match h.child.try_wait() {
                Ok(None) => return true,
                _ => {
                    *guard = None;
                    let mut st = self.daemon_status.lock().unwrap();
                    st.running = false;
                    st.ready = false;
                }
            }
        }
        false
    }

    pub fn start_daemon(&self, control: &Arc<ControlState>) -> Result<String, String> {
        let dir = self.require_dir()?;
        if self.is_daemon_alive() {
            return Ok("touch.py daemon already running".to_string());
        }
        self.stop_oneshot_if_running();

        let cfg = self.config.lock().unwrap().clone();
        let mut cmd = Command::new("python3");
        cmd.current_dir(&dir)
            .arg(dir.join("touch.py"))
            .arg("daemon")
            .args(["--pin", &cfg.pin.to_string()])
            .args(["--mode", &cfg.mode])
            .args(["--hold", &format!("{:.2}", cfg.hold_sec)])
            .args(["--interval", &format!("{:.2}", cfg.interval_sec)])
            .args(["--max-duration", &format!("{:.1}", cfg.max_duration_sec)])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn touch.py daemon: {e}"))?;
        let stdin = child.stdin.take().ok_or("Failed to open daemon stdin")?;
        let stdout = child.stdout.take().ok_or("Failed to open daemon stdout")?;
        let stderr = child.stderr.take().ok_or("Failed to open daemon stderr")?;

        {
            let mut st = self.daemon_status.lock().unwrap();
            st.running = true;
            st.ready = false;
            st.backend = "starting".to_string();
        }

        let st_clone = Arc::clone(&self.daemon_status);
        let ctrl_out = Arc::clone(control);
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                ctrl_out.push_log(format!("[touchly] {trimmed}"));
                let mut st = st_clone.lock().unwrap();
                if trimmed.starts_with("READY") {
                    st.ready = true;
                    st.backend = extract_kv_token(trimmed, "backend").unwrap_or_else(|| "ready".to_string());
                    st.profile = extract_kv_token(trimmed, "profile").unwrap_or_else(|| "-".to_string());
                } else if trimmed.starts_with("DONE") {
                    st.last_result = trimmed.to_string();
                }
            }
            let mut st = st_clone.lock().unwrap();
            st.running = false;
            st.ready = false;
        });

        let ctrl_err = Arc::clone(control);
        thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    ctrl_err.push_log(format!("[touchly] {trimmed}"));
                }
            }
        });

        *self.daemon.lock().unwrap() = Some(DaemonHandle {
            child,
            stdin,
            active_session: None,
        });

        // Wait briefly for READY so callers (like ARM) can send immediately
        for _ in 0..30 {
            if self.daemon_status.lock().unwrap().ready {
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }

        control.record_event(&format!(
            "touch.py daemon started (BCM{}, mode={})",
            cfg.pin, cfg.mode
        ));
        Ok("touch.py daemon started".to_string())
    }

    pub fn stop_daemon(&self, control: &ControlState) -> Result<String, String> {
        let mut guard = self.daemon.lock().unwrap();
        if let Some(mut h) = guard.take() {
            let _ = h.stdin.write_all(b"QUIT\n");
            let _ = h.stdin.flush();
            for _ in 0..15 {
                if let Ok(Some(_)) = h.child.try_wait() {
                    break;
                }
                thread::sleep(Duration::from_millis(40));
            }
            let _ = h.child.kill();
            let _ = h.child.wait();
        }
        let mut st = self.daemon_status.lock().unwrap();
        st.running = false;
        st.ready = false;
        control.record_event("touch.py daemon stopped (GPIO released to High-Z)");
        Ok("touch.py daemon stopped".to_string())
    }

    pub fn send_daemon_cmd(
        &self,
        verb: &str,
        dev_filter: Option<&str>,
        control: &Arc<ControlState>,
    ) -> Result<String, String> {
        if !self.is_daemon_alive() {
            self.start_daemon(control)?;
        }
        let cfg = self.config.lock().unwrap().clone();
        let mut guard = self.daemon.lock().unwrap();
        let h = guard.as_mut().ok_or("touch.py daemon is not running")?;

        let line = match verb {
            "arm" => {
                let seq = self.session_seq.fetch_add(1, Ordering::Relaxed);
                let sid = format!("web-{seq}");
                h.active_session = Some(sid.clone());
                let req_dl = cfg.max_duration_sec + 30.0;
                let suffix = dev_filter
                    .filter(|s| !s.is_empty())
                    .map(|s| format!(" {s}"))
                    .unwrap_or_default();
                format!(
                    "ARM {sid} {:.1} arm_timeout=30.0 req_deadline={:.1}{suffix}\n",
                    cfg.max_duration_sec, req_dl
                )
            }
            "start" => {
                let seq = self.session_seq.fetch_add(1, Ordering::Relaxed);
                let sid = format!("web-{seq}");
                h.active_session = Some(sid.clone());
                format!("START {sid} {:.1}\n", cfg.max_duration_sec)
            }
            "stop" => {
                if let Some(sid) = h.active_session.take() {
                    format!("STOP {sid}\n")
                } else {
                    return Ok("No active touch session".to_string());
                }
            }
            _ => return Err("Unsupported daemon command".to_string()),
        };

        h.stdin
            .write_all(line.as_bytes())
            .and_then(|_| h.stdin.flush())
            .map_err(|e| format!("Failed writing to touch.py daemon: {e}"))?;
        let trimmed = line.trim().to_string();
        control.record_event(&format!("touch.py daemon <- {trimmed}"));
        Ok(trimmed)
    }

    fn stop_oneshot_if_running(&self) {
        if let Some(pid) = self.active_oneshot_pid.lock().unwrap().take() {
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
            thread::sleep(Duration::from_millis(80));
        }
    }

    pub fn run_touch_action(
        self: &Arc<Self>,
        action: &str,
        control: &Arc<ControlState>,
    ) -> Result<String, String> {
        let dir = self.require_dir()?;
        let cfg = self.config.lock().unwrap().clone();

        match action {
            "status" => {
                // Can only query GPIO status directly when daemon isn't holding /dev/gpiomem flock
                if self.is_daemon_alive() {
                    let st = self.daemon_status.lock().unwrap();
                    let msg = format!(
                        "Daemon active: backend={} profile={} last={}",
                        st.backend, st.profile, st.last_result
                    );
                    *self.last_diag.lock().unwrap() = msg.clone();
                    control.push_log(format!("[touchly] {msg}"));
                    return Ok(msg);
                }
                let out = Command::new("python3")
                    .current_dir(&dir)
                    .arg(dir.join("touch.py"))
                    .arg("status")
                    .args(["--pin", &cfg.pin.to_string()])
                    .args(["--mode", &cfg.mode])
                    .args(["--hold", &format!("{:.2}", cfg.hold_sec)])
                    .args(["--interval", &format!("{:.2}", cfg.interval_sec)])
                    .args(["--max-duration", &format!("{:.1}", cfg.max_duration_sec)])
                    .output()
                    .map_err(|e| format!("touch.py status failed: {e}"))?;
                let txt = combine_output(&out);
                *self.last_diag.lock().unwrap() = txt.clone();
                control.push_log(format!("[touchly] {txt}"));
                if out.status.success() {
                    Ok(txt)
                } else {
                    Err(txt)
                }
            }
            "release" => {
                if self.is_daemon_alive() {
                    return self.send_daemon_cmd("stop", None, control);
                }
                self.stop_oneshot_if_running();
                let out = Command::new("python3")
                    .current_dir(&dir)
                    .arg(dir.join("touch.py"))
                    .arg("release")
                    .args(["--pin", &cfg.pin.to_string()])
                    .output()
                    .map_err(|e| format!("touch.py release failed: {e}"))?;
                let txt = combine_output(&out);
                control.record_event(&format!("Physical touch pin BCM{} released (High-Z)", cfg.pin));
                if out.status.success() {
                    Ok(if txt.is_empty() { "released".to_string() } else { txt })
                } else {
                    Err(txt)
                }
            }
            "touch" | "repeat" => {
                if self.is_daemon_alive() {
                    return self.send_daemon_cmd("start", None, control);
                }
                self.stop_oneshot_if_running();
                let act = action.to_string();
                let mgr = Arc::clone(self);
                let ctrl = Arc::clone(control);
                ctrl.record_event(&format!(
                    "Running physical touch.py {act} (BCM{}, mode={})...",
                    cfg.pin, cfg.mode
                ));
                thread::spawn(move || {
                    let child_res = Command::new("python3")
                        .current_dir(&dir)
                        .arg(dir.join("touch.py"))
                        .arg(&act)
                        .args(["--pin", &cfg.pin.to_string()])
                        .args(["--mode", &cfg.mode])
                        .args(["--hold", &format!("{:.2}", cfg.hold_sec)])
                        .args(["--interval", &format!("{:.2}", cfg.interval_sec)])
                        .args(["--max-duration", &format!("{:.1}", cfg.max_duration_sec)])
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn();
                    match child_res {
                        Ok(child) => {
                            *mgr.active_oneshot_pid.lock().unwrap() = Some(child.id());
                            if let Ok(out) = child.wait_with_output() {
                                *mgr.active_oneshot_pid.lock().unwrap() = None;
                                let txt = combine_output(&out);
                                if !txt.is_empty() {
                                    ctrl.push_log(format!("[touchly] {txt}"));
                                }
                                if out.status.success() {
                                    ctrl.record_event(&format!(
                                        "Physical touch.py {act} finished (BCM{} High-Z)",
                                        cfg.pin
                                    ));
                                } else {
                                    ctrl.push_log(format!(
                                        "[touchly] touch.py {act} exited with {}",
                                        out.status
                                    ));
                                }
                            }
                        }
                        Err(e) => ctrl.push_log(format!("[touchly] Failed spawning touch.py: {e}")),
                    }
                });
                Ok(format!("Started touch.py {action}"))
            }
            _ => Err("Expected action=touch|repeat|release|status".to_string()),
        }
    }

    pub fn control_usbmon(
        &self,
        action: &str,
        control: &ControlState,
    ) -> Result<String, String> {
        let dir = self.require_dir()?;
        let script = dir.join("pi_usbmon_capture.py");
        if !script.is_file() {
            return Err(format!("pi_usbmon_capture.py not found in {}", dir.display()));
        }

        match action {
            "stop" => {
                stop_usbmon_processes();
                control.record_event("pi_usbmon_capture.py stopped");
                Ok("usbmon capture stopped".to_string())
            }
            "start" | "restart" => {
                stop_usbmon_processes();
                let _ = Command::new("modprobe").arg("usbmon").output();
                let _ = fs::create_dir_all(CAPTURE_DIR);
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let prefix = PathBuf::from(CAPTURE_DIR).join(format!("usbmon_{ts}"));
                let cfg = self.config.lock().unwrap().clone();

                let mut cmd = Command::new("python3");
                cmd.current_dir(&dir)
                    .arg(&script)
                    .arg("-d")
                    .args(["--bus", &cfg.usbmon_bus.to_string()])
                    .args(["--min-devnum", &cfg.usbmon_min_devnum.to_string()])
                    .args(["-o", &prefix.to_string_lossy()])
                    .args(["--pidfile", USBMON_PIDFILE]);
                if cfg.usbmon_all_usb {
                    cmd.arg("--all-usb");
                } else {
                    cmd.arg("--hid-only");
                }
                if cfg.usbmon_pcap {
                    cmd.arg("--pcap");
                } else {
                    cmd.arg("--no-pcap");
                }

                let out = cmd
                    .output()
                    .map_err(|e| format!("Failed starting pi_usbmon_capture.py: {e}"))?;
                let txt = combine_output(&out);
                if !out.status.success() {
                    return Err(format!("pi_usbmon_capture.py failed: {txt}"));
                }
                *self.last_capture_prefix.lock().unwrap() = Some(prefix.clone());
                let msg = format!(
                    "usbmon capture started (bus={}, dev>={}, prefix={})",
                    cfg.usbmon_bus,
                    cfg.usbmon_min_devnum,
                    prefix.display()
                );
                control.record_event(&msg);
                Ok(msg)
            }
            _ => Err("Expected action=start|stop|restart".to_string()),
        }
    }

    pub fn control_usb_power(
        self: &Arc<Self>,
        action: &str,
        control: &Arc<ControlState>,
    ) -> Result<String, String> {
        if !matches!(action, "status" | "cycle" | "off" | "on") {
            return Err("Expected action=status|cycle|off|on".to_string());
        }
        let dir = self.require_dir()?;
        let power_script = dir.join("power");
        if !power_script.is_file() {
            return Err(format!("power script not found in {}", dir.display()));
        }
        let cfg = self.config.lock().unwrap().clone();

        if action == "status" {
            let out = Command::new(&power_script)
                .current_dir(&dir)
                .arg("status")
                .output()
                .map_err(|e| format!("power status failed: {e}"))?;
            let txt = combine_output(&out);
            control.push_log(format!("[touchly-power] {txt}"));
            return if out.status.success() { Ok(txt) } else { Err(txt) };
        }

        // Release Touchly /dev/gpiomem lock before mutating USB hub VBUS
        let was_daemon = self.is_daemon_alive();
        if was_daemon {
            let _ = self.stop_daemon(control);
        }
        self.stop_oneshot_if_running();

        let act = action.to_string();
        let mgr = Arc::clone(self);
        let ctrl = Arc::clone(control);
        ctrl.record_event(&format!("Executing physical Pi USB port power '{act}'..."));
        thread::spawn(move || {
            let res = Command::new(&power_script)
                .current_dir(&dir)
                .arg(&act)
                .args(["--pin", &cfg.pin.to_string()])
                .output();
            match res {
                Ok(out) => {
                    let txt = combine_output(&out);
                    if !txt.is_empty() {
                        ctrl.push_log(format!("[touchly-power] {txt}"));
                    }
                    if out.status.success() {
                        ctrl.record_event(&format!("Physical USB port power '{act}' completed"));
                    } else {
                        ctrl.push_log(format!(
                            "[touchly-power] power {act} failed ({})",
                            out.status
                        ));
                    }
                }
                Err(e) => ctrl.push_log(format!("[touchly-power] error running power {act}: {e}")),
            }
            if was_daemon && act != "off" {
                let _ = mgr.start_daemon(&ctrl);
            }
        });

        Ok(format!("Initiated physical USB port power '{action}'"))
    }

    pub fn read_capture_file(&self, ext: &str) -> Result<(String, Vec<u8>), String> {
        let prefix = self
            .last_capture_prefix
            .lock()
            .unwrap()
            .clone()
            .or_else(find_latest_capture_prefix)
            .ok_or_else(|| "No usbmon capture files found yet".to_string())?;
        let path = PathBuf::from(format!("{}.{ext}", prefix.display()));
        if !path.is_file() {
            return Err(format!("Capture file not found: {}", path.display()));
        }
        let data = fs::read(&path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        let fname = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("usbmon_capture.{ext}"));
        Ok((fname, data))
    }

    pub fn status_json(&self) -> String {
        if !self.is_available() {
            return "{\"available\":false}".to_string();
        }
        let _ = self.is_daemon_alive();
        let cfg = self.config.lock().unwrap().clone();
        let ds = self.daemon_status.lock().unwrap();
        let (usbmon_running, external_touch_daemon) = detect_touchly_processes();
        let vh_allowed = read_vh_allowed_devices(&self.vh_cfg_path);
        let devices = list_physical_usb_devices();
        let prefix_opt = self
            .last_capture_prefix
            .lock()
            .unwrap()
            .clone()
            .or_else(find_latest_capture_prefix);

        let (csv_bytes, pcap_bytes, prefix_str) = if let Some(p) = prefix_opt {
            let csv_p = PathBuf::from(format!("{}.csv", p.display()));
            let pcap_p = PathBuf::from(format!("{}.pcap", p.display()));
            let cs = fs::metadata(&csv_p).map(|m| m.len()).unwrap_or(0);
            let ps = fs::metadata(&pcap_p).map(|m| m.len()).unwrap_or(0);
            (cs, ps, p.to_string_lossy().into_owned())
        } else {
            (0, 0, String::new())
        };

        let mut dev_json = String::new();
        for (i, d) in devices.iter().enumerate() {
            if i > 0 {
                dev_json.push(',');
            }
            dev_json.push_str(&format!(
                "{{\"bus\":{},\"dev\":{},\"vid\":\"{}\",\"pid\":\"{}\",\"manufacturer\":\"{}\",\"product\":\"{}\",\"serial\":\"{}\"}}",
                d.bus,
                d.dev,
                json_escape(&d.vid),
                json_escape(&d.pid),
                json_escape(&d.manufacturer),
                json_escape(&d.product),
                json_escape(&d.serial)
            ));
        }

        let dir_str = self
            .touchly_dir
            .as_ref()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_default();
        let diag = self.last_diag.lock().unwrap().clone();

        format!(
            "{{\"available\":true,\"dir\":\"{}\",\"vh_allowed\":\"{}\",\"daemon_running\":{},\"daemon_ready\":{},\"external_daemon\":{},\"daemon_backend\":\"{}\",\"daemon_profile\":\"{}\",\"daemon_last\":\"{}\",\"usbmon_running\":{},\"capture_prefix\":\"{}\",\"csv_bytes\":{},\"pcap_bytes\":{},\"last_diag\":\"{}\",\"config\":{{\"pin\":{},\"mode\":\"{}\",\"hold_sec\":{:.2},\"interval_sec\":{:.2},\"max_duration_sec\":{:.1},\"usbmon_bus\":{},\"usbmon_min_devnum\":{},\"usbmon_all_usb\":{},\"usbmon_pcap\":{}}},\"usb_devices\":[{}]}}",
            json_escape(&dir_str),
            json_escape(&vh_allowed),
            ds.running,
            ds.ready,
            external_touch_daemon && !ds.running,
            json_escape(&ds.backend),
            json_escape(&ds.profile),
            json_escape(&ds.last_result),
            usbmon_running,
            json_escape(&prefix_str),
            csv_bytes,
            pcap_bytes,
            json_escape(&diag),
            cfg.pin,
            json_escape(&cfg.mode),
            cfg.hold_sec,
            cfg.interval_sec,
            cfg.max_duration_sec,
            cfg.usbmon_bus,
            cfg.usbmon_min_devnum,
            cfg.usbmon_all_usb,
            cfg.usbmon_pcap,
            dev_json
        )
    }
}

fn detect_touchly_dir(explicit: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(d) = explicit {
        if d.join("touch.py").is_file() {
            return Some(d);
        }
        return None;
    }
    if let Ok(env_d) = std::env::var("FIDONT_TOUCHLY_DIR") {
        if env_d == "none" {
            return None;
        }
        let p = PathBuf::from(env_d);
        if p.join("touch.py").is_file() {
            return Some(p);
        }
    }
    for candidate in ["/home/jbradley/touchly", "/opt/touchly", "/usr/local/share/touchly"] {
        let p = PathBuf::from(candidate);
        if p.join("touch.py").is_file() {
            return Some(p);
        }
    }
    // Also scan /home/*/touchly
    if let Ok(entries) = fs::read_dir("/home") {
        for entry in entries.flatten() {
            let p = entry.path().join("touchly");
            if p.join("touch.py").is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn load_config_file(path: &Path, cfg: &mut TouchlyConfig) {
    let Ok(txt) = fs::read_to_string(path) else {
        return;
    };
    for raw in txt.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"').trim_matches('\'');
        match key {
            "YUBIKEY_TOUCH_PIN" => {
                if let Ok(p) = val.parse::<u8>() {
                    if p <= 31 {
                        cfg.pin = p;
                    }
                }
            }
            "YUBIKEY_TOUCH_MODE" => {
                if matches!(val, "chirp" | "virtual-finger" | "legacy-chirp") {
                    cfg.mode = val.to_string();
                }
            }
            "YUBIKEY_TOUCH_HOLD" => {
                if let Ok(h) = val.parse::<f64>() {
                    if (0.05..=15.0).contains(&h) {
                        cfg.hold_sec = h;
                    }
                }
            }
            "YUBIKEY_TOUCH_INTERVAL" => {
                if let Ok(iv) = val.parse::<f64>() {
                    if (0.25..=15.0).contains(&iv) {
                        cfg.interval_sec = iv;
                    }
                }
            }
            "YUBIKEY_TOUCH_MAX_DURATION" => {
                if let Ok(md) = val.parse::<f64>() {
                    if (1.0..=120.0).contains(&md) {
                        cfg.max_duration_sec = md;
                    }
                }
            }
            "TOUCHLY_USBMON_BUS" => {
                if let Ok(b) = val.parse::<u16>() {
                    cfg.usbmon_bus = b;
                }
            }
            "TOUCHLY_USBMON_MIN_DEVNUM" => {
                if let Ok(d) = val.parse::<u16>() {
                    cfg.usbmon_min_devnum = d;
                }
            }
            "TOUCHLY_USBMON_ALL_USB" => {
                cfg.usbmon_all_usb = matches!(val, "1" | "true" | "yes" | "on");
            }
            "TOUCHLY_USBMON_PCAP" => {
                cfg.usbmon_pcap = matches!(val, "1" | "true" | "yes" | "on");
            }
            _ => {}
        }
    }
}

fn write_world_readable(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

fn read_vh_allowed_devices(vh_cfg_path: &Path) -> String {
    if let Ok(txt) = fs::read_to_string(vh_cfg_path) {
        for line in txt.lines() {
            if let Some(rest) = line.trim().strip_prefix("AllowedDevices=") {
                return rest.trim().to_string();
            }
        }
        return "all".to_string();
    }
    "unknown".to_string()
}

fn list_physical_usb_devices() -> Vec<PhysicalUsbDevice> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/bus/usb/devices") else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        // Skip interface subdirectories (contain ':')
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.contains(':') {
            continue;
        }
        let Ok(vid) = fs::read_to_string(p.join("idVendor")) else {
            continue;
        };
        let vid = vid.trim().to_ascii_lowercase();
        let pid = fs::read_to_string(p.join("idProduct"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        // Skip Linux Foundation root hubs (1d6b) & USB hub class (09)
        if vid == "1d6b" {
            continue;
        }
        let dev_class = fs::read_to_string(p.join("bDeviceClass"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if dev_class == "09" {
            continue;
        }
        // Skip virtual vhci_hcd / dummy_hcd loopback devices
        if let Ok(canon) = fs::canonicalize(&p) {
            let cs = canon.to_string_lossy();
            if cs.contains("vhci_hcd") || cs.contains("dummy_hcd") {
                continue;
            }
        }
        let bus: u16 = fs::read_to_string(p.join("busnum"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let dev: u16 = fs::read_to_string(p.join("devnum"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let manufacturer = fs::read_to_string(p.join("manufacturer"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let product = fs::read_to_string(p.join("product"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let serial = fs::read_to_string(p.join("serial"))
            .unwrap_or_default()
            .trim()
            .to_string();
        out.push(PhysicalUsbDevice {
            bus,
            dev,
            vid,
            pid,
            manufacturer,
            product,
            serial,
        });
    }
    out.sort_by_key(|d| (d.bus, d.dev));
    out
}

fn detect_touchly_processes() -> (bool, bool) {
    let mut usbmon = false;
    let mut touch_daemon = false;
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let s = entry.file_name().to_string_lossy().into_owned();
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let Ok(cmdline) = fs::read(entry.path().join("cmdline")) {
                let text = String::from_utf8_lossy(&cmdline);
                if text.contains("pi_usbmon_capture.py") || text.contains("usbmon_capture.py") {
                    usbmon = true;
                }
                if text.contains("touch.py") && text.contains("daemon") {
                    touch_daemon = true;
                }
            }
        }
    }
    (usbmon, touch_daemon)
}

fn stop_usbmon_processes() {
    if let Ok(pid_txt) = fs::read_to_string(USBMON_PIDFILE) {
        if let Ok(pid) = pid_txt.trim().parse::<i32>() {
            unsafe {
                libc::kill(pid, libc::SIGINT);
            }
            thread::sleep(Duration::from_millis(150));
        }
        let _ = fs::remove_file(USBMON_PIDFILE);
    }
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let s = entry.file_name().to_string_lossy().into_owned();
            let Ok(pid) = s.parse::<i32>() else {
                continue;
            };
            if let Ok(cmdline) = fs::read(entry.path().join("cmdline")) {
                let text = String::from_utf8_lossy(&cmdline);
                if text.contains("pi_usbmon_capture.py") {
                    unsafe {
                        libc::kill(pid, libc::SIGINT);
                    }
                }
            }
        }
    }
    thread::sleep(Duration::from_millis(120));
}

fn find_latest_capture_prefix() -> Option<PathBuf> {
    let entries = fs::read_dir(CAPTURE_DIR).ok()?;
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("csv") {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(UNIX_EPOCH);
        let stem = p.with_extension("");
        if best.as_ref().is_none_or(|(t, _)| mtime > *t) {
            best = Some((mtime, stem));
        }
    }
    best.map(|(_, p)| p)
}

fn extract_kv_token(line: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    for tok in line.split_whitespace() {
        if let Some(val) = tok.strip_prefix(&prefix) {
            return Some(val.to_string());
        }
    }
    None
}

fn combine_output(out: &std::process::Output) -> String {
    let so = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let se = String::from_utf8_lossy(&out.stderr).trim().to_string();
    match (so.is_empty(), se.is_empty()) {
        (false, false) => format!("{so} | {se}"),
        (false, true) => so,
        (true, false) => se,
        (true, true) => String::new(),
    }
}
