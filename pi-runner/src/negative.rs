//! Volatile response controls. Only enabled with a disposable store.
use sha2::{Digest, Sha256};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const ROOT: &str = "/run/fidont-negative";
#[derive(Default)]
pub struct Negative {
    pub external: AtomicBool,
    pub fixture: AtomicBool,
    state: Mutex<State>,
    pub transition: Mutex<()>,
}
#[derive(Default)]
struct State {
    plan: Option<Plan>,
    count: u64,
    recent: std::collections::VecDeque<String>,
}
struct Plan {
    fault: String,
    bus: String,
    until: Option<Instant>,
    rp: Option<[u8; 32]>,
    alg: Option<i64>,
}
thread_local! { static BUS:std::cell::Cell<&'static str>=const{std::cell::Cell::new("")}; }
pub fn on_bus<T>(bus: &'static str, f: impl FnOnce() -> T) -> T {
    BUS.with(|b| {
        let prev = b.replace(bus);
        let result = f();
        b.set(prev);
        result
    })
}
impl Negative {
    pub fn external(&self) -> bool {
        self.external.load(Ordering::Relaxed)
    }
    pub fn enabled(&self) -> bool {
        self.external() || self.fixture.load(Ordering::Relaxed)
    }
    pub fn arm(&self, target: &str, rp: &str) -> bool {
        if !self.enabled() {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        if target == "/api/negative?clear" {
            state.plan = None;
            return true;
        }
        let Some(q) = target.strip_prefix("/api/negative?") else {
            return false;
        };
        let fields = q.split('&').collect::<Vec<_>>();
        let [fault, bus, repeat, alg] = fields.as_slice() else {
            return false;
        };
        if !matches!(*fault, "versions" | "aaguid" | "raw")
            || !matches!(*bus, "hid" | "ccid" | "both")
            || !matches!(*repeat, "once" | "repeat")
        {
            return false;
        }
        if *fault != "raw" && (!rp.is_empty() || *alg != "any") {
            return false;
        }
        let alg = match *alg {
            "any" => None,
            "es256" => Some(-7),
            "es384" => Some(-35),
            "es512" => Some(-36),
            _ => return false,
        };
        if !rp.is_empty()
            && (rp.len() > 253
                || rp.split('.').any(|s| {
                    s.is_empty()
                        || s.len() > 63
                        || s.starts_with('-')
                        || s.ends_with('-')
                        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }))
        {
            return false;
        }
        state.plan = Some(Plan {
            fault: fault.to_string(),
            bus: bus.to_string(),
            until: (*repeat == "once").then(|| Instant::now() + Duration::from_secs(120)),
            rp: (!rp.is_empty()).then(|| Sha256::digest(rp.to_ascii_lowercase()).into()),
            alg,
        });
        true
    }
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        let mut s = self.state.lock().unwrap();
        if s.plan
            .as_ref()
            .and_then(|p| p.until)
            .is_some_and(|t| Instant::now() >= t)
        {
            s.plan = None
        }
        s
    }
    pub fn status(&self) -> String {
        let s = self.state();
        let plan = s
            .plan
            .as_ref()
            .map(|p| {
                format!(
                    "{} {} {}",
                    p.fault,
                    p.bus,
                    if p.until.is_some() { "once" } else { "repeat" }
                )
            })
            .unwrap_or_default();
        format!(
            r#"{{"external":{},"armed":"{}","count":{},"history":[{}]}}"#,
            self.external(),
            plan,
            s.count,
            s.recent.iter().cloned().collect::<Vec<_>>().join(",")
        )
    }
    fn apply(&self, bus: &str, mut f: impl FnMut(&Plan) -> bool) {
        if !self.enabled() {
            return;
        }
        let mut s = self.state();
        let Some(p) = s.plan.as_ref() else { return };
        if (p.bus != "both" && p.bus != bus) || !f(p) {
            return;
        }
        let once = p.until.is_some();
        let event = format!(r#""{} {} {}""#, s.count + 1, bus, p.fault);
        s.count += 1;
        if s.recent.len() == 20 {
            s.recent.pop_front();
        }
        s.recent.push_back(event);
        if once {
            s.plan = None
        }
    }
    pub fn signature(&self, alg: i64, rp: Option<&[u8]>, sig: &mut Vec<u8>) {
        let Some(hash) = rp else { return };
        let bus = BUS.with(|b| b.get());
        if bus.is_empty() {
            return;
        }
        self.apply(bus, |p| {
            if p.fault != "raw"
                || p.alg.is_some_and(|a| a != alg)
                || p.rp.is_some_and(|h| h != hash)
            {
                return false;
            }
            let Some(raw) = crate::signature_test::raw(alg, sig) else {
                return false;
            };
            *sig = raw;
            true
        });
    }
    pub fn info(&self, bus: &str, reply: &mut Vec<u8>) {
        if reply.first() != Some(&0) {
            return;
        }
        self.apply(bus, |p| {
            let key = match p.fault.as_str() {
                "versions" => 1,
                "aaguid" => 3,
                _ => return false,
            };
            let Some(mut fields) = sk_cbor::read(&reply[1..])
                .ok()
                .and_then(|v| v.extract_map())
            else {
                return false;
            };
            let Some(i) = fields
                .iter()
                .position(|(k, _)| k.clone().extract_unsigned() == Some(key))
            else {
                return false;
            };
            fields.remove(i);
            let mut altered = vec![0];
            if sk_cbor::write(sk_cbor::Value::map(fields), &mut altered).is_err() {
                return false;
            }
            *reply = altered;
            true
        })
    }
    pub fn hid(&self, request: &[u8; 64], frames: &mut Vec<[u8; 64]>) {
        if !self.enabled() || request[4..8] != [0x90, 0, 1, 4] || frames.is_empty() {
            return;
        }
        let first = frames[0];
        let n = u16::from_be_bytes([first[5], first[6]]) as usize;
        if first[..4] != request[..4]
            || first[4] != 0x90
            || frames.len() != 1 + n.saturating_sub(57).div_ceil(59)
        {
            return;
        }
        let mut data = first[7..].to_vec();
        for (i, frame) in frames.iter().skip(1).enumerate() {
            if frame[..4] != first[..4] || frame[4] != (i & 127) as u8 {
                return;
            }
            data.extend(&frame[5..]);
        }
        data.truncate(n);
        self.info("hid", &mut data);
        if data.len() >= n {
            return;
        }
        frames.truncate(1 + data.len().saturating_sub(57).div_ceil(59));
        frames[0][5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
        let mut remaining = data.as_slice();
        for (i, frame) in frames.iter_mut().enumerate() {
            let payload = &mut frame[if i == 0 { 7 } else { 5 }..];
            payload.fill(0);
            let len = remaining.len().min(payload.len());
            payload[..len].copy_from_slice(&remaining[..len]);
            remaining = &remaining[len..];
        }
    }
}

pub fn external_startup(
    store: &mut std::path::PathBuf,
    scp: &mut Option<std::path::PathBuf>,
    negative: &Negative,
) {
    let root = std::path::Path::new(ROOT);
    if store == std::path::Path::new("/var/lib/fidont/store.bin")
        && root.try_exists().expect("check negative session")
    {
        assert!(root.symlink_metadata().unwrap().is_dir());
        *store = root.join("store.bin");
        *scp = None;
        negative.external.store(true, Ordering::Relaxed);
    }
    if store == std::path::Path::new("/run/fidont-test/store.bin")
        && std::env::var("FIDONT_NEGATIVE_FIXTURE").as_deref() == Ok("1")
    {
        negative.fixture.store(true, Ordering::Relaxed);
    }
}
#[cfg(target_os = "linux")]
pub fn switch(start: bool) -> std::io::Result<()> {
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    let root = std::path::Path::new(ROOT);
    if std::env::current_exe()? != std::path::Path::new("/usr/local/bin/fidont-pi")
        || std::env::var_os("INVOCATION_ID").is_none()
        || !std::path::Path::new("/var/lib/fidont/store.bin").is_file()
        || std::path::Path::new("/var/lib/fidont/.install-pending").exists()
    {
        return Err(std::io::Error::other("installed service required"));
    }
    let staging = root.with_extension(format!("transition-{}", std::process::id()));
    if start {
        fs::DirBuilder::new().mode(0o700).create(&staging)?;
        fs::write(staging.join("store.initialize"), "fresh\n")?;
        fs::rename(staging, root)?;
    } else {
        fs::rename(root, &staging)?;
        fs::remove_dir_all(staging)?;
    }
    // Restart=always. Exit before another client can operate on the previous store.
    std::process::exit(0)
}
#[cfg(not(target_os = "linux"))]
pub fn switch(_: bool) -> std::io::Result<()> {
    Err(std::io::Error::other("Linux service required"))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Negative {
        let n = Negative::default();
        n.fixture.store(true, Ordering::Relaxed);
        n
    }
    fn info() -> Vec<u8> {
        use sk_cbor::{cbor_bytes, cbor_map};
        let mut r = vec![0];
        sk_cbor::write(
            cbor_map! {1=>"version",3=>cbor_bytes!(vec![33;16]),5=>cbor_bytes!(vec![11;181])},
            &mut r,
        )
        .unwrap();
        r
    }
    #[test]
    fn require_isolation_and_strict_plan() {
        let good = "/api/negative?versions&both&once&any";
        assert!(!Negative::default().arm(good, ""));
        let n = fixture();
        assert!(!n.arm(good, "example.test"));
        for bad in [
            "raw&hid&once",
            "raw&usb&once&any",
            "raw&hid&once&any&",
            "versions&both&once&es256",
            "invalid&both&repeat&any",
            "raw&hid&always&any",
        ] {
            assert!(!n.arm(&format!("/api/negative?{bad}"), ""));
        }
        assert!(!n.arm("/api/negative?raw&hid&once&any", "https://rp"));
    }
    #[test]
    fn concurrent_requests_consume_one_match() {
        let n = fixture();
        assert!(n.arm("/api/negative?versions&ccid&once&any", ""));
        let mut wrong = info();
        n.info("hid", &mut wrong);
        assert_eq!(wrong, info());
        n.info("ccid", &mut vec![0x30]);
        std::thread::scope(|s| {
            let jobs = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        let mut r = info();
                        n.info("ccid", &mut r);
                        r != info()
                    })
                })
                .collect::<Vec<_>>();
            assert_eq!(
                jobs.into_iter()
                    .map(|j| j.join().unwrap())
                    .filter(|v| *v)
                    .count(),
                1
            );
        });
        assert_eq!(n.state().count, 1);
    }
    #[test]
    fn raw_only_matches_selected_assertion() {
        let n = fixture();
        assert!(n.arm("/api/negative?raw&hid&once&es256", "Example.test"));
        let rp = Sha256::digest(b"example.test");
        let der = vec![48, 6, 2, 1, 1, 2, 1, 2];
        let mut sig = der.clone();
        on_bus("ccid", || n.signature(-7, Some(&rp), &mut sig));
        on_bus("hid", || {
            n.signature(-7, None, &mut sig);
            n.signature(-7, Some(&[1; 32]), &mut sig);
            n.signature(-35, Some(&rp), &mut sig);
            assert_eq!(sig, der);
            n.signature(-7, Some(&rp), &mut sig)
        });
        assert_eq!(sig.len(), 64);
        assert_eq!(n.state().count, 1);
        assert!(!n.status().contains("example"));
    }
    #[test]
    fn repeat_expiry_clear_and_history() {
        let n = fixture();
        assert!(n.arm("/api/negative?aaguid&both&once&any", ""));
        n.state().plan.as_mut().unwrap().until = Some(Instant::now());
        n.info("ccid", &mut info());
        assert_eq!(n.state().count, 0);
        assert!(n.arm("/api/negative?aaguid&both&repeat&any", ""));
        for _ in 0..24 {
            n.info("ccid", &mut info())
        }
        assert_eq!(n.state().recent.len(), 20);
        assert!(n.arm("/api/negative?clear", ""));
        n.info("ccid", &mut info());
        assert_eq!(n.state().count, 24);
    }
    #[test]
    fn hid_reframes_only_valid_info() {
        let n = fixture();
        let mut req = [0; 64];
        req[..8].copy_from_slice(&[1, 2, 3, 4, 144, 0, 1, 4]);
        let data = info();
        let mut frames = vec![req];
        frames[0][5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
        frames[0][7..].copy_from_slice(&data[..57]);
        for (i, chunk) in data[57..].chunks(59).enumerate() {
            let mut f = [0; 64];
            f[..4].copy_from_slice(&req[..4]);
            f[4] = i as u8;
            f[5..5 + chunk.len()].copy_from_slice(chunk);
            frames.push(f);
        }
        assert!(n.arm("/api/negative?aaguid&hid&once&any", ""));
        frames[1][4] = 99;
        n.hid(&req, &mut frames);
        assert_eq!(n.state().count, 0);
        frames[1][4] = 0;
        n.hid(&req, &mut frames);
        let mut out = frames[0][7..].to_vec();
        for frame in &frames[1..] {
            out.extend(&frame[5..])
        }
        out.truncate(u16::from_be_bytes([frames[0][5], frames[0][6]]) as usize);
        let fields = sk_cbor::read(&out[1..]).unwrap().extract_map().unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[1].0.clone().extract_unsigned(), Some(5));
    }
}
