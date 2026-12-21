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
    session: std::sync::OnceLock<String>,
    pub external: AtomicBool,
    pub fixture: AtomicBool,
    state: Mutex<State>,
    pub transition: Mutex<()>,
}
#[derive(Default)]
struct State {
    plan: Option<Plan>,
    count: u64,
    deliveries: std::collections::VecDeque<Delivery>,
    recent: std::collections::VecDeque<String>,
}
struct Delivery {
    id: u64,
    bus: String,
    command: u8,
    transaction: u64,
    state: &'static str,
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
fn command(fault: &str) -> u8 {
    match fault {
        "authdata" => 1,
        "raw" | "descriptor" => 2,
        _ => 4,
    }
}
impl Negative {
    pub fn session(&self) -> &str {
        self.session
            .get_or_init(|| format!("{:032x}", rand::random::<u128>()))
    }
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
        let external_only = matches!(*fault, "option" | "duplicate" | "descriptor" | "authdata");
        if !(matches!(*fault, "versions" | "aaguid" | "raw") || (external_only && self.external()))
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
    pub fn count(&self) -> u64 {
        self.state().count
    }
    pub fn associate(&self, before: u64, bus: &str, transaction: u64) {
        let mut s = self.state();
        if let Some(d) = s
            .deliveries
            .back_mut()
            .filter(|d| d.id > before && d.bus == bus && d.state == "generated")
        {
            d.transaction = transaction;
            d.state = if bus == "hid" { "writing" } else { "pending" };
        }
    }
    pub fn ccid_result(&self, id: u64, ready: bool) {
        for d in &mut self.state().deliveries {
            if d.bus == "ccid" && d.transaction == id && d.state == "pending" {
                d.state = if ready { "writing" } else { "cancelled" }
            }
        }
    }
    pub fn written(&self, bus: &str, ok: bool) {
        for d in &mut self.state().deliveries {
            if d.bus == bus && d.state == "writing" {
                d.state = if ok { "written" } else { "failed" }
            }
        }
    }
    pub fn busy(&self) -> bool {
        self.state()
            .deliveries
            .iter()
            .any(|d| matches!(d.state, "pending" | "writing" | "generated"))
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
            r#"{{"session":"{}","state":"{}","external":{},"armed":"{}","count":{},"history":[{}],"events":[{}]}}"#,
            self.session(),
            if self.external() {
                "disposable"
            } else if self.enabled() {
                "fixture"
            } else {
                "original"
            },
            self.external(),
            plan,
            s.count,
            s.recent.iter().cloned().collect::<Vec<_>>().join(","),
            s.deliveries
                .iter()
                .map(|d| format!(
                    r#"{{"id":{},"bus":"{}","command":{},"transaction":{},"state":"{}"}}"#,
                    d.id, d.bus, d.command, d.transaction, d.state
                ))
                .collect::<Vec<_>>()
                .join(",")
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
        let entry = Delivery {
            id: s.count + 1,
            bus: bus.into(),
            command: command(&p.fault),
            transaction: 0,
            state: "generated",
        };
        if s.deliveries.len() == 20 {
            s.deliveries.pop_front();
        }
        s.deliveries.push_back(entry);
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
        self.response(bus, 4, reply);
    }
    pub fn response(&self, bus: &str, opcode: u8, reply: &mut Vec<u8>) -> bool {
        use sk_cbor::Value as V;
        if reply.first() != Some(&0) {
            return false;
        }
        let mut changed = false;
        self.apply(bus, |p| {
            if command(&p.fault) != opcode {
                return false;
            }
            let key = match p.fault.as_str() {
                "option" => 4,
                "duplicate" => 10,
                "descriptor" => 1,
                "authdata" => 2,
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
            let value = &mut fields[i].1;
            let text = |s: &str| V::text_string(s.to_owned());
            match p.fault.as_str() {
                "option" | "descriptor" => {
                    let option = p.fault == "option";
                    let Some(mut entries) = value.clone().extract_map() else {
                        return false;
                    };
                    let name = text(if option { "rk" } else { "id" });
                    let Some((_, item)) = entries.iter_mut().find(|(k, _)| *k == name) else {
                        return false;
                    };
                    *item = if option {
                        let Some(b) = item.clone().extract_bool() else {
                            return false;
                        };
                        text(if b { "true" } else { "false" })
                    } else {
                        if item.clone().extract_byte_string().is_none() {
                            return false;
                        }
                        text("not bytes")
                    };
                    *value = V::map(entries);
                }
                "duplicate" => {
                    let Some(mut algorithms) = value.clone().extract_array() else {
                        return false;
                    };
                    if algorithms.is_empty()
                        || algorithms.iter().enumerate().any(|(i, a)| {
                            a.clone().extract_map().is_none() || algorithms[..i].contains(a)
                        })
                    {
                        return false;
                    }
                    algorithms.push(algorithms[0].clone());
                    *value = V::array(algorithms);
                }
                "authdata" => {
                    if value.clone().extract_byte_string().is_none() {
                        return false;
                    }
                    *value = text("not bytes");
                }
                _ => {
                    fields.remove(i);
                }
            }
            let mut altered = vec![0];
            if sk_cbor::write(sk_cbor::Value::map(fields), &mut altered).is_err() {
                return false;
            }
            if bus == "hid" && altered.len() > 57 + 128 * 59 {
                return false;
            }
            *reply = altered;
            changed = true;
            true
        });
        changed
    }
    #[cfg(test)]
    pub fn hid(&self, request: &[u8; 64], frames: &mut Vec<[u8; 64]>) {
        if request[4..8] == [0x90, 0, 1, 4] {
            self.hid_response(request, 4, frames)
        }
    }
    pub fn hid_response(&self, request: &[u8; 64], opcode: u8, frames: &mut Vec<[u8; 64]>) {
        if !self.enabled() || frames.is_empty() || !matches!(opcode, 1 | 2 | 4) {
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
        if !self.response("hid", opcode, &mut data) {
            return;
        }
        frames.resize(1 + data.len().saturating_sub(57).div_ceil(59), [0; 64]);
        frames[0][5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
        let mut remaining = data.as_slice();
        for (i, frame) in frames.iter_mut().enumerate() {
            if i > 0 {
                frame[..4].copy_from_slice(&first[..4]);
                frame[4] = (i - 1) as u8;
            }
            let payload = &mut frame[if i == 0 { 7 } else { 5 }..];
            payload.fill(0);
            let len = remaining.len().min(payload.len());
            payload[..len].copy_from_slice(&remaining[..len]);
            remaining = &remaining[len..];
        }
    }
}

fn snapshot(dir: &std::path::Path, config: &std::path::Path) -> std::io::Result<Vec<u8>> {
    let mut hash = Sha256::new();
    for path in [
        dir.join("store.bin"),
        dir.join("scp_keys.bin"),
        dir.join("packed_attestation.json"),
        config.to_owned(),
    ] {
        match std::fs::read(&path) {
            Ok(bytes) => {
                hash.update([1]);
                hash.update(Sha256::digest(bytes));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.ends_with("store.bin") => {
                hash.update([0])
            }
            Err(e) => return Err(e),
        }
    }
    Ok(hash.finalize().to_vec())
}
fn original() -> std::io::Result<Vec<u8>> {
    snapshot(
        std::path::Path::new("/var/lib/fidont"),
        std::path::Path::new("/etc/default/fidont-pi"),
    )
}
fn verify(dir: &std::path::Path, current: &[u8]) -> std::io::Result<()> {
    if std::fs::read(dir.join("original.sha256"))? != current {
        return Err(std::io::Error::other("original state changed"));
    }
    Ok(())
}

pub fn external_startup(
    store: &mut std::path::PathBuf,
    scp: &mut Option<std::path::PathBuf>,
    negative: &Negative,
) {
    let root = std::path::Path::new(ROOT);
    if store == std::path::Path::new("/var/lib/fidont/store.bin") {
        let restoring = root.with_extension("restoring");
        if restoring.try_exists().expect("check restoration") {
            assert!(!root.exists() && restoring.symlink_metadata().unwrap().is_dir());
            verify(&restoring, &original().unwrap()).expect("verify original before restore");
            std::fs::rename(&restoring, root.with_extension("retired")).expect("finish restore");
        }
        for suffix in ["retired", "starting"] {
            let path = root.with_extension(suffix);
            if path.try_exists().unwrap() {
                std::fs::remove_dir_all(path).expect("discard temporary state")
            }
        }
    }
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
    let staging = root.with_extension("starting");
    if start {
        fs::DirBuilder::new().mode(0o700).create(&staging)?;
        fs::write(staging.join("original.sha256"), original()?)?;
        fs::write(staging.join("store.initialize"), "fresh\n")?;
        fs::rename(staging, root)?;
    } else {
        verify(root, &original()?)?;
        fs::rename(root, root.with_extension("restoring"))?;
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
pub fn switch(_: bool) -> std::io::Result<()> {
    Err(std::io::Error::other("Linux service required"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_stable() {
        let n = fixture();
        assert_eq!(n.session(), n.session());
    }
    #[test]
    fn restart_rotates() {
        assert_ne!(fixture().session(), fixture().session());
    }
    #[test]
    fn original_required() {
        assert!(
            snapshot(
                std::path::Path::new("/nonexistent"),
                std::path::Path::new("/nonexistent")
            )
            .is_err()
        )
    }
    #[test]
    fn restore_detects_drift() {
        let dir = std::env::temp_dir().join(fixture().session());
        std::fs::create_dir(&dir).unwrap();
        let config = dir.join("config");
        std::fs::write(dir.join("store.bin"), b"test").unwrap();
        let before = snapshot(&dir, &config).unwrap();
        std::fs::write(dir.join("original.sha256"), &before).unwrap();
        verify(&dir, &before).unwrap();
        for file in [
            "store.bin",
            "config",
            "scp_keys.bin",
            "packed_attestation.json",
        ] {
            let old = snapshot(&dir, &config).unwrap();
            std::fs::write(dir.join(file), b"changed").unwrap();
            let after = snapshot(&dir, &config).unwrap();
            assert_ne!(old, after);
            assert!(verify(&dir, &after).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    fn delivery(bus: &str) -> Negative {
        let n = fixture();
        assert!(n.arm("/api/negative?versions&both&once&any", ""));
        n.info(bus, &mut info());
        n.associate(0, bus, 9);
        assert!(n.busy());
        n
    }
    #[test]
    fn failed_write() {
        let n = delivery("hid");
        n.written("hid", false);
        assert!(n.status().contains("failed"));
        assert!(!n.busy())
    }
    #[test]
    fn cancelled_ccid() {
        let n = delivery("ccid");
        n.ccid_result(9, false);
        n.written("ccid", true);
        assert!(n.status().contains("cancelled"))
    }
    #[test]
    fn only_final_matching_write() {
        let n = delivery("ccid");
        n.ccid_result(8, true);
        n.written("ccid", true);
        assert!(n.busy());
        n.ccid_result(9, true);
        n.written("hid", true);
        assert!(n.busy());
        n.written("ccid", true);
        assert!(!n.busy())
    }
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
    fn external_response_fields_and_recovery() {
        use sk_cbor::{cbor_array, cbor_bytes, cbor_map};
        let alg = cbor_map! {"alg"=>-7,"type"=>"public-key"};
        let encode = |v| {
            let mut out = vec![0];
            sk_cbor::write(v, &mut out).unwrap();
            out
        };
        for (fault, op, clean, changed) in [
            (
                "option",
                4,
                cbor_map! {4=>cbor_map!{"rk"=>true,"up"=>false}},
                cbor_map! {4=>cbor_map!{"rk"=>"true","up"=>false}},
            ),
            (
                "duplicate",
                4,
                cbor_map! {5=>1200,10=>cbor_array![alg.clone()],11=>cbor_bytes!(vec![1;20])},
                cbor_map! {5=>1200,10=>cbor_array![alg.clone(),alg],11=>cbor_bytes!(vec![1;20])},
            ),
            (
                "descriptor",
                2,
                cbor_map! {1=>cbor_map!{"type"=>"public-key","id"=>cbor_bytes!(vec![2;80])},3=>cbor_bytes!(vec![1;64])},
                cbor_map! {1=>cbor_map!{"type"=>"public-key","id"=>"not bytes"},3=>cbor_bytes!(vec![1;64])},
            ),
            (
                "authdata",
                1,
                cbor_map! {1=>"none",2=>cbor_bytes!(vec![3;128])},
                cbor_map! {1=>"none",2=>"not bytes"},
            ),
        ] {
            let clean = encode(clean);
            let changed = encode(changed);
            if fault == "duplicate" {
                assert!(clean.len() <= 57 && changed.len() > 57)
            }
            for bus in ["hid", "ccid"] {
                let n = Negative::default();
                let target = format!("/api/negative?{fault}&{bus}&once&any");
                assert!(!n.arm(&target, ""));
                assert!(!fixture().arm(&target, ""));
                n.external.store(true, Ordering::Relaxed);
                let exchange = || {
                    if bus == "ccid" {
                        let mut data = clean.clone();
                        n.response(bus, op, &mut data);
                        return data;
                    }
                    let mut req = [0u8; 64];
                    req[..4].copy_from_slice(&[1, 2, 3, 4]);
                    let mut first = req;
                    first[4] = 0x90;
                    first[5..7].copy_from_slice(&(clean.len() as u16).to_be_bytes());
                    let len = 57.min(clean.len());
                    first[7..7 + len].copy_from_slice(&clean[..len]);
                    let mut frames = vec![first];
                    for (i, chunk) in clean[len..].chunks(59).enumerate() {
                        let mut f = req;
                        f[4] = i as u8;
                        f[5..5 + chunk.len()].copy_from_slice(chunk);
                        frames.push(f);
                    }
                    n.hid_response(&req, op, &mut frames);
                    let size = u16::from_be_bytes([frames[0][5], frames[0][6]]) as usize;
                    assert_eq!(frames.len(), 1 + size.saturating_sub(57).div_ceil(59));
                    let mut data = frames[0][7..].to_vec();
                    for (i, f) in frames.iter().skip(1).enumerate() {
                        assert_eq!(f[..4], req[..4]);
                        assert_eq!(f[4], i as u8);
                        data.extend_from_slice(&f[5..]);
                    }
                    assert!(data[size..].iter().all(|b| *b == 0));
                    data.truncate(size);
                    data
                };
                assert_eq!(exchange(), clean);
                assert!(n.arm(&target, ""));
                assert!(!n.response(
                    if bus == "ccid" { "hid" } else { "ccid" },
                    op,
                    &mut clean.clone()
                ));
                assert!(!n.response(bus, 3, &mut clean.clone()));
                assert!(!n.response(bus, op, &mut vec![0x30]));
                assert!(!n.response(bus, op, &mut vec![0, 0xa0]));
                assert_eq!(exchange(), changed);
                assert_eq!(exchange(), clean);
                assert_eq!(n.count(), 1);
                assert_eq!(n.state().deliveries[0].command, op);
                assert!(n.arm(&target.replace("once", "repeat"), ""));
                assert_eq!(exchange(), changed);
                assert_eq!(exchange(), changed);
                assert!(n.arm("/api/negative?clear", ""));
                assert_eq!(exchange(), clean);
            }
        }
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
