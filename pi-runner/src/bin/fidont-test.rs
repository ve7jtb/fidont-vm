//! Black-box host diagnostics, separate from the authenticator daemon.
extern crate alloc;
#[path = "qualification/profile.rs"]
mod settings;
// One budget covers activation, selection, keepalives, fragments and continuations.
// Never replay a credential operation after an ambiguous USB timeout.
#[cfg(any(target_os = "linux", test))]
mod ccid_time {
    use std::time::{Duration, Instant, SystemTime};

    pub const LIMIT: Duration = Duration::from_secs(45);
    pub struct Deadline {
        start: Instant,
        wall: SystemTime,
    }
    impl Deadline {
        pub fn new() -> Self {
            Self {
                start: Instant::now(),
                wall: SystemTime::now(),
            }
        }

        fn remaining(&self, now: Instant) -> Option<Duration> {
            let elapsed = now.checked_duration_since(self.start)?;
            LIMIT.checked_sub(elapsed).filter(|left| !left.is_zero())
        }

        fn millis(left: Duration) -> u32 {
            // USBDEVFS_BULK treats zero as unlimited.
            left.as_nanos().div_ceil(1_000_000) as u32
        }

        pub fn timeout(&self, phase: &str, seq: u8, received: usize) -> u32 {
            match self.remaining(Instant::now()) {
                Some(left) => Self::millis(left),
                None => self.fail(phase, seq, received, "deadline"),
            }
        }

        pub fn fail(&self, phase: &str, seq: u8, received: usize, reason: &str) -> ! {
            eprintln!(
                "CCID {reason} phase={phase} seq={seq} received={received} elapsed_ms={} wall_ms={:?} limit_ms={}",
                self.start.elapsed().as_millis(),
                self.wall.elapsed().ok().map(|d| d.as_millis()),
                LIMIT.as_millis()
            );
            // This is the standalone guest helper. Never emit a partial CTAP result.
            std::process::exit(1)
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn keepalives_do_not_reset_budget() {
            let budget = Deadline::new();
            for (elapsed, remaining) in [(0, 45000), (35, 44965), (95, 44905), (44999, 1)] {
                let now = budget.start + Duration::from_millis(elapsed);
                assert_eq!(Deadline::millis(budget.remaining(now).unwrap()), remaining);
            }
        }

        #[test]
        fn never_round_up_an_expired_transfer() {
            let budget = Deadline::new();
            let end = budget.start + LIMIT;
            assert_eq!(
                Deadline::millis(budget.remaining(end - Duration::from_nanos(1)).unwrap()),
                1
            );
            assert!(budget.remaining(end).is_none());
            assert!(budget.remaining(end + Duration::from_millis(1)).is_none());
            assert!(
                budget
                    .remaining(budget.start - Duration::from_nanos(1))
                    .is_none()
            );
        }

        #[test]
        fn late_response_fails_without_emitting_ctap_or_panicking() {
            const FLAG: &str = "FIDONT_TEST_CCID_EXPIRED_CHILD";
            if std::env::var_os(FLAG).is_some() {
                let mut deadline = Deadline::new();
                deadline.start -= LIMIT;
                deadline.timeout("received", 5, 566);
                panic!("late CCID response accepted");
            }
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "ccid_time::tests::late_response_fails_without_emitting_ctap_or_panicking",
                    "--nocapture",
                ])
                .env(FLAG, "1")
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(1));
            let log = String::from_utf8(result.stderr).unwrap();
            assert!(log.contains("CCID deadline phase=received seq=5 received=566"));
            assert!(log.contains("limit_ms=45000") && !log.contains("panicked"));
        }
    }
}
// A keepalive is not a completed response. Only poll the existing request.
#[cfg(any(target_os = "linux", test))]
fn ccid_payload(reply: &[u8], pollable: bool) -> Result<Option<&[u8]>, &'static str> {
    match reply {
        [payload @ .., 0x90, 0] if !payload.is_empty() => Ok(Some(payload)),
        [1 | 2, 0x91, 0] if pollable => Ok(None),
        _ => Err("invalid response status or keepalive"),
    }
}
// Short ISO 7816 replies use 61xx to request GET RESPONSE on the same
// card activation. Keep only the final status word for the suite.
#[cfg(any(target_os = "linux", test))]
fn apdu_reply(mut reply: Vec<u8>, mut transfer: impl FnMut(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut result = Vec::new();
    for _ in 0..=256 {
        let n = reply.len();
        assert!(n >= 2 && result.len() + n <= u16::MAX as usize);
        if reply[n - 2] != 0x61 {
            result.extend_from_slice(&reply);
            return result;
        }
        result.extend_from_slice(&reply[..n - 2]);
        reply = transfer(&[0x80, 0xc0, 0, 0, reply[n - 1]]);
    }
    panic!("CCID continuation limit exceeded");
}

#[test]
fn short_apdu_continuation() {
    let mut le = vec![];
    let reply = apdu_reply(vec![1, 0x61, 0], |cmd| {
        assert_eq!(&cmd[..4], &[0x80, 0xc0, 0, 0]);
        le.push(cmd[4]);
        if le.len() == 1 { vec![2, 0x61, 1] } else { vec![3, 0x90, 0] }
    });
    assert_eq!(le, [0, 1]);
    assert_eq!(reply, [1, 2, 3, 0x90, 0]);
    assert_eq!(apdu_reply(vec![0x6d, 0], |_| unreachable!()), [0x6d, 0]);
    assert!(std::panic::catch_unwind(|| apdu_reply(vec![0], |_| unreachable!())).is_err());
    assert!(std::panic::catch_unwind(|| apdu_reply(vec![0x61, 0], |_| vec![0x61, 0])).is_err());
}
#[cfg(any(target_os = "linux", test))]
#[path = "qualification/hid_rx.rs"]
mod hid_rx;
#[cfg(target_os = "linux")]
#[path = "qualification/usb.rs"]
mod usb;
#[cfg(not(target_os = "linux"))]
mod usb {
    pub fn assertion_pair(_: &str, _: &[u8]) -> Vec<u8> {
        panic!("Linux guest required")
    }
    pub fn exchange(_: &str, _: &[u8]) -> Vec<u8> {
        panic!("Linux guest required")
    }
}
use sk_cbor::{Value, cbor_int};
use std::io::{Read, Write};
const CASES: &str = include_str!("qualification/cases.txt");
fn field(v: &Value, k: i64) -> Value {
    v.clone()
        .extract_map()
        .unwrap()
        .into_iter()
        .find(|(key, _)| key == &cbor_int!(k))
        .expect("missing key")
        .1
}
fn request(bus: &str, req: &[u8]) -> Value {
    let data = usb::exchange(bus, req);
    assert_eq!(data.first(), Some(&0), "CTAP failure");
    sk_cbor::read(&data[1..]).expect("invalid CBOR")
}
fn stable(v: &Value) -> Value {
    let mut pairs = v.clone().extract_map().unwrap();
    for key in [25, 30] {
        assert_eq!(bytes(v, key).len(), 32);
    }
    assert!(field(v, 20).extract_unsigned().is_some());
    pairs.retain(|(k, _)| *k != cbor_int!(25) && *k != cbor_int!(30));
    assert_eq!(pairs.len(), 18, "unexpected GetInfo keys");
    Value::map(pairs)
}
#[cfg(test)]
fn factory_fields() -> Vec<(i64, Value)> {
    profile(false, false)
}
fn profile(pin: bool, filtered: bool) -> Vec<(i64, Value)> {
    expected_fields(pin, filtered, settings::Policy::selected())
}
fn expected_fields(pin: bool, filtered: bool, policy: settings::Policy) -> Vec<(i64, Value)> {
    use sk_cbor::cbor_array;
    let mut fields = vec![
        (
            2,
            cbor_array![
                "hmac-secret",
                "hmac-secret-mc",
                "credProtect",
                "minPinLength",
                "credBlob",
                "largeBlobKey",
                "thirdPartyPayment",
                "previewSign",
                "previewSign7",
                "mtc-debug"
            ],
        ),
        (5, cbor_int!(16384)),
        (6, cbor_array![2, 1]),
        (8, cbor_int!(241)),
        (9, cbor_array!["usb"]),
        (11, cbor_int!(2048)),
        (12, Value::bool_value(false)),
        (13, cbor_int!(policy.minimum)),
        (15, cbor_int!(32)),
        (16, cbor_int!(8)),
        (22, cbor_array!["mtc", "packed"]),
        (31, cbor_array![1, 2, 3]),
    ];
    fields.push((14, cbor_int!(260)));
    fields.push((
        3,
        Value::byte_string(vec![
            222, 173, 190, 239, 0, 0, 0, 0, 0, 0, 222, 173, 190, 239, 0, 0,
        ]),
    ));
    if !policy.mtc {
        fields.retain(|(k, _)| !matches!(k, 2 | 22));
        fields.push((2, cbor_array!["hmac-secret", "hmac-secret-mc", "credProtect",
            "minPinLength", "credBlob", "largeBlobKey", "thirdPartyPayment", "previewSign", "previewSign7"]));
        fields.push((22, cbor_array!["packed"]));
    }
    fields.push((1, if policy.always_uv {
        cbor_array!["FIDO_2_0", "FIDO_2_1", "FIDO_2_3"]
    } else {
        cbor_array!["U2F_V2", "FIDO_2_0", "FIDO_2_1", "FIDO_2_3"]
    }));
    let consumer=std::env::var("FIDONT_FACTORY_PROFILE").as_deref()==Ok("consumer");
    if consumer {
        fields.retain(|(k,_)| *k!=31);
        fields.push((31,cbor_array![2,3]));
    }
    let opts = [
        "rk",
        "up",
        "pinUvAuthToken",
        "perCredMgmtRO",
        "largeBlobs",
        "authnrCfg",
        "uvAcfg",
        "credMgmt",
        "setMinPINLength",
        "makeCredUvNotRqd",
        "clientPin",
        "alwaysUv",
        "ep",
    ];
    let map = opts
        .iter()
        .filter(|key| !consumer || **key!="ep")
        .map(|s| {
            (
                Value::text_string(s.to_string()),
                Value::bool_value(match *s {
                    "clientPin" => pin,
                    "alwaysUv" => policy.always_uv,
                    "makeCredUvNotRqd" => !policy.always_uv,
                    "ep" => policy.ep,
                    _ => true,
                }),
            )
        })
        .collect();
    fields.push((4, Value::map(map)));
    let algs = [
        -7, -35, -36, -47, -267, -268, -8, -53, -48, -49, -50, -56, -57, -59, -60, -37, -38, -39,
        -257, -258, -259,
    ];
    let list = algs
        .into_iter()
        .filter(|a| (!filtered || *a != -59) && !policy.disabled.contains(a))
        .map(|a| sk_cbor::cbor_map! {"alg"=>cbor_int!(a),"type"=>"public-key"})
        .collect();
    fields.push((10, Value::array(list)));
    fields
}
fn validate_info(v: &Value) -> Result<(), i64> {
    validate_profile(v, false, false)
}
fn validate_profile(v: &Value, pin: bool, filtered: bool) -> Result<(), i64> {
    let pairs = v.clone().extract_map().ok_or(0i64)?;
    let mut seen = std::collections::BTreeMap::new();
    for (k, value) in pairs {
        let key = k
            .extract_unsigned()
            .and_then(|n| i64::try_from(n).ok())
            .ok_or(0i64)?;
        if seen.insert(key, value).is_some() {
            return Err(key);
        }
    }
    for (k, expected) in profile(pin, filtered) {
        if seen.remove(&k) != Some(expected) {
            return Err(k);
        }
    }
    for k in [25, 30] {
        if seen
            .remove(&k)
            .and_then(|v| v.extract_byte_string())
            .map(|b| b.len())
            != Some(32)
        {
            return Err(k);
        }
    }
    if seen
        .remove(&20)
        .and_then(|v| v.extract_unsigned())
        .is_none()
    {
        return Err(20);
    }
    if let Some(k) = seen.keys().next() {
        return Err(*k);
    }
    Ok(())
}
fn check_info(v: &Value) {
    validate_info(v).expect("invalid GetInfo field");
}
fn bytes(v: &Value, k: i64) -> Vec<u8> {
    field(v, k).extract_byte_string().unwrap()
}
fn command(bus: &str, cmd: u8, v: Value) -> Value {
    let mut request_bytes = vec![cmd];
    sk_cbor::write(v, &mut request_bytes).unwrap();
    request(bus, &request_bytes)
}
fn native_probe(input:Value){
    if std::env::var_os("FIDONT_NATIVE_PROBE").is_none(){return}
    use std::{process::{Command,Stdio},io::Write};
    let mode=std::env::args().nth(1).unwrap();
    let mut child=Command::new("./fidont-native-cases").args(["--negative",mode.strip_prefix("negative-").unwrap()]).stdin(Stdio::piped()).spawn().unwrap();
    let mut bytes=Vec::new();
    sk_cbor::write(input,&mut bytes).unwrap();
    child.stdin.take().unwrap().write_all(&bytes).unwrap();
    assert!(child.wait().unwrap().success(),"native probe failed");
}
fn verify(alg: i64, key: &Value, message: &[u8], signature: &[u8]) -> bool {
    use fn_dsa::{DomainContext, HASH_ID_RAW, VerifyingKey, VerifyingKeyStandard};
    use p256::ecdsa::{Signature, VerifyingKey as EcKey, signature::Verifier};
    match alg {
        -7 => {
            assert_eq!(field(key, 1), cbor_int!(2));
            assert_eq!(field(key, -1), cbor_int!(1));
            let mut sec = vec![4];
            sec.extend(bytes(key, -2));
            sec.extend(bytes(key, -3));
            let vk = EcKey::from_sec1_bytes(&sec).unwrap();
            Signature::from_der(signature).is_ok_and(|s| vk.verify(message, &s).is_ok())
        }
        -59 | -60 => {
            assert_eq!(field(key, 1), cbor_int!(7));
            let pk = bytes(key, -1);
            assert_eq!(pk[0], if alg == -59 { 9 } else { 10 });
            VerifyingKeyStandard::decode(&pk)
                .is_some_and(|k| k.verify(signature, &DomainContext(&[]), &HASH_ID_RAW, message))
        }
        _ => panic!("unsupported COSE algorithm"),
    }
}
fn cross(from: &str, to: &str, alg: i64, rejection: Option<u8>) {
    use sha2::{Digest, Sha256};
    use sk_cbor::{cbor_array, cbor_bytes, cbor_map};
    assert!(matches!(to, "hid" | "ccid"));
    let rp = "qual.fidont.test";
    let hash = Sha256::digest(rp.as_bytes());
    let params = cbor_map! {
            1=>cbor_bytes!(rand::random::<[u8;32]>().to_vec()),
            2=>cbor_map!{"id"=>rp},
            3=>cbor_map!{"id"=>cbor_bytes!(rand::random::<[u8;16]>().to_vec()),"name"=>"qualification"},
            4=>cbor_array![cbor_map!{"alg"=>cbor_int!(alg),"type"=>"public-key"}],
            7=>cbor_map!{"rk"=>false},
        };
    if let Some(status) = rejection {
        let mut request = vec![1];
        sk_cbor::write(params, &mut request).unwrap();
        assert_eq!(usb::exchange(from, &request), [status]);
        return;
    }
    let uv = std::env::var_os("FIDONT_NEGATIVE_UV").is_some();
    let authorize = |cmd, body| {
        if uv {
            assert!(matches!(std::env::args().nth(1).as_deref(), Some("negative-clean" | "negative-raw")));
            lifecycle::authorize_negative(body, cmd, rp)
        } else { body }
    };
    let make = command(from, 1, authorize(1, params));
    let auth = bytes(&make, 2);
    assert!(auth.len() > 55 && auth.starts_with(&hash) && auth[32] & 0x41 == 0x41);
    if uv { assert_ne!(auth[32] & 4, 0, "missing makeCredential UV"); }
    let n = u16::from_be_bytes([auth[53], auth[54]]) as usize;
    assert!(n > 0 && 55 + n < auth.len());
    let key = sk_cbor::read(&auth[55 + n..]).unwrap();
    assert_eq!(field(&key, 3), cbor_int!(alg));
    let challenge = rand::random::<[u8; 32]>();
    let assertion = command(
        to,
        2,
        authorize(2, cbor_map! {
            1=>rp,2=>cbor_bytes!(challenge.to_vec()),
            3=>cbor_array![cbor_map!{"id"=>cbor_bytes!(auth[55..55+n].to_vec()),"type"=>"public-key"}],
        }),
    );
    let mut message = bytes(&assertion, 2);
    assert!(message.len() >= 37 && message.starts_with(&hash) && message[32] & 1 == 1);
    if uv { assert_ne!(message[32] & 4, 0, "missing getAssertion UV"); }
    message.extend(challenge);
    let mut sig = bytes(&assertion, 3);
    let native=||native_probe(cbor_map!{1=>key.clone(),2=>cbor_bytes!(message.clone()),3=>cbor_bytes!(sig.clone())});
    if std::env::args().nth(1).as_deref()==Some("negative-raw") {
        assert_eq!(alg,-7);
        if verify(alg,&key,&message,&sig){std::process::exit(20)}
        let Ok(parsed)=p256::ecdsa::Signature::from_slice(&sig) else{std::process::exit(21)};
        if !verify(alg,&key,&message,parsed.to_der().as_bytes()){std::process::exit(21)}
        native();
        return;
    }
    if std::env::args().nth(1).as_deref()==Some("negative-clean"){
        if !verify(alg,&key,&message,&sig){std::process::exit(21)}
        native();
    }
    assert!(verify(alg, &key, &message, &sig), "invalid signature");
    *sig.last_mut().unwrap() ^= 1;
    assert!(
        !verify(alg, &key, &message, &sig),
        "corrupted signature accepted"
    );
}
fn advance(previous: u32, data: &[u8]) -> u32 {
    assert!(data.len() >= 37);
    let next = u32::from_be_bytes(data[33..37].try_into().unwrap());
    assert!(
        next > previous || (previous == 0 && next == 0),
        "signature counter regressed"
    );
    next
}

// A single test-only credential. No private keys cross the transport.
fn resident(action: &str, bus: &str) {
    use sha2::{Digest, Sha256};
    use sk_cbor::{cbor_array, cbor_bytes, cbor_map};
    let rp = "resident.fidont.test";
    let hash = Sha256::digest(rp);
    let path = "/run/fidont-test/registration";
    let counter = "/run/fidont-test/counter";
    if action == "reset" || action == "deleted" {
        let info = request(bus, &[4]);
        assert!(field(&info, 4).extract_map().unwrap().contains(&(
            Value::text_string("clientPin".into()),
            Value::bool_value(action == "deleted")
        )));
        if action == "reset" {
            check_info(&info);
        }
        return;
    }
    if action == "create" {
        let user = rand::random::<[u8; 16]>().to_vec();
        let make = command(
            bus,
            1,
            cbor_map! {
              1=>cbor_bytes!(rand::random::<[u8;32]>().to_vec()),2=>cbor_map!{"id"=>rp},
              3=>cbor_map!{"id"=>cbor_bytes!(user.clone()),"name"=>"resident"},
              4=>cbor_array![cbor_map!{"alg"=>-7,"type"=>"public-key"}],7=>cbor_map!{"rk"=>true}
            },
        );
        let auth = bytes(&make, 2);
        assert!(auth.starts_with(&hash) && auth[32] & 65 == 65);
        std::fs::write(counter, &auth[33..37]).unwrap();
        std::fs::write(path, [user, auth.clone()].concat()).unwrap();
        std::io::stdout().write_all(&auth).unwrap();
        return;
    }
    let raw = std::fs::read(path).unwrap();
    let (user, auth) = raw.split_at(16);
    let n = u16::from_be_bytes([auth[53], auth[54]]) as usize;
    let id = &auth[55..55 + n];
    let key = sk_cbor::read(&auth[55 + n..]).unwrap();
    assert!(matches!(action, "hidden" | "visible"));
    for discover in [false, true] {
        let challenge = rand::random::<[u8; 32]>().to_vec();
        let mut data = vec![2];
        let body = if discover {
            cbor_map! {1=>rp,2=>cbor_bytes!(challenge.clone())}
        } else {
            cbor_map! {1=>rp,2=>cbor_bytes!(challenge.clone()),3=>cbor_array![cbor_map!{"id"=>cbor_bytes!(id.to_vec()),"type"=>"public-key"}]}
        };
        sk_cbor::write(body, &mut data).unwrap();
        let out = usb::exchange(bus, &data);
        if action == "hidden" {
            assert_eq!(out, [0x2e]);
            continue;
        }
        assert_eq!(out[0], 0);
        let a = sk_cbor::read(&out[1..]).unwrap();
        let mut msg = bytes(&a, 2);
        assert!(msg.starts_with(&hash) && msg[32] & 1 == 1);
        if discover {
            for (k, v) in [(1, id), (4, user)] {
                assert!(field(&a, k).extract_map().unwrap().contains(&(
                    Value::text_string("id".into()),
                    Value::byte_string(v.to_vec())
                )));
            }
        }
        let previous = u32::from_be_bytes(std::fs::read(counter).unwrap().try_into().unwrap());
        let next = advance(previous, &msg);
        msg.extend(challenge);
        assert!(verify(-7, &key, &msg, &bytes(&a, 3)));
        std::fs::write(counter, next.to_be_bytes()).unwrap();
    }
}
fn selected_case(id: &str, transport: &str) -> Option<String> {
    match transport {
        "both" => Some(id.into()),
        "hid" | "ccid" => match id.split('.').collect::<Vec<_>>().as_slice() {
            ["info", bus] if *bus == transport => Some(id.into()),
            ["cross", from, _, alg] if *from == transport => {
                Some(format!("same.{transport}.{transport}.{alg}"))
            }
            _ => None,
        },
        _ => panic!("invalid test transport"),
    }
}

fn planned_cases(base: &str, policy: &settings::Policy, transport: &str, mode: &str) -> Vec<String> {
    let mut cases = Vec::new();
    let mut inventory = base.trim_end().to_string();
    for alg in &policy.disabled {
        if ![-7, -59, -60].contains(alg) {
            inventory.push_str(&format!("\ncross.hid.ccid.{alg} regression\ncross.ccid.hid.{alg} regression"));
        }
    }
    for line in inventory.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut cols = line.split_whitespace();
        let Some(id) = selected_case(cols.next().expect("nonempty case"), transport) else {
            continue;
        };
        if cols.next() == Some("regression") && mode != "regression" {
            continue;
        }
        let mut id = id;
        if !id.starts_with("info.") {
            let alg = id.rsplit('.').next().unwrap().parse::<i64>().unwrap();
            if policy.disabled.contains(&alg) || policy.always_uv {
                let kind = if policy.disabled.contains(&alg) { "reject" } else { "uv-required" };
                id = format!("{kind}.{}", id.split_once('.').unwrap().1);
            }
        }
        cases.push(id);
    }
    cases
}

#[test]
fn dashboard_factory_checks_rs1_on_both_buses() {
    let factory = settings::Policy::factory(true);
    let cases = planned_cases(CASES, &factory, "both", "regression");
    assert_eq!(cases.len(), 10);
    assert_eq!(&cases[8..], ["reject.hid.ccid.-65535", "reject.ccid.hid.-65535"]);
    assert_eq!(planned_cases(CASES, &factory, "both", "integrity"), ["info.hid", "info.ccid"]);
    assert_eq!(planned_cases(CASES, &settings::Policy::factory(false), "both", "regression"), cases[..8]);
}

#[test]
fn current_profile_preserves_cases_across_blank_lines() {
    let policy = settings::Policy::parse("0:0:4:1:-65535,-7").unwrap();
    let input = format!("  # comment\n\n{CASES}\n  \ninfo.hid integrity\n");
    let cases = planned_cases(&input, &policy, "ccid", "regression");
    assert_eq!(cases, ["info.ccid", "reject.ccid.ccid.-7", "same.ccid.ccid.-59",
        "same.ccid.ccid.-60", "reject.ccid.ccid.-65535"]);
    let enabled = settings::Policy::parse("0:0:4:1:").unwrap();
    assert_eq!(planned_cases(CASES, &enabled, "both", "regression").len(), 8);
}

#[test]
fn transport_selection() {
    for bus in ["hid", "ccid"] {
        let cases: Vec<_> = CASES
            .lines()
            .filter_map(|l| selected_case(l.split_whitespace().next()?, bus))
            .collect();
        assert_eq!(cases.len(), 4);
        assert_eq!(cases[0], format!("info.{bus}"));
        assert!(
            cases[1..]
                .iter()
                .all(|id| id.starts_with(&format!("same.{bus}.{bus}.")))
        );
    }
}

#[path = "qualification/lifecycle.rs"]
mod lifecycle;
#[path = "qualification/attestation.rs"]
mod attestation;
fn main() {
    use sk_cbor::cbor_map;
    if let [mode, bus] = std::env::args().skip(1).collect::<Vec<_>>().as_slice()
        && mode == "attestation"
    {
        return attestation::run(bus);
    }
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if let [mode, batch, issuer] = args.as_slice()
        && mode == "profile-issuer"
    {
        use fidont_pi::attestation::{BatchKeyAlg, CertSigAlg, root_ca_cert_and_subject};
        use std::io::Write;
        BatchKeyAlg::parse(batch).expect("fixture batch algorithm");
        let cert = root_ca_cert_and_subject(CertSigAlg::parse(issuer).expect("issuer")).0;
        std::io::stdout().write_all(&cert).unwrap();
        return;
    }
    if let [mode, minimum, always] = args.as_slice()
        && mode == "seed-policy"
    {
        return settings::seed(minimum, always);
    }
    if let [mode, action] = args.as_slice()
        && mode == "lifecycle"
    {
        lifecycle::lifecycle(action);
        return;
    }
    if let [mode, pin, filtered, remaining] = args.as_slice()
        && mode == "snapshot"
    {
        let mut prev = None;
        for bus in ["hid", "ccid"] {
            let info = request(bus, &[4]);
            validate_profile(&info, pin.parse().unwrap(), filtered.parse().unwrap()).unwrap();
            assert_eq!(
                field(&info, 20).extract_unsigned(),
                Some(remaining.parse().unwrap())
            );
            if let Some(old) = prev.replace(stable(&info)) {
                assert_eq!(old, stable(&info));
            }
        }
        return;
    }
    if let [mode, bus] = args.as_slice()
        && mode == "account"
    {
        lifecycle::account(bus);
        return;
    }
    if args == ["identity"] {
        println!(
            "{}",
            concat!(
                "FIDONT_TEST_ID=",
                env!("FIDONT_BUILD_COMMIT"),
                ":",
                env!("FIDONT_SOURCE_SHA256"),
                ":",
                env!("FIDONT_BUILD_OPENSK_COMMIT"),
                ":",
                env!("FIDONT_VENDOR_SHA256"),
                ":",
                env!("FIDONT_BUILD_TARGET"),
                ";"
            )
        );
        return;
    }
    if let [mode, action, bus] = args.as_slice()
        && mode == "resident"
    {
        resident(action, bus);
        return;
    }
    if let [mode, bus] = args.as_slice()
        && matches!(mode.as_str(), "exchange" | "pair")
    {
        let mut req = Vec::new();
        std::io::stdin().take(7610).read_to_end(&mut req).unwrap();
        std::io::stdout()
            .write_all(&if mode == "pair" {
                usb::assertion_pair(bus, &req)
            } else {
                usb::exchange(bus, &req)
            })
            .unwrap();
        return;
    }
    if let [mode,bus] = args.as_slice() && mode.starts_with("negative-"){
        assert!(matches!(bus.as_str(),"hid"|"ccid"));
        match mode.as_str(){
            "negative-raw"|"negative-clean"=>cross(bus,bus,-7,None),
            "negative-versions"|"negative-aaguid"|"negative-info"=>{
                let info=request(bus,&[4]);
                if mode=="negative-info"{native_probe(cbor_map!{1=>info.clone()});check_info(&info)}else{
                    let field=if mode=="negative-versions"{1}else{3};
                    match validate_info(&info){Ok(())=>std::process::exit(20),Err(k) if k!=field=>std::process::exit(21),_=>{}}
                    let mut fields=info.clone().extract_map().unwrap();
                    assert!(!fields.iter().any(|(k,_)|k.clone().extract_unsigned()==Some(field as u64)));
                    fields.push(profile(false,false).into_iter().find(|(k,_)|*k==field).map(|(_,v)|(cbor_int!(field),v)).unwrap());
                    native_probe(cbor_map!{1=>info,2=>fields.last().unwrap().1.clone()});
                    check_info(&Value::map(fields));
                }
            }
            _=>panic!("unknown negative scenario")
        }
        if std::env::var_os("FIDONT_NEGATIVE_UV").is_some() {
            println!("verified uv");
        } else { println!("verified"); }
        return
    }
    assert!(args.len() == 1 && matches!(args[0].as_str(), "integrity" | "regression"));
    let transport = std::env::var("FIDONT_TEST_BUS").unwrap_or_else(|_| "both".into());
    let mut passed = Vec::new();
    let mut baseline = None;
    let mut elapsed = Vec::new();
    let policy = settings::Policy::selected();
    for id in planned_cases(CASES, &policy, &transport, &args[0]) {
        let start = std::time::Instant::now();
        eprintln!("running {id}");
        if std::env::var_os("FIDONT_DASHBOARD_JOB").is_some() {
            std::fs::write("/run/fidont-test/current",format!("rust {id}")).unwrap();
        }
        match id.split('.').collect::<Vec<_>>().as_slice() {
            ["info", bus] => {
                let v = request(bus, &[4]);
                check_info(&v);
                if let Some(previous) = baseline.replace(stable(&v)) {
                    assert_eq!(previous, stable(&v));
                }
                if std::env::var_os("FIDONT_FIXTURE").is_some() {
                    let mut buf = Vec::new();
                    sk_cbor::write(v, &mut buf).unwrap();
                    std::fs::write(format!("/run/fidont-test/{bus}.cbor"), buf).unwrap();
                }
            }
            ["cross" | "same", from, to, alg] => cross(from, to, alg.parse().unwrap(), None),
            [kind @ ("reject" | "uv-required"), from, to, alg] => {
                cross(from, to, alg.parse().unwrap(), Some(if *kind == "reject" { 0x26 } else { 0x36 }));
            }
            _ => panic!("invalid case"),
        }
        elapsed.push(start.elapsed().as_millis());
        if std::env::var_os("FIDONT_DASHBOARD_JOB").is_some() {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open("/run/fidont-test/events")
                .unwrap();
            writeln!(f, "rust {} {}", id, elapsed.last().unwrap()).unwrap();
        }
        passed.push(id)
    }
    assert!(!passed.is_empty());
    println!(
        r#"{{"runner":"rust","source":"{}","platform":"{}","mode":"{}","ok":true,"cases":{:?},"elapsed_ms":{:?},"profile":"{}","configurationDigest":"{}","session":"{}"}}"#,
        env!("FIDONT_SOURCE_SHA256"),
        std::env::consts::ARCH,
        args[0],
        passed,
        elapsed,
        if settings::current() { "current" } else { "factory" },
        std::env::var("FIDONT_CONFIG_DIGEST").unwrap_or_default(),
        std::env::var("FIDONT_SESSION").unwrap_or_default()
    );
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ccid_status() {
        for status in [1, 2] {
            let frame = [status, 0x91, 0];
            assert_eq!(ccid_payload(&frame, true), Ok(None));
            assert!(ccid_payload(&frame, false).is_err());
        }
        for invalid in [
            &[0x91, 0][..],
            &[3, 0x91, 0],
            &[1, 1, 0x91, 0],
            &[0x90, 0],
            &[0x6a, 0x80],
        ] {
            assert!(ccid_payload(invalid, true).is_err());
        }
        assert_eq!(ccid_payload(&[0, 0x90, 0], true), Ok(Some(&[0][..])));
    }
    #[test]
    fn counters() {
        let mut data = [0; 37];
        assert_eq!(advance(0, &data), 0);
        data[36] = 2;
        assert_eq!(advance(1, &data), 2);
        for previous in [2, 3] {
            assert!(std::panic::catch_unwind(|| advance(previous, &data)).is_err());
        }
    }
    #[test]
    fn unique_cases() {
        let ids = CASES
            .trim()
            .lines()
            .skip(1)
            .map(|l| l.split_whitespace().next().unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ids.len(), 8);
        assert!(ids.contains("info.ccid") && ids.contains("info.hid"));
    }
    #[test]
    fn get_info_negative_controls() {
        let mut fields = factory_fields();
        fields.extend([
            (20, cbor_int!(136)),
            (25, Value::byte_string(vec![0; 32])),
            (30, Value::byte_string(vec![1; 32])),
        ]);
        let build = |pairs: Vec<(i64, Value)>| {
            Value::map(pairs.into_iter().map(|(k, v)| (cbor_int!(k), v)).collect())
        };
        assert_eq!(validate_info(&build(fields.clone())), Ok(()));
        for (index, (key, _)) in fields.iter().enumerate() {
            let mut missing = fields.clone();
            missing.remove(index);
            assert_eq!(validate_info(&build(missing)), Err(*key));
            let mut malformed = fields.clone();
            malformed[index].1 = if *key == 14 {
                cbor_int!(0)
            } else {
                Value::bool_value(true)
            };
            assert_eq!(validate_info(&build(malformed)), Err(*key));
        }
        fields.push((99, cbor_int!(1)));
        assert_eq!(validate_info(&build(fields)), Err(99));
        assert!(sk_cbor::read(&[0xa2, 1, 0, 1, 1]).is_err());
    }
}
