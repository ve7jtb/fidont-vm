//! Black-box host diagnostics, separate from the authenticator daemon.
extern crate alloc;
#[cfg(target_os = "linux")]
#[path = "qualification/usb.rs"]
mod usb;
#[cfg(not(target_os = "linux"))]
mod usb {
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
fn check_info(v: &Value) {
    use sk_cbor::cbor_array;
    for (k, expected) in [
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
        (13, cbor_int!(4)),
        (15, cbor_int!(32)),
        (16, cbor_int!(8)),
        (22, cbor_array!["mtc", "packed"]),
        (31, cbor_array![1, 2, 3]),
    ] {
        assert_eq!(field(v, k), expected, "GetInfo {k}");
    }
    stable(v);
    assert_eq!(field(v, 14), cbor_int!(260));
    assert_eq!(
        field(v, 3),
        Value::byte_string(vec![
            222, 173, 190, 239, 0, 0, 0, 0, 0, 0, 222, 173, 190, 239, 0, 0
        ])
    );
    assert_eq!(
        field(v, 1),
        Value::array(
            ["U2F_V2", "FIDO_2_0", "FIDO_2_1", "FIDO_2_3"]
                .map(|s| Value::text_string(s.into()))
                .to_vec()
        )
    );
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
        .map(|s| {
            (
                Value::text_string(s.to_string()),
                Value::bool_value(!matches!(*s, "clientPin" | "alwaysUv" | "ep")),
            )
        })
        .collect();
    assert_eq!(field(v, 4), Value::map(map));
    let algs = [
        -7, -35, -36, -47, -267, -268, -8, -53, -48, -49, -50, -56, -57, -59, -60, -257,
    ];
    let list = algs
        .into_iter()
        .map(|a| sk_cbor::cbor_map! {"alg"=>cbor_int!(a),"type"=>"public-key"})
        .collect();
    assert_eq!(field(v, 10), Value::array(list));
}
fn bytes(v: &Value, k: i64) -> Vec<u8> {
    field(v, k).extract_byte_string().unwrap()
}
fn command(bus: &str, cmd: u8, v: Value) -> Value {
    let mut request_bytes = vec![cmd];
    sk_cbor::write(v, &mut request_bytes).unwrap();
    request(bus, &request_bytes)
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
fn cross(from: &str, to: &str, alg: i64) {
    use sha2::{Digest, Sha256};
    use sk_cbor::{cbor_array, cbor_bytes, cbor_map};
    assert_ne!(from, to);
    let rp = "qual.fidont.test";
    let hash = Sha256::digest(rp.as_bytes());
    let make = command(
        from,
        1,
        cbor_map! {
            1=>cbor_bytes!(rand::random::<[u8;32]>().to_vec()),
            2=>cbor_map!{"id"=>rp},
            3=>cbor_map!{"id"=>cbor_bytes!(rand::random::<[u8;16]>().to_vec()),"name"=>"qualification"},
            4=>cbor_array![cbor_map!{"alg"=>cbor_int!(alg),"type"=>"public-key"}],
            7=>cbor_map!{"rk"=>false},
        },
    );
    let auth = bytes(&make, 2);
    assert!(auth.len() > 55 && auth.starts_with(&hash) && auth[32] & 0x41 == 0x41);
    let n = u16::from_be_bytes([auth[53], auth[54]]) as usize;
    assert!(n > 0 && 55 + n < auth.len());
    let key = sk_cbor::read(&auth[55 + n..]).unwrap();
    assert_eq!(field(&key, 3), cbor_int!(alg));
    let challenge = rand::random::<[u8; 32]>();
    let assertion = command(
        to,
        2,
        cbor_map! {
            1=>rp,2=>cbor_bytes!(challenge.to_vec()),
            3=>cbor_array![cbor_map!{"id"=>cbor_bytes!(auth[55..55+n].to_vec()),"type"=>"public-key"}],
        },
    );
    let mut message = bytes(&assertion, 2);
    assert!(message.len() >= 37 && message.starts_with(&hash) && message[32] & 1 == 1);
    message.extend(challenge);
    let mut sig = bytes(&assertion, 3);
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
    if matches!(action, "enumerated" | "updated" | "empty") {
        // Decode the unmodified CTAP response independently of the JS parser.
        let mut data = Vec::new();
        std::io::stdin().take(16385).read_to_end(&mut data).unwrap();
        assert_eq!(data[0], 0);
        let result = sk_cbor::read(&data[1..]).unwrap();
        if action == "empty" {
            assert_eq!(field(&result, 1), cbor_int!(0));
            return;
        }
        for (index, expected) in [(7, id), (6, user)] {
            assert!(field(&result, index).extract_map().unwrap().contains(&(
                Value::text_string("id".into()),
                Value::byte_string(expected.to_vec())
            )));
        }
        if action == "updated" {
            assert!(field(&result, 6).extract_map().unwrap().contains(&(
                Value::text_string("name".into()),
                Value::text_string("updated".into())
            )));
        }
        return;
    }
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
fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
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
        && mode == "exchange"
    {
        let mut req = Vec::new();
        std::io::stdin().take(7610).read_to_end(&mut req).unwrap();
        std::io::stdout()
            .write_all(&usb::exchange(bus, &req))
            .unwrap();
        return;
    }
    assert!(args.len() == 1 && matches!(args[0].as_str(), "integrity" | "regression"));
    let mut passed = Vec::new();
    let mut baseline = None;
    let mut elapsed = Vec::new();
    for line in CASES.trim().lines().filter(|l| !l.starts_with('#')) {
        let mut cols = line.split_whitespace();
        let id = cols.next().unwrap();
        if cols.next() == Some("regression") && args[0] != "regression" {
            continue;
        }
        let start = std::time::Instant::now();
        eprintln!("running {id}");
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
            ["cross", from, to, alg] => cross(from, to, alg.parse().unwrap()),
            _ => panic!("invalid case"),
        }
        elapsed.push(start.elapsed().as_millis());
        passed.push(id)
    }
    assert!(!passed.is_empty());
    println!(
        r#"{{"runner":"rust","platform":"{}","mode":"{}","ok":true,"cases":{:?},"elapsed_ms":{:?},"session":"{}"}}"#,
        std::env::consts::ARCH,
        args[0],
        passed,
        elapsed,
        std::env::var("FIDONT_SESSION").unwrap_or_default()
    );
}
#[cfg(test)]
mod tests {
    use super::*;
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
    #[should_panic]
    fn bad_firmware() {
        check_info(&sk_cbor::cbor_map! {14=>0})
    }
}
