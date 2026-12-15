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
fn check_info(v: &Value) {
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
fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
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
    for line in CASES.trim().lines().filter(|l| !l.starts_with('#')) {
        let mut cols = line.split_whitespace();
        let id = cols.next().unwrap();
        if cols.next() == Some("regression") && args[0] != "regression" {
            continue;
        }
        eprintln!("running {id}");
        match id.split('.').collect::<Vec<_>>().as_slice() {
            ["info", bus] => check_info(&request(bus, &[4])),
            ["cross", from, to, alg] => cross(from, to, alg.parse().unwrap()),
            _ => panic!("invalid case"),
        }
        passed.push(id)
    }
    assert!(!passed.is_empty());
    println!(
        r#"{{"runner":"rust","platform":"{}","mode":"{}","ok":true,"cases":{:?}}}"#,
        std::env::consts::ARCH,
        args[0],
        passed
    );
}
#[cfg(test)]
mod tests {
    use super::*;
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
