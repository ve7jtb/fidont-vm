//! Disposable fixture only. The host verifies certificates and signatures.
use super::*;
use sk_cbor::{cbor_array, cbor_bytes, cbor_map};
use std::process::{Command, Stdio};

const ALGS: [i64; 21] = [
    -7, -35, -36, -47, -267, -268, -8, -53, -48, -49, -50, -56, -57, -59, -60, -37, -38, -39, -257,
    -258, -259,
];
fn make(alg: i64, pref: &str, challenge: [u8; 32]) -> Vec<u8> {
    let mut entries = cbor_map! {
        1=>cbor_bytes!(challenge.to_vec()),
        2=>cbor_map!{"id"=>"touchly2.attestation.invalid"},
        3=>cbor_map!{"id"=>cbor_bytes!(rand::random::<[u8;32]>().to_vec()),"name"=>"test"},
        4=>cbor_array![cbor_map!{"alg"=>cbor_int!(alg),"type"=>"public-key"}],
        7=>cbor_map!{"rk"=>false,"uv"=>false},
    }
    .extract_map()
    .unwrap();
    if pref != "default" {
        entries.push((cbor_int!(11), cbor_array![pref]));
    }
    let mut req = vec![1];
    sk_cbor::write(Value::map(entries), &mut req).unwrap();
    req
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn run(bus: &str) {
    assert!(matches!(bus, "hid" | "ccid"));
    assert_eq!(std::env::var("FIDONT_FIXTURE").as_deref(), Ok("1"));
    let mut failed = false;
    // Run forced packed last. Do not discard earlier evidence on transport errors.
    for pref in ["default", "mtc", "none", "packed"] {
        for alg in ALGS {
            let challenge = rand::random();
            let req = make(alg, pref, challenge);
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["exchange", bus])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&req).unwrap();
            let result = child.wait_with_output().unwrap();
            let raw = if result.status.success() {
                result.stdout
            } else {
                vec![]
            };
            if raw.first() != Some(&0) {
                failed = true;
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            println!(
                r#"["rust","{bus}",{alg},"{pref}","{}","{}"]"#,
                hex(&challenge),
                hex(&raw)
            );
        }
    }
    if failed {
        std::process::exit(1);
    }
}

#[test]
fn matrix_request_coverage() {
    let mut seen = std::collections::BTreeSet::new();
    for alg in ALGS {
        for p in ["default", "mtc", "none", "packed"] {
            let buf = make(alg, p, [1; 32]);
            let req = sk_cbor::read(&buf[1..]).unwrap();
            assert_eq!(buf[0], 1);
            assert_eq!(field(&req, 7), cbor_map! {"rk"=>false,"uv"=>false});
            assert_eq!(
                field(&req, 4),
                cbor_array![cbor_map! {"alg"=>cbor_int!(alg),"type"=>"public-key"}]
            );
            let prefs = req
                .extract_map()
                .unwrap()
                .into_iter()
                .find(|(k, _)| k == &cbor_int!(11));
            assert_eq!(
                prefs.map(|(_, v)| v),
                (p != "default").then(|| cbor_array![p])
            );
            assert!(seen.insert((alg, p)));
        }
    }
    assert_eq!(seen.len(), 4 * ALGS.len());
}
