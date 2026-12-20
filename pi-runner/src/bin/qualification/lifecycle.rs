// Only the private dummy_hcd fixture may use this test account. PIN material
// never leaves the runner and is removed with the session's temporary state.
use super::{bytes, command, field, usb};
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use sha2::{Digest, Sha256};
use sk_cbor::{Value, cbor_bytes, cbor_int, cbor_map};
use zeroize::Zeroizing;

fn mac(key: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut h = Hmac::<Sha256>::new_from_slice(key).unwrap();
    h.update(data);
    h.finalize().into_bytes()[..16].to_vec()
}
fn send(code: u8, body: Value) -> Option<Value> {
    let mut data = vec![code];
    sk_cbor::write(body, &mut data).unwrap();
    let reply = usb::exchange("hid", &data);
    assert_eq!(reply.first(), Some(&0), "native lifecycle operation failed");
    (reply.len() > 1).then(|| sk_cbor::read(&reply[1..]).unwrap())
}
fn fresh_pin(minimum: usize) -> Zeroizing<String> {
    assert!((4..=63).contains(&minimum));
    // ASCII has identical byte and code-point lengths. Never split UTF-8.
    let mut value = Zeroizing::new(format!("{:032x}{:032x}", rand::random::<u128>(), rand::random::<u128>()));
    value.truncate(minimum.max(16));
    value
}

#[test]
fn pin_policy_boundaries() {
    for n in [4, 16, 17, 32, 63] {
        let pin = fresh_pin(n);
        assert_eq!(pin.chars().count(), n.max(16));
        assert!(pin.len() < 64);
        assert_ne!(*pin, *fresh_pin(n));
    }
}

fn pin(op: u8) -> Vec<u8> {
    scoped_pin(op, None)
}

// PIN management stays on local HID. Only the disposable negative fixture
// requests makeCredential/getAssertion permissions, scoped to its test RP.
fn scoped_pin(op: u8, rp: Option<&str>) -> Vec<u8> {
    let path = if rp.is_some() { "/run/fidont-test/negative-pin" }
               else { "/run/fidont-test/lifecycle-pin" };
    let key = field(&command("hid", 6, cbor_map! {1=>1,2=>2}), 1);
    let public =
        p256::PublicKey::from_sec1_bytes(&[vec![4], bytes(&key, -2), bytes(&key, -3)].concat())
            .unwrap();
    let sk = p256::SecretKey::from_slice(&rand::random::<[u8; 32]>()).unwrap();
    let pubkey = sk.public_key().to_sec1_point(false);
    let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), public.as_affine());
    let secret = Sha256::digest(shared.raw_secret_bytes());
    let agree = cbor_map! {1=>2,3=>-25,-1=>1,-2=>cbor_bytes!(pubkey.as_bytes()[1..33].to_vec()),-3=>cbor_bytes!(pubkey.as_bytes()[33..].to_vec())};
    let encrypt = |buf: &mut [u8]| {
        let mut cipher = cbc::Encryptor::<aes::Aes256>::new_from_slices(&secret, &[0; 16]).unwrap();
        for block in buf.chunks_exact_mut(16) {
            cipher.encrypt_block_mut(block.into());
        }
    };
    let mut prev = Vec::new();
    if op != 3 {
        let old = Zeroizing::new(std::fs::read(path).unwrap());
        prev.extend_from_slice(&Sha256::digest(&*old)[..16]);
        encrypt(&mut prev);
    }
    if op == 9 {
        let result = command(
            "hid",
            6,
            match rp {
                Some(id) => cbor_map! {1=>1,2=>9,3=>agree,6=>cbor_bytes!(prev),9=>3,10=>id},
                None => cbor_map! {1=>1,2=>9,3=>agree,6=>cbor_bytes!(prev),9=>4},
            },
        );
        let mut token = bytes(&result, 2);
        assert!(matches!(token.len(), 16 | 32));
        let mut cipher = cbc::Decryptor::<aes::Aes256>::new_from_slices(&secret, &[0; 16]).unwrap();
        for block in token.chunks_exact_mut(16) {
            cipher.decrypt_block_mut(block.into());
        }
        return token;
    }
    assert!(op == 3 || op == 4);
    let fresh = fresh_pin(super::settings::Policy::selected().minimum as usize);
    let mut enc = vec![0; 64];
    enc[..fresh.len()].copy_from_slice(fresh.as_bytes());
    encrypt(&mut enc);
    let tag = mac(&secret, &[enc.clone(), prev.clone()].concat());
    let previous = (!prev.is_empty()).then(|| Value::byte_string(prev));
    let body = sk_cbor::cbor_map_options! {1=>1,2=>op,3=>agree,4=>cbor_bytes!(tag),5=>cbor_bytes!(enc),6=>previous};
    send(6, body);
    std::fs::write(path, fresh.as_bytes()).unwrap();
    vec![]
}
pub(super) fn authorize_negative(body: Value, cmd: u8, rp: &str) -> Value {
    assert_eq!(std::env::var("FIDONT_NEGATIVE_FIXTURE").as_deref(), Ok("1"));
    let baseline = std::env::var("FIDONT_NEGATIVE_UV").unwrap() == "baseline";
    if cmd == 1 && baseline {
        assert!(!std::path::Path::new("/run/fidont-test/negative-pin").exists());
        scoped_pin(3, Some(rp));
    }
    let token = Zeroizing::new(scoped_pin(9, Some(rp)));
    let tag = mac(&token, &bytes(&body, cmd.into()));
    let idx = match cmd { 1 => 8, 2 => 6, _ => unreachable!() };
    let mut params = body.extract_map().unwrap();
    params.push((cbor_int!(idx), cbor_bytes!(tag)));
    params.push((cbor_int!(idx + 1), cbor_int!(1)));
    Value::map(params)
}
fn manage(token: &[u8], sub: u8, params: Option<Value>) -> Option<Value> {
    let mut msg = vec![sub];
    if let Some(v) = &params {
        sk_cbor::write(v.clone(), &mut msg).unwrap();
    }
    send(
        10,
        sk_cbor::cbor_map_options! {1=>sub,2=>params,3=>1,4=>cbor_bytes!(mac(token,&msg))},
    )
}
pub(super) fn lifecycle(action: &str) {
    assert_eq!(std::env::var("FIDONT_FIXTURE").as_deref(), Ok("1"));
    if action == "set-pin" {
        pin(3);
        return;
    }
    if action == "change-pin" {
        pin(4);
        return;
    }
    assert!(matches!(action, "update" | "delete" | "empty"));
    let token = Zeroizing::new(pin(9));
    let count = field(&manage(&token, 1, None).unwrap(), 1);
    if action == "empty" {
        assert_eq!(count, cbor_int!(0));
        return;
    }
    assert_eq!(count, cbor_int!(1));
    let rp = "resident.fidont.test";
    let rps = manage(&token, 2, None).unwrap();
    assert!(field(&rps, 3).extract_map().unwrap().contains(&(
        Value::text_string("id".into()),
        Value::text_string(rp.into())
    )));
    let raw = std::fs::read("/run/fidont-test/registration").unwrap();
    let (user, auth) = raw.split_at(16);
    let len = u16::from_be_bytes([auth[53], auth[54]]) as usize;
    let id = &auth[55..55 + len];
    let descriptor = cbor_map! {"id"=>cbor_bytes!(id.to_vec()),"type"=>"public-key"};
    let verify_entry = |updated: bool| {
        let item = manage(
            &token,
            4,
            Some(cbor_map! {1=>cbor_bytes!(Sha256::digest(rp).to_vec())}),
        )
        .unwrap();
        for (index, expected) in [(7, id), (6, user)] {
            assert!(field(&item, index).extract_map().unwrap().contains(&(
                Value::text_string("id".into()),
                Value::byte_string(expected.to_vec())
            )));
        }
        if updated {
            assert!(field(&item, 6).extract_map().unwrap().contains(&(
                Value::text_string("name".into()),
                Value::text_string("updated".into())
            )));
        }
    };
    verify_entry(action == "delete");
    if action == "update" {
        manage(
            &token,
            7,
            Some(
                cbor_map! {2=>descriptor,3=>cbor_map!{"id"=>cbor_bytes!(user.to_vec()),"name"=>"updated","displayName"=>"Updated"}},
            ),
        );
        verify_entry(true);
    } else {
        manage(&token, 6, Some(cbor_map! {2=>descriptor}));
    }
}

// Independently challenge each matrix registration by ID on both transports.
pub(super) fn account(bus: &str) {
    use sk_cbor::cbor_array;
    use std::io::Read;
    let mut buf = Vec::new();
    std::io::stdin().take(16384).read_to_end(&mut buf).unwrap();
    let entry = sk_cbor::read(&buf).unwrap();
    let rp = field(&entry, 1).extract_text_string().unwrap();
    assert!(matches!(
        rp.as_str(),
        "accounts.fidont.test" | "other.fidont.test"
    ));
    let id = bytes(&entry, 2);
    let key = sk_cbor::read(&bytes(&entry, 3)).unwrap();
    let alg = opensk::ctap::data_formats::extract_integer(field(&key, 3)).unwrap();
    let hidden = field(&entry, 4) == Value::bool_value(true);
    for domain in [rp.as_str(), "wrong.fidont.test"] {
        let challenge = rand::random::<[u8; 32]>();
        let mut req = vec![2];
        sk_cbor::write(cbor_map!{1=>domain,2=>cbor_bytes!(challenge.to_vec()),3=>cbor_array![cbor_map!{"id"=>cbor_bytes!(id.clone()),"type"=>"public-key"}]},&mut req).unwrap();
        let resp = usb::exchange(bus, &req);
        if hidden || domain != rp {
            assert_eq!(resp, [0x2e]);
            continue;
        }
        assert_eq!(resp[0], 0);
        let a = sk_cbor::read(&resp[1..]).unwrap();
        let mut data = bytes(&a, 2);
        assert!(data.len() >= 37 && data.starts_with(&Sha256::digest(domain)) && data[32] & 1 == 1);
        data.extend(challenge);
        assert!(super::verify(alg, &key, &data, &bytes(&a, 3)));
    }
}
