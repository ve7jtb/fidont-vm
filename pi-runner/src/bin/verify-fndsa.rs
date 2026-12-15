//! Host-side check of the exact public key and assertion bytes returned over USB.
use fidont_pi::credentials::parse_hex;
use fn_dsa::{DomainContext, HASH_ID_RAW, VerifyingKey, VerifyingKeyStandard};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [alg, public, message, signature] = args.as_slice() else {
        eprintln!("Expected COSE algorithm, public key, message and signature (hex)");
        std::process::exit(2);
    };
    let key = parse_hex(public).expect("public key");
    let message = parse_hex(message).expect("signed bytes");
    let signature = parse_hex(signature).expect("signature");
    let logn = match alg.as_str() {
        "-59" => 9,
        "-60" => 10,
        _ => std::process::exit(2),
    };
    let valid = key.first() == Some(&logn)
        && VerifyingKeyStandard::decode(&key)
            .is_some_and(|vk| vk.verify(&signature, &DomainContext(&[]), &HASH_ID_RAW, &message));
    if !valid {
        std::process::exit(1);
    }
}
