//! Offline `wasefire-store` (`store.bin` / Nordic `_store`) inspector and classical batch (`cKey`/`cX5c`) updater.
//!
//! Supports both 24 KiB (6-page) Nordic nRF52840 `_store` flash images and 128–256 KiB `fidont-pi` / `fidont-vm` `store.bin` images.

use opensk::api::persist::{Attestation, AttestationId, Persist, PersistIter};
use opensk::ctap::status_code::CtapResult;
use opensk::ctap::{cbor_read, cbor_write};
use sk_cbor::Value;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use wasefire_store::{BufferOptions, BufferStorage, Storage, StorageIndex, Store};

const PAGE_SIZE: usize = 0x1000;

struct OfflineStore {
    source_sha256: String,
    store: Store<BufferStorage>,
}

impl OfflineStore {
    fn open(path: &Path) -> Result<Self, String> {
        let data = fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        if data.len() < 2 * PAGE_SIZE || data.len() % PAGE_SIZE != 0 {
            return Err(format!(
                "Invalid wasefire-store image size {} bytes (must be a multiple of {} >= {})",
                data.len(),
                PAGE_SIZE,
                2 * PAGE_SIZE
            ));
        }
        use sha2::{Digest, Sha256};
        let source_sha256 = format!("{:x}", Sha256::digest(&data));
        Self::from_bytes(data, source_sha256)
    }

    fn from_bytes(data: Vec<u8>, source_sha256: String) -> Result<Self, String> {
        let opts = BufferOptions {
            word_size: 4,
            page_size: PAGE_SIZE,
            max_word_writes: 2,
            max_page_erases: 10_000,
            strict_mode: false,
        };
        let storage = BufferStorage::new(data.into_boxed_slice(), opts);
        let store = Store::new(storage)
            .map_err(|(err, _)| format!("wasefire-store initialization failed: {err:?}"))?;
        if store.storage().num_pages() >= 16 {
            fidont_pi::env::validate_image(&store).map_err(|e| e.to_string())?;
        }
        Ok(Self { store, source_sha256 })
    }

    fn save(&self, out_path: &Path, migrate: bool) -> Result<(), String> {
        fidont_pi::publish_private(out_path, migrate, |file| {
            let storage = self.store.storage();
            let total_pages = storage.num_pages();
            for page in 0..total_pages {
                let slice = storage
                    .read_slice(StorageIndex { page, byte: 0 }, PAGE_SIZE)
                    .map_err(|e| format!("read_slice page {page} failed: {e:?}"))?;
                file.write_all(&slice)
                    .map_err(|e| format!("write page {page} failed: {e}"))?;
            }
            Ok(())
        })
    }
}

impl Persist for OfflineStore {
    fn find(&self, key: usize) -> CtapResult<Option<Vec<u8>>> {
        Ok(self.store.find(key)?)
    }

    fn insert(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
        self.store.insert(key, value)?;
        Ok(())
    }

    fn remove(&mut self, key: usize) -> CtapResult<()> {
        self.store.remove(key)?;
        Ok(())
    }

    fn iter(&self) -> CtapResult<PersistIter<'_>> {
        Ok(Box::new(self.store.iter()?.map(|handle| match handle {
            Ok(h) => Ok(h.get_key()),
            Err(e) => Err(e.into()),
        })))
    }
}

fn describe_batch(cert_bytes: &[u8]) -> String {
    if let Ok(val) = cbor_read(cert_bytes)
        && let Some(entries) = val.extract_map()
    {
        let mut keys_summary = Vec::new();
        for (k, v) in entries {
            if let Some(name) = k.extract_text_string() {
                match name.as_str() {
                    "cKey" => {
                        if let Some(b) = v.extract_byte_string() {
                            let alg_desc = match cbor_read(&b) {
                                Ok(av) => match av.extract_array() {
                                    Some(arr) if !arr.is_empty() => format!("{:?}", arr[0]),
                                    _ => format!("{}B", b.len()),
                                },
                                _ if b.len() == 32 => "raw-P256(-7)".to_string(),
                                _ => format!("{}B", b.len()),
                            };
                            keys_summary.push(format!("cKey({}B, alg={})", b.len(), alg_desc));
                        }
                    }
                    "cX5c" => {
                        if let Some(b) = v.extract_byte_string() {
                            keys_summary.push(format!("cX5c({}B)", b.len()));
                        }
                    }
                    "x5c" => {
                        if let Some(b) = v.extract_byte_string() {
                            keys_summary.push(format!("x5c({}B)", b.len()));
                        }
                    }
                    "fmt" => {
                        if let Some(s) = v.extract_text_string() {
                            keys_summary.push(format!("fmt={s}"));
                        }
                    }
                    _ => keys_summary.push(name),
                }
            }
        }
        return format!("MTC({}B: {})", cert_bytes.len(), keys_summary.join(", "));
    }
    format!("X509/Raw({}B)", cert_bytes.len())
}

// Optional offline import. Only bind a single explicitly supplied issuer after
// OpenSSL verifies the active leaf against that issuer without system roots.
fn verify_root(store: &OfflineStore, path: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    use sha2::{Digest, Sha256};
    use std::process::{Command, Stdio};
    let batch = store
        .get_attestation(AttestationId::Batch)
        .map_err(|e| format!("{e:?}"))?
        .ok_or("missing batch")?;
    let cert = &batch.certificate;
    let leaf = fidont_pi::attestation::checked_packed_leaf(&batch, &store.aaguid().map_err(|_| "invalid AAGUID")?)?
        .ok_or("no packed certificate")?;
    let pem = fs::read_to_string(path).map_err(|e| e.to_string())?;
    if pem.matches("-----BEGIN").count() != 1 || !pem.contains("-----BEGIN CERTIFICATE-----") {
        return Err("expected one PEM root".into());
    }
    let root = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(path)
        .args(["-outform", "DER"])
        .output()
        .map_err(|e| e.to_string())?;
    if !root.status.success() {
        return Err("invalid root".into());
    }
    let mut child = Command::new("openssl")
        .args(["verify", "-trusted"])
        .arg(path)
        .stdout(Stdio::null())
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut input = child.stdin.take().unwrap();
    let encoded = fidont_pi::metadata::base64_encode(&leaf);
    let lines = encoded
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(
            "
",
        );
    let result = writeln!(
        input,
        "-----BEGIN CERTIFICATE-----
{lines}
-----END CERTIFICATE-----"
    );
    drop(input);
    if !child.wait().map_err(|e| e.to_string())?.success() || result.is_err() {
        return Err("issuer verification failed".into());
    }
    Ok((Sha256::digest(cert).to_vec(), root.stdout))
}

// Reuse the same chain verification as explicit provisioning. Compare the
// decoded DER as well, so trailing bytes cannot survive the release export.
fn check_bound_root(image: &OfflineStore, der: &[u8]) -> Result<(), String> {
    let path = std::env::temp_dir().join(format!("fidont-issuer-{:032x}.pem", rand::random::<u128>()));
    let mut file = fs::File::create_new(&path).map_err(|e| e.to_string())?;
    let checked = (|| -> Result<(), String> {
        let encoded = fidont_pi::metadata::base64_encode(der);
        let body = encoded.as_bytes().chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap()).collect::<Vec<_>>().join("\n");
        writeln!(file, "-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----")
            .map_err(|e| e.to_string())?;
        drop(file);
        let (_, decoded) = verify_root(image, &path)?;
        if decoded != der {
            return Err("Non-canonical issuer certificate".into());
        }
        Ok(())
    })();
    fs::remove_file(path).map_err(|e| e.to_string())?;
    checked
}

fn bind_root(store: &mut OfflineStore, path: &Path) -> Result<(), String> {
    let (cert_hash, der) = verify_root(store, path)?;
    fidont_pi::attestation::bind_external(store, &cert_hash, &der)
}

// Output only public inclusion evidence. Derive the COSE key from the actual
// provisioned key rather than copying the public key out of the statement.
fn vm_mtc(store: &OfflineStore) -> Result<(), String> {
    use fidont_pi::{env::PiEnv, metadata::base64_encode};
    use opensk::api::private_key::PrivateKey;
    use opensk::ctap::mtc::{MtcProof, ProvisionedMtcAttestation, compute_mtc_root_hash};
    let aaguid = store.aaguid().map_err(|e| format!("{e:?}"))?;
    let guid: String = aaguid.iter().map(|b| format!("{b:02x}")).collect();
    let digest = &store.source_sha256;
    for (role, id) in [("batch", AttestationId::Batch), ("enterprise", AttestationId::Enterprise)] {
        let Some(att) = store.get_attestation(id).map_err(|e| format!("{e:?}"))? else {
            return Err(format!("missing {role} attestation"));
        };
        let mtc = ProvisionedMtcAttestation::from_bytes(&att.certificate)
            .ok_or_else(|| format!("missing {role} MTC descriptor"))?;
        let key = PrivateKey::<PiEnv>::from_attestation_bytes(&att.wrapped_private_key)
            .ok_or("invalid MTC key")?;
        let mut public = Vec::new();
        cbor_write(Value::from(key.get_pub_key().map_err(|e| format!("{e:?}"))?), &mut public)
            .map_err(|e| format!("{e:?}"))?;
        let cert = mtc.cert;
        let proof = MtcProof::from_tls_bytes(&cert.mtc_proof).ok_or("missing MTC inclusion proof")?;
        let root = compute_mtc_root_hash::<opensk::env::Sha<PiEnv>>(&cert, &public, &aaguid)
            .ok_or("invalid MTC inclusion proof")?;
        println!("{role} {guid} {digest} {} {} {} {} {} {}", base64_encode(&cert.ca_id), cert.serial,
            proof.start, proof.end, base64_encode(&root), base64_encode(&public));
    }
    Ok(())
}

const IDENTITY: &str = concat!(
    "FIDONT_PROVISION_IDENTITY={\"fidont_vm_commit\":\"",
    env!("FIDONT_BUILD_COMMIT"),
    "\",\"opensk_commit\":\"",
    env!("FIDONT_BUILD_OPENSK_COMMIT"),
    "\",\"fidont_vm_version\":\"",
    env!("CARGO_PKG_VERSION"),
    "\",\"source_sha256\":\"",
    env!("FIDONT_SOURCE_SHA256"),
    "\",\"vendor_sha256\":\"",
    env!("FIDONT_VENDOR_SHA256"),
    "\",\"rust_toolchain\":\"",
    env!("FIDONT_BUILD_RUST_TOOLCHAIN"),
    "\",\"target\":\"",
    env!("FIDONT_BUILD_TARGET"),
    "\"}\0"
);

fn usage_error(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(2)
}

fn rebuild_release_store(image: &OfflineStore) -> Result<OfflineStore, String> {
    if !(16..=64).contains(&image.store.storage().num_pages()) {
        return Err("Expected a Pi VM store".into());
    }
    let entries = fidont_pi::credentials::list(image)
        .map_err(|e| format!("Unreadable credential inventory: {e:?}"))?;
    if !entries.is_empty() {
        return Err("Release store contains active or disabled credentials".into());
    }
    if image.pin_hash().map_err(|e| format!("Cannot verify PIN state: {e:?}"))?.is_some() {
        return Err("Release store contains a user PIN".into());
    }
    use fidont_pi::attestation::{self, BatchProfile};
    use opensk::api::persist::keys::AAGUID;
    use sha2::{Digest, Sha256};
    let size = image.store.storage().num_pages() * PAGE_SIZE;
    let mut clean = OfflineStore::from_bytes(vec![0xff; size], String::new())?;
    let err = |e| format!("Invalid release material: {e:?}");
    let guid = image.aaguid().map_err(err)?;
    if image.find(AAGUID).map_err(err)?.is_some() {
        clean.insert(AAGUID, &guid).map_err(err)?;
    }
    let batch = image.get_attestation(AttestationId::Batch).map_err(err)?
        .ok_or("Release store has no provisioned batch attestation")?;
    let leaf = attestation::checked_packed_leaf(&batch, &guid)?;
    clean.set_attestation(AttestationId::Batch, Some(&batch)).map_err(err)?;
    if let Some(ent) = image.get_attestation(AttestationId::Enterprise).map_err(err)? {
        attestation::checked_packed_leaf(&ent, &guid)?;
        clean.set_attestation(AttestationId::Enterprise, Some(&ent)).map_err(err)?;
    }
    // Legacy images without a profile get their issuer bound by the builder.
    if image.find(attestation::PACKED_PROFILE).map_err(err)?.is_some() {
        match attestation::read_profile(image) {
            BatchProfile::Generated(cfg) => {
                // Generated identities are deterministic. Compare the signed leaf
                // (including SPKI, issuer, AAGUID and signature) in its entirety.
                let expected = attestation::generate_packed_attestation(cfg, &guid)?;
                if leaf.as_ref() != Some(&expected.leaf_cert_der) {
                    return Err("Generated profile disagrees with signed leaf".into());
                }
                attestation::write_profile(&mut clean, cfg).map_err(err)?;
            }
            BatchProfile::External(root) => {
                check_bound_root(image, &root)?;
                attestation::bind_external(&mut clean, &Sha256::digest(&batch.certificate), &root)?;
            }
            _ => return Err("Invalid release profile".into()),
        }
    }
    // Every logical input record must be accounted for by the typed encoders.
    for key in image.iter().map_err(err)? {
        let key = key.map_err(err)?;
        if key != fidont_pi::env::IMAGE_RECORD && image.find(key).map_err(err)? != clean.find(key).map_err(err)? {
            return Err(format!("Unexpected device record {key} in release store"));
        }
    }
    Ok(clean)
}

fn validate_release_store(image: &OfflineStore) -> Result<(), String> {
    rebuild_release_store(image).map(drop)
}

fn export_release_store(image: &OfflineStore, output: &Path) -> Result<(), String> {
    let mut clean = rebuild_release_store(image)?;
    fidont_pi::env::seal_image(&mut clean.store).map_err(|e| e.to_string())?;
    validate_release_store(&clean)?;
    clean.save(output, true)
}

// Repair only a byte-for-byte match to the signed legacy test leaf.
fn repair_batch(source: &Path, dest: &Path, seed: Option<&Path>) -> Result<(), String> {
    use fidont_pi::attestation::{self, BatchKeyAlg, CertSigAlg, PackedAttestationConfig};
    let _guard = fidont_pi::lock_store(source).map_err(|e| e.to_string())?;
    let mut image = OfflineStore::open(source)?;
    if image.store.storage().num_pages() < 16 { return Err("Pi store required".into()); }
    let err = |e| format!("Batch repair: {e:?}");
    let guid = image.aaguid().map_err(err)?;
    let original = image.get_attestation(AttestationId::Batch).map_err(err)?.ok_or("no batch")?;
    let cfg = PackedAttestationConfig {batch_key: BatchKeyAlg::P521, cert_sig: CertSigAlg::MlDsa87};
    let expected = attestation::generate_packed_attestation(cfg, &guid)?;
    if original.certificate != expected.leaf_cert_der ||
        attestation::checked_packed_leaf(&original, &guid)?.is_none() {
        return Err("not the legacy P-521 / ML-DSA-87 test identity".into());
    }
    if let Some(path) = seed {
        use opensk::ctap::mtc::ProvisionedMtcAttestation;
        let factory = OfflineStore::open(path)?;
        validate_release_store(&factory)?;
        let mut batch = factory.get_attestation(AttestationId::Batch).map_err(err)?.ok_or("missing batch")?;
        if guid != factory.aaguid().map_err(err)? || !fidont_pi::metadata::valid_batch_mtc(&batch, &guid) {
            return Err("untrusted MTC seed".into());
        }
        let mut mtc = ProvisionedMtcAttestation::from_bytes(&batch.certificate).ok_or("invalid MTC")?;
        mtc.classical_key = Some(original.wrapped_private_key);
        mtc.classical_x5c = Some(original.certificate);
        batch.certificate = mtc.to_bytes().map_err(err)?;
        image.set_attestation(AttestationId::Batch, None).map_err(err)?;
        image.set_attestation(AttestationId::Batch, Some(&batch)).map_err(err)?;
        let actual = image.get_attestation(AttestationId::Batch).map_err(err)?.ok_or("missing restored batch")?;
        if actual.certificate != batch.certificate || !fidont_pi::metadata::valid_batch_mtc(&actual, &guid) {
            return Err("MTC readback mismatch".into());
        }
    }
    attestation::write_profile(&mut image, cfg).map_err(err)?;
    fidont_pi::env::seal_image(&mut image.store).map_err(|e| e.to_string())?;
    let before = OfflineStore::open(source)?;
    if before.source_sha256 != image.source_sha256 { return Err("source changed".into()); }
    for store in [&before, &image] {
        for key in store.iter().map_err(err)? {
            let k = key.map_err(err)?;
            use opensk::api::persist::keys;
            if seed.is_some() && (matches!(k, keys::ATTESTATION_CERTIFICATE | keys::ATTESTATION_PRIVATE_KEY | keys::ATTESTATION_ID)
                || keys::ATTESTATION_CERTIFICATE_EXTRA_SHARDS.contains(&k)) { continue; }
            if !matches!(k, attestation::PACKED_PROFILE | attestation::PROFILE_TAIL | fidont_pi::env::IMAGE_RECORD)
                && before.find(k).map_err(err)? != image.find(k).map_err(err)? {
                return Err(format!("unexpected change to record {k}"));
            }
        }
    }
    if !matches!(attestation::read_profile(&image), attestation::BatchProfile::Generated(c) if c == cfg) {
        return Err("profile failed readback".into());
    }
    image.save(dest, true)
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let path_ok = |value: &String| !value.is_empty() && !value.starts_with("--");
    if args.first().is_some_and(|a| a == "--repair-packed") {
        if args.len() != 3 || !args[1..].iter().all(path_ok) {
            usage_error("--repair-packed INPUT NEW_OUTPUT");
        }
        repair_batch(Path::new(&args[1]), Path::new(&args[2]), None).unwrap_or_else(|e| usage_error(&e));
        return;
    }
    if args.first().is_some_and(|a| a == "--restore-dual") {
        if args.len() != 4 || !args[1..].iter().all(path_ok) {
            usage_error("--restore-dual INPUT FACTORY NEW_OUTPUT");
        }
        repair_batch(Path::new(&args[1]), Path::new(&args[3]), Some(Path::new(&args[2]))).unwrap_or_else(|e| usage_error(&e));
        return;
    }
    let valid = match args.first().map(String::as_str) {
        Some("--export-release-store") => args.len() == 3 && path_ok(&args[1]) && path_ok(&args[2]),
        Some("--build-info") => args.len() == 1,
        Some("--metadata" | "--conformance-metadata") if args.len() == 4 => {
            path_ok(&args[1]) && args[2] == "--root-pem" && path_ok(&args[3])
        }
        Some("--validate-release-store" | "--metadata" | "--conformance-metadata" | "--vm-metadata" | "--vm-mtc" | "--validate-scp" | "--initialize-scp") =>
            args.len() == 2 && path_ok(&args[1]),
        _ => true,
    };
    if !valid {
        usage_error("Invalid arguments or missing path");
    }
    if std::env::args().nth(1).as_deref() == Some("--build-info") {
        println!(
            "{}",
            IDENTITY
                .trim_start_matches("FIDONT_PROVISION_IDENTITY=")
                .trim_end_matches('\0')
        );
        return;
    }
    if args.first().is_some_and(|a| matches!(a.as_str(), "--validate-release-store" | "--export-release-store")) {
        let path = Path::new(&args[1]);
        if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            usage_error("Release store must be a regular file");
        }
        OfflineStore::open(path).and_then(|image| {
            if args[0] == "--export-release-store" {
                export_release_store(&image, Path::new(&args[2]))
            } else {
                validate_release_store(&image)
            }
        })
            .unwrap_or_else(|e| usage_error(&e));
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--vm-mtc") {
        let path = std::env::args_os().nth(2).expect("--vm-mtc STORE");
        let image = OfflineStore::open(Path::new(&path)).expect("cannot read VM store");
        vm_mtc(&image).unwrap_or_else(|e| {
            eprintln!("Invalid VM MTC attestation: {e}");
            std::process::exit(1);
        });
        return;
    }
    let bound = std::env::args().nth(1).as_deref() == Some("--vm-metadata");
    let conformance = args.first().is_some_and(|a| a == "--conformance-metadata");
    if bound || conformance || std::env::args().nth(1).as_deref() == Some("--metadata") {
        let path = std::env::args_os().nth(2).expect("--metadata STORE");
        let image = OfflineStore::open(Path::new(&path)).expect("cannot read VM store");
        assert!(image.store.storage().num_pages() >= 16, "VM store required");
        if bound {
            validate_release_store(&image).unwrap_or_else(|e| usage_error(&e));
        }
        let issuer = std::env::args_os().nth(3).map(|flag| {
            assert!(!bound, "VM evidence requires the persisted issuer");
            assert_eq!(flag, "--root-pem");
            let root = std::env::args_os().nth(4).expect("--root-pem PATH");
            verify_root(&image, Path::new(&root))
                .expect("VM packed root mismatch")
                .1
        });
        let statement = fidont_pi::env::PiEnv::offline_metadata(conformance, image.store, issuer)
            .expect("cannot generate VM metadata");
        if bound {
            println!(r#"{{"store_sha256":"{}","statement":{statement}}}"#, image.source_sha256);
        } else {
            println!("{statement}");
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--validate-scp") {
        let path = std::env::args_os().nth(2).expect("--validate-scp PATH");
        if fs::read(path).ok().and_then(|bytes|
            fidont_pi::scp::certs::ScpKeySeeds::from_bytes(&bytes)).is_none() {
            eprintln!("Cannot load existing SCP identity; restore a valid backup");
            std::process::exit(1);
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--initialize-scp") {
        let path = std::env::args_os().nth(2).expect("--initialize-scp PATH");
        fidont_pi::scp::certs::ScpKeySeeds::load_or_create(Some(Path::new(&path)))
            .expect("initialize SCP identity");
        return;
    }
    let mut migrate = false;
    let mut prepare = false;
    let mut issuer: Option<PathBuf> = None;
    let mut store_in: Option<PathBuf> = None;
    let mut store_out: Option<PathBuf> = None;
    let mut ckey_cbor_path: Option<PathBuf> = None;
    let mut cx5c_der_path: Option<PathBuf> = None;
    let mut batch_x5c_der_path: Option<PathBuf> = None;
    let mut ent_x5c_der_path: Option<PathBuf> = None;

    let mut it = args.iter();
    let mut seen = std::collections::HashSet::new();
    while let Some(arg) = it.next() {
        if !seen.insert(arg) {
            usage_error(&format!("Duplicate option {arg}"));
        }
        let mut path = || Some(PathBuf::from(it.next().filter(|v| path_ok(v))
            .unwrap_or_else(|| usage_error(&format!("Missing path after {arg}")))));
        match arg.as_str() {
            "--migrate-store" => migrate = true,
            "--prepare-deployment" => {
                prepare = true;
                migrate = true;
            }
            "--root-pem" => issuer = path(),
            "--store" => store_in = path(),
            "--out" => store_out = path(),
            "--classical-key-cbor" => ckey_cbor_path = path(),
            "--classical-cert-der" => cx5c_der_path = path(),
            "--batch-cert-der" => batch_x5c_der_path = path(),
            "--enterprise-cert-der" => ent_x5c_der_path = path(),
            _ => {
                eprintln!(
                    "Usage: fidont-provision-store --store <store.bin> [--out <out.bin>] [--root-pem <root.pem>] [--migrate-store | --prepare-deployment] [--classical-key-cbor <ckey.cbor> --classical-cert-der <cert.der>] [--batch-cert-der <cert.der>] [--enterprise-cert-der <cert.der>]"
                );
                std::process::exit(2);
            }
        }
    }

    let store_path = store_in.unwrap_or_else(|| {
        eprintln!("Missing required --store <store.bin>");
        std::process::exit(2);
    });

    let editing_store = migrate
        || issuer.is_some()
        || ckey_cbor_path.is_some()
        || batch_x5c_der_path.is_some()
        || ent_x5c_der_path.is_some();
    if ckey_cbor_path.is_some() != cx5c_der_path.is_some()
        || (migrate && store_out.is_none())
        || (prepare && seen.iter().any(|arg| arg.as_str() == "--migrate-store"))
        || (!editing_store && store_out.is_some())
    {
        usage_error("Invalid option combination. Supply paired classical inputs and an output for migration");
    }
    let _lock = editing_store.then(|| fidont_pi::lock_store(&store_path)
        .unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(1) }));
    let mut store = OfflineStore::open(&store_path).unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        std::process::exit(1);
    });

    let pages = store.store.storage().num_pages();
    let aaguid = store.aaguid().unwrap_or([0; 16]);
    let records = fidont_pi::credentials::list(&store)
        .unwrap_or_else(|e| usage_error(&format!("Cannot inspect credential inventory: {e:?}")));
    let rks = records.iter().filter(|c| c.enabled).count();
    let disabled = records.len() - rks;
    let eligible = validate_release_store(&store).is_ok();
    let batch = store.get_attestation(AttestationId::Batch).ok().flatten();
    let ent = store.get_attestation(AttestationId::Enterprise).ok().flatten();

    println!(
        "[before] pages={} ({} KiB), aaguid={:02x?}, rks={}, active={}, disabled={}, total={}, release_eligible={}, batch={}, enterprise={}B",
        pages,
        (pages * PAGE_SIZE) / 1024,
        aaguid,
        rks,
        rks,
        disabled,
        records.len(),
        eligible,
        batch
            .as_ref()
            .map(|b| describe_batch(&b.certificate))
            .unwrap_or_else(|| "None".to_string()),
        ent.as_ref().map(|e| e.certificate.len()).unwrap_or(0),
    );

    let editing = issuer.is_some()
        || ckey_cbor_path.is_some()
        || batch_x5c_der_path.is_some()
        || ent_x5c_der_path.is_some();
    if let (Some(ckey_p), Some(cx5c_p)) = (ckey_cbor_path, cx5c_der_path) {
        let ckey_bytes = fs::read(&ckey_p).expect("Failed to read --classical-key-cbor");
        let cx5c_bytes = fs::read(&cx5c_p).expect("Failed to read --classical-cert-der");
        fidont_pi::attestation::validate_packed_identity(&ckey_bytes, &cx5c_bytes, &store.aaguid().expect("invalid AAGUID"))
            .unwrap_or_else(|err| { eprintln!("Invalid classical pair: {err}"); std::process::exit(1) });
        let current_batch = batch.expect("Store has no Batch attestation to update!");

        let decoded = cbor_read(&current_batch.certificate)
            .expect("Existing Batch attestation certificate is not a CBOR MTC bundle");
        let mut entries = decoded
            .extract_map()
            .expect("Expected CBOR Map for ProvisionedMtcAttestation");

        entries.retain(|(k, _)| {
            k.clone()
                .extract_text_string()
                .is_none_or(|s| s != "cKey" && s != "cX5c")
        });
        entries.push((
            Value::text_string("cKey".to_string()),
            Value::byte_string(ckey_bytes),
        ));
        entries.push((
            Value::text_string("cX5c".to_string()),
            Value::byte_string(cx5c_bytes),
        ));

        let mut updated_cert_cbor = Vec::new();
        cbor_write(Value::map(entries), &mut updated_cert_cbor)
            .expect("Failed to encode updated ProvisionedMtcAttestation CBOR");

        let updated_att = Attestation {
            wrapped_private_key: current_batch.wrapped_private_key,
            certificate: updated_cert_cbor,
        };
        store
            .set_attestation(AttestationId::Batch, None)
            .expect("Failed to clear old Batch attestation");
        store
            .set_attestation(AttestationId::Batch, Some(&updated_att))
            .expect("Failed to write updated Batch attestation");

        // Never let an existing Pi sidecar describe a replacement key/certificate.
        // Nordic images have a separate layout and must not receive Pi profile keys.
        if pages >= 16 && current_batch.certificate != updated_att.certificate {
            fidont_pi::attestation::clear_profile(&mut store)
                .expect("Failed to invalidate old Pi attestation profile");
        }
        let verify_batch = store
            .get_attestation(AttestationId::Batch)
            .unwrap()
            .unwrap();
        println!(
            "[after]  batch={}",
            describe_batch(&verify_batch.certificate)
        );
    }
    if let Some(batch_x5c_p) = batch_x5c_der_path {
        let batch_x5c_bytes = fs::read(&batch_x5c_p).expect("Failed to read --batch-cert-der");
        let current_batch = store
            .get_attestation(AttestationId::Batch)
            .ok()
            .flatten()
            .expect("Store has no Batch attestation to update!");
        fidont_pi::attestation::validate_packed_identity(
            &current_batch.wrapped_private_key,
            &batch_x5c_bytes,
            &store.aaguid().expect("invalid AAGUID"),
        )
        .unwrap_or_else(|err| {
            eprintln!("Invalid batch certificate: {err}");
            std::process::exit(1);
        });
        let updated_cert = if current_batch.certificate.first() == Some(&0x30) {
            batch_x5c_bytes
        } else {
            let decoded = cbor_read(&current_batch.certificate)
                .expect("Existing Batch attestation certificate is not a CBOR MTC bundle");
            let mut entries = decoded
                .extract_map()
                .expect("Expected CBOR Map for ProvisionedMtcAttestation");
            entries.retain(|(k, _)| {
                k.clone()
                    .extract_text_string()
                    .is_none_or(|s| s != "x5c")
            });
            entries.push((
                Value::text_string("x5c".to_string()),
                Value::byte_string(batch_x5c_bytes),
            ));
            let mut encoded = Vec::new();
            cbor_write(Value::map(entries), &mut encoded)
                .expect("Failed to encode updated Batch ProvisionedMtcAttestation CBOR");
            encoded
        };
        let updated_batch = Attestation {
            wrapped_private_key: current_batch.wrapped_private_key,
            certificate: updated_cert,
        };
        store
            .set_attestation(AttestationId::Batch, None)
            .expect("Failed to clear old Batch attestation");
        store
            .set_attestation(AttestationId::Batch, Some(&updated_batch))
            .expect("Failed to write updated Batch attestation");
        let verify_batch = store
            .get_attestation(AttestationId::Batch)
            .unwrap()
            .unwrap();
        println!(
            "[after]  batch={}",
            describe_batch(&verify_batch.certificate)
        );
    }
    if let Some(ent_x5c_p) = ent_x5c_der_path {
        let ent_x5c_bytes = fs::read(&ent_x5c_p).expect("Failed to read --enterprise-cert-der");
        let current_ent = ent.expect("Store has no Enterprise attestation to update!");
        fidont_pi::attestation::validate_packed_identity(
            &current_ent.wrapped_private_key,
            &ent_x5c_bytes,
            &store.aaguid().expect("invalid AAGUID"),
        )
        .unwrap_or_else(|err| {
            eprintln!("Invalid enterprise certificate: {err}");
            std::process::exit(1);
        });
        let updated_cert = if current_ent.certificate.first() == Some(&0x30) {
            ent_x5c_bytes
        } else {
            let decoded = cbor_read(&current_ent.certificate)
                .expect("Existing Enterprise attestation certificate is not a CBOR MTC bundle");
            let mut entries = decoded
                .extract_map()
                .expect("Expected CBOR Map for Enterprise ProvisionedMtcAttestation");
            entries.retain(|(k, _)| {
                k.clone()
                    .extract_text_string()
                    .is_none_or(|s| s != "x5c")
            });
            entries.push((
                Value::text_string("x5c".to_string()),
                Value::byte_string(ent_x5c_bytes),
            ));
            let mut encoded = Vec::new();
            cbor_write(Value::map(entries), &mut encoded)
                .expect("Failed to encode updated Enterprise ProvisionedMtcAttestation CBOR");
            encoded
        };
        let updated_ent = Attestation {
            wrapped_private_key: current_ent.wrapped_private_key,
            certificate: updated_cert,
        };
        store
            .set_attestation(AttestationId::Enterprise, None)
            .expect("Failed to clear old Enterprise attestation");
        store
            .set_attestation(AttestationId::Enterprise, Some(&updated_ent))
            .expect("Failed to write updated Enterprise attestation");
        let verify_ent = store
            .get_attestation(AttestationId::Enterprise)
            .unwrap()
            .unwrap();
        println!("[after]  enterprise={}B", verify_ent.certificate.len());
    }
    if let Some(root) = issuer {
        assert!(pages >= 16, "Pi profile requires a Pi store");
        bind_root(&mut store, &root).unwrap_or_else(|e| {
            eprintln!("Could not bind external root: {e}");
            std::process::exit(1);
        });
    }
    if migrate {
        if let Some(batch) = store.get_attestation(AttestationId::Batch)
            .expect("cannot read batch attestation")
        {
            fidont_pi::attestation::checked_packed_leaf(&batch, &store.aaguid().expect("invalid AAGUID")).unwrap_or_else(|err| {
                eprintln!("Invalid batch attestation: {err}");
                std::process::exit(1);
            });
        }
        assert!(
            pages >= 16 && store_out.is_some(),
            "migration requires a Pi store and --out"
        );
    }
    if editing || migrate {
        if pages >= 16 {
            fidont_pi::env::seal_image(&mut store.store).expect("failed to seal store");
        }
        let dest = store_out.as_ref().unwrap_or(&store_path);
        use sha2::{Digest, Sha256};
        if format!("{:x}", Sha256::digest(fs::read(&store_path).expect("reread source"))) != store.source_sha256 {
            eprintln!("Store changed independently");
            std::process::exit(1);
        }
        store.save(dest, migrate || dest != &store_path).unwrap_or_else(|e| {
            eprintln!("Save failed: {e}");
            std::process::exit(1);
        });
        if prepare {
            use fidont_pi::{
                control::{ControlState, UpMode},
                env::PiEnv,
                hid::{MemoryHidTransport, SharedHid},
            };
            // Only the newly created candidate may acquire first-boot records.
            let boot = || {
                let control = std::sync::Arc::new(ControlState::new(
                    UpMode::Interactive,
                    0,
                    false,
                    PathBuf::new(),
                ));
                let env = PiEnv::new(
                    Some(dest.clone()),
                    SharedHid::new(MemoryHidTransport::default()),
                    control,
                )
                .expect("cannot open migration candidate");
                let mut ctap = opensk::Ctap::new(env);
                ctap.get_info().expect("candidate GetInfo failed");
                fs::read(&dest).expect("read initialized candidate")
            };
            let initialized = boot();
            assert!(initialized == boot(), "candidate changed on second startup");
        }
        println!("[saved]  {}", dest.display());
    }
}
