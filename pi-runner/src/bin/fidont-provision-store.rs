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
        Ok(Self { store })
    }

    fn save(&self, out_path: &Path) -> Result<(), String> {
        let tmp_path = out_path.with_extension("bin.tmp");
        {
            let mut file = fs::File::create(&tmp_path)
                .map_err(|e| format!("Failed to create {}: {e}", tmp_path.display()))?;
            let storage = self.store.storage();
            let total_pages = storage.num_pages();
            for page in 0..total_pages {
                let slice = storage
                    .read_slice(StorageIndex { page, byte: 0 }, PAGE_SIZE)
                    .map_err(|e| format!("read_slice page {page} failed: {e:?}"))?;
                file.write_all(&slice)
                    .map_err(|e| format!("write page {page} failed: {e}"))?;
            }
            file.sync_all().map_err(|e| format!("sync_all failed: {e}"))?;
        }
        fs::rename(&tmp_path, out_path)
            .map_err(|e| format!("rename to {} failed: {e}", out_path.display()))?;
        Ok(())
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

fn main() {
    let mut store_in: Option<PathBuf> = None;
    let mut store_out: Option<PathBuf> = None;
    let mut ckey_cbor_path: Option<PathBuf> = None;
    let mut cx5c_der_path: Option<PathBuf> = None;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--store" => store_in = it.next().map(PathBuf::from),
            "--out" => store_out = it.next().map(PathBuf::from),
            "--classical-key-cbor" => ckey_cbor_path = it.next().map(PathBuf::from),
            "--classical-cert-der" => cx5c_der_path = it.next().map(PathBuf::from),
            _ => {
                eprintln!(
                    "Usage: fidont-provision-store --store <store.bin> [--out <out.bin>] [--classical-key-cbor <ckey.cbor> --classical-cert-der <cert.der>]"
                );
                std::process::exit(2);
            }
        }
    }

    let store_path = store_in.unwrap_or_else(|| {
        eprintln!("Missing required --store <store.bin>");
        std::process::exit(2);
    });

    let mut store = OfflineStore::open(&store_path).unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        std::process::exit(1);
    });

    let pages = store.store.storage().num_pages();
    let aaguid = store.aaguid().unwrap_or([0; 16]);
    let rks = store
        .iter_credentials()
        .map(|it| it.filter_map(Result::ok).count())
        .unwrap_or(0);
    let batch = store.get_attestation(AttestationId::Batch).ok().flatten();
    let ent = store.get_attestation(AttestationId::Enterprise).ok().flatten();

    println!(
        "[before] pages={} ({} KiB), aaguid={:02x?}, rks={}, batch={}, enterprise={}B",
        pages,
        (pages * PAGE_SIZE) / 1024,
        aaguid,
        rks,
        batch
            .as_ref()
            .map(|b| describe_batch(&b.certificate))
            .unwrap_or_else(|| "None".to_string()),
        ent.as_ref().map(|e| e.certificate.len()).unwrap_or(0),
    );

    if let (Some(ckey_p), Some(cx5c_p)) = (ckey_cbor_path, cx5c_der_path) {
        let ckey_bytes = fs::read(&ckey_p).expect("Failed to read --classical-key-cbor");
        let cx5c_bytes = fs::read(&cx5c_p).expect("Failed to read --classical-cert-der");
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

        let verify_batch = store
            .get_attestation(AttestationId::Batch)
            .unwrap()
            .unwrap();
        println!(
            "[after]  batch={}",
            describe_batch(&verify_batch.certificate)
        );

        let dest = store_out.unwrap_or(store_path);
        store.save(&dest).unwrap_or_else(|e| {
            eprintln!("Save failed: {e}");
            std::process::exit(1);
        });
        println!("[saved]  {}", dest.display());
    }
}
