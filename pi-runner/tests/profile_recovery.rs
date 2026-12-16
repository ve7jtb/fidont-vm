use fidont_pi::attestation::{
    BatchKeyAlg, CertSigAlg, PACKED_PROFILE, PackedAttestationConfig, generate_packed_attestation,
    read_profile,
};
use fidont_pi::control::{ControlState, UpMode};
use fidont_pi::env::PiEnv;
use fidont_pi::hid::{MemoryHidTransport, SharedHid};
use opensk::api::persist::Persist;
use std::{fs, path::PathBuf, process::Command, sync::Arc};

#[test]
fn offline_migration_and_verified_external_root() {
    let dir = std::env::temp_dir().join(format!("fidont-recovery-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let original = dir.join("store.bin");
    let migrated = dir.join("migrated.bin");
    let root = dir.join("root.pem");
    let open = |path: PathBuf| {
        PiEnv::new(
            Some(path),
            SharedHid::new(MemoryHidTransport::default()),
            Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new())),
        )
        .unwrap()
    };
    fs::write(&original, vec![0xff; 32 * 4096]).unwrap();
    let tool = env!("CARGO_BIN_EXE_fidont-provision-store");
    assert!(
        Command::new(tool)
            .arg("--store")
            .arg(&original)
            .args(["--migrate-store", "--out"])
            .arg(&migrated)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fs::read(&original).unwrap(), vec![0xff; 32 * 4096]);
    let alias = dir.join("alias.bin");
    fs::hard_link(&original, &alias).unwrap();
    let before = fs::metadata(&dir).unwrap().permissions();
    let saved = fs::read(&migrated).unwrap();
    for dest in [&original, &alias, &migrated] {
        assert!(
            !Command::new(tool)
                .arg("--store")
                .arg(&original)
                .args(["--migrate-store", "--out"])
                .arg(dest)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    assert_eq!(fs::metadata(&dir).unwrap().permissions(), before);
    assert_eq!(fs::read(&original).unwrap(), vec![0xff; 32 * 4096]);
    assert_eq!(fs::read(&migrated).unwrap(), saved);
    let mut env = open(migrated.clone());
    let generated = generate_packed_attestation(
        PackedAttestationConfig {
            batch_key: BatchKeyAlg::P256,
            cert_sig: CertSigAlg::P256,
        },
        &[0; 16],
    )
    .unwrap();
    env.install_packed(&generated).unwrap();
    let before_change = fs::read(&migrated).unwrap();
    let mut request = vec![0x40, 0xa1, 0x01, 0x50];
    request.extend_from_slice(&[9; 16]);
    let reply = fidont_pi::vendor::process_vendor_command(
        &mut env, &request, opensk::ctap::Channel::Ccid,
    ).unwrap();
    assert_eq!(reply, [opensk::ctap::status_code::Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER as u8]);
    assert_eq!(env.aaguid().unwrap(), [0; 16]);
    assert_eq!(read_profile(&env).name(), "generated");
    assert_eq!(fs::read(&migrated).unwrap(), before_change);
    {
        use opensk::api::persist::AttestationId::Batch;
        let bad = dir.join("bad.bin");
        let output = dir.join("candidate.bin");
        fs::copy(&migrated, &bad).unwrap();
        let mut broken = open(bad.clone());
        let mut batch = broken.get_attestation(Batch).unwrap().unwrap();
        batch.wrapped_private_key[0] ^= 1;
        broken.set_attestation(Batch, None).unwrap();
        broken.set_attestation(Batch, Some(&batch)).unwrap();
        assert_eq!(read_profile(&broken).name(), "unknown");
        drop(broken);
        let before = fs::read(&bad).unwrap();
        let result = Command::new(tool).arg("--store").arg(&bad)
            .args(["--prepare-deployment", "--out"]).arg(&output).output().unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("do not match"));
        assert!(!output.exists());
        assert_eq!(fs::read(bad).unwrap(), before);
    }
    {
        let stale = dir.join("stale.bin");
        fs::copy(&migrated, &stale).unwrap();
        let mut other = open(stale.clone());
        other.set_aaguid(&[9; 16]).unwrap();
        assert_eq!(read_profile(&other).name(), "unknown");
        drop(other);
        let result = Command::new(tool).arg("--store").arg(&stale)
            .args(["--prepare-deployment", "--out"]).arg(dir.join("invalid"))
            .output().unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("AAGUID mismatch"));
    }
    env.remove(PACKED_PROFILE).unwrap();
    assert_eq!(read_profile(&env).name(), "unknown");
    drop(env);
    let pem = |der: &[u8]| {
        let encoded = fidont_pi::metadata::base64_encode(der);
        let lines = encoded
            .as_bytes()
            .chunks(64)
            .map(|s| std::str::from_utf8(s).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(
            &root,
            format!("-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"),
        )
        .unwrap();
    };
    let bind = || {
        Command::new(tool)
            .arg("--store")
            .arg(&migrated)
            .arg("--root-pem")
            .arg(&root)
            .output()
            .unwrap()
    };
    pem(&fidont_pi::attestation::root_ca_cert_and_subject(CertSigAlg::P384).0);
    let before = fs::read(&migrated).unwrap();
    assert!(!bind().status.success());
    assert_eq!(before, fs::read(&migrated).unwrap());
    pem(&generated.root_cert_der);
    let saved = fs::read(&migrated).unwrap();
    for args in [vec!["--out"], vec!["--out", "--store"], vec!["--out", ""],
                 vec!["--classical-key-cbor"], vec!["--root-pem", "duplicate"]] {
        let result = Command::new(tool).arg("--store").arg(&migrated)
            .arg("--root-pem").arg(&root).args(args).output().unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert_eq!(fs::read(&migrated).unwrap(), saved);
    }
    let output = bind();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(read_profile(&open(migrated.clone())).name(), "external");
    let mut env = open(migrated.clone());
    let rsa = generate_packed_attestation(
        PackedAttestationConfig { batch_key: BatchKeyAlg::P256, cert_sig: CertSigAlg::Rsa4096 },
        &[0; 16],
    ).unwrap();
    env.install_packed(&rsa).unwrap();
    env.remove(PACKED_PROFILE).unwrap();
    drop(env);
    pem(&rsa.root_cert_der);
    let result = bind();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let reopened = dir.join("reopened.bin");
    assert!(Command::new(tool).arg("--store").arg(&migrated)
        .args(["--migrate-store", "--out"]).arg(&reopened).status().unwrap().success());
    let mut env = open(reopened);
    assert!(matches!(read_profile(&env), fidont_pi::attestation::BatchProfile::External(d) if d == rsa.root_cert_der));
    use sha2::{Digest, Sha256};
    use fidont_pi::attestation::{bind_external, PROFILE_TAIL};
    assert!(env.find(PROFILE_TAIL).unwrap().is_none());
    let hash = Sha256::digest(&rsa.leaf_cert_der);
    let fixture = vec![9u8; 1500];
    bind_external(&mut env, &hash, &fixture).unwrap();
    assert!(matches!(read_profile(&env), fidont_pi::attestation::BatchProfile::External(d) if d == fixture));
    env.insert(PROFILE_TAIL, &[8; 550]).unwrap();
    assert_eq!(read_profile(&env).name(), "unknown");
    env.remove(PROFILE_TAIL).unwrap();
    assert_eq!(read_profile(&env).name(), "unknown");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn merged_revisions_follow_their_batch() {
    let c = ControlState::new(UpMode::Auto, 0, false, PathBuf::new());
    let status = |id| c.revision("algorithms", Some(id)).unwrap().1;
    let a = c.set_algorithm_enabled("cred", -7, false).unwrap();
    let b = c.set_algorithm_enabled("cred", -35, false).unwrap();
    let d = c.set_disabled_algorithms("ps", vec![]).unwrap();
    let (batch, cred, _) = c.take_algorithms((vec![], vec![])).unwrap();
    assert!(cred.contains(&-7) && cred.contains(&-35));
    let old = c.set_algorithm_enabled("cred", -7, true).unwrap();
    let new = c.set_algorithm_enabled("cred", -7, false).unwrap();
    assert_eq!(status(old), "superseded");
    assert_eq!(status(a), "applying");
    c.finish_algorithms(batch, true);
    for id in [a, b, d] {
        assert_eq!(status(id), "committed");
    }
    assert_eq!(status(new), "queued");
    let (batch, _, _) = c.take_algorithms((cred, vec![])).unwrap();
    c.finish_algorithms(batch, false);
    assert_eq!(status(new), "failed");
}

#[test]
fn reject_empty_credentials_before_queue_or_commit() {
    let c = Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new()));
    let all: Vec<i64> = opensk::ctap::SUPPORTED_CRED_PARAMS
        .iter()
        .map(|p| p.alg as i64)
        .collect();
    assert!(c.set_disabled_algorithms("cred", all.clone()).is_err());
    assert!(!c.has_pending_algorithms());
    let id = c.apply_algorithm_preset("cred", "es256").unwrap();
    assert!(c.set_algorithm_enabled("cred", -7, false).is_err());
    assert_eq!(c.revision("algorithms", None), Some((id, "queued")));
    let mut env = PiEnv::new(None, SharedHid::new(MemoryHidTransport::default()), c).unwrap();
    let before = env.read_persisted_algorithms();
    assert!(env.update_algorithms(Some(&all), Some(&[-7])).is_err());
    assert_eq!(before, env.read_persisted_algorithms());
}

#[test]
fn prepared_candidate_stays_stable_on_startup() {
    let dir = std::env::temp_dir().join(format!("fidont-init-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let original = dir.join("original.bin");
    let candidate = dir.join("candidate.bin");
    fs::write(&original, vec![0xff; 32 * 4096]).unwrap();
    assert!(
        Command::new(env!("CARGO_BIN_EXE_fidont-provision-store"))
            .arg("--store")
            .arg(&original)
            .args(["--prepare-deployment", "--out"])
            .arg(&candidate)
            .output()
            .unwrap()
            .status
            .success()
    );
    let before = fs::read(&candidate).unwrap();
    let control = Arc::new(ControlState::new(
        UpMode::Interactive,
        0,
        false,
        PathBuf::new(),
    ));
    let env = PiEnv::new(
        Some(candidate.clone()),
        SharedHid::new(MemoryHidTransport::default()),
        control.clone(),
    )
    .unwrap();
    control.publish_authenticator(&mut opensk::Ctap::new(env), None);
    assert!(before == fs::read(candidate).unwrap());
    assert!(fs::read(original).unwrap() == vec![0xff; 32 * 4096]);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn invalid_legacy_algorithm_settings_preserved() {
    let dir = std::env::temp_dir().join(format!("fidont-invalid-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("store.bin");
    let out = dir.join("candidate.bin");
    let open = || {
        PiEnv::new(
            Some(path.clone()),
            SharedHid::new(MemoryHidTransport::default()),
            Arc::new(ControlState::new(
                UpMode::Interactive,
                0,
                false,
                PathBuf::new(),
            )),
        )
    };
    let all: Vec<u8> = opensk::ctap::SUPPORTED_CRED_PARAMS
        .iter()
        .flat_map(|p| (p.alg as i64).to_le_bytes())
        .collect();
    use opensk::api::persist::keys::*;
    for (key, bad) in [
        (DISABLED_CREDENTIAL_ALGORITHMS, all),
        (DISABLED_CREDENTIAL_ALGORITHMS, vec![1]),
        (DISABLED_PREVIEW_SIGN_ALGORITHMS, vec![1; 9]),
    ] {
        open().unwrap().insert(key, &bad).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(open().is_err());
        let result = Command::new(env!("CARGO_BIN_EXE_fidont-provision-store"))
            .arg("--store")
            .arg(&path)
            .args(["--migrate-store", "--out"])
            .arg(&out)
            .output()
            .unwrap();
        assert!(!result.status.success() && !out.exists());
        assert!(before == fs::read(&path).unwrap());
        fs::remove_file(&path).unwrap();
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn legacy_denials_survive_other_waits() {
    use fidont_pi::control::{PresenceOwner::*, UpDecision};
    let c = ControlState::new(UpMode::Interactive, 0, false, PathBuf::new());
    let a = HidU2f([1; 4]);
    for owner in [a, CcidU2f] {
        c.begin_request(owner, Some([8; 32]));
        c.decline_up("test");
    }
    c.begin_up_wait(Hid);
    c.end_up_wait(Hid);
    assert_eq!(c.poll_u2f(a, [9; 32], true), None);
    assert_eq!(c.poll_u2f(a, [8; 32], false), Some(UpDecision::Decline));
    assert_eq!(c.poll_u2f(a, [8; 32], true), None);
    c.end_up_wait(CcidU2f);
    assert_eq!(c.poll_u2f(CcidU2f, [8; 32], true), None);
}

#[cfg(unix)]
#[test]
fn shared_parent_keeps_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("fidont-mode-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let store = dir.join("store.bin");
    PiEnv::new(
        Some(store.clone()),
        SharedHid::new(MemoryHidTransport::default()),
        Arc::new(ControlState::new(
            UpMode::Interactive,
            0,
            false,
            PathBuf::new(),
        )),
    )
    .unwrap();
    PackedAttestationConfig::default().save(&store).unwrap();
    let mode = |p: &PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o755);
    assert_eq!(mode(&store), 0o600);
    assert_eq!(mode(&PackedAttestationConfig::sidecar_path(&store)), 0o600);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn legacy_approvals_follow_one_request_and_expire_on_reset() {
    use fidont_pi::control::{PresenceOwner::*, UpDecision};
    let c = ControlState::new(UpMode::Interactive, 0, false, PathBuf::new());
    let a = HidU2f([1; 4]);
    for owner in [a, CcidU2f] {
        c.begin_request(owner, Some([8; 32]));
        c.approve_up("test");
    }
    assert_eq!(c.poll_u2f(a, [9; 32], true), None);
    assert_eq!(c.poll_u2f(a, [8; 32], true), Some(UpDecision::Approve));
    assert_eq!(c.poll_u2f(a, [8; 32], true), None);
    assert_eq!(c.poll_u2f(CcidU2f, [8; 32], false), None);
    assert_eq!(c.poll_u2f(CcidU2f, [8; 32], true), None);
    for owner in [a, CcidU2f] {
        c.begin_request(owner, Some([8; 32]));
        c.approve_up("test");
    }
    c.disconnect_legacy_hid();
    assert_eq!(c.poll_u2f(a, [8; 32], true), None);
    c.clear_legacy_decisions();
    assert_eq!(c.poll_u2f(CcidU2f, [8; 32], true), None);
}

#[test]
fn strict_replacements_and_idempotent_toggles() {
    let c = ControlState::new(UpMode::Interactive, 0, false, PathBuf::new());
    let id = c.set_algorithm_enabled("cred", -7, false).unwrap();
    assert_eq!(id, c.set_algorithm_enabled("cred", -7, false).unwrap());
    for scope in ["cred", "ps"] {
        assert!(c.set_disabled_algorithms(scope, vec![123456789]).is_err());
    }
    let (batch, list, _) = c.take_algorithms((vec![], vec![])).unwrap();
    assert_eq!(list, vec![-7]);
    c.finish_algorithms(batch, true);
    assert_eq!(c.revision("algorithms", Some(id)), Some((id, "committed")));
    let id = c
        .set_disabled_algorithms("cred", vec![-7, -35, -7])
        .unwrap();
    assert_eq!(
        id,
        c.set_disabled_algorithms("cred", vec![-35, -7]).unwrap()
    );
    let all = opensk::ctap::preview_sign::SUPPORTED_PREVIEW_SIGN_ALGS;
    c.set_disabled_algorithms("ps", all.to_vec()).unwrap();
    let (_, cred, ps) = c.take_algorithms((vec![], vec![])).unwrap();
    assert_eq!(cred, vec![-35, -7]);
    assert!(all.iter().all(|a| ps.contains(a)));
}

#[test]
fn renewed_prompt_honors_decline_without_replaying_an_approval() {
    use fidont_pi::control::{PresenceOwner::*, UpDecision};
    let c = ControlState::new(UpMode::Interactive, 0, false, PathBuf::new());
    for owner in [HidU2f([1; 4]), CcidU2f] {
        for timer_consumed in [false, true] {
            c.begin_request(owner, Some([8; 32]));
            c.approve_up("test");
            if timer_consumed {
                assert_eq!(c.poll_u2f(owner, [8; 32], false), None);
            }
            c.begin_request(owner, Some([8; 32]));
            c.decline_up("test");
            assert_eq!(c.poll_u2f(owner, [8; 32], true), Some(UpDecision::Decline));
            assert_eq!(c.poll_u2f(owner, [8; 32], true), None);
        }
    }
}

#[test]
fn conflicting_toggles_supersede_replacements() {
    for scope in ["cred", "ps"] {
        let c = ControlState::new(UpMode::Interactive, 0, false, PathBuf::new());
        let list = c.set_disabled_algorithms(scope, vec![-7]).unwrap();
        c.set_algorithm_enabled(scope, -7, false).unwrap();
        assert_eq!(c.revision("algorithms", Some(list)).unwrap().1, "queued");
        let toggle = c.set_algorithm_enabled(scope, -7, true).unwrap();
        let (id, cred, ps) = c.take_algorithms((vec![], vec![])).unwrap();
        assert!(cred.is_empty() && ps.is_empty());
        c.finish_algorithms(id, true);
        assert_eq!(c.revision("algorithms", Some(list)).unwrap().1, "superseded");
        assert_eq!(c.revision("algorithms", Some(toggle)).unwrap().1, "committed");
    }
}

#[test]
fn writer_ownership_survives_reopen_and_detects_external_change() {
    let dir = std::env::temp_dir().join(format!("fidont-lock-{}", rand::random::<u64>()));
    let path = dir.join("store.bin");
    let open = || PiEnv::new(Some(path.clone()), SharedHid::new(MemoryHidTransport::default()),
        Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new())));
    let owner = open().unwrap();
    assert!(open().is_err());
    let mut fresh = owner.reopen().unwrap();
    drop(owner);
    assert!(open().is_err());
    assert!(!Command::new(env!("CARGO_BIN_EXE_fidont-provision-store"))
        .arg("--store").arg(&path).args(["--migrate-store", "--out"]).arg(dir.join("out"))
        .output().unwrap().status.success());
    fs::write(&path, b"external").unwrap();
    assert!(fresh.update_algorithms(Some(&[-7]), None).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"external");
    drop(fresh);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn validation_never_creates_or_repairs_scp_identity() {
    let file = std::env::temp_dir().join(format!("fidont-scp-{}", rand::random::<u64>()));
    let validate = || Command::new(env!("CARGO_BIN_EXE_fidont-provision-store"))
        .arg("--validate-scp").arg(&file).output().unwrap().status.success();
    assert!(!validate());
    assert!(!file.exists());
    fs::write(&file, b"invalid").unwrap();
    assert!(!validate());
    assert_eq!(fs::read(&file).unwrap(), b"invalid");
    let bytes = fidont_pi::scp::certs::ScpKeySeeds::random().to_bytes();
    fs::write(&file, &bytes).unwrap();
    assert!(validate());
    assert_eq!(fs::read(&file).unwrap(), bytes);
    fs::remove_file(file).unwrap();
}

#[test]
fn atomic_batch_upload_and_effective_guid() {
    use opensk::ctap::{Channel, cbor_write};
    use sk_cbor::Value;
    let cfg = PackedAttestationConfig {
        batch_key: BatchKeyAlg::P256,
        cert_sig: CertSigAlg::P256,
    };
    let pair = generate_packed_attestation(cfg, &[9; 16]).unwrap();
    let mut bundle = vec![];
    cbor_write(
        Value::map(vec![
            (
                Value::text_string("cKey".into()),
                Value::byte_string(pair.ckey_bytes.clone()),
            ),
            (
                Value::text_string("cX5c".into()),
                Value::byte_string(pair.leaf_cert_der.clone()),
            ),
            (
                Value::text_string("x5c".into()),
                Value::byte_string(vec![0u8; 6400]),
            ),
        ]),
        &mut bundle,
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!("fidont-upload-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    for (name, cert, guid) in [
        ("broken", &bundle[..6000], 9),
        ("split", &bundle[..6000], 9),
        ("whole", &bundle[..], 9),
        ("unchanged", &pair.leaf_cert_der[..], 0),
    ] {
        let path = dir.join(name);
        fs::write(&path, vec![0xff; 32 * 4096]).unwrap();
        let mut env = PiEnv::new(
            Some(path.clone()),
            SharedHid::new(MemoryHidTransport::default()),
            Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new())),
        )
        .unwrap();
        let mut data = vec![0x40];
        let n = Value::unsigned;
        cbor_write(
            Value::map(vec![
                (n(1), Value::byte_string(vec![guid; 16])),
                (
                    n(2),
                    Value::map(vec![
                        (n(1), Value::byte_string(cert.to_vec())),
                        (n(2), Value::byte_string(pair.ckey_bytes.clone())),
                    ]),
                ),
                (n(4), n(1)),
            ]),
            &mut data,
        )
        .unwrap();
        let original = fs::read(&path).unwrap();
        let r = fidont_pi::vendor::process_vendor_command(&mut env, &data, Channel::Ccid).unwrap();

        if name == "unchanged" {
            assert_eq!(r[0], 2);
            assert_eq!(fs::read(&path).unwrap(), original);
            continue;
        }
        assert_eq!(r[0], 0);
        if cert.len() == 6000 {
            assert_eq!(fs::read(&path).unwrap(), original);
            let mut tail = vec![0x40];
            let end = if name == "broken" {
                vec![0]
            } else {
                bundle[6000..].to_vec()
            };
            cbor_write(
                Value::map(vec![(n(3), Value::byte_string(end)), (n(4), n(1))]),
                &mut tail,
            )
            .unwrap();
            let mut append = || {
                fidont_pi::vendor::process_vendor_command(&mut env, &tail, Channel::Ccid).unwrap()
                    [0]
            };
            assert_eq!(append(), if name == "broken" { 2 } else { 0 });
            assert_eq!(append(), 2);
            if name == "broken" {
                assert_eq!(fs::read(&path).unwrap(), original);
                continue;
            }
        }
        assert_eq!(env.aaguid().unwrap(), [9; 16]);
        drop(env);
        assert!(
            Command::new(env!("CARGO_BIN_EXE_fidont-provision-store"))
                .arg("--store")
                .arg(&path)
                .args(["--prepare-deployment", "--out"])
                .arg(dir.join(format!("{name}.out")))
                .status()
                .unwrap()
                .success()
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn reject_batch_guid_change_with_existing_enterprise_certificate() {
    use opensk::ctap::{Channel, cbor_write};
    use sk_cbor::Value;
    let mut env = PiEnv::new(
        None,
        SharedHid::new(MemoryHidTransport::default()),
        Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new())),
    )
    .unwrap();
    let n = Value::unsigned;
    let bytes = Value::byte_string;
    for (role, guid) in [(2, 1), (1, 2)] {
        let pair = generate_packed_attestation(
            PackedAttestationConfig {
                batch_key: BatchKeyAlg::P256,
                cert_sig: CertSigAlg::P256,
            },
            &[guid; 16],
        )
        .unwrap();
        let mut data = vec![0x40];
        cbor_write(
            Value::map(vec![
                (n(1), bytes(vec![guid; 16])),
                (
                    n(2),
                    Value::map(vec![
                        (n(1), bytes(pair.leaf_cert_der)),
                        (n(2), bytes(pair.ckey_bytes)),
                    ]),
                ),
                (n(4), n(role)),
            ]),
            &mut data,
        )
        .unwrap();
        let r = fidont_pi::vendor::process_vendor_command(&mut env, &data, Channel::Ccid).unwrap();
        assert_eq!(r[0], if role == 2 { 0 } else { 2 });
    }
    assert_eq!(env.aaguid().unwrap(), [1; 16]);
}

#[test]
fn disabled_record_survives_upgrade_and_rollback() {
    use fidont_pi::credentials::{self, CredentialAction};
    let dir = std::env::temp_dir().join(format!("fidont-rollback-{}", std::process::id()));
    let state = dir.join("var/lib/fidont");
    fs::create_dir_all(&state).unwrap();
    let path = state.join("store.bin");
    let open = || {
        PiEnv::new(
            Some(path.clone()),
            SharedHid::new(MemoryHidTransport::default()),
            Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new())),
        )
        .unwrap()
    };
    {
        let mut env = open();
        env.insert(1700, &stored(1, "a.example")).unwrap();
        env.manage_credential(&[1; 32], CredentialAction::Disable)
            .unwrap();
    }
    let original = fs::read(&path).unwrap();
    let helper = env!("CARGO_BIN_EXE_fidont-provision-store");
    let inspected = Command::new(helper).arg("--store").arg(&path).output().unwrap();
    assert!(inspected.status.success());
    assert!(String::from_utf8(inspected.stdout).unwrap()
        .contains("active=0, disabled=1, total=1, release_eligible=false"));
    let refused = Command::new(helper).arg("--validate-release-store").arg(&path).output().unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("active or disabled"));
    for action in ["migrate", "rollback"] {
        assert!(
            Command::new("python3")
                .args([
                    "-B",
                    "-c",
                    r#"
import sys, subprocess
from pathlib import Path
sys.path.insert(0, "scripts")
import deploy_state as d
root, tool, action = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
backup = root / "backup"
if action == "migrate":
    (root / "usr/local/bin").mkdir(parents=True)
    subprocess.run([tool, "--initialize-scp", root/d.SCP], check=True)
    d.prepare(root, backup, "old", "current", tool, tool, "scripts/fidont-usb-gadget.sh")
d.apply(root, backup, action == "rollback")
"#
                ])
                .arg(&dir)
                .args([helper, action])
                .status()
                .unwrap()
                .success()
        );
        let env = open();
        let list = credentials::list(&env).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].credential_id, [1; 32]);
        assert!(!list[0].enabled);
        assert_eq!(env.iter_credentials().unwrap().count(), 0);
    }
    assert_eq!(fs::read(&path).unwrap(), original);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn release_store_rejects_device_state_and_discards_deleted_bytes() {
    use opensk::api::persist::keys;
    let dir = std::env::temp_dir().join(format!("fidont-release-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("store.bin");
    let clean = dir.join("clean.bin");
    let mut env = PiEnv::new(
        Some(path.clone()),
        SharedHid::new(MemoryHidTransport::default()),
        Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new())),
    )
    .unwrap();
    let pair = generate_packed_attestation(
        PackedAttestationConfig {
            batch_key: BatchKeyAlg::P256,
            cert_sig: CertSigAlg::P256,
        },
        &[0; 16],
    )
    .unwrap();
    env.install_packed(&pair).unwrap();
    let tool = env!("CARGO_BIN_EXE_fidont-provision-store");
    let valid = |file: &PathBuf| {
        Command::new(tool)
            .arg("--validate-release-store")
            .arg(file)
            .output()
            .unwrap()
            .status
            .success()
    };
    let export = || {
        Command::new(tool)
            .arg("--export-release-store")
            .arg(&path)
            .arg(&clean)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(valid(&path));
    let profile = env.find(PACKED_PROFILE).unwrap().unwrap();
    for (batch_key, cert_sig) in [
        (BatchKeyAlg::P384, CertSigAlg::P256),
        (BatchKeyAlg::P256, CertSigAlg::P521),
    ] {
        fidont_pi::attestation::write_profile(&mut env, PackedAttestationConfig { batch_key, cert_sig }).unwrap();
        assert!(!valid(&path) && !export() && !clean.exists());
    }
    let other = fidont_pi::attestation::root_ca_cert_and_subject(CertSigAlg::P384).0;
    for issuer in [b"invalid DER".as_slice(), &other] {
        fidont_pi::attestation::bind_external(&mut env, &profile[..32], issuer).unwrap();
        assert!(!valid(&path) && !export() && !clean.exists());
    }
    fidont_pi::attestation::bind_external(&mut env, &profile[..32], &pair.root_cert_der).unwrap();
    assert!(valid(&path) && export() && valid(&clean));
    fs::remove_file(&clean).unwrap();
    fidont_pi::attestation::write_profile(&mut env, pair.config).unwrap();
    for key in [
        keys::ATTESTATION_CERTIFICATE_EXTRA_SHARDS.end - 1,
        keys::ENTERPRISE_ATTESTATION_PRIVATE_KEY,
        keys::ENTERPRISE_ATTESTATION_CERTIFICATE_EXTRA_SHARDS.end - 1,
        fidont_pi::attestation::PROFILE_TAIL,
    ] {
        env.insert(key, &[0xab; 32]).unwrap();
        assert!(!valid(&path) && !export() && !clean.exists(), "orphan {key}");
        env.remove(key).unwrap();
    }
    for key in [
        keys::ATTESTATION_ID,
        keys::ATTESTATION_PRIVATE_KEY,
        keys::ATTESTATION_CERTIFICATE,
    ] {
        let bytes = env.find(key).unwrap().unwrap();
        env.remove(key).unwrap();
        assert!(
            !valid(&path) && !export() && !clean.exists(),
            "missing {key}"
        );
        env.insert(key, &bytes).unwrap();
    }
    for key in [
        keys::DISABLED_CREDENTIAL_ALGORITHMS,
        keys::DISABLED_PREVIEW_SIGN_ALGORITHMS,
    ] {
        env.insert(key, &(-7i64).to_le_bytes()).unwrap();
        assert!(!valid(&path) && !export() && !clean.exists());
        env.remove(key).unwrap();
    }
    for (key, size) in [
        (keys::LARGE_BLOB_SHARDS.start, 32),
        (keys::LARGE_BLOB_SHARDS.end - 1, 32),
        (keys::ENC_IDENTIFIER, 16),
        (keys::PERSISTENT_PIN_UV_AUTH_TOKEN, 32),
        (keys::ENC_CRED_STORE_STATE, 16),
        (keys::ALWAYS_UV, 0),
        (keys::FORCE_PIN_CHANGE, 0),
        (keys::GLOBAL_SIGNATURE_COUNTER, 4),
        (keys::KEY_STORE, 32),
        (keys::RESET_COMPLETION, 0),
        (keys::MIN_PIN_LENGTH, 1),
        (keys::MIN_PIN_LENGTH_RP_IDS, 8),
        (keys::PIN_RETRIES, 1),
        (keys::PIN_PROPERTIES, 17),
        (599, 8), // Pi credential order
        (999, 32),
    ] {
        env.insert(key, &vec![0xab; size]).unwrap();
        assert!(!valid(&path) && !export() && !clean.exists());
        env.remove(key).unwrap();
    }
    assert!(export() && valid(&clean));
    assert!(!export());
    assert!(
        !fs::read(clean)
            .unwrap()
            .windows(16)
            .any(|w| w == [0xab; 16])
    );
    fs::remove_dir_all(dir).unwrap();
}

fn stored(id: u8, rp: &str) -> Vec<u8> {
    use opensk::ctap::data_formats::{PublicKeyCredentialSource, PublicKeyCredentialType};
    let source = PublicKeyCredentialSource {
        key_type: PublicKeyCredentialType::PublicKey,
        credential_id: vec![id; 32],
        wrapped_private_key: sk_cbor::cbor_array![
            sk_cbor::cbor_int!(-49),
            sk_cbor::cbor_bytes!(vec![7; 32])
        ],
        rp_id: rp.into(),
        user_handle: vec![id],
        user_display_name: Some("Alice".into()),
        cred_protect_policy: None,
        creation_order: u64::from(id),
        user_name: Some("alice@example.com".into()),
        user_icon: None,
        cred_blob: None,
        large_blob_key: Some(vec![0; 32]),
        third_party_payment: false,
    };
    let mut out = Vec::new();
    opensk::ctap::cbor_write(source.into(), &mut out).unwrap();
    out
}

#[test]
fn credential_and_state_share_one_commit() {
    use opensk::api::persist::keys::ENC_CRED_STORE_STATE as STATE;
    let dir = std::env::temp_dir().join(format!("fidont-atomic-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("store.bin");
    let open = || PiEnv::new(Some(path.clone()), SharedHid::new(MemoryHidTransport::default()),
        Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new()))).unwrap();
    let mut env = open();
    env.insert(STATE, &[0; 16]).unwrap();
    for (i, value) in [Some(stored(1, "a.example")), Some(stored(2, "a.example")),
                       Some(stored(2, "b.example")), None].into_iter().enumerate() {
        let before = fs::read(&path).unwrap();
        let old = env.find(1700).unwrap();
        let revision = env.credential_revision();
        let next = [(i + 1) as u8; 16];
        // Simulate a lost mount at publication, after the entire edit was staged.
        let saved = dir.join("saved");
        fs::rename(&path, &saved).unwrap();
        assert!(env.commit_credential_change(1700, value.as_deref(), Some(next)).is_err());
        assert_eq!(env.credential_revision(), revision);
        assert_eq!(env.find(1700).unwrap(), old);
        assert_eq!(env.find(STATE).unwrap().unwrap(), [i as u8; 16]);
        assert_eq!(fs::read(&saved).unwrap(), before);
        fs::rename(saved, &path).unwrap();
        env.commit_credential_change(1700, value.as_deref(), Some(next)).unwrap();
        drop(env);
        env = open();
        assert_eq!(env.find(1700).unwrap(), value);
        assert_eq!(env.find(STATE).unwrap().unwrap(), next);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn publication_survives_interrupted_writer() {
    use fidont_pi::publish_private;
    use std::io::Write;
    // Run the writer in a subprocess so exit skips destructor cleanup.
    if let Some(dir) = std::env::var_os("FIDONT_PUBLICATION_TEST_DIR") {
        let path = PathBuf::from(dir).join("store.bin");
        let _ = publish_private(&path, false, |out| {
            out.write_all(b"incomplete").unwrap();
            out.sync_all().unwrap();
            std::process::exit(71)
        });
        panic!("writer never reached the fault point");
    }
    let dir = std::env::temp_dir().join(format!("fidont-publish-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("store.bin");
    let write = |bytes: &[u8], exclusive| {
        publish_private(&path, exclusive, |out| {
            out.write_all(bytes).map_err(|e| e.to_string())
        })
    };
    write(b"original", true).unwrap();
    assert!(write(b"overwrite", true).is_err());
    for size in [0, 1, 4095, 4096, 65536] {
        let result = publish_private(&path, false, |out| {
            out.write_all(&vec![1; size]).unwrap();
            Err(std::io::Error::from_raw_os_error(libc::ENOSPC).to_string())
        });
        assert!(result.is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        assert_eq!(fs::read(&path).unwrap(), b"original");
    }
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "publication_survives_interrupted_writer"])
        .env("FIDONT_PUBLICATION_TEST_DIR", &dir)
        .status()
        .unwrap();
    assert_eq!(child.code(), Some(71));
    assert_eq!(fs::read(&path).unwrap(), b"original");
    write(b"recovered", false).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"recovered");
    assert!(publish_private(&path.join("missing"), false, |_| Ok(())).is_err());
    assert!(publish_private(&dir, false, |_| Ok(())).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn legacy_repair_preserves_credentials_and_requires_exact_issuer() {
    let dir = std::env::temp_dir().join(format!("fidont-legacy-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("legacy.bin");
    let dest = dir.join("verified.bin");
    let open = |path: PathBuf| PiEnv::new(Some(path), SharedHid::new(MemoryHidTransport::default()),
        Arc::new(ControlState::new(UpMode::Auto, 0, false, PathBuf::new()))).unwrap();
    let repair = || Command::new(env!("CARGO_BIN_EXE_fidont-provision-store"))
        .arg("--repair-packed").arg(&path).arg(&dest).output().unwrap().status.success();
    for cert_sig in [CertSigAlg::P256, CertSigAlg::MlDsa87] {
        let mut env = open(path.clone());
        let pair = generate_packed_attestation(PackedAttestationConfig {
            batch_key: BatchKeyAlg::P521, cert_sig,
        }, &[0;16]).unwrap();
        env.install_packed(&pair).unwrap();
        env.remove(PACKED_PROFILE).unwrap();
        env.insert(1700, &stored(7, "test.invalid")).unwrap();
        drop(env);
        let original = fs::read(&path).unwrap();
        assert_eq!(repair(), cert_sig == CertSigAlg::MlDsa87);
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(dest.exists(), cert_sig == CertSigAlg::MlDsa87);
    }
    let restored = open(dest.clone());
    assert_eq!(restored.find(1700).unwrap().unwrap(), stored(7, "test.invalid"));
    assert_eq!(read_profile(&restored).name(), "generated");
    drop(restored);
    let original = fs::read(&dest).unwrap();
    assert!(!repair());
    assert_eq!(fs::read(&dest).unwrap(), original);
    fs::remove_dir_all(dir).unwrap();
}
