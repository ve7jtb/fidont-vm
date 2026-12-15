use std::fs;
use std::path::Path;
use std::process::Command;

fn extract_quoted_value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('=') {
                let rest = rest.trim();
                if let Some(rest) = rest.strip_prefix('"')
                    && let Some(end) = rest.find('"')
                {
                    return Some(rest[..end].to_string());
                }
            }
        }
    }
    None
}

fn extract_opensk_rev(cargo_toml: &str) -> Option<String> {
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("opensk")
            && let Some(pos) = trimmed.find("rev")
        {
            let rest = &trimmed[pos + 3..];
            if let Some(eq) = rest.find('=') {
                let val = rest[eq + 1..].trim();
                if let Some(val) = val.strip_prefix('"')
                    && let Some(end) = val.find('"')
                {
                    return Some(val[..end].to_string());
                }
            }
        }
    }
    None
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    let val = val.strip_prefix('"')?;
    let end = val.find('"')?;
    Some(val[..end].to_string())
}

fn main() {
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=rust-toolchain.toml");
    println!("cargo:rerun-if-changed=../BUILD_PROVENANCE.json");
    println!("cargo:rerun-if-changed=../.git/HEAD");
    println!("cargo:rerun-if-env-changed=FIDONT_BUILD_COMMIT");

    let cargo_toml = fs::read_to_string("Cargo.toml").unwrap_or_default();
    let toolchain_toml = fs::read_to_string("rust-toolchain.toml").unwrap_or_default();
    let prov_json = fs::read_to_string("../BUILD_PROVENANCE.json").unwrap_or_default();

    let opensk_commit = extract_opensk_rev(&cargo_toml)
        .or_else(|| extract_json_string(&prov_json, "opensk_commit"))
        .unwrap_or_else(|| "unknown".to_string());

    let rust_toolchain = extract_quoted_value(&toolchain_toml, "channel")
        .or_else(|| extract_json_string(&prov_json, "rust_toolchain"))
        .unwrap_or_else(|| "unknown".to_string());

    let fidont_commit = std::env::var("FIDONT_BUILD_COMMIT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| extract_json_string(&prov_json, "fidont_vm_commit").filter(|s| !s.is_empty()))
        .or_else(|| {
            let repo_dir = Path::new("..");
            Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(repo_dir)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_string());

    for path in [
        "Cargo.lock",
        "build.rs",
        "src",
        "tests",
        "scripts",
        "systemd",
        "../metadata",
        "install-pi5.sh",
        "package-bundle.sh",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
    // Resolve compact issuer fingerprints without requiring a runtime file.
    let roots = Command::new("python3")
        .args(["-c", r#"
import base64, json, os, pathlib
out = pathlib.Path(os.environ["OUT_DIR"])
roots = json.loads(pathlib.Path("../metadata/fidont_mds3_metadata.json").read_text())["attestationRootCertificates"]
for index, root in enumerate(roots[:2]):
    (out / f"root{index}.der").write_bytes(base64.b64decode(root, validate=True))
assert len(roots) == 2
# Build the verification table from exactly the anchors we publish.
import hashlib
if hashlib.sha256((out / "root0.der").read_bytes()).hexdigest() != "5f468ea04120261ba2707989b83b8eaf40ce690a51f2a2ac13e28a988497c1f2":
    raise ValueError("Unrecognized MTC root")
meta = pathlib.Path("../metadata")
with (out / "mtc.rs").open("w") as table:
    print("const TRUST: &[(&[u8], u64, u64, u64, &[u8], &[(u64, [u8;32])])] = &[", file=table)
    for name, pin in [("mtc_batch_trust_anchor", "3f0cb95ab9e4f61ca07e6a8036811300f65c34b8fc00f6a52857cbf59c1d6909"),
                      ("enterprise_mtc_trust_anchor", "e1fbd9ee57d945885b9032b620d9b7e9100773a311d178942acc9f1eccdfd61b")]:
        anchor = json.loads((meta / (name+".json")).read_text())
        if hashlib.sha256(json.dumps(anchor, sort_keys=True).encode()).hexdigest() != pin:
            raise ValueError("Unrecognized MTC inventory")
        def decode(s):
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        tree, = anchor["subtrees"]
        keys = [(k["serial"], list(hashlib.sha256(decode(k["coseKey"])).digest())) for k in anchor["batchKeys"]]
        print("(&%s,%d,%d,%d,&%s,&%s)," % (list(decode(anchor["caId"])), tree["logNumber"],
              tree["start"], tree["end"], list(decode(tree["rootHash"])), keys), file=table)
    print("];", file=table)
"#])
        .status()
        .expect("Python required for reference issuers");
    assert!(roots.success(), "invalid reference issuers");
    let digest = Command::new("python3")
        .args(["-B", "scripts/release_provenance.py"])
        .output()
        .expect("python3 required to fingerprint runner sources");
    assert!(
        digest.status.success(),
        "source fingerprint: {}",
        String::from_utf8_lossy(&digest.stderr)
    );
    println!(
        "cargo:rustc-env=FIDONT_SOURCE_SHA256={}",
        String::from_utf8_lossy(&digest.stdout).trim()
    );
    for path in ["vendor", ".cargo/config.toml"] {
        println!("cargo:rerun-if-changed={path}");
    }
    let vendor = Command::new("python3")
        .args(["-B", "scripts/release_provenance.py", "--vendor"])
        .output()
        .expect("vendor fingerprint");
    assert!(
        vendor.status.success(),
        "vendor fingerprint: {}",
        String::from_utf8_lossy(&vendor.stderr)
    );
    println!(
        "cargo:rustc-env=FIDONT_VENDOR_SHA256={}",
        String::from_utf8_lossy(&vendor.stdout).trim()
    );
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());

    println!("cargo:rustc-env=FIDONT_BUILD_COMMIT={fidont_commit}");
    println!("cargo:rustc-env=FIDONT_BUILD_OPENSK_COMMIT={opensk_commit}");
    println!("cargo:rustc-env=FIDONT_BUILD_RUST_TOOLCHAIN={rust_toolchain}");
    println!("cargo:rustc-env=FIDONT_BUILD_TARGET={target}");
}
