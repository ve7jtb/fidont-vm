//! FIDOn't (OpenSK CTAP 2.3) library modules: USB CTAPHID, USB CCID (`FunctionFS`),
//! ISO 7816-4 Extended APDUs, and GlobalPlatform `SCP11b` + Experimental `EXP-GP-KEM` Secure Channels.

extern crate alloc;

pub mod attestation;
pub mod attestation_rsa4096_root;
pub mod ccid;
pub mod control;
pub mod signature_test;
pub mod negative;
pub mod credentials;
pub mod env;
pub mod gpio;
pub mod hid;
pub mod metadata;
pub mod scp;
pub mod touchly;
pub mod vendor;

/// Publish a fully synced private file, optionally requiring an unused destination.
pub fn publish_private(
    path: &std::path::Path,
    exclusive: bool,
    write: impl FnOnce(&mut std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    publish_file(path, exclusive, 0o600, write)
}

pub(crate) fn publish_file(
    path: &std::path::Path,
    exclusive: bool,
    mode: u32,
    write: impl FnOnce(&mut std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    use std::fs;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dirs.mode(0o700);
    }
    dirs.create(parent).map_err(|e| e.to_string())?;
    let tmp = parent.join(format!(".fidont-{:032x}.tmp", rand::random::<u128>()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut file = opts.open(&tmp).map_err(|e| e.to_string())?;
    let result: Result<(), String> = (|| {
        write(&mut file)?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        if exclusive {
            fs::hard_link(&tmp, path)
        } else {
            fs::rename(&tmp, path)
        }
        .map_err(|e| format!("publish {}: {e}", path.display()))?;
        Ok(())
    })();
    if exclusive || result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    #[cfg(unix)]
    if let Err(e) = fs::File::open(parent).and_then(|d| d.sync_all()) {
        // A successful rename is already visible. Don't report a failed
        // transaction to clients that would then keep stale in-memory state.
        if exclusive {
            return Err(e.to_string());
        }
        eprintln!(
            "{} installed but directory sync failed: {e}",
            path.display()
        );
    }
    Ok(())
}

/// Lock a stable sibling, since every successful write replaces the store inode.
pub fn lock_store(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if path.is_symlink() {
        return Err(std::io::Error::other("Use the real store path, not a symlink"));
    }
    if let Some(parent) = path.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
    }
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let file = std::fs::OpenOptions::new().create(true).truncate(false)
        .read(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(name)?;
    file.try_lock().map_err(|e| std::io::Error::other(format!("Cannot lock {}: {e}", path.display())))?;
    Ok(file)
}
