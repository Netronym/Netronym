//! The per-install key behind the fingerprints of filter list URLs.

use std::io::Write;
use std::path::Path;

/// The key's file name in the data directory (32 random bytes, mode 0600). It is kept outside
/// `audit.db` and is not part of a backup or a support package.
pub const KEY_FILE: &str = "audit.key";
const KEY_LEN: usize = 32;

/// The secret that keys the fingerprints of the credentials and query of filter list URLs.
/// Without one (it could be neither read nor made) no fingerprint is kept.
#[derive(Clone)]
pub struct UrlKey(Option<[u8; KEY_LEN]>);

impl std::fmt::Debug for UrlKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UrlKey")
    }
}

impl UrlKey {
    pub fn new(bytes: [u8; KEY_LEN]) -> UrlKey {
        UrlKey(Some(bytes))
    }

    /// No key: URLs are hidden and carry no fingerprint.
    pub fn none() -> UrlKey {
        UrlKey(None)
    }

    /// Reads `<data_dir>/audit.key`, creating it on first use. When it cannot be stored, the key
    /// lasts as long as the process (a restart then shows one change per URL with a secret).
    pub fn load(data_dir: &Path) -> UrlKey {
        let path = data_dir.join(KEY_FILE);
        let replace = match read(&path) {
            Ok(Some(key)) => return UrlKey(Some(key)),
            // Cut short: replaced below, by a rename, so no other process's key is deleted.
            Ok(None) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            // Unreadable (wrong owner, I/O error): leave it alone.
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "the change history key cannot be read; a key that lasts until the server stops is used");
                return random().map_or(UrlKey(None), |k| UrlKey(Some(k)));
            }
        };
        let Some(key) = random() else {
            return UrlKey(None);
        };
        match create(&path, &key, replace) {
            // Read back: when two processes raced, the key on disk is the one to share.
            Ok(()) => match read(&path) {
                Ok(Some(k)) => UrlKey(Some(k)),
                _ => UrlKey(Some(key)),
            },
            // Another process made it first: use that one.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match read(&path) {
                Ok(Some(k)) => UrlKey(Some(k)),
                other => {
                    tracing::warn!(path = %path.display(), result = ?other.map(|_| ()), "the change history key made by another process cannot be read; a key that lasts until the server stops is used");
                    UrlKey(Some(key))
                }
            },
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "the change history key was not saved; it lasts until the server stops");
                UrlKey(Some(key))
            }
        }
    }

    /// 16 hex characters of the HMAC-SHA256 of `text`; `None` without a key.
    pub(super) fn mac(&self, text: &str) -> Option<String> {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, self.0.as_ref()?);
        let tag = ring::hmac::sign(&key, text.as_bytes());
        Some(data_encoding::HEXLOWER.encode(&tag.as_ref()[..8]))
    }
}

/// The key in `path`: `Ok(None)` when the file holds no key (cut short).
fn read(path: &Path) -> std::io::Result<Option<[u8; KEY_LEN]>> {
    Ok(std::fs::read(path)?.try_into().ok())
}

fn random() -> Option<[u8; KEY_LEN]> {
    let mut key = [0u8; KEY_LEN];
    if getrandom::fill(&mut key).is_err() {
        tracing::warn!(
            "no random key for the change history: list URL secrets are not fingerprinted"
        );
        return None;
    }
    Some(key)
}

/// Writes the key to a private temporary file and moves it into place, so the file is complete
/// when it appears. A new key is linked (a concurrent creator's key is never replaced; where links
/// are unsupported the file is created in place); a broken one is replaced by a rename.
fn create(path: &Path, key: &[u8; KEY_LEN], replace: bool) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let written = write_new(&tmp, key);
    let placed = written.and_then(|()| {
        if replace {
            return std::fs::rename(&tmp, path);
        }
        match std::fs::hard_link(&tmp, path) {
            Err(e)
                if e.kind() != std::io::ErrorKind::AlreadyExists
                    && e.kind() != std::io::ErrorKind::NotFound =>
            {
                write_new(path, key)
            }
            r => r,
        }
    });
    let _ = std::fs::remove_file(&tmp);
    placed
}

fn write_new(path: &Path, key: &[u8; KEY_LEN]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path)?;
    f.write_all(key)?;
    f.sync_all()
}
