//! Materialisation of `file`-type secrets.
//!
//! The on-disk contract, in one place:
//!
//! - Every client owns a **private directory** created with mode `0700`. Two
//!   clients - in one process or in different processes - therefore never
//!   resolve to the same path, and no other local user can enter the
//!   directory. `tempfile` picks an unguessable name; note that it applies the
//!   `DirBuilder` default unless the mode is passed explicitly, so it is
//!   passed explicitly.
//! - Each file is created with mode `0600` **at creation**, via
//!   `create_new` + `O_NOFOLLOW`, into a freshly named temporary and then
//!   renamed into place. A mode applied by a later `chmod` would leave a
//!   window at the process umask, and an `O_TRUNC` onto an existing path would
//!   inherit that path's own permissions.
//! - The filename is a hash of the key, so neither the key name nor the value
//!   appears in a path that the application will put in logs, environment
//!   variables and process listings.
//! - Secrets that disappear from a sync are removed from disk.
//! - Dropping the store removes the directory and everything in it.
//!
//! Windows has no `0600` equivalent; there the file inherits the private
//! directory's ACL, which is the platform's closest analogue.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};

use crate::errors::NexusError;

/// One materialised file-type secret and its last-written content so unchanged
/// secrets are not rewritten and fsynced on every sync.
struct StoredFile {
    path: PathBuf,
    value: SecretString,
}

impl std::fmt::Debug for StoredFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredFile")
            .field("path", &self.path)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Removes a staging file on drop unless disarmed after a successful rename.
struct StagingGuard<'a> {
    path: &'a Path,
    armed: bool,
}

impl<'a> StagingGuard<'a> {
    fn new(path: &'a Path) -> Self {
        StagingGuard { path, armed: true }
    }

    fn defuse(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(self.path);
        }
    }
}

/// A per-client private directory holding materialised file-type secrets.
#[derive(Debug)]
pub(crate) struct FileSecretStore {
    dir: Option<tempfile::TempDir>,
    entries: HashMap<String, StoredFile>,
    salt: u64,
    next_id: u64,
    counter: u64,
    closed: bool,
}

impl FileSecretStore {
    pub(crate) fn new() -> Self {
        FileSecretStore {
            dir: None,
            entries: HashMap::new(),
            salt: RandomState::new().hash_one(0u64),
            next_id: 0,
            counter: 0,
            closed: false,
        }
    }

    /// Path of a materialised secret, if it exists.
    pub(crate) fn path_of(&self, key: &str) -> Option<PathBuf> {
        self.entries.get(key).map(|e| e.path.clone())
    }

    /// Number of materialised secrets. Used by the tests.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The private directory, if one has been created yet.
    #[cfg(test)]
    pub(crate) fn dir(&self) -> Option<&Path> {
        self.dir.as_ref().map(|d| d.path())
    }

    /// Create the private directory on first use. Doing it lazily means a
    /// client whose service has no file-type secrets never creates one, and a
    /// failed construction cannot leak one.
    fn ensure_dir(&mut self) -> Result<&Path, NexusError> {
        if self.dir.is_none() {
            let mut builder = tempfile::Builder::new();
            builder.prefix("westyx-nexus-");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                builder.permissions(std::fs::Permissions::from_mode(0o700));
            }
            self.dir = Some(builder.tempdir()?);
        }
        Ok(self.dir.as_ref().expect("just created").path())
    }

    /// Write `value` for `key`, replacing any previous content atomically.
    /// Skips disk I/O when the on-disk secret already matches `value`.
    fn write(&mut self, key: &str, value: &SecretString) -> Result<(PathBuf, bool), NexusError> {
        if let Some(existing) = self.entries.get(key)
            && existing.value.expose_secret() == value.expose_secret()
            && existing.path.exists()
        {
            return Ok((existing.path.clone(), false));
        }

        self.counter = self.counter.wrapping_add(1);
        let counter = self.counter;
        let dir = self.ensure_dir()?.to_path_buf();

        let final_path = match self.entries.get(key) {
            Some(existing) => existing.path.clone(),
            None => {
                self.next_id += 1;
                dir.join(format!("s-{:016x}-{:016x}", self.salt, self.next_id))
            }
        };
        let file_name = final_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("secret");
        let staging = dir.join(format!("{file_name}.{counter}.tmp"));

        // create_new + O_NOFOLLOW: the file must not already exist and must
        // not be a symlink. Inside a 0700 directory nobody else can plant one,
        // but the flags cost nothing and make the guarantee local to this
        // code.
        let _ = std::fs::remove_file(&staging);
        let mut guard = StagingGuard::new(&staging);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&staging)?;
        file.write_all(value.expose_secret().as_bytes())?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(&staging, &final_path)?;
        guard.defuse();
        self.entries.insert(
            key.to_string(),
            StoredFile {
                path: final_path.clone(),
                value: SecretString::new(value.expose_secret().to_owned().into_boxed_str()),
            },
        );
        Ok((final_path, true))
    }

    /// Materialise every file-type secret in `files` and remove the files of
    /// secrets that are no longer present. A strict no-op once closed.
    pub(crate) fn apply_files(&mut self, files: &[(String, SecretString)]) {
        if self.closed {
            return;
        }
        let mut present: HashSet<&str> = HashSet::with_capacity(files.len());

        for (key, value) in files {
            present.insert(key.as_str());
            match self.write(key, value) {
                Ok((path, written)) => {
                    if written {
                        tracing::debug!(
                            secret.path = %path.display(),
                            "materialised a file-type secret"
                        );
                    }
                }
                Err(err) => {
                    // Never silent: a swallowed write error resurfaces later
                    // as an unexplained SecretNotFound.
                    tracing::error!(
                        error = %err,
                        "failed to materialise a file-type secret; the key will not resolve to a path"
                    );
                    if let Some(old) = self.entries.remove(key) {
                        let _ = std::fs::remove_file(&old.path);
                    }
                }
            }
        }

        let stale: Vec<String> = self
            .entries
            .keys()
            .filter(|k| !present.contains(k.as_str()))
            .cloned()
            .collect();
        for key in stale {
            if let Some(old) = self.entries.remove(&key) {
                let _ = std::fs::remove_file(&old.path);
                tracing::debug!("removed a file-type secret that is no longer in the snapshot");
            }
        }
    }

    /// Materialise every file-type secret in the snapshot and remove the files
    /// of secrets that are no longer present.
    #[cfg(test)]
    pub(crate) fn apply(&mut self, secrets: &HashMap<String, crate::sync_types::SecretEntry>) {
        let files: Vec<(String, SecretString)> = secrets
            .iter()
            .filter(|(_, entry)| entry.is_file())
            .map(|(k, entry)| {
                (
                    k.clone(),
                    SecretString::new(entry.value.expose_secret().to_owned().into_boxed_str()),
                )
            })
            .collect();
        self.apply_files(&files);
    }

    /// Remove every materialised file and the private directory, and mark the
    /// store closed so an in-flight sync cannot resurrect files afterwards.
    pub(crate) fn clear(&mut self) {
        self.closed = true;
        for (_, entry) in self.entries.drain() {
            let _ = std::fs::remove_file(&entry.path);
        }
        // TempDir::close reports errors; on a best-effort cleanup path there
        // is nothing useful to do with them, and Drop would remove it anyway.
        if let Some(dir) = self.dir.take() {
            let _ = dir.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_types::SecretEntry;

    fn file_entry(value: &str) -> SecretEntry {
        SecretEntry {
            value: secrecy::SecretString::new(value.into()),
            version: 1,
            secret_type: "file".to_string(),
            source: "service".to_string(),
        }
    }

    fn snapshot(pairs: &[(&str, &str)]) -> HashMap<String, SecretEntry> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), file_entry(v)))
            .collect()
    }

    #[test]
    #[cfg(unix)]
    fn file_is_created_0600_inside_a_0700_directory() {
        use std::os::unix::fs::PermissionsExt;

        let mut store = FileSecretStore::new();
        store.apply(&snapshot(&[("TLS_CERT", "cert-body")]));
        let path = store.path_of("TLS_CERT").expect("path");

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600, "secret file mode is {mode:o}, expected 600");

        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            dir_mode, 0o700,
            "directory mode is {dir_mode:o}, expected 700"
        );
    }

    #[test]
    fn the_path_contains_neither_the_key_nor_the_value() {
        let mut store = FileSecretStore::new();
        store.apply(&snapshot(&[("DB_CERT_KEY", "super-secret-value")]));
        let path = store.path_of("DB_CERT_KEY").unwrap();
        let rendered = path.display().to_string();
        assert!(!rendered.contains("DB_CERT_KEY"), "{rendered}");
        assert!(!rendered.contains("super-secret-value"), "{rendered}");
    }

    #[test]
    fn two_stores_holding_the_same_secret_get_different_paths() {
        let mut a = FileSecretStore::new();
        let mut b = FileSecretStore::new();
        a.apply(&snapshot(&[("SHARED", "value-a")]));
        b.apply(&snapshot(&[("SHARED", "value-b")]));

        let pa = a.path_of("SHARED").unwrap();
        let pb = b.path_of("SHARED").unwrap();
        assert_ne!(pa, pb, "two clients must not share one path");
        assert_eq!(std::fs::read_to_string(&pa).unwrap(), "value-a");
        assert_eq!(std::fs::read_to_string(&pb).unwrap(), "value-b");

        // Dropping one must not remove the other's file.
        drop(a);
        assert!(!pa.exists(), "the dropped store cleans up after itself");
        assert!(pb.exists(), "the surviving store keeps its own file");
    }

    #[test]
    fn an_updated_value_replaces_the_content_and_keeps_the_mode() {
        let mut store = FileSecretStore::new();
        store.apply(&snapshot(&[("ROTATING", "first")]));
        let first = store.path_of("ROTATING").unwrap();
        store.apply(&snapshot(&[("ROTATING", "second")]));
        let second = store.path_of("ROTATING").unwrap();

        assert_eq!(first, second, "the path is stable across updates");
        assert_eq!(std::fs::read_to_string(&second).unwrap(), "second");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&second).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o600);
        }
        // No staging files are left behind.
        let leftovers: Vec<_> = std::fs::read_dir(second.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "staging files left behind: {leftovers:?}"
        );
    }

    #[test]
    fn a_secret_removed_server_side_is_removed_from_disk() {
        let mut store = FileSecretStore::new();
        store.apply(&snapshot(&[("GONE", "body"), ("STAYS", "body")]));
        let gone = store.path_of("GONE").unwrap();
        let stays = store.path_of("STAYS").unwrap();

        store.apply(&snapshot(&[("STAYS", "body")]));

        assert!(!gone.exists(), "the removed secret's file must be deleted");
        assert!(
            store.path_of("GONE").is_none(),
            "and its path must stop resolving"
        );
        assert!(stays.exists());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn dropping_the_store_removes_the_directory() {
        let mut store = FileSecretStore::new();
        store.apply(&snapshot(&[("CERT", "body")]));
        let dir = store.dir().unwrap().to_path_buf();
        assert!(dir.exists());
        drop(store);
        assert!(!dir.exists(), "the private directory must be gone");
    }

    #[test]
    fn text_secrets_are_never_materialised() {
        let mut store = FileSecretStore::new();
        let mut secrets = snapshot(&[("A_FILE", "body")]);
        secrets.insert(
            "A_TEXT".to_string(),
            SecretEntry {
                value: secrecy::SecretString::new("plain".into()),
                version: 1,
                secret_type: "text".into(),
                source: "service".into(),
            },
        );
        store.apply(&secrets);
        assert!(store.path_of("A_FILE").is_some());
        assert!(store.path_of("A_TEXT").is_none());
    }

    #[test]
    fn clear_marks_store_closed_so_late_apply_cannot_resurrect_files() {
        let mut store = FileSecretStore::new();
        store.apply(&snapshot(&[("CERT", "body")]));
        let dir = store.dir().unwrap().to_path_buf();
        assert!(dir.exists());

        store.clear();
        assert!(!dir.exists());
        assert!(store.dir().is_none());
        assert_eq!(store.len(), 0);

        // Simulates an in-flight sync completing after close(): must be a strict no-op.
        store.apply(&snapshot(&[("CERT", "resurrected")]));
        assert!(store.dir().is_none());
        assert_eq!(store.len(), 0);
        assert!(store.path_of("CERT").is_none());
    }

    #[test]
    #[cfg(unix)]
    fn unchanged_file_secret_is_not_rewritten() {
        use std::os::unix::fs::MetadataExt as _;

        let mut store = FileSecretStore::new();
        store.apply(&snapshot(&[("STABLE", "same-body")]));
        let path = store.path_of("STABLE").unwrap();
        let ino_before = std::fs::metadata(&path).unwrap().ino();

        store.apply(&snapshot(&[("STABLE", "same-body")]));
        let ino_after = std::fs::metadata(&path).unwrap().ino();
        assert_eq!(
            ino_before, ino_after,
            "unchanged secret must not be rewritten"
        );
    }

    #[test]
    #[cfg(unix)]
    fn staging_file_is_cleaned_up_on_rename_error() {
        let mut store = FileSecretStore::new();
        store.apply(&snapshot(&[("FAIL", "initial")]));
        let final_path = store.path_of("FAIL").unwrap();
        let dir = final_path.parent().unwrap().to_path_buf();

        // Replace the target file with a non-empty directory so rename() fails.
        std::fs::remove_file(&final_path).unwrap();
        std::fs::create_dir(&final_path).unwrap();
        std::fs::write(final_path.join("blocker"), "x").unwrap();

        store.apply(&snapshot(&[("FAIL", "updated")]));
        assert!(store.path_of("FAIL").is_none());

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "staging .tmp file must be cleaned up on error: {leftovers:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn libc_o_nofollow_is_nonzero_on_linux_and_macos() {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_ne!(libc::O_NOFOLLOW, 0);
    }
}
