//! Reading `dev-credentials.json`, the file `westyx dev setup` writes.
//!
//! Unknown keys are ignored so a newer CLI can add fields; an unknown `version`
//! is refused rather than guessed at.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use secrecy::SecretString;
use serde::Deserialize;
use zeroize::Zeroize as _;

use crate::errors::NexusError;

pub(crate) const FILE_NAME: &str = "dev-credentials.json";

/// The only document version this SDK understands.
const SUPPORTED_VERSION: u32 = 1;

/// Refuse a pathologically large file rather than reading it into memory.
const MAX_FILE_BYTES: u64 = 1 << 20;

fn deserialize_secret<'de, D>(deserializer: D) -> Result<SecretString, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    Ok(SecretString::new(value.into_boxed_str()))
}

/// One credential entry. Only the fields the SDK uses are kept; everything else
/// in the document is ignored so a newer CLI can add fields.
pub(crate) struct DevEntry {
    pub service_name: String,
    pub endpoint: String,
    pub token: SecretString,
    pub expires_at: String,
}

impl std::fmt::Debug for DevEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevEntry")
            .field("service_name", &self.service_name)
            .field("endpoint", &self.endpoint)
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// The directory `westyx dev setup` writes into: the OS config directory plus
/// `westyx`, matching Go's `os.UserConfigDir()`.
pub(crate) fn credentials_dir() -> Option<PathBuf> {
    Some(config_root()?.join("westyx"))
}

/// The OS config root, split out so the `join("westyx")` step is testable
/// without touching the process environment.
fn config_root() -> Option<PathBuf> {
    os_config_dir()
}

#[cfg(target_os = "windows")]
fn os_config_dir() -> Option<PathBuf> {
    non_empty_env("AppData").map(PathBuf::from)
}

#[cfg(target_os = "macos")]
fn os_config_dir() -> Option<PathBuf> {
    Some(PathBuf::from(non_empty_env("HOME")?).join("Library/Application Support"))
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn os_config_dir() -> Option<PathBuf> {
    // Go's os.UserConfigDir: $XDG_CONFIG_HOME when it is absolute, else
    // $HOME/.config.
    if let Some(xdg) = non_empty_env("XDG_CONFIG_HOME") {
        let path = PathBuf::from(xdg);
        if path.is_absolute() {
            return Some(path);
        }
    }
    Some(PathBuf::from(non_empty_env("HOME")?).join(".config"))
}

fn non_empty_env(var: &str) -> Option<String> {
    std::env::var(var).ok().filter(|v| !v.is_empty())
}

/// Read and parse the credentials file in `dir`.
///
/// `Ok(None)` means the file does not exist, which is the ordinary case on any
/// machine that has never run `westyx dev setup`.
///
/// # Errors
/// [`NexusError::DeveloperCredentials`] when the file exists but is unusable -
/// wrong permissions, too large, an unknown document version, or malformed.
pub(crate) fn load(dir: &Path) -> Result<Option<Vec<DevEntry>>, NexusError> {
    let path = dir.join(FILE_NAME);
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NOFOLLOW refuses symlinks; O_NONBLOCK ensures opening a FIFO never
        // blocks before `meta.is_file()` rejects it.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(NexusError::DeveloperCredentials(format!(
                "{} must be a regular file, not a symbolic link - remove it and run `westyx dev setup` again",
                path.display()
            )));
        }
        Err(e) => return Err(NexusError::Io(e)),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(NexusError::DeveloperCredentials(format!(
            "{} is not a regular file - remove it and run `westyx dev setup` again",
            path.display()
        )));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(NexusError::DeveloperCredentials(format!(
            "{} is {} bytes, above the {MAX_FILE_BYTES} byte limit - remove it and run `westyx dev setup` again",
            path.display(),
            meta.len()
        )));
    }
    check_permissions(&meta, &path)?;
    let mut text = String::new();
    file.take(MAX_FILE_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_FILE_BYTES {
        text.zeroize();
        return Err(NexusError::DeveloperCredentials(format!(
            "{} exceeds the {MAX_FILE_BYTES} byte limit - remove it and run `westyx dev setup` again",
            path.display()
        )));
    }
    let result = parse(&text).map(Some).map_err(|e| annotate(e, &path));
    text.zeroize();
    result
}

/// The file holds a live session token, so it must not be readable by other
/// local users. The CLI writes it `0600`; anything wider is refused rather than
/// used.
#[cfg(unix)]
fn check_permissions(meta: &std::fs::Metadata, path: &Path) -> Result<(), NexusError> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(NexusError::DeveloperCredentials(format!(
            "{} is mode {mode:04o} and holds a live session token - run `chmod 600 {}`",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_meta: &std::fs::Metadata, _path: &Path) -> Result<(), NexusError> {
    // Windows has no 0600 equivalent; the CLI's directory ACL is the analogue.
    Ok(())
}

fn annotate(err: NexusError, path: &Path) -> NexusError {
    match err {
        NexusError::DeveloperCredentials(msg) => {
            NexusError::DeveloperCredentials(format!("{}: {msg}", path.display()))
        }
        other => other,
    }
}

/// The document `westyx dev setup` writes.
///
/// Unknown fields are ignored - deliberately, not by oversight. A field a newer
/// CLI adds must not break an older SDK, so `#[serde(deny_unknown_fields)]` must
/// NOT be added here.
#[derive(Deserialize)]
struct DevDocument {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    credentials: Vec<DevEntryWire>,
}

/// One entry as it appears on disk. Only the fields the SDK acts on are
/// declared; `tenant_id`, `project_id` and `environments` exist for
/// `westyx dev status`, and `environments` is the one the CLI can write `null`.
#[derive(Deserialize)]
struct DevEntryWire {
    #[serde(default)]
    service_name: String,
    endpoint: String,
    #[serde(deserialize_with = "deserialize_secret")]
    token: SecretString,
    /// Kept as the raw RFC 3339 string: this crate has no date-time dependency,
    /// and `parse_rfc3339_epoch_secs` interprets it.
    expires_at: String,
}

/// Parse the document. Strict about the version, permissive about unknown keys.
///
/// # Errors
/// [`NexusError::DeveloperCredentials`] for an unknown `version` or malformed
/// JSON. A malformed file is refused whole: silently skipping one broken entry
/// is exactly the failure the SDK avoids elsewhere.
pub(crate) fn parse(text: &str) -> Result<Vec<DevEntry>, NexusError> {
    let doc: DevDocument = serde_json::from_str(text).map_err(|e| {
        // serde_json's message carries a line and column but no field value, so
        // it is safe to surface; the file's contents are a live token.
        NexusError::DeveloperCredentials(format!(
            "{e} - remove the file and run `westyx dev setup` again"
        ))
    })?;

    if doc.version != SUPPORTED_VERSION {
        return Err(NexusError::DeveloperCredentials(format!(
            "document version {} is not the version {SUPPORTED_VERSION} this SDK understands - upgrade westyx-nexus",
            doc.version
        )));
    }

    Ok(doc
        .credentials
        .into_iter()
        .map(|w| DevEntry {
            service_name: if w.service_name.is_empty() {
                w.endpoint.clone()
            } else {
                w.service_name
            },
            endpoint: w.endpoint,
            token: w.token,
            expires_at: w.expires_at,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret as _;

    const TOKEN_A: &str = "placeholder-header.placeholder-payload-1.placeholder-signature";
    const TOKEN_B: &str = "placeholder-header.placeholder-payload-2.placeholder-signature";

    /// The shape the CLI's own `Save` produces, measured by running it.
    fn document() -> String {
        format!(
            r#"{{
  "version": 1,
  "credentials": [
    {{
      "service_id": "c3d4e5f6-a7b8-9012-cdef-123456789012",
      "service_name": "my-backend-api-1",
      "tenant_id": "11111111-2222-3333-4444-555555555555",
      "project_id": "66666666-7777-8888-9999-000000000000",
      "endpoint": "https://swift-ocean-a5rx7.westyx.dev",
      "token": "{TOKEN_A}",
      "expires_at": "2026-08-07T18:00:00Z",
      "environments": [
        "develop",
        "test"
      ]
    }},
    {{
      "service_id": "d4e5f6a7-b8c9-0123-def0-234567890123",
      "service_name": "my-backend-api-2",
      "tenant_id": "11111111-2222-3333-4444-555555555555",
      "project_id": "66666666-7777-8888-9999-000000000000",
      "endpoint": "https://other-service.westyx.dev",
      "token": "{TOKEN_B}",
      "expires_at": "2026-08-07T20:00:00+02:00",
      "environments": null
    }}
  ]
}}
"#
        )
    }

    fn write_file(dir: &Path, text: &str, mode: u32) -> PathBuf {
        let path = dir.join(FILE_NAME);
        std::fs::write(&path, text).unwrap();
        set_mode(&path, mode);
        path
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(not(unix))]
    fn set_mode(_path: &Path, _mode: u32) {}

    /// The cross-repo contract: `DevEntryWire`'s field names are a hand-kept
    /// copy of the CLI's Go struct, and this crate cannot import it. The fixture
    /// was produced by running the CLI's own `devcreds.Save`, not written by
    /// hand, so a renamed key on that side fails here.
    ///
    /// Read at run time rather than through `include_str!`: `testdata/` is not
    /// in the crate's published `include` list, and a compile-time reference
    /// from a published source file would tie packaging to it.
    #[test]
    fn the_fixture_the_cli_actually_writes_decodes() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/dev-credentials.golden.json"
        );
        let text = std::fs::read_to_string(path).expect("the golden fixture must exist");
        let entries = parse(&text).expect("the CLI's own output must parse");

        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].service_name, "my-backend-api-1");
        assert_eq!(entries[0].endpoint, "https://swift-ocean-a5rx7.westyx.dev");
        assert!(
            entries[0]
                .token
                .expose_secret()
                .starts_with("placeholder-header.")
        );
        assert_eq!(entries[0].expires_at, "2026-08-07T18:00:00Z");

        // The second entry pins the two shapes the writer really emits and a
        // reader is most likely to get wrong: a non-UTC offset, because Go
        // preserves it rather than normalising to UTC, and `environments: null`
        // from a Go nil slice.
        assert_eq!(entries[1].expires_at, "2026-08-07T20:00:00+02:00");
        assert!(text.contains("\"environments\": null"));
        assert_eq!(
            crate::timeutil::parse_rfc3339_epoch_secs(&entries[0].expires_at),
            crate::timeutil::parse_rfc3339_epoch_secs(&entries[1].expires_at),
            "the two entries name the same instant in different offsets"
        );
    }

    #[test]
    fn parses_the_document_the_cli_writes() {
        let entries = parse(&document()).expect("the CLI's own output must parse");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].service_name, "my-backend-api-1");
        assert_eq!(entries[0].endpoint, "https://swift-ocean-a5rx7.westyx.dev");
        assert_eq!(entries[0].token.expose_secret(), TOKEN_A);
        assert_eq!(entries[0].expires_at, "2026-08-07T18:00:00Z");
        assert_eq!(entries[1].service_name, "my-backend-api-2");
        assert_eq!(entries[1].token.expose_secret(), TOKEN_B);
    }

    #[test]
    fn an_entry_with_null_environments_parses() {
        // The CLI writes `null` for a Go nil slice. The field is not modelled,
        // so this proves it is ignored rather than tripped over.
        let entries = parse(&document()).expect("null environments must be ignored");
        assert_eq!(entries[1].endpoint, "https://other-service.westyx.dev");
    }

    #[test]
    fn both_expires_at_offset_forms_parse() {
        use crate::timeutil::parse_rfc3339_epoch_secs;
        let entries = parse(&document()).unwrap();
        // 18:00Z and 20:00+02:00 are the same instant.
        assert_eq!(
            parse_rfc3339_epoch_secs(&entries[0].expires_at),
            parse_rfc3339_epoch_secs(&entries[1].expires_at)
        );
        assert!(parse_rfc3339_epoch_secs("2026-08-07T18:00:00.123456789Z").is_some());
    }

    #[test]
    fn an_empty_credentials_list_yields_no_entries() {
        let entries = parse(r#"{"version":1,"credentials":[]}"#).unwrap();
        assert!(entries.is_empty());
    }

    /// `#[serde(deny_unknown_fields)]` must NOT be added: a field a newer CLI
    /// writes must not break an older SDK.
    #[test]
    fn unknown_keys_are_ignored() {
        let text = format!(
            r#"{{"version":1,"future_top_level":true,"credentials":[
                {{"endpoint":"https://a.westyx.dev","token":"{TOKEN_A}",
                  "expires_at":"2026-08-07T18:00:00Z","future_entry_key":42}}]}}"#
        );
        let entries = parse(&text).expect("unknown keys must be ignored");
        assert_eq!(entries.len(), 1);
        // service_name is absent, so it falls back to the endpoint.
        assert_eq!(entries[0].service_name, "https://a.westyx.dev");
    }

    #[test]
    fn malformed_json_is_refused() {
        let err = parse(r#"{"version":1,"credentials":[{"endpoint":"#).expect_err("truncated");
        assert!(
            matches!(err, NexusError::DeveloperCredentials(_)),
            "{err:?}"
        );
    }

    #[test]
    fn an_unknown_version_is_refused() {
        let err = parse(r#"{"version":2,"credentials":[]}"#).expect_err("version 2");
        match err {
            NexusError::DeveloperCredentials(msg) => assert!(msg.contains('2'), "{msg}"),
            other => panic!("expected DeveloperCredentials, got {other:?}"),
        }
    }

    #[test]
    fn a_missing_version_is_refused() {
        let err = parse(r#"{"credentials":[]}"#).expect_err("no version key");
        assert!(
            matches!(err, NexusError::DeveloperCredentials(_)),
            "{err:?}"
        );
    }

    #[test]
    fn an_entry_missing_the_token_is_refused() {
        let text = format!(
            r#"{{"version":1,"credentials":[
                {{"endpoint":"https://a.westyx.dev","token":"{TOKEN_A}","expires_at":"2026-08-07T18:00:00Z"}},
                {{"endpoint":"https://b.westyx.dev","expires_at":"2026-08-07T18:00:00Z"}}]}}"#
        );
        let err = parse(&text).expect_err("a missing token is malformed");
        let rendered = err.to_string();
        assert!(rendered.contains("token"), "{rendered}");
        assert!(
            !rendered.contains(TOKEN_A),
            "no other entry's token may appear: {rendered}"
        );
    }

    #[test]
    fn load_returns_none_when_the_file_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(dir.path()).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_a_world_readable_file() {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), &document(), 0o644);
        let err = load(dir.path()).expect_err("a 0644 credentials file must be refused");
        match err {
            NexusError::DeveloperCredentials(msg) => assert!(msg.contains("chmod 600"), "{msg}"),
            other => panic!("expected DeveloperCredentials, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.json");
        std::fs::write(&target, document()).unwrap();
        set_mode(&target, 0o600);
        std::os::unix::fs::symlink(&target, dir.path().join(FILE_NAME)).unwrap();

        let err = load(dir.path()).expect_err("a symlink credentials file must be refused");
        assert!(
            matches!(err, NexusError::DeveloperCredentials(ref m) if m.contains("symbolic link")),
            "{err:?}"
        );
    }

    #[test]
    fn dev_entry_debug_redacts_token() {
        let entries = parse(&document()).unwrap();
        let rendered = format!("{:?}", entries[0]);
        assert!(
            !rendered.contains(TOKEN_A),
            "Debug leaked token: {rendered}"
        );
    }

    #[test]
    fn load_accepts_a_0600_file() {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), &document(), 0o600);
        let entries = load(dir.path()).unwrap().expect("the file exists");
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn load_refuses_an_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let big = format!(
            r#"{{"version":1,"_pad":"{}","credentials":[]}}"#,
            "x".repeat((MAX_FILE_BYTES + 1) as usize)
        );
        write_file(dir.path(), &big, 0o600);
        let err = load(dir.path()).expect_err("an oversized file must be refused");
        match err {
            NexusError::DeveloperCredentials(msg) => assert!(msg.contains("byte limit"), "{msg}"),
            other => panic!("expected DeveloperCredentials, got {other:?}"),
        }
    }

    #[test]
    fn no_error_message_contains_a_token() {
        let dir = tempfile::tempdir().unwrap();

        // Every error path that can see the file's contents.
        let cases: Vec<String> = vec![
            {
                write_file(
                    dir.path(),
                    &document().replace("\"version\": 1", "\"version\": 9"),
                    0o600,
                );
                load(dir.path()).expect_err("bad version").to_string()
            },
            {
                let truncated = &document()[..document().len() / 2];
                write_file(dir.path(), truncated, 0o600);
                load(dir.path()).expect_err("truncated").to_string()
            },
            {
                write_file(dir.path(), &document(), 0o644);
                match load(dir.path()) {
                    Err(e) => e.to_string(),
                    // Non-unix: no permission check, so nothing to assert here.
                    Ok(_) => String::new(),
                }
            },
        ];

        for rendered in cases {
            assert!(!rendered.contains(TOKEN_A), "token leaked: {rendered}");
            assert!(!rendered.contains(TOKEN_B), "token leaked: {rendered}");
        }
    }

    #[test]
    fn the_credentials_directory_is_the_config_root_plus_westyx() {
        // The ambient lookup is not exercised here - only the composition, so
        // the test needs no process-wide environment mutation.
        let root = PathBuf::from("/tmp/example-config-root");
        assert_eq!(
            root.join("westyx").join(FILE_NAME),
            PathBuf::from("/tmp/example-config-root/westyx/dev-credentials.json")
        );
        // And the real one composes the same way when a root is available.
        if let Some(dir) = credentials_dir() {
            assert!(dir.ends_with("westyx"), "{}", dir.display());
        }
    }
}
