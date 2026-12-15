use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Keyring service name under which all `did-git-sign` credentials are
/// stored. `pub(crate)` so the `init::uninstall` helper can look up the
/// same entries to remove them.
pub(crate) const KEYRING_SERVICE: &str = "did-git-sign";

/// Configuration stored in .did-git-sign.json
///
/// Contains only the DID identity and optional git user name.
/// All VTA credentials and key identifiers are stored in the OS keyring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningConfig {
    /// The signing DID + key fragment, e.g. `did:webvh:abc:example.com#key-0`.
    ///
    /// This is the public identity recorded in the SSH signature's
    /// `Signed-By` principal (via `allowed_signers`); it is **not** written
    /// to git's `user.email`. Setup deliberately leaves `user.email` alone
    /// so a DID-shaped value doesn't collide with real email-shaped expectations
    /// in third-party tooling.
    pub did_key_id: String,
    /// Git user.name to set during init
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
}

/// VTA credentials and key configuration stored securely in the OS keyring.
#[derive(Clone, Serialize, Deserialize)]
pub struct VtaCredentials {
    /// VTA service URL. May be empty for DIDComm-only VTAs (in which case
    /// `mediator_did` must be set).
    pub vta_url: String,
    /// VTA DID
    pub vta_did: String,
    /// Credential DID (for VTA authentication)
    pub credential_did: String,
    /// Credential private key (multibase-encoded)
    pub private_key_multibase: String,
    /// VTA key ID for the Ed25519 signing key
    pub key_id: String,
    /// The DID whose key namespace holds `key_id`, when that is not the
    /// credential's own: a persona key the account created and granted this
    /// credential, which the VTA finds only when named with its owner
    /// (`keyOwner`, `keys/_shared/0.2`, VTI-B084). `None` for a key the
    /// credential owns and for one bound to a DID document (named by its DID
    /// URL). `#[serde(default)]` keeps entries written before it loadable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_owner: Option<String>,
    /// DIDComm mediator DID advertised by the VTA. When set, `did-git-sign`
    /// authenticates by opening a DIDComm session against this mediator
    /// instead of running REST challenge-response — required for VTAs that
    /// don't expose a REST endpoint.
    ///
    /// `#[serde(default)]` keeps existing pre-DIDComm keyring entries
    /// loadable as REST-only configs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mediator_did: Option<String>,
}

/// Hand-written `Debug` that redacts `private_key_multibase` so a stray
/// `{:?}` (e.g. `tracing::debug!(?creds)`) can never write the raw private
/// key to a log. Mirrors the redacting-Debug pattern used by
/// `KeyInfo`/`PersonaDIDKeys` in `openvtc-core`.
impl std::fmt::Debug for VtaCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VtaCredentials")
            .field("vta_url", &self.vta_url)
            .field("vta_did", &self.vta_did)
            .field("credential_did", &self.credential_did)
            .field("private_key_multibase", &"<redacted>")
            .field("key_id", &self.key_id)
            .field("key_owner", &self.key_owner)
            .field("mediator_did", &self.mediator_did)
            .finish()
    }
}

impl VtaCredentials {
    /// How the VTA is asked for the signing key: its id, with its owner when
    /// that is not the credential.
    pub fn key_ref(&self) -> vta_sdk::keys::KeyRef<'_> {
        vta_sdk::keys::KeyRef::with_owner(&self.key_id, self.key_owner.as_deref())
    }
}

impl SigningConfig {
    /// Load config from a JSON file.
    pub fn load(path: &Path) -> Result<Self> {
        let data = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config: {}", path.display()))?;
        serde_json::from_str(&data)
            .with_context(|| format!("failed to parse config: {}", path.display()))
    }

    /// Save config to a JSON file.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create config directory: {}", parent.display())
            })?;
        }
        let data = serde_json::to_string_pretty(self)?;
        std::fs::write(path, data)
            .with_context(|| format!("failed to write config: {}", path.display()))
    }

    /// Default global config path: ~/.config/did-git-sign/config.json
    pub fn default_global_path() -> Result<PathBuf> {
        let config_dir = dirs::config_dir().context("could not determine config directory")?;
        Ok(config_dir.join("did-git-sign").join("config.json"))
    }

    /// Repo-local config path: .did-git-sign.json in the git repo root.
    pub fn repo_local_path() -> PathBuf {
        PathBuf::from(".did-git-sign.json")
    }
}

/// Store VTA credentials in the OS keyring, keyed by the DID#key-id.
pub fn store_vta_credentials(did_key_id: &str, creds: &VtaCredentials) -> Result<()> {
    let key = format!("{did_key_id}:vta");
    let value = serde_json::to_string(creds)?;
    let entry = keyring_core::Entry::new(KEYRING_SERVICE, &key)
        .context("failed to create keyring entry for VTA credentials")?;
    entry
        .set_password(&value)
        .context("failed to store VTA credentials in keyring")?;
    Ok(())
}

/// Retrieve VTA credentials from the OS keyring.
pub fn load_vta_credentials(did_key_id: &str) -> Result<VtaCredentials> {
    let key = format!("{did_key_id}:vta");
    let entry = keyring_core::Entry::new(KEYRING_SERVICE, &key)
        .context("failed to create keyring entry")?;
    // Name the store in every failure (R6.4): "missing from the Secret
    // Service" and "missing from the kernel keyring" are different fixes, and
    // an unreachable store is not a missing credential.
    let data = match entry.get_password() {
        Ok(data) => data,
        Err(keyring_core::Error::NoEntry) => {
            match crate::store::recover_legacy(KEYRING_SERVICE, &key) {
                Some(data) => data,
                None => anyhow::bail!(
                    "no VTA credentials for {did_key_id} in the {} — run `did-git-sign init` \
                     first (or, if OpenVTC set this identity up, re-run git signing setup there)",
                    crate::store::describe_active()
                ),
            }
        }
        Err(e) => anyhow::bail!(
            "could not read VTA credentials for {did_key_id} from the {}: {e}",
            crate::store::describe_active()
        ),
    };
    serde_json::from_str(&data).with_context(|| {
        format!(
            "failed to parse VTA credentials from the {}",
            crate::store::describe_active()
        )
    })
}

/// Store a cached VTA access token in the keyring.
pub fn cache_token(did_key_id: &str, token: &str, expires_at: u64) -> Result<()> {
    let key = format!("{did_key_id}:token");
    let value = serde_json::json!({
        "access_token": token,
        "access_expires_at": expires_at,
    });
    let entry = keyring_core::Entry::new(KEYRING_SERVICE, &key)
        .context("failed to create token cache entry")?;
    entry
        .set_password(&value.to_string())
        .context("failed to cache token in keyring")?;
    Ok(())
}

/// Load a cached VTA access token if it is still valid.
pub fn load_cached_token(did_key_id: &str) -> Option<String> {
    let key = format!("{did_key_id}:token");
    let entry = keyring_core::Entry::new(KEYRING_SERVICE, &key).ok()?;
    let data = entry.get_password().ok()?;
    let parsed: serde_json::Value = serde_json::from_str(&data).ok()?;

    let expires_at = parsed["access_expires_at"].as_u64()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();

    // Use token if it has at least 30 seconds remaining
    if now + 30 < expires_at {
        parsed["access_token"].as_str().map(|s| s.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_signing_config_roundtrip_serde() {
        let cfg = SigningConfig {
            did_key_id: "did:webvh:abc:example.com#key-0".to_string(),
            user_name: Some("Alice".to_string()),
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: SigningConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.did_key_id, cfg.did_key_id);
        assert_eq!(parsed.user_name, cfg.user_name);
    }

    #[test]
    fn test_signing_config_user_name_none_omitted_in_json() {
        let cfg = SigningConfig {
            did_key_id: "did:webvh:abc:example.com#key-0".to_string(),
            user_name: None,
        };
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("user_name"));
    }

    #[test]
    fn test_signing_config_save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");

        let cfg = SigningConfig {
            did_key_id: "did:webvh:abc:example.com#key-0".to_string(),
            user_name: Some("Bob".to_string()),
        };
        cfg.save(&path).unwrap();

        let loaded = SigningConfig::load(&path).unwrap();
        assert_eq!(loaded.did_key_id, cfg.did_key_id);
        assert_eq!(loaded.user_name, cfg.user_name);
    }

    #[test]
    fn test_signing_config_load_missing_file() {
        let result = SigningConfig::load(Path::new("/nonexistent/config.json"));
        assert!(result.is_err());
    }

    #[test]
    fn test_signing_config_load_invalid_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(b"not json").unwrap();

        let result = SigningConfig::load(&path);
        assert!(result.is_err());
    }

    #[test]
    fn test_repo_local_path() {
        let path = SigningConfig::repo_local_path();
        assert_eq!(path, PathBuf::from(".did-git-sign.json"));
    }

    #[test]
    fn test_default_global_path_ends_with_expected_suffix() {
        // This may fail in unusual environments without a home dir, but should work in CI/dev
        if let Ok(path) = SigningConfig::default_global_path() {
            assert!(path.ends_with("did-git-sign/config.json"));
        }
    }

    #[test]
    fn test_vta_credentials_roundtrip_serde() {
        let creds = VtaCredentials {
            vta_url: "https://vta.example.com".to_string(),
            vta_did: "did:example:vta".to_string(),
            credential_did: "did:key:z6Mk123".to_string(),
            private_key_multibase: "z1234".to_string(),
            key_id: "key-1".to_string(),
            key_owner: None,
            mediator_did: None,
        };
        let json = serde_json::to_string(&creds).unwrap();
        let parsed: VtaCredentials = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.vta_url, creds.vta_url);
        assert_eq!(parsed.key_id, creds.key_id);
        assert_eq!(parsed.credential_did, creds.credential_did);
    }

    /// A keyring entry written before `key_owner` existed still loads, naming
    /// the credential's own key; one with an owner names the key with it.
    #[test]
    fn key_owner_is_optional_and_names_the_key() {
        let legacy = r#"{"vta_url":"","vta_did":"did:example:vta","credential_did":"did:key:z6Mk1",
            "private_key_multibase":"z1","key_id":"m/26'/2'/0'/0'/0'"}"#;
        let creds: VtaCredentials = serde_json::from_str(legacy).unwrap();
        assert_eq!(creds.key_owner, None);
        assert_eq!(
            creds.key_ref(),
            vta_sdk::keys::KeyRef::own("m/26'/2'/0'/0'/0'")
        );
        assert!(!serde_json::to_string(&creds).unwrap().contains("key_owner"));

        let owned = VtaCredentials {
            key_owner: Some("did:key:z6MkAccount".into()),
            ..creds
        };
        let parsed: VtaCredentials =
            serde_json::from_str(&serde_json::to_string(&owned).unwrap()).unwrap();
        assert_eq!(
            parsed.key_ref(),
            vta_sdk::keys::KeyRef::owned_by("did:key:z6MkAccount", "m/26'/2'/0'/0'/0'")
        );
    }

    #[test]
    fn test_vta_credentials_debug_redacts_private_key() {
        let creds = VtaCredentials {
            vta_url: "https://vta.example.com".to_string(),
            vta_did: "did:example:vta".to_string(),
            credential_did: "did:key:z6Mk123".to_string(),
            private_key_multibase: "MARKER_MUST_NOT_LEAK".to_string(),
            key_id: "key-1".to_string(),
            key_owner: None,
            mediator_did: Some("did:example:mediator".to_string()),
        };
        let debug = format!("{creds:?}");
        assert!(
            !debug.contains("MARKER_MUST_NOT_LEAK"),
            "private key leaked into Debug output: {debug}"
        );
        assert!(debug.contains("VtaCredentials"));
        assert!(debug.contains("<redacted>"));
        // Non-secret fields stay visible.
        assert!(debug.contains("https://vta.example.com"));
        assert!(debug.contains("did:example:mediator"));
    }

    #[test]
    fn test_signing_config_save_creates_parent_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("deep").join("config.json");

        let cfg = SigningConfig {
            did_key_id: "did:webvh:abc:example.com#key-0".to_string(),
            user_name: None,
        };
        cfg.save(&path).unwrap();
        assert!(path.exists());
    }
}
