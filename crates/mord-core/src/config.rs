use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use directories::ProjectDirs;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::connection::ConfiguredConnection;
use crate::model::{AppSettings, LaunchProfile, ManagedApp};
use crate::tunnel::ManagedTunnel;

/// Storage directory root for a [`StoredRecord`] type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageRoot {
    /// User configuration directory (e.g. `~/Library/Application Support/io.mord.Mord`).
    Config,
    /// Local runtime/application data directory.
    Data,
}

/// On-disk serialization format for a [`StoredRecord`] collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageFormat {
    Json,
    /// TOML document wrapping a top-level `profiles = [...]` array for human-editable files.
    TomlProfiles,
}

/// Trait implemented by every strongly-typed persisted entity in Mord.
///
/// Implementing this trait lets [`ConfigStore`] provide generic `load_all::<T>()`,
/// `save_all::<T>()`, `upsert::<T>()`, and `delete::<T>()` without per-type boilerplate.
pub trait StoredRecord: Serialize + DeserializeOwned + Clone {
    const FILE_NAME: &'static str;
    const ROOT: StorageRoot = StorageRoot::Config;
    const FORMAT: StorageFormat = StorageFormat::Json;
    /// When `true`, file permissions are restricted to `0600` on Unix (e.g. WireGuard private keys).
    const RESTRICTED_PERMISSIONS: bool = false;

    fn record_id(&self) -> Uuid;
}

impl StoredRecord for LaunchProfile {
    const FILE_NAME: &'static str = "profiles.toml";
    const FORMAT: StorageFormat = StorageFormat::TomlProfiles;

    fn record_id(&self) -> Uuid {
        self.id
    }
}

impl StoredRecord for ManagedApp {
    const FILE_NAME: &'static str = "managed_apps.json";
    const ROOT: StorageRoot = StorageRoot::Data;

    fn record_id(&self) -> Uuid {
        self.id
    }
}

impl StoredRecord for ConfiguredConnection {
    const FILE_NAME: &'static str = "connections.json";

    fn record_id(&self) -> Uuid {
        self.id
    }
}

impl StoredRecord for ManagedTunnel {
    const FILE_NAME: &'static str = "tunnels.json";
    const RESTRICTED_PERMISSIONS: bool = true;

    fn record_id(&self) -> Uuid {
        self.id
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TomlProfileWrapper {
    #[serde(default)]
    profiles: Vec<LaunchProfile>,
}

/// Generic typed persistent storage for Mord entities (`LaunchProfile`, `ManagedApp`,
/// `ConfiguredConnection`, `ManagedTunnel`).
#[derive(Debug, Clone)]
pub struct ConfigStore {
    config_dir: PathBuf,
    data_dir: PathBuf,
}

impl ConfigStore {
    pub fn open_default() -> Result<Self> {
        if let Ok(custom) = std::env::var("MORD_CONFIG_DIR") {
            return Self::from_dir(PathBuf::from(custom));
        }
        let dirs = ProjectDirs::from("io", "mord", "Mord")
            .context("unable to determine platform config directory")?;
        let config_dir = dirs.config_dir().to_path_buf();
        let data_dir = dirs.data_local_dir().to_path_buf();
        std::fs::create_dir_all(&config_dir)?;
        std::fs::create_dir_all(&data_dir)?;

        // One-time seamless migration for users upgrading from pre-rename `io.mort.Mort`.
        if let Some(legacy) = ProjectDirs::from("io", "mort", "Mort") {
            let legacy_cfg = legacy.config_dir();
            if legacy_cfg.exists() {
                for fname in ["profiles.toml", "connections.json", "tunnels.json"] {
                    let src = legacy_cfg.join(fname);
                    let dst = config_dir.join(fname);
                    if src.exists() && !dst.exists() {
                        let _ = std::fs::copy(&src, &dst);
                    }
                }
            }
        }

        Ok(Self {
            config_dir,
            data_dir,
        })
    }

    pub fn from_dir(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            config_dir: dir.clone(),
            data_dir: dir,
        })
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Resolve the on-disk path for a typed [`StoredRecord`] collection.
    pub fn path_for<T: StoredRecord>(&self) -> PathBuf {
        let base = match T::ROOT {
            StorageRoot::Config => &self.config_dir,
            StorageRoot::Data => &self.data_dir,
        };
        base.join(T::FILE_NAME)
    }

    /// Load all records of type `T`, returning an empty `Vec` if the backing file does not exist.
    pub fn load_all<T: StoredRecord>(&self) -> Result<Vec<T>> {
        let path = self.path_for::<T>();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed reading {}", path.display()))?;
        match T::FORMAT {
            StorageFormat::Json => serde_json::from_str(&raw)
                .with_context(|| format!("failed to parse {}", path.display())),
            StorageFormat::TomlProfiles => {
                // Serialize through serde_json value so this remains generic over T while
                // preserving the human-readable `profiles = [...]` TOML layout on disk.
                let wrapped: TomlProfileWrapper = toml::from_str(&raw)
                    .with_context(|| format!("failed to parse {}", path.display()))?;
                let val = serde_json::to_value(wrapped.profiles)?;
                serde_json::from_value(val)
                    .with_context(|| format!("failed decoding {}", path.display()))
            }
        }
    }

    /// Overwrite the backing file for type `T` with `items`.
    pub fn save_all<T: StoredRecord>(&self, items: &[T]) -> Result<()> {
        let path = self.path_for::<T>();
        let raw = match T::FORMAT {
            StorageFormat::Json => serde_json::to_string_pretty(items)?,
            StorageFormat::TomlProfiles => {
                let val = serde_json::to_value(items)?;
                let profiles: Vec<LaunchProfile> = serde_json::from_value(val)?;
                toml::to_string_pretty(&TomlProfileWrapper { profiles })?
            }
        };
        std::fs::write(&path, raw)
            .with_context(|| format!("failed writing {}", path.display()))?;

        #[cfg(unix)]
        if T::RESTRICTED_PERMISSIONS {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }

        Ok(())
    }

    /// Insert or update a record of type `T` by its [`StoredRecord::record_id`].
    pub fn upsert<T: StoredRecord>(&self, item: T) -> Result<Vec<T>> {
        let mut items = self.load_all::<T>()?;
        if let Some(existing) = items.iter_mut().find(|r| r.record_id() == item.record_id()) {
            *existing = item;
        } else {
            items.push(item);
        }
        self.save_all(&items)?;
        Ok(items)
    }

    /// Delete a record of type `T` by ID and return the remaining collection.
    pub fn delete<T: StoredRecord>(&self, id: Uuid) -> Result<Vec<T>> {
        let mut items = self.load_all::<T>()?;
        items.retain(|r| r.record_id() != id);
        self.save_all(&items)?;
        Ok(items)
    }

    /// Load user application settings (`settings.json`), falling back to OS locale detection.
    pub fn load_settings(&self) -> AppSettings {
        let path = self.config_dir.join("settings.json");
        if !path.exists() {
            return AppSettings::default();
        }
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<AppSettings>(&raw).ok())
            .unwrap_or_default()
    }

    /// Persist user application settings (`settings.json`).
    pub fn save_settings(&self, settings: &AppSettings) -> Result<()> {
        let path = self.config_dir.join("settings.json");
        let text = serde_json::to_string_pretty(settings)?;
        std::fs::write(&path, text)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppTarget, DnsConfig, LaunchSpec};
    use chrono::Utc;

    #[test]
    fn test_typed_storage_roundtrip_profiles_and_connections() {
        let tmp = std::env::temp_dir().join(format!("mord-test-{}", Uuid::new_v4()));
        let store = ConfigStore::from_dir(tmp.clone()).unwrap();

        let profile = LaunchProfile {
            id: Uuid::new_v4(),
            name: "Corp VPN Firefox".into(),
            spec: LaunchSpec {
                display_name: "Firefox".into(),
                target: AppTarget::CustomCommand {
                    program: "firefox".into(),
                    args: vec!["--new-instance".into()],
                },
                extra_args: vec![],
                working_dir: None,
                env: Default::default(),
                interface: "utun4".into(),
                egress: None,
                connection_id: None,
                connection_name: Some("Corp VPN".into()),
                dns: DnsConfig::InterfaceDefault,
                kill_switch: true,
                routes: vec![],
                start_sealed: false,
                profile_id: None,
            },
            created_at: Utc::now(),
        };

        store.upsert(profile.clone()).unwrap();
        let loaded: Vec<LaunchProfile> = store.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "Corp VPN Firefox");
        assert_eq!(loaded[0].spec.interface, "utun4");

        let conn = ConfiguredConnection::new(
            "Home Wi-Fi".into(),
            "en0".into(),
            DnsConfig::InterfaceDefault,
            None,
        );
        store.upsert(conn.clone()).unwrap();
        let loaded_conns: Vec<ConfiguredConnection> = store.load_all().unwrap();
        assert_eq!(loaded_conns.len(), 1);
        assert_eq!(loaded_conns[0].name, "Home Wi-Fi");

        store.delete::<ConfiguredConnection>(conn.id).unwrap();
        assert!(store.load_all::<ConfiguredConnection>().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(tmp);
    }
}
