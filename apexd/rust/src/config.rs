//! Runtime configuration for `apexd` (device mode and Microdroid VM mode).
//!
//! Mirrors `android::apex::ApexdConfig` (`apexd.h`, `apexd_main.cpp`, and
//! `apexd_microdroid.cpp`).

use crate::constants::{
    ACTIVE_APEX_DIR, ACTIVE_APEX_SELINUX_CTX, APEX_HASH_TREE_DIR, APEX_INFO_LIST_FILE, APEX_ROOT,
    APEX_STATUS_SYSPROP, BACKUP_APEX_DIR, BRAND_NEW_APEX_PUBKEY_DIRS, BUILT_IN_APEX_DIRS,
    DECOMPRESSED_APEX_DIR, METADATA_IMAGES_DIR, OTA_RESERVED_DIR, SESSIONS_DIR,
    STAGED_SESSIONS_DIR,
};
use crate::sysprop;

/// Configuration parameters injected into `apexd` startup and tests.
#[derive(Debug, Clone)]
pub struct ApexdConfig {
    pub apex_status_sysprop: String,
    pub built_in_dirs: Vec<String>,
    pub active_apex_dir: String,
    pub backup_dir: String,
    pub decompressed_dir: String,
    pub sessions_dir: String,
    pub apex_info_list_file: String,
    pub active_apex_selinux_ctx: String,
    pub apex_hash_tree_dir: String,
    pub staged_session_dir: String,
    pub apex_root: String,
    pub ota_reserved_dir: String,
    pub metadata_images_dir: String,
    pub brand_new_apex_public_key_dirs: Vec<String>,
    pub is_vm_mode: bool,
    pub mount_before_data: bool,
}

impl ApexdConfig {
    /// Returns the default Android 17 device configuration, matching
    /// `kDefaultConfig` in `apexd.h` plus the `mount_before_data` detection
    /// from `apexd_main.cpp`.
    pub fn default_device() -> Self {
        let use_fiemap = sysprop::get_bool_prop("apexd.config.use_fiemap", true);
        let mount_before_data =
            use_fiemap && sysprop::get_i64_prop("ro.init.mnt_ns.count", 2) == 1;

        Self {
            apex_status_sysprop: APEX_STATUS_SYSPROP.to_string(),
            built_in_dirs: BUILT_IN_APEX_DIRS.iter().map(|s| (*s).to_string()).collect(),
            active_apex_dir: ACTIVE_APEX_DIR.to_string(),
            backup_dir: BACKUP_APEX_DIR.to_string(),
            decompressed_dir: DECOMPRESSED_APEX_DIR.to_string(),
            sessions_dir: SESSIONS_DIR.to_string(),
            apex_info_list_file: APEX_INFO_LIST_FILE.to_string(),
            active_apex_selinux_ctx: ACTIVE_APEX_SELINUX_CTX.to_string(),
            apex_hash_tree_dir: APEX_HASH_TREE_DIR.to_string(),
            staged_session_dir: STAGED_SESSIONS_DIR.to_string(),
            apex_root: APEX_ROOT.to_string(),
            ota_reserved_dir: OTA_RESERVED_DIR.to_string(),
            metadata_images_dir: METADATA_IMAGES_DIR.to_string(),
            brand_new_apex_public_key_dirs: BRAND_NEW_APEX_PUBKEY_DIRS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            is_vm_mode: false,
            mount_before_data,
        }
    }

    /// Returns the minimal Microdroid VM configuration, matching
    /// `kMicrodroidConfig` in `apexd_microdroid.cpp`.
    pub fn for_vm() -> Self {
        Self {
            apex_status_sysprop: APEX_STATUS_SYSPROP.to_string(),
            built_in_dirs: vec!["/system/apex".to_string()],
            active_apex_dir: String::new(),
            backup_dir: String::new(),
            decompressed_dir: String::new(),
            sessions_dir: String::new(),
            apex_info_list_file: APEX_INFO_LIST_FILE.to_string(),
            active_apex_selinux_ctx: String::new(),
            apex_hash_tree_dir: String::new(),
            staged_session_dir: String::new(),
            apex_root: APEX_ROOT.to_string(),
            ota_reserved_dir: String::new(),
            metadata_images_dir: String::new(),
            brand_new_apex_public_key_dirs: Vec::new(),
            is_vm_mode: true,
            mount_before_data: false,
        }
    }
}

impl Default for ApexdConfig {
    fn default() -> Self {
        Self::default_device()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_device_config_matches_android_paths() {
        let cfg = ApexdConfig::default_device();
        assert_eq!(cfg.apex_status_sysprop, "apexd.status");
        assert_eq!(cfg.built_in_dirs.len(), 5);
        assert_eq!(cfg.active_apex_dir, "/data/apex/active");
        assert_eq!(cfg.backup_dir, "/data/apex/backup");
        assert_eq!(cfg.decompressed_dir, "/data/apex/decompressed");
        assert_eq!(cfg.sessions_dir, "/metadata/apex/sessions");
        assert_eq!(cfg.apex_info_list_file, "/apex/apex-info-list.xml");
        assert_eq!(cfg.active_apex_selinux_ctx, "u:object_r:staging_data_file");
        assert_eq!(cfg.apex_hash_tree_dir, "/data/apex/hashtree");
        assert_eq!(cfg.staged_session_dir, "/data/app-staging");
        assert_eq!(cfg.apex_root, "/apex");
        assert_eq!(cfg.ota_reserved_dir, "/data/apex/ota_reserved");
        assert_eq!(cfg.metadata_images_dir, "/metadata/apex/images");
        assert_eq!(cfg.brand_new_apex_public_key_dirs.len(), 5);
        assert!(!cfg.is_vm_mode);
    }

    #[test]
    fn vm_config_is_minimal() {
        let cfg = ApexdConfig::for_vm();
        assert!(cfg.is_vm_mode);
        assert!(!cfg.mount_before_data);
        assert_eq!(cfg.built_in_dirs, vec!["/system/apex"]);
        assert!(cfg.active_apex_dir.is_empty());
        assert!(cfg.brand_new_apex_public_key_dirs.is_empty());
        assert_eq!(cfg.apex_root, "/apex");
    }
}
