//! Repository of pre-installed, data, decompressed, block, and brand-new APEX files.
//!
//! Pure Rust replacement for AOSP `apex_file_repository.h` / `apex_file_repository.cpp`
//! with zero external crate dependencies (`std`/`core` only).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::apex_file::ApexFile;
use crate::blocklist::ApexBlocklist;
use crate::constants::{
    log_info, log_warn, partition_for_path, ApexError, ApexPartition, ApexResult,
    APEX_PACKAGE_SUFFIX, BRAND_NEW_APEX_PUBKEY_SUFFIX, COMPRESSED_APEX_PACKAGE_SUFFIX,
    DECOMPRESSED_APEX_DIR, DECOMPRESSED_APEX_PACKAGE_SUFFIX,
};
use crate::sysprop::get_prop;

const APEX_SELECT_PROP_PREFIXES: &[&str] = &[
    "persist.vendor.apex.",
    "ro.boot.vendor.apex.",
    "vendor.apex.",
];

const MAX_BLOCK_APEX_PARTITIONS: usize = 64;

/// Strips `.apex` or `.capex` suffix from a filename or path.
fn strip_apex_suffix(name: &str) -> &str {
    name.strip_suffix(APEX_PACKAGE_SUFFIX)
        .or_else(|| name.strip_suffix(COMPRESSED_APEX_PACKAGE_SUFFIX))
        .unwrap_or(name)
}

/// Queries multi-install vendor/ODM APEX selection properties in precedence order.
fn get_apex_select_filename(apex_name: &str) -> Option<String> {
    for prefix in APEX_SELECT_PROP_PREFIXES {
        let prop = format!("{prefix}{apex_name}");
        let val = get_prop(&prop);
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(strip_apex_suffix(trimmed).to_string());
        }
    }
    None
}

/// Returns `true` if `path` resides inside `dir` (handling optional trailing slashes).
fn path_in_dir(path: &str, dir: &str) -> bool {
    if dir.is_empty() {
        return false;
    }
    let clean = dir.trim_end_matches('/');
    path.strip_prefix(clean)
        .map(|rest| rest.starts_with('/'))
        .unwrap_or(false)
}

/// Collects sorted regular file paths in `dir` matching any suffix in `suffixes`.
fn find_files_by_suffix(dir: &str, suffixes: &[&str]) -> ApexResult<Vec<String>> {
    let mut results = Vec::new();
    let rd = fs::read_dir(dir)?;
    for entry_res in rd {
        let entry = entry_res?;
        let path = entry.path();
        if let Some(path_str) = path.to_str() {
            if suffixes.iter().any(|suf| path_str.ends_with(suf)) {
                results.push(path_str.to_string());
            }
        }
    }
    results.sort();
    Ok(results)
}

/// Android 17 activation precedence decision between a pre-installed APEX and a data APEX.
///
/// Data APEX wins over pre-installed ONLY if:
/// - `data_version >= preinstalled_version`
/// - `!data_is_blocked`
/// - bundled public keys match (when pre-installed specifies a non-empty key).
#[inline]
pub(crate) fn should_prefer_data(
    preinstalled_version: i64,
    preinstalled_key: &[u8],
    data_version: i64,
    data_key: &[u8],
    data_is_blocked: bool,
) -> bool {
    if data_is_blocked {
        return false;
    }
    if data_version < preinstalled_version {
        return false;
    }
    if !preinstalled_key.is_empty() && preinstalled_key != data_key {
        return false;
    }
    true
}

/// Central repository tracking pre-installed, data, decompressed, block, and brand-new APEXes.
#[derive(Debug)]
pub struct ApexFileRepository {
    preinstalled_store: BTreeMap<String, ApexFile>,
    data_store: BTreeMap<String, ApexFile>,
    partition_store: BTreeMap<String, ApexPartition>,
    /// Public keys for brand-new APEXes indexed by key stem (package name).
    brand_new_pubkeys_by_name: BTreeMap<String, Vec<u8>>,
    /// Trusted brand-new APEX public key bytes -> originating partition.
    brand_new_key_partitions: BTreeMap<Vec<u8>, ApexPartition>,
    /// Tracks all public keys seen across multi-install vendor/ODM candidates for a package.
    multi_install_pubkeys: BTreeMap<String, BTreeSet<Vec<u8>>>,
    /// Block disk prefix (e.g. `/dev/block/vdb`) when host block APEXes are loaded.
    block_disk_path: Option<String>,
    /// Exact block device paths loaded via [`Self::add_block_apex`].
    block_apex_paths: BTreeSet<String>,
    /// Directory prefix identifying decompressed APEXes (default `/data/apex/decompressed`).
    decompressed_dir: String,
    /// Active blocklist for brand-new / updated APEXes.
    blocklist: ApexBlocklist,
}

impl Default for ApexFileRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl ApexFileRepository {
    /// Creates an empty `ApexFileRepository`.
    pub fn new() -> Self {
        Self {
            preinstalled_store: BTreeMap::new(),
            data_store: BTreeMap::new(),
            partition_store: BTreeMap::new(),
            brand_new_pubkeys_by_name: BTreeMap::new(),
            brand_new_key_partitions: BTreeMap::new(),
            multi_install_pubkeys: BTreeMap::new(),
            block_disk_path: None,
            block_apex_paths: BTreeSet::new(),
            decompressed_dir: DECOMPRESSED_APEX_DIR.to_string(),
            blocklist: ApexBlocklist::default(),
        }
    }

    /// Scans built-in directories for pre-installed `.apex` and `.capex` packages.
    ///
    /// Handles multi-installed vendor/ODM APEX selection via `persist.vendor.apex.<name>`,
    /// `ro.boot.vendor.apex.<name>`, and `vendor.apex.<name>` system properties.
    pub fn add_preinstalled_apex(&mut self, dirs: &[String]) -> ApexResult<()> {
        for dir in dirs {
            if !Path::new(dir).exists() {
                log_warn(&format!("{dir} does not exist. Skipping"));
                continue;
            }
            log_info(&format!("Scanning {dir} for pre-installed ApexFiles"));
            let files = find_files_by_suffix(
                dir,
                &[APEX_PACKAGE_SUFFIX, COMPRESSED_APEX_PACKAGE_SUFFIX],
            )?;
            for path in files {
                log_info(&format!("Found pre-installed APEX {path}"));
                let apex = ApexFile::open(&path)?;
                let partition = partition_for_path(apex.path());
                self.store_preinstalled_apex(apex, partition)?;
            }
        }
        log_info(&format!(
            "Successfully scanned {} preinstalled APEXes",
            self.preinstalled_store.len()
        ));
        Ok(())
    }

    /// Stores a single pre-installed APEX while enforcing multi-install sysprop selection
    /// and public-key consistency across multi-install variants.
    fn store_preinstalled_apex(
        &mut self,
        apex: ApexFile,
        partition: ApexPartition,
    ) -> ApexResult<()> {
        let name = apex.manifest().name.clone();
        let apex_path = apex.path().to_string();

        if let Some(selected) = get_apex_select_filename(&name) {
            let resolved_path = fs::canonicalize(&apex_path)
                .ok()
                .and_then(|p| p.to_str().map(|s| s.to_string()))
                .unwrap_or_else(|| apex_path.clone());
            let resolved_partition = partition_for_path(&resolved_path);

            if !matches!(
                resolved_partition,
                ApexPartition::Vendor | ApexPartition::Odm
            ) {
                log_warn(&format!(
                    "APEX-select property is only supported on /vendor/apex or /odm/apex: {resolved_path}"
                ));
                return Ok(());
            }

            let keys = self
                .multi_install_pubkeys
                .entry(name.clone())
                .or_default();
            keys.insert(apex.bundled_public_key().to_vec());
            if keys.len() > 1 {
                log_warn(&format!(
                    "Multi-install APEXes for {name} have differing public keys; rejecting all"
                ));
                self.preinstalled_store.remove(&name);
                self.partition_store.remove(&name);
                return Ok(());
            }

            if selected == "none" {
                log_info(&format!(
                    "Skipping APEX {apex_path} because it is disabled via sysprop"
                ));
                return Ok(());
            }

            let basename = Path::new(&resolved_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if strip_apex_suffix(basename) != selected {
                log_info(&format!(
                    "Skipping APEX {resolved_path} (does not match select property '{selected}' for {name})"
                ));
                return Ok(());
            }
        }

        if let Some(existing) = self.preinstalled_store.get(&name) {
            if existing.path() != apex.path() {
                return Err(ApexError::new(format!(
                    "Found two APEX packages for module '{name}': {} and {}. \
                     Specify the filename using 'ro.boot.vendor.apex.{name}'.",
                    existing.path(),
                    apex.path()
                )));
            }
            if existing.bundled_public_key() != apex.bundled_public_key() {
                return Err(ApexError::new(format!(
                    "Public key of apex package {} ({name}) has unexpectedly changed",
                    existing.path()
                )));
            }
            return Ok(());
        }

        self.preinstalled_store.insert(name.clone(), apex);
        self.partition_store.insert(name, partition);
        Ok(())
    }

    /// Scans `dir` (e.g. `/data/apex/active` or `/data/apex/decompressed`) for updated data APEXes.
    pub fn add_data_apex(&mut self, dir: &str) -> ApexResult<()> {
        log_info(&format!("Scanning {dir} for data ApexFiles"));
        if !Path::new(dir).exists() {
            log_warn(&format!("{dir} does not exist. Skipping"));
            return Ok(());
        }

        let files = find_files_by_suffix(dir, &[APEX_PACKAGE_SUFFIX])?;
        let scanning_decompressed =
            dir.trim_end_matches('/') == self.decompressed_dir.trim_end_matches('/');

        for path in files {
            log_info(&format!("Found updated apex {path}"));
            let apex = match ApexFile::open(&path) {
                Ok(a) => a,
                Err(err) => {
                    log_warn(&format!("Failed to open {path}: {err}"));
                    continue;
                }
            };

            if apex.is_compressed() {
                log_warn(&format!(
                    "Skipping {path}: compressed APEX in data directory is not supported"
                ));
                continue;
            }

            if !scanning_decompressed && path.ends_with(DECOMPRESSED_APEX_PACKAGE_SUFFIX) {
                log_warn(&format!(
                    "Skipping {path}: non-decompressed APEX should not have {DECOMPRESSED_APEX_PACKAGE_SUFFIX} suffix"
                ));
                continue;
            }

            let name = apex.manifest().name.clone();
            let version = apex.manifest().version;
            let pubkey = apex.bundled_public_key();

            if self.is_blocked(&name, version) {
                log_warn(&format!(
                    "Skipping {path}: {name}@{version} is blocked by APEX blocklist"
                ));
                continue;
            }

            if let Some(pre) = self.preinstalled_store.get(&name) {
                if !pre.bundled_public_key().is_empty() && pre.bundled_public_key() != pubkey {
                    log_warn(&format!(
                        "Skipping {path}: public key does not match pre-installed APEX"
                    ));
                    continue;
                }
                if version < pre.manifest().version {
                    log_warn(&format!(
                        "Skipping {path}: version({version}) is lower than pre-installed({})",
                        pre.manifest().version
                    ));
                    continue;
                }
            } else if let Some(&partition) = self.brand_new_key_partitions.get(pubkey) {
                if pubkey.is_empty() {
                    log_warn(&format!("Skipping {path}: brand-new APEX has empty public key"));
                    continue;
                }
                self.partition_store.entry(name.clone()).or_insert(partition);
            } else {
                log_warn(&format!(
                    "Skipping {path}: no pre-installed APEX and public key is not trusted for brand-new APEX"
                ));
                continue;
            }

            if let Some(existing) = self.data_store.get(&name) {
                if version <= existing.manifest().version {
                    log_warn(&format!(
                        "Skipping {path}: version({version}) is not newer than existing({})",
                        existing.manifest().version
                    ));
                    continue;
                }
            }

            self.data_store.insert(name, apex);
        }

        Ok(())
    }

    /// Scans host-provided microdroid block APEX partitions derived from `metadata_path`
    /// (e.g. `/dev/block/vdb1` -> `/dev/block/vdb2`, `/dev/block/vdb3`, ...).
    pub fn add_block_apex(&mut self, metadata_path: &str) -> ApexResult<()> {
        log_info(&format!("Scanning {metadata_path} for host block APEXes"));
        if !Path::new(metadata_path).exists() {
            log_warn(&format!("{metadata_path} does not exist. Skipping"));
            return Ok(());
        }

        let resolved = fs::canonicalize(metadata_path)
            .ok()
            .and_then(|p| p.to_str().map(|s| s.to_string()))
            .unwrap_or_else(|| metadata_path.to_string());

        let Some(disk_prefix) = resolved.strip_suffix('1') else {
            log_warn(&format!(
                "{resolved} is not a first partition (expected trailing '1'). Skipping"
            ));
            return Ok(());
        };

        self.block_disk_path = Some(disk_prefix.to_string());

        for part_idx in 2..=MAX_BLOCK_APEX_PARTITIONS {
            let part_path = format!("{disk_prefix}{part_idx}");
            if !Path::new(&part_path).exists() {
                break;
            }
            let apex = ApexFile::open(&part_path)?;
            let name = apex.manifest().name.clone();
            log_info(&format!("Found host block APEX {name} at {part_path}"));

            self.block_apex_paths.insert(part_path);
            if self.preinstalled_store.contains_key(&name) {
                return Err(ApexError::new(format!(
                    "Duplicate block APEX '{name}' already present in pre-installed store"
                )));
            }
            self.preinstalled_store.insert(name.clone(), apex);
            self.partition_store.insert(name, ApexPartition::System);
        }

        Ok(())
    }

    /// Scans `dirs` (e.g. `/system/etc/security/apex`, `/vendor/etc/security/apex`) for
    /// `.avbpubkey` public key files used to verify brand-new APEX packages.
    pub fn add_brand_new_apex_public_keys(&mut self, dirs: &[String]) -> ApexResult<()> {
        for dir in dirs {
            if !Path::new(dir).exists() {
                continue;
            }
            log_info(&format!(
                "Scanning {dir} for brand-new APEX public keys"
            ));
            let partition = partition_for_path(dir);
            let key_files = find_files_by_suffix(dir, &[BRAND_NEW_APEX_PUBKEY_SUFFIX])?;
            for key_path in key_files {
                let bytes = fs::read(&key_path)?;
                if bytes.is_empty() {
                    log_warn(&format!("Ignoring empty public key file {key_path}"));
                    continue;
                }
                if let Some(&existing_part) = self.brand_new_key_partitions.get(&bytes) {
                    if existing_part != partition {
                        return Err(ApexError::new(format!(
                            "Duplicate brand-new APEX public key found across partitions ({existing_part} vs {partition}) at {key_path}"
                        )));
                    }
                } else {
                    self.brand_new_key_partitions.insert(bytes.clone(), partition);
                }

                if let Some(stem) = Path::new(&key_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.strip_suffix(BRAND_NEW_APEX_PUBKEY_SUFFIX))
                {
                    if !stem.is_empty() {
                        self.brand_new_pubkeys_by_name
                            .insert(stem.to_string(), bytes);
                    }
                }
            }
        }
        Ok(())
    }

    /// Replaces the active APEX blocklist.
    pub fn set_blocklist(&mut self, blocklist: ApexBlocklist) {
        self.blocklist = blocklist;
    }

    /// Returns `true` if a pre-installed version of `name` is registered.
    pub fn has_preinstalled_version(&self, name: &str) -> bool {
        self.preinstalled_store.contains_key(name)
    }

    /// Returns the pre-installed [`ApexFile`] for `name`, if any.
    pub fn get_preinstalled_apex(&self, name: &str) -> Option<&ApexFile> {
        self.preinstalled_store.get(name)
    }

    /// Returns the filesystem path of the pre-installed APEX for `name`, if any.
    pub fn get_preinstalled_path(&self, name: &str) -> Option<&str> {
        self.preinstalled_store.get(name).map(|a| a.path())
    }

    /// Returns the data [`ApexFile`] for `name`, if any.
    pub fn get_data_apex(&self, name: &str) -> Option<&ApexFile> {
        self.data_store.get(name)
    }

    /// Returns references to all pre-installed APEX files in package-name order.
    pub fn get_all_preinstalled_apexes(&self) -> Vec<&ApexFile> {
        self.preinstalled_store.values().collect()
    }

    /// Returns references to all data APEX files in package-name order.
    pub fn get_all_data_apexes(&self) -> Vec<&ApexFile> {
        self.data_store.values().collect()
    }

    /// Returns `true` if `apex` is a pre-installed APEX (or decompressed from one).
    pub fn is_preinstalled_apex(&self, apex: &ApexFile) -> bool {
        let Some(pre) = self.preinstalled_store.get(&apex.manifest().name) else {
            return false;
        };
        pre.path() == apex.path() || self.is_decompressed_apex(apex)
    }

    /// Returns `true` if `apex` resides in the decompressed APEX directory.
    pub fn is_decompressed_apex(&self, apex: &ApexFile) -> bool {
        path_in_dir(apex.path(), &self.decompressed_dir)
    }

    /// Returns `true` if `apex` was loaded from a microdroid block device partition.
    pub fn is_block_apex(&self, apex: &ApexFile) -> bool {
        if self.block_apex_paths.contains(apex.path()) {
            return true;
        }
        self.block_disk_path
            .as_deref()
            .map(|prefix| apex.path().starts_with(prefix))
            .unwrap_or(false)
    }

    /// Returns the trusted public key for `name`, checking the pre-installed APEX first
    /// and falling back to registered brand-new APEX public keys.
    pub fn get_public_key(&self, name: &str) -> Option<&[u8]> {
        if let Some(pre) = self.preinstalled_store.get(name) {
            let key = pre.bundled_public_key();
            if !key.is_empty() {
                return Some(key);
            }
        }
        self.brand_new_pubkeys_by_name
            .get(name)
            .map(|k| k.as_slice())
    }

    /// Returns `true` if `(name, version)` is blocked by the configured [`ApexBlocklist`].
    pub fn is_blocked(&self, name: &str, version: i64) -> bool {
        self.blocklist.is_blocked(name, version)
    }

    /// Selects the winning [`ApexFile`] for activation for every known package.
    ///
    /// Android 17 precedence:
    /// - When both data and pre-installed versions exist, the data APEX wins ONLY if
    ///   `data.version >= preinstalled.version`, its public key matches, and it is not blocked;
    ///   otherwise the pre-installed APEX is selected.
    /// - Data-only (brand-new) APEXes are selected only when not blocked.
    /// - Pre-installed-only APEXes are always selected.
    pub fn select_apex_for_activation(&self) -> Vec<&ApexFile> {
        let mut all_names: BTreeSet<&str> = BTreeSet::new();
        for k in self.preinstalled_store.keys() {
            all_names.insert(k.as_str());
        }
        for k in self.data_store.keys() {
            all_names.insert(k.as_str());
        }

        let mut selected = Vec::with_capacity(all_names.len());
        for name in all_names {
            match (
                self.preinstalled_store.get(name),
                self.data_store.get(name),
            ) {
                (Some(pre), Some(data)) => {
                    let blocked = self.is_blocked(name, data.manifest().version);
                    if should_prefer_data(
                        pre.manifest().version,
                        pre.bundled_public_key(),
                        data.manifest().version,
                        data.bundled_public_key(),
                        blocked,
                    ) {
                        selected.push(data);
                    } else {
                        selected.push(pre);
                    }
                }
                (None, Some(data)) => {
                    if !self.is_blocked(name, data.manifest().version) {
                        selected.push(data);
                    }
                }
                (Some(pre), None) => {
                    selected.push(pre);
                }
                (None, None) => {}
            }
        }
        selected
    }

    /// Clears all repository state (stores, keys, blocklist, and block disk path).
    pub fn reset(&mut self) {
        self.preinstalled_store.clear();
        self.data_store.clear();
        self.partition_store.clear();
        self.brand_new_pubkeys_by_name.clear();
        self.brand_new_key_partitions.clear();
        self.multi_install_pubkeys.clear();
        self.block_disk_path = None;
        self.block_apex_paths.clear();
        self.decompressed_dir = DECOMPRESSED_APEX_DIR.to_string();
        self.blocklist = ApexBlocklist::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::BlockedApex;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "apexd_rs_repo_{tag}_{}_{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_activation_precedence_rules() {
        let key_a = b"avb-pubkey-a";
        let key_b = b"avb-pubkey-b";

        // Higher version on /data wins when unblocked and key matches.
        assert!(should_prefer_data(100, key_a, 200, key_a, false));
        // Equal version on /data wins when unblocked and key matches.
        assert!(should_prefer_data(100, key_a, 100, key_a, false));
        // Lower version on /data loses to pre-installed.
        assert!(!should_prefer_data(200, key_a, 100, key_a, false));
        // Blocked /data APEX loses to pre-installed even with higher version.
        assert!(!should_prefer_data(100, key_a, 300, key_a, true));
        // Mismatched public key on /data loses to pre-installed.
        assert!(!should_prefer_data(100, key_a, 300, key_b, false));
    }

    #[test]
    fn test_brand_new_public_keys_and_blocklist() {
        let tmp = TempDir::new("keys");
        let key_dir = tmp.path().join("system/etc/security/apex");
        fs::create_dir_all(&key_dir).unwrap();
        let pubkey_bytes = b"\x00\x01\x02AVB_TEST_KEY";
        fs::write(key_dir.join("com.example.brandnew.avbpubkey"), pubkey_bytes).unwrap();

        let mut repo = ApexFileRepository::new();
        repo.add_brand_new_apex_public_keys(&[key_dir.to_string_lossy().to_string()])
            .expect("load brand-new keys");

        assert_eq!(
            repo.get_public_key("com.example.brandnew"),
            Some(pubkey_bytes.as_slice())
        );
        assert_eq!(repo.get_public_key("com.example.missing"), None);
        assert!(!repo.has_preinstalled_version("com.example.brandnew"));

        repo.set_blocklist(ApexBlocklist {
            blocked_apex: vec![BlockedApex {
                name: "com.example.brandnew".to_string(),
                version: 50,
            }],
        });

        assert!(repo.is_blocked("com.example.brandnew", 49));
        assert!(repo.is_blocked("com.example.brandnew", 50));
        assert!(!repo.is_blocked("com.example.brandnew", 51));
        assert!(!repo.is_blocked("com.example.other", 1));

        repo.reset();
        assert_eq!(repo.get_public_key("com.example.brandnew"), None);
        assert!(!repo.is_blocked("com.example.brandnew", 50));
    }

    #[test]
    fn test_suffix_and_path_helpers() {
        assert_eq!(strip_apex_suffix("com.vendor.foo.apex"), "com.vendor.foo");
        assert_eq!(strip_apex_suffix("com.vendor.foo.capex"), "com.vendor.foo");
        assert_eq!(strip_apex_suffix("com.vendor.foo"), "com.vendor.foo");

        assert!(path_in_dir(
            "/data/apex/decompressed/com.android.art@1.decompressed.apex",
            "/data/apex/decompressed"
        ));
        assert!(!path_in_dir(
            "/data/apex/decompressed_other/foo.apex",
            "/data/apex/decompressed"
        ));
    }

    #[test]
    fn test_missing_dirs_are_skipped_gracefully() {
        let mut repo = ApexFileRepository::new();
        repo.add_preinstalled_apex(&["/nonexistent/apexd_test_preinstalled".to_string()])
            .expect("missing preinstalled dir should skip cleanly");
        repo.add_data_apex("/nonexistent/apexd_test_data")
            .expect("missing data dir should skip cleanly");
        repo.add_block_apex("/nonexistent/apexd_test_block1")
            .expect("missing block metadata should skip cleanly");
        assert!(repo.get_all_preinstalled_apexes().is_empty());
        assert!(repo.get_all_data_apexes().is_empty());
        assert!(repo.select_apex_for_activation().is_empty());
    }
}
