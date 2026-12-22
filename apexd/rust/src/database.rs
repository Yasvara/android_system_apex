//! In-memory database of mounted APEX packages and `/proc/mounts` recovery.
//!
//! Pure Rust replacement for AOSP `apex_database.h` / `apex_database.cpp` with
//! zero external crate dependencies (`std`/`core` only).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::constants::{log_info, log_warn, ApexError, ApexResult, APEX_ROOT};

const DEV_BLOCK_PREFIX: &str = "/dev/block/";
const PROC_MOUNTS_PATH: &str = "/proc/mounts";
const SYS_BLOCK_ROOT: &str = "/sys/block";
const MOUNTS_BUF_CAPACITY: usize = 16 * 1024;
const DELETED_SUFFIX: &str = "(deleted)";
const TEMP_MOUNT_SUFFIX: &str = ".tmp";

/// Low-level mount metadata for a single mounted APEX instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountedApexData {
    pub version: i64,
    pub loop_name: String,
    pub full_path: String,
    pub mount_point: String,
    pub device_name: String,
    pub hashtree_loop_name: String,
    pub is_temp_mount: bool,
    pub deleted: bool,
    pub is_latest: bool,
}

impl Default for MountedApexData {
    fn default() -> Self {
        Self {
            version: 0,
            loop_name: String::new(),
            full_path: String::new(),
            mount_point: String::new(),
            device_name: String::new(),
            hashtree_loop_name: String::new(),
            is_temp_mount: false,
            deleted: false,
            is_latest: false,
        }
    }
}

impl Ord for MountedApexData {
    fn cmp(&self, other: &Self) -> Ordering {
        self.version
            .cmp(&other.version)
            .then_with(|| self.mount_point.cmp(&other.mount_point))
            .then_with(|| self.full_path.cmp(&other.full_path))
    }
}

impl PartialOrd for MountedApexData {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parsed single line from `/proc/mounts`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MountEntry {
    device: String,
    mount_point: String,
    fs_type: String,
    mount_options: String,
}

/// Parses a single `/proc/mounts` line into `(device, mount_point, fs_type, mount_options)`.
fn parse_mount_line(line: &str) -> Option<MountEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut fields = trimmed.split_ascii_whitespace();
    let device = fields.next()?;
    let mount_point = fields.next()?;
    let fs_type = fields.next()?;
    let mount_options = fields.next()?;
    Some(MountEntry {
        device: device.to_string(),
        mount_point: mount_point.to_string(),
        fs_type: fs_type.to_string(),
        mount_options: mount_options.to_string(),
    })
}

/// Extracts the direct child entry name under `APEX_ROOT` (e.g., `/apex/com.foo@1` -> `com.foo@1`).
/// Returns `None` for `/apex` itself, non-APEX mounts, or nested subdirectories under `/apex/x/y`.
fn apex_mount_entry_name(mount_point: &str) -> Option<&str> {
    let root = APEX_ROOT.trim_end_matches('/');
    let rest = mount_point.strip_prefix(root)?.strip_prefix('/')?;
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    Some(rest)
}

/// Parses a versioned mount entry name (`<name>@<version>` or `<name>@<version>.tmp`)
/// into `(package_name, version, is_temp_mount)`.
fn parse_versioned_mount_entry(entry: &str) -> Option<(&str, i64, bool)> {
    let (base, is_temp) = match entry.strip_suffix(TEMP_MOUNT_SUFFIX) {
        Some(stripped) => (stripped, true),
        None => (entry, false),
    };
    let (pkg, ver_str) = base.split_once('@')?;
    if pkg.is_empty() || ver_str.is_empty() {
        return None;
    }
    let version = ver_str.parse::<i64>().ok()?;
    Some((pkg, version, is_temp))
}

/// Strips a trailing `(deleted)` marker (and preceding whitespace) from a kernel
/// loop backing file path, returning `(normalized_path, was_deleted)`.
fn normalize_deleted_path(raw: &str) -> (String, bool) {
    if let Some(prefix) = raw.strip_suffix(DELETED_SUFFIX) {
        (prefix.trim_end().to_string(), true)
    } else {
        (raw.to_string(), false)
    }
}

/// Reads and trims a single sysfs property file.
fn read_sysfs_trimmed(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Lists sorted block slave names under `<sys_block_root>/<dev_name>/slaves`.
fn read_block_slaves(sys_block_root: &Path, dev_name: &str) -> Vec<String> {
    let slaves_dir = sys_block_root.join(dev_name).join("slaves");
    let mut slaves = Vec::new();
    let Ok(rd) = fs::read_dir(&slaves_dir) else {
        return slaves;
    };
    for entry in rd.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if !name.is_empty() {
                slaves.push(name.to_string());
            }
        }
    }
    slaves.sort();
    slaves
}

/// Returns `true` when a loop backing path looks like an external dm-verity hashtree file.
fn is_hashtree_backing_path(path: &str) -> bool {
    path.ends_with(".hashtree")
        || path.contains("/hashtree/")
        || path.ends_with(".new_hashtree")
}

/// Resolves a `/proc/mounts` entry into a `MountedApexData` using `sys_block_root`.
fn resolve_mount_entry(
    entry: &MountEntry,
    version: i64,
    is_temp_mount: bool,
    sys_block_root: &Path,
) -> ApexResult<MountedApexData> {
    let mut data = MountedApexData {
        version,
        mount_point: entry.mount_point.clone(),
        is_temp_mount,
        ..MountedApexData::default()
    };

    if !entry.device.starts_with(DEV_BLOCK_PREFIX) {
        // File-backed EROFS mount (no loop or dm-verity device).
        if entry.fs_type != "erofs" {
            return Err(ApexError::new(format!(
                "file-backed mount is only supported for erofs, got {} for {}",
                entry.fs_type, entry.mount_point
            )));
        }
        if !entry.mount_options.contains("fsoffset=") {
            return Err(ApexError::new(format!(
                "fsoffset= option missing for erofs file-backed mount {}",
                entry.mount_point
            )));
        }
        let (path, deleted) = normalize_deleted_path(&entry.device);
        data.full_path = path;
        data.deleted = deleted;
        return Ok(data);
    }

    let dev_name = Path::new(&entry.device)
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| ApexError::new(format!("invalid block device path: {}", entry.device)))?;

    if dev_name.starts_with("loop") {
        data.loop_name = format!("{DEV_BLOCK_PREFIX}{dev_name}");
        let backing_path = sys_block_root.join(dev_name).join("loop/backing_file");
        let backing = read_sysfs_trimmed(&backing_path).ok_or_else(|| {
            ApexError::new(format!(
                "failed to read loop backing file {}",
                backing_path.display()
            ))
        })?;
        let (path, deleted) = normalize_deleted_path(&backing);
        data.full_path = path;
        data.deleted = deleted;
        return Ok(data);
    }

    if dev_name.starts_with("dm-") {
        let dm_name_path = sys_block_root.join(dev_name).join("dm/name");
        data.device_name =
            read_sysfs_trimmed(&dm_name_path).unwrap_or_else(|| dev_name.to_string());

        let slaves = read_block_slaves(sys_block_root, dev_name);
        if slaves.is_empty() {
            return Err(ApexError::new(format!(
                "dm device {} has no slaves under {}",
                entry.device,
                sys_block_root.display()
            )));
        }

        for slave in &slaves {
            if slave.starts_with("loop") {
                let backing_path = sys_block_root.join(slave).join("loop/backing_file");
                let backing = read_sysfs_trimmed(&backing_path).unwrap_or_default();
                let dev_path = format!("{DEV_BLOCK_PREFIX}{slave}");

                if is_hashtree_backing_path(&backing) {
                    data.hashtree_loop_name = dev_path;
                } else if data.loop_name.is_empty() {
                    data.loop_name = dev_path;
                    if !backing.is_empty() {
                        let (path, deleted) = normalize_deleted_path(&backing);
                        data.full_path = path;
                        data.deleted = deleted;
                    }
                } else if data.hashtree_loop_name.is_empty() {
                    data.hashtree_loop_name = dev_path;
                }
            } else if slave.starts_with("dm-") {
                // dm-linear payload device (e.g. block APEX or pinned userdata APEX).
                let sub_slaves = read_block_slaves(sys_block_root, slave);
                if data.full_path.is_empty() {
                    if let Some(sub) = sub_slaves.first() {
                        if sub.starts_with("loop") {
                            let backing_path = sys_block_root.join(sub).join("loop/backing_file");
                            if let Some(backing) = read_sysfs_trimmed(&backing_path) {
                                let (path, deleted) = normalize_deleted_path(&backing);
                                data.loop_name = format!("{DEV_BLOCK_PREFIX}{sub}");
                                data.full_path = path;
                                data.deleted = deleted;
                            }
                        } else {
                            data.full_path = format!("{DEV_BLOCK_PREFIX}{sub}");
                        }
                    } else {
                        data.full_path = format!("{DEV_BLOCK_PREFIX}{slave}");
                    }
                }
            } else if data.full_path.is_empty() {
                data.full_path = format!("{DEV_BLOCK_PREFIX}{slave}");
            }
        }

        if data.full_path.is_empty() {
            return Err(ApexError::new(format!(
                "could not resolve backing path for dm device {}",
                entry.device
            )));
        }
        return Ok(data);
    }

    Err(ApexError::new(format!(
        "unsupported block device type for APEX mount: {}",
        entry.device
    )))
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

/// Tracks all currently mounted APEX packages, ordered by `(version, mount_point, full_path)`.
#[derive(Debug, Default)]
pub struct MountedApexDatabase {
    mounted_apexes: BTreeMap<String, BTreeSet<MountedApexData>>,
}

impl MountedApexDatabase {
    /// Creates an empty `MountedApexDatabase`.
    pub fn new() -> Self {
        Self {
            mounted_apexes: BTreeMap::new(),
        }
    }

    /// Scans `/proc/mounts` and `/sys/block` to reconstruct the mounted APEX database.
    ///
    /// Resolves loop backing files, dm-verity device names and slaves (including external
    /// hashtree loop devices), dm-linear block APEXes, and EROFS file-backed mounts.
    /// Active bind mounts (`/apex/<name>`) mark the corresponding versioned mount entry
    /// with `is_latest = true`.
    pub fn populate_from_mountinfo(
        &mut self,
        active_apex_dir: &str,
        decompressed_dir: &str,
    ) -> ApexResult<()> {
        self.populate_from_mounts_in(
            Path::new(PROC_MOUNTS_PATH),
            Path::new(SYS_BLOCK_ROOT),
            active_apex_dir,
            decompressed_dir,
        )
    }

    /// Testable core implementation of [`Self::populate_from_mountinfo`] with explicit
    /// `/proc/mounts` and `/sys/block` paths.
    pub(crate) fn populate_from_mounts_in(
        &mut self,
        mounts_path: &Path,
        sys_block_root: &Path,
        active_apex_dir: &str,
        decompressed_dir: &str,
    ) -> ApexResult<()> {
        log_info("Populating APEX database from mounts...");

        let file = File::open(mounts_path)?;
        let mut reader = BufReader::with_capacity(MOUNTS_BUF_CAPACITY, file);
        let mut line = String::with_capacity(256);

        // Package -> raw device string from `/apex/<package>` active bind mount.
        let mut active_bind_devices: BTreeMap<String, String> = BTreeMap::new();
        // Package -> list of (raw_device, resolved MountedApexData) for versioned mounts.
        let mut staged: BTreeMap<String, Vec<(String, MountedApexData)>> = BTreeMap::new();

        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let Some(mount_entry) = parse_mount_line(&line) else {
                continue;
            };
            let Some(entry_name) = apex_mount_entry_name(&mount_entry.mount_point) else {
                continue;
            };

            if !entry_name.contains('@') && !entry_name.ends_with(TEMP_MOUNT_SUFFIX) {
                active_bind_devices.insert(entry_name.to_string(), mount_entry.device);
                continue;
            }

            let Some((package, version, is_temp)) = parse_versioned_mount_entry(entry_name) else {
                log_warn(&format!(
                    "Ignoring unrecognized APEX mount point {}",
                    mount_entry.mount_point
                ));
                continue;
            };

            match resolve_mount_entry(&mount_entry, version, is_temp, sys_block_root) {
                Ok(data) => {
                    staged
                        .entry(package.to_string())
                        .or_default()
                        .push((mount_entry.device, data));
                }
                Err(err) => {
                    log_warn(&format!(
                        "Can't resolve mount info for {}: {}",
                        mount_entry.mount_point, err
                    ));
                }
            }
        }

        let mut restored_packages = 0usize;
        for (package, mut entries) in staged {
            if let Some(bind_device) = active_bind_devices.get(&package) {
                let mut matched = false;
                for (raw_dev, data) in entries.iter_mut() {
                    if !data.is_temp_mount
                        && (raw_dev == bind_device || data.full_path == *bind_device)
                    {
                        data.is_latest = true;
                        matched = true;
                    }
                }
                // If the bind mount exists but device strings differed (e.g. symlink alias),
                // mark the highest-version non-temp entry (preferring active/decompressed data
                // paths on equal version) as latest.
                if !matched {
                    let best_idx = entries
                        .iter()
                        .enumerate()
                        .filter(|(_, (_, d))| !d.is_temp_mount)
                        .max_by(|(_, (_, a)), (_, (_, b))| {
                            let a_data = path_in_dir(&a.full_path, active_apex_dir)
                                || path_in_dir(&a.full_path, decompressed_dir);
                            let b_data = path_in_dir(&b.full_path, active_apex_dir)
                                || path_in_dir(&b.full_path, decompressed_dir);
                            a.version
                                .cmp(&b.version)
                                .then_with(|| a_data.cmp(&b_data))
                                .then_with(|| a.cmp(b))
                        })
                        .map(|(i, _)| i);
                    if let Some(idx) = best_idx {
                        entries[idx].1.is_latest = true;
                    }
                }
            }

            for (_, data) in entries {
                log_info(&format!(
                    "Found {} backed by {}{}{}",
                    data.mount_point,
                    if data.deleted { "deleted " } else { "" },
                    data.full_path,
                    if data.is_latest { " [latest]" } else { "" },
                ));
                self.add_mounted_apex(&package, data);
            }
            restored_packages += 1;
        }

        log_info(&format!("{restored_packages} packages restored."));
        Ok(())
    }

    /// Inserts or replaces a mounted APEX entry for `package`.
    pub fn add_mounted_apex(&mut self, package: &str, data: MountedApexData) {
        let set = self.mounted_apexes.entry(package.to_string()).or_default();
        set.replace(data);
    }

    /// Removes and returns the mounted APEX entry for `package` matching `full_path`.
    pub fn remove_mounted_apex(
        &mut self,
        package: &str,
        full_path: &str,
    ) -> Option<MountedApexData> {
        let set = self.mounted_apexes.get_mut(package)?;
        let target = set.iter().find(|d| d.full_path == full_path).cloned()?;
        let removed = set.take(&target);
        if set.is_empty() {
            self.mounted_apexes.remove(package);
        }
        removed
    }

    /// Marks the entry matching `full_path` as `is_latest = true` for `package`,
    /// clearing `is_latest` on all other entries for that package.
    pub fn set_latest(&mut self, package: &str, full_path: &str) {
        let Some(set) = self.mounted_apexes.get_mut(package) else {
            return;
        };
        let updated: BTreeSet<MountedApexData> = std::mem::take(set)
            .into_iter()
            .map(|mut d| {
                d.is_latest = d.full_path == full_path;
                d
            })
            .collect();
        *set = updated;
    }

    /// Returns the latest mounted APEX for `package`.
    ///
    /// Prefers the highest-ordered entry explicitly marked `is_latest == true`;
    /// if none is marked, falls back to the highest-ordered non-temp entry (or the
    /// highest-ordered entry overall if only temp mounts exist).
    pub fn get_latest_mounted_apex(&self, package: &str) -> Option<MountedApexData> {
        let set = self.mounted_apexes.get(package)?;
        if let Some(explicit) = set.iter().rev().find(|d| d.is_latest) {
            return Some(explicit.clone());
        }
        set.iter()
            .rev()
            .find(|d| !d.is_temp_mount)
            .or_else(|| set.iter().next_back())
            .cloned()
    }

    /// Returns all mounted APEX entries for `package` in ascending `(version, mount_point, full_path)` order.
    pub fn get_mounted_apexes(&self, package: &str) -> Vec<MountedApexData> {
        match self.mounted_apexes.get(package) {
            Some(set) => set.iter().cloned().collect(),
            None => Vec::new(),
        }
    }

    /// Returns all `(package, MountedApexData)` entries across all packages.
    pub fn get_all_mounted_apexes(&self) -> Vec<(String, MountedApexData)> {
        let mut out = Vec::new();
        for (pkg, set) in &self.mounted_apexes {
            for data in set {
                out.push((pkg.clone(), data.clone()));
            }
        }
        out
    }

    /// Invokes `f(package, data, is_latest)` for every mounted APEX in descending
    /// order per package.
    pub fn for_each_mounted_apex<F: FnMut(&str, &MountedApexData, bool)>(&self, mut f: F) {
        for (pkg, set) in &self.mounted_apexes {
            let has_explicit_latest = set.iter().any(|d| d.is_latest);
            for (idx, data) in set.iter().rev().enumerate() {
                let is_latest = if has_explicit_latest {
                    data.is_latest
                } else {
                    idx == 0
                };
                f(pkg.as_str(), data, is_latest);
            }
        }
    }

    /// Clears all tracked mounted APEX entries.
    pub fn reset(&mut self) {
        self.mounted_apexes.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "apexd_rs_db_{tag}_{}_{id}",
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

    fn make_entry(version: i64, mount_point: &str, full_path: &str) -> MountedApexData {
        MountedApexData {
            version,
            loop_name: "/dev/block/loop1".to_string(),
            full_path: full_path.to_string(),
            mount_point: mount_point.to_string(),
            device_name: String::new(),
            hashtree_loop_name: String::new(),
            is_temp_mount: false,
            deleted: false,
            is_latest: false,
        }
    }

    #[test]
    fn test_mounted_apex_data_ordering() {
        let a = make_entry(1, "/apex/com.foo@1", "/system/apex/com.foo.apex");
        let b = make_entry(2, "/apex/com.foo@2", "/data/apex/active/com.foo@2.apex");
        let c = make_entry(2, "/apex/com.foo@2.tmp", "/data/apex/active/com.foo@2.apex");
        let d = make_entry(2, "/apex/com.foo@2", "/system/apex/com.foo.apex");

        assert!(a < b);
        assert!(b < c);
        assert!(b < d);

        let mut db = MountedApexDatabase::new();
        db.add_mounted_apex("com.foo", b.clone());
        db.add_mounted_apex("com.foo", a.clone());

        let list = db.get_mounted_apexes("com.foo");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].version, 1);
        assert_eq!(list[1].version, 2);

        // Without explicit `is_latest`, highest version wins.
        assert_eq!(db.get_latest_mounted_apex("com.foo").unwrap().version, 2);

        // Explicit `set_latest` overrides to version 1.
        db.set_latest("com.foo", "/system/apex/com.foo.apex");
        let latest = db.get_latest_mounted_apex("com.foo").unwrap();
        assert_eq!(latest.version, 1);
        assert!(latest.is_latest);

        let mut seen = Vec::new();
        db.for_each_mounted_apex(|pkg, data, is_latest| {
            seen.push((pkg.to_string(), data.version, is_latest));
        });
        assert_eq!(
            seen,
            vec![
                ("com.foo".to_string(), 2, false),
                ("com.foo".to_string(), 1, true),
            ]
        );

        let removed = db.remove_mounted_apex("com.foo", "/system/apex/com.foo.apex");
        assert!(removed.is_some());
        assert_eq!(db.get_mounted_apexes("com.foo").len(), 1);

        db.reset();
        assert!(db.get_all_mounted_apexes().is_empty());
    }

    #[test]
    fn test_populate_from_mounts_resolves_loop_dm_erofs_and_latest() {
        let tmp = TempDir::new("mounts");
        let sys_block = tmp.path().join("sys_block");

        // 1. Plain loop device (loop4) with `(deleted)` suffix.
        let loop4 = sys_block.join("loop4/loop");
        fs::create_dir_all(&loop4).unwrap();
        fs::write(
            loop4.join("backing_file"),
            "/data/apex/active/com.android.art@350000000.apex (deleted)\n",
        )
        .unwrap();

        // 2. dm-verity device (dm-7) with payload loop5 + hashtree loop6.
        let dm7_dm = sys_block.join("dm-7/dm");
        let dm7_slaves = sys_block.join("dm-7/slaves");
        fs::create_dir_all(&dm7_dm).unwrap();
        fs::create_dir_all(&dm7_slaves).unwrap();
        fs::write(dm7_dm.join("name"), "com.android.runtime@1\n").unwrap();
        fs::write(dm7_slaves.join("loop5"), "").unwrap();
        fs::write(dm7_slaves.join("loop6"), "").unwrap();

        let loop5 = sys_block.join("loop5/loop");
        let loop6 = sys_block.join("loop6/loop");
        fs::create_dir_all(&loop5).unwrap();
        fs::create_dir_all(&loop6).unwrap();
        fs::write(loop5.join("backing_file"), "/system/apex/com.android.runtime.apex\n").unwrap();
        fs::write(
            loop6.join("backing_file"),
            "/data/apex/hashtree/com.android.runtime@1.new_hashtree\n",
        )
        .unwrap();

        // 3. Another version of com.android.art (v360000000) via EROFS file-backed mount.
        let mounts_file = tmp.path().join("mounts");
        let content = concat!(
            "/dev/block/dm-0 / ext4 ro,relatime 0 0\n",
            "tmpfs /apex tmpfs rw,nosuid 0 0\n",
            "/dev/block/loop4 /apex/com.android.art@350000000 ext4 ro,dirsync 0 0\n",
            "/data/apex/active/com.android.art@360000000.apex /apex/com.android.art@360000000 erofs ro,fsoffset=4096 0 0\n",
            "/data/apex/active/com.android.art@360000000.apex /apex/com.android.art erofs ro,fsoffset=4096 0 0\n",
            "/dev/block/dm-7 /apex/com.android.runtime@1 ext4 ro,dirsync 0 0\n",
            "/dev/block/dm-7 /apex/com.android.runtime ext4 ro,dirsync 0 0\n",
            "/dev/block/dm-7 /apex/com.android.runtime@1.tmp ext4 ro,dirsync 0 0\n",
        );
        let mut f = File::create(&mounts_file).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        drop(f);

        let mut db = MountedApexDatabase::new();
        db.populate_from_mounts_in(
            &mounts_file,
            &sys_block,
            "/data/apex/active",
            "/data/apex/decompressed",
        )
        .expect("populate_from_mounts_in");

        let art_entries = db.get_mounted_apexes("com.android.art");
        assert_eq!(art_entries.len(), 2);
        assert_eq!(art_entries[0].version, 350000000);
        assert_eq!(art_entries[0].loop_name, "/dev/block/loop4");
        assert_eq!(
            art_entries[0].full_path,
            "/data/apex/active/com.android.art@350000000.apex"
        );
        assert!(art_entries[0].deleted);
        assert!(!art_entries[0].is_latest);

        assert_eq!(art_entries[1].version, 360000000);
        assert!(art_entries[1].loop_name.is_empty());
        assert!(art_entries[1].is_latest);

        let latest_art = db.get_latest_mounted_apex("com.android.art").unwrap();
        assert_eq!(latest_art.version, 360000000);

        let rt_entries = db.get_mounted_apexes("com.android.runtime");
        assert_eq!(rt_entries.len(), 2);
        let active_rt = rt_entries.iter().find(|e| !e.is_temp_mount).unwrap();
        assert_eq!(active_rt.device_name, "com.android.runtime@1");
        assert_eq!(active_rt.loop_name, "/dev/block/loop5");
        assert_eq!(active_rt.hashtree_loop_name, "/dev/block/loop6");
        assert_eq!(active_rt.full_path, "/system/apex/com.android.runtime.apex");
        assert!(active_rt.is_latest);

        let temp_rt = rt_entries.iter().find(|e| e.is_temp_mount).unwrap();
        assert!(!temp_rt.is_latest);
    }
}
