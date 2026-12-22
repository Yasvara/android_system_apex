//! Core `apexd` orchestration engine in pure Rust (`std`/`core`, zero external crates).
//!
//! Coordinates bootstrap activation, normal boot (`on_start`), OTA chroot bootstrap,
//! Microdroid VM mode, CAPEX decompression, dm-verity / loop / EROFS fsoffset mounting,
//! inner `apex_manifest.pb` verification, staged session lifecycle, anti-bootloop
//! fallback & revert, DE/CE rollback snapshots, rebootless updates, and all 23
//! `IApexService` Binder backend operations.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use crate::apex_file::{validate_shim_apex, ApexFile};
use crate::apex_repo::ApexFileRepository;
use crate::blocklist::load_blocklist;
use crate::checkpoint::CheckpointInterface;
use crate::config::ApexdConfig;
use crate::constants::{
    is_bootstrap_apex_name, log_error, log_info, log_warn, ApexError, ApexResult,
    APEX_ALL_READY_SYSPROP, APEX_BLOCKLIST_FILE, APEX_INFO_LIST_FILE, APEX_PACKAGE_SUFFIX,
    APEX_ROOT, APEX_STATUS_ACTIVATED, APEX_STATUS_READY, APEX_STATUS_STARTING,
    APEX_STATUS_SYSPROP, COMPRESSED_APEX_PACKAGE_SUFFIX, DECOMPRESSED_APEX_PACKAGE_SUFFIX,
    OLD_SESSIONS_DIR, OTA_APEX_PACKAGE_SUFFIX, VM_PAYLOAD_METADATA_PARTITION_PROP,
};
use crate::database::{MountedApexData, MountedApexDatabase};
use crate::dm_ioctl::{DmController, DmVerityParams};
use crate::image_manager::ApexImageManager;
use crate::info_list_xml::{write_apex_info_list, ApexInfoXmlEntry};
use crate::lifecycle::ApexdLifecycle;
use crate::manifest::{ApexManifest, SessionStateEnum, SessionStateProto};
use crate::metrics::ApexdMetrics;
use crate::mount_ctrl::{
    bind_mount, create_loop_device, destroy_loop_device, mount_apex_fs, preallocate_loop_devices,
    probe_erofs_fsoffset_support, umount_path, LoopDeviceGuard,
};
use crate::rollback::{
    backup_active_apexes, destroy_ce_snapshots, destroy_ce_snapshots_not_specified,
    destroy_de_snapshots, restore_active_apexes, restore_ce_data, restore_de_sys_data,
    snapshot_ce_data, snapshot_de_sys_data,
};
use crate::selinux::{restorecon, FsCreateGuard};
use crate::session::{ApexSession, ApexSessionManager};
use crate::sysprop::{get_prop, set_prop};

/// Android build fingerprint property used to invalidate stale staged sessions across OTAs.
const BUILD_FINGERPRINT_PROP: &str = "ro.build.fingerprint";

/// Public package descriptor returned by `IApexService` queries and install APIs.
#[derive(Debug, Clone)]
pub struct ApexPackageInfo {
    pub module_name: String,
    pub module_path: String,
    pub preinstalled_module_path: String,
    pub version_code: i64,
    pub version_name: String,
    pub is_factory: bool,
    pub is_active: bool,
    pub has_classpath_jar: bool,
    pub active_apex_changed: bool,
}

/// Parameters for `submitStagedSession` and `getStagedApexInfos`.
#[derive(Debug, Clone)]
pub struct StagedSessionParams {
    pub session_id: i32,
    pub child_session_ids: Vec<i32>,
    pub has_rollback_enabled: bool,
    pub is_rollback: bool,
    pub rollback_id: i32,
}

/// Request entry for compressed APEX (CAPEX) space calculation and reservation.
#[derive(Debug, Clone)]
pub struct CompressedApexRequest {
    pub module_name: String,
    pub version_code: i64,
    pub decompressed_size: i64,
}

/// Activation mode mirroring `apexd.cpp::ActivationMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivationMode {
    Bootstrap,
    Boot,
    OtaChroot,
    Vm,
}

/// Mutable internal state protected by `ApexdEngine::state`.
struct EngineState {
    config: ApexdConfig,
    repo: ApexFileRepository,
    db: MountedApexDatabase,
    session_manager: ApexSessionManager,
    image_manager: Option<ApexImageManager>,
    checkpoint: CheckpointInterface,
    supports_fs_checkpoints: bool,
    in_fs_checkpoint_mode: bool,
    erofs_fsoffset_supported: bool,
    changed_active_apexes: BTreeSet<String>,
}

/// Thread-safe `apexd` daemon engine.
pub struct ApexdEngine {
    state: Mutex<EngineState>,
    lifecycle: ApexdLifecycle,
    metrics: ApexdMetrics,
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn lock_err() -> ApexError {
    ApexError::new("ApexdEngine mutex poisoned")
}

/// Encodes a byte slice as lowercase hexadecimal (used for dm-verity root digest & salt).
fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Formats the canonical versioned package identifier `<name>@<version>`.
#[inline]
fn package_id(manifest: &ApexManifest) -> String {
    format!("{}@{}", manifest.name, manifest.version)
}

/// Formats the versioned mount point `/apex/<name>@<version>`.
#[inline]
fn package_mount_point(apex_root: &str, manifest: &ApexManifest) -> String {
    format!(
        "{}/{}@{}",
        apex_root.trim_end_matches('/'),
        manifest.name,
        manifest.version
    )
}

/// Formats the active bind-mount point `/apex/<name>`.
#[inline]
fn active_mount_point(apex_root: &str, manifest: &ApexManifest) -> String {
    format!("{}/{}", apex_root.trim_end_matches('/'), manifest.name)
}

/// Returns `true` if `manifest` belongs to a bootstrap APEX.
#[inline]
fn is_bootstrap_apex(manifest: &ApexManifest) -> bool {
    is_bootstrap_apex_name(&manifest.name, manifest.bootstrap, manifest.vendor_bootstrap)
}

/// Checks if a mounted APEX directory contains a `javalib/` JAR (classpath entry).
fn detect_classpath_jar(mount_point: &str) -> bool {
    let javalib = Path::new(mount_point).join("javalib");
    let Ok(entries) = fs::read_dir(javalib) else {
        return false;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if name.ends_with(".jar") {
                return true;
            }
        }
    }
    false
}

/// Reads `st_mtime` in milliseconds for `apex-info-list.xml`, returning `None` on stat error.
fn file_mtime_millis(path: &str) -> Option<i64> {
    fs::metadata(path).ok().map(|m| m.mtime().saturating_mul(1000))
}

/// Collects `.apex` / `.capex` files in a single directory.
fn scan_apex_files_in_dir(dir: &str) -> ApexResult<Vec<String>> {
    let p = Path::new(dir);
    if !p.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(p)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.ends_with(APEX_PACKAGE_SUFFIX) || name.ends_with(COMPRESSED_APEX_PACKAGE_SUFFIX)
            {
                if let Some(full) = path.to_str() {
                    out.push(full.to_string());
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Scans staged session directories for `session_id` and all `child_session_ids`.
fn scan_session_apex_paths(
    staged_session_dir: &str,
    session_id: i32,
    child_session_ids: &[i32],
) -> ApexResult<Vec<String>> {
    let mut dirs = Vec::new();
    if child_session_ids.is_empty() {
        dirs.push(format!("{}/session_{}", staged_session_dir, session_id));
    } else {
        for child_id in child_session_ids {
            dirs.push(format!("{}/session_{}", staged_session_dir, child_id));
        }
    }

    let mut files = Vec::new();
    for dir in &dirs {
        let mut found = scan_apex_files_in_dir(dir)?;
        files.append(&mut found);
    }
    if files.is_empty() {
        return Err(ApexError::new(format!(
            "No APEX files found in staged session {} (dirs: {:?})",
            session_id, dirs
        )));
    }
    Ok(files)
}

/// Loads any brand-new APEX blocklist found under `dirs` and checks `(name, version)`.
fn is_apex_blocked_in_dirs(dirs: &[String], name: &str, version: i64) -> bool {
    for dir in dirs {
        let bl_path = Path::new(dir).join(APEX_BLOCKLIST_FILE);
        if bl_path.is_file() {
            if let Some(path_str) = bl_path.to_str() {
                if let Ok(bl) = load_blocklist(path_str) {
                    if bl.is_blocked(name, version) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Hard-links `src` to `dst`, falling back to buffered copy + `sync_all` on cross-device (`EXDEV`).
fn hardlink_or_copy(src: &str, dst: &str) -> ApexResult<()> {
    if Path::new(dst).exists() {
        let _ = fs::remove_file(dst);
    }
    if fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    let mut in_f = File::open(src)?;
    let mut out_f = File::create(dst)?;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = in_f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out_f.write_all(&buf[..n])?;
    }
    out_f.sync_all()?;
    Ok(())
}

/// Writes `/apex/apex-info-list.xml` with mode `0644` and applies SELinux `restorecon`.
fn emit_apex_info_list(
    config: &ApexdConfig,
    repo: &ApexFileRepository,
    active_apexes: &[ApexFile],
    is_bootstrap: bool,
) -> ApexResult<()> {
    let mut entries = Vec::with_capacity(active_apexes.len() + 32);
    let mut active_preinstalled = BTreeSet::new();

    for apex in active_apexes {
        let name = &apex.manifest.name;
        let is_factory = repo.is_preinstalled_apex(apex);
        if is_factory {
            active_preinstalled.insert(name.clone());
        }
        let preinstalled_path = repo.get_preinstalled_path(name).map(|s| s.to_string());

        entries.push(ApexInfoXmlEntry {
            module_name: name.clone(),
            module_path: apex.path.clone(),
            preinstalled_module_path: preinstalled_path,
            version_code: apex.manifest.version,
            version_name: apex.manifest.version_name.clone(),
            is_factory,
            is_active: true,
            last_update_millis: file_mtime_millis(&apex.path),
            provide_shared_apex_libs: apex.manifest.provide_shared_apex_libs,
            partition: apex.partition,
        });
    }

    // Include inactive preinstalled APEXes outside bootstrap (or when mount_before_data is on).
    if config.mount_before_data || !is_bootstrap {
        for pre in repo.get_all_preinstalled_apexes() {
            if active_preinstalled.contains(&pre.manifest.name) {
                continue;
            }
            entries.push(ApexInfoXmlEntry {
                module_name: pre.manifest.name.clone(),
                module_path: pre.path.clone(),
                preinstalled_module_path: Some(pre.path.clone()),
                version_code: pre.manifest.version,
                version_name: pre.manifest.version_name.clone(),
                is_factory: true,
                is_active: false,
                last_update_millis: file_mtime_millis(&pre.path),
                provide_shared_apex_libs: pre.manifest.provide_shared_apex_libs,
                partition: pre.partition,
            });
        }
    }

    let info_list_path = if config.apex_info_list_file.is_empty() {
        APEX_INFO_LIST_FILE
    } else {
        &config.apex_info_list_file
    };

    write_apex_info_list(info_list_path, &entries)?;
    if let Err(e) = restorecon(info_list_path, false) {
        log_warn(&format!(
            "restorecon({}) failed (non-fatal on host/early boot): {}",
            info_list_path, e
        ));
    }
    Ok(())
}

/// Mounts a single `ApexFile`, verifies its inner `apex_manifest.pb` (and shim rules if
/// applicable), bind-mounts `/apex/<name>`, and registers it in `MountedApexDatabase`.
fn activate_single_apex(
    state: &mut EngineState,
    apex: &ApexFile,
    device_name: &str,
) -> ApexResult<MountedApexData> {
    let manifest = &apex.manifest;
    let apex_root = if state.config.apex_root.is_empty() {
        APEX_ROOT
    } else {
        &state.config.apex_root
    };

    // Idempotent if this exact version + path is already active.
    if let Some(existing) = state.db.get_latest_mounted_apex(&manifest.name) {
        if existing.version == manifest.version && existing.full_path == apex.path {
            return Ok(existing);
        }
    }

    let is_preinstalled = state.repo.is_preinstalled_apex(apex);
    let image_offset = apex.image_offset.ok_or_else(|| {
        ApexError::new(format!("Missing image_offset for APEX {}", apex.path))
    })?;
    let image_size = apex.image_size.ok_or_else(|| {
        ApexError::new(format!("Missing image_size for APEX {}", apex.path))
    })?;

    let mount_point = package_mount_point(apex_root, manifest);
    let active_mp = active_mount_point(apex_root, manifest);
    let fs_type = apex.fs_type.as_deref().unwrap_or("ext4");

    let mut loop_guard: Option<LoopDeviceGuard> = None;
    let mut dm_device_name = String::new();
    let mut loop_name = String::new();

    // Fast path: EROFS fsoffset direct mount for preinstalled read-only partitions.
    if is_preinstalled
        && state.erofs_fsoffset_supported
        && fs_type == "erofs"
        && image_offset > 0
    {
        mount_apex_fs(
            &apex.path,
            &mount_point,
            fs_type,
            manifest.no_code,
            Some(image_offset),
        )?;
    } else {
        let loop_path = create_loop_device(&apex.path, image_offset, image_size, true, true)?;
        loop_name = loop_path.clone();
        let guard = LoopDeviceGuard::new(loop_path.clone());

        let block_source = if is_preinstalled {
            // Preinstalled APEXes on dm-verity protected partitions do not need nested dm-verity.
            loop_path
        } else {
            // Verify AVB signature + hashtree against preinstalled/brand-new public key.
            let expected_pubkey = state.repo.get_public_key(&manifest.name);
            let avb = apex.verify_apex_verity(expected_pubkey)?;
            let dm = DmController::open()?;
            let params = DmVerityParams {
                data_device: loop_path.clone(),
                hash_device: loop_path.clone(),
                hashtree: avb.hashtree,
                root_digest_hex: bytes_to_hex(&avb.root_digest),
                salt_hex: bytes_to_hex(&avb.salt),
                restart_on_corruption: false,
                use_tasklet: true,
            };
            let dm_path = dm.create_verity_device(device_name, &params)?;
            dm_device_name = device_name.to_string();
            dm_path
        };

        if let Err(e) = mount_apex_fs(&block_source, &mount_point, fs_type, manifest.no_code, None)
        {
            if !dm_device_name.is_empty() {
                if let Ok(dm) = DmController::open() {
                    let _ = dm.delete_device(&dm_device_name);
                }
            }
            drop(guard);
            return Err(e);
        }

        loop_guard = Some(guard);
    }

    // CRITICAL ANTI-BOOTLOOP / INTEGRITY INVARIANT:
    // Verify inner `apex_manifest.pb` AFTER mount and BEFORE bind-mounting to `/apex/<name>`.
    if let Err(e) = apex.verify_manifest_matches(&mount_point) {
        let _ = umount_path(&mount_point, true);
        if !dm_device_name.is_empty() {
            if let Ok(dm) = DmController::open() {
                let _ = dm.delete_device(&dm_device_name);
            }
        }
        drop(loop_guard);
        return Err(e);
    }

    // Validate upgraded CTS shim APEX contents after mount before exposing via bind-mount.
    if !is_preinstalled && manifest.name == "com.android.apex.cts.shim" {
        if let Err(e) = validate_shim_apex(apex, &mount_point) {
            let _ = umount_path(&mount_point, true);
            if !dm_device_name.is_empty() {
                if let Ok(dm) = DmController::open() {
                    let _ = dm.delete_device(&dm_device_name);
                }
            }
            drop(loop_guard);
            return Err(e);
        }
    }

    // Bind-mount versioned mount point to `/apex/<package_name>`.
    if let Err(e) = bind_mount(&mount_point, &active_mp) {
        let _ = umount_path(&mount_point, true);
        if !dm_device_name.is_empty() {
            if let Ok(dm) = DmController::open() {
                let _ = dm.delete_device(&dm_device_name);
            }
        }
        drop(loop_guard);
        return Err(e);
    }

    // Disarm RAII loop guard now that mount + verification + bind-mount succeeded.
    if let Some(mut guard) = loop_guard {
        let _ = guard.release();
    }

    let mounted = MountedApexData {
        version: manifest.version,
        loop_name,
        full_path: apex.path.clone(),
        mount_point,
        device_name: dm_device_name,
        hashtree_loop_name: String::new(),
        is_temp_mount: false,
        deleted: false,
        is_latest: true,
    };

    state.db.add_mounted_apex(&manifest.name, mounted.clone());
    state.db.set_latest(&manifest.name, &apex.path);
    Ok(mounted)
}

/// Decompresses a CAPEX file into `decompressed_dir` if needed, returning an `ApexFile`
/// pointing to the decompressed `.decompressed.apex`.
fn maybe_decompress_capex(
    config: &ApexdConfig,
    apex: &ApexFile,
    metrics: &ApexdMetrics,
) -> ApexResult<ApexFile> {
    if !apex.is_compressed {
        return Ok(apex.clone());
    }
    if config.decompressed_dir.is_empty() {
        return Err(ApexError::new(format!(
            "Cannot decompress {} without decompressed_dir configured",
            apex.path
        )));
    }
    fs::create_dir_all(&config.decompressed_dir)?;
    let dest = format!(
        "{}/{}@{}{}",
        config.decompressed_dir.trim_end_matches('/'),
        apex.manifest.name,
        apex.manifest.version,
        DECOMPRESSED_APEX_PACKAGE_SUFFIX
    );

    if Path::new(&dest).is_file() {
        if let Ok(existing) = ApexFile::open(&dest) {
            if existing.manifest.name == apex.manifest.name
                && existing.manifest.version == apex.manifest.version
            {
                return Ok(existing);
            }
        }
        let _ = fs::remove_file(&dest);
    }

    let decompressed = apex.decompress(&dest)?;
    metrics.record_decompression();
    Ok(decompressed)
}

/// Unmounts a single `MountedApexData` entry (bind-mount if latest, versioned mount, dm, loop).
fn unmount_single_entry(data: &MountedApexData, deferred: bool) -> ApexResult<()> {
    let mut first_err: Option<ApexError> = None;

    if data.is_latest {
        if let Some((bind_mp, _)) = data.mount_point.split_once('@') {
            if let Err(e) = umount_path(bind_mp, deferred) {
                log_error(&format!("Failed to unmount bind-mount {}: {}", bind_mp, e));
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    if let Err(e) = umount_path(&data.mount_point, deferred) {
        log_error(&format!("Failed to unmount {}: {}", data.mount_point, e));
        if first_err.is_none() {
            first_err = Some(e);
        }
    }

    if !data.device_name.is_empty() {
        if let Ok(dm) = DmController::open() {
            if let Err(e) = dm.delete_device(&data.device_name) {
                log_warn(&format!(
                    "Failed to delete dm device {}: {}",
                    data.device_name, e
                ));
            }
        }
    }

    if !data.loop_name.is_empty() {
        if let Err(e) = destroy_loop_device(&data.loop_name) {
            log_warn(&format!(
                "Failed to destroy loop device {}: {}",
                data.loop_name, e
            ));
        }
    }

    if !data.hashtree_loop_name.is_empty() {
        if let Err(e) = destroy_loop_device(&data.hashtree_loop_name) {
            log_warn(&format!(
                "Failed to destroy hashtree loop {}: {}",
                data.hashtree_loop_name, e
            ));
        }
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Converts an `ApexFile` into an `ApexPackageInfo` DTO.
fn to_package_info(state: &EngineState, apex: &ApexFile, is_active: bool) -> ApexPackageInfo {
    let name = &apex.manifest.name;
    let apex_root = if state.config.apex_root.is_empty() {
        APEX_ROOT
    } else {
        &state.config.apex_root
    };
    let active_mp = active_mount_point(apex_root, &apex.manifest);
    let preinstalled_module_path = state
        .repo
        .get_preinstalled_path(name)
        .map(|s| s.to_string())
        .unwrap_or_default();

    ApexPackageInfo {
        module_name: name.clone(),
        module_path: apex.path.clone(),
        preinstalled_module_path,
        version_code: apex.manifest.version,
        version_name: apex.manifest.version_name.clone(),
        is_factory: state.repo.is_preinstalled_apex(apex),
        is_active,
        has_classpath_jar: is_active && detect_classpath_jar(&active_mp),
        active_apex_changed: state.changed_active_apexes.contains(name),
    }
}

// ---------------------------------------------------------------------------
// ApexdEngine implementation
// ---------------------------------------------------------------------------

impl ApexdEngine {
    /// Creates a new `ApexdEngine` with the provided `ApexdConfig`.
    pub fn new(config: ApexdConfig) -> Self {
        let session_manager = ApexSessionManager::new(&config.sessions_dir);
        let image_manager = if !config.metadata_images_dir.is_empty() {
            Some(ApexImageManager::new(
                &config.metadata_images_dir,
                "/data/apex/images",
            ))
        } else {
            None
        };
        let checkpoint = CheckpointInterface::new();
        let erofs_fsoffset_supported = probe_erofs_fsoffset_support();

        Self {
            state: Mutex::new(EngineState {
                config,
                repo: ApexFileRepository::new(),
                db: MountedApexDatabase::new(),
                session_manager,
                image_manager,
                checkpoint,
                supports_fs_checkpoints: false,
                in_fs_checkpoint_mode: false,
                erofs_fsoffset_supported,
                changed_active_apexes: BTreeSet::new(),
            }),
            lifecycle: ApexdLifecycle::new(),
            metrics: ApexdMetrics::new(),
        }
    }

    /// Returns a reference to the engine's `ApexdLifecycle` tracker.
    #[inline]
    pub fn lifecycle(&self) -> &ApexdLifecycle {
        &self.lifecycle
    }

    /// Returns a reference to the engine's atomic `ApexdMetrics`.
    #[inline]
    pub fn metrics(&self) -> &ApexdMetrics {
        &self.metrics
    }

    /// Returns a cloned copy of the active `ApexdConfig`.
    pub fn get_config(&self) -> ApexdConfig {
        self.state
            .lock()
            .map(|g| g.config.clone())
            .unwrap_or_else(|_| ApexdConfig::default_device())
    }

    /// Returns a snapshot of all currently mounted APEX entries `(package_name, MountedApexData)`.
    pub fn get_mounted_snapshot(&self) -> Vec<(String, MountedApexData)> {
        let Ok(mut st) = self.state.lock() else {
            return Vec::new();
        };
        let mut snap = st.db.get_all_mounted_apexes();
        if snap.is_empty() {
            let active_dir = st.config.active_apex_dir.clone();
            let decomp_dir = st.config.decompressed_dir.clone();
            let _ = st.db.populate_from_mountinfo(&active_dir, &decomp_dir);
            snap = st.db.get_all_mounted_apexes();
        }
        snap
    }

    // -----------------------------------------------------------------------
    // Boot & CLI entrypoints
    // -----------------------------------------------------------------------

    /// Early-boot `--bootstrap` mode:
    /// - When `mount_before_data` is enabled (`ro.init.mnt_ns.count == 1`, Android 17 single
    ///   mount namespace), activates ALL selected APEXes in a single round before `perform_apex_config`
    ///   runs `linkerconfig` (since `do_perform_apex_config` only runs once per mount namespace).
    /// - Otherwise, mounts ONLY bootstrap APEXes (`is_bootstrap_apex`).
    pub fn on_bootstrap(&self) -> ApexResult<()> {
        let started = Instant::now();
        log_info("ApexdEngine::on_bootstrap starting");

        let mut st = self.state.lock().map_err(|_| lock_err())?;
        let built_in_dirs = st.config.built_in_dirs.clone();
        st.repo.add_preinstalled_apex(&built_in_dirs)?;

        let activated = if st.config.mount_before_data {
            let bn_dirs = st.config.brand_new_apex_public_key_dirs.clone();
            if !bn_dirs.is_empty() {
                let _ = st.repo.add_brand_new_apex_public_keys(&bn_dirs);
            }
            self.process_sessions_locked(&mut st);
            let active_dir = st.config.active_apex_dir.clone();
            if !active_dir.is_empty() && Path::new(&active_dir).exists() {
                let _ = st.repo.add_data_apex(&active_dir);
            }
            let selected: Vec<ApexFile> = st
                .repo
                .select_apex_for_activation()
                .into_iter()
                .cloned()
                .collect();
            self.activate_packages_locked(&mut st, selected, ActivationMode::Boot, true)?
        } else {
            let bootstrap_apexes: Vec<ApexFile> = st
                .repo
                .get_all_preinstalled_apexes()
                .into_iter()
                .filter(|a| is_bootstrap_apex(&a.manifest))
                .cloned()
                .collect();

            if !bootstrap_apexes.is_empty() {
                let _ = preallocate_loop_devices(bootstrap_apexes.len());
            }

            let mut list = Vec::with_capacity(bootstrap_apexes.len());
            for apex in &bootstrap_apexes {
                let dev_name = package_id(&apex.manifest);
                match activate_single_apex(&mut st, apex, &dev_name) {
                    Ok(_) => {
                        self.metrics.record_activation(true);
                        list.push(apex.clone());
                    }
                    Err(e) => {
                        self.metrics.record_activation(false);
                        log_error(&format!(
                            "Bootstrap APEX {} failed to activate: {}",
                            apex.path, e
                        ));
                        return Err(e);
                    }
                }
            }
            list
        };

        emit_apex_info_list(&st.config, &st.repo, &activated, true)?;

        let elapsed_ms = started.elapsed().as_millis() as u64;
        self.metrics.set_boot_duration_ms(elapsed_ms);
        let summary = format!(
            "ApexdEngine::on_bootstrap done: mount_before_data={} activated={} duration_ms={}",
            st.config.mount_before_data,
            activated.len(),
            elapsed_ms
        );
        log_info(&summary);
        if let Ok(mut k) = std::fs::OpenOptions::new().write(true).open("/dev/kmsg") {
            let _ = k.write_all(format!("<3>apexd: {}\n", summary).as_bytes());
        }
        Ok(())
    }

    /// Initializes in-memory APEX state (`repo` + `db`) from preinstalled partitions,
    /// active data APEXes, and `/proc/mounts` (matches AOSP `android::apex::Initialize`).
    /// Used when `apexd` is lazily restarted after boot (`apexd.status` is already
    /// `"activated"` or `"ready"`) so `getActivePackages()` and `getAllPackages()`
    /// never return empty lists during soft-reboots (`stop && start`).
    pub fn initialize(&self) -> ApexResult<()> {
        let mut st = self.state.lock().map_err(|_| lock_err())?;
        let built_in_dirs = st.config.built_in_dirs.clone();
        st.repo.add_preinstalled_apex(&built_in_dirs)?;
        let bn_dirs = st.config.brand_new_apex_public_key_dirs.clone();
        if !bn_dirs.is_empty() {
            let _ = st.repo.add_brand_new_apex_public_keys(&bn_dirs);
        }
        let active_dir = st.config.active_apex_dir.clone();
        let decomp_dir = st.config.decompressed_dir.clone();
        if !active_dir.is_empty() && Path::new(&active_dir).exists() {
            let _ = st.repo.add_data_apex(&active_dir);
        }
        st.db.populate_from_mountinfo(&active_dir, &decomp_dir)?;
        log_info(&format!(
            "ApexdEngine::initialize done: mounted={} preinstalled={}",
            st.db.get_all_mounted_apexes().len(),
            st.repo.get_all_preinstalled_apexes().len()
        ));
        Ok(())
    }

    /// Main daemon boot sequence (`on_start`):
    /// 1. Transitions `apexd.status` -> `"starting"`.
    /// 2. Initializes session manager (migrating legacy sessions if needed) and checkpoint state.
    /// 3. Checks checkpoint `needs_rollback()` and reverts active sessions if exceeded retries.
    /// 4. Scans preinstalled + data APEXes and applies staged sessions.
    /// 5. Activates all selected APEXes with anti-bootloop preinstalled fallback on data failure.
    /// 6. Writes `/apex/apex-info-list.xml` (`0644` + `restorecon`) and snapshots/restores DE_sys.
    pub fn on_start(&self) -> ApexResult<()> {
        let started = Instant::now();
        log_info("ApexdEngine::on_start: marking apexd.status=starting");

        let mut st = self.state.lock().map_err(|_| lock_err())?;

        // Strict status transition #1: "starting"
        let status_prop = st.config.apex_status_sysprop.clone();
        set_prop(&status_prop, APEX_STATUS_STARTING)?;

        // Migrate legacy /data/apex/sessions -> /metadata/apex/sessions if present.
        let _ = st.session_manager.migrate_from_old_dir(OLD_SESSIONS_DIR);

        // Query filesystem checkpointing capability from vold.
        st.supports_fs_checkpoints = st.checkpoint.supports_checkpoint().unwrap_or(false);
        st.in_fs_checkpoint_mode = if st.supports_fs_checkpoints {
            st.checkpoint.needs_checkpoint().unwrap_or(false)
        } else {
            false
        };

        if st.supports_fs_checkpoints && st.checkpoint.needs_rollback().unwrap_or(false) {
            log_warn("Checkpoint retry limit exceeded; reverting active sessions");
            if let Err(e) =
                self.revert_active_sessions_locked(&mut st, "", "CheckpointRollback")
            {
                log_error(&format!("Checkpoint revert failed: {}", e));
            }
        }

        // Populate existing bootstrap mounts from /proc/mounts.
        let active_dir = st.config.active_apex_dir.clone();
        let decomp_dir = st.config.decompressed_dir.clone();
        let _ = st.db.populate_from_mountinfo(&active_dir, &decomp_dir);

        // Scan preinstalled APEX partitions and brand-new public keys.
        let built_in_dirs = st.config.built_in_dirs.clone();
        st.repo.add_preinstalled_apex(&built_in_dirs)?;
        let bn_dirs = st.config.brand_new_apex_public_key_dirs.clone();
        if !bn_dirs.is_empty() {
            let _ = st.repo.add_brand_new_apex_public_keys(&bn_dirs);
        }

        let (activated_count, selected_count, statsd_ok) = if st.config.mount_before_data {
            // All APEXes were already mounted and `/apex/apex-info-list.xml` emitted
            // in `on_bootstrap()`. `st.db` and `st.repo` are populated above for Binder RPCs.
            let mounted = st.db.get_all_mounted_apexes();
            let statsd_ok = mounted.iter().any(|(name, _)| name == "com.android.os.statsd");
            (mounted.len(), mounted.len(), statsd_ok)
        } else {
            // Process any pending revert or staged sessions before scanning /data/apex/active.
            self.process_sessions_locked(&mut st);

            // Scan active data APEXes.
            if !active_dir.is_empty() && Path::new(&active_dir).exists() {
                if let Err(e) = st.repo.add_data_apex(&active_dir) {
                    log_error(&format!(
                        "Failed to scan active data APEX dir {}: {}",
                        active_dir, e
                    ));
                }
            }

            // Select winning APEX per package and activate with anti-bootloop fallback.
            let selected: Vec<ApexFile> = st
                .repo
                .select_apex_for_activation()
                .into_iter()
                .cloned()
                .collect();
            let sel_cnt = selected.len();
            let activated =
                self.activate_packages_locked(&mut st, selected, ActivationMode::Boot, true)?;

            emit_apex_info_list(&st.config, &st.repo, &activated, false)?;
            let statsd_ok = activated
                .iter()
                .any(|a| a.manifest.name == "com.android.os.statsd");
            (activated.len(), sel_cnt, statsd_ok)
        };

        // Snapshot or restore DE_sys data for active sessions.
        self.snapshot_or_restore_de_sys_locked(&st);

        let elapsed_ms = started.elapsed().as_millis() as u64;
        self.metrics.set_boot_duration_ms(elapsed_ms);
        let summary = format!(
            "ApexdEngine::on_start done: mount_before_data={} activated={}/{} statsd_ok={} duration_ms={}",
            st.config.mount_before_data,
            activated_count,
            selected_count,
            statsd_ok,
            elapsed_ms
        );
        log_info(&summary);
        if let Ok(mut k) = std::fs::OpenOptions::new().write(true).open("/dev/kmsg") {
            let _ = k.write_all(format!("<3>apexd: {}\n", summary).as_bytes());
        }
        Ok(())
    }

    /// Strict status transition #2: sets `apexd.status = "activated"`.
    pub fn on_all_packages_activated(&self, is_bootstrap: bool) -> ApexResult<()> {
        let status_prop = self
            .state
            .lock()
            .map(|g| g.config.apex_status_sysprop.clone())
            .unwrap_or_else(|_| APEX_STATUS_SYSPROP.to_string());

        log_info(&format!(
            "Marking APEXd as activated (is_bootstrap={})",
            is_bootstrap
        ));
        set_prop(&status_prop, APEX_STATUS_ACTIVATED)
    }

    /// Strict status transition #3: sets `apexd.status = "ready"` and `apex.all.ready = "true"`.
    pub fn on_all_packages_ready(&self) -> ApexResult<()> {
        let status_prop = self
            .state
            .lock()
            .map(|g| g.config.apex_status_sysprop.clone())
            .unwrap_or_else(|_| APEX_STATUS_SYSPROP.to_string());

        log_info("Marking APEXd as ready");
        if let Err(e) = set_prop(&status_prop, APEX_STATUS_READY) {
            log_error(&format!("Failed to set {} to ready: {}", status_prop, e));
        }
        if let Err(e) = set_prop(APEX_ALL_READY_SYSPROP, "true") {
            log_error(&format!("Failed to set {} to true: {}", APEX_ALL_READY_SYSPROP, e));
        }
        Ok(())
    }

    /// OTA chroot bootstrap (`--otachroot-bootstrap [--also-include-staged-apexes]`).
    pub fn on_ota_chroot_bootstrap(&self, also_include_staged: bool) -> ApexResult<()> {
        log_info(&format!(
            "ApexdEngine::on_ota_chroot_bootstrap (also_include_staged={})",
            also_include_staged
        ));
        let mut st = self.state.lock().map_err(|_| lock_err())?;

        let built_in_dirs = st.config.built_in_dirs.clone();
        st.repo.add_preinstalled_apex(&built_in_dirs)?;

        if also_include_staged {
            let staged_dir = st.config.staged_session_dir.clone();
            if let Ok(sessions) = st.session_manager.get_sessions_in_state(SessionStateEnum::Staged)
            {
                for session in sessions {
                    if let Ok(paths) = scan_session_apex_paths(
                        &staged_dir,
                        session.get_id(),
                        &session.state.child_session_ids,
                    ) {
                        for p in paths {
                            if let Some(parent) = Path::new(&p).parent().and_then(|d| d.to_str()) {
                                let _ = st.repo.add_data_apex(parent);
                            }
                        }
                    }
                }
            }
        }

        let active_dir = st.config.active_apex_dir.clone();
        if !active_dir.is_empty() && Path::new(&active_dir).exists() {
            st.repo.add_data_apex(&active_dir)?;
        }

        let selected: Vec<ApexFile> = st
            .repo
            .select_apex_for_activation()
            .into_iter()
            .cloned()
            .collect();
        let activated =
            self.activate_packages_locked(&mut st, selected, ActivationMode::OtaChroot, true)?;

        emit_apex_info_list(&st.config, &st.repo, &activated, false)?;
        Ok(())
    }

    /// Microdroid VM mode (`--vm`): activates preinstalled + block APEXes and marks ready.
    pub fn on_start_in_vm_mode(&self) -> ApexResult<()> {
        let started = Instant::now();
        log_info("ApexdEngine::on_start_in_vm_mode starting");

        {
            let mut st = self.state.lock().map_err(|_| lock_err())?;
            let built_in_dirs = st.config.built_in_dirs.clone();
            st.repo.add_preinstalled_apex(&built_in_dirs)?;

            let payload_meta = get_prop(VM_PAYLOAD_METADATA_PARTITION_PROP);
            if !payload_meta.is_empty() {
                if let Err(e) = st.repo.add_block_apex(&payload_meta) {
                    log_warn(&format!(
                        "Failed to scan VM block APEX metadata {}: {}",
                        payload_meta, e
                    ));
                }
            }

            let selected: Vec<ApexFile> = st
                .repo
                .select_apex_for_activation()
                .into_iter()
                .cloned()
                .collect();
            let activated =
                self.activate_packages_locked(&mut st, selected, ActivationMode::Vm, false)?;
            emit_apex_info_list(&st.config, &st.repo, &activated, false)?;
        }

        self.on_all_packages_activated(false)?;
        self.on_all_packages_ready()?;

        let elapsed_ms = started.elapsed().as_millis() as u64;
        self.metrics.set_boot_duration_ms(elapsed_ms);
        log_info(&format!(
            "ApexdEngine::on_start_in_vm_mode done, duration_ms={}",
            elapsed_ms
        ));
        Ok(())
    }

    /// Unmounts all mounted APEX packages (`--unmount-all`).
    pub fn unmount_all(&self, also_include_temp: bool) -> ApexResult<()> {
        let mut st = self.state.lock().map_err(|_| lock_err())?;
        let active_dir = st.config.active_apex_dir.clone();
        let decomp_dir = st.config.decompressed_dir.clone();
        let _ = st.db.populate_from_mountinfo(&active_dir, &decomp_dir);

        let entries = st.db.get_all_mounted_apexes();
        let mut first_err: Option<ApexError> = None;

        for (pkg, data) in &entries {
            if data.is_temp_mount && !also_include_temp {
                continue;
            }
            log_info(&format!(
                "Unmounting {} ({}) mounted on {}",
                pkg, data.full_path, data.mount_point
            ));
            if let Err(e) = unmount_single_entry(data, true) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }

        st.db.reset();
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Handles `--snapshotde` invocation from `init`: snapshots/restores DE user data for
    /// active staged sessions, then signals `apexd.status = "ready"` + `apex.all.ready = "true"`.
    pub fn snapshot_de_apex_data_cli(&self) -> ApexResult<()> {
        log_info("ApexdEngine::snapshot_de_apex_data_cli starting");
        {
            let st = self.state.lock().map_err(|_| lock_err())?;
            self.snapshot_or_restore_de_sys_locked(&st);
        }
        self.on_all_packages_ready()
    }

    // -----------------------------------------------------------------------
    // 23 IApexService Binder backend methods
    // -----------------------------------------------------------------------

    /// 1. `submitStagedSession`
    pub fn submit_staged_session(
        &self,
        params: &StagedSessionParams,
    ) -> ApexResult<Vec<ApexPackageInfo>> {
        if params.session_id == 0 {
            return Err(ApexError::new("Session id was not provided"));
        }
        if params.has_rollback_enabled && params.is_rollback {
            return Err(ApexError::new(format!(
                "Cannot set session {} as both a rollback and enabled for rollback",
                params.session_id
            )));
        }

        let st = self.state.lock().map_err(|_| lock_err())?;

        // Back up currently active APEXes before accepting staged session.
        if !st.config.active_apex_dir.is_empty() && !st.config.backup_dir.is_empty() {
            backup_active_apexes(&st.config.active_apex_dir, &st.config.backup_dir)?;
        }

        let apex_paths = scan_session_apex_paths(
            &st.config.staged_session_dir,
            params.session_id,
            &params.child_session_ids,
        )?;

        let mut opened = Vec::with_capacity(apex_paths.len());
        let mut seen_names = BTreeSet::new();
        for p in &apex_paths {
            let apex = ApexFile::open(p)?;
            if !seen_names.insert(apex.manifest.name.clone()) {
                return Err(ApexError::new(format!(
                    "Duplicate APEX '{}' in staged session {}",
                    apex.manifest.name, params.session_id
                )));
            }
            if is_apex_blocked_in_dirs(
                &st.config.brand_new_apex_public_key_dirs,
                &apex.manifest.name,
                apex.manifest.version,
            ) {
                return Err(ApexError::new(format!(
                    "APEX {}@{} is blocklisted",
                    apex.manifest.name, apex.manifest.version
                )));
            }
            opened.push(apex);
        }

        let mut session = st.session_manager.create_session(params.session_id)?;
        session.state.child_session_ids = params.child_session_ids.clone();
        session.state.build_fingerprint = get_prop(BUILD_FINGERPRINT_PROP);
        session.state.rollback_enabled = params.has_rollback_enabled;
        session.state.is_rollback = params.is_rollback;
        session.state.rollback_id = params.rollback_id;
        session.state.apex_names = opened.iter().map(|a| a.manifest.name.clone()).collect();
        session.update_state_and_commit(SessionStateEnum::Verified)?;

        self.metrics.record_session(false);

        let infos = opened
            .iter()
            .map(|a| to_package_info(&st, a, false))
            .collect();
        Ok(infos)
    }

    /// 2. `markStagedSessionReady`
    pub fn mark_staged_session_ready(&self, session_id: i32) -> ApexResult<()> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        let mut session = st
            .session_manager
            .get_session(session_id)?
            .ok_or_else(|| ApexError::new(format!("No session found with id {}", session_id)))?;

        match session.get_state() {
            SessionStateEnum::Staged => Ok(()),
            SessionStateEnum::Verified => session.update_state_and_commit(SessionStateEnum::Staged),
            other => Err(ApexError::new(format!(
                "Invalid state {} for session {}; cannot mark ready",
                other.as_str(),
                session_id
            ))),
        }
    }

    /// 3. `markStagedSessionSuccessful`
    pub fn mark_staged_session_successful(&self, session_id: i32) -> ApexResult<()> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        let mut session = st
            .session_manager
            .get_session(session_id)?
            .ok_or_else(|| ApexError::new(format!("No session found with id {}", session_id)))?;

        match session.get_state() {
            SessionStateEnum::Success => Ok(()),
            SessionStateEnum::Activated => {
                if !st.config.backup_dir.is_empty() && Path::new(&st.config.backup_dir).exists() {
                    let _ = fs::remove_dir_all(&st.config.backup_dir);
                }
                session.update_state_and_commit(SessionStateEnum::Success)
            }
            other => Err(ApexError::new(format!(
                "Session {} in state {} cannot be marked successful",
                session_id,
                other.as_str()
            ))),
        }
    }

    /// 4. `getSessions`
    pub fn get_sessions(&self) -> ApexResult<Vec<SessionStateProto>> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        let sessions = st.session_manager.get_sessions()?;
        Ok(sessions.into_iter().map(|s| s.state).collect())
    }

    /// 5. `getStagedSessionInfo`
    pub fn get_staged_session_info(&self, session_id: i32) -> ApexResult<SessionStateProto> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        match st.session_manager.get_session(session_id)? {
            Some(s) => Ok(s.state),
            None => Ok(SessionStateProto {
                id: session_id,
                state: SessionStateEnum::Unknown,
                ..SessionStateProto::default()
            }),
        }
    }

    /// 6. `getStagedApexInfos`
    pub fn get_staged_apex_infos(
        &self,
        params: &StagedSessionParams,
    ) -> ApexResult<Vec<ApexPackageInfo>> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        let paths = scan_session_apex_paths(
            &st.config.staged_session_dir,
            params.session_id,
            &params.child_session_ids,
        )?;
        let mut out = Vec::with_capacity(paths.len());
        for p in &paths {
            let apex = ApexFile::open(p)?;
            out.push(to_package_info(&st, &apex, false));
        }
        Ok(out)
    }

    /// 7. `getActivePackages`
    pub fn get_active_packages(&self) -> ApexResult<Vec<ApexPackageInfo>> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        let mut out = Vec::new();
        for (_pkg, data) in st.db.get_all_mounted_apexes() {
            if !data.is_latest || data.is_temp_mount {
                continue;
            }
            if let Ok(apex) = ApexFile::open(&data.full_path) {
                out.push(to_package_info(&st, &apex, true));
            }
        }
        Ok(out)
    }

    /// 8. `getAllPackages`
    pub fn get_all_packages(&self) -> ApexResult<Vec<ApexPackageInfo>> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        let mut out = Vec::new();
        let mut active_paths = BTreeSet::new();

        for (_pkg, data) in st.db.get_all_mounted_apexes() {
            if !data.is_latest || data.is_temp_mount {
                continue;
            }
            if let Ok(apex) = ApexFile::open(&data.full_path) {
                active_paths.insert(apex.path.clone());
                out.push(to_package_info(&st, &apex, true));
            }
        }

        for pre in st.repo.get_all_preinstalled_apexes() {
            if active_paths.contains(&pre.path) {
                continue;
            }
            out.push(to_package_info(&st, pre, false));
        }

        Ok(out)
    }

    /// 9. `abortStagedSession`
    pub fn abort_staged_session(&self, session_id: i32) -> ApexResult<()> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        let session = st
            .session_manager
            .get_session(session_id)?
            .ok_or_else(|| ApexError::new(format!("No session found with id {}", session_id)))?;

        match session.get_state() {
            SessionStateEnum::Verified | SessionStateEnum::Staged => {
                if let Some(ref img_mgr) = st.image_manager {
                    for img in &session.state.apex_images {
                        let _ = img_mgr.delete_image(img);
                    }
                }
                session.delete_session()
            }
            other => Err(ApexError::new(format!(
                "Session {} in state {} cannot be aborted",
                session_id,
                other.as_str()
            ))),
        }
    }

    /// 10. `revertActiveSessions`
    pub fn revert_active_sessions(&self) -> ApexResult<()> {
        let mut st = self.state.lock().map_err(|_| lock_err())?;
        self.revert_active_sessions_locked(&mut st, "", "")
    }

    /// 11. `snapshotCeData`
    pub fn snapshot_ce_data(
        &self,
        user_id: i32,
        rollback_id: i32,
        apex_name: &str,
    ) -> ApexResult<()> {
        snapshot_ce_data(user_id, rollback_id, apex_name)
    }

    /// 12. `restoreCeData`
    pub fn restore_ce_data(
        &self,
        user_id: i32,
        rollback_id: i32,
        apex_name: &str,
    ) -> ApexResult<()> {
        restore_ce_data(user_id, rollback_id, apex_name)
    }

    /// 13. `destroyDeSnapshots`
    pub fn destroy_de_snapshots(&self, rollback_id: i32) -> ApexResult<()> {
        destroy_de_snapshots(rollback_id)
    }

    /// 14. `destroyCeSnapshots`
    pub fn destroy_ce_snapshots(&self, user_id: i32, rollback_id: i32) -> ApexResult<()> {
        destroy_ce_snapshots(user_id, rollback_id)
    }

    /// 15. `destroyCeSnapshotsNotSpecified`
    pub fn destroy_ce_snapshots_not_specified(
        &self,
        user_id: i32,
        retain_ids: &[i32],
    ) -> ApexResult<()> {
        destroy_ce_snapshots_not_specified(user_id, retain_ids)
    }

    /// 16. `unstagePackages`
    pub fn unstage_packages(&self, active_paths: &[String]) -> ApexResult<()> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        let active_dir = &st.config.active_apex_dir;
        for path in active_paths {
            if !active_dir.is_empty() && !path.starts_with(active_dir) {
                return Err(ApexError::new(format!(
                    "Cannot unstage package outside active dir ({}): {}",
                    active_dir, path
                )));
            }
            if Path::new(path).exists() {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    /// 17. `stagePackages`
    pub fn stage_packages(&self, tmp_paths: &[String]) -> ApexResult<()> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        self.stage_packages_locked(&st, tmp_paths).map(|_| ())
    }

    /// 18. `resumeRevertIfNeeded`
    pub fn resume_revert_if_needed(&self) -> ApexResult<()> {
        let mut st = self.state.lock().map_err(|_| lock_err())?;
        let reverting = st
            .session_manager
            .get_sessions_in_state(SessionStateEnum::RevertInProgress)?;
        if reverting.is_empty() {
            return Ok(());
        }
        log_warn(&format!(
            "Resuming {} REVERT_IN_PROGRESS session(s)",
            reverting.len()
        ));
        self.revert_active_sessions_locked(&mut st, "", "ResumedRevert")
    }

    /// 19. `recollectPreinstalledData`
    pub fn recollect_preinstalled_data(&self, paths: &[String]) -> ApexResult<()> {
        let mut st = self.state.lock().map_err(|_| lock_err())?;
        st.repo.add_preinstalled_apex(paths)
    }

    /// 20. `markBootCompleted`
    pub fn mark_boot_completed(&self) -> ApexResult<()> {
        self.lifecycle.mark_boot_completed();
        let st = self.state.lock().map_err(|_| lock_err())?;
        if let Err(e) = st.session_manager.delete_finalized_sessions() {
            log_warn(&format!(
                "Failed to prune finalized sessions on boot complete: {}",
                e
            ));
        }
        Ok(())
    }

    /// 21. `calculateSizeForCompressedApex`
    pub fn calculate_size_for_compressed_apex(
        &self,
        reqs: &[CompressedApexRequest],
    ) -> ApexResult<i64> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        let mut total: i64 = 0;

        for req in reqs {
            if req.decompressed_size <= 0 {
                continue;
            }
            let needs_space = if !st.repo.has_preinstalled_version(&req.module_name) {
                true
            } else if let Some(cur) = st.db.get_latest_mounted_apex(&req.module_name) {
                match ApexFile::open(&cur.full_path) {
                    Ok(cur_apex) => {
                        if st.repo.is_preinstalled_apex(&cur_apex) {
                            true
                        } else {
                            req.version_code > cur.version
                        }
                    }
                    Err(_) => true,
                }
            } else {
                true
            };

            if needs_space {
                total = total.saturating_add(req.decompressed_size);
            }
        }
        Ok(total)
    }

    /// 22. `reserveSpaceForCompressedApex`
    pub fn reserve_space_for_compressed_apex(
        &self,
        reqs: &[CompressedApexRequest],
    ) -> ApexResult<()> {
        let total_size = self.calculate_size_for_compressed_apex(reqs)?;
        if total_size < 0 {
            return Err(ApexError::new(
                "Cannot reserve negative bytes for compressed APEX",
            ));
        }

        let st = self.state.lock().map_err(|_| lock_err())?;

        // Clean up any stale .ota.apex files from a previous OTA.
        if !st.config.decompressed_dir.is_empty() && Path::new(&st.config.decompressed_dir).exists()
        {
            if let Ok(entries) = fs::read_dir(&st.config.decompressed_dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        if name.ends_with(OTA_APEX_PACKAGE_SUFFIX) {
                            let _ = fs::remove_file(entry.path());
                        }
                    }
                }
            }
        }

        let dest_dir = if st.config.ota_reserved_dir.is_empty() {
            "/data/apex/ota_reserved"
        } else {
            &st.config.ota_reserved_dir
        };
        fs::create_dir_all(dest_dir)?;
        let reserve_path = Path::new(dest_dir).join("full.tmp");

        if total_size == 0 {
            log_info("Cleaning up reserved space for compressed APEX");
            if reserve_path.exists() {
                let _ = fs::remove_file(&reserve_path);
            }
            return Ok(());
        }

        log_info(&format!(
            "Reserving {} bytes for compressed APEX at {}",
            total_size,
            reserve_path.display()
        ));
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&reserve_path)?;
        file.set_len(total_size as u64)?;
        file.sync_all()?;
        Ok(())
    }

    /// 23. `installAndActivatePackage` (rebootless APEX update).
    pub fn install_and_activate_package(
        &self,
        package_path: &str,
        force: bool,
    ) -> ApexResult<ApexPackageInfo> {
        let mut st = self.state.lock().map_err(|_| lock_err())?;

        let temp_apex = ApexFile::open(package_path)?;
        let apex_name = temp_apex.manifest.name.clone();

        let cur_mounted = st
            .db
            .get_latest_mounted_apex(&apex_name)
            .ok_or_else(|| ApexError::new(format!("No active version found for {}", apex_name)))?;

        if !force && !temp_apex.manifest.supports_rebootless_update {
            return Err(ApexError::new(format!(
                "APEX {} does not support rebootless updates",
                apex_name
            )));
        }
        if is_apex_blocked_in_dirs(
            &st.config.brand_new_apex_public_key_dirs,
            &apex_name,
            temp_apex.manifest.version,
        ) {
            return Err(ApexError::new(format!(
                "APEX {}@{} is blocklisted",
                apex_name, temp_apex.manifest.version
            )));
        }

        let cur_apex = ApexFile::open(&cur_mounted.full_path)?;

        // Unmount currently active APEX.
        log_info(&format!(
            "Rebootless update: unmounting current active {}",
            cur_apex.path
        ));
        unmount_single_entry(&cur_mounted, true)?;
        st.db.remove_mounted_apex(&apex_name, &cur_mounted.full_path);

        // Stage new file into `/data/apex/active/<name>@<version>_1.apex`.
        let active_dir = st.config.active_apex_dir.clone();
        fs::create_dir_all(&active_dir)?;
        let new_id = format!("{}_1", package_id(&temp_apex.manifest));
        let target_file = format!(
            "{}/{}{}",
            active_dir.trim_end_matches('/'),
            new_id,
            APEX_PACKAGE_SUFFIX
        );

        let _fs_guard = if !st.config.active_apex_selinux_ctx.is_empty() {
            FsCreateGuard::new(&st.config.active_apex_selinux_ctx).ok()
        } else {
            None
        };

        if let Err(e) = hardlink_or_copy(package_path, &target_file) {
            let old_id = format!("{}_rollback", package_id(&cur_apex.manifest));
            let _ = activate_single_apex(&mut st, &cur_apex, &old_id);
            return Err(e);
        }

        let new_apex = match ApexFile::open(&target_file) {
            Ok(a) => a,
            Err(e) => {
                let _ = fs::remove_file(&target_file);
                let old_id = format!("{}_rollback", package_id(&cur_apex.manifest));
                let _ = activate_single_apex(&mut st, &cur_apex, &old_id);
                return Err(e);
            }
        };

        if let Err(e) = activate_single_apex(&mut st, &new_apex, &new_id) {
            let _ = fs::remove_file(&target_file);
            let old_id = format!("{}_rollback", package_id(&cur_apex.manifest));
            let _ = activate_single_apex(&mut st, &cur_apex, &old_id);
            self.metrics.record_activation(false);
            return Err(e);
        }

        self.metrics.record_activation(true);
        st.changed_active_apexes.insert(apex_name.clone());

        // Delete old active data APEX if it was not preinstalled.
        if !st.repo.is_preinstalled_apex(&cur_apex) && cur_apex.path != target_file {
            let _ = fs::remove_file(&cur_apex.path);
        }

        // Re-emit `/apex/apex-info-list.xml` with updated active set.
        let mut active_files = Vec::new();
        for (_pkg, data) in st.db.get_all_mounted_apexes() {
            if data.is_latest && !data.is_temp_mount {
                if let Ok(af) = ApexFile::open(&data.full_path) {
                    active_files.push(af);
                }
            }
        }
        emit_apex_info_list(&st.config, &st.repo, &active_files, false)?;

        Ok(to_package_info(&st, &new_apex, true))
    }

    // -----------------------------------------------------------------------
    // Internal orchestration helpers (called under EngineState mutex)
    // -----------------------------------------------------------------------

    /// Processes pending `REVERT_IN_PROGRESS` and `STAGED` sessions during boot.
    fn process_sessions_locked(&self, st: &mut EngineState) {
        if let Ok(reverting) = st
            .session_manager
            .get_sessions_in_state(SessionStateEnum::RevertInProgress)
        {
            if !reverting.is_empty() {
                log_warn("Found REVERT_IN_PROGRESS sessions during boot; resuming revert");
                let _ = self.revert_active_sessions_locked(st, "", "BootResumeRevert");
                return;
            }
        }

        let Ok(mut sessions) = st.session_manager.get_sessions() else {
            return;
        };

        let cur_fp = get_prop(BUILD_FINGERPRINT_PROP);
        for session in &mut sessions {
            let is_candidate = session.get_state() == SessionStateEnum::Staged
                || (st.supports_fs_checkpoints
                    && session.get_state() == SessionStateEnum::Activated);
            if !is_candidate {
                continue;
            }

            if !cur_fp.is_empty()
                && !session.state.build_fingerprint.is_empty()
                && session.state.build_fingerprint != cur_fp
            {
                log_warn(&format!(
                    "Session {} build fingerprint mismatch; marking ACTIVATION_FAILED",
                    session.get_id()
                ));
                session.set_error_message("APEX build fingerprint has changed");
                let _ = session.update_state_and_commit(SessionStateEnum::ActivationFailed);
                continue;
            }

            match scan_session_apex_paths(
                &st.config.staged_session_dir,
                session.get_id(),
                &session.state.child_session_ids,
            )
            .and_then(|paths| self.stage_packages_locked(st, &paths))
            {
                Ok(staged_names) => {
                    for name in &staged_names {
                        st.changed_active_apexes.insert(name.clone());
                    }
                    if let Err(e) = session.update_state_and_commit(SessionStateEnum::Activated) {
                        log_error(&format!(
                            "Failed to mark session {} ACTIVATED: {}",
                            session.get_id(),
                            e
                        ));
                    }
                }
                Err(e) => {
                    log_error(&format!(
                        "Failed to activate staged session {}: {}",
                        session.get_id(),
                        e
                    ));
                    session.set_error_message(e.to_string());
                    let _ = session.update_state_and_commit(SessionStateEnum::ActivationFailed);
                }
            }
        }
    }

    /// Stages a list of APEX files into `active_apex_dir`, returning their module names.
    fn stage_packages_locked(
        &self,
        st: &EngineState,
        tmp_paths: &[String],
    ) -> ApexResult<Vec<String>> {
        if tmp_paths.is_empty() {
            return Err(ApexError::new("Empty list of packages to stage"));
        }
        let active_dir = &st.config.active_apex_dir;
        if active_dir.is_empty() {
            return Err(ApexError::new("active_apex_dir is not configured"));
        }
        fs::create_dir_all(active_dir)?;

        let _fs_guard = if !st.config.active_apex_selinux_ctx.is_empty() {
            FsCreateGuard::new(&st.config.active_apex_selinux_ctx).ok()
        } else {
            None
        };

        let mut staged_names = Vec::with_capacity(tmp_paths.len());
        let mut created_files: Vec<PathBuf> = Vec::with_capacity(tmp_paths.len());

        for src in tmp_paths {
            let apex = match ApexFile::open(src) {
                Ok(a) => a,
                Err(e) => {
                    for f in &created_files {
                        let _ = fs::remove_file(f);
                    }
                    return Err(e);
                }
            };
            let dest = format!(
                "{}/{}{}",
                active_dir.trim_end_matches('/'),
                package_id(&apex.manifest),
                APEX_PACKAGE_SUFFIX
            );
            if let Err(e) = hardlink_or_copy(src, &dest) {
                for f in &created_files {
                    let _ = fs::remove_file(f);
                }
                return Err(e);
            }
            created_files.push(PathBuf::from(&dest));
            staged_names.push(apex.manifest.name.clone());
        }

        Ok(staged_names)
    }

    /// Activates a batch of APEXes with CAPEX decompression and anti-bootloop preinstalled
    /// fallback on any non-bootstrap data APEX failure.
    fn activate_packages_locked(
        &self,
        st: &mut EngineState,
        apexes: Vec<ApexFile>,
        mode: ActivationMode,
        fallback_on_error: bool,
    ) -> ApexResult<Vec<ApexFile>> {
        let capex_supported = matches!(mode, ActivationMode::Boot | ActivationMode::OtaChroot);
        let mut activated = Vec::with_capacity(apexes.len());
        let mut failed_data: Vec<ApexFile> = Vec::new();

        for apex in apexes {
            let candidate = if apex.is_compressed && capex_supported {
                match maybe_decompress_capex(&st.config, &apex, &self.metrics) {
                    Ok(decomp) => decomp,
                    Err(e) => {
                        self.metrics.record_activation(false);
                        log_error(&format!("Failed to decompress {}: {}", apex.path, e));
                        if fallback_on_error && !st.repo.is_preinstalled_apex(&apex) {
                            failed_data.push(apex);
                        }
                        continue;
                    }
                }
            } else {
                apex
            };

            let dev_name = package_id(&candidate.manifest);
            match activate_single_apex(st, &candidate, &dev_name) {
                Ok(_) => {
                    self.metrics.record_activation(true);
                    activated.push(candidate);
                }
                Err(e) => {
                    self.metrics.record_activation(false);
                    let msg = format!(
                        "Failed to activate {} ({}): {}",
                        candidate.manifest.name, candidate.path, e
                    );
                    log_error(&msg);
                    if let Ok(mut k) = std::fs::OpenOptions::new().write(true).open("/dev/kmsg") {
                        let _ = writeln!(k, "<3>apexd: {}", msg);
                    }
                    if fallback_on_error && !st.repo.is_preinstalled_apex(&candidate) {
                        failed_data.push(candidate);
                    } else if mode == ActivationMode::Bootstrap {
                        return Err(e);
                    }
                }
            }
        }

        // ANTI-BOOTLOOP FALLBACK: for any failed data APEX, fall back to its preinstalled copy!
        if fallback_on_error && !failed_data.is_empty() {
            log_warn(&format!(
                "Falling back to preinstalled APEXes for {} failed data package(s)",
                failed_data.len()
            ));
            let mut preinstalled_by_name: BTreeMap<String, ApexFile> = BTreeMap::new();
            for pre in st.repo.get_all_preinstalled_apexes() {
                preinstalled_by_name.insert(pre.manifest.name.clone(), pre.clone());
            }

            for failed in failed_data {
                let name = &failed.manifest.name;
                let Some(pre) = preinstalled_by_name.get(name) else {
                    log_error(&format!(
                        "No preinstalled fallback found for failed data APEX {}",
                        name
                    ));
                    continue;
                };
                let pre_candidate = if pre.is_compressed && capex_supported {
                    match maybe_decompress_capex(&st.config, pre, &self.metrics) {
                        Ok(d) => d,
                        Err(e) => {
                            log_error(&format!(
                                "Fallback CAPEX decompression failed for {}: {}",
                                name, e
                            ));
                            continue;
                        }
                    }
                } else {
                    pre.clone()
                };

                let dev_name = format!("{}_fallback", package_id(&pre_candidate.manifest));
                match activate_single_apex(st, &pre_candidate, &dev_name) {
                    Ok(_) => {
                        self.metrics.record_activation(true);
                        st.changed_active_apexes.insert(name.clone());
                        activated.push(pre_candidate);
                    }
                    Err(e) => {
                        self.metrics.record_activation(false);
                        log_error(&format!(
                            "Fallback activation also failed for {}: {}",
                            name, e
                        ));
                    }
                }
            }
        }

        Ok(activated)
    }

    /// Reverts all `ACTIVATED` / `REVERT_IN_PROGRESS` sessions, restoring backed-up active APEXes.
    fn revert_active_sessions_locked(
        &self,
        st: &mut EngineState,
        crashing_process: &str,
        error_msg: &str,
    ) -> ApexResult<()> {
        let mut sessions = st.session_manager.get_sessions()?;
        let mut active_sessions: Vec<ApexSession> = sessions
            .drain(..)
            .filter(|s| {
                matches!(
                    s.get_state(),
                    SessionStateEnum::Activated | SessionStateEnum::RevertInProgress
                )
            })
            .collect();

        if active_sessions.is_empty() {
            return Err(ApexError::new("No active sessions to revert"));
        }

        for session in &mut active_sessions {
            if !crashing_process.is_empty() {
                session.set_crashing_native_process(crashing_process);
            }
            if !error_msg.is_empty() {
                session.set_error_message(error_msg);
            }
            let _ = session.update_state_and_commit(SessionStateEnum::RevertInProgress);
        }

        if !st.config.active_apex_dir.is_empty() && !st.config.backup_dir.is_empty() {
            if let Err(e) = restore_active_apexes(&st.config.active_apex_dir, &st.config.backup_dir)
            {
                for session in &mut active_sessions {
                    session.set_error_message(format!("Restore failed: {}", e));
                    let _ = session.update_state_and_commit(SessionStateEnum::RevertFailed);
                }
                return Err(e);
            }
        }

        for session in &mut active_sessions {
            let _ = session.update_state_and_commit(SessionStateEnum::Reverted);
            self.metrics.record_session(true);
        }

        if st.supports_fs_checkpoints && st.in_fs_checkpoint_mode {
            let reason = if error_msg.is_empty() {
                "ApexRevert"
            } else {
                error_msg
            };
            let _ = st.checkpoint.abort_changes(reason, false);
        }

        Ok(())
    }

    /// Snapshots or restores DE_sys data for any `ACTIVATED` sessions with rollback flags.
    fn snapshot_or_restore_de_sys_locked(&self, st: &EngineState) {
        let Ok(sessions) = st
            .session_manager
            .get_sessions_in_state(SessionStateEnum::Activated)
        else {
            return;
        };

        for session in sessions {
            let rollback_id = session.state.rollback_id;
            if session.state.rollback_enabled && rollback_id > 0 {
                if let Err(e) = snapshot_de_sys_data(rollback_id, &session.state.apex_names) {
                    log_error(&format!(
                        "Failed to snapshot DE_sys data for session {} (rollback_id={}): {}",
                        session.get_id(),
                        rollback_id,
                        e
                    ));
                }
            } else if session.state.is_rollback && rollback_id > 0 {
                if let Err(e) = restore_de_sys_data(rollback_id, &session.state.apex_names) {
                    log_error(&format!(
                        "Failed to restore DE_sys data for session {} (rollback_id={}): {}",
                        session.get_id(),
                        rollback_id,
                        e
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysprop::get_bool_prop;

    #[test]
    fn test_engine_new_and_config_access() {
        let cfg = ApexdConfig::for_vm();
        let engine = ApexdEngine::new(cfg);
        assert!(engine.get_config().is_vm_mode);
        assert!(!engine.lifecycle().is_boot_completed());
        assert_eq!(engine.metrics().snapshot().activated_count, 0);
    }

    #[test]
    fn test_calculate_size_for_compressed_apex_new_module() {
        let engine = ApexdEngine::new(ApexdConfig::for_vm());
        let reqs = vec![
            CompressedApexRequest {
                module_name: "com.android.example".to_string(),
                version_code: 100,
                decompressed_size: 4096,
            },
            CompressedApexRequest {
                module_name: "com.android.zero".to_string(),
                version_code: 1,
                decompressed_size: 0,
            },
        ];
        let total = engine.calculate_size_for_compressed_apex(&reqs).unwrap();
        assert_eq!(total, 4096);
    }

    #[test]
    fn test_bytes_to_hex_and_sysprop_hook() {
        assert_eq!(bytes_to_hex(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
        let _ = get_bool_prop("apexd.test.nonexistent", false);
    }
}
