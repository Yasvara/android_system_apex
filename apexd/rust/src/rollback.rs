//! Active APEX backup/restore and DE/CE rollback data snapshotting for pure-Rust `apexd`.
//!
//! Mirrors AOSP `system/apex/apexd/apexd_rollback_utils.h` and the backup/restore
//! and DE/CE snapshot helpers in `system/apex/apexd/apexd.cpp`, implemented directly
//! in Rust + POSIX syscalls without spawning `/system/bin/cp`.
//! Zero external crates (`std` + `core` only).

use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use crate::constants::{
    ACTIVE_APEX_DIR, ApexError, ApexResult, BACKUP_APEX_DIR, log_error, log_info, log_warn,
};
use crate::selinux::restorecon;

const DE_SYS_DATA_DIR: &str = "/data/misc";
const DE_N_DATA_DIR: &str = "/data/misc_de";
const CE_DATA_DIR: &str = "/data/misc_ce";
const APEX_DATA_SUBDIR: &str = "apexdata";
const APEX_SNAPSHOT_SUBDIR: &str = "apexrollback";
const APEX_PACKAGE_SUFFIX: &str = ".apex";

const BACKUP_DIR_MODE: u32 = 0o700;
const SNAPSHOT_DIR_MODE: u32 = 0o700;
const DEFAULT_ACTIVE_DIR_MODE: u32 = 0o755;

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: i32 = 0x100;

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    tv_sec: isize,
    tv_nsec: isize,
}

extern "C" {
    fn lchown(path: *const core::ffi::c_char, owner: u32, group: u32) -> i32;
    fn utimensat(
        dirfd: i32,
        pathname: *const core::ffi::c_char,
        times: *const core::ffi::c_void,
        flags: i32,
    ) -> i32;
    fn llistxattr(path: *const core::ffi::c_char, list: *mut core::ffi::c_char, size: usize)
        -> isize;
    fn lgetxattr(
        path: *const core::ffi::c_char,
        name: *const core::ffi::c_char,
        value: *mut core::ffi::c_void,
        size: usize,
    ) -> isize;
    fn lsetxattr(
        path: *const core::ffi::c_char,
        name: *const core::ffi::c_char,
        value: *const core::ffi::c_void,
        size: usize,
        flags: i32,
    ) -> i32;
}

#[inline]
fn io_err(msg: impl Into<String>) -> ApexError {
    io::Error::new(io::ErrorKind::Other, msg.into()).into()
}

fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))
}

fn create_dir_if_needed(path: &Path, mode: u32) -> io::Result<()> {
    match fs::create_dir_all(path) {
        Ok(()) => {
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

/// Removes all entries inside `dir` while keeping `dir` itself intact.
fn delete_dir_content(dir: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

/// Deletes `path` recursively if it exists, succeeding silently on `NotFound`.
fn delete_dir_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// RAII guard that cleans a directory's contents on error.
struct CleanDirContentGuard<'a> {
    dir: &'a Path,
    armed: bool,
}

impl<'a> CleanDirContentGuard<'a> {
    fn new(dir: &'a Path) -> Self {
        Self { dir, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CleanDirContentGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            if let Err(e) = delete_dir_content(self.dir) {
                log_error(&format!(
                    "Failed to clean up {}: {e}",
                    self.dir.display()
                ));
            }
        }
    }
}

/// RAII guard that removes a destination path recursively on error.
struct RemoveDirGuard<'a> {
    path: &'a Path,
    armed: bool,
}

impl<'a> RemoveDirGuard<'a> {
    fn new(path: &'a Path) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RemoveDirGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = delete_dir_if_exists(self.path);
        }
    }
}

/// Copies extended attributes from `src` to `dst` without following symlinks.
fn copy_xattrs(src: &Path, dst: &Path) {
    let Ok(c_src) = path_to_cstring(src) else {
        return;
    };
    let Ok(c_dst) = path_to_cstring(dst) else {
        return;
    };

    let list_len = unsafe { llistxattr(c_src.as_ptr(), core::ptr::null_mut(), 0) };
    if list_len <= 0 {
        return;
    }

    let mut names_buf = vec![0u8; list_len as usize];
    let actual_len = unsafe {
        llistxattr(
            c_src.as_ptr(),
            names_buf.as_mut_ptr() as *mut core::ffi::c_char,
            names_buf.len(),
        )
    };
    if actual_len <= 0 {
        return;
    }

    let slice = &names_buf[..actual_len as usize];
    for raw_name in slice.split(|&b| b == 0) {
        if raw_name.is_empty() {
            continue;
        }
        let Ok(c_name) = CString::new(raw_name) else {
            continue;
        };

        let val_len = unsafe {
            lgetxattr(c_src.as_ptr(), c_name.as_ptr(), core::ptr::null_mut(), 0)
        };
        if val_len < 0 {
            continue;
        }

        let mut val_buf = vec![0u8; val_len as usize];
        if val_len > 0 {
            let got = unsafe {
                lgetxattr(
                    c_src.as_ptr(),
                    c_name.as_ptr(),
                    val_buf.as_mut_ptr() as *mut core::ffi::c_void,
                    val_buf.len(),
                )
            };
            if got < 0 {
                continue;
            }
            val_buf.truncate(got as usize);
        }

        let rc = unsafe {
            lsetxattr(
                c_dst.as_ptr(),
                c_name.as_ptr(),
                val_buf.as_ptr() as *const core::ffi::c_void,
                val_buf.len(),
                0,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            // EOPNOTSUPP / ENOTSUP / EPERM are non-fatal (e.g. tmpfs or unprivileged tests).
            let raw = err.raw_os_error().unwrap_or(0);
            if raw != 95 && raw != 1 && raw != 13 {
                log_warn(&format!(
                    "lsetxattr failed on {}: {err}",
                    dst.display()
                ));
            }
        }
    }
}

/// Preserves uid/gid, timestamps, and extended attributes from `meta` onto `dst`.
fn preserve_metadata(src: &Path, dst: &Path, meta: &fs::Metadata, is_symlink: bool) {
    if !is_symlink {
        let mode = meta.mode() & 0o7777;
        if let Err(e) = fs::set_permissions(dst, fs::Permissions::from_mode(mode)) {
            log_warn(&format!("Failed to preserve mode on {}: {e}", dst.display()));
        }
    }

    if let Ok(c_dst) = path_to_cstring(dst) {
        let rc = unsafe { lchown(c_dst.as_ptr(), meta.uid(), meta.gid()) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            // Ignore EPERM when running unprivileged (e.g., host unit tests).
            if raw != 1 {
                log_warn(&format!("lchown failed on {}: {err}", dst.display()));
            }
        }

        let times = [
            Timespec {
                tv_sec: meta.atime() as isize,
                tv_nsec: meta.atime_nsec() as isize,
            },
            Timespec {
                tv_sec: meta.mtime() as isize,
                tv_nsec: meta.mtime_nsec() as isize,
            },
        ];
        let _ = unsafe {
            utimensat(AT_FDCWD, c_dst.as_ptr(), times.as_ptr().cast(), AT_SYMLINK_NOFOLLOW)
        };
    }

    copy_xattrs(src, dst);
}

/// Recursively copies `src` to `dst` preserving permissions, ownership, timestamps,
/// symlinks, and extended attributes.
fn copy_entry_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    let ft = meta.file_type();

    if ft.is_symlink() {
        let target = fs::read_link(src)?;
        if dst.symlink_metadata().is_ok() {
            let _ = fs::remove_file(dst);
        }
        symlink(&target, dst)?;
        preserve_metadata(src, dst, &meta, true);
        return Ok(());
    }

    if ft.is_dir() {
        // Create with writable mode first so children can be written even if src is 0555.
        fs::create_dir_all(dst)?;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o700))?;

        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            copy_entry_recursive(&child_src, &child_dst)?;
        }

        preserve_metadata(src, dst, &meta, false);
        return Ok(());
    }

    if ft.is_file() {
        if dst.symlink_metadata().is_ok() {
            let _ = fs::remove_file(dst);
        }
        let mut src_f = File::open(src)?;
        let mut dst_f = File::create(dst)?;
        io::copy(&mut src_f, &mut dst_f)?;
        dst_f.sync_all()?;
        drop(dst_f);
        preserve_metadata(src, dst, &meta, false);
        return Ok(());
    }

    // Special files (FIFOs/sockets/devices) are skipped with a warning.
    log_warn(&format!(
        "Skipping non-regular entry during recursive copy: {}",
        src.display()
    ));
    Ok(())
}

/// Creates a hardlink backup of all `.apex` packages in `active_dir` into `backup_dir`.
///
/// Cleans any existing files in `backup_dir` first. If any hardlink fails, cleans
/// `backup_dir` before returning an error.
pub fn backup_active_apexes(active_dir: &str, backup_dir: &str) -> ApexResult<()> {
    let active_path = if active_dir.is_empty() {
        Path::new(ACTIVE_APEX_DIR)
    } else {
        Path::new(active_dir)
    };
    let backup_path = if backup_dir.is_empty() {
        Path::new(BACKUP_APEX_DIR)
    } else {
        Path::new(backup_dir)
    };

    log_info(&format!(
        "Backing up active APEXes from {} to {}",
        active_path.display(),
        backup_path.display()
    ));

    create_dir_if_needed(backup_path, BACKUP_DIR_MODE)?;

    if !active_path.exists() {
        log_info(&format!(
            "{} does not exist; nothing to backup",
            active_path.display()
        ));
        return Ok(());
    }

    delete_dir_content(backup_path)?;

    let mut guard = CleanDirContentGuard::new(backup_path);
    for entry in fs::read_dir(active_path)? {
        let entry = entry?;
        let src_file = entry.path();
        let file_name = entry.file_name();
        let is_apex = file_name
            .to_str()
            .map(|s| s.ends_with(APEX_PACKAGE_SUFFIX))
            .unwrap_or(false);
        if !is_apex || !entry.file_type()?.is_file() {
            continue;
        }

        let dst_file = backup_path.join(&file_name);
        fs::hard_link(&src_file, &dst_file).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "Failed to hardlink {} -> {}: {e}",
                    src_file.display(),
                    dst_file.display()
                ),
            )
        })?;
    }

    guard.disarm();
    Ok(())
}

/// Restores active APEX packages from `backup_dir` back into `active_dir`.
///
/// Deletes existing packages in `active_dir`, atomically renames `backup_dir` over
/// `active_dir` (with hardlink/copy fallback if needed), and restores original
/// directory permissions.
pub fn restore_active_apexes(active_dir: &str, backup_dir: &str) -> ApexResult<()> {
    let active_path = if active_dir.is_empty() {
        Path::new(ACTIVE_APEX_DIR)
    } else {
        Path::new(active_dir)
    };
    let backup_path = if backup_dir.is_empty() {
        Path::new(BACKUP_APEX_DIR)
    } else {
        Path::new(backup_dir)
    };

    log_info(&format!(
        "Restoring active APEXes from {} to {}",
        backup_path.display(),
        active_path.display()
    ));

    if !backup_path.exists() {
        return Err(io_err(format!(
            "Backup directory {} does not exist",
            backup_path.display()
        )));
    }

    let orig_mode = match fs::metadata(active_path) {
        Ok(m) => m.mode() & 0o7777,
        Err(e) if e.kind() == io::ErrorKind::NotFound => DEFAULT_ACTIVE_DIR_MODE,
        Err(e) => return Err(e.into()),
    };

    if active_path.exists() {
        delete_dir_content(active_path)?;
    }

    if let Err(_rename_err) = fs::rename(backup_path, active_path) {
        // On Linux, rename(dir, existing_empty_dir) succeeds, but if active_path is
        // a mount point or cross-device, fall back to moving individual entries.
        create_dir_if_needed(active_path, orig_mode)?;
        for entry in fs::read_dir(backup_path)? {
            let entry = entry?;
            let src = entry.path();
            let dst = active_path.join(entry.file_name());
            if fs::rename(&src, &dst).is_err() {
                if fs::hard_link(&src, &dst).is_err() {
                    fs::copy(&src, &dst)?;
                }
                fs::remove_file(&src)?;
            }
        }
        let _ = fs::remove_dir(backup_path);
    }

    fs::set_permissions(active_path, fs::Permissions::from_mode(orig_mode))?;
    Ok(())
}

/// Recursively copies `src` to `dst`, preserving uid/gid/mode/timestamps/symlinks/xattrs
/// and applying SELinux `restorecon` on `dst`.
pub fn copy_dir_recursive_with_xattrs(src: &str, dst: &str) -> ApexResult<()> {
    let src_path = Path::new(src);
    let dst_path = Path::new(dst);

    if !src_path.exists() {
        return Err(io_err(format!("Source path {src} does not exist")));
    }

    copy_entry_recursive(src_path, dst_path)?;
    restorecon(dst, true)?;
    Ok(())
}

/// Deletes any existing files at `to_path` and copies `from_path` into `to_path`.
fn replace_files(from_path: &Path, to_path: &Path) -> ApexResult<()> {
    if !from_path.exists() {
        return Err(io_err(format!(
            "Source path {} does not exist",
            from_path.display()
        )));
    }

    delete_dir_if_exists(to_path)?;

    let mut guard = RemoveDirGuard::new(to_path);
    copy_dir_recursive_with_xattrs(
        &from_path.to_string_lossy(),
        &to_path.to_string_lossy(),
    )?;
    guard.disarm();
    Ok(())
}

fn snapshot_data_dir(base_dir: &Path, rollback_id: i32, apex_name: &str) -> ApexResult<()> {
    let rollback_path = base_dir
        .join(APEX_SNAPSHOT_SUBDIR)
        .join(rollback_id.to_string());
    create_dir_if_needed(&rollback_path, SNAPSHOT_DIR_MODE)?;

    let from_path = base_dir.join(APEX_DATA_SUBDIR).join(apex_name);
    let to_path = rollback_path.join(apex_name);
    replace_files(&from_path, &to_path)
}

fn restore_data_dir(base_dir: &Path, rollback_id: i32, apex_name: &str) -> ApexResult<()> {
    let from_path = base_dir
        .join(APEX_SNAPSHOT_SUBDIR)
        .join(rollback_id.to_string())
        .join(apex_name);
    let to_path = base_dir.join(APEX_DATA_SUBDIR).join(apex_name);

    replace_files(&from_path, &to_path)?;
    restorecon(&to_path.to_string_lossy(), true)?;

    if let Err(e) = delete_dir_if_exists(&from_path) {
        log_error(&format!(
            "Failed to delete snapshot {} after restore: {e}",
            from_path.display()
        ));
    }
    Ok(())
}

fn list_subdirs(root: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };

    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    Ok(dirs)
}

fn destroy_snapshots_not_specified_in(
    snapshot_root: &Path,
    retain_rollback_ids: &[i32],
) -> ApexResult<()> {
    let subdirs = list_subdirs(snapshot_root)?;
    for subdir in subdirs {
        let Some(name) = subdir.file_name().and_then(OsStr::to_str) else {
            continue;
        };
        if let Ok(snapshot_id) = name.parse::<i32>() {
            if snapshot_id >= 0 && !retain_rollback_ids.contains(&snapshot_id) {
                delete_dir_if_exists(&subdir)?;
            }
        }
    }
    Ok(())
}

/// Snapshots device-encrypted system APEX data for `apex_names` under
/// `/data/misc/apexrollback/<rollback_id>/<apex_name>`.
pub fn snapshot_de_sys_data(rollback_id: i32, apex_names: &[String]) -> ApexResult<()> {
    let base = Path::new(DE_SYS_DATA_DIR);
    for apex_name in apex_names {
        snapshot_data_dir(base, rollback_id, apex_name)?;
    }
    Ok(())
}

/// Restores device-encrypted system APEX data for `apex_names` from
/// `/data/misc/apexrollback/<rollback_id>/<apex_name>`.
pub fn restore_de_sys_data(rollback_id: i32, apex_names: &[String]) -> ApexResult<()> {
    let base = Path::new(DE_SYS_DATA_DIR);
    for apex_name in apex_names {
        restore_data_dir(base, rollback_id, apex_name)?;
    }
    Ok(())
}

/// Snapshots credential-encrypted APEX data for `user_id` and `apex_name` under
/// `/data/misc_ce/<user_id>/apexrollback/<rollback_id>/<apex_name>`.
pub fn snapshot_ce_data(user_id: i32, rollback_id: i32, apex_name: &str) -> ApexResult<()> {
    let base = Path::new(CE_DATA_DIR).join(user_id.to_string());
    snapshot_data_dir(&base, rollback_id, apex_name)
}

/// Restores credential-encrypted APEX data for `user_id` and `apex_name` from
/// `/data/misc_ce/<user_id>/apexrollback/<rollback_id>/<apex_name>`.
pub fn restore_ce_data(user_id: i32, rollback_id: i32, apex_name: &str) -> ApexResult<()> {
    let base = Path::new(CE_DATA_DIR).join(user_id.to_string());
    restore_data_dir(&base, rollback_id, apex_name)
}

/// Destroys all device-encrypted snapshots (system + per-user DE) for `rollback_id`.
pub fn destroy_de_snapshots(rollback_id: i32) -> ApexResult<()> {
    let sys_snapshot = Path::new(DE_SYS_DATA_DIR)
        .join(APEX_SNAPSHOT_SUBDIR)
        .join(rollback_id.to_string());
    delete_dir_if_exists(&sys_snapshot)?;

    let user_dirs = list_subdirs(Path::new(DE_N_DATA_DIR))?;
    for user_dir in user_dirs {
        let user_snapshot = user_dir
            .join(APEX_SNAPSHOT_SUBDIR)
            .join(rollback_id.to_string());
        delete_dir_if_exists(&user_snapshot)?;
    }
    Ok(())
}

/// Destroys credential-encrypted snapshots for `user_id` and `rollback_id`.
pub fn destroy_ce_snapshots(user_id: i32, rollback_id: i32) -> ApexResult<()> {
    let path = Path::new(CE_DATA_DIR)
        .join(user_id.to_string())
        .join(APEX_SNAPSHOT_SUBDIR)
        .join(rollback_id.to_string());
    delete_dir_if_exists(&path)?;
    Ok(())
}

/// Deletes all credential-encrypted snapshots for `user_id` except those in `retain_rollback_ids`.
pub fn destroy_ce_snapshots_not_specified(
    user_id: i32,
    retain_rollback_ids: &[i32],
) -> ApexResult<()> {
    let snapshot_root = Path::new(CE_DATA_DIR)
        .join(user_id.to_string())
        .join(APEX_SNAPSHOT_SUBDIR);
    destroy_snapshots_not_specified_in(&snapshot_root, retain_rollback_ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "apexd_rollback_test_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn test_backup_and_restore_active_apexes() {
        let root = temp_test_dir("backup_restore");
        let active = root.join("active");
        let backup = root.join("backup");
        fs::create_dir_all(&active).unwrap();
        fs::set_permissions(&active, fs::Permissions::from_mode(0o755)).unwrap();

        let pkg_a = active.join("com.android.foo@1.apex");
        let pkg_b = active.join("com.android.bar@2.apex");
        let non_apex = active.join("ignore.txt");
        fs::write(&pkg_a, b"apex_payload_a").unwrap();
        fs::write(&pkg_b, b"apex_payload_b").unwrap();
        fs::write(&non_apex, b"ignored").unwrap();

        let orig_ino_a = fs::metadata(&pkg_a).unwrap().ino();

        // Seed stale file in backup to verify cleanup before hardlink backup.
        fs::create_dir_all(&backup).unwrap();
        fs::write(backup.join("stale.apex"), b"stale").unwrap();

        backup_active_apexes(active.to_str().unwrap(), backup.to_str().unwrap())
            .expect("backup_active_apexes");

        assert!(!backup.join("stale.apex").exists());
        assert!(!backup.join("ignore.txt").exists());
        assert_eq!(
            fs::metadata(backup.join("com.android.foo@1.apex"))
                .unwrap()
                .ino(),
            orig_ino_a
        );

        // Mutate active dir (simulating a failed new install).
        fs::remove_file(&pkg_a).unwrap();
        fs::write(active.join("com.android.bad@9.apex"), b"bad").unwrap();

        restore_active_apexes(active.to_str().unwrap(), backup.to_str().unwrap())
            .expect("restore_active_apexes");

        assert!(active.join("com.android.foo@1.apex").exists());
        assert!(active.join("com.android.bar@2.apex").exists());
        assert!(!active.join("com.android.bad@9.apex").exists());
        assert_eq!(
            fs::read(active.join("com.android.foo@1.apex")).unwrap(),
            b"apex_payload_a"
        );
        assert_eq!(fs::metadata(&active).unwrap().mode() & 0o777, 0o755);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_copy_dir_recursive_preserves_symlinks_and_modes() {
        let root = temp_test_dir("copy_recursive");
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("nested")).unwrap();

        let f = src.join("nested/data.bin");
        fs::write(&f, b"hello-apex").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        symlink("data.bin", src.join("nested/link.bin")).unwrap();

        copy_dir_recursive_with_xattrs(src.to_str().unwrap(), dst.to_str().unwrap())
            .expect("copy_dir_recursive_with_xattrs");

        let copied_file = dst.join("nested/data.bin");
        let copied_link = dst.join("nested/link.bin");
        assert_eq!(fs::read(&copied_file).unwrap(), b"hello-apex");
        assert_eq!(fs::metadata(&copied_file).unwrap().mode() & 0o777, 0o640);
        assert!(fs::symlink_metadata(&copied_link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_link(&copied_link).unwrap(), Path::new("data.bin"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_snapshot_restore_and_selective_destroy() {
        let root = temp_test_dir("snapshot_data");
        let data_dir = root.join(APEX_DATA_SUBDIR).join("com.android.tzdata");
        fs::create_dir_all(&data_dir).unwrap();
        fs::write(data_dir.join("version.txt"), b"v1").unwrap();

        snapshot_data_dir(&root, 7, "com.android.tzdata").expect("snapshot 7");
        snapshot_data_dir(&root, 8, "com.android.tzdata").expect("snapshot 8");

        // Overwrite live data with v2, then restore from snapshot 7.
        fs::write(data_dir.join("version.txt"), b"v2").unwrap();
        restore_data_dir(&root, 7, "com.android.tzdata").expect("restore 7");
        assert_eq!(fs::read(data_dir.join("version.txt")).unwrap(), b"v1");
        assert!(!root
            .join(APEX_SNAPSHOT_SUBDIR)
            .join("7")
            .join("com.android.tzdata")
            .exists());

        // Create snapshot 9 and retain only 8.
        snapshot_data_dir(&root, 9, "com.android.tzdata").expect("snapshot 9");
        let snap_root = root.join(APEX_SNAPSHOT_SUBDIR);
        destroy_snapshots_not_specified_in(&snap_root, &[8]).expect("destroy not specified");
        assert!(snap_root.join("8").exists());
        assert!(!snap_root.join("7").exists());
        assert!(!snap_root.join("9").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
