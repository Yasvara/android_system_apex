//! Fast, zero-dependency mount scanning and parallel directory cleanup for `libapexd_rs`.
//!
//! Targets Poco F7 (`onyx` / SM8735, Cortex-A720 + Cortex-X4, ARMv9.2 `+lse`) on
//! `aarch64-linux-android` as well as `x86_64` Linux host tests.

use std::ffi::{c_char, c_int, c_long, OsStr};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};

const O_RDONLY: c_int = 0;
const O_CLOEXEC: c_int = 0o2_000_000;

#[cfg(target_arch = "aarch64")]
const O_DIRECTORY: c_int = 0o40_000;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: c_int = 0o100_000;
#[cfg(target_arch = "aarch64")]
const SYS_GETDENTS64: c_long = 61;

#[cfg(target_arch = "x86_64")]
const O_DIRECTORY: c_int = 0o200_000;
#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW: c_int = 0o400_000;
#[cfg(target_arch = "x86_64")]
const SYS_GETDENTS64: c_long = 217;

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("mount_scan.rs supports only aarch64 and x86_64 Linux/Android targets");

const ENOENT: i32 = 2;
const EINTR: i32 = 4;
const EIO: i32 = 5;
const ENOTDIR: i32 = 20;
const EINVAL: i32 = 22;
const EOVERFLOW: i32 = 75;

const STACK_PATH_MAX: usize = 4096;
const DIRENT_BUF_SIZE: usize = 4096;

// `struct linux_dirent64` layout (identical on x86_64 and aarch64):
//   u64 d_ino      @ offset 0  (8 bytes)
//   i64 d_off      @ offset 8  (8 bytes)
//   u16 d_reclen   @ offset 16 (2 bytes)
//   u8  d_type     @ offset 18 (1 byte)
//   u8  d_name[]   @ offset 19 (NUL-terminated)
const DIRENT64_RECLEN_OFFSET: usize = 16;
const DIRENT64_NAME_OFFSET: usize = 19;

const MIN_WORKERS: u32 = 1;
const MAX_WORKERS: u32 = 8;

const APEX_MOUNT_PREFIX: &[u8] = b"/apex/";
const MOUNTS_BUF_CAPACITY: usize = 16 * 1024;

extern "C" {
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn syscall(number: c_long, ...) -> c_long;
}

struct FdGuard(c_int);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an open file descriptor owned exclusively by this guard.
            unsafe {
                let _ = close(self.0);
            }
        }
    }
}

#[inline]
fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(EIO)
}

#[inline]
fn io_err_to_errno(err: &std::io::Error) -> i32 {
    err.raw_os_error().unwrap_or(EIO)
}

#[inline]
fn neg_errno(errno: i32) -> i32 {
    if errno > 0 {
        -errno
    } else if errno < 0 {
        errno
    } else {
        -EIO
    }
}

/// Checks whether `path` is an empty directory using raw `open` + `SYS_getdents64`.
///
/// Returns `Ok(false)` on the very first directory entry other than `.` or `..` with
/// zero heap allocation for paths shorter than `PATH_MAX` (4096 bytes).
/// Symlinks are never followed (`O_NOFOLLOW`).
pub fn is_empty_dir(path: &Path) -> Result<bool, i32> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(ENOENT);
    }
    if bytes.contains(&0) {
        return Err(EINVAL);
    }

    let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    let fd = if bytes.len() < STACK_PATH_MAX {
        let mut stack_path = [0u8; STACK_PATH_MAX];
        stack_path[..bytes.len()].copy_from_slice(bytes);
        stack_path[bytes.len()] = 0;
        // SAFETY: `stack_path` is NUL-terminated and valid for the duration of `open`.
        unsafe { open(stack_path.as_ptr().cast::<c_char>(), flags) }
    } else {
        let mut heap_path = Vec::with_capacity(bytes.len() + 1);
        heap_path.extend_from_slice(bytes);
        heap_path.push(0);
        // SAFETY: `heap_path` is NUL-terminated and valid for the duration of `open`.
        unsafe { open(heap_path.as_ptr().cast::<c_char>(), flags) }
    };

    if fd < 0 {
        return Err(last_errno());
    }
    let _guard = FdGuard(fd);

    #[repr(C, align(8))]
    struct DirentBuf([u8; DIRENT_BUF_SIZE]);

    let mut buf = DirentBuf([0u8; DIRENT_BUF_SIZE]);

    loop {
        // SAFETY: `fd` is a valid open directory fd and `buf.0` is an 8-byte-aligned
        // writable buffer of `DIRENT_BUF_SIZE` bytes.
        let nread = unsafe {
            syscall(
                SYS_GETDENTS64,
                fd as c_long,
                buf.0.as_mut_ptr(),
                buf.0.len() as c_long,
            )
        };
        if nread < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
        if nread == 0 {
            return Ok(true);
        }

        let nread = nread as usize;
        let mut offset = 0usize;
        while offset + DIRENT64_NAME_OFFSET <= nread {
            let reclen = u16::from_ne_bytes([
                buf.0[offset + DIRENT64_RECLEN_OFFSET],
                buf.0[offset + DIRENT64_RECLEN_OFFSET + 1],
            ]) as usize;
            if reclen < DIRENT64_NAME_OFFSET + 1 || offset + reclen > nread {
                return Err(EIO);
            }

            let name_bytes = &buf.0[offset + DIRENT64_NAME_OFFSET..offset + reclen];
            let is_dot = name_bytes[0] == b'.' && name_bytes.get(1) == Some(&0);
            let is_dotdot = name_bytes[0] == b'.'
                && name_bytes.get(1) == Some(&b'.')
                && name_bytes.get(2) == Some(&0);

            if !is_dot && !is_dotdot {
                return Ok(false);
            }

            offset += reclen;
        }
    }
}

enum RemoveStep {
    Enter(PathBuf),
    RemoveDir(PathBuf),
}

/// Removes a single directory entry or real directory subtree iteratively without ever
/// following symlinks (`symlink_metadata`).
fn remove_entry_symlink_safe(path: &Path, removed: &AtomicU64) -> Result<(), i32> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            let err = io_err_to_errno(&e);
            return if err == ENOENT { Ok(()) } else { Err(err) };
        }
    };

    // `symlink_metadata` does not follow symlinks: `is_dir()` is false for symlinks to dirs.
    if !meta.file_type().is_dir() {
        return match fs::remove_file(path) {
            Ok(()) => {
                removed.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                let err = io_err_to_errno(&e);
                if err == ENOENT {
                    Ok(())
                } else {
                    Err(err)
                }
            }
        };
    }

    let mut stack: Vec<RemoveStep> = Vec::with_capacity(16);
    stack.push(RemoveStep::Enter(path.to_path_buf()));

    while let Some(step) = stack.pop() {
        match step {
            RemoveStep::Enter(dir_path) => {
                stack.push(RemoveStep::RemoveDir(dir_path.clone()));
                let rd = match fs::read_dir(&dir_path) {
                    Ok(rd) => rd,
                    Err(e) => {
                        let err = io_err_to_errno(&e);
                        if err == ENOENT {
                            continue;
                        }
                        return Err(err);
                    }
                };
                for entry_res in rd {
                    let entry = entry_res.map_err(|e| io_err_to_errno(&e))?;
                    let child_path = entry.path();
                    let child_meta = match fs::symlink_metadata(&child_path) {
                        Ok(m) => m,
                        Err(e) => {
                            let err = io_err_to_errno(&e);
                            if err == ENOENT {
                                continue;
                            }
                            return Err(err);
                        }
                    };
                    if child_meta.file_type().is_dir() {
                        stack.push(RemoveStep::Enter(child_path));
                    } else {
                        match fs::remove_file(&child_path) {
                            Ok(()) => {
                                removed.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(e) => {
                                let err = io_err_to_errno(&e);
                                if err != ENOENT {
                                    return Err(err);
                                }
                            }
                        }
                    }
                }
            }
            RemoveStep::RemoveDir(dir_path) => match fs::remove_dir(&dir_path) {
                Ok(()) => {
                    removed.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    let err = io_err_to_errno(&e);
                    if err != ENOENT {
                        return Err(err);
                    }
                }
            },
        }
    }

    Ok(())
}

/// Removes the contents of `root` (and `root` itself when `delete_root` is true) using a
/// bounded worker pool (`1..=8`) with lock-free LSE atomic work distribution and symlink-proof
/// traversal (`symlink_metadata`).
///
/// Returns the total number of removed filesystem entries on success.
pub fn delete_dir_parallel(root: &Path, delete_root: bool, max_workers: u32) -> Result<u64, i32> {
    let root_meta = fs::symlink_metadata(root).map_err(|e| io_err_to_errno(&e))?;
    if !root_meta.file_type().is_dir() {
        return Err(ENOTDIR);
    }

    let workers = max_workers.clamp(MIN_WORKERS, MAX_WORKERS) as usize;

    let mut top_entries: Vec<PathBuf> = Vec::new();
    let rd = fs::read_dir(root).map_err(|e| io_err_to_errno(&e))?;
    for entry_res in rd {
        let entry = entry_res.map_err(|e| io_err_to_errno(&e))?;
        top_entries.push(entry.path());
    }

    let removed = AtomicU64::new(0);
    let first_err = AtomicI32::new(0);

    if top_entries.len() <= 1 || workers == 1 {
        for entry_path in &top_entries {
            if let Err(err) = remove_entry_symlink_safe(entry_path, &removed) {
                let _ = first_err.compare_exchange(0, err, Ordering::AcqRel, Ordering::Acquire);
            }
        }
    } else {
        let next_idx = AtomicUsize::new(0);
        let thread_count = workers.min(top_entries.len());
        let entries_ref: &[PathBuf] = &top_entries;
        let removed_ref = &removed;
        let first_err_ref = &first_err;
        let next_idx_ref = &next_idx;

        std::thread::scope(|scope| {
            for _ in 0..thread_count {
                scope.spawn(move || loop {
                    let idx = next_idx_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= entries_ref.len() {
                        break;
                    }
                    if let Err(err) = remove_entry_symlink_safe(&entries_ref[idx], removed_ref) {
                        let _ = first_err_ref.compare_exchange(
                            0,
                            err,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                });
            }
        });
    }

    let err = first_err.load(Ordering::Acquire);
    if err != 0 {
        return Err(err);
    }

    if delete_root {
        fs::remove_dir(root).map_err(|e| io_err_to_errno(&e))?;
        removed.fetch_add(1, Ordering::Relaxed);
    }

    Ok(removed.load(Ordering::Acquire))
}

/// Performs a single-pass buffered scan of `mounts_path` (e.g., `/proc/mounts`) and counts
/// valid mount entries whose mountpoint starts with `/apex/` (excluding `/apex` itself).
pub fn count_apex_mounts(mounts_path: &Path) -> Result<i32, i32> {
    let file = File::open(mounts_path).map_err(|e| io_err_to_errno(&e))?;
    let mut reader = BufReader::with_capacity(MOUNTS_BUF_CAPACITY, file);
    let mut line_buf = Vec::with_capacity(256);
    let mut count: i32 = 0;

    loop {
        line_buf.clear();
        let bytes_read = reader
            .read_until(b'\n', &mut line_buf)
            .map_err(|e| io_err_to_errno(&e))?;
        if bytes_read == 0 {
            break;
        }

        let mut line = line_buf.as_slice();
        while let Some(&last) = line.last() {
            if last == b'\n' || last == b'\r' {
                line = &line[..line.len() - 1];
            } else {
                break;
            }
        }
        while let Some(&first) = line.first() {
            if first == b' ' || first == b'\t' {
                line = &line[1..];
            } else {
                break;
            }
        }
        if line.is_empty() || line[0] == b'#' {
            continue;
        }

        let mut fields = line
            .split(|&b| b == b' ' || b == b'\t')
            .filter(|f| !f.is_empty());

        let _device = match fields.next() {
            Some(f) => f,
            None => continue,
        };
        let mountpoint = match fields.next() {
            Some(f) => f,
            None => continue,
        };
        let _fstype = match fields.next() {
            Some(f) => f,
            None => continue,
        };

        if mountpoint.starts_with(APEX_MOUNT_PREFIX) && mountpoint.len() > APEX_MOUNT_PREFIX.len() {
            count = count.checked_add(1).ok_or(EOVERFLOW)?;
        }
    }

    Ok(count)
}

/// Converts a raw FFI `(ptr, len)` byte slice into a borrowed `&Path`.
///
/// # Safety
/// Caller must ensure `ptr` is valid for reads of `len` bytes for lifetime `'a`.
#[inline]
unsafe fn path_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a Path, i32> {
    if ptr.is_null() || len == 0 {
        return Err(EINVAL);
    }
    // SAFETY: Caller guarantees `ptr` is non-null and valid for reads of `len` bytes.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Ok(Path::new(OsStr::from_bytes(slice)))
}

/// C FFI: checks whether a directory is empty.
///
/// Returns `1` if empty, `0` if non-empty, or `-errno` on failure.
///
/// # Safety
/// `path_ptr` must be valid for reads of `path_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_is_empty_dir(path_ptr: *const u8, path_len: usize) -> i32 {
    // SAFETY: Caller upholds the FFI contract that `path_ptr` is valid for `path_len` bytes.
    let path = match unsafe { path_from_raw(path_ptr, path_len) } {
        Ok(p) => p,
        Err(e) => return neg_errno(e),
    };
    match is_empty_dir(path) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(e) => neg_errno(e),
    }
}

/// C FFI: deletes a directory tree in parallel without following symlinks.
///
/// Returns `0` on success (writing the removed entry count to `out_removed` when non-null),
/// or `-errno` on failure.
///
/// # Safety
/// `path_ptr` must be valid for reads of `path_len` bytes. If `out_removed` is non-null, it
/// must be valid and properly aligned for writes of `u64`.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_delete_dir_parallel(
    path_ptr: *const u8,
    path_len: usize,
    delete_root: bool,
    max_workers: u32,
    out_removed: *mut u64,
) -> i32 {
    // SAFETY: Caller upholds the FFI contract that `path_ptr` is valid for `path_len` bytes.
    let path = match unsafe { path_from_raw(path_ptr, path_len) } {
        Ok(p) => p,
        Err(e) => return neg_errno(e),
    };
    match delete_dir_parallel(path, delete_root, max_workers) {
        Ok(removed) => {
            if !out_removed.is_null() {
                // SAFETY: Caller guarantees non-null `out_removed` is valid and aligned.
                unsafe {
                    *out_removed = removed;
                }
            }
            0
        }
        Err(e) => neg_errno(e),
    }
}

/// C FFI: counts active `/apex/<name>` mounts in `mounts_path_ptr`.
///
/// Returns the mount count (`>= 0`) on success, or `-errno` on failure.
///
/// # Safety
/// `mounts_path_ptr` must be valid for reads of `mounts_path_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_count_apex_mounts(
    mounts_path_ptr: *const u8,
    mounts_path_len: usize,
) -> i32 {
    // SAFETY: Caller upholds the FFI contract that `mounts_path_ptr` is valid for `mounts_path_len` bytes.
    let path = match unsafe { path_from_raw(mounts_path_ptr, mounts_path_len) } {
        Ok(p) => p,
        Err(e) => return neg_errno(e),
    };
    match count_apex_mounts(path) {
        Ok(count) => count,
        Err(e) => neg_errno(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(prefix: &str) -> Self {
            let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "apexd_rs_mount_scan_{}_{}_{}",
                prefix,
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("failed to create test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_is_empty_dir_empty_and_non_empty() {
        let root = TestDir::new("empty_check");
        assert_eq!(is_empty_dir(root.path()), Ok(true));

        // Dot-prefixed file other than "." or ".." must immediately mark dir non-empty.
        let dotfile = root.path().join(".apex_marker");
        File::create(&dotfile).expect("create dotfile");
        assert_eq!(is_empty_dir(root.path()), Ok(false));

        fs::remove_file(&dotfile).expect("remove dotfile");
        assert_eq!(is_empty_dir(root.path()), Ok(true));

        // Regular file is not a directory.
        let regular = root.path().join("payload.img");
        File::create(&regular).expect("create regular file");
        assert_eq!(is_empty_dir(&regular), Err(ENOTDIR));

        // Non-existent path fails with ENOENT.
        let missing = root.path().join("does_not_exist");
        assert_eq!(is_empty_dir(&missing), Err(ENOENT));

        // Symlink to an empty directory must fail (O_NOFOLLOW).
        let empty_sub = root.path().join("empty_sub");
        fs::create_dir(&empty_sub).expect("create empty_sub");
        let link_to_sub = root.path().join("link_to_sub");
        symlink(&empty_sub, &link_to_sub).expect("create symlink");
        assert!(is_empty_dir(&link_to_sub).is_err());

        // C FFI checks.
        let empty_bytes = empty_sub.as_os_str().as_bytes();
        let root_bytes = root.path().as_os_str().as_bytes();
        // SAFETY: Slices are valid for their lengths; null pointer tests EINVAL guard.
        unsafe {
            assert_eq!(
                apexd_rs_is_empty_dir(empty_bytes.as_ptr(), empty_bytes.len()),
                1
            );
            assert_eq!(
                apexd_rs_is_empty_dir(root_bytes.as_ptr(), root_bytes.len()),
                0
            );
            assert_eq!(apexd_rs_is_empty_dir(std::ptr::null(), 0), -EINVAL);
        }
    }

    #[test]
    fn test_delete_dir_parallel_with_symlink_escape_guard() {
        let sandbox = TestDir::new("parallel_del");

        // External victim directory that MUST NOT be touched through symlinks.
        let outside = sandbox.path().join("outside_victim");
        fs::create_dir(&outside).expect("create outside");
        let sentinel = outside.join("sentinel.txt");
        fs::write(&sentinel, b"must-survive").expect("write sentinel");

        // Target tree with 12 subdirectories (exceeds max_workers=8) + symlinks to outside.
        let target = sandbox.path().join("target_tree");
        fs::create_dir(&target).expect("create target");

        for i in 0..12 {
            let sub = target.join(format!("sub_{}", i));
            fs::create_dir(&sub).expect("create subdir");
            let nested = sub.join("deep");
            fs::create_dir(&nested).expect("create deep dir");
            fs::write(nested.join("data.bin"), b"apex").expect("write file");
        }
        // Top-level directory symlink escape attempt.
        symlink(&outside, target.join("escape_dir_link")).expect("create dir symlink");
        // Nested file symlink escape attempt.
        symlink(&sentinel, target.join("sub_0").join("escape_file_link"))
            .expect("create file symlink");

        // Pass 1: delete_root = false.
        let removed_inner = delete_dir_parallel(&target, false, 4).expect("parallel delete");
        // 12 * (sub + deep + data.bin) + 2 symlinks = 38 entries.
        assert_eq!(removed_inner, 38);
        assert!(target.exists());
        assert_eq!(is_empty_dir(&target), Ok(true));
        assert!(sentinel.exists());
        assert_eq!(fs::read(&sentinel).expect("read sentinel"), b"must-survive");

        // Pass 2: FFI with delete_root = true and another symlink escape attempt.
        symlink(&outside, target.join("escape_again")).expect("create second symlink");
        fs::write(target.join("extra.txt"), b"x").expect("write extra");

        let target_bytes = target.as_os_str().as_bytes();
        let mut ffi_removed: u64 = 0;
        // SAFETY: `target_bytes` is valid for its length and `ffi_removed` is valid/aligned.
        let rc = unsafe {
            apexd_rs_delete_dir_parallel(
                target_bytes.as_ptr(),
                target_bytes.len(),
                true,
                8,
                &mut ffi_removed as *mut u64,
            )
        };
        assert_eq!(rc, 0);
        // 1 symlink + 1 file + root dir = 3.
        assert_eq!(ffi_removed, 3);
        assert!(!target.exists());
        assert!(sentinel.exists());

        // Passing a symlink directly as `root` must fail with ENOTDIR and preserve victim.
        let root_link = sandbox.path().join("root_symlink");
        symlink(&outside, &root_link).expect("create root symlink");
        assert_eq!(delete_dir_parallel(&root_link, true, 4), Err(ENOTDIR));
        assert!(sentinel.exists());
    }

    #[test]
    fn test_count_apex_mounts_mock_proc_mounts() {
        let dir = TestDir::new("proc_mounts");
        let mounts_file = dir.path().join("mounts");

        let mock_content = concat!(
            "/dev/block/dm-0 / ext4 ro,seclabel,relatime 0 0\n",
            "tmpfs /apex tmpfs rw,seclabel,nosuid,nodev,noexec,relatime 0 0\n",
            "tmpfs /apex/ tmpfs rw,relatime 0 0\n",
            "/dev/block/loop0 /apex/com.android.art@350000000 ext4 ro,dirsync,nodev,noatime 0 0\n",
            "/dev/block/loop0 /apex/com.android.art ext4 ro,dirsync,nodev,noatime 0 0\n",
            "/dev/block/dm-7 /apex/com.android.runtime@1 ext4 ro,dirsync,nodev,noatime 0 0\n",
            "/dev/block/loop9 /apex_backup/com.android.art ext4 ro 0 0\n",
            "\n",
            "# /dev/block/loop8 /apex/com.android.commented ext4 ro 0 0\n",
            "/dev/block/loop10 /apex/truncated_missing_fstype\n",
            "none /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime 0 0\n",
        );

        let mut f = File::create(&mounts_file).expect("create mock mounts");
        f.write_all(mock_content.as_bytes()).expect("write mock mounts");
        drop(f);

        assert_eq!(count_apex_mounts(&mounts_file), Ok(3));

        let path_bytes = mounts_file.as_os_str().as_bytes();
        // SAFETY: `path_bytes` is valid for its length; null pointer tests EINVAL guard.
        unsafe {
            assert_eq!(
                apexd_rs_count_apex_mounts(path_bytes.as_ptr(), path_bytes.len()),
                3
            );
            assert_eq!(apexd_rs_count_apex_mounts(std::ptr::null(), 0), -EINVAL);
        }

        let missing = dir.path().join("no_such_mounts");
        assert_eq!(count_apex_mounts(&missing), Err(ENOENT));
    }
}
