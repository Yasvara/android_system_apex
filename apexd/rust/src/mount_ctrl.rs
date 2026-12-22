//! Loopback device lifecycle and filesystem mount primitives for pure-Rust `apexd`.
//!
//! Target: SM8735 Snapdragon 8s Gen 4 (ARMv9.2 Cortex-A720, `+neon,+crc,+aes,+sha2,+sha3,+lse`,
//! strictly 0 SVE/SVE2). Zero external crates; direct Linux 6.12 / Android 17 syscalls/ioctls.

use std::ffi::{c_char, c_int, c_long, c_ulong, c_void, CString};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use crate::constants::{log_info, log_warn, ApexError, ApexResult};
use crate::loop_ctrl::{loop_configure_scheduler, loop_set_direct_io, loop_set_read_ahead_kb};

// ---------------------------------------------------------------------------
// Linux <sys/mount.h> mount flags (matching AOSP apexd.cpp & apexd_mount.cpp)
// ---------------------------------------------------------------------------

pub const MS_RDONLY: u64 = 1;
pub const MS_NODEV: u64 = 4;
pub const MS_NOEXEC: u64 = 8;
pub const MS_NOATIME: u64 = 1024;
pub const MS_DIRSYNC: u64 = 128;
pub const MS_BIND: u64 = 4096;
pub const MNT_DETACH: i32 = 2;

const UMOUNT_NOFOLLOW: i32 = 8;

// ---------------------------------------------------------------------------
// Linux <linux/loop.h> & <linux/fs.h> ioctl constants
// ---------------------------------------------------------------------------

const LOOP_SET_FD: u32 = 0x4C00;
const LOOP_CLR_FD: u32 = 0x4C01;
const LOOP_SET_STATUS64: u32 = 0x4C04;
const LOOP_SET_BLOCK_SIZE: u32 = 0x4C09;
const LOOP_CONFIGURE: u32 = 0x4C0A;
const LOOP_CTL_ADD: u32 = 0x4C80;
const LOOP_CTL_GET_FREE: u32 = 0x4C82;

const BLKFLSBUF: u32 = 0x1261;
const BLKRASET: u32 = 0x1262;

const LO_FLAGS_READ_ONLY: u32 = 1;
const LO_FLAGS_DIRECT_IO: u32 = 16;

const LOOP_BLOCK_SIZE: u32 = 4096;
const DEFAULT_READAHEAD_KB: u32 = 128;
const DEFAULT_READAHEAD_SECTORS: c_ulong = (DEFAULT_READAHEAD_KB as c_ulong) * 2;

const ENXIO: i32 = 6;
const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const ENOTTY: i32 = 25;

// Linux `O_DIRECT` differs between aarch64 (0200000) and x86_64 (0040000).
#[cfg(target_arch = "aarch64")]
const O_DIRECT: c_int = 0x1_0000;
#[cfg(not(target_arch = "aarch64"))]
const O_DIRECT: c_int = 0x4000;

const _SC_PAGESIZE: c_int = 30;
const APEX_TEST_MOUNT_DIR: &str = "/apex/.test@0.tmp";
const EROFS_TEST_IMAGE: &str = "/system/etc/apexd/empty_erofs.img";

static LOOP_ALLOC_LOCK: Mutex<()> = Mutex::new(());

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type IoctlRequest = c_ulong;

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
type IoctlRequest = c_int;

extern "C" {
    fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        filesystemtype: *const c_char,
        mountflags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn umount2(target: *const c_char, flags: c_int) -> c_int;
    fn sysconf(name: c_int) -> c_long;
}

// ---------------------------------------------------------------------------
// Linux <linux/loop.h> kernel ABI structs
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct LoopInfo64 {
    lo_device: u64,
    lo_inode: u64,
    lo_rdevice: u64,
    lo_offset: u64,
    lo_sizelimit: u64,
    lo_number: u32,
    lo_encrypt_type: u32,
    lo_encrypt_key_size: u32,
    lo_flags: u32,
    lo_file_name: [u8; 64],
    lo_crypt_name: [u8; 64],
    lo_encrypt_key: [u8; 32],
    lo_init: [u64; 2],
}

impl Default for LoopInfo64 {
    fn default() -> Self {
        Self {
            lo_device: 0,
            lo_inode: 0,
            lo_rdevice: 0,
            lo_offset: 0,
            lo_sizelimit: 0,
            lo_number: 0,
            lo_encrypt_type: 0,
            lo_encrypt_key_size: 0,
            lo_flags: 0,
            lo_file_name: [0u8; 64],
            lo_crypt_name: [0u8; 64],
            lo_encrypt_key: [0u8; 32],
            lo_init: [0u64; 2],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    info: LoopInfo64,
    reserved: [u64; 8],
}

const _: [(); 232] = [(); std::mem::size_of::<LoopInfo64>()];
const _: [(); 304] = [(); std::mem::size_of::<LoopConfig>()];

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

#[inline]
fn mnt_err(msg: String) -> ApexError {
    ApexError::from(io::Error::new(io::ErrorKind::Other, msg))
}

#[inline]
fn mnt_os_err(errno: i32, ctx: &str) -> ApexError {
    let os_err = io::Error::from_raw_os_error(errno);
    ApexError::from(io::Error::new(
        os_err.kind(),
        format!("{ctx}: {os_err} (errno {errno})"),
    ))
}

fn to_cstring(s: &str, label: &str) -> ApexResult<CString> {
    CString::new(s).map_err(|_| mnt_err(format!("{label} contains interior NUL byte")))
}

fn ensure_dir_0755(path: &str) -> ApexResult<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn wait_for_file(path: &str, timeout: Duration) -> ApexResult<()> {
    let deadline = Instant::now() + timeout;
    while !Path::new(path).exists() {
        if Instant::now() >= deadline {
            return Err(mnt_err(format!("Timed out waiting for {path}")));
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn open_loop_node(num: i32) -> ApexResult<(fs::File, String)> {
    let android_path = format!("/dev/block/loop{num}");
    let fallback_path = format!("/dev/loop{num}");
    for attempt in 0..10 {
        for candidate in [&android_path, &fallback_path] {
            if let Ok(file) = OpenOptions::new().read(true).write(true).open(candidate) {
                return Ok((file, candidate.clone()));
            }
        }
        if attempt < 9 {
            thread::sleep(Duration::from_millis(50));
        }
    }
    Err(mnt_err(format!(
        "Failed to open loop device node {android_path}"
    )))
}

fn build_erofs_mount_options(fs_type: &str, fs_offset: Option<u64>) -> Option<String> {
    if fs_type == "erofs" {
        fs_offset.map(|off| format!("fsoffset={off}"))
    } else {
        None
    }
}

fn build_apex_mount_flags(no_code: bool) -> u64 {
    let mut flags = MS_NOATIME | MS_NODEV | MS_DIRSYNC | MS_RDONLY;
    if no_code {
        flags |= MS_NOEXEC;
    }
    flags
}

// ---------------------------------------------------------------------------
// Public loop device API
// ---------------------------------------------------------------------------

/// Pre-allocates `count` idle loop devices via `/dev/loop-control` `LOOP_CTL_ADD`.
pub fn preallocate_loop_devices(count: usize) -> ApexResult<()> {
    wait_for_file("/dev/loop-control", Duration::from_secs(20))?;
    let ctl = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop-control")?;
    let ctl_fd = ctl.as_raw_fd();

    let mut new_allocations = 0usize;
    let mut id: c_ulong = 0;
    let mut cnt = 0usize;
    while cnt < count {
        // SAFETY: `LOOP_CTL_ADD` takes a numeric loop device ID by value.
        let ret = unsafe { ioctl(ctl_fd, LOOP_CTL_ADD as IoctlRequest, id) };
        if ret >= 0 {
            new_allocations += 1;
            cnt += 1;
        } else {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(5);
            if errno == EEXIST {
                let in_use_sysfs = format!("/sys/block/loop{id}/loop");
                if !Path::new(&in_use_sysfs).exists() {
                    cnt += 1;
                }
            } else {
                return Err(mnt_os_err(
                    errno,
                    &format!("LOOP_CTL_ADD failed for loop{id}"),
                ));
            }
        }
        id += 1;
    }

    log_info(&format!(
        "mount_ctrl: preallocated loop devices (kernel_idle={}, newly_added={new_allocations})",
        count.saturating_sub(new_allocations)
    ));
    Ok(())
}

/// Allocates and configures a loop device backed by `target_path` at `(offset, size)`.
///
/// Uses atomic `LOOP_CONFIGURE` with automatic fallback to `LOOP_SET_FD` +
/// `LOOP_SET_STATUS64` + `BLKFLSBUF` + `LOOP_SET_BLOCK_SIZE` + `LOOP_SET_DIRECT_IO`,
/// then tunes I/O scheduler (`none`) and readahead (`BLKRASET`, 128 KiB).
pub fn create_loop_device(
    target_path: &str,
    offset: u64,
    size: u64,
    direct_io: bool,
    read_only: bool,
) -> ApexResult<String> {
    let mut use_dio = direct_io;
    let open_target = |dio: bool| {
        let mut opts = OpenOptions::new();
        opts.read(true).write(!read_only);
        if dio {
            opts.custom_flags(O_DIRECT);
        }
        opts.open(target_path)
    };

    let target_file = match open_target(use_dio) {
        Ok(f) => f,
        Err(e) if use_dio => {
            log_warn(&format!(
                "mount_ctrl: O_DIRECT open failed for '{target_path}' ({e}), falling back to buffered I/O"
            ));
            use_dio = false;
            open_target(false)?
        }
        Err(e) => return Err(ApexError::from(e)),
    };

    let deadline = Instant::now() + Duration::from_secs(1);
    let (loop_file, loop_path) = loop {
        let attempt_res = (|| -> ApexResult<(fs::File, String)> {
            let _guard = LOOP_ALLOC_LOCK
                .lock()
                .map_err(|_| mnt_err("Loop allocation mutex poisoned".to_string()))?;

            let ctl = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/loop-control")?;
            // SAFETY: `LOOP_CTL_GET_FREE` takes no arguments and returns a free loop index.
            let num = unsafe { ioctl(ctl.as_raw_fd(), LOOP_CTL_GET_FREE as IoctlRequest) };
            if num < 0 {
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(5);
                return Err(mnt_os_err(errno, "LOOP_CTL_GET_FREE failed"));
            }

            let (loop_file, loop_path) = open_loop_node(num)?;
            let loop_fd = loop_file.as_raw_fd();

            let mut info = LoopInfo64::default();
            info.lo_offset = offset;
            info.lo_sizelimit = size;
            if read_only {
                info.lo_flags |= LO_FLAGS_READ_ONLY;
            }
            if use_dio {
                info.lo_flags |= LO_FLAGS_DIRECT_IO;
            }

            let config = LoopConfig {
                fd: target_file.as_raw_fd() as u32,
                block_size: LOOP_BLOCK_SIZE,
                info,
                reserved: [0u64; 8],
            };

            // Fast path: Linux 5.8+ atomic LOOP_CONFIGURE.
            // SAFETY: `config` matches kernel `struct loop_config` layout.
            let cfg_ret = unsafe {
                ioctl(
                    loop_fd,
                    LOOP_CONFIGURE as IoctlRequest,
                    &config as *const LoopConfig,
                )
            };
            if cfg_ret == 0 {
                return Ok((loop_file, loop_path));
            }

            let cfg_errno = io::Error::last_os_error().raw_os_error().unwrap_or(5);
            if cfg_errno != ENOTTY && cfg_errno != EINVAL {
                return Err(mnt_os_err(
                    cfg_errno,
                    &format!("LOOP_CONFIGURE failed for {loop_path}"),
                ));
            }

            // Fallback path: LOOP_SET_FD + LOOP_SET_STATUS64 + BLKFLSBUF + BLOCK_SIZE + DIRECT_IO.
            // SAFETY: `LOOP_SET_FD` binds `target_file`'s fd to `loop_fd`.
            if unsafe {
                ioctl(
                    loop_fd,
                    LOOP_SET_FD as IoctlRequest,
                    target_file.as_raw_fd() as c_ulong,
                )
            } < 0
            {
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(5);
                return Err(mnt_os_err(
                    errno,
                    &format!("LOOP_SET_FD failed for {loop_path}"),
                ));
            }

            let clear_on_err = || {
                let _ = unsafe { ioctl(loop_fd, LOOP_CLR_FD as IoctlRequest, 0 as c_ulong) };
            };

            let mut status_info = info;
            status_info.lo_flags &= !LO_FLAGS_DIRECT_IO;
            if unsafe {
                ioctl(
                    loop_fd,
                    LOOP_SET_STATUS64 as IoctlRequest,
                    &status_info as *const LoopInfo64,
                )
            } < 0
            {
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(5);
                clear_on_err();
                return Err(mnt_os_err(
                    errno,
                    &format!("LOOP_SET_STATUS64 failed for {loop_path}"),
                ));
            }

            if unsafe { ioctl(loop_fd, BLKFLSBUF as IoctlRequest, 0 as c_ulong) } < 0 {
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(5);
                clear_on_err();
                return Err(mnt_os_err(
                    errno,
                    &format!("BLKFLSBUF failed for {loop_path}"),
                ));
            }

            if unsafe {
                ioctl(
                    loop_fd,
                    LOOP_SET_BLOCK_SIZE as IoctlRequest,
                    LOOP_BLOCK_SIZE as c_ulong,
                )
            } < 0
            {
                log_warn(&format!(
                    "mount_ctrl: LOOP_SET_BLOCK_SIZE(4096) failed for {loop_path}"
                ));
            }

            if use_dio {
                let dio_rc = loop_set_direct_io(loop_fd, true);
                if dio_rc != 0 {
                    log_warn(&format!(
                        "mount_ctrl: LOOP_SET_DIRECT_IO failed for {loop_path}: rc={dio_rc}"
                    ));
                }
            }

            Ok((loop_file, loop_path))
        })();

        match attempt_res {
            Ok(pair) => break pair,
            Err(e) if Instant::now() < deadline => {
                log_warn(&format!(
                    "mount_ctrl: loop creation retry for '{target_path}': {e:?}"
                ));
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    };

    // Tune I/O scheduler to `none` (O(1) latch in `loop_ctrl`).
    let sched_rc = loop_configure_scheduler(loop_path.as_bytes());
    if sched_rc != 0 {
        log_warn(&format!(
            "mount_ctrl: scheduler tuning failed for {loop_path}: rc={sched_rc}"
        ));
    }

    // Tune readahead to 128 KiB via `BLKRASET`, falling back to sysfs on `EACCES`.
    // SAFETY: `BLKRASET` takes readahead in 512-byte sectors by value.
    if unsafe {
        ioctl(
            loop_file.as_raw_fd(),
            BLKRASET as IoctlRequest,
            DEFAULT_READAHEAD_SECTORS,
        )
    } < 0
    {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(5);
        if errno == EACCES {
            let sysfs_rc = loop_set_read_ahead_kb(loop_path.as_bytes(), DEFAULT_READAHEAD_KB);
            if sysfs_rc != 0 {
                log_warn(&format!(
                    "mount_ctrl: sysfs readahead fallback failed for {loop_path}: rc={sysfs_rc}"
                ));
            }
        } else {
            log_warn(&format!(
                "mount_ctrl: BLKRASET failed for {loop_path}: errno {errno}"
            ));
        }
    }

    Ok(loop_path)
}

/// Detaches the backing file from a loop device via `LOOP_CLR_FD`.
pub fn destroy_loop_device(loop_path: &str) -> ApexResult<()> {
    let file = match OpenOptions::new().read(true).write(true).open(loop_path) {
        Ok(f) => f,
        Err(_) => OpenOptions::new().read(true).open(loop_path)?,
    };
    // SAFETY: `LOOP_CLR_FD` takes no pointer argument.
    let ret = unsafe { ioctl(file.as_raw_fd(), LOOP_CLR_FD as IoctlRequest, 0 as c_ulong) };
    if ret == 0 {
        return Ok(());
    }
    let errno = io::Error::last_os_error().raw_os_error().unwrap_or(5);
    if errno == ENXIO {
        return Ok(());
    }
    Err(mnt_os_err(
        errno,
        &format!("LOOP_CLR_FD failed for {loop_path}"),
    ))
}

/// RAII guard that clears a loop device on `Drop` unless `.release()` is called.
pub struct LoopDeviceGuard {
    path: Option<String>,
}

impl LoopDeviceGuard {
    pub fn new(path: String) -> Self {
        Self { path: Some(path) }
    }

    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// Disarms the guard and returns the owned loop device path.
    pub fn release(&mut self) -> Option<String> {
        self.path.take()
    }
}

impl Drop for LoopDeviceGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            if let Err(e) = destroy_loop_device(p) {
                log_warn(&format!("mount_ctrl: LoopDeviceGuard drop failed for {p}: {e:?}"));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public mount / unmount API
// ---------------------------------------------------------------------------

/// Mounts an APEX payload filesystem read-only with AOSP `apexd` mount flags
/// (`MS_NOATIME | MS_NODEV | MS_DIRSYNC | MS_RDONLY`, plus `MS_NOEXEC` when `no_code` is true).
///
/// For `erofs` with `fs_offset = Some(off)`, passes `fsoffset=<off>` mount option.
pub fn mount_apex_fs(
    source: &str,
    target: &str,
    fs_type: &str,
    no_code: bool,
    fs_offset: Option<u64>,
) -> ApexResult<()> {
    ensure_dir_0755(target)?;

    let c_src = to_cstring(source, "mount source")?;
    let c_tgt = to_cstring(target, "mount target")?;
    let c_fstype = to_cstring(fs_type, "fs_type")?;
    let opts_str = build_erofs_mount_options(fs_type, fs_offset);
    let c_opts = match opts_str {
        Some(ref s) => Some(to_cstring(s, "mount options")?),
        None => None,
    };

    let flags = build_apex_mount_flags(no_code) as c_ulong;
    let data_ptr = match c_opts {
        Some(ref c) => c.as_ptr() as *const c_void,
        None => std::ptr::null(),
    };

    // SAFETY: All C strings are valid NUL-terminated pointers for the duration of `mount(2)`.
    let ret = unsafe {
        mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fstype.as_ptr(),
            flags,
            data_ptr,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(5);
        Err(mnt_os_err(
            errno,
            &format!("mount({source} -> {target}, fs={fs_type}, flags=0x{flags:x}) failed"),
        ))
    }
}

/// Performs a `MS_BIND` mount from `source` to `target`.
pub fn bind_mount(source: &str, target: &str) -> ApexResult<()> {
    ensure_dir_0755(target)?;
    let c_src = to_cstring(source, "bind source")?;
    let c_tgt = to_cstring(target, "bind target")?;

    // SAFETY: Valid NUL-terminated C strings passed to `mount(2)`.
    let ret = unsafe {
        mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            std::ptr::null(),
            MS_BIND as c_ulong,
            std::ptr::null(),
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(5);
        Err(mnt_os_err(
            errno,
            &format!("bind_mount({source} -> {target}) failed"),
        ))
    }
}

/// Unmounts `target` using `MNT_DETACH` when `lazy` is true, or `UMOUNT_NOFOLLOW` otherwise.
pub fn umount_path(target: &str, lazy: bool) -> ApexResult<()> {
    let c_tgt = to_cstring(target, "umount target")?;
    let flags = if lazy { MNT_DETACH } else { UMOUNT_NOFOLLOW };
    // SAFETY: Valid NUL-terminated C string passed to `umount2(2)`.
    let ret = unsafe { umount2(c_tgt.as_ptr(), flags) };
    if ret == 0 {
        Ok(())
    } else {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(5);
        Err(mnt_os_err(
            errno,
            &format!("umount2({target}, flags={flags}) failed"),
        ))
    }
}

/// Probes kernel support for EROFS file-backed `fsoffset=` mounts (Android 17 `apexd_mount.cpp`).
pub fn probe_erofs_fsoffset_support() -> bool {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
    let page_size = unsafe { sysconf(_SC_PAGESIZE) };
    if page_size != 4096 {
        return false;
    }
    if !Path::new(EROFS_TEST_IMAGE).exists() {
        return false;
    }
    if ensure_dir_0755(APEX_TEST_MOUNT_DIR).is_err() {
        return false;
    }

    let ok = mount_apex_fs(
        EROFS_TEST_IMAGE,
        APEX_TEST_MOUNT_DIR,
        "erofs",
        false,
        Some(0),
    )
    .is_ok();

    if ok {
        let _ = umount_path(APEX_TEST_MOUNT_DIR, true);
    }
    let _ = fs::remove_dir(APEX_TEST_MOUNT_DIR);
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mount_flag_constants() {
        let base = MS_NOATIME | MS_NODEV | MS_DIRSYNC | MS_RDONLY;
        assert_eq!(base, 0x0485);
        assert_eq!(build_apex_mount_flags(false), 0x0485);
        assert_eq!(build_apex_mount_flags(true), 0x048D);
        assert_eq!(MS_BIND, 4096);
        assert_eq!(MNT_DETACH, 2);
    }

    #[test]
    fn test_loop_struct_sizes() {
        assert_eq!(std::mem::size_of::<LoopInfo64>(), 232);
        assert_eq!(std::mem::size_of::<LoopConfig>(), 304);
    }

    #[test]
    fn test_erofs_fsoffset_option_builder() {
        assert_eq!(
            build_erofs_mount_options("erofs", Some(4096)),
            Some("fsoffset=4096".to_string())
        );
        assert_eq!(build_erofs_mount_options("erofs", None), None);
        assert_eq!(build_erofs_mount_options("ext4", Some(4096)), None);
    }

    #[test]
    fn test_loop_device_guard_release() {
        let mut guard = LoopDeviceGuard::new("/dev/block/loop999".to_string());
        assert_eq!(guard.path(), Some("/dev/block/loop999"));
        let released = guard.release();
        assert_eq!(released.as_deref(), Some("/dev/block/loop999"));
        assert_eq!(guard.path(), None);
        // Dropping released guard is a no-op and must not attempt ioctl.
    }
}
