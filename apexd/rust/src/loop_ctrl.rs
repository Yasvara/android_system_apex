//! Loop device ioctl and sysfs control primitives for `libapexd_rs`.
//!
//! Target: Poco F7 (`onyx` / SM8735, Cortex-A720 + Cortex-X4, ARMv9.2 `+lse`).
//! Zero external crates; compiles cleanly with `-D warnings -D unsafe_op_in_unsafe_fn`
//! on both `x86_64-unknown-linux-gnu` and `aarch64-linux-android`.

use std::ffi::{c_int, c_ulong, OsStr};
use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// Linux `LOOP_SET_DIRECT_IO` ioctl request code (`<linux/loop.h>`).
const LOOP_SET_DIRECT_IO: u32 = 0x4C08;

/// Standard Linux/Android POSIX errno values (identical on x86_64 and aarch64).
const EIO: i32 = 5;
const EBADF: i32 = 9;
const EINVAL: i32 = 22;
const ENAMETOOLONG: i32 = 36;

/// Maximum accepted device path length from FFI callers.
const MAX_DEV_PATH_LEN: usize = 4096;

/// Stack buffer capacity for `/sys/block/<dev_name>/queue/<attr>` paths.
const SYSFS_PATH_BUF_LEN: usize = 128;

/// Lock-free monotonic latch matching AOSP `apexd_loop.cpp` `ConfigureScheduler`.
/// Once `[none]` or `[noop]` is observed, subsequent loop devices skip sysfs
/// open/read in O(1) via ARMv9.2 LSE atomic load.
static SKIP_SCHED_CONFIG: AtomicBool = AtomicBool::new(false);

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type IoctlRequest = c_ulong;

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
type IoctlRequest = c_int;

extern "C" {
    fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
}

#[inline]
fn io_err_to_neg_errno(err: &Error) -> i32 {
    match err.raw_os_error() {
        Some(code) if code > 0 => -code,
        _ => -EIO,
    }
}

#[inline]
fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first.is_ascii_whitespace() {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last.is_ascii_whitespace() {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Validates a `/dev/...` device path and extracts its basename (`<dev_name>`).
///
/// Rejects paths not starting with `/dev/`, containing `..` or NUL bytes,
/// or ending in an empty/invalid device name.
fn extract_dev_name(dev_path: &[u8]) -> Result<&[u8], i32> {
    if !dev_path.starts_with(b"/dev/") {
        return Err(-EINVAL);
    }
    if dev_path.contains(&0) || dev_path.windows(2).any(|w| w == b"..") {
        return Err(-EINVAL);
    }

    let last_slash = match dev_path.iter().rposition(|&b| b == b'/') {
        Some(idx) => idx,
        None => return Err(-EINVAL),
    };
    let dev_name = &dev_path[last_slash + 1..];
    if dev_name.is_empty() || dev_name == b"." {
        return Err(-EINVAL);
    }
    if !dev_name.iter().all(|&b| b.is_ascii_graphic() && b != b'/') {
        return Err(-EINVAL);
    }
    Ok(dev_name)
}

/// Builds `/sys/block/<dev_name><suffix>` into a fixed stack buffer without heap allocation.
fn build_sysfs_path(
    dev_name: &[u8],
    suffix: &[u8],
    out: &mut [u8; SYSFS_PATH_BUF_LEN],
) -> Result<usize, i32> {
    const PREFIX: &[u8] = b"/sys/block/";
    let total = PREFIX
        .len()
        .checked_add(dev_name.len())
        .and_then(|n| n.checked_add(suffix.len()))
        .ok_or(-ENAMETOOLONG)?;
    if total > out.len() {
        return Err(-ENAMETOOLONG);
    }

    let mut pos = 0;
    out[pos..pos + PREFIX.len()].copy_from_slice(PREFIX);
    pos += PREFIX.len();
    out[pos..pos + dev_name.len()].copy_from_slice(dev_name);
    pos += dev_name.len();
    out[pos..pos + suffix.len()].copy_from_slice(suffix);
    pos += suffix.len();
    Ok(pos)
}

/// Returns `true` if the active I/O scheduler in sysfs output is `none` or `noop`.
///
/// Handles bracketed multi-scheduler lists (e.g., `[none]`, `[noop]`,
/// `mq-deadline [none]`, `[mq-deadline] none`) as well as single-scheduler
/// kernels emitting unbracketed `none\n`.
fn is_none_or_noop_scheduler(content: &[u8]) -> bool {
    if let Some(open) = content.iter().position(|&b| b == b'[') {
        let rest = &content[open + 1..];
        if let Some(close) = rest.iter().position(|&b| b == b']') {
            let active = &rest[..close];
            return active == b"none" || active == b"noop";
        }
        return false;
    }
    let trimmed = trim_ascii_whitespace(content);
    trimmed == b"none" || trimmed == b"noop"
}

/// Formats a `u32` as ASCII decimal into a fixed 10-byte stack buffer without allocation.
fn format_u32_decimal(mut val: u32, buf: &mut [u8; 10]) -> &[u8] {
    if val == 0 {
        buf[9] = b'0';
        return &buf[9..];
    }
    let mut idx = buf.len();
    while val > 0 {
        idx -= 1;
        buf[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    &buf[idx..]
}

/// Parses an ASCII decimal `u32` from sysfs output, ignoring surrounding ASCII whitespace.
fn parse_u32_decimal(bytes: &[u8]) -> Option<u32> {
    let trimmed = trim_ascii_whitespace(bytes);
    if trimmed.is_empty() {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in trimmed {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(acc)
}

fn read_sysfs_small(path: &Path, buf: &mut [u8]) -> Result<usize, i32> {
    let mut file = File::open(path).map_err(|e| io_err_to_neg_errno(&e))?;
    let mut total = 0usize;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err_to_neg_errno(&e)),
        }
    }
    Ok(total)
}

fn write_sysfs_bytes(path: &Path, data: &[u8]) -> i32 {
    let mut file = match OpenOptions::new().write(true).open(path) {
        Ok(f) => f,
        Err(e) => return io_err_to_neg_errno(&e),
    };
    match file.write_all(data) {
        Ok(()) => 0,
        Err(e) => io_err_to_neg_errno(&e),
    }
}

/// Issues `LOOP_SET_DIRECT_IO` (`0x4C08`) on `loop_fd`.
///
/// Returns `0` on success or `-errno` on failure.
pub fn loop_set_direct_io(loop_fd: i32, enable: bool) -> i32 {
    if loop_fd < 0 {
        return -EBADF;
    }
    let arg: c_ulong = if enable { 1 } else { 0 };
    // SAFETY: `ioctl` with `LOOP_SET_DIRECT_IO` expects a single `unsigned long`
    // flag (`0` or `1`) and does not dereference any pointer.
    let ret = unsafe { ioctl(loop_fd as c_int, LOOP_SET_DIRECT_IO as IoctlRequest, arg) };
    if ret == 0 {
        0
    } else {
        io_err_to_neg_errno(&Error::last_os_error())
    }
}

/// Configures the block I/O scheduler for a loop device to `none`, matching AOSP
/// `apexd_loop.cpp` `ConfigureScheduler`.
///
/// Once `[none]` or `[noop]` is observed, `SKIP_SCHED_CONFIG` latches to `true`
/// so subsequent loop devices return `0` in O(1) without touching sysfs.
/// Returns `0` on success or `-errno` on failure.
pub fn loop_configure_scheduler(dev_path: &[u8]) -> i32 {
    let dev_name = match extract_dev_name(dev_path) {
        Ok(name) => name,
        Err(neg_errno) => return neg_errno,
    };

    if SKIP_SCHED_CONFIG.load(Ordering::Acquire) {
        return 0;
    }

    let mut path_buf = [0u8; SYSFS_PATH_BUF_LEN];
    let path_len = match build_sysfs_path(dev_name, b"/queue/scheduler", &mut path_buf) {
        Ok(len) => len,
        Err(neg_errno) => return neg_errno,
    };
    let sysfs_path = Path::new(OsStr::from_bytes(&path_buf[..path_len]));

    let mut read_buf = [0u8; 256];
    let read_len = match read_sysfs_small(sysfs_path, &mut read_buf) {
        Ok(len) => len,
        Err(neg_errno) => return neg_errno,
    };

    if is_none_or_noop_scheduler(&read_buf[..read_len]) {
        SKIP_SCHED_CONFIG.store(true, Ordering::Release);
        return 0;
    }

    write_sysfs_bytes(sysfs_path, b"none")
}

/// Sets `/sys/block/<dev_name>/queue/read_ahead_kb` to `kb` if the current
/// sysfs value differs, avoiding unnecessary kernel sysfs write locks.
///
/// Returns `0` on success or `-errno` on failure.
pub fn loop_set_read_ahead_kb(dev_path: &[u8], kb: u32) -> i32 {
    let dev_name = match extract_dev_name(dev_path) {
        Ok(name) => name,
        Err(neg_errno) => return neg_errno,
    };

    let mut path_buf = [0u8; SYSFS_PATH_BUF_LEN];
    let path_len = match build_sysfs_path(dev_name, b"/queue/read_ahead_kb", &mut path_buf) {
        Ok(len) => len,
        Err(neg_errno) => return neg_errno,
    };
    let sysfs_path = Path::new(OsStr::from_bytes(&path_buf[..path_len]));

    let mut read_buf = [0u8; 32];
    let read_len = match read_sysfs_small(sysfs_path, &mut read_buf) {
        Ok(len) => len,
        Err(neg_errno) => return neg_errno,
    };

    if parse_u32_decimal(&read_buf[..read_len]) == Some(kb) {
        return 0;
    }

    let mut dec_buf = [0u8; 10];
    let dec_bytes = format_u32_decimal(kb, &mut dec_buf);
    write_sysfs_bytes(sysfs_path, dec_bytes)
}

/// Converts a raw C byte pointer and length into a byte slice.
///
/// # Safety
/// If `ptr` is non-null and `0 < len <= MAX_DEV_PATH_LEN`, `ptr` must be valid
/// for reads of `len` contiguous bytes for the lifetime `'a`.
#[inline]
unsafe fn slice_from_ffi_parts<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if ptr.is_null() || len == 0 || len > MAX_DEV_PATH_LEN {
        return Err(-EINVAL);
    }
    // SAFETY: Caller upholds validity of `ptr` for `len` readable bytes.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

#[no_mangle]
pub unsafe extern "C" fn apexd_rs_loop_configure_scheduler(
    dev_ptr: *const u8,
    dev_len: usize,
) -> i32 {
    // SAFETY: Caller guarantees `dev_ptr` points to `dev_len` readable bytes when non-null.
    let dev_path = match unsafe { slice_from_ffi_parts(dev_ptr, dev_len) } {
        Ok(s) => s,
        Err(neg_errno) => return neg_errno,
    };
    loop_configure_scheduler(dev_path)
}

#[no_mangle]
pub unsafe extern "C" fn apexd_rs_loop_set_read_ahead_kb(
    dev_ptr: *const u8,
    dev_len: usize,
    kb: u32,
) -> i32 {
    // SAFETY: Caller guarantees `dev_ptr` points to `dev_len` readable bytes when non-null.
    let dev_path = match unsafe { slice_from_ffi_parts(dev_ptr, dev_len) } {
        Ok(s) => s,
        Err(neg_errno) => return neg_errno,
    };
    loop_set_read_ahead_kb(dev_path, kb)
}

#[no_mangle]
pub unsafe extern "C" fn apexd_rs_loop_set_direct_io(loop_fd: i32, enable: bool) -> i32 {
    loop_set_direct_io(loop_fd, enable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_dev_name_valid() {
        assert_eq!(extract_dev_name(b"/dev/loop0"), Ok(&b"loop0"[..]));
        assert_eq!(extract_dev_name(b"/dev/block/loop42"), Ok(&b"loop42"[..]));
        assert_eq!(
            extract_dev_name(b"/dev/block/loop-control"),
            Ok(&b"loop-control"[..])
        );
    }

    #[test]
    fn test_invalid_path_rejection() {
        let bad_paths: &[&[u8]] = &[
            b"",
            b"loop0",
            b"/sys/block/loop0",
            b"/dev/",
            b"/dev/.",
            b"/dev/..",
            b"/dev/block/..",
            b"/dev/../etc/passwd",
            b"/dev/block/../loop0",
            b"/dev/loop0/",
            b"/dev/loop0\0",
            b"/dev/loop 0",
        ];

        for &path in bad_paths {
            assert_eq!(extract_dev_name(path), Err(-EINVAL), "path={:?}", path);
            assert_eq!(loop_configure_scheduler(path), -EINVAL);
            assert_eq!(loop_set_read_ahead_kb(path, 128), -EINVAL);
        }

        // FFI null pointer and zero-length guards.
        // SAFETY: Passing null / zero-length is explicitly handled by the FFI boundary.
        unsafe {
            assert_eq!(apexd_rs_loop_configure_scheduler(std::ptr::null(), 10), -EINVAL);
            assert_eq!(apexd_rs_loop_configure_scheduler(b"/dev/loop0".as_ptr(), 0), -EINVAL);
            assert_eq!(
                apexd_rs_loop_set_read_ahead_kb(std::ptr::null(), 10, 128),
                -EINVAL
            );
            assert_eq!(
                apexd_rs_loop_set_read_ahead_kb(b"/dev/loop0".as_ptr(), 0, 128),
                -EINVAL
            );
        }
    }

    #[test]
    fn test_build_sysfs_path_and_overflow() {
        let mut buf = [0u8; SYSFS_PATH_BUF_LEN];
        let len = build_sysfs_path(b"loop7", b"/queue/scheduler", &mut buf).unwrap();
        assert_eq!(&buf[..len], b"/sys/block/loop7/queue/scheduler");

        let long_name = [b'a'; SYSFS_PATH_BUF_LEN];
        assert_eq!(
            build_sysfs_path(&long_name, b"/queue/read_ahead_kb", &mut buf),
            Err(-ENAMETOOLONG)
        );
    }

    #[test]
    fn test_invalid_fd_direct_io() {
        assert_eq!(loop_set_direct_io(-1, true), -EBADF);
        assert_eq!(loop_set_direct_io(-42, false), -EBADF);
        assert_eq!(loop_set_direct_io(999_999, true), -EBADF);

        // SAFETY: Invalid file descriptors are safely rejected with `-EBADF`.
        unsafe {
            assert_eq!(apexd_rs_loop_set_direct_io(-1, true), -EBADF);
            assert_eq!(apexd_rs_loop_set_direct_io(999_999, false), -EBADF);
        }
    }

    #[test]
    fn test_scheduler_bracket_parsing() {
        assert!(is_none_or_noop_scheduler(b"[none]\n"));
        assert!(is_none_or_noop_scheduler(b"[noop]\n"));
        assert!(is_none_or_noop_scheduler(b"mq-deadline [none]\n"));
        assert!(is_none_or_noop_scheduler(b"mq-deadline [noop] kyber\n"));
        assert!(is_none_or_noop_scheduler(b"none\n"));
        assert!(is_none_or_noop_scheduler(b"noop\n"));

        assert!(!is_none_or_noop_scheduler(b"[mq-deadline] none\n"));
        assert!(!is_none_or_noop_scheduler(b"[mq-deadline] noop kyber\n"));
        assert!(!is_none_or_noop_scheduler(b"[bfq] mq-deadline none\n"));
        assert!(!is_none_or_noop_scheduler(b"[none"));
        assert!(!is_none_or_noop_scheduler(b""));
        assert!(!is_none_or_noop_scheduler(b"   \n"));
    }

    #[test]
    fn test_decimal_formatting_and_parsing() {
        let mut buf = [0u8; 10];
        assert_eq!(format_u32_decimal(0, &mut buf), b"0");
        assert_eq!(format_u32_decimal(1, &mut buf), b"1");
        assert_eq!(format_u32_decimal(128, &mut buf), b"128");
        assert_eq!(format_u32_decimal(4096, &mut buf), b"4096");
        assert_eq!(format_u32_decimal(u32::MAX, &mut buf), b"4294967295");

        assert_eq!(parse_u32_decimal(b"0\n"), Some(0));
        assert_eq!(parse_u32_decimal(b" 128 \n"), Some(128));
        assert_eq!(parse_u32_decimal(b"4294967295\n"), Some(u32::MAX));
        assert_eq!(parse_u32_decimal(b"4294967296\n"), None);
        assert_eq!(parse_u32_decimal(b""), None);
        assert_eq!(parse_u32_decimal(b"-1\n"), None);
        assert_eq!(parse_u32_decimal(b"12a\n"), None);
    }
}
