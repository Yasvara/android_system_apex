//! Crash-safe atomic file writer and `SessionState` FSM guard for `libapexd_rs`
//! (`system/apex/apexd/rust/src/session_guard.rs`).
//!
//! Pure `std` implementation with zero external crates, targeting both
//! `x86_64-unknown-linux-gnu` (host tests) and `aarch64-linux-android`
//! (Poco F7 / `onyx` / SM8735, Cortex-A720 + Cortex-X4).

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process;
use std::slice;
use std::sync::atomic::{AtomicU64, Ordering};

/// Linux/Android `-EINVAL` returned for invalid paths, null pointers, or lengths.
const ERR_EINVAL: i32 = -22;

/// Lock-free monotonic counter (compiles to LSE `ldadd` on ARMv9.2 Cortex-A720/X4)
/// for unique sibling temporary filenames across threads in the same process.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// AOSP `apex::proto::SessionState` enum (`system/apex/proto/session_state.proto`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Unknown = 0,
    Staged = 1,
    Verified = 2,
    Activated = 3,
    ActivationFailed = 4,
    Success = 5,
    RevertInProgress = 6,
    Reverted = 7,
    RevertFailed = 8,
}

impl SessionState {
    /// Converts a raw protobuf `i32` discriminator into a `SessionState`.
    #[inline]
    pub const fn from_i32(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Unknown),
            1 => Some(Self::Staged),
            2 => Some(Self::Verified),
            3 => Some(Self::Activated),
            4 => Some(Self::ActivationFailed),
            5 => Some(Self::Success),
            6 => Some(Self::RevertInProgress),
            7 => Some(Self::Reverted),
            8 => Some(Self::RevertFailed),
            _ => None,
        }
    }
}

/// RAII guard that unlinks the temporary sibling file if any step prior to a
/// successful `fs::rename` fails.
struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    #[inline]
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    #[inline]
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[inline]
fn io_err_to_errno(err: &io::Error) -> i32 {
    match err.raw_os_error() {
        Some(code) if code > 0 => -code,
        _ => -1,
    }
}

fn build_temp_path(path: &Path) -> PathBuf {
    let pid = process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{pid}.{seq}"));
    PathBuf::from(tmp_os)
}

fn write_file_atomic_inner(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let perm_bits = mode & 0o777;
    let tmp_path = build_temp_path(path);
    let mut guard = TempFileGuard::new(tmp_path);

    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(perm_bits)
            .open(&guard.path)?;

        file.write_all(data)?;
        // Apply exact permission bits via `fchmod` on the open FD so process
        // `umask` cannot strip requested bits and no TOCTOU window exists.
        file.set_permissions(fs::Permissions::from_mode(perm_bits))?;
        file.sync_all()?;
    }

    fs::rename(&guard.path, path)?;
    guard.disarm();

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    File::open(parent)?.sync_all()?;

    Ok(())
}

/// Crash-safe atomic file writer for APEX session state and `apex-info-list.xml`.
///
/// Creates a sibling temporary file `<path>.tmp.<pid>.<counter>`, writes all
/// bytes, sets permissions to `mode & 0o777`, calls `sync_all()`, atomically
/// renames over `path`, and calls `sync_all()` on the parent directory.
/// Automatically removes the temporary file if any error occurs before rename.
///
/// Returns `0` on success, or a negative POSIX errno value on failure.
pub fn write_file_atomic(path: &Path, data: &[u8], mode: u32) -> i32 {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return ERR_EINVAL;
    }

    match write_file_atomic_inner(path, data, mode) {
        Ok(()) => 0,
        Err(ref err) => io_err_to_errno(err),
    }
}

/// Validates an AOSP `SessionState` FSM transition, preventing illegal state
/// jumps during OTA staging, boot activation, and rollback.
///
/// Allowed transitions:
/// - `UNKNOWN (0)` -> `VERIFIED (2)` | `STAGED (1)`
/// - `VERIFIED (2)` -> `STAGED (1)` | `ACTIVATION_FAILED (4)` | `REVERT_IN_PROGRESS (6)`
/// - `STAGED (1)` -> `ACTIVATED (3)` | `ACTIVATION_FAILED (4)` | `REVERT_IN_PROGRESS (6)`
/// - `ACTIVATED (3)` -> `SUCCESS (5)` | `ACTIVATION_FAILED (4)` | `REVERT_IN_PROGRESS (6)`
/// - `ACTIVATION_FAILED (4)` -> `REVERT_IN_PROGRESS (6)`
/// - `REVERT_IN_PROGRESS (6)` -> `REVERTED (7)` | `REVERT_FAILED (8)`
/// - Terminal states (`SUCCESS`, `REVERTED`, `REVERT_FAILED`) allow no outgoing transitions.
#[inline]
pub fn validate_session_transition(from_state: i32, to_state: i32) -> bool {
    let (Some(from), Some(to)) = (
        SessionState::from_i32(from_state),
        SessionState::from_i32(to_state),
    ) else {
        return false;
    };

    matches!(
        (from, to),
        (
            SessionState::Unknown,
            SessionState::Verified | SessionState::Staged
        ) | (
            SessionState::Verified,
            SessionState::Staged
                | SessionState::ActivationFailed
                | SessionState::RevertInProgress
        ) | (
            SessionState::Staged,
            SessionState::Activated
                | SessionState::ActivationFailed
                | SessionState::RevertInProgress
        ) | (
            SessionState::Activated,
            SessionState::Success
                | SessionState::ActivationFailed
                | SessionState::RevertInProgress
        ) | (
            SessionState::ActivationFailed,
            SessionState::RevertInProgress
        ) | (
            SessionState::RevertInProgress,
            SessionState::Reverted | SessionState::RevertFailed
        )
    )
}

/// C FFI entry point for [`write_file_atomic`].
///
/// # Safety
/// - `path_ptr` must be non-null and valid for reads of `path_len` bytes.
/// - If `data_len > 0`, `data_ptr` must be non-null and valid for reads of
///   `data_len` bytes. If `data_len == 0`, `data_ptr` may be null.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_write_file_atomic(
    path_ptr: *const u8,
    path_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    mode: u32,
) -> i32 {
    if path_ptr.is_null() || path_len == 0 || path_len > isize::MAX as usize {
        return ERR_EINVAL;
    }
    if data_len > isize::MAX as usize || (data_len > 0 && data_ptr.is_null()) {
        return ERR_EINVAL;
    }

    // SAFETY: Caller guarantees `path_ptr` is readable for `path_len` bytes,
    // and we verified it is non-null, non-empty, and within `isize::MAX`.
    let path_bytes = unsafe { slice::from_raw_parts(path_ptr, path_len) };
    if path_bytes.contains(&0) {
        return ERR_EINVAL;
    }

    let data = if data_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `data_ptr` is readable for `data_len` bytes,
        // and we verified it is non-null and within `isize::MAX`.
        unsafe { slice::from_raw_parts(data_ptr, data_len) }
    };

    let path = Path::new(OsStr::from_bytes(path_bytes));
    write_file_atomic(path, data, mode)
}

/// C FFI entry point for [`validate_session_transition`].
///
/// # Safety
/// This function performs no pointer dereferences and is safe to call from C
/// with any `i32` values.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_validate_session_transition(
    from_state: i32,
    to_state: i32,
) -> bool {
    validate_session_transition(from_state, to_state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let pid = process::id();
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!("apexd_rs_{label}_{pid}_{seq}"));
            fs::create_dir_all(&path).expect("failed to create test temp dir");
            Self { path }
        }

        fn join(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_write_file_atomic_create_and_overwrite() {
        let dir = TestDir::new("atomic_overwrite");
        let target = dir.join("apex-info-list.xml");

        let v1 = b"<apex-info-list><apex-info moduleName=\"com.android.art\" /></apex-info-list>";
        assert_eq!(write_file_atomic(&target, v1, 0o644), 0);
        assert_eq!(fs::read(&target).unwrap(), v1);

        let v2 = b"<apex-info-list><apex-info moduleName=\"com.android.art\" versionCode=\"2\" /></apex-info-list>";
        assert_eq!(write_file_atomic(&target, v2, 0o644), 0);
        assert_eq!(fs::read(&target).unwrap(), v2);

        // Ensure no leftover `.tmp.*` sibling files remain in the directory.
        let entries: Vec<PathBuf> = fs::read_dir(&dir.path)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(entries, vec![target]);
    }

    #[test]
    fn test_write_file_atomic_permissions() {
        let dir = TestDir::new("permissions");

        let p_600 = dir.join("session_state");
        assert_eq!(write_file_atomic(&p_600, b"state=STAGED", 0o600), 0);
        let mode_600 = fs::metadata(&p_600).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_600, 0o600);

        let p_640 = dir.join("info.xml");
        // Verify upper non-permission bits are masked off (`mode & 0o777`).
        assert_eq!(write_file_atomic(&p_640, b"<xml/>", 0o107640), 0);
        let mode_640 = fs::metadata(&p_640).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_640, 0o640);
    }

    #[test]
    fn test_write_file_atomic_errors_and_empty_payload() {
        let dir = TestDir::new("errors");

        // Empty path / directory-only path rejected with -EINVAL.
        assert_eq!(write_file_atomic(Path::new(""), b"x", 0o644), ERR_EINVAL);
        assert_eq!(write_file_atomic(Path::new("/"), b"x", 0o644), ERR_EINVAL);

        // Missing parent directory returns negative errno and leaves no artifacts.
        let missing = dir.join("does_not_exist").join("state");
        assert!(write_file_atomic(&missing, b"abc", 0o644) < 0);
        assert!(!missing.exists());

        // Empty payload is valid and creates a 0-byte file.
        let empty = dir.join("empty_state");
        assert_eq!(write_file_atomic(&empty, b"", 0o644), 0);
        assert_eq!(fs::read(&empty).unwrap(), b"");
    }

    #[test]
    fn test_ffi_write_file_atomic() {
        let dir = TestDir::new("ffi_write");
        let target = dir.join("ffi_state.pb");
        let path_bytes = target.as_os_str().as_bytes();
        let payload = b"proto-session-bytes";

        // SAFETY: Both slices are valid for their respective lengths.
        let rc = unsafe {
            apexd_rs_write_file_atomic(
                path_bytes.as_ptr(),
                path_bytes.len(),
                payload.as_ptr(),
                payload.len(),
                0o644,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(fs::read(&target).unwrap(), payload);

        // Null `data_ptr` with `data_len == 0` is permitted.
        // SAFETY: `path_bytes` is valid; `data_len == 0` does not dereference `data_ptr`.
        let rc_empty = unsafe {
            apexd_rs_write_file_atomic(
                path_bytes.as_ptr(),
                path_bytes.len(),
                std::ptr::null(),
                0,
                0o600,
            )
        };
        assert_eq!(rc_empty, 0);
        assert_eq!(fs::read(&target).unwrap(), b"");

        // Null `path_ptr` or non-zero `data_len` with null `data_ptr` must fail cleanly.
        // SAFETY: Null pointer checks happen before any dereference.
        unsafe {
            assert_eq!(
                apexd_rs_write_file_atomic(std::ptr::null(), 5, payload.as_ptr(), payload.len(), 0o644),
                ERR_EINVAL
            );
            assert_eq!(
                apexd_rs_write_file_atomic(path_bytes.as_ptr(), path_bytes.len(), std::ptr::null(), 4, 0o644),
                ERR_EINVAL
            );
            let nul_path = b"/tmp/bad\0path";
            assert_eq!(
                apexd_rs_write_file_atomic(nul_path.as_ptr(), nul_path.len(), payload.as_ptr(), payload.len(), 0o644),
                ERR_EINVAL
            );
        }
    }

    #[test]
    fn test_validate_session_transition_valid() {
        // Standard OTA happy path: UNKNOWN -> VERIFIED -> STAGED -> ACTIVATED -> SUCCESS
        assert!(validate_session_transition(0, 2));
        assert!(validate_session_transition(2, 1));
        assert!(validate_session_transition(1, 3));
        assert!(validate_session_transition(3, 5));

        // Direct staging & rollback paths
        assert!(validate_session_transition(0, 1));
        assert!(validate_session_transition(1, 4));
        assert!(validate_session_transition(2, 4));
        assert!(validate_session_transition(3, 4));
        assert!(validate_session_transition(1, 6));
        assert!(validate_session_transition(2, 6));
        assert!(validate_session_transition(3, 6));
        assert!(validate_session_transition(4, 6));
        assert!(validate_session_transition(6, 7));
        assert!(validate_session_transition(6, 8));

        // FFI parity check
        // SAFETY: Pure value function with no pointer dereferences.
        unsafe {
            assert!(apexd_rs_validate_session_transition(0, 2));
            assert!(apexd_rs_validate_session_transition(3, 5));
            assert!(apexd_rs_validate_session_transition(6, 7));
        }
    }

    #[test]
    fn test_validate_session_transition_invalid() {
        // Illegal forward/backward jumps
        assert!(!validate_session_transition(0, 3)); // UNKNOWN -> ACTIVATED
        assert!(!validate_session_transition(0, 5)); // UNKNOWN -> SUCCESS
        assert!(!validate_session_transition(2, 3)); // VERIFIED -> ACTIVATED (skipped STAGED)
        assert!(!validate_session_transition(2, 5)); // VERIFIED -> SUCCESS
        assert!(!validate_session_transition(1, 5)); // STAGED -> SUCCESS (skipped ACTIVATED)
        assert!(!validate_session_transition(1, 7)); // STAGED -> REVERTED (skipped REVERT_IN_PROGRESS)
        assert!(!validate_session_transition(3, 1)); // ACTIVATED -> STAGED (backward)
        assert!(!validate_session_transition(3, 7)); // ACTIVATED -> REVERTED (skipped REVERT_IN_PROGRESS)
        assert!(!validate_session_transition(4, 5)); // ACTIVATION_FAILED -> SUCCESS
        assert!(!validate_session_transition(6, 5)); // REVERT_IN_PROGRESS -> SUCCESS

        // Self-transitions must be rejected
        for s in 0..=8 {
            assert!(!validate_session_transition(s, s));
        }

        // Terminal states (SUCCESS=5, REVERTED=7, REVERT_FAILED=8) have no outgoing edges
        for terminal in [5, 7, 8] {
            for target in 0..=8 {
                assert!(!validate_session_transition(terminal, target));
            }
        }

        // Out-of-range discriminators
        assert!(!validate_session_transition(-1, 1));
        assert!(!validate_session_transition(0, 9));
        assert!(!validate_session_transition(i32::MIN, i32::MAX));

        // FFI parity check
        // SAFETY: Pure value function with no pointer dereferences.
        unsafe {
            assert!(!apexd_rs_validate_session_transition(0, 5));
            assert!(!apexd_rs_validate_session_transition(5, 6));
            assert!(!apexd_rs_validate_session_transition(99, 1));
        }
    }
}
