//! Filesystem checkpoint interface (`vold` Binder + `/metadata/vold/checkpoint` fallback).
//!
//! Mirrors AOSP `system/apex/apexd/apexd_checkpoint.{h,cpp}` and
//! `system/apex/apexd/apexd_checkpoint_vold.{h,cpp}`.
//!
//! Transaction codes are derived directly from `system/vold/binder/android/os/IVold.aidl`
//! (`FIRST_CALL_TRANSACTION = 1`, interface descriptor `"android.os.IVold"`).
//! Zero external crates (`std` + `core` only).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use crate::constants::{
    ApexError, ApexResult, METADATA_VOLD_CHECKPOINT, log_error, log_info, log_warn,
};

/// `IVold` AIDL interface descriptor.
#[allow(dead_code)]
const IVOLD_DESCRIPTOR: &[u8] = b"android.os.IVold\0";

/// `vold` service manager registration name.
#[allow(dead_code)]
const VOLD_SERVICE_NAME: &[u8] = b"vold\0";

// Exact `IVold.aidl` transaction codes (`IBinder::FIRST_CALL_TRANSACTION = 1`).
// Verified against `system/vold/binder/android/os/IVold.aidl`:
//   53: void startCheckpoint(int retry)
//   54: boolean needsCheckpoint()
//   55: boolean needsRollback()
//   57: void abortChanges(in @utf8InCpp String device, boolean retry)
//   64: boolean supportsCheckpoint()
#[allow(dead_code)]
const TX_START_CHECKPOINT: u32 = 53;
#[allow(dead_code)]
const TX_NEEDS_CHECKPOINT: u32 = 54;
#[allow(dead_code)]
const TX_NEEDS_ROLLBACK: u32 = 55;
#[allow(dead_code)]
const TX_ABORT_CHANGES: u32 = 57;
#[allow(dead_code)]
const TX_SUPPORTS_CHECKPOINT: u32 = 64;

#[inline]
#[allow(dead_code)]
fn io_err(msg: impl Into<String>) -> ApexError {
    io::Error::new(io::ErrorKind::Other, msg.into()).into()
}

#[cfg(target_os = "android")]
mod binder_vold {
    use super::*;
    use crate::binder_ffi::{
        AIBinder, AIBinder_Class, AIBinder_Class_define, AIBinder_decStrong, AParcel,
        AParcel_readBool, AParcel_readInt32, AParcel_writeBool, AParcel_writeInt32,
        AParcel_writeString,
    };
    use core::ffi::{c_char, c_void};
    use core::ptr;
    use std::ffi::CString;
    use std::sync::OnceLock;

    const STATUS_OK: i32 = 0;
    const EX_NONE: i32 = 0;

    extern "C" {
        fn AServiceManager_checkService(instance: *const c_char) -> *mut AIBinder;
        fn AIBinder_associateClass(binder: *mut AIBinder, clazz: *const AIBinder_Class) -> bool;
        fn AIBinder_prepareTransaction(
            binder: *mut AIBinder,
            in_parcel: *mut *mut AParcel,
        ) -> i32;
        fn AIBinder_transact(
            binder: *mut AIBinder,
            code: u32,
            in_parcel: *mut *mut AParcel,
            out_parcel: *mut *mut AParcel,
            flags: u32,
        ) -> i32;
        fn AParcel_delete(parcel: *mut AParcel);
    }

    unsafe extern "C" fn noop_on_create(_args: *mut c_void) -> *mut c_void {
        ptr::null_mut()
    }
    unsafe extern "C" fn noop_on_destroy(_user_data: *mut c_void) {}
    unsafe extern "C" fn noop_on_transact(
        _binder: *mut AIBinder,
        _code: u32,
        _in_p: *const AParcel,
        _out_p: *mut AParcel,
    ) -> i32 {
        -38 // -ENOSYS (proxy-only class)
    }

    struct SyncClass(*const AIBinder_Class);
    unsafe impl Send for SyncClass {}
    unsafe impl Sync for SyncClass {}

    fn ivold_class() -> *const AIBinder_Class {
        static CLASS: OnceLock<SyncClass> = OnceLock::new();
        CLASS
            .get_or_init(|| {
                let clazz = unsafe {
                    AIBinder_Class_define(
                        IVOLD_DESCRIPTOR.as_ptr() as *const c_char,
                        Some(noop_on_create),
                        Some(noop_on_destroy),
                        Some(noop_on_transact),
                    )
                };
                SyncClass(clazz)
            })
            .0
    }

    struct BinderGuard(*mut AIBinder);

    impl Drop for BinderGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { AIBinder_decStrong(self.0) };
            }
        }
    }

    struct ParcelGuard(*mut AParcel);

    impl Drop for ParcelGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { AParcel_delete(self.0) };
            }
        }
    }

    /// Acquires a non-blocking handle to the `vold` Binder service if available.
    fn get_vold_binder() -> Option<BinderGuard> {
        let raw = unsafe { AServiceManager_checkService(VOLD_SERVICE_NAME.as_ptr() as *const c_char) };
        if raw.is_null() {
            return None;
        }
        let guard = BinderGuard(raw);
        let clazz = ivold_class();
        if !clazz.is_null() {
            let _ = unsafe { AIBinder_associateClass(guard.0, clazz) };
        }
        Some(guard)
    }

    fn transact_bool(code: u32, op_name: &str) -> Option<ApexResult<bool>> {
        let binder = get_vold_binder()?;
        let mut in_parcel: *mut AParcel = ptr::null_mut();
        let mut out_parcel: *mut AParcel = ptr::null_mut();

        let status = unsafe { AIBinder_prepareTransaction(binder.0, &mut in_parcel) };
        if status != STATUS_OK {
            return Some(Err(io_err(format!(
                "IVold::{op_name} prepareTransaction failed: {status}"
            ))));
        }

        let status = unsafe {
            AIBinder_transact(binder.0, code, &mut in_parcel, &mut out_parcel, 0)
        };
        let _in_guard = ParcelGuard(in_parcel);
        let out_guard = ParcelGuard(out_parcel);

        if status != STATUS_OK {
            return Some(Err(io_err(format!(
                "IVold::{op_name} transact failed: {status}"
            ))));
        }
        if out_guard.0.is_null() {
            return Some(Err(io_err(format!(
                "IVold::{op_name} returned null reply parcel"
            ))));
        }

        let mut ex_code: i32 = -1;
        let st_ex = unsafe { AParcel_readInt32(out_guard.0, &mut ex_code) };
        if st_ex != STATUS_OK || ex_code != EX_NONE {
            return Some(Err(io_err(format!(
                "IVold::{op_name} binder exception: status={st_ex} ex={ex_code}"
            ))));
        }

        let mut result = false;
        let st_val = unsafe { AParcel_readBool(out_guard.0, &mut result) };
        if st_val != STATUS_OK {
            return Some(Err(io_err(format!(
                "IVold::{op_name} readBool failed: {st_val}"
            ))));
        }
        Some(Ok(result))
    }

    pub fn supports_checkpoint() -> Option<ApexResult<bool>> {
        transact_bool(TX_SUPPORTS_CHECKPOINT, "supportsCheckpoint")
    }

    pub fn needs_checkpoint() -> Option<ApexResult<bool>> {
        transact_bool(TX_NEEDS_CHECKPOINT, "needsCheckpoint")
    }

    pub fn needs_rollback() -> Option<ApexResult<bool>> {
        transact_bool(TX_NEEDS_ROLLBACK, "needsRollback")
    }

    pub fn start_checkpoint(num_retries: i32) -> Option<ApexResult<()>> {
        let binder = get_vold_binder()?;
        let mut in_parcel: *mut AParcel = ptr::null_mut();
        let mut out_parcel: *mut AParcel = ptr::null_mut();

        let status = unsafe { AIBinder_prepareTransaction(binder.0, &mut in_parcel) };
        if status != STATUS_OK {
            return Some(Err(io_err(format!(
                "IVold::startCheckpoint prepareTransaction failed: {status}"
            ))));
        }

        let st_arg = unsafe { AParcel_writeInt32(in_parcel, num_retries) };
        if st_arg != STATUS_OK {
            let _in_guard = ParcelGuard(in_parcel);
            return Some(Err(io_err(format!(
                "IVold::startCheckpoint writeInt32 failed: {st_arg}"
            ))));
        }

        let status = unsafe {
            AIBinder_transact(
                binder.0,
                TX_START_CHECKPOINT,
                &mut in_parcel,
                &mut out_parcel,
                0,
            )
        };
        let _in_guard = ParcelGuard(in_parcel);
        let out_guard = ParcelGuard(out_parcel);

        if status != STATUS_OK {
            return Some(Err(io_err(format!(
                "IVold::startCheckpoint transact failed: {status}"
            ))));
        }
        if !out_guard.0.is_null() {
            let mut ex_code: i32 = 0;
            let st_ex = unsafe { AParcel_readInt32(out_guard.0, &mut ex_code) };
            if st_ex != STATUS_OK || ex_code != EX_NONE {
                return Some(Err(io_err(format!(
                    "IVold::startCheckpoint binder exception: status={st_ex} ex={ex_code}"
                ))));
            }
        }
        Some(Ok(()))
    }

    pub fn abort_changes(msg: &str, retry: bool) -> Option<ApexResult<()>> {
        let binder = get_vold_binder()?;
        let mut in_parcel: *mut AParcel = ptr::null_mut();
        let mut out_parcel: *mut AParcel = ptr::null_mut();

        let status = unsafe { AIBinder_prepareTransaction(binder.0, &mut in_parcel) };
        if status != STATUS_OK {
            return Some(Err(io_err(format!(
                "IVold::abortChanges prepareTransaction failed: {status}"
            ))));
        }

        let c_msg = match CString::new(msg) {
            Ok(s) => s,
            Err(_) => {
                let _in_guard = ParcelGuard(in_parcel);
                return Some(Err(io_err("IVold::abortChanges msg contains interior NUL")));
            }
        };

        let st_msg = unsafe {
            AParcel_writeString(in_parcel, c_msg.as_ptr(), msg.len() as i32)
        };
        let st_retry = if st_msg == STATUS_OK {
            unsafe { AParcel_writeBool(in_parcel, retry) }
        } else {
            st_msg
        };
        if st_retry != STATUS_OK {
            let _in_guard = ParcelGuard(in_parcel);
            return Some(Err(io_err(format!(
                "IVold::abortChanges parcel write failed: {st_retry}"
            ))));
        }

        let status = unsafe {
            AIBinder_transact(
                binder.0,
                TX_ABORT_CHANGES,
                &mut in_parcel,
                &mut out_parcel,
                0,
            )
        };
        let _in_guard = ParcelGuard(in_parcel);
        let out_guard = ParcelGuard(out_parcel);

        if status != STATUS_OK {
            return Some(Err(io_err(format!(
                "IVold::abortChanges transact failed: {status}"
            ))));
        }
        if !out_guard.0.is_null() {
            let mut ex_code: i32 = 0;
            let st_ex = unsafe { AParcel_readInt32(out_guard.0, &mut ex_code) };
            if st_ex != STATUS_OK || ex_code != EX_NONE {
                return Some(Err(io_err(format!(
                    "IVold::abortChanges binder exception: status={st_ex} ex={ex_code}"
                ))));
            }
        }
        Some(Ok(()))
    }
}

#[cfg(not(target_os = "android"))]
mod binder_vold {
    use super::*;

    #[inline]
    pub fn supports_checkpoint() -> Option<ApexResult<bool>> {
        None
    }

    #[inline]
    pub fn needs_checkpoint() -> Option<ApexResult<bool>> {
        None
    }

    #[inline]
    pub fn needs_rollback() -> Option<ApexResult<bool>> {
        None
    }

    #[inline]
    pub fn start_checkpoint(_num_retries: i32) -> Option<ApexResult<()>> {
        None
    }

    #[inline]
    pub fn abort_changes(_msg: &str, _retry: bool) -> Option<ApexResult<()>> {
        None
    }
}

/// Filesystem checkpoint controller backed by `IVold` Binder IPC with automatic
/// `/metadata/vold/checkpoint` file fallback for `mount_before_data` early boot.
#[derive(Debug, Clone)]
pub struct CheckpointInterface {
    checkpoint_file: String,
}

impl Default for CheckpointInterface {
    fn default() -> Self {
        Self::new()
    }
}

impl CheckpointInterface {
    /// Creates a new `CheckpointInterface` targeting `vold` and `/metadata/vold/checkpoint`.
    #[inline]
    pub fn new() -> Self {
        Self {
            checkpoint_file: METADATA_VOLD_CHECKPOINT.to_string(),
        }
    }

    #[cfg(test)]
    fn with_checkpoint_file(path: impl Into<String>) -> Self {
        Self {
            checkpoint_file: path.into(),
        }
    }

    /// Returns whether the device supports filesystem checkpoints.
    pub fn supports_checkpoint(&self) -> ApexResult<bool> {
        if let Some(res) = binder_vold::supports_checkpoint() {
            return res;
        }
        // Early-boot fallback before vold is registered: presence of checkpoint file
        // indicates checkpointing support on /metadata.
        Ok(Path::new(&self.checkpoint_file).exists())
    }

    /// Returns `true` if the device is currently booted in filesystem checkpoint mode.
    pub fn needs_checkpoint(&self) -> ApexResult<bool> {
        if let Some(res) = binder_vold::needs_checkpoint() {
            return res;
        }
        // Fallback matching `InCheckpointMode()` in `apexd_checkpoint.cpp`.
        let content = match fs::read_to_string(&self.checkpoint_file) {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                log_warn(&format!(
                    "Failed to read checkpoint file {}: {e}",
                    self.checkpoint_file
                ));
                return Ok(false);
            }
        };
        let trimmed = content.trim();
        Ok(!trimmed.is_empty() && trimmed != "0")
    }

    /// Returns `true` if `vold` reports that a filesystem rollback is needed.
    pub fn needs_rollback(&self) -> ApexResult<bool> {
        if let Some(res) = binder_vold::needs_rollback() {
            return res;
        }
        // Without vold running, rollback state cannot be queried via Binder.
        Ok(false)
    }

    /// Starts a filesystem checkpoint with `num_retries` boot attempts.
    pub fn start_checkpoint(&self, num_retries: i32) -> ApexResult<()> {
        if let Some(res) = binder_vold::start_checkpoint(num_retries) {
            return res;
        }

        let path = Path::new(&self.checkpoint_file);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.write_all(num_retries.to_string().as_bytes())?;
        file.sync_all()?;
        log_info(&format!(
            "Wrote fallback checkpoint retry count ({num_retries}) to {}",
            self.checkpoint_file
        ));
        Ok(())
    }

    /// Aborts active filesystem checkpoint changes (triggering rollback on next boot).
    pub fn abort_changes(&self, msg: &str, retry: bool) -> ApexResult<()> {
        if let Some(res) = binder_vold::abort_changes(msg, retry) {
            return res;
        }

        // Fallback matching `AbortChanges()` in `apexd_checkpoint.cpp`.
        let path = Path::new(&self.checkpoint_file);
        if !path.exists() {
            return Ok(());
        }
        let content = fs::read_to_string(path)?;
        if content.trim() == "0" {
            return Ok(());
        }

        log_error(&format!(
            "Aborting checkpoint via fallback file {} (retry={retry}): {msg}",
            self.checkpoint_file
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.write_all(b"0")?;
        file.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_checkpoint_file(tag: &str) -> std::path::PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "apexd_checkpoint_test_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir.join("checkpoint")
    }

    #[test]
    fn test_checkpoint_file_fallback_lifecycle() {
        let cp_file = temp_checkpoint_file("lifecycle");
        let cp = CheckpointInterface::with_checkpoint_file(cp_file.to_str().unwrap());

        assert!(!cp.supports_checkpoint().expect("supports"));
        assert!(!cp.needs_checkpoint().expect("needs"));
        assert!(!cp.needs_rollback().expect("rollback"));

        cp.start_checkpoint(3).expect("start_checkpoint");
        assert!(cp.supports_checkpoint().expect("supports after start"));
        assert!(cp.needs_checkpoint().expect("needs after start"));

        cp.abort_changes("apex activation failed", false)
            .expect("abort_changes");
        assert!(!cp.needs_checkpoint().expect("needs after abort"));

        let _ = fs::remove_dir_all(cp_file.parent().unwrap());
    }
}
