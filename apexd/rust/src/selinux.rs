//! Direct `libselinux` FFI bindings and RAII `fscreate` context guard for
//! pure-Rust `apexd`.
//!
//! Zero external crate dependencies.

use crate::constants::ApexResult;

#[cfg(target_os = "android")]
mod platform {
    use std::ffi::{CStr, CString};
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::raw::{c_char, c_int, c_uint};
    use std::ptr;

    use crate::constants::{ApexError, ApexResult};

    /// `SELINUX_ANDROID_RESTORECON_RECURSE` from `<selinux/android.h>`.
    const SELINUX_ANDROID_RESTORECON_RECURSE: c_uint = 4;
    const PROC_FSCREATE_PATH: &str = "/proc/self/attr/fscreate";

    extern "C" {
        fn selinux_android_restorecon(file: *const c_char, flags: c_uint) -> c_int;
        fn getfilecon(path: *const c_char, con: *mut *mut c_char) -> c_int;
        fn freecon(con: *mut c_char);
        fn setfscreatecon(context: *const c_char) -> c_int;
    }

    pub fn restorecon(path: &str, recursive: bool) -> ApexResult<()> {
        let c_path = CString::new(path)
            .map_err(|_| ApexError::new(format!("restorecon path contains NUL: {path:?}")))?;
        let flags: c_uint = if recursive {
            SELINUX_ANDROID_RESTORECON_RECURSE
        } else {
            0
        };
        let rc = unsafe { selinux_android_restorecon(c_path.as_ptr(), flags) };
        if rc < 0 {
            return Err(ApexError::last_os(&format!(
                "selinux_android_restorecon({path}) failed"
            )));
        }
        Ok(())
    }

    pub fn get_file_con(path: &str) -> ApexResult<String> {
        let c_path = CString::new(path)
            .map_err(|_| ApexError::new(format!("getfilecon path contains NUL: {path:?}")))?;
        let mut con_ptr: *mut c_char = ptr::null_mut();
        let rc = unsafe { getfilecon(c_path.as_ptr(), &mut con_ptr) };
        if rc < 0 || con_ptr.is_null() {
            return Err(ApexError::last_os(&format!("getfilecon({path}) failed")));
        }
        let result = unsafe { CStr::from_ptr(con_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { freecon(con_ptr) };
        Ok(result)
    }

    fn write_proc_fscreate(ctx: Option<&str>) -> ApexResult<()> {
        let mut file = OpenOptions::new().write(true).open(PROC_FSCREATE_PATH)?;
        match ctx {
            Some(c) => {
                let mut bytes = Vec::with_capacity(c.len() + 1);
                bytes.extend_from_slice(c.as_bytes());
                bytes.push(0);
                file.write_all(&bytes)?;
            }
            None => {
                // Issuing a 0-byte write() to `/proc/self/attr/fscreate` clears fscreate.
                let _ = file.write(&[])?;
            }
        }
        Ok(())
    }

    pub fn set_fscreate_con(ctx: Option<&str>) -> ApexResult<()> {
        let rc = match ctx {
            Some(s) => {
                let c_ctx = CString::new(s).map_err(|_| {
                    ApexError::new(format!("SELinux context contains NUL: {s:?}"))
                })?;
                unsafe { setfscreatecon(c_ctx.as_ptr()) }
            }
            None => unsafe { setfscreatecon(ptr::null()) },
        };

        if rc == 0 {
            return Ok(());
        }

        let err = ApexError::last_os("setfscreatecon failed");
        // Fallback to `/proc/self/attr/fscreate` if libselinux reports an error.
        if write_proc_fscreate(ctx).is_ok() {
            return Ok(());
        }
        Err(err)
    }
}

#[cfg(not(target_os = "android"))]
mod platform {
    use std::cell::RefCell;

    use crate::constants::{ApexError, ApexResult};

    thread_local! {
        static MOCK_FSCREATE_CON: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    pub fn restorecon(path: &str, _recursive: bool) -> ApexResult<()> {
        if path.contains('\0') {
            return Err(ApexError::new(format!(
                "restorecon path contains NUL: {path:?}"
            )));
        }
        Ok(())
    }

    pub fn get_file_con(path: &str) -> ApexResult<String> {
        if path.contains('\0') {
            return Err(ApexError::new(format!(
                "getfilecon path contains NUL: {path:?}"
            )));
        }
        Ok("u:object_r:unlabeled:s0".to_string())
    }

    pub fn set_fscreate_con(ctx: Option<&str>) -> ApexResult<()> {
        if let Some(s) = ctx {
            if s.contains('\0') {
                return Err(ApexError::new(format!(
                    "SELinux context contains NUL: {s:?}"
                )));
            }
        }
        MOCK_FSCREATE_CON.with(|cell| {
            *cell.borrow_mut() = ctx.map(ToOwned::to_owned);
        });
        Ok(())
    }

    #[cfg(test)]
    pub fn current_mock_fscreate_con() -> Option<String> {
        MOCK_FSCREATE_CON.with(|cell| cell.borrow().clone())
    }
}

/// Restores the SELinux security context on `path` (recursively when
/// `recursive == true`).
pub fn restorecon(path: &str, recursive: bool) -> ApexResult<()> {
    platform::restorecon(path, recursive)
}

/// Reads the current SELinux security context of `path`.
pub fn get_file_con(path: &str) -> ApexResult<String> {
    platform::get_file_con(path)
}

/// Sets (`Some(ctx)`) or clears (`None`) the thread's SELinux `fscreate`
/// context used for newly created filesystem objects.
pub fn set_fscreate_con(ctx: Option<&str>) -> ApexResult<()> {
    platform::set_fscreate_con(ctx)
}

/// RAII guard that sets the thread's SELinux `fscreate` context on creation
/// and resets it to `None` when dropped.
pub struct FsCreateGuard {
    active: bool,
}

impl FsCreateGuard {
    /// Sets the thread's `fscreate` context to `ctx` and returns a guard that
    /// clears it on `Drop`.
    pub fn new(ctx: &str) -> ApexResult<Self> {
        set_fscreate_con(Some(ctx))?;
        Ok(Self { active: true })
    }

    /// Explicitly clears the `fscreate` context and returns any error instead
    /// of silently ignoring it in `Drop`.
    pub fn reset(mut self) -> ApexResult<()> {
        self.active = false;
        set_fscreate_con(None)
    }
}

impl Drop for FsCreateGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = set_fscreate_con(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restorecon_and_getfilecon_host_smoke() {
        restorecon("/apex", true).unwrap();
        restorecon("/apex/apex-info-list.xml", false).unwrap();
        let con = get_file_con("/apex").unwrap();
        assert!(!con.is_empty());
        assert!(restorecon("bad\0path", false).is_err());
    }

    #[test]
    fn fscreate_guard_sets_and_resets_on_drop() {
        assert_eq!(platform::current_mock_fscreate_con(), None);
        {
            let _guard = FsCreateGuard::new("u:object_r:staging_data_file:s0").unwrap();
            assert_eq!(
                platform::current_mock_fscreate_con().as_deref(),
                Some("u:object_r:staging_data_file:s0")
            );
        }
        assert_eq!(platform::current_mock_fscreate_con(), None);
    }

    #[test]
    fn fscreate_guard_explicit_reset() {
        let guard = FsCreateGuard::new("u:object_r:apex_data_file:s0").unwrap();
        assert_eq!(
            platform::current_mock_fscreate_con().as_deref(),
            Some("u:object_r:apex_data_file:s0")
        );
        guard.reset().unwrap();
        assert_eq!(platform::current_mock_fscreate_con(), None);
    }
}
