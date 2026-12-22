//! Direct bionic system property FFI (`__system_property_*`) with a safe
//! thread-safe in-memory + environment fallback for host `cargo test`.
//!
//! Zero external crate dependencies.

use std::time::Duration;

use crate::constants::ApexResult;

#[cfg(target_os = "android")]
mod platform {
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int, c_long};
    use std::ptr;
    use std::time::{Duration, Instant};

    use crate::constants::{ApexError, ApexResult};

    /// `PROP_VALUE_MAX` from bionic `<sys/system_properties.h>`.
    const PROP_VALUE_MAX: usize = 92;
    const ETIMEDOUT: i32 = 110;

    #[repr(C)]
    struct PropInfo {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct Timespec {
        tv_sec: c_long,
        tv_nsec: c_long,
    }

    extern "C" {
        fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
        fn __system_property_set(name: *const c_char, value: *const c_char) -> c_int;
        fn __system_property_find(name: *const c_char) -> *const PropInfo;
        fn __system_property_wait(
            pi: *const PropInfo,
            old_serial: u32,
            new_serial_ptr: *mut u32,
            relative_timeout: *const Timespec,
        ) -> bool;
    }

    pub fn get_prop(name: &str) -> String {
        let Ok(c_name) = CString::new(name) else {
            return String::new();
        };
        let mut buf = [0u8; PROP_VALUE_MAX];
        let len = unsafe {
            __system_property_get(c_name.as_ptr(), buf.as_mut_ptr().cast::<c_char>())
        };
        if len <= 0 {
            return String::new();
        }
        let n = (len as usize).min(PROP_VALUE_MAX - 1);
        buf[n] = 0;
        let c_str = unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) };
        c_str.to_string_lossy().into_owned()
    }

    pub fn set_prop(name: &str, value: &str) -> ApexResult<()> {
        let c_name = CString::new(name)
            .map_err(|_| ApexError::new(format!("property name contains NUL: {name:?}")))?;
        let c_val = CString::new(value)
            .map_err(|_| ApexError::new(format!("property value contains NUL for {name}")))?;
        let rc = unsafe { __system_property_set(c_name.as_ptr(), c_val.as_ptr()) };
        if rc != 0 {
            return Err(ApexError::last_os(&format!(
                "__system_property_set({name}, {value}) failed"
            )));
        }
        Ok(())
    }

    pub fn wait_for_prop(
        name: &str,
        expected: &str,
        timeout: Option<Duration>,
    ) -> ApexResult<()> {
        let c_name = CString::new(name)
            .map_err(|_| ApexError::new(format!("property name contains NUL: {name:?}")))?;
        let deadline = timeout.map(|d| Instant::now() + d);

        let mut prev_pi: *const PropInfo = ptr::null();
        let mut serial: u32 = 0;

        loop {
            if get_prop(name) == expected {
                return Ok(());
            }

            let pi = unsafe { __system_property_find(c_name.as_ptr()) };
            if pi != prev_pi {
                prev_pi = pi;
                serial = 0;
                if !pi.is_null() && get_prop(name) == expected {
                    return Ok(());
                }
            }

            let ts_storage: Option<Timespec> = match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(ApexError::with_errno(
                            format!("timed out waiting for property {name} == {expected}"),
                            ETIMEDOUT,
                        ));
                    }
                    let rem = dl.duration_since(now);
                    Some(Timespec {
                        tv_sec: rem.as_secs() as c_long,
                        tv_nsec: rem.subsec_nanos() as c_long,
                    })
                }
                None => None,
            };

            let ts_ptr = match &ts_storage {
                Some(ts) => ts as *const Timespec,
                None => ptr::null(),
            };

            let mut new_serial: u32 = serial;
            let updated =
                unsafe { __system_property_wait(pi, serial, &mut new_serial, ts_ptr) };
            if !updated {
                if get_prop(name) == expected {
                    return Ok(());
                }
                return Err(ApexError::with_errno(
                    format!("timed out waiting for property {name} == {expected}"),
                    ETIMEDOUT,
                ));
            }
            serial = new_serial;
        }
    }
}

#[cfg(not(target_os = "android"))]
mod platform {
    use std::collections::HashMap;
    use std::sync::{Condvar, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use crate::constants::{ApexError, ApexResult};

    const ETIMEDOUT: i32 = 110;

    struct MockPropStore {
        map: Mutex<HashMap<String, String>>,
        cv: Condvar,
    }

    fn store() -> &'static MockPropStore {
        static STORE: OnceLock<MockPropStore> = OnceLock::new();
        STORE.get_or_init(|| MockPropStore {
            map: Mutex::new(HashMap::new()),
            cv: Condvar::new(),
        })
    }

    fn env_key_for(name: &str) -> String {
        let mut key = String::with_capacity(11 + name.len());
        key.push_str("APEXD_PROP_");
        for ch in name.chars() {
            if ch.is_ascii_alphanumeric() {
                key.push(ch.to_ascii_uppercase());
            } else {
                key.push('_');
            }
        }
        key
    }

    pub fn get_prop(name: &str) -> String {
        if let Ok(guard) = store().map.lock() {
            if let Some(v) = guard.get(name) {
                return v.clone();
            }
        }
        std::env::var(env_key_for(name)).unwrap_or_default()
    }

    pub fn set_prop(name: &str, value: &str) -> ApexResult<()> {
        if name.contains('\0') {
            return Err(ApexError::new(format!("property name contains NUL: {name:?}")));
        }
        if value.contains('\0') {
            return Err(ApexError::new(format!("property value contains NUL for {name}")));
        }
        let s = store();
        let mut guard = s
            .map
            .lock()
            .map_err(|_| ApexError::new("mock property store lock poisoned"))?;
        guard.insert(name.to_string(), value.to_string());
        s.cv.notify_all();
        Ok(())
    }

    pub fn wait_for_prop(
        name: &str,
        expected: &str,
        timeout: Option<Duration>,
    ) -> ApexResult<()> {
        let s = store();
        let deadline = timeout.map(|d| Instant::now() + d);
        let mut guard = s
            .map
            .lock()
            .map_err(|_| ApexError::new("mock property store lock poisoned"))?;

        loop {
            let current = guard
                .get(name)
                .cloned()
                .or_else(|| std::env::var(env_key_for(name)).ok())
                .unwrap_or_default();
            if current == expected {
                return Ok(());
            }

            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(ApexError::with_errno(
                            format!("timed out waiting for property {name} == {expected}"),
                            ETIMEDOUT,
                        ));
                    }
                    let (g, wait_res) = s
                        .cv
                        .wait_timeout(guard, dl.duration_since(now))
                        .map_err(|_| ApexError::new("mock property store lock poisoned"))?;
                    guard = g;
                    if wait_res.timed_out() {
                        let cur = guard.get(name).map(String::as_str).unwrap_or("");
                        if cur == expected {
                            return Ok(());
                        }
                        return Err(ApexError::with_errno(
                            format!("timed out waiting for property {name} == {expected}"),
                            ETIMEDOUT,
                        ));
                    }
                }
                None => {
                    guard = s
                        .cv
                        .wait(guard)
                        .map_err(|_| ApexError::new("mock property store lock poisoned"))?;
                }
            }
        }
    }
}

/// Reads an Android system property, returning an empty string if unset.
pub fn get_prop(name: &str) -> String {
    platform::get_prop(name)
}

/// Reads a boolean system property using AOSP `android::base::GetBoolProperty`
/// parsing rules (`1/y/yes/on/true` -> `true`, `0/n/no/off/false` -> `false`).
pub fn get_bool_prop(name: &str, default: bool) -> bool {
    match get_prop(name).as_str() {
        "1" | "y" | "yes" | "on" | "true" => true,
        "0" | "n" | "no" | "off" | "false" => false,
        _ => default,
    }
}

/// Reads a signed 64-bit integer system property, returning `default` if unset
/// or unparseable.
pub fn get_i64_prop(name: &str, default: i64) -> i64 {
    let raw = get_prop(name);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return default;
    }
    trimmed.parse::<i64>().unwrap_or(default)
}

/// Sets an Android system property.
pub fn set_prop(name: &str, value: &str) -> ApexResult<()> {
    platform::set_prop(name, value)
}

/// Blocks until system property `name` equals `expected`, or until `timeout`
/// elapses (`None` waits indefinitely).
pub fn wait_for_prop(name: &str, expected: &str, timeout: Option<Duration>) -> ApexResult<()> {
    platform::wait_for_prop(name, expected, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_set_and_typed_props() {
        set_prop("test.apexd.str", "ready").unwrap();
        assert_eq!(get_prop("test.apexd.str"), "ready");

        set_prop("test.apexd.bool_t", "true").unwrap();
        assert!(get_bool_prop("test.apexd.bool_t", false));
        set_prop("test.apexd.bool_f", "0").unwrap();
        assert!(!get_bool_prop("test.apexd.bool_f", true));
        assert!(get_bool_prop("test.apexd.bool_missing", true));

        set_prop("test.apexd.i64", "42").unwrap();
        assert_eq!(get_i64_prop("test.apexd.i64", -1), 42);
        assert_eq!(get_i64_prop("test.apexd.i64_missing", -7), -7);
    }

    #[test]
    fn wait_for_prop_succeeds_and_times_out() {
        let key = "test.apexd.wait_prop";
        set_prop(key, "starting").unwrap();

        let err = wait_for_prop(key, "ready", Some(Duration::from_millis(15))).unwrap_err();
        assert_eq!(err.errno, 110);

        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            set_prop(key, "ready").unwrap();
        });
        wait_for_prop(key, "ready", Some(Duration::from_secs(1))).unwrap();
        handle.join().unwrap();
    }
}
