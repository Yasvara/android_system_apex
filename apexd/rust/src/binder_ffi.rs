//! Raw `extern "C"` FFI bindings to bootstrap-safe `libbinder_ndk.so` and safe
//! Rust parcel/status helpers with verified AIDL C++/NDK wire compatibility.
//!
//! Zero external crate dependencies (`std`/`core` only).
//!
//! # Verified AIDL Wire Format (`apex_aidl_interface` / `libbinder`)
//! - **Interface token**: Automatically validated by `ABBinder::onTransact` in
//!   `libbinder_ndk` prior to invoking `AIBinder_Class_onTransact`.
//! - **Status header**: Written first in every reply parcel via
//!   `AParcel_writeStatusHeader`.
//! - **Strings (`@utf8InCpp String`)**: `AParcel_writeString` / `AParcel_readString`
//!   encode/decode UTF-16 length-prefixed strings on the wire, 100% identical to
//!   `Parcel::writeUtf8AsUtf16` / `Parcel::readUtf8FromUtf16` and Java `Parcel`.
//! - **Structured parcelables**:
//!   `[i32 non_null_flag = 1][i32 parcelable_size][fields...]`
//!   where `parcelable_size = end_pos - start_pos` includes the 4-byte size word
//!   itself (verified against generated `ApexInfo.cpp`, `ApexSessionParams.cpp`,
//!   `ApexSessionInfo.cpp`, `ApexInfoList.cpp`, `CompressedApexInfo.cpp`, and
//!   `CompressedApexInfoList.cpp`).
//! - **Parcelable vectors**: `[i32 count]` followed by `count` structured
//!   parcelables (each prefixed with `non_null_flag = 1` and `parcelable_size`).

#![allow(non_camel_case_types, dead_code)]

use std::ffi::{c_char, c_int, c_void, CString};

// ---------------------------------------------------------------------------
// Opaque libbinder_ndk handles
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct AIBinder {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AIBinder_Class {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AParcel {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AStatus {
    _private: [u8; 0],
}

// ---------------------------------------------------------------------------
// Primitive typedefs & constants (from android/binder_status.h & binder_ibinder.h)
// ---------------------------------------------------------------------------

pub type binder_status_t = i32;
pub type binder_exception_t = i32;
pub type transaction_code_t = u32;
pub type binder_flags_t = u32;
pub type uid_t = u32;
pub type pid_t = i32;

pub const FIRST_CALL_TRANSACTION: transaction_code_t = 0x0000_0001;
pub const LAST_CALL_TRANSACTION: transaction_code_t = 0x00ff_ffff;

pub const STATUS_OK: binder_status_t = 0;
pub const STATUS_UNKNOWN_ERROR: binder_status_t = i32::MIN;
pub const STATUS_NO_MEMORY: binder_status_t = -12;
pub const STATUS_INVALID_OPERATION: binder_status_t = -38;
pub const STATUS_BAD_VALUE: binder_status_t = -22;
pub const STATUS_BAD_TYPE: binder_status_t = STATUS_UNKNOWN_ERROR + 1;
pub const STATUS_NAME_NOT_FOUND: binder_status_t = -2;
pub const STATUS_PERMISSION_DENIED: binder_status_t = -1;
pub const STATUS_NO_INIT: binder_status_t = -19;
pub const STATUS_ALREADY_EXISTS: binder_status_t = -17;
pub const STATUS_DEAD_OBJECT: binder_status_t = -32;
pub const STATUS_FAILED_TRANSACTION: binder_status_t = STATUS_UNKNOWN_ERROR + 2;
pub const STATUS_BAD_INDEX: binder_status_t = -75;
pub const STATUS_NOT_ENOUGH_DATA: binder_status_t = -61;
pub const STATUS_WOULD_BLOCK: binder_status_t = -11;
pub const STATUS_TIMED_OUT: binder_status_t = -110;
pub const STATUS_UNKNOWN_TRANSACTION: binder_status_t = -74;
pub const STATUS_FDS_NOT_ALLOWED: binder_status_t = STATUS_UNKNOWN_ERROR + 7;
pub const STATUS_UNEXPECTED_NULL: binder_status_t = STATUS_UNKNOWN_ERROR + 8;

pub const EX_NONE: binder_exception_t = 0;
pub const EX_SECURITY: binder_exception_t = -1;
pub const EX_BAD_PARCELABLE: binder_exception_t = -2;
pub const EX_ILLEGAL_ARGUMENT: binder_exception_t = -3;
pub const EX_NULL_POINTER: binder_exception_t = -4;
pub const EX_ILLEGAL_STATE: binder_exception_t = -5;
pub const EX_NETWORK_MAIN_THREAD: binder_exception_t = -6;
pub const EX_UNSUPPORTED_OPERATION: binder_exception_t = -7;
pub const EX_SERVICE_SPECIFIC: binder_exception_t = -8;
pub const EX_PARCELABLE: binder_exception_t = -9;
pub const EX_TRANSACTION_FAILED: binder_exception_t = -129;

/// AIDL non-null parcelable marker (`Parcel::kNonNullParcelableFlag`).
pub const NON_NULL_PARCELABLE_FLAG: i32 = 1;
/// AIDL null parcelable marker (`Parcel::kNullParcelableFlag`).
pub const NULL_PARCELABLE_FLAG: i32 = 0;

/// Maximum sane array/vector element count accepted from an incoming parcel
/// to guard against malformed or adversarial IPC payloads.
const MAX_PARCEL_ARRAY_LEN: usize = 65_536;

// ---------------------------------------------------------------------------
// Callback function pointer typedefs
// ---------------------------------------------------------------------------

pub type AIBinder_Class_onCreate = Option<unsafe extern "C" fn(args: *mut c_void) -> *mut c_void>;

pub type AIBinder_Class_onDestroy = Option<unsafe extern "C" fn(user_data: *mut c_void)>;

pub type AIBinder_Class_onTransact = Option<
    unsafe extern "C" fn(
        binder: *mut AIBinder,
        code: transaction_code_t,
        in_parcel: *const AParcel,
        out_parcel: *mut AParcel,
    ) -> binder_status_t,
>;

pub type AIBinder_onDump = Option<
    unsafe extern "C" fn(
        binder: *mut AIBinder,
        fd: c_int,
        args: *mut *const c_char,
        num_args: u32,
    ) -> binder_status_t,
>;

pub type AIBinder_handleShellCommand = Option<
    unsafe extern "C" fn(
        binder: *mut AIBinder,
        in_fd: c_int,
        out_fd: c_int,
        err_fd: c_int,
        argv: *mut *const c_char,
        argc: u32,
    ) -> binder_status_t,
>;

pub type AParcel_stringAllocator = Option<
    unsafe extern "C" fn(
        string_data: *mut c_void,
        length: i32,
        buffer: *mut *mut c_char,
    ) -> bool,
>;

pub type AParcel_int32ArrayAllocator = Option<
    unsafe extern "C" fn(
        array_data: *mut c_void,
        length: i32,
        out_buffer: *mut *mut i32,
    ) -> bool,
>;

// ---------------------------------------------------------------------------
// Raw `libbinder_ndk.so` FFI declarations (Android target)
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
extern "C" {
    pub fn AIBinder_Class_define(
        interface_descriptor: *const c_char,
        on_create: AIBinder_Class_onCreate,
        on_destroy: AIBinder_Class_onDestroy,
        on_transact: AIBinder_Class_onTransact,
    ) -> *mut AIBinder_Class;

    pub fn AIBinder_Class_setOnDump(clazz: *mut AIBinder_Class, on_dump: AIBinder_onDump);

    pub fn AIBinder_Class_setHandleShellCommand(
        clazz: *mut AIBinder_Class,
        handle_shell_command: AIBinder_handleShellCommand,
    );

    pub fn AIBinder_new(clazz: *const AIBinder_Class, args: *mut c_void) -> *mut AIBinder;
    pub fn AIBinder_incStrong(binder: *mut AIBinder);
    pub fn AIBinder_decStrong(binder: *mut AIBinder);
    pub fn AIBinder_getUserData(binder: *mut AIBinder) -> *mut c_void;
    pub fn AIBinder_getCallingUid() -> uid_t;
    pub fn AIBinder_getCallingPid() -> pid_t;

    pub fn AServiceManager_registerLazyService(
        binder: *mut AIBinder,
        instance: *const c_char,
    ) -> binder_status_t;
    pub fn AServiceManager_forceLazyServicesPersist(persist: bool);
    pub fn AServiceManager_addService(
        binder: *mut AIBinder,
        instance: *const c_char,
    ) -> binder_exception_t;

    pub fn ABinderProcess_setThreadPoolMaxThreadCount(num_threads: u32) -> bool;
    pub fn ABinderProcess_startThreadPool();
    pub fn ABinderProcess_joinThreadPool();

    pub fn AParcel_getDataPosition(parcel: *const AParcel) -> i32;
    pub fn AParcel_setDataPosition(parcel: *const AParcel, position: i32) -> binder_status_t;

    pub fn AParcel_readInt32(parcel: *const AParcel, value: *mut i32) -> binder_status_t;
    pub fn AParcel_writeInt32(parcel: *mut AParcel, value: i32) -> binder_status_t;

    pub fn AParcel_readInt64(parcel: *const AParcel, value: *mut i64) -> binder_status_t;
    pub fn AParcel_writeInt64(parcel: *mut AParcel, value: i64) -> binder_status_t;

    pub fn AParcel_readBool(parcel: *const AParcel, value: *mut bool) -> binder_status_t;
    pub fn AParcel_writeBool(parcel: *mut AParcel, value: bool) -> binder_status_t;

    pub fn AParcel_readByte(parcel: *const AParcel, value: *mut i8) -> binder_status_t;
    pub fn AParcel_writeByte(parcel: *mut AParcel, value: i8) -> binder_status_t;

    pub fn AParcel_readString(
        parcel: *const AParcel,
        string_data: *mut c_void,
        allocator: AParcel_stringAllocator,
    ) -> binder_status_t;
    pub fn AParcel_writeString(
        parcel: *mut AParcel,
        string: *const c_char,
        length: i32,
    ) -> binder_status_t;

    pub fn AParcel_readInt32Array(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcel_int32ArrayAllocator,
    ) -> binder_status_t;
    pub fn AParcel_writeInt32Array(
        parcel: *mut AParcel,
        array_data: *const i32,
        length: i32,
    ) -> binder_status_t;

    pub fn AParcel_readStatusHeader(
        parcel: *const AParcel,
        status: *mut *mut AStatus,
    ) -> binder_status_t;
    pub fn AParcel_writeStatusHeader(
        parcel: *mut AParcel,
        status: *const AStatus,
    ) -> binder_status_t;

    pub fn AStatus_newOk() -> *mut AStatus;
    pub fn AStatus_fromExceptionCode(exception: binder_exception_t) -> *mut AStatus;
    pub fn AStatus_fromExceptionCodeWithMessage(
        exception: binder_exception_t,
        message: *const c_char,
    ) -> *mut AStatus;
    pub fn AStatus_fromServiceSpecificError(service_specific: i32) -> *mut AStatus;
    pub fn AStatus_fromServiceSpecificErrorWithMessage(
        service_specific: i32,
        message: *const c_char,
    ) -> *mut AStatus;
    pub fn AStatus_fromStatus(status: binder_status_t) -> *mut AStatus;
    pub fn AStatus_isOk(status: *const AStatus) -> bool;
    pub fn AStatus_delete(status: *mut AStatus);
}

// ---------------------------------------------------------------------------
// Host-only mock implementation for `cargo test` without `libbinder_ndk.so`
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "android"))]
#[allow(non_snake_case)]
mod host_mock {
    use super::*;
    use std::cell::Cell;
    use std::ffi::CStr;
    use std::ptr;

    pub struct MockParcel {
        pub buf: Vec<u8>,
        pub pos: Cell<usize>,
    }

    impl MockParcel {
        pub fn new() -> Self {
            Self {
                buf: Vec::new(),
                pos: Cell::new(0),
            }
        }

        fn align4(n: usize) -> usize {
            (n + 3) & !3
        }

        fn write_bytes(&mut self, bytes: &[u8]) {
            let p = self.pos.get();
            let end = p + bytes.len();
            if end > self.buf.len() {
                self.buf.resize(end, 0);
            }
            self.buf[p..end].copy_from_slice(bytes);
            self.pos.set(end);
        }

        fn read_bytes(&self, out: &mut [u8]) -> binder_status_t {
            let p = self.pos.get();
            let end = match p.checked_add(out.len()) {
                Some(e) if e <= self.buf.len() => e,
                _ => return STATUS_NOT_ENOUGH_DATA,
            };
            out.copy_from_slice(&self.buf[p..end]);
            self.pos.set(end);
            STATUS_OK
        }
    }

    pub struct MockStatus {
        pub exception: binder_exception_t,
        pub service_specific: i32,
        pub message: String,
    }

    pub struct MockBinder {
        pub user_data: *mut c_void,
    }

    pub unsafe fn new_mock_parcel() -> *mut AParcel {
        Box::into_raw(Box::new(MockParcel::new())) as *mut AParcel
    }

    pub unsafe fn free_mock_parcel(p: *mut AParcel) {
        if !p.is_null() {
            drop(Box::from_raw(p as *mut MockParcel));
        }
    }

    pub unsafe extern "C" fn AIBinder_Class_define(
        _interface_descriptor: *const c_char,
        _on_create: AIBinder_Class_onCreate,
        _on_destroy: AIBinder_Class_onDestroy,
        _on_transact: AIBinder_Class_onTransact,
    ) -> *mut AIBinder_Class {
        Box::into_raw(Box::new(0u8)) as *mut AIBinder_Class
    }

    pub unsafe extern "C" fn AIBinder_Class_setOnDump(
        _clazz: *mut AIBinder_Class,
        _on_dump: AIBinder_onDump,
    ) {
    }

    pub unsafe extern "C" fn AIBinder_Class_setHandleShellCommand(
        _clazz: *mut AIBinder_Class,
        _handle_shell_command: AIBinder_handleShellCommand,
    ) {
    }

    pub unsafe extern "C" fn AIBinder_new(
        _clazz: *const AIBinder_Class,
        args: *mut c_void,
    ) -> *mut AIBinder {
        Box::into_raw(Box::new(MockBinder { user_data: args })) as *mut AIBinder
    }

    pub unsafe extern "C" fn AIBinder_incStrong(_binder: *mut AIBinder) {}

    pub unsafe extern "C" fn AIBinder_decStrong(binder: *mut AIBinder) {
        if !binder.is_null() {
            drop(Box::from_raw(binder as *mut MockBinder));
        }
    }

    pub unsafe extern "C" fn AIBinder_getUserData(binder: *mut AIBinder) -> *mut c_void {
        if binder.is_null() {
            ptr::null_mut()
        } else {
            (*(binder as *const MockBinder)).user_data
        }
    }

    pub unsafe extern "C" fn AIBinder_getCallingUid() -> uid_t {
        0
    }

    pub unsafe extern "C" fn AIBinder_getCallingPid() -> pid_t {
        1
    }

    pub unsafe extern "C" fn AServiceManager_registerLazyService(
        _binder: *mut AIBinder,
        _instance: *const c_char,
    ) -> binder_status_t {
        STATUS_OK
    }

    pub unsafe extern "C" fn AServiceManager_forceLazyServicesPersist(_persist: bool) {}

    pub unsafe extern "C" fn AServiceManager_addService(
        _binder: *mut AIBinder,
        _instance: *const c_char,
    ) -> binder_exception_t {
        EX_NONE
    }

    pub unsafe extern "C" fn ABinderProcess_setThreadPoolMaxThreadCount(_num_threads: u32) -> bool {
        true
    }

    pub unsafe extern "C" fn ABinderProcess_startThreadPool() {}

    pub unsafe extern "C" fn ABinderProcess_joinThreadPool() {}

    pub unsafe extern "C" fn AParcel_getDataPosition(parcel: *const AParcel) -> i32 {
        (*(parcel as *const MockParcel)).pos.get() as i32
    }

    pub unsafe extern "C" fn AParcel_setDataPosition(
        parcel: *const AParcel,
        position: i32,
    ) -> binder_status_t {
        if position < 0 {
            return STATUS_BAD_VALUE;
        }
        (*(parcel as *const MockParcel)).pos.set(position as usize);
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readInt32(
        parcel: *const AParcel,
        value: *mut i32,
    ) -> binder_status_t {
        let mut b = [0u8; 4];
        let rc = (*(parcel as *const MockParcel)).read_bytes(&mut b);
        if rc == STATUS_OK {
            *value = i32::from_ne_bytes(b);
        }
        rc
    }

    pub unsafe extern "C" fn AParcel_writeInt32(
        parcel: *mut AParcel,
        value: i32,
    ) -> binder_status_t {
        (*(parcel as *mut MockParcel)).write_bytes(&value.to_ne_bytes());
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readInt64(
        parcel: *const AParcel,
        value: *mut i64,
    ) -> binder_status_t {
        let mut b = [0u8; 8];
        let rc = (*(parcel as *const MockParcel)).read_bytes(&mut b);
        if rc == STATUS_OK {
            *value = i64::from_ne_bytes(b);
        }
        rc
    }

    pub unsafe extern "C" fn AParcel_writeInt64(
        parcel: *mut AParcel,
        value: i64,
    ) -> binder_status_t {
        (*(parcel as *mut MockParcel)).write_bytes(&value.to_ne_bytes());
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readBool(
        parcel: *const AParcel,
        value: *mut bool,
    ) -> binder_status_t {
        let mut v = 0i32;
        let rc = AParcel_readInt32(parcel, &mut v);
        if rc == STATUS_OK {
            *value = v != 0;
        }
        rc
    }

    pub unsafe extern "C" fn AParcel_writeBool(
        parcel: *mut AParcel,
        value: bool,
    ) -> binder_status_t {
        AParcel_writeInt32(parcel, if value { 1 } else { 0 })
    }

    pub unsafe extern "C" fn AParcel_readByte(
        parcel: *const AParcel,
        value: *mut i8,
    ) -> binder_status_t {
        let mut v = 0i32;
        let rc = AParcel_readInt32(parcel, &mut v);
        if rc == STATUS_OK {
            *value = v as i8;
        }
        rc
    }

    pub unsafe extern "C" fn AParcel_writeByte(
        parcel: *mut AParcel,
        value: i8,
    ) -> binder_status_t {
        AParcel_writeInt32(parcel, value as i32)
    }

    pub unsafe extern "C" fn AParcel_writeString(
        parcel: *mut AParcel,
        string: *const c_char,
        length: i32,
    ) -> binder_status_t {
        if string.is_null() {
            if length != -1 {
                return STATUS_BAD_VALUE;
            }
            return AParcel_writeInt32(parcel, -1);
        }
        if length < 0 {
            return STATUS_BAD_VALUE;
        }
        let slice = std::slice::from_raw_parts(string as *const u8, length as usize);
        let s = String::from_utf8_lossy(slice);
        let utf16: Vec<u16> = s.encode_utf16().collect();
        let rc = AParcel_writeInt32(parcel, utf16.len() as i32);
        if rc != STATUS_OK {
            return rc;
        }
        let mut raw = Vec::with_capacity(MockParcel::align4((utf16.len() + 1) * 2));
        for cu in utf16 {
            raw.extend_from_slice(&cu.to_ne_bytes());
        }
        raw.extend_from_slice(&0u16.to_ne_bytes());
        while raw.len() % 4 != 0 {
            raw.push(0);
        }
        (*(parcel as *mut MockParcel)).write_bytes(&raw);
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readString(
        parcel: *const AParcel,
        string_data: *mut c_void,
        allocator: AParcel_stringAllocator,
    ) -> binder_status_t {
        let Some(alloc_fn) = allocator else {
            return STATUS_BAD_VALUE;
        };
        let mut len16 = 0i32;
        let rc = AParcel_readInt32(parcel, &mut len16);
        if rc != STATUS_OK {
            return rc;
        }
        if len16 < 0 {
            return if alloc_fn(string_data, -1, ptr::null_mut()) {
                STATUS_OK
            } else {
                STATUS_UNEXPECTED_NULL
            };
        }
        let byte_len = MockParcel::align4((len16 as usize + 1) * 2);
        let mut raw = vec![0u8; byte_len];
        let rc = (*(parcel as *const MockParcel)).read_bytes(&mut raw);
        if rc != STATUS_OK {
            return rc;
        }
        let mut units = Vec::with_capacity(len16 as usize);
        for i in 0..(len16 as usize) {
            units.push(u16::from_ne_bytes([raw[i * 2], raw[i * 2 + 1]]));
        }
        let decoded = String::from_utf16_lossy(&units);
        let bytes = decoded.as_bytes();
        let mut out_ptr: *mut c_char = ptr::null_mut();
        if !alloc_fn(string_data, (bytes.len() + 1) as i32, &mut out_ptr) || out_ptr.is_null() {
            return STATUS_NO_MEMORY;
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr as *mut u8, bytes.len());
        *(out_ptr.add(bytes.len())) = 0;
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_writeInt32Array(
        parcel: *mut AParcel,
        array_data: *const i32,
        length: i32,
    ) -> binder_status_t {
        if array_data.is_null() || length < 0 {
            return AParcel_writeInt32(parcel, -1);
        }
        let rc = AParcel_writeInt32(parcel, length);
        if rc != STATUS_OK {
            return rc;
        }
        let slice = std::slice::from_raw_parts(array_data, length as usize);
        for &v in slice {
            let rc = AParcel_writeInt32(parcel, v);
            if rc != STATUS_OK {
                return rc;
            }
        }
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readInt32Array(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcel_int32ArrayAllocator,
    ) -> binder_status_t {
        let Some(alloc_fn) = allocator else {
            return STATUS_BAD_VALUE;
        };
        let mut len = 0i32;
        let rc = AParcel_readInt32(parcel, &mut len);
        if rc != STATUS_OK {
            return rc;
        }
        if len < 0 {
            return if alloc_fn(array_data, -1, ptr::null_mut()) {
                STATUS_OK
            } else {
                STATUS_UNEXPECTED_NULL
            };
        }
        let mut out_ptr: *mut i32 = ptr::null_mut();
        if !alloc_fn(array_data, len, &mut out_ptr) {
            return STATUS_NO_MEMORY;
        }
        for i in 0..(len as usize) {
            let mut v = 0i32;
            let rc = AParcel_readInt32(parcel, &mut v);
            if rc != STATUS_OK {
                return rc;
            }
            if !out_ptr.is_null() {
                *out_ptr.add(i) = v;
            }
        }
        STATUS_OK
    }

    pub unsafe extern "C" fn AStatus_newOk() -> *mut AStatus {
        Box::into_raw(Box::new(MockStatus {
            exception: EX_NONE,
            service_specific: 0,
            message: String::new(),
        })) as *mut AStatus
    }

    pub unsafe extern "C" fn AStatus_fromExceptionCode(
        exception: binder_exception_t,
    ) -> *mut AStatus {
        Box::into_raw(Box::new(MockStatus {
            exception,
            service_specific: 0,
            message: String::new(),
        })) as *mut AStatus
    }

    pub unsafe extern "C" fn AStatus_fromExceptionCodeWithMessage(
        exception: binder_exception_t,
        message: *const c_char,
    ) -> *mut AStatus {
        let msg = if message.is_null() {
            String::new()
        } else {
            CStr::from_ptr(message).to_string_lossy().into_owned()
        };
        Box::into_raw(Box::new(MockStatus {
            exception,
            service_specific: 0,
            message: msg,
        })) as *mut AStatus
    }

    pub unsafe extern "C" fn AStatus_fromServiceSpecificError(
        service_specific: i32,
    ) -> *mut AStatus {
        Box::into_raw(Box::new(MockStatus {
            exception: EX_SERVICE_SPECIFIC,
            service_specific,
            message: String::new(),
        })) as *mut AStatus
    }

    pub unsafe extern "C" fn AStatus_fromServiceSpecificErrorWithMessage(
        service_specific: i32,
        message: *const c_char,
    ) -> *mut AStatus {
        let msg = if message.is_null() {
            String::new()
        } else {
            CStr::from_ptr(message).to_string_lossy().into_owned()
        };
        Box::into_raw(Box::new(MockStatus {
            exception: EX_SERVICE_SPECIFIC,
            service_specific,
            message: msg,
        })) as *mut AStatus
    }

    pub unsafe extern "C" fn AStatus_fromStatus(_status: binder_status_t) -> *mut AStatus {
        AStatus_fromExceptionCode(EX_TRANSACTION_FAILED)
    }

    pub unsafe extern "C" fn AStatus_isOk(status: *const AStatus) -> bool {
        if status.is_null() {
            false
        } else {
            (*(status as *const MockStatus)).exception == EX_NONE
        }
    }

    pub unsafe extern "C" fn AStatus_delete(status: *mut AStatus) {
        if !status.is_null() {
            drop(Box::from_raw(status as *mut MockStatus));
        }
    }

    pub unsafe extern "C" fn AParcel_writeStatusHeader(
        parcel: *mut AParcel,
        status: *const AStatus,
    ) -> binder_status_t {
        if status.is_null() {
            return STATUS_BAD_VALUE;
        }
        let st = &*(status as *const MockStatus);
        let rc = AParcel_writeInt32(parcel, st.exception);
        if rc != STATUS_OK || st.exception == EX_NONE {
            return rc;
        }
        let rc = AParcel_writeString(
            parcel,
            st.message.as_ptr() as *const c_char,
            st.message.len() as i32,
        );
        if rc != STATUS_OK {
            return rc;
        }
        let rc = AParcel_writeInt32(parcel, 0); // remote stack trace header size = 0
        if rc != STATUS_OK {
            return rc;
        }
        if st.exception == EX_SERVICE_SPECIFIC {
            return AParcel_writeInt32(parcel, st.service_specific);
        }
        STATUS_OK
    }

    pub unsafe extern "C" fn AParcel_readStatusHeader(
        parcel: *const AParcel,
        status: *mut *mut AStatus,
    ) -> binder_status_t {
        let mut ex = 0i32;
        let rc = AParcel_readInt32(parcel, &mut ex);
        if rc != STATUS_OK {
            return rc;
        }
        if ex == EX_NONE {
            *status = AStatus_newOk();
            return STATUS_OK;
        }
        let msg = match read_string(parcel) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mut header_size = 0i32;
        let rc = AParcel_readInt32(parcel, &mut header_size);
        if rc != STATUS_OK {
            return rc;
        }
        let mut svc_err = 0i32;
        if ex == EX_SERVICE_SPECIFIC {
            let rc = AParcel_readInt32(parcel, &mut svc_err);
            if rc != STATUS_OK {
                return rc;
            }
        }
        *status = Box::into_raw(Box::new(MockStatus {
            exception: ex,
            service_specific: svc_err,
            message: msg,
        })) as *mut AStatus;
        STATUS_OK
    }
}

#[cfg(not(target_os = "android"))]
pub use host_mock::*;

// ---------------------------------------------------------------------------
// Safe Rust helpers for AParcel & AStatus
// ---------------------------------------------------------------------------

#[inline]
fn to_c_string_lossy(s: &str) -> CString {
    match CString::new(s) {
        Ok(c) => c,
        Err(_) => {
            let cleaned: Vec<u8> = s.bytes().filter(|&b| b != 0).collect();
            // SAFETY: All interior NUL bytes were stripped.
            unsafe { CString::from_vec_unchecked(cleaned) }
        }
    }
}

#[inline]
pub unsafe fn read_i32(parcel: *const AParcel) -> Result<i32, binder_status_t> {
    let mut val = 0i32;
    let rc = AParcel_readInt32(parcel, &mut val);
    if rc == STATUS_OK {
        Ok(val)
    } else {
        Err(rc)
    }
}

#[inline]
pub unsafe fn write_i32(parcel: *mut AParcel, value: i32) -> Result<(), binder_status_t> {
    let rc = AParcel_writeInt32(parcel, value);
    if rc == STATUS_OK {
        Ok(())
    } else {
        Err(rc)
    }
}

#[inline]
pub unsafe fn read_i64(parcel: *const AParcel) -> Result<i64, binder_status_t> {
    let mut val = 0i64;
    let rc = AParcel_readInt64(parcel, &mut val);
    if rc == STATUS_OK {
        Ok(val)
    } else {
        Err(rc)
    }
}

#[inline]
pub unsafe fn write_i64(parcel: *mut AParcel, value: i64) -> Result<(), binder_status_t> {
    let rc = AParcel_writeInt64(parcel, value);
    if rc == STATUS_OK {
        Ok(())
    } else {
        Err(rc)
    }
}

#[inline]
pub unsafe fn read_bool(parcel: *const AParcel) -> Result<bool, binder_status_t> {
    let mut val = false;
    let rc = AParcel_readBool(parcel, &mut val);
    if rc == STATUS_OK {
        Ok(val)
    } else {
        Err(rc)
    }
}

#[inline]
pub unsafe fn write_bool(parcel: *mut AParcel, value: bool) -> Result<(), binder_status_t> {
    let rc = AParcel_writeBool(parcel, value);
    if rc == STATUS_OK {
        Ok(())
    } else {
        Err(rc)
    }
}

#[inline]
pub unsafe fn read_byte(parcel: *const AParcel) -> Result<i8, binder_status_t> {
    let mut val = 0i8;
    let rc = AParcel_readByte(parcel, &mut val);
    if rc == STATUS_OK {
        Ok(val)
    } else {
        Err(rc)
    }
}

#[inline]
pub unsafe fn write_byte(parcel: *mut AParcel, value: i8) -> Result<(), binder_status_t> {
    let rc = AParcel_writeByte(parcel, value);
    if rc == STATUS_OK {
        Ok(())
    } else {
        Err(rc)
    }
}

unsafe extern "C" fn rust_string_allocator(
    string_data: *mut c_void,
    length: i32,
    buffer: *mut *mut c_char,
) -> bool {
    if string_data.is_null() {
        return false;
    }
    let out = &mut *(string_data as *mut Vec<u8>);
    if length < 0 {
        // Null string on wire -> treat as empty string.
        out.clear();
        return true;
    }
    if buffer.is_null() {
        return false;
    }
    out.clear();
    out.resize(length as usize, 0);
    *buffer = out.as_mut_ptr() as *mut c_char;
    true
}

/// Reads an AIDL UTF-16 wire string into a Rust UTF-8 `String`.
pub unsafe fn read_string(parcel: *const AParcel) -> Result<String, binder_status_t> {
    let mut buf: Vec<u8> = Vec::new();
    let rc = AParcel_readString(
        parcel,
        (&mut buf as *mut Vec<u8>) as *mut c_void,
        Some(rust_string_allocator),
    );
    if rc != STATUS_OK {
        return Err(rc);
    }
    if buf.last() == Some(&0) {
        buf.pop();
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Writes a Rust UTF-8 `&str` as an AIDL UTF-16 wire string.
pub unsafe fn write_string(parcel: *mut AParcel, s: &str) -> Result<(), binder_status_t> {
    let len = i32::try_from(s.len()).map_err(|_| STATUS_BAD_VALUE)?;
    let rc = AParcel_writeString(parcel, s.as_ptr() as *const c_char, len);
    if rc == STATUS_OK {
        Ok(())
    } else {
        Err(rc)
    }
}

/// Reads an AIDL `List<String>` / `String[]` (`readUtf8VectorFromUtf16Vector`).
pub unsafe fn read_string_vec(parcel: *const AParcel) -> Result<Vec<String>, binder_status_t> {
    let count = read_i32(parcel)?;
    if count < 0 {
        return Ok(Vec::new());
    }
    let count = count as usize;
    if count > MAX_PARCEL_ARRAY_LEN {
        return Err(STATUS_BAD_VALUE);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_string(parcel)?);
    }
    Ok(out)
}

/// Writes an AIDL `List<String>` / `String[]` (`writeUtf8VectorFromUtf16Vector`).
pub unsafe fn write_string_vec(
    parcel: *mut AParcel,
    values: &[String],
) -> Result<(), binder_status_t> {
    let count = i32::try_from(values.len()).map_err(|_| STATUS_BAD_VALUE)?;
    write_i32(parcel, count)?;
    for s in values {
        write_string(parcel, s)?;
    }
    Ok(())
}

/// Reads an AIDL `int[]` (`readInt32Vector`).
pub unsafe fn read_i32_vec(parcel: *const AParcel) -> Result<Vec<i32>, binder_status_t> {
    let count = read_i32(parcel)?;
    if count < 0 {
        return Ok(Vec::new());
    }
    let count = count as usize;
    if count > MAX_PARCEL_ARRAY_LEN {
        return Err(STATUS_BAD_VALUE);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_i32(parcel)?);
    }
    Ok(out)
}

/// Writes an AIDL `int[]` (`writeInt32Vector`).
pub unsafe fn write_i32_vec(parcel: *mut AParcel, values: &[i32]) -> Result<(), binder_status_t> {
    let count = i32::try_from(values.len()).map_err(|_| STATUS_BAD_VALUE)?;
    write_i32(parcel, count)?;
    for &v in values {
        write_i32(parcel, v)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Status header helpers
// ---------------------------------------------------------------------------

/// Writes an `EX_NONE` (`AStatus_newOk()`) header to the reply parcel.
pub unsafe fn write_ok_status(parcel: *mut AParcel) -> binder_status_t {
    let st = AStatus_newOk();
    if st.is_null() {
        return STATUS_NO_MEMORY;
    }
    let rc = AParcel_writeStatusHeader(parcel, st);
    AStatus_delete(st);
    rc
}

/// Writes an `EX_SERVICE_SPECIFIC` status header with message to the reply parcel.
pub unsafe fn write_service_error(parcel: *mut AParcel, msg: &str) -> binder_status_t {
    let c_msg = to_c_string_lossy(msg);
    let st = AStatus_fromServiceSpecificErrorWithMessage(0, c_msg.as_ptr());
    if st.is_null() {
        return STATUS_NO_MEMORY;
    }
    let rc = AParcel_writeStatusHeader(parcel, st);
    AStatus_delete(st);
    rc
}

/// Writes an `EX_SECURITY` status header with message to the reply parcel.
pub unsafe fn write_security_error(parcel: *mut AParcel, msg: &str) -> binder_status_t {
    let c_msg = to_c_string_lossy(msg);
    let st = AStatus_fromExceptionCodeWithMessage(EX_SECURITY, c_msg.as_ptr());
    if st.is_null() {
        return STATUS_NO_MEMORY;
    }
    let rc = AParcel_writeStatusHeader(parcel, st);
    AStatus_delete(st);
    rc
}

/// Writes an `EX_ILLEGAL_ARGUMENT` status header with message to the reply parcel.
pub unsafe fn write_illegal_argument_error(parcel: *mut AParcel, msg: &str) -> binder_status_t {
    let c_msg = to_c_string_lossy(msg);
    let st = AStatus_fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT, c_msg.as_ptr());
    if st.is_null() {
        return STATUS_NO_MEMORY;
    }
    let rc = AParcel_writeStatusHeader(parcel, st);
    AStatus_delete(st);
    rc
}

// ---------------------------------------------------------------------------
// Structured AIDL parcelable framing helpers
// ---------------------------------------------------------------------------

/// Begins writing a non-null AIDL structured parcelable:
/// writes `NON_NULL_PARCELABLE_FLAG (1)`, records `start_pos`, and writes a
/// placeholder `0i32` for the byte size. Returns `start_pos` for
/// [`finish_parcelable_header`].
pub unsafe fn write_parcelable_header(parcel: *mut AParcel) -> Result<i32, binder_status_t> {
    write_i32(parcel, NON_NULL_PARCELABLE_FLAG)?;
    let start_pos = AParcel_getDataPosition(parcel);
    if start_pos < 0 {
        return Err(STATUS_BAD_VALUE);
    }
    write_i32(parcel, 0)?;
    Ok(start_pos)
}

/// Finalizes a structured AIDL parcelable started with [`write_parcelable_header`]:
/// patches `end_pos - start_pos` at `start_pos` and restores the parcel position
/// to `end_pos`.
pub unsafe fn finish_parcelable_header(
    parcel: *mut AParcel,
    start_pos: i32,
) -> Result<(), binder_status_t> {
    let end_pos = AParcel_getDataPosition(parcel);
    if end_pos < start_pos {
        return Err(STATUS_BAD_VALUE);
    }
    let size = end_pos - start_pos;
    let rc = AParcel_setDataPosition(parcel, start_pos);
    if rc != STATUS_OK {
        return Err(rc);
    }
    write_i32(parcel, size)?;
    let rc = AParcel_setDataPosition(parcel, end_pos);
    if rc != STATUS_OK {
        return Err(rc);
    }
    Ok(())
}

/// Begins reading a non-null AIDL structured parcelable:
/// reads `non_null_flag` (must be `1`), records `start_pos`, reads `size`
/// (must be `>= 4`), and returns `(start_pos, end_pos)` where
/// `end_pos = start_pos + size`.
pub unsafe fn read_parcelable_header(parcel: *const AParcel) -> Result<(i32, i32), binder_status_t> {
    let present = read_i32(parcel)?;
    if present != NON_NULL_PARCELABLE_FLAG {
        return Err(STATUS_UNEXPECTED_NULL);
    }
    let start_pos = AParcel_getDataPosition(parcel);
    if start_pos < 0 {
        return Err(STATUS_BAD_VALUE);
    }
    let raw_size = read_i32(parcel)?;
    if raw_size < 4 {
        return Err(STATUS_BAD_VALUE);
    }
    let end_pos = start_pos.checked_add(raw_size).ok_or(STATUS_BAD_VALUE)?;
    Ok((start_pos, end_pos))
}

/// Returns `true` if the parcel read cursor has not yet reached `end_pos`.
#[inline]
pub unsafe fn parcelable_has_more(parcel: *const AParcel, end_pos: i32) -> bool {
    AParcel_getDataPosition(parcel) < end_pos
}

/// Advances/resets the parcel read cursor to `end_pos` after reading a
/// structured parcelable (ensuring forward/backward compatibility with extra
/// fields).
#[inline]
pub unsafe fn finish_read_parcelable(
    parcel: *const AParcel,
    end_pos: i32,
) -> Result<(), binder_status_t> {
    let rc = AParcel_setDataPosition(parcel, end_pos);
    if rc == STATUS_OK {
        Ok(())
    } else {
        Err(rc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_primitives_and_vectors() {
        unsafe {
            let p = new_mock_parcel();
            write_i32(p, 42).unwrap();
            write_i64(p, 123_456_789_012).unwrap();
            write_bool(p, true).unwrap();
            write_byte(p, 3).unwrap();
            write_string(p, "com.android.art").unwrap();
            write_i32_vec(p, &[10, 20, 30]).unwrap();
            write_string_vec(p, &["/a.apex".to_string(), "/b.apex".to_string()]).unwrap();

            assert_eq!(AParcel_setDataPosition(p, 0), STATUS_OK);
            assert_eq!(read_i32(p).unwrap(), 42);
            assert_eq!(read_i64(p).unwrap(), 123_456_789_012);
            assert!(read_bool(p).unwrap());
            assert_eq!(read_byte(p).unwrap(), 3);
            assert_eq!(read_string(p).unwrap(), "com.android.art");
            assert_eq!(read_i32_vec(p).unwrap(), vec![10, 20, 30]);
            assert_eq!(
                read_string_vec(p).unwrap(),
                vec!["/a.apex".to_string(), "/b.apex".to_string()]
            );

            free_mock_parcel(p);
        }
    }

    #[test]
    fn round_trip_structured_parcelable_framing() {
        unsafe {
            let p = new_mock_parcel();
            let start = write_parcelable_header(p).unwrap();
            write_i32(p, 7).unwrap();
            write_string(p, "hello").unwrap();
            write_bool(p, true).unwrap();
            finish_parcelable_header(p, start).unwrap();
            let final_pos = AParcel_getDataPosition(p);

            assert_eq!(AParcel_setDataPosition(p, 0), STATUS_OK);
            let (_s, end) = read_parcelable_header(p).unwrap();
            assert_eq!(end, final_pos);
            assert!(parcelable_has_more(p, end));
            assert_eq!(read_i32(p).unwrap(), 7);
            assert_eq!(read_string(p).unwrap(), "hello");
            assert!(read_bool(p).unwrap());
            assert!(!parcelable_has_more(p, end));
            finish_read_parcelable(p, end).unwrap();
            assert_eq!(AParcel_getDataPosition(p), final_pos);

            free_mock_parcel(p);
        }
    }

    #[test]
    fn round_trip_status_headers() {
        unsafe {
            let p = new_mock_parcel();
            assert_eq!(write_ok_status(p), STATUS_OK);
            assert_eq!(AParcel_setDataPosition(p, 0), STATUS_OK);
            let mut st: *mut AStatus = std::ptr::null_mut();
            assert_eq!(AParcel_readStatusHeader(p, &mut st), STATUS_OK);
            assert!(AStatus_isOk(st));
            AStatus_delete(st);
            free_mock_parcel(p);

            let p2 = new_mock_parcel();
            assert_eq!(write_security_error(p2, "denied"), STATUS_OK);
            assert_eq!(AParcel_setDataPosition(p2, 0), STATUS_OK);
            let mut st2: *mut AStatus = std::ptr::null_mut();
            assert_eq!(AParcel_readStatusHeader(p2, &mut st2), STATUS_OK);
            assert!(!AStatus_isOk(st2));
            AStatus_delete(st2);
            free_mock_parcel(p2);
        }
    }
}
