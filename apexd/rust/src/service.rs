//! Pure-Rust Binder service implementation for `android.apex.IApexService`
//! registered lazily as `"apexservice"` via `libbinder_ndk.so`.
//!
//! Zero external crate dependencies (`std`/`core` + `crate::binder_ffi`).
//! Implements all 23 `IApexService` AIDL transactions (`1..=23`), exact UID and
//! `ro.debuggable` permission checks matching `apexservice.cpp`, `dumpsys`
//! (`on_dump`), and `cmd apexservice` (`on_shell_command`).

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fmt::Write as _;
use std::sync::Arc;

use crate::binder_ffi::{
    binder_status_t, finish_parcelable_header, finish_read_parcelable, parcelable_has_more,
    read_bool, read_i32, read_i32_vec, read_i64, read_parcelable_header, read_string,
    read_string_vec, write_bool, write_byte, write_i32, write_i64, write_illegal_argument_error,
    write_ok_status, write_parcelable_header, write_security_error, write_service_error,
    write_string, ABinderProcess_joinThreadPool, ABinderProcess_setThreadPoolMaxThreadCount,
    ABinderProcess_startThreadPool, AIBinder, AIBinder_Class_define,
    AIBinder_Class_setHandleShellCommand, AIBinder_Class_setOnDump, AIBinder_decStrong,
    AIBinder_getCallingUid, AIBinder_getUserData, AIBinder_new,
    AServiceManager_forceLazyServicesPersist, AServiceManager_registerLazyService, AParcel,
    FIRST_CALL_TRANSACTION, STATUS_BAD_VALUE, STATUS_OK, STATUS_UNKNOWN_TRANSACTION,
};
use crate::constants::{
    log_error, log_info, log_warn, partition_for_path, ApexError, ApexPartition, ApexResult,
    BUILT_IN_APEX_DIRS,
};
use crate::dump::dump_state;
use crate::engine::{ApexPackageInfo, ApexdEngine, CompressedApexRequest, StagedSessionParams};
use crate::manifest::{SessionStateEnum, SessionStateProto};
use crate::sysprop::get_bool_prop;

// ---------------------------------------------------------------------------
// Service identifiers, UIDs, and AIDL transaction codes
// ---------------------------------------------------------------------------

const INTERFACE_DESCRIPTOR: &str = "android.apex.IApexService";
const SERVICE_NAME: &str = "apexservice";

/// Android UID constants (`private/android_filesystem_config.h`).
const AID_ROOT: u32 = 0;
const AID_SYSTEM: u32 = 1000;
const AID_KEYSTORE: u32 = 1017;

/// Maximum Binder thread pool worker count for `apexd`.
const BINDER_MAX_THREADS: u32 = 4;

// Exact `IApexService.aidl` transaction codes (`FIRST_CALL_TRANSACTION + 0..=22`).
const TX_SUBMIT_STAGED_SESSION: u32 = FIRST_CALL_TRANSACTION; // 1
const TX_MARK_STAGED_SESSION_READY: u32 = FIRST_CALL_TRANSACTION + 1; // 2
const TX_MARK_STAGED_SESSION_SUCCESSFUL: u32 = FIRST_CALL_TRANSACTION + 2; // 3
const TX_GET_SESSIONS: u32 = FIRST_CALL_TRANSACTION + 3; // 4
const TX_GET_STAGED_SESSION_INFO: u32 = FIRST_CALL_TRANSACTION + 4; // 5
const TX_GET_STAGED_APEX_INFOS: u32 = FIRST_CALL_TRANSACTION + 5; // 6
const TX_GET_ACTIVE_PACKAGES: u32 = FIRST_CALL_TRANSACTION + 6; // 7
const TX_GET_ALL_PACKAGES: u32 = FIRST_CALL_TRANSACTION + 7; // 8
const TX_ABORT_STAGED_SESSION: u32 = FIRST_CALL_TRANSACTION + 8; // 9
const TX_REVERT_ACTIVE_SESSIONS: u32 = FIRST_CALL_TRANSACTION + 9; // 10
const TX_SNAPSHOT_CE_DATA: u32 = FIRST_CALL_TRANSACTION + 10; // 11
const TX_RESTORE_CE_DATA: u32 = FIRST_CALL_TRANSACTION + 11; // 12
const TX_DESTROY_DE_SNAPSHOTS: u32 = FIRST_CALL_TRANSACTION + 12; // 13
const TX_DESTROY_CE_SNAPSHOTS: u32 = FIRST_CALL_TRANSACTION + 13; // 14
const TX_DESTROY_CE_SNAPSHOTS_NOT_SPECIFIED: u32 = FIRST_CALL_TRANSACTION + 14; // 15
const TX_UNSTAGE_PACKAGES: u32 = FIRST_CALL_TRANSACTION + 15; // 16
const TX_STAGE_PACKAGES: u32 = FIRST_CALL_TRANSACTION + 16; // 17
const TX_RESUME_REVERT_IF_NEEDED: u32 = FIRST_CALL_TRANSACTION + 17; // 18
const TX_RECOLLECT_PREINSTALLED_DATA: u32 = FIRST_CALL_TRANSACTION + 18; // 19
const TX_MARK_BOOT_COMPLETED: u32 = FIRST_CALL_TRANSACTION + 19; // 20
const TX_CALCULATE_SIZE_FOR_COMPRESSED_APEX: u32 = FIRST_CALL_TRANSACTION + 20; // 21
const TX_RESERVE_SPACE_FOR_COMPRESSED_APEX: u32 = FIRST_CALL_TRANSACTION + 21; // 22
const TX_INSTALL_AND_ACTIVATE_PACKAGE: u32 = FIRST_CALL_TRANSACTION + 22; // 23

extern "C" {
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
}

/// User-data stored inside the `AIBinder` instance.
struct ApexServiceState {
    engine: Arc<ApexdEngine>,
}

// ---------------------------------------------------------------------------
// Public service lifecycle API
// ---------------------------------------------------------------------------

/// Registers `"apexservice"` as a lazy Binder service, forces persistence
/// until boot completes, and starts the Binder thread pool.
pub fn start_apex_service(engine: Arc<ApexdEngine>) -> ApexResult<()> {
    let descriptor = CString::new(INTERFACE_DESCRIPTOR)
        .map_err(|_| ApexError::new("invalid interface descriptor"))?;
    let instance =
        CString::new(SERVICE_NAME).map_err(|_| ApexError::new("invalid service name"))?;

    unsafe {
        let clazz = AIBinder_Class_define(
            descriptor.as_ptr(),
            Some(on_create),
            Some(on_destroy),
            Some(on_transact),
        );
        if clazz.is_null() {
            return Err(ApexError::new(
                "AIBinder_Class_define failed for android.apex.IApexService",
            ));
        }

        AIBinder_Class_setOnDump(clazz, Some(on_dump));
        AIBinder_Class_setHandleShellCommand(clazz, Some(on_shell_command));

        let state_ptr = Box::into_raw(Box::new(ApexServiceState { engine })) as *mut c_void;
        let binder = AIBinder_new(clazz, state_ptr);
        if binder.is_null() {
            drop(Box::from_raw(state_ptr as *mut ApexServiceState));
            return Err(ApexError::new("AIBinder_new failed for apexservice"));
        }

        AServiceManager_forceLazyServicesPersist(true);
        let reg_status = AServiceManager_registerLazyService(binder, instance.as_ptr());
        // Release our local strong ref; LazyServiceRegistrar holds its own reference.
        AIBinder_decStrong(binder);

        if reg_status != STATUS_OK {
            return Err(ApexError::new(format!(
                "AServiceManager_registerLazyService(apexservice) failed: status={reg_status}"
            )));
        }

        ABinderProcess_setThreadPoolMaxThreadCount(BINDER_MAX_THREADS);
        ABinderProcess_startThreadPool();
    }

    log_info("Registered lazy Binder service 'apexservice' and started thread pool");
    Ok(())
}

/// Allows `servicemanager` to shut down `apexd` lazily once no clients remain.
pub fn allow_service_shutdown() {
    unsafe {
        AServiceManager_forceLazyServicesPersist(false);
    }
    log_info("Allowed lazy shutdown for apexservice");
}

/// Joins the current thread into the Binder thread pool (blocks until shutdown).
pub fn join_apex_service() {
    unsafe {
        ABinderProcess_joinThreadPool();
    }
}

// ---------------------------------------------------------------------------
// AIBinder_Class callbacks
// ---------------------------------------------------------------------------

unsafe extern "C" fn on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Box::from_raw(user_data as *mut ApexServiceState));
    }
}

#[inline]
unsafe fn get_engine<'a>(binder: *mut AIBinder) -> Option<&'a ApexdEngine> {
    let ud = AIBinder_getUserData(binder);
    if ud.is_null() {
        None
    } else {
        Some(&(*(ud as *const ApexServiceState)).engine)
    }
}

// ---------------------------------------------------------------------------
// UID & build-debuggable permission checks (1:1 with `apexservice.cpp`)
// ---------------------------------------------------------------------------

#[inline]
fn calling_uid() -> u32 {
    unsafe { AIBinder_getCallingUid() }
}

fn check_root(name: &str) -> Result<(), String> {
    if calling_uid() != AID_ROOT {
        return Err(format!("Only root is allowed to call {name}"));
    }
    Ok(())
}

fn check_root_or_system(name: &str) -> Result<(), String> {
    let uid = calling_uid();
    if uid != AID_ROOT && uid != AID_SYSTEM {
        return Err(format!(
            "Only root and system_server are allowed to call {name}"
        ));
    }
    Ok(())
}

fn check_root_system_or_keystore(name: &str) -> Result<(), String> {
    let uid = calling_uid();
    if uid != AID_ROOT && uid != AID_SYSTEM && uid != AID_KEYSTORE {
        return Err(format!(
            "Only root, keystore, and system_server are allowed to call {name}"
        ));
    }
    Ok(())
}

fn check_debuggable(name: &str) -> Result<(), String> {
    if !get_bool_prop("ro.debuggable", false) {
        return Err(format!("{name} unavailable on non-debuggable builds"));
    }
    Ok(())
}

/// Validates an APEX module name to prevent directory traversal in CE data
/// snapshot/restore paths (matches `ValidateApexName` in `apexservice.cpp`).
fn validate_apex_name(apex_name: &str) -> Result<(), String> {
    if apex_name.is_empty()
        || apex_name == "."
        || apex_name == ".."
        || apex_name.contains('/')
        || apex_name.contains('\0')
    {
        return Err(format!("Invalid apex name: {apex_name}"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// AIDL Parcelable wire serializers / deserializers
// ---------------------------------------------------------------------------

#[inline]
const fn partition_to_wire_i8(p: ApexPartition) -> i8 {
    match p {
        ApexPartition::System => 0,
        ApexPartition::SystemExt => 1,
        ApexPartition::Product => 2,
        ApexPartition::Vendor => 3,
        ApexPartition::Odm => 4,
    }
}

#[inline]
fn package_partition(info: &ApexPackageInfo) -> ApexPartition {
    let path = if !info.preinstalled_module_path.is_empty() {
        info.preinstalled_module_path.as_str()
    } else {
        info.module_path.as_str()
    };
    partition_for_path(path)
}

/// Reads an `ApexSessionParams` structured parcelable from `parcel`.
unsafe fn read_apex_session_params(
    parcel: *const AParcel,
) -> Result<StagedSessionParams, binder_status_t> {
    let (_start, end) = read_parcelable_header(parcel)?;
    let mut params = StagedSessionParams {
        session_id: 0,
        child_session_ids: Vec::new(),
        has_rollback_enabled: false,
        is_rollback: false,
        rollback_id: 0,
    };

    if parcelable_has_more(parcel, end) {
        params.session_id = read_i32(parcel)?;
    }
    if parcelable_has_more(parcel, end) {
        params.child_session_ids = read_i32_vec(parcel)?;
    }
    if parcelable_has_more(parcel, end) {
        params.has_rollback_enabled = read_bool(parcel)?;
    }
    if parcelable_has_more(parcel, end) {
        params.is_rollback = read_bool(parcel)?;
    }
    if parcelable_has_more(parcel, end) {
        params.rollback_id = read_i32(parcel)?;
    }
    finish_read_parcelable(parcel, end)?;
    Ok(params)
}

/// Writes an `ApexInfo` structured parcelable to `parcel`.
unsafe fn write_apex_info(
    parcel: *mut AParcel,
    info: &ApexPackageInfo,
) -> Result<(), binder_status_t> {
    let start = write_parcelable_header(parcel)?;
    write_string(parcel, &info.module_name)?;
    write_string(parcel, &info.module_path)?;
    write_string(parcel, &info.preinstalled_module_path)?;
    write_i64(parcel, info.version_code)?;
    write_string(parcel, &info.version_name)?;
    write_bool(parcel, info.is_factory)?;
    write_bool(parcel, info.is_active)?;
    write_bool(parcel, info.has_classpath_jar)?;
    write_bool(parcel, info.active_apex_changed)?;
    write_byte(parcel, partition_to_wire_i8(package_partition(info)))?;
    finish_parcelable_header(parcel, start)
}

/// Writes an `ApexInfo[]` parcelable vector to `parcel`.
unsafe fn write_apex_info_vec(
    parcel: *mut AParcel,
    infos: &[ApexPackageInfo],
) -> Result<(), binder_status_t> {
    let count = i32::try_from(infos.len()).map_err(|_| STATUS_BAD_VALUE)?;
    write_i32(parcel, count)?;
    for info in infos {
        write_apex_info(parcel, info)?;
    }
    Ok(())
}

/// Writes an `ApexInfoList` structured parcelable wrapping `ApexInfo[]`.
unsafe fn write_apex_info_list(
    parcel: *mut AParcel,
    infos: &[ApexPackageInfo],
) -> Result<(), binder_status_t> {
    let start = write_parcelable_header(parcel)?;
    write_apex_info_vec(parcel, infos)?;
    finish_parcelable_header(parcel, start)
}

/// Writes an `ApexSessionInfo` structured parcelable to `parcel`.
/// When `session` is `None`, encodes an unknown session (`sessionId = -1`,
/// `isUnknown = true`).
unsafe fn write_apex_session_info(
    parcel: *mut AParcel,
    session: Option<&SessionStateProto>,
) -> Result<(), binder_status_t> {
    let (session_id, state, crashing, err_msg) = match session {
        Some(s) => (
            s.id,
            s.state,
            s.crashing_native_process.as_str(),
            s.error_message.as_str(),
        ),
        None => (-1, SessionStateEnum::Unknown, "", ""),
    };

    let is_unknown = state == SessionStateEnum::Unknown;
    let is_verified = state == SessionStateEnum::Verified;
    let is_staged = state == SessionStateEnum::Staged;
    let is_activated = state == SessionStateEnum::Activated;
    let is_revert_in_progress = state == SessionStateEnum::RevertInProgress;
    let is_activation_failed = state == SessionStateEnum::ActivationFailed;
    let is_success = state == SessionStateEnum::Success;
    let is_reverted = state == SessionStateEnum::Reverted;
    let is_revert_failed = state == SessionStateEnum::RevertFailed;

    let start = write_parcelable_header(parcel)?;
    write_i32(parcel, session_id)?;
    write_bool(parcel, is_unknown)?;
    write_bool(parcel, is_verified)?;
    write_bool(parcel, is_staged)?;
    write_bool(parcel, is_activated)?;
    write_bool(parcel, is_revert_in_progress)?;
    write_bool(parcel, is_activation_failed)?;
    write_bool(parcel, is_success)?;
    write_bool(parcel, is_reverted)?;
    write_bool(parcel, is_revert_failed)?;
    write_string(parcel, crashing)?;
    write_string(parcel, err_msg)?;
    finish_parcelable_header(parcel, start)
}

/// Writes an `ApexSessionInfo[]` parcelable vector to `parcel`.
unsafe fn write_apex_session_info_vec(
    parcel: *mut AParcel,
    sessions: &[SessionStateProto],
) -> Result<(), binder_status_t> {
    let count = i32::try_from(sessions.len()).map_err(|_| STATUS_BAD_VALUE)?;
    write_i32(parcel, count)?;
    for s in sessions {
        write_apex_session_info(parcel, Some(s))?;
    }
    Ok(())
}

/// Reads a single `CompressedApexInfo` structured parcelable.
unsafe fn read_compressed_apex_info(
    parcel: *const AParcel,
) -> Result<CompressedApexRequest, binder_status_t> {
    let (_start, end) = read_parcelable_header(parcel)?;
    let mut req = CompressedApexRequest {
        module_name: String::new(),
        version_code: 0,
        decompressed_size: 0,
    };
    if parcelable_has_more(parcel, end) {
        req.module_name = read_string(parcel)?;
    }
    if parcelable_has_more(parcel, end) {
        req.version_code = read_i64(parcel)?;
    }
    if parcelable_has_more(parcel, end) {
        req.decompressed_size = read_i64(parcel)?;
    }
    finish_read_parcelable(parcel, end)?;
    Ok(req)
}

/// Reads a `CompressedApexInfoList` structured parcelable.
unsafe fn read_compressed_apex_info_list(
    parcel: *const AParcel,
) -> Result<Vec<CompressedApexRequest>, binder_status_t> {
    let (_start, end) = read_parcelable_header(parcel)?;
    let mut out = Vec::new();
    if parcelable_has_more(parcel, end) {
        let count = read_i32(parcel)?;
        if count > 0 {
            let n = count as usize;
            if n > 65_536 {
                return Err(STATUS_BAD_VALUE);
            }
            out.reserve(n);
            for _ in 0..n {
                out.push(read_compressed_apex_info(parcel)?);
            }
        }
    }
    finish_read_parcelable(parcel, end)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Main Binder transaction dispatcher (all 23 IApexService methods)
// ---------------------------------------------------------------------------

unsafe extern "C" fn on_transact(
    binder: *mut AIBinder,
    code: u32,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> binder_status_t {
    let Some(engine) = get_engine(binder) else {
        return STATUS_BAD_VALUE;
    };

    match code {
        // 1. void submitStagedSession(in ApexSessionParams params, out ApexInfoList packages)
        TX_SUBMIT_STAGED_SESSION => {
            let params = match read_apex_session_params(in_parcel) {
                Ok(p) => p,
                Err(e) => return e,
            };
            log_info(&format!(
                "submitStagedSession() received, session_id={} child_sessions={:?}",
                params.session_id, params.child_session_ids
            ));
            if let Err(msg) = check_root_or_system("submitStagedSession") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.submit_staged_session(&params) {
                Ok(packages) => {
                    let rc = write_ok_status(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    match write_apex_info_list(out_parcel, &packages) {
                        Ok(()) => STATUS_OK,
                        Err(e) => e,
                    }
                }
                Err(e) => {
                    log_error(&format!(
                        "Failed to submit session id {}: {e}",
                        params.session_id
                    ));
                    write_service_error(out_parcel, &e.message)
                }
            }
        }

        // 2. void markStagedSessionReady(int session_id)
        TX_MARK_STAGED_SESSION_READY => {
            let session_id = match read_i32(in_parcel) {
                Ok(id) => id,
                Err(e) => return e,
            };
            log_info(&format!(
                "markStagedSessionReady() received, session_id={session_id}"
            ));
            if let Err(msg) = check_root_or_system("markStagedSessionReady") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.mark_staged_session_ready(session_id) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => {
                    log_error(&format!(
                        "Failed to mark session id {session_id} as ready: {e}"
                    ));
                    write_service_error(out_parcel, &e.message)
                }
            }
        }

        // 3. void markStagedSessionSuccessful(int session_id)
        TX_MARK_STAGED_SESSION_SUCCESSFUL => {
            let session_id = match read_i32(in_parcel) {
                Ok(id) => id,
                Err(e) => return e,
            };
            log_info(&format!(
                "markStagedSessionSuccessful() received, session_id={session_id}"
            ));
            if let Err(msg) = check_root_or_system("markStagedSessionSuccessful") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.mark_staged_session_successful(session_id) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => {
                    log_error(&format!(
                        "Failed to mark session {session_id} as SUCCESS: {e}"
                    ));
                    write_illegal_argument_error(out_parcel, &e.message)
                }
            }
        }

        // 4. ApexSessionInfo[] getSessions()
        TX_GET_SESSIONS => {
            log_info("getSessions() received by ApexService");
            if let Err(msg) = check_root_or_system("getSessions") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.get_sessions() {
                Ok(sessions) => {
                    let rc = write_ok_status(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    match write_apex_session_info_vec(out_parcel, &sessions) {
                        Ok(()) => STATUS_OK,
                        Err(e) => e,
                    }
                }
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 5. ApexSessionInfo getStagedSessionInfo(int session_id)
        TX_GET_STAGED_SESSION_INFO => {
            let session_id = match read_i32(in_parcel) {
                Ok(id) => id,
                Err(e) => return e,
            };
            log_info(&format!(
                "getStagedSessionInfo() received, session_id={session_id}"
            ));
            if let Err(msg) = check_root_or_system("getStagedSessionInfo") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.get_staged_session_info(session_id) {
                Ok(session) => {
                    let rc = write_ok_status(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    match write_apex_session_info(out_parcel, Some(&session)) {
                        Ok(()) => STATUS_OK,
                        Err(e) => e,
                    }
                }
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 6. ApexInfo[] getStagedApexInfos(in ApexSessionParams params)
        TX_GET_STAGED_APEX_INFOS => {
            let params = match read_apex_session_params(in_parcel) {
                Ok(p) => p,
                Err(e) => return e,
            };
            log_info(&format!(
                "getStagedApexInfos() received, session_id={} child_sessions={:?}",
                params.session_id, params.child_session_ids
            ));
            if let Err(msg) = check_root_or_system("getStagedApexInfos") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.get_staged_apex_infos(&params) {
                Ok(infos) => {
                    let rc = write_ok_status(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    match write_apex_info_vec(out_parcel, &infos) {
                        Ok(()) => STATUS_OK,
                        Err(e) => e,
                    }
                }
                Err(e) => {
                    log_error(&format!(
                        "Failed to getStagedApexInfos session_id={}: {e}",
                        params.session_id
                    ));
                    write_service_error(out_parcel, &e.message)
                }
            }
        }

        // 7. ApexInfo[] getActivePackages()
        TX_GET_ACTIVE_PACKAGES => {
            log_info("getActivePackages() received by ApexService");
            if let Err(msg) = check_root_system_or_keystore("getActivePackages") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.get_active_packages() {
                Ok(packages) => {
                    let rc = write_ok_status(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    match write_apex_info_vec(out_parcel, &packages) {
                        Ok(()) => STATUS_OK,
                        Err(e) => e,
                    }
                }
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 8. ApexInfo[] getAllPackages()
        TX_GET_ALL_PACKAGES => {
            log_info("getAllPackages() received by ApexService");
            if let Err(msg) = check_root_or_system("getAllPackages") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.get_all_packages() {
                Ok(packages) => {
                    let rc = write_ok_status(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    match write_apex_info_vec(out_parcel, &packages) {
                        Ok(()) => STATUS_OK,
                        Err(e) => e,
                    }
                }
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 9. void abortStagedSession(int session_id)
        TX_ABORT_STAGED_SESSION => {
            let session_id = match read_i32(in_parcel) {
                Ok(id) => id,
                Err(e) => return e,
            };
            log_info(&format!(
                "abortStagedSession() received, session_id={session_id}"
            ));
            if let Err(msg) = check_root_or_system("abortStagedSession") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.abort_staged_session(session_id) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => write_illegal_argument_error(out_parcel, &e.message),
            }
        }

        // 10. void revertActiveSessions()
        TX_REVERT_ACTIVE_SESSIONS => {
            log_info("revertActiveSessions() received by ApexService");
            if let Err(msg) = check_root_or_system("revertActiveSessions") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.revert_active_sessions() {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => write_illegal_argument_error(out_parcel, &e.message),
            }
        }

        // 11. void snapshotCeData(int user_id, int rollback_id, in @utf8InCpp String apex_name)
        TX_SNAPSHOT_CE_DATA => {
            let user_id = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let rollback_id = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let apex_name = match read_string(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            log_info(&format!(
                "snapshotCeData() received user_id={user_id} rollback_id={rollback_id} apex_name={apex_name}"
            ));
            if let Err(msg) = check_root_or_system("snapshotCeData") {
                return write_security_error(out_parcel, &msg);
            }
            if let Err(msg) = validate_apex_name(&apex_name) {
                return write_illegal_argument_error(out_parcel, &msg);
            }
            match engine.snapshot_ce_data(user_id, rollback_id, &apex_name) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 12. void restoreCeData(int user_id, int rollback_id, in @utf8InCpp String apex_name)
        TX_RESTORE_CE_DATA => {
            let user_id = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let rollback_id = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let apex_name = match read_string(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            log_info(&format!(
                "restoreCeData() received user_id={user_id} rollback_id={rollback_id} apex_name={apex_name}"
            ));
            if let Err(msg) = check_root_or_system("restoreCeData") {
                return write_security_error(out_parcel, &msg);
            }
            if let Err(msg) = validate_apex_name(&apex_name) {
                return write_illegal_argument_error(out_parcel, &msg);
            }
            match engine.restore_ce_data(user_id, rollback_id, &apex_name) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 13. void destroyDeSnapshots(int rollback_id)
        TX_DESTROY_DE_SNAPSHOTS => {
            let rollback_id = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            log_info(&format!(
                "destroyDeSnapshots() received rollback_id={rollback_id}"
            ));
            if let Err(msg) = check_root_or_system("destroyDeSnapshots") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.destroy_de_snapshots(rollback_id) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 14. void destroyCeSnapshots(int user_id, int rollback_id)
        TX_DESTROY_CE_SNAPSHOTS => {
            let user_id = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let rollback_id = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            log_info(&format!(
                "destroyCeSnapshots() received user_id={user_id} rollback_id={rollback_id}"
            ));
            if let Err(msg) = check_root_or_system("destroyCeSnapshots") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.destroy_ce_snapshots(user_id, rollback_id) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 15. void destroyCeSnapshotsNotSpecified(int user_id, in int[] retain_rollback_ids)
        TX_DESTROY_CE_SNAPSHOTS_NOT_SPECIFIED => {
            let user_id = match read_i32(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let retain_ids = match read_i32_vec(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            log_info(&format!(
                "destroyCeSnapshotsNotSpecified() received user_id={user_id} retain_ids={retain_ids:?}"
            ));
            if let Err(msg) = check_root_or_system("destroyCeSnapshotsNotSpecified") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.destroy_ce_snapshots_not_specified(user_id, &retain_ids) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 16. void unstagePackages(in @utf8InCpp List<String> active_package_paths)
        TX_UNSTAGE_PACKAGES => {
            let paths = match read_string_vec(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            log_info(&format!(
                "unstagePackages() received, paths={}",
                paths.join(",")
            ));
            if let Err(msg) = check_root_or_system("unstagePackages") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.unstage_packages(&paths) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => {
                    log_error(&format!("Failed to unstage {}: {e}", paths.join(",")));
                    write_service_error(out_parcel, &e.message)
                }
            }
        }

        // 17. void stagePackages(in @utf8InCpp List<String> package_tmp_paths)
        TX_STAGE_PACKAGES => {
            let paths = match read_string_vec(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            log_info(&format!(
                "stagePackages() received, paths={}",
                paths.join(",")
            ));
            if let Err(msg) = check_debuggable("stagePackages") {
                return write_security_error(out_parcel, &msg);
            }
            if let Err(msg) = check_root("stagePackages") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.stage_packages(&paths) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => {
                    log_error(&format!("Failed to stage {}: {e}", paths.join(",")));
                    write_service_error(out_parcel, &e.message)
                }
            }
        }

        // 18. void resumeRevertIfNeeded()
        TX_RESUME_REVERT_IF_NEEDED => {
            log_info("resumeRevertIfNeeded() received by ApexService");
            if let Err(msg) = check_debuggable("resumeRevertIfNeeded") {
                return write_security_error(out_parcel, &msg);
            }
            if let Err(msg) = check_root("resumeRevertIfNeeded") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.resume_revert_if_needed() {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => write_illegal_argument_error(out_parcel, &e.message),
            }
        }

        // 19. void recollectPreinstalledData()
        TX_RECOLLECT_PREINSTALLED_DATA => {
            log_info("recollectPreinstalledData() received by ApexService");
            if let Err(msg) = check_debuggable("recollectPreinstalledData") {
                return write_security_error(out_parcel, &msg);
            }
            if let Err(msg) = check_root("recollectPreinstalledData") {
                return write_security_error(out_parcel, &msg);
            }
            let builtin_dirs: Vec<String> = BUILT_IN_APEX_DIRS
                .iter()
                .map(|dir| (*dir).to_string())
                .collect();
            match engine.recollect_preinstalled_data(&builtin_dirs) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 20. void markBootCompleted()
        TX_MARK_BOOT_COMPLETED => {
            log_info("markBootCompleted() received by ApexService");
            if let Err(msg) = check_root_or_system("markBootCompleted") {
                return write_security_error(out_parcel, &msg);
            }
            if let Err(e) = engine.mark_boot_completed() {
                log_warn(&format!("markBootCompleted warning: {e}"));
            }
            allow_service_shutdown();
            write_ok_status(out_parcel)
        }

        // 21. long calculateSizeForCompressedApex(in CompressedApexInfoList list)
        TX_CALCULATE_SIZE_FOR_COMPRESSED_APEX => {
            let list = match read_compressed_apex_info_list(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            log_info("calculateSizeForCompressedApex() received by ApexService");
            if let Err(msg) = check_root_or_system("calculateSizeForCompressedApex") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.calculate_size_for_compressed_apex(&list) {
                Ok(required) => {
                    let rc = write_ok_status(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    match write_i64(out_parcel, required) {
                        Ok(()) => STATUS_OK,
                        Err(e) => e,
                    }
                }
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 22. void reserveSpaceForCompressedApex(in CompressedApexInfoList list)
        TX_RESERVE_SPACE_FOR_COMPRESSED_APEX => {
            let list = match read_compressed_apex_info_list(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            log_info("reserveSpaceForCompressedApex() received by ApexService");
            if let Err(msg) = check_root_or_system("reserveSpaceForCompressedApex") {
                return write_security_error(out_parcel, &msg);
            }
            match engine.reserve_space_for_compressed_apex(&list) {
                Ok(()) => write_ok_status(out_parcel),
                Err(e) => write_service_error(out_parcel, &e.message),
            }
        }

        // 23. ApexInfo installAndActivatePackage(in @utf8InCpp String packagePath, boolean force)
        TX_INSTALL_AND_ACTIVATE_PACKAGE => {
            let package_path = match read_string(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let force = match read_bool(in_parcel) {
                Ok(v) => v,
                Err(e) => return e,
            };
            log_info(&format!(
                "installAndActivatePackage() received path={package_path} force={force}"
            ));
            if let Err(msg) = check_root_or_system("installAndActivatePackage") {
                return write_security_error(out_parcel, &msg);
            }
            if force {
                if let Err(msg) = check_debuggable("Forced non-staged APEX update") {
                    return write_security_error(out_parcel, &msg);
                }
            }
            match engine.install_and_activate_package(&package_path, force) {
                Ok(info) => {
                    let rc = write_ok_status(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    match write_apex_info(out_parcel, &info) {
                        Ok(()) => STATUS_OK,
                        Err(e) => e,
                    }
                }
                Err(e) => {
                    log_error(&format!("Failed to install package {package_path}: {e}"));
                    write_service_error(out_parcel, &e.message)
                }
            }
        }

        other => {
            log_warn(&format!("Unknown IApexService transaction code: {other}"));
            STATUS_UNKNOWN_TRANSACTION
        }
    }
}

// ---------------------------------------------------------------------------
// Raw FD output helper (borrows fd without taking ownership)
// ---------------------------------------------------------------------------

fn write_all_fd(fd: c_int, text: &str) {
    if fd < 0 {
        return;
    }
    let bytes = text.as_bytes();
    let mut written = 0usize;
    while written < bytes.len() {
        let rc = unsafe {
            write(
                fd,
                bytes.as_ptr().add(written) as *const c_void,
                bytes.len() - written,
            )
        };
        if rc > 0 {
            written += rc as usize;
        } else if rc == 0 {
            break;
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }
}

fn format_apex_info_line(pkg: &ApexPackageInfo) -> String {
    format!(
        "Module: {} Version: {} VersionName: {} Path: {} IsActive: {} IsFactory: {} Partition: {}\n",
        pkg.module_name,
        pkg.version_code,
        pkg.version_name,
        pkg.module_path,
        pkg.is_active,
        pkg.is_factory,
        package_partition(pkg).as_xml_str(),
    )
}

unsafe fn collect_c_args(argv: *mut *const c_char, argc: u32) -> Vec<String> {
    if argv.is_null() || argc == 0 {
        return Vec::new();
    }
    let n = (argc as usize).min(256);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let p = *argv.add(i);
        if p.is_null() {
            out.push(String::new());
        } else {
            out.push(CStr::from_ptr(p).to_string_lossy().into_owned());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// `dumpsys apexservice` (`on_dump`)
// ---------------------------------------------------------------------------

unsafe extern "C" fn on_dump(
    binder: *mut AIBinder,
    fd: c_int,
    args: *mut *const c_char,
    num_args: u32,
) -> binder_status_t {
    let Some(engine) = get_engine(binder) else {
        return STATUS_BAD_VALUE;
    };

    let arg_list = collect_c_args(args, num_args);
    if let Some(first) = arg_list.first() {
        if matches!(first.as_str(), "config" | "sessions" | "mounts" | "metrics" | "all") {
            let report = dump_state(engine, Some(first.as_str()));
            write_all_fd(fd, &report);
            return STATUS_OK;
        }
    }

    let mut out = String::with_capacity(4096);
    out.push_str("ACTIVE PACKAGES:\n");
    if let Err(msg) = check_root_system_or_keystore("getActivePackages") {
        let _ = writeln!(out, "Failed to retrieve packages: {msg}");
        write_all_fd(fd, &out);
        return STATUS_BAD_VALUE;
    }

    match engine.get_active_packages() {
        Ok(packages) => {
            for pkg in &packages {
                out.push_str(&format_apex_info_line(pkg));
            }
        }
        Err(e) => {
            let _ = writeln!(out, "Failed to retrieve packages: {e}");
            write_all_fd(fd, &out);
            return STATUS_BAD_VALUE;
        }
    }

    out.push_str("SESSIONS:\n");
    if let Ok(sessions) = engine.get_sessions() {
        for session in &sessions {
            let _ = write!(out, "Session ID: {}", session.id);
            if !session.child_session_ids.is_empty() {
                out.push_str("Child IDs:");
                for child_id in &session.child_session_ids {
                    let _ = write!(out, " {child_id}");
                }
            }
            let _ = write!(out, " State: {}", session.state.as_str());
            if !session.crashing_native_process.is_empty() {
                let _ = write!(out, " Revert Reason: {}", session.crashing_native_process);
            }
            if !session.error_message.is_empty() {
                let _ = write!(out, " Error Message: {}", session.error_message);
            }
            out.push('\n');
        }
    }

    write_all_fd(fd, &out);
    STATUS_OK
}

// ---------------------------------------------------------------------------
// `cmd apexservice` (`on_shell_command`)
// ---------------------------------------------------------------------------

fn print_shell_help(fd: c_int, prefix: Option<&str>) {
    let mut msg = String::with_capacity(512);
    if let Some(p) = prefix {
        msg.push_str(p);
        msg.push('\n');
    }
    msg.push_str(
        "ApexService:\n\
         \x20 help - display this help\n\
         \x20 getAllPackages - return the list of all packages\n\
         \x20 getActivePackages - return the list of active packages\n\
         \x20 getStagedSessionInfo [sessionId] - displays information about a given session previously submitted\n",
    );
    write_all_fd(fd, &msg);
}

unsafe extern "C" fn on_shell_command(
    binder: *mut AIBinder,
    in_fd: c_int,
    out_fd: c_int,
    err_fd: c_int,
    argv: *mut *const c_char,
    argc: u32,
) -> binder_status_t {
    if in_fd < 0 || out_fd < 0 || err_fd < 0 {
        return STATUS_BAD_VALUE;
    }
    let Some(engine) = get_engine(binder) else {
        return STATUS_BAD_VALUE;
    };

    let args = collect_c_args(argv, argc);
    if args.is_empty() {
        print_shell_help(err_fd, Some("No command given"));
        return STATUS_BAD_VALUE;
    }

    match args[0].as_str() {
        "help" => {
            if args.len() != 1 {
                print_shell_help(err_fd, Some("Help has no options"));
                return STATUS_BAD_VALUE;
            }
            print_shell_help(out_fd, None);
            STATUS_OK
        }

        "getAllPackages" => {
            if args.len() != 1 {
                print_shell_help(err_fd, Some("Unrecognized options"));
                return STATUS_BAD_VALUE;
            }
            if let Err(msg) = check_root_or_system("getAllPackages") {
                write_all_fd(err_fd, &format!("Failed to retrieve packages: {msg}\n"));
                return STATUS_BAD_VALUE;
            }
            match engine.get_all_packages() {
                Ok(packages) => {
                    let mut buf = String::with_capacity(4096);
                    for pkg in &packages {
                        buf.push_str(&format_apex_info_line(pkg));
                    }
                    write_all_fd(out_fd, &buf);
                    STATUS_OK
                }
                Err(e) => {
                    write_all_fd(err_fd, &format!("Failed to retrieve packages: {e}\n"));
                    STATUS_BAD_VALUE
                }
            }
        }

        "getActivePackages" => {
            if args.len() != 1 {
                print_shell_help(err_fd, Some("Unrecognized options"));
                return STATUS_BAD_VALUE;
            }
            if let Err(msg) = check_root_system_or_keystore("getActivePackages") {
                write_all_fd(err_fd, &format!("Failed to retrieve packages: {msg}\n"));
                return STATUS_BAD_VALUE;
            }
            match engine.get_active_packages() {
                Ok(packages) => {
                    let mut buf = String::with_capacity(4096);
                    for pkg in &packages {
                        buf.push_str(&format_apex_info_line(pkg));
                    }
                    write_all_fd(out_fd, &buf);
                    STATUS_OK
                }
                Err(e) => {
                    write_all_fd(err_fd, &format!("Failed to retrieve packages: {e}\n"));
                    STATUS_BAD_VALUE
                }
            }
        }

        "getStagedSessionInfo" => {
            if args.len() != 2 {
                print_shell_help(
                    err_fd,
                    Some("getStagedSessionInfo requires one session id"),
                );
                return STATUS_BAD_VALUE;
            }
            let session_id: i32 = match args[1].parse::<i32>() {
                Ok(id) if id >= 0 => id,
                _ => {
                    write_all_fd(
                        err_fd,
                        "Failed to parse session id. Must be an integer.\n",
                    );
                    return STATUS_BAD_VALUE;
                }
            };
            if let Err(msg) = check_root_or_system("getStagedSessionInfo") {
                write_all_fd(err_fd, &format!("Failed to query session: {msg}\n"));
                return STATUS_BAD_VALUE;
            }
            match engine.get_staged_session_info(session_id) {
                Ok(session) => {
                    let state = session.state;
                    let revert_reason = if session.crashing_native_process.is_empty() {
                        String::new()
                    } else {
                        format!(" revertReason: {}", session.crashing_native_process)
                    };
                    let line = format!(
                        "session_info:  isUnknown: {} isVerified: {} isStaged: {} isActivated: {} isActivationFailed: {}{}\n",
                        (state == SessionStateEnum::Unknown) as u8,
                        (state == SessionStateEnum::Verified) as u8,
                        (state == SessionStateEnum::Staged) as u8,
                        (state == SessionStateEnum::Activated) as u8,
                        (state == SessionStateEnum::ActivationFailed) as u8,
                        revert_reason,
                    );
                    write_all_fd(out_fd, &line);
                    STATUS_OK
                }
                Err(e) => {
                    write_all_fd(err_fd, &format!("Failed to query session: {e}\n"));
                    STATUS_BAD_VALUE
                }
            }
        }

        _ => {
            print_shell_help(err_fd, None);
            STATUS_BAD_VALUE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binder_ffi::{free_mock_parcel, new_mock_parcel, AParcel_setDataPosition};

    #[test]
    fn apex_session_params_wire_round_trip() {
        unsafe {
            let p = new_mock_parcel();
            let start = write_parcelable_header(p).unwrap();
            write_i32(p, 1234).unwrap();
            crate::binder_ffi::write_i32_vec(p, &[10, 20]).unwrap();
            write_bool(p, true).unwrap();
            write_bool(p, false).unwrap();
            write_i32(p, 99).unwrap();
            finish_parcelable_header(p, start).unwrap();

            assert_eq!(AParcel_setDataPosition(p, 0), STATUS_OK);
            let parsed = read_apex_session_params(p).unwrap();
            assert_eq!(parsed.session_id, 1234);
            assert_eq!(parsed.child_session_ids, vec![10, 20]);
            assert!(parsed.has_rollback_enabled);
            assert!(!parsed.is_rollback);
            assert_eq!(parsed.rollback_id, 99);
            free_mock_parcel(p);
        }
    }

    #[test]
    fn compressed_apex_info_list_wire_round_trip() {
        unsafe {
            let p = new_mock_parcel();
            let list_start = write_parcelable_header(p).unwrap();
            write_i32(p, 1).unwrap();
            let item_start = write_parcelable_header(p).unwrap();
            write_string(p, "com.android.art").unwrap();
            write_i64(p, 350090000).unwrap();
            write_i64(p, 64 * 1024 * 1024).unwrap();
            finish_parcelable_header(p, item_start).unwrap();
            finish_parcelable_header(p, list_start).unwrap();

            assert_eq!(AParcel_setDataPosition(p, 0), STATUS_OK);
            let parsed = read_compressed_apex_info_list(p).unwrap();
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].module_name, "com.android.art");
            assert_eq!(parsed[0].version_code, 350090000);
            assert_eq!(parsed[0].decompressed_size, 64 * 1024 * 1024);
            free_mock_parcel(p);
        }
    }

    #[test]
    fn validate_apex_name_rejects_traversal() {
        assert!(validate_apex_name("com.android.art").is_ok());
        assert!(validate_apex_name("").is_err());
        assert!(validate_apex_name(".").is_err());
        assert!(validate_apex_name("..").is_err());
        assert!(validate_apex_name("../etc").is_err());
        assert!(validate_apex_name("a/b").is_err());
    }
}
