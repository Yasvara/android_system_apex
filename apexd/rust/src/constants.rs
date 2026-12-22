//! Android 17 `apexd` constants, error types, partition mapping, bootstrap
//! APEX classification, and lightweight logging helpers.
//!
//! Zero external crate dependencies (`std`/`core` + `extern "C"` to `liblog`).

use std::error::Error;
use std::fmt;

/// Error type returned across pure-Rust `apexd` modules.
#[derive(Debug, Clone)]
pub struct ApexError {
    pub message: String,
    pub errno: i32,
}

/// Standard `Result` alias for `apexd` operations.
pub type ApexResult<T> = Result<T, ApexError>;

impl ApexError {
    /// Creates an error with no associated OS `errno` (`errno == 0`).
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            errno: 0,
        }
    }

    /// Creates an error with an explicit POSIX `errno`.
    pub fn with_errno(msg: impl Into<String>, errno: i32) -> Self {
        Self {
            message: msg.into(),
            errno,
        }
    }

    /// Captures `std::io::Error::last_os_error()` with contextual prefix `ctx`.
    pub fn last_os(ctx: &str) -> Self {
        let err = std::io::Error::last_os_error();
        let errno = err.raw_os_error().unwrap_or(0);
        Self {
            message: format!("{ctx}: {err}"),
            errno,
        }
    }
}

impl fmt::Display for ApexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.errno != 0 {
            write!(f, "{} (errno={})", self.message, self.errno)
        } else {
            f.write_str(&self.message)
        }
    }
}

impl Error for ApexError {}

impl From<std::io::Error> for ApexError {
    fn from(err: std::io::Error) -> Self {
        let errno = err.raw_os_error().unwrap_or(0);
        Self {
            message: err.to_string(),
            errno,
        }
    }
}

impl From<String> for ApexError {
    fn from(message: String) -> Self {
        Self { message, errno: 0 }
    }
}

/// Partition from which a pre-installed or brand-new APEX originates.
/// Matches `android::apex::ApexPartition` in `apex_constants.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ApexPartition {
    #[default]
    System,
    SystemExt,
    Product,
    Vendor,
    Odm,
}

impl ApexPartition {
    /// Returns the uppercase XML attribute value used in `apex-info-list.xml`
    /// (matches `CastPartition` in `apexd.cpp`).
    pub const fn as_xml_str(self) -> &'static str {
        match self {
            Self::System => "SYSTEM",
            Self::SystemExt => "SYSTEM_EXT",
            Self::Product => "PRODUCT",
            Self::Vendor => "VENDOR",
            Self::Odm => "ODM",
        }
    }
}

impl fmt::Display for ApexPartition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_xml_str())
    }
}

// ---------------------------------------------------------------------------
// Paths & suffixes — 1:1 with Android 17 `apex_constants.h` / `apexd_session.h`
// ---------------------------------------------------------------------------

pub const APEX_ROOT: &str = "/apex";
pub const APEX_DATA_DIR: &str = "/data/apex";
pub const ACTIVE_APEX_DIR: &str = "/data/apex/active";
pub const BACKUP_APEX_DIR: &str = "/data/apex/backup";
pub const DECOMPRESSED_APEX_DIR: &str = "/data/apex/decompressed";
pub const APEX_HASH_TREE_DIR: &str = "/data/apex/hashtree";
pub const SESSIONS_DIR: &str = "/metadata/apex/sessions";
pub const OLD_SESSIONS_DIR: &str = "/data/apex/sessions";
pub const STAGED_SESSIONS_DIR: &str = "/data/app-staging";
pub const APEX_INFO_LIST_FILE: &str = "/apex/apex-info-list.xml";

pub const APEX_PACKAGE_SUFFIX: &str = ".apex";
pub const COMPRESSED_APEX_PACKAGE_SUFFIX: &str = ".capex";
pub const DECOMPRESSED_APEX_PACKAGE_SUFFIX: &str = ".decompressed.apex";
pub const OTA_APEX_PACKAGE_SUFFIX: &str = ".ota.apex";

pub const MANIFEST_FILE_NAME: &str = "apex_manifest.pb";
pub const MANIFEST_FILE_NAME_JSON: &str = "apex_manifest.json";
pub const APEX_PAYLOAD_FILE_NAME: &str = "apex_payload.img";
pub const APEX_PUBKEY_FILE_NAME: &str = "apex_pubkey";
pub const ORIGINAL_APEX_FILE_NAME: &str = "original_apex";

// ---------------------------------------------------------------------------
// System properties — in-sync with `system/sepolicy/private/property_contexts`
// ---------------------------------------------------------------------------

pub const APEX_STATUS_SYSPROP: &str = "apexd.status";
pub const APEX_ALL_READY_SYSPROP: &str = "apex.all.ready";
pub const APEX_STATUS_STARTING: &str = "starting";
pub const APEX_STATUS_ACTIVATED: &str = "activated";
pub const APEX_STATUS_READY: &str = "ready";
pub const APEXD_CHANGED_ACTIVE_APEXES_SYSPROP: &str = "ro.apexd.changed_active_apexes";
pub const VM_PAYLOAD_METADATA_PARTITION_PROP: &str = "apexd.payload_metadata.path";

// ---------------------------------------------------------------------------
// Built-in, OTA, brand-new APEX, and metadata directories
// ---------------------------------------------------------------------------

pub const BUILT_IN_APEX_DIRS: &[&str] = &[
    "/system/apex",
    "/system_ext/apex",
    "/product/apex",
    "/vendor/apex",
    "/odm/apex",
];

pub const VENDOR_APEX_DIRS: &[&str] = &["/vendor/apex", "/odm/apex"];

pub const OTA_RESERVED_DIR: &str = "/data/apex/ota_reserved";

pub const BRAND_NEW_APEX_PUBKEY_DIRS: &[&str] = &[
    "/system/etc/brand_new_apex",
    "/system_ext/etc/brand_new_apex",
    "/product/etc/brand_new_apex",
    "/vendor/etc/brand_new_apex",
    "/odm/etc/brand_new_apex",
];

pub const BRAND_NEW_APEX_PUBKEY_SUFFIX: &str = ".avbpubkey";
pub const APEX_BLOCKLIST_FILE: &str = "blocklist.json";

pub const METADATA_IMAGES_DIR: &str = "/metadata/apex/images";
pub const METADATA_CONFIG_DIR: &str = "/metadata/apex/config";
pub const DATA_IMAGES_DIR: &str = "/data/apex/images";
pub const METADATA_VOLD_CHECKPOINT: &str = "/metadata/vold/checkpoint";

pub const ACTIVE_APEX_SELINUX_CTX: &str = "u:object_r:staging_data_file";

pub const DE_SYS_DATA_DIR: &str = "/data/misc";
pub const DE_N_DATA_DIR: &str = "/data/misc_de";
pub const CE_DATA_DIR: &str = "/data/misc_ce";
pub const APEX_DATA_SUB_DIR: &str = "apexdata";
pub const APEX_SNAPSHOT_SUB_DIR: &str = "apexrollback";
pub const PRE_RESTORE_SUFFIX: &str = "-prerestore";

/// Maps an APEX file path to its originating Android `ApexPartition`.
///
/// Handles both direct mount points (`/vendor/apex/...`) and `/system/`-nested
/// symlinks (`/system/vendor/apex/...`, `/vendor/odm/apex/...`).
pub fn partition_for_path(path: &str) -> ApexPartition {
    if path.starts_with("/system_ext/")
        || path == "/system_ext"
        || path.starts_with("/system/system_ext/")
    {
        ApexPartition::SystemExt
    } else if path.starts_with("/product/")
        || path == "/product"
        || path.starts_with("/system/product/")
    {
        ApexPartition::Product
    } else if path.starts_with("/odm/")
        || path == "/odm"
        || path.starts_with("/vendor/odm/")
    {
        ApexPartition::Odm
    } else if path.starts_with("/vendor/")
        || path == "/vendor"
        || path.starts_with("/system/vendor/")
    {
        ApexPartition::Vendor
    } else {
        ApexPartition::System
    }
}

/// Returns `true` if the APEX should be activated during `apexd --bootstrap`
/// (before `/data` is mounted), matching Android 17 `IsBootstrapApex()` in
/// `apexd.cpp`.
pub fn is_bootstrap_apex_name(
    name: &str,
    manifest_bootstrap: bool,
    manifest_vendor_bootstrap: bool,
) -> bool {
    if manifest_bootstrap || manifest_vendor_bootstrap {
        return true;
    }

    if matches!(
        name,
        "com.android.i18n" | "com.android.tzdata" | "com.android.virt" | "com.android.runtime"
    ) {
        return true;
    }

    if let Some(vndk_ver) = name.strip_prefix("com.android.vndk.v") {
        if !vndk_ver.is_empty() {
            let vendor_vndk = crate::sysprop::get_prop("ro.vndk.version");
            if !vendor_vndk.is_empty() && vendor_vndk == vndk_ver {
                return true;
            }
            let product_vndk = crate::sysprop::get_prop("ro.product.vndk.version");
            if !product_vndk.is_empty() && product_vndk == vndk_ver {
                return true;
            }
        }
    }

    if name == "com.android.adbd"
        && crate::sysprop::get_bool_prop("ro.boot.apex.early_adbd", false)
    {
        return true;
    }

    false
}

// ---------------------------------------------------------------------------
// Logging helpers (`__android_log_write` on Android, stderr/kmsg fallback)
// ---------------------------------------------------------------------------

const LOG_TAG: &str = "apexd";

#[cfg(target_os = "android")]
mod log_ffi {
    use std::ffi::CString;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::raw::{c_char, c_int};

    pub const ANDROID_LOG_DEBUG: c_int = 3;
    pub const ANDROID_LOG_INFO: c_int = 4;
    pub const ANDROID_LOG_WARN: c_int = 5;
    pub const ANDROID_LOG_ERROR: c_int = 6;

    extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    fn to_c_string_lossy(s: &str) -> CString {
        match CString::new(s) {
            Ok(c) => c,
            Err(_) => {
                let cleaned: Vec<u8> = s.bytes().filter(|&b| b != 0).collect();
                // SAFETY: all interior NUL bytes were removed.
                unsafe { CString::from_vec_unchecked(cleaned) }
            }
        }
    }

    pub fn write_log(prio: c_int, kmsg_level: u8, msg: &str) {
        let tag = to_c_string_lossy(super::LOG_TAG);
        let text = to_c_string_lossy(msg);
        let rc = unsafe { __android_log_write(prio, tag.as_ptr(), text.as_ptr()) };
        if rc < 0 {
            if let Ok(mut kmsg) = OpenOptions::new().write(true).open("/dev/kmsg") {
                let _ = writeln!(kmsg, "<{kmsg_level}>{}: {msg}", super::LOG_TAG);
            } else {
                eprintln!("{}: {msg}", super::LOG_TAG);
            }
        }
    }
}

#[cfg(not(target_os = "android"))]
mod log_ffi {
    pub const ANDROID_LOG_DEBUG: i32 = 3;
    pub const ANDROID_LOG_INFO: i32 = 4;
    pub const ANDROID_LOG_WARN: i32 = 5;
    pub const ANDROID_LOG_ERROR: i32 = 6;

    pub fn write_log(prio: i32, _kmsg_level: u8, msg: &str) {
        let level = match prio {
            ANDROID_LOG_DEBUG => "D",
            ANDROID_LOG_INFO => "I",
            ANDROID_LOG_WARN => "W",
            ANDROID_LOG_ERROR => "E",
            _ => "I",
        };
        eprintln!("{level}/{}: {msg}", super::LOG_TAG);
    }
}

/// Logs an informational message (`ANDROID_LOG_INFO`).
pub fn log_info(msg: &str) {
    log_ffi::write_log(log_ffi::ANDROID_LOG_INFO, 6, msg);
}

/// Logs a warning message (`ANDROID_LOG_WARN`).
pub fn log_warn(msg: &str) {
    log_ffi::write_log(log_ffi::ANDROID_LOG_WARN, 4, msg);
}

/// Logs an error message (`ANDROID_LOG_ERROR`).
pub fn log_error(msg: &str) {
    log_ffi::write_log(log_ffi::ANDROID_LOG_ERROR, 3, msg);
}

/// Logs a debug message (`ANDROID_LOG_DEBUG`).
pub fn log_debug(msg: &str) {
    log_ffi::write_log(log_ffi::ANDROID_LOG_DEBUG, 7, msg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apex_error_display_and_conversions() {
        let e1 = ApexError::new("plain error");
        assert_eq!(e1.errno, 0);
        assert_eq!(e1.to_string(), "plain error");

        let e2 = ApexError::with_errno("mount failed", 13);
        assert_eq!(e2.errno, 13);
        assert_eq!(e2.to_string(), "mount failed (errno=13)");

        let io_err = std::io::Error::from_raw_os_error(2);
        let e3: ApexError = io_err.into();
        assert_eq!(e3.errno, 2);

        let e4: ApexError = String::from("from string").into();
        assert_eq!(e4.message, "from string");
        assert_eq!(e4.errno, 0);
    }

    #[test]
    fn partition_xml_and_path_mapping() {
        assert_eq!(ApexPartition::default(), ApexPartition::System);
        assert_eq!(ApexPartition::System.as_xml_str(), "SYSTEM");
        assert_eq!(ApexPartition::SystemExt.as_xml_str(), "SYSTEM_EXT");
        assert_eq!(ApexPartition::Product.as_xml_str(), "PRODUCT");
        assert_eq!(ApexPartition::Vendor.as_xml_str(), "VENDOR");
        assert_eq!(ApexPartition::Odm.as_xml_str(), "ODM");

        assert_eq!(partition_for_path("/system/apex/foo.apex"), ApexPartition::System);
        assert_eq!(partition_for_path("/system_ext/apex/foo.apex"), ApexPartition::SystemExt);
        assert_eq!(partition_for_path("/system/system_ext/apex/foo.apex"), ApexPartition::SystemExt);
        assert_eq!(partition_for_path("/product/apex/foo.apex"), ApexPartition::Product);
        assert_eq!(partition_for_path("/system/product/apex/foo.apex"), ApexPartition::Product);
        assert_eq!(partition_for_path("/vendor/apex/foo.apex"), ApexPartition::Vendor);
        assert_eq!(partition_for_path("/system/vendor/apex/foo.apex"), ApexPartition::Vendor);
        assert_eq!(partition_for_path("/odm/apex/foo.apex"), ApexPartition::Odm);
        assert_eq!(partition_for_path("/vendor/odm/apex/foo.apex"), ApexPartition::Odm);
        assert_eq!(partition_for_path("/data/apex/active/foo.apex"), ApexPartition::System);
    }

    #[test]
    fn bootstrap_apex_classification() {
        assert!(is_bootstrap_apex_name("com.example.foo", true, false));
        assert!(is_bootstrap_apex_name("com.example.foo", false, true));
        assert!(is_bootstrap_apex_name("com.android.i18n", false, false));
        assert!(is_bootstrap_apex_name("com.android.tzdata", false, false));
        assert!(is_bootstrap_apex_name("com.android.virt", false, false));
        assert!(is_bootstrap_apex_name("com.android.runtime", false, false));
        assert!(!is_bootstrap_apex_name("com.android.media", false, false));
    }
}
