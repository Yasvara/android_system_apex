//! Boot lifecycle tracking and crash/timeout monitoring for `apexd`.
//!
//! Mirrors AOSP `apexd_lifecycle.cpp` in pure Rust (`std`-only, zero external crates).
//! Tracks `apexd.status` boot phase transitions, monitors `sys.init.updatable_crashing`
//! and `sys.boot_completed`, and guards against boot hangs during active staged sessions.

use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::constants::{
    log_error, log_info, log_warn, ApexError, ApexResult, APEX_STATUS_ACTIVATED,
    APEX_STATUS_READY, APEX_STATUS_SYSPROP,
};
use crate::sysprop::get_prop;

/// Maximum number of 10-second wait intervals before declaring a boot timeout (600s total).
pub const MAX_WAIT_COUNT: u32 = 60;

/// Duration of each boot-status wait interval in seconds.
pub const WAIT_DURATION_SECS: u64 = 10;

/// Internal polling granularity within each wait interval (milliseconds).
const POLL_INTERVAL_MS: u64 = 250;

/// Sysprop set by `init` when an updatable native process is crashing.
const UPDATABLE_CRASHING_PROP: &str = "sys.init.updatable_crashing";

/// Sysprop naming the crashing updatable native process.
const UPDATABLE_CRASHING_PROCESS_PROP: &str = "sys.init.updatable_crashing_process_name";

/// Standard Android boot completion sysprop.
const BOOT_COMPLETED_PROP: &str = "sys.boot_completed";

/// Sentinel error reason used when boot exceeds `MAX_WAIT_COUNT * WAIT_DURATION_SECS`.
pub const BOOT_TIMEOUT_REASON: &str = "BootTimeout";

/// Thread-safe boot lifecycle state machine for `apexd`.
pub struct ApexdLifecycle {
    boot_completed: AtomicBool,
}

impl Default for ApexdLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl ApexdLifecycle {
    /// Creates a new `ApexdLifecycle` instance with `boot_completed = false`.
    pub const fn new() -> Self {
        Self {
            boot_completed: AtomicBool::new(false),
        }
    }

    /// Returns `true` if `apexd.status` has not yet reached `"activated"` or `"ready"`.
    pub fn is_booting(&self) -> bool {
        let status = get_prop(APEX_STATUS_SYSPROP);
        status != APEX_STATUS_READY && status != APEX_STATUS_ACTIVATED
    }

    /// Marks the device boot as completed, unblocking any thread in `wait_for_boot_status`.
    pub fn mark_boot_completed(&self) {
        log_info("ApexdLifecycle: marking boot completed");
        self.boot_completed.store(true, Ordering::Release);
    }

    /// Returns `true` once `mark_boot_completed()` has been invoked.
    pub fn is_boot_completed(&self) -> bool {
        self.boot_completed.load(Ordering::Acquire)
    }

    /// Blocks until boot completes, an updatable native process crashes, or boot times out.
    ///
    /// Returns `Ok(())` when `mark_boot_completed()` is called (or `sys.boot_completed == "1"`).
    /// Returns `Err(...)` if `sys.init.updatable_crashing == "1"` is detected so the caller
    /// can revert active staged sessions.
    pub fn wait_for_boot_status(&self) -> ApexResult<()> {
        self.wait_for_boot_status_with_session(false)
    }

    /// Blocks until boot completes, monitoring `sys.init.updatable_crashing` every 250ms
    /// in 10-second intervals. When `has_active_session` is `true`, triggers a boot-timeout
    /// error after `MAX_WAIT_COUNT * WAIT_DURATION_SECS` (600 seconds) so active staged
    /// sessions can be reverted to prevent a bootloop.
    pub fn wait_for_boot_status_with_session(&self, has_active_session: bool) -> ApexResult<()> {
        let mut wait_count: u32 = 0;
        let interval = Duration::from_secs(WAIT_DURATION_SECS);
        let poll_step = Duration::from_millis(POLL_INTERVAL_MS);

        while !self.is_boot_completed() {
            let interval_start = Instant::now();

            while interval_start.elapsed() < interval {
                if self.is_boot_completed() {
                    return Ok(());
                }

                // Fallback check against Android's sys.boot_completed property.
                if get_prop(BOOT_COMPLETED_PROP) == "1" {
                    log_info("ApexdLifecycle: observed sys.boot_completed=1");
                    self.boot_completed.store(true, Ordering::Release);
                    return Ok(());
                }

                // Detect crashing updatable native processes reported by init.
                if get_prop(UPDATABLE_CRASHING_PROP) == "1" {
                    let raw_name = get_prop(UPDATABLE_CRASHING_PROCESS_PROP);
                    let proc_name = if raw_name.is_empty() {
                        "[unknown]"
                    } else {
                        raw_name.as_str()
                    };
                    let msg = format!(
                        "Native process '{}' is crashing; revert required",
                        proc_name
                    );
                    log_error(&msg);
                    return Err(ApexError::new(msg));
                }

                thread::sleep(poll_step);
            }

            if has_active_session {
                wait_count += 1;
                if wait_count >= MAX_WAIT_COUNT {
                    let total_secs = WAIT_DURATION_SECS * u64::from(MAX_WAIT_COUNT);
                    let msg = format!(
                        "{}: system did not finish boot in {} seconds; revert required",
                        BOOT_TIMEOUT_REASON, total_secs
                    );
                    log_error(&msg);
                    return Err(ApexError::new(msg));
                }
                if wait_count % 6 == 0 {
                    log_warn(&format!(
                        "ApexdLifecycle: still waiting for boot completion ({}/{}s)",
                        u64::from(wait_count) * WAIT_DURATION_SECS,
                        u64::from(MAX_WAIT_COUNT) * WAIT_DURATION_SECS
                    ));
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lifecycle_boot_completed_flag() {
        let lc = ApexdLifecycle::new();
        assert!(!lc.is_boot_completed());
        lc.mark_boot_completed();
        assert!(lc.is_boot_completed());
        assert!(lc.wait_for_boot_status().is_ok());
    }
}
