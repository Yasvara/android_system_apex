//! Lock-free atomic telemetry and operational metrics for `apexd`.
//!
//! Pure Rust (`std`-only, zero external crates). Uses relaxed atomic counters
//! on ARMv9.2 LSE (`ldadd` / `swp`) for zero-contention hot-path recording.

use std::sync::atomic::{AtomicU64, Ordering};

/// Point-in-time plain snapshot of `ApexdMetrics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub activated_count: u64,
    pub failed_count: u64,
    pub decompressed_count: u64,
    pub sessions_submitted: u64,
    pub sessions_reverted: u64,
    pub boot_duration_ms: u64,
}

/// Atomic runtime metrics for `apexd` boot activation, decompression, and sessions.
pub struct ApexdMetrics {
    pub activated_count: AtomicU64,
    pub failed_count: AtomicU64,
    pub decompressed_count: AtomicU64,
    pub sessions_submitted: AtomicU64,
    pub sessions_reverted: AtomicU64,
    pub boot_duration_ms: AtomicU64,
}

impl Default for ApexdMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ApexdMetrics {
    /// Creates a zero-initialized `ApexdMetrics` instance.
    pub const fn new() -> Self {
        Self {
            activated_count: AtomicU64::new(0),
            failed_count: AtomicU64::new(0),
            decompressed_count: AtomicU64::new(0),
            sessions_submitted: AtomicU64::new(0),
            sessions_reverted: AtomicU64::new(0),
            boot_duration_ms: AtomicU64::new(0),
        }
    }

    /// Records a single APEX activation attempt (`success == true`) or failure (`false`).
    #[inline]
    pub fn record_activation(&self, success: bool) {
        if success {
            self.activated_count.fetch_add(1, Ordering::Relaxed);
        } else {
            self.failed_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a single compressed APEX (CAPEX) decompression event.
    #[inline]
    pub fn record_decompression(&self) {
        self.decompressed_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a staged session submission (`reverted == false`) or revert (`reverted == true`).
    #[inline]
    pub fn record_session(&self, reverted: bool) {
        if reverted {
            self.sessions_reverted.fetch_add(1, Ordering::Relaxed);
        } else {
            self.sessions_submitted.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records the measured boot-time activation duration in milliseconds.
    #[inline]
    pub fn set_boot_duration_ms(&self, duration_ms: u64) {
        self.boot_duration_ms.store(duration_ms, Ordering::Relaxed);
    }

    /// Captures a consistent-enough point-in-time snapshot of all counters.
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            activated_count: self.activated_count.load(Ordering::Relaxed),
            failed_count: self.failed_count.load(Ordering::Relaxed),
            decompressed_count: self.decompressed_count.load(Ordering::Relaxed),
            sessions_submitted: self.sessions_submitted.load(Ordering::Relaxed),
            sessions_reverted: self.sessions_reverted.load(Ordering::Relaxed),
            boot_duration_ms: self.boot_duration_ms.load(Ordering::Relaxed),
        }
    }

    /// Formats a compact single-line human- and machine-readable summary for `--dump` and logs.
    pub fn format_summary(&self) -> String {
        let s = self.snapshot();
        format!(
            "activated={} failed={} decompressed={} sessions_submitted={} sessions_reverted={} boot_duration_ms={}",
            s.activated_count,
            s.failed_count,
            s.decompressed_count,
            s.sessions_submitted,
            s.sessions_reverted,
            s.boot_duration_ms,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_counters_and_format() {
        let m = ApexdMetrics::new();
        m.record_activation(true);
        m.record_activation(true);
        m.record_activation(false);
        m.record_decompression();
        m.record_session(false);
        m.record_session(true);
        m.set_boot_duration_ms(142);

        let snap = m.snapshot();
        assert_eq!(snap.activated_count, 2);
        assert_eq!(snap.failed_count, 1);
        assert_eq!(snap.decompressed_count, 1);
        assert_eq!(snap.sessions_submitted, 1);
        assert_eq!(snap.sessions_reverted, 1);
        assert_eq!(snap.boot_duration_ms, 142);

        let summary = m.format_summary();
        assert!(summary.contains("activated=2"));
        assert!(summary.contains("failed=1"));
        assert!(summary.contains("decompressed=1"));
        assert!(summary.contains("boot_duration_ms=142"));
    }
}
