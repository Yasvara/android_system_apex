//! Diagnostic state dumping for `apexd --dump [config|sessions|mounts]`.
//!
//! Mirrors AOSP `apexd_dump.cpp` output format so existing CTS, `dumpsys`, and
//! debugging scripts parse the pure-Rust `apexd` output identically.

use std::fmt::Write as _;

use crate::apex_file::ApexFile;
use crate::engine::ApexdEngine;

/// Formats a slice of `Display` values as a comma-separated string.
fn join_csv<T: std::fmt::Display>(values: &[T]) -> String {
    let mut out = String::new();
    for (idx, v) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}", v);
    }
    out
}

/// Appends the `config:` line matching `apexd_dump.cpp::DumpConfig`.
fn dump_config(engine: &ApexdEngine, out: &mut String) {
    let cfg = engine.get_config();
    let _ = writeln!(
        out,
        "config: is_vm_mode={} mount_before_data={} apex_root={} active_apex_dir={} sessions_dir={}",
        cfg.is_vm_mode,
        cfg.mount_before_data,
        cfg.apex_root,
        cfg.active_apex_dir,
        cfg.sessions_dir,
    );
}

/// Appends `session:` lines matching `apexd_dump.cpp::DumpSessions`.
fn dump_sessions(engine: &ApexdEngine, out: &mut String) {
    let sessions = match engine.get_sessions() {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(out, "sessions: (err: {})", e);
            return;
        }
    };

    for session in &sessions {
        let _ = write!(
            out,
            "session: id={} state={}",
            session.id,
            session.state.as_str(),
        );
        if !session.child_session_ids.is_empty() {
            let _ = write!(
                out,
                " child_session_ids={}",
                join_csv(&session.child_session_ids)
            );
        }
        let _ = write!(out, " build_fingerprint={}", session.build_fingerprint);
        let _ = write!(out, " apex_names={}", join_csv(&session.apex_names));
        if session.rollback_enabled {
            out.push_str(" rollback_enabled=true");
        }
        if session.is_rollback {
            let _ = write!(out, " is_rollback=true rollback_id={}", session.rollback_id);
        }
        if !session.crashing_native_process.is_empty() {
            let _ = write!(
                out,
                " crashing_native_process={}",
                session.crashing_native_process
            );
        }
        if !session.error_message.is_empty() {
            let _ = write!(out, " error_message={}", session.error_message);
        }
        if !session.apex_images.is_empty() {
            let _ = write!(out, " apex_images={}", join_csv(&session.apex_images));
        }
        out.push('\n');
    }
}

/// Appends `mount:` lines matching `apexd_dump.cpp::DumpMounts`.
fn dump_mounts(engine: &ApexdEngine, out: &mut String) {
    let mounts = engine.get_mounted_snapshot();

    for (_pkg_name, data) in &mounts {
        let _ = write!(out, "mount: mount_point={}", data.mount_point);
        if !data.device_name.is_empty() {
            let _ = write!(out, " device={}", data.device_name);
        }
        if !data.loop_name.is_empty() {
            let _ = write!(out, " loop={}", data.loop_name);
        }
        if !data.hashtree_loop_name.is_empty() {
            let _ = write!(out, " hashtree_loop={}", data.hashtree_loop_name);
        }
        let _ = write!(out, " apex={}", data.full_path);

        let fs_str = ApexFile::open(&data.full_path)
            .ok()
            .and_then(|f| f.fs_type.clone())
            .unwrap_or_else(|| "(err)".to_string());
        let _ = writeln!(
            out,
            " fs={} latest={} temp={}",
            fs_str, data.is_latest, data.is_temp_mount
        );
    }
}

/// Appends a single `metrics:` line summarizing atomic counters.
fn dump_metrics(engine: &ApexdEngine, out: &mut String) {
    let _ = writeln!(out, "metrics: {}", engine.metrics().format_summary());
}

/// Dumps `apexd` runtime state.
///
/// Supported filters:
/// - `None` (all sections: `config`, `sessions`, `mounts`, `metrics`)
/// - `Some("config")`
/// - `Some("sessions")`
/// - `Some("mounts")`
/// - `Some("metrics")`
pub fn dump_state(engine: &ApexdEngine, filter: Option<&str>) -> String {
    let mut out = String::with_capacity(2048);
    match filter {
        None | Some("all") => {
            dump_config(engine, &mut out);
            dump_sessions(engine, &mut out);
            dump_mounts(engine, &mut out);
            dump_metrics(engine, &mut out);
        }
        Some("config") => dump_config(engine, &mut out),
        Some("sessions") => dump_sessions(engine, &mut out),
        Some("mounts") => dump_mounts(engine, &mut out),
        Some("metrics") => dump_metrics(engine, &mut out),
        Some(other) => {
            let _ = writeln!(out, "unknown dump filter: {}", other);
        }
    }
    out
}
