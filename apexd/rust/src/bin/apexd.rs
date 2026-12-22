//! Pure Rust `apexd` daemon entrypoint for Android (SM8735 / Yasvara OS).
//!
//! Zero external crate dependencies (pure `std` + `core` + `apexd_rs`).
//! Preserves exact AOSP `apexd_main.cpp` startup invariants, CLI subcommands,
//! exit codes, and Binder lazy-service daemon lifecycle.

use std::env;
use std::process;
use std::sync::Arc;

use apexd_rs::config::ApexdConfig;
use apexd_rs::dump::dump_state;
use apexd_rs::engine::ApexdEngine;
use apexd_rs::service::{allow_service_shutdown, join_apex_service, start_apex_service};

const SIGTERM: i32 = 15;

extern "C" {
    fn umask(mask: u32) -> u32;
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    fn _exit(status: i32) -> !;
}

/// Async-signal-safe `SIGTERM` handler matching `apexd_main.cpp`.
///
/// Exiting with code 0 avoids triggering `reboot_on_failure` during userspace
/// reboot when `init` terminates `apexd` with `SIGTERM`.
extern "C" fn handle_sigterm(_sig: i32) {
    unsafe {
        _exit(0);
    }
}

fn init_process_invariants() {
    // Set umask to 022 so files/dirs created by apexd (e.g., /apex/apex-info-list.xml)
    // remain world-readable by other processes.
    unsafe {
        umask(0o022);
        signal(SIGTERM, handle_sigterm);
    }
}

fn run_subcommand(args: &[String]) -> i32 {
    let subcmd = args[1].as_str();
    match subcmd {
        "--bootstrap" => {
            let engine = ApexdEngine::new(ApexdConfig::default_device());
            match engine.on_bootstrap() {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("apexd-bootstrap: failed: {e}");
                    1
                }
            }
        }
        "--unmount-all" => {
            let engine = ApexdEngine::new(ApexdConfig::default_device());
            match engine.unmount_all(false) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("apexd-unmount-all: failed: {e}");
                    1
                }
            }
        }
        "--otachroot-bootstrap" => {
            let also_include_staged = args
                .get(2)
                .map(|arg| arg == "--also-include-staged-apexes")
                .unwrap_or(false);
            let engine = ApexdEngine::new(ApexdConfig::default_device());
            match engine.on_ota_chroot_bootstrap(also_include_staged) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("apexd-otachroot: failed: {e}");
                    1
                }
            }
        }
        "--snapshotde" => {
            kmsg_err("apexd: --snapshotde starting");
            let engine = ApexdEngine::new(ApexdConfig::default_device());
            match engine.snapshot_de_apex_data_cli() {
                Ok(()) => {
                    kmsg_err("apexd: --snapshotde done (ready)");
                    0
                }
                Err(e) => {
                    kmsg_err(&format!("apexd-snapshotde: failed: {e}"));
                    1
                }
            }
        }
        "--dump" => {
            let filter = args.get(2).map(|s| s.as_str());
            let engine = ApexdEngine::new(ApexdConfig::default_device());
            let report = dump_state(&engine, filter);
            print!("{report}");
            0
        }
        "--vm" => {
            let engine = ApexdEngine::new(ApexdConfig::for_vm());
            match engine.on_start_in_vm_mode() {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("apexd-vm: failed: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("apexd: Unknown subcommand: {other}");
            1
        }
    }
}

fn kmsg_err(msg: &str) {
    eprintln!("{msg}");
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open("/dev/kmsg") {
        use std::io::Write;
        let _ = writeln!(f, "<3>{msg}");
    }
}

fn run_daemon() -> i32 {
    let engine = Arc::new(ApexdEngine::new(ApexdConfig::default_device()));
    let booting = !matches!(
        apexd_rs::sysprop::get_prop(apexd_rs::constants::APEX_STATUS_SYSPROP).as_str(),
        "activated" | "ready"
    );

    if booting {
        kmsg_err("apexd: on_start begin");
        if let Err(e) = engine.on_start() {
            kmsg_err(&format!("apexd: on_start failed: {e}"));
            return 1;
        }
        kmsg_err("apexd: on_start done");
    } else {
        kmsg_err("apexd: lazy initialize begin");
        if let Err(e) = engine.initialize() {
            kmsg_err(&format!("apexd: lazy initialize failed: {e}"));
            return 1;
        }
        kmsg_err("apexd: lazy initialize done");
    }

    // Register lazy `apexservice` and force-persist during boot sequence.
    kmsg_err("apexd: start_apex_service begin");
    if let Err(e) = start_apex_service(Arc::clone(&engine)) {
        kmsg_err(&format!("apexd: start_apex_service failed: {e}"));
        return 1;
    }
    kmsg_err("apexd: start_apex_service done");

    if booting {
        if let Err(e) = engine.on_all_packages_activated(false) {
            kmsg_err(&format!("apexd: on_all_packages_activated failed: {e}"));
            return 1;
        }
        kmsg_err("apexd: on_all_packages_activated done");
    } else {
        allow_service_shutdown();
    }

    // Blocks in the Binder thread pool until lazy shutdown after boot completes.
    join_apex_service();
    0
}

fn main() {
    init_process_invariants();

    let args: Vec<String> = env::args().collect();
    let exit_code = if args.len() > 1 {
        run_subcommand(&args)
    } else {
        run_daemon()
    };

    process::exit(exit_code);
}
