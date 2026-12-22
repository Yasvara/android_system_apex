//! Minimal Pure Rust `apexd.microdroid` VM entrypoint (SM8735 / Yasvara OS).
//!
//! Zero external crate dependencies (pure `std` + `core` + `apexd_rs`).
//! Preserves `apexd_microdroid.cpp` startup invariants and VM-mode activation.

use std::env;
use std::process;

use apexd_rs::config::ApexdConfig;
use apexd_rs::dump::dump_state;
use apexd_rs::engine::ApexdEngine;

const SIGTERM: i32 = 15;

extern "C" {
    fn umask(mask: u32) -> u32;
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    fn _exit(status: i32) -> !;
}

/// Async-signal-safe `SIGTERM` handler for graceful VM shutdown.
extern "C" fn handle_sigterm(_sig: i32) {
    unsafe {
        _exit(0);
    }
}

fn init_process_invariants() {
    // Ensure /apex/apex-info-list.xml and mounted paths are world-readable.
    unsafe {
        umask(0o022);
        signal(SIGTERM, handle_sigterm);
    }
}

fn main() {
    init_process_invariants();

    let args: Vec<String> = env::args().collect();
    let engine = ApexdEngine::new(ApexdConfig::for_vm());

    if args.get(1).map(|s| s.as_str()) == Some("--dump") {
        let filter = args.get(2).map(|s| s.as_str());
        print!("{}", dump_state(&engine, filter));
        process::exit(0);
    }

    match engine.on_start_in_vm_mode() {
        Ok(()) => process::exit(0),
        Err(e) => {
            eprintln!("apexd-vm: on_start_in_vm_mode failed: {e}");
            process::exit(1);
        }
    }
}
