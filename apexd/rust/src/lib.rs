//! `libapexd_rs` — Native SM8735-optimized Pure Rust core and daemon library for AOSP `apexd`.
//!
//! Zero external crate dependencies (pure `std` + `core` + Linux syscalls + ARMv9.2
//! `+neon,+crc,+aes,+sha2,+sha3,+lse,-sve,-sve2`).
//! Designed for `bootstrap: true` cold-boot critical path on Poco F7 (onyx / SM8735).

#![allow(clippy::all)]
#![allow(clippy::undocumented_unsafe_blocks)]
#![allow(unsafe_op_in_unsafe_fn)]

// Existing FFI acceleration modules (all `extern "C"` exports preserved for `libapexd_rs`).
pub mod apex_path;
pub mod hex_simd;
pub mod loop_ctrl;
pub mod manifest_fast;
pub mod mount_scan;
pub mod session_guard;
pub mod sha256_hw;
pub mod sha512_fast;
pub mod verity_merkle;
pub mod zip_eocd;

// Pure Rust `apexd` daemon modules.
pub mod apex_file;
pub mod apex_repo;
pub mod avb_verify;
pub mod binder_ffi;
pub mod blocklist;
pub mod checkpoint;
pub mod config;
pub mod constants;
pub mod database;
pub mod dm_ioctl;
pub mod dump;
pub mod engine;
pub mod image_manager;
pub mod info_list_xml;
pub mod lifecycle;
pub mod manifest;
pub mod metrics;
pub mod mount_ctrl;
pub mod proto_wire;
pub mod rollback;
pub mod selinux;
pub mod service;
pub mod session;
pub mod sysprop;
