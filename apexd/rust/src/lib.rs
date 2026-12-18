//! `libapexd_rs` — Native SM8735-optimized Rust FFI core for AOSP `apexd`.
//!
//! Zero external crate dependencies (pure `std` + Linux syscalls + ARMv9.2 `+sha2,+crc,+neon,+lse`).
//! Designed for `bootstrap: true` cold-boot critical path on Poco F7 (onyx / SM8735).

#![allow(clippy::all)]
#![allow(clippy::undocumented_unsafe_blocks)]
#![allow(unsafe_op_in_unsafe_fn)]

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
