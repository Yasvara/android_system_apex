// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0
//
// C/C++ FFI header for libapexd_rs (system/apex/apexd Rust core).
// Target: SM8735 (Cortex-A720 + X4, ARMv9.2 +sha2,+crc,+neon,+lse).

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================================
// 1. sha256_hw.rs — ARMv8.2/v9.2 HW SHA-256 & 256 KiB streaming file digest
// ============================================================================
int32_t apexd_rs_sha256_bytes(const uint8_t* data, size_t len, uint8_t* out_digest);
int32_t apexd_rs_sha256_file_hex(const uint8_t* path_ptr, size_t path_len,
                                 uint8_t* out_hex, size_t out_cap);
int32_t apexd_rs_sha256_fd_range(int32_t fd, uint64_t offset, uint64_t length,
                                 uint8_t* out_digest);

// ============================================================================
// 2. sha512_fast.rs — Unrolled 64-bit SHA-512 & 256 KiB streaming file digest
// ============================================================================
int32_t apexd_rs_sha512_bytes(const uint8_t* data, size_t len, uint8_t* out_digest);
int32_t apexd_rs_sha512_file_hex(const uint8_t* path_ptr, size_t path_len,
                                 uint8_t* out_hex, size_t out_cap);

// ============================================================================
// 3. verity_merkle.rs — dm-verity SHA-256 Merkle tree root verifier (HW +sha2)
// ============================================================================
int32_t apexd_rs_verify_merkle_sha256(int32_t fd, uint64_t image_offset, uint64_t image_size,
                                      uint32_t block_size,
                                      const uint8_t* salt_ptr, size_t salt_len,
                                      const uint8_t* expected_root_ptr, size_t expected_root_len,
                                      uint8_t* out_actual_root);

// ============================================================================
// 4. hex_simd.rs — NEON hex encode/decode (strict) & constant-time compare
// ============================================================================
int32_t apexd_rs_bytes_to_hex(const uint8_t* src, size_t src_len,
                              uint8_t* dst, size_t dst_cap, bool uppercase);
int32_t apexd_rs_hex_to_bytes(const uint8_t* src, size_t src_len,
                              uint8_t* dst, size_t dst_cap);
bool apexd_rs_ct_eq(const uint8_t* a, const uint8_t* b, size_t len);

// ============================================================================
// 5. zip_eocd.rs — Zero-alloc APEX ZIP EOCD locator & HW IEEE CRC32
// ============================================================================
uint32_t apexd_rs_crc32_ieee(const uint8_t* data, size_t len, uint32_t seed);
int32_t apexd_rs_zip_find_entry(int32_t fd, const uint8_t* name_ptr, size_t name_len,
                                uint64_t* out_offset, uint64_t* out_size,
                                uint16_t* out_method, uint32_t* out_crc32);

// ============================================================================
// 6. apex_path.rs — NEON APEX name/mountpoint parser & HW CRC32C hash
// ============================================================================
int32_t apexd_rs_parse_mount_point(const uint8_t* path_ptr, size_t path_len,
                                   uint8_t* out_name, size_t out_name_cap,
                                   size_t* out_name_len, int64_t* out_version);
bool apexd_rs_validate_apex_name(const uint8_t* name_ptr, size_t name_len);
uint32_t apexd_rs_classify_block_dev(const uint8_t* name_ptr, size_t name_len);
uint64_t apexd_rs_hash_key(const uint8_t* data, size_t len);

// ============================================================================
// 7. loop_ctrl.rs — Loopback ioctl, LSE scheduler skip-cache & read_ahead_kb
// ============================================================================
int32_t apexd_rs_loop_configure_scheduler(const uint8_t* dev_ptr, size_t dev_len);
int32_t apexd_rs_loop_set_read_ahead_kb(const uint8_t* dev_ptr, size_t dev_len, uint32_t kb);
int32_t apexd_rs_loop_set_direct_io(int32_t loop_fd, bool enable);

// ============================================================================
// 8. mount_scan.rs — Zero-alloc /proc/mounts scan & parallel dir ops
// ============================================================================
int32_t apexd_rs_is_empty_dir(const uint8_t* path_ptr, size_t path_len);
int32_t apexd_rs_delete_dir_parallel(const uint8_t* path_ptr, size_t path_len,
                                     bool delete_root, uint32_t max_workers,
                                     uint64_t* out_removed);
int32_t apexd_rs_count_apex_mounts(const uint8_t* mounts_path_ptr, size_t mounts_path_len);

// ============================================================================
// 9. session_guard.rs — Crash-safe atomic file write & session FSM validator
// ============================================================================
int32_t apexd_rs_write_file_atomic(const uint8_t* path_ptr, size_t path_len,
                                   const uint8_t* data_ptr, size_t data_len, uint32_t mode);
bool apexd_rs_validate_session_transition(int32_t from_state, int32_t to_state);

// ============================================================================
// 10. manifest_fast.rs — Zero-alloc protobuf wire-format scanner for manifest
// ============================================================================
int32_t apexd_rs_peek_manifest_pb(const uint8_t* data_ptr, size_t data_len,
                                  uint8_t* out_name, size_t out_name_cap,
                                  size_t* out_name_len, int64_t* out_version,
                                  bool* out_no_code);

#ifdef __cplusplus
}
#endif
