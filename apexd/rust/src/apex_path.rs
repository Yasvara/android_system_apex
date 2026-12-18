// Copyright (C) 2026 The Android Open Source Project / Yasvara OS
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! High-performance APEX mount point parsing, name validation, block device
//! classification, and dual-lane hardware CRC32C key hashing for `libapexd_rs`.
//!
//! Optimized for ARMv9.2 (`+neon,+crc`, Cortex-A720 / Cortex-X4) with
//! bit-identical portable scalar fallbacks for host testing (`x86_64`).

/// Negative Linux `EINVAL` returned on invalid input arguments.
pub const EINVAL: i32 = -22;
/// Negative Linux `ERANGE` returned when an output buffer is too small.
pub const ERANGE: i32 = -34;

/// Block device classification: unrecognized device name.
pub const BLOCK_DEV_UNKNOWN: u32 = 0;
/// Block device classification: loop device (`loop[0-9]+`).
pub const BLOCK_DEV_LOOP: u32 = 1;
/// Block device classification: device-mapper device (`dm-[0-9]+`).
pub const BLOCK_DEV_DM: u32 = 2;

const MAX_APEX_NAME_LEN: usize = 255;

const HASH_SEED_LO: u32 = 0xFFFF_FFFF;
const HASH_SEED_HI: u32 = 0x9E37_79B9;

/// Parses a non-empty ASCII base-10 non-negative `i64`.
#[inline]
fn parse_nonneg_i64(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: i64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as i64)?;
    }
    Some(acc)
}

/// Parses an APEX mount point path matching AOSP `apex_database.cpp` `ParseMountPoint`.
///
/// Extracts the basename after the final `'/'` and splits on `'@'` into
/// `(name, version)`. If there is no `'@'`, the name segment before `'@'` is
/// empty, or the version suffix is not a valid non-negative 64-bit integer,
/// returns `Ok((basename, -1))`.
///
/// Returns `Err(EINVAL)` if `path` is empty, contains NUL bytes, or has an
/// empty basename (e.g. `"/"` or a path ending in `'/'`).
pub fn parse_mount_point(path: &[u8]) -> Result<(&[u8], i64), i32> {
    if path.is_empty() || path.contains(&0) {
        return Err(EINVAL);
    }

    let basename = match path.iter().rposition(|&b| b == b'/') {
        Some(pos) => &path[pos + 1..],
        None => path,
    };

    if basename.is_empty() {
        return Err(EINVAL);
    }

    if let Some(at_pos) = basename.iter().position(|&b| b == b'@') {
        let name = &basename[..at_pos];
        let version_bytes = &basename[at_pos + 1..];
        if !name.is_empty() {
            if let Some(version) = parse_nonneg_i64(version_bytes) {
                return Ok((name, version));
            }
        }
    }

    Ok((basename, -1))
}

/// Scalar tail/fallback validator for APEX name bytes `[A-Za-z0-9._-]` and no `".."`.
#[inline]
fn validate_apex_name_tail(bytes: &[u8], mut prev_was_dot: bool) -> bool {
    for &b in bytes {
        let valid = b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-';
        if !valid {
            return false;
        }
        if b == b'.' {
            if prev_was_dot {
                return false;
            }
            prev_was_dot = true;
        } else {
            prev_was_dot = false;
        }
    }
    true
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn validate_apex_name_neon(name: &[u8]) -> bool {
    use core::arch::aarch64::{
        uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vextq_u8, vld1q_u8,
        vmaxvq_u8, vminvq_u8, vorrq_u8,
    };

    let len = name.len();
    let mut offset = 0usize;
    let mut prev_was_dot = false;

    // SAFETY: NEON is guaranteed enabled by `#[target_feature(enable = "neon")]`.
    // The loop invariant `offset + 16 <= len` ensures all 16-byte loads and
    // unchecked boundary reads remain strictly within `name`.
    unsafe {
        let min_ascii: uint8x16_t = vdupq_n_u8(b'-'); // 0x2D
        let max_ascii: uint8x16_t = vdupq_n_u8(b'z'); // 0x7A
        let zero: uint8x16_t = vdupq_n_u8(0);
        let d0: uint8x16_t = vdupq_n_u8(b'0');
        let d9: uint8x16_t = vdupq_n_u8(b'9');
        let ua: uint8x16_t = vdupq_n_u8(b'A');
        let uz: uint8x16_t = vdupq_n_u8(b'Z');
        let la: uint8x16_t = vdupq_n_u8(b'a');
        let lz: uint8x16_t = vdupq_n_u8(b'z');
        let dot: uint8x16_t = vdupq_n_u8(b'.');
        let dash: uint8x16_t = vdupq_n_u8(b'-');
        let under: uint8x16_t = vdupq_n_u8(b'_');

        while offset + 16 <= len {
            let v = vld1q_u8(name.as_ptr().add(offset));

            // 16-byte range pre-filter: fast reject NUL, control chars, spaces, and non-ASCII.
            let in_range = vandq_u8(vcgeq_u8(v, min_ascii), vcleq_u8(v, max_ascii));
            if vminvq_u8(in_range) == 0 {
                return false;
            }

            // Exact ASCII [A-Za-z0-9._-] class check across all 16 lanes.
            let is_digit = vandq_u8(vcgeq_u8(v, d0), vcleq_u8(v, d9));
            let is_upper = vandq_u8(vcgeq_u8(v, ua), vcleq_u8(v, uz));
            let is_lower = vandq_u8(vcgeq_u8(v, la), vcleq_u8(v, lz));
            let is_dot = vceqq_u8(v, dot);
            let is_dash = vceqq_u8(v, dash);
            let is_under = vceqq_u8(v, under);

            let valid = vorrq_u8(
                vorrq_u8(is_digit, is_upper),
                vorrq_u8(is_lower, vorrq_u8(is_dot, vorrq_u8(is_dash, is_under))),
            );
            if vminvq_u8(valid) == 0 {
                return false;
            }

            // Reject ".." across the 16-byte chunk boundary or within the vector.
            if prev_was_dot && *name.get_unchecked(offset) == b'.' {
                return false;
            }
            let shifted_dot = vextq_u8::<1>(is_dot, zero);
            if vmaxvq_u8(vandq_u8(is_dot, shifted_dot)) != 0 {
                return false;
            }

            prev_was_dot = *name.get_unchecked(offset + 15) == b'.';
            offset += 16;
        }
    }

    validate_apex_name_tail(&name[offset..], prev_was_dot)
}

/// Validates an APEX package name against strict AOSP naming rules:
/// - Length in `1..=255`
/// - ASCII characters in `[A-Za-z0-9._-]` only (implicitly rejects `'/'`, NUL, spaces, UTF-8)
/// - No leading or trailing `'.'`
/// - No consecutive `".."`
///
/// Uses a 16-byte NEON SIMD pre-filter and class validator on AArch64.
pub fn validate_apex_name(name: &[u8]) -> bool {
    let len = name.len();
    if len == 0 || len > MAX_APEX_NAME_LEN {
        return false;
    }
    if name[0] == b'.' || name[len - 1] == b'.' {
        return false;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            // SAFETY: NEON is mandatory on AArch64 (`aarch64-linux-android`).
            return unsafe { validate_apex_name_neon(name) };
        }
        validate_apex_name_tail(name, false)
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        validate_apex_name_tail(name, false)
    }
}

/// Classifies a block device name:
/// - `0` (`BLOCK_DEV_UNKNOWN`): unknown / unrecognized
/// - `1` (`BLOCK_DEV_LOOP`): starts with `"loop"` followed by one or more ASCII digits
/// - `2` (`BLOCK_DEV_DM`): starts with `"dm-"` followed by one or more ASCII digits
pub fn classify_block_dev(name: &[u8]) -> u32 {
    if let Some(rest) = name.strip_prefix(b"loop") {
        if !rest.is_empty() && rest.iter().all(u8::is_ascii_digit) {
            return BLOCK_DEV_LOOP;
        }
    } else if let Some(rest) = name.strip_prefix(b"dm-") {
        if !rest.is_empty() && rest.iter().all(u8::is_ascii_digit) {
            return BLOCK_DEV_DM;
        }
    }
    BLOCK_DEV_UNKNOWN
}

#[cfg(any(not(all(target_arch = "aarch64", target_feature = "crc")), test))]
const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

#[cfg(any(not(all(target_arch = "aarch64", target_feature = "crc")), test))]
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

#[cfg(any(not(all(target_arch = "aarch64", target_feature = "crc")), test))]
#[inline]
fn crc32c_u8_scalar(crc: u32, byte: u8) -> u32 {
    let idx = ((crc ^ (byte as u32)) & 0xFF) as usize;
    (crc >> 8) ^ CRC32C_TABLE[idx]
}

#[cfg(any(not(all(target_arch = "aarch64", target_feature = "crc")), test))]
#[inline]
fn crc32c_u64_scalar(mut crc: u32, word: u64) -> u32 {
    for b in word.to_le_bytes() {
        crc = crc32c_u8_scalar(crc, b);
    }
    crc
}

#[cfg(any(not(all(target_arch = "aarch64", target_feature = "crc")), test))]
fn hash_key_scalar(data: &[u8]) -> u64 {
    let len = data.len() as u64;
    let mut lo: u32 = HASH_SEED_LO ^ (len as u32);
    let mut hi: u32 = HASH_SEED_HI ^ ((len >> 32) as u32);

    let mut chunks = data.chunks_exact(16);
    for chunk in &mut chunks {
        let w0 = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let w1 = u64::from_le_bytes([
            chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
        ]);
        lo = crc32c_u64_scalar(lo, w0);
        hi = crc32c_u64_scalar(hi, w1);
    }

    let mut rem = chunks.remainder();
    if rem.len() >= 8 {
        let w = u64::from_le_bytes([
            rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6], rem[7],
        ]);
        lo = crc32c_u64_scalar(lo, w);
        hi = crc32c_u64_scalar(hi, w.rotate_left(32));
        rem = &rem[8..];
    }

    for (i, &b) in rem.iter().enumerate() {
        if (i & 1) == 0 {
            lo = crc32c_u8_scalar(lo, b);
        } else {
            hi = crc32c_u8_scalar(hi, b);
        }
    }

    let mix_lo = crc32c_u64_scalar(lo, hi as u64) ^ 0xFFFF_FFFF;
    let mix_hi = crc32c_u64_scalar(hi, lo as u64) ^ 0xFFFF_FFFF;
    ((mix_hi as u64) << 32) | (mix_lo as u64)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn hash_key_aarch64_crc(data: &[u8]) -> u64 {
    use core::arch::aarch64::{__crc32cb, __crc32cd};

    let len = data.len() as u64;
    let mut lo: u32 = HASH_SEED_LO ^ (len as u32);
    let mut hi: u32 = HASH_SEED_HI ^ ((len >> 32) as u32);

    let mut chunks = data.chunks_exact(16);
    for chunk in &mut chunks {
        let w0 = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let w1 = u64::from_le_bytes([
            chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14],
            chunk[15],
        ]);
        lo = __crc32cd(lo, w0);
        hi = __crc32cd(hi, w1);
    }

    let mut rem = chunks.remainder();
    if rem.len() >= 8 {
        let w = u64::from_le_bytes([
            rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6], rem[7],
        ]);
        lo = __crc32cd(lo, w);
        hi = __crc32cd(hi, w.rotate_left(32));
        rem = &rem[8..];
    }

    for (i, &b) in rem.iter().enumerate() {
        if (i & 1) == 0 {
            lo = __crc32cb(lo, b);
        } else {
            hi = __crc32cb(hi, b);
        }
    }

    let mix_lo = __crc32cd(lo, hi as u64) ^ 0xFFFF_FFFF;
    let mix_hi = __crc32cd(hi, lo as u64) ^ 0xFFFF_FFFF;
    ((mix_hi as u64) << 32) | (mix_lo as u64)
}

/// Computes a 64-bit dual-lane Castagnoli CRC32C hash of `data`.
///
/// On AArch64 with `+crc`, executes two independent hardware `__crc32cd` /
/// `__crc32cb` lanes in parallel to saturate Cortex-A720 / Cortex-X4 CRC
/// pipelines. Produces bit-identical output to the scalar Castagnoli fallback.
pub fn hash_key(data: &[u8]) -> u64 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: Compile-time `+crc` target feature is enabled.
        unsafe { hash_key_aarch64_crc(data) }
    }

    #[cfg(all(target_arch = "aarch64", not(target_feature = "crc")))]
    {
        if std::arch::is_aarch64_feature_detected!("crc") {
            // SAFETY: Runtime check confirmed AArch64 `crc` support.
            return unsafe { hash_key_aarch64_crc(data) };
        }
        hash_key_scalar(data)
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        hash_key_scalar(data)
    }
}

// ============================================================================
// C FFI Exports
// ============================================================================

/// C FFI entry point for [`parse_mount_point`].
///
/// # Safety
/// - `path_ptr` must be valid for reads of `path_len` bytes when `path_len > 0`.
/// - `out_name` must be valid for writes of `out_name_cap` bytes when `out_name_cap > 0`.
/// - `out_name_len` and `out_version` must be non-null, aligned, writable pointers.
///
/// Returns `0` on success, `EINVAL` (`-22`) on invalid input/null pointers, or
/// `ERANGE` (`-34`) if `out_name_cap` is smaller than the parsed name length
/// (in which case `*out_name_len` is updated with the required byte count).
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_parse_mount_point(
    path_ptr: *const u8,
    path_len: usize,
    out_name: *mut u8,
    out_name_cap: usize,
    out_name_len: *mut usize,
    out_version: *mut i64,
) -> i32 {
    if path_ptr.is_null() || path_len == 0 || out_name_len.is_null() || out_version.is_null() {
        return EINVAL;
    }
    if out_name.is_null() && out_name_cap > 0 {
        return EINVAL;
    }

    // SAFETY: Caller guarantees `path_ptr` is valid for `path_len` readable bytes.
    let path = unsafe { core::slice::from_raw_parts(path_ptr, path_len) };

    let (name, version) = match parse_mount_point(path) {
        Ok(parsed) => parsed,
        Err(err) => return err,
    };

    // SAFETY: `out_name_len` and `out_version` were checked non-null and are caller-owned.
    unsafe {
        *out_name_len = name.len();
        *out_version = version;
    }

    if out_name.is_null() || out_name_cap < name.len() {
        return ERANGE;
    }

    // SAFETY: `out_name` is non-null with capacity >= `name.len()`, and `name`
    // does not overlap with caller-provided output storage.
    unsafe {
        core::ptr::copy_nonoverlapping(name.as_ptr(), out_name, name.len());
        if out_name_cap > name.len() {
            *out_name.add(name.len()) = 0;
        }
    }

    0
}

/// C FFI entry point for [`validate_apex_name`].
///
/// # Safety
/// - `name_ptr` must be valid for reads of `name_len` bytes when `name_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_validate_apex_name(
    name_ptr: *const u8,
    name_len: usize,
) -> bool {
    if name_ptr.is_null() || name_len == 0 {
        return false;
    }
    // SAFETY: Caller guarantees `name_ptr` is valid for `name_len` readable bytes.
    let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
    validate_apex_name(name)
}

/// C FFI entry point for [`classify_block_dev`].
///
/// # Safety
/// - `name_ptr` must be valid for reads of `name_len` bytes when `name_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_classify_block_dev(
    name_ptr: *const u8,
    name_len: usize,
) -> u32 {
    if name_ptr.is_null() || name_len == 0 {
        return BLOCK_DEV_UNKNOWN;
    }
    // SAFETY: Caller guarantees `name_ptr` is valid for `name_len` readable bytes.
    let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
    classify_block_dev(name)
}

/// C FFI entry point for [`hash_key`].
///
/// # Safety
/// - `data` must be valid for reads of `len` bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_hash_key(data: *const u8, len: usize) -> u64 {
    if data.is_null() || len == 0 {
        return hash_key(&[]);
    }
    // SAFETY: Caller guarantees `data` is valid for `len` readable bytes.
    let slice = unsafe { core::slice::from_raw_parts(data, len) };
    hash_key(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate_apex_name_scalar_ref(name: &[u8]) -> bool {
        let len = name.len();
        if len == 0 || len > MAX_APEX_NAME_LEN {
            return false;
        }
        if name[0] == b'.' || name[len - 1] == b'.' {
            return false;
        }
        validate_apex_name_tail(name, false)
    }

    #[test]
    fn test_parse_mount_point_valid_versioned_and_active() {
        assert_eq!(
            parse_mount_point(b"/apex/com.android.art@340000000"),
            Ok((&b"com.android.art"[..], 340_000_000))
        );
        assert_eq!(
            parse_mount_point(b"/apex/com.android.art"),
            Ok((&b"com.android.art"[..], -1))
        );
        assert_eq!(
            parse_mount_point(b"com.android.os.statsd@0"),
            Ok((&b"com.android.os.statsd"[..], 0))
        );
        assert_eq!(
            parse_mount_point(b"/apex/com.android.max@9223372036854775807"),
            Ok((&b"com.android.max"[..], i64::MAX))
        );
        assert_eq!(
            parse_mount_point(b"/mnt/dir@99/com.android.art"),
            Ok((&b"com.android.art"[..], -1))
        );
    }

    #[test]
    fn test_parse_mount_point_invalid_versions_fallback() {
        assert_eq!(
            parse_mount_point(b"/apex/com.android.art@"),
            Ok((&b"com.android.art@"[..], -1))
        );
        assert_eq!(
            parse_mount_point(b"/apex/com.android.art@abc"),
            Ok((&b"com.android.art@abc"[..], -1))
        );
        assert_eq!(
            parse_mount_point(b"/apex/com.android.art@-5"),
            Ok((&b"com.android.art@-5"[..], -1))
        );
        assert_eq!(
            parse_mount_point(b"/apex/com.android.art@1@2"),
            Ok((&b"com.android.art@1@2"[..], -1))
        );
        assert_eq!(
            parse_mount_point(b"/apex/com.android.art@99999999999999999999"),
            Ok((&b"com.android.art@99999999999999999999"[..], -1))
        );
        assert_eq!(
            parse_mount_point(b"/apex/@123"),
            Ok((&b"@123"[..], -1))
        );
    }

    #[test]
    fn test_parse_mount_point_errors() {
        assert_eq!(parse_mount_point(b""), Err(EINVAL));
        assert_eq!(parse_mount_point(b"/"), Err(EINVAL));
        assert_eq!(parse_mount_point(b"/apex/"), Err(EINVAL));
        assert_eq!(parse_mount_point(b"/apex/com.android.art\0"), Err(EINVAL));
    }

    #[test]
    fn test_validate_apex_name_rules_and_simd_boundaries() {
        let valid_cases: &[&[u8]] = &[
            b"a",
            b"com.android.art",
            b"com.android.art1",                    // exact 16 bytes
            b"com.android.neuralnetworks_v2-beta",  // > 32 bytes (multi-chunk NEON)
            b"A0_Z9-x.y",
        ];
        for &case in valid_cases {
            assert!(validate_apex_name(case), "expected valid: {:?}", case);
            assert_eq!(validate_apex_name(case), validate_apex_name_scalar_ref(case));
        }

        // Exact 255-byte boundary (valid) vs 256-byte (invalid).
        let max_valid = [b'a'; 255];
        let too_long = [b'a'; 256];
        assert!(validate_apex_name(&max_valid));
        assert!(!validate_apex_name(&too_long));

        // Double-dot crossing the 16-byte NEON chunk boundary (indices 15 and 16).
        let cross_boundary_dot = b"0123456789abcde..fghijk";
        assert!(!validate_apex_name(cross_boundary_dot));
        assert_eq!(
            validate_apex_name(cross_boundary_dot),
            validate_apex_name_scalar_ref(cross_boundary_dot)
        );

        let invalid_cases: &[&[u8]] = &[
            b"",
            b".",
            b"..",
            b".com.android.art",
            b"com.android.art.",
            b"com..android.art",
            b"com.android..art.very.long.name",
            b"com/android/art",
            b"com.android.art/extra.very.long",
            b"com.android.art\0",
            b"com.android.art\0extra.very.long",
            b"com.android art",
            b"com.android.art@340000000",
            b"com.android.art:1",
            b"com.android.\x80.art.long.name",
            b"com.android.\x7f.art.long.name",
            b"com.android.\x1f.art.long.name",
        ];
        for &case in invalid_cases {
            assert!(!validate_apex_name(case), "expected invalid: {:?}", case);
            assert_eq!(validate_apex_name(case), validate_apex_name_scalar_ref(case));
        }
    }

    #[test]
    fn test_classify_block_dev() {
        assert_eq!(classify_block_dev(b"loop0"), BLOCK_DEV_LOOP);
        assert_eq!(classify_block_dev(b"loop42"), BLOCK_DEV_LOOP);
        assert_eq!(classify_block_dev(b"loop12345"), BLOCK_DEV_LOOP);

        assert_eq!(classify_block_dev(b"dm-0"), BLOCK_DEV_DM);
        assert_eq!(classify_block_dev(b"dm-7"), BLOCK_DEV_DM);
        assert_eq!(classify_block_dev(b"dm-999"), BLOCK_DEV_DM);

        assert_eq!(classify_block_dev(b""), BLOCK_DEV_UNKNOWN);
        assert_eq!(classify_block_dev(b"loop"), BLOCK_DEV_UNKNOWN);
        assert_eq!(classify_block_dev(b"loop-control"), BLOCK_DEV_UNKNOWN);
        assert_eq!(classify_block_dev(b"loop0p1"), BLOCK_DEV_UNKNOWN);
        assert_eq!(classify_block_dev(b"dm-"), BLOCK_DEV_UNKNOWN);
        assert_eq!(classify_block_dev(b"dm-0a"), BLOCK_DEV_UNKNOWN);
        assert_eq!(classify_block_dev(b"dm0"), BLOCK_DEV_UNKNOWN);
        assert_eq!(classify_block_dev(b"sda1"), BLOCK_DEV_UNKNOWN);
        assert_eq!(classify_block_dev(b"zram0"), BLOCK_DEV_UNKNOWN);
    }

    #[test]
    fn test_crc32c_castagnoli_check_value() {
        // Standard RFC 3720 / Castagnoli CRC-32C check value for ASCII "123456789".
        let mut crc = 0xFFFF_FFFFu32;
        for &b in b"123456789" {
            crc = crc32c_u8_scalar(crc, b);
        }
        assert_eq!(crc ^ 0xFFFF_FFFF, 0xE306_9283);
    }

    #[test]
    fn test_hash_key_determinism_avalanche_and_parity() {
        let lengths = [0usize, 1, 2, 7, 8, 9, 15, 16, 17, 24, 31, 32, 48, 63, 64, 127, 255];
        for &len in &lengths {
            let mut buf = Vec::with_capacity(len);
            for i in 0..len {
                buf.push(((i * 37) ^ 0x5A) as u8);
            }
            let h = hash_key(&buf);
            let h_scalar = hash_key_scalar(&buf);
            assert_eq!(h, h_scalar, "HW/scalar mismatch at len={len}");
            assert_eq!(h, hash_key(&buf));
        }

        // Length sensitivity for all-zero inputs.
        assert_ne!(hash_key(b""), hash_key(b"\0"));
        assert_ne!(hash_key(b"\0"), hash_key(b"\0\0"));

        // Single-bit avalanche across both 32-bit halves.
        let h1 = hash_key(b"com.android.art@340000000");
        let h2 = hash_key(b"com.android.art@340000001");
        assert_ne!(h1, h2);
        assert_ne!(h1 as u32, h2 as u32);
        assert_ne!((h1 >> 32) as u32, (h2 >> 32) as u32);
    }

    #[test]
    fn test_ffi_exports() {
        // apexd_rs_parse_mount_point: happy path with NUL termination.
        let path = b"/apex/com.android.art@350000000";
        let mut out_buf = [0xAAu8; 64];
        let mut out_len = 0usize;
        let mut out_ver = 0i64;
        let rc = unsafe {
            apexd_rs_parse_mount_point(
                path.as_ptr(),
                path.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut out_len,
                &mut out_ver,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(out_len, b"com.android.art".len());
        assert_eq!(&out_buf[..out_len], b"com.android.art");
        assert_eq!(out_buf[out_len], 0);
        assert_eq!(out_ver, 350_000_000);

        // apexd_rs_parse_mount_point: ERANGE on undersized buffer.
        let mut small_buf = [0u8; 4];
        let rc_range = unsafe {
            apexd_rs_parse_mount_point(
                path.as_ptr(),
                path.len(),
                small_buf.as_mut_ptr(),
                small_buf.len(),
                &mut out_len,
                &mut out_ver,
            )
        };
        assert_eq!(rc_range, ERANGE);
        assert_eq!(out_len, b"com.android.art".len());

        // apexd_rs_parse_mount_point: EINVAL on null pointers.
        let rc_null = unsafe {
            apexd_rs_parse_mount_point(
                core::ptr::null(),
                10,
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut out_len,
                &mut out_ver,
            )
        };
        assert_eq!(rc_null, EINVAL);

        // apexd_rs_validate_apex_name.
        let valid_name = b"com.android.resolv";
        assert!(unsafe { apexd_rs_validate_apex_name(valid_name.as_ptr(), valid_name.len()) });
        assert!(!unsafe { apexd_rs_validate_apex_name(core::ptr::null(), 5) });
        assert!(!unsafe { apexd_rs_validate_apex_name(valid_name.as_ptr(), 0) });

        // apexd_rs_classify_block_dev.
        let dev_loop = b"loop12";
        let dev_dm = b"dm-3";
        assert_eq!(
            unsafe { apexd_rs_classify_block_dev(dev_loop.as_ptr(), dev_loop.len()) },
            BLOCK_DEV_LOOP
        );
        assert_eq!(
            unsafe { apexd_rs_classify_block_dev(dev_dm.as_ptr(), dev_dm.len()) },
            BLOCK_DEV_DM
        );
        assert_eq!(
            unsafe { apexd_rs_classify_block_dev(core::ptr::null(), 4) },
            BLOCK_DEV_UNKNOWN
        );

        // apexd_rs_hash_key.
        let key = b"com.android.media.swcodec";
        assert_eq!(
            unsafe { apexd_rs_hash_key(key.as_ptr(), key.len()) },
            hash_key(key)
        );
        assert_eq!(
            unsafe { apexd_rs_hash_key(core::ptr::null(), 0) },
            hash_key(&[])
        );
    }
}
