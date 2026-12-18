// Copyright (C) 2026 The Android Open Source Project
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

//! SIMD-accelerated hex encoding/decoding and constant-time comparison for `libapexd_rs`.
//!
//! Optimized for AArch64 NEON (e.g., Poco F7 / SM8735 Cortex-A720 + Cortex-X4)
//! with portable scalar fallbacks for host builds and tail bytes.

/// Invalid argument (null pointer, odd hex length, or non-hex ASCII character).
pub const ERR_EINVAL: i32 = -22;
/// Output buffer too small or length overflow.
pub const ERR_ERANGE: i32 = -34;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

const INVALID_NIBBLE: u8 = 0xFF;

const fn build_decode_lut() -> [u8; 256] {
    let mut lut = [INVALID_NIBBLE; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        lut[i] = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => (b - b'a') + 10,
            b'A'..=b'F' => (b - b'A') + 10,
            _ => INVALID_NIBBLE,
        };
        i += 1;
    }
    lut
}

/// Strict 256-entry ASCII hex nibble lookup table (`[0-9a-fA-F]` only).
const HEX_DECODE_LUT: [u8; 256] = build_decode_lut();

#[inline]
fn bytes_to_hex_scalar(src: &[u8], dst: &mut [u8], table: &[u8; 16]) {
    for (&b, out) in src.iter().zip(dst.chunks_exact_mut(2)) {
        out[0] = table[(b >> 4) as usize];
        out[1] = table[(b & 0x0F) as usize];
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
fn bytes_to_hex_neon(src: &[u8], dst: &mut [u8], table: &[u8; 16]) {
    use core::arch::aarch64::{
        vandq_u8, vdupq_n_u8, vld1q_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8, vzip1q_u8, vzip2q_u8,
    };

    assert!(dst.len() >= src.len() * 2);

    let chunks = src.len() / 16;
    if chunks > 0 {
        // SAFETY:
        // - `aarch64` with `neon` is guaranteed by `#[cfg]`.
        // - `table` has 16 bytes, valid for `vld1q_u8`.
        // - For `i in 0..chunks`, `i * 16 + 16 <= src.len()` and
        //   `i * 32 + 32 <= src.len() * 2 <= dst.len()`.
        // - `src` and `dst` cannot alias due to Rust slice borrowing rules.
        unsafe {
            let lut = vld1q_u8(table.as_ptr());
            let mask_0f = vdupq_n_u8(0x0F);
            let src_base = src.as_ptr();
            let dst_base = dst.as_mut_ptr();

            for i in 0..chunks {
                let v = vld1q_u8(src_base.add(i * 16));
                let hi_nib = vshrq_n_u8::<4>(v);
                let lo_nib = vandq_u8(v, mask_0f);

                let hi_ascii = vqtbl1q_u8(lut, hi_nib);
                let lo_ascii = vqtbl1q_u8(lut, lo_nib);

                let out_lo = vzip1q_u8(hi_ascii, lo_ascii);
                let out_hi = vzip2q_u8(hi_ascii, lo_ascii);

                let dst_ptr = dst_base.add(i * 32);
                vst1q_u8(dst_ptr, out_lo);
                vst1q_u8(dst_ptr.add(16), out_hi);
            }
        }
    }

    let processed = chunks * 16;
    if processed < src.len() {
        bytes_to_hex_scalar(&src[processed..], &mut dst[processed * 2..], table);
    }
}

/// Encodes `src` bytes into ASCII hexadecimal in `dst`.
///
/// Uses AArch64 NEON 16-byte-to-32-byte vectorized encoding (`vqtbl1q_u8` +
/// `vzip1q_u8` / `vzip2q_u8`) when available, with a scalar fallback.
///
/// Returns the number of hex bytes written (`src.len() * 2`) on success, or
/// [`ERR_ERANGE`] if `dst` is too small or `src.len() * 2` overflows `usize`.
pub fn bytes_to_hex(src: &[u8], dst: &mut [u8], uppercase: bool) -> Result<usize, i32> {
    let out_len = src.len().checked_mul(2).ok_or(ERR_ERANGE)?;
    if dst.len() < out_len {
        return Err(ERR_ERANGE);
    }
    if src.is_empty() {
        return Ok(0);
    }

    let table = if uppercase { HEX_UPPER } else { HEX_LOWER };
    let dst_out = &mut dst[..out_len];

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        bytes_to_hex_neon(src, dst_out, table);
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        bytes_to_hex_scalar(src, dst_out, table);
    }

    Ok(out_len)
}

/// Decodes ASCII hexadecimal bytes from `src` into raw bytes in `dst`.
///
/// Enforces strict validation:
/// - Rejects odd input lengths with [`ERR_EINVAL`].
/// - Rejects any byte outside `[0-9a-fA-F]` with [`ERR_EINVAL`] (fixing
///   upstream AOSP's `'A'..'H'` range bug).
/// - Rejects insufficient `dst` capacity with [`ERR_ERANGE`].
///
/// Returns the number of decoded bytes (`src.len() / 2`) on success.
pub fn hex_to_bytes(src: &[u8], dst: &mut [u8]) -> Result<usize, i32> {
    if (src.len() & 1) != 0 {
        return Err(ERR_EINVAL);
    }
    let out_len = src.len() / 2;
    if dst.len() < out_len {
        return Err(ERR_ERANGE);
    }
    if src.is_empty() {
        return Ok(0);
    }

    for (pair, out) in src.chunks_exact(2).zip(dst[..out_len].iter_mut()) {
        let hi = HEX_DECODE_LUT[pair[0] as usize];
        let lo = HEX_DECODE_LUT[pair[1] as usize];
        if ((hi | lo) & 0xF0) != 0 {
            return Err(ERR_EINVAL);
        }
        *out = (hi << 4) | lo;
    }

    Ok(out_len)
}

/// Constant-time byte slice equality check.
///
/// Uses `core::hint::black_box` across the XOR-OR accumulator to prevent
/// compiler short-circuiting or data-dependent early-exit branches.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff = core::hint::black_box(diff | (x ^ y));
    }
    core::hint::black_box(diff) == 0
}

/// C FFI entry point for [`bytes_to_hex`].
///
/// Returns the number of bytes written (`>= 0`) on success, or a negative error
/// code ([`ERR_EINVAL`] / [`ERR_ERANGE`]) on failure.
///
/// # Safety
/// - If `src_len > 0`, `src` must be valid for reads of `src_len` bytes, and
///   `dst` must be valid for writes of `dst_cap` bytes.
/// - `src` and `dst` must not overlap.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_bytes_to_hex(
    src: *const u8,
    src_len: usize,
    dst: *mut u8,
    dst_cap: usize,
    uppercase: bool,
) -> i32 {
    if src_len == 0 {
        return 0;
    }
    if src.is_null() || dst.is_null() {
        return ERR_EINVAL;
    }
    if src_len > isize::MAX as usize || dst_cap > isize::MAX as usize {
        return ERR_EINVAL;
    }
    if src_len > (i32::MAX as usize) / 2 {
        return ERR_ERANGE;
    }

    // SAFETY: Caller guarantees non-overlapping, valid memory for `src_len` and `dst_cap`.
    let (src_slice, dst_slice) = unsafe {
        (
            core::slice::from_raw_parts(src, src_len),
            core::slice::from_raw_parts_mut(dst, dst_cap),
        )
    };

    match bytes_to_hex(src_slice, dst_slice, uppercase) {
        Ok(n) => n as i32,
        Err(e) => e,
    }
}

/// C FFI entry point for [`hex_to_bytes`].
///
/// Returns the number of decoded bytes (`>= 0`) on success, or a negative error
/// code ([`ERR_EINVAL`] / [`ERR_ERANGE`]) on failure.
///
/// # Safety
/// - If `src_len > 0`, `src` must be valid for reads of `src_len` bytes, and
///   `dst` must be valid for writes of `dst_cap` bytes.
/// - `src` and `dst` must not overlap.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_hex_to_bytes(
    src: *const u8,
    src_len: usize,
    dst: *mut u8,
    dst_cap: usize,
) -> i32 {
    if src_len == 0 {
        return 0;
    }
    if src.is_null() || dst.is_null() {
        return ERR_EINVAL;
    }
    if src_len > isize::MAX as usize || dst_cap > isize::MAX as usize {
        return ERR_EINVAL;
    }
    if (src_len / 2) > i32::MAX as usize {
        return ERR_ERANGE;
    }

    // SAFETY: Caller guarantees non-overlapping, valid memory for `src_len` and `dst_cap`.
    let (src_slice, dst_slice) = unsafe {
        (
            core::slice::from_raw_parts(src, src_len),
            core::slice::from_raw_parts_mut(dst, dst_cap),
        )
    };

    match hex_to_bytes(src_slice, dst_slice) {
        Ok(n) => n as i32,
        Err(e) => e,
    }
}

/// C FFI entry point for [`ct_eq`].
///
/// Returns `true` if `len == 0` or both buffers have identical bytes, `false`
/// otherwise (including if either pointer is null when `len > 0`).
///
/// # Safety
/// - If `len > 0`, `a` and `b` must each be valid for reads of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_ct_eq(a: *const u8, b: *const u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if a.is_null() || b.is_null() || len > isize::MAX as usize {
        return false;
    }

    // SAFETY: Caller guarantees `a` and `b` are valid for reads of `len` bytes.
    let (slice_a, slice_b) = unsafe {
        (
            core::slice::from_raw_parts(a, len),
            core::slice::from_raw_parts(b, len),
        )
    };

    ct_eq(slice_a, slice_b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_lengths_0_through_65() {
        for len in 0..=65usize {
            let input: Vec<u8> = (0..len)
                .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8)
                .collect();

            for uppercase in [false, true] {
                let mut hex_buf = vec![0u8; len * 2];
                let written = bytes_to_hex(&input, &mut hex_buf, uppercase).unwrap();
                assert_eq!(written, len * 2);

                let expected: String = input
                    .iter()
                    .map(|b| {
                        if uppercase {
                            format!("{:02X}", b)
                        } else {
                            format!("{:02x}", b)
                        }
                    })
                    .collect();
                assert_eq!(hex_buf.as_slice(), expected.as_bytes());

                let mut decoded = vec![0u8; len];
                let dec_len = hex_to_bytes(&hex_buf, &mut decoded).unwrap();
                assert_eq!(dec_len, len);
                assert_eq!(decoded, input);
            }
        }
    }

    #[test]
    fn uppercase_lowercase_and_mixed_decode() {
        let raw = [0x00, 0x09, 0x0A, 0x5F, 0xA0, 0xDE, 0xAD, 0xBE, 0xEF, 0xFF];
        let mut lower = [0u8; 20];
        let mut upper = [0u8; 20];

        assert_eq!(bytes_to_hex(&raw, &mut lower, false), Ok(20));
        assert_eq!(&lower, b"00090a5fa0deadbeefff");

        assert_eq!(bytes_to_hex(&raw, &mut upper, true), Ok(20));
        assert_eq!(&upper, b"00090A5FA0DEADBEEFFF");

        let mut out = [0u8; 10];
        assert_eq!(hex_to_bytes(b"00090a5FA0deADbeEFff", &mut out), Ok(10));
        assert_eq!(out, raw);
    }

    #[test]
    fn reject_gh_and_all_invalid_hex_chars() {
        let mut out = [0u8; 4];

        // Explicitly verify regression fix for upstream AOSP 'A'..'H' bug.
        for bad in [
            &b"0G"[..],
            &b"G0"[..],
            &b"0H"[..],
            &b"H0"[..],
            &b"0g"[..],
            &b"g0"[..],
            &b"0h"[..],
            &b"h0"[..],
            &b"GH"[..],
            &b"gh"[..],
        ] {
            assert_eq!(hex_to_bytes(bad, &mut out), Err(ERR_EINVAL));
        }

        // Exhaustive check across all 256 byte values in both nibble positions.
        for byte in 0u8..=255u8 {
            let is_valid = matches!(byte, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F');
            let hi_pair = [byte, b'0'];
            let lo_pair = [b'0', byte];
            if is_valid {
                assert_eq!(hex_to_bytes(&hi_pair, &mut out), Ok(1));
                assert_eq!(hex_to_bytes(&lo_pair, &mut out), Ok(1));
            } else {
                assert_eq!(hex_to_bytes(&hi_pair, &mut out), Err(ERR_EINVAL));
                assert_eq!(hex_to_bytes(&lo_pair, &mut out), Err(ERR_EINVAL));
            }
        }
    }

    #[test]
    fn reject_odd_lengths_and_small_buffers() {
        let mut out = [0u8; 64];
        for odd_len in [1usize, 3, 17, 33, 65] {
            let src = vec![b'a'; odd_len];
            assert_eq!(hex_to_bytes(&src, &mut out), Err(ERR_EINVAL));
        }

        let mut small_hex = [0u8; 3];
        assert_eq!(bytes_to_hex(&[0x12, 0x34], &mut small_hex, false), Err(ERR_ERANGE));

        let mut small_bin = [0u8; 1];
        assert_eq!(hex_to_bytes(b"1234", &mut small_bin), Err(ERR_ERANGE));
    }

    #[test]
    fn ct_eq_behavior() {
        assert!(ct_eq(&[], &[]));
        assert!(ct_eq(b"apexd_digest_0123456789abcdef", b"apexd_digest_0123456789abcdef"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"abc", b"abcd"));

        let base = [0xAAu8; 32];
        for pos in 0..base.len() {
            let mut modified = base;
            modified[pos] ^= 0x01;
            assert!(!ct_eq(&base, &modified));
        }
    }

    #[test]
    fn ffi_exports_behavior() {
        let src = [0x01u8, 0xAB, 0xCD, 0xEF];
        let mut hex = [0u8; 8];
        let mut decoded = [0u8; 4];

        // SAFETY: Valid non-overlapping buffers with exact capacities.
        unsafe {
            assert_eq!(
                apexd_rs_bytes_to_hex(src.as_ptr(), src.len(), hex.as_mut_ptr(), hex.len(), true),
                8
            );
            assert_eq!(&hex, b"01ABCDEF");

            assert_eq!(
                apexd_rs_hex_to_bytes(hex.as_ptr(), hex.len(), decoded.as_mut_ptr(), decoded.len()),
                4
            );
            assert!(apexd_rs_ct_eq(src.as_ptr(), decoded.as_ptr(), src.len()));

            // Null & zero-length handling.
            assert_eq!(
                apexd_rs_bytes_to_hex(core::ptr::null(), 0, core::ptr::null_mut(), 0, false),
                0
            );
            assert_eq!(
                apexd_rs_bytes_to_hex(core::ptr::null(), 1, hex.as_mut_ptr(), hex.len(), false),
                ERR_EINVAL
            );
            assert_eq!(
                apexd_rs_hex_to_bytes(core::ptr::null(), 0, core::ptr::null_mut(), 0),
                0
            );
            assert_eq!(
                apexd_rs_hex_to_bytes(b"0G".as_ptr(), 2, decoded.as_mut_ptr(), decoded.len()),
                ERR_EINVAL
            );
            assert!(apexd_rs_ct_eq(core::ptr::null(), core::ptr::null(), 0));
            assert!(!apexd_rs_ct_eq(core::ptr::null(), decoded.as_ptr(), 4));
        }
    }
}
