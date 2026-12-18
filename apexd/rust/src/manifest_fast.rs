// Copyright (C) 2026 The Android Open Source Project / Yasvara OS
//
// Zero-allocation protobuf wire-format fast scanner for `apex_manifest.pb`
// (`apex.proto.ApexManifest`), optimized for ARMv9.2 (Cortex-A720 / X4) and
// portable across x86_64 Linux host tests. Pure `std`, zero external crates.

use std::ptr;
use std::slice;
use std::str;

/// POSIX `EINVAL` (identical on Linux x86_64 and Android aarch64).
const EINVAL: i32 = 22;
/// POSIX `ERANGE` (identical on Linux x86_64 and Android aarch64).
const ERANGE: i32 = 34;

/// Protobuf wire types.
const WIRE_VARINT: u32 = 0;
const WIRE_FIXED64: u32 = 1;
const WIRE_LEN_DELIMITED: u32 = 2;
const WIRE_FIXED32: u32 = 5;

/// `ApexManifest` field numbers (`system/apex/proto/apex_manifest.proto`).
const FIELD_NAME: u32 = 1;
const FIELD_VERSION: u32 = 2;
const FIELD_NO_CODE: u32 = 7;

/// Zero-copy summary extracted from an encoded `ApexManifest` protobuf message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestSummary<'a> {
    pub name: &'a str,
    pub version: i64,
    pub no_code: bool,
}

/// Decodes a protobuf base-128 varint (up to 64 bits / 10 bytes).
///
/// Rejects truncated inputs, overlong (>10-byte) encodings, and 64-bit overflows
/// with `-EINVAL`.
#[inline(always)]
fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64, i32> {
    let p = *pos;
    if p >= data.len() {
        return Err(-EINVAL);
    }
    // Single-byte fast path: covers tags, booleans, and short lengths.
    let b0 = data[p];
    if b0 < 0x80 {
        *pos = p + 1;
        return Ok(b0 as u64);
    }
    read_varint_multi(data, pos)
}

#[inline]
fn read_varint_multi(data: &[u8], pos: &mut usize) -> Result<u64, i32> {
    let mut p = *pos;
    let len = data.len();
    let mut value: u64 = 0;
    let mut shift: u32 = 0;

    while p < len {
        let b = data[p];
        p += 1;

        if shift == 63 {
            // 10th byte: continuation bit must be 0 and only bit 0 is valid for u64.
            if b > 0x01 {
                return Err(-EINVAL);
            }
            value |= ((b & 0x01) as u64) << 63;
            *pos = p;
            return Ok(value);
        }

        value |= ((b & 0x7F) as u64) << shift;
        if b < 0x80 {
            *pos = p;
            return Ok(value);
        }
        shift += 7;
    }

    // Reached EOF while continuation bit was still set.
    Err(-EINVAL)
}

/// Reads a length-delimited payload slice with strict overflow and bounds checks.
#[inline(always)]
fn read_len_delimited<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8], i32> {
    let len_u64 = read_varint(data, pos)?;
    let len = usize::try_from(len_u64).map_err(|_| -EINVAL)?;
    let start = *pos;
    let end = start.checked_add(len).ok_or(-EINVAL)?;
    if end > data.len() {
        return Err(-EINVAL);
    }
    *pos = end;
    Ok(&data[start..end])
}

/// Scans an encoded `apex_manifest.pb` (`ApexManifest`) without heap allocation.
///
/// Extracts:
/// - Field 1 (`string name`, wire type 2)
/// - Field 2 (`int64 version`, wire type 0)
/// - Field 7 (`bool noCode`, wire type 0)
///
/// All other valid protobuf wire types (0, 1, 2, 5) are strictly bounds-checked
/// and skipped. Unknown/deprecated wire types (3, 4, 6, 7), field number 0,
/// malformed/truncated encodings, non-UTF8 `name`, empty `name`, and negative
/// `version` return `Err(-EINVAL)`.
pub fn peek_manifest_pb(data: &[u8]) -> Result<ManifestSummary<'_>, i32> {
    let mut pos: usize = 0;
    let len = data.len();

    let mut name: Option<&str> = None;
    let mut version: i64 = 0;
    let mut no_code: bool = false;

    while pos < len {
        let raw_tag = read_varint(data, &mut pos)?;
        if raw_tag > u32::MAX as u64 {
            return Err(-EINVAL);
        }
        let tag = raw_tag as u32;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;

        if field_number == 0 {
            return Err(-EINVAL);
        }

        match field_number {
            FIELD_NAME => {
                if wire_type != WIRE_LEN_DELIMITED {
                    return Err(-EINVAL);
                }
                let bytes = read_len_delimited(data, &mut pos)?;
                let s = str::from_utf8(bytes).map_err(|_| -EINVAL)?;
                name = Some(s);
            }
            FIELD_VERSION => {
                if wire_type != WIRE_VARINT {
                    return Err(-EINVAL);
                }
                let v = read_varint(data, &mut pos)?;
                version = v as i64;
            }
            FIELD_NO_CODE => {
                if wire_type != WIRE_VARINT {
                    return Err(-EINVAL);
                }
                let v = read_varint(data, &mut pos)?;
                no_code = v != 0;
            }
            _ => match wire_type {
                WIRE_VARINT => {
                    let _ = read_varint(data, &mut pos)?;
                }
                WIRE_FIXED64 => {
                    let end = pos.checked_add(8).ok_or(-EINVAL)?;
                    if end > len {
                        return Err(-EINVAL);
                    }
                    pos = end;
                }
                WIRE_LEN_DELIMITED => {
                    let _ = read_len_delimited(data, &mut pos)?;
                }
                WIRE_FIXED32 => {
                    let end = pos.checked_add(4).ok_or(-EINVAL)?;
                    if end > len {
                        return Err(-EINVAL);
                    }
                    pos = end;
                }
                // Reject deprecated group wire types (3, 4) and undefined wire types (6, 7).
                _ => return Err(-EINVAL),
            },
        }
    }

    let name = match name {
        Some(s) if !s.is_empty() => s,
        _ => return Err(-EINVAL),
    };

    if version < 0 {
        return Err(-EINVAL);
    }

    Ok(ManifestSummary {
        name,
        version,
        no_code,
    })
}

/// C FFI entry point for `libapexd_rs`.
///
/// # Safety
/// - `data_ptr` must be valid for reads of `data_len` bytes when `data_len > 0`.
/// - If `out_name` is non-null, it must be valid for writes of `out_name_cap` bytes.
/// - Each non-null output pointer (`out_name_len`, `out_version`, `out_no_code`)
///   must be properly aligned and valid for writes.
///
/// Returns `0` on success, `-EINVAL` on invalid input/manifest, or `-ERANGE` if
/// `out_name` is non-null and `out_name_cap < name.len()` (in which case
/// `out_name_len`, if non-null, is still populated with the required length).
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_peek_manifest_pb(
    data_ptr: *const u8,
    data_len: usize,
    out_name: *mut u8,
    out_name_cap: usize,
    out_name_len: *mut usize,
    out_version: *mut i64,
    out_no_code: *mut bool,
) -> i32 {
    if data_ptr.is_null() || data_len == 0 || data_len > isize::MAX as usize {
        return -EINVAL;
    }
    if out_name.is_null() && out_name_cap > 0 {
        return -EINVAL;
    }

    // SAFETY: Caller guarantees `data_ptr` is valid for `data_len` readable bytes,
    // and we verified `data_ptr` is non-null and `data_len <= isize::MAX`.
    let data = unsafe { slice::from_raw_parts(data_ptr, data_len) };

    let summary = match peek_manifest_pb(data) {
        Ok(s) => s,
        Err(err) => return err,
    };

    let name_bytes = summary.name.as_bytes();
    let name_len = name_bytes.len();

    if !out_name_len.is_null() {
        // SAFETY: Caller guarantees non-null `out_name_len` is valid for writes.
        unsafe {
            *out_name_len = name_len;
        }
    }

    if !out_name.is_null() {
        if out_name_cap < name_len {
            return -ERANGE;
        }
        // SAFETY: `out_name` is non-null with capacity >= `name_len`, and
        // `name_bytes` points into the immutable input buffer.
        unsafe {
            ptr::copy_nonoverlapping(name_bytes.as_ptr(), out_name, name_len);
            if out_name_cap > name_len {
                *out_name.add(name_len) = 0;
            }
        }
    }

    if !out_version.is_null() {
        // SAFETY: Caller guarantees non-null `out_version` is valid for writes.
        unsafe {
            *out_version = summary.version;
        }
    }

    if !out_no_code.is_null() {
        // SAFETY: Caller guarantees non-null `out_no_code` is valid for writes.
        unsafe {
            *out_no_code = summary.no_code;
        }
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_varint(buf: &mut Vec<u8>, mut val: u64) {
        loop {
            let byte = (val & 0x7F) as u8;
            val >>= 7;
            if val == 0 {
                buf.push(byte);
                break;
            }
            buf.push(byte | 0x80);
        }
    }

    fn push_tag(buf: &mut Vec<u8>, field_number: u32, wire_type: u32) {
        push_varint(buf, ((field_number << 3) | (wire_type & 0x07)) as u64);
    }

    fn push_bytes_field(buf: &mut Vec<u8>, field_number: u32, payload: &[u8]) {
        push_tag(buf, field_number, WIRE_LEN_DELIMITED);
        push_varint(buf, payload.len() as u64);
        buf.extend_from_slice(payload);
    }

    fn push_varint_field(buf: &mut Vec<u8>, field_number: u32, val: u64) {
        push_tag(buf, field_number, WIRE_VARINT);
        push_varint(buf, val);
    }

    #[test]
    fn valid_manifest_with_extra_fields_skipped() {
        let mut pb = Vec::new();
        // Extra varint field (field 12, wire type 0)
        push_varint_field(&mut pb, 12, 123_456_789);
        // Field 1: name
        push_bytes_field(&mut pb, FIELD_NAME, b"com.android.art");
        // Extra fixed64 field (field 15, wire type 1)
        push_tag(&mut pb, 15, WIRE_FIXED64);
        pb.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        // Field 2: version
        push_varint_field(&mut pb, FIELD_VERSION, 350_090_000);
        // Extra length-delimited field (field 5: versionName, wire type 2)
        push_bytes_field(&mut pb, 5, b"15.0.0-yasvara");
        // Extra fixed32 field (field 16, wire type 5)
        push_tag(&mut pb, 16, WIRE_FIXED32);
        pb.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        // Extra repeated length-delimited field (field 8: provideNativeLibs)
        push_bytes_field(&mut pb, 8, b"libart.so");

        let summary = peek_manifest_pb(&pb).expect("valid manifest should parse");
        assert_eq!(
            summary,
            ManifestSummary {
                name: "com.android.art",
                version: 350_090_000,
                no_code: false,
            }
        );
    }

    #[test]
    fn valid_manifest_with_no_code_true() {
        // Raw wire bytes:
        // field 1 (string): "com.android.tzdata"
        // field 2 (int64): 35
        // field 7 (bool): true (1)
        let mut pb = Vec::new();
        pb.push(0x0A); // (1 << 3) | 2
        pb.push(18);
        pb.extend_from_slice(b"com.android.tzdata");
        pb.push(0x10); // (2 << 3) | 0
        pb.push(35);
        pb.push(0x38); // (7 << 3) | 0
        pb.push(1);

        let summary = peek_manifest_pb(&pb).expect("noCode=true manifest should parse");
        assert_eq!(summary.name, "com.android.tzdata");
        assert_eq!(summary.version, 35);
        assert!(summary.no_code);
    }

    #[test]
    fn truncated_varints_rejected() {
        // Truncated tag varint
        assert_eq!(peek_manifest_pb(&[0x80]), Err(-EINVAL));
        assert_eq!(peek_manifest_pb(&[0x8A, 0x80]), Err(-EINVAL));

        // Truncated field 2 (version) varint
        let mut pb = Vec::new();
        push_bytes_field(&mut pb, FIELD_NAME, b"com.android.media");
        push_tag(&mut pb, FIELD_VERSION, WIRE_VARINT);
        pb.extend_from_slice(&[0x81, 0x82]); // continuation bit set on final byte
        assert_eq!(peek_manifest_pb(&pb), Err(-EINVAL));

        // Overlong (>10 byte) varint
        let mut overlong = Vec::new();
        push_bytes_field(&mut overlong, FIELD_NAME, b"com.android.media");
        push_tag(&mut overlong, FIELD_VERSION, WIRE_VARINT);
        overlong.extend_from_slice(&[0x81; 10]);
        overlong.push(0x01);
        assert_eq!(peek_manifest_pb(&overlong), Err(-EINVAL));
    }

    #[test]
    fn out_of_bounds_length_delimited_rejected() {
        // Field 1 declares length 32, only 4 bytes follow
        let pb = [0x0A, 32, b'a', b'p', b'e', b'x'];
        assert_eq!(peek_manifest_pb(&pb), Err(-EINVAL));

        // Skipped field 5 declares huge u64::MAX length (tests checked_add overflow)
        let mut overflow_pb = Vec::new();
        push_bytes_field(&mut overflow_pb, FIELD_NAME, b"com.android.wifi");
        push_tag(&mut overflow_pb, 5, WIRE_LEN_DELIMITED);
        push_varint(&mut overflow_pb, u64::MAX);
        overflow_pb.push(0x00);
        assert_eq!(peek_manifest_pb(&overflow_pb), Err(-EINVAL));

        // Truncated fixed64 and fixed32
        let mut trunc_f64 = Vec::new();
        push_bytes_field(&mut trunc_f64, FIELD_NAME, b"com.android.wifi");
        push_tag(&mut trunc_f64, 20, WIRE_FIXED64);
        trunc_f64.extend_from_slice(&[0u8; 7]);
        assert_eq!(peek_manifest_pb(&trunc_f64), Err(-EINVAL));

        let mut trunc_f32 = Vec::new();
        push_bytes_field(&mut trunc_f32, FIELD_NAME, b"com.android.wifi");
        push_tag(&mut trunc_f32, 21, WIRE_FIXED32);
        trunc_f32.extend_from_slice(&[0u8; 3]);
        assert_eq!(peek_manifest_pb(&trunc_f32), Err(-EINVAL));
    }

    #[test]
    fn invalid_wire_types_rejected() {
        for bad_wire in [3u32, 4, 6, 7] {
            let mut pb = Vec::new();
            push_bytes_field(&mut pb, FIELD_NAME, b"com.android.adbd");
            push_tag(&mut pb, 99, bad_wire);
            pb.push(0x00);
            assert_eq!(
                peek_manifest_pb(&pb),
                Err(-EINVAL),
                "wire type {bad_wire} must be rejected"
            );
        }

        // Known fields with mismatched wire types must also fail
        let mut bad_name_wire = Vec::new();
        push_tag(&mut bad_name_wire, FIELD_NAME, WIRE_VARINT);
        push_varint(&mut bad_name_wire, 1);
        assert_eq!(peek_manifest_pb(&bad_name_wire), Err(-EINVAL));

        let mut bad_version_wire = Vec::new();
        push_bytes_field(&mut bad_version_wire, FIELD_NAME, b"com.android.adbd");
        push_bytes_field(&mut bad_version_wire, FIELD_VERSION, b"123");
        assert_eq!(peek_manifest_pb(&bad_version_wire), Err(-EINVAL));
    }

    #[test]
    fn validation_non_utf8_empty_name_and_negative_version() {
        // Non-UTF8 name
        let mut non_utf8 = Vec::new();
        push_bytes_field(&mut non_utf8, FIELD_NAME, &[0xFF, 0xFE, 0xFD]);
        assert_eq!(peek_manifest_pb(&non_utf8), Err(-EINVAL));

        // Empty name
        let mut empty_name = Vec::new();
        push_bytes_field(&mut empty_name, FIELD_NAME, b"");
        push_varint_field(&mut empty_name, FIELD_VERSION, 1);
        assert_eq!(peek_manifest_pb(&empty_name), Err(-EINVAL));

        // Missing name
        let mut missing_name = Vec::new();
        push_varint_field(&mut missing_name, FIELD_VERSION, 1);
        assert_eq!(peek_manifest_pb(&missing_name), Err(-EINVAL));

        // Negative version (-1 encoded as 64-bit two's-complement varint)
        let mut neg_ver = Vec::new();
        push_bytes_field(&mut neg_ver, FIELD_NAME, b"com.android.apex");
        push_varint_field(&mut neg_ver, FIELD_VERSION, (-1i64) as u64);
        assert_eq!(peek_manifest_pb(&neg_ver), Err(-EINVAL));
    }

    #[test]
    fn c_ffi_peek_manifest_pb_roundtrip_and_errors() {
        let mut pb = Vec::new();
        push_bytes_field(&mut pb, FIELD_NAME, b"com.android.vndk.v35");
        push_varint_field(&mut pb, FIELD_VERSION, 350_000_001);
        push_varint_field(&mut pb, FIELD_NO_CODE, 1);

        let mut name_buf = [0xAAu8; 64];
        let mut name_len: usize = 0;
        let mut version: i64 = -1;
        let mut no_code: bool = false;

        let rc = unsafe {
            apexd_rs_peek_manifest_pb(
                pb.as_ptr(),
                pb.len(),
                name_buf.as_mut_ptr(),
                name_buf.len(),
                &mut name_len,
                &mut version,
                &mut no_code,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(name_len, b"com.android.vndk.v35".len());
        assert_eq!(&name_buf[..name_len], b"com.android.vndk.v35");
        assert_eq!(name_buf[name_len], 0);
        assert_eq!(version, 350_000_001);
        assert!(no_code);

        // Buffer too small returns -ERANGE and reports required length
        let mut tiny_buf = [0u8; 4];
        let mut req_len: usize = 0;
        let rc_small = unsafe {
            apexd_rs_peek_manifest_pb(
                pb.as_ptr(),
                pb.len(),
                tiny_buf.as_mut_ptr(),
                tiny_buf.len(),
                &mut req_len,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        assert_eq!(rc_small, -ERANGE);
        assert_eq!(req_len, b"com.android.vndk.v35".len());

        // Null input pointer returns -EINVAL
        let rc_null = unsafe {
            apexd_rs_peek_manifest_pb(
                ptr::null(),
                10,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        assert_eq!(rc_null, -EINVAL);
    }
}
