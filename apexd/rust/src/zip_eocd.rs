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

//! Zero-allocation ZIP EOCD / Central Directory / Local File Header parser and
//! hardware-accelerated IEEE 802.3 CRC32 for `libapexd_rs`.

use std::ffi::{c_int, c_void};
use std::fs::File;
use std::io;
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;

const ENOENT: i32 = 2;
const EINTR: i32 = 4;
const EIO: i32 = 5;
const EINVAL: i32 = 22;

const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_CD_SIG: u32 = 0x0201_4b50;
const ZIP_LFH_SIG: u32 = 0x0403_4b50;

const ZIP_EOCD_MIN_SIZE: usize = 22;
const ZIP_CD_MIN_SIZE: usize = 46;
const ZIP_LFH_MIN_SIZE: usize = 30;
const ZIP_MAX_COMMENT: usize = 65_535;
const EOCD_SCAN_BUF_SIZE: usize = ZIP_EOCD_MIN_SIZE + ZIP_MAX_COMMENT;

const ZIP_METHOD_STORED: u16 = 0;

extern "C" {
    fn pread(fd: c_int, buf: *mut c_void, count: usize, offset: i64) -> isize;
}

#[cfg(any(not(target_arch = "aarch64"), not(target_feature = "crc"), test))]
const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;

#[cfg(any(not(target_arch = "aarch64"), not(target_feature = "crc"), test))]
const CRC32_IEEE_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32_IEEE_POLY;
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

#[cfg(any(not(target_arch = "aarch64"), not(target_feature = "crc"), test))]
#[inline]
fn crc32_ieee_scalar(data: &[u8], seed: u32) -> u32 {
    let mut crc = !seed;
    for &b in data {
        crc = (crc >> 8) ^ CRC32_IEEE_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize];
    }
    !crc
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn crc32_ieee_aarch64_hw(data: &[u8], seed: u32) -> u32 {
    use core::arch::aarch64::{__crc32b, __crc32d, __crc32w};

    let mut crc = !seed;

    let chunks8 = data.chunks_exact(8);
    let rem8 = chunks8.remainder();
    for chunk in chunks8 {
        let v = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        crc = __crc32d(crc, v);
    }

    let chunks4 = rem8.chunks_exact(4);
    let rem4 = chunks4.remainder();
    for chunk in chunks4 {
        let v = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        crc = __crc32w(crc, v);
    }

    for &b in rem4 {
        crc = __crc32b(crc, b);
    }

    !crc
}

/// Computes IEEE 802.3 CRC32 (ZIP standard polynomial `0xEDB88320`).
///
/// Supports incremental computation by passing the previous CRC32 output as
/// `seed` (pass `0` for the initial call).
#[inline]
pub fn crc32_ieee(data: &[u8], seed: u32) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `crc` target feature is guaranteed at compile time.
        unsafe { crc32_ieee_aarch64_hw(data, seed) }
    }

    #[cfg(all(target_arch = "aarch64", not(target_feature = "crc")))]
    {
        if std::arch::is_aarch64_feature_detected!("crc") {
            // SAFETY: Runtime feature detection confirmed ARMv8+ `crc` support.
            unsafe { crc32_ieee_aarch64_hw(data, seed) }
        } else {
            crc32_ieee_scalar(data, seed)
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        crc32_ieee_scalar(data, seed)
    }
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn file_len(fd: i32) -> Result<u64, i32> {
    if fd < 0 {
        return Err(-EINVAL);
    }
    // SAFETY: `fd` is non-negative and only borrowed for `fstat` via `metadata()`;
    // `ManuallyDrop` ensures the file descriptor is never closed.
    let file = unsafe { ManuallyDrop::new(File::from_raw_fd(fd)) };
    match file.metadata() {
        Ok(meta) => Ok(meta.len()),
        Err(e) => Err(-e.raw_os_error().unwrap_or(EIO)),
    }
}

fn pread_exact(fd: i32, mut buf: &mut [u8], mut offset: u64) -> Result<(), i32> {
    let end = offset.checked_add(buf.len() as u64).ok_or(-EINVAL)?;
    if i64::try_from(end).is_err() {
        return Err(-EINVAL);
    }

    while !buf.is_empty() {
        let off = i64::try_from(offset).map_err(|_| -EINVAL)?;
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes; `pread` does not
        // modify the file descriptor's seek offset.
        let n = unsafe { pread(fd as c_int, buf.as_mut_ptr().cast::<c_void>(), buf.len(), off) };
        if n < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(EIO);
            if err == EINTR {
                continue;
            }
            return Err(-err);
        }
        if n == 0 {
            return Err(-EINVAL);
        }
        let read_bytes = n as usize;
        buf = &mut buf[read_bytes..];
        offset = offset.checked_add(read_bytes as u64).ok_or(-EINVAL)?;
    }

    Ok(())
}

fn pread_matches_bytes(fd: i32, offset: u64, expected: &[u8]) -> Result<bool, i32> {
    let mut scratch = [0u8; 256];
    let mut remaining = expected;
    let mut cur_off = offset;

    while !remaining.is_empty() {
        let chunk_len = remaining.len().min(scratch.len());
        pread_exact(fd, &mut scratch[..chunk_len], cur_off)?;
        if &scratch[..chunk_len] != &remaining[..chunk_len] {
            return Ok(false);
        }
        remaining = &remaining[chunk_len..];
        cur_off = cur_off.checked_add(chunk_len as u64).ok_or(-EINVAL)?;
    }

    Ok(true)
}

/// Locates `name` inside a ZIP archive referenced by `fd` without heap
/// allocations and without modifying `fd`'s seek offset.
///
/// Performs a backward EOCD (`0x06054b50`) scan within the final 64 KiB + 22 B,
/// iterates Central Directory (`0x02014b50`) entries, and resolves the exact
/// payload offset from the Local File Header (`0x04034b50`).
///
/// Returns `Ok((data_offset, uncompressed_size, compression_method, crc32))` on
/// success, or a negative Linux errno (`-EINVAL` / `-ENOENT` / I/O errno).
pub fn zip_find_entry(fd: i32, name: &[u8]) -> Result<(u64, u64, u16, u32), i32> {
    if fd < 0 || name.is_empty() || name.len() > usize::from(u16::MAX) {
        return Err(-EINVAL);
    }

    let file_size = file_len(fd)?;
    if file_size < ZIP_EOCD_MIN_SIZE as u64 {
        return Err(-EINVAL);
    }

    let tail_len = file_size.min(EOCD_SCAN_BUF_SIZE as u64) as usize;
    let tail_offset = file_size - tail_len as u64;
    let mut tail_buf = [0u8; EOCD_SCAN_BUF_SIZE];
    let tail = &mut tail_buf[..tail_len];
    pread_exact(fd, tail, tail_offset)?;

    let mut found_eocd: Option<(u64, u64, u16)> = None;
    for pos in (0..=(tail_len - ZIP_EOCD_MIN_SIZE)).rev() {
        if read_u32_le(tail, pos) != ZIP_EOCD_SIG {
            continue;
        }
        let comment_len = usize::from(read_u16_le(tail, pos + 20));
        if pos + ZIP_EOCD_MIN_SIZE + comment_len != tail_len {
            continue;
        }

        let disk_num = read_u16_le(tail, pos + 4);
        let cd_start_disk = read_u16_le(tail, pos + 6);
        let entries_on_disk = read_u16_le(tail, pos + 8);
        let total_entries = read_u16_le(tail, pos + 10);
        let cd_size = read_u32_le(tail, pos + 12);
        let cd_offset = read_u32_le(tail, pos + 16);

        if disk_num != 0
            || cd_start_disk != 0
            || entries_on_disk != total_entries
            || total_entries == u16::MAX
            || cd_size == u32::MAX
            || cd_offset == u32::MAX
        {
            return Err(-EINVAL);
        }

        let eocd_file_offset = tail_offset.checked_add(pos as u64).ok_or(-EINVAL)?;
        let cd_start = u64::from(cd_offset);
        let cd_end = cd_start.checked_add(u64::from(cd_size)).ok_or(-EINVAL)?;
        if cd_end > eocd_file_offset {
            return Err(-EINVAL);
        }

        found_eocd = Some((cd_start, cd_end, total_entries));
        break;
    }

    let (cd_start, cd_end, total_entries) = found_eocd.ok_or(-EINVAL)?;

    let mut cur_off = cd_start;
    let mut cd_hdr = [0u8; ZIP_CD_MIN_SIZE];

    for _ in 0..total_entries {
        let hdr_end = cur_off
            .checked_add(ZIP_CD_MIN_SIZE as u64)
            .ok_or(-EINVAL)?;
        if hdr_end > cd_end {
            return Err(-EINVAL);
        }

        pread_exact(fd, &mut cd_hdr, cur_off)?;
        if read_u32_le(&cd_hdr, 0) != ZIP_CD_SIG {
            return Err(-EINVAL);
        }

        let method = read_u16_le(&cd_hdr, 10);
        let crc32 = read_u32_le(&cd_hdr, 16);
        let comp_size = read_u32_le(&cd_hdr, 20);
        let uncomp_size = read_u32_le(&cd_hdr, 24);
        let fname_len = usize::from(read_u16_le(&cd_hdr, 28));
        let extra_len = usize::from(read_u16_le(&cd_hdr, 30));
        let comment_len = usize::from(read_u16_le(&cd_hdr, 32));
        let disk_start = read_u16_le(&cd_hdr, 34);
        let local_hdr_off = read_u32_le(&cd_hdr, 42);

        let next_off = hdr_end
            .checked_add(fname_len as u64)
            .and_then(|v| v.checked_add(extra_len as u64))
            .and_then(|v| v.checked_add(comment_len as u64))
            .ok_or(-EINVAL)?;
        if next_off > cd_end {
            return Err(-EINVAL);
        }

        if fname_len == name.len() && pread_matches_bytes(fd, hdr_end, name)? {
            if disk_start != 0
                || comp_size == u32::MAX
                || uncomp_size == u32::MAX
                || local_hdr_off == u32::MAX
            {
                return Err(-EINVAL);
            }
            if method == ZIP_METHOD_STORED && comp_size != uncomp_size {
                return Err(-EINVAL);
            }

            let lfh_off = u64::from(local_hdr_off);
            let lfh_end = lfh_off
                .checked_add(ZIP_LFH_MIN_SIZE as u64)
                .ok_or(-EINVAL)?;
            if lfh_end > cd_start {
                return Err(-EINVAL);
            }

            let mut lfh = [0u8; ZIP_LFH_MIN_SIZE];
            pread_exact(fd, &mut lfh, lfh_off)?;
            if read_u32_le(&lfh, 0) != ZIP_LFH_SIG {
                return Err(-EINVAL);
            }

            let lfh_fname_len = u64::from(read_u16_le(&lfh, 26));
            let lfh_extra_len = u64::from(read_u16_le(&lfh, 28));
            let data_offset = lfh_end
                .checked_add(lfh_fname_len)
                .and_then(|v| v.checked_add(lfh_extra_len))
                .ok_or(-EINVAL)?;
            let data_end = data_offset
                .checked_add(u64::from(comp_size))
                .ok_or(-EINVAL)?;

            if data_end > cd_start || data_end > file_size {
                return Err(-EINVAL);
            }

            return Ok((data_offset, u64::from(uncomp_size), method, crc32));
        }

        cur_off = next_off;
    }

    Err(-ENOENT)
}

/// C FFI entry point for IEEE 802.3 CRC32.
///
/// # Safety
/// If `len > 0`, `data` must point to at least `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_crc32_ieee(data: *const u8, len: usize, seed: u32) -> u32 {
    if data.is_null() || len == 0 {
        return seed;
    }
    // SAFETY: Caller guarantees `data` is valid for reads of `len` bytes.
    let slice = unsafe { core::slice::from_raw_parts(data, len) };
    crc32_ieee(slice, seed)
}

/// C FFI entry point for zero-alloc ZIP entry lookup via `pread`.
///
/// Returns `0` on success (writing non-null out-parameters) or a negative errno.
///
/// # Safety
/// - `name_ptr` must be valid for reads of `name_len` bytes when `name_len > 0`.
/// - Each non-null out pointer (`out_offset`, `out_size`, `out_method`,
///   `out_crc32`) must be properly aligned and valid for a write.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_zip_find_entry(
    fd: i32,
    name_ptr: *const u8,
    name_len: usize,
    out_offset: *mut u64,
    out_size: *mut u64,
    out_method: *mut u16,
    out_crc32: *mut u32,
) -> i32 {
    if fd < 0 || name_ptr.is_null() || name_len == 0 {
        return -EINVAL;
    }
    // SAFETY: Caller guarantees `name_ptr` is valid for reads of `name_len` bytes.
    let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };

    match zip_find_entry(fd, name) {
        Ok((offset, size, method, crc32)) => {
            if !out_offset.is_null() {
                // SAFETY: Caller guarantees non-null `out_offset` is valid for write.
                unsafe { *out_offset = offset };
            }
            if !out_size.is_null() {
                // SAFETY: Caller guarantees non-null `out_size` is valid for write.
                unsafe { *out_size = size };
            }
            if !out_method.is_null() {
                // SAFETY: Caller guarantees non-null `out_method` is valid for write.
                unsafe { *out_method = method };
            }
            if !out_crc32.is_null() {
                // SAFETY: Caller guarantees non-null `out_crc32` is valid for write.
                unsafe { *out_crc32 = crc32 };
            }
            0
        }
        Err(errno) => errno,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::fd::AsRawFd;
    use std::path::PathBuf;

    struct TempFile {
        path: PathBuf,
        file: File,
    }

    impl TempFile {
        fn create(tag: &str, contents: &[u8]) -> Self {
            let path = std::env::temp_dir().join(format!(
                "apexd_rs_zip_eocd_test_{}_{}.apex",
                std::process::id(),
                tag
            ));
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&path)
                .expect("failed to create temp zip file");
            file.write_all(contents).expect("failed to write temp zip");
            file.flush().expect("failed to flush temp zip");
            file.seek(SeekFrom::Start(0)).expect("failed to rewind");
            Self { path, file }
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    struct ZipEntrySpec<'a> {
        name: &'a [u8],
        data: &'a [u8],
        method: u16,
        lfh_extra: &'a [u8],
    }

    fn build_synthetic_zip(entries: &[ZipEntrySpec<'_>], comment: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut cd = Vec::new();

        for entry in entries {
            let local_hdr_off = buf.len() as u32;
            let crc = crc32_ieee(entry.data, 0);
            let size = entry.data.len() as u32;

            // Local File Header (30 bytes)
            buf.extend_from_slice(&ZIP_LFH_SIG.to_le_bytes());
            buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
            buf.extend_from_slice(&0u16.to_le_bytes()); // flags
            buf.extend_from_slice(&entry.method.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
            buf.extend_from_slice(&0u16.to_le_bytes()); // mod date
            buf.extend_from_slice(&crc.to_le_bytes());
            buf.extend_from_slice(&size.to_le_bytes()); // compressed size
            buf.extend_from_slice(&size.to_le_bytes()); // uncompressed size
            buf.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
            buf.extend_from_slice(&(entry.lfh_extra.len() as u16).to_le_bytes());
            buf.extend_from_slice(entry.name);
            buf.extend_from_slice(entry.lfh_extra);
            buf.extend_from_slice(entry.data);

            // Central Directory Header (46 bytes)
            cd.extend_from_slice(&ZIP_CD_SIG.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&entry.method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            cd.extend_from_slice(&local_hdr_off.to_le_bytes());
            cd.extend_from_slice(entry.name);
        }

        let cd_offset = buf.len() as u32;
        let cd_size = cd.len() as u32;
        buf.extend_from_slice(&cd);

        // EOCD (22 bytes + comment)
        let count = entries.len() as u16;
        buf.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // disk number
        buf.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        buf.extend_from_slice(&count.to_le_bytes());
        buf.extend_from_slice(&count.to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        buf.extend_from_slice(comment);

        buf
    }

    #[test]
    fn test_crc32_ieee_standard_check_vector() {
        assert_eq!(crc32_ieee(b"123456789", 0), 0xCBF4_3926);
        assert_eq!(crc32_ieee_scalar(b"123456789", 0), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b"", 0), 0);

        // Incremental seeded computation must match single-shot result.
        let part1 = crc32_ieee(b"1234", 0);
        let part2 = crc32_ieee(b"56789", part1);
        assert_eq!(part2, 0xCBF4_3926);

        // Cross-check across all tail alignments (0..=64 bytes).
        let buf: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
        for len in 0..=buf.len() {
            assert_eq!(
                crc32_ieee(&buf[..len], 0x1234_5678),
                crc32_ieee_scalar(&buf[..len], 0x1234_5678)
            );
        }

        // Verify C FFI wrapper.
        let ffi_crc = unsafe { apexd_rs_crc32_ieee(b"123456789".as_ptr(), 9, 0) };
        assert_eq!(ffi_crc, 0xCBF4_3926);
        let ffi_empty = unsafe { apexd_rs_crc32_ieee(core::ptr::null(), 0, 0xA5A5_5A5A) };
        assert_eq!(ffi_empty, 0xA5A5_5A5A);
    }

    #[test]
    fn test_zip_find_apex_entries_and_preserve_seek_offset() {
        let manifest_data = b"\x0a\x16com.android.yasvara.apex\x10\x01";
        let payload_data: Vec<u8> = (0..4096usize)
            .map(|i| ((i * 131 + 7) & 0xFF) as u8)
            .collect();
        let align_extra = [0xAAu8; 24];

        let zip_bytes = build_synthetic_zip(
            &[
                ZipEntrySpec {
                    name: b"apex_manifest.pb",
                    data: manifest_data,
                    method: ZIP_METHOD_STORED,
                    lfh_extra: &[],
                },
                ZipEntrySpec {
                    name: b"apex_payload.img",
                    data: &payload_data,
                    method: ZIP_METHOD_STORED,
                    lfh_extra: &align_extra,
                },
            ],
            b"signed by apexd_rs test",
        );

        let mut tmp = TempFile::create("apex_entries", &zip_bytes);
        tmp.file.seek(SeekFrom::Start(17)).expect("seek failed");
        let fd = tmp.file.as_raw_fd();

        // 1. Verify apex_manifest.pb
        let (m_off, m_size, m_method, m_crc) =
            zip_find_entry(fd, b"apex_manifest.pb").expect("manifest not found");
        let expected_m_off = (ZIP_LFH_MIN_SIZE + b"apex_manifest.pb".len()) as u64;
        assert_eq!(m_off, expected_m_off);
        assert_eq!(m_size, manifest_data.len() as u64);
        assert_eq!(m_method, ZIP_METHOD_STORED);
        assert_eq!(m_crc, crc32_ieee(manifest_data, 0));

        // 2. Verify apex_payload.img (including LFH extra field offset)
        let (p_off, p_size, p_method, p_crc) =
            zip_find_entry(fd, b"apex_payload.img").expect("payload not found");
        let expected_p_off = expected_m_off
            + manifest_data.len() as u64
            + (ZIP_LFH_MIN_SIZE + b"apex_payload.img".len() + align_extra.len()) as u64;
        assert_eq!(p_off, expected_p_off);
        assert_eq!(p_size, payload_data.len() as u64);
        assert_eq!(p_method, ZIP_METHOD_STORED);
        assert_eq!(p_crc, crc32_ieee(&payload_data, 0));

        // 3. Verify fd seek offset was never modified by pread.
        assert_eq!(tmp.file.stream_position().expect("tell failed"), 17);

        // 4. Verify payload bytes at resolved data_offset match verbatim.
        tmp.file.seek(SeekFrom::Start(p_off)).expect("seek payload");
        let mut read_back = vec![0u8; p_size as usize];
        tmp.file
            .read_exact(&mut read_back)
            .expect("read_exact payload");
        assert_eq!(read_back, payload_data);
        assert_eq!(crc32_ieee(&read_back, 0), p_crc);

        // 5. Verify missing entry returns -ENOENT.
        assert_eq!(zip_find_entry(fd, b"missing.bin"), Err(-ENOENT));

        // 6. Verify C FFI wrapper.
        let mut out_off = 0u64;
        let mut out_size = 0u64;
        let mut out_method = 0u16;
        let mut out_crc = 0u32;
        let rc = unsafe {
            apexd_rs_zip_find_entry(
                fd,
                b"apex_payload.img".as_ptr(),
                b"apex_payload.img".len(),
                &mut out_off,
                &mut out_size,
                &mut out_method,
                &mut out_crc,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(out_off, expected_p_off);
        assert_eq!(out_size, payload_data.len() as u64);
        assert_eq!(out_method, ZIP_METHOD_STORED);
        assert_eq!(out_crc, p_crc);
    }

    #[test]
    fn test_zip_rejects_malformed_and_truncated_archives() {
        // Truncated file smaller than EOCD minimum.
        let tiny = TempFile::create("tiny", b"PK\x05\x06short");
        assert_eq!(
            zip_find_entry(tiny.file.as_raw_fd(), b"apex_payload.img"),
            Err(-EINVAL)
        );

        // Corrupt Local File Header signature.
        let mut bad_lfh = build_synthetic_zip(
            &[ZipEntrySpec {
                name: b"apex_payload.img",
                data: b"payload",
                method: ZIP_METHOD_STORED,
                lfh_extra: &[],
            }],
            &[],
        );
        bad_lfh[0] ^= 0xFF;
        let bad_lfh_file = TempFile::create("bad_lfh", &bad_lfh);
        assert_eq!(
            zip_find_entry(bad_lfh_file.file.as_raw_fd(), b"apex_payload.img"),
            Err(-EINVAL)
        );

        // Overflowing Central Directory offset in EOCD.
        let mut bad_cd_off = build_synthetic_zip(
            &[ZipEntrySpec {
                name: b"apex_payload.img",
                data: b"payload",
                method: ZIP_METHOD_STORED,
                lfh_extra: &[],
            }],
            &[],
        );
        let eocd_start = bad_cd_off.len() - ZIP_EOCD_MIN_SIZE;
        bad_cd_off[eocd_start + 16..eocd_start + 20].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        let bad_cd_file = TempFile::create("bad_cd_off", &bad_cd_off);
        assert_eq!(
            zip_find_entry(bad_cd_file.file.as_raw_fd(), b"apex_payload.img"),
            Err(-EINVAL)
        );

        // Invalid C FFI arguments.
        let rc = unsafe {
            apexd_rs_zip_find_entry(
                -1,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        assert_eq!(rc, -EINVAL);
    }
}
