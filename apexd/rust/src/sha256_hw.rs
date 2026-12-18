// Copyright (C) 2026 Yasvara OS / AOSP libapexd_rs
//
// Hardware-accelerated FIPS 180-4 SHA-256 for libapexd_rs
// Target: ARMv8.2+ / ARMv9.2 (Poco F7 / SM8735, Cortex-A720 + X4, +neon,+sha2)
// with unrolled portable scalar fallback for host x86_64 builds and tests.

use std::ffi::{c_int, c_void, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const IO_BUF_SIZE: usize = 256 * 1024;

const EINTR: i32 = 4;
const EIO: i32 = 5;
const EBADF: i32 = 9;
const EINVAL: i32 = 22;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const H_INIT: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];

const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5,
    0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
    0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc,
    0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
    0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3,
    0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5,
    0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
    0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

extern "C" {
    fn pread(fd: c_int, buf: *mut c_void, count: usize, offset: i64) -> isize;
}

/// FIPS 180-4 SHA-256 incremental hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new SHA-256 hasher initialized to the FIPS 180-4 IV.
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: H_INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    /// Feeds arbitrary bytes into the SHA-256 state.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];

            if self.buf_len == 64 {
                compress_block(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }

        while data.len() >= 64 {
            let (chunk, rest) = data.split_at(64);
            let block: &[u8; 64] = chunk.try_into().expect("64-byte chunk");
            compress_block(&mut self.state, block);
            data = rest;
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Applies FIPS 180-4 padding and returns the 32-byte SHA-256 digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);

        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            compress_block(&mut self.state, &self.buf);
            self.buf_len = 0;
        }

        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress_block(&mut self.state, &self.buf);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Computes the SHA-256 digest of a byte slice in one shot.
#[inline]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Encodes a 32-byte digest into 64 lowercase ASCII hex bytes.
#[inline]
pub fn digest_to_hex(digest: &[u8; 32]) -> [u8; 64] {
    let mut hex = [0u8; 64];
    for (i, &b) in digest.iter().enumerate() {
        hex[i * 2] = HEX_LOWER[(b >> 4) as usize];
        hex[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
    }
    hex
}

#[inline]
fn io_err_to_neg_errno(err: &io::Error) -> i32 {
    -err.raw_os_error().unwrap_or(EIO)
}

/// Streams a file through SHA-256 using a 256 KiB buffer and returns 64 lowercase hex bytes.
pub fn sha256_file_hex(path: &Path) -> Result<[u8; 64], i32> {
    let mut file = File::open(path).map_err(|e| io_err_to_neg_errno(&e))?;
    let mut buf = vec![0u8; IO_BUF_SIZE];
    let mut hasher = Sha256::new();

    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err_to_neg_errno(&e)),
        }
    }

    Ok(digest_to_hex(&hasher.finalize()))
}

/// Hashes `[offset, offset + length)` from `fd` using `pread` so the caller's file offset
/// is never disturbed. Uses a 256 KiB buffer.
pub fn sha256_fd_range(fd: i32, offset: u64, length: u64) -> Result<[u8; 32], i32> {
    if fd < 0 {
        return Err(-EBADF);
    }
    let end = offset.checked_add(length).ok_or(-EINVAL)?;
    if end > i64::MAX as u64 {
        return Err(-EINVAL);
    }
    if length == 0 {
        return Ok(Sha256::new().finalize());
    }

    let buf_cap = (length as usize).min(IO_BUF_SIZE);
    let mut buf = vec![0u8; buf_cap];
    let mut hasher = Sha256::new();
    let mut cur_offset = offset;
    let mut remaining = length;

    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        // SAFETY: `buf` is valid for `to_read` writable bytes and `cur_offset <= i64::MAX`.
        let n = unsafe {
            pread(
                fd as c_int,
                buf.as_mut_ptr().cast::<c_void>(),
                to_read,
                cur_offset as i64,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(EIO);
            if err == EINTR {
                continue;
            }
            return Err(-err);
        }
        if n == 0 {
            return Err(-EIO);
        }
        let read_bytes = n as usize;
        hasher.update(&buf[..read_bytes]);
        cur_offset += read_bytes as u64;
        remaining -= read_bytes as u64;
    }

    Ok(hasher.finalize())
}

#[inline]
fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    #[cfg(target_arch = "aarch64")]
    {
        #[cfg(target_feature = "sha2")]
        {
            // SAFETY: `sha2` target feature is enabled at compile time.
            unsafe { compress_block_hw(state, block) };
        }
        #[cfg(not(target_feature = "sha2"))]
        {
            if std::arch::is_aarch64_feature_detected!("sha2") {
                // SAFETY: `sha2` hardware extension verified at runtime.
                unsafe { compress_block_hw(state, block) };
            } else {
                compress_block_scalar(state, block);
            }
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        compress_block_scalar(state, block);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha2")]
unsafe fn compress_block_hw(state: &mut [u32; 8], block: &[u8; 64]) {
    use core::arch::aarch64::{
        vaddq_u32, vld1q_u32, vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32,
        vst1q_u32,
    };
    #[cfg(target_endian = "little")]
    use core::arch::aarch64::{vld1q_u8, vreinterpretq_u32_u8, vrev32q_u8};

    macro_rules! load_be_u32x4 {
        ($ptr:expr) => {{
            #[cfg(target_endian = "little")]
            {
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8($ptr)))
            }
            #[cfg(target_endian = "big")]
            {
                vld1q_u32(($ptr).cast::<u32>())
            }
        }};
    }

    macro_rules! sha256_4rounds {
        ($abcd:ident, $efgh:ident, $w:expr, $round:expr) => {{
            let wk = vaddq_u32($w, vld1q_u32(K.as_ptr().add($round)));
            let abcd_prev = $abcd;
            $abcd = vsha256hq_u32($abcd, $efgh, wk);
            $efgh = vsha256h2q_u32($efgh, abcd_prev, wk);
        }};
    }

    macro_rules! schedule_update {
        ($w0:ident, $w1:ident, $w2:ident, $w3:ident) => {{
            $w0 = vsha256su0q_u32($w0, $w1);
            $w0 = vsha256su1q_u32($w0, $w2, $w3);
        }};
    }

    // SAFETY: Caller guarantees `sha2` CPU feature is available; `state` has 8 `u32`s,
    // `block` has 64 bytes, and `K` has 64 `u32`s, so all pointer offsets are in-bounds.
    unsafe {
        let abcd_init = vld1q_u32(state.as_ptr());
        let efgh_init = vld1q_u32(state.as_ptr().add(4));
        let mut abcd = abcd_init;
        let mut efgh = efgh_init;

        let bptr = block.as_ptr();
        let mut w0 = load_be_u32x4!(bptr);
        let mut w1 = load_be_u32x4!(bptr.add(16));
        let mut w2 = load_be_u32x4!(bptr.add(32));
        let mut w3 = load_be_u32x4!(bptr.add(48));

        // Rounds 0..16
        sha256_4rounds!(abcd, efgh, w0, 0);
        schedule_update!(w0, w1, w2, w3);
        sha256_4rounds!(abcd, efgh, w1, 4);
        schedule_update!(w1, w2, w3, w0);
        sha256_4rounds!(abcd, efgh, w2, 8);
        schedule_update!(w2, w3, w0, w1);
        sha256_4rounds!(abcd, efgh, w3, 12);
        schedule_update!(w3, w0, w1, w2);

        // Rounds 16..32
        sha256_4rounds!(abcd, efgh, w0, 16);
        schedule_update!(w0, w1, w2, w3);
        sha256_4rounds!(abcd, efgh, w1, 20);
        schedule_update!(w1, w2, w3, w0);
        sha256_4rounds!(abcd, efgh, w2, 24);
        schedule_update!(w2, w3, w0, w1);
        sha256_4rounds!(abcd, efgh, w3, 28);
        schedule_update!(w3, w0, w1, w2);

        // Rounds 32..48
        sha256_4rounds!(abcd, efgh, w0, 32);
        schedule_update!(w0, w1, w2, w3);
        sha256_4rounds!(abcd, efgh, w1, 36);
        schedule_update!(w1, w2, w3, w0);
        sha256_4rounds!(abcd, efgh, w2, 40);
        schedule_update!(w2, w3, w0, w1);
        sha256_4rounds!(abcd, efgh, w3, 44);
        schedule_update!(w3, w0, w1, w2);

        // Rounds 48..64
        sha256_4rounds!(abcd, efgh, w0, 48);
        sha256_4rounds!(abcd, efgh, w1, 52);
        sha256_4rounds!(abcd, efgh, w2, 56);
        sha256_4rounds!(abcd, efgh, w3, 60);

        abcd = vaddq_u32(abcd, abcd_init);
        efgh = vaddq_u32(efgh, efgh_init);

        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
    }
}

#[cfg(any(not(target_arch = "aarch64"), not(target_feature = "sha2"), test))]
fn compress_block_scalar(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        let j = i * 4;
        w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let w15 = w[i - 15];
        let w2 = w[i - 2];
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $w:expr) => {{
            let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
            let ch = ($e & $f) ^ ((!$e) & $g);
            let temp1 = $h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add($k)
                .wrapping_add($w);
            let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
            let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
            let temp2 = s0.wrapping_add(maj);

            $d = $d.wrapping_add(temp1);
            $h = temp1.wrapping_add(temp2);
        }};
    }

    let mut i = 0;
    while i < 64 {
        round!(a, b, c, d, e, f, g, h, K[i], w[i]);
        round!(h, a, b, c, d, e, f, g, K[i + 1], w[i + 1]);
        round!(g, h, a, b, c, d, e, f, K[i + 2], w[i + 2]);
        round!(f, g, h, a, b, c, d, e, K[i + 3], w[i + 3]);
        round!(e, f, g, h, a, b, c, d, K[i + 4], w[i + 4]);
        round!(d, e, f, g, h, a, b, c, K[i + 5], w[i + 5]);
        round!(c, d, e, f, g, h, a, b, K[i + 6], w[i + 6]);
        round!(b, c, d, e, f, g, h, a, K[i + 7], w[i + 7]);
        i += 8;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes SHA-256 over `data[..len]` and writes 32 raw digest bytes to `out_digest`.
///
/// # Safety
/// - `out_digest` must be non-null and valid for 32 writable bytes.
/// - If `len > 0`, `data` must be non-null and valid for `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_sha256_bytes(
    data: *const u8,
    len: usize,
    out_digest: *mut u8,
) -> i32 {
    if out_digest.is_null() || (len > 0 && data.is_null()) {
        return -EINVAL;
    }

    let input = if len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `data` is valid for `len` readable bytes.
        unsafe { core::slice::from_raw_parts(data, len) }
    };

    let digest = sha256_bytes(input);
    // SAFETY: Caller guarantees `out_digest` is valid for 32 writable bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(digest.as_ptr(), out_digest, 32);
    }
    0
}

/// Streams the file at `path_ptr[..path_len]` through SHA-256 and writes 64 lowercase hex bytes
/// into `out_hex[..out_cap]`. Returns `64` on success, or a negative errno on failure.
///
/// # Safety
/// - `path_ptr` must be non-null and valid for `path_len` readable bytes.
/// - `out_hex` must be non-null and valid for `out_cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_sha256_file_hex(
    path_ptr: *const u8,
    path_len: usize,
    out_hex: *mut u8,
    out_cap: usize,
) -> i32 {
    if path_ptr.is_null() || path_len == 0 || out_hex.is_null() || out_cap < 64 {
        return -EINVAL;
    }

    // SAFETY: Caller guarantees `path_ptr` is valid for `path_len` readable bytes.
    let path_bytes = unsafe { core::slice::from_raw_parts(path_ptr, path_len) };
    let path = Path::new(OsStr::from_bytes(path_bytes));

    match sha256_file_hex(path) {
        Ok(hex) => {
            // SAFETY: Caller guarantees `out_hex` is valid for `out_cap >= 64` writable bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(hex.as_ptr(), out_hex, 64);
            }
            64
        }
        Err(neg_errno) => neg_errno,
    }
}

/// Computes SHA-256 over `length` bytes starting at `offset` in file descriptor `fd` via `pread`,
/// writing 32 raw digest bytes into `out_digest`. Returns `0` on success, or negative errno.
///
/// # Safety
/// - `out_digest` must be non-null and valid for 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_sha256_fd_range(
    fd: i32,
    offset: u64,
    length: u64,
    out_digest: *mut u8,
) -> i32 {
    if out_digest.is_null() {
        return -EINVAL;
    }

    match sha256_fd_range(fd, offset, length) {
        Ok(digest) => {
            // SAFETY: Caller guarantees `out_digest` is valid for 32 writable bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(digest.as_ptr(), out_digest, 32);
            }
            0
        }
        Err(neg_errno) => neg_errno,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::io::AsRawFd;

    fn hex_str(digest: &[u8; 32]) -> String {
        let hex = digest_to_hex(digest);
        String::from_utf8(hex.to_vec()).expect("valid ascii hex")
    }

    fn temp_test_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "apexd_rs_sha256_{}_{}.bin",
            std::process::id(),
            tag
        ))
    }

    #[test]
    fn test_nist_fips_180_4_empty() {
        assert_eq!(
            hex_str(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_nist_fips_180_4_abc() {
        assert_eq!(
            hex_str(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_nist_fips_180_4_two_block_448bit() {
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(msg.len(), 56);
        assert_eq!(
            hex_str(&sha256_bytes(msg)),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn test_nist_fips_180_4_million_a_and_1mib_streaming() {
        // Exact NIST FIPS 180-4 1,000,000 'a' vector via incremental updates.
        let chunk_1k = [b'a'; 1000];
        let mut hasher_million = Sha256::new();
        for _ in 0..1000 {
            hasher_million.update(&chunk_1k);
        }
        assert_eq!(
            hex_str(&hasher_million.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );

        // 1 MiB (1,048,576 bytes) of 'a': verify one-shot matches irregular chunked streaming.
        let one_mib = vec![b'a'; 1024 * 1024];
        let expected_1mib = sha256_bytes(&one_mib);

        let mut streamed = Sha256::new();
        let mut pos = 0usize;
        let strides = [1usize, 13, 63, 64, 65, 4097, 65536, 262144];
        let mut s_idx = 0usize;
        while pos < one_mib.len() {
            let step = strides[s_idx % strides.len()].min(one_mib.len() - pos);
            streamed.update(&one_mib[pos..pos + step]);
            pos += step;
            s_idx += 1;
        }
        assert_eq!(streamed.finalize(), expected_1mib);

        // Verify scalar compression matches active implementation on a 64-byte block.
        let mut scalar_state = H_INIT;
        let mut active_state = H_INIT;
        let block = [b'a'; 64];
        compress_block_scalar(&mut scalar_state, &block);
        compress_block(&mut active_state, &block);
        assert_eq!(active_state, scalar_state);
    }

    #[test]
    fn test_sha256_file_hex_and_fd_range() {
        let path = temp_test_path("file_and_range");
        let prefix = b"APEX_HDR:";
        let payload = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let suffix = vec![b'a'; 1024 * 1024];

        let mut full_data = Vec::with_capacity(prefix.len() + payload.len() + suffix.len());
        full_data.extend_from_slice(prefix);
        full_data.extend_from_slice(payload);
        full_data.extend_from_slice(&suffix);

        {
            let mut f = File::create(&path).expect("create temp file");
            f.write_all(&full_data).expect("write temp file");
            f.flush().expect("flush temp file");
        }

        // Verify 256 KiB buffered sha256_file_hex across >1 MiB file.
        let expected_full_hex = digest_to_hex(&sha256_bytes(&full_data));
        let got_file_hex = sha256_file_hex(&path).expect("sha256_file_hex");
        assert_eq!(got_file_hex, expected_full_hex);

        // Verify sha256_fd_range on middle payload and ensure caller's fd offset is untouched.
        let mut f = File::open(&path).expect("open temp file");
        f.seek(SeekFrom::Start(3)).expect("seek to offset 3");
        let range_digest = sha256_fd_range(
            f.as_raw_fd(),
            prefix.len() as u64,
            payload.len() as u64,
        )
        .expect("sha256_fd_range");
        assert_eq!(
            hex_str(&range_digest),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            f.stream_position().expect("stream_position"),
            3,
            "pread must not disturb caller file offset"
        );

        // Verify sha256_fd_range over the 1 MiB 'a' suffix.
        let suffix_digest = sha256_fd_range(
            f.as_raw_fd(),
            (prefix.len() + payload.len()) as u64,
            suffix.len() as u64,
        )
        .expect("sha256_fd_range 1 MiB");
        assert_eq!(suffix_digest, sha256_bytes(&suffix));

        // Verify zero-length range hashes as empty message.
        let empty_range = sha256_fd_range(f.as_raw_fd(), 0, 0).expect("empty range");
        assert_eq!(
            hex_str(&empty_range),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        // Verify C FFI wrappers.
        let mut ffi_digest = [0u8; 32];
        let rc_bytes = unsafe { apexd_rs_sha256_bytes(b"abc".as_ptr(), 3, ffi_digest.as_mut_ptr()) };
        assert_eq!(rc_bytes, 0);
        assert_eq!(
            hex_str(&ffi_digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let path_bytes = path.as_os_str().as_bytes();
        let mut ffi_hex = [0u8; 64];
        let rc_file = unsafe {
            apexd_rs_sha256_file_hex(
                path_bytes.as_ptr(),
                path_bytes.len(),
                ffi_hex.as_mut_ptr(),
                ffi_hex.len(),
            )
        };
        assert_eq!(rc_file, 64);
        assert_eq!(ffi_hex, expected_full_hex);

        let mut ffi_range = [0u8; 32];
        let rc_range = unsafe {
            apexd_rs_sha256_fd_range(
                f.as_raw_fd(),
                prefix.len() as u64,
                payload.len() as u64,
                ffi_range.as_mut_ptr(),
            )
        };
        assert_eq!(rc_range, 0);
        assert_eq!(ffi_range, range_digest);

        // Error-handling checks.
        let rc_short_cap = unsafe {
            apexd_rs_sha256_file_hex(
                path_bytes.as_ptr(),
                path_bytes.len(),
                ffi_hex.as_mut_ptr(),
                32,
            )
        };
        assert_eq!(rc_short_cap, -EINVAL);

        drop(f);
        let _ = std::fs::remove_file(&path);
    }
}
