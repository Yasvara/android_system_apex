//! Fast, zero-dependency FIPS 180-4 SHA-512 implementation for `libapexd_rs`
//! (`system/apex/apexd/rust/src/sha512_fast.rs`).
//!
//! Designed for Poco F7 (`onyx` / SM8735, Cortex-A720 + Cortex-X4, ARMv9.2)
//! and portable host builds (`x86_64-unknown-linux-gnu`), replacing the 1 KiB
//! `std::ifstream` + `std::stringstream` path in AOSP `apex_sha.cpp` with
//! 256 KiB buffered streaming I/O and 8-way unrolled 64-bit compression.

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

/// SHA-512 block size in bytes (1024 bits).
pub const BLOCK_SIZE: usize = 128;

/// SHA-512 raw digest size in bytes (512 bits).
pub const DIGEST_SIZE: usize = 64;

/// SHA-512 lowercase hexadecimal digest length in bytes.
pub const HEX_DIGEST_SIZE: usize = 128;

/// Streaming file read buffer size (256 KiB).
const FILE_BUF_SIZE: usize = 256 * 1024;

/// Standard Linux/Android errno values returned as negative `i32` codes.
const EIO: i32 = 5;
const EINVAL: i32 = 22;
const ERANGE: i32 = 34;

/// FIPS 180-4 Section 5.3.5 initial hash values (first 64 bits of fractional
/// parts of the square roots of the first 8 primes 2..19).
const INITIAL_STATE: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// FIPS 180-4 Section 4.2.3 SHA-512 round constants (first 64 bits of
/// fractional parts of the cube roots of the first 80 primes 2..409).
const K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Streaming FIPS 180-4 SHA-512 hasher.
#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; BLOCK_SIZE],
    buf_len: usize,
    total_bytes: u128,
}

impl Default for Sha512 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

macro_rules! sha512_round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $w:expr) => {{
        let s1 = $e.rotate_right(14) ^ $e.rotate_right(18) ^ $e.rotate_right(41);
        let ch = $g ^ ($e & ($f ^ $g));
        let t1 = $h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add($k)
            .wrapping_add($w);
        let s0 = $a.rotate_right(28) ^ $a.rotate_right(34) ^ $a.rotate_right(39);
        let maj = ($a & ($b | $c)) | ($b & $c);
        let t2 = s0.wrapping_add(maj);
        $d = $d.wrapping_add(t1);
        $h = t1.wrapping_add(t2);
    }};
}

#[inline(always)]
fn compress(state: &mut [u64; 8], block: &[u8; BLOCK_SIZE]) {
    let mut w = [0u64; 80];

    // Load 16 big-endian 64-bit message words.
    for (word, chunk) in w[..16].iter_mut().zip(block.chunks_exact(8)) {
        *word = u64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
    }

    // Expand message schedule W[16..80].
    let mut t = 16;
    while t < 80 {
        let w15 = w[t - 15];
        let s0 = w15.rotate_right(1) ^ w15.rotate_right(8) ^ (w15 >> 7);
        let w2 = w[t - 2];
        let s1 = w2.rotate_right(19) ^ w2.rotate_right(61) ^ (w2 >> 6);
        w[t] = s1
            .wrapping_add(w[t - 7])
            .wrapping_add(s0)
            .wrapping_add(w[t - 16]);
        t += 1;
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    // 80 rounds, 8-way unrolled with compile-time working-variable rotation.
    let mut i = 0;
    while i < 80 {
        sha512_round!(a, b, c, d, e, f, g, h, K[i], w[i]);
        sha512_round!(h, a, b, c, d, e, f, g, K[i + 1], w[i + 1]);
        sha512_round!(g, h, a, b, c, d, e, f, K[i + 2], w[i + 2]);
        sha512_round!(f, g, h, a, b, c, d, e, K[i + 3], w[i + 3]);
        sha512_round!(e, f, g, h, a, b, c, d, K[i + 4], w[i + 4]);
        sha512_round!(d, e, f, g, h, a, b, c, K[i + 5], w[i + 5]);
        sha512_round!(c, d, e, f, g, h, a, b, K[i + 6], w[i + 6]);
        sha512_round!(b, c, d, e, f, g, h, a, K[i + 7], w[i + 7]);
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

impl Sha512 {
    /// Creates a new SHA-512 hasher initialized to the FIPS 180-4 IV.
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            buf: [0u8; BLOCK_SIZE],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    /// Feeds `data` into the running SHA-512 state.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u128);

        if self.buf_len > 0 {
            let take = (BLOCK_SIZE - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];

            if self.buf_len == BLOCK_SIZE {
                compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }

        let mut chunks = data.chunks_exact(BLOCK_SIZE);
        for chunk in &mut chunks {
            if let Ok(block) = <&[u8; BLOCK_SIZE]>::try_from(chunk) {
                compress(&mut self.state, block);
            }
        }

        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    /// Applies FIPS 180-4 padding and returns the 64-byte SHA-512 digest.
    pub fn finalize(mut self) -> [u8; DIGEST_SIZE] {
        let bit_len = self.total_bytes.wrapping_shl(3);

        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > BLOCK_SIZE - 16 {
            self.buf[self.buf_len..BLOCK_SIZE].fill(0);
            compress(&mut self.state, &self.buf);
            self.buf[..BLOCK_SIZE - 16].fill(0);
        } else {
            self.buf[self.buf_len..BLOCK_SIZE - 16].fill(0);
        }

        self.buf[BLOCK_SIZE - 16..BLOCK_SIZE].copy_from_slice(&bit_len.to_be_bytes());
        compress(&mut self.state, &self.buf);

        let mut out = [0u8; DIGEST_SIZE];
        for (dst, &word) in out.chunks_exact_mut(8).zip(self.state.iter()) {
            dst.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Computes the raw 64-byte SHA-512 digest of an in-memory byte slice.
#[inline]
pub fn sha512_bytes(data: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finalize()
}

/// Encodes a 64-byte SHA-512 digest into 128 lowercase ASCII hexadecimal bytes.
#[inline]
pub fn digest_to_hex(digest: &[u8; DIGEST_SIZE]) -> [u8; HEX_DIGEST_SIZE] {
    let mut hex = [0u8; HEX_DIGEST_SIZE];
    for (i, &byte) in digest.iter().enumerate() {
        hex[i * 2] = HEX_LOWER[(byte >> 4) as usize];
        hex[i * 2 + 1] = HEX_LOWER[(byte & 0x0f) as usize];
    }
    hex
}

#[inline]
fn io_error_to_neg_errno(err: &std::io::Error) -> i32 {
    match err.raw_os_error() {
        Some(code) if code > 0 => -code,
        _ => -EIO,
    }
}

/// Streams a file through SHA-512 using a 256 KiB heap buffer and returns the
/// 128-byte lowercase ASCII hex digest, or a negative errno on I/O failure.
pub fn sha512_file_hex(path: &Path) -> Result<[u8; HEX_DIGEST_SIZE], i32> {
    let mut file = File::open(path).map_err(|e| io_error_to_neg_errno(&e))?;
    let mut buf = vec![0u8; FILE_BUF_SIZE];
    let mut hasher = Sha512::new();

    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_error_to_neg_errno(&e)),
        }
    }

    let digest = hasher.finalize();
    Ok(digest_to_hex(&digest))
}

/// Computes SHA-512 over `data[..len]` and writes the 64-byte raw digest to `out_digest`.
///
/// Returns `0` on success, or a negative errno (`-EINVAL`) on invalid pointers/length.
///
/// # Safety
/// - `out_digest` must be non-null and writable for at least 64 bytes.
/// - If `len > 0`, `data` must be non-null and readable for `len` bytes.
/// - `data` and `out_digest` must not overlap.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_sha512_bytes(
    data: *const u8,
    len: usize,
    out_digest: *mut u8,
) -> i32 {
    if out_digest.is_null() || len > isize::MAX as usize || (len > 0 && data.is_null()) {
        return -EINVAL;
    }

    let input = if len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `data` is valid for reads of `len` bytes.
        unsafe { core::slice::from_raw_parts(data, len) }
    };

    let digest = sha512_bytes(input);
    // SAFETY: Caller guarantees `out_digest` is valid for writes of 64 bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(digest.as_ptr(), out_digest, DIGEST_SIZE);
    }
    0
}

/// Computes the lowercase hexadecimal SHA-512 digest of the file at `path_ptr[..path_len]`
/// using a 256 KiB streaming buffer, writing 128 ASCII hex bytes into `out_hex`.
///
/// Returns `128` on success, or a negative errno (`-EINVAL`, `-ERANGE`, or OS errno) on failure.
///
/// # Safety
/// - `path_ptr` must be non-null and readable for `path_len` bytes.
/// - `out_hex` must be non-null and writable for at least `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_sha512_file_hex(
    path_ptr: *const u8,
    path_len: usize,
    out_hex: *mut u8,
    out_cap: usize,
) -> i32 {
    if path_ptr.is_null() || path_len == 0 || path_len > isize::MAX as usize || out_hex.is_null() {
        return -EINVAL;
    }
    if out_cap < HEX_DIGEST_SIZE {
        return -ERANGE;
    }

    // SAFETY: Caller guarantees `path_ptr` is valid for reads of `path_len` bytes.
    let path_bytes = unsafe { core::slice::from_raw_parts(path_ptr, path_len) };

    #[cfg(unix)]
    let path: &Path = {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        Path::new(OsStr::from_bytes(path_bytes))
    };

    #[cfg(not(unix))]
    let path: &Path = match core::str::from_utf8(path_bytes) {
        Ok(s) => Path::new(s),
        Err(_) => return -EINVAL,
    };

    match sha512_file_hex(path) {
        Ok(hex) => {
            // SAFETY: `out_cap >= 128` checked above; caller guarantees `out_hex` is writable.
            unsafe {
                core::ptr::copy_nonoverlapping(hex.as_ptr(), out_hex, HEX_DIGEST_SIZE);
            }
            HEX_DIGEST_SIZE as i32
        }
        Err(neg_errno) => neg_errno,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_path(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "apexd_rs_sha512_{}_{}_{}.bin",
            tag,
            std::process::id(),
            id
        ))
    }

    #[test]
    fn nist_vector_empty() {
        let digest = sha512_bytes(b"");
        let hex = digest_to_hex(&digest);
        assert_eq!(
            &hex[..],
            b"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
              47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
    }

    #[test]
    fn nist_vector_abc() {
        let digest = sha512_bytes(b"abc");
        let hex = digest_to_hex(&digest);
        assert_eq!(
            &hex[..],
            b"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
              2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn nist_vector_112_byte_multiblock() {
        let msg = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                    ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(msg.len(), 112);

        let digest = sha512_bytes(msg);
        let hex = digest_to_hex(&digest);
        assert_eq!(
            &hex[..],
            b"8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
              501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );

        // Verify incremental chunked updates match single-shot hashing.
        let mut hasher = Sha512::new();
        for chunk in msg.chunks(7) {
            hasher.update(chunk);
        }
        assert_eq!(hasher.finalize(), digest);
    }

    #[test]
    fn temp_file_streaming_and_ffi() {
        let path = unique_temp_path("stream");
        // Larger than 256 KiB (3 full buffers + 137-byte tail) to exercise multi-read streaming.
        let total_len = FILE_BUF_SIZE * 3 + 137;
        let mut payload = Vec::with_capacity(total_len);
        for i in 0..total_len {
            payload.push(((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8);
        }

        {
            let mut file = File::create(&path).expect("failed to create temp file");
            file.write_all(&payload).expect("failed to write temp file");
            file.flush().expect("failed to flush temp file");
        }

        let expected_digest = sha512_bytes(&payload);
        let expected_hex = digest_to_hex(&expected_digest);

        let file_hex = sha512_file_hex(&path).expect("sha512_file_hex failed");
        assert_eq!(file_hex, expected_hex);

        // Exercise C FFI `apexd_rs_sha512_bytes`.
        let mut ffi_digest = [0u8; DIGEST_SIZE];
        let rc_bytes =
            unsafe { apexd_rs_sha512_bytes(payload.as_ptr(), payload.len(), ffi_digest.as_mut_ptr()) };
        assert_eq!(rc_bytes, 0);
        assert_eq!(ffi_digest, expected_digest);

        // Exercise C FFI `apexd_rs_sha512_file_hex`.
        let path_str = path.to_str().expect("temp path should be valid UTF-8");
        let mut ffi_hex = [0u8; HEX_DIGEST_SIZE];
        let rc_file = unsafe {
            apexd_rs_sha512_file_hex(
                path_str.as_ptr(),
                path_str.len(),
                ffi_hex.as_mut_ptr(),
                ffi_hex.len(),
            )
        };
        assert_eq!(rc_file, HEX_DIGEST_SIZE as i32);
        assert_eq!(ffi_hex, expected_hex);

        // Verify FFI bounds and error handling.
        let rc_small = unsafe {
            apexd_rs_sha512_file_hex(path_str.as_ptr(), path_str.len(), ffi_hex.as_mut_ptr(), 127)
        };
        assert_eq!(rc_small, -ERANGE);

        let rc_null = unsafe { apexd_rs_sha512_bytes(core::ptr::null(), 1, ffi_digest.as_mut_ptr()) };
        assert_eq!(rc_null, -EINVAL);

        let rc_empty = unsafe { apexd_rs_sha512_bytes(core::ptr::null(), 0, ffi_digest.as_mut_ptr()) };
        assert_eq!(rc_empty, 0);
        assert_eq!(ffi_digest, sha512_bytes(b""));

        let _ = fs::remove_file(&path);

        let rc_missing = unsafe {
            apexd_rs_sha512_file_hex(
                path_str.as_ptr(),
                path_str.len(),
                ffi_hex.as_mut_ptr(),
                ffi_hex.len(),
            )
        };
        assert!(rc_missing < 0);
    }
}
