//! dm-verity version-1 SHA-256 Merkle tree root digest verification for `libapexd_rs`.
//!
//! Matches AOSP `HashTreeBuilder` semantics with constant-memory streaming tree
//! reduction and 256 KiB batched `pread(2)` I/O.

use std::ffi::{c_int, c_void};

use crate::hex_simd::ct_eq;
use crate::sha256_hw::Sha256;

const SHA256_DIGEST_LEN: usize = 32;
const MIN_BLOCK_SIZE: u32 = 512;
const MAX_BLOCK_SIZE: u32 = 65_536;
const READ_BATCH_BYTES: usize = 256 * 1024;

const EIO: i32 = 5;
const EINVAL: i32 = 22;

extern "C" {
    fn pread(fd: c_int, buf: *mut c_void, count: usize, offset: i64) -> isize;
}

/// Validates dm-verity block size, image size, and offset bounds.
#[inline]
fn validate_geometry(image_offset: u64, image_size: u64, block_size: u32) -> Result<(), i32> {
    if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(-EINVAL);
    }
    let block_size_u64 = u64::from(block_size);
    if image_size == 0 || image_size % block_size_u64 != 0 {
        return Err(-EINVAL);
    }
    let end = image_offset.checked_add(image_size).ok_or(-EINVAL)?;
    if end > i64::MAX as u64 {
        return Err(-EINVAL);
    }
    Ok(())
}

/// Computes `SHA256(salt || block)` for a single dm-verity v1 leaf or internal block.
#[inline]
fn hash_verity_block(salt: &[u8], block: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    let mut hasher = Sha256::new();
    if !salt.is_empty() {
        hasher.update(salt);
    }
    hasher.update(block);
    hasher.finalize()
}

/// Reads exactly `buf.len()` bytes from `fd` starting at `offset` using `pread(2)`,
/// retrying on `EINTR` and handling short reads.
fn pread_exact(fd: c_int, mut buf: &mut [u8], mut offset: u64) -> Result<(), i32> {
    while !buf.is_empty() {
        let off_i64 = i64::try_from(offset).map_err(|_| -EINVAL)?;
        // SAFETY: `buf.as_mut_ptr()` points to `buf.len()` writable bytes.
        let n = unsafe { pread(fd, buf.as_mut_ptr().cast::<c_void>(), buf.len(), off_i64) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(-EIO);
        }
        if n == 0 {
            return Err(-EIO);
        }
        let read_len = n as usize;
        if read_len > buf.len() {
            return Err(-EIO);
        }
        buf = &mut buf[read_len..];
        offset = offset.checked_add(read_len as u64).ok_or(-EINVAL)?;
    }
    Ok(())
}

/// Fixed-size accumulation buffer for one level of the bottom-up Merkle tree.
struct LevelBuf {
    buf: Vec<u8>,
    len: usize,
}

impl LevelBuf {
    #[inline]
    fn new(block_size: usize) -> Self {
        Self {
            buf: vec![0u8; block_size],
            len: 0,
        }
    }
}

/// Streaming bottom-up dm-verity v1 Merkle tree accumulator.
///
/// Uses `O(tree_depth * block_size)` memory regardless of image size while
/// producing bit-for-bit identical digests to AOSP `HashTreeBuilder`.
struct MerkleAccumulator<'a> {
    salt: &'a [u8],
    block_size: usize,
    levels: Vec<LevelBuf>,
}

impl<'a> MerkleAccumulator<'a> {
    fn new(salt: &'a [u8], block_size: usize) -> Self {
        let mut levels = Vec::with_capacity(6);
        levels.push(LevelBuf::new(block_size));
        Self {
            salt,
            block_size,
            levels,
        }
    }

    #[inline]
    fn push_digest(&mut self, start_level: usize, mut digest: [u8; SHA256_DIGEST_LEN]) {
        let mut level_idx = start_level;
        loop {
            if level_idx >= self.levels.len() {
                self.levels.push(LevelBuf::new(self.block_size));
            }
            let level = &mut self.levels[level_idx];
            let end = level.len + SHA256_DIGEST_LEN;
            level.buf[level.len..end].copy_from_slice(&digest);
            level.len = end;

            if level.len == self.block_size {
                digest = hash_verity_block(self.salt, &level.buf);
                level.len = 0;
                level_idx += 1;
            } else {
                break;
            }
        }
    }

    fn finalize(mut self) -> [u8; SHA256_DIGEST_LEN] {
        let mut d = 0;
        loop {
            let is_top = d + 1 == self.levels.len();
            let cur_len = self.levels[d].len;

            if is_top && cur_len == SHA256_DIGEST_LEN {
                let mut root = [0u8; SHA256_DIGEST_LEN];
                root.copy_from_slice(&self.levels[d].buf[..SHA256_DIGEST_LEN]);
                return root;
            }

            if cur_len > 0 {
                self.levels[d].buf[cur_len..self.block_size].fill(0);
                let parent = hash_verity_block(self.salt, &self.levels[d].buf);
                self.levels[d].len = 0;
                self.push_digest(d + 1, parent);
            }

            d += 1;
        }
    }
}

/// Computes the dm-verity v1 SHA-256 Merkle tree root digest for the image region
/// `[image_offset, image_offset + image_size)` in `fd`.
pub fn compute_merkle_root_sha256(
    fd: i32,
    image_offset: u64,
    image_size: u64,
    block_size: u32,
    salt: &[u8],
) -> Result<[u8; SHA256_DIGEST_LEN], i32> {
    if fd < 0 {
        return Err(-EINVAL);
    }
    validate_geometry(image_offset, image_size, block_size)?;

    let block_size_usize = block_size as usize;
    let batch_cap = image_size.min(READ_BATCH_BYTES as u64) as usize;
    let mut read_buf = vec![0u8; batch_cap];

    let mut acc = MerkleAccumulator::new(salt, block_size_usize);
    let mut remaining = image_size;
    let mut current_offset = image_offset;

    while remaining > 0 {
        let to_read = remaining.min(read_buf.len() as u64) as usize;
        let chunk = &mut read_buf[..to_read];
        pread_exact(fd as c_int, chunk, current_offset)?;

        for block in chunk.chunks_exact(block_size_usize) {
            let leaf_digest = hash_verity_block(salt, block);
            acc.push_digest(0, leaf_digest);
        }

        current_offset += to_read as u64;
        remaining -= to_read as u64;
    }

    Ok(acc.finalize())
}

/// Verifies the dm-verity v1 SHA-256 Merkle tree root digest of an image backed by `fd`.
///
/// # Safety
/// - If `salt_len > 0`, `salt_ptr` must be valid for `salt_len` readable bytes.
/// - `expected_root_ptr` must be valid for `expected_root_len` readable bytes.
/// - If `out_actual_root` is non-null, it must be valid for 32 writable bytes.
///
/// # Returns
/// - `0` if the computed root digest matches `expected_root`.
/// - `-5` (`-EIO`) on digest mismatch (writing the computed 32-byte digest to
///   `out_actual_root` if non-null) or on I/O error.
/// - `-22` (`-EINVAL`) on invalid parameters.
#[no_mangle]
pub unsafe extern "C" fn apexd_rs_verify_merkle_sha256(
    fd: i32,
    image_offset: u64,
    image_size: u64,
    block_size: u32,
    salt_ptr: *const u8,
    salt_len: usize,
    expected_root_ptr: *const u8,
    expected_root_len: usize,
    out_actual_root: *mut u8,
) -> i32 {
    if fd < 0 {
        return -EINVAL;
    }
    if expected_root_ptr.is_null() || expected_root_len != SHA256_DIGEST_LEN {
        return -EINVAL;
    }
    if salt_len > 0 && salt_ptr.is_null() {
        return -EINVAL;
    }
    if let Err(err) = validate_geometry(image_offset, image_size, block_size) {
        return err;
    }

    let salt: &[u8] = if salt_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `salt_ptr` is valid for `salt_len` readable bytes.
        unsafe { std::slice::from_raw_parts(salt_ptr, salt_len) }
    };

    // SAFETY: Caller guarantees `expected_root_ptr` is valid for `SHA256_DIGEST_LEN` readable bytes.
    let expected_root =
        unsafe { std::slice::from_raw_parts(expected_root_ptr, SHA256_DIGEST_LEN) };

    let actual_root = match compute_merkle_root_sha256(fd, image_offset, image_size, block_size, salt)
    {
        Ok(root) => root,
        Err(err) => return err,
    };

    if !out_actual_root.is_null() {
        // SAFETY: Caller guarantees `out_actual_root` is valid for `SHA256_DIGEST_LEN` writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(
                actual_root.as_ptr(),
                out_actual_root,
                SHA256_DIGEST_LEN,
            );
        }
    }

    if ct_eq(&actual_root, expected_root) {
        0
    } else {
        -EIO
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::unix::io::AsRawFd;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempImage {
        path: PathBuf,
        file: File,
    }

    impl TempImage {
        fn new(data: &[u8]) -> Self {
            let seq = TEST_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let mut path = std::env::temp_dir();
            path.push(format!(
                "apexd_rs_verity_merkle_test_{}_{}.img",
                std::process::id(),
                seq
            ));
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&path)
                .expect("create temp image");
            file.write_all(data).expect("write temp image");
            file.flush().expect("flush temp image");
            Self { path, file }
        }

        fn fd(&self) -> i32 {
            self.file.as_raw_fd()
        }
    }

    impl Drop for TempImage {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    /// Simple level-by-level reference implementation of dm-verity v1 Merkle tree.
    fn reference_merkle_root(data: &[u8], block_size: usize, salt: &[u8]) -> [u8; 32] {
        assert!(!data.is_empty() && data.len() % block_size == 0);
        let mut level_hashes: Vec<[u8; 32]> = data
            .chunks_exact(block_size)
            .map(|blk| hash_verity_block(salt, blk))
            .collect();

        let hashes_per_block = block_size / SHA256_DIGEST_LEN;
        while level_hashes.len() > 1 {
            let mut next_level = Vec::new();
            for group in level_hashes.chunks(hashes_per_block) {
                let mut parent_block = vec![0u8; block_size];
                for (i, h) in group.iter().enumerate() {
                    let start = i * SHA256_DIGEST_LEN;
                    parent_block[start..start + SHA256_DIGEST_LEN].copy_from_slice(h);
                }
                next_level.push(hash_verity_block(salt, &parent_block));
            }
            level_hashes = next_level;
        }
        level_hashes[0]
    }

    fn make_pattern(len: usize, seed: u8) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut state: u32 = u32::from(seed).wrapping_mul(0x9E37_79B1) ^ 0xA5A5_5A5A;
        for b in &mut out {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (state >> 24) as u8;
        }
        out
    }

    #[test]
    fn single_block_image_leaf_is_root() {
        let block_size = 4096usize;
        let salt = b"apex-single-block-salt-012345678";
        let prefix = vec![0xCCu8; 1024];
        let image = make_pattern(block_size, 1);

        let mut file_bytes = prefix.clone();
        file_bytes.extend_from_slice(&image);
        let tmp = TempImage::new(&file_bytes);

        let expected = hash_verity_block(salt, &image);
        assert_eq!(expected, reference_merkle_root(&image, block_size, salt));

        let mut actual = [0u8; 32];
        // SAFETY: All pointers and lengths are valid for the duration of the call.
        let rc = unsafe {
            apexd_rs_verify_merkle_sha256(
                tmp.fd(),
                prefix.len() as u64,
                image.len() as u64,
                block_size as u32,
                salt.as_ptr(),
                salt.len(),
                expected.as_ptr(),
                expected.len(),
                actual.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(actual, expected);
    }

    #[test]
    fn multi_block_single_level_tree() {
        let block_size = 4096usize;
        let salt = b"single-level-salt";
        let image = make_pattern(block_size * 5, 2);
        let tmp = TempImage::new(&image);

        let expected = reference_merkle_root(&image, block_size, salt);
        let computed = compute_merkle_root_sha256(
            tmp.fd(),
            0,
            image.len() as u64,
            block_size as u32,
            salt,
        )
        .expect("compute root");
        assert_eq!(computed, expected);

        // SAFETY: All pointers and lengths are valid.
        let rc = unsafe {
            apexd_rs_verify_merkle_sha256(
                tmp.fd(),
                0,
                image.len() as u64,
                block_size as u32,
                salt.as_ptr(),
                salt.len(),
                expected.as_ptr(),
                expected.len(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0);
    }

    #[test]
    fn multi_level_tree_200_blocks_and_fanout_boundaries() {
        let block_size = 512usize; // 16 hashes per parent block
        let salt = b"multi-level-verity-salt-v1";

        // 200 blocks -> 13 level-1 blocks -> 1 level-2 root block.
        // Also test exact fanout boundaries: 16, 17, 255, 256, 257 blocks.
        for &num_blocks in &[16usize, 17, 200, 255, 256, 257] {
            let image = make_pattern(block_size * num_blocks, (num_blocks & 0xFF) as u8);
            let tmp = TempImage::new(&image);
            let expected = reference_merkle_root(&image, block_size, salt);

            let mut actual = [0u8; 32];
            // SAFETY: All pointers and lengths are valid.
            let rc = unsafe {
                apexd_rs_verify_merkle_sha256(
                    tmp.fd(),
                    0,
                    image.len() as u64,
                    block_size as u32,
                    salt.as_ptr(),
                    salt.len(),
                    expected.as_ptr(),
                    expected.len(),
                    actual.as_mut_ptr(),
                )
            };
            assert_eq!(rc, 0, "failed for num_blocks={num_blocks}");
            assert_eq!(actual, expected, "digest mismatch for num_blocks={num_blocks}");
        }
    }

    #[test]
    fn corrupted_byte_detection_returns_eio_and_writes_actual_root() {
        let block_size = 512usize;
        let salt = b"corruption-check-salt";
        let mut image = make_pattern(block_size * 200, 7);
        let expected = reference_merkle_root(&image, block_size, salt);

        // Corrupt a single bit deep inside the image.
        image[block_size * 137 + 19] ^= 0x01;
        let expected_corrupted = reference_merkle_root(&image, block_size, salt);
        assert_ne!(expected, expected_corrupted);

        let tmp = TempImage::new(&image);
        let mut actual = [0u8; 32];
        // SAFETY: All pointers and lengths are valid.
        let rc = unsafe {
            apexd_rs_verify_merkle_sha256(
                tmp.fd(),
                0,
                image.len() as u64,
                block_size as u32,
                salt.as_ptr(),
                salt.len(),
                expected.as_ptr(),
                expected.len(),
                actual.as_mut_ptr(),
            )
        };
        assert_eq!(rc, -EIO);
        assert_eq!(actual, expected_corrupted);
    }

    #[test]
    fn salt_sensitivity_and_empty_salt() {
        let block_size = 4096usize;
        let image = make_pattern(block_size * 4, 9);
        let tmp = TempImage::new(&image);

        let salt_a = b"salt-alpha-1234";
        let salt_b = b"salt-beta--1234";
        let root_a = reference_merkle_root(&image, block_size, salt_a);
        let root_b = reference_merkle_root(&image, block_size, salt_b);
        let root_empty = reference_merkle_root(&image, block_size, &[]);
        assert_ne!(root_a, root_b);
        assert_ne!(root_a, root_empty);

        // Wrong salt must fail with -EIO and report the digest for salt_b.
        let mut actual = [0u8; 32];
        // SAFETY: All pointers and lengths are valid.
        let rc_mismatch = unsafe {
            apexd_rs_verify_merkle_sha256(
                tmp.fd(),
                0,
                image.len() as u64,
                block_size as u32,
                salt_b.as_ptr(),
                salt_b.len(),
                root_a.as_ptr(),
                root_a.len(),
                actual.as_mut_ptr(),
            )
        };
        assert_eq!(rc_mismatch, -EIO);
        assert_eq!(actual, root_b);

        // Null salt_ptr with salt_len == 0 must succeed with empty-salt root.
        // SAFETY: `salt_len == 0` allows null `salt_ptr`; `root_empty` is valid for 32 bytes.
        let rc_empty = unsafe {
            apexd_rs_verify_merkle_sha256(
                tmp.fd(),
                0,
                image.len() as u64,
                block_size as u32,
                std::ptr::null(),
                0,
                root_empty.as_ptr(),
                root_empty.len(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc_empty, 0);
    }

    #[test]
    fn invalid_parameters_return_einval() {
        let image = make_pattern(4096, 3);
        let tmp = TempImage::new(&image);
        let root = [0u8; 32];

        // SAFETY: Passing deliberately invalid scalar/pointer arguments to test validation paths.
        unsafe {
            // Negative fd.
            assert_eq!(
                apexd_rs_verify_merkle_sha256(
                    -1,
                    0,
                    4096,
                    4096,
                    std::ptr::null(),
                    0,
                    root.as_ptr(),
                    32,
                    std::ptr::null_mut(),
                ),
                -EINVAL
            );
            // Non-power-of-two block_size.
            assert_eq!(
                apexd_rs_verify_merkle_sha256(
                    tmp.fd(),
                    0,
                    3000,
                    3000,
                    std::ptr::null(),
                    0,
                    root.as_ptr(),
                    32,
                    std::ptr::null_mut(),
                ),
                -EINVAL
            );
            // Out-of-range block_size.
            assert_eq!(
                apexd_rs_verify_merkle_sha256(
                    tmp.fd(),
                    0,
                    256,
                    256,
                    std::ptr::null(),
                    0,
                    root.as_ptr(),
                    32,
                    std::ptr::null_mut(),
                ),
                -EINVAL
            );
            // Unaligned image_size.
            assert_eq!(
                apexd_rs_verify_merkle_sha256(
                    tmp.fd(),
                    0,
                    4097,
                    4096,
                    std::ptr::null(),
                    0,
                    root.as_ptr(),
                    32,
                    std::ptr::null_mut(),
                ),
                -EINVAL
            );
            // Zero image_size.
            assert_eq!(
                apexd_rs_verify_merkle_sha256(
                    tmp.fd(),
                    0,
                    0,
                    4096,
                    std::ptr::null(),
                    0,
                    root.as_ptr(),
                    32,
                    std::ptr::null_mut(),
                ),
                -EINVAL
            );
            // Wrong expected_root_len.
            assert_eq!(
                apexd_rs_verify_merkle_sha256(
                    tmp.fd(),
                    0,
                    4096,
                    4096,
                    std::ptr::null(),
                    0,
                    root.as_ptr(),
                    16,
                    std::ptr::null_mut(),
                ),
                -EINVAL
            );
            // Null salt_ptr with non-zero salt_len.
            assert_eq!(
                apexd_rs_verify_merkle_sha256(
                    tmp.fd(),
                    0,
                    4096,
                    4096,
                    std::ptr::null(),
                    8,
                    root.as_ptr(),
                    32,
                    std::ptr::null_mut(),
                ),
                -EINVAL
            );
        }
    }
}
