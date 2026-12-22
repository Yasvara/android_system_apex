//! Pure-Rust Android Verified Boot (AVB 2.0) parser and RSA-PKCS#1 v1.5
//! signature verifier for `apexd` (`system/apex/apexd/rust/src/avb_verify.rs`).
//!
//! Zero external crate dependencies. Implements:
//! - Exact big-endian AVB binary structures (`AvbFooter`, `AvbVBMetaHeader`,
//!   `AvbHashtreeDescriptor`, `AvbRSAPublicKeyHeader`)
//! - Strict rejection of unsigned (`AVB_ALGORITHM_TYPE_NONE`) images
//! - Constant-time big-integer Montgomery modular exponentiation (`e = 65537`)
//!   for RSA-2048 / RSA-4096 / RSA-8192 with SHA-256 and SHA-512 PKCS#1 v1.5
//! - Hardware-accelerated SHA-256 (`crate::sha256_hw`) and SHA-512
//!   (`crate::sha512_fast`) digest verification
//! - Constant-time comparison (`constant_time_eq` via `crate::hex_simd::ct_eq`)

use std::fs::File;
use std::os::unix::fs::FileExt;

use crate::constants::{ApexError, ApexResult};
use crate::hex_simd;
use crate::sha256_hw::Sha256;
use crate::sha512_fast::Sha512Hasher;

/// AVB footer magic (`"AVBf"`).
pub const AVB_FOOTER_MAGIC: [u8; 4] = *b"AVBf";
/// Fixed size of `AvbFooter` in bytes.
pub const AVB_FOOTER_SIZE: usize = 64;
/// Supported AVB footer major version.
pub const AVB_FOOTER_VERSION_MAJOR: u32 = 1;

/// AVB vbmeta header magic (`"AVB0"`).
pub const AVB_VBMETA_MAGIC: [u8; 4] = *b"AVB0";
/// Fixed size of `AvbVBMetaHeader` in bytes.
pub const AVB_VBMETA_HEADER_SIZE: usize = 256;
/// Maximum allowed VBMeta size in an APEX footer (64 KiB, matches `apex_file.cpp`).
pub const AVB_VBMETA_MAX_SIZE: u64 = 65_536;
/// Supported libavb major version.
pub const AVB_VERSION_MAJOR: u32 = 1;
/// Supported libavb minor version ceiling.
pub const AVB_VERSION_MINOR: u32 = 3;

/// AVB descriptor tag for dm-verity hashtree descriptors (`AVB_DESCRIPTOR_TAG_HASHTREE`).
pub const AVB_DESCRIPTOR_TAG_HASHTREE: u64 = 1;
/// Fixed header size of `AvbHashtreeDescriptor` before variable-length trailing fields.
const AVB_HASHTREE_DESCRIPTOR_FIXED_SIZE: usize = 180;

/// AVB algorithm type constants (`AvbAlgorithmType` in `avb_crypto.h`).
pub const AVB_ALGORITHM_TYPE_NONE: u32 = 0;
pub const AVB_ALGORITHM_TYPE_SHA256_RSA2048: u32 = 1;
pub const AVB_ALGORITHM_TYPE_SHA256_RSA4096: u32 = 2;
pub const AVB_ALGORITHM_TYPE_SHA256_RSA8192: u32 = 3;
pub const AVB_ALGORITHM_TYPE_SHA512_RSA2048: u32 = 4;
pub const AVB_ALGORITHM_TYPE_SHA512_RSA4096: u32 = 5;
pub const AVB_ALGORITHM_TYPE_SHA512_RSA8192: u32 = 6;

/// DER-encoded ASN.1 DigestInfo prefix for SHA-256 (RFC 8017 Section 9.2).
const PKCS1_DIGEST_INFO_SHA256: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// DER-encoded ASN.1 DigestInfo prefix for SHA-512 (RFC 8017 Section 9.2).
const PKCS1_DIGEST_INFO_SHA512: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// Constant-time byte slice equality check.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    hex_simd::ct_eq(a, b)
}

#[inline]
fn read_be_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

#[inline]
fn read_be_u64(buf: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AvbHashKind {
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AlgorithmSpec {
    hash_kind: AvbHashKind,
    hash_size: usize,
    key_bits: u32,
    sig_size: usize,
}

fn algorithm_spec(algorithm_type: u32) -> ApexResult<AlgorithmSpec> {
    match algorithm_type {
        AVB_ALGORITHM_TYPE_NONE => Err(ApexError::new(
            "AVB verification rejected: unsigned image (AVB_ALGORITHM_TYPE_NONE)",
        )),
        AVB_ALGORITHM_TYPE_SHA256_RSA2048 => Ok(AlgorithmSpec {
            hash_kind: AvbHashKind::Sha256,
            hash_size: 32,
            key_bits: 2048,
            sig_size: 256,
        }),
        AVB_ALGORITHM_TYPE_SHA256_RSA4096 => Ok(AlgorithmSpec {
            hash_kind: AvbHashKind::Sha256,
            hash_size: 32,
            key_bits: 4096,
            sig_size: 512,
        }),
        AVB_ALGORITHM_TYPE_SHA256_RSA8192 => Ok(AlgorithmSpec {
            hash_kind: AvbHashKind::Sha256,
            hash_size: 32,
            key_bits: 8192,
            sig_size: 1024,
        }),
        AVB_ALGORITHM_TYPE_SHA512_RSA2048 => Ok(AlgorithmSpec {
            hash_kind: AvbHashKind::Sha512,
            hash_size: 64,
            key_bits: 2048,
            sig_size: 256,
        }),
        AVB_ALGORITHM_TYPE_SHA512_RSA4096 => Ok(AlgorithmSpec {
            hash_kind: AvbHashKind::Sha512,
            hash_size: 64,
            key_bits: 4096,
            sig_size: 512,
        }),
        AVB_ALGORITHM_TYPE_SHA512_RSA8192 => Ok(AlgorithmSpec {
            hash_kind: AvbHashKind::Sha512,
            hash_size: 64,
            key_bits: 8192,
            sig_size: 1024,
        }),
        other => Err(ApexError::new(format!(
            "Unsupported AVB algorithm type: {other}"
        ))),
    }
}

/// 64-byte AVB footer stored at the end of an APEX payload image (`AvbFooter`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbFooter {
    pub magic: [u8; 4],
    pub version_major: u32,
    pub version_minor: u32,
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
}

impl AvbFooter {
    /// Parses and validates a 64-byte big-endian `AvbFooter`.
    pub fn parse(data: &[u8]) -> ApexResult<Self> {
        if data.len() < AVB_FOOTER_SIZE {
            return Err(ApexError::new(format!(
                "AVB footer buffer too small: {} < {}",
                data.len(),
                AVB_FOOTER_SIZE
            )));
        }
        let magic = [data[0], data[1], data[2], data[3]];
        if magic != AVB_FOOTER_MAGIC {
            return Err(ApexError::new("Invalid AVB footer magic (expected 'AVBf')"));
        }
        let version_major = read_be_u32(data, 4);
        let version_minor = read_be_u32(data, 8);
        if version_major > AVB_FOOTER_VERSION_MAJOR {
            return Err(ApexError::new(format!(
                "Unsupported AVB footer version {version_major}.{version_minor}"
            )));
        }
        let original_image_size = read_be_u64(data, 12);
        let vbmeta_offset = read_be_u64(data, 20);
        let vbmeta_size = read_be_u64(data, 28);

        if vbmeta_size < AVB_VBMETA_HEADER_SIZE as u64 {
            return Err(ApexError::new(format!(
                "AVB footer vbmeta_size too small: {vbmeta_size}"
            )));
        }
        if vbmeta_size > AVB_VBMETA_MAX_SIZE {
            return Err(ApexError::new(format!(
                "AVB footer vbmeta_size {vbmeta_size} exceeds maximum {AVB_VBMETA_MAX_SIZE}"
            )));
        }
        if vbmeta_offset.checked_add(vbmeta_size).is_none() {
            return Err(ApexError::new("AVB footer vbmeta_offset + vbmeta_size overflow"));
        }
        if original_image_size > vbmeta_offset {
            return Err(ApexError::new(format!(
                "AVB footer original_image_size ({original_image_size}) exceeds vbmeta_offset ({vbmeta_offset})"
            )));
        }

        Ok(Self {
            magic,
            version_major,
            version_minor,
            original_image_size,
            vbmeta_offset,
            vbmeta_size,
        })
    }
}

/// 256-byte AVB VBMeta header (`AvbVBMetaImageHeader`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbVBMetaHeader {
    pub magic: [u8; 4],
    pub required_libavb_version_major: u32,
    pub required_libavb_version_minor: u32,
    pub authentication_data_block_size: u64,
    pub auxiliary_data_block_size: u64,
    pub algorithm_type: u32,
    pub hash_offset: u64,
    pub hash_size: u64,
    pub signature_offset: u64,
    pub signature_size: u64,
    pub public_key_offset: u64,
    pub public_key_size: u64,
    pub public_key_metadata_offset: u64,
    pub public_key_metadata_size: u64,
    pub descriptors_offset: u64,
    pub descriptors_size: u64,
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub release_string: [u8; 48],
}

impl AvbVBMetaHeader {
    /// Parses and validates a 256-byte big-endian `AvbVBMetaImageHeader` against
    /// the total VBMeta image buffer length `total_len`.
    pub fn parse(data: &[u8]) -> ApexResult<Self> {
        if data.len() < AVB_VBMETA_HEADER_SIZE {
            return Err(ApexError::new(format!(
                "VBMeta buffer smaller than header: {} < {}",
                data.len(),
                AVB_VBMETA_HEADER_SIZE
            )));
        }
        let magic = [data[0], data[1], data[2], data[3]];
        if magic != AVB_VBMETA_MAGIC {
            return Err(ApexError::new("Invalid AVB VBMeta magic (expected 'AVB0')"));
        }

        let required_libavb_version_major = read_be_u32(data, 4);
        let required_libavb_version_minor = read_be_u32(data, 8);
        if required_libavb_version_major != AVB_VERSION_MAJOR
            || required_libavb_version_minor > AVB_VERSION_MINOR
        {
            return Err(ApexError::new(format!(
                "Unsupported AVB VBMeta version {required_libavb_version_major}.{required_libavb_version_minor}"
            )));
        }

        let authentication_data_block_size = read_be_u64(data, 12);
        let auxiliary_data_block_size = read_be_u64(data, 20);
        let algorithm_type = read_be_u32(data, 28);
        let hash_offset = read_be_u64(data, 32);
        let hash_size = read_be_u64(data, 40);
        let signature_offset = read_be_u64(data, 48);
        let signature_size = read_be_u64(data, 56);
        let public_key_offset = read_be_u64(data, 64);
        let public_key_size = read_be_u64(data, 72);
        let public_key_metadata_offset = read_be_u64(data, 80);
        let public_key_metadata_size = read_be_u64(data, 88);
        let descriptors_offset = read_be_u64(data, 96);
        let descriptors_size = read_be_u64(data, 104);
        let rollback_index = read_be_u64(data, 112);
        let flags = read_be_u32(data, 120);
        let rollback_index_location = read_be_u32(data, 124);

        let mut release_string = [0u8; 48];
        release_string.copy_from_slice(&data[128..176]);
        if release_string[47] != 0 {
            return Err(ApexError::new(
                "Invalid AVB VBMeta header: release_string is not NUL-terminated",
            ));
        }

        // Inner block sizes must be multiples of 64 bytes.
        if (authentication_data_block_size & 0x3f) != 0 || (auxiliary_data_block_size & 0x3f) != 0 {
            return Err(ApexError::new(
                "Invalid AVB VBMeta header: block size is not a multiple of 64",
            ));
        }

        let block_total = (AVB_VBMETA_HEADER_SIZE as u64)
            .checked_add(authentication_data_block_size)
            .and_then(|v| v.checked_add(auxiliary_data_block_size))
            .ok_or_else(|| ApexError::new("AVB VBMeta block size overflow"))?;
        if block_total > data.len() as u64 {
            return Err(ApexError::new(format!(
                "AVB VBMeta block sizes ({block_total}) exceed buffer length ({})",
                data.len()
            )));
        }

        // Bounds-check authentication block slices.
        let hash_end = hash_offset
            .checked_add(hash_size)
            .ok_or_else(|| ApexError::new("AVB VBMeta hash offset overflow"))?;
        if hash_end > authentication_data_block_size {
            return Err(ApexError::new(
                "AVB VBMeta hash lies outside authentication block",
            ));
        }

        let sig_end = signature_offset
            .checked_add(signature_size)
            .ok_or_else(|| ApexError::new("AVB VBMeta signature offset overflow"))?;
        if sig_end > authentication_data_block_size {
            return Err(ApexError::new(
                "AVB VBMeta signature lies outside authentication block",
            ));
        }

        // Bounds-check auxiliary block slices.
        let pk_end = public_key_offset
            .checked_add(public_key_size)
            .ok_or_else(|| ApexError::new("AVB VBMeta public key offset overflow"))?;
        if pk_end > auxiliary_data_block_size {
            return Err(ApexError::new(
                "AVB VBMeta public key lies outside auxiliary block",
            ));
        }

        if public_key_metadata_size > 0 {
            let pk_md_end = public_key_metadata_offset
                .checked_add(public_key_metadata_size)
                .ok_or_else(|| ApexError::new("AVB VBMeta public key metadata offset overflow"))?;
            if pk_md_end > auxiliary_data_block_size {
                return Err(ApexError::new(
                    "AVB VBMeta public key metadata lies outside auxiliary block",
                ));
            }
        }

        let desc_end = descriptors_offset
            .checked_add(descriptors_size)
            .ok_or_else(|| ApexError::new("AVB VBMeta descriptors offset overflow"))?;
        if desc_end > auxiliary_data_block_size {
            return Err(ApexError::new(
                "AVB VBMeta descriptors lie outside auxiliary block",
            ));
        }

        Ok(Self {
            magic,
            required_libavb_version_major,
            required_libavb_version_minor,
            authentication_data_block_size,
            auxiliary_data_block_size,
            algorithm_type,
            hash_offset,
            hash_size,
            signature_offset,
            signature_size,
            public_key_offset,
            public_key_size,
            public_key_metadata_offset,
            public_key_metadata_size,
            descriptors_offset,
            descriptors_size,
            rollback_index,
            flags,
            rollback_index_location,
            release_string,
        })
    }
}

/// Parsed AVB dm-verity hashtree descriptor (tag = 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbHashtreeDescriptor {
    pub dm_verity_version: u32,
    pub image_size: u64,
    pub tree_offset: u64,
    pub tree_size: u64,
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub fec_num_roots: u32,
    pub fec_offset: u64,
    pub fec_size: u64,
    pub hash_algorithm: String,
    pub partition_name: String,
    pub salt: Vec<u8>,
    pub root_digest: Vec<u8>,
    pub flags: u32,
}

impl AvbHashtreeDescriptor {
    /// Parses a serialized big-endian `AvbHashtreeDescriptor` (including its 16-byte
    /// `AvbDescriptor` parent header and trailing partition name, salt, and root digest).
    pub fn parse(data: &[u8]) -> ApexResult<Self> {
        if data.len() < AVB_HASHTREE_DESCRIPTOR_FIXED_SIZE {
            return Err(ApexError::new(format!(
                "AVB hashtree descriptor too small: {} < {}",
                data.len(),
                AVB_HASHTREE_DESCRIPTOR_FIXED_SIZE
            )));
        }

        let tag = read_be_u64(data, 0);
        if tag != AVB_DESCRIPTOR_TAG_HASHTREE {
            return Err(ApexError::new(format!(
                "Expected AVB hashtree descriptor tag 1, got {tag}"
            )));
        }
        let num_bytes_following = read_be_u64(data, 8);
        let expected_total = 16u64
            .checked_add(num_bytes_following)
            .ok_or_else(|| ApexError::new("AVB hashtree descriptor size overflow"))?;
        if expected_total > data.len() as u64
            || expected_total < AVB_HASHTREE_DESCRIPTOR_FIXED_SIZE as u64
        {
            return Err(ApexError::new(
                "AVB hashtree descriptor num_bytes_following out of bounds",
            ));
        }

        let dm_verity_version = read_be_u32(data, 16);
        let image_size = read_be_u64(data, 20);
        let tree_offset = read_be_u64(data, 28);
        let tree_size = read_be_u64(data, 36);
        let data_block_size = read_be_u32(data, 44);
        let hash_block_size = read_be_u32(data, 48);
        let fec_num_roots = read_be_u32(data, 52);
        let fec_offset = read_be_u64(data, 56);
        let fec_size = read_be_u64(data, 64);

        let hash_alg_raw = &data[72..104];
        let hash_alg_nul = hash_alg_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(hash_alg_raw.len());
        let hash_algorithm = std::str::from_utf8(&hash_alg_raw[..hash_alg_nul])
            .map_err(|_| ApexError::new("AVB hashtree hash_algorithm is not valid UTF-8"))?
            .to_string();

        let partition_name_len = read_be_u32(data, 104) as usize;
        let salt_len = read_be_u32(data, 108) as usize;
        let root_digest_len = read_be_u32(data, 112) as usize;
        let flags = read_be_u32(data, 116);

        let trailing_start = AVB_HASHTREE_DESCRIPTOR_FIXED_SIZE;
        let salt_start = trailing_start
            .checked_add(partition_name_len)
            .ok_or_else(|| ApexError::new("AVB hashtree partition_name_len overflow"))?;
        let digest_start = salt_start
            .checked_add(salt_len)
            .ok_or_else(|| ApexError::new("AVB hashtree salt_len overflow"))?;
        let trailing_end = digest_start
            .checked_add(root_digest_len)
            .ok_or_else(|| ApexError::new("AVB hashtree root_digest_len overflow"))?;

        if trailing_end > expected_total as usize {
            return Err(ApexError::new(
                "AVB hashtree trailing fields exceed descriptor length",
            ));
        }

        let partition_name = std::str::from_utf8(&data[trailing_start..salt_start])
            .map_err(|_| ApexError::new("AVB hashtree partition_name is not valid UTF-8"))?
            .to_string();
        let salt = data[salt_start..digest_start].to_vec();
        let root_digest = data[digest_start..trailing_end].to_vec();

        Ok(Self {
            dm_verity_version,
            image_size,
            tree_offset,
            tree_size,
            data_block_size,
            hash_block_size,
            fec_num_roots,
            fec_offset,
            fec_size,
            hash_algorithm,
            partition_name,
            salt,
            root_digest,
            flags,
        })
    }
}

/// Parsed AVB RSA public key (`AvbRSAPublicKeyHeader` + modulus `n` + `rr`).
#[derive(Debug, Clone)]
pub struct AvbRSAPublicKeyHeader {
    pub key_num_bits: u32,
    pub n0inv: u32,
    /// Modulus `n` as little-endian 32-bit limbs (`n[0]` is least significant).
    pub n: Vec<u32>,
    /// Precomputed `R^2 mod n` as little-endian 32-bit limbs.
    pub rr: Vec<u32>,
}

impl AvbRSAPublicKeyHeader {
    /// Parses a serialized AVB RSA public key blob (`key_num_bits`, `n0inv`, `n`, `rr`).
    pub fn parse(key_data: &[u8], expected_bits: u32) -> ApexResult<Self> {
        if key_data.len() < 8 {
            return Err(ApexError::new("AVB RSA public key shorter than 8-byte header"));
        }
        let key_num_bits = read_be_u32(key_data, 0);
        let n0inv = read_be_u32(key_data, 4);

        if key_num_bits != expected_bits
            || !matches!(key_num_bits, 2048 | 4096 | 8192)
        {
            return Err(ApexError::new(format!(
                "AVB RSA public key bit length mismatch: got {key_num_bits}, expected {expected_bits}"
            )));
        }

        let key_bytes = (key_num_bits / 8) as usize;
        let expected_len = 8 + 2 * key_bytes;
        if key_data.len() != expected_len {
            return Err(ApexError::new(format!(
                "AVB RSA public key size mismatch: got {}, expected {expected_len}",
                key_data.len()
            )));
        }

        let num_limbs = key_bytes / 4;
        let n = be_bytes_to_le_limbs(&key_data[8..8 + key_bytes], num_limbs);
        let rr = be_bytes_to_le_limbs(&key_data[8 + key_bytes..expected_len], num_limbs);

        // Modulus must be odd for Montgomery arithmetic (gcd(n, 2^32) == 1).
        if (n[0] & 1) == 0 {
            return Err(ApexError::new("Invalid AVB RSA modulus: even modulus"));
        }
        // Verify n0inv == -n[0]^{-1} mod 2^32, i.e., n[0] * n0inv == -1 mod 2^32.
        if n[0].wrapping_mul(n0inv) != u32::MAX {
            return Err(ApexError::new("Invalid AVB RSA public key: bad n0inv"));
        }

        Ok(Self {
            key_num_bits,
            n0inv,
            n,
            rr,
        })
    }
}

/// Converts a big-endian byte array of length `4 * num_limbs` into little-endian
/// `u32` limbs (`limbs[0]` is least significant word).
fn be_bytes_to_le_limbs(bytes: &[u8], num_limbs: usize) -> Vec<u32> {
    let mut limbs = vec![0u32; num_limbs];
    for i in 0..num_limbs {
        let off = (num_limbs - 1 - i) * 4;
        limbs[i] = u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
    }
    limbs
}

/// Converts little-endian `u32` limbs back to a big-endian byte array.
fn le_limbs_to_be_bytes(limbs: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(limbs.len() * 4);
    for &w in limbs.iter().rev() {
        out.extend_from_slice(&w.to_be_bytes());
    }
    out
}

/// Constant-time conditional subtraction: if `(do_sub & 1) == 1`, `a -= n`;
/// otherwise `a` is unchanged.
#[inline]
fn ct_sub_m_if(n: &[u32], a: &mut [u32], do_sub: u32) {
    let mask = 0u32.wrapping_sub(do_sub & 1);
    let mut borrow: i64 = 0;
    for i in 0..n.len() {
        let diff = (a[i] as i64) - (n[i] as i64) + borrow;
        let new_word = diff as u32;
        borrow = diff >> 32;
        a[i] = (a[i] & !mask) | (new_word & mask);
    }
}

/// Constant-time single reduction: if `a >= n`, `a -= n`.
#[inline]
fn ct_reduce_once(n: &[u32], a: &mut [u32]) {
    let mut borrow: i64 = 0;
    for i in 0..n.len() {
        let diff = (a[i] as i64) - (n[i] as i64) + borrow;
        borrow = diff >> 32;
    }
    // `borrow` is 0 iff `a >= n` (no final borrow), -1 iff `a < n`.
    let ge = (borrow == 0) as u32;
    ct_sub_m_if(n, a, ge);
}

/// Constant-time Montgomery multiply-accumulate step: `c = (c + a * b) / 2^32 mod n`.
#[inline]
fn mont_mul_add(n: &[u32], n0inv: u32, c: &mut [u32], a: u32, b: &[u32]) {
    let len = n.len();
    let mut acc_a = (a as u64) * (b[0] as u64) + (c[0] as u64);
    let d0 = (acc_a as u32).wrapping_mul(n0inv);
    let mut acc_b = (d0 as u64) * (n[0] as u64) + (acc_a as u32 as u64);

    for i in 1..len {
        acc_a = (acc_a >> 32) + (a as u64) * (b[i] as u64) + (c[i] as u64);
        acc_b = (acc_b >> 32) + (d0 as u64) * (n[i] as u64) + (acc_a as u32 as u64);
        c[i - 1] = acc_b as u32;
    }

    acc_a = (acc_a >> 32) + (acc_b >> 32);
    c[len - 1] = acc_a as u32;

    let overflow = ((acc_a >> 32) != 0) as u32;
    ct_sub_m_if(n, c, overflow);
}

/// Constant-time Montgomery multiplication: `out = a * b * R^{-1} mod n`.
fn mont_mul(key: &AvbRSAPublicKeyHeader, out: &mut [u32], a: &[u32], b: &[u32]) {
    for word in out.iter_mut() {
        *word = 0;
    }
    for &ai in a.iter() {
        mont_mul_add(&key.n, key.n0inv, out, ai, b);
    }
}

/// Constant-time RSA public exponentiation `sig^65537 mod n` using AVB's
/// precomputed Montgomery parameters (`n`, `n0inv`, `rr`).
fn rsa_modpow_65537(key: &AvbRSAPublicKeyHeader, sig: &[u8]) -> ApexResult<Vec<u8>> {
    let num_limbs = key.n.len();
    if sig.len() != num_limbs * 4 {
        return Err(ApexError::new(format!(
            "RSA signature length {} does not match key length {}",
            sig.len(),
            num_limbs * 4
        )));
    }

    let a = be_bytes_to_le_limbs(sig, num_limbs);
    let mut a_r = vec![0u32; num_limbs];
    let mut aa_r = vec![0u32; num_limbs];

    // a_r = a * R mod n
    mont_mul(key, &mut a_r, &a, &key.rr);

    // 16 squarings: a_r = a^(2^16) * R mod n
    for _ in 0..8 {
        mont_mul(key, &mut aa_r, &a_r, &a_r);
        mont_mul(key, &mut a_r, &aa_r, &aa_r);
    }

    // Final multiply by `a` (un-Montgomerizes simultaneously):
    // aaa = (a^(2^16) * R) * a * R^{-1} mod n = a^65537 mod n
    let mut aaa = aa_r;
    mont_mul(key, &mut aaa, &a_r, &a);

    // Ensure canonical representative `0 <= aaa < n` in constant time.
    ct_reduce_once(&key.n, &mut aaa);

    Ok(le_limbs_to_be_bytes(&aaa))
}

/// Verifies an RSA PKCS#1 v1.5 signature over `digest` for the given AVB algorithm.
fn verify_rsa_pkcs1_v15(
    spec: AlgorithmSpec,
    key_bytes: &[u8],
    sig_bytes: &[u8],
    digest: &[u8],
) -> ApexResult<()> {
    if digest.len() != spec.hash_size {
        return Err(ApexError::new("AVB digest length mismatch for algorithm"));
    }
    if sig_bytes.len() != spec.sig_size {
        return Err(ApexError::new(format!(
            "AVB signature length {} does not match algorithm expectation {}",
            sig_bytes.len(),
            spec.sig_size
        )));
    }

    let parsed_key = AvbRSAPublicKeyHeader::parse(key_bytes, spec.key_bits)?;
    let em = rsa_modpow_65537(&parsed_key, sig_bytes)?;

    let digest_info: &[u8] = match spec.hash_kind {
        AvbHashKind::Sha256 => &PKCS1_DIGEST_INFO_SHA256,
        AvbHashKind::Sha512 => &PKCS1_DIGEST_INFO_SHA512,
    };

    // Expected PKCS#1 v1.5 block: 0x00 || 0x01 || 0xFF...0xFF || 0x00 || DigestInfo || digest
    let fixed_overhead = 3 + digest_info.len() + digest.len();
    if spec.sig_size < fixed_overhead + 8 {
        return Err(ApexError::new("Invalid RSA signature block size"));
    }
    let ps_len = spec.sig_size - fixed_overhead;

    let mut expected = Vec::with_capacity(spec.sig_size);
    expected.push(0x00);
    expected.push(0x01);
    expected.resize(2 + ps_len, 0xff);
    expected.push(0x00);
    expected.extend_from_slice(digest_info);
    expected.extend_from_slice(digest);

    if !constant_time_eq(&em, &expected) {
        return Err(ApexError::new(
            "AVB RSA PKCS#1 v1.5 signature verification failed",
        ));
    }

    Ok(())
}

/// Result of a full AVB verification of an APEX payload image.
#[derive(Debug, Clone)]
pub struct AvbVerificationResult {
    pub root_digest: Vec<u8>,
    pub salt: Vec<u8>,
    pub hashtree: AvbHashtreeDescriptor,
    pub public_key: Vec<u8>,
    pub algorithm_type: u32,
    pub vbmeta_digest: Vec<u8>,
}

/// Reads exactly `buf.len()` bytes from `file` at `offset` without modifying
/// the file cursor.
fn pread_exact(file: &File, mut buf: &mut [u8], mut offset: u64) -> ApexResult<()> {
    while !buf.is_empty() {
        let n = file.read_at(buf, offset).map_err(ApexError::from)?;
        if n == 0 {
            return Err(ApexError::new(format!(
                "Unexpected EOF reading AVB data at offset {offset}"
            )));
        }
        buf = &mut buf[n..];
        offset = offset
            .checked_add(n as u64)
            .ok_or_else(|| ApexError::new("AVB read offset overflow"))?;
    }
    Ok(())
}

/// Reads the AVB footer and VBMeta blob from an APEX payload image.
fn read_footer_and_vbmeta(
    path: &str,
    image_offset: u64,
    image_size: u64,
) -> ApexResult<(AvbFooter, Vec<u8>)> {
    if image_size < AVB_FOOTER_SIZE as u64 {
        return Err(ApexError::new(format!(
            "APEX image too small for AVB footer ({image_size} bytes): {path}"
        )));
    }

    let file = File::open(path).map_err(|e| {
        ApexError::with_errno(
            format!("Failed to open {path} for AVB verification: {e}"),
            e.raw_os_error().unwrap_or(0),
        )
    })?;

    let footer_offset = image_offset
        .checked_add(image_size - AVB_FOOTER_SIZE as u64)
        .ok_or_else(|| ApexError::new("AVB footer offset overflow"))?;

    let mut footer_buf = [0u8; AVB_FOOTER_SIZE];
    pread_exact(&file, &mut footer_buf, footer_offset)?;
    let footer = AvbFooter::parse(&footer_buf)?;

    let vbmeta_end = footer
        .vbmeta_offset
        .checked_add(footer.vbmeta_size)
        .ok_or_else(|| ApexError::new("AVB VBMeta offset overflow"))?;
    if vbmeta_end > image_size - AVB_FOOTER_SIZE as u64 {
        return Err(ApexError::new(format!(
            "AVB VBMeta region ({vbmeta_end}) exceeds image bounds for {path}"
        )));
    }

    let vbmeta_abs_offset = image_offset
        .checked_add(footer.vbmeta_offset)
        .ok_or_else(|| ApexError::new("AVB VBMeta absolute offset overflow"))?;
    let mut vbmeta_buf = vec![0u8; footer.vbmeta_size as usize];
    pread_exact(&file, &mut vbmeta_buf, vbmeta_abs_offset)?;

    Ok((footer, vbmeta_buf))
}

/// Walks the AVB auxiliary descriptors block and returns the first
/// `AvbHashtreeDescriptor` (tag = 1).
fn find_hashtree_descriptor(descriptors_data: &[u8]) -> ApexResult<AvbHashtreeDescriptor> {
    let mut pos = 0usize;
    while pos < descriptors_data.len() {
        if descriptors_data.len() - pos < 16 {
            return Err(ApexError::new("Truncated AVB descriptor header"));
        }
        let tag = read_be_u64(descriptors_data, pos);
        let num_bytes_following = read_be_u64(descriptors_data, pos + 8);
        if (num_bytes_following & 7) != 0 {
            return Err(ApexError::new(
                "AVB descriptor num_bytes_following is not a multiple of 8",
            ));
        }
        let desc_total = 16usize
            .checked_add(
                usize::try_from(num_bytes_following)
                    .map_err(|_| ApexError::new("AVB descriptor size overflow"))?,
            )
            .ok_or_else(|| ApexError::new("AVB descriptor total size overflow"))?;
        let end = pos
            .checked_add(desc_total)
            .ok_or_else(|| ApexError::new("AVB descriptor end offset overflow"))?;
        if end > descriptors_data.len() {
            return Err(ApexError::new(
                "AVB descriptor extends past descriptors block",
            ));
        }

        if tag == AVB_DESCRIPTOR_TAG_HASHTREE {
            return AvbHashtreeDescriptor::parse(&descriptors_data[pos..end]);
        }

        pos = end;
    }

    Err(ApexError::new(
        "No AVB hashtree descriptor found in VBMeta image",
    ))
}

/// Verifies an in-memory VBMeta image buffer and extracts the hashtree descriptor.
pub fn verify_vbmeta_bytes(
    vbmeta_buf: &[u8],
    expected_pubkey: Option<&[u8]>,
) -> ApexResult<AvbVerificationResult> {
    let header = AvbVBMetaHeader::parse(vbmeta_buf)?;
    let spec = algorithm_spec(header.algorithm_type)?;

    if header.hash_size != spec.hash_size as u64 {
        return Err(ApexError::new(format!(
            "AVB VBMeta hash_size {} does not match algorithm expectation {}",
            header.hash_size, spec.hash_size
        )));
    }
    if header.signature_size != spec.sig_size as u64 {
        return Err(ApexError::new(format!(
            "AVB VBMeta signature_size {} does not match algorithm expectation {}",
            header.signature_size, spec.sig_size
        )));
    }

    let header_block = &vbmeta_buf[..AVB_VBMETA_HEADER_SIZE];
    let auth_start = AVB_VBMETA_HEADER_SIZE;
    let auth_end = auth_start + header.authentication_data_block_size as usize;
    let aux_start = auth_end;
    let aux_end = aux_start + header.auxiliary_data_block_size as usize;

    let auth_block = &vbmeta_buf[auth_start..auth_end];
    let aux_block = &vbmeta_buf[aux_start..aux_end];

    let hash_slice = &auth_block
        [header.hash_offset as usize..(header.hash_offset + header.hash_size) as usize];
    let sig_slice = &auth_block[header.signature_offset as usize
        ..(header.signature_offset + header.signature_size) as usize];
    let pubkey_slice = &aux_block[header.public_key_offset as usize
        ..(header.public_key_offset + header.public_key_size) as usize];
    let desc_slice = &aux_block[header.descriptors_offset as usize
        ..(header.descriptors_offset + header.descriptors_size) as usize];

    // Compute digest over Header + Auxiliary blocks (excluding Authentication block).
    let (computed_hash, vbmeta_digest) = match spec.hash_kind {
        AvbHashKind::Sha256 => {
            let mut h = Sha256::new();
            h.update(header_block);
            h.update(aux_block);
            let digest = h.finalize().to_vec();

            let mut full_h = Sha256::new();
            full_h.update(&vbmeta_buf[..aux_end]);
            let full_digest = full_h.finalize().to_vec();
            (digest, full_digest)
        }
        AvbHashKind::Sha512 => {
            let mut h = Sha512Hasher::new();
            h.update(header_block);
            h.update(aux_block);
            let digest = h.finalize().to_vec();

            let mut full_h = Sha512Hasher::new();
            full_h.update(&vbmeta_buf[..aux_end]);
            let full_digest = full_h.finalize().to_vec();
            (digest, full_digest)
        }
    };

    if !constant_time_eq(hash_slice, &computed_hash) {
        return Err(ApexError::new("AVB VBMeta hash mismatch"));
    }

    verify_rsa_pkcs1_v15(spec, pubkey_slice, sig_slice, &computed_hash)?;

    if let Some(expected) = expected_pubkey {
        if !constant_time_eq(pubkey_slice, expected) {
            return Err(ApexError::new(
                "AVB VBMeta public key does not match expected pre-installed public key",
            ));
        }
    }

    let hashtree = find_hashtree_descriptor(desc_slice)?;

    Ok(AvbVerificationResult {
        root_digest: hashtree.root_digest.clone(),
        salt: hashtree.salt.clone(),
        hashtree,
        public_key: pubkey_slice.to_vec(),
        algorithm_type: header.algorithm_type,
        vbmeta_digest,
    })
}

/// Performs full AVB footer, VBMeta hash, RSA PKCS#1 v1.5 signature, public key,
/// and hashtree descriptor verification for an APEX payload image.
pub fn verify_apex_avb(
    path: &str,
    image_offset: u64,
    image_size: u64,
    expected_pubkey: Option<&[u8]>,
) -> ApexResult<AvbVerificationResult> {
    let (_footer, vbmeta_buf) = read_footer_and_vbmeta(path, image_offset, image_size)?;
    verify_vbmeta_bytes(&vbmeta_buf, expected_pubkey)
}

/// Extracts the serialized AVB public key from an APEX payload's VBMeta header.
pub fn parse_avb_pubkey_from_apex(
    path: &str,
    image_offset: u64,
    image_size: u64,
) -> ApexResult<Vec<u8>> {
    let (_footer, vbmeta_buf) = read_footer_and_vbmeta(path, image_offset, image_size)?;
    let header = AvbVBMetaHeader::parse(&vbmeta_buf)?;
    let _spec = algorithm_spec(header.algorithm_type)?;

    let aux_start = AVB_VBMETA_HEADER_SIZE + header.authentication_data_block_size as usize;
    let aux_end = aux_start + header.auxiliary_data_block_size as usize;
    let aux_block = &vbmeta_buf[aux_start..aux_end];

    let pk_start = header.public_key_offset as usize;
    let pk_end = pk_start + header.public_key_size as usize;
    Ok(aux_block[pk_start..pk_end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_be_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_be_bytes());
    }

    fn write_be_u64(buf: &mut [u8], off: usize, val: u64) {
        buf[off..off + 8].copy_from_slice(&val.to_be_bytes());
    }

    #[test]
    fn parse_valid_avb_footer() {
        let mut raw = [0u8; AVB_FOOTER_SIZE];
        raw[0..4].copy_from_slice(&AVB_FOOTER_MAGIC);
        write_be_u32(&mut raw, 4, 1);
        write_be_u32(&mut raw, 8, 0);
        write_be_u64(&mut raw, 12, 4096);
        write_be_u64(&mut raw, 20, 8192);
        write_be_u64(&mut raw, 28, 1024);

        let footer = AvbFooter::parse(&raw).expect("valid footer");
        assert_eq!(footer.magic, AVB_FOOTER_MAGIC);
        assert_eq!(footer.original_image_size, 4096);
        assert_eq!(footer.vbmeta_offset, 8192);
        assert_eq!(footer.vbmeta_size, 1024);
    }

    #[test]
    fn reject_oversized_vbmeta_footer() {
        let mut raw = [0u8; AVB_FOOTER_SIZE];
        raw[0..4].copy_from_slice(&AVB_FOOTER_MAGIC);
        write_be_u32(&mut raw, 4, 1);
        write_be_u64(&mut raw, 12, 4096);
        write_be_u64(&mut raw, 20, 8192);
        write_be_u64(&mut raw, 28, AVB_VBMETA_MAX_SIZE + 1);
        assert!(AvbFooter::parse(&raw).is_err());
    }

    #[test]
    fn reject_unsigned_vbmeta_algorithm_none() {
        let mut raw = vec![0u8; AVB_VBMETA_HEADER_SIZE];
        raw[0..4].copy_from_slice(&AVB_VBMETA_MAGIC);
        write_be_u32(&mut raw, 4, 1);
        write_be_u32(&mut raw, 8, 0);
        write_be_u32(&mut raw, 28, AVB_ALGORITHM_TYPE_NONE);
        let err = verify_vbmeta_bytes(&raw, None).unwrap_err();
        assert!(err.message.contains("AVB_ALGORITHM_TYPE_NONE"));
    }

    #[test]
    fn parse_hashtree_descriptor_roundtrip() {
        let part_name = b"apex";
        let salt = [0xaa, 0xbb, 0xcc, 0xdd];
        let digest = [0x11u8; 32];
        let trailing_len = part_name.len() + salt.len() + digest.len();
        let padded_total = (AVB_HASHTREE_DESCRIPTOR_FIXED_SIZE + trailing_len + 7) & !7;

        let mut buf = vec![0u8; padded_total];
        write_be_u64(&mut buf, 0, AVB_DESCRIPTOR_TAG_HASHTREE);
        write_be_u64(&mut buf, 8, (padded_total - 16) as u64);
        write_be_u32(&mut buf, 16, 1);
        write_be_u64(&mut buf, 20, 65536);
        write_be_u64(&mut buf, 28, 65536);
        write_be_u64(&mut buf, 36, 4096);
        write_be_u32(&mut buf, 44, 4096);
        write_be_u32(&mut buf, 48, 4096);
        write_be_u32(&mut buf, 52, 2);
        write_be_u64(&mut buf, 56, 69632);
        write_be_u64(&mut buf, 64, 4096);
        buf[72..78].copy_from_slice(b"sha256");
        write_be_u32(&mut buf, 104, part_name.len() as u32);
        write_be_u32(&mut buf, 108, salt.len() as u32);
        write_be_u32(&mut buf, 112, digest.len() as u32);
        write_be_u32(&mut buf, 116, 0);

        let mut off = AVB_HASHTREE_DESCRIPTOR_FIXED_SIZE;
        buf[off..off + part_name.len()].copy_from_slice(part_name);
        off += part_name.len();
        buf[off..off + salt.len()].copy_from_slice(&salt);
        off += salt.len();
        buf[off..off + digest.len()].copy_from_slice(&digest);

        let desc = AvbHashtreeDescriptor::parse(&buf).expect("valid hashtree descriptor");
        assert_eq!(desc.dm_verity_version, 1);
        assert_eq!(desc.image_size, 65536);
        assert_eq!(desc.data_block_size, 4096);
        assert_eq!(desc.hash_algorithm, "sha256");
        assert_eq!(desc.partition_name, "apex");
        assert_eq!(desc.salt, salt);
        assert_eq!(desc.root_digest, digest);
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"hello", b"hello"));
        assert!(!constant_time_eq(b"hello", b"hellp"));
        assert!(!constant_time_eq(b"hello", b"hell"));
    }

    #[test]
    fn montgomery_modpow_identity_small_limb() {
        // Test Montgomery math on a 2-limb modulus: n = 0x00000001_00000003 (4294967299, odd)
        // n0inv = -3^{-1} mod 2^32 = 0x55555555 (since 3 * 0x55555555 = 0xffffffff = -1 mod 2^32)
        let n_u128: u128 = 0x0000_0001_0000_0003;
        let r_mod_n: u128 = (1u128 << 64) % n_u128;
        let rr_mod_n: u128 = (r_mod_n * r_mod_n) % n_u128;
        let key = AvbRSAPublicKeyHeader {
            key_num_bits: 64,
            n0inv: 0x5555_5555,
            n: vec![(n_u128 & 0xffff_ffff) as u32, (n_u128 >> 32) as u32],
            rr: vec![(rr_mod_n & 0xffff_ffff) as u32, (rr_mod_n >> 32) as u32],
        };

        // Compute 7^65537 mod n via square-and-multiply in u128 and compare with rsa_modpow_65537.
        let base: u128 = 7;
        let mut expected: u128 = 1;
        let mut b = base % n_u128;
        let mut e = 65537u32;
        while e > 0 {
            if (e & 1) != 0 {
                expected = (expected * b) % n_u128;
            }
            b = (b * b) % n_u128;
            e >>= 1;
        }

        let sig_bytes = (base as u64).to_be_bytes();
        let out = rsa_modpow_65537(&key, &sig_bytes).expect("modpow");
        let got = u64::from_be_bytes(out.try_into().unwrap()) as u128;
        assert_eq!(got, expected);
    }
}
