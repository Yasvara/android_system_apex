//! Pure-Rust APEX / CAPEX package reader, RFC 1951 DEFLATE decompressor,
//! filesystem magic prober, AVB verity bridge, and CTS shim validator
//! (`system/apex/apexd/rust/src/apex_file.rs`).
//!
//! Zero external crate dependencies. Reuses `crate::zip_eocd`, `crate::sha512_fast`,
//! `crate::avb_verify`, `crate::manifest`, and `crate::constants`.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::avb_verify::{constant_time_eq, verify_apex_avb, AvbVerificationResult};
use crate::constants::{
    partition_for_path, ApexError, ApexPartition, ApexResult, APEX_PAYLOAD_FILE_NAME,
    APEX_PUBKEY_FILE_NAME, BUILT_IN_APEX_DIRS, MANIFEST_FILE_NAME, MANIFEST_FILE_NAME_JSON,
    ORIGINAL_APEX_FILE_NAME,
};
use crate::manifest::{parse_apex_manifest, ApexManifest};
use crate::sha512_fast::{digest_to_hex, sha512_digest};
use crate::zip_eocd;

const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_CD_SIG: u32 = 0x0201_4b50;
const ZIP_LFH_SIG: u32 = 0x0403_4b50;
const ZIP_EOCD_MIN_SIZE: usize = 22;
const ZIP_CD_MIN_SIZE: usize = 46;
const ZIP_LFH_MIN_SIZE: usize = 30;
const ZIP_MAX_COMMENT: usize = 65_535;
const ZIP_METHOD_STORED: u16 = 0;
const ZIP_METHOD_DEFLATE: u16 = 8;

/// Hard cap on decompressed output size to guard against malformed streams (1 GiB).
const MAX_INFLATE_OUTPUT_BYTES: usize = 1024 * 1024 * 1024;

/// CTS shim APEX package name (`apex_shim.cpp`).
const APEX_CTS_SHIM_PACKAGE: &str = "com.android.apex.cts.shim";

/// Exact allowlist of files permitted inside `com.android.apex.cts.shim`
/// (1:1 with `kExpectedCtsShimFiles` in `system/apex/apexd/apex_shim.cpp`).
const EXPECTED_CTS_SHIM_FILES: &[&str] = &[
    "apex_manifest.json",
    "apex_manifest.pb",
    "etc/hash.txt",
    "etc/permissions/signature-permission-allowlist.xml",
    "app/CtsShim/CtsShim.apk",
    "app/CtsShim@1/CtsShim.apk",
    "app/CtsShim@2/CtsShim.apk",
    "app/CtsShim@3/CtsShim.apk",
    "app/CtsShim@AOSP.MASTER/CtsShim.apk",
    "app/CtsShim@MASTER/CtsShim.apk",
    "app/CtsShim@MAIN/CtsShim.apk",
    "app/CtsShimAddApkToApexDiffCert/CtsShimAddApkToApexDiffCert.apk",
    "app/CtsShimAddApkToApex/CtsShimAddApkToApex.apk",
    "app/CtsShimAddApkToApex@1/CtsShimAddApkToApex.apk",
    "app/CtsShimAddApkToApex@2/CtsShimAddApkToApex.apk",
    "app/CtsShimAddApkToApex@3/CtsShimAddApkToApex.apk",
    "app/CtsShimAddApkToApex@AOSP.MASTER/CtsShimAddApkToApex.apk",
    "app/CtsShimAddApkToApex@MASTER/CtsShimAddApkToApex.apk",
    "app/CtsShimAddApkToApex@MAIN/CtsShimAddApkToApex.apk",
    "app/CtsShimTargetPSdk/CtsShimTargetPSdk.apk",
    "app/CtsShimTargetPSdk@1/CtsShimTargetPSdk.apk",
    "app/CtsShimTargetPSdk@2/CtsShimTargetPSdk.apk",
    "app/CtsShimTargetPSdk@3/CtsShimTargetPSdk.apk",
    "app/CtsShimTargetPSdk@AOSP.MASTER/CtsShimTargetPSdk.apk",
    "app/CtsShimTargetPSdk@MASTER/CtsShimTargetPSdk.apk",
    "app/CtsShimTargetPSdk@MAIN/CtsShimTargetPSdk.apk",
    "priv-app/CtsShimPriv/CtsShimPriv.apk",
    "priv-app/CtsShimPriv@1/CtsShimPriv.apk",
    "priv-app/CtsShimPriv@2/CtsShimPriv.apk",
    "priv-app/CtsShimPriv@3/CtsShimPriv.apk",
    "priv-app/CtsShimPriv@AOSP.MASTER/CtsShimPriv.apk",
    "priv-app/CtsShimPriv@MASTER/CtsShimPriv.apk",
    "priv-app/CtsShimPriv@MAIN/CtsShimPriv.apk",
];

// ============================================================================
// Pure-Rust RFC 1951 DEFLATE (raw inflate) decompressor
// ============================================================================

const MAX_BITS: usize = 15;

/// Code-length alphabet permutation order (RFC 1951 Section 3.2.7).
const CODE_LEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Base lengths for symbols 257..=285 (RFC 1951 Section 3.2.5).
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

/// Extra bits for length symbols 257..=285.
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

/// Base distances for symbols 0..=29 (RFC 1951 Section 3.2.5).
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

/// Extra bits for distance symbols 0..=29.
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn ensure_bits(&mut self, n: u32) -> ApexResult<()> {
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err(ApexError::new("DEFLATE stream truncated unexpectedly"));
            }
            self.bit_buf |= (self.data[self.byte_pos] as u64) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> ApexResult<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    #[inline]
    fn read_bit(&mut self) -> ApexResult<u32> {
        self.read_bits(1)
    }

    /// Discards remaining bits in the current byte so subsequent reads start
    /// on an octet boundary (used for BTYPE=00 stored blocks).
    fn align_to_byte(&mut self) {
        let drop = self.bit_count & 7;
        if drop > 0 {
            self.bit_buf >>= drop;
            self.bit_count -= drop;
        }
        // Rewind whole buffered bytes back into `byte_pos` so we can read raw slices.
        let whole_bytes = (self.bit_count / 8) as usize;
        self.byte_pos -= whole_bytes;
        self.bit_buf = 0;
        self.bit_count = 0;
    }

    fn read_aligned_u16(&mut self) -> ApexResult<u16> {
        if self.byte_pos + 2 > self.data.len() {
            return Err(ApexError::new("DEFLATE stored block header truncated"));
        }
        let v = u16::from_le_bytes([self.data[self.byte_pos], self.data[self.byte_pos + 1]]);
        self.byte_pos += 2;
        Ok(v)
    }

    fn read_aligned_bytes(&mut self, len: usize) -> ApexResult<&'a [u8]> {
        let end = self
            .byte_pos
            .checked_add(len)
            .ok_or_else(|| ApexError::new("DEFLATE stored block length overflow"))?;
        if end > self.data.len() {
            return Err(ApexError::new("DEFLATE stored block payload truncated"));
        }
        let slice = &self.data[self.byte_pos..end];
        self.byte_pos = end;
        Ok(slice)
    }
}

/// Canonical Huffman decoder for RFC 1951 code lengths up to 15 bits.
struct HuffmanTree {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
    max_len: usize,
}

impl HuffmanTree {
    fn from_code_lengths(lengths: &[u8]) -> ApexResult<Self> {
        let mut counts = [0u16; MAX_BITS + 1];
        let mut max_len = 0usize;
        for &len in lengths {
            let l = len as usize;
            if l > MAX_BITS {
                return Err(ApexError::new("DEFLATE Huffman code length exceeds 15"));
            }
            if l > 0 {
                counts[l] += 1;
                if l > max_len {
                    max_len = l;
                }
            }
        }

        if max_len == 0 {
            return Ok(Self {
                counts,
                symbols: Vec::new(),
                max_len: 0,
            });
        }

        // Verify the Huffman tree is not oversubscribed.
        let mut left: i32 = 1;
        for bits in 1..=MAX_BITS {
            left <<= 1;
            left -= counts[bits] as i32;
            if left < 0 {
                return Err(ApexError::new("DEFLATE oversubscribed Huffman tree"));
            }
        }

        let mut offsets = [0usize; MAX_BITS + 1];
        let mut total = 0usize;
        for bits in 1..=MAX_BITS {
            offsets[bits] = total;
            total += counts[bits] as usize;
        }

        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = len as usize;
            if l > 0 {
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }

        Ok(Self {
            counts,
            symbols,
            max_len,
        })
    }

    #[inline]
    fn decode(&self, reader: &mut BitReader<'_>) -> ApexResult<u16> {
        if self.max_len == 0 {
            return Err(ApexError::new("DEFLATE attempted decode on empty Huffman tree"));
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;

        for len in 1..=self.max_len {
            code |= reader.read_bit()? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.symbols[index + (code - first) as usize]);
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }

        Err(ApexError::new("DEFLATE invalid Huffman code in stream"))
    }
}

fn build_fixed_trees() -> ApexResult<(HuffmanTree, HuffmanTree)> {
    let mut lit_lengths = [0u8; 288];
    for b in &mut lit_lengths[0..=143] {
        *b = 8;
    }
    for b in &mut lit_lengths[144..=255] {
        *b = 9;
    }
    for b in &mut lit_lengths[256..=279] {
        *b = 7;
    }
    for b in &mut lit_lengths[280..=287] {
        *b = 8;
    }
    let dist_lengths = [5u8; 32];
    Ok((
        HuffmanTree::from_code_lengths(&lit_lengths)?,
        HuffmanTree::from_code_lengths(&dist_lengths)?,
    ))
}

fn read_dynamic_trees(reader: &mut BitReader<'_>) -> ApexResult<(HuffmanTree, HuffmanTree)> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;

    if hlit > 286 || hdist > 30 {
        return Err(ApexError::new(format!(
            "DEFLATE invalid dynamic Huffman header: hlit={hlit}, hdist={hdist}"
        )));
    }

    let mut cl_lengths = [0u8; 19];
    for i in 0..hclen {
        cl_lengths[CODE_LEN_ORDER[i]] = reader.read_bits(3)? as u8;
    }
    let cl_tree = HuffmanTree::from_code_lengths(&cl_lengths)?;

    let total_codes = hlit + hdist;
    let mut lengths = Vec::with_capacity(total_codes);
    while lengths.len() < total_codes {
        let sym = cl_tree.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths.last().ok_or_else(|| {
                    ApexError::new("DEFLATE code-length repeat 16 with no previous length")
                })?;
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total_codes {
                    return Err(ApexError::new("DEFLATE code-length repeat 16 overflow"));
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total_codes {
                    return Err(ApexError::new("DEFLATE code-length repeat 17 overflow"));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total_codes {
                    return Err(ApexError::new("DEFLATE code-length repeat 18 overflow"));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => {
                return Err(ApexError::new(format!(
                    "DEFLATE invalid code-length symbol {sym}"
                )));
            }
        }
    }

    if lengths[256] == 0 {
        return Err(ApexError::new(
            "DEFLATE dynamic block missing end-of-block symbol 256",
        ));
    }

    let lit_tree = HuffmanTree::from_code_lengths(&lengths[..hlit])?;
    let dist_tree = HuffmanTree::from_code_lengths(&lengths[hlit..])?;
    Ok((lit_tree, dist_tree))
}

fn decode_huffman_block(
    reader: &mut BitReader<'_>,
    lit_tree: &HuffmanTree,
    dist_tree: &HuffmanTree,
    out: &mut Vec<u8>,
) -> ApexResult<()> {
    loop {
        let sym = lit_tree.decode(reader)?;
        if sym < 256 {
            if out.len() >= MAX_INFLATE_OUTPUT_BYTES {
                return Err(ApexError::new("DEFLATE output exceeded maximum size limit"));
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let len_idx = (sym as usize) - 257;
            if len_idx >= LEN_BASE.len() {
                return Err(ApexError::new(format!(
                    "DEFLATE invalid length symbol {sym}"
                )));
            }
            let extra_len = reader.read_bits(LEN_EXTRA[len_idx] as u32)? as usize;
            let match_len = LEN_BASE[len_idx] as usize + extra_len;

            let dist_sym = dist_tree.decode(reader)? as usize;
            if dist_sym >= DIST_BASE.len() {
                return Err(ApexError::new(format!(
                    "DEFLATE invalid distance symbol {dist_sym}"
                )));
            }
            let extra_dist = reader.read_bits(DIST_EXTRA[dist_sym] as u32)? as usize;
            let distance = DIST_BASE[dist_sym] as usize + extra_dist;

            if distance == 0 || distance > out.len() {
                return Err(ApexError::new(format!(
                    "DEFLATE invalid back-reference distance {distance} (output len {})",
                    out.len()
                )));
            }
            if out.len().saturating_add(match_len) > MAX_INFLATE_OUTPUT_BYTES {
                return Err(ApexError::new("DEFLATE output exceeded maximum size limit"));
            }

            out.reserve(match_len);
            if distance >= match_len {
                let start = out.len() - distance;
                out.extend_from_within(start..start + match_len);
            } else {
                // Overlapping LZ77 copy (e.g., distance == 1 run-length encoding).
                for _ in 0..match_len {
                    let b = out[out.len() - distance];
                    out.push(b);
                }
            }
        }
    }
}

/// Decompresses a raw RFC 1951 DEFLATE stream (ZIP compression method 8) with
/// zero external crate dependencies.
pub fn inflate_raw(input: &[u8]) -> ApexResult<Vec<u8>> {
    let mut reader = BitReader::new(input);
    let mut out = Vec::with_capacity(input.len().saturating_mul(2));

    loop {
        let bfinal = reader.read_bit()?;
        let btype = reader.read_bits(2)?;

        match btype {
            0 => {
                // Stored (uncompressed) block.
                reader.align_to_byte();
                let len = reader.read_aligned_u16()?;
                let nlen = reader.read_aligned_u16()?;
                if len != !nlen {
                    return Err(ApexError::new(
                        "DEFLATE stored block LEN/NLEN complement check failed",
                    ));
                }
                let block = reader.read_aligned_bytes(len as usize)?;
                if out.len().saturating_add(block.len()) > MAX_INFLATE_OUTPUT_BYTES {
                    return Err(ApexError::new("DEFLATE output exceeded maximum size limit"));
                }
                out.extend_from_slice(block);
            }
            1 => {
                // Fixed Huffman block.
                let (lit_tree, dist_tree) = build_fixed_trees()?;
                decode_huffman_block(&mut reader, &lit_tree, &dist_tree, &mut out)?;
            }
            2 => {
                // Dynamic Huffman block.
                let (lit_tree, dist_tree) = read_dynamic_trees(&mut reader)?;
                decode_huffman_block(&mut reader, &lit_tree, &dist_tree, &mut out)?;
            }
            _ => {
                return Err(ApexError::new("DEFLATE reserved block type 3 encountered"));
            }
        }

        if bfinal != 0 {
            break;
        }
    }

    Ok(out)
}

// ============================================================================
// ZIP entry lookup & extraction helpers
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct ZipEntryLocation {
    data_offset: u64,
    compressed_size: u64,
    uncompressed_size: u64,
    method: u16,
    crc32: u32,
}

#[inline]
fn read_le_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn pread_exact(file: &File, mut buf: &mut [u8], mut offset: u64) -> ApexResult<()> {
    while !buf.is_empty() {
        let n = file.read_at(buf, offset).map_err(ApexError::from)?;
        if n == 0 {
            return Err(ApexError::new(format!(
                "Unexpected EOF reading ZIP archive at offset {offset}"
            )));
        }
        buf = &mut buf[n..];
        offset = offset
            .checked_add(n as u64)
            .ok_or_else(|| ApexError::new("ZIP read offset overflow"))?;
    }
    Ok(())
}

/// Finds a ZIP entry by exact filename, returning both `compressed_size` and
/// `uncompressed_size` so DEFLATE entries can be extracted accurately.
/// For stored entries, validates via `zip_eocd::zip_find_entry` fast path first.
fn find_zip_entry(file: &File, name: &str) -> ApexResult<Option<ZipEntryLocation>> {
    let name_bytes = name.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() > u16::MAX as usize {
        return Err(ApexError::new("Invalid ZIP entry name length"));
    }

    // Fast path: reuse zero-alloc `zip_eocd::zip_find_entry` first.
    match zip_eocd::zip_find_entry(file.as_raw_fd(), name_bytes) {
        Ok((data_offset, uncompressed_size, ZIP_METHOD_STORED, crc32)) => {
            return Ok(Some(ZipEntryLocation {
                data_offset,
                compressed_size: uncompressed_size,
                uncompressed_size,
                method: ZIP_METHOD_STORED,
                crc32,
            }));
        }
        Err(errno) if errno == -2 => return Ok(None), // -ENOENT
        Ok((_, _, _, _)) => {
            // Non-stored entry (e.g., DEFLATE method 8): scan CD for `comp_size`.
        }
        Err(errno) => {
            return Err(ApexError::with_errno(
                format!("Failed to scan ZIP archive for entry '{name}'"),
                -errno,
            ));
        }
    }

    // Parse EOCD + Central Directory to retrieve `compressed_size` for DEFLATE entries.
    let file_size = file.metadata().map_err(ApexError::from)?.len();
    if file_size < ZIP_EOCD_MIN_SIZE as u64 {
        return Err(ApexError::new("File too small to be a ZIP archive"));
    }

    let tail_len = file_size.min((ZIP_EOCD_MIN_SIZE + ZIP_MAX_COMMENT) as u64) as usize;
    let tail_offset = file_size - tail_len as u64;
    let mut tail = vec![0u8; tail_len];
    pread_exact(file, &mut tail, tail_offset)?;

    let mut eocd: Option<(u64, u64, u16)> = None;
    for pos in (0..=(tail_len - ZIP_EOCD_MIN_SIZE)).rev() {
        if read_le_u32(&tail, pos) != ZIP_EOCD_SIG {
            continue;
        }
        let comment_len = read_le_u16(&tail, pos + 20) as usize;
        if pos + ZIP_EOCD_MIN_SIZE + comment_len != tail_len {
            continue;
        }
        let total_entries = read_le_u16(&tail, pos + 10);
        let cd_size = read_le_u32(&tail, pos + 12) as u64;
        let cd_offset = read_le_u32(&tail, pos + 16) as u64;
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| ApexError::new("ZIP central directory size overflow"))?;
        eocd = Some((cd_offset, cd_end, total_entries));
        break;
    }

    let (cd_start, cd_end, total_entries) =
        eocd.ok_or_else(|| ApexError::new("ZIP EOCD record not found"))?;

    let mut cur_off = cd_start;
    let mut cd_hdr = [0u8; ZIP_CD_MIN_SIZE];
    let mut fname_buf = Vec::new();

    for _ in 0..total_entries {
        let hdr_end = cur_off
            .checked_add(ZIP_CD_MIN_SIZE as u64)
            .ok_or_else(|| ApexError::new("ZIP CD offset overflow"))?;
        if hdr_end > cd_end {
            return Err(ApexError::new("ZIP CD truncated"));
        }
        pread_exact(file, &mut cd_hdr, cur_off)?;
        if read_le_u32(&cd_hdr, 0) != ZIP_CD_SIG {
            return Err(ApexError::new("Invalid ZIP CD signature"));
        }

        let method = read_le_u16(&cd_hdr, 10);
        let crc32 = read_le_u32(&cd_hdr, 16);
        let comp_size = read_le_u32(&cd_hdr, 20) as u64;
        let uncomp_size = read_le_u32(&cd_hdr, 24) as u64;
        let fname_len = read_le_u16(&cd_hdr, 28) as usize;
        let extra_len = read_le_u16(&cd_hdr, 30) as usize;
        let comment_len = read_le_u16(&cd_hdr, 32) as usize;
        let local_hdr_off = read_le_u32(&cd_hdr, 42) as u64;

        let next_off = hdr_end
            .checked_add(fname_len as u64)
            .and_then(|v| v.checked_add(extra_len as u64))
            .and_then(|v| v.checked_add(comment_len as u64))
            .ok_or_else(|| ApexError::new("ZIP CD entry offset overflow"))?;
        if next_off > cd_end {
            return Err(ApexError::new("ZIP CD entry exceeds CD bounds"));
        }

        if fname_len == name_bytes.len() {
            fname_buf.resize(fname_len, 0);
            pread_exact(file, &mut fname_buf, hdr_end)?;
            if fname_buf.as_slice() == name_bytes {
                let mut lfh = [0u8; ZIP_LFH_MIN_SIZE];
                pread_exact(file, &mut lfh, local_hdr_off)?;
                if read_le_u32(&lfh, 0) != ZIP_LFH_SIG {
                    return Err(ApexError::new("Invalid ZIP local file header signature"));
                }
                let lfh_fname_len = read_le_u16(&lfh, 26) as u64;
                let lfh_extra_len = read_le_u16(&lfh, 28) as u64;
                let data_offset = local_hdr_off
                    .checked_add(ZIP_LFH_MIN_SIZE as u64)
                    .and_then(|v| v.checked_add(lfh_fname_len))
                    .and_then(|v| v.checked_add(lfh_extra_len))
                    .ok_or_else(|| ApexError::new("ZIP local data offset overflow"))?;
                let data_end = data_offset
                    .checked_add(comp_size)
                    .ok_or_else(|| ApexError::new("ZIP entry end overflow"))?;
                if data_end > cd_start || data_end > file_size {
                    return Err(ApexError::new("ZIP entry payload out of bounds"));
                }
                return Ok(Some(ZipEntryLocation {
                    data_offset,
                    compressed_size: comp_size,
                    uncompressed_size: uncomp_size,
                    method,
                    crc32,
                }));
            }
        }

        cur_off = next_off;
    }

    Ok(None)
}

/// Extracts and (if DEFLATE-compressed) inflates a ZIP entry, verifying CRC32
/// and uncompressed size.
fn extract_zip_entry(file: &File, entry: ZipEntryLocation, name: &str) -> ApexResult<Vec<u8>> {
    let comp_len = usize::try_from(entry.compressed_size)
        .map_err(|_| ApexError::new(format!("ZIP entry '{name}' compressed size overflow")))?;
    let mut raw = vec![0u8; comp_len];
    pread_exact(file, &mut raw, entry.data_offset)?;

    let data = match entry.method {
        ZIP_METHOD_STORED => raw,
        ZIP_METHOD_DEFLATE => inflate_raw(&raw)?,
        other => {
            return Err(ApexError::new(format!(
                "Unsupported ZIP compression method {other} for entry '{name}'"
            )));
        }
    };

    if data.len() as u64 != entry.uncompressed_size {
        return Err(ApexError::new(format!(
            "ZIP entry '{name}' size mismatch: got {}, expected {}",
            data.len(),
            entry.uncompressed_size
        )));
    }

    let actual_crc = zip_eocd::crc32_ieee(&data, 0);
    if actual_crc != entry.crc32 {
        return Err(ApexError::new(format!(
            "ZIP entry '{name}' CRC32 mismatch: got 0x{actual_crc:08x}, expected 0x{:08x}",
            entry.crc32
        )));
    }

    Ok(data)
}

/// Probes the payload filesystem superblock magic at `image_offset`:
/// - `f2fs`:  `0xF2F52010` LE (`[0x10, 0x20, 0xF5, 0xF2]`) at `+1024`
/// - `erofs`: `0xE0F5E1E2` LE (`[0xE2, 0xE1, 0xF5, 0xE0]`) at `+1024`
/// - `ext4`:  `0xEF53` LE     (`[0x53, 0xEF]`)             at `+1080` (`1024 + 0x38`)
fn probe_fs_type(file: &File, image_offset: u64) -> ApexResult<String> {
    let mut buf_1024 = [0u8; 4];
    pread_exact(
        file,
        &mut buf_1024,
        image_offset
            .checked_add(1024)
            .ok_or_else(|| ApexError::new("Filesystem magic offset overflow"))?,
    )?;

    if u32::from_le_bytes(buf_1024) == 0xF2F5_2010 {
        return Ok("f2fs".to_string());
    }
    if u32::from_le_bytes(buf_1024) == 0xE0F5_E1E2 {
        return Ok("erofs".to_string());
    }

    let mut buf_1080 = [0u8; 2];
    pread_exact(
        file,
        &mut buf_1080,
        image_offset
            .checked_add(1080)
            .ok_or_else(|| ApexError::new("ext4 magic offset overflow"))?,
    )?;
    if u16::from_le_bytes(buf_1080) == 0xEF53 {
        return Ok("ext4".to_string());
    }

    Err(ApexError::new(format!(
        "Unrecognized payload filesystem magic at offset {image_offset}: +1024=0x{:08x}, +1080=0x{:04x}",
        u32::from_le_bytes(buf_1024),
        u16::from_le_bytes(buf_1080)
    )))
}

fn is_builtin_path(path: &str) -> bool {
    for dir in BUILT_IN_APEX_DIRS {
        if path.starts_with(dir)
            && path
                .as_bytes()
                .get(dir.len())
                .map(|&b| b == b'/')
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

// ============================================================================
// ApexFile
// ============================================================================

/// Opened APEX or compressed APEX (CAPEX) package handle.
#[derive(Debug, Clone)]
pub struct ApexFile {
    pub path: String,
    pub manifest: ApexManifest,
    pub image_offset: Option<u64>,
    pub image_size: Option<u64>,
    pub fs_type: Option<String>,
    pub public_key: Vec<u8>,
    pub is_compressed: bool,
    pub is_builtin: bool,
    pub partition: ApexPartition,
}

impl ApexFile {
    /// Opens an APEX or CAPEX package from `path`, inferring `is_builtin` from
    /// its canonicalized path.
    pub fn open(path: &str) -> ApexResult<Self> {
        let canonical = fs::canonicalize(path)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_string());
        let builtin = is_builtin_path(&canonical);
        Self::open_with_builtin(path, builtin)
    }

    /// Opens an APEX or CAPEX package from `path` with an explicit `is_builtin` flag.
    pub fn open_with_builtin(path: &str, is_builtin: bool) -> ApexResult<Self> {
        let file = File::open(path).map_err(|e| {
            ApexError::with_errno(
                format!("Failed to open APEX package {path}: {e}"),
                e.raw_os_error().unwrap_or(0),
            )
        })?;

        let canonical_path = fs::canonicalize(path)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_string());

        // Determine whether this is a compressed APEX (CAPEX) containing `original_apex`.
        let is_compressed = find_zip_entry(&file, ORIGINAL_APEX_FILE_NAME)?.is_some();

        let (image_offset, image_size, fs_type) = if !is_compressed {
            let payload_entry = find_zip_entry(&file, APEX_PAYLOAD_FILE_NAME)?.ok_or_else(|| {
                ApexError::new(format!(
                    "Could not find '{APEX_PAYLOAD_FILE_NAME}' or '{ORIGINAL_APEX_FILE_NAME}' in {path}"
                ))
            })?;
            if payload_entry.method != ZIP_METHOD_STORED {
                return Err(ApexError::new(format!(
                    "APEX payload '{APEX_PAYLOAD_FILE_NAME}' must be stored uncompressed in {path}"
                )));
            }
            let fs = probe_fs_type(&file, payload_entry.data_offset)?;
            (
                Some(payload_entry.data_offset),
                Some(payload_entry.uncompressed_size),
                Some(fs),
            )
        } else {
            (None, None, None)
        };

        // Extract and parse `apex_manifest.pb`, falling back to `apex_manifest.json`.
        let manifest_bytes = if let Some(pb_entry) = find_zip_entry(&file, MANIFEST_FILE_NAME)? {
            extract_zip_entry(&file, pb_entry, MANIFEST_FILE_NAME)?
        } else if let Some(json_entry) = find_zip_entry(&file, MANIFEST_FILE_NAME_JSON)? {
            extract_zip_entry(&file, json_entry, MANIFEST_FILE_NAME_JSON)?
        } else {
            return Err(ApexError::new(format!(
                "Could not find '{MANIFEST_FILE_NAME}' or '{MANIFEST_FILE_NAME_JSON}' in {path}"
            )));
        };

        let manifest = parse_apex_manifest(&manifest_bytes).map_err(|e| {
            ApexError::new(format!("Failed to parse manifest in {path}: {}", e.message))
        })?;

        // Extract optional bundled `apex_pubkey`.
        let public_key = if let Some(pk_entry) = find_zip_entry(&file, APEX_PUBKEY_FILE_NAME)? {
            extract_zip_entry(&file, pk_entry, APEX_PUBKEY_FILE_NAME)?
        } else {
            Vec::new()
        };

        let partition = partition_for_path(&canonical_path);

        Ok(Self {
            path: canonical_path,
            manifest,
            image_offset,
            image_size,
            fs_type,
            public_key,
            is_compressed,
            is_builtin,
            partition,
        })
    }

    #[inline]
    pub fn path(&self) -> &str {
        &self.path
    }

    #[inline]
    pub fn manifest(&self) -> &ApexManifest {
        &self.manifest
    }

    #[inline]
    pub fn bundled_public_key(&self) -> &[u8] {
        &self.public_key
    }

    #[inline]
    pub fn is_compressed(&self) -> bool {
        self.is_compressed
    }

    /// Verifies the AVB footer, VBMeta hash, RSA signature, optional expected
    /// public key, and dm-verity hashtree descriptor of this APEX payload.
    pub fn verify_apex_verity(
        &self,
        expected_pubkey: Option<&[u8]>,
    ) -> ApexResult<AvbVerificationResult> {
        if self.is_compressed {
            return Err(ApexError::new(format!(
                "Cannot verify ApexVerity of compressed APEX: {}",
                self.path
            )));
        }
        let offset = self.image_offset.ok_or_else(|| {
            ApexError::new(format!("Missing image_offset for APEX {}", self.path))
        })?;
        let size = self.image_size.ok_or_else(|| {
            ApexError::new(format!("Missing image_size for APEX {}", self.path))
        })?;

        verify_apex_avb(&self.path, offset, size, expected_pubkey)
    }

    /// Anti-tamper post-mount check: reads `<mount_point>/apex_manifest.pb`
    /// (or `.json` fallback) from the mounted dm-verity filesystem and verifies
    /// exact equality with the manifest parsed from the outer ZIP container.
    pub fn verify_manifest_matches(&self, mount_point: &str) -> ApexResult<()> {
        let pb_path = Path::new(mount_point).join(MANIFEST_FILE_NAME);
        let bytes = if pb_path.exists() {
            fs::read(&pb_path).map_err(|e| {
                ApexError::with_errno(
                    format!("Failed to read mounted manifest {}: {e}", pb_path.display()),
                    e.raw_os_error().unwrap_or(0),
                )
            })?
        } else {
            let json_path = Path::new(mount_point).join(MANIFEST_FILE_NAME_JSON);
            fs::read(&json_path).map_err(|e| {
                ApexError::with_errno(
                    format!(
                        "Failed to read mounted manifest {}: {e}",
                        json_path.display()
                    ),
                    e.raw_os_error().unwrap_or(0),
                )
            })?
        };

        let mounted_manifest = parse_apex_manifest(&bytes).map_err(|e| {
            ApexError::new(format!(
                "Failed to parse mounted manifest in {mount_point}: {}",
                e.message
            ))
        })?;

        if mounted_manifest != self.manifest {
            return Err(ApexError::new(format!(
                "Post-mount manifest mismatch for {} at {mount_point}",
                self.manifest.name
            )));
        }

        Ok(())
    }

    /// Decompresses a CAPEX package's `original_apex` entry to `dest_path`
    /// atomically, verifies its SHA-512 digest against `capex_metadata`, and
    /// returns the opened decompressed `ApexFile`.
    pub fn decompress(&self, dest_path: &str) -> ApexResult<ApexFile> {
        if !self.is_compressed {
            return Err(ApexError::new(format!(
                "Cannot decompress an uncompressed APEX: {}",
                self.path
            )));
        }

        let src_file = File::open(&self.path).map_err(|e| {
            ApexError::with_errno(
                format!("Failed to open compressed APEX {}: {e}", self.path),
                e.raw_os_error().unwrap_or(0),
            )
        })?;

        let entry = find_zip_entry(&src_file, ORIGINAL_APEX_FILE_NAME)?.ok_or_else(|| {
            ApexError::new(format!(
                "Missing '{ORIGINAL_APEX_FILE_NAME}' entry in compressed APEX {}",
                self.path
            ))
        })?;

        let decompressed = extract_zip_entry(&src_file, entry, ORIGINAL_APEX_FILE_NAME)?;

        // Verify SHA-512 digest against `capex_metadata.original_apex_digest` when present.
        if let Some(ref capex_meta) = self.manifest.capex_metadata {
            if !capex_meta.original_apex_digest.is_empty() {
                let actual_digest = sha512_digest(&decompressed);
                let actual_hex = digest_to_hex(&actual_digest);
                let expected_lower = capex_meta.original_apex_digest.to_ascii_lowercase();
                if !constant_time_eq(&actual_hex, expected_lower.as_bytes()) {
                    return Err(ApexError::new(format!(
                        "CAPEX original_apex SHA-512 digest mismatch for {}",
                        self.path
                    )));
                }
            }
        }

        // Atomic write: create sibling temp file -> write -> fsync -> rename.
        let tmp_path = format!("{dest_path}.tmp.{}", std::process::id());
        let write_result = (|| -> ApexResult<()> {
            let mut out_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&tmp_path)
                .map_err(|e| {
                    ApexError::with_errno(
                        format!("Failed to create temp decompression file {tmp_path}: {e}"),
                        e.raw_os_error().unwrap_or(0),
                    )
                })?;
            out_file.write_all(&decompressed).map_err(ApexError::from)?;
            out_file.sync_all().map_err(ApexError::from)?;
            drop(out_file);
            fs::rename(&tmp_path, dest_path).map_err(|e| {
                ApexError::with_errno(
                    format!("Failed to atomically move {tmp_path} to {dest_path}: {e}"),
                    e.raw_os_error().unwrap_or(0),
                )
            })?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        ApexFile::open_with_builtin(dest_path, false)
    }

    /// Returns the bundled `apex_pubkey` bytes (empty slice if none was bundled).
    #[inline]
    pub fn get_bundled_public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Flattened APEXes are deprecated and unsupported in Android 17.
    #[inline]
    pub fn is_flattened(&self) -> bool {
        false
    }
}

// ============================================================================
// CTS Shim APEX validation (`apex_shim.cpp` parity)
// ============================================================================

/// Validates a mounted `com.android.apex.cts.shim` APEX against all security
/// invariants from `system/apex/apexd/apex_shim.cpp`:
/// - No `preInstallHook` or `postInstallHook`
/// - No symbolic links anywhere under `mount_point`
/// - No executable permission bits (`0o111`) on any regular file
/// - Only regular files in the exact `EXPECTED_CTS_SHIM_FILES` allowlist
/// - No special filesystem entries (FIFOs, sockets, devices)
pub fn validate_shim_apex(apex: &ApexFile, mount_point: &str) -> ApexResult<()> {
    if apex.manifest.name != APEX_CTS_SHIM_PACKAGE {
        return Ok(());
    }

    if !apex.manifest.pre_install_hook.is_empty() || !apex.manifest.post_install_hook.is_empty() {
        return Err(ApexError::new(
            "Shim apex is not allowed to have pre or post install hooks",
        ));
    }

    let mut allowed: HashSet<&'static str> = EXPECTED_CTS_SHIM_FILES.iter().copied().collect();
    let root = Path::new(mount_point);
    validate_shim_dir(root, root, &mut allowed)
}

fn validate_shim_dir(
    root: &Path,
    dir: &Path,
    allowed: &mut HashSet<&'static str>,
) -> ApexResult<()> {
    let entries = fs::read_dir(dir).map_err(|e| {
        ApexError::with_errno(
            format!("Failed to scan shim apex directory {}: {e}", dir.display()),
            e.raw_os_error().unwrap_or(0),
        )
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(ApexError::from)?;
        let path = entry.path();
        // Use `symlink_metadata` (lstat) so symlinks are detected rather than followed.
        let meta = fs::symlink_metadata(&path).map_err(ApexError::from)?;
        let ftype = meta.file_type();

        if ftype.is_symlink() {
            return Err(ApexError::new(format!(
                "Shim apex is not allowed to contain symbolic links, found {}",
                path.display()
            )));
        } else if ftype.is_file() {
            if (meta.mode() & 0o111) != 0 {
                return Err(ApexError::new(format!(
                    "{} has illegal executable permissions in shim apex",
                    path.display()
                )));
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|_| ApexError::new("Failed to compute relative shim apex path"))?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| ApexError::new("Non-UTF-8 path inside shim apex"))?;
            if !allowed.remove(rel_str) {
                return Err(ApexError::new(format!(
                    "{} is an unexpected file inside the shim apex",
                    path.display()
                )));
            }
        } else if ftype.is_dir() {
            validate_shim_dir(root, &path, allowed)?;
        } else {
            return Err(ApexError::new(format!(
                "Unexpected non-regular file entry in shim apex: {}",
                path.display()
            )));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::encode_apex_manifest;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let id = TEST_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "apexd_rs_apex_file_{tag}_{}_{id}",
            std::process::id()
        ))
    }

    /// Minimal ZIP builder for unit tests (supports stored & pre-deflated entries).
    fn build_zip(entries: &[(&str, u16, &[u8], &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();

        for &(name, method, comp_data, uncomp_data) in entries {
            let lfh_offset = out.len() as u32;
            let crc = zip_eocd::crc32_ieee(uncomp_data, 0);
            let name_bytes = name.as_bytes();

            // Local File Header
            out.extend_from_slice(&ZIP_LFH_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(comp_data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(uncomp_data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(comp_data);

            // Central Directory Header
            cd.extend_from_slice(&ZIP_CD_SIG.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(comp_data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(uncomp_data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            cd.extend_from_slice(&lfh_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // EOCD
        out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn inflate_raw_stored_block() {
        // BFINAL=1, BTYPE=00 (0x01), LEN=5 (0x05, 0x00), NLEN=0xFFFA (0xFA, 0xFF), "hello"
        let stream = [0x01, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate_raw(&stream).expect("stored inflate"), b"hello");
    }

    #[test]
    fn inflate_raw_fixed_huffman_and_rle_backref() {
        // RFC 1951 fixed-Huffman stream for "hello hello hello":
        // Verified against Python zlib.compressobj(wbits=-15)
        let stream: [u8; 10] = [0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x90, 0x00];
        let out = inflate_raw(&stream).expect("fixed huffman inflate");
        assert_eq!(out, b"hello hello hello");
    }

    #[test]
    fn inflate_raw_rejects_corrupt_stored_nlen() {
        let bad = [0x01, 0x05, 0x00, 0x00, 0x00, b'a', b'b', b'c', b'd', b'e'];
        assert!(inflate_raw(&bad).is_err());
    }

    #[test]
    fn open_uncompressed_apex_erofs_and_manifest_match() {
        let mut payload = vec![0u8; 4096];
        // EROFS superblock magic at +1024
        payload[1024..1028].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());

        let manifest = ApexManifest {
            name: "com.android.test.apex".to_string(),
            version: 42,
            ..Default::default()
        };
        let manifest_pb = encode_apex_manifest(&manifest);
        let pubkey = b"test-avb-pubkey-bytes";

        let zip_bytes = build_zip(&[
            (APEX_PAYLOAD_FILE_NAME, ZIP_METHOD_STORED, &payload, &payload),
            (MANIFEST_FILE_NAME, ZIP_METHOD_STORED, &manifest_pb, &manifest_pb),
            (APEX_PUBKEY_FILE_NAME, ZIP_METHOD_STORED, pubkey, pubkey),
        ]);

        let apex_path = temp_path("erofs.apex");
        fs::write(&apex_path, &zip_bytes).expect("write apex");

        let apex = ApexFile::open(apex_path.to_str().unwrap()).expect("open apex");
        assert!(!apex.is_compressed);
        assert!(!apex.is_flattened());
        assert_eq!(apex.fs_type.as_deref(), Some("erofs"));
        assert_eq!(apex.manifest.name, "com.android.test.apex");
        assert_eq!(apex.manifest.version, 42);
        assert_eq!(apex.get_bundled_public_key(), pubkey);

        // Verify post-mount manifest anti-tamper check
        let mount_dir = temp_path("mount");
        fs::create_dir_all(&mount_dir).expect("mkdir");
        fs::write(mount_dir.join(MANIFEST_FILE_NAME), &manifest_pb).expect("write mounted pb");
        apex.verify_manifest_matches(mount_dir.to_str().unwrap())
            .expect("manifest matches");

        let _ = fs::remove_dir_all(&mount_dir);
        let _ = fs::remove_file(&apex_path);
    }

    #[test]
    fn validate_shim_apex_enforces_allowlist_and_no_hooks() {
        let mount_dir = temp_path("shim");
        fs::create_dir_all(&mount_dir).expect("mkdir");
        fs::write(mount_dir.join("apex_manifest.pb"), b"dummy").expect("write allowed");

        let mut shim_apex = ApexFile {
            path: "/system/apex/com.android.apex.cts.shim.apex".to_string(),
            manifest: ApexManifest {
                name: APEX_CTS_SHIM_PACKAGE.to_string(),
                version: 1,
                ..Default::default()
            },
            image_offset: None,
            image_size: None,
            fs_type: None,
            public_key: Vec::new(),
            is_compressed: false,
            is_builtin: true,
            partition: ApexPartition::System,
        };

        validate_shim_apex(&shim_apex, mount_dir.to_str().unwrap()).expect("valid shim");

        // Adding an unexpected file must fail.
        fs::write(mount_dir.join("evil.bin"), b"bad").expect("write unexpected");
        assert!(validate_shim_apex(&shim_apex, mount_dir.to_str().unwrap()).is_err());
        let _ = fs::remove_file(mount_dir.join("evil.bin"));

        // Adding a preInstallHook must fail.
        shim_apex.manifest.pre_install_hook = "bin/hook".to_string();
        assert!(validate_shim_apex(&shim_apex, mount_dir.to_str().unwrap()).is_err());

        let _ = fs::remove_dir_all(&mount_dir);
    }
}
