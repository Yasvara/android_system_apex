//! Pinned APEX image storage manager (`FS_IOC_FIEMAP` + `dm-linear`) for pure-Rust `apexd`.
//!
//! Target: SM8735 Snapdragon 8s Gen 4 (ARMv9.2 Cortex-A720, `+neon,+crc,+aes,+sha2,+sha3,+lse`,
//! strictly 0 SVE/SVE2). Zero external crates; direct Linux 6.12 / Android 17 syscalls/ioctls.

use std::ffi::{c_char, c_int, c_long, CString};
#[cfg(not(target_os = "android"))]
use std::ffi::c_ulong;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::constants::{log_info, log_warn, ApexError, ApexResult};
use crate::dm_ioctl::{dm_major, dm_minor, DmController, DmLinearSegment};
#[allow(unused_imports)]
use crate::manifest::{
    encode_storage_metadata, parse_storage_metadata, ApexImageListProto, ApexStorageMetadataProto,
};

// ---------------------------------------------------------------------------
// Linux <linux/fiemap.h> & f2fs pinning ioctl constants
// ---------------------------------------------------------------------------

/// `_IOWR('f', 11, struct fiemap)` where `sizeof(struct fiemap) == 32 (0x20)`.
const FS_IOC_FIEMAP: u32 = 0xC020_660B;
const FIEMAP_FLAG_SYNC: u32 = 0x0000_0001;
const FIEMAP_EXTENT_LAST: u32 = 0x0000_0001;
const FIEMAP_EXTENT_UNKNOWN: u32 = 0x0000_0002;
const FIEMAP_EXTENT_DELALLOC: u32 = 0x0000_0004;
const FIEMAP_EXTENT_ENCODED: u32 = 0x0000_0008;

/// `_IOW(0xF5, 13, __u32)` — pin file extents on f2fs so GC will not relocate blocks.
const F2FS_IOC_SET_PIN_FILE: u32 = 0x4004_F50D;

const SECTOR_SIZE: u64 = 512;
const PAGE_SIZE: u64 = 4096;
const FIEMAP_BATCH_EXTENTS: usize = 64;
const AT_FDCWD: c_int = -100;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type IoctlRequest = c_ulong;

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
type IoctlRequest = c_int;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FiemapHeader {
    fm_start: u64,
    fm_length: u64,
    fm_flags: u32,
    fm_mapped_extents: u32,
    fm_extent_count: u32,
    fm_reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct FiemapExtent {
    fe_logical: u64,
    fe_physical: u64,
    fe_length: u64,
    fe_reserved64: [u64; 2],
    fe_flags: u32,
    fe_reserved: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    tv_sec: c_long,
    tv_nsec: c_long,
}

const _: [(); 32] = [(); size_of::<FiemapHeader>()];
const _: [(); 56] = [(); size_of::<FiemapExtent>()];

extern "C" {
    fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
    fn utimensat(
        dirfd: c_int,
        pathname: *const c_char,
        times: *const core::ffi::c_void,
        flags: c_int,
    ) -> c_int;
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

#[inline]
fn img_err(msg: String) -> ApexError {
    ApexError::from(io::Error::new(io::ErrorKind::Other, msg))
}

#[inline]
fn align_up(value: u64, align: u64) -> u64 {
    if align == 0 {
        return value;
    }
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value.saturating_add(align - rem)
    }
}

/// Raw physical `(offset, length)` extent in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RawExtent {
    offset: u64,
    length: u64,
}

/// Extracts physical extents for `file` via `FS_IOC_FIEMAP`, capped to `target_size` bytes
/// (rounded up to 512-byte sectors).
fn extract_fiemap_extents(file: &File, target_size: u64) -> ApexResult<Vec<RawExtent>> {
    let fd = file.as_raw_fd();
    let header_size = size_of::<FiemapHeader>();
    let extent_size = size_of::<FiemapExtent>();
    let buf_bytes = header_size + FIEMAP_BATCH_EXTENTS * extent_size;
    let words = (buf_bytes + 7) / 8;
    let mut buf = vec![0u64; words];

    let mut raw_extents = Vec::new();
    let mut logical_cursor = 0u64;

    loop {
        buf.fill(0);
        let hdr = FiemapHeader {
            fm_start: logical_cursor,
            fm_length: u64::MAX.saturating_sub(logical_cursor),
            fm_flags: FIEMAP_FLAG_SYNC,
            fm_mapped_extents: 0,
            fm_extent_count: FIEMAP_BATCH_EXTENTS as u32,
            fm_reserved: 0,
        };
        // SAFETY: `buf` is 8-byte aligned and sized for `FiemapHeader + 64 * FiemapExtent`.
        unsafe {
            *(buf.as_mut_ptr() as *mut FiemapHeader) = hdr;
        }

        let ret = unsafe { ioctl(fd, FS_IOC_FIEMAP as IoctlRequest, buf.as_mut_ptr()) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            return Err(ApexError::from(io::Error::new(
                err.kind(),
                format!("FS_IOC_FIEMAP failed: {err}"),
            )));
        }

        let out_hdr = unsafe { *(buf.as_ptr() as *const FiemapHeader) };
        let count = (out_hdr.fm_mapped_extents as usize).min(FIEMAP_BATCH_EXTENTS);
        if count == 0 {
            break;
        }

        let ext_base = unsafe { (buf.as_ptr() as *const u8).add(header_size) as *const FiemapExtent };
        let mut saw_last = false;
        for i in 0..count {
            let ext = unsafe { *ext_base.add(i) };
            let bad_flags = FIEMAP_EXTENT_UNKNOWN | FIEMAP_EXTENT_DELALLOC | FIEMAP_EXTENT_ENCODED;
            if (ext.fe_flags & bad_flags) != 0 {
                return Err(img_err(format!(
                    "Unsupported FIEMAP extent flags 0x{:x} at logical {}",
                    ext.fe_flags, ext.fe_logical
                )));
            }
            if ext.fe_physical % SECTOR_SIZE != 0 || ext.fe_length % SECTOR_SIZE != 0 {
                return Err(img_err(format!(
                    "FIEMAP extent not sector-aligned: physical={}, length={}",
                    ext.fe_physical, ext.fe_length
                )));
            }
            raw_extents.push(RawExtent {
                offset: ext.fe_physical,
                length: ext.fe_length,
            });
            logical_cursor = ext.fe_logical.saturating_add(ext.fe_length);
            if (ext.fe_flags & FIEMAP_EXTENT_LAST) != 0 {
                saw_last = true;
            }
        }

        if saw_last || count < FIEMAP_BATCH_EXTENTS {
            break;
        }
    }

    truncate_extents_to_length(&raw_extents, align_up(target_size, SECTOR_SIZE))
}

fn truncate_extents_to_length(extents: &[RawExtent], needed: u64) -> ApexResult<Vec<RawExtent>> {
    let mut out: Vec<RawExtent> = Vec::with_capacity(extents.len());
    let mut remaining = needed;

    for &ext in extents {
        if remaining == 0 {
            break;
        }
        let take = ext.length.min(remaining);
        if take % SECTOR_SIZE != 0 || ext.offset % SECTOR_SIZE != 0 {
            return Err(img_err(format!(
                "Extent slice not sector-aligned: offset={}, take={take}",
                ext.offset
            )));
        }
        // Coalesce contiguous extents for a compact dm-linear table.
        if let Some(prev) = out.last_mut() {
            if prev.offset.saturating_add(prev.length) == ext.offset {
                prev.length = prev.length.saturating_add(take);
                remaining -= take;
                continue;
            }
        }
        out.push(RawExtent {
            offset: ext.offset,
            length: take,
        });
        remaining -= take;
    }

    if remaining != 0 {
        return Err(img_err(format!(
            "FIEMAP extents shorter than required {needed} bytes (missing {remaining} bytes)"
        )));
    }
    Ok(out)
}

fn resolve_backing_block_device(path: &str) -> ApexResult<String> {
    let meta = fs::metadata(path)?;
    let dev = meta.dev();
    let maj = dm_major(dev);
    let min = dm_minor(dev);
    let sysfs_link = format!("/sys/dev/block/{maj}:{min}");
    let target = fs::read_link(&sysfs_link).map_err(|e| {
        ApexError::from(io::Error::new(
            e.kind(),
            format!("readlink({sysfs_link}) failed: {e}"),
        ))
    })?;
    let dev_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| img_err(format!("Invalid sysfs block target for {sysfs_link}")))?;
    Ok(format!("/dev/block/{dev_name}"))
}

fn extents_to_dm_segments(bdev: &str, extents: &[RawExtent]) -> ApexResult<Vec<DmLinearSegment>> {
    let mut segments = Vec::with_capacity(extents.len());
    for ext in extents {
        if ext.offset % SECTOR_SIZE != 0 || ext.length % SECTOR_SIZE != 0 {
            return Err(img_err(format!(
                "Unaligned extent for dm-linear: offset={}, length={}",
                ext.offset, ext.length
            )));
        }
        segments.push(DmLinearSegment {
            device: bdev.to_string(),
            physical_start_sector: ext.offset / SECTOR_SIZE,
            num_sectors: ext.length / SECTOR_SIZE,
        });
    }
    Ok(segments)
}

fn copy_file_to_block_dev(src_path: &str, dst_bdev: &str, expected_size: u64) -> ApexResult<()> {
    let mut src = File::open(src_path)?;
    let mut dst = OpenOptions::new().read(true).write(true).open(dst_bdev)?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut remaining = expected_size;

    while remaining > 0 {
        let to_read = (buf.len() as u64).min(remaining) as usize;
        let n = src.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(img_err(format!(
                "Unexpected EOF reading '{src_path}' ({remaining} bytes remaining)"
            )));
        }
        dst.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    dst.sync_data()?;
    Ok(())
}

fn set_file_mtime(path: &str, mtime_secs: u64) {
    let Ok(c_path) = CString::new(path) else {
        return;
    };
    let ts = Timespec {
        tv_sec: mtime_secs as c_long,
        tv_nsec: 0,
    };
    let times = [ts, ts];
    // SAFETY: `c_path` is NUL-terminated and `times` is a valid 2-element `timespec` array.
    let rc = unsafe { utimensat(AT_FDCWD, c_path.as_ptr(), times.as_ptr().cast(), 0) };
    if rc != 0 {
        log_warn(&format!(
            "image_manager: utimensat failed for {path}: {}",
            io::Error::last_os_error()
        ));
    }
}

// ---------------------------------------------------------------------------
// Protobuf wire-format helper for appending an `ApexImageInfo` entry
// (matches `system/apex/proto/apex_storage_metadata.proto` 1:1)
// ---------------------------------------------------------------------------

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn encode_len_delimited(field_num: u32, payload: &[u8], out: &mut Vec<u8>) {
    encode_varint(((field_num as u64) << 3) | 2, out);
    encode_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn encode_fixed64_field(field_num: u32, val: u64, out: &mut Vec<u8>) {
    encode_varint(((field_num as u64) << 3) | 1, out);
    out.extend_from_slice(&val.to_le_bytes());
}

fn encode_image_info_field(image_name: &str, extents: &[RawExtent], mtime: u64) -> Vec<u8> {
    let mut msg = Vec::new();
    // field 1: string image_name
    encode_len_delimited(1, image_name.as_bytes(), &mut msg);
    // field 2: repeated Extent { fixed64 offset = 1; fixed64 length = 2; }
    for ext in extents {
        let mut ext_buf = Vec::with_capacity(18);
        encode_fixed64_field(1, ext.offset, &mut ext_buf);
        encode_fixed64_field(2, ext.length, &mut ext_buf);
        encode_len_delimited(2, &ext_buf, &mut msg);
    }
    // field 3: fixed64 mtime
    if mtime != 0 {
        encode_fixed64_field(3, mtime, &mut msg);
    }
    let mut wrapped = Vec::with_capacity(msg.len() + 8);
    // ApexStorageMetadata field 1: repeated ApexImageInfo images
    encode_len_delimited(1, &msg, &mut wrapped);
    wrapped
}

// ---------------------------------------------------------------------------
// ApexImageManager
// ---------------------------------------------------------------------------

/// Manages pinned APEX images under `/metadata/apex/images` and `/data/apex/images`.
pub struct ApexImageManager {
    metadata_dir: String,
    data_images_dir: String,
}

impl ApexImageManager {
    pub fn new(metadata_dir: &str, data_images_dir: &str) -> Self {
        Self {
            metadata_dir: metadata_dir.to_string(),
            data_images_dir: data_images_dir.to_string(),
        }
    }

    fn metadata_path(&self) -> String {
        format!("{}/apex.img.metadata", self.metadata_dir)
    }

    fn load_metadata(&self) -> ApexResult<ApexStorageMetadataProto> {
        let path = self.metadata_path();
        match fs::read(&path) {
            Ok(bytes) => parse_storage_metadata(&bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                parse_storage_metadata(&[])
            }
            Err(e) => Err(ApexError::from(e)),
        }
    }

    fn save_metadata(&self, metadata: &ApexStorageMetadataProto) -> ApexResult<()> {
        fs::create_dir_all(&self.metadata_dir)?;
        let bytes = encode_storage_metadata(metadata);
        let final_path = self.metadata_path();
        let tmp_path = format!("{final_path}.tmp");

        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }

        fs::rename(&tmp_path, &final_path)?;

        // Best-effort directory fsync to persist atomic rename.
        if let Ok(dir) = File::open(&self.metadata_dir) {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    /// Pins `apex_path` as `image_name`: allocates and pins backing extents, copies unencrypted
    /// payload through a temporary rw `dm-linear` device, and persists metadata atomically.
    pub fn pin_apex_file(&self, apex_path: &str, image_name: &str) -> ApexResult<String> {
        fs::create_dir_all(&self.metadata_dir)?;
        fs::create_dir_all(&self.data_images_dir)?;

        let src_meta = fs::metadata(apex_path)?;
        let file_size = src_meta.len();
        if file_size == 0 {
            return Err(img_err(format!("Cannot pin empty APEX file '{apex_path}'")));
        }
        let mtime = src_meta.mtime().max(0) as u64;

        let backing_path = format!("{}/{}", self.data_images_dir, image_name);
        let alloc_size = align_up(file_size, PAGE_SIZE);
        let backing_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&backing_path)?;

        // Best-effort f2fs pinning (ignored on ext4/tmpfs).
        let pin_flag: u32 = 1;
        let _ = unsafe {
            ioctl(
                backing_file.as_raw_fd(),
                F2FS_IOC_SET_PIN_FILE as IoctlRequest,
                &pin_flag as *const u32,
            )
        };

        backing_file.set_len(alloc_size)?;
        backing_file.sync_all()?;

        let extents = extract_fiemap_extents(&backing_file, file_size)?;
        let data_bdev = resolve_backing_block_device(&backing_path)?;
        let segments = extents_to_dm_segments(&data_bdev, &extents)?;

        // Copy APEX payload via temporary read-write dm-linear device so data bypasses
        // `/data` dm-default-key encryption and is readable pre-`/data` during bootstrap.
        let dm = DmController::open()?;
        let rw_dev = dm.create_linear_device(image_name, &segments, false)?;
        let copy_res = copy_file_to_block_dev(apex_path, &rw_dev, file_size);
        let _ = dm.delete_device(image_name);
        copy_res?;

        // Update and persist `ApexStorageMetadataProto`.
        let mut metadata = self.load_metadata()?;
        if metadata.data_bdev.is_empty() {
            metadata.data_bdev = data_bdev;
        }
        if metadata.allocation_alignment == 0 {
            metadata.allocation_alignment = PAGE_SIZE;
        }
        metadata.images.retain(|img| img.image_name != image_name);

        let mut raw_proto = encode_storage_metadata(&metadata);
        raw_proto.extend_from_slice(&encode_image_info_field(image_name, &extents, mtime));
        let updated = parse_storage_metadata(&raw_proto)?;
        self.save_metadata(&updated)?;

        log_info(&format!(
            "image_manager: pinned '{apex_path}' as '{image_name}' ({} extents, {file_size} bytes)",
            extents.len()
        ));
        Ok(image_name.to_string())
    }

    /// Maps a pinned image read-only via `dm-linear` and returns `/dev/block/dm-<minor>`.
    pub fn map_image(&self, image_name: &str) -> ApexResult<String> {
        if let Some(existing) = self.get_mapped_path(image_name) {
            return Ok(existing);
        }

        let metadata = self.load_metadata()?;
        let info = metadata
            .images
            .iter()
            .find(|img| img.image_name == image_name)
            .ok_or_else(|| img_err(format!("Pinned image '{image_name}' not found in metadata")))?;

        if metadata.data_bdev.is_empty() {
            return Err(img_err(format!(
                "Missing data_bdev in storage metadata for '{image_name}'"
            )));
        }

        let raw_extents: Vec<RawExtent> = info
            .extents
            .iter()
            .map(|e| RawExtent {
                offset: e.offset,
                length: e.length,
            })
            .collect();
        let segments = extents_to_dm_segments(&metadata.data_bdev, &raw_extents)?;

        let dm = DmController::open()?;
        let dev_path = dm.create_linear_device(image_name, &segments, true)?;
        if info.mtime > 0 {
            set_file_mtime(&dev_path, info.mtime);
        }
        Ok(dev_path)
    }

    /// Unmaps a previously mapped `dm-linear` APEX image device if present.
    pub fn unmap_image(&self, image_name: &str) -> ApexResult<()> {
        let dm = DmController::open()?;
        if dm.get_device_path(image_name)?.is_some() {
            dm.delete_device(image_name)?;
        }
        Ok(())
    }

    /// Deletes a pinned image entry from metadata and removes its backing file.
    pub fn delete_image(&self, image_name: &str) -> ApexResult<()> {
        let mut metadata = self.load_metadata()?;
        let prev_len = metadata.images.len();
        metadata.images.retain(|img| img.image_name != image_name);
        if metadata.images.len() == prev_len {
            return Err(img_err(format!(
                "Failed to delete pinned image '{image_name}': not found"
            )));
        }
        metadata.deleted_images.push(image_name.to_string());

        let backing_path = format!("{}/{}", self.data_images_dir, image_name);
        if Path::new(&backing_path).exists() {
            fs::remove_file(&backing_path)?;
        }

        self.save_metadata(&metadata)
    }

    /// Returns the `/dev/block/dm-<minor>` path if `image_name` is currently mapped.
    pub fn get_mapped_path(&self, image_name: &str) -> Option<String> {
        let dm = DmController::open().ok()?;
        dm.get_device_path(image_name).ok()?
    }

    /// Lists all pinned image names recorded in storage metadata.
    pub fn get_all_images(&self) -> ApexResult<Vec<String>> {
        let metadata = self.load_metadata()?;
        Ok(metadata
            .images
            .into_iter()
            .map(|img| img.image_name)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fiemap_abi_struct_sizes() {
        assert_eq!(size_of::<FiemapHeader>(), 32);
        assert_eq!(size_of::<FiemapExtent>(), 56);
        assert_eq!(FS_IOC_FIEMAP, 0xC020_660B);
        assert_eq!(F2FS_IOC_SET_PIN_FILE, 0x4004_F50D);
    }

    #[test]
    fn test_truncate_and_coalesce_extents() {
        let input = [
            RawExtent { offset: 4096, length: 4096 },
            RawExtent { offset: 8192, length: 4096 },
            RawExtent { offset: 32768, length: 8192 },
        ];
        let trimmed = truncate_extents_to_length(&input, 10240).unwrap();
        assert_eq!(
            trimmed,
            vec![
                RawExtent { offset: 4096, length: 8192 },
                RawExtent { offset: 32768, length: 2048 },
            ]
        );
    }

    #[test]
    fn test_extents_to_dm_segments() {
        let extents = [
            RawExtent { offset: 4096, length: 8192 },
            RawExtent { offset: 65536, length: 4096 },
        ];
        let segs = extents_to_dm_segments("/dev/block/by-name/userdata", &extents).unwrap();
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].physical_start_sector, 8);
        assert_eq!(segs[0].num_sectors, 16);
        assert_eq!(segs[1].physical_start_sector, 128);
        assert_eq!(segs[1].num_sectors, 8);
    }

    #[test]
    fn test_manager_paths() {
        let mgr = ApexImageManager::new("/metadata/apex/images", "/data/apex/images");
        assert_eq!(mgr.metadata_path(), "/metadata/apex/images/apex.img.metadata");
    }
}
