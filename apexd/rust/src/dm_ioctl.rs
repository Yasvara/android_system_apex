//! Linux device-mapper (`dm-ioctl`) control primitives for pure-Rust `apexd`.
//!
//! Target: SM8735 Snapdragon 8s Gen 4 (ARMv9.2 Cortex-A720, `+neon,+crc,+aes,+sha2,+sha3,+lse`,
//! strictly 0 SVE/SVE2). Zero external crates; direct Linux 6.12 / Android 17 `ioctl(2)` ABI.

use std::ffi::c_int;
#[cfg(not(target_os = "android"))]
use std::ffi::c_ulong;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{align_of, size_of};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::avb_verify::AvbHashtreeDescriptor;
use crate::constants::{log_error, log_info, log_warn, ApexError, ApexResult};

// ---------------------------------------------------------------------------
// Linux <linux/dm-ioctl.h> ABI constants (version 4.0.0)
// ---------------------------------------------------------------------------

pub const DM_VERSION_MAJOR: u32 = 4;
pub const DM_VERSION_MINOR: u32 = 0;
pub const DM_VERSION_PATCHLEVEL: u32 = 0;

pub const DM_NAME_LEN: usize = 128;
pub const DM_UUID_LEN: usize = 129;
pub const DM_MAX_TYPE_NAME: usize = 16;

pub const DM_READONLY_FLAG: u32 = 1 << 0;
pub const DM_SUSPEND_FLAG: u32 = 1 << 1;
pub const DM_PERSISTENT_DEV_FLAG: u32 = 1 << 3;
pub const DM_STATUS_TABLE_FLAG: u32 = 1 << 4;
pub const DM_ACTIVE_PRESENT_FLAG: u32 = 1 << 5;
pub const DM_INACTIVE_PRESENT_FLAG: u32 = 1 << 6;
pub const DM_BUFFER_FULL_FLAG: u32 = 1 << 8;
pub const DM_DEFERRED_REMOVE: u32 = 1 << 17;

/// `_IOWR(0xFD, cmd, struct dm_ioctl)` where `sizeof(struct dm_ioctl) == 312 (0x138)`.
pub const DM_VERSION: u32 = 0xC138_FD00;
pub const DM_LIST_DEVICES: u32 = 0xC138_FD02;
pub const DM_DEV_CREATE: u32 = 0xC138_FD03;
pub const DM_DEV_REMOVE: u32 = 0xC138_FD04;
pub const DM_DEV_SUSPEND: u32 = 0xC138_FD06;
pub const DM_DEV_STATUS: u32 = 0xC138_FD07;
pub const DM_TABLE_LOAD: u32 = 0xC138_FD09;
pub const DM_TABLE_DEPS: u32 = 0xC138_FD0B;
pub const DM_TABLE_STATUS: u32 = 0xC138_FD0C;

const ENOENT: i32 = 2;
const ENXIO: i32 = 6;
const EBUSY: i32 = 16;

const SECTOR_SIZE: u64 = 512;
const DM_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const DM_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const DM_LIST_INITIAL_BUF: usize = 16 * 1024;
const DM_LIST_MAX_BUF: usize = 1024 * 1024;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type IoctlRequest = c_ulong;

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
type IoctlRequest = c_int;

extern "C" {
    fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
}

// ---------------------------------------------------------------------------
// Kernel ABI structs (`sizeof(DmIoctl) == 312`, `sizeof(DmTargetSpec) == 40`)
// ---------------------------------------------------------------------------

/// Exact layout of Linux `struct dm_ioctl` (`<linux/dm-ioctl.h>`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DmIoctl {
    pub version: [u32; 3],
    pub data_size: u32,
    pub data_start: u32,
    pub target_count: u32,
    pub open_count: i32,
    pub flags: u32,
    pub event_nr: u32,
    pub padding: u32,
    pub dev: u64,
    pub name: [u8; DM_NAME_LEN],
    pub uuid: [u8; DM_UUID_LEN],
    pub data: [u8; 7],
}

impl DmIoctl {
    /// Initializes a zeroed `DmIoctl` header with ABI version `[4, 0, 0]`.
    pub fn new(name: &str, data_size: u32) -> ApexResult<Self> {
        let mut hdr = Self {
            version: [DM_VERSION_MAJOR, DM_VERSION_MINOR, DM_VERSION_PATCHLEVEL],
            data_size,
            data_start: size_of::<Self>() as u32,
            target_count: 0,
            open_count: 0,
            flags: 0,
            event_nr: 0,
            padding: 0,
            dev: 0,
            name: [0u8; DM_NAME_LEN],
            uuid: [0u8; DM_UUID_LEN],
            data: [0u8; 7],
        };
        copy_cstr_into(&mut hdr.name, name, "dm device name")?;
        Ok(hdr)
    }
}

/// Exact layout of Linux `struct dm_target_spec` (`<linux/dm-ioctl.h>`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DmTargetSpec {
    pub sector_start: u64,
    pub length: u64,
    pub status: i32,
    pub next: u32,
    pub target_type: [u8; DM_MAX_TYPE_NAME],
}

impl DmTargetSpec {
    pub fn new(
        sector_start: u64,
        length: u64,
        target_type: &str,
        next: u32,
    ) -> ApexResult<Self> {
        let mut spec = Self {
            sector_start,
            length,
            status: 0,
            next,
            target_type: [0u8; DM_MAX_TYPE_NAME],
        };
        copy_cstr_into(&mut spec.target_type, target_type, "dm target type")?;
        Ok(spec)
    }
}

// Compile-time ABI size assertions matching Linux 6.12 `<linux/dm-ioctl.h>`.
const _: [(); 312] = [(); size_of::<DmIoctl>()];
const _: [(); 40] = [(); size_of::<DmTargetSpec>()];

// ---------------------------------------------------------------------------
// Public parameter types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DmVerityParams {
    pub data_device: String,
    pub hash_device: String,
    pub hashtree: AvbHashtreeDescriptor,
    pub root_digest_hex: String,
    pub salt_hex: String,
    pub restart_on_corruption: bool,
    pub use_tasklet: bool,
}

#[derive(Debug, Clone)]
pub struct DmLinearSegment {
    pub device: String,
    pub physical_start_sector: u64,
    pub num_sectors: u64,
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

#[inline]
fn dm_err(msg: String) -> ApexError {
    ApexError::from(io::Error::new(io::ErrorKind::Other, msg))
}

#[inline]
fn dm_os_err(errno: i32, ctx: &str) -> ApexError {
    let os_err = io::Error::from_raw_os_error(errno);
    ApexError::from(io::Error::new(
        os_err.kind(),
        format!("{ctx}: {os_err} (errno {errno})"),
    ))
}

#[inline]
fn align_up_8(n: usize) -> usize {
    (n + 7) & !7
}

/// Decodes the Linux 64-bit `dev_t` minor number (`minor(dev)` in `<sys/sysmacros.h>`).
#[inline]
pub(crate) fn dm_minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & 0xfff00)) as u32
}

/// Decodes the Linux 64-bit `dev_t` major number (`major(dev)` in `<sys/sysmacros.h>`).
#[inline]
#[allow(dead_code)]
pub(crate) fn dm_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32
}

fn copy_cstr_into(dst: &mut [u8], src: &str, label: &str) -> ApexResult<()> {
    let bytes = src.as_bytes();
    if bytes.contains(&0) {
        return Err(dm_err(format!("{label} contains interior NUL byte")));
    }
    if bytes.len() >= dst.len() {
        return Err(dm_err(format!(
            "{label} too long ({} bytes, max {})",
            bytes.len(),
            dst.len() - 1
        )));
    }
    dst[..bytes.len()].copy_from_slice(bytes);
    dst[bytes.len()] = 0;
    Ok(())
}

/// Formats the exact Linux `dm-verity` target parameter string matching AOSP `apexd.cpp`
/// `CreateVerityTable` + `libdm` `DmTargetVerity::GetParameterString()`.
pub fn format_verity_table_params(params: &DmVerityParams) -> ApexResult<String> {
    let desc = &params.hashtree;
    if desc.data_block_size == 0 || desc.hash_block_size == 0 {
        return Err(dm_err(
            "Invalid AVB hashtree descriptor: block size must be non-zero".to_string(),
        ));
    }
    if desc.image_size == 0 || desc.image_size % SECTOR_SIZE != 0 {
        return Err(dm_err(format!(
            "Invalid AVB hashtree image_size {}: must be non-zero multiple of 512",
            desc.image_size
        )));
    }
    if desc.image_size % (desc.data_block_size as u64) != 0 {
        return Err(dm_err(format!(
            "Invalid AVB hashtree image_size {} not aligned to data_block_size {}",
            desc.image_size, desc.data_block_size
        )));
    }
    if desc.tree_offset % (desc.hash_block_size as u64) != 0 {
        return Err(dm_err(format!(
            "Invalid AVB hashtree tree_offset {} not aligned to hash_block_size {}",
            desc.tree_offset, desc.hash_block_size
        )));
    }

    let num_data_blocks = desc.image_size / (desc.data_block_size as u64);
    let hash_start_block = desc.tree_offset / (desc.hash_block_size as u64);
    let salt = if params.salt_hex.is_empty() {
        "-"
    } else {
        params.salt_hex.as_str()
    };

    let mut opt_params: Vec<&'static str> = Vec::with_capacity(3);
    opt_params.push("ignore_zero_blocks");
    if params.restart_on_corruption {
        opt_params.push("restart_on_corruption");
    }
    if params.use_tasklet {
        opt_params.push("try_verify_in_tasklet");
    }

    let mut table = format!(
        "{} {} {} {} {} {} {} {} {} {}",
        desc.dm_verity_version,
        params.data_device,
        params.hash_device,
        desc.data_block_size,
        desc.hash_block_size,
        num_data_blocks,
        hash_start_block,
        desc.hash_algorithm,
        params.root_digest_hex,
        salt,
    );

    if !opt_params.is_empty() {
        table.push_str(&format!(" {}", opt_params.len()));
        for opt in &opt_params {
            table.push(' ');
            table.push_str(opt);
        }
    }

    Ok(table)
}

/// Packs a `DmIoctl` header plus one or more `(DmTargetSpec, param_str)` entries into an
/// 8-byte-aligned kernel ioctl buffer.
fn build_table_load_buffer(
    name: &str,
    flags: u32,
    targets: &[(u64, u64, &str, String)],
) -> ApexResult<Vec<u64>> {
    let hdr_size = size_of::<DmIoctl>();
    let spec_size = size_of::<DmTargetSpec>();

    // Compute exact total byte size (each target entry is 8-byte aligned).
    let mut entry_sizes = Vec::with_capacity(targets.len());
    let mut total_bytes = hdr_size;
    for (_, _, _, param) in targets {
        if param.as_bytes().contains(&0) {
            return Err(dm_err("dm target parameter contains interior NUL".to_string()));
        }
        let raw_len = spec_size + param.len() + 1;
        let aligned_len = align_up_8(raw_len);
        entry_sizes.push(aligned_len);
        total_bytes += aligned_len;
    }

    let words = (total_bytes + 7) / 8;
    let mut buf = vec![0u64; words];
    let byte_buf = unsafe {
        std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, words * 8)
    };

    let mut hdr = DmIoctl::new(name, total_bytes as u32)?;
    hdr.target_count = targets.len() as u32;
    hdr.flags = flags;

    // SAFETY: `DmIoctl` is `#[repr(C)]`, `align_of::<DmIoctl>() <= align_of::<u64>()`,
    // and `byte_buf.len() >= hdr_size`.
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(&hdr as *const DmIoctl as *const u8, hdr_size)
    };
    byte_buf[..hdr_size].copy_from_slice(hdr_bytes);

    let mut offset = hdr_size;
    for (idx, (sector_start, length, target_type, param)) in targets.iter().enumerate() {
        let aligned_len = entry_sizes[idx];
        let next = if idx + 1 < targets.len() {
            aligned_len as u32
        } else {
            0
        };
        let spec = DmTargetSpec::new(*sector_start, *length, target_type, next)?;
        let spec_bytes = unsafe {
            std::slice::from_raw_parts(&spec as *const DmTargetSpec as *const u8, spec_size)
        };
        byte_buf[offset..offset + spec_size].copy_from_slice(spec_bytes);

        let pbytes = param.as_bytes();
        let pstart = offset + spec_size;
        byte_buf[pstart..pstart + pbytes.len()].copy_from_slice(pbytes);
        byte_buf[pstart + pbytes.len()] = 0;

        offset += aligned_len;
    }

    Ok(buf)
}

fn wait_for_dm_block_node(minor: u32, timeout: Duration) -> ApexResult<String> {
    let android_path = format!("/dev/block/dm-{minor}");
    let fallback_path = format!("/dev/dm-{minor}");
    let deadline = Instant::now() + timeout;

    loop {
        if Path::new(&android_path).exists() {
            return Ok(android_path);
        }
        if Path::new(&fallback_path).exists() {
            return Ok(fallback_path);
        }
        if Instant::now() >= deadline {
            return Err(dm_err(format!(
                "Timed out waiting for device-mapper node {android_path}"
            )));
        }
        thread::sleep(DM_WAIT_POLL_INTERVAL);
    }
}

// ---------------------------------------------------------------------------
// DmController
// ---------------------------------------------------------------------------

/// Direct ioctl interface to the Linux kernel device-mapper control node.
pub struct DmController {
    ctl_file: File,
}

impl DmController {
    /// Opens `/dev/device-mapper` (Android) or `/dev/mapper/control` (standard Linux).
    pub fn open() -> ApexResult<Self> {
        let candidates = ["/dev/device-mapper", "/dev/mapper/control"];
        let mut last_err: Option<io::Error> = None;

        for path in candidates {
            match OpenOptions::new().read(true).write(true).open(path) {
                Ok(ctl_file) => return Ok(Self { ctl_file }),
                Err(e) => last_err = Some(e),
            }
        }

        Err(ApexError::from(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Failed to open /dev/device-mapper or /dev/mapper/control",
            )
        })))
    }

    fn ioctl_hdr(&self, cmd: u32, hdr: &mut DmIoctl) -> Result<(), i32> {
        // SAFETY: `hdr` is a valid, properly aligned `DmIoctl` with `data_size >= 312`.
        let ret = unsafe {
            ioctl(
                self.ctl_file.as_raw_fd(),
                cmd as IoctlRequest,
                hdr as *mut DmIoctl,
            )
        };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error().raw_os_error().unwrap_or(5))
        }
    }

    fn ioctl_buf(&self, cmd: u32, buf: &mut [u64]) -> Result<(), i32> {
        debug_assert!(buf.len() * 8 >= size_of::<DmIoctl>());
        debug_assert!(align_of::<u64>() >= align_of::<DmIoctl>());
        // SAFETY: `buf` is 8-byte aligned and holds at least `sizeof(DmIoctl)` bytes
        // with `data_size` matching the allocated byte length.
        let ret = unsafe {
            ioctl(
                self.ctl_file.as_raw_fd(),
                cmd as IoctlRequest,
                buf.as_mut_ptr() as *mut DmIoctl,
            )
        };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error().raw_os_error().unwrap_or(5))
        }
    }

    /// Creates a `dm-verity` block device, loads its table, resumes it, waits up to 5s for
    /// `/dev/block/dm-<minor>`, and returns the device node path.
    pub fn create_verity_device(&self, name: &str, params: &DmVerityParams) -> ApexResult<String> {
        let param_str = format_verity_table_params(params)?;
        let length_sectors = params.hashtree.image_size / SECTOR_SIZE;
        let targets = [(0u64, length_sectors, "verity", param_str)];
        self.create_device_with_targets(name, &targets, true)
    }

    /// Creates a `dm-linear` block device from physical sector segments, activates it,
    /// waits up to 5s for `/dev/block/dm-<minor>`, and returns the device node path.
    pub fn create_linear_device(
        &self,
        name: &str,
        segments: &[DmLinearSegment],
        read_only: bool,
    ) -> ApexResult<String> {
        if segments.is_empty() {
            return Err(dm_err(format!(
                "Cannot create dm-linear device '{name}' with empty segment list"
            )));
        }

        let mut targets = Vec::with_capacity(segments.len());
        let mut logical_sector = 0u64;
        for seg in segments {
            if seg.num_sectors == 0 {
                return Err(dm_err(format!(
                    "Invalid zero-length dm-linear segment for '{name}'"
                )));
            }
            let param = format!("{} {}", seg.device, seg.physical_start_sector);
            targets.push((logical_sector, seg.num_sectors, "linear", param));
            logical_sector = logical_sector
                .checked_add(seg.num_sectors)
                .ok_or_else(|| dm_err(format!("Sector count overflow for dm-linear '{name}'")))?;
        }

        self.create_device_with_targets(name, &targets, read_only)
    }

    fn create_device_with_targets(
        &self,
        name: &str,
        targets: &[(u64, u64, &str, String)],
        read_only: bool,
    ) -> ApexResult<String> {
        // 1. DM_DEV_CREATE
        let mut create_hdr = DmIoctl::new(name, size_of::<DmIoctl>() as u32)?;
        if let Err(errno) = self.ioctl_hdr(DM_DEV_CREATE, &mut create_hdr) {
            return Err(dm_os_err(
                errno,
                &format!("DM_DEV_CREATE failed for '{name}'"),
            ));
        }

        // Helper closure to roll back the newly created device on any subsequent error.
        let rollback = || {
            if let Err(e) = self.delete_device(name) {
                log_warn(&format!(
                    "dm_ioctl: rollback delete_device('{name}') failed: {e:?}"
                ));
            }
        };

        // 2. DM_TABLE_LOAD
        let flags = if read_only { DM_READONLY_FLAG } else { 0 };
        let mut load_buf = match build_table_load_buffer(name, flags, targets) {
            Ok(b) => b,
            Err(e) => {
                rollback();
                return Err(e);
            }
        };
        if let Err(errno) = self.ioctl_buf(DM_TABLE_LOAD, &mut load_buf) {
            rollback();
            return Err(dm_os_err(
                errno,
                &format!("DM_TABLE_LOAD failed for '{name}'"),
            ));
        }

        // 3. DM_DEV_SUSPEND with flags=0 (resumes device and swaps inactive table to live).
        let mut resume_hdr = match DmIoctl::new(name, size_of::<DmIoctl>() as u32) {
            Ok(h) => h,
            Err(e) => {
                rollback();
                return Err(e);
            }
        };
        if let Err(errno) = self.ioctl_hdr(DM_DEV_SUSPEND, &mut resume_hdr) {
            rollback();
            return Err(dm_os_err(
                errno,
                &format!("DM_DEV_SUSPEND (resume) failed for '{name}'"),
            ));
        }

        let minor = dm_minor(resume_hdr.dev);
        match wait_for_dm_block_node(minor, DM_WAIT_TIMEOUT) {
            Ok(path) => {
                log_info(&format!("dm_ioctl: created '{name}' -> {path}"));
                Ok(path)
            }
            Err(e) => {
                rollback();
                Err(e)
            }
        }
    }

    /// Removes a device-mapper device by name, falling back to `DM_DEFERRED_REMOVE` if busy.
    pub fn delete_device(&self, name: &str) -> ApexResult<()> {
        let mut hdr = DmIoctl::new(name, size_of::<DmIoctl>() as u32)?;
        match self.ioctl_hdr(DM_DEV_REMOVE, &mut hdr) {
            Ok(()) => Ok(()),
            Err(EBUSY) => {
                log_warn(&format!(
                    "dm_ioctl: '{name}' busy on DM_DEV_REMOVE, issuing DM_DEFERRED_REMOVE"
                ));
                let mut deferred_hdr = DmIoctl::new(name, size_of::<DmIoctl>() as u32)?;
                deferred_hdr.flags = DM_DEFERRED_REMOVE;
                self.ioctl_hdr(DM_DEV_REMOVE, &mut deferred_hdr).map_err(|errno| {
                    log_error(&format!(
                        "dm_ioctl: DM_DEFERRED_REMOVE failed for '{name}': errno {errno}"
                    ));
                    dm_os_err(errno, &format!("DM_DEFERRED_REMOVE failed for '{name}'"))
                })
            }
            Err(errno) => Err(dm_os_err(
                errno,
                &format!("DM_DEV_REMOVE failed for '{name}'"),
            )),
        }
    }

    /// Queries the block device path (`/dev/block/dm-<minor>`) for an existing DM device.
    /// Returns `Ok(None)` if no device with `name` exists.
    pub fn get_device_path(&self, name: &str) -> ApexResult<Option<String>> {
        let mut hdr = DmIoctl::new(name, size_of::<DmIoctl>() as u32)?;
        match self.ioctl_hdr(DM_DEV_STATUS, &mut hdr) {
            Ok(()) => {
                let minor = dm_minor(hdr.dev);
                let android_path = format!("/dev/block/dm-{minor}");
                if Path::new(&android_path).exists() {
                    Ok(Some(android_path))
                } else {
                    let fallback = format!("/dev/dm-{minor}");
                    if Path::new(&fallback).exists() {
                        Ok(Some(fallback))
                    } else {
                        Ok(Some(android_path))
                    }
                }
            }
            Err(ENXIO) | Err(ENOENT) => Ok(None),
            Err(errno) => Err(dm_os_err(
                errno,
                &format!("DM_DEV_STATUS failed for '{name}'"),
            )),
        }
    }

    fn list_devices_raw(&self) -> ApexResult<Vec<(u64, String)>> {
        let mut buf_bytes = DM_LIST_INITIAL_BUF;
        loop {
            let words = (buf_bytes + 7) / 8;
            let mut buf = vec![0u64; words];
            let hdr = DmIoctl::new("", (words * 8) as u32)?;
            {
                let byte_buf = unsafe {
                    std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, words * 8)
                };
                let hdr_bytes = unsafe {
                    std::slice::from_raw_parts(
                        &hdr as *const DmIoctl as *const u8,
                        size_of::<DmIoctl>(),
                    )
                };
                byte_buf[..size_of::<DmIoctl>()].copy_from_slice(hdr_bytes);
            }

            if let Err(errno) = self.ioctl_buf(DM_LIST_DEVICES, &mut buf) {
                return Err(dm_os_err(errno, "DM_LIST_DEVICES failed"));
            }

            let out_hdr = unsafe { *(buf.as_ptr() as *const DmIoctl) };
            if (out_hdr.flags & DM_BUFFER_FULL_FLAG) != 0 {
                if buf_bytes >= DM_LIST_MAX_BUF {
                    return Err(dm_err(
                        "DM_LIST_DEVICES buffer exceeded maximum capacity".to_string(),
                    ));
                }
                buf_bytes = (buf_bytes * 2).min(DM_LIST_MAX_BUF);
                continue;
            }

            let byte_buf =
                unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, words * 8) };
            let data_start = out_hdr.data_start as usize;
            let data_size = (out_hdr.data_size as usize).min(byte_buf.len());
            if data_size <= data_start {
                return Ok(Vec::new());
            }

            let mut entries = Vec::new();
            let mut offset = data_start;
            // Linux `struct dm_name_list`: `{ u64 dev; u32 next; char name[0]; }`
            // Note: `name` begins at offset 12 (no tail padding before flexible array).
            while offset + 12 <= data_size {
                let dev = u64::from_ne_bytes(
                    byte_buf[offset..offset + 8].try_into().unwrap(),
                );
                let next = u32::from_ne_bytes(
                    byte_buf[offset + 8..offset + 12].try_into().unwrap(),
                );
                if dev == 0 && next == 0 {
                    break;
                }
                let name_slice = &byte_buf[offset + 12..data_size];
                let nul_pos = name_slice
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_slice.len());
                let name = String::from_utf8_lossy(&name_slice[..nul_pos]).into_owned();
                if !name.is_empty() {
                    entries.push((dev, name));
                }
                if next == 0 {
                    break;
                }
                offset = match offset.checked_add(next as usize) {
                    Some(v) if v > offset => v,
                    _ => break,
                };
            }
            return Ok(entries);
        }
    }

    /// Lists all active device-mapper device names.
    pub fn list_devices(&self) -> ApexResult<Vec<String>> {
        let raw = self.list_devices_raw()?;
        Ok(raw.into_iter().map(|(_, name)| name).collect())
    }

    /// Finds the device-mapper name corresponding to block device minor number `minor`.
    pub fn find_dm_name_for_minor(&self, minor: u32) -> ApexResult<Option<String>> {
        let raw = self.list_devices_raw()?;
        for (dev, name) in raw {
            if dm_minor(dev) == minor {
                return Ok(Some(name));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hashtree() -> AvbHashtreeDescriptor {
        AvbHashtreeDescriptor {
            dm_verity_version: 1,
            image_size: 4096 * 128,
            tree_offset: 4096 * 128,
            tree_size: 4096 * 4,
            data_block_size: 4096,
            hash_block_size: 4096,
            fec_num_roots: 0,
            fec_offset: 0,
            fec_size: 0,
            hash_algorithm: "sha256".to_string(),
            partition_name: String::new(),
            salt: Vec::new(),
            root_digest: Vec::new(),
            flags: 0,
        }
    }

    #[test]
    fn test_dm_abi_struct_sizes() {
        assert_eq!(size_of::<DmIoctl>(), 312);
        assert_eq!(size_of::<DmTargetSpec>(), 40);
        assert_eq!(DM_VERSION, 0xC138_FD00);
        assert_eq!(DM_LIST_DEVICES, 0xC138_FD02);
        assert_eq!(DM_DEV_CREATE, 0xC138_FD03);
        assert_eq!(DM_DEV_REMOVE, 0xC138_FD04);
        assert_eq!(DM_DEV_SUSPEND, 0xC138_FD06);
        assert_eq!(DM_DEV_STATUS, 0xC138_FD07);
        assert_eq!(DM_TABLE_LOAD, 0xC138_FD09);
        assert_eq!(DM_TABLE_DEPS, 0xC138_FD0B);
        assert_eq!(DM_TABLE_STATUS, 0xC138_FD0C);
        assert_eq!(DM_READONLY_FLAG, 1);
        assert_eq!(DM_SUSPEND_FLAG, 2);
        assert_eq!(DM_DEFERRED_REMOVE, 1 << 17);
    }

    #[test]
    fn test_dm_dev_t_decoding() {
        // major=253, minor=7 => (253 << 8) | 7
        let dev = (253u64 << 8) | 7u64;
        assert_eq!(dm_major(dev), 253);
        assert_eq!(dm_minor(dev), 7);

        // Extended minor: major=253, minor=300 (0x12c -> low 0x2c, high 0x1 at bit 20)
        let ext_dev = (253u64 << 8) | 0x2cu64 | (0x1u64 << 20);
        assert_eq!(dm_major(ext_dev), 253);
        assert_eq!(dm_minor(ext_dev), 300);
    }

    #[test]
    fn test_verity_table_formatting_all_options() {
        let params = DmVerityParams {
            data_device: "/dev/block/loop5".to_string(),
            hash_device: "/dev/block/loop5".to_string(),
            hashtree: sample_hashtree(),
            root_digest_hex: "deadbeef".to_string(),
            salt_hex: "00112233".to_string(),
            restart_on_corruption: true,
            use_tasklet: true,
        };
        let table = format_verity_table_params(&params).unwrap();
        assert_eq!(
            table,
            "1 /dev/block/loop5 /dev/block/loop5 4096 4096 128 128 sha256 deadbeef 00112233 3 ignore_zero_blocks restart_on_corruption try_verify_in_tasklet"
        );
    }

    #[test]
    fn test_verity_table_formatting_empty_salt_default_mode() {
        let params = DmVerityParams {
            data_device: "/dev/block/loop2".to_string(),
            hash_device: "/dev/block/loop2".to_string(),
            hashtree: sample_hashtree(),
            root_digest_hex: "aabbccdd".to_string(),
            salt_hex: String::new(),
            restart_on_corruption: false,
            use_tasklet: false,
        };
        let table = format_verity_table_params(&params).unwrap();
        assert_eq!(
            table,
            "1 /dev/block/loop2 /dev/block/loop2 4096 4096 128 128 sha256 aabbccdd - 1 ignore_zero_blocks"
        );
    }

    #[test]
    fn test_table_load_buffer_alignment() {
        let targets = [
            (0u64, 16u64, "linear", "/dev/block/sda1 100".to_string()),
            (16u64, 32u64, "linear", "/dev/block/sda1 200".to_string()),
        ];
        let buf = build_table_load_buffer("apex_test", DM_READONLY_FLAG, &targets).unwrap();
        let hdr = unsafe { *(buf.as_ptr() as *const DmIoctl) };
        assert_eq!(hdr.version, [4, 0, 0]);
        assert_eq!(hdr.target_count, 2);
        assert_eq!(hdr.flags, DM_READONLY_FLAG);
        assert_eq!(hdr.data_start, 312);
        assert_eq!(hdr.data_size as usize, buf.len() * 8);
    }
}
