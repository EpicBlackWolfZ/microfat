//! Parallel `#![no_std]` Format v3 block decompression, per-block SHA-256 verification,
//! fused L1 x86-64 / ARM64 unfiltering, and seccomp-resilient worker thread orchestration (#533).

use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::cmp;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use microfat_stub_core::cgroup::{
    admit_v3_decode_workers, compute_gomaxprocs, zstd_decoder_memory, DEFAULT_MIN_HEADROOM_BYTES,
    DEFAULT_ZSTD_MAX_DECODER_MEMORY, DEFAULT_ZSTD_MAX_WINDOW, DEFAULT_ZSTD_OVERHEAD_BYTES,
    V3_WORKER_STACK_BYTES,
};
use microfat_stub_core::codec_bounds::{
    LZ4_DECODER_ALLOWANCE, MAX_ZSTD_WINDOW, ZSTD_FALLBACK_ALLOWANCE,
};
use microfat_stub_core::elffilter::{transform_arm64, transform_x86_64};
use microfat_stub_core::format::{DictMeta, SelectedVariant};
use microfat_stub_core::format_v3::{
    V3BlockCodec, V3BlockMeta, V3DictMeta, V3Extent, V3ValidatedIndex, V3_MACHINE_AARCH64,
    V3_MACHINE_X86_64, V3_MAX_BLOCK_RAW_SIZE,
};
use zrip_decode::push::PushDecoder as ZstdPushDecoder;

use crate::cgroup_linux::CgroupLimits;
use crate::extract::{
    decompress_lz4_slice, decompress_zstd_slice_with_decoder, extract_variant_to_fd_with_mmap,
    hash_fd_stream, inspect_zstd_frame_window_at, load_verified_dict, make_zstd_push_decoder,
    try_load_verified_dict,
};
use crate::io::{online_cpu_count, pread_exact, pwrite_all_fd, ByteCow, MappedFile};
use crate::sha256_hw::FastSha256;

const V3_COPY_BUFFER_ALLOWANCE: i64 = 32 * 1024;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct V3ExtractionPlan {
    pub zstd_max_window: u64,
    pub max_block_raw_size: usize,
    pub workers: usize,
    pub unique_blocks: usize,
}

#[derive(Clone, Copy)]
pub enum ExtractionSource<'a> {
    V2 {
        variant: &'a SelectedVariant<'a>,
        dict_bytes: Option<&'a [u8]>,
        zstd_max_window: u64,
    },
    V3 {
        index: &'a V3ValidatedIndex<'a>,
        dict_bytes: Option<&'a [u8]>,
        plan: &'a V3ExtractionPlan,
    },
}

pub fn extract_source_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    source: ExtractionSource<'_>,
    target_fd: libc::c_int,
) -> Result<(), &'static str> {
    extract_source_to_fd_with_mmap(src_fd, mapped, source, target_fd, true)
}

pub fn extract_source_to_fd_with_mmap(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    source: ExtractionSource<'_>,
    target_fd: libc::c_int,
    allow_mmap_dst: bool,
) -> Result<(), &'static str> {
    match source {
        ExtractionSource::V2 {
            variant,
            dict_bytes,
            zstd_max_window,
        } => extract_variant_to_fd_with_mmap(
            src_fd,
            mapped,
            variant,
            dict_bytes,
            zstd_max_window,
            target_fd,
            allow_mmap_dst,
        ),
        ExtractionSource::V3 {
            index,
            dict_bytes,
            plan,
        } => extract_v3_variant_to_fd(src_fd, mapped, index, dict_bytes, plan, target_fd),
    }
}

pub fn try_load_verified_v3_dict<'a>(
    fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    dict: Option<V3DictMeta>,
) -> Result<Option<ByteCow<'a>>, &'static str> {
    let mapped_dict = dict.map(|d| DictMeta {
        offset: d.offset,
        size: d.size as u64,
        id: d.id,
        sha256: d.sha256,
    });
    try_load_verified_dict(fd, mapped, mapped_dict)
}

pub fn load_verified_v3_dict<'a>(
    fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    dict: Option<V3DictMeta>,
) -> Option<ByteCow<'a>> {
    let mapped_dict = dict.map(|d| DictMeta {
        offset: d.offset,
        size: d.size as u64,
        id: d.id,
        sha256: d.sha256,
    });
    load_verified_dict(fd, mapped, mapped_dict)
}

pub fn plan_v3_extraction(
    limits: Option<CgroupLimits>,
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    for_memfd: bool,
) -> Result<V3ExtractionPlan, &'static str> {
    let payload_i64 = i64::try_from(index.selected.uncompressed_size)
        .map_err(|_| "payload size overflows i64")?;
    let dict_i64 = match index.dict {
        Some(d) => i64::from(d.size),
        None => 0,
    };

    let word_count = (index.block_count as usize).div_ceil(64);
    let mut seen = vec![0u64; word_count];
    let mut unique_blocks = 0usize;
    let mut max_block_raw_size = 0usize;
    let mut uses_zstd = false;
    let mut uses_lz4 = false;
    let mut has_inspected_zstd_win = false;
    let mut max_inspected_win = 0u64;

    for ext_res in index.selected.extents(index.header.machine) {
        let ext = ext_res.map_err(|_| "invalid Format v3 extent descriptor")?;
        let blk_idx = ext.block_idx as usize;
        if blk_idx >= index.block_count as usize {
            return Err("Format v3 block index out of range");
        }
        let word = blk_idx / 64;
        let bit = 1u64 << (blk_idx % 64);
        if (seen[word] & bit) != 0 {
            continue;
        }
        seen[word] |= bit;

        let meta = index
            .block_meta(ext.block_idx)
            .ok_or("invalid Format v3 block metadata")?;
        unique_blocks += 1;
        max_block_raw_size = cmp::max(max_block_raw_size, meta.raw_size as usize);

        match meta.codec {
            V3BlockCodec::None => {}
            V3BlockCodec::Lz4 => {
                uses_lz4 = true;
            }
            V3BlockCodec::Zstd => {
                uses_zstd = true;
                if let Some(w) = inspect_zstd_frame_window_at(
                    self_fd,
                    mapped,
                    meta.offset,
                    u64::from(meta.compressed_size),
                )? {
                    has_inspected_zstd_win = true;
                    max_inspected_win = cmp::max(max_inspected_win, w);
                }
            }
        }
    }

    if unique_blocks == 0
        || max_block_raw_size == 0
        || (max_block_raw_size as u64) > V3_MAX_BLOCK_RAW_SIZE
    {
        return Err("Format v3 variant contains empty or oversized block budget");
    }

    let (zstd_max_window, zstd_worker_mem) = if !uses_zstd {
        (MAX_ZSTD_WINDOW, 0i64)
    } else if has_inspected_zstd_win {
        let win_i64 = i64::try_from(max_inspected_win)
            .map_err(|_| "zstd frame window exceeds maximum allowed size")?;
        let mem = zstd_decoder_memory(
            win_i64,
            DEFAULT_ZSTD_MAX_WINDOW,
            DEFAULT_ZSTD_OVERHEAD_BYTES,
            DEFAULT_ZSTD_MAX_DECODER_MEMORY,
        )
        .ok_or("zstd frame window exceeds maximum allowed size")?;
        (max_inspected_win, mem)
    } else {
        (MAX_ZSTD_WINDOW, ZSTD_FALLBACK_ALLOWANCE)
    };

    let lz4_worker_mem = if uses_lz4 { LZ4_DECODER_ALLOWANCE } else { 0 };
    let base_decoder = V3_COPY_BUFFER_ALLOWANCE
        .saturating_add(zstd_worker_mem)
        .saturating_add(lz4_worker_mem)
        .saturating_add(max_block_raw_size as i64);
    let extra_worker = V3_WORKER_STACK_BYTES
        .saturating_add(max_block_raw_size as i64)
        .saturating_add(zstd_worker_mem)
        .saturating_add(lz4_worker_mem);

    let cpu_cap = limits
        .and_then(|l| compute_gomaxprocs(l.quota_us, l.period_us))
        .map_or_else(online_cpu_count, |q| usize::try_from(q).unwrap_or(1).max(1));
    let ceiling_opt = limits.and_then(|l| l.extraction_ceiling(for_memfd));

    let workers = match admit_v3_decode_workers(
        cpu_cap,
        unique_blocks,
        payload_i64,
        dict_i64,
        base_decoder,
        extra_worker,
        DEFAULT_MIN_HEADROOM_BYTES,
        ceiling_opt,
    ) {
        Some(w) => w,
        None => {
            if for_memfd
                && limits.is_some_and(|l| l.live_memfd_tightened())
                && admit_v3_decode_workers(
                    cpu_cap,
                    unique_blocks,
                    payload_i64,
                    dict_i64,
                    base_decoder,
                    extra_worker,
                    DEFAULT_MIN_HEADROOM_BYTES,
                    limits.and_then(|l| l.effective_memory_limit),
                )
                .is_some()
            {
                return Err("estimated extraction memory exceeds live cgroup headroom");
            }
            return Err("estimated extraction memory exceeds cgroup ceiling");
        }
    };

    Ok(V3ExtractionPlan {
        zstd_max_window,
        max_block_raw_size,
        workers,
        unique_blocks,
    })
}

#[derive(Copy, Clone)]
struct V3BlockJob {
    meta: V3BlockMeta,
    ext_start: usize,
    ext_end: usize,
}

struct V3WorkerShared<'a> {
    src_fd: libc::c_int,
    mapped_slice: Option<&'a [u8]>,
    dict_bytes: Option<&'a [u8]>,
    zstd_max_window: u64,
    max_block_raw_size: usize,
    machine: u16,
    target_fd: libc::c_int,
    jobs: &'a [V3BlockJob],
    extents: &'a [V3Extent],
    next_job: AtomicUsize,
    failed: AtomicBool,
}

struct WorkerSlot {
    shared: *const V3WorkerShared<'static>,
    err: UnsafeCell<Option<&'static str>>,
}

fn build_v3_block_jobs(
    index: &V3ValidatedIndex<'_>,
) -> Result<(Vec<V3BlockJob>, Vec<V3Extent>), &'static str> {
    let mut extents = Vec::with_capacity(index.selected.extent_count as usize);
    for ext_res in index.selected.extents(index.header.machine) {
        let ext = ext_res.map_err(|_| "invalid Format v3 extent descriptor")?;
        extents.push(ext);
    }
    extents.sort_unstable_by_key(|e| (e.block_idx, e.variant_offset));

    let mut jobs = Vec::new();
    let mut pos = 0usize;
    while pos < extents.len() {
        let block_idx = extents[pos].block_idx;
        let meta = index
            .block_meta(block_idx)
            .ok_or("invalid Format v3 block metadata")?;
        let mut end = pos + 1;
        while end < extents.len() && extents[end].block_idx == block_idx {
            end += 1;
        }
        jobs.push(V3BlockJob {
            meta,
            ext_start: pos,
            ext_end: end,
        });
        pos = end;
    }
    Ok((jobs, extents))
}

fn unfilter_block_slice_in_place(
    machine: u16,
    buf: &mut [u8],
    base_pos: u32,
) -> Result<(), &'static str> {
    match machine {
        V3_MACHINE_X86_64 => {
            transform_x86_64(buf, base_pos, false);
            Ok(())
        }
        V3_MACHINE_AARCH64 => {
            transform_arm64(buf, base_pos, false);
            Ok(())
        }
        _ => Err("unsupported Format v3 ELF filter machine"),
    }
}

fn mapped_block_slice<'a>(mapped_slice: Option<&'a [u8]>, meta: &V3BlockMeta) -> Option<&'a [u8]> {
    let image = mapped_slice?;
    let start = usize::try_from(meta.offset).ok()?;
    let len = usize::try_from(meta.compressed_size).ok()?;
    let end = start.checked_add(len)?;
    image.get(start..end)
}

fn run_v3_worker(shared: &V3WorkerShared<'_>) -> Result<(), &'static str> {
    let mut raw_buf = vec![0u8; shared.max_block_raw_size];
    let mut comp_buf: Vec<u8> = Vec::new();
    let mut unfilt_buf: Vec<u8> = Vec::new();
    let mut zstd_dec: Option<ZstdPushDecoder> = None;

    while !shared.failed.load(Ordering::Acquire) {
        let job_idx = shared.next_job.fetch_add(1, Ordering::Relaxed);
        if job_idx >= shared.jobs.len() {
            break;
        }
        let job = &shared.jobs[job_idx];
        let raw_len = job.meta.raw_size as usize;
        if raw_len == 0 || raw_len > raw_buf.len() {
            return Err("Format v3 block raw size exceeds buffer");
        }
        let comp_len = job.meta.compressed_size as usize;
        let src_slice: &[u8] = if let Some(s) = mapped_block_slice(shared.mapped_slice, &job.meta) {
            s
        } else {
            if comp_buf.len() < comp_len {
                comp_buf.resize(comp_len, 0);
            }
            pread_exact(shared.src_fd, &mut comp_buf[..comp_len], job.meta.offset)
                .map_err(|_| "failed reading Format v3 compressed block")?;
            &comp_buf[..comp_len]
        };

        let mut blk_hasher = FastSha256::new();
        let produced = match job.meta.codec {
            V3BlockCodec::None => {
                if src_slice.len() != raw_len {
                    return Err("uncompressed Format v3 block size mismatch");
                }
                raw_buf[..raw_len].copy_from_slice(src_slice);
                blk_hasher.update(src_slice);
                raw_len
            }
            V3BlockCodec::Zstd => {
                let dec = if let Some(existing) = zstd_dec.as_mut() {
                    existing
                } else {
                    let created = make_zstd_push_decoder(
                        shared.dict_bytes,
                        shared.max_block_raw_size,
                        shared.zstd_max_window,
                    )?;
                    zstd_dec.insert(created)
                };
                decompress_zstd_slice_with_decoder(
                    dec,
                    src_slice,
                    &mut raw_buf[..raw_len],
                    &mut blk_hasher,
                )?
            }
            V3BlockCodec::Lz4 => {
                decompress_lz4_slice(src_slice, &mut raw_buf[..raw_len], &mut blk_hasher)?
            }
        };

        if produced != raw_len {
            return Err("decompressed Format v3 block length mismatch");
        }
        if blk_hasher.finalize() != job.meta.sha256 {
            return Err("decompressed Format v3 block SHA-256 mismatch");
        }

        let job_exts = &shared.extents[job.ext_start..job.ext_end];
        if job_exts.len() == 1 {
            let ext = &job_exts[0];
            if ext.filtered {
                unfilter_block_slice_in_place(
                    shared.machine,
                    &mut raw_buf[..raw_len],
                    ext.filter_base_pos,
                )?;
            }
            pwrite_all_fd(shared.target_fd, &raw_buf[..raw_len], ext.variant_offset)
                .map_err(|_| "failed writing reconstructed Format v3 extent")?;
        } else {
            for ext in job_exts {
                if ext.filtered {
                    if unfilt_buf.len() < raw_len {
                        unfilt_buf.resize(raw_len, 0);
                    }
                    unfilt_buf[..raw_len].copy_from_slice(&raw_buf[..raw_len]);
                    unfilter_block_slice_in_place(
                        shared.machine,
                        &mut unfilt_buf[..raw_len],
                        ext.filter_base_pos,
                    )?;
                    pwrite_all_fd(shared.target_fd, &unfilt_buf[..raw_len], ext.variant_offset)
                        .map_err(|_| "failed writing reconstructed Format v3 extent")?;
                } else {
                    pwrite_all_fd(shared.target_fd, &raw_buf[..raw_len], ext.variant_offset)
                        .map_err(|_| "failed writing reconstructed Format v3 extent")?;
                }
            }
        }
    }

    Ok(())
}

extern "C" fn v3_worker_trampoline(arg: *mut libc::c_void) -> *mut libc::c_void {
    // SAFETY: Caller passes a valid pointer to a live `WorkerSlot` joined before leaving scope.
    let slot = unsafe { &*arg.cast::<WorkerSlot>() };
    // SAFETY: `slot.shared` points to immutable `V3WorkerShared` alive until all threads join.
    let shared = unsafe { &*slot.shared };
    if let Err(msg) = run_v3_worker(shared) {
        shared.failed.store(true, Ordering::Release);
        // SAFETY: Each helper thread owns exclusively its own `WorkerSlot::err` until `pthread_join`.
        unsafe {
            *slot.err.get() = Some(msg);
        }
    }
    ptr::null_mut()
}

fn spawn_pthread_worker(slot: &mut WorkerSlot) -> Option<libc::pthread_t> {
    // SAFETY: `libc::pthread_attr_t` is POD initialized by `libc::pthread_attr_init`.
    let mut attr: libc::pthread_attr_t = unsafe { core::mem::zeroed() };
    // SAFETY: valid uninitialized attribute object.
    if unsafe { libc::pthread_attr_init(&mut attr) } != 0 {
        return None;
    }
    let stack_sz = usize::try_from(V3_WORKER_STACK_BYTES).unwrap_or(512 * 1024);
    // SAFETY: `attr` is initialized and `stack_sz >= PTHREAD_STACK_MIN`.
    let _ = unsafe { libc::pthread_attr_setstacksize(&mut attr, stack_sz) };

    // SAFETY: `libc::pthread_t` is POD overwritten by `libc::pthread_create` on success.
    let mut tid: libc::pthread_t = unsafe { core::mem::zeroed() };
    let slot_ptr: *mut WorkerSlot = slot;
    // SAFETY: `tid`, `attr`, `v3_worker_trampoline`, and `slot` remain valid until `pthread_join`.
    let rc = unsafe {
        libc::pthread_create(
            &mut tid,
            &attr,
            v3_worker_trampoline,
            slot_ptr.cast::<libc::c_void>(),
        )
    };
    // SAFETY: destroy attribute object immediately after `pthread_create`.
    let _ = unsafe { libc::pthread_attr_destroy(&mut attr) };
    if rc == 0 {
        Some(tid)
    } else {
        None
    }
}

pub fn extract_v3_variant_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    dict_bytes: Option<&[u8]>,
    plan: &V3ExtractionPlan,
    target_fd: libc::c_int,
) -> Result<(), &'static str> {
    extract_v3_variant_to_fd_with_spawner(
        src_fd,
        mapped,
        index,
        dict_bytes,
        plan,
        target_fd,
        spawn_pthread_worker,
    )
}

fn extract_v3_variant_to_fd_with_spawner<F>(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    dict_bytes: Option<&[u8]>,
    plan: &V3ExtractionPlan,
    target_fd: libc::c_int,
    mut spawner: F,
) -> Result<(), &'static str>
where
    F: FnMut(&mut WorkerSlot) -> Option<libc::pthread_t>,
{
    let (jobs, extents) = build_v3_block_jobs(index)?;
    let shared = V3WorkerShared {
        src_fd,
        mapped_slice: mapped.map(MappedFile::as_slice),
        dict_bytes,
        zstd_max_window: plan.zstd_max_window,
        max_block_raw_size: plan.max_block_raw_size,
        machine: index.header.machine,
        target_fd,
        jobs: &jobs,
        extents: &extents,
        next_job: AtomicUsize::new(0),
        failed: AtomicBool::new(false),
    };

    let helper_count = cmp::min(plan.workers, jobs.len()).saturating_sub(1);
    let mut slots: Vec<WorkerSlot> = Vec::with_capacity(helper_count);
    let mut threads: Vec<libc::pthread_t> = Vec::with_capacity(helper_count);
    // SAFETY: Erasing lifetime cleanly while every spawned thread is unconditionally joined before
    // `shared` drops at the end of this scope.
    let shared_erased: *const V3WorkerShared<'static> =
        ptr::from_ref(&shared).cast::<V3WorkerShared<'static>>();

    for _ in 0..helper_count {
        slots.push(WorkerSlot {
            shared: shared_erased,
            err: UnsafeCell::new(None),
        });
    }
    for slot in &mut slots {
        let Some(tid) = spawner(slot) else {
            break;
        };
        threads.push(tid);
    }

    let main_res = run_v3_worker(&shared);
    if main_res.is_err() {
        shared.failed.store(true, Ordering::Release);
    }

    for tid in threads {
        // SAFETY: every `tid` came from a successful `pthread_create` above and is joined once.
        unsafe {
            let _ = libc::pthread_join(tid, ptr::null_mut());
        }
    }

    main_res?;
    for slot in &slots {
        // SAFETY: all helper threads have joined above; exclusive access to `slot.err`.
        if let Some(worker_err) = unsafe { *slot.err.get() } {
            return Err(worker_err);
        }
    }

    let actual_sha = hash_fd_stream(target_fd, index.selected.uncompressed_size)?;
    if actual_sha != index.selected.orig_sha256 {
        return Err("decompressed payload SHA-256 checksum mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::{bytes_to_cstr, open_nul_readonly, MappedWritableFile};
    use crate::telemetry::monotonic_ns;
    use microfat_stub_core::elffilter::{transform_arm64, transform_x86_64};
    use microfat_stub_core::format_v3::{
        verify_and_select_v3, V3_EXTENT_FLAG_FILTERED, V3_FLAG_HAS_DICT, V3_MACHINE_X86_64,
        V3_VARIANT_FLAG_FILTERED,
    };
    use microfat_stub_core::microarch::{HostCaps, SelectionPolicy};
    use std::fs::{self, OpenOptions};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "microfat-v3ext-{label}-{}-{}",
            process::id(),
            monotonic_ns()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn build_lz4_uncompressed_frame(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x184D_2204u32.to_le_bytes());
        out.push(0b0110_0000);
        out.push(0x40);
        let ck = ((twox_hash::XxHash32::oneshot(0, &out[4..6]) >> 8) & 0xff) as u8;
        out.push(ck);
        let blk_hdr = (raw.len() as u32) | 0x8000_0000;
        out.extend_from_slice(&blk_hdr.to_le_bytes());
        out.extend_from_slice(raw);
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    struct V3ArchiveBuild {
        bytes: Vec<u8>,
        orig: Vec<u8>,
        index_offset: u64,
        index_len: usize,
        index_sha: [u8; 32],
    }

    fn build_synthetic_v3_container(machine: u16, shared_filtered_block: bool) -> V3ArchiveBuild {
        let b0_orig: Vec<u8> = if machine == V3_MACHINE_X86_64 {
            vec![0x55, 0xE8, 0x10, 0x00, 0x00, 0x00, 0x90, 0x90]
        } else {
            vec![0x01, 0x00, 0x00, 0x94, 0x1F, 0x20, 0x03, 0xD5]
        };
        let b1_orig: Vec<u8> = b"lz4-segment-payload-0123456789abcdef".to_vec();
        let b2_orig: Vec<u8> = b"uncompressed-tail-block".to_vec();

        let base_pos = if machine == V3_MACHINE_X86_64 {
            0x100u32
        } else {
            0x1000u32
        };
        let mut b0_filtered_0 = b0_orig.clone();
        if machine == V3_MACHINE_X86_64 {
            transform_x86_64(&mut b0_filtered_0, base_pos, true);
        } else {
            transform_arm64(&mut b0_filtered_0, base_pos, true);
        }

        let b1_lz4 = build_lz4_uncompressed_frame(&b1_orig);
        let b0_sha = FastSha256::digest(&b0_filtered_0);
        let b1_sha = FastSha256::digest(&b1_orig);
        let b2_sha = FastSha256::digest(&b2_orig);

        let mut orig = Vec::new();
        orig.extend_from_slice(&b0_orig);
        orig.extend_from_slice(&b1_orig);
        if shared_filtered_block {
            // Re-use identical post-filter block b0_filtered_0 at filter_base_pos = 0x100!
            orig.extend_from_slice(&b0_orig);
        } else {
            orig.extend_from_slice(&b2_orig);
        }
        let orig_sha = FastSha256::digest(&orig);

        let dict_payload = b"mock-dict-ignored-for-none-blocks";
        let dict_sha = FastSha256::digest(dict_payload);

        let mut container = b"STUBHDR!".to_vec();
        let dict_off = container.len() as u64;
        container.extend_from_slice(dict_payload);
        let b0_off = container.len() as u64;
        container.extend_from_slice(&b0_filtered_0);
        let b1_off = container.len() as u64;
        container.extend_from_slice(&b1_lz4);
        let b2_off = container.len() as u64;
        container.extend_from_slice(&b2_orig);
        let index_off = container.len() as u64;

        let mut idx = Vec::new();
        idx.extend_from_slice(b"\x00\xFAM3");
        idx.extend_from_slice(&3u16.to_le_bytes());
        idx.extend_from_slice(&3u16.to_le_bytes());
        idx.extend_from_slice(b"app");
        idx.push(5);
        idx.extend_from_slice(b"linux");
        let arch = if machine == V3_MACHINE_X86_64 {
            b"amd64".as_slice()
        } else {
            b"arm64".as_slice()
        };
        idx.push(arch.len() as u8);
        idx.extend_from_slice(arch);
        idx.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        idx.extend_from_slice(&machine.to_le_bytes());
        idx.push(V3_FLAG_HAS_DICT);
        idx.extend_from_slice(&dict_off.to_le_bytes());
        idx.extend_from_slice(&(dict_payload.len() as u32).to_le_bytes());
        idx.extend_from_slice(&7u32.to_le_bytes());
        idx.extend_from_slice(&dict_sha);

        // 3 blocks in pool
        idx.extend_from_slice(&3u32.to_le_bytes());
        for (off, csz, rsz, codec, sha) in [
            (
                b0_off,
                b0_filtered_0.len(),
                b0_filtered_0.len(),
                0u8,
                b0_sha,
            ),
            (b1_off, b1_lz4.len(), b1_orig.len(), 2u8, b1_sha),
            (b2_off, b2_orig.len(), b2_orig.len(), 0u8, b2_sha),
        ] {
            idx.extend_from_slice(&off.to_le_bytes());
            idx.extend_from_slice(&(csz as u32).to_le_bytes());
            idx.extend_from_slice(&(rsz as u32).to_le_bytes());
            idx.push(codec);
            idx.extend_from_slice(&sha);
        }

        // 1 baseline variant
        idx.extend_from_slice(&1u32.to_le_bytes());
        let lvl = if machine == V3_MACHINE_X86_64 {
            b"v1".as_slice()
        } else {
            b"v8.0".as_slice()
        };
        idx.push(lvl.len() as u8);
        idx.extend_from_slice(lvl);
        idx.push(V3_VARIANT_FLAG_FILTERED);
        idx.extend_from_slice(&(orig.len() as u64).to_le_bytes());
        idx.extend_from_slice(&orig_sha);
        idx.extend_from_slice(&0u32.to_le_bytes());

        idx.extend_from_slice(&3u32.to_le_bytes());
        let off0 = 0u64;
        let off1 = b0_orig.len() as u64;
        let off2 = off1 + b1_orig.len() as u64;
        // Extent 0: block 0 filtered @ 0x100
        idx.extend_from_slice(&0u32.to_le_bytes());
        idx.extend_from_slice(&off0.to_le_bytes());
        idx.extend_from_slice(&(b0_orig.len() as u32).to_le_bytes());
        idx.push(V3_EXTENT_FLAG_FILTERED);
        idx.extend_from_slice(&base_pos.to_le_bytes());
        // Extent 1: block 1 unfiltered lz4
        idx.extend_from_slice(&1u32.to_le_bytes());
        idx.extend_from_slice(&off1.to_le_bytes());
        idx.extend_from_slice(&(b1_orig.len() as u32).to_le_bytes());
        idx.push(0);
        // Extent 2: either block 0 shared filtered OR block 2 none
        let (b2_idx, b2_len, b2_flag) = if shared_filtered_block {
            (0u32, b0_orig.len() as u32, V3_EXTENT_FLAG_FILTERED)
        } else {
            (2u32, b2_orig.len() as u32, 0u8)
        };
        idx.extend_from_slice(&b2_idx.to_le_bytes());
        idx.extend_from_slice(&off2.to_le_bytes());
        idx.extend_from_slice(&b2_len.to_le_bytes());
        idx.push(b2_flag);
        if b2_flag == V3_EXTENT_FLAG_FILTERED {
            idx.extend_from_slice(&base_pos.to_le_bytes());
        }

        let idx_len = idx.len();
        let idx_sha = FastSha256::digest(&idx);
        container.extend_from_slice(&idx);
        V3ArchiveBuild {
            bytes: container,
            orig,
            index_offset: index_off,
            index_len: idx_len,
            index_sha: idx_sha,
        }
    }

    #[test]
    fn parallel_and_seccomp_fallback_v3_extraction() {
        let dir = make_temp_dir("ok");
        for (label, machine, shared, mmap_src, force_eperm) in [
            ("x86-parallel-mmap", V3_MACHINE_X86_64, false, true, false),
            (
                "arm64-shared-pread-eperm",
                V3_MACHINE_AARCH64,
                true,
                false,
                true,
            ),
        ] {
            let built = build_synthetic_v3_container(machine, shared);
            let src_path = dir.join(format!("{label}.fat"));
            fs::write(&src_path, &built.bytes).unwrap();
            let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
            let src_fd = open_nul_readonly(&src_c).unwrap();
            let mapped = if mmap_src {
                MappedFile::try_map_fd(src_fd.as_raw_fd(), built.bytes.len() as u64)
            } else {
                None
            };

            let host = if machine == V3_MACHINE_X86_64 {
                HostCaps::Amd64(1)
            } else {
                HostCaps::Arm64(1)
            };
            let tr = microfat_stub_core::format::TrailerInfo {
                index_offset: built.index_offset,
                index_size: built.index_len,
                expected_index_sha256: built.index_sha,
            };
            let idx_start = built.index_offset as usize;
            let validated = verify_and_select_v3(
                &tr,
                &built.bytes[idx_start..idx_start + built.index_len],
                host,
                &SelectionPolicy::default_none(),
            )
            .unwrap();

            let base_limits = CgroupLimits {
                version: 2,
                memory_limit: Some(256 * 1024 * 1024),
                memory_high: None,
                effective_memory_limit: Some(256 * 1024 * 1024),
                live_memfd_ceiling: Some(256 * 1024 * 1024),
                quota_us: 400_000,
                period_us: 100_000,
            };
            let plan = plan_v3_extraction(
                Some(base_limits),
                src_fd.as_raw_fd(),
                mapped.as_ref(),
                &validated,
                true,
            )
            .unwrap();
            assert!(plan.workers >= 2);

            let tight_limits = Some(CgroupLimits {
                live_memfd_ceiling: Some(32 * 1024 * 1024),
                ..base_limits
            });
            assert_eq!(
                plan_v3_extraction(
                    tight_limits,
                    src_fd.as_raw_fd(),
                    mapped.as_ref(),
                    &validated,
                    true,
                )
                .unwrap_err(),
                "estimated extraction memory exceeds live cgroup headroom"
            );
            assert!(plan_v3_extraction(
                tight_limits,
                src_fd.as_raw_fd(),
                mapped.as_ref(),
                &validated,
                false,
            )
            .is_ok());
            let dict = load_verified_v3_dict(src_fd.as_raw_fd(), mapped.as_ref(), validated.dict);
            assert!(dict.is_some());

            let out_path = dir.join(format!("{label}.out"));
            let out_file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&out_path)
                .unwrap();
            out_file.set_len(built.orig.len() as u64).unwrap();
            use std::os::fd::AsRawFd;
            let target_raw = out_file.as_raw_fd();

            if force_eperm {
                extract_v3_variant_to_fd_with_spawner(
                    src_fd.as_raw_fd(),
                    mapped.as_ref(),
                    &validated,
                    dict.as_ref().map(ByteCow::as_slice),
                    &plan,
                    target_raw,
                    |_| None,
                )
                .unwrap();
            } else {
                extract_v3_variant_to_fd(
                    src_fd.as_raw_fd(),
                    mapped.as_ref(),
                    &validated,
                    dict.as_ref().map(ByteCow::as_slice),
                    &plan,
                    target_raw,
                )
                .unwrap();
            }
            let got = fs::read(&out_path).unwrap();
            assert_eq!(got, built.orig, "reconstructed bytes differ for {label}");

            // Corrupt first block byte -> worker must fail closed on block SHA-256 mismatch.
            let bad_path = dir.join(format!("{label}-bad.fat"));
            let mut bad_bytes = built.bytes.clone();
            bad_bytes[9 + dict.as_ref().unwrap().as_slice().len()] ^= 0x5A;
            fs::write(&bad_path, &bad_bytes).unwrap();
            let bad_c = bytes_to_cstr(bad_path.as_os_str().as_bytes()).unwrap();
            let bad_fd = open_nul_readonly(&bad_c).unwrap();
            let err = extract_v3_variant_to_fd(
                bad_fd.as_raw_fd(),
                None,
                &validated,
                dict.as_ref().map(ByteCow::as_slice),
                &plan,
                target_raw,
            )
            .unwrap_err();
            assert!(err.contains("SHA-256"));
            let _ = MappedWritableFile::try_map_fd(target_raw, 0);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
