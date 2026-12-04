//! Verified payload streaming, Zstd/LZ4/none decompression, dictionary SHA-256 checking,
//! and cgroup extraction budget enforcement.

use alloc::vec;
use alloc::vec::Vec;
use core::cmp;
use core::hash::Hasher as _;

use lz4_flex::block::{decompress_into, decompress_into_with_dict};
use microfat_stub_core::cgroup::{
    extraction_memory, zstd_decoder_memory, DEFAULT_MIN_HEADROOM_BYTES,
    DEFAULT_ZSTD_MAX_DECODER_MEMORY, DEFAULT_ZSTD_MAX_WINDOW, DEFAULT_ZSTD_OVERHEAD_BYTES,
    UNLIMITED_CGROUP_V1_THRESHOLD,
};
use microfat_stub_core::codec_bounds::{
    lz4_block_max_size, LZ4F_LEGACY_MAGIC, LZ4F_MAGIC, LZ4_DECODER_ALLOWANCE, LZ4_DICT_MAX,
    LZ4_SKIPPABLE_BASE, LZ4_SKIPPABLE_MASK, MAX_ZSTD_WINDOW, MIN_ZSTD_WINDOW, NONE_COPY_ALLOWANCE,
    ZSTD_FALLBACK_ALLOWANCE, ZSTD_MAX_SKIPPABLE_FRAMES, ZSTD_SKIPPABLE_BASE, ZSTD_SKIPPABLE_MASK,
};
use microfat_stub_core::format::{Compression, DictMeta, FormatError, SelectedVariant};
use microfat_stub_core::format_v3::V3FormatError;
use twox_hash::XxHash32;
use zrip_core::dict::Dictionary as ZstdDictionary;
use zrip_core::error::DecompressError as ZstdDecompressError;
use zrip_core::frame::header::parse_frame_header;
use zrip_core::frame::ZSTD_MAGIC;
use zrip_decode::push::{PushDecoder as ZstdPushDecoder, Status as ZstdStatus};

use crate::cgroup_linux::CgroupLimits;
use crate::io::{
    pread_exact, pread_up_to, read_range, write_all_fd, ByteCow, MappedFile, MappedWritableFile,
};
use crate::sha256_hw::FastSha256;
use crate::telemetry::fatal;

pub const IO_BUF_SIZE: usize = 256 * 1024;

#[derive(Clone, Copy)]
pub struct DispatchVariant<'a> {
    pub level: &'a [u8],
    pub sha256: [u8; 32],
    pub uncompressed_size: u64,
}

impl<'a> From<&'a SelectedVariant<'a>> for DispatchVariant<'a> {
    fn from(v: &'a SelectedVariant<'a>) -> Self {
        Self {
            level: v.level,
            sha256: v.sha256,
            uncompressed_size: v.uncompressed_size,
        }
    }
}

pub fn v3_format_err_msg(err: V3FormatError) -> &'static str {
    match err {
        V3FormatError::TooSmall | V3FormatError::InvalidMagic => {
            "not a valid microfat fat binary (missing magic trailer; post-pack ELF rewriting such as strip or objcopy discards appended payloads — obtain or rebuild a complete artifact)"
        }
        V3FormatError::InvalidIndexOffset => "reading binary manifest: index offset beyond trailer",
        V3FormatError::InvalidIndexSize => {
            "reading binary manifest: index size does not match trailer boundary"
        }
        V3FormatError::IndexChecksumMismatch => {
            "reading binary manifest: index SHA-256 checksum mismatch"
        }
        V3FormatError::TruncatedIndex => "reading binary manifest: truncated binary index",
        V3FormatError::UnsupportedVersion => "reading binary manifest: unsupported format version",
        V3FormatError::InvalidFlags
        | V3FormatError::InvalidMachine
        | V3FormatError::InvalidHeader => "reading binary manifest: invalid Format v3 header",
        V3FormatError::InvalidDict => "reading binary manifest: invalid dictionary metadata",
        V3FormatError::ZeroBlocks
        | V3FormatError::TooManyBlocks
        | V3FormatError::InvalidBlockBounds => {
            "reading binary manifest: invalid Format v3 block pool"
        }
        V3FormatError::UnsupportedCodec => "unsupported compression codec",
        V3FormatError::ZeroVariants => "index contains zero variants",
        V3FormatError::TooManyVariants
        | V3FormatError::DuplicateVariant
        | V3FormatError::InvalidVariantBounds
        | V3FormatError::ExecRangeOutOfBounds => {
            "validating variant boundaries: invalid Format v3 variant bounds"
        }
        V3FormatError::ZeroExtents
        | V3FormatError::TooManyExtents
        | V3FormatError::InvalidExtent
        | V3FormatError::CoverageMismatch => {
            "validating variant boundaries: invalid Format v3 extent map"
        }
        V3FormatError::TrailingBytes => {
            "reading binary manifest: unexpected trailing bytes in index"
        }
        V3FormatError::ArchMismatch => "target architecture mismatch",
        V3FormatError::NoCompatibleVariant => {
            "no compatible microarchitecture variant found for host CPU"
        }
    }
}

pub fn format_err_msg(err: FormatError) -> &'static str {
    match err {
        FormatError::TooSmall | FormatError::InvalidMagic => {
            "not a valid microfat fat binary (missing magic trailer; post-pack ELF rewriting such as strip or objcopy discards appended payloads — obtain or rebuild a complete artifact)"
        }
        FormatError::InvalidIndexOffset => "reading binary manifest: index offset beyond trailer",
        FormatError::InvalidIndexSize => {
            "reading binary manifest: index size does not match trailer boundary"
        }
        FormatError::IndexChecksumMismatch => {
            "reading binary manifest: index SHA-256 checksum mismatch"
        }
        FormatError::TruncatedIndex => "reading binary manifest: truncated binary index",
        FormatError::UnsupportedVersion => "reading binary manifest: unsupported format version",
        FormatError::TrailingBytes => "reading binary manifest: unexpected trailing bytes in index",
        FormatError::InvalidDict => "reading binary manifest: invalid dictionary metadata",
        FormatError::InvalidChecksum => "reading binary manifest: invalid SHA-256 digest string",
        FormatError::InvalidVariantBounds => "validating variant boundaries: invalid bounds",
        FormatError::OverlappingSegments => {
            "validating variant boundaries: variant payloads overlap or are unsorted"
        }
        FormatError::UnsupportedCompression => "unsupported compression codec",
        FormatError::ZeroVariants => "index contains zero variants",
        FormatError::ArchMismatch => "target architecture mismatch",
        FormatError::NoCompatibleVariant => {
            "no compatible microarchitecture variant found for host CPU"
        }
    }
}

pub(crate) fn hash_fd_stream_pread(
    fd: libc::c_int,
    expected_size: u64,
) -> Result<[u8; 32], &'static str> {
    let mut hasher = FastSha256::new();
    let mut buf = vec![0u8; IO_BUF_SIZE];
    let mut total = 0u64;
    while total < expected_size {
        let take = cmp::min(buf.len() as u64, expected_size - total) as usize;
        let n = pread_up_to(fd, &mut buf[..take], total)
            .map_err(|_| "read error hashing cached descriptor")?;
        if n == 0 {
            return Err("cached entry truncated");
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    let mut extra = [0u8; 1];
    let extra_n = pread_up_to(fd, &mut extra, expected_size)
        .map_err(|_| "read error hashing cached descriptor")?;
    if extra_n > 0 {
        return Err("cached entry exceeds expected size");
    }
    Ok(hasher.finalize())
}

pub fn hash_fd_stream(fd: libc::c_int, expected_size: u64) -> Result<[u8; 32], &'static str> {
    if let Some(m) = MappedFile::try_map_fd(fd, expected_size) {
        return Ok(FastSha256::digest(m.as_slice()));
    }
    hash_fd_stream_pread(fd, expected_size)
}

pub fn try_load_verified_dict<'a>(
    fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    dict: Option<DictMeta>,
) -> Result<Option<ByteCow<'a>>, &'static str> {
    let Some(d) = dict else {
        return Ok(None);
    };
    let dict_len = usize::try_from(d.size).map_err(|_| "dictionary size overflow")?;
    let mut data_owned: Option<Vec<u8>> = None;
    let slice: &[u8] = if let Some(m) = mapped {
        if let Ok(start) = usize::try_from(d.offset) {
            if let Some(end) = start.checked_add(dict_len) {
                if let Some(s) = m.as_slice().get(start..end) {
                    s
                } else {
                    let mut buf = vec![0u8; dict_len];
                    pread_exact(fd, &mut buf, d.offset)
                        .map_err(|_| "failed reading shared dictionary")?;
                    data_owned.insert(buf).as_slice()
                }
            } else {
                let mut buf = vec![0u8; dict_len];
                pread_exact(fd, &mut buf, d.offset)
                    .map_err(|_| "failed reading shared dictionary")?;
                data_owned.insert(buf).as_slice()
            }
        } else {
            let mut buf = vec![0u8; dict_len];
            pread_exact(fd, &mut buf, d.offset).map_err(|_| "failed reading shared dictionary")?;
            data_owned.insert(buf).as_slice()
        }
    } else {
        let mut buf = vec![0u8; dict_len];
        pread_exact(fd, &mut buf, d.offset).map_err(|_| "failed reading shared dictionary")?;
        data_owned.insert(buf).as_slice()
    };
    if FastSha256::digest(slice) != d.sha256 {
        return Err("shared dictionary SHA-256 checksum mismatch");
    }
    Ok(Some(match data_owned {
        Some(v) => ByteCow::Owned(v),
        None => read_range(
            fd,
            mapped,
            d.offset,
            dict_len,
            "failed reading shared dictionary",
        ),
    }))
}

pub fn load_verified_dict<'a>(
    fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    dict: Option<DictMeta>,
) -> Option<ByteCow<'a>> {
    try_load_verified_dict(fd, mapped, dict).unwrap_or_else(|msg| fatal(msg))
}

fn mapped_variant_slice<'a>(
    mapped: Option<&'a MappedFile>,
    variant: &SelectedVariant<'_>,
) -> Option<&'a [u8]> {
    let m = mapped?;
    let start = usize::try_from(variant.offset).ok()?;
    let len = usize::try_from(variant.compressed_size).ok()?;
    let end = start.checked_add(len)?;
    m.as_slice().get(start..end)
}

fn zstd_err_msg(e: ZstdDecompressError) -> &'static str {
    match e {
        ZstdDecompressError::BadMagic => "zstd decompression failed: bad frame magic",
        ZstdDecompressError::BadFrameHeader => "zstd decompression failed: bad frame header",
        ZstdDecompressError::BadBlockHeader | ZstdDecompressError::BadBlockType => {
            "zstd decompression failed: bad block header"
        }
        ZstdDecompressError::CorruptLiterals | ZstdDecompressError::CorruptSequences => {
            "zstd decompression failed: corrupt block stream"
        }
        ZstdDecompressError::BlockTooLarge | ZstdDecompressError::WindowTooLarge { .. } => {
            "zstd decompression failed: window or block exceeds maximum"
        }
        ZstdDecompressError::InvalidOffset => "zstd decompression failed: invalid match offset",
        ZstdDecompressError::FrameSizeMismatch | ZstdDecompressError::OutputTooSmall => {
            "decompressed payload exceeds declared UncompressedSize"
        }
        ZstdDecompressError::BadFseTable
        | ZstdDecompressError::BadHuffmanWeights
        | ZstdDecompressError::BadHuffmanStream => {
            "zstd decompression failed: corrupt entropy table"
        }
        ZstdDecompressError::ChecksumMismatch { .. } => "zstd frame checksum mismatch",
        ZstdDecompressError::DictMismatch { .. }
        | ZstdDecompressError::DictRequired
        | ZstdDecompressError::InvalidDictionary => "zstd decompression failed: dictionary error",
        ZstdDecompressError::InputExhausted => "zstd decompression failed: truncated zstd frame",
        ZstdDecompressError::ExtraBytes => "zstd decompression failed: unexpected trailing bytes",
    }
}

fn parse_zstd_dict(dict_bytes: Option<&[u8]>) -> Result<Option<ZstdDictionary>, &'static str> {
    let Some(raw_dict) = dict_bytes else {
        return Ok(None);
    };
    ZstdDictionary::from_bytes(raw_dict)
        .map(Some)
        .map_err(|_| "invalid zstd dictionary")
}

pub fn make_zstd_push_decoder(
    dict_bytes: Option<&[u8]>,
    max_output: usize,
    max_window: u64,
) -> Result<ZstdPushDecoder, &'static str> {
    let eff_win = max_window.clamp(MIN_ZSTD_WINDOW, MAX_ZSTD_WINDOW);
    Ok(match parse_zstd_dict(dict_bytes)? {
        Some(dict) => ZstdPushDecoder::with_dict_and_limit(dict, max_output),
        None => ZstdPushDecoder::with_limit(max_output),
    }
    .max_window(eff_win))
}

pub fn decompress_zstd_slice_with_decoder(
    dec: &mut ZstdPushDecoder,
    src: &[u8],
    dst: &mut [u8],
    hasher: &mut FastSha256,
) -> Result<usize, &'static str> {
    dec.reset();
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let mut overflow_probe = [0u8; 1];
    loop {
        let probing = out_pos >= dst.len();
        let progress = if probing {
            let p = dec
                .decode(&src[in_pos..], &mut overflow_probe)
                .map_err(zstd_err_msg)?;
            if p.produced > 0 {
                return Err("decompressed payload exceeds declared UncompressedSize");
            }
            p
        } else {
            dec.decode(&src[in_pos..], &mut dst[out_pos..])
                .map_err(zstd_err_msg)?
        };
        in_pos += progress.consumed;
        if progress.produced > 0 {
            let end = out_pos + progress.produced;
            hasher.update(&dst[out_pos..end]);
            out_pos = end;
        }
        match progress.status {
            ZstdStatus::NeedsOutput => {
                if probing || dec.has_pending_output() {
                    return Err("decompressed payload exceeds declared UncompressedSize");
                }
            }
            ZstdStatus::NeedsInput => {
                if in_pos >= src.len() || (progress.consumed == 0 && progress.produced == 0) {
                    dec.finish().map_err(zstd_err_msg)?;
                    return Ok(out_pos);
                }
            }
            ZstdStatus::Finished => {
                if in_pos >= src.len() {
                    dec.finish().map_err(zstd_err_msg)?;
                    return Ok(out_pos);
                }
            }
        }
    }
}

pub fn decompress_zstd_slice(
    src: &[u8],
    dst: &mut [u8],
    dict_bytes: Option<&[u8]>,
    max_window: u64,
    hasher: &mut FastSha256,
) -> Result<usize, &'static str> {
    let mut dec = make_zstd_push_decoder(dict_bytes, dst.len(), max_window)?;
    decompress_zstd_slice_with_decoder(&mut dec, src, dst, hasher)
}

fn lz4_copy_from_slice_to_dst(
    chunk: &[u8],
    dst: &mut [u8],
    out_pos: &mut usize,
    content_hasher: Option<&mut XxHash32>,
    sha_hasher: &mut FastSha256,
) -> Result<(), &'static str> {
    let end = out_pos
        .checked_add(chunk.len())
        .filter(|&e| e <= dst.len())
        .ok_or("decompressed payload exceeds declared UncompressedSize")?;
    dst[*out_pos..end].copy_from_slice(chunk);
    sha_hasher.update(chunk);
    if let Some(ch) = content_hasher {
        ch.write(chunk);
    }
    *out_pos = end;
    Ok(())
}

pub fn decompress_lz4_slice(
    src: &[u8],
    dst: &mut [u8],
    sha_hasher: &mut FastSha256,
) -> Result<usize, &'static str> {
    let mut pos = 0usize;
    let mut out_pos = 0usize;

    while pos < src.len() {
        if src.len() - pos < 4 {
            return Err("lz4 decompression failed: truncated lz4 frame magic");
        }
        let magic = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
        pos += 4;

        if (magic & LZ4_SKIPPABLE_MASK) == LZ4_SKIPPABLE_BASE {
            if src.len() - pos < 4 {
                return Err("lz4 decompression failed: truncated skippable frame size");
            }
            let skip_len =
                u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]) as usize;
            pos += 4;
            if src.len() - pos < skip_len {
                return Err("lz4 decompression failed: truncated skippable frame payload");
            }
            pos += skip_len;
            continue;
        }

        if magic == LZ4F_LEGACY_MAGIC {
            const LEGACY_MAX_BLOCK: usize = 8 * 1024 * 1024;
            while pos < src.len() {
                if src.len() - pos < 4 {
                    return Err("lz4 decompression failed: truncated legacy block header");
                }
                let raw_size =
                    u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]])
                        as usize;
                pos += 4;
                if src.len() - pos < raw_size {
                    return Err("lz4 decompression failed: truncated legacy block payload");
                }
                let cap_end = cmp::min(dst.len(), out_pos.saturating_add(LEGACY_MAX_BLOCK));
                let n = decompress_into(&src[pos..pos + raw_size], &mut dst[out_pos..cap_end])
                    .map_err(|_| "lz4 legacy block decompression failed")?;
                pos += raw_size;
                sha_hasher.update(&dst[out_pos..out_pos + n]);
                out_pos += n;
            }
            continue;
        }

        if magic != LZ4F_MAGIC {
            return Err("lz4 decompression failed: invalid frame magic");
        }
        if src.len() - pos < 3 {
            return Err("lz4 decompression failed: truncated frame descriptor");
        }

        let desc_start = pos;
        let flg = src[pos];
        let bd = src[pos + 1];
        pos += 2;

        if (flg & 0b1100_0000) != 0b0100_0000 || (flg & 0b0000_0010) != 0 {
            return Err("lz4 decompression failed: unsupported frame flags");
        }
        let block_indep = (flg & 0b0010_0000) != 0;
        let block_checksum = (flg & 0b0001_0000) != 0;
        let has_content_size = (flg & 0b0000_1000) != 0;
        let has_content_checksum = (flg & 0b0000_0100) != 0;
        let has_dict_id = (flg & 0b0000_0001) != 0;

        let block_max = lz4_block_max_size(bd)?;

        let expected_content_size = if has_content_size {
            if src.len() - pos < 8 {
                return Err("lz4 decompression failed: truncated content size");
            }
            let sz = u64::from_le_bytes(src[pos..pos + 8].try_into().unwrap());
            pos += 8;
            Some(sz)
        } else {
            None
        };
        if has_dict_id {
            if src.len() - pos < 4 {
                return Err("lz4 decompression failed: truncated dictionary id");
            }
            return Err("lz4 decompression failed: dictionary id unsupported");
        }

        if src.len() - pos < 1 {
            return Err("lz4 decompression failed: truncated header checksum");
        }
        let hdr_cksum_got = src[pos];
        let hdr_cksum_exp = ((XxHash32::oneshot(0, &src[desc_start..pos]) >> 8) & 0xff) as u8;
        if hdr_cksum_got != hdr_cksum_exp {
            return Err("lz4 frame header checksum mismatch");
        }
        pos += 1;

        let mut frame_written = 0u64;
        let frame_out_start = out_pos;
        let mut content_hasher = if has_content_checksum {
            Some(XxHash32::with_seed(0))
        } else {
            None
        };

        loop {
            if src.len() - pos < 4 {
                return Err("lz4 decompression failed: truncated block header");
            }
            let block_hdr =
                u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
            pos += 4;
            if block_hdr == 0 {
                break;
            }
            let is_uncompressed = (block_hdr & 0x8000_0000) != 0;
            let blk_len = (block_hdr & 0x7FFF_FFFF) as usize;
            if blk_len > block_max || src.len() - pos < blk_len {
                return Err("lz4 decompression failed: block size invalid or truncated");
            }
            let blk_data = &src[pos..pos + blk_len];
            pos += blk_len;

            if block_checksum {
                if src.len() - pos < 4 {
                    return Err("lz4 decompression failed: truncated block checksum");
                }
                let exp = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
                pos += 4;
                if XxHash32::oneshot(0, blk_data) != exp {
                    return Err("lz4 block checksum mismatch");
                }
            }

            if is_uncompressed {
                lz4_copy_from_slice_to_dst(
                    blk_data,
                    dst,
                    &mut out_pos,
                    content_hasher.as_mut(),
                    sha_hasher,
                )?;
                frame_written = frame_written.saturating_add(blk_data.len() as u64);
            } else {
                let cap_end = cmp::min(dst.len(), out_pos.saturating_add(block_max));
                let dec_res = if block_indep {
                    decompress_into(blk_data, &mut dst[out_pos..cap_end])
                } else {
                    let (prefix, tail) = dst.split_at_mut(out_pos);
                    let tail_len = cmp::min(tail.len(), block_max);
                    let dict_start =
                        cmp::max(frame_out_start, out_pos.saturating_sub(LZ4_DICT_MAX));
                    let ext_dict = &prefix[dict_start..out_pos];
                    decompress_into_with_dict(blk_data, &mut tail[..tail_len], ext_dict)
                };
                let n = dec_res.map_err(|_| "lz4 block decompression failed")?;
                let emitted = &dst[out_pos..out_pos + n];
                sha_hasher.update(emitted);
                if let Some(ch) = content_hasher.as_mut() {
                    ch.write(emitted);
                }
                out_pos += n;
                frame_written = frame_written.saturating_add(n as u64);
            }
        }

        if let Some(expected_sz) = expected_content_size {
            if frame_written != expected_sz {
                return Err("lz4 decompression failed: frame content size mismatch");
            }
        }
        if let Some(ch) = content_hasher {
            if src.len() - pos < 4 {
                return Err("lz4 decompression failed: truncated content checksum");
            }
            let exp = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
            pos += 4;
            if ch.finish_32() != exp {
                return Err("lz4 frame content checksum mismatch");
            }
        }
    }

    Ok(out_pos)
}

fn read_variant_bytes(
    fd: libc::c_int,
    variant: &SelectedVariant<'_>,
) -> Result<Vec<u8>, &'static str> {
    let comp_len = usize::try_from(variant.compressed_size)
        .map_err(|_| "compressed variant size overflows usize")?;
    let mut buf = vec![0u8; comp_len];
    pread_exact(fd, &mut buf, variant.offset).map_err(|_| "failed reading compressed payload")?;
    Ok(buf)
}

fn target_write_err_msg(errno: i32) -> &'static str {
    match errno {
        libc::ENOSPC => {
            "short or failed write to target descriptor: no space left on device (ENOSPC)"
        }
        libc::EROFS => "short or failed write to target descriptor: read-only file system (EROFS)",
        _ => "short or failed write to target descriptor",
    }
}

fn write_verified_chunk(
    target_fd: libc::c_int,
    data: &[u8],
    written: &mut u64,
    expected_size: u64,
    sha_hasher: &mut FastSha256,
) -> Result<(), &'static str> {
    let next = written
        .checked_add(data.len() as u64)
        .filter(|&w| w <= expected_size)
        .ok_or("decompressed payload exceeds declared UncompressedSize")?;
    write_all_fd(target_fd, data).map_err(target_write_err_msg)?;
    sha_hasher.update(data);
    *written = next;
    Ok(())
}

fn decompress_zstd_streaming_fd(
    src_fd: libc::c_int,
    variant: &SelectedVariant<'_>,
    dict_bytes: Option<&[u8]>,
    max_window: u64,
    target_fd: libc::c_int,
    sha_hasher: &mut FastSha256,
) -> Result<u64, &'static str> {
    let eff_win = max_window.clamp(MIN_ZSTD_WINDOW, MAX_ZSTD_WINDOW);
    let max_out = usize::try_from(variant.uncompressed_size).unwrap_or(usize::MAX);
    let mut dec = match parse_zstd_dict(dict_bytes)? {
        Some(dict) => ZstdPushDecoder::with_dict_and_limit(dict, max_out),
        None => ZstdPushDecoder::with_limit(max_out),
    }
    .max_window(eff_win);

    let mut in_buf = vec![0u8; IO_BUF_SIZE];
    let mut out_buf = vec![0u8; IO_BUF_SIZE];
    let mut remaining = variant.compressed_size;
    let mut offset = variant.offset;
    let mut written = 0u64;

    loop {
        if remaining == 0 {
            loop {
                let p = dec.decode(&[], &mut out_buf).map_err(zstd_err_msg)?;
                if p.produced > 0 {
                    write_verified_chunk(
                        target_fd,
                        &out_buf[..p.produced],
                        &mut written,
                        variant.uncompressed_size,
                        sha_hasher,
                    )?;
                }
                if p.status != ZstdStatus::NeedsOutput {
                    break;
                }
            }
            dec.finish().map_err(zstd_err_msg)?;
            return Ok(written);
        }

        let to_read = cmp::min(in_buf.len() as u64, remaining) as usize;
        pread_exact(src_fd, &mut in_buf[..to_read], offset)
            .map_err(|_| "failed reading zstd payload chunk")?;
        offset = offset.saturating_add(to_read as u64);
        remaining -= to_read as u64;

        let mut in_pos = 0usize;
        loop {
            let p = dec
                .decode(&in_buf[in_pos..to_read], &mut out_buf)
                .map_err(zstd_err_msg)?;
            in_pos += p.consumed;
            if p.produced > 0 {
                write_verified_chunk(
                    target_fd,
                    &out_buf[..p.produced],
                    &mut written,
                    variant.uncompressed_size,
                    sha_hasher,
                )?;
            }
            match p.status {
                ZstdStatus::NeedsOutput => continue,
                ZstdStatus::NeedsInput | ZstdStatus::Finished => {
                    if in_pos >= to_read {
                        break;
                    }
                    if p.consumed == 0 && p.produced == 0 {
                        return Err("zstd decompression stalled");
                    }
                }
            }
        }
    }
}

pub fn extract_variant_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &SelectedVariant<'_>,
    dict_bytes: Option<&[u8]>,
    zstd_max_window: u64,
    target_fd: libc::c_int,
) -> Result<(), &'static str> {
    extract_variant_to_fd_with_mmap(
        src_fd,
        mapped,
        variant,
        dict_bytes,
        zstd_max_window,
        target_fd,
        true,
    )
}

pub fn extract_variant_to_fd_with_mmap(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &SelectedVariant<'_>,
    dict_bytes: Option<&[u8]>,
    zstd_max_window: u64,
    target_fd: libc::c_int,
    allow_mmap_dst: bool,
) -> Result<(), &'static str> {
    let mapped_slice = mapped_variant_slice(mapped, variant);

    // Zero-copy mmap fast path: decode & hash in L1/L2 cache with zero write() syscalls.
    if allow_mmap_dst {
        if let Some(mut dst_map) =
            MappedWritableFile::try_map_fd(target_fd, variant.uncompressed_size)
        {
            let mut sha_hasher = FastSha256::new();
            let dst = dst_map.as_mut_slice();
            let written = match (variant.compression, mapped_slice) {
                (Compression::None, Some(src)) => {
                    if src.len() != dst.len() {
                        return Err("uncompressed payload size mismatch");
                    }
                    for (in_chunk, out_chunk) in
                        src.chunks(IO_BUF_SIZE).zip(dst.chunks_mut(IO_BUF_SIZE))
                    {
                        out_chunk.copy_from_slice(in_chunk);
                        sha_hasher.update(in_chunk);
                    }
                    dst.len()
                }
                (Compression::None, None) => {
                    pread_exact(src_fd, dst, variant.offset)
                        .map_err(|_| "failed reading uncompressed payload")?;
                    for chunk in dst.chunks(IO_BUF_SIZE) {
                        sha_hasher.update(chunk);
                    }
                    dst.len()
                }
                (Compression::Lz4, Some(src)) => decompress_lz4_slice(src, dst, &mut sha_hasher)?,
                (Compression::Lz4, None) => {
                    let raw = read_variant_bytes(src_fd, variant)?;
                    decompress_lz4_slice(&raw, dst, &mut sha_hasher)?
                }
                (Compression::Zstd, Some(src)) => {
                    decompress_zstd_slice(src, dst, dict_bytes, zstd_max_window, &mut sha_hasher)?
                }
                (Compression::Zstd, None) => {
                    let raw = read_variant_bytes(src_fd, variant)?;
                    decompress_zstd_slice(&raw, dst, dict_bytes, zstd_max_window, &mut sha_hasher)?
                }
            };
            // CRITICAL: unmap writable `MAP_SHARED` view BEFORE caller applies `F_SEAL_WRITE`.
            drop(dst_map);

            if written as u64 != variant.uncompressed_size {
                return Err("decompressed payload byte count mismatch");
            }
            if sha_hasher.finalize() != variant.sha256 {
                return Err("decompressed payload SHA-256 checksum mismatch");
            }
            return Ok(());
        }
    }

    let mut sha_hasher = FastSha256::new();
    let written = match variant.compression {
        Compression::None => {
            if let Some(src) = mapped_slice {
                let mut w = 0u64;
                write_verified_chunk(
                    target_fd,
                    src,
                    &mut w,
                    variant.uncompressed_size,
                    &mut sha_hasher,
                )?;
                w
            } else {
                let mut buf = vec![0u8; IO_BUF_SIZE];
                let mut rem = variant.compressed_size;
                let mut off = variant.offset;
                let mut w = 0u64;
                while rem > 0 {
                    let take = cmp::min(buf.len() as u64, rem) as usize;
                    pread_exact(src_fd, &mut buf[..take], off)
                        .map_err(|_| "failed reading payload")?;
                    write_verified_chunk(
                        target_fd,
                        &buf[..take],
                        &mut w,
                        variant.uncompressed_size,
                        &mut sha_hasher,
                    )?;
                    off = off.saturating_add(take as u64);
                    rem -= take as u64;
                }
                w
            }
        }
        Compression::Zstd => decompress_zstd_streaming_fd(
            src_fd,
            variant,
            dict_bytes,
            zstd_max_window,
            target_fd,
            &mut sha_hasher,
        )?,
        Compression::Lz4 => {
            let uncomp_len = usize::try_from(variant.uncompressed_size)
                .map_err(|_| "uncompressed size overflows usize")?;
            let mut full_dst = vec![0u8; uncomp_len];
            let n = match mapped_slice {
                Some(src) => decompress_lz4_slice(src, &mut full_dst, &mut sha_hasher)?,
                None => {
                    let raw = read_variant_bytes(src_fd, variant)?;
                    decompress_lz4_slice(&raw, &mut full_dst, &mut sha_hasher)?
                }
            };
            write_all_fd(target_fd, &full_dst[..n]).map_err(|errno| match errno {
                libc::ENOSPC => {
                    "failed writing decompressed lz4 payload: no space left on device (ENOSPC)"
                }
                libc::EROFS => {
                    "failed writing decompressed lz4 payload: read-only file system (EROFS)"
                }
                _ => "failed writing decompressed lz4 payload",
            })?;
            n as u64
        }
    };

    if written != variant.uncompressed_size {
        return Err("decompressed payload byte count mismatch");
    }
    if sha_hasher.finalize() != variant.sha256 {
        return Err("decompressed payload SHA-256 checksum mismatch");
    }
    Ok(())
}

pub fn inspect_zstd_frame_window_at(
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    start_off: u64,
    comp_size: u64,
) -> Result<Option<u64>, &'static str> {
    let mut cur_off = start_off;
    let mut remaining = comp_size;
    let mut prefix_buf = [0u8; 18];

    for _ in 0..=ZSTD_MAX_SKIPPABLE_FRAMES {
        if remaining < 4 {
            return Ok(None);
        }
        let slice: &[u8] = if let Some(m) = mapped {
            let Some(start) = usize::try_from(cur_off).ok() else {
                return Ok(None);
            };
            let take = cmp::min(remaining as usize, prefix_buf.len());
            let Some(end) = start.checked_add(take) else {
                return Ok(None);
            };
            let Some(s) = m.as_slice().get(start..end) else {
                return Ok(None);
            };
            s
        } else {
            let to_read = cmp::min(remaining as usize, prefix_buf.len());
            let n = pread_up_to(self_fd, &mut prefix_buf[..to_read], cur_off)
                .map_err(|_| "cannot read zstd frame header for budget check")?;
            &prefix_buf[..n]
        };

        if slice.len() < 4 {
            return Ok(None);
        }
        let magic = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
        if (magic & ZSTD_SKIPPABLE_MASK) == ZSTD_SKIPPABLE_BASE {
            if slice.len() < 8 {
                return Ok(None);
            }
            let skip_len = u32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]) as u64;
            let skip_total = 8u64.saturating_add(skip_len);
            if skip_total > remaining {
                return Ok(None);
            }
            cur_off = cur_off.saturating_add(skip_total);
            remaining -= skip_total;
            continue;
        }

        if magic != ZSTD_MAGIC {
            return Ok(None);
        }

        match parse_frame_header(slice) {
            Ok(hdr) => {
                if hdr.window_size > MAX_ZSTD_WINDOW {
                    return Err("zstd frame window exceeds maximum allowed size");
                }
                let raw_win = if hdr.window_size == 0 {
                    hdr.frame_content_size.unwrap_or(MIN_ZSTD_WINDOW)
                } else {
                    hdr.window_size
                };
                if raw_win > MAX_ZSTD_WINDOW {
                    return Err("zstd frame window exceeds maximum allowed size");
                }
                return Ok(Some(raw_win.max(MIN_ZSTD_WINDOW)));
            }
            Err(ZstdDecompressError::WindowTooLarge { .. }) => {
                return Err("zstd frame window exceeds maximum allowed size");
            }
            Err(_) => return Ok(None),
        }
    }

    Ok(None)
}

pub fn inspect_zstd_frame_window(
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &SelectedVariant<'_>,
) -> Result<Option<u64>, &'static str> {
    inspect_zstd_frame_window_at(self_fd, mapped, variant.offset, variant.compressed_size)
}

pub fn check_extraction_budget(
    limits: Option<CgroupLimits>,
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &SelectedVariant<'_>,
    dict: Option<DictMeta>,
    for_memfd: bool,
) -> Result<u64, &'static str> {
    let payload_i64 =
        i64::try_from(variant.uncompressed_size).map_err(|_| "payload size overflows i64")?;
    let dict_i64 = match dict {
        Some(d) => i64::try_from(d.size).map_err(|_| "dictionary size overflows i64")?,
        None => 0,
    };

    let (decoder_i64, zstd_max_window) = match variant.compression {
        Compression::None => (NONE_COPY_ALLOWANCE, MAX_ZSTD_WINDOW),
        Compression::Lz4 => (LZ4_DECODER_ALLOWANCE, MAX_ZSTD_WINDOW),
        Compression::Zstd => match inspect_zstd_frame_window(self_fd, mapped, variant)? {
            Some(win) => {
                let win_i64 = i64::try_from(win)
                    .map_err(|_| "zstd frame window exceeds maximum allowed size")?;
                let mem = zstd_decoder_memory(
                    win_i64,
                    DEFAULT_ZSTD_MAX_WINDOW,
                    DEFAULT_ZSTD_OVERHEAD_BYTES,
                    DEFAULT_ZSTD_MAX_DECODER_MEMORY,
                )
                .ok_or("zstd frame window exceeds maximum allowed size")?;
                (mem, win)
            }
            None => (ZSTD_FALLBACK_ALLOWANCE, MAX_ZSTD_WINDOW),
        },
    };

    let Some(lim) = limits else {
        return Ok(zstd_max_window);
    };
    let Some(ceiling) = lim.extraction_ceiling(for_memfd) else {
        return Ok(zstd_max_window);
    };
    if ceiling >= UNLIMITED_CGROUP_V1_THRESHOLD {
        return Ok(zstd_max_window);
    }

    let estimate = extraction_memory(
        payload_i64,
        dict_i64,
        decoder_i64,
        DEFAULT_MIN_HEADROOM_BYTES,
    )
    .ok_or("extraction memory budget overflow")?;
    if estimate > ceiling {
        if for_memfd
            && lim.live_memfd_tightened()
            && lim.effective_memory_limit.is_some_and(|e| estimate <= e)
        {
            return Err("estimated extraction memory exceeds live cgroup headroom");
        }
        return Err("estimated extraction memory exceeds cgroup ceiling");
    }
    Ok(zstd_max_window)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::{bytes_to_cstr, open_nul_readonly};
    use std::fs::{self, Permissions};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("microfat-ext-{label}-{}-{nanos}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn build_lz4_test_frame(
        payload: &[u8],
        indep: bool,
        content_cksum: bool,
        block_cksum: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&LZ4F_MAGIC.to_le_bytes());
        let mut flg = 0b0100_1000u8;
        if indep {
            flg |= 0b0010_0000;
        }
        if block_cksum {
            flg |= 0b0001_0000;
        }
        if content_cksum {
            flg |= 0b0000_0100;
        }
        let bd = 0x40u8;
        out.push(flg);
        out.push(bd);
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        let h_ck = ((XxHash32::oneshot(0, &out[4..]) >> 8) & 0xff) as u8;
        out.push(h_ck);

        for chunk in payload.chunks(32 * 1024) {
            let hdr = (chunk.len() as u32) | 0x8000_0000;
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(chunk);
            if block_cksum {
                out.extend_from_slice(&XxHash32::oneshot(0, chunk).to_le_bytes());
            }
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        if content_cksum {
            out.extend_from_slice(&XxHash32::oneshot(0, payload).to_le_bytes());
        }
        out
    }

    #[test]
    fn lz4_slice_and_zstd_window_inspection_verification() {
        let payload = b"hello microfat lz4 zero copy decoder!".repeat(2500);
        let frame = build_lz4_test_frame(&payload, true, true, true);
        let mut dst = vec![0u8; payload.len()];
        let mut h = FastSha256::new();
        let n = decompress_lz4_slice(&frame, &mut dst, &mut h).unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(dst, payload);
        assert_eq!(h.finalize(), FastSha256::digest(&payload));

        let mut bad = frame.clone();
        *bad.last_mut().unwrap() ^= 0x55;
        assert!(decompress_lz4_slice(&bad, &mut dst, &mut FastSha256::new()).is_err());

        let mut small_dst = vec![0u8; payload.len() - 1];
        assert!(decompress_lz4_slice(&frame, &mut small_dst, &mut FastSha256::new()).is_err());

        let dir = make_temp_dir("zstd-win");
        let mut crafted = Vec::new();
        crafted.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        crafted.extend_from_slice(&4u32.to_le_bytes());
        crafted.extend_from_slice(b"skip");
        crafted.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x90, 0x00, 0x00, 0x00]);
        let p = dir.join("z.bin");
        fs::write(&p, &crafted).unwrap();
        let pc = bytes_to_cstr(p.as_os_str().as_bytes()).unwrap();
        let pfd = open_nul_readonly(&pc).unwrap();
        let var = SelectedVariant {
            level: b"v1",
            offset: 0,
            compressed_size: crafted.len() as u64,
            uncompressed_size: 16,
            sha256: [0; 32],
            compression: Compression::Zstd,
            rank: 1,
        };
        assert!(inspect_zstd_frame_window(pfd.as_raw_fd(), None, &var).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zstd_slice_handles_trailing_empty_final_block_into_exact_dst() {
        let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x10];
        let blk1 = [0xAAu8; 16];
        let hdr1: u32 = (blk1.len() as u32) << 3;
        frame.extend_from_slice(&hdr1.to_le_bytes()[..3]);
        frame.extend_from_slice(&blk1);
        // Trailing 0-byte last raw block (`last=1, type=Raw, size=0`).
        frame.extend_from_slice(&1u32.to_le_bytes()[..3]);

        let mut dst = vec![0u8; blk1.len()];
        let mut h = FastSha256::new();
        let n = decompress_zstd_slice(&frame, &mut dst, None, MAX_ZSTD_WINDOW, &mut h).unwrap();
        assert_eq!(n, blk1.len());
        assert_eq!(dst, blk1);
        assert_eq!(h.finalize(), FastSha256::digest(&blk1));

        // Empty 0-byte Zstd frame into 0-byte dst.
        let empty_frame = [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x01, 0x00, 0x00];
        let mut empty_dst = Vec::new();
        let n_empty = decompress_zstd_slice(
            &empty_frame,
            &mut empty_dst,
            None,
            MAX_ZSTD_WINDOW,
            &mut FastSha256::new(),
        )
        .unwrap();
        assert_eq!(n_empty, 0);

        // Non-empty trailing block beyond exact dst size must still fail closed.
        let mut over = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00];
        over.extend_from_slice(&hdr1.to_le_bytes()[..3]);
        over.extend_from_slice(&blk1);
        let hdr2: u32 = 1 | (1 << 3);
        over.extend_from_slice(&hdr2.to_le_bytes()[..3]);
        over.push(0x55);
        let mut exact_dst = vec![0u8; blk1.len()];
        let err = decompress_zstd_slice(
            &over,
            &mut exact_dst,
            None,
            MAX_ZSTD_WINDOW,
            &mut FastSha256::new(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            "decompressed payload exceeds declared UncompressedSize"
        );
    }

    #[test]
    fn zstd_error_messages_preserve_runtime_qualification_classification() {
        let cases = [
            ZstdDecompressError::BadMagic,
            ZstdDecompressError::BadFrameHeader,
            ZstdDecompressError::BadBlockHeader,
            ZstdDecompressError::BadBlockType,
            ZstdDecompressError::CorruptLiterals,
            ZstdDecompressError::CorruptSequences,
            ZstdDecompressError::BlockTooLarge,
            ZstdDecompressError::WindowTooLarge {
                requested: 1,
                max: 0,
            },
            ZstdDecompressError::InvalidOffset,
            ZstdDecompressError::FrameSizeMismatch,
            ZstdDecompressError::OutputTooSmall,
            ZstdDecompressError::BadFseTable,
            ZstdDecompressError::BadHuffmanWeights,
            ZstdDecompressError::BadHuffmanStream,
            ZstdDecompressError::ChecksumMismatch {
                expected: 1,
                got: 2,
            },
            ZstdDecompressError::DictMismatch {
                expected: 1,
                got: 2,
            },
            ZstdDecompressError::DictRequired,
            ZstdDecompressError::InvalidDictionary,
            ZstdDecompressError::InputExhausted,
            ZstdDecompressError::ExtraBytes,
        ];
        for err in cases {
            let msg = zstd_err_msg(err).to_ascii_lowercase();
            assert!(
                msg.contains("corrupt") || msg.contains("checksum") || msg.contains("decompress"),
                "unexpected zstd error message without classification keyword: {msg}"
            );
        }
    }

    #[test]
    fn check_extraction_budget_enforces_live_memfd_headroom_only_on_memfd_path() {
        const MB: u64 = 1024 * 1024;
        let variant = SelectedVariant {
            level: b"v3",
            offset: 0,
            compressed_size: 1024,
            uncompressed_size: 40 * MB,
            sha256: [0; 32],
            compression: Compression::Lz4,
            rank: 3,
        };
        let limits = CgroupLimits {
            version: 2,
            memory_limit: Some((150 * MB) as i64),
            memory_high: None,
            effective_memory_limit: Some((150 * MB) as i64),
            live_memfd_ceiling: Some((100 * MB) as i64),
            quota_us: 200_000,
            period_us: 100_000,
        };
        let err = check_extraction_budget(Some(limits), -1, None, &variant, None, true)
            .expect_err("tightened live headroom must reject cold memfd extraction");
        assert_eq!(
            err,
            "estimated extraction memory exceeds live cgroup headroom"
        );
        assert!(
            check_extraction_budget(Some(limits), -1, None, &variant, None, false).is_ok(),
            "cache materialization keeps static effective ceiling"
        );
    }

    #[test]
    fn hash_fd_stream_pread_ignores_file_offset_and_checks_bounds() {
        let payload = b"positional-pread-hash-payload-0123456789";
        let expected_sha = FastSha256::digest(payload);

        // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
        let raw_fd =
            unsafe { libc::memfd_create(c"microfat-hash-pread-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_fd >= 0);
        let fd = crate::io::OwnedFd::from_raw(raw_fd);
        write_all_fd(fd.as_raw_fd(), payload).expect("write payload");
        // Cursor is now at EOF (`payload.len()`); positional `pread_up_to` must hash from offset 0.
        assert_eq!(
            hash_fd_stream_pread(fd.as_raw_fd(), payload.len() as u64),
            Ok(expected_sha)
        );
        assert_eq!(
            hash_fd_stream_pread(fd.as_raw_fd(), (payload.len() as u64) + 1),
            Err("cached entry truncated")
        );
        assert_eq!(
            hash_fd_stream_pread(fd.as_raw_fd(), (payload.len() as u64) - 1),
            Err("cached entry exceeds expected size")
        );

        // Empty fd (`expected_size == 0`) falls back from `try_map_fd` to `hash_fd_stream_pread`.
        // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
        let raw_empty =
            unsafe { libc::memfd_create(c"microfat-hash-empty-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_empty >= 0);
        let empty_fd = crate::io::OwnedFd::from_raw(raw_empty);
        assert_eq!(
            hash_fd_stream(empty_fd.as_raw_fd(), 0),
            Ok(FastSha256::digest(b""))
        );
        assert_eq!(
            hash_fd_stream(fd.as_raw_fd(), 0),
            Err("cached entry exceeds expected size")
        );
    }

    #[test]
    fn extract_variant_to_fd_with_mmap_disabled_writes_and_hashes_accurately() {
        let payload = b"no-mmap-dst-extraction-payload".repeat(16);
        let expected_sha = FastSha256::digest(&payload);

        // SAFETY: static NUL-terminated strings passed to `libc::memfd_create`.
        let raw_src =
            unsafe { libc::memfd_create(c"microfat-src-nommap".as_ptr(), libc::MFD_CLOEXEC) };
        let raw_dst =
            unsafe { libc::memfd_create(c"microfat-dst-nommap".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_src >= 0 && raw_dst >= 0);
        let src_fd = crate::io::OwnedFd::from_raw(raw_src);
        let dst_fd = crate::io::OwnedFd::from_raw(raw_dst);
        write_all_fd(src_fd.as_raw_fd(), &payload).expect("write src");

        let variant = SelectedVariant {
            level: b"v1",
            offset: 0,
            compressed_size: payload.len() as u64,
            uncompressed_size: payload.len() as u64,
            sha256: expected_sha,
            compression: Compression::None,
            rank: 1,
        };
        extract_variant_to_fd_with_mmap(
            src_fd.as_raw_fd(),
            None,
            &variant,
            None,
            MAX_ZSTD_WINDOW,
            dst_fd.as_raw_fd(),
            false,
        )
        .expect("extract without mmap dst");

        assert_eq!(
            hash_fd_stream_pread(dst_fd.as_raw_fd(), payload.len() as u64),
            Ok(expected_sha)
        );
    }
}
