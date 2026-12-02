//! Format v3 block-deduplicated EOF trailer and canonical binary index parser
//! conforming to `SPEC-0010`, `internal/format/v3_bounds.go`, and `formal/lean/Microfat/FormatV3.lean`.

use crate::format::{TrailerInfo, TRAILER_MAGIC, TRAILER_SIZE};
use crate::microarch::{
    amd64_level_str, parse_level_rank, should_replace_variant_with_policy, HostCaps,
    SelectionPolicy, TargetArch,
};
use crate::sha256::Sha256;

pub const INDEX_MAGIC_V3: &[u8; 4] = b"\x00\xFAM3";
pub const FORMAT_VERSION_3: u16 = 3;

pub const V3_MAX_INDEX_SIZE: u64 = 16 * 1024 * 1024;
pub const V3_MAX_DICTIONARY_SIZE: u64 = 1024 * 1024;
pub const V3_MAX_BLOCK_RAW_SIZE: u64 = 4 * 1024 * 1024;
pub const V3_MAX_PAYLOAD_SIZE: u64 = 1024 * 1024 * 1024;
pub const V3_MAX_BLOCKS: u64 = 65_536;
pub const V3_MAX_VARIANTS: usize = 32;
pub const V3_MAX_EXTENTS_PER_VARIANT: u32 = 65_536;

pub const V3_FLAG_HAS_DICT: u8 = 0x01;
pub const V3_VARIANT_FLAG_FILTERED: u8 = 0x01;
pub const V3_EXTENT_FLAG_FILTERED: u8 = 0x01;

pub const V3_MACHINE_NONE: u16 = 0;
pub const V3_MACHINE_X86_64: u16 = 62;
pub const V3_MACHINE_AARCH64: u16 = 183;

pub const V3_BLOCK_META_WIRE_SIZE: usize = 49;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum V3BlockCodec {
    None = 0,
    Zstd = 1,
    Lz4 = 2,
}

impl V3BlockCodec {
    #[inline]
    pub const fn from_byte(b: u8) -> Result<Self, V3FormatError> {
        match b {
            0 => Ok(Self::None),
            1 => Ok(Self::Zstd),
            2 => Ok(Self::Lz4),
            _ => Err(V3FormatError::UnsupportedCodec),
        }
    }

    #[inline]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Zstd => "zstd",
            Self::Lz4 => "lz4",
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum V3FormatError {
    TooSmall,
    InvalidMagic,
    InvalidIndexOffset,
    InvalidIndexSize,
    IndexChecksumMismatch,
    TruncatedIndex,
    UnsupportedVersion,
    InvalidFlags,
    InvalidMachine,
    InvalidHeader,
    InvalidDict,
    ZeroBlocks,
    TooManyBlocks,
    InvalidBlockBounds,
    UnsupportedCodec,
    ZeroVariants,
    TooManyVariants,
    DuplicateVariant,
    InvalidVariantBounds,
    ExecRangeOutOfBounds,
    ZeroExtents,
    TooManyExtents,
    InvalidExtent,
    CoverageMismatch,
    TrailingBytes,
    ArchMismatch,
    NoCompatibleVariant,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct V3DictMeta {
    pub offset: u64,
    pub size: u32,
    pub id: u32,
    pub sha256: [u8; 32],
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct V3BlockMeta {
    pub offset: u64,
    pub compressed_size: u32,
    pub raw_size: u32,
    pub codec: V3BlockCodec,
    pub sha256: [u8; 32],
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct V3Extent {
    pub block_idx: u32,
    pub variant_offset: u64,
    pub length: u32,
    pub filtered: bool,
    pub filter_base_pos: u32,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct V3ValidatedHeader<'a> {
    pub app_name: &'a [u8],
    pub target_os: &'a [u8],
    pub target_arch: &'a [u8],
    pub created_unix: i64,
    pub machine: u16,
    pub has_dict: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct V3SelectedVariant<'a> {
    pub level: &'a [u8],
    pub filtered: bool,
    pub uncompressed_size: u64,
    pub orig_sha256: [u8; 32],
    pub exec_range_count: u32,
    pub exec_ranges_bytes: &'a [u8],
    pub extent_count: u32,
    pub extents_bytes: &'a [u8],
    pub rank: u8,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct V3ParsedIndex<'a> {
    pub header: V3ValidatedHeader<'a>,
    pub dict: Option<V3DictMeta>,
    pub block_count: u32,
    pub block_pool_bytes: &'a [u8],
    pub variant_count: usize,
}

impl<'a> V3ParsedIndex<'a> {
    #[inline]
    pub fn block_meta(&self, block_idx: u32) -> Option<V3BlockMeta> {
        V3ValidatedIndex {
            header: self.header,
            dict: self.dict,
            block_count: self.block_count,
            block_pool_bytes: self.block_pool_bytes,
            selected: V3SelectedVariant {
                level: b"",
                filtered: false,
                uncompressed_size: 0,
                orig_sha256: [0u8; 32],
                exec_range_count: 0,
                exec_ranges_bytes: b"",
                extent_count: 0,
                extents_bytes: b"",
                rank: 0,
            },
            variant_count: self.variant_count,
        }
        .block_meta(block_idx)
    }

    #[inline]
    pub fn into_validated(self, selected: V3SelectedVariant<'a>) -> V3ValidatedIndex<'a> {
        V3ValidatedIndex {
            header: self.header,
            dict: self.dict,
            block_count: self.block_count,
            block_pool_bytes: self.block_pool_bytes,
            selected,
            variant_count: self.variant_count,
        }
    }
}

impl<'a> V3SelectedVariant<'a> {
    #[inline]
    pub fn extents(&self, machine: u16) -> V3ExtentIter<'a> {
        V3ExtentIter {
            cur: Cursor {
                data: self.extents_bytes,
                pos: 0,
            },
            remaining: self.extent_count,
            machine,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct V3ValidatedIndex<'a> {
    pub header: V3ValidatedHeader<'a>,
    pub dict: Option<V3DictMeta>,
    pub block_count: u32,
    pub block_pool_bytes: &'a [u8],
    pub selected: V3SelectedVariant<'a>,
    pub variant_count: usize,
}

impl<'a> V3ValidatedIndex<'a> {
    /// Decodes `block_idx` metadata in O(1) without heap allocation.
    #[inline]
    pub fn block_meta(&self, block_idx: u32) -> Option<V3BlockMeta> {
        if block_idx >= self.block_count {
            return None;
        }
        let start = (block_idx as usize).checked_mul(V3_BLOCK_META_WIRE_SIZE)?;
        let end = start.checked_add(V3_BLOCK_META_WIRE_SIZE)?;
        let raw = self.block_pool_bytes.get(start..end)?;
        decode_v3_block_slice(raw).ok()
    }
}

pub struct V3ExtentIter<'a> {
    cur: Cursor<'a>,
    remaining: u32,
    machine: u16,
}

impl Iterator for V3ExtentIter<'_> {
    type Item = Result<V3Extent, V3FormatError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        Some(decode_v3_extent(&mut self.cur, self.machine))
    }
}

/// Validates and decodes the fixed 56-byte EOF trailer for a Format v3 container (`<= 16 MiB` index).
pub fn parse_v3_trailer(
    file_size: u64,
    trailer: &[u8; TRAILER_SIZE],
) -> Result<TrailerInfo, V3FormatError> {
    if file_size < TRAILER_SIZE as u64 {
        return Err(V3FormatError::TooSmall);
    }
    if &trailer[48..56] != TRAILER_MAGIC {
        return Err(V3FormatError::InvalidMagic);
    }
    let index_offset = u64::from_le_bytes([
        trailer[0], trailer[1], trailer[2], trailer[3], trailer[4], trailer[5], trailer[6],
        trailer[7],
    ]);
    let index_size_u64 = u64::from_le_bytes([
        trailer[8],
        trailer[9],
        trailer[10],
        trailer[11],
        trailer[12],
        trailer[13],
        trailer[14],
        trailer[15],
    ]);
    if index_size_u64 == 0 || index_size_u64 > V3_MAX_INDEX_SIZE {
        return Err(V3FormatError::InvalidIndexSize);
    }
    let trailer_off = file_size - TRAILER_SIZE as u64;
    if index_offset >= trailer_off {
        return Err(V3FormatError::InvalidIndexOffset);
    }
    let end = index_offset
        .checked_add(index_size_u64)
        .ok_or(V3FormatError::InvalidIndexOffset)?;
    if end != trailer_off {
        return Err(V3FormatError::InvalidIndexOffset);
    }
    let index_size = <usize as core::convert::TryFrom<u64>>::try_from(index_size_u64)
        .map_err(|_| V3FormatError::InvalidIndexSize)?;
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&trailer[16..48]);
    Ok(TrailerInfo {
        index_offset,
        index_size,
        expected_index_sha256: hash,
    })
}

/// Validates Format v3 optional dictionary bounds against `[0, index_offset]` without overflow.
#[inline]
pub fn check_v3_dict_bounds(
    index_offset: u64,
    dict_offset: u64,
    dict_size: u32,
    has_dict: bool,
) -> Result<u64, V3FormatError> {
    if !has_dict {
        if dict_size != 0 {
            return Err(V3FormatError::InvalidDict);
        }
        return Ok(0);
    }
    let size_u64 = dict_size as u64;
    if size_u64 == 0 || size_u64 > V3_MAX_DICTIONARY_SIZE {
        return Err(V3FormatError::InvalidDict);
    }
    let end = dict_offset
        .checked_add(size_u64)
        .ok_or(V3FormatError::InvalidDict)?;
    if end > index_offset || dict_offset > i64::MAX as u64 || end > i64::MAX as u64 {
        return Err(V3FormatError::InvalidDict);
    }
    Ok(end)
}

/// Validates a single Format v3 block entry against codec enum, `none` size equality,
/// monotonic non-overlapping offsets `[min_start, index_offset]`, and `V3_MAX_BLOCK_RAW_SIZE`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn check_v3_block_bounds(
    index_offset: u64,
    min_start: u64,
    has_prev: bool,
    last_end: u64,
    offset: u64,
    compressed_size: u32,
    raw_size: u32,
    codec_byte: u8,
) -> Result<(u64, V3BlockCodec), V3FormatError> {
    if compressed_size == 0 || raw_size == 0 || (raw_size as u64) > V3_MAX_BLOCK_RAW_SIZE {
        return Err(V3FormatError::InvalidBlockBounds);
    }
    let codec = V3BlockCodec::from_byte(codec_byte)?;
    if codec == V3BlockCodec::None && compressed_size != raw_size {
        return Err(V3FormatError::UnsupportedCodec);
    }
    if offset < min_start || (has_prev && offset < last_end) {
        return Err(V3FormatError::InvalidBlockBounds);
    }
    let end = offset
        .checked_add(compressed_size as u64)
        .ok_or(V3FormatError::InvalidBlockBounds)?;
    if end > index_offset || end > i64::MAX as u64 {
        return Err(V3FormatError::InvalidBlockBounds);
    }
    Ok((end, codec))
}

/// Validates a single Format v3 extent step against its block pool entry, contiguous offset,
/// `V3_MAX_PAYLOAD_SIZE`, and filtered machine guard (`EM_X86_64` / `EM_AARCH64`).
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn check_v3_extent_step(
    block_idx: u32,
    block_count: u32,
    variant_offset: u64,
    expected_offset: u64,
    length: u32,
    block_raw_size: u32,
    uncompressed_size: u64,
    filtered: bool,
    machine: u16,
) -> Result<u64, V3FormatError> {
    if block_count == 0 || block_idx >= block_count {
        return Err(V3FormatError::InvalidExtent);
    }
    if block_raw_size == 0
        || (block_raw_size as u64) > V3_MAX_BLOCK_RAW_SIZE
        || length != block_raw_size
    {
        return Err(V3FormatError::InvalidExtent);
    }
    if uncompressed_size == 0 || uncompressed_size > V3_MAX_PAYLOAD_SIZE {
        return Err(V3FormatError::InvalidVariantBounds);
    }
    if variant_offset != expected_offset {
        return Err(V3FormatError::InvalidExtent);
    }
    let next = variant_offset
        .checked_add(length as u64)
        .ok_or(V3FormatError::InvalidExtent)?;
    if next > uncompressed_size || next > i64::MAX as u64 {
        return Err(V3FormatError::InvalidExtent);
    }
    if filtered && machine != V3_MACHINE_X86_64 && machine != V3_MACHINE_AARCH64 {
        return Err(V3FormatError::InvalidExtent);
    }
    Ok(next)
}

/// Validates final reconstructed byte coverage matches declared `uncompressed_size`.
#[inline]
pub fn check_v3_variant_coverage(
    final_offset: u64,
    uncompressed_size: u64,
    extent_count: u32,
) -> Result<(), V3FormatError> {
    if uncompressed_size == 0
        || uncompressed_size > V3_MAX_PAYLOAD_SIZE
        || extent_count == 0
        || extent_count > V3_MAX_EXTENTS_PER_VARIANT
        || final_offset != uncompressed_size
    {
        return Err(V3FormatError::CoverageMismatch);
    }
    Ok(())
}

/// Verifies Format v3 index SHA-256 against trailer digest and parses/selects optimal variant.
pub fn verify_and_select_v3<'a>(
    trailer: &TrailerInfo,
    index_bytes: &'a [u8],
    host: HostCaps,
    policy: &SelectionPolicy,
) -> Result<V3ValidatedIndex<'a>, V3FormatError> {
    if index_bytes.len() != trailer.index_size {
        return Err(V3FormatError::InvalidIndexSize);
    }
    if Sha256::digest(index_bytes) != trailer.expected_index_sha256 {
        return Err(V3FormatError::IndexChecksumMismatch);
    }
    parse_and_select_v3_index_with_policy(
        index_bytes,
        trailer.index_offset,
        host.expected_arch_bytes(),
        host,
        policy,
    )
}

#[derive(Copy, Clone)]
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], V3FormatError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(V3FormatError::TruncatedIndex)?;
        if end > self.data.len() {
            return Err(V3FormatError::TruncatedIndex);
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, V3FormatError> {
        Ok(self.take(1)?[0])
    }

    fn u16_le(&mut self) -> Result<u16, V3FormatError> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32_le(&mut self) -> Result<u32, V3FormatError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64_le(&mut self) -> Result<u64, V3FormatError> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn hash32(&mut self) -> Result<[u8; 32], V3FormatError> {
        let s = self.take(32)?;
        let mut h = [0u8; 32];
        h.copy_from_slice(s);
        Ok(h)
    }
}

fn decode_v3_block_slice(raw: &[u8]) -> Result<V3BlockMeta, V3FormatError> {
    let mut cur = Cursor { data: raw, pos: 0 };
    let offset = cur.u64_le()?;
    let compressed_size = cur.u32_le()?;
    let raw_size = cur.u32_le()?;
    let codec = V3BlockCodec::from_byte(cur.u8()?)?;
    let sha256 = cur.hash32()?;
    Ok(V3BlockMeta {
        offset,
        compressed_size,
        raw_size,
        codec,
        sha256,
    })
}

fn decode_v3_extent(cur: &mut Cursor<'_>, machine: u16) -> Result<V3Extent, V3FormatError> {
    let block_idx = cur.u32_le()?;
    let variant_offset = cur.u64_le()?;
    let length = cur.u32_le()?;
    let ext_flags = cur.u8()?;
    let (filtered, filter_base_pos) = match ext_flags {
        0 => (false, 0),
        V3_EXTENT_FLAG_FILTERED
            if machine == V3_MACHINE_X86_64 || machine == V3_MACHINE_AARCH64 =>
        {
            (true, cur.u32_le()?)
        }
        V3_EXTENT_FLAG_FILTERED => return Err(V3FormatError::InvalidExtent),
        _ => return Err(V3FormatError::InvalidFlags),
    };
    Ok(V3Extent {
        block_idx,
        variant_offset,
        length,
        filtered,
        filter_base_pos,
    })
}

fn parse_v3_index_internal<'a, F: FnMut(V3SelectedVariant<'a>)>(
    index_bytes: &'a [u8],
    index_offset: u64,
    expected_arch: Option<&[u8]>,
    mut on_variant: F,
) -> Result<V3ParsedIndex<'a>, V3FormatError> {
    let mut cur = Cursor {
        data: index_bytes,
        pos: 0,
    };

    if cur.take(4)? != INDEX_MAGIC_V3 {
        return Err(V3FormatError::InvalidMagic);
    }
    if cur.u16_le()? != FORMAT_VERSION_3 {
        return Err(V3FormatError::UnsupportedVersion);
    }

    let app_len = cur.u16_le()? as usize;
    let app_name = cur.take(app_len)?;
    let os_len = cur.u8()? as usize;
    if os_len == 0 {
        return Err(V3FormatError::InvalidHeader);
    }
    let target_os = cur.take(os_len)?;
    let arch_len = cur.u8()? as usize;
    if arch_len == 0 {
        return Err(V3FormatError::InvalidHeader);
    }
    let target_arch = cur.take(arch_len)?;
    if let Some(exp) = expected_arch {
        if target_arch != exp {
            return Err(V3FormatError::ArchMismatch);
        }
    }
    let created_unix = cur.u64_le()? as i64;
    let machine = cur.u16_le()?;
    if machine != V3_MACHINE_NONE && machine != V3_MACHINE_X86_64 && machine != V3_MACHINE_AARCH64 {
        return Err(V3FormatError::InvalidMachine);
    }
    let flags = cur.u8()?;
    if (flags & !V3_FLAG_HAS_DICT) != 0 {
        return Err(V3FormatError::InvalidFlags);
    }
    let has_dict = (flags & V3_FLAG_HAS_DICT) != 0;

    let (dict, min_block_start) = if has_dict {
        let offset = cur.u64_le()?;
        let size = cur.u32_le()?;
        let id = cur.u32_le()?;
        let sha256 = cur.hash32()?;
        let end = check_v3_dict_bounds(index_offset, offset, size, true)?;
        (
            Some(V3DictMeta {
                offset,
                size,
                id,
                sha256,
            }),
            end,
        )
    } else {
        (None, 0)
    };

    let block_count = cur.u32_le()?;
    if block_count == 0 {
        return Err(V3FormatError::ZeroBlocks);
    }
    if (block_count as u64) > V3_MAX_BLOCKS {
        return Err(V3FormatError::TooManyBlocks);
    }
    let pool_byte_len = (block_count as usize)
        .checked_mul(V3_BLOCK_META_WIRE_SIZE)
        .ok_or(V3FormatError::TooManyBlocks)?;
    let block_pool_bytes = cur.take(pool_byte_len)?;

    let mut last_end = min_block_start;
    for i in 0..(block_count as usize) {
        let entry = decode_v3_block_slice(
            &block_pool_bytes[i * V3_BLOCK_META_WIRE_SIZE..(i + 1) * V3_BLOCK_META_WIRE_SIZE],
        )?;
        let (next_end, _) = check_v3_block_bounds(
            index_offset,
            min_block_start,
            i > 0,
            last_end,
            entry.offset,
            entry.compressed_size,
            entry.raw_size,
            entry.codec.to_byte(),
        )?;
        last_end = next_end;
    }

    let variant_count_u32 = cur.u32_le()?;
    if variant_count_u32 == 0 {
        return Err(V3FormatError::ZeroVariants);
    }
    let variant_count = <usize as core::convert::TryFrom<u32>>::try_from(variant_count_u32)
        .map_err(|_| V3FormatError::TooManyVariants)?;
    if variant_count > V3_MAX_VARIANTS {
        return Err(V3FormatError::TooManyVariants);
    }

    let arch = match target_arch {
        b"amd64" => TargetArch::Amd64,
        b"arm64" => TargetArch::Arm64,
        _ => return Err(V3FormatError::ArchMismatch),
    };
    let mut seen_ranks = [0u8; V3_MAX_VARIANTS];

    for v_idx in 0..variant_count {
        let lvl_len = cur.u8()? as usize;
        if lvl_len == 0 {
            return Err(V3FormatError::InvalidVariantBounds);
        }
        let level = cur.take(lvl_len)?;
        let rank = parse_level_rank(arch, level);
        if rank != 0 && seen_ranks[..v_idx].contains(&rank) {
            return Err(V3FormatError::DuplicateVariant);
        }
        seen_ranks[v_idx] = rank;

        let v_flags = cur.u8()?;
        if (v_flags & !V3_VARIANT_FLAG_FILTERED) != 0 {
            return Err(V3FormatError::InvalidFlags);
        }
        let v_filtered = (v_flags & V3_VARIANT_FLAG_FILTERED) != 0;
        let uncompressed_size = cur.u64_le()?;
        if uncompressed_size == 0 || uncompressed_size > V3_MAX_PAYLOAD_SIZE {
            return Err(V3FormatError::InvalidVariantBounds);
        }
        let orig_sha256 = cur.hash32()?;

        let exec_range_count = cur.u32_le()?;
        let exec_ranges_start = cur.pos;
        for _ in 0..exec_range_count {
            let start = cur.u64_le()?;
            let end = cur.u64_le()?;
            if start >= end || end > uncompressed_size {
                return Err(V3FormatError::ExecRangeOutOfBounds);
            }
        }
        let exec_ranges_bytes = &index_bytes[exec_ranges_start..cur.pos];

        let extent_count = cur.u32_le()?;
        if extent_count == 0 {
            return Err(V3FormatError::ZeroExtents);
        }
        if extent_count > V3_MAX_EXTENTS_PER_VARIANT {
            return Err(V3FormatError::TooManyExtents);
        }

        let extents_start = cur.pos;
        let mut running_off = 0u64;
        for _ in 0..extent_count {
            let ext = decode_v3_extent(&mut cur, machine)?;
            let blk_off = (ext.block_idx as usize)
                .checked_mul(V3_BLOCK_META_WIRE_SIZE)
                .ok_or(V3FormatError::InvalidExtent)?;
            let blk_slice = block_pool_bytes
                .get(blk_off..blk_off + V3_BLOCK_META_WIRE_SIZE)
                .ok_or(V3FormatError::InvalidExtent)?;
            let blk_raw =
                u32::from_le_bytes([blk_slice[12], blk_slice[13], blk_slice[14], blk_slice[15]]);
            running_off = check_v3_extent_step(
                ext.block_idx,
                block_count,
                ext.variant_offset,
                running_off,
                ext.length,
                blk_raw,
                uncompressed_size,
                ext.filtered,
                machine,
            )?;
        }
        check_v3_variant_coverage(running_off, uncompressed_size, extent_count)?;
        let extents_bytes = &index_bytes[extents_start..cur.pos];

        on_variant(V3SelectedVariant {
            level,
            filtered: v_filtered,
            uncompressed_size,
            orig_sha256,
            exec_range_count,
            exec_ranges_bytes,
            extent_count,
            extents_bytes,
            rank,
        });
    }

    if cur.pos != index_bytes.len() {
        return Err(V3FormatError::TrailingBytes);
    }

    Ok(V3ParsedIndex {
        header: V3ValidatedHeader {
            app_name,
            target_os,
            target_arch,
            created_unix,
            machine,
            has_dict,
        },
        dict,
        block_count,
        block_pool_bytes,
        variant_count,
    })
}

/// Parses and validates a complete canonical Format v3 index against `SPEC-0010`, streaming every
/// decoded variant to `on_variant` without requiring host-arch match or compatible variants.
pub fn parse_v3_index_all<'a, F: FnMut(V3SelectedVariant<'a>)>(
    index_bytes: &'a [u8],
    index_offset: u64,
    on_variant: F,
) -> Result<V3ParsedIndex<'a>, V3FormatError> {
    parse_v3_index_internal(index_bytes, index_offset, None, on_variant)
}

/// Selects the highest compatible Format v3 variant satisfying `policy` from parsed variants.
pub fn select_v3_variant<'a>(
    target_arch: &[u8],
    variants: &[V3SelectedVariant<'a>],
    host: HostCaps,
    policy: &SelectionPolicy,
) -> Result<V3SelectedVariant<'a>, V3FormatError> {
    match host {
        HostCaps::Amd64(r) if amd64_level_str(r).is_none() => {
            return Err(V3FormatError::NoCompatibleVariant);
        }
        HostCaps::Arm64(0) => return Err(V3FormatError::NoCompatibleVariant),
        _ => {}
    }
    if target_arch != host.expected_arch_bytes() {
        return Err(V3FormatError::ArchMismatch);
    }
    let mut selected: Option<V3SelectedVariant<'a>> = None;
    for &cand in variants {
        let cur_best_rank = selected.as_ref().map(|s| s.rank);
        if should_replace_variant_with_policy(cur_best_rank, cand.rank, host, policy) {
            selected = Some(cand);
        }
    }
    selected.ok_or(V3FormatError::NoCompatibleVariant)
}

/// Parses and validates a complete canonical Format v3 index against `SPEC-0010` without heap
/// allocation, selecting the highest compatible variant satisfying `policy`.
pub fn parse_and_select_v3_index_with_policy<'a>(
    index_bytes: &'a [u8],
    index_offset: u64,
    expected_arch: &[u8],
    host: HostCaps,
    policy: &SelectionPolicy,
) -> Result<V3ValidatedIndex<'a>, V3FormatError> {
    match host {
        HostCaps::Amd64(r) if amd64_level_str(r).is_none() => {
            return Err(V3FormatError::NoCompatibleVariant);
        }
        HostCaps::Arm64(0) => return Err(V3FormatError::NoCompatibleVariant),
        _ => {}
    }

    let mut selected: Option<V3SelectedVariant<'a>> = None;
    let parsed = parse_v3_index_internal(index_bytes, index_offset, Some(expected_arch), |cand| {
        let cur_best_rank = selected.as_ref().map(|s| s.rank);
        if should_replace_variant_with_policy(cur_best_rank, cand.rank, host, policy) {
            selected = Some(cand);
        }
    })?;
    let selected = selected.ok_or(V3FormatError::NoCompatibleVariant)?;
    Ok(parsed.into_validated(selected))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::Sha256;

    struct BlockSpec {
        offset: u64,
        compressed_size: u32,
        raw_size: u32,
        codec: u8,
        sha256: [u8; 32],
    }

    struct VariantSpec<'a> {
        level: &'a [u8],
        flags: u8,
        uncompressed_size: u64,
        orig_sha256: [u8; 32],
        exec_ranges: &'a [(u64, u64)],
        extents: &'a [(u32, u64, u32, u8, u32)],
    }

    fn build_test_v3_index(
        arch: &[u8],
        machine: u16,
        flags: u8,
        dict: Option<(u64, u32, u32)>,
        blocks: &[BlockSpec],
        variants: &[VariantSpec<'_>],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(INDEX_MAGIC_V3);
        out.extend_from_slice(&FORMAT_VERSION_3.to_le_bytes());
        out.extend_from_slice(&(3u16).to_le_bytes());
        out.extend_from_slice(b"app");
        out.push(5);
        out.extend_from_slice(b"linux");
        out.push(arch.len() as u8);
        out.extend_from_slice(arch);
        out.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        out.extend_from_slice(&machine.to_le_bytes());
        out.push(flags);

        if let Some((doff, dsz, did)) = dict {
            out.extend_from_slice(&doff.to_le_bytes());
            out.extend_from_slice(&dsz.to_le_bytes());
            out.extend_from_slice(&did.to_le_bytes());
            out.extend_from_slice(&[0x11u8; 32]);
        }

        out.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
        for b in blocks {
            out.extend_from_slice(&b.offset.to_le_bytes());
            out.extend_from_slice(&b.compressed_size.to_le_bytes());
            out.extend_from_slice(&b.raw_size.to_le_bytes());
            out.push(b.codec);
            out.extend_from_slice(&b.sha256);
        }

        out.extend_from_slice(&(variants.len() as u32).to_le_bytes());
        for v in variants {
            out.push(v.level.len() as u8);
            out.extend_from_slice(v.level);
            out.push(v.flags);
            out.extend_from_slice(&v.uncompressed_size.to_le_bytes());
            out.extend_from_slice(&v.orig_sha256);
            out.extend_from_slice(&(v.exec_ranges.len() as u32).to_le_bytes());
            for &(s, e) in v.exec_ranges {
                out.extend_from_slice(&s.to_le_bytes());
                out.extend_from_slice(&e.to_le_bytes());
            }
            out.extend_from_slice(&(v.extents.len() as u32).to_le_bytes());
            for &(bidx, voff, len, ef, fpos) in v.extents {
                out.extend_from_slice(&bidx.to_le_bytes());
                out.extend_from_slice(&voff.to_le_bytes());
                out.extend_from_slice(&len.to_le_bytes());
                out.push(ef);
                if ef == V3_EXTENT_FLAG_FILTERED {
                    out.extend_from_slice(&fpos.to_le_bytes());
                }
            }
        }
        out
    }

    fn trailer_for_index(index_offset: u64, index: &[u8]) -> [u8; TRAILER_SIZE] {
        let mut tr = [0u8; TRAILER_SIZE];
        tr[0..8].copy_from_slice(&index_offset.to_le_bytes());
        tr[8..16].copy_from_slice(&(index.len() as u64).to_le_bytes());
        tr[16..48].copy_from_slice(&Sha256::digest(index));
        tr[48..56].copy_from_slice(TRAILER_MAGIC);
        tr
    }

    #[test]
    fn valid_v3_index_selects_best_variant_and_decodes_extents() {
        let blocks = [
            BlockSpec {
                offset: 512,
                compressed_size: 400,
                raw_size: 1024,
                codec: V3BlockCodec::Zstd.to_byte(),
                sha256: [0x22; 32],
            },
            BlockSpec {
                offset: 912,
                compressed_size: 512,
                raw_size: 512,
                codec: V3BlockCodec::None.to_byte(),
                sha256: [0x33; 32],
            },
        ];
        let variants = [
            VariantSpec {
                level: b"v1",
                flags: 0,
                uncompressed_size: 1024,
                orig_sha256: [0x44; 32],
                exec_ranges: &[(0, 512)],
                extents: &[(0, 0, 1024, 0, 0)],
            },
            VariantSpec {
                level: b"v3",
                flags: V3_VARIANT_FLAG_FILTERED,
                uncompressed_size: 1536,
                orig_sha256: [0x55; 32],
                exec_ranges: &[(0, 1024)],
                extents: &[
                    (0, 0, 1024, V3_EXTENT_FLAG_FILTERED, 4096),
                    (1, 1024, 512, 0, 0),
                ],
            },
        ];
        let idx_bytes = build_test_v3_index(
            b"amd64",
            V3_MACHINE_X86_64,
            V3_FLAG_HAS_DICT,
            Some((128, 256, 7)),
            &blocks,
            &variants,
        );
        let index_offset = 2048u64;
        let tr_bytes = trailer_for_index(index_offset, &idx_bytes);
        let total = index_offset + idx_bytes.len() as u64 + TRAILER_SIZE as u64;
        let tr = parse_v3_trailer(total, &tr_bytes).unwrap();
        let validated = verify_and_select_v3(
            &tr,
            &idx_bytes,
            HostCaps::Amd64(3),
            &SelectionPolicy::default_none(),
        )
        .unwrap();

        assert_eq!(validated.header.app_name, b"app");
        assert_eq!(validated.header.machine, V3_MACHINE_X86_64);
        assert!(validated.header.has_dict);
        assert_eq!(validated.dict.unwrap().id, 7);
        assert_eq!(validated.block_count, 2);
        assert_eq!(validated.selected.level, b"v3");
        assert!(validated.selected.filtered);
        assert_eq!(validated.block_meta(1).unwrap().codec, V3BlockCodec::None);
        assert!(validated.block_meta(2).is_none());

        let exts: Vec<V3Extent> = validated
            .selected
            .extents(validated.header.machine)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(exts.len(), 2);
        assert_eq!(exts[0].filter_base_pos, 4096);
        assert_eq!(exts[1].variant_offset, 1024);
    }

    #[test]
    fn v3_rejects_malformed_trailers_bounds_and_trailing_bytes() {
        let mut tr = [0u8; TRAILER_SIZE];
        assert_eq!(parse_v3_trailer(10, &tr), Err(V3FormatError::TooSmall));
        assert_eq!(parse_v3_trailer(100, &tr), Err(V3FormatError::InvalidMagic));
        tr[48..56].copy_from_slice(TRAILER_MAGIC);
        assert_eq!(
            parse_v3_trailer(100, &tr),
            Err(V3FormatError::InvalidIndexSize)
        );
        tr[8..16].copy_from_slice(&(10u64).to_le_bytes());
        assert_eq!(
            parse_v3_trailer(100, &tr),
            Err(V3FormatError::InvalidIndexOffset)
        );

        let blocks = [BlockSpec {
            offset: 256,
            compressed_size: 128,
            raw_size: 128,
            codec: V3BlockCodec::None.to_byte(),
            sha256: [0x11; 32],
        }];
        let variants = [VariantSpec {
            level: b"v1",
            flags: 0,
            uncompressed_size: 128,
            orig_sha256: [0x22; 32],
            exec_ranges: &[],
            extents: &[(0, 0, 128, 0, 0)],
        }];
        let mut idx = build_test_v3_index(b"amd64", V3_MACHINE_NONE, 0, None, &blocks, &variants);
        idx.push(0x99);
        assert_eq!(
            parse_and_select_v3_index_with_policy(
                &idx,
                1024,
                b"amd64",
                HostCaps::Amd64(1),
                &SelectionPolicy::default_none()
            ),
            Err(V3FormatError::TrailingBytes)
        );

        // Unfiltered machine rejects filtered extent.
        let bad_ext_variants = [VariantSpec {
            level: b"v1",
            flags: 0,
            uncompressed_size: 128,
            orig_sha256: [0x22; 32],
            exec_ranges: &[],
            extents: &[(0, 0, 128, V3_EXTENT_FLAG_FILTERED, 0)],
        }];
        let bad_ext = build_test_v3_index(
            b"amd64",
            V3_MACHINE_NONE,
            0,
            None,
            &blocks,
            &bad_ext_variants,
        );
        assert_eq!(
            parse_and_select_v3_index_with_policy(
                &bad_ext,
                1024,
                b"amd64",
                HostCaps::Amd64(1),
                &SelectionPolicy::default_none()
            ),
            Err(V3FormatError::InvalidExtent)
        );

        // `none` codec with compressed != raw is rejected.
        let bad_codec = check_v3_block_bounds(4096, 0, false, 0, 64, 100, 128, 0);
        assert_eq!(bad_codec, Err(V3FormatError::UnsupportedCodec));
        assert_eq!(
            V3BlockCodec::from_byte(3),
            Err(V3FormatError::UnsupportedCodec)
        );
        assert_eq!(
            check_v3_dict_bounds(1024, 0, 16, false),
            Err(V3FormatError::InvalidDict)
        );
        assert_eq!(check_v3_dict_bounds(1024, 0, 0, false), Ok(0));
        assert_eq!(
            check_v3_variant_coverage(100, 128, 1),
            Err(V3FormatError::CoverageMismatch)
        );
    }

    #[test]
    fn parses_all_v3_variants_and_selects_independently() {
        assert_eq!(V3BlockCodec::None.as_str(), "none");
        assert_eq!(V3BlockCodec::Zstd.as_str(), "zstd");
        assert_eq!(V3BlockCodec::Lz4.as_str(), "lz4");

        let blocks = [BlockSpec {
            offset: 256,
            compressed_size: 128,
            raw_size: 128,
            codec: V3BlockCodec::None.to_byte(),
            sha256: [0x11; 32],
        }];
        let variants = [VariantSpec {
            level: b"v8.0",
            flags: 0,
            uncompressed_size: 128,
            orig_sha256: [0x22; 32],
            exec_ranges: &[(0, 64)],
            extents: &[(0, 0, 128, 0, 0)],
        }];
        let idx = build_test_v3_index(b"arm64", V3_MACHINE_AARCH64, 0, None, &blocks, &variants);
        let mut all = Vec::new();
        let parsed = parse_v3_index_all(&idx, 1024, |v| all.push(v)).unwrap();
        assert_eq!(parsed.header.target_arch, b"arm64");
        assert!(parsed.block_meta(0).is_some());
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].exec_ranges_bytes.len(), 16);

        let sel = select_v3_variant(
            parsed.header.target_arch,
            &all,
            HostCaps::Arm64(1),
            &SelectionPolicy::default_none(),
        )
        .unwrap();
        assert_eq!(sel.level, b"v8.0");
        assert_eq!(
            select_v3_variant(
                parsed.header.target_arch,
                &all,
                HostCaps::Amd64(1),
                &SelectionPolicy::default_none()
            ),
            Err(V3FormatError::ArchMismatch)
        );
        assert_eq!(
            select_v3_variant(
                parsed.header.target_arch,
                &all,
                HostCaps::Amd64(0),
                &SelectionPolicy::default_none()
            ),
            Err(V3FormatError::NoCompatibleVariant)
        );
        assert_eq!(
            select_v3_variant(
                parsed.header.target_arch,
                &all,
                HostCaps::Arm64(0),
                &SelectionPolicy::default_none()
            ),
            Err(V3FormatError::NoCompatibleVariant)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_v3_dict_bounds_no_overflow() {
        let idx_off: u64 = kani::any();
        let dict_off: u64 = kani::any();
        let dict_sz: u32 = kani::any();
        let has_dict: bool = kani::any();
        if let Ok(end) = check_v3_dict_bounds(idx_off, dict_off, dict_sz, has_dict) {
            assert!(end <= idx_off);
            if has_dict {
                assert!(dict_sz > 0 && (dict_sz as u64) <= V3_MAX_DICTIONARY_SIZE);
                assert_eq!(end as u128, (dict_off as u128) + (dict_sz as u128));
            } else {
                assert_eq!(end, 0);
                assert_eq!(dict_sz, 0);
            }
        }
    }

    #[kani::proof]
    fn verify_v3_block_bounds_monotonic_and_valid_codec() {
        let idx_off: u64 = kani::any();
        let min_start: u64 = kani::any();
        let has_prev: bool = kani::any();
        let last_end: u64 = kani::any();
        let off: u64 = kani::any();
        let comp: u32 = kani::any();
        let raw: u32 = kani::any();
        let codec_b: u8 = kani::any();
        if let Ok((end, codec)) = check_v3_block_bounds(
            idx_off, min_start, has_prev, last_end, off, comp, raw, codec_b,
        ) {
            assert!(off >= min_start && end <= idx_off);
            assert!(comp > 0 && raw > 0 && (raw as u64) <= V3_MAX_BLOCK_RAW_SIZE);
            assert!(!has_prev || off >= last_end);
            assert!(codec != V3BlockCodec::None || comp == raw);
            assert_eq!(end as u128, (off as u128) + (comp as u128));
        }
    }

    #[kani::proof]
    fn verify_v3_extent_step_contiguous() {
        let block_idx: u32 = kani::any();
        let block_count: u32 = kani::any();
        let voff: u64 = kani::any();
        let exp_off: u64 = kani::any();
        let len: u32 = kani::any();
        let blk_raw: u32 = kani::any();
        let uncomp: u64 = kani::any();
        let filtered: bool = kani::any();
        let machine: u16 = kani::any();
        if let Ok(next) = check_v3_extent_step(
            block_idx,
            block_count,
            voff,
            exp_off,
            len,
            blk_raw,
            uncomp,
            filtered,
            machine,
        ) {
            assert!(block_idx < block_count);
            assert_eq!(voff, exp_off);
            assert_eq!(len, blk_raw);
            assert!(next <= uncomp && uncomp <= V3_MAX_PAYLOAD_SIZE);
            assert!(!filtered || machine == V3_MACHINE_X86_64 || machine == V3_MACHINE_AARCH64);
        }
    }

    #[kani::proof]
    fn verify_v3_trailer_no_panic() {
        let file_size: u64 = kani::any();
        let trailer: [u8; TRAILER_SIZE] = kani::any();
        let trailer_res = parse_v3_trailer(file_size, &trailer);
        kani::cover!(trailer_res.is_ok());
        kani::cover!(trailer_res.is_err());
        if let Ok(info) = trailer_res {
            assert!(info.index_size > 0 && (info.index_size as u64) <= V3_MAX_INDEX_SIZE);
            assert_eq!(
                info.index_offset + (info.index_size as u64),
                file_size - (TRAILER_SIZE as u64)
            );
        }
    }

    #[kani::proof]
    fn verify_v3_wire_decoders_and_coverage_no_panic() {
        let block_raw: [u8; V3_BLOCK_META_WIRE_SIZE] = kani::any();
        let b_len: usize = kani::any();
        kani::assume(b_len <= V3_BLOCK_META_WIRE_SIZE);
        let blk_res = if b_len < V3_BLOCK_META_WIRE_SIZE {
            Err(V3FormatError::TruncatedIndex)
        } else {
            decode_v3_block_slice(&block_raw[..b_len])
        };
        kani::cover!(blk_res.is_ok());
        kani::cover!(blk_res.is_err());
        if let Ok(bm) = blk_res {
            assert_eq!(b_len, V3_BLOCK_META_WIRE_SIZE);
            assert!(bm.codec.to_byte() <= 2);
        }

        let ext_raw: [u8; 21] = kani::any();
        let e_len: usize = kani::any();
        kani::assume(e_len <= ext_raw.len());
        let machine: u16 = kani::any();
        let mut cur = Cursor {
            data: &ext_raw[..e_len],
            pos: 0,
        };
        let ext_res = decode_v3_extent(&mut cur, machine);
        kani::cover!(ext_res.is_ok());
        kani::cover!(ext_res.is_err());
        if let Ok(ext) = ext_res {
            assert!(!ext.filtered || machine == V3_MACHINE_X86_64 || machine == V3_MACHINE_AARCH64);
            let min_len = if ext.filtered { 21 } else { 17 };
            assert!(e_len >= min_len);
            assert_eq!(cur.pos, min_len);
        }

        let final_off: u64 = kani::any();
        let uncomp: u64 = kani::any();
        let ext_cnt: u32 = kani::any();
        let cov_res = check_v3_variant_coverage(final_off, uncomp, ext_cnt);
        let expected_ok = uncomp > 0
            && uncomp <= V3_MAX_PAYLOAD_SIZE
            && ext_cnt > 0
            && ext_cnt <= V3_MAX_EXTENTS_PER_VARIANT
            && final_off == uncomp;
        assert_eq!(cov_res.is_ok(), expected_ok);
    }
}
