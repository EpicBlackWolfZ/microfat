//! Format v2 & Format v3 trim compaction and raw variant extraction (`--microfat:trim`/`optimize`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use microfat_stub_core::format::{
    DictMeta, SelectedVariant, V2Header, ValidatedIndex, FORMAT_VERSION_2, INDEX_MAGIC_V2,
    TRAILER_MAGIC, TRAILER_SIZE,
};
use microfat_stub_core::format_v3::{
    V3BlockCodec, V3BlockMeta, V3ParsedIndex, V3SelectedVariant, FORMAT_VERSION_3, INDEX_MAGIC_V3,
    V3_FLAG_HAS_DICT,
};
use microfat_stub_core::lifecycle::parse_source_date_epoch;
use microfat_stub_core::policy::encode_hex_sha256;
use microfat_stub_runtime::io::{
    copy_range_to_fd, getenv_bytes, last_errno, write_all_fd, ByteCow, MappedFile,
};
use microfat_stub_runtime::launcher::{
    as_extraction_source, try_prepare_extraction, SelectedIndex,
};
use microfat_stub_runtime::sha256_hw::FastSha256;
use microfat_stub_runtime::v3_extract::extract_source_to_fd;

pub(crate) fn resolve_trim_created_unix_from(
    raw_env: Option<&[u8]>,
    default_created_unix: i64,
) -> Result<i64, String> {
    match raw_env {
        None => Ok(default_created_unix),
        Some(raw) => parse_source_date_epoch(raw)
            .ok_or_else(|| crate::join_strs(&["invalid SOURCE_DATE_EPOCH=", &crate::lossy(raw)])),
    }
}

fn resolve_trim_created_unix(default_created_unix: i64) -> Result<i64, String> {
    resolve_trim_created_unix_from(getenv_bytes(b"SOURCE_DATE_EPOCH\0"), default_created_unix)
}

fn write_u16_le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u32_le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u64_le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_index_and_trailer(
    out_fd: libc::c_int,
    index_bytes: &[u8],
    index_offset: u64,
) -> Result<(), String> {
    write_all_fd(out_fd, index_bytes).map_err(|_| String::from("writing trimmed index failed"))?;
    let hash = FastSha256::digest(index_bytes);
    let mut trailer = [0u8; TRAILER_SIZE];
    trailer[0..8].copy_from_slice(&index_offset.to_le_bytes());
    trailer[8..16].copy_from_slice(&(index_bytes.len() as u64).to_le_bytes());
    trailer[16..48].copy_from_slice(&hash);
    trailer[48..56].copy_from_slice(TRAILER_MAGIC);
    write_all_fd(out_fd, &trailer).map_err(|_| String::from("writing trimmed trailer failed"))?;
    Ok(())
}

pub fn encode_v2_trimmed_index(
    header: &V2Header<'_>,
    created_unix: i64,
    dict_offset: u64,
    dict: Option<DictMeta>,
    variant: &SelectedVariant<'_>,
    variant_offset: u64,
) -> Result<Vec<u8>, String> {
    let comp = variant.compression.as_str().as_bytes();
    let sha_hex = encode_hex_sha256(&variant.sha256);
    let dict_sha_hex = dict.map(|d| encode_hex_sha256(&d.sha256));
    let dict_sha_slice: &[u8] = match &dict_sha_hex {
        Some(h) if dict.is_some_and(|d| d.size > 0) => h.as_slice(),
        _ => b"",
    };

    if dict_sha_slice.len() > 255
        || header.target_os.len() > 255
        || header.target_arch.len() > 255
        || header.app_name.len() > u16::MAX as usize
        || variant.level.len() > 255
    {
        return Err(String::from(
            "trimmed format v2 metadata exceeds field bounds",
        ));
    }

    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(INDEX_MAGIC_V2);
    write_u16_le(&mut buf, FORMAT_VERSION_2);
    write_u64_le(&mut buf, created_unix as u64);
    write_u64_le(&mut buf, dict_offset);
    write_u64_le(&mut buf, dict.map_or(0, |d| d.size));
    write_u32_le(&mut buf, dict.map_or(0, |d| d.id));

    buf.push(dict_sha_slice.len() as u8);
    buf.extend_from_slice(dict_sha_slice);
    buf.push(header.target_os.len() as u8);
    buf.extend_from_slice(header.target_os);
    buf.push(header.target_arch.len() as u8);
    buf.extend_from_slice(header.target_arch);
    write_u16_le(&mut buf, header.app_name.len() as u16);
    buf.extend_from_slice(header.app_name);
    write_u16_le(&mut buf, 1);

    buf.push(variant.level.len() as u8);
    buf.extend_from_slice(variant.level);
    write_u64_le(&mut buf, variant_offset);
    write_u64_le(&mut buf, variant.compressed_size);
    write_u64_le(&mut buf, variant.uncompressed_size);
    buf.push(sha_hex.len() as u8);
    buf.extend_from_slice(&sha_hex);
    buf.push(comp.len() as u8);
    buf.extend_from_slice(comp);
    Ok(buf)
}

pub fn trim_v2_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    file_size: u64,
    header: &V2Header<'_>,
    all_variants: &[SelectedVariant<'_>],
    selected: &SelectedVariant<'_>,
    out_fd: libc::c_int,
) -> Result<(), String> {
    let created_unix = resolve_trim_created_unix(header.created_unix)?;
    let first_off = all_variants
        .first()
        .map(|v| v.offset)
        .ok_or_else(|| String::from("binary index contains no variants"))?;
    let stub_size = match header.dict {
        Some(d) if d.size > 0 => d.offset,
        _ => first_off,
    };
    if stub_size == 0 || stub_size > file_size {
        return Err(String::from("invalid stub offset in binary index"));
    }

    copy_range_to_fd(src_fd, mapped, 0, stub_size, out_fd).map_err(String::from)?;
    let mut current_off = stub_size;
    let mut new_dict_off = 0u64;
    if let Some(d) = header.dict {
        if d.size > 0 {
            copy_range_to_fd(src_fd, mapped, d.offset, d.size, out_fd).map_err(String::from)?;
            new_dict_off = current_off;
            current_off = current_off
                .checked_add(d.size)
                .ok_or_else(|| String::from("trimmed dictionary offset overflow"))?;
        }
    }

    copy_range_to_fd(
        src_fd,
        mapped,
        selected.offset,
        selected.compressed_size,
        out_fd,
    )
    .map_err(String::from)?;
    let new_var_off = current_off;
    current_off = current_off
        .checked_add(selected.compressed_size)
        .ok_or_else(|| String::from("trimmed variant offset overflow"))?;

    let index_bytes = encode_v2_trimmed_index(
        header,
        created_unix,
        new_dict_off,
        header.dict,
        selected,
        new_var_off,
    )?;
    write_index_and_trailer(out_fd, &index_bytes, current_off)
}

pub struct CompactedV3Pool {
    pub kept_blocks: Vec<V3BlockMeta>,
    pub reindexed_extents: Vec<u8>,
}

pub fn compact_v3_block_pool(
    parsed: &V3ParsedIndex<'_>,
    variant: &V3SelectedVariant<'_>,
) -> Result<CompactedV3Pool, String> {
    let total_blocks = parsed.block_count as usize;
    let mut used = vec![false; total_blocks];
    for ext_res in variant.extents(parsed.header.machine) {
        let ext = ext_res.map_err(|_| String::from("invalid v3 extent during compaction"))?;
        let idx = ext.block_idx as usize;
        if idx >= total_blocks {
            return Err(String::from("v3 extent block index out of range"));
        }
        used[idx] = true;
    }

    let mut remap = vec![0u32; total_blocks];
    let mut kept_blocks = Vec::new();
    for (orig_idx, &is_used) in used.iter().enumerate() {
        if !is_used {
            continue;
        }
        let meta = parsed
            .block_meta(orig_idx as u32)
            .ok_or_else(|| String::from("missing v3 block metadata during compaction"))?;
        remap[orig_idx] = kept_blocks.len() as u32;
        kept_blocks.push(meta);
    }

    let mut reindexed_extents = Vec::with_capacity(variant.extents_bytes.len());
    for ext_res in variant.extents(parsed.header.machine) {
        let ext = ext_res.map_err(|_| String::from("invalid v3 extent during reindexing"))?;
        write_u32_le(&mut reindexed_extents, remap[ext.block_idx as usize]);
        write_u64_le(&mut reindexed_extents, ext.variant_offset);
        write_u32_le(&mut reindexed_extents, ext.length);
        if ext.filtered {
            reindexed_extents.push(microfat_stub_core::format_v3::V3_EXTENT_FLAG_FILTERED);
            write_u32_le(&mut reindexed_extents, ext.filter_base_pos);
        } else {
            reindexed_extents.push(0);
        }
    }

    Ok(CompactedV3Pool {
        kept_blocks,
        reindexed_extents,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn encode_v3_trimmed_index(
    parsed: &V3ParsedIndex<'_>,
    created_unix: i64,
    keep_dict: bool,
    dict_offset: u64,
    kept_blocks: &[V3BlockMeta],
    variant: &V3SelectedVariant<'_>,
    reindexed_extents_bytes: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(INDEX_MAGIC_V3);
    write_u16_le(&mut buf, FORMAT_VERSION_3);
    write_u16_le(&mut buf, parsed.header.app_name.len() as u16);
    buf.extend_from_slice(parsed.header.app_name);
    buf.push(parsed.header.target_os.len() as u8);
    buf.extend_from_slice(parsed.header.target_os);
    buf.push(parsed.header.target_arch.len() as u8);
    buf.extend_from_slice(parsed.header.target_arch);
    write_u64_le(&mut buf, created_unix as u64);
    write_u16_le(&mut buf, parsed.header.machine);

    let flags = if keep_dict { V3_FLAG_HAS_DICT } else { 0 };
    buf.push(flags);
    if keep_dict {
        if let Some(d) = parsed.dict {
            write_u64_le(&mut buf, dict_offset);
            write_u32_le(&mut buf, d.size);
            write_u32_le(&mut buf, d.id);
            buf.extend_from_slice(&d.sha256);
        }
    }

    write_u32_le(&mut buf, kept_blocks.len() as u32);
    for blk in kept_blocks {
        write_u64_le(&mut buf, blk.offset);
        write_u32_le(&mut buf, blk.compressed_size);
        write_u32_le(&mut buf, blk.raw_size);
        buf.push(blk.codec as u8);
        buf.extend_from_slice(&blk.sha256);
    }

    write_u32_le(&mut buf, 1);
    buf.push(variant.level.len() as u8);
    buf.extend_from_slice(variant.level);
    buf.push(if variant.filtered {
        microfat_stub_core::format_v3::V3_VARIANT_FLAG_FILTERED
    } else {
        0
    });
    write_u64_le(&mut buf, variant.uncompressed_size);
    buf.extend_from_slice(&variant.orig_sha256);
    write_u32_le(&mut buf, variant.exec_range_count);
    buf.extend_from_slice(variant.exec_ranges_bytes);
    write_u32_le(&mut buf, variant.extent_count);
    buf.extend_from_slice(reindexed_extents_bytes);
    buf
}

pub fn trim_v3_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    file_size: u64,
    parsed: &V3ParsedIndex<'_>,
    selected: &V3SelectedVariant<'_>,
    out_fd: libc::c_int,
) -> Result<(), String> {
    let created_unix = resolve_trim_created_unix(parsed.header.created_unix)?;
    let mut min_off = file_size;
    if parsed.header.has_dict {
        if let Some(d) = parsed.dict {
            if d.size > 0 && d.offset < min_off {
                min_off = d.offset;
            }
        }
    }
    for i in 0..parsed.block_count {
        let blk = parsed
            .block_meta(i)
            .ok_or_else(|| String::from("invalid v3 block index"))?;
        if blk.offset < min_off {
            min_off = blk.offset;
        }
    }
    if min_off == 0 || min_off > file_size {
        return Err(String::from("invalid stub offset in format v3 index"));
    }

    copy_range_to_fd(src_fd, mapped, 0, min_off, out_fd).map_err(String::from)?;
    let compacted = compact_v3_block_pool(parsed, selected)?;
    let mut kept_blocks = compacted.kept_blocks;
    let reindexed_extents = compacted.reindexed_extents;
    let keep_dict = parsed.header.has_dict
        && parsed.dict.is_some_and(|d| d.size > 0)
        && kept_blocks.iter().any(|b| b.codec == V3BlockCodec::Zstd);

    let mut current_off = min_off;
    let mut new_dict_off = 0u64;
    if keep_dict {
        if let Some(d) = parsed.dict {
            copy_range_to_fd(src_fd, mapped, d.offset, u64::from(d.size), out_fd)
                .map_err(String::from)?;
            new_dict_off = current_off;
            current_off = current_off
                .checked_add(u64::from(d.size))
                .ok_or_else(|| String::from("trimmed v3 dictionary offset overflow"))?;
        }
    }

    for blk in &mut kept_blocks {
        copy_range_to_fd(
            src_fd,
            mapped,
            blk.offset,
            u64::from(blk.compressed_size),
            out_fd,
        )
        .map_err(String::from)?;
        blk.offset = current_off;
        current_off = current_off
            .checked_add(u64::from(blk.compressed_size))
            .ok_or_else(|| String::from("trimmed v3 block offset overflow"))?;
    }

    let index_bytes = encode_v3_trimmed_index(
        parsed,
        created_unix,
        keep_dict,
        new_dict_off,
        &kept_blocks,
        selected,
        &reindexed_extents,
    );
    write_index_and_trailer(out_fd, &index_bytes, current_off)
}

fn ensure_output_size(out_fd: libc::c_int, size: u64) -> Result<(), String> {
    let off =
        libc::off_t::try_from(size).map_err(|_| String::from("output size overflows off_t"))?;
    // SAFETY: `out_fd` is an open writable staging descriptor owned by this transaction.
    if unsafe { libc::ftruncate(out_fd, off) } != 0 {
        return Err(crate::errno_msg(
            "ftruncate output file failed",
            last_errno(),
        ));
    }
    Ok(())
}

pub fn extract_v2_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    header: &V2Header<'_>,
    variant: &SelectedVariant<'_>,
    out_fd: libc::c_int,
) -> Result<(), String> {
    ensure_output_size(out_fd, variant.uncompressed_size)?;
    let selected = SelectedIndex::V2(ValidatedIndex {
        dict: header.dict,
        selected: *variant,
        variant_count: header.variant_count,
    });
    let (budget, dict_cow) =
        try_prepare_extraction(&selected, None, src_fd, mapped, false).map_err(String::from)?;
    let source = as_extraction_source(&selected, &budget, dict_cow.as_ref().map(ByteCow::as_slice));
    extract_source_to_fd(src_fd, mapped, source, out_fd).map_err(String::from)
}

pub fn extract_v3_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    parsed: &V3ParsedIndex<'_>,
    variant: &V3SelectedVariant<'_>,
    out_fd: libc::c_int,
) -> Result<(), String> {
    ensure_output_size(out_fd, variant.uncompressed_size)?;
    let selected = SelectedIndex::V3(parsed.into_validated(*variant));
    let (budget, dict_cow) =
        try_prepare_extraction(&selected, None, src_fd, mapped, false).map_err(String::from)?;
    let source = as_extraction_source(&selected, &budget, dict_cow.as_ref().map(ByteCow::as_slice));
    extract_source_to_fd(src_fd, mapped, source, out_fd).map_err(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use microfat_stub_core::format::{parse_v2_index_all, Compression};
    use microfat_stub_core::format_v3::{
        parse_v3_index_all, V3_MACHINE_X86_64, V3_VARIANT_FLAG_FILTERED,
    };

    #[test]
    fn v2_trimmed_index_roundtrips_through_core_parser() {
        let header = V2Header {
            version: 2,
            app_name: b"demo",
            target_os: b"linux",
            target_arch: b"amd64",
            created_unix: 1_700_000_000,
            dict: None,
            variant_count: 2,
        };
        let selected = SelectedVariant {
            level: b"v3",
            offset: 4096,
            compressed_size: 128,
            uncompressed_size: 256,
            sha256: [0xAB; 32],
            compression: Compression::Zstd,
            rank: 3,
        };
        let encoded = encode_v2_trimmed_index(&header, 1_700_000_123, 0, None, &selected, 4096)
            .expect("encode");
        let mut variants = Vec::new();
        let parsed = parse_v2_index_all(&encoded, 4096 + 128, |v| variants.push(v))
            .expect("core parser must accept trimmed v2 index");
        assert_eq!(parsed.created_unix, 1_700_000_123);
        assert_eq!(variants.len(), 1);
        assert_eq!(variants[0].level, b"v3");
        assert_eq!(variants[0].sha256, [0xAB; 32]);
    }

    #[test]
    fn v3_compact_block_pool_and_encode_roundtrips() {
        let blk0_sha = [0x11; 32];
        let blk1_sha = [0x22; 32];
        let mut raw = Vec::new();
        raw.extend_from_slice(INDEX_MAGIC_V3);
        raw.extend_from_slice(&FORMAT_VERSION_3.to_le_bytes());
        raw.extend_from_slice(&4u16.to_le_bytes());
        raw.extend_from_slice(b"demo");
        raw.push(5);
        raw.extend_from_slice(b"linux");
        raw.push(5);
        raw.extend_from_slice(b"amd64");
        raw.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        raw.extend_from_slice(&V3_MACHINE_X86_64.to_le_bytes());
        raw.push(0); // no dict
        raw.extend_from_slice(&2u32.to_le_bytes()); // 2 blocks
                                                    // block 0 (unused by v3)
        raw.extend_from_slice(&4096u64.to_le_bytes());
        raw.extend_from_slice(&64u32.to_le_bytes());
        raw.extend_from_slice(&128u32.to_le_bytes());
        raw.push(V3BlockCodec::Zstd as u8);
        raw.extend_from_slice(&blk0_sha);
        // block 1 (used by v3)
        raw.extend_from_slice(&4160u64.to_le_bytes());
        raw.extend_from_slice(&128u32.to_le_bytes());
        raw.extend_from_slice(&128u32.to_le_bytes());
        raw.push(V3BlockCodec::Lz4 as u8);
        raw.extend_from_slice(&blk1_sha);
        // 2 variants
        raw.extend_from_slice(&2u32.to_le_bytes());
        // v1 -> block 0
        raw.push(2);
        raw.extend_from_slice(b"v1");
        raw.push(0);
        raw.extend_from_slice(&128u64.to_le_bytes());
        raw.extend_from_slice(&[0x33; 32]);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&128u32.to_le_bytes());
        raw.push(0);
        // v3 -> block 1
        raw.push(2);
        raw.extend_from_slice(b"v3");
        raw.push(V3_VARIANT_FLAG_FILTERED);
        raw.extend_from_slice(&128u64.to_le_bytes());
        raw.extend_from_slice(&[0x44; 32]);
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&64u64.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes()); // block 1 -> compacted to 0!
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&128u32.to_le_bytes());
        raw.push(microfat_stub_core::format_v3::V3_EXTENT_FLAG_FILTERED);
        raw.extend_from_slice(&0u32.to_le_bytes());

        let mut vars = Vec::new();
        let parsed = parse_v3_index_all(&raw, 4096 + 64 + 128, |v| vars.push(v)).expect("v3");
        let mut compacted = compact_v3_block_pool(&parsed, &vars[1]).expect("compact");
        assert_eq!(compacted.kept_blocks.len(), 1);
        assert_eq!(compacted.kept_blocks[0].sha256, blk1_sha);
        compacted.kept_blocks[0].offset = 4096;
        let out = encode_v3_trimmed_index(
            &parsed,
            999,
            false,
            0,
            &compacted.kept_blocks,
            &vars[1],
            &compacted.reindexed_extents,
        );
        let mut vars2 = Vec::new();
        let parsed2 =
            parse_v3_index_all(&out, 4096 + 128, |v| vars2.push(v)).expect("roundtrip trimmed v3");
        assert_eq!(parsed2.block_count, 1);
        assert_eq!(parsed2.header.created_unix, 999);
        assert_eq!(vars2.len(), 1);
        assert_eq!(vars2[0].level, b"v3");
        let ext0 = vars2[0]
            .extents(parsed2.header.machine)
            .next()
            .expect("ext0")
            .expect("valid ext");
        assert_eq!(ext0.block_idx, 0);
        assert!(ext0.filtered);
    }

    #[test]
    fn extract_transaction_cleans_staging_file_on_dict_checksum_error() {
        use core::sync::atomic::{AtomicU64, Ordering};
        use microfat_stub_core::lifecycle::PublicationIntent;
        use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "microfat-trim-tx-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let src_path = dir.join("source.fat");
        let mut src_bytes = vec![0u8; 64];
        src_bytes[..16].copy_from_slice(b"corrupt-dict-raw");
        std::fs::write(&src_path, &src_bytes).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();
        let src_path_bytes = src_path.as_os_str().as_bytes();

        // Format v2 transaction with corrupted dictionary SHA-256.
        let v2_dest = dir.join("out-v2.bin");
        let v2_dict = DictMeta {
            offset: 0,
            size: 16,
            id: 1,
            sha256: [0xEE; 32],
        };
        let v2_var = SelectedVariant {
            level: b"v1",
            offset: 16,
            compressed_size: 16,
            uncompressed_size: 16,
            sha256: [0x11; 32],
            compression: Compression::None,
            rank: 1,
        };
        let v2_header = V2Header {
            version: 2,
            app_name: b"app",
            target_os: b"linux",
            target_arch: b"amd64",
            created_unix: 1_700_000_000,
            dict: Some(v2_dict),
            variant_count: 1,
        };
        let v2_res = crate::lifecycle::execute_transaction(
            src_path_bytes,
            src_fd.as_raw_fd(),
            v2_dest.as_os_str().as_bytes(),
            PublicationIntent::CreateOnly,
            crate::lifecycle::LifecycleOptions::default(),
            |staged| extract_v2_to_fd(src_fd.as_raw_fd(), None, &v2_header, &v2_var, staged),
        );
        assert!(
            v2_res.is_err(),
            "v2 extract must return Err instead of exiting"
        );
        assert!(!v2_dest.exists(), "v2 target must not exist on failure");

        // Format v3 transaction with corrupted dictionary SHA-256.
        let mut raw_v3 = Vec::new();
        raw_v3.extend_from_slice(INDEX_MAGIC_V3);
        raw_v3.extend_from_slice(&FORMAT_VERSION_3.to_le_bytes());
        raw_v3.extend_from_slice(&3u16.to_le_bytes());
        raw_v3.extend_from_slice(b"app");
        raw_v3.push(5);
        raw_v3.extend_from_slice(b"linux");
        raw_v3.push(5);
        raw_v3.extend_from_slice(b"amd64");
        raw_v3.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        raw_v3.extend_from_slice(&V3_MACHINE_X86_64.to_le_bytes());
        raw_v3.push(V3_FLAG_HAS_DICT);
        raw_v3.extend_from_slice(&0u64.to_le_bytes());
        raw_v3.extend_from_slice(&16u32.to_le_bytes());
        raw_v3.extend_from_slice(&1u32.to_le_bytes());
        raw_v3.extend_from_slice(&[0xDD; 32]); // mismatched dict sha256
        raw_v3.extend_from_slice(&1u32.to_le_bytes()); // 1 block
        raw_v3.extend_from_slice(&16u64.to_le_bytes());
        raw_v3.extend_from_slice(&16u32.to_le_bytes());
        raw_v3.extend_from_slice(&16u32.to_le_bytes());
        raw_v3.push(V3BlockCodec::None as u8);
        raw_v3.extend_from_slice(&[0x22; 32]);
        raw_v3.extend_from_slice(&1u32.to_le_bytes()); // 1 variant
        raw_v3.push(2);
        raw_v3.extend_from_slice(b"v1");
        raw_v3.push(0);
        raw_v3.extend_from_slice(&16u64.to_le_bytes());
        raw_v3.extend_from_slice(&[0x33; 32]);
        raw_v3.extend_from_slice(&0u32.to_le_bytes());
        raw_v3.extend_from_slice(&1u32.to_le_bytes()); // 1 extent
        raw_v3.extend_from_slice(&0u32.to_le_bytes());
        raw_v3.extend_from_slice(&0u64.to_le_bytes());
        raw_v3.extend_from_slice(&16u32.to_le_bytes());
        raw_v3.push(0);

        let mut vars_v3 = Vec::new();
        let parsed_v3 =
            parse_v3_index_all(&raw_v3, 64, |v| vars_v3.push(v)).expect("valid synthetic v3");
        let v3_dest = dir.join("out-v3.bin");
        let v3_res = crate::lifecycle::execute_transaction(
            src_path_bytes,
            src_fd.as_raw_fd(),
            v3_dest.as_os_str().as_bytes(),
            PublicationIntent::CreateOnly,
            crate::lifecycle::LifecycleOptions::default(),
            |staged| extract_v3_to_fd(src_fd.as_raw_fd(), None, &parsed_v3, &vars_v3[0], staged),
        );
        assert!(
            v3_res.is_err(),
            "v3 extract must return Err instead of exiting"
        );
        assert!(!v3_dest.exists(), "v3 target must not exist on failure");

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let name = e.file_name();
                let s = name.to_string_lossy();
                s.starts_with(".microfat-tx-") && s.ends_with(".tmp")
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "staging temp files leaked: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_trim_created_unix_fails_closed_on_empty_epoch() {
        assert_eq!(resolve_trim_created_unix_from(None, 42), Ok(42));
        assert_eq!(
            resolve_trim_created_unix_from(Some(b"1700000000"), 42),
            Ok(1_700_000_000)
        );
        let empty_err = resolve_trim_created_unix_from(Some(b""), 42)
            .expect_err("empty SOURCE_DATE_EPOCH must fail");
        assert!(empty_err.starts_with("invalid SOURCE_DATE_EPOCH="));
        let bad_err = resolve_trim_created_unix_from(Some(b"bad"), 42)
            .expect_err("invalid SOURCE_DATE_EPOCH must fail");
        assert_eq!(bad_err, "invalid SOURCE_DATE_EPOCH=bad");
    }
}
