//! Pure (`no_std`, zero `unsafe`) codec header/window bounds inspection shared by
//! Format v2 and Format v3 container extractors.

use crate::cgroup::{
    zstd_decoder_memory, DEFAULT_ZSTD_MAX_DECODER_MEMORY, DEFAULT_ZSTD_OVERHEAD_BYTES,
};

pub const MAX_ZSTD_WINDOW: u64 = 128 * 1024 * 1024;
pub const MIN_ZSTD_WINDOW: u64 = 1024;
pub const ZSTD_MAGIC: u32 = 0xFD2F_B528;
pub const ZSTD_SKIPPABLE_MASK: u32 = 0xFFFF_FFF0;
pub const ZSTD_SKIPPABLE_BASE: u32 = 0x184D_2A50;
pub const ZSTD_MAX_SKIPPABLE_FRAMES: usize = 8;

pub const NONE_COPY_ALLOWANCE: i64 = 128 * 1024;
pub const LZ4_DECODER_ALLOWANCE: i64 = 12 * 1024 * 1024 + 32 * 1024;
pub const ZSTD_FALLBACK_ALLOWANCE: i64 = 16 * 1024 * 1024 + 256 * 1024;

pub const LZ4F_MAGIC: u32 = 0x184D_2204;
pub const LZ4F_LEGACY_MAGIC: u32 = 0x184C_2102;
pub const LZ4_SKIPPABLE_MASK: u32 = 0xFFFF_FFF0;
pub const LZ4_SKIPPABLE_BASE: u32 = 0x184D_2A50;
pub const LZ4_DICT_MAX: usize = 64 * 1024;

/// Decodes an LZ4 frame block maximum size descriptor byte per the LZ4 frame format spec.
#[inline]
pub const fn lz4_block_max_size(bd: u8) -> Result<usize, &'static str> {
    if (bd & 0x8F) != 0 {
        return Err("invalid lz4 frame BD flags");
    }
    match (bd >> 4) & 0x07 {
        4 => Ok(64 * 1024),
        5 => Ok(256 * 1024),
        6 => Ok(1024 * 1024),
        7 => Ok(4 * 1024 * 1024),
        _ => Err("unsupported lz4 block max size"),
    }
}

/// Computes Zstd frame window size from `FHD` and `Window_Descriptor` bytes (`RFC 8878`).
#[inline]
pub const fn parse_zstd_window_descriptor(
    fhd: u8,
    window_descriptor: u8,
) -> Result<u64, &'static str> {
    let single_segment = (fhd & 0x20) != 0;
    if single_segment {
        return Ok(0);
    }
    let exponent = (window_descriptor >> 3) as u32;
    let mantissa = (window_descriptor & 0x07) as u64;
    let window_log = 10u32 + exponent;
    if window_log >= 63 {
        return Err("zstd window exceeds memory budget limit");
    }
    let window_base = 1u64 << window_log;
    let window_add = (window_base >> 3) * mantissa;
    let Some(window) = window_base.checked_add(window_add) else {
        return Err("zstd window exceeds memory budget limit");
    };
    if window > MAX_ZSTD_WINDOW {
        return Err("zstd frame requires window larger than 128MiB security limit");
    }
    Ok(window)
}

/// Computes Zstd window ceiling bytes checked against container cgroup memory budget.
#[inline]
pub fn compute_extraction_zstd_max_window(
    zstd_window: Option<u64>,
    retained_limit: Option<i64>,
    uncompressed_size: i64,
    dict_mem: i64,
    payload_mem: i64,
) -> Result<u64, &'static str> {
    if let Some(frame_win) = zstd_window {
        let clamped_win =
            <i64 as core::convert::TryFrom<u64>>::try_from(frame_win.max(MIN_ZSTD_WINDOW))
                .unwrap_or(i64::MAX);
        if zstd_decoder_memory(
            clamped_win,
            MAX_ZSTD_WINDOW as i64,
            DEFAULT_ZSTD_OVERHEAD_BYTES,
            DEFAULT_ZSTD_MAX_DECODER_MEMORY,
        )
        .is_none()
        {
            return Err("zstd frame requires decoder memory beyond ceiling");
        }
        return Ok(frame_win);
    }

    if let Some(rem) = retained_limit {
        let dec_budget = rem.saturating_sub(payload_mem).saturating_sub(dict_mem);
        if dec_budget <= DEFAULT_ZSTD_OVERHEAD_BYTES {
            return Err("insufficient retained cgroup memory budget for zstd extraction");
        }
        let usable = (dec_budget - DEFAULT_ZSTD_OVERHEAD_BYTES) / 2;
        if usable <= 0 {
            return Err("insufficient cgroup budget for zstd window");
        }
        let max_win = core::cmp::min(usable as u64, MAX_ZSTD_WINDOW);
        let bounded = uncompressed_size.max(MIN_ZSTD_WINDOW as i64) as u64;
        return Ok(core::cmp::min(max_win, bounded).max(MIN_ZSTD_WINDOW));
    }

    Ok(MAX_ZSTD_WINDOW)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_block_max_sizes_match_spec() {
        assert_eq!(lz4_block_max_size(0x40), Ok(64 * 1024));
        assert_eq!(lz4_block_max_size(0x50), Ok(256 * 1024));
        assert_eq!(lz4_block_max_size(0x60), Ok(1024 * 1024));
        assert_eq!(lz4_block_max_size(0x70), Ok(4 * 1024 * 1024));
        assert!(lz4_block_max_size(0x00).is_err());
        assert!(lz4_block_max_size(0x30).is_err());
        assert!(lz4_block_max_size(0x41).is_err());
    }

    #[test]
    fn zstd_window_descriptor_bounds() {
        assert_eq!(parse_zstd_window_descriptor(0x20, 0xff), Ok(0));
        assert_eq!(parse_zstd_window_descriptor(0x00, 0x00), Ok(1024));
        assert_eq!(
            parse_zstd_window_descriptor(0x00, (17 << 3) as u8),
            Ok(128 * 1024 * 1024)
        );
        assert!(parse_zstd_window_descriptor(0x00, 0x90).is_err());
        assert!(parse_zstd_window_descriptor(0x00, 0xff).is_err());
    }

    #[test]
    fn extraction_zstd_window_budget_checks() {
        assert_eq!(
            compute_extraction_zstd_max_window(Some(65536), None, 65536, 0, 0),
            Ok(65536)
        );
        assert!(
            compute_extraction_zstd_max_window(Some(MAX_ZSTD_WINDOW + 1), None, 65536, 0, 0)
                .is_err()
        );
        assert!(compute_extraction_zstd_max_window(
            None,
            Some(DEFAULT_ZSTD_OVERHEAD_BYTES),
            65536,
            0,
            0
        )
        .is_err());
        assert_eq!(
            compute_extraction_zstd_max_window(None, Some(32 * 1024 * 1024), 4 * 1024 * 1024, 0, 0),
            Ok(4 * 1024 * 1024)
        );
        assert_eq!(
            compute_extraction_zstd_max_window(None, None, 4 * 1024 * 1024, 0, 0),
            Ok(MAX_ZSTD_WINDOW)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_lz4_block_max_size_bounded() {
        let bd: u8 = kani::any();
        match lz4_block_max_size(bd) {
            Ok(sz) => {
                assert_eq!(bd & 0x8F, 0);
                assert!((64 * 1024..=4 * 1024 * 1024).contains(&sz));
            }
            Err(_) => {
                let id = (bd >> 4) & 0x07;
                assert!((bd & 0x8F) != 0 || !(4..=7).contains(&id));
            }
        }
    }

    #[kani::proof]
    fn verify_zstd_window_descriptor_bounded() {
        let fhd: u8 = kani::any();
        let desc: u8 = kani::any();
        let res = parse_zstd_window_descriptor(fhd, desc);
        kani::cover!(res.is_ok());
        kani::cover!(res.is_err());
        match res {
            Ok(win) => {
                if (fhd & 0x20) != 0 {
                    assert_eq!(win, 0);
                } else {
                    assert!(win >= MIN_ZSTD_WINDOW && win <= MAX_ZSTD_WINDOW);
                }
            }
            Err(_) => {
                assert_eq!(fhd & 0x20, 0);
            }
        }
    }

    #[kani::proof]
    fn verify_extraction_zstd_max_window_safe() {
        let has_win: bool = kani::any();
        let frame_win: u64 = kani::any();
        let has_rem: bool = kani::any();
        let rem: i64 = kani::any();
        let uncomp: i64 = kani::any();
        let dict_mem: i64 = kani::any();
        let payload_mem: i64 = kani::any();

        let res = compute_extraction_zstd_max_window(
            if has_win { Some(frame_win) } else { None },
            if has_rem { Some(rem) } else { None },
            uncomp,
            dict_mem,
            payload_mem,
        );
        kani::cover!(res.is_ok());
        kani::cover!(res.is_err());
        if let Ok(w) = res {
            if has_win {
                assert!(w <= MAX_ZSTD_WINDOW);
            } else {
                assert!(w >= MIN_ZSTD_WINDOW && w <= MAX_ZSTD_WINDOW);
            }
        }
    }
}
