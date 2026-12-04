//! Cache prewarming and read-only cache verification (`--microfat:prewarm`).

use alloc::string::String;
use alloc::vec::Vec;

use microfat_stub_core::format::ValidatedIndex;
use microfat_stub_core::lifecycle::{add_prewarm_bytes, admit_prewarm_bytes};
use microfat_stub_core::microarch::{parse_normalized_level_rank, TargetArch};
use microfat_stub_core::policy::{encode_hex_sha256, format_u64_decimal};
use microfat_stub_runtime::cache::{
    inspect_cache_entry_at_fd, materialize_and_open_in_dir_fd,
    resolve_existing_cache_dir_for_verify, resolve_or_create_cache_dir_with_path,
    validate_cache_entry_at_fd, CacheVerifyStatus,
};
use microfat_stub_runtime::extract::DispatchVariant;
use microfat_stub_runtime::io::{getenv_bytes, write_stdout, ByteCow, MappedFile};
use microfat_stub_runtime::launcher::{
    as_extraction_source, try_prepare_extraction, SelectedIndex,
};
use microfat_stub_runtime::telemetry::{
    errno_description, monotonic_ns, push_json_escaped, realtime_ns,
};

use crate::{ParsedFullIndex, VariantRef};

const FLAG_PREWARM: &[u8] = b"--microfat:prewarm";
const FLAG_PREWARM_EQ: &[u8] = b"--microfat:prewarm=";

pub struct PrewarmResultItem<'a> {
    pub level: &'a [u8],
    pub sha256_hex: [u8; 64],
    pub uncompressed_size: u64,
    pub cached_path: Vec<u8>,
    pub already_cached: bool,
    pub decompression_us: u64,
    pub valid: bool,
    pub status: &'static str,
    pub error: &'static str,
}

pub fn has_verify_flag(args: &[&[u8]]) -> bool {
    args.iter().any(|&a| a == b"--verify" || a == b"-verify")
}

fn find_variant_index_by_token(index: &ParsedFullIndex<'_>, token: &[u8]) -> Option<usize> {
    let arch = if index.target_arch() == b"arm64" {
        TargetArch::Arm64
    } else {
        TargetArch::Amd64
    };
    let tok_rank = parse_normalized_level_rank(arch, token);
    for i in 0..index.variant_count() {
        let level = index.variant_level(i);
        if level.eq_ignore_ascii_case(token) {
            return Some(i);
        }
        if tok_rank != 0 && parse_normalized_level_rank(arch, level) == tok_rank {
            return Some(i);
        }
    }
    None
}

fn push_unique(out: &mut Vec<usize>, idx: usize) {
    if !out.contains(&idx) {
        out.push(idx);
    }
}

pub fn parse_prewarm_args(
    arg1: &[u8],
    rest_args: &[&[u8]],
    index: &ParsedFullIndex<'_>,
    default_level: Option<&[u8]>,
    initial_json: bool,
    initial_verify: bool,
) -> Result<(Vec<usize>, bool, bool), String> {
    let mut target_indices: Vec<usize> = Vec::new();
    let mut json_output = initial_json;
    let mut verify_only = initial_verify;

    if let Some(val) = arg1.strip_prefix(FLAG_PREWARM_EQ) {
        for raw_tok in val.split(|&b| b == b',') {
            let tok = microfat_stub_core::lifecycle::trim_ascii_ws(raw_tok);
            if tok.is_empty() {
                continue;
            }
            if tok.eq_ignore_ascii_case(b"verify") {
                verify_only = true;
            } else if tok.eq_ignore_ascii_case(b"all") {
                for i in 0..index.variant_count() {
                    push_unique(&mut target_indices, i);
                }
            } else if tok.eq_ignore_ascii_case(b"json") {
                json_output = true;
            } else {
                let Some(idx) = find_variant_index_by_token(index, tok) else {
                    return Err(crate::join_strs(&[
                        "variant level \"",
                        &crate::lossy(tok),
                        "\" not found in binary manifest",
                    ]));
                };
                push_unique(&mut target_indices, idx);
            }
        }
    }

    if crate::info::has_json_flag(rest_args) {
        json_output = true;
    }
    if has_verify_flag(rest_args) {
        verify_only = true;
    }

    if target_indices.is_empty() {
        if let Some(def) = default_level {
            if let Some(idx) = find_variant_index_by_token(index, def) {
                push_unique(&mut target_indices, idx);
            }
        }
    }

    if target_indices.is_empty() {
        return Err(String::from(
            "no compatible selected variant; prewarm requires all or an explicit variant level",
        ));
    }

    Ok((target_indices, json_output, verify_only))
}

fn check_prewarm_admission(index: &ParsedFullIndex<'_>, targets: &[usize]) -> Result<(), String> {
    let mut total = 0u64;
    let mut seen: Vec<([u8; 32], u64)> = Vec::with_capacity(targets.len());
    for &idx in targets {
        let s = index.variant_summary(idx);
        if s.uncompressed_size == 0
            || s.uncompressed_size > microfat_stub_core::format::MAX_PAYLOAD_SIZE
        {
            return Err(crate::join_strs(&[
                "invalid uncompressed size for variant ",
                &crate::lossy(s.level),
            ]));
        }
        if let Some((_, prev_sz)) = seen.iter().find(|(sha, _)| *sha == s.sha256) {
            if *prev_sz != s.uncompressed_size {
                return Err(String::from(
                    "invalid prewarm payload accounting: conflicting declared sizes",
                ));
            }
            continue;
        }
        total = add_prewarm_bytes(total, s.uncompressed_size)
            .ok_or_else(|| String::from("invalid prewarm payload accounting: uint64 overflow"))?;
        seen.push((s.sha256, s.uncompressed_size));
    }
    if !admit_prewarm_bytes(total, None) {
        return Err(String::from(
            "selected logical payload bytes exceed prewarm limit",
        ));
    }
    Ok(())
}

fn join_cache_path(cache_dir: &[u8], sha256_hex: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(cache_dir.len() + 1 + 64);
    out.extend_from_slice(cache_dir);
    if !cache_dir.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(sha256_hex);
    out
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    let mut buf = [0u8; 24];
    out.extend_from_slice(format_u64_decimal(v, &mut buf));
}

fn emit_prewarm_json(app_name: &[u8], cache_dir: &[u8], results: &[PrewarmResultItem<'_>]) {
    let mut out = Vec::with_capacity(512 + results.len() * 256);
    out.extend_from_slice(b"{\n  \"event\": \"prewarm\",\n  \"timestamp_unix_nano\": ");
    push_u64(&mut out, realtime_ns() as u64);
    if !app_name.is_empty() {
        out.extend_from_slice(b",\n  \"app_name\": \"");
        push_json_escaped(&mut out, app_name);
        out.push(b'"');
    }
    out.extend_from_slice(b",\n  \"cache_dir\": \"");
    push_json_escaped(&mut out, cache_dir);
    out.extend_from_slice(b"\",\n  \"results\": [\n");
    for (i, r) in results.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b",\n");
        }
        out.extend_from_slice(b"    {\n      \"level\": \"");
        push_json_escaped(&mut out, r.level);
        out.extend_from_slice(b"\",\n      \"sha256\": \"");
        out.extend_from_slice(&r.sha256_hex);
        out.extend_from_slice(b"\",\n      \"uncompressed_size\": ");
        push_u64(&mut out, r.uncompressed_size);
        out.extend_from_slice(b",\n      \"cached_path\": \"");
        push_json_escaped(&mut out, &r.cached_path);
        out.extend_from_slice(b"\",\n      \"already_cached\": ");
        out.extend_from_slice(if r.already_cached { b"true" } else { b"false" });
        if r.decompression_us > 0 {
            out.extend_from_slice(b",\n      \"decompression_us\": ");
            push_u64(&mut out, r.decompression_us);
        }
        out.extend_from_slice(b",\n      \"valid\": ");
        out.extend_from_slice(if r.valid { b"true" } else { b"false" });
        if !r.status.is_empty() {
            out.extend_from_slice(b",\n      \"status\": \"");
            out.extend_from_slice(r.status.as_bytes());
            out.push(b'"');
        }
        if !r.error.is_empty() {
            out.extend_from_slice(b",\n      \"error\": \"");
            push_json_escaped(&mut out, r.error.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b"\n    }");
    }
    out.extend_from_slice(b"\n  ]\n}\n");
    write_stdout(&out);
}

fn log_json_requested() -> bool {
    getenv_bytes(b"MICROFAT_LOG\0").is_some_and(|v| v.eq_ignore_ascii_case(b"json"))
}

pub fn run_prewarm(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &ParsedFullIndex<'_>,
    default_level: Option<&[u8]>,
    arg1: &[u8],
    rest_args: &[&[u8]],
) -> Result<(), String> {
    let initial_json = arg1.ends_with(b"=json") || crate::info::has_json_flag(rest_args);
    let initial_verify =
        arg1 == FLAG_PREWARM && has_verify_flag(rest_args) || has_verify_flag(rest_args);
    let (targets, json_output, verify_only) = parse_prewarm_args(
        arg1,
        rest_args,
        index,
        default_level,
        initial_json,
        initial_verify,
    )?;
    let emit_json = json_output || log_json_requested();

    // SAFETY: `libc::geteuid` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };

    if verify_only {
        let (dir_fd, cache_dir) = resolve_existing_cache_dir_for_verify(euid)
            .map_err(|err| crate::join_strs(&["resolving cache directory: ", err.msg()]))?;
        let mut results = Vec::with_capacity(targets.len());
        let mut all_valid = true;
        for &idx in &targets {
            let s = index.variant_summary(idx);
            let sha_hex = encode_hex_sha256(&s.sha256);
            let cached_path = join_cache_path(&cache_dir, &sha_hex);
            let (already_cached, valid, status, error) = match inspect_cache_entry_at_fd(
                dir_fd.as_raw_fd(),
                &s.sha256,
                s.uncompressed_size,
                euid,
            ) {
                CacheVerifyStatus::Valid => (true, true, "valid", ""),
                CacheVerifyStatus::Missing(msg) => {
                    all_valid = false;
                    (false, false, "missing", msg)
                }
                CacheVerifyStatus::Corrupted {
                    already_cached,
                    msg,
                } => {
                    all_valid = false;
                    (already_cached, false, "corrupted", msg)
                }
            };
            results.push(PrewarmResultItem {
                level: s.level,
                sha256_hex: sha_hex,
                uncompressed_size: s.uncompressed_size,
                cached_path,
                already_cached,
                decompression_us: 0,
                valid,
                status,
                error,
            });
        }
        if emit_json {
            emit_prewarm_json(index.app_name(), &cache_dir, &results);
        } else {
            for r in &results {
                let mut line = Vec::with_capacity(192);
                if r.valid {
                    line.extend_from_slice(b"[microfat] Cache valid for variant '");
                    line.extend_from_slice(r.level);
                    line.extend_from_slice(b"' at '");
                    line.extend_from_slice(&r.cached_path);
                    line.extend_from_slice(b"' (");
                    push_u64(&mut line, r.uncompressed_size);
                    line.extend_from_slice(b" bytes, sha256: ");
                    line.extend_from_slice(&r.sha256_hex[..12]);
                    line.extend_from_slice(b"...)\n");
                } else {
                    line.extend_from_slice(b"[microfat] Cache invalid for variant '");
                    line.extend_from_slice(r.level);
                    line.extend_from_slice(b"' at '");
                    line.extend_from_slice(&r.cached_path);
                    line.extend_from_slice(b"': status=");
                    line.extend_from_slice(r.status.as_bytes());
                    line.extend_from_slice(b" (");
                    line.extend_from_slice(r.error.as_bytes());
                    line.extend_from_slice(b")\n");
                }
                write_stdout(&line);
            }
        }
        if !all_valid {
            return Err(String::from(
                "cache verification failed for one or more variants",
            ));
        }
        return Ok(());
    }

    check_prewarm_admission(index, &targets)?;
    let (dir_fd, cache_dir) = resolve_or_create_cache_dir_with_path(euid)
        .map_err(|err| crate::join_strs(&["resolving cache directory: ", err.msg()]))?;

    let mut results = Vec::with_capacity(targets.len());
    for &idx in &targets {
        let s = index.variant_summary(idx);
        let sha_hex = encode_hex_sha256(&s.sha256);
        let cached_path = join_cache_path(&cache_dir, &sha_hex);
        let already =
            validate_cache_entry_at_fd(dir_fd.as_raw_fd(), &s.sha256, s.uncompressed_size, euid)
                .map_err(|err| {
                    crate::join_strs(&[
                        "refusal to prewarm over symlink or non-regular file at ",
                        &crate::lossy(&cached_path),
                        ": ",
                        err.msg(),
                    ])
                })?;
        if already.is_some() {
            results.push(PrewarmResultItem {
                level: s.level,
                sha256_hex: sha_hex,
                uncompressed_size: s.uncompressed_size,
                cached_path,
                already_cached: true,
                decompression_us: 0,
                valid: true,
                status: "already_cached",
                error: "",
            });
            continue;
        }

        let summary = DispatchVariant {
            level: s.level,
            sha256: s.sha256,
            uncompressed_size: s.uncompressed_size,
        };
        let selected_idx = match index.variant_ref(idx) {
            VariantRef::V2(v) => {
                let dict = match index {
                    ParsedFullIndex::V2 { header, .. } => header.dict,
                    ParsedFullIndex::V3 { .. } => None,
                };
                SelectedIndex::V2(ValidatedIndex {
                    dict,
                    selected: *v,
                    variant_count: index.variant_count(),
                })
            }
            VariantRef::V3(parsed, v) => SelectedIndex::V3(parsed.into_validated(*v)),
        };
        let (budget, dict_cow) = try_prepare_extraction(&selected_idx, None, src_fd, mapped, false)
            .map_err(|msg| {
                crate::join_strs(&["prewarming variant ", &crate::lossy(s.level), ": ", msg])
            })?;
        let source = as_extraction_source(
            &selected_idx,
            &budget,
            dict_cow.as_ref().map(ByteCow::as_slice),
        );
        let t0 = monotonic_ns();
        materialize_and_open_in_dir_fd(dir_fd.as_raw_fd(), euid, src_fd, mapped, &summary, source)
            .map_err(|err| {
                if err.errno() != 0 {
                    crate::join_strs(&[
                        "prewarming variant ",
                        &crate::lossy(s.level),
                        ": ",
                        err.msg(),
                        ": ",
                        errno_description(err.errno()),
                    ])
                } else {
                    crate::join_strs(&[
                        "prewarming variant ",
                        &crate::lossy(s.level),
                        ": ",
                        err.msg(),
                    ])
                }
            })?;
        let decomp_us = monotonic_ns().saturating_sub(t0) / 1000;
        results.push(PrewarmResultItem {
            level: s.level,
            sha256_hex: sha_hex,
            uncompressed_size: s.uncompressed_size,
            cached_path,
            already_cached: false,
            decompression_us: decomp_us,
            valid: true,
            status: "extracted",
            error: "",
        });
    }

    if emit_json {
        emit_prewarm_json(index.app_name(), &cache_dir, &results);
    } else {
        for r in &results {
            let mut line = Vec::with_capacity(192);
            if r.already_cached {
                line.extend_from_slice(b"[microfat] Variant '");
                line.extend_from_slice(r.level);
                line.extend_from_slice(b"' already cached at '");
                line.extend_from_slice(&r.cached_path);
                line.extend_from_slice(b"'\n");
            } else {
                line.extend_from_slice(b"[microfat] Prewarmed variant '");
                line.extend_from_slice(r.level);
                line.extend_from_slice(b"' to cache at '");
                line.extend_from_slice(&r.cached_path);
                line.extend_from_slice(b"' (");
                push_u64(&mut line, r.uncompressed_size);
                line.extend_from_slice(b" bytes in ");
                push_u64(&mut line, r.decompression_us);
                line.extend_from_slice(b" \xC2\xB5s)\n");
            }
            write_stdout(&line);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use microfat_stub_core::format::{Compression, SelectedVariant, V2Header};

    #[test]
    fn parses_prewarm_flags_levels_and_errors() {
        let index = ParsedFullIndex::V2 {
            header: V2Header {
                version: 2,
                app_name: b"app",
                target_os: b"linux",
                target_arch: b"amd64",
                created_unix: 0,
                dict: None,
                variant_count: 2,
            },
            variants: alloc::vec![
                SelectedVariant {
                    level: b"v1",
                    offset: 100,
                    compressed_size: 10,
                    uncompressed_size: 20,
                    sha256: [1; 32],
                    compression: Compression::Zstd,
                    rank: 1,
                },
                SelectedVariant {
                    level: b"v3",
                    offset: 200,
                    compressed_size: 10,
                    uncompressed_size: 30,
                    sha256: [2; 32],
                    compression: Compression::Zstd,
                    rank: 3,
                },
            ],
        };

        let (ids, json, verify) = parse_prewarm_args(
            b"--microfat:prewarm=all,verify,json",
            &[],
            &index,
            None,
            false,
            false,
        )
        .expect("all,verify,json");
        assert_eq!(ids, alloc::vec![0, 1]);
        assert!(json);
        assert!(verify);

        let (ids2, json2, verify2) = parse_prewarm_args(
            b"--microfat:prewarm=amd64_v3",
            &[b"--json", b"-verify"],
            &index,
            None,
            false,
            false,
        )
        .expect("normalized level + trailing flags");
        assert_eq!(ids2, alloc::vec![1]);
        assert!(json2);
        assert!(verify2);

        let err = parse_prewarm_args(
            b"--microfat:prewarm=v9",
            &[],
            &index,
            Some(b"v1"),
            false,
            false,
        )
        .expect_err("unknown level");
        assert!(err.contains("not found in binary manifest"));

        let no_default_err =
            parse_prewarm_args(b"--microfat:prewarm", &[], &index, None, false, false)
                .expect_err("no compatible selected variant");
        assert!(no_default_err.contains("requires all or an explicit variant level"));
    }
}
