//! Full troubleshooting and lifecycle meta-command launcher for `microfat-stub-full` (`#534`).
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(not(test), deny(clippy::undocumented_unsafe_blocks))]

extern crate alloc;

pub mod info;
pub mod lifecycle;
pub mod prewarm;
pub mod trim;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub(crate) fn join_strs(parts: &[&str]) -> String {
    let cap: usize = parts.iter().map(|s| s.len()).sum();
    let mut out = String::with_capacity(cap);
    for part in parts {
        out.push_str(part);
    }
    out
}

pub(crate) fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

pub(crate) fn dec_u64(v: u64) -> String {
    let mut buf = [0u8; 24];
    let dec = format_u64_decimal(v, &mut buf);
    // SAFETY: `format_u64_decimal` outputs ASCII digits `'0'..='9'` only.
    String::from(unsafe { core::str::from_utf8_unchecked(dec) })
}

pub(crate) fn dec_i32(v: i32) -> String {
    if v < 0 {
        let abs = (-(v as i64)) as u64;
        join_strs(&["-", &dec_u64(abs)])
    } else {
        dec_u64(v as u64)
    }
}

pub(crate) fn oct_u32(mut v: u32) -> String {
    let mut buf = [0u8; 16];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v & 7) as u8;
        v >>= 3;
        if v == 0 {
            break;
        }
    }
    // SAFETY: `buf[i..]` contains ASCII octal digits `'0'..='7'` only.
    let digits = unsafe { core::str::from_utf8_unchecked(&buf[i..]) };
    join_strs(&["0o", digits])
}

pub(crate) fn errno_msg(prefix: &str, e: i32) -> String {
    join_strs(&[prefix, " (errno=", &dec_i32(e), ")"])
}

pub(crate) fn path_errno_msg(prefix: &str, path: &[u8], suffix: &str, e: i32) -> String {
    join_strs(&[prefix, &lossy(path), suffix, " (errno=", &dec_i32(e), ")"])
}

use microfat_stub_core::format::{
    parse_v2_index_all, select_v2_variant, DictMeta, FormatError, SelectedVariant, V2Header,
    INDEX_MAGIC_V2, MAX_INDEX_SIZE,
};
use microfat_stub_core::format_v3::{
    parse_v3_index_all, select_v3_variant, V3FormatError, V3ParsedIndex, V3SelectedVariant,
    INDEX_MAGIC_V3, V3_MACHINE_AARCH64, V3_MACHINE_X86_64,
};
use microfat_stub_core::lifecycle::PublicationIntent;
use microfat_stub_core::microarch::HostCaps;
use microfat_stub_core::policy::format_u64_decimal;
use microfat_stub_runtime::extract::{format_err_msg, v3_format_err_msg};
use microfat_stub_runtime::io::{
    argv_bytes, getenv_bytes, readlink_proc_self_exe, write_stderr, write_stdout, MappedFile,
};
use microfat_stub_runtime::launcher::{
    detect_host_selection_env, exec_selected_binary, selection_failure_msg, BootstrappedExecutable,
    DispatchExecInput, HostSelectionEnv, SelectedIndex,
};
use microfat_stub_runtime::telemetry::{fatal, push_json_escaped, realtime_ns};

const FLAG_HELP: &[u8] = b"--microfat:help";
const FLAG_INFO: &[u8] = b"--microfat:info";
const FLAG_PREWARM: &[u8] = b"--microfat:prewarm";
const FLAG_TRIM: &[u8] = b"--microfat:trim";
const FLAG_SPECIALIZE: &[u8] = b"--microfat:specialize";
const FLAG_TRIM_TO: &[u8] = b"--microfat:trim-to";
const FLAG_SPECIALIZE_TO: &[u8] = b"--microfat:specialize-to";
const FLAG_OPTIMIZE: &[u8] = b"--microfat:optimize";
const FLAG_OPTIMIZE_TO: &[u8] = b"--microfat:optimize-to";

pub struct VariantSummary<'a> {
    pub level: &'a [u8],
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub sha256: [u8; 32],
    pub compression: &'static str,
}

pub struct IndexDiagnostics {
    pub container_format: &'static str,
    pub total_block_count: usize,
    pub unique_block_count: usize,
    pub deduplicated_block_count: usize,
    pub elffilter_version: &'static str,
}

pub enum VariantRef<'a, 'b> {
    V2(&'b SelectedVariant<'a>),
    V3(&'b V3ParsedIndex<'a>, &'b V3SelectedVariant<'a>),
}

pub enum ParsedFullIndex<'a> {
    V2 {
        header: V2Header<'a>,
        variants: Vec<SelectedVariant<'a>>,
    },
    V3 {
        parsed: V3ParsedIndex<'a>,
        variants: Vec<V3SelectedVariant<'a>>,
    },
}

impl<'a> ParsedFullIndex<'a> {
    pub fn format_version(&self) -> u16 {
        match self {
            Self::V2 { header, .. } => header.version,
            Self::V3 { .. } => 3,
        }
    }

    pub fn app_name(&self) -> &'a [u8] {
        match self {
            Self::V2 { header, .. } => header.app_name,
            Self::V3 { parsed, .. } => parsed.header.app_name,
        }
    }

    pub fn target_os(&self) -> &'a [u8] {
        match self {
            Self::V2 { header, .. } => header.target_os,
            Self::V3 { parsed, .. } => parsed.header.target_os,
        }
    }

    pub fn target_arch(&self) -> &'a [u8] {
        match self {
            Self::V2 { header, .. } => header.target_arch,
            Self::V3 { parsed, .. } => parsed.header.target_arch,
        }
    }

    pub fn dict_summary(&self) -> Option<(u64, u64, u32, [u8; 32])> {
        match self {
            Self::V2 { header, .. } => header
                .dict
                .map(|d: DictMeta| (d.offset, d.size, d.id, d.sha256)),
            Self::V3 { parsed, .. } => parsed
                .dict
                .filter(|_| parsed.header.has_dict)
                .map(|d| (d.offset, u64::from(d.size), d.id, d.sha256)),
        }
    }

    pub fn variant_count(&self) -> usize {
        match self {
            Self::V2 { variants, .. } => variants.len(),
            Self::V3 { variants, .. } => variants.len(),
        }
    }

    pub fn variant_level(&self, idx: usize) -> &'a [u8] {
        match self {
            Self::V2 { variants, .. } => variants[idx].level,
            Self::V3 { variants, .. } => variants[idx].level,
        }
    }

    pub fn variant_ref(&self, idx: usize) -> VariantRef<'a, '_> {
        match self {
            Self::V2 { variants, .. } => VariantRef::V2(&variants[idx]),
            Self::V3 { parsed, variants } => VariantRef::V3(parsed, &variants[idx]),
        }
    }

    pub fn variant_summary(&self, idx: usize) -> VariantSummary<'a> {
        match self {
            Self::V2 { variants, .. } => {
                let v = &variants[idx];
                VariantSummary {
                    level: v.level,
                    offset: v.offset,
                    compressed_size: v.compressed_size,
                    uncompressed_size: v.uncompressed_size,
                    sha256: v.sha256,
                    compression: v.compression.as_str(),
                }
            }
            Self::V3 { parsed, variants } => summarize_v3_variant(parsed, &variants[idx]),
        }
    }

    pub fn diagnostics(&self) -> IndexDiagnostics {
        match self {
            Self::V2 { .. } => IndexDiagnostics {
                container_format: "v2",
                total_block_count: 0,
                unique_block_count: 0,
                deduplicated_block_count: 0,
                elffilter_version: "",
            },
            Self::V3 { parsed, variants } => {
                let mut total_refs = 0usize;
                let mut any_filtered = false;
                for v in variants {
                    total_refs = total_refs.saturating_add(v.extent_count as usize);
                    for ext in v.extents(parsed.header.machine).flatten() {
                        if ext.filtered {
                            any_filtered = true;
                        }
                    }
                }
                let unique = parsed.block_count as usize;
                let dedup = total_refs.saturating_sub(unique);
                let elffilter_version = if any_filtered
                    && (parsed.header.machine == V3_MACHINE_X86_64
                        || parsed.header.machine == V3_MACHINE_AARCH64)
                {
                    "bcj-rip+arm64-v1"
                } else {
                    "none"
                };
                IndexDiagnostics {
                    container_format: "v3",
                    total_block_count: total_refs,
                    unique_block_count: unique,
                    deduplicated_block_count: dedup,
                    elffilter_version,
                }
            }
        }
    }
}

fn summarize_v3_variant<'a>(
    parsed: &V3ParsedIndex<'a>,
    v: &V3SelectedVariant<'a>,
) -> VariantSummary<'a> {
    let mut min_offset = 0u64;
    let mut has_block = false;
    let mut comp_size = 0u64;
    let mut comp_name: Option<&'static str> = None;
    let mut seen = vec![0u64; (parsed.block_count as usize).div_ceil(64)];

    for ext in v.extents(parsed.header.machine).flatten() {
        let Some(blk) = parsed.block_meta(ext.block_idx) else {
            continue;
        };
        if !has_block || blk.offset < min_offset {
            min_offset = blk.offset;
            has_block = true;
        }
        let idx = ext.block_idx as usize;
        let word = idx / 64;
        let bit = 1u64 << (idx % 64);
        if let Some(slot) = seen.get_mut(word) {
            if (*slot & bit) == 0 {
                *slot |= bit;
                comp_size = comp_size.saturating_add(u64::from(blk.compressed_size));
            }
        }
        let cname = blk.codec.as_str();
        comp_name = match comp_name {
            None => Some(cname),
            Some(prev) if prev == cname => Some(prev),
            Some(_) => Some("mixed"),
        };
    }

    VariantSummary {
        level: v.level,
        offset: min_offset,
        compressed_size: comp_size,
        uncompressed_size: v.uncompressed_size,
        sha256: v.orig_sha256,
        compression: comp_name.unwrap_or("zstd"),
    }
}

fn emit_meta_error_and_exit(msg: &str) -> ! {
    if getenv_bytes(b"MICROFAT_LOG\0").is_some_and(|v| v.eq_ignore_ascii_case(b"json")) {
        let mut out = Vec::with_capacity(128 + msg.len());
        out.extend_from_slice(b"[microfat] {\"event\":\"dispatch_error\",\"timestamp_unix_nano\":");
        let mut ts_buf = [0u8; 24];
        out.extend_from_slice(format_u64_decimal(realtime_ns() as u64, &mut ts_buf));
        out.extend_from_slice(b",\"stage\":\"launcher_main\",\"error\":\"");
        push_json_escaped(&mut out, msg.as_bytes());
        out.extend_from_slice(b"\"}\n");
        write_stderr(&out);
    }
    write_stderr(b"[microfat] error: ");
    write_stderr(msg.as_bytes());
    write_stderr(b"\n");
    // SAFETY: terminates process with exit code 1 after writing error output.
    unsafe { libc::_exit(1) }
}

fn exit_ok() -> ! {
    // SAFETY: terminates process cleanly after completing meta-command.
    unsafe { libc::_exit(0) }
}

fn format_selection_failure(msg: &str) -> String {
    if msg.starts_with("selecting compatible CPU microarchitecture variant:") {
        String::from(msg)
    } else {
        join_strs(&["selecting compatible CPU microarchitecture variant: ", msg])
    }
}

fn run_trim_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    file_size: u64,
    index: &ParsedFullIndex<'_>,
    selected_idx: usize,
    out_fd: libc::c_int,
) -> Result<(), String> {
    match index {
        ParsedFullIndex::V2 { header, variants } => trim::trim_v2_to_fd(
            src_fd,
            mapped,
            file_size,
            header,
            variants,
            &variants[selected_idx],
            out_fd,
        ),
        ParsedFullIndex::V3 { parsed, variants } => trim::trim_v3_to_fd(
            src_fd,
            mapped,
            file_size,
            parsed,
            &variants[selected_idx],
            out_fd,
        ),
    }
}

fn run_optimize_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &ParsedFullIndex<'_>,
    selected_idx: usize,
    out_fd: libc::c_int,
) -> Result<(), String> {
    match index {
        ParsedFullIndex::V2 { header, variants } => {
            trim::extract_v2_to_fd(src_fd, mapped, header, &variants[selected_idx], out_fd)
        }
        ParsedFullIndex::V3 { parsed, variants } => {
            trim::extract_v3_to_fd(src_fd, mapped, parsed, &variants[selected_idx], out_fd)
        }
    }
}

fn resolve_real_inplace_path(self_path: &[u8]) -> Result<(Vec<u8>, bool), String> {
    let Ok(cstr) = microfat_stub_runtime::io::bytes_to_cstr(self_path) else {
        return Ok((self_path.to_vec(), false));
    };
    let mut buf = [0u8; 4096];
    // SAFETY: `cstr` is NUL-terminated and `buf` is valid writable memory.
    let n = unsafe { libc::realpath(cstr.as_ptr().cast(), buf.as_mut_ptr().cast()) };
    if n.is_null() {
        return Ok((self_path.to_vec(), false));
    }
    // SAFETY: `realpath` wrote a NUL-terminated path into `buf`.
    let resolved = unsafe { core::ffi::CStr::from_ptr(n) }.to_bytes().to_vec();
    let changed = resolved.as_slice() != self_path;
    Ok((resolved, changed))
}

fn emit_symlink_notice(self_path: &[u8], real_path: &[u8]) {
    let mut msg = Vec::with_capacity(64 + self_path.len() + real_path.len());
    msg.extend_from_slice(b"[microfat] Notice: resolved symlink '");
    msg.extend_from_slice(self_path);
    msg.extend_from_slice(b"' -> target '");
    msg.extend_from_slice(real_path);
    msg.extend_from_slice(b"'\n");
    write_stdout(&msg);
}

#[allow(clippy::too_many_arguments)]
fn handle_meta_dispatch(
    arg1: &[u8],
    rest_args: &[&[u8]],
    all_meta_args: &[&[u8]],
    self_path: &[u8],
    exe_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    file_size: u64,
    index: &ParsedFullIndex<'_>,
    host_caps: HostCaps,
    policy_applied: Option<&'static str>,
    override_reason: Option<&[u8]>,
    selected_idx: Option<usize>,
    selection_err: Option<&str>,
) -> bool {
    if let Some(sel_err) = selection_err {
        if arg1 == FLAG_HELP {
            info::print_help(
                index,
                host_caps,
                None,
                policy_applied,
                override_reason,
                Some(sel_err),
            );
            exit_ok();
        }
        if lifecycle::is_prefix_or_exact(arg1, FLAG_INFO) {
            let json_out = info::is_info_json(arg1, rest_args);
            info::print_info(
                index,
                host_caps,
                None,
                policy_applied,
                override_reason,
                file_size,
                json_out,
                Some(sel_err),
            );
            exit_ok();
        }
        if lifecycle::is_prefix_or_exact(arg1, FLAG_PREWARM) {
            if let Err(e) = prewarm::run_prewarm(exe_fd, mapped, index, None, arg1, rest_args) {
                emit_meta_error_and_exit(&e);
            }
            exit_ok();
        }
        return false;
    }

    let Some(sel_idx) = selected_idx else {
        return false;
    };

    let mut opts = lifecycle::LifecycleOptions::default();
    if lifecycle::is_image_mutation(arg1) {
        if let Err(e) = lifecycle::validate_deployment_path(self_path, exe_fd) {
            emit_meta_error_and_exit(&e);
        }
        match lifecycle::parse_lifecycle_options(all_meta_args) {
            Ok(parsed) => opts = parsed,
            Err(e) => emit_meta_error_and_exit(&e),
        }
    }

    if arg1 == FLAG_HELP {
        info::print_help(
            index,
            host_caps,
            Some(sel_idx),
            policy_applied,
            override_reason,
            None,
        );
        exit_ok();
    }
    if lifecycle::is_prefix_or_exact(arg1, FLAG_INFO) {
        let json_out = info::is_info_json(arg1, rest_args);
        info::print_info(
            index,
            host_caps,
            Some(sel_idx),
            policy_applied,
            override_reason,
            file_size,
            json_out,
            None,
        );
        exit_ok();
    }
    if lifecycle::is_prefix_or_exact(arg1, FLAG_PREWARM) {
        let def_lvl = index.variant_level(sel_idx);
        if let Err(e) = prewarm::run_prewarm(exe_fd, mapped, index, Some(def_lvl), arg1, rest_args)
        {
            emit_meta_error_and_exit(&e);
        }
        exit_ok();
    }

    let sel_level = index.variant_level(sel_idx);
    if arg1 == FLAG_TRIM || arg1 == FLAG_SPECIALIZE {
        let mut msg = Vec::with_capacity(128);
        msg.extend_from_slice(b"[microfat] Trimming binary in-place to variant '");
        msg.extend_from_slice(sel_level);
        msg.extend_from_slice(b"' (keeping launcher stub & auto-tuning)...\n");
        write_stdout(&msg);

        let Ok((real_path, changed)) = resolve_real_inplace_path(self_path) else {
            emit_meta_error_and_exit("resolving executable target path failed");
        };
        if changed {
            emit_symlink_notice(self_path, &real_path);
        }
        if let Err(e) = lifecycle::execute_transaction(
            &real_path,
            exe_fd,
            &real_path,
            PublicationIntent::ReplaceSource,
            opts,
            |staged| run_trim_to_fd(exe_fd, mapped, file_size, index, sel_idx, staged),
        ) {
            emit_meta_error_and_exit(&e);
        }
        let mut done = Vec::with_capacity(128);
        done.extend_from_slice(b"[microfat] Successfully trimmed '");
        done.extend_from_slice(self_path);
        done.extend_from_slice(b"'\n");
        write_stdout(&done);
        exit_ok();
    }

    if lifecycle::is_prefix_or_exact(arg1, FLAG_TRIM_TO)
        || lifecycle::is_prefix_or_exact(arg1, FLAG_SPECIALIZE_TO)
    {
        let target = match lifecycle::extract_target_path(
            arg1,
            rest_args,
            FLAG_TRIM_TO,
            Some(FLAG_SPECIALIZE_TO),
        ) {
            Ok(t) => lifecycle::clean_posix_path(&t),
            Err(e) => emit_meta_error_and_exit(&e),
        };
        let mut msg = Vec::with_capacity(128);
        msg.extend_from_slice(b"[microfat] Trimming variant '");
        msg.extend_from_slice(sel_level);
        msg.extend_from_slice(b"' to '");
        msg.extend_from_slice(&target);
        msg.extend_from_slice(b"' (single-variant fat binary)...\n");
        write_stdout(&msg);

        if let Err(e) = lifecycle::execute_transaction(
            self_path,
            exe_fd,
            &target,
            PublicationIntent::CreateOnly,
            opts,
            |staged| run_trim_to_fd(exe_fd, mapped, file_size, index, sel_idx, staged),
        ) {
            emit_meta_error_and_exit(&e);
        }
        let mut done = Vec::with_capacity(128);
        done.extend_from_slice(b"[microfat] Successfully created trimmed fat binary '");
        done.extend_from_slice(&target);
        done.extend_from_slice(b"'\n");
        write_stdout(&done);
        exit_ok();
    }

    if arg1 == FLAG_OPTIMIZE {
        let mut msg = Vec::with_capacity(128);
        msg.extend_from_slice(b"[microfat] Optimizing binary in-place to variant '");
        msg.extend_from_slice(sel_level);
        msg.extend_from_slice(b"' (raw uncompressed ELF)...\n");
        write_stdout(&msg);

        let Ok((real_path, changed)) = resolve_real_inplace_path(self_path) else {
            emit_meta_error_and_exit("resolving executable target path failed");
        };
        if changed {
            emit_symlink_notice(self_path, &real_path);
        }
        if let Err(e) = lifecycle::execute_transaction(
            &real_path,
            exe_fd,
            &real_path,
            PublicationIntent::ReplaceSource,
            opts,
            |staged| run_optimize_to_fd(exe_fd, mapped, index, sel_idx, staged),
        ) {
            emit_meta_error_and_exit(&e);
        }
        let mut done = Vec::with_capacity(128);
        done.extend_from_slice(b"[microfat] Successfully replaced '");
        done.extend_from_slice(self_path);
        done.extend_from_slice(b"' with ");
        done.extend_from_slice(sel_level);
        done.extend_from_slice(b" binary\n");
        write_stdout(&done);
        exit_ok();
    }

    if lifecycle::is_prefix_or_exact(arg1, FLAG_OPTIMIZE_TO) {
        let target = match lifecycle::extract_target_path(arg1, rest_args, FLAG_OPTIMIZE_TO, None) {
            Ok(t) => lifecycle::clean_posix_path(&t),
            Err(e) => emit_meta_error_and_exit(&e),
        };
        let mut msg = Vec::with_capacity(128);
        msg.extend_from_slice(b"[microfat] Extracting variant '");
        msg.extend_from_slice(sel_level);
        msg.extend_from_slice(b"' to '");
        msg.extend_from_slice(&target);
        msg.extend_from_slice(b"'...\n");
        write_stdout(&msg);

        if let Err(e) = lifecycle::execute_transaction(
            self_path,
            exe_fd,
            &target,
            PublicationIntent::CreateOnly,
            opts,
            |staged| run_optimize_to_fd(exe_fd, mapped, index, sel_idx, staged),
        ) {
            emit_meta_error_and_exit(&e);
        }
        let mut done = Vec::with_capacity(128);
        done.extend_from_slice(b"[microfat] Successfully materialized '");
        done.extend_from_slice(&target);
        done.extend_from_slice(b"'\n");
        write_stdout(&done);
        exit_ok();
    }

    false
}

/// Entrypoint for `microfat-stub-full` (`SPEC-0006`, `SPEC-0009`, `SPEC-0010`).
///
/// # Safety
/// Caller (`libc` C runtime) must provide a valid `argc` and NULL-terminated `argv`.
pub unsafe fn run_full_launcher(argc: libc::c_int, argv: *const *const libc::c_char) -> ! {
    let boot = BootstrappedExecutable::open_self();
    let index_cow = boot.read_verified_index();
    let index_slice = index_cow.as_slice();

    let parsed_full = if index_slice.starts_with(INDEX_MAGIC_V3) {
        let mut variants = Vec::new();
        let parsed =
            parse_v3_index_all(index_slice, boot.trailer.index_offset, |v| variants.push(v))
                .unwrap_or_else(|e| fatal(v3_format_err_msg(e)));
        ParsedFullIndex::V3 { parsed, variants }
    } else if index_slice.starts_with(INDEX_MAGIC_V2) {
        if (boot.trailer.index_size as u64) > MAX_INDEX_SIZE {
            fatal(format_err_msg(FormatError::InvalidIndexSize));
        }
        let mut variants = Vec::new();
        let header =
            parse_v2_index_all(index_slice, boot.trailer.index_offset, |v| variants.push(v))
                .unwrap_or_else(|e| fatal(format_err_msg(e)));
        ParsedFullIndex::V2 { header, variants }
    } else {
        fatal(format_err_msg(FormatError::InvalidMagic));
    };

    let HostSelectionEnv {
        host_caps,
        policy,
        policy_applied,
        override_reason,
    } = detect_host_selection_env();

    let (selected_idx, selection_err_msg, selected_for_exec): (
        Option<usize>,
        Option<String>,
        Option<SelectedIndex<'_>>,
    ) = match &parsed_full {
        ParsedFullIndex::V2 { header, variants } => {
            match select_v2_variant(header.target_arch, variants, host_caps, &policy) {
                Ok(sel) => {
                    let pos = variants.iter().position(|v| v.level == sel.level);
                    let validated = SelectedIndex::V2(microfat_stub_core::format::ValidatedIndex {
                        dict: header.dict,
                        selected: sel,
                        variant_count: header.variant_count,
                    });
                    (pos, None, Some(validated))
                }
                Err(FormatError::NoCompatibleVariant) => {
                    let msg = selection_failure_msg(host_caps, &policy);
                    (None, Some(format_selection_failure(msg)), None)
                }
                Err(e) => (
                    None,
                    Some(format_selection_failure(format_err_msg(e))),
                    None,
                ),
            }
        }
        ParsedFullIndex::V3 { parsed, variants } => {
            match select_v3_variant(parsed.header.target_arch, variants, host_caps, &policy) {
                Ok(sel) => {
                    let pos = variants.iter().position(|v| v.level == sel.level);
                    let validated = SelectedIndex::V3(parsed.into_validated(sel));
                    (pos, None, Some(validated))
                }
                Err(V3FormatError::NoCompatibleVariant) => {
                    let msg = selection_failure_msg(host_caps, &policy);
                    (None, Some(format_selection_failure(msg)), None)
                }
                Err(e) => (
                    None,
                    Some(format_selection_failure(v3_format_err_msg(e))),
                    None,
                ),
            }
        }
    };

    let argc_usize = argc.max(0) as usize;
    let mut all_args: Vec<&[u8]> = Vec::with_capacity(argc_usize);
    for i in 0..argc_usize {
        // SAFETY: caller guarantees `argv` has at least `argc` C-string elements.
        if let Some(arg) = unsafe { argv_bytes(argc, argv, i) } {
            all_args.push(arg);
        }
    }

    if all_args.len() > 1 {
        let arg1 = all_args[1];
        let rest_args = &all_args[2..];
        let meta_args = &all_args[1..];
        let argv0_fallback = all_args.first().copied().unwrap_or(b"microfat");
        let self_path = readlink_proc_self_exe(argv0_fallback);
        let _ = handle_meta_dispatch(
            arg1,
            rest_args,
            meta_args,
            &self_path,
            boot.exe_fd.as_raw_fd(),
            boot.mapped.as_ref(),
            boot.file_size,
            &parsed_full,
            host_caps,
            policy_applied,
            override_reason.as_deref(),
            selected_idx,
            selection_err_msg.as_deref(),
        );
    }

    let Some(validated) = selected_for_exec else {
        let msg = selection_err_msg
            .as_deref()
            .unwrap_or("no compatible CPU microarchitecture variant");
        fatal(msg);
    };

    // SAFETY: caller guarantees `argc` and `argv` are valid C runtime arguments.
    unsafe {
        exec_selected_binary(DispatchExecInput {
            argc,
            argv,
            diag_mode: boot.diag_mode,
            start_ns: boot.start_ns,
            host_caps,
            policy_applied,
            override_reason: override_reason.as_deref(),
            exe_fd: boot.exe_fd.as_raw_fd(),
            mapped: boot.mapped.as_ref(),
            validated: &validated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use microfat_stub_core::format_v3::{
        V3BlockCodec, V3ValidatedHeader, V3_BLOCK_META_WIRE_SIZE, V3_MAX_BLOCKS,
        V3_MAX_EXTENTS_PER_VARIANT,
    };

    #[test]
    fn summarize_v3_variant_deduplicates_max_blocks_with_bitset() {
        const BLOCK_COUNT: u32 = V3_MAX_BLOCKS as u32;
        const EXTENT_COUNT: u32 = V3_MAX_EXTENTS_PER_VARIANT;
        const RAW_SIZE: u32 = 4096;

        let mut block_pool_bytes =
            Vec::with_capacity((BLOCK_COUNT as usize) * V3_BLOCK_META_WIRE_SIZE);
        let mut block_offset = 1024u64;
        for i in 0..BLOCK_COUNT {
            let comp_size = 100 + (i % 13);
            block_pool_bytes.extend_from_slice(&block_offset.to_le_bytes());
            block_pool_bytes.extend_from_slice(&comp_size.to_le_bytes());
            block_pool_bytes.extend_from_slice(&RAW_SIZE.to_le_bytes());
            block_pool_bytes.push(V3BlockCodec::Zstd.to_byte());
            block_pool_bytes.extend_from_slice(&[i as u8; 32]);
            block_offset += u64::from(comp_size);
        }

        // Reference every even block twice across 65,536 extents, plus swap the last
        // extent to reference the highest valid block (65,535) to verify the tail bit
        // of the 1,024-word bitset and deduplication across repeated blocks.
        let mut extents_bytes = Vec::with_capacity((EXTENT_COUNT as usize) * 17);
        let mut expected_compressed = 0u64;
        let mut unique_seen = vec![false; BLOCK_COUNT as usize];
        for ext_i in 0..EXTENT_COUNT {
            let block_idx = if ext_i == EXTENT_COUNT - 1 {
                BLOCK_COUNT - 1
            } else {
                (ext_i % (BLOCK_COUNT / 2)) * 2
            };
            let var_off = u64::from(ext_i) * u64::from(RAW_SIZE);
            extents_bytes.extend_from_slice(&block_idx.to_le_bytes());
            extents_bytes.extend_from_slice(&var_off.to_le_bytes());
            extents_bytes.extend_from_slice(&RAW_SIZE.to_le_bytes());
            extents_bytes.push(0);

            if !unique_seen[block_idx as usize] {
                unique_seen[block_idx as usize] = true;
                expected_compressed += u64::from(100 + (block_idx % 13));
            }
        }

        let parsed = V3ParsedIndex {
            header: V3ValidatedHeader {
                app_name: b"demo",
                target_os: b"linux",
                target_arch: b"amd64",
                created_unix: 1,
                machine: V3_MACHINE_X86_64,
                has_dict: false,
            },
            dict: None,
            block_count: BLOCK_COUNT,
            block_pool_bytes: &block_pool_bytes,
            variant_count: 1,
        };
        let variant = V3SelectedVariant {
            level: b"v3",
            filtered: false,
            uncompressed_size: u64::from(EXTENT_COUNT) * u64::from(RAW_SIZE),
            orig_sha256: [0xAB; 32],
            exec_range_count: 0,
            exec_ranges_bytes: b"",
            extent_count: EXTENT_COUNT,
            extents_bytes: &extents_bytes,
            rank: 3,
        };

        let summary = summarize_v3_variant(&parsed, &variant);
        assert_eq!(summary.level, b"v3");
        assert_eq!(summary.offset, 1024);
        assert_eq!(summary.compressed_size, expected_compressed);
        assert_eq!(
            summary.uncompressed_size,
            u64::from(EXTENT_COUNT) * u64::from(RAW_SIZE)
        );
        assert_eq!(summary.sha256, [0xAB; 32]);
        assert_eq!(summary.compression, "zstd");
    }
}
