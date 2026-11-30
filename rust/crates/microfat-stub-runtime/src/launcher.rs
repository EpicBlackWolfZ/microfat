//! Main self-dispatch orchestration shared by `microfat-stub-minimal` and `microfat-stub-full`.

use alloc::vec::Vec;

use microfat_stub_core::format::{
    parse_and_select_v2_index_with_policy, parse_trailer, FormatError, SelectedVariant,
    TRAILER_SIZE,
};
use microfat_stub_core::microarch::{is_compatible_level, HostCaps};
use microfat_stub_core::policy::{resolve_exec_mode_from, DiagMode, ExecMode};
use microfat_stub_core::protocols::{
    auto_dispatch_step, may_access_env_or_cache, DispatchAction, WarmLookupStatus,
};

use crate::cache::{
    ensure_secure_cache_dir, materialize_and_open_in_dir_fd, try_warm_cache, CacheOutcome,
};
use crate::cgroup_linux::{resolve_cgroup_limits_custom, CgroupLimits};
use crate::cpuid::{detect_host_caps, is_skylake_x_or_cascade_lake};
use crate::env::{build_runtime_exec_env, resolve_selection_policy_full};
use crate::extract::{
    check_extraction_budget, extract_variant_to_fd, format_err_msg, load_verified_dict,
};
use crate::io::{
    argv_bytes, fstat_fd, getenv_bytes, open_cstr_readonly, read_range, readlink_proc_self_exe,
    write_stderr, ByteCow, CacheError, MappedFile,
};
use crate::memfd::{create_sealable_memfd, exec_verified_fd, seal_verified_memfd};
use crate::privilege::check_unprivileged;
use crate::sha256_hw::FastSha256;
use crate::telemetry::{
    emit_dispatch_telemetry, fatal, fatal_pair, monotonic_ns, resolve_diag_mode,
};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum StubProfile {
    Minimal,
    Full,
}

#[derive(Clone, Copy)]
struct DispatchContext<'a> {
    original_exe: &'a [u8],
    diag_mode: DiagMode,
    start_ns: u64,
    host_caps: HostCaps,
    selected: &'a SelectedVariant<'a>,
    policy_applied: Option<&'static str>,
    override_reason: Option<&'a [u8]>,
    cgroup_limits: Option<CgroupLimits>,
}

fn prepare_dispatch_env(
    ctx: &DispatchContext<'_>,
    exec_mode_str: &[u8],
    cold_extract: bool,
    decomp_ns: u64,
) -> Vec<Vec<u8>> {
    let env_lines = build_runtime_exec_env(
        ctx.original_exe,
        ctx.host_caps,
        ctx.selected,
        exec_mode_str,
        ctx.policy_applied,
        ctx.override_reason,
        ctx.cgroup_limits,
    );
    let total_ns = if ctx.diag_mode != DiagMode::Off {
        monotonic_ns().saturating_sub(ctx.start_ns)
    } else {
        0
    };
    emit_dispatch_telemetry(
        ctx.diag_mode,
        ctx.host_caps,
        ctx.selected,
        exec_mode_str,
        ctx.policy_applied,
        ctx.override_reason,
        ctx.cgroup_limits,
        &env_lines,
        cold_extract,
        decomp_ns,
        total_ns,
    );
    env_lines
}

fn refuse_meta_command(profile: StubProfile) -> ! {
    match profile {
        StubProfile::Minimal => fatal("meta-commands are disabled in minimal launcher stub profile"),
        StubProfile::Full => fatal(
            "meta-commands in microfat-stub-full are scaffolded and will be completed in #534; run without --microfat:* flags or use microfat CLI",
        ),
    }
}

/// Runs the production Rust self-dispatching launcher for `profile`.
///
/// # Safety
/// Caller must pass a valid `argc` and NULL-terminated C `argv` vector from C runtime startup.
pub unsafe fn run_launcher(
    profile: StubProfile,
    argc: libc::c_int,
    argv: *const *const libc::c_char,
) -> ! {
    let phase = check_unprivileged();
    if !may_access_env_or_cache(phase.privilege_checked, phase.unprivileged_ok) {
        fatal("privilege verification gate rejected environment/cache access");
    }

    let diag_mode = resolve_diag_mode();
    let start_ns = if diag_mode != DiagMode::Off {
        monotonic_ns()
    } else {
        0
    };

    let exe_fd = open_cstr_readonly(c"/proc/self/exe")
        .unwrap_or_else(|_| fatal("cannot open /proc/self/exe"));
    let st = fstat_fd(exe_fd.as_raw_fd()).unwrap_or_else(|| fatal("cannot stat /proc/self/exe"));
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        fatal("/proc/self/exe is not a regular file");
    }
    let Ok(file_size) = u64::try_from(st.st_size) else {
        fatal("negative executable size");
    };
    if file_size < TRAILER_SIZE as u64 {
        fatal(format_err_msg(FormatError::TooSmall));
    }

    let mapped = MappedFile::try_map_fd(exe_fd.as_raw_fd(), file_size);
    let trailer_cow = read_range(
        exe_fd.as_raw_fd(),
        mapped.as_ref(),
        file_size - TRAILER_SIZE as u64,
        TRAILER_SIZE,
        "cannot read trailer",
    );
    let trailer_arr: &[u8; TRAILER_SIZE] = trailer_cow
        .as_slice()
        .try_into()
        .unwrap_or_else(|_| fatal("cannot read trailer"));
    let trailer =
        parse_trailer(file_size, trailer_arr).unwrap_or_else(|e| fatal(format_err_msg(e)));

    let index_cow = read_range(
        exe_fd.as_raw_fd(),
        mapped.as_ref(),
        trailer.index_offset,
        trailer.index_size,
        "cannot read index",
    );
    let index_slice = index_cow.as_slice();
    if index_slice.len() != trailer.index_size {
        fatal(format_err_msg(FormatError::InvalidIndexSize));
    }
    if FastSha256::digest(index_slice) != trailer.expected_index_sha256 {
        fatal(format_err_msg(FormatError::IndexChecksumMismatch));
    }

    // SAFETY: caller guarantees `argc` and `argv` are valid C runtime arguments.
    let is_meta_cmd =
        unsafe { argv_bytes(argc, argv, 1) }.is_some_and(|a| a.starts_with(b"--microfat:"));
    let host_caps = detect_host_caps();
    let (policy, policy_applied, override_reason) = resolve_selection_policy_full(
        host_caps,
        getenv_bytes(b"MICROFAT_FORCE_LEVEL\0"),
        getenv_bytes(b"MICROFAT_MAX_LEVEL\0"),
        getenv_bytes(b"MICROFAT_DISABLE_VARIANTS\0"),
        getenv_bytes(b"MICROFAT_POLICY\0"),
        getenv_bytes(b"MICROFAT_AVX512_DOWNCLOCK_PROTECTION\0"),
        is_skylake_x_or_cascade_lake(),
    );
    let validated = match parse_and_select_v2_index_with_policy(
        index_slice,
        trailer.index_offset,
        host_caps.expected_arch_bytes(),
        host_caps,
        &policy,
    ) {
        Ok(v) => v,
        Err(FormatError::NoCompatibleVariant) => {
            if is_meta_cmd {
                refuse_meta_command(profile);
            }
            match policy.force_rank {
                Some(0) => {
                    fatal("selecting compatible CPU microarchitecture variant: unknown forced level")
                }
                Some(r) if !is_compatible_level(host_caps, r) => fatal(
                    "selecting compatible CPU microarchitecture variant: forced variant is incompatible with host CPU hardware",
                ),
                Some(_) => fatal(
                    "selecting compatible CPU microarchitecture variant: requested variant is not embedded in the fat binary",
                ),
                None => fatal(format_err_msg(FormatError::NoCompatibleVariant)),
            }
        }
        Err(e) => fatal(format_err_msg(e)),
    };

    if is_meta_cmd {
        refuse_meta_command(profile);
    }

    // SAFETY: caller guarantees `argc` and `argv` are valid C runtime arguments.
    let argv0_fallback = unsafe { argv_bytes(argc, argv, 0) }.unwrap_or(b"microfat");
    let original_exe = readlink_proc_self_exe(argv0_fallback);
    let cgroup_limits = resolve_cgroup_limits_custom(b"/sys/fs/cgroup", b"/proc/self/cgroup\0");
    let exec_mode = resolve_exec_mode_from(getenv_bytes(b"MICROFAT_EXEC_MODE\0"));
    let dispatch_ctx = DispatchContext {
        original_exe: &original_exe,
        diag_mode,
        start_ns,
        host_caps,
        selected: &validated.selected,
        policy_applied,
        override_reason: override_reason.as_deref(),
        cgroup_limits,
    };

    let mode_code = match exec_mode {
        ExecMode::Auto => 0u8,
        ExecMode::Memfd => 1u8,
        ExecMode::Cache => 2u8,
    };

    if exec_mode == ExecMode::Cache {
        let (warm_status, hit_fd, unsafe_reason) = match try_warm_cache(
            &validated.selected.sha256,
            validated.selected.uncompressed_size,
        ) {
            Ok(CacheOutcome::Hit(fd)) => (WarmLookupStatus::VerifiedHit, Some(fd), ""),
            Ok(CacheOutcome::Miss) => (WarmLookupStatus::MissingOrCorruptSafe, None, ""),
            Err(CacheError::Unsafe(reason)) => (WarmLookupStatus::UnsafeEntry, None, reason),
        };
        let mut decomp_ns: u64 = 0;
        let mut cold_extract = false;
        let target_fd = match auto_dispatch_step(mode_code, warm_status, false, false) {
            DispatchAction::ExecWarmCache => match hit_fd {
                Some(fd) => fd,
                None => fatal("warm cache state invariant violated"),
            },
            DispatchAction::MaterializeCache => {
                cold_extract = true;
                // SAFETY: `libc::geteuid` takes no arguments and cannot fail.
                let euid = unsafe { libc::geteuid() };
                // Validate cache destination (including `ST_NOEXEC`) before extraction (#517).
                let dir_fd = ensure_secure_cache_dir(euid)
                    .unwrap_or_else(|CacheError::Unsafe(msg)| fatal_pair("cache init failed", msg));
                let zstd_max_win = match check_extraction_budget(
                    cgroup_limits,
                    exe_fd.as_raw_fd(),
                    mapped.as_ref(),
                    &validated.selected,
                    validated.dict,
                ) {
                    Ok(w) => w,
                    Err(msg) => fatal(msg),
                };
                let dict_bytes =
                    load_verified_dict(exe_fd.as_raw_fd(), mapped.as_ref(), validated.dict);
                let ds = if diag_mode != DiagMode::Off {
                    monotonic_ns()
                } else {
                    0
                };
                let fd = materialize_and_open_in_dir_fd(
                    dir_fd.as_raw_fd(),
                    euid,
                    exe_fd.as_raw_fd(),
                    mapped.as_ref(),
                    &validated.selected,
                    dict_bytes.as_ref().map(ByteCow::as_slice),
                    zstd_max_win,
                )
                .unwrap_or_else(|msg| fatal_pair("cache materialization failed", msg));
                if diag_mode != DiagMode::Off {
                    decomp_ns = monotonic_ns().saturating_sub(ds);
                }
                drop(dict_bytes);
                fd
            }
            DispatchAction::FailClosed => fatal_pair("unsafe cache state", unsafe_reason),
            DispatchAction::TryMemfd => fatal("unreachable cache dispatch action"),
        };
        let env_lines = prepare_dispatch_env(&dispatch_ctx, b"cache", cold_extract, decomp_ns);
        drop(index_cow);
        drop(trailer_cow);
        drop(mapped);
        drop(exe_fd);
        let _err = exec_verified_fd(target_fd, argc, argv, &env_lines);
        fatal("execve cached descriptor failed");
    }

    let mut warm_hit_exec_failed = false;
    if exec_mode == ExecMode::Auto {
        let (warm_status, hit_fd, unsafe_reason) = match try_warm_cache(
            &validated.selected.sha256,
            validated.selected.uncompressed_size,
        ) {
            Ok(CacheOutcome::Hit(fd)) => (WarmLookupStatus::VerifiedHit, Some(fd), ""),
            Ok(CacheOutcome::Miss) => (WarmLookupStatus::MissingOrCorruptSafe, None, ""),
            Err(CacheError::Unsafe(reason)) => (WarmLookupStatus::UnsafeEntry, None, reason),
        };
        match auto_dispatch_step(mode_code, warm_status, true, false) {
            DispatchAction::ExecWarmCache => {
                if let Some(cached_fd) = hit_fd {
                    let env_lines = prepare_dispatch_env(&dispatch_ctx, b"cache", false, 0);
                    let _err = exec_verified_fd(cached_fd, argc, argv, &env_lines);
                    warm_hit_exec_failed = true;
                }
            }
            DispatchAction::FailClosed => fatal_pair("unsafe warm cache state", unsafe_reason),
            DispatchAction::TryMemfd | DispatchAction::MaterializeCache => {}
        }
    }

    let zstd_max_win = match check_extraction_budget(
        cgroup_limits,
        exe_fd.as_raw_fd(),
        mapped.as_ref(),
        &validated.selected,
        validated.dict,
    ) {
        Ok(w) => w,
        Err(msg) => fatal(msg),
    };

    let dict_bytes = load_verified_dict(exe_fd.as_raw_fd(), mapped.as_ref(), validated.dict);
    let memfd_res = create_sealable_memfd(validated.selected.uncompressed_size);
    let memfd_failed = match memfd_res {
        Ok(memfd) => {
            let ds = if diag_mode != DiagMode::Off {
                monotonic_ns()
            } else {
                0
            };
            if let Err(msg) = extract_variant_to_fd(
                exe_fd.as_raw_fd(),
                mapped.as_ref(),
                &validated.selected,
                dict_bytes.as_ref().map(ByteCow::as_slice),
                zstd_max_win,
                memfd.as_raw_fd(),
            ) {
                fatal_pair("decompressing variant payload", msg);
            }
            let decomp_ns = if diag_mode != DiagMode::Off {
                monotonic_ns().saturating_sub(ds)
            } else {
                0
            };
            if !seal_verified_memfd(&memfd, true, true) {
                true
            } else {
                let env_lines = prepare_dispatch_env(&dispatch_ctx, b"memfd", true, decomp_ns);
                let _exec_err = exec_verified_fd(memfd, argc, argv, &env_lines);
                true
            }
        }
        Err(_) => true,
    };

    let next_action = auto_dispatch_step(
        mode_code,
        WarmLookupStatus::MissingOrCorruptSafe,
        !memfd_failed,
        !warm_hit_exec_failed,
    );
    if next_action == DispatchAction::MaterializeCache {
        if diag_mode == DiagMode::Debug {
            write_stderr(
                b"[microfat:debug] memfd_create is unsupported or denied; falling back to cache\n",
            );
        }
        // SAFETY: `libc::geteuid` takes no arguments and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let dir_fd = ensure_secure_cache_dir(euid).unwrap_or_else(|CacheError::Unsafe(msg)| {
            fatal_pair("cache fallback init failed", msg)
        });
        let ds = if diag_mode != DiagMode::Off {
            monotonic_ns()
        } else {
            0
        };
        let cached_fd = materialize_and_open_in_dir_fd(
            dir_fd.as_raw_fd(),
            euid,
            exe_fd.as_raw_fd(),
            mapped.as_ref(),
            &validated.selected,
            dict_bytes.as_ref().map(ByteCow::as_slice),
            zstd_max_win,
        )
        .unwrap_or_else(|msg| fatal_pair("cache fallback materialization failed", msg));
        let decomp_ns = if diag_mode != DiagMode::Off {
            monotonic_ns().saturating_sub(ds)
        } else {
            0
        };
        let env_lines = prepare_dispatch_env(&dispatch_ctx, b"cache", true, decomp_ns);
        drop(dict_bytes);
        drop(index_cow);
        drop(trailer_cow);
        drop(mapped);
        drop(exe_fd);
        let _err = exec_verified_fd(cached_fd, argc, argv, &env_lines);
        fatal("cache fallback execve failed");
    }

    fatal("execve memfd failed");
}
