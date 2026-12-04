//! Sealed Linux `memfd_create` allocation and `/proc/self/fd/<fd>` `execve` execution.

use alloc::vec::Vec;
use core::ptr;

use microfat_stub_core::policy::format_u64_decimal;
use microfat_stub_core::protocols::{
    memfd_should_retry_without_exec, MemfdState, MANDATORY_MEMFD_SEALS,
};

use crate::io::{last_errno, OwnedFd};

const MFD_EXEC: libc::c_uint = 0x0010;
const SEAL_MASK: libc::c_int =
    libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
const _: () = assert!(SEAL_MASK as u32 == MANDATORY_MEMFD_SEALS);

pub(crate) fn preallocate_memfd_with<F, T>(
    expected_size: u64,
    mut do_fallocate: F,
    mut do_ftruncate: T,
) -> Result<bool, i32>
where
    F: FnMut(libc::off_t) -> Result<(), i32>,
    T: FnMut(libc::off_t) -> Result<(), i32>,
{
    let Ok(size_off) = libc::off_t::try_from(expected_size) else {
        return Err(libc::EOVERFLOW);
    };
    if size_off <= 0 {
        return Ok(false);
    }
    loop {
        match do_fallocate(size_off) {
            Ok(()) => return Ok(true),
            Err(libc::EINTR) => continue,
            Err(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL) => break,
            Err(err) => return Err(err),
        }
    }
    loop {
        match do_ftruncate(size_off) {
            Ok(()) => return Ok(false),
            Err(libc::EINTR) => continue,
            Err(err) => return Err(err),
        }
    }
}

fn preallocate_memfd_fd(fd: libc::c_int, expected_size: u64) -> Result<bool, i32> {
    preallocate_memfd_with(
        expected_size,
        |size_off| {
            // SAFETY: `fd` is an open writable memfd descriptor.
            if unsafe { libc::fallocate(fd, 0, 0, size_off) } == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        },
        |size_off| {
            // SAFETY: `fd` is an open writable memfd descriptor; fallback when `fallocate` is unsupported.
            if unsafe { libc::ftruncate(fd, size_off) } == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        },
    )
}

pub fn create_sealable_memfd(expected_size: u64) -> Result<(OwnedFd, bool), i32> {
    let base_flags = (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint;
    // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
    let mut raw_fd =
        unsafe { libc::memfd_create(c"microfat_payload".as_ptr(), base_flags | MFD_EXEC) };
    if memfd_should_retry_without_exec(true, raw_fd < 0 && last_errno() == libc::EINVAL) {
        // SAFETY: retry once without `MFD_EXEC` strictly for older kernels (< 6.3).
        raw_fd = unsafe { libc::memfd_create(c"microfat_payload".as_ptr(), base_flags) };
    }
    if raw_fd < 0 {
        return Err(last_errno());
    }
    let memfd = OwnedFd::from_raw(raw_fd);
    let allow_mmap_dst = preallocate_memfd_fd(memfd.as_raw_fd(), expected_size)?;
    Ok((memfd, allow_mmap_dst))
}

#[inline]
pub fn seal_verified_memfd(
    fd: &OwnedFd,
    size_verified: bool,
    hash_verified: bool,
) -> Result<(), i32> {
    let pre_seal = MemfdState {
        fd_open: true,
        writable_mappings: 0,
        size_verified,
        hash_verified,
        seals: 0,
    };
    if !pre_seal.can_seal() {
        return Err(libc::EINVAL);
    }
    // SAFETY: `fd` is an open memfd with `MFD_ALLOW_SEALING` and writable mappings dropped.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, SEAL_MASK) } != 0 {
        return Err(last_errno());
    }
    // SAFETY: `fd` is open; `F_GET_SEALS` returns a non-negative seal mask on sealed memfds.
    let raw_seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
    if raw_seals < 0 {
        return Err(last_errno());
    }
    if pre_seal
        .apply_mandatory_seals(raw_seals as u32)
        .is_some_and(MemfdState::ready_for_exec)
    {
        Ok(())
    } else {
        Err(libc::EPERM)
    }
}

pub fn format_proc_fd_path(fd: libc::c_int, buf: &mut [u8; 32]) -> *const libc::c_char {
    const PREFIX: &[u8] = b"/proc/self/fd/";
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut tmp = [0u8; 24];
    let dec = format_u64_decimal(fd as u64, &mut tmp);
    let total = PREFIX.len() + dec.len();
    buf[PREFIX.len()..total].copy_from_slice(dec);
    buf[total] = 0;
    buf.as_ptr().cast()
}

pub fn exec_verified_fd(
    target_fd: OwnedFd,
    argc: libc::c_int,
    argv: *const *const libc::c_char,
    env_lines: &[Vec<u8>],
) -> i32 {
    let mut path_buf = [0u8; 32];
    let path_ptr = format_proc_fd_path(target_fd.as_raw_fd(), &mut path_buf);

    let fallback_argv: [*const libc::c_char; 2] = [c"microfat".as_ptr(), ptr::null()];
    let exec_argv = if argc > 0 && !argv.is_null() {
        argv
    } else {
        fallback_argv.as_ptr()
    };

    let mut envp: Vec<*const libc::c_char> = Vec::with_capacity(env_lines.len() + 1);
    for line in env_lines {
        envp.push(line.as_ptr().cast());
    }
    envp.push(ptr::null());

    let raw_fd = target_fd.into_raw();
    // SAFETY: `path_ptr`, `exec_argv`, and `envp` are valid NULL-terminated arrays/strings.
    unsafe {
        libc::execve(path_ptr, exec_argv, envp.as_ptr());
    }
    let err = last_errno();
    // SAFETY: `raw_fd` was moved out before failed `execve`; close it cleanly.
    unsafe {
        let _ = libc::close(raw_fd);
    }
    err
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preallocate_memfd_handles_eintr_fallback_and_hard_errors() {
        let mut fallocate_calls = 0usize;
        let mut ftruncate_calls = 0usize;
        let ok_eintr = preallocate_memfd_with(
            4096,
            |_| {
                fallocate_calls += 1;
                if fallocate_calls == 1 {
                    Err(libc::EINTR)
                } else {
                    Ok(())
                }
            },
            |_| {
                ftruncate_calls += 1;
                Ok(())
            },
        );
        assert_eq!(ok_eintr, Ok(true));
        assert_eq!(fallocate_calls, 2);
        assert_eq!(ftruncate_calls, 0);

        for fallback_err in [libc::EOPNOTSUPP, libc::ENOSYS, libc::EINVAL] {
            let mut trunc_calls = 0usize;
            let res = preallocate_memfd_with(
                4096,
                |_| Err(fallback_err),
                |_| {
                    trunc_calls += 1;
                    if trunc_calls == 1 {
                        Err(libc::EINTR)
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(res, Ok(false), "fallback_err={fallback_err}");
            assert_eq!(trunc_calls, 2);
        }

        for hard_err in [libc::ENOSPC, libc::EFBIG] {
            let mut trunc_called = false;
            let res = preallocate_memfd_with(
                4096,
                |_| Err(hard_err),
                |_| {
                    trunc_called = true;
                    Ok(())
                },
            );
            assert_eq!(res, Err(hard_err));
            assert!(
                !trunc_called,
                "must not fall back to ftruncate on {hard_err}"
            );
        }

        assert_eq!(
            preallocate_memfd_with(0, |_| panic!("unexpected"), |_| panic!("unexpected")),
            Ok(false)
        );
        assert_eq!(
            preallocate_memfd_with(u64::MAX, |_| panic!("unexpected"), |_| panic!("unexpected")),
            Err(libc::EOVERFLOW)
        );
    }

    #[test]
    fn create_sealable_memfd_fails_cleanly_under_rlimit_fsize() {
        if std::env::var_os("MICROFAT_TEST_RLIMIT_MEMFD").as_deref()
            == Some(std::ffi::OsStr::new("1"))
        {
            // SAFETY: isolated child process ignores SIGXFSZ and lowers RLIMIT_FSIZE.
            unsafe {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                let lim = libc::rlimit {
                    rlim_cur: 4096,
                    rlim_max: 4096,
                };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &lim), 0);
            }
            let err = create_sealable_memfd(64 * 1024).expect_err("oversized memfd must fail");
            assert_eq!(err, libc::EFBIG);
            return;
        }

        let exe = std::env::current_exe().expect("current_exe");
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg("memfd::tests::create_sealable_memfd_fails_cleanly_under_rlimit_fsize")
            .env("MICROFAT_TEST_RLIMIT_MEMFD", "1")
            .output()
            .expect("spawn child");
        assert!(
            output.status.success(),
            "child failed: status={:?} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn seal_verified_memfd_reports_explicit_error_without_stale_errno() {
        let (fd, allow_mmap_dst) = create_sealable_memfd(4096).expect("create_sealable_memfd");
        assert!(allow_mmap_dst, "Linux memfd should support fallocate");

        // Trigger a failing syscall so errno = ENOENT prior to sealing check.
        // SAFETY: static NUL-terminated path passed to `libc::open`.
        let bad_fd =
            unsafe { libc::open(c"/nonexistent_microfat_sentinel".as_ptr(), libc::O_RDONLY) };
        assert_eq!(bad_fd, -1);
        assert_eq!(last_errno(), libc::ENOENT);

        assert_eq!(seal_verified_memfd(&fd, true, false), Err(libc::EINVAL));
        assert_eq!(seal_verified_memfd(&fd, true, true), Ok(()));

        // Memfd without MFD_ALLOW_SEALING must return explicit error (not Ok).
        // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
        let raw_unsealable =
            unsafe { libc::memfd_create(c"microfat_unsealable_test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_unsealable >= 0);
        let unsealable = OwnedFd::from_raw(raw_unsealable);
        let err = seal_verified_memfd(&unsealable, true, true)
            .expect_err("memfd without MFD_ALLOW_SEALING must fail sealing");
        assert!(
            err == libc::EPERM || err == libc::EINVAL,
            "unexpected seal error {err}"
        );
    }
}
