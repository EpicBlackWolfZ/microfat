//! Sealed Linux `memfd_create` allocation and `/proc/self/fd/<fd>` `execve` execution.

use alloc::vec::Vec;
use core::ptr;

use microfat_stub_core::policy::format_u64_decimal;

use crate::io::{last_errno, OwnedFd};

const MFD_EXEC: libc::c_uint = 0x0010;
const SEAL_MASK: libc::c_int =
    libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;

pub fn create_sealable_memfd(expected_size: u64) -> Result<OwnedFd, i32> {
    let base_flags = (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint;
    // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
    let mut raw_fd = unsafe { libc::memfd_create(c"microfat-rs".as_ptr(), base_flags | MFD_EXEC) };
    if raw_fd < 0 && last_errno() == libc::EINVAL {
        // SAFETY: retry once without `MFD_EXEC` strictly for older kernels (< 6.3).
        raw_fd = unsafe { libc::memfd_create(c"microfat-rs".as_ptr(), base_flags) };
    }
    if raw_fd < 0 {
        return Err(last_errno());
    }
    let memfd = OwnedFd::from_raw(raw_fd);
    let Ok(size_off) = libc::off_t::try_from(expected_size) else {
        return Err(libc::EOVERFLOW);
    };
    // SAFETY: `memfd` is an open writable memfd descriptor.
    if unsafe { libc::ftruncate(memfd.as_raw_fd(), size_off) } != 0 {
        return Err(last_errno());
    }
    Ok(memfd)
}

#[inline]
pub fn seal_memfd(fd: &OwnedFd) -> bool {
    // SAFETY: `fd` is an open memfd with `MFD_ALLOW_SEALING` and writable mappings dropped.
    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, SEAL_MASK) == 0 }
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
