//! Low-level POSIX file descriptor, memory-mapping, bounded reading, and env helpers.

use alloc::vec;
use alloc::vec::Vec;
use core::ptr;

use crate::telemetry::fatal;

#[derive(Debug, Eq, PartialEq)]
pub enum CacheError {
    Unsafe(&'static str),
    Os { msg: &'static str, errno: i32 },
}

impl CacheError {
    #[inline]
    pub fn msg(&self) -> &'static str {
        match self {
            Self::Unsafe(msg) | Self::Os { msg, .. } => msg,
        }
    }

    #[inline]
    pub fn errno(&self) -> i32 {
        match self {
            Self::Unsafe(_) => 0,
            Self::Os { errno, .. } => *errno,
        }
    }
}

#[derive(Debug)]
pub struct OwnedFd(libc::c_int);

impl OwnedFd {
    #[inline]
    pub fn from_raw(fd: libc::c_int) -> Self {
        Self(fd)
    }

    #[inline]
    pub fn as_raw_fd(&self) -> libc::c_int {
        self.0
    }

    #[inline]
    pub fn into_raw(mut self) -> libc::c_int {
        let fd = self.0;
        self.0 = -1;
        fd
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an open owned file descriptor.
            unsafe {
                let _ = libc::close(self.0);
            }
        }
    }
}

#[inline]
pub fn last_errno() -> i32 {
    // SAFETY: `__errno_location` returns a valid thread-local errno pointer on Linux.
    unsafe { *libc::__errno_location() }
}

#[inline]
pub fn clear_errno() {
    // SAFETY: `__errno_location` returns a valid thread-local errno pointer on Linux.
    unsafe {
        *libc::__errno_location() = 0;
    }
}

pub fn write_stderr(bytes: &[u8]) {
    let _ = write_all_fd(2, bytes);
}

pub fn write_stdout(bytes: &[u8]) {
    let _ = write_all_fd(1, bytes);
}

pub fn copy_range_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    mut offset: u64,
    mut len: u64,
    dst_fd: libc::c_int,
) -> Result<(), &'static str> {
    if let Some(m) = mapped {
        if let (Ok(start), Ok(sz)) = (usize::try_from(offset), usize::try_from(len)) {
            if let Some(end) = start.checked_add(sz) {
                if let Some(slice) = m.as_slice().get(start..end) {
                    return write_all_fd(dst_fd, slice).map_err(|_| "write range failed");
                }
            }
        }
    }
    let mut buf = vec![0u8; 256 * 1024];
    while len > 0 {
        let step = core::cmp::min(len, buf.len() as u64) as usize;
        pread_exact(src_fd, &mut buf[..step], offset).map_err(|_| "pread range failed")?;
        write_all_fd(dst_fd, &buf[..step]).map_err(|_| "write range failed")?;
        offset = offset.saturating_add(step as u64);
        len -= step as u64;
    }
    Ok(())
}

pub fn bytes_to_cstr(bytes: &[u8]) -> Result<Vec<u8>, CacheError> {
    if bytes.contains(&0) {
        return Err(CacheError::Unsafe("path contains interior NUL byte"));
    }
    let mut out = Vec::with_capacity(bytes.len() + 1);
    out.extend_from_slice(bytes);
    out.push(0);
    Ok(out)
}

pub fn getenv_bytes(name_nul: &[u8]) -> Option<&'static [u8]> {
    debug_assert!(name_nul.ends_with(&[0]));
    // SAFETY: `name_nul` is NUL-terminated and returned pointer points into process env.
    let p = unsafe { libc::getenv(name_nul.as_ptr().cast()) };
    if p.is_null() {
        return None;
    }
    // SAFETY: `libc::getenv` returns a NUL-terminated C string when non-null.
    let len = unsafe { libc::strlen(p) };
    // SAFETY: valid C string slice of `len` bytes.
    Some(unsafe { core::slice::from_raw_parts(p.cast::<u8>(), len) })
}

pub fn open_cstr_readonly(c_path: &core::ffi::CStr) -> Result<OwnedFd, i32> {
    loop {
        // SAFETY: `c_path` is a valid NUL-terminated `CStr`.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd >= 0 {
            return Ok(OwnedFd::from_raw(fd));
        }
        let err = last_errno();
        if err != libc::EINTR {
            return Err(err);
        }
    }
}

pub fn open_nul_readonly(nul_path: &[u8]) -> Result<OwnedFd, i32> {
    let c_path = core::ffi::CStr::from_bytes_with_nul(nul_path).map_err(|_| libc::EINVAL)?;
    open_cstr_readonly(c_path)
}

pub fn read_cstr_bounded(c_path: &core::ffi::CStr, max_len: usize) -> Result<Vec<u8>, i32> {
    let fd = open_cstr_readonly(c_path)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        // SAFETY: `fd` is valid and `buf` is stack-allocated writable memory.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Ok(out);
        }
        let n_usize = n as usize;
        if out.len().saturating_add(n_usize) > max_len {
            return Err(libc::E2BIG);
        }
        out.extend_from_slice(&buf[..n_usize]);
    }
}

pub fn read_nul_bounded(nul_path: &[u8], max_len: usize) -> Result<Vec<u8>, i32> {
    let c_path = core::ffi::CStr::from_bytes_with_nul(nul_path).map_err(|_| libc::EINVAL)?;
    read_cstr_bounded(c_path, max_len)
}

pub fn pread_exact(fd: libc::c_int, mut buf: &mut [u8], mut offset: u64) -> Result<(), i32> {
    while !buf.is_empty() {
        let Ok(off_t_pos) = libc::off_t::try_from(offset) else {
            return Err(libc::EOVERFLOW);
        };
        // SAFETY: `fd` is open and `buf` points to writable memory.
        let n = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), buf.len(), off_t_pos) };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(libc::EIO);
        }
        let used = n as usize;
        buf = &mut buf[used..];
        offset = offset.saturating_add(used as u64);
    }
    Ok(())
}

pub fn pread_up_to(fd: libc::c_int, buf: &mut [u8], offset: u64) -> Result<usize, i32> {
    let mut pos = 0usize;
    while pos < buf.len() {
        let Ok(off_t_pos) = libc::off_t::try_from(offset.saturating_add(pos as u64)) else {
            return Err(libc::EOVERFLOW);
        };
        // SAFETY: `fd` is open and `&mut buf[pos..]` is writable.
        let n = unsafe {
            libc::pread(
                fd,
                buf[pos..].as_mut_ptr().cast(),
                buf.len() - pos,
                off_t_pos,
            )
        };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            break;
        }
        pos += n as usize;
    }
    Ok(pos)
}

pub fn write_all_fd(fd: libc::c_int, mut data: &[u8]) -> Result<(), i32> {
    while !data.is_empty() {
        // SAFETY: `fd` is an open writable descriptor and `data` is readable.
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(libc::EIO);
        }
        data = &data[n as usize..];
    }
    Ok(())
}

pub fn pwrite_all_fd(fd: libc::c_int, mut data: &[u8], mut offset: u64) -> Result<(), i32> {
    while !data.is_empty() {
        let Ok(off_t_pos) = libc::off_t::try_from(offset) else {
            return Err(libc::EOVERFLOW);
        };
        // SAFETY: `fd` is an open writable descriptor and `data` is readable.
        let n = unsafe { libc::pwrite(fd, data.as_ptr().cast(), data.len(), off_t_pos) };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(libc::EIO);
        }
        let written = n as usize;
        data = &data[written..];
        offset = offset.saturating_add(written as u64);
    }
    Ok(())
}

pub fn online_cpu_count() -> usize {
    // SAFETY: `libc::sysconf(libc::_SC_NPROCESSORS_ONLN)` requires no pointers and cannot fault.
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if n > 0 {
        usize::try_from(n).unwrap_or(1).max(1)
    } else {
        1
    }
}

pub fn fstat_fd(fd: libc::c_int) -> Option<libc::stat> {
    // SAFETY: `libc::stat` is POD populated on success by `libc::fstat`.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `fd` is open and `&mut st` is writable stack storage.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    Some(st)
}

pub struct MappedFile {
    ptr: *mut libc::c_void,
    len: usize,
}

impl MappedFile {
    pub fn try_map_fd(fd: libc::c_int, len: u64) -> Option<Self> {
        let len_usize = usize::try_from(len).ok()?;
        if len_usize == 0 || len_usize > isize::MAX as usize {
            return None;
        }
        // SAFETY: `fd` is open and `len_usize` fits inside the regular file.
        let p = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len_usize,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return None;
        }
        Some(Self {
            ptr: p,
            len: len_usize,
        })
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: read-only mapping of `self.len` bytes valid until `Drop`.
        unsafe { core::slice::from_raw_parts(self.ptr.cast::<u8>(), self.len) }
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        if self.len > 0 {
            // SAFETY: unmaps pointer previously returned by `libc::mmap`.
            unsafe {
                let _ = libc::munmap(self.ptr, self.len);
            }
        }
    }
}

pub struct MappedWritableFile {
    ptr: *mut libc::c_void,
    len: usize,
}

impl MappedWritableFile {
    pub fn try_map_fd(fd: libc::c_int, len: u64) -> Option<Self> {
        let len_usize = usize::try_from(len).ok()?;
        if len_usize == 0 || len_usize > isize::MAX as usize {
            return None;
        }
        // SAFETY: writable `MAP_SHARED` mapping into `ftruncate`d descriptor; must drop before sealing.
        let p = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len_usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return None;
        }
        Some(Self {
            ptr: p,
            len: len_usize,
        })
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: exclusive `&mut self` borrow of `self.len` mapped writable bytes.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.cast::<u8>(), self.len) }
    }
}

impl Drop for MappedWritableFile {
    fn drop(&mut self) {
        if self.len > 0 {
            // SAFETY: unmaps pointer previously returned by `libc::mmap`.
            unsafe {
                let _ = libc::munmap(self.ptr, self.len);
            }
        }
    }
}

pub enum ByteCow<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

impl ByteCow<'_> {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(v) => v,
        }
    }
}

pub fn try_read_range<'a>(
    fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    offset: u64,
    len: usize,
) -> Result<ByteCow<'a>, i32> {
    if let Some(m) = mapped {
        if let Ok(start) = usize::try_from(offset) {
            if let Some(end) = start.checked_add(len) {
                if let Some(slice) = m.as_slice().get(start..end) {
                    return Ok(ByteCow::Borrowed(slice));
                }
            }
        }
    }
    let mut buf = vec![0u8; len];
    pread_exact(fd, &mut buf, offset)?;
    Ok(ByteCow::Owned(buf))
}

pub fn read_range<'a>(
    fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    offset: u64,
    len: usize,
    err_msg: &str,
) -> ByteCow<'a> {
    try_read_range(fd, mapped, offset, len).unwrap_or_else(|_| fatal(err_msg))
}

pub fn random_bytes_8() -> [u8; 8] {
    let mut buf = [0u8; 8];
    let mut filled = 0usize;
    while filled < buf.len() {
        // SAFETY: `buf[filled..]` is valid writable stack storage.
        let n =
            unsafe { libc::getrandom(buf[filled..].as_mut_ptr().cast(), buf.len() - filled, 0) };
        if n > 0 {
            filled += n as usize;
            continue;
        }
        if n < 0 && last_errno() == libc::EINTR {
            continue;
        }
        break;
    }
    if filled == buf.len() {
        return buf;
    }

    let Ok(fd) = open_cstr_readonly(c"/dev/urandom") else {
        fatal("cannot obtain random bytes for cache temp file");
    };
    while filled < buf.len() {
        // SAFETY: `fd` is open and `buf[filled..]` is valid writable memory.
        let n = unsafe {
            libc::read(
                fd.as_raw_fd(),
                buf[filled..].as_mut_ptr().cast(),
                buf.len() - filled,
            )
        };
        if n > 0 {
            filled += n as usize;
            continue;
        }
        if n < 0 && last_errno() == libc::EINTR {
            continue;
        }
        fatal("cannot read /dev/urandom for cache temp file");
    }
    buf
}

pub fn normalize_proc_self_exe_path(raw: &[u8]) -> &[u8] {
    raw.strip_suffix(b" (deleted)").unwrap_or(raw)
}

pub fn readlink_proc_self_exe(argv0_fallback: &[u8]) -> Vec<u8> {
    let mut buf = [0u8; 4096];
    // SAFETY: static path & writable stack buffer.
    let n = unsafe {
        libc::readlink(
            c"/proc/self/exe".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n > 0 && (n as usize) <= buf.len() {
        return normalize_proc_self_exe_path(&buf[..n as usize]).to_vec();
    }
    argv0_fallback.to_vec()
}

/// Returns the argument slice at `idx` from the C `argv` vector.
///
/// # Safety
/// Caller must guarantee `argv` points to at least `argc` valid pointers (when non-null
/// and `argc > 0`), and every non-null element is a NUL-terminated C string valid for `'static`.
pub unsafe fn argv_bytes(
    argc: libc::c_int,
    argv: *const *const libc::c_char,
    idx: usize,
) -> Option<&'static [u8]> {
    let Ok(argc_usize) = usize::try_from(argc) else {
        return None;
    };
    if argv.is_null() || argc_usize == 0 || idx >= argc_usize {
        return None;
    }
    // SAFETY: `idx < argc` and caller guarantees `argv` has at least `argc` pointers.
    let p = unsafe { *argv.add(idx) };
    if p.is_null() {
        return None;
    }
    // SAFETY: valid NUL-terminated C string in `argv`.
    let len = unsafe { libc::strlen(p) };
    // SAFETY: readable slice of `len` bytes.
    Some(unsafe { core::slice::from_raw_parts(p.cast::<u8>(), len) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleted_proc_self_exe_suffix_stripped_once() {
        assert_eq!(
            normalize_proc_self_exe_path(b"/deployment space/app  (deleted)"),
            b"/deployment space/app "
        );
        assert_eq!(
            normalize_proc_self_exe_path(b"/deployment/app"),
            b"/deployment/app"
        );
        assert_eq!(
            normalize_proc_self_exe_path(b"/deployment/app (deleted) (deleted)"),
            b"/deployment/app (deleted)"
        );
        assert_eq!(CacheError::Unsafe("unsafe").msg(), "unsafe");
        assert_eq!(CacheError::Unsafe("unsafe").errno(), 0);
        assert_eq!(
            CacheError::Os {
                msg: "os",
                errno: libc::EMFILE
            }
            .errno(),
            libc::EMFILE
        );
    }

    #[test]
    fn argv_bytes_rejects_out_of_bounds_and_wrapping_indices() {
        let argv = [c"prog".as_ptr(), c"--flag".as_ptr(), core::ptr::null()];
        // SAFETY: `argv` has 2 valid non-null C-string entries followed by NULL.
        unsafe {
            assert_eq!(argv_bytes(2, argv.as_ptr(), 0), Some(b"prog".as_slice()));
            assert_eq!(argv_bytes(2, argv.as_ptr(), 1), Some(b"--flag".as_slice()));
            assert_eq!(argv_bytes(2, argv.as_ptr(), 2), None);
            assert_eq!(argv_bytes(-1, argv.as_ptr(), 0), None);
            assert_eq!(argv_bytes(2, argv.as_ptr(), (i32::MAX as usize) + 2), None);
            assert_eq!(argv_bytes(2, core::ptr::null(), 0), None);
        }
    }
}
