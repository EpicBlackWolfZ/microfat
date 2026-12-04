//! Descriptor-bound cache directory and entry validation, atomic temp-file
//! materialization, and pinned-FD `ST_NOEXEC` mount checks (#517).

use alloc::vec;
use alloc::vec::Vec;

use microfat_stub_core::policy::{
    encode_hex_8, encode_hex_sha256, format_u64_decimal, is_noexec_mount_flags,
    is_unsafe_cache_mode_bits, trim_ascii_bytes,
};
use microfat_stub_core::protocols::{cache_dir_safe, CacheEntryCheck};

use crate::extract::{hash_fd_stream, DispatchVariant};
use crate::io::{
    bytes_to_cstr, fstat_fd, getenv_bytes, last_errno, random_bytes_8, CacheError, MappedFile,
    OwnedFd,
};
use crate::v3_extract::{extract_source_to_fd_with_mmap, ExtractionSource};

#[derive(Debug)]
pub enum CacheOutcome {
    Hit(OwnedFd),
    Miss,
}

#[derive(Debug, Eq, PartialEq)]
pub enum CacheMaterializeError {
    CreateTemp { msg: &'static str, errno: i32 },
    Extract { msg: &'static str, errno: i32 },
}

impl CacheMaterializeError {
    #[inline]
    pub fn msg(&self) -> &'static str {
        match self {
            Self::CreateTemp { msg, .. } | Self::Extract { msg, .. } => msg,
        }
    }

    #[inline]
    pub fn errno(&self) -> i32 {
        match self {
            Self::CreateTemp { errno, .. } | Self::Extract { errno, .. } => *errno,
        }
    }

    #[inline]
    pub fn stage(&self) -> &'static str {
        match self {
            Self::CreateTemp { .. } => "cache_create_temp",
            Self::Extract { .. } => "cache_extract",
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CacheVerifyStatus {
    Valid,
    Missing(&'static str),
    Corrupted {
        already_cached: bool,
        msg: &'static str,
    },
}

const UNSAFE_CACHE_MODE_BITS: libc::mode_t =
    libc::S_IWGRP | libc::S_IWOTH | libc::S_ISUID | libc::S_ISGID | libc::S_ISVTX;
#[allow(clippy::unnecessary_cast)]
const UNSAFE_CACHE_MODE_MASK_U32: u32 = UNSAFE_CACHE_MODE_BITS as u32;

#[allow(clippy::unnecessary_cast)]
#[inline]
fn dir_stat_protocol_ok(st: &libc::stat, euid: libc::uid_t, dir_not_noexec: bool) -> bool {
    cache_dir_safe(
        (st.st_mode & libc::S_IFMT) == libc::S_IFDIR,
        st.st_uid == euid,
        dir_not_noexec,
        !is_unsafe_cache_mode_bits(st.st_mode as u32, UNSAFE_CACHE_MODE_MASK_U32),
    )
}

#[inline]
pub fn is_noexec_mount(flags: u64) -> bool {
    #[allow(clippy::unnecessary_cast)]
    let noexec = libc::ST_NOEXEC as u64;
    is_noexec_mount_flags(flags, noexec)
}

pub fn fd_is_noexec_mount(fd: libc::c_int) -> bool {
    // SAFETY: `libc::statvfs` is plain-old-data initialized to zero and populated by `libc::fstatvfs`.
    let mut svfs: libc::statvfs = unsafe { core::mem::zeroed() };
    // SAFETY: `fd` is a valid open directory descriptor.
    if unsafe { libc::fstatvfs(fd, &mut svfs) } != 0 {
        return false;
    }
    #[allow(clippy::unnecessary_cast)]
    let flags = svfs.f_flag as u64;
    is_noexec_mount(flags)
}

pub fn validate_stat_metadata(
    st: &libc::stat,
    euid: libc::uid_t,
    must_be_dir: bool,
) -> Result<(), CacheError> {
    let kind = st.st_mode & libc::S_IFMT;
    let expected_kind = if must_be_dir {
        libc::S_IFDIR
    } else {
        libc::S_IFREG
    };
    if kind != expected_kind {
        return Err(CacheError::Unsafe(if must_be_dir {
            "cache directory path is not a directory"
        } else {
            "unsafe cache entry is not a regular file"
        }));
    }
    if st.st_uid != euid {
        return Err(CacheError::Unsafe(if must_be_dir {
            "cache directory owned by unexpected uid"
        } else {
            "cache entry owned by unexpected uid"
        }));
    }
    #[allow(clippy::unnecessary_cast)]
    if is_unsafe_cache_mode_bits(st.st_mode as u32, UNSAFE_CACHE_MODE_BITS as u32) {
        return Err(CacheError::Unsafe(if must_be_dir {
            "cache directory has unsafe write or special mode bits"
        } else {
            "cache entry has unsafe write or special mode bits"
        }));
    }
    Ok(())
}

#[inline]
fn retry_eintr<T, F: FnMut() -> Result<T, i32>>(mut op: F) -> Result<T, i32> {
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(libc::EINTR) => continue,
            Err(err) => return Err(err),
        }
    }
}

pub fn open_secure_cache_dir(
    dir_bytes: &[u8],
    euid: libc::uid_t,
    tighten: bool,
) -> Result<Option<OwnedFd>, CacheError> {
    let c_dir = bytes_to_cstr(dir_bytes)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_fd = match retry_eintr(|| {
        // SAFETY: `c_dir` is a valid NUL-terminated C string.
        let fd = unsafe { libc::open(c_dir.as_ptr().cast(), flags) };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(last_errno())
        }
    }) {
        Ok(fd) => fd,
        Err(errno) => {
            return match errno {
                libc::ENOENT => Ok(None),
                libc::ELOOP => Err(CacheError::Unsafe("unsafe cache directory symlink")),
                libc::ENOTDIR => Err(CacheError::Unsafe(
                    "cache directory path is not a directory",
                )),
                _ => Err(CacheError::Os {
                    msg: "cannot open cache directory",
                    errno,
                }),
            };
        }
    };
    let fd = OwnedFd::from_raw(raw_fd);
    let st =
        fstat_fd(fd.as_raw_fd()).ok_or(CacheError::Unsafe("unable to fstat cache directory"))?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(CacheError::Unsafe(
            "cache directory path is not a directory",
        ));
    }
    if st.st_uid != euid {
        return Err(CacheError::Unsafe(
            "cache directory owned by unexpected uid",
        ));
    }
    if fd_is_noexec_mount(fd.as_raw_fd()) {
        return Err(CacheError::Unsafe(
            "cache directory is on a noexec filesystem mount",
        ));
    }
    if !tighten {
        validate_stat_metadata(&st, euid, true)?;
        if !dir_stat_protocol_ok(&st, euid, true) {
            return Err(CacheError::Unsafe("unsafe cache directory protocol state"));
        }
        return Ok(Some(fd));
    }
    match validate_stat_metadata(&st, euid, true) {
        Ok(()) => {
            if !dir_stat_protocol_ok(&st, euid, true) {
                return Err(CacheError::Unsafe("unsafe cache directory protocol state"));
            }
            Ok(Some(fd))
        }
        Err(_) => {
            if retry_eintr(|| {
                // SAFETY: open descriptor to own-UID directory tightened to 0700.
                if unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) } == 0 {
                    Ok(())
                } else {
                    Err(last_errno())
                }
            })
            .is_err()
            {
                return Err(CacheError::Unsafe("cannot tighten cache directory mode"));
            }
            let st2 = fstat_fd(fd.as_raw_fd())
                .ok_or(CacheError::Unsafe("unable to re-fstat cache directory"))?;
            validate_stat_metadata(&st2, euid, true)?;
            if !dir_stat_protocol_ok(&st2, euid, true) {
                return Err(CacheError::Unsafe("unsafe cache directory protocol state"));
            }
            Ok(Some(fd))
        }
    }
}

fn mkdir_p_0700(dir_bytes: &[u8]) -> i32 {
    if !dir_bytes.starts_with(b"/") || dir_bytes.contains(&0) {
        return libc::EINVAL;
    }
    let mut cur = Vec::with_capacity(dir_bytes.len() + 1);
    let mut last_err = 0i32;
    for comp in dir_bytes[1..].split(|&b| b == b'/') {
        if comp.is_empty() {
            continue;
        }
        cur.push(b'/');
        cur.extend_from_slice(comp);
        cur.push(0);
        // SAFETY: `cur` is NUL-terminated; fails cleanly with EEXIST if component exists.
        if unsafe { libc::mkdir(cur.as_ptr().cast(), 0o700) } != 0 {
            let err = last_errno();
            if err != libc::EEXIST {
                last_err = err;
            }
        }
        cur.pop();
    }
    last_err
}

pub fn validate_cache_entry_at_fd(
    dir_fd: libc::c_int,
    expected_sha256: &[u8; 32],
    expected_size: u64,
    euid: libc::uid_t,
) -> Result<Option<OwnedFd>, CacheError> {
    let Ok(expected_size_i64) = i64::try_from(expected_size) else {
        return Ok(None);
    };
    let hex_name = encode_hex_sha256(expected_sha256);
    let mut name_buf = [0u8; 65];
    name_buf[..64].copy_from_slice(&hex_name);
    let name_ptr = name_buf.as_ptr().cast::<libc::c_char>();

    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let raw_fd = match retry_eintr(|| {
        // SAFETY: `dir_fd` is a validated open directory fd and `name_ptr` is NUL-terminated.
        let fd = unsafe { libc::openat(dir_fd, name_ptr, flags) };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(last_errno())
        }
    }) {
        Ok(fd) => fd,
        Err(errno) => {
            if errno == libc::ENOENT {
                return Ok(None);
            }
            if errno == libc::ELOOP {
                return Err(CacheError::Unsafe(
                    "refusal to execute symlink at cache entry",
                ));
            }
            // SAFETY: `libc::stat` is POD populated on success by `libc::fstatat`.
            let mut st_link: libc::stat = unsafe { core::mem::zeroed() };
            // SAFETY: `dir_fd` is valid and `name_ptr` is NUL-terminated.
            if unsafe { libc::fstatat(dir_fd, name_ptr, &mut st_link, libc::AT_SYMLINK_NOFOLLOW) }
                != 0
            {
                return Err(CacheError::Unsafe(
                    "cannot inspect cache entry after open failure",
                ));
            }
            validate_stat_metadata(&st_link, euid, false)?;
            return Ok(None);
        }
    };

    let entry_fd = OwnedFd::from_raw(raw_fd);
    let st =
        fstat_fd(entry_fd.as_raw_fd()).ok_or(CacheError::Unsafe("unable to fstat cache entry"))?;
    validate_stat_metadata(&st, euid, false)?;

    let owner_exec_set = (st.st_mode & libc::S_IXUSR) != 0;
    let size_matches = st.st_size == expected_size_i64;
    if !owner_exec_set || !size_matches {
        return Ok(None);
    }
    let Ok(actual_sha) = hash_fd_stream(entry_fd.as_raw_fd(), expected_size) else {
        return Ok(None);
    };
    #[allow(clippy::unnecessary_cast)]
    let check = CacheEntryCheck {
        opened_nofollow: true,
        opened_nonblock: true,
        dir_not_noexec: true,
        is_regular: (st.st_mode & libc::S_IFMT) == libc::S_IFREG,
        uid_matches: st.st_uid == euid,
        unsafe_mode_bits_clear: !is_unsafe_cache_mode_bits(
            st.st_mode as u32,
            UNSAFE_CACHE_MODE_MASK_U32,
        ),
        owner_exec_set,
        size_matches,
        sha256_matches: actual_sha == *expected_sha256,
    };
    if !check.exec_allowed() {
        return Ok(None);
    }
    Ok(Some(entry_fd))
}

fn validate_cache_replacement_at(
    dir_fd: libc::c_int,
    name_cstr: &[u8],
    euid: libc::uid_t,
) -> Result<(), CacheError> {
    // SAFETY: `libc::stat` is POD populated by `libc::fstatat`.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `dir_fd` is valid open dir and `name_cstr` is NUL-terminated.
    if unsafe {
        libc::fstatat(
            dir_fd,
            name_cstr.as_ptr().cast(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        if last_errno() == libc::ENOENT {
            return Ok(());
        }
        return Err(CacheError::Unsafe(
            "cannot inspect cache replacement target",
        ));
    }
    validate_stat_metadata(&st, euid, false)
}

fn append_sub_dir(base: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(base.len() + 1 + suffix.len());
    out.extend_from_slice(base);
    if !base.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(suffix);
    out
}

fn cache_dir_candidates(euid: libc::uid_t) -> Result<(Vec<Vec<u8>>, bool), CacheError> {
    if let Some(explicit) = getenv_bytes(b"MICROFAT_CACHE_DIR\0") {
        let trimmed = trim_ascii_bytes(explicit);
        if !trimmed.is_empty() {
            if !trimmed.starts_with(b"/") {
                return Err(CacheError::Unsafe("MICROFAT_CACHE_DIR must be absolute"));
            }
            return Ok((vec![trimmed.to_vec()], true));
        }
    }

    let mut candidates = Vec::with_capacity(2);
    if let Some(xdg) = getenv_bytes(b"XDG_CACHE_HOME\0").map(trim_ascii_bytes) {
        if xdg.starts_with(b"/") {
            candidates.push(append_sub_dir(xdg, b"microfat"));
        }
    } else if let Some(home) = getenv_bytes(b"HOME\0").map(trim_ascii_bytes) {
        if home.starts_with(b"/") {
            let dot_cache = append_sub_dir(home, b".cache");
            candidates.push(append_sub_dir(&dot_cache, b"microfat"));
        }
    }

    let tmp_root = getenv_bytes(b"TMPDIR\0")
        .map(trim_ascii_bytes)
        .filter(|s| s.starts_with(b"/"))
        .unwrap_or(b"/tmp");
    let mut uid_buf = [0u8; 24];
    let uid_dec = format_u64_decimal(euid as u64, &mut uid_buf);
    let mut leaf = Vec::with_capacity(10 + uid_dec.len());
    leaf.extend_from_slice(b".microfat-");
    leaf.extend_from_slice(uid_dec);
    candidates.push(append_sub_dir(tmp_root, &leaf));
    Ok((candidates, false))
}

pub fn try_warm_cache(
    expected_sha256: &[u8; 32],
    expected_size: u64,
) -> Result<CacheOutcome, CacheError> {
    // SAFETY: `libc::geteuid` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let (candidates, explicit) = match cache_dir_candidates(euid) {
        Ok(c) => c,
        Err(_) => return Ok(CacheOutcome::Miss),
    };
    for dir in &candidates {
        let dir_fd = match open_secure_cache_dir(dir, euid, false) {
            Ok(Some(fd)) => fd,
            Ok(None) | Err(_) => {
                if explicit {
                    return Ok(CacheOutcome::Miss);
                }
                continue;
            }
        };
        if let Some(entry_fd) =
            validate_cache_entry_at_fd(dir_fd.as_raw_fd(), expected_sha256, expected_size, euid)?
        {
            return Ok(CacheOutcome::Hit(entry_fd));
        }
        if explicit {
            return Ok(CacheOutcome::Miss);
        }
    }
    Ok(CacheOutcome::Miss)
}

pub fn inspect_cache_entry_at_fd(
    dir_fd: libc::c_int,
    expected_sha256: &[u8; 32],
    expected_size: u64,
    euid: libc::uid_t,
) -> CacheVerifyStatus {
    let Ok(expected_size_i64) = i64::try_from(expected_size) else {
        return CacheVerifyStatus::Corrupted {
            already_cached: false,
            msg: "expected payload size overflows i64",
        };
    };
    let hex_name = encode_hex_sha256(expected_sha256);
    let mut name_buf = [0u8; 65];
    name_buf[..64].copy_from_slice(&hex_name);
    let name_ptr = name_buf.as_ptr().cast::<libc::c_char>();

    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let raw_fd = match retry_eintr(|| {
        // SAFETY: `dir_fd` is a validated open directory fd and `name_ptr` is NUL-terminated.
        let fd = unsafe { libc::openat(dir_fd, name_ptr, flags) };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(last_errno())
        }
    }) {
        Ok(fd) => fd,
        Err(errno) => {
            return if errno == libc::ENOENT {
                CacheVerifyStatus::Missing("cached binary not found")
            } else {
                CacheVerifyStatus::Corrupted {
                    already_cached: false,
                    msg: "refusal to verify unsafe or symlink cache entry",
                }
            };
        }
    };
    let entry_fd = OwnedFd::from_raw(raw_fd);
    let Some(st) = fstat_fd(entry_fd.as_raw_fd()) else {
        return CacheVerifyStatus::Corrupted {
            already_cached: false,
            msg: "unable to fstat cache entry",
        };
    };
    if let Err(e) = validate_stat_metadata(&st, euid, false) {
        return CacheVerifyStatus::Corrupted {
            already_cached: true,
            msg: e.msg(),
        };
    }
    if (st.st_mode & libc::S_IXUSR) == 0 {
        return CacheVerifyStatus::Corrupted {
            already_cached: true,
            msg: "cached binary is missing owner execute permission",
        };
    }
    if st.st_size != expected_size_i64 {
        return CacheVerifyStatus::Corrupted {
            already_cached: true,
            msg: "cached binary size mismatch",
        };
    }
    let Ok(actual_sha) = hash_fd_stream(entry_fd.as_raw_fd(), expected_size) else {
        return CacheVerifyStatus::Corrupted {
            already_cached: true,
            msg: "unable to hash cached binary",
        };
    };
    if actual_sha != *expected_sha256 {
        return CacheVerifyStatus::Corrupted {
            already_cached: true,
            msg: "cached binary SHA-256 checksum mismatch",
        };
    }
    CacheVerifyStatus::Valid
}

pub fn resolve_existing_cache_dir_for_verify(
    euid: libc::uid_t,
) -> Result<(OwnedFd, Vec<u8>), CacheError> {
    let (candidates, explicit) = cache_dir_candidates(euid)?;
    if explicit {
        let dir = candidates.into_iter().next().unwrap_or_default();
        return match open_secure_cache_dir(&dir, euid, false)? {
            Some(fd) => Ok((fd, dir)),
            None => Err(CacheError::Unsafe("cache directory does not exist")),
        };
    }
    for dir in candidates {
        if let Some(fd) = open_secure_cache_dir(&dir, euid, false)? {
            return Ok((fd, dir));
        }
    }
    Err(CacheError::Unsafe(
        "unable to resolve existing cache directory",
    ))
}

pub fn resolve_or_create_cache_dir_with_path(
    euid: libc::uid_t,
) -> Result<(OwnedFd, Vec<u8>), CacheError> {
    let (candidates, explicit) = cache_dir_candidates(euid)?;
    if explicit {
        let dir = candidates.into_iter().next().unwrap_or_default();
        let mkdir_err = mkdir_p_0700(&dir);
        return match open_secure_cache_dir(&dir, euid, false)? {
            Some(fd) => Ok((fd, dir)),
            None if mkdir_err != 0 => Err(CacheError::Os {
                msg: "cannot open or create MICROFAT_CACHE_DIR",
                errno: mkdir_err,
            }),
            None => Err(CacheError::Unsafe(
                "cannot open or create MICROFAT_CACHE_DIR",
            )),
        };
    }
    let mut last_err = CacheError::Unsafe("unable to resolve secure cache directory");
    for dir in candidates {
        let mkdir_err = mkdir_p_0700(&dir);
        match open_secure_cache_dir(&dir, euid, true) {
            Ok(Some(fd)) => return Ok((fd, dir)),
            Ok(None) if mkdir_err != 0 => {
                last_err = CacheError::Os {
                    msg: "cannot create cache directory",
                    errno: mkdir_err,
                };
            }
            Ok(None) => {}
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

pub fn ensure_secure_cache_dir(euid: libc::uid_t) -> Result<OwnedFd, CacheError> {
    resolve_or_create_cache_dir_with_path(euid).map(|(fd, _)| fd)
}

struct TempUnlinkGuard<'a> {
    dir_fd: libc::c_int,
    tmp_cstr: &'a [u8],
    armed: bool,
}

impl Drop for TempUnlinkGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: best-effort cleanup of unpublished temp file inside pinned `dir_fd`.
            unsafe {
                let _ = libc::unlinkat(self.dir_fd, self.tmp_cstr.as_ptr().cast(), 0);
            }
        }
    }
}

pub(crate) fn preallocate_temp_cache_with<F, T>(
    size_off: libc::off_t,
    mut do_fallocate: F,
    mut do_ftruncate: T,
) -> Result<bool, i32>
where
    F: FnMut(libc::off_t) -> Result<(), i32>,
    T: FnMut(libc::off_t) -> Result<(), i32>,
{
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
    retry_eintr(|| do_ftruncate(size_off))?;
    Ok(false)
}

fn preallocate_temp_cache_fd(fd: libc::c_int, size_off: libc::off_t) -> Result<bool, i32> {
    preallocate_temp_cache_with(
        size_off,
        |sz| {
            // SAFETY: `fd` is an open writable temp file descriptor.
            if unsafe { libc::fallocate(fd, 0, 0, sz) } == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        },
        |sz| {
            // SAFETY: fallback for filesystems without `fallocate`; disables writable `MAP_SHARED` to avoid `SIGBUS`.
            if unsafe { libc::ftruncate(fd, sz) } == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        },
    )
}

pub fn materialize_and_open_in_dir_fd(
    dir_fd: libc::c_int,
    euid: libc::uid_t,
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &DispatchVariant<'_>,
    source: ExtractionSource<'_>,
) -> Result<OwnedFd, CacheMaterializeError> {
    let hex_name = encode_hex_sha256(&variant.sha256);
    let mut name_buf = [0u8; 65];
    name_buf[..64].copy_from_slice(&hex_name);

    validate_cache_replacement_at(dir_fd, &name_buf, euid).map_err(|e| {
        CacheMaterializeError::CreateTemp {
            msg: e.msg(),
            errno: e.errno(),
        }
    })?;

    let mut tmp_name = [0u8; 27];
    let mut created_fd: Option<OwnedFd> = None;
    for _ in 0..64 {
        let rnd = encode_hex_8(&random_bytes_8());
        tmp_name[..6].copy_from_slice(b".exec-");
        tmp_name[6..22].copy_from_slice(&rnd);
        tmp_name[22..26].copy_from_slice(b".tmp");
        tmp_name[26] = 0;

        let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
        match retry_eintr(|| {
            // SAFETY: `dir_fd` is valid and `tmp_name` is NUL-terminated.
            let fd = unsafe { libc::openat(dir_fd, tmp_name.as_ptr().cast(), flags, 0o700) };
            if fd >= 0 {
                Ok(fd)
            } else {
                Err(last_errno())
            }
        }) {
            Ok(fd) => {
                created_fd = Some(OwnedFd::from_raw(fd));
                break;
            }
            Err(libc::EEXIST) => {}
            Err(err) => {
                return Err(if err == libc::ENOSPC {
                    CacheMaterializeError::Extract {
                        msg: "cannot create temp cache file",
                        errno: err,
                    }
                } else {
                    CacheMaterializeError::CreateTemp {
                        msg: "cannot create temp cache file",
                        errno: err,
                    }
                });
            }
        }
    }
    let tmp_fd = created_fd.ok_or(CacheMaterializeError::CreateTemp {
        msg: "exhausted temp cache file name attempts",
        errno: 0,
    })?;
    let mut guard = TempUnlinkGuard {
        dir_fd,
        tmp_cstr: &tmp_name,
        armed: true,
    };

    let Ok(size_off) = libc::off_t::try_from(variant.uncompressed_size) else {
        return Err(CacheMaterializeError::Extract {
            msg: "uncompressed size overflows off_t",
            errno: 0,
        });
    };
    let allow_mmap_dst =
        preallocate_temp_cache_fd(tmp_fd.as_raw_fd(), size_off).map_err(|err| {
            CacheMaterializeError::Extract {
                msg: "allocating temp cache file failed",
                errno: err,
            }
        })?;

    extract_source_to_fd_with_mmap(src_fd, mapped, source, tmp_fd.as_raw_fd(), allow_mmap_dst)
        .map_err(|msg| CacheMaterializeError::Extract { msg, errno: 0 })?;

    if let Err(err) = retry_eintr(|| {
        // SAFETY: `tmp_fd` is open and owned exclusively before rename.
        if unsafe { libc::fchmod(tmp_fd.as_raw_fd(), 0o700) } == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }) {
        return Err(if err == libc::ENOSPC {
            CacheMaterializeError::Extract {
                msg: "fchmod temp cache file failed",
                errno: err,
            }
        } else {
            CacheMaterializeError::CreateTemp {
                msg: "fchmod temp cache file failed",
                errno: err,
            }
        });
    }
    if let Err(err) = retry_eintr(|| {
        // SAFETY: `tmp_fd` is open.
        if unsafe { libc::fsync(tmp_fd.as_raw_fd()) } == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }) {
        return Err(if err == libc::ENOSPC {
            CacheMaterializeError::Extract {
                msg: "fsync temp cache file failed",
                errno: err,
            }
        } else {
            CacheMaterializeError::CreateTemp {
                msg: "fsync temp cache file failed",
                errno: err,
            }
        });
    }
    drop(tmp_fd);

    if let Err(err) = retry_eintr(|| {
        // SAFETY: atomic POSIX publication within the same verified `dir_fd`.
        if unsafe {
            libc::renameat(
                dir_fd,
                tmp_name.as_ptr().cast(),
                dir_fd,
                name_buf.as_ptr().cast(),
            )
        } == 0
        {
            Ok(())
        } else {
            Err(last_errno())
        }
    }) {
        return Err(if err == libc::ENOSPC {
            CacheMaterializeError::Extract {
                msg: "renameat temp cache file failed",
                errno: err,
            }
        } else {
            CacheMaterializeError::CreateTemp {
                msg: "renameat temp cache file failed",
                errno: err,
            }
        });
    }
    guard.armed = false;

    match validate_cache_entry_at_fd(dir_fd, &variant.sha256, variant.uncompressed_size, euid) {
        Ok(Some(fd)) => Ok(fd),
        Ok(None) => {
            // SAFETY: remove freshly published regular target whose post-publish verification failed.
            unsafe {
                let _ = libc::unlinkat(dir_fd, name_buf.as_ptr().cast(), 0);
            }
            Err(CacheMaterializeError::Extract {
                msg: "post-publish cache verification failed",
                errno: 0,
            })
        }
        Err(e) => Err(CacheMaterializeError::CreateTemp {
            msg: e.msg(),
            errno: e.errno(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::open_nul_readonly;
    use crate::sha256_hw::FastSha256;
    use microfat_stub_core::format::{Compression, SelectedVariant};
    use std::fs::{self, Permissions};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("microfat-cache-{label}-{}-{nanos}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn try_open_warm_cache_in_dir(
        dir: &Path,
        expected_sha256: &[u8; 32],
        expected_size: u64,
        euid: libc::uid_t,
    ) -> Result<CacheOutcome, CacheError> {
        let Some(dir_fd) = open_secure_cache_dir(dir.as_os_str().as_bytes(), euid, false)? else {
            return Ok(CacheOutcome::Miss);
        };
        match validate_cache_entry_at_fd(dir_fd.as_raw_fd(), expected_sha256, expected_size, euid)?
        {
            Some(fd) => Ok(CacheOutcome::Hit(fd)),
            None => Ok(CacheOutcome::Miss),
        }
    }

    #[test]
    fn cold_cache_materializes_and_blocks_chaos_targets() {
        let euid = unsafe { libc::geteuid() };
        let payload = b"#!/bin/sh\necho microfat-cache-ok\n";
        let sha = FastSha256::digest(payload);

        let dir = make_temp_dir("cold");
        let dir_c = bytes_to_cstr(dir.as_os_str().as_bytes()).unwrap();
        let src_path = dir.join("source.bin");
        fs::write(&src_path, payload).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();

        let dir_raw = unsafe {
            libc::open(
                dir_c.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(dir_raw >= 0);
        let dir_fd = OwnedFd::from_raw(dir_raw);

        let variant = SelectedVariant {
            level: b"v3",
            offset: 0,
            compressed_size: payload.len() as u64,
            uncompressed_size: payload.len() as u64,
            sha256: sha,
            compression: Compression::None,
            rank: 3,
        };
        let summary = DispatchVariant::from(&variant);
        let source = ExtractionSource::V2 {
            variant: &variant,
            dict_bytes: None,
            zstd_max_window: microfat_stub_core::codec_bounds::MAX_ZSTD_WINDOW,
        };

        let mat_fd = materialize_and_open_in_dir_fd(
            dir_fd.as_raw_fd(),
            euid,
            src_fd.as_raw_fd(),
            None,
            &summary,
            source,
        )
        .unwrap();
        let mut got = vec![0u8; payload.len()];
        crate::io::pread_exact(mat_fd.as_raw_fd(), &mut got, 0).unwrap();
        assert_eq!(got.as_slice(), payload);
        drop(mat_fd);

        let hex_name = String::from_utf8(encode_hex_sha256(&sha).to_vec()).unwrap();
        let entry_path = dir.join(&hex_name);
        let meta = fs::symlink_metadata(&entry_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);

        let mut bad_summary = summary;
        bad_summary.sha256[0] ^= 0xff;
        let mut bad_variant = variant;
        bad_variant.sha256 = bad_summary.sha256;
        let bad_source = ExtractionSource::V2 {
            variant: &bad_variant,
            dict_bytes: None,
            zstd_max_window: microfat_stub_core::codec_bounds::MAX_ZSTD_WINDOW,
        };
        assert!(materialize_and_open_in_dir_fd(
            dir_fd.as_raw_fd(),
            euid,
            src_fd.as_raw_fd(),
            None,
            &bad_summary,
            bad_source,
        )
        .is_err());

        assert!(matches!(
            try_open_warm_cache_in_dir(&dir, &sha, payload.len() as u64, euid),
            Ok(CacheOutcome::Hit(_))
        ));

        fs::remove_file(&entry_path).unwrap();
        let entry_c = bytes_to_cstr(entry_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(entry_c.as_ptr().cast(), 0o600) }, 0);
        assert!(matches!(
            try_open_warm_cache_in_dir(&dir, &sha, payload.len() as u64, euid),
            Err(CacheError::Unsafe(_))
        ));
        assert!(materialize_and_open_in_dir_fd(
            dir_fd.as_raw_fd(),
            euid,
            src_fd.as_raw_fd(),
            None,
            &summary,
            source,
        )
        .is_err());

        fs::remove_file(&entry_path).unwrap();
        symlink(&src_path, &entry_path).unwrap();
        assert!(matches!(
            try_open_warm_cache_in_dir(&dir, &sha, payload.len() as u64, euid),
            Err(CacheError::Unsafe(_))
        ));
        fs::remove_file(&entry_path).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            try_open_warm_cache_in_dir(&dir, &sha, payload.len() as u64, euid),
            Err(CacheError::Unsafe(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn noexec_mount_flag_helper_and_executable_dir_probe() {
        #[allow(clippy::unnecessary_cast)]
        let noexec_flag = libc::ST_NOEXEC as u64;
        assert!(is_noexec_mount(noexec_flag));
        assert!(is_noexec_mount(noexec_flag | 1));
        assert!(!is_noexec_mount(0));
        assert!(!fd_is_noexec_mount(-1));

        let dir = make_temp_dir("exec-mount");
        let dir_c = bytes_to_cstr(dir.as_os_str().as_bytes()).unwrap();
        let raw_fd = unsafe {
            libc::open(
                dir_c.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(raw_fd >= 0);
        let fd = OwnedFd::from_raw(raw_fd);
        assert!(!fd_is_noexec_mount(fd.as_raw_fd()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retry_eintr_retries_transient_eintr_and_propagates_hard_error() {
        let mut attempts = 0usize;
        let ok = retry_eintr(|| {
            attempts += 1;
            if attempts < 3 {
                Err(libc::EINTR)
            } else {
                Ok(42)
            }
        });
        assert_eq!(ok, Ok(42));
        assert_eq!(attempts, 3);

        let mut fail_attempts = 0usize;
        let err = retry_eintr::<(), _>(|| {
            fail_attempts += 1;
            if fail_attempts == 1 {
                Err(libc::EINTR)
            } else {
                Err(libc::EACCES)
            }
        });
        assert_eq!(err, Err(libc::EACCES));
        assert_eq!(fail_attempts, 2);
    }

    #[test]
    fn preallocate_temp_cache_handles_eintr_fallback_and_hard_errors() {
        let mut fallocate_calls = 0usize;
        let mut ftruncate_calls = 0usize;
        let ok_eintr = preallocate_temp_cache_with(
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
            let res = preallocate_temp_cache_with(
                4096,
                |_| Err(fallback_err),
                |_| {
                    trunc_calls += 1;
                    if trunc_calls <= 2 {
                        Err(libc::EINTR)
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(res, Ok(false), "fallback_err={fallback_err}");
            assert_eq!(trunc_calls, 3);
        }

        let mut trunc_err_calls = 0usize;
        let trunc_err = preallocate_temp_cache_with(
            4096,
            |_| Err(libc::EOPNOTSUPP),
            |_| {
                trunc_err_calls += 1;
                if trunc_err_calls == 1 {
                    Err(libc::EINTR)
                } else {
                    Err(libc::ENOSPC)
                }
            },
        );
        assert_eq!(trunc_err, Err(libc::ENOSPC));
        assert_eq!(trunc_err_calls, 2);

        for hard_err in [libc::ENOSPC, libc::EFBIG] {
            let mut trunc_called = false;
            let res = preallocate_temp_cache_with(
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
            preallocate_temp_cache_with(0, |_| panic!("unexpected"), |_| panic!("unexpected")),
            Ok(false)
        );
        assert_eq!(
            preallocate_temp_cache_with(-1, |_| panic!("unexpected"), |_| panic!("unexpected")),
            Ok(false)
        );
    }
}
