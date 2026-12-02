//! Safe atomic filesystem lifecycle transactions (`SPEC-0006` + `#520`) for `microfat-stub-full`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::{dec_u64, errno_msg, join_strs, lossy, oct_u32, path_errno_msg};

use microfat_stub_core::lifecycle::{
    classify_xattr, compute_target_mode_bits, parse_metadata_policy,
    resolve_ownership_preservation, MetadataPolicy, PublicationIntent, XattrClass,
};
use microfat_stub_core::policy::encode_hex_8;
use microfat_stub_runtime::io::{bytes_to_cstr, fstat_fd, last_errno, random_bytes_8, OwnedFd};

const FLAG_META_POLICY_PREFIX: &[u8] = b"--microfat:metadata-policy=";
const FLAG_BREAK_HARDLINKS: &[u8] = b"--microfat:break-hardlinks";
const ACL_ACCESS_CSTR: &[u8] = b"system.posix_acl_access\0";
const ACL_DEFAULT_CSTR: &[u8] = b"system.posix_acl_default\0";

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LifecycleOptions {
    pub policy: MetadataPolicy,
    pub explicit_policy: bool,
    pub break_hardlinks: bool,
}

impl Default for LifecycleOptions {
    fn default() -> Self {
        Self {
            policy: MetadataPolicy::Strict,
            explicit_policy: false,
            break_hardlinks: false,
        }
    }
}

pub fn parse_lifecycle_options(args: &[&[u8]]) -> Result<LifecycleOptions, String> {
    let mut opts = LifecycleOptions::default();
    for &arg in args {
        if let Some(val) = arg.strip_prefix(FLAG_META_POLICY_PREFIX) {
            let Some(pol) = parse_metadata_policy(val) else {
                return Err(join_strs(&[
                    "invalid metadata policy \"",
                    &lossy(val),
                    "\": expected \"strict\" or \"strip\"",
                ]));
            };
            opts.policy = pol;
            opts.explicit_policy = true;
        } else if arg == FLAG_BREAK_HARDLINKS {
            opts.break_hardlinks = true;
        }
    }
    Ok(opts)
}

pub fn is_image_mutation(arg1: &[u8]) -> bool {
    arg1 == b"--microfat:trim"
        || arg1 == b"--microfat:specialize"
        || arg1 == b"--microfat:optimize"
        || is_prefix_or_exact(arg1, b"--microfat:trim-to")
        || is_prefix_or_exact(arg1, b"--microfat:specialize-to")
        || is_prefix_or_exact(arg1, b"--microfat:optimize-to")
}

#[inline]
pub fn is_prefix_or_exact(arg: &[u8], flag: &[u8]) -> bool {
    if flag.is_empty() {
        return false;
    }
    if arg == flag {
        return true;
    }
    arg.strip_prefix(flag).is_some_and(|r| r.starts_with(b"="))
}

pub fn extract_target_path(
    arg1: &[u8],
    rest_args: &[&[u8]],
    primary_flag: &[u8],
    alias_flag: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let pfx_len = primary_flag.len();
    if arg1.starts_with(primary_flag) && arg1.get(pfx_len) == Some(&b'=') {
        let dest = &arg1[pfx_len + 1..];
        if dest.is_empty() {
            return Err(join_strs(&[
                &lossy(primary_flag),
                " requires a destination path",
            ]));
        }
        return Ok(dest.to_vec());
    }
    if let Some(alias) = alias_flag {
        if arg1.starts_with(alias) && arg1.get(alias.len()) == Some(&b'=') {
            let dest = &arg1[alias.len() + 1..];
            if dest.is_empty() {
                return Err(join_strs(&[&lossy(alias), " requires a destination path"]));
            }
            return Ok(dest.to_vec());
        }
    }
    for &arg in rest_args {
        if !arg.starts_with(b"--microfat:") {
            if arg.is_empty() {
                return Err(join_strs(&[
                    &lossy(primary_flag),
                    " requires a destination path",
                ]));
            }
            return Ok(arg.to_vec());
        }
    }
    Err(join_strs(&[
        &lossy(primary_flag),
        " requires a destination path",
    ]))
}

pub fn clean_posix_path(raw: &[u8]) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    let abs = raw.starts_with(b"/");
    let mut parts: Vec<&[u8]> = Vec::new();
    for seg in raw.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            if let Some(&last) = parts.last() {
                if last != b".." {
                    parts.pop();
                    continue;
                }
            }
            if !abs {
                parts.push(b"..");
            }
            continue;
        }
        parts.push(seg);
    }
    let mut out = Vec::with_capacity(raw.len());
    if abs {
        out.push(b'/');
    }
    for (i, seg) in parts.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(seg);
    }
    if out.is_empty() {
        out.push(b'.');
    }
    out
}

pub fn dirname_posix(path: &[u8]) -> &[u8] {
    let mut trimmed = path;
    while trimmed.len() > 1 && trimmed.ends_with(b"/") {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(0) => b"/",
        Some(idx) => &trimmed[..idx],
        None => b".",
    }
}

fn stat_path(path: &[u8]) -> Result<libc::stat, i32> {
    let cstr = bytes_to_cstr(path).map_err(|_| libc::EINVAL)?;
    // SAFETY: `libc::stat` is POD.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `cstr` is NUL-terminated and `st` is valid writable stack storage.
    if unsafe { libc::stat(cstr.as_ptr().cast(), &mut st) } != 0 {
        return Err(last_errno());
    }
    Ok(st)
}

pub fn validate_deployment_path(path: &[u8], image_fd: libc::c_int) -> Result<(), String> {
    const ERR_MSG: &str = "deployment pathname no longer identifies the running image; restart from the current deployment before transforming it";
    if image_fd < 0 || path.is_empty() {
        return Err(String::from(ERR_MSG));
    }
    let Some(running) = fstat_fd(image_fd) else {
        return Err(String::from(ERR_MSG));
    };
    let Ok(current) = stat_path(path) else {
        return Err(String::from(ERR_MSG));
    };
    #[allow(clippy::unnecessary_cast)]
    let same = (running.st_dev as u64) == (current.st_dev as u64)
        && (running.st_ino as u64) == (current.st_ino as u64);
    if !same {
        return Err(String::from(ERR_MSG));
    }
    Ok(())
}

type XattrEntry = (Vec<u8>, Vec<u8>);
type XattrList = Vec<XattrEntry>;

struct SourceSnapshot {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: libc::uid_t,
    gid: libc::gid_t,
    nlink: u64,
    size: i64,
    mtime_sec: i64,
    mtime_nsec: i64,
    xattrs: XattrList,
}

fn read_fd_xattrs(fd: libc::c_int) -> Result<XattrList, String> {
    // SAFETY: `flistxattr` with NULL buffer queries required buffer size.
    let list_sz = unsafe { libc::flistxattr(fd, core::ptr::null_mut(), 0) };
    if list_sz < 0 {
        let e = last_errno();
        if e == libc::ENOTSUP || e == libc::EOPNOTSUPP || e == libc::ENOSYS {
            return Ok(Vec::new());
        }
        return Err(errno_msg("listing extended attributes failed", e));
    }
    if list_sz == 0 {
        return Ok(Vec::new());
    }
    let mut names_buf = vec![0u8; list_sz as usize];
    // SAFETY: `names_buf` has capacity `list_sz`.
    let got_sz = unsafe { libc::flistxattr(fd, names_buf.as_mut_ptr().cast(), names_buf.len()) };
    if got_sz < 0 {
        let e = last_errno();
        if e == libc::ENOTSUP || e == libc::EOPNOTSUPP || e == libc::ENOSYS {
            return Ok(Vec::new());
        }
        return Err(errno_msg("reading extended attribute list failed", e));
    }

    let mut out = Vec::new();
    for raw_name in names_buf[..got_sz as usize].split(|&b| b == 0) {
        if raw_name.is_empty() {
            continue;
        }
        let Ok(name_cstr) = bytes_to_cstr(raw_name) else {
            continue;
        };
        // SAFETY: `name_cstr` is NUL-terminated; NULL queries value size.
        let val_sz =
            unsafe { libc::fgetxattr(fd, name_cstr.as_ptr().cast(), core::ptr::null_mut(), 0) };
        if val_sz < 0 {
            let e = last_errno();
            if e == libc::ENODATA || e == libc::ENOTSUP || e == libc::EOPNOTSUPP {
                continue;
            }
            return Err(errno_msg("reading extended attribute value size failed", e));
        }
        let mut val = vec![0u8; val_sz as usize];
        // SAFETY: `val` has length `val_sz` and `name_cstr` is NUL-terminated.
        let got_val = unsafe {
            libc::fgetxattr(
                fd,
                name_cstr.as_ptr().cast(),
                val.as_mut_ptr().cast(),
                val.len(),
            )
        };
        if got_val < 0 {
            let e = last_errno();
            if e == libc::ENODATA || e == libc::ENOTSUP || e == libc::EOPNOTSUPP {
                continue;
            }
            return Err(errno_msg("reading extended attribute value failed", e));
        }
        val.truncate(got_val as usize);
        out.push((raw_name.to_vec(), val));
    }
    Ok(out)
}

fn strip_acl_xattrs(fd: libc::c_int) -> Result<(), String> {
    for attr in [ACL_ACCESS_CSTR, ACL_DEFAULT_CSTR] {
        // SAFETY: static NUL-terminated ACL attribute names.
        let rc = unsafe { libc::fremovexattr(fd, attr.as_ptr().cast()) };
        if rc != 0 {
            let e = last_errno();
            if e != libc::ENODATA
                && e != libc::ENOTSUP
                && e != libc::EOPNOTSUPP
                && e != libc::ENOSYS
            {
                return Err(errno_msg("removing inherited staging ACL failed", e));
            }
        }
    }
    Ok(())
}

fn take_source_snapshot(src_fd: libc::c_int, _src_path: &[u8]) -> Result<SourceSnapshot, String> {
    let st = fstat_fd(src_fd).ok_or_else(|| String::from("stating source executable failed"))?;
    let xattrs = read_fd_xattrs(src_fd)?;
    #[allow(clippy::unnecessary_cast)]
    Ok(SourceSnapshot {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        mode: st.st_mode as u32,
        uid: st.st_uid,
        gid: st.st_gid,
        nlink: st.st_nlink as u64,
        size: st.st_size as i64,
        mtime_sec: st.st_mtime as i64,
        mtime_nsec: st.st_mtime_nsec as i64,
        xattrs,
    })
}

fn validate_snapshot(
    snap: &SourceSnapshot,
    path: &[u8],
    policy: MetadataPolicy,
) -> Result<(), String> {
    if policy != MetadataPolicy::Strict {
        return Ok(());
    }
    let path_str = lossy(path);
    if (snap.mode & 0o6000) != 0 {
        return Err(join_strs(&[
            "unsafe setuid/setgid bits on ",
            &path_str,
            ": mode ",
            &oct_u32(snap.mode & 0o7777),
            "; use --microfat:metadata-policy=strip to strip",
        ]));
    }
    for (attr, _) in &snap.xattrs {
        let attr_str = lossy(attr);
        match classify_xattr(attr) {
            XattrClass::Allowed => {}
            XattrClass::SecurityCapability => {
                return Err(join_strs(&[
                    "file ",
                    &path_str,
                    " carries file capabilities; use --microfat:metadata-policy=strip to discard",
                ]));
            }
            XattrClass::IntegrityClaim => {
                return Err(join_strs(&[
                    "file ",
                    &path_str,
                    " carries integrity claim \"",
                    &attr_str,
                    "\"; use --microfat:metadata-policy=strip to discard",
                ]));
            }
            XattrClass::PosixAcl | XattrClass::Unsupported => {
                return Err(join_strs(&[
                    "file ",
                    &path_str,
                    " carries unapproved attribute \"",
                    &attr_str,
                    "\"; use --microfat:metadata-policy=strip to discard",
                ]));
            }
        }
    }
    Ok(())
}

struct FlockGuard {
    fd: OwnedFd,
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is an open locked descriptor.
        unsafe {
            let _ = libc::flock(self.fd.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn acquire_advisory_lock(dest_path: &[u8]) -> Result<FlockGuard, String> {
    let cstr = bytes_to_cstr(dest_path).map_err(|_| String::from("invalid lock target path"))?;
    // SAFETY: `cstr` is NUL-terminated.
    let raw = unsafe { libc::open(cstr.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw < 0 {
        let e = last_errno();
        return Err(path_errno_msg(
            "opening ",
            dest_path,
            " for advisory lock failed",
            e,
        ));
    }
    let fd = OwnedFd::from_raw(raw);
    // SAFETY: `fd` is open.
    if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = last_errno();
        if e == libc::EWOULDBLOCK || e == libc::EAGAIN {
            return Err(join_strs(&[
                "concurrent transformation conflict: target ",
                &lossy(dest_path),
                " is currently locked",
            ]));
        }
        return Err(path_errno_msg("locking ", dest_path, " failed", e));
    }
    Ok(FlockGuard { fd })
}

fn mkdir_all_0755(dir: &[u8]) -> Result<(), String> {
    if dir.is_empty() || dir == b"." || dir == b"/" {
        return Ok(());
    }
    let mut cur = Vec::with_capacity(dir.len() + 1);
    if dir.starts_with(b"/") {
        cur.push(b'/');
    }
    for part in dir.split(|&b| b == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if !cur.is_empty() && !cur.ends_with(b"/") {
            cur.push(b'/');
        }
        cur.extend_from_slice(part);
        cur.push(0);
        // SAFETY: `cur` is NUL-terminated.
        let rc = unsafe { libc::mkdir(cur.as_ptr().cast(), 0o755) };
        if rc != 0 {
            let e = last_errno();
            if e != libc::EEXIST {
                cur.pop();
                return Err(path_errno_msg("creating directory ", &cur, " failed", e));
            }
        }
        cur.pop();
    }
    Ok(())
}

struct StagingCleanup {
    path_cstr: Vec<u8>,
    armed: bool,
}

impl Drop for StagingCleanup {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: `self.path_cstr` is a NUL-terminated staging path owned by this tx.
            unsafe {
                let _ = libc::unlink(self.path_cstr.as_ptr().cast());
            }
        }
    }
}

fn create_staging_file(dest_dir: &[u8]) -> Result<(OwnedFd, StagingCleanup), String> {
    for _ in 0..64 {
        let hex = encode_hex_8(&random_bytes_8());
        let mut p = Vec::with_capacity(dest_dir.len() + 32);
        p.extend_from_slice(dest_dir);
        if !p.ends_with(b"/") {
            p.push(b'/');
        }
        p.extend_from_slice(b".microfat-tx-");
        p.extend_from_slice(&hex);
        p.extend_from_slice(b".tmp");
        let cstr = bytes_to_cstr(&p).map_err(|_| String::from("invalid staging path"))?;
        let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
        // SAFETY: `cstr` is NUL-terminated.
        let raw = unsafe { libc::open(cstr.as_ptr().cast(), flags, 0o600) };
        if raw >= 0 {
            return Ok((
                OwnedFd::from_raw(raw),
                StagingCleanup {
                    path_cstr: cstr,
                    armed: true,
                },
            ));
        }
        if last_errno() != libc::EEXIST {
            return Err(path_errno_msg(
                "creating staging file in ",
                dest_dir,
                " failed",
                last_errno(),
            ));
        }
    }
    Err(String::from("exhausted staging temp filenames"))
}

fn apply_metadata(
    staged_fd: libc::c_int,
    snap: &SourceSnapshot,
    policy: MetadataPolicy,
    preserve_ownership: bool,
) -> Result<u32, String> {
    strip_acl_xattrs(staged_fd)?;
    if policy == MetadataPolicy::Strict {
        if preserve_ownership {
            // SAFETY: `staged_fd` is open.
            if unsafe { libc::fchown(staged_fd, snap.uid, snap.gid) } != 0 {
                let st = fstat_fd(staged_fd)
                    .ok_or_else(|| String::from("stating staged file after failed chown failed"))?;
                if st.st_uid != snap.uid || st.st_gid != snap.gid {
                    return Err(join_strs(&[
                        "cannot preserve uid=",
                        &dec_u64(u64::from(snap.uid)),
                        " gid=",
                        &dec_u64(u64::from(snap.gid)),
                        " (staged has uid=",
                        &dec_u64(u64::from(st.st_uid)),
                        " gid=",
                        &dec_u64(u64::from(st.st_gid)),
                        "): use --microfat:metadata-policy=strip",
                    ]));
                }
            }
        }
        for (attr, val) in &snap.xattrs {
            let attr_cstr = bytes_to_cstr(attr).map_err(|_| String::from("xattr contains NUL"))?;
            // SAFETY: `staged_fd` is open and `attr_cstr` is NUL-terminated.
            if unsafe {
                libc::fsetxattr(
                    staged_fd,
                    attr_cstr.as_ptr().cast(),
                    val.as_ptr().cast(),
                    val.len(),
                    0,
                )
            } != 0
            {
                return Err(path_errno_msg(
                    "setting extended attribute \"",
                    attr,
                    "\" failed",
                    last_errno(),
                ));
            }
        }
    }

    let (perm_bits, keep_sticky) = compute_target_mode_bits(
        snap.mode & 0o777,
        (snap.mode & 0o1000) != 0,
        policy == MetadataPolicy::Strict,
        policy == MetadataPolicy::Strip,
    );
    let target_mode = perm_bits | if keep_sticky { 0o1000 } else { 0 };
    // SAFETY: `staged_fd` is open.
    if unsafe { libc::fchmod(staged_fd, target_mode as libc::mode_t) } != 0 {
        return Err(errno_msg(
            &join_strs(&[
                "chmodding staged file to ",
                &oct_u32(target_mode),
                " failed",
            ]),
            last_errno(),
        ));
    }
    Ok(target_mode)
}

fn verify_readback(
    staged_fd: libc::c_int,
    target_mode: u32,
    snap: &SourceSnapshot,
    policy: MetadataPolicy,
    preserve_ownership: bool,
) -> Result<(), String> {
    let st = fstat_fd(staged_fd)
        .ok_or_else(|| String::from("readback verification: stating staged file failed"))?;
    if st.st_size <= 0 {
        return Err(String::from("readback verification: staged file is empty"));
    }
    #[allow(clippy::unnecessary_cast)]
    let staged_mode = (st.st_mode as u32) & 0o7777;
    if staged_mode != target_mode {
        return Err(join_strs(&[
            "readback verification: mode ",
            &oct_u32(staged_mode),
            " does not match target ",
            &oct_u32(target_mode),
        ]));
    }
    if policy == MetadataPolicy::Strict
        && preserve_ownership
        && (st.st_uid != snap.uid || st.st_gid != snap.gid)
    {
        return Err(join_strs(&[
            "readback verification: ownership ",
            &dec_u64(u64::from(st.st_uid)),
            ":",
            &dec_u64(u64::from(st.st_gid)),
            " does not match ",
            &dec_u64(u64::from(snap.uid)),
            ":",
            &dec_u64(u64::from(snap.gid)),
        ]));
    }
    let staged_attrs = read_fd_xattrs(staged_fd)?;
    for (attr, _) in &staged_attrs {
        let attr_str = lossy(attr);
        match classify_xattr(attr) {
            XattrClass::PosixAcl => {
                return Err(join_strs(&[
                    "readback verification: staged file has unapproved inherited ACL \"",
                    &attr_str,
                    "\"",
                ]));
            }
            XattrClass::SecurityCapability => {
                return Err(join_strs(&[
                    "readback verification: staged file has unexpected capability \"",
                    &attr_str,
                    "\"",
                ]));
            }
            XattrClass::IntegrityClaim => {
                return Err(join_strs(&[
                    "readback verification: staged file has unexpected integrity attribute \"",
                    &attr_str,
                    "\"",
                ]));
            }
            XattrClass::Allowed if policy == MetadataPolicy::Strip => {
                if attr.as_slice() != b"security.selinux" {
                    return Err(join_strs(&[
                        "readback verification: staged file has unexpected attribute \"",
                        &attr_str,
                        "\" under strip policy",
                    ]));
                }
            }
            XattrClass::Allowed => {
                if attr.as_slice() != b"security.selinux"
                    && !snap.xattrs.iter().any(|(k, _)| k == attr)
                {
                    return Err(join_strs(&[
                        "readback verification: staged file has unexpected attribute \"",
                        &attr_str,
                        "\"",
                    ]));
                }
            }
            XattrClass::Unsupported => {
                return Err(join_strs(&[
                    "readback verification: staged file has unexpected attribute \"",
                    &attr_str,
                    "\"",
                ]));
            }
        }
    }
    if policy == MetadataPolicy::Strict {
        for (attr, expected_val) in &snap.xattrs {
            let Some((_, actual_val)) = staged_attrs.iter().find(|(k, _)| k == attr) else {
                return Err(join_strs(&[
                    "readback verification: expected attribute \"",
                    &lossy(attr),
                    "\" missing on staged file",
                ]));
            };
            if actual_val != expected_val {
                return Err(join_strs(&[
                    "readback verification: attribute \"",
                    &lossy(attr),
                    "\" value mismatch",
                ]));
            }
        }
    }
    Ok(())
}

fn publish_create_only(staged_cstr: &[u8], dest_path: &[u8]) -> Result<(), String> {
    let dest_cstr =
        bytes_to_cstr(dest_path).map_err(|_| String::from("invalid destination path"))?;
    const RENAME_NOREPLACE_FLAG: libc::c_uint = 1;
    // SAFETY: `staged_cstr` and `dest_cstr` are NUL-terminated.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            staged_cstr.as_ptr(),
            libc::AT_FDCWD,
            dest_cstr.as_ptr(),
            RENAME_NOREPLACE_FLAG,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let e = last_errno();
    if e == libc::EEXIST {
        return Err(join_strs(&[
            "destination already exists: ",
            &lossy(dest_path),
        ]));
    }
    if e == libc::ENOSYS || e == libc::EINVAL {
        // SAFETY: `staged_cstr` and `dest_cstr` are NUL-terminated.
        if unsafe { libc::link(staged_cstr.as_ptr().cast(), dest_cstr.as_ptr().cast()) } == 0 {
            // SAFETY: remove temporary staging link after atomic hardlink creation.
            unsafe {
                let _ = libc::unlink(staged_cstr.as_ptr().cast());
            }
            return Ok(());
        }
        let link_err = last_errno();
        if link_err == libc::EEXIST {
            return Err(join_strs(&[
                "destination already exists: ",
                &lossy(dest_path),
            ]));
        }
        return Err(path_errno_msg(
            "fallback link publication to ",
            dest_path,
            " failed",
            link_err,
        ));
    }
    Err(path_errno_msg("publishing to ", dest_path, " failed", e))
}

fn sync_dir(dir: &[u8]) -> Result<(), String> {
    let dir_cstr = bytes_to_cstr(dir).map_err(|_| String::from("invalid dir path"))?;
    // SAFETY: `dir_cstr` is NUL-terminated.
    let raw = unsafe {
        libc::open(
            dir_cstr.as_ptr().cast(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(path_errno_msg(
            "opening directory ",
            dir,
            " for sync failed",
            last_errno(),
        ));
    }
    let fd = OwnedFd::from_raw(raw);
    // SAFETY: `fd` is open.
    if unsafe { libc::fsync(fd.as_raw_fd()) } != 0 {
        let e = last_errno();
        if e != libc::EINVAL && e != libc::ENOTSUP && e != libc::EROFS {
            return Err(path_errno_msg("syncing directory ", dir, " failed", e));
        }
    }
    Ok(())
}

pub fn execute_transaction<F>(
    src_path: &[u8],
    src_fd: libc::c_int,
    dest_path: &[u8],
    intent: PublicationIntent,
    opts: LifecycleOptions,
    mut transform: F,
) -> Result<(), String>
where
    F: FnMut(libc::c_int) -> Result<(), String>,
{
    if src_path.is_empty() {
        return Err(String::from("source path must not be empty"));
    }
    if intent == PublicationIntent::CreateOnly && dest_path.is_empty() {
        return Err(String::from("destination path must not be empty"));
    }

    let clean_src = clean_posix_path(src_path);
    let snap = take_source_snapshot(src_fd, &clean_src)?;
    validate_snapshot(&snap, &clean_src, opts.policy)?;

    let src_stat = stat_path(&clean_src)
        .map_err(|e| path_errno_msg("source modified: stating ", &clean_src, " failed", e))?;
    #[allow(clippy::unnecessary_cast)]
    if (src_stat.st_dev as u64) != snap.dev || (src_stat.st_ino as u64) != snap.ino {
        return Err(join_strs(&[
            "source modified: source descriptor does not match path ",
            &lossy(&clean_src),
        ]));
    }

    let in_place = intent == PublicationIntent::ReplaceSource;
    let resolved_dest = if in_place {
        if dest_path.is_empty() {
            clean_src.clone()
        } else {
            clean_posix_path(dest_path)
        }
    } else {
        clean_posix_path(dest_path)
    };

    if in_place && snap.nlink > 1 && !opts.break_hardlinks {
        return Err(join_strs(&[
            "multi-link file detected (hard link): ",
            &lossy(&clean_src),
            " has ",
            &dec_u64(snap.nlink),
            " links; pass --microfat:break-hardlinks to break link",
        ]));
    }

    let _lock = if in_place {
        Some(acquire_advisory_lock(&resolved_dest)?)
    } else {
        None
    };

    let dest_dir = dirname_posix(&resolved_dest);
    mkdir_all_0755(dest_dir)?;

    let (staged_fd, mut cleanup) = create_staging_file(dest_dir)?;
    // SAFETY: `staged_fd` is a newly created writable regular file.
    if unsafe { libc::fchmod(staged_fd.as_raw_fd(), 0o600) } != 0 {
        return Err(errno_msg(
            "setting staging permissions failed",
            last_errno(),
        ));
    }
    strip_acl_xattrs(staged_fd.as_raw_fd())?;

    transform(staged_fd.as_raw_fd())?;

    let preserve_ownership = resolve_ownership_preservation(
        opts.policy == MetadataPolicy::Strict,
        in_place,
        opts.explicit_policy,
    );
    let target_mode = apply_metadata(
        staged_fd.as_raw_fd(),
        &snap,
        opts.policy,
        preserve_ownership,
    )?;
    verify_readback(
        staged_fd.as_raw_fd(),
        target_mode,
        &snap,
        opts.policy,
        preserve_ownership,
    )?;

    // SAFETY: `staged_fd` is open.
    if unsafe { libc::fsync(staged_fd.as_raw_fd()) } != 0 {
        return Err(errno_msg("syncing staged file failed", last_errno()));
    }
    drop(staged_fd);

    if in_place {
        let cur = stat_path(&resolved_dest)
            .map_err(|e| errno_msg("source modified before replacement", e))?;
        #[allow(clippy::unnecessary_cast)]
        if (cur.st_dev as u64) != snap.dev
            || (cur.st_ino as u64) != snap.ino
            || (cur.st_size as i64) != snap.size
            || (cur.st_mtime as i64) != snap.mtime_sec
            || (cur.st_mtime_nsec as i64) != snap.mtime_nsec
        {
            return Err(join_strs(&[
                "source modified on disk during transformation: ",
                &lossy(&resolved_dest),
            ]));
        }
        #[allow(clippy::unnecessary_cast)]
        let cur_nlink = cur.st_nlink as u64;
        if cur_nlink > 1 && !opts.break_hardlinks {
            return Err(join_strs(&[
                "multi-link file detected (hard link): ",
                &lossy(&resolved_dest),
                " has ",
                &dec_u64(cur_nlink),
                " links; pass --microfat:break-hardlinks to break link",
            ]));
        }
        let dest_cstr =
            bytes_to_cstr(&resolved_dest).map_err(|_| String::from("invalid destination path"))?;
        // SAFETY: `cleanup.path_cstr` and `dest_cstr` are NUL-terminated.
        if unsafe { libc::rename(cleanup.path_cstr.as_ptr().cast(), dest_cstr.as_ptr().cast()) }
            != 0
        {
            return Err(path_errno_msg(
                "replacing ",
                &resolved_dest,
                " failed",
                last_errno(),
            ));
        }
    } else {
        publish_create_only(&cleanup.path_cstr, &resolved_dest)?;
    }

    cleanup.armed = false;
    sync_dir(dest_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lifecycle_options_and_rejects_unknown_policy() {
        let ok = parse_lifecycle_options(&[
            b"--microfat:trim-to",
            b"--microfat:metadata-policy=strip",
            b"--microfat:break-hardlinks",
        ])
        .expect("valid options");
        assert_eq!(ok.policy, MetadataPolicy::Strip);
        assert!(ok.explicit_policy);
        assert!(ok.break_hardlinks);

        let err = parse_lifecycle_options(&[b"--microfat:metadata-policy=invalid"])
            .expect_err("invalid policy must fail");
        assert!(err.contains("invalid metadata policy"));
    }

    #[test]
    fn extract_target_path_preserves_whitespace() {
        let got = extract_target_path(
            b"--microfat:trim-to= /tmp/ spaced name ",
            &[],
            b"--microfat:trim-to",
            Some(b"--microfat:specialize-to"),
        )
        .expect("target path");
        assert_eq!(got, b" /tmp/ spaced name ");

        let got_alias = extract_target_path(
            b"--microfat:specialize-to",
            &[b"--microfat:metadata-policy=strip", b"leading.bin"],
            b"--microfat:trim-to",
            Some(b"--microfat:specialize-to"),
        )
        .expect("alias target path");
        assert_eq!(got_alias, b"leading.bin");

        assert!(extract_target_path(
            b"--microfat:trim-to=",
            &[],
            b"--microfat:trim-to",
            Some(b"--microfat:specialize-to"),
        )
        .is_err());
    }
}
