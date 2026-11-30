//! Fail-closed privilege and capability refusal before environment/cache processing.

use core::ptr;

use microfat_stub_core::protocols::{
    evaluate_privilege_gate, may_access_env_or_cache, LauncherPhase, PrivilegeSnapshot,
};

use microfat_stub_core::policy::is_safe_capability_xattr_result as is_safe_cap_core;

use crate::io::{clear_errno, last_errno, read_cstr_bounded};
use crate::telemetry::fatal_privilege;

const AT_SECURE_KEY: usize = 23;

#[inline]
pub fn is_safe_capability_xattr_result(ret: libc::ssize_t, errno: i32) -> bool {
    is_safe_cap_core(ret, errno == libc::ENODATA || errno == libc::ENOTSUP)
}

pub fn at_secure_nonzero() -> bool {
    clear_errno();
    // SAFETY: `libc::getauxval` takes a kernel auxv tag without pointer arguments.
    let val = unsafe { libc::getauxval(libc::AT_SECURE) };
    if val != 0 {
        return true;
    }
    if last_errno() != libc::ENOENT {
        return false;
    }

    let auxv = match read_cstr_bounded(c"/proc/self/auxv", 4096) {
        Ok(b) => b,
        Err(_) => fatal_privilege("cannot read /proc/self/auxv to verify AT_SECURE"),
    };
    let word = core::mem::size_of::<usize>();
    let stride = word * 2;
    let mut off = 0usize;
    while off + stride <= auxv.len() {
        let Ok(key_bytes) = auxv[off..off + word].try_into() else {
            break;
        };
        let Ok(val_bytes) = auxv[off + word..off + stride].try_into() else {
            break;
        };
        let key = usize::from_ne_bytes(key_bytes);
        let entry_val = usize::from_ne_bytes(val_bytes);
        if key == 0 && entry_val == 0 {
            break;
        }
        if key == AT_SECURE_KEY && entry_val != 0 {
            return true;
        }
        off += stride;
    }
    false
}

pub fn check_unprivileged() -> LauncherPhase {
    // SAFETY: `getuid`/`geteuid`/`getgid`/`getegid` take no pointers and cannot fail.
    let (uid_eq_euid, gid_eq_egid) = unsafe {
        (
            libc::getuid() == libc::geteuid(),
            libc::getgid() == libc::getegid(),
        )
    };
    let at_secure_zero = !at_secure_nonzero();
    // SAFETY: static NUL-terminated path & xattr key with NULL buffer (size probe).
    let ret = unsafe {
        libc::getxattr(
            c"/proc/self/exe".as_ptr(),
            c"security.capability".as_ptr(),
            ptr::null_mut(),
            0,
        )
    };
    let cap_xattr_safe = is_safe_capability_xattr_result(ret, last_errno());
    let phase = evaluate_privilege_gate(PrivilegeSnapshot {
        uid_eq_euid,
        gid_eq_egid,
        at_secure_zero,
        cap_xattr_safe,
    });
    if !may_access_env_or_cache(phase.privilege_checked, phase.unprivileged_ok) {
        if !uid_eq_euid || !gid_eq_egid {
            fatal_privilege("uid/gid mismatch");
        }
        if !at_secure_zero {
            fatal_privilege("AT_SECURE != 0");
        }
        fatal_privilege("executable carries file capabilities or capabilities are uncheckable");
    }
    phase
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_xattr_safety_checks() {
        assert!(!is_safe_capability_xattr_result(0, 0));
        assert!(!is_safe_capability_xattr_result(12, 0));
        assert!(!is_safe_capability_xattr_result(-1, libc::EACCES));
        assert!(is_safe_capability_xattr_result(-1, libc::ENODATA));
        assert!(is_safe_capability_xattr_result(-1, libc::ENOTSUP));
    }
}
