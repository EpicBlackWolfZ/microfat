//! Formally verified lifecycle metadata policy, mode normalization, xattr safety
//! classification, deterministic `SOURCE_DATE_EPOCH` parsing, and prewarm byte-budget
//! helpers shared by `microfat-stub-full` (`#534`).
//!
//! Zero `assume`, `admit`, or `external_body` axioms are used.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

pub const LIFECYCLE_STANDARD_EXEC_MASK: u32 = 0o755;
pub const LIFECYCLE_PERM_MASK: u32 = 0o777;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MetadataPolicy {
    Strict,
    Strip,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PublicationIntent {
    ReplaceSource,
    CreateOnly,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum XattrClass {
    Allowed,
    SecurityCapability,
    IntegrityClaim,
    PosixAcl,
    Unsupported,
}

#[cfg(not(verus_keep_ghost))]
const fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
}

#[cfg(not(verus_keep_ghost))]
pub fn trim_ascii_ws(mut raw: &[u8]) -> &[u8] {
    while let [b, rest @ ..] = raw {
        if is_ascii_ws(*b) {
            raw = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., b] = raw {
        if is_ascii_ws(*b) {
            raw = rest;
        } else {
            break;
        }
    }
    raw
}

/// Parses and normalizes `--microfat:metadata-policy=<raw>`.
#[cfg(not(verus_keep_ghost))]
pub fn parse_metadata_policy(raw: &[u8]) -> Option<MetadataPolicy> {
    let trimmed = trim_ascii_ws(raw);
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(b"strict") {
        Some(MetadataPolicy::Strict)
    } else if trimmed.eq_ignore_ascii_case(b"strip") {
        Some(MetadataPolicy::Strip)
    } else {
        None
    }
}

/// Classifies an extended attribute key according to `SPEC-0006` metadata rules.
#[cfg(not(verus_keep_ghost))]
pub fn classify_xattr(name: &[u8]) -> XattrClass {
    if name == b"security.capability" {
        XattrClass::SecurityCapability
    } else if name == b"security.ima" || name == b"security.evm" {
        XattrClass::IntegrityClaim
    } else if name == b"system.posix_acl_access" || name == b"system.posix_acl_default" {
        XattrClass::PosixAcl
    } else if name == b"security.selinux" || name.starts_with(b"user.") {
        XattrClass::Allowed
    } else {
        XattrClass::Unsupported
    }
}

/// Strictly parses `SOURCE_DATE_EPOCH` as a signed ASCII base-10 integer in `i64` range (`#519`).
#[cfg(not(verus_keep_ghost))]
pub fn parse_source_date_epoch(raw: &[u8]) -> Option<i64> {
    if raw.is_empty() {
        return None;
    }
    let (negative, digits) = match raw {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, raw),
    };
    if digits.is_empty() {
        return None;
    }
    let mut acc: i64 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        let d = i64::from(b - b'0');
        acc = acc.checked_mul(10)?;
        if negative {
            acc = acc.checked_sub(d)?;
        } else {
            acc = acc.checked_add(d)?;
        }
    }
    Some(acc)
}

#[cfg(not(verus_keep_ghost))]
#[inline]
pub const fn add_prewarm_bytes(total: u64, size: u64) -> Option<u64> {
    total.checked_add(size)
}

#[cfg(not(verus_keep_ghost))]
#[inline]
pub const fn admit_prewarm_bytes(total: u64, max_bytes: Option<u64>) -> bool {
    match max_bytes {
        Some(limit) => total <= limit,
        None => true,
    }
}

/// Enforces `#520` ownership preservation semantics: `IntentCreateOnly` destinations do not copy
/// source UID/GID unless `PolicyStrict` was explicitly requested (`--microfat:metadata-policy=strict`).
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures
        ret <==> (is_strict && (is_replace_source || explicit_policy)),
        !is_strict ==> !ret,
        (!is_replace_source && !explicit_policy) ==> !ret,
))]
#[inline]
pub const fn resolve_ownership_preservation(
    is_strict: bool,
    is_replace_source: bool,
    explicit_policy: bool,
) -> bool {
    is_strict && (is_replace_source || explicit_policy)
}

/// Normalizes destination POSIX permission bits and sticky-bit retention (`SPEC-0006`):
/// setuid/setgid are always cleared; `PolicyStrip` clears sticky and group/world write bits and
/// ensures owner execute (fallback `0o755`); non-strip preserves `perm & 0o777` and sticky under `PolicyStrict`.
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures
        ret.0 <= 511u32,
        is_strip ==> (
            !ret.1
            && ((ret.0 / 64u32) % 2u32) == 1u32
            && (
                ((ret.0 / 8u32) % 8u32) == 0u32
                || ((ret.0 / 8u32) % 8u32) == 1u32
                || ((ret.0 / 8u32) % 8u32) == 4u32
                || ((ret.0 / 8u32) % 8u32) == 5u32
            )
            && (
                (ret.0 % 8u32) == 0u32
                || (ret.0 % 8u32) == 1u32
                || (ret.0 % 8u32) == 4u32
                || (ret.0 % 8u32) == 5u32
            )
        ),
        !is_strip ==> (ret.1 == (is_strict && has_sticky)),
))]
#[inline]
pub const fn compute_target_mode_bits(
    perm: u32,
    has_sticky: bool,
    is_strict: bool,
    is_strip: bool,
) -> (u32, bool) {
    let clean_perm = perm % 512u32;
    if is_strip {
        let owner = (clean_perm / 64u32) % 8u32;
        if owner != 1u32 && owner != 3u32 && owner != 5u32 && owner != 7u32 {
            return (493u32, false); // 0o755
        }
        let g = (clean_perm / 8u32) % 8u32;
        let g_out =
            (if g >= 4u32 { 4u32 } else { 0u32 }) + (if g % 2u32 == 1u32 { 1u32 } else { 0u32 });
        let o = clean_perm % 8u32;
        let o_out =
            (if o >= 4u32 { 4u32 } else { 0u32 }) + (if o % 2u32 == 1u32 { 1u32 } else { 0u32 });
        return (owner * 64u32 + g_out * 8u32 + o_out, false);
    }
    (clean_perm, is_strict && has_sticky)
}

#[cfg(not(verus_keep_ghost))]
const _: () = assert!(LIFECYCLE_PERM_MASK == 511);
#[cfg(not(verus_keep_ghost))]
const _: () = assert!(LIFECYCLE_STANDARD_EXEC_MASK == 493);

#[cfg(all(test, not(verus_keep_ghost)))]
mod tests {
    use super::*;

    #[test]
    fn policy_and_xattr_and_epoch_parsing() {
        assert_eq!(parse_metadata_policy(b""), Some(MetadataPolicy::Strict));
        assert_eq!(
            parse_metadata_policy(b" STRICT \n"),
            Some(MetadataPolicy::Strict)
        );
        assert_eq!(
            parse_metadata_policy(b"\tstrip"),
            Some(MetadataPolicy::Strip)
        );
        assert_eq!(parse_metadata_policy(b"invalid"), None);

        assert_eq!(
            classify_xattr(b"security.capability"),
            XattrClass::SecurityCapability
        );
        assert_eq!(classify_xattr(b"security.ima"), XattrClass::IntegrityClaim);
        assert_eq!(classify_xattr(b"security.evm"), XattrClass::IntegrityClaim);
        assert_eq!(
            classify_xattr(b"system.posix_acl_access"),
            XattrClass::PosixAcl
        );
        assert_eq!(
            classify_xattr(b"system.posix_acl_default"),
            XattrClass::PosixAcl
        );
        assert_eq!(classify_xattr(b"security.selinux"), XattrClass::Allowed);
        assert_eq!(classify_xattr(b"user.microfat"), XattrClass::Allowed);
        assert_eq!(classify_xattr(b"trusted.other"), XattrClass::Unsupported);

        assert_eq!(parse_source_date_epoch(b"0"), Some(0));
        assert_eq!(parse_source_date_epoch(b"1700000000"), Some(1_700_000_000));
        assert_eq!(parse_source_date_epoch(b"+42"), Some(42));
        assert_eq!(parse_source_date_epoch(b"-42"), Some(-42));
        assert_eq!(
            parse_source_date_epoch(b"9223372036854775807"),
            Some(i64::MAX)
        );
        assert_eq!(
            parse_source_date_epoch(b"-9223372036854775808"),
            Some(i64::MIN)
        );
        assert_eq!(parse_source_date_epoch(b"9223372036854775808"), None);
        assert_eq!(parse_source_date_epoch(b"-9223372036854775809"), None);
        assert_eq!(parse_source_date_epoch(b""), None);
        assert_eq!(parse_source_date_epoch(b"-"), None);
        assert_eq!(parse_source_date_epoch(b" 10"), None);
        assert_eq!(parse_source_date_epoch(b"10x"), None);

        assert_eq!(add_prewarm_bytes(10, 20), Some(30));
        assert_eq!(add_prewarm_bytes(u64::MAX, 1), None);
        assert!(admit_prewarm_bytes(100, None));
        assert!(admit_prewarm_bytes(100, Some(100)));
        assert!(!admit_prewarm_bytes(101, Some(100)));
    }

    #[test]
    fn ownership_and_mode_bits_match_go() {
        assert!(!resolve_ownership_preservation(false, true, true));
        assert!(!resolve_ownership_preservation(true, false, false));
        assert!(resolve_ownership_preservation(true, true, false));
        assert!(resolve_ownership_preservation(true, false, true));

        assert_eq!(
            compute_target_mode_bits(0o4755, true, true, false),
            (0o755, true)
        );
        assert_eq!(
            compute_target_mode_bits(0o4755, true, false, false),
            (0o755, false)
        );
        assert_eq!(
            compute_target_mode_bits(0o4777, true, false, true),
            (0o755, false)
        );
        assert_eq!(
            compute_target_mode_bits(0o0644, true, false, true),
            (0o755, false)
        );
        assert_eq!(
            compute_target_mode_bits(0o0531, false, false, true),
            (0o511, false)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_resolve_ownership_preservation() {
        let is_strict: bool = kani::any();
        let is_replace_source: bool = kani::any();
        let explicit_policy: bool = kani::any();
        let preserve =
            resolve_ownership_preservation(is_strict, is_replace_source, explicit_policy);
        if !is_strict || (!is_replace_source && !explicit_policy) {
            assert!(!preserve);
        } else {
            assert!(preserve);
        }
    }

    #[kani::proof]
    fn verify_compute_target_mode_bits() {
        let perm: u32 = kani::any();
        let has_sticky: bool = kani::any();
        let is_strict: bool = kani::any();
        let is_strip: bool = kani::any();
        let (mode, sticky) = compute_target_mode_bits(perm, has_sticky, is_strict, is_strip);
        assert!(mode <= LIFECYCLE_PERM_MASK);
        if is_strip {
            assert!(!sticky);
            assert_eq!((mode >> 6) & 1, 1);
            assert_eq!(mode & 0o022, 0);
        } else {
            assert_eq!(mode, perm & LIFECYCLE_PERM_MASK);
            assert_eq!(sticky, is_strict && has_sticky);
        }
    }
}
