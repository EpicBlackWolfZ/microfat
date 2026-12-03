//! Linux cgroup v1 and v2 filesystem traversal and quota/memory aggregation.

use alloc::vec::Vec;

use microfat_stub_core::cgroup::{
    cap_non_reclaimable_by_current, effective_memory_limit, live_extraction_ceiling,
    parse_cgroup_v1_cpu_quota_and_period, parse_cgroup_v1_memory_bytes,
    parse_cgroup_v1_memory_stat_non_reclaimable, parse_cgroup_v2_cpu_max,
    parse_cgroup_v2_memory_bytes, parse_cgroup_v2_memory_stat_non_reclaimable,
    parse_proc_cgroup_slices, DEFAULT_MIN_HEADROOM_BYTES, LIVE_MEMFD_SAFETY_MARGIN_BYTES,
    UNLIMITED_CGROUP_V1_THRESHOLD,
};

use crate::io::read_nul_bounded;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CgroupLimits {
    pub version: i32,
    pub memory_limit: Option<i64>,
    pub memory_high: Option<i64>,
    pub effective_memory_limit: Option<i64>,
    pub live_memfd_ceiling: Option<i64>,
    pub quota_us: i64,
    pub period_us: i64,
}

impl CgroupLimits {
    #[inline]
    pub const fn extraction_ceiling(&self, for_memfd: bool) -> Option<i64> {
        if for_memfd {
            match self.live_memfd_ceiling {
                Some(v) => Some(v),
                None => self.effective_memory_limit,
            }
        } else {
            self.effective_memory_limit
        }
    }

    #[inline]
    pub const fn live_memfd_tightened(&self) -> bool {
        match (self.live_memfd_ceiling, self.effective_memory_limit) {
            (Some(live), Some(eff)) => live < eff,
            _ => false,
        }
    }

    #[inline]
    pub const fn constraining_limit(&self) -> &'static str {
        let has_high =
            matches!(self.memory_high, Some(h) if h > 0 && h < UNLIMITED_CGROUP_V1_THRESHOLD);
        let has_max =
            matches!(self.memory_limit, Some(m) if m > 0 && m < UNLIMITED_CGROUP_V1_THRESHOLD);
        match (self.memory_high, self.memory_limit) {
            (Some(h), Some(m)) if has_high && (!has_max || h < m) => "high",
            (Some(_), None) if has_high => "high",
            (_, Some(_)) if has_max => "max",
            _ => "",
        }
    }
}

fn trim_leading_slashes(mut s: &[u8]) -> &[u8] {
    while let [b'/', rest @ ..] = s {
        s = rest;
    }
    s
}

fn path_join_cstr(base: &[u8], rel: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(base.len() + rel.len() + 2);
    out.extend_from_slice(base);
    let clean_rel = trim_leading_slashes(rel);
    if !clean_rel.is_empty() {
        if !out.ends_with(b"/") {
            out.push(b'/');
        }
        out.extend_from_slice(clean_rel);
    }
    out.push(0);
    out
}

fn cstr_exists(c_path: &[u8]) -> bool {
    // SAFETY: `libc::stat` is POD populated on success; `c_path` is NUL-terminated.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: valid NUL-terminated path & writable stack stat buffer.
    unsafe { libc::stat(c_path.as_ptr().cast(), &mut st) == 0 }
}

type ProcCgroupPaths = (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);

fn parse_proc_cgroup_bytes(data: &[u8]) -> ProcCgroupPaths {
    let (v2, v1_mem, v1_cpu) = parse_proc_cgroup_slices(data);
    (
        v2.map(|s| s.to_vec()),
        v1_mem.map(|s| s.to_vec()),
        v1_cpu.map(|s| s.to_vec()),
    )
}

fn parent_rel_slice(rel: &[u8]) -> Option<&[u8]> {
    let trimmed = trim_leading_slashes(rel);
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(idx) => Some(&trimmed[..idx]),
        None => Some(b""),
    }
}

fn validate_rel_cgroup_path(rel: &[u8]) -> bool {
    if rel.contains(&0) {
        return false;
    }
    for comp in rel.split(|&b| b == b'/') {
        if comp == b".." {
            return false;
        }
    }
    true
}

fn append_subpath(dir_rel: &[u8], file: &[u8]) -> Vec<u8> {
    let clean = trim_leading_slashes(dir_rel);
    if clean.is_empty() {
        return file.to_vec();
    }
    let mut out = Vec::with_capacity(clean.len() + 1 + file.len());
    out.extend_from_slice(clean);
    out.push(b'/');
    out.extend_from_slice(file);
    out
}

fn compute_level_live_ceiling(
    base: &[u8],
    dir_rel: &[u8],
    level_ceiling: i64,
    current_file: &[u8],
    parse_stat: fn(&[u8]) -> Option<i64>,
) -> i64 {
    let stat_c = path_join_cstr(base, &append_subpath(dir_rel, b"memory.stat"));
    let Ok(stat_bytes) = read_nul_bounded(&stat_c, 16 * 1024) else {
        return level_ceiling;
    };
    let Some(non_recl) = parse_stat(&stat_bytes) else {
        return level_ceiling;
    };
    let cur_c = path_join_cstr(base, &append_subpath(dir_rel, current_file));
    let cur_opt = read_nul_bounded(&cur_c, 128)
        .ok()
        .and_then(|b| parse_cgroup_v2_memory_bytes(&b).flatten());
    let used = cap_non_reclaimable_by_current(non_recl, cur_opt);
    live_extraction_ceiling(
        level_ceiling,
        used,
        DEFAULT_MIN_HEADROOM_BYTES,
        LIVE_MEMFD_SAFETY_MARGIN_BYTES,
    )
}

pub fn resolve_cgroup_limits_custom(root: &[u8], proc_path_nul: &[u8]) -> Option<CgroupLimits> {
    let root_c = path_join_cstr(root, b"");
    if !cstr_exists(&root_c) {
        return None;
    }
    let proc_data = read_nul_bounded(proc_path_nul, 64 * 1024).ok()?;
    let (v2_rel_opt, v1_mem_rel, v1_cpu_rel) = parse_proc_cgroup_bytes(&proc_data);

    let is_v2 = cstr_exists(&path_join_cstr(root, b"memory.max"))
        || cstr_exists(&path_join_cstr(root, b"memory.high"))
        || cstr_exists(&path_join_cstr(root, b"cgroup.controllers"));

    if is_v2 {
        let rel = v2_rel_opt?;
        if !validate_rel_cgroup_path(&rel) {
            return None;
        }
        let mut min_max: Option<i64> = None;
        let mut min_high: Option<i64> = None;
        let mut min_live_memfd: Option<i64> = None;
        let mut min_quota_ratio: Option<(i64, i64)> = None;
        let mut cur: Option<&[u8]> = Some(rel.as_slice());

        while let Some(r) = cur {
            let dir_rel = if r.is_empty() { b"".as_slice() } else { r };
            if !cstr_exists(&path_join_cstr(root, dir_rel)) {
                return None;
            }
            let mut level_max: Option<i64> = None;
            let mut level_high: Option<i64> = None;
            let max_c = path_join_cstr(root, &append_subpath(dir_rel, b"memory.max"));
            if let Ok(bytes) = read_nul_bounded(&max_c, 128) {
                if let Some(Some(v)) = parse_cgroup_v2_memory_bytes(&bytes) {
                    level_max = Some(v);
                    min_max = Some(min_max.map_or(v, |m| m.min(v)));
                }
            }
            let high_c = path_join_cstr(root, &append_subpath(dir_rel, b"memory.high"));
            if let Ok(bytes) = read_nul_bounded(&high_c, 128) {
                if let Some(Some(v)) = parse_cgroup_v2_memory_bytes(&bytes) {
                    level_high = Some(v);
                    min_high = Some(min_high.map_or(v, |m| m.min(v)));
                }
            }
            if let Some(level_ceiling) = effective_memory_limit(level_max, level_high) {
                if level_ceiling < UNLIMITED_CGROUP_V1_THRESHOLD {
                    let level_live = compute_level_live_ceiling(
                        root,
                        dir_rel,
                        level_ceiling,
                        b"memory.current",
                        parse_cgroup_v2_memory_stat_non_reclaimable,
                    );
                    min_live_memfd = Some(min_live_memfd.map_or(level_live, |m| m.min(level_live)));
                }
            }
            let cpu_c = path_join_cstr(root, &append_subpath(dir_rel, b"cpu.max"));
            if let Ok(bytes) = read_nul_bounded(&cpu_c, 128) {
                if let Some(Some((q, p))) = parse_cgroup_v2_cpu_max(&bytes) {
                    let tighter = match min_quota_ratio {
                        None => true,
                        Some((mq, mp)) => (q as i128) * (mp as i128) < (mq as i128) * (p as i128),
                    };
                    if tighter {
                        min_quota_ratio = Some((q, p));
                    }
                }
            }
            cur = parent_rel_slice(r);
        }

        let (quota_us, period_us) = min_quota_ratio.unwrap_or((0, 0));
        return Some(CgroupLimits {
            version: 2,
            memory_limit: min_max,
            memory_high: min_high,
            effective_memory_limit: effective_memory_limit(min_max, min_high),
            live_memfd_ceiling: min_live_memfd,
            quota_us,
            period_us,
        });
    }

    if v1_mem_rel.is_none() && v1_cpu_rel.is_none() {
        return None;
    }

    let mem_base = if cstr_exists(&path_join_cstr(root, b"memory")) {
        let mut b = root.to_vec();
        b.extend_from_slice(b"/memory");
        b
    } else if cstr_exists(&path_join_cstr(root, b"memory.limit_in_bytes")) {
        root.to_vec()
    } else {
        Vec::new()
    };

    let mut eff_mem: Option<i64> = None;
    let mut min_live_memfd: Option<i64> = None;
    if let Some(ref mrel) = v1_mem_rel {
        if !mem_base.is_empty() && validate_rel_cgroup_path(mrel) {
            let mut cur: Option<&[u8]> = Some(mrel.as_slice());
            while let Some(r) = cur {
                if !cstr_exists(&path_join_cstr(&mem_base, r)) {
                    return None;
                }
                let mc = path_join_cstr(&mem_base, &append_subpath(r, b"memory.limit_in_bytes"));
                if let Ok(bytes) = read_nul_bounded(&mc, 128) {
                    if let Some(Some(v)) = parse_cgroup_v1_memory_bytes(&bytes) {
                        eff_mem = Some(eff_mem.map_or(v, |m| m.min(v)));
                        let level_live = compute_level_live_ceiling(
                            &mem_base,
                            r,
                            v,
                            b"memory.usage_in_bytes",
                            parse_cgroup_v1_memory_stat_non_reclaimable,
                        );
                        min_live_memfd =
                            Some(min_live_memfd.map_or(level_live, |m| m.min(level_live)));
                    }
                }
                cur = parent_rel_slice(r);
            }
        }
    }

    let cpu_base = if cstr_exists(&path_join_cstr(root, b"cpu")) {
        let mut b = root.to_vec();
        b.extend_from_slice(b"/cpu");
        b
    } else if cstr_exists(&path_join_cstr(root, b"cpu,cpuacct")) {
        let mut b = root.to_vec();
        b.extend_from_slice(b"/cpu,cpuacct");
        b
    } else if cstr_exists(&path_join_cstr(root, b"cpu.cfs_quota_us")) {
        root.to_vec()
    } else {
        Vec::new()
    };

    let mut min_quota_ratio: Option<(i64, i64)> = None;
    if let Some(ref crel) = v1_cpu_rel {
        if !cpu_base.is_empty() && validate_rel_cgroup_path(crel) {
            let mut cur: Option<&[u8]> = Some(crel.as_slice());
            while let Some(r) = cur {
                if !cstr_exists(&path_join_cstr(&cpu_base, r)) {
                    return None;
                }
                let qc = path_join_cstr(&cpu_base, &append_subpath(r, b"cpu.cfs_quota_us"));
                let pc = path_join_cstr(&cpu_base, &append_subpath(r, b"cpu.cfs_period_us"));
                if let (Ok(qb), Ok(pb)) = (read_nul_bounded(&qc, 128), read_nul_bounded(&pc, 128)) {
                    if let Some(Some((q, p))) = parse_cgroup_v1_cpu_quota_and_period(&qb, &pb) {
                        let tighter = match min_quota_ratio {
                            None => true,
                            Some((mq, mp)) => {
                                (q as i128) * (mp as i128) < (mq as i128) * (p as i128)
                            }
                        };
                        if tighter {
                            min_quota_ratio = Some((q, p));
                        }
                    }
                }
                cur = parent_rel_slice(r);
            }
        }
    }

    let (quota_us, period_us) = min_quota_ratio.unwrap_or((0, 0));
    Some(CgroupLimits {
        version: 1,
        memory_limit: eff_mem,
        memory_high: None,
        effective_memory_limit: eff_mem,
        live_memfd_ceiling: min_live_memfd,
        quota_us,
        period_us,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::bytes_to_cstr;
    use microfat_stub_core::cgroup::compute_gomaxprocs;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("microfat-cg-{label}-{}-{nanos}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_cgroup_v2_and_v1_limits() {
        let dir = make_temp_dir("v2");
        let root = dir.join("sys_fs_cgroup");
        let leaf = root.join("app.slice").join("svc");
        fs::create_dir_all(&leaf).unwrap();
        fs::write(root.join("cgroup.controllers"), b"memory cpu\n").unwrap();
        fs::write(root.join("memory.max"), b"1073741824\n").unwrap();
        fs::write(leaf.join("memory.max"), b"536870912\n").unwrap();
        fs::write(leaf.join("memory.high"), b"402653184\n").unwrap();
        fs::write(leaf.join("cpu.max"), b"250000 100000\n").unwrap();

        let proc_cg = dir.join("proc_self_cgroup");
        fs::write(&proc_cg, b"0::/app.slice/svc\n").unwrap();
        let proc_c = bytes_to_cstr(proc_cg.as_os_str().as_bytes()).unwrap();

        let lim = resolve_cgroup_limits_custom(root.as_os_str().as_bytes(), &proc_c).unwrap();
        assert_eq!(lim.version, 2);
        assert_eq!(lim.effective_memory_limit, Some(402_653_184));
        assert_eq!(compute_gomaxprocs(lim.quota_us, lim.period_us), Some(2));

        let v1_dir = make_temp_dir("v1");
        let v1_mem = v1_dir.join("memory").join("docker").join("c1");
        let v1_cpu = v1_dir.join("cpu").join("docker").join("c1");
        fs::create_dir_all(&v1_mem).unwrap();
        fs::create_dir_all(&v1_cpu).unwrap();
        fs::write(v1_mem.join("memory.limit_in_bytes"), b"268435456\n").unwrap();
        fs::write(v1_cpu.join("cpu.cfs_quota_us"), b"300000\n").unwrap();
        fs::write(v1_cpu.join("cpu.cfs_period_us"), b"100000\n").unwrap();
        let v1_proc = v1_dir.join("proc_cg");
        fs::write(&v1_proc, b"5:memory:/docker/c1\n3:cpu,cpuacct:/docker/c1\n").unwrap();
        let v1_proc_c = bytes_to_cstr(v1_proc.as_os_str().as_bytes()).unwrap();
        let v1_lim =
            resolve_cgroup_limits_custom(v1_dir.as_os_str().as_bytes(), &v1_proc_c).unwrap();
        assert_eq!(v1_lim.version, 1);
        assert_eq!(v1_lim.effective_memory_limit, Some(268_435_456));
        assert_eq!(
            compute_gomaxprocs(v1_lim.quota_us, v1_lim.period_us),
            Some(3)
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&v1_dir);
    }

    #[test]
    fn audits_live_memory_stat_without_false_positive_on_page_cache() {
        const MB: i64 = 1024 * 1024;
        let dir = make_temp_dir("v2-live");
        let root = dir.join("sys_fs_cgroup");
        let parent = root.join("app.slice");
        let leaf = parent.join("svc");
        fs::create_dir_all(&leaf).unwrap();
        fs::write(root.join("cgroup.controllers"), b"memory cpu\n").unwrap();
        fs::write(parent.join("memory.max"), format!("{}\n", 400 * MB)).unwrap();
        fs::write(leaf.join("memory.max"), format!("{}\n", 512 * MB)).unwrap();

        // High reclaimable page cache (`file`) with small non-reclaimable `anon + shmem`
        // must NOT reduce `live_memfd_ceiling` below static `effective_memory_limit`.
        fs::write(
            parent.join("memory.stat"),
            format!("anon {}\nfile {}\nshmem {}\n", 8 * MB, 360 * MB, 4 * MB),
        )
        .unwrap();
        fs::write(parent.join("memory.current"), format!("{}\n", 372 * MB)).unwrap();
        fs::write(leaf.join("memory.stat"), b"anon 1048576\nfile 1048576\n").unwrap();
        fs::write(leaf.join("memory.current"), b"2097152\n").unwrap();

        let proc_cg = dir.join("proc_self_cgroup");
        fs::write(&proc_cg, b"0::/app.slice/svc\n").unwrap();
        let proc_c = bytes_to_cstr(proc_cg.as_os_str().as_bytes()).unwrap();

        let lim = resolve_cgroup_limits_custom(root.as_os_str().as_bytes(), &proc_c).unwrap();
        assert_eq!(lim.effective_memory_limit, Some(400 * MB));
        assert_eq!(lim.live_memfd_ceiling, Some(400 * MB));
        assert!(!lim.live_memfd_tightened());
        assert_eq!(lim.extraction_ceiling(true), Some(400 * MB));
        assert_eq!(lim.extraction_ceiling(false), Some(400 * MB));

        // High non-reclaimable pressure at ancestor (`anon + shmem = 200 MiB`) tightens
        // cold memfd ceiling: 400 - (200 + 8 - 64) = 256 MiB.
        fs::write(
            parent.join("memory.stat"),
            format!("anon {}\nfile {}\nshmem {}\n", 150 * MB, 50 * MB, 50 * MB),
        )
        .unwrap();
        fs::write(parent.join("memory.current"), format!("{}\n", 250 * MB)).unwrap();
        let pressured = resolve_cgroup_limits_custom(root.as_os_str().as_bytes(), &proc_c).unwrap();
        assert_eq!(pressured.effective_memory_limit, Some(400 * MB));
        assert_eq!(pressured.live_memfd_ceiling, Some(256 * MB));
        assert!(pressured.live_memfd_tightened());
        assert_eq!(pressured.extraction_ceiling(true), Some(256 * MB));
        assert_eq!(pressured.extraction_ceiling(false), Some(400 * MB));

        // Stale kernel stat total above `memory.current` is capped by `memory.current`.
        fs::write(parent.join("memory.current"), format!("{}\n", 120 * MB)).unwrap();
        let capped = resolve_cgroup_limits_custom(root.as_os_str().as_bytes(), &proc_c).unwrap();
        assert_eq!(capped.live_memfd_ceiling, Some(336 * MB));

        // Cgroup v1 hierarchical `total_rss + total_shmem` tightening.
        let v1_dir = make_temp_dir("v1-live");
        let v1_mem = v1_dir.join("memory").join("docker").join("c1");
        fs::create_dir_all(&v1_mem).unwrap();
        fs::write(
            v1_mem.join("memory.limit_in_bytes"),
            format!("{}\n", 400 * MB),
        )
        .unwrap();
        fs::write(
            v1_mem.join("memory.stat"),
            format!(
                "total_rss {}\ntotal_shmem {}\ncache {}\n",
                180 * MB,
                20 * MB,
                100 * MB
            ),
        )
        .unwrap();
        let v1_proc = v1_dir.join("proc_cg");
        fs::write(&v1_proc, b"5:memory:/docker/c1\n").unwrap();
        let v1_proc_c = bytes_to_cstr(v1_proc.as_os_str().as_bytes()).unwrap();
        let v1_lim =
            resolve_cgroup_limits_custom(v1_dir.as_os_str().as_bytes(), &v1_proc_c).unwrap();
        assert_eq!(v1_lim.live_memfd_ceiling, Some(256 * MB));
        assert!(v1_lim.live_memfd_tightened());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&v1_dir);
    }
}
