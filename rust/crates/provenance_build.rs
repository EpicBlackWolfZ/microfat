use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn sanitize_value(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| match c {
            '\n' | '\r' | '=' | '\0' => '_',
            _ => c,
        })
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn rustc_semver() -> String {
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    if let Ok(out) = Command::new(rustc).arg("--version").output() {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(ver) = stdout.split_whitespace().nth(1) {
                return sanitize_value(ver, "unknown");
            }
        }
    }
    "unknown".to_string()
}

fn parse_third_party_deps(lock_text: &str) -> String {
    let mut deps: BTreeSet<(String, String)> = BTreeSet::new();
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;
    let flush = |name: &mut Option<String>,
                 ver: &mut Option<String>,
                 out: &mut BTreeSet<(String, String)>| {
        if let (Some(n), Some(v)) = (name.take(), ver.take()) {
            if !n.starts_with("microfat-stub-") {
                out.insert((n, v));
            }
        }
    };

    for raw in lock_text.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            flush(&mut cur_name, &mut cur_ver, &mut deps);
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(val) = rest.strip_suffix('"') {
                cur_name = Some(sanitize_value(val, "unknown"));
            }
        } else if let Some(rest) = line.strip_prefix("version = \"") {
            if let Some(val) = rest.strip_suffix('"') {
                cur_ver = Some(sanitize_value(val, "unknown"));
            }
        }
    }
    flush(&mut cur_name, &mut cur_ver, &mut deps);

    let mut out = String::new();
    for (n, v) in deps {
        out.push_str(&n);
        out.push('=');
        out.push_str(&v);
        out.push('\n');
    }
    out
}

fn push_elf_note_asm(asm: &mut String, section: &str, note_type: u32, desc: &[u8]) {
    asm.push_str(&format!(
        ".pushsection {section},\"a\",%note\n\
         .balign 4\n\
         .4byte 9\n\
         .4byte {}\n\
         .4byte {note_type}\n\
         .ascii \"MICROFAT\\0\"\n\
         .balign 4\n",
        desc.len()
    ));
    for chunk in desc.chunks(16) {
        asm.push_str(".byte ");
        for (i, b) in chunk.iter().enumerate() {
            if i > 0 {
                asm.push(',');
            }
            asm.push_str(&format!("{b}"));
        }
        asm.push('\n');
    }
    asm.push_str(".balign 4\n.popsection\n");
}

pub fn emit_provenance_note(profile: &str, crate_version_raw: &str) {
    println!("cargo:rerun-if-env-changed=MICROFAT_BUILD_COMMIT");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let lock_path = manifest_dir.join("..").join("..").join("Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock_path.display());

    let profile = sanitize_value(profile, "unknown");
    let rustc_version = rustc_semver();
    let target_triple = sanitize_value(&env::var("TARGET").unwrap_or_default(), "unknown");
    let baseline_tier = if target_triple.starts_with("aarch64") {
        "v8.0"
    } else {
        "v1"
    };
    let crate_version = sanitize_value(crate_version_raw, "0.0.0");
    let commit = sanitize_value(
        &env::var("MICROFAT_BUILD_COMMIT").unwrap_or_else(|_| "unknown".to_string()),
        "unknown",
    );

    let stub_desc = format!(
        "stub_impl=rust\n\
         profile={profile}\n\
         rustc_version={rustc_version}\n\
         target_triple={target_triple}\n\
         baseline_tier={baseline_tier}\n\
         crate_version={crate_version}\n\
         commit={commit}\n"
    );

    let lock_text = fs::read_to_string(&lock_path).unwrap_or_default();
    let deps_desc = parse_third_party_deps(&lock_text);

    let mut asm = String::new();
    push_elf_note_asm(&mut asm, ".note.microfat.stub", 1, stub_desc.as_bytes());
    if !deps_desc.is_empty() {
        push_elf_note_asm(&mut asm, ".note.microfat.deps", 2, deps_desc.as_bytes());
    }

    let mut rust_src = String::from("#[cfg(not(test))]\ncore::arch::global_asm!(\n");
    for line in asm.lines() {
        rust_src.push_str("    ");
        rust_src.push_str(&format!("{line:?}"));
        rust_src.push_str(",\n");
    }
    rust_src.push_str(");\n");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out_dir.join("provenance_note.rs"), rust_src).unwrap();
}
