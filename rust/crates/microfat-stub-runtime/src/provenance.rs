//! ELF `PT_NOTE` provenance constants and parser helpers for `.note.microfat.stub`
//! (`type = 1`) and `.note.microfat.deps` (`type = 2`).

use alloc::vec::Vec;

pub const MICROFAT_NOTE_NAME: &[u8] = b"MICROFAT";
pub const MICROFAT_STUB_NOTE_TYPE: u32 = 1;
pub const MICROFAT_DEPS_NOTE_TYPE: u32 = 2;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ElfNote<'a> {
    pub name: &'a [u8],
    pub note_type: u32,
    pub desc: &'a [u8],
}

#[inline]
const fn align_up_4(n: usize) -> Option<usize> {
    match n.checked_add(3) {
        Some(v) => Some(v & !3),
        None => None,
    }
}

/// Parses standard little-endian ELF note records inside a `PT_NOTE` segment.
pub fn parse_elf_notes(segment: &[u8]) -> Option<Vec<ElfNote<'_>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < segment.len() {
        let hdr = segment.get(pos..pos.checked_add(12)?)?;
        let namesz = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let descsz = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let note_type = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        pos += 12;

        let name_end = pos.checked_add(namesz)?;
        let name_padded_end = pos.checked_add(align_up_4(namesz)?)?;
        let raw_name = segment.get(pos..name_end)?;
        let _ = segment.get(pos..name_padded_end)?;
        pos = name_padded_end;

        let desc_end = pos.checked_add(descsz)?;
        let desc_padded_end = pos.checked_add(align_up_4(descsz)?)?;
        let raw_desc = segment.get(pos..desc_end)?;
        let _ = segment.get(pos..desc_padded_end)?;
        pos = desc_padded_end;

        let mut trimmed_name = raw_name;
        while let Some((&0, rest)) = trimmed_name.split_last() {
            trimmed_name = rest;
        }
        let mut trimmed_desc = raw_desc;
        while let Some((&0, rest)) = trimmed_desc.split_last() {
            trimmed_desc = rest;
        }

        out.push(ElfNote {
            name: trimmed_name,
            note_type,
            desc: trimmed_desc,
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_note(out: &mut Vec<u8>, name: &[u8], note_type: u32, desc: &[u8]) {
        let mut padded_name = name.to_vec();
        padded_name.push(0);
        out.extend_from_slice(&(padded_name.len() as u32).to_le_bytes());
        out.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        out.extend_from_slice(&note_type.to_le_bytes());
        out.extend_from_slice(&padded_name);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(desc);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    #[test]
    fn parses_microfat_stub_and_deps_notes() {
        let mut raw = Vec::new();
        push_note(
            &mut raw,
            MICROFAT_NOTE_NAME,
            MICROFAT_STUB_NOTE_TYPE,
            b"stub_impl=rust\nprofile=minimal\n",
        );
        push_note(
            &mut raw,
            MICROFAT_NOTE_NAME,
            MICROFAT_DEPS_NOTE_TYPE,
            b"libc=0.2.183\nzrip-core=0.14.0\n",
        );
        let notes = parse_elf_notes(&raw).expect("valid notes");
        assert_eq!(notes.len(), 2);
        assert_eq!(notes[0].name, MICROFAT_NOTE_NAME);
        assert_eq!(notes[0].note_type, MICROFAT_STUB_NOTE_TYPE);
        assert_eq!(notes[0].desc, b"stub_impl=rust\nprofile=minimal\n");
        assert_eq!(notes[1].note_type, MICROFAT_DEPS_NOTE_TYPE);
        assert_eq!(notes[1].desc, b"libc=0.2.183\nzrip-core=0.14.0\n");

        assert!(parse_elf_notes(&raw[..raw.len() - 1]).is_none());
    }
}
