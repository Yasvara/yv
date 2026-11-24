use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfDynamicInfo {
    pub is_64bit: bool,
    pub soname: Option<String>,
    pub needed: Vec<String>,
}

fn r16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn r32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn r64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

fn read_cstr(table: &[u8], off: usize) -> Option<String> {
    if off >= table.len() {
        return None;
    }
    let slice = &table[off..];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let s = String::from_utf8_lossy(&slice[..end]).into_owned();
    if s.is_empty() { None } else { Some(s) }
}

/// Pure-Rust ELF64 & ELF32 parser extracting `DT_NEEDED` and `DT_SONAME` from `.dynamic` + `.dynstr`.
pub fn parse_elf_dynamic(path: &Path) -> Option<ElfDynamicInfo> {
    let data = fs::read(path).ok()?;
    parse_elf_dynamic_bytes(&data)
}

pub fn parse_elf_dynamic_bytes(b: &[u8]) -> Option<ElfDynamicInfo> {
    if b.len() < 64 || &b[0..4] != b"\x7fELF" {
        return None;
    }
    let class = b[4]; // 1 = ELF32, 2 = ELF64
    let endian = b[5]; // 1 = little-endian
    if endian != 1 || (class != 1 && class != 2) {
        return None;
    }

    const SHT_DYNAMIC: u32 = 6;
    const SHT_STRTAB: u32 = 3;
    const DT_NULL: u64 = 0;
    const DT_NEEDED: u64 = 1;
    const DT_SONAME: u64 = 14;

    let mut needed = Vec::new();
    let mut soname = None;

    if class == 2 {
        let e_shoff = r64(b, 40)? as usize;
        let e_shentsize = r16(b, 58)? as usize;
        let e_shnum = r16(b, 60)? as usize;
        if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 {
            return Some(ElfDynamicInfo { is_64bit: true, soname, needed });
        }
        for i in 0..e_shnum {
            let sh = e_shoff.checked_add(i * e_shentsize)?;
            if sh + 64 > b.len() {
                break;
            }
            let sh_type = r32(b, sh + 4)?;
            if sh_type != SHT_DYNAMIC {
                continue;
            }
            let sh_offset = r64(b, sh + 24)? as usize;
            let sh_size = r64(b, sh + 32)? as usize;
            let sh_link = r32(b, sh + 40)? as usize;
            if sh_link >= e_shnum {
                break;
            }
            let lsh = e_shoff + sh_link * e_shentsize;
            if lsh + 64 > b.len() || r32(b, lsh + 4)? != SHT_STRTAB {
                break;
            }
            let str_off = r64(b, lsh + 24)? as usize;
            let str_sz = r64(b, lsh + 32)? as usize;
            let dynstr = b.get(str_off..str_off.checked_add(str_sz)?)?;
            let dynsec = b.get(sh_offset..sh_offset.checked_add(sh_size)?)?;
            let mut pos = 0;
            while pos + 16 <= dynsec.len() {
                let tag = r64(dynsec, pos)?;
                let val = r64(dynsec, pos + 8)? as usize;
                pos += 16;
                if tag == DT_NULL {
                    break;
                } else if tag == DT_NEEDED {
                    if let Some(s) = read_cstr(dynstr, val) {
                        needed.push(s);
                    }
                } else if tag == DT_SONAME {
                    soname = read_cstr(dynstr, val);
                }
            }
            break;
        }
        Some(ElfDynamicInfo { is_64bit: true, soname, needed })
    } else {
        // ELF32
        let e_shoff = r32(b, 32)? as usize;
        let e_shentsize = r16(b, 46)? as usize;
        let e_shnum = r16(b, 48)? as usize;
        if e_shoff == 0 || e_shentsize < 40 || e_shnum == 0 {
            return Some(ElfDynamicInfo { is_64bit: false, soname, needed });
        }
        for i in 0..e_shnum {
            let sh = e_shoff.checked_add(i * e_shentsize)?;
            if sh + 40 > b.len() {
                break;
            }
            let sh_type = r32(b, sh + 4)?;
            if sh_type != SHT_DYNAMIC {
                continue;
            }
            let sh_offset = r32(b, sh + 16)? as usize;
            let sh_size = r32(b, sh + 20)? as usize;
            let sh_link = r32(b, sh + 24)? as usize;
            if sh_link >= e_shnum {
                break;
            }
            let lsh = e_shoff + sh_link * e_shentsize;
            if lsh + 40 > b.len() || r32(b, lsh + 4)? != SHT_STRTAB {
                break;
            }
            let str_off = r32(b, lsh + 16)? as usize;
            let str_sz = r32(b, lsh + 20)? as usize;
            let dynstr = b.get(str_off..str_off.checked_add(str_sz)?)?;
            let dynsec = b.get(sh_offset..sh_offset.checked_add(sh_size)?)?;
            let mut pos = 0;
            while pos + 8 <= dynsec.len() {
                let tag = r32(dynsec, pos)? as u64;
                let val = r32(dynsec, pos + 4)? as usize;
                pos += 8;
                if tag == DT_NULL {
                    break;
                } else if tag == DT_NEEDED {
                    if let Some(s) = read_cstr(dynstr, val) {
                        needed.push(s);
                    }
                } else if tag == DT_SONAME {
                    soname = read_cstr(dynstr, val);
                }
            }
            break;
        }
        Some(ElfDynamicInfo { is_64bit: false, soname, needed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_minimal_elf64_dt_needed() {
        // Construct a tiny valid ELF64 with .dynstr (section 1) + .dynamic (section 2)
        let mut buf = vec![0u8; 512];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // LE
        // .dynstr at offset 64
        let dynstr = b"\0libc.so\0libfoo_vendor.so\0libself.so\0";
        buf[64..64 + dynstr.len()].copy_from_slice(dynstr);
        // .dynamic at offset 128 (3 entries + DT_NULL = 64 bytes)
        let write_dyn = |b: &mut [u8], off: usize, tag: u64, val: u64| {
            b[off..off + 8].copy_from_slice(&tag.to_le_bytes());
            b[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
        };
        write_dyn(&mut buf, 128, 1, 1);   // DT_NEEDED -> "libc.so"
        write_dyn(&mut buf, 144, 1, 9);   // DT_NEEDED -> "libfoo_vendor.so"
        write_dyn(&mut buf, 160, 14, 26); // DT_SONAME -> "libself.so"
        write_dyn(&mut buf, 176, 0, 0);   // DT_NULL

        // Section headers at offset 256 (3 * 64 = 192 bytes)
        buf[40..48].copy_from_slice(&256u64.to_le_bytes()); // e_shoff
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());  // e_shentsize
        buf[60..62].copy_from_slice(&3u16.to_le_bytes());   // e_shnum

        // Section 1: SHT_STRTAB (type=3, off=64, size=dynstr.len())
        let sh1 = 256 + 64;
        buf[sh1 + 4..sh1 + 8].copy_from_slice(&3u32.to_le_bytes());
        buf[sh1 + 24..sh1 + 32].copy_from_slice(&64u64.to_le_bytes());
        buf[sh1 + 32..sh1 + 40].copy_from_slice(&(dynstr.len() as u64).to_le_bytes());

        // Section 2: SHT_DYNAMIC (type=6, off=128, size=64, link=1)
        let sh2 = 256 + 128;
        buf[sh2 + 4..sh2 + 8].copy_from_slice(&6u32.to_le_bytes());
        buf[sh2 + 24..sh2 + 32].copy_from_slice(&128u64.to_le_bytes());
        buf[sh2 + 32..sh2 + 40].copy_from_slice(&64u64.to_le_bytes());
        buf[sh2 + 40..sh2 + 44].copy_from_slice(&1u32.to_le_bytes());

        let info = parse_elf_dynamic_bytes(&buf).unwrap();
        assert!(info.is_64bit);
        assert_eq!(info.soname.as_deref(), Some("libself.so"));
        assert_eq!(info.needed, vec!["libc.so", "libfoo_vendor.so"]);
    }
}
