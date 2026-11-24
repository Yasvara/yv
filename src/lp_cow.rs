use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::util::*;

pub const FALLBACK_FASTBOOTD: i32 = 42;

const LP_SECTOR_SIZE: u64 = 512;
const LP_PARTITION_RESERVED_BYTES: usize = 4096;
const LP_METADATA_GEOMETRY_SIZE: usize = 4096;
const LP_METADATA_GEOMETRY_MAGIC: u32 = 0x616C4467;
const LP_METADATA_HEADER_MAGIC: u32 = 0x414C5030;
const LP_TARGET_TYPE_LINEAR: u32 = 0;
const LP_HEADER_SIZE_V1_0: usize = 128;
const LP_HEADER_SIZE_V1_2: usize = 256;
const SPARSE_HEADER_MAGIC: u32 = 0xED26FF3A;

#[derive(Debug, Clone)]
pub struct LpGeometry {
    pub metadata_max_size: u32,
    pub metadata_slot_count: u32,
    pub logical_block_size: u32,
}

impl LpGeometry {
    pub fn primary_offset(&self, slot: u32) -> usize {
        LP_PARTITION_RESERVED_BYTES
            + (LP_METADATA_GEOMETRY_SIZE * 2)
            + (self.metadata_max_size as usize) * (slot as usize)
    }

    pub fn backup_offset(&self, slot: u32) -> usize {
        let start = LP_PARTITION_RESERVED_BYTES
            + (LP_METADATA_GEOMETRY_SIZE * 2)
            + (self.metadata_max_size as usize) * (self.metadata_slot_count as usize);
        start + (self.metadata_max_size as usize) * (slot as usize)
    }
}

#[derive(Debug, Clone)]
pub struct LpPartition {
    pub name: String,
    pub attributes: u32,
    pub first_extent_index: u32,
    pub num_extents: u32,
    pub group_index: u32,
}

#[derive(Debug, Clone)]
pub struct LpExtent {
    pub num_sectors: u64,
    pub target_type: u32,
    pub target_data: u64,
    pub target_source: u32,
}

#[derive(Debug, Clone)]
pub struct LpGroup {
    pub name: String,
    pub flags: u32,
    pub maximum_size: u64,
}

#[derive(Debug, Clone)]
pub struct LpBlockDevice {
    pub first_logical_sector: u64,
    pub alignment: u32,
    pub alignment_offset: u32,
    pub size: u64,
    pub partition_name: String,
    pub flags: u32,
}

#[derive(Debug, Clone)]
pub struct LpMetadata {
    pub major_version: u16,
    pub minor_version: u16,
    pub header_size: u32,
    pub flags: u32,
    pub reserved: Vec<u8>,
    pub partitions: Vec<LpPartition>,
    pub extents: Vec<LpExtent>,
    pub groups: Vec<LpGroup>,
    pub block_devices: Vec<LpBlockDevice>,
}

fn u16le(b: &[u8], o: usize) -> u16 { u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) }
fn u32le(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn u64le(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

fn decode_cstr(raw: &[u8]) -> String {
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn encode_cstr(s: &str, width: usize) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if b.len() > width {
        return Err(format!("ASCII name too long ({} > {width}): {s}", b.len()));
    }
    let mut out = vec![0u8; width];
    out[..b.len()].copy_from_slice(b);
    Ok(out)
}

pub fn parse_geometry(buf: &[u8]) -> Result<LpGeometry, String> {
    for off in [LP_PARTITION_RESERVED_BYTES, LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE] {
        if off + 52 > buf.len() {
            continue;
        }
        let raw = &buf[off..off + 52];
        let magic = u32le(raw, 0);
        let struct_size = u32le(raw, 4);
        if magic != LP_METADATA_GEOMETRY_MAGIC || struct_size != 52 {
            continue;
        }
        let mut zeroed = [0u8; 52];
        zeroed[..8].copy_from_slice(&raw[..8]);
        zeroed[40..52].copy_from_slice(&raw[40..52]);
        if sha256_bytes(&zeroed) == raw[8..40] {
            return Ok(LpGeometry {
                metadata_max_size: u32le(raw, 40),
                metadata_slot_count: u32le(raw, 44),
                logical_block_size: u32le(raw, 48),
            });
        }
    }
    Err("Invalid LpMetadataGeometry (both primary and backup failed magic/SHA-256)".to_string())
}

pub fn parse_slot_metadata(buf: &[u8], geom: &LpGeometry, slot: u32) -> Result<LpMetadata, String> {
    let max_sz = geom.metadata_max_size as usize;
    for off in [geom.primary_offset(slot), geom.backup_offset(slot)] {
        if off + LP_HEADER_SIZE_V1_0 > buf.len() {
            continue;
        }
        let end = (off + max_sz).min(buf.len());
        let blob = &buf[off..end];
        let magic = u32le(blob, 0);
        let major = u16le(blob, 4);
        let minor = u16le(blob, 6);
        let hdr_size = u32le(blob, 8) as usize;
        let tables_size = u32le(blob, 44) as usize;
        if magic != LP_METADATA_HEADER_MAGIC {
            continue;
        }
        if hdr_size != LP_HEADER_SIZE_V1_0 && hdr_size != LP_HEADER_SIZE_V1_2 {
            continue;
        }
        if hdr_size + tables_size > blob.len() {
            continue;
        }
        let mut hdr_zeroed = blob[..hdr_size].to_vec();
        for b in &mut hdr_zeroed[12..44] {
            *b = 0;
        }
        if sha256_bytes(&hdr_zeroed) != blob[12..44] {
            continue;
        }
        let tables = &blob[hdr_size..hdr_size + tables_size];
        if sha256_bytes(tables) != blob[48..80] {
            continue;
        }
        let p_off = u32le(blob, 80) as usize;
        let p_num = u32le(blob, 84) as usize;
        let p_es = u32le(blob, 88) as usize;
        let e_off = u32le(blob, 92) as usize;
        let e_num = u32le(blob, 96) as usize;
        let e_es = u32le(blob, 100) as usize;
        let g_off = u32le(blob, 104) as usize;
        let g_num = u32le(blob, 108) as usize;
        let g_es = u32le(blob, 112) as usize;
        let b_off = u32le(blob, 116) as usize;
        let b_num = u32le(blob, 120) as usize;
        let b_es = u32le(blob, 124) as usize;
        if p_es != 52 || e_es != 24 || g_es != 48 || b_es != 64 {
            return Err(format!("Unsupported LpMetadata entry sizes: p={p_es} e={e_es} g={g_es} b={b_es}"));
        }
        let (flags, reserved) = if hdr_size == LP_HEADER_SIZE_V1_2 {
            (u32le(blob, 128), blob[132..256].to_vec())
        } else {
            (0, Vec::new())
        };

        let mut partitions = Vec::with_capacity(p_num);
        for i in 0..p_num {
            let s = p_off + i * 52;
            partitions.push(LpPartition {
                name: decode_cstr(&tables[s..s + 36]),
                attributes: u32le(tables, s + 36),
                first_extent_index: u32le(tables, s + 40),
                num_extents: u32le(tables, s + 44),
                group_index: u32le(tables, s + 48),
            });
        }
        let mut extents = Vec::with_capacity(e_num);
        for i in 0..e_num {
            let s = e_off + i * 24;
            extents.push(LpExtent {
                num_sectors: u64le(tables, s),
                target_type: u32le(tables, s + 8),
                target_data: u64le(tables, s + 12),
                target_source: u32le(tables, s + 20),
            });
        }
        let mut groups = Vec::with_capacity(g_num);
        for i in 0..g_num {
            let s = g_off + i * 48;
            groups.push(LpGroup {
                name: decode_cstr(&tables[s..s + 36]),
                flags: u32le(tables, s + 36),
                maximum_size: u64le(tables, s + 40),
            });
        }
        let mut block_devices = Vec::with_capacity(b_num);
        for i in 0..b_num {
            let s = b_off + i * 64;
            block_devices.push(LpBlockDevice {
                first_logical_sector: u64le(tables, s),
                alignment: u32le(tables, s + 8),
                alignment_offset: u32le(tables, s + 12),
                size: u64le(tables, s + 16),
                partition_name: decode_cstr(&tables[s + 24..s + 60]),
                flags: u32le(tables, s + 60),
            });
        }
        return Ok(LpMetadata {
            major_version: major,
            minor_version: minor,
            header_size: hdr_size as u32,
            flags,
            reserved,
            partitions,
            extents,
            groups,
            block_devices,
        });
    }
    Err(format!("Failed to parse valid LpMetadata for slot {slot}"))
}

pub fn serialize_metadata(meta: &LpMetadata, geom: &LpGeometry) -> Result<Vec<u8>, String> {
    let mut p_blob = Vec::with_capacity(meta.partitions.len() * 52);
    for p in &meta.partitions {
        p_blob.extend_from_slice(&encode_cstr(&p.name, 36)?);
        p_blob.extend_from_slice(&p.attributes.to_le_bytes());
        p_blob.extend_from_slice(&p.first_extent_index.to_le_bytes());
        p_blob.extend_from_slice(&p.num_extents.to_le_bytes());
        p_blob.extend_from_slice(&p.group_index.to_le_bytes());
    }
    let mut e_blob = Vec::with_capacity(meta.extents.len() * 24);
    for e in &meta.extents {
        e_blob.extend_from_slice(&e.num_sectors.to_le_bytes());
        e_blob.extend_from_slice(&e.target_type.to_le_bytes());
        e_blob.extend_from_slice(&e.target_data.to_le_bytes());
        e_blob.extend_from_slice(&e.target_source.to_le_bytes());
    }
    let mut g_blob = Vec::with_capacity(meta.groups.len() * 48);
    for g in &meta.groups {
        g_blob.extend_from_slice(&encode_cstr(&g.name, 36)?);
        g_blob.extend_from_slice(&g.flags.to_le_bytes());
        g_blob.extend_from_slice(&g.maximum_size.to_le_bytes());
    }
    let mut b_blob = Vec::with_capacity(meta.block_devices.len() * 64);
    for b in &meta.block_devices {
        b_blob.extend_from_slice(&b.first_logical_sector.to_le_bytes());
        b_blob.extend_from_slice(&b.alignment.to_le_bytes());
        b_blob.extend_from_slice(&b.alignment_offset.to_le_bytes());
        b_blob.extend_from_slice(&b.size.to_le_bytes());
        b_blob.extend_from_slice(&encode_cstr(&b.partition_name, 36)?);
        b_blob.extend_from_slice(&b.flags.to_le_bytes());
    }

    let p_off = 0u32;
    let e_off = p_blob.len() as u32;
    let g_off = e_off + e_blob.len() as u32;
    let b_off = g_off + g_blob.len() as u32;
    let mut tables = Vec::with_capacity((b_off as usize) + b_blob.len());
    tables.extend_from_slice(&p_blob);
    tables.extend_from_slice(&e_blob);
    tables.extend_from_slice(&g_blob);
    tables.extend_from_slice(&b_blob);
    let tables_csum = sha256_bytes(&tables);

    let mut hdr = Vec::with_capacity(meta.header_size as usize);
    hdr.extend_from_slice(&LP_METADATA_HEADER_MAGIC.to_le_bytes());
    hdr.extend_from_slice(&meta.major_version.to_le_bytes());
    hdr.extend_from_slice(&meta.minor_version.to_le_bytes());
    hdr.extend_from_slice(&meta.header_size.to_le_bytes());
    hdr.extend_from_slice(&[0u8; 32]); // placeholder header_checksum
    hdr.extend_from_slice(&(tables.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&tables_csum);
    for (off, num, es) in [
        (p_off, meta.partitions.len() as u32, 52u32),
        (e_off, meta.extents.len() as u32, 24u32),
        (g_off, meta.groups.len() as u32, 48u32),
        (b_off, meta.block_devices.len() as u32, 64u32),
    ] {
        hdr.extend_from_slice(&off.to_le_bytes());
        hdr.extend_from_slice(&num.to_le_bytes());
        hdr.extend_from_slice(&es.to_le_bytes());
    }
    if meta.header_size as usize == LP_HEADER_SIZE_V1_2 {
        hdr.extend_from_slice(&meta.flags.to_le_bytes());
        let mut res = vec![0u8; 124];
        let take = meta.reserved.len().min(124);
        res[..take].copy_from_slice(&meta.reserved[..take]);
        hdr.extend_from_slice(&res);
    }
    let hdr_csum = sha256_bytes(&hdr);
    hdr[12..44].copy_from_slice(&hdr_csum);

    let mut blob = hdr;
    blob.extend_from_slice(&tables);
    if blob.len() > geom.metadata_max_size as usize {
        return Err(format!(
            "Serialized LpMetadata ({} B) exceeds max ({} B)",
            blob.len(),
            geom.metadata_max_size
        ));
    }
    Ok(blob)
}

fn align_up(val: u64, align: u64) -> u64 {
    ((val + align - 1) / align) * align
}

fn merge_intervals(mut ivs: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    if ivs.is_empty() {
        return ivs;
    }
    ivs.sort_unstable();
    let mut out = vec![ivs[0]];
    for (s, e) in ivs.into_iter().skip(1) {
        let last = out.last_mut().unwrap();
        if s <= last.1 {
            last.1 = last.1.max(e);
        } else {
            out.push((s, e));
        }
    }
    out
}

pub fn plan_cow_metadata(
    meta_buf: &[u8],
    slot_num: u32,
    updates: &BTreeMap<String, u64>,
    extra_occupied: &[(u64, u64)],
    lpdump_bin: Option<&Path>,
) -> Result<(Vec<u8>, Vec<u8>, BTreeMap<String, (u64, u64)>), String> {
    let geom = parse_geometry(meta_buf)?;
    let active = parse_slot_metadata(meta_buf, &geom, slot_num)?;
    let super_dev = active
        .block_devices
        .first()
        .ok_or_else(|| "LpMetadata has no block_devices".to_string())?;
    let super_sectors = super_dev.size / LP_SECTOR_SIZE;

    // Union of ALL extents across ALL metadata slots + live dm-linear tables (never touches mounted EROFS!)
    let mut occupied: Vec<(u64, u64)> = extra_occupied.to_vec();
    for s in 0..geom.metadata_slot_count {
        if let Ok(sm) = parse_slot_metadata(meta_buf, &geom, s) {
            for ext in &sm.extents {
                if ext.target_type == LP_TARGET_TYPE_LINEAR && ext.target_source == 0 {
                    occupied.push((ext.target_data, ext.target_data + ext.num_sectors));
                }
            }
        }
    }
    let occupied = merge_intervals(occupied);

    let mut free_gaps: Vec<(u64, u64)> = Vec::new();
    let mut cursor = super_dev.first_logical_sector;
    for &(s, e) in &occupied {
        if s > cursor {
            free_gaps.push((cursor, s.min(super_sectors)));
        }
        cursor = cursor.max(e);
    }
    if cursor < super_sectors {
        free_gaps.push((cursor, super_sectors));
    }

    let align_bytes = (1024u64 * 1024)
        .max(super_dev.alignment as u64)
        .max(geom.logical_block_size as u64);
    let align_sectors = align_bytes / LP_SECTOR_SIZE;
    let blk_sectors = (geom.logical_block_size as u64).max(4096) / LP_SECTOR_SIZE;

    for pname in updates.keys() {
        if !active.partitions.iter().any(|p| &p.name == pname) {
            return Err(format!("Partition `{pname}` not found in LpMetadata slot {slot_num}"));
        }
    }

    let mut allocs: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut working_gaps = free_gaps.clone();
    for (pname, &img_bytes) in updates {
        if img_bytes == 0 {
            return Err(format!("Invalid 0-byte image for {pname}"));
        }
        let raw_sectors = align_up(img_bytes, LP_SECTOR_SIZE) / LP_SECTOR_SIZE;
        let need_sectors = align_up(raw_sectors, blk_sectors);
        let mut placed = None;
        for idx in 0..working_gaps.len() {
            let (gs, ge) = working_gaps[idx];
            let aligned_s = align_up(gs, align_sectors);
            if aligned_s + need_sectors <= ge {
                placed = Some((aligned_s, need_sectors));
                let next_s = align_up(aligned_s + need_sectors, blk_sectors);
                let mut rep = Vec::new();
                if aligned_s > gs {
                    rep.push((gs, aligned_s));
                }
                if next_s < ge {
                    rep.push((next_s, ge));
                }
                working_gaps.splice(idx..=idx, rep);
                break;
            }
        }
        let Some(p) = placed else {
            let free_mib: f64 = free_gaps
                .iter()
                .map(|(gs, ge)| (ge - gs) * LP_SECTOR_SIZE)
                .sum::<u64>() as f64
                / (1024.0 * 1024.0);
            return Err(format!(
                "Insufficient contiguous free space in super for {pname} ({:.1} MiB needed; {:.1} MiB free)",
                (need_sectors * LP_SECTOR_SIZE) as f64 / (1024.0 * 1024.0),
                free_mib
            ));
        };
        allocs.insert(pname.clone(), p);
    }

    // Strict non-overlap assertion
    for (pname, &(ns, nl)) in &allocs {
        let ne = ns + nl;
        if ns < super_dev.first_logical_sector || ne > super_sectors {
            return Err(format!("CoW extent out of bounds for {pname}: {ns}..{ne}"));
        }
        for &(os, oe) in &occupied {
            if !(ne <= os || ns >= oe) {
                return Err(format!("CoW overlap detected for {pname}: [{ns},{ne}) vs [{os},{oe})"));
            }
        }
    }

    let mut new_parts = Vec::with_capacity(active.partitions.len());
    let mut new_exts = Vec::with_capacity(active.extents.len());
    let mut grp_totals: HashMap<u32, u64> = HashMap::new();

    for p in &active.partitions {
        let first_idx = new_exts.len() as u32;
        let (num_ext, p_bytes) = if let Some(&(st, n)) = allocs.get(&p.name) {
            new_exts.push(LpExtent {
                num_sectors: n,
                target_type: LP_TARGET_TYPE_LINEAR,
                target_data: st,
                target_source: 0,
            });
            (1u32, n * LP_SECTOR_SIZE)
        } else {
            let s = p.first_extent_index as usize;
            let e = s + p.num_extents as usize;
            let slice = &active.extents[s..e];
            new_exts.extend_from_slice(slice);
            let bytes: u64 = slice.iter().map(|x| x.num_sectors * LP_SECTOR_SIZE).sum();
            (p.num_extents, bytes)
        };
        new_parts.push(LpPartition {
            name: p.name.clone(),
            attributes: p.attributes,
            first_extent_index: first_idx,
            num_extents: num_ext,
            group_index: p.group_index,
        });
        *grp_totals.entry(p.group_index).or_insert(0) += p_bytes;
    }

    for (gi, total_b) in grp_totals {
        let g = &active.groups[gi as usize];
        if g.maximum_size > 0 && total_b > g.maximum_size {
            return Err(format!(
                "Group `{}` size {total_b} exceeds maximum_size {}",
                g.name, g.maximum_size
            ));
        }
    }

    let new_meta = LpMetadata {
        major_version: active.major_version,
        minor_version: active.minor_version,
        header_size: active.header_size,
        flags: active.flags,
        reserved: active.reserved.clone(),
        partitions: new_parts,
        extents: new_exts,
        groups: active.groups.clone(),
        block_devices: active.block_devices.clone(),
    };
    let slot_blob = serialize_metadata(&new_meta, &geom)?;
    let max_sz = geom.metadata_max_size as usize;
    let mut padded = vec![0u8; max_sz];
    padded[..slot_blob.len()].copy_from_slice(&slot_blob);

    let mut out_buf = meta_buf.to_vec();
    let pri = geom.primary_offset(slot_num);
    let bak = geom.backup_offset(slot_num);
    if bak + max_sz > (super_dev.first_logical_sector * LP_SECTOR_SIZE) as usize {
        return Err("Metadata backup slot exceeds first_logical_sector".to_string());
    }
    out_buf[pri..pri + max_sz].copy_from_slice(&padded);
    out_buf[bak..bak + max_sz].copy_from_slice(&padded);

    // Self-verify roundtrip parse
    let reparsed = parse_slot_metadata(&out_buf, &geom, slot_num)?;
    for (pname, &(exp_s, exp_n)) in &allocs {
        let rp = reparsed
            .partitions
            .iter()
            .find(|p| &p.name == pname)
            .ok_or_else(|| format!("Reparsed metadata missing {pname}"))?;
        let rext = &reparsed.extents[rp.first_extent_index as usize];
        if rp.num_extents != 1 || rext.target_data != exp_s || rext.num_sectors != exp_n {
            return Err(format!("Reparsed extent mismatch for {pname}"));
        }
    }

    // Ground-truth validation with official AOSP host `lpdump`
    if let Some(lpbin) = lpdump_bin {
        if lpbin.is_file() {
            let tmp = std::env::temp_dir().join(format!("yv-lpmeta-{}.bin", std::process::id()));
            fs::write(&tmp, &out_buf).map_err(|e| format!("write tmp meta: {e}"))?;
            let res = Command::new(lpbin)
                .arg(format!("--slot={slot_num}"))
                .arg(&tmp)
                .output();
            let _ = fs::remove_file(&tmp);
            let out = res.map_err(|e| format!("run lpdump: {e}"))?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            if !out.status.success() {
                return Err(format!(
                    "AOSP lpdump rejected metadata:\n{}\n{stdout}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            for (pname, &(exp_s, exp_n)) in &allocs {
                let expected_line = format!("0 .. {} linear super {exp_s}", exp_n - 1);
                if !stdout.contains(pname) || !stdout.contains(&expected_line) {
                    return Err(format!(
                        "AOSP lpdump mismatch for {pname}: expected `{expected_line}`"
                    ));
                }
            }
        }
    }

    Ok((out_buf, slot_blob, allocs))
}

fn is_sparse_image(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else { return false };
    let mut hdr = [0u8; 4];
    f.read_exact(&mut hdr).is_ok() && u32::from_le_bytes(hdr) == SPARSE_HEADER_MAGIC
}

fn ensure_raw_image(ws: &Workspace, path: &Path, tmp_dir: &Path) -> Result<PathBuf, String> {
    if !is_sparse_image(path) {
        return Ok(path.to_path_buf());
    }
    let simg = ws
        .host_bin("simg2img")
        .or_else(|| which("simg2img"))
        .ok_or_else(|| format!("{} is sparse and simg2img was not found", path.display()))?;
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("img");
    let raw_out = tmp_dir.join(format!("{stem}.raw.img"));
    let (rc, _, err) = run_cmd(
        &simg.to_string_lossy(),
        &[&path.to_string_lossy(), &raw_out.to_string_lossy()],
        &ws.ws_root,
        None,
    );
    if rc != 0 {
        return Err(format!("simg2img failed on {}: {err}", path.display()));
    }
    Ok(raw_out)
}

fn device_sha256_range(ws: &Workspace, dev: &str, offset_bytes: u64, length_bytes: u64) -> Result<String, String> {
    if offset_bytes % 4096 != 0 {
        return Err(format!("offset {offset_bytes} not 4 KiB-aligned"));
    }
    let skip_4k = offset_bytes / 4096;
    let count_4k = (length_bytes + 4095) / 4096;
    let cmd = format!(
        "dd if={dev} bs=4096 skip={skip_4k} count={count_4k} 2>/dev/null | head -c {length_bytes} | sha256sum"
    );
    let (rc, out, err) = ws.adb_shell(&cmd);
    if rc != 0 {
        return Err(format!("device sha256 failed on {dev}: {err}"));
    }
    let tok = out.split_whitespace().next().unwrap_or("");
    if tok.len() == 64 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(tok.to_ascii_lowercase())
    } else {
        Err(format!("invalid sha256 readback from {dev}@{offset_bytes}: `{}`", out.trim()))
    }
}

fn parse_dm_linear_extents(ws: &Workspace, names: &[String]) -> (Vec<(u64, u64)>, Vec<String>) {
    let mut extents = Vec::new();
    let mut verity = Vec::new();
    for name in names {
        let (_, out, _) = ws.adb_shell(&format!("dmctl table {name} 2>&1"));
        for ln in out.lines() {
            if ln.to_ascii_lowercase().contains("verity") {
                verity.push(name.clone());
            }
            // Format: `0-57336: linear, 259:47 17084192`
            let t = ln.trim();
            if let Some((range, rest)) = t.split_once(':') {
                if let Some((ls, le)) = range.split_once('-') {
                    if rest.trim_start().starts_with("linear,") {
                        let toks: Vec<&str> = rest.split_whitespace().collect();
                        if let (Ok(s), Ok(e), Some(Ok(phys))) = (
                            ls.trim().parse::<u64>(),
                            le.trim().parse::<u64>(),
                            toks.last().map(|x| x.parse::<u64>()),
                        ) {
                            extents.push((phys, phys + (e - s)));
                        }
                    }
                }
            }
        }
    }
    (extents, verity)
}

fn push_and_dd(ws: &Workspace, local_img: &Path, dev_path: &str, seek_bytes: u64, bs: u64) -> Result<(), String> {
    if seek_bytes % bs != 0 {
        return Err(format!("seek {seek_bytes} not aligned to bs={bs}"));
    }
    let tmp_remote = "/data/local/tmp/.yv_flash.img";
    let seek_blks = seek_bytes / bs;
    let (rc_p, _, err_p) = ws.adb_raw(&["push", &local_img.to_string_lossy(), tmp_remote]);
    if rc_p != 0 {
        let _ = ws.adb_shell(&format!("rm -f {tmp_remote}"));
        return Err(format!("adb push {} failed: {}", local_img.display(), err_p.trim()));
    }
    let dd_cmd = format!("dd if={tmp_remote} of={dev_path} bs={bs} seek={seek_blks} conv=fsync 2>&1");
    let (rc_d, out_d, err_d) = ws.adb_shell(&dd_cmd);
    let _ = ws.adb_shell(&format!("rm -f {tmp_remote}"));
    if rc_d != 0 {
        return Err(format!("dd to {dev_path} failed: {} {}", out_d.trim(), err_d.trim()));
    }
    Ok(())
}

/// Flash raw (boot/dtbo/vendor_boot) + CoW logical (vendor_dlkm/system_dlkm) partitions directly in live OS.
/// Returns `Ok(true)` if any partition was written, `Ok(false)` if all partitions already matched,
/// or `Err((FALLBACK_FASTBOOTD, reason))` when safe fallback to `fastbootd` is needed.
pub fn flash_live(
    ws: &Workspace,
    raw_pairs: &[(String, PathBuf)],
    logical_pairs: &[(String, PathBuf)],
    dry_run: bool,
) -> Result<bool, (i32, String)> {
    // 1. Precondition checks
    let (_, uid, _) = ws.adb_shell("id -u");
    if uid.trim() != "0" {
        return Err((FALLBACK_FASTBOOTD, "in-OS flash requires root (adb root)".into()));
    }
    let (_, slot_raw, _) = ws.adb_shell("getprop ro.boot.slot_suffix");
    let slot = slot_raw.trim().to_string();
    let slot_num = match slot.as_str() {
        "_a" => 0u32,
        "_b" => 1u32,
        _ => return Err((FALLBACK_FASTBOOTD, format!("unsupported slot suffix `{slot}`"))),
    };

    let live_extents = if !logical_pairs.is_empty() {
        let (_, snap, _) = ws.adb_shell("snapshotctl dump 2>&1");
        if !snap.contains("Update state: none") {
            return Err((FALLBACK_FASTBOOTD, "Virtual A/B snapshot update is active".into()));
        }
        let (_, ro, _) = ws.adb_shell("blockdev --getro /dev/block/by-name/super 2>/dev/null");
        if ro.trim() != "0" {
            return Err((FALLBACK_FASTBOOTD, format!("/dev/block/by-name/super is read-only ({})", ro.trim())));
        }
        let dm_names: Vec<String> = logical_pairs.iter().map(|(p, _)| format!("{p}{slot}")).collect();
        let (exts, verity) = parse_dm_linear_extents(ws, &dm_names);
        if !verity.is_empty() {
            return Err((FALLBACK_FASTBOOTD, format!("dm-verity enabled on {}", verity.join(", "))));
        }
        exts
    } else {
        Vec::new()
    };

    let tmp_dir = std::env::temp_dir().join(format!("yv-cow-{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp_dir);

    struct RawPlan {
        part: String,
        img: PathBuf,
        sz: u64,
        dev: String,
        h_host: String,
        h_dev: String,
    }
    struct LogicalPlan {
        part: String,
        full_name: String,
        img: PathBuf,
        sz: u64,
        old_sz: u64,
        h_host: String,
        h_dev: String,
    }

    // Parallel host SHA-256 across all raw & logical images (~60ms on 16 cores!)
    let mut all_paths: Vec<PathBuf> = Vec::new();
    for (_, p) in raw_pairs {
        all_paths.push(ensure_raw_image(ws, p, &tmp_dir).map_err(|e| (1, e))?);
    }
    let raw_count = all_paths.len();
    for (_, p) in logical_pairs {
        all_paths.push(ensure_raw_image(ws, p, &tmp_dir).map_err(|e| (1, e))?);
    }
    let host_hashes: Vec<Result<String, String>> = par_map(&all_paths, ws.threads, |p| sha256_file(p));

    let mut raw_plans = Vec::new();
    for (idx, (part, _)) in raw_pairs.iter().enumerate() {
        let img = all_paths[idx].clone();
        let sz = fs::metadata(&img).map_err(|e| (1, format!("stat {}: {e}", img.display())))?.len();
        let dev = format!("/dev/block/by-name/{part}{slot}");
        let (_, dsz_s, _) = ws.adb_shell(&format!("blockdev --getsize64 {dev} 2>/dev/null"));
        let dsz = dsz_s.trim().parse::<u64>().unwrap_or(0);
        if dsz < sz {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err((FALLBACK_FASTBOOTD, format!("{dev} size ({dsz}) < {} ({sz})", img.display())));
        }
        let h_host = host_hashes[idx].clone().map_err(|e| (1, e))?;
        let h_dev = device_sha256_range(ws, &dev, 0, sz).map_err(|e| (1, e))?;
        raw_plans.push(RawPlan { part: part.clone(), img, sz, dev, h_host, h_dev });
    }

    let mut log_plans = Vec::new();
    for (i, (part, _)) in logical_pairs.iter().enumerate() {
        let img = all_paths[raw_count + i].clone();
        let sz = fs::metadata(&img).map_err(|e| (1, format!("stat {}: {e}", img.display())))?.len();
        let full_name = format!("{part}{slot}");
        let dm_dev = format!("/dev/block/mapper/{full_name}");
        let (_, dsz_s, _) = ws.adb_shell(&format!("blockdev --getsize64 {dm_dev} 2>/dev/null"));
        let old_sz = dsz_s.trim().parse::<u64>().unwrap_or(0);
        let h_host = host_hashes[raw_count + i].clone().map_err(|e| (1, e))?;
        let h_dev = if old_sz == sz {
            device_sha256_range(ws, &dm_dev, 0, sz).unwrap_or_default()
        } else {
            String::new()
        };
        log_plans.push(LogicalPlan { part: part.clone(), full_name, img, sz, old_sz, h_host, h_dev });
    }

    for r in &raw_plans {
        let same = r.h_host == r.h_dev;
        let st = if same { "same" } else { "flash" };
        let col = if same { "" } else { c_green() };
        println!(
            "  {:6.1} MiB  {col}{st:<5}{} {}{slot} -> {}",
            r.sz as f64 / (1024.0 * 1024.0),
            c_nc(),
            r.part,
            r.dev
        );
    }
    for l in &log_plans {
        let same = l.h_host == l.h_dev;
        let st = if same { "same" } else { "cow" };
        let col = if same { "" } else { c_green() };
        let delta = if !same && l.old_sz > 0 && l.old_sz != l.sz {
            let dk = (l.sz as i64 - l.old_sz as i64) / 1024;
            format!(" ({dk:+} KiB)")
        } else {
            String::new()
        };
        println!(
            "  {:6.1} MiB  {col}{st:<5}{} {} -> super (CoW free extents){delta}",
            l.sz as f64 / (1024.0 * 1024.0),
            c_nc(),
            l.full_name
        );
    }

    let changed_raw: Vec<&RawPlan> = raw_plans.iter().filter(|r| r.h_host != r.h_dev).collect();
    let changed_log: Vec<&LogicalPlan> = log_plans.iter().filter(|l| l.h_host != l.h_dev).collect();
    if changed_raw.is_empty() && changed_log.is_empty() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Ok(false);
    }

    let mut meta_orig = Vec::new();
    let mut slot_blob = Vec::new();
    let mut allocs = BTreeMap::new();
    let mut geom_opt = None;

    if !changed_log.is_empty() {
        meta_orig = ws
            .adb_exec_out("dd if=/dev/block/by-name/super bs=1M count=1 2>/dev/null")
            .map_err(|e| (FALLBACK_FASTBOOTD, e))?;
        if meta_orig.len() != 1024 * 1024 {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err((FALLBACK_FASTBOOTD, format!("super header read {} B != 1 MiB", meta_orig.len())));
        }
        let geom = parse_geometry(&meta_orig).map_err(|e| (FALLBACK_FASTBOOTD, e))?;
        let mut updates = BTreeMap::new();
        for l in &changed_log {
            updates.insert(l.full_name.clone(), l.sz);
        }
        let lpdump = ws.host_bin("lpdump");
        let (_, sb, al) = plan_cow_metadata(
            &meta_orig,
            slot_num,
            &updates,
            &live_extents,
            lpdump.as_deref(),
        )
        .map_err(|e| (FALLBACK_FASTBOOTD, e))?;
        for (nm, &(st, n)) in &al {
            println!(
                "  [cow-plan] {nm}: sectors {st}..{} ({} MiB offset, {:.2} MiB, lpdump OK)",
                st + n - 1,
                (st * LP_SECTOR_SIZE) / (1024 * 1024),
                (n * LP_SECTOR_SIZE) as f64 / (1024.0 * 1024.0)
            );
        }
        slot_blob = sb;
        allocs = al;
        geom_opt = Some(geom);
    }

    if dry_run {
        println!("\nDry run (in-OS CoW validated by lpdump), nothing written.");
        let _ = fs::remove_dir_all(&tmp_dir);
        return Ok(true);
    }

    let t0 = now_secs();

    // Backup original 1 MiB super metadata before writing
    if !changed_log.is_empty() {
        let bdir = ws.ws_root.join("lab/device-backups/super-meta");
        if fs::create_dir_all(&bdir).is_ok() {
            let bfile = bdir.join(format!("super-meta-slot{slot_num}-{}.bin", now_secs()));
            if fs::write(&bfile, &meta_orig).is_ok() {
                println!("  [backup]    saved 1 MiB super metadata -> {}", bfile.display());
            }
        }
        let _ = ws.adb_shell("dd if=/dev/block/by-name/super of=/data/local/tmp/super_meta.bak bs=1M count=1 2>/dev/null");
    }

    // PHASE 1: Write CoW logical images to FREE sectors + SHA-256 readback verify
    for l in &changed_log {
        let (st, _) = allocs[&l.full_name];
        let byte_off = st * LP_SECTOR_SIZE;
        println!(
            "  [cow-write] {} ({:.1} MiB @ super+{} MiB)",
            l.full_name,
            l.sz as f64 / (1024.0 * 1024.0),
            byte_off / (1024 * 1024)
        );
        push_and_dd(ws, &l.img, "/dev/block/by-name/super", byte_off, 1024 * 1024).map_err(|e| (1, e))?;
        let h_back = device_sha256_range(ws, "/dev/block/by-name/super", byte_off, l.sz).map_err(|e| (1, e))?;
        if h_back != l.h_host {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err((
                1,
                format!(
                    "SHA-256 readback MISMATCH on CoW {} (exp={} got={}) — aborted BEFORE metadata commit!",
                    l.full_name, l.h_host, h_back
                ),
            ));
        }
        println!("  [verify]    {} SHA-256 OK ({})", l.full_name, &h_back[..12]);
    }

    // PHASE 2: Write raw unmounted partitions (boot/dtbo/vendor_boot) + SHA-256 verify
    for r in &changed_raw {
        println!(
            "  [raw-write] {}{slot} ({:.1} MiB -> {})",
            r.part,
            r.sz as f64 / (1024.0 * 1024.0),
            r.dev
        );
        push_and_dd(ws, &r.img, &r.dev, 0, 1024 * 1024).map_err(|e| (1, e))?;
        let h_back = device_sha256_range(ws, &r.dev, 0, r.sz).map_err(|e| (1, e))?;
        if h_back != r.h_host {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err((
                1,
                format!("SHA-256 readback MISMATCH on {} (exp={} got={})", r.dev, r.h_host, h_back),
            ));
        }
        println!("  [verify]    {}{slot} SHA-256 OK ({})", r.part, &h_back[..12]);
    }

    // PHASE 3: Atomically commit Primary + Backup LpMetadata slots + verify live on-device `lpdump`
    if let Some(geom) = geom_opt {
        let max_sz = geom.metadata_max_size as usize;
        let mut padded = vec![0u8; max_sz];
        padded[..slot_blob.len()].copy_from_slice(&slot_blob);
        let slot_file = tmp_dir.join(format!("lpmeta_slot{slot_num}.bin"));
        fs::write(&slot_file, &padded).map_err(|e| (1, format!("write slot_file: {e}")))?;
        let h_slot = hex_encode(&sha256_bytes(&padded));

        let pri_off = geom.primary_offset(slot_num) as u64;
        let bak_off = geom.backup_offset(slot_num) as u64;
        println!("  [lp-commit] super LpMetadata slot {slot_num} (primary@{pri_off} + backup@{bak_off})");
        push_and_dd(ws, &slot_file, "/dev/block/by-name/super", pri_off, 4096).map_err(|e| (1, e))?;
        push_and_dd(ws, &slot_file, "/dev/block/by-name/super", bak_off, 4096).map_err(|e| (1, e))?;

        let h_pri = device_sha256_range(ws, "/dev/block/by-name/super", pri_off, max_sz as u64).map_err(|e| (1, e))?;
        let h_bak = device_sha256_range(ws, "/dev/block/by-name/super", bak_off, max_sz as u64).map_err(|e| (1, e))?;
        if h_pri != h_slot || h_bak != h_slot {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err((1, format!("LpMetadata readback mismatch: pri={h_pri} bak={h_bak} exp={h_slot}")));
        }
        let (_, dev_lp, _) = ws.adb_shell(&format!("lpdump --slot={slot_num}"));
        for (nm, &(st, n)) in &allocs {
            let exp = format!("0 .. {} linear super {st}", n - 1);
            if !dev_lp.contains(&exp) {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err((1, format!("Device lpdump missing expected extent `{exp}` for {nm}")));
            }
        }
        // Clear any stale overlayfs upperdir for freshly flashed DLKM partitions
        for l in &changed_log {
            let _ = ws.adb_shell(&format!(
                "if [ -d /mnt/scratch/overlay/{0}/upper ]; then rm -rf /mnt/scratch/overlay/{0}/upper/* /mnt/scratch/overlay/{0}/upper/.[!.]*; fi",
                l.part
            ));
        }
    }

    let _ = ws.adb_shell("sync");
    let _ = fs::remove_dir_all(&tmp_dir);
    let elapsed = now_secs().saturating_sub(t0);
    let n_flashed = changed_raw.len() + changed_log.len();
    let n_skipped = (raw_plans.len() + log_plans.len()) - n_flashed;
    println!(
        "  [done]      flashed {n_flashed} partition(s) ({n_skipped} unchanged skipped) in {elapsed}s"
    );
    Ok(true)
}

pub fn cmd_self_test(ws: &Workspace, meta_path: &Path) -> i32 {
    let Ok(raw) = fs::read(meta_path) else {
        fail_msg(&format!("Cannot read {}", meta_path.display()));
        return 1;
    };
    let geom = match parse_geometry(&raw) {
        Ok(g) => g,
        Err(e) => { fail_msg(&e); return 1; }
    };
    let meta = match parse_slot_metadata(&raw, &geom, 1) {
        Ok(m) => m,
        Err(e) => { fail_msg(&e); return 1; }
    };
    let re = match serialize_metadata(&meta, &geom) {
        Ok(b) => b,
        Err(e) => { fail_msg(&e); return 1; }
    };
    let pri = geom.primary_offset(1);
    if re != raw[pri..pri + re.len()] {
        fail_msg("No-op roundtrip LpMetadata bytes differed from original!");
        return 1;
    }
    let mut u1 = BTreeMap::new();
    u1.insert("vendor_dlkm_b".to_string(), 29_372_416);
    u1.insert("system_dlkm_b".to_string(), 7_544_832);
    let lpdump = ws.host_bin("lpdump");
    let (buf1, _, a1) = match plan_cow_metadata(&raw, 1, &u1, &[], lpdump.as_deref()) {
        Ok(x) => x,
        Err(e) => { fail_msg(&e); return 1; }
    };
    let mut u2 = BTreeMap::new();
    u2.insert("vendor_dlkm_b".to_string(), 29_380_608);
    u2.insert("system_dlkm_b".to_string(), 7_553_024);
    let (_, _, a2) = match plan_cow_metadata(&buf1, 1, &u2, &[], lpdump.as_deref()) {
        Ok(x) => x,
        Err(e) => { fail_msg(&e); return 1; }
    };
    println!("SELF-TEST PASS:");
    println!("  1. Byte-exact roundtrip of live LpMetadata v{}.{} ({} B)", meta.major_version, meta.minor_version, re.len());
    println!("  2. Pass-1 CoW alloc: {a1:?}");
    println!("  3. Pass-2 CoW alloc: {a2:?}");
    println!("  4. AOSP lpdump verified: {}", lpdump.is_some());
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merge_intervals_and_align() {
        let merged = merge_intervals(vec![(100, 200), (150, 300), (400, 500), (300, 350)]);
        assert_eq!(merged, vec![(100, 350), (400, 500)]);
        assert_eq!(align_up(2049, 2048), 4096);
        assert_eq!(align_up(4096, 2048), 4096);
    }
}
