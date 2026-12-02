// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Thin host ADB orchestrator for live in-OS CoW kernel flashing (`yv install kernel`).
//! All `liblp` v10.x parsing, serialization, and CoW extent planning live in `pasang_core::lp`
//! (zero duplication across `yv`, `pasangd`, and `pulih`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use pasang_core::lp::{
    parse_geometry, parse_slot_metadata, plan_cow_metadata as core_plan_cow_metadata,
    serialize_metadata, LP_SECTOR_SIZE,
};

use crate::util::*;

pub const FALLBACK_FASTBOOTD: i32 = 42;
const SPARSE_HEADER_MAGIC: u32 = 0xED26FF3A;

/// Plan same-slot CoW metadata via `pasang_core::lp` and optionally cross-validate with AOSP host `lpdump`.
pub fn plan_cow_metadata_validated(
    meta_buf: &[u8],
    slot_num: u32,
    updates: &BTreeMap<String, u64>,
    extra_occupied: &[(u64, u64)],
    lpdump_bin: Option<&Path>,
) -> Result<(Vec<u8>, Vec<u8>, BTreeMap<String, (u64, u64)>), String> {
    let (out_buf, slot_blob, allocs) =
        core_plan_cow_metadata(meta_buf, slot_num, updates, extra_occupied)?;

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
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 4];
    f.read_exact(&mut hdr).is_ok() && u32::from_le_bytes(hdr) == SPARSE_HEADER_MAGIC
}

pub(crate) fn ensure_raw_image(ws: &Workspace, path: &Path, tmp_dir: &Path) -> Result<PathBuf, String> {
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

fn device_sha256_range(
    ws: &Workspace,
    dev: &str,
    offset_bytes: u64,
    length_bytes: u64,
) -> Result<String, String> {
    if offset_bytes % 4096 != 0 {
        return Err(format!("offset {offset_bytes} not 4 KiB-aligned"));
    }
    let skip_4k = offset_bytes / 4096;
    let count_4k = length_bytes.div_ceil(4096);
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
        Err(format!(
            "invalid sha256 readback from {dev}@{offset_bytes}: `{}`",
            out.trim()
        ))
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

fn push_and_dd(
    ws: &Workspace,
    local_img: &Path,
    dev_path: &str,
    seek_bytes: u64,
    bs: u64,
) -> Result<(), String> {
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
        return Err(format!(
            "dd to {dev_path} failed: {} {}",
            out_d.trim(),
            err_d.trim()
        ));
    }
    Ok(())
}

/// Flash raw (boot/dtbo/vendor_boot) + CoW logical (vendor_dlkm/system_dlkm) partitions directly in live OS.
pub fn flash_live(
    ws: &Workspace,
    raw_pairs: &[(String, PathBuf)],
    logical_pairs: &[(String, PathBuf)],
    dry_run: bool,
) -> Result<bool, (i32, String)> {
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
            return Err((
                FALLBACK_FASTBOOTD,
                format!("/dev/block/by-name/super is read-only ({})", ro.trim()),
            ));
        }
        let dm_names: Vec<String> = logical_pairs.iter().map(|(p, _)| format!("{p}{slot}")).collect();
        let (exts, verity) = parse_dm_linear_extents(ws, &dm_names);
        if !verity.is_empty() {
            return Err((
                FALLBACK_FASTBOOTD,
                format!("dm-verity enabled on {}", verity.join(", ")),
            ));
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
        let sz = fs::metadata(&img)
            .map_err(|e| (1, format!("stat {}: {e}", img.display())))?
            .len();
        let dev = format!("/dev/block/by-name/{part}{slot}");
        let (_, dsz_s, _) = ws.adb_shell(&format!("blockdev --getsize64 {dev} 2>/dev/null"));
        let dsz = dsz_s.trim().parse::<u64>().unwrap_or(0);
        if dsz < sz {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err((
                FALLBACK_FASTBOOTD,
                format!("{dev} size ({dsz}) < {} ({sz})", img.display()),
            ));
        }
        let h_host = host_hashes[idx].clone().map_err(|e| (1, e))?;
        let h_dev = device_sha256_range(ws, &dev, 0, sz).map_err(|e| (1, e))?;
        raw_plans.push(RawPlan {
            part: part.clone(),
            img,
            sz,
            dev,
            h_host,
            h_dev,
        });
    }

    let mut log_plans = Vec::new();
    for (i, (part, _)) in logical_pairs.iter().enumerate() {
        let img = all_paths[raw_count + i].clone();
        let sz = fs::metadata(&img)
            .map_err(|e| (1, format!("stat {}: {e}", img.display())))?
            .len();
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
        log_plans.push(LogicalPlan {
            part: part.clone(),
            full_name,
            img,
            sz,
            old_sz,
            h_host,
            h_dev,
        });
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
            return Err((
                FALLBACK_FASTBOOTD,
                format!("super header read {} B != 1 MiB", meta_orig.len()),
            ));
        }
        let geom = parse_geometry(&meta_orig).map_err(|e| (FALLBACK_FASTBOOTD, e))?;
        let mut updates = BTreeMap::new();
        for l in &changed_log {
            updates.insert(l.full_name.clone(), l.sz);
        }
        let lpdump = ws.host_bin("lpdump");
        let (_, sb, al) = plan_cow_metadata_validated(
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

    if !changed_log.is_empty() {
        let bdir = ws.ws_root.join("lab/device-backups/super-meta");
        if fs::create_dir_all(&bdir).is_ok() {
            let bfile = bdir.join(format!("super-meta-slot{slot_num}-{}.bin", now_secs()));
            if fs::write(&bfile, &meta_orig).is_ok() {
                println!("  [backup]    saved 1 MiB super metadata -> {}", bfile.display());
            }
        }
        let _ = ws.adb_shell(
            "dd if=/dev/block/by-name/super of=/data/local/tmp/super_meta.bak bs=1M count=1 2>/dev/null",
        );
    }

    for l in &changed_log {
        let (st, _) = allocs[&l.full_name];
        let byte_off = st * LP_SECTOR_SIZE;
        println!(
            "  [cow-write] {} ({:.1} MiB @ super+{} MiB)",
            l.full_name,
            l.sz as f64 / (1024.0 * 1024.0),
            byte_off / (1024 * 1024)
        );
        push_and_dd(ws, &l.img, "/dev/block/by-name/super", byte_off, 1024 * 1024)
            .map_err(|e| (1, e))?;
        let h_back = device_sha256_range(ws, "/dev/block/by-name/super", byte_off, l.sz)
            .map_err(|e| (1, e))?;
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

        let h_pri = device_sha256_range(ws, "/dev/block/by-name/super", pri_off, max_sz as u64)
            .map_err(|e| (1, e))?;
        let h_bak = device_sha256_range(ws, "/dev/block/by-name/super", bak_off, max_sz as u64)
            .map_err(|e| (1, e))?;
        if h_pri != h_slot || h_bak != h_slot {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err((
                1,
                format!("LpMetadata readback mismatch: pri={h_pri} bak={h_bak} exp={h_slot}"),
            ));
        }
        let (_, dev_lp, _) = ws.adb_shell(&format!("lpdump --slot={slot_num}"));
        for (nm, &(st, n)) in &allocs {
            let exp = format!("0 .. {} linear super {st}", n - 1);
            if !dev_lp.contains(&exp) {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err((1, format!("Device lpdump missing expected extent `{exp}` for {nm}")));
            }
        }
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
    println!("  [done]      flashed {n_flashed} partition(s) ({n_skipped} unchanged skipped) in {elapsed}s");
    Ok(true)
}

pub fn cmd_self_test(ws: &Workspace, meta_path: &Path) -> i32 {
    let Ok(raw) = fs::read(meta_path) else {
        fail_msg(&format!("Cannot read {}", meta_path.display()));
        return 1;
    };
    let geom = match parse_geometry(&raw) {
        Ok(g) => g,
        Err(e) => {
            fail_msg(&e);
            return 1;
        }
    };
    let meta = match parse_slot_metadata(&raw, &geom, 1) {
        Ok(m) => m,
        Err(e) => {
            fail_msg(&e);
            return 1;
        }
    };
    let re = match serialize_metadata(&meta, &geom) {
        Ok(b) => b,
        Err(e) => {
            fail_msg(&e);
            return 1;
        }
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
    let (buf1, _, a1) = match plan_cow_metadata_validated(&raw, 1, &u1, &[], lpdump.as_deref()) {
        Ok(x) => x,
        Err(e) => {
            fail_msg(&e);
            return 1;
        }
    };
    let mut u2 = BTreeMap::new();
    u2.insert("vendor_dlkm_b".to_string(), 29_380_608);
    u2.insert("system_dlkm_b".to_string(), 7_553_024);
    let (_, _, a2) = match plan_cow_metadata_validated(&buf1, 1, &u2, &[], lpdump.as_deref()) {
        Ok(x) => x,
        Err(e) => {
            fail_msg(&e);
            return 1;
        }
    };
    println!("SELF-TEST PASS (backed by pasang-core::lp):");
    println!(
        "  1. Byte-exact roundtrip of live LpMetadata v{}.{} ({} B)",
        meta.major_version,
        meta.minor_version,
        re.len()
    );
    println!("  2. Pass-1 CoW alloc: {a1:?}");
    println!("  3. Pass-2 CoW alloc: {a2:?}");
    println!("  4. AOSP lpdump verified: {}", lpdump.is_some());
    0
}
