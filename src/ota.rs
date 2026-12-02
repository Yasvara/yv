// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Host OTA CLI (`yv ota inspect|index|plan|push`) backed by `pasang_core`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use pasang_core::codec::decode_op_into;
use pasang_core::crypto::{hex_encode, sha256_prefix16};
use pasang_core::dedup::{build_extent_alias_runs, ActiveBlockIndex, BlockKey, PidxPartition, PidxSidecar};
use pasang_core::lp::LP_BLOCK_SIZE;
use pasang_core::payload::{parse_payload, OpType, PartitionUpdate, PayloadManifest};

use crate::util::*;

const OTA_HELP: &str = r#"yv ota -- Yasvara Hyper-Flash OTA inspector, .pidx indexer, delta planner & live push

USAGE:
  yv ota inspect <ota.zip|payload.bin>
      Zero-unpack CrAU v2 manifest breakdown (sizes, ops, dynamic/raw class, SHA-256).

  yv ota index <ota.zip|payload.bin> [-o <out.pidx>]
      Generate a 4 KiB content-addressed .pidx sidecar index for HTTP Range / dedup OTA.

  yv ota plan <old_ota.zip|payload.bin> <new_ota.zip|payload.bin>
      Simulate Layer 1 whole-skip + Layer 2 Sub-Partition dm-linear Extent Aliasing savings.

  yv ota push [flags] <ota.zip|payload.bin>
      Push & install OTA directly into live Android via `/system_ext/bin/pasang`
      (stages in Internal Storage `/sdcard/Yasvara/OTA/<file>`, auto-deleted after install;
      0 recovery, 0 fastbootd, 0 post-boot VAB merge!).
      Flags:
        (default)         New slot boots without the scratch overlay; the old slot keeps it.
                          A partial payload (kernel) keeps it and clears only the
                          upperdirs of the partitions it rewrites
        --clean-overlay   Also wipe the live /mnt/scratch/overlay upperdirs after commit
        --keep-overlay    Carry scratch overlay into the new slot (only if built for the new build)
        --keep-zip        Keep the pushed OTA ZIP in /sdcard/Yasvara/OTA after install
        --fast-verify     Skip full readback SHA-256 on userdebug
        --allow-dev-key   Accept dev/unsigned payload (userdebug)
        --no-alias        Disable Layer 2 Sub-Partition Extent Aliasing
        --dry-run         Plan & validate on device without writing (keeps staged ZIP for quick apply)
        --no-reboot       Stay in live OS after committing inactive slot
"#;

pub fn cmd_ota(ws: &Workspace, args: &[String]) -> i32 {
    let Some(sub) = args.first().map(|s| s.as_str()) else {
        print!("{OTA_HELP}");
        return 0;
    };
    match sub {
        "-h" | "--help" => {
            print!("{OTA_HELP}");
            0
        }
        "inspect" => match args.get(1) {
            Some(p) => cmd_inspect(Path::new(p)),
            None => {
                fail_msg("usage: yv ota inspect <ota.zip|payload.bin>");
                2
            }
        },
        "index" => cmd_index(&args[1..]),
        "plan" => {
            if args.len() < 3 {
                fail_msg("usage: yv ota plan <old_ota.zip> <new_ota.zip>");
                return 2;
            }
            cmd_plan(Path::new(&args[1]), Path::new(&args[2]))
        }
        "push" => cmd_push(ws, &args[1..]),
        other => {
            fail_msg(&format!("Unknown ota subcommand: {other}"));
            print!("{OTA_HELP}");
            2
        }
    }
}

fn cmd_inspect(path: &Path) -> i32 {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            fail_msg(&format!("open {}: {e}", path.display()));
            return 1;
        }
    };
    let manifest = match parse_payload(&mut f) {
        Ok(m) => m,
        Err(e) => {
            fail_msg(&e);
            return 1;
        }
    };

    step(&format!(
        "CrAU v{} payload: {}  (block={} B, minor={}, sigs={}, meta_sha256={})",
        manifest.version,
        path.display(),
        manifest.block_size,
        manifest.minor_version,
        manifest.metadata_signatures.len(),
        &hex_encode(&manifest.metadata_sha256)[..16]
    ));
    println!(
        "  dynamic: snapshot={} vabc={} comp={} cow_v={}",
        manifest.dynamic_metadata.snapshot_enabled,
        manifest.dynamic_metadata.vabc_enabled,
        manifest.dynamic_metadata.vabc_compression,
        manifest.dynamic_metadata.cow_version
    );
    println!(
        "  {:<20} {:>10} {:>10} {:>7}  {:<8}  ops",
        "PARTITION", "SIZE MiB", "BLOB MiB", "OPS", "CLASS"
    );

    let mut total_logical = 0u64;
    let mut total_blob = 0u64;
    for p in &manifest.partitions {
        let sz = p.new_info.size;
        let blob = p.payload_bytes();
        total_logical += sz;
        total_blob += blob;
        let cls = if manifest.dynamic_metadata.is_dynamic(&p.name) {
            "dynamic"
        } else {
            "raw"
        };
        let mut by_type: BTreeMap<&str, usize> = BTreeMap::new();
        for o in &p.operations {
            *by_type.entry(o.op_type.as_str()).or_insert(0) += 1;
        }
        let ops_s: Vec<String> = by_type.iter().map(|(k, v)| format!("{k}:{v}")).collect();
        println!(
            "  {:<20} {:>10.1} {:>10.1} {:>7}  {:<8}  {}",
            p.name,
            sz as f64 / (1024.0 * 1024.0),
            blob as f64 / (1024.0 * 1024.0),
            p.operations.len(),
            cls,
            ops_s.join(",")
        );
    }
    println!(
        "\n  {}Total:{} {} partitions · {:.1} MiB logical · {:.1} MiB payload (ratio {:.2}x)",
        c_bold(),
        c_nc(),
        manifest.partitions.len(),
        total_logical as f64 / (1024.0 * 1024.0),
        total_blob as f64 / (1024.0 * 1024.0),
        total_logical as f64 / total_blob.max(1) as f64
    );
    0
}

fn hash_partition_blocks(
    f: &mut File,
    manifest: &PayloadManifest,
    pu: &PartitionUpdate,
) -> Result<Vec<BlockKey>, String> {
    let bs = manifest.block_size as usize;
    let total_blocks = pu.new_info.size.div_ceil(manifest.block_size) as usize;
    let zkey = pasang_core::dedup::zero_block_key();
    let mut keys = vec![zkey; total_blocks];

    for (oi, op) in pu.operations.iter().enumerate() {
        if op.op_type == OpType::Zero || op.op_type == OpType::Discard {
            continue;
        }
        let dst_blocks = op.total_dst_blocks() as usize;
        let mut blob = vec![0u8; op.data_length as usize];
        f.seek(SeekFrom::Start(manifest.data_blob_offset + op.data_offset))
            .map_err(|e| format!("seek {} op#{oi}: {e}", pu.name))?;
        f.read_exact(&mut blob)
            .map_err(|e| format!("read {} op#{oi}: {e}", pu.name))?;
        let mut decoded = vec![0u8; dst_blocks * bs];
        decode_op_into(op.op_type, &blob, &mut decoded)
            .map_err(|e| format!("decode {} op#{oi}: {e}", pu.name))?;

        let mut pos = 0usize;
        for ext in &op.dst_extents {
            for b in 0..ext.num_blocks as usize {
                let idx = ext.start_block as usize + b;
                if idx < keys.len() && pos + bs <= decoded.len() {
                    keys[idx] = sha256_prefix16(&decoded[pos..pos + bs]);
                }
                pos += bs;
            }
        }
    }
    Ok(keys)
}

fn cmd_index(args: &[String]) -> i32 {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" if i + 1 < args.len() => {
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            s if !s.starts_with('-') => {
                input = Some(PathBuf::from(s));
                i += 1;
            }
            other => {
                fail_msg(&format!("Unknown flag: {other}"));
                return 2;
            }
        }
    }
    let Some(inp) = input else {
        fail_msg("usage: yv ota index <ota.zip|payload.bin> [-o out.pidx]");
        return 2;
    };
    let out_path = output.unwrap_or_else(|| inp.with_extension("pidx"));

    let mut f = match File::open(&inp) {
        Ok(f) => f,
        Err(e) => {
            fail_msg(&format!("open {}: {e}", inp.display()));
            return 1;
        }
    };
    let manifest = match parse_payload(&mut f) {
        Ok(m) => m,
        Err(e) => {
            fail_msg(&e);
            return 1;
        }
    };
    step(&format!("Indexing 4 KiB blocks -> {}", out_path.display()));

    let mut parts = Vec::new();
    for pu in &manifest.partitions {
        if !manifest.dynamic_metadata.is_dynamic(&pu.name) {
            continue;
        }
        print!("  indexing {:<16} ({:.1} MiB)...", pu.name, pu.new_info.size as f64 / (1024.0 * 1024.0));
        match hash_partition_blocks(&mut f, &manifest, pu) {
            Ok(keys) => {
                println!(" {} blocks", keys.len());
                parts.push(PidxPartition {
                    name: pu.name.clone(),
                    total_bytes: pu.new_info.size,
                    block_keys: keys,
                });
            }
            Err(e) => {
                println!();
                fail_msg(&e);
                return 1;
            }
        }
    }

    let sidecar = PidxSidecar {
        block_size: manifest.block_size as u32,
        partitions: parts,
    };
    let raw = sidecar.to_bytes();
    if let Err(e) = fs::write(&out_path, &raw) {
        fail_msg(&format!("write {}: {e}", out_path.display()));
        return 1;
    }
    println!(
        "{}✓ Wrote {} ({:.2} MiB){}",
        c_green(),
        out_path.display(),
        raw.len() as f64 / (1024.0 * 1024.0),
        c_nc()
    );
    0
}

fn cmd_plan(old_path: &Path, new_path: &Path) -> i32 {
    let mut f_old = match File::open(old_path) {
        Ok(f) => f,
        Err(e) => {
            fail_msg(&format!("open {}: {e}", old_path.display()));
            return 1;
        }
    };
    let mut f_new = match File::open(new_path) {
        Ok(f) => f,
        Err(e) => {
            fail_msg(&format!("open {}: {e}", new_path.display()));
            return 1;
        }
    };
    let m_old = match parse_payload(&mut f_old) {
        Ok(m) => m,
        Err(e) => {
            fail_msg(&e);
            return 1;
        }
    };
    let m_new = match parse_payload(&mut f_new) {
        Ok(m) => m,
        Err(e) => {
            fail_msg(&e);
            return 1;
        }
    };

    step("Simulating 7-Layer Hyper-Flash (Whole-Skip + Sub-Partition dm-linear Extent Aliasing)");
    let mut idx = ActiveBlockIndex::default();
    let mut synthetic_sector = 2048u64;
    let mut old_hashes: BTreeMap<String, Option<[u8; 32]>> = BTreeMap::new();

    for pu in &m_old.partitions {
        old_hashes.insert(pu.name.clone(), pu.new_info.hash);
        if !m_old.dynamic_metadata.is_dynamic(&pu.name) {
            continue;
        }
        let Ok(keys) = hash_partition_blocks(&mut f_old, &m_old, pu) else {
            continue;
        };
        let zkey = pasang_core::dedup::zero_block_key();
        for (bi, k) in keys.iter().enumerate() {
            if *k != zkey {
                idx.map.entry(*k).or_insert(synthetic_sector + (bi as u64) * 8);
            }
            idx.total_blocks_indexed += 1;
        }
        synthetic_sector += (keys.len() as u64) * 8 + 2048;
    }

    println!(
        "  {:<18} {:>9} {:>9} {:>9} {:>7}  mode",
        "PARTITION", "TOTAL MiB", "ALIAS MiB", "WRITE MiB", "EXTENTS"
    );
    let mut tot_logical = 0u64;
    let mut tot_alias = 0u64;
    let mut tot_write = 0u64;

    for pu in &m_new.partitions {
        let sz = pu.new_info.size;
        tot_logical += sz;
        if old_hashes.get(&pu.name).and_then(|h| *h) == pu.new_info.hash && pu.new_info.hash.is_some() {
            tot_alias += sz;
            println!(
                "  {:<18} {:>9.1} {:>9.1} {:>9.1} {:>7}  {}L1 whole-skip (0 B){}",
                pu.name,
                sz as f64 / (1024.0 * 1024.0),
                sz as f64 / (1024.0 * 1024.0),
                0.0,
                1,
                c_green(),
                c_nc()
            );
            continue;
        }
        if !m_new.dynamic_metadata.is_dynamic(&pu.name) {
            tot_write += sz;
            println!(
                "  {:<18} {:>9.1} {:>9.1} {:>9.1} {:>7}  raw A/B",
                pu.name,
                sz as f64 / (1024.0 * 1024.0),
                0.0,
                sz as f64 / (1024.0 * 1024.0),
                0
            );
            continue;
        }
        let keys = match hash_partition_blocks(&mut f_new, &m_new, pu) {
            Ok(k) => k,
            Err(e) => {
                fail_msg(&e);
                return 1;
            }
        };
        let (runs, stats) = build_extent_alias_runs(&keys, &idx, 64);
        let alias_b = (stats.aliased_blocks + stats.zero_blocks) * LP_BLOCK_SIZE;
        let write_b = stats.delta_blocks * LP_BLOCK_SIZE;
        tot_alias += alias_b;
        tot_write += write_b;
        println!(
            "  {:<18} {:>9.1} {:>9.1} {:>9.1} {:>7}  L2 extent-alias ({:.1}% saved)",
            pu.name,
            sz as f64 / (1024.0 * 1024.0),
            alias_b as f64 / (1024.0 * 1024.0),
            write_b as f64 / (1024.0 * 1024.0),
            runs.len(),
            stats.alias_ratio_pct()
        );
    }

    let pct = if tot_logical > 0 {
        (tot_alias as f64 * 100.0) / tot_logical as f64
    } else {
        0.0
    };
    println!(
        "\n  {}Hyper-Flash Result:{} {:.1} MiB logical -> {}{:.1} MiB written{} ({:.1}% eliminated via Extent Aliasing!)",
        c_bold(),
        c_nc(),
        tot_logical as f64 / (1024.0 * 1024.0),
        c_green(),
        tot_write as f64 / (1024.0 * 1024.0),
        c_nc(),
        pct
    );
    0
}

fn cmd_push(ws: &Workspace, args: &[String]) -> i32 {
    let mut clean_overlay = false;
    let mut keep_overlay = false;
    let mut keep_zip = false;
    let mut fast_verify = false;
    let mut allow_dev_key = false;
    let mut no_alias = false;
    let mut dry_run = false;
    let mut no_reboot = false;
    let mut ota_path: Option<PathBuf> = None;

    for a in args {
        match a.as_str() {
            "--clean-overlay" => clean_overlay = true,
            "--keep-overlay" => keep_overlay = true,
            "--keep-zip" => keep_zip = true,
            "--fast-verify" => fast_verify = true,
            "--allow-dev-key" => allow_dev_key = true,
            "--no-alias" => no_alias = true,
            "--dry-run" => dry_run = true,
            "--no-reboot" => no_reboot = true,
            s if s.starts_with('-') => {
                fail_msg(&format!("Unknown flag: {s}"));
                return 2;
            }
            s => ota_path = Some(PathBuf::from(s)),
        }
    }
    let Some(ota) = ota_path else {
        fail_msg("usage: yv ota push [flags] <ota.zip|payload.bin>");
        return 2;
    };
    if !ota.is_file() {
        fail_msg(&format!("OTA file not found: {}", ota.display()));
        return 1;
    }

    // Local pre-parse sanity check before pushing over USB
    if let Ok(mut f) = File::open(&ota) {
        if let Err(e) = parse_payload(&mut f) {
            fail_msg(&format!("Invalid OTA payload: {e}"));
            return 1;
        }
    }

    step(&format!("Yasvara Pasang Live CoW OTA Push — {}", ota.display()));
    if let Err(e) = ws.ensure_root() {
        fail_msg(&e);
        return 1;
    }
    let (rc_bin, _, _) = ws.adb_shell("test -x /system_ext/bin/pasang");
    if rc_bin != 0 {
        fail_msg("Device is missing /system_ext/bin/pasang (run `./install.sh pasangd Laras sepolicy` first)");
        return 1;
    }

    let file_name = ota
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("yasvara_ota.zip");
    // Stage in user-accessible Internal Storage (`/sdcard/Yasvara/OTA/<name>`),
    // accessed directly by `/system_ext/bin/pasang` via `/data/media/0/Yasvara/OTA/<name>` (0 FUSE overhead).
    let remote_sdcard_dir = "/sdcard/Yasvara/OTA";
    let remote_sdcard = format!("{remote_sdcard_dir}/{file_name}");
    let remote_direct = format!("/data/media/0/Yasvara/OTA/{file_name}");
    let local_sz = fs::metadata(&ota).map(|m| m.len()).unwrap_or(0);

    let (_, existing_sz, _) = ws.adb_shell(&format!("stat -c %s {} 2>/dev/null", shell_quote(&remote_direct)));
    if existing_sz.trim().parse::<u64>().ok() == Some(local_sz) && local_sz > 0 {
        step(&format!(
            "[1/3] Reusing staged OTA ({:.1} MiB) already in {remote_sdcard}",
            local_sz as f64 / (1024.0 * 1024.0)
        ));
    } else {
        step(&format!(
            "[1/3] Pushing OTA ({:.1} MiB) -> {remote_sdcard}",
            local_sz as f64 / (1024.0 * 1024.0)
        ));
        let _ = ws.adb_shell(&format!("mkdir -p {}", shell_quote(remote_sdcard_dir)));
        let rc_p = ws.adb_stream(&["push", &ota.to_string_lossy(), &remote_sdcard]);
        if rc_p != 0 {
            fail_msg(&format!("adb push failed (rc={rc_p})"));
            return 1;
        }
    }

    let mut flags = Vec::new();
    if clean_overlay {
        flags.push("--clean-overlay");
    }
    if keep_overlay {
        flags.push("--keep-overlay");
    }
    if fast_verify {
        flags.push("--fast-verify");
    }
    if allow_dev_key {
        flags.push("--allow-dev-key");
    }
    if no_alias {
        flags.push("--no-alias");
    }
    if dry_run {
        flags.push("--dry-run");
    }

    let cmd = format!(
        "/system_ext/bin/pasang apply {} {}",
        flags.join(" "),
        shell_quote(&remote_direct)
    );
    step(&format!("[2/3] Running live in-OS CoW OTA: {cmd}"));
    let t0 = now_secs();
    let rc_a = ws.adb_stream(&["shell", &cmd]);
    if rc_a != 0 {
        fail_msg(&format!("pasang apply failed (rc={rc_a})"));
        return rc_a;
    }

    // Auto-delete staged OTA ZIP after successful real apply (keep on --dry-run or --keep-zip)
    if !dry_run && !keep_zip {
        let _ = ws.adb_shell(&format!("rm -f {}", shell_quote(&remote_direct)));
        println!("  [cleanup]   removed staged {remote_sdcard}");
    }

    let elapsed = now_secs().saturating_sub(t0);
    if dry_run {
        println!(
            "{}✓ Dry-run plan validated on device in {elapsed}s (ZIP kept at {remote_sdcard} for instant install){}",
            c_green(),
            c_nc()
        );
        return 0;
    }
    if no_reboot {
        println!(
            "{}✓ Live CoW OTA committed in {elapsed}s (--no-reboot: reboot when ready, 0s post-boot merge!){}",
            c_green(),
            c_nc()
        );
        return 0;
    }
    step("[3/3] Single reboot into newly flashed slot (0 recovery, 0 VAB merge)");
    if ws.adb_raw(&["reboot"]).0 != 0 {
        fail_msg("adb reboot failed");
        return 1;
    }
    ws.wait_boot();
    let (_, new_slot, _) = ws.adb_shell("getprop ro.boot.slot_suffix");
    println!(
        "{}✓ Booted cleanly into slot {} after live CoW OTA ({elapsed}s flash){}",
        c_green(),
        new_slot.trim(),
        c_nc()
    );
    0
}
