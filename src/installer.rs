use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::builder;
use crate::cleaner;
use crate::lp_cow;
use crate::resolver;
use crate::util::*;

#[derive(Default)]
pub struct InstallOpts {
    pub do_build: bool,
    pub dry_run: bool,
    pub verbose: bool,
    pub force_reboot: bool,
    pub force_full: bool,
    pub no_reboot: bool,
    pub use_last: bool,
    pub use_auto: bool,
    pub force_guard: bool,
    pub force_fastboot: bool,
    pub recent_min: Option<f64>,
    pub rm_paths: Vec<String>,
    pub targets: Vec<String>,
    pub status_only: bool,
    pub reset_overlay: bool,
}

fn ensure_overlay(ws: &Workspace, parts: &[String]) -> Result<(), String> {
    let writable = |ws: &Workspace, parts: &[String]| -> bool {
        let (_, mounts, _) = ws.adb_shell("mount");
        parts.iter().all(|p| mounts.contains(&format!(" /{p} type overlay (rw")))
    };
    if writable(ws, parts) {
        return Ok(());
    }
    step("[remount] adb remount");
    let _ = ws.adb_raw(&["remount"]);
    if writable(ws, parts) {
        return Ok(());
    }
    note("overlay not active yet: rebooting once");
    let _ = ws.adb_raw(&["reboot"]);
    ws.wait_boot();
    ws.ensure_root()?;
    let _ = ws.adb_raw(&["remount"]);
    if writable(ws, parts) {
        Ok(())
    } else {
        Err(format!("remount failed for: {} (try: adb remount)", parts.join(" ")))
    }
}

fn is_boot_only(remote: &str) -> bool {
    remote.contains("/etc/selinux/")
        || remote.contains("/etc/init/")
        || remote.contains("/etc/ueventd")
        || remote.contains("/ueventd")
        || remote.contains("/etc/vintf/")
        || remote.ends_with("/build.prop")
        || remote.ends_with("/default.prop")
        || remote.ends_with(".prop")
        || remote.contains("/etc/fstab")
        || remote.contains("/fstab.")
        || remote.ends_with(".apex")
        || remote.ends_with(".capex")
        || remote.contains("/bootstrap/")
        || remote.ends_with(".ko")
        || remote.contains("/lib/modules/")
        || remote.contains("/firmware/")
}

fn check_foreground_game(ws: &Workspace) -> Option<String> {
    let (_, out, _) = ws.adb_shell("dumpsys window 2>/dev/null | grep -E 'mCurrentFocus|mFocusedApp' | head -n 1");
    let low = out.to_ascii_lowercase();
    for pat in [
        "mihoyo", "kurogame", "hoyoverse", "tencent", "garena", "riotgames",
        "pubg", "mobilelegends", "wuthering", "genshin", "starrail", "zenless",
        "deltaforce", "codm",
    ] {
        if low.contains(pat) {
            return Some(out.trim().to_string());
        }
    }
    None
}

fn install_kernel(ws: &Workspace, opts: &InstallOpts) -> i32 {
    let out = ws.out_dir();
    if opts.do_build {
        let rc = builder::cmd_build(
            ws,
            &["-q".into(), ws.device.clone(), "kernel".into()],
            &["build".into(), "-q".into(), ws.device.clone(), "kernel".into()],
        );
        if rc != 0 {
            return rc;
        }
        println!();
    }

    let (raw_pairs, logical_pairs): (Vec<(String, PathBuf)>, Vec<(String, PathBuf)>) =
        match ws.device.as_str() {
            "grus" => (
                vec![
                    ("boot".into(), out.join("boot.img")),
                    ("dtbo".into(), out.join("dtbo.img")),
                ],
                Vec::new(),
            ),
            "onyx" => (
                vec![
                    ("boot".into(), out.join("boot.img")),
                    ("dtbo".into(), out.join("dtbo.img")),
                    ("vendor_boot".into(), out.join("vendor_boot.img")),
                ],
                vec![
                    ("vendor_dlkm".into(), out.join("vendor_dlkm.img")),
                    ("system_dlkm".into(), out.join("system_dlkm.img")),
                ],
            ),
            other => {
                fail_msg(&format!("kernel flashing not configured for: {other}"));
                return 1;
            }
        };

    let all_pairs: Vec<(String, PathBuf)> = raw_pairs
        .iter()
        .chain(logical_pairs.iter())
        .cloned()
        .collect();

    for (_, img) in &all_pairs {
        if !img.is_file() {
            fail_msg(&format!("Missing {} (build with `yv build {} kernel`)", img.display(), ws.device));
            return 1;
        }
    }

    // 1. Pre-flash `kawal img-audit` safety gate
    if ws.device == "onyx" {
        if let Some(kawal) = ws.kawal_bin() {
            if opts.force_guard {
                note("[img-audit] skipped (--force)");
            } else {
                step("[guard] kawal img-audit");
                let (rc, aout, aerr) = run_cmd(&kawal.to_string_lossy(), &["img-audit"], &ws.ws_root, None);
                if rc != 0 {
                    print!("{aout}{aerr}");
                    fail_msg("kawal img-audit blocked flash (fix above or pass --force)");
                    return 1;
                }
                let summary: Vec<&str> = aout
                    .lines()
                    .filter(|l| l.contains("IMG-AUDIT VERDICT") || l.contains("uts-release"))
                    .map(|l| l.trim())
                    .collect();
                println!("  {}✓{} {}", c_green(), c_nc(), summary.join("  |  "));
            }
        }
    }

    let expected_uts = fs::read_to_string(out.join("obj/KERNEL_OBJ/include/config/kernel.release"))
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    // 2. Try fast single-reboot In-OS CoW flashing (no fastbootd!) when in ADB mode
    let adb_online = ws.adb_raw(&["get-state"]).1.trim() == "device";
    if !opts.force_fastboot && adb_online {
        step(&format!("Yasvara kernel install (in-OS CoW — no fastbootd) — {}", ws.device));
        if let Err(e) = ws.ensure_root() {
            note(&format!("{e}; falling back to fastbootd"));
        } else {
            if !opts.dry_run && !opts.no_reboot && !opts.force_guard {
                if let Some(game) = check_foreground_game(ws) {
                    fail_msg(&format!(
                        "Game detected in foreground ({game}). Pass --no-reboot to flash silently in background, or --force to reboot now."
                    ));
                    return 1;
                }
            }
            match lp_cow::flash_live(ws, &raw_pairs, &logical_pairs, opts.dry_run) {
                Ok(false) => {
                    println!("{}✓ Device already matches all built kernel images (0 bytes written){}", c_green(), c_nc());
                    return 0;
                }
                Ok(true) => {
                    if opts.dry_run {
                        if !opts.no_reboot {
                            println!("  adb reboot (1 reboot total — no fastbootd!)");
                        }
                        return 0;
                    }
                    if opts.no_reboot {
                        println!(
                            "{}✓ Flashed all changed kernel partitions in live OS (--no-reboot: phone stays usable; activates on next reboot){}",
                            c_green(), c_nc()
                        );
                        return 0;
                    }
                    step(&format!(
                        "[reboot] single reboot into new kernel{}",
                        if expected_uts.is_empty() { String::new() } else { format!(" ({expected_uts})") }
                    ));
                    if ws.adb_raw(&["reboot"]).0 != 0 {
                        fail_msg("adb reboot failed");
                        return 1;
                    }
                    ws.wait_boot();
                    let running = ws.adb_shell("uname -r").1.trim().to_string();
                    if !expected_uts.is_empty() && running != expected_uts {
                        fail_msg(&format!("Post-boot kernel mismatch: running={running} expected={expected_uts}"));
                        return 1;
                    }
                    println!(
                        "{}✓ Booted {running} cleanly via in-OS CoW flash (1 reboot, 0 fastbootd){}",
                        c_green(), c_nc()
                    );
                    if ws.kawal_bin().is_some() {
                        let sarg = ws.serial.as_deref().map(|s| format!(" -s {s}")).unwrap_or_default();
                        println!("  Next: kawal live-audit{sarg}");
                    }
                    return 0;
                }
                Err((lp_cow::FALLBACK_FASTBOOTD, reason)) => {
                    note(&format!("{reason}; falling back safely to fastbootd..."));
                }
                Err((rc, reason)) => {
                    fail_msg(&format!("In-OS CoW kernel flash failed: {reason}"));
                    return rc;
                }
            }
        }
    }

    // 3. Fallback / explicit --fastboot path (userspace fastbootd)
    step(&format!("Yasvara kernel install (fastbootd) — {}", ws.device));
    if opts.dry_run {
        for (p, img) in &all_pairs {
            println!("  fastboot flash {p} {}", img.display());
        }
        if !opts.no_reboot {
            println!("  fastboot reboot");
        }
        println!("\nDry run, nothing flashed.");
        return 0;
    }

    let needs_fastbootd = !logical_pairs.is_empty();
    let fb_has_dev = |ws: &Workspace| -> bool {
        let (_, out, _) = ws.fastboot_raw(&["devices"]);
        !out.trim().is_empty()
    };
    if !fb_has_dev(ws) {
        if !adb_online {
            fail_msg("No fastboot or adb device connected");
            return 1;
        }
        step("[fastbootd] rebooting into fastbootd");
        if ws.adb_raw(&["reboot", "fastboot"]).0 != 0 {
            fail_msg("adb reboot fastboot failed");
            return 1;
        }
        for _ in 0..45 {
            if fb_has_dev(ws) {
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }
        if !fb_has_dev(ws) {
            fail_msg("Timed out waiting for fastbootd");
            return 1;
        }
    }
    if needs_fastbootd {
        let get_userspace = |ws: &Workspace| -> String {
            let (_, out, err) = ws.fastboot_raw(&["getvar", "is-userspace"]);
            for ln in out.lines().chain(err.lines()) {
                if let Some(v) = ln.strip_prefix("is-userspace:") {
                    return v.trim().to_string();
                }
            }
            String::new()
        };
        if get_userspace(ws) != "yes" {
            step("[fastbootd] switching bootloader -> fastbootd");
            if ws.fastboot_raw(&["reboot", "fastboot"]).0 != 0 {
                fail_msg("fastboot reboot fastboot failed");
                return 1;
            }
            for _ in 0..45 {
                if get_userspace(ws) == "yes" {
                    break;
                }
                thread::sleep(Duration::from_secs(1));
            }
            if get_userspace(ws) != "yes" {
                fail_msg("Device did not enter fastbootd");
                return 1;
            }
        }
    }

    let t0 = now_secs();
    for (part, img) in &all_pairs {
        step(&format!("[flash] {part} ({})", img.file_name().unwrap_or_default().to_string_lossy()));
        let (rc, _, err) = ws.fastboot_raw(&["flash", part, &img.to_string_lossy()]);
        if rc != 0 {
            fail_msg(&format!("fastboot flash {part} failed: {}", err.trim()));
            return 1;
        }
    }
    if !opts.no_reboot {
        step("[reboot] booting Android");
        if ws.fastboot_raw(&["reboot"]).0 != 0 {
            fail_msg("fastboot reboot failed");
            return 1;
        }
        ws.wait_boot();
        let running = ws.adb_shell("uname -r").1.trim().to_string();
        println!(
            "{}✓ Flashed {} kernel partitions in {}s -> booted {running}{}",
            c_green(),
            all_pairs.len(),
            now_secs().saturating_sub(t0),
            c_nc()
        );
    } else {
        println!(
            "{}✓ Flashed {} kernel partitions in {}s{}",
            c_green(),
            all_pairs.len(),
            now_secs().saturating_sub(t0),
            c_nc()
        );
    }
    0
}

/// Standalone fast read-only completeness checker (`yv check [targets...|auto|--recent]`).
pub fn cmd_check(ws: &Workspace, args: &[String], recent_min: Option<f64>, offline: bool) -> i32 {
    let mut targets = args.to_vec();
    if targets.iter().any(|a| a == "auto" || a == "--auto") {
        targets.retain(|a| a != "auto" && a != "--auto");
        let auto = resolver::auto_detect_targets(ws);
        step(&format!("[auto] detected targets: {}", auto.join(" ")));
        targets.extend(auto);
    }
    if targets.is_empty() && recent_min.is_none() {
        fail_msg("usage: yv check <targets...|auto> [--recent MIN] [--offline]");
        return 2;
    }

    let plan = resolver::resolve_plan(ws, &targets, recent_min);
    step(&format!(
        "yv check — {} file(s), {} symlink(s), {} missing, {} stale/needs-build",
        plan.files.len(),
        plan.symlinks.len(),
        plan.missing.len(),
        plan.needs_build.len()
    ));

    let mut issues = 0usize;
    for nm in &plan.nomodule {
        println!("  {}[NOMODULE]{} {nm}", c_red(), c_nc());
        issues += 1;
    }
    for (a, p) in &plan.missing {
        println!("  {}[MISSING] {} {a} -> {}", c_red(), c_nc(), p.display());
        issues += 1;
    }
    for (t, r) in &plan.needs_build {
        println!("  {}[REBUILD] {} {t}: {r}", c_yellow(), c_nc());
        issues += 1;
    }

    let adb_online = !offline && ws.adb_raw(&["get-state"]).1.trim() == "device";
    let pairs: Vec<(&Path, &str)> = plan
        .files
        .iter()
        .map(|f| (f.local.as_path(), f.remote.as_str()))
        .collect();
    let guard = resolver::run_pre_push_guards(ws, &pairs, &[], adb_online);
    for w in &guard.warnings {
        note(&format!("[guard] {w}"));
    }
    for e in &guard.errors {
        println!("  {}✗ [guard]{} {e}", c_red(), c_nc());
        issues += 1;
    }

    if issues == 0 && guard.warnings.is_empty() {
        println!("{}✓ All resolved files, companions, ELF DT_NEEDED deps & manifests look complete!{}", c_green(), c_nc());
        0
    } else if issues == 0 {
        println!("{}! {} advisory warning(s) above (0 hard errors){}", c_yellow(), guard.warnings.len(), c_nc());
        0
    } else {
        fail_msg(&format!("{issues} completeness / safety issue(s) found"));
        1
    }
}

pub fn cmd_install(ws: &Workspace, opts: &mut InstallOpts) -> i32 {
    if opts.status_only {
        return cleaner::cmd_clean(ws, &["check".into()]);
    }
    if opts.reset_overlay {
        return cleaner::cmd_clean(ws, &["reset".into()]);
    }

    if opts.use_auto {
        let auto = resolver::auto_detect_targets(ws);
        if auto.is_empty() {
            fail_msg(&format!("No dirty repo targets detected for {}", ws.device));
            return 1;
        }
        step(&format!("[auto] detected targets: {}", auto.join(" ")));
        opts.targets.extend(auto);
    }
    if opts.use_last {
        let lf = ws.ws_root.join(".last_build_targets");
        let Ok(txt) = fs::read_to_string(&lf) else {
            fail_msg("No .last_build_targets yet (run `yv build` first)");
            return 1;
        };
        let last: Vec<String> = txt.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        if last.is_empty() {
            fail_msg("No .last_build_targets yet");
            return 1;
        }
        opts.targets.extend(last);
    }
    if opts.targets.is_empty() && opts.recent_min.is_none() && opts.rm_paths.is_empty() {
        fail_msg("Specify targets, `kernel`, `--rm <path>`, `--last`, `auto`, or `--recent [MIN]`");
        return 2;
    }

    // Kernel target dispatch
    if opts.targets.iter().any(|t| t == "kernel") {
        if opts.targets.len() != 1 || opts.recent_min.is_some() {
            fail_msg("`kernel` cannot be combined with overlay targets");
            return 2;
        }
        return install_kernel(ws, opts);
    }

    // Optional build (-b)
    if opts.do_build && !opts.targets.is_empty() {
        let bt = resolver::expand_build_targets(ws, &opts.targets);
        if !bt.is_empty() {
            let mut bargs = vec!["-q".to_string(), ws.device.clone()];
            bargs.extend(bt);
            let mut reexec = vec!["build".to_string()];
            reexec.extend(bargs.clone());
            let rc = builder::cmd_build(ws, &bargs, &reexec);
            if rc != 0 {
                return rc;
            }
            println!();
        }
    }

    // Plan + auto-build stale/missing companions
    let mut plan = resolver::resolve_plan(ws, &opts.targets, opts.recent_min);
    let mut auto_build: Vec<String> = Vec::new();
    let mut ab_seen = HashSet::new();
    for (t, r) in &plan.needs_build {
        note(&format!("{t}: {r}"));
        if ab_seen.insert(t.clone()) {
            auto_build.push(t.clone());
        }
    }
    for (a, p) in &plan.missing {
        if !a.contains('/') {
            note(&format!("{a}: not built yet ({})", p.display()));
            if ab_seen.insert(a.clone()) {
                auto_build.push(a.clone());
            }
        } else {
            println!("{}! {a}: not built yet: {}{}", c_yellow(), p.display(), c_nc());
        }
    }

    if !auto_build.is_empty() {
        if opts.dry_run {
            note(&format!("dry-run: auto-build would run: {}", auto_build.join(" ")));
        } else {
            step(&format!("[auto-build] {}", auto_build.join(" ")));
            let mut bargs = vec!["-q".to_string(), ws.device.clone()];
            bargs.extend(auto_build);
            let mut reexec = vec!["build".to_string()];
            reexec.extend(bargs.clone());
            let rc = builder::cmd_build(ws, &bargs, &reexec);
            if rc != 0 {
                return rc;
            }
            println!();
            plan = resolver::resolve_plan(ws, &opts.targets, opts.recent_min);
        }
    }

    for nm in &plan.nomodule {
        fail_msg(&format!("No installable files for: {nm}"));
    }
    for (a, p) in &plan.missing {
        println!("{}! {a}: not built yet: {}{}", c_yellow(), p.display(), c_nc());
    }
    if plan.files.is_empty() && plan.symlinks.is_empty() && opts.rm_paths.is_empty() {
        fail_msg("Nothing to push");
        return 1;
    }

    // Validate target partitions
    let mut parts_set: BTreeSet<String> = BTreeSet::new();
    for f in &plan.files {
        let rel = f.remote.trim_start_matches('/');
        let Some(p) = partition_of(rel) else {
            fail_msg(&format!("Partition /{} is not overlaid ({})", rel.split('/').next().unwrap_or(""), f.remote));
            return 1;
        };
        parts_set.insert(p.to_string());
    }
    for s in &plan.symlinks {
        let rel = s.remote.trim_start_matches('/');
        let Some(p) = partition_of(rel) else {
            fail_msg(&format!("Partition not overlaid ({})", s.remote));
            return 1;
        };
        parts_set.insert(p.to_string());
    }
    for rp in &opts.rm_paths {
        if !rp.starts_with('/') {
            fail_msg(&format!("--rm path must be absolute on device: {rp}"));
            return 1;
        }
        let rel = rp.trim_start_matches('/');
        let Some(p) = partition_of(rel) else {
            fail_msg(&format!("Partition not overlaid ({rp})"));
            return 1;
        };
        parts_set.insert(p.to_string());
    }
    let parts: Vec<String> = parts_set.into_iter().collect();

    if let Err(e) = ws.ensure_root() {
        fail_msg(&e);
        return 1;
    }
    if !opts.dry_run {
        if let Err(e) = ensure_overlay(ws, &parts) {
            fail_msg(&e);
            return 1;
        }
    }

    // 16-core parallel host SHA-256 + single batched device sha256sum!
    let mut label = opts.targets.join(" ");
    if let Some(rm) = opts.recent_min {
        if !label.is_empty() {
            label.push(' ');
        }
        label.push_str(&format!("--recent={rm}m"));
    }
    let total_cand = plan.files.len() + plan.symlinks.len();
    step(&format!("Yasvara install — {label} ({total_cand} candidates)"));

    let host_hashes: Vec<String> = par_map(&plan.files, ws.threads, |f| {
        sha256_file(&f.local).unwrap_or_default()
    });

    let mut dev_sums: HashMap<String, String> = HashMap::new();
    if !plan.files.is_empty() {
        let stdin_list: String = plan.files.iter().map(|f| format!("{}\n", f.remote)).collect();
        let (_, dout, _) = ws.adb_shell_stdin("xargs -r sha256sum 2>/dev/null", stdin_list.as_bytes());
        for ln in dout.lines() {
            let mut it = ln.splitn(2, char::is_whitespace);
            if let (Some(sum), Some(path)) = (it.next(), it.next()) {
                let p = path.trim();
                if sum.len() == 64 && !p.is_empty() {
                    dev_sums.insert(p.to_string(), sum.to_ascii_lowercase());
                }
            }
        }
    }

    let mut dev_links: HashMap<String, String> = HashMap::new();
    if !plan.symlinks.is_empty() {
        let stdin_list: String = plan.symlinks.iter().map(|s| format!("{}\n", s.remote)).collect();
        let (_, lout, _) = ws.adb_shell_stdin(
            "while IFS= read -r p; do [ -L \"$p\" ] && printf '%s\\t%s\\n' \"$p\" \"$(readlink \"$p\")\"; done",
            stdin_list.as_bytes(),
        );
        for ln in lout.lines() {
            if let Some((p, t)) = ln.split_once('\t') {
                dev_links.insert(p.to_string(), t.to_string());
            }
        }
    }

    let show_same = opts.verbose || total_cand <= 12;
    let mut changed_files: Vec<&resolver::FileItem> = Vec::new();
    let mut changed_links: Vec<&resolver::SymlinkItem> = Vec::new();
    let mut same_count = 0usize;

    for (f, h_host) in plan.files.iter().zip(host_hashes.iter()) {
        let sz = fs::metadata(&f.local).map(|m| human_size(m.len())).unwrap_or_default();
        if dev_sums.get(&f.remote).is_some_and(|h| h == h_host && !h.is_empty()) {
            same_count += 1;
            if show_same {
                println!("  {sz:>6}  {:<5} {}", "same", f.remote);
            }
        } else {
            println!("  {sz:>6}  {}{:<5}{} {}", c_green(), "push", c_nc(), f.remote);
            changed_files.push(f);
        }
    }
    for sl in &plan.symlinks {
        if dev_links.get(&sl.remote).is_some_and(|t| t == &sl.target) {
            same_count += 1;
            if show_same {
                println!("  {:>6}  {:<5} {} -> {}", "link", "same", sl.remote, sl.target);
            }
        } else {
            println!("  {:>6}  {}{:<5}{} {} -> {}", "link", c_green(), "link", c_nc(), sl.remote, sl.target);
            changed_links.push(sl);
        }
    }

    let mut active_rms: Vec<String> = Vec::new();
    for rp in &opts.rm_paths {
        let (_, out, _) = ws.adb_shell(&format!("[ -e {} -o -L {} ] && echo 1", shell_quote(rp), shell_quote(rp)));
        if out.trim() == "1" {
            println!("  {:>6}  {}{:<5}{} {rp}", "-", c_red(), "rm", c_nc());
            active_rms.push(rp.clone());
        } else if show_same {
            println!("  {:>6}  {:<5} {rp}", "-", "gone");
        }
    }

    if !show_same && same_count > 0 {
        println!("  ({same_count} unchanged skipped; -v to list)");
    }

    let total_changed = changed_files.len() + changed_links.len() + active_rms.len();
    if total_changed == 0 && !opts.force_reboot && !opts.force_full {
        println!("{}✓ Device already matches build (sha256){}", c_green(), c_nc());
        return 0;
    }

    // Pre-push safety & completeness guards (VINTF, init .rc dups + missing bin, DEX CRC, ELF DT_NEEDED!)
    let pairs: Vec<(&Path, &str)> = changed_files
        .iter()
        .map(|f| (f.local.as_path(), f.remote.as_str()))
        .collect();
    let guard = resolver::run_pre_push_guards(ws, &pairs, &active_rms, true);
    for w in &guard.warnings {
        note(&format!("[guard] {w}"));
    }
    for e in &guard.errors {
        println!("  {}✗ [guard]{} {e}", c_red(), c_nc());
    }
    if !guard.errors.is_empty() {
        if opts.force_guard {
            note("[guard] continuing despite errors (--force)");
        } else {
            fail_msg("Pre-push safety guard blocked install to prevent bootloop (fix above or pass --force)");
            return 1;
        }
    }

    // Smart restart planner
    let mut reboot = opts.force_reboot;
    let mut full = opts.force_full;
    let mut reasons: BTreeSet<String> = BTreeSet::new();
    let mut stop_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut kill_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut svcs: BTreeSet<String> = BTreeSet::new();
    let mut libs: Vec<String> = Vec::new();
    let mut bins: Vec<String> = Vec::new();
    let mut selinux_cnt = 0usize;
    let mut props_cnt = 0usize;

    let has_apk = changed_files.iter().any(|f| f.remote.ends_with(".apk"));
    let mut pkg_of: HashMap<String, String> = HashMap::new();
    if has_apk {
        let (_, pout, _) = ws.adb_shell("pm list packages -f");
        for ln in pout.lines() {
            if let Some(rest) = ln.strip_prefix("package:") {
                if let Some((path, pkg)) = rest.rsplit_once('=') {
                    pkg_of.insert(path.to_string(), pkg.to_string());
                }
            }
        }
    }

    for f in &changed_files {
        let r = f.remote.as_str();
        if r.ends_with(".apk") {
            match pkg_of.get(r) {
                None => {
                    reboot = true;
                    reasons.insert(format!("new-apk:{}", Path::new(r).file_name().unwrap_or_default().to_string_lossy()));
                }
                Some(pkg) => {
                    // Compare AndroidManifest.xml CRC32 in pure Rust vs device unzip
                    let local_mcrc = zip_entry_crcs(&f.local)
                        .into_iter()
                        .find(|(n, _)| n == "AndroidManifest.xml")
                        .map(|(_, c)| c);
                    let dev_msha = ws
                        .adb_shell(&format!("unzip -p {} AndroidManifest.xml 2>/dev/null | sha256sum", shell_quote(r)))
                        .1;
                    let local_msha = run_cmd("unzip", &["-p", &f.local.to_string_lossy(), "AndroidManifest.xml"], &ws.ws_root, None).1;
                    let same_manifest = if local_mcrc.is_some() && !local_msha.is_empty() {
                        let lh = hex_encode(&sha256_bytes(local_msha.as_bytes()));
                        dev_msha.split_whitespace().next() == Some(lh.as_str())
                    } else {
                        true
                    };
                    if !same_manifest {
                        reboot = true;
                        reasons.insert(format!("manifest:{pkg}"));
                    } else if pkg == "com.android.systemui" {
                        kill_pkgs.insert(pkg.clone());
                    } else {
                        stop_pkgs.insert(pkg.clone());
                    }
                }
            }
        } else if r.contains("/oat/") || r.ends_with(".prof") || r.ends_with(".bprof") {
            // companion artifact
        } else if r.contains("/etc/selinux/") {
            selinux_cnt += 1;
            full = true;
        } else if r.ends_with("/build.prop") || r.ends_with("/default.prop") || r.ends_with(".prop") {
            props_cnt += 1;
            full = true;
        } else if is_boot_only(r) {
            full = true;
            reasons.insert(Path::new(r).file_name().unwrap_or_default().to_string_lossy().into_owned());
        } else if r.ends_with(".so") {
            libs.push(r.to_string());
        } else if r.contains("/bin/") {
            bins.push(r.to_string());
        } else {
            reboot = true;
            reasons.insert(Path::new(r).file_name().unwrap_or_default().to_string_lossy().into_owned());
        }
    }
    for sl in &changed_links {
        if sl.remote.contains("/etc/selinux/") {
            selinux_cnt += 1;
            full = true;
        } else if sl.remote.ends_with(".so") {
            libs.push(sl.remote.clone());
        }
    }
    if selinux_cnt > 0 {
        reasons.insert(format!("selinux({selinux_cnt})"));
    }
    if props_cnt > 0 {
        reasons.insert(format!("props({props_cnt})"));
    }

    // /proc maps scan for loaded libs when not already doing full reboot
    if !full && !libs.is_empty() {
        let args_str: String = libs.iter().map(|l| shell_quote(l)).collect::<Vec<_>>().join(" ");
        let script = format!(
            "svcs=$(getprop | sed -n 's/^\\[init\\.svc_debug_pid\\.\\(.*\\)\\]: \\[\\([0-9]*\\)\\]$/\\2 \\1/p'); \
             for lib in {args_str}; do \
               for maps in $(grep -lF \"$lib\" /proc/[0-9]*/maps 2>/dev/null); do \
                 p=${{maps%/maps}}; svc=$(echo \"$svcs\" | sed -n \"s/^${{p#/proc/}} //p\" | head -n1); \
                 echo \"$lib $(stat -c %u \"$p\") ${{svc:--}} $(tr '\\0' '\\n' < \"$p/cmdline\" | head -n1)\"; \
               done; \
             done"
        );
        let (_, out, _) = ws.adb_shell(&script);
        let mut boot_cnt: BTreeMap<String, usize> = BTreeMap::new();
        for ln in out.lines() {
            let toks: Vec<&str> = ln.split_whitespace().collect();
            if toks.len() < 4 {
                continue;
            }
            let (lib, uid_s, svc, name) = (toks[0], toks[1], toks[2], toks[3]);
            let uid = uid_s.parse::<u32>().unwrap_or(0);
            if uid >= 10000 && !name.contains("zygote") {
                let pkg = name.split(':').next().unwrap_or(name);
                if pkg == "com.android.systemui" {
                    kill_pkgs.insert(pkg.to_string());
                } else {
                    stop_pkgs.insert(pkg.to_string());
                }
            } else if svc != "-"
                && !svc.starts_with("zygote")
                && svc != "surfaceflinger"
                && !svc.ends_with("servicemanager")
            {
                svcs.insert(svc.to_string());
            } else {
                reboot = true;
                let bn = Path::new(lib).file_name().unwrap_or_default().to_string_lossy().into_owned();
                *boot_cnt.entry(bn).or_insert(0) += 1;
            }
        }
        for (bn, cnt) in boot_cnt {
            reasons.insert(format!("{bn}({cnt}p)"));
        }
    }

    if !full && !bins.is_empty() {
        let args_str: String = bins.iter().map(|b| shell_quote(b)).collect::<Vec<_>>().join(" ");
        let script = format!(
            "getprop | sed -n 's/^\\[init\\.svc_debug_pid\\.\\(.*\\)\\]: \\[\\([0-9]*\\)\\]$/\\1 \\2/p' | \
             while read -r svc pid; do exe=$(readlink \"/proc/$pid/exe\"); \
               for bin in {args_str}; do [ \"${{exe% (deleted)}}\" = \"$bin\" ] && echo \"$bin $svc\"; done; \
             done"
        );
        let (_, out, _) = ws.adb_shell(&script);
        for ln in out.lines() {
            let toks: Vec<&str> = ln.split_whitespace().collect();
            if toks.len() >= 2 {
                let svc = toks[1];
                if svc.starts_with("zygote") || svc == "surfaceflinger" || svc.ends_with("servicemanager") || svc == "netd" {
                    reboot = true;
                    reasons.insert(svc.to_string());
                } else {
                    svcs.insert(svc.to_string());
                }
            }
        }
    }

    for rp in &active_rms {
        if rp.contains("/etc/vintf/")
            || rp.contains("/etc/init/")
            || rp.starts_with("/system/framework/")
            || rp.contains("/etc/selinux/")
            || rp.contains("/priv-app/")
            || rp.contains("/app/")
        {
            full = true;
            reasons.insert(format!("rm:{}", Path::new(rp).file_name().unwrap_or_default().to_string_lossy()));
        }
    }

    let rlist: Vec<String> = reasons.into_iter().collect();
    if opts.dry_run {
        println!("\nDry run ({total_changed} to apply, {same_count} unchanged, hash=sha256).");
        if opts.no_reboot {
            println!("  restart: skipped (--no-reboot)");
        } else if full {
            println!("  restart: full reboot [{}]", if rlist.is_empty() { "asked with -R".into() } else { rlist.join(" ") });
        } else if reboot {
            println!("  restart: svcs=[{}] -> soft reboot [{}]", svcs.iter().cloned().collect::<Vec<_>>().join(" "), rlist.join(" "));
        } else {
            println!(
                "  restart: svcs=[{}] kill=[{}] stop=[{}]",
                svcs.iter().cloned().collect::<Vec<_>>().join(" "),
                kill_pkgs.iter().cloned().collect::<Vec<_>>().join(" "),
                stop_pkgs.iter().cloned().collect::<Vec<_>>().join(" ")
            );
        }
        return 0;
    }

    // Push files & symlinks
    let t0 = now_secs();
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    for f in &changed_files {
        if let Some(par) = Path::new(&f.remote).parent() {
            dirs.insert(par.to_string_lossy().into_owned());
        }
    }
    for sl in &changed_links {
        if let Some(par) = Path::new(&sl.remote).parent() {
            dirs.insert(par.to_string_lossy().into_owned());
        }
    }
    if !dirs.is_empty() {
        let dir_in: String = dirs.iter().map(|d| format!("{d}\n")).collect();
        let _ = ws.adb_shell_stdin("xargs -r mkdir -p", dir_in.as_bytes());
    }

    let mut purge_cmds = Vec::new();
    let mut restore_files = Vec::new();
    let mut restore_links = Vec::new();

    for f in &changed_files {
        let (rc, _, err) = ws.adb_raw(&["push", &f.local.to_string_lossy(), &f.remote]);
        if rc != 0 {
            fail_msg(&format!("adb push failed: {} ({})", f.remote, err.trim()));
            return 1;
        }
        restore_files.push(f.remote.as_str());
        if f.remote.ends_with(".capex") || f.remote.ends_with(".apex") {
            let bn = Path::new(&f.remote).file_stem().and_then(|s| s.to_str()).unwrap_or("");
            purge_cmds.push(format!(
                "rm -rf /data/apex/decompressed/{bn}@*.decompressed.apex /data/misc/apexdata/{bn}/dalvik-cache/*"
            ));
        } else if f.remote.ends_with(".jar") || f.remote.ends_with(".apk") {
            let ldir = f.local.parent().unwrap_or(Path::new(""));
            let rdir = Path::new(&f.remote).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            let stem = Path::new(&f.remote).file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if !ldir.join("oat").is_dir() && rdir != "/system/framework" {
                purge_cmds.push(format!("rm -f {rdir}/oat/*/{stem}.*"));
            }
            if stem.contains("CarrierConfig") {
                purge_cmds.push("rm -f /data/user_de/0/com.android.phone/files/carrierconfig-*.xml".into());
            }
        }
    }

    for sl in &changed_links {
        let (rc, _, _) = ws.adb_shell(&format!("ln -sfn {} {}", shell_quote(&sl.target), shell_quote(&sl.remote)));
        if rc != 0 {
            fail_msg(&format!("symlink failed: {} -> {}", sl.remote, sl.target));
            return 1;
        }
        restore_links.push(sl.remote.as_str());
    }

    for rp in &active_rms {
        if ws.adb_shell(&format!("rm -rf {}", shell_quote(rp))).0 != 0 {
            fail_msg(&format!("whiteout rm failed: {rp}"));
            return 1;
        }
    }

    if !purge_cmds.is_empty() {
        let _ = ws.adb_shell(&purge_cmds.join("; "));
    }
    if !restore_files.is_empty() {
        let rf_in: String = restore_files.iter().map(|p| format!("{p}\n")).collect();
        if ws.adb_shell_stdin("xargs -r restorecon -F", rf_in.as_bytes()).0 != 0 {
            note("restorecon failed (check: adb shell ls -Z)");
        }
    }
    if !restore_links.is_empty() {
        let rl_in: String = restore_links.iter().map(|p| format!("{p}\n")).collect();
        let _ = ws.adb_shell_stdin("xargs -r restorecon -Fh", rl_in.as_bytes());
    }
    let _ = ws.adb_shell("sync");

    // Restart
    let reset_strikes = || {
        for k in ["yasvara_lock_strikes", "yasvara_theme_strikes", "yasvara_color_strikes"] {
            let v = ws.adb_shell(&format!("settings get global {k}")).1;
            let vt = v.trim();
            if vt != "null" && vt != "0" && !vt.is_empty() {
                let _ = ws.adb_shell(&format!("settings put global {k} 0"));
            }
        }
    };
    let restart_svcs = || -> Result<(), String> {
        for svc in &svcs {
            step(&format!("[restart] service {svc}"));
            let old = ws.adb_shell(&format!("getprop init.svc_debug_pid.{svc}")).1.trim().to_string();
            let _ = ws.adb_shell(&format!("setprop ctl.restart {svc}"));
            let mut ok = false;
            for _ in 0..15 {
                let newp = ws.adb_shell(&format!("getprop init.svc_debug_pid.{svc}")).1.trim().to_string();
                if !newp.is_empty() && newp != old {
                    ok = true;
                    break;
                }
                thread::sleep(Duration::from_secs(1));
            }
            if !ok {
                return Err(format!("{svc} did not come back (adb logcat -b crash)"));
            }
        }
        Ok(())
    };

    if opts.no_reboot {
        step("[restart] skipped (--no-reboot)");
    } else if full {
        step(&format!("[restart] full reboot [{}]", if rlist.is_empty() { "asked with -R".into() } else { rlist.join(" ") }));
        reset_strikes();
        let _ = ws.adb_raw(&["reboot"]);
        ws.wait_boot();
        let _ = ws.ensure_root();
        note("full reboot done (unlock screen)");
    } else if reboot {
        if let Err(e) = restart_svcs() {
            fail_msg(&e);
            return 1;
        }
        step(&format!("[restart] soft reboot [{}]", rlist.join(" ")));
        reset_strikes();
        let old = ws.adb_shell("pidof system_server").1.trim().to_string();
        let _ = ws.adb_shell("stop");
        let _ = ws.adb_shell("start");
        let mut ok = false;
        for _ in 0..90 {
            let newp = ws.adb_shell("pidof system_server").1.trim().to_string();
            if !newp.is_empty() && newp != old {
                if ws.adb_shell("pm path android").0 == 0 && !ws.adb_shell("pidof com.android.systemui").1.trim().is_empty() {
                    ok = true;
                    break;
                }
            }
            thread::sleep(Duration::from_secs(2));
        }
        if !ok {
            fail_msg("framework not back after soft reboot");
            return 1;
        }
        note("soft reboot done (unlock screen)");
    } else {
        if let Err(e) = restart_svcs() {
            fail_msg(&e);
            return 1;
        }
        for pkg in &stop_pkgs {
            step(&format!("[restart] force-stop {pkg}"));
            let _ = ws.adb_shell(&format!("am force-stop {pkg}"));
        }
        if !kill_pkgs.is_empty() {
            reset_strikes();
        }
        for pkg in &kill_pkgs {
            step(&format!("[restart] kill {pkg}"));
            let old = ws.adb_shell(&format!("pidof {pkg}")).1.trim().to_string();
            if !old.is_empty() {
                let _ = ws.adb_shell(&format!("kill {old}"));
            }
            let mut ok = false;
            for _ in 0..30 {
                let newp = ws.adb_shell(&format!("pidof {pkg}")).1.trim().to_string();
                if !newp.is_empty() && newp != old {
                    ok = true;
                    break;
                }
                thread::sleep(Duration::from_secs(1));
            }
            if !ok {
                fail_msg(&format!("{pkg} did not come back (adb logcat -b crash)"));
                return 1;
            }
        }
    }

    for k in ["yasvara_lock_safe_mode", "yasvara_theme_safe", "yasvara_color_safe"] {
        if ws.adb_shell(&format!("settings get global {k}")).1.trim() == "1" {
            note(&format!("safe mode on: {k}=1 (adb shell settings put global {k} 0)"));
        }
    }

    println!(
        "{}✓ Installed {} files + {} links in {}s (sha256){}",
        c_green(),
        changed_files.len(),
        changed_links.len(),
        now_secs().saturating_sub(t0),
        c_nc()
    );
    println!("  Crashes: adb logcat -b crash -d | tail    Before OTA: yv clean reset");
    0
}
