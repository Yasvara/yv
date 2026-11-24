use std::io::{self, Write};
use std::thread;
use std::time::Duration;

use crate::util::*;

const KNOWN_PKGS: &[(&str, &str)] = &[("Laras", "org.yasvara.laras")];

fn resolve_pkg(name: &str) -> &str {
    KNOWN_PKGS
        .iter()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| *v)
        .unwrap_or(name)
}

fn confirm(prompt: &str, assume_yes: bool) -> bool {
    if assume_yes {
        return true;
    }
    print!("{prompt} [y/N] ");
    let _ = io::stdout().flush();
    let mut ans = String::new();
    let _ = io::stdin().read_line(&mut ans);
    matches!(ans.trim(), "y" | "Y" | "yes" | "YES")
}

fn check_overlay(ws: &Workspace) -> bool {
    let mut found = false;
    let (_, mounts, _) = ws.adb_shell("grep -E '^overlay ' /proc/mounts");
    println!("── overlayfs ────────────────────────────────────────────");
    if !mounts.trim().is_empty() {
        found = true;
        for ln in mounts.lines() {
            if let Some(mp) = ln.split_whitespace().nth(1) {
                println!("  ! mounted: {mp}");
            }
        }
    } else {
        println!("  {}✓{} no active overlay mounts", c_green(), c_nc());
    }

    println!("\n── upperdir (overlaid files shadowing ROM) ──────────────");
    let (_, upper, _) = ws.adb_shell("ls -d /mnt/scratch/overlay/*/upper /data/gsi/remount/overlay/*/upper 2>/dev/null");
    let dirs: Vec<&str> = upper.lines().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if !dirs.is_empty() {
        for d in dirs {
            let (_, flist, _) = ws.adb_shell(&format!("find {} \\( -type f -o -type l \\) 2>/dev/null", shell_quote(d)));
            let items: Vec<&str> = flist.lines().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
            if !items.is_empty() {
                found = true;
                println!("  ! {d} ({} entries)", items.len());
                for it in items.iter().take(40) {
                    println!("      {it}");
                }
                if items.len() > 40 {
                    println!("      ... (+{} more)", items.len() - 40);
                }
            }
        }
    }
    if !found {
        println!("  {}✓{} no overlaid files in upperdir", c_green(), c_nc());
    }

    println!("\n── scratch / verity ─────────────────────────────────────");
    let (_, scratch, _) = ws.adb_shell("ls -l /dev/block/by-name/scratch 2>/dev/null");
    if !scratch.trim().is_empty() {
        println!("  ! scratch partition present: {}", scratch.trim());
    } else {
        println!("  {}✓{} no scratch partition", c_green(), c_nc());
    }
    let verity = ws.adb_shell("getprop ro.boot.veritymode").1;
    let vboot = ws.adb_shell("getprop ro.boot.verifiedbootstate").1;
    println!("  verity      : {}", verity.trim());
    println!("  verifiedboot: {}", vboot.trim());
    found
}

fn check_apps(ws: &Workspace) {
    println!("\n── /data APK overrides ──────────────────────────────────");
    let mut clean = true;
    for &(name, pkg) in KNOWN_PKGS {
        let (_, out, _) = ws.adb_shell(&format!("pm path {pkg}"));
        let path = out.lines().next().unwrap_or("").trim().strip_prefix("package:").unwrap_or("");
        if path.is_empty() {
            println!("  · {name} — not installed");
        } else if path.starts_with("/data/") {
            clean = false;
            println!("  ! {name} — /data override shadows ROM: {path}");
        } else {
            println!("  {}✓{} {name} — ROM image ({path})", c_green(), c_nc());
        }
    }
    if !clean {
        println!("  -> remove override: yv clean app <Name>");
    }
}

fn reset_overlay_fast(ws: &Workspace, dry_run: bool) -> i32 {
    let (_, overlaid, _) = ws.adb_shell(
        "for p in /mnt/scratch/overlay/*/upper; do [ -d \"$p\" ] && find \"$p\" \\( -type f -o -type l \\) 2>/dev/null; done",
    );
    let items: Vec<String> = overlaid
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .map(|l| {
            if let Some(rest) = l.strip_prefix("/mnt/scratch/overlay/") {
                if let Some((part, tail)) = rest.split_once("/upper") {
                    return format!("/{part}{tail}");
                }
            }
            l.to_string()
        })
        .collect();
    if items.is_empty() {
        println!("No overlaid files: device runs the flashed image.");
        return 0;
    }
    step(&format!("[reset] removing {} overlaid entries, then rebooting", items.len()));
    if dry_run {
        for it in &items {
            println!("  {it}");
        }
        return 0;
    }
    let _ = ws.adb_shell("for p in /mnt/scratch/overlay/*/upper; do [ -d \"$p\" ] && rm -rf \"$p\"/* \"$p\"/.[!.]*; done; sync");
    let _ = ws.adb_raw(&["reboot"]);
    ws.wait_boot();
    println!("{}✓ Overlays cleared: back to flashed image{}", c_green(), c_nc());
    0
}

fn remove_overlay_full(ws: &Workspace, assume_yes: bool) -> i32 {
    let _ = check_overlay(ws);
    if !confirm("Tear down all overlays and REBOOT device?", assume_yes) {
        println!("Cancelled.");
        return 0;
    }
    step("[overlay] adb enable-verity (official teardown)");
    let (_, out, err) = ws.adb_raw(&["enable-verity"]);
    for ln in out.lines().chain(err.lines()) {
        if !ln.trim().is_empty() {
            println!("  {ln}");
        }
    }
    step("[overlay] clearing upperdir leftovers");
    let _ = ws.adb_shell("rm -rf /mnt/scratch/overlay /data/gsi/remount/overlay /cache/overlay; sync");
    step("[reboot] rebooting device...");
    let _ = ws.adb_raw(&["reboot"]);
    ws.wait_boot();
    let _ = ws.ensure_root();
    thread::sleep(Duration::from_secs(2));
    if !ws.adb_shell("ls /dev/block/by-name/scratch 2>/dev/null").1.trim().is_empty() {
        note("scratch partition still exists in super (optional cleanup via fastbootd: fastboot delete-logical-partition scratch)");
    }
    println!("\nPost-reboot verification:");
    check_overlay(ws);
    0
}

fn remove_app(ws: &Workspace, name: &str) -> i32 {
    if name.is_empty() {
        fail_msg("usage: yv clean app <Laras|pkg.name>");
        return 2;
    }
    let pkg = resolve_pkg(name);
    let path = ws
        .adb_shell(&format!("pm path {pkg}"))
        .1
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .strip_prefix("package:")
        .unwrap_or("")
        .to_string();
    if path.is_empty() {
        println!("  {pkg} is not installed.");
        return 0;
    }
    if !path.starts_with("/data/") {
        println!("{}✓ {pkg} already uses ROM version ({path}){}", c_green(), c_nc());
        return 0;
    }
    step(&format!("[app] removing /data override for {pkg}"));
    let _ = ws.adb_shell(&format!("am force-stop {pkg}"));
    let (_, out, _) = ws.adb_shell(&format!("pm uninstall -k --user 0 {pkg}"));
    if !out.trim().is_empty() {
        println!("  {}", out.trim());
    }
    let _ = ws.adb_shell(&format!("rm -rf /data/app/~~*/{pkg}-*"));
    let after = ws
        .adb_shell(&format!("pm path {pkg}"))
        .1
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .strip_prefix("package:")
        .unwrap_or("")
        .to_string();
    if after.is_empty() {
        note(&format!("{pkg} hidden for user 0; restore with `yv clean restore {name}`"));
    } else if after.starts_with("/data/") {
        fail_msg(&format!("Still overridden at {after}"));
        return 1;
    } else {
        println!("{}✓ Restored ROM version: {after}{}", c_green(), c_nc());
    }
    0
}

fn restore_app(ws: &Workspace, name: &str) -> i32 {
    let pkg = resolve_pkg(name);
    let cur = ws.adb_shell(&format!("pm path {pkg}")).1;
    if !cur.trim().is_empty() {
        println!("{}✓ {pkg} already active: {}{}", c_green(), cur.trim(), c_nc());
        return 0;
    }
    if ws.adb_shell(&format!("pm list packages -u {pkg}")).1.trim().is_empty() {
        fail_msg(&format!("{pkg} not present in ROM image"));
        return 1;
    }
    step(&format!("[restore] pm install-existing --user 0 {pkg}"));
    let (_, out, _) = ws.adb_shell(&format!("pm install-existing --user 0 {pkg}"));
    println!("  {}", out.trim());
    0
}

pub fn cmd_clean(ws: &Workspace, args: &[String]) -> i32 {
    let mut assume_yes = false;
    let mut dry_run = false;
    let mut pos: Vec<&str> = Vec::new();
    for a in args {
        match a.as_str() {
            "-y" | "--yes" => assume_yes = true,
            "-n" | "--dry-run" => dry_run = true,
            _ => pos.push(a.as_str()),
        }
    }
    let sub = pos.first().copied().unwrap_or("check");
    if ws.adb_raw(&["get-state"]).1.trim() != "device" {
        fail_msg("No ADB device connected.");
        return 1;
    }
    let _ = ws.ensure_root();

    match sub {
        "check" | "status" => {
            let _ = check_overlay(ws);
            check_apps(ws);
            0
        }
        "reset" => reset_overlay_fast(ws, dry_run),
        "overlay" => remove_overlay_full(ws, assume_yes),
        "app" => remove_app(ws, pos.get(1).copied().unwrap_or("")),
        "restore" => {
            if let Some(&nm) = pos.get(1) {
                restore_app(ws, nm)
            } else {
                let mut rc = 0;
                for &(nm, _) in KNOWN_PKGS {
                    rc |= restore_app(ws, nm);
                }
                rc
            }
        }
        "all" => {
            for &(nm, _) in KNOWN_PKGS {
                let _ = remove_app(ws, nm);
            }
            println!();
            remove_overlay_full(ws, assume_yes)
        }
        _ => {
            fail_msg("usage: yv clean [check|reset|overlay|app <Name>|restore [Name]|all] [-y]");
            2
        }
    }
}
