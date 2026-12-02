mod builder;
mod cleaner;
mod elf;
mod extras;
mod installer;
mod kernel_pkg;
mod lp_cow;
mod ota;
mod resolver;
mod sdk;
mod util;

use std::env;
use std::path::{Path, PathBuf};
use std::process;

use installer::InstallOpts;
use util::Workspace;

const HELP: &str = r#"yv (yv-cli) -- unified zero-dependency Rust ROM build, overlayfs deploy, completeness guard & CoW kernel flasher

USAGE:
  yv [-d <device>] [-s <serial>] <command> [args...]

COMMANDS:
  build   [onyx|grus] [user|userdebug|eng] [gms|vanilla] [clean] [-q|-v] [targets...]
          Soong/Ninja mka build (systemd-run MemoryHigh cgroup + OOM -j/2 retry),
          standalone `kbuild` / `extmod` bypass w/ `kawal port build-diag`,
          aliases: `auto`, `integrity`, `kernel`, `sepolicy`, `props`, `<part>/...`

  install [flags] <targets...|kernel|auto|--last|--recent [MIN]|--rm <path>>
          16-core SHA-256 diff + overlayfs pusher with pre-push completeness guards
          (ELF64/32 DT_NEEDED missing-lib, VINTF dup HAL, init .rc dup + missing bin,
          ZIP DEX CRC32 <-> boot-*.oat, SELinux sha256) & smart minimal restart.
          `yv install kernel` uses pure-Rust AOSP liblp CoW in-OS super flashing
          (1 reboot, 0 fastbootd, SHA-256 skip, kawal img-audit, game guard, auto-fallback).
          Flags: -b build | -n dry-run | -v verbose | -r soft | -R full | --no-reboot
                 --fastboot force fastbootd | --force bypass guards | --rm <path>
                 --status | --reset | -s <serial>

  check   <targets...|auto> [--recent MIN] [--offline]
          Instant read-only missing-file, companion, ELF DT_NEEDED & bootloop guard audit

  clean   [check|reset|overlay|app <Name>|restore [Name]|all] [-y] [-n]
          Unified overlayfs teardown + /data APK override cleanup (replaces uninstall.sh)

  context [-o context.txt] [-r] [--note TEXT] [-f list.txt] [--dry-run] FILE...
          Pack complete source files into a single context bundle

  props   list [SUBSTR] | drop <SUBSTR> [--yes]
          Inspect or drop entries in /data/property/persistent_properties (protobuf)

  ota     inspect | index | plan | push [flags] <ota.zip|payload.bin>
          Yasvara Pasang 7-Layer Hyper-Flash live CoW OTA tools (0 recovery, 0 VAB merge)

  kernel  package | flash | info   [--no-build] [--zip pkg.zip] [--no-reboot] [--dry-run]
          Drago kernel packages: signed AOSP partial payload (no AnyKernel), installed live
          by Pasang on the inactive slot (~40 MB push, untouched partitions carried over)

  sdk     export | publish [--build] [--tag <tag>] [--repo <owner/name>] [--out <dir>]
          Export & publish yasvara-app-sdk (stubs, AARs, AIDL, arm64 JNI) for standalone Gradle CI

  lp-selftest <1MiB_super_meta.bin>
          Verify byte-exact AOSP liblp v10.x roundtrip + CoW extent allocation + lpdump

COMPATIBILITY SHIMS (via argv[0] symlinks):
  ./build.sh ...     -> yv build ...
  ./install.sh ...   -> yv install ...
  ./uninstall.sh ... -> yv clean ...
"#;

fn strip_global_flags(
    args: &[String],
    mut dev: Option<String>,
    mut ser: Option<String>,
) -> (Option<String>, Option<String>, Vec<String>) {
    let mut rem = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--device" if i + 1 < args.len() => {
                dev = Some(args[i + 1].clone());
                i += 2;
                continue;
            }
            "-s" | "--serial" if i + 1 < args.len() => {
                ser = Some(args[i + 1].clone());
                i += 2;
                continue;
            }
            s if s.starts_with("--serial=") => {
                ser = Some(s["--serial=".len()..].to_string());
                i += 1;
                continue;
            }
            s if s.starts_with("--device=") => {
                dev = Some(s["--device=".len()..].to_string());
                i += 1;
                continue;
            }
            _ => rem.push(args[i].clone()),
        }
        i += 1;
    }
    (dev, ser, rem)
}

fn parse_install_args(args: &[String]) -> Result<(Option<String>, Option<String>, InstallOpts), i32> {
    let mut opts = InstallOpts::default();
    let mut dev_ov = None;
    let mut ser_ov = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{HELP}");
                return Err(0);
            }
            "-b" | "--build" => opts.do_build = true,
            "-n" | "--dry-run" => opts.dry_run = true,
            "-v" | "--verbose" => opts.verbose = true,
            "-r" | "--reboot" => opts.force_reboot = true,
            "-R" | "--full-reboot" => opts.force_full = true,
            "--no-reboot" => opts.no_reboot = true,
            "--force" => opts.force_guard = true,
            "--fastboot" | "--fastbootd" => opts.force_fastboot = true,
            "--last" => opts.use_last = true,
            "auto" | "--auto" => opts.use_auto = true,
            "--status" => opts.status_only = true,
            "--reset" => opts.reset_overlay = true,
            "-d" | "--device" if i + 1 < args.len() => {
                dev_ov = Some(args[i + 1].clone());
                i += 1;
            }
            "-s" | "--serial" if i + 1 < args.len() => {
                ser_ov = Some(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--serial=") => ser_ov = Some(s["--serial=".len()..].to_string()),
            "--rm" | "--whiteout" if i + 1 < args.len() => {
                opts.rm_paths.push(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--rm=") => opts.rm_paths.push(s["--rm=".len()..].to_string()),
            s if s.starts_with("--whiteout=") => opts.rm_paths.push(s["--whiteout=".len()..].to_string()),
            "--recent" => {
                if i + 1 < args.len() && args[i + 1].parse::<f64>().is_ok() {
                    opts.recent_min = args[i + 1].parse().ok();
                    i += 1;
                } else {
                    opts.recent_min = Some(30.0);
                }
            }
            s if s.starts_with("--recent=") => {
                opts.recent_min = s["--recent=".len()..].parse().ok().or(Some(30.0));
            }
            other if other.starts_with('-') => {
                eprintln!("Unknown option: {other} (see --help)");
                return Err(2);
            }
            other => opts.targets.push(other.to_string()),
        }
        i += 1;
    }
    Ok((dev_ov, ser_ov, opts))
}

fn main() {
    #[cfg(unix)]
    unsafe {
        unsafe extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
        }
        signal(13, 0);
    }

    let raw_all: Vec<String> = env::args().collect();
    let argv0 = Path::new(raw_all.first().map(|s| s.as_str()).unwrap_or("yv"))
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("yv");
    let raw: Vec<String> = raw_all.iter().skip(1).cloned().collect();

    // Backward-compatible argv[0] dispatch for `./build.sh`, `./install.sh`, `./uninstall.sh`!
    let (cmd, rest, global_dev, global_ser) = match argv0 {
        "build.sh" => ("build".to_string(), raw, None, None),
        "install.sh" => ("install".to_string(), raw, None, None),
        "uninstall.sh" => ("clean".to_string(), raw, None, None),
        _ => {
            if raw.is_empty() || raw[0] == "-h" || raw[0] == "--help" {
                print!("{HELP}");
                return;
            }
            let mut g_dev = None;
            let mut g_ser = None;
            let mut idx = 0;
            while idx < raw.len() {
                if (raw[idx] == "-d" || raw[idx] == "--device") && idx + 1 < raw.len() {
                    g_dev = Some(raw[idx + 1].clone());
                    idx += 2;
                } else if (raw[idx] == "-s" || raw[idx] == "--serial") && idx + 1 < raw.len() {
                    g_ser = Some(raw[idx + 1].clone());
                    idx += 2;
                } else {
                    break;
                }
            }
            if idx >= raw.len() {
                print!("{HELP}");
                process::exit(1);
            }
            (raw[idx].clone(), raw[idx + 1..].to_vec(), g_dev, g_ser)
        }
    };

    let rc = match cmd.as_str() {
        "build" | "b" => {
            if rest.first().is_some_and(|a| a == "-h" || a == "--help") {
                print!("{HELP}");
                0
            } else {
                let ws = Workspace::detect(global_dev.as_deref(), global_ser.as_deref());
                let mut reexec = vec!["build".to_string()];
                reexec.extend(rest.clone());
                builder::cmd_build(&ws, &rest, &reexec)
            }
        }
        "install" | "i" | "push" => match parse_install_args(&rest) {
            Err(code) => code,
            Ok((d_ov, s_ov, mut opts)) => {
                let ws = Workspace::detect(
                    d_ov.as_deref().or(global_dev.as_deref()),
                    s_ov.as_deref().or(global_ser.as_deref()),
                );
                installer::cmd_install(&ws, &mut opts)
            }
        },
        "check" | "c" => {
            let mut recent_min = None;
            let mut offline = false;
            let mut ser_ov = global_ser.clone();
            let mut dev_ov = global_dev.clone();
            let mut targets = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--offline" => offline = true,
                    "-s" | "--serial" if i + 1 < rest.len() => {
                        ser_ov = Some(rest[i + 1].clone());
                        i += 1;
                    }
                    "-d" | "--device" if i + 1 < rest.len() => {
                        dev_ov = Some(rest[i + 1].clone());
                        i += 1;
                    }
                    "--recent" => {
                        if i + 1 < rest.len() && rest[i + 1].parse::<f64>().is_ok() {
                            recent_min = rest[i + 1].parse().ok();
                            i += 1;
                        } else {
                            recent_min = Some(30.0);
                        }
                    }
                    other => targets.push(other.to_string()),
                }
                i += 1;
            }
            let ws = Workspace::detect(dev_ov.as_deref(), ser_ov.as_deref());
            installer::cmd_check(&ws, &targets, recent_min, offline)
        }
        "clean" | "uninstall" => {
            let (d, s, rem) = strip_global_flags(&rest, global_dev, global_ser);
            let ws = Workspace::detect(d.as_deref(), s.as_deref());
            cleaner::cmd_clean(&ws, &rem)
        }
        "context" => {
            let ws = Workspace::detect(global_dev.as_deref(), global_ser.as_deref());
            extras::cmd_context(&ws, &rest)
        }
        "props" => {
            let (d, s, rem) = strip_global_flags(&rest, global_dev, global_ser);
            let ws = Workspace::detect(d.as_deref(), s.as_deref());
            extras::cmd_props(&ws, &rem)
        }
        "ota" => {
            let (d, s, rem) = strip_global_flags(&rest, global_dev, global_ser);
            let ws = Workspace::detect(d.as_deref(), s.as_deref());
            ota::cmd_ota(&ws, &rem)
        }
        "kernel" => {
            let (d, s, rem) = strip_global_flags(&rest, global_dev, global_ser);
            let ws = Workspace::detect(d.as_deref(), s.as_deref());
            kernel_pkg::cmd_kernel(&ws, &rem)
        }
        "sdk" => {
            let (d, s, rem) = strip_global_flags(&rest, global_dev, global_ser);
            let ws = Workspace::detect(d.as_deref(), s.as_deref());
            sdk::cmd_sdk(&ws, &rem)
        }
        "lp-selftest" => {
            let (d, s, rem) = strip_global_flags(&rest, global_dev, global_ser);
            let ws = Workspace::detect(d.as_deref(), s.as_deref());
            let Some(p) = rem.first() else {
                eprintln!("usage: yv lp-selftest <1MiB_super_meta.bin>");
                process::exit(2);
            };
            lp_cow::cmd_self_test(&ws, &PathBuf::from(p))
        }
        "auto-targets" => {
            let (d, s, _) = strip_global_flags(&rest, global_dev, global_ser);
            let ws = Workspace::detect(d.as_deref(), s.as_deref());
            for t in resolver::auto_detect_targets(&ws) {
                println!("{t}");
            }
            0
        }
        other => {
            eprintln!("Unknown command: {other}\n");
            print!("{HELP}");
            2
        }
    };
    process::exit(rc);
}
