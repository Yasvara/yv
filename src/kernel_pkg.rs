// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `yv kernel package|flash` -- Drago kernel packages as signed AOSP partial payloads.
//!
//! A package holds only the kernel partitions (boot, vendor_boot, dtbo, vendor_dlkm,
//! system_dlkm, ...). Pasang writes them to the inactive slot, aliases every other dynamic
//! partition onto the active slot's sectors and copies raw partitions that differ, so a
//! kernel swap costs a ~40 MB push and a few seconds of writes.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::builder;
use crate::lp_cow::ensure_raw_image;
use crate::ota;
use crate::util::*;
use pasang_core::crypto::sha256_file;

const KERNEL_HELP: &str = r#"yv kernel -- Drago kernel packages (signed partial payload, no AnyKernel)

USAGE:
  yv kernel package [--no-build] [--init-boot] [--force] [--key <key.pk8|key.pem>] [-o <out.zip>]
      Build the kernel (unless --no-build) and pack boot/vendor_boot/dtbo/vendor_dlkm/
      system_dlkm into a signed partial OTA zip under out/target/product/<device>/.
      `kawal img-audit` gates stale or mismatched images; --force skips it.

  yv kernel flash [package flags] [--zip <pkg.zip>] [--no-reboot] [--dry-run]
      Package (or take --zip), push and apply it live with Pasang on the inactive slot,
      reboot once and check the running kernel release.

  yv kernel info <pkg.zip>
      Show the package banner, kernel release and partition list.

Packages also install from Laras > System update like any Yasvara OTA zip.
"#;

/// Partitions a Drago kernel build may touch, in payload order.
const KERNEL_RAW: &[&str] = &["boot", "vendor_kernel_boot", "vendor_boot", "dtbo"];
const KERNEL_DYNAMIC: &[&str] = &["vendor_dlkm", "system_dlkm", "odm_dlkm"];

const PROP_NAME: &str = "drago-kernel.prop";

pub fn cmd_kernel(ws: &Workspace, args: &[String]) -> i32 {
    match args.first().map(|s| s.as_str()) {
        None | Some("-h") | Some("--help") => {
            print!("{KERNEL_HELP}");
            0
        }
        Some("package") | Some("pkg") => match parse_opts(&args[1..]) {
            Ok(o) => match package(ws, &o) {
                Ok(_) => 0,
                Err(e) => {
                    fail_msg(&e);
                    1
                }
            },
            Err(rc) => rc,
        },
        Some("flash") => match parse_opts(&args[1..]) {
            Ok(o) => flash(ws, &o),
            Err(rc) => rc,
        },
        Some("info") => match args.get(1) {
            Some(z) => info(Path::new(z)),
            None => {
                fail_msg("usage: yv kernel info <pkg.zip>");
                2
            }
        },
        Some(other) => {
            fail_msg(&format!("Unknown kernel subcommand: {other}"));
            print!("{KERNEL_HELP}");
            2
        }
    }
}

#[derive(Default)]
struct KernelOpts {
    no_build: bool,
    init_boot: bool,
    key: Option<PathBuf>,
    out: Option<PathBuf>,
    zip: Option<PathBuf>,
    no_reboot: bool,
    dry_run: bool,
    force: bool,
}

fn parse_opts(args: &[String]) -> Result<KernelOpts, i32> {
    let mut o = KernelOpts::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let val = |i: usize| -> Result<PathBuf, i32> {
            args.get(i + 1).map(PathBuf::from).ok_or_else(|| {
                fail_msg(&format!("{a} needs a value"));
                2
            })
        };
        match a {
            "--no-build" | "-n" => o.no_build = true,
            "--init-boot" => o.init_boot = true,
            "--no-reboot" => o.no_reboot = true,
            "--dry-run" => o.dry_run = true,
            "--force" => o.force = true,
            "--key" => {
                o.key = Some(val(i)?);
                i += 1;
            }
            "-o" | "--out" => {
                o.out = Some(val(i)?);
                i += 1;
            }
            "--zip" => {
                o.zip = Some(val(i)?);
                i += 1;
            }
            other => {
                fail_msg(&format!("Unknown flag: {other}"));
                return Err(2);
            }
        }
        i += 1;
    }
    Ok(o)
}

// ----------------------------------------------------------------- banner

const DRAGON: &[&str] = &[
    r"          /\    /\           ",
    r"         /  \__/  \____      ",
    r"    ____/    @         \___  ",
    r" __/  ___          __/VVVVV\>~~~",
    r"/   _/   \________/  \^^^^^/  ~~",
    r"\__/                 \_____/ ",
    r"                             ",
];

const WORD: &[&str] = &[
    "",
    " ██████╗ ██████╗  █████╗  ██████╗  ██████╗ ",
    " ██╔══██╗██╔══██╗██╔══██╗██╔════╝ ██╔═══██╗",
    " ██║  ██║██████╔╝███████║██║  ███╗██║   ██║",
    " ██║  ██║██╔══██╗██╔══██║██║   ██║██║   ██║",
    " ██████╔╝██║  ██║██║  ██║╚██████╔╝╚██████╔╝",
    " ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ",
];

/// Ember gradient: deep red -> flame orange -> gold across the banner width.
fn ember(t: f32) -> (u8, u8, u8) {
    let stops = [(0.0, (183, 28, 28)), (0.55, (255, 111, 0)), (1.0, (255, 214, 79))];
    let t = t.clamp(0.0, 1.0);
    for w in stops.windows(2) {
        let (t0, c0) = w[0];
        let (t1, c1) = w[1];
        if t <= t1 {
            let k = (t - t0) / (t1 - t0);
            let mix = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * k) as u8;
            return (mix(c0.0, c1.0), mix(c0.1, c1.1), mix(c0.2, c1.2));
        }
    }
    stops[2].1
}

fn paint(line: &str, width: usize) -> String {
    if !is_tty() {
        return line.to_string();
    }
    let mut out = String::new();
    for (i, ch) in line.chars().enumerate() {
        if ch == ' ' {
            out.push(ch);
            continue;
        }
        let (r, g, b) = ember(i as f32 / width.max(1) as f32);
        out.push_str(&format!("\x1b[1;38;2;{r};{g};{b}m{ch}"));
    }
    out.push_str("\x1b[0m");
    out
}

pub fn banner(release: &str, subtitle: &str) {
    let rows = DRAGON.len().max(WORD.len());
    let left_w = DRAGON.iter().map(|l| l.chars().count()).max().unwrap_or(0) + 1;
    let width = left_w + WORD[1].chars().count();
    println!();
    for r in 0..rows {
        let left = DRAGON.get(r).copied().unwrap_or("");
        let right = WORD.get(r).copied().unwrap_or("");
        let pad = left_w - left.chars().count();
        println!("{}", paint(&format!("{left}{}{right}", " ".repeat(pad)), width));
    }
    let dim = if is_tty() { "\x1b[2m" } else { "" };
    println!(
        "  {}━━ 龍  N A G A   K E R N E L ━━{}  forged by {}IRedDragonICY{}",
        c_yellow(),
        c_nc(),
        c_bold(),
        c_nc()
    );
    if !release.is_empty() {
        println!("  {dim}{release}{}", c_nc());
    }
    if !subtitle.is_empty() {
        println!("  {dim}{subtitle}{}", c_nc());
    }
    println!();
}

// ----------------------------------------------------------------- package

struct Built {
    zip: PathBuf,
    release: String,
}

fn kernel_release(out: &Path) -> String {
    fs::read_to_string(out.join("obj/KERNEL_OBJ/include/config/kernel.release"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn compile_info(out: &Path) -> (String, String) {
    let txt = fs::read_to_string(out.join("obj/KERNEL_OBJ/include/generated/compile.h")).unwrap_or_default();
    let field = |k: &str| {
        txt.lines()
            .find(|l| l.contains(k))
            .and_then(|l| l.split('"').nth(1))
            .unwrap_or("")
            .to_string()
    };
    let compiler = field("LINUX_COMPILER");
    let short = compiler
        .split(" (https")
        .next()
        .unwrap_or(&compiler)
        .trim()
        .to_string();
    let uts = fs::read_to_string(out.join("obj/KERNEL_OBJ/include/generated/utsversion.h"))
        .ok()
        .and_then(|t| t.split('"').nth(1).map(String::from))
        .unwrap_or_else(|| field("UTS_VERSION"));
    (short, uts)
}

fn misc_info(out: &Path, key: &str) -> Option<String> {
    let txt = fs::read_to_string(out.join("misc_info.txt")).ok()?;
    txt.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .map(|s| s.trim().to_string())
}

fn run_ok(prog: &str, args: &[&str], cwd: &Path, what: &str) -> Result<(), String> {
    let (rc, out, err) = run_cmd(prog, args, cwd, None);
    if rc != 0 {
        let tail: String = format!("{out}{err}")
            .lines()
            .rev()
            .take(12)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        return Err(format!("{what} failed (rc={rc}):\n{tail}"));
    }
    Ok(())
}

/// PEM private key for payload signing; a DER `.pk8` is converted next to the package.
fn signing_key(ws: &Workspace, o: &KernelOpts, work: &Path) -> Result<PathBuf, String> {
    let src = o
        .key
        .clone()
        .unwrap_or_else(|| ws.tree.join("build/make/target/product/security/testkey.pk8"));
    if !src.is_file() {
        return Err(format!("signing key not found: {}", src.display()));
    }
    if src.extension().is_some_and(|e| e == "pem") {
        return Ok(src);
    }
    let pem = work.join("payload_key.pem");
    run_ok(
        "openssl",
        &["pkcs8", "-inform", "DER", "-nocrypt", "-in", &src.to_string_lossy(), "-out", &pem.to_string_lossy()],
        work,
        "openssl pkcs8",
    )?;
    Ok(pem)
}

fn package(ws: &Workspace, o: &KernelOpts) -> Result<Built, String> {
    let t0 = Instant::now();
    let out = ws.out_dir();

    if !o.no_build {
        let rc = builder::cmd_build(
            ws,
            &["-q".into(), ws.device.clone(), "kernel".into()],
            &["build".into(), "-q".into(), ws.device.clone(), "kernel".into()],
        );
        if rc != 0 {
            return Err(format!("kernel build failed (rc={rc})"));
        }
    }
    let t_build = t0.elapsed().as_secs_f32();

    let release = kernel_release(&out);
    let (compiler, uts_version) = compile_info(&out);
    banner(&release, &format!("{} · {}", ws.device, compiler));

    let dynamic_list: Vec<String> = misc_info(&out, "dynamic_partition_list")
        .unwrap_or_default()
        .split_whitespace()
        .map(String::from)
        .collect();
    let mut names: Vec<&str> = Vec::new();
    for &p in KERNEL_RAW.iter().chain(KERNEL_DYNAMIC) {
        if out.join(format!("{p}.img")).is_file() {
            names.push(p);
        }
    }
    if o.init_boot && out.join("init_boot.img").is_file() {
        names.insert(1, "init_boot");
    }
    if !names.contains(&"boot") {
        return Err(format!("{}/boot.img missing (build with `yv build {} kernel`)", out.display(), ws.device));
    }
    for n in &names {
        if KERNEL_DYNAMIC.contains(n) && !dynamic_list.iter().any(|d| d == n) {
            return Err(format!("{n}.img exists but {n} is not a dynamic partition in misc_info.txt"));
        }
    }

    if o.force {
        note("[img-audit] skipped (--force)");
    } else if let Some(kawal) = ws.kawal_bin() {
        let (rc, aout, aerr) = run_cmd(&kawal.to_string_lossy(), &["img-audit"], &ws.ws_root, None);
        if rc != 0 {
            print!("{aout}{aerr}");
            return Err("kawal img-audit blocked the package (stale or mismatched images)".into());
        }
        println!("  {}✓{} img-audit: boot, vendor_boot and dlkm modules agree on {release}", c_green(), c_nc());
    }

    let work = out.join("kernel-package");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).map_err(|e| format!("mkdir {}: {e}", work.display()))?;

    let mut imgs: Vec<PathBuf> = Vec::new();
    for n in &names {
        imgs.push(ensure_raw_image(ws, &out.join(format!("{n}.img")), &work)?);
    }
    let hashes = par_map(&imgs, ws.threads, |p| sha256_file(p));

    let dyn_in_pkg: Vec<&str> = names.iter().copied().filter(|n| KERNEL_DYNAMIC.contains(n)).collect();
    let group = misc_info(&out, "super_partition_groups").unwrap_or_else(|| "qti_dynamic_partitions".into());
    let group_size = misc_info(&out, &format!("super_{group}_group_size")).unwrap_or_else(|| "0".into());
    let dpi = work.join("dynamic_partitions_info.txt");
    fs::write(
        &dpi,
        format!(
            "super_partition_groups={group}\n{group}_size={group_size}\n{group}_partition_list={}\nvirtual_ab=true\n",
            dyn_in_pkg.join(" ")
        ),
    )
    .map_err(|e| format!("write {}: {e}", dpi.display()))?;

    let dg = ws
        .host_bin("delta_generator")
        .ok_or("out/host/linux-x86/bin/delta_generator missing (m delta_generator)")?;
    let dg = dg.to_string_lossy().to_string();
    let unsigned = work.join("payload.unsigned.bin");
    let names_arg = names.join(":");
    let imgs_arg = imgs.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>().join(":");
    let ts = now_secs().to_string();
    let ts_arg = names.iter().map(|n| format!("{n}:{ts}")).collect::<Vec<_>>().join(",");

    step(&format!("Payload: {} (partial, zstd)", names.join(" · ")));
    let t1 = Instant::now();
    run_ok(
        &dg,
        &[
            &format!("--out_file={}", unsigned.display()),
            &format!("--partition_names={names_arg}"),
            &format!("--new_partitions={imgs_arg}"),
            "--is_partial_update=true",
            &format!("--dynamic_partition_info_file={}", dpi.display()),
            &format!("--partition_timestamps={ts_arg}"),
            // REPLACE_ZSTD needs minor >= 10 (kZstdMinorPayloadVersion) outside full payloads.
            "--minor_version=10",
            "--enable_replace_zstd=true",
        ],
        &work,
        "delta_generator",
    )?;
    let t_payload = t1.elapsed().as_secs_f32();

    let key = signing_key(ws, o, &work)?;
    let p = |n: &str| work.join(n).to_string_lossy().to_string();
    run_ok(
        &dg,
        &[
            &format!("--in_file={}", p("payload.unsigned.bin")),
            "--signature_size=256",
            &format!("--out_hash_file={}", p("payload.hash")),
            &format!("--out_metadata_hash_file={}", p("metadata.hash")),
        ],
        &work,
        "delta_generator hash",
    )?;
    for (h, s) in [("payload.hash", "payload.sig"), ("metadata.hash", "metadata.sig")] {
        run_ok(
            "openssl",
            &["pkeyutl", "-sign", "-inkey", &key.to_string_lossy(), "-pkeyopt", "digest:sha256", "-in", &p(h), "-out", &p(s)],
            &work,
            "openssl pkeyutl",
        )?;
    }
    run_ok(
        &dg,
        &[
            &format!("--in_file={}", p("payload.unsigned.bin")),
            "--signature_size=256",
            &format!("--payload_signature_file={}", p("payload.sig")),
            &format!("--metadata_signature_file={}", p("metadata.sig")),
            &format!("--out_file={}", p("payload.bin")),
        ],
        &work,
        "delta_generator sign",
    )?;
    run_ok(
        &dg,
        &[&format!("--in_file={}", p("payload.bin")), &format!("--properties_file={}", p("payload_properties.txt"))],
        &work,
        "delta_generator properties",
    )?;

    let date = run_cmd("date", &["+%Y%m%d-%H%M"], &work, None).1.trim().to_string();
    let mut prop = format!(
        "kernel.name=Drago\nkernel.codename=Naga\nkernel.maintainer=IRedDragonICY\nkernel.release={release}\n\
         kernel.uts_version={uts_version}\nkernel.compiler={compiler}\nkernel.device={}\nkernel.date={date}\n\
         package.format=yasvara-partial-payload-v1\npackage.partitions={}\n",
        ws.device,
        names.join(",")
    );
    for (n, h) in names.iter().zip(&hashes) {
        prop.push_str(&format!("sha256.{n}={}\n", h.clone().unwrap_or_default()));
    }
    fs::write(work.join(PROP_NAME), &prop).map_err(|e| format!("write prop: {e}"))?;
    fs::create_dir_all(work.join("META-INF/com/android")).map_err(|e| format!("mkdir META-INF: {e}"))?;
    fs::write(
        work.join("META-INF/com/android/metadata"),
        format!("ota-type=AB\nota-partial-update=yes\npre-device={}\npost-build=Drago {release}\n", ws.device),
    )
    .map_err(|e| format!("write metadata: {e}"))?;

    let short_rel = release.split('-').next().unwrap_or(&release).to_string();
    let zip = o
        .out
        .clone()
        .unwrap_or_else(|| out.join(format!("Drago-{short_rel}-{date}-{}-kernel.zip", ws.device)));
    let _ = fs::remove_file(&zip);
    // Stored, never deflated: pasang reads payload.bin in place from the zip.
    run_ok(
        "zip",
        &[
            "-0",
            "-X",
            "-q",
            &zip.to_string_lossy(),
            "payload.bin",
            "payload_properties.txt",
            PROP_NAME,
            "META-INF/com/android/metadata",
        ],
        &work,
        "zip",
    )?;
    for f in ["payload.unsigned.bin", "payload.hash", "metadata.hash", "payload.sig", "metadata.sig", "payload_key.pem"] {
        let _ = fs::remove_file(work.join(f));
    }

    let zsz = fs::metadata(&zip).map(|m| m.len()).unwrap_or(0);
    let logical: u64 = imgs.iter().map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0)).sum();
    println!(
        "{}✓ {}{}  {} ({} of images, signed){}",
        c_green(),
        c_bold(),
        zip.display(),
        human_size(zsz),
        human_size(logical),
        c_nc()
    );
    println!(
        "  build {:.1}s · payload {:.1}s · total {:.1}s · USB push ≈ {:.1}s",
        t_build,
        t_payload,
        t0.elapsed().as_secs_f32(),
        zsz as f64 / (34.0 * 1024.0 * 1024.0)
    );
    Ok(Built { zip, release })
}

fn flash(ws: &Workspace, o: &KernelOpts) -> i32 {
    let t0 = Instant::now();
    let (zip, release) = if let Some(z) = &o.zip {
        let prop = read_zip_prop(z).unwrap_or_default();
        let rel = prop_get(&prop, "kernel.release");
        banner(&rel, &z.display().to_string());
        (z.clone(), rel)
    } else {
        match package(ws, o) {
            Ok(b) => (b.zip, b.release),
            Err(e) => {
                fail_msg(&e);
                return 1;
            }
        }
    };

    let mut push_args: Vec<String> = vec!["push".into()];
    if o.dry_run {
        push_args.push("--dry-run".into());
    }
    if o.no_reboot {
        push_args.push("--no-reboot".into());
    }
    push_args.push(zip.to_string_lossy().to_string());
    let rc = ota::cmd_ota(ws, &push_args);
    if rc != 0 || o.dry_run || o.no_reboot {
        return rc;
    }

    let (_, running, _) = ws.adb_shell("uname -r");
    let running = running.trim();
    if !release.is_empty() && running != release {
        fail_msg(&format!("Booted kernel {running}, expected {release}"));
        return 1;
    }
    println!(
        "{}✓ Drago {running} live in {:.1}s{}",
        c_green(),
        t0.elapsed().as_secs_f32(),
        c_nc()
    );
    0
}

// ----------------------------------------------------------------- info

fn read_zip_prop(zip: &Path) -> Option<String> {
    let (rc, out, _) = run_cmd("unzip", &["-p", &zip.to_string_lossy(), PROP_NAME], Path::new("."), None);
    (rc == 0).then_some(out)
}

fn prop_get(prop: &str, key: &str) -> String {
    prop.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .unwrap_or("")
        .to_string()
}

fn info(zip: &Path) -> i32 {
    let Some(prop) = read_zip_prop(zip) else {
        fail_msg(&format!("{} has no {PROP_NAME} (not a Drago kernel package)", zip.display()));
        return 1;
    };
    banner(
        &prop_get(&prop, "kernel.release"),
        &format!("{} · {}", prop_get(&prop, "kernel.device"), prop_get(&prop, "kernel.compiler")),
    );
    println!("  built      {}", prop_get(&prop, "kernel.date"));
    println!("  uts        {}", prop_get(&prop, "kernel.uts_version"));
    for n in prop_get(&prop, "package.partitions").split(',') {
        let h = prop_get(&prop, &format!("sha256.{n}"));
        println!("  {:<14} {}", n, &h[..h.len().min(16)]);
    }
    let _ = ota::cmd_ota(&Workspace::detect(None, None), &["inspect".into(), zip.to_string_lossy().to_string()]);
    0
}
