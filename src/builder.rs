use std::collections::HashSet;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::symlink;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::resolver;
use crate::util::*;

fn read_meminfo_kb() -> (u64, u64) {
    let txt = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let (mut mem, mut swap) = (16 * 1024 * 1024u64, 8 * 1024 * 1024u64);
    for ln in txt.lines() {
        if let Some(rest) = ln.strip_prefix("MemTotal:") {
            if let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse().ok()) {
                mem = v;
            }
        } else if let Some(rest) = ln.strip_prefix("SwapTotal:") {
            if let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse().ok()) {
                swap = v;
            }
        }
    }
    (mem, swap)
}

fn oom_kills() -> u64 {
    let Ok(cg) = fs::read_to_string("/proc/self/cgroup") else { return 0 };
    let rel = cg
        .lines()
        .next()
        .and_then(|l| l.splitn(3, ':').nth(2))
        .unwrap_or("");
    let ev = format!("/sys/fs/cgroup{rel}/memory.events");
    let Ok(txt) = fs::read_to_string(ev) else { return 0 };
    for ln in txt.lines() {
        if let Some(rest) = ln.strip_prefix("oom_kill ") {
            if let Ok(v) = rest.trim().parse::<u64>() {
                return v;
            }
        }
    }
    0
}

fn maybe_reexec_in_systemd_scope(raw_argv: &[String], high_kb: u64, max_kb: u64, swapmax_kb: u64) {
    if env::var("YASVARA_BUILD_SCOPE").is_ok() {
        return;
    }
    let ok = Command::new("systemctl")
        .args(["--user", "show-environment"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        return;
    }
    let Ok(exe) = env::current_exe() else { return };
    let unit = format!("yasvara-build-{}", std::process::id());
    let mut cmd = Command::new("systemd-run");
    cmd.env("YASVARA_BUILD_SCOPE", "1")
        .args([
            "--user",
            "--scope",
            "--quiet",
            &format!("--unit={unit}"),
            "-p",
            &format!("MemoryHigh={high_kb}K"),
            "-p",
            &format!("MemoryMax={max_kb}K"),
            "-p",
            &format!("MemorySwapMax={swapmax_kb}K"),
            "--",
        ])
        .arg(exe)
        .args(raw_argv);
    let _ = cmd.exec();
}

fn rotate_logs(log_dir: &Path, keep: usize) {
    let Ok(rd) = fs::read_dir(log_dir) else { return };
    let mut logs: Vec<(u64, PathBuf)> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("build-") && n.ends_with(".log"))
        })
        .map(|p| (file_mtime(&p), p))
        .collect();
    logs.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, old) in logs.into_iter().skip(keep) {
        let _ = fs::remove_file(old);
    }
}

fn timestamp_tag() -> String {
    let (_, out, _) = run_cmd("date", &["+%Y%m%d-%H%M%S"], Path::new("/"), None);
    let t = out.trim();
    if t.is_empty() {
        format!("{}", now_secs())
    } else {
        t.to_string()
    }
}

fn print_build_errors(tree: &Path, log_path: &Path) {
    let err_src = tree.join("out/error.log");
    let src = if err_src.metadata().map(|m| m.len() > 0).unwrap_or(false) {
        err_src
    } else {
        log_path.to_path_buf()
    };
    let Ok(txt) = fs::read_to_string(&src) else {
        println!("  (no error log readable — see {})", log_path.display());
        return;
    };
    let lines: Vec<&str> = txt.lines().collect();
    let mut seen = HashSet::new();
    let mut printed = 0usize;
    let is_match = |l: &str| -> bool {
        l.starts_with("FAILED: ")
            || l.starts_with("ERROR")
            || l.starts_with("make: ***")
            || l.starts_with("Traceback")
            || l.contains("ninja: error")
            || l.contains(": error:")
            || l.contains(" error:")
            || l.contains(": fatal error:")
            || l.contains(" Error:")
    };
    let is_noise = |l: &str| -> bool {
        let t = l.trim();
        t == "--"
            || t == "Output:"
            || t == "stderr:"
            || t.starts_with("Outputs: ")
            || t.starts_with("Command: ")
            || t.starts_with("Error: exited with code")
            || t == "error: ninja:"
    };

    for i in 0..lines.len() {
        if !is_match(lines[i]) {
            continue;
        }
        for j in i..=(i + 2).min(lines.len() - 1) {
            let l = lines[j];
            if is_noise(l) {
                continue;
            }
            let cut: String = l.chars().take(300).collect();
            if seen.insert(cut.clone()) {
                println!("{cut}");
                printed += 1;
                if printed >= 60 {
                    return;
                }
            }
        }
    }
    if printed == 0 {
        println!("  (no matching error lines — inspect {})", log_path.display());
    }
}

fn read_board_var(board_mk: &Path, var: &str) -> Option<String> {
    let txt = fs::read_to_string(board_mk).ok()?;
    for ln in txt.lines() {
        let t = ln.trim();
        if let Some(rest) = t.strip_prefix(var) {
            let r = rest.trim_start();
            if let Some(rhs) = r.strip_prefix(":=") {
                return Some(rhs.trim().to_string());
            }
        }
    }
    None
}

fn read_ext_modules(board_mk: &Path) -> Vec<String> {
    let Ok(txt) = fs::read_to_string(board_mk) else { return Vec::new() };
    let mut out = Vec::new();
    let mut in_var = false;
    for raw in txt.lines() {
        let ln = raw.split('#').next().unwrap_or("").trim();
        if !in_var {
            if let Some(rest) = ln.strip_prefix("TARGET_KERNEL_EXT_MODULES") {
                if let Some(rhs) = rest.trim_start().strip_prefix(":=") {
                    let cont = rhs.trim_end().ends_with('\\');
                    for tok in rhs.trim_end().trim_end_matches('\\').split_whitespace() {
                        out.push(tok.to_string());
                    }
                    in_var = cont;
                }
            }
        } else {
            if ln.is_empty() {
                break;
            }
            let cont = ln.ends_with('\\');
            for tok in ln.trim_end_matches('\\').split_whitespace() {
                out.push(tok.to_string());
            }
            in_var = cont;
        }
    }
    out
}

fn run_fast_kbuild_or_extmod(
    ws: &Workspace,
    mode: &str,
    fast_args: &[String],
    keep_going: bool,
    quiet: bool,
) -> i32 {
    let dev_mk = ws.tree.join(format!("device/xiaomi/{}/BoardConfig.mk", ws.device));
    let ksrc_rel = read_board_var(&dev_mk, "TARGET_KERNEL_SOURCE")
        .unwrap_or_else(|| "kernel/xiaomi/sm8735".to_string());
    let mroot_rel = read_board_var(&dev_mk, "TARGET_KERNEL_EXT_MODULE_ROOT")
        .unwrap_or_else(|| "kernel/xiaomi/sm8735-modules".to_string());
    let clang_ver = read_board_var(&dev_mk, "TARGET_KERNEL_CLANG_VERSION")
        .unwrap_or_else(|| "r563880c".to_string());

    let ksrc = ws.tree.join(&ksrc_rel);
    let mroot = ws.tree.join(&mroot_rel);
    let kout = ws.out_dir().join("obj/KERNEL_OBJ");
    let clang_path = ws.tree.join(format!("prebuilts/clang/host/linux-x86/clang-{clang_ver}"));
    let clang_bin = clang_path.join("bin");
    let clang_tools_bin = ws.tree.join("prebuilts/clang-tools/linux-x86/bin");
    let kbt = ws.tree.join("prebuilts/kernel-build-tools/linux-x86");
    let build_tools = ws.tree.join("prebuilts/build-tools/linux-x86/bin");

    // Detect newest rust-toolchain bin dir
    let mut rust_bins: Vec<PathBuf> = fs::read_dir(ws.tree.join("prebuilts/rust-toolchain/linux-x86"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().join("bin"))
        .filter(|p| p.is_dir())
        .collect();
    rust_bins.sort();
    let rust_bin = rust_bins.last().cloned();

    let select_script = ws.tree.join("vendor/yasvara/build/tools/select_kernel_libclang.sh");
    let libclang_path = if select_script.is_file() {
        let (_, out, _) = run_cmd(
            &select_script.to_string_lossy(),
            &[
                &clang_tools_bin.join("bindgen").to_string_lossy(),
                &clang_path.to_string_lossy(),
                &ws.tree.join("prebuilts/clang/host/linux-x86").to_string_lossy(),
            ],
            &ws.ws_root,
            None,
        );
        out.trim().to_string()
    } else {
        clang_path.join("lib").to_string_lossy().into_owned()
    };

    let mut path_parts = vec![
        clang_bin.to_string_lossy().into_owned(),
        clang_tools_bin.to_string_lossy().into_owned(),
    ];
    if let Some(rb) = rust_bin {
        path_parts.push(rb.to_string_lossy().into_owned());
    }
    path_parts.push(kbt.join("bin").to_string_lossy().into_owned());
    path_parts.push(build_tools.to_string_lossy().into_owned());
    path_parts.push("/usr/bin".into());
    path_parts.push("/bin".into());
    let new_path = path_parts.join(":");
    let prev_ld = env::var("LD_LIBRARY_PATH").unwrap_or_default();
    let new_ld = if prev_ld.is_empty() {
        kbt.join("lib64").to_string_lossy().into_owned()
    } else {
        format!("{}:{prev_ld}", kbt.join("lib64").display())
    };

    let nproc = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(8);
    let mut kmake: Vec<String> = vec![
        "ARCH=arm64".into(),
        "LLVM=1".into(),
        "LLVM_IAS=1".into(),
        "CROSS_COMPILE=aarch64-linux-gnu-".into(),
        "CROSS_COMPILE_COMPAT=arm-linux-gnueabi-".into(),
        format!("DEPMOD={}", kbt.join("bin/depmod").display()),
        format!("HOSTCFLAGS=-I{}", kbt.join("include").display()),
        format!("HOSTLDFLAGS=-L{0} -Wl,-rpath,{0}", kbt.join("lib64").display()),
        format!("TARGET_PRODUCT={}", ws.device),
        format!("-j{nproc}"),
    ];
    if keep_going {
        kmake.push("-k".into());
    }

    let log_dir = ws.ws_root.join("log");
    let _ = fs::create_dir_all(&log_dir);
    let log_name = format!("build-{}-{mode}-{}.log", ws.device, timestamp_tag());
    let log_path = log_dir.join(&log_name);
    let _ = File::create(&log_path);
    let latest = log_dir.join("latest.log");
    let _ = fs::remove_file(&latest);
    let _ = symlink(&log_name, &latest);
    rotate_logs(&log_dir, 20);

    let t0 = now_secs();
    step(&format!("Yasvara fast {mode} — {} (standalone Kbuild, bypass Soong)", ws.device));
    println!(
        "  Kernel:  {}{ksrc_rel}{}  Clang: {}{clang_ver}{}  Out: {}obj/KERNEL_OBJ{}",
        c_green(), c_nc(), c_green(), c_nc(), c_green(), c_nc()
    );
    println!("  Log:     {}", log_path.display());

    if mode == "kbuild" {
        let targets: Vec<String> = if fast_args.is_empty() {
            vec!["Image".into(), "modules".into(), "dtbs".into()]
        } else {
            fast_args.to_vec()
        };
        println!("  Targets: {}{}{}", c_green(), targets.join(" "), c_nc());
        let mut cmd = Command::new("make");
        cmd.arg("-C")
            .arg(&ksrc)
            .arg(format!("O={}", kout.display()))
            .args(&kmake)
            .args(&targets)
            .env("PATH", &new_path)
            .env("LIBCLANG_PATH", &libclang_path)
            .env("LD_LIBRARY_PATH", &new_ld);
        let rc = run_command_logged(&mut cmd, &log_path, quiet);
        let elapsed = now_secs().saturating_sub(t0);
        if rc == 0 {
            println!("{}✓ kbuild OK ({}) in {elapsed}s{}", c_green(), targets.join(" "), c_nc());
        } else {
            fail_msg(&format!("kbuild FAILED (rc={rc}) in {elapsed}s"));
            if let Some(kawal) = ws.kawal_bin() {
                let _ = Command::new(kawal)
                    .args(["port", "build-diag", &log_path.to_string_lossy(), "--top", "30"])
                    .status();
            }
        }
        return rc;
    }

    // extmod mode
    let all_mods = read_ext_modules(&dev_mk);
    let sel_mods: Vec<String> = if fast_args.is_empty() {
        all_mods
    } else {
        all_mods
            .into_iter()
            .filter(|m| fast_args.iter().any(|p| m.contains(p)))
            .collect()
    };
    if sel_mods.is_empty() {
        fail_msg(&format!("No TARGET_KERNEL_EXT_MODULES matched: {}", fast_args.join(" ")));
        return 1;
    }
    // Relative path from ksrc to mroot (e.g. `../sm8735-modules`)
    let mname = mroot.file_name().and_then(|s| s.to_str()).unwrap_or("sm8735-modules");
    let rpath = format!("../{mname}");
    let mod_log_dir = std::env::temp_dir().join("yv-extmod-logs");
    let _ = fs::create_dir_all(&mod_log_dir);

    let (mut pass, mut fail) = (0usize, 0usize);
    for entry in &sel_mods {
        let (mod_rel, mmode) = entry.split_once(':').unwrap_or((entry.as_str(), ""));
        let mlog = mod_log_dir.join(format!("{}.log", mod_rel.replace('/', "_")));
        let mut cmd = Command::new("make");
        cmd.env("PATH", &new_path)
            .env("LIBCLANG_PATH", &libclang_path)
            .env("LD_LIBRARY_PATH", &new_ld);
        if mmode == "kbuild" {
            cmd.arg("-C")
                .arg(&ksrc)
                .arg(format!("M={rpath}/{mod_rel}"))
                .arg(format!("O={}", kout.display()))
                .args(&kmake);
        } else {
            cmd.arg("-C")
                .arg(mroot.join(mod_rel))
                .arg(format!("M={rpath}/{mod_rel}"))
                .arg(format!("KERNEL_SRC={}", ksrc.display()))
                .arg(format!("OUT_DIR={}", kout.display()))
                .arg(format!("O={}", kout.display()))
                .args(&kmake);
        }
        let out = cmd.output();
        let (rc, body) = match out {
            Ok(o) => {
                let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
                s.push_str(&String::from_utf8_lossy(&o.stderr));
                (o.status.code().unwrap_or(1), s)
            }
            Err(e) => (1, format!("spawn make failed: {e}")),
        };
        let _ = fs::write(&mlog, &body);
        if rc == 0 {
            let ko_cnt = count_ko_under(&kout.join(&rpath).join(mod_rel));
            println!("  {}[PASS]{} {:<50} (.ko={ko_cnt})", c_green(), c_nc(), mod_rel);
            pass += 1;
        } else {
            let errs = body
                .lines()
                .filter(|l| l.contains(": error:") || l.contains(": fatal error:") || l.contains("ERROR: modpost:") || l.contains("*** "))
                .count();
            println!("  {}[FAIL]{} {:<50} (rc={rc}, errs={errs})", c_red(), c_nc(), mod_rel);
            fail += 1;
            if let Ok(mut lf) = OpenOptions::new().append(true).open(&log_path) {
                let _ = writeln!(lf, "===== MODULE FAIL: {mod_rel} =====");
                let _ = lf.write_all(body.as_bytes());
            }
        }
    }
    let elapsed = now_secs().saturating_sub(t0);
    println!();
    if fail == 0 {
        println!("{}✓ extmod OK: {pass}/{} modules passed in {elapsed}s{}", c_green(), sel_mods.len(), c_nc());
        0
    } else {
        fail_msg(&format!("extmod FAILED: PASS={pass} FAIL={fail} / {} in {elapsed}s", sel_mods.len()));
        if let Some(kawal) = ws.kawal_bin() {
            let _ = Command::new(kawal)
                .args(["port", "build-diag", &log_path.to_string_lossy(), "--top", "35"])
                .status();
        }
        1
    }
}

fn count_ko_under(dir: &Path) -> usize {
    if !dir.is_dir() {
        return 0;
    }
    let mut cnt = 0;
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        if depth > 5 {
            continue;
        }
        if let Ok(rd) = fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push((p, depth + 1));
                } else if p.extension().and_then(|s| s.to_str()) == Some("ko") {
                    cnt += 1;
                }
            }
        }
    }
    cnt
}

fn run_command_logged(cmd: &mut Command, log_path: &Path, quiet: bool) -> i32 {
    if quiet {
        let Ok(f) = OpenOptions::new().create(true).append(true).open(log_path) else {
            return 1;
        };
        let Ok(f2) = f.try_clone() else { return 1 };
        cmd.stdout(Stdio::from(f)).stderr(Stdio::from(f2));
        cmd.status().ok().and_then(|s| s.code()).unwrap_or(1)
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let Ok(mut child) = cmd.spawn() else { return 1 };
        let mut lf = OpenOptions::new().create(true).append(true).open(log_path).ok();
        let out_pipe = child.stdout.take();
        let err_pipe = child.stderr.take();
        let h_err = err_pipe.map(|ep| {
            let lp = log_path.to_path_buf();
            std::thread::spawn(move || {
                let mut lf_e = OpenOptions::new().create(true).append(true).open(&lp).ok();
                let r = BufReader::new(ep);
                for ln in r.lines().map_while(Result::ok) {
                    eprintln!("{ln}");
                    if let Some(ref mut f) = lf_e {
                        let _ = writeln!(f, "{ln}");
                    }
                }
            })
        });
        if let Some(op) = out_pipe {
            let r = BufReader::new(op);
            for ln in r.lines().map_while(Result::ok) {
                println!("{ln}");
                if let Some(ref mut f) = lf {
                    let _ = writeln!(f, "{ln}");
                }
            }
        }
        if let Some(h) = h_err {
            let _ = h.join();
        }
        child.wait().ok().and_then(|s| s.code()).unwrap_or(1)
    }
}

pub fn cmd_build(ws_in: &Workspace, args: &[String], full_reexec_argv: &[String]) -> i32 {
    let (mem_kb, swap_kb) = read_meminfo_kb();
    let high_kb = mem_kb * 75 / 100;
    let max_kb = mem_kb * 82 / 100;
    let swapmax_kb = swap_kb * 70 / 100;

    maybe_reexec_in_systemd_scope(full_reexec_argv, high_kb, max_kb, swapmax_kb);

    let mut device = ws_in.device.clone();
    let mut variant = "userdebug".to_string();
    let mut do_clean = false;
    let mut with_gms = true;
    let mut quiet = !is_tty();
    let mut auto_targets = false;
    let mut fast_mode: Option<String> = None;
    let mut fast_keep_going = false;
    let mut fast_args: Vec<String> = Vec::new();
    let mut kernel_targets = false;
    let mut props_targets = false;
    let mut targets: Vec<String> = Vec::new();
    let mut raw_targets: Vec<String> = Vec::new();

    for arg in args {
        if fast_mode.is_some() {
            match arg.as_str() {
                "-k" | "--keep-going" => fast_keep_going = true,
                "-q" | "--quiet" => quiet = true,
                "-v" | "--verbose" => quiet = false,
                _ => fast_args.push(arg.clone()),
            }
            continue;
        }
        match arg.as_str() {
            "grus" | "onyx" => device = arg.clone(),
            "user" | "userdebug" | "eng" => variant = arg.clone(),
            "clean" => do_clean = true,
            "gms" => with_gms = true,
            "vanilla" => with_gms = false,
            "-q" | "--quiet" => quiet = true,
            "-v" | "--verbose" => quiet = false,
            "-k" | "--keep-going" => fast_keep_going = true,
            "auto" | "--auto" => auto_targets = true,
            "kbuild" | "extmod" => fast_mode = Some(arg.clone()),
            "kernel" => {
                kernel_targets = true;
                raw_targets.push("kernel".into());
            }
            "sepolicy" | "selinux" => {
                targets.push("selinux_policy".into());
                raw_targets.push("sepolicy".into());
            }
            "props" | "build.prop" => {
                props_targets = true;
                raw_targets.push("props".into());
            }
            _ => raw_targets.push(arg.clone()),
        }
    }

    let mut ws = ws_in.clone();
    ws.device = device.clone();

    if let Some(ref fm) = fast_mode {
        return run_fast_kbuild_or_extmod(&ws, fm, &fast_args, fast_keep_going, quiet);
    }

    if auto_targets {
        let detected = resolver::auto_detect_targets(&ws);
        if detected.is_empty() {
            println!("No dirty device/vendor/HAL targets detected for {device}.");
            return 1;
        }
        for a in detected {
            match a.as_str() {
                "sepolicy" | "selinux" => {
                    targets.push("selinux_policy".into());
                    raw_targets.push("sepolicy".into());
                }
                "props" | "build.prop" => {
                    props_targets = true;
                    raw_targets.push("props".into());
                }
                _ => raw_targets.push(a),
            }
        }
    }

    let mut expand_inputs: Vec<String> = Vec::new();
    for a in &raw_targets {
        match a.as_str() {
            "kernel" | "sepolicy" | "selinux" | "props" | "build.prop" => {}
            _ => expand_inputs.push(a.clone()),
        }
    }
    let mut seen_targets: std::collections::HashSet<String> = targets.iter().cloned().collect();
    let mut push_target = |t: String| {
        if seen_targets.insert(t.clone()) {
            targets.push(t);
        }
    };
    if !expand_inputs.is_empty() {
        let expanded = resolver::expand_build_targets(&ws, &expand_inputs);
        let input_set: std::collections::HashSet<&str> =
            expand_inputs.iter().map(|s| s.as_str()).collect();
        let added: Vec<&str> = expanded
            .iter()
            .filter(|t| !input_set.contains(t.as_str()))
            .map(|s| s.as_str())
            .collect();
        if !added.is_empty() {
            println!(
                "{}[expand] auto-added required targets: {}{}",
                c_cyan(),
                added.join(" "),
                c_nc()
            );
        }
        for t in expanded {
            push_target(t);
        }
    }
    if kernel_targets {
        match device.as_str() {
            "grus" => {
                push_target("bootimage".into());
                push_target("dtboimage".into());
            }
            _ => {
                for t in ["bootimage", "dtboimage", "vendorbootimage", "vendor_dlkmimage", "system_dlkmimage"] {
                    push_target(t.into());
                }
            }
        }
    }
    if props_targets {
        for t in resolver::prop_build_targets(&ws) {
            push_target(t);
        }
    }
    drop(push_target);
    if targets.is_empty() {
        targets.push("bacon".into());
    }

    let is_rom = targets.iter().any(|t| t == "bacon" || t == "otapackage");
    let nproc = std::thread::available_parallelism().map(|n| n.get() as u64).unwrap_or(8);
    let mut jobs: u64 = env::var("YASVARA_JOBS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            let calc = (high_kb + swapmax_kb / 2).saturating_sub(8_388_608) / 4_194_304;
            calc.clamp(2, nproc)
        });
    let highmem_jobs: u64 = env::var("NINJA_HIGHMEM_NUM_JOBS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| (jobs / 3).max(1));
    let full_lto = env::var("YASVARA_FULL_LTO").unwrap_or_else(|_| "true".into());
    let release_type = env::var("RELEASE_TYPE").ok().or_else(|| {
        let home = env::var("HOME").ok()?;
        if Path::new(&home).join(".config/yasvara/official").is_file() {
            Some("OFFICIAL".into())
        } else {
            None
        }
    });

    let log_dir = ws.ws_root.join("log");
    let _ = fs::create_dir_all(&log_dir);
    let tag: String = targets
        .join("_")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') { c } else { '_' })
        .take(60)
        .collect();
    let log_name = format!("build-{device}-{tag}-{}.log", timestamp_tag());
    let log_path = log_dir.join(&log_name);
    let _ = File::create(&log_path);
    let latest = log_dir.join("latest.log");
    let _ = fs::remove_file(&latest);
    let _ = symlink(&log_name, &latest);
    let _ = fs::remove_file(log_dir.join("latest-error.log"));
    rotate_logs(&log_dir, 20);

    step(&format!("Yasvara build — {device}"));
    println!(
        "  Variant: {}{variant}{}  GMS: {}{with_gms}{}  FullLTO: {}{full_lto}{}  Targets: {}{}{}",
        c_green(), c_nc(), c_green(), c_nc(), c_green(), c_nc(), c_green(), targets.join(" "), c_nc()
    );
    println!(
        "  Jobs:    {}{jobs}{}  Highmem: {}{highmem_jobs}{}  MemoryHigh: {}{}G{}",
        c_green(), c_nc(), c_green(), c_nc(), c_green(), high_kb / 1_048_576, c_nc()
    );
    println!("  Log:     {}", log_path.display());
    if !quiet {
        step("[ccache before]");
        let (_, cc, _) = run_cmd("ccache", &["-s"], &ws.ws_root, None);
        for ln in cc.lines().take(12) {
            println!("{ln}");
        }
    }
    println!();

    let quoted_targets: String = targets.iter().map(|t| shell_quote(t)).collect::<Vec<_>>().join(" ");
    let run_mka_bash = |j: u64, with_clean: bool| -> i32 {
        let clean_step = if with_clean {
            format!("breakfast {device} {variant} && mka clean && ")
        } else {
            String::new()
        };
        let script = format!(
            "set -e; source build/envsetup.sh >/dev/null 2>&1; {clean_step}breakfast {device} {variant}; mka -j{j} {quoted_targets}"
        );
        let mut cmd = Command::new("bash");
        cmd.args(["-c", &script])
            .current_dir(&ws.tree)
            .env("USE_CCACHE", "1")
            .env("CCACHE_EXEC", "/usr/bin/ccache")
            .env("SOONG_ALLOW_MISSING_DEPENDENCIES", "true")
            .env("WITH_GMS", if with_gms { "true" } else { "false" })
            .env("YASVARA_FULL_LTO", &full_lto)
            .env("YASVARA_JOBS", j.to_string())
            .env("NINJA_HIGHMEM_NUM_JOBS", highmem_jobs.to_string());
        if let Some(ref rt) = release_type {
            cmd.env("RELEASE_TYPE", rt);
        }
        run_command_logged(&mut cmd, &log_path, quiet)
    };

    step(&format!("[build] envsetup -> breakfast {device} {variant} -> mka {}", targets.join(" ")));
    let build_start = now_secs();
    let oom_before = oom_kills();
    let mut rc = run_mka_bash(jobs, do_clean);
    if rc != 0 && oom_kills() > oom_before {
        jobs = if jobs > 3 { jobs / 2 } else { 2 };
        println!("{}[!] OOM inside cgroup scope, retrying with -j{jobs}...{}", c_yellow(), c_nc());
        rc = run_mka_bash(jobs, false);
    }

    let elapsed = now_secs().saturating_sub(build_start);
    if rc != 0 {
        let err_log = ws.tree.join("out/error.log");
        if err_log.metadata().map(|m| m.len() > 0).unwrap_or(false) {
            let _ = fs::copy(&err_log, log_dir.join("latest-error.log"));
        }
        println!();
        fail_msg(&format!("mka {} FAILED (exit {rc}) after {elapsed}s", targets.join(" ")));
        println!("{}Errors:{}", c_bold(), c_nc());
        print_build_errors(&ws.tree, &log_path);
        println!("\nFull log:  {}", log_path.display());
        if log_dir.join("latest-error.log").is_file() {
            println!("Error log: {}", log_dir.join("latest-error.log").display());
        }
        return rc;
    }

    println!();
    println!(
        "{}✓ Build OK: {} in {}m {}s{}",
        c_green(),
        targets.join(" "),
        elapsed / 60,
        elapsed % 60,
        c_nc()
    );
    if let Ok(ltxt) = fs::read_to_string(&log_path) {
        if let Some(last) = ltxt.lines().rfind(|l| l.contains("Build Succeeded")) {
            println!("  {last}");
        }
    }
    let (_, cc, _) = run_cmd("ccache", &["-s"], &ws.ws_root, None);
    if !quiet {
        step("[ccache after]");
        for ln in cc.lines().take(12) {
            println!("{ln}");
        }
    } else if let Some(h) = cc.lines().find(|l| l.trim_start().starts_with("Hits:")) {
        println!("  ccache {}", h.trim());
    }

    let out_dir = ws.out_dir();
    if is_rom {
        println!();
        let mut zips: Vec<(u64, PathBuf)> = fs::read_dir(&out_dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("Yasvara-") && n.ends_with(".zip"))
            })
            .map(|p| (file_mtime(&p), p))
            .collect();
        zips.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((_, zip)) = zips.first() {
            let sz = fs::metadata(zip).map(|m| human_size(m.len())).unwrap_or_default();
            println!("  {}ROM:{}  {}", c_bold(), c_nc(), zip.file_name().unwrap_or_default().to_string_lossy());
            println!("  {}Path:{} {}", c_bold(), c_nc(), zip.display());
            println!("  {}Size:{} {sz}", c_bold(), c_nc());
        }
        step("[images]");
        for img in [
            "boot.img", "init_boot.img", "vendor_boot.img", "recovery.img",
            "dtbo.img", "vbmeta.img", "vbmeta_system.img", "super_empty.img",
        ] {
            let p = out_dir.join(img);
            if let Ok(m) = fs::metadata(&p) {
                println!("  {img:<18} {}", human_size(m.len()));
            }
        }
    } else {
        if !raw_targets.is_empty() {
            let _ = fs::write(ws.ws_root.join(".last_build_targets"), format!("{}\n", raw_targets.join("\n")));
        }
        let check_args = if !raw_targets.is_empty() { &raw_targets } else { &targets };
        if !check_args.iter().all(|a| a == "kernel") {
            step("[installed]");
            let plan = resolver::resolve_plan(&ws, check_args, None);
            let mut same_cnt = 0usize;
            for nm in &plan.nomodule {
                println!("  {nm}: no installed files");
            }
            for (a, p) in &plan.missing {
                println!("  {a}: not built: {}", p.display());
            }
            for (t, r) in &plan.needs_build {
                println!("  ! {t}: {r}");
            }
            for sl in &plan.symlinks {
                println!("     link  symlink  {} -> {}", sl.remote, sl.target);
            }
            for fi in &plan.files {
                if file_mtime(&fi.local) >= build_start {
                    let sz = fs::metadata(&fi.local).map(|m| human_size(m.len())).unwrap_or_default();
                    println!("  {sz:>7}  updated  {}", fi.remote);
                } else {
                    same_cnt += 1;
                }
            }
            if same_cnt > 0 {
                println!("  ({same_cnt} unchanged companion files)");
            }
        }
    }
    println!("Full log: {}", log_path.display());
    0
}
