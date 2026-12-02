//! `yv sdk` — Export & publish `yasvara-app-sdk` bundle for standalone Gradle / GitHub CI builds
//! of Yasvara platform apps (Pentas, Laras, Rekam).
//!
//! Packs already-compiled Soong turbine/bytecode JARs, Android AARs (manifest + classes.jar +
//! R.txt + res/), Yasvara AIDL/Java client sources, and arm64 Rust JNI libraries into a single
//! `yasvara-app-sdk.tar.zst` archive with a SHA-256 `manifest.json`.
//!
//! Publishing uploads the archive as a GitHub Release Asset on `Yasvara/android_vendor_yasvara`
//! (zero git bloat, public read without PAT).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::builder;
use crate::util::{Workspace, c_bold, c_green, c_nc, fail_msg, note, step};

const DEFAULT_REPO: &str = "Yasvara/android_vendor_yasvara";
const DEFAULT_TAG: &str = "sdk-17.0";
const ARCHIVE_NAME: &str = "yasvara-app-sdk.tar.zst";

/// Soong module names built when `--build` is requested.
const SDK_SOONG_TARGETS: &[&str] = &[
    "framework",
    "SettingsLibDisplayUtils",
    "SystemUIPluginLib",
    "SystemUIClocks-YasvaraLib",
    "SystemUIClocks-CommonLib",
    "PlatformAnimationLib",
    "SystemUILogLib",
    "com_android_systemui_flags_lib",
    "monet",
    "libmonet",
    "YasvaraMonet",
    "rekam-core",
    "rekam-client",
    "rekam-controls",
    "yasvara.pantau-java",
    "yasvara.pasang-java",
    "yasvara-kait-ipc",
    "libsaring_jni",
    "libyasvara_theme_jni",
];

struct JarSpec {
    dest_dir: &'static str,
    dest_name: &'static str,
    soong_rel: &'static str,
}

const JAR_SPECS: &[JarSpec] = &[
    // compileOnly stub (must precede android.jar on classpath)
    JarSpec {
        dest_dir: "stubs",
        dest_name: "framework.jar",
        soong_rel: "frameworks/base/framework/android_common/turbine-combined/framework.jar",
    },
    // Full-bytecode runtime libraries
    JarSpec {
        dest_dir: "libs",
        dest_name: "SettingsLibDisplayUtils.jar",
        soong_rel: "frameworks/base/packages/SettingsLib/DisplayUtils/SettingsLibDisplayUtils/android_common/javac/SettingsLibDisplayUtils.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "SystemUIPluginLib.jar",
        soong_rel: "frameworks/base/packages/SystemUI/plugin/SystemUIPluginLib/android_common/kotlin/SystemUIPluginLib.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "SystemUIPluginLib-java.jar",
        soong_rel: "frameworks/base/packages/SystemUI/plugin/SystemUIPluginLib/android_common/javac/SystemUIPluginLib.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "PlatformAnimationLib.jar",
        soong_rel: "frameworks/base/packages/SystemUI/animation/PlatformAnimationLib/android_common/kotlin/PlatformAnimationLib.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "PlatformAnimationLib-java.jar",
        soong_rel: "frameworks/base/packages/SystemUI/animation/PlatformAnimationLib/android_common/javac/PlatformAnimationLib.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "SystemUILogLib.jar",
        soong_rel: "frameworks/base/packages/SystemUI/log/SystemUILogLib/android_common/kotlin/SystemUILogLib.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "SystemUILogLib-java.jar",
        soong_rel: "frameworks/base/packages/SystemUI/log/SystemUILogLib/android_common/javac/SystemUILogLib.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "SystemUIClocks-CommonLib-java.jar",
        soong_rel: "frameworks/base/packages/SystemUI/customization/clocks/common/SystemUIClocks-CommonLib/android_common/javac/SystemUIClocks-CommonLib.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "com_android_systemui_flags_lib.jar",
        soong_rel: "frameworks/base/packages/SystemUI/aconfig/com_android_systemui_flags_lib/android_common/javac/com_android_systemui_flags_lib.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "monet.jar",
        soong_rel: "frameworks/libs/systemui/monet/monet/android_common/javac/monet.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "libmonet.jar",
        soong_rel: "external/libmonet/libmonet/android_common/javac/libmonet.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "YasvaraMonet.jar",
        soong_rel: "frameworks/libs/systemui/monet/yasvara/YasvaraMonet/android_common/javac/YasvaraMonet.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "rekam-core.jar",
        soong_rel: "packages/apps/Rekam/core/rekam-core/android_common/kotlin/rekam-core.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "rekam-client.jar",
        soong_rel: "packages/apps/Rekam/rekam-client/android_common/kotlin/rekam-client.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "rekam-client-java.jar",
        soong_rel: "packages/apps/Rekam/rekam-client/android_common/javac/rekam-client.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "yasvara.pantau-java.jar",
        soong_rel: "vendor/yasvara/pantau/aidl/yasvara.pantau-java/android_common/javac/yasvara.pantau-java.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "yasvara.pasang-java.jar",
        soong_rel: "vendor/yasvara/pasang/aidl/yasvara.pasang-java/android_common/javac/yasvara.pasang-java.jar",
    },
    JarSpec {
        dest_dir: "libs",
        dest_name: "yasvara-kait-ipc.jar",
        soong_rel: "vendor/yasvara/kait/yasvara-kait-ipc/android_common/javac/yasvara-kait-ipc.jar",
    },
];

struct AarSpec {
    name: &'static str,
    manifest_src: &'static str,
    res_src: &'static str,
    classes_soong: &'static str,
    r_txt_soong: &'static str,
}

const AAR_SPECS: &[AarSpec] = &[
    AarSpec {
        name: "SystemUIClocks-YasvaraLib.aar",
        manifest_src: "frameworks/base/packages/SystemUI/customization/clocks/yasvara/AndroidManifest.xml",
        res_src: "frameworks/base/packages/SystemUI/customization/clocks/yasvara/res",
        classes_soong: "frameworks/base/packages/SystemUI/customization/clocks/yasvara/SystemUIClocks-YasvaraLib/android_common/kotlin/SystemUIClocks-YasvaraLib.jar",
        r_txt_soong: "frameworks/base/packages/SystemUI/customization/clocks/yasvara/SystemUIClocks-YasvaraLib/android_common/R.txt",
    },
    AarSpec {
        name: "SystemUIClocks-CommonLib.aar",
        manifest_src: "frameworks/base/packages/SystemUI/customization/clocks/common/AndroidManifest.xml",
        res_src: "frameworks/base/packages/SystemUI/customization/clocks/common/res",
        classes_soong: "frameworks/base/packages/SystemUI/customization/clocks/common/SystemUIClocks-CommonLib/android_common/kotlin/SystemUIClocks-CommonLib.jar",
        r_txt_soong: "frameworks/base/packages/SystemUI/customization/clocks/common/SystemUIClocks-CommonLib/android_common/R.txt",
    },
    AarSpec {
        name: "rekam-controls.aar",
        manifest_src: "packages/apps/Rekam/controls/AndroidManifest.xml",
        res_src: "packages/apps/Rekam/controls/res",
        classes_soong: "packages/apps/Rekam/rekam-controls/android_common/kotlin/rekam-controls.jar",
        r_txt_soong: "packages/apps/Rekam/rekam-controls/android_common/R.txt",
    },
];

const AIDL_SRCS: &[&str] = &[
    "com/android/server/yasvara/root/IYasvaraRoot.aidl",
    "com/android/server/yasvara/ketik/IYasvaraKetik.aidl",
    "com/android/server/yasvara/visibility/IYasvaraAppVisibility.aidl",
    "com/android/server/yasvara/lelap/IYasvaraLelap.aidl",
    "com/android/server/yasvara/nada/INadaManager.aidl",
    "com/android/server/yasvara/saring/IYasvaraSaring.aidl",
    "com/android/server/yasvara/padat/IYasvaraPadat.aidl",
    "com/android/server/yasvara/samar/IYasvaraSamar.aidl",
    "com/android/server/yasvara/tempel/IYasvaraTempel.aidl",
];

const JAVA_CLIENT_SRCS: &[&str] = &[
    "com/android/server/yasvara/nada/Nada.java",
];

struct JniSpec {
    so_name: &'static str,
    soong_dir: &'static str,
}

const JNI_SPECS: &[JniSpec] = &[
    JniSpec {
        so_name: "libsaring_jni.so",
        soong_dir: "vendor/yasvara/saring/libsaring_jni",
    },
    JniSpec {
        so_name: "libyasvara_theme_jni.so",
        soong_dir: "vendor/yasvara/theme-core/libyasvara_theme_jni",
    },
];

const SDK_HELP: &str = r#"yv sdk -- Export & publish Yasvara App SDK for standalone Gradle / GitHub CI builds

USAGE:
  yv sdk export  [--build] [--out <dir>]
  yv sdk publish [--build] [--tag <tag>] [--repo <owner/name>] [--out <dir>]

OPTIONS:
  --build           Run minimal Soong build for SDK modules before packing
  --out <dir>       Output directory (default: <ws>/work/yasvara-app-sdk)
  --tag <tag>       GitHub Release tag (default: sdk-17.0)
  --repo <repo>     GitHub repo for release (default: Yasvara/android_vendor_yasvara)
"#;

pub fn cmd_sdk(ws: &Workspace, args: &[String]) -> i32 {
    let Some(sub) = args.first().map(|s| s.as_str()) else {
        print!("{SDK_HELP}");
        return 1;
    };
    if sub == "-h" || sub == "--help" {
        print!("{SDK_HELP}");
        return 0;
    }

    let mut do_build = false;
    let mut out_dir = ws.ws_root.join("work/yasvara-app-sdk");
    let mut tag = DEFAULT_TAG.to_string();
    let mut repo = DEFAULT_REPO.to_string();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{SDK_HELP}");
                return 0;
            }
            "--build" | "-b" => do_build = true,
            "--out" | "-o" if i + 1 < args.len() => {
                out_dir = PathBuf::from(&args[i + 1]);
                i += 1;
            }
            "--tag" if i + 1 < args.len() => {
                tag = args[i + 1].clone();
                i += 1;
            }
            "--repo" if i + 1 < args.len() => {
                repo = args[i + 1].clone();
                i += 1;
            }
            other => {
                fail_msg(&format!("Unknown option: {other}"));
                return 2;
            }
        }
        i += 1;
    }

    match sub {
        "export" => match export_sdk(ws, &out_dir, &tag, do_build) {
            Ok(_) => 0,
            Err(e) => {
                fail_msg(&e);
                1
            }
        },
        "publish" => match export_sdk(ws, &out_dir, &tag, do_build) {
            Ok(archive) => match publish_sdk(&archive, &out_dir.join("manifest.json"), &repo, &tag) {
                Ok(_) => 0,
                Err(e) => {
                    fail_msg(&e);
                    1
                }
            },
            Err(e) => {
                fail_msg(&e);
                1
            }
        },
        other => {
            fail_msg(&format!("Unknown sdk subcommand: {other}"));
            print!("{SDK_HELP}");
            2
        }
    }
}

fn export_sdk(ws: &Workspace, out_dir: &Path, tag: &str, do_build: bool) -> Result<PathBuf, String> {
    if do_build {
        step("Building SDK targets via Soong...");
        let mut build_args = vec![ws.device.clone(), "userdebug".to_string()];
        build_args.extend(SDK_SOONG_TARGETS.iter().map(|s| s.to_string()));
        let mut reexec = vec!["build".to_string()];
        reexec.extend(build_args.clone());
        let rc = builder::cmd_build(ws, &build_args, &reexec);
        if rc != 0 {
            return Err(format!("Soong build failed with exit code {rc}"));
        }
    }

    let inter = ws.tree.join("out/soong/.intermediates");
    if !inter.is_dir() {
        return Err(format!(
            "Soong intermediates not found at {} (run with --build first)",
            inter.display()
        ));
    }

    step(&format!("Exporting yasvara-app-sdk -> {}", out_dir.display()));
    let stage = out_dir.join("stage");
    if stage.exists() {
        fs::remove_dir_all(&stage).map_err(|e| format!("clean stage: {e}"))?;
    }
    fs::create_dir_all(&stage).map_err(|e| format!("mkdir stage: {e}"))?;

    // 1. Copy stubs & bytecode JARs
    for spec in JAR_SPECS {
        let src = inter.join(spec.soong_rel);
        if !src.is_file() {
            return Err(format!(
                "Missing Soong JAR: {} (run `yv sdk export --build`)",
                src.display()
            ));
        }
        let dst = stage.join(spec.dest_dir).join(spec.dest_name);
        copy_file(&src, &dst)?;
    }
    println!("  {}✓{} Packed {} JARs (stubs + libs)", c_green(), c_nc(), JAR_SPECS.len());

    // 2. Pack real Android AARs (AndroidManifest.xml + classes.jar + R.txt + res/)
    let aar_dir = stage.join("aars");
    fs::create_dir_all(&aar_dir).map_err(|e| format!("mkdir aars: {e}"))?;
    for spec in AAR_SPECS {
        pack_aar(ws, &inter, spec, &aar_dir.join(spec.name))?;
    }
    println!("  {}✓{} Packed {} Android AARs", c_green(), c_nc(), AAR_SPECS.len());

    // 3. Copy Yasvara AIDL & Java client sources
    let services_java = ws.tree.join("frameworks/base/services/core/java");
    for rel in AIDL_SRCS {
        copy_file(&services_java.join(rel), &stage.join("aidl").join(rel))?;
    }
    for rel in JAVA_CLIENT_SRCS {
        copy_file(&services_java.join(rel), &stage.join("java").join(rel))?;
    }
    println!(
        "  {}✓{} Copied {} AIDL + {} Java client sources",
        c_green(),
        c_nc(),
        AIDL_SRCS.len(),
        JAVA_CLIENT_SRCS.len()
    );

    // 4. Copy arm64 Rust JNI libraries
    let jni_dir = stage.join("jni/arm64-v8a");
    fs::create_dir_all(&jni_dir).map_err(|e| format!("mkdir jni: {e}"))?;
    for spec in JNI_SPECS {
        let so_src = find_arm64_so(&inter.join(spec.soong_dir), spec.so_name)?;
        copy_file(&so_src, &jni_dir.join(spec.so_name))?;
    }
    println!("  {}✓{} Copied {} arm64 JNI libs", c_green(), c_nc(), JNI_SPECS.len());

    // 5. Write manifest.json
    let fwb_rev = git_rev(&ws.tree.join("frameworks/base"));
    let vendor_rev = git_rev(&ws.tree.join("vendor/yasvara"));
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let manifest = format!(
        "{{\n  \"tag\": \"{tag}\",\n  \"timestamp\": {ts},\n  \"device\": \"{}\",\n  \"frameworks_base\": \"{fwb_rev}\",\n  \"vendor_yasvara\": \"{vendor_rev}\"\n}}\n",
        ws.device
    );
    fs::write(stage.join("manifest.json"), &manifest)
        .map_err(|e| format!("write stage manifest.json: {e}"))?;
    fs::write(out_dir.join("manifest.json"), &manifest)
        .map_err(|e| format!("write out manifest.json: {e}"))?;

    // 6. Compress into yasvara-app-sdk.tar.zst
    let archive = out_dir.join(ARCHIVE_NAME);
    if archive.exists() {
        let _ = fs::remove_file(&archive);
    }
    let status = Command::new("tar")
        .arg("--zstd")
        .arg("-cf")
        .arg(&archive)
        .arg("-C")
        .arg(&stage)
        .arg(".")
        .status()
        .map_err(|e| format!("spawn tar --zstd: {e}"))?;
    if !status.success() {
        return Err(format!("tar --zstd failed with status {status}"));
    }

    let size_mb = fs::metadata(&archive)
        .map(|m| m.len() as f64 / (1024.0 * 1024.0))
        .unwrap_or(0.0);
    println!(
        "{}✓ Exported{} {} ({:.2} MiB)",
        c_green(),
        c_nc(),
        archive.display(),
        size_mb
    );
    Ok(archive)
}

fn pack_aar(ws: &Workspace, inter: &Path, spec: &AarSpec, out_aar: &Path) -> Result<(), String> {
    let manifest = ws.tree.join(spec.manifest_src);
    let res_dir = ws.tree.join(spec.res_src);
    let classes = inter.join(spec.classes_soong);
    let r_txt = inter.join(spec.r_txt_soong);

    for (label, p) in [
        ("manifest", &manifest),
        ("classes.jar", &classes),
        ("R.txt", &r_txt),
    ] {
        if !p.is_file() {
            return Err(format!("Missing AAR {label} for {}: {}", spec.name, p.display()));
        }
    }

    let tmp = out_aar.with_extension("aar.tmp");
    if tmp.exists() {
        fs::remove_dir_all(&tmp).map_err(|e| format!("clean aar tmp: {e}"))?;
    }
    fs::create_dir_all(&tmp).map_err(|e| format!("mkdir aar tmp: {e}"))?;

    copy_file(&manifest, &tmp.join("AndroidManifest.xml"))?;
    copy_file(&classes, &tmp.join("classes.jar"))?;
    copy_file(&r_txt, &tmp.join("R.txt"))?;
    if res_dir.is_dir() {
        copy_dir_recursive(&res_dir, &tmp.join("res"))?;
    }

    if out_aar.exists() {
        let _ = fs::remove_file(out_aar);
    }
    let status = Command::new("zip")
        .args(["-q", "-r"])
        .arg(out_aar)
        .arg(".")
        .current_dir(&tmp)
        .status()
        .map_err(|e| format!("spawn zip for {}: {e}", spec.name))?;
    let _ = fs::remove_dir_all(&tmp);
    if !status.success() {
        return Err(format!("zip failed for {} with status {status}", spec.name));
    }
    Ok(())
}

fn find_arm64_so(dir: &Path, so_name: &str) -> Result<PathBuf, String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("read {}: {e} (run with --build)", dir.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("android_arm64") && name_str.ends_with("_shared") {
            let candidate = entry.path().join(so_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(format!(
        "Could not locate arm64 {so_name} under {}",
        dir.display()
    ))
}

fn publish_sdk(archive: &Path, manifest: &Path, repo: &str, tag: &str) -> Result<(), String> {
    step(&format!(
        "Publishing {} to {}{repo}{} release {}{tag}{}...",
        ARCHIVE_NAME,
        c_bold(),
        c_nc(),
        c_bold(),
        c_nc()
    ));

    // Check if release already exists; create if not, otherwise overwrite assets (--clobber).
    let exists = Command::new("gh")
        .args(["release", "view", tag, "--repo", repo])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if exists {
        note(&format!("Release {tag} exists; updating assets (--clobber)"));
        let status = Command::new("gh")
            .args(["release", "upload", tag, "--repo", repo, "--clobber"])
            .arg(archive)
            .arg(manifest)
            .status()
            .map_err(|e| format!("spawn gh release upload: {e}"))?;
        if !status.success() {
            return Err(format!("gh release upload failed with status {status}"));
        }
    } else {
        let notes = format!(
            "Yasvara App SDK ({tag}) for standalone Gradle & GitHub CI builds of Pentas, Laras, and Rekam."
        );
        let status = Command::new("gh")
            .args([
                "release",
                "create",
                tag,
                "--repo",
                repo,
                "--title",
                &format!("Yasvara App SDK ({tag})"),
                "--notes",
                &notes,
            ])
            .arg(archive)
            .arg(manifest)
            .status()
            .map_err(|e| format!("spawn gh release create: {e}"))?;
        if !status.success() {
            return Err(format!("gh release create failed with status {status}"));
        }
    }

    println!(
        "{}✓ Published{} https://github.com/{repo}/releases/download/{tag}/{ARCHIVE_NAME}",
        c_green(),
        c_nc()
    );
    Ok(())
}

fn copy_file(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    fs::copy(src, dst)
        .map(|_| ())
        .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("readdir {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("entry: {e}"))?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &target)?;
        } else {
            copy_file(&path, &target)?;
        }
    }
    Ok(())
}

fn git_rev(repo: &Path) -> String {
    Command::new("git")
        .args(["-C"])
        .arg(repo)
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}
