use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use crate::elf;
use crate::util::*;

pub const SELINUX_PARTS: &[&str] = &["system", "system_ext", "product", "vendor", "odm"];
pub const SELINUX_SHA256_MAP: &[(&str, &str)] = &[
    ("system", "plat"),
    ("system_ext", "system_ext"),
    ("product", "product"),
];
pub const PROP_PATHS: &[(Option<&str>, &str)] = &[
    (Some("system-build.prop"), "system/build.prop"),
    (Some("system_ext-build.prop"), "system_ext/etc/build.prop"),
    (Some("product-build.prop"), "product/etc/build.prop"),
    (Some("odm-build.prop"), "odm/etc/build.prop"),
    (None, "vendor/build.prop"),
];
pub const ARCHES: &[&str] = &["arm64", "arm", "x86_64", "x86"];

pub const BOOT_IMAGE_JARS: &[(&str, &str)] = &[
    ("system/framework/framework.jar", "framework-minus-apex"),
    ("system/framework/ext.jar", "ext"),
    ("system/framework/telephony-common.jar", "telephony-common"),
    ("system/framework/voip-common.jar", "voip-common"),
    ("system/framework/ims-common.jar", "ims-common"),
    ("system/framework/framework-graphics.jar", "framework-graphics"),
    ("system/framework/framework-location.jar", "framework-location"),
    ("system/framework/framework-ondeviceintelligence-platform.jar", "framework-ondeviceintelligence-platform"),
];

pub fn alias_module(a: &str) -> &str {
    match a {
        "framework" => "framework-minus-apex",
        "libart" | "libart-runtime" => "com.android.art",
        "libc" | "libm" | "libdl" | "linker" | "linker64" | "bionic" | "libyasvara_integrity_bionic" => {
            "com.android.runtime"
        }
        "rkpdapp" | "rkpd" => "com.android.rkpd",
        "sepolicy" | "selinux" => "selinux_policy",
        "build.prop" => "props",
        other => other,
    }
}

/// Expands high-level aliases and shared library/APEX/framework targets into all installable
/// modules that MUST stay coherent when building or installing.
pub fn expand_alias_modules(ws: &Workspace, a: &str) -> Vec<String> {
    match a {
        "integrity"
        | "attestation"
        | "libyasvara_integrity_core"
        | "libyasvara_integrity_core_nostd"
        | "yasvara_integrity_codegen"
        | "yasvara_integrity_contract_java"
        | "yasvara_integrity_bionic_h" => vec![
            "com.android.runtime".into(),
            "keystore2".into(),
            "libyasvara_integrity_jni".into(),
            "framework-minus-apex".into(),
            "services".into(),
            "Laras".into(),
            "com.android.rkpd".into(),
        ],
        "libyasvara_integrity_attest" => vec!["keystore2".into(), "libyasvara_integrity_jni".into()],
        "services" | "services.core" => {
            let mut v = vec!["services".into()];
            if ws.tree.join("vendor/yasvara/integrity/Android.bp").is_file() {
                v.push("libyasvara_integrity_jni".into());
            }
            v
        }
        _ => vec![alias_module(a).to_string()],
    }
}

/// If a built output path is a symlink into `/apex/<name>/...` (e.g. `/system/lib64/libc.so ->
/// /apex/com.android.runtime/lib64/bionic/libc.so`), returns `<name>` so the owning APEX is built.
fn apex_owner_of_symlink(out: &Path, rel: &str) -> Option<String> {
    let local = out.join(rel);
    let md = fs::symlink_metadata(&local).ok()?;
    if !md.file_type().is_symlink() {
        return None;
    }
    let tgt = fs::read_link(&local).ok()?;
    let ts = tgt.to_string_lossy();
    let rest = ts.strip_prefix("/apex/")?;
    let apex = rest.split('/').next()?;
    if !apex.is_empty() { Some(apex.to_string()) } else { None }
}

#[derive(Debug, Clone)]
pub struct FileItem {
    pub local: PathBuf,
    pub remote: String, // leading '/'
}

#[derive(Debug, Clone)]
pub struct SymlinkItem {
    pub target: String,
    pub remote: String, // leading '/'
}

#[derive(Debug, Default)]
pub struct ResolvePlan {
    pub files: Vec<FileItem>,
    pub symlinks: Vec<SymlinkItem>,
    pub missing: Vec<(String, PathBuf)>,
    pub nomodule: Vec<String>,
    pub needs_build: Vec<(String, String)>, // (target, reason)
}

pub fn is_vendor_so(rels: &[String]) -> bool {
    rels.iter()
        .any(|r| r.ends_with(".so") && (r.starts_with("vendor/lib") || r.starts_with("odm/lib")))
}

pub fn is_system_so(rels: &[String]) -> bool {
    rels.iter().any(|r| {
        r.ends_with(".so")
            && (r.starts_with("system/lib")
                || r.starts_with("system_ext/lib")
                || r.starts_with("product/lib"))
    })
}

/// Fast direct scan of `out/soong/Android-*_<device>.mk` for requested module install lists (~30ms).
pub fn soong_installs(ws: &Workspace, modules: &[String]) -> HashMap<String, Vec<String>> {
    let mut found: HashMap<String, Vec<String>> = HashMap::new();
    if modules.is_empty() {
        return found;
    }
    let soong_dir = ws.tree.join("out/soong");
    let suffix = format!("_{}.mk", ws.device);
    let mut newest: Option<(u64, PathBuf)> = None;
    if let Ok(rd) = fs::read_dir(&soong_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let nm = ent.file_name().to_string_lossy().into_owned();
            if nm.starts_with("Android-") && nm.ends_with(&suffix) && p.is_file() {
                let mt = file_mtime(&p);
                if newest.as_ref().is_none_or(|(best, _)| mt > *best) {
                    newest = Some((mt, p));
                }
            }
        }
    }
    let Some((_, export)) = newest else {
        return found;
    };
    let Ok(f) = File::open(&export) else {
        return found;
    };
    let mod_set: HashSet<&str> = modules.iter().map(|s| s.as_str()).collect();
    let prefix = ws.out_prefix();
    let reader = BufReader::with_capacity(256 * 1024, f);
    let mut current: Option<String> = None;

    for ln_res in reader.lines() {
        let Ok(ln) = ln_res else { break };
        if let Some(rest) = ln.strip_prefix("LOCAL_MODULE := ") {
            let nm = rest.trim();
            if mod_set.contains(nm) {
                current = Some(nm.to_string());
            } else {
                current = None;
            }
        } else if ln.starts_with("include ") {
            current = None;
        } else if let Some(ref cur) = current {
            if let Some(rhs) = ln.strip_prefix("LOCAL_SOONG_INSTALL_PAIRS := ") {
                for pair in rhs.split_whitespace() {
                    let dst = pair.rsplit(':').next().unwrap_or(pair);
                    if let Some(rel) = dst.strip_prefix(&prefix) {
                        if partition_of(rel).is_some() {
                            found.entry(cur.clone()).or_default().push(rel.to_string());
                        }
                    }
                }
            } else if let Some(rhs) = ln.strip_prefix("LOCAL_SOONG_INSTALL_SYMLINKS := ") {
                for dst in rhs.split_whitespace() {
                    if let Some(rel) = dst.strip_prefix(&prefix) {
                        if partition_of(rel).is_some() {
                            found.entry(cur.clone()).or_default().push(rel.to_string());
                        }
                    }
                }
            }
        }
    }
    found
}

/// Ultra-fast streaming lookup on 65 MB `module-info.json` without allocating a full JSON DOM (~15ms!).
/// Extracts `"installed"` string lists ONLY for keys present in `want`.
pub fn lookup_module_info_installed(
    out_dir: &Path,
    want: &HashSet<String>,
) -> HashMap<String, Vec<String>> {
    let mut result: HashMap<String, Vec<String>> = HashMap::new();
    if want.is_empty() {
        return result;
    }
    let path = out_dir.join("module-info.json");
    let Ok(f) = File::open(&path) else {
        return result;
    };
    let reader = BufReader::with_capacity(512 * 1024, f);
    let mut cur_mod: Option<String> = None;
    let mut in_installed = false;

    for ln_res in reader.lines() {
        let Ok(ln) = ln_res else { break };
        let tr = ln.trim();
        // Top-level module key in Soong's pretty-printed module-info.json: `  "ModName": {`
        if ln.starts_with("  \"") && tr.ends_with(": {") {
            in_installed = false;
            let key = &tr[1..tr.len() - 4];
            if want.contains(key) {
                cur_mod = Some(key.to_string());
                result.entry(key.to_string()).or_default();
            } else {
                cur_mod = None;
                if result.len() == want.len() {
                    // Note: we only break after finishing the last matched block
                }
            }
            continue;
        }
        if cur_mod.is_none() {
            continue;
        }
        if ln.starts_with("  }") {
            cur_mod = None;
            in_installed = false;
            if result.len() == want.len() {
                break;
            }
            continue;
        }
        if tr.starts_with("\"installed\": [") {
            if tr.ends_with("],") || tr.ends_with(']') {
                // Single-line installed array: `"installed": ["a", "b"],`
                extract_json_strings_in_line(tr, result.get_mut(cur_mod.as_ref().unwrap()).unwrap(), true);
                in_installed = false;
            } else {
                in_installed = true;
            }
            continue;
        }
        if in_installed {
            if tr.starts_with(']') {
                in_installed = false;
            } else if let Some(s) = parse_json_str_elem(tr) {
                result.get_mut(cur_mod.as_ref().unwrap()).unwrap().push(s);
            }
        }
    }
    result
}

fn parse_json_str_elem(tr: &str) -> Option<String> {
    let s = tr.trim_end_matches(',').trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        Some(s[1..s.len() - 1].replace("\\\"", "\"").replace("\\\\", "\\"))
    } else {
        None
    }
}

fn extract_json_strings_in_line(tr: &str, out: &mut Vec<String>, skip_first_key: bool) {
    let bytes = tr.as_bytes();
    let mut i = 0;
    let mut skipped = !skip_first_key;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    break;
                }
                i += 1;
            }
            if i < bytes.len() {
                if !skipped {
                    skipped = true;
                } else {
                    out.push(tr[start..i].to_string());
                }
            }
        }
        i += 1;
    }
}

pub fn prop_build_targets(ws: &Workspace) -> Vec<String> {
    let out = ws.out_dir();
    let want: HashSet<String> = PROP_PATHS
        .iter()
        .filter_map(|(m, _)| m.map(String::from))
        .collect();
    let mi = lookup_module_info_installed(&out, &want);
    let mut targets = Vec::new();
    for &(mod_opt, rel) in PROP_PATHS {
        match mod_opt {
            None => targets.push(format!("{}{rel}", ws.out_prefix())),
            Some(m) => {
                if mi.contains_key(m) || out.join(rel).is_file() {
                    targets.push(m.to_string());
                }
            }
        }
    }
    targets
}

/// Expand module/alias arguments into deduplicated `mka` targets, automatically adding
/// required APEX owners, `dex_bootjars` for bootclasspath jars, dual `.vendor` libraries,
/// and integrity stack companions so partial builds are always coherent and boot-safe.
pub fn expand_build_targets(ws: &Workspace, raw_args: &[String]) -> Vec<String> {
    let out = ws.out_dir();
    let prefix = ws.out_prefix();
    let mut canon: Vec<String> = Vec::new();
    for a in raw_args {
        if a.contains('/') {
            canon.push(a.clone());
        } else {
            canon.extend(expand_alias_modules(ws, a));
        }
    }

    let mut query: Vec<String> = Vec::new();
    for a in &canon {
        if !a.contains('/') && a != "selinux_policy" && a != "props" && a != "dex_bootjars" {
            query.push(a.clone());
            if !a.ends_with(".vendor") {
                query.push(format!("{a}.vendor"));
            }
        }
    }
    let soong = soong_installs(ws, &query);
    let missing_mi: HashSet<String> = query
        .iter()
        .filter(|m| !soong.contains_key(*m))
        .cloned()
        .collect();
    let mi = lookup_module_info_installed(&out, &missing_mi);

    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |t: String| {
        if seen.insert(t.clone()) {
            targets.push(t);
        }
    };

    let get_rels = |name: &str| -> Vec<String> {
        if let Some(v) = soong.get(name) {
            return v.clone();
        }
        mi.get(name)
            .map(|v| {
                v.iter()
                    .filter_map(|p| p.strip_prefix(&prefix).map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };

    for a in &canon {
        if a.contains('/') {
            let rel = a.trim_start_matches('/');
            if rel.ends_with("/etc/selinux") || rel.contains("/etc/selinux/") {
                add("selinux_policy".to_string());
            } else if rel.ends_with("build.prop") {
                for &(mod_opt, prel) in PROP_PATHS {
                    if rel == prel {
                        add(match mod_opt {
                            Some(m) => m.to_string(),
                            None => format!("{prefix}{prel}"),
                        });
                        break;
                    }
                }
            } else if partition_of(rel).is_some() {
                add(format!("{prefix}{rel}"));
                if let Some(apex) = apex_owner_of_symlink(&out, rel) {
                    add(apex);
                }
            }
            continue;
        }
        if a == "props" {
            for t in prop_build_targets(ws) {
                add(t);
            }
            continue;
        }
        add(a.clone());

        // Any bootclasspath JAR requires `dex_bootjars` so boot-*.art/oat/vdex stay CRC-coherent.
        if BOOT_IMAGE_JARS.iter().any(|&(_, m)| m == a.as_str()) {
            add("dex_bootjars".to_string());
        }

        let rels = get_rels(a);
        // Generic APEX owner detection: if this module only installs symlinks into /apex/<name>/,
        // automatically build the owning APEX so the actual binary/library is repackaged.
        for r in &rels {
            if let Some(apex) = apex_owner_of_symlink(&out, r) {
                add(apex);
            }
        }

        if !a.ends_with(".vendor") {
            let vmod = format!("{a}.vendor");
            if is_system_so(&rels) && is_vendor_so(&get_rels(&vmod)) {
                add(vmod);
            }
        }
    }
    targets
}

fn vendor_bp_map(ws: &Workspace) -> HashMap<String, String> {
    let bp = ws.tree.join(format!("vendor/xiaomi/{}/Android.bp", ws.device));
    let mut map = HashMap::new();
    let Ok(txt) = fs::read_to_string(&bp) else {
        return map;
    };
    let mut cur_name: Option<String> = None;
    for ln in txt.lines() {
        let s = ln.trim();
        if s.starts_with("name:") {
            if let Some(q1) = s.find('"') {
                if let Some(q2) = s[q1 + 1..].find('"') {
                    cur_name = Some(s[q1 + 1..q1 + 1 + q2].to_string());
                }
            }
        } else if let Some(ref cn) = cur_name {
            if let Some(idx) = s.find("\"proprietary/") {
                let after = &s[idx + "\"proprietary/".len()..];
                if let Some(end) = after.find('"') {
                    map.entry(after[..end].to_string()).or_insert_with(|| cn.clone());
                }
            } else if s == "}" {
                cur_name = None;
            }
        }
    }
    map
}

fn nearest_bp_module(tree: &Path, repo_rel: &str, file_rel: &str) -> Option<String> {
    let repo_root = tree.join(repo_rel);
    let mut cur = repo_root.join(file_rel).parent()?.to_path_buf();
    while cur.starts_with(&repo_root) {
        let bp = cur.join("Android.bp");
        if bp.is_file() {
            if let Ok(txt) = fs::read_to_string(&bp) {
                let mut names = Vec::new();
                for ln in txt.lines() {
                    let s = ln.trim();
                    if s.starts_with("name:") {
                        if let Some(q1) = s.find('"') {
                            if let Some(q2) = s[q1 + 1..].find('"') {
                                names.push(s[q1 + 1..q1 + 1 + q2].to_string());
                            }
                        }
                    }
                }
                for n in &names {
                    if !n.ends_with("_defaults")
                        && !n.ends_with("_headers")
                        && !n.ends_with("Tests")
                        && !n.ends_with("Test")
                        && !n.ends_with("_license")
                    {
                        return Some(n.clone());
                    }
                }
                if let Some(first) = names.into_iter().next() {
                    return Some(first);
                }
            }
            return None;
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

/// 16-core parallel dirty-repo target detector (replaces serial `installs.py --auto-targets`!).
pub fn auto_detect_targets(ws: &Workspace) -> Vec<String> {
    let dev_repo = format!("device/xiaomi/{}", ws.device);
    let ven_repo = format!("vendor/xiaomi/{}", ws.device);
    let scan_repos: Vec<String> = vec![
        dev_repo,
        ven_repo.clone(),
        "bionic".into(),
        "system/security".into(),
        "hardware/qcom-caf/sm8750/display".into(),
        "hardware/qcom-caf/sm8750/display/core".into(),
        "hardware/qcom-caf/sm8750/display/hal".into(),
        "hardware/qcom-caf/sm8750/display/intf".into(),
        "hardware/xiaomi".into(),
        "vendor/yasvara".into(),
        "packages/apps/Laras".into(),
        "packages/apps/Pentas".into(),
        "packages/apps/Settings".into(),
        "packages/modules/RemoteKeyProvisioning".into(),
        "frameworks/base".into(),
        "frameworks/native".into(),
    ];

    let existing: Vec<&String> = scan_repos
        .iter()
        .filter(|r| ws.tree.join(r).join(".git").exists())
        .collect();

    let per_repo: Vec<(String, Vec<String>)> = par_map(&existing, ws.threads, |&repo_rel| {
        let rdir = ws.tree.join(repo_rel);
        let (rc, out, _) = run_cmd("git", &["-C", &rdir.to_string_lossy(), "status", "--porcelain"], &ws.ws_root, None);
        if rc != 0 || out.trim().is_empty() {
            return (repo_rel.clone(), Vec::new());
        }
        let mut paths = Vec::new();
        for raw in out.lines() {
            if raw.len() < 4 {
                continue;
            }
            let mut p = raw[3..].trim().trim_matches('"');
            if let Some((_, rhs)) = p.split_once(" -> ") {
                p = rhs.trim().trim_matches('"');
            }
            if !p.is_empty() {
                paths.push(p.to_string());
            }
        }
        (repo_rel.clone(), paths)
    });

    let mut vbp: Option<HashMap<String, String>> = None;
    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |t: String| {
        if !t.is_empty() && seen.insert(t.clone()) {
            targets.push(t);
        }
    };

    for (repo_rel, paths) in per_repo {
        for path in paths {
            // Skip pure host/unit test edits and build-system docs so `auto` targets stay focused.
            if path.starts_with("tests/") || path.contains("/tests/") || path.ends_with(".md") {
                continue;
            }
            if path.contains("sepolicy/") || path.starts_with("sepolicy/") {
                add("sepolicy".into());
                continue;
            }
            if path.starts_with("properties/") && path.ends_with(".prop") {
                add("props".into());
                continue;
            }
            if path.starts_with("rootdir/etc/") && path.ends_with(".rc") {
                if let Some(bn) = Path::new(&path).file_name().and_then(|s| s.to_str()) {
                    add(bn.to_string());
                }
                continue;
            }

            // Explicit high-precision mappings for core AOSP/Yasvara repos whose Android.bp files
            // contain internal helper modules (filegroups/defaults/aidl) before the installable target.
            match repo_rel.as_str() {
                "bionic" => {
                    add("com.android.runtime".into());
                    continue;
                }
                "system/security" if path.starts_with("keystore2/") => {
                    add("keystore2".into());
                    continue;
                }
                "packages/apps/Laras" => {
                    add("Laras".into());
                    continue;
                }
                "packages/modules/RemoteKeyProvisioning" => {
                    add("com.android.rkpd".into());
                    continue;
                }
                "frameworks/base" => {
                    if path.starts_with("services/") {
                        add("services".into());
                        continue;
                    }
                    if path.starts_with("core/") || path.starts_with("keystore/") || path.starts_with("libs/") {
                        add("framework-minus-apex".into());
                        if path.ends_with(".aidl") {
                            add("services".into());
                            if path.contains("yasvara") {
                                add("Laras".into());
                            }
                        }
                        continue;
                    }
                }
                "vendor/yasvara" => {
                    if path.starts_with("integrity/") {
                        if path.starts_with("integrity/crates/integrity-bionic/") {
                            add("com.android.runtime".into());
                        } else if path.starts_with("integrity/crates/integrity-attest/") {
                            add("keystore2".into());
                            add("libyasvara_integrity_jni".into());
                        } else if path.starts_with("integrity/crates/integrity-jni/") {
                            add("libyasvara_integrity_jni".into());
                        } else {
                            // integrity-core / integrity-codegen / Android.bp feeds all layers.
                            for t in expand_alias_modules(ws, "integrity") {
                                add(t);
                            }
                        }
                        continue;
                    }
                    if path.starts_with("spoof/") {
                        add("props".into());
                        continue;
                    }
                }
                _ => {}
            }

            if repo_rel == ven_repo && path.starts_with("proprietary/") {
                let rel = &path["proprietary/".len()..];
                let map = vbp.get_or_insert_with(|| vendor_bp_map(ws));
                if let Some(m) = map.get(rel) {
                    add(m.clone());
                } else if partition_of(rel).is_some() {
                    add(rel.to_string());
                }
            } else if [
                ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".java", ".kt", ".aidl", ".xml", ".bp",
            ]
            .iter()
            .any(|ext| path.ends_with(ext))
            {
                if matches!(path.as_str(), "extract-files.py" | "Android.bp" | "Android.mk")
                    || path.ends_with(".mk")
                {
                    continue;
                }
                if let Some(m) = nearest_bp_module(&ws.tree, &repo_rel, &path) {
                    add(m);
                }
            }
        }
    }
    targets
}

fn boot_oat_has_crc(oat_path: &Path, crc32_val: u32) -> bool {
    let needle = crc32_val.to_le_bytes();
    let vdex = oat_path.with_extension("vdex");
    for cand in [oat_path.to_path_buf(), vdex] {
        let real = fs::canonicalize(&cand).unwrap_or(cand);
        if let Ok(data) = fs::read(&real) {
            if data.windows(4).any(|w| w == needle) {
                return true;
            }
        }
    }
    false
}

fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut ents: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        ents.sort();
        for p in ents {
            if let Ok(md) = fs::symlink_metadata(&p) {
                if md.file_type().is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// Resolve all installable files, symlinks, companions, missing files, and stale-rebuild requirements.
pub fn resolve_plan(ws: &Workspace, raw_args: &[String], recent_mins: Option<f64>) -> ResolvePlan {
    let out = ws.out_dir();
    let prefix = ws.out_prefix();
    let mut args: Vec<String> = Vec::new();
    let mut seen_args: HashSet<String> = HashSet::new();
    for a in raw_args {
        if a == "dex_bootjars" {
            // Boot image companions are automatically resolved by framework-minus-apex.
            continue;
        }
        if a.contains('/') {
            if seen_args.insert(a.clone()) {
                args.push(a.clone());
            }
        } else {
            for exp in expand_alias_modules(ws, a) {
                if seen_args.insert(exp.clone()) {
                    args.push(exp);
                }
            }
        }
    }

    let mut query_mods = Vec::new();
    for a in &args {
        if !a.contains('/') && a != "selinux_policy" && a != "props" {
            query_mods.push(a.clone());
            if !a.ends_with(".vendor") {
                query_mods.push(format!("{a}.vendor"));
            }
        }
    }
    let soong = soong_installs(ws, &query_mods);
    let mut mi_cache: Option<HashMap<String, Vec<String>>> = None;

    let mut plan = ResolvePlan::default();
    let mut emitted_rels: HashSet<String> = HashSet::new();
    let mut needs_seen: HashSet<String> = HashSet::new();
    let mut sepolicy_included = false;

    let record_build = |plan: &mut ResolvePlan, seen: &mut HashSet<String>, tgt: &str, reason: String| {
        if seen.insert(tgt.to_string()) {
            plan.needs_build.push((tgt.to_string(), reason));
        }
    };

    let resolve_rel = |rel: &str| -> (bool, Option<String>, String) {
        let local = out.join(rel);
        if let Ok(md) = fs::symlink_metadata(&local) {
            if md.file_type().is_symlink() {
                if let Ok(tgt) = fs::read_link(&local) {
                    let ts = tgt.to_string_lossy().into_owned();
                    if !ts.starts_with('/') {
                        if let Ok(real) = fs::canonicalize(&local) {
                            if let Ok(rel_real) = real.strip_prefix(&out) {
                                if real.is_file() {
                                    let bn = Path::new(rel)
                                        .file_name()
                                        .and_then(|s| s.to_str())
                                        .unwrap_or("");
                                    if rel.contains("/boot-") || bn.starts_with("boot") {
                                        return (false, None, rel_real.to_string_lossy().into_owned());
                                    }
                                }
                            }
                        }
                    }
                    return (true, Some(ts), rel.to_string());
                }
            }
        }
        (false, None, rel.to_string())
    };

    fn emit_inner(
        out: &Path,
        arg: &str,
        rel_in: &str,
        plan: &mut ResolvePlan,
        emitted: &mut HashSet<String>,
        resolve_rel: &dyn Fn(&str) -> (bool, Option<String>, String),
    ) {
        let (is_link, target_opt, rel) = resolve_rel(rel_in);
        if partition_of(&rel).is_none() || !emitted.insert(rel.clone()) {
            return;
        }
        let local = out.join(&rel);
        if is_link {
            let target = target_opt.unwrap_or_default();
            plan.symlinks.push(SymlinkItem {
                target: target.clone(),
                remote: format!("/{rel}"),
            });
            if let Some(trel) = target.strip_prefix('/') {
                if partition_of(trel).is_some() && out.join(trel).is_file() {
                    emit_inner(out, arg, trel, plan, emitted, resolve_rel);
                }
            }
        } else if local.is_file() {
            plan.files.push(FileItem {
                local,
                remote: format!("/{rel}"),
            });
        } else {
            plan.missing.push((arg.to_string(), local));
        }
    }

    let include_sepolicy = |arg: &str,
                            sepolicy_included: &mut bool,
                            plan: &mut ResolvePlan,
                            emitted: &mut HashSet<String>,
                            nseen: &mut HashSet<String>| {
        if *sepolicy_included {
            return;
        }
        *sepolicy_included = true;
        let precomp_rel = ["odm/etc/selinux/precompiled_sepolicy", "vendor/etc/selinux/precompiled_sepolicy"]
            .iter()
            .copied()
            .find(|c| out.join(c).is_file());
        match precomp_rel {
            None => record_build(plan, nseen, "selinux_policy", "precompiled_sepolicy not built yet".into()),
            Some(prel) => {
                let pdir = Path::new(prel).parent().unwrap_or(Path::new(""));
                let pmt = file_mtime(&out.join(prel));
                for &(part, pref) in SELINUX_SHA256_MAP {
                    let src_sha = out.join(part).join(format!("etc/selinux/{pref}_sepolicy_and_mapping.sha256"));
                    let dst_sha = out.join(pdir).join(format!("precompiled_sepolicy.{pref}_sepolicy_and_mapping.sha256"));
                    if !src_sha.is_file() {
                        continue;
                    }
                    if !dst_sha.is_file() {
                        record_build(plan, nseen, "selinux_policy", format!("missing {}", dst_sha.file_name().unwrap_or_default().to_string_lossy()));
                    } else if let (Ok(s1), Ok(s2)) = (fs::read_to_string(&src_sha), fs::read_to_string(&dst_sha)) {
                        if s1.trim() != s2.trim() {
                            record_build(plan, nseen, "selinux_policy", format!("{pref} sha256 mismatch vs precompiled_sepolicy"));
                        }
                    }
                }
                for &part in SELINUX_PARTS {
                    let sdir = out.join(part).join("etc/selinux");
                    if !sdir.is_dir() {
                        continue;
                    }
                    for p in walk_files(&sdir) {
                        if p.extension().and_then(|e| e.to_str()) == Some("cil") && file_mtime(&p) > pmt + 30 {
                            let fname = p.file_name().unwrap_or_default().to_string_lossy();
                            record_build(plan, nseen, "selinux_policy", format!("precompiled_sepolicy older than {fname}"));
                        }
                    }
                }
            }
        }
        for &part in SELINUX_PARTS {
            let sdir = out.join(part).join("etc/selinux");
            if !sdir.is_dir() {
                continue;
            }
            for p in walk_files(&sdir) {
                if let Ok(rel) = p.strip_prefix(&out) {
                    emit_inner(&out, arg, &rel.to_string_lossy(), plan, emitted, &resolve_rel);
                }
            }
        }
    };

    let include_boot_image = |arg: &str,
                              ref_mtime: u64,
                              trigger_target: &str,
                              plan: &mut ResolvePlan,
                              emitted: &mut HashSet<String>,
                              nseen: &mut HashSet<String>| {
        let boot_fw_oat = out.join("system/framework/arm64/boot-framework.oat");
        let boot_art = out.join("system/framework/arm64/boot.art");
        if !boot_fw_oat.is_file() || !boot_art.is_file() {
            record_build(plan, nseen, trigger_target, "boot.art / boot-framework.oat not built yet".into());
        } else if ref_mtime > 0 && (ref_mtime > file_mtime(&boot_fw_oat) + 300 || ref_mtime > file_mtime(&boot_art) + 300) {
            record_build(plan, nseen, trigger_target, "boot-framework.oat older than framework/art".into());
        }
        for &(jar_rel, jar_mod) in BOOT_IMAGE_JARS {
            let jar_local = out.join(jar_rel);
            if !jar_local.is_file() {
                continue;
            }
            emit_inner(&out, arg, jar_rel, plan, emitted, &resolve_rel);
            let stem = Path::new(jar_rel).file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let oat_local = out.join(format!("system/framework/arm64/boot-{stem}.oat"));
            if oat_local.is_file() {
                let dex_crcs: Vec<u32> = zip_entry_crcs(&jar_local)
                    .into_iter()
                    .filter(|(n, _)| n.ends_with(".dex"))
                    .map(|(_, c)| c)
                    .collect();
                if let Some(&crc0) = dex_crcs.first() {
                    if !boot_oat_has_crc(&oat_local, crc0) {
                        if file_mtime(&oat_local) > file_mtime(&jar_local) {
                            record_build(plan, nseen, jar_mod, format!("{stem}.jar DEX CRC 0x{crc0:08x} stale vs boot-{stem}.oat"));
                        } else {
                            record_build(plan, nseen, trigger_target, format!("boot-{stem}.oat DEX CRC mismatch vs {stem}.jar"));
                        }
                    }
                }
            }
        }
        if out.join("system/framework/framework-res.apk").is_file() {
            emit_inner(&out, arg, "system/framework/framework-res.apk", plan, emitted, &resolve_rel);
        }
        for &arch in ARCHES {
            let adir = out.join("system/framework").join(arch);
            if let Ok(rd) = fs::read_dir(&adir) {
                let mut fns: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
                fns.sort();
                for fnm in fns {
                    if fnm.starts_with("boot") && (fnm.ends_with(".art") || fnm.ends_with(".oat") || fnm.ends_with(".vdex")) {
                        emit_inner(&out, arg, &format!("system/framework/{arch}/{fnm}"), plan, emitted, &resolve_rel);
                    }
                }
            }
        }
        if let Ok(rd) = fs::read_dir(out.join("system/framework")) {
            let mut fns: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            fns.sort();
            for fnm in fns {
                if fnm.starts_with("boot") && fnm.ends_with(".vdex") {
                    emit_inner(&out, arg, &format!("system/framework/{fnm}"), plan, emitted, &resolve_rel);
                }
            }
        }
        for prof in ["system/etc/boot-image.prof", "system/etc/boot-image.bprof"] {
            if out.join(prof).is_file() {
                emit_inner(&out, arg, prof, plan, emitted, &resolve_rel);
            }
        }
    };

    let emit_with_companions = |arg: &str,
                                rel_in: &str,
                                expected_rels: &[String],
                                sepolicy_included: &mut bool,
                                plan: &mut ResolvePlan,
                                emitted: &mut HashSet<String>,
                                nseen: &mut HashSet<String>| {
        if format!("/{rel_in}").contains("/etc/selinux/") {
            include_sepolicy(arg, sepolicy_included, plan, emitted, nseen);
            return;
        }
        let (is_link, _, rrel) = resolve_rel(rel_in);
        emit_inner(&out, arg, rel_in, plan, emitted, &resolve_rel);
        if is_link {
            return;
        }
        let rel = rrel;
        let local = out.join(&rel);
        let local_mt = if local.is_file() { file_mtime(&local) } else { 0 };

        if rel == "system/bin/netd" && out.join("system/lib64/oemnetd_aidl_interface-cpp.so").is_file() {
            emit_inner(&out, arg, "system/lib64/oemnetd_aidl_interface-cpp.so", plan, emitted, &resolve_rel);
        }
        if rel == "system/apex/com.android.art.capex" {
            let raw_libart = out.join("apex/com.android.art/lib64/libart.so");
            if !local.is_file() {
                record_build(plan, nseen, "com.android.art", "com.android.art.capex not built yet".into());
            } else if raw_libart.is_file() && file_mtime(&raw_libart) > local_mt + 10 {
                record_build(plan, nseen, "com.android.art", "libart.so newer than com.android.art.capex".into());
            }
            let libart_mt = if raw_libart.is_file() { file_mtime(&raw_libart) } else { 0 };
            include_boot_image(arg, libart_mt, "framework-minus-apex", plan, emitted, nseen);
            return;
        }
        if BOOT_IMAGE_JARS.iter().any(|(j, _)| *j == rel)
            || rel.starts_with("system/framework/boot-")
            || rel.contains("/boot-")
        {
            include_boot_image(arg, local_mt, "framework-minus-apex", plan, emitted, nseen);
            return;
        }
        if rel.ends_with(".jar") || rel.ends_with(".apk") {
            let parent = Path::new(&rel).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            let base = Path::new(&rel).file_name().and_then(|s| s.to_str()).unwrap_or("");
            let stem = Path::new(&rel).file_stem().and_then(|s| s.to_str()).unwrap_or("");
            for pext in [".prof", ".bprof"] {
                let prel = format!("{rel}{pext}");
                if out.join(&prel).is_file() {
                    emit_inner(&out, arg, &prel, plan, emitted, &resolve_rel);
                }
            }
            let mut found_oat = Vec::new();
            for &arch in ARCHES {
                for ext in ["art", "odex", "vdex"] {
                    let cand = if parent.is_empty() {
                        format!("oat/{arch}/{stem}.{ext}")
                    } else {
                        format!("{parent}/oat/{arch}/{stem}.{ext}")
                    };
                    let clocal = out.join(&cand);
                    if clocal.is_file() {
                        found_oat.push(file_mtime(&clocal));
                        emit_inner(&out, arg, &cand, plan, emitted, &resolve_rel);
                    }
                }
            }
            let expected_oats = expected_rels.iter().any(|r| {
                (r.ends_with(".art") || r.ends_with(".odex") || r.ends_with(".vdex"))
                    && r.contains(&format!("/{stem}."))
            });
            let tgt_name = if arg.contains('/') { stem } else { arg };
            if expected_oats && found_oat.is_empty() {
                record_build(plan, nseen, tgt_name, format!("oat for {base} not built yet"));
            } else if !found_oat.is_empty() && local_mt > 0 {
                let oldest = *found_oat.iter().min().unwrap();
                if local_mt > oldest + 300 {
                    record_build(plan, nseen, tgt_name, format!("oat for {base} older than {base}"));
                }
            }
        }
    };

    // --recent MIN (parallel partition walk!)
    if let Some(mins) = recent_mins {
        let cutoff = now_secs().saturating_sub((mins * 60.0) as u64);
        let p_vec: Vec<&str> = PARTITIONS.to_vec();
        let hits: Vec<Vec<String>> = par_map(&p_vec, ws.threads.min(6), |&part| {
            let pdir = out.join(part);
            if !pdir.is_dir() {
                return Vec::new();
            }
            let mut local = Vec::new();
            for p in walk_files(&pdir) {
                if let Ok(md) = fs::symlink_metadata(&p) {
                    let mt = md
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    if mt >= cutoff {
                        if let Ok(rel) = p.strip_prefix(&out) {
                            local.push(rel.to_string_lossy().into_owned());
                        }
                    }
                }
            }
            local
        });
        for rel in hits.into_iter().flatten() {
            emit_with_companions("recent", &rel, &[], &mut sepolicy_included, &mut plan, &mut emitted_rels, &mut needs_seen);
        }
    }

    let mut resolve_module_rels = |mod_name: &str| -> Vec<String> {
        if let Some(v) = soong.get(mod_name) {
            if !v.is_empty() {
                let mut u = Vec::new();
                let mut s = HashSet::new();
                for x in v {
                    if s.insert(x.clone()) {
                        u.push(x.clone());
                    }
                }
                return u;
            }
        }
        let cache = mi_cache.get_or_insert_with(|| {
            let want: HashSet<String> = query_mods.iter().cloned().collect();
            lookup_module_info_installed(&out, &want)
        });
        let mut u = Vec::new();
        let mut s = HashSet::new();
        if let Some(inst) = cache.get(mod_name) {
            for f in inst {
                if let Some(rel) = f.strip_prefix(&prefix) {
                    if partition_of(rel).is_some() && s.insert(rel.to_string()) {
                        u.push(rel.to_string());
                    }
                }
            }
        }
        u
    };

    for arg in &args {
        if arg == "selinux_policy" {
            include_sepolicy(arg, &mut sepolicy_included, &mut plan, &mut emitted_rels, &mut needs_seen);
            continue;
        }
        if arg == "props" {
            let mut any = false;
            for &(_, rel) in PROP_PATHS {
                if out.join(rel).is_file() {
                    emit_inner(&out, arg, rel, &mut plan, &mut emitted_rels, &resolve_rel);
                    any = true;
                }
            }
            if !any {
                plan.nomodule.push(arg.clone());
            }
            continue;
        }
        if arg.contains('/') {
            let rel = if Path::new(arg).is_absolute() {
                Path::new(arg)
                    .strip_prefix(&out)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| arg.trim_start_matches('/').to_string())
            } else if let Some(r) = arg.strip_prefix(&prefix) {
                r.to_string()
            } else {
                arg.trim_start_matches('/').to_string()
            };
            let rel = norm_rel_path(&rel);
            if partition_of(&rel).is_none() {
                plan.nomodule.push(arg.clone());
                continue;
            }
            let local = out.join(&rel);
            let rels: Vec<String> = if local.is_dir() && !fs::symlink_metadata(&local).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                walk_files(&local)
                    .into_iter()
                    .filter_map(|p| p.strip_prefix(&out).ok().map(|r| r.to_string_lossy().into_owned()))
                    .collect()
            } else {
                vec![rel]
            };
            for r in &rels {
                emit_with_companions(arg, r, &rels, &mut sepolicy_included, &mut plan, &mut emitted_rels, &mut needs_seen);
            }
            continue;
        }

        let mut urels = resolve_module_rels(arg);
        if urels.is_empty() {
            urels = find_named_in_out(&out, arg, ws.threads);
        }
        if urels.is_empty() {
            plan.nomodule.push(arg.clone());
            continue;
        }
        for r in &urels {
            emit_with_companions(arg, r, &urels, &mut sepolicy_included, &mut plan, &mut emitted_rels, &mut needs_seen);
        }

        // Auto-attach <mod>.vendor for dual system+vendor shared libraries
        if !arg.ends_with(".vendor") && is_system_so(&urels) {
            let vmod = format!("{arg}.vendor");
            let vrels = resolve_module_rels(&vmod);
            if is_vendor_so(&vrels) {
                let sys_newest = urels
                    .iter()
                    .filter(|r| r.ends_with(".so"))
                    .map(|r| file_mtime(&out.join(r)))
                    .max()
                    .unwrap_or(0);
                for vr in &vrels {
                    let vp = out.join(vr);
                    if !vp.is_file() {
                        record_build(&mut plan, &mut needs_seen, &vmod, format!("{vmod} not built yet"));
                    } else if sys_newest > file_mtime(&vp) + 60 {
                        record_build(&mut plan, &mut needs_seen, &vmod, format!("{vmod} older than {arg}"));
                    }
                    emit_inner(&out, &vmod, vr, &mut plan, &mut emitted_rels, &resolve_rel);
                }
            }
        }
    }

    plan
}

fn find_named_in_out(out: &Path, name: &str, threads: usize) -> Vec<String> {
    let p_vec: Vec<&str> = PARTITIONS.to_vec();
    let hits: Vec<Vec<String>> = par_map(&p_vec, threads.min(6), |&part| {
        let pdir = out.join(part);
        if !pdir.is_dir() {
            return Vec::new();
        }
        let mut local = Vec::new();
        for p in walk_files(&pdir) {
            let fnm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let stem = fnm.split('.').next().unwrap_or("");
            if fnm == name || stem == name {
                if let Ok(rel) = p.strip_prefix(out) {
                    local.push(rel.to_string_lossy().into_owned());
                }
            }
        }
        local
    });
    let mut all: Vec<String> = hits.into_iter().flatten().collect();
    all.sort();
    all
}

// ====================================================== Pre-push Bootloop & Completeness Guards

pub fn extract_vintf_hals(xml: &str) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    let mut pos = 0;
    while let Some(rel) = xml[pos..].find("<hal") {
        let start = pos + rel;
        let Some(gt) = xml[start..].find('>') else { break };
        let open_tag = &xml[start..start + gt];
        let fmt = open_tag
            .find("format=\"")
            .and_then(|i| {
                let after = &open_tag[i + 8..];
                after.find('"').map(|e| after[..e].to_string())
            })
            .unwrap_or_else(|| "aidl".to_string());
        let body_start = start + gt + 1;
        let Some(end_rel) = xml[body_start..].find("</hal>") else { break };
        let body = &xml[body_start..body_start + end_rel];
        if let Some(ns) = body.find("<name>") {
            let a = &body[ns + 6..];
            if let Some(ne) = a.find("</name>") {
                let nm = a[..ne].trim();
                if !nm.is_empty() {
                    out.insert((nm.to_string(), fmt));
                }
            }
        }
        pos = body_start + end_rel + 6;
    }
    out
}

/// Extract `service_name -> (has_override, binary_path_opt)` from an Android init `.rc` file.
pub fn extract_init_services(rc: &str) -> BTreeMap<String, (bool, Option<String>)> {
    let mut svcs: BTreeMap<String, (bool, Option<String>)> = BTreeMap::new();
    let mut cur: Option<String> = None;
    for raw in rc.lines() {
        let ln = raw.trim();
        if ln.is_empty() || ln.starts_with('#') {
            continue;
        }
        let indented = raw.starts_with(|c: char| c.is_ascii_whitespace());
        if !indented {
            let toks: Vec<&str> = ln.split_whitespace().collect();
            if toks.len() >= 2 && toks[0] == "service" {
                let bin = toks.get(2).filter(|p| p.starts_with('/')).map(|s| s.to_string());
                svcs.entry(toks[1].to_string()).or_insert((false, bin));
                cur = Some(toks[1].to_string());
            } else {
                cur = None;
            }
        } else if let Some(ref cname) = cur {
            if ln == "override" {
                if let Some(entry) = svcs.get_mut(cname) {
                    entry.0 = true;
                }
            }
        }
    }
    svcs
}

pub struct GuardReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// Run ALL pre-push safety & completeness guards:
///  1. Duplicate VINTF HAL XML fragment guard
///  2. Duplicate init `service` guard (without `override`) + missing service binary check
///  3. Boot-image <-> bootclasspath JAR DEX CRC32 guard
///  4. ELF64/ELF32 `DT_NEEDED` missing shared-library guard
///  5. SystemServerClasspath deletion warning
pub fn run_pre_push_guards(
    ws: &Workspace,
    changed: &[(&Path, &str)], // (local, remote)
    rm_paths: &[String],
    query_device: bool,
) -> GuardReport {
    let mut rep = GuardReport {
        errors: Vec::new(),
        warnings: Vec::new(),
    };
    let rm_set: HashSet<String> = rm_paths
        .iter()
        .map(|p| format!("/{}", norm_rel_path(p)))
        .collect();
    let changed_map: HashMap<String, PathBuf> = changed
        .iter()
        .map(|(l, r)| (format!("/{}", norm_rel_path(r)), l.to_path_buf()))
        .collect();

    let mut vintf_parts: BTreeSet<String> = BTreeSet::new();
    let mut rc_parts: BTreeSet<String> = BTreeSet::new();
    let mut has_elf = false;

    for (local, remote) in changed {
        let part = remote.trim_start_matches('/').split('/').next().unwrap_or("");
        if remote.contains("/etc/vintf/manifest/") && remote.ends_with(".xml") {
            vintf_parts.insert(part.to_string());
        }
        if remote.contains("/etc/init/") && remote.ends_with(".rc") {
            rc_parts.insert(part.to_string());
        }
        if remote.ends_with(".so") || remote.contains("/bin/") {
            if local.is_file() {
                has_elf = true;
            }
        }
    }

    // 1. VINTF duplicate HAL guard
    if query_device && !vintf_parts.is_empty() {
        let p_list = vintf_parts.iter().cloned().collect::<Vec<_>>().join(" ");
        let cmd = format!(
            "for p in {p_list}; do for f in /$p/etc/vintf/manifest/*.xml; do [ -f \"$f\" ] || continue; echo \"@@FILE:$f@@\"; cat \"$f\"; done; done"
        );
        let (_, dump, _) = ws.adb_shell(&cmd);
        let dev_vintf = split_file_dump(&dump);
        for (remote, local) in &changed_map {
            if !remote.contains("/etc/vintf/manifest/") || !remote.ends_with(".xml") {
                continue;
            }
            let part = remote.trim_start_matches('/').split('/').next().unwrap_or("");
            let Ok(txt) = fs::read_to_string(local) else { continue };
            let pushed_hals = extract_vintf_hals(&txt);
            if pushed_hals.is_empty() {
                continue;
            }
            for (dev_p, dev_xml) in &dev_vintf {
                let norm_dev = format!("/{}", norm_rel_path(dev_p));
                if norm_dev == *remote || rm_set.contains(&norm_dev) {
                    continue;
                }
                if norm_dev.trim_start_matches('/').split('/').next().unwrap_or("") != part {
                    continue;
                }
                let src = changed_map
                    .get(&norm_dev)
                    .and_then(|lp| fs::read_to_string(lp).ok())
                    .unwrap_or_else(|| dev_xml.clone());
                for (hal, fmt) in pushed_hals.intersection(&extract_vintf_hals(&src)) {
                    rep.errors.push(format!(
                        "VINTF DUPLICATE HAL '{hal}' ({fmt}): pushing {remote} conflicts with existing {norm_dev} -> pass `--rm {norm_dev}`"
                    ));
                }
            }
        }
    }

    // 2. Init `.rc` duplicate service + missing binary check
    if !rc_parts.is_empty() {
        let dev_rc = if query_device {
            let p_list = rc_parts.iter().cloned().collect::<Vec<_>>().join(" ");
            let cmd = format!(
                "for p in {p_list}; do for f in /$p/etc/init/*.rc /$p/etc/init/hw/*.rc; do [ -f \"$f\" ] || continue; echo \"@@FILE:$f@@\"; grep -E '^(service[[:space:]]|[[:space:]]+override[[:space:]]*$)' \"$f\" 2>/dev/null; done; done"
            );
            let (_, dump, _) = ws.adb_shell(&cmd);
            split_file_dump(&dump)
        } else {
            HashMap::new()
        };

        let mut needed_bins: Vec<(String, String, String)> = Vec::new();
        for (remote, local) in &changed_map {
            if !remote.contains("/etc/init/") || !remote.ends_with(".rc") {
                continue;
            }
            let part = remote.trim_start_matches('/').split('/').next().unwrap_or("");
            let Ok(txt) = fs::read_to_string(local) else { continue };
            let pushed_svcs = extract_init_services(&txt);
            for (svc, (has_ov, bin_opt)) in &pushed_svcs {
                if let Some(bin) = bin_opt {
                    if !changed_map.contains_key(bin) {
                        needed_bins.push((remote.clone(), svc.clone(), bin.clone()));
                    }
                }
                for (dev_p, dev_txt) in &dev_rc {
                    let norm_dev = format!("/{}", norm_rel_path(dev_p));
                    if norm_dev == *remote || rm_set.contains(&norm_dev) {
                        continue;
                    }
                    if norm_dev.trim_start_matches('/').split('/').next().unwrap_or("") != part {
                        continue;
                    }
                    let src = changed_map
                        .get(&norm_dev)
                        .and_then(|lp| fs::read_to_string(lp).ok())
                        .unwrap_or_else(|| dev_txt.clone());
                    let dev_svcs = extract_init_services(&src);
                    if let Some(&(dev_ov, _)) = dev_svcs.get(svc) {
                        if !has_ov && !dev_ov {
                            rep.errors.push(format!(
                                "INIT DUPLICATE SERVICE '{svc}': pushing {remote} conflicts with existing {norm_dev} -> pass `--rm {norm_dev}`"
                            ));
                        }
                    }
                }
            }
        }
        // Verify declared init service binaries exist on-device (or in $OUT if offline)
        if !needed_bins.is_empty() {
            if query_device {
                let script: String = needed_bins
                    .iter()
                    .map(|(_, _, b)| format!("[ -e {} ] || echo {}", shell_quote(b), shell_quote(b)))
                    .collect::<Vec<_>>()
                    .join("; ");
                let (_, miss_out, _) = ws.adb_shell(&script);
                let miss_set: HashSet<&str> = miss_out.lines().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
                for (rc_p, svc, bin) in &needed_bins {
                    if miss_set.contains(bin.as_str()) {
                        rep.warnings.push(format!(
                            "INIT MISSING BINARY: service '{svc}' in {rc_p} executes `{bin}` which is absent on device & push batch!"
                        ));
                    }
                }
            } else {
                let out = ws.out_dir();
                for (rc_p, svc, bin) in &needed_bins {
                    let rel = bin.trim_start_matches('/');
                    if partition_of(rel).is_some() && !out.join(rel).exists() {
                        rep.warnings.push(format!(
                            "INIT MISSING BINARY: service '{svc}' in {rc_p} executes `{bin}` which is absent in $OUT!"
                        ));
                    }
                }
            }
        }
    }

    // 3. Boot-image <-> bootclasspath JAR DEX CRC32 guard
    for (remote, local) in &changed_map {
        if let Some(rest) = remote.strip_prefix("/system/framework/") {
            if let Some((_, fnm)) = rest.split_once('/') {
                if let Some(stem) = fnm.strip_prefix("boot-").and_then(|s| s.strip_suffix(".oat")) {
                    let jar_remote = format!("/system/framework/{stem}.jar");
                    if let Some(jar_local) = changed_map.get(&jar_remote) {
                        let crcs: Vec<u32> = zip_entry_crcs(jar_local)
                            .into_iter()
                            .filter(|(n, _)| n.ends_with(".dex"))
                            .map(|(_, c)| c)
                            .collect();
                        if let Some(&crc0) = crcs.first() {
                            if !boot_oat_has_crc(local, crc0) {
                                let mod_nm = BOOT_IMAGE_JARS
                                    .iter()
                                    .find(|(j, _)| *j == jar_remote.trim_start_matches('/'))
                                    .map(|(_, m)| *m)
                                    .unwrap_or(stem);
                                rep.errors.push(format!(
                                    "BOOT-IMAGE CHECKSUM MISMATCH: {remote} lacks DEX CRC 0x{crc0:08x} of {jar_remote} -> rebuild `{mod_nm}` and `framework-minus-apex`"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. ELF64/ELF32 DT_NEEDED missing shared-library completeness guard!
    if has_elf {
        let mut batch_libs64: HashSet<String> = HashSet::new();
        let mut batch_libs32: HashSet<String> = HashSet::new();
        let mut elf_checks: Vec<(String, elf::ElfDynamicInfo)> = Vec::new();
        for (remote, local) in &changed_map {
            if !remote.ends_with(".so") && !remote.contains("/bin/") {
                continue;
            }
            if let Some(info) = elf::parse_elf_dynamic(local) {
                if let Some(bn) = Path::new(remote).file_name().and_then(|s| s.to_str()) {
                    if info.is_64bit {
                        batch_libs64.insert(bn.to_string());
                        if let Some(ref sn) = info.soname {
                            batch_libs64.insert(sn.clone());
                        }
                    } else {
                        batch_libs32.insert(bn.to_string());
                        if let Some(ref sn) = info.soname {
                            batch_libs32.insert(sn.clone());
                        }
                    }
                }
                if !info.needed.is_empty() {
                    elf_checks.push((remote.clone(), info));
                }
            }
        }
        if !elf_checks.is_empty() {
            let (avail64, avail32) = collect_available_libs(ws, query_device);
            for (remote, info) in elf_checks {
                let (avail, batch, bits) = if info.is_64bit {
                    (&avail64, &batch_libs64, "64")
                } else {
                    (&avail32, &batch_libs32, "32")
                };
                if avail.is_empty() {
                    continue;
                }
                let mut missing_libs = Vec::new();
                for dep in &info.needed {
                    if !batch.contains(dep) && !avail.contains(dep) {
                        missing_libs.push(dep.clone());
                    }
                }
                if !missing_libs.is_empty() {
                    rep.warnings.push(format!(
                        "ELF{bits} MISSING DT_NEEDED for {remote}: {} (not found on {} or push batch)",
                        missing_libs.join(", "),
                        if query_device { "device" } else { "$OUT" }
                    ));
                }
            }
        }
    }

    // 5. SystemServerClasspath deletion warning
    if !changed_map.contains_key("/system/etc/classpaths/systemserverclasspath.pb") {
        for rm_p in &rm_set {
            if rm_p.starts_with("/system/framework/") && rm_p.ends_with(".jar") {
                rep.warnings.push(format!(
                    "Removing {rm_p} without updating /system/etc/classpaths/systemserverclasspath.pb"
                ));
            }
        }
    }

    rep
}

fn collect_available_libs(ws: &Workspace, query_device: bool) -> (HashSet<String>, HashSet<String>) {
    let mut l64 = HashSet::new();
    let mut l32 = HashSet::new();
    if query_device {
        let cmd = concat!(
            "echo @@64@@; for d in /system/lib64 /system/lib64/bootstrap /system_ext/lib64 /product/lib64 ",
            "/vendor/lib64 /vendor/lib64/hw /vendor/lib64/egl /vendor/lib64/vndk* /odm/lib64 ",
            "/apex/*/lib64 /apex/*/lib64/bionic; do [ -d \"$d\" ] && ls \"$d\" 2>/dev/null; done; ",
            "echo @@32@@; for d in /system/lib /system/lib/bootstrap /system_ext/lib /product/lib ",
            "/vendor/lib /vendor/lib/hw /vendor/lib/egl /odm/lib /apex/*/lib /apex/*/lib/bionic; ",
            "do [ -d \"$d\" ] && ls \"$d\" 2>/dev/null; done"
        );
        let (_, out, _) = ws.adb_shell(cmd);
        let mut is64 = true;
        for ln in out.lines() {
            let t = ln.trim();
            if t == "@@64@@" {
                is64 = true;
            } else if t == "@@32@@" {
                is64 = false;
            } else if t.ends_with(".so") {
                if is64 {
                    l64.insert(t.to_string());
                } else {
                    l32.insert(t.to_string());
                }
            }
        }
    } else {
        let out = ws.out_dir();
        for (dirs, dst) in [
            (
                vec![
                    "system/lib64", "system/lib64/bootstrap", "system_ext/lib64",
                    "product/lib64", "vendor/lib64", "vendor/lib64/hw", "odm/lib64",
                    "apex/com.android.runtime/lib64/bionic",
                ],
                &mut l64,
            ),
            (
                vec![
                    "system/lib", "system/lib/bootstrap", "system_ext/lib",
                    "product/lib", "vendor/lib", "vendor/lib/hw", "odm/lib",
                    "apex/com.android.runtime/lib/bionic",
                ],
                &mut l32,
            ),
        ] {
            for d in dirs {
                if let Ok(rd) = fs::read_dir(out.join(d)) {
                    for e in rd.flatten() {
                        let nm = e.file_name().to_string_lossy().into_owned();
                        if nm.ends_with(".so") {
                            dst.insert(nm);
                        }
                    }
                }
            }
        }
    }
    (l64, l32)
}

fn split_file_dump(s: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut cur: Option<String> = None;
    let mut buf = String::new();
    for ln in s.lines() {
        if let Some(rest) = ln.strip_prefix("@@FILE:") {
            if let Some(p) = rest.strip_suffix("@@") {
                if let Some(prev) = cur.take() {
                    out.insert(prev, std::mem::take(&mut buf));
                }
                cur = Some(p.to_string());
                continue;
            }
        }
        if cur.is_some() {
            buf.push_str(ln);
            buf.push('\n');
        }
    }
    if let Some(prev) = cur {
        out.insert(prev, buf);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_vintf_hals() {
        let xml = r#"
<manifest version="1.0" type="device">
  <hal format="aidl">
    <name>android.hardware.power</name>
    <fqname>IPower/default</fqname>
  </hal>
  <hal format="hidl">
    <name>vendor.qti.hardware.perf</name>
  </hal>
</manifest>
"#;
        let hals = extract_vintf_hals(xml);
        assert!(hals.contains(&("android.hardware.power".into(), "aidl".into())));
        assert!(hals.contains(&("vendor.qti.hardware.perf".into(), "hidl".into())));
    }

    #[test]
    fn test_extract_init_services() {
        let rc = r#"
service vendor.foo /vendor/bin/hw/foo-service
    class hal
    override

service vendor.bar /vendor/bin/bar
    class late_start
"#;
        let svcs = extract_init_services(rc);
        assert_eq!(svcs.get("vendor.foo"), Some(&(true, Some("/vendor/bin/hw/foo-service".into()))));
        assert_eq!(svcs.get("vendor.bar"), Some(&(false, Some("/vendor/bin/bar".into()))));
    }

    #[test]
    fn test_lookup_module_info_installed() {
        let dir = std::env::temp_dir().join(format!("yv-mi-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let sample = r#"{
  "OtherMod": { "class": ["APPS"], "installed": ["out/target/product/onyx/system/app/Other.apk"] },
  "SystemUI": {
    "class": ["APPS"],
    "path": ["frameworks/base/packages/SystemUI"],
    "installed": [
      "out/target/product/onyx/system_ext/priv-app/SystemUI/SystemUI.apk",
      "out/target/product/onyx/system_ext/priv-app/SystemUI/oat/arm64/SystemUI.odex"
    ]
  }
}"#;
        fs::write(dir.join("module-info.json"), sample).unwrap();
        let want: HashSet<String> = ["SystemUI".to_string()].into_iter().collect();
        let got = lookup_module_info_installed(&dir, &want);
        let _ = fs::remove_dir_all(&dir);
        let inst = got.get("SystemUI").expect("SystemUI missing");
        assert_eq!(inst.len(), 2);
        assert!(inst[0].ends_with("SystemUI.apk"));
        assert!(inst[1].ends_with("SystemUI.odex"));
    }

    #[test]
    fn test_apex_and_integrity_aliases() {
        assert_eq!(alias_module("libc"), "com.android.runtime");
        assert_eq!(alias_module("linker"), "com.android.runtime");
        assert_eq!(alias_module("rkpdapp"), "com.android.rkpd");
        assert_eq!(alias_module("framework"), "framework-minus-apex");
    }
}
