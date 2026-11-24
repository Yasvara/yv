use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use crate::util::*;

// ====================================================== 1. `yv context` (source bundler)

const SKIP_DIRS: &[&str] = &[".git", ".repo", ".ccache", "__pycache__", "out", "node_modules", "target"];
const TEXT_EXTS: &[&str] = &[
    "aidl", "bp", "c", "cc", "cfg", "conf", "cpp", "defconfig", "dts", "dtsi",
    "frag", "glsl", "go", "h", "hal", "hpp", "java", "json", "kts", "kt", "md",
    "mk", "properties", "proto", "py", "rc", "rs", "sh", "smali", "te", "txt",
    "vintf", "xml",
];

fn expand_context_inputs(ws: &Workspace, inputs: &[String], recursive: bool) -> (Vec<PathBuf>, Vec<String>) {
    let mut found = Vec::new();
    let mut missing = Vec::new();
    let mut seen = HashSet::new();

    for raw in inputs {
        let p = PathBuf::from(raw);
        let full = if p.is_absolute() { p } else { ws.ws_root.join(&p) };
        if !full.exists() {
            missing.push(raw.clone());
            continue;
        }
        if full.is_dir() {
            if !recursive {
                missing.push(format!("{raw} (directory; pass -r)"));
                continue;
            }
            let mut stack = vec![full];
            while let Some(dir) = stack.pop() {
                let Ok(rd) = fs::read_dir(&dir) else { continue };
                let mut ents: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                ents.sort();
                for ent in ents {
                    let nm = ent.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if ent.is_dir() {
                        if !SKIP_DIRS.contains(&nm) {
                            stack.push(ent);
                        }
                    } else if ent.is_file() {
                        let ext = ent.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
                        if TEXT_EXTS.contains(&ext.as_str()) {
                            let real = fs::canonicalize(&ent).unwrap_or(ent.clone());
                            if seen.insert(real) {
                                found.push(ent);
                            }
                        }
                    }
                }
            }
        } else if full.is_file() {
            let real = fs::canonicalize(&full).unwrap_or(full.clone());
            if seen.insert(real) {
                found.push(full);
            }
        }
    }
    (found, missing)
}

pub fn cmd_context(ws: &Workspace, args: &[String]) -> i32 {
    let mut out_path = ws.ws_root.join("context.txt");
    let mut list_file: Option<PathBuf> = None;
    let mut note_txt: Option<String> = None;
    let mut recursive = false;
    let mut dry_run = false;
    let mut max_bytes: usize = 512 * 1024;
    let mut inputs: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" if i + 1 < args.len() => {
                out_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "-f" | "--file" if i + 1 < args.len() => {
                list_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--note" if i + 1 < args.len() => {
                note_txt = Some(args[i + 1].clone());
                i += 2;
            }
            "--max-bytes" if i + 1 < args.len() => {
                max_bytes = args[i + 1].parse().unwrap_or(max_bytes);
                i += 2;
            }
            "-r" | "--recursive" => {
                recursive = true;
                i += 1;
            }
            "-n" | "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            other => {
                inputs.push(other.to_string());
                i += 1;
            }
        }
    }
    if let Some(lf) = list_file {
        if let Ok(txt) = fs::read_to_string(&lf) {
            for ln in txt.lines() {
                let t = ln.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    inputs.push(t.to_string());
                }
            }
        }
    }
    if inputs.is_empty() {
        fail_msg("usage: yv context [-o context.txt] [-r] [--note TEXT] [-f list.txt] [--dry-run] FILE...");
        return 2;
    }

    let (found, missing) = expand_context_inputs(ws, &inputs, recursive);
    for m in &missing {
        note(&format!("missing: {m}"));
    }
    let token = format!("{:08x}", now_secs() ^ (std::process::id() as u64));
    let mut out = String::new();
    if let Some(n) = note_txt {
        out.push_str(&format!("# NOTE: {n}\n\n"));
    }
    let mut included = 0usize;
    for p in &found {
        let Ok(bytes) = fs::read(p) else { continue };
        let rel = p
            .strip_prefix(&ws.ws_root)
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_else(|_| p.to_string_lossy().into_owned());
        if bytes.iter().take(8192).any(|&b| b == 0) {
            note(&format!("skip binary: {rel}"));
            continue;
        }
        if max_bytes > 0 && bytes.len() > max_bytes {
            note(&format!("skip >{max_bytes}B: {rel} ({} B)", bytes.len()));
            continue;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            note(&format!("skip non-utf8: {rel}"));
            continue;
        };
        if dry_run {
            println!("  {:>7}  {rel}", human_size(bytes.len() as u64));
        } else {
            out.push_str(&format!("===== BEGIN {token} {rel} =====\n"));
            out.push_str(text);
            if !text.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&format!("===== END {token} {rel} =====\n\n"));
        }
        included += 1;
    }
    if dry_run {
        println!("Dry run: {included} file(s) would be packed into {}", out_path.display());
        return 0;
    }
    if let Err(e) = fs::write(&out_path, out.as_bytes()) {
        fail_msg(&format!("write {}: {e}", out_path.display()));
        return 1;
    }
    println!(
        "{}✓ Packed {included} file(s) ({}) -> {}{}",
        c_green(),
        human_size(out.len() as u64),
        out_path.display(),
        c_nc()
    );
    0
}

// ====================================================== 2. `yv props` (protobuf persistent_properties)

const PERSIST_PROPS_PATH: &str = "/data/property/persistent_properties";

fn read_varint(buf: &[u8], i: &mut usize) -> Result<u64, String> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        if *i >= buf.len() {
            return Err("truncated varint".into());
        }
        let b = buf[*i];
        *i += 1;
        v |= ((b & 0x7f) as u64) << shift;
        shift += 7;
        if b < 0x80 {
            return Ok(v);
        }
        if shift >= 64 {
            return Err("varint overflow".into());
        }
    }
}

fn write_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn parse_len_fields(buf: &[u8]) -> Result<Vec<(u64, &[u8])>, String> {
    let mut i = 0;
    let mut out = Vec::new();
    while i < buf.len() {
        let key = read_varint(buf, &mut i)?;
        if key & 7 != 2 {
            return Err(format!("unexpected protobuf wire type {}", key & 7));
        }
        let n = read_varint(buf, &mut i)? as usize;
        if i + n > buf.len() {
            return Err("truncated length-delimited field".into());
        }
        out.push((key >> 3, &buf[i..i + n]));
        i += n;
    }
    Ok(out)
}

pub fn decode_persistent_props(buf: &[u8]) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (num, rec) in parse_len_fields(buf)? {
        if num != 1 {
            continue;
        }
        let (mut name, mut val) = (String::new(), String::new());
        for (fnum, fbytes) in parse_len_fields(rec)? {
            let s = std::str::from_utf8(fbytes).map_err(|_| "non-utf8 property")?.to_string();
            match fnum {
                1 => name = s,
                2 => val = s,
                _ => {}
            }
        }
        out.push((name, val));
    }
    Ok(out)
}

pub fn encode_persistent_props(props: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, val) in props {
        let mut rec = Vec::new();
        for (fnum, s) in [(1u64, name.as_str()), (2u64, val.as_str())] {
            let b = s.as_bytes();
            write_varint((fnum << 3) | 2, &mut rec);
            write_varint(b.len() as u64, &mut rec);
            rec.extend_from_slice(b);
        }
        write_varint((1u64 << 3) | 2, &mut out);
        write_varint(rec.len() as u64, &mut out);
        out.extend_from_slice(&rec);
    }
    out
}

pub fn cmd_props(ws: &Workspace, args: &[String]) -> i32 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    if sub != "list" && sub != "drop" {
        fail_msg("usage: yv props list [SUBSTR]  |  yv props drop <SUBSTR> [--yes]");
        return 2;
    }
    if let Err(e) = ws.ensure_root() {
        fail_msg(&e);
        return 1;
    }
    let raw = match ws.adb_exec_out(&format!("cat {PERSIST_PROPS_PATH}")) {
        Ok(b) => b,
        Err(e) => {
            fail_msg(&e);
            return 1;
        }
    };
    let props = match decode_persistent_props(&raw) {
        Ok(p) => p,
        Err(e) => {
            fail_msg(&format!("decode failed: {e}"));
            return 1;
        }
    };
    if encode_persistent_props(&props) != raw {
        fail_msg("re-encoding does not reproduce persistent_properties byte-for-byte; refusing to edit");
        return 1;
    }

    let pat = args
        .get(1)
        .filter(|s| !s.starts_with('-'))
        .map(|s| s.as_str())
        .unwrap_or("");
    let yes = args.iter().any(|a| a == "--yes" || a == "-y");

    let hits: Vec<&(String, String)> = props
        .iter()
        .filter(|(n, _)| pat.is_empty() || n.contains(pat))
        .collect();
    for (n, v) in &hits {
        println!("{n}={v}");
    }
    if sub == "list" {
        return 0;
    }
    if pat.is_empty() || hits.is_empty() {
        println!("nothing to drop");
        return 0;
    }
    let dropped = hits.len();
    if !yes {
        println!("{} to drop of {}; re-run with --yes to apply", dropped, props.len());
        return 0;
    }
    let keep: Vec<(String, String)> = props
        .into_iter()
        .filter(|(n, _)| !n.contains(pat))
        .collect();
    let encoded = encode_persistent_props(&keep);
    let tmp = std::env::temp_dir().join(format!("yv-props-{}.pb", std::process::id()));
    if let Err(e) = fs::write(&tmp, &encoded) {
        fail_msg(&format!("write tmp: {e}"));
        return 1;
    }
    let new_remote = format!("{PERSIST_PROPS_PATH}.new");
    let (rc, _, err) = ws.adb_raw(&["push", &tmp.to_string_lossy(), &new_remote]);
    let _ = fs::remove_file(&tmp);
    if rc != 0 {
        fail_msg(&format!("adb push failed: {err}"));
        return 1;
    }
    let cmd = format!(
        "chown root:root {new_remote} && chmod 600 {new_remote} && chcon u:object_r:property_data_file:s0 {new_remote} && mv {new_remote} {PERSIST_PROPS_PATH} && sync"
    );
    if ws.adb_shell(&cmd).0 != 0 {
        fail_msg("failed to commit persistent_properties");
        return 1;
    }
    println!(
        "{}✓ dropped {} property entry/entries — reboot now to clear running values{}",
        c_green(),
        dropped,
        c_nc()
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_persistent_props_protobuf_roundtrip() {
        let orig = vec![
            ("persist.sys.timezone".into(), "Asia/Jakarta".into()),
            ("persist.yasvara.perf".into(), "1".into()),
        ];
        let enc = encode_persistent_props(&orig);
        let dec = decode_persistent_props(&enc).unwrap();
        assert_eq!(dec, orig);
        assert_eq!(encode_persistent_props(&dec), enc);
    }
}
