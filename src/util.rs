use std::env;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PARTITIONS: &[&str] = &["system", "system_ext", "product", "vendor", "odm", "vendor_dlkm"];

pub fn is_tty() -> bool {
    io::stdout().is_terminal()
}

pub fn c_red() -> &'static str { if is_tty() { "\x1b[0;31m" } else { "" } }
pub fn c_green() -> &'static str { if is_tty() { "\x1b[0;32m" } else { "" } }
pub fn c_yellow() -> &'static str { if is_tty() { "\x1b[1;33m" } else { "" } }
pub fn c_cyan() -> &'static str { if is_tty() { "\x1b[0;36m" } else { "" } }
pub fn c_bold() -> &'static str { if is_tty() { "\x1b[1m" } else { "" } }
pub fn c_nc() -> &'static str { if is_tty() { "\x1b[0m" } else { "" } }

pub fn step(msg: &str) {
    println!("{}{msg}{}", c_cyan(), c_nc());
}

pub fn note(msg: &str) {
    println!("  {}!{} {msg}", c_yellow(), c_nc());
}

pub fn fail_msg(msg: &str) {
    eprintln!("{}✗ {msg}{}", c_red(), c_nc());
}

#[derive(Clone, Debug)]
pub struct Workspace {
    pub ws_root: PathBuf,
    pub tree: PathBuf,
    pub device: String,
    pub serial: Option<String>,
    pub threads: usize,
}

impl Workspace {
    pub fn detect(device_override: Option<&str>, serial_override: Option<&str>) -> Self {
        let ws_root = detect_ws_root();
        let tree = if ws_root.join("src/build/envsetup.sh").is_file() {
            ws_root.join("src")
        } else if ws_root.join("build/envsetup.sh").is_file() {
            ws_root.clone()
        } else {
            ws_root.join("src")
        };
        let device = device_override
            .map(String::from)
            .or_else(|| env::var("YASVARA_DEVICE").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| "onyx".to_string());
        let serial = serial_override
            .map(String::from)
            .or_else(|| env::var("ANDROID_SERIAL").ok().filter(|s| !s.is_empty()));
        let threads = thread::available_parallelism()
            .map(|n| n.get().min(16))
            .unwrap_or(8);
        Workspace {
            ws_root,
            tree,
            device,
            serial,
            threads,
        }
    }

    pub fn out_dir(&self) -> PathBuf {
        self.tree.join("out/target/product").join(&self.device)
    }

    pub fn out_prefix(&self) -> String {
        format!("out/target/product/{}/", self.device)
    }

    pub fn host_bin(&self, name: &str) -> Option<PathBuf> {
        let p = self.tree.join("out/host/linux-x86/bin").join(name);
        if p.is_file() { Some(p) } else { None }
    }

    pub fn kawal_bin(&self) -> Option<PathBuf> {
        for cand in [
            self.ws_root.join("lab/bin/kawal"),
            self.tree.join("tools/kawal/target/release/kawal"),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
        which("kawal")
    }

    pub fn adb_shell(&self, cmd: &str) -> (i32, String, String) {
        let mut args: Vec<&str> = Vec::new();
        if let Some(ref s) = self.serial {
            args.push("-s");
            args.push(s);
        }
        args.push("shell");
        args.push(cmd);
        let (rc, out, err) = run_cmd("adb", &args, &self.ws_root, None);
        (rc, out.replace('\r', ""), err.replace('\r', ""))
    }

    pub fn adb_shell_stdin(&self, cmd: &str, stdin_bytes: &[u8]) -> (i32, String, String) {
        let mut args: Vec<&str> = Vec::new();
        if let Some(ref s) = self.serial {
            args.push("-s");
            args.push(s);
        }
        args.push("shell");
        args.push(cmd);
        let (rc, out, err) = run_cmd("adb", &args, &self.ws_root, Some(stdin_bytes));
        (rc, out.replace('\r', ""), err.replace('\r', ""))
    }

    pub fn adb_exec_out(&self, cmd: &str) -> Result<Vec<u8>, String> {
        let mut c = Command::new("adb");
        if let Some(ref s) = self.serial {
            c.args(["-s", s]);
        }
        c.args(["exec-out", cmd])
            .current_dir(&self.ws_root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = c.output().map_err(|e| format!("failed to spawn adb exec-out: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "adb exec-out failed ({:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(out.stdout)
    }

    pub fn adb_raw(&self, extra: &[&str]) -> (i32, String, String) {
        let mut args: Vec<&str> = Vec::new();
        if let Some(ref s) = self.serial {
            args.push("-s");
            args.push(s);
        }
        args.extend_from_slice(extra);
        let (rc, out, err) = run_cmd("adb", &args, &self.ws_root, None);
        (rc, out.replace('\r', ""), err.replace('\r', ""))
    }

    pub fn adb_stream(&self, extra: &[&str]) -> i32 {
        let mut c = Command::new("adb");
        if let Some(ref s) = self.serial {
            c.args(["-s", s]);
        }
        c.args(extra)
            .current_dir(&self.ws_root)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        match c.status() {
            Ok(st) => st.code().unwrap_or(1),
            Err(e) => {
                fail_msg(&format!("failed to spawn adb {:?}: {e}", extra));
                1
            }
        }
    }

    pub fn fastboot_raw(&self, extra: &[&str]) -> (i32, String, String) {
        let mut args: Vec<&str> = Vec::new();
        if let Some(ref s) = self.serial {
            args.push("-s");
            args.push(s);
        }
        args.extend_from_slice(extra);
        let (rc, out, err) = run_cmd("fastboot", &args, &self.ws_root, None);
        (rc, out.replace('\r', ""), err.replace('\r', ""))
    }

    pub fn wait_boot(&self) {
        let _ = self.adb_raw(&["wait-for-device"]);
        loop {
            let (_, out, _) = self.adb_shell("getprop sys.boot_completed");
            if out.trim() == "1" {
                break;
            }
            thread::sleep(std::time::Duration::from_secs(2));
        }
    }

    pub fn ensure_root(&self) -> Result<(), String> {
        let (_, uid, _) = self.adb_shell("id -u");
        if uid.trim() == "0" {
            return Ok(());
        }
        let _ = self.adb_raw(&["root"]);
        self.wait_boot();
        let (_, uid2, _) = self.adb_shell("id -u");
        if uid2.trim() == "0" {
            Ok(())
        } else {
            Err("adb root is not available (uid != 0)".to_string())
        }
    }
}

fn detect_ws_root() -> PathBuf {
    if let Ok(ws) = env::var("YASVARA_WS") {
        let p = PathBuf::from(ws);
        if p.is_dir() {
            return p;
        }
    }
    let mut starts: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        starts.push(cwd);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(p) = exe.parent() {
            starts.push(p.to_path_buf());
        }
        if let Ok(real) = fs::canonicalize(&exe) {
            if let Some(p) = real.parent() {
                starts.push(p.to_path_buf());
            }
        }
    }
    for start in starts {
        let mut cur = start.as_path();
        loop {
            if cur.join("src/build/envsetup.sh").is_file() {
                return cur.to_path_buf();
            }
            if cur.join("build/envsetup.sh").is_file() {
                if let Some(par) = cur.parent() {
                    if cur.file_name().and_then(|n| n.to_str()) == Some("src") {
                        return par.to_path_buf();
                    }
                }
                return cur.to_path_buf();
            }
            match cur.parent() {
                Some(p) => cur = p,
                None => break,
            }
        }
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn which(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn partition_of(rel: &str) -> Option<&'static str> {
    let head = rel.split('/').next()?;
    PARTITIONS.iter().copied().find(|&p| p == head)
}

pub fn norm_rel_path(p: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    stack.join("/")
}

pub fn human_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1}M", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{}K", bytes / 1024)
    } else {
        format!("{bytes}B")
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn file_mtime(p: &Path) -> u64 {
    fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn par_map<T: Sync, R: Send, F: Fn(&T) -> R + Sync>(
    items: &[T],
    workers: usize,
    f: F,
) -> Vec<R> {
    if items.is_empty() {
        return Vec::new();
    }
    let w = workers.max(1).min(items.len());
    if w == 1 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let buckets: Vec<Vec<(usize, R)>> = thread::scope(|s| {
        let mut handles = Vec::with_capacity(w);
        for _ in 0..w {
            let next_ref = &next;
            let f_ref = &f;
            handles.push(s.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let i = next_ref.fetch_add(1, Ordering::Relaxed);
                    if i >= items.len() {
                        break;
                    }
                    local.push((i, f_ref(&items[i])));
                }
                local
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut flat: Vec<(usize, R)> = buckets.into_iter().flatten().collect();
    flat.sort_unstable_by_key(|(i, _)| *i);
    flat.into_iter().map(|(_, r)| r).collect()
}

pub fn run_cmd(prog: &str, args: &[&str], cwd: &Path, stdin_data: Option<&[u8]>) -> (i32, String, String) {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (-1, String::new(), format!("failed to spawn {prog}: {e}")),
    };
    if let Some(data) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(data);
        }
    }
    match child.wait_with_output() {
        Ok(out) => (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ),
        Err(e) => (-1, String::new(), format!("wait error for {prog}: {e}")),
    }
}

pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

// ====================================================== Pure-Rust FIPS-180-4 SHA-256 (shared via pasang-core)

pub use pasang_core::crypto::{hex_encode, sha256_bytes, sha256_file};

// ====================================================== Pure-Rust ZIP Central Directory CRC32

/// Extract `(entry_name, crc32)` for every entry in a ZIP/JAR/APK without spawning `unzip`.
pub fn zip_entry_crcs(path: &Path) -> Vec<(String, u32)> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    let len = meta.len() as usize;
    if len < 22 {
        return Vec::new();
    }
    // Read tail (up to 65557 bytes) to locate EOCD signature 0x06054b50
    let tail_len = len.min(65557);
    let mut tail = vec![0u8; tail_len];
    use std::io::Seek;
    if f.seek(io::SeekFrom::End(-(tail_len as i64))).is_err() || f.read_exact(&mut tail).is_err() {
        return Vec::new();
    }
    let mut eocd_off = None;
    for i in (0..=tail_len - 22).rev() {
        if tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd_off = Some(i);
            break;
        }
    }
    let Some(eo) = eocd_off else {
        return Vec::new();
    };
    let cd_size = u32::from_le_bytes(tail[eo + 12..eo + 16].try_into().unwrap()) as usize;
    let cd_offset = u32::from_le_bytes(tail[eo + 16..eo + 20].try_into().unwrap()) as u64;
    if cd_size == 0 || cd_offset + cd_size as u64 > len as u64 {
        return Vec::new();
    }
    let mut cd = vec![0u8; cd_size];
    if f.seek(io::SeekFrom::Start(cd_offset)).is_err() || f.read_exact(&mut cd).is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 46 <= cd.len() {
        if cd[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let crc = u32::from_le_bytes(cd[pos + 16..pos + 20].try_into().unwrap());
        let name_len = u16::from_le_bytes(cd[pos + 28..pos + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(cd[pos + 30..pos + 32].try_into().unwrap()) as usize;
        let comment_len = u16::from_le_bytes(cd[pos + 32..pos + 34].try_into().unwrap()) as usize;
        if pos + 46 + name_len > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[pos + 46..pos + 46 + name_len]).into_owned();
        out.push((name, crc));
        pos += 46 + name_len + extra_len + comment_len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_nist_vectors() {
        assert_eq!(
            hex_encode(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn test_norm_rel_path() {
        assert_eq!(norm_rel_path("/vendor/lib64/../lib64/foo.so"), "vendor/lib64/foo.so");
        assert_eq!(norm_rel_path("./system/framework/framework.jar"), "system/framework/framework.jar");
    }

    #[test]
    fn test_zip_entry_crcs() {
        // Minimal valid ZIP with one central-directory entry "classes.dex" (CRC32 0xdeadbeef)
        let name = b"classes.dex";
        let mut buf = Vec::new();
        // Local file header (30 + name.len())
        buf.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        buf.extend_from_slice(&[0u8; 22]);
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(name);
        let cd_offset = buf.len() as u32;
        // Central directory header (46 + name.len())
        buf.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        buf.extend_from_slice(&[0u8; 12]);
        buf.extend_from_slice(&0xdead_beefu32.to_le_bytes());
        buf.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(name);
        let cd_size = (buf.len() as u32) - cd_offset;
        // End of Central Directory (22 bytes)
        buf.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        buf.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());

        let tmp = std::env::temp_dir().join(format!("yv-zip-test-{}.jar", std::process::id()));
        fs::write(&tmp, &buf).unwrap();
        let entries = zip_entry_crcs(&tmp);
        let _ = fs::remove_file(&tmp);
        assert_eq!(entries, vec![("classes.dex".to_string(), 0xdead_beef)]);
    }
}
