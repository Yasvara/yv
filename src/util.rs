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

// ====================================================== Pure-Rust FIPS-180-4 SHA-256

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                Self::compress(&mut self.state, &blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let blk: &[u8; 64] = data[..64].try_into().unwrap();
            Self::compress(&mut self.state, blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let blk = self.buf;
            Self::compress(&mut self.state, &blk);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        Self::compress(&mut self.state, &blk);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex_encode(&h.finalize()))
}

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
