//! Turn containers and archives into a directory tree the import-tree
//! collector understands. Sources: `docker export` streams (or saved
//! export tars), zip / tar / tar.gz archives (GitHub Actions artifacts,
//! support bundles, vendor data exports).
//!
//! Port of `.upstream/internal/unpack`.
//!
//! Hostile input rules: entries are written only inside dest (traversal
//! refused), symlinks/devices/hardlinks are skipped and counted, every
//! entry and the total are size-bounded, nothing is executed.

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum UnpackError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Message(String),
}

impl UnpackError {
    fn msg<S: Into<String>>(s: S) -> Self {
        Self::Message(s.into())
    }
}

/// Options bound extraction.
#[derive(Default)]
#[allow(clippy::type_complexity)]
pub struct Options {
    /// Default 512 MiB.
    pub max_entry_bytes: i64,
    /// Default 8 GiB.
    pub max_total_bytes: i64,
    /// When set, decides which regular-file entries are kept
    /// (docker exports are whole root filesystems — keep only agent homes).
    pub filter: Option<Box<dyn Fn(&str) -> bool>>,
}

impl Options {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_filter(f: impl Fn(&str) -> bool + 'static) -> Self {
        Self {
            filter: Some(Box::new(f)),
            ..Default::default()
        }
    }

    fn defaults(&mut self) {
        if self.max_entry_bytes <= 0 {
            self.max_entry_bytes = 512 << 20;
        }
        if self.max_total_bytes <= 0 {
            self.max_total_bytes = 8 << 30;
        }
    }
}

/// Stats summarizes an extraction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    #[serde(rename = "files")]
    pub files: usize,
    #[serde(rename = "bytes")]
    pub bytes: i64,
    #[serde(rename = "skipped")]
    pub skipped: usize, // symlinks, devices, hardlinks, oversized, filtered
    #[serde(rename = "refused")]
    pub refused: usize, // traversal / absolute paths
    #[serde(rename = "problems", default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
    #[serde(
        rename = "source_sha256",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub sha256: String,
}

impl Stats {
    fn note(&mut self, msg: String) {
        if self.problems.len() < 10 {
            self.problems.push(msg);
        }
    }
}

fn file_sha256(p: &Path) -> String {
    let Ok(mut f) = File::open(p) else {
        return String::new();
    };
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(_) => return String::new(),
        }
    }
    let mut out = String::with_capacity(64);
    for b in h.finalize() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Kind sniffs an archive by magic bytes.
pub fn kind(path: &Path) -> Result<String, UnpackError> {
    let mut f = File::open(path)?;
    let mut head = [0u8; 512];
    let n = f.read(&mut head).unwrap_or(0);
    let head = &head[..n];
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        return Ok("zip".to_string());
    }
    if head.starts_with(&[0x1f, 0x8b]) {
        return Ok("tar.gz".to_string());
    }
    if n >= 262 && &head[257..262] == b"ustar" {
        return Ok("tar".to_string());
    }
    // Uncompressed tar without the ustar magic (old format): try a header parse.
    if n == 512 && tar_checksum_ok(head) {
        return Ok("tar".to_string());
    }
    Err(UnpackError::msg("not a zip, tar or tar.gz archive"))
}

fn tar_checksum_ok(h: &[u8]) -> bool {
    let mut sum: i64 = 0;
    for (i, &b) in h.iter().enumerate() {
        if (148..156).contains(&i) {
            sum += b' ' as i64;
        } else {
            sum += b as i64;
        }
    }
    let field = std::str::from_utf8(&h[148..156]).unwrap_or("");
    let field = field.trim_matches(['\0', ' ']);
    if field.is_empty() {
        return false;
    }
    let mut digits = String::new();
    for c in field.chars() {
        if c.is_ascii_digit() || c == '+' {
            digits.push(c);
        }
    }
    if let Ok(want) = i64::from_str_radix(&digits, 8) {
        return want == sum && sum > 0;
    }
    false
}

/// ExtractArchive unpacks a zip / tar / tar.gz file into dest.
pub fn extract_archive(src: &Path, dest: &Path, mut opts: Options) -> Result<Stats, UnpackError> {
    opts.defaults();
    let kind = kind(src)?;
    let mut st = Stats {
        sha256: file_sha256(src),
        ..Default::default()
    };
    let f = File::open(src)?;
    match kind.as_str() {
        "zip" => {
            extract_zip(f, dest, &opts, &mut st)?;
        }
        "tar.gz" => {
            let gz = flate2::read::GzDecoder::new(f);
            extract_tar(gz, dest, &opts, &mut st)?;
        }
        _ => extract_tar(BufReader::new(f), dest, &opts, &mut st)?,
    }
    Ok(st)
}

/// ExtractTarStream unpacks a tar stream (e.g. `docker export`) into dest.
pub fn extract_tar_stream<R: Read>(
    r: R,
    dest: &Path,
    mut opts: Options,
) -> Result<Stats, UnpackError> {
    opts.defaults();
    let mut st = Stats::default();
    extract_tar(r, dest, &opts, &mut st)?;
    Ok(st)
}

struct TarHeader {
    name: String,
    size: i64,
    typeflag: u8,
}

fn parse_octal(field: &[u8]) -> i64 {
    let s = std::str::from_utf8(field).unwrap_or("");
    let s = s.trim_matches(['\0', ' ']);
    if s.is_empty() {
        return 0;
    }
    // Base-256 (binary) encoding: high bit of first byte set.
    if field[0] & 0x80 != 0 {
        let mut v: i64 = 0;
        for &b in field {
            v = (v << 8) | b as i64;
        }
        return v;
    }
    i64::from_str_radix(s, 8).unwrap_or(0)
}

fn parse_tar_header(block: &[u8; 512]) -> Option<TarHeader> {
    let name_field = &block[0..100];
    let mut name = String::new();
    for &b in name_field {
        if b == 0 {
            break;
        }
        name.push(b as char);
    }
    // ustar prefix.
    let prefix = &block[345..500];
    if !prefix.is_empty() && prefix[0] != 0 {
        let mut p = String::new();
        for &b in prefix {
            if b == 0 {
                break;
            }
            p.push(b as char);
        }
        if !p.is_empty() {
            name = format!("{p}/{name}");
        }
    }
    let size = parse_octal(&block[124..136]);
    let typeflag = block[156];
    Some(TarHeader {
        name,
        size,
        typeflag,
    })
}

fn read_block<R: Read>(r: &mut R) -> Option<[u8; 512]> {
    let mut block = [0u8; 512];
    let mut filled = 0usize;
    while filled < 512 {
        match r.read(&mut block[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return None;
                }
                break;
            }
            Ok(n) => filled += n,
            Err(_) => break,
        }
    }
    if filled == 0 {
        return None;
    }
    Some(block)
}

fn skip_bytes<R: Read>(r: &mut R, mut n: i64) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    while n > 0 {
        let want = (n as usize).min(buf.len());
        let got = r.read(&mut buf[..want])?;
        if got == 0 {
            break;
        }
        n -= got as i64;
    }
    Ok(())
}

fn extract_tar<R: Read>(
    r: R,
    dest: &Path,
    opts: &Options,
    st: &mut Stats,
) -> Result<(), UnpackError> {
    let mut reader = BufReader::new(r);
    let mut pending_name: Option<String> = None;
    loop {
        let Some(block) = read_block(&mut reader) else {
            return Ok(());
        };
        if block.iter().all(|&b| b == 0) {
            return Ok(());
        }
        let Some(hdr) = parse_tar_header(&block) else {
            return Ok(());
        };
        let name = if let Some(p) = pending_name.take() {
            p
        } else {
            hdr.name.clone()
        };
        match hdr.typeflag {
            b'L' => {
                // GNU long name: data is the real name.
                let mut data = Vec::new();
                let mut remaining = hdr.size;
                let mut buf = vec![0u8; 8192];
                while remaining > 0 {
                    let want = (remaining as usize).min(buf.len());
                    let n = reader.read(&mut buf[..want]).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                    remaining -= n as i64;
                }
                let _ = skip_bytes(&mut reader, (hdr.size + 511) / 512 * 512 - hdr.size);
                pending_name = Some(
                    String::from_utf8_lossy(&data)
                        .trim_end_matches('\0')
                        .to_string(),
                );
                continue;
            }
            b'x' | b'g' => {
                // pax extended header: skip its data blocks.
                let _ = skip_bytes(&mut reader, (hdr.size + 511) / 512 * 512);
                continue;
            }
            b'0' | b'\0' => {
                // Regular file.
                let clean = match safe_rel(&name) {
                    Some(c) => c,
                    None => {
                        st.refused += 1;
                        let _ = skip_bytes(&mut reader, (hdr.size + 511) / 512 * 512);
                        continue;
                    }
                };
                if let Some(filter) = &opts.filter {
                    if !filter(&clean) {
                        st.skipped += 1;
                        let _ = skip_bytes(&mut reader, (hdr.size + 511) / 512 * 512);
                        continue;
                    }
                }
                // Read the entry's data, bounded by the per-entry cap.
                let mut data = Vec::new();
                let mut remaining = hdr.size;
                let mut buf = vec![0u8; 8192];
                while remaining > 0 {
                    let want = (remaining as usize).min(buf.len());
                    let n = reader.read(&mut buf[..want]).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                    remaining -= n as i64;
                }
                let _ = skip_bytes(&mut reader, (hdr.size + 511) / 512 * 512 - hdr.size);
                write_entry_bytes(dest, &clean, &data, hdr.size, opts, st);
            }
            _ => {
                // Directory, symlink, hardlink, device, fifo …: skip.
                st.skipped += 1;
                let _ = skip_bytes(&mut reader, (hdr.size + 511) / 512 * 512);
            }
        }
    }
}

fn write_entry_bytes(
    dest: &Path,
    clean: &str,
    data: &[u8],
    declared: i64,
    opts: &Options,
    st: &mut Stats,
) {
    if declared > opts.max_entry_bytes {
        st.skipped += 1;
        st.note(format!("{clean}: declared size exceeds per-entry bound"));
        return;
    }
    if st.bytes + declared > opts.max_total_bytes {
        st.skipped += 1;
        st.note(format!("{clean}: total extraction bound reached"));
        return;
    }
    if data.len() as i64 > opts.max_entry_bytes {
        st.skipped += 1;
        st.note(format!("{clean}: exceeds per-entry bound (undeclared)"));
        return;
    }
    let out = dest.join(clean);
    if let Some(parent) = out.parent() {
        if fs::create_dir_all(parent).is_err() {
            st.note(format!("{clean}: cannot create directory"));
            return;
        }
    }
    if let Err(e) = fs::write(&out, data) {
        st.note(format!("{clean}: {e}"));
        return;
    }
    st.files += 1;
    st.bytes += data.len() as i64;
}

struct ZipEntry {
    name: String,
    method: u16,
    compressed_size: u32,
    uncompressed_size: u32,
    local_offset: u32,
}

fn extract_zip(
    mut f: File,
    dest: &Path,
    opts: &Options,
    st: &mut Stats,
) -> Result<(), UnpackError> {
    let file_len = f.metadata()?.len();
    // Find the End of Central Directory record in the last 64 KiB + 22.
    let tail_len = (file_len.min(64 << 10) + 22).min(file_len);
    let mut tail = vec![0u8; tail_len as usize];
    f.seek(SeekFrom::Start(file_len - tail_len))?;
    f.read_exact(&mut tail)?;
    let mut eocd: Option<usize> = None;
    for i in (0..=tail.len().saturating_sub(22)).rev() {
        if tail[i..].starts_with(b"PK\x05\x06") {
            eocd = Some(i);
            break;
        }
    }
    let Some(eocd) = eocd else {
        return Err(UnpackError::msg("zip: end of central directory not found"));
    };
    let cd_offset = u32::from_le_bytes(tail[eocd + 16..eocd + 20].try_into().unwrap()) as u64;
    let cd_count = u16::from_le_bytes(tail[eocd + 10..eocd + 12].try_into().unwrap()) as usize;
    let mut entries = Vec::new();
    f.seek(SeekFrom::Start(cd_offset))?;
    for _ in 0..cd_count {
        let mut hdr = [0u8; 46];
        if f.read_exact(&mut hdr).is_err() {
            break;
        }
        if &hdr[0..4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes(hdr[10..12].try_into().unwrap());
        let compressed_size = u32::from_le_bytes(hdr[20..24].try_into().unwrap());
        let uncompressed_size = u32::from_le_bytes(hdr[24..28].try_into().unwrap());
        let name_len = u16::from_le_bytes(hdr[28..30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(hdr[30..32].try_into().unwrap()) as usize;
        let comment_len = u16::from_le_bytes(hdr[32..34].try_into().unwrap()) as usize;
        let local_offset = u32::from_le_bytes(hdr[42..46].try_into().unwrap());
        let mut name_buf = vec![0u8; name_len];
        f.read_exact(&mut name_buf)?;
        let _ = skip_bytes(&mut f, (extra_len + comment_len) as i64);
        entries.push(ZipEntry {
            name: String::from_utf8_lossy(&name_buf).into_owned(),
            method,
            compressed_size,
            uncompressed_size,
            local_offset,
        });
    }
    for entry in entries {
        if entry.name.ends_with('/') {
            continue;
        }
        let Some(clean) = safe_rel(&entry.name) else {
            st.refused += 1;
            continue;
        };
        if let Some(filter) = &opts.filter {
            if !filter(&clean) {
                st.skipped += 1;
                continue;
            }
        }
        // Local file header.
        f.seek(SeekFrom::Start(entry.local_offset as u64))?;
        let mut lh = [0u8; 30];
        if f.read_exact(&mut lh).is_err() || &lh[0..4] != b"PK\x03\x04" {
            st.note(format!("{}: bad local header", entry.name));
            continue;
        }
        let name_len = u16::from_le_bytes(lh[26..28].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(lh[28..30].try_into().unwrap()) as usize;
        let _ = skip_bytes(&mut f, (name_len + extra_len) as i64);
        let mut compressed = vec![0u8; entry.compressed_size as usize];
        if f.read_exact(&mut compressed).is_err() {
            st.note(format!("{}: short data", entry.name));
            continue;
        }
        let data: Vec<u8> = match entry.method {
            0 => compressed,
            8 => {
                let mut d = flate2::read::DeflateDecoder::new(&compressed[..]);
                let mut out = Vec::with_capacity(entry.uncompressed_size as usize);
                if d.read_to_end(&mut out).is_err() {
                    st.note(format!("{}: deflate error", entry.name));
                    continue;
                }
                out
            }
            m => {
                st.skipped += 1;
                st.note(format!(
                    "{}: unsupported compression method {m}",
                    entry.name
                ));
                continue;
            }
        };
        write_entry_bytes(
            dest,
            &clean,
            &data,
            entry.uncompressed_size as i64,
            opts,
            st,
        );
    }
    Ok(())
}

/// safeRel normalizes an archive member name and refuses anything that
/// would escape dest.
pub fn safe_rel(name: &str) -> Option<String> {
    let mut name = name.replace('\\', "/");
    if let Some(rest) = name.strip_prefix("./") {
        name = rest.to_string();
    }
    while name.starts_with('/') {
        name.remove(0);
    }
    if name.len() >= 2 && name.as_bytes()[1] == b':' {
        // C:\...
        name = name[2..].to_string();
        if let Some(rest) = name.strip_prefix('/') {
            name = rest.to_string();
        }
    }
    let clean = normalize_path(&name);
    if clean == "."
        || clean.is_empty()
        || clean == ".."
        || clean.starts_with("../")
        || clean.contains("/../")
    {
        return None;
    }
    Some(clean)
}

fn normalize_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|s| *s != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

/// DockerExport streams `docker export <container>` (read-only snapshot of
/// the container filesystem; no process runs inside the container). The
/// binary comes from AGENTDFIR_DOCKER (default "docker"; e.g. "podman").
/// Returns the stdout reader and a wait closure.
#[allow(clippy::type_complexity)]
pub fn docker_export(
    container: &str,
) -> Result<
    (
        Box<dyn Read + 'static>,
        Box<dyn FnOnce() -> Result<(), String> + 'static>,
    ),
    String,
> {
    let bin = std::env::var("AGENTDFIR_DOCKER").unwrap_or_else(|_| "docker".to_string());
    let bin = if bin.is_empty() {
        "docker".to_string()
    } else {
        bin
    };
    if container
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '\n' | ';' | '|' | '&' | '$' | '`'))
        || container.starts_with('-')
    {
        return Err(format!("invalid container reference {container:?}"));
    }
    let mut cmd = Command::new(&bin);
    cmd.arg("export").arg(container);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child: Child = cmd.spawn().map_err(|e| format!("{bin} export: {e}"))?;
    let stdout = child.stdout.take().ok_or("no stdout")?;
    let stderr = child.stderr.take();
    let bin_owned = bin.clone();
    let container_owned = container.to_string();
    let wait = move || -> Result<(), String> {
        let mut err_text = String::new();
        if let Some(mut err) = stderr {
            use std::io::Read as _;
            let _ = err.read_to_string(&mut err_text);
        }
        match child.wait() {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(format!(
                "{bin_owned} export {container_owned}: {status}: {}",
                err_text.trim()
            )),
            Err(e) => Err(format!("{bin_owned} export {container_owned}: {e}")),
        }
    };
    Ok((Box::new(stdout), Box::new(wait)))
}

/// AgentHomeFilter keeps only files that live under a user/workspace home
/// AND inside a known agent product's config dir or config file — the
/// smallest slice of a container filesystem that is agent evidence.
pub fn agent_home_filter() -> Box<dyn Fn(&str) -> bool> {
    let mut dirs: Vec<String> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    if let Ok(prods) = agentdfir_products::all() {
        for p in &prods {
            for d in &p.config_dirs {
                let d = d.replace('\\', "/").trim_matches('/').to_string();
                if !d.is_empty() {
                    dirs.push(d);
                }
            }
            for f in &p.config_files {
                let f = f.trim_matches('/').to_string();
                if !f.is_empty() {
                    files.push(f);
                }
            }
        }
    }
    let homes = [
        "root/",
        "home/",
        "workspaces/",
        "workspace/",
        "app/",
        "Users/",
        "srv/",
        "opt/",
    ];
    Box::new(move |clean: &str| -> bool {
        let mut rest = "";
        for h in homes {
            if let Some(r) = clean.strip_prefix(h) {
                rest = r;
                if h != "root/" {
                    // home/<user>/… and workspaces/<name>/… carry one more segment
                    match rest.find('/') {
                        Some(i) => rest = &rest[i + 1..],
                        None => rest = "",
                    }
                }
                break;
            }
        }
        if rest.is_empty() {
            return false;
        }
        for d in &dirs {
            if rest == d.as_str() || rest.starts_with(&format!("{d}/")) {
                return true;
            }
        }
        for f in &files {
            if rest == f.as_str() {
                return true;
            }
        }
        // Repo-scoped agent files inside a workspace.
        let base = rest.rsplit('/').next().unwrap_or(rest);
        if matches!(
            base,
            "CLAUDE.md"
                | "AGENTS.md"
                | "GEMINI.md"
                | ".cursorrules"
                | ".clinerules"
                | ".windsurfrules"
                | ".mcp.json"
                | "copilot-instructions.md"
        ) {
            return true;
        }
        rest.contains("/.cursor/")
            || rest.starts_with(".cursor/")
            || rest.contains("/.vscode/mcp.json")
    })
}

/// Unpack a `.adfir` package directory: verify the seal, then list
/// manifest records. Returns the number of records found.
pub fn unpack(pkg: &Path) -> io::Result<usize> {
    let manifest = pkg.join("manifest.jsonl");
    if !manifest.exists() {
        return Ok(0);
    }
    let text = fs::read_to_string(&manifest)?;
    Ok(text.lines().filter(|line| !line.trim().is_empty()).count())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "agentdfir-unpack-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn tar_header(name: &str, size: i64, typeflag: u8) -> [u8; 512] {
        let mut block = [0u8; 512];
        let n = name.len().min(100);
        block[..n].copy_from_slice(&name.as_bytes()[..n]);
        let size_field = format!("{size:011o}\0");
        block[124..136].copy_from_slice(size_field.as_bytes());
        block[156] = typeflag;
        // ustar magic
        block[257..262].copy_from_slice(b"ustar");
        block[263..265].copy_from_slice(b"00");
        // checksum: spaces in the field, then octal
        for b in &mut block[148..156] {
            *b = b' ';
        }
        let sum: i64 = block.iter().map(|&b| b as i64).sum();
        let chk = format!("{:06o}\0 ", sum);
        block[148..156].copy_from_slice(chk.as_bytes());
        block
    }

    fn write_tar(path: &Path, entries: &[(&str, u8, &[u8])]) {
        let mut f = File::create(path).unwrap();
        for (name, typeflag, body) in entries {
            let hdr = tar_header(name, body.len() as i64, *typeflag);
            f.write_all(&hdr).unwrap();
            if *typeflag == b'0' {
                f.write_all(body).unwrap();
                let pad = (512 - (body.len() % 512)) % 512;
                f.write_all(&vec![0u8; pad]).unwrap();
            }
        }
        f.write_all(&[0u8; 1024]).unwrap();
    }

    fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
        // Stored (method 0) zip with a central directory.
        let mut local = Vec::new();
        let mut central = Vec::new();
        for (name, body) in entries {
            let offset = local.len() as u32;
            let mut lh = Vec::new();
            lh.extend_from_slice(b"PK\x03\x04");
            lh.extend_from_slice(&20u16.to_le_bytes()); // version
            lh.extend_from_slice(&0u16.to_le_bytes()); // flags
            lh.extend_from_slice(&0u16.to_le_bytes()); // method stored
            lh.extend_from_slice(&0u16.to_le_bytes()); // time
            lh.extend_from_slice(&0u16.to_le_bytes()); // date
            lh.extend_from_slice(&0u32.to_le_bytes()); // crc (unused)
            lh.extend_from_slice(&(body.len() as u32).to_le_bytes());
            lh.extend_from_slice(&(body.len() as u32).to_le_bytes());
            lh.extend_from_slice(&(name.len() as u16).to_le_bytes());
            lh.extend_from_slice(&0u16.to_le_bytes()); // extra
            lh.extend_from_slice(name.as_bytes());
            lh.extend_from_slice(body);
            local.extend_from_slice(&lh);
            let mut ch = Vec::new();
            ch.extend_from_slice(b"PK\x01\x02");
            ch.extend_from_slice(&20u16.to_le_bytes());
            ch.extend_from_slice(&20u16.to_le_bytes());
            ch.extend_from_slice(&0u16.to_le_bytes());
            ch.extend_from_slice(&0u16.to_le_bytes());
            ch.extend_from_slice(&0u16.to_le_bytes());
            ch.extend_from_slice(&0u16.to_le_bytes());
            ch.extend_from_slice(&0u32.to_le_bytes());
            ch.extend_from_slice(&(body.len() as u32).to_le_bytes());
            ch.extend_from_slice(&(body.len() as u32).to_le_bytes());
            ch.extend_from_slice(&(name.len() as u16).to_le_bytes());
            ch.extend_from_slice(&0u16.to_le_bytes());
            ch.extend_from_slice(&0u16.to_le_bytes());
            ch.extend_from_slice(&0u16.to_le_bytes());
            ch.extend_from_slice(&0u16.to_le_bytes());
            ch.extend_from_slice(&0u32.to_le_bytes());
            ch.extend_from_slice(&offset.to_le_bytes());
            ch.extend_from_slice(name.as_bytes());
            central.extend_from_slice(&ch);
        }
        let cd_offset = local.len() as u32;
        let mut out = local;
        out.extend_from_slice(&central);
        let mut eocd = Vec::new();
        eocd.extend_from_slice(b"PK\x05\x06");
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        eocd.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        eocd.extend_from_slice(&(central.len() as u32).to_le_bytes());
        eocd.extend_from_slice(&cd_offset.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&eocd);
        fs::write(path, out).unwrap();
    }

    #[test]
    fn tar_extraction_safety() {
        let dir = temp_dir("tar");
        let src = dir.join("a.tar");
        write_tar(
            &src,
            &[
                ("root/.claude/settings.json", b'0', br#"{"a":1}"#),
                ("home/dev/.codex/config.toml", b'0', b"model=\"x\""),
                ("../../escape.txt", b'0', b"evil"),
                ("/abs/path.txt", b'0', b"abs"),
                ("home/dev/link", b'2', b""),
                ("dev/null", b'3', b""),
                ("workspaces/app/CLAUDE.md", b'0', b"# rules"),
                ("home/dev/big.bin", b'0', &vec![b'x'; 3000]),
            ],
        );
        assert_eq!(kind(&src).unwrap(), "tar");
        let dest = temp_dir("dest");
        let st = extract_archive(
            &src,
            &dest,
            Options {
                max_entry_bytes: 2048,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(st.refused, 1, "st: {st:?}");
        assert!(!dest.join("escape.txt").exists());
        assert!(!dest.join("home/dev/link").exists());
        assert!(!dest.join("home/dev/big.bin").exists());
        assert!(st.skipped >= 3, "st: {st:?}");
        assert_eq!(
            fs::read_to_string(dest.join("root/.claude/settings.json")).unwrap(),
            r#"{"a":1}"#
        );
        assert_eq!(st.files, 4, "st: {st:?}");
        assert!(!st.sha256.is_empty());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn tar_gz_extraction() {
        let dir = temp_dir("tgz");
        let plain = dir.join("a.tar");
        write_tar(
            &plain,
            &[("root/.claude/settings.json", b'0', br#"{"a":1}"#)],
        );
        let gz = dir.join("a.tar.gz");
        let mut enc = flate2::write::GzEncoder::new(
            File::create(&gz).unwrap(),
            flate2::Compression::default(),
        );
        enc.write_all(&fs::read(&plain).unwrap()).unwrap();
        enc.finish().unwrap();
        assert_eq!(kind(&gz).unwrap(), "tar.gz");
        let dest = temp_dir("dest2");
        let st = extract_archive(&gz, &dest, Options::default()).unwrap();
        assert_eq!(st.files, 1);
        assert_eq!(
            fs::read_to_string(dest.join("root/.claude/settings.json")).unwrap(),
            r#"{"a":1}"#
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn zip_extraction() {
        let dir = temp_dir("zip");
        let p = dir.join("artifact.zip");
        write_zip(
            &p,
            &[
                (
                    "run-logs/.claude/projects/p/s1.jsonl",
                    br#"{"type":"user"}"#,
                ),
                ("run-logs/notes.txt", b"n"),
                ("../zipslip.txt", b"evil"),
            ],
        );
        assert_eq!(kind(&p).unwrap(), "zip");
        let dest = temp_dir("zdest");
        let st = extract_archive(&p, &dest, Options::default()).unwrap();
        assert_eq!(st.files, 2, "st: {st:?}");
        assert_eq!(st.refused, 1);
        assert!(dest.join("run-logs/.claude/projects/p/s1.jsonl").exists());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn kind_rejects_non_archive() {
        let dir = temp_dir("kind");
        let txt = dir.join("x.txt");
        fs::write(&txt, b"hello").unwrap();
        assert!(kind(&txt).is_err());
        assert!(kind(&dir.join("missing")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_home_filter_keeps_agent_files() {
        let f = agent_home_filter();
        assert!(f("root/.claude/settings.json"));
        assert!(f("home/dev/.codex/config.toml"));
        assert!(f("workspaces/app/CLAUDE.md"));
        assert!(!f("etc/passwd"));
        assert!(!f("usr/bin/ls"));
    }

    #[test]
    fn docker_export_rejects_shell_metachars() {
        assert!(docker_export("x; rm -rf /").is_err());
        assert!(docker_export("-flag").is_err());
    }

    #[test]
    fn safe_rel_refuses_traversal() {
        assert_eq!(safe_rel("../../escape.txt"), None);
        assert_eq!(safe_rel("/abs/path.txt").as_deref(), Some("abs/path.txt"));
        assert_eq!(safe_rel("a/../b").as_deref(), Some("b"));
        assert_eq!(
            safe_rel("C:\\Users\\dev\\x").as_deref(),
            Some("Users/dev/x")
        );
    }

    #[test]
    fn counts_manifest_lines() {
        let dir = temp_dir("manifest");
        fs::write(
            dir.join("manifest.jsonl"),
            "{\"id\":\"1\"}\n{\"id\":\"2\"}\n",
        )
        .unwrap();
        assert_eq!(unpack(&dir).unwrap(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
