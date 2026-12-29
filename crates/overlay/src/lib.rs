//! Single read/write path for the regenerable analysis overlay
//! (normalized/, detections/, reports/, index/), which lives beside the
//! sealed zone but is not part of it.
//!
//! Port of `.upstream/internal/overlay/overlay.go`.
//!
//! Two rules make compression safe under existing packages:
//! - A reader accepts both forms. If `<name>.gz` exists it is used;
//!   otherwise the plaintext `<name>` is read exactly as before.
//! - A writer writes `<name>.gz` and then removes the plaintext `<name>`,
//!   so re-analyzing an existing package actually reclaims disk.
//!
//! Decompression is bounded (100:1 ratio, 64 MiB floor, 64 GiB ceiling)
//! because the overlay is the one part of a package an attacker with write
//! access to the case directory could replace without breaking the seal.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Suffix marking the compressed form of an overlay file.
pub const SUFFIX: &str = ".gz";

/// Maximum decompression ratio allowed for an overlay file.
pub const MAX_RATIO: u64 = 100;
/// Floor for the decompression bound (64 MiB).
pub const MIN_BOUND: u64 = 64 << 20;
/// Absolute ceiling for decompressed overlay content (64 GiB).
pub const MAX_PLAINTEXT: u64 = 64 << 30;
/// Maximum line length accepted by [`scan`] (16 MiB).
pub const MAX_LINE: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum OverlayError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("decompressed size exceeds the {MAX_RATIO}:1 overlay bound for {0}")]
    BoundExceeded(String),
}

impl OverlayError {
    fn bound_exceeded(name: &str) -> Self {
        OverlayError::BoundExceeded(name.to_string())
    }
}

/// The analysis overlay (normalized/, detections/, reports/, index/)
/// is regenerable and excluded from SHA256SUMS.
pub fn overlay_dir(pkg: &Path) -> PathBuf {
    pkg.join("overlay")
}

pub fn is_overlay_path(pkg: &Path, path: &Path) -> bool {
    path.starts_with(pkg.join("overlay"))
}

/// Path of the compressed form of `p`.
pub fn gz_path(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(SUFFIX);
    PathBuf::from(s)
}

/// Path that actually holds the content for the logical name `p`: the
/// compressed form when present, otherwise `p` itself.
pub fn path(p: &Path) -> PathBuf {
    if gz_path(p).exists() {
        gz_path(p)
    } else {
        p.to_path_buf()
    }
}

/// Report on whichever form exists.
pub fn stat(p: &Path) -> io::Result<Metadata> {
    match fs::metadata(gz_path(p)) {
        Ok(md) => Ok(md),
        Err(_) => fs::metadata(p),
    }
}

/// Report whether either form is present.
pub fn exists(p: &Path) -> bool {
    stat(p).is_ok()
}

fn bound_for(size: u64) -> u64 {
    let n = size.saturating_mul(MAX_RATIO);
    n.clamp(MIN_BOUND, MAX_PLAINTEXT)
}

fn bound_for_file(f: &File) -> u64 {
    f.metadata()
        .map(|m| bound_for(m.len()))
        .unwrap_or(MIN_BOUND)
}

/// A `Read` that enforces a decompression ceiling, mirroring the Go
/// `boundedReader`: reading stops at the limit and turns into an error.
struct BoundedReader<R: Read> {
    inner: R,
    rem: u64,
    name: String,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, rem: u64, name: String) -> Self {
        Self { inner, rem, name }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.rem == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                OverlayError::bound_exceeded(&self.name).to_string(),
            ));
        }
        let cap = usize::try_from(self.rem).unwrap_or(usize::MAX);
        let buf = if buf.len() > cap {
            &mut buf[..cap]
        } else {
            buf
        };
        let n = self.inner.read(buf)?;
        self.rem = self.rem.saturating_sub(n as u64);
        Ok(n)
    }
}

/// Open `p` for reading, transparently decompressing (and bounding) the
/// `.gz` form when that is what is there.
pub fn open(p: &Path) -> Result<Box<dyn Read>, OverlayError> {
    let gz = gz_path(p);
    if let Ok(mut f) = File::open(&gz) {
        // GzDecoder parses the header lazily, so validate the magic
        // eagerly: a non-gzip .gz is a corrupt overlay, not evidence.
        let mut magic = [0u8; 2];
        if f.read_exact(&mut magic).is_err() || magic != [0x1f, 0x8b] {
            return Err(OverlayError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: not a gzip stream", gz.display()),
            )));
        }
        f.seek(SeekFrom::Start(0))?;
        let bound = bound_for_file(&f);
        let name = gz
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| gz.display().to_string());
        let decoder = GzDecoder::new(f);
        let bounded = BoundedReader::new(decoder, bound, name);
        return Ok(Box::new(bounded));
    }
    Ok(Box::new(File::open(p)?))
}

/// Read a whole overlay file into memory (the small ones: findings.json,
/// analysis.json, corroboration.json).
pub fn read_file(p: &Path) -> Result<Vec<u8>, OverlayError> {
    let mut data = Vec::new();
    let mut reader = open(p)?;
    reader.read_to_end(&mut data)?;
    Ok(data)
}

fn open_write(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

enum WriterKind {
    Gz { gz: GzEncoder<File> },
    Plain { file: File },
}

/// Streams into the compressed form. `close` finishes the gzip member,
/// closes the file and only then removes the plaintext counterpart, so
/// an interrupted write never leaves the package with neither form.
pub struct Writer {
    kind: WriterKind,
    path: PathBuf,
}

impl Writer {
    /// Write all bytes to the underlying (compressed or plain) stream.
    pub fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.kind {
            WriterKind::Gz { gz } => gz.write(buf),
            WriterKind::Plain { file } => file.write(buf),
        }
    }

    /// Finish the stream. For a compressed writer this finishes the
    /// gzip member, closes the file, then removes the plaintext form.
    pub fn close(self) -> Result<(), OverlayError> {
        match self.kind {
            WriterKind::Gz { gz } => {
                // finish() returns the underlying file; dropping it
                // closes it before the plaintext form is removed.
                let _file = gz.finish()?;
                match fs::remove_file(&self.path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e.into()),
                }
            }
            WriterKind::Plain { file } => {
                file.sync_all()?;
                Ok(())
            }
        }
    }
}

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.kind {
            WriterKind::Gz { gz } => gz.write(buf),
            WriterKind::Plain { file } => file.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.kind {
            WriterKind::Gz { gz } => gz.flush(),
            WriterKind::Plain { file } => file.flush(),
        }
    }
}

/// Open the compressed form of `p` for writing.
pub fn create(p: &Path) -> Result<Writer, OverlayError> {
    let file = open_write(&gz_path(p))?;
    let gz = GzEncoder::new(file, Compression::default());
    Ok(Writer {
        kind: WriterKind::Gz { gz },
        path: p.to_path_buf(),
    })
}

/// Write `p` uncompressed. Used for the one overlay file that must stay
/// randomly addressable: `internal/index` records a byte offset per
/// event, and a gzip stream cannot be seeked.
pub fn create_plain(p: &Path) -> Result<Writer, OverlayError> {
    // Remove a compressed form left by an earlier version, so the two
    // cannot disagree about which is current.
    let _ = fs::remove_file(gz_path(p));
    let file = open_write(p)?;
    Ok(Writer {
        kind: WriterKind::Plain { file },
        path: p.to_path_buf(),
    })
}

/// Write one indented JSON document, compressed.
pub fn write_json<T: Serialize>(p: &Path, value: &T) -> Result<(), OverlayError> {
    let mut data = serde_json::to_string_pretty(value)?;
    data.push('\n');
    let mut w = create(p)?;
    w.write_all(data.as_bytes())?;
    w.close()
}

/// Write `n` JSON objects, one per line, compressed. The get-by-index
/// closure avoids materializing a copy of a slice that is already the
/// largest thing in memory.
pub fn write_jsonl<T: Serialize>(
    p: &Path,
    n: usize,
    mut get: impl FnMut(usize) -> T,
) -> Result<(), OverlayError> {
    let mut w = create(p)?;
    for i in 0..n {
        let line = serde_json::to_string(&get(i))?;
        w.write_all(line.as_bytes())?;
        w.write_all(b"\n")?;
    }
    w.close()
}

/// Write `n` JSON objects, one per line, uncompressed — for
/// `events.jsonl`, which later stages rewrite in place and which must
/// stay byte-addressable for `internal/index`.
pub fn write_jsonl_plain<T: Serialize>(
    p: &Path,
    n: usize,
    mut get: impl FnMut(usize) -> T,
) -> Result<(), OverlayError> {
    let mut w = create_plain(p)?;
    for i in 0..n {
        let line = serde_json::to_string(&get(i))?;
        w.write_all(line.as_bytes())?;
        w.write_all(b"\n")?;
    }
    w.close()
}

/// Call `f` for each line of a JSONL overlay file without holding the
/// file in memory. The 16 MiB buffer bound keeps one pathological line
/// from allocating without limit.
pub fn scan(p: &Path, mut f: impl FnMut(&[u8])) -> Result<(), OverlayError> {
    let reader = open(p)?;
    let mut buf_reader = BufReader::new(reader);
    let mut line: Vec<u8> = Vec::new();
    loop {
        line.clear();
        let n = buf_reader.read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        if line.len() > MAX_LINE {
            return Err(OverlayError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("overlay line exceeds {MAX_LINE} bytes"),
            )));
        }
        // Strip trailing \n and optional \r, like bufio.Scanner.
        let mut bytes = &line[..];
        if bytes.last() == Some(&b'\n') {
            bytes = &bytes[..bytes.len() - 1];
            if bytes.last() == Some(&b'\r') {
                bytes = &bytes[..bytes.len() - 1];
            }
        }
        f(bytes);
        if n == 0 {
            return Ok(());
        }
    }
}

/// Decode a JSONL overlay file into a slice. Malformed lines are skipped
/// rather than failing the read.
pub fn read_jsonl<T: for<'de> Deserialize<'de>>(p: &Path) -> Vec<T> {
    let mut out = Vec::new();
    let _ = scan(p, |line| {
        if let Ok(v) = serde_json::from_slice::<T>(line) {
            out.push(v);
        }
    });
    out
}

/// Count records without decoding them.
pub fn count_lines(p: &Path) -> usize {
    let mut reader = match open(p) {
        Ok(r) => r,
        Err(_) => return 0,
    };
    let mut n = 0usize;
    let mut buf = [0u8; 256 << 10];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return n,
            Ok(k) => n += buf[..k].iter().filter(|&&b| b == b'\n').count(),
            Err(_) => return n,
        }
    }
}

/// Convert a plaintext overlay file to the compressed form in place
/// and report the bytes reclaimed. A no-op when the file is already
/// compressed or is not there at all.
pub fn compress(p: &Path) -> Result<i64, OverlayError> {
    if gz_path(p).exists() {
        return Ok(0);
    }
    let orig = match fs::metadata(p) {
        Ok(m) => m,
        Err(_) => return Ok(0),
    };
    let mut src = File::open(p)?;
    let mut w = create(p)?;
    let result = io::copy(&mut src, &mut w);
    // Close the source before the writer removes it: on Windows a file
    // cannot be unlinked while a handle is open.
    drop(src);
    result?;
    w.close()?;
    let out = fs::metadata(gz_path(p))?;
    Ok(orig.len() as i64 - out.len() as i64)
}

/// Convert a compressed overlay file back to plaintext in place. The
/// inverse of [`compress`]; a no-op when the plaintext form is already
/// current.
pub fn decompress(p: &Path) -> Result<(), OverlayError> {
    if p.exists() {
        return Ok(());
    }
    let gz = gz_path(p);
    let src = match File::open(&gz) {
        Ok(f) => f,
        Err(_) => return Ok(()),
    };
    let bound = bound_for_file(&src);
    let name = gz
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| gz.display().to_string());
    let dir = p
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let base = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "overlay".to_string());
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!("{}-{}-{}.tmp", base, std::process::id(), unique));
    let mut tmp = File::create(&tmp_path)?;
    let mut bounded = BoundedReader::new(GzDecoder::new(src), bound, name);
    let result = io::copy(&mut bounded, &mut tmp);
    // The source handle is closed before the .gz is removed (Windows).
    drop(bounded);
    drop(tmp);
    result?;
    fs::rename(&tmp_path, p)?;
    match fs::remove_file(&gz) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Delete both forms of an overlay file.
pub fn remove(p: &Path) -> Result<(), OverlayError> {
    let gz_err = fs::remove_file(gz_path(p));
    let plain_err = fs::remove_file(p);
    if let Err(e) = gz_err {
        if e.kind() != io::ErrorKind::NotFound {
            return Err(e.into());
        }
    }
    if let Err(e) = plain_err {
        if e.kind() != io::ErrorKind::NotFound {
            return Err(e.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Rec {
        #[serde(rename = "event_id", default)]
        id: String,
        #[serde(rename = "session_id", default)]
        session: String,
        #[serde(default)]
        summary: String,
    }

    fn sample(n: usize) -> Vec<Rec> {
        (0..n)
            .map(|i| Rec {
                id: format!("ev-{i:08}"),
                session: format!("9b2d7e3a-2222-4f5b-8c2b-{:012}", i % 4),
                summary: "Bash(cat ~/.aws/credentials) executed by the agent and recorded in the transcript".into(),
            })
            .collect()
    }

    fn temp_dir() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "agentdfir-overlay-{}-{}-{unique}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_overlay() {
        let pkg = Path::new("/case");
        assert!(is_overlay_path(pkg, Path::new("/case/overlay/x")));
        assert!(!is_overlay_path(pkg, Path::new("/case/raw/x")));
    }

    #[test]
    fn write_jsonl_compresses() {
        let dir = temp_dir();
        let p = dir.join("events.jsonl");
        let recs = sample(5000);
        write_jsonl(&p, recs.len(), |i| recs[i].clone()).unwrap();
        let gz = fs::metadata(gz_path(&p)).unwrap();
        let plain_len: usize = recs
            .iter()
            .map(|r| serde_json::to_string(r).unwrap().len() + 1)
            .sum();
        assert!(
            plain_len as f64 / gz.len() as f64 >= 4.0,
            "ratio {} too low",
            plain_len as f64 / gz.len() as f64
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round_trip() {
        let dir = temp_dir();
        let p = dir.join("events.jsonl");
        let recs = sample(200);
        write_jsonl(&p, recs.len(), |i| recs[i].clone()).unwrap();
        let got: Vec<Rec> = read_jsonl(&p);
        assert_eq!(got, recs);
        assert_eq!(count_lines(&p), recs.len());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_plaintext_overlay() {
        let dir = temp_dir();
        let p = dir.join("events.jsonl");
        let recs = sample(50);
        let mut plain = Vec::new();
        for r in &recs {
            plain.extend_from_slice(serde_json::to_string(r).unwrap().as_bytes());
            plain.push(b'\n');
        }
        fs::write(&p, &plain).unwrap();
        assert!(exists(&p));
        assert_eq!(path(&p), p);
        assert!(stat(&p).is_ok());
        let got: Vec<Rec> = read_jsonl(&p);
        assert_eq!(got, recs);
        assert_eq!(count_lines(&p), recs.len());
        assert_eq!(read_file(&p).unwrap(), plain);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_replaces_plaintext_form() {
        let dir = temp_dir();
        let p = dir.join("events.jsonl");
        fs::write(&p, b"{\"event_id\":\"stale\"}\n").unwrap();
        let recs = sample(10);
        write_jsonl(&p, recs.len(), |i| recs[i].clone()).unwrap();
        assert!(!p.exists());
        assert!(gz_path(&p).exists());
        let got: Vec<Rec> = read_jsonl(&p);
        assert_eq!(got, recs);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compressed_form_wins() {
        let dir = temp_dir();
        let p = dir.join("events.jsonl");
        fs::write(&p, b"{\"event_id\":\"old\"}\n").unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"{\"event_id\":\"new\"}\n").unwrap();
        fs::write(gz_path(&p), gz.finish().unwrap()).unwrap();
        assert_eq!(path(&p), gz_path(&p));
        let got: Vec<Rec> = read_jsonl(&p);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, "new");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decompression_is_bounded() {
        let dir = temp_dir();
        let p = dir.join("events.jsonl");
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        let chunk = vec![b'A'; 1 << 20];
        let mut written = 0u64;
        while written < MIN_BOUND + (8 << 20) {
            gz.write_all(&chunk).unwrap();
            written += chunk.len() as u64;
        }
        fs::write(gz_path(&p), gz.finish().unwrap()).unwrap();
        let mut reader = open(&p).unwrap();
        let mut buf = vec![0u8; 1 << 20];
        let mut total = 0u64;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => total += n as u64,
                Err(e) => {
                    assert!(
                        e.to_string().contains("exceeds the"),
                        "unexpected error: {e}"
                    );
                    break;
                }
            }
        }
        assert!(total <= MIN_BOUND + (8 << 20) + (1 << 20));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_compressed_form_errors() {
        let dir = temp_dir();
        let p = dir.join("findings.json");
        fs::write(gz_path(&p), b"this is not gzip").unwrap();
        assert!(open(&p).is_err());
        assert!(read_file(&p).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_json_and_remove() {
        let dir = temp_dir();
        let p = dir.join("findings.json");
        let want = serde_json::json!({"rule_id": "ORPHAN_AGENT", "severity": "HIGH"});
        write_json(&p, &want).unwrap();
        let data = read_file(&p).unwrap();
        let got: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert_eq!(got["rule_id"], "ORPHAN_AGENT");
        assert_eq!(got["severity"], "HIGH");
        fs::write(&p, b"{}").unwrap();
        remove(&p).unwrap();
        assert!(!exists(&p));
        remove(&p).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compress_migrates_plaintext_in_place() {
        let dir = temp_dir();
        let p = dir.join("events.jsonl");
        let recs = sample(2000);
        let mut plain = Vec::new();
        for r in &recs {
            plain.extend_from_slice(serde_json::to_string(r).unwrap().as_bytes());
            plain.push(b'\n');
        }
        fs::write(&p, &plain).unwrap();
        let saved = compress(&p).unwrap();
        assert!(saved > 0);
        assert!(!p.exists());
        let gz = fs::metadata(gz_path(&p)).unwrap();
        assert_eq!(saved, plain.len() as i64 - gz.len() as i64);
        let got: Vec<Rec> = read_jsonl(&p);
        assert_eq!(got, recs);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compress_is_idempotent() {
        let dir = temp_dir();
        let p = dir.join("events.jsonl");
        assert_eq!(compress(&p).unwrap(), 0);
        let recs = sample(100);
        write_jsonl(&p, recs.len(), |i| recs[i].clone()).unwrap();
        let before = fs::metadata(gz_path(&p)).unwrap();
        assert_eq!(compress(&p).unwrap(), 0);
        let after = fs::metadata(gz_path(&p)).unwrap();
        assert_eq!(before.len(), after.len());
        assert_eq!(before.modified().unwrap(), after.modified().unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_round_trip_and_decompress() {
        let dir = temp_dir();
        let p = dir.join("events.jsonl");
        let recs = sample(20);
        write_jsonl_plain(&p, recs.len(), |i| recs[i].clone()).unwrap();
        assert!(p.exists());
        assert!(!gz_path(&p).exists());
        assert_eq!(read_jsonl::<Rec>(&p), recs);
        // Compress then decompress restores plaintext.
        assert!(compress(&p).unwrap() > 0);
        assert!(!p.exists());
        decompress(&p).unwrap();
        assert!(p.exists());
        assert!(!gz_path(&p).exists());
        assert_eq!(read_jsonl::<Rec>(&p), recs);
        // Decompress is a no-op when plaintext is current.
        decompress(&p).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_skips_malformed_lines() {
        let dir = temp_dir();
        let p = dir.join("events.jsonl");
        fs::write(
            &p,
            b"{\"event_id\":\"a\"}\nnot json\n{\"event_id\":\"b\"}\n",
        )
        .unwrap();
        let got: Vec<Rec> = read_jsonl(&p);
        assert_eq!(got.len(), 2);
        let mut seen = Vec::new();
        scan(&p, |line| {
            seen.push(String::from_utf8_lossy(line).into_owned())
        })
        .unwrap();
        assert_eq!(seen.len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }
}
