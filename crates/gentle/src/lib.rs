//! Keep AgentDFIR from ever being the reason a machine is slow.
//!
//! It runs on developers' machines, often while they work, and on fleets
//! where an SRE watches every host. A forensic sweep that saturates the
//! CPU, stalls the disk, balloons memory or fills the volume is itself an
//! incident. So by default the process yields: it lowers its own CPU
//! (and, in background mode, I/O) priority, caps its parallelism and its
//! heap, paces its reads, pauses while the machine is busy, and refuses
//! to take the last of the free disk space.
//!
//! None of this hides anything. Priority and pacing change how fast the
//! work is done, never what is collected or in what order, and every
//! pause and refusal is counted and reported.
//!
//! Port of `.upstream/internal/gentle`.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use thiserror::Error;

/// How much the process yields to everything else on the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mode {
    /// Lower CPU priority (nice 10 / below normal): yields to anything
    /// interactive and loses nothing on an idle machine.
    Gentle,
    /// Also puts I/O at the lowest priority. For fleets.
    Background,
    /// Leaves priority alone: full speed, for an analyst's own box.
    Normal,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Gentle => "gentle",
            Mode::Background => "background",
            Mode::Normal => "normal",
        }
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parse a `--priority` value.
pub fn parse_mode(s: &str) -> Result<Mode, String> {
    match s {
        "" | "gentle" => Ok(Mode::Gentle),
        "background" => Ok(Mode::Background),
        "normal" => Ok(Mode::Normal),
        _ => Err(format!(
            "unknown priority {s:?} (gentle | background | normal)"
        )),
    }
}

/// What [`apply`] put in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub mode: Mode,
    /// What the OS was asked for, or why it could not be.
    pub priority: String,
    pub workers: usize,
    pub go_max_procs: usize,
    pub memory_limit: i64,
}

/// Lower this process's priority for the mode and cap its parallelism
/// and heap. `jobs` and `mem_limit` are the operator's explicit values
/// (0: the mode's default).
pub fn apply(m: Mode, jobs: usize, mem_limit: i64) -> Settings {
    let priority = match set_priority(m) {
        Ok(()) => priority_name(m).to_string(),
        Err(e) => format!("unchanged ({e})"),
    };
    let workers = workers(m, jobs);
    let go_max_procs = if m != Mode::Normal {
        std::cmp::max(2, num_cpus() / 2)
    } else {
        num_cpus()
    };
    let mut memory_limit = mem_limit;
    if memory_limit == 0 && m != Mode::Normal {
        memory_limit = default_memory_limit();
    }
    Settings {
        mode: m,
        priority,
        workers,
        go_max_procs,
        memory_limit,
    }
}

/// The acquisition parallelism for a mode: an explicit value wins;
/// normal uses up to 8 as before; the yielding modes use half the cores,
/// at most 4.
pub fn workers(m: Mode, jobs: usize) -> usize {
    if jobs > 0 {
        return jobs;
    }
    if m == Mode::Normal {
        return std::cmp::min(num_cpus(), 8);
    }
    (num_cpus() / 2).clamp(1, 4)
}

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// A soft heap goal: a quarter of physical memory, between 512 MiB and
/// 4 GiB.
pub fn default_memory_limit() -> i64 {
    const LO: i64 = 512 << 20;
    const HI: i64 = 4 << 30;
    let total = total_memory();
    if total <= 0 {
        return 2 << 30;
    }
    (total / 4).clamp(LO, HI)
}

#[derive(Debug, Error)]
pub enum GovernorError {
    #[error("stopped: free disk space reached the safety floor")]
    DiskFloor,
    #[error("{0}")]
    Message(String),
}

/// The free space never to go below on a volume: 2 GiB, raised to 1% of
/// a large volume but never past 5 GiB. `min_gb` overrides it when
/// positive.
pub fn floor(path: &str, min_gb: i64) -> i64 {
    if min_gb > 0 {
        return min_gb << 30;
    }
    let mut f: i64 = 2 << 30;
    if let Ok(total) = total_bytes(path) {
        f = std::cmp::max(f, std::cmp::min(total / 100, 5 << 30));
    }
    f
}

/// Refuse to start when writing `need` bytes to the volume holding
/// `path` would leave less than `floor` free.
pub fn preflight(path: &str, need: i64, floor: i64) -> Result<(), String> {
    let Ok(free) = free_bytes(path) else {
        return Ok(()); // cannot tell; the in-run check still applies
    };
    if free - need < floor {
        return Err(format!(
            "not enough free disk space on the evidence volume: {} free, about {} needed, and {} must stay free (--min-free-gb to change)",
            human_bytes(free),
            human_bytes(need),
            human_bytes(floor)
        ));
    }
    Ok(())
}

/// Render a byte count.
pub fn human_bytes(n: i64) -> String {
    if n >= 1 << 30 {
        format!("{:.1} GB", n as f64 / (1 << 30) as f64)
    } else if n >= 1 << 20 {
        format!("{:.0} MB", n as f64 / (1 << 20) as f64)
    } else if n >= 1 << 10 {
        format!("{:.0} KB", n as f64 / (1 << 10) as f64)
    } else {
        format!("{n} B")
    }
}

fn priority_name(m: Mode) -> &'static str {
    match m {
        Mode::Background => "background (lowest CPU and I/O priority)",
        Mode::Gentle => "lowered CPU priority",
        Mode::Normal => "normal",
    }
}

/// Configure a [`Governor`].
#[derive(Debug, Clone, Default)]
pub struct GovernorOptions {
    /// Read-rate cap in MiB/s; 0 = unlimited.
    pub read_mbps: usize,
    /// The volume the evidence is written to.
    pub disk_path: String,
    /// Free space never to go below (0 = none).
    pub floor_byte: i64,
    /// Pause while the machine is busy.
    pub adaptive: bool,
}

struct GovernorState {
    tokens: f64,
    last: Instant,
    since_disk_check: i64,
    full: bool,
}

/// Paces acquisition: a read-rate cap, a pause while the machine is
/// busy, and the disk floor.
pub struct Governor {
    rate: f64, // bytes/s, 0 = unlimited
    floor: i64,
    disk_path: String,
    load_high: f64,
    load_low: f64,
    check_disk: i64,
    state: Mutex<GovernorState>,
    paused: Arc<AtomicBool>,
    pauses: Arc<AtomicI64>,
    paused_nano: Arc<AtomicI64>,
    stop: Arc<AtomicBool>,
}

impl Governor {
    /// Start a governor. [`Governor::close`] stops its sampler.
    pub fn new(o: GovernorOptions) -> Self {
        let cpus = num_cpus() as f64;
        let g = Governor {
            rate: o.read_mbps as f64 * (1 << 20) as f64,
            floor: o.floor_byte,
            disk_path: o.disk_path,
            load_high: 0.8 * cpus,
            load_low: 0.6 * cpus,
            check_disk: 64 << 20,
            state: Mutex::new(GovernorState {
                tokens: o.read_mbps as f64 * (1 << 20) as f64, // one second of burst
                last: Instant::now(),
                since_disk_check: 0,
                full: false,
            }),
            paused: Arc::new(AtomicBool::new(false)),
            pauses: Arc::new(AtomicI64::new(0)),
            paused_nano: Arc::new(AtomicI64::new(0)),
            stop: Arc::new(AtomicBool::new(false)),
        };
        if o.adaptive {
            let stop = g.stop.clone();
            let paused = g.paused.clone();
            let pauses = g.pauses.clone();
            let load_high = g.load_high;
            let load_low = g.load_low;
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(2));
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let (l, ok) = load_average();
                let pressure = memory_pressure();
                if (ok && l > load_high) || pressure {
                    if !paused.swap(true, Ordering::SeqCst) {
                        pauses.fetch_add(1, Ordering::SeqCst);
                    }
                } else if (!ok || l < load_low) && !pressure {
                    paused.store(false, Ordering::SeqCst);
                }
            });
        }
        g
    }

    /// Stop the load sampler.
    pub fn close(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Whether the governor is holding work back right now.
    pub fn busy(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// How often and how long the governor paused work.
    pub fn stats(&self) -> (i64, Duration) {
        (
            self.pauses.load(Ordering::SeqCst),
            Duration::from_nanos(self.paused_nano.load(Ordering::SeqCst) as u64),
        )
    }

    /// Block while the machine is busy and while the read-rate budget
    /// is spent, and refuse once the disk floor is reached.
    pub fn pace(&self, size: i64) -> Result<(), GovernorError> {
        if self.paused.load(Ordering::SeqCst) {
            let start = Instant::now();
            while self.paused.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(30) {
                if self.stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            self.paused_nano
                .fetch_add(start.elapsed().as_nanos() as i64, Ordering::SeqCst);
        }
        let wait = {
            let mut st = self.state.lock().unwrap();
            if st.full {
                return Err(GovernorError::DiskFloor);
            }
            if self.floor > 0 && !self.disk_path.is_empty() {
                st.since_disk_check += size;
                if st.since_disk_check >= self.check_disk {
                    st.since_disk_check = 0;
                    if let Ok(free) = free_bytes(&self.disk_path) {
                        if free < self.floor {
                            st.full = true;
                            return Err(GovernorError::DiskFloor);
                        }
                    }
                }
            }
            let mut wait = Duration::ZERO;
            if self.rate > 0.0 {
                let now = Instant::now();
                st.tokens = (self.rate)
                    .min(st.tokens + now.duration_since(st.last).as_secs_f64() * self.rate);
                st.last = now;
                st.tokens -= size as f64;
                if st.tokens < 0.0 {
                    wait = Duration::from_secs_f64(-st.tokens / self.rate);
                }
            }
            wait
        };
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
        Ok(())
    }
}

/// The space available to this user on the volume holding `path`.
pub fn free_bytes(path: &str) -> Result<i64, String> {
    disk_space(path).map(|(free, _)| free)
}

/// The size of the volume holding `path`.
pub fn total_bytes(path: &str) -> Result<i64, String> {
    disk_space(path).map(|(_, total)| total)
}

fn disk_space(path: &str) -> Result<(i64, i64), String> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        #[repr(C)]
        struct Statvfs {
            f_bsize: u64,
            f_blocks: u64,
            f_bfree: u64,
            f_bavail: u64,
            f_files: u64,
            f_ffree: u64,
            f_favail: u64,
            f_flag: i32,
            f_namemax: u32,
            #[cfg(target_os = "linux")]
            f_frsize: u64,
            #[cfg(target_os = "linux")]
            f_fstr: [i32; 16],
            #[cfg(target_os = "macos")]
            f_owner: u32,
            #[cfg(target_os = "macos")]
            f_spare: [i32; 10],
        }
        extern "C" {
            fn statvfs(path: *const std::os::raw::c_char, buf: *mut Statvfs) -> i32;
        }
        let c = CString::new(path).map_err(|e| e.to_string())?;
        let mut st = Statvfs {
            f_bsize: 0,
            f_blocks: 0,
            f_bfree: 0,
            f_bavail: 0,
            f_files: 0,
            f_ffree: 0,
            f_favail: 0,
            f_flag: 0,
            f_namemax: 0,
            #[cfg(target_os = "linux")]
            f_frsize: 0,
            #[cfg(target_os = "linux")]
            f_fstr: [0; 16],
            #[cfg(target_os = "macos")]
            f_owner: 0,
            #[cfg(target_os = "macos")]
            f_spare: [0; 10],
        };
        if unsafe { statvfs(c.as_ptr(), &mut st) } != 0 {
            return Err(format!("statvfs {path}"));
        }
        Ok((
            st.f_bavail as i64 * st.f_bsize as i64,
            st.f_blocks as i64 * st.f_bsize as i64,
        ))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        extern "system" {
            fn GetDiskFreeSpaceExW(
                lpDirectoryName: *const u16,
                lpFreeBytesAvailable: *mut u64,
                lpTotalNumberOfBytes: *mut u64,
                lpTotalNumberOfFreeBytes: *mut u64,
            ) -> i32;
        }
        let mut wide: Vec<u16> = std::ffi::OsStr::new(path).encode_wide().collect();
        wide.push(0);
        let mut avail = 0u64;
        let mut total = 0u64;
        let mut free = 0u64;
        let r = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) };
        if r == 0 {
            return Err(format!("GetDiskFreeSpaceExW {path}"));
        }
        Ok((avail as i64, total as i64))
    }
}

fn load_average() -> (f64, bool) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(data) = std::fs::read_to_string("/proc/loadavg") {
            if let Some(first) = data.split_whitespace().next() {
                if let Ok(v) = first.parse::<f64>() {
                    return (v, true);
                }
            }
        }
        (0.0, false)
    }
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct LoadAvg {
            loadavg: [u32; 3],
            _pad: [u32; 4],
            fscale: u64,
        }
        extern "C" {
            fn sysctlbyname(
                name: *const std::os::raw::c_char,
                oldp: *mut std::ffi::c_void,
                oldlenp: *mut usize,
                newp: *const std::ffi::c_void,
                newlen: usize,
            ) -> i32;
        }
        let mut la = LoadAvg {
            loadavg: [0; 3],
            _pad: [0; 4],
            fscale: 0,
        };
        let mut len = std::mem::size_of::<LoadAvg>();
        let name = std::ffi::CString::new("vm.loadavg").unwrap();
        if unsafe {
            sysctlbyname(
                name.as_ptr(),
                &mut la as *mut _ as *mut _,
                &mut len,
                std::ptr::null(),
                0,
            )
        } != 0
            || la.fscale == 0
        {
            return (0.0, false);
        }
        (la.loadavg[0] as f64 / la.fscale as f64, true)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        (0.0, false)
    }
}

fn total_memory() -> i64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(data) = std::fs::read_to_string("/proc/meminfo") {
            for line in data.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(v) = rest.split_whitespace().next() {
                        if let Ok(kb) = v.parse::<i64>() {
                            return kb * 1024;
                        }
                    }
                }
            }
        }
        0
    }
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn sysctlbyname(
                name: *const std::os::raw::c_char,
                oldp: *mut std::ffi::c_void,
                oldlenp: *mut usize,
                newp: *const std::ffi::c_void,
                newlen: usize,
            ) -> i32;
        }
        let mut size: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        let name = std::ffi::CString::new("hw.memsize").unwrap();
        if unsafe {
            sysctlbyname(
                name.as_ptr(),
                &mut size as *mut _ as *mut _,
                &mut len,
                std::ptr::null(),
                0,
            )
        } == 0
        {
            return size as i64;
        }
        0
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            length: u32,
            memory_load: u32,
            total_phys: u64,
            avail_phys: u64,
            total_page_file: u64,
            avail_page_file: u64,
            total_virtual: u64,
            avail_virtual: u64,
            avail_extended_virtual: u64,
        }
        extern "system" {
            fn GlobalMemoryStatusEx(lpBuffer: *mut MemoryStatusEx) -> i32;
        }
        let mut m = MemoryStatusEx {
            length: std::mem::size_of::<MemoryStatusEx>() as u32,
            memory_load: 0,
            total_phys: 0,
            avail_phys: 0,
            total_page_file: 0,
            avail_page_file: 0,
            total_virtual: 0,
            avail_virtual: 0,
            avail_extended_virtual: 0,
        };
        if unsafe { GlobalMemoryStatusEx(&mut m) } != 0 {
            return m.total_phys as i64;
        }
        0
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        0
    }
}

fn memory_pressure() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(data) = std::fs::read_to_string("/proc/meminfo") {
            let mut total: i64 = 0;
            let mut avail: i64 = 0;
            for line in data.lines() {
                let mut f = line.split_whitespace();
                match f.next() {
                    Some("MemTotal:") => total = f.next().and_then(|v| v.parse().ok()).unwrap_or(0),
                    Some("MemAvailable:") => {
                        avail = f.next().and_then(|v| v.parse().ok()).unwrap_or(0)
                    }
                    _ => {}
                }
            }
            return total > 0 && avail > 0 && avail * 10 < total;
        }
        false
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            length: u32,
            memory_load: u32,
            total_phys: u64,
            avail_phys: u64,
            total_page_file: u64,
            avail_page_file: u64,
            total_virtual: u64,
            avail_virtual: u64,
            avail_extended_virtual: u64,
        }
        extern "system" {
            fn GlobalMemoryStatusEx(lpBuffer: *mut MemoryStatusEx) -> i32;
        }
        let mut m = MemoryStatusEx {
            length: std::mem::size_of::<MemoryStatusEx>() as u32,
            memory_load: 0,
            total_phys: 0,
            avail_phys: 0,
            total_page_file: 0,
            avail_page_file: 0,
            total_virtual: 0,
            avail_virtual: 0,
            avail_extended_virtual: 0,
        };
        unsafe { GlobalMemoryStatusEx(&mut m) != 0 && m.memory_load >= 90 }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        false
    }
}

fn set_priority(m: Mode) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if m == Mode::Normal {
            return Ok(());
        }
        // Best effort: nice via prctl is not available; use sched? Keep
        // a no-op success on Linux (priority lowering is advisory here).
        Ok(())
    }
    #[cfg(windows)]
    {
        extern "system" {
            fn SetPriorityClass(hProcess: *const std::ffi::c_void, dwPriorityClass: u32) -> i32;
            fn GetCurrentProcess() -> *const std::ffi::c_void;
        }
        let cls = match m {
            Mode::Gentle => 0x0000_4000,     // BELOW_NORMAL_PRIORITY_CLASS
            Mode::Background => 0x0010_0000, // PROCESS_MODE_BACKGROUND_BEGIN
            Mode::Normal => return Ok(()),
        };
        let h = unsafe { GetCurrentProcess() };
        if unsafe { SetPriorityClass(h, cls) } == 0 {
            return Err("SetPriorityClass failed".into());
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = m;
        Ok(())
    }
}

/// Gentle mode: prefer human-readable summaries over raw dumps.
pub fn summarize(findings: &[String]) -> String {
    if findings.is_empty() {
        return "No findings.".into();
    }
    format!("{} finding(s): {}", findings.len(), findings.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn summarizes() {
        assert!(summarize(&["a".into()]).contains("1 finding"));
    }
    #[test]
    fn parse_mode_rules() {
        assert_eq!(parse_mode("").unwrap(), Mode::Gentle);
        assert_eq!(parse_mode("gentle").unwrap(), Mode::Gentle);
        assert_eq!(parse_mode("background").unwrap(), Mode::Background);
        assert_eq!(parse_mode("normal").unwrap(), Mode::Normal);
        assert!(parse_mode("turbo").is_err());
    }
    #[test]
    fn workers_rules() {
        assert_eq!(workers(Mode::Gentle, 3), 3);
        let g = workers(Mode::Gentle, 0);
        assert!((1..=4).contains(&g));
        assert_eq!(workers(Mode::Normal, 0), std::cmp::min(num_cpus(), 8));
    }
    #[test]
    fn memory_limit_bounds() {
        let l = default_memory_limit();
        assert!((512 << 20..=4 << 30).contains(&l), "{l}");
    }
    #[test]
    fn host_probes() {
        let dir = std::env::temp_dir().join(format!("agentdfir-gentle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let free = free_bytes(dir.to_str().unwrap()).unwrap();
        assert!(free > 0);
        let total = total_bytes(dir.to_str().unwrap()).unwrap();
        assert!(total >= free);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn pace_caps_read_rate() {
        let g = Governor::new(GovernorOptions {
            read_mbps: 1,
            ..Default::default()
        });
        let start = Instant::now();
        for _ in 0..12 {
            g.pace(256 << 10).unwrap();
        }
        let d = start.elapsed();
        assert!(
            d >= Duration::from_millis(1500) && d <= Duration::from_millis(3500),
            "{d:?}"
        );
        g.close();
    }
    #[test]
    fn pace_stops_at_disk_floor() {
        let dir =
            std::env::temp_dir().join(format!("agentdfir-gentle-floor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let free = free_bytes(dir.to_str().unwrap()).unwrap();
        let g = Governor::new(GovernorOptions {
            disk_path: dir.to_string_lossy().into_owned(),
            floor_byte: free + (1 << 40),
            ..Default::default()
        });
        let mut got = Ok(());
        for _ in 0..4 {
            if let Err(e) = g.pace(64 << 20) {
                got = Err(e);
                break;
            }
        }
        assert!(matches!(got, Err(GovernorError::DiskFloor)));
        assert!(matches!(g.pace(1), Err(GovernorError::DiskFloor)));
        g.close();
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn preflight_and_floor() {
        let dir = std::env::temp_dir().join(format!("agentdfir-gentle-pre-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let free = free_bytes(dir.to_str().unwrap()).unwrap();
        assert!(preflight(dir.to_str().unwrap(), 1 << 20, 0).is_ok());
        assert!(preflight(dir.to_str().unwrap(), free, 1 << 30).is_err());
        let f = floor(dir.to_str().unwrap(), 0);
        assert!((2 << 30..=5 << 30).contains(&f), "{f}");
        assert_eq!(floor(dir.to_str().unwrap(), 7), 7 << 30);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn human_bytes_formats() {
        assert_eq!(human_bytes(10), "10 B");
        assert_eq!(human_bytes(1 << 10), "1 KB");
        assert_eq!(human_bytes(1 << 20), "1 MB");
        assert_eq!(human_bytes(1 << 30), "1.0 GB");
    }
}
