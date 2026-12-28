//! The one status display a long command keeps redrawing: an overall
//! bar across every step of the run, elapsed time, and a time remaining
//! predicted from this machine's own history and counting down steadily
//! instead of jumping.
//!
//! Every step reports progress in units that mean work (bytes actually
//! read, not bytes carried forward from an earlier round). The time
//! remaining is the model's prediction for what is left, scaled by how
//! the finished steps compared with their predictions today. The
//! displayed value then counts down one second per second and is only
//! pulled towards the model when the two disagree by more than
//! `max(10%, 3 s)`, so it neither flickers nor leaps. It never reads
//! `0:00` while work remains.
//!
//! On a terminal it redraws in place; otherwise it prints a plain line
//! when a step starts and every ten seconds. Log lines written through
//! it print above the display without tearing it.
//!
//! Port of `.upstream/internal/progress`.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// One planned part of a run.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    /// Stable id, used for the timing history.
    pub name: String,
    /// What the display calls it.
    pub label: String,
    /// Work units expected (0: the step reports none).
    pub units: f64,
    /// Seconds per unit (or plain seconds when `units` is 0) to assume
    /// when this machine has no history for the step.
    pub rate: f64,
}

impl Step {
    pub fn new(name: impl Into<String>, label: impl Into<String>, units: f64, rate: f64) -> Self {
        Self {
            name: name.into(),
            label: label.into(),
            units,
            rate,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Sample {
    step: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    key: String,
    units: f64,
    seconds: f64,
    #[serde(default)]
    ts_utc: String,
}

/// Predicts how long a step takes on this machine from how long it took
/// before. Each finished step is appended to `<home>/perf.jsonl` as
/// `(step, units, seconds)`. A step's prediction is the exponentially
/// weighted average of its seconds-per-unit over recent runs, times this
/// run's units — or, for a step that reports no units, of its seconds.
/// With no history it falls back to the rate the caller supplies.
pub struct Model {
    path: Option<std::path::PathBuf>,
    all: Vec<Sample>,
    hist: std::collections::HashMap<String, Vec<Sample>>,
    new: Vec<Sample>,
}

pub const MAX_HISTORY: usize = 400;

impl Model {
    /// Read the timing history at `path`. A missing or unreadable file
    /// is an empty history, never an error: timing is advisory.
    pub fn load(path: &std::path::Path) -> Self {
        let mut m = Model {
            path: Some(path.to_path_buf()),
            all: Vec::new(),
            hist: std::collections::HashMap::new(),
            new: Vec::new(),
        };
        if let Ok(data) = std::fs::read_to_string(path) {
            for line in data.lines() {
                if let Ok(s) = serde_json::from_str::<Sample>(line) {
                    if !s.step.is_empty() && s.seconds >= 0.0 {
                        m.hist.entry(s.step.clone()).or_default().push(s.clone());
                        m.all.push(s);
                    }
                }
            }
        }
        m
    }

    /// Load from `path`, or an empty in-memory model when `None`.
    pub fn load_opt(path: Option<&std::path::Path>) -> Self {
        match path {
            Some(p) => Self::load(p),
            None => Model {
                path: None,
                all: Vec::new(),
                hist: std::collections::HashMap::new(),
                new: Vec::new(),
            },
        }
    }

    /// Whether the model has history for a step.
    pub fn known(&self, step: &str) -> bool {
        self.hist.get(step).is_some_and(|v| !v.is_empty())
    }

    /// Estimate a step's duration. `default_rate` is seconds per unit
    /// (or plain seconds when `units` is 0) to use without history.
    pub fn predict(&self, step: &str, key: &str, units: f64, default_rate: f64) -> Duration {
        let hs = self.hist.get(step).cloned().unwrap_or_default();
        // Prefer this key's history (the same case), else the step's.
        let mut use_: Vec<Sample> = hs
            .iter()
            .filter(|s| !key.is_empty() && s.key == key)
            .cloned()
            .collect();
        if use_.is_empty() {
            use_ = hs;
        }
        let mut rate = default_rate;
        if !use_.is_empty() {
            let start = use_.len().saturating_sub(8);
            let mut r: Option<f64> = None;
            for s in &use_[start..] {
                let x = if units > 0.0 && s.units > 0.0 {
                    s.seconds / s.units
                } else if units > 0.0 {
                    continue;
                } else {
                    s.seconds
                };
                r = Some(match r {
                    None => x,
                    Some(prev) => 0.5 * x + 0.5 * prev,
                });
            }
            if let Some(r) = r {
                rate = r;
            }
        }
        Duration::from_secs_f64(rate * if units > 0.0 { units } else { 1.0 })
    }

    /// Note a finished step for the next prediction.
    pub fn record(&mut self, step: &str, key: &str, units: f64, took: Duration) {
        self.new.push(Sample {
            step: step.to_string(),
            key: key.to_string(),
            units,
            seconds: took.as_secs_f64(),
            ts_utc: now_rfc3339(),
        });
    }

    /// Append this run's samples, trimming the file to its newest
    /// [`MAX_HISTORY`] lines.
    pub fn save(&mut self) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if self.new.is_empty() {
            return Ok(());
        }
        let mut all: Vec<Sample> = self.all.clone();
        all.append(&mut self.new);
        if all.len() > MAX_HISTORY {
            all = all[all.len() - MAX_HISTORY..].to_vec();
        }
        let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".perf-{}.tmp", std::process::id()));
        let mut out = String::new();
        for s in &all {
            out.push_str(&serde_json::to_string(s).unwrap());
            out.push('\n');
        }
        std::fs::write(&tmp, out)?;
        std::fs::rename(tmp, path)?;
        self.all = all;
        Ok(())
    }
}

fn now_rfc3339() -> String {
    // Best-effort UTC timestamp without a chrono dependency.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (y, mo, d, h, mi, s) = civil(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

fn civil(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if mo <= 2 { y + 1 } else { y };
    (y, mo, d, h as u32, mi as u32, s as u32)
}

/// Render a duration as `m:ss` or `h:mm:ss`.
pub fn clock(d: Duration) -> String {
    let s = d.as_secs().min(i64::MAX as u64) as i64;
    let s = s.max(0);
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

struct StepState {
    step: Step,
    predicted: Duration,
    done: f64,
    started: Option<Instant>,
    took: Duration,
    finished: bool,
    skipped: bool,
}

struct Inner {
    out: Box<dyn Write + Send>,
    title: String,
    key: String,
    model: Model,
    now: Arc<dyn Fn() -> Instant + Send + Sync>,
    tty: bool,
    steps: Vec<StepState>,
    cur: i64,
    start: Instant,
    detail: String,
    shown_eta: Duration,
    eta_set: bool,
    last_tick: Option<Instant>,
    last_plain: Option<Instant>,
    drawn: bool,
    calibrated: bool,
}

impl Inner {
    fn find(&self, name: &str) -> Option<usize> {
        self.steps.iter().position(|s| s.step.name == name)
    }
    fn finish_current(&mut self) {
        let Some(cur) = usize::try_from(self.cur).ok() else {
            return;
        };
        let Some(s) = self.steps.get_mut(cur) else {
            return;
        };
        if s.finished || s.started.is_none() {
            return;
        }
        let took = (self.now)().duration_since(s.started.unwrap());
        s.finished = true;
        s.took = took;
        let units = if s.step.units > 0.0 && s.done > 0.0 {
            s.done
        } else {
            s.step.units
        };
        let (name, key) = (s.step.name.clone(), self.key.clone());
        // Record after releasing borrow of s.
        self.model.record(&name, &key, units, took);
    }
    fn clear(&mut self) {
        if self.tty && self.drawn {
            let _ = write!(self.out, "\r\x1b[2K\n\x1b[2K\x1b[1A\r");
            self.drawn = false;
        }
    }
    fn k(&self) -> f64 {
        let mut k = 1.0;
        let mut n = 0usize;
        for s in &self.steps {
            if !s.finished || s.predicted < Duration::from_millis(500) {
                continue;
            }
            let r = s.took.as_secs_f64() / s.predicted.as_secs_f64();
            k = if n == 0 { r } else { 0.5 * r + 0.5 * k };
            n += 1;
        }
        k.clamp(0.67, 1.5)
    }
    fn model_remaining(&self, now: Instant) -> Duration {
        let k = self.k();
        let mut rem = 0.0f64;
        for (i, s) in self.steps.iter().enumerate() {
            if s.finished || s.skipped {
                continue;
            }
            let pred = s.predicted.as_secs_f64() * k;
            if i as i64 != self.cur {
                if i as i64 > self.cur {
                    rem += pred;
                }
                continue;
            }
            let el = now.duration_since(s.started.unwrap_or(now)).as_secs_f64();
            let by_time = (pred - el).max(0.0);
            if s.step.units > 0.0 && s.done > 0.0 {
                let f = (s.done / s.step.units).min(1.0);
                let by_rate = el * (1.0 - f) / f;
                let by_model = pred * (1.0 - f);
                let w = (f / 0.2).min(1.0);
                rem += w * by_rate + (1.0 - w) * by_model;
            } else {
                rem += (by_time).max((pred * 0.1).min(5.0));
            }
        }
        Duration::from_secs_f64(rem.max(0.0))
    }
    fn eta(&self) -> String {
        let all_done = self.steps.iter().all(|s| s.finished || s.skipped);
        if all_done {
            return "0:00".into();
        }
        if self.shown_eta < Duration::from_secs(1) {
            return "finishing…".into();
        }
        let s = clock(self.shown_eta);
        if !self.calibrated && self.fraction_done() < 0.05 {
            format!("~{s}")
        } else {
            s
        }
    }
    fn fraction_done(&self) -> f64 {
        let el = (self.now)().duration_since(self.start).as_secs_f64();
        let total = el + self.shown_eta.as_secs_f64();
        if total <= 0.0 {
            return 0.0;
        }
        (el / total).min(1.0)
    }
    fn plain_status(&self, now: Instant) -> String {
        let label = if self.cur >= 0 {
            self.steps
                .get(self.cur as usize)
                .map(|s| s.step.label.clone())
                .unwrap_or_default()
        } else {
            String::new()
        };
        format!(
            "{:3}% · {label} · elapsed {} · ETA {}",
            (100.0 * self.fraction_done()) as i64,
            clock(now.duration_since(self.start)),
            self.eta()
        )
    }
    fn tick(&mut self) {
        let now = (self.now)();
        let model = self.model_remaining(now);
        if !self.eta_set {
            self.shown_eta = model;
            self.eta_set = true;
            self.last_tick = Some(now);
        } else {
            let dt = now.duration_since(self.last_tick.unwrap_or(now));
            self.last_tick = Some(now);
            self.shown_eta = self.shown_eta.saturating_sub(dt);
            let diff = model.as_secs_f64() - self.shown_eta.as_secs_f64();
            let band = (0.1 * model.as_secs_f64()).max(3.0);
            if diff > band || diff < -band {
                let f = dt.as_secs_f64().min(1.0);
                let adj = Duration::from_secs_f64(diff * f);
                self.shown_eta = self.shown_eta.saturating_add(adj);
            }
        }
        if self.tty {
            self.draw(now);
        } else if self
            .last_plain
            .map(|t| now.duration_since(t) >= Duration::from_secs(10))
            .unwrap_or(true)
        {
            let _ = writeln!(self.out, "  {}", self.plain_status(now));
            self.last_plain = Some(now);
        }
    }
    fn draw(&mut self, now: Instant) {
        let f = self.fraction_done();
        let cells = f * 28.0;
        let full = cells as usize;
        let partials = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];
        let partial = partials[(((cells - full as f64) * 8.0) as usize).min(7)];
        let mut bar = "█".repeat(full);
        bar.push_str(partial);
        let pad = 28usize.saturating_sub(full + partial.chars().count());
        bar.push_str(&" ".repeat(pad));
        let line1 = format!(
            " {}  ▕{}▏ {:3}%   elapsed {}   ETA {}",
            self.title,
            bar,
            (100.0 * f) as i64,
            clock(now.duration_since(self.start)),
            self.eta()
        );
        let mut line2 = String::new();
        if self.cur >= 0 {
            if let Some(s) = self.steps.get(self.cur as usize) {
                line2 = format!("   {}", s.step.label);
                if !self.detail.is_empty() {
                    line2 += &format!(" · {}", self.detail);
                }
            }
        }
        self.clear();
        let _ = write!(self.out, "{line1}\n\x1b[2K{line2}\x1b[1A\r");
        self.drawn = true;
    }
}

/// Configure a [`Tracker`].
#[derive(Default)]
pub struct Options {
    pub out: Option<Box<dyn Write + Send>>,
    pub title: Option<String>,
    pub key: String,
    pub model: Option<Model>,
    pub tty: Option<bool>,
    pub now: Option<Arc<dyn Fn() -> Instant + Send + Sync>>,
}

/// The display for one run.
pub struct Tracker {
    inner: Arc<Mutex<Inner>>,
    stop_flag: Arc<AtomicBool>,
    done: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
}

impl Tracker {
    /// Plan a run.
    pub fn new(steps: Vec<Step>, o: Options) -> Self {
        let model = o.model.unwrap_or_else(|| Model::load_opt(None));
        let now: Arc<dyn Fn() -> Instant + Send + Sync> =
            o.now.unwrap_or_else(|| Arc::new(Instant::now));
        let mut step_states = Vec::new();
        let mut calibrated = true;
        for s in steps {
            let predicted = model.predict(&s.name, &o.key, s.units, s.rate);
            if !model.known(&s.name) {
                calibrated = false;
            }
            step_states.push(StepState {
                step: s,
                predicted,
                done: 0.0,
                started: None,
                took: Duration::ZERO,
                finished: false,
                skipped: false,
            });
        }
        let tty = o.tty.unwrap_or(false);
        let inner = Inner {
            out: o.out.unwrap_or_else(|| Box::new(std::io::stdout())),
            title: o.title.unwrap_or_else(|| "AgentDFIR".into()),
            key: o.key,
            model,
            now: now.clone(),
            tty,
            steps: step_states,
            cur: -1,
            start: now(),
            detail: String::new(),
            shown_eta: Duration::ZERO,
            eta_set: false,
            last_tick: None,
            last_plain: None,
            drawn: false,
            calibrated,
        };
        Tracker {
            inner: Arc::new(Mutex::new(inner)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            done: Arc::new(Mutex::new(None)),
        }
    }

    /// Start the redraw ticker.
    pub fn run(&self) {
        if self.stop_flag.load(Ordering::SeqCst) {
            return;
        }
        let stop = Arc::clone(&self.stop_flag);
        let inner = Arc::clone(&self.inner);
        let handle = std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(250));
            if stop.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(mut g) = inner.lock() {
                g.tick();
            }
        });
        *self.done.lock().unwrap() = Some(handle);
    }

    /// Start a step. Steps before it that never began are skipped.
    pub fn begin(&self, name: &str) {
        let mut g = self.inner.lock().unwrap();
        let Some(i) = g.find(name) else { return };
        g.finish_current();
        for j in (g.cur + 1)..(i as i64) {
            if let Some(s) = g.steps.get_mut(j as usize) {
                if !s.finished {
                    s.skipped = true;
                }
            }
        }
        g.cur = i as i64;
        let started = (g.now)();
        if let Some(s) = g.steps.get_mut(i) {
            s.started = Some(started);
        }
        g.detail.clear();
        g.tick();
    }

    /// Mark a planned step as not needed this run.
    pub fn skip(&self, name: &str) {
        let mut g = self.inner.lock().unwrap();
        if let Some(i) = g.find(name) {
            if !g.steps[i].finished && i as i64 != g.cur {
                g.steps[i].skipped = true;
            }
        }
    }

    /// Replace a step's expected work once it is known and re-predict it.
    pub fn set_units(&self, name: &str, units: f64) {
        let mut g = self.inner.lock().unwrap();
        if let Some(i) = g.find(name) {
            let (step_name, rate, key) = {
                let s = &g.steps[i];
                (s.step.name.clone(), s.step.rate, g.key.clone())
            };
            g.steps[i].step.units = units;
            g.steps[i].predicted = g.model.predict(&step_name, &key, units, rate);
        }
    }

    /// Report how many units of the current step are done.
    pub fn progress(&self, done: f64) {
        let mut g = self.inner.lock().unwrap();
        if g.cur >= 0 {
            let cur = g.cur as usize;
            if let Some(s) = g.steps.get_mut(cur) {
                s.done = done;
            }
        }
    }

    /// Set the second line (what the current step is doing).
    pub fn detail(&self, text: impl Into<String>) {
        let mut g = self.inner.lock().unwrap();
        g.detail = text.into();
    }

    /// Finish the current step.
    pub fn end(&self) {
        let mut g = self.inner.lock().unwrap();
        g.finish_current();
        g.clear();
    }

    /// End the display and save the timing history.
    pub fn stop(&self) {
        {
            let mut g = self.inner.lock().unwrap();
            g.finish_current();
            g.clear();
        }
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = self.done.lock().unwrap().take() {
            let _ = h.join();
        }
        let mut g = self.inner.lock().unwrap();
        let _ = g.model.save();
    }

    /// Print log lines above the display.
    pub fn write(&self, p: &[u8]) -> std::io::Result<usize> {
        let mut g = self.inner.lock().unwrap();
        g.clear();
        let n = g.out.write(p)?;
        if g.tty {
            let now = (g.now)();
            g.draw(now);
        }
        Ok(n)
    }

    /// One line of per-step timings for the end of a run.
    pub fn summary(&self) -> String {
        let g = self.inner.lock().unwrap();
        let mut parts = Vec::new();
        for s in &g.steps {
            if s.finished {
                parts.push(format!("{} {}", s.step.name, clock(s.took)));
            }
        }
        parts.join(" · ")
    }

    /// The time since the run started.
    pub fn elapsed(&self) -> Duration {
        let g = self.inner.lock().unwrap();
        (g.now)().duration_since(g.start)
    }

    /// Current displayed ETA (for tests).
    pub fn eta(&self) -> String {
        self.inner.lock().unwrap().eta()
    }

    /// Advance the display once (for tests with a fake clock).
    pub fn tick(&self) {
        self.inner.lock().unwrap().tick();
    }

    /// Current model estimate of the time left (for tests).
    pub fn model_remaining(&self) -> Duration {
        let g = self.inner.lock().unwrap();
        g.model_remaining((g.now)())
    }

    /// Current step index.
    pub fn current(&self) -> i64 {
        self.inner.lock().unwrap().cur
    }
}

/// Progress reporter: prints a line per stage.
pub struct Progress {
    pub stage: usize,
    pub total: usize,
}

impl Progress {
    pub fn new(total: usize) -> Self {
        Self { stage: 0, total }
    }
    pub fn next(&mut self, name: &str) {
        self.stage += 1;
        eprintln!("[{}/{}] {name}", self.stage, self.total);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    fn fake_clock() -> (Arc<dyn Fn() -> Instant + Send + Sync>, Arc<AtomicU64>) {
        let base = Instant::now();
        let offset = Arc::new(AtomicU64::new(0));
        let off = offset.clone();
        let f: Arc<dyn Fn() -> Instant + Send + Sync> =
            Arc::new(move || base + Duration::from_millis(off.load(Ordering::SeqCst)));
        (f, offset)
    }

    fn new_test(steps: Vec<Step>, model: Option<Model>) -> (Tracker, Arc<AtomicU64>) {
        let (now, offset) = fake_clock();
        let tr = Tracker::new(
            steps,
            Options {
                out: Some(Box::new(std::io::sink())),
                tty: Some(true),
                now: Some(now),
                model,
                ..Default::default()
            },
        );
        (tr, offset)
    }

    #[test]
    fn eta_counts_down_steadily() {
        let (tr, offset) = new_test(vec![Step::new("collect", "collect", 100.0, 1.0)], None);
        tr.begin("collect");
        let prev = tr.eta();
        let _ = prev;
        // Use tick + eta string checks via shown ETA monotonicity: after
        // 40s at predicted pace, ETA should be ~60s (not 0:00).
        for i in 1..=40u64 {
            offset.fetch_add(1000, Ordering::SeqCst);
            tr.progress(i as f64);
            tr.tick();
        }
        let eta = tr.eta();
        assert_ne!(eta, "0:00");
        assert!(eta.contains("1:0") || eta.contains("0:5"), "eta={eta}");
    }

    #[test]
    fn eta_never_zero_while_work_remains() {
        let (tr, offset) = new_test(vec![Step::new("analyze", "analyze", 0.0, 5.0)], None);
        tr.begin("analyze");
        for _ in 0..30 {
            offset.fetch_add(1000, Ordering::SeqCst);
            tr.tick();
            assert_ne!(tr.eta(), "0:00");
        }
        tr.end();
        assert_eq!(tr.eta(), "0:00");
    }

    #[test]
    fn model_learns_from_history() {
        let dir = std::env::temp_dir().join(format!("agentdfir-progress-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("perf.jsonl");
        let mut m = Model::load(&path);
        m.record("analyze", "case1", 1000.0, Duration::from_secs(50));
        m.save().unwrap();
        let m2 = Model::load(&path);
        assert!(m2.known("analyze"));
        let got = m2.predict("analyze", "case1", 2000.0, 1.0);
        assert!(
            got >= Duration::from_secs(99) && got <= Duration::from_secs(101),
            "{got:?}"
        );
        assert_eq!(
            m2.predict("unknown-step", "", 10.0, 2.0),
            Duration::from_secs(20)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skipped_step_leaves_estimate() {
        let (tr, _) = new_test(
            vec![
                Step::new("collect", "collect", 0.0, 10.0),
                Step::new("analyze", "analyze", 0.0, 100.0),
            ],
            None,
        );
        tr.begin("collect");
        tr.skip("analyze");
        // Remaining should be ~10s (collect only), not ~110s.
        assert!(
            tr.model_remaining() <= Duration::from_secs(11),
            "remaining={:?}",
            tr.model_remaining()
        );
    }

    #[test]
    fn clock_formats() {
        assert_eq!(clock(Duration::ZERO), "0:00");
        assert_eq!(clock(Duration::from_secs(59)), "0:59");
        assert_eq!(clock(Duration::from_secs(61)), "1:01");
        assert_eq!(clock(Duration::from_secs(3661)), "1:01:01");
    }

    #[test]
    fn advances() {
        let mut p = Progress::new(2);
        p.next("one");
        assert_eq!(p.stage, 1);
    }
}
